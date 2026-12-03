//! kv tray's windows, drawn with GPUI and gpui-kit. GPUI owns the main
//! thread's loop. Everything that reaches the windows from elsewhere (a new
//! model from the worker, a message for the screens, a click on the tray
//! icon, a window losing the focus) arrives as a `UiEvent` on one channel,
//! which a task on GPUI's main thread drains into the `Shell`.
//!
//! On macOS and Windows a click on the icon opens the flyout, a small
//! window beside it (`WindowKind::PopUp`), and Open kv opens the full
//! window. As in 1.9, the full window has no frame and opens under the
//! icon; it hides when the user clicks elsewhere or presses Esc, unless
//! something keeps it up (`Stays`: a dialog, the file panel, a device
//! prompt, or the user moved it by its top bar). Linux has no flyout: an
//! AppIndicator has no clicks, so its menu is all there is, and Open kv
//! opens the full window, an ordinary one, since a Wayland window cannot
//! place itself.

pub mod app;
pub mod approvals;
pub mod audit;
#[cfg(not(windows))]
pub mod copied;
pub mod dialogs;
pub mod file;
pub mod flyout;
pub mod form;
pub mod handles;
pub mod home;
pub mod icons;
pub mod import;
pub mod menu;
pub mod secure_input;
pub mod settings;
pub mod shares;
pub mod state;
pub mod text;
pub mod theme;
pub mod unlock;
pub mod widgets;

use std::fs::File;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui::{
    App, AppContext, Bounds, Context, Entity, IntoElement, ParentElement, Render, Styled, Window,
    WindowBounds, WindowHandle, WindowKind, WindowOptions, div, point, px, size,
};
use gpui_component::Root;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

use super::model::{Action, Item, Model};
use super::window::{Stays, Theme, ToPage};
use crate::notify;
use flyout::{Blur, Click, FlyoutState, Rect};
use state::{Face, WindowState};

/// How often the window's timers (a message, a value on show, the
/// padlock) are looked at.
const TICK: Duration = Duration::from_millis(250);

/// What a view needs to act: the windows' state, and the worker's
/// channel for what the state queues.
#[derive(Clone)]
pub struct Hub {
    state: Entity<WindowState>,
    actions: UnboundedSender<Action>,
}

impl Hub {
    pub fn read<'a>(&self, cx: &'a App) -> &'a WindowState {
        self.state.read(cx)
    }

    pub fn entity(&self) -> &Entity<WindowState> {
        &self.state
    }

    /// Changes the state with `f`, redraws, and sends the worker what `f`
    /// queued.
    pub fn act(&self, cx: &mut App, f: impl FnOnce(&mut WindowState)) {
        let outbox = self.state.update(cx, |state, cx| {
            f(state);
            cx.notify();
            state.take_outbox()
        });
        for message in outbox {
            let _ = self.actions.send(Action::Window(message));
        }
    }
}

/// What reaches the windows' loop.
pub enum UiEvent {
    /// The worker's new model, for the icon and its menu.
    Model(Model),
    /// Open kv's window, or bring it to the front. The worker sends the
    /// screens their tab itself.
    Open,
    /// For the screens. Boxed: the window's state is far larger than the
    /// other events.
    Page(Box<ToPage>),
    /// The tray icon was clicked: here (macOS: the pointer, in points from
    /// the bottom left of the main screen; Windows: the icon, in physical
    /// pixels).
    Clicked(Rect),
    /// One of kv's windows gained or lost the focus.
    Activated { flyout: bool, active: bool },
    /// The system switched between light and dark.
    Appearance,
    /// What the flyout asks of the windows.
    Intent(menu::Intent),
    /// The user closed the full window.
    Closed,
    /// The full window's place or size changed: the user moved it.
    Moved,
    /// The tray icon could not be shown (Linux, from its GTK thread).
    #[cfg(target_os = "linux")]
    TrayFailed(String),
    /// Put a shown value on the clipboard (macOS and Linux: Windows
    /// copies on the worker's side).
    #[cfg(not(windows))]
    Copy(kv_core::secret::SecretText),
    /// The worker has stopped.
    Quit,
}

/// The tray icon as the windows' loop holds it.
#[cfg(not(target_os = "linux"))]
type Icon = super::ui::Tray;
#[cfg(target_os = "linux")]
type Icon = super::ui::gtk_tray::GtkTray;

/// What `run` starts from.
pub struct Start {
    /// The worker's.
    pub actions: UnboundedSender<Action>,
    /// Into the windows' loop, for the windows themselves.
    pub events: UnboundedSender<UiEvent>,
    pub received: UnboundedReceiver<UiEvent>,
    /// The tray lock, held while the loop runs.
    pub lock: Arc<Mutex<Option<File>>>,
    /// Linux: the icon, already on its GTK thread. macOS and Windows: what
    /// to do once the icon is up, which is built on the main thread here.
    #[cfg(target_os = "linux")]
    pub icon: Icon,
    #[cfg(not(target_os = "linux"))]
    pub icon: Option<super::AfterUpdate>,
}

/// Runs GPUI's loop until the tray quits.
pub fn run(start: Start) {
    gpui_platform::application()
        .with_assets(icons::Assets)
        .with_quit_mode(gpui::QuitMode::Explicit)
        .run(move |cx: &mut App| {
            // A menu bar item only: no Dock icon, no app menu.
            #[cfg(target_os = "macos")]
            cx.set_activation_policy(gpui::ActivationPolicy::Accessory);
            gpui_component::init(cx);
            theme::apply(Theme::System, cx.window_appearance(), cx);

            let Start {
                actions,
                events,
                mut received,
                lock,
                icon,
            } = start;
            // The icon is built here, on the main thread, and kept for the
            // tray's life: dropping a TrayIcon takes it off the screen.
            #[cfg(not(target_os = "linux"))]
            let icon = match super::ui::Tray::new() {
                Ok(tray) => {
                    super::ui::icon_up(icon);
                    tray
                }
                Err(e) => {
                    eprintln!("kv: cannot show the tray icon: {e}");
                    std::process::exit(1);
                }
            };
            let state = cx.new(|_| WindowState::default());
            let ticking = state.clone();
            cx.spawn(async move |cx| {
                loop {
                    cx.background_executor().timer(TICK).await;
                    cx.update(|cx| {
                        ticking.update(cx, |state, cx| {
                            if state.tick(Instant::now()) {
                                cx.notify();
                            }
                        })
                    });
                }
            })
            .detach();
            let hub = Hub {
                state,
                actions: actions.clone(),
            };
            let mut shell = Shell::new(actions, events, icon, hub);
            cx.spawn(async move |cx| {
                // Held for as long as the loop runs.
                let _lock = lock;
                while let Some(event) = received.recv().await {
                    let quit = matches!(event, UiEvent::Quit);
                    cx.update(|cx| shell.handle(event, cx));
                    if quit {
                        break;
                    }
                }
            })
            .detach();
        });
}

/// The windows and what decides when they show.
struct Shell {
    actions: UnboundedSender<Action>,
    events: UnboundedSender<UiEvent>,
    icon: Option<Icon>,
    flyout: FlyoutState,
    flyout_window: Option<WindowHandle<Root>>,
    full_window: Option<WindowHandle<Root>>,
    /// Where the icon was last clicked, which the flyout opens beside.
    anchor: Option<Rect>,
    /// What keeps the flyout up when the focus leaves it.
    stays: Stays,
    /// A click on the icon asked the worker for the window: it opens as
    /// the flyout, not the full window.
    want_menu: bool,
    /// Whether the worker has kv's window open: it opened it and has not
    /// heard it close. Until then a click asks the worker first, so the
    /// screens get their state.
    open_for_worker: bool,
    /// Whether the menu has a line for an update on offer, which makes the
    /// flyout taller.
    update_line: bool,
    /// Light, dark or as the system is, from Settings.
    theme: Theme,
    /// What every window shows.
    hub: Hub,
    /// The value kv last put on the clipboard, by digest, to take off as
    /// kv quits.
    #[cfg(not(windows))]
    copied: Option<copied::Copied>,
}

impl Shell {
    fn new(
        actions: UnboundedSender<Action>,
        events: UnboundedSender<UiEvent>,
        icon: Icon,
        hub: Hub,
    ) -> Self {
        Self {
            actions,
            events,
            icon: Some(icon),
            flyout: FlyoutState::default(),
            flyout_window: None,
            full_window: None,
            anchor: None,
            stays: Stays::default(),
            want_menu: false,
            open_for_worker: false,
            update_line: false,
            theme: Theme::System,
            hub,
            #[cfg(not(windows))]
            copied: None,
        }
    }

    /// Hands `message` to the windows' state, and what the state then has
    /// for the tray to the worker.
    fn page(&mut self, message: ToPage, now: Instant, cx: &mut App) {
        self.hub.act(cx, |state| state.apply(message, now));
    }

    fn handle(&mut self, event: UiEvent, cx: &mut App) {
        let now = Instant::now();
        match event {
            UiEvent::Model(model) => {
                let offers = model.menu.iter().any(|item| {
                    matches!(
                        item,
                        Item::Action {
                            action: Action::OfferUpdate,
                            ..
                        }
                    )
                });
                if offers != self.update_line {
                    self.update_line = offers;
                    // The flyout on show takes its new size now.
                    if self.flyout_window.is_some() {
                        self.open_flyout(cx);
                    }
                }
                if let Some(icon) = &mut self.icon {
                    icon.show(model);
                }
            }
            UiEvent::Clicked(at) => {
                self.anchor = Some(at);
                match self.flyout.click(now) {
                    Click::Open if self.open_for_worker => self.open_flyout(cx),
                    // The worker opens it, and the screens get their state.
                    Click::Open => {
                        self.want_menu = true;
                        let _ = self.actions.send(Action::Menu);
                    }
                    // Whichever shows: the flyout, or the full window.
                    Click::Hide => {
                        self.close_flyout(cx);
                        if self.full_window.is_some() {
                            self.hide_full(now, cx);
                        }
                    }
                    Click::Nothing => {}
                }
            }
            UiEvent::Open => {
                self.open_for_worker = true;
                if std::mem::take(&mut self.want_menu) {
                    self.flyout.shown(now);
                    self.open_flyout(cx);
                } else {
                    // Open kv from the flyout: the full window takes over.
                    if self.flyout.is_open() {
                        self.flyout.hide(now);
                    }
                    self.close_flyout(cx);
                    self.open_full(cx);
                }
            }
            UiEvent::Page(message) => {
                if let ToPage::State {
                    waiting_for_device,
                    theme,
                    ..
                } = &*message
                {
                    if *theme != self.theme {
                        self.theme = *theme;
                        theme::apply(self.theme, cx.window_appearance(), cx);
                    }
                    // The prompt is over: the window takes the focus back,
                    // so a click elsewhere hides the flyout again.
                    if self.stays.prompting && !waiting_for_device {
                        self.raise_shown(cx);
                    }
                    self.stays.prompting = *waiting_for_device;
                }
                self.page(*message, now, cx);
            }
            UiEvent::Appearance => theme::apply(self.theme, cx.window_appearance(), cx),
            UiEvent::Intent(menu::Intent::Hide) => {
                if self.flyout.is_open() {
                    self.flyout.hide(now);
                }
                self.close_flyout(cx);
            }
            UiEvent::Intent(menu::Intent::Expand(tab)) => {
                if self.flyout.is_open() {
                    self.flyout.hide(now);
                }
                self.close_flyout(cx);
                self.open_full(cx);
                if let Some(tab) = tab
                    && !self.hub.read(cx).locked
                {
                    self.hub.act(cx, |state| state.go(state::Screen::Tab(tab)));
                }
            }
            UiEvent::Activated { active: true, .. } => self.stays.gained_focus(),
            // The flyout's own, while it shows: once the full window has
            // taken over, the state is the full window's.
            UiEvent::Activated {
                flyout: true,
                active: false,
            } if self.full_window.is_none() => {
                self.stays.busy = self.hub.read(cx).busy();
                match self.flyout.blur(now, self.stays) {
                    Blur::Hide => self.close_flyout(cx),
                    // It stays up, but a value it shows does not: the user
                    // has gone to something else.
                    Blur::Stay => self.page(ToPage::Blurred, now, cx),
                    Blur::Nothing => {}
                }
            }
            UiEvent::Activated {
                flyout: true,
                active: false,
            } => {}
            // The full window stays where the user put it, but a value on
            // show goes when they leave it.
            // Linux: the full window is an ordinary one and stays where the
            // user put it, but a value on show goes when they leave it.
            #[cfg(target_os = "linux")]
            UiEvent::Activated {
                flyout: false,
                active: false,
            } => self.page(ToPage::Blurred, now, cx),
            // macOS and Windows: it hides as the flyout does, as in 1.9.
            #[cfg(not(target_os = "linux"))]
            UiEvent::Activated {
                flyout: false,
                active: false,
            } => {
                let state = self.hub.read(cx);
                self.stays.busy = state.busy();
                self.stays.picking = state.picking;
                match self.flyout.blur(now, self.stays) {
                    Blur::Hide => self.hide_full(now, cx),
                    Blur::Stay => self.page(ToPage::Blurred, now, cx),
                    Blur::Nothing => {}
                }
            }
            // Placing it as it opens is not the user's doing.
            UiEvent::Moved => {
                // A row's menu is placed by its button: on a resize it goes.
                if self.hub.read(cx).row_menu.is_some() {
                    self.hub.act(cx, WindowState::close_row_menu);
                }
                if self.full_window.is_some() && self.flyout.settled(now) {
                    self.stays.moved = true;
                }
            }
            UiEvent::Intent(menu::Intent::HideWindow) => self.hide_full(now, cx),
            UiEvent::Closed => {
                self.full_window = None;
                self.closed(now, cx);
            }
            #[cfg(target_os = "linux")]
            UiEvent::TrayFailed(e) => {
                eprintln!("kv: cannot show the tray icon: {e}");
                std::process::exit(1);
            }
            #[cfg(not(windows))]
            UiEvent::Copy(text) => self.copied = Some(copied::copy(&text, cx)),
            UiEvent::Quit => {
                #[cfg(not(windows))]
                if let Some(was) = self.copied.take() {
                    copied::clear(was, cx);
                }
                self.close_flyout(cx);
                if let Some(full) = self.full_window.take() {
                    let _ = full.update(cx, |_, window, _| window.remove_window());
                }
                #[cfg(target_os = "linux")]
                if let Some(icon) = &self.icon {
                    icon.quit();
                }
                self.icon = None;
                cx.quit();
            }
        }
    }

    /// Takes the full window away (Esc, Hide, a click elsewhere, a click
    /// on the icon).
    fn hide_full(&mut self, now: Instant, cx: &mut App) {
        if let Some(full) = self.full_window.take() {
            let _ = full.update(cx, |_, window, _| window.remove_window());
        }
        self.hidden(now, cx);
    }

    /// kv's window went out of sight: a value it showed goes, and the
    /// rest waits for the next time it shows. As in 1.9, where hiding left
    /// the window in place, the worker is not told: it keeps the open
    /// form, import or file and the session's prompt state, so the window
    /// comes back as it was and "Open kv" while locked does not prompt
    /// Touch ID or Hello by itself each time.
    fn hidden(&mut self, now: Instant, cx: &mut App) {
        self.page(ToPage::Hidden, now, cx);
        if self.flyout.is_open() {
            self.flyout.hide(now);
        }
        self.close_flyout(cx);
        self.stays = Stays::default();
    }

    /// The user closed the full window through the system (its title bar
    /// on Linux): the worker drops what the window had open, so its
    /// dialogs go too, unanswered, and the next open starts afresh.
    fn closed(&mut self, now: Instant, cx: &mut App) {
        self.hidden(now, cx);
        self.hub.act(cx, WindowState::window_closed);
        self.open_for_worker = false;
        let _ = self.actions.send(Action::WindowClosed);
    }

    /// Opens the flyout beside the icon, or again at its new size.
    fn open_flyout(&mut self, cx: &mut App) {
        self.close_flyout(cx);
        let Some(bounds) = self.flyout_bounds(cx) else {
            return;
        };
        cx.activate(true);
        let events = self.events.clone();
        let hub = self.hub.clone();
        let opened = cx.open_window(
            WindowOptions {
                kind: WindowKind::PopUp,
                titlebar: None,
                focus: true,
                is_movable: false,
                is_resizable: false,
                is_minimizable: false,
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                app_id: Some("kv".into()),
                ..Default::default()
            },
            |window, cx| {
                frameless(window);
                let view = cx.new(|cx| KvWindow::new(true, events, hub, window, cx));
                cx.new(|cx| Root::new(view, window, cx))
            },
        );
        match opened {
            Ok(handle) => self.flyout_window = Some(handle),
            Err(e) => self.cannot_open(&e.to_string()),
        }
    }

    fn close_flyout(&mut self, cx: &mut App) {
        if let Some(flyout) = self.flyout_window.take() {
            let _ = flyout.update(cx, |_, window, _| window.remove_window());
        }
    }

    /// Brings the full window to the front, opening it if there is none: it
    /// was never opened, or the user closed it, which ends its handle. The
    /// app is activated first, or an accessory app's window (macOS), or one
    /// opened from the background (Windows), stays behind the one in front.
    fn open_full(&mut self, cx: &mut App) {
        cx.activate(true);
        // It shows from now; on macOS and Windows it hides on a click
        // elsewhere as the flyout does, once it has settled.
        self.flyout.shown(Instant::now());
        if let Some(full) = self.full_window
            && full
                .update(cx, |_, window, _| window.activate_window())
                .is_ok()
        {
            return;
        }
        let events = self.events.clone();
        let hub = self.hub.clone();
        let opened = cx.open_window(
            full_options(self.window_bounds(flyout::FULL, cx)),
            |window, cx| {
                frameless(window);
                let view = cx.new(|cx| KvWindow::new(false, events, hub, window, cx));
                cx.new(|cx| Root::new(view, window, cx))
            },
        );
        match opened {
            Ok(handle) => {
                let _ = handle.update(cx, |_, window, _| window.activate_window());
                self.full_window = Some(handle);
                self.stays = Stays::default();
            }
            Err(e) => {
                self.cannot_open(&e.to_string());
                self.open_for_worker = false;
                let _ = self.actions.send(Action::WindowClosed);
            }
        }
    }

    /// Brings back to the front whichever of kv's windows shows.
    fn raise_shown(&mut self, cx: &mut App) {
        cx.activate(true);
        for handle in [self.flyout_window, self.full_window].into_iter().flatten() {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
    }

    fn cannot_open(&self, error: &str) {
        eprintln!("kv: cannot open kv's window: {error}");
        notify::tray(format!("kv's window could not open: {error}"));
    }

    /// Where the flyout goes.
    fn flyout_bounds(&self, cx: &App) -> Option<Bounds<gpui::Pixels>> {
        Some(self.window_bounds(flyout::menu_size(self.update_line), cx))
    }

    /// Where a window of `wanted` size goes beside the icon, in GPUI's
    /// logical pixels, as 1.9 placed its window: under the menu bar
    /// (macOS), beside the notification area (Windows). Centred on the
    /// main screen when the icon's place is unknown, and always on Linux.
    fn window_bounds(&self, wanted: (f64, f64), cx: &App) -> Bounds<gpui::Pixels> {
        // macOS without a click yet (Open kv from the menu or a
        // notification): the pointer, as in 1.9.
        #[cfg(target_os = "macos")]
        let anchor = self.anchor.or_else(|| Some(pointer()));
        #[cfg(not(target_os = "macos"))]
        let anchor = self.anchor;
        let placed = anchor.and_then(|at| place_flyout(at, wanted));
        match placed {
            Some(placed) => Bounds {
                origin: point(px(placed.x as f32), px(placed.y as f32)),
                size: size(px(placed.width as f32), px(placed.height as f32)),
            },
            None => Bounds::centered(None, size(px(wanted.0 as f32), px(wanted.1 as f32)), cx),
        }
    }
}

/// The full window's options. macOS and Windows: no frame, a fixed size,
/// the top bar as its handle (`app::AppView`), as 1.9's window was.
/// Linux: an ordinary window with the system's title bar, which the
/// compositor places (and a tiling one tiles).
fn full_options(bounds: Bounds<gpui::Pixels>) -> WindowOptions {
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        focus: true,
        app_id: Some("kv".into()),
        ..Default::default()
    };
    if cfg!(target_os = "linux") {
        WindowOptions {
            titlebar: Some(gpui::TitlebarOptions {
                title: Some("kv".into()),
                ..Default::default()
            }),
            ..options
        }
    } else {
        WindowOptions {
            titlebar: None,
            is_resizable: false,
            is_minimizable: false,
            app_owns_titlebar_drag: true,
            ..options
        }
    }
}

/// Takes what is left of the system's frame off one of kv's windows:
/// macOS keeps the three window buttons on a window without a title bar,
/// so they hide; Windows rounds the corners of a frameless window only
/// when asked, as 1.9 did.
fn frameless(window: &mut Window) {
    #[cfg(target_os = "macos")]
    window.set_native_titlebar_visibility(false);
    #[cfg(windows)]
    round_corners(window);
    #[cfg(target_os = "linux")]
    let _ = window;
}

#[cfg(windows)]
fn round_corners(window: &Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::Graphics::Dwm::{
        DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
    };

    // The trait's, not GPUI's own `window_handle` (its window id).
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return;
    };
    let RawWindowHandle::Win32(handle) = handle.as_raw() else {
        return;
    };
    let round = DWMWCP_ROUND;
    // SAFETY: the window is alive while `window` is borrowed, and the
    // attribute is a 4-byte value read from `round`, which outlives the
    // call.
    unsafe {
        DwmSetWindowAttribute(
            handle.hwnd.get() as _,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&round as *const i32).cast(),
            size_of::<i32>() as u32,
        );
    }
}

/// The flyout's place beside the icon clicked at `at`.
#[cfg(target_os = "macos")]
fn place_flyout(at: Rect, wanted: (f64, f64)) -> Option<flyout::Placed> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSScreen;

    let mtm = MainThreadMarker::new()?;
    let mac = |screen: &NSScreen| {
        let (f, v) = (screen.frame(), screen.visibleFrame());
        flyout::MacScreen {
            frame: Rect {
                x: f.origin.x,
                y: f.origin.y,
                width: f.size.width,
                height: f.size.height,
            },
            visible: Rect {
                x: v.origin.x,
                y: v.origin.y,
                width: v.size.width,
                height: v.size.height,
            },
        }
    };
    let screens: Vec<_> = NSScreen::screens(mtm).iter().map(|s| mac(&s)).collect();
    let fallback = NSScreen::mainScreen(mtm).map(|s| mac(&s));
    flyout::place_on_mac((at.x, at.y), &screens, fallback, wanted)
}

/// The flyout's place beside the icon at `icon`, in physical pixels. GPUI
/// counts each monitor in its own logical pixels, from its physical origin
/// divided by its scale, so the place is worked out in physical pixels on
/// the icon's monitor and divided by that monitor's scale.
#[cfg(windows)]
fn place_flyout(icon: Rect, wanted: (f64, f64)) -> Option<flyout::Placed> {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
    };
    use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};

    let centre = POINT {
        x: (icon.x + icon.width / 2.0) as i32,
        y: (icon.y + icon.height / 2.0) as i32,
    };
    // SAFETY: plain values in; a monitor handle out, never null with
    // MONITOR_DEFAULTTONEAREST.
    let monitor = unsafe { MonitorFromPoint(centre, MONITOR_DEFAULTTONEAREST) };
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: `info` is a MONITORINFO with its size set, as the call wants.
    if unsafe { GetMonitorInfoW(monitor, &mut info) } == 0 {
        return None;
    }
    let (mut dpi_x, mut dpi_y) = (96u32, 96u32);
    // SAFETY: `monitor` came from MonitorFromPoint; the out pointers are
    // to locals.
    unsafe { GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) };
    let scale = f64::from(dpi_x.max(1)) / 96.0;
    let m = info.rcMonitor;
    let monitor = Rect {
        x: f64::from(m.left),
        y: f64::from(m.top),
        width: f64::from(m.right - m.left),
        height: f64::from(m.bottom - m.top),
    };
    let (x, y) = flyout::place(icon, monitor, (wanted.0 * scale, wanted.1 * scale));
    Some(flyout::Placed {
        x: x / scale,
        y: y / scale,
        width: wanted.0,
        height: wanted.1,
    })
}

/// Linux has no flyout.
#[cfg(target_os = "linux")]
fn place_flyout(_at: Rect, _wanted: (f64, f64)) -> Option<flyout::Placed> {
    None
}

/// Where the pointer is now, in points from the bottom left of the main
/// screen: where the user clicked the tray icon.
#[cfg(target_os = "macos")]
pub fn pointer() -> Rect {
    let at = objc2_app_kit::NSEvent::mouseLocation();
    Rect {
        x: at.x,
        y: at.y,
        width: 0.0,
        height: 0.0,
    }
}

/// kv's window, the flyout or the full one. The flyout draws only kv's
/// name for now; the full window draws the unlock screen while kv is
/// locked. The other screens come next.
struct KvWindow {
    flyout: bool,
    hub: Hub,
    /// The unlock screen, while kv is locked; dropped once it is not, with
    /// its passphrase field.
    unlock: Option<Entity<unlock::UnlockView>>,
    /// The flyout's menu.
    menu: Option<Entity<menu::MenuView>>,
    /// The full window's frame, while kv is unlocked.
    app: Option<Entity<app::AppView>>,
    events: UnboundedSender<UiEvent>,
    _activation: gpui::Subscription,
    _appearance: gpui::Subscription,
    _redraw: gpui::Subscription,
    _bounds: Option<gpui::Subscription>,
}

impl KvWindow {
    fn new(
        flyout: bool,
        events: UnboundedSender<UiEvent>,
        hub: Hub,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let redraw = cx.observe(hub.entity(), |_, _, cx| cx.notify());
        let changed = events.clone();
        let appearance = cx.observe_window_appearance(window, move |_, _, _| {
            let _ = changed.send(UiEvent::Appearance);
        });
        let activated = events.clone();
        let activation = cx.observe_window_activation(window, move |_, window, _| {
            let _ = activated.send(UiEvent::Activated {
                flyout,
                active: window.is_window_active(),
            });
        });
        let menu = flyout.then(|| {
            let hub = hub.clone();
            let events = events.clone();
            cx.new(|cx| menu::MenuView::new(hub, events, window, cx))
        });
        if !flyout {
            let events = events.clone();
            window.on_window_should_close(cx, move |_, _| {
                let _ = events.send(UiEvent::Closed);
                true
            });
        }
        let bounds = (!flyout).then(|| {
            let moved = events.clone();
            cx.observe_window_bounds(window, move |_, _, _| {
                let _ = moved.send(UiEvent::Moved);
            })
        });
        Self {
            flyout,
            hub,
            unlock: None,
            menu,
            app: None,
            events,
            _activation: activation,
            _appearance: appearance,
            _redraw: redraw,
            _bounds: bounds,
        }
    }
}

impl Render for KvWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(menu) = &self.menu {
            return div().size_full().child(menu.clone());
        }
        let face = self.hub.read(cx).face();
        if !self.flyout && face == Face::Unlock {
            self.app = None;
            let (hub, events) = (self.hub.clone(), self.events.clone());
            let view = self
                .unlock
                .get_or_insert_with(|| {
                    cx.new(|cx| unlock::UnlockView::new(hub, events, window, cx))
                })
                .clone();
            return div().size_full().child(view);
        }
        self.unlock = None;
        if !self.flyout {
            let (hub, events) = (self.hub.clone(), self.events.clone());
            let view = self
                .app
                .get_or_insert_with(|| cx.new(|cx| app::AppView::new(hub, events, window, cx)))
                .clone();
            return div().size_full().child(view);
        }
        div().size_full()
    }
}
