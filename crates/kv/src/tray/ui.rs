//! The tray's native side: the icon and its menu, the `System` desktop the
//! worker talks to, and kv.app's notification helper on macOS. The windows
//! are GPUI's (`super::gui`), which owns the main thread's loop; the daemon
//! side runs on a thread of its own (`worker`) and reaches the windows
//! through `UiEvent`s. Menu clicks go straight back to the worker as
//! `Action`s.
//!
//! macOS and Windows build the icon on GPUI's main thread. On Linux the
//! icon is an AppIndicator, which needs GTK's own loop: it lives on a
//! thread that runs `gtk::main`, and models reach it through a channel.

#[cfg(target_os = "macos")]
mod notices;

use std::fs::File;
use std::io;
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tray_icon::menu::{
    CheckMenuItem, IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu,
};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use super::gui::{self, UiEvent};
use super::model::{Action, Edit, IconState, Item, Model, edits};
#[cfg(target_os = "macos")]
use super::notices::Notice;
use super::update::{Release, updated_text};
use super::window::{Tab, ToPage};
use super::worker::{Desktop, Worker};
use super::{AfterUpdate, icon, login};
use crate::device;
use crate::notify;
use crate::paths::Paths;

/// Runs the tray until the user quits it; returns only if it cannot start.
/// `after_update` is set when an update started this tray: it says what was
/// installed, and creates the ready file once the icon is up.
pub fn run(paths: Paths, lock: File, after_update: Option<AfterUpdate>) -> io::Result<()> {
    #[cfg(windows)]
    leave_own_console();
    exit_on_panic();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    // Plain GNOME shows no tray icons: asked before the runtime goes to the
    // worker.
    #[cfg(target_os = "linux")]
    let shows_icons = gtk_tray::has_watcher(&runtime);

    let (actions, inbox) = unbounded_channel();
    let (events, received) = unbounded_channel();
    let clicks = actions.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        if let Some(action) = Action::from_id(event.id.as_ref()) {
            let _ = clicks.send(action);
        }
    }));
    // A left click, as it ends, opens the flyout. An AppIndicator on Linux
    // sends no clicks: its menu is all there is.
    let clicked = events.clone();
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            rect,
            ..
        } = event
        {
            #[cfg(target_os = "macos")]
            let at = {
                let _ = rect;
                gui::pointer()
            };
            #[cfg(not(target_os = "macos"))]
            let at = gui::flyout::Rect {
                x: rect.position.x,
                y: rect.position.y,
                width: rect.size.width.into(),
                height: rect.size.height.into(),
            };
            let _ = clicked.send(UiEvent::Clicked(at));
        }
    }));
    let system = System {
        ui: events.clone(),
        #[cfg(target_os = "macos")]
        notices: start_helper(&paths, actions.clone()),
        #[cfg(windows)]
        clipboard: super::clipboard::Clipboard::default(),
    };
    // Held for as long as the tray runs, unless an update hands it to the
    // tray on the new binary.
    let lock = Arc::new(Mutex::new(Some(lock)));
    let updater = Release::new(paths.clone(), lock.clone());
    let stopped = events.clone();
    std::thread::spawn(move || {
        let worker = Worker::new(
            paths,
            device::platform().map(Arc::from),
            system,
            Box::new(updater),
        );
        let show = stopped.clone();
        runtime.block_on(worker.run(inbox, move |model| {
            let _ = show.send(UiEvent::Model(model));
        }));
        let _ = stopped.send(UiEvent::Quit);
    });

    #[cfg(target_os = "linux")]
    let icon = gtk_tray::start(after_update, events.clone());
    #[cfg(not(target_os = "linux"))]
    let icon = after_update;
    // Plain GNOME shows no tray icons: with nothing to click, the window
    // opens at start instead.
    #[cfg(target_os = "linux")]
    if !shows_icons {
        eprintln!(
            "kv: this desktop shows no tray icons (no StatusNotifierWatcher), so kv tray \
             opens its window now. On GNOME, the AppIndicator extension adds the tray."
        );
        let _ = actions.send(Action::Open(Tab::Home));
    }
    gui::run(gui::Start {
        actions,
        events,
        received,
        lock,
        icon,
    });
    Ok(())
}

/// A panic anywhere in the tray ends it, with the message on stderr and a
/// non-zero exit: a tray whose worker or window died answers nothing, and
/// a panic inside the platform's loop cannot unwind anyway.
fn exit_on_panic() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        eprintln!("kv: kv tray stopped after an internal error");
        std::process::exit(101);
    }));
}

/// The icon is up: what an update started this tray for happens now. A
/// tray that fails before this is not the one the update ends with.
pub fn icon_up(after_update: Option<AfterUpdate>) {
    if let Some(after) = after_update {
        // The tray this one replaces quits once it sees this.
        if let Some(ready) = &after.ready_file {
            let _ = std::fs::write(ready, b"");
        }
        notify::tray(updated_text(&after.version));
    }
    // The tray is up, so this kv works: what a Windows update left of the
    // old one can go.
    if let Ok(installed) = crate::update::swap::installed_exe() {
        crate::update::swap::clean_old(&installed);
    }
}

/// Linux: the icon on a GTK thread of its own.
#[cfg(target_os = "linux")]
pub mod gtk_tray {
    use std::cell::RefCell;

    use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

    use super::{AfterUpdate, Tray, UiEvent, icon_up};
    use crate::tray::model::Model;

    /// The D-Bus name of the tray that shows StatusNotifierItems
    /// (AppIndicators): KDE, most desktops, GNOME with its extension.
    pub const WATCHER: &str = "org.kde.StatusNotifierWatcher";

    /// Whether the session bus has a StatusNotifierWatcher, so the icon
    /// shows somewhere. No session bus, an error, or no answer within two
    /// seconds all count as no.
    pub fn has_watcher(runtime: &tokio::runtime::Runtime) -> bool {
        runtime.block_on(async {
            let ask = async {
                let connection = zbus::Connection::session().await.ok()?;
                let bus = zbus::fdo::DBusProxy::new(&connection).await.ok()?;
                let name = zbus::names::BusName::try_from(WATCHER).ok()?;
                bus.name_has_owner(name).await.ok()
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), ask)
                .await
                .ok()
                .flatten()
                .unwrap_or(false)
        })
    }

    enum ToGtk {
        Show(Model),
        Quit,
    }

    /// What the rest of the tray holds of the icon: a way to send it
    /// models.
    pub struct GtkTray {
        to_gtk: UnboundedSender<ToGtk>,
    }

    impl GtkTray {
        pub fn show(&self, model: Model) {
            let _ = self.to_gtk.send(ToGtk::Show(model));
        }

        /// Takes the icon down and ends the GTK thread.
        pub fn quit(&self) {
            let _ = self.to_gtk.send(ToGtk::Quit);
        }
    }

    /// Starts the GTK thread, which builds the icon and then runs GTK's
    /// loop. A failure reaches the windows' loop as `TrayFailed`.
    pub fn start(after_update: Option<AfterUpdate>, events: UnboundedSender<UiEvent>) -> GtkTray {
        let (to_gtk, mut received) = unbounded_channel();
        let failed = events.clone();
        let spawned = std::thread::Builder::new()
            .name("kv-tray-gtk".into())
            .spawn(move || {
                if let Err(e) = gtk::init() {
                    let _ = events.send(UiEvent::TrayFailed(format!("GTK did not start: {e}")));
                    return;
                }
                let tray = match Tray::new() {
                    Ok(tray) => RefCell::new(Some(tray)),
                    Err(e) => {
                        let _ = events.send(UiEvent::TrayFailed(e.to_string()));
                        return;
                    }
                };
                icon_up(after_update);
                // gtk::init made this thread the owner of GTK's main
                // context, so the icon is only ever touched here.
                gtk::glib::MainContext::default().spawn_local(async move {
                    while let Some(message) = received.recv().await {
                        match message {
                            ToGtk::Show(model) => {
                                if let Some(tray) = tray.borrow_mut().as_mut() {
                                    tray.show(model);
                                }
                            }
                            ToGtk::Quit => break,
                        }
                    }
                    tray.borrow_mut().take();
                    gtk::main_quit();
                });
                gtk::main();
            });
        if let Err(e) = spawned {
            let _ = failed.send(UiEvent::TrayFailed(format!(
                "cannot start the tray icon's thread: {e}"
            )));
        }
        GtkTray { to_gtk }
    }
}

pub struct Tray {
    icon: TrayIcon,
    /// The icon's menu. It stays the same menu for the tray's life and
    /// `show` changes its items in place: on Windows a click on a menu that
    /// was replaced while open is lost, and on macOS the open menu closes.
    menu: Menu,
    /// What `menu` holds, item for item.
    items: Vec<Native>,
    shown: Option<Model>,
}

impl Tray {
    pub fn new() -> Result<Self, tray_icon::Error> {
        let menu = Menu::new();
        let builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu.clone()))
            // A click opens kv's window; the menu is on the other button.
            .with_menu_on_left_click(false)
            .with_tooltip("kv");
        let image = image(IconState::Off);
        #[cfg(target_os = "macos")]
        let builder = builder.with_icon_templated(image);
        #[cfg(not(target_os = "macos"))]
        let builder = builder.with_icon(image);
        Ok(Self {
            icon: builder.build()?,
            menu,
            items: Vec::new(),
            shown: None,
        })
    }

    pub fn show(&mut self, model: Model) {
        let shown = self.shown.take();
        if shown.as_ref().map(|s| s.icon) != Some(model.icon) {
            let image = image(model.icon);
            #[cfg(target_os = "macos")]
            let _ = self.icon.set_icon_templated(Some(image));
            #[cfg(not(target_os = "macos"))]
            let _ = self.icon.set_icon(Some(image));
        }
        if shown.as_ref().map(|s| &s.tooltip) != Some(&model.tooltip) {
            let _ = self.icon.set_tooltip(Some(&model.tooltip));
        }
        if shown.as_ref().map(|s| &s.title) != Some(&model.title) {
            self.icon.set_title(model.title.as_deref());
        }
        // Also run when nothing changed: `update` puts back a check mark
        // that a click flipped but that did not take.
        let before = shown.map(|s| s.menu).unwrap_or_default();
        for edit in edits(&before, &model.menu) {
            match edit {
                Edit::Keep { at, index } => self.items[at].update(&model.menu[index]),
                Edit::Insert { at, index } => {
                    let item = native(&model.menu[index]);
                    let _ = self.menu.insert(item.as_item(), at);
                    self.items.insert(at, item);
                }
                Edit::Remove { at } => {
                    let item = self.items.remove(at);
                    let _ = self.menu.remove(item.as_item());
                }
            }
        }
        self.shown = Some(model);
    }
}

/// The image for `state`. macOS shows the count beside the icon, so it
/// draws no badge.
fn image(state: IconState) -> Icon {
    let state = match state {
        IconState::Waiting(_) if cfg!(target_os = "macos") => IconState::Unlocked,
        other => other,
    };
    Icon::from_rgba(icon::rgba(state), icon::SIZE, icon::SIZE).expect("the icon is SIZE square")
}

/// A menu item on screen, kept to change it in place.
enum Native {
    Action(MenuItem),
    Check(CheckMenuItem),
    Text(MenuItem),
    Separator(PredefinedMenuItem),
    /// With its `Text` lines, in order.
    Submenu(Submenu, Vec<MenuItem>),
}

impl Native {
    fn as_item(&self) -> &dyn IsMenuItem {
        match self {
            Native::Action(item) | Native::Text(item) => item,
            Native::Check(item) => item,
            Native::Separator(item) => item,
            Native::Submenu(item, _) => item,
        }
    }

    /// Takes the text and check mark of `item`, which `edits` matched to
    /// this one.
    fn update(&self, item: &Item) {
        match (self, item) {
            (Native::Action(native), Item::Action { label, .. }) => set_text(native, label),
            (Native::Check(native), Item::Check { label, checked, .. }) => {
                if native.text() != *label {
                    native.set_text(label);
                }
                if native.is_checked() != *checked {
                    native.set_checked(*checked);
                }
            }
            (Native::Submenu(_, lines), Item::Submenu { items, .. }) => {
                let texts = items.iter().filter_map(|item| match item {
                    Item::Text(text) => Some(text),
                    _ => None,
                });
                for (line, text) in lines.iter().zip(texts) {
                    set_text(line, text);
                }
            }
            _ => {}
        }
    }
}

fn set_text(item: &MenuItem, text: &str) {
    if item.text() != text {
        item.set_text(text);
    }
}

fn native(item: &Item) -> Native {
    match item {
        Item::Action { label, action } => {
            Native::Action(MenuItem::with_id(action.id(), label, true, None))
        }
        Item::Check {
            label,
            checked,
            action,
        } => Native::Check(CheckMenuItem::with_id(
            action.id(),
            label,
            true,
            *checked,
            None,
        )),
        Item::Text(text) => Native::Text(MenuItem::new(text, false, None)),
        Item::Separator => Native::Separator(PredefinedMenuItem::separator()),
        Item::Submenu { id, label, items } => {
            let submenu = Submenu::with_id(id.as_str(), label, true);
            let mut lines = Vec::new();
            for item in items {
                let item = native(item);
                let _ = submenu.append(item.as_item());
                if let Native::Text(line) = item {
                    lines.push(line);
                }
            }
            Native::Submenu(submenu, lines)
        }
    }
}

/// `kv tray-notices`: kv.app's notification helper.
#[cfg(target_os = "macos")]
pub fn run_notices() -> io::Result<()> {
    notices::run_helper()
}

/// Makes kv.app and starts it as the notification helper. Without it the
/// tray still runs, and the daemon's plain notifications stand.
#[cfg(target_os = "macos")]
fn start_helper(
    paths: &Paths,
    actions: tokio::sync::mpsc::UnboundedSender<Action>,
) -> Option<notices::Helper> {
    let exe = match super::bundle::helper(paths) {
        Ok(exe) => exe?,
        Err(e) => {
            eprintln!("kv: cannot make kv.app ({e}); notifications will have no buttons");
            return None;
        }
    };
    notices::Helper::start(&exe, actions)
        .inspect_err(|e| {
            eprintln!("kv: cannot start kv.app ({e}); notifications will have no buttons");
        })
        .ok()
}

/// The real desktop: notifications, kv's window, the login item.
struct System {
    /// The windows' loop.
    ui: UnboundedSender<UiEvent>,
    /// kv.app, which posts notifications the user can answer.
    #[cfg(target_os = "macos")]
    notices: Option<notices::Helper>,
    /// What the window's Copy buttons copy through.
    #[cfg(windows)]
    clipboard: super::clipboard::Clipboard,
}

impl Desktop for System {
    fn notify(&self, text: &str) {
        notify::tray(text.to_owned());
    }

    fn show_window(&self, _tab: Tab) {
        let _ = self.ui.send(UiEvent::Open);
    }

    fn page(&self, message: ToPage) {
        let _ = self.ui.send(UiEvent::Page(Box::new(message)));
    }

    fn login_is_on(&self) -> bool {
        login::is_on()
    }

    fn set_login(&self, on: bool) -> io::Result<()> {
        login::set(on)
    }

    #[cfg(target_os = "macos")]
    fn can_notify(&self) -> bool {
        self.notices.as_ref().is_some_and(notices::Helper::allowed)
    }

    #[cfg(target_os = "macos")]
    fn post(&self, notice: &Notice) {
        if let Some(center) = &self.notices {
            center.post(notice);
        }
    }

    #[cfg(target_os = "macos")]
    fn withdraw(&self, keys: &[String]) {
        if let Some(center) = &self.notices {
            center.withdraw(keys);
        }
    }

    #[cfg(windows)]
    fn copy(&self, text: &kv_core::secret::SecretText) -> io::Result<()> {
        self.clipboard.copy(text.expose())
    }

    /// The window's loop copies, through GPUI, and clears it after a while.
    #[cfg(not(windows))]
    fn copy(&self, text: &kv_core::secret::SecretText) -> io::Result<()> {
        self.ui
            .send(UiEvent::Copy(text.clone()))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    #[cfg(windows)]
    fn clear_copied(&self) {
        self.clipboard.clear_now();
    }

    fn open_url(&self, url: &str) {
        open_in_browser(url);
    }
}

/// Opens `url`, an https address, in the default browser.
fn open_in_browser(url: &str) {
    use std::process::Command;
    #[cfg(target_os = "macos")]
    let child = Command::new("/usr/bin/open").arg(url).spawn();
    #[cfg(windows)]
    let child = Command::new("explorer").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let child = Command::new("xdg-open").arg(url).spawn();
    // Nobody waits for the browser, so reap it off to the side.
    if let Ok(mut child) = child {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

/// Started from the Run key at login, Windows gives kv a console window of
/// its own; the tray lets it go so that no empty window stays open. Started
/// from a terminal, kv shares that terminal's console and keeps it.
#[cfg(windows)]
fn leave_own_console() {
    use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};

    let mut ids = [0u32; 2];
    // SAFETY: `ids` has room for the 2 ids asked for.
    if unsafe { GetConsoleProcessList(ids.as_mut_ptr(), 2) } == 1 {
        // SAFETY: no arguments; kv has a console to free.
        unsafe { FreeConsole() };
    }
}
