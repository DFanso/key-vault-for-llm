//! Spike: GPUI (gpui-kit) and tray-icon in one process, a flyout placed
//! from the tray icon's rectangle, and a masked passphrase field. Prints
//! what it finds as `spike: ...` lines; quits after SPIKE_SECONDS.

use std::sync::mpsc;
use std::time::Duration;

use gpui::*;
use gpui_component::input::{Input, InputState};
use gpui_component::{Root, button::Button};

struct Unlock {
    pass: Entity<InputState>,
}

impl Render for Unlock {
    fn render(&mut self, _w: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .p_4()
            .gap_2()
            .flex()
            .flex_col()
            .bg(rgb(0xe9edf3))
            .text_color(rgb(0x14181f))
            .child("kv is locked")
            .child(Input::new(&self.pass))
            .child(Button::new("unlock").label("Unlock"))
    }
}

fn icon() -> tray_icon::Icon {
    let mut rgba = Vec::with_capacity(32 * 32 * 4);
    for i in 0..32 * 32 {
        let on = (i % 32) > 8 && (i % 32) < 24 && (i / 32) > 8 && (i / 32) < 24;
        rgba.extend_from_slice(if on { &[0x1f, 0x4f, 0xb8, 0xff] } else { &[0, 0, 0, 0] });
    }
    tray_icon::Icon::from_rgba(rgba, 32, 32).unwrap()
}

fn menu() -> tray_icon::menu::Menu {
    let menu = tray_icon::menu::Menu::new();
    menu.append(&tray_icon::menu::MenuItem::with_id("open", "Open kv…", true, None))
        .unwrap();
    menu.append(&tray_icon::menu::MenuItem::with_id("quit", "Quit", true, None))
        .unwrap();
    menu
}

#[cfg(target_os = "macos")]
mod secure {
    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn EnableSecureEventInput() -> i32;
        fn DisableSecureEventInput() -> i32;
        fn IsSecureEventInputEnabled() -> u8;
    }
    pub fn check() {
        unsafe {
            let enabled = EnableSecureEventInput();
            println!("spike: secure-input enable={enabled} on={}", IsSecureEventInputEnabled());
            DisableSecureEventInput();
            println!("spike: secure-input after-disable on={}", IsSecureEventInputEnabled());
        }
    }
}

/// Linux: the tray icon on a GTK thread of its own.
#[cfg(target_os = "linux")]
fn linux_tray(events: mpsc::Sender<String>) {
    std::thread::spawn(move || {
        if let Err(e) = gtk::init() {
            let _ = events.send(format!("tray-failed {e}"));
            return;
        }
        let tray = tray_icon::TrayIconBuilder::new()
            .with_menu(Box::new(menu()))
            .with_icon(icon())
            .with_tooltip("kv spike")
            .build();
        match &tray {
            Ok(_) => {
                let _ = events.send("tray-ready (gtk thread)".into());
            }
            Err(e) => {
                let _ = events.send(format!("tray-failed {e}"));
                return;
            }
        }
        gtk::main();
    });
}

fn main() {
    // Stand-ins for kv's commands that never open a window (`kv --version`,
    // `kv daemon`, `kv mcp`): they show whether a binary that links the
    // GUI libraries starts at all where those libraries are missing.
    match std::env::args().nth(1).as_deref() {
        Some("--version") => {
            println!("gpui-window-spike 0.0.0");
            return;
        }
        Some(cmd @ ("daemon" | "mcp")) => {
            println!("spike: {cmd} would run here, without touching the GUI");
            return;
        }
        _ => {}
    }
    #[cfg(target_os = "linux")]
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        eprintln!("spike: no desktop session (neither DISPLAY nor WAYLAND_DISPLAY)");
        std::process::exit(2);
    }
    let seconds: u64 = std::env::var("SPIKE_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(8);
    let (tx, rx) = mpsc::channel::<String>();
    let menu_tx = tx.clone();
    tray_icon::menu::MenuEvent::set_event_handler(Some(move |e: tray_icon::menu::MenuEvent| {
        let _ = menu_tx.send(format!("menu {}", e.id.0));
    }));
    let click_tx = tx.clone();
    tray_icon::TrayIconEvent::set_event_handler(Some(move |e: tray_icon::TrayIconEvent| {
        let _ = click_tx.send(format!("tray-event {e:?}"));
        // A left click, as it ends: where kv opens its flyout.
        if let tray_icon::TrayIconEvent::Click {
            button: tray_icon::MouseButton::Left,
            button_state: tray_icon::MouseButtonState::Up,
            ..
        } = e
        {
            let _ = click_tx.send("click".into());
        }
    }));
    #[cfg(target_os = "linux")]
    linux_tray(tx.clone());

    gpui_platform::application()
        .with_quit_mode(QuitMode::Explicit)
        .run(move |cx: &mut App| {
            #[cfg(target_os = "macos")]
            cx.set_activation_policy(ActivationPolicy::Accessory);
            gpui_component::init(cx);

            // macOS and Windows: the icon on GPUI's main thread.
            #[cfg(not(target_os = "linux"))]
            let tray = {
                // As kv 1.9: a left click opens the flyout, the menu is on
                // the right button. With the menu on the left button too,
                // its tracking loop swallows the button's Up.
                let tray = tray_icon::TrayIconBuilder::new()
                    .with_menu(Box::new(menu()))
                    .with_menu_on_left_click(false)
                    .with_icon(icon())
                    .with_tooltip("kv spike")
                    .build();
                match &tray {
                    Ok(t) => println!("spike: tray-ready (main thread) rect-at-build={:?}", t.rect()),
                    Err(e) => println!("spike: tray-failed {e}"),
                }
                // Kept for the life of the app: dropping a TrayIcon removes
                // its status item. (The first spike dropped it when this
                // callback returned, so the icon never stayed on screen.)
                std::rc::Rc::new(tray.ok())
            };

            let main_window: MainSlot = std::rc::Rc::new(std::cell::RefCell::new(None));
            open_main(&main_window, cx);

            // The flyout: a pop-up beside the icon, opened a few seconds in so
            // the first screenshot shows the main window alone.
            #[cfg(not(target_os = "linux"))]
            {
                let display = cx.primary_display().map(|d| d.bounds());
                println!("spike: primary-display {display:?}");
                // The icon's place is read when the flyout opens: right after
                // it is built, macOS has not laid it out yet.
                let tray = tray.clone();
                cx.spawn(async move |cx| {
                    cx.background_executor().timer(Duration::from_secs(4)).await;
                    let icon_rect = tray.as_ref().as_ref().and_then(|t| t.rect());
                    println!("spike: tray rect-at-4s={icon_rect:?}");
                    // macOS opens its flyout on a click instead, from the
                    // pointer (see open_flyout_mac), as kv 1.9 does.
                    #[cfg(not(target_os = "macos"))]
                    let _ = cx.update(|cx| open_flyout(icon_rect, cx));
                })
                .detach();
            }

            #[cfg(target_os = "macos")]
            secure::check();

            cx.spawn(async move |cx| {
                // Holds the icon until the app quits.
                #[cfg(not(target_os = "linux"))]
                let _tray = tray;
                let started = std::time::Instant::now();
                loop {
                    cx.background_executor().timer(Duration::from_millis(100)).await;
                    while let Ok(event) = rx.try_recv() {
                        if !event.starts_with("tray-event Move")
                            && !event.starts_with("tray-event Enter")
                            && !event.starts_with("tray-event Leave")
                        {
                            println!("spike: {event}");
                        }
                        match event.as_str() {
                            #[cfg(target_os = "macos")]
                            "click" => {
                                let _ = cx.update(|cx| open_flyout_mac(cx));
                            }
                            // "Open kv…": raise the window, or open it again
                            // if it was closed.
                            "menu open" => {
                                let slot = main_window.clone();
                                let _ = cx.update(|cx| open_main(&slot, cx));
                            }
                            "menu quit" => {
                                let _ = cx.update(|cx| cx.quit());
                            }
                            _ => {}
                        }
                    }
                    if started.elapsed() >= Duration::from_secs(seconds) {
                        println!("spike: quitting after {seconds}s");
                        let _ = cx.update(|cx| cx.quit());
                        break;
                    }
                }
            })
            .detach();
        });
}

type MainSlot = std::rc::Rc<std::cell::RefCell<Option<WindowHandle<Root>>>>;

/// Brings kv's main window to the front, opening it if there is none: it
/// was never opened, or the user closed it, which ends its handle. kv runs
/// as an accessory app on macOS, so the app is activated first, or its
/// window would open behind the one in front.
fn open_main(slot: &MainSlot, cx: &mut App) {
    cx.activate(true);
    let existing = *slot.borrow();
    if let Some(handle) = existing
        && handle
            .update(cx, |_, window, _| window.activate_window())
            .is_ok()
    {
        println!("spike: main window raised");
        return;
    }
    let opened = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                None,
                size(px(420.), px(220.)),
                cx,
            ))),
            app_id: Some("kv".into()),
            focus: true,
            ..Default::default()
        },
        |window, cx| {
            let pass = cx.new(|cx| InputState::new(window, cx).masked(true));
            pass.update(cx, |state, cx| state.set_value("hunter2", window, cx));
            let view = cx.new(|_| Unlock { pass });
            cx.new(|cx| Root::new(view, window, cx))
        },
    );
    match opened {
        Ok(handle) => {
            let bounds = handle.update(cx, |_, window, _| {
                window.activate_window();
                window.bounds()
            });
            println!("spike: window-opened ok {bounds:?}");
            *slot.borrow_mut() = Some(handle);
        }
        Err(e) => println!("spike: window-failed {e}"),
    }
}

#[cfg(not(target_os = "linux"))]
struct FlyoutStub;

/// macOS: kv 1.9's placement (`webview::place_on_mac`). tray-icon's rect
/// comes in a mix of scales, so the flyout goes where the pointer is at
/// the click: centred on it, under the menu bar of the screen it is on,
/// kept inside that screen's visible area. macOS counts in points from the
/// bottom left of the main screen; GPUI from the top left.
#[cfg(target_os = "macos")]
fn open_flyout_mac(cx: &mut App) {
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSEvent, NSScreen};

    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let at = NSEvent::mouseLocation();
    let screens = NSScreen::screens(mtm);
    let on = |screen: &NSScreen| {
        let f = screen.frame();
        (f.origin.x..=f.origin.x + f.size.width).contains(&at.x)
            && (f.origin.y..=f.origin.y + f.size.height).contains(&at.y)
    };
    let Some(screen) = screens.iter().find(|s| on(s)).or_else(|| NSScreen::mainScreen(mtm)) else {
        return;
    };
    let Some(main) = screens.iter().next() else {
        return;
    };
    let area = screen.visibleFrame();
    let (w, h, gap) = (260.0f64, 160.0f64, 4.0f64);
    let left = (at.x - w / 2.0).clamp(
        area.origin.x + gap,
        (area.origin.x + area.size.width - w - gap).max(area.origin.x + gap),
    );
    let top = area.origin.y + area.size.height - gap;
    let from_top = main.frame().size.height - top;
    let origin = point(px(left as f32), px(from_top as f32));
    println!("spike: click at {at:?} -> flyout at {origin:?}");
    cx.activate(true);
    let popup = cx.open_window(
        WindowOptions {
            kind: WindowKind::PopUp,
            titlebar: None,
            focus: true,
            is_movable: false,
            is_resizable: false,
            window_bounds: Some(WindowBounds::Windowed(Bounds {
                origin,
                size: size(px(w as f32), px(h as f32)),
            })),
            ..Default::default()
        },
        |_, cx| cx.new(|_| FlyoutStub),
    );
    match popup {
        Ok(handle) => {
            let got = handle.update(cx, |_, window, _| window.bounds()).ok();
            println!("spike: flyout-opened (click) got {got:?}");
        }
        Err(e) => println!("spike: flyout-failed {e}"),
    }
}

/// Opens the flyout next to the icon: below it when the icon is in the top
/// half of the screen (macOS menu bar), above it otherwise (Windows
/// taskbar). The icon's rectangle is in physical pixels; GPUI wants
/// logical ones.
#[cfg(not(target_os = "linux"))]
fn open_flyout(icon: Option<tray_icon::Rect>, cx: &mut App) {
    let display = cx.primary_display().map(|d| d.bounds());
    let (w, h) = (px(260.), px(160.));
    let origin = match (icon, display) {
        (Some(rect), Some(screen)) => {
            // Scale from physical to logical with the main window's factor.
            let scale = cx
                .windows()
                .first()
                .and_then(|w| w.update(cx, |_, window, _| window.scale_factor()).ok())
                .unwrap_or(1.0);
            let x = px(rect.position.x as f32 / scale);
            let top = px(rect.position.y as f32 / scale);
            let bottom = px((rect.position.y + rect.size.height as f64) as f32 / scale);
            let y = if top < screen.size.height / 2. { bottom } else { top - h };
            println!("spike: icon logical x={x:?} top={top:?} bottom={bottom:?} scale={scale}");
            let max_x = screen.size.width - w;
            point(if x > max_x { max_x } else { x }, y)
        }
        _ => point(px(100.), px(100.)),
    };
    let popup = cx.open_window(
        WindowOptions {
            kind: WindowKind::PopUp,
            titlebar: None,
            focus: true,
            is_movable: false,
            is_resizable: false,
            window_bounds: Some(WindowBounds::Windowed(Bounds { origin, size: size(w, h) })),
            ..Default::default()
        },
        |_, cx| cx.new(|_| FlyoutStub),
    );
    match popup {
        Ok(handle) => {
            let got = handle.update(cx, |_, window, _| window.bounds()).ok();
            println!("spike: flyout-opened asked {origin:?} {w:?}x{h:?} got {got:?}");
        }
        Err(e) => println!("spike: flyout-failed {e}"),
    }
}

#[cfg(not(target_os = "linux"))]
impl Render for FlyoutStub {
    fn render(&mut self, _w: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .p_3()
            .bg(rgb(0xfbfcfe))
            .text_color(rgb(0x14181f))
            .child("flyout")
    }
}
