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
                let tray = tray_icon::TrayIconBuilder::new()
                    .with_menu(Box::new(menu()))
                    .with_icon(icon())
                    .with_tooltip("kv spike")
                    .build();
                match &tray {
                    Ok(t) => println!("spike: tray-ready (main thread) rect={:?}", t.rect()),
                    Err(e) => println!("spike: tray-failed {e}"),
                }
                tray.ok()
            };

            let main = cx
                .open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                            None,
                            size(px(420.), px(220.)),
                            cx,
                        ))),
                        ..Default::default()
                    },
                    |window, cx| {
                        let pass = cx.new(|cx| InputState::new(window, cx).masked(true));
                        pass.update(cx, |state, cx| state.set_value("hunter2", window, cx));
                        let view = cx.new(|_| Unlock { pass });
                        cx.new(|cx| Root::new(view, window, cx))
                    },
                )
                .map(|_| "ok")
                .unwrap_or("failed");
            println!("spike: window-opened {main}");

            // The flyout: a pop-up under the icon, where the platform says
            // where the icon is.
            #[cfg(not(target_os = "linux"))]
            if let Some(rect) = tray.as_ref().and_then(|t| t.rect()) {
                let scale = 1.0f32;
                let origin = point(
                    px(rect.position.x as f32 / scale),
                    px((rect.position.y + rect.size.height as f64) as f32 / scale),
                );
                let popup = cx.open_window(
                    WindowOptions {
                        kind: WindowKind::PopUp,
                        focus: false,
                        window_bounds: Some(WindowBounds::Windowed(Bounds {
                            origin,
                            size: size(px(260.), px(160.)),
                        })),
                        ..Default::default()
                    },
                    |_, cx| cx.new(|_| FlyoutStub),
                );
                println!("spike: flyout-opened {} at {:?}", popup.is_ok(), origin);
            }

            #[cfg(target_os = "macos")]
            secure::check();

            cx.spawn(async move |cx| {
                let started = std::time::Instant::now();
                loop {
                    cx.background_executor().timer(Duration::from_millis(100)).await;
                    while let Ok(event) = rx.try_recv() {
                        println!("spike: {event}");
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

#[cfg(not(target_os = "linux"))]
struct FlyoutStub;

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
