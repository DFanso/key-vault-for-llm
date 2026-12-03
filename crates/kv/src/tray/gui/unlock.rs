//! The unlock screen (`tray-unlock.png`): kv's logo, the device button
//! (Touch ID, Windows Hello) when the vault has one, the passphrase field,
//! the reason the last try failed, and at the foot the appearance and Quit.
//!
//! The passphrase field is masked, with no way to show what is typed, and
//! copy and cut on it put nothing on the clipboard (gpui-component's masked
//! input). Enter or Unlock takes the passphrase as a `SecretText` and swaps
//! the field for a fresh one, so the text, and the field's undo history,
//! go at once. On macOS, Secure Event Input is on while the field has the
//! keyboard.
//!
//! The field has the cursor as the screen shows, and again when a device
//! prompt gives way to it. Esc closes the Quit confirmation if it is up,
//! else hides the window, as 1.9's did.

use gpui::{
    App, AppContext, Context, Entity, FocusHandle, FontWeight, InteractiveElement, IntoElement,
    KeyDownEvent, ParentElement, Render, SharedString, Styled, Subscription, Window, div, img, px,
};
use gpui_component::input::{Input, InputEvent, InputState};
use kv_core::secret::SecretText;

use super::icons::{KvIcon, LOGO};
use super::menu::Intent;
use super::secure_input;
use super::state::WindowState;
use super::theme::{self, size};
use super::widgets::{self, Button, Look, Segment, Size};
use super::{Hub, UiEvent, dialogs};
use crate::tray::window::Theme;
use tokio::sync::mpsc::UnboundedSender;

/// What the unlock screen shows, from the window's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// "Waiting for Touch ID…" while its prompt is up.
    pub waiting: Option<String>,
    /// "Unlock with Touch ID", when there is a device and no prompt up.
    pub device_button: Option<String>,
    /// Whether the passphrase field shows: not while a prompt is up.
    pub passphrase: bool,
    /// Why the last try failed.
    pub message: Option<String>,
}

pub fn look(state: &WindowState) -> Shown {
    let waiting = state.waiting_for_device && state.device.is_some();
    Shown {
        waiting: state
            .device
            .as_ref()
            .filter(|_| waiting)
            .map(|device| format!("Waiting for {device}…")),
        device_button: state
            .device
            .as_ref()
            .filter(|_| !waiting)
            .map(|device| format!("Unlock with {device}")),
        passphrase: !waiting,
        message: state.unlock_message.clone(),
    }
}

/// The unlock screen.
pub struct UnlockView {
    hub: Hub,
    events: UnboundedSender<UiEvent>,
    /// The screen's own focus, for Esc while the field does not have it
    /// (a device prompt is up).
    focus: FocusHandle,
    /// Whether the field has been given the cursor since it showed.
    placed: bool,
    pass: Entity<InputState>,
    /// Whether the field has the keyboard, and the window the focus.
    focused: bool,
    active: bool,
    /// Secure Event Input, held while both are true.
    secure: Option<secure_input::Guard>,
    field_events: Subscription,
    _activation: Subscription,
}

impl UnlockView {
    pub fn new(
        hub: Hub,
        events: UnboundedSender<UiEvent>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (pass, field_events) = Self::field(window, cx);
        let activation = cx.observe_window_activation(window, |this, window, _| {
            this.active = window.is_window_active();
            this.guard_keys();
        });
        Self {
            hub,
            events,
            focus: cx.focus_handle(),
            placed: false,
            pass,
            focused: false,
            active: window.is_window_active(),
            secure: None,
            field_events,
            _activation: activation,
        }
    }

    /// A new, empty passphrase field.
    fn field(window: &mut Window, cx: &mut Context<Self>) -> (Entity<InputState>, Subscription) {
        let pass = cx.new(|cx| InputState::new(window, cx).masked(true));
        let events =
            cx.subscribe_in(
                &pass,
                window,
                |this, _, event: &InputEvent, window, cx| match event {
                    InputEvent::PressEnter { .. } => this.submit(window, cx),
                    InputEvent::Focus => {
                        this.focused = true;
                        this.guard_keys();
                    }
                    InputEvent::Blur => {
                        this.focused = false;
                        this.guard_keys();
                    }
                    InputEvent::Change => {}
                },
            );
        (pass, events)
    }

    /// Secure Event Input on while the field has the keyboard in the
    /// window in front, off otherwise.
    fn guard_keys(&mut self) {
        let wanted = self.focused && self.active;
        if wanted && self.secure.is_none() {
            self.secure = Some(secure_input::Guard::take());
        } else if !wanted {
            self.secure = None;
        }
    }

    /// Enter, or Unlock: sends the passphrase, and the field starts over.
    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let typed = self.pass.read(cx).value();
        if typed.is_empty() {
            return;
        }
        let passphrase = SecretText::new(typed.as_ref());
        drop(typed);
        let (pass, events) = Self::field(window, cx);
        self.pass = pass;
        self.field_events = events;
        self.pass.update(cx, |field, cx| field.focus(window, cx));
        self.hub.act(cx, |state| state.unlock(passphrase));
        cx.notify();
    }
}

impl Drop for UnlockView {
    fn drop(&mut self) {
        // Whatever kept it on, the screen is gone.
        self.secure = None;
    }
}

impl Render for UnlockView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let shown = look(self.hub.read(cx));
        // The field takes the cursor when it shows, as the page's did.
        if shown.passphrase && !self.placed {
            self.placed = true;
            self.pass.update(cx, |field, cx| field.focus(window, cx));
        } else if !shown.passphrase {
            self.placed = false;
            if window.focused(cx).is_none() {
                window.focus(&self.focus, cx);
            }
        }
        let state = self.hub.read(cx);
        let confirm = state
            .confirm
            .clone()
            .map(|asked| dialogs::confirm(&self.hub, &asked, cx));
        let chosen = state.theme;
        let hub = self.hub.clone();

        let mut card = div()
            .w(px(380.0))
            .max_w_full()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(12.0))
            .pt(px(32.0))
            .px(px(30.0))
            .pb(px(26.0))
            .bg(p.glass)
            .border_1()
            .border_color(p.line)
            .rounded(px(24.0))
            .shadow(vec![p.shadow.box_shadow()])
            .child(img(LOGO).size(px(64.0)))
            .child(
                div()
                    .mt(px(6.0))
                    .text_size(size::H1)
                    .font_weight(FontWeight::BOLD)
                    .child("kv is locked"),
            )
            .child(
                div()
                    .text_color(p.muted)
                    .text_center()
                    .child("Unlock to answer agents' requests and manage your handles."),
            );
        if let Some(label) = shown.device_button.clone() {
            let hub = hub.clone();
            card = card
                .child(
                    Button::new("use-device", label)
                        .icon(KvIcon::Fingerprint)
                        .look(Look::Primary)
                        .size(Size::Wide)
                        .on_click(move |_, _, cx| hub.act(cx, WindowState::device_unlock))
                        .build(cx),
                )
                .child(widgets::or_divider("or use your passphrase", cx));
        }
        if let Some(waiting) = shown.waiting.clone() {
            card = card.child(widgets::waiting(waiting, cx));
        }
        if shown.passphrase {
            let this = cx.entity().downgrade();
            card = card.child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .mb(px(5.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_2)
                            .child("Passphrase"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(8.0))
                            .child(
                                Input::new(&self.pass)
                                    .flex_1()
                                    .rounded(size::PILL)
                                    .bg(p.surface_2)
                                    .border_color(p.line)
                                    .min_h(px(36.0))
                                    .px(px(14.0)),
                            )
                            .child(
                                Button::new("unlock", "Unlock")
                                    .look(Look::Primary)
                                    .on_click(move |_, window, cx| {
                                        let _ = this.update(cx, |view, cx| view.submit(window, cx));
                                    })
                                    .build(cx),
                            ),
                    ),
            );
        }
        if let Some(message) = shown.message.clone() {
            card = card.child(widgets::error_line(message, cx));
        }

        let (keys, events) = (self.hub.clone(), self.events.clone());
        div()
            .track_focus(&self.focus)
            .on_key_down(move |event: &KeyDownEvent, window, cx| {
                let keystroke = &event.keystroke;
                if keystroke.key != "escape" || keystroke.modifiers.modified() {
                    return;
                }
                if keys.read(cx).confirm.is_some() {
                    keys.act(cx, WindowState::cancel_confirm);
                } else {
                    let _ = events.send(UiEvent::Intent(Intent::HideWindow));
                }
                window.prevent_default();
                cx.stop_propagation();
            })
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .p(px(24.0))
            .bg(p.bg)
            .text_color(p.text)
            .text_size(size::TEXT)
            .child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(card),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(theme_choice(&hub, chosen, cx))
                    .child(
                        Button::new("quit", "Quit kv tray")
                            .icon(KvIcon::Power)
                            .look(Look::Ghost)
                            .on_click(move |_, _, cx| hub.act(cx, WindowState::ask_quit))
                            .build(cx),
                    ),
            )
            .children(confirm)
    }
}

/// System, Light and Dark, the chosen one raised.
pub fn theme_choice(hub: &Hub, chosen: Theme, cx: &App) -> gpui::Div {
    let choices: [(Theme, &str, KvIcon); 3] = [
        (Theme::System, "System", KvIcon::Monitor),
        (Theme::Light, "Light", KvIcon::Sun),
        (Theme::Dark, "Dark", KvIcon::Moon),
    ];
    widgets::segmented(
        choices
            .into_iter()
            .map(|(theme, label, icon)| {
                let hub = hub.clone();
                Segment {
                    id: SharedString::from(format!("theme-{label}")).into(),
                    label: label.into(),
                    icon: Some(icon),
                    checked: theme == chosen,
                    on_click: Box::new(move |_, _, cx| hub.act(cx, |state| state.set_theme(theme))),
                }
            })
            .collect(),
        true,
        cx,
    )
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::tray::window::ToPage;

    fn locked(device: Option<&str>, waiting: bool) -> WindowState {
        let mut state = WindowState::default();
        state.apply(
            ToPage::State {
                locked: true,
                device: device.map(str::to_owned),
                waiting_for_device: waiting,
                overview: None,
                login: false,
                theme: Theme::System,
                version: "2.0.0".into(),
                update: None,
            },
            Instant::now(),
        );
        state
    }

    #[test]
    fn without_a_device_only_the_passphrase_is_asked() {
        let shown = look(&locked(None, false));
        assert_eq!(shown.device_button, None);
        assert_eq!(shown.waiting, None);
        assert!(shown.passphrase);
    }

    #[test]
    fn a_device_is_offered_first_with_the_passphrase_below() {
        let shown = look(&locked(Some("Touch ID"), false));
        assert_eq!(shown.device_button.as_deref(), Some("Unlock with Touch ID"));
        assert!(shown.passphrase);
    }

    #[test]
    fn while_the_device_asks_the_screen_waits_for_it() {
        let shown = look(&locked(Some("Windows Hello"), true));
        assert_eq!(shown.waiting.as_deref(), Some("Waiting for Windows Hello…"));
        assert_eq!(shown.device_button, None);
        assert!(!shown.passphrase);
    }

    #[test]
    fn the_reason_the_last_try_failed_shows() {
        let mut state = locked(None, false);
        state.apply(
            ToPage::Message {
                text: "That passphrase is not right.".into(),
                request: None,
            },
            Instant::now(),
        );
        assert_eq!(
            look(&state).message.as_deref(),
            Some("That passphrase is not right.")
        );
    }

    #[test]
    fn the_device_button_and_the_passphrase_send_what_the_tray_expects() {
        let mut state = locked(Some("Touch ID"), false);
        state.device_unlock();
        state.unlock(SecretText::new("correct horse"));
        match state.take_outbox().as_slice() {
            [
                crate::tray::window::FromPage::DeviceUnlock,
                crate::tray::window::FromPage::Unlock { passphrase },
            ] => assert_eq!(passphrase.expose(), "correct horse"),
            other => panic!("{other:?}"),
        }
    }
}
