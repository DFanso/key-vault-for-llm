//! The dialogs over the full window: the frame they share (a dimmed
//! backdrop that takes the clicks, and a card), the confirmation that asks
//! before something cannot be undone (Remove), and the one that shows a
//! handle's value once the user has confirmed it is them.
//!
//! The value dialog asks with the device (Touch ID, Windows Hello) when
//! there is one, and with the passphrase otherwise or as well. The
//! passphrase field is masked and cannot be copied from, and it starts over
//! after each try. A value is drawn as plain text with its own Copy, which
//! goes through the tray (`FromPage::Copy`), so the clipboard is cleared
//! after a while. It goes when the dialog closes, after a minute, when the
//! window loses the focus or when kv locks (the state's doing).

use std::time::{Duration, Instant};

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, AppContext, Context, Div, Entity, FontWeight, InteractiveElement, IntoElement,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Subscription, Window,
    div, px,
};
use gpui_component::Icon;
use gpui_component::input::{Input, InputEvent, InputState};
use kv_core::secret::SecretText;

use super::Hub;
use super::icons::KvIcon;
use super::secure_input;
use super::state::{Confirm, Reveal, WindowState};
use super::theme::{self, size};
use super::widgets::{self, Button, Look, Size, Tone};

/// How long a Copy button says "Copied".
const COPIED_FOR: Duration = Duration::from_millis(1500);

/// The card a dialog's content sits in, `width` wide.
fn card(width: f32, cx: &App) -> Div {
    let p = theme::current(cx);
    div()
        .w(px(width))
        .max_w_full()
        .max_h_full()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .p(px(20.0))
        .rounded(px(18.0))
        .bg(p.surface)
        .border_1()
        .border_color(p.line_strong)
        .shadow(vec![p.shadow_lg.box_shadow()])
        .text_color(p.text)
        .text_size(size::TEXT)
}

/// What a dialog's × does.
pub type OnClose = Box<dyn Fn(&mut App) + 'static>;

/// A dialog's head: its title, and a close button when it has one.
pub fn head(title: impl Into<SharedString>, close: Option<OnClose>, cx: &App) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(size::H2)
                .font_weight(FontWeight::BOLD)
                .child(title.into()),
        )
        .when_some(close, |node, close| {
            node.child(widgets::icon_button(
                "dialog-x",
                KvIcon::X,
                "Cancel",
                cx,
                move |_, _, cx| close(cx),
            ))
        })
}

/// A dialog's buttons, at the right.
pub fn actions() -> Div {
    div()
        .flex()
        .flex_wrap()
        .justify_end()
        .items_center()
        .gap(px(8.0))
        .mt(px(4.0))
}

/// A dialog: `fill` fills its card, which sits on a dimmed backdrop over
/// the window that takes every click outside the card.
pub fn over(id: &'static str, width: f32, cx: &App, fill: impl FnOnce(Div) -> Div) -> AnyElement {
    div()
        .id(id)
        .occlude()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .flex()
        .items_center()
        .justify_center()
        .p(px(20.0))
        .bg(
            gpui::black().opacity(if std::ptr::eq(theme::current(cx), theme::palette(true)) {
                0.5
            } else {
                0.28
            }),
        )
        .child(fill(card(width, cx)))
        .into_any_element()
}

/// The confirmation: its question, Cancel, and its button in red.
pub fn confirm(hub: &Hub, confirm: &Confirm, cx: &App) -> AnyElement {
    let p = theme::current(cx);
    let (cancel, ok) = (hub.clone(), hub.clone());
    let text = confirm.text.clone();
    let title = confirm.title.clone();
    let label = confirm.label.clone();
    over("confirm", 400.0, cx, |card| {
        card.child(head(title, None, cx))
            .child(div().text_color(p.text_2).child(text))
            .child(
                actions()
                    .child(
                        Button::new("confirm-cancel", "Cancel")
                            .look(Look::Outline)
                            .on_click(move |_, _, cx| cancel.act(cx, WindowState::cancel_confirm))
                            .build(cx),
                    )
                    .child(
                        Button::new("confirm-ok", label)
                            .look(Look::DangerFill)
                            .on_click(move |_, _, cx| ok.act(cx, WindowState::confirmed))
                            .build(cx),
                    ),
            )
    })
}

/// What the value dialog shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevealShown {
    Asking {
        handle: String,
        text: String,
        /// "Waiting for Touch ID…".
        waiting: Option<String>,
        /// "Use Touch ID", offered beside the passphrase.
        device: Option<String>,
        message: Option<String>,
        /// A passphrase is on its way: Show waits.
        sent: bool,
    },
    Shown {
        handle: String,
        /// Each value's label; the values stay in the state.
        labels: Vec<String>,
        saves_file: bool,
        saved_to: Option<String>,
    },
}

pub fn reveal_look(state: &WindowState) -> Option<RevealShown> {
    Some(match state.reveal.as_ref()? {
        Reveal::Asking {
            handle,
            waiting,
            message,
            sent,
        } => RevealShown::Asking {
            handle: handle.clone(),
            text: match &state.device {
                Some(device) => format!(
                    "kv asks each time it shows a value. Confirm with {device}, or type your kv passphrase."
                ),
                None => "kv asks each time it shows a value. Type your kv passphrase.".into(),
            },
            waiting: state
                .device
                .as_ref()
                .filter(|_| *waiting)
                .map(|device| format!("Waiting for {device}…")),
            device: state
                .device
                .as_ref()
                .filter(|_| !*waiting)
                .map(|device| format!("Use {device}")),
            message: message.clone(),
            sent: *sent,
        },
        Reveal::Shown {
            handle,
            fields,
            saves_file,
            saved_to,
            ..
        } => RevealShown::Shown {
            handle: handle.clone(),
            labels: fields.iter().map(|f| f.label.clone()).collect(),
            saves_file: *saves_file,
            saved_to: saved_to.clone(),
        },
    })
}

/// The value dialog, while there is one.
pub struct RevealView {
    hub: Hub,
    pass: Entity<InputState>,
    field_events: Subscription,
    focused: bool,
    secure: Option<secure_input::Guard>,
    /// Which Copy was pressed last, and when: it says "Copied" a moment.
    copied: Option<(usize, Instant)>,
    /// The passphrase field has had the cursor put in it since it showed.
    placed: bool,
    /// Takes the keyboard once the value shows, whose passphrase field is
    /// gone, so Esc still reaches the frame.
    focus: gpui::FocusHandle,
    shown_focused: bool,
}

impl RevealView {
    pub fn new(hub: Hub, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (pass, field_events) = Self::field(window, cx);
        Self {
            hub,
            pass,
            field_events,
            focused: false,
            secure: None,
            copied: None,
            placed: false,
            focus: cx.focus_handle(),
            shown_focused: false,
        }
    }

    fn field(window: &mut Window, cx: &mut Context<Self>) -> (Entity<InputState>, Subscription) {
        let pass = cx.new(|cx| InputState::new(window, cx).masked(true));
        let events =
            cx.subscribe_in(
                &pass,
                window,
                |this, _, event: &InputEvent, window, cx| match event {
                    InputEvent::PressEnter { .. } => this.submit(window, cx),
                    InputEvent::Focus => this.guard(true),
                    InputEvent::Blur => this.guard(false),
                    InputEvent::Change => {}
                },
            );
        (pass, events)
    }

    fn guard(&mut self, focused: bool) {
        self.focused = focused;
        if focused && self.secure.is_none() {
            self.secure = Some(secure_input::Guard::take());
        } else if !focused {
            self.secure = None;
        }
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let typed = self.pass.read(cx).value();
        if typed.is_empty() {
            return;
        }
        let passphrase = SecretText::new(typed.as_ref());
        drop(typed);
        // The field, and what it remembers, go at once.
        let (pass, events) = Self::field(window, cx);
        self.pass = pass;
        self.field_events = events;
        self.secure = None;
        self.pass.update(cx, |field, cx| field.focus(window, cx));
        self.hub.act(cx, |s| s.reveal_with_passphrase(passphrase));
        cx.notify();
    }
}

impl Drop for RevealView {
    fn drop(&mut self) {
        self.secure = None;
    }
}

impl Render for RevealView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let Some(shown) = reveal_look(self.hub.read(cx)) else {
            return div().into_any_element();
        };
        // The passphrase field takes the cursor when it shows, as the
        // page's did; again after the device's prompt gives way to it.
        let asks_passphrase = matches!(&shown, RevealShown::Asking { waiting: None, .. });
        if asks_passphrase && !self.placed {
            self.placed = true;
            self.pass.update(cx, |field, cx| field.focus(window, cx));
        } else if !asks_passphrase {
            self.placed = false;
        }
        let showing = matches!(&shown, RevealShown::Shown { .. });
        if showing && !self.shown_focused {
            self.shown_focused = true;
            window.focus(&self.focus, cx);
        } else if !showing {
            self.shown_focused = false;
        }
        if self
            .copied
            .is_some_and(|(_, at)| at.elapsed() >= COPIED_FOR)
        {
            self.copied = None;
        }
        let close = {
            let hub = self.hub.clone();
            move |cx: &mut App| hub.act(cx, WindowState::close_reveal)
        };
        match shown {
            RevealShown::Asking {
                handle,
                text,
                waiting,
                device,
                message,
                sent,
            } => {
                let this = cx.entity().downgrade();
                over("reveal", 420.0, cx, |mut card| {
                    card = card
                        .child(head(handle, None, cx))
                        .child(div().text_color(p.muted).child(text));
                    if let Some(waiting) = waiting {
                        card = card.child(widgets::waiting(waiting, cx));
                    } else {
                        card = card.child(
                            div()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .mb(px(5.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(p.text_2)
                                        .child("kv passphrase"),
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
                                            Button::new("reveal-submit", "Show")
                                                .icon(KvIcon::Eye)
                                                .look(Look::Primary)
                                                .disabled(sent)
                                                .on_click(move |_, window, cx| {
                                                    let _ = this.update(cx, |view, cx| {
                                                        view.submit(window, cx)
                                                    });
                                                })
                                                .build(cx),
                                        ),
                                ),
                        );
                    }
                    if let Some(message) = message {
                        card = card.child(widgets::error_line(message, cx));
                    }
                    let mut buttons = actions();
                    if let Some(device) = device {
                        let hub = self.hub.clone();
                        buttons = buttons.child(
                            Button::new("reveal-device", device)
                                .icon(KvIcon::Fingerprint)
                                .look(Look::Outline)
                                .on_click(move |_, _, cx| {
                                    hub.act(cx, WindowState::reveal_with_device)
                                })
                                .build(cx),
                        );
                    }
                    buttons = buttons.child(
                        Button::new("reveal-cancel", "Cancel")
                            .look(Look::Outline)
                            .on_click(move |_, _, cx| close(cx))
                            .build(cx),
                    );
                    card.child(buttons)
                })
            }
            RevealShown::Shown {
                handle,
                labels,
                saves_file,
                saved_to,
            } => {
                let copied = self.copied.map(|(index, _)| index);
                let this = cx.entity().downgrade();
                let focus = self.focus.clone();
                // The focus holder covers the window, as the overlay in it does:
                // an absolute child takes its size from its parent.
                div()
                    .absolute()
                    .top_0()
                    .left_0()
                    .size_full()
                    .track_focus(&focus)
                    .child(over("reveal", 460.0, cx, |mut card| {
                    card = card.child(head(handle, None, cx)).child(
                        div()
                            .flex()
                            .items_start()
                            .gap(px(8.0))
                            .px(px(12.0))
                            .py(px(10.0))
                            .rounded(px(12.0))
                            .bg(Tone::Amber.colours(p).0)
                            .text_color(p.text)
                            .child(
                                Icon::new(KvIcon::TriangleAlert)
                                    .size(px(16.0))
                                    .text_color(p.amber),
                            )
                            .child(div().flex_1().min_w_0().child(
                                "Anyone who can see your screen can read these. They hide again after a minute.",
                            )),
                    );
                    let mut values = div()
                        .id("reveal-values")
                        .flex()
                        .flex_col()
                        .gap(px(10.0))
                        .max_h(px(300.0))
                        .overflow_y_scroll();
                    for (index, label) in labels.into_iter().enumerate() {
                        let value = value_of(self.hub.read(cx), index);
                        let hub = self.hub.clone();
                        let this = this.clone();
                        let copy_label = if copied == Some(index) {
                            "Copied"
                        } else {
                            "Copy"
                        };
                        values = values.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(5.0))
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(p.text_2)
                                        .child(label),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_start()
                                        .gap(px(8.0))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .px(px(12.0))
                                                .py(px(10.0))
                                                .rounded(px(12.0))
                                                .bg(p.surface_2)
                                                .font_family(theme::mono_family())
                                                .text_size(px(12.0))
                                                .child(value),
                                        )
                                        .child(
                                            Button::new(("copy", index), copy_label)
                                                .icon(KvIcon::Copy)
                                                .look(Look::Outline)
                                                .size(Size::Small)
                                                .on_click(move |_, _, cx| {
                                                    hub.act(cx, |s| s.copy_revealed(index));
                                                    let _ = this.update(cx, |view, cx| {
                                                        view.copied = Some((index, Instant::now()));
                                                        cx.notify();
                                                        // "Copied" goes back to Copy.
                                                        cx.spawn(async move |view, cx| {
                                                            cx.background_executor()
                                                                .timer(COPIED_FOR)
                                                                .await;
                                                            let _ = view
                                                                .update(cx, |_, cx| cx.notify());
                                                        })
                                                        .detach();
                                                    });
                                                })
                                                .build(cx),
                                        ),
                                ),
                        );
                    }
                    card = card.child(values);
                    if let Some(path) = &saved_to {
                        card =
                            card.child(div().text_color(p.muted).child(format!("Saved to {path}")));
                    }
                    let mut buttons = actions();
                    if saved_to.is_some() {
                        let hub = self.hub.clone();
                        buttons = buttons.child(
                            Button::new("reveal-show", "Show in folder")
                                .icon(KvIcon::Folder)
                                .look(Look::Outline)
                                .on_click(move |_, _, cx| hub.act(cx, WindowState::show_saved))
                                .build(cx),
                        );
                    }
                    if saves_file {
                        let hub = self.hub.clone();
                        buttons = buttons.child(
                            Button::new("reveal-save", "Save file")
                                .icon(KvIcon::Download)
                                .look(Look::Outline)
                                .on_click(move |_, _, cx| {
                                    hub.act(cx, WindowState::save_revealed_file)
                                })
                                .build(cx),
                        );
                    }
                    buttons = buttons.child(
                        Button::new("reveal-close", "Hide")
                            .icon(KvIcon::Eye)
                            .look(Look::Primary)
                            .on_click(move |_, _, cx| close(cx))
                            .build(cx),
                    );
                    card.child(buttons)
                }))
                .into_any_element()
            }
        }
    }
}

/// The value at `index` of the dialog on show, as text to draw.
fn value_of(state: &WindowState, index: usize) -> SharedString {
    match &state.reveal {
        Some(Reveal::Shown { fields, .. }) => fields
            .get(index)
            // GPUI draws text from its own string: the value lives there
            // while the dialog shows, as it lived in the page's DOM.
            .map(|f| SharedString::from(f.value.expose().to_owned()))
            .unwrap_or_default(),
        _ => SharedString::default(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use kv_core::proto::RevealedField;

    use super::*;
    use crate::tray::window::{FromPage, Theme, ToPage};

    fn unlocked(device: Option<&str>) -> WindowState {
        let mut s = WindowState::default();
        s.apply(
            ToPage::State {
                locked: false,
                device: device.map(str::to_owned),
                waiting_for_device: false,
                overview: None,
                login: false,
                theme: Theme::System,
                version: "2.0.0".into(),
                update: None,
            },
            Instant::now(),
        );
        s
    }

    #[test]
    fn remove_asks_first() {
        let mut s = unlocked(None);
        s.confirm_remove("aws");
        assert!(s.take_outbox().is_empty(), "nothing goes before the answer");
        let asked = s.confirm.clone().unwrap();
        assert_eq!(asked.title, "Remove aws?");
        assert_eq!(asked.label, "Remove");
        s.cancel_confirm();
        assert!(s.take_outbox().is_empty());
        s.confirm_remove("aws");
        s.confirmed();
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::Remove { name: "aws".into() }]
        );
    }

    #[test]
    fn showing_a_value_asks_the_device_first_then_the_passphrase() {
        let mut s = unlocked(Some("Touch ID"));
        s.ask_reveal("openrouter");
        match reveal_look(&s).unwrap() {
            RevealShown::Asking {
                waiting, device, ..
            } => {
                assert_eq!(waiting.as_deref(), Some("Waiting for Touch ID…"));
                assert_eq!(device, None);
            }
            other => panic!("{other:?}"),
        }
        s.apply(
            ToPage::RevealAsk {
                handle: "openrouter".into(),
                message: Some("Cancelled.".into()),
            },
            Instant::now(),
        );
        match reveal_look(&s).unwrap() {
            RevealShown::Asking {
                waiting,
                device,
                message,
                ..
            } => {
                assert_eq!(waiting, None);
                assert_eq!(device.as_deref(), Some("Use Touch ID"));
                assert_eq!(message.as_deref(), Some("Cancelled."));
            }
            other => panic!("{other:?}"),
        }
        s.apply(
            ToPage::HandleRevealed {
                handle: "openrouter".into(),
                fields: vec![RevealedField {
                    label: "Token".into(),
                    value: SecretText::new("sk-or-1"),
                }],
            },
            Instant::now(),
        );
        assert_eq!(
            reveal_look(&s),
            Some(RevealShown::Shown {
                handle: "openrouter".into(),
                labels: vec!["Token".into()],
                saves_file: false,
                saved_to: None,
            })
        );
        assert_eq!(value_of(&s, 0).as_ref(), "sk-or-1");
    }

    #[test]
    fn copy_goes_through_the_tray() {
        let mut s = unlocked(None);
        s.apply(
            ToPage::HandleRevealed {
                handle: "x".into(),
                fields: Vec::new(),
            },
            Instant::now(),
        );
        s.ask_reveal("openrouter");
        s.apply(
            ToPage::HandleRevealed {
                handle: "openrouter".into(),
                fields: vec![RevealedField {
                    label: "Token".into(),
                    value: SecretText::new("sk-or-1"),
                }],
            },
            Instant::now(),
        );
        s.take_outbox();
        s.copy_revealed(0);
        s.copy_revealed(9);
        match s.take_outbox().as_slice() {
            [FromPage::Copy { text }] => assert_eq!(text.expose(), "sk-or-1"),
            other => panic!("{other:?}"),
        }
    }
}
