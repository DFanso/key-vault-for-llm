//! Shares (`tray-shares.png`): passing a secret to or from someone else's
//! kv. The three ways in (request, send, receive) as tiles; the requests
//! still waiting for a share, each with its code and safety code; and what
//! was received and sent, by kind, with View or Save for what can still be
//! shown and Forget for any record.
//!
//! The share dialog covers the three: a request makes a code, a send seals
//! a handle to a pasted code, a receive opens a pasted share (or a
//! `.kvshare` file) and saves it. Each ends on its result: the code or
//! sealed share to pass on, with Copy, and the safety code to compare.
//! What others wrote (notes, names) is drawn as plain text.

use std::path::PathBuf;
use std::time::Instant;

use gpui::prelude::FluentBuilder;
use gpui::{
    App, AppContext, AsyncApp, Context, Entity, FontWeight, HighlightStyle, InteractiveElement,
    IntoElement, ParentElement, PathPromptOptions, Render, SharedString,
    StatefulInteractiveElement, Styled, StyledText, Window, div, px,
};
use gpui_component::Icon;
use gpui_component::input::{Input, InputEvent, InputState};
use kv_core::policy::Mode;
use kv_core::secret::SecretKind;

use super::Hub;
use super::dialogs;
use super::handles::{self, KIND_TABS, count_kinds, kind_name};
use super::home;
use super::icons::KvIcon;
use super::import::tick;
use super::state::{ShareStep, WindowState};
use super::theme::{self, size};
use super::widgets::{self, Button, Look, Size, Tone};
use crate::daemon::printable;
use crate::tray::window::FromPage;

/// The largest `.kvshare` file read, as the page's limit.
pub const SHARE_FILE_MAX: u64 = 3 * 1024 * 1024;

/// What each step of the dialog says (the page's `SHARE_STEPS`).
pub struct StepText {
    pub title: &'static str,
    pub about: &'static str,
    pub submit: &'static str,
    /// The pasted code's label and placeholder.
    pub code: Option<(&'static str, &'static str)>,
    pub note: Option<(&'static str, &'static str)>,
    pub name: Option<(&'static str, &'static str)>,
}

pub fn step_text(step: ShareStep) -> StepText {
    match step {
        ShareStep::Request => StepText {
            title: "Request a secret",
            about: "kv makes a code for you to send to the person who has the secret. It holds only a public key, so any chat can carry it.",
            submit: "Make code",
            code: None,
            note: Some(("What you need", "Optional, e.g. the staging DB URL")),
            name: None,
        },
        ShareStep::Send => StepText {
            title: "Send a secret",
            about: "Paste the request code they sent you and pick a handle. kv seals its value so that only the vault that made the code can open it.",
            submit: "Seal",
            code: Some(("Their request code", "kv-request:v1:…")),
            note: Some(("Note", "Optional; they see it with the share")),
            name: Some((
                "Name to suggest",
                "Optional; blank uses the handle's own name",
            )),
        },
        ShareStep::Receive => StepText {
            title: "Receive a share",
            about: "Paste the share they sent back. kv opens it with the key of your open request and saves it as a new handle in ask mode.",
            submit: "Save",
            code: Some(("Their share", "kv-share:v1:…")),
            note: None,
            name: Some(("Save as", "Optional; blank uses the name they suggested")),
        },
    }
}

/// What the dialog's fields hold when Seal, Make code or Save is pressed.
#[derive(Clone, Debug, Default)]
pub struct Typed {
    pub code: String,
    /// A chosen `.kvshare` file's text, used instead of `code`.
    pub file: Option<String>,
    pub handle: String,
    pub name: String,
    pub note: String,
    pub from: String,
}

/// The message the step sends.
pub fn message(step: ShareStep, typed: Typed) -> FromPage {
    match step {
        ShareStep::Request => FromPage::RequestShare {
            note: typed.note,
            from: typed.from,
        },
        ShareStep::Send => FromPage::SendShare {
            request: typed.code,
            handle: typed.handle,
            name: typed.name,
            from: typed.from,
            note: typed.note,
        },
        ShareStep::Receive => FromPage::ReceiveShare {
            share: typed.file.unwrap_or(typed.code),
            name: typed.name,
        },
    }
}

/// The handles that can be sent, and the first to offer: none set to deny.
pub fn sendable(state: &WindowState) -> Vec<(String, SecretKind, bool)> {
    state
        .overview
        .iter()
        .flat_map(|o| o.handles.iter())
        .map(|h| (h.name.clone(), h.kind, h.mode != Mode::Deny))
        .collect()
}

/// "4 min ago", from a Unix time.
fn ago(secs: u64) -> String {
    super::text::ago(secs, home::unix_now())
}

/// A Unix time as the user's local date and time, as 1.9's page showed it
/// (`toLocaleString`): "2026-12-09 11:00".
pub fn when(secs: u64) -> String {
    when_in(secs, &chrono::Local)
}

/// `when` in the time zone `zone`.
pub fn when_in<Z: chrono::TimeZone>(secs: u64, zone: &Z) -> String
where
    Z::Offset: std::fmt::Display,
{
    let secs = i64::try_from(secs).unwrap_or(i64::MAX);
    zone.timestamp_opt(secs, 0)
        .single()
        .map_or_else(String::new, |at| at.format("%Y-%m-%d %H:%M").to_string())
}

/// The Shares screen: it keeps the kind picked for the records.
pub struct SharesView {
    hub: Hub,
    kind: Option<SecretKind>,
}

impl SharesView {
    pub fn new(hub: Hub) -> Self {
        Self { hub, kind: None }
    }
}

impl Render for SharesView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let state = self.hub.read(cx);
        let Some(overview) = state.overview.clone().filter(|_| !state.locked) else {
            return div().into_any_element();
        };
        let shares = overview.shares;
        let names: Vec<String> = overview.handles.iter().map(|h| h.name.clone()).collect();
        let this = cx.entity().downgrade();

        let tile = |id: &'static str,
                    icon: KvIcon,
                    tone: Tone,
                    title: &'static str,
                    text: &'static str,
                    step: ShareStep| {
            let hub = self.hub.clone();
            let (bg, fg, _) = tone.colours(p);
            let edge = p.line_strong.hsla();
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .p(px(14.0))
                .rounded(size::RADIUS)
                .bg(p.glass)
                .border_1()
                .border_color(p.line)
                .shadow(vec![p.shadow.box_shadow()])
                .cursor_pointer()
                .hover(move |s| s.border_color(edge))
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .child(
                            div()
                                .size(px(34.0))
                                .rounded(px(11.0))
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(bg)
                                .text_color(fg)
                                .child(Icon::new(icon).size(px(18.0))),
                        )
                        .child(
                            Icon::new(KvIcon::ArrowUpRight)
                                .size(px(16.0))
                                .text_color(p.muted),
                        ),
                )
                .child(div().mt(px(6.0)).font_weight(FontWeight::BOLD).child(title))
                .child(div().text_size(size::SMALL).text_color(p.muted).child(text))
                .on_click(move |_, _, cx| hub.act(cx, |s| s.open_share(step)))
        };

        let mut screen = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(div().text_color(p.text_2).child(
                "Pass a secret to or from someone else's kv. It travels sealed to the receiver's vault, so any chat can carry it. Shares that agents send wait for you on Approvals.",
            ))
            .child(
                div()
                    .flex()
                    .gap(px(12.0))
                    .child(tile("share-request", KvIcon::Inbox, Tone::Accent, "Request a secret", "Get a code to send to whoever has it.", ShareStep::Request))
                    .child(tile("share-send", KvIcon::Send, Tone::Teal, "Send a secret", "Seal a handle to the code they sent you.", ShareStep::Send))
                    .child(tile("share-receive", KvIcon::Download, Tone::Amber, "Receive a share", "Save what came back as a new handle.", ShareStep::Receive)),
            )
            .child(
                div()
                    .mt(px(4.0))
                    .text_size(size::H3)
                    .font_weight(FontWeight::BOLD)
                    .child("Waiting for a share"),
            );

        if shares.requests.is_empty() {
            screen = screen.child(
                div()
                    .text_size(size::SMALL)
                    .text_color(p.muted)
                    .child("No open requests. Request a secret to start one."),
            );
        }
        for (index, request) in shares.requests.iter().enumerate() {
            let status = if request.expired {
                format!("Expired {}", when(request.expires_at))
            } else {
                format!(
                    "Opened {} · open until {}",
                    ago(request.created_at),
                    when(request.expires_at)
                )
            };
            let note = printable(&request.note, 300);
            let (forget, copy) = (self.hub.clone(), self.hub.clone());
            let (id, code, safety) = (
                request.id.clone(),
                request.code.clone(),
                request.safety_code.clone(),
            );
            let mut buttons = div().flex().justify_end().gap(px(8.0)).child(
                Button::new(
                    ("share-forget", index),
                    if request.expired {
                        "Remove"
                    } else {
                        "Cancel request"
                    },
                )
                .look(Look::Danger)
                .on_click(move |_, _, cx| {
                    let text = format!(
                        "Cancel request {safety}? A share sealed to it can no longer be opened."
                    );
                    forget.act(cx, |s| {
                        s.confirm_forget(&id, "Cancel request?".into(), text, "Cancel request")
                    })
                })
                .build(cx),
            );
            if !request.expired {
                let code = code.clone();
                let button = format!("share-code-{index}");
                let says = self
                    .hub
                    .read(cx)
                    .copy_says(&button, "Copy code", Instant::now());
                buttons = buttons.child(
                    Button::new(("share-copy-code", index), says)
                        .icon(KvIcon::Copy)
                        .look(Look::Primary)
                        .on_click(move |_, _, cx| copy.act(cx, |s| s.copy_text(&button, &code)))
                        .build(cx),
                );
            }
            screen = screen.child(
                home::panel(cx)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.0))
                            .child(widgets::stat_icon(KvIcon::Inbox, Tone::Accent, cx))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(div().font_weight(FontWeight::BOLD).child(
                                        if note.is_empty() {
                                            "A secret you asked for".to_owned()
                                        } else {
                                            note
                                        },
                                    ))
                                    .child(
                                        div()
                                            .text_size(size::SMALL)
                                            .text_color(p.muted)
                                            .child(status),
                                    ),
                            )
                            .child(widgets::chip(
                                request.safety_code.clone(),
                                if request.expired {
                                    Tone::Grey
                                } else {
                                    Tone::Amber
                                },
                                Some(KvIcon::ShieldCheck),
                                cx,
                            )),
                    )
                    .when(!request.expired, |card| {
                        card.child(code_box(("request-code", index), code, cx))
                    })
                    .child(buttons),
            );
        }

        // The records, by kind.
        let logged = shares
            .received
            .iter()
            .map(|r| r.kind)
            .chain(shares.sent.iter().map(|s| s.kind));
        let any = logged.clone().next().is_some();
        if any {
            let pick = this.clone();
            screen = screen.child(handles::kind_tabs(
                "share-kind",
                &count_kinds(logged),
                self.kind,
                move |kind, cx| {
                    let _ = pick.update(cx, |view, cx| {
                        view.kind = kind;
                        cx.notify();
                    });
                },
                cx,
            ));
        }
        let of_kind = |kind: SecretKind| self.kind.is_none_or(|k| k == kind);
        let kind_word = KIND_TABS
            .iter()
            .find(|(k, _)| *k == self.kind && k.is_some())
            .map_or(String::new(), |(_, label)| format!(" {label}"));

        let mut received = records_panel(KvIcon::Download, "Received", cx);
        let shown: Vec<_> = shares
            .received
            .iter()
            .rev()
            .filter(|r| of_kind(r.kind))
            .collect();
        if shown.is_empty() {
            received = received.child(empty_line(
                if shares.received.is_empty() {
                    "Nothing received yet.".to_owned()
                } else {
                    format!("No{kind_word} shares received.")
                },
                cx,
            ));
        }
        for (index, r) in shown.into_iter().enumerate() {
            let state_chip = if !names.contains(&r.handle) {
                Some(widgets::chip("Handle removed", Tone::Grey, None, cx))
            } else if !r.viewable {
                Some(widgets::chip("Value changed", Tone::Amber, None, cx))
            } else {
                None
            };
            let mut actions = div().flex().items_center().gap(px(2.0));
            if r.viewable {
                let hub = self.hub.clone();
                let handle = r.handle.clone();
                let (icon, label) = if r.kind == SecretKind::File {
                    (KvIcon::Download, format!("Save {} as a file", r.handle))
                } else {
                    (KvIcon::Eye, format!("View {}", r.handle))
                };
                actions = actions.child(widgets::icon_button(
                    ("recv-view", index),
                    icon,
                    label,
                    cx,
                    move |_, _, cx| hub.act(cx, |s| s.reveal_received(&handle)),
                ));
            }
            actions = actions.child(forget_button(
                &self.hub,
                ("recv-forget", index),
                &r.id,
                format!("the record of {}", r.handle),
                cx,
            ));
            received = received.child(record_row(
                index,
                KvIcon::Download,
                Tone::Amber,
                &r.handle,
                r.kind,
                state_chip,
                format!("from {} · {}", or_not_given(&r.from), ago(r.received_at)),
                &r.note,
                &r.safety_code,
                actions,
                cx,
            ));
        }

        let mut sent = records_panel(KvIcon::Send, "Sent", cx);
        let shown: Vec<_> = shares
            .sent
            .iter()
            .rev()
            .filter(|s| of_kind(s.kind))
            .collect();
        if shown.is_empty() {
            sent = sent.child(empty_line(
                if shares.sent.is_empty() {
                    "Nothing sent yet.".to_owned()
                } else {
                    format!("No{kind_word} shares sent.")
                },
                cx,
            ));
        }
        for (index, s) in shown.into_iter().enumerate() {
            let actions = div().child(forget_button(
                &self.hub,
                ("sent-forget", index),
                &s.id,
                format!("the record of sending {}", s.handle),
                cx,
            ));
            sent = sent.child(record_row(
                index,
                KvIcon::Send,
                Tone::Teal,
                &s.handle,
                s.kind,
                None,
                format!("to {} · {}", or_not_given(&s.to), ago(s.sent_at)),
                &s.note,
                &s.safety_code,
                actions,
                cx,
            ));
        }

        screen
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(16.0))
                    .child(received.flex_1().min_w_0())
                    .child(sent.flex_1().min_w_0()),
            )
            .into_any_element()
    }
}

fn or_not_given(who: &str) -> String {
    let who = printable(who, 80);
    if who.is_empty() {
        "not given".into()
    } else {
        who
    }
}

fn empty_line(text: String, cx: &App) -> gpui::Div {
    div()
        .text_size(size::SMALL)
        .text_color(theme::current(cx).muted)
        .child(text)
}

fn records_panel(icon: KvIcon, title: &'static str, cx: &App) -> gpui::Div {
    home::panel(cx).flex().flex_col().child(
        div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .mb(px(8.0))
            .text_size(size::H2)
            .font_weight(FontWeight::SEMIBOLD)
            .child(Icon::new(icon).size(px(18.0)))
            .child(title),
    )
}

fn forget_button(
    hub: &Hub,
    id: (&'static str, usize),
    record: &str,
    what: String,
    cx: &App,
) -> impl IntoElement {
    let hub = hub.clone();
    let record = record.to_owned();
    widgets::icon_button(
        id,
        KvIcon::Trash2,
        format!("Forget {what}"),
        cx,
        move |_, _, cx| {
            let text = format!("Forget {what}? This only clears the record.");
            hub.act(cx, |s| {
                s.confirm_forget(&record, "Forget?".into(), text, "Forget")
            })
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn record_row(
    index: usize,
    icon: KvIcon,
    tone: Tone,
    handle: &str,
    kind: SecretKind,
    state_chip: Option<gpui::Div>,
    line: String,
    note: &str,
    safety: &str,
    actions: gpui::Div,
    cx: &App,
) -> gpui::Div {
    let p = theme::current(cx);
    let note = printable(note, 300);
    div()
        .flex()
        .items_start()
        .gap(px(10.0))
        .py(px(9.0))
        .when(index > 0, |r| r.border_t_1().border_color(p.line))
        .child(widgets::stat_icon(icon, tone, cx))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(3.0))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .font_weight(FontWeight::BOLD)
                                .font_family(theme::mono_family())
                                .child(handle.to_owned()),
                        )
                        .child(widgets::chip(kind_name(kind), Tone::Grey, None, cx))
                        .children(state_chip),
                )
                .child(
                    div()
                        .text_size(size::SMALL)
                        .text_color(p.text_2)
                        .child(line),
                )
                .when(!note.is_empty(), |r| {
                    r.child(
                        div()
                            .text_size(size::SMALL)
                            .text_color(p.text_2)
                            .child(format!("“{note}”")),
                    )
                })
                .child(div().flex().child(widgets::chip(
                    safety.to_owned(),
                    Tone::Grey,
                    Some(KvIcon::ShieldCheck),
                    cx,
                ))),
        )
        .child(actions)
}

/// The safety code in bold, then what to do with it, as one line of text
/// that wraps (the page's `setSafety`).
pub fn safety_line(code: &str, lead: &str, advice: &str) -> StyledText {
    let text = format!("{code} · {lead}{advice}");
    let text = text.replace(" ·  · ", " · ");
    let text = text.strip_suffix(" · ").map(str::to_owned).unwrap_or(text);
    StyledText::new(text).with_highlights([(
        0..code.len(),
        HighlightStyle {
            font_weight: Some(FontWeight::BOLD),
            ..Default::default()
        },
    )])
}

/// A code or a sealed share, in mono, wrapping, scrolling when long
/// (`.code-box`).
fn code_box(id: impl Into<gpui::ElementId>, text: String, cx: &App) -> gpui::Stateful<gpui::Div> {
    let p = theme::current(cx);
    div()
        .id(id)
        .overflow_y_scroll()
        .px(px(12.0))
        .py(px(10.0))
        .rounded(px(12.0))
        .bg(p.surface_2)
        .border_1()
        .border_color(p.line)
        .font_family(theme::mono_family())
        .text_size(px(12.0))
        .max_h(px(160.0))
        .child(text)
}

/// The share dialog, while it is open.
pub struct ShareView {
    hub: Hub,
    step: ShareStep,
    code: Entity<InputState>,
    name: Entity<InputState>,
    note: Entity<InputState>,
    from: Entity<InputState>,
    handle: Option<String>,
    /// A `.kvshare` file chosen to receive: its name and text.
    file: Option<(String, String)>,
    file_error: Option<String>,
    /// Takes the keyboard when the result shows, whose step's fields are
    /// gone, so Esc still reaches the frame.
    focus: gpui::FocusHandle,
    result_focused: bool,
    /// Enter in any field sends, as the page's form did.
    _enter: Vec<gpui::Subscription>,
}

impl ShareView {
    pub fn new(hub: Hub, step: ShareStep, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let text = step_text(step);
        let field = |placeholder: &str, window: &mut Window, cx: &mut Context<Self>| {
            let placeholder = placeholder.to_owned();
            cx.new(|cx| InputState::new(window, cx).placeholder(placeholder))
        };
        let code = field(text.code.map_or("", |c| c.1), window, cx);
        let name = field(text.name.map_or("", |n| n.1), window, cx);
        let note = field(text.note.map_or("", |n| n.1), window, cx);
        let from = field("Shown to them as the sender; not verified", window, cx);
        let first = if text.code.is_some() { &code } else { &note };
        first.update(cx, |input, cx| input.focus(window, cx));
        let enter = [&code, &name, &note, &from]
            .into_iter()
            .map(|input| {
                cx.subscribe(input, |this: &mut Self, _, event: &InputEvent, cx| {
                    if let InputEvent::PressEnter { .. } = event {
                        this.submit(cx);
                    }
                })
            })
            .collect();
        let handle = sendable(hub.read(cx))
            .into_iter()
            .find(|(_, _, usable)| *usable)
            .map(|(name, _, _)| name);
        Self {
            hub,
            step,
            code,
            name,
            note,
            from,
            handle,
            file: None,
            file_error: None,
            focus: cx.focus_handle(),
            result_focused: false,
            _enter: enter,
        }
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        // Not twice, and not once the result shows.
        if self
            .hub
            .read(cx)
            .share
            .as_ref()
            .is_none_or(|share| share.busy || share.result.is_some())
        {
            return;
        }
        let read = |input: &Entity<InputState>, cx: &App| input.read(cx).value().to_string();
        let typed = Typed {
            code: read(&self.code, cx),
            file: self.file.as_ref().map(|(_, text)| text.clone()),
            handle: self.handle.clone().unwrap_or_default(),
            name: read(&self.name, cx),
            note: read(&self.note, cx),
            from: read(&self.from, cx),
        };
        let sent = message(self.step, typed);
        self.hub.act(cx, |s| s.submit_share(sent));
    }

    /// Choose a `.kvshare` file, or let go of the one chosen.
    fn pick_file(&mut self, cx: &mut Context<Self>) {
        if self.file.take().is_some() {
            cx.notify();
            return;
        }
        // The panel takes the focus: the window stays up until it closes.
        self.hub.act(cx, |s| s.picking = true);
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: None,
        });
        let hub = self.hub.clone();
        cx.spawn(async move |view, cx: &mut AsyncApp| {
            let answer = answer.await;
            cx.update(|cx| hub.act(cx, |s| s.picking = false));
            let path: PathBuf = match answer {
                Ok(Ok(Some(paths))) => match paths.into_iter().next() {
                    Some(path) => path,
                    None => return,
                },
                Ok(Ok(None)) => return,
                _ => {
                    let _ = view.update(cx, |view, cx| {
                        view.file_error = Some(super::import::NO_PANEL.into());
                        cx.notify();
                    });
                    return;
                }
            };
            let read = cx
                .background_executor()
                .spawn(async move { read_share_file(&path) })
                .await;
            let _ = view.update(cx, |view, cx| {
                match read {
                    Ok(file) => {
                        view.file = Some(file);
                        view.file_error = None;
                    }
                    Err(e) => view.file_error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

/// A `.kvshare` file's name and text.
pub fn read_share_file(path: &std::path::Path) -> Result<(String, String), String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let size = std::fs::metadata(path)
        .map_err(|_| format!("Could not read {name}."))?
        .len();
    if size > SHARE_FILE_MAX {
        return Err(format!("{name} is too large to be a kv share."));
    }
    let bytes = std::fs::read(path).map_err(|_| format!("Could not read {name}."))?;
    Ok((name, String::from_utf8_lossy(&bytes).into_owned()))
}

impl Render for ShareView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let state = self.hub.read(cx);
        let Some(share) = state.share.clone() else {
            return div().into_any_element();
        };
        let handles = sendable(state);
        if share.result.is_some() && !self.result_focused {
            self.result_focused = true;
            window.focus(&self.focus, cx);
        }
        let text = step_text(self.step);
        let this = cx.entity().downgrade();
        let close = {
            let hub = self.hub.clone();
            move |cx: &mut App| hub.act(cx, WindowState::close_share)
        };
        let close_x = close.clone();
        let label = |text: &'static str| {
            div()
                .mb(px(5.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.text_2)
                .child(text)
        };
        let input = |state: &Entity<InputState>, mono: bool| {
            let input = Input::new(state)
                .rounded(size::PILL)
                .bg(p.surface_2)
                .border_color(p.line)
                .min_h(px(36.0))
                .px(px(14.0));
            if mono {
                input.font_family(theme::mono_family())
            } else {
                input
            }
        };

        if let Some(result) = share.result.clone() {
            let output = result.output.clone();
            let (copy, show) = (self.hub.clone(), self.hub.clone());
            let close_done = close.clone();
            let focus = self.focus.clone();
            // Covers the window, as the overlay in it does.
            return div()
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .track_focus(&focus)
                .child(dialogs::over("share", 500.0, cx, |card| {
                    let mut buttons = dialogs::actions().child(
                        Button::new("share-done", "Done")
                            .look(Look::Outline)
                            .on_click(move |_, _, cx| close_done(cx))
                            .build(cx),
                    );
                    if result.saved_file {
                        buttons = buttons.child(
                            Button::new("share-show", "Show in folder")
                                .icon(KvIcon::Folder)
                                .look(Look::Outline)
                                .on_click(move |_, _, cx| show.act(cx, WindowState::show_saved))
                                .build(cx),
                        );
                    }
                    if !output.is_empty() {
                        let output = output.clone();
                        let says =
                            self.hub
                                .read(cx)
                                .copy_says("share-output", "Copy", Instant::now());
                        buttons = buttons.child(
                            Button::new("share-copy", says)
                                .icon(KvIcon::Copy)
                                .look(Look::Primary)
                                .on_click(move |_, _, cx| {
                                    copy.act(cx, |s| s.copy_text("share-output", &output))
                                })
                                .build(cx),
                        );
                    }
                    let (lead, advice) = result.safety.clone();
                    card.child(dialogs::head(
                        text.title,
                        Some(Box::new(move |cx: &mut App| close_x(cx))),
                        cx,
                    ))
                    .child(div().child(result.about.clone()))
                    .when(!output.is_empty(), |card| {
                        card.child(code_box("share-output", output.clone(), cx))
                    })
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap(px(8.0))
                            .px(px(12.0))
                            .py(px(10.0))
                            .rounded(px(12.0))
                            .bg(Tone::Amber.colours(p).0)
                            .child(
                                Icon::new(KvIcon::ShieldCheck)
                                    .size(px(16.0))
                                    .text_color(p.amber)
                                    .mt(px(1.0)),
                            )
                            .child(div().flex_1().min_w_0().child(safety_line(
                                &result.safety_code,
                                &lead,
                                &advice,
                            ))),
                    )
                    .child(buttons)
                }))
                .into_any_element();
        }

        let mut fields = div().flex().flex_col().gap(px(12.0));
        if let Some((code_label, _)) = text.code {
            fields = fields.child(div().flex().flex_col().child(label(code_label)).child(
                if let Some((name, _)) = &self.file {
                    div()
                        .min_h(px(36.0))
                        .px(px(14.0))
                        .flex()
                        .items_center()
                        .rounded(size::PILL)
                        .bg(p.surface_2)
                        .text_color(p.muted)
                        .child(format!("Using {name}"))
                        .into_any_element()
                } else {
                    input(&self.code, true).into_any_element()
                },
            ));
        }
        if self.step == ShareStep::Receive {
            let pick = this.clone();
            fields = fields.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div().flex().child(
                            Button::new(
                                "share-pick",
                                if self.file.is_some() { "Use pasted text instead" } else { "Choose a .kvshare file" },
                            )
                            .icon(KvIcon::FileUp)
                            .look(Look::Outline)
                            .size(Size::Small)
                            .on_click(move |_, _, cx| {
                                let _ = pick.update(cx, |view, cx| view.pick_file(cx));
                            })
                            .build(cx),
                        ),
                    )
                    .child(div().text_size(size::SMALL).text_color(p.muted).child(
                        "A share of a file arrives as an attachment, not as text. Save the attachment, then choose it here.",
                    )),
            );
        }
        if self.step == ShareStep::Send {
            let mut list = div()
                .id("share-handles")
                .flex()
                .flex_col()
                .max_h(px(150.0))
                .overflow_y_scroll()
                .p(px(4.0))
                .rounded(px(12.0))
                .border_1()
                .border_color(p.line);
            if handles.is_empty() {
                list = list.child(div().p(px(6.0)).text_color(p.muted).child("No handles"));
            }
            for (index, (name, kind, usable)) in handles.iter().cloned().enumerate() {
                let on = self.handle.as_deref() == Some(name.as_str());
                let pick = this.clone();
                let hover = p.glass_hover.hsla();
                let chosen = name.clone();
                list =
                    list.child(
                        div()
                            .id(("share-handle", index))
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(8.0))
                            .when(!usable, |r| r.opacity(0.5))
                            .when(usable, |r| {
                                r.cursor_pointer().hover(move |s| s.bg(hover)).on_click(
                                    move |_, _, cx| {
                                        let _ = pick.update(cx, |view, cx| {
                                            view.handle = Some(chosen.clone());
                                            cx.notify();
                                        });
                                    },
                                )
                            })
                            .child(tick(on, cx).rounded_full())
                            .child(
                                Icon::new(handles::kind_look(kind_name(kind)).0)
                                    .size(px(14.0))
                                    .text_color(p.muted),
                            )
                            .child(div().flex_1().font_family(theme::mono_family()).child(
                                if usable {
                                    name.clone()
                                } else {
                                    format!("{name} · set to deny")
                                },
                            )),
                    );
            }
            fields = fields.child(
                div()
                    .flex()
                    .flex_col()
                    .child(label("Handle to send"))
                    .child(list),
            );
        }
        if let Some((name_label, _)) = text.name {
            fields = fields.child(
                div()
                    .flex()
                    .flex_col()
                    .child(label(name_label))
                    .child(input(&self.name, true)),
            );
        }
        if let Some((note_label, _)) = text.note {
            let flag = self.step == ShareStep::Request;
            fields = fields.child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(label(note_label))
                            .when(flag, |row| {
                                row.child(div().mb(px(5.0)).child(widgets::chip(
                                    "Visible to the chat",
                                    Tone::Amber,
                                    Some(KvIcon::Eye),
                                    cx,
                                )))
                            }),
                    )
                    .child(input(&self.note, false)),
            );
            fields = fields.child(
                div()
                    .flex()
                    .flex_col()
                    .child(label("Your name"))
                    .child(input(&self.from, false)),
            );
        }
        let error = self.file_error.clone().or(share.error.clone());
        let submit = this.clone();
        dialogs::over("share", 500.0, cx, |card| {
            card.child(dialogs::head(
                text.title,
                Some(Box::new(move |cx: &mut App| close_x(cx))),
                cx,
            ))
            .child(div().text_color(p.muted).child(text.about))
            .child(fields)
            .when_some(error, |card, e| card.child(widgets::error_line(e, cx)))
            .child(
                dialogs::actions()
                    .child(
                        Button::new("share-cancel", "Cancel")
                            .look(Look::Outline)
                            .on_click(move |_, _, cx| close(cx))
                            .build(cx),
                    )
                    .child(
                        Button::new("share-submit", SharedString::from(text.submit))
                            .look(Look::Primary)
                            .disabled(share.busy)
                            .on_click(move |_, _, cx| {
                                let _ = submit.update(cx, |view, cx| view.submit(cx));
                            })
                            .build(cx),
                    ),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::tray::window::{Theme, ToPage};
    use crate::tui::app::ShareDone;

    fn unlocked() -> WindowState {
        let mut s = WindowState::default();
        s.apply(
            ToPage::State {
                locked: false,
                device: None,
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

    fn typed() -> Typed {
        Typed {
            code: "kv-request:v1:abc".into(),
            file: None,
            handle: "openrouter".into(),
            name: "or".into(),
            note: "for staging".into(),
            from: "Leo".into(),
        }
    }

    #[test]
    fn each_step_sends_its_message() {
        assert_eq!(
            message(ShareStep::Request, typed()),
            FromPage::RequestShare {
                note: "for staging".into(),
                from: "Leo".into()
            }
        );
        assert_eq!(
            message(ShareStep::Send, typed()),
            FromPage::SendShare {
                request: "kv-request:v1:abc".into(),
                handle: "openrouter".into(),
                name: "or".into(),
                from: "Leo".into(),
                note: "for staging".into(),
            }
        );
        let mut from_file = typed();
        from_file.file = Some("kv-share:v1:xyz".into());
        assert_eq!(
            message(ShareStep::Receive, from_file),
            FromPage::ReceiveShare {
                share: "kv-share:v1:xyz".into(),
                name: "or".into()
            },
            "a chosen file is used instead of the pasted text"
        );
    }

    #[test]
    fn a_share_is_sent_once_and_its_error_shows_in_the_dialog() {
        let mut s = unlocked();
        s.open_share(ShareStep::Send);
        s.submit_share(message(ShareStep::Send, typed()));
        s.submit_share(message(ShareStep::Send, typed()));
        assert_eq!(s.take_outbox().len(), 1, "busy: the second press waits");
        s.apply(
            ToPage::ShareError {
                message: "That is not a request code.".into(),
            },
            Instant::now(),
        );
        let share = s.share.as_ref().unwrap();
        assert_eq!(share.error.as_deref(), Some("That is not a request code."));
        assert!(!share.busy);

        let mut none = typed();
        none.handle.clear();
        s.submit_share(message(ShareStep::Send, none));
        assert!(s.take_outbox().is_empty());
        assert!(
            s.share
                .as_ref()
                .unwrap()
                .error
                .as_deref()
                .unwrap()
                .starts_with("Pick a handle")
        );
    }

    #[test]
    fn a_request_ends_on_its_code_and_copy_goes_through_the_tray() {
        let mut s = unlocked();
        s.open_share(ShareStep::Request);
        s.submit_share(message(ShareStep::Request, typed()));
        s.take_outbox();
        s.apply(
            ToPage::Shared {
                result: ShareDone::Requested {
                    code: "kv-request:v1:abc".into(),
                    safety_code: "7KQ2-M9XD".into(),
                },
            },
            Instant::now(),
        );
        let result = s.share.as_ref().unwrap().result.clone().unwrap();
        assert_eq!(result.output, "kv-request:v1:abc");
        assert_eq!(result.safety_code, "7KQ2-M9XD");
        s.copy_text("share-output", &result.output);
        assert!(matches!(
            s.take_outbox().as_slice(),
            [FromPage::Copy { text }] if text.expose() == "kv-request:v1:abc"
        ));
    }

    #[test]
    fn forgetting_a_record_asks_first() {
        let mut s = unlocked();
        s.confirm_forget("r1", "Forget?".into(), "Forget it?".into(), "Forget");
        assert!(s.take_outbox().is_empty());
        s.confirmed();
        assert_eq!(s.take_outbox(), vec![FromPage::Forget { id: "r1".into() }]);
    }

    #[test]
    fn dates_read_in_the_time_zone_given() {
        assert_eq!(when_in(1_796_000_000, &chrono::Utc), "2026-11-30 00:53");
        let colombo = chrono::FixedOffset::east_opt(5 * 3600 + 1800).unwrap();
        assert_eq!(when_in(1_796_000_000, &colombo), "2026-11-30 06:23");
    }
}
