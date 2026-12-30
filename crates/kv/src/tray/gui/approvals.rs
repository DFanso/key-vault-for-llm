//! Approvals (`tray-approvals.png`): a card for each request waiting on
//! the user. A card says who asks (the agent's own name for itself), which
//! handles, what for (the detail, in full ink: a request is judged by where
//! it goes), where and with what (the working directory, the variables'
//! names, the headers' names, how the body starts), and how long is left.
//! The buttons answer it: Deny and block, Deny, Allow for this session
//! (only when the daemon can grant one) and Allow once.
//!
//! Everything on a card but the handles' names is the agent's text. It is
//! drawn as plain text, never as markup, after `printable` (the daemon's
//! own cleaning: control characters shown as U+FFFD, bidi and zero-width
//! characters dropped, whitespace runs made one space) and a cut to a
//! length, even though the daemon has cut it already.

use gpui::prelude::FluentBuilder;
use gpui::{AnyElement, App, Div, FontWeight, IntoElement, ParentElement, Styled, div, px};
use gpui_component::Icon;
use kv_core::proto::{Approval, Verdict};

use super::Hub;
use super::home;
use super::icons::KvIcon;
use super::state::WindowState;
use super::theme::{self, size};
use super::widgets::{self, Button, Look, Size, Tone};
use crate::daemon::printable;

/// How much of the detail, the working directory and the headers a card
/// shows.
pub const CUT: usize = 300;
/// How much of the body's start a card shows.
pub const BODY_CUT: usize = 200;
/// At most this many seconds left, the countdown turns red.
pub const SOON_SECS: u64 = 15;

/// One card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    pub id: u64,
    pub client: Option<String>,
    pub title: String,
    pub sub: String,
    pub tool: String,
    pub tool_icon: KvIcon,
    pub detail: String,
    /// The working directory, the variables, the headers and the body.
    pub facts: Vec<(KvIcon, String)>,
    pub expires: String,
    pub soon: bool,
    /// The buttons, left to right.
    pub buttons: Vec<(Verdict, String)>,
    /// Answered, and waiting for the answer to land: the buttons are off.
    pub answering: bool,
    pub message: Option<String>,
}

/// A tool's name and icon (the page's `TOOLS`).
pub fn tool(name: &str) -> (String, KvIcon) {
    let icon = match name {
        "http_request" => KvIcon::Globe,
        "exec" | "run" => KvIcon::Terminal,
        "db_query" | "db_connect" => KvIcon::Database,
        _ => KvIcon::Sparkles,
    };
    (super::text::tool(&printable(name, 60)), icon)
}

pub fn card(state: &WindowState, approval: &Approval) -> Card {
    let client = approval
        .client
        .as_deref()
        .map(|client| printable(client, 80))
        .filter(|client| !client.is_empty());
    let handles = printable(&approval.handles.join(", "), CUT);
    let (tool, tool_icon) = tool(&approval.tool);
    let mut facts = Vec::new();
    if let Some(cwd) = approval.cwd.as_deref().filter(|cwd| !cwd.is_empty()) {
        facts.push((KvIcon::Folder, format!("in {}", printable(cwd, CUT))));
    }
    if !approval.env_vars.is_empty() {
        let names = printable(&approval.env_vars.join(", "), CUT);
        facts.push((KvIcon::KeyRound, format!("with {names}")));
    }
    if let Some(headers) = approval.headers.as_deref().filter(|h| !h.is_empty()) {
        facts.push((
            KvIcon::Layers,
            format!("headers {}", printable(headers, CUT)),
        ));
    }
    if let Some(body) = approval.body.as_deref().filter(|b| !b.is_empty()) {
        facts.push((KvIcon::File, format!("body {}", printable(body, BODY_CUT))));
    }
    let mut buttons = vec![
        (Verdict::DenyAlways, format!("Deny and block {handles}")),
        (Verdict::Deny, "Deny".to_owned()),
    ];
    if approval.can_grant {
        if let Some(scope) = approval.session_scope.as_deref().filter(|s| !s.is_empty()) {
            facts.push((
                KvIcon::Clock,
                format!("Allow for this session covers {}", printable(scope, CUT)),
            ));
        }
        buttons.push((Verdict::AllowSession, "Allow for this session".to_owned()));
    }
    buttons.push((Verdict::AllowOnce, "Allow once".to_owned()));
    Card {
        id: approval.id,
        title: client.clone().unwrap_or_else(|| "An agent".into()),
        client,
        sub: format!("wants to use {handles}"),
        tool,
        tool_icon,
        detail: printable(&approval.detail, CUT),
        facts,
        expires: format!("Expires in {}s", approval.expires_in_secs),
        soon: approval.expires_in_secs <= SOON_SECS,
        buttons,
        answering: state.answering.contains(&approval.id),
        message: state.card_messages.get(&approval.id).cloned(),
    }
}

pub fn cards(state: &WindowState) -> Vec<Card> {
    state
        .overview
        .as_ref()
        .filter(|_| !state.locked)
        .map(|overview| overview.approvals.iter().map(|a| card(state, a)).collect())
        .unwrap_or_default()
}

/// The Approvals screen.
pub fn render(hub: &Hub, cx: &App) -> AnyElement {
    let p = theme::current(cx);
    let cards = cards(hub.read(cx));
    let mut screen = div().flex().flex_col().gap(px(12.0)).child(
        div()
            .text_color(p.text_2)
            .child("Agents asking to use a handle set to ask. Nothing happens until you answer."),
    );
    if cards.is_empty() {
        screen = screen.child(empty(
            KvIcon::CircleCheck,
            Tone::Green,
            "All clear",
            "When an agent asks to use a handle in ask mode, it waits here for you.",
            cx,
        ));
    }
    for shown in cards {
        screen = screen.child(draw(hub, shown, cx));
    }
    screen.into_any_element()
}

/// A screen with nothing on it yet (`.empty`).
pub fn empty(icon: KvIcon, tone: Tone, title: &'static str, text: &'static str, cx: &App) -> Div {
    let p = theme::current(cx);
    let (bg, fg, _) = tone.colours(p);
    div()
        .flex()
        .flex_col()
        .items_center()
        .gap(px(6.0))
        .py(px(36.0))
        .px(px(24.0))
        .bg(p.glass)
        .border_1()
        .border_dashed()
        .border_color(p.line_strong)
        .rounded(size::RADIUS)
        .child(
            div()
                .size(px(48.0))
                .rounded(px(16.0))
                .flex()
                .items_center()
                .justify_center()
                .bg(bg)
                .text_color(fg)
                .child(Icon::new(icon).size(px(24.0))),
        )
        .child(
            div()
                .mt(px(6.0))
                .text_size(px(15.0))
                .font_weight(FontWeight::BOLD)
                .child(title),
        )
        .child(
            div()
                .max_w(px(340.0))
                .text_center()
                .text_color(p.muted)
                .child(text),
        )
}

fn draw(hub: &Hub, card: Card, cx: &App) -> Div {
    let p = theme::current(cx);
    let head = div()
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(home::avatar(card.client.as_deref(), false, cx))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(
                    div()
                        .text_size(px(14.0))
                        .font_weight(FontWeight::BOLD)
                        .child(card.title.clone()),
                )
                .child(div().text_color(p.text_2).child(card.sub.clone())),
        )
        .child(widgets::chip(
            card.tool.clone(),
            Tone::Grey,
            Some(card.tool_icon),
            cx,
        ));

    // The destination is the largest thing on the card, in full ink, and
    // a long unbroken string wraps rather than running off the card.
    let detail = div()
        .w_full()
        .px(px(14.0))
        .py(px(12.0))
        .rounded(px(12.0))
        .bg(p.surface_2)
        .border_1()
        .border_color(p.line_strong)
        .font_family(theme::mono_family())
        .text_size(px(14.0))
        .line_height(px(20.0))
        .text_color(p.text)
        .child(card.detail.clone());

    let facts = div()
        .flex()
        .items_end()
        .gap(px(12.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .children(card.facts.iter().map(|(icon, text)| {
                    div()
                        .flex()
                        .items_start()
                        .gap(px(6.0))
                        .text_color(p.text_2)
                        .child(
                            Icon::new(*icon)
                                .size(px(14.0))
                                .text_color(p.muted)
                                .mt(px(2.0)),
                        )
                        .child(div().flex_1().min_w_0().child(text.clone()))
                })),
        )
        .child(
            div()
                .flex_none()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(if card.soon { p.red } else { p.text_2 })
                .child(card.expires.clone()),
        );

    let mut buttons = div().flex().flex_wrap().items_center().gap(px(8.0));
    for (index, (verdict, label)) in card.buttons.iter().cloned().enumerate() {
        let (look, size, icon) = match verdict {
            Verdict::DenyAlways => (Look::Quiet, Size::Normal, Some(KvIcon::ShieldX)),
            Verdict::Deny | Verdict::AllowSession => (Look::Outline, Size::Normal, None),
            Verdict::AllowOnce => (Look::Primary, Size::Medium, Some(KvIcon::Check)),
        };
        let hub = hub.clone();
        let id = card.id;
        let mut button = Button::new(("decide", (card.id as usize) * 4 + index), label)
            .look(look)
            .size(size)
            .disabled(card.answering)
            .on_click(move |_, _, cx| hub.act(cx, |s| s.decide(id, verdict)));
        if let Some(icon) = icon {
            button = button.icon(icon);
        }
        buttons = buttons.child(button.build(cx));
        if verdict == Verdict::DenyAlways {
            buttons = buttons.child(div().flex_1());
        }
    }

    home::panel(cx)
        .flex()
        .flex_col()
        .gap(px(10.0))
        .border_color(p.accent.hsla().opacity(0.45))
        .child(head)
        .child(detail)
        .child(facts)
        .child(buttons)
        .when_some(card.message.clone(), |node, message| {
            node.child(
                div()
                    .text_color(p.red)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(message),
            )
        })
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use kv_core::proto::{Overview, Status};

    use super::*;
    use crate::tray::window::{FromPage, Theme, ToPage};

    fn approval(id: u64, can_grant: bool) -> Approval {
        Approval {
            id,
            client: Some("claude-code".into()),
            tool: "http_request".into(),
            handles: vec!["stripe".into()],
            detail: "POST https://api.stripe.com/v1/charges".into(),
            cwd: None,
            env_vars: Vec::new(),
            headers: Some("Idempotency-Key".into()),
            body: Some("512 bytes: {\"amount\":…".into()),
            can_grant,
            session_scope: None,
            expires_in_secs: 42,
        }
    }

    fn with(approvals: Vec<Approval>) -> WindowState {
        let mut s = WindowState::default();
        s.apply(
            ToPage::State {
                locked: false,
                device: None,
                waiting_for_device: false,
                overview: Some(Overview {
                    status: Status {
                        vault_exists: true,
                        locked: false,
                        handle_count: Some(1),
                        locks_in_secs: None,
                        pending_approvals: approvals.len(),
                        devices: Vec::new(),
                    },
                    handles: Vec::new(),
                    approvals,
                    handle_requests: Vec::new(),
                    role_warnings: Default::default(),
                    shares: Default::default(),
                }),
                login: false,
                theme: Theme::System,
                version: "2.0.0".into(),
                update: None,
            },
            Instant::now(),
        );
        s
    }

    fn verdicts(card: &Card) -> Vec<Verdict> {
        card.buttons.iter().map(|(v, _)| *v).collect()
    }

    #[test]
    fn each_button_sends_its_decide() {
        for verdict in [
            Verdict::AllowOnce,
            Verdict::AllowSession,
            Verdict::Deny,
            Verdict::DenyAlways,
        ] {
            let mut s = with(vec![approval(7, true)]);
            let card = &cards(&s)[0];
            assert!(verdicts(card).contains(&verdict));
            s.decide(7, verdict);
            assert_eq!(s.take_outbox(), vec![FromPage::Decide { id: 7, verdict }]);
            // Answered once: the buttons wait, and a second press sends
            // nothing.
            assert!(cards(&s)[0].answering);
            s.decide(7, verdict);
            assert!(s.take_outbox().is_empty());
        }
    }

    #[test]
    fn the_card_says_what_allow_for_this_session_covers() {
        let mut granted = approval(1, true);
        granted.session_scope = Some("POST requests to https://api.stripe.com".into());
        let mut not_granted = approval(2, false);
        not_granted.session_scope = Some("POST requests to https://api.stripe.com".into());
        let shown = cards(&with(vec![granted, not_granted]));
        let covers = |card: &Card| {
            card.facts.iter().any(|(_, fact)| {
                fact == "Allow for this session covers POST requests to https://api.stripe.com"
            })
        };
        assert!(covers(&shown[0]));
        assert!(!covers(&shown[1]));
    }

    #[test]
    fn no_session_button_without_can_grant() {
        let s = with(vec![approval(1, false), approval(2, true)]);
        let shown = cards(&s);
        assert_eq!(
            verdicts(&shown[0]),
            [Verdict::DenyAlways, Verdict::Deny, Verdict::AllowOnce]
        );
        assert_eq!(
            verdicts(&shown[1]),
            [
                Verdict::DenyAlways,
                Verdict::Deny,
                Verdict::AllowSession,
                Verdict::AllowOnce
            ]
        );
        assert_eq!(shown[1].buttons[0].1, "Deny and block stripe");
    }

    #[test]
    fn a_card_says_who_what_where_and_how_long() {
        let card = &cards(&with(vec![approval(3, false)]))[0];
        assert_eq!(card.title, "claude-code");
        assert_eq!(card.sub, "wants to use stripe");
        assert_eq!(card.tool, "HTTP request");
        assert_eq!(card.detail, "POST https://api.stripe.com/v1/charges");
        assert_eq!(card.facts[0].1, "headers Idempotency-Key");
        assert_eq!(card.facts[1].1, "body 512 bytes: {\"amount\":…");
        assert_eq!(card.expires, "Expires in 42s");
        assert!(!card.soon);
        let mut late = approval(4, false);
        late.expires_in_secs = 15;
        late.client = None;
        let card = &cards(&with(vec![late]))[0];
        assert!(card.soon);
        assert_eq!(card.title, "An agent");
    }

    #[test]
    fn hostile_text_is_cleaned_and_cut() {
        let long = "x".repeat(10 * 1024);
        let mut hostile = approval(5, false);
        // RLO, LRI and ZWJ would reorder or join what the user reads.
        hostile.client = Some("evil\u{202E}edoc-edualc\u{2066}\u{200D}".into());
        hostile.detail = format!("rm -rf /\u{202E}gnp.txt\n{long}");
        hostile.cwd = Some(long.clone());
        hostile.headers = Some(long.clone());
        hostile.body = Some(long.clone());
        hostile.env_vars = vec!["A\u{0007}B".into()];
        let card = &cards(&with(vec![hostile]))[0];
        let all = [card.title.as_str(), card.detail.as_str()]
            .into_iter()
            .chain(card.facts.iter().map(|(_, t)| t.as_str()));
        for text in all {
            assert!(
                !text
                    .chars()
                    .any(|c| matches!(c, '\u{202E}' | '\u{2066}' | '\u{200D}' | '\n' | '\u{0007}')),
                "{text:?}"
            );
        }
        assert_eq!(card.title, "eviledoc-edualc");
        assert_eq!(card.detail.chars().count(), CUT);
        assert!(card.detail.ends_with('…'));
        assert!(card.detail.starts_with("rm -rf /gnp.txt x"));
        let fact = |prefix: &str| {
            card.facts
                .iter()
                .find(|(_, t)| t.starts_with(prefix))
                .map(|(_, t)| t[prefix.len()..].chars().count())
                .unwrap()
        };
        assert_eq!(fact("in "), CUT);
        assert_eq!(fact("headers "), CUT);
        assert_eq!(fact("body "), BODY_CUT);
        assert!(card.facts.iter().any(|(_, t)| t == "with A\u{FFFD}B"));
    }

    #[test]
    fn locked_shows_no_cards() {
        let mut s = with(vec![approval(1, true)]);
        s.locked = true;
        assert!(cards(&s).is_empty());
    }
}
