//! The Audit log (`tray-audit.png`): every use of a handle and every answer
//! the user gave, newest first, with a search and All, Allowed or Denied.
//! Each entry shows its verdict's mark, what happened, the handle, the
//! verdict, the outcome where it says more, the summary, and how long ago.

use gpui::prelude::FluentBuilder;
use gpui::{
    AppContext, Context, Entity, FontWeight, IntoElement, ParentElement, Render, SharedString,
    Styled, Subscription, Window, div, px,
};
use gpui_component::Icon;
use gpui_component::input::{Input, InputEvent, InputState};

use super::Hub;
use super::approvals;
use super::home::{self, unix_now};
use super::icons::KvIcon;
use super::state::WindowState;
use super::text;
use super::theme::{self, size};
use super::widgets::{self, Segment, Tone};
use crate::audit::Entry;
use crate::daemon::printable;

/// Which entries show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Show {
    #[default]
    All,
    Allowed,
    Denied,
}

/// One entry, as the log shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub tone: Tone,
    pub icon: KvIcon,
    pub what: String,
    pub handle: Option<String>,
    pub verdict: Option<&'static str>,
    pub outcome: Option<String>,
    pub summary: Option<String>,
    pub when: String,
}

/// An entry's verdict: tone, icon and word (the page's `verdictOf`).
pub fn verdict(decision: Option<&str>) -> (Tone, KvIcon, Option<&'static str>) {
    match decision {
        Some("approved") => (Tone::Green, KvIcon::Check, Some("Approved")),
        Some("auto") => (Tone::Green, KvIcon::Check, Some("Auto")),
        Some("lease") => (Tone::Teal, KvIcon::Clock, Some("Lease")),
        Some("denied") => (Tone::Red, KvIcon::X, Some("Denied")),
        Some("timed_out") => (Tone::Amber, KvIcon::Hourglass, Some("Timed out")),
        _ => (Tone::Grey, KvIcon::Info, None),
    }
}

fn matches(entry: &Entry, show: Show, query: &str) -> bool {
    let decision = entry.decision.as_deref();
    let kept = match show {
        Show::All => true,
        Show::Allowed => matches!(decision, Some("approved" | "auto" | "lease")),
        Show::Denied => matches!(decision, Some("denied" | "timed_out")),
    };
    kept && (query.is_empty()
        || [
            entry.action.as_str(),
            entry.handle.as_deref().unwrap_or(""),
            decision.unwrap_or(""),
            entry.outcome.as_str(),
            entry.summary.as_deref().unwrap_or(""),
        ]
        .join(" ")
        .to_lowercase()
        .contains(query))
}

pub fn row(entry: &Entry, now: u64) -> Row {
    let shown = home::activity(entry, now);
    let (tone, icon, word) = verdict(entry.decision.as_deref());
    // The outcome only where it says more than the verdict does.
    let outcome = entry.outcome.to_lowercase();
    let said = [
        entry.decision.clone().unwrap_or_default(),
        word.unwrap_or("").to_lowercase(),
        "ok".into(),
        "done".into(),
        "denied".into(),
        "timeout".into(),
        "approved".into(),
    ];
    Row {
        tone,
        icon,
        what: shown.what,
        handle: entry.handle.as_deref().map(|h| printable(h, 80)),
        verdict: word,
        outcome: (!entry.outcome.is_empty() && !said.contains(&outcome))
            .then(|| printable(&entry.outcome, 80)),
        summary: entry
            .summary
            .as_deref()
            .map(|s| printable(s, approvals::CUT))
            .filter(|s| !s.is_empty()),
        when: shown.when,
    }
}

pub fn rows(state: &WindowState, show: Show, query: &str, now: u64) -> Vec<Row> {
    let query = query.trim().to_lowercase();
    state
        .audit
        .iter()
        .filter(|e| matches(e, show, &query))
        .map(|e| row(e, now))
        .collect()
}

/// The Audit screen: it keeps the search and the filter.
pub struct AuditView {
    hub: Hub,
    search: Entity<InputState>,
    query: String,
    show: Show,
    _search_events: Subscription,
}

impl AuditView {
    pub fn new(hub: Hub, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search the log"));
        let events = cx.subscribe_in(
            &search,
            window,
            |this, search, event: &InputEvent, _, cx| {
                if let InputEvent::Change = event {
                    this.query = search.read(cx).value().to_string();
                    cx.notify();
                }
            },
        );
        Self {
            hub,
            search,
            query: String::new(),
            show: Show::All,
            _search_events: events,
        }
    }

    /// `/` on this screen: the cursor goes to the search.
    pub fn focus_search(&self, window: &mut Window, cx: &mut gpui::App) {
        self.search.update(cx, |s, cx| s.focus(window, cx));
    }

    /// Esc while the search has the cursor and holds text: it empties,
    /// and the list shows everything again. Whether it did.
    pub fn clear_search(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if !widgets::clear_on_escape(&self.search, window, cx) {
            return false;
        }
        self.query.clear();
        cx.notify();
        true
    }
}

impl Render for AuditView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let state = self.hub.read(cx);
        let any = !state.audit.is_empty();
        let shown = rows(state, self.show, &self.query, unix_now());
        let this = cx.entity().downgrade();
        let choices = [
            (Show::All, "All"),
            (Show::Allowed, "Allowed"),
            (Show::Denied, "Denied"),
        ];
        let mut screen = div().flex().flex_col().gap(px(12.0)).child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(
                    div().flex_1().child(
                        Input::new(&self.search)
                            .prefix(Icon::new(KvIcon::Search).size(px(16.0)).text_color(p.muted))
                            .rounded(size::PILL)
                            .bg(p.surface_2)
                            .border_color(p.line)
                            .min_h(px(36.0))
                            .px(px(12.0)),
                    ),
                )
                .child(widgets::segmented(
                    choices
                        .into_iter()
                        .map(|(show, label)| {
                            let this = this.clone();
                            Segment {
                                id: SharedString::from(format!("audit-{label}")).into(),
                                label: label.into(),
                                icon: None,
                                checked: self.show == show,
                                on_click: Box::new(move |_, _, cx| {
                                    let _ = this.update(cx, |view, cx| {
                                        view.show = show;
                                        cx.notify();
                                    });
                                }),
                            }
                        })
                        .collect(),
                    true,
                    cx,
                )),
        );
        if !any {
            return screen
                .child(approvals::empty(
                    KvIcon::ScrollText,
                    Tone::Accent,
                    "Nothing in the audit log yet",
                    "Every use of a handle, and every answer you give, is written here.",
                    cx,
                ))
                .into_any_element();
        }
        if shown.is_empty() {
            return screen
                .child(
                    div()
                        .py(px(16.0))
                        .flex()
                        .justify_center()
                        .text_color(p.muted)
                        .child("No entry matches."),
                )
                .into_any_element();
        }
        let mut list = div()
            .flex()
            .flex_col()
            .bg(p.glass)
            .border_1()
            .border_color(p.line)
            .rounded(size::RADIUS)
            .shadow(vec![p.shadow.box_shadow()]);
        for (index, row) in shown.into_iter().enumerate() {
            let (bg, fg, _) = row.tone.colours(p);
            list = list.child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(12.0))
                    .px(px(16.0))
                    .py(px(11.0))
                    .when(index > 0, |r| r.border_t_1().border_color(p.line))
                    .child(
                        div()
                            .flex()
                            .flex_none()
                            .items_center()
                            .justify_center()
                            .size(px(26.0))
                            .rounded(px(8.0))
                            .bg(bg)
                            .text_color(fg)
                            .child(Icon::new(row.icon).size(px(15.0))),
                    )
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
                                    .child(div().font_weight(FontWeight::BOLD).child(row.what))
                                    .when_some(row.handle, |r, h| {
                                        r.child(widgets::chip(
                                            h,
                                            Tone::Grey,
                                            Some(KvIcon::KeyRound),
                                            cx,
                                        ))
                                    })
                                    .when_some(row.verdict, |r, w| {
                                        r.child(widgets::chip(w, row.tone, None, cx))
                                    })
                                    .when_some(row.outcome, |r, o| {
                                        r.child(widgets::chip(o, Tone::Grey, None, cx))
                                    }),
                            )
                            .when_some(row.summary, |r, s| {
                                r.child(
                                    div()
                                        .text_size(size::SMALL)
                                        .text_color(p.text_2)
                                        .font_family(theme::mono_family())
                                        .child(s),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_size(size::SMALL)
                            .text_color(p.muted)
                            .child(row.when),
                    ),
            );
        }
        screen = screen.child(list);
        screen.into_any_element()
    }
}

/// How the time of an entry reads, for tests.
pub fn ago_of(entry: &Entry, now: u64) -> String {
    let at = humantime::parse_rfc3339(&entry.ts)
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(now, |d| d.as_secs());
    text::ago(at, now)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::tray::window::ToPage;

    fn entry(action: &str, handle: &str, decision: Option<&str>, outcome: &str) -> Entry {
        Entry {
            ts: "2026-12-02T10:00:00Z".into(),
            socket: "agent".into(),
            action: action.into(),
            handle: Some(handle.into()),
            decision: decision.map(str::to_owned),
            summary: Some("GET https://api.example.com/v1".into()),
            outcome: outcome.into(),
            duration_ms: None,
        }
    }

    fn with(entries: Vec<Entry>) -> WindowState {
        let mut s = WindowState::default();
        s.apply(ToPage::Audit { entries }, Instant::now());
        s
    }

    #[test]
    fn entries_read_as_in_1_9() {
        let r = row(&entry("http_request", "stripe", Some("approved"), "ok"), 0);
        assert_eq!(r.what, "HTTP request");
        assert_eq!(r.verdict, Some("Approved"));
        assert_eq!(r.tone, Tone::Green);
        assert_eq!(r.outcome, None, "ok says nothing more");
        let r = row(&entry("exec", "aws", Some("approved"), "exit 2"), 0);
        assert_eq!(r.outcome.as_deref(), Some("exit 2"));
        let r = row(&entry("db_connect", "pg", Some("lease"), "ok"), 0);
        assert_eq!((r.tone, r.verdict), (Tone::Teal, Some("Lease")));
    }

    #[test]
    fn the_filter_and_the_search_narrow_the_log() {
        let s = with(vec![
            entry("http_request", "stripe", Some("approved"), "ok"),
            entry("exec", "aws", Some("denied"), "denied"),
            entry("db_query", "pg", Some("timed_out"), "timeout"),
            entry("unlock", "", None, "ok"),
        ]);
        assert_eq!(rows(&s, Show::All, "", 0).len(), 4);
        assert_eq!(rows(&s, Show::Allowed, "", 0).len(), 1);
        assert_eq!(rows(&s, Show::Denied, "", 0).len(), 2);
        assert_eq!(rows(&s, Show::All, " AWS ", 0).len(), 1);
        assert!(rows(&s, Show::Allowed, "aws", 0).is_empty());
    }

    #[test]
    fn times_read_as_ago() {
        let at = humantime::parse_rfc3339("2026-12-02T10:00:00Z")
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(
            ago_of(&entry("exec", "aws", None, "ok"), at + 3 * 3600),
            "3 h ago"
        );
    }
}
