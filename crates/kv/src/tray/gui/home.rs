//! Home (`tray-home.png`): quick actions, who needs the user (three rows
//! at most, requests to approve first), the latest activity from the audit
//! log, and the handle and share numbers. Home only says who is waiting:
//! the answer is given on Approvals, which shows the request in full.

use std::time::{SystemTime, UNIX_EPOCH};

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, Div, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
use gpui_component::Icon;
use kv_core::policy::Mode;

use super::Hub;
use super::icons::KvIcon;
use super::state::{Screen, ShareStep, WindowState};
use super::text::{self, AvatarTone};
use super::theme::{self, size};
use super::widgets::{self, Button, Tone};
use crate::audit::Entry;
use crate::tray::window::{FormRequest, Tab};

/// How many rows "Needs you" shows before "and N more".
pub const NEEDS_ROWS: usize = 3;
/// How many audit entries "Recent activity" shows.
pub const ACTIVITY_ROWS: usize = 5;

/// One row of "Needs you".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    pub client: Option<String>,
    pub title: String,
    pub sub: String,
    /// Review goes to Approvals; Fill in opens the handle request's form.
    pub fill_in: Option<u64>,
}

/// One row of "Recent activity".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activity {
    pub tone: Tone,
    pub icon: KvIcon,
    pub what: String,
    pub detail: Option<String>,
    pub when: String,
}

/// What Home shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub needs: Vec<Need>,
    pub more: usize,
    pub activity: Vec<Activity>,
    pub handles: usize,
    pub handles_note: String,
    pub shares: usize,
    pub shares_note: String,
}

pub fn look(state: &WindowState, now: u64) -> Option<Shown> {
    let overview = state.overview.as_ref().filter(|_| !state.locked)?;
    let count = |mode| overview.handles.iter().filter(|h| h.mode == mode).count();
    let open = overview
        .shares
        .requests
        .iter()
        .filter(|r| !r.expired)
        .count();
    let mut needs: Vec<Need> = overview
        .approvals
        .iter()
        .take(NEEDS_ROWS)
        .map(|approval| Need {
            client: approval.client.clone(),
            title: approval.client.clone().unwrap_or_else(|| "An agent".into()),
            sub: format!(
                "{} · {}",
                text::tool(&approval.tool),
                approval.handles.join(", ")
            ),
            fill_in: None,
        })
        .collect();
    let room = NEEDS_ROWS - needs.len();
    needs.extend(overview.handle_requests.iter().take(room).map(|requested| {
        let reason = &requested.request.reason;
        Need {
            client: requested.client.clone(),
            title: format!(
                "{} asked for {}",
                requested.client.as_deref().unwrap_or("An agent"),
                requested.request.name
            ),
            sub: if reason.is_empty() {
                format!("{:?}", requested.request.kind).to_lowercase()
            } else {
                reason.clone()
            },
            fill_in: Some(requested.id),
        }
    }));
    let more = overview.approvals.len() + overview.handle_requests.len() - needs.len();
    Some(Shown {
        needs,
        more,
        activity: state
            .audit
            .iter()
            .take(ACTIVITY_ROWS)
            .map(|entry| activity(entry, now))
            .collect(),
        handles: overview.handles.len(),
        handles_note: format!(
            "{} ask · {} auto · {} deny",
            count(Mode::Ask),
            count(Mode::Auto),
            count(Mode::Deny)
        ),
        shares: open,
        shares_note: format!(
            "{} received · {} sent",
            overview.shares.received.len(),
            overview.shares.sent.len()
        ),
    })
}

/// How an audit entry reads: its verdict's tone and icon, what happened,
/// the handle and summary, and how long ago.
pub fn activity(entry: &Entry, now: u64) -> Activity {
    let (tone, icon) = match entry.decision.as_deref() {
        Some("approved" | "auto") => (Tone::Green, KvIcon::Check),
        Some("lease") => (Tone::Teal, KvIcon::Clock),
        Some("denied") => (Tone::Red, KvIcon::X),
        Some("timed_out") => (Tone::Amber, KvIcon::Hourglass),
        _ => (Tone::Grey, KvIcon::Info),
    };
    let detail = [entry.handle.as_deref(), entry.summary.as_deref()]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    let at = humantime::parse_rfc3339(&entry.ts)
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(now, |d| d.as_secs());
    Activity {
        tone,
        icon,
        what: text::action(&entry.action),
        detail: (!detail.is_empty()).then_some(detail),
        when: text::ago(at, now),
    }
}

/// The current Unix time.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An agent's avatar: its initials on its tone.
pub fn avatar(client: Option<&str>, small: bool, cx: &App) -> Div {
    let p = theme::current(cx);
    let (letters, tone) = text::avatar(client);
    let tone = match tone {
        AvatarTone::Accent => Tone::Accent,
        AvatarTone::Teal => Tone::Teal,
        AvatarTone::Amber => Tone::Amber,
        AvatarTone::Green => Tone::Green,
    };
    let (bg, fg, _) = tone.colours(p);
    let side = if small { 30.0 } else { 38.0 };
    div()
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(side))
        .rounded_full()
        .bg(bg)
        .text_color(fg)
        .font_weight(FontWeight::BOLD)
        .text_size(px(if small { 11.5 } else { 13.0 }))
        .child(letters)
}

/// A panel: glass, an edge, the radius and the shadow (`.panel`).
pub fn panel(cx: &App) -> Div {
    let p = theme::current(cx);
    div()
        .p(px(16.0))
        .bg(p.glass)
        .border_1()
        .border_color(p.line)
        .rounded(size::RADIUS)
        .shadow(vec![p.shadow.box_shadow()])
}

/// A panel's head: an icon and a title, and a link on the right.
pub fn panel_head(
    icon: KvIcon,
    title: &'static str,
    link: &'static str,
    hub: &Hub,
    to: Tab,
    cx: &App,
) -> Div {
    let p = theme::current(cx);
    let hub = hub.clone();
    let accent = p.accent.hsla();
    div()
        .flex()
        .items_center()
        .justify_between()
        .mb(px(12.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .text_size(size::H2)
                .font_weight(FontWeight::SEMIBOLD)
                .child(Icon::new(icon).size(px(18.0)))
                .child(title),
        )
        .child(
            div()
                .id(SharedString::from(format!("link-{title}")))
                .flex()
                .items_center()
                .gap(px(2.0))
                .px(px(4.0))
                .py(px(2.0))
                .text_color(accent)
                .text_size(size::SMALL)
                .font_weight(FontWeight::SEMIBOLD)
                .cursor_pointer()
                .child(link)
                .child(Icon::new(KvIcon::ChevronRight).size(px(14.0)))
                .on_click(move |_, _, cx| hub.act(cx, |s| s.go(Screen::Tab(to)))),
        )
}

/// Home's body.
pub fn render(hub: &Hub, cx: &App) -> AnyElement {
    let p = theme::current(cx);
    let Some(shown) = look(hub.read(cx), unix_now()) else {
        return div().into_any_element();
    };

    let quick = |id: &'static str, icon: KvIcon, label: &'static str, f: fn(&mut WindowState)| {
        let hub = hub.clone();
        let (accent, edge) = (p.accent.hsla(), p.accent.hsla());
        div()
            .id(id)
            .flex()
            .items_center()
            .gap(px(7.0))
            .min_h(px(30.0))
            .px(px(12.0))
            .py(px(3.0))
            .rounded(size::PILL)
            .border_1()
            .border_color(p.line)
            .bg(p.glass)
            .text_size(px(12.5))
            .font_weight(FontWeight::SEMIBOLD)
            .cursor_pointer()
            .hover(move |s| s.border_color(edge).text_color(accent))
            .child(Icon::new(icon).size(px(15.0)).text_color(p.accent))
            .child(label)
            .on_click(move |_, _, cx| hub.act(cx, f))
    };
    let quick_actions = div()
        .flex()
        .flex_wrap()
        .gap(px(8.0))
        .child(quick("go-add", KvIcon::Plus, "New handle", |s| {
            s.open_form(FormRequest::New)
        }))
        .child(quick(
            "go-request",
            KvIcon::Inbox,
            "Request a secret",
            |s| s.open_share(ShareStep::Request),
        ))
        .child(quick("go-send", KvIcon::Send, "Send a secret", |s| {
            s.open_share(ShareStep::Send)
        }))
        .child(quick(
            "go-receive",
            KvIcon::Download,
            "Receive a share",
            |s| s.open_share(ShareStep::Receive),
        ));

    let mut needs = panel(cx).child(panel_head(
        KvIcon::ShieldCheck,
        "Needs you",
        "See all",
        hub,
        Tab::Approvals,
        cx,
    ));
    if shown.needs.is_empty() {
        needs = needs.child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(6.0))
                .py(px(18.0))
                .child(
                    div()
                        .size(px(48.0))
                        .rounded(px(16.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .bg(p.green_soft)
                        .text_color(p.green)
                        .child(Icon::new(KvIcon::CircleCheck).size(px(24.0))),
                )
                .child(
                    div()
                        .text_size(px(15.0))
                        .font_weight(FontWeight::BOLD)
                        .child("All clear"),
                )
                .child(
                    div()
                        .text_color(p.muted)
                        .child("No agent is waiting on you."),
                ),
        );
    }
    for (index, need) in shown.needs.iter().enumerate() {
        let hub = hub.clone();
        let button = match need.fill_in {
            Some(id) => Button::new(("fill", id as usize), "Fill in")
                .size(widgets::Size::Small)
                .on_click(move |_, _, cx| {
                    hub.act(cx, |s| s.open_form(FormRequest::Request { id }))
                }),
            None => Button::new(("review", index), "Review")
                .size(widgets::Size::Small)
                .on_click(move |_, _, cx| hub.act(cx, |s| s.go(Screen::Tab(Tab::Approvals)))),
        };
        needs = needs.child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .py(px(10.0))
                .when(index > 0, |row| row.border_t_1().border_color(p.line))
                .child(avatar(need.client.as_deref(), true, cx))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .font_weight(FontWeight::BOLD)
                                .truncate()
                                .child(need.title.clone()),
                        )
                        .child(
                            div()
                                .text_size(size::SMALL)
                                .text_color(p.muted)
                                .truncate()
                                .child(need.sub.clone()),
                        ),
                )
                .child(button.build(cx)),
        );
    }
    if shown.more > 0 {
        needs = needs.child(
            div()
                .pt(px(10.0))
                .border_t_1()
                .border_color(p.line)
                .text_size(size::SMALL)
                .text_color(p.muted)
                .child(format!("and {} more", shown.more)),
        );
    }

    let mut recent = panel(cx).min_w_0().child(panel_head(
        KvIcon::ScrollText,
        "Recent activity",
        "Audit log",
        hub,
        Tab::Audit,
        cx,
    ));
    if shown.activity.is_empty() {
        recent = recent.child(
            div()
                .text_center()
                .text_size(size::SMALL)
                .text_color(p.muted)
                .child("No agent activity yet."),
        );
    }
    for (index, item) in shown.activity.iter().enumerate() {
        let (bg, fg, _) = item.tone.colours(p);
        recent = recent.child(
            div()
                .flex()
                .items_start()
                .gap(px(12.0))
                .py(px(9.0))
                .when(index > 0, |row| row.border_t_1().border_color(p.line))
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .size(px(24.0))
                        .rounded(px(8.0))
                        .bg(bg)
                        .text_color(fg)
                        .child(Icon::new(item.icon).size(px(14.0))),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .font_weight(FontWeight::BOLD)
                                .truncate()
                                .child(item.what.clone()),
                        )
                        .children(item.detail.clone().map(|detail| {
                            div()
                                .text_size(size::SMALL)
                                .text_color(p.muted)
                                .font_family(theme::mono_family())
                                .truncate()
                                .child(detail)
                        })),
                )
                .child(
                    div()
                        .flex_none()
                        .text_size(size::SMALL)
                        .text_color(p.muted)
                        .child(item.when.clone()),
                ),
        );
    }

    let stat = |id: &'static str, label: &'static str, value: usize, note: String, to: Tab| {
        let hub = hub.clone();
        let edge = p.line_strong.hsla();
        div()
            .id(id)
            .flex()
            .flex_col()
            .px(px(16.0))
            .py(px(14.0))
            .rounded(size::RADIUS)
            .bg(p.glass)
            .border_1()
            .border_color(p.line)
            .shadow(vec![p.shadow.box_shadow()])
            .cursor_pointer()
            .hover(move |s| s.border_color(edge))
            .child(
                div()
                    .text_color(p.text_2)
                    .text_size(px(12.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(label),
            )
            .child(
                div()
                    .mt(px(2.0))
                    .text_size(px(24.0))
                    .font_weight(FontWeight::BOLD)
                    .child(value.to_string()),
            )
            .child(
                div()
                    .text_size(size::SMALL)
                    .text_color(p.muted)
                    .font_weight(FontWeight::MEDIUM)
                    .truncate()
                    .child(note),
            )
            .on_click(move |_, _, cx| hub.act(cx, |s| s.go(Screen::Tab(to))))
    };
    let stats = div()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .flex_grow(1.0)
        .flex_basis(px(0.0))
        .min_w_0()
        .child(stat(
            "stat-handles",
            "Handles",
            shown.handles,
            shown.handles_note.clone(),
            Tab::Handles,
        ))
        .child(stat(
            "stat-shares",
            "Shares",
            shown.shares,
            shown.shares_note.clone(),
            Tab::Shares,
        ));

    div()
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(quick_actions)
        .child(needs)
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(16.0))
                .child(recent.flex_grow(1.15).flex_basis(px(0.0)))
                .child(stats),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use kv_core::proto::{Approval, Overview, RequestedHandle, Status};

    use super::*;
    use crate::tray::window::{Theme, ToPage};

    fn approval(id: u64) -> Approval {
        Approval {
            id,
            client: Some("claude-code".into()),
            tool: "db_query".into(),
            handles: vec!["prod-db".into()],
            detail: "SELECT 1".into(),
            cwd: None,
            env_vars: Vec::new(),
            headers: None,
            body: None,
            can_grant: false,
            session_scope: None,
            expires_in_secs: 60,
        }
    }

    fn requested(id: u64) -> RequestedHandle {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "client": "cursor",
            "request": {"name": "stripe", "kind": "http", "description": "", "reason": ""},
        }))
        .expect("a handle request")
    }

    fn unlocked(approvals: usize, requests: usize) -> WindowState {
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
                        handle_count: Some(0),
                        locks_in_secs: None,
                        pending_approvals: approvals,
                        devices: Vec::new(),
                    },
                    handles: Vec::new(),
                    approvals: (0..approvals as u64).map(approval).collect(),
                    handle_requests: (100..100 + requests as u64).map(requested).collect(),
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

    #[test]
    fn needs_you_shows_three_rows_approvals_first_and_counts_the_rest() {
        let shown = look(&unlocked(2, 3), 0).unwrap();
        assert_eq!(shown.needs.len(), NEEDS_ROWS);
        assert_eq!(shown.needs[0].sub, "Database query · prod-db");
        assert_eq!(shown.needs[0].fill_in, None);
        assert_eq!(shown.needs[2].title, "cursor asked for stripe");
        assert_eq!(shown.needs[2].sub, "http", "no reason: its kind");
        assert_eq!(shown.needs[2].fill_in, Some(100));
        assert_eq!(shown.more, 2);
    }

    #[test]
    fn nothing_waiting_is_all_clear_and_locked_is_nothing() {
        let shown = look(&unlocked(0, 0), 0).unwrap();
        assert!(shown.needs.is_empty());
        assert_eq!(shown.more, 0);
        assert!(look(&WindowState::default(), 0).is_none());
    }

    #[test]
    fn activity_reads_the_verdict_and_when() {
        let entry = Entry {
            ts: "2026-12-02T10:00:00Z".into(),
            socket: "agent".into(),
            action: "exec".into(),
            handle: Some("aws".into()),
            decision: Some("denied".into()),
            summary: Some("terraform".into()),
            outcome: "denied".into(),
            duration_ms: None,
        };
        let at = humantime::parse_rfc3339("2026-12-02T10:00:00Z")
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let shown = activity(&entry, at + 120);
        assert_eq!(shown.tone, Tone::Red);
        assert_eq!(shown.what, "Command");
        assert_eq!(shown.detail.as_deref(), Some("aws · terraform"));
        assert_eq!(shown.when, "2 min ago");
    }
}
