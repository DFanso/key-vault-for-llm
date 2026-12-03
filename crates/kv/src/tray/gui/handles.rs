//! Handles (`tray-handles.png`): agents' requests for a handle at the top,
//! with Fill in and Dismiss; then the toolbar (find, the mode, New handle),
//! the kinds as tabs with their counts, and a row for each handle: its
//! kind, its name and mode, its description, what it allows, any warning
//! about the role it was given, and a ⋯ menu with Show value, Edit, Access
//! policy and Remove (which asks first).

use gpui::prelude::FluentBuilder;
use gpui::{
    Anchor, AnyElement, App, AppContext, Context, Entity, FontWeight, InteractiveElement,
    IntoElement, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled,
    Subscription, Window, anchored, deferred, div, point, px,
};
use gpui_component::Icon;
use gpui_component::input::{Input, InputEvent, InputState};
use kv_core::policy::Mode;
use kv_core::proto::RequestedHandle;
use kv_core::secret::{HandleInfo, SecretKind};

use super::Hub;
use super::approvals;
use super::home;
use super::icons::KvIcon;
use super::state::WindowState;
use super::theme::{self, size};
use super::widgets::{self, Button, Look, Segment, Size, Tone};
use crate::daemon::printable;
use crate::tray::window::FormRequest;

/// The kinds' tabs, in the page's order.
pub const KIND_TABS: [(Option<SecretKind>, &str); 7] = [
    (None, "All"),
    (Some(SecretKind::Env), "Env"),
    (Some(SecretKind::File), "Files"),
    (Some(SecretKind::Http), "HTTP"),
    (Some(SecretKind::Login), "Logins"),
    (Some(SecretKind::Postgres), "Postgres"),
    (Some(SecretKind::Redis), "Redis"),
];

/// A kind's name, as the forms and the page write it.
pub fn kind_name(kind: SecretKind) -> &'static str {
    match kind {
        SecretKind::Http => "http",
        SecretKind::Postgres => "postgres",
        SecretKind::Redis => "redis",
        SecretKind::Env => "env",
        SecretKind::File => "file",
        SecretKind::Login => "login",
    }
}

/// A kind's icon and tone (the page's `KINDS`).
pub fn kind_look(kind: &str) -> (KvIcon, Tone) {
    match kind {
        "http" => (KvIcon::Globe, Tone::Accent),
        "env" => (KvIcon::Terminal, Tone::Teal),
        "postgres" => (KvIcon::Database, Tone::Amber),
        "redis" => (KvIcon::Layers, Tone::Red),
        "file" => (KvIcon::File, Tone::Green),
        "login" => (KvIcon::UserRound, Tone::Violet),
        // The picker's card for importing a .env file.
        "import" => (KvIcon::FileUp, Tone::Grey),
        _ => (KvIcon::KeyRound, Tone::Accent),
    }
}

/// A mode's words, tone, icon and hint (the page's `MODES`).
pub fn mode_look(mode: Mode) -> (&'static str, Tone, KvIcon, &'static str) {
    match mode {
        Mode::Auto => ("Auto", Tone::Green, KvIcon::Check, "Used without asking"),
        Mode::Ask => (
            "Ask",
            Tone::Amber,
            KvIcon::ShieldCheck,
            "Each use waits for you",
        ),
        Mode::Deny => ("Deny", Tone::Red, KvIcon::ShieldX, "Never used"),
    }
}

/// What the list is narrowed to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub query: String,
    pub mode: Option<Mode>,
    pub kind: Option<SecretKind>,
}

/// One handle's row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub kind: &'static str,
    pub mode: Mode,
    pub read_only: bool,
    pub description: Option<String>,
    pub allows: Option<String>,
    pub warning: Option<String>,
}

/// One agent's request for a handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub id: u64,
    pub client: Option<String>,
    pub title: String,
    pub sub: String,
    pub kind: &'static str,
    /// The name, then what it would allow.
    pub chips: Vec<String>,
    pub reason: Option<String>,
}

/// What the screen shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub asked: Vec<Asked>,
    /// How many handles there are of each tab's kind.
    pub counts: Vec<usize>,
    pub rows: Vec<Row>,
    /// There are handles, so the find, the mode and the tabs show.
    pub any: bool,
    /// What to say when no row shows but there are handles.
    pub no_match: Option<String>,
}

fn row(handle: &HandleInfo, warning: Option<&String>) -> Row {
    let allows: Vec<String> = match handle.kind {
        SecretKind::Http => handle
            .allowed_hosts
            .iter()
            .chain(&handle.allowed_methods)
            .cloned()
            .collect(),
        SecretKind::Env => handle.allowed_cmds.clone(),
        SecretKind::Login => handle
            .allowed_hosts
            .iter()
            .chain(&handle.allowed_cmds)
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    Row {
        name: handle.name.clone(),
        kind: kind_name(handle.kind),
        mode: handle.mode,
        read_only: handle.read_only,
        description: (!handle.description.is_empty()).then(|| handle.description.clone()),
        allows: (!allows.is_empty()).then(|| allows.join(" · ")),
        warning: warning.cloned(),
    }
}

/// An agent's request, its text cleaned and cut like a request's card.
fn asked(requested: &RequestedHandle) -> Asked {
    let r = &requested.request;
    let client = requested
        .client
        .as_deref()
        .map(|c| printable(c, 80))
        .filter(|c| !c.is_empty());
    let kind = kind_name(r.kind);
    let allows: &[String] = match r.kind {
        SecretKind::Env => &r.env_vars,
        _ => &r.allowed_hosts,
    };
    let mut chips = vec![printable(&r.name, 80)];
    if r.kind == SecretKind::Login {
        chips.extend(
            r.allowed_hosts
                .iter()
                .chain(&r.allowed_cmds)
                .map(|a| printable(a, 80)),
        );
    } else {
        chips.extend(allows.iter().map(|a| printable(a, 80)));
    }
    let description = printable(&r.description, approvals::CUT);
    let reason = printable(&r.reason, approvals::CUT);
    Asked {
        id: requested.id,
        title: format!(
            "{} asked for a handle",
            client.as_deref().unwrap_or("An agent")
        ),
        client,
        sub: if description.is_empty() {
            chips[0].clone()
        } else {
            description
        },
        kind,
        chips,
        reason: (!reason.is_empty()).then(|| format!("Why: {reason}")),
    }
}

pub fn look(state: &WindowState, filter: &Filter) -> Shown {
    let Some(overview) = state.overview.as_ref().filter(|_| !state.locked) else {
        return Shown {
            asked: Vec::new(),
            counts: vec![0; KIND_TABS.len()],
            rows: Vec::new(),
            any: false,
            no_match: None,
        };
    };
    let handles = &overview.handles;
    let counts = count_kinds(handles.iter().map(|h| h.kind));
    let query = filter.query.trim().to_lowercase();
    let of_kind: Vec<&HandleInfo> = handles
        .iter()
        .filter(|h| filter.kind.is_none_or(|k| h.kind == k))
        .collect();
    let rows: Vec<Row> = of_kind
        .iter()
        .filter(|h| filter.mode.is_none_or(|m| h.mode == m))
        .filter(|h| {
            query.is_empty()
                || format!("{} {} {}", h.name, h.description, kind_name(h.kind))
                    .to_lowercase()
                    .contains(&query)
        })
        .map(|h| row(h, overview.role_warnings.get(&h.name)))
        .collect();
    let no_match = (!handles.is_empty() && rows.is_empty()).then(|| {
        if of_kind.is_empty() {
            let label = KIND_TABS
                .iter()
                .find(|(k, _)| *k == filter.kind)
                .map_or("such", |(_, label)| label);
            format!("No {label} handles yet.")
        } else {
            "No handle matches.".to_owned()
        }
    });
    Shown {
        asked: overview.handle_requests.iter().map(asked).collect(),
        counts,
        rows,
        any: !handles.is_empty(),
        no_match,
    }
}

/// The Handles screen: it keeps the find field and the filters.
pub struct HandlesView {
    hub: Hub,
    find: Entity<InputState>,
    filter: Filter,
    _find_events: Subscription,
}

impl HandlesView {
    pub fn new(hub: Hub, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let find = cx.new(|cx| InputState::new(window, cx).placeholder("Find a handle"));
        let events = cx.subscribe_in(&find, window, |this, find, event: &InputEvent, _, cx| {
            if let InputEvent::Change = event {
                this.filter.query = find.read(cx).value().to_string();
                cx.notify();
            }
        });
        Self {
            hub,
            find,
            filter: Filter::default(),
            _find_events: events,
        }
    }

    /// `/`: the cursor goes to the find field.
    pub fn focus_find(&self, window: &mut Window, cx: &mut App) {
        self.find.update(cx, |find, cx| find.focus(window, cx));
    }

    /// Esc while the search has the cursor and holds text: it empties,
    /// and the list shows everything again. Whether it did.
    pub fn clear_search(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if !widgets::clear_on_escape(&self.find, window, cx) {
            return false;
        }
        self.filter.query.clear();
        cx.notify();
        true
    }
}

impl Render for HandlesView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let state = self.hub.read(cx);
        let shown = look(state, &self.filter);
        let open_menu = state.row_menu.clone();
        let this = cx.entity().downgrade();
        let mut screen = div().flex().flex_col().gap(px(12.0));

        for asked in &shown.asked {
            screen = screen.child(request_card(&self.hub, asked, cx));
        }

        // The toolbar: find and the mode once there are handles, and New
        // handle always.
        let modes: [(Option<Mode>, &str); 4] = [
            (None, "Any"),
            (Some(Mode::Ask), "Ask"),
            (Some(Mode::Auto), "Auto"),
            (Some(Mode::Deny), "Deny"),
        ];
        let new = self.hub.clone();
        screen = screen.child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(10.0))
                .when(shown.any, |bar| {
                    bar.child(
                        div().flex_1().min_w(px(160.0)).child(
                            Input::new(&self.find)
                                .prefix(
                                    Icon::new(KvIcon::Search).size(px(16.0)).text_color(p.muted),
                                )
                                .rounded(size::PILL)
                                .bg(p.surface_2)
                                .border_color(p.line)
                                .min_h(px(36.0))
                                .px(px(12.0)),
                        ),
                    )
                    .child(widgets::segmented(
                        modes
                            .into_iter()
                            .map(|(mode, label)| {
                                let this = this.clone();
                                Segment {
                                    id: SharedString::from(format!("mode-{label}")).into(),
                                    label: label.into(),
                                    icon: None,
                                    checked: self.filter.mode == mode,
                                    on_click: Box::new(move |_, _, cx| {
                                        let _ = this.update(cx, |view, cx| {
                                            view.filter.mode = mode;
                                            cx.notify();
                                        });
                                    }),
                                }
                            })
                            .collect(),
                        true,
                        cx,
                    ))
                })
                .when(!shown.any, |bar| bar.child(div().flex_1()))
                .child(
                    Button::new("add", "New handle")
                        .icon(KvIcon::Plus)
                        .look(Look::Primary)
                        .size(Size::Medium)
                        .on_click(move |_, _, cx| new.act(cx, |s| s.open_form(FormRequest::New)))
                        .build(cx),
                ),
        );

        if !shown.any {
            screen = screen.child(approvals::empty(
                KvIcon::KeyRound,
                Tone::Accent,
                "No handles yet",
                "A handle is a name agents use for a secret they never see. Choose New handle, or wait for an agent to ask.",
                cx,
            ));
            return screen.into_any_element();
        }

        // The kinds, as tabs with their counts.
        let pick_kind = this.clone();
        screen = screen.child(kind_tabs(
            "kind",
            &shown.counts,
            self.filter.kind,
            move |kind, cx| {
                let _ = pick_kind.update(cx, |view, cx| {
                    view.filter.kind = kind;
                    cx.notify();
                });
            },
            cx,
        ));

        if let Some(no_match) = shown.no_match {
            return screen
                .child(
                    div()
                        .py(px(16.0))
                        .flex()
                        .justify_center()
                        .text_color(p.muted)
                        .child(no_match),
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
        for (index, row) in shown.rows.iter().enumerate() {
            let menu_open = open_menu.as_deref() == Some(row.name.as_str());
            list = list.child(draw_row(&self.hub, index, row, menu_open, cx));
        }
        screen.child(list).into_any_element()
    }
}

/// The kinds as tabs, each with how many there are (`.kind-tabs`); a kind
/// with none is dimmed. `counts` follows `KIND_TABS`.
pub fn kind_tabs(
    id: &'static str,
    counts: &[usize],
    picked: Option<SecretKind>,
    on_pick: impl Fn(Option<SecretKind>, &mut App) + Clone + 'static,
    cx: &App,
) -> gpui::Div {
    let p = theme::current(cx);
    let mut tabs = div().flex().flex_wrap().gap(px(4.0));
    for (index, ((kind, label), count)) in KIND_TABS.iter().zip(counts).enumerate() {
        let current = picked == *kind;
        let kind = *kind;
        let edge = p.line_strong.hsla();
        let on_pick = on_pick.clone();
        tabs = tabs.child(
            div()
                .id((id, index))
                .flex()
                .items_center()
                .gap(px(6.0))
                .min_h(px(30.0))
                .px(px(12.0))
                .rounded(size::PILL)
                .border_1()
                .border_color(gpui::transparent_black())
                .font_weight(FontWeight::SEMIBOLD)
                .text_size(px(12.5))
                .text_color(if current { p.text } else { p.text_2 })
                .when(*count == 0 && kind.is_some(), |t| t.opacity(0.55))
                .when(current, |t| t.bg(p.surface_2).border_color(edge))
                .cursor_pointer()
                .when_some(kind, |t, kind| {
                    t.child(Icon::new(kind_look(kind_name(kind)).0).size(px(14.0)))
                })
                .child(*label)
                .when(*count > 0, |t| {
                    t.child(
                        div()
                            .px(px(6.0))
                            .rounded(size::PILL)
                            .bg(p.surface_2)
                            .text_color(p.muted)
                            .text_size(px(11.0))
                            .child(count.to_string()),
                    )
                })
                .on_click(move |_, _, cx| on_pick(kind, cx)),
        );
    }
    tabs
}

/// How many of `kinds` there are for each of `KIND_TABS`.
pub fn count_kinds(kinds: impl Iterator<Item = SecretKind> + Clone) -> Vec<usize> {
    KIND_TABS
        .iter()
        .map(|(tab, _)| {
            kinds
                .clone()
                .filter(|k| tab.is_none_or(|t| *k == t))
                .count()
        })
        .collect()
}

fn request_card(hub: &Hub, asked: &Asked, cx: &App) -> AnyElement {
    let p = theme::current(cx);
    let (icon, tone) = kind_look(asked.kind);
    let (dismiss, fill) = (hub.clone(), hub.clone());
    let id = asked.id;
    home::panel(cx)
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(home::avatar(asked.client.as_deref(), false, cx))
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
                                .child(asked.title.clone()),
                        )
                        .child(div().text_color(p.text_2).child(asked.sub.clone())),
                )
                .child(widgets::chip(asked.kind, tone, Some(icon), cx)),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(px(6.0))
                .children(asked.chips.iter().enumerate().map(|(i, chip)| {
                    widgets::chip(
                        chip.clone(),
                        Tone::Grey,
                        (i == 0).then_some(KvIcon::KeyRound),
                        cx,
                    )
                })),
        )
        .when_some(asked.reason.clone(), |card, reason| {
            card.child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(6.0))
                    .text_color(p.text_2)
                    .child(
                        Icon::new(KvIcon::Info)
                            .size(px(14.0))
                            .text_color(p.muted)
                            .mt(px(2.0)),
                    )
                    .child(div().flex_1().min_w_0().child(reason)),
            )
        })
        .child(
            div()
                .flex()
                .justify_end()
                .gap(px(8.0))
                .child(
                    Button::new(("dismiss", id as usize), "Dismiss")
                        .look(Look::Outline)
                        .on_click(move |_, _, cx| dismiss.act(cx, |s| s.dismiss(id)))
                        .build(cx),
                )
                .child(
                    Button::new(("fill-in", id as usize), "Fill in")
                        .icon(KvIcon::Pencil)
                        .look(Look::Primary)
                        .on_click(move |_, _, cx| {
                            fill.act(cx, |s| s.open_form(FormRequest::Request { id }))
                        })
                        .build(cx),
                ),
        )
        .into_any_element()
}

fn draw_row(hub: &Hub, index: usize, row: &Row, menu_open: bool, cx: &App) -> AnyElement {
    let p = theme::current(cx);
    let (kind_icon, kind_tone) = kind_look(row.kind);
    let (mode_text, mode_tone, mode_icon, _) = mode_look(row.mode);
    let name = row.name.clone();
    let toggle = hub.clone();
    let more = div()
        .relative()
        .child(widgets::icon_button(
            ("more", index),
            KvIcon::Ellipsis,
            format!("Actions for {}", row.name),
            cx,
            move |_, _, cx| toggle.act(cx, |s| s.toggle_row_menu(&name)),
        ))
        .when(menu_open, |more| more.child(row_menu(hub, &row.name, cx)));
    div()
        .flex()
        .items_center()
        .gap(px(12.0))
        .px(px(16.0))
        .py(px(11.0))
        .when(index > 0, |r| r.border_t_1().border_color(p.line))
        .child(widgets::stat_icon(kind_icon, kind_tone, cx))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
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
                                .child(row.name.clone()),
                        )
                        .child(widgets::chip(mode_text, mode_tone, Some(mode_icon), cx))
                        .when(row.read_only, |r| {
                            r.child(widgets::chip(
                                "read only",
                                Tone::Teal,
                                Some(KvIcon::Eye),
                                cx,
                            ))
                        }),
                )
                .when_some(row.description.clone(), |r, d| {
                    r.child(div().text_color(p.text_2).child(d))
                })
                .when_some(row.allows.clone(), |r, a| {
                    r.child(
                        div()
                            .text_size(size::SMALL)
                            .text_color(p.muted)
                            .font_family(theme::mono_family())
                            .child(a),
                    )
                })
                .when_some(row.warning.clone(), |r, w| {
                    r.child(
                        div()
                            .flex()
                            .items_start()
                            .gap(px(6.0))
                            .text_size(size::SMALL)
                            .text_color(p.amber)
                            .child(Icon::new(KvIcon::TriangleAlert).size(px(14.0)).mt(px(1.0)))
                            .child(div().flex_1().child(w)),
                    )
                }),
        )
        .child(more)
        .into_any_element()
}

/// A handle's ⋯ menu, drawn over what is below it.
fn row_menu(hub: &Hub, name: &str, cx: &App) -> AnyElement {
    let p = theme::current(cx);
    type Act = fn(&mut WindowState, &str);
    let items: [(KvIcon, &str, Act, bool); 4] = [
        (KvIcon::Eye, "Show value", |s, n| s.ask_reveal(n), false),
        (
            KvIcon::Pencil,
            "Edit",
            |s, n| s.open_form(FormRequest::Edit { name: n.to_owned() }),
            false,
        ),
        (
            KvIcon::SlidersHorizontal,
            "Access policy",
            |s, n| s.open_form(FormRequest::Policy { name: n.to_owned() }),
            false,
        ),
        (KvIcon::Trash2, "Remove", |s, n| s.confirm_remove(n), true),
    ];
    let out = hub.clone();
    let mut menu = div()
        .id("row-menu")
        .occlude()
        // A press anywhere else closes it, as 1.9's did.
        .on_mouse_down_out(move |_, _, cx| {
            out.act(cx, |s| s.row_menu_pressed_out(std::time::Instant::now()))
        })
        .w(px(190.0))
        .flex()
        .flex_col()
        .p(px(5.0))
        .rounded(px(12.0))
        .bg(p.surface)
        .border_1()
        .border_color(p.line_strong)
        .shadow(vec![p.shadow_lg.box_shadow()]);
    for (index, (icon, label, act, danger)) in items.into_iter().enumerate() {
        if danger {
            menu = menu.child(div().my(px(4.0)).h(px(1.0)).bg(p.line));
        }
        let hub = hub.clone();
        let name = name.to_owned();
        let (fg, hover) = if danger {
            (p.red.hsla(), p.red_soft.hsla())
        } else {
            (p.text.hsla(), p.accent_soft.hsla())
        };
        menu = menu.child(
            div()
                .id(("row-action", index))
                .flex()
                .items_center()
                .gap(px(9.0))
                .px(px(10.0))
                .py(px(7.0))
                .rounded(px(8.0))
                .text_color(fg)
                .cursor_pointer()
                .hover(move |s| s.bg(hover))
                .child(Icon::new(icon).size(px(16.0)))
                .child(label)
                .on_click(move |_, _, cx| hub.act(cx, |s| act(s, &name))),
        );
    }
    deferred(
        anchored()
            .anchor(Anchor::TopRight)
            .offset(point(px(34.0), px(4.0)))
            .snap_to_window()
            .child(menu),
    )
    .with_priority(1)
    .into_any_element()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use kv_core::proto::{Overview, Status};

    use super::*;
    use crate::tray::window::{FromPage, Theme, ToPage};

    fn handle(name: &str, kind: SecretKind, mode: Mode) -> HandleInfo {
        HandleInfo {
            name: name.into(),
            kind,
            description: String::new(),
            mode,
            allowed_hosts: vec!["api.example.com".into()],
            allow_plain_http: false,
            allowed_methods: Vec::new(),
            read_only: false,
            allowed_cmds: vec!["terraform".into()],
            grant_ttl: Duration::from_secs(0),
            env_vars: Vec::new(),
            takes_path: false,
            auth: None,
            runs: None,
        }
    }

    fn with(handles: Vec<HandleInfo>, requests: Vec<RequestedHandle>) -> WindowState {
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
                        handle_count: Some(handles.len()),
                        locks_in_secs: None,
                        pending_approvals: 0,
                        devices: Vec::new(),
                    },
                    handles,
                    approvals: Vec::new(),
                    handle_requests: requests,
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
    fn rows_say_what_each_handle_allows_and_filters_narrow_them() {
        let s = with(
            vec![
                handle("openrouter", SecretKind::Http, Mode::Ask),
                handle("aws", SecretKind::Env, Mode::Auto),
            ],
            Vec::new(),
        );
        let all = look(&s, &Filter::default());
        assert_eq!(all.rows.len(), 2);
        assert_eq!(all.rows[0].allows.as_deref(), Some("api.example.com"));
        assert_eq!(all.rows[1].allows.as_deref(), Some("terraform"));
        assert_eq!(all.counts, [2, 1, 0, 1, 0, 0, 0]);

        let found = look(
            &s,
            &Filter {
                query: "ROUTER".into(),
                ..Filter::default()
            },
        );
        assert_eq!(found.rows.len(), 1);
        let none = look(
            &s,
            &Filter {
                mode: Some(Mode::Deny),
                ..Filter::default()
            },
        );
        assert_eq!(none.no_match.as_deref(), Some("No handle matches."));
        let files = look(
            &s,
            &Filter {
                kind: Some(SecretKind::File),
                ..Filter::default()
            },
        );
        assert_eq!(files.no_match.as_deref(), Some("No Files handles yet."));
    }

    #[test]
    fn an_agents_request_is_filled_in_or_dismissed() {
        let requested: RequestedHandle = serde_json::from_value(serde_json::json!({
            "id": 9,
            "client": "cursor\u{202E}",
            "request": {"name": "stripe", "kind": "http", "description": "",
                        "reason": "billing\nreport", "allowed_hosts": ["api.stripe.com"]},
        }))
        .unwrap();
        let mut s = with(Vec::new(), vec![requested]);
        let shown = look(&s, &Filter::default());
        let asked = &shown.asked[0];
        assert_eq!(asked.title, "cursor asked for a handle");
        assert_eq!(asked.chips, ["stripe", "api.stripe.com"]);
        assert_eq!(asked.reason.as_deref(), Some("Why: billing report"));
        s.open_form(FormRequest::Request { id: 9 });
        s.dismiss(9);
        assert_eq!(
            s.take_outbox(),
            vec![
                FromPage::OpenForm {
                    form: FormRequest::Request { id: 9 }
                },
                FromPage::Dismiss { id: 9 },
            ]
        );
    }

    #[test]
    fn the_row_menu_opens_one_at_a_time_and_its_choices_close_it() {
        let mut s = with(vec![handle("aws", SecretKind::Env, Mode::Ask)], Vec::new());
        s.toggle_row_menu("aws");
        assert_eq!(s.row_menu.as_deref(), Some("aws"));
        s.toggle_row_menu("aws");
        assert_eq!(s.row_menu, None);
        s.toggle_row_menu("aws");
        s.open_form(FormRequest::Policy { name: "aws".into() });
        assert_eq!(s.row_menu, None);
    }
}
