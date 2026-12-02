//! The full window once kv is unlocked: the top bar (the screen's title,
//! the status pill with the lock countdown, Settings, Lock and Hide), the
//! tabs with what waits on each, the toast, the screen, and the foot (the
//! keys, and Quit). Esc hides the window; ⌘ or Ctrl with 1 to 6 goes to
//! Home, Approvals, Handles, Shares, Audit and Settings.

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, Context, FocusHandle, Focusable, FontWeight, InteractiveElement, IntoElement,
    KeyDownEvent, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Window,
    div, img, px,
};
use gpui_component::Icon;
use gpui_component::scroll::ScrollableElement;
use tokio::sync::mpsc::UnboundedSender;

use super::icons::{KvIcon, LOGO};
use super::menu::Intent;
use super::state::{Screen, WindowState};
use super::theme::{self, size};
use super::widgets::{self, Button, Look};
use super::{Hub, UiEvent, approvals, home, text};
use crate::tray::window::Tab;

/// Below this many seconds the pill says only how long is left, in amber.
pub const SOON_SECS: u64 = 600;

/// The screens in the order ⌘1 to ⌘6 reach them.
pub const SCREENS: [Screen; 6] = [
    Screen::Tab(Tab::Home),
    Screen::Tab(Tab::Approvals),
    Screen::Tab(Tab::Handles),
    Screen::Tab(Tab::Shares),
    Screen::Tab(Tab::Audit),
    Screen::Settings,
];

/// What the frame shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub title: &'static str,
    pub status: String,
    /// Under ten minutes left: the pill turns amber.
    pub soon: bool,
    /// What waits on Approvals and on Handles.
    pub approvals: usize,
    pub requests: usize,
    pub toast: Option<String>,
    pub hints: String,
}

pub fn title(screen: Screen) -> &'static str {
    match screen {
        Screen::Tab(Tab::Home) => "Home",
        Screen::Tab(Tab::Approvals) => "Approvals",
        Screen::Tab(Tab::Handles) => "Handles",
        Screen::Tab(Tab::Shares) => "Shares",
        Screen::Tab(Tab::Audit) => "Audit log",
        Screen::Settings => "Settings",
    }
}

pub fn look(state: &WindowState) -> Shown {
    let overview = state.overview.as_ref();
    let secs = overview.and_then(|o| o.status.locks_in_secs);
    let soon = secs.is_some_and(|secs| secs < SOON_SECS);
    // The lock countdown is a security fact: it lives in the status pill.
    let status = match secs {
        Some(secs) if soon => format!("Locks in {}", text::duration(secs)),
        Some(secs) => format!("Unlocked · locks in {}", text::duration(secs)),
        None => "Unlocked".into(),
    };
    Shown {
        title: title(state.screen),
        status,
        soon,
        approvals: overview.map_or(0, |o| o.approvals.len()),
        requests: overview.map_or(0, |o| o.handle_requests.len()),
        toast: state.toast.as_ref().map(|(text, _)| text.clone()),
        hints: format!("Esc hides · {}1–6 switch tabs · / search", text::modifier()),
    }
}

/// What a key asks of the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Go(Screen),
    Hide,
}

/// The frame's keys: with a dialog open, the dialog has them.
pub fn key(state: &WindowState, key: &str, secondary: bool, modified: bool) -> Option<Key> {
    if state.busy() || state.reveal.is_some() {
        return None;
    }
    match key {
        "escape" if !modified => Some(Key::Hide),
        digit if secondary => {
            let n: usize = digit.parse().ok()?;
            SCREENS.get(n.checked_sub(1)?).copied().map(Key::Go)
        }
        _ => None,
    }
}

/// The frame.
pub struct AppView {
    hub: Hub,
    events: UnboundedSender<UiEvent>,
    focus: FocusHandle,
}

impl AppView {
    pub fn new(
        hub: Hub,
        events: UnboundedSender<UiEvent>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        Self { hub, events, focus }
    }
}

impl Focusable for AppView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for AppView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let state = self.hub.read(cx);
        let shown = look(state);
        let screen = state.screen;

        let hide = {
            let events = self.events.clone();
            move || {
                let _ = events.send(UiEvent::Intent(Intent::HideWindow));
            }
        };

        let round = |id: &'static str, icon: KvIcon, label: &'static str| {
            let edge = p.line_strong.hsla();
            let label: SharedString = label.into();
            div()
                .id(id)
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .size(px(36.0))
                .rounded_full()
                .bg(p.glass)
                .border_1()
                .border_color(p.line)
                .text_color(p.text_2)
                .cursor_pointer()
                .hover(move |s| s.border_color(edge))
                .tooltip(move |window, cx| {
                    gpui_component::tooltip::Tooltip::new(label.clone()).build(window, cx)
                })
                .child(Icon::new(icon).size(px(17.0)))
        };
        let (pill_bg, pill_fg) = if shown.soon {
            (p.amber_soft, p.amber)
        } else {
            (p.green_soft, p.green)
        };
        let topbar = div()
            .flex()
            .items_center()
            .gap(px(12.0))
            .pt(px(16.0))
            .px(px(20.0))
            .pb(px(12.0))
            .child(img(LOGO).size(px(44.0)).flex_none())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .items_start()
                    .gap(px(3.0))
                    .child(
                        div()
                            .text_size(px(19.0))
                            .font_weight(FontWeight::BOLD)
                            .child(shown.title),
                    )
                    .child(
                        div()
                            .id("brand-status")
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .px(px(9.0))
                            .py(px(1.0))
                            .rounded(size::PILL)
                            .bg(pill_bg)
                            .text_color(pill_fg)
                            .text_size(size::SMALL)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(div().size(px(7.0)).rounded_full().bg(pill_fg))
                            .child(shown.status.clone()),
                    ),
            )
            .child({
                let (settings, lock) = (self.hub.clone(), self.hub.clone());
                let hide = hide.clone();
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        round("settings", KvIcon::Settings, "Settings")
                            .on_click(move |_, _, cx| settings.act(cx, |s| s.go(Screen::Settings))),
                    )
                    .child(
                        round("lock", KvIcon::Lock, "Lock now")
                            .on_click(move |_, _, cx| lock.act(cx, WindowState::lock)),
                    )
                    .child(
                        round("hide", KvIcon::X, "Hide (Esc)")
                            .ml(px(14.0))
                            .on_click(move |_, _, _| hide()),
                    )
            });

        let tab = |index: usize, icon: KvIcon, label: &'static str, count: usize| {
            let to = SCREENS[index];
            let current = to == screen;
            let hub = self.hub.clone();
            let edge = p.line_strong.hsla();
            div()
                .id(("tab", index))
                .flex()
                .flex_1()
                .items_center()
                .justify_center()
                .gap(px(7.0))
                .min_h(px(34.0))
                .px(px(10.0))
                .rounded(size::PILL)
                .border_1()
                .border_color(gpui::transparent_black())
                .text_color(if current { p.text } else { p.text_2 })
                .font_weight(FontWeight::SEMIBOLD)
                .cursor_pointer()
                .when(current, |t| t.bg(p.surface_2).border_color(edge))
                .when(!current, |t| t.hover(move |s| s.border_color(edge)))
                .child(Icon::new(icon).size(px(16.0)))
                .child(label)
                .when(count > 0, |t| {
                    t.child(
                        div()
                            .min_w(px(19.0))
                            .px(px(6.0))
                            .rounded(size::PILL)
                            .bg(p.badge_bg)
                            .text_color(p.badge_fg)
                            .text_size(px(11.0))
                            .font_weight(FontWeight::BOLD)
                            .flex()
                            .justify_center()
                            .child(count.to_string()),
                    )
                })
                .on_click(move |_, _, cx| hub.act(cx, |s| s.go(to)))
        };
        let tabs = div()
            .flex()
            .gap(px(4.0))
            .mx(px(20.0))
            .mb(px(6.0))
            .p(px(4.0))
            .rounded(size::PILL)
            .bg(p.glass)
            .border_1()
            .border_color(p.line)
            .child(tab(0, KvIcon::House, "Home", 0))
            .child(tab(1, KvIcon::ShieldCheck, "Approvals", shown.approvals))
            .child(tab(2, KvIcon::KeyRound, "Handles", shown.requests))
            .child(tab(3, KvIcon::Share2, "Shares", 0))
            .child(tab(4, KvIcon::ScrollText, "Audit", 0));

        let body: AnyElement = match screen {
            Screen::Tab(Tab::Home) => home::render(&self.hub, cx),
            Screen::Tab(Tab::Approvals) => approvals::render(&self.hub, cx),
            other => div()
                .pt(px(40.0))
                .flex()
                .justify_center()
                .text_color(p.muted)
                .child(title(other))
                .into_any_element(),
        };

        let quit = self.hub.clone();
        let foot = div()
            .flex()
            .items_center()
            .gap(px(10.0))
            .pt(px(6.0))
            .pr(px(14.0))
            .pb(px(10.0))
            .pl(px(20.0))
            .child(
                div()
                    .flex_1()
                    .text_color(p.muted)
                    .text_size(size::SMALL)
                    .child(shown.hints.clone()),
            )
            .child(
                Button::new("quit", "Quit")
                    .icon(KvIcon::Power)
                    .look(Look::Danger)
                    .on_click(move |_, _, cx| quit.act(cx, WindowState::quit))
                    .build(cx),
            );

        let toast = shown.toast.clone().map(|message| {
            let hub = self.hub.clone();
            div()
                .absolute()
                .top(px(14.0))
                .right(px(150.0))
                .max_w(px(420.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .pl(px(14.0))
                .pr(px(6.0))
                .py(px(6.0))
                .rounded(size::RADIUS)
                .bg(p.surface)
                .border_1()
                .border_color(p.line_strong)
                .shadow(vec![p.shadow_lg.box_shadow()])
                .child(
                    Icon::new(KvIcon::CircleAlert)
                        .size(px(16.0))
                        .text_color(p.accent),
                )
                // Plain text: a message can quote what an agent sent.
                .child(div().flex_1().min_w_0().child(message))
                .child(widgets::icon_button(
                    "toast-x",
                    KvIcon::X,
                    "Dismiss",
                    cx,
                    move |_, _, cx| hub.act(cx, |s| s.toast = None),
                ))
        });

        let (hub, events) = (self.hub.clone(), self.events.clone());
        div()
            .id("app")
            .track_focus(&self.focus)
            .on_key_down(move |event: &KeyDownEvent, window, cx| {
                let keystroke = &event.keystroke;
                let secondary = keystroke.modifiers.secondary(cx);
                let pressed = key(
                    hub.read(cx),
                    &keystroke.key,
                    secondary,
                    keystroke.modifiers.modified(),
                );
                match pressed {
                    Some(Key::Go(to)) => hub.act(cx, |s| s.go(to)),
                    Some(Key::Hide) => {
                        let _ = events.send(UiEvent::Intent(Intent::HideWindow));
                    }
                    None => return,
                }
                window.prevent_default();
                cx.stop_propagation();
            })
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(p.bg)
            .text_color(p.text)
            .text_size(size::TEXT)
            .child(topbar)
            .child(tabs)
            .child(
                div()
                    .id("scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scrollbar()
                    .child(div().pt(px(12.0)).px(px(20.0)).pb(px(20.0)).child(body)),
            )
            .child(foot)
            .children(toast)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use kv_core::proto::{Overview, Status};

    use super::*;
    use crate::tray::window::{Theme, ToPage};

    fn unlocked(locks_in_secs: Option<u64>) -> WindowState {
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
                        locks_in_secs,
                        pending_approvals: 0,
                        devices: Vec::new(),
                    },
                    handles: Vec::new(),
                    approvals: Vec::new(),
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

    #[test]
    fn the_pill_carries_the_lock_countdown_and_turns_amber_near_the_end() {
        assert_eq!(look(&unlocked(None)).status, "Unlocked");
        let later = look(&unlocked(Some(7 * 3600 + 52 * 60)));
        assert_eq!(later.status, "Unlocked · locks in 7h 52m");
        assert!(!later.soon);
        let soon = look(&unlocked(Some(180)));
        assert_eq!(soon.status, "Locks in 3m");
        assert!(soon.soon);
    }

    #[test]
    fn titles_follow_the_screen() {
        let mut s = unlocked(None);
        assert_eq!(look(&s).title, "Home");
        s.go(Screen::Tab(Tab::Audit));
        assert_eq!(look(&s).title, "Audit log");
        s.go(Screen::Settings);
        assert_eq!(look(&s).title, "Settings");
    }

    #[test]
    fn keys_switch_tabs_and_esc_hides_unless_a_dialog_has_them() {
        let mut s = unlocked(None);
        assert_eq!(key(&s, "escape", false, false), Some(Key::Hide));
        assert_eq!(
            key(&s, "2", true, true),
            Some(Key::Go(Screen::Tab(Tab::Approvals)))
        );
        assert_eq!(key(&s, "6", true, true), Some(Key::Go(Screen::Settings)));
        assert_eq!(key(&s, "7", true, true), None);
        assert_eq!(key(&s, "0", true, true), None);
        assert_eq!(key(&s, "2", false, false), None, "a digit alone is typing");
        s.confirm = Some(crate::tray::gui::state::Confirm {
            title: "Remove aws?".into(),
            text: String::new(),
            label: "Remove".into(),
            sends: crate::tray::window::FromPage::Lock,
        });
        assert_eq!(key(&s, "escape", false, false), None);
        assert_eq!(key(&s, "1", true, true), None);
    }
}
