//! The full window once kv is unlocked: the top bar (the screen's title,
//! the status pill with the lock countdown, Settings, Lock and Hide), the
//! tabs with what waits on each, the toast, the screen, and the foot (the
//! keys, and Quit). Esc hides the window; ⌘ or Ctrl with 1 to 6 goes to
//! Home, Approvals, Handles, Shares, Audit and Settings.

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, AppContext, Context, Entity, FocusHandle, Focusable, FontWeight,
    InteractiveElement, IntoElement, KeyDownEvent, MouseButton, ParentElement, Render,
    ScrollHandle, SharedString, StatefulInteractiveElement, Styled, Window, WindowControlArea, div,
    img, px,
};
use gpui_component::Icon;
use gpui_component::scroll::ScrollableElement;
use tokio::sync::mpsc::UnboundedSender;

use super::audit::AuditView;
use super::dialogs::{self, RevealView};
use super::file::FileView;
use super::form::FormDialog;
use super::handles::HandlesView;
use super::icons::{KvIcon, LOGO};
use super::import::ImportView;
use super::menu::Intent;
use super::settings;
use super::shares::{ShareView, SharesView};
use super::state::ShareStep;
use super::state::{Screen, WindowState};
use super::theme::{self, size};
use super::widgets::{self, Button, Look};
use super::{Hub, UiEvent, approvals, home, text};
use crate::forms::FormView;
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
    /// Esc with a dialog or a menu up: the top one closes.
    Dismiss,
    /// `/`: the find field on Handles.
    Find,
}

/// The frame's keys. With a dialog open, Esc closes it and the rest are
/// the dialog's; `/` is only a key when nothing is being typed into.
pub fn key(
    state: &WindowState,
    key: &str,
    secondary: bool,
    modified: bool,
    typing: bool,
) -> Option<Key> {
    let dialog = state.busy() || state.reveal.is_some();
    match key {
        "escape" if !modified && (dialog || state.row_menu.is_some()) => Some(Key::Dismiss),
        _ if dialog => None,
        "escape" if !modified => Some(Key::Hide),
        "/" if !secondary && !typing => Some(Key::Find),
        digit if secondary => {
            let n: usize = digit.parse().ok()?;
            SCREENS.get(n.checked_sub(1)?).copied().map(Key::Go)
        }
        _ => None,
    }
}

/// Esc with a dialog up: the confirmation, then the value, then the form,
/// then a row's menu.
pub fn dismiss(state: &mut WindowState) {
    if state.confirm.is_some() {
        state.cancel_confirm();
    } else if state.reveal.is_some() {
        state.close_reveal();
    } else if state.form.is_some() {
        state.close_form(true);
    } else if state.update_dialog.is_some() {
        state.close_update();
    } else if state.share.is_some() {
        state.close_share();
    } else if state.import.is_some() {
        state.close_import(true);
    } else if state.file.is_some() {
        state.close_file(true);
    } else {
        state.close_row_menu();
    }
}

/// The frame.
pub struct AppView {
    hub: Hub,
    events: UnboundedSender<UiEvent>,
    focus: FocusHandle,
    handles: Entity<HandlesView>,
    /// The form on show, and the view it was drawn from: a new view is a
    /// new form.
    form: Option<(FormView, Entity<FormDialog>)>,
    reveal: Option<Entity<RevealView>>,
    shares: Entity<SharesView>,
    audit: Entity<AuditView>,
    /// The share dialog on show, and its step.
    share: Option<(ShareStep, Entity<ShareView>)>,
    import: Option<Entity<ImportView>>,
    file: Option<Entity<FileView>>,
    /// The body's scroll, and the screen it was last drawn for: a new
    /// screen starts at its top, as 1.9's did.
    scroll: ScrollHandle,
    scrolled_for: Option<Screen>,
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
        let handles = {
            let hub = hub.clone();
            cx.new(|cx| HandlesView::new(hub, window, cx))
        };
        let shares = {
            let hub = hub.clone();
            cx.new(|_| SharesView::new(hub))
        };
        let audit = {
            let hub = hub.clone();
            cx.new(|cx| AuditView::new(hub, window, cx))
        };
        Self {
            hub,
            events,
            focus,
            handles,
            form: None,
            reveal: None,
            import: None,
            file: None,
            scroll: ScrollHandle::new(),
            scrolled_for: None,
            shares,
            share: None,
            audit,
        }
    }

    /// The dialogs' views follow the state: made when one opens, dropped
    /// (with what was typed) when it closes.
    fn sync_dialogs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let state = self.hub.read(cx);
        let wanted = state.form.as_ref().map(|f| f.view.clone());
        let revealing = state.reveal.is_some();
        let (importing, keeping) = (state.import.is_some(), state.file.is_some());
        let sharing = state.share.as_ref().map(|s| s.step);
        match sharing {
            Some(step) if self.share.as_ref().is_none_or(|(had, _)| *had != step) => {
                let hub = self.hub.clone();
                let view = cx.new(|cx| ShareView::new(hub, step, window, cx));
                self.share = Some((step, view));
            }
            Some(_) => {}
            None => {
                if self.share.take().is_some() {
                    window.focus(&self.focus, cx);
                }
            }
        }
        match wanted {
            Some(view) if self.form.as_ref().is_none_or(|(had, _)| *had != view) => {
                let hub = self.hub.clone();
                let shown = view.clone();
                let dialog = cx.new(|cx| FormDialog::new(hub, shown, window, cx));
                self.form = Some((view, dialog));
            }
            Some(_) => {}
            None => {
                if self.form.take().is_some() {
                    window.focus(&self.focus, cx);
                }
            }
        }
        if importing && self.import.is_none() {
            let hub = self.hub.clone();
            self.import = Some(cx.new(|cx| ImportView::new(hub, window, cx)));
        } else if !importing && self.import.take().is_some() {
            window.focus(&self.focus, cx);
        }
        if keeping && self.file.is_none() {
            let hub = self.hub.clone();
            self.file = Some(cx.new(|cx| FileView::new(hub, window, cx)));
        } else if !keeping && self.file.take().is_some() {
            window.focus(&self.focus, cx);
        }
        if revealing && self.reveal.is_none() {
            let hub = self.hub.clone();
            self.reveal = Some(cx.new(|cx| RevealView::new(hub, window, cx)));
        } else if !revealing && self.reveal.take().is_some() {
            window.focus(&self.focus, cx);
        }
    }
}

impl Focusable for AppView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_dialogs(window, cx);
        // When what had the keyboard is gone (a dialog's field after its
        // result shows), the frame takes it, so Esc and the keys still work.
        if window.focused(cx).is_none() {
            window.focus(&self.focus, cx);
        }
        let p = theme::current(cx);
        let state = self.hub.read(cx);
        let shown = look(state);
        let screen = state.screen;
        if self.scrolled_for != Some(screen) {
            self.scrolled_for = Some(screen);
            self.scroll.set_offset(gpui::point(px(0.0), px(0.0)));
        }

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
                    // A press on a button is the button's, not a move: it
                    // stops here (macOS), and the buttons hide the bar's
                    // drag area behind them (Windows).
                    .id("top-buttons")
                    .occlude()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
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
            })
            // The window has no frame on macOS and Windows, so the top bar
            // is its handle, as the page's was in 1.9: pressing on it,
            // outside its buttons, moves the window, which then stays up
            // where the user put it.
            // macOS moves it from the press; Windows from the drag area.
            .when(cfg!(not(target_os = "linux")), |bar| {
                bar.window_control_area(WindowControlArea::Drag)
                    .on_mouse_down(MouseButton::Left, |_, window, _| window.start_window_move())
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
            Screen::Tab(Tab::Handles) => self.handles.clone().into_any_element(),
            Screen::Tab(Tab::Shares) => self.shares.clone().into_any_element(),
            Screen::Tab(Tab::Audit) => self.audit.clone().into_any_element(),
            Screen::Settings => settings::render(&self.hub, cx),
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
                    .on_click(move |_, _, cx| quit.act(cx, WindowState::ask_quit))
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

        let confirm = self
            .hub
            .read(cx)
            .confirm
            .clone()
            .map(|asked| dialogs::confirm(&self.hub, &asked, cx));
        let form = self.form.as_ref().map(|(_, dialog)| dialog.clone());
        let reveal = self.reveal.clone();
        let import = self.import.clone();
        let share = self.share.as_ref().map(|(_, view)| view.clone());
        let update = settings::update_dialog(&self.hub, cx);
        let file = self.file.clone();

        let (hub, events, handles) = (self.hub.clone(), self.events.clone(), self.handles.clone());
        let audit = self.audit.clone();
        let own_focus = self.focus.clone();
        div()
            .id("app")
            .track_focus(&self.focus)
            .on_key_down(move |event: &KeyDownEvent, window, cx| {
                let keystroke = &event.keystroke;
                let secondary = keystroke.modifiers.secondary(cx);
                let typing = window.focused(cx).is_some() && !own_focus.is_focused(window);
                let pressed = key(
                    hub.read(cx),
                    &keystroke.key,
                    secondary,
                    keystroke.modifiers.modified(),
                    typing,
                );
                match pressed {
                    Some(Key::Go(to)) => hub.act(cx, |s| s.go(to)),
                    Some(Key::Dismiss) => hub.act(cx, dismiss),
                    // On the Audit log, its search; anywhere else, Handles'.
                    Some(Key::Find) if hub.read(cx).screen == Screen::Tab(Tab::Audit) => {
                        audit.update(cx, |view, cx| view.focus_search(window, cx));
                    }
                    Some(Key::Find) => {
                        hub.act(cx, |s| s.go(Screen::Tab(Tab::Handles)));
                        handles.update(cx, |view, cx| view.focus_find(window, cx));
                    }
                    // A search with text in it clears first, as in 1.9.
                    Some(Key::Hide)
                        if handles.update(cx, |view, cx| view.clear_search(window, cx))
                            || audit.update(cx, |view, cx| view.clear_search(window, cx)) => {}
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
                    .flex_1()
                    .min_h_0()
                    .relative()
                    .child(
                        div()
                            .id("scroll")
                            .size_full()
                            .track_scroll(&self.scroll)
                            // A row's menu is placed by its button; when the list
                            // moves, the menu goes, as in 1.9.
                            .on_scroll({
                                let hub = self.hub.clone();
                                move |_, _, cx| {
                                    if hub.read(cx).row_menu.is_some() {
                                        hub.act(cx, WindowState::close_row_menu);
                                    }
                                }
                            })
                            .overflow_y_scroll()
                            .child(div().pt(px(12.0)).px(px(20.0)).pb(px(20.0)).child(body)),
                    )
                    .vertical_scrollbar(&self.scroll),
            )
            .child(foot)
            .children(toast)
            .children(form)
            .children(share)
            .children(update)
            .children(import)
            .children(file)
            .children(reveal)
            .children(confirm)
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
    fn keys_switch_tabs_and_esc_hides_or_closes_the_dialog() {
        let mut s = unlocked(None);
        let k = |s: &WindowState, key_name: &str, secondary: bool, typing: bool| {
            key(s, key_name, secondary, secondary, typing)
        };
        assert_eq!(k(&s, "escape", false, false), Some(Key::Hide));
        assert_eq!(
            k(&s, "2", true, false),
            Some(Key::Go(Screen::Tab(Tab::Approvals)))
        );
        assert_eq!(k(&s, "6", true, false), Some(Key::Go(Screen::Settings)));
        assert_eq!(k(&s, "7", true, false), None);
        assert_eq!(k(&s, "0", true, false), None);
        assert_eq!(k(&s, "2", false, false), None, "a digit alone is typing");
        assert_eq!(k(&s, "/", false, false), Some(Key::Find));
        assert_eq!(k(&s, "/", false, true), None, "a / typed into a field");

        s.toggle_row_menu("aws");
        assert_eq!(k(&s, "escape", false, false), Some(Key::Dismiss));
        dismiss(&mut s);
        assert_eq!(s.row_menu, None);

        s.confirm_remove("aws");
        assert_eq!(k(&s, "escape", false, false), Some(Key::Dismiss));
        assert_eq!(k(&s, "1", true, false), None, "the dialog has the keys");
        assert_eq!(k(&s, "/", false, false), None);
        dismiss(&mut s);
        assert!(s.confirm.is_none());
        assert!(s.take_outbox().is_empty(), "Esc is Cancel: nothing removed");
    }
}
