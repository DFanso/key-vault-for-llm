//! The flyout (`tray-menu.png`): kv's small menu beside the tray icon, in
//! the window's style. What is waiting on the user, Open kv, Lock or
//! Unlock, Start at login, the update on offer, and Quit. Esc and its ×
//! hide it; Open kv and the waiting banner open the full window.

use gpui::{
    App, Context, FocusHandle, Focusable, FontWeight, InteractiveElement, IntoElement,
    KeyDownEvent, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Window,
    div, img, px,
};
use gpui_component::Icon;
use tokio::sync::mpsc::UnboundedSender;

use super::icons::{KvIcon, LOGO};
use super::state::WindowState;
use super::text;
use super::theme::{self, size};
use super::widgets::{self, Tone};
use super::{Hub, UiEvent};
use crate::tray::window::Tab;

/// What the menu does on the window side, for the shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    /// Hide the flyout and open the full window, on `Some` tab once
    /// unlocked.
    Expand(Option<Tab>),
    /// Hide the flyout.
    Hide,
    /// Hide the full window (its × or Esc). GPUI has no hidden window, so
    /// it closes, as the user closing it would.
    HideWindow,
}

/// The banner under the head: what is waiting on the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Banner {
    pub tone: Tone,
    pub icon: KvIcon,
    pub title: String,
    pub note: String,
    /// Where a click on it goes; `None` when there is nowhere to go.
    pub to: Option<Tab>,
}

/// What the menu shows, from the window's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub status: String,
    /// The status dot is grey: kv is locked.
    pub off: bool,
    pub banner: Banner,
    pub lock_icon: KvIcon,
    pub lock_label: String,
    /// Not while a device prompt is up.
    pub lock_disabled: bool,
    pub login: bool,
    /// "Update to kv 2.0.1…", when one is on offer.
    pub update: Option<String>,
}

pub fn look(state: &WindowState) -> Shown {
    let overview = state.overview.as_ref().filter(|_| !state.locked);
    let prompting = state.waiting_for_device && state.device.is_some();
    let secs = overview.and_then(|o| o.status.locks_in_secs);
    let status = match (&state.device, secs) {
        (Some(device), _) if prompting => format!("Waiting for {device}…"),
        _ if state.locked => "Locked".into(),
        (_, Some(secs)) => format!("Unlocked · locks in {}", text::duration(secs)),
        _ => "Unlocked".into(),
    };
    let approvals = overview.map_or(0, |o| o.approvals.len());
    let asked = overview.map_or(0, |o| o.handle_requests.len());
    let banner = if state.locked {
        Banner {
            tone: Tone::Grey,
            icon: KvIcon::Lock,
            title: "kv is locked".into(),
            note: "Unlock to see what agents ask for.".into(),
            to: None,
        }
    } else if approvals > 0 {
        Banner {
            tone: Tone::Amber,
            icon: KvIcon::Bell,
            title: text::count(approvals, "request waiting", "requests waiting"),
            note: "Review them in kv".into(),
            to: Some(Tab::Approvals),
        }
    } else if asked > 0 {
        Banner {
            tone: Tone::Amber,
            icon: KvIcon::Bell,
            title: text::count(asked, "handle asked for", "handles asked for"),
            note: "Fill them in in kv".into(),
            to: Some(Tab::Handles),
        }
    } else {
        Banner {
            tone: Tone::Green,
            icon: KvIcon::CircleCheck,
            title: "Nothing waiting".into(),
            note: "No agent needs you right now.".into(),
            to: None,
        }
    };
    let (lock_icon, lock_label) = match (&state.device, state.locked) {
        (_, false) => (KvIcon::Lock, "Lock kv".to_owned()),
        (Some(device), true) => (KvIcon::Fingerprint, format!("Unlock with {device}")),
        (None, true) => (KvIcon::LockOpen, "Unlock kv…".to_owned()),
    };
    Shown {
        status,
        off: state.locked,
        banner,
        lock_icon,
        lock_label,
        lock_disabled: prompting,
        login: state.login,
        update: state
            .update
            .as_ref()
            .map(|version| format!("Update to kv {version}…")),
    }
}

/// A row of the menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    Banner,
    Open,
    Lock,
    Login,
    Update,
    Quit,
    Hide,
}

/// What pressing `item` does: it changes the state (which queues what the
/// tray hears), and returns what the shell does with the windows.
pub fn press(state: &mut WindowState, item: Item) -> Option<Intent> {
    match item {
        Item::Banner => look(state).banner.to.map(|tab| Intent::Expand(Some(tab))),
        Item::Open => Some(Intent::Expand(None)),
        Item::Lock if look(state).lock_disabled => None,
        Item::Lock if !state.locked => {
            state.lock();
            None
        }
        Item::Lock if state.device.is_some() => {
            state.device_unlock();
            None
        }
        // No device: the full window asks for the passphrase.
        Item::Lock => Some(Intent::Expand(None)),
        Item::Login => {
            let on = !state.login;
            state.set_login(on);
            None
        }
        Item::Update => {
            state.offer_update();
            None
        }
        Item::Quit => {
            state.quit();
            None
        }
        Item::Hide => Some(Intent::Hide),
    }
}

/// The flyout's view.
pub struct MenuView {
    hub: Hub,
    events: UnboundedSender<UiEvent>,
    focus: FocusHandle,
}

impl MenuView {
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

    fn press(&self, item: Item, cx: &mut App) {
        let mut intent = None;
        self.hub.act(cx, |state| intent = press(state, item));
        if let Some(intent) = intent {
            let _ = self.events.send(UiEvent::Intent(intent));
        }
    }
}

impl Focusable for MenuView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for MenuView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let shown = look(self.hub.read(cx));
        let this = cx.entity().downgrade();
        let on = move |item: Item| {
            let this = this.clone();
            move |_: &gpui::ClickEvent, _: &mut Window, cx: &mut App| {
                let _ = this.update(cx, |view, cx| view.press(item, cx));
            }
        };

        let head = div()
            .flex()
            .items_center()
            .gap(px(10.0))
            .pl(px(4.0))
            .child(img(LOGO).size(px(34.0)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .text_size(px(15.0))
                            .font_weight(FontWeight::BOLD)
                            .child("kv"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .text_size(size::SMALL)
                            .text_color(p.muted)
                            .child(div().size(px(8.0)).rounded_full().bg(if shown.off {
                                p.muted
                            } else {
                                p.green
                            }))
                            .child(shown.status.clone()),
                    ),
            )
            .child(
                div()
                    .id("menu-hide")
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(26.0))
                    .rounded_full()
                    .text_color(p.text_2)
                    .cursor_pointer()
                    .hover({
                        let (fg, bg) = (p.accent.hsla(), p.accent_soft.hsla());
                        move |s| s.text_color(fg).bg(bg)
                    })
                    .child(Icon::new(KvIcon::X).size(px(14.0)))
                    .on_click(on(Item::Hide)),
            );

        let banner = shown.banner.clone();
        let mut banner_row = div()
            .id("menu-waiting")
            .flex()
            .items_center()
            .gap(px(12.0))
            .w_full()
            .px(px(12.0))
            .py(px(10.0))
            .rounded(px(14.0))
            .border_1()
            .border_color(p.line)
            .bg(p.glass)
            .shadow(vec![p.shadow.box_shadow()])
            .child(widgets::stat_icon(banner.icon, banner.tone, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(div().font_weight(FontWeight::BOLD).child(banner.title))
                    .child(
                        div()
                            .text_size(size::SMALL)
                            .text_color(p.muted)
                            .font_weight(FontWeight::MEDIUM)
                            .child(banner.note),
                    ),
            );
        if banner.to.is_some() {
            let edge = p.accent.hsla();
            banner_row = banner_row
                .cursor_pointer()
                .hover(move |s| s.border_color(edge))
                .child(
                    Icon::new(KvIcon::ChevronRight)
                        .size(px(16.0))
                        .text_color(p.muted),
                )
                .on_click(on(Item::Banner));
        }

        let row = |id: &'static str,
                   icon: KvIcon,
                   label: SharedString,
                   item: Item,
                   danger: bool,
                   disabled: bool| {
            let (fg, icon_fg) = if danger {
                (p.red.hsla(), p.red.hsla())
            } else {
                (p.text.hsla(), p.text_2.hsla())
            };
            let mut node = div()
                .id(id)
                .flex()
                .items_center()
                .gap(px(12.0))
                .w_full()
                .min_h(px(38.0))
                .px(px(10.0))
                .py(px(6.0))
                .rounded(px(10.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(fg)
                .child(Icon::new(icon).size(px(18.0)).text_color(icon_fg))
                .child(div().flex_1().child(label));
            if disabled {
                node = node.opacity(0.55);
            } else {
                let (hover_fg, hover_bg) = if danger {
                    (p.red.hsla(), p.red_soft.hsla())
                } else {
                    (p.accent.hsla(), p.accent_soft.hsla())
                };
                node = node
                    .cursor_pointer()
                    .hover(move |s| s.text_color(hover_fg).bg(hover_bg))
                    .on_click(on(item));
            }
            node
        };

        let mut list = div()
            .flex()
            .flex_col()
            .gap(px(2.0))
            .p(px(6.0))
            .rounded(px(14.0))
            .border_1()
            .border_color(p.line)
            .bg(p.glass)
            .shadow(vec![p.shadow.box_shadow()])
            .child(row(
                "menu-open",
                KvIcon::AppWindow,
                "Open kv".into(),
                Item::Open,
                false,
                false,
            ))
            .child(row(
                "menu-lock",
                shown.lock_icon,
                shown.lock_label.clone().into(),
                Item::Lock,
                false,
                shown.lock_disabled,
            ))
            .child(
                row(
                    "menu-login",
                    KvIcon::Power,
                    "Start at login".into(),
                    Item::Login,
                    false,
                    false,
                )
                .child(widgets::switch(shown.login, true, cx)),
            )
            .child(div().h(px(1.0)).mx(px(8.0)).my(px(4.0)).bg(p.line));
        if let Some(update) = shown.update.clone() {
            let accent = p.accent.hsla();
            list = list.child(
                row(
                    "menu-update",
                    KvIcon::Download,
                    update.into(),
                    Item::Update,
                    false,
                    false,
                )
                .text_color(accent),
            );
        }
        list = list.child(row(
            "menu-quit",
            KvIcon::LogOut,
            "Quit kv tray".into(),
            Item::Quit,
            true,
            false,
        ));

        let hub_events = self.events.clone();
        div()
            .track_focus(&self.focus)
            .on_key_down(move |event: &KeyDownEvent, _, _| {
                if event.keystroke.key == "escape" {
                    let _ = hub_events.send(UiEvent::Intent(Intent::Hide));
                }
            })
            .size_full()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(14.0))
            .bg(p.bg)
            .text_color(p.text)
            .text_size(size::TEXT)
            .child(head)
            .child(banner_row)
            .child(list)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use kv_core::proto::{Overview, Status};

    use super::*;
    use crate::tray::window::{FromPage, Theme, ToPage};

    fn state(locked: bool, device: Option<&str>, approvals: usize) -> WindowState {
        let overview = Overview {
            status: Status {
                vault_exists: true,
                locked,
                handle_count: Some(0),
                locks_in_secs: Some(7 * 3600 + 59 * 60),
                pending_approvals: approvals,
                devices: Vec::new(),
            },
            handles: Vec::new(),
            approvals: (0..approvals as u64)
                .map(|id| kv_core::proto::Approval {
                    id,
                    client: None,
                    tool: "exec".into(),
                    handles: vec!["gh".into()],
                    detail: "[\"gh\"]".into(),
                    cwd: None,
                    env_vars: Vec::new(),
                    headers: None,
                    body: None,
                    can_grant: false,
                    session_scope: None,
                    expires_in_secs: 60,
                })
                .collect(),
            handle_requests: Vec::new(),
            role_warnings: Default::default(),
            shares: Default::default(),
        };
        let mut s = WindowState::default();
        s.apply(
            ToPage::State {
                locked,
                device: device.map(str::to_owned),
                waiting_for_device: false,
                overview: (!locked).then_some(overview),
                login: true,
                theme: Theme::System,
                version: "2.0.0".into(),
                update: None,
            },
            Instant::now(),
        );
        s
    }

    #[test]
    fn unlocked_with_requests_waiting_it_shows_them_and_the_lock_time() {
        let shown = look(&state(false, None, 3));
        assert_eq!(shown.status, "Unlocked · locks in 7h 59m");
        assert_eq!(shown.banner.title, "3 requests waiting");
        assert_eq!(shown.banner.to, Some(Tab::Approvals));
        assert_eq!(shown.lock_label, "Lock kv");
        assert!(shown.login);
    }

    #[test]
    fn locked_it_offers_the_device_or_the_passphrase() {
        let shown = look(&state(true, Some("Touch ID"), 0));
        assert_eq!(shown.status, "Locked");
        assert!(shown.off);
        assert_eq!(shown.banner.title, "kv is locked");
        assert_eq!(shown.banner.to, None);
        assert_eq!(shown.lock_label, "Unlock with Touch ID");
        assert_eq!(look(&state(true, None, 0)).lock_label, "Unlock kv…");
    }

    #[test]
    fn nothing_waiting_goes_nowhere() {
        let mut s = state(false, None, 0);
        assert_eq!(look(&s).banner.title, "Nothing waiting");
        assert_eq!(press(&mut s, Item::Banner), None);
    }

    #[test]
    fn each_item_sends_what_the_tray_expects() {
        let mut s = state(false, None, 2);
        assert_eq!(
            press(&mut s, Item::Banner),
            Some(Intent::Expand(Some(Tab::Approvals)))
        );
        assert_eq!(press(&mut s, Item::Open), Some(Intent::Expand(None)));
        assert_eq!(press(&mut s, Item::Hide), Some(Intent::Hide));
        assert_eq!(press(&mut s, Item::Lock), None);
        assert_eq!(press(&mut s, Item::Login), None);
        assert_eq!(press(&mut s, Item::Update), None);
        assert_eq!(press(&mut s, Item::Quit), None);
        assert_eq!(
            s.take_outbox(),
            vec![
                FromPage::Lock,
                FromPage::Login { on: false },
                FromPage::OfferUpdate,
                FromPage::Quit,
            ]
        );
    }

    #[test]
    fn unlock_from_the_menu_uses_the_device_or_opens_kv() {
        let mut s = state(true, Some("Windows Hello"), 0);
        assert_eq!(press(&mut s, Item::Lock), None);
        assert_eq!(s.take_outbox(), vec![FromPage::DeviceUnlock]);
        let mut s = state(true, None, 0);
        assert_eq!(press(&mut s, Item::Lock), Some(Intent::Expand(None)));
        assert!(s.take_outbox().is_empty());
    }

    #[test]
    fn lock_waits_while_the_device_asks() {
        let mut s = state(true, Some("Touch ID"), 0);
        s.waiting_for_device = true;
        assert!(look(&s).lock_disabled);
        assert_eq!(look(&s).status, "Waiting for Touch ID…");
        assert_eq!(press(&mut s, Item::Lock), None);
        assert!(s.take_outbox().is_empty());
    }

    #[test]
    fn an_update_on_offer_gets_its_line() {
        let mut s = state(false, None, 0);
        s.update = Some("2.0.1".into());
        assert_eq!(look(&s).update.as_deref(), Some("Update to kv 2.0.1…"));
    }
}
