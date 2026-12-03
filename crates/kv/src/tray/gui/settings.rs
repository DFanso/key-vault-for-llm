//! Settings (`tray-settings.png`): the note on where kv's window comes
//! from; Security (the session and Lock vault); General (the appearance
//! and Start at login); kv tray (the version, update checks and Quit); and
//! the keys. Also the update dialog (`UpdateAsk`): what an update stops,
//! the release notes, and Update or Not now.

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, Div, FontWeight, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};
use gpui_component::Icon;

use super::Hub;
use super::dialogs;
use super::home;
use super::icons::KvIcon;
use super::state::WindowState;
use super::text;
use super::theme::{self, size};
use super::unlock::theme_choice;
use super::widgets::{self, Button, Look, Tone};

/// What Settings says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub locks_in: String,
    pub version: String,
    pub update_status: String,
    pub update_failed: bool,
    /// The newer kv on offer: Update… shows.
    pub offered: Option<String>,
    pub checking: bool,
    pub login: bool,
}

pub fn look(state: &WindowState) -> Shown {
    let secs = state.overview.as_ref().and_then(|o| o.status.locks_in_secs);
    let locks_in = match secs {
        Some(secs) => format!("Unlocked. Locks in {}.", text::duration(secs)),
        None => "Unlocked. Stays unlocked until you lock it.".into(),
    };
    let offered = state.update.clone();
    let (mut update_status, mut update_failed) = (
        match &offered {
            Some(version) => format!("kv {version} is out."),
            None => "Updates come from kv's releases on GitHub.".into(),
        },
        false,
    );
    if state.checking {
        update_status = "Checking…".into();
    } else if let Some(checked) = state.checked.as_ref().filter(|c| c.update == offered) {
        // A check's answer stays until the offer changes.
        update_status = checked.message.clone();
        update_failed = !checked.ok;
    }
    Shown {
        locks_in,
        version: if state.version.is_empty() {
            "kv".into()
        } else {
            format!("kv {}", state.version)
        },
        update_status,
        update_failed,
        offered,
        checking: state.checking,
        login: state.login,
    }
}

fn group(title: &'static str, cx: &App) -> Div {
    div()
        .mt(px(6.0))
        .text_size(size::H3)
        .font_weight(FontWeight::BOLD)
        .text_color(theme::current(cx).text_2)
        .child(title)
}

fn card(cx: &App) -> Div {
    home::panel(cx).p(px(0.0)).flex().flex_col()
}

fn setting(
    index: usize,
    icon: KvIcon,
    tone: Tone,
    title: impl IntoElement,
    text: impl IntoElement,
    control: impl IntoElement,
    cx: &App,
) -> Div {
    let p = theme::current(cx);
    div()
        .flex()
        .items_center()
        .gap(px(12.0))
        .px(px(16.0))
        .py(px(12.0))
        .when(index > 0, |r| r.border_t_1().border_color(p.line))
        .child(widgets::stat_icon(icon, tone, cx))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(div().font_weight(FontWeight::BOLD).child(title))
                .child(div().text_size(size::SMALL).text_color(p.muted).child(text)),
        )
        .child(control)
}

/// The Settings screen.
pub fn render(hub: &Hub, cx: &App) -> AnyElement {
    let p = theme::current(cx);
    let state = hub.read(cx);
    let shown = look(state);
    let chosen = state.theme;
    let (lock, login, check, update, quit) = (
        hub.clone(),
        hub.clone(),
        hub.clone(),
        hub.clone(),
        hub.clone(),
    );
    let login_on = shown.login;

    let note = home::panel(cx)
        .flex()
        .items_start()
        .gap(px(10.0))
        .border_color(Tone::Accent.colours(p).1.opacity(0.35))
        .child(
            Icon::new(KvIcon::ShieldCheck)
                .size(px(18.0))
                .text_color(p.accent)
                .mt(px(1.0)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(
                    gpui::StyledText::new(
                        "kv only opens from its icon in the tray. A kv window that appears on its own and asks for your passphrase is fake.",
                    )
                    .with_highlights([(
                        0.."kv only opens from its icon in the tray.".len(),
                        gpui::HighlightStyle {
                            font_weight: Some(FontWeight::BOLD),
                            ..Default::default()
                        },
                    )]),
                ),
        );

    let mut tray = card(cx).child(setting(
        0,
        KvIcon::Download,
        Tone::Green,
        shown.version.clone(),
        div()
            .when(shown.update_failed, |d| d.text_color(p.red))
            .child(shown.update_status.clone()),
        div()
            .flex()
            .gap(px(8.0))
            .when_some(shown.offered.clone(), |d, _| {
                d.child(
                    Button::new("settings-update", "Update…")
                        .icon(KvIcon::Download)
                        .look(Look::Primary)
                        .on_click(move |_, _, cx| update.act(cx, WindowState::offer_update))
                        .build(cx),
                )
            })
            .child(
                Button::new("check-updates", "Check for updates")
                    .look(Look::Outline)
                    .disabled(shown.checking)
                    .on_click(move |_, _, cx| check.act(cx, WindowState::check_updates))
                    .build(cx),
            ),
        cx,
    ));
    tray = tray.child(setting(
        1,
        KvIcon::Power,
        Tone::Red,
        "Quit kv tray",
        "Agents' requests then wait for kv tui or time out.",
        Button::new("settings-quit", "Quit")
            .look(Look::Danger)
            .on_click(move |_, _, cx| quit.act(cx, WindowState::ask_quit))
            .build(cx),
        cx,
    ));

    let keys = [
        (
            format!("{}1–6", text::modifier()),
            "Go to Home, Approvals, Handles, Shares, Audit, Settings",
        ),
        ("/".to_owned(), "Find a handle or search the log"),
        ("Esc".to_owned(), "Close a dialog, or hide kv"),
    ];
    let mut keyboard = card(cx).px(px(16.0)).py(px(12.0)).gap(px(8.0));
    for (key, what) in keys {
        keyboard = keyboard.child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(
                    div().w(px(110.0)).child(
                        div().flex().child(
                            div()
                                .px(px(7.0))
                                .py(px(1.0))
                                .rounded(px(6.0))
                                .border_1()
                                .border_color(p.line_strong)
                                .bg(p.surface_2)
                                .font_family(theme::mono_family())
                                .text_size(size::SMALL)
                                .child(key),
                        ),
                    ),
                )
                .child(div().text_color(p.text_2).child(what)),
        );
    }

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(note)
        .child(group("Security", cx))
        .child(
            card(cx).child(setting(
                0,
                KvIcon::Lock,
                Tone::Amber,
                "Session",
                shown.locks_in.clone(),
                Button::new("settings-lock", "Lock vault")
                    .icon(KvIcon::Lock)
                    .look(Look::Outline)
                    .on_click(move |_, _, cx| lock.act(cx, WindowState::lock))
                    .build(cx),
                cx,
            )),
        )
        .child(group("General", cx))
        .child(
            card(cx)
                .child(setting(
                    0,
                    KvIcon::Sun,
                    Tone::Accent,
                    "Appearance",
                    "System follows your light or dark mode as it changes.",
                    theme_choice(hub, chosen, cx),
                    cx,
                ))
                .child(setting(
                    1,
                    KvIcon::Power,
                    Tone::Teal,
                    "Start kv tray at login",
                    "The key waits in the tray, so requests reach you.",
                    div()
                        .id("login")
                        .cursor_pointer()
                        .child(widgets::switch(login_on, false, cx))
                        .on_click(move |_, _, cx| login.act(cx, |s| s.set_login(!login_on))),
                    cx,
                )),
        )
        .child(group("kv tray", cx))
        .child(tray)
        .child(group("Keyboard", cx))
        .child(keyboard)
        .into_any_element()
}

/// The update dialog, while an update is on offer and asked about.
pub fn update_dialog(hub: &Hub, cx: &App) -> Option<AnyElement> {
    let p = theme::current(cx);
    let state = hub.read(cx);
    let dialog = state.update_dialog.clone()?;
    let updating = state.updating;
    // An update that went in but whose tray did not start again leaves
    // nothing to install: Update goes grey and Not now becomes Close, as
    // in 1.9.
    let on_offer = state.update.is_some();
    let (notes, cancel, ok) = (hub.clone(), hub.clone(), hub.clone());
    Some(dialogs::over("update", 460.0, cx, |card| {
        card.child(dialogs::head(
            format!("Update to kv {}?", dialog.version),
            None,
            cx,
        ))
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
                    Icon::new(KvIcon::TriangleAlert)
                        .size(px(16.0))
                        .text_color(p.amber)
                        .mt(px(1.0)),
                )
                .child(div().flex_1().min_w_0().child(
                    "Updating locks the vault and stops anything agents have running now: waiting approvals, programs, MCP servers and database connections.",
                )),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .id("update-notes")
                        .flex()
                        .items_center()
                        .gap(px(3.0))
                        .text_color(p.accent)
                        .font_weight(FontWeight::SEMIBOLD)
                        .cursor_pointer()
                        .child("Release notes")
                        .child(Icon::new(KvIcon::ArrowRight).size(px(14.0)))
                        .on_click(move |_, _, cx| notes.act(cx, WindowState::open_notes)),
                )
                .child(
                    div()
                        .text_size(size::SMALL)
                        .text_color(p.muted)
                        .child(dialog.notes_url.clone()),
                ),
        )
        .when(updating, |card| {
            card.child(widgets::waiting(
                format!("Downloading and checking kv {}…", dialog.version),
                cx,
            ))
        })
        .when_some(dialog.error.clone(), |card, e| {
            card.child(widgets::error_line(e, cx))
        })
        .child(
            dialogs::actions()
                .child(
                    Button::new("update-cancel", if on_offer { "Not now" } else { "Close" })
                        .look(Look::Outline)
                        .disabled(updating)
                        .on_click(move |_, _, cx| cancel.act(cx, WindowState::close_update))
                        .build(cx),
                )
                .child(
                    Button::new("update-ok", "Update")
                        .icon(KvIcon::Download)
                        .look(Look::Primary)
                        .disabled(updating || !on_offer)
                        .on_click(move |_, _, cx| ok.act(cx, WindowState::install_update))
                        .build(cx),
                ),
        )
    }))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use kv_core::proto::{Overview, Status};

    use super::*;
    use crate::tray::window::{FromPage, Theme, ToPage};

    fn unlocked(locks_in_secs: Option<u64>, update: Option<&str>) -> WindowState {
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
                update: update.map(str::to_owned),
            },
            Instant::now(),
        );
        s
    }

    #[test]
    fn settings_say_the_session_the_version_and_the_update() {
        let shown = look(&unlocked(Some(3 * 3600), None));
        assert_eq!(shown.locks_in, "Unlocked. Locks in 3h 0m.");
        assert_eq!(shown.version, "kv 2.0.0");
        assert_eq!(
            shown.update_status,
            "Updates come from kv's releases on GitHub."
        );
        assert_eq!(shown.offered, None);
        let shown = look(&unlocked(None, Some("2.0.1")));
        assert_eq!(
            shown.locks_in,
            "Unlocked. Stays unlocked until you lock it."
        );
        assert_eq!(shown.update_status, "kv 2.0.1 is out.");
        assert_eq!(shown.offered.as_deref(), Some("2.0.1"));
    }

    #[test]
    fn the_settings_buttons_send_what_the_tray_expects() {
        let mut s = unlocked(None, Some("2.0.1"));
        s.check_updates();
        s.check_updates();
        assert!(look(&s).checking);
        assert_eq!(look(&s).update_status, "Checking…");
        s.set_login(true);
        s.set_theme(Theme::Dark);
        s.lock();
        assert_eq!(
            s.take_outbox(),
            vec![
                FromPage::CheckUpdates,
                FromPage::Login { on: true },
                FromPage::Theme { theme: Theme::Dark },
                FromPage::Lock,
            ]
        );
    }

    #[test]
    fn the_update_dialog_installs_only_the_version_it_showed() {
        let mut s = unlocked(None, Some("2.0.1"));
        s.apply(
            ToPage::UpdateAsk {
                version: "2.0.1".into(),
                notes_url: "https://github.com/DFanso/key-vault-for-llm/releases/tag/v2.0.1".into(),
            },
            Instant::now(),
        );
        s.install_update();
        s.install_update();
        s.close_update();
        assert!(s.update_dialog.is_some(), "it stays while the update runs");
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::InstallUpdate {
                version: "2.0.1".into()
            }]
        );
    }
}
