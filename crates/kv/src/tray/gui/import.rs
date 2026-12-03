//! Starting a handle from a file: the system's file panel (the desktop
//! portal on Linux), then the import dialog for a `.env` or JSON settings
//! file (its variables' names to tick, never their values) or the file
//! dialog for a file kept as it is (`file.rs`).
//!
//! What is picked is read here, off the window's thread, and goes to the
//! tray at once: an import as text (`ImportFile`), a file as base64
//! (`FileRead`). The tray answers with a preview, and the dialog sends
//! `ImportSave` or `ImportCancel`. Where the panel cannot open (Linux with
//! no portal), the window says so.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use gpui::prelude::FluentBuilder;
use gpui::{
    App, AppContext, AsyncApp, Context, Entity, FontWeight, InteractiveElement, IntoElement,
    ParentElement, PathPromptOptions, Render, StatefulInteractiveElement, Styled, Window, div, px,
};
use gpui_component::Icon;
use gpui_component::input::{Input, InputEvent, InputState};
use kv_core::secret::SecretText;
use zeroize::Zeroizing;

use super::Hub;
use super::dialogs;
use super::icons::KvIcon;
use super::state::WindowState;
use super::theme::{self, size};
use super::widgets::{self, Button, Look, Tone};

/// What a pick is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickFor {
    /// A `.env` or JSON settings file, whose variables become one handle.
    Import,
    /// A file kept exactly as it is, for a program.
    File,
}

/// What the window says when the system's file panel cannot open.
pub const NO_PANEL: &str = "The file panel could not open. On Linux, kv picks files through the desktop portal: install xdg-desktop-portal and a backend such as xdg-desktop-portal-gtk.";

/// Reads what was picked, as the tray takes it: an import as text, a file
/// as base64. The bytes read are wiped once turned into what is sent.
pub fn read_picked(what: PickFor, path: &Path) -> Result<(String, SecretText), String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let (limit, too_big) = match what {
        PickFor::Import => (
            kv_core::import::MAX_FILE_LEN,
            format!("{name} is larger than 64 KiB. kv imports .env and JSON settings files."),
        ),
        PickFor::File => (
            kv_core::secret::MAX_FILE_LEN,
            format!("{name} is larger than 1 MiB, which a file handle holds."),
        ),
    };
    let unreadable = || format!("Could not read {name}.");
    let size = std::fs::metadata(path).map_err(|_| unreadable())?.len();
    if size > limit as u64 {
        return Err(too_big);
    }
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|_| unreadable())?);
    if bytes.len() > limit {
        return Err(too_big);
    }
    let payload = match what {
        // As the page's FileReader read it: UTF-8, bad bytes replaced.
        PickFor::Import => SecretText::new(String::from_utf8_lossy(&bytes).into_owned()),
        PickFor::File => SecretText::new(STANDARD.encode(&*bytes)),
    };
    Ok((name, payload))
}

/// Hands what was read to the tray, or says why it could not be.
pub fn picked(state: &mut WindowState, what: PickFor, read: Result<(String, SecretText), String>) {
    match (what, read) {
        (PickFor::Import, Ok((name, text))) => state.import_file(name, text),
        (PickFor::File, Ok((name, data))) => state.read_file(name, data),
        (_, Err(message)) => state.tell(message),
    }
}

/// Opens the system's file panel and sends what is picked on.
pub fn pick(hub: Hub, what: PickFor, cx: &mut App) {
    // The panel takes the focus: the window stays up until it closes.
    hub.act(cx, |s| s.picking = true);
    let answer = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: None,
    });
    cx.spawn(async move |cx: &mut AsyncApp| {
        let answer = answer.await;
        cx.update(|cx| hub.act(cx, |s| s.picking = false));
        let path: PathBuf = match answer {
            Ok(Ok(Some(paths))) => match paths.into_iter().next() {
                Some(path) => path,
                None => return,
            },
            // Cancelled.
            Ok(Ok(None)) => return,
            // No panel: on Linux, no portal.
            _ => {
                cx.update(|cx| hub.act(cx, |s| s.tell(NO_PANEL.into())));
                return;
            }
        };
        let read = cx
            .background_executor()
            .spawn(async move { read_picked(what, &path) })
            .await;
        cx.update(|cx| hub.act(cx, |s| picked(s, what, read)));
    })
    .detach();
}

/// A tick box, drawn (`input[type=checkbox]`).
pub fn tick(on: bool, cx: &App) -> gpui::Div {
    let p = theme::current(cx);
    div()
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(18.0))
        .rounded(px(5.0))
        .border_1()
        .border_color(if on { p.accent_fill } else { p.line_strong })
        .bg(if on { p.accent_fill } else { p.surface })
        .text_color(p.on_accent)
        .when(on, |b| b.child(Icon::new(KvIcon::Check).size(px(13.0))))
}

/// The notes a preview carries, in an amber callout.
pub fn notes(notes: &[String], cx: &App) -> Option<gpui::Div> {
    if notes.is_empty() {
        return None;
    }
    let p = theme::current(cx);
    Some(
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
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .children(notes.iter().map(|n| div().child(n.clone()))),
            ),
    )
}

/// A labelled text field with its hint (`.field`).
pub fn field(
    label: &'static str,
    input: &Entity<InputState>,
    hint: &'static str,
    cx: &App,
) -> gpui::Div {
    let p = theme::current(cx);
    div()
        .flex()
        .flex_col()
        .child(
            div()
                .mb(px(5.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.text_2)
                .child(label),
        )
        .child(
            Input::new(input)
                .rounded(size::PILL)
                .bg(p.surface_2)
                .border_color(p.line)
                .min_h(px(36.0))
                .px(px(14.0))
                .font_family(theme::mono_family()),
        )
        .child(
            div()
                .mt(px(4.0))
                .text_size(size::SMALL)
                .text_color(p.muted)
                .child(hint),
        )
}

/// The import dialog, while there is a preview.
pub struct ImportView {
    hub: Hub,
    name: Entity<InputState>,
    /// Each variable, ticked or not, in the preview's order.
    ticks: Vec<bool>,
    /// Enter in the name saves, as the page's form did.
    _enter: gpui::Subscription,
}

impl ImportView {
    pub fn new(hub: Hub, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (name, ticks) = match &hub.read(cx).import {
            Some(import) => (
                import.name.clone(),
                import.vars.iter().map(|v| v.keep).collect(),
            ),
            None => (String::new(), Vec::new()),
        };
        let name = cx.new(|cx| InputState::new(window, cx).default_value(name));
        name.update(cx, |input, cx| input.focus(window, cx));
        let enter = cx.subscribe(&name, |this: &mut Self, _, event: &InputEvent, cx| {
            if let InputEvent::PressEnter { .. } = event {
                this.save(cx);
            }
        });
        Self {
            hub,
            name,
            ticks,
            _enter: enter,
        }
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        if self.hub.read(cx).import.as_ref().is_none_or(|i| i.saving) {
            return;
        }
        let name = self.name.read(cx).value().to_string();
        let keep = kept(self.hub.read(cx), &self.ticks);
        self.hub.act(cx, |s| s.save_import(&name, keep));
    }
}

/// The names of the ticked variables.
pub fn kept(state: &WindowState, ticks: &[bool]) -> Vec<String> {
    state
        .import
        .iter()
        .flat_map(|import| import.vars.iter())
        .zip(ticks)
        .filter(|(_, on)| **on)
        .map(|(v, _)| v.name.clone())
        .collect()
}

impl Render for ImportView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let Some(import) = self.hub.read(cx).import.clone() else {
            return div().into_any_element();
        };
        let this = cx.entity().downgrade();
        let count = import.vars.len();
        let about = format!(
            "{}, read as {}: {count} variable{}. Tick the ones to keep.",
            import.file_name,
            import.format,
            if count == 1 { "" } else { "s" }
        );
        let close = {
            let hub = self.hub.clone();
            move |cx: &mut App| hub.act(cx, |s| s.close_import(true))
        };
        let close_x = close.clone();
        let mut vars = div()
            .id("import-vars")
            .flex()
            .flex_col()
            .max_h(px(240.0))
            .overflow_y_scroll()
            .p(px(4.0))
            .rounded(px(12.0))
            .border_1()
            .border_color(p.line);
        for (index, var) in import.vars.iter().enumerate() {
            let on = self.ticks.get(index).copied().unwrap_or(false);
            let this = this.clone();
            let hover = p.glass_hover.hsla();
            vars = vars.child(
                div()
                    .id(("import-var", index))
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .px(px(8.0))
                    .py(px(6.0))
                    .rounded(px(8.0))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .child(tick(on, cx))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(theme::mono_family())
                            .child(var.name.clone()),
                    )
                    .when(var.risky, |row| {
                        row.child(widgets::chip(
                            "changes how programs run",
                            Tone::Amber,
                            Some(KvIcon::TriangleAlert),
                            cx,
                        ))
                    })
                    .on_click(move |_, _, cx| {
                        let _ = this.update(cx, |view, cx| {
                            if let Some(t) = view.ticks.get_mut(index) {
                                *t = !*t;
                            }
                            cx.notify();
                        });
                    }),
            );
        }
        let link = |id: &'static str, label: &'static str, on: bool| {
            let this = this.clone();
            let accent = p.accent.hsla();
            div()
                .id(id)
                .px(px(6.0))
                .text_color(accent)
                .font_weight(FontWeight::SEMIBOLD)
                .cursor_pointer()
                .child(label)
                .on_click(move |_, _, cx| {
                    let _ = this.update(cx, |view, cx| {
                        view.ticks.iter_mut().for_each(|t| *t = on);
                        cx.notify();
                    });
                })
        };
        let save = this.clone();
        let saving = import.saving;
        dialogs::over("import", 480.0, cx, |card| {
            card.child(dialogs::head(
                "Import a file",
                Some(Box::new(move |cx: &mut App| close_x(cx))),
                cx,
            ))
            .child(div().text_color(p.muted).child(about))
            .child(field(
                "Handle name",
                &self.name,
                "One env handle holds every variable you tick.",
                cx,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(5.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .flex_1()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.text_2)
                                    .child("Variables"),
                            )
                            .child(link("import-all", "All", true))
                            .child(link("import-none", "None", false)),
                    )
                    .child(vars)
                    .child(
                        div()
                            .text_size(size::SMALL)
                            .text_color(p.muted)
                            .child("Only names show here; the values stay in kv. Variables that change how a program runs or where it connects start unticked."),
                    ),
            )
            .children(notes(&import.notes, cx))
            .when_some(import.error.clone(), |card, e| card.child(widgets::error_line(e, cx)))
            .child(
                dialogs::actions()
                    .child(
                        Button::new("import-cancel", "Cancel")
                            .look(Look::Outline)
                            .on_click(move |_, _, cx| close(cx))
                            .build(cx),
                    )
                    .child(
                        Button::new("import-save", "Save")
                            .icon(KvIcon::Check)
                            .look(Look::Primary)
                            .disabled(saving)
                            .on_click(move |_, _, cx| {
                                let _ = save.update(cx, |view, cx| view.save(cx));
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
    use crate::tray::window::{FromPage, ImportVar, Theme, ToPage};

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

    fn preview() -> ToPage {
        ToPage::ImportPreview {
            file_name: ".env".into(),
            name: "app".into(),
            format: "dotenv".into(),
            vars: vec![
                ImportVar {
                    name: "API_KEY".into(),
                    risky: false,
                    keep: true,
                },
                ImportVar {
                    name: "LD_PRELOAD".into(),
                    risky: true,
                    keep: false,
                },
            ],
            notes: Vec::new(),
        }
    }

    #[test]
    fn a_picked_file_is_read_as_the_tray_takes_it() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        std::fs::write(&env, b"API_KEY=x\xff\n").unwrap();
        let (name, text) = read_picked(PickFor::Import, &env).unwrap();
        assert_eq!(name, ".env");
        assert_eq!(text.expose(), "API_KEY=x\u{FFFD}\n");

        let key = dir.path().join("id_ed25519");
        std::fs::write(&key, [0u8, 1, 2, 255]).unwrap();
        let (_, data) = read_picked(PickFor::File, &key).unwrap();
        assert_eq!(data.expose(), "AAEC/w==");

        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b'a'; kv_core::import::MAX_FILE_LEN + 1]).unwrap();
        assert_eq!(
            read_picked(PickFor::Import, &big).unwrap_err(),
            "big.json is larger than 64 KiB. kv imports .env and JSON settings files."
        );
        assert_eq!(
            read_picked(PickFor::File, &dir.path().join("gone")).unwrap_err(),
            "Could not read gone."
        );
    }

    #[test]
    fn an_import_is_previewed_saved_and_done() {
        let mut s = unlocked();
        picked(
            &mut s,
            PickFor::Import,
            Ok((".env".into(), SecretText::new("API_KEY=x"))),
        );
        assert!(matches!(
            s.take_outbox().as_slice(),
            [FromPage::ImportFile { file_name, .. }] if file_name == ".env"
        ));
        s.apply(preview(), Instant::now());
        // Ticked as the preview says: the risky one starts unticked.
        let ticks: Vec<bool> = s
            .import
            .as_ref()
            .unwrap()
            .vars
            .iter()
            .map(|v| v.keep)
            .collect();
        assert_eq!(kept(&s, &ticks), ["API_KEY"]);
        s.save_import(" app ", kept(&s, &ticks));
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::ImportSave {
                name: "app".into(),
                keep: vec!["API_KEY".into()]
            }]
        );
        assert!(s.import.as_ref().unwrap().saving);
        s.apply(
            ToPage::ImportError {
                message: "app exists".into(),
            },
            Instant::now(),
        );
        assert_eq!(
            s.import.as_ref().unwrap().error.as_deref(),
            Some("app exists")
        );
        assert!(!s.import.as_ref().unwrap().saving, "Save works again");
        s.apply(
            ToPage::Imported {
                name: "app".into(),
                warnings: Vec::new(),
            },
            Instant::now(),
        );
        assert!(s.import.is_none());
        assert!(s.toast.is_some());
    }

    #[test]
    fn an_import_can_be_cancelled_and_a_failed_read_is_said() {
        let mut s = unlocked();
        s.apply(preview(), Instant::now());
        s.close_import(true);
        assert_eq!(s.take_outbox(), vec![FromPage::ImportCancel]);
        picked(&mut s, PickFor::File, Err(NO_PANEL.into()));
        assert!(s.take_outbox().is_empty());
        assert_eq!(s.toast.as_ref().unwrap().0, NO_PANEL);
    }
}
