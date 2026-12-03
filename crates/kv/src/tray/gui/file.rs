//! Keeping a file as a handle: after the file panel (`import.rs`), the
//! tray's preview (its name, size and fingerprint, never its bytes), a
//! name and the programs that may use it, then `FileSave` or
//! `FileCancel`. A received file is saved from the value dialog
//! (`SaveFile`, then `ShowSaved`).

use gpui::prelude::FluentBuilder;
use gpui::{
    App, AppContext, Context, Entity, IntoElement, ParentElement, Render, Styled, Window, div,
};
use gpui_component::input::{InputEvent, InputState};

use super::Hub;
use super::dialogs;
use super::icons::KvIcon;
use super::import::{field, notes};
use super::theme;
use super::widgets::{self, Button, Look};

/// "512 bytes", "3.4 KiB", "1.00 MiB", as the page wrote sizes.
pub fn size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} bytes")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// The file dialog, while there is a preview.
pub struct FileView {
    hub: Hub,
    name: Entity<InputState>,
    cmds: Entity<InputState>,
    /// Enter in either field saves, as the page's form did.
    _enter: Vec<gpui::Subscription>,
}

impl FileView {
    pub fn new(hub: Hub, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let name = hub
            .read(cx)
            .file
            .as_ref()
            .map(|f| f.name.clone())
            .unwrap_or_default();
        let name = cx.new(|cx| InputState::new(window, cx).default_value(name));
        let cmds = cx.new(|cx| InputState::new(window, cx));
        name.update(cx, |input, cx| input.focus(window, cx));
        let enter = [&name, &cmds]
            .into_iter()
            .map(|input| {
                cx.subscribe(input, |this: &mut Self, _, event: &InputEvent, cx| {
                    if let InputEvent::PressEnter { .. } = event {
                        this.save(cx);
                    }
                })
            })
            .collect();
        Self {
            hub,
            name,
            cmds,
            _enter: enter,
        }
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        if self.hub.read(cx).file.as_ref().is_none_or(|f| f.saving) {
            return;
        }
        let name = self.name.read(cx).value().to_string();
        let cmds = self.cmds.read(cx).value().to_string();
        self.hub.act(cx, |s| s.save_file(&name, &cmds));
    }
}

impl Render for FileView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = theme::current(cx);
        let Some(file) = self.hub.read(cx).file.clone() else {
            return div().into_any_element();
        };
        let about = format!(
            "{}, {}, fingerprint {}. kv keeps it exactly as it is and gives a program the file; agents never see what is in it.",
            file.file_name,
            size(file.size),
            file.fingerprint
        );
        let close = {
            let hub = self.hub.clone();
            move |cx: &mut App| hub.act(cx, |s| s.close_file(true))
        };
        let close_x = close.clone();
        let save = cx.entity().downgrade();
        dialogs::over("file", 480.0, cx, |card| {
            card.child(dialogs::head(
                "Keep a file",
                Some(Box::new(move |cx: &mut App| close_x(cx))),
                cx,
            ))
            .child(div().text_color(p.muted).child(about))
            .child(field(
                "Handle name",
                &self.name,
                "Agents use this name. They never see what is in the file.",
                cx,
            ))
            .child(field(
                "Programs that may use it",
                &self.cmds,
                "Comma-separated, such as hydra, ssh. Left blank, every use is denied until you add one under Policy.",
                cx,
            ))
            .children(notes(&file.notes, cx))
            .when_some(file.error.clone(), |card, e| card.child(widgets::error_line(e, cx)))
            .child(
                dialogs::actions()
                    .child(
                        Button::new("file-cancel", "Cancel")
                            .look(Look::Outline)
                            .on_click(move |_, _, cx| close(cx))
                            .build(cx),
                    )
                    .child(
                        Button::new("file-save", "Save")
                            .icon(KvIcon::Check)
                            .look(Look::Primary)
                            .disabled(file.saving)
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

    use kv_core::secret::SecretText;

    use super::*;
    use crate::tray::gui::import::{PickFor, picked};
    use crate::tray::gui::state::WindowState;
    use crate::tray::window::{FromPage, Theme, ToPage};

    #[test]
    fn sizes_read_as_the_page_wrote_them() {
        assert_eq!(size(512), "512 bytes");
        assert_eq!(size(3482), "3.4 KiB");
        assert_eq!(size(1024 * 1024), "1.00 MiB");
    }

    #[test]
    fn a_file_is_previewed_saved_or_cancelled() {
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
        picked(
            &mut s,
            PickFor::File,
            Ok(("id_ed25519".into(), SecretText::new("AAEC/w=="))),
        );
        assert!(matches!(
            s.take_outbox().as_slice(),
            [FromPage::FileRead { file_name, data }]
                if file_name == "id_ed25519" && data.expose() == "AAEC/w=="
        ));
        let preview = ToPage::FilePreview {
            file_name: "id_ed25519".into(),
            name: "id-ed25519".into(),
            size: 411,
            fingerprint: "SHA256:abc".into(),
            scrubbed: false,
            notes: Vec::new(),
        };
        s.apply(preview.clone(), Instant::now());
        s.save_file(" deploy-key ", "ssh, git");
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::FileSave {
                name: "deploy-key".into(),
                cmds: "ssh, git".into()
            }]
        );
        s.apply(
            ToPage::FileAdded {
                name: "deploy-key".into(),
                warnings: Vec::new(),
            },
            Instant::now(),
        );
        assert!(s.file.is_none());

        s.apply(preview, Instant::now());
        s.close_file(true);
        assert_eq!(s.take_outbox(), vec![FromPage::FileCancel]);
    }
}
