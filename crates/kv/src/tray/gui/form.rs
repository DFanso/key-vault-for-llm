//! The handle form (`tray-new-handle.png`, `tray-new-handle-form.png`),
//! drawn from `forms::describe`: new handles, an agent's request filled
//! in, an edit and an access policy, as the TUI has them.
//!
//! A new handle starts by asking what the agent will use it for, a card
//! for each kind. Then each field kind maps to an input: text to a text
//! field (with an agent's suggestions as chips to add), a secret to a
//! masked one, a choice to a row of options (the kind to its summary and
//! Change), and variables to rows of a name and a masked value. A field
//! shows while every choice it hangs from has one of its options.
//!
//! Save sends what is shown through `SubmitForm`, each value as a
//! `SecretText` taken from its field at once; the secret fields then start
//! over empty, so what was typed goes with them. The tray checks the
//! values: its `FormError` shows under the fields, and `FormDone` closes
//! the form.

use std::collections::BTreeMap;

use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, App, AppContext, Context, Entity, FontWeight, InteractiveElement, IntoElement,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Subscription, Window,
    div, px,
};
use gpui_component::Icon;
use gpui_component::input::{Input, InputEvent, InputState};
use kv_core::secret::SecretText;

use super::Hub;
use super::dialogs;
use super::handles::kind_look;
use super::icons::KvIcon;
use super::import::{self, PickFor};
use super::secure_input;
use super::state::WindowState;
use super::theme::{self, size};
use super::widgets::{self, Button, Look, Segment, Size};
use crate::forms::{FieldKind, FieldView, FormView};

/// Which step of the form shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A card for each kind: what will the agent use it for?
    Pick,
    Fields,
}

/// The form's choices and step: what decides which fields show and what
/// Save sends, apart from what is typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormModel {
    pub view: FormView,
    choices: BTreeMap<String, String>,
    pub step: Step,
}

/// What is typed into the form's fields, by key: text and secrets as typed,
/// variables as their rows (name, value).
#[derive(Default)]
pub struct Typed {
    pub text: BTreeMap<String, SecretText>,
    pub pairs: BTreeMap<String, Vec<(String, SecretText)>>,
}

/// A choice whose options the tray explains: the kind of a new handle.
pub fn is_explained(field: &FieldView) -> bool {
    field.kind == FieldKind::Choice && !field.explained.is_empty()
}

impl FormModel {
    pub fn new(view: FormView) -> Self {
        let choices = view
            .fields
            .iter()
            .filter(|f| f.kind == FieldKind::Choice)
            .map(|f| (f.key.clone(), f.value.clone()))
            .collect();
        // A new handle opens on the kinds; one an agent asked for comes
        // with its kind, and opens on its fields.
        let step = match view.fields.iter().find(|f| is_explained(f)) {
            Some(kind) if view.focus.as_deref() == Some(kind.key.as_str()) => Step::Pick,
            _ => Step::Fields,
        };
        Self {
            view,
            choices,
            step,
        }
    }

    pub fn explained(&self) -> Option<&FieldView> {
        self.view.fields.iter().find(|f| is_explained(f))
    }

    pub fn choice(&self, key: &str) -> Option<&str> {
        self.choices.get(key).map(String::as_str)
    }

    pub fn choose(&mut self, key: &str, option: &str) {
        if let Some(chosen) = self.choices.get_mut(key) {
            option.clone_into(chosen);
        }
    }

    /// A kind's card was picked: its fields follow.
    pub fn pick(&mut self, key: &str, option: &str) {
        self.choose(key, option);
        self.step = Step::Fields;
    }

    /// Whether `field` shows: every choice in its chain has one of its
    /// options.
    pub fn shown(&self, field: &FieldView) -> bool {
        field.when.iter().all(|when| {
            self.choice(&when.key)
                .is_some_and(|chosen| when.options.iter().any(|o| o == chosen))
        })
    }

    /// What Save sends: the fields on show, choices by their option,
    /// variables as `NAME=value` lines (empty rows left out).
    pub fn collect(&self, typed: &Typed) -> BTreeMap<String, SecretText> {
        let mut values = BTreeMap::new();
        for field in self.view.fields.iter().filter(|f| self.shown(f)) {
            let value = match field.kind {
                FieldKind::Choice => SecretText::new(self.choice(&field.key).unwrap_or("")),
                FieldKind::Pairs => {
                    let lines: Vec<String> = typed
                        .pairs
                        .get(&field.key)
                        .into_iter()
                        .flatten()
                        .filter(|(name, value)| !name.is_empty() || !value.expose().is_empty())
                        .map(|(name, value)| format!("{name}={}", value.expose()))
                        .collect();
                    let joined = SecretText::new(lines.join("\n"));
                    drop(zeroize::Zeroizing::new(lines));
                    joined
                }
                FieldKind::Text | FieldKind::Secret => typed
                    .text
                    .get(&field.key)
                    .cloned()
                    .unwrap_or_else(|| SecretText::new("")),
            };
            values.insert(field.key.clone(), value);
        }
        values
    }
}

/// A variable's row.
struct PairRow {
    name: Entity<InputState>,
    value: Entity<InputState>,
    /// A variable the handle has: its name stays, a blank value keeps it.
    kept: Option<String>,
}

/// The form's dialog.
pub struct FormDialog {
    hub: Hub,
    pub model: FormModel,
    inputs: BTreeMap<String, Entity<InputState>>,
    pairs: BTreeMap<String, Vec<PairRow>>,
    subscriptions: Vec<Subscription>,
    secure: Option<secure_input::Guard>,
    /// The field the cursor goes to next, once it shows.
    focus_key: Option<String>,
    focus_set: bool,
}

impl FormDialog {
    pub fn new(hub: Hub, view: FormView, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let model = FormModel::new(view);
        let focus_key = model.view.focus.clone();
        let mut this = Self {
            focus_key,
            hub,
            model,
            inputs: BTreeMap::new(),
            pairs: BTreeMap::new(),
            subscriptions: Vec::new(),
            secure: None,
            focus_set: false,
        };
        let fields = this.model.view.fields.clone();
        for field in &fields {
            match field.kind {
                FieldKind::Text => {
                    let value = field.value.clone();
                    let input = cx.new(|cx| InputState::new(window, cx).default_value(value));
                    this.watch(&input, false, window, cx);
                    this.inputs.insert(field.key.clone(), input);
                }
                FieldKind::Secret => {
                    let input = this.secret_input(window, cx);
                    this.inputs.insert(field.key.clone(), input);
                }
                FieldKind::Pairs => {
                    let mut rows = Vec::new();
                    let (names, kept) = if !field.existing.is_empty() {
                        (field.existing.clone(), true)
                    } else if !field.suggested.is_empty() {
                        (field.suggested.clone(), false)
                    } else {
                        (vec![String::new()], false)
                    };
                    for name in names {
                        rows.push(this.pair_row(name, kept, window, cx));
                    }
                    this.pairs.insert(field.key.clone(), rows);
                }
                FieldKind::Choice => {}
            }
        }
        this
    }

    fn watch(
        &mut self,
        input: &Entity<InputState>,
        secret: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let sub = cx.subscribe_in(
            input,
            window,
            move |this, _, event: &InputEvent, window, cx| match event {
                InputEvent::PressEnter { .. } => this.submit(window, cx),
                InputEvent::Focus if secret => {
                    if this.secure.is_none() {
                        this.secure = Some(secure_input::Guard::take());
                    }
                }
                InputEvent::Blur if secret => this.secure = None,
                _ => {}
            },
        );
        self.subscriptions.push(sub);
    }

    fn secret_input(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Entity<InputState> {
        let input = cx.new(|cx| InputState::new(window, cx).masked(true));
        self.watch(&input, true, window, cx);
        input
    }

    fn pair_row(
        &mut self,
        name: String,
        kept: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> PairRow {
        let shown = name.clone();
        let name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("NAME")
                .default_value(shown)
        });
        self.watch(&name_input, false, window, cx);
        let value = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(if kept { "unchanged" } else { "value" })
        });
        self.watch(&value, true, window, cx);
        PairRow {
            name: name_input,
            value,
            kept: kept.then_some(name),
        }
    }

    /// What is typed, each value a `SecretText` at once.
    fn typed(&self, cx: &App) -> Typed {
        let mut typed = Typed::default();
        for (key, input) in &self.inputs {
            let value = input.read(cx).value();
            typed
                .text
                .insert(key.clone(), SecretText::new(value.as_ref()));
        }
        for (key, rows) in &self.pairs {
            let rows = rows
                .iter()
                .map(|row| {
                    let name = match &row.kept {
                        Some(name) => name.clone(),
                        None => row.name.read(cx).value().trim().to_owned(),
                    };
                    (name, SecretText::new(row.value.read(cx).value().as_ref()))
                })
                .collect();
            typed.pairs.insert(key.clone(), rows);
        }
        typed
    }

    /// Save: what is shown goes to the tray, and the secret fields start
    /// over empty.
    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.model.step == Step::Pick {
            return;
        }
        let values = self.model.collect(&self.typed(cx));
        let secret_keys: Vec<String> = self
            .model
            .view
            .fields
            .iter()
            .filter(|f| f.kind == FieldKind::Secret)
            .map(|f| f.key.clone())
            .collect();
        for key in secret_keys {
            let input = self.secret_input(window, cx);
            self.inputs.insert(key, input);
        }
        for rows in self.pairs.values_mut() {
            for row in rows.iter_mut() {
                let kept = row.kept.is_some();
                row.value = cx.new(|cx| {
                    InputState::new(window, cx)
                        .masked(true)
                        .placeholder(if kept { "unchanged" } else { "value" })
                });
            }
        }
        // The new value fields need watching too.
        let values_inputs: Vec<Entity<InputState>> = self
            .pairs
            .values()
            .flatten()
            .map(|row| row.value.clone())
            .collect();
        for input in values_inputs {
            self.watch(&input, true, window, cx);
        }
        self.secure = None;
        self.hub.act(cx, |s| s.submit_form(values));
        cx.notify();
    }

    fn close(&mut self, cx: &mut Context<Self>) {
        self.secure = None;
        self.hub.act(cx, |s| s.close_form(true));
    }

    /// Puts the cursor in the field the tray asked for, once.
    fn place_focus(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.focus_set || self.model.step == Step::Pick {
            return;
        }
        self.focus_set = true;
        // A field with something to type into: the kind's summary has
        // none, so after the kinds the cursor goes to the first that does.
        let typed_into = |f: &FieldView| {
            self.model.shown(f)
                && (self.inputs.contains_key(&f.key) || self.pairs.contains_key(&f.key))
        };
        let field = self
            .focus_key
            .as_deref()
            .and_then(|key| self.model.view.fields.iter().find(|f| f.key == key))
            .filter(|f| typed_into(f))
            .or_else(|| self.model.view.fields.iter().find(|f| typed_into(f)))
            .map(|f| f.key.clone());
        let Some(key) = field else { return };
        let target = self.inputs.get(&key).cloned().or_else(|| {
            // Variables whose names came with the request: the value is
            // what is left to type.
            self.pairs.get(&key).and_then(|rows| {
                rows.first().map(|row| {
                    if row.name.read(cx).value().is_empty() {
                        row.name.clone()
                    } else {
                        row.value.clone()
                    }
                })
            })
        });
        if let Some(input) = target {
            input.update(cx, |input, cx| input.focus(window, cx));
        }
    }
}

impl Drop for FormDialog {
    fn drop(&mut self) {
        self.secure = None;
    }
}

impl Render for FormDialog {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.place_focus(window, cx);
        let p = theme::current(cx);
        let error = self
            .hub
            .read(cx)
            .form
            .as_ref()
            .and_then(|f| f.error.clone());
        let this = cx.entity().downgrade();

        if self.model.step == Step::Pick
            && let Some(kind) = self.model.explained().cloned()
        {
            let close = this.clone();
            return dialogs::over("form", 520.0, cx, |card| {
                let mut picks = div().flex().flex_col().gap(px(8.0));
                for (index, option) in kind.explained.iter().enumerate() {
                    let this = this.clone();
                    let key = kind.key.clone();
                    let value = option.value.clone();
                    picks = picks.child(
                        pick(
                            ("pick", index),
                            &option.value,
                            option.title.clone(),
                            option.detail.clone(),
                            cx,
                        )
                        .on_click(move |_, _, cx| {
                            let _ = this.update(cx, |view, cx| {
                                view.model.pick(&key, &value);
                                // As the page did: the name comes next.
                                view.focus_key = Some("name".into());
                                view.focus_set = false;
                                cx.notify();
                            });
                        }),
                    );
                }
                card.child(dialogs::head(
                    "What will the agent use it for?",
                    Some(Box::new(move |cx: &mut App| {
                        let _ = close.update(cx, |view, cx| view.close(cx));
                    })),
                    cx,
                ))
                .child(div().text_color(p.muted).child(
                    "Pick what you have. The kind can't be changed after the handle is added.",
                ))
                .child(
                    div()
                        .id("picks")
                        .max_h(px(420.0))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap(px(8.0))
                        .child(picks)
                        .child(
                            div()
                                .mt(px(4.0))
                                .text_size(size::SMALL)
                                .text_color(p.muted)
                                .child("Or start from a file"),
                        )
                        .child(from_file(
                            &self.hub,
                            PickFor::File,
                            "file",
                            "Give a program a file",
                            "An SSH key, a certificate or a password list, up to 1 MiB. kv hands it to the programs you allow and never shows it to an agent.",
                            cx,
                        ))
                        .child(from_file(
                            &self.hub,
                            PickFor::Import,
                            "import",
                            "Import a .env or settings file",
                            "Its variables become one handle for a program or CLI. You choose which to keep.",
                            cx,
                        )),
                )
            });
        }

        let mut fields = div().flex().flex_col().gap(px(12.0));
        for field in self.model.view.fields.clone() {
            if !self.model.shown(&field) {
                continue;
            }
            fields = fields.child(self.field(&field, cx));
        }
        let editing = self.model.view.handle.clone();
        let close = this.clone();
        let cancel = this.clone();
        let save = this.clone();
        let title = self.model.view.title.clone();
        dialogs::over("form", 520.0, cx, |card| {
            card.child(dialogs::head(
                title,
                Some(Box::new(move |cx: &mut App| {
                    let _ = close.update(cx, |view, cx| view.close(cx));
                })),
                cx,
            ))
            .when_some(editing, |card, handle| {
                let hub = self.hub.clone();
                card.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .px(px(12.0))
                        .py(px(8.0))
                        .rounded(px(12.0))
                        .bg(p.surface_2)
                        .child(
                            Icon::new(KvIcon::KeyRound)
                                .size(px(16.0))
                                .text_color(p.muted),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(size::SMALL)
                                .text_color(p.muted)
                                .child("Fields left blank keep the current value."),
                        )
                        .child(
                            Button::new("form-reveal", "View or copy current value")
                                .icon(KvIcon::Eye)
                                .look(Look::Outline)
                                .size(Size::Small)
                                .on_click(move |_, _, cx| hub.act(cx, |s| s.ask_reveal(&handle)))
                                .build(cx),
                        ),
                )
            })
            .child(
                div()
                    .id("form-fields")
                    .max_h(px(400.0))
                    .overflow_y_scroll()
                    // It clips: room for a focused field's ring.
                    .p(px(widgets::RING_ROOM))
                    .m(px(-widgets::RING_ROOM))
                    .child(fields),
            )
            .when_some(error, |card, error| {
                card.child(widgets::error_line(error, cx))
            })
            .child(
                dialogs::actions()
                    .child(
                        Button::new("form-cancel", "Cancel")
                            .look(Look::Outline)
                            .on_click(move |_, _, cx| {
                                let _ = cancel.update(cx, |view, cx| view.close(cx));
                            })
                            .build(cx),
                    )
                    .child(
                        Button::new("form-save", "Save")
                            .icon(KvIcon::Check)
                            .look(Look::Primary)
                            .on_click(move |_, window, cx| {
                                let _ = save.update(cx, |view, cx| view.submit(window, cx));
                            })
                            .build(cx),
                    ),
            )
        })
    }
}

impl FormDialog {
    fn field(&self, field: &FieldView, cx: &mut Context<Self>) -> AnyElement {
        let p = theme::current(cx);
        let this = cx.entity().downgrade();
        let label = div()
            .mb(px(5.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(p.text_2)
            .child(field.label.clone());
        let input_look = |input: Input| {
            input
                .rounded(size::PILL)
                .bg(p.surface_2)
                .border_color(p.line)
                .min_h(px(36.0))
                .px(px(14.0))
        };
        let body: AnyElement = match field.kind {
            FieldKind::Choice if is_explained(field) => {
                let chosen = self.model.choice(&field.key).unwrap_or("").to_owned();
                let about = field.explained.iter().find(|o| o.value == chosen);
                let (icon, tone) = kind_look(&chosen);
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.0))
                    .px(px(12.0))
                    .py(px(10.0))
                    .rounded(px(12.0))
                    .border_1()
                    .border_color(p.line)
                    .child(widgets::stat_icon(icon, tone, cx))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .font_weight(FontWeight::BOLD)
                                    .child(about.map_or(chosen.clone(), |a| a.title.clone())),
                            )
                            .child(
                                div()
                                    .text_size(size::SMALL)
                                    .text_color(p.muted)
                                    .child(about.map_or(String::new(), |a| a.detail.clone())),
                            ),
                    )
                    .child(
                        Button::new("form-change", "Change")
                            .icon(KvIcon::Pencil)
                            .look(Look::Ghost)
                            .size(Size::Small)
                            .on_click(move |_, _, cx| {
                                let _ = this.update(cx, |view, cx| {
                                    view.model.step = Step::Pick;
                                    cx.notify();
                                });
                            })
                            .build(cx),
                    )
                    .into_any_element()
            }
            FieldKind::Choice => {
                let chosen = self.model.choice(&field.key).unwrap_or("").to_owned();
                widgets::segmented(
                    field
                        .options
                        .iter()
                        .map(|option| {
                            let this = this.clone();
                            let key = field.key.clone();
                            let value = option.clone();
                            Segment {
                                id: SharedString::from(format!("choice-{}-{option}", field.key))
                                    .into(),
                                label: option.clone().into(),
                                icon: None,
                                checked: *option == chosen,
                                on_click: Box::new(move |_, _, cx| {
                                    let _ = this.update(cx, |view, cx| {
                                        view.model.choose(&key, &value);
                                        cx.notify();
                                    });
                                }),
                            }
                        })
                        .collect(),
                    true,
                    cx,
                )
                .into_any_element()
            }
            FieldKind::Text | FieldKind::Secret => {
                let input = self.inputs.get(&field.key).cloned();
                let mut node = div().flex().flex_col().gap(px(6.0));
                if let Some(input) = &input {
                    node = node.child(input_look(Input::new(input)));
                }
                if field.kind == FieldKind::Text
                    && !field.suggested.is_empty()
                    && let Some(input) = input
                {
                    let mut chips = div().flex().flex_wrap().gap(px(6.0));
                    for (index, item) in field.suggested.iter().enumerate() {
                        let input = input.clone();
                        let item = item.clone();
                        let have = input.read(cx).value().to_string();
                        let taken = have.split(',').map(str::trim).any(|s| s == item);
                        let accent = p.accent.hsla();
                        chips = chips.child(
                            div()
                                .id(("suggest", index))
                                .flex()
                                .items_center()
                                .gap(px(5.0))
                                .px(px(10.0))
                                .min_h(px(26.0))
                                .rounded(size::PILL)
                                .border_1()
                                .border_color(p.line)
                                .bg(p.glass)
                                .font_family(theme::mono_family())
                                .text_size(size::SMALL)
                                .when(taken, |c| c.opacity(0.5))
                                .when(!taken, |c| {
                                    c.cursor_pointer().hover(move |s| s.border_color(accent))
                                })
                                .child(Icon::new(KvIcon::Plus).size(px(13.0)).text_color(p.accent))
                                .child(item.clone())
                                .when(!taken, |c| {
                                    c.on_click(move |_, window, cx| {
                                        input.update(cx, |input, cx| {
                                            let have = input.value().to_string();
                                            let mut items: Vec<&str> = have
                                                .split(',')
                                                .map(str::trim)
                                                .filter(|s| !s.is_empty())
                                                .collect();
                                            items.push(&item);
                                            let joined = items.join(", ");
                                            input.set_value(joined, window, cx);
                                            input.focus(window, cx);
                                        });
                                    })
                                }),
                        );
                    }
                    node = node.child(chips);
                }
                node.into_any_element()
            }
            FieldKind::Pairs => {
                let rows = self.pairs.get(&field.key).map(Vec::as_slice).unwrap_or(&[]);
                let mut node = div().flex().flex_col().gap(px(6.0));
                for (index, row) in rows.iter().enumerate() {
                    let this = this.clone();
                    let key = field.key.clone();
                    let name: AnyElement = match &row.kept {
                        Some(name) => div()
                            .flex_1()
                            .min_h(px(36.0))
                            .px(px(14.0))
                            .flex()
                            .items_center()
                            .rounded(size::PILL)
                            .bg(p.surface_2)
                            .font_family(theme::mono_family())
                            .text_color(p.text_2)
                            .child(name.clone())
                            .into_any_element(),
                        None => div()
                            .flex_1()
                            .child(input_look(Input::new(&row.name)))
                            .into_any_element(),
                    };
                    let remove = match &row.kept {
                        Some(name) => format!("Remove {name}"),
                        None => "Remove this variable".to_owned(),
                    };
                    node = node.child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(name)
                            .child(div().flex_1().child(input_look(Input::new(&row.value))))
                            .child(widgets::icon_button(
                                ("pair-x", index),
                                KvIcon::X,
                                remove,
                                cx,
                                move |_, _, cx| {
                                    let _ = this.update(cx, |view, cx| {
                                        if let Some(rows) = view.pairs.get_mut(&key)
                                            && index < rows.len()
                                        {
                                            rows.remove(index);
                                        }
                                        cx.notify();
                                    });
                                },
                            )),
                    );
                }
                let key = field.key.clone();
                node.child(
                    div().flex().child(
                        Button::new("add-variable", "Add variable")
                            .icon(KvIcon::Plus)
                            .look(Look::Outline)
                            .size(Size::Small)
                            .on_click(move |_, window, cx| {
                                let _ = this.update(cx, |view, cx| {
                                    let row = view.pair_row(String::new(), false, window, cx);
                                    let name = row.name.clone();
                                    view.pairs.entry(key.clone()).or_default().push(row);
                                    name.update(cx, |input, cx| input.focus(window, cx));
                                    cx.notify();
                                });
                            })
                            .build(cx),
                    ),
                )
                .into_any_element()
            }
        };
        div()
            .flex()
            .flex_col()
            .child(label)
            .child(body)
            .when(!field.hint.is_empty(), |node| {
                node.child(
                    div()
                        .mt(px(4.0))
                        .text_size(size::SMALL)
                        .text_color(p.muted)
                        .child(field.hint.clone()),
                )
            })
            .into_any_element()
    }
}

/// One of the picker's cards that start from a file: the form gives way
/// to the file panel, then to that file's own dialog.
fn from_file(
    hub: &Hub,
    what: PickFor,
    kind: &'static str,
    title: &'static str,
    detail: &'static str,
    cx: &App,
) -> gpui::Stateful<gpui::Div> {
    let hub = hub.clone();
    let tile = if what == PickFor::Import {
        "import"
    } else {
        kind
    };
    pick(
        SharedString::from(format!("pick-{kind}")),
        tile,
        title.into(),
        detail.into(),
        cx,
    )
    .on_click(move |_, _, cx| {
        hub.act(cx, |s| s.close_form(true));
        import::pick(hub.clone(), what, cx);
    })
}

/// A kind's card in the first step (`.pick`).
fn pick(
    id: impl Into<gpui::ElementId>,
    kind: &str,
    title: String,
    detail: String,
    cx: &App,
) -> gpui::Stateful<gpui::Div> {
    let p = theme::current(cx);
    let (icon, tone) = kind_look(kind);
    let edge = p.accent.hsla();
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(12.0))
        .px(px(14.0))
        .py(px(11.0))
        .rounded(px(14.0))
        .border_1()
        .border_color(p.line)
        .bg(p.glass)
        .cursor_pointer()
        .hover(move |s| s.border_color(edge))
        .child(widgets::stat_icon(icon, tone, cx))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(div().font_weight(FontWeight::BOLD).child(title))
                .child(
                    div()
                        .text_size(size::SMALL)
                        .text_color(p.muted)
                        .child(detail),
                ),
        )
}

/// Esc on the form: it closes, and the tray hears so.
pub fn escape(state: &mut WindowState) {
    state.close_form(true);
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::forms::{self, Purpose};
    use crate::tray::window::{FromPage, Theme, ToPage};

    const TOKEN: &str = "sk-or-v1-0123456789abcdef";

    fn typed(text: &[(&str, &str)]) -> Typed {
        Typed {
            text: text
                .iter()
                .map(|(k, v)| ((*k).to_owned(), SecretText::new(*v)))
                .collect(),
            pairs: BTreeMap::new(),
        }
    }

    fn window_with(view: FormView) -> WindowState {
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
        s.apply(ToPage::Form { view }, Instant::now());
        s
    }

    /// What the window sends, filled into the form on the tray's side.
    fn effect(values: &BTreeMap<String, SecretText>) -> Result<crate::tui::app::Effect, String> {
        let mut form = forms::new_handle();
        forms::fill(&mut form, values)?;
        forms::submit(&Purpose::Add, &form)
    }

    /// The same values as `filled_values_save_as_the_tui_would` (in
    /// tests/forms.rs), typed into this form: the same effect as the TUI.
    #[test]
    fn a_new_handle_saves_as_the_tui_would() {
        let view = forms::describe(&forms::new_handle());
        let mut model = FormModel::new(view.clone());
        assert_eq!(model.step, Step::Pick, "a new handle starts on the kinds");
        model.pick("kind", "http");
        assert_eq!(model.step, Step::Fields);
        let mut s = window_with(view);
        let values = model.collect(&typed(&[
            ("name", "openrouter"),
            ("description", "Models"),
            ("token", TOKEN),
            ("header", "Authorization"),
            ("template", "Bearer {}"),
            ("hosts", "openrouter.ai, api.openrouter.ai"),
        ]));
        s.submit_form(values);
        let sent: [FromPage; 1] = s.take_outbox().try_into().unwrap();
        let [FromPage::SubmitForm { values }] = sent else {
            panic!("not a submit");
        };
        let mut expected = forms::new_handle();
        forms::fill(
            &mut expected,
            &[
                ("name", "openrouter"),
                ("description", "Models"),
                ("token", TOKEN),
                ("hosts", "openrouter.ai, api.openrouter.ai"),
            ]
            .iter()
            .map(|(k, v)| ((*k).to_owned(), SecretText::new(*v)))
            .collect(),
        )
        .unwrap();
        assert_eq!(
            effect(&values).unwrap(),
            forms::submit(&Purpose::Add, &expected).unwrap()
        );
    }

    #[test]
    fn hidden_fields_are_not_sent_and_variables_go_as_lines() {
        let view = forms::describe(&forms::new_handle());
        let mut model = FormModel::new(view);
        model.pick("kind", "env");
        let shown: Vec<&str> = model
            .view
            .fields
            .iter()
            .filter(|f| model.shown(f))
            .map(|f| f.key.as_str())
            .collect();
        assert!(shown.contains(&"vars"));
        assert!(!shown.contains(&"token") && !shown.contains(&"header"));
        let mut typed = typed(&[("name", "aws"), ("token", "left over from http")]);
        typed.pairs.insert(
            "vars".into(),
            vec![
                ("AWS_ACCESS_KEY_ID".into(), SecretText::new("AKIA1")),
                (String::new(), SecretText::new("")),
                ("AWS_SECRET_ACCESS_KEY".into(), SecretText::new("s3cr3t")),
            ],
        );
        let values = model.collect(&typed);
        assert!(!values.contains_key("token"), "a hidden field is not sent");
        assert_eq!(
            values["vars"].expose(),
            "AWS_ACCESS_KEY_ID=AKIA1\nAWS_SECRET_ACCESS_KEY=s3cr3t"
        );
        assert_eq!(values["kind"].expose(), "env");
        assert!(effect(&values).is_ok());
    }

    #[test]
    fn a_requested_handle_opens_on_its_fields() {
        let mut form = forms::new_handle();
        form.focus_on("token");
        let model = FormModel::new(forms::describe(&form));
        assert_eq!(model.step, Step::Fields);
    }

    #[test]
    fn a_validation_error_shows_beside_the_form_and_done_closes_it() {
        let view = forms::describe(&forms::new_handle());
        let mut s = window_with(view);
        s.submit_form(BTreeMap::new());
        let error = effect(&BTreeMap::new()).unwrap_err();
        s.apply(
            ToPage::FormError {
                message: error.clone(),
            },
            Instant::now(),
        );
        assert_eq!(
            s.form.as_ref().unwrap().error.as_deref(),
            Some(error.as_str())
        );
        assert!(s.busy(), "the form stays up");
        s.apply(ToPage::FormDone, Instant::now());
        assert!(s.form.is_none());
    }
}
