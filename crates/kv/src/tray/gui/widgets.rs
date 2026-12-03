//! kv's controls as kv 1.9's page drew them (`fixtures/app-1.9.css`):
//! pill buttons in their styles and sizes, segmented choices, the "or" divider and the waiting
//! spinner. Drawn with GPUI's own elements so they match the page exactly;
//! text is always plain text, never markup.

use std::time::Duration;

use gpui::prelude::FluentBuilder as _;
use gpui::{
    Animation, AnimationExt, App, ClickEvent, Div, ElementId, FontWeight, InteractiveElement,
    IntoElement, ParentElement, SharedString, StatefulInteractiveElement, Styled, Transformation,
    Window, div, percentage, px, svg,
};
use gpui_component::Icon;

use super::icons::KvIcon;
use super::theme::{self, Palette, size};

/// A button's look (`button.primary`, `.outline`, `.ghost`, ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// Filled with the accent.
    Primary,
    /// An edge, on glass.
    Outline,
    /// Text only, which takes the accent when hovered.
    Ghost,
    /// Outline in red, for what cannot be undone.
    Danger,
    /// Filled red.
    DangerFill,
    /// Plain grey text that turns red when hovered, for a strong choice
    /// that should not draw the eye (`button.quiet`).
    Quiet,
}

/// A button's size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    Normal,
    /// The page's `.md`.
    Medium,
    /// The whole width, taller (`.wide`).
    Wide,
    Small,
}

/// What a click does.
pub type OnClick = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// A pill button: an optional icon and a label. `Normal` and `Outline`
/// unless told otherwise.
pub struct Button {
    id: ElementId,
    label: SharedString,
    icon: Option<KvIcon>,
    look: Look,
    size: Size,
    disabled: bool,
    on_click: Option<OnClick>,
}

impl Button {
    pub fn new(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            icon: None,
            look: Look::Outline,
            size: Size::Normal,
            disabled: false,
            on_click: None,
        }
    }

    pub fn icon(mut self, icon: KvIcon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn look(mut self, look: Look) -> Self {
        self.look = look;
        self
    }

    pub fn size(mut self, size: Size) -> Self {
        self.size = size;
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    pub fn on_click(mut self, f: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static) -> Self {
        self.on_click = Some(Box::new(f));
        self
    }

    pub fn build(self, cx: &App) -> impl IntoElement {
        let p = theme::current(cx);
        let (fg, bg, edge) = colours(p, self.look);
        let mut node = div()
            .id(self.id)
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .gap(px(7.0))
            .rounded(size::PILL)
            .border_1()
            .border_color(edge)
            .bg(bg)
            .text_color(fg)
            .font_weight(if self.look == Look::Quiet {
                FontWeight::MEDIUM
            } else {
                FontWeight::SEMIBOLD
            })
            .whitespace_nowrap();
        node = match self.size {
            Size::Normal => node.min_h(px(32.0)).px(px(14.0)).py(px(5.0)),
            Size::Medium => node.min_h(px(36.0)).px(px(16.0)).py(px(6.0)),
            Size::Wide => node
                .w_full()
                .min_h(px(42.0))
                .px(px(14.0))
                .text_size(px(14.0)),
            Size::Small => node
                .min_h(px(28.0))
                .px(px(12.0))
                .py(px(3.0))
                .text_size(size::SMALL),
        };
        if let Some(icon) = self.icon {
            node = node.child(Icon::new(icon).size(px(16.0)));
        }
        node = node.child(self.label);
        if self.disabled {
            return node.opacity(0.55);
        }
        let (hover_fg, hover_bg, hover_edge) = hovered(p, self.look);
        node = node
            .cursor_pointer()
            .hover(move |s| s.text_color(hover_fg).bg(hover_bg).border_color(hover_edge));
        if let Some(on_click) = self.on_click {
            node = node.on_click(move |event, window, cx| on_click(event, window, cx));
        }
        node
    }
}

fn colours(p: &Palette, look: Look) -> (gpui::Hsla, gpui::Hsla, gpui::Hsla) {
    let clear = gpui::transparent_black();
    match look {
        Look::Primary => (p.on_accent.hsla(), p.accent_fill.hsla(), clear),
        Look::Outline => (p.text.hsla(), p.glass.hsla(), p.line_strong.hsla()),
        Look::Ghost => (p.text_2.hsla(), clear, clear),
        Look::Danger => (p.red.hsla(), p.glass.hsla(), p.line_strong.hsla()),
        Look::DangerFill => (gpui::white(), p.red_fill.hsla(), clear),
        Look::Quiet => (p.text_2.hsla(), clear, clear),
    }
}

fn hovered(p: &Palette, look: Look) -> (gpui::Hsla, gpui::Hsla, gpui::Hsla) {
    let (fg, bg, edge) = colours(p, look);
    match look {
        // The page brightens the fill a little.
        Look::Primary | Look::DangerFill => (fg, bg.blend(gpui::white().opacity(0.08)), edge),
        Look::Outline => (p.accent.hsla(), bg, p.accent.hsla()),
        Look::Ghost => (p.accent.hsla(), p.accent_soft.hsla(), edge),
        Look::Danger => (p.red.hsla(), p.red_soft.hsla(), p.red.hsla()),
        Look::Quiet => (p.red.hsla(), p.red_soft.hsla(), edge),
    }
}

/// A round button that is only an icon, with its name for screen readers
/// and as its tooltip.
pub fn icon_button(
    id: impl Into<ElementId>,
    icon: KvIcon,
    label: impl Into<SharedString>,
    cx: &App,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let p = theme::current(cx);
    let (hover_fg, hover_bg) = (p.accent.hsla(), p.accent_soft.hsla());
    let label: SharedString = label.into();
    div()
        .id(id.into())
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(34.0))
        .rounded(size::PILL)
        .text_color(p.text_2)
        .cursor_pointer()
        .hover(move |s| s.text_color(hover_fg).bg(hover_bg))
        .tooltip(move |window, cx| {
            gpui_component::tooltip::Tooltip::new(label.clone()).build(window, cx)
        })
        .child(Icon::new(icon).size(px(18.0)))
        .on_click(on_click)
}

/// One choice of a segmented control.
pub struct Segment {
    pub id: ElementId,
    pub label: SharedString,
    pub icon: Option<KvIcon>,
    pub checked: bool,
    pub on_click: OnClick,
}

/// Choices side by side in a pill, the chosen one raised (`.segmented`).
pub fn segmented(segments: Vec<Segment>, small: bool, cx: &App) -> Div {
    let p = theme::current(cx);
    let (hover_fg, hover_bg) = (p.text.hsla(), p.glass_hover.hsla());
    div()
        .flex()
        .flex_none()
        .p(px(3.0))
        .gap(px(2.0))
        .rounded(size::PILL)
        .bg(p.glass)
        .border_1()
        .border_color(p.line)
        .children(segments.into_iter().map(|segment| {
            let mut node = div()
                .id(segment.id)
                .flex()
                .items_center()
                .gap(px(7.0))
                .rounded(size::PILL)
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(p.text_2)
                .cursor_pointer();
            node = if small {
                node.min_h(px(26.0))
                    .px(px(10.0))
                    .py(px(2.0))
                    .text_size(size::SMALL)
            } else {
                node.min_h(px(28.0)).px(px(12.0)).py(px(3.0))
            };
            if segment.checked {
                node = node
                    .bg(p.surface_2)
                    .text_color(p.text)
                    .border_1()
                    .border_color(p.line_strong);
            } else {
                node = node.hover(move |s| s.text_color(hover_fg).bg(hover_bg));
            }
            if let Some(icon) = segment.icon {
                node = node.child(Icon::new(icon).size(px(14.0)));
            }
            let on_click = segment.on_click;
            node.child(segment.label)
                .on_click(move |event, window, cx| on_click(event, window, cx))
        }))
}

/// A line each side of `text` (`.or`).
pub fn or_divider(text: impl Into<SharedString>, cx: &App) -> Div {
    let p = theme::current(cx);
    let line = || div().flex_1().h(px(1.0)).bg(p.line);
    div()
        .flex()
        .w_full()
        .items_center()
        .gap(px(10.0))
        .text_color(p.muted)
        .text_size(size::SMALL)
        .child(line())
        .child(text.into())
        .child(line())
}

/// A spinner beside `text`: something is on its way (`.waiting`).
pub fn waiting(text: impl Into<SharedString>, cx: &App) -> Div {
    let p = theme::current(cx);
    div()
        .flex()
        .items_center()
        .gap(px(10.0))
        .text_color(p.text_2)
        .font_weight(FontWeight::SEMIBOLD)
        .child(spinner(p))
        .child(text.into())
}

fn spinner(p: &Palette) -> Div {
    div()
        .relative()
        .size(px(18.0))
        .flex_none()
        .child(
            svg()
                .absolute()
                .size_full()
                .path(super::icons::RING)
                .text_color(p.accent_soft),
        )
        .child(
            svg()
                .absolute()
                .size_full()
                .path(super::icons::ARC)
                .text_color(p.accent)
                .with_animation(
                    "spin",
                    Animation::new(Duration::from_millis(900)).repeat(),
                    |arc, turn| arc.with_transformation(Transformation::rotate(percentage(turn))),
                ),
        )
}

/// The red line under a form: why something failed (`.message`).
pub fn error_line(text: impl Into<SharedString>, cx: &App) -> Div {
    let p = theme::current(cx);
    div()
        .text_color(p.red)
        .font_weight(FontWeight::SEMIBOLD)
        .child(text.into())
}

/// A tone for chips and icon tiles (`.tone-*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Accent,
    Teal,
    Amber,
    Red,
    Green,
    Violet,
    Grey,
    Fill,
}

impl Tone {
    /// Its background and its text colour, and an edge for grey.
    pub fn colours(self, p: &Palette) -> (gpui::Hsla, gpui::Hsla, Option<gpui::Hsla>) {
        match self {
            Tone::Accent => (p.accent_soft.hsla(), p.accent.hsla(), None),
            Tone::Teal => (p.teal_soft.hsla(), p.teal.hsla(), None),
            Tone::Amber => (p.amber_soft.hsla(), p.amber.hsla(), None),
            Tone::Red => (p.red_soft.hsla(), p.red.hsla(), None),
            Tone::Green => (p.green_soft.hsla(), p.green.hsla(), None),
            Tone::Violet => (p.violet_soft.hsla(), p.violet.hsla(), None),
            Tone::Grey => (p.surface_2.hsla(), p.text_2.hsla(), Some(p.line.hsla())),
            Tone::Fill => (p.accent_fill.hsla(), p.on_accent.hsla(), None),
        }
    }
}

/// A small pill of text in `tone`, with an icon (`.chip`).
/// The room a focused input's ring takes outside it: gpui-component draws
/// a 3 px ring beyond the 1 px border. A container that clips (one that
/// scrolls) and holds inputs gets this much padding, taken back with as
/// much negative margin, so the ring shows whole and nothing moves.
pub const RING_ROOM: f32 = 4.0;

/// Esc in a search `field` that has the cursor and holds text: the text
/// goes, and the window stays (as in 1.9). Whether it did.
pub fn clear_on_escape(
    field: &gpui::Entity<gpui_component::input::InputState>,
    window: &mut Window,
    cx: &mut App,
) -> bool {
    use gpui::Focusable;
    let state = field.read(cx);
    if state.value().is_empty() || !state.focus_handle(cx).is_focused(window) {
        return false;
    }
    field.update(cx, |field, cx| field.set_value("", window, cx));
    true
}

pub fn chip(label: impl Into<SharedString>, tone: Tone, icon: Option<KvIcon>, cx: &App) -> Div {
    let p = theme::current(cx);
    let (bg, fg, edge) = tone.colours(p);
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(5.0))
        .px(px(9.0))
        .py(px(1.0))
        .rounded(size::PILL)
        .bg(bg)
        .text_color(fg)
        .border_1()
        .border_color(edge.unwrap_or(gpui::transparent_black()))
        .text_size(px(11.5))
        .font_weight(FontWeight::SEMIBOLD)
        .whitespace_nowrap()
        .children(icon.map(|icon| Icon::new(icon).size(px(12.0))))
        .child(label.into())
}

/// An icon on a rounded tile in `tone` (`.stat-icon`). The page draws the
/// accent, teal, amber and violet tiles neutral: colour is for status.
pub fn stat_icon(icon: KvIcon, tone: Tone, cx: &App) -> Div {
    let p = theme::current(cx);
    let tone = match tone {
        Tone::Accent | Tone::Teal | Tone::Amber | Tone::Violet => Tone::Grey,
        other => other,
    };
    let (bg, fg, _) = tone.colours(p);
    div()
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(34.0))
        .rounded(px(11.0))
        .bg(bg)
        .text_color(fg)
        .child(Icon::new(icon).size(px(18.0)))
}

/// An on/off switch, drawn only: its row takes the click (`.switch`).
pub fn switch(on: bool, small: bool, cx: &App) -> Div {
    let p = theme::current(cx);
    let (width, height, knob, pad) = if small {
        (34.0, 20.0, 16.0, 2.0)
    } else {
        (46.0, 26.0, 20.0, 3.0)
    };
    div()
        .flex()
        .flex_none()
        .items_center()
        .w(px(width))
        .h(px(height))
        .p(px(pad))
        .rounded(size::PILL)
        .bg(if on { p.accent_fill } else { p.line_strong })
        .when(on, |s| s.justify_end())
        .child(
            div()
                .size(px(knob))
                .rounded_full()
                .bg(gpui::white())
                .shadow(vec![gpui::BoxShadow {
                    color: gpui::black().opacity(0.3),
                    offset: gpui::point(px(0.0), px(1.0)),
                    blur_radius: px(3.0),
                    spread_radius: px(0.0),
                    inset: false,
                }]),
        )
}
