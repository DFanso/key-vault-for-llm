//! kv's look: kv 1.9's colour tokens (its page's `app.css`, kept as
//! `fixtures/app-1.9.css` for the tests), light and dark, and the
//! sizes its page uses, laid over gpui-component's theme so its widgets
//! match kv's own elements.
//!
//! The window follows the system's appearance unless Settings picks Light or
//! Dark (`window::Theme`).

use gpui::{App, Hsla, Rgba, WindowAppearance, px};
use gpui_component::{Theme as KitTheme, ThemeMode};

use crate::tray::window::Theme;

/// A colour as the page wrote it: red, green, blue and an opacity.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: f32,
}

impl Color {
    pub const fn hex(rgb: u32) -> Self {
        Self {
            r: (rgb >> 16) as u8,
            g: (rgb >> 8) as u8,
            b: rgb as u8,
            a: 1.0,
        }
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: f32) -> Self {
        Self { r, g, b, a }
    }

    pub fn hsla(self) -> Hsla {
        Rgba {
            r: f32::from(self.r) / 255.0,
            g: f32::from(self.g) / 255.0,
            b: f32::from(self.b) / 255.0,
            a: self.a,
        }
        .into()
    }
}

impl From<Color> for Hsla {
    fn from(color: Color) -> Self {
        color.hsla()
    }
}

impl From<Color> for gpui::Fill {
    fn from(color: Color) -> Self {
        color.hsla().into()
    }
}

/// A box shadow: offset, blur, colour, in logical pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Shadow {
    pub x: f32,
    pub y: f32,
    pub blur: f32,
    pub color: Color,
}

impl Shadow {
    pub fn box_shadow(self) -> gpui::BoxShadow {
        gpui::BoxShadow {
            color: self.color.hsla(),
            offset: gpui::point(px(self.x), px(self.y)),
            blur_radius: px(self.blur),
            spread_radius: px(0.0),
            inset: false,
        }
    }
}

/// One token's value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Token {
    Color(Color),
    Shadow(Shadow),
}

/// kv's colours, one field per token in kv 1.9's page (`app.css`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub bg: Color,
    pub bg_top: Color,
    pub bg_glow: Color,
    pub surface: Color,
    pub surface_2: Color,
    pub glass: Color,
    pub glass_hover: Color,
    pub line: Color,
    pub line_strong: Color,
    pub text: Color,
    pub text_2: Color,
    pub muted: Color,
    pub accent: Color,
    pub accent_soft: Color,
    pub accent_fill: Color,
    pub on_accent: Color,
    pub teal: Color,
    pub teal_soft: Color,
    pub amber: Color,
    pub amber_soft: Color,
    pub amber_edge: Color,
    pub red: Color,
    pub red_soft: Color,
    pub red_fill: Color,
    pub green: Color,
    pub green_soft: Color,
    pub violet: Color,
    pub violet_soft: Color,
    pub badge_bg: Color,
    pub badge_fg: Color,
    pub shadow: Shadow,
    pub shadow_lg: Shadow,
}

pub const LIGHT: Palette = Palette {
    bg: Color::hex(0xe9edf3),
    bg_top: Color::hex(0xf3f6fa),
    bg_glow: Color::rgba(0, 0, 0, 0.0),
    surface: Color::hex(0xfbfcfe),
    surface_2: Color::hex(0xeef1f6),
    glass: Color::hex(0xf4f6fa),
    glass_hover: Color::hex(0xfbfcfe),
    line: Color::hex(0xdde2ea),
    line_strong: Color::hex(0xc9d0db),
    text: Color::hex(0x14181f),
    text_2: Color::hex(0x4a5361),
    muted: Color::hex(0x5f6a7a),
    accent: Color::hex(0x1f4fb8),
    accent_soft: Color::rgba(36, 85, 194, 0.12),
    accent_fill: Color::hex(0x1a3f9a),
    on_accent: Color::hex(0xffffff),
    teal: Color::hex(0x0d5c99),
    teal_soft: Color::rgba(13, 92, 153, 0.12),
    amber: Color::hex(0x8a5200),
    amber_soft: Color::rgba(168, 90, 0, 0.12),
    amber_edge: Color::rgba(168, 90, 0, 0.40),
    red: Color::hex(0xa61f15),
    red_soft: Color::rgba(166, 31, 21, 0.10),
    red_fill: Color::hex(0xc42b2b),
    green: Color::hex(0x0f6b37),
    green_soft: Color::rgba(15, 107, 55, 0.12),
    violet: Color::hex(0x5b3cc4),
    violet_soft: Color::rgba(91, 60, 196, 0.12),
    badge_bg: Color::hex(0x8a5200),
    badge_fg: Color::hex(0xffffff),
    shadow: Shadow {
        x: 0.0,
        y: 1.0,
        blur: 2.0,
        color: Color::rgba(30, 26, 23, 0.06),
    },
    shadow_lg: Shadow {
        x: 0.0,
        y: 12.0,
        blur: 28.0,
        color: Color::rgba(30, 26, 23, 0.20),
    },
};

pub const DARK: Palette = Palette {
    bg: Color::hex(0x131519),
    bg_top: Color::hex(0x131519),
    bg_glow: Color::rgba(0, 0, 0, 0.0),
    surface: Color::hex(0x1a1d23),
    surface_2: Color::hex(0x232730),
    glass: Color::hex(0x1a1d23),
    glass_hover: Color::hex(0x232730),
    line: Color::hex(0x2a2e37),
    line_strong: Color::hex(0x3a3f4a),
    text: Color::hex(0xf2f4f7),
    text_2: Color::hex(0xc3c8d1),
    muted: Color::hex(0x9aa1ad),
    accent: Color::hex(0x8db4ff),
    accent_soft: Color::rgba(76, 141, 255, 0.16),
    accent_fill: Color::hex(0x1a3f9a),
    on_accent: Color::hex(0xffffff),
    teal: Color::hex(0x7ccbf7),
    teal_soft: Color::rgba(79, 184, 242, 0.15),
    amber: Color::hex(0xffbe4d),
    amber_soft: Color::rgba(255, 176, 32, 0.15),
    amber_edge: Color::rgba(255, 176, 32, 0.40),
    red: Color::hex(0xffb0b0),
    red_soft: Color::rgba(255, 92, 92, 0.15),
    red_fill: Color::hex(0xc42b2b),
    green: Color::hex(0x5be3a0),
    green_soft: Color::rgba(61, 214, 140, 0.15),
    violet: Color::hex(0xb9a6ff),
    violet_soft: Color::rgba(160, 136, 255, 0.16),
    badge_bg: Color::hex(0xffbe4d),
    badge_fg: Color::hex(0x1e1a17),
    shadow: Shadow {
        x: 0.0,
        y: 1.0,
        blur: 2.0,
        color: Color::rgba(0, 0, 0, 0.25),
    },
    shadow_lg: Shadow {
        x: 0.0,
        y: 12.0,
        blur: 28.0,
        color: Color::rgba(0, 0, 0, 0.45),
    },
};

impl Palette {
    /// Every token by its CSS name, for the test against `app.css`.
    pub fn tokens(&self) -> [(&'static str, Token); 32] {
        [
            ("bg", Token::Color(self.bg)),
            ("bg-top", Token::Color(self.bg_top)),
            ("bg-glow", Token::Color(self.bg_glow)),
            ("surface", Token::Color(self.surface)),
            ("surface-2", Token::Color(self.surface_2)),
            ("glass", Token::Color(self.glass)),
            ("glass-hover", Token::Color(self.glass_hover)),
            ("line", Token::Color(self.line)),
            ("line-strong", Token::Color(self.line_strong)),
            ("text", Token::Color(self.text)),
            ("text-2", Token::Color(self.text_2)),
            ("muted", Token::Color(self.muted)),
            ("accent", Token::Color(self.accent)),
            ("accent-soft", Token::Color(self.accent_soft)),
            ("accent-fill", Token::Color(self.accent_fill)),
            ("on-accent", Token::Color(self.on_accent)),
            ("teal", Token::Color(self.teal)),
            ("teal-soft", Token::Color(self.teal_soft)),
            ("amber", Token::Color(self.amber)),
            ("amber-soft", Token::Color(self.amber_soft)),
            ("amber-edge", Token::Color(self.amber_edge)),
            ("red", Token::Color(self.red)),
            ("red-soft", Token::Color(self.red_soft)),
            ("red-fill", Token::Color(self.red_fill)),
            ("green", Token::Color(self.green)),
            ("green-soft", Token::Color(self.green_soft)),
            ("violet", Token::Color(self.violet)),
            ("violet-soft", Token::Color(self.violet_soft)),
            ("badge-bg", Token::Color(self.badge_bg)),
            ("badge-fg", Token::Color(self.badge_fg)),
            ("shadow", Token::Shadow(self.shadow)),
            ("shadow-lg", Token::Shadow(self.shadow_lg)),
        ]
    }
}

/// The page's sizes, in logical pixels.
pub mod size {
    use gpui::{Pixels, px};

    /// Cards and panels (`--radius`).
    pub const RADIUS: Pixels = px(14.0);
    /// Buttons, tabs and badges are pills.
    pub const PILL: Pixels = px(999.0);
    /// Body text, and its line height as a multiple.
    pub const TEXT: Pixels = px(13.0);
    pub const LINE_HEIGHT: f32 = 1.5;
    pub const SMALL: Pixels = px(12.0);
    pub const H1: Pixels = px(24.0);
    pub const H2: Pixels = px(17.0);
    pub const H3: Pixels = px(14.0);
}

/// The monospace family for values and code, as the page's `--mono` picks
/// on each system.
pub fn mono_family() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(windows) {
        "Cascadia Mono"
    } else {
        "DejaVu Sans Mono"
    }
}

/// Whether kv draws dark: as Settings says, or as the system is.
pub fn is_dark(setting: Theme, system: WindowAppearance) -> bool {
    match setting {
        Theme::Light => false,
        Theme::Dark => true,
        Theme::System => matches!(
            system,
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        ),
    }
}

/// The palette kv draws with.
pub fn palette(dark: bool) -> &'static Palette {
    if dark { &DARK } else { &LIGHT }
}

/// The palette in use now, for kv's own elements.
pub fn current(cx: &App) -> &'static Palette {
    palette(KitTheme::global(cx).is_dark())
}

/// Lays kv's palette over gpui-component's theme, for `setting` on a system
/// that is `system`, and redraws every window.
pub fn apply(setting: Theme, system: WindowAppearance, cx: &mut App) {
    let dark = is_dark(setting, system);
    KitTheme::change(
        if dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );
    let p = palette(dark);
    KitTheme::update(cx, |theme| {
        theme.font_size = size::TEXT;
        theme.mono_font_family = mono_family().into();
        let c = &mut theme.colors;
        c.background = p.bg.hsla();
        c.foreground = p.text.hsla();
        c.border = p.line.hsla();
        c.input = p.line_strong.hsla();
        c.ring = p.accent.hsla();
        c.caret = p.text.hsla();
        c.selection = p.accent_soft.hsla();
        c.link = p.accent.hsla();
        c.link_hover = p.accent.hsla();
        c.link_active = p.accent.hsla();
        c.primary = p.accent_fill.hsla();
        c.primary_hover = p.accent_fill.hsla();
        c.primary_active = p.accent_fill.hsla();
        c.primary_foreground = p.on_accent.hsla();
        c.secondary = p.surface_2.hsla();
        c.secondary_hover = p.glass_hover.hsla();
        c.secondary_active = p.glass.hsla();
        c.secondary_foreground = p.text.hsla();
        c.muted = p.surface_2.hsla();
        c.muted_foreground = p.muted.hsla();
        c.accent = p.glass_hover.hsla();
        c.accent_foreground = p.text.hsla();
        c.danger = p.red_fill.hsla();
        c.danger_hover = p.red_fill.hsla();
        c.danger_active = p.red_fill.hsla();
        c.danger_foreground = p.on_accent.hsla();
        c.warning = p.amber.hsla();
        c.success = p.green.hsla();
        c.info = p.teal.hsla();
        c.popover = p.surface.hsla();
        c.popover_foreground = p.text.hsla();
        c.list = p.surface.hsla();
        c.list_hover = p.glass_hover.hsla();
        c.table = p.surface.hsla();
        c.window_border = p.line.hsla();
        c.title_bar = p.bg_top.hsla();
        c.title_bar_border = p.line.hsla();
    });
}

/// Whether `a` and `b` are the same size; for tests.
#[cfg(test)]
fn same(a: gpui::Pixels, b: gpui::Pixels) -> bool {
    (f32::from(a) - f32::from(b)).abs() < f32::EPSILON
}

#[cfg(test)]
mod tests {
    use super::*;

    /// kv 1.9's page. It goes in kv 2.0's last step; the values stay here.
    const APP_CSS: &str = include_str!("fixtures/app-1.9.css");

    fn block<'a>(css: &'a str, opening: &str) -> &'a str {
        let start = css.find(opening).expect(opening) + opening.len();
        let end = start + css[start..].find('}').unwrap();
        &css[start..end]
    }

    fn color(value: &str) -> Color {
        let value = value.trim();
        if value == "transparent" {
            return Color::rgba(0, 0, 0, 0.0);
        }
        if let Some(hex) = value.strip_prefix('#') {
            return Color::hex(u32::from_str_radix(hex, 16).unwrap());
        }
        let inner = value
            .strip_prefix("rgba(")
            .and_then(|v| v.strip_suffix(')'))
            .unwrap_or_else(|| panic!("{value}"));
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        Color::rgba(
            parts[0].parse().unwrap(),
            parts[1].parse().unwrap(),
            parts[2].parse().unwrap(),
            parts[3].parse().unwrap(),
        )
    }

    fn pixels(value: &str) -> f32 {
        value.trim_end_matches("px").parse().unwrap()
    }

    fn token(name: &str, value: &str) -> Token {
        if name.starts_with("shadow") {
            let rgba = value.find("rgba").unwrap();
            let lengths: Vec<&str> = value[..rgba].split_whitespace().collect();
            Token::Shadow(Shadow {
                x: pixels(lengths[0]),
                y: pixels(lengths[1]),
                blur: pixels(lengths[2]),
                color: color(&value[rgba..]),
            })
        } else {
            Token::Color(color(value))
        }
    }

    /// `--name: value` pairs, without the ones that are not colours.
    fn tokens(block: &str) -> Vec<(String, Token)> {
        block
            .lines()
            .filter_map(|line| line.trim().strip_prefix("--"))
            .filter_map(|line| line.trim_end_matches(';').split_once(':'))
            .filter(|(name, _)| !matches!(*name, "radius" | "mono"))
            .map(|(name, value)| (name.to_owned(), token(name, value.trim())))
            .collect()
    }

    fn check(palette: &Palette, block: &str) {
        let css = tokens(block);
        let ours = palette.tokens();
        assert_eq!(css.len(), ours.len(), "the same tokens");
        for ((name, value), (our_name, our_value)) in css.iter().zip(ours) {
            assert_eq!(name, our_name);
            assert_eq!(*value, our_value, "--{name}");
        }
    }

    #[test]
    fn the_light_palette_is_the_pages() {
        check(&LIGHT, block(APP_CSS, ":root {"));
    }

    #[test]
    fn the_dark_palette_is_the_pages_in_both_its_dark_blocks() {
        check(&DARK, block(APP_CSS, ":root[data-theme=\"dark\"] {"));
        check(&DARK, block(APP_CSS, ":root:not([data-theme=\"light\"]) {"));
    }

    #[test]
    fn the_radius_is_the_pages() {
        let root = block(APP_CSS, ":root {");
        let radius = root
            .lines()
            .find_map(|line| line.trim().strip_prefix("--radius:"))
            .unwrap();
        assert!(same(
            px(pixels(radius.trim().trim_end_matches(';'))),
            size::RADIUS
        ));
    }

    #[test]
    fn the_setting_wins_over_the_system() {
        for system in [WindowAppearance::Light, WindowAppearance::Dark] {
            assert!(!is_dark(Theme::Light, system));
            assert!(is_dark(Theme::Dark, system));
        }
        assert!(is_dark(Theme::System, WindowAppearance::Dark));
        assert!(is_dark(Theme::System, WindowAppearance::VibrantDark));
        assert!(!is_dark(Theme::System, WindowAppearance::Light));
        assert!(!is_dark(Theme::System, WindowAppearance::VibrantLight));
    }

    #[test]
    fn colours_convert_exactly() {
        let white: Rgba = Color::hex(0xffffff).hsla().into();
        assert_eq!((white.r, white.g, white.b, white.a), (1.0, 1.0, 1.0, 1.0));
        let soft: Rgba = Color::rgba(36, 85, 194, 0.12).hsla().into();
        assert!((soft.a - 0.12).abs() < 1e-6);
        assert!((soft.b - 194.0 / 255.0).abs() < 1e-3);
    }
}
