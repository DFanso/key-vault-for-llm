//! The flyout's behaviour and where kv's windows go, as plain values and
//! functions so they can be tested without a screen.
//!
//! A click on the tray icon opens the flyout (kv's small menu) beside the
//! icon, and a second click hides it. Clicking the icon takes the focus
//! from the flyout first, which hides it, so the click that follows a
//! hide by focus is the same click and must not open it again: kv 1.9's
//! "recently hidden" guard.
//!
//! Each platform places with its own half (macOS from the pointer, Windows
//! from the icon; Linux has no flyout), but all of it is built and tested
//! everywhere.
#![allow(dead_code)]

use std::time::{Duration, Instant};

use crate::tray::window::Stays;

/// How soon after the flyout hid a click on the icon is the same click:
/// the click that took the focus away hid it, so it stays hidden.
pub const RECLICK: Duration = Duration::from_millis(400);

/// How long after the flyout shows a loss of focus does not hide it:
/// Windows may refuse the window the focus as it appears, and the user has
/// not clicked elsewhere yet.
pub const SETTLE: Duration = Duration::from_millis(600);

/// The full window's size, in logical pixels.
pub const FULL: (f64, f64) = (800.0, 600.0);
/// The flyout's size, in logical pixels.
pub const MENU: (f64, f64) = (300.0, 330.0);
/// How much taller the flyout is with its line for an update on offer.
pub const UPDATE_LINE: f64 = 40.0;
/// The space between a window and the tray icon or the screen's edge, in
/// physical pixels (half of it in points on macOS).
pub const GAP: f64 = 12.0;

/// The flyout's size, with or without its update line.
pub fn menu_size(update_line: bool) -> (f64, f64) {
    if update_line {
        (MENU.0, MENU.1 + UPDATE_LINE)
    } else {
        MENU
    }
}

/// What a click on the tray icon does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Click {
    Open,
    Hide,
    /// The click that just hid the flyout by taking its focus.
    Nothing,
}

/// What the flyout losing the focus does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blur {
    Hide,
    /// Something keeps it up (`Stays`); a secret it shows still hides.
    Stay,
    /// It has only just shown, or is not showing: nothing.
    Nothing,
}

/// Whether kv's window shows, and when it last showed and hid: the flyout,
/// or on macOS and Windows the full window, which pops up and hides as the
/// flyout does (as 1.9's one window did).
#[derive(Clone, Copy, Debug, Default)]
pub struct FlyoutState {
    open: bool,
    shown_at: Option<Instant>,
    hidden_at: Option<Instant>,
}

impl FlyoutState {
    pub fn is_open(&self) -> bool {
        self.open
    }

    /// The icon was clicked at `now`.
    pub fn click(&mut self, now: Instant) -> Click {
        if self.open {
            self.hide(now);
            Click::Hide
        } else if self
            .hidden_at
            .is_some_and(|hid| now.saturating_duration_since(hid) < RECLICK)
        {
            Click::Nothing
        } else {
            self.shown(now);
            Click::Open
        }
    }

    /// The flyout lost the focus at `now`.
    pub fn blur(&mut self, now: Instant, stays: Stays) -> Blur {
        if !self.open {
            Blur::Nothing
        } else if stays.any() {
            Blur::Stay
        } else if self
            .shown_at
            .is_some_and(|shown| now.saturating_duration_since(shown) < SETTLE)
        {
            Blur::Nothing
        } else {
            self.hide(now);
            Blur::Hide
        }
    }

    /// Whether it has shown long enough at `now` that a change is the
    /// user's, not its own opening.
    pub fn settled(&self, now: Instant) -> bool {
        self.open
            && self
                .shown_at
                .is_none_or(|shown| now.saturating_duration_since(shown) >= SETTLE)
    }

    /// The flyout showed at `now`, from a click or because the worker
    /// opened it.
    pub fn shown(&mut self, now: Instant) {
        self.open = true;
        self.shown_at = Some(now);
    }

    /// The flyout hid at `now`: by a click, by focus, or because kv's full
    /// window took over.
    pub fn hide(&mut self, now: Instant) {
        self.open = false;
        self.hidden_at = Some(now);
    }
}

/// A rectangle: `x` and `y` are its top left (bottom left on macOS).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Rect {
    fn contains(&self, x: f64, y: f64) -> bool {
        (self.x..=self.x + self.width).contains(&x) && (self.y..=self.y + self.height).contains(&y)
    }
}

/// A Mac screen, in points from the bottom left of the main screen.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MacScreen {
    pub frame: Rect,
    /// Without the menu bar and the Dock.
    pub visible: Rect,
}

/// Where a window goes and how big it is, in logical pixels from the top
/// left, as GPUI places windows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Placed {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// macOS: the flyout goes under the menu bar of the screen the pointer
/// (`at`) is on, centred on it and kept inside that screen's visible area.
/// A window larger than the area shrinks to fit. tray-icon's own rectangle
/// for the icon comes in a mix of scales when the screens differ, so the
/// pointer at the click stands for the icon, as in kv 1.9.
///
/// `screens[0]` is the main screen (the one with the menu bar), which
/// macOS counts from; `fallback` is used when `at` is on no screen.
pub fn place_on_mac(
    at: (f64, f64),
    screens: &[MacScreen],
    fallback: Option<MacScreen>,
    wanted: (f64, f64),
) -> Option<Placed> {
    let main = screens.first()?;
    let screen = screens
        .iter()
        .find(|screen| screen.frame.contains(at.0, at.1))
        .copied()
        .or(fallback)?;
    let area = screen.visible;
    let gap = GAP / 2.0;
    let width = wanted.0.min(area.width - 2.0 * gap);
    let height = wanted.1.min(area.height - 2.0 * gap);
    let left = (at.0 - width / 2.0).clamp(
        area.x + gap,
        (area.x + area.width - width - gap).max(area.x + gap),
    );
    let top = area.y + area.height - gap;
    Some(Placed {
        x: left,
        // From the top of the main screen.
        y: main.frame.height - top,
        width,
        height,
    })
}

/// Windows: the flyout goes beside the icon, above it when the icon is in
/// the lower half of its monitor (a taskbar at the bottom), below it
/// otherwise, and always on that monitor. Everything here is in physical
/// pixels: `icon` from tray-icon, `monitor` the one the icon is on, and
/// `size` the flyout's. Returns the flyout's top left.
pub fn place(icon: Rect, monitor: Rect, size: (f64, f64)) -> (f64, f64) {
    let (cx, cy) = (icon.x + icon.width / 2.0, icon.y + icon.height / 2.0);
    let (w, h) = size;
    let x = (cx - w / 2.0).clamp(
        monitor.x + GAP,
        (monitor.x + monitor.width - w - GAP).max(monitor.x + GAP),
    );
    let y = if cy < monitor.y + monitor.height / 2.0 {
        icon.y + icon.height + GAP
    } else {
        icon.y - h - GAP
    };
    let y = y.clamp(
        monitor.y + GAP,
        (monitor.y + monitor.height - h - GAP).max(monitor.y + GAP),
    );
    (x, y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }

    #[test]
    fn the_window_settles_before_a_move_counts_as_the_users() {
        let mut shown = FlyoutState::default();
        let t = t0();
        assert!(!shown.settled(t), "not showing");
        shown.shown(t);
        assert!(!shown.settled(t + Duration::from_millis(100)), "placing it");
        assert!(shown.settled(t + SETTLE));
        shown.hide(t + SETTLE);
        assert!(!shown.settled(t + SETTLE * 2));
    }

    #[test]
    fn the_full_window_hides_on_a_click_elsewhere_unless_something_keeps_it() {
        let mut shown = FlyoutState::default();
        let t = t0();
        shown.shown(t);
        // Its own opening takes the focus about; that is not the user.
        assert_eq!(shown.blur(t, Stays::default()), Blur::Nothing);
        let later = t + SETTLE;
        let moved = Stays {
            moved: true,
            ..Stays::default()
        };
        assert_eq!(shown.blur(later, moved), Blur::Stay);
        let picking = Stays {
            picking: true,
            ..Stays::default()
        };
        assert_eq!(shown.blur(later, picking), Blur::Stay);
        assert_eq!(shown.blur(later, Stays::default()), Blur::Hide);
        // The click on the icon that took the focus does not reopen it.
        assert_eq!(
            shown.click(later + Duration::from_millis(50)),
            Click::Nothing
        );
    }

    #[test]
    fn a_click_opens_and_a_second_click_hides() {
        let mut flyout = FlyoutState::default();
        let t = t0();
        assert_eq!(flyout.click(t), Click::Open);
        assert!(flyout.is_open());
        assert_eq!(flyout.click(t + Duration::from_secs(2)), Click::Hide);
        assert!(!flyout.is_open());
    }

    #[test]
    fn the_click_right_after_a_hide_by_focus_keeps_it_hidden() {
        let mut flyout = FlyoutState::default();
        let t = t0();
        flyout.click(t);
        // Clicking the icon takes the focus first...
        let blurred = t + Duration::from_secs(2);
        assert_eq!(flyout.blur(blurred, Stays::default()), Blur::Hide);
        // ...and then the click itself arrives: the same click.
        assert_eq!(
            flyout.click(blurred + Duration::from_millis(50)),
            Click::Nothing
        );
        assert!(!flyout.is_open());
        // A click later is a new one.
        assert_eq!(flyout.click(blurred + RECLICK), Click::Open);
    }

    #[test]
    fn a_click_soon_after_a_click_hide_is_also_the_same_click() {
        let mut flyout = FlyoutState::default();
        let t = t0();
        flyout.click(t);
        let hid = t + Duration::from_secs(1);
        assert_eq!(flyout.click(hid), Click::Hide);
        assert_eq!(
            flyout.click(hid + Duration::from_millis(100)),
            Click::Nothing
        );
    }

    #[test]
    fn stays_keeps_it_up_when_the_focus_leaves() {
        let mut flyout = FlyoutState::default();
        let t = t0();
        flyout.click(t);
        let later = t + Duration::from_secs(5);
        for stays in [
            Stays {
                prompting: true,
                ..Stays::default()
            },
            Stays {
                picking: true,
                ..Stays::default()
            },
            Stays {
                busy: true,
                ..Stays::default()
            },
        ] {
            assert_eq!(flyout.blur(later, stays), Blur::Stay, "{stays:?}");
            assert!(flyout.is_open());
        }
        assert_eq!(flyout.blur(later, Stays::default()), Blur::Hide);
    }

    #[test]
    fn a_blur_as_it_appears_does_not_hide_it() {
        let mut flyout = FlyoutState::default();
        let t = t0();
        flyout.click(t);
        assert_eq!(
            flyout.blur(t + Duration::from_millis(100), Stays::default()),
            Blur::Nothing
        );
        assert!(flyout.is_open());
        assert_eq!(flyout.blur(t + SETTLE, Stays::default()), Blur::Hide);
    }

    #[test]
    fn a_blur_while_hidden_does_nothing() {
        let mut flyout = FlyoutState::default();
        assert_eq!(flyout.blur(t0(), Stays::default()), Blur::Nothing);
    }

    #[test]
    fn the_update_line_makes_the_flyout_taller() {
        assert_eq!(menu_size(false), MENU);
        assert_eq!(menu_size(true), (MENU.0, MENU.1 + UPDATE_LINE));
    }

    fn screen(x: f64, y: f64, width: f64, height: f64, bar: f64) -> MacScreen {
        MacScreen {
            frame: Rect {
                x,
                y,
                width,
                height,
            },
            visible: Rect {
                x,
                y,
                width,
                height: height - bar,
            },
        }
    }

    #[test]
    fn on_a_mac_it_hangs_under_the_menu_bar_centred_on_the_pointer() {
        let main = screen(0.0, 0.0, 1440.0, 900.0, 25.0);
        let at = (1000.0, 890.0);
        let placed = place_on_mac(at, &[main], None, MENU).unwrap();
        assert_eq!(placed.width, MENU.0);
        assert_eq!(placed.height, MENU.1);
        assert_eq!(placed.x, 1000.0 - MENU.0 / 2.0);
        // The visible area ends 25 points from the top, and a half gap.
        assert_eq!(placed.y, 25.0 + GAP / 2.0);
    }

    #[test]
    fn on_a_mac_it_stays_inside_the_screen_at_its_right_edge() {
        let main = screen(0.0, 0.0, 1440.0, 900.0, 25.0);
        let placed = place_on_mac((1435.0, 890.0), &[main], None, MENU).unwrap();
        assert_eq!(placed.x, 1440.0 - MENU.0 - GAP / 2.0);
    }

    #[test]
    fn on_a_mac_a_second_screen_counts_from_the_main_ones_top() {
        // A second screen to the right, taller, its bottom 200 points
        // below the main screen's.
        let main = screen(0.0, 0.0, 1440.0, 900.0, 25.0);
        let second = screen(1440.0, -200.0, 1920.0, 1200.0, 25.0);
        let placed = place_on_mac((2000.0, 990.0), &[main, second], None, MENU).unwrap();
        // Its visible top is at 975 from the main screen's bottom; the main
        // screen is 900 tall, so that is 75 above the main screen's top.
        assert_eq!(placed.y, 900.0 - (975.0 - GAP / 2.0));
        assert_eq!(placed.x, 2000.0 - MENU.0 / 2.0);
    }

    #[test]
    fn on_a_mac_a_window_larger_than_the_screen_shrinks() {
        let small = screen(0.0, 0.0, 400.0, 300.0, 25.0);
        let placed = place_on_mac((200.0, 290.0), &[small], None, FULL).unwrap();
        assert_eq!(placed.width, 400.0 - GAP);
        assert_eq!(placed.height, 275.0 - GAP);
        assert_eq!(placed.x, GAP / 2.0);
    }

    #[test]
    fn on_a_mac_a_pointer_off_every_screen_uses_the_fallback() {
        let main = screen(0.0, 0.0, 1440.0, 900.0, 25.0);
        assert!(place_on_mac((5000.0, 5000.0), &[main], None, MENU).is_none());
        let placed = place_on_mac((5000.0, 5000.0), &[main], Some(main), MENU).unwrap();
        assert_eq!(placed.x, 1440.0 - MENU.0 - GAP / 2.0);
        assert!(place_on_mac((0.0, 0.0), &[], Some(main), MENU).is_none());
    }

    const MONITOR: Rect = Rect {
        x: 0.0,
        y: 0.0,
        width: 1920.0,
        height: 1080.0,
    };

    #[test]
    fn on_windows_it_sits_above_an_icon_on_a_bottom_taskbar() {
        let icon = Rect {
            x: 1700.0,
            y: 1050.0,
            width: 24.0,
            height: 24.0,
        };
        let (x, y) = place(icon, MONITOR, (300.0, 330.0));
        assert_eq!(x, 1712.0 - 150.0);
        assert_eq!(y, 1050.0 - 330.0 - GAP);
    }

    #[test]
    fn on_windows_it_sits_below_an_icon_on_a_top_taskbar_and_inside_the_monitor() {
        let icon = Rect {
            x: 1900.0,
            y: 4.0,
            width: 24.0,
            height: 24.0,
        };
        let (x, y) = place(icon, MONITOR, (300.0, 330.0));
        assert_eq!(x, 1920.0 - 300.0 - GAP);
        assert_eq!(y, 28.0 + GAP);
    }

    #[test]
    fn on_windows_a_second_monitor_keeps_it_on_that_monitor() {
        let left = Rect {
            x: -2560.0,
            y: 0.0,
            width: 2560.0,
            height: 1440.0,
        };
        let icon = Rect {
            x: -2550.0,
            y: 1410.0,
            width: 24.0,
            height: 24.0,
        };
        let (x, y) = place(icon, left, (450.0, 495.0));
        assert_eq!(x, -2560.0 + GAP);
        assert_eq!(y, 1410.0 - 495.0 - GAP);
    }
}
