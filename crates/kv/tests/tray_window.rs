//! What kv's window and its tray say to each other: the messages are plain
//! values, secrets in them never show in debug output, and the window
//! stays up only while something keeps it.

use std::collections::BTreeMap;

use kv::tray::window::{FromPage, Stays, Theme};
use kv_core::secret::SecretText;

#[test]
fn a_passphrase_never_shows_in_debug_output() {
    let unlock = FromPage::Unlock {
        passphrase: SecretText::new("hunter2-secret"),
    };
    assert!(!format!("{unlock:?}").contains("hunter2"), "{unlock:?}");
    let form = FromPage::SubmitForm {
        values: BTreeMap::from([("token".to_owned(), SecretText::new("sk-12345"))]),
    };
    assert!(!format!("{form:?}").contains("sk-12345"), "{form:?}");
    let reveal = FromPage::RevealHandle {
        handle: "a".into(),
        passphrase: Some(SecretText::new("hunter2-secret")),
    };
    assert!(!format!("{reveal:?}").contains("hunter2"), "{reveal:?}");
}

/// The Copy button's value and a file's bytes stay out of debug output.
#[test]
fn a_value_to_copy_and_a_files_bytes_never_show_in_debug_output() {
    let copy = FromPage::Copy {
        text: SecretText::new("sk-copy-me-12345"),
    };
    assert!(!format!("{copy:?}").contains("sk-copy-me"), "{copy:?}");
    let read = FromPage::FileRead {
        file_name: "k.pem".into(),
        data: SecretText::new("c2VjcmV0"),
    };
    assert!(!format!("{read:?}").contains("c2VjcmV0"), "{read:?}");
}

/// The appearance the user picked is kept in a file of its own; anything
/// else in it reads as following the system.
#[test]
fn the_theme_is_saved_and_read_back() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("tray-theme");
    assert_eq!(Theme::load(&path), Theme::System, "no file yet");
    for theme in [Theme::Dark, Theme::Light, Theme::System] {
        theme.save(&path).unwrap();
        assert_eq!(Theme::load(&path), theme);
    }
    std::fs::write(&path, "sepia").unwrap();
    assert_eq!(Theme::load(&path), Theme::System);
}

#[test]
fn a_loss_of_focus_hides_the_window_unless_something_keeps_it_up() {
    assert!(!Stays::default().any(), "a plain click elsewhere hides it");
    // Any one of these keeps it: the device prompt, the file panel, a form
    // open in the window, a window the user moved.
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
        Stays {
            moved: true,
            ..Stays::default()
        },
    ] {
        assert!(stays.any(), "{stays:?}");
    }
}

#[test]
fn the_file_panel_closing_lets_the_window_hide_again() {
    let mut stays = Stays {
        picking: true,
        busy: true,
        ..Stays::default()
    };
    // The panel closed and the window has the focus again: the window's own
    // dialog still keeps it up, the panel no longer does.
    stays.gained_focus();
    assert!(!stays.picking && stays.busy);
    stays.busy = false;
    assert!(!stays.any());
}

#[test]
fn hiding_or_showing_the_menu_takes_the_window_back_to_a_flyout() {
    let mut stays = Stays {
        prompting: true,
        picking: true,
        busy: true,
        moved: true,
    };
    // The user hid it: what they moved and any file panel are over, while a
    // dialog still open in the window and a device prompt are not theirs to end.
    stays.hidden();
    assert!(!stays.picking && !stays.moved);
    assert!(stays.busy && stays.prompting);
    let mut moved = Stays {
        moved: true,
        ..Stays::default()
    };
    moved.shown_as_menu();
    assert!(!moved.any(), "the small menu is a flyout again");
}
