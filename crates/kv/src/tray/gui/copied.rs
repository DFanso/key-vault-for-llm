//! Copy in kv's window on macOS and Linux: the value goes on the clipboard
//! through GPUI, and comes off it again after `CLEAR_AFTER` (as on
//! Windows), unless something else was copied since, and when kv tray
//! quits. These systems give no clipboard sequence number, so "something
//! else" is told by content: kv keeps a SHA-256 digest of what it copied,
//! never the value, and clears the clipboard only while what is there has
//! that digest.

use gpui::{App, AsyncApp, ClipboardItem};
use kv_core::secret::SecretText;
use sha2::{Digest, Sha256};

use crate::tray::clipboard::CLEAR_AFTER;

/// What kv copied, by digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Copied([u8; 32]);

impl Copied {
    pub fn of(text: &str) -> Self {
        Self(Sha256::digest(text.as_bytes()).into())
    }

    /// Whether the clipboard, holding `now`, still holds kv's value.
    pub fn still_there(&self, now: Option<&str>) -> bool {
        now.is_some_and(|text| Self::of(text) == *self)
    }
}

/// Puts `text` on the clipboard and has it taken off after a while.
pub fn copy(text: &SecretText, cx: &mut App) -> Copied {
    let copied = Copied::of(text.expose());
    cx.write_to_clipboard(ClipboardItem::new_string(text.expose().to_owned()));
    cx.spawn(async move |cx: &mut AsyncApp| {
        cx.background_executor().timer(CLEAR_AFTER).await;
        cx.update(|cx| clear(copied, cx));
    })
    .detach();
    copied
}

/// Empties the clipboard if it still holds what kv copied.
pub fn clear(copied: Copied, cx: &mut App) {
    let now = cx.read_from_clipboard().and_then(|item| item.text());
    if copied.still_there(now.as_deref()) {
        cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_kv_copied_is_cleared() {
        let copied = Copied::of("sk-or-1");
        assert!(copied.still_there(Some("sk-or-1")));
        assert!(!copied.still_there(Some("something the user copied")));
        assert!(!copied.still_there(None));
        assert!(!format!("{copied:?}").contains("sk-or"));
    }
}
