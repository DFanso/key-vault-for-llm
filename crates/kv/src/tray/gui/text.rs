//! How kv's window words times, as kv 1.9's page did.

/// "7h 52m", "3m", "40s".
pub fn duration(secs: u64) -> String {
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m")
    } else {
        format!("{secs}s")
    }
}

/// "just now", "4 min ago", "2 h ago", "yesterday", "3 days ago": how long
/// before `now` the Unix time `secs` was.
pub fn ago(secs: u64, now: u64) -> String {
    let past = now.saturating_sub(secs);
    if past < 45 {
        "just now".into()
    } else if past < 3600 {
        format!("{} min ago", (past as f64 / 60.0).round() as u64)
    } else if past < 86_400 {
        format!("{} h ago", (past as f64 / 3600.0).round() as u64)
    } else {
        match (past as f64 / 86_400.0).round() as u64 {
            1 => "yesterday".into(),
            days => format!("{days} days ago"),
        }
    }
}

/// "1 request waiting", "3 requests waiting".
pub fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// An agent's initials and the tone picked from its name, so each agent
/// keeps its colour (as kv 1.9's page hashed it).
pub fn avatar(name: Option<&str>) -> (String, AvatarTone) {
    let name = name.unwrap_or("");
    let shown = if name.is_empty() { "agent" } else { name };
    let words: Vec<&str> = shown
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let letters: String = match words.as_slice() {
        [first, second, ..] => first
            .chars()
            .take(1)
            .chain(second.chars().take(1))
            .collect(),
        [only] => only.chars().take(2).collect(),
        [] => "?".into(),
    };
    let mut hash: u32 = 0;
    for c in name.chars() {
        let mut units = [0u16; 2];
        let unit = c.encode_utf16(&mut units)[0];
        hash = hash.wrapping_mul(31).wrapping_add(u32::from(unit));
    }
    let tone = [
        AvatarTone::Accent,
        AvatarTone::Teal,
        AvatarTone::Amber,
        AvatarTone::Green,
    ][(hash % 4) as usize];
    (letters.to_uppercase(), tone)
}

/// The tones an avatar takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvatarTone {
    Accent,
    Teal,
    Amber,
    Green,
}

/// What a tool does, in words.
pub fn tool(name: &str) -> String {
    match name {
        "http_request" => "HTTP request".into(),
        "exec" => "Run a command".into(),
        "run" => "Run a program".into(),
        "db_query" => "Database query".into(),
        "db_connect" => "Database lease".into(),
        other => other.replace('_', " "),
    }
}

/// An audit action, in words.
pub fn action(action: &str) -> String {
    let words = match action {
        "http_request" => "HTTP request",
        "db_query" => "Database query",
        "db_connect" => "Database lease",
        "exec" => "Command",
        "run" => "Program",
        "unlock" | "open_session" => "Unlocked",
        "lock" => "Locked",
        "idle_lock" => "Locked when idle",
        "stop" => "Stopped kv",
        "init" => "Created the vault",
        "add" => "Added handle",
        "remove" => "Removed handle",
        "set_policy" => "Changed policy",
        "update" => "Updated handle",
        "change_passphrase" => "Changed passphrase",
        "overview" => "Opened kv",
        "status" => "Checked status",
        "decide" => "Answered a request",
        "dismiss_request" => "Dismissed a request",
        "enroll_device" => "Added a device",
        "remove_device" => "Removed a device",
        "reveal_share" => "Revealed a share",
        "reveal_handle" => "Showed a value",
        "forget_share" => "Forgot a share",
        "request_share" => "Asked for a share",
        "send_share" => "Sent a share",
        "receive_share" => "Received a share",
        "list_handles" => "Listed handles",
        "request_handle" => "Asked for a handle",
        other => return other.replace('_', " "),
    };
    words.into()
}

/// The key that goes with a digit or a letter to switch tabs: ⌘ on a Mac,
/// Ctrl elsewhere.
pub fn modifier() -> &'static str {
    if cfg!(target_os = "macos") {
        "⌘"
    } else {
        "Ctrl+"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_as_the_page_wrote_them() {
        assert_eq!(duration(40), "40s");
        assert_eq!(duration(180), "3m");
        assert_eq!(duration(7 * 3600 + 52 * 60 + 9), "7h 52m");
        assert_eq!(duration(3600), "1h 0m");
    }

    #[test]
    fn times_ago_read_as_the_page_wrote_them() {
        let now = 1_000_000;
        assert_eq!(ago(now - 10, now), "just now");
        assert_eq!(ago(now - 240, now), "4 min ago");
        assert_eq!(ago(now - 2 * 3600, now), "2 h ago");
        assert_eq!(ago(now - 86_400, now), "yesterday");
        assert_eq!(ago(now - 3 * 86_400, now), "3 days ago");
        assert_eq!(
            ago(now + 50, now),
            "just now",
            "a clock behind is not the future"
        );
    }

    #[test]
    fn avatars_are_initials_with_a_tone_kept_per_name() {
        assert_eq!(avatar(Some("claude-code")).0, "CC");
        assert_eq!(avatar(Some("cursor")).0, "CU");
        assert_eq!(avatar(None).0, "AG");
        assert_eq!(avatar(Some("--")).0, "?");
        // As the page's hash picked them.
        assert_eq!(avatar(Some("claude-code")).1, AvatarTone::Accent);
        assert_eq!(
            avatar(Some("ab")).1,
            [
                AvatarTone::Accent,
                AvatarTone::Teal,
                AvatarTone::Amber,
                AvatarTone::Green
            ][((97 * 31 + 98) % 4) as usize]
        );
    }

    #[test]
    fn tools_and_actions_read_as_words() {
        assert_eq!(tool("db_query"), "Database query");
        assert_eq!(tool("new_tool"), "new tool");
        assert_eq!(action("open_session"), "Unlocked");
        assert_eq!(action("some_thing"), "some thing");
    }

    #[test]
    fn counts_say_one_or_many() {
        assert_eq!(
            count(1, "request waiting", "requests waiting"),
            "1 request waiting"
        );
        assert_eq!(
            count(3, "request waiting", "requests waiting"),
            "3 requests waiting"
        );
    }
}
