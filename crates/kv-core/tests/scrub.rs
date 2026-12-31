use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use std::time::{Duration, Instant};

use kv_core::scrub::{self, MAX_TOTAL_COST, Scrubber};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};
use proptest::prelude::*;

const KEY: &str = "sk-or-v1-0123456789abcdef";

/// Python's `urllib.parse.quote()` default: leaves `-_.~/` alone.
const PY_QUOTE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/');

fn scrub(s: &Scrubber, input: &str) -> String {
    String::from_utf8(s.scrub(input.as_bytes())).unwrap()
}

#[test]
fn a_secret_in_another_case_is_still_scrubbed() {
    let s = Scrubber::new([("prod-db", "kyc.postgres.database.azure.com")]);
    assert_eq!(
        scrub(&s, "could not reach KYC.Postgres.Database.Azure.com"),
        "could not reach [kv:prod-db]"
    );
}

#[test]
fn replaces_raw_value_with_handle_label() {
    let s = Scrubber::new([("openrouter", KEY)]);
    assert_eq!(
        scrub(&s, &format!("key={KEY} ok")),
        "key=[kv:openrouter] ok"
    );
    // Token text after a whole value goes with it, as it would after a
    // start of one (`a_whole_value_and_its_start_come_back_the_same`), up
    // to a stop.
    assert_eq!(
        scrub(&s, &format!("key={KEY};x=1")),
        "key=[kv:openrouter];x=1"
    );
    assert_eq!(scrub(&s, &format!("key={KEY}:x=1")), "key=[kv:openrouter]");
}

#[test]
fn replaces_hex_in_both_cases() {
    let s = Scrubber::new([("openrouter", KEY)]);
    let lower = hex::encode(KEY);
    let upper = hex::encode_upper(KEY);
    assert_eq!(
        scrub(&s, &format!("{lower} {upper}")),
        "[kv:openrouter] [kv:openrouter]"
    );
}

#[test]
fn replaces_base64_at_every_alignment() {
    let s = Scrubber::new([("openrouter", KEY)]);
    for prefix in ["", "a", "ab", "abc"] {
        for engine in [&STANDARD, &URL_SAFE] {
            let encoded = engine.encode(format!("{prefix}{KEY}~~"));
            let out = scrub(&s, &encoded);
            assert!(out.contains("[kv:openrouter]"), "prefix {prefix:?}: {out}");
        }
    }
}

#[test]
fn replaces_percent_and_json_encoded_db_passwords() {
    let password = r#"p@ss"word/with:chars"#;
    let s = Scrubber::new([("prod-db", password)]);
    let percent = percent_encode(password.as_bytes(), NON_ALPHANUMERIC).to_string();
    let json = serde_json::to_string(password).unwrap();
    assert_eq!(scrub(&s, &percent), "[kv:prod-db]");
    // The password holds a quote, so a quote doesn't end its span, and
    // nothing else in this short body does either.
    assert_eq!(
        scrub(&s, &format!("{{\"pw\":{json}}}")),
        "{\"pw\":\"[kv:prod-db]"
    );
    let component = "p%40ss%22word%2Fwith%3Achars";
    assert_eq!(scrub(&s, component), "[kv:prod-db]");
}

#[test]
fn replaces_url_encodings_from_common_libraries() {
    let s = Scrubber::new([("prod-db", r#"p@ss"word/with:chars"#)]);
    for encoded in [
        "p%40ss%22word/with%3Achars",   // Python quote()
        "p%40ss%22word%2fwith%3achars", // lowercase hex escapes
        "p@ss%22word/with:chars",       // JavaScript encodeURI
    ] {
        assert_eq!(scrub(&s, encoded), "[kv:prod-db]", "{encoded}");
    }
}

#[test]
fn replaces_form_encoding_with_plus_for_space() {
    let s = Scrubber::new([("pw", "correct horse battery staple")]);
    assert_eq!(scrub(&s, "pw=correct+horse+battery+staple"), "pw=[kv:pw]");
}

#[test]
fn replaces_json_escape_styles_from_common_libraries() {
    let s = Scrubber::new([("prod-db", r#"p@ss"word/with:chars"#)]);
    assert_eq!(
        scrub(&s, r#"{"pw":"p@ss\"word\/with:chars"}"#),
        r#"{"pw":"[kv:prod-db]"#
    );
    let s = Scrubber::new([("pw", "pässwörd-sëcret")]);
    for encoded in [
        r#""p\u00e4ssw\u00f6rd-s\u00ebcret""#,
        r#""p\u00E4ssw\u00F6rd-s\u00EBcret""#,
    ] {
        assert_eq!(scrub(&s, encoded), r#""[kv:pw]""#, "{encoded}");
    }
}

#[test]
fn labels_each_secret_with_its_own_handle() {
    let s = Scrubber::new([("a", "aaaaaaaaaaaa"), ("b", "bbbbbbbbbbbb")]);
    assert_eq!(scrub(&s, "bbbbbbbbbbbb aaaaaaaaaaaa"), "[kv:b] [kv:a]");
}

#[test]
fn ignores_values_shorter_than_eight_characters() {
    let s = Scrubber::new([("short", "abc1234")]);
    assert!(s.is_empty());
    assert_eq!(scrub(&s, "abc1234"), "abc1234");
}

#[test]
fn leaves_a_start_shorter_than_the_minimum_alone() {
    let s = Scrubber::new([("openrouter", KEY)]);
    // 11 bytes: under `MIN_FRAGMENT_LEN`.
    assert_eq!(scrub(&s, "sk-or-v1-01…"), "sk-or-v1-01…");
}

#[test]
fn a_secret_cut_short_is_scrubbed() {
    let s = Scrubber::new([("openrouter", KEY)]);
    for (input, expected) in [
        ("token=sk-or-v1-0123…", "token=[kv:openrouter]…"),
        // Dots and asterisks could be more of a token, so they go too.
        ("token=sk-or-v1-0123...", "token=[kv:openrouter]"),
        (
            "{'token': 'sk-or-v1-01234567'}",
            "{'token': '[kv:openrouter]'}",
        ),
        ("\"sk-or-v1-0123\"", "\"[kv:openrouter]\""),
        ("sk-or-v1-0123456789 rest", "[kv:openrouter] rest"),
        ("sk-or-v1-0123****", "[kv:openrouter]"),
        ("ends with sk-or-v1-0123", "ends with [kv:openrouter]"),
    ] {
        assert_eq!(scrub(&s, input), expected, "{input}");
    }
}

#[test]
fn text_that_shares_an_anchor_is_replaced_whatever_follows() {
    let s = Scrubber::new([("openrouter", KEY)]);
    // Another token that agrees for 13 bytes and then goes on. Leaving it
    // alone would tell an agent where a guess stopped being right.
    assert_eq!(
        scrub(&s, "x sk-or-v1-0123zzzzzzzzzzzz y"),
        "x [kv:openrouter] y"
    );
}

#[test]
fn a_long_value_needs_a_quarter_of_it_shown() {
    let value: String = (0..400)
        .map(|i| (b'a' + (i * 7 % 26) as u8) as char)
        .collect();
    let s = Scrubber::new([("blob", value.as_str())]);
    let short = format!("{}…", &value[..90]);
    assert_eq!(scrub(&s, &short), short);
    assert_eq!(scrub(&s, &format!("{}…", &value[..100])), "[kv:blob]…");
}

#[test]
fn an_encoded_secret_cut_short_is_scrubbed() {
    let s = Scrubber::new([("openrouter", KEY)]);
    let hex = hex::encode(KEY);
    assert_eq!(scrub(&s, &format!("{}…", &hex[..24])), "[kv:openrouter]…");
    let b64 = STANDARD.encode(KEY);
    assert_eq!(
        scrub(&s, &format!("{} more", &b64[..20])),
        "[kv:openrouter] more"
    );
    // Base64 of a value already cut short ends in characters of its own
    // (and padding), which the span takes in.
    for n in [14, 16, 20] {
        let encoded = STANDARD.encode(&KEY[..n]);
        assert_eq!(
            scrub(&s, &format!("{encoded} more")),
            "[kv:openrouter] more",
            "{n} bytes"
        );
    }
}

#[test]
fn a_unicode_secret_cut_short_is_scrubbed_on_a_character_boundary() {
    let s = Scrubber::new([("pw", "pässwörd-sëcret-0123")]);
    // A value with characters beyond ASCII doesn't stop at a space or an
    // ellipsis: its span runs to
    // the cap, six times its 23 bytes (its JSON form shares the anchor).
    assert_eq!(scrub(&s, "pw: pässwörd-s… done"), "pw: [kv:pw]");
    assert_eq!(scrub(&s, "pässwörd-sècret done"), "[kv:pw]");
    // A cap that falls inside a character goes on to its end: the cap
    // lands on the second byte of an `é` at 137.
    let input = format!("pässwörd-sx{}", "é".repeat(80));
    assert_eq!(scrub(&s, &input), format!("[kv:pw]{}", "é".repeat(17)));
}

#[test]
fn a_secret_cut_short_and_split_at_every_position_is_still_caught() {
    let s = Scrubber::new([("openrouter", KEY)]);
    let input = "a sk-or-v1-0123… b sk-or-v1-0123zzzz c sk-or-v1-0123";
    let bytes = input.as_bytes();
    let whole = s.scrub(bytes);
    assert_eq!(
        String::from_utf8(whole.clone()).unwrap(),
        "a [kv:openrouter]… b [kv:openrouter] c [kv:openrouter]"
    );
    for cut in 0..=bytes.len() {
        let mut stream = s.stream();
        let mut out = stream.push(&bytes[..cut]);
        out.extend(stream.push(&bytes[cut..]));
        out.extend(stream.finish());
        assert_eq!(out, whole, "cut at {cut}");
    }
}

#[test]
fn a_long_value_cut_short_builds_and_scrubs_quickly() {
    let value: String = (0..4096).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let start = Instant::now();
    let s = Scrubber::new([("blob", value.as_str())]);
    let input = format!("{}\n", &value[..2000]);
    assert_eq!(scrub(&s, &input), "[kv:blob]\n");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert!(s.memory_usage() < 4 * 1024 * 1024, "{}", s.memory_usage());
}

#[test]
fn stream_catches_a_secret_split_across_chunks() {
    let s = Scrubber::new([("openrouter", KEY)]);
    let mut stream = s.stream();
    let mut out = stream.push(b"token: sk-or-v1-01");
    out.extend(stream.push(b"23456789abcdef\n"));
    out.extend(stream.finish());
    assert_eq!(String::from_utf8(out).unwrap(), "token: [kv:openrouter]\n");
}

#[test]
fn stream_without_secrets_passes_through() {
    let s = Scrubber::new(std::iter::empty::<(&str, &str)>());
    let mut stream = s.stream();
    assert_eq!(stream.push(b"hello"), b"hello");
    assert!(stream.finish().is_empty());
}

#[test]
fn stream_emits_a_complete_line_at_once() {
    let s = Scrubber::new([("openrouter", KEY)]);
    let mut stream = s.stream();
    let line = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n";
    assert_eq!(stream.push(line), line);
}

#[test]
fn stream_holds_back_only_a_possible_start_of_a_secret() {
    let s = Scrubber::new([("openrouter", KEY)]);
    let mut stream = s.stream();
    assert_eq!(stream.push(b"token: sk-or"), b"token: ");
    let mut out = b"token: ".to_vec();
    out.extend(stream.push(b"-v1-0123456789abcdef done\n"));
    out.extend(stream.finish());
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "token: [kv:openrouter] done\n"
    );
}

#[test]
fn a_secret_split_at_every_position_is_still_caught() {
    let s = Scrubber::new([("openrouter", KEY)]);
    let input = format!("a {KEY} b {} c\n", hex::encode(KEY));
    let bytes = input.as_bytes();
    for cut in 0..=bytes.len() {
        let mut stream = s.stream();
        let mut out = stream.push(&bytes[..cut]);
        out.extend(stream.push(&bytes[cut..]));
        out.extend(stream.finish());
        assert_eq!(out, s.scrub(bytes), "cut at {cut}");
    }
}

#[test]
fn a_stream_can_move_to_a_newer_scrubber() {
    const OTHER: &str = "pw-0123456789-abcdef";
    let old = Scrubber::new([("openrouter", KEY)]);
    let new = Scrubber::new([("openrouter", KEY), ("db", OTHER)]);
    let mut stream = old.stream();
    let mut out = stream.push(b"x sk-or");
    let mut stream = new.resume(stream.into_pending());
    out.extend(stream.push(format!("-v1-0123456789abcdef and {OTHER}\n").as_bytes()));
    out.extend(stream.finish());
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "x [kv:openrouter] and [kv:db]\n"
    );
}

#[test]
fn resuming_on_a_scrubber_without_secrets_keeps_the_held_bytes() {
    let old = Scrubber::new([("openrouter", KEY)]);
    let empty = Scrubber::new(std::iter::empty::<(&str, &str)>());
    let mut stream = old.stream();
    assert_eq!(stream.push(b"sk-or"), b"");
    let mut stream = empty.resume(stream.into_pending());
    assert_eq!(stream.push(b"-v1"), b"sk-or-v1");
}

#[test]
fn resuming_does_not_replace_a_label_again() {
    // The stream holds back "[kv:long]", which could start the third
    // value; on resume it must not be scanned again and become the second
    // value's label.
    let s = Scrubber::new([
        ("long", "top-secret-value"),
        ("b", "[kv:long]"),
        ("c", "[kv:long]abcdefghijk"),
    ]);
    let mut stream = s.stream();
    let mut out = stream.push(b"top-secret-value");
    let mut stream = s.resume(stream.into_pending());
    out.extend(stream.push(b"!"));
    out.extend(stream.finish());
    assert_eq!(out, s.scrub(b"top-secret-value!"));
    assert_eq!(String::from_utf8(out).unwrap(), "[kv:long]");
}

#[test]
fn a_short_value_held_back_is_caught_by_the_newer_scrubber() {
    // Nine characters is too short for an anchor, so what the old scrubber
    // held back has to be matched whole by the new one.
    const LONG: &str = "abcd-1234-efgh-5678";
    let old = Scrubber::new([("long", LONG)]);
    let new = Scrubber::new([("long", LONG), ("pin", "abcd-1234")]);
    let mut stream = old.stream();
    let mut out = stream.push(b"x abcd-12");
    assert_eq!(out, b"x ");
    let mut stream = new.resume(stream.into_pending());
    out.extend(stream.push(b"34 done"));
    out.extend(stream.finish());
    assert_eq!(String::from_utf8(out).unwrap(), "x [kv:pin] done");
}

#[test]
fn a_label_is_not_taken_for_the_start_of_another_value() {
    let s = Scrubber::new([
        ("openrouter", KEY),
        ("other", "[kv:openrouter]abcdefgh"),
        ("third", "start-of-it-abcd[kv:openrouter]tail"),
    ]);
    let cases = [
        (KEY.to_string(), "[kv:openrouter]"),
        (format!("x {KEY} ..."), "x [kv:openrouter] ..."),
        // A label in the text is only text: its value's span covers it.
        (format!("start-of-it-abcd{KEY}"), "[kv:third]"),
    ];
    for (input, expected) in cases {
        assert_eq!(scrub(&s, &input), expected, "{input:?}");
        let bytes = input.as_bytes();
        for cut in 0..=bytes.len() {
            let mut stream = s.stream();
            let mut out = stream.push(&bytes[..cut]);
            let mut stream = s.resume(stream.into_pending());
            out.extend(stream.push(&bytes[cut..]));
            out.extend(stream.finish());
            assert_eq!(
                String::from_utf8(out).unwrap(),
                expected,
                "{input:?} cut at {cut}"
            );
        }
    }
}

#[test]
fn a_long_value_of_one_letter_builds_quickly() {
    // It took seconds while the matcher was a DFA, under the daemon's lock.
    let value = "a".repeat(4096);
    let start = Instant::now();
    let s = Scrubber::new([("blob", value.as_str())]);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(scrub(&s, &format!("x{value} y")), "x[kv:blob] y");
}

/// What a stream makes of `input`, pushed in chunks of `size` bytes and
/// resumed after each, as `kv run` does.
fn streamed(s: &Scrubber, input: &[u8], size: usize) -> Vec<u8> {
    let mut stream = s.stream();
    let mut out = Vec::new();
    for chunk in input.chunks(size.max(1)) {
        out.extend(stream.push(chunk));
        stream = s.resume(stream.into_pending());
    }
    out.extend(stream.finish());
    out
}

#[test]
fn the_output_does_not_tell_whether_a_guess_is_right() {
    // The start of a webhook URL is public. If what follows decided what
    // is replaced, an agent could echo guesses and read the rest of it one
    // character at a time.
    const HOOK: &str =
        "https://hooks.example.com/services/T0123ABCD/B0456EFGH/aB3dE6gH9jK2mN5pQ8sT1vW4";
    let s = Scrubber::new([("slack", HOOK)]);
    let anchor = HOOK.len().div_ceil(4).max(scrub::MIN_FRAGMENT_LEN);
    // The same length as the secret, the same anchor, then other bytes.
    let fake: String = HOOK[..anchor]
        .chars()
        .chain(
            HOOK[anchor..]
                .chars()
                .map(|c| if c == 'Z' { 'Y' } else { 'Z' }),
        )
        .collect();
    for k in anchor..HOOK.len() {
        for c in (0x20u8..0x7F).map(char::from) {
            let real = format!("{}{c} rest", &HOOK[..k]);
            let guess = format!("{}{c} rest", &fake[..k]);
            assert_eq!(
                s.scrub(real.as_bytes()),
                s.scrub(guess.as_bytes()),
                "{real:?} and {guess:?}"
            );
        }
    }
    assert_eq!(
        scrub(&s, &format!("{}… rest", &HOOK[..60])),
        "[kv:slack]… rest"
    );
}

#[test]
fn text_after_an_anchor_is_replaced_up_to_the_cap() {
    let s = Scrubber::new([("openrouter", KEY)]);
    // Twelve bytes of the key, then 200 that aren't: the span reaches as
    // far as a JSON form of a 25-byte value could (6 bytes each), and no
    // further, whatever those bytes are.
    let input = format!("{}{} end", &KEY[..12], "x".repeat(200));
    let expected = format!("[kv:openrouter]{} end", "x".repeat(212 - 6 * KEY.len()));
    assert_eq!(scrub(&s, &input), expected);
    for size in [1, 5, 64] {
        assert_eq!(streamed(&s, input.as_bytes(), size), expected.as_bytes());
    }
}

#[test]
fn a_span_that_runs_into_another_value_leaves_none_of_it() {
    let s = Scrubber::new([
        ("a", "abcdefghijklmnopqrstuvwx"),
        ("b", "QRSTUVWXYZ0123456789abcd"),
    ]);
    assert_eq!(
        scrub(&s, "abcdefghijklmnop.QRSTUVWXYZ012… end"),
        "[kv:a]… end"
    );
    // The first span ends at its cap (6 x 24 bytes) five bytes into the
    // second value's anchor: the spans join, so nothing of it is left.
    let input = format!("abcdefghijkl{}QRSTUVWXYZ0123456789 end", "x".repeat(127));
    assert_eq!(scrub(&s, &input), "[kv:a] end");
    for size in 1..8 {
        assert_eq!(
            streamed(&s, input.as_bytes(), size),
            s.scrub(input.as_bytes())
        );
    }
}

#[test]
fn an_encoded_anchor_spells_as_much_of_the_value_as_a_raw_one() {
    let value = "!@#$abcdefghijkl";
    let s = Scrubber::new([("p", value)]);
    let anchor = scrub::MIN_FRAGMENT_LEN;
    let percent = |n: usize| percent_encode(&value.as_bytes()[..n], NON_ALPHANUMERIC).to_string();
    // Twelve encoded bytes are only four of the value.
    assert_eq!(
        scrub(&s, &format!("q={} x", percent(4))),
        format!("q={} x", percent(4))
    );
    assert_eq!(
        scrub(&s, &format!("q={} x", percent(anchor - 1))),
        format!("q={} x", percent(anchor - 1))
    );
    assert_eq!(scrub(&s, &format!("q={} x", percent(anchor))), "q=[kv:p] x");
    let hex = hex::encode(value);
    let short = &hex[..2 * anchor - 2];
    assert_eq!(scrub(&s, &format!("{short} x")), format!("{short} x"));
    assert_eq!(scrub(&s, &format!("{} x", &hex[..2 * anchor])), "[kv:p] x");
}

#[test]
fn a_passphrase_cut_short_is_replaced_across_its_spaces() {
    let s = Scrubber::new([("pw", "correct horse battery staple")]);
    // Its spaces don't end its span, and the ellipsis is in their group,
    // but a line break still does.
    let rest = "x".repeat(200);
    let input = format!("pw: correct horse batt…\nnext {rest}");
    assert_eq!(scrub(&s, &input), format!("pw: [kv:pw]\nnext {rest}"));
    // A value with a line break runs on across lines, to its cap: 6 x 28.
    let s = Scrubber::new([("pw", "correct horse\nbattery staple")]);
    let left = 4 + "correct horse batt…\nnext ".len() + 200 - 6 * 28;
    assert_eq!(
        scrub(&s, &input),
        format!("pw: [kv:pw]{}", "x".repeat(left - 4))
    );
    // A value without spaces stops at the first one.
    let s = Scrubber::new([("openrouter", KEY)]);
    assert_eq!(scrub(&s, "sk-or-v1-0123 abc"), "[kv:openrouter] abc");
}

/// The anchored forms of `secret`, as the scrubber builds them: each form
/// with how many of its bytes are its anchor.
fn anchored_forms(secret: &str) -> Vec<(String, usize)> {
    let mut m = scrub::MIN_FRAGMENT_LEN
        .max(secret.len().div_ceil(4))
        .min(secret.len());
    while !secret.is_char_boundary(m) {
        m += 1;
    }
    let mut out: Vec<(String, usize)> = text_forms(secret)
        .into_iter()
        .zip(text_forms(&secret[..m]))
        .map(|(form, start)| (form, start.len()))
        .collect();
    for (i, form) in base64_cores(secret).into_iter().enumerate() {
        let offset = i % 3;
        let anchor = (offset + m) * 8 / 6 - (offset * 8).div_ceil(6);
        out.push((form, anchor));
    }
    out
}

#[test]
fn no_byte_after_any_anchor_changes_the_output() {
    // For every form, every position after its anchor and every byte: the
    // real form cut there and a fake that shares only the anchor come back
    // the same, the whole form among them.
    for secret in [
        KEY,
        "Zq9!xR2#mK7vW4pL$db-internal/5432",
        "pass phrase with spaces 42",
    ] {
        let s = Scrubber::new([("h", secret)]);
        for (form, anchor) in anchored_forms(secret) {
            let form = form.as_bytes();
            let fake: Vec<u8> = form[..anchor]
                .iter()
                .copied()
                .chain(
                    // Backslashes stay where they are: one before a stop
                    // byte ends the span, and that is the input's doing.
                    form[anchor..].iter().map(|&b| match b {
                        b'\\' => b'\\',
                        b'Q' => b'R',
                        _ => b'Q',
                    }),
                )
                .collect();
            for k in anchor..form.len() {
                for byte in 0..=255u8 {
                    let mut real = b"x=".to_vec();
                    real.extend_from_slice(&form[..k]);
                    real.push(byte);
                    real.extend_from_slice(b" rest");
                    let mut guess = b"x=".to_vec();
                    guess.extend_from_slice(&fake[..k]);
                    guess.push(byte);
                    guess.extend_from_slice(b" rest");
                    assert_eq!(
                        s.scrub(&real),
                        s.scrub(&guess),
                        "{secret:?} form {:?} cut at {k}, byte {byte}",
                        String::from_utf8_lossy(form)
                    );
                }
            }
        }
    }
}

#[test]
fn the_cap_depends_only_on_the_length() {
    // Same first quarter, same length; one has punctuation that percent and
    // JSON forms escape, the other has none. The spans reach as far.
    let plain = "sk-or-v1-0123456789abcdef";
    let marked = "sk-or-v1-0123/!$/!$/!$/!$";
    assert_eq!(plain.len(), marked.len());
    let probe = format!("{}{} end", &plain[..12], "x".repeat(400));
    let a = Scrubber::new([("h", plain)]).scrub(probe.as_bytes());
    let b = Scrubber::new([("h", marked)]).scrub(probe.as_bytes());
    assert_eq!(a, b);
    // A longer value reaches further.
    let longer = Scrubber::new([("h", "sk-or-v1-0123456789abcdefg")]).scrub(probe.as_bytes());
    assert_ne!(a, longer);
}

/// The group of stops a probe character is in: `"`, a line break, `&;,`,
/// or the rest.
fn group(probe: &str) -> usize {
    match probe {
        "\"" => 0,
        "\n" | "\r" => 1,
        "&" | ";" | "," => 3,
        _ => 2,
    }
}

#[test]
fn a_value_loses_only_the_stop_groups_it_holds() {
    // Values of the same length and first quarter, each holding one stop
    // byte. Which byte of its group a value holds does not show: a tab, a
    // `<` and an accent give the same spans.
    let probes = [
        " ", "\t", "<", "'", "\"", "`", ">", "…", "\n", "\r", "&", ";", ",",
    ];
    let tail = "x".repeat(40);
    let values = [
        ("abcdefghijkl\"mnopqrstuvwxyz0123", 0),
        ("abcdefghijkl\nmnopqrstuvwxyz0123", 1),
        ("abcdefghijkl\rmnopqrstuvwxyz0123", 1),
        ("abcdefghijkl\tmnopqrstuvwxyz0123", 2),
        ("abcdefghijkl<mnopqrstuvwxyz0123", 2),
        ("abcdefghijklémnopqrstuvwxyz012", 2),
        ("abcdefghijkl&mnopqrstuvwxyz0123", 3),
        ("abcdefghijkl,mnopqrstuvwxyz0123", 3),
    ];
    for (value, held) in values {
        assert_eq!(value.len(), 31);
        let s = Scrubber::new([("h", value)]);
        for probe in probes {
            let input = format!("abcdefghijkla{probe}b{tail}");
            // Its own group runs on to the cap, past the end of the input;
            // any other ends the span.
            let expected = if group(probe) == held {
                "[kv:h]".to_owned()
            } else {
                format!("[kv:h]{}", &input[13..])
            };
            assert_eq!(scrub(&s, &input), expected, "{value:?} {probe:?}");
        }
    }
    let none = Scrubber::new([("h", "abcdefghijklmnopqrstuvwxyz01234")]);
    for probe in probes {
        let input = format!("abcdefghijkla{probe}b{tail}");
        assert_eq!(
            scrub(&none, &input),
            format!("[kv:h]{}", &input[13..]),
            "{probe:?}"
        );
    }
}

#[test]
fn a_backslash_before_a_stop_ends_the_span_of_a_value_without_one() {
    // JSON written inside JSON, as in an MCP text result: the escape of
    // the closing quote stays.
    let s = Scrubber::new([("openrouter", KEY)]);
    assert_eq!(
        scrub(&s, &format!(r#"{{\"token\":\"{KEY}\",\"ok\":true}}"#)),
        r#"{\"token\":\"[kv:openrouter]\",\"ok\":true}"#
    );
    // A backslash before anything else is token text.
    assert_eq!(scrub(&s, &format!(r"{KEY}\x\\y z")), "[kv:openrouter] z");
    // A JSON-escaped form, its own backslashes inside it, followed by an
    // escaped quote.
    let s = Scrubber::new([("pw", "pässwörd-sëcret-0123")]);
    assert_eq!(
        scrub(&s, r#"{\"pw\":\"p\u00e4ssw\u00f6rd-s\u00ebcret-0123\"}"#),
        r#"{\"pw\":\"[kv:pw]\"}"#
    );
    // A value that holds a backslash runs over one, up to the quote.
    let s = Scrubber::new([("h", "abcdefghijkl\\mnopqrstuvwxyz0123")]);
    assert_eq!(scrub(&s, "abcdefghijklQQ\\\"x"), "[kv:h]\"x");
}

/// Scrubs `input` one-shot, and checks that a stream resumed at every cut
/// gives the same.
fn one_shot_and_streamed(s: &Scrubber, input: &[u8]) -> Vec<u8> {
    let out = s.scrub(input);
    for cut in 0..=input.len() {
        let mut stream = s.stream();
        let mut streamed = stream.push(&input[..cut]);
        let mut stream = s.resume(stream.into_pending());
        streamed.extend(stream.push(&input[cut..]));
        streamed.extend(stream.finish());
        assert_eq!(streamed, out, "{input:?} cut at {cut}");
    }
    out
}

#[test]
fn a_run_of_backslashes_before_a_stop_is_left_whole() {
    let s = Scrubber::new([("tok", KEY)]);
    // A Windows path that ends in a backslash, in JSON: two backslashes,
    // then the closing quote.
    let input = format!(r#"{{"path":"C:\\keys\\{KEY}\\","n":1}}"#);
    let out = String::from_utf8(one_shot_and_streamed(&s, input.as_bytes())).unwrap();
    assert_eq!(out, r#"{"path":"C:\\keys\\[kv:tok]\\","n":1}"#);
    let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["path"], r"C:\keys\[kv:tok]\");
    assert_eq!(parsed["n"], 1);

    // The same in a JSON-RPC frame's text.
    let frame = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "result": {"content": [{"type": "text", "text": format!(r"dir C:\keys\{KEY}\")}]},
    })
    .to_string();
    let input = format!("{frame}\n{{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{{}}}}\n");
    let out = String::from_utf8(one_shot_and_streamed(&s, input.as_bytes())).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(
        parsed["result"]["content"][0]["text"],
        r"dir C:\keys\[kv:tok]\"
    );
    assert_eq!(lines[1], r#"{"jsonrpc":"2.0","id":8,"result":{}}"#);

    // Three levels of JSON in JSON: three backslashes, then the quote.
    let one = serde_json::json!({"token": KEY, "ok": true}).to_string();
    let two = serde_json::json!({"text": one}).to_string();
    let three = serde_json::json!({"text": two}).to_string();
    assert!(three.contains(&format!(r#"{KEY}\\\""#)));
    let out = String::from_utf8(one_shot_and_streamed(&s, three.as_bytes())).unwrap();
    let three: serde_json::Value = serde_json::from_str(&out).unwrap();
    let two: serde_json::Value = serde_json::from_str(three["text"].as_str().unwrap()).unwrap();
    let one: serde_json::Value = serde_json::from_str(two["text"].as_str().unwrap()).unwrap();
    assert_eq!(one["token"], "[kv:tok]");
    assert_eq!(one["ok"], true);

    // A run before anything but a stop byte is token text.
    assert_eq!(scrub(&s, &format!(r"{KEY}\\\x y")), "[kv:tok] y");
}

#[test]
fn spans_of_one_value_with_different_caps_end_alike_streamed_or_not() {
    // The JSON form's anchor `\/abcdefghijk` at 0 has its cap at 282, the
    // raw anchor at 1 at 283. The run of backslashes is at 281 and 282, the
    // quote after it at 283. Both spans end where the run starts, so a
    // stream that has joined them ends there too.
    let value = "/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ";
    assert_eq!(value.len(), 47);
    let s = Scrubber::new([("h", value)]);
    let input = format!("\\/abcdefghijk{}\\\\\" tail", "Q".repeat(268));
    assert_eq!(&input[281..284], "\\\\\"");
    let out = one_shot_and_streamed(&s, input.as_bytes());
    assert_eq!(out, b"[kv:h]\\\\\" tail");
}

#[test]
fn a_run_of_more_than_32_backslashes_is_token_text() {
    let s = Scrubber::new([("tok", KEY)]);
    for (run, expected) in [
        (32, format!("[kv:tok]{}\" tail", "\\".repeat(32))),
        (33, "[kv:tok]\" tail".to_owned()),
        (100, "[kv:tok]\" tail".to_owned()),
    ] {
        let input = format!("{KEY}{}\" tail", "\\".repeat(run));
        let out = one_shot_and_streamed(&s, input.as_bytes());
        assert_eq!(String::from_utf8(out).unwrap(), expected, "{run}");
    }
}

#[test]
fn a_long_run_of_backslashes_streamed_a_byte_at_a_time_scans_quickly() {
    // A stream holds at most 33 bytes of a run, so feeding a long one a
    // byte at a time does not rescan it all each time.
    let value: String = (0..4096).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let s = Scrubber::new([("blob", value.as_str())]);
    let mut input = value.clone().into_bytes();
    input.extend(std::iter::repeat_n(b'\\', 24 * 1024));
    input.extend_from_slice(b"\" tail");
    let started = Instant::now();
    let mut stream = s.stream();
    let mut out = Vec::new();
    for byte in &input {
        out.extend(stream.push(std::slice::from_ref(byte)));
    }
    out.extend(stream.finish());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(out, s.scrub(&input));
}

#[test]
fn resuming_onto_another_scrubber_while_a_span_is_open_ends_it_the_same() {
    // Once the anchor is seen, the label is out, and a scrubber the stream
    // moves to still ends the span where this one would, whether it has
    // no secrets or other ones.
    const TOKEN: &str = "abcdefghijkl0123456789ABCDEFGHIJ";
    let s = Scrubber::new([("tok", TOKEN)]);
    let input = format!("x {TOKEN} y");
    let out = s.scrub(input.as_bytes());
    assert_eq!(out, b"x [kv:tok] y");
    let anchor_seen = 2 + 12;
    for next in [
        Scrubber::new([]),
        Scrubber::new([("other", "zyxwvutsrqponmlk-other-value")]),
    ] {
        for cut in anchor_seen..=input.len() {
            let mut stream = s.stream();
            let mut streamed = stream.push(&input.as_bytes()[..cut]);
            let mut stream = next.resume(stream.into_pending());
            streamed.extend(stream.push(&input.as_bytes()[cut..]));
            streamed.extend(stream.finish());
            assert_eq!(streamed, out, "cut at {cut}");
        }
    }
}

/// A made-up password with a space and an `&`, built here so that it
/// does not look like a real one.
fn spaced_password() -> String {
    ["Tr0ub4dor", "&3 horse", "99xyz"].concat()
}

#[test]
fn a_json_array_with_a_spaced_password_loses_nothing_else() {
    let password = spaced_password();
    assert_eq!(password.len(), 22);
    let s = Scrubber::new([("db", password.as_str())]);
    let rows: Vec<serde_json::Value> = (0..50)
        .map(|i| {
            serde_json::json!({
                "id": i,
                "user": format!("user{i}"),
                "password": password,
                "note": "fine, & done",
            })
        })
        .collect();
    let input = serde_json::to_string(&rows).unwrap();
    let out = scrub(&s, &input);
    assert_eq!(out, input.replace(&password, "[kv:db]"));
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed.len(), 50);
    assert!(parsed.iter().all(|row| row["password"] == "[kv:db]"));
}

#[test]
fn a_json_rpc_frame_with_json_in_its_text_still_parses() {
    let s = Scrubber::new([("openrouter", KEY)]);
    let text = format!(r#"{{"token":"{KEY}","ok":true}}"#);
    let frame = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"content": [{"type": "text", "text": text}]},
    })
    .to_string();
    let next = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let input = format!("{frame}\n{next}\n");
    let out = scrub(&s, &input);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2);
    let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let text = parsed["result"]["content"][0]["text"].as_str().unwrap();
    let inner: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["token"], "[kv:openrouter]");
    assert_eq!(inner["ok"], true);
    assert_eq!(lines[1], next);
}

#[test]
fn a_query_string_keeps_what_follows_the_token() {
    let s = Scrubber::new([("openrouter", KEY)]);
    assert_eq!(
        scrub(&s, &format!("GET /items?token={KEY}&page=2")),
        "GET /items?token=[kv:openrouter]&page=2"
    );
}

#[test]
fn a_connection_string_keeps_what_follows_the_password() {
    let s = Scrubber::new([("db", KEY)]);
    assert_eq!(
        scrub(&s, &format!("Server=db;Password={KEY};Database=app")),
        "Server=db;Password=[kv:db];Database=app"
    );
}

#[test]
fn newline_delimited_json_keeps_all_its_lines() {
    let password = spaced_password();
    let s = Scrubber::new([("db", password.as_str())]);
    let mut input = String::new();
    for i in 0..10 {
        input.push_str(&format!("{{\"n\":{i},\"pw\":\"{password}\"}}\n"));
        input.push_str(&format!("pw={password}\n"));
    }
    let out = scrub(&s, &input);
    assert_eq!(out, input.replace(&password, "[kv:db]"));
    assert_eq!(out.lines().count(), 20);
    for line in out.lines().step_by(2) {
        serde_json::from_str::<serde_json::Value>(line).unwrap();
    }
}

#[test]
fn a_base64_anchor_ends_at_the_last_character_its_bytes_decide() {
    // At offset 1, 12 bytes of the value decide 15 characters; the 16th
    // carries two bits of the 13th byte, so it is not part of the anchor.
    let s = Scrubber::new([("openrouter", KEY)]);
    let encoded = STANDARD.encode(format!("a{KEY}"));
    let core = &encoded[2..];
    assert_eq!(
        scrub(&s, &format!("{} x", &core[..15])),
        "[kv:openrouter] x"
    );
    assert_eq!(
        scrub(&s, &format!("{} x", &core[..14])),
        format!("{} x", &core[..14])
    );
    // Whatever the 16th character is, the output is the same.
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let first = s.scrub(format!("{}A x", &core[..15]).as_bytes());
    for c in alphabet.chars() {
        assert_eq!(
            s.scrub(format!("{}{c} x", &core[..15]).as_bytes()),
            first,
            "{c}"
        );
    }
}

#[test]
fn a_span_open_across_a_resume_onto_another_scrubber_still_ends() {
    let old = Scrubber::new([("openrouter", KEY)]);
    let new = Scrubber::new([("openrouter", KEY), ("db", "pw-0123456789-abcdef")]);
    let mut stream = old.stream();
    // The anchor and more token text: the label goes out, the span is open.
    let out = stream.push(format!("x {}zzzz", &KEY[..12]).as_bytes());
    assert_eq!(String::from_utf8(out.clone()).unwrap(), "x [kv:openrouter]");
    let mut stream = new.resume(stream.into_pending());
    let mut out = out;
    out.extend(stream.push(b"zzzz end pw-0123456789-abcdef\n"));
    out.extend(stream.finish());
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "x [kv:openrouter] end [kv:db]\n"
    );
}

#[test]
fn a_value_holding_another_is_replaced_whole() {
    // The inner value's span starts inside the outer one's and joins it.
    let s = Scrubber::new([
        ("inner", "inner-secret-value"),
        ("outer", "abcdefghijkl-inner-secret-value-tail"),
        ("pin", "pin-1234"),
        ("holder", "mnopqrstuvwx-pin-1234-rest-of-it"),
    ]);
    assert_eq!(
        scrub(&s, "abcdefghijkl-inner-secret-value-ta… x"),
        "[kv:outer]… x"
    );
    // So does a value too short to have an anchor.
    assert_eq!(
        scrub(&s, "mnopqrstuvwx-pin-1234-rest-of-it x"),
        "[kv:holder] x"
    );
    assert_eq!(scrub(&s, "a pin-1234 b"), "a [kv:pin] b");
}

#[test]
fn a_whole_value_and_its_start_come_back_the_same() {
    // Followed by the same text, a whole value and a start of one with
    // other bytes after it give the same output, so an agent that knows
    // an anchor can't test guesses at the rest.
    for secret in [KEY, "tk-test-q7mz84kd", "pass phrase with spaces 42"] {
        let s = Scrubber::new([("h", secret)]);
        for (form, anchor) in anchored_forms(secret) {
            let fake: String = form[..anchor]
                .chars()
                .chain(
                    form[anchor..]
                        .chars()
                        .map(|c| if c == 'Q' { 'R' } else { 'Q' }),
                )
                .collect();
            for before in [
                "",
                "x=",
                &format!("{} ", &form[..anchor]),
                &format!("{}QQ", &form[..anchor]),
            ] {
                for after in ["", "QQQQ", " rest", "QQ\nmore", "\"}", ";x=1 y"] {
                    let whole = format!("{before}{form}{after}");
                    let guess = format!("{before}{fake}{after}");
                    assert_eq!(
                        s.scrub(whole.as_bytes()),
                        s.scrub(guess.as_bytes()),
                        "{whole:?} and {guess:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_cap_goes_on_no_more_than_three_bytes_in_a_stream_or_not() {
    // A value with a space, so no space, control byte or character beyond
    // ASCII ends its span, and nothing else here does. Its
    // base64 form at offset 0 is 38 characters, so that is its cap.
    let value = "abcdefghijkl mnopqrstuvwxyz01";
    assert_eq!(value.len(), 29);
    let s = Scrubber::new([("a", value)]);
    let anchor = b"YWJjZGVmZ2hpamts";
    // An emoji across the cap goes with the span; of four stray
    // continuation bytes after it, three do.
    let mut emoji = anchor.to_vec();
    emoji.resize(36, b'Q');
    emoji.extend_from_slice("😀".as_bytes());
    emoji.extend_from_slice(b"\x01tail");
    let mut stray = anchor.to_vec();
    stray.resize(38, b'Q');
    stray.extend_from_slice(&[0x80; 4]);
    stray.extend_from_slice(b"\x01tail");
    for (input, expected) in [
        (emoji, &b"[kv:a]\x01tail"[..]),
        (stray, &b"[kv:a]\x80\x01tail"[..]),
    ] {
        let whole = s.scrub(&input);
        assert_eq!(whole, expected);
        for cut in 0..=input.len() {
            let mut stream = s.stream();
            let mut out = stream.push(&input[..cut]);
            let mut stream = s.resume(stream.into_pending());
            out.extend(stream.push(&input[cut..]));
            out.extend(stream.finish());
            assert_eq!(out, whole, "cut at {cut}");
        }
    }
}

/// What can follow a form and break a character: stray continuation bytes,
/// or the start of a character that does not finish.
const BROKEN: [&[u8]; 6] = [
    &[0x80],
    &[0x80, 0xBF],
    &[0x80, 0x80, 0x80],
    &[0xE2],
    &[0xE2, 0x82],
    &[0xF0, 0x9F, 0x98],
];

/// Checks that `form` comes back as `[kv:h]` and nothing of it shows,
/// one-shot and streamed at every cut.
fn assert_form_hidden(s: &Scrubber, form: &[u8], after: &[u8]) {
    let mut input = b"x=".to_vec();
    input.extend_from_slice(form);
    input.extend_from_slice(after);
    let out = s.scrub(&input);
    let rest = out
        .strip_prefix(&b"x=[kv:h]"[..])
        .unwrap_or_else(|| panic!("{input:?} gave {out:?}"));
    assert!(after.ends_with(rest), "{input:?} gave {out:?}");
    for cut in 0..=input.len() {
        let mut stream = s.stream();
        let mut streamed = stream.push(&input[..cut]);
        let mut stream = s.resume(stream.into_pending());
        streamed.extend(stream.push(&input[cut..]));
        streamed.extend(stream.finish());
        assert_eq!(streamed, out, "{input:?} cut at {cut}");
    }
}

#[test]
fn no_form_shows_a_byte_before_a_broken_character() {
    // Hex and base64 forms end at their cap, and so does a raw form whose
    // first quarter holds a quote; a value ending in an emoji ends inside
    // a character.
    for secret in [
        "abcd efgh ijkl mnop qrsT",
        "ab\"defghijkl mnopqrstuvwxyZ",
        "abcd efgh ijkl mnop 😀",
        KEY,
        "short-pw",
    ] {
        let s = Scrubber::new([("h", secret)]);
        for (form, _) in anchored_forms(secret) {
            for broken in BROKEN {
                for tail in [&b""[..], b" tail", b"\x01"] {
                    let mut after = broken.to_vec();
                    after.extend_from_slice(tail);
                    assert_form_hidden(&s, form.as_bytes(), &after);
                }
            }
        }
    }
}

#[test]
fn a_value_over_twelve_bytes_has_an_anchor_even_if_a_character_crosses_byte_twelve() {
    // 14 bytes, the euro sign across byte 12: its anchor is all of it, and
    // the text after it goes as it would after any anchor. It holds
    // non-ASCII, so a space doesn't stop it.
    let s = Scrubber::new([("v", "abcdefghijk€")]);
    assert_eq!(scrub(&s, "x=abcdefghijk€ and more"), "x=[kv:v]");
    // 12 bytes: matched whole and replaced exactly.
    let s = Scrubber::new([("v", "abcdefghijé")]);
    assert_eq!("abcdefghijé".len(), 12);
    assert_eq!(scrub(&s, "x=abcdefghijé and more"), "x=[kv:v] and more");
}

#[test]
fn a_long_value_of_one_letter_scans_quickly() {
    // Overlapping anchors at every position: the scan must stay linear,
    // and a stream must not hold the whole run back. Linear takes well
    // under a second in a debug build, about one on a slow CI runner;
    // comparing the whole form at each position took 14 to 24 seconds.
    let value = "a".repeat(4096);
    let s = Scrubber::new([("blob", value.as_str())]);
    let unit = format!("{}Z", "a".repeat(4095));
    let input = unit.repeat(256);
    let start = Instant::now();
    let out = s.scrub(input.as_bytes());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(out, b"[kv:blob]");
    let start = Instant::now();
    let mut stream = s.stream();
    let first = stream.push(&input.as_bytes()[..64 * 1024]);
    assert_eq!(first, b"[kv:blob]");
    let mut out = first;
    for chunk in input.as_bytes()[64 * 1024..].chunks(64 * 1024) {
        out.extend(stream.push(chunk));
        stream = s.resume(stream.into_pending());
    }
    out.extend(stream.finish());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(out, b"[kv:blob]");
}

#[test]
fn a_stream_puts_a_label_out_once_the_anchor_is_seen() {
    let value: String = (0..4096).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let s = Scrubber::new([("blob", value.as_str())]);
    let mut stream = s.stream();
    // Short of the anchor (a quarter of the value), the text could still
    // become it, so it is held back.
    let out = stream.push(format!("log line\n{}", &value[..1000]).as_bytes());
    assert_eq!(out, b"log line\n");
    // Past it, the label goes out, and only where the span ends is open.
    let out = stream.push(&value.as_bytes()[1000..4000]);
    assert_eq!(out, b"[kv:blob]");
    let out = stream.push(format!("{} done\n", &value[4000..]).as_bytes());
    assert_eq!(String::from_utf8(out).unwrap(), " done\n");
    assert!(stream.finish().is_empty());
}

#[test]
fn cost_counts_every_encoding_and_short_values_cost_nothing() {
    assert_eq!(scrub::cost("short"), 0);
    let plain = scrub::cost(KEY);
    let symbols = scrub::cost("!#$%&*+/=?@ ;:,<>[]{}^~");
    assert!(plain >= KEY.len(), "{plain}");
    // Percent-encodings make punctuation cost far more per byte.
    assert!(symbols / 23 > plain / KEY.len(), "{symbols} vs {plain}");
    // A vault of ordinary (alphanumeric) tokens fits about 256 KiB of them.
    let token = "Ab3dEf0123456789XyZ0123456789qrs";
    assert!(MAX_TOTAL_COST / (scrub::cost(token) / token.len()) >= 200 * 1024);
}

fn chunked<'a>(input: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
    let mut points: Vec<usize> = cuts.iter().map(|c| c % (input.len() + 1)).collect();
    points.sort_unstable();
    points.dedup();
    let mut chunks = Vec::new();
    let mut last = 0;
    for p in points {
        chunks.push(&input[last..p]);
        last = p;
    }
    chunks.push(&input[last..]);
    chunks
}

fn lowercase_escapes(encoded: &str) -> String {
    let mut out = String::new();
    let mut chars = encoded.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '%' {
            out.extend(chars.by_ref().take(2).map(|h| h.to_ascii_lowercase()));
        }
    }
    out
}

fn encode(secret: &str, how: u8, prefix: &[u8]) -> String {
    let mut buf = prefix.to_vec();
    buf.extend_from_slice(secret.as_bytes());
    match how {
        0 => secret.to_string(),
        1 => hex::encode(secret),
        2 => hex::encode_upper(secret),
        3 => STANDARD.encode(&buf),
        4 => URL_SAFE.encode(&buf),
        5 => percent_encode(secret.as_bytes(), NON_ALPHANUMERIC).to_string(),
        6 => serde_json::to_string(secret).unwrap(),
        7 => percent_encode(secret.as_bytes(), PY_QUOTE).to_string(),
        8 => lowercase_escapes(&percent_encode(secret.as_bytes(), NON_ALPHANUMERIC).to_string()),
        _ => serde_json::to_string(secret).unwrap().replace('/', "\\/"),
    }
}

proptest! {
    #[test]
    fn stream_output_equals_one_shot_output(
        secret in "[a-zA-Z0-9!@#$%^&*()_+=/:\"'{}-]{8,40}",
        pieces in prop::collection::vec((0u8..10, prop::collection::vec(any::<u8>(), 0..3), "[ ,;\n]{0,20}"), 0..6),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        let s = Scrubber::new([("h", secret.as_str())]);
        let mut input = String::new();
        for (how, prefix, noise) in &pieces {
            input.push_str(noise);
            input.push_str(&encode(&secret, *how, prefix));
        }
        let mut stream = s.stream();
        let mut streamed = Vec::new();
        for chunk in chunked(input.as_bytes(), &cuts) {
            streamed.extend(stream.push(chunk));
        }
        streamed.extend(stream.finish());
        prop_assert_eq!(streamed, s.scrub(input.as_bytes()));
    }

    #[test]
    fn stream_output_equals_one_shot_output_with_secrets_cut_short(
        secret in "[a-zA-Z0-9!@#$%^&*()_+=/:\"'{}-]{8,40}",
        pieces in prop::collection::vec(
            (
                0u8..10,
                prop::collection::vec(any::<u8>(), 0..3),
                "[ ,;\n]{0,20}",
                any::<prop::sample::Index>(),
                prop::sample::select(vec!["…", "...", "\"", "'", " ", "x", ""]),
            ),
            0..6,
        ),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        let s = Scrubber::new([("h", secret.as_str())]);
        let mut input = String::new();
        for (how, prefix, noise, keep, after) in &pieces {
            input.push_str(noise);
            let form = encode(&secret, *how, prefix);
            let chars: Vec<char> = form.chars().collect();
            let kept: String = chars[..keep.index(chars.len()) + 1].iter().collect();
            input.push_str(&kept);
            input.push_str(after);
        }
        let mut stream = s.stream();
        let mut streamed = Vec::new();
        for chunk in chunked(input.as_bytes(), &cuts) {
            streamed.extend(stream.push(chunk));
        }
        streamed.extend(stream.finish());
        prop_assert_eq!(&streamed, &s.scrub(input.as_bytes()));
        prop_assert!(String::from_utf8(streamed).is_ok());
    }

    #[test]
    fn stream_resumed_at_every_chunk_equals_one_shot_output(
        secret in "[a-zA-Z0-9_-]{8,30}",
        tail in "[a-zA-Z0-9_-]{0,20}",
        pieces in prop::collection::vec(
            (
                any::<bool>(),
                0u8..10,
                prop::collection::vec(any::<u8>(), 0..3),
                "[ ,;\n]{0,20}",
                any::<prop::sample::Index>(),
                prop::sample::select(vec!["…", "\"", " ", "x", ""]),
            ),
            0..6,
        ),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        // The second value starts with the first one's label, so the
        // scrubber meets labels that look like its starts. The broker
        // resumes the stream on every read.
        let other = format!("[kv:h]{tail}");
        let s = Scrubber::new([("h", secret.as_str()), ("o", other.as_str())]);
        let mut input = String::new();
        for (first, how, prefix, noise, keep, after) in &pieces {
            input.push_str(noise);
            let form = encode(if *first { &secret } else { &other }, *how, prefix);
            let chars: Vec<char> = form.chars().collect();
            let kept: String = chars[..keep.index(chars.len()) + 1].iter().collect();
            input.push_str(&kept);
            input.push_str(after);
        }
        let mut stream = s.stream();
        let mut streamed = Vec::new();
        for chunk in chunked(input.as_bytes(), &cuts) {
            streamed.extend(stream.push(chunk));
            stream = s.resume(stream.into_pending());
        }
        streamed.extend(stream.finish());
        prop_assert_eq!(streamed, s.scrub(input.as_bytes()));
    }

    #[test]
    fn a_secret_cut_short_does_not_survive(
        secret in "[a-zA-Z0-9_-]{13,60}",
        keep in any::<prop::sample::Index>(),
        after in prop::sample::select(vec!["…", "...", "\"", " ", "\n", ""]),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        let s = Scrubber::new([("h", secret.as_str())]);
        let least = scrub::MIN_FRAGMENT_LEN.max(secret.len().div_ceil(4));
        let shown = &secret[..least + keep.index(secret.len() - least)];
        let input = format!("token={shown}{after}");
        let mut stream = s.stream();
        let mut out = Vec::new();
        for chunk in chunked(input.as_bytes(), &cuts) {
            out.extend(stream.push(chunk));
        }
        out.extend(stream.finish());
        let out = String::from_utf8(out).unwrap();
        prop_assert!(!out.contains(shown), "{:?} survived in {:?}", shown, out);
        prop_assert!(out.contains("[kv:h]"), "nothing replaced in {:?}", out);
    }

    #[test]
    fn what_follows_an_anchor_does_not_change_the_output(
        secret in "[a-zA-Z0-9_./+=-]{13,60}",
        noise in "[a-zA-Z0-9_./+=-]{60}",
        keep in any::<prop::sample::Index>(),
        next in 0x20u8..0x7F,
        size in 1usize..9,
    ) {
        // An agent can echo any guess for the bytes after an anchor. What
        // comes back must be the same whether the guess is right or not.
        let s = Scrubber::new([("h", secret.as_str())]);
        let anchor = scrub::MIN_FRAGMENT_LEN.max(secret.len().div_ceil(4));
        let k = anchor + keep.index(secret.len() - anchor);
        let fake = format!("{}{}", &secret[..anchor], &noise[..k - anchor]);
        let c = char::from(next);
        let real = format!("x={}{c} rest", &secret[..k]);
        let guess = format!("x={fake}{c} rest");
        prop_assert_eq!(s.scrub(real.as_bytes()), s.scrub(guess.as_bytes()));
        prop_assert_eq!(streamed(&s, guess.as_bytes(), size), s.scrub(guess.as_bytes()));
    }

    #[test]
    fn no_encoding_of_a_secret_survives(
        secret in "[a-zA-Z0-9!@#$%^&*()_+=/:\"'{}-]{8,40}",
        how in 0u8..10,
        prefix in prop::collection::vec(any::<u8>(), 0..3),
        before in "[ ,;\n]{0,20}",
        after in "[ ,;\n]{0,20}",
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        let s = Scrubber::new([("h", secret.as_str())]);
        let encoded = encode(&secret, how, &prefix);
        let input = format!("{before}{encoded}{after}");
        let mut stream = s.stream();
        let mut out = Vec::new();
        for chunk in chunked(input.as_bytes(), &cuts) {
            out.extend(stream.push(chunk));
        }
        out.extend(stream.finish());
        let out = String::from_utf8_lossy(&out);
        prop_assert!(!out.contains(secret.as_str()), "raw secret survived: {}", out);
        prop_assert!(out.contains("[kv:h]"), "nothing replaced in {}", out);
    }
}

// Secrets beyond ASCII, and secrets that overlap each other.

/// JavaScript's `encodeURIComponent()` as the scrubber models it: leaves
/// `-_.~` alone. Non-ASCII is escaped by every set.
const JS_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// JavaScript's `encodeURI()`: also leaves URL delimiters alone.
const JS_URI: &AsciiSet = &PY_QUOTE
    .remove(b';')
    .remove(b',')
    .remove(b'?')
    .remove(b':')
    .remove(b'@')
    .remove(b'&')
    .remove(b'=')
    .remove(b'+')
    .remove(b'$')
    .remove(b'!')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'#');

/// Characters a generated secret is made of: ASCII, two-byte accents,
/// three-byte CJK and four-byte emoji, which JSON escapes as surrogate
/// pairs. No `[` or `]`, so a replacement label can never help spell one.
const ALPHABET: &[char] = &[
    'a', 'Z', '0', '9', '-', '_', '/', ':', '"', '\\', ' ', '%', '+', '@', '~', 'é', 'ä', 'ö', 'ñ',
    'ß', 'Ω', '中', '文', '秘', '密', '鍵', 'あ', '🔑', '😀', '🦀', '\u{0301}',
];

/// Non-ASCII characters only, so each generated secret holds at least one.
const WIDE: &[char] = &['é', 'ß', 'Ω', '秘', '鍵', 'あ', '🔑', '🦀', '\u{0301}'];

/// A secret of 8 to 20 characters with at least one non-ASCII character.
fn unicode_secret() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(prop::sample::select(ALPHABET), 7..20),
        prop::sample::select(WIDE),
        any::<prop::sample::Index>(),
    )
        .prop_map(|(mut chars, wide, at)| {
            let at = at.index(chars.len() + 1);
            chars.insert(at, wide);
            chars.into_iter().collect()
        })
}

/// A JSON string body with every non-ASCII character as `\uXXXX`, as
/// Python's `json.dumps` writes it.
fn json_ascii(secret: &str, uppercase: bool) -> String {
    let quoted = serde_json::to_string(secret).unwrap();
    let mut out = String::new();
    for c in quoted[1..quoted.len() - 1].chars() {
        if c.is_ascii() {
            out.push(c);
            continue;
        }
        for unit in c.encode_utf16(&mut [0u16; 2]) {
            if uppercase {
                out.push_str(&format!("\\u{unit:04X}"));
            } else {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// Every text form of `secret` the scrubber says it covers, other than
/// base64: raw, hex, percent-encodings and JSON string bodies.
fn text_forms(secret: &str) -> Vec<String> {
    let raw = secret.as_bytes();
    let mut out = vec![secret.to_owned(), hex::encode(raw), hex::encode_upper(raw)];
    for set in [NON_ALPHANUMERIC, JS_COMPONENT, PY_QUOTE, JS_URI] {
        let upper = percent_encode(raw, set).to_string();
        let lower = lowercase_escapes(&upper);
        for form in [upper, lower] {
            out.push(form.replace("%20", "+"));
            out.push(form);
        }
    }
    let plain = serde_json::to_string(secret).unwrap();
    let plain = plain[1..plain.len() - 1].to_owned();
    for form in [plain, json_ascii(secret, false), json_ascii(secret, true)] {
        out.push(form.replace('/', "\\/"));
        out.push(form);
    }
    out
}

/// The base64 characters that depend only on `secret` when it starts
/// `offset` bytes into an encoded buffer, in both alphabets.
fn base64_cores(secret: &str) -> Vec<String> {
    let raw = secret.as_bytes();
    let mut out = Vec::new();
    for engine in [&STANDARD, &URL_SAFE] {
        for offset in 0..3 {
            let mut buf = vec![0u8; offset];
            buf.extend_from_slice(raw);
            let encoded = engine.encode(&buf);
            let start = (offset * 8).div_ceil(6);
            let end = (offset + raw.len()) * 8 / 6;
            out.push(encoded[start..end].to_owned());
        }
    }
    out
}

/// Everything that must not be left in scrubbed output.
fn forbidden(secret: &str) -> Vec<String> {
    let mut out = text_forms(secret);
    out.extend(base64_cores(secret));
    out.retain(|form| form.len() >= scrub::MIN_SECRET_LEN);
    out
}

/// One way to write `secret` into output: a text form, or base64 of it
/// between other bytes, so it lands at any alignment.
fn written(secret: &str, how: usize, before: &[u8], after: &[u8]) -> String {
    let forms = text_forms(secret);
    match how % (forms.len() + 2) {
        n if n < forms.len() => forms[n].clone(),
        n => {
            let mut buf = before.to_vec();
            buf.extend_from_slice(secret.as_bytes());
            buf.extend_from_slice(after);
            if n == forms.len() {
                STANDARD.encode(&buf)
            } else {
                URL_SAFE.encode(&buf)
            }
        }
    }
}

/// Scrubs `input` through a stream cut at `cuts`, and checks it matches
/// the one-shot result.
fn stream_scrub(s: &Scrubber, input: &[u8], cuts: &[usize]) -> Result<String, TestCaseError> {
    let mut stream = s.stream();
    let mut out = Vec::new();
    for chunk in chunked(input, cuts) {
        out.extend(stream.push(chunk));
    }
    out.extend(stream.finish());
    prop_assert_eq!(&out, &s.scrub(input));
    // Only whole matches are replaced, so the output is still UTF-8.
    Ok(String::from_utf8(out).expect("scrubbed UTF-8 stays UTF-8"))
}

fn assert_none_survive(out: &str, secrets: &[String]) -> Result<(), TestCaseError> {
    for secret in secrets {
        for form in forbidden(secret) {
            prop_assert!(
                !out.contains(&form),
                "{:?} of secret {:?} survived in {:?}",
                form,
                secret,
                out
            );
        }
    }
    Ok(())
}

#[test]
fn a_value_is_measured_in_characters_not_bytes() {
    // Seven CJK characters are 21 bytes, but still too short to scrub.
    let s = Scrubber::new([("short", "秘密秘密秘密秘")]);
    assert!(s.is_empty());
    let s = Scrubber::new([("long", "秘密秘密秘密秘密")]);
    assert_eq!(scrub(&s, "x秘密秘密秘密秘密 y"), "x[kv:long]");
}

#[test]
fn an_emoji_is_caught_as_a_json_surrogate_pair() {
    let s = Scrubber::new([("pw", "key-🔑-0123")]);
    for encoded in [r"key-🔑-0123", r"key-🔑-0123"] {
        assert_eq!(scrub(&s, encoded), "[kv:pw]", "{encoded}");
    }
}

/// Characters for vault values: plain ones, then by the group of stops
/// they fall in, in the order of `stops_of`'s bits, the last being a
/// backslash.
const PLAIN: &[char] = &[
    'a', 'b', 'k', 'Z', 'Q', '0', '7', '-', '_', '/', '.', '+', '=', ':', '%', '@',
];
const GROUPS: [&[char]; 5] = [
    &['"'],
    &['\n', '\r'],
    &[
        ' ', '\'', '`', '<', '>', '\t', '\u{1}', 'é', '秘', '🔑', '…',
    ],
    &['&', ';', ','],
    &['\\'],
];

/// What can follow a piece of a form in the cross-vault test.
const AFTER: &[&str] = &[
    "", " ", "QQQQ", "\n", "\"", "\\\"", "\\\\\"", "\\", "…", ";x=1", "&p=2", ",",
];

fn vault_value() -> impl Strategy<Value = String> {
    let chars: Vec<char> = PLAIN
        .iter()
        .chain(GROUPS.iter().flat_map(|g| g.iter()))
        .copied()
        .collect();
    prop::collection::vec(prop::sample::select(chars), 8..200)
        .prop_map(|chars| chars.into_iter().collect())
}

/// Which of `GROUPS` `text` holds a character of.
fn groups_of(text: &str) -> [bool; 5] {
    let mut held = [false; 5];
    for c in text.chars() {
        for (i, group) in GROUPS.iter().enumerate() {
            held[i] |= group.contains(&c);
        }
    }
    held
}

/// How many bytes of `value` its anchor spells; all of it for a value of
/// 12 bytes or less, which is matched whole.
fn anchor_bytes(value: &str) -> usize {
    if value.len() <= scrub::MIN_FRAGMENT_LEN {
        return value.len();
    }
    let mut m = scrub::MIN_FRAGMENT_LEN.max(value.len().div_ceil(4));
    while !value.is_char_boundary(m) {
        m += 1;
    }
    m
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self, below: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % below
    }
}

/// New text of `len` bytes holding a character of exactly the groups in
/// `held` (as many as fit), anywhere in it, and as many as it likes.
fn fresh_rest(len: usize, held: [bool; 5], seed: u64) -> String {
    let mut rng = Lcg(seed);
    let mut chars = Vec::new();
    let mut left = len;
    let mut pool: Vec<char> = PLAIN.to_vec();
    for (group, &on) in GROUPS.iter().zip(&held) {
        if on && left > 0 {
            let one_byte: Vec<char> = group.iter().copied().filter(|c| c.is_ascii()).collect();
            chars.push(one_byte[rng.next(one_byte.len())]);
            left -= 1;
            pool.extend_from_slice(group);
        }
    }
    while left > 0 {
        let c = pool[rng.next(pool.len())];
        if c.len_utf8() <= left {
            chars.push(c);
            left -= c.len_utf8();
        }
    }
    for i in (1..chars.len()).rev() {
        chars.swap(i, rng.next(i + 1));
    }
    chars.into_iter().collect()
}

/// `value` with its anchor kept and a fresh rest: the same length, and the
/// same groups of stops and backslash, so the same five bits.
fn with_fresh_rest(value: &str, seed: u64) -> String {
    let m = anchor_bytes(value);
    let rest = &value[m..];
    format!(
        "{}{}",
        &value[..m],
        fresh_rest(rest.len(), groups_of(rest), seed)
    )
}

proptest! {
    #[test]
    fn vaults_that_share_anchors_lengths_and_stop_bits_give_the_same_output(
        values in prop::collection::vec((vault_value(), any::<u64>(), any::<bool>()), 1..4),
        pieces in prop::collection::vec(
            (
                any::<bool>(),
                any::<prop::sample::Index>(),
                any::<prop::sample::Index>(),
                any::<prop::sample::Index>(),
                prop::collection::vec(any::<u8>(), 0..4),
                prop::sample::select(AFTER),
            ),
            1..8,
        ),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        // Two vaults of up to three values, short ones among them. Each
        // value in the second has the first's anchor (or, if it is too
        // short to have one, is the same) and a rest written afresh with
        // the same length and five bits, so escapes and stop bytes fall
        // anywhere. Some values start with the one before's anchor and
        // have its length, so the two share it. Whatever an agent sends,
        // starts, whole values or noise, both vaults give the same output.
        let mut a: Vec<String> = Vec::new();
        for (value, seed, share) in &values {
            let value = match a.last() {
                Some(before) if *share && before.len() > scrub::MIN_FRAGMENT_LEN => {
                    let m = anchor_bytes(before);
                    format!("{}{}", &before[..m], fresh_rest(before.len() - m, groups_of(value), *seed))
                }
                _ => value.clone(),
            };
            a.push(value);
        }
        let b: Vec<String> = a
            .iter()
            .zip(&values)
            .map(|(v, (_, seed, _))| with_fresh_rest(v, seed.rotate_left(17) ^ 0x5bd1))
            .collect();
        for (x, y) in a.iter().zip(&b) {
            prop_assert_eq!(x.len(), y.len());
            prop_assert_eq!(anchor_bytes(x), anchor_bytes(y));
            prop_assume!(x.chars().count() >= 8 && y.chars().count() >= 8);
        }
        prop_assume!(a.iter().chain(&b).map(|v| scrub::cost(v)).sum::<usize>() <= MAX_TOTAL_COST);
        let handles = ["h0", "h1", "h2"];
        let sa = Scrubber::new(handles.iter().copied().zip(a.iter().map(String::as_str)));
        let sb = Scrubber::new(handles.iter().copied().zip(b.iter().map(String::as_str)));
        let mut input = Vec::new();
        for (first, which, how, cut, noise, after) in &pieces {
            let vault = if *first { &a } else { &b };
            let forms = anchored_forms(&vault[which.index(vault.len())]);
            let (form, _) = &forms[how.index(forms.len())];
            input.extend_from_slice(&form.as_bytes()[..cut.index(form.len() + 1)]);
            input.extend_from_slice(noise);
            input.extend_from_slice(after.as_bytes());
        }
        let out = sa.scrub(&input);
        prop_assert_eq!(&out, &sb.scrub(&input));
        for s in [&sa, &sb] {
            let mut stream = s.stream();
            let mut streamed = Vec::new();
            for chunk in chunked(&input, &cuts) {
                streamed.extend(stream.push(chunk));
                stream = s.resume(stream.into_pending());
            }
            streamed.extend(stream.finish());
            prop_assert_eq!(&streamed, &out);
        }
    }

    #[test]
    fn spans_with_different_caps_and_a_run_between_them_stream_as_one_shot(
        rest in "[a-zA-Z0-9]{30,70}",
        before_cap in 0usize..48,
        run in 1usize..40,
        stop in prop::sample::select(vec!["\"", " ", "\n", "&", "x"]),
        cuts in prop::collection::vec(any::<usize>(), 0..6),
    ) {
        // A value starting with `/`: its `\/` JSON form and its raw form
        // anchor one byte apart with caps one byte apart, and a run of
        // backslashes starts somewhere around both caps.
        let value = format!("/{rest}");
        let s = Scrubber::new([("h", value.as_str())]);
        let anchor = scrub::MIN_FRAGMENT_LEN.max(value.len().div_ceil(4));
        let cap = 6 * value.len();
        let mut input = format!("\\{}", &value[..anchor]);
        let start = (cap + 4).saturating_sub(before_cap).max(input.len());
        input.push_str(&"Q".repeat(start - input.len()));
        input.push_str(&"\\".repeat(run));
        input.push_str(stop);
        input.push_str(" tail");
        let input = input.into_bytes();
        let out = s.scrub(&input);
        prop_assert!(out.starts_with(b"[kv:h]"));
        let mut stream = s.stream();
        let mut streamed = Vec::new();
        for chunk in chunked(&input, &cuts) {
            streamed.extend(stream.push(chunk));
            stream = s.resume(stream.into_pending());
        }
        streamed.extend(stream.finish());
        prop_assert_eq!(streamed, out);
    }

    #[test]
    fn stream_output_equals_one_shot_output_for_any_bytes(
        secret in unicode_secret(),
        pieces in prop::collection::vec(
            (
                any::<usize>(),
                any::<prop::sample::Index>(),
                prop::collection::vec(any::<u8>(), 0..6),
            ),
            1..6,
        ),
        cuts in prop::collection::vec(any::<usize>(), 0..10),
    ) {
        // Forms cut at any byte, not only between characters, with any
        // bytes after them, so the input need not be UTF-8.
        prop_assume!(scrub::cost(&secret) <= MAX_TOTAL_COST);
        let s = Scrubber::new([("h", secret.as_str())]);
        let forms = anchored_forms(&secret);
        let mut input = Vec::new();
        for (how, cut, noise) in &pieces {
            let (form, _) = &forms[how % forms.len()];
            input.extend_from_slice(&form.as_bytes()[..cut.index(form.len() + 1)]);
            input.extend_from_slice(noise);
        }
        let mut stream = s.stream();
        let mut streamed = Vec::new();
        for chunk in chunked(&input, &cuts) {
            streamed.extend(stream.push(chunk));
            stream = s.resume(stream.into_pending());
        }
        streamed.extend(stream.finish());
        prop_assert_eq!(streamed, s.scrub(&input));
    }

    #[test]
    fn no_encoding_of_a_unicode_secret_survives(
        secret in unicode_secret(),
        pieces in prop::collection::vec(
            (
                any::<usize>(),
                prop::collection::vec(any::<u8>(), 0..3),
                prop::collection::vec(any::<u8>(), 0..3),
                "[ ,;\n]{0,8}",
            ),
            1..5,
        ),
        cuts in prop::collection::vec(any::<usize>(), 0..10),
    ) {
        prop_assume!(scrub::cost(&secret) <= MAX_TOTAL_COST);
        let s = Scrubber::new([("h", secret.as_str())]);
        let mut input = String::new();
        for (how, before, after, noise) in &pieces {
            input.push_str(noise);
            input.push_str(&written(&secret, *how, before, after));
        }
        let out = stream_scrub(&s, input.as_bytes(), &cuts)?;
        assert_none_survive(&out, std::slice::from_ref(&secret))?;
        prop_assert!(out.contains("[kv:h]"), "nothing replaced in {:?}", out);
    }

    #[test]
    fn no_form_followed_by_a_broken_character_shows_any_of_it(
        secret in prop_oneof![unicode_secret(), "[a-zA-Z0-9 _./+=-]{8,40}"],
        how in any::<prop::sample::Index>(),
        broken in prop::sample::select(BROKEN.to_vec()),
        tail in prop::collection::vec(any::<u8>(), 0..4),
    ) {
        prop_assume!(scrub::cost(&secret) <= MAX_TOTAL_COST);
        let s = Scrubber::new([("h", secret.as_str())]);
        let forms = anchored_forms(&secret);
        let (form, _) = &forms[how.index(forms.len())];
        let mut after = broken.to_vec();
        after.extend_from_slice(&tail);
        assert_form_hidden(&s, form.as_bytes(), &after);
    }

    #[test]
    fn overlapping_secrets_never_survive(
        base in unicode_secret(),
        extra in prop::collection::vec(prop::sample::select(ALPHABET), 1..6),
        keep in any::<prop::sample::Index>(),
        tail in any::<prop::sample::Index>(),
        pieces in prop::collection::vec(
            (
                any::<usize>(),
                any::<usize>(),
                prop::collection::vec(any::<u8>(), 0..3),
                "[ ,;\n]{0,8}",
            ),
            1..6,
        ),
        cuts in prop::collection::vec(any::<usize>(), 0..10),
    ) {
        let chars: Vec<char> = base.chars().collect();
        let extra: String = extra.into_iter().collect();
        let spare = chars.len() - scrub::MIN_SECRET_LEN + 1;
        // A prefix of `base`, at least the scrubber's minimum long.
        let prefix: String = chars[..scrub::MIN_SECRET_LEN + keep.index(spare)]
            .iter()
            .collect();
        // The last part of `base`, at least the minimum long.
        let suffix: String = chars[tail.index(spare)..].iter().collect();
        let secrets = vec![
            base.clone(),
            // `base` is a prefix of this one.
            format!("{base}{extra}"),
            // This one is a prefix of `base`.
            prefix.clone(),
            // Shares a prefix with `base`, then differs.
            format!("{prefix}{extra}🦀"),
            // Starts inside `base` and runs past its end.
            format!("{suffix}{extra}"),
        ];
        let total: usize = secrets.iter().map(|v| scrub::cost(v)).sum();
        prop_assume!(total <= MAX_TOTAL_COST);
        let handles = ["base", "longer", "prefix", "sibling", "tail"];
        let s = Scrubber::new(handles.into_iter().zip(secrets.iter().map(String::as_str)));
        let mut input = String::new();
        for (which, how, before, noise) in &pieces {
            input.push_str(noise);
            input.push_str(&written(&secrets[which % secrets.len()], *how, before, b"~"));
        }
        // `base` and `tail` written over each other: the text holds both.
        input.push_str(&format!(" {base}{extra} "));
        let out = stream_scrub(&s, input.as_bytes(), &cuts)?;
        assert_none_survive(&out, &secrets)?;
        prop_assert!(out.contains("[kv:"), "nothing replaced in {:?}", out);
    }
}
