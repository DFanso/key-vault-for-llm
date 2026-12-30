//! Replaces secret values, and common encodings of them, in tool output.
//!
//! Two passes. The first replaces every whole value and every encoding of
//! it. The second replaces what is left of a value that was cut short: a
//! start of a value, or of one of its encodings, at least
//! [`MIN_FRAGMENT_LEN`] bytes and a quarter of it long, that stops where
//! the text stops looking like a token (an ellipsis, a quote, a space, the
//! end of the output). A traceback or a log line that shows only the first
//! part of a token is caught that way. Only starts are: a value's last part
//! on its own, or a piece from its middle, still gets through.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use aho_corasick::{AhoCorasick, AhoCorasickKind, Input, MatchKind};
use base64::Engine;
use base64::engine::GeneralPurpose;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};

use crate::crypto::fill_random;

/// Values shorter than this many characters are not scrubbed; they would
/// match ordinary text.
pub const MIN_SECRET_LEN: usize = 8;

/// The shortest start of a value, in bytes, that is scrubbed on its own
/// when the rest of the value is missing. Each form of a value also needs a
/// quarter of its length shown, so a long value, such as a private key,
/// is not caught by its first line, which other keys share.
pub const MIN_FRAGMENT_LEN: usize = 12;

/// `encodeURIComponent`-style: leaves `-_.~` alone.
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Python's `quote()`: also leaves `/` alone.
const PATH_SEGMENT: &AsciiSet = &URI_COMPONENT.remove(b'/');

/// `encodeURI`-style: leaves URL delimiters alone.
const URI: &AsciiSet = &PATH_SEGMENT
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

pub struct Scrubber {
    /// Every whole value and encoding of one.
    whole: Patterns,
    /// `replacements[i]` replaces `whole`'s pattern `i`.
    replacements: Vec<Vec<u8>>,
    /// What is left of values cut short.
    fragments: Fragments,
}

/// An automaton over some patterns, and what a stream must hold back so
/// that a pattern split across chunks is still found.
struct Patterns {
    matcher: Option<AhoCorasick>,
    max_pattern_len: usize,
    /// A hash of every proper prefix of every pattern, in ASCII lowercase,
    /// with its length: the tails a stream must hold back, because more
    /// input could complete a pattern. Hashes rather than the prefixes
    /// themselves keep this linear in the patterns' length; keeping every
    /// prefix took gigabytes for a few long values. Two strings that share
    /// a hash only make a stream hold back more than it had to, never less.
    prefixes: HashSet<u64>,
    /// The base of the prefix hash, random per scrubber, so text chosen to
    /// collide with a secret's prefixes does not know it.
    base: u64,
}

/// The second pass. Each pattern is an anchor: the first
/// [`MIN_FRAGMENT_LEN`] bytes of one or more forms of values (ASCII case
/// aside, they start alike). Where one matches, the text is compared with
/// the rest of each of those forms, so a form that starts like another is
/// never passed over. Anchors all have the same length, so at most one
/// matches at a place.
struct Fragments {
    anchors: Patterns,
    /// `forms[i]`: for anchor `i`, the forms it starts, as indexes into
    /// `variants`.
    forms: Vec<Vec<usize>>,
    /// A form, and the index into `labels` of what replaces it.
    variants: Vec<(Vec<u8>, usize)>,
    labels: Vec<Vec<u8>>,
}

/// The prime the prefix hash works modulo: 2^61 - 1.
const MODULUS: u64 = (1 << 61) - 1;

fn mul_mod(a: u64, b: u64) -> u64 {
    let product = u128::from(a) * u128::from(b);
    let folded = (product as u64 & MODULUS) + (product >> 61) as u64;
    let folded = (folded & MODULUS) + (folded >> 61);
    if folded >= MODULUS {
        folded - MODULUS
    } else {
        folded
    }
}

fn add_mod(a: u64, b: u64) -> u64 {
    let sum = a + b;
    if sum >= MODULUS { sum - MODULUS } else { sum }
}

/// One byte of a prefix, as the hash counts it: never zero, so leading
/// zero bytes still change it.
fn digit(byte: u8) -> u64 {
    u64::from(byte.to_ascii_lowercase()) + 1
}

/// What the prefix set holds for a prefix of `len` bytes hashing to `hash`.
fn prefix_key(len: usize, hash: u64) -> u64 {
    hash ^ (len as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn random_base() -> u64 {
    let mut bytes = [0u8; 8];
    fill_random(&mut bytes);
    // Anything from 2^8 up keeps bytes from colliding as digits.
    (u64::from_le_bytes(bytes) % (MODULUS - 512)) + 256
}

/// The most `cost` all of a vault's values may add up to. The scrubber
/// takes about 52 bytes of memory and 0.2 microseconds to build per unit,
/// so this keeps it near 110 MB and half a second at worst. Ordinary
/// tokens cost about 8 per byte, so this is about 256 KiB of them; values
/// full of punctuation, whose percent-encodings are long, cost about 55.
///
/// The second pass's anchors are not counted, so that a vault that fit
/// before still does: they are 12 bytes for each form of a value. At the
/// limit they add about a quarter to the memory and build time for a vault
/// of 32-character tokens, two thirds for one made only of 13-character
/// tokens (the worst case), and next to nothing for long values.
pub const MAX_TOTAL_COST: usize = 2 * 1024 * 1024;

/// What scrubbing `value` costs: the bytes of every encoding of it the
/// scrubber looks for, which its memory and build time grow with. A value
/// too short to scrub costs nothing.
pub fn cost(value: &str) -> usize {
    if value.chars().count() < MIN_SECRET_LEN {
        return 0;
    }
    variants(value).iter().map(Vec::len).sum()
}

/// How long a start of `form` must be to be scrubbed on its own.
fn fragment_len(form: &[u8]) -> usize {
    MIN_FRAGMENT_LEN.max(form.len().div_ceil(4))
}

impl Patterns {
    fn new(patterns: &[Vec<u8>]) -> Self {
        let max_pattern_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let base = random_base();
        let mut prefixes = HashSet::new();
        for pattern in patterns {
            let mut hash = 0;
            for (len, &byte) in pattern.iter().enumerate().take(pattern.len() - 1) {
                hash = add_mod(mul_mod(hash, base), digit(byte));
                prefixes.insert(prefix_key(len + 1, hash));
            }
        }
        let matcher = (!patterns.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                // A DFA took seconds to build for a long value of one
                // repeated letter, under the daemon's lock; the contiguous
                // NFA takes milliseconds and is quick enough for output.
                .kind(Some(AhoCorasickKind::ContiguousNFA))
                // Host names are case-insensitive, and a secret in another
                // case is still a secret.
                .ascii_case_insensitive(true)
                .build(patterns)
                .expect("scrub patterns build into an automaton")
        });
        Self {
            matcher,
            max_pattern_len,
            prefixes,
            base,
        }
    }

    /// Where the tail that could still grow into a pattern starts: the
    /// longest suffix of `pending` that is a proper prefix of a pattern, or
    /// `pending.len()` when none is.
    fn held_from(&self, pending: &[u8]) -> usize {
        let longest = self.max_pattern_len.saturating_sub(1).min(pending.len());
        let tail = &pending[pending.len() - longest..];
        // The suffixes' hashes, shortest first: each adds one byte in front,
        // at the next power of the base. Linear in the tail.
        let mut hash = 0;
        let mut power = 1;
        let mut held = 0;
        for (index, &byte) in tail.iter().enumerate().rev() {
            hash = add_mod(hash, mul_mod(digit(byte), power));
            power = mul_mod(power, self.base);
            let len = tail.len() - index;
            if self.prefixes.contains(&prefix_key(len, hash)) {
                held = len;
            }
        }
        pending.len() - held
    }

    /// Bytes of memory the automaton takes.
    fn memory_usage(&self) -> usize {
        self.matcher.as_ref().map_or(0, AhoCorasick::memory_usage)
    }
}

/// What the second pass makes of one anchor match.
enum Fragment {
    /// The bytes up to `end` are what is left of a value: replace them.
    Cut { end: usize, label: usize },
    /// The text goes on like a token, or is not a start of a value.
    No,
    /// More input could change the answer.
    Undecided,
}

impl Fragments {
    fn new(all: Vec<(Vec<u8>, usize)>, labels: Vec<Vec<u8>>) -> Self {
        let mut by_anchor: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut anchors = Vec::new();
        let mut forms: Vec<Vec<usize>> = Vec::new();
        // Only forms long enough to be cut short and still shown in part.
        let variants: Vec<_> = all
            .into_iter()
            .filter(|(form, _)| form.len() > fragment_len(form))
            .collect();
        for (index, (form, _)) in variants.iter().enumerate() {
            let anchor = form[..MIN_FRAGMENT_LEN].to_ascii_lowercase();
            let id = *by_anchor.entry(anchor.clone()).or_insert_with(|| {
                anchors.push(anchor);
                forms.push(Vec::new());
                forms.len() - 1
            });
            forms[id].push(index);
        }
        Self {
            anchors: Patterns::new(&anchors),
            forms,
            variants,
            labels,
        }
    }

    /// Decides the anchor match `anchor` at `start` in `input`. A value's
    /// start does not run on past `limit`, where a label the first pass put
    /// in begins (`input.len()` when none follows); labels start with `[`,
    /// so the text stops looking like a token there. With `eof`, nothing
    /// comes after `input`.
    fn decide(
        &self,
        input: &[u8],
        start: usize,
        limit: usize,
        anchor: usize,
        eof: bool,
    ) -> Fragment {
        let mut best: Option<(usize, usize)> = None;
        for &index in &self.forms[anchor] {
            let (form, label) = &self.variants[index];
            let mut len = 0;
            while len < form.len()
                && start + len < limit
                && input[start + len].eq_ignore_ascii_case(&form[len])
            {
                len += 1;
            }
            if len == form.len() {
                // The whole form: the first pass leaves none, but if one
                // is here it goes whatever follows.
                best = Some((start + len, *label));
                break;
            }
            if start + len == input.len() && !eof {
                return Fragment::Undecided;
            }
            // Never cut inside a character: back up to where one starts.
            while len > 0 && is_continuation(form[len]) {
                len -= 1;
            }
            if len < fragment_len(form) {
                continue;
            }
            match ends_token(input, start + len, eof) {
                None => return Fragment::Undecided,
                Some(false) => continue,
                Some(true) => {}
            }
            if best.is_none_or(|(end, _)| start + len > end) {
                best = Some((start + len, *label));
            }
        }
        match best {
            Some((end, label)) => Fragment::Cut { end, label },
            None => Fragment::No,
        }
    }

    /// Replaces what is left of values cut short in `input`, deciding only
    /// what can be decided: up to `cut`, and with `eof` everything. `labels`
    /// are where the first pass put labels in `input`, in order; they are
    /// left as they are. Returns the output and how many bytes of `input` it
    /// accounts for.
    fn scan(
        &self,
        input: &[u8],
        labels: &[Range<usize>],
        cut: usize,
        eof: bool,
    ) -> (Vec<u8>, usize) {
        let Some(ac) = &self.anchors.matcher else {
            return (input[..cut].to_vec(), cut);
        };
        let mut out = Vec::new();
        let mut last = 0;
        let mut from = 0;
        let mut next_label = 0;
        while from < input.len() {
            let Some(m) = ac.find(Input::new(input).span(from..input.len())) else {
                break;
            };
            if m.start() >= cut {
                break;
            }
            while labels.get(next_label).is_some_and(|l| l.end <= m.start()) {
                next_label += 1;
            }
            let limit = match labels.get(next_label) {
                // A label is not a start of a value, even when a value
                // starts like one.
                Some(label) if label.start <= m.start() => {
                    from = label.end;
                    continue;
                }
                Some(label) => label.start,
                None => input.len(),
            };
            match self.decide(input, m.start(), limit, m.pattern().as_usize(), eof) {
                Fragment::Cut { end, label } => {
                    out.extend_from_slice(&input[last..m.start()]);
                    out.extend_from_slice(&self.labels[label]);
                    last = end;
                    from = end;
                }
                // A rejected anchor must not hide a match that starts
                // inside it.
                Fragment::No => from = m.start() + 1,
                Fragment::Undecided => {
                    out.extend_from_slice(&input[last..m.start()]);
                    return (out, m.start());
                }
            }
        }
        let emit_to = cut.max(last);
        out.extend_from_slice(&input[last..emit_to]);
        (out, emit_to)
    }
}

fn is_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

/// Whether the text at `at` stops looking like a token, so that what comes
/// before can be a value cut short: the end of the text, or a character
/// that is not a letter or digit. `None` while that character has not
/// fully arrived.
fn ends_token(input: &[u8], at: usize, eof: bool) -> Option<bool> {
    let Some(&first) = input.get(at) else {
        return eof.then_some(true);
    };
    let width = match first {
        0x00..=0x7F => return Some(!first.is_ascii_alphanumeric()),
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => return Some(true),
    };
    let Some(bytes) = input.get(at..at + width) else {
        // Cut off by the end of the text, so not a letter in it.
        return eof.then_some(true);
    };
    Some(match std::str::from_utf8(bytes) {
        Ok(s) => !s.chars().all(char::is_alphanumeric),
        Err(_) => true,
    })
}

impl Scrubber {
    /// `secrets` yields `(handle, value)` pairs. Matches become `[kv:<handle>]`.
    pub fn new<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut patterns = Vec::new();
        let mut replacements = Vec::new();
        let mut forms = Vec::new();
        let mut labels = Vec::new();
        for (handle, value) in secrets {
            if value.chars().count() < MIN_SECRET_LEN {
                continue;
            }
            let replacement = format!("[kv:{handle}]").into_bytes();
            labels.push(replacement.clone());
            for pattern in variants(value) {
                forms.push((pattern.clone(), labels.len() - 1));
                patterns.push(pattern);
                replacements.push(replacement.clone());
            }
        }
        Self {
            whole: Patterns::new(&patterns),
            replacements,
            fragments: Fragments::new(forms, labels),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.whole.matcher.is_none()
    }

    pub fn scrub(&self, input: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.whole.matcher else {
            return input.to_vec();
        };
        let mut whole = Vec::new();
        let mut labels = Vec::new();
        self.replace_whole(ac, input, input.len(), &mut whole, &mut labels);
        self.fragments.scan(&whole, &labels, whole.len(), true).0
    }

    /// The first pass over `input`, for the matches that start before
    /// `cut`. Appends the output to `out` and where it put labels, in
    /// `out`, to `labels`. Returns how many bytes of `input` it used.
    fn replace_whole(
        &self,
        ac: &AhoCorasick,
        input: &[u8],
        cut: usize,
        out: &mut Vec<u8>,
        labels: &mut Vec<Range<usize>>,
    ) -> usize {
        let mut last = 0;
        for m in ac.find_iter(input) {
            if m.start() >= cut {
                break;
            }
            out.extend_from_slice(&input[last..m.start()]);
            let label = &self.replacements[m.pattern().as_usize()];
            labels.push(out.len()..out.len() + label.len());
            out.extend_from_slice(label);
            last = m.end();
        }
        let used = cut.max(last);
        out.extend_from_slice(&input[last..used]);
        used
    }

    /// Bytes of memory the scrubber's automatons take.
    pub fn memory_usage(&self) -> usize {
        self.whole.memory_usage() + self.fragments.anchors.memory_usage()
    }

    pub fn stream(&self) -> StreamScrubber<'_> {
        self.resume(Pending::default())
    }

    /// A stream that starts with what another stream held back
    /// (`StreamScrubber::into_pending`), so a long-running stream can move
    /// to a scrubber with newer secrets without losing them.
    pub fn resume(&self, pending: Pending) -> StreamScrubber<'_> {
        StreamScrubber {
            scrubber: self,
            pending,
        }
    }
}

/// What a stream has held back and not yet emitted.
#[derive(Debug, Default)]
pub struct Pending {
    /// Not yet through the first pass.
    raw: Vec<u8>,
    /// Through the first pass, held back by the second. It is not put
    /// through the first pass again, so a label in it is never replaced.
    scrubbed: Vec<u8>,
    /// Where the first pass put labels in `scrubbed`, in order. The start
    /// of one may already have gone out.
    labels: Vec<Range<usize>>,
}

/// Scrubs output that arrives in chunks. Holds back only a tail that could
/// still grow into a secret, or that could be what is left of one, so a
/// secret split across chunks is caught and everything else goes out at
/// once. The concatenated output equals `Scrubber::scrub` on the whole
/// input.
pub struct StreamScrubber<'s> {
    scrubber: &'s Scrubber,
    pending: Pending,
}

impl StreamScrubber<'_> {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let scrubber = self.scrubber;
        let held = &mut self.pending;
        let Some(ac) = &scrubber.whole.matcher else {
            let mut out = std::mem::take(&mut held.scrubbed);
            held.labels.clear();
            out.append(&mut held.raw);
            out.extend_from_slice(chunk);
            return out;
        };
        held.raw.extend_from_slice(chunk);
        // A match starting before `cut` lies entirely inside `raw` and
        // cannot grow into a longer one: that would make the bytes from its
        // start a proper prefix of a pattern, and so part of the held tail.
        let cut = scrubber.whole.held_from(&held.raw);
        let used = scrubber.replace_whole(ac, &held.raw, cut, &mut held.scrubbed, &mut held.labels);
        held.raw.drain(..used);

        let fragments = &scrubber.fragments;
        let cut = fragments.anchors.held_from(&held.scrubbed);
        let (out, used) = fragments.scan(&held.scrubbed, &held.labels, cut, false);
        held.scrubbed.drain(..used);
        held.labels.retain_mut(|label| {
            if label.end <= used {
                return false;
            }
            label.start = label.start.saturating_sub(used);
            label.end -= used;
            true
        });
        out
    }

    pub fn finish(self) -> Vec<u8> {
        let scrubber = self.scrubber;
        let mut held = self.pending;
        let Some(ac) = &scrubber.whole.matcher else {
            held.scrubbed.append(&mut held.raw);
            return held.scrubbed;
        };
        scrubber.replace_whole(
            ac,
            &held.raw,
            held.raw.len(),
            &mut held.scrubbed,
            &mut held.labels,
        );
        let end = held.scrubbed.len();
        scrubber
            .fragments
            .scan(&held.scrubbed, &held.labels, end, true)
            .0
    }

    /// What the stream has held back so far, for `Scrubber::resume`.
    pub fn into_pending(self) -> Pending {
        self.pending
    }
}

fn variants(value: &str) -> Vec<Vec<u8>> {
    let raw = value.as_bytes();
    let mut out = vec![
        raw.to_vec(),
        hex::encode(raw).into_bytes(),
        hex::encode_upper(raw).into_bytes(),
    ];
    out.extend(percent_variants(raw).into_iter().map(String::into_bytes));
    out.extend(json_variants(value).into_iter().map(String::into_bytes));
    for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        for offset in 0..3 {
            out.extend(base64_core(engine, raw, offset));
        }
    }
    out.retain(|p| p.len() >= MIN_SECRET_LEN);
    out.sort();
    out.dedup();
    out
}

/// Percent-encodings as common libraries produce them: four reserved-char
/// sets, upper- or lowercase hex escapes, and form-style `+` for spaces.
fn percent_variants(raw: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for set in [NON_ALPHANUMERIC, URI_COMPONENT, PATH_SEGMENT, URI] {
        let upper = percent_encode(raw, set).to_string();
        let lower = lowercase_escapes(&upper);
        for form in [upper, lower] {
            if form.contains("%20") {
                out.push(form.replace("%20", "+"));
            }
            out.push(form);
        }
    }
    out
}

fn lowercase_escapes(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len());
    let mut chars = encoded.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '%' {
            out.extend(chars.by_ref().take(2).map(|h| h.to_ascii_lowercase()));
        }
    }
    out
}

/// JSON string bodies (without quotes) as common encoders produce them:
/// plain, with `/` escaped as `\/`, and with non-ASCII as `\uXXXX` in either
/// hex case.
fn json_variants(value: &str) -> Vec<String> {
    let quoted = serde_json::to_string(value).expect("a str serializes");
    let plain = quoted[1..quoted.len() - 1].to_owned();
    let mut out = Vec::new();
    for form in [
        escape_non_ascii(&plain, false),
        escape_non_ascii(&plain, true),
        plain,
    ] {
        out.push(form.replace('/', "\\/"));
        out.push(form);
    }
    out
}

fn escape_non_ascii(json: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() {
            out.push(c);
            continue;
        }
        let mut units = [0u16; 2];
        for unit in c.encode_utf16(&mut units) {
            if uppercase {
                out.push_str(&format!("\\u{unit:04X}"));
            } else {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// The base64 characters that depend only on `raw` when it starts `offset`
/// bytes into a base64-encoded buffer. Covers secrets embedded anywhere in a
/// larger encoded blob.
fn base64_core(engine: &GeneralPurpose, raw: &[u8], offset: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; offset];
    buf.extend_from_slice(raw);
    let encoded = engine.encode(&buf);
    let start = (offset * 8).div_ceil(6);
    let end = (offset + raw.len()) * 8 / 6;
    (end > start).then(|| encoded.as_bytes()[start..end].to_vec())
}
