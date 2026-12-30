//! Replaces secret values, and common encodings of them, in tool output.
//!
//! Each form of a value has an anchor: the start of the form that spells
//! its first quarter, and at least [`MIN_FRAGMENT_LEN`] bytes of it. Where
//! an anchor appears, it is replaced together with the token text after it
//! (up to a space, a quote, a line break, a `&` or the like, and never
//! further than a form of that kind could reach for a value that long). A
//! whole value is caught that way, and so is a traceback or a log line
//! that shows only the first part of one. A value too short to have an
//! anchor is replaced where it appears whole. Spans that overlap are
//! joined.
//!
//! What is replaced depends on the text and the anchors, and otherwise
//! only on each value's length and on five bits: which groups of stop
//! bytes it holds, and whether it holds a backslash (`stops_of`). It never
//! depends on whether the bytes after an anchor go
//! on like the value, nor on whether they finish it. Otherwise the output
//! would tell an agent whether a guess at the rest of a value is right,
//! and it could read a value whose start is public (a URL, a JWT header)
//! one character at a time, or test guesses at all of the rest at once.
//! So text that only shares an anchor with a value is replaced too. An
//! agent can still test guesses at an anchor as a whole. Only starts are
//! caught: a value's last part on its own, or a piece from its middle,
//! still gets through.

use std::collections::{HashMap, HashSet};

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use base64::Engine;
use base64::engine::GeneralPurpose;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};

use crate::crypto::fill_random;

/// Values shorter than this many characters are not scrubbed; they would
/// match ordinary text.
pub const MIN_SECRET_LEN: usize = 8;

/// The shortest start of a value, in bytes of the value, that is scrubbed
/// on its own when the rest of the value is missing. A value also needs a
/// quarter of its length shown, so a long value, such as a private key, is
/// not caught by its first line, which other keys share. A value no longer
/// than this is caught only whole.
pub const MIN_FRAGMENT_LEN: usize = 12;

/// The groups of bytes that end the token text after an anchor. A value
/// that holds a byte of a group loses that group: its spans go on over
/// those bytes, so a passphrase or a private key cut short is replaced
/// across its spaces and line breaks. The other groups still end them, so
/// a password with a space still stops at the quote that closes it in
/// JSON. That is a bit per group about the value, not which of the bytes
/// it holds. Either way a span ends where a character starts.
const QUOTE: usize = 1;
/// CR and LF.
const LINE: usize = 2;
/// Every other stop: a space, `'`, a backtick, `<`, `>`, any other ASCII
/// control character, and any character beyond ASCII (an ellipsis, say).
const OTHER: usize = 4;
/// `&`, `;` and `,`, which part query strings and connection strings.
const LIST: usize = 8;
/// Not a group: the value holds a backslash. A value that holds none also
/// stops at the start of a run of up to `MAX_BACKSLASH_RUN` backslashes
/// that starts within its cap and ends right before one of its stop bytes,
/// so a token in JSON written inside JSON (`\"token\":\"T\"`, `\\\"`,
/// and so on) leaves the escapes of the closing quote alone, and so does a
/// Windows path that ends in a backslash. Where the run starts is all that
/// is compared with the cap, so a span's end only grows with its cap, as
/// `Span::join` needs.
const BACKSLASH: usize = 16;

/// A longer run of backslashes is token text. Escapes nest far less deep,
/// and a stream need hold no more of a run than this.
const MAX_BACKSLASH_RUN: usize = 32;

/// The group of stops `byte` is in, or 0.
const fn stop_group(byte: u8) -> usize {
    match byte {
        b'"' => QUOTE,
        b'\n' | b'\r' => LINE,
        b'&' | b';' | b',' => LIST,
        b' ' | b'\'' | b'`' | b'<' | b'>' => OTHER,
        _ if byte < 0x20 || byte >= 0x7F => OTHER,
        _ => 0,
    }
}

/// The groups a value loses as stops, and whether it holds a backslash:
/// an index into `Stops::known`, whose low four bits index `STOP_SETS`.
fn stops_of(value: &[u8]) -> usize {
    value.iter().fold(0, |kind, &b| {
        kind | stop_group(b) | if b == b'\\' { BACKSLASH } else { 0 }
    })
}

/// For each set of groups a value can lose, the stop bytes left.
const STOP_SETS: [ByteSet; 16] = {
    let mut sets = [[0u64; 4]; 16];
    let mut lost = 0;
    while lost < 16 {
        let mut byte = 0;
        while byte < 256 {
            let group = stop_group(byte as u8);
            if group != 0 && group & lost == 0 {
                sets[lost][byte / 64] |= 1 << (byte % 64);
            }
            byte += 1;
        }
        lost += 1;
    }
    sets
};

/// A set of bytes, one bit each.
type ByteSet = [u64; 4];

fn has(set: &ByteSet, byte: u8) -> bool {
    set[usize::from(byte) / 64] >> (byte % 64) & 1 == 1
}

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
    /// Every anchor, and every form of a value too short to have one.
    patterns: Patterns,
    /// `ends[i]`: what pattern `i` stands for.
    ends: Vec<End>,
    labels: Vec<Vec<u8>>,
}

/// What a pattern stands for: perhaps both, when a whole form of one value
/// spells another's anchor.
#[derive(Default)]
struct End {
    /// A whole form of a value too short to have an anchor, which is
    /// replaced as it is: the index into `labels`.
    whole: Option<usize>,
    anchor: Option<AnchorEnd>,
}

/// An automaton over some patterns, found overlapping, and what a stream
/// must hold back so that a pattern split across chunks is still found.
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

struct AnchorEnd {
    /// How far a span from it may reach from its start: the most any form
    /// that starts with this anchor (ASCII case aside) could take for a
    /// value of that length, whatever the value holds. A form's own length
    /// would tell how many of its characters needed escaping.
    cap: usize,
    /// The index into `labels` of what replaces it: the first value's, when
    /// forms of several values start alike.
    label: usize,
    /// What ends its span (`stops_of`): every value with this anchor
    /// loses the groups it holds.
    stops: usize,
}

/// A span that has started but not ended: the input ran out before it
/// met a stop byte or its cap.
#[derive(Clone, Debug)]
struct Run {
    /// What ends it (`stops_of`).
    stops: usize,
    /// Where its cap falls.
    limit: usize,
}

/// One stretch of text that is replaced: overlapping spans, merged.
struct Span {
    start: usize,
    label: usize,
    /// Its label has gone out already (`Open`).
    open: bool,
    /// Where it ends, as far as the spans that have ended go.
    covered: usize,
    /// Spans in it that have not ended yet.
    runs: Vec<Run>,
}

impl Span {
    /// Where a span starting further on no longer joins it.
    fn reach(&self) -> usize {
        if self.runs.is_empty() {
            self.covered
        } else {
            usize::MAX
        }
    }

    fn join(mut self, other: Span) -> Span {
        if other.open || (!self.open && (other.start, other.label) < (self.start, self.label)) {
            self.label = other.label;
        }
        self.open |= other.open;
        self.start = self.start.min(other.start);
        self.covered = self.covered.max(other.covered);
        for run in other.runs {
            match self.runs.iter_mut().find(|r| r.stops == run.stops) {
                Some(r) => r.limit = r.limit.max(run.limit),
                None => self.runs.push(run),
            }
        }
        self
    }
}

/// Adds `span` to `spans`, which are in order and apart, joining it with
/// those it overlaps. Spans are found in the order they end, which is
/// nearly the order they start, so this looks only at the last few.
fn insert(spans: &mut Vec<Span>, mut span: Span) {
    let mut at = spans.len();
    while at > 0 && spans[at - 1].reach() > span.start {
        at -= 1;
    }
    while at < spans.len() && spans[at].start < span.reach() {
        span = spans.remove(at).join(span);
    }
    spans.insert(at, span);
}

/// Finds where the token text after an anchor stops, for each set of stop
/// bytes. Anchors are found in the order they end, so each set's answer
/// usually holds for the next one, and the scan stays linear.
struct Stops<'a> {
    input: &'a [u8],
    /// Per kind of stops (`stops_of`): the first stop at or after `.0` is
    /// at `.1`.
    known: [(usize, usize); 32],
}

impl<'a> Stops<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            known: [(usize::MAX, 0); 32],
        }
    }

    /// The first stop of `kind` (`stops_of`) at or after `from`
    /// (`input.len()` when none is): a stop byte, or the start of a short
    /// run of backslashes right before one. A run at the end of the input
    /// is not one yet: what follows it decides (`trailing_run`).
    fn first(&mut self, kind: usize, from: usize) -> usize {
        let (known_from, at) = self.known[kind];
        if known_from <= from && from <= at {
            return at;
        }
        let input = self.input;
        let set = &STOP_SETS[kind & 15];
        let backslash = kind & BACKSLASH == 0;
        let mut at = from;
        while let Some(&b) = input.get(at) {
            if has(set, b) {
                break;
            }
            if backslash && b == b'\\' {
                let after = input[at..]
                    .iter()
                    .position(|&b| b != b'\\')
                    .map_or(input.len(), |run| at + run);
                if after - at <= MAX_BACKSLASH_RUN && input.get(after).is_some_and(|&b| has(set, b))
                {
                    break;
                }
                at = after;
                continue;
            }
            at += 1;
        }
        self.known[kind] = (from, at);
        at
    }
}

/// A span whose label has gone out but which goes on into bytes a stream
/// has not seen yet. Offsets are in the bytes it held back.
#[derive(Clone, Debug, Default)]
struct Open {
    /// The bytes up to here are in it.
    covered: usize,
    /// Its spans that have not ended: the bytes before `from` are known not
    /// to stop them.
    runs: Vec<Run>,
    from: usize,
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

/// The most `cost` all of a vault's values may add up to. Ordinary tokens
/// cost about 8 per byte, so this is about 256 KiB of them; values full of
/// punctuation, whose percent-encodings are long, cost about 55.
///
/// Only anchors, and the forms of values too short to have one, go into
/// the automaton, so a long value takes far less memory than `cost`
/// counts for it. Measured at the limit (release build, Linux, random tokens):
///
/// | Vault | Memory once built | Peak while building | Build |
/// |---|---|---|---|
/// | 13-character tokens (the worst case) | 81 MB | 129 MB | 1.0 s |
/// | 32-character tokens | 33 MB | 57 MB | 0.3 s |
/// | 40-character tokens | 19 MB | 43 MB | 0.2 s |
/// | 4 KB values | 14 MB | 34 MB | 0.15 s |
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

/// How many bytes of `value` an anchor spells: a quarter of it, at least
/// [`MIN_FRAGMENT_LEN`], to the end of a character, which can make it all
/// of the value. `None` for a value of [`MIN_FRAGMENT_LEN`] bytes or less,
/// which is matched only whole.
fn anchor_len(value: &str) -> Option<usize> {
    if value.len() <= MIN_FRAGMENT_LEN {
        return None;
    }
    let mut len = MIN_FRAGMENT_LEN.max(value.len().div_ceil(4));
    while !value.is_char_boundary(len) {
        len += 1;
    }
    Some(len)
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
                // Every match, overlapping, so one that starts inside
                // another is not missed.
                .match_kind(MatchKind::Standard)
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

/// The entry for `pattern` (ASCII case aside), added if new.
fn entry<'e>(
    ids: &mut HashMap<Vec<u8>, usize>,
    ends: &'e mut Vec<End>,
    pattern: &[u8],
) -> &'e mut End {
    let next = ends.len();
    let id = *ids.entry(pattern.to_ascii_lowercase()).or_insert(next);
    if id == next {
        ends.push(End::default());
    }
    &mut ends[id]
}

/// Ends a span from `from`, or records it in `span.runs` when the input
/// runs out first and more could follow.
fn settle(stops: &mut Stops, span: &mut Span, kind: usize, from: usize, limit: usize, eof: bool) {
    let input = stops.input;
    let stop = stops.first(kind, from);
    let end = if stop < input.len() && stop <= limit {
        stop
    } else if !eof
        && kind & BACKSLASH == 0
        && trailing_run(input, from).is_some_and(|start| start <= limit)
    {
        // A short run of backslashes at the end, starting within the cap,
        // may yet be a stop once the byte after it comes.
        span.runs.push(Run { stops: kind, limit });
        return;
    } else if limit <= input.len() {
        // The cap: never inside a character. A character is at most four
        // bytes, so go on at most three, also over bytes that are not
        // UTF-8. Going on rather than back keeps the whole form covered,
        // where a form ends at its cap, and depends only on the bytes
        // after the cap, which a stream still has.
        let ceiling = limit + 3;
        let mut end = limit;
        while end < input.len() && end < ceiling && is_continuation(input[end]) {
            end += 1;
        }
        if end == input.len() && end < ceiling && !eof {
            // The bytes still to come may go on with the character.
            span.runs.push(Run { stops: kind, limit });
            return;
        }
        end
    } else if eof {
        input.len()
    } else {
        // The cap falls in bytes still to come.
        span.runs.push(Run { stops: kind, limit });
        return;
    };
    span.covered = span.covered.max(end);
}

/// Where a run of backslashes at the end of `input`, from `from` on,
/// starts, if it is short enough to be a stop yet.
fn trailing_run(input: &[u8], from: usize) -> Option<usize> {
    let run = input[from.min(input.len())..]
        .iter()
        .rev()
        .take_while(|&&b| b == b'\\')
        .count();
    (run > 0 && run <= MAX_BACKSLASH_RUN).then(|| input.len() - run)
}

fn is_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

impl Scrubber {
    /// `secrets` yields `(handle, value)` pairs. Matches become `[kv:<handle>]`.
    pub fn new<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut ids: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut ends: Vec<End> = Vec::new();
        let mut labels = Vec::new();
        for (handle, value) in secrets {
            if value.chars().count() < MIN_SECRET_LEN {
                continue;
            }
            let label = labels.len();
            labels.push(format!("[kv:{handle}]").into_bytes());
            let anchored = anchored_variants(value);
            if anchored.is_empty() {
                for form in variants(value) {
                    let end = entry(&mut ids, &mut ends, &form);
                    end.whole = Some(end.whole.map_or(label, |l| l.min(label)));
                }
            }
            // A value with an anchor is not looked for whole: each of its
            // forms starts with its anchor, and that span covers the form
            // (any stop byte in a form is one of the value's own, so its
            // group is lost, a backslash in a form never comes before a stop
            // byte the value lacks, and the cap is at least the form's
            // length). So a whole value
            // and a start of one followed by the same text come back the
            // same, and the output can't be used to test the rest of it.
            for form in anchored {
                let end = entry(&mut ids, &mut ends, &form.anchor);
                let anchor = end.anchor.get_or_insert(AnchorEnd {
                    cap: 0,
                    label,
                    stops: 0,
                });
                anchor.cap = anchor.cap.max(form.cap);
                anchor.label = anchor.label.min(label);
                anchor.stops |= form.stops;
            }
        }
        let mut patterns = vec![Vec::new(); ends.len()];
        for (pattern, id) in ids {
            patterns[id] = pattern;
        }
        Self {
            patterns: Patterns::new(&patterns),
            ends,
            labels,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.matcher.is_none()
    }

    pub fn scrub(&self, input: &[u8]) -> Vec<u8> {
        self.scan(input, input.len(), true, None).0
    }

    /// Bytes of memory the scrubber's automaton takes.
    pub fn memory_usage(&self) -> usize {
        self.patterns.memory_usage()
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

    /// Replaces secrets in `input`, deciding only what can be decided:
    /// before `hold`, where a tail that could still grow into a pattern
    /// starts, and with `eof` everything. `open` is a span a stream has
    /// already put a label out for. Returns the output, how many bytes of
    /// `input` it accounts for, and a span still open after them.
    fn scan(
        &self,
        input: &[u8],
        hold: usize,
        eof: bool,
        open: Option<Open>,
    ) -> (Vec<u8>, usize, Option<Open>) {
        let len = input.len();
        let mut stops = Stops::new(input);
        let mut spans: Vec<Span> = Vec::new();
        if let Some(open) = open {
            let mut span = Span {
                start: 0,
                label: 0,
                open: true,
                covered: open.covered.min(len),
                runs: Vec::new(),
            };
            for run in &open.runs {
                settle(
                    &mut stops,
                    &mut span,
                    run.stops,
                    open.from.min(len),
                    run.limit,
                    eof,
                );
            }
            spans.push(span);
        }
        if let Some(ac) = &self.patterns.matcher {
            for m in ac.find_overlapping_iter(input) {
                let end = &self.ends[m.pattern().as_usize()];
                if let Some(label) = end.whole {
                    let span = Span {
                        start: m.start(),
                        label,
                        open: false,
                        covered: m.end(),
                        runs: Vec::new(),
                    };
                    insert(&mut spans, span);
                }
                if let Some(anchor) = &end.anchor {
                    let mut span = Span {
                        start: m.start(),
                        label: anchor.label,
                        open: false,
                        covered: m.end(),
                        runs: Vec::new(),
                    };
                    settle(
                        &mut stops,
                        &mut span,
                        anchor.stops,
                        m.end(),
                        m.start() + anchor.cap,
                        eof,
                    );
                    insert(&mut spans, span);
                }
            }
        }

        let mut out = Vec::new();
        let mut last = 0;
        for span in spans {
            if span.runs.is_empty() && span.covered <= hold {
                // Done: nothing still to come can reach into it.
                if !span.open {
                    out.extend_from_slice(&input[last..span.start]);
                    out.extend_from_slice(&self.labels[span.label]);
                }
                last = span.covered;
                continue;
            }
            if !span.open && span.start >= hold {
                // It may still grow from bytes before its start.
                break;
            }
            // It started before anything still to come, so its label is
            // settled: put that out now and keep only what is needed to
            // see where it ends. A stream holds back no more than a cap
            // that way, however far overlapping spans go.
            if !span.open {
                out.extend_from_slice(&input[last..span.start]);
                out.extend_from_slice(&self.labels[span.label]);
            }
            // A run of backslashes at the end may yet be a stop, once the
            // byte after it comes, and a stop there is at its start, so it
            // is held whole. Of a longer run, enough is held to tell it is
            // too long.
            let run = input.iter().rev().take_while(|&&b| b == b'\\').count();
            let tail = (len - run.min(MAX_BACKSLASH_RUN + 1)).max(span.start);
            let keep = if span.runs.is_empty() {
                hold
            } else {
                // An undecided cap lies in the last two bytes or beyond,
                // and only bytes from it on decide where it ends.
                hold.min(span.start.max(len.saturating_sub(3))).min(tail)
            };
            let from = if span.runs.is_empty() {
                len - keep
            } else {
                tail - keep
            };
            let open = Open {
                covered: span.covered.saturating_sub(keep),
                runs: span
                    .runs
                    .into_iter()
                    .map(|run| Run {
                        stops: run.stops,
                        limit: run.limit - keep,
                    })
                    .collect(),
                from,
            };
            return (out, keep, Some(open));
        }
        let used = hold.max(last);
        out.extend_from_slice(&input[last..used]);
        (out, used, None)
    }
}

/// What a stream has held back and not yet emitted.
#[derive(Debug, Default)]
pub struct Pending {
    held: Vec<u8>,
    /// A span whose label has gone out, running on into `held`.
    open: Option<Open>,
}

impl Pending {
    /// A span whose label has gone out has not ended yet, so even a
    /// scrubber without secrets has to find where it does.
    fn has_open_runs(&self) -> bool {
        self.open.as_ref().is_some_and(|open| !open.runs.is_empty())
    }
}

/// Scrubs output that arrives in chunks. Holds back only a tail that could
/// still grow into a pattern, or that decides where a span ends, so a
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
        let pending = &mut self.pending;
        if scrubber.is_empty() && !pending.has_open_runs() {
            let mut out = std::mem::take(&mut pending.held);
            // What an open span covers is replaced already.
            if let Some(open) = pending.open.take() {
                out.drain(..open.covered.min(out.len()));
            }
            out.extend_from_slice(chunk);
            return out;
        }
        pending.held.extend_from_slice(chunk);
        let hold = scrubber.patterns.held_from(&pending.held);
        let (out, used, open) = scrubber.scan(&pending.held, hold, false, pending.open.take());
        pending.open = open;
        pending.held.drain(..used);
        out
    }

    pub fn finish(self) -> Vec<u8> {
        let scrubber = self.scrubber;
        let mut pending = self.pending;
        if scrubber.is_empty() && !pending.has_open_runs() {
            if let Some(open) = pending.open.take() {
                pending.held.drain(..open.covered.min(pending.held.len()));
            }
            return pending.held;
        }
        let end = pending.held.len();
        scrubber.scan(&pending.held, end, true, pending.open).0
    }

    /// What the stream has held back so far, for `Scrubber::resume`.
    pub fn into_pending(self) -> Pending {
        self.pending
    }
}

fn variants(value: &str) -> Vec<Vec<u8>> {
    let raw = value.as_bytes();
    let mut out: Vec<Vec<u8>> = text_variants(value)
        .into_iter()
        .map(|(form, _)| form)
        .collect();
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

/// Every form of `value` but base64, always the same number in the same
/// order, so the forms of a value and of its start line up. Each comes
/// with the most bytes its kind of form takes per byte of the value: 1 raw,
/// 2 in hex, 3 percent-encoded (`%XX`), 6 JSON-escaped (`\u00XX`).
fn text_variants(value: &str) -> Vec<(Vec<u8>, usize)> {
    let raw = value.as_bytes();
    let mut out = vec![
        (raw.to_vec(), 1),
        (hex::encode(raw).into_bytes(), 2),
        (hex::encode_upper(raw).into_bytes(), 2),
    ];
    out.extend(
        percent_variants(raw)
            .into_iter()
            .map(|f| (f.into_bytes(), 3)),
    );
    out.extend(
        json_variants(value)
            .into_iter()
            .map(|f| (f.into_bytes(), 6)),
    );
    out
}

/// A form of a value as the scrubber looks for it.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Anchored {
    /// The start of the form that spells the value's first `anchor_len`
    /// bytes.
    anchor: Vec<u8>,
    /// How far a span from it may reach: the most a form of its kind could
    /// take for a value of this length.
    cap: usize,
    /// What ends a span (`stops_of`).
    stops: usize,
}

/// The forms of `value` the scrubber looks for by their anchors. None
/// when the value is too short to have one. Everything but the anchors
/// depends only on the value's length and on five bits (`stops_of`), so a
/// span tells nothing more about the rest of the value.
fn anchored_variants(value: &str) -> Vec<Anchored> {
    let Some(len) = anchor_len(value) else {
        return Vec::new();
    };
    let raw = value.as_bytes();
    let stops = stops_of(raw);
    let mut out: Vec<Anchored> = text_variants(value)
        .into_iter()
        .zip(text_variants(&value[..len]))
        .map(|((form, per_byte), (start, _))| {
            debug_assert!(form.starts_with(&start));
            Anchored {
                anchor: start,
                cap: per_byte * raw.len(),
                stops,
            }
        })
        .collect();
    for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        for offset in 0..3 {
            if let Some(form) = base64_core(engine, raw, offset) {
                // The characters those bytes alone decide: the next one
                // would carry bits of the byte after them.
                let first = (offset * 8).div_ceil(6);
                let anchor = (offset + len) * 8 / 6 - first;
                // A base64 form's length depends only on the value's.
                out.push(Anchored {
                    anchor: form[..anchor].to_vec(),
                    cap: form.len(),
                    stops,
                });
            }
        }
    }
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
            // Pushed even with no space, so a value and its start give the
            // same list, form for form (`anchored_variants`).
            out.push(form.replace("%20", "+"));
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
