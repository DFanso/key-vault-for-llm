//! Replaces secret values, and common encodings of them, in tool output.
//!
//! Two passes. The first replaces every whole value and every encoding of
//! it. The second replaces what is left of a value that was cut short.
//! Each form of a value has an anchor: the start of the form that spells
//! its first quarter, and at least [`MIN_FRAGMENT_LEN`] bytes of it. Where
//! an anchor appears, it is replaced together with the token text after it
//! (up to a space, a quote, a control character or the like, and never
//! further than a form of that kind could reach for a value that long). A
//! traceback or a log line that shows only the first part of a token is
//! caught that way.
//!
//! What is replaced depends on the text and the anchors, and otherwise
//! only on each value's length and on one bit: whether it holds a stop
//! byte (`STOPS`). It never depends on whether the bytes after an anchor go
//! on like the value. Otherwise the output would tell an agent whether a
//! guessed next character is right, and it could read a value whose start
//! is public (a URL, a JWT header) one character at a time. So text that
//! only shares an anchor with a value is replaced too. Only starts are
//! caught: a value's last part on its own, or a piece from its middle,
//! still gets through.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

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

/// Bytes that end the token text after an anchor: ASCII whitespace and
/// control characters, quotes, backticks, angle brackets, and any
/// character beyond ASCII (an ellipsis, say). A value that holds any of
/// them has no stops at all: its spans end at their cap or where a label
/// starts, so a passphrase or a private key cut short is replaced across
/// its spaces and line breaks. That is one bit about the value, not which
/// of these bytes it holds. Either way a span ends where a character
/// starts.
const STOPS: [u64; 4] = {
    let mut set = [0u64; 4];
    let mut byte = 0;
    while byte < 256 {
        let b = byte as u8;
        if b < 0x20 || b >= 0x7F || matches!(b, b' ' | b'"' | b'\'' | b'`' | b'<' | b'>') {
            set[byte / 64] |= 1 << (byte % 64);
        }
        byte += 1;
    }
    set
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

/// The second pass. Its patterns are anchors (see the module docs), found
/// overlapping, so an anchor that starts inside another is not missed.
struct Fragments {
    anchors: Patterns,
    /// `ends[i]`: how far a span from anchor `i` may reach and what
    /// replaces it.
    ends: Vec<AnchorEnd>,
    /// The sets of stop bytes anchors use, so each anchor keeps an index.
    stop_sets: Vec<ByteSet>,
    labels: Vec<Vec<u8>>,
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
    /// The index into `stop_sets` of the bytes that end its span: `STOPS`,
    /// or none when a value with this anchor holds one of them.
    stops: usize,
}

/// A span that has started but not ended: the input ran out before it
/// met a stop byte or its cap.
#[derive(Clone, Debug)]
struct Run {
    stops: ByteSet,
    /// Where its cap falls.
    limit: usize,
}

/// One stretch of text the second pass replaces: overlapping spans, merged.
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
    labels: &'a [Range<usize>],
    /// Per stop set: the first stop at or after `.0` is at `.1`.
    known: Vec<(usize, usize)>,
}

impl<'a> Stops<'a> {
    fn new(input: &'a [u8], labels: &'a [Range<usize>], sets: usize) -> Self {
        Self {
            input,
            labels,
            known: vec![(usize::MAX, 0); sets],
        }
    }

    /// The first stop at or after `from` (`input.len()` when none is). A
    /// label the first pass put in is a stop where it starts.
    fn first(&mut self, set: &ByteSet, index: Option<usize>, from: usize) -> usize {
        if let Some((known_from, at)) = index.map(|i| self.known[i])
            && known_from <= from
            && from <= at
        {
            return at;
        }
        let mut at = from;
        while at < self.input.len()
            && !has(set, self.input[at])
            && self.labels.binary_search_by_key(&at, |l| l.start).is_err()
        {
            at += 1;
        }
        if let Some(i) = index {
            self.known[i] = (from, at);
        }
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
/// The second pass's anchors are not counted, so that a vault that fit
/// before still does, but they cost memory and build time, most for short
/// tokens, whose anchors are nearly the whole value. Measured at the limit
/// (release build, Linux), the memory a scrubber holds once built:
///
/// | Vault | First pass only | With anchors |
/// |---|---|---|
/// | 13-character tokens (the worst case) | 74 MB | 152 MB |
/// | 32-character tokens | 75 MB | 113 MB |
/// | 40-character tokens | 70 MB | 103 MB |
/// | 4 KB values | 66 MB | 79 MB |
///
/// The peak while building rises less, from 139 MB to 159 MB at worst.
/// Building a vault of 13-character tokens takes about twice as long, 2 to
/// 3 seconds rather than 1 to 2 on a busy machine. Real vaults are far
/// below the limit.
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
/// [`MIN_FRAGMENT_LEN`], to the end of a character. `None` when that is
/// the whole value, which only the first pass catches.
fn anchor_len(value: &str) -> Option<usize> {
    let mut len = MIN_FRAGMENT_LEN.max(value.len().div_ceil(4));
    while len < value.len() && !value.is_char_boundary(len) {
        len += 1;
    }
    (len < value.len()).then_some(len)
}

impl Patterns {
    /// Without `hold`, it keeps no prefixes, and `held_from` must not be
    /// used on it.
    fn new(patterns: &[Vec<u8>], kind: MatchKind, hold: bool) -> Self {
        let max_pattern_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let base = random_base();
        let mut prefixes = HashSet::new();
        for pattern in patterns.iter().filter(|_| hold) {
            let mut hash = 0;
            for (len, &byte) in pattern.iter().enumerate().take(pattern.len() - 1) {
                hash = add_mod(mul_mod(hash, base), digit(byte));
                prefixes.insert(prefix_key(len + 1, hash));
            }
        }
        let matcher = (!patterns.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(kind)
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
        self.held_within(pending, self.max_pattern_len)
    }

    /// Like `held_from`, for patterns no longer than `max_len` whose
    /// proper prefixes are all proper prefixes of these patterns: it holds
    /// back at least as much as they need, and perhaps more.
    fn held_within(&self, pending: &[u8], max_len: usize) -> usize {
        let longest = max_len.saturating_sub(1).min(pending.len());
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

impl Fragments {
    /// `all` holds each anchored form of each value (`anchored_variants`)
    /// and the index into `labels` of what replaces it.
    fn new(all: Vec<(Anchored, usize)>, labels: Vec<Vec<u8>>) -> Self {
        let mut by_anchor: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut anchors = Vec::new();
        let mut ends: Vec<AnchorEnd> = Vec::new();
        for (form, label) in all {
            let anchor = form.anchor.to_ascii_lowercase();
            let id = *by_anchor.entry(anchor.clone()).or_insert_with(|| {
                anchors.push(anchor);
                ends.push(AnchorEnd {
                    cap: 0,
                    label,
                    stops: 0,
                });
                ends.len() - 1
            });
            let end = &mut ends[id];
            end.cap = end.cap.max(form.cap);
            end.label = end.label.min(label);
            if form.unstoppable {
                end.stops = 1;
            }
        }
        Self {
            // An anchor is the start of a form the first pass looks for, so
            // a stream holds back for it with the first pass's prefixes
            // (`held_within`), and its own would only cost memory.
            anchors: Patterns::new(&anchors, MatchKind::Standard, false),
            ends,
            stop_sets: vec![STOPS, [0; 4]],
            labels,
        }
    }

    /// Ends a span from `from`, or records it in `span.runs` when the input
    /// runs out first and more could follow.
    fn settle(
        stops: &mut Stops,
        span: &mut Span,
        set: &ByteSet,
        index: Option<usize>,
        from: usize,
        limit: usize,
        eof: bool,
    ) {
        let input = stops.input;
        let stop = stops.first(set, index, from);
        let end = if stop < input.len() && stop <= limit {
            stop
        } else if limit < input.len() {
            // The cap: never inside a character.
            let mut end = limit;
            while end > 0 && is_continuation(input[end]) {
                end -= 1;
            }
            end
        } else if eof {
            input.len()
        } else {
            // The cap may fall in bytes still to come, or inside a
            // character they finish.
            span.runs.push(Run { stops: *set, limit });
            return;
        };
        span.covered = span.covered.max(end);
    }

    /// Replaces what is left of values cut short in `input`, deciding only
    /// what can be decided: before `hold`, where a tail that could still
    /// grow into an anchor starts, and with `eof` everything. `labels` are
    /// where the first pass put labels in `input`, in order; they are left
    /// as they are. `open` is a span a stream has already put a label out
    /// for. Returns the output, how many bytes of `input` it accounts for,
    /// and a span still open after them.
    fn scan(
        &self,
        input: &[u8],
        labels: &[Range<usize>],
        hold: usize,
        eof: bool,
        open: Option<Open>,
    ) -> (Vec<u8>, usize, Option<Open>) {
        let len = input.len();
        let mut stops = Stops::new(input, labels, self.stop_sets.len());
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
                Self::settle(
                    &mut stops,
                    &mut span,
                    &run.stops,
                    None,
                    open.from.min(len),
                    run.limit,
                    eof,
                );
            }
            spans.push(span);
        }
        if let Some(ac) = &self.anchors.matcher {
            for m in ac.find_overlapping_iter(input) {
                // A label is not a start of a value, even when a value
                // starts like one.
                let next = labels.partition_point(|l| l.end <= m.start());
                if labels.get(next).is_some_and(|l| l.start < m.end()) {
                    continue;
                }
                let end = &self.ends[m.pattern().as_usize()];
                let mut span = Span {
                    start: m.start(),
                    label: end.label,
                    open: false,
                    covered: m.end(),
                    runs: Vec::new(),
                };
                Self::settle(
                    &mut stops,
                    &mut span,
                    &self.stop_sets[end.stops],
                    Some(end.stops),
                    m.end(),
                    m.start() + end.cap,
                    eof,
                );
                insert(&mut spans, span);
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
            let keep = if span.runs.is_empty() {
                hold
            } else {
                // Undecided caps can back up to a character's start.
                hold.min(span.start.max(len.saturating_sub(3)))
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
                from: len - keep,
            };
            return (out, keep, Some(open));
        }
        let used = hold.max(last);
        out.extend_from_slice(&input[last..used]);
        (out, used, None)
    }
}

fn is_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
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
                patterns.push(pattern);
                replacements.push(replacement.clone());
            }
            for form in anchored_variants(value) {
                forms.push((form, labels.len() - 1));
            }
        }
        Self {
            whole: Patterns::new(&patterns, MatchKind::LeftmostLongest, true),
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
        self.fragments
            .scan(&whole, &labels, whole.len(), true, None)
            .0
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
    /// A span of the second pass whose label has gone out, running on into
    /// `scrubbed`.
    open: Option<Open>,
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
            // What an open span covers is replaced already.
            if let Some(open) = held.open.take() {
                out.drain(..open.covered.min(out.len()));
            }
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
        let hold = scrubber
            .whole
            .held_within(&held.scrubbed, fragments.anchors.max_pattern_len);
        let (out, used, open) =
            fragments.scan(&held.scrubbed, &held.labels, hold, false, held.open.take());
        held.open = open;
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
            if let Some(open) = held.open.take() {
                held.scrubbed.drain(..open.covered.min(held.scrubbed.len()));
            }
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
            .scan(&held.scrubbed, &held.labels, end, true, held.open)
            .0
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

/// A form of a value as the second pass looks for it.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Anchored {
    /// The start of the form that spells the value's first `anchor_len`
    /// bytes.
    anchor: Vec<u8>,
    /// How far a span from it may reach: the most a form of its kind could
    /// take for a value of this length.
    cap: usize,
    /// The value holds a stop byte, so nothing but the cap or a label ends
    /// a span (`STOPS`).
    unstoppable: bool,
}

/// The forms of `value` the second pass looks for. None when the value is
/// too short to be cut short. Everything but the anchors depends only on
/// the value's length and on one bit, whether it holds a stop byte, so a
/// span tells nothing more about the rest of the value.
fn anchored_variants(value: &str) -> Vec<Anchored> {
    let Some(len) = anchor_len(value) else {
        return Vec::new();
    };
    let raw = value.as_bytes();
    let unstoppable = raw.iter().any(|&b| has(&STOPS, b));
    let mut out: Vec<Anchored> = text_variants(value)
        .into_iter()
        .zip(text_variants(&value[..len]))
        .map(|((form, per_byte), (start, _))| {
            debug_assert!(form.starts_with(&start));
            Anchored {
                anchor: start,
                cap: per_byte * raw.len(),
                unstoppable,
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
                    unstoppable,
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
