//! The matching engine.
//!
//! Every rule is an anchored regular expression compiled to a lazy DFA plus a
//! validation function. The scanner walks the text from left to right. At each
//! position it asks every rule for "the match starting exactly here", takes the
//! longest answer (ties go to the rule listed first) and continues after it.
//!
//! A rule may look at most `max` bytes ahead, plus a bounded context on either
//! side (see `context`). When a rule runs out of input before it can decide, it answers
//! `More`, and the scanner stops there. Whole-text and streaming use therefore
//! make the same decisions in the same order: streaming only makes them later.
//!
//! A match can hide the start of another value: in `4047 0743 4074 5431 0251 8794`
//! the first four groups are a valid card number and so are the last four. So the
//! scanner also tries the positions inside a match, and reports what a value found there adds as a match of its own.
//!
//! Secrets longer than `max` are cut into consecutive matches, so that nothing
//! of them is left over although the buffer stays bounded.

use crate::checks;
use crate::context::{escape_ends, glue, glue_right, inside_escape, ssn_nearby, Glue};
use crate::context::{LOOK_BACK, SSN_BEFORE};
use crate::fold::{left_out_at, Edit, Folded};
use crate::lock::Lock;
use regex_automata::{
    hybrid::{
        dfa::{Cache, DFA},
        LazyStateID,
    },
    nfa::thompson,
    Anchored, Input,
};
use regex_syntax::hir::{Hir, HirKind, Look};
use std::borrow::Cow;

/// Text being scanned. `fin` says that no more text will follow it.
#[derive(Clone, Copy)]
pub struct Hay<'a> {
    pub text: &'a str,
    pub fin: bool,
    /// Where the text was folded.
    edits: &'a [Edit],
}

/// The text to scan, with its folded form if that is different.
pub struct Source<'a> {
    pub text: Cow<'a, str>,
    folded: Option<Folded>,
}

impl<'a> Source<'a> {
    pub fn new(text: &'a str) -> Self {
        Source { text: Cow::Borrowed(text), folded: Folded::new(text) }
    }

    pub fn push(&mut self, chunk: &str) {
        if let Some(f) = &mut self.folded {
            f.push(chunk, self.text.len());
        }
        self.text.to_mut().push_str(chunk);
        if self.folded.is_none() && Folded::new(chunk).is_some() {
            self.folded = Folded::new(&self.text);
        }
    }

    /// Drop what is no longer needed once everything before `state.pos` is
    /// decided: all but the context that rules look back at.
    pub fn forget(&mut self, state: &mut State) {
        let back = |t: &str| t.char_indices().rev().nth(LOOK_BACK - 1).map_or(0, |(i, _)| i);
        let n = match &self.folded {
            None => back(&self.text[..state.pos]),
            Some(f) => match back(&f.text[..f.at(state.pos)]) {
                0 => 0,
                i => f.origin(i),
            },
        };
        self.text.to_mut().drain(..n);
        if self.folded.as_mut().is_some_and(|f| f.drain(n)) {
            self.folded = None;
        }
        state.rebase(n);
    }
}

/// What a rule says about one start position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    No,
    More,
    /// End offset of the match.
    Yes(usize),
    /// As `Yes`, but the value goes on beyond the rule's maximum length.
    Cut(usize),
}

struct Candidate<'a> {
    hay: Hay<'a>,
    start: usize,
    end: usize,
    /// The rule ran out of its maximum length, not out of matching text.
    capped: bool,
    /// Where the last SSN ended: a list of them needs only one heading.
    last_ssn: Option<usize>,
}

type Left = fn(&str, usize, Glue) -> bool;
type Validate = fn(&Candidate) -> Answer;
/// Given the text, a position and the maximum length.
type Continue = fn(Hay, usize, usize) -> Answer;

struct Rule {
    kind: usize,
    dfa: DFA,
    max: usize,
    /// Can a match start here, judging by the text before it?
    left: Left,
    validate: Validate,
    /// One of these bytes occurs in every match.
    needs: Option<(u8, u8)>,
    /// After a failed attempt, do not try again before the point where it
    /// stopped. Keeps hostile near-JWT input cheap.
    skip_failed_run: bool,
    /// Finds the next piece of a value that was cut.
    more: Option<Continue>,
}

pub struct CustomRule {
    pub kind: String,
    pub pattern: String,
    pub max_len: usize,
}

pub struct Options {
    /// Built-in kinds to enable.
    pub kinds: Vec<String>,
    pub custom: Vec<CustomRule>,
    pub rfc_check_digit: bool,
    /// Report SSNs only near a word such as `ssn`.
    pub ssn_context: bool,
    /// Also match text that looks like a vault token, as kind `LITERAL`.
    pub literals: bool,
}

pub const LITERAL: &str = "LITERAL";

/// Built-in kinds, in priority order.
pub const KINDS: [&str; 17] = [
    "PRIVATE_KEY",
    "JWT",
    "GITHUB_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "EMAIL",
    "IBAN",
    "CARD",
    "CPF",
    "CNPJ",
    "CURP",
    "RFC",
    "NIT",
    "SSN",
    "PHONE",
    "IPV4",
    "IPV6",
    LITERAL,
];

/// Kinds that are found in spite of typographic hyphens and spaces.
const FOLDING: [&str; 9] = ["IBAN", "CARD", "CPF", "CNPJ", "CURP", "RFC", "NIT", "SSN", "PHONE"];

/// How much of the end of a match is searched for the start of another value.
/// All matches of digits are shorter, and so is the last label of a host name.
const OVERLAP: usize = 64;

/// The largest `max_len` a custom rule may ask for.
pub const MAX_CUSTOM_LEN: usize = 65_536;

pub struct Engine {
    rules: Vec<Rule>,
    names: Vec<String>,
    /// For each first byte, the rules that can start with it.
    dispatch: [u64; 256],
    /// Rules allowed to start anywhere in an alphanumeric word.
    inside_word: u64,
    /// Rules whose matches must not swallow the start of another value.
    yielding: u64,
    /// Rules that may start inside an escape sequence.
    custom: u64,
    /// Rules for values made of digits, which also look at the folded text. Where
    /// nothing was folded nearby, they must answer the same for both texts.
    folding: u64,
    /// Rules whose matches are searched for the start of another value.
    overlapping: u64,
    caches: Lock<Vec<Vec<Cache>>>,
}

/// Scanner position, kept between chunks of a stream.
#[derive(Clone)]
pub struct State {
    /// Everything before it is decided.
    pub pos: usize,
    /// The next position to try. Before `pos` when inside the last match.
    at: usize,
    skip: Vec<usize>,
    /// The rule whose value was cut at `pos` and may go on.
    cut: Option<usize>,
    last_ssn: Option<usize>,
    /// Where the last match ended.
    last_end: Option<usize>,
}

impl State {
    /// Behave as if a word such as `ssn` stood right before the text.
    pub fn expect_ssn(&mut self) {
        self.last_ssn = Some(0);
    }

    /// Forget the first `n` bytes of the buffer.
    fn rebase(&mut self, n: usize) {
        self.pos -= n;
        self.at -= n;
        for s in &mut self.skip {
            *s = s.saturating_sub(n);
        }
        // Once out of the buffer it is out of reach as well.
        self.last_ssn = self.last_ssn.and_then(|e| e.checked_sub(n));
        self.last_end = self.last_end.and_then(|e| e.checked_sub(n));
    }
}

/// The best answer so far for one position.
#[derive(Default)]
struct Best {
    /// Some rule needs more text, so nothing can be decided yet.
    more: bool,
    /// Rule, end, and whether the value was cut.
    found: Option<(usize, usize, bool)>,
}

impl Best {
    /// The longest match wins, then the rule listed first.
    fn offer(&mut self, i: usize, end: usize, cut: bool) {
        if self.found.is_none_or(|(j, e, _)| end > e || end == e && i < j) {
            self.found = Some((i, end, cut));
        }
    }
}

// ---------------------------------------------------------------- context

fn left_any(_: &str, _: usize, _: Glue) -> bool {
    true
}

/// For values made of letters and digits, which could be a piece of a longer
/// code: only a label may touch them.
fn left_label(_: &str, _: usize, g: Glue) -> bool {
    matches!(g, Glue::Free | Glue::Label(_))
}

/// As `left_label`, but one letter is not a label: a personal RFC with a wrong
/// check digit contains a company RFC that may be right by chance.
fn left_rfc(t: &str, s: usize, g: Glue) -> bool {
    g != Glue::Label(1) && left_label(t, s, g)
}

fn left_email(t: &str, s: usize, g: Glue) -> bool {
    g == Glue::Free
        && !t[..s]
            .chars()
            .next_back()
            .is_some_and(|c| c == '_' || !c.is_ascii() && c.is_alphanumeric())
}

/// Is `s` right after a digit and one of `seps`?
fn after_number(t: &str, s: usize, seps: &[u8]) -> bool {
    matches!(t.as_bytes()[..s], [.., d, sep] if d.is_ascii_digit() && seps.contains(&sep))
}

/// For digits with a checksum: any letter may touch them, but they must not be
/// the fraction of a decimal number.
fn left_number(t: &str, s: usize, g: Glue) -> bool {
    g != Glue::Digit && !after_number(t, s, b".")
}

/// For formats without a strong checksum: not a later part of a longer number
/// such as `2024-123-45-6789` either.
fn left_strict(t: &str, s: usize, g: Glue) -> bool {
    match t.as_bytes()[s] {
        b'(' => true,
        b'+' | b'%' => g != Glue::Digit,
        // One letter is more often part of a code, or the `v` of a version.
        _ => {
            !matches!(g, Glue::Digit | Glue::Letter | Glue::Label(1))
                && !after_number(t, s, b".-/+")
        }
    }
}

fn left_ipv4(t: &str, s: usize, g: Glue) -> bool {
    !matches!(g, Glue::Digit | Glue::Letter | Glue::Label(1)) && !after_number(t, s, b".")
}

fn left_ipv6(t: &str, s: usize, g: Glue) -> bool {
    let b = t.as_bytes();
    if s > 0 && b[s - 1] == b':' {
        // `ip:2001:db8::1`: fine if what precedes the colon is not a group.
        let word =
            b[..s - 1].iter().rev().take(33).take_while(|c| c.is_ascii_alphanumeric()).count();
        let word = &b[s - 1 - word..s - 1];
        let group = word.len() <= 4 && word.iter().all(u8::is_ascii_hexdigit);
        return !group || word.is_empty() && !(s > 1 && b[s - 2] == b':');
    }
    // `cade::f2` in `decade::f2()` is code, so letters may only touch a digit.
    g == Glue::Free || b[s].is_ascii_digit() && matches!(g, Glue::Label(_))
}

/// Which letters may follow a match directly.
#[derive(Clone, Copy, PartialEq, Eq)]
enum After {
    AnyLetter,
    Label,
}

/// Accept a match ending at `end` unless the text goes on in a way that makes
/// it part of something longer: a digit, letters that `after` forbids, or one
/// of `seps` followed by a digit.
fn right(c: &Candidate, end: usize, after: After, seps: &[u8]) -> Answer {
    let b = c.hay.text.as_bytes();
    match glue_right(b, end, c.hay.fin) {
        // With any letter allowed, one character decides.
        None if after == After::AnyLetter && end < b.len() => Answer::Yes(end),
        None => Answer::More,
        // An invisible character between them separates two values.
        Some(Glue::Digit | Glue::Letter) if left_out_at(c.hay.edits, end) => Answer::Yes(end),
        Some(Glue::Digit) => Answer::No,
        Some(Glue::Letter) if after == After::Label => Answer::No,
        Some(_) => match (b.get(end), b.get(end + 1)) {
            (Some(sep), None) if seps.contains(sep) && !c.hay.fin => Answer::More,
            (Some(sep), Some(d)) if seps.contains(sep) && d.is_ascii_digit() => Answer::No,
            _ => Answer::Yes(end),
        },
    }
}

// ------------------------------------------------------------- validation

impl Candidate<'_> {
    fn text(&self) -> &str {
        &self.hay.text[self.start..self.end]
    }
    fn digits(&self) -> Vec<u8> {
        self.text().bytes().filter(u8::is_ascii_digit).collect()
    }
    fn alnums(&self) -> Vec<u8> {
        self.text().bytes().filter(u8::is_ascii_alphanumeric).collect()
    }
    fn when(&self, ok: bool, after: After, seps: &[u8]) -> Answer {
        if ok {
            right(self, self.end, after, seps)
        } else {
            Answer::No
        }
    }
    /// As `when`. A value with separators that are not one of the `usual` sets
    /// for its kind must also not be a part of something longer, such as the
    /// `28-102030-123456` of a timestamp.
    fn when_grouped(&self, ok: bool, after: After, usual: &[&str]) -> Answer {
        let found: String = self.text().chars().filter(|ch| " .-/".contains(*ch)).collect();
        if usual.contains(&found.as_str()) {
            return self.when(ok, after, b"");
        }
        let alone = match self.hay.text.as_bytes()[..self.start] {
            [.., before, sep] => !(before.is_ascii_alphanumeric() && b".-/".contains(&sep)),
            _ => true,
        };
        self.when(ok && alone, after, b".-/")
    }
    fn cut_if_capped(&self) -> Answer {
        if self.capped {
            Answer::Cut(self.end)
        } else {
            Answer::Yes(self.end)
        }
    }
}

fn v_always(c: &Candidate) -> Answer {
    Answer::Yes(c.end)
}

fn v_label(c: &Candidate) -> Answer {
    right(c, c.end, After::Label, b"")
}

fn v_github(c: &Candidate) -> Answer {
    c.cut_if_capped()
}

fn v_jwt(c: &Candidate) -> Answer {
    let mut parts = c.text().split('.');
    let header = parts.next().unwrap_or_default();
    let has_payload = parts.any(|p| !p.is_empty());
    let ok = (has_payload || c.capped)
        && checks::base64url(header.as_bytes())
            .is_some_and(|json| memchr::memmem::find(&json, b"\"alg\"").is_some());
    if ok {
        c.cut_if_capped()
    } else {
        Answer::No
    }
}

/// The rest of a cut JWT or GitHub token: the run of characters it can have.
fn more_token(hay: Hay, s: usize, max: usize) -> Answer {
    let b = hay.text.as_bytes();
    let run = b[s..]
        .iter()
        .take(max)
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        .count();
    match run {
        _ if run == max => Answer::Cut(s + run),
        _ if s + run == b.len() && !hay.fin => Answer::More,
        0 => Answer::No,
        _ => Answer::Yes(s + run),
    }
}

/// A run this long is taken for a line of key material.
const KEY_LINE: usize = 24;
/// A shorter run, as in keys wrapped at 16 columns, only keeps the search for
/// the END line going.
const KEY_PIECE: usize = 14;
/// What may stand between lines: quotes, commas, log prefixes, PEM headers.
const KEY_GAP: usize = 300;

fn key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')
}

/// `c.end` is the end of the BEGIN line.
fn v_private_key(c: &Candidate) -> Answer {
    key_body(c.hay, c.end, c.start + SPEC_KEY_MAX)
}

fn more_private_key(hay: Hay, s: usize, max: usize) -> Answer {
    key_body(hay, s, s + max)
}

/// Find the end of a private key whose body starts at `from`: after its END
/// line, or after the last line of key material if there is none before `cap`.
fn key_body(hay: Hay, from: usize, cap: usize) -> Answer {
    let b = hay.text.as_bytes();
    let limit = cap.min(b.len());
    let capped = cap < b.len();
    let mut key_end = None;
    let (mut quiet_from, mut i) = (from, from);
    while i < limit && i - quiet_from <= KEY_GAP {
        if b[i] == b'-' && b[i..limit].starts_with(b"-----") {
            // The text up to the next five hyphens, if this is a marker line
            let line = &b[i + 5..limit.min(i + 85)];
            let name = &line[..memchr::memmem::find(line, b"-----").unwrap_or(line.len())];
            if name.len() == line.len() && line.len() < 80 {
                // Cut short: the end of a chunk, of the window, or of the text
                if !capped && !hay.fin {
                    return Answer::More;
                }
                if capped {
                    break;
                }
            } else if name.starts_with(b"END") && name.ends_with(b"KEY") {
                return Answer::Yes(i + 5 + name.len() + 5);
            }
            if name.starts_with(b"BEGIN") {
                return key_tail(b, key_end, limit);
            }
        }
        let run = b[i..limit].iter().take_while(|c| key_char(**c)).count();
        if run >= KEY_PIECE {
            if run >= KEY_LINE && i - key_end.unwrap_or(from) <= KEY_GAP {
                key_end = Some(i + run);
            }
            quiet_from = i + run;
        }
        i += run.max(1);
    }
    if i - quiet_from > KEY_GAP {
        return key_tail(b, key_end, limit);
    }
    if capped {
        return key_end.map_or(Answer::No, Answer::Cut);
    }
    if !hay.fin {
        return Answer::More;
    }
    key_tail(b, key_end, limit)
}

/// Take in a short last line, which ends in padding or a line end.
fn key_tail(b: &[u8], key_end: Option<usize>, limit: usize) -> Answer {
    let Some(end) = key_end else {
        return Answer::No;
    };
    let gap = b[end..limit].iter().take(8).take_while(|c| !key_char(**c) && **c != b'-').count();
    let line = end + gap;
    let run = b[line..limit].iter().take_while(|c| key_char(**c)).count();
    let new_line = b[end..line].iter().any(|c| matches!(c, b'\n' | b'"' | b'\'' | b'\\' | b'%'));
    let closed =
        b.get(line + run).is_none_or(|c| matches!(c, b'\r' | b'\n' | b'"' | b'\'' | b'\\' | b'%'));
    if run > 0 && (b[line + run - 1] == b'=' || new_line && closed) {
        return Answer::Yes(line + run);
    }
    Answer::Yes(end)
}

fn v_iban(c: &Candidate) -> Answer {
    let t = c.text().as_bytes();
    let country = [t[0].to_ascii_uppercase(), t[1].to_ascii_uppercase()];
    let Some(want) = checks::iban_len(country) else {
        return Answer::No;
    };
    // The expression runs on into following words, so stop at the length
    // that the country prescribes. Separators may stand between groups of four.
    let mut iban = Vec::with_capacity(want);
    let mut end = c.start;
    for &b in t {
        if iban.len() == want {
            break;
        }
        if b.is_ascii_alphanumeric() {
            iban.push(b.to_ascii_uppercase());
        } else if iban.len() % 4 != 0 {
            return Answer::No;
        }
        end += 1;
    }
    let ok = iban.len() == want && checks::iban_mod97(&iban);
    let spaces = " ".repeat((want - 1) / 4);
    Candidate { end, ..*c }.when_grouped(ok, After::Label, &["", &spaces])
}

fn v_card(c: &Candidate) -> Answer {
    let d = c.digits();
    let ok = checks::card_prefix(&d) && checks::luhn(&d);
    c.when_grouped(ok, After::AnyLetter, &["", "   ", "---"])
}

/// Card digits in unusual groups, whose last one could start another number.
fn v_card_long(c: &Candidate) -> Answer {
    let d = c.digits();
    c.when(checks::card_prefix(&d) && checks::luhn(&d), After::AnyLetter, b".-/")
}

fn v_cpf(c: &Candidate) -> Answer {
    // `192.168.100.10` has the same groups.
    let address = c.text().parse::<std::net::Ipv4Addr>().is_ok();
    let ok = !address && checks::cpf(&c.digits());
    c.when_grouped(ok, After::AnyLetter, &["", "-", "..-", "   "])
}

fn v_cnpj(c: &Candidate) -> Answer {
    let t = c.text();
    // Without punctuation or letters of its own it is digits like any other;
    // without punctuation but with letters it could be a piece of a code.
    let plain = !t.contains(['.', '/']);
    let code = plain && t.bytes().any(|b| b.is_ascii_alphabetic());
    if code && glue(c.hay.text.as_bytes(), c.start) == Glue::Letter {
        return Answer::No;
    }
    let chars = c.alnums();
    // `TO THE NEW YORK 10` is not a number, and `20261228-102030` is a time.
    let words = t.contains(' ') && chars[..12].iter().all(u8::is_ascii_alphabetic);
    let time = t.len() == 15 && !t.contains('/') && checks::yyyymmdd(&t.as_bytes()[..8]);
    if words || time {
        return Answer::No;
    }
    let after = if code { After::Label } else { After::AnyLetter };
    c.when_grouped(checks::cnpj(&chars), after, &["", "-", "/-", "../-"])
}

fn v_curp(c: &Candidate) -> Answer {
    c.when(checks::curp(&c.alnums()), After::Label, b"")
}

fn rfc(c: &Candidate, check_digit: bool) -> Answer {
    let chars: Vec<char> = c.text().chars().filter(|ch| !matches!(ch, '-' | ' ' | '.')).collect();
    c.when(checks::rfc(&chars, check_digit), After::Label, b"")
}

fn v_rfc(c: &Candidate) -> Answer {
    rfc(c, true)
}

fn v_rfc_lenient(c: &Candidate) -> Answer {
    rfc(c, false)
}

fn v_nit(c: &Candidate) -> Answer {
    c.when(checks::nit(&c.digits()), After::Label, b".-/")
}

fn v_ssn_anywhere(c: &Candidate) -> Answer {
    c.when(checks::ssn(&c.digits()), After::Label, b".-/")
}

fn v_ssn(c: &Candidate) -> Answer {
    let answer = v_ssn_anywhere(c);
    if !matches!(answer, Answer::Yes(_)) || c.last_ssn.is_some_and(|e| c.start <= e + SSN_BEFORE) {
        return answer;
    }
    match ssn_nearby(c.hay.text.as_bytes(), c.start, c.end, c.hay.fin) {
        Some(true) => answer,
        Some(false) => Answer::No,
        None => Answer::More,
    }
}

fn v_strict(c: &Candidate) -> Answer {
    right(c, c.end, After::Label, b".-/")
}

/// International number: `+` and 8 to 15 digits. The expression runs on into
/// following digit groups, so cut it back to the last group that fits and is
/// not the start of something else, such as `111.444.777-35`.
fn v_phone_intl(c: &Candidate) -> Answer {
    let t = c.text().as_bytes();
    let first = if t[0] == b'%' { 3 } else { 1 };
    let nanp = t[first] == b'1';
    let mut ends = Vec::new();
    let mut n = 0;
    for (i, b) in t.iter().enumerate().skip(first) {
        if !b.is_ascii_digit() {
            continue;
        }
        n += 1;
        let group_ends = t.get(i + 1).is_none_or(|b| !b.is_ascii_digit());
        if group_ends && if nanp { n == 11 } else { (8..=15).contains(&n) } {
            ends.push(c.start + i + 1);
            // `+442079460958 12 items`: a number written without separators
            // ends where its digits do.
            if n == i + 1 - first {
                break;
            }
        }
    }
    let answers = ends.iter().rev().map(|&end| right(c, end, After::Label, b".-/"));
    answers.into_iter().find(|a| *a != Answer::No).unwrap_or(Answer::No)
}

fn v_ipv4(c: &Candidate) -> Answer {
    right(c, c.end, After::Label, b".")
}

fn v_ipv6(c: &Candidate) -> Answer {
    let mut t = c.text();
    // `fe80::1: unreachable`
    if t.ends_with(':') && !t.ends_with("::") {
        t = &t[..t.len() - 1];
    }
    let groups: Vec<&str> = t.split(':').filter(|g| !g.is_empty()).collect();
    // Eight two-digit groups are an EUI-64 or a fingerprint, and words such
    // as `add::face` are code, not addresses.
    let ok = t.parse::<std::net::Ipv6Addr>().is_ok()
        && !(groups.len() == 8 && groups.iter().all(|g| g.len() == 2))
        && (groups.len() >= 4 || t.bytes().any(|b| b.is_ascii_digit()));
    if ok {
        right(c, c.start + t.len(), After::Label, b".")
    } else {
        Answer::No
    }
}

// ------------------------------------------------------------------ rules

struct Spec {
    kind: &'static str,
    pattern: &'static str,
    max: usize,
    left: Left,
    validate: Validate,
}

const fn spec(
    kind: &'static str,
    pattern: &'static str,
    max: usize,
    left: Left,
    validate: Validate,
) -> Spec {
    Spec { kind, pattern, max, left, validate }
}

const LITERAL_PATTERN: &str = r"\[[A-Z][A-Z0-9_]{0,31}#[a-z2-7]{16}\]";
const SPEC_KEY_MAX: usize = 32_768;

/// A non-ASCII character as JSON or a repr escapes it: `\u00ed`, `\xc3`.
macro_rules! escaped {
    () => {
        concat!(
            r"\\{1,2}(?:x[89A-Fa-f][0-9A-Fa-f]|u(?:00[89A-Fa-f][0-9A-Fa-f]",
            r"|0[1-9A-Fa-f][0-9A-Fa-f]{2}|[1-9A-Fa-f][0-9A-Fa-f]{3}))"
        )
    };
}

/// A character that can start or end a label of a host name.
macro_rules! host_char {
    () => {
        concat!(r"(?:[\p{L}\p{N}\p{M}_]|", escaped!(), ")")
    };
}

#[rustfmt::skip]
const SPECS: &[Spec] = &[
    // Only the BEGIN line; `v_private_key` finds the end.
    spec("PRIVATE_KEY",
        r"-----BEGIN(?: |%20|\+)(?:[A-Z0-9]+(?: |%20|\+)){0,3}PRIVATE(?: |%20|\+)KEY-----",
        SPEC_KEY_MAX, left_any, v_private_key),
    // Signed or not, encrypted (five parts), or without its last part
    spec("JWT", concat!(
        r"eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        r"|\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*|\.[A-Za-z0-9_-]+)?",
    ), 16_384, left_any, v_jwt),
    spec("GITHUB_TOKEN", concat!(
        r"ghs_[0-9]+_eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*",
        r"|ghs_[0-9]+_eyJ[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]*)?",
        r"|gh[pousr]_[A-Za-z0-9]{36,}",
        r"|github_pat_[A-Za-z0-9_]{36,}",
    ), 16_384, left_any, v_github),
    spec("AWS_ACCESS_KEY_ID", r"(?:AKIA|ASIA)[A-Z0-9]{16}", 20, left_any, v_label),
    spec("EMAIL", concat!(
        r"(?:[\p{L}\p{N}_+]|", escaped!(), r")(?:[\p{L}\p{N}\p{M}_+%'&!#$*^~-]|", escaped!(), ")*",
        r"(?:\.(?:[\p{L}\p{N}\p{M}_+%'&!#$*^~-]|", escaped!(), ")+)*(?:@|%40)",
        "(?:", host_char!(), "(?:(?:", host_char!(), "|-)*", host_char!(), r")?\.)+",
        r"(?:xn--[A-Za-z0-9-]*[A-Za-z0-9]|(?:\p{L}|", escaped!(), r")(?:[\p{L}\p{N}\p{M}]|", escaped!(), ")+)",
    ), 512, left_email, v_always),
    spec("IBAN", r"[A-Za-z]{2}[0-9]{2}(?:[ .-]?[A-Za-z0-9]){11,29}", 64, left_label, v_iban),
    spec("CARD", r"[0-9]{13,19}", 19, left_number, v_card),
    spec("CARD", r"[0-9]{4}(?:[ .-]?[0-9]{4}){3}", 19, left_number, v_card),
    spec("CARD", concat!(
        r"[0-9]{4}(?:[ .-]?[0-9]{4}){3}[ .-]?[0-9]{3}",
        r"|[0-9]{4}[ .-]?[0-9]{6}[ .-]?[0-9]{4,5}",
    ), 23, left_number, v_card_long),
    spec("CPF", r"[0-9]{3}[ .-]?[0-9]{3}[ .-]?[0-9]{3}[ .-]?[0-9]{2}", 14, left_number, v_cpf),
    spec("CNPJ",
        r"[0-9A-Z]{2}[ .-]?[0-9A-Z]{3}[ .-]?[0-9A-Z]{3}[ ./-]?[0-9A-Z]{4}[ .-]?[0-9]{2}",
        18, left_number, v_cnpj),
    spec("CURP", r"[A-Z]{4}[ .-]?[0-9]{6}[ .-]?[HMX][A-Z]{5}[ .-]?[0-9A-Z][0-9]",
        21, left_label, v_curp),
    spec("RFC", r"[A-ZÑ&]{3,4}[ .-]?[0-9]{6}[ .-]?[0-9A-Z]{2}[0-9A]", 24, left_rfc, v_rfc),
    // No mixed separators here: with one check digit, one in ten numbers would match.
    spec("NIT", r"[0-9]{1,3}(?:\.[0-9]{3}){2,3}-[0-9]|[0-9]{8,10}-[0-9]",
        17, left_strict, v_nit),
    spec("SSN", r"[0-9]{3}-[0-9]{2}-[0-9]{4}", 11, left_strict, v_ssn),
    spec("PHONE", concat!(
        r"(?:\+|%2[Bb])[1-9][0-9]{0,14}(?:[ .-]?\([0-9]{1,4}\))?",
        r"(?:[ .-][0-9][ .-][0-9]{2,14})?(?:[ .-]?[0-9]{2,14})*",
    ), 40, left_strict, v_phone_intl),
    spec("PHONE", concat!(
        r"(?:1[ .-])?(?:\([2-9][0-9]{2}\) ?[2-9][0-9]{2}[ .-][0-9]{4}",
        r"|[2-9][0-9]{2}-[2-9][0-9]{2}-[0-9]{4}|[2-9][0-9]{2}\.[2-9][0-9]{2}\.[0-9]{4})",
        r"|\([1-9][0-9]\) ?(?:9[0-9]{4}|[2-5][0-9]{3})[- ][0-9]{4}",
    ), 20, left_strict, v_strict),
    spec("IPV4", concat!(
        r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}",
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])",
    ), 15, left_ipv4, v_ipv4),
    spec("IPV6",
        r"[0-9A-Fa-f]{0,4}:(?:[0-9A-Fa-f:]*:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f:]*)",
        46, left_ipv6, v_ipv6),
    spec(LITERAL, LITERAL_PATTERN, 51, left_any, v_always),
];

/// The longest match, in UTF-8 bytes, that a built-in kind can produce.
pub fn max_len(kind: &str) -> Option<usize> {
    let of_kind = SPECS.iter().filter(|s| s.kind == kind);
    of_kind.map(|s| s.max).max()
}

/// Lazy DFAs cannot evaluate Unicode word boundaries, so `\b` means the ASCII
/// word boundary in custom patterns.
fn ascii_boundaries(hir: Hir) -> Hir {
    match hir.into_kind() {
        HirKind::Empty => Hir::empty(),
        HirKind::Literal(l) => Hir::literal(l.0),
        HirKind::Class(c) => Hir::class(c),
        HirKind::Look(look) => Hir::look(match look {
            Look::WordUnicode => Look::WordAscii,
            Look::WordUnicodeNegate => Look::WordAsciiNegate,
            Look::WordStartUnicode => Look::WordStartAscii,
            Look::WordEndUnicode => Look::WordEndAscii,
            Look::WordStartHalfUnicode => Look::WordStartHalfAscii,
            Look::WordEndHalfUnicode => Look::WordEndHalfAscii,
            other => other,
        }),
        HirKind::Repetition(mut r) => {
            r.sub = Box::new(ascii_boundaries(*r.sub));
            Hir::repetition(r)
        }
        HirKind::Capture(mut c) => {
            c.sub = Box::new(ascii_boundaries(*c.sub));
            Hir::capture(c)
        }
        HirKind::Concat(v) => Hir::concat(v.into_iter().map(ascii_boundaries).collect()),
        HirKind::Alternation(v) => Hir::alternation(v.into_iter().map(ascii_boundaries).collect()),
    }
}

fn compile(pattern: &str) -> Result<DFA, String> {
    let hir = regex_syntax::parse(pattern).map_err(|e| e.to_string())?;
    if hir.properties().minimum_len().is_none_or(|n| n == 0) {
        return Err("the pattern can match the empty string, or can never match".into());
    }
    let nfa = thompson::Compiler::new()
        .configure(thompson::Config::new().nfa_size_limit(Some(10 << 20)))
        .build_from_hir(&ascii_boundaries(hir))
        .map_err(|e| e.to_string())?;
    DFA::builder().build_from_nfa(nfa).map_err(|e| e.to_string())
}

pub fn valid_kind(name: &str) -> bool {
    name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

impl Engine {
    pub fn new(opts: &Options) -> Result<Self, String> {
        for k in &opts.kinds {
            if k == LITERAL || !KINDS.contains(&k.as_str()) {
                return Err(format!("unknown detector {k:?}"));
            }
        }
        let mut names: Vec<String> = KINDS.iter().map(ToString::to_string).collect();
        let mut rules = Vec::new();
        // Vault token look-alikes come first, then custom rules, then built-ins.
        if opts.literals {
            rules.push(Rule::builtin(SPECS.last().expect("not empty"), opts)?);
        }
        let mut custom = 0u64;
        for c in &opts.custom {
            if !valid_kind(&c.kind) {
                return Err(format!(
                    "custom detector name {:?} must match [A-Z][A-Z0-9_]{{0,31}}",
                    c.kind
                ));
            }
            if KINDS.contains(&c.kind.as_str()) {
                return Err(format!("{:?} is the name of a built-in detector", c.kind));
            }
            if c.max_len == 0 || c.max_len > MAX_CUSTOM_LEN {
                return Err(format!(
                    "max_len of {:?} must be between 1 and {MAX_CUSTOM_LEN}",
                    c.kind
                ));
            }
            let kind = names.iter().position(|n| *n == c.kind).unwrap_or_else(|| {
                names.push(c.kind.clone());
                names.len() - 1
            });
            if rules.len() < 64 {
                custom |= 1 << rules.len();
            }
            rules.push(Rule {
                kind,
                dfa: compile(&c.pattern)
                    .map_err(|e| format!("custom detector {:?}: {e}", c.kind))?,
                max: c.max_len,
                left: left_any,
                validate: v_always,
                needs: None,
                skip_failed_run: false,
                more: None,
            });
        }
        for s in SPECS {
            if opts.kinds.iter().any(|k| k == s.kind) {
                rules.push(Rule::builtin(s, opts)?);
            }
        }
        if rules.len() > 64 {
            return Err(format!("too many detectors: {} rules, the limit is 64", rules.len()));
        }

        let mask = |f: fn(&str) -> bool| {
            (rules.iter().enumerate())
                .filter(|(_, r)| f(&names[r.kind]))
                .fold(0u64, |m, (i, _)| m | 1 << i)
        };
        let anywhere = |k: &str| matches!(k, "JWT" | "GITHUB_TOKEN" | "AWS_ACCESS_KEY_ID");
        let inside_word = custom | mask(anywhere);
        let yielding = mask(|k| k == "PHONE");
        let folding = mask(|k| FOLDING.contains(&k));
        let overlapping =
            folding | mask(|k| ["AWS_ACCESS_KEY_ID", "EMAIL", "IPV4", "IPV6"].contains(&k));

        let mut engine = Engine {
            rules,
            names,
            dispatch: [0; 256],
            inside_word,
            yielding,
            custom,
            folding,
            overlapping,
            caches: Lock::new(Vec::new()),
        };
        engine.build_dispatch()?;
        Ok(engine)
    }

    /// Find which bytes each rule can start with, by trying them all after
    /// every class of preceding byte that an assertion can distinguish.
    fn build_dispatch(&mut self) -> Result<(), String> {
        let mut caches = self.new_caches();
        for (i, rule) in self.rules.iter().enumerate() {
            for prev in [None, Some(b'a'), Some(b' '), Some(b'\n'), Some(b'\r'), Some(0x80)] {
                let hay: Vec<u8> = prev.into_iter().collect();
                let start = rule.start(&mut caches[i], &hay, hay.len())?;
                for b in 0..=255u8 {
                    let next =
                        rule.dfa.next_state(&mut caches[i], start, b).map_err(|e| e.to_string())?;
                    if !next.is_dead() {
                        self.dispatch[usize::from(b)] |= 1 << i;
                    }
                }
            }
        }
        self.caches = Lock::new(vec![caches]);
        Ok(())
    }

    fn new_caches(&self) -> Vec<Cache> {
        self.rules.iter().map(|r| r.dfa.create_cache()).collect()
    }

    pub fn state(&self) -> State {
        State {
            pos: 0,
            at: 0,
            skip: vec![0; self.rules.len()],
            cut: None,
            last_ssn: None,
            last_end: None,
        }
    }

    pub fn name(&self, kind: usize) -> &str {
        &self.names[kind]
    }

    /// The longest possible match in bytes, over the enabled rules.
    pub fn max_match(&self) -> usize {
        self.rules.iter().map(|r| r.max).max().unwrap_or(0)
    }

    /// Scan from `state.pos`, calling `found(kind, start, end)` for each match.
    /// On return everything before `state.pos` is decided for good.
    pub fn scan(
        &self,
        source: &Source,
        fin: bool,
        state: &mut State,
        mut found: impl FnMut(usize, usize, usize),
    ) {
        let pooled = self.caches.lock().pop();
        let mut caches = pooled.unwrap_or_else(|| self.new_caches());
        self.scan_with(source, fin, state, &mut caches, &mut found);
        self.caches.lock().push(caches);
    }

    fn scan_with(
        &self,
        source: &Source,
        fin: bool,
        state: &mut State,
        caches: &mut [Cache],
        found: &mut impl FnMut(usize, usize, usize),
    ) {
        let hay = Hay { text: &source.text, fin, edits: &[] };
        // Next occurrence of each rule's required byte, valid while >= at.
        let mut next_need = vec![0usize; self.rules.len()];
        while state.at < hay.text.len() {
            let s = state.at;
            if let Some(i) = state.cut {
                let rule = &self.rules[i];
                let answer = rule.more.map_or(Answer::No, |more| more(hay, s, rule.max));
                if answer == Answer::More {
                    return;
                }
                state.cut = matches!(answer, Answer::Cut(_)).then_some(i);
                if let Answer::Yes(end) | Answer::Cut(end) = answer {
                    found(rule.kind, s, end);
                    (state.pos, state.at) = (end, end);
                    continue;
                }
            }

            let mut best = Best::default();
            // The rest of a match is left to the built-in rules.
            let mask = if s < state.pos { !self.custom } else { u64::MAX };
            self.try_rules(hay, s, mask, state, caches, &mut next_need, &mut best);
            if let Some((f, at)) = source.folded.as_ref().and_then(|f| Some((f, f.start(s)?))) {
                let hay = Hay { text: &f.text, fin, edits: &f.edits };
                let mut there = State {
                    last_ssn: state.last_ssn.map(|e| f.at(e)),
                    last_end: state.last_end.map(|e| f.at(e)),
                    ..self.state()
                };
                let mut other = Best { more: best.more, found: None };
                let mask = mask & self.folding;
                self.try_rules(hay, at, mask, &mut there, caches, &mut next_need, &mut other);
                best.more = other.more;
                if let Some((i, end, cut)) = other.found {
                    best.offer(i, f.end(end), cut);
                }
            }
            if best.more {
                return;
            }
            state.at = s + 1;
            if let Some((i, end, cut)) = best.found.filter(|(_, end, _)| *end > state.pos) {
                let kind = self.rules[i].kind;
                found(kind, s.max(state.pos), end);
                state.cut = cut.then_some(i);
                if self.names[kind] == "SSN" {
                    state.last_ssn = Some(end);
                }
                state.last_end = Some(end);
                state.pos = end;
                let inside = if self.overlapping >> i & 1 == 1 { OVERLAP } else { 0 };
                state.at = state.at.max(end.saturating_sub(inside));
            }
            while !hay.text.is_char_boundary(state.at) {
                state.at += 1;
            }
            state.pos = state.pos.max(state.at);
        }
    }

    /// Ask the rules in `mask` for a match starting at `s`.
    #[allow(clippy::too_many_arguments)]
    fn try_rules(
        &self,
        hay: Hay,
        s: usize,
        mask: u64,
        state: &mut State,
        caches: &mut [Cache],
        next_need: &mut [usize],
        best: &mut Best,
    ) {
        let bytes = hay.text.as_bytes();
        let mut todo = self.dispatch[usize::from(bytes[s])] & mask;
        let in_word = s > 0 && bytes[s - 1].is_ascii_alphanumeric() && !left_out_at(hay.edits, s);
        if in_word
            && (bytes[s - 1].is_ascii_digit() || bytes[s].is_ascii_lowercase())
            && bytes[s].is_ascii_alphanumeric()
            && !escape_ends(bytes, s)
        {
            todo &= self.inside_word;
        }
        if todo & !self.custom != 0 && inside_escape(bytes, s) {
            todo &= self.custom;
        }
        let touching = if in_word && todo != 0 { glue(bytes, s) } else { Glue::Free };
        // In `860324218-1:fe80::1` what precedes the colon is a value that ended
        // there, not a part of this one.
        let after_match = s > 0
            && state.last_end == Some(s - 1)
            && matches!(bytes[s - 1], b'.' | b'-' | b'/' | b'+' | b':');
        while todo != 0 && !best.more {
            let i = todo.trailing_zeros() as usize;
            todo &= todo - 1;
            let rule = &self.rules[i];
            if s < state.skip[i] || !(after_match || (rule.left)(hay.text, s, touching)) {
                continue;
            }
            if let (Some((a, b)), true) = (rule.needs, hay.fin) {
                if next_need[i] < s {
                    next_need[i] = memchr::memchr2(a, b, &bytes[s..]).map_or(usize::MAX, |n| s + n);
                }
                if next_need[i] >= s + rule.max {
                    continue;
                }
            }
            let mut answer = rule.try_at(&mut caches[i], hay, s, state.last_ssn);
            if rule.skip_failed_run {
                if let (Answer::No, until) = answer {
                    state.skip[i] = until;
                }
            }
            if let (Answer::Yes(end), true) = (answer.0, self.yielding >> i & 1 == 1) {
                answer.0 = self.shorten(hay, s, end, caches, state.last_ssn);
            }
            match answer.0 {
                Answer::No => {}
                Answer::More => best.more = true,
                Answer::Yes(end) => best.offer(i, end, false),
                Answer::Cut(end) => best.offer(i, end, true),
            }
        }
    }

    /// A phone number written in groups can run on into the next value, as in
    /// `+33 1 23 45 67 89 4111 1111 1111 1111`. End it before the first group,
    /// after enough digits, at which another rule for digits matches.
    /// Only those rules: both views of the text must give the same answer.
    fn shorten(
        &self,
        hay: Hay,
        start: usize,
        end: usize,
        caches: &mut [Cache],
        last_ssn: Option<usize>,
    ) -> Answer {
        let b = hay.text.as_bytes();
        let mut digits = 0;
        for g in start..end {
            if digits >= 8 && b[g].is_ascii_digit() && b[g - 1] == b' ' {
                let mut todo = self.dispatch[usize::from(b[g])] & self.folding & !self.yielding;
                while todo != 0 {
                    let i = todo.trailing_zeros() as usize;
                    todo &= todo - 1;
                    if !(self.rules[i].left)(hay.text, g, Glue::Free) {
                        continue;
                    }
                    match self.rules[i].try_at(&mut caches[i], hay, g, last_ssn).0 {
                        Answer::No => {}
                        Answer::More => return Answer::More,
                        Answer::Yes(_) | Answer::Cut(_) => return Answer::Yes(g - 1),
                    }
                }
            }
            digits += usize::from(b[g].is_ascii_digit());
        }
        Answer::Yes(end)
    }
}

impl Rule {
    fn builtin(s: &Spec, opts: &Options) -> Result<Self, String> {
        let validate = match s.kind {
            "RFC" if !opts.rfc_check_digit => v_rfc_lenient,
            "SSN" if !opts.ssn_context => v_ssn_anywhere,
            _ => s.validate,
        };
        Ok(Rule {
            kind: KINDS.iter().position(|k| *k == s.kind).expect("listed kind"),
            dfa: compile(s.pattern)?,
            max: s.max,
            left: s.left,
            validate,
            needs: (s.kind == "EMAIL").then_some((b'@', b'%')),
            skip_failed_run: s.kind == "JWT",
            more: match s.kind {
                "PRIVATE_KEY" => Some(more_private_key),
                "JWT" | "GITHUB_TOKEN" => Some(more_token),
                _ => None,
            },
        })
    }

    fn start(&self, cache: &mut Cache, hay: &[u8], s: usize) -> Result<LazyStateID, String> {
        let input = Input::new(hay).range(s..).anchored(Anchored::Yes);
        self.dfa.start_state_forward(cache, &input).map_err(|e| e.to_string())
    }

    /// The match starting at `s`, and, if there is none, a position before
    /// which a rule with `skip_failed_run` need not try again.
    fn try_at(
        &self,
        cache: &mut Cache,
        hay: Hay,
        s: usize,
        last_ssn: Option<usize>,
    ) -> (Answer, usize) {
        let bytes = hay.text.as_bytes();
        let cap = bytes.len().min(s + self.max);
        // The DFA has no quit bytes and no cache limit that gives up, so
        // stepping it cannot fail (see `compile`).
        let mut sid = self.start(cache, bytes, s).expect("infallible start");
        let mut end = None;
        let mut at = s;
        let mut dead = false;
        // A DFA reports a match one byte late, hence the step beyond `cap`.
        while at < bytes.len() && at <= cap {
            sid = self.dfa.next_state(cache, sid, bytes[at]).expect("infallible step");
            if sid.is_tagged() {
                if sid.is_match() {
                    end = Some(at);
                } else if sid.is_dead() {
                    dead = true;
                    break;
                }
            }
            at += 1;
        }
        if !dead && at == bytes.len() && at <= cap {
            if !hay.fin {
                return (Answer::More, 0);
            }
            sid = self.dfa.next_eoi_state(cache, sid).expect("infallible step");
            if sid.is_match() {
                end = Some(at);
            }
        }
        // It stopped at `at`, or ran out of window there. Every later start in
        // this run would meet the same characters.
        let Some(end) = end else {
            return (Answer::No, at);
        };
        let capped = !dead && s + self.max < bytes.len();
        let answer = (self.validate)(&Candidate { hay, start: s, end, capped, last_ssn });
        // Not a JWT header: give up on the rest of it.
        (answer, bytes[s..end].iter().position(|b| *b == b'.').map_or(end, |n| s + n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(literals: bool) -> Engine {
        Engine::new(&Options {
            kinds: KINDS[..16].iter().map(ToString::to_string).collect(),
            custom: vec![],
            rfc_check_digit: true,
            ssn_context: true,
            literals,
        })
        .unwrap()
    }

    fn find(e: &Engine, t: &str) -> Vec<(String, String)> {
        let mut out = vec![];
        let mut st = e.state();
        e.scan(&Source::new(t), true, &mut st, |k, s, end| {
            out.push((e.name(k).to_string(), t[s..end].to_string()));
        });
        assert_eq!(st.pos, t.len());
        out
    }

    fn one(e: &Engine, t: &str, kind: &str, text: &str) {
        assert_eq!(find(e, t), [(kind.to_string(), text.to_string())], "{t}");
    }

    #[test]
    fn finds_each_kind() {
        let e = engine(false);
        one(&e, "to=ana.b+x@mail.example.com.", "EMAIL", "ana.b+x@mail.example.com");
        one(&e, "josé@exemplo.com", "EMAIL", "josé@exemplo.com");
        one(&e, "u=ana%40example.com&x", "EMAIL", "ana%40example.com");
        one(&e, "4111 1111 1111 1111 2030", "CARD", "4111 1111 1111 1111");
        one(&e, "3782-822463-10005", "CARD", "3782-822463-10005");
        one(&e, "CPF 111.444.777-35,", "CPF", "111.444.777-35");
        one(&e, "12.ABC.345/01DE-35", "CNPJ", "12.ABC.345/01DE-35");
        one(&e, "GB29 NWBK 6016 1331 9268 19 THANKS", "IBAN", "GB29 NWBK 6016 1331 9268 19");
        one(&e, "gb29nwbk60161331926819", "IBAN", "gb29nwbk60161331926819");
        one(&e, "NIT 860.324.218-1", "NIT", "860.324.218-1");
        one(&e, "ssn 123-45-6789.", "SSN", "123-45-6789");
        one(&e, "+1 415 555 2671 2024", "PHONE", "+1 415 555 2671");
        one(&e, "call (415) 555-2671", "PHONE", "(415) 555-2671");
        one(&e, "+55 (11) 91234-5678", "PHONE", "+55 (11) 91234-5678");
        one(&e, "+442079460958 12 items", "PHONE", "+442079460958");
        one(&e, "+33 1 23 45 67 89.", "PHONE", "+33 1 23 45 67 89");
        one(&e, "from 10.0.0.1:80", "IPV4", "10.0.0.1");
        one(&e, "fe80::1: down", "IPV6", "fe80::1");
        one(&e, "::ffff:10.0.0.1", "IPV6", "::ffff:10.0.0.1");
        one(&e, "GODE561231GR8", "RFC", "GODE561231GR8");
        one(&e, "BOXW310820HNERXN09", "CURP", "BOXW310820HNERXN09");
    }

    #[test]
    fn leaves_ordinary_text() {
        let e = engine(false);
        for t in [
            "2026-12-26T10:20:30.123456Z",
            "550e8400-e29b-41d4-a716-446655440000",
            "v1.2.3.4 and 1.2.3.4.5",
            "std::vector add::face 00:11:22:33:44:55",
            "00:11:22:33:44:55:66:77",
            "0.4111111111111111",
            "x@localhost a@@b.com ::",
            "",
        ] {
            assert_eq!(find(&e, t), [], "{t}");
        }
    }

    #[test]
    fn custom_boundaries_and_errors() {
        let make = |p: &str| {
            Engine::new(&Options {
                kinds: vec![],
                custom: vec![CustomRule { kind: "ORDER".into(), pattern: p.into(), max_len: 16 }],
                rfc_check_digit: true,
                ssn_context: true,
                literals: false,
            })
        };
        let e = make(r"\bORD-\d+\b").unwrap();
        one(&e, "é ORD-12 xORD-13", "ORDER", "ORD-12");
        let e = make(r"(?m)^\d+$").unwrap();
        one(&e, "a1\n22\n33b", "ORDER", "22");
        assert!(make("a*").is_err());
        assert!(make("(").is_err());
        assert!(make(r"(a)\1").is_err());
    }

    #[test]
    fn every_split_gives_the_same_matches() {
        let e = engine(true);
        let jwt = format!("{}.{}.{}", "eyJhbGciOiJub25lIn0", "eyJhIjoxfQ", "c2ln");
        let text = format!(
            "é 10.0.0.1. a@b.co.c@d.com 4111 1111 1111 1111 123 x-{jwt} eyJx-eyJy.z.w \
             +44 20 7946 0958 [EMAIL#abcdefghijklmnop] 😀fe80::1:"
        );
        let whole = find(&e, &text);
        assert!(whole.len() >= 8, "{whole:?}");
        for (cut, _) in text.char_indices() {
            let mut st = e.state();
            let mut out = vec![];
            for (upto, fin) in [(cut, false), (text.len(), true)] {
                let t = &text[..upto];
                e.scan(&Source::new(t), fin, &mut st, |k, s, end| {
                    out.push((e.name(k).to_string(), t[s..end].to_string()));
                });
            }
            assert_eq!(out, whole, "cut at {cut}");
        }
    }
}
