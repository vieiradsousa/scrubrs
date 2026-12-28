//! What a match is replaced with, and the streaming wrapper.

use crate::context::names_ssn;
use crate::engine::{Engine, Source, State};
use crate::lock::{Guard, Lock};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Arc;

/// Length of the random part of a vault token, in base32 characters.
const TOKEN_ID_LEN: usize = 16;
/// Longest token: brackets, a 32-character kind, `#` and the random part.
const TOKEN_MAX: usize = 1 + 32 + 1 + TOKEN_ID_LEN + 1;
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Bytes of the HMAC that are kept.
const PSEUDONYM_BYTES: usize = 12;

#[derive(Default)]
struct VaultInner {
    token_of: HashMap<(String, String), String>,
    original_of: HashMap<String, String>,
}

/// Tokens and the originals they stand for. Deliberately has no `Debug`.
#[derive(Default)]
pub struct Vault(Lock<VaultInner>);

impl Vault {
    fn lock(&self) -> Guard<'_, VaultInner> {
        self.0.lock()
    }

    pub fn len(&self) -> usize {
        self.lock().original_of.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        *self.lock() = VaultInner::default();
    }

    /// The token for `original`: the same one each time.
    fn token(&self, kind: &str, original: &str) -> String {
        let mut inner = self.lock();
        let key = (kind.to_string(), original.to_string());
        if let Some(t) = inner.token_of.get(&key) {
            return t.clone();
        }
        let token = loop {
            let mut raw = [0u8; TOKEN_ID_LEN];
            // Without randomness tokens could be guessed, so do not go on.
            getrandom::fill(&mut raw).expect("the system random source failed");
            let id: String = raw.iter().map(|b| char::from(BASE32[usize::from(b % 32)])).collect();
            let token = format!("[{kind}#{id}]");
            if !inner.original_of.contains_key(&token) {
                break token;
            }
        };
        inner.token_of.insert(key, token.clone());
        inner.original_of.insert(token.clone(), original.to_string());
        token
    }

    /// Replace the tokens of this vault by their originals, in one pass: the
    /// restored text is not searched for tokens again.
    pub fn restore(&self, text: &str) -> String {
        let inner = self.lock();
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(open) = rest.find('[') {
            out.push_str(&rest[..open]);
            rest = &rest[open..];
            let original = rest.as_bytes()[..rest.len().min(TOKEN_MAX)]
                .iter()
                .position(|b| *b == b']')
                .and_then(|close| Some((close + 1, inner.original_of.get(&rest[..=close])?)));
            if let Some((len, original)) = original {
                out.push_str(original);
                rest = &rest[len..];
            } else {
                out.push('[');
                rest = &rest[1..];
            }
        }
        out.push_str(rest);
        out
    }
}

/// How to replace a match. Deliberately has no `Debug`: it holds the key.
pub enum Mode {
    Label,
    Mask { keep_last: usize, with: char },
    Pseudonym(Box<Hmac<Sha256>>),
    Tokens(Arc<Vault>),
}

impl Mode {
    pub fn pseudonym(key: &[u8]) -> Self {
        let mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes keys of any length");
        Mode::Pseudonym(Box::new(mac))
    }

    fn push(&self, out: &mut String, kind: &str, original: &str) {
        match self {
            Mode::Label => {
                out.push('[');
                out.push_str(kind);
                out.push(']');
            }
            Mode::Mask { keep_last, with } => {
                let n = original.chars().count();
                // A match no longer than `keep_last` is masked completely.
                let hide = if *keep_last < n { n - keep_last } else { n };
                out.extend(std::iter::repeat_n(*with, hide));
                out.extend(original.chars().skip(hide));
            }
            Mode::Pseudonym(mac) => {
                let mut mac = mac.as_ref().clone();
                mac.update(kind.as_bytes());
                mac.update(&[0]);
                mac.update(original.as_bytes());
                let _ = write!(out, "[{kind}:");
                for b in &mac.finalize().into_bytes()[..PSEUDONYM_BYTES] {
                    let _ = write!(out, "{b:02x}");
                }
                out.push(']');
            }
            Mode::Tokens(vault) => out.push_str(&vault.token(kind, original)),
        }
    }
}

pub struct Scrubber {
    pub engine: Engine,
    pub mode: Mode,
}

impl Scrubber {
    /// Append the scrubbed form of `source` from `state.pos` up to the first
    /// undecided byte.
    fn advance(&self, source: &Source, fin: bool, state: &mut State, out: &mut String) {
        let text = &source.text;
        let mut done = state.pos;
        self.engine.scan(source, fin, state, |kind, start, end| {
            out.push_str(&text[done..start]);
            self.mode.push(out, self.engine.name(kind), &text[start..end]);
            done = end;
        });
        out.push_str(&text[done..state.pos]);
    }

    pub fn scrub(&self, text: &str) -> String {
        self.scrub_named("", text)
    }

    /// Scrub the value of a field called `name`. The name only counts as the
    /// word that an SSN needs nearby. Apart from that the value stands alone,
    /// so `^` in a custom pattern matches at its start.
    pub fn scrub_named(&self, name: &str, text: &str) -> String {
        let mut state = self.engine.state();
        if names_ssn(name.as_bytes()) {
            state.expect_ssn();
        }
        let mut out = String::with_capacity(text.len());
        self.advance(&Source::new(text), true, &mut state, &mut out);
        out
    }

    /// Matches as `(kind, start, end)` in code points. `LITERAL` matches are
    /// bookkeeping for vaults, not findings, so they are left out.
    pub fn find(&self, text: &str) -> Vec<(&str, usize, usize)> {
        let mut out = Vec::new();
        let (mut byte, mut ch) = (0, 0);
        let mut index = |to: usize| {
            ch += text[byte..to].chars().count();
            byte = to;
            ch
        };
        let mut state = self.engine.state();
        self.engine.scan(&Source::new(text), true, &mut state, |kind, start, end| {
            let name = self.engine.name(kind);
            if name != crate::engine::LITERAL {
                out.push((name, index(start), index(end)));
            }
        });
        out
    }
}

/// Scrubs text that arrives in pieces.
pub struct Stream {
    scrubber: Arc<Scrubber>,
    buffer: Source<'static>,
    state: State,
    finished: bool,
}

impl Stream {
    pub fn new(scrubber: Arc<Scrubber>) -> Self {
        let state = scrubber.engine.state();
        Stream { scrubber, buffer: Source::new(""), state, finished: false }
    }

    /// `None` when the stream was already finished.
    pub fn feed(&mut self, chunk: &str, fin: bool) -> Option<String> {
        if self.finished {
            return None;
        }
        self.finished = fin;
        self.buffer.push(chunk);
        let mut out = String::new();
        self.scrubber.advance(&self.buffer, fin, &mut self.state, &mut out);
        if fin {
            self.buffer = Source::new("");
        } else {
            self.buffer.forget(&mut self.state);
        }
        Some(out)
    }

    /// Bytes received but not yet returned.
    pub fn pending(&self) -> usize {
        self.buffer.text.len().saturating_sub(self.state.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Options, KINDS};

    fn scrubber(mode: Mode) -> Scrubber {
        let options = Options {
            kinds: KINDS[..16].iter().map(ToString::to_string).collect(),
            custom: vec![],
            rfc_check_digit: true,
            ssn_context: true,
            literals: matches!(mode, Mode::Tokens(_)),
        };
        Scrubber { engine: Engine::new(&options).unwrap(), mode }
    }

    #[test]
    fn modes() {
        let t = "a ana@example.com b";
        assert_eq!(scrubber(Mode::Label).scrub(t), "a [EMAIL] b");
        let mask = |keep_last| scrubber(Mode::Mask { keep_last, with: '*' }).scrub(t);
        assert_eq!(mask(4), "a ***********.com b");
        assert_eq!(mask(99), "a *************** b");
        assert_eq!(mask(0), "a *************** b");
        let hmac = |key: &[u8]| scrubber(Mode::pseudonym(key)).scrub(t);
        assert_eq!(hmac(b"k1"), hmac(b"k1"));
        assert_ne!(hmac(b"k1"), hmac(b"k2"));
    }

    #[test]
    fn vault_restores_look_alikes_literally() {
        let vault = Arc::new(Vault::default());
        let s = scrubber(Mode::Tokens(vault.clone()));
        let first = s.scrub("ana@example.com");
        // The second text quotes a real token of the same vault.
        let text = format!("[{first} [EMAIL#aaaaaaaaaaaaaaaa] bob@example.com");
        let safe = s.scrub(&text);
        assert!(!safe.contains(&first) && !safe.contains("bob@"));
        assert_eq!(vault.restore(&safe), text);
        assert_eq!(vault.restore(&first), "ana@example.com");
        assert_eq!(vault.restore("[EMAIL#bbbbbbbbbbbbbbbb] ["), "[EMAIL#bbbbbbbbbbbbbbbb] [");
    }

    #[test]
    fn stream_equals_whole_text() {
        let s = Arc::new(scrubber(Mode::Label));
        let text = "é 10.0.0.1. a@b.co 4111 1111 1111 1111 123 😀 +44 20 7946 0958 x".repeat(5);
        for size in 1..40 {
            let mut st = Stream::new(s.clone());
            let chars: Vec<char> = text.chars().collect();
            let mut out = String::new();
            for c in chars.chunks(size) {
                out += &st.feed(&c.iter().collect::<String>(), false).unwrap();
            }
            out += &st.feed("", true).unwrap();
            assert_eq!(out, s.scrub(&text));
            assert!(st.feed("x", false).is_none());
        }
    }
}
