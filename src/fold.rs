//! A second view of the text for values made of digits, in which typographic
//! spaces and hyphens are ASCII and invisible characters are left out.
//!
//! `111.444.777‑35` with U+2011 or `4111 1111…` with non-breaking spaces is what
//! word processors and web pages produce. Rules see both views; positions found
//! in this one are translated back, so results always refer to the original.

/// Longest run of invisible characters that is left out. It keeps the buffer
/// of a stream bounded.
const MAX_RUN: usize = 4;
/// Farther away than this, in bytes, an edit cannot change what a rule for
/// digits decides. More than any such rule looks in either direction.
const NEAR: usize = 160;

/// One character that differs between the views.
#[derive(Clone, Copy)]
pub struct Edit {
    raw: usize,
    raw_len: usize,
    folded: usize,
    /// 1 if an ASCII character takes its place, 0 if nothing does.
    folded_len: usize,
}

pub struct Folded {
    pub text: String,
    pub edits: Vec<Edit>,
    run: usize,
}

enum Fold {
    Same,
    Space,
    Hyphen,
    Invisible,
}

fn fold(c: char) -> Fold {
    match c {
        '\u{A0}' | '\u{2007}' | '\u{202F}' => Fold::Space,
        '\u{2010}'..='\u{2015}' | '\u{2212}' => Fold::Hyphen,
        // Soft hyphen, zero-width characters, direction marks, byte order mark
        '\u{AD}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}'
        | '\u{FEFF}' => Fold::Invisible,
        _ => Fold::Same,
    }
}

/// Could `text` differ from its folded form? Looks at the first bytes of the
/// characters above only.
fn may_fold(text: &str) -> bool {
    memchr::memchr3_iter(0xC2, 0xE2, 0xEF, text.as_bytes())
        .any(|i| text[i..].chars().next().is_some_and(|c| !matches!(fold(c), Fold::Same)))
}

impl Folded {
    /// `None` if both views are the same.
    pub fn new(text: &str) -> Option<Self> {
        may_fold(text).then(|| {
            let mut f = Folded { text: String::new(), edits: vec![], run: 0 };
            f.push(text, 0);
            f
        })
    }

    /// Append `chunk`, which starts at `raw` in the original.
    pub fn push(&mut self, chunk: &str, raw: usize) {
        self.text.reserve(chunk.len());
        for (i, c) in chunk.char_indices() {
            let kind = fold(c);
            self.run = if matches!(kind, Fold::Invisible) { self.run + 1 } else { 0 };
            let to = match kind {
                Fold::Space => Some(' '),
                Fold::Hyphen => Some('-'),
                Fold::Invisible if self.run <= MAX_RUN => None,
                _ => {
                    self.text.push(c);
                    continue;
                }
            };
            self.edits.push(Edit {
                raw: raw + i,
                raw_len: c.len_utf8(),
                folded: self.text.len(),
                folded_len: usize::from(to.is_some()),
            });
            self.text.extend(to);
        }
    }

    /// Forget everything before `raw`. True if the views are the same from now on.
    pub fn drain(&mut self, raw: usize) -> bool {
        let n = self.at(raw);
        self.text.drain(..n);
        self.edits.retain(|e| e.raw >= raw);
        for e in &mut self.edits {
            e.raw -= raw;
            e.folded -= n;
        }
        self.edits.is_empty() && self.run == 0
    }

    /// The position in the folded text for a position in the original.
    pub fn at(&self, raw: usize) -> usize {
        match self.edits.partition_point(|e| e.raw < raw) {
            0 => raw,
            k => {
                let e = &self.edits[k - 1];
                e.folded + e.folded_len + (raw - e.raw - e.raw_len)
            }
        }
    }

    /// The position in the folded text to look at when a match may start at
    /// `raw`. `None` if this view shows nothing there that the other does not.
    pub fn start(&self, raw: usize) -> Option<usize> {
        let k = self.edits.partition_point(|e| e.raw < raw);
        let next = self.edits.get(k);
        if next.is_some_and(|e| e.raw == raw) {
            return None;
        }
        let at = self.at(raw);
        let near = k > 0 && self.edits[k - 1].folded + NEAR >= at
            || next.is_some_and(|e| e.folded <= at + NEAR);
        near.then_some(at)
    }

    /// Where the character before `folded` ends in the original.
    pub fn end(&self, folded: usize) -> usize {
        self.original(folded, self.edits.partition_point(|e| e.folded < folded))
    }

    /// Where the character at `folded` starts in the original.
    pub fn origin(&self, folded: usize) -> usize {
        self.original(folded, self.edits.partition_point(|e| e.folded + e.folded_len <= folded))
    }

    fn original(&self, folded: usize, edits_before: usize) -> usize {
        match edits_before {
            0 => folded,
            k => {
                let e = &self.edits[k - 1];
                e.raw + e.raw_len + (folded - e.folded - e.folded_len)
            }
        }
    }
}

/// Were invisible characters left out right before position `at`?
pub fn left_out_at(edits: &[Edit], at: usize) -> bool {
    let k = edits.partition_point(|e| e.folded < at);
    edits.get(k).is_some_and(|e| e.folded == at && e.folded_len == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions() {
        assert!(Folded::new("a é ü 日本 😀 …").is_none());
        let text = "é1\u{A0}2\u{200B}\u{AD}3\u{2011}4";
        let f = Folded::new(text).unwrap();
        assert_eq!(f.text, "é1 23-4");
        for (raw, c) in text.char_indices().filter(|(_, c)| c.is_ascii_digit()) {
            let at = f.at(raw);
            assert_eq!(f.text[at..].chars().next(), Some(c));
            assert_eq!(f.origin(at), raw);
            assert_eq!(f.end(at + 1), raw + 1);
            assert_eq!(left_out_at(&f.edits, at), c == '3');
        }
    }

    #[test]
    fn pieces_and_long_runs() {
        let text = format!("1{}2\u{2212}3\u{FEFF}", "\u{200B}".repeat(9));
        let whole = Folded::new(&text).unwrap();
        assert_eq!(whole.text, format!("1{}2-3", "\u{200B}".repeat(5)));
        let mut f = Folded { text: String::new(), edits: vec![], run: 0 };
        for (i, c) in text.char_indices() {
            f.push(c.encode_utf8(&mut [0; 4]), i);
        }
        assert_eq!(f.text, whole.text);
        let two = text.find('2').unwrap();
        assert!(!f.drain(two));
        assert_eq!((f.text.as_str(), f.at(0), f.at(4)), ("2-3", 0, 2));
    }
}
