//! What surrounds a value: may a match start or end here?
//!
//! Logs are full of values that touch letters which are not part of them:
//! `\n` in a repr, `%3D` in a URL, the `m` that ends an ANSI colour code, or a
//! label as in `CPF11144477735`. All look-back and look-ahead is bounded, so
//! that streaming can make the same decisions as whole-text scanning.

/// Longest run of letters that still counts as a label.
const LABEL_MAX: usize = 32;
/// Longest ANSI colour parameter list that is recognised.
const ANSI_MAX: usize = 40;
/// How far from an SSN a word such as `ssn` may be, in bytes.
pub const SSN_BEFORE: usize = 64;
const SSN_AFTER: usize = 24;
/// Characters before the current position that must stay available.
/// Enough for the context of a value that starts inside the last match.
pub const LOOK_BACK: usize = 160;

/// What a position touches on its left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Glue {
    /// The start of the text, a separator, a non-ASCII character or an escape.
    Free,
    /// This many ASCII letters, with something `Free` before them.
    Label(usize),
    /// A letter that belongs to a longer alphanumeric string.
    Letter,
    Digit,
}

fn hex(b: &[u8]) -> bool {
    b.iter().all(u8::is_ascii_hexdigit)
}

/// Is `%xx` an encoded separator rather than a percent sign before a value?
fn encodes_separator(xx: &[u8]) -> bool {
    std::str::from_utf8(xx).ok().and_then(|x| u8::from_str_radix(x, 16).ok()).is_some_and(|c| {
        matches!(c, b'\t' | b'\n' | b'\r')
            || (b' '..0x7F).contains(&c) && !c.is_ascii_alphanumeric()
    })
}

/// Does an escape sequence end right before `s`?
pub fn escape_ends(b: &[u8], s: usize) -> bool {
    let Some(&last) = s.checked_sub(1).and_then(|i| b.get(i)) else {
        return false;
    };
    let back = |n: usize| s.checked_sub(n).map(|i| &b[i..s]);
    if let Some([b'\\', b'n' | b'r' | b't' | b'b' | b'f' | b'v' | b'a' | b'e' | b'0']) = back(2) {
        return true;
    }
    if last.is_ascii_hexdigit() {
        if let Some([b'%', xx @ ..]) = back(3) {
            if hex(xx) && encodes_separator(xx) {
                return true;
            }
        }
        if matches!(back(4), Some([b'\\', b'x', xx @ ..]) if hex(xx))
            || matches!(back(6), Some([b'\\', b'u', x @ ..]) if hex(x))
        {
            return true;
        }
    }
    if last.is_ascii_alphabetic() {
        // `ESC [ 1;31 m`, also when the ESC is escaped or was stripped
        let from = s.saturating_sub(ANSI_MAX + 2);
        let params = b[from..s - 1]
            .iter()
            .rposition(|c| !c.is_ascii_digit() && *c != b';' && *c != b':')
            .map(|i| from + i);
        return params.is_some_and(|i| b[i] == b'[' && (last == b'm' || i + 2 < s));
    }
    false
}

/// Is `s` inside the `31m` of an ANSI colour code?
fn inside_ansi(b: &[u8], s: usize) -> bool {
    let param = |c: &&u8| c.is_ascii_digit() || matches!(**c, b';' | b':');
    let before = b[..s].iter().rev().take(ANSI_MAX).take_while(param).count();
    let after = b[s..].iter().take(ANSI_MAX).take_while(param).count();
    let esc = [&b"\x1b["[..], b"x1b[", b"x1B[", b"u001b[", b"u001B[", b"033[", b"\\e["];
    esc.iter().any(|e| b[..s - before].ends_with(e))
        && b.get(s + after).is_some_and(u8::is_ascii_alphabetic)
}

/// Is `s` inside a one-letter, `\x`, `\u`, `%xx` or ANSI escape that starts earlier?
/// A match starting there would cut the escape in half.
pub fn inside_escape(b: &[u8], s: usize) -> bool {
    let slashes = b[s.saturating_sub(LOOK_BACK)..s].iter().rev().take_while(|c| **c == b'\\');
    if slashes.count() % 2 == 1 && matches!(b[s], b'n' | b'r' | b't' | b'b' | b'f' | b'x' | b'u') {
        return true;
    }
    if inside_ansi(b, s) {
        return true;
    }
    s > 0 && b[s - 1] == b'%' && b.get(s..s + 2).is_some_and(|xx| hex(xx) && encodes_separator(xx))
}

pub fn glue(b: &[u8], s: usize) -> Glue {
    let mut n = 0;
    loop {
        let at = s - n;
        let c = if at == 0 { b' ' } else { b[at - 1] };
        if !c.is_ascii_alphanumeric() || escape_ends(b, at) {
            return if n == 0 { Glue::Free } else { Glue::Label(n) };
        }
        if c.is_ascii_digit() {
            return if n == 0 { Glue::Digit } else { Glue::Letter };
        }
        if n == LABEL_MAX {
            return Glue::Letter;
        }
        n += 1;
    }
}

/// What a position touches on its right. `None`: more text is needed.
pub fn glue_right(b: &[u8], e: usize, fin: bool) -> Option<Glue> {
    let letters = b[e..].iter().take(LABEL_MAX + 1).take_while(|c| c.is_ascii_alphabetic()).count();
    match b.get(e + letters) {
        None if !fin => None,
        _ if letters > LABEL_MAX => Some(Glue::Letter),
        Some(c) if c.is_ascii_digit() => {
            Some(if letters == 0 { Glue::Digit } else { Glue::Letter })
        }
        _ if letters == 0 => Some(Glue::Free),
        _ => Some(Glue::Label(letters)),
    }
}

/// Does `b` name an SSN? `className` contains `ssN` but does not.
pub fn names_ssn(b: &[u8]) -> bool {
    const WORDS: [&[u8]; 6] = [
        b"social security",
        b"social_security",
        b"social-security",
        b"socialsecurity",
        b"soc sec",
        b"ss#",
    ];
    let lower = b.to_ascii_lowercase();
    if WORDS.iter().any(|w| memchr::memmem::find(&lower, w).is_some()) {
        return true;
    }
    let found = memchr::memmem::find_iter(&lower, b"ssn").any(|i| {
        let starts = i == 0
            || !b[i - 1].is_ascii_alphabetic()
            || b[i - 1].is_ascii_lowercase() && b[i].is_ascii_uppercase()
            || escape_ends(b, i);
        let ends = match b.get(i + 3) {
            Some(b's') => !b.get(i + 4).is_some_and(u8::is_ascii_lowercase),
            Some(c) => !c.is_ascii_lowercase(),
            None => true,
        };
        starts && ends
    });
    found
}

/// Is there a word such as `ssn` near `start..end`? `None`: more text needed.
pub fn ssn_nearby(b: &[u8], start: usize, end: usize, fin: bool) -> Option<bool> {
    if names_ssn(&b[start.saturating_sub(SSN_BEFORE)..start]) {
        return Some(true);
    }
    match b.get(end..end + SSN_AFTER) {
        Some(after) => Some(names_ssn(after)),
        None if fin => Some(names_ssn(&b[end..])),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        for t in [
            r"\n",
            r"\t",
            r"\\n",
            r"\x3d",
            r"\u003d",
            "%3D",
            "%20",
            "%0a",
            "\x1b[31m",
            "\x1b[0m",
            r"\x1b[1;31m",
            r"\u001b[38;5;200m",
            "[31m",
            "\x1b[2K",
        ] {
            assert!(escape_ends(t.as_bytes(), t.len()), "{t:?}");
            assert_eq!(glue(t.as_bytes(), t.len()), Glue::Free, "{t:?}");
        }
        for t in ["", "a", "1", "%11", "%4", "x3d", "[a", "31m", "] ", r"\q"] {
            assert!(!escape_ends(t.as_bytes(), t.len()), "{t:?}");
        }
        assert!(inside_escape(br"\nx", 1));
        assert!(!inside_escape(br"\\nx", 2));
        assert!(inside_escape(b"%3Dx", 1));
        assert!(!inside_escape(b"%111", 1));
        assert!(inside_escape(b"\x1b[31mx", 2) && inside_escape(br"\x1b[31mx", 7));
        assert!(!inside_escape(b"\x1b[31mx", 5) && !inside_escape(b"[31mx", 1));
    }

    #[test]
    fn labels() {
        assert_eq!(glue(b"id CPF1", 6), Glue::Label(3));
        assert_eq!(glue(b"%3DCPF1", 6), Glue::Label(3));
        assert_eq!(glue(b"x9CPF1", 5), Glue::Letter);
        assert_eq!(glue(b"x91", 2), Glue::Digit);
        assert_eq!(glue("号1".as_bytes(), 3), Glue::Free);
        assert_eq!(glue_right(b"1ms ", 1, false), Some(Glue::Label(2)));
        assert_eq!(glue_right(b"1ms", 1, false), None);
        assert_eq!(glue_right(b"1a2", 1, false), Some(Glue::Letter));
    }

    #[test]
    fn ssn_words() {
        for t in
            ["SSN: ", "user_ssn=", "employeeSsn", "ssns", "Social Security no", r"\nssn", "SS# "]
        {
            assert!(names_ssn(t.as_bytes()), "{t}");
        }
        for t in ["className", "classname", "session", "passnumber", "lessness"] {
            assert!(!names_ssn(t.as_bytes()), "{t}");
        }
    }
}
