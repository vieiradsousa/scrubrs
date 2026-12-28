//! Checksum and structure checks. Every function takes text that already has
//! the right shape. See SOURCES.md for where each algorithm comes from.

/// Luhn checksum over ASCII digits.
pub fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &b)| {
            let d = u32::from(b - b'0');
            match (i % 2, d) {
                (0, _) => d,
                (_, d) if d > 4 => d * 2 - 9,
                _ => d * 2,
            }
        })
        .sum();
    sum % 10 == 0
}

/// Does a card number with this issuer prefix and length plausibly exist?
pub fn card_prefix(d: &[u8]) -> bool {
    if d.len() < 13 || d.len() > 19 {
        return false;
    }
    let p6 = d[..6].iter().fold(0u32, |a, &b| a * 10 + u32::from(b - b'0'));
    let p4 = p6 / 100;
    let p2 = p6 / 10_000;
    let n = d.len();
    match p6 {
        // Visa, including the obsolete 13-digit length
        400_000..=499_999 => matches!(n, 13 | 16 | 18 | 19),
        // Elo and Hipercard ranges outside the networks below
        506_699..=506_778 | 509_000..=509_999 | 627_780 | 636_297 | 636_368 | 606_282 => n == 16,
        // Mastercard
        510_000..=559_999 | 222_100..=272_099 => n == 16,
        // Discover
        601_100..=601_199 | 644_000..=659_999 => (16..=19).contains(&n),
        // JCB
        352_800..=358_999 => (16..=19).contains(&n),
        // Diners Club
        300_000..=305_999 | 360_000..=369_999 | 380_000..=399_999 => {
            matches!(n, 14 | 16 | 19)
        }
        // UnionPay
        620_000..=629_999 => (16..=19).contains(&n),
        _ => {
            // American Express
            (matches!(p2, 34 | 37) && n == 15)
                // The commonly listed Maestro prefixes, not the whole 5/6 space
                || (matches!(p4, 5018 | 5020 | 5038 | 5893 | 6304 | 6759 | 6761..=6763))
        }
    }
}

fn all_same(b: &[u8]) -> bool {
    b.iter().all(|&c| c == b[0])
}

/// Modulo 11 with the given weights; a remainder of 0 or 1 gives 0.
fn br_digit(chars: &[u8], weights: impl Iterator<Item = u32>) -> u8 {
    let sum: u32 = chars.iter().zip(weights).map(|(&c, w)| u32::from(c - 48) * w).sum();
    match sum % 11 {
        0 | 1 => b'0',
        r => b'0' + (11 - r) as u8,
    }
}

/// Brazilian CPF: 11 ASCII digits.
pub fn cpf(d: &[u8]) -> bool {
    d.len() == 11
        && !all_same(d)
        && br_digit(&d[..9], (2..=10).rev()) == d[9]
        && br_digit(&d[..10], (2..=11).rev()) == d[10]
}

/// Brazilian CNPJ, numeric or alphanumeric: 12 of `[0-9A-Z]` then 2 digits.
/// Letters count as their ASCII code minus 48.
pub fn cnpj(c: &[u8]) -> bool {
    const W: [u32; 13] = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    c.len() == 14
        && !all_same(c)
        && br_digit(&c[..12], W[1..].iter().copied()) == c[12]
        && br_digit(&c[..13], W.iter().copied()) == c[13]
}

/// Colombian NIT: the base digits followed by the check digit.
pub fn nit(d: &[u8]) -> bool {
    const W: [u32; 15] = [3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71];
    let Some((&check, base)) = d.split_last() else {
        return false;
    };
    if base.is_empty() || base.len() > W.len() || all_same(d) {
        return false;
    }
    let r = base.iter().rev().zip(W).map(|(&b, w)| u32::from(b - b'0') * w).sum::<u32>() % 11;
    u32::from(check - b'0') == if r < 2 { r } else { 11 - r }
}

/// YYMMDD. The century is unknown, so 29 February is accepted when YY is a
/// multiple of four.
fn yymmdd(d: &[u8]) -> bool {
    let n = |i: usize| u32::from(d[i] - b'0') * 10 + u32::from(d[i + 1] - b'0');
    let (y, m, day) = (n(0), n(2), n(4));
    let last = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if y % 4 == 0 => 29,
        2 => 28,
        _ => return false,
    };
    (1..=last).contains(&day)
}

/// A date from 1900 to 2099, as in `20261228`. The day may not exist in the month.
pub fn yyyymmdd(d: &[u8]) -> bool {
    let two = |i: usize| d[i..i + 2].iter().fold(0, |n, c| n * 10 + u32::from(c - b'0'));
    d.iter().all(u8::is_ascii_digit)
        && matches!(two(0), 19 | 20)
        && (1..=12).contains(&two(4))
        && (1..=31).contains(&two(6))
}

/// Position in `0-9 A-N & O-Z`; `Ñ` is 38 and the padding blank 37 (RFC only).
fn mx_value(c: char) -> u32 {
    match c {
        '0'..='9' => c as u32 - '0' as u32,
        'A'..='N' => c as u32 - 'A' as u32 + 10,
        '&' => 24,
        'O'..='Z' => c as u32 - 'O' as u32 + 25,
        ' ' => 37,
        _ => 38,
    }
}

/// Mexican RFC without separators: 12 characters (company) or 13 (person).
pub fn rfc(c: &[char], check_digit: bool) -> bool {
    let n = c.len();
    if !(12..=13).contains(&n) {
        return false;
    }
    let date: Vec<u8> = c[n - 9..n - 3].iter().map(|&c| c as u8).collect();
    // The generic RFCs (XAXX010101000, XEXX010101000) end in 000, which
    // identifies nobody, and are not accepted here.
    if !yymmdd(&date) || c[n - 3] == '0' || c[n - 2] == '0' {
        return false;
    }
    if !check_digit {
        return true;
    }
    let pad = if n == 12 { 37 * 13 } else { 0 };
    let sum: u32 = pad
        + c[..n - 1].iter().enumerate().map(|(i, &ch)| mx_value(ch) * (n - i) as u32).sum::<u32>();
    let expected = match sum % 11 {
        0 => '0',
        1 => 'A',
        r => char::from(b'0' + (11 - r) as u8),
    };
    c[n - 1] == expected
}

/// Mexican CURP: 18 characters.
pub fn curp(c: &[u8]) -> bool {
    if c.len() != 18 || !yymmdd(&c[4..10]) {
        return false;
    }
    let sum: u32 =
        c[..17].iter().enumerate().map(|(i, &b)| mx_value(char::from(b)) * (18 - i as u32)).sum();
    u32::from(c[17] - b'0') == (10 - sum % 10) % 10
}

/// US SSN structure: there is no checksum.
pub fn ssn(d: &[u8]) -> bool {
    d.len() == 9
        && &d[..3] != b"000"
        && &d[..3] != b"666"
        && d[0] != b'9'
        && &d[3..5] != b"00"
        && &d[5..] != b"0000"
}

/// Total IBAN length per country, from the SWIFT IBAN registry.
pub fn iban_len(country: [u8; 2]) -> Option<usize> {
    Some(match &country {
        b"NO" => 15,
        b"BE" => 16,
        b"DK" | b"FI" | b"FK" | b"FO" | b"GL" | b"NL" | b"SD" => 18,
        b"MK" | b"SI" => 19,
        b"AT" | b"BA" | b"EE" | b"KZ" | b"LT" | b"LU" | b"MN" | b"XK" => 20,
        b"CH" | b"HR" | b"LI" | b"LV" => 21,
        b"BG" | b"BH" | b"CR" | b"DE" | b"GB" | b"GE" | b"IE" | b"ME" | b"RS" | b"VA" => 22,
        b"AE" | b"GI" | b"IL" | b"IQ" | b"OM" | b"SO" | b"TL" => 23,
        b"AD" | b"CZ" | b"ES" | b"MD" | b"PK" | b"RO" | b"SA" | b"SE" | b"SK" | b"TN" | b"VG" => 24,
        b"LY" | b"PT" | b"ST" => 25,
        b"IS" | b"TR" => 26,
        b"BI" | b"DJ" | b"FR" | b"GR" | b"IT" | b"MC" | b"MR" | b"SM" => 27,
        b"AL" | b"AZ" | b"BY" | b"CY" | b"DO" | b"GT" | b"HN" | b"HU" | b"LB" | b"NI" | b"PL"
        | b"SV" => 28,
        b"BR" | b"EG" | b"PS" | b"QA" | b"UA" => 29,
        b"JO" | b"KW" | b"MU" | b"YE" => 30,
        b"MT" | b"SC" => 31,
        b"LC" => 32,
        b"RU" => 33,
        _ => return None,
    })
}

/// ISO 7064 mod 97-10 over an upper-case IBAN without spaces.
pub fn iban_mod97(c: &[u8]) -> bool {
    let r = c[4..].iter().chain(&c[..4]).fold(0u32, |r, &b| match b {
        b'0'..=b'9' => (r * 10 + u32::from(b - b'0')) % 97,
        _ => (r * 100 + u32::from(b - b'A') + 10) % 97,
    });
    r == 1
}

/// Decode unpadded base64url. `None` when a character is out of range.
pub fn base64url(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for &b in s {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6 | u32::from(v)) & 0xFFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_examples() {
        // Worked example published by Receita Federal and SERPRO
        assert!(cnpj(b"12ABC34501DE35"));
        assert!(!cnpj(b"12ABC34501DE36"));
        assert!(!cnpj(b"12ABC34501DF35"));
        // Worked example in DIAN Orden Administrativa 4 of 1989, annex 3
        assert!(nit(b"8603242181"));
        assert!(!nit(b"8603242182"));
        // Structure example in the IBAN registry
        assert!(iban_mod97(b"GB29NWBK60161331926819"));
        assert!(!iban_mod97(b"GB92NWBK60161331926819"));
    }

    #[test]
    fn oracle_doc_examples() {
        // Examples in python-stdnum's documentation
        let chars = |s: &str| s.chars().collect::<Vec<_>>();
        assert!(rfc(&chars("GODE561231GR8"), true));
        assert!(rfc(&chars("MAB9307148T4"), true));
        assert!(!rfc(&chars("VACE460910SX6"), true));
        assert!(rfc(&chars("VACE460910SX6"), false));
        assert!(curp(b"BOXW310820HNERXN09"));
        assert!(!curp(b"BOXW310820HNERXN08"));
    }

    #[test]
    fn simple_checks() {
        assert!(luhn(b"4111111111111111"));
        assert!(!luhn(b"4111111111111112"));
        assert!(cpf(b"11144477735"));
        assert!(!cpf(b"11144477736"));
        assert!(!cpf(b"11111111111"));
        assert!(ssn(b"123456789"));
        for bad in [b"000456789", b"666456789", b"900456789", b"123006789", b"123450000"] {
            assert!(!ssn(bad));
        }
        assert!(yymmdd(b"240229"));
        assert!(!yymmdd(b"230229"));
        assert!(yyyymmdd(b"20261228") && !yyyymmdd(b"20261328") && !yyyymmdd(b"2026AB28"));
        assert_eq!(base64url(b"eyJhbGciOiJub25lIn0").unwrap(), b"{\"alg\":\"none\"}");
        assert_eq!(base64url(b"a+b"), None);
    }
}
