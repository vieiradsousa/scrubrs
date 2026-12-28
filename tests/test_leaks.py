"""Random valid values in random surroundings: nothing of them may survive."""

from __future__ import annotations

import random

import pytest

import synth
from scrubrs import Config, Scrubber, StreamScrubber, find, scrub

SCRUBBER = Scrubber(Config(ssn_requires_context=False))


def grouped(digits: str, sep: str) -> str:
    return sep.join(digits[i : i + 4] for i in range(0, len(digits), 4))


def ssn(r: random.Random) -> str:
    return f"{r.randint(100, 665)}-{r.randint(1, 99):02}-{r.randint(1, 9999):04}"


def phone(r: random.Random) -> str:
    a, b, c = r.randint(200, 999), r.randint(200, 999), r.randint(0, 9999)
    return r.choice(
        [
            f"+1{a}{b}{c:04}",
            f"+1 {a} {b} {c:04}",
            f"({a}) {b}-{c:04}",
            f"{a}-{b}-{c:04}",
            f"+33 1 23 {a % 90 + 10} {b % 90 + 10} {c % 90 + 10}",
            f"+55 11 9{c:04}-{c:04}",
            f"+44 20 7{a} {c:04}",
        ]
    )


def card(r: random.Random) -> str:
    c = r.choice([("4", 16), ("4", 16), ("4", 13), ("5" + str(r.randint(1, 5)), 16), ("6011", 16)])
    n = synth.make_card(r, *c)
    if len(n) == 16:
        return r.choice([n, grouped(n, " "), grouped(n, "-"), grouped(n, ".")])
    return n


def amex(r: random.Random) -> str:
    n = synth.make_card(r, "37", 15)
    return r.choice([n, f"{n[:4]} {n[4:10]} {n[10:]}", f"{n[:4]}-{n[4:10]}-{n[10:]}"])


def cpf(r: random.Random) -> str:
    n = synth.make_cpf(r)
    a, b, c, d = n[:3], n[3:6], n[6:9], n[9:]
    return r.choice([n, f"{a}.{b}.{c}-{d}", f"{a} {b} {c} {d}", f"{a} {b} {c}-{d}", f"{n[:9]}-{d}"])


def cnpj(r: random.Random) -> str:
    n = synth.make_cnpj(r)
    a, b, c, d, e = n[:2], n[2:5], n[5:8], n[8:12], n[12:]
    return r.choice([n, f"{a}.{b}.{c}/{d}-{e}", f"{a} {b} {c} {d}-{e}"])


def iban(r: random.Random) -> str:
    n = synth.make_iban(r, *r.choice([("DE", 22), ("GB", 22), ("BE", 16), ("FR", 27)]))
    return r.choice([n, grouped(n, " "), n.lower()])


DIGIT_KINDS = [ssn, phone, card, card, amex, cpf, cnpj, iban, synth.make_nit]
OTHER_KINDS = [
    synth.make_aws,
    synth.make_jwt,
    lambda r: synth.make_github(r)[0],
    lambda r: ".".join(str(r.randint(0, 255)) for _ in range(4)),
    lambda r: f"2001:db8::{r.randint(1, 0xFFFF):x}",
    lambda r: f"{synth.pick(r, 'abcxyz', 5)}@{synth.pick(r, 'abcxyz', 6)}.com",
]
SEPARATORS = [" ", " ", " ", "  ", "\n", "\t", ", ", "; ", "|", '"', "'", "=", " (", ") ", "<", ">",
              r"\n", r"\t", "%20", "%3D", "\x1b[31m", "\x1b[0m", "号", "\u00a0", " - ", " / ",
              ": ", ". "]  # fmt: skip
NOISE = [
    lambda r: str(r.randint(0, 9999)).zfill(4),
    lambda r: str(r.randint(0, 9999)).zfill(4),
    lambda r: str(r.randint(0, 10 ** r.randint(1, 14))),
    lambda r: r.choice(["user", "id", "paid", "CPF", "card", "x", "at", "v2", "SSN", "NIT"]),
    lambda r: f"{r.randint(0, 999)}.{r.randint(0, 99):02}",
    lambda r: "2026-12-28T10:20:30.123Z",
]


def typeset(r: random.Random, value: str) -> str:
    """The same value with typographic characters, as a word processor may write it."""
    out = []
    for i, c in enumerate(value):
        if i and r.random() < 0.1:
            out.append(r.choice("\u00ad\u200b\u200d\u2060\ufeff"))
        if c == " ":
            c = r.choice(" \u00a0\u202f\u2007")
        elif c == "-":
            c = r.choice("-\u2010\u2011\u2012\u2013\u2014\u2212")
        out.append(c)
    return "".join(out)


def build(r: random.Random) -> tuple[str, list[tuple[int, int]]]:
    """A text, and where the values in it are."""
    text, spans = "", []
    for _ in range(r.randint(1, 6)):
        text += r.choice(SEPARATORS)
        if r.random() < 0.35:
            text += r.choice(NOISE)(r)
            continue
        if r.random() < 0.7:
            value = r.choice(DIGIT_KINDS)(r)
            if r.random() < 0.3:
                value = typeset(r, value)
        else:
            value = r.choice(OTHER_KINDS)(r)
        spans.append((len(text), len(text) + len(value)))
        text += value
    return text + r.choice(["", *SEPARATORS]), spans


def uncovered(text: str, spans: list[tuple[int, int]]) -> list[str]:
    hidden = {i for m in SCRUBBER.find(text) for i in range(m.start, m.end)}
    return [
        text[a:b]
        for a, b in spans
        if any(text[i].isalnum() and i not in hidden for i in range(a, b))
    ]


@pytest.mark.parametrize("seed", range(20))
def test_nothing_of_a_value_survives(seed: int) -> None:
    r = random.Random(seed)
    for _ in range(4_000):
        text, spans = build(r)
        assert uncovered(text, spans) == [], (text, SCRUBBER.scrub(text))


def test_streams_do_the_same() -> None:
    r = random.Random(1)
    for _ in range(3_000):
        text, _ = build(r)
        parts, i = [], 0
        while i < len(text):
            n = r.randint(1, 9)
            parts.append(text[i : i + n])
            i += n
        assert "".join(StreamScrubber(SCRUBBER).scrub_iter(parts)) == SCRUBBER.scrub(text)


def test_values_glued_by_a_character_they_can_contain() -> None:
    """A listed limitation. This keeps the figure in the README honest."""
    r = random.Random(2)
    missed, n = 0, 20_000
    for _ in range(n):
        a, b = (r.choice(DIGIT_KINDS + OTHER_KINDS)(r) for _ in range(2))
        text = a + r.choice(".-/_+:") + b
        missed += bool(uncovered(text, [(0, len(a)), (len(a) + 1, len(text))]))
    assert 0 < missed / n < 0.16, missed / n


def test_a_card_hidden_by_an_earlier_match() -> None:
    # The first four groups are a valid card number by chance.
    text = "4047 0743 4074 5431 0251 8794"
    assert scrub(text) == "[CARD][CARD]"
    assert [(m.start, m.end) for m in find(text)] == [(0, 19), (19, 29)]
    assert "".join(StreamScrubber().scrub_iter(text)) == "[CARD][CARD]"
    # A card inside what looks like a phone number, and one in an IBAN
    assert scrub("+4111 1111 1111 1111") == "[PHONE][CARD]"
    assert scrub("+33 1 2345 4111 1111 1111 1111.") == "[PHONE][CARD]."
    assert scrub("a@b.com\u53f74111 1111 1111 1111") == "[EMAIL][CARD]"
    # A card inside the last one adds nothing.
    assert scrub("4111 1111 1111 1111 1111 111") == "[CARD] 1111 111"


def test_typographic_characters_inside_values() -> None:
    for text, label in [
        ("111.444.777\u201135", "[CPF]"),
        ("111\u00a0444\u202f777\u200735", "[CPF]"),
        ("4111\u00a01111\u00a01111\u00a01111", "[CARD]"),
        ("4111\u20131111\u20131111\u20131111", "[CARD]"),
        ("41\u00ad11111111\u200b111111", "[CARD]"),
        ("GB29\u00a0NWBK\u00a06016\u00a01331\u00a09268\u00a019", "[IBAN]"),
        ("12.345.678/0001\u221295", "[CNPJ]"),
        ("860.324.218\u20101", "[NIT]"),
        ("GODE\u2011561231\u2011GR8", "[RFC]"),
        ("BOXW\u00ad310820HNERXN09", "[CURP]"),
        ("+33\u00a01\u00a023\u00a045\u00a067\u00a089", "[PHONE]"),
        ("415\u2011555\u20112671", "[PHONE]"),
        ("\u202a+1 415 555 2671\u202c", "\u202a[PHONE]\u202c"),
        ("SSN: 123\u201145\u20116789", "SSN: [SSN]"),
        ("social\u00a0security 123-45-6789", "social\u00a0security [SSN]"),
    ]:
        for before, after in [("", ""), ("\U0001f600 ", " x"), ("\u00a0\u200b", "\u00ad.")]:
            assert scrub(before + text + after) == before + label + after, text
            assert "".join(StreamScrubber().scrub_iter(before + text + after)) == (
                before + label + after
            )
    text = "\U0001f600 id 111.444\u200b.777\u201135\u200b!"
    assert [(m.start, m.end) for m in find(text)] == [(5, 20)]
    # Four invisible characters in a row are skipped, not more.
    assert scrub(f"41111111{chr(0x200B) * 4}11111111") == "[CARD]"
    assert "[" not in scrub(f"41111111{chr(0x200B) * 5}11111111")
    # An invisible character can also stand between two values.
    assert scrub("11144477735\u200b4111111111111111") == "[CPF]\u200b[CARD]"


def test_ipv6_right_after_another_value() -> None:
    # `1:fe80::1` could be an address too, hence the missing colon.
    assert scrub("860324218-1:fe80::1") == "[NIT][IPV6]"
    assert scrub("4111111111111111:fe80::1") == "[CARD]:[IPV6]"
    assert scrub("ana@example.com:fe80::1") == "[EMAIL]:[IPV6]"
    assert scrub("NIT:fe80::1, ip:fe80::1") == "NIT:[IPV6], ip:[IPV6]"
    assert scrub("11144477735.4111111111111111") == "[CPF].[CARD]"
