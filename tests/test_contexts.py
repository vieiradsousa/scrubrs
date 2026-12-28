"""Every detector against every surrounding, on both sides of the value."""

from __future__ import annotations

import json
import random

import pytest

import synth
from scrubrs import (
    DETECTORS,
    Config,
    CustomDetector,
    Match,
    Scrubber,
    StreamScrubber,
    Tokens,
    Vault,
    find,
    max_match_bytes,
    scrub,
)

R = random.Random(20261228)
VALUES = {
    "PRIVATE_KEY": [synth.make_pem(R), synth.make_pem(R, "RSA")],
    "JWT": [synth.make_jwt(R)],
    "GITHUB_TOKEN": synth.make_github(R),
    "AWS_ACCESS_KEY_ID": [synth.make_aws(R)],
    "EMAIL": ["ana@example.com"],
    "IBAN": [synth.make_iban(R, "DE", 22), "GB29 NWBK 6016 1331 9268 19"],
    "CARD": [synth.make_card(R, "4", 16), "4111 1111 1111 1111"],
    "CPF": ["11144477735", "111.444.777-35", "111 444 777 35"],
    "CNPJ": ["12345678000195", "12.345.678/0001-95", "12ABC34501DE35", "12.ABC.345/01DE-35"],
    "CURP": ["BOXW310820HNERXN09"],
    "RFC": ["GODE561231GR8", "MAB9307148T4"],
    "NIT": ["860324218-1", "860.324.218-1"],
    "SSN": ["123-45-6789"],
    "PHONE": ["+14155552671", "415-555-2671", "+33 1 23 45 67 89"],
    "IPV4": ["10.0.0.1"],
    "IPV6": ["2001:db8::1", "fe80::1"],
}
BEFORE = ["", " ", "\n", r"\n", r"\t", r"\r\n", r"\\n", r"\x3d", r"\u003d", "%3D", "%20", "%0A",
          "\x1b[31m", "\x1b[1;31m", r"\x1b[31m", r"\u001b[31m", "ID", "号", '"', "'", "=", "(",
          ",", ";", "|", "&", "<", "[", "/", "ip:", "source:"]  # fmt: skip
AFTER = ["", " ", "\n", r"\n", r"\t", r"\r\n", r"\\n", r"\x3d", r"\u003d", "%3D", "%20", "%0A",
         "\x1b[0m", r"\x1b[0m", r"\u001b[0m", "ID", "号", '"', "'", "=", ")",
         ",", ";", "|", "&", ">", "]", ".", ":", "?"]  # fmt: skip
ANY_SSN = Scrubber(Config(ssn_requires_context=False))
# Characters that a detector takes in although they belong to the surroundings.
SWALLOWED = {
    ("EMAIL", "ID"),
    ("EMAIL", "号"),
    ("EMAIL", r"\\n"),
    ("JWT", "ID"),
    ("GITHUB_TOKEN", "ID"),
    ("JWT", "."),
    ("GITHUB_TOKEN", "."),
}


def test_all_detectors_are_covered() -> None:
    assert tuple(VALUES) == DETECTORS


@pytest.mark.parametrize("kind", DETECTORS)
def test_matrix(kind: str) -> None:
    for value in VALUES[kind]:
        for before in BEFORE:
            # An IPv6 address could not be told from code such as `cafe::1`.
            if (kind, before) == ("IPV6", "ID") and value[0].isalpha():
                continue
            for after in AFTER:
                text = f"{before}{value}{after}"
                matches = ANY_SSN.find(text)
                assert [m.kind for m in matches] == [kind], text
                _, start, end = matches[0]
                exact = (len(before), len(before) + len(value))
                assert start <= exact[0] and end >= exact[1], text
                if (kind, before) not in SWALLOWED:
                    assert start == exact[0], text
                if (kind, after) not in SWALLOWED:
                    assert end == exact[1], text
                stream = StreamScrubber(ANY_SSN)
                assert "".join(stream.scrub_iter(text)) == ANY_SSN.scrub(text)


def test_label_directly_before_a_value() -> None:
    assert scrub("CPF11144477735") == "CPF[CPF]"
    assert scrub("CNPJ12ABC34501DE35") == "CNPJ[CNPJ]"
    assert scrub("SSN123-45-6789") == "SSN[SSN]"
    assert scrub("x1y4111111111111111z2") == "x1y[CARD]z2"
    # A version, not an address
    assert scrub("v1.2.3.4 1.2.3.4rc1") == "v1.2.3.4 1.2.3.4rc1"


def test_dumps_and_repr() -> None:
    data = {"a": "x\n11144477735\t10.0.0.1", "e": "maría.lopez@example.com\nana@bücher.de"}
    out = scrub(json.dumps(data))
    assert json.loads(out) == {"a": "x\n[CPF]\t[IPV4]", "e": "[EMAIL]\n[EMAIL]"}
    assert scrub(repr(data)) == r"{'a': 'x\n[CPF]\t[IPV4]', 'e': '[EMAIL]\n[EMAIL]'}"
    assert scrub(json.dumps("<ana@b\u00fccher.de>").replace("<", r"\u003c")) == r'"\u003c[EMAIL]>"'


def test_emails_with_unusual_characters() -> None:
    for v in [
        "ana@example.com2",
        "ana@my_host.example.com",
        "ana&bob@example.com",
        "a!#$*^~b@b.co",
    ]:
        assert find(v) == [Match("EMAIL", 0, len(v))], v


def test_phone_does_not_swallow_the_next_value() -> None:
    phone = "+33 1 23 45 67 89"
    for value, label in [
        ("111.444.777-35", "[CPF]"),
        ("11144477735", "[CPF]"),
        ("111 444 777 35", "[CPF]"),
        ("4111 1111 1111 1111", "[CARD]"),
        ("4111111111111111", "[CARD]"),
        ("860324218-1", "[NIT]"),
        ("10.0.0.1", "[IPV4]"),
        ("415-555-2671", "[PHONE]"),
        ("2026-12-28", "2026-12-28"),
    ]:
        assert scrub(f"{phone} {value}").removesuffix(label) == "[PHONE] ", value
    # Here `22` could belong to either.
    assert scrub(f"{phone} 22ana@example.com") == "[PHONE][EMAIL]"
    assert scrub(f"ssn {phone} 123-45-6789") == "ssn [PHONE] [SSN]"
    assert scrub(f"{phone} 123-45-6789") == "[PHONE] 123-45-6789"


def test_decimal_suffix() -> None:
    for value, kind in [
        ("4111111111111111", "CARD"),
        ("11144477735", "CPF"),
        ("12345678000195", "CNPJ"),
    ]:
        for suffix in (".0", ".00", ".5"):
            assert scrub(value + suffix) == f"[{kind}]{suffix}"
    assert scrub("0.4111111111111111") == "0.4111111111111111"


def long_jwt(where: int, size: int) -> str:
    parts = synth.make_jwt(R).split(".")
    parts[where] += synth.pick(R, "abcXYZ019-_", size)
    return ".".join(parts)


@pytest.mark.parametrize("size", [16_000, 16_384, 20_000, 70_000])
def test_long_secrets_leave_nothing_behind(size: int) -> None:
    ghs = "gh" + "s_" + "123456_"
    lines = [synth.make_pem(R).split("\n")[0]]
    lines += [synth.pick(R, "abcdefXYZ+/0189", 64) for _ in range(size // 30)]
    pem = "\n".join([*lines, synth.make_pem(R).split("\n")[-1]])
    values = {
        "JWT": [long_jwt(i, size) for i in range(3)],
        "GITHUB_TOKEN": [ghs + long_jwt(1, size), "gh" + "p_" + "a1" * size],
        "PRIVATE_KEY": [
            pem,
            "\n".join(lines),
            pem.replace("\n", r"\n"),
            lines[0] + "\n" + "Ab1/" * size + "\n" + synth.make_pem(R).split("\n")[-1],
        ],
    }
    vault = Vault()
    tokens = Scrubber(Config(mode=Tokens(vault)))
    for kind, secrets in values.items():
        for secret in secrets:
            text = f"a {secret} b"
            out = scrub(text)
            assert out.replace(f"[{kind}]", "") == "a  b", (kind, len(secret), len(out))
            assert out.count("[") <= len(secret) // max_match_bytes(kind) + 2
            safe = tokens.scrub(text)
            assert vault.restore(safe) == text
            chunks = [text[i : i + 5000] for i in range(0, len(text), 5000)]
            assert "".join(StreamScrubber().scrub_iter(chunks)) == out


def test_jwt_variants() -> None:
    head, body, sig = synth.make_jwt(R).split(".")
    assert scrub(f"a {head}.{body} b") == "a [JWT] b"
    assert scrub(f"a {head}..{body}.{sig}.{sig} b") == "a [JWT] b"
    assert scrub(f"a {head} b") == f"a {head} b"


def test_private_key_layouts() -> None:
    pem = synth.make_pem(R, "RSA")
    lines = pem.split("\n")
    first, *body, last = lines
    headers = ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC," + "0A" * 16, ""]
    stamp = "2026-12-28T10:00:00.123Z INFO [worker-1] "
    layouts = {
        "json list": json.dumps(lines),
        "json list, indented": json.dumps(lines, indent=4),
        "repr of a list": repr(lines),
        "repr of lines with ends": repr([line + "\n" for line in lines]),
        "quoted": "\n".join("> " + line for line in lines),
        "logged line by line": "\n".join(stamp + line for line in lines),
        "percent encoded": pem.replace("\n", "%0A").replace(" ", "%20"),
        "form encoded": pem.replace("+", "%2B").replace("\n", "%0D%0A").replace(" ", "+"),
        "headers": "\n".join([first, *headers, *body, last]),
        "headers, no end": "\n".join([first, *headers, *body]),
        "quoted, no end": "\n".join("> " + line for line in lines[:-1]),
        "json list, no end": json.dumps(lines[:-1]),
        "logged, no end": "\n".join(stamp + line for line in lines[:-1]),
        "cut in a line": "\n".join(lines[:4])[:-7],
        "16 columns": "\n".join([first, *("abcdEFGH01234567",) * 40, last]),
    }
    for name, text in layouts.items():
        out = scrub(f"start {text}")
        assert out.count("[PRIVATE_KEY]") == 1, (name, out)
        for line in body:
            for i in range(len(line) - 8):
                assert line[i : i + 8] not in out, (name, out)
        assert "abcdEFGH" not in out
        assert "".join(StreamScrubber().scrub_iter(f"start {text}")) == out


def test_text_after_a_key_without_end_is_kept() -> None:
    cut = synth.make_pem(R, end=False)
    assert scrub(f"{cut}\nnext line, ok") == "[PRIVATE_KEY]\nnext line, ok"
    begin = cut.split("\n")[0]
    assert scrub(f"{begin} is how it starts") == f"{begin} is how it starts"


def test_ipv6_after_a_colon() -> None:
    assert scrub("ip:2001:db8::1 face: fe80::1 host::") == "ip:[IPV6] face: [IPV6] host::"
    assert scrub("std::add foo::1 decade::f2()") == "std::add foo::1 decade::f2()"


def test_custom_detectors_see_the_raw_text() -> None:
    s = Scrubber(Config(detectors=[], custom=[CustomDetector("NL", r"\\n")]))
    assert s.scrub(r"a\nb") == "a[NL]b"
