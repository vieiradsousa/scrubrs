from __future__ import annotations

import itertools
import random
import string
from collections.abc import Callable

import pytest
from stdnum import iban, luhn
from stdnum.br import cnpj, cpf
from stdnum.co import nit
from stdnum.mx import curp, rfc

import synth
from scrubrs import DETECTORS, Config, CustomDetector, Scrubber, find, max_match_bytes, scrub

R = random.Random(20261226)


def only(kind: str, **kw: bool) -> Scrubber:
    return Scrubber(Config(detectors=[kind], **kw))  # type: ignore[arg-type]


def kinds(text: str) -> list[tuple[str, str]]:
    return [(m.kind, text[m.start : m.end]) for m in find(text)]


def agree(kind: str, oracle: Callable[[str], bool], values: list[str], **kw: bool) -> int:
    """Check that scrubrs and the oracle agree on each value; count the valid ones."""
    s = only(kind, **kw)
    valid = 0
    for v in values:
        expected = [(kind, 0, len(v))] if oracle(v) else []
        assert s.find(v) == expected, v
        valid += bool(expected)
    return valid


def mutations(v: str) -> list[str]:
    """`v` with each digit in turn replaced by each other digit."""
    return [
        v[:i] + d + v[i + 1 :]
        for i, c in enumerate(v)
        if c.isdigit()
        for d in string.digits
        if d != c
    ]


def test_cpf_against_stdnum() -> None:
    good = [synth.make_cpf(R) for _ in range(300)]
    assert agree("CPF", cpf.is_valid, good) == 300
    agree("CPF", cpf.is_valid, [m for v in good[:30] for m in mutations(v)])
    agree("CPF", cpf.is_valid, [synth.pick(R, string.digits, 11) for _ in range(5000)])
    assert agree("CPF", cpf.is_valid, [cpf.format(v) for v in good]) == 300


@pytest.mark.parametrize("chars", [string.digits, string.digits + string.ascii_uppercase])
def test_cnpj_against_stdnum(chars: str) -> None:
    good = [synth.make_cnpj(R, chars) for _ in range(300)]
    assert agree("CNPJ", cnpj.is_valid, good) == 300
    agree("CNPJ", cnpj.is_valid, [m for v in good[:30] for m in mutations(v)])
    assert agree("CNPJ", cnpj.is_valid, [cnpj.format(v) for v in good]) == 300


def test_official_cnpj_examples() -> None:
    # Receita Federal's FAQ on the alphanumeric CNPJ, questions 14 and 17
    assert kinds("12.ABC.345/01DE-35") == [("CNPJ", "12.ABC.345/01DE-35")]
    assert kinds("12.345.678/0001-95") == [("CNPJ", "12.345.678/0001-95")]
    assert kinds("12.ABC.345/01DE-34") == []


def test_nit_against_stdnum() -> None:
    good = [synth.make_nit(R) for _ in range(300)]
    assert agree("NIT", nit.is_valid, good) == 300
    agree("NIT", nit.is_valid, [m for v in good[:30] for m in mutations(v)])
    assert agree("NIT", nit.is_valid, [nit.format(v) for v in good]) == 300


@pytest.mark.parametrize("letters", [3, 4])
def test_rfc_against_stdnum(letters: int) -> None:
    def oracle(v: str) -> bool:
        return bool(rfc.is_valid(v, validate_check_digits=True))

    made = [synth.make_rfc(R, letters) for _ in range(400)]
    # stdnum also rejects a list of rude words, which scrubrs does not
    good = [v for v in made if oracle(v)]
    assert len(good) > 380
    assert agree("RFC", oracle, good) == len(good)
    agree("RFC", oracle, [m for v in good[:30] for m in mutations(v)])


def test_rfc_without_check_digit() -> None:
    # The example of a wrong check digit in python-stdnum's documentation
    assert find("VACE460910SX6") == []
    assert only("RFC", rfc_check_digit=False).scrub("VACE-460910-SX6") == "[RFC]"


def test_curp_against_stdnum() -> None:
    good = [v for v in (synth.make_curp(R) for _ in range(300)) if curp.is_valid(v)]
    assert len(good) > 250
    assert agree("CURP", curp.is_valid, good) == len(good)
    agree("CURP", curp.is_valid, [m for v in good[:30] for m in mutations(v)])


def test_iban_against_stdnum_for_every_country() -> None:
    registry = {info: sum(int(n) for n in _lengths(props["bban"])) for info, props in _countries()}
    assert len(registry) > 85
    s = only("IBAN")
    for country, bban_length in registry.items():
        v = synth.make_iban(R, country, bban_length + 4)
        assert iban.mod_97_10.is_valid(v[4:] + v[:4])
        assert s.find(v) == [("IBAN", 0, len(v))], v
        spaced = " ".join(v[i : i + 4] for i in range(0, len(v), 4))
        assert s.scrub(f"to {spaced} today") == "to [IBAN] today", v
        for bad in mutations(v)[:20]:
            assert s.find(bad) == [], bad
        for wrong_length in (bban_length + 3, bban_length + 5):
            assert s.find(synth.make_iban(R, country, wrong_length)) == []
    # No other pair of letters is accepted.
    for a in string.ascii_uppercase:
        for b in string.ascii_uppercase:
            if a + b not in registry:
                assert not any(s.find(synth.make_iban(R, a + b, n)) for n in range(15, 34))


def _countries() -> list[tuple[str, dict[str, str]]]:
    found = []
    for a in string.ascii_uppercase:
        for b in string.ascii_uppercase:
            info = iban._ibandb.info(a + b)
            if info and info[0][1]:
                found.append((a + b, info[0][1]))
    return found


def _lengths(bban: str) -> list[str]:
    return [
        part.rstrip("!")
        for part in bban.replace("n", " ").replace("a", " ").replace("c", " ").split()
    ]


CARDS = [("4", 16), ("4", 19), ("51", 16), ("2221", 16), ("34", 15), ("37", 15), ("6011", 16),
         ("65", 16), ("3528", 16), ("36", 14), ("62", 16), ("62", 19), ("6362970", 16)]  # fmt: skip


@pytest.mark.parametrize(("prefix", "length"), CARDS)
def test_cards(prefix: str, length: int) -> None:
    good = [synth.make_card(R, prefix, length) for _ in range(50)]
    assert agree("CARD", luhn.is_valid, good) == 50
    agree(
        "CARD",
        luhn.is_valid,
        [m for v in good[:5] for m in mutations(v[len(prefix) :]) for m in [prefix + m]],
    )
    if length == 16:
        for sep in " -":
            v = sep.join(good[0][i : i + 4] for i in range(0, 16, 4))
            assert scrub(f"card {v} 12/30") == "card [CARD] 12/30"


def test_card_with_impossible_prefix_or_length() -> None:
    for prefix, length in [("1", 16), ("9", 16), ("0", 16), ("51", 15), ("34", 16)]:
        assert only("CARD").find(synth.make_card(R, prefix, length)) == []


def test_ssn_structure() -> None:
    s = only("SSN", ssn_requires_context=False)
    assert s.scrub("123-45-6789, 001-01-0001") == "[SSN], [SSN]"
    for bad in ["000-45-6789", "666-45-6789", "900-45-6789", "123-00-6789", "123-45-0000",
                "123456789", "123 45 6789", "9123-45-6789", "123-45-6789-1"]:  # fmt: skip
        assert s.find(bad) == [], bad


def test_ssn_needs_a_word_nearby() -> None:
    number = "123-45-6789"
    for text in (
        f"SSN: {number}",
        f'{{"employeeSsn": "{number}"}}',
        f"social security no. {number}",
        f"{number} (SSN)",
        f"user_ssn={number}",
        f"SSN{number}",
    ):
        assert scrub(text) == text.replace(number, "[SSN]")
    # One heading is enough for a list, however long.
    assert scrub("ssn\n" + f"{number}\n" * 50) == "ssn\n" + "[SSN]\n" * 50
    for text in (number, f"order {number}", f"className {number}", "ssn" + " " * 70 + number):
        assert scrub(text) == text
        assert only("SSN", ssn_requires_context=False).scrub(text) == text.replace(number, "[SSN]")


@pytest.mark.parametrize(
    "number",
    ["+14155552671", "+1 415-555-2671", "+1 (415) 555-2671", "(415) 555-2671", "415-555-2671",
     "415.555.2671", "1-415-555-2671", "+44 20 7946 0958", "+33 1 23 45 67 89",
     "+55 11 91234-5678", "(11) 91234-5678", "+52 55 1234 5678", "+57 601 1234567"],
)  # fmt: skip
def test_phones(number: str) -> None:
    assert kinds(f"tel {number}, thanks") == [("PHONE", number)]


@pytest.mark.parametrize(
    "text",
    [
        "4155552671",
        "415 555 2671",
        "+1 415",
        "2026-12-26 +0000",
        "115-555-2671",
        "+1 415 555 26711",
    ],
)
def test_not_phones(text: str) -> None:
    assert find(text) == []


def test_ip_addresses() -> None:
    assert scrub("10.0.0.1-10.0.0.9,255.255.255.255/24") == "[IPV4]-[IPV4],[IPV4]/24"
    for bad in ["256.1.1.1", "1.2.3", "1.2.3.4.5", "v1.2.3.4", "01.2.3.4", "1.2.3.256"]:
        assert find(bad) == [], bad
    for v in ["2001:db8::1", "::1", "fe80::", "2001:db8:0:0:0:0:2:1", "::ffff:10.0.0.1"]:
        assert kinds(f"from {v} port 1") == [("IPV6", v)]
    assert scrub("[::1]:443 fe80::1%eth0") == "[[IPV6]]:443 [IPV6]%eth0"
    for bad in ["10:20:30", "00:11:22:33:44:55", "::", "a::b", "1:2:3:4:5:6:7:8:9", "std::add"]:
        assert find(bad) == [], bad


def test_emails() -> None:
    for v in ["a@b.co", "first.last+tag@sub.example.com", "o'neil@example.com", "josé@exämple.com",
              "x@example.xn--p1ai", "ana%40example.com"]:  # fmt: skip
        assert kinds(f"<{v}>.") == [("EMAIL", v)]
    assert scrub("user=ana@example.com;'bob@example.com'") == "user=[EMAIL];'[EMAIL]'"
    for bad in ["a@b", "@example.com", "a@.com", "a@b.c", "root@localhost", "a b@"]:
        assert find(bad) == [], bad


def test_secrets() -> None:
    assert kinds(f"key={synth.make_aws(R)}!")[0][0] == "AWS_ACCESS_KEY_ID"
    for token in synth.make_github(R):
        assert kinds(f"https://x:{token}@h") == [("GITHUB_TOKEN", token)]
    jwt = synth.make_jwt(R)
    assert kinds(f"Bearer {jwt}") == [("JWT", jwt)]
    assert kinds(f"sess-{jwt};") == [("JWT", jwt)]
    # Three dotted parts whose first is not a header with "alg"
    assert find("eyJ" + "hYmMiOjF9.abc.def") == []


@pytest.mark.parametrize("label", ["", "RSA", "EC", "OPENSSH", "ENCRYPTED"])
@pytest.mark.parametrize("newline", ["\n", "\r\n", "\\n", " "])
def test_private_keys(label: str, newline: str) -> None:
    pem = synth.make_pem(R, label, newline)
    assert scrub(f"a {pem} b") == "a [PRIVATE_KEY] b"
    cut = synth.make_pem(R, label, newline, end=False)
    assert scrub(f"a {cut}") == "a [PRIVATE_KEY]"


def test_private_key_with_headers() -> None:
    first, rest = synth.make_pem(R, "RSA").split("\n", 1)
    pem = f"{first}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011AABB\n\n{rest}"
    assert scrub(pem) == "[PRIVATE_KEY]"


def test_public_certificates_are_left() -> None:
    pem = synth.make_pem(R, "X").replace("X PRIVATE KEY", "CERTIFICATE")
    assert only("PRIVATE_KEY").find(pem) == []


def test_each_detector_can_be_switched() -> None:
    samples = {
        "PRIVATE_KEY": synth.make_pem(R),
        "JWT": synth.make_jwt(R),
        "GITHUB_TOKEN": synth.make_github(R)[0],
        "AWS_ACCESS_KEY_ID": synth.make_aws(R),
        "EMAIL": "ana@example.com",
        "IBAN": synth.make_iban(R, "DE", 22),
        "CARD": synth.make_card(R, "4", 16),
        "CPF": synth.make_cpf(R),
        "CNPJ": synth.make_cnpj(R),
        "CURP": "BOXW310820HNERXN09",
        "RFC": "GODE561231GR8",
        "NIT": synth.make_nit(R),
        "SSN": "123-45-6789",
        "PHONE": "+14155552671",
        "IPV4": "10.0.0.1",
        "IPV6": "2001:db8::1",
    }
    assert tuple(samples) == DETECTORS
    for kind, value in samples.items():
        needed = "SSN " if kind == "SSN" else ""
        assert only(kind).scrub(needed + value) == f"{needed}[{kind}]"
        rest = [d for d in DETECTORS if d != kind]
        assert kind not in {m.kind for m in Scrubber(Config(detectors=rest)).find(value)}
        assert len(value.encode()) <= max_match_bytes(kind)
    assert Scrubber(Config(detectors=[])).find(" ".join(samples.values())) == []


def test_overlaps_are_resolved_leftmost_longest_then_by_priority() -> None:
    config = Config(
        detectors=["EMAIL"],
        custom=[
            CustomDetector("SHORT", r"id-\d"),
            CustomDetector("LONG", r"id-\d+"),
            CustomDetector("TWIN", r"id-\d+"),
            CustomDetector("LATER", r"\d+x"),
        ],
    )
    s = Scrubber(config)
    assert s.scrub("id-1") == "[SHORT]"
    assert s.scrub("id-12") == "[LONG]"
    assert s.scrub("id-12x") == "[LONG]x"
    assert s.scrub("id-12@example.com") == "[EMAIL]"


def test_indices_are_code_points() -> None:
    text = "é😀 ana@example.com 日本 😀10.0.0.1"
    assert kinds(text) == [("EMAIL", "ana@example.com"), ("IPV4", "10.0.0.1")]


def test_lone_surrogates() -> None:
    text = "\ud800 ana@example.com \udfff"
    assert kinds(text) == [("EMAIL", "ana@example.com")]
    assert scrub(text) == "\ufffd [EMAIL] \ufffd"


def test_known_misses_and_known_false_positives() -> None:
    """What the README lists as limitations is still true."""
    for missed in ["Ana Souza, Rua das Flores 12", "born 1990-01-31", "4155552671", "123456789",
                   "root@localhost", "12abc34501de35", "860324218", "123-45-6789",
                   "111.444\\u2011777-35", "\uff11\uff11\uff11.444.777-35"]:  # fmt: skip
        assert find(missed) == [], missed
    # A version in a path and a package specifier have the shape of a value.
    assert scrub("/opt/lib-1.2.3.4/") == "/opt/lib-[IPV4]/"
    assert scrub("foo@1.2.3-rc.beta") == "[EMAIL]"
    # An apostrophe can be part of a local part, so this takes in the `b'`.
    assert scrub("b'ana@example.com'") == "[EMAIL]'"
    assert kinds("version 1.2.3.4") == [("IPV4", "1.2.3.4")]
    assert kinds("icon@2x.png") == [("EMAIL", "icon@2x.png")]
    assert kinds("git@github.com:org/repo") == [("EMAIL", "git@github.com")]


def test_bad_config() -> None:
    for bad in (
        {"detectors": ["NAME"]},
        {"detectors": ["LITERAL"]},
        {"custom": [CustomDetector("EMAIL", "x")]},
        {"custom": [CustomDetector("lower", "x")]},
        {"custom": [CustomDetector("X", "x*")]},
        {"custom": [CustomDetector("X", "(")]},
        {"custom": [CustomDetector("X", "x", max_len=10**6)]},
    ):
        with pytest.raises(ValueError):
            Scrubber(Config(**bad))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Config(detectors="EMAIL")
    with pytest.raises(TypeError):
        Scrubber(Config(mode="label"))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        scrub(b"x")  # type: ignore[arg-type]


def joined(value: str, sizes: tuple[int, ...], separators: tuple[str, ...]) -> str:
    out, i = "", 0
    for n, sep in zip(sizes, (*separators, ""), strict=True):
        out += value[i : i + n] + sep
        i += n
    assert i == len(value)
    return out


@pytest.mark.parametrize(
    ("kind", "sizes", "make", "slash"),
    [
        ("CPF", (3, 3, 3, 2), synth.make_cpf, None),
        ("CNPJ", (2, 3, 3, 4, 2), synth.make_cnpj, 2),
        ("CNPJ", (2, 3, 3, 4, 2), lambda _: "12ABC34501DE35", 2),
        ("CARD", (4, 4, 4, 4), lambda r: synth.make_card(r, "4", 16), None),
        ("CARD", (4, 4, 4, 4, 3), lambda r: synth.make_card(r, "4", 19), None),
        ("CARD", (4, 6, 5), lambda r: synth.make_card(r, "37", 15), None),
        ("CARD", (4, 6, 4), lambda r: synth.make_card(r, "36", 14), None),
        ("IBAN", (4, 4, 4, 4, 4, 2), lambda r: synth.make_iban(r, "DE", 22), None),
        ("RFC", (4, 6, 3), lambda r: "GODE561231GR8", None),
        ("RFC", (3, 6, 3), lambda r: "MAB9307148T4", None),
        ("CURP", (4, 6, 6, 2), lambda r: "BOXW310820HNERXN09", None),
    ],
)
def test_every_combination_of_separators(
    kind: str, sizes: tuple[int, ...], make: Callable[[random.Random], str], slash: int | None
) -> None:
    choices = [
        ["", " ", ".", "-", "\u00a0", "\u2011", *(["/"] if i == slash else [])]
        for i in range(len(sizes) - 1)
    ]
    if len(choices) > 4:
        choices = [[c for c in options if c.isascii()] for options in choices]
    s = only(kind)
    for separators in itertools.product(*choices):
        value = joined(make(R), sizes, separators)
        text = f"id {value}, x"
        assert s.scrub(text) == f"id [{kind}], x", text
        assert scrub(text) == f"id [{kind}], x", text


def test_a_nit_has_only_its_usual_forms() -> None:
    # With a single check digit, one in ten numbers in groups would match.
    for text in ["860324218-1", "860.324.218-1", "860.324.218\u20111"]:
        assert scrub(text) == "[NIT]"
    for text in ["860 324 218-1", "860-324-218-1", "860.324 218-1", "860 324 218 1", "8603242181"]:
        assert only("NIT").scrub(text) == text


def test_shapes_that_only_look_grouped() -> None:
    # Unusual groupings must not be a part of something longer.
    assert scrub("111 444 777-35") == "[CPF]"
    for text in ["7-111 444 777-35", "111 444 777-35-1", "2026-12-28-102030-123456"]:
        assert scrub(text) == text
    # Addresses have the groups of a CPF, times and words those of a CNPJ.
    assert only("CPF").scrub("111.144.177.35 111.44.477.735") == "111.144.177.35 111.44.477.735"
    s = only("CNPJ")
    for i in range(1_000):
        for text in (f"20261228-{i:06}", f"20261228 {i:06}", f"TO THE NEW YORK {i % 100:02}"):
            assert s.scrub(text) == text
