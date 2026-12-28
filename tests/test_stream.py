from __future__ import annotations

import json
import random

import pytest

import synth
from scrubrs import Config, CustomDetector, Pseudonym, Scrubber, StreamScrubber, Tokens, Vault

CUSTOM = [
    CustomDetector("ORDER", r"\bORD-\d+\b", max_len=12),
    CustomDetector("LINE", r"(?m)^secret:.*$", max_len=30),
    CustomDetector("AB", r"(?:ab)+c?", max_len=9),
]
SCRUBBER = Scrubber(Config(custom=CUSTOM))


def corpus(r: random.Random, n: int) -> str:
    """Matches, near misses and fragments, joined with and without separators."""
    makers = [
        lambda: r.choice(["ana@example.com", "a.b@c", "a@b.co.c@d.com", "x@", "a%40b.co"]),
        lambda: r.choice(["10.0.0.1", "1.2.3.4.5", "1.2.3.", "2001:db8::1", "::", "fe80::1:"]),
        lambda: synth.make_card(r, "4", 16),
        lambda: "4111 1111 1111 1111" + r.choice(["", " 123", " 12", "1", ".5"]),
        lambda: r.choice([synth.make_cpf(r), "111.444.777-35", synth.make_cnpj(r)]),
        lambda: "12.ABC.345/01DE-35",
        lambda: synth.make_iban(r, "GB", 22),
        lambda: "GB29 NWBK 6016 1331 9268 19",
        lambda: r.choice(["+44 20 7946 0958", "+1 415 555 2671", "(415) 555-2671", "+"]),
        lambda: r.choice([synth.make_rfc(r, 4), synth.make_nit(r), "BOXW310820HNERXN09"]),
        lambda: r.choice([synth.make_jwt(r), "ey" + "Jab-ey" + "Jcd.x.y", synth.make_aws(r)]),
        lambda: r.choice(synth.make_github(r)),
        lambda: synth.make_pem(r, r.choice(["", "RSA"]), "\n", r.random() < 0.7),
        lambda: r.choice(["ORD-12", "ORD-123456789012", "secret: x", "abababababababc", "ab"]),
        lambda: r.choice(["😀", "é", "日本", "\n", "-----", "word", "eyJ"]),
        lambda: r.choice(["[EMAIL#" + "a" * 16 + "]", "123-45-6789"]),
        lambda: r.choice([r"\n", r"\\t", "%3D", "%20", "%4", "\x1b[31m", r"\x1b[1;3", r"\u00ed"]),
        lambda: "\\",
        lambda: r.choice(["ssn ", "SSN", "className", "ID", "ip:", "%2B1415"]),
        lambda: "+33 1 23 45 67 89 ",
        lambda: r.choice(["4111\u00a01111\u20111111\u00a0", "111.444\u200b.777\u201135", "\u00ad"]),
        lambda: r.choice(["\u200b" * r.randrange(1, 9), "\u00a0", "\u2013"]),
        lambda: "\u202a+1\u00a0415 555 2671",
        lambda: "4047 0743 4074 5431 0251 8794",
        lambda: r.choice([".0", "2001:db8::1", "860324218-1", "4111111111111111", "415-555-2671"]),
        lambda: json.dumps(synth.make_pem(r).split("\n")[: r.randrange(1, 9)]),
        lambda: "".join(r.choice("ab1 .-@:+[]é\n") for _ in range(r.randrange(8))),
    ]  # fmt: skip
    return "".join(r.choice(makers)() + r.choice(["", " ", " ", ", ", "\n", "-"]) for _ in range(n))


def chunks(r: random.Random, text: str, longest: int) -> list[str]:
    out, i = [], 0
    while i < len(text):
        n = r.randint(0, longest)
        out.append(text[i : i + n])
        i += n
    return out


@pytest.mark.parametrize("seed", range(60))
def test_any_chunking_equals_whole_text(seed: int) -> None:
    r = random.Random(seed)
    for _ in range(8):
        text = corpus(r, r.randrange(1, 25))
        expected = SCRUBBER.scrub(text)
        for longest in (1, 3, 17, 200):
            parts = chunks(r, text, longest)
            assert "".join(StreamScrubber(SCRUBBER).scrub_iter(parts)) == expected


def test_a_non_breaking_space_does_not_change_what_came_before() -> None:
    for text in [
        "+234567 89 18:: 1\u00a0",
        "+4420 7946 58@d.om 1\u00a0",
        "+4420 7946 58%40b.K8 \u00a0",
    ]:
        assert "".join(StreamScrubber().scrub_iter(text)) == Scrubber().scrub(text)


def test_every_single_cut() -> None:
    text = corpus(random.Random(99), 40)
    expected = SCRUBBER.scrub(text)
    for cut in range(len(text) + 1):
        assert "".join(StreamScrubber(SCRUBBER).scrub_iter([text[:cut], text[cut:]])) == expected


def test_output_is_always_a_prefix_of_the_final_text() -> None:
    """Nothing emitted early is ever something the whole-text result would redact."""
    r = random.Random(5)
    scrubber = Scrubber(Config(custom=CUSTOM, mode=Pseudonym(b"k" * 16)))
    for _ in range(20):
        text = corpus(r, 20)
        expected = scrubber.scrub(text)
        stream, out = StreamScrubber(scrubber), ""
        for ch in text:
            out += stream.feed(ch)
            assert expected.startswith(out)
        assert out + stream.finish() == expected


def test_stream_with_vault() -> None:
    vault = Vault()
    s = Scrubber(Config(mode=Tokens(vault)))
    text = corpus(random.Random(3), 60)
    safe = "".join(StreamScrubber(s).scrub_iter(chunks(random.Random(4), text, 9)))
    assert vault.restore(safe) == text


def test_ordinary_words_are_not_held_long() -> None:
    stream = StreamScrubber()
    assert stream.feed("Hello wor") == "Hello "
    assert stream.feed("ld, how are") == "world, how "
    assert stream.finish() == "are"


def test_holds_back_until_decided() -> None:
    stream = StreamScrubber()
    assert stream.feed("mail ana@exam") == "mail "
    assert stream.feed("ple.com") == ""
    assert stream.feed(" ok") == "[EMAIL] "
    assert stream.finish() == "ok"


def test_buffer_is_bounded() -> None:
    limit = SCRUBBER.max_match_bytes + 8
    begin = "-----" + "BEGIN PRIVATE KEY-----"
    worst = 0
    for hostile in (begin + "A" * 100_000, "a" * 100_000, "1" * 100_000, "a." * 50_000,
                    "eyJ" + "a" * 100_000, "é" * 50_000, ":" * 100_000):  # fmt: skip
        stream, out = StreamScrubber(SCRUBBER), ""
        for i in range(0, len(hostile), 50):
            out += stream.feed(hostile[i : i + 50])
            worst = max(worst, stream.pending_bytes)
        assert out + stream.finish() == SCRUBBER.scrub(hostile)
    assert worst <= limit


def test_buffer_is_bounded_with_invisible_characters() -> None:
    digits = Scrubber(Config(detectors=["CARD", "PHONE", "SSN"]))
    for hostile in ("\u200b" * 50_000, "1\u200b\u200b\u200b\u200b" * 20_000, "+1\u00a0" * 30_000):
        stream, out, worst = StreamScrubber(digits), "", 0
        for i in range(0, len(hostile), 50):
            out += stream.feed(hostile[i : i + 50])
            worst = max(worst, stream.pending_bytes)
        assert out + stream.finish() == digits.scrub(hostile)
        assert worst < 1_500


def test_finish_ends_the_stream() -> None:
    stream = StreamScrubber()
    stream.feed("ana@example.com")
    assert "ana" not in repr(stream)
    assert stream.finish() == "[EMAIL]"
    assert stream.pending_bytes == 0
    for call in (stream.finish, lambda: stream.feed("x")):
        with pytest.raises(ValueError, match="finished"):
            call()
