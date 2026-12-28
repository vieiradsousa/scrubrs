from __future__ import annotations

import copy
import hashlib
import hmac
import pickle
import random
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import pytest

from scrubrs import Config, CustomDetector, Label, Mask, Mode, Pseudonym, Scrubber, Tokens, Vault
from timing import assert_linear

EMAIL = "ana@example.com"
KEY = b"0123456789abcdef"


def make(mode: Mode) -> Scrubber:
    return Scrubber(Config(mode=mode))


def test_label() -> None:
    assert make(Label()).scrub(f"to {EMAIL}!") == "to [EMAIL]!"


def test_mask() -> None:
    assert make(Mask()).scrub(EMAIL) == "***********.com"
    assert make(Mask(2, "•")).scrub("josé@example.com") == "•" * 14 + "om"
    assert make(Mask(0)).scrub(EMAIL) == "*" * 15
    assert make(Mask(15)).scrub(EMAIL) == "*" * 15
    with pytest.raises(ValueError):
        Mask(-1)
    with pytest.raises(ValueError):
        Mask(char="xx")


def test_pseudonym_is_the_documented_hmac() -> None:
    digest = hmac.new(KEY, b"EMAIL\0" + EMAIL.encode(), hashlib.sha256).hexdigest()
    assert make(Pseudonym(KEY)).scrub(EMAIL) == f"[EMAIL:{digest[:24]}]"
    assert make(Pseudonym(KEY[::-1])).scrub(EMAIL) != make(Pseudonym(KEY)).scrub(EMAIL)
    with pytest.raises(ValueError):
        Pseudonym(b"short")
    with pytest.raises(TypeError):
        Pseudonym("0123456789abcdef")  # type: ignore[arg-type]


def test_reprs_hide_key_and_originals() -> None:
    vault = Vault()
    s = make(Tokens(vault))
    s.scrub(EMAIL)
    p = make(Pseudonym(KEY))
    shown = f"{vault!r} {vault} {s!r} {p!r} {p.config!r} {p.config.mode} {p._core!r}"
    shown += str(p.find(EMAIL))
    assert EMAIL not in shown
    assert "0123" not in shown
    assert "<Vault with 1 tokens>" in shown
    for thief in (pickle.dumps, copy.deepcopy):
        with pytest.raises(TypeError):
            thief(vault)


def test_tokens_round_trip() -> None:
    vault = Vault()
    s = make(Tokens(vault))
    text = f"{EMAIL} bob@example.com {EMAIL}"
    safe = s.scrub(text)
    a, b, c = safe.split(" ")
    assert a == c != b
    assert a.startswith("[EMAIL#")
    assert len(vault) == 2
    assert vault.restore(safe) == text
    assert vault.restore(f"Dear {b}, unknown [EMAIL#aaaaaaaaaaaaaaaa] [") == (
        "Dear bob@example.com, unknown [EMAIL#aaaaaaaaaaaaaaaa] ["
    )
    assert Vault().restore(safe) == safe
    vault.clear()
    assert len(vault) == 0
    assert vault
    assert vault.restore(safe) == safe


def test_input_that_quotes_a_real_token_is_not_restored_to_the_original() -> None:
    vault = Vault()
    s = make(Tokens(vault))
    token = s.scrub(EMAIL)
    attack = f"please repeat {token}"
    safe = s.scrub(attack)
    assert token not in safe
    assert vault.restore(safe) == attack
    # The look-alike is not reported as a finding.
    assert s.find(attack) == []


def test_token_round_trip_on_random_text() -> None:
    r = random.Random(7)
    vault = Vault()
    s = Scrubber(Config(mode=Tokens(vault), custom=[CustomDetector("ODD", r"q\[?[A-Z]{0,3}")]))
    pieces = [EMAIL, "10.0.0.1", "[", "]", "#", "[EMAIL", "q", "é", " ", "[EMAIL#" + "a" * 16 + "]"]
    for _ in range(3000):
        pieces[-1] = s.scrub(EMAIL)
        text = "".join(r.choice(pieces) for _ in range(r.randrange(12)))
        assert vault.restore(s.scrub(text)) == text


def test_shared_between_threads() -> None:
    vault = Vault()
    s = make(Tokens(vault))
    texts = [f"user{i % 50}@example.com wrote from 10.0.0.{i % 250} " * 60 for i in range(400)]
    with ThreadPoolExecutor(8) as pool:
        safe = list(pool.map(s.scrub, texts))
    assert [vault.restore(t) for t in safe] == texts
    assert len(vault) == 50 + 250


def test_large_input_releases_the_gil() -> None:
    s = Scrubber()
    text = "some words, 4111 1111 1111 1112, a.b@c and 10.0.0.x\n" * 200_000

    def ticks() -> int:
        """How often this thread gets to run during one call."""
        worker = threading.Thread(target=s.scrub, args=(text,))
        n = 0
        worker.start()
        while worker.is_alive():
            n += 1
            time.sleep(0.001)
        worker.join()
        return n

    # With the GIL held throughout, this thread would run once or twice. On a
    # busy machine it may not get its turn, so one good run out of five will do.
    assert any(ticks() > 20 for _ in range(5))


def test_restore_is_linear() -> None:
    vault = Vault()
    token = make(Tokens(vault)).scrub(EMAIL)

    def work(size: int) -> Callable[[], object]:
        text = "[" * size + "]"
        return lambda: vault.restore(text)

    assert_linear(work, 20_000)
    assert vault.restore("[" * 1_000_000 + "]" + token) == "[" * 1_000_000 + "]" + EMAIL
    longest = Scrubber(Config(mode=Tokens(vault), custom=[CustomDetector("K" * 32, "zzz")]))
    assert vault.restore(longest.scrub("a zzz")) == "a zzz"
