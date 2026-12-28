"""Time must grow in proportion to the input, also for input made to be slow."""

from __future__ import annotations

import random
import sys
import time
from collections.abc import Callable

import pytest

import synth
from scrubrs import Config, CustomDetector, Scrubber, StreamScrubber
from timing import assert_linear, cpu_seconds

SCRUBBER = Scrubber(Config(custom=[CustomDetector("EVIL", r"(?:x+x+)+y", max_len=64)]))
BEGIN = "-----" + "BEGIN PRIVATE KEY-----"
HOSTILE = {
    "letters": "a",
    "digits": "1",
    "spaced digits": "1 ",
    "x": "x",
    "dotted": "a.",
    "hyphenated": "a-",
    "at signs": "a@",
    "domains": "a@a.a.",
    "percent": "a%40",
    "colons": ":",
    "hex groups": "a:",
    "dashes": "-",
    "pem begin": BEGIN,
    "pem begin and key": BEGIN + "A" * 64,
    "jwt starts": "eyJ" + "a-",
    "jwt starts with dots": "eyJ" + "a.",
    "jwt wrong header": "eyJ" + "a-" + "eyJ" + "a.a.a-",
    "jwt headers": synth.make_jwt(random.Random(1)).split(".")[0] + "-",
    "jwt headers with dots": synth.make_jwt(random.Random(1)).split(".")[0] + ".",
    "pem begin and prose": BEGIN + " some words and more considerations ",
    "pem begin and quiet": BEGIN + "." * 290,
    "ansi": "\x1b[1;1;1;1;1;1;1;1;1;1m",
    "ansi parameters": "1;",
    "backslashes": "\\",
    "escaped letters": "\\u00ed",
    "newline escapes": "\\n",
    "percent codes": "%3D",
    "ssn": "123-45-6789 ",
    "phone and digits": "+33 1 23 45 67 89 111 ",
    "github starts": "github" + "_pat_",
    "phone": "+1 ",
    "phone groups": "+22 22 22 22 22 22 ",
    "iban starts": "GB29 ",
    "brackets": "[A",
    "accents": "é",
    "combining": "e\u0301",
    "invisible": "\u200b",
    "digits and invisible": "1\u200b",
    "digits and spaces": "1\u00a0",
    "digits and hyphens": "111\u2011",
    "overlapping cards": "4111 1111 1111 1111 ",
    "folded cards": "4111\u00a01111\u00a01111\u00a01111\u00a0",
    "emoji": "😀",
}


@pytest.mark.parametrize("name", HOSTILE)
def test_linear_time(name: str) -> None:
    unit = HOSTILE[name]

    def work(size: int) -> Callable[[], object]:
        text = unit * (size // len(unit))
        return lambda: SCRUBBER.scrub(text)

    assert assert_linear(work, 50_000) < 8


# Windows counts CPU time in steps of 15.6 ms.
CLOCK_STEP = 0.016 if sys.platform == "win32" else 0.0


def test_thread_time_covers_the_rust_code() -> None:
    text = "x" * 1_000_000
    wall, process, thread = time.perf_counter(), time.process_time(), time.thread_time()
    for _ in range(20 if sys.platform == "win32" else 1):
        SCRUBBER.scrub(text)
    thread = time.thread_time() - thread
    wall, process = time.perf_counter() - wall, time.process_time() - process
    # If the work ran on another thread, only the process would show it.
    assert thread > 0.01
    assert 0.8 * process < thread <= wall * 1.01 + CLOCK_STEP


def quadratic_in_python(size: int) -> Callable[[], object]:
    text = "[" * size
    return lambda: [text.count("[", i) for i in range(size)]


def quadratic_in_rust(size: int) -> Callable[[], object]:
    text = "x" * size
    return lambda: [SCRUBBER.scrub(text[i:]) for i in range(0, size, 100)]


@pytest.mark.parametrize("work", [quadratic_in_python, quadratic_in_rust])
def test_quadratic_time_is_caught(work: Callable[[int], Callable[[], object]]) -> None:
    with pytest.raises(AssertionError, match="times the input"):
        assert_linear(work, 1_000)


def test_stream_of_single_characters() -> None:
    text = BEGIN + "A" * 20_000
    expected = SCRUBBER.scrub(text)

    def work() -> None:
        assert "".join(StreamScrubber(SCRUBBER).scrub_iter(text)) == expected

    assert min(cpu_seconds(work) for _ in range(3)) < 10
