from __future__ import annotations

import datetime
import sys
from collections.abc import Callable
from typing import Any

import pytest

from scrubrs import Config, CustomDetector, Mask, Scrubber, scrub_json
from timing import assert_linear


def test_nested() -> None:
    value = {
        "ana@example.com": ["10.0.0.1", {"n": 4111111111111111, "ok": True, "x": None}],
        "t": ("a", 1.5, 7),
    }
    before = repr(value)
    assert scrub_json(value) == {
        "ana@example.com": ["[IPV4]", {"n": "[CARD]", "ok": True, "x": None}],
        "t": ("a", 1.5, 7),
    }
    assert repr(value) == before


def test_keys_do_not_collide() -> None:
    value = {"ana@example.com": 1, "bob@example.com": 2, "[EMAIL]": 3, 5: 4}
    assert scrub_json(value, keys=True) == {"[EMAIL]": 1, "[EMAIL]~2": 2, "[EMAIL]~3": 3, 5: 4}


def test_scrubber_argument() -> None:
    assert scrub_json(["a@b.co"], Scrubber(Config(mode=Mask(0)))) == ["******"]


def test_unsupported_types_are_refused_unless_converted() -> None:
    day = datetime.date(2026, 12, 26)
    with pytest.raises(TypeError, match="date"):
        scrub_json({"d": day})
    with pytest.raises(TypeError, match="bytes"):
        scrub_json([b"ana@example.com"])
    assert scrub_json([day, b"<ana@example.com>"], default=str) == ["2026-12-26", "b'<[EMAIL]>'"]


def test_circular_reference() -> None:
    loop: list[Any] = []
    loop.append(loop)
    with pytest.raises(ValueError, match="circular"):
        scrub_json(loop)
    shared = ["a@b.co"]
    assert scrub_json([shared, shared]) == [["[EMAIL]"], ["[EMAIL]"]]


def test_many_equal_keys_are_renamed_in_linear_time() -> None:
    def mails(size: int) -> dict[str, int]:
        return {f"u{i}@example.com": i for i in range(size)}

    def work(size: int) -> Callable[[], object]:
        value = mails(size)
        return lambda: scrub_json(value, keys=True)

    assert_linear(work, 500)
    out = scrub_json(mails(50_000), keys=True)
    assert len(out) == 50_000
    assert out["[EMAIL]~50000"] == 49_999


def test_the_key_is_context_for_the_value() -> None:
    value = {"ssn": "123-45-6789", "order": "123-45-6789", "SSNs": ["123-45-6789"]}
    assert scrub_json(value) == {"ssn": "[SSN]", "order": "123-45-6789", "SSNs": ["[SSN]"]}
    assert scrub_json({"ip:": "::1", "x" * 100: "a@b.co"}) == {
        "ip:": "[IPV6]",
        "x" * 100: "[EMAIL]",
    }


def test_huge_integers_raise_as_in_json() -> None:
    with pytest.raises(ValueError, match="digits"):
        scrub_json([10 ** (sys.get_int_max_str_digits() + 1)])


def test_values_are_matched_as_if_they_stood_alone() -> None:
    s = Scrubber(
        Config(
            custom=[
                CustomDetector("CODE", r"^\d{6}$"),
                CustomDetector("WORD", r"\Aab\b"),
                CustomDetector("AFTER", r": cd"),
            ]
        )
    )
    for value in ["123456", "ab", "ab x", "cd", "x 123456"]:
        alone = s.scrub(value)
        out = scrub_json({"a": value, "ssn": [value], "k": {"b": value}}, s)
        assert out == {"a": alone, "ssn": [alone], "k": {"b": alone}}
    assert scrub_json({"a": "123456"}, s) == {"a": "[CODE]"}
    assert scrub_json({"ssn": "x" * 60 + " 123-45-6789"}) == {"ssn": "x" * 60 + " [SSN]"}
    assert "123-45" in scrub_json({"ssn": "x" * 80 + " 123-45-6789"})["ssn"]
