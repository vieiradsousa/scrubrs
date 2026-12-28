"""Ordinary log values that are not personal data, and how often they match.

Run `python tests/noise.py` to print the table in the README.
"""

from __future__ import annotations

import datetime
import random
import string
import uuid
from collections import Counter
from collections.abc import Callable

from scrubrs import find

HEX = "0123456789abcdef"


def _pick(r: random.Random, chars: str, n: int) -> str:
    return "".join(r.choice(chars) for _ in range(n))


def _time(r: random.Random) -> datetime.datetime:
    start = datetime.datetime(2015, 1, 1, tzinfo=datetime.timezone.utc)
    return start + datetime.timedelta(microseconds=r.randrange(12 * 365 * 86_400 * 10**6))


def _groups(r: random.Random, sizes: tuple[int, ...]) -> str:
    """Digits in groups, with a space, dot, hyphen or nothing between them."""
    out = _pick(r, string.digits, sizes[0])
    for n in sizes[1:]:
        out += r.choice([" ", ".", "-", ""]) + _pick(r, string.digits, n)
    return out


NOISE: dict[str, Callable[[random.Random], str]] = {
    "ISO 8601 timestamp": lambda r: _time(r).isoformat(),
    "Timestamp YYYYMMDDHHMMSS": lambda r: _time(r).strftime("%Y%m%d%H%M%S"),
    "Timestamp YYYYMMDD-HHMMSS": lambda r: _time(r).strftime("%Y%m%d-%H%M%S"),
    "Timestamp YYYY-MM-DD-HHMMSS-micros": lambda r: _time(r).strftime("%Y-%m-%d-%H%M%S-%f"),
    "Unix time, s": lambda r: str(int(_time(r).timestamp())),
    "Unix time, ms": lambda r: str(int(_time(r).timestamp() * 1e3)),
    "Unix time, us": lambda r: str(int(_time(r).timestamp() * 1e6)),
    "Unix time, ns": lambda r: str(int(_time(r).timestamp() * 1e6)) + _pick(r, string.digits, 3),
    "UUID": lambda r: str(uuid.UUID(int=r.getrandbits(128), version=4)),
    "UUID, upper case, no hyphens": lambda r: f"{r.getrandbits(128):032X}",
    "Git SHA, 40 hex": lambda r: _pick(r, HEX, 40),
    "Git SHA, 7 hex": lambda r: _pick(r, HEX, 7),
    "Trace id, 16 hex": lambda r: _pick(r, HEX, 16),
    "Version a.b.c": lambda r: ".".join(str(r.randrange(40)) for _ in range(3)),
    "Version a.b.c.d": lambda r: ".".join(str(r.randrange(40)) for _ in range(4)),
    "Random float": lambda r: repr(r.random()),
    "MAC address": lambda r: ":".join(_pick(r, HEX, 2) for _ in range(6)),
    "Order number, 8 digits": lambda r: _pick(r, string.digits, 8),
    "Order number, 10 digits": lambda r: _pick(r, string.digits, 10),
    "Order number, 11 digits": lambda r: _pick(r, string.digits, 11),
    "Order number, 14 digits": lambda r: _pick(r, string.digits, 14),
    "Order number, 16 digits": lambda r: _pick(r, string.digits, 16),
    "Order number, 9 digits, hyphen, 1 digit": lambda r: (
        _pick(r, string.digits, 9) + "-" + r.choice(string.digits)
    ),
    "Order number 3-3-4 digits": lambda r: "-".join(_pick(r, string.digits, n) for n in (3, 3, 4)),
    "Order number 3-2-4 digits": lambda r: "-".join(_pick(r, string.digits, n) for n in (3, 2, 4)),
    "Groups 3 3 3-1, mixed separators": lambda r: f"{_groups(r, (3, 3, 3))}-{r.randrange(10)}",
    "Groups 3 3 3 2, mixed separators": lambda r: _groups(r, (3, 3, 3, 2)),
    "Groups 2 3 3 4 2, mixed separators": lambda r: _groups(r, (2, 3, 3, 4, 2)),
    "Groups 4 4 4 4, mixed separators": lambda r: _groups(r, (4, 4, 4, 4)),
    "IPv4 address 192.168.1xx.xx": lambda r: f"192.168.{r.randint(100, 255)}.{r.randint(10, 99)}",
    "Capital words 2 3 3 4 and 2 digits": lambda r: (
        " ".join(_pick(r, string.ascii_uppercase, n) for n in (2, 3, 3, 4))
        + " "
        + _pick(r, string.digits, 2)
    ),
    "Code, 14 of A-Z0-9": lambda r: _pick(r, string.ascii_uppercase + string.digits, 14),
}


def rate(name: str, n: int, seed: int = 1) -> tuple[float, Counter[str]]:
    """Share of `n` values with at least one match, and the kinds that matched."""
    r = random.Random(f"{name}{seed}")
    hits, kinds = 0, Counter[str]()
    for _ in range(n):
        matches = find(f"id={NOISE[name](r)} status=ok")
        hits += bool(matches)
        kinds.update(m.kind for m in matches)
    return hits / n, kinds


if __name__ == "__main__":
    print("| Value | Reported as personal data | Kinds |\n|---|---|---|")
    for name in NOISE:
        share, kinds = rate(name, 200_000)
        print(f"| {name} | {share:.3%} | {', '.join(k for k, _ in kinds.most_common()) or '-'} |")
