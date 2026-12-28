"""Time scrubrs against scrubadub on the detectors that both have.

Needs scrubadub 2.0.1 and scrubrs in one environment. Everything is synthetic.
"""

from __future__ import annotations

import platform
import random
import re
import statistics
import time
from collections.abc import Callable

import scrubadub
from scrubadub.detectors import CreditCardDetector, EmailDetector, PhoneDetector

from scrubrs import Config, Scrubber

LINES = 2_000


def corpus() -> str:
    r = random.Random(1)
    lines = []
    for i in range(LINES):
        line = f"2026-12-26T10:{i // 60 % 60:02}:{i % 60:02}Z INFO worker-{i % 8} request {i} done"
        if i % 10 == 0:
            line += f" for user{r.randrange(10**6)}@example.com"
        if i % 25 == 0:
            line += " card 4111111111111111"
        if i % 25 == 5:
            line += " tel +1 415-555-2671"
        lines.append(line)
    return "\n".join(lines)


def median_seconds(f: Callable[[str], str], text: str, runs: int) -> float:
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        f(text)
        times.append(time.perf_counter() - start)
    return statistics.median(times)


def main() -> None:
    text = corpus()
    old = scrubadub.Scrubber(detector_list=[])
    for detector in (EmailDetector, CreditCardDetector, PhoneDetector):
        old.add_detector(detector)
    same = Scrubber(Config(detectors=["EMAIL", "CARD", "PHONE"]))
    everything = Scrubber()

    print(f"{platform.platform()}, Python {platform.python_version()}")
    print(f"{len(text.encode()):,} bytes, {LINES:,} lines, median time")
    for name, f, runs in (
        ("scrubadub, email+card+phone", old.clean, 5),
        ("scrubrs, email+card+phone", same.scrub, 50),
        ("scrubrs, all detectors", everything.scrub, 50),
    ):
        f(text)
        seconds = median_seconds(f, text, runs)
        found = len(re.findall(r"\{\{\w+\}\}|\[[A-Z_]+\]", f(text)))
        rate = len(text.encode()) / seconds / 1e6
        print(f"{name:30} {seconds * 1e3:9.2f} ms {rate:8.2f} MB/s {found:5} replaced")


if __name__ == "__main__":
    main()
