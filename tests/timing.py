"""Checks on running time that hold on a busy machine.

They use the CPU time of the calling thread, on which the Rust code runs too, so
waiting for a core does not count. What is left, such as slower cores and shared
caches, only adds time, so the fastest of several runs is the one that counts.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable

RUNS = 3
MAX_RUNS = 12
# For 16 times the input, linear work takes 16 times as long and quadratic work
# 256 times. The limit is the geometric mean, a factor of four from both.
GROWTH = 16
LIMIT = 64
# Windows counts CPU time in steps of 15.6 ms, so short work is repeated there until
# the total is long enough to divide.
MIN_SECONDS = 0.25 if sys.platform == "win32" else 0.0


def cpu_seconds(work: Callable[[], object]) -> float:
    runs = 0
    start = time.thread_time()
    while True:
        work()
        runs += 1
        total = time.thread_time() - start
        if total >= MIN_SECONDS:
            return total / runs


def assert_linear(work: Callable[[int], Callable[[], object]], size: int) -> float:
    """`work(n)` prepares a job of size n. Returns the time for the larger size."""
    small, large = work(size), work(size * GROWTH)
    a = b = float("inf")
    for run in range(1, MAX_RUNS + 1):
        # Taking turns exposes both sizes to the same conditions.
        a, b = min(a, cpu_seconds(small)), min(b, cpu_seconds(large))
        if run >= RUNS and b < LIMIT * a:
            return b
    raise AssertionError(f"{a:.5f}s -> {b:.5f}s for {GROWTH} times the input")
