from __future__ import annotations

import pytest

from noise import NOISE, rate

# Formats that match by design, with the bounds the measured rates must stay in.
EXPECTED = {
    "Timestamp YYYYMMDDHHMMSS": (0.005, 0.02),
    "Version a.b.c.d": (1.0, 1.0),
    "Order number, 11 digits": (0.005, 0.015),
    "Order number, 14 digits": (0.005, 0.03),
    "Order number, 16 digits": (0.01, 0.05),
    "Order number, 9 digits, hyphen, 1 digit": (0.07, 0.13),
    "Order number 3-3-4 digits": (0.55, 0.75),
    # Letters may touch checksummed digits, so hexadecimal strings match rarely.
    "UUID, upper case, no hyphens": (0.0, 0.002),
    "Git SHA, 40 hex": (0.0, 0.002),
    "Trace id, 16 hex": (0.0, 0.002),
    # These reach the rates of the same digits without separators.
    "Groups 3 3 3-1, mixed separators": (0.0, 0.03),
    "Groups 3 3 3 2, mixed separators": (0.005, 0.015),
    "Groups 2 3 3 4 2, mixed separators": (0.005, 0.03),
    "Groups 4 4 4 4, mixed separators": (0.01, 0.05),
    "IPv4 address 192.168.1xx.xx": (1.0, 1.0),
    "UUID": (0.0, 0.002),
    "Code, 14 of A-Z0-9": (0.0, 0.003),
}


@pytest.mark.parametrize("name", NOISE)
def test_rate(name: str) -> None:
    low, high = EXPECTED.get(name, (0.0, 0.0002))
    share, kinds = rate(name, 20_000)
    assert low <= share <= high, (share, kinds)
