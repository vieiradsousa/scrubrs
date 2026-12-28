from __future__ import annotations

import logging
import re
from pathlib import Path

import pytest

README = Path(__file__).parent.parent / "README.md"
BLOCKS = re.findall(r"```python\n(.*?)```", README.read_text(encoding="utf-8"), re.S)


@pytest.mark.parametrize("block", BLOCKS)
def test_example_runs(block: str) -> None:
    root = logging.getLogger()
    before = root.handlers[:]
    try:
        exec(compile(block, "README.md", "exec"), {})
    finally:
        root.handlers[:] = before


def test_length_table_is_right() -> None:
    from scrubrs import DETECTORS, max_match_bytes

    text = README.read_text(encoding="utf-8")
    rows = re.findall(r"^\| (`[A-Z].*?) \|.*\| ([\d, ]+) \|$", text, re.M)
    listed: dict[str, int] = {}
    for names, lengths in rows:
        kinds = re.findall(r"[A-Z_0-9]+", names)
        listed.update(
            zip(kinds, (int(n.replace(",", "")) for n in lengths.split(", ")), strict=True)
        )
    assert listed == {kind: max_match_bytes(kind) for kind in DETECTORS}
