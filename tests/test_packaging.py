from __future__ import annotations

import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent


@pytest.mark.skipif(
    not (shutil.which("maturin") and shutil.which("cargo")), reason="needs maturin and cargo"
)
def test_the_source_distribution_contains_no_build_results(tmp_path: Path) -> None:
    source = tmp_path / "source"
    ignore = shutil.ignore_patterns("target", ".*", "__pycache__", "dist")
    shutil.copytree(ROOT, source, ignore=ignore)
    (source / "dist" / "old").mkdir(parents=True)
    for stale in ["dist/scrubrs-0.0.1-py3-none-any.whl", "dist/old/scrubrs-0.0.1.tar.gz",
                  "python/scrubrs/_core.abi3.so"]:  # fmt: skip
        (source / stale).write_bytes(b"stale")
    command = ["maturin", "sdist", "--out", str(tmp_path / "out")]
    subprocess.run(command, cwd=source, check=True, capture_output=True, timeout=120)
    with tarfile.open(next((tmp_path / "out").iterdir())) as tar:
        names = tar.getnames()
    assert any(n.endswith("src/engine.rs") for n in names)
    assert not [n for n in names if "/dist/" in n or n.endswith((".so", ".whl", ".gz"))]
