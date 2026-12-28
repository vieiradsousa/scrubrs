"""Deterministic redaction of structured personal data in logs and LLM prompts.

scrubrs finds identifiers that have a recognisable format. It does not find
names, postal addresses, dates of birth or any other free text, so its output
can still contain personal data.
"""

import os

from scrubrs._core import Vault, after_fork, before_fork
from scrubrs._json import scrub_json
from scrubrs._logging import ScrubFilter
from scrubrs._scrubber import (
    DETECTORS,
    Config,
    CustomDetector,
    Label,
    Mask,
    Match,
    Mode,
    Pseudonym,
    Scrubber,
    StreamScrubber,
    Tokens,
    find,
    max_match_bytes,
    scrub,
)

__version__ = "0.1.0"

# A lock that another thread holds during a fork would stay locked in the child.
if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=before_fork,
        after_in_parent=lambda: after_fork(False),
        after_in_child=lambda: after_fork(True),
    )

__all__ = [
    "DETECTORS",
    "Config",
    "CustomDetector",
    "Label",
    "Mask",
    "Match",
    "Mode",
    "Pseudonym",
    "ScrubFilter",
    "Scrubber",
    "StreamScrubber",
    "Tokens",
    "Vault",
    "find",
    "max_match_bytes",
    "scrub",
    "scrub_json",
]
