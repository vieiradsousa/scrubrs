from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import NamedTuple, TypeAlias

from scrubrs import _core

DETECTORS: tuple[str, ...] = tuple(_core.KINDS)
"""Names of the built-in detectors, in priority order."""

_MIN_KEY_BYTES = 16


class Match(NamedTuple):
    """One finding. `start` and `end` index the searched `str`.

    The matched text is left out on purpose, so that a logged `Match` leaks
    nothing. Use `text[m.start:m.end]` to get it.
    """

    kind: str
    start: int
    end: int


@dataclass(frozen=True)
class Label:
    """Replace a match by its kind: `[EMAIL]`."""


@dataclass(frozen=True)
class Mask:
    """Replace all but the last `keep_last` characters by `char`.

    The length is kept. A match no longer than `keep_last` is masked whole.
    """

    keep_last: int = 4
    char: str = "*"

    def __post_init__(self) -> None:
        if self.keep_last < 0:
            raise ValueError("keep_last must not be negative")
        if len(self.char) != 1:
            raise ValueError("char must be a single character")


@dataclass(frozen=True)
class Pseudonym:
    """Replace a match by a keyed HMAC-SHA256, shortened to 96 bits.

    `[EMAIL:3f1c...]` is the same for the same kind, text and key. The text is
    not normalised: `111.444.777-35` and `11144477735` differ. Anyone with the
    key can find the original by trying candidates, so keep it secret.
    """

    key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.key, bytes):
            raise TypeError("key must be bytes")
        if len(self.key) < _MIN_KEY_BYTES:
            raise ValueError(f"key must have at least {_MIN_KEY_BYTES} bytes")


@dataclass(frozen=True)
class Tokens:
    """Replace a match by a random token that `vault.restore()` can undo."""

    vault: _core.Vault


Mode: TypeAlias = Label | Mask | Pseudonym | Tokens


@dataclass(frozen=True)
class CustomDetector:
    """A detector defined by a regular expression in Rust `regex` syntax.

    There are no backreferences and no look-around. `\\b` is the ASCII word
    boundary. A match is at most `max_len` UTF-8 bytes long: the pattern sees
    no more than that from where a match starts, so set it high enough.
    """

    kind: str
    pattern: str
    max_len: int = 256

    def __post_init__(self) -> None:
        if self.max_len < 1:
            raise ValueError("max_len must be positive")


@dataclass(frozen=True)
class Config:
    """What to look for and what to put in its place.

    `rfc_check_digit=False` also accepts Mexican RFCs whose check digit is
    wrong. Some issued RFCs are said to have one; see SOURCES.md.

    An SSN has no checksum, so `123-45-6789` is only reported close to a word
    such as `SSN` or `social security`. With `ssn_requires_context=False` every
    number of that shape is reported.
    """

    detectors: Iterable[str] = DETECTORS
    mode: Mode = field(default_factory=Label)
    custom: Iterable[CustomDetector] = ()
    rfc_check_digit: bool = True
    ssn_requires_context: bool = True

    def __post_init__(self) -> None:
        if isinstance(self.detectors, str):
            raise TypeError("detectors must be a collection of names, not one string")
        object.__setattr__(self, "detectors", tuple(self.detectors))
        object.__setattr__(self, "custom", tuple(self.custom))


class Scrubber:
    """A compiled `Config`. Immutable, reusable, and safe to share between threads."""

    __slots__ = ("_core", "config")

    def __init__(self, config: Config | None = None) -> None:
        self.config = config = Config() if config is None else config
        mode = config.mode
        if not isinstance(mode, (Label, Mask, Pseudonym, Tokens)):
            raise TypeError("mode must be a Label, Mask, Pseudonym or Tokens object")
        self._core = _core.ScrubberCore(
            list(config.detectors),
            [(c.kind, c.pattern, c.max_len) for c in config.custom],
            config.rfc_check_digit,
            config.ssn_requires_context,
            mask=(mode.keep_last, mode.char) if isinstance(mode, Mask) else None,
            key=mode.key if isinstance(mode, Pseudonym) else None,
            vault=mode.vault if isinstance(mode, Tokens) else None,
        )

    def scrub(self, text: str) -> str:
        """Return `text` with every match replaced."""
        return self._core.scrub(text)

    def find(self, text: str) -> list[Match]:
        """Return the matches in `text`, in order and without overlaps."""
        return [Match(*m) for m in self._core.find(text)]

    @property
    def max_match_bytes(self) -> int:
        """Longest possible match in UTF-8 bytes, over the enabled detectors.

        Longer secrets are replaced in several consecutive pieces.
        """
        return self._core.max_match_bytes

    def __repr__(self) -> str:
        return f"Scrubber({self.config!r})"


class StreamScrubber:
    """Scrub text that arrives in chunks.

    The concatenated output equals `scrubber.scrub()` of the concatenated
    input, wherever the chunks were cut. Text that could still become part of
    a match is held back until that is decided. Always call `finish()`.
    """

    __slots__ = ("_core",)

    def __init__(self, scrubber: Scrubber | None = None) -> None:
        self._core = (_default if scrubber is None else scrubber)._core.stream()

    def feed(self, chunk: str) -> str:
        """Add a chunk and return the text that is now safe to emit."""
        return self._core.feed(chunk, False)

    def finish(self) -> str:
        """Return the rest. The object cannot be used afterwards."""
        return self._core.feed("", True)

    def scrub_iter(self, chunks: Iterable[str]) -> Iterator[str]:
        """Scrub an iterable of chunks lazily, including the final `finish()`."""
        for chunk in chunks:
            if out := self.feed(chunk):
                yield out
        if out := self.finish():
            yield out

    @property
    def pending_bytes(self) -> int:
        """UTF-8 bytes received but not yet returned."""
        return self._core.pending_bytes

    def __repr__(self) -> str:
        return f"<StreamScrubber holding {self.pending_bytes} bytes>"


def max_match_bytes(detector: str) -> int:
    """Longest match in UTF-8 bytes that a built-in detector can produce."""
    n = _core.max_len(detector) if detector in DETECTORS else None
    if n is None:
        raise ValueError(f"unknown detector {detector!r}")
    return n


_default = Scrubber()


def scrub(text: str) -> str:
    """Scrub `text` with every built-in detector, using labels."""
    return _default.scrub(text)


def find(text: str) -> list[Match]:
    """Find matches in `text` with every built-in detector."""
    return _default.find(text)
