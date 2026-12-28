from __future__ import annotations

import logging
import weakref
from typing import Any

from scrubrs._json import walk
from scrubrs._scrubber import Scrubber, _default

# Attributes that logging itself sets. Anything else came in through `extra`.
# `message` is what a formatter that ran earlier left behind.
_STANDARD = frozenset(vars(logging.makeLogRecord({}))) | {"asctime", "taskName", "message"}


class _Done:
    """What a record looked like after a scrubber was done with it."""

    __slots__ = ("fields", "scrubber")

    def __init__(self, scrubber: Scrubber) -> None:
        self.scrubber = scrubber
        self.fields: dict[str, tuple[str, ...]] = {}


# Kept outside the records: an attribute could be forged through `extra`, and
# would be copied and pickled along with a record. There is no lock on purpose: a
# signal handler that logs could come in while it is held, and a fork could
# leave it locked. None is needed, as each access is a single operation on a
# dictionary whose keys compare by identity.
_done: weakref.WeakKeyDictionary[logging.LogRecord, _Done] = weakref.WeakKeyDictionary()


class ScrubFilter(logging.Filter):
    """Scrubs log records in place and lets all of them through.

    Attach it to every handler: a filter on a logger does not see records that
    child loggers pass up. The record is changed, so handlers that run later see
    the scrubbed version too. A second filter with the same `Scrubber` leaves
    what is already scrubbed alone, and scrubs whatever was changed in between.

    It scrubs the message, its arguments, the formatted exception, the stack
    text and `extra` fields. `exc_info` is replaced by scrubbed text, because
    the exception object would carry the originals to the next handler.

    If scrubbing fails for any reason, the content of the record is withheld and
    the message says so. Only KeyboardInterrupt and SystemExit are passed on,
    after withholding the content.
    """

    def __init__(self, scrubber: Scrubber | None = None) -> None:
        super().__init__()
        self._scrubber = scrubber or _default

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            self._scrub(record)
        except BaseException as e:
            _withhold(record, type(e).__name__)
            if isinstance(e, (KeyboardInterrupt, SystemExit)):
                raise
        return True

    def _scrub(self, record: logging.LogRecord) -> None:
        before = _done.get(record)
        old = before.fields if before and before.scrubber is self._scrubber else {}
        done = _Done(self._scrubber)

        if old.get("msg") != _fingerprint(record.msg, record.args):
            self._scrub_message(record)
        done.fields["msg"] = _fingerprint(record.msg, record.args)
        if "message" in vars(record):
            record.message = record.getMessage()

        if record.exc_info and not record.exc_text:
            exc_info: Any = record.exc_info
            record.exc_text = logging.Formatter().formatException(exc_info)
        record.exc_info = None
        for name in ("exc_text", "stack_info", *_extra(record)):
            value = getattr(record, name)
            if old.get(name) != _fingerprint(value):
                value = self._value(value, name)
                setattr(record, name, value)
            done.fields[name] = _fingerprint(value)

        _done[record] = done

    def _scrub_message(self, record: logging.LogRecord) -> None:
        try:
            original = record.getMessage()
        except Exception:
            # A wrong format string. The handler reports it, printing the
            # message and the arguments, so scrub those.
            original = None
        record.msg = self._value(record.msg)
        record.args = self._value(record.args)
        if original is None:
            return
        # Some formatters read `args`, so keep them if the scrubbed parts still
        # format and give a clean message. They do not if a number became text,
        # or if a match spans the message and an argument.
        try:
            clean = not self._scrubber.find(record.getMessage())
        except Exception:
            clean = False
        if not clean:
            record.msg = self._scrubber.scrub(original)
            record.args = ()

    def _value(self, value: Any, name: str = "") -> Any:
        return walk(value, self._scrubber, True, self._object, set(), name)

    def _object(self, value: Any) -> Any:
        """Keep an object if nothing is found in its text, else use the scrubbed text."""
        text = str(value)
        if self._scrubber.find(text) or self._scrubber.find(repr(value)):
            return self._scrubber.scrub(text)
        return value


def _fingerprint(*values: Any) -> tuple[str, ...]:
    """All the text that scrubbing looks at, to notice later changes."""
    return tuple(text for v in values for text in (type(v).__name__, str(v), repr(v)))


def _extra(record: logging.LogRecord) -> list[str]:
    return [name for name in vars(record) if name not in _STANDARD]


def _withhold(record: logging.LogRecord, reason: str) -> None:
    record.msg = f"[scrubrs: record withheld, scrubbing failed with {reason}]"
    record.args = ()
    record.exc_info = record.exc_text = record.stack_info = None
    if "message" in vars(record):
        record.message = record.msg
    for name in _extra(record):
        setattr(record, name, "[withheld]")
