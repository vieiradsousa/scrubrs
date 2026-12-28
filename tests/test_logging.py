from __future__ import annotations

import io
import logging
import logging.handlers
import queue
import sys
from collections.abc import Iterator
from typing import Any

import pytest

from scrubrs import Config, Scrubber, ScrubFilter, Tokens, Vault

EMAIL = "ana@example.com"


class Keeper(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def log() -> Iterator[tuple[logging.Logger, io.StringIO, Keeper]]:
    """A logger with a filtered stream handler, then a handler that keeps records."""
    logger = logging.Logger("test")
    out = io.StringIO()
    stream = logging.StreamHandler(out)
    stream.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    stream.addFilter(ScrubFilter())
    keeper = Keeper()
    logger.addHandler(stream)
    logger.addHandler(keeper)
    yield logger, out, keeper


Log = tuple[logging.Logger, io.StringIO, Keeper]


def test_message_and_args(log: Log) -> None:
    logger, out, keeper = log
    logger.info("mail from %s at %s, %d items", EMAIL, "10.0.0.1:80", 3)
    assert out.getvalue() == "INFO mail from [EMAIL] at [IPV4]:80, 3 items\n"
    # Formatters that read args, such as uvicorn's, still find them.
    assert keeper.records[0].args == ("[EMAIL]", "[IPV4]:80", 3)


def test_match_across_message_and_args(log: Log) -> None:
    logger, out, keeper = log
    logger.info("%s@%s", "ana", "example.com")
    logger.info("card %d", 4111111111111111)
    logger.info("%(user)s and %(n)05.1f", {"user": EMAIL, "n": 2.5})
    logger.info("100% sure, " + EMAIL)
    assert out.getvalue().splitlines() == [
        "INFO [EMAIL]",
        "INFO card [CARD]",
        "INFO [EMAIL] and 002.5",
        "INFO 100% sure, [EMAIL]",
    ]
    assert EMAIL not in str([vars(r) for r in keeper.records])


def test_objects(log: Log) -> None:
    class User:
        def __str__(self) -> str:
            return f"User {EMAIL}"

    logger, out, keeper = log
    logger.info("%s %r %s", User(), {"to": [EMAIL]}, b"<ana@example.com>")
    logger.info({"to": EMAIL})
    logger.error(ValueError(EMAIL))
    assert out.getvalue().splitlines() == [
        "INFO User [EMAIL] {'to': ['[EMAIL]']} b'<[EMAIL]>'",
        "INFO {'to': '[EMAIL]'}",
        "ERROR [EMAIL]",
    ]
    assert keeper.records[1].msg == {"to": "[EMAIL]"}


def test_exception_and_stack(log: Log) -> None:
    logger, out, keeper = log
    try:
        raise ValueError(f"no user {EMAIL}")
    except ValueError:
        logger.exception("failed", stack_info=True)
    text = out.getvalue()
    assert "ValueError: no user [EMAIL]" in text
    assert "Traceback" in text
    assert "Stack (most recent call last)" in text
    record = keeper.records[0]
    assert record.exc_info is None
    assert EMAIL not in str(vars(record))


def test_extra_fields(log: Log) -> None:
    logger, _, keeper = log
    original = {"email": EMAIL}
    logger.info("x", extra={"user": original, "ip": "10.0.0.1", "n": 5})
    record: Any = keeper.records[0]
    assert (record.user, record.ip, record.n) == ({"email": "[EMAIL]"}, "[IPV4]", 5)
    assert original == {"email": EMAIL}


def test_text_left_by_an_earlier_formatter() -> None:
    record = logging.makeLogRecord({"msg": EMAIL})
    logging.Formatter("%(message)s").format(record)
    assert ScrubFilter().filter(record)
    assert EMAIL not in str(vars(record))


def test_wrong_format_string_is_still_scrubbed(
    log: Log, capsys: pytest.CaptureFixture[str]
) -> None:
    logger, _, _ = log
    logger.info("%s %s", EMAIL)
    # logging reports the error itself, with the message and the arguments
    err = capsys.readouterr().err
    assert "Logging error" in err
    assert "[EMAIL]" in err
    assert EMAIL not in err


class Broken:
    def __str__(self) -> str:
        raise RuntimeError(EMAIL)


@pytest.mark.parametrize("where", ["arg", "extra", "loop"])
def test_failure_withholds_the_record(log: Log, where: str) -> None:
    logger, out, keeper = log
    loop: list[Any] = [EMAIL]
    loop.append(loop)
    args = (EMAIL, Broken()) if where == "arg" else (EMAIL, 1)
    extra = {"field": {"extra": Broken(), "loop": loop}.get(where), "other": EMAIL}
    logger.info("%s %s", *args, extra=extra)
    reason = "ValueError" if where == "loop" else "RuntimeError"
    assert out.getvalue() == f"INFO [scrubrs: record withheld, scrubbing failed with {reason}]\n"
    assert EMAIL not in str(vars(keeper.records[0]))


def test_queue_handler() -> None:
    q: queue.Queue[Any] = queue.Queue()
    handler = logging.handlers.QueueHandler(q)
    handler.addFilter(ScrubFilter())
    logger = logging.Logger("q")
    logger.addHandler(handler)
    try:
        raise KeyError(EMAIL)
    except KeyError:
        logger.exception("for %s", EMAIL)
    assert EMAIL not in str(vars(q.get()))


def test_vault() -> None:
    vault = Vault()
    f = ScrubFilter(Scrubber(Config(mode=Tokens(vault))))
    record = logging.makeLogRecord({"msg": "to %s", "args": (EMAIL,)})
    f.filter(record)
    assert vault.restore(record.getMessage()) == f"to {EMAIL}"


def test_exc_info_true_in_a_hand_made_record() -> None:
    try:
        raise ValueError(EMAIL)
    except ValueError:
        record = logging.makeLogRecord({"msg": "x", "exc_info": sys.exc_info()})
    ScrubFilter().filter(record)
    assert record.exc_text is not None
    assert EMAIL not in record.exc_text


class Panic(BaseException):
    """Stands in for PyO3's PanicException, which is not an Exception either."""


@pytest.mark.parametrize("error", [SystemExit, KeyboardInterrupt, Panic, GeneratorExit])
def test_base_exceptions(error: type[BaseException]) -> None:
    class Nasty:
        def __str__(self) -> str:
            raise error(EMAIL)

    record = logging.makeLogRecord({"msg": "%s %s", "args": (EMAIL, Nasty()), "user": EMAIL})
    if error in (SystemExit, KeyboardInterrupt):
        with pytest.raises(error):
            ScrubFilter().filter(record)
    else:
        assert ScrubFilter().filter(record)
    assert EMAIL not in str(vars(record))
    assert "withheld" in record.getMessage()


def test_a_filter_on_every_handler_scrubs_once() -> None:
    vault = Vault()
    scrubber = Scrubber(Config(mode=Tokens(vault)))
    logger = logging.Logger("two")
    outs = [io.StringIO(), io.StringIO(), io.StringIO()]
    for out in outs:
        handler = logging.StreamHandler(out)
        handler.setFormatter(logging.Formatter("%(message)s %(user)s"))
        handler.addFilter(ScrubFilter(scrubber))
        logger.addHandler(handler)
    try:
        raise ValueError(EMAIL)
    except ValueError:
        logger.exception("to %s", EMAIL, extra={"user": {"mail": EMAIL}})
    first = outs[0].getvalue()
    assert EMAIL not in first
    assert outs[1].getvalue() == outs[2].getvalue() == first
    restored = vault.restore(first)
    assert restored.startswith(f"to {EMAIL} {{'mail': '{EMAIL}'}}")
    assert restored.endswith(f"ValueError: {EMAIL}\n")
    assert len(vault) == 1


@pytest.mark.parametrize("change", ["msg", "args", "new extra", "in place", "exc_text", "exc_info"])
def test_records_changed_after_scrubbing_are_scrubbed_again(change: str) -> None:
    f = ScrubFilter()
    record: Any = logging.makeLogRecord({"msg": "to %s", "args": ("x",), "data": {"a": [1]}})
    f.filter(record)
    if change == "msg":
        record.msg = f"{EMAIL} %s"
    elif change == "args":
        record.args = (EMAIL,)
    elif change == "new extra":
        record.user = EMAIL
    elif change == "in place":
        record.data["a"].append(EMAIL)
    elif change == "exc_text":
        record.exc_text = EMAIL
    else:
        try:
            raise ValueError(EMAIL)
        except ValueError:
            record.exc_info = sys.exc_info()
    f.filter(record)
    assert EMAIL not in str(vars(record))
    assert record.exc_info is None


def test_done_records_cannot_be_forged_and_other_scrubbers_still_run() -> None:
    record = logging.makeLogRecord({"msg": "10.0.0.1 " + EMAIL, "_done": True, "_scrubrs": True})
    ScrubFilter(Scrubber(Config(detectors=["IPV4"]))).filter(record)
    assert record.msg == "[IPV4] " + EMAIL
    ScrubFilter().filter(record)
    assert record.msg == "[IPV4] [EMAIL]"


def test_ssn_under_its_field_name() -> None:
    record: Any = logging.makeLogRecord(
        {"msg": "ssn=%s", "args": ("123-45-6789",), "ssn": "123-45-6789"}
    )
    ScrubFilter().filter(record)
    assert record.getMessage() == "ssn=[SSN]"
    assert record.ssn == "[SSN]"
