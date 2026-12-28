"""Signals and forks must not leave anybody waiting for a lock."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap

import pytest

pytestmark = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")


def run(code: str) -> None:
    """Run `code` in a new process, which must finish. It takes a second or two."""
    command = [sys.executable, "-W", "ignore", "-c", textwrap.dedent(code)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
    assert (done.returncode, done.stdout) == (0, "ok\n"), done.stderr


def test_logging_while_the_filter_looks_up_a_record() -> None:
    run(
        """
        import logging
        from scrubrs import ScrubFilter

        f = ScrubFilter()
        inner = []

        class Record(logging.LogRecord):
            def __hash__(self):
                # Stands in for a signal handler that runs at this moment.
                if len(inner) < 3:
                    inner.append(logging.makeLogRecord({"msg": "b ana@example.com"}))
                    f.filter(inner[-1])
                return id(self)

        outer = Record("n", 20, "p", 1, "a ana@example.com", (), None)
        f.filter(outer)
        f.filter(outer)
        assert outer.msg == "a [EMAIL]"
        assert [r.msg for r in inner] == ["b [EMAIL]"] * 3
        print("ok")
        """
    )


def test_signal_handlers_that_log() -> None:
    run(
        """
        import io, logging, signal, time
        from scrubrs import Config, ScrubFilter, Scrubber, Tokens, Vault

        vault = Vault()
        f = ScrubFilter(Scrubber(Config(mode=Tokens(vault))))
        n = 0

        def on_alarm(*_):
            global n
            n += 1
            # This handler can itself be interrupted, so `n` may change.
            text = f"signal u{n}@example.com"
            r = logging.makeLogRecord({"msg": text})
            f.filter(r)
            assert vault.restore(r.msg) == text

        signal.signal(signal.SIGALRM, on_alarm)
        signal.setitimer(signal.ITIMER_REAL, 0.0002, 0.0002)
        end = time.monotonic() + 1.5
        i = 0
        while time.monotonic() < end:
            i += 1
            text = f"main m{i}@example.com"
            r = logging.makeLogRecord({"msg": text})
            f.filter(r)
            once = r.msg
            f.filter(r)
            assert r.msg == once and vault.restore(once) == text
        signal.setitimer(signal.ITIMER_REAL, 0)
        assert n > 10
        print("ok")
        """
    )


CHILDREN = """
    import logging, os, signal, threading, time
    from scrubrs import Config, ScrubFilter, Scrubber, StreamScrubber, Tokens, Vault

    vault = Vault()
    scrubber = Scrubber(Config(mode=Tokens(vault)))
    f = ScrubFilter(scrubber)
    stream = StreamScrubber(scrubber)
    stop = False

    def forever(work):
        def loop():
            while not stop:
                work()
        threading.Thread(target=loop, daemon=True).start()

    def child():
        r = logging.makeLogRecord({"msg": "a ana@example.com"})
        f.filter(r)
        assert vault.restore(r.msg) == "a ana@example.com"
        stream.feed("x")
        assert len(vault) > 0

    def fork_and_check(times):
        for _ in range(times):
            pid = os.fork()
            if pid == 0:
                signal.alarm(20)
                code = 1
                try:
                    child()
                    code = 0
                finally:
                    os._exit(code)
            assert os.waitpid(pid, 0)[1] == 0, "a child hung or failed"
"""


def test_fork_during_a_long_restore() -> None:
    run(
        CHILDREN
        + """
    # Other threads hold the locks of the vault and of the stream most of the time.
    long = "[" * 3_000_000
    forever(lambda: vault.restore(long))
    forever(lambda: stream.feed("a" * 1_000_000))
    time.sleep(0.05)
    fork_and_check(10)
    stop = True
    print("ok")
    """
    )


def test_fork_while_other_threads_log() -> None:
    run(
        CHILDREN
        + """
    def log():
        r = logging.makeLogRecord({"msg": "to b@example.com " + "x" * 3000, "user": "c@d.com"})
        f.filter(r)
    for _ in range(4):
        forever(log)
    fork_and_check(150)
    # The parent goes on as before.
    child()
    stop = True
    print("ok")
    """
    )
