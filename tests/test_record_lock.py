"""Feature: an advisory per-record lock orders Threatlint processes that write the same AVIT or Semgrep record.

Two processes are real here: a child Python process takes the lock through threatlint.kernel.record_lock and holds
it until the test writes a line to its standard input (or kills it). The parent then either fails with the clear
"another Threatlint process is updating ..." message or waits and proceeds once the child lets go. Every lock file
lives under the test's own THREATLINT_HOME.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from threatlint.kernel import record_lock

SRC = Path(__file__).resolve().parents[1] / "src"
AVIT = "AVIT000000095938462"
HOLDER = """
import sys
from threatlint.kernel import record_lock

with record_lock.hold(sys.argv[1], sys.argv[2], label=sys.argv[2], timeout=0):
    print("held", flush=True)
    sys.stdin.readline()
"""


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.delenv(record_lock.TIMEOUT_ENV, raising=False)
    return tmp_path


def release(child: subprocess.Popen) -> None:
    """Ask the holder to leave its lock and exit."""
    with contextlib.suppress(OSError, ValueError):
        child.stdin.write("\n")
        child.stdin.flush()


@contextlib.contextmanager
def held_elsewhere(kind: str, key: str):
    """A second Threatlint process that holds the lock for (kind, key) until released, killed or the block ends."""
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join(
            entry for entry in (str(SRC), os.environ.get("PYTHONPATH", "")) if entry
        ),
    }
    child = subprocess.Popen(
        [sys.executable, "-c", HOLDER, kind, key],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        assert child.stdout.readline().strip() == "held", "the holder process did not take the lock"
        yield child
    finally:
        if child.poll() is None:
            release(child)
        child.wait(timeout=20)
        for stream in (child.stdin, child.stdout):
            with contextlib.suppress(OSError):
                stream.close()


def test_given_another_process_holds_an_avit_lock_when_a_writer_cannot_wait_then_it_fails_clearly(
    home,
):
    with held_elsewhere("avit", AVIT) as child:
        started = time.monotonic()
        with pytest.raises(record_lock.RecordLockBusy) as failure:
            with record_lock.hold("avit", AVIT, label=AVIT, timeout=0.3):
                pytest.fail("the lock was taken while another process held it")
        assert time.monotonic() - started >= 0.3
    message = str(failure.value)
    assert message.startswith(f"Another Threatlint process (pid {child.pid}, since ")
    assert f" UTC) is updating {AVIT}; this step waited 0.3 s and sent no write. " in message
    assert "THREATLINT_LOCK_TIMEOUT sets how long to wait" in message


def test_given_another_process_holds_an_avit_lock_when_a_writer_may_wait_then_it_proceeds_once_released(
    home,
):
    with held_elsewhere("avit", AVIT) as child:
        timer = threading.Timer(0.5, release, args=(child,))
        timer.start()
        started = time.monotonic()
        try:
            with record_lock.hold("avit", AVIT, label=AVIT, timeout=20):
                waited = time.monotonic() - started
                assert child.wait(timeout=20) == 0, "the holder let go before this writer went on"
        finally:
            timer.cancel()
    assert waited >= 0.4


def test_given_the_lock_timeout_setting_when_a_writer_waits_then_it_waits_that_long(
    home, monkeypatch
):
    monkeypatch.setenv(record_lock.TIMEOUT_ENV, "0.2")
    with held_elsewhere("avit", AVIT):
        with pytest.raises(record_lock.RecordLockBusy, match="waited 0.2 s"):
            with record_lock.hold("avit", AVIT, label=AVIT):
                pass


def test_given_the_holding_process_dies_when_a_writer_asks_then_the_lock_is_free_at_once(home):
    with held_elsewhere("avit", AVIT) as child:
        child.kill()
        child.wait(timeout=20)
        with record_lock.hold("avit", AVIT, label=AVIT, timeout=0):
            pass


def test_given_different_records_when_two_processes_write_them_then_neither_waits(home):
    with held_elsewhere("avit", AVIT):
        with record_lock.hold("avit", "AVIT0042599", label="AVIT0042599", timeout=0):
            pass
        with record_lock.hold("semgrep-finding", AVIT, label=AVIT, timeout=0):
            pass  # The same key under another kind is another record.


def test_given_a_thread_that_holds_a_lock_when_it_asks_again_then_nesting_is_free_and_other_threads_wait(
    home,
):
    seen = []

    def other_thread():
        try:
            with record_lock.hold("avit", AVIT, label=AVIT, timeout=0.1):
                seen.append("taken")
        except record_lock.RecordLockBusy as exc:
            seen.append(str(exc))

    with record_lock.hold("avit", AVIT, label=AVIT, timeout=0):
        with record_lock.hold("avit", AVIT, label=AVIT, timeout=0):
            pass
        worker = threading.Thread(target=other_thread)
        worker.start()
        worker.join()
    assert len(seen) == 1 and seen[0].startswith(f"Another Threatlint process (pid {os.getpid()}")
    with record_lock.hold("avit", AVIT, label=AVIT, timeout=0):
        pass  # Released when the outer block ended, not the nested one.


def test_given_several_records_when_two_writers_take_them_in_opposite_orders_then_both_finish(home):
    keys = ["example_org/sast/1", "example_org/sast/2", "example_org/sast/3"]
    finished = []

    def writer(order):
        with record_lock.hold_all("semgrep-finding", order, label=str, timeout=20):
            time.sleep(0.05)
        finished.append(order)

    workers = [threading.Thread(target=writer, args=(order,)) for order in (keys, keys[::-1])]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=30)
    assert len(finished) == 2


def test_given_any_key_when_its_lock_file_is_named_then_it_stays_under_the_home_and_keys_stay_apart(
    home,
):
    hostile = record_lock.lock_path("semgrep-rule", "example_org/sast/../../outside")
    lookalike = record_lock.lock_path("semgrep-rule", "example_org/sast/__/__/outside")
    assert hostile.parent == home / "locks" / "semgrep-rule"
    assert hostile != lookalike and hostile.suffix == ".lock"
    assert record_lock.lock_path("avit", AVIT).name.startswith(f"{AVIT}-")
    for kind in ("../avit", "AVIT", "", "a/b"):
        with pytest.raises(ValueError):
            record_lock.lock_path(kind, AVIT)
    with pytest.raises(ValueError):
        record_lock.lock_path("avit", "")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_given_a_lock_when_it_is_created_then_only_its_owner_can_read_it(home):
    with record_lock.hold("avit", AVIT, label=AVIT, timeout=0) as path:
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
        assert path.parent.parent.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize(
    ("value", "seconds"),
    [
        (None, 30.0),
        ("", 30.0),
        ("0", 0.0),
        ("2.5", 2.5),
        ("3600", 3600.0),
        ("-1", 30.0),
        ("3601", 30.0),
        ("soon", 30.0),
        ("nan", 30.0),
    ],
)
def test_given_the_timeout_setting_when_it_is_read_then_only_a_number_in_range_counts(
    monkeypatch, value, seconds
):
    if value is None:
        monkeypatch.delenv(record_lock.TIMEOUT_ENV, raising=False)
    else:
        monkeypatch.setenv(record_lock.TIMEOUT_ENV, value)
    assert record_lock.timeout_seconds() == seconds
