"""Advisory per-record locks shared by every Threatlint process on this machine.

One Workbench serializes its own write-backs in memory, but a second Workbench or a terminal
`threatlint avit resolve` is another process. Before a ServiceNow AVIT, a Semgrep finding or a Semgrep rule is
written, the writer takes that record's lock here, so two processes never update the same record at once.

A lock is an operating-system file lock on <THREATLINT_HOME or ~/.threatlint>/locks/<kind>/<name>.lock:
fcntl.flock on Linux and macOS, msvcrt.locking on Windows. The operating system releases it when the holding
process exits, however it exits, so a crashed run never leaves a stale lock; the file stays and is reused.
The lock is advisory: it orders Threatlint processes, not a person editing the record in ServiceNow or Semgrep,
which is why writers also re-read a record's state under the lock before changing it.

A waiter polls for THREATLINT_LOCK_TIMEOUT seconds (default 30; 0 tries once) and then raises the caller's
error type with a message naming the record and, when it can be read, the holder's process ID and start time.
The thread that holds a lock may take it again (nesting is free); another thread of the same process waits.
"""

from __future__ import annotations

import contextlib
import datetime
import errno
import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Iterable, Iterator
from pathlib import Path

TIMEOUT_ENV = "THREATLINT_LOCK_TIMEOUT"
DEFAULT_TIMEOUT_S = 30.0
_MAX_TIMEOUT_S = 3600.0
_POLL_S = 0.1
_WINDOWS = os.name == "nt"
# Windows locks are mandatory for the bytes they cover: the holder note from byte 0 stays readable while the
# lock covers one byte well past it.
_WINDOWS_LOCK_OFFSET = 1 << 20
_HOLDER_LIMIT = 512
_KIND = re.compile(r"[a-z][a-z0-9-]{0,40}")

if _WINDOWS:
    import msvcrt
else:
    import fcntl


class RecordLockBusy(RuntimeError):
    """Another process held the record's lock for the whole timeout."""


# (lock path, thread id) -> nesting depth, for locks this process holds.
_held: dict[tuple[str, int], int] = {}
_held_guard = threading.Lock()


def lock_directory() -> Path:
    return Path(os.environ.get("THREATLINT_HOME") or Path.home() / ".threatlint") / "locks"


def lock_path(kind: str, key: str) -> Path:
    """The lock file for one record: a readable prefix of the key and a digest that keeps distinct keys apart."""
    if not _KIND.fullmatch(kind):
        raise ValueError(f"invalid lock kind {kind!r}")
    if not key:
        raise ValueError("a record lock needs a key")
    readable = re.sub(r"[^A-Za-z0-9._-]+", "_", key).strip("._")[:80] or "record"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return lock_directory() / kind / f"{readable}-{digest}.lock"


def timeout_seconds() -> float:
    """THREATLINT_LOCK_TIMEOUT in seconds (0 to 3600); the default when unset or not a number in range."""
    raw = os.environ.get(TIMEOUT_ENV, "").strip()
    try:
        value = float(raw) if raw else DEFAULT_TIMEOUT_S
    except ValueError:
        return DEFAULT_TIMEOUT_S
    return value if 0 <= value <= _MAX_TIMEOUT_S else DEFAULT_TIMEOUT_S


def _open(path: Path) -> int:
    # locks/ and its kind folders are owner-only.
    path.parent.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    return os.open(path, flags, 0o600)


def _try_lock(fd: int) -> bool:
    if _WINDOWS:
        os.lseek(fd, _WINDOWS_LOCK_OFFSET, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
            return False
        raise
    return True


def _unlock(fd: int) -> None:
    if _WINDOWS:
        os.lseek(fd, _WINDOWS_LOCK_OFFSET, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _still_linked(fd: int, path: Path) -> bool:
    """Whether the locked file is still the one at `path`: a lock on a removed file orders nobody."""
    if _WINDOWS:
        return True  # An open file cannot be removed on Windows.
    try:
        return os.path.samestat(os.fstat(fd), os.stat(path))
    except OSError:
        return False


def _write_holder(fd: int, label: str) -> None:
    note = {
        "pid": os.getpid(),
        "since": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "record": label,
    }
    data = json.dumps(note).encode("utf-8")[:_HOLDER_LIMIT]
    with contextlib.suppress(OSError):  # The note only improves a waiter's message.
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, data)


def holder(path: Path) -> dict:
    """The holder note in a lock file: pid and since, or {} when it cannot be read."""
    try:
        with open(path, "rb") as stream:
            note = json.loads(stream.read(_HOLDER_LIMIT).decode("utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(note, dict):
        return {}
    pid, since = note.get("pid"), note.get("since")
    return {
        **({"pid": pid} if isinstance(pid, int) and not isinstance(pid, bool) else {}),
        **({"since": since} if isinstance(since, str) and len(since) <= 40 else {}),
    }


def busy_message(label: str, path: Path, waited: float) -> str:
    note = holder(path)
    who = ", ".join(
        part
        for part in (
            f"pid {note['pid']}" if "pid" in note else "",
            f"since {note['since']}" if "since" in note else "",
        )
        if part
    )
    return (
        f"Another Threatlint process{f' ({who})' if who else ''} is updating {label}; "
        f"this step waited {waited:g} s and sent no write. Retry once that process finishes "
        f"({TIMEOUT_ENV} sets how long to wait)."
    )


@contextlib.contextmanager
def hold(
    kind: str,
    key: str,
    *,
    label: str,
    error_type: type[Exception] = RecordLockBusy,
    timeout: float | None = None,
) -> Iterator[Path]:
    """Hold the lock for one record for the duration of the block; raise error_type after the timeout."""
    path = lock_path(kind, key)
    owner = (str(path), threading.get_ident())
    with _held_guard:
        nested = owner in _held
        if nested:
            _held[owner] += 1
    if nested:
        try:
            yield path
        finally:
            with _held_guard:
                _held[owner] -= 1
        return
    wait = timeout_seconds() if timeout is None else max(0.0, float(timeout))
    deadline = time.monotonic() + wait
    while True:
        fd = _open(path)
        try:
            locked = _try_lock(fd)
            if locked and _still_linked(fd, path):
                break
            if locked:
                _unlock(fd)
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)
        if time.monotonic() >= deadline:
            raise error_type(busy_message(label, path, wait))
        time.sleep(_POLL_S)
    try:
        _write_holder(fd, label)
        with _held_guard:
            _held[owner] = 1
        try:
            yield path
        finally:
            with _held_guard:
                _held.pop(owner, None)
    finally:
        try:
            _unlock(fd)
        finally:
            os.close(fd)


@contextlib.contextmanager
def hold_all(
    kind: str,
    keys: Iterable[str],
    *,
    label,
    error_type: type[Exception] = RecordLockBusy,
    timeout: float | None = None,
) -> Iterator[None]:
    """Hold several records' locks, taken in one fixed order so two writers never wait on each other.

    label(key) names one record in the busy message."""
    with contextlib.ExitStack() as stack:
        for key in sorted(set(keys)):
            stack.enter_context(
                hold(kind, key, label=label(key), error_type=error_type, timeout=timeout)
            )
        yield
