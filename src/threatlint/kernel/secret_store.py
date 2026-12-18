"""The pieces every credential store shares: an owner-only JSON writer and an optional keyring.

Stores keep their own paths, record formats and kill switches; they call these two functions so the
file mode and the keyring probe are written once.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path


def write_private_json(path: Path, payload, *, indent: int | None = None) -> None:
    """Replace path with payload as JSON text, owner-only (0600), through a temporary file.

    The text goes to an exclusive "<name>.<random>.tmp" beside path, opened with mode 0600, is flushed
    and fsynced, and then os.replace puts it in place, so a writer that is killed mid-write leaves the
    old file whole. Text mode keeps the platform newline (CRLF on Windows when indented). On POSIX the
    temporary file is chmodded to 0600 against the umask; on Windows the profile ACL applies.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.urandom(8).hex()}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=indent)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name != "nt":
            os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def optional_keyring(disabled_by: str):
    """The keyring module when it is installed and has a usable backend; None otherwise.

    The environment variable disabled_by set to exactly "1" means no keyring, without importing it;
    it is read on every call.
    """
    if os.environ.get(disabled_by) == "1":
        return None
    try:
        import keyring  # noqa: PLC0415 - optional dependency

        keyring.get_keyring()
        return keyring
    except Exception:  # noqa: BLE001 - any backend failure means "not available"
        return None
