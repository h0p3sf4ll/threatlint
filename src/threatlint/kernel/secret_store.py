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
    """Create or truncate path with mode 0600 and write payload as JSON text.

    Text mode keeps the platform newline (CRLF on Windows when indented). On POSIX an existing file
    keeps its old mode through O_CREAT, so it is chmodded to 0600; on Windows the profile ACL applies.
    The file is truncated in place, not replaced, as every store has always done.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=indent)
    if os.name != "nt":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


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
