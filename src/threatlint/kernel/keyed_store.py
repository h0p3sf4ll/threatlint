"""What the keyed credential files share (ado.json, gitlab.json, bitbucket.json: one record per target).

seal_records seals each record's plaintext secret an older build saved, through the caller's seal (its
secret_box.seal_into: the kernel imports only the standard library), so every writer of these files seals. source and retire move gitlab.json and bitbucket.json from ~/.threatlint, where
older builds kept them whatever THREATLINT_HOME said: reads use the old file only while the new one is
missing, and the first write to the new one removes it.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path


def seal_records(
    records: dict[str, dict], field: str, sealed: str, seal: Callable[[str, dict, str], dict]
) -> tuple[dict[str, dict], int]:
    """records with every plaintext field replaced by seal(key, record without it, secret), which sets the
    sealed field; and how many were sealed. A plaintext copy beside a sealed one is dropped: readers prefer
    the sealed one.
    A record that is not a dict raises TypeError, before the caller opens the file."""
    result, count = {}, 0
    for key, record in records.items():
        if not isinstance(record, dict):
            raise TypeError(f"credential record {key!r} is not an object")
        if field in record:
            plain = record[field]
            record = {name: value for name, value in record.items() if name != field}
            if isinstance(plain, str) and plain and sealed not in record:
                record = seal(key, record, plain)
                count += 1
        result[key] = record
    return result, count


def has_plaintext(records: dict[str, dict], field: str) -> bool:
    return any(field in record for record in records.values())


def legacy(path: Path) -> Path:
    """Where an older build kept this file: ~/.threatlint, whatever THREATLINT_HOME said."""
    return Path.home() / ".threatlint" / path.name


def source(path: Path) -> Path:
    """The file to read: path, else the legacy copy while path is missing."""
    old = legacy(path)
    return old if old != path and not path.exists() and old.exists() else path


def retire(path: Path) -> None:
    """Remove the legacy copy once path has been written."""
    old = legacy(path)
    if old != path:
        old.unlink(missing_ok=True)
