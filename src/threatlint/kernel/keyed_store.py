"""What the keyed credential files share (ado.json, gitlab.json, bitbucket.json: one record per target).

seal_records seals each record's plaintext secret an older build saved, through the caller's seal (its
secret_box.seal_into: the kernel imports only the standard library), so every writer of these files seals.
source and save move gitlab.json and bitbucket.json from ~/.threatlint, where older builds kept them
whatever THREATLINT_HOME said: reads use the old file (and its directory's secrets.key) only while the new
one is missing, and the first write to the new one copies its records there. A sealed record is reopened
with the old directory's key and sealed again under the new one, never copied as it is. The old file is
removed only when it held no sealed value (an older build's plaintext) and the new file reads back as
written: one with sealed values is also the file this build writes while THREATLINT_HOME is unset.
"""

from __future__ import annotations

import json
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


def save(
    path: Path,
    records: dict[str, dict],
    field: str,
    sealed: str,
    *,
    seal: Callable[[str, dict, str], dict],
    reopen: Callable[[Path, str, dict], str | None],
    write: Callable[[dict[str, dict]], object],
    whole: bool = False,
) -> int:
    """Seal records (read from source(path)) and write them to path; the number sealed.

    write(sealed records) writes path and returns the payload it wrote. When the records came from the
    legacy copy this is the move: reopen(legacy directory, key, record) opens each sealed record with
    that directory's key (None when it does not open) and seal seals it again for path. A record that
    does not reopen is left out of path; with whole the move is refused instead, and nothing is written.
    The legacy copy is removed only when it holds no sealed field and path reads back as written.
    """
    origin = source(path)
    moving = origin != path
    try:
        keep = moving and _keeps(origin, sealed)
    except (OSError, ValueError):
        keep = True
    if moving:
        opened = {}
        for key, record in records.items():
            if sealed in record:
                plain = reopen(origin.parent, key, record)
                if plain is None:
                    continue
                record = {name: value for name, value in record.items() if name != sealed}
                record[field] = plain
            opened[key] = record
        if whole and len(opened) != len(records):
            return 0
        records = opened
    result, count = seal_records(records, field, sealed, seal)
    payload = write(result)
    if moving and not keep and _reads_back(path, payload):
        origin.unlink(missing_ok=True)
    return count


def _keeps(old: Path, sealed: str) -> bool:
    """Whether the legacy copy must stay: it holds a sealed field, or is not a JSON object."""
    text = old.read_text(encoding="utf-8")
    return not isinstance(json.loads(text), dict) or f'"{sealed}"' in text


def _reads_back(path: Path, payload: object) -> bool:
    try:
        return json.loads(path.read_text(encoding="utf-8")) == payload
    except (OSError, ValueError):
        return False
