"""Where BOM documents are written: any folder or file on disk the user names, or their saved default.

A collection writes to, in order of precedence:

1. --output FILE: exactly that file ("-" writes to standard output);
2. --output-dir DIR: a named file in DIR;
3. THREATLINT_BOM_DIR: a named file in that folder;
4. the folder saved with `threatlint bom store --set DIR` (kept in ~/.threatlint/bom.json, or under
   THREATLINT_HOME when it is set);
5. the current directory.

A folder is created when it does not exist. Every document is written to a temporary file in the destination
folder and moved into place, so a reader never sees half a document, and a named file never replaces another:
a name already taken gets a numbered suffix.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

ENV_DIRECTORY = "THREATLINT_BOM_DIR"
CONFIG_NAME = "bom.json"
EXTENSIONS = {"cyclonedx": ".cdx.json", "spdx": ".spdx.json"}


class StoreError(Exception):
    """A destination that cannot be used, said so the user can fix it."""


def home() -> Path:
    return Path(os.environ.get("THREATLINT_HOME") or Path.home() / ".threatlint")


def config_path() -> Path:
    return home() / CONFIG_NAME


def _absolute(path: str) -> Path:
    return Path(os.path.expandvars(path)).expanduser().resolve()


def saved_directory() -> Path | None:
    try:
        data = json.loads(config_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    value = data.get("directory") if isinstance(data, dict) else None
    return Path(value) if isinstance(value, str) and value else None


def _umask_mode() -> int:
    """The mode open() would give a new file: mkstemp makes it owner-only, and a document is not a secret."""
    mask = os.umask(0)
    os.umask(mask)
    return 0o666 & ~mask


def _write_atomically(path: Path, text: str, *, replace: bool, private: bool = False) -> Path:
    """Write text to path through a temporary file in the same folder. Without replace, a taken name gets
    a numbered suffix (name-2.cdx.json, name-3.cdx.json, ...) and the name used is returned."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".threatlint-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        if not private:
            os.chmod(temporary, _umask_mode())
        if replace:
            os.replace(temporary, path)
            return path
        stem, suffix = _split_extension(path.name)
        candidate, number = path, 2
        while True:
            try:
                os.link(temporary, candidate)  # fails, rather than replaces, when the name is taken
                os.unlink(temporary)
                return candidate
            except FileExistsError:
                candidate, number = path.with_name(f"{stem}-{number}{suffix}"), number + 1
            except OSError:  # a file system without hard links: check, then move
                if candidate.exists():
                    candidate, number = path.with_name(f"{stem}-{number}{suffix}"), number + 1
                    continue
                os.replace(temporary, candidate)
                return candidate
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _split_extension(name: str) -> tuple[str, str]:
    for suffix in (".cdx.json", ".spdx.json", ".json"):
        if name.endswith(suffix):
            return name[: -len(suffix)], suffix
    stem, dot, extension = name.rpartition(".")
    return (stem, dot + extension) if stem else (name, "")


def save_directory(path: str) -> Path:
    """Save path as the default BOM folder, creating it, and return it as an absolute path."""
    directory = _absolute(path)
    _usable_directory(directory)
    _write_atomically(
        config_path(),
        json.dumps({"directory": str(directory)}, indent=2) + "\n",
        replace=True,
        private=True,
    )
    return directory


def clear_directory() -> bool:
    try:
        config_path().unlink()
        return True
    except FileNotFoundError:
        return False


@dataclass(frozen=True)
class Destination:
    """A folder for named documents, or one exact file, and the setting that chose it."""

    directory: Path | None
    file: Path | None
    origin: str  # --output, --output-dir, THREATLINT_BOM_DIR, saved, current directory, stdout

    @property
    def stdout(self) -> bool:
        return self.origin == "stdout"


def _usable_directory(directory: Path) -> None:
    if directory.exists() and not directory.is_dir():
        raise StoreError(f"{directory} exists and is not a folder.")
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise StoreError(f"cannot create the folder {directory}: {exc.strerror or exc}") from exc
    if not os.access(directory, os.W_OK | os.X_OK):
        raise StoreError(f"the folder {directory} is not writable.")


def resolve(output: str | None = None, output_dir: str | None = None) -> Destination:
    if output == "-":
        return Destination(None, None, "stdout")
    if output:
        file = _absolute(output)
        if file.is_dir():
            raise StoreError(f"{file} is a folder: use --output-dir to write named files into it.")
        _usable_directory(file.parent)
        return Destination(None, file, "--output")
    saved = saved_directory()
    for value, origin in (
        (output_dir, "--output-dir"),
        (os.environ.get(ENV_DIRECTORY, "").strip() or None, ENV_DIRECTORY),
        (str(saved) if saved else None, "saved"),
    ):
        if value:
            directory = _absolute(value)
            _usable_directory(directory)
            return Destination(directory, None, origin)
    directory = Path.cwd().resolve()
    _usable_directory(directory)
    return Destination(directory, None, "current directory")


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", text.lower()).strip("-.") or "checkout"


def file_name(
    subject_name: str, branch: str | None, kind: str, fmt: str, moment: datetime.datetime
) -> str:
    """<repository>-<branch>-<sbom|aibom>-<UTC time><.cdx.json|.spdx.json>."""
    stamp = moment.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H%M%SZ")
    return f"{_slug(subject_name)}-{_slug(branch or 'no-branch')}-{kind}-{stamp}{EXTENSIONS[fmt]}"


def write(destination: Destination, name: str, text: str) -> Path:
    """Write one document; return the path written. An exact --output file is replaced; a named file never is."""
    if destination.file is not None:
        try:
            return _write_atomically(destination.file, text, replace=True)
        except OSError as exc:
            raise StoreError(f"cannot write {destination.file}: {exc.strerror or exc}") from exc
    if destination.directory is None:
        raise StoreError("no destination folder")  # resolve() never returns this without stdout
    try:
        return _write_atomically(destination.directory / name, text, replace=False)
    except OSError as exc:
        raise StoreError(
            f"cannot write into {destination.directory}: {exc.strerror or exc}"
        ) from exc
