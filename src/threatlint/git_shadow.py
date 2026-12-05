"""The git directory the review tools build for a reviewed folder (the full git isolation, step 3).

A reviewed folder can bring its own .git, and git runs programs and reads files that its
configuration, hooks and other files name. The builder makes a small git directory of the tool's
own (a generation) for such a folder: git started with GIT_DIR naming it and GIT_WORK_TREE naming the
folder reads the repository's objects (through one alternates line) and checked copies of its refs,
index and a few plain files, and nothing else of the repository's .git: no configuration, hook,
attribute driver or link. The command line's Bash tool starts git with it
(agent_tools._git_location). The builder itself starts git twice at most, for the generation
alone: git ls-files to check the names of its copy of the index, and git update-index to mark
submodule entries skip-worktree in that copy.

The pieces, each mirrored by web/lib/git-shadow.cjs and both held to tests/fixtures/
git-shadow-corpus.json:

- classify: what the folder is, by lstat alone (served, no git data, or not served and why);
- parse_allowed: the strict reader of config and config.worktree, never git's parser, no includes,
  an allow-list of keys with closed values;
- config_text: the one configuration text both runtimes write;
- packed_refs: one packed-refs file (packed refs overlaid by loose ones, only names that pass git's
  ref-name rules) and the symbolic refs as loose files;
- build_generation: the copies, bounded, into an empty folder;
- outside_folder_link: whether the work tree holds a link to a folder outside it (Windows: git
  status, git ls-files and git grep walk through a junction);
- ShadowBuilder: one generation per fingerprint under a temporary base outside the folder, a lock
  per root, removal at exit.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import threading
from dataclasses import dataclass, field

from threatlint.kernel import file_owner
from threatlint.kernel.windows_paths import (
    _is_windows_device,
    _windows_drive_relative,
    _windows_refused,
)

_WINDOWS = os.name == "nt"
_READ_FLAGS = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
# Linux and macOS: an open fails on a link at the last name instead of following it.
_NO_FOLLOW = getattr(os, "O_NOFOLLOW", 0)
METADATA_CAP = 4096
REF_CAP = 1024
CONFIG_CAP = 1024 * 1024
CONFIG_LINES = 200_000
TRACKING_CAP = 2000
INDEX_CAP = 1024 * 1024 * 1024
PACKED_REFS_CAP = 512 * 1024 * 1024
PSEUDO_REF_CAP = 1024 * 1024
SHALLOW_CAP = 16 * 1024 * 1024
EXCLUDE_CAP = 1024 * 1024
LOG_TAIL = 256 * 1024
REFTABLE_CAP = 512 * 1024 * 1024
LINK_HOPS = 40
KEPT_GENERATIONS = 3
GIT_TIMEOUT = 30
LISTING_CAP = 256 * 1024 * 1024
SUBMODULE_MODE = "160000"
PSEUDO_REFS = ("ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD")
# Refs git keeps per worktree: a linked worktree's own, in its admin folder.
PER_WORKTREE = ("refs/bisect/", "refs/worktree/", "refs/rewritten/")
KNOWN_EXTENSIONS = (
    "objectformat",
    "refstorage",
    "worktreeconfig",
    "partialclone",
    "preciousobjects",
)
OBJECT_FORMATS = {"sha1": 40, "sha256": 64}
REF_STORAGES = ("files", "reftable")
REFTABLE_HEAD = b"ref: refs/heads/.invalid\n"
REFTABLE_STUB = b"this repository uses the reftable format\n"
NO_SIGNATURE_PROGRAM = "no-signature-program"
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_NAME_SURROGATE = 0x20000000

# The strict reader: one key per line, a value that is one bare word or one quoted string without
# escapes, an optional comment after it; anything else is not taken.
_SECTION = re.compile(
    r'^\s*\[\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:"((?:[^"\\]|\\["\\])*)"\s*)?\]\s*(?:[#;].*)?$'
)
_ENTRY = re.compile(
    r'^\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:(=)\s*("[^"\\]*"|[^\s"#;\\]+)?)?\s*(?:[#;].*)?$'
)
TRUE_WORDS = ("true", "yes", "on", "1")
FALSE_WORDS = ("false", "no", "off", "0", "")
CORE_BOOLEANS = (
    "filemode",
    "symlinks",
    "ignorecase",
    "precomposeunicode",
    "sparsecheckout",
    "sparsecheckoutcone",
    # Git for Windows: without it a path of 260 characters or more is 'Filename too long' and git
    # status calls a modified tree clean.
    "longpaths",
)
CORE_WORDS = {"autocrlf": ("true", "false", "input"), "eol": ("lf", "crlf", "native")}
CORE_ORDER = (*CORE_BOOLEANS, "autocrlf", "eol")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9._/-]+$")
_REF = re.compile(r"^refs/[A-Za-z0-9._/-]+$")
_REFSPEC = re.compile(r"^\+?refs/[A-Za-z0-9._/*-]+:refs/[A-Za-z0-9._/*-]+$")
_HEX = re.compile(r"^[0-9a-f]+$")
_DIGITS = re.compile(r"[0-9]+")
# The one text rule of refs, HEAD, packed-refs and gitfiles in both builders: strict UTF-8 that
# keeps a byte-order mark, only git's own whitespace trimmed (str.strip() would also take U+001C to
# U+001F and U+0085, and the Workbench's trim() U+FEFF), one trailing carriage return removed from
# a packed-refs line.
GIT_SPACE = " \t\n\r"
_ABOVE_EVERY_VERSION = 2**63
_REFNAME_FORBIDDEN = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class NotServed(Exception):
    """The builder cannot serve this folder; the tool answers with an existing refusal."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Classification:
    """What a folder is: 'served' (with where git data is read), 'no-git-data' or 'not-served'.

    git_dir is where HEAD, the index, logs/HEAD and the pseudo refs are read; common_dir is where
    the objects, refs, packed-refs, configuration, shallow and info/exclude are read (the same
    folder unless the folder is a linked worktree)."""

    kind: str
    reason: str = ""
    git_dir: str = ""
    common_dir: str = ""
    linked: bool = False
    settings: dict = field(default_factory=dict, compare=False)


# --- reading the file system without following anything ---------------------------------------


def is_link(info: os.stat_result) -> bool:
    """A symbolic link, or a Windows reparse point that names another place (a junction)."""
    tag = getattr(info, "st_reparse_tag", 0)
    return (
        stat.S_ISLNK(info.st_mode)
        or tag in (_IO_REPARSE_TAG_MOUNT_POINT, _IO_REPARSE_TAG_SYMLINK)
        or bool(tag & _NAME_SURROGATE)
    )


def lstat_or_none(path: str) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


def plain_dir(path: str) -> bool:
    info = lstat_or_none(path)
    return info is not None and not is_link(info) and stat.S_ISDIR(info.st_mode)


def _same_file(info: os.stat_result, opened: os.stat_result) -> bool:
    """Whether an opened file is the one lstat saw: a link or another file swapped in between the
    two calls has another device or file number."""
    return (info.st_dev, info.st_ino) == (opened.st_dev, opened.st_ino)


def _open_plain(path: str) -> int | None:
    """A descriptor for reading, opened without following a link at the last name where the
    platform can (O_NOFOLLOW), or None when the open fails."""
    try:
        return os.open(path, _READ_FLAGS | _NO_FOLLOW)
    except OSError:
        return None


def read_plain(path: str, cap: int) -> bytes | None:
    """A regular file's bytes, opened once without blocking, or None when it is missing, is not
    a regular file (a link included), holds more than cap bytes, or is not the file lstat saw."""
    info = lstat_or_none(path)
    if info is None or is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_size > cap:
        return None
    descriptor = _open_plain(path)
    if descriptor is None:
        return None
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or not _same_file(info, opened):
            return None
        chunks, left = [], cap + 1
        while left > 0:
            chunk = os.read(descriptor, min(left, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
    finally:
        os.close(descriptor)
    data = b"".join(chunks)
    return None if len(data) > cap else data


def read_git_metadata(path: str) -> str:
    """A small git metadata file (a gitfile, gitdir or commondir) as text, by the one text rule of
    refs, HEAD, packed-refs and gitfiles (a byte-order mark kept, only GIT_SPACE trimmed); raises
    NotServed."""
    data = read_plain(path, METADATA_CAP)
    if data is None:
        raise NotServed("gitfile-not-linked-worktree")
    return data.decode("utf-8", "replace").strip(GIT_SPACE)


def _text_refused(text: str) -> bool:
    """A path a metadata file or a link holds, refused on its text before any lookup: a control
    character anywhere; on Windows a share, namespace or device word or a drive-relative word
    (kernel/windows_paths.py, the rules the Bash tool applies to every word)."""
    if not text or _CONTROL.search(text):
        return True
    if not _WINDOWS:
        return False
    return _windows_refused(text) or _windows_drive_relative(text)


def walk_links(base: str, text: str) -> tuple[str, bool]:
    """Where a path really leads, read from base: its parts one at a time, each link resolved
    before a following '..', a link's target refused on its text before it is followed. The
    second value says whether every part was found; raises NotServed for a refused target or too
    many links."""
    separators = r"[\\/]" if _WINDOWS else "/"
    drive, rest = os.path.splitdrive(text) if _WINDOWS else ("", text)
    if os.path.isabs(text) or (_WINDOWS and rest[:1] in ("\\", "/")):
        current = (drive or os.path.splitdrive(base)[0]) + os.sep
    else:
        current, rest = base, text
    pending = list(reversed(re.split(separators, rest)))
    hops = 0
    while pending:
        part = pending.pop()
        if part in ("", "."):
            continue
        if part == "..":
            current = os.path.dirname(current)
            continue
        candidate = current.rstrip("\\/") + os.sep + part
        info = lstat_or_none(candidate)
        if info is None:
            return os.path.normpath(os.path.join(candidate, *reversed(pending))), False
        if not is_link(info):
            current = candidate
            continue
        hops += 1
        target = re.sub(r"^\\\\\?\\(?=[A-Za-z]:\\)", "", os.readlink(candidate))
        if hops > LINK_HOPS or _text_refused(target):
            raise NotServed("gitfile-not-linked-worktree")
        target_drive, target_rest = os.path.splitdrive(target) if _WINDOWS else ("", target)
        if os.path.isabs(target) or (_WINDOWS and target_rest[:1] in ("\\", "/")):
            current = (target_drive or os.path.splitdrive(current)[0]) + os.sep
        pending.extend(reversed(re.split(separators, target_rest)))
    return os.path.normpath(current), True


def walked_metadata_path(base: str, text: str) -> str:
    if _text_refused(text):
        raise NotServed("gitfile-not-linked-worktree")
    walked, found = walk_links(base, text)
    if not found:
        raise NotServed("gitfile-not-linked-worktree")
    return walked


def _same_path(left: str, right: str) -> bool:
    return os.path.normcase(os.path.normpath(left)) == os.path.normcase(os.path.normpath(right))


# --- the strict reader -----------------------------------------------------------------------


def safe_name(name: str) -> bool:
    return (
        bool(_SAFE_NAME.match(name))
        and ".." not in name
        and not name.startswith(("/", "-", "."))
        and not name.endswith(("/", ".lock"))
    )


def _unquote(value: str) -> str:
    return value[1:-1] if len(value) >= 2 and value[0] == value[-1] == '"' else value


def parse_allowed(text: str) -> dict:
    """The allow-listed settings of a configuration text, read strictly (never git's parser).

    {'core': {key: value}, 'remote': {name: [refspec]}, 'branch': {name: {'remote', 'merge'}},
    'format': {'version': int, 'extensions': {name: value or None}}}. A line not in the strict form
    is not taken, nor is a line continued from it; include lines are ordinary unknown keys."""
    found: dict = {
        "core": {},
        "remote": {},
        "branch": {},
        "format": {"version": 0, "extensions": {}},
    }
    section = sub = None
    taken = 0
    continued = False
    for raw in text.split("\n")[:CONFIG_LINES]:
        line = raw[:-1] if raw.endswith("\r") else raw
        if continued:
            continued = (len(line) - len(line.rstrip("\\"))) % 2 == 1
            continue
        if (len(line) - len(line.rstrip("\\"))) % 2 == 1:
            continued = True
            continue
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        if stripped.startswith("["):
            header = _SECTION.match(line)
            section = header.group(1).lower() if header else None
            quoted = header.group(2) if header else None
            sub = None if quoted is None else re.sub(r"\\(.)", r"\1", quoted)
            continue
        entry = _ENTRY.match(line)
        if section is None or entry is None:
            continue
        key = entry.group(1).lower()
        value = None if entry.group(2) is None else _unquote(entry.group(3) or "")
        if section == "core" and sub is None:
            _take_core(found["core"], key, value)
        elif section == "extensions" and sub is None:
            found["format"]["extensions"][key] = None if value is None else value.lower()
        elif section in ("remote", "branch") and sub and safe_name(sub) and taken < TRACKING_CAP:
            taken += _take_tracking(found, section, sub, key, value)
    return found


def _take_core(core: dict, key: str, value: str | None) -> None:
    if key == "repositoryformatversion":
        return
    if key in CORE_BOOLEANS:
        word = "true" if value is None else value.lower()
        if word in TRUE_WORDS:
            core[key] = "true"
        elif word in FALSE_WORDS:
            core[key] = "false"
        else:
            core.pop(key, None)
    elif key in CORE_WORDS:
        word = "true" if value is None else value.lower()
        if key == "autocrlf" and word in TRUE_WORDS:
            word = "true"
        elif key == "autocrlf" and word in FALSE_WORDS:
            word = "false"
        if word in CORE_WORDS[key]:
            core[key] = word
        else:
            core.pop(key, None)


def _take_tracking(found: dict, section: str, sub: str, key: str, value: str | None) -> int:
    if value is None:
        return 0
    if section == "remote" and key == "fetch" and _REFSPEC.match(value) and ".." not in value:
        found["remote"].setdefault(sub, []).append(value)
        return 1
    if section == "branch" and key == "remote" and (value == "." or safe_name(value)):
        found["branch"].setdefault(sub, {})["remote"] = value
        return 1
    if section == "branch" and key == "merge" and _REF.match(value) and ".." not in value:
        found["branch"].setdefault(sub, {})["merge"] = value
        return 1
    return 0


def format_version(text: str) -> int:
    """core.repositoryformatversion as the strict reader sees it (0 when absent or not a number).

    A number is ASCII digits only, as the Workbench's formatVersion reads it (str.isdigit takes
    other digits, U+00B2 and U+0662 among them, that int() refuses or reads as numbers). A number
    longer than int() takes (more than 4,300 digits) or than any version is above every version
    git knows, as the Workbench's Number reads it."""
    section = None
    version = 0
    for raw in text.split("\n")[:CONFIG_LINES]:
        line = raw.rstrip("\r")
        if line.strip().startswith("["):
            header = _SECTION.match(line)
            section = header.group(1).lower() if header and header.group(2) is None else None
            continue
        entry = _ENTRY.match(line)
        if section == "core" and entry and entry.group(1).lower() == "repositoryformatversion":
            word = _unquote(entry.group(3) or "")
            if _DIGITS.fullmatch(word):
                digits = word.lstrip("0") or "0"
                version = int(digits) if len(digits) <= 18 else _ABOVE_EVERY_VERSION
    return version


def read_settings(text: str, worktree_text: str | None = None) -> dict:
    """The allow-listed settings of config, with config.worktree's core values over them."""
    found = parse_allowed(text)
    found["format"]["version"] = format_version(text)
    if worktree_text is not None:
        found["core"].update(parse_allowed(worktree_text)["core"])
    return found


def format_problem(settings: dict) -> str:
    """Why the configuration's format is not served, or ''."""
    version = settings["format"]["version"]
    extensions = settings["format"]["extensions"]
    if version > 1:
        return "format-version"
    if any(name not in KNOWN_EXTENSIONS for name in extensions):
        return "extension"
    if extensions.get("objectformat", "sha1") not in OBJECT_FORMATS:
        return "extension"
    if extensions.get("refstorage", "files") not in REF_STORAGES:
        return "extension"
    return ""


# --- the configuration text ------------------------------------------------------------------


def _quoted(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def config_text(settings: dict, generation: str, user: tuple[tuple[str, str], ...] = ()) -> str:
    """The one configuration text both runtimes write into a generation."""
    extensions = settings["format"]["extensions"]
    object_format = extensions.get("objectformat", "sha1")
    ref_storage = extensions.get("refstorage", "files")
    version = 1 if (object_format != "sha1" or ref_storage != "files") else 0
    program = _quoted(f"{generation.replace(os.sep, '/')}/{NO_SIGNATURE_PROGRAM}")
    lines = [
        "[core]",
        f"\trepositoryformatversion = {version}",
        "\tbare = false",
        "\tlogallrefupdates = false",
        # git reads no multi-pack-index (nor its incremental chain or its bitmap): its pack names
        # are joined to <store>/pack/ with any '..' kept, so one could name another store's pack.
        "\tmultipackindex = false",
        # Nor a commit-graph: a chain line is joined to graph-<line>.graph with any '..' kept,
        # so one could name another store's graph (git 2.50.1 opens it).
        "\tcommitgraph = false",
        "[gpg]",
        f"\tprogram = {program}",
        '[gpg "ssh"]',
        f"\tprogram = {program}",
        '[gpg "x509"]',
        f"\tprogram = {program}",
    ]
    if user:
        lines.append("[core]")
        lines.extend(f"\t{key.partition('.')[2]} = {value}" for key, value in user)
    core = settings["core"]
    if any(key in core for key in CORE_ORDER):
        lines.append("[core]")
        lines.extend(f"\t{key} = {core[key]}" for key in CORE_ORDER if key in core)
    if version:
        lines.append("[extensions]")
        if object_format != "sha1":
            lines.append(f"\tobjectformat = {object_format}")
        if ref_storage != "files":
            lines.append(f"\trefstorage = {ref_storage}")
    for name, specs in settings["remote"].items():
        lines.append(f'[remote "{name}"]')
        lines.extend(f"\tfetch = {spec}" for spec in specs)
    for name, keys in settings["branch"].items():
        if "remote" in keys and "merge" in keys:
            lines.extend([f'[branch "{name}"]', f"\tremote = {keys['remote']}"])
            lines.append(f"\tmerge = {keys['merge']}")
    return "\n".join(lines) + "\n"


# --- refs ------------------------------------------------------------------------------------


def refname_ok(name: str) -> bool:
    """git's ref-name rules (check-ref-format) for a name under refs/."""
    if not name.startswith("refs/") or name.endswith(("/", ".")) or name == "@":
        return False
    if ".." in name or "@{" in name or _REFNAME_FORBIDDEN.search(name):
        return False
    if "\ufffd" in name or any(0xD800 <= ord(character) <= 0xDFFF for character in name):
        return False
    # On Windows a part that is a device word would open the device where git or the builder
    # writes or reads the ref as a file (refs/heads/COM1, refs/heads/aux.x/y).
    if _WINDOWS and any(_is_windows_device(part) for part in name.split("/")):
        return False
    return all(
        part and not part.startswith(".") and not part.endswith(".lock") for part in name.split("/")
    )


def object_id_ok(text: str, object_format: str) -> bool:
    return len(text) == OBJECT_FORMATS[object_format] and bool(_HEX.match(text))


def ref_value(data: bytes, object_format: str) -> tuple[str, str] | None:
    """('oid', id) or ('symbolic', target) for a loose ref file's bytes, or None."""
    try:
        text = data.decode("utf-8").strip(GIT_SPACE)
    except UnicodeDecodeError:
        return None
    if text.startswith("ref: "):
        target = text[5:].strip(GIT_SPACE)
        return ("symbolic", target) if refname_ok(target) else None
    return ("oid", text) if object_id_ok(text, object_format) else None


def packed_refs(
    packed: bytes | None, loose: dict[str, bytes], object_format: str
) -> tuple[bytes, dict[str, bytes]]:
    """One packed-refs file (the packed refs overlaid by the loose ones, names sorted by bytes,
    peeled lines kept where the value is the packed one) and the symbolic refs, as loose files."""
    values: dict[str, str] = {}
    peeled: dict[str, str] = {}
    last = None
    for raw in (packed or b"").split(b"\n"):
        line = raw[:-1] if raw.endswith(b"\r") else raw
        if not line or line.startswith(b"#"):
            continue
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            last = None
            continue
        if text.startswith("^"):
            if last is not None and object_id_ok(text[1:], object_format):
                peeled[last] = text[1:]
            continue
        oid, _, name = text.partition(" ")
        last = None
        if object_id_ok(oid, object_format) and refname_ok(name):
            values[name] = oid
            last = name
    symbolic: dict[str, bytes] = {}
    for name, data in loose.items():
        found = ref_value(data, object_format) if refname_ok(name) else None
        if found is None:
            continue
        kind, value = found
        if kind == "symbolic":
            symbolic[name] = f"ref: {value}\n".encode()
            values.pop(name, None)
            peeled.pop(name, None)
            continue
        if values.get(name) != value:
            peeled.pop(name, None)
        values[name] = value
    lines = [b"# pack-refs with: sorted "]
    for name in sorted(values, key=lambda key: key.encode("utf-8")):
        lines.append(f"{values[name]} {name}".encode())
        if name in peeled:
            lines.append(f"^{peeled[name]}".encode())
    return b"\n".join(lines) + b"\n", dict(sorted(symbolic.items()))


def read_loose_refs(refs_dir: str, prefix: str = "refs") -> dict[str, bytes]:
    """Every regular file under a refs folder, by ref name; a link or a special file anywhere in it
    means the folder is not served. Names are checked later (packed_refs). One folder at a time
    from a stack, never by recursion: a refs folder can be nested deeper than Python's recursion
    limit."""
    found: dict[str, bytes] = {}
    if lstat_or_none(refs_dir) is None:
        return found
    if not plain_dir(refs_dir):
        raise NotServed("refs")
    pending = [(refs_dir, prefix)]
    while pending:
        folder, folder_name = pending.pop()
        below = []
        with os.scandir(folder) as entries:
            listed = sorted(entries, key=lambda item: item.name)
        for entry in listed:
            info = os.lstat(entry.path)
            name = f"{folder_name}/{entry.name}"
            if is_link(info):
                raise NotServed("refs")
            if stat.S_ISDIR(info.st_mode):
                below.append((entry.path, name))
            elif stat.S_ISREG(info.st_mode):
                data = read_plain(entry.path, REF_CAP)
                if data is not None:
                    found[name] = data
            else:
                raise NotServed("refs")
        pending.extend(reversed(below))
    return found


def head_ok(data: bytes | None, object_format: str, reftable: bool) -> bool:
    """HEAD names a ref under refs/ or holds an object id (a reftable repository's HEAD is git's
    fixed placeholder)."""
    if data is None:
        return False
    if reftable:
        return data == REFTABLE_HEAD
    return ref_value(data, object_format) is not None


# --- classification --------------------------------------------------------------------------


def _alternates_problem(objects: str) -> str:
    """'alternates' when objects/info/alternates names a store, judged as git judges each line:
    git trims nothing, so a line that is not exactly empty and does not start with '#' names a
    store (a line of a space, a tab, a carriage return, U+00A0, U+3000 or U+FEFF names the store
    objects/<those bytes>, whose own alternates git reads in turn)."""
    path = os.path.join(objects, "info", "alternates")
    info = lstat_or_none(path)
    if info is None:
        return ""
    data = read_plain(path, METADATA_CAP)
    if data is None:
        return "alternates"
    lines = data.split(b"\n")
    return "alternates" if any(line and not line.startswith(b"#") for line in lines) else ""


def _optional_regular(path: str) -> bool:
    """True when path is missing or a regular file (not a link)."""
    info = lstat_or_none(path)
    return info is None or (not is_link(info) and stat.S_ISREG(info.st_mode))


def classify(root: str) -> Classification:
    """What a folder is for the builder, by lstat alone; root is its real path."""
    try:
        return _classify(root)
    except NotServed as refused:
        return Classification("not-served", refused.reason)
    except OSError:
        return Classification("not-served", "unreadable")


def _classify(root: str) -> Classification:
    if _CONTROL.search(root):
        return Classification("not-served", "control-character")
    dot_git = os.path.join(root, ".git")
    info = lstat_or_none(dot_git)
    if info is None:
        return Classification("no-git-data")
    if is_link(info):
        return Classification("not-served", "dot-git-link")
    linked = False
    if stat.S_ISDIR(info.st_mode):
        git_dir = common = dot_git
        if lstat_or_none(os.path.join(dot_git, "commondir")) is not None:
            return Classification("not-served", "commondir-in-dot-git")
    elif stat.S_ISREG(info.st_mode):
        git_dir, common = _linked_worktree(root, dot_git)
        linked = True
    else:
        return Classification("not-served", "dot-git-other")
    for folder in {git_dir, common}:
        if _CONTROL.search(folder):
            return Classification("not-served", "control-character")
    if read_plain(os.path.join(git_dir, "HEAD"), REF_CAP) is None:
        return Classification("not-served", "head")
    if not _optional_regular(os.path.join(git_dir, "index")):
        return Classification("not-served", "index")
    if not _optional_regular(os.path.join(common, "packed-refs")):
        return Classification("not-served", "packed-refs")
    refs = lstat_or_none(os.path.join(common, "refs"))
    if refs is None or is_link(refs) or not stat.S_ISDIR(refs.st_mode):
        return Classification("not-served", "refs")
    reftable = lstat_or_none(os.path.join(common, "reftable"))
    if reftable is not None and not plain_dir(os.path.join(common, "reftable")):
        return Classification("not-served", "reftable")
    objects = os.path.join(common, "objects")
    if not plain_dir(objects):
        return Classification("not-served", "objects")
    for entry in ("info", "pack"):
        if lstat_or_none(os.path.join(objects, entry)) and not plain_dir(
            os.path.join(objects, entry)
        ):
            return Classification("not-served", "objects")
    problem = _alternates_problem(objects)
    if problem:
        return Classification("not-served", problem)
    settings = _settings(git_dir, common)
    problem = format_problem(settings)
    if problem:
        return Classification("not-served", problem)
    if linked and settings["format"]["extensions"].get("refstorage") == "reftable":
        return Classification("not-served", "reftable-worktree")
    return Classification("served", "", git_dir, common, linked, settings)


def _linked_worktree(root: str, dot_git: str) -> tuple[str, str]:
    """The admin folder and the common folder of an honest linked worktree: the .git file names an
    admin folder whose gitdir file names this .git back and whose commondir names the common
    folder, the admin folder is <common>/worktrees/<name> as git worktree add writes it, and an
    admin folder inside the root keeps its common folder inside the root. Raises NotServed for any
    other gitfile (a submodule or --separate-git-dir checkout, or a chain the folder forged itself
    to reach another repository's objects and refs)."""
    text = read_git_metadata(dot_git)
    if not text.startswith("gitdir:"):
        raise NotServed("gitfile-not-linked-worktree")
    admin = walked_metadata_path(root, text[len("gitdir:") :].strip(GIT_SPACE))
    back = walked_metadata_path(admin, read_git_metadata(os.path.join(admin, "gitdir")))
    if not _same_path(back, dot_git):
        raise NotServed("gitfile-not-linked-worktree")
    common = walked_metadata_path(admin, read_git_metadata(os.path.join(admin, "commondir")))
    if not plain_dir(admin) or not plain_dir(common):
        raise NotServed("gitfile-not-linked-worktree")
    # Both paths are walked (every link resolved), so the comparison is of real places.
    if not _same_path(os.path.dirname(admin), os.path.join(common, "worktrees")):
        raise NotServed("gitfile-not-linked-worktree")
    if _inside_place(admin, root) and not _inside(common, root):
        raise NotServed("gitfile-not-linked-worktree")
    return admin, common


def _inside_place(path: str, folder: str) -> bool:
    """Whether path lies in folder, by its text or by the file numbers of path and its parents:
    Windows reads one folder under several spellings (a trailing dot or space trimmed, a short
    name), and the walked text keeps the one the metadata wrote."""
    if _inside(path, folder):
        return True
    wanted = lstat_or_none(folder)
    if wanted is None or not wanted.st_ino:
        return False
    current = path
    while True:
        info = lstat_or_none(current)
        if info is not None and (info.st_dev, info.st_ino) == (wanted.st_dev, wanted.st_ino):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


def _settings(git_dir: str, common: str) -> dict:
    config_path = os.path.join(common, "config")
    if not _optional_regular(config_path):
        raise NotServed("config")
    data = read_plain(config_path, CONFIG_CAP)
    if data is None and lstat_or_none(config_path) is not None:
        raise NotServed("config")
    text = (data or b"").decode("utf-8", "replace")
    settings = read_settings(text)
    extensions = settings["format"]["extensions"]
    # git reads config.worktree only with the worktreeConfig extension set to true.
    if "worktreeconfig" in extensions and (extensions["worktreeconfig"] or "true") in TRUE_WORDS:
        worktree_path = os.path.join(git_dir, "config.worktree")
        if not _optional_regular(worktree_path):
            raise NotServed("config")
        worktree = read_plain(worktree_path, CONFIG_CAP)
        if worktree is not None:
            settings["core"].update(parse_allowed(worktree.decode("utf-8", "replace"))["core"])
    return settings


# --- the generation --------------------------------------------------------------------------


def _make_folders(folder: str) -> None:
    """os.makedirs(folder, exist_ok=True) without its recursion (one call per missing parent): a
    symbolic ref can be nested deeper than Python's recursion limit."""
    missing = []
    while not os.path.isdir(folder):
        missing.append(folder)
        parent = os.path.dirname(folder)
        if parent == folder:
            break
        folder = parent
    for each in reversed(missing):
        try:
            os.mkdir(each)
        except FileExistsError:
            if not os.path.isdir(each):
                raise


def remove_tree(path: str) -> None:
    """shutil.rmtree(path, ignore_errors=True) without recursion: every folder and file under path,
    deepest first, links removed as links and never followed, errors ignored. Python 3.12's
    shutil.rmtree recurses once per folder level, and a generation can hold a symbolic ref nested
    deeper than the recursion limit."""
    info = lstat_or_none(path)
    if info is None:
        return
    if is_link(info) or not stat.S_ISDIR(info.st_mode):
        _remove_entry(path, info)
        return
    folders, pending = [], [path]
    while pending:
        folder = pending.pop()
        folders.append(folder)
        try:
            with os.scandir(folder) as entries:
                listed = list(entries)
        except OSError:
            continue
        for entry in listed:
            try:
                found = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(found.st_mode) and not is_link(found):
                pending.append(entry.path)
            else:
                _remove_entry(entry.path, found)
    for folder in reversed(folders):
        try:
            os.rmdir(folder)
        except OSError:
            pass


def _remove_entry(path: str, info: os.stat_result) -> None:
    """A file or a link removed (a junction or a folder symbolic link on Windows with rmdir)."""
    try:
        if _WINDOWS and stat.S_ISDIR(info.st_mode):
            os.rmdir(path)
        else:
            os.unlink(path)
    except OSError:
        pass


# What the builder wrote into the generation it is building in this thread: (generation, {name:
# [size, SHA-256]}), recorded from the bytes it wrote, never read back (ShadowBuilder.shadow_for).
_RECORDING = threading.local()


def _write(path: str, data: bytes) -> None:
    _make_folders(os.path.dirname(path))
    with open(path, "wb") as handle:
        handle.write(data)
    recording = getattr(_RECORDING, "files", None)
    if recording is not None:
        generation, files = recording
        name = os.path.relpath(path, generation).replace(os.sep, "/")
        files[name] = [len(data), hashlib.sha256(data).hexdigest()]


def _copy_bounded(source: str, target: str, cap: int, *, keep_times: bool = False) -> bool:
    """Copy a regular file of at most cap bytes; a link, a special file or a larger file is
    absent. With keep_times the copy gets the source's times (never later than the source's)."""
    info = lstat_or_none(source)
    if info is None or is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_size > cap:
        return False
    data = read_plain(source, cap)
    if data is None:
        return False
    _write(target, data)
    if keep_times:
        os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    return True


def _log_tail(source: str, target: str) -> None:
    info = lstat_or_none(source)
    if info is None or is_link(info) or not stat.S_ISREG(info.st_mode):
        return
    descriptor = _open_plain(source)
    if descriptor is None:
        return
    try:
        if not _same_file(info, os.fstat(descriptor)):
            return
        start = max(0, info.st_size - LOG_TAIL)
        os.lseek(descriptor, start, os.SEEK_SET)
        data = os.read(descriptor, LOG_TAIL)
    finally:
        os.close(descriptor)
    if start:
        data = data.partition(b"\n")[2]
    _write(target, data)


def alternates_line(common: str) -> bytes:
    """The one alternates line: the absolute path of the repository's object store."""
    path = os.path.abspath(os.path.join(common, "objects")).replace("\\", "/")
    if _CONTROL.search(path) or path.startswith('"'):
        raise NotServed("control-character")
    return (path + "\n").encode("utf-8")


def build_generation(
    root: str,
    classification: Classification,
    generation: str,
    user: tuple[tuple[str, str], ...] = (),
) -> None:
    """Write the tool's git directory for a served folder into the empty folder generation."""
    git_dir, common = classification.git_dir, classification.common_dir
    settings = classification.settings
    extensions = settings["format"]["extensions"]
    object_format = extensions.get("objectformat", "sha1")
    reftable = extensions.get("refstorage", "files") == "reftable"
    head = read_plain(os.path.join(git_dir, "HEAD"), REF_CAP)
    if not head_ok(head, object_format, reftable):
        raise NotServed("head")
    for folder in ("objects/info", "objects/pack", "info", "refs"):
        os.makedirs(os.path.join(generation, folder), exist_ok=True)
    _write(os.path.join(generation, "config"), config_text(settings, generation, user).encode())
    _write(os.path.join(generation, "HEAD"), head)
    _write(os.path.join(generation, "objects", "info", "alternates"), alternates_line(common))
    if reftable:
        _copy_reftable(os.path.join(common, "reftable"), os.path.join(generation, "reftable"))
        _write(os.path.join(generation, "refs", "heads"), REFTABLE_STUB)
    else:
        packed = read_plain(os.path.join(common, "packed-refs"), PACKED_REFS_CAP)
        if packed is None and lstat_or_none(os.path.join(common, "packed-refs")) is not None:
            raise NotServed("packed-refs")
        loose = read_loose_refs(os.path.join(common, "refs"))
        if classification.linked:
            loose = {name: v for name, v in loose.items() if not name.startswith(PER_WORKTREE)}
            loose.update(read_loose_refs(os.path.join(git_dir, "refs")))
        text, symbolic = packed_refs(packed, loose, object_format)
        _write(os.path.join(generation, "packed-refs"), text)
        for name, data in symbolic.items():
            _write(os.path.join(generation, *name.split("/")), data)
    index = os.path.join(git_dir, "index")
    if lstat_or_none(index) is not None and not _copy_bounded(
        index, os.path.join(generation, "index"), INDEX_CAP, keep_times=True
    ):
        raise NotServed("index")
    with os.scandir(git_dir) as entries:
        shared = sorted(entry.name for entry in entries if entry.name.startswith("sharedindex."))
    for name in shared:
        _copy_bounded(
            os.path.join(git_dir, name), os.path.join(generation, name), INDEX_CAP, keep_times=True
        )
    for name in PSEUDO_REFS:
        _copy_bounded(os.path.join(git_dir, name), os.path.join(generation, name), PSEUDO_REF_CAP)
    _copy_bounded(os.path.join(common, "shallow"), os.path.join(generation, "shallow"), SHALLOW_CAP)
    # A file in a folder that is a link (a junction included) is absent, as a link at the file is.
    if plain_dir(os.path.join(common, "info")):
        _copy_bounded(
            os.path.join(common, "info", "exclude"),
            os.path.join(generation, "info", "exclude"),
            EXCLUDE_CAP,
        )
    if plain_dir(os.path.join(git_dir, "logs")):
        _log_tail(os.path.join(git_dir, "logs", "HEAD"), os.path.join(generation, "logs", "HEAD"))


def _copy_reftable(source: str, target: str) -> None:
    if not plain_dir(source):
        raise NotServed("reftable")
    os.makedirs(target, exist_ok=True)
    total = 0
    with os.scandir(source) as entries:
        for entry in sorted(entries, key=lambda item: item.name):
            info = entry.stat(follow_symlinks=False)
            if is_link(info) or not stat.S_ISREG(info.st_mode):
                raise NotServed("reftable")
            total += info.st_size
            if total > REFTABLE_CAP or not _copy_bounded(
                entry.path, os.path.join(target, entry.name), REFTABLE_CAP
            ):
                raise NotServed("reftable")


# --- the fingerprint -------------------------------------------------------------------------


def _stat_key(path: str) -> list | None:
    info = lstat_or_none(path)
    return None if info is None else [info.st_size, info.st_mtime_ns, info.st_ino, info.st_mode]


def _folder_times(folder: str, into: list) -> None:
    """[folder, its time] for folder and every folder under it, parents first and siblings in name
    order (a link, a junction or a missing folder gives None and is not listed). One folder at a
    time from a stack, never by recursion: a refs folder can be nested deeper than Python's
    recursion limit."""
    pending = [folder]
    while pending:
        current = pending.pop()
        info = lstat_or_none(current)
        if info is None or is_link(info) or not stat.S_ISDIR(info.st_mode):
            into.append([current, None])
            continue
        into.append([current, info.st_mtime_ns])
        with os.scandir(current) as entries:
            below = [
                entry.path
                for entry in sorted(entries, key=lambda item: item.name)
                if entry.is_dir(follow_symlinks=False)
            ]
        pending.extend(reversed(below))


def fingerprint(classification: Classification, user: tuple[tuple[str, str], ...] = ()) -> str:
    """A cheap fingerprint of everything a generation copies: HEAD's text, the times of every
    refs folder (git writes a ref by renaming a lock file into its folder) and the stat data of the
    files copied. A ref file overwritten in place by hand is missed."""
    git_dir, common = classification.git_dir, classification.common_dir
    head = read_plain(os.path.join(git_dir, "HEAD"), REF_CAP) or b""
    parts: list = [classification.kind, git_dir, common, head.decode("utf-8", "replace"), user]
    files = [os.path.join(git_dir, name) for name in ("index", "config.worktree", *PSEUDO_REFS)]
    files += [os.path.join(common, name) for name in ("packed-refs", "config", "shallow")]
    files += [
        os.path.join(common, "info", "exclude"),
        os.path.join(git_dir, "logs", "HEAD"),
        os.path.join(common, "objects", "info", "alternates"),
    ]
    with os.scandir(git_dir) as entries:
        files += sorted(e.path for e in entries if e.name.startswith("sharedindex."))
    parts.append([[path, _stat_key(path)] for path in files])
    folders: list = []
    _folder_times(os.path.join(common, "refs"), folders)
    if classification.linked:
        _folder_times(os.path.join(git_dir, "refs"), folders)
    reftable = os.path.join(common, "reftable")
    if plain_dir(reftable):
        _folder_times(reftable, folders)
        with os.scandir(reftable) as entries:
            parts.append(sorted([e.name, _stat_key(e.path)] for e in entries))
    parts.append(folders)
    return hashlib.sha256(json.dumps(parts, default=str).encode()).hexdigest()


# --- the object store ------------------------------------------------------------------------


def objects_problem(common: str) -> str:
    """'objects' when anything in the repository's object store is a link (a junction included) or
    neither a plain folder nor a regular file, else '': git follows a link there to another store's
    objects. One walk that follows nothing, each entry's type taken from its folder's listing."""
    pending = [os.path.join(common, "objects")]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if is_link(info):
                    return "objects"
                if stat.S_ISDIR(info.st_mode):
                    pending.append(entry.path)
                elif not stat.S_ISREG(info.st_mode):
                    return "objects"
    return ""


# --- folder links in the work tree -----------------------------------------------------------


def outside_folder_link(root: str) -> bool:
    """Whether the folder (its real path) holds a link to a folder outside it: a junction or a
    symbolic link anywhere in the work tree, every .git skipped. One walk that follows nothing, one
    listing per folder, each entry's type taken from its folder's listing; a folder that cannot be
    listed is passed over. git on Windows walks through a junction when it lists or searches
    untracked files (decision 7 of the git isolation)."""
    pending = [root]
    while pending:
        folder = pending.pop()
        try:
            listing = os.scandir(folder)
        except OSError:
            continue
        with listing as entries:
            for entry in entries:
                if entry.name == ".git":
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if is_link(info):
                    if _link_leads_outside(root, folder, entry.name):
                        return True
                elif stat.S_ISDIR(info.st_mode):
                    pending.append(entry.path)
    return False


def _link_leads_outside(root: str, folder: str, name: str) -> bool:
    """Whether the link folder/name leads to a folder outside root, every link on the way resolved
    by walk_links; a target refused on its text, too many links or a link that cannot be read
    counts as leading outside, a link that leads nowhere or to a file does not."""
    try:
        walked, found = walk_links(folder, name)
    except (NotServed, OSError, ValueError):
        return True
    if not found:
        return False
    info = lstat_or_none(walked)
    return info is not None and stat.S_ISDIR(info.st_mode) and not _inside(walked, root)


# --- the index listing -----------------------------------------------------------------------


def _git_env(generation: str) -> dict[str, str]:
    """The environment of the builder's own git: the generation alone, no system or global
    configuration, no transport (git's whole configuration is the generation's own)."""
    from threatlint.kernel.program_search import with_program_search

    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    env.update(
        GIT_DIR=generation,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="none",
        GIT_TERMINAL_PROMPT="0",
        LANG="C",
    )
    return with_program_search(env)


def _run_git(generation: str, args: list[str], stdin: bytes | None = None) -> bytes | None:
    """git started for the generation alone (its working folder is the generation, so git can reach
    nothing else), with the given input or none, a timeout and an output cap; its output, or None
    when it cannot start, times out, fails or answers more than the cap."""
    import subprocess
    import tempfile

    with tempfile.TemporaryFile() as given, tempfile.TemporaryFile() as answer:
        given.write(stdin or b"")
        given.seek(0)
        try:
            done = subprocess.run(
                ["git", "--no-optional-locks", *args],
                cwd=generation,
                env=_git_env(generation),
                stdin=given if stdin is not None else subprocess.DEVNULL,
                stdout=answer,
                stderr=subprocess.DEVNULL,
                timeout=GIT_TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if done.returncode != 0 or answer.tell() > LISTING_CAP:
            return None
        answer.seek(0)
        return answer.read()


def list_index(generation: str) -> bytes | None:
    """git ls-files -s -z of the generation's copy of the index, or None when git cannot list it."""
    return _run_git(generation, ["ls-files", "-s", "-z"])


def mark_skip_worktree(generation: str, names: list[str]) -> bool:
    """git update-index --skip-worktree for names in the generation's copy of the index (git sees
    the generation alone: its working folder is the generation and no work tree is named, so the
    write reaches only the copy); whether git did it, read from the copy listed again (git ls-files
    -t -s -z), because git prints 'Ignoring path' for a name its verify_path rejects, leaves the
    entry unmarked and still exits 0."""
    given = b"".join(name.encode("utf-8") + b"\0" for name in names)
    if _run_git(generation, ["update-index", "--skip-worktree", "-z", "--stdin"], given) is None:
        return False
    listing = _run_git(generation, ["ls-files", "-t", "-s", "-z"])
    return listing is not None and submodules_skipped(listing, len(names))


def submodules_skipped(listing: bytes, count: int) -> bool:
    """Whether git ls-files -t -s -z output (records 'tag mode object stage<TAB>name') shows every
    submodule entry (mode 160000) with the skip-worktree tag 'S', and count of them; False when a
    record is not in that form."""
    seen = 0
    for record in listing.split(b"\0"):
        if not record:
            continue
        head, tab, _name = record.partition(b"\t")
        fields = head.split(b" ")
        if not tab or len(fields) != 4:
            return False
        if fields[1] == SUBMODULE_MODE.encode("ascii"):
            if fields[0] != b"S":
                return False
            seen += 1
    return seen == count


def parse_listing(data: bytes) -> list[tuple[str, str]] | None:
    """(mode, name) of every entry of git ls-files -s -z output, or None when a record is not in
    git's form (mode, object id and stage, a tab, the name) or a name is not UTF-8: one rule on
    every system, as the Workbench's, because a name decoded with loss could not be looked up."""
    entries = []
    for record in data.split(b"\0"):
        if not record:
            continue
        head, tab, raw = record.partition(b"\t")
        fields = head.split(b" ")
        if not tab or len(fields) != 3 or not fields[0].isdigit():
            return None
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        entries.append((fields[0].decode("ascii"), name))
    return entries


# The characters git's core.protectHFS skips when it compares a name with .git (git's
# next_hfs_char), built from their code points so this file stays printable ASCII.
_HFS_IGNORED = frozenset(
    chr(point)
    for first, last in ((0x200C, 0x200F), (0x202A, 0x202E), (0x206A, 0x206F), (0xFEFF, 0xFEFF))
    for point in range(first, last + 1)
)
_GIT_FOLDER_PART = re.compile(r"(?:\.git|git~1)[. ]*(?::.*)?", re.DOTALL)


def _names_git_folder(part: str) -> bool:
    """A part git's verify_path rejects as a name of .git, on every system (core.protectNTFS is on
    by default everywhere, core.protectHFS on macOS): '.git' in any ASCII letter case, the NTFS
    forms 'git~1' and '.git' followed by dots or spaces or a stream name, and the HFS forms with an
    ignored character inside. git update-index --skip-worktree ignores such a name and exits 0."""
    folded = "".join(
        letter.lower() if "A" <= letter <= "Z" else letter
        for letter in part
        if letter not in _HFS_IGNORED
    )
    return _GIT_FOLDER_PART.fullmatch(folded) is not None


def index_name_refused(name: str) -> bool:
    """An index name git could open outside the folder or read differently: empty, absolute, an
    empty, '.' or '..' part, a part git reads as a name of .git (_names_git_folder); on Windows a
    backslash, a colon or a part that is a device word."""
    parts = name.split("/")
    if not name or name.startswith("/") or any(part in ("", ".", "..") for part in parts):
        return True
    if any(_names_git_folder(part) for part in parts):
        return True
    return _WINDOWS and (
        "\\" in name or ":" in name or any(_is_windows_device(part) for part in parts)
    )


def index_problem(root: str, names: list[str]) -> str:
    """Why the index's names are not served, or '': a refused name ('index-name'), or a folder on
    the way to a name that is a link leading outside the root ('index-link'). Every folder is
    looked at once, parents first, each link resolved by walk_links."""
    if any(index_name_refused(name) for name in names):
        return "index-name"
    folders = sorted(
        {
            "/".join(parts[:depth])
            for parts in (n.split("/") for n in names)
            for depth in range(1, len(parts))
        },
        key=lambda folder: (folder.count("/"), folder),
    )
    real: dict[str, str | None] = {"": root}
    for folder in folders:
        parent, _, last = folder.rpartition("/")
        base = real.get(parent)
        if base is None:
            real[folder] = None
            continue
        try:
            walked, found = walk_links(base, last)
        except NotServed:
            return "index-link"
        if not found:
            real[folder] = None
        elif not _inside(walked, root):
            return "index-link"
        else:
            real[folder] = walked
    return ""


# --- generations -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Shadow:
    """What a tool adds to git's environment for a served folder."""

    git_dir: str
    work_tree: str
    generation: str

    @property
    def env(self) -> dict[str, str]:
        return {"GIT_DIR": self.git_dir, "GIT_WORK_TREE": self.work_tree}


def _inside(path: str, folder: str) -> bool:
    path, folder = os.path.normcase(path), os.path.normcase(folder)
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def generation_manifest(generation: str) -> dict | None:
    """Every folder and file of a generation, each file with its size and SHA-256, or None when
    anything there is a link or neither a folder nor a regular file (or cannot be read). The
    builder records it after a build and compares it before it hands the generation out again
    (before each git start), so a file another local principal wrote, changed or removed there
    (a configuration, info/attributes, a hooks folder) makes a new build instead of reaching git.
    One walk that follows nothing; the Workbench's generationManifest is the same."""
    folders: list[str] = []
    files: dict[str, list] = {}
    pending = [""]
    try:
        while pending:
            relative = pending.pop()
            with os.scandir(os.path.join(generation, relative)) as entries:
                listed = list(entries)
            for entry in listed:
                info = entry.stat(follow_symlinks=False)
                name = f"{relative}/{entry.name}" if relative else entry.name
                if is_link(info):
                    return None
                if stat.S_ISDIR(info.st_mode):
                    folders.append(name)
                    pending.append(name)
                elif stat.S_ISREG(info.st_mode):
                    digest = hashlib.sha256()
                    with open(entry.path, "rb") as handle:
                        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                            digest.update(chunk)
                    files[name] = [info.st_size, digest.hexdigest()]
                else:
                    return None
    except OSError:
        return None
    return {"folders": sorted(folders), "files": dict(sorted(files.items()))}


def _written_by_git(name: str) -> bool:
    return name == "index" or name.startswith("sharedindex.")


def unchanged_by_git(built: dict, now: dict, marked: bool) -> bool:
    """Whether a generation's record now is the one taken before git started (built): the same
    folders and files, except that where git marked the submodule entries (marked) it rewrote the
    index, and with a split index its shared index files."""
    if now["folders"] != built["folders"]:
        return False
    if not marked:
        return now["files"] == built["files"]

    def kept(files: dict) -> dict:
        return {name: value for name, value in files.items() if not _written_by_git(name)}

    return kept(now["files"]) == kept(built["files"]) and "index" in now["files"]


# The owner-only access list of the base on Windows: no inherited entry, full control for SYSTEM,
# the Administrators group and the folder's owner (OWNER RIGHTS), so no other local account (one
# TEMP grants Modify, as a sandbox group does on some machines) can write the tool's own git
# directory. tempfile.mkdtemp gives a folder exactly this list since Python 3.12.4 (CVE-2024-4030);
# an older Python gets it from icacls. The Workbench's OWNER_ONLY_GRANT is the same, word for word.
OWNER_ONLY_GRANT = (
    "/inheritance:r",
    "/grant:r",
    "*S-1-5-18:(OI)(CI)F",
    "*S-1-5-32-544:(OI)(CI)F",
    "*S-1-3-4:(OI)(CI)F",
)
_MKDTEMP_OWNER_ONLY = not _WINDOWS or sys.version_info >= (3, 12, 4)
# The closing word of every icacls call on the base: act on the entry the path names itself. icacls
# follows a symbolic link to a folder without it (measured on Windows 11; it never follows a
# junction), and another account that may rename entries of TEMP could swap the folder mkdtemp made
# for a link to a protected folder of this user's while icacls starts: /reset there would open that
# folder to its parent's entries. The Workbench's ON_THE_ENTRY is the same.
ON_THE_ENTRY = "/L"


def protect_folder(folder: str) -> None:
    """Gives folder the owner-only access list with icacls, started by its bare name through the
    program-search rule (never from a working folder), closed input, a time limit; raises when
    icacls cannot start or fails. Windows with a Python older than 3.12.4 only. First /reset
    removes every explicit entry (the folder then inherits its parent's): /inheritance:r removes
    only inherited entries and /grant:r replaces only the SIDs it names, and GitHub's Windows
    runner gives a new folder explicit copies of its parent's entries (CI run 47473613699), one of
    which (the runner's own account) would stay. The read-back (owner_only) stays the proof. Each
    call ends with ON_THE_ENTRY, so neither ever acts on the folder a link leads to."""
    import subprocess

    from threatlint.kernel.program_search import with_program_search

    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    for words in (("/reset",), OWNER_ONLY_GRANT):
        subprocess.run(
            ["icacls", folder, *words, ON_THE_ENTRY],
            cwd=folder,
            env=with_program_search(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=GIT_TIMEOUT,
            check=True,
        )


# The folder of the user's own that holds the base on Windows when the temporary folder is not
# private, under the profile folder: <profile>\.threatlint\git-shadow. The Workbench's
# PRIVATE_FOLDER is the same.
PRIVATE_FOLDER = (".threatlint", "git-shadow")


def default_places() -> tuple[str, str]:
    """The two places the base may be made on Windows: the temporary folder and the user's
    profile folder (the private folder lies under it)."""
    import tempfile

    return tempfile.gettempdir(), os.path.expanduser("~")


def private_chain(folder: str, home: str, user: str, read_dacl) -> bool:
    """Whether folder and each folder above it, up to the profile folder home or the drive root,
    whichever comes first, is a plain folder (not a link) whose access list, read without
    following a link (read_dacl), lets nobody but the user, SYSTEM and Administrators write it
    (file_owner.private_dacl). The profile folder is found by its identity, so another spelling
    of it (an 8.3 short name) stops the walk too. Any error answers False."""

    def lstat_quietly(path: str) -> os.stat_result | None:
        try:
            return os.lstat(path)
        except (OSError, ValueError):
            return None

    home_info = lstat_quietly(home)
    current = os.path.abspath(folder)
    while True:
        info = lstat_quietly(current)
        if info is None or is_link(info) or not stat.S_ISDIR(info.st_mode):
            return False
        try:
            dacl = read_dacl(current)
        except OSError:
            return False
        if dacl is None or not file_owner.private_dacl(dacl, user):
            return False
        if home_info is not None and os.path.samestat(info, home_info):
            return True
        above = os.path.dirname(current)
        if above == current:
            return True
        current = above


# The file each builder holds open in its base for its life (no generation has this name).
HELD_NAME = "held"


def _release_base(held, base: str) -> None:
    """The held file closed, then the base removed (Windows removes no file that is open)."""
    if held is not None:
        held.close()
    remove_tree(base)


class ShadowBuilder:
    """One generation per fingerprint of each root under a base folder of the builder's own, made
    on first use outside every reviewed folder and removed at exit; a lock per root, so the four
    tool calls a model may run at once build a root's generation once. list_index lists the
    generation's copy of the index (git ls-files -s -z through the generation alone); a test may
    give its own. On Windows the base is owner-only (mkdtemp_owner_only: Python's own mkdtemp
    makes it so; otherwise protect_folder gives it the list), and owner_only reads it back.

    The base is made in base when one is named (the tests and the benchmark name one), on Linux
    and macOS in the temporary folder, and on Windows only in a private parent (private_parent):
    places, read_dacl and user_sid stand in for default_places, file_owner.access_list and
    file_owner.user_sid, and windows for the system, in the rows of that choice."""

    def __init__(
        self,
        base: str | None = None,
        user: tuple[tuple[str, str], ...] = (),
        list_index=list_index,
        mark_skip_worktree=mark_skip_worktree,
        protect_folder=protect_folder,
        mkdtemp_owner_only: bool = _MKDTEMP_OWNER_ONLY,
        owner_only=None,
        *,
        windows: bool = _WINDOWS,
        places=None,
        read_dacl=None,
        user_sid=None,
    ):
        self._parent = base
        self._windows = windows
        self._places = places
        self._read_dacl = read_dacl
        self._user_sid = user_sid
        self._base: str | None = None
        # The base's identity at its making (lstat of the path mkdtemp returned), and the file the
        # builder holds open in it.
        self._identity: os.stat_result | None = None
        self._held = None
        self._user = tuple(user)
        self._list_index = list_index
        self._mark_skip_worktree = mark_skip_worktree
        self._protect_folder = protect_folder
        self._mkdtemp_owner_only = mkdtemp_owner_only
        # Whether a folder is the user's own and nobody else's (file_owner.owner_only_folder,
        # looked up at the call, so a test may stand in for it).
        self._owner_only = owner_only
        self._lock = threading.Lock()
        self._roots: dict[str, threading.Lock] = {}
        self._generations: dict[str, list[tuple[str, str]]] = {}
        # What each generation held when it was built (generation_manifest).
        self._manifests: dict[str, dict] = {}
        self._folder_links: dict[str, bool] = {}

    @property
    def base(self) -> str:
        """The builder's base folder, made at the first use in the parent named or the private
        parent (private_parent); before every build and every hand-out it must still be the folder
        made then (check_base), or NotServed is raised."""
        with self._lock:
            if self._base is None:
                import atexit
                import tempfile

                parent = self._parent if self._parent is not None else self._private_parent()
                made = tempfile.mkdtemp(prefix="threatlint-git-shadow-", dir=parent)
                self._base, self._identity, self._held = self._made_base(made)
                atexit.register(_release_base, self._held, self._base)
            self._check_base()
            return self._base

    def _private_parent(self) -> str | None:
        """The folder the base is made in when no parent is named: None (mkdtemp's own, the
        temporary folder) on Linux and macOS, where mkdtemp makes it 0700 and the sticky bit of
        /tmp keeps other users from renaming it. On Windows a parent no account but the user,
        SYSTEM and Administrators can write or delete entries in (private_chain): the temporary
        folder if it is private, otherwise the private folder of the user's (private_folder).
        Raises NotServed('base') when neither is."""
        if not self._windows:
            return None
        temp, home = (self._places or default_places)()
        user = (self._user_sid or file_owner.user_sid)()
        read_dacl = self._read_dacl or file_owner.access_list
        if not user:
            raise NotServed("base")
        if private_chain(temp, home, user, read_dacl):
            return temp
        return self._private_folder(home, user, read_dacl)

    def _private_folder(self, home: str, user: str, read_dacl) -> str:
        """<home>\\.threatlint\\git-shadow (PRIVATE_FOLDER), made once and checked before every
        use: the profile folder must be private, .threatlint (made plain when it is missing, so it
        takes the profile folder's entries) too, and the folder itself must be a plain folder (not
        a link) whose access list, read back, is the owner-only one: made so by Python's own mkdir
        with mode 0o700 from 3.12.4, otherwise (an older Python, or a folder left with another
        list) by protect_folder. Raises NotServed('base') otherwise."""
        top = os.path.join(home, PRIVATE_FOLDER[0])
        folder = os.path.join(top, PRIVATE_FOLDER[1])
        try:
            if not private_chain(home, home, user, read_dacl):
                raise NotServed("base")
            if lstat_or_none(top) is None:
                os.mkdir(top)
            if not private_chain(top, home, user, read_dacl):
                raise NotServed("base")
            if lstat_or_none(folder) is None:
                os.mkdir(folder, 0o700)
            info = os.lstat(folder)
            if is_link(info) or not stat.S_ISDIR(info.st_mode):
                raise NotServed("base")
            owner_only = self._owner_only or file_owner.owner_only_folder
            if not owner_only(folder):
                self._protect_folder(folder)
                if not owner_only(folder):
                    raise NotServed("base")
            if not self._same_base(info, os.lstat(folder)):
                raise NotServed("base")
        except NotServed:
            raise
        except Exception as error:
            raise NotServed("base") from error
        return folder

    def _made_base(self, made: str) -> tuple[str, os.stat_result, object]:
        """The real path of the folder mkdtemp made and its identity, taken from the path mkdtemp
        returned before anything follows a link: a folder swapped for a link (a junction) after
        mkdtemp is refused, not followed. On Windows a base mkdtemp did not make owner-only gets
        the owner-only access list before anything is written in it, and is used only when it is
        still the same folder and still empty, since another account that TEMP lets write could
        swap or fill it before the grant. Then the builder holds the file HELD_NAME open in it
        for its life: on Windows no folder that holds an open file can be renamed, so neither the
        base nor TEMP above it can be moved away and replaced while the builder lives; only then is
        it read back (owner_only), and on Windows the held file's own handle must name the base as
        its folder (file_owner.open_file_folder). Raises (and removes it) otherwise."""
        held = None
        try:
            identity = os.lstat(made)
            if is_link(identity) or not stat.S_ISDIR(identity.st_mode):
                raise NotServed("base")
            if not self._mkdtemp_owner_only:
                self._protect_folder(made)
            after = os.lstat(made)
            if not self._same_base(identity, after) or os.listdir(made):
                raise NotServed("base")
            held = open(os.path.join(made, HELD_NAME), "xb")  # noqa: SIM115 (held for life)
            # Opened in the same folder: one swapped in before the open would have another number.
            if not self._same_base(identity, os.lstat(made)):
                raise NotServed("base")
            # Read back, not trusted from the grant's exit codes: the user's own, and on Windows
            # exactly the owner-only access list (what icacls leaves is read, whatever it reported).
            # Only now that the builder holds its file in the folder: on Windows that folder can no
            # longer be renamed, so what is read is the folder mkdtemp made, not another folder put
            # in its place for the read alone.
            owner_only = self._owner_only or file_owner.owner_only_folder
            if not owner_only(made):
                raise NotServed("base")
            real = os.path.realpath(made)
            # On Windows the held file must lie in the base, read from its handle: another account
            # that may delete entries of TEMP could rename the folder mkdtemp made away for the
            # open alone, put a link to a folder of its own in its place, and put the folder back;
            # before Python 3.12.4 an account that opened the empty folder for its attributes before
            # the grant could turn it into a junction instead. The held file would then pin that
            # account's folder, and the base, still empty, could later be swapped or turned into a
            # junction for a generation's making. The folder that holds the file cannot be renamed
            # while it is open, so the identity read below at that path is the folder that holds it.
            if os.name == "nt":
                holder = file_owner.open_file_folder(held)
                if holder is None or not _same_path(holder, real):
                    raise NotServed("base")
            if not self._same_base(identity, os.lstat(real)):
                raise NotServed("base")
        except BaseException:
            if held is not None:
                held.close()
            remove_tree(made)
            raise
        return real, identity, held

    @staticmethod
    def _same_base(identity: os.stat_result, now: os.stat_result) -> bool:
        return not is_link(now) and stat.S_ISDIR(now.st_mode) and _same_file(identity, now)

    def _check_base(self) -> None:
        """The base is still the folder made at the first use (the same file number, not a link):
        another account that may rename entries of its parent (TEMP on Windows grants some that
        right) could put a folder of its own in its place. Raises NotServed, never rebuilds."""
        info = lstat_or_none(self._base)
        if info is None or not self._same_base(self._identity, info):
            raise NotServed("base")

    def _root_lock(self, root: str) -> threading.Lock:
        with self._lock:
            return self._roots.setdefault(os.path.normcase(root), threading.Lock())

    def shadow_for(self, root: str) -> Shadow | None:
        """The generation for root (its real path), None when it holds no git data; raises
        NotServed with the reason otherwise."""
        with self._root_lock(root):
            classification = classify(root)
            if classification.kind == "no-git-data":
                return None
            if classification.kind != "served":
                raise NotServed(classification.reason)
            # A generation inside the work tree would be one of its files; a root inside the base
            # is the builder's own. Compared by real paths, as the base is spelled, so a root
            # given in another spelling of the same folder (a link, an 8.3 short name) is found.
            base = self.base
            real = os.path.realpath(root)
            if _inside(base, real) or _inside(real, base):
                raise NotServed("shadow-inside-root")
            print_ = fingerprint(classification, self._user)
            key = os.path.normcase(root)
            known = self._generations.setdefault(key, [])
            for made_print, generation in list(known):
                if made_print != print_:
                    continue
                recorded = self._manifests.get(generation)
                if recorded is not None and generation_manifest(generation) == recorded:
                    return Shadow(generation.replace("\\", "/"), root, generation)
                # Changed (or gone) since its build: never handed out again, built anew below.
                known.remove((made_print, generation))
                self._manifests.pop(generation, None)
                remove_tree(generation)
            problem = objects_problem(classification.common_dir)
            if problem:
                raise NotServed(problem)
            label = hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()[:12]
            generation = os.path.join(base, f"{label}-{print_[:16]}")
            # A folder left by a build that failed is never reused: only a finished build is known.
            remove_tree(generation)
            os.makedirs(generation)
            try:
                written: dict[str, list] = {}
                _RECORDING.files = (generation, written)
                try:
                    build_generation(root, classification, generation, self._user)
                finally:
                    _RECORDING.files = None
                # Before any git starts, the files on disk are exactly the bytes the builder wrote.
                built = generation_manifest(generation)
                if built is None or built["files"] != dict(sorted(written.items())):
                    raise NotServed("generation")
                entries = self._check_index(root, generation)
                source = os.path.join(classification.git_dir, "index")
                marked = self._skip_submodules(generation, source, entries)
                # git read the generation's configuration while it listed (and marked) the index:
                # a file changed meanwhile is never handed out.
                manifest = generation_manifest(generation)
                if manifest is None or not unchanged_by_git(built, manifest, marked):
                    raise NotServed("generation")
            except BaseException:
                remove_tree(generation)
                raise
            known.append((print_, generation))
            self._manifests[generation] = manifest
            for _old_print, old in known[:-KEPT_GENERATIONS]:
                remove_tree(old)
                self._manifests.pop(old, None)
            del known[:-KEPT_GENERATIONS]
            return Shadow(generation.replace("\\", "/"), root, generation)

    def links_outside(self, root: str) -> bool:
        """Whether root (its real path) holds a link to a folder outside it (outside_folder_link),
        walked once per root in this process: a link made after that walk is not seen."""
        key = os.path.normcase(root)
        with self._root_lock(root):
            if key not in self._folder_links:
                self._folder_links[key] = outside_folder_link(root)
            return self._folder_links[key]

    def _check_index(self, root: str, generation: str) -> list[tuple[str, str]]:
        """The entries of the generation's copy of the index, every name checked (index_problem);
        raises NotServed when git cannot list it or a name is refused. No index: no entries."""
        if not os.path.isfile(os.path.join(generation, "index")):
            return []
        data = self._list_index(generation)
        entries = None if data is None else parse_listing(data)
        if entries is None:
            raise NotServed("index-listing")
        problem = index_problem(root, [name for _mode, name in entries])
        if problem:
            raise NotServed(problem)
        return entries

    def _skip_submodules(self, generation: str, source: str, entries) -> bool:
        """Submodule entries (mode 160000) of the copy marked skip-worktree, so git opens no
        submodule to compare its work tree whatever .gitmodules or an option says; the copy keeps
        the source index's times (the rule of build_generation's copy). Whether git rewrote the
        index; raises NotServed when git cannot mark them."""
        names = [name for mode, name in entries if mode == SUBMODULE_MODE]
        if not names:
            return False
        if not self._mark_skip_worktree(generation, names):
            raise NotServed("index-submodules")
        info = os.lstat(source)
        os.utime(os.path.join(generation, "index"), ns=(info.st_atime_ns, info.st_mtime_ns))
        return True

    def close(self) -> None:
        with self._lock:
            if self._base is not None:
                _release_base(self._held, self._base)
                self._base = None
                self._held = None
            self._generations.clear()
            self._manifests.clear()
            self._folder_links.clear()
