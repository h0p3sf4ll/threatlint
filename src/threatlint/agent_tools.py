"""Bounded read-only repository inspection tools for model-driven analysis."""

from __future__ import annotations

import glob as _glob_module
import itertools
import ntpath
import os
import re
import shlex
import stat
import subprocess
from pathlib import Path

from threatlint.kernel.program_search import with_program_search


_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "Read",
            "description": "Read a file from the repository. Returns numbered lines.",
            "parameters": {
                "type": "object",
                "required": ["file_path"],
                "properties": {
                    "file_path": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "Bash",
            "description": "Run one read-only inspection command without shell syntax. Permitted: read-only git subcommands, find, grep, cat, head, tail, wc, ls, cut. No pipes, redirection, interpreters, or mutation. Prefer Read/Grep/Glob.",
            "parameters": {
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": {"type": "string"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "Grep",
            "description": "Search files for a regex pattern.",
            "parameters": {
                "type": "object",
                "required": ["pattern"],
                "properties": {
                    "pattern": {"type": "string"},
                    "path": {"type": "string"},
                    "flags": {"type": "string"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "Glob",
            "description": "Find files matching a glob pattern relative to repo root.",
            "parameters": {
                "type": "object",
                "required": ["pattern"],
                "properties": {
                    "pattern": {"type": "string"},
                },
            },
        },
    },
]


_MAX_READ_BYTES = 2 * 1024 * 1024
_MAX_READ_LINES = 2000
_MAX_TOOL_OUTPUT = 8000
_MAX_GLOB_RESULTS = 500
_MAX_BASH_COMMAND = 8000
_TOOL_TIMEOUT_S = 30
_BASH_COMMANDS = frozenset({"find", "grep", "cat", "head", "tail", "wc", "ls", "cut"})
_GIT_SUBCOMMANDS = frozenset(
    {
        "log",
        "show",
        "ls-files",
        "status",
        "diff",
        "blame",
        "rev-parse",
        "ls-tree",
        "describe",
        "shortlog",
        "grep",
        "rev-list",
    }
)
_SHELL_SYNTAX = (";", "|", "&", "`", "$", ">", "<", "\n", "\r", "\0")
_BLOCKED_OPTION_PREFIXES = (
    "-exec",
    "-ok",
    "-delete",
    "-fprint",
    "-fprintf",
    "-fls",
    "--output",
    "--out=",
    "--ext-diff",
    "--textconv",
    "--no-index",
    "--files",
    # find -files0-from (findutils 4.9+) reads its starting points from a list file, which can
    # name folders outside the repository; find accepts no abbreviation of it.
    "-files0-from",
    "-L",
    "--dereference",
    "--git-dir",
    "--work-tree",
    # git --alternate-refs runs core.alternateRefsCommand from the repository's own configuration.
    "--alternate",
)
_BLOCKED_OPTIONS = frozenset({"-o", "-f", "-C", "-c"})
_SYMLINK_FOLLOWING_OPTIONS = ("-follow", "--der")
_SYMLINK_FOLLOWING_FLAGS = {"grep": "RS", "ls": "L"}
# Long options that read the names of the files to open from a list file, which can name files
# outside the repository; getopt takes any unique prefix, so every prefix down to "--f" counts.
_FILE_LIST_OPTIONS = {"wc": "--files0-from"}
# The option refusal, as _check_bash_argument words it (the dash is built in code).
_UNSAFE_OPTION = f"command not permitted {chr(0x2014)} unsafe inspection option"
_SAFE_ENV_KEYS = frozenset({"PATH", "HOME", "LANG", "SYSTEMROOT", "WINDIR"})
# git grep -O / --open-files-in-pager runs a pager program: a short cluster holding O, or a long
# form abbreviated to --op or longer (the Workbench's rule in web/lib/tools.cjs).
_GIT_GREP_PAGER_OPTION = re.compile(r"^(?:-[^-]*O|--op)")
# git grep options that read their value from the next argument, which may itself be "--".
_GIT_GREP_VALUE_SHORT = "efABCm"
_GIT_GREP_VALUE_LONG = (
    "max-depth",
    "threads",
    "context",
    "before-context",
    "after-context",
    "max-count",
)
_OUTSIDE = "Access outside the selected repository is denied"
_WINDOWS = os.name == "nt"
# Reserved DOS device names (any case, with any extension, trailing spaces or a stream): which of
# them Win32 opens as the device, and in which folder, differs between Windows versions.
_WINDOWS_DEVICES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {
        port + digit
        for port in ("COM", "LPT")
        for digit in "0123456789" + chr(0xB9) + chr(0xB2) + chr(0xB3)
    }
)
_WINDOWS_DEVICE_STEMS = frozenset(name[:3] for name in _WINDOWS_DEVICES)
# Two leading separators of either kind (a share, \\?\ or \\.\), or \??\: Windows reaches the
# network or a device as soon as anything opens such a word.
_WINDOWS_REFUSED_START = re.compile(r"[\\/]{2}|[\\/]\?\?(?:[\\/]|$)")
_WINDOWS_DRIVE = re.compile(r"[A-Za-z]:")


def _is_windows_device(part: str) -> bool:
    if part[:3].upper() not in _WINDOWS_DEVICE_STEMS:
        return False
    name = re.split(r"[.:]", part.rstrip(". "), maxsplit=1)[0]
    return name.rstrip(" ").upper() in _WINDOWS_DEVICES


def _names_windows_device(parts: list[str]) -> bool:
    """Win32 opens a reserved device name only as the last name of a path ("src\\con\\x" is an
    ordinary path): the last part as written, or the last name the word itself leaves once "." and
    ".." are applied ("NUL\\." opens <root>\\NUL). A name removed by "..", and the root's own
    names, never count (the Workbench's namesWindowsDevice)."""
    names: list[str] = []
    for part in parts:
        if part == "..":
            if names:
                names.pop()
        elif part not in ("", "."):
            names.append(part)
    return _is_windows_device(parts[-1]) or bool(names) and _is_windows_device(names[-1])


def _windows_refused(word: str, devices: bool = True) -> bool:
    """Whether a word names a share, a namespace or (unless devices is false) a device on its text
    (see _windows_reading)."""
    if _WINDOWS_REFUSED_START.match(word):
        return True
    return devices and _names_windows_device(
        re.split(r"[\\/]", word[2:] if _WINDOWS_DRIVE.match(word) else word)
    )


# \\?\, \\.\ or \??\ in either separator: a namespace, which names a device or a volume.
_WINDOWS_NAMESPACE_START = re.compile(r"[\\/]{2}[?.](?:[\\/]|$)|[\\/]\?\?(?:[\\/]|$)")
# The programs whose words are something to search for (a pattern, a revision, a name to match):
# a device name among them is never refused. Every other program opens each operand as a file
# (cat, head, tail, wc, ls, cut), so a device name there opens the device and is refused.
_SEARCH_PROGRAMS = frozenset({"grep", "git", "find"})
# grep's short options that take a value, the rest of the cluster or the next word (the letters
# the Workbench's PROGRAM_DENY.grep reads clusters with).
_GREP_VALUE_SHORT = "efmABCdD"


def _device_tested(program: str, argument: str, operand: str) -> bool:
    """Whether a device name in operand, one of the words of argument (_path_operands), is refused:
    in a program that opens every operand, as the argument itself or as the value of a long option
    (--name=value), never as letters of an option cluster (ls -laux)."""
    if program in _SEARCH_PROGRAMS:
        return False
    if operand == argument:
        return not argument.startswith("-")
    return argument.startswith("--")


def _grep_pattern_index(rest: list[str]) -> int | None:
    """The index in rest (grep's arguments) of the word grep reads as its pattern, which it never
    opens: the first word that is not an option or an option's value, when no -e, --regexp, -f or
    --file names the patterns. None when there is none, or when it cannot be told from the option
    letters known here: a long option written without "=" before it may take the next word."""
    candidate = None
    ended = False
    value_next = False
    for index, argument in enumerate(rest):
        if value_next:
            value_next = False
        elif ended or argument == "-" or not argument.startswith("-"):
            candidate = index if candidate is None else candidate
        elif argument == "--":
            ended = True
        elif argument.startswith("--"):
            name = argument.split("=", 1)[0]
            if any(len(name) > 2 and option.startswith(name) for option in ("--regexp", "--file")):
                return None
            if "=" not in argument and candidate is None:
                return None
        else:
            for position, letter in enumerate(argument[1:], start=1):
                if letter in "ef":
                    return None
                if letter in _GREP_VALUE_SHORT:
                    value_next = position == len(argument) - 1
                    break
    return candidate


def _windows_refused_pattern(word: str) -> bool:
    """A grep pattern is never opened, so the shape of a share (grep -rnE '\\\\d+') is not refused;
    a namespace word, or a share word whose last name is a device, still is."""
    return bool(_WINDOWS_NAMESPACE_START.match(word)) or bool(
        _WINDOWS_REFUSED_START.match(word) and _names_windows_device(re.split(r"[\\/]", word))
    )


def _trimmed_windows_names(names: list[str], last_is_name: bool) -> list[str]:
    """Win32's trimming of names (GetFullPathNameW): the last one loses every trailing dot and
    space, any other one a single trailing dot; "." and ".." stay."""
    trimmed = []
    for index, name in enumerate(names):
        if name not in (".", "..") and index == len(names) - 1 and last_is_name:
            name = name.rstrip(". ")
        elif name not in (".", "..") and name.endswith(".") and not name.endswith(".."):
            name = name[:-1]
        trimmed.append(name)
    return trimmed


def _located_windows_names(names: list[str]) -> list[str]:
    """A colon and what follows it select a stream of the object named before it: that object is
    the one every check looks at."""
    return [located for located in (name.split(":", 1)[0] for name in names) if located]


def _windows_reading(repo_root: str, word: str, devices: bool = True) -> str | None:
    """How a Win32 program started in the root reads a path word, decided on its text alone and
    before any file-system call, or None when the word is refused on its text: a share or a
    namespace word reaches the network or a device when it is opened, and a reserved device name
    opens the device.

    Otherwise the absolute path GetFullPathNameW makes of the word: "." and ".." applied, then the
    names trimmed and cut at a colon; a drive-relative word is read from the root on the root's
    drive, and from that drive's own root on another, as the started program has no folder of its
    own there (this process may have one, which Path.exists would use). The Workbench's
    windowsReading (web/lib/tools.cjs) follows the same rule, and both are tested against every row
    of tests/fixtures/windows-path-words.json. With devices false a device name is read as a name
    (for a word that is searched for, see _device_tested); nothing may look that form up.
    """
    if _windows_refused(word, devices):
        return None
    drive = word[:2] if _WINDOWS_DRIVE.match(word) else ""
    parts = re.split(r"[\\/]", word[len(drive) :])
    anchored = len(parts) > 1 and parts[0] == ""
    if anchored:
        parts = parts[1:]
    root_drive = repo_root[:2] if _WINDOWS_DRIVE.match(repo_root) else ""
    if drive and (anchored or drive.upper() != root_drive.upper()):
        base = drive + "\\"
    elif anchored:
        base = "".join(ntpath.splitroot(repo_root)[:2])
    else:
        base = repo_root
    prefix = "".join(ntpath.splitroot(base)[:2])
    names = [name for name in re.split(r"[\\/]", base[len(prefix) :]) if name]
    for part in parts:
        if part == "..":
            if names:
                names.pop()
        elif part not in ("", ".", ".."):
            names.append(part)
    ends_in_name = not (len(parts) > 1 and parts[-1] == "")
    return prefix + "\\".join(_located_windows_names(_trimmed_windows_names(names, ends_in_name)))


def _path_operands(argument: str) -> list[str]:
    """The words of an argument a program may open, as the Workbench's pathOperands reads them: a
    value attached to an option (--name=value, or any tail of a short cluster) and the argument."""
    if not argument.startswith("-"):
        return [argument]
    if argument.startswith("--"):
        return [argument, argument.split("=", 1)[1]] if "=" in argument else [argument]
    return [argument] + [argument[index:] for index in range(2, len(argument))]


def _check_windows_words(program: str, arguments: list[str], pattern: int | None = None) -> None:
    """On Windows every word and attached value is read first, on its text alone: a share or
    namespace word is refused before any file-system call could open it, and so is a device word
    where the program opens it (_device_tested). The word at index pattern is grep's pattern,
    refused only as _windows_refused_pattern says."""
    for index, argument in enumerate(arguments):
        if index == pattern:
            if _windows_refused_pattern(argument):
                raise ValueError(_OUTSIDE)
            continue
        if any(
            _windows_refused(operand, _device_tested(program, argument, operand))
            for operand in _path_operands(argument)
            if operand
        ):
            raise ValueError(_OUTSIDE)


def _check_windows_device_word(repo_root: str, reading: str) -> None:
    """A word searched for whose last name is a device name is never looked up, as a lookup opens
    the device; a program may still open it, so it must name a place inside the root on its text,
    and the folder it names is checked as any path is."""
    root = ntpath.normpath(repo_root)
    full = ntpath.normpath(reading)
    if full.lower() != root.lower() and not full.lower().startswith(
        root.lower().rstrip("\\") + "\\"
    ):
        raise ValueError(_OUTSIDE)
    folder = ntpath.dirname(full)
    if folder.lower() != root.lower():
        _repository_path(repo_root, folder)
    if _windows_device_link(full):
        raise ValueError(_OUTSIDE)


def _listed_windows_name(name: str) -> str:
    """A listed name compared as a word's last name: Cygwin's private-use spelling of a character
    Win32 forbids (U+F000 plus the character, a colon among them) read back, cut at a colon,
    trimmed of trailing dots and spaces, in lower case."""
    name = "".join(chr(ord(c) - 0xF000) if 0xF000 <= ord(c) <= 0xF07F else c for c in name)
    return name.split(":", 1)[0].rstrip(". ").lower()


def _windows_device_link(full: str) -> bool:
    """Whether the folder of full, a word searched for whose last name is a device name, holds a
    link, a junction or another reparse point under that name. An MSYS2 program opens such a name
    as an ordinary name (through NT paths), so it would follow that entry. The folder is listed:
    os.DirEntry answers is_symlink, is_junction and stat(follow_symlinks=False) from the listing on
    Windows and opens no entry, so the device is never opened. A folder that cannot be listed for
    another reason than its absence is refused."""
    folder, name = ntpath.split(full)
    wanted = name.rstrip(". ").lower()
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                if _listed_windows_name(entry.name) != wanted:
                    continue
                attributes = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
                if (
                    entry.is_symlink()
                    or entry.is_junction()
                    or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                ):
                    return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return False


# The characters Win32 forbids in a name that Git for Windows' MSYS2 runtime stores as U+F000 plus
# the character, as Cygwin's table lists them (measured with a renamed copy of its touch.exe for
# all but the double quote, in a relative word and in an absolute Win32 path alike). It keeps a
# trailing dot or space as written, an NT name Win32 cannot reach.
_MSYS2_TRANSPOSED = ':*?<>|"'


def _msys2_reading(repo_root: str, word: str) -> str:
    """The absolute path an MSYS2 program started in the root opens for a word that
    _windows_reading did not refuse: "." and ".." applied as Win32 applies them, but no name
    trimmed or cut at a colon, and each character of _MSYS2_TRANSPOSED (but a drive's colon)
    spelled as that runtime stores it."""
    drive = word[:2] if _WINDOWS_DRIVE.match(word) else ""
    parts = re.split(r"[\\/]", word[len(drive) :])
    anchored = len(parts) > 1 and parts[0] == ""
    if anchored:
        parts = parts[1:]
    root_drive = repo_root[:2] if _WINDOWS_DRIVE.match(repo_root) else ""
    if drive and (anchored or drive.upper() != root_drive.upper()):
        base = drive + "\\"
    elif anchored:
        base = "".join(ntpath.splitroot(repo_root)[:2])
    else:
        base = repo_root
    prefix = "".join(ntpath.splitroot(base)[:2])
    names = [name for name in re.split(r"[\\/]", base[len(prefix) :]) if name]
    for part in parts:
        if part == "..":
            if names:
                names.pop()
        elif part not in ("", ".", ".."):
            names.append(part)
    spelled = (
        "".join(chr(0xF000 + ord(c)) if c in _MSYS2_TRANSPOSED else c for c in name)
        for name in names
    )
    return prefix + "\\".join(spelled)


def _listed_nt_entry(folder: str, name: str, last: bool) -> bool:
    """Whether folder lists an entry spelled exactly name (in any case), which Win32 cannot open by
    that name: a link, junction or other reparse point, or, when name is not the last one, any
    entry, as nothing below it can be walked. A folder that cannot be listed for another reason
    than its absence counts as holding one."""
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                if entry.name.lower() != name.lower():
                    continue
                attributes = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
                if (
                    not last
                    or entry.is_symlink()
                    or entry.is_junction()
                    or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                ):
                    return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return False


def _check_msys2_reading(repo_root: str, word: str, reading: str) -> None:
    """On Windows, the path an MSYS2 program opens for word (_msys2_reading) is checked where it is
    another place than reading, the Win32 form every other check looked at: "src:x" is the stream
    of src to Win32 and the entry src<U+F03A>x to grep, "lnk." is lnk to Win32 and the NT entry
    "lnk." to grep. Such a path inside the root is walked for a link to a share before anything
    lists or follows it; a name Win32 cannot reach (a trailing dot or space) is looked for in its
    folder's listing (_listed_nt_entry); a device name is never looked up (its folder is checked
    and listed as for _check_windows_device_word); any other path that exists must resolve inside
    the root. A path outside the root is left to the checks of reading."""
    spelled = _msys2_reading(repo_root, word)
    root = ntpath.normpath(repo_root)
    if spelled == reading or not spelled.lower().startswith(root.lower().rstrip("\\") + "\\"):
        return
    prefix = "".join(ntpath.splitroot(spelled)[:2])
    names = [name for name in spelled[len(prefix) :].split("\\") if name]
    folder = prefix
    for index, name in enumerate(names):
        if name.endswith((".", " ")):
            if _windows_link_reaches_share(repo_root, folder) or _listed_nt_entry(
                folder, name, index == len(names) - 1
            ):
                raise ValueError(_OUTSIDE)
            return
        folder = ntpath.join(folder, name)
    if _is_windows_device(names[-1]):
        if _windows_link_reaches_share(repo_root, ntpath.dirname(spelled)):
            raise ValueError(_OUTSIDE)
        _check_windows_device_word(repo_root, spelled)
        return
    if _windows_link_reaches_share(repo_root, spelled):
        raise ValueError(_OUTSIDE)
    if Path(spelled).exists():
        _repository_path(repo_root, spelled)


def _windows_refused_path(repo_root: str, file_path: str) -> bool:
    """_windows_refused for a path given to Read, Grep or Glob. A share path that names a place
    inside the root on its text is the repository's own (a repository kept on a share), refused
    only when the rest of it names a device."""
    if not _windows_refused(file_path):
        return False
    root = ntpath.normpath(repo_root)
    full = ntpath.normpath(ntpath.join(repo_root, file_path))
    if full.lower() != root.lower() and not full.lower().startswith(
        root.lower().rstrip("\\") + "\\"
    ):
        return True
    return _windows_refused(full[len(root) :].lstrip("\\"))


_WINDOWS_LINK_HOPS = 32
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003


def _windows_link_reaches_share(repo_root: str, full: str) -> bool:
    """On Windows, whether the links on the way to an absolute path lead to a share, a namespace or
    a device; a path inside the root is walked from the root, whose own folders the user chose. A repository can hold a link to \\\\host\\share, and Path.exists or Path.resolve
    through it would open an SMB connection to that host before any check decided. So each part is
    looked at with os.lstat, which never follows a link, and a link's or junction's target is read
    with os.readlink and decided on its text (_windows_refused) before anything opens it; a target
    in the namespace form of a drive path (\\\\?\\C:\\x) names that drive path. More than
    _WINDOWS_LINK_HOPS links count as such a target. A part that cannot be looked at ends the walk,
    as it ends every later check. The Workbench's linkReachesShare follows the same rule."""
    root = ntpath.normpath(repo_root)
    within = full.lower() == root.lower() or full.lower().startswith(
        root.lower().rstrip("\\") + "\\"
    )
    current = root if within else "".join(ntpath.splitroot(full)[:2])
    hops = 0
    parts = [part for part in re.split(r"[\\/]", full[len(current) :]) if part]
    while parts:
        candidate = ntpath.join(current, parts.pop(0))
        try:
            status = os.lstat(candidate)
            if not (
                stat.S_ISLNK(status.st_mode)
                or getattr(status, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT
            ):
                current = candidate
                continue
            target = re.sub(r"^\\\\\?\\(?=[A-Za-z]:\\)", "", os.readlink(candidate))
        except (OSError, ValueError):
            return False
        hops += 1
        if hops > _WINDOWS_LINK_HOPS or _windows_refused(target):
            return True
        resolved = ntpath.normpath(ntpath.join(current, target))
        current = "".join(ntpath.splitroot(resolved)[:2])
        parts = [part for part in re.split(r"[\\/]", resolved[len(current) :]) if part] + parts
    return False


def _windows_path_reaches_share(repo_root: str, file_path: str) -> bool:
    """_windows_link_reaches_share for a path given to Read, Grep or Glob, or a Glob match: walked
    in the form a Win32 call opens ("lnk:x" is a stream of what lnk points at, and resolve()
    follows lnk where os.lstat of "lnk:x" finds nothing), and as written when that differs."""
    reading = _windows_reading(repo_root, file_path)
    written = ntpath.normpath(ntpath.join(repo_root, file_path))
    if reading is not None and _windows_link_reaches_share(repo_root, reading):
        return True
    return reading != written and _windows_link_reaches_share(repo_root, written)


def _repository_path(repo_root: str, file_path: str) -> Path:
    # On Windows a share, namespace or device path is refused on its text, and a path through a
    # link that leads to one before resolve() could follow it.
    if _WINDOWS and (
        _windows_refused_path(repo_root, file_path)
        or _windows_path_reaches_share(repo_root, file_path)
    ):
        raise ValueError(_OUTSIDE)
    root = Path(repo_root).resolve()
    candidate = (root / file_path).resolve()
    if not candidate.is_relative_to(root):
        raise ValueError(_OUTSIDE)
    return candidate


def _tool_read(
    repo_root: str, file_path: str, offset: int = 0, limit: int = _MAX_READ_LINES
) -> str:
    try:
        source = _repository_path(repo_root, file_path)
        if source.stat().st_size > _MAX_READ_BYTES:
            return "Error: file exceeds the 2 MB inspection limit"
        with source.open("r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except (OSError, ValueError) as exc:
        return f"Error: {exc}"
    offset = max(0, offset)
    chunk = lines[offset : offset + min(_MAX_READ_LINES, max(1, limit))]
    return "".join(f"{i + offset + 1}\t{line}" for i, line in enumerate(chunk))


def _check_bash_command(args: list[str]) -> None:
    if args[0] == "git":
        if len(args) < 2 or args[1] not in _GIT_SUBCOMMANDS:
            raise ValueError("command not permitted — Git mutation is disabled")
    elif args[0] not in _BASH_COMMANDS:
        raise ValueError("command not permitted — use Read, Grep, or Glob for source inspection")


def _check_symlink_following(program: str, argument: str) -> None:
    flags = _SYMLINK_FOLLOWING_FLAGS.get(program, "")
    in_cluster = (
        argument.startswith("-")
        and not argument.startswith("--")
        and any(c in argument for c in flags)
    )
    if in_cluster or argument.startswith(_SYMLINK_FOLLOWING_OPTIONS):
        raise ValueError("command not permitted — unsafe inspection option")


def _check_file_list_option(program: str, argument: str) -> None:
    name = argument.split("=", 1)[0]
    option = _FILE_LIST_OPTIONS.get(program, "")
    if option and len(name) > 2 and name.startswith("--") and option.startswith(name):
        raise ValueError(_UNSAFE_OPTION)


def _check_bash_argument(
    repo_root: str, argument: str, program: str = "", pattern: bool = False
) -> None:
    if argument.startswith(_BLOCKED_OPTION_PREFIXES) or argument in _BLOCKED_OPTIONS:
        raise ValueError("command not permitted — unsafe inspection option")
    if pattern:
        # grep's pattern shaped like a share (_grep_pattern_index, Windows only) is never opened,
        # so never looked up.
        return
    # On Windows a word is looked up in the form the started program opens, never as written.
    form = argument
    if _WINDOWS and not argument.startswith("-"):
        devices = _device_tested(program, argument, argument)
        reading = _windows_reading(repo_root, argument, devices)
        if reading is None:
            raise ValueError(_OUTSIDE)
        if not devices and _windows_refused(argument):
            _check_windows_device_word(repo_root, reading)
            _check_msys2_reading(repo_root, argument, reading)
            return
        # A link on the way that leads to a share is refused before exists() could follow it.
        if _windows_link_reaches_share(repo_root, reading):
            raise ValueError(_OUTSIDE)
        # An MSYS2 program may open another path than reading ("src:x", "lnk.").
        _check_msys2_reading(repo_root, argument, reading)
        form = reading
    elif _WINDOWS:
        # So is one on the way to a value attached to an option (grep --file=lnk, -flnk), which
        # the program opens, and to the whole argument (an operand after "--"), as the
        # Workbench's verifyCommandPaths walks them. A device name searched for is never looked
        # up: the folder it names is walked first, before anything lists it (a listing follows
        # a link to a share), and listed only when it lies inside the root, as for a plain word.
        for operand in filter(None, _path_operands(argument)):
            devices = _device_tested(program, argument, operand)
            reading = _windows_reading(repo_root, operand, devices)
            if reading is None:
                raise ValueError(_OUTSIDE)
            searched = not devices and _windows_refused(operand)
            walked = ntpath.dirname(reading) if searched else reading
            if _windows_link_reaches_share(repo_root, walked):
                raise ValueError(_OUTSIDE)
            if searched:
                _check_windows_device_word(repo_root, reading)
            _check_msys2_reading(repo_root, operand, reading)
    # An option is never looked up as a whole ("--file=src\\NUL" would open the device).
    if not argument.startswith("-") and (
        "/" in argument or argument in {".", ".."} or (Path(repo_root) / form).exists()
    ):
        _repository_path(repo_root, form)


def _takes_next_argument(argument: str) -> bool:
    """Whether git grep could read the argument after this one as this option's value."""
    if argument.startswith("--"):
        name = argument[2:]
        return (
            bool(name) and "=" not in name and any(o.startswith(name) for o in _GIT_GREP_VALUE_LONG)
        )
    return len(argument) > 1 and argument.startswith("-") and argument[-1] in _GIT_GREP_VALUE_SHORT


def _git_grep_options(rest: list[str]) -> list[str]:
    """The arguments git grep may read as options: those before a "--" that is not a value."""
    for index, argument in enumerate(rest):
        if argument == "--" and not (index and _takes_next_argument(rest[index - 1])):
            return rest[:index]
    return rest


def _check_git_grep_pager(args: list[str]) -> None:
    if args[0] != "git" or args[1] != "grep":
        return
    if any(_GIT_GREP_PAGER_OPTION.match(argument) for argument in _git_grep_options(args[2:])):
        raise ValueError("command not permitted — unsafe inspection option")


def _harden_git(args: list[str]) -> list[str]:
    subcommand, *rest = args[1:]
    hardened = [
        "git",
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        # Empty: git never runs the repository's own alternate-refs command.
        "-c",
        "core.alternateRefsCommand=",
        subcommand,
    ]
    if subcommand in {"log", "show", "diff"}:
        hardened += ["--no-ext-diff", "--no-textconv"]
    return hardened + rest


def _validate_bash(repo_root: str, command: str) -> list[str]:
    """Return the argv to execute, or raise ValueError when the command is outside policy."""
    # An MSYS2 program receives only the first 8,186 characters of a quoted word, so a longer word
    # judged inside the root could reach it as a path outside; no word of a command of at most
    # 8,000 characters (len counts them as MSYS2 does) is that long. The Workbench's tokenize
    # refuses the same commands.
    if len(command) > _MAX_BASH_COMMAND:
        raise ValueError("command not permitted")
    if any(character in command for character in _SHELL_SYNTAX):
        raise ValueError("command not permitted — shell syntax is not allowed")
    args = shlex.split(command)
    if not args:
        raise ValueError("command not permitted")
    _check_bash_command(args)
    # The Windows find.exe (which CreateProcess finds in System32 before PATH) splits a quoted word
    # at an embedded double quote and takes no backslash as an escape, so one such word could hand
    # it a switch and a file outside the root. Windows forbids a double quote in a file name.
    if _WINDOWS and args[0] == "find" and any('"' in argument for argument in args[1:]):
        raise ValueError(_UNSAFE_OPTION)
    pattern = _grep_pattern_index(args[1:]) if _WINDOWS and args[0] == "grep" else None
    # Only a pattern shaped like a share is freed from the path checks (they would reach the
    # network); any other pattern is checked as every other word is.
    if pattern is not None and not _WINDOWS_REFUSED_START.match(args[1 + pattern]):
        pattern = None
    if _WINDOWS:
        _check_windows_words(args[0], args[1:], pattern)
    for index, argument in enumerate(args[1:]):
        _check_symlink_following(args[0], argument)
        _check_file_list_option(args[0], argument)
        _check_bash_argument(repo_root, argument, args[0], index == pattern)
    _check_git_grep_pager(args)
    return _harden_git(args) if args[0] == "git" else args


def _quote_windows_argument(argument: str) -> str:
    """One argument of a Windows command line, always in double quotes: a backslash stays literal
    except before a double quote, so those are doubled, and a double quote is written \\" (the
    rules of CommandLineToArgvW and the C runtime)."""
    argument = re.sub(r'(\\*)"', r'\1\1\\"', argument)
    return '"' + re.sub(r"(\\+)$", r"\1\1", argument) + '"'


def _windows_command_line(args: list[str]) -> str:
    """The command line the tools give a Windows program: every argument quoted."""
    return " ".join(_quote_windows_argument(argument) for argument in args)


def _run_program(args: list[str], **options) -> subprocess.CompletedProcess:
    """Every program the tools start, started the same way. On Windows a program reads its own
    command line, and an MSYS2 or Cygwin build (Git for Windows' cat, grep, sort and the rest)
    strips single quotes, expands braces, wildcards and a leading ~, and reads more arguments from
    the file a word starting with @ names, in every word list2cmdline leaves without quotes
    ("'..'/x" reads ../x). Inside double quotes it reads every character as written, as a native
    program does, so every argument is quoted: the program reads the word the checks read, except
    that an MSYS2 program reads a run of backslashes that is not before a quote halved ("a\\\\b"
    arrives as "a\\b", so _tool_grep gives a share root in its forward-slash form) and receives
    only the first 8,186 characters of a word (_validate_bash refuses a longer command), and that
    the Windows find.exe splits a word at a double quote (_validate_bash refuses one). The
    Workbench's startProgram (web/lib/tools.cjs) does the same. Elsewhere args is passed as it is.
    Standard input is the null device on every system: no program the tools start reads it, and
    one that reads it when given no file (cat, grep with a pattern only, the Windows find.exe that
    takes "find ." as a search string) sees the end of input at once instead of waiting for the
    timeout on an input that never comes (the Workbench ends its child's input pipe)."""
    return subprocess.run(
        _windows_command_line(args) if _WINDOWS else args, stdin=subprocess.DEVNULL, **options
    )


def _tool_bash(repo_root: str, command: str) -> str:
    try:
        args = _validate_bash(repo_root, command)
    except ValueError as exc:
        return f"Error: {exc}"
    env = {key: value for key, value in os.environ.items() if key in _SAFE_ENV_KEYS}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env = with_program_search(env)
    try:
        result = _run_program(
            args,
            capture_output=True,
            env=env,
            text=True,
            cwd=repo_root,
            timeout=_TOOL_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "Error: command timed out"
    except OSError as exc:
        return f"Error: {exc}"
    return (result.stdout + result.stderr)[:_MAX_TOOL_OUTPUT]


def _tool_grep(repo_root: str, pattern: str, path: str = ".", flags: str = "-rn") -> str:
    try:
        search = _repository_path(repo_root, path)
        # grep is an MSYS2 program on Windows: the path it opens is checked too (it reads the
        # absolute path resolve() writes with the same spelling as a relative word).
        reading = _windows_reading(repo_root, path) if _WINDOWS else None
        if reading is not None:
            _check_msys2_reading(repo_root, path, reading)
        safe_flags = "-rnEi" if "i" in flags else "-rnE"
        # An MSYS2 grep reads a run of backslashes in a quoted word halved, so a path under a share
        # root (\\server\share\repo) is given in its forward-slash form, which every Windows
        # program reads as the same share; a path on a drive is given as resolve() writes it.
        operand = search.as_posix() if _WINDOWS and str(search).startswith("\\\\") else str(search)
        result = _run_program(
            ["grep", safe_flags, "-e", pattern, "--", operand],
            capture_output=True,
            text=True,
            cwd=repo_root,
            timeout=_TOOL_TIMEOUT_S,
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return f"Error: {exc}"
    return (result.stdout + result.stderr)[:_MAX_TOOL_OUTPUT]


def _tool_glob(repo_root: str, pattern: str) -> str:
    checked = pattern
    if _WINDOWS and not _WINDOWS_REFUSED_START.match(pattern) and _windows_refused(pattern):
        # On Windows a device name in a pattern is something to match, never refused, and never
        # looked up, as a lookup opens the device: a literal last name matches no file, and for a
        # wildcard one only the folder part of the pattern is checked.
        last = re.split(r"[\\/]", pattern)[-1]
        if not _glob_module.has_magic(last):
            return "(no matches)"
        checked = pattern[: len(pattern) - len(last)] or "."
    try:
        _repository_path(repo_root, checked)
    except ValueError as exc:
        return f"Error: {exc}"
    matches = _glob_module.glob(os.path.join(repo_root, pattern), recursive=True)
    root = Path(repo_root).resolve()
    # On Windows a match through a link that leads to a share is left out before resolve() could
    # follow it, as a match outside the root is. The matches are checked in order and only until
    # the cap is reached, so the cost follows the lines returned, not the number of matches.
    kept = (
        os.path.relpath(m, repo_root)
        for m in sorted(matches)
        if not (_WINDOWS and _windows_path_reaches_share(repo_root, m))
        and Path(m).resolve().is_relative_to(root)
    )
    rel = list(itertools.islice(kept, _MAX_GLOB_RESULTS))
    return "\n".join(rel) if rel else "(no matches)"


def _int_arg(args: dict, key: str, default: int) -> int:
    try:
        return int(args.get(key, default))
    except (TypeError, ValueError):
        return default


_TOOL_HANDLERS = {
    "Read": lambda root, a: _tool_read(
        root,
        str(a.get("file_path", "")),
        _int_arg(a, "offset", 0),
        _int_arg(a, "limit", _MAX_READ_LINES),
    ),
    "Bash": lambda root, a: _tool_bash(root, str(a.get("command", ""))),
    "Grep": lambda root, a: _tool_grep(
        root, str(a.get("pattern", "")), str(a.get("path", ".")), str(a.get("flags", "-rn"))
    ),
    "Glob": lambda root, a: _tool_glob(root, str(a.get("pattern", ""))),
}


def _execute_tool(repo_root: str, name: str, args: dict) -> str:
    handler = _TOOL_HANDLERS.get(name)
    return handler(repo_root, args) if handler else f"Unknown tool: {name}"
