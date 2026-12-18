"""Bounded read-only repository inspection tools for model-driven analysis."""

from __future__ import annotations

import contextvars
import glob as _glob_library
import itertools
import ntpath
import os
import re
import shlex
import stat
import subprocess
import threading
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from threatlint.kernel.program_search import (
    executable_for,
    keep_absolute_path,
    with_program_search,
)
from threatlint.kernel.python_path import child_pythonpath
from threatlint.kernel.windows_paths import (
    _WINDOWS_DRIVE,
    _is_windows_device,
    _windows_drive_relative,
    _windows_refused,
)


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
    # Apple's wc hands its words to libxo, which takes --libxo from any word, after "--" too, and
    # loads encoder plug-ins by name; no allowed program has another option that starts so.
    "--libxo",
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
# git blame options whose value is a file git opens: the shortest spelling git reads as each (a
# shorter one is ambiguous, --ignore-rev is another option) and the whole name; -S takes one too.
_GIT_BLAME_FILE_OPTIONS = (("--con", "--contents"), ("--ignore-revs", "--ignore-revs-file"))
# Short blame options that take the rest of a cluster as their value.
_GIT_BLAME_VALUE_LETTERS = "LCM"
_OUTSIDE = "Access outside the selected repository is denied"
_WINDOWS = os.name == "nt"
# The most lookups the path checks may make for one command (_validate_bash). A lookup is one name
# looked up on the file system: os.lstat, os.stat, an existence check and os.readlink each look up
# one, and resolve() every name it walks; a call that follows a link also looks up every name of the
# link's target, counted before it by a walk of its own on Linux and macOS (_follow_links) and by
# the share walk on Windows (_windows_link_reaches_share), where a word that holds a ".." name, or
# passes a link whose target holds one, is also walked as it is written, every step counting one
# (_windows_walk_as_written), and a word whose names a program built on the MSYS2 runtime opens as
# other names is walked in those names too, a listing counting one and one more for every 64 names
# it reads (_windows_judged_as_opened, _windows_lists); a last name that is not there is asked
# under the two names such a program tries (_windows_tried_names), a first name outside the root
# in the names it opens (_windows_outside_as_opened), one of them that ends in a dot or a space
# of its folder's listing, which counts one whatever the folder holds (_windows_outside_lists),
# and the folder of a reserved device name is listed (_windows_holds_device). Each walk makes the lookups it counts and the call it counts for at
# most as many again, so one command's checks make at most twice the bound's lookups; the names of
# a call's own path count by its text. The root's own resolve(), which the checks keep for the
# command, counts one each time it is asked again. A folder the command line runs in is resolved at
# most once for a command and stays out of the count (_names_the_root): no word chooses its names.
# Text counts too: every 1,024 characters of a word, an attached value or a part after a colon that
# a check reads, and of a path it looks up, count one more, since reading every tail of a long
# short-option cluster took seconds before any lookup. The honest commands of the review corpus
# make at most 285. A command that needs more is refused with _OUTSIDE before the
# lookup that would pass the bound, so no check is cut short and no command runs unchecked. The
# Workbench's PATH_LOOKUP_LIMIT (web/lib/tools.cjs) is the same.
_PATH_LOOKUP_LIMIT = 4096
_TEXT_PER_LOOKUP = 1024


class _PathBudget:
    """One command's own count of lookups (_PATH_LOOKUP_LIMIT), never shared with another."""

    def __init__(self) -> None:
        self.used = 0.0
        self.real_roots: dict[str, Path] = {}
        # Whether a working folder names a root (_names_the_root), asked once for the command.
        self.working_folders: dict[tuple[str, str], bool] = {}
        # How many link targets the walks have read that a program built on the MSYS2 runtime
        # reads otherwise than the system: one that holds a ".." name, a character such a program
        # maps, or a name with a trailing dot or space (_windows_target_unlike), and how many of
        # them had been read when the word being judged began (_windows_share_walk).
        self.unlike_targets = 0
        self.targets_before = 0
        # Where the share walk of the word being judged ended at a last name that is not there,
        # and after how many links: a program built on the MSYS2 runtime tries such a name under
        # other names (_windows_tried_names). None when it did not end so.
        self.missing_last: tuple[str, int] | None = None
        # The names of each folder above the root that the command has listed
        # (_windows_outside_lists), read once for the command; None for one that told nothing.
        self.outside_listings: dict[str, frozenset[str] | None] = {}


# The budget of the command _validate_bash is judging in this thread, or None (a path given to
# Read, Grep or Glob, which nothing counts).
_COMMAND_BUDGET: contextvars.ContextVar[_PathBudget | None] = contextvars.ContextVar(
    "_COMMAND_BUDGET", default=None
)


def _look_up(count: int, text: str = "") -> None:
    """Count count lookups and the text they read against the command's budget, before they are
    made, and refuse the command when they would pass _PATH_LOOKUP_LIMIT. Called outside any try
    block, so the refusal is never read as a missing file."""
    budget = _COMMAND_BUDGET.get()
    if budget is None:
        return
    budget.used += count + len(text) / _TEXT_PER_LOOKUP
    if budget.used > _PATH_LOOKUP_LIMIT:
        raise ValueError(_OUTSIDE)


def _resolve_names(path: str) -> int:
    """The names resolve() looks up for a path: each of its folders and itself, the drive
    included."""
    return len([name for name in re.split(r"[\\/]", os.path.abspath(path)) if name])


# The most links one counted walk follows on Linux and macOS (_follow_links) before the command is
# refused with _OUTSIDE: Linux's own limit for one path (macOS stops at 32). On Windows the share
# walk (_windows_link_reaches_share) counts the links instead, up to _WINDOWS_LINK_HOPS.
_LINK_HOPS = 40


def _path_names(text: str) -> list[str]:
    """The names of a path's text, split at the system's separators."""
    return re.split(r"[\\/]", text) if os.altsep else text.split(os.sep)


def _joined(folder: str, name: str) -> str:
    """A name of a path's text (_path_names) after its folder, joined on the text: os.path.join on
    Linux and macOS; on Windows, where tests force the Linux and macOS walk, a name with a colon
    stays a name, never a drive."""
    return folder + name if folder.endswith(("/", os.sep)) else folder + os.sep + name


# The folder's edge, in Bash's checks (with a budget), as the Workbench keeps it (onRootPath in
# web/lib/tools.cjs). Every counted walk counts a step before it looks. The root and the folders
# above it on its own path are passed without a lookup and count one each. The first name a walk
# meets that is none of these and not inside the root, its first outside name, is never looked up
# by the walk: one met after following a link refuses the word with _OUTSIDE at once; one met on the
# word's own text counts that step and ends the walk, and the word is judged on its text (on
# Windows by that name's existence alone, _first_outside_exists; a path is refused). So the
# command's count, and its verdict, depend on nothing that lies outside the folder. A link's target
# spelled through another spelling of the root is read on the root (_on_the_root).


def _count_root_resolve(repo_root: str) -> None:
    """Count against the command's budget what resolve() looks up for the root itself, before it
    runs: on Windows each name of its path; on Linux and macOS each name walked from its root (from
    the working folder for a relative root), one lookup and the path it reads each, and the root
    once more, as Python 3.12's resolve() looks the result up again. The root's own folders are the
    ones the user chose: they are counted without a lookup, so the count depends on the root's text
    alone (for a root without links, what the walk counted before)."""
    if _COMMAND_BUDGET.get() is None:
        return
    if _WINDOWS:
        _look_up(_resolve_names(repo_root), repo_root)
        return
    drive, root, tail = os.path.splitroot(repo_root)
    current = drive + root if root else os.getcwd()
    for name in _path_names(tail):
        if name == "..":
            current = os.path.dirname(current)
        elif name not in ("", "."):
            current = _joined(current, name)
            _look_up(1, current)
    _look_up(1, repo_root)


def _root_of(repo_root: str) -> Path:
    """The root the checks use (its resolve()), kept for the command as _repository_path keeps it
    (budget.real_roots); a walk asks for it only once it leaves the root's own names, through a link
    or a ".." above the root. The first ask counts the root's resolve() (_count_root_resolve), so the
    count stays one constant per command: no walk counts it again."""
    budget = _COMMAND_BUDGET.get()
    root = budget.real_roots.get(repo_root) if budget is not None else None
    if root is None:
        _count_root_resolve(repo_root)
        root = _resolved(Path(repo_root))
        if budget is not None:
            budget.real_roots[repo_root] = root
    return root


def _root_spellings(repo_root: str, windows: bool) -> list[str]:
    """The root's spellings, taken from the root alone, never from a word: the root as the tool
    receives it, made absolute and normal but not resolved, and the root the checks use (_root_of:
    its realpath, on Windows its final path). On Linux and macOS the first counts only where the
    root as given holds no "." or ".." segment: there the system applies a ".." after following the
    links before it, so a normalised /x/link/../repo can name another folder than the root; on
    Windows the system applies a ".." on the text, so normalising is exact there. The root the checks
    use comes last. The folder the command line runs in is one more, where it names the root
    (_working_folders, _names_the_root): _on_the_root reads it, and only for a link's target
    spelled through it."""
    if windows:
        given: str | None = ntpath.normpath(repo_root)
    elif any(name in (".", "..") for name in _path_names(repo_root)):
        given = None
    else:
        given = os.path.abspath(repo_root)
    return [spelling for spelling in (given, str(_root_of(repo_root))) if spelling]


def _separators(windows: bool) -> str:
    """The separators of a path's text in the reading of one system."""
    return "\\/" if windows or os.altsep else os.sep


def _rest_after(spelling: str, path: str, windows: bool) -> str | None:
    """What follows spelling in path when path is spelling or starts with it followed by a
    separator, compared as the root check compares (on Windows in any case, either separator), on
    the path's text as given, never normalised first; None when it does not."""
    fold = ntpath.normcase if windows else os.path.normcase
    stem = spelling.rstrip(_separators(windows))
    rest = path[len(stem) :]
    if fold(path[: len(stem)]) != fold(stem) or (rest and rest[0] not in _separators(windows)):
        return None
    return rest


def _holds_dotdot(rest: str, windows: bool) -> bool:
    """Whether a rest of a path, read name by name, holds a ".." name."""
    return ".." in (re.split(r"[\\/]", rest) if windows else _path_names(rest))


def _working_folders(windows: bool) -> list[str]:
    """The folder the command line runs in, as the user named it, taken from the process alone,
    never from a word: no command can change the process's working folder or its environment. Two
    candidates on Windows, one elsewhere, and none where there is none.

    On Windows os.getcwd(), made normal: Windows keeps a process's working folder as it was set,
    the links on its path unresolved, for a program started from PowerShell or cmd.exe. Started
    from Git Bash, a program gets the folder's real path there (the MSYS2 runtime resolves it) and
    the name in the shell's PWD, as a drive path written with "/". So PWD is a second candidate,
    under the conditions of Linux and macOS, and only as a drive path (a letter, a colon and a
    separator) that _windows_refused does not refuse: a share, a namespace or a device path is
    never a candidate, so nothing ever looks one up.

    On Linux and macOS os.getcwd() gives the physical path, which adds nothing to the root the
    checks use, so there it is the shell's PWD alone, and only one that is absolute and holds no
    "." or ".." name, since the system applies a ".." after following the links before it.
    Nothing is looked up here."""
    named = os.environ.get("PWD", "")
    if not windows:
        if not os.path.splitroot(named)[1] or any(
            name in (".", "..") for name in _path_names(named)
        ):
            return []
        return [os.path.abspath(named)]
    folders: list[str] = []
    try:
        folders.append(ntpath.normpath(os.getcwd()))
    except OSError:
        pass
    if (
        re.match(r"[A-Za-z]:[\\/]", named)
        and not _windows_refused(named)
        and not any(name in (".", "..") for name in re.split(r"[\\/]", named))
    ):
        folders.append(ntpath.normpath(named))
    return list(dict.fromkeys(folders))


def _names_the_root(repo_root: str, folder: str) -> bool:
    """Whether folder (one of _working_folders) names the root itself: its realpath is the root
    the checks use, compared as the root check compares paths (os.path.normcase). The realpath looks
    up the folder's own names, the ones the process runs in, at most once for a command
    (budget.working_folders), and stays out of the command's count: it depends on the process and
    the root alone, on no word, and no word can make it look up another name. A folder that cannot
    be resolved names no root."""
    budget = _COMMAND_BUDGET.get()
    key = (repo_root, folder)
    names = budget.working_folders.get(key) if budget is not None else None
    if names is None:
        real = os.path.normcase(str(_root_of(repo_root)))
        try:
            names = os.path.normcase(os.path.realpath(folder)) == real
        except (OSError, ValueError, RuntimeError, RecursionError):
            names = False
        if budget is not None:
            budget.working_folders[key] = names
    return names


def _on_the_root(repo_root: str, path: str, windows: bool, target: bool = True) -> str:
    """An absolute path a counted walk is to follow (a link's target as os.readlink gives it, the
    namespace prefix of a drive path dropped, or a path of the word's own) read on the root: one
    that is, by its text, one of the root's spellings (_root_spellings), or starts with one followed
    by a separator, is read as the root the checks use followed by the rest of the path, so a link
    spelled through a linked folder above the root (macOS's /var, a junction, an 8.3 name) leads
    where it did; "." names in the rest are read as usual. One whose rest holds a ".." name is not,
    wherever that ".." leads: the system applies it where the names before it lead, which the text
    does not tell (so <spelling>/../<root name>/src stays refused). Every other path is returned as
    it is, and judged as before.

    For a link's target (target), the folder the command line runs in (_working_folders) is a
    spelling too where it names the root itself: threatlint run gives the tools a repository's real
    path (cli._review_root), so the folder as the user named it, which npm and pnpm spell their
    junctions through, reaches the checks this way alone. It is asked last, and resolved
    (_names_the_root) only for a target that is spelled through it by its text. A path of the
    word's own is not read through it, on any system: the model is told the root as the tools
    receive it."""
    spellings = _root_spellings(repo_root, windows)
    real = spellings[-1]
    for spelling in spellings:
        rest = _rest_after(spelling, path, windows)
        if rest is not None and not _holds_dotdot(rest, windows):
            return real.rstrip(_separators(windows)) + rest if rest else real
    for folder in _working_folders(windows) if target else []:
        rest = _rest_after(folder, path, windows)
        if (
            rest is not None
            and not _holds_dotdot(rest, windows)
            and _names_the_root(repo_root, folder)
        ):
            return real.rstrip(_separators(windows)) + rest if rest else real
    return path


def _anchored_names(path: str) -> list[str]:
    """A path's drive and root, then its names, each as the root check compares it."""
    drive, root, tail = os.path.splitroot(path)
    names = [name for name in _path_names(tail) if name]
    return [os.path.normcase(drive + root)] + [os.path.normcase(name) for name in names]


def _posix_place(root: str, candidate: str) -> str:
    """Where a name a counted walk meets lies for the root the checks use, on their texts: "path"
    (the root, or a folder above it on its own path), "inside", or "outside"."""
    root_names, names = _anchored_names(root), _anchored_names(candidate)
    if len(names) <= len(root_names) and root_names[: len(names)] == names:
        return "path"
    return "inside" if names[: len(root_names)] == root_names else "outside"


def _follow_links(
    repo_root: str, folder: str, names: list[str], at_root: bool = False
) -> str | None:
    """On Linux and macOS, count against the command's budget every name looked up when names are
    followed from folder, as posixpath.realpath follows them for resolve() and the system for
    exists(): each name is looked at with os.lstat, which follows no link, and a link's target is
    read with os.readlink and followed in its place, from its root when it is absolute; a ".." goes
    to the parent of the folder the walk has reached. Each step counts one lookup and the path it
    reads (_look_up) before it looks, and a readlink one more. A walk that follows more than
    _LINK_HOPS links refuses the command with _OUTSIDE; a name that cannot be looked at is passed as
    written, as realpath passes it.

    The walk keeps to the folder's edge: the root and the folders above it on its own path are
    passed without a lookup, an absolute target is read on the root (_on_the_root), and the first
    name met outside the root is never looked up: met after following a link, it refuses the word
    with _OUTSIDE; met on the word's own text, it ends the walk and is returned. A walk from the root
    itself (at_root, folder being the root as given) compares nothing while it stays below the root;
    once it climbs above it or follows a link to an absolute target, it compares with the root the
    checks use (_root_of). None when the walk met no outside name."""
    current = folder
    # The names still to follow, the next one last.
    rest = names[::-1]
    hops = 0
    # How many names below the root the walk is while it is known to be inside it, or None.
    depth: int | None = 0 if at_root else None
    while rest:
        name = rest.pop()
        if name in ("", "."):
            continue
        if name == "..":
            if depth == 0:
                current, depth = os.path.dirname(str(_root_of(repo_root))), None
            else:
                current = os.path.dirname(current)
                depth = None if depth is None else depth - 1
            continue
        candidate = _joined(current, name)
        _look_up(1, candidate)
        if depth is not None:
            depth += 1
        else:
            place = _posix_place(str(_root_of(repo_root)), candidate)
            if place == "path":
                current = candidate
                continue
            if place == "outside":
                if hops:
                    raise ValueError(_OUTSIDE)
                return candidate
        try:
            link = stat.S_ISLNK(os.lstat(candidate).st_mode)
        except (OSError, ValueError):
            link = False
        if not link:
            current = candidate
            continue
        _look_up(1, candidate)
        try:
            target = os.readlink(candidate)
        except (OSError, ValueError):
            current = candidate
            continue
        hops += 1
        if hops > _LINK_HOPS:
            raise ValueError(_OUTSIDE)
        if os.altsep:
            # The Linux and macOS walk read on Windows (tests force it): a drive path's target in
            # namespace form names that drive path, as the share walk reads it.
            target = re.sub(r"^\\\\\?\\(?=[A-Za-z]:\\)", "", target)
        if os.path.splitroot(target)[1]:
            target = _on_the_root(repo_root, target, False)
        drive, root, tail = os.path.splitroot(target)
        if root:
            current, depth = drive + root, None
        elif depth is not None:
            # A relative target is read from the link's own folder.
            depth -= 1
        rest.extend(_path_names(tail)[::-1])
    return None


def _count_resolve(repo_root: str, path: str) -> None:
    """Count against the command's budget what resolve() looks up for path, a path a check judges,
    before it runs. On Linux and macOS posixpath.realpath walks the path from its root, every name
    and every link's target (_follow_links), and Python 3.12's resolve() then looks the result up
    once more; a path spelled through the root as given is walked on the root (_on_the_root), and
    one that leaves the root on its own text is refused with _OUTSIDE there, before resolve() could
    look up a name outside it (as the Workbench's text checks refuse it). On Windows the share walk
    (_windows_link_reaches_share) has walked and counted every link on the way, and each name of the
    path counts one. Without a budget nothing is counted."""
    if _COMMAND_BUDGET.get() is None:
        return
    if _WINDOWS:
        _look_up(_resolve_names(path), path)
        return
    walked = _on_the_root(repo_root, path, False, False) if os.path.splitroot(path)[1] else path
    drive, root, tail = os.path.splitroot(walked)
    if _follow_links(repo_root, drive + root if root else os.getcwd(), _path_names(tail)):
        raise ValueError(_OUTSIDE)
    _look_up(1, path)


# Windows' "the file name, directory name, or volume label syntax is incorrect": a name no folder
# can hold (a wildcard, a name too long), which Node's libuv reports as ENOENT.
_ERROR_INVALID_NAME = 123
_ERROR_FILE_NOT_FOUND = 2
# Where long paths are off (the Windows default) Win32 looks up no path of this many characters:
# it answers "path not found" whether or not the path is there.
_WINDOWS_MAX_PATH = 260
# The longest name a Windows file system holds.
_WINDOWS_LONGEST_NAME = 255


def _windows_unseen(path: str, error: BaseException) -> bool:
    """Whether a lookup of path that failed with error says nothing about what is there: a path of
    _WINDOWS_MAX_PATH characters or more, where long paths may be off, while a program built on
    the MSYS2 runtime opens such a path whatever that setting is, so a link under it would be
    followed unseen. Three answers are still an answer: "file not found" (the folder above was
    looked at, so long paths work here), a name Win32 rejects (_ERROR_INVALID_NAME), and any
    failure for a last name longer than any file system holds. A word whose lookup is unseen is
    refused with _OUTSIDE."""
    return (
        len(path) >= _WINDOWS_MAX_PATH
        and getattr(error, "winerror", None) not in (_ERROR_FILE_NOT_FOUND, _ERROR_INVALID_NAME)
        and len(re.split(r"[\\/]", path)[-1]) <= _WINDOWS_LONGEST_NAME
    )


def _first_outside_exists(name: str) -> bool:
    """Whether the first name outside the root that a word meets on its own text exists, asked
    with one os.lstat, which follows no link, and counted as one lookup and the name's text,
    whatever it answers. Not found (ENOENT, ENOTDIR, and Windows' ERROR_INVALID_NAME, which Node
    reads as ENOENT too) answers no; any other error counts as exists. On Windows a name that is a
    reserved device name is not asked: a lookup that ends in one can open the device, so it counts
    as exists (_windows_device_last)."""
    _look_up(1, name)
    if _WINDOWS and _windows_device_last(name):
        return True
    try:
        os.lstat(name)
    except (FileNotFoundError, NotADirectoryError) as error:
        # Not seen (a path too long where long paths are off) counts as exists.
        return _WINDOWS and _windows_unseen(name, error)
    except OSError as error:
        return getattr(error, "winerror", None) != _ERROR_INVALID_NAME
    except ValueError:
        return True
    return True


def _exists(repo_root: str, form: str) -> bool:
    """Path.exists of form in the root, counted against the command's budget (_look_up) before it
    is asked; on Linux and macOS with every name the system follows on the way from the root
    (_follow_links), which refuses a word that leads out of the root through a link. A word that
    leaves the root on its own text is decided by its first name outside the root alone
    (_first_outside_exists), and nothing beyond that name is looked up: on Linux and macOS as the
    walk meets it, on Windows as the share walk met it (_windows_names_to_outside). An error the
    check raises reads as "exists", so the word is judged as a path, never taken as missing: Python
    3.12's Path.exists re-raises every error but ENOENT, ENOTDIR, EBADF and ELOOP (and on Windows
    the winerrors 21, 123 and 1921), so a name too long (ENAMETOOLONG) or a folder that cannot be
    read (PermissionError) ended the run where 3.13's answers False."""
    path = Path(repo_root) / form
    if _WINDOWS and _COMMAND_BUDGET.get() is not None:
        full = ntpath.normpath(ntpath.join(repo_root, form))
        if not _windows_in_either_root(repo_root, full):
            outside = _windows_names_to_outside(repo_root, full)[-1:]
            if outside and not _windows_on_either_path(repo_root, outside[0]):
                return _first_outside_exists(outside[0])
    elif _COMMAND_BUDGET.get() is not None:
        drive, root, tail = os.path.splitroot(form)
        outside = (
            _follow_links(repo_root, drive + root, _path_names(tail))
            if root
            else _follow_links(repo_root, repo_root, _path_names(form), at_root=True)
        )
        if outside is not None:
            return _first_outside_exists(outside)
    _look_up(1, str(path))
    try:
        return path.exists()
    except OSError:
        return True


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


def _windows_reading(repo_root: str, word: str) -> str | None:
    """How a Win32 program started in the root reads a path word, decided on its text alone and
    before any file-system call, or None when the word is refused on its text: a share or a
    namespace word reaches the network or a device when it is opened, and a reserved device name
    opens the device.

    Otherwise the absolute path GetFullPathNameW makes of the word: "." and ".." applied, then the
    names trimmed and cut at a colon; a drive-relative word is read from the root on the root's
    drive, and from that drive's own root on another, as the started program has no folder of its
    own there (this process may have one, which Path.exists would use). The Workbench's
    windowsReading (web/lib/tools.cjs) follows the same rule, and both are tested against every row
    of tests/fixtures/windows-path-words.json.
    """
    if _windows_refused(word):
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


def _windows_rooted_without_drive(word: str) -> bool:
    """Whether a word starts with one slash or backslash, so names no drive and no share. The checks
    (_windows_reading) and a Win32 program read it on the drive of the program's folder; a program
    built on the MSYS2 runtime (Git for Windows' cat, grep, head and the rest) reads a slash-leading
    word through its mount table (/c/x is C:\\x, /tmp the user's temporary folder, / the Git
    installation). git reads it the Win32 way. The Workbench's windowsRootedWithoutDrive is the same."""
    return bool(re.match(r"[\\/](?![\\/])", word))


def _windows_climbs_above_volume(repo_root: str, word: str) -> bool:
    """Whether a relative word (no drive, not rooted) has a ".." that goes above the drive or share
    root of the root's full path, walked part by part from there. The checks (_windows_reading) and
    a Win32 program stop such a ".." at that root; a program built on the MSYS2 runtime applies it
    to its own path of the folder, climbs to / (the Git installation) and goes on from there
    (../c/x is C:\\x, another drive). The Workbench's windowsClimbsAboveVolume is the same."""
    if _WINDOWS_DRIVE.match(word) or re.match(r"[\\/]", word):
        return False
    root = ntpath.normpath(repo_root)
    prefix = "".join(ntpath.splitroot(root)[:2])
    depth = len([name for name in re.split(r"[\\/]", root[len(prefix) :]) if name])
    for part in re.split(r"[\\/]", word):
        if part == "..":
            if depth == 0:
                return True
            depth -= 1
        elif part not in ("", "."):
            depth += 1
    return False


def _unlike_targets() -> int:
    """How many link targets that the two readings read otherwise (_windows_target_unlike) the
    command's walks have read so far."""
    budget = _COMMAND_BUDGET.get()
    return budget.unlike_targets if budget is not None else 0


def _windows_target_unlike(target: str) -> bool:
    """Whether a link's target, as os.readlink gives it, is one a program built on the MSYS2
    runtime reads otherwise than the system: it holds a ".." name, which such a program applies
    where the names before it lead; a character it maps in a name (_MSYS_MAPPED: T1 ->
    CC:x\\up\\marker.txt is followed through the folder CC<U+F03A>x); or a name with a trailing
    dot or space, which it keeps and Win32 trims. Counted for the command when it is (budget), so
    the word is walked in those readings too."""
    drive = target[:2] if _WINDOWS_DRIVE.match(target) else ""
    names = [name for name in re.split(r"[\\/]", target[len(drive) :]) if name not in ("", ".")]
    unlike = ".." in names or any(
        _msys_name(name) != name or (name != ".." and name.endswith((".", " "))) for name in names
    )
    budget = _COMMAND_BUDGET.get()
    if unlike and budget is not None:
        budget.unlike_targets += 1
    return unlike


def _path_operands(argument: str) -> list[str]:
    """The words of an argument a program may open, as the Workbench's pathOperands reads them: a
    value attached to an option (--name=value, or any tail of a short cluster) and the argument."""
    if not argument.startswith("-"):
        return [argument]
    if argument.startswith("--"):
        return [argument, argument.split("=", 1)[1]] if "=" in argument else [argument]
    return [argument] + [argument[index:] for index in range(2, len(argument))]


def _check_windows_words(arguments: list[str]) -> None:
    """On Windows every word and attached value is read first, on its text alone: a share,
    namespace or device word is refused before any file-system call could open it."""
    for argument in arguments:
        for operand in filter(None, _path_operands(argument)):
            _look_up(0, operand)
            if _windows_refused(operand):
                raise ValueError(_OUTSIDE)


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
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
# A Windows app execution alias: a file that stands for a program elsewhere.
_IO_REPARSE_TAG_APPEXECLINK = 0x8000001B
# The bit of a reparse tag that says the name stands for another named place (a name surrogate):
# a symbolic link, a junction, and a WSL symbolic link (0xA000001D) carry it.
_REPARSE_TAG_NAME_SURROGATE = 0x20000000


def _windows_unread_link(status) -> bool:
    """Whether a name the walks have looked at (os.lstat) is a reparse point that stands for
    another place and that the checks cannot read as a link or a junction: one whose tag is a name
    surrogate other than a symbolic link's or a junction's (a WSL symbolic link, which a checkout
    made from WSL or Cygwin leaves for every link), or an app execution alias. os.lstat reports
    such a name as a plain file and os.readlink cannot read it, while a program built on the MSYS2
    runtime follows both where they point (cat Wlx, ls Wld). So it counts as a link that leaves
    the root, and a word through it is refused with _OUTSIDE. Every other tag (a cloud file, a
    deduplicated or compressed file) is the system's own way to hold a file's contents, the same
    for every program: such a name stays a plain name."""
    tag = getattr(status, "st_reparse_tag", 0) or 0
    if stat.S_ISLNK(status.st_mode) or tag in (
        0,
        _IO_REPARSE_TAG_MOUNT_POINT,
        _IO_REPARSE_TAG_SYMLINK,
    ):
        return False
    return bool(tag & _REPARSE_TAG_NAME_SURROGATE) or tag == _IO_REPARSE_TAG_APPEXECLINK


def _windows_device_last(path: str) -> bool:
    """Whether the last name of a path is a reserved device name (CON, NUL, PRN, AUX, COMn, LPTn,
    with an extension or trailing characters, as kernel/windows_paths.py reads them). Win32 opens
    the device for such a lookup, whatever folder the name is in, so no check makes one: the text
    rule (_windows_refused) refuses a word that ends in such a name, and the walks, which look up
    every prefix of a word, stop looking before a prefix that does, as resolve() does
    (_windows_resolved)."""
    return _is_windows_device(re.split(r"[\\/]", path.rstrip("\\/"))[-1])


def _windows_resolved(full: Path) -> Path:
    """_resolved for a path a check judges on Windows, never asked beyond a reserved device name:
    resolve() looks up every prefix of a path that does not exist (ntpath.realpath walks back name
    by name), and the prefix that ends in a device name would open the device. So a path with such
    a name among its names, the ".." of its text applied as resolve() applies them, is resolved up
    to that name, and the device name and what follows it are kept as written, as resolve() keeps
    the names after one that does not exist."""
    text = ntpath.normpath(str(full))
    prefix = "".join(ntpath.splitroot(text)[:2])
    names = [name for name in re.split(r"[\\/]", text[len(prefix) :]) if name]
    for index, name in enumerate(names):
        if _is_windows_device(name):
            return _resolved(Path(prefix + "\\".join(names[:index]))).joinpath(*names[index:])
    return _resolved(full)


def _windows_on_path(root: str, path: str) -> bool:
    """Whether path is root or a folder above it on root's own path, compared as the root check
    compares (in any case, either separator)."""
    root_key, key = ntpath.normcase(root).rstrip("\\"), ntpath.normcase(path).rstrip("\\")
    return key == root_key or root_key.startswith(key + "\\")


def _windows_within(root: str, path: str) -> bool:
    """Whether path is root or a name inside it, compared as the root check compares."""
    root_key, key = ntpath.normcase(root).rstrip("\\"), ntpath.normcase(path).rstrip("\\")
    return key == root_key or key.startswith(root_key + "\\")


def _windows_in_either_root(repo_root: str, path: str) -> bool:
    """Whether path is the root or a name inside it, spelled through the root as the tool received
    it or as the checks use it (_root_of)."""
    return _windows_within(ntpath.normpath(repo_root), path) or _windows_within(
        str(_root_of(repo_root)), path
    )


def _windows_on_either_path(repo_root: str, path: str) -> bool:
    """Whether path is the root or a folder above it on its own path, spelled as the tool received
    it or as the checks use it."""
    return _windows_on_path(ntpath.normpath(repo_root), path) or _windows_on_path(
        str(_root_of(repo_root)), path
    )


def _windows_names_to_outside(repo_root: str, full: str) -> list[str]:
    """Rule 1's walk on Windows, on the text of full, an absolute path that leaves the root on its
    own text: the paths of the names it meets from its drive or share root, each a folder above the
    root on its own path (_windows_on_either_path), up to and with its first name outside the root,
    where it stops. Nothing is looked up."""
    current = "".join(ntpath.splitroot(full)[:2])
    met: list[str] = []
    for part in [part for part in re.split(r"[\\/]", full[len(current) :]) if part]:
        current = ntpath.join(current, part)
        met.append(current)
        if not _windows_on_either_path(repo_root, current):
            break
    return met


def _windows_counted_walk(repo_root: str, start: str, full: str) -> bool:
    """_windows_link_reaches_share in Bash's checks (with a budget) for a path inside the root on
    its text, start being the root it is spelled through: walked from the root at the folder's
    edge, each name counted (_look_up) before it is looked at. Once a link is
    followed, the root and the folders above it on its own path are passed without a lookup, a
    target that names the root through one of its spellings is read on the root (_on_the_root,
    after the share check), and a name outside the root counts as a target that reaches a share:
    the word is refused before anything looks that name up or follows the link to it."""
    current, inside, hops = start, True, 0
    parts = [part for part in re.split(r"[\\/]", full[len(start) :]) if part]
    while parts:
        candidate = ntpath.join(current, parts.pop(0))
        _look_up(1, candidate)
        if not inside:
            real = str(_root_of(repo_root))
            if _windows_on_path(real, candidate):
                current = candidate
                continue
            if not _windows_within(real, candidate):
                return True
        if _windows_device_last(candidate):
            # A reserved device name cannot be looked at: in a link's target it refuses the word;
            # on the word's own text its folder is listed instead, and the word is refused when a
            # device name is there and the walk ends, as at a name that is not there, when none is
            # (_windows_holds_device).
            return bool(hops) or _windows_holds_device(current)
        try:
            status = os.lstat(candidate)
        except (OSError, ValueError) as error:
            # A name that is not there ends the walk; one the system could not see refuses the word.
            # A last name that is not there is one an MSYS2 program tries under other names, which
            # the word is then judged in (_windows_judged_as_opened).
            budget = _COMMAND_BUDGET.get()
            if budget is not None and not parts:
                budget.missing_last = (candidate, hops)
            return _windows_unseen(candidate, error)
        if _windows_unread_link(status):
            return True
        if not (
            stat.S_ISLNK(status.st_mode)
            or getattr(status, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT
        ):
            current = candidate
            continue
        _look_up(1, candidate)
        try:
            target = re.sub(r"^\\\\\?\\(?=[A-Za-z]:\\)", "", os.readlink(candidate))
        except (OSError, ValueError) as error:
            return _windows_unseen(candidate, error)
        hops += 1
        if hops > _WINDOWS_LINK_HOPS or _windows_refused(target):
            return True
        _windows_target_unlike(target)
        if inside:
            # The link's folder, spelled on the root the checks use, which a relative target is
            # read from.
            current = ntpath.join(str(_root_of(repo_root)), current[len(start) :].lstrip("\\"))
            inside = False
        resolved = ntpath.normpath(ntpath.join(current, _on_the_root(repo_root, target, True)))
        current = "".join(ntpath.splitroot(resolved)[:2])
        parts = [part for part in re.split(r"[\\/]", resolved[len(current) :]) if part] + parts
    return False


# The characters a program built on the MSYS2 runtime (Git for Windows' cat, head, tail, wc, cut,
# grep and ls) writes in a name as U+F000 plus their code when it opens a word: the ones Win32
# forbids in a name. Measured with the real programs: in every name of a word, in any position,
# with either separator and after a drive (cat CC:x/up/f opens the folder CC<U+F03A>x, an ordinary
# name on NTFS, which git checks out); no other character of U+0001 to U+007F is mapped.
_MSYS_MAPPED = frozenset('"*:<>?|') | frozenset(chr(code) for code in range(1, 32))


def _msys_name(name: str) -> str:
    """A name of a word as a program built on the MSYS2 runtime opens it (_MSYS_MAPPED)."""
    return "".join(chr(0xF000 + ord(c)) if c in _MSYS_MAPPED else c for c in name)


# What a program built on the MSYS2 runtime adds to the last name of a path that is not there
# before it gives up, measured with Git for Windows' cat, head, tail, wc, cut, grep and ls: ".exe"
# (cat Fe opens Fe.exe, cat a.txt opens a.txt.exe), unless the name ends in ".exe" or ".lnk"
# already, and ".lnk" (cat Fl opens Fl.lnk, cat Fe.exe opens Fe.exe.lnk), in any case of the
# letters and ".exe" first. Each is added to the name as written, a trailing dot or space kept
# (cat Fd. opens Fd..exe, cat Fv. opens Fv..lnk, cat 'Fw ' opens "Fw .lnk"); never ".lnk" after
# an added ".exe" (cat Fz does not open Fz.exe.lnk). A folder under such a name is not opened
# (ls E with a junction E.exe fails), and a ".lnk" name only when it is a link (a plain file
# there is opened only as a Windows shortcut with the read-only attribute, which no clone sets).
# ".exe" is opened only for a last name, of a word or of a link's target. ".lnk" is opened for a
# name before the last too, where the link leads to a folder (cat Xfl/marker.txt reads through
# Xfl.lnk). The checks here try both for a last name only, and ".lnk" before the last only for a
# first name outside the root that ends in a dot or a space (_windows_outside_as_opened); for
# any other name before the last, in a word, a link's target, an attached value or the Grep
# tool's path, ".lnk" is not tried and such a path is read outside the root: open, and named so
# in docs/development.md. The Workbench tries it at every name (triedNames).
_MSYS_TRIED = (".exe", ".lnk")


def _windows_tried_names(folder: str, name: str) -> list[str]:
    """The names a program built on the MSYS2 runtime opens in folder, a folder inside the root
    that a walk has reached, when name, the last name of its path, is not there (_MSYS_TRIED): each
    one that is there and is no folder, asked with one os.lstat, which follows no link and counts
    one lookup and its text before it is asked. Both are asked and both are judged, whichever the
    program would take. One the system could not see (_windows_unseen) refuses the word."""
    there: list[str] = []
    for suffix in _MSYS_TRIED:
        if suffix == ".exe" and name.lower().endswith(_MSYS_TRIED):
            continue
        other = folder + name + suffix if folder.endswith("\\") else folder + "\\" + name + suffix
        _look_up(1, other)
        try:
            status = os.lstat(other)
        except (OSError, ValueError) as error:
            if _windows_unseen(other, error):
                raise ValueError(_OUTSIDE) from None
            continue
        link = stat.S_ISLNK(status.st_mode) or bool(getattr(status, "st_reparse_tag", 0))
        folder_there = stat.S_ISDIR(status.st_mode) or bool(
            (getattr(status, "st_file_attributes", 0) or 0) & stat.FILE_ATTRIBUTE_DIRECTORY
        )
        if folder_there or (suffix == ".lnk" and not link):
            continue
        there.append(name + suffix)
    return there


def _windows_same_names(word: str) -> bool:
    """Whether a program built on the MSYS2 runtime opens a word under the names Win32 opens:
    decided on the text, nothing asked. Never for a word that holds a name, other than "." and
    "..", that ends in a dot or a space: Win32 trims such a name wherever a lookup ends in it,
    also where it leaves it in the text (a name before the last that ends in a space or in two
    dots, "kn/ks /", "kn/.../.."), so no lookup of the checks can look at it, while such a
    program opens it as it is written. The walk in the names it opens compares the name with its
    folder's listing (_windows_lists)."""
    opened, written = _windows_word_names(word, True)[2], _windows_word_names(word)[2]
    if any(name not in (".", "..") and name.endswith((".", " ")) for name in opened):
        return False
    return [name for name in opened if name not in ("", ".")] == [
        name for name in written if name not in ("", ".")
    ]


def _windows_word_names(word: str, opened: bool = False) -> tuple[str, bool, list[str]]:
    """A word's drive, whether it is rooted, and its names as written, "." and ".." kept, on its
    text alone: the names trimmed and cut at a colon as _windows_reading reads them, or, with
    opened, as a program built on the MSYS2 runtime opens them (_windows_judged_as_opened): each
    mapped (_msys_name), none trimmed or cut at a colon."""
    drive = word[:2] if _WINDOWS_DRIVE.match(word) else ""
    parts = re.split(r"[\\/]", word[len(drive) :])
    anchored = len(parts) > 1 and parts[0] == ""
    if anchored:
        parts = parts[1:]
    if opened:
        return drive, anchored, [_msys_name(name) for name in parts]
    ends_in_name = not (len(parts) > 1 and parts[-1] == "")
    return drive, anchored, _located_windows_names(_trimmed_windows_names(parts, ends_in_name))


def _windows_names_as_written(
    repo_root: str, word: str, opened: bool = False
) -> tuple[str, list[str]]:
    """The folder a word is read from and its names as written (_windows_word_names), for the walk
    of the word as written (_windows_walk_as_written): a relative word, and a drive-relative one on
    the root's drive, from the root the checks use; a rooted word from the drive root of the root
    as the tool received it; a word on a drive from that drive's root. The Workbench's
    windowsReading gives the same names (its walk)."""
    drive, anchored, names = _windows_word_names(word, opened)
    root_drive = repo_root[:2] if _WINDOWS_DRIVE.match(repo_root) else ""
    if drive and (anchored or drive.upper() != root_drive.upper()):
        start = drive + "\\"
    elif anchored:
        start = "".join(ntpath.splitroot(ntpath.normpath(repo_root))[:2])
    else:
        start = str(_root_of(repo_root))
    return start, names


def _windows_walk_as_written(repo_root: str, word: str) -> str | None:
    """On Windows, in Bash's checks: a word walked name by name as it is written, each link followed
    before the ".." after it applies, as a program built on the MSYS2 runtime opens a relative word
    written with "/" (Git for Windows' cat, head, tail, wc, cut, grep and ls: cat L/../x opens x in
    the folder above the one L leads to). _windows_reading applies every ".." on the text, as Win32
    does for git, the Windows find.exe, a word that holds a backslash and a drive path; which build
    of a program runs, the checks do not know, so every word of every program is judged in both
    readings, and so is a link's target: it is walked name by name here, where the share walk applies
    its ".." on the text, as the system does.

    The walk keeps to the folder's edge as every counted walk does: each step counts one
    (_look_up) before it looks, a ".." and a name that is not looked up too, so the budget bounds
    the walk; the root and the folders above it on its own path are passed without a lookup;
    a name inside the root is looked at with os.lstat, which follows no link, and a link's target
    is read with os.readlink, decided on its text (_windows_refused) and read on the root
    (_on_the_root); the first name outside the root is never looked up. A walk that meets it, or
    ends above the root, after following a link refuses the word with _OUTSIDE (a ".." after the
    link included); one that does so on the word's own text ends there and gives that place, which
    a word judged as a path is refused for (_check_path_word: a word that leaves the root and comes
    back). More than _WINDOWS_LINK_HOPS links refuse the word. A name that cannot be looked at ends
    the lookups, and the rest of the word is read on its text, step by step to the same edge. None
    when the word stays in the root. The Workbench's linkReachesShare and openedPath walk a word the same way.
    Where the word's names are the ones an MSYS2 program opens, a last name that is not there is
    tried under the names such a program tries (_windows_tried_names)."""
    start, names = _windows_names_as_written(repo_root, word)
    return _windows_walk_names(repo_root, start, names, False, _windows_same_names(word))[0]


# How many names of a folder's listing count one lookup (_windows_lists): reading a name from a
# listing costs a small part of what looking one up does.
_NAMES_PER_LOOKUP = 64


def _windows_kept_before_last(name: str) -> str:
    """The name Win32 looks up for name where it is not the last name of a path, when that name
    still ends in a dot or a space, else "": Win32 takes one trailing dot off a name before the
    last and leaves the rest in the text ("ks ", "kd2..", "..." and ".. " stay; ".. ." becomes
    ".. "), so a lookup that goes on below such a name finds what is there, while one that ends
    in it is trimmed and answers for another name."""
    if name in (".", ".."):
        return ""
    kept = name[:-1] if name.endswith(".") and not name.endswith("..") else name
    return kept if kept.endswith((".", " ")) else ""


def _windows_lists(folder: str, name: str) -> bool:
    """Whether folder, a folder inside the root that a walk has reached, holds exactly name, a
    name that ends in a dot or a space. Win32 trims such a name, so no ordinary call can look it
    up (os.lstat would answer for the trimmed twin), and no namespace path is ever used: the
    folder is listed instead and its names compared, in any case, as the system compares them
    (_windows_listed)."""
    return _windows_listed(
        folder, lambda listed: name.lower() == listed.lower() or name.upper() == listed.upper()
    )


def _windows_holds_device(folder: str) -> bool:
    """Whether folder, a folder inside the root that a walk has reached, holds a name that is a
    reserved device name (_is_windows_device), asked by listing it (_windows_listed). Win32 opens
    a device name only as the last name of a path, and a walk looks up each name of a word in
    turn, so a device name before the last would be the last name of that lookup's path: no walk
    makes that lookup. No Win32 program can make such a name, so an honest folder holds none and
    the walk goes on as at a name that is not there, which stops every program; one that is there
    was made through the NT interface, can be a link out of the root that nothing has looked at,
    and refuses the word with _OUTSIDE. The Workbench's holdsDeviceName is the same."""
    return _windows_listed(folder, _is_windows_device)


def _windows_listed(folder: str, wanted) -> bool:
    """Whether folder lists a name that wanted(name) takes. The listing counts one lookup and the
    folder's text before it is asked, and one more for every _NAMES_PER_LOOKUP names read. A
    folder that is none or is not there holds nothing; one that cannot be listed, or seen
    (_windows_unseen), counts as holding the name."""
    _look_up(1, folder)
    try:
        listing = os.scandir(folder)
    except (FileNotFoundError, NotADirectoryError) as error:
        return _windows_unseen(folder, error)
    except (OSError, ValueError):
        return True
    read = 0
    with listing as entries:
        while True:
            read += 1
            if read % _NAMES_PER_LOOKUP == 0:
                _look_up(1)
            try:
                entry = next(entries, None)
            except OSError:
                return True
            if entry is None:
                return False
            if wanted(entry.name):
                return True


def _windows_walk_names(
    repo_root: str,
    start: str,
    names: list[str],
    opened: bool = False,
    tried: bool = False,
    hops: int = 0,
) -> tuple[str | None, bool]:
    """_windows_walk_as_written's walk of names from the folder start: the place outside the root
    the names reach on their own text, or None, and whether every name was there to look at (so
    the names lead to something that exists). With opened, the names are the ones a program built
    on the MSYS2 runtime opens, which keeps a trailing dot or space of a name: such a name is
    compared with the names its folder lists (_windows_lists); one that is there refuses the word
    with _OUTSIDE, since nothing can look at it or below it, and one that is not there ends the
    lookups, as it stops the program, unless it is the last name and tried. With tried, the names
    are ones such a program opens, and a
    last name that is not there, of the names or of a link's target, is followed under each name
    the program tries that is there (_windows_tried_names: cat Fe opens Fe.exe), as a walk of its
    own after the hops links followed so far; one that is there counts as the name being there."""
    real = str(_root_of(repo_root))
    given = ntpath.normpath(repo_root)
    current = start
    # The names still to follow, the next one last.
    parts = names[::-1]
    looking = True
    while parts:
        part = parts.pop()
        if part in ("", "."):
            continue
        if part == "..":
            _look_up(1)
            current = ntpath.dirname(current)
            continue
        candidate = current + part if current.endswith("\\") else current + "\\" + part
        _look_up(1, candidate)
        if not hops and _windows_within(given, candidate):
            # A word's own path through the root as the tool received it is read on the root the
            # checks use.
            candidate = real.rstrip("\\") + candidate[len(given.rstrip("\\")) :]
        if _windows_on_path(real, candidate) or (not hops and _windows_on_path(given, candidate)):
            current = candidate
            continue
        if not _windows_within(real, candidate):
            if hops:
                raise ValueError(_OUTSIDE)
            return candidate, False
        if not looking:
            current = candidate
            continue
        if _is_windows_device(part):
            # A reserved device name cannot be looked at: in a link's target it refuses the word;
            # on the word's own text its folder is listed instead: the word is refused when a
            # device name is there, and the lookups end, as at a name that is not there, when
            # none is (_windows_holds_device).
            if hops or _windows_holds_device(current):
                raise ValueError(_OUTSIDE)
            current, looking = candidate, False
            continue
        status = None
        if opened and part.endswith((".", " ")):
            # Win32 trims such a name, so os.lstat would answer for its twin: the folder's
            # listing answers instead, and a name it does not hold is one that is not there.
            if _windows_lists(current, part):
                raise ValueError(_OUTSIDE)
        else:
            try:
                status = os.lstat(candidate)
            except (OSError, ValueError) as error:
                if _windows_unseen(candidate, error):
                    raise ValueError(_OUTSIDE) from None
        if status is None:
            if tried and not parts:
                # Each name the program tries is judged, not only the first that is there.
                found = [
                    _windows_walk_names(repo_root, current, [name], opened, True, hops)[1]
                    for name in _windows_tried_names(current, part)
                ]
                if any(found):
                    current = candidate
                    continue
            current, looking = candidate, False
            continue
        if _windows_unread_link(status):
            raise ValueError(_OUTSIDE)
        if not (
            stat.S_ISLNK(status.st_mode)
            or getattr(status, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT
        ):
            current = candidate
            continue
        _look_up(1, candidate)
        try:
            target = re.sub(r"^\\\\\?\\(?=[A-Za-z]:\\)", "", os.readlink(candidate))
        except (OSError, ValueError) as error:
            if _windows_unseen(candidate, error):
                raise ValueError(_OUTSIDE) from None
            current, looking = candidate, False
            continue
        hops += 1
        read = _on_the_root(repo_root, target, True)
        # A drive-relative target is read by nobody alike: refused unwalked, as the Workbench does.
        if hops > _WINDOWS_LINK_HOPS or _windows_refused(target) or _windows_drive_relative(read):
            raise ValueError(_OUTSIDE)
        _windows_target_unlike(target)
        # The target's names follow from the link's folder, or from its own drive root, as written:
        # cut at a colon as Win32 reads them, or, with opened, as an MSYS2 program opens them, each
        # mapped and none trimmed (a kept name is then compared with its folder's listing above).
        joined = ntpath.join(current, read)
        current = "".join(ntpath.splitroot(joined)[:2])
        names = re.split(r"[\\/]", joined[len(current) :])
        if not current.endswith("\\"):
            current += "\\"
        parts.extend(_msys_name(name) if opened else name.split(":", 1)[0] for name in names[::-1])
    if not _windows_within(real, current):
        if hops:
            raise ValueError(_OUTSIDE)
        return current, False
    return None, looking


def _windows_names_on_text(start: str, names: list[str]) -> tuple[str, list[str]]:
    """start and names (_windows_names_as_written) with every ".." applied on the text, as Win32
    applies them, and an MSYS2 program for a word that holds a backslash or a drive."""
    kept: list[str] = []
    for name in names:
        if name == "..":
            if kept:
                kept.pop()
            else:
                start = ntpath.dirname(start)
        elif name not in ("", "."):
            kept.append(name)
    return start, kept


def _windows_judged_as_opened(repo_root: str, word: str) -> tuple[str | None, bool]:
    """Rule 3: a word, an attached value or a part after a colon judged in the names a program
    built on the MSYS2 runtime opens, where they differ from the names Win32 opens (the ones every
    other check looks up): a name that holds a mapped character (_MSYS_MAPPED), or ends in a dot or
    a space, which Win32 trims and such a program keeps, is another, real name for it, which can be
    a link out of the root that no check has looked at (cat CC:x/up/f, cat UU:x, cat td./L/f,
    cat 'Fs '). The mapped names are ordinary ones for Win32, so they are walked
    with the walk of a word as written (_windows_walk_names: counted, at the folder's edge, each
    link followed before the ".." after it), and, for a word that holds a ".." name, with every
    ".." applied on the text first too, as the program reads a word with a backslash or a drive.
    A walk that leaves the root after following a link refuses the word with _OUTSIDE, and so does
    a name with a trailing dot or space that its folder lists (_windows_lists); one it does not
    list is a name that is not there, tried as every such last name is (cat Fd.). Returned:
    the place outside the root the names reach on their own text, or None, and whether the names
    lead to something that exists, which makes a word without a slash a path (cat UU:x). A mapped
    name that does not exist stops the program, and ends the lookups here: a search word that
    holds such a character costs one lookup more. The Workbench judges a word in the same reading."""
    budget = _COMMAND_BUDGET.get()
    opened = _windows_word_names(word, True)[2]
    if _windows_same_names(word):
        missing = budget.missing_last if budget is not None else None
        unlike = budget is not None and budget.unlike_targets > budget.targets_before
        if missing is None and not unlike:
            # The same names, decided on the text, a last name that is there, or none the share
            # walk reached, and no link's target on the way that such a program reads otherwise:
            # nothing is asked, the root not either.
            return None, False
        if (
            missing is not None
            and not unlike
            and ".." not in opened
            and _windows_in_either_root(repo_root, missing[0])
        ):
            # The share walk walked these very names to a last name that is not there: only the
            # names such a program tries for it are left to judge, from where that walk ended.
            if opened[-1] in ("", "."):
                return None, False
            folder, name = ntpath.split(missing[0])
            found = [
                _windows_walk_names(repo_root, folder, [tried], True, True, missing[1])[1]
                for tried in _windows_tried_names(folder, name)
            ]
            return None, any(found)
    start = _windows_names_as_written(repo_root, word)[0]
    left, found = _windows_walk_names(repo_root, start, opened, True, True)
    if left is None and ".." in opened:
        on_text = _windows_names_on_text(start, opened)
        left, there = _windows_walk_names(repo_root, *on_text, True, True)
        found = found or there
    return left, found


# The most names of a folder above the root the checks read to ask for a name that ends in a dot
# or a space (_windows_outside_lists). Such a folder is the drive's root for a search word that
# starts with a backslash, or a folder above the root: a few dozen names as a rule, some hundreds
# where many checkouts lie side by side. Reading 4,096 names takes a few milliseconds, once for a
# command; a folder that holds more (a cache, a temporary folder) tells nothing in that time, and
# the word is refused as before.
_OUTSIDE_LISTING_LIMIT = 4096


def _windows_outside_names(folder: str) -> frozenset[str] | None:
    """The names folder lists, each in lower and in upper case, read with one os.scandir and no
    lookup of any of them; none for a folder that is not there. None when the listing tells
    nothing: a folder that cannot be listed or seen (_windows_unseen), or one that holds more than
    _OUTSIDE_LISTING_LIMIT names."""
    try:
        listing = os.scandir(folder)
    except (FileNotFoundError, NotADirectoryError) as error:
        return None if _windows_unseen(folder, error) else frozenset()
    except (OSError, ValueError):
        return None
    names: set[str] = set()
    with listing as entries:
        for _ in range(_OUTSIDE_LISTING_LIMIT + 1):
            try:
                entry = next(entries, None)
            except OSError:
                return None
            if entry is None:
                return frozenset(names)
            names.update((entry.name.lower(), entry.name.upper()))
    return None


def _windows_outside_lists(folder: str, names: list[str]) -> bool:
    """Whether folder, the folder above the root that would hold a word's first name outside the
    root, lists one of names exactly, in any case: how rule 1 asks for a name that ends in a dot
    or a space, which Win32 trims, so that no os.lstat can ask it (it would answer for the trimmed
    twin) and no namespace path is ever used. The folder is the one rule 1 asks in already, on the
    root's own path; it is listed once for a command (budget.outside_listings) and nothing in it
    is looked up. Each ask counts one lookup and the folder's text, whatever the folder holds, so
    the count depends on the word's text alone. A listing that tells nothing
    (_windows_outside_names) counts as holding the name: the word is then a path, and refused."""
    _look_up(1, folder)
    budget = _COMMAND_BUDGET.get()
    listings = budget.outside_listings if budget is not None else {}
    key = ntpath.normcase(folder)
    if key not in listings:
        listings[key] = _windows_outside_names(folder)
    held = listings[key]
    return held is None or any(name.lower() in held or name.upper() in held for name in names)


def _windows_outside_as_opened(repo_root: str, word: str) -> bool:
    """Rule 1 for a word without a slash in the names a program built on the MSYS2 runtime opens:
    whether the word, read on its text in those names (each mapped, none trimmed, every ".."
    applied on the text, as such a program reads a word that holds a backslash or a drive), leaves
    the root and its first name outside the root is there, which makes the word a path, refused on
    its text. _exists asks that name as Win32 reads it; here it is asked as such a program opens
    it, where that is another name (cat '..\\qq:x\\f' opens the folder qq<U+F03A>x), and, where
    it is the word's last name, under the names such a program tries when it is not there
    (_MSYS_TRIED: cat '..\\Fo' opens ..\\Fo.exe). Each is asked with one os.lstat, counted
    whatever it answers (_first_outside_exists), and all of them are asked, so the count depends
    on the word's text alone; they are names in one folder, and nothing beyond them is looked up.
    A first name outside that ends in a dot or a space cannot be asked so: Win32 trims it. It, and
    the names tried for it, are asked of the listing of that one folder instead
    (_windows_outside_lists: cat '..\\rr.\\f', cat '..\\ss.'), the name under ".lnk" also where
    it is not the word's last (such a program opens rr..lnk, a link to a folder, for
    cat '..\\rr.\\f': finding F1 of the ninth correctness review), so an everyday search word that
    starts with a backslash and whose first name ends in a dot or a space still runs where the
    drive's root holds no such name (grep '\\bimport ' src, grep '\\w.' src). On another drive
    than the root's, such a name is refused with _OUTSIDE unasked, as before: no folder there is
    listed."""
    if "\\" not in word:
        # One name: it cannot leave the root on its text. Nothing is asked, the root not either.
        return False
    start, names = _windows_names_as_written(repo_root, word, True)
    start, kept = _windows_names_on_text(start, names)
    full = ntpath.join(start, *kept) if kept else start
    if _windows_in_either_root(repo_root, full):
        return False
    met = _windows_names_to_outside(repo_root, full)
    if not met or _windows_on_either_path(repo_root, met[-1]):
        return False
    outside = met[-1]
    name = ntpath.basename(outside)
    tried = [
        name + suffix
        for suffix in _MSYS_TRIED
        if ntpath.normcase(outside) == ntpath.normcase(full)
        and names[-1] not in ("", ".", "..")
        and not (suffix == ".exe" and name.lower().endswith(_MSYS_TRIED))
    ]
    if name.endswith((".", " ")):
        folder = ntpath.dirname(outside)
        if not _windows_on_either_path(repo_root, folder):
            raise ValueError(_OUTSIDE)
        if _windows_device_last(outside):
            # A reserved device name counts as there, as in _first_outside_exists.
            _look_up(1, outside)
            return True
        # ".lnk" is opened for a name before the last too (cat '..\\rq.\\f' with rq..lnk there).
        return _windows_outside_lists(folder, list(dict.fromkeys([name, *tried, name + ".lnk"])))
    reading = _windows_reading(repo_root, word) or ""
    asked_already = _windows_names_to_outside(repo_root, reading)[-1:] if reading else []
    asked = (
        []
        if [ntpath.normcase(outside)] == [ntpath.normcase(a) for a in asked_already]
        else [outside]
    )
    asked += [ntpath.join(ntpath.dirname(outside), other) for other in tried]
    # Every name is asked, whatever the one before answered.
    return any([_first_outside_exists(candidate) for candidate in asked])


def _windows_share_walk(repo_root: str, reading: str) -> bool:
    """_windows_link_reaches_share for the reading of a word, an attached value or a part after a
    colon that Bash's checks judge next, as written and as opened: what the walk tells them of
    this word (budget.missing_last, budget.targets_before) starts anew."""
    budget = _COMMAND_BUDGET.get()
    if budget is not None:
        budget.missing_last, budget.targets_before = None, budget.unlike_targets
    return _windows_link_reaches_share(repo_root, reading)


def _windows_judged_as_written(repo_root: str, word: str, targets: int) -> str | None:
    """_windows_walk_as_written for a word or an attached value the share walk has walked in the
    reading of _windows_reading, where the two readings can differ: the word holds a ".." name, or
    a walk read a link's target that the two readings read otherwise (_unlike_targets, more than
    targets before it).
    Any other word is walked once, as before. The place outside the root the word reaches on its
    own text, or None."""
    if ".." in re.split(r"[\\/]", word) or _unlike_targets() > targets:
        return _windows_walk_as_written(repo_root, word)
    return None


def _windows_link_reaches_share(repo_root: str, full: str) -> bool:
    """On Windows, whether the links on the way to an absolute path lead to a share, a namespace or
    a device; a path inside the root is walked from the root, whose own folders the user chose. A repository can hold a link to \\\\host\\share, and Path.exists or Path.resolve
    through it would open an SMB connection to that host before any check decided. So each part is
    looked at with os.lstat, which never follows a link, and a link's or junction's target is read
    with os.readlink and decided on its text (_windows_refused) before anything opens it; a target
    in the namespace form of a drive path (\\\\?\\C:\\x) names that drive path. More than
    _WINDOWS_LINK_HOPS links count as such a target. A part that cannot be looked at ends the walk,
    as it ends every later check. A name that is a reparse point the checks cannot read as a link
    (_windows_unread_link) counts as such a target too, in every walk. The Workbench's linkReachesShare follows the same rule. In Bash's
    checks (with a budget) a path inside the root, spelled through the root as the tool received it
    or as the checks use it, is walked at the folder's edge (_windows_counted_walk), and one that
    leaves the root on its own text only to its first name outside the root, which is never looked
    up there (_windows_names_to_outside): _exists asks that name alone, and _repository_path refuses
    such a path on its text.

    Without a budget (a path given to Read, Grep or Glob, or a name Glob's walk meets) the walk
    follows a path that is written outside the root, since that may be the root under another
    spelling (through a junction to it), and looks at each name on it. A link that lies in the
    root is another matter, as in the Workbench's shareWalk: once the walk has followed one, the
    first name it meets outside the root, and off the root's own path, counts as such a target,
    unasked, so nothing is looked up beyond a link of the root that leaves it, and resolve() never
    runs through one. Before, the walk and resolve() went on beyond it, and Read printed a file
    exactly when the name out there was a link back into the root (Read Lb/a.txt with Lb ->
    ..\\out\\back): an answer that told what lies outside. A target spelled through another
    spelling of the root is read on the root (_on_the_root), as in Bash's walks. A name before the
    last that Win32 leaves with a trailing dot or space (_windows_kept_before_last) cannot be
    looked at by a lookup that ends in it, which is trimmed: it is asked of its folder's listing
    (_windows_lists), and one that is there counts as such a target, since a link under it would
    be followed unseen; outside the root, where no folder is listed, such a name always does."""
    root = ntpath.normpath(repo_root)
    if _COMMAND_BUDGET.get() is not None:
        if _windows_within(root, full):
            return _windows_counted_walk(repo_root, root, full)
        if _windows_within(str(_root_of(repo_root)), full):
            return _windows_counted_walk(repo_root, str(_root_of(repo_root)), full)
        # Rule 1: a path that leaves the root on its own text is walked to its first name outside
        # the root, each step counted, and no further; nothing is looked up, and no link followed.
        for name in _windows_names_to_outside(repo_root, full):
            _look_up(1, name)
        return False
    within = full.lower() == root.lower() or full.lower().startswith(
        root.lower().rstrip("\\") + "\\"
    )
    current = root if within else "".join(ntpath.splitroot(full)[:2])
    hops = 0
    # Whether the walk has followed a link that lies in the root.
    left_by_link = False
    parts = [part for part in re.split(r"[\\/]", full[len(current) :]) if part]
    while parts:
        part = parts.pop(0)
        candidate = ntpath.join(current, part)
        _look_up(1, candidate)
        if (
            left_by_link
            and not _windows_in_either_root(repo_root, candidate)
            and not _windows_on_either_path(repo_root, candidate)
        ):
            return True
        if _windows_device_last(candidate):
            # In a link's target it refuses the path. On the path's own text (only a last name
            # that is one is refused on the text first) its folder, when it is inside the root, is
            # listed instead, and the path is refused when a device name is there
            # (_windows_holds_device): Read would open a file below such a name, which resolve()
            # is never asked beyond (_windows_resolved).
            return bool(hops) or (within and _windows_holds_device(current))
        if parts and _windows_kept_before_last(part):
            inside = (within and not hops) or _windows_in_either_root(repo_root, current)
            return not inside or _windows_lists(current, _windows_kept_before_last(part))
        try:
            status = os.lstat(candidate)
        except (OSError, ValueError):
            return False
        if _windows_unread_link(status):
            return True
        if not (
            stat.S_ISLNK(status.st_mode)
            or getattr(status, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT
        ):
            current = candidate
            continue
        _look_up(1, candidate)
        try:
            target = re.sub(r"^\\\\\?\\(?=[A-Za-z]:\\)", "", os.readlink(candidate))
        except (OSError, ValueError):
            return False
        hops += 1
        if hops > _WINDOWS_LINK_HOPS or _windows_refused(target):
            return True
        left_by_link = left_by_link or _windows_in_either_root(repo_root, candidate)
        resolved = ntpath.normpath(ntpath.join(current, _on_the_root(repo_root, target, True)))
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


def _resolved(path: Path) -> Path:
    """path.resolve(), where an error is the outside refusal: Python 3.12's resolve() raises
    RuntimeError for a link loop or a chain of more than 40 links (ELOOP; on Windows also
    ERROR_CANT_RESOLVE_FILENAME) and RecursionError for a chain of about 1,000 links, which its
    recursive realpath walks one call deep a link, and on Windows realpath raises an OSError for a
    winerror it does not expect. Read, Grep, Glob and the Bash checks caught none of the first two,
    and Glob and the Bash checks no OSError either, so each ended the run."""
    try:
        return path.resolve()
    except (OSError, RuntimeError, RecursionError) as error:
        raise ValueError(_OUTSIDE) from error


def _windows_settled(candidate: Path, root: Path) -> Path:
    """The path Read, Grep or Glob will really open for candidate, a path resolve() gave inside
    root: resolved again until the answer no longer changes, each answer inside root. Where the
    system cannot follow a link (a target written with "/", or one that holds a name with a
    trailing dot or space that is not there), ntpath.realpath reads the target itself and joins it
    on the text without resolving what it joined: F1 -> L/marker.txt gives <root>\\L\\marker.txt and
    G1 -> Q.\\marker.txt gives <root>\\Q.\\marker.txt, inside the root on the text, and Win32 then
    trims the dot and follows the link L or Q out of it. So the answer is asked again, as the
    system will read it; one that leaves the root, or still changes after _WINDOWS_LINK_HOPS
    rounds, is refused with _OUTSIDE."""
    for _ in range(_WINDOWS_LINK_HOPS):
        again = _windows_resolved(candidate)
        if not again.is_relative_to(root):
            break
        if again == candidate:
            return candidate
        candidate = again
    raise ValueError(_OUTSIDE)


def _repository_path(repo_root: str, file_path: str) -> Path:
    # On Windows a share, namespace or device path is refused on its text, and a path through a
    # link that leads to one before resolve() could follow it.
    if _WINDOWS and (
        _windows_refused_path(repo_root, file_path)
        or _windows_path_reaches_share(repo_root, file_path)
    ):
        raise ValueError(_OUTSIDE)
    # The root's resolve() is kept for the command: asked again, it counts one lookup.
    budget = _COMMAND_BUDGET.get()
    root = budget.real_roots.get(repo_root) if budget is not None else None
    if root is not None:
        _look_up(1)
    else:
        _count_root_resolve(repo_root)
        root = _resolved(Path(repo_root))
        if budget is not None:
            budget.real_roots[repo_root] = root
    full = root / file_path
    # Rule 1 on Windows, in Bash's checks: a path that leaves the root on its own text is refused on
    # that text, before resolve() could look up a name beyond its first name outside the root.
    if (
        budget is not None
        and _WINDOWS
        and not _windows_in_either_root(repo_root, ntpath.normpath(str(full)))
    ):
        raise ValueError(_OUTSIDE)
    _count_resolve(repo_root, str(full))
    candidate = _windows_resolved(full) if _WINDOWS else _resolved(full)
    if not candidate.is_relative_to(root):
        raise ValueError(_OUTSIDE)
    # Read, Grep and Glob open the path themselves or hand it on, so they judge the one the system
    # will really open; a word of Bash is the program's to open, and the walks have judged it.
    if _WINDOWS and budget is None:
        candidate = _windows_settled(candidate, root)
    return candidate


def _without_waiting(path: str, flags: int) -> int:
    """os.open for Read, without waiting where the system can (os.O_NONBLOCK, on Linux and macOS):
    opening a FIFO for reading waits until a program opens it for writing, and Read has no time
    limit, so a FIFO in the folder kept it waiting for ever. Now one that no program writes to
    reads as empty; a regular file reads as before (the flag changes nothing for it)."""
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))


def _tool_read(
    repo_root: str, file_path: str, offset: int = 0, limit: int = _MAX_READ_LINES
) -> str:
    try:
        source = _repository_path(repo_root, file_path)
        if source.stat().st_size > _MAX_READ_BYTES:
            return "Error: file exceeds the 2 MB inspection limit"
        with open(source, "r", encoding="utf-8", errors="replace", opener=_without_waiting) as fh:
            lines = fh.readlines()
    except (OSError, ValueError) as exc:
        return f"Error: {exc}"
    offset = max(0, offset)
    chunk = lines[offset : offset + min(_MAX_READ_LINES, max(1, limit))]
    return "".join(f"{i + offset + 1}\t{line}" for i, line in enumerate(chunk))


def _abbreviates(name: str, option: str) -> bool:
    """Whether name is option or an abbreviation of it that getopt takes (any prefix longer than
    the two dashes; one that is not unique makes the program fail, which is as good)."""
    return len(name) > 2 and name.startswith("--") and option.startswith(name)


def _ls_tells_of_targets(args: list[str]) -> bool:
    """Whether ls is asked for its long format together with an indicator of each name's kind
    that it reads through a link: with both, ls looks up what each link it lists leads to and
    prints "/" after the target of one that leads to a folder, "*" for a program and nothing for
    one that leads nowhere, so the line tells the kind of a name outside the repository and
    whether it is there (finding H8-2 of the eighth review; measured with GNU ls 8.32 of Git for
    Windows: ls -lF, -lgF, -nF, -oF, ls -l --classify, --file-type and
    --indicator-style=file-type or classify, --format=long or verbose, --full-time and
    --numeric-uid-gid, the long spelling of -n, for the long format, each long option under any
    abbreviation, as the Workbench's lsMarksLinkTargets). Either alone asks no target: ls -l
    prints the link's own text, ls -F prints "@", and -p and --indicator-style=slash print
    nothing for a link. The words before a "--" are read as GNU ls reads them: in a cluster the
    letters up to one that takes the rest as its value (-I, -w, -T), and the value of --format
    and --indicator-style attached or in the next word."""
    long_format = indicator = False
    words = itertools.takewhile(lambda w: w != "--", args[1:])
    for word in words:
        if word.startswith("--"):
            name, attached, value = word.partition("=")
            valued = [o for o in ("--format", "--indicator-style") if _abbreviates(name, o)]
            if valued and not attached:
                value = next(words, "")
            if "--format" in valued and value:
                long_format |= "long".startswith(value) or "verbose".startswith(value)
            if "--indicator-style" in valued and value:
                indicator |= "file-type".startswith(value) or "classify".startswith(value)
            long_format |= any(
                _abbreviates(name, option) for option in ("--full-time", "--numeric-uid-gid")
            )
            indicator |= _abbreviates(name, "--classify") or _abbreviates(name, "--file-type")
        elif word.startswith("-"):
            flags = "".join(itertools.takewhile(lambda flag: flag not in "IwT", word[1:]))
            long_format |= any(flag in "lgno" for flag in flags)
            indicator |= "F" in flags
    return long_format and indicator


def _find_prints_target_kind(fmt: str) -> bool:
    """Whether a find -printf format holds %Y, the kind of what a link leads to (N for nothing,
    L for a loop): a percent sign, any flags, width and precision, then Y. "%%" is a percent
    sign, and %A, %B, %C and %T take the next character as a time format, whatever it is: %TY is
    a year, and in "%T%%Y" the %Y is read (measured with GNU find 4.10; the Workbench's
    printsLinkTargetKind walks the format the same way)."""
    at = fmt.find("%")
    while at >= 0:
        at += 1
        while fmt[at : at + 1] and fmt[at] in "-+ #0123456789.":
            at += 1
        if fmt[at : at + 1] == "Y":
            return True
        at += 2 if fmt[at : at + 1] in ("A", "B", "C", "T") else 1
        at = fmt.find("%", at)
    return False


def _check_bash_command(args: list[str]) -> None:
    if args[0] == "git":
        if len(args) < 2 or args[1] not in _GIT_SUBCOMMANDS:
            raise ValueError("command not permitted — Git mutation is disabled")
    elif args[0] not in _BASH_COMMANDS:
        raise ValueError("command not permitted — use Read, Grep, or Glob for source inspection")
    # BSD find (macOS) reads its leading options with getopt("EHLPXdf:sx"): an L in such a cluster
    # follows every link as -L does, and -f takes the rest of the word as a start point
    # (find -sf../outside). The leading words run from the first word while each starts with "-",
    # up to a "--" or the first word that does not (the Workbench refuses the same words).
    if args[0] == "find":
        for word in itertools.takewhile(lambda w: w != "--" and w.startswith("-"), args[1:]):
            if re.match(r"-[EHLPXdsx]*[Lf]", word):
                raise ValueError(_UNSAFE_OPTION)
        # GNU find -xtype tests, and -printf's %Y prints, the kind of what a link leads to, so
        # either tells the kind of a name outside the repository and whether it is there (finding
        # H8-2 of the eighth review). -type, %y, %l, -lname and -ls read the link itself.
        for word, value in itertools.zip_longest(args[1:], args[2:], fillvalue=""):
            if word == "-xtype" or (word == "-printf" and _find_prints_target_kind(value)):
                raise ValueError(_UNSAFE_OPTION)
        # GNU find -readable, -writable and -executable ask the system whether the name can be
        # opened so, which follows a link: true for a link to a name that is there, false for one
        # that leads nowhere.
        if any(word in ("-readable", "-writable", "-executable") for word in args[1:]):
            raise ValueError(_UNSAFE_OPTION)
    if args[0] == "ls" and _ls_tells_of_targets(args):
        raise ValueError(_UNSAFE_OPTION)
    # GNU ls --hyperlink prints, for every name, a file:// address with the host's name and the
    # resolved path, which for a link is where it leads; --group-directories-first puts a link to
    # a folder before the files, which tells the kind of what it leads to. Under any abbreviation,
    # with a value or without.
    if args[0] == "ls":
        for word in itertools.takewhile(lambda w: w != "--", args[1:]):
            name = word.split("=", 1)[0]
            if _abbreviates(name, "--hyperlink") or _abbreviates(name, "--group-directories-first"):
                raise ValueError(_UNSAFE_OPTION)
    # tail -f, -F and --follow wait for the file to grow until the tool's time limit, and so does a
    # cluster or an obsolete form (-2f, -nf, +2f) that holds an f or F, before a "--"; getopt takes
    # any unique abbreviation of --follow (the Workbench refuses the same words).
    if args[0] == "tail":
        for word in itertools.takewhile(lambda w: w != "--", args[1:]):
            name = word.split("=", 1)[0]
            single = word.startswith("+") or (word.startswith("-") and not word.startswith("--"))
            if (single and ("f" in word or "F" in word)) or (
                len(name) > 2 and name.startswith("--") and "--follow".startswith(name)
            ):
                raise ValueError(_UNSAFE_OPTION)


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


def _check_bash_argument(repo_root: str, argument: str, program: str) -> None:
    if argument.startswith(_BLOCKED_OPTION_PREFIXES) or argument in _BLOCKED_OPTIONS:
        raise ValueError("command not permitted — unsafe inspection option")
    # Nobody writes a drive-relative word honestly, and the checks and the programs do not read it
    # alike, so for a program other than git it is refused whole at every root, before anything
    # looks it up; one with a separator after the colon (Q:/x) is judged as any other word.
    if _WINDOWS and program != "git" and _windows_drive_relative(argument):
        raise ValueError(_OUTSIDE)
    # On Windows a word is looked up in the form a Win32 program opens, and walked as written too.
    form = argument
    # The place outside the root the word reaches on its own text when walked as written, or None.
    left: str | None = None
    # Whether the word, in the names an MSYS2 program opens, names something that exists.
    opened = False
    if _WINDOWS:
        # A link on the way that leads to a share is refused before exists() could follow it: on
        # the way to the word and to a value attached to an option (grep --file=lnk, -flnk), which
        # the program opens, as the Workbench's verifyCommandPaths walks them.
        for operand in filter(None, _path_operands(argument)):
            _look_up(0, operand)
            reading = _windows_reading(repo_root, operand)
            targets = _unlike_targets()
            if reading is None or _windows_share_walk(repo_root, reading):
                raise ValueError(_OUTSIDE)
            # And the word as written, where a program can open another place than the reading: a
            # ".." after a link (cat L/../x).
            outside = _windows_judged_as_written(repo_root, operand, targets)
            # And in the names an MSYS2 program opens, where they differ (cat CC:x/up/f).
            beyond, found = _windows_judged_as_opened(repo_root, operand)
            outside = outside if outside is not None else beyond
            if operand == argument:
                left, opened = outside, found
            elif outside is not None and _windows_in_either_root(repo_root, reading):
                # An attached value that leaves the root on its own text and comes back is refused
                # as such a word is (_check_path_word): the program follows the names outside the
                # root. One that stays outside on its text is not judged here (see below).
                raise ValueError(_OUTSIDE)
        form = _windows_reading(repo_root, argument) or argument
    # A git word that starts with "-" and holds a separator is judged as a whole relative path, as
    # the Workbench's verifyCommandPaths judges it, for every subcommand: git blame reads the
    # work-tree copy of a path operand HEAD's tree holds, and the system follows a link in a
    # leading folder of it (git blame -- -d/secret.txt, with -d a link to a folder outside). One
    # without a separator is an option, or a name git reads as a link and not as what it points
    # at, and is not judged.
    separated = "/" in argument or (_WINDOWS and "\\" in argument)
    if program == "git" and argument.startswith("-") and not separated:
        return
    # Every other word, one that starts with "-" included (after "--" it is an operand the program
    # opens, cat -- -lnk), is judged as a path by the same test: it holds a slash, is "." or "..",
    # or names something that exists, a link included, in the names Win32 opens or the ones an
    # MSYS2 program opens. The value attached to an option is not judged here (the per-program
    # option tables will judge it).
    # A drive-relative word reaches here for git alone, which reads it as a revision and a path:
    # the colon rule has judged it.
    if _WINDOWS and "/" not in argument and not _windows_drive_relative(argument):
        opened = _windows_outside_as_opened(repo_root, argument) or opened
    looks_like_path = (
        "/" in argument
        or (program == "git" and argument.startswith("-") and separated)
        or argument in {".", ".."}
        or _exists(repo_root, form)
        or opened
    )
    if looks_like_path:
        _check_path_word(repo_root, argument, form, program, left)


def _check_path_word(
    repo_root: str, argument: str, form: str, program: str, left: str | None = None
) -> None:
    """Refuse a word judged as a path, read by the started program as form, outside the root; left
    is the place outside the root the word reaches on its own text when walked as written
    (_windows_walk_as_written), or None."""
    # The check and the program must read a word the same way, and for a rooted word without a
    # drive they do not on Windows, so it is never a path inside the root (git excepted).
    if _WINDOWS and program != "git" and _windows_rooted_without_drive(argument):
        raise ValueError(_OUTSIDE)
    # Nor do they for a ".." above the drive or share root, which Win32 stops there and an MSYS2
    # program climbs past to its installation and the other drives (git excepted).
    if _WINDOWS and program != "git" and _windows_climbs_above_volume(repo_root, argument):
        raise ValueError(_OUTSIDE)
    # A word that leaves the root on its own text and comes back is refused, as the Workbench
    # refuses it: an MSYS2 program follows the names outside the root (cat ../x/../repo/src/a.js
    # reads another folder when x is a link), which no check looks up.
    if left is not None:
        raise ValueError(_OUTSIDE)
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


def _git_blame_file_values(rest: list[str]) -> list[str]:
    """The values git blame opens as files: those of --contents and --ignore-revs-file (by any
    abbreviation git takes for them alone) and of -S, attached with '=', attached to -S in a short
    cluster, or as the next word. A letter that takes the rest of a cluster as its value (-L, -C,
    -M) ends the cluster, as git's option parser reads it. No '--' ends the scan: a revision
    option such as --author takes a following '--' as its value and git keeps reading options, so
    every word is judged, as the Workbench judges every word (a file literally named like such an
    option, after a real '--', is refused when its value leads outside). A word taken as the next
    value is still read as an option too: a revision option such as --author takes the next word
    whatever it is, so 'git blame --author -S --contents=<file>' reads --contents as an option."""
    values: list[str] = []
    expect = False
    for argument in rest:
        if expect:
            values.append(argument)
            expect = False
        if argument.startswith("--"):
            name, equals, value = argument.partition("=")
            if any(
                name.startswith(shortest) and option.startswith(name)
                for shortest, option in _GIT_BLAME_FILE_OPTIONS
            ):
                if equals:
                    values.append(value)
                else:
                    expect = True
        elif argument.startswith("-"):
            for index, letter in enumerate(argument[1:], start=2):
                if letter == "S":
                    if argument[index:]:
                        values.append(argument[index:])
                    else:
                        expect = True
                    break
                if letter in _GIT_BLAME_VALUE_LETTERS:
                    break
    return [value for value in values if value]


def _check_git_blame_files(repo_root: str, args: list[str]) -> None:
    """A file git blame opens is judged for containment exactly as a path operand is (the
    Workbench's verifyCommandPaths judges every value attached to an option)."""
    if args[0] != "git" or args[1] != "blame":
        return
    for value in _git_blame_file_values(args[2:]):
        form = value
        left: str | None = None
        if _WINDOWS:
            reading = _windows_reading(repo_root, value)
            targets = _unlike_targets()
            if reading is None or _windows_share_walk(repo_root, reading):
                raise ValueError(_OUTSIDE)
            form = reading
            left = _windows_judged_as_written(repo_root, value, targets)
            if left is None:
                left = _windows_judged_as_opened(repo_root, value)[0]
        _check_path_word(repo_root, value, form, "git", left)


# Words refused anywhere after git's subcommand, by their exact name (the per-program option tables
# will take these over by name): --help makes git start git help, which opens a browser or man;
# rev-parse --show-superproject-working-tree starts a git in the parent folder without the tool's
# git directory and prints an enclosing repository's path; rev-parse --absolute-git-dir prints the
# tool's own git directory (--git-dir is refused already). The Workbench's GIT_UNSAFE_FLAG
# (web/lib/tools.cjs) refuses the same words.
_GIT_REFUSED_WORDS = frozenset({"--help", "--show-superproject-working-tree", "--absolute-git-dir"})
# Submodules, refused by name too: --submodule in every value (git log, show and diff) starts a
# child git inside a submodule, which runs that submodule's own diff drivers whatever the tool's
# configuration says (git's diff option parser takes no abbreviation of it, which
# tests/test_inspection_git_isolation.py pins); --recurse-submodules (git grep, git ls-files)
# searches a submodule, and git's option parser takes any unique abbreviation of it, so every prefix
# down to --rec counts.
_GIT_SUBMODULE_OPTION = "--submodule"
_GIT_RECURSE_OPTION = "--recurse-submodules"
# Signature requests are refused (decision 2 of the git isolation, the owner, 2026-12-03), not
# answered from a signature program git cannot start: --show-signature (any word that starts
# --show-sig) and a format (--pretty= or --format=, the only spellings git reads one from) with a %G
# placeholder, an optional +, - or space modifier included. git log, show, shortlog and rev-list
# also take a format elsewhere (shortlog --group=format:..., or that value as the next word), so for
# them a %G placeholder in any word is refused.
_GIT_SIGNATURE_OPTION = "--show-sig"
_GIT_FORMAT_OPTIONS = ("--pretty=", "--format=")
_GIT_SIGNATURE_PLACEHOLDER = re.compile(r"%[-+ ]?G")
_GIT_FORMAT_SUBCOMMANDS = frozenset({"log", "show", "shortlog", "rev-list"})


def _git_option_refused(argument: str) -> bool:
    """Whether a word after git's subcommand is one of the options refused by name."""
    name = argument.split("=", 1)[0]
    return (
        argument in _GIT_REFUSED_WORDS
        or argument.startswith((_GIT_SUBMODULE_OPTION, _GIT_SIGNATURE_OPTION))
        or (len(name) >= len("--rec") and _GIT_RECURSE_OPTION.startswith(name))
        or (
            argument.startswith(_GIT_FORMAT_OPTIONS)
            and _GIT_SIGNATURE_PLACEHOLDER.search(argument) is not None
        )
    )


def _check_git_options(args: list[str]) -> None:
    """Refuse the git options refused by name (_git_option_refused), and a signature placeholder
    in any word of a subcommand that takes a format."""
    if args[0] != "git":
        return
    if any(_git_option_refused(argument) for argument in args[2:]):
        raise ValueError(_UNSAFE_OPTION)
    if args[1] in _GIT_FORMAT_SUBCOMMANDS and any(
        _GIT_SIGNATURE_PLACEHOLDER.search(argument) for argument in args[2:]
    ):
        raise ValueError(_UNSAFE_OPTION)
    # git rev-parse --path-format prints the tool's own git directory in git's canonical spelling
    # (absolute) or relative to the folder; rev-parse takes no abbreviation of it. The Workbench's
    # PROGRAM_DENY refuses the same.
    if args[1] == "rev-parse" and any(
        argument == "--path-format" or argument.startswith("--path-format=")
        for argument in args[2:]
    ):
        raise ValueError(_UNSAFE_OPTION)


def _colon_path_parts(word: str, windows: bool = False) -> list[str]:
    """The parts of one git word git reads as a path after a colon (_git_colon_path_parts), each
    once. A word that starts with ":" also gives what git's parse_short_magic leaves: the word
    after ":", a run of "/", "!" and "^" that may be empty, and one optional ":" ("::<path>" is
    the pathspec <path>); and, as every other word, the part after each colon after its first
    character (git log -L ":<funcname>:<path>" names the path after the second one). With windows,
    a rooted part (one slash or backslash first, _windows_rooted_without_drive) right after a colon
    that follows a letter is given as the path the letter, the colon and the part spell (C:\\x for
    C:\\x, D:/x for HEAD:/x): git reads a rooted part on the drive of its working folder, the
    root's, so that path names the same file when the letter is the root's drive, and lies outside
    the root when it is another. A part after another character, and a share after a letter
    (HEAD://host/share), is given as it is. Never off Windows, where C:/x is a relative path and git
    reads the absolute /x."""
    parts: list[str] = []
    # Long pathspec magic: the path after the magic's closing parenthesis.
    if word.startswith(":("):
        if ")" in word:
            parts.append(word[word.index(")") + 1 :])
    # Short magic: git's check of a file name strips exactly ":/", ":!" or ":^" and looks the rest
    # up; the pathspec is what follows the run of magic characters and one optional colon.
    elif re.match(r":[/!^]", word):
        parts += [word[2:], re.sub(r"^[/!^]+:?", "", word[1:])]
    # A stage of the index (:0:<path>), or the index itself (:<path>).
    elif re.match(r":[0-9]:", word):
        parts.append(word[3:])
    elif word.startswith(":"):
        parts.append(word[1:])
    # git's parse_short_magic, whose run of magic characters may be empty (::<path>).
    if word.startswith(":") and not word.startswith(":("):
        parts.append(re.sub(r"^[/!^]*:?", "", word[1:]))
    # <revision>:<path>, judged after every colon; a leading colon was read above.
    for index, character in enumerate(word):
        if character != ":" or not index:
            continue
        part = word[index + 1 :]
        drive = (
            windows
            and re.match(r"[A-Za-z]", word[index - 1]) is not None
            and _windows_rooted_without_drive(part)
        )
        parts.append(word[index - 1 :] if drive else part)
    return list(dict.fromkeys(parts))


def _git_colon_path_parts(
    words: list[str], subcommand: str = "", windows: bool = False
) -> list[str]:
    """The parts of git's words (those after the subcommand) that git reads as a path after a
    colon: <revision>:<path> names a file in a tree, :<path> and :<stage>:<path> one in the index,
    and :/<path>, :!<path>, :^<path> and :(<magic>)<path> are pathspecs with magic. When such a word
    names neither a revision nor a file, git's diagnosis looks the part up on disk and prints
    whether it is there, so each part is a path word whatever git makes of the word. The words are
    those that do not start with "-", every word after a standalone "--", and the value of git
    log's and git show's -L (_git_colon_words); the values of other options wait for the git option
    table. Judging the part after every colon is as safe as git's own split, and refuses no honest
    revision. With windows, a rooted part right after a letter and its colon is read as the drive's
    path they spell (_colon_path_parts). A part two words give is given once. The Workbench's
    gitColonPathParts is the same."""
    parts = [
        part
        for word in _git_colon_words(words, subcommand)
        for part in _colon_path_parts(word, windows)
        if part
    ]
    return list(dict.fromkeys(parts))


# The most colons the words the colon rule judges may hold in all (_check_git_colon_parts). Each
# colon gives a part and each part a walk of the file system, so a word of thousands of colons took
# seconds; the honest git commands of the review corpus hold at most 4.
_GIT_COLON_LIMIT = 64


# The git subcommands that read the value of -L as <range>:<path>, as the next word or attached to
# -L, also after -q in one short-option cluster (-qL); their own options hold no other short one and
# no long spelling of -L. git grep's -L takes no value, and git blame's names no path.
_LINE_RANGE_SUBCOMMANDS = frozenset({"log", "show"})
# Their -L after one or more -q in one cluster (-qL, -qqL) is git's -L, so the command line refuses
# such a word as an unsafe option where it refuses every word that starts with -L
# (_BLOCKED_OPTION_PREFIXES, in _validated_bash); the colon rule has judged its value first.
_GIT_QUIET_LINE_RANGE = re.compile(r"-q+L")


def _git_colon_words(words: list[str], subcommand: str = "") -> list[str]:
    """The words of git's words the colon rule judges: those that do not start with "-", every
    word after a standalone "--", and, for git log and git show (_LINE_RANGE_SUBCOMMANDS), the
    value of -L before that "--", whatever its first character. The value of a bare -L, the next
    word, is still read as a word of its own: an option that takes the next word takes a bare -L
    as its value too (git log --decorate-refs -L -L '-1,2:<path>' gives the first -L to
    --decorate-refs), so an -L there is read as -L and its own next word is judged, and a "--"
    there ends the options. A next word that does not start with "-" is judged where it is read,
    once. The Workbench's gitColonWords is the same."""
    judged: list[str] = []
    ended = False
    for index, word in enumerate(words):
        if word == "--" and not ended:
            ended = True
        elif ended or not word.startswith("-"):
            judged.append(word)
        elif subcommand in _LINE_RANGE_SUBCOMMANDS and re.match(r"-q*L", word):
            value = word[word.index("L") + 1 :]
            if value:
                judged.append(value)
            elif index + 1 < len(words) and words[index + 1].startswith("-"):
                judged.append(words[index + 1])
    return judged


def _check_git_colon_parts(repo_root: str, args: list[str]) -> None:
    """Refuse a git command when a part of its words after a colon (_git_colon_path_parts),
    judged as the path word of a program other than git, is not a path inside the root, whatever
    it looks like and whether or not it exists. Words that hold more than _GIT_COLON_LIMIT colons
    in all are refused before any part is built. Every part is then judged on its text alone, and
    the first refused ends the check before anything looks any part up: on Windows a share,
    namespace, device or drive-relative part, a rooted part and one that climbs above the drive or
    share root, a rooted part right after a letter and its colon having been read as that drive's
    path (_colon_path_parts); on every system one outside the root (_colon_part_inside_on_text).
    Only then are the parts' links walked, each reading once: on Windows one that leads to a share
    first, then on every system one that leads outside the root. It runs before the checks of each
    whole word (_validated_bash), which judge the word as before. The Workbench's
    verifyGitColonParts refuses the same."""
    if args[0] != "git":
        return
    subcommand = args[1] if len(args) > 1 else ""
    if sum(word.count(":") for word in _git_colon_words(args[2:], subcommand)) > _GIT_COLON_LIMIT:
        raise ValueError(_OUTSIDE)
    forms: list[str] = []
    written: dict[str, list[str]] = {}
    for part in _git_colon_path_parts(args[2:], subcommand, _WINDOWS):
        _look_up(0, part)
        form = part
        if _WINDOWS:
            if (
                _windows_refused(part)
                or _windows_drive_relative(part)
                or _windows_rooted_without_drive(part)
                or _windows_climbs_above_volume(repo_root, part)
            ):
                raise ValueError(_OUTSIDE)
            form = _windows_reading(repo_root, part) or part
        if not _colon_part_inside_on_text(repo_root, form):
            raise ValueError(_OUTSIDE)
        forms.append(form)
        written.setdefault(form, []).append(part)
    # Two parts read alike are looked up once: their checks would answer the same again.
    forms = list(dict.fromkeys(forms))
    for form in forms if _WINDOWS else []:
        targets = _unlike_targets()
        if _windows_share_walk(repo_root, form):
            raise ValueError(_OUTSIDE)
        # And each part as written (_windows_walk_as_written): one that leaves the root on its own
        # text and comes back is refused as a path word is.
        for part in written[form]:
            if (
                _windows_judged_as_written(repo_root, part, targets) is not None
                or _windows_judged_as_opened(repo_root, part)[0] is not None
            ):
                raise ValueError(_OUTSIDE)
    for form in forms:
        _repository_path(repo_root, form)


def _colon_part_inside_on_text(repo_root: str, form: str) -> bool:
    """Whether the path of a part after a colon is inside the root on its text alone, "." and
    ".." applied to the names as written, as the Workbench's verifyGitColonParts decides with
    path.resolve; _repository_path then decides with the links followed."""
    if _WINDOWS:
        root = ntpath.normpath(repo_root).lower()
        full = ntpath.normpath(ntpath.join(repo_root, form)).lower()
        return full == root or full.startswith(root.rstrip("\\") + "\\")

    def names(path: str) -> list[str]:
        kept: list[str] = []
        for name in path.split("/"):
            if name == "..":
                kept = kept[:-1]
            elif name not in ("", "."):
                kept.append(name)
        return kept

    root_names = names(repo_root)
    full_names = names(form if form.startswith("/") else f"{repo_root}/{form}")
    return full_names[: len(root_names)] == root_names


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


# The environment of every git the tools start (docs/development.md, "The git environment of the
# review tools"). No transport: git never fetches a missing object from a promisor remote (whose
# upload-pack program the repository names), and no protocol is allowed if anything else tries.
# Each stops a lazy fetch alone; git older than 2.45 knows only GIT_ALLOW_PROTOCOL. The tool's own
# git directory names no remote, so these are a constant second layer under it. The Workbench's
# gitEnvironment (web/lib/tools.cjs) gives the same two.
_GIT_NETWORK_VARIABLES: dict[str, str] = {"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "none"}

# The two rows of the interim table of settings given through GIT_CONFIG_COUNT that stay: an empty
# ignore and attributes file (none). The tool's own git directory replaced every other row, since git
# reads no configuration and no hook of the repository's own .git; it does not replace these. With
# both keys unset git reads the user's own HOME/.config/git/ignore and attributes (or
# $XDG_CONFIG_HOME/git/...) for every repository and for the Grep tool's search outside one: an
# ignore file hides untracked files and git check-ignore -v prints its path and lines, an attributes
# file makes text files binary. An environment pair wins over every configuration file, the tool's
# own included. Git older than 2.31 ignores the pairs. The Workbench's gitEnvironment gives the same.
_GIT_USER_FILE_SETTINGS: tuple[tuple[str, str], ...] = (
    ("core.excludesFile", ""),
    ("core.attributesFile", ""),
)
_GIT_USER_FILE_PAIRS: dict[str, str] = {
    "GIT_CONFIG_COUNT": str(len(_GIT_USER_FILE_SETTINGS)),
    **{
        f"GIT_CONFIG_{part}_{index}": text
        for index, setting in enumerate(_GIT_USER_FILE_SETTINGS)
        for part, text in zip(("KEY", "VALUE"), setting, strict=True)
    },
}


def _git_environment(env: dict[str, str]) -> dict[str, str]:
    """The environment every git the tools start gets: env, the two configuration pairs that leave
    the user's own ignore and attributes files unread, and the two network variables."""
    return {**env, **_GIT_USER_FILE_PAIRS, **_GIT_NETWORK_VARIABLES}


# The Bash tool's git reads no system or global configuration, as the Workbench's bashTool gives its
# git: a user's own configuration can define drivers that the reviewed folder's .gitattributes
# assigns (filter.lfs of Git for Windows, a text-conversion driver), which would then run.
#
# Decision 3 of the git isolation (the owner, 2026-12-03): on Windows the two keys a checkout's line
# endings depend on, core.autocrlf and core.eol, are taken from the user's own system and global
# configuration, read once per process and kept only as one of their closed values, so a checkout
# made with the Git for Windows installer's core.autocrlf=true does not show every stat-dirty text
# file as modified. They reach the tool's git through the configuration of the tool's own git
# directory (git_shadow.config_text writes them before the repository's own values, so the
# reviewed repository's own value still wins over them, as it did); GIT_CONFIG_GLOBAL is the null
# device.
_LINE_ENDING_VALUES = {
    "core.autocrlf": {
        **dict.fromkeys(("true", "yes", "on", "1"), "true"),
        **dict.fromkeys(("false", "no", "off", "0"), "false"),
        "input": "input",
    },
    "core.eol": {"lf": "lf", "crlf": "crlf", "native": "native"},
}
# The variables that say where the user's own configuration lives (Git for Windows also finds the
# home folder from USERPROFILE, HOMEDRIVE and HOMEPATH, and a configuration in PROGRAMDATA).
_USER_CONFIGURATION_VARIABLES = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "XDG_CONFIG_HOME",
    "PROGRAMDATA",
    "SYSTEMROOT",
    "WINDIR",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
)
_USER_CONFIGURATION_CAP = 64 * 1024
_READS_USER_LINE_ENDINGS = _WINDOWS
_SHADOW_LOCK = threading.Lock()
# The builder of the tool's own git directories for this process (git_shadow.ShadowBuilder), made
# at the first git call with the user's line endings, which are read then, once.
_shadow_builder = None


def _read_user_line_endings(environ) -> tuple[tuple[str, str], ...]:
    """core.autocrlf and core.eol as the user's system and global configuration set them, each only
    as one of its closed values, the global one winning.

    git reads no repository's configuration for it: GIT_DIR names an empty folder of the tool's own,
    which git takes as no repository at all (so it neither searches the working folder's parents nor
    reads a .git), and only values git reports in the system and global scopes are taken. A git that
    cannot be started, times out or answers too much leaves both keys unset."""
    import tempfile

    env = {key: environ[key] for key in _USER_CONFIGURATION_VARIABLES if key in environ}
    env.update(_temporary_folder(environ))
    env.update({"GIT_TERMINAL_PROMPT": "0", **_GIT_NETWORK_VARIABLES})
    pattern = r"^core\.(autocrlf|eol)$"
    with tempfile.TemporaryDirectory(prefix="threatlint-git-") as empty:
        env["GIT_DIR"] = empty
        env = keep_absolute_path(with_program_search(env))
        try:
            result = subprocess.run(
                ["git", "config", "-z", "--show-scope", "--get-regexp", pattern],
                executable=executable_for("git", env),
                cwd=empty,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=_TOOL_TIMEOUT_S,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return ()
    if result.returncode != 0 or len(result.stdout) > _USER_CONFIGURATION_CAP:
        return ()
    found: dict[str, str] = {}
    fields = result.stdout.decode("utf-8", "replace").split("\0")
    for scope, entry in zip(fields[0::2], fields[1::2], strict=False):
        key, separator, value = entry.partition("\n")
        key = key.lower()
        if scope not in ("system", "global") or key not in _LINE_ENDING_VALUES:
            continue
        # A key without a value is git's true, which only core.autocrlf takes.
        word = value.strip().lower() if separator else "true"
        if word in _LINE_ENDING_VALUES[key]:
            found[key] = _LINE_ENDING_VALUES[key][word]
        else:
            found.pop(key, None)
    return tuple((key, found[key]) for key in _LINE_ENDING_VALUES if key in found)


def _user_line_endings() -> tuple[tuple[str, str], ...]:
    """The user's own line-ending keys for the tool's git: read on Windows only (decision 3)."""
    return _read_user_line_endings(os.environ) if _READS_USER_LINE_ENDINGS else ()


# The full git isolation (docs/development.md, "The tool's own git directory"): git started for a
# folder that holds a .git gets GIT_DIR naming a small git directory the tool builds for it
# (src/threatlint/git_shadow.py: the repository's objects through one alternates line, checked
# copies of its refs, index and a few plain files, a configuration of the tool's own) and
# GIT_WORK_TREE naming the folder, so git reads no configuration, hook, attribute driver or link
# of the repository's own .git. A folder the builder cannot serve gets the outside refusal and no
# git starts. The interim table of settings it replaced is gone but for the two rows about the
# user's own ignore and attributes files, which it does not replace (_git_environment).


def _shadow_builder_of_process():
    """The process's builder, made at the first git call (git_shadow loads on first use)."""
    global _shadow_builder
    with _SHADOW_LOCK:
        if _shadow_builder is None:
            from threatlint import git_shadow

            _shadow_builder = git_shadow.ShadowBuilder(user=_user_line_endings())
        return _shadow_builder


def _git_shadow_for(repo_root: str):
    """The tool's own git directory for the folder (a git_shadow.Shadow), or None when the folder
    holds no .git; raises ValueError with the outside refusal when the builder cannot serve it,
    cannot write its git directory or fails in any other way (as the Workbench's gitShadowFor
    catches every error): no raw text of an error reaches the model and the review goes on."""
    try:
        return _shadow_builder_of_process().shadow_for(os.path.realpath(repo_root))
    except Exception as refused:
        raise ValueError(_OUTSIDE) from refused


def _git_location(repo_root: str) -> tuple[dict[str, str], object]:
    """What git's environment gains for the folder, and the tool's own git directory (or None):
    GIT_DIR and GIT_WORK_TREE for a folder that holds a .git; GIT_DIR=.git for one that does not
    (the working folder is the root), so git searches neither the parents nor the folder itself as
    a bare repository and finds none. Raises ValueError with the outside refusal otherwise."""
    shadow = _git_shadow_for(repo_root)
    return (shadow.env if shadow is not None else {"GIT_DIR": ".git"}), shadow


# Decision 7 of the git isolation (the owner, 2026-12-03): git on Windows walks through a junction
# when it lists or searches untracked files, so in a folder that holds a link to a folder outside it
# (git_shadow.outside_folder_link, walked once per folder in this process) git status, git ls-files
# and git grep get the outside refusal; every other subcommand runs. git on Linux and macOS takes a
# symbolic link to a folder as one entry and does not walk it. The Workbench refuses the same.
_UNTRACKED_WALKERS = frozenset({"status", "ls-files", "grep"})
_REFUSES_LINKED_FOLDERS = _WINDOWS


def _walks_a_link_outside(repo_root: str, subcommand: str) -> bool:
    """Whether git's subcommand would walk a folder link of the root that leads outside it; a walk
    that fails counts as one that does."""
    if not (_REFUSES_LINKED_FOLDERS and subcommand in _UNTRACKED_WALKERS):
        return False
    try:
        return _shadow_builder_of_process().links_outside(os.path.realpath(repo_root))
    except Exception:
        return True


_C_QUOTED = {7: "a", 8: "b", 9: "t", 10: "n", 11: "v", 12: "f", 13: "r", 34: '"', 92: "\\"}


def _c_quoted(text: str) -> str:
    """text as git's quote_c_style writes it between double quotes with core.quotePath on (git
    check-ignore -v, a path with a byte outside printable ASCII): a double quote and a backslash
    escaped, a control character by its letter or in octal, every byte of UTF-8 from 0x7f in
    octal. The Workbench's cQuoted is the same."""
    return "".join(
        "\\" + _C_QUOTED[byte]
        if byte in _C_QUOTED
        else f"\\{byte:03o}"
        if byte < 0x20 or byte >= 0x7F
        else chr(byte)
        for byte in text.encode("utf-8", "surrogatepass")
    )


def _as_read(text: str) -> str:
    """text as the Bash tool reads git's bytes of it: the bytes git is given for text (the file
    system's encoding, os.fsencode, as subprocess passes GIT_DIR) read as UTF-8, a byte that is not
    UTF-8 read as U+FFFD, as _tool_bash reads every program's output. A folder named in UTF-8 reads
    as itself; a POSIX folder whose name holds a byte that is not UTF-8 reads as its reply holds
    it."""
    try:
        return os.fsencode(text).decode("utf-8", "replace")
    except UnicodeError:
        return text


def _generation_spellings(shadow) -> set[str]:
    """Every spelling of the tool's own git directory git may print: as GIT_DIR names it, with
    either separator, relative to the folder (git rev-parse --shared-index-path), C-quoted, and as
    the Bash tool decodes git's bytes of each."""
    spellings = {shadow.git_dir, shadow.generation}
    try:
        spellings.add(os.path.relpath(shadow.generation, shadow.work_tree))
    except ValueError:
        pass  # Windows: another drive, so git prints no relative path.
    spellings |= {s.replace("\\", "/") for s in spellings} | {
        s.replace("/", "\\") for s in spellings
    }
    spellings |= {_c_quoted(s) for s in spellings}
    spellings |= {_as_read(s) for s in spellings}
    return spellings


def _without_generation(text: str, shadow) -> str:
    """git's answer with the tool's own git directory written as .git, as git writes a repository's
    own: a reply never holds the tool's temporary folder, in any spelling git prints of it
    (_generation_spellings; on Windows in any letter case, since git may print the folder's
    canonical case)."""
    flags = re.IGNORECASE if _WINDOWS else 0
    for spelling in sorted(_generation_spellings(shadow), key=len, reverse=True):
        text = re.sub(re.escape(spelling), ".git", text, flags=flags)
    return text


# A surrogate code point in a word: in a Python string one is always alone (a pair the model
# writes as two JSON escapes is read as the one character it stands for).
_LONE_SURROGATE = re.compile("[\\ud800-\\udfff]")


def _validate_bash(repo_root: str, command: str) -> list[str]:
    """Return the argv to execute, or raise ValueError when the command is outside policy. Every
    lookup of the path checks, and the text they read, counts against the command's own budget
    (_PATH_LOOKUP_LIMIT)."""
    token = _COMMAND_BUDGET.set(_PathBudget())
    try:
        return _validated_bash(repo_root, command)
    finally:
        _COMMAND_BUDGET.reset(token)


def _validated_bash(repo_root: str, command: str) -> list[str]:
    """_validate_bash's checks, run with the command's budget set."""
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
    # On Linux and macOS a program's arguments are bytes, made from each word as the system's file
    # names are (os.fsencode), and a word that holds a lone surrogate (the model's JSON escape
    # "\ud800") cannot be made so: no check can look it up (Python 3.12's Path.exists answers False),
    # and starting the program raised UnicodeEncodeError, which ended the run. It is refused before
    # anything looks it up. On Windows os.fsencode takes it and a program's command line holds it,
    # but the programs do not read it alike: Win32, and so every check, keeps the lone surrogate
    # as it is, while a program built on the MSYS2 runtime reads a lone high surrogate as another,
    # ordinary character (U+D800 as U+27B3, measured with Git for Windows' cat, ls and grep), and
    # so opens another name, which a repository can hold as a link out of the root (cat G\ud800).
    # So a word that holds any surrogate is refused there too (_LONE_SURROGATE).
    for word in args[1:]:
        try:
            os.fsencode(word)
        except UnicodeError:
            raise ValueError(_OUTSIDE) from None
        if _WINDOWS and _LONE_SURROGATE.search(word):
            raise ValueError(_OUTSIDE)
    # The Windows find.exe (which CreateProcess finds in System32 before PATH) splits a quoted word
    # at an embedded double quote and takes no backslash as an escape, so one such word could hand
    # it a switch and a file outside the root. Windows forbids a double quote in a file name. It
    # also expands * and ? in the last part of a word itself, through links and junctions too,
    # while the checks below judge such a word as a name that does not exist, so no find word holds
    # one either (the Workbench's PROGRAM_DENY.find refuses the same words).
    if _WINDOWS and args[0] == "find" and any(mark in word for word in args[1:] for mark in '"*?'):
        raise ValueError(_UNSAFE_OPTION)
    if _WINDOWS:
        _check_windows_words(args[1:])
    # git's colon parts are judged before any word's links are walked, so a part outside the root
    # (a drive path given after "--" included) is refused before anything outside is looked up, as
    # the Workbench's verifyCommandPaths judges them.
    _check_git_colon_parts(repo_root, args)
    line_ranges = args[0] == "git" and len(args) > 1 and args[1] in _LINE_RANGE_SUBCOMMANDS
    for argument in args[1:]:
        _check_symlink_following(args[0], argument)
        _check_file_list_option(args[0], argument)
        if line_ranges and _GIT_QUIET_LINE_RANGE.match(argument):
            raise ValueError(_UNSAFE_OPTION)
        _check_bash_argument(repo_root, argument, args[0])
    _check_git_grep_pager(args)
    _check_git_blame_files(repo_root, args)
    _check_git_options(args)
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
    program does, so every argument is quoted: the program reads the word the checks read. The
    Workbench's startProgram (web/lib/tools.cjs) does the same. Elsewhere args is passed as it is.
    Standard input is the null device on every system: no program the tools start reads it, and
    one that reads it when given no file (cat, grep with a pattern only, the Windows find.exe that
    takes "find ." as a search string) sees the end of input at once instead of waiting for the
    timeout on an input that never comes (the Workbench ends its child's input pipe). A bare
    program name starts by the full name kernel/program_search.py executable_for finds in absolute
    folders only, never through a working folder, and stays the program's first word; a program
    no such folder holds does not start, with the error starting it by its bare name gives."""
    return subprocess.run(
        _windows_command_line(args) if _WINDOWS else args,
        executable=executable_for(args[0], options.get("env")),
        stdin=subprocess.DEVNULL,
        **options,
    )


def _temporary_folder(environ) -> dict[str, str]:
    """On Windows, TEMP and TMP from environ, each only in a form the PYTHONPATH rule keeps as it is
    (kernel/python_path.py: a drive letter and a separator, or a share); empty, relative, rooted
    without a drive or drive-relative, a value is left out. Without them Git for Windows makes its
    temporary files (blob contents, signature payloads) in /tmp on the drive of its working folder,
    which may not exist or may belong to another local user. Elsewhere nothing: git and sort take
    /tmp there. The Workbench's programs get TEMP from Node, which adds it on Windows."""
    if not _WINDOWS:
        return {}
    return {
        key: value
        for key in ("TEMP", "TMP")
        if (value := environ.get(key, "")) and child_pythonpath(value) == value
    }


def _tool_bash(repo_root: str, command: str) -> str:
    try:
        args = _validate_bash(repo_root, command)
    except ValueError as exc:
        return f"Error: {exc}"
    env = {key: value for key, value in os.environ.items() if key in _SAFE_ENV_KEYS}
    env.update(_temporary_folder(os.environ))
    env["GIT_TERMINAL_PROMPT"] = "0"
    env = keep_absolute_path(with_program_search(env))
    shadow = None
    if args[0] == "git":
        try:
            located, shadow = _git_location(repo_root)
        except ValueError as exc:
            return f"Error: {exc}"
        # The command passed the validator, so its second word is git's subcommand.
        if _walks_a_link_outside(repo_root, shlex.split(command)[1]):
            return f"Error: {_OUTSIDE}"
        env = _git_environment(
            {**env, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, **located}
        )
    try:
        # The program's output is read as UTF-8 whatever the locale, a byte that is not UTF-8 read
        # as U+FFFD, as the Workbench reads it and Read reads a file. In the locale's encoding such
        # a byte failed the reading: on Windows (cp1252: 0x81, 0x8D, 0x8F, 0x90, 0x9D) in the
        # thread that reads the output, which was lost, and a TypeError aborted the inspection
        # batch; elsewhere here, with a UnicodeDecodeError. Text mode still reads CRLF and CR as LF.
        result = _run_program(
            args,
            capture_output=True,
            env=env,
            encoding="utf-8",
            errors="replace",
            cwd=repo_root,
            timeout=_TOOL_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "Error: command timed out"
    except OSError as exc:
        return f"Error: {exc}"
    output = result.stdout + result.stderr
    if shadow is not None:
        output = _without_generation(output, shadow)
    return output[:_MAX_TOOL_OUTPUT]


def _windows_grep_leaves(repo_root: str, search: Path) -> bool:
    """Rule 3 for the Grep tool: whether the path its grep is given, the resolved path of the
    tool's argument, leads out of the root in the names an MSYS2 grep opens. resolve() keeps the
    names it could not look up as written (a name Win32 rejects, a name with a trailing dot or
    space whose trimmed twin is not there), and such a grep opens them as other, real names
    (_windows_judged_as_opened). The names below the root are walked from it in that reading
    (_windows_walk_names; nothing counts here, no budget being set)."""
    try:
        names = [_msys_name(name) for name in search.relative_to(_root_of(repo_root)).parts]
        root = str(_root_of(repo_root))
        return _windows_walk_names(repo_root, root, names, True, True)[0] is not None
    except ValueError:
        return True


def _tool_grep(repo_root: str, pattern: str, path: str = ".", flags: str = "-rn") -> str:
    try:
        # The path is handed to a grep that may be built on the MSYS2 runtime, which reads a lone
        # surrogate as another character (_validated_bash): refused as a word of Bash is.
        if _WINDOWS and _LONE_SURROGATE.search(path):
            raise ValueError(_OUTSIDE)
        search = _repository_path(repo_root, path)
        safe_flags = "-rnEi" if "i" in flags else "-rnE"
        # An MSYS2 grep reads a run of backslashes in a quoted word halved, so a path under a share
        # root (\\server\share\repo) is given in its forward-slash form, which every Windows
        # program reads as the same share; a path on a drive is given as resolve() writes it.
        operand = search.as_posix() if _WINDOWS and str(search).startswith("\\\\") else str(search)
        if _WINDOWS and _windows_grep_leaves(repo_root, search):
            raise ValueError(_OUTSIDE)
        # Read as UTF-8, a byte that is not UTF-8 as U+FFFD, as _tool_bash reads its output.
        result = _run_program(
            ["grep", safe_flags, "-e", pattern, "--", operand],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            cwd=repo_root,
            timeout=_TOOL_TIMEOUT_S,
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return f"Error: {exc}"
    return (result.stdout + result.stderr)[:_MAX_TOOL_OUTPUT]


# The repository Glob is walking (the root as given and as resolved), for the walk's own lookups.
_GLOB_ROOTS: contextvars.ContextVar[tuple[str, Path] | None] = contextvars.ContextVar(
    "threatlint_glob_roots", default=None
)


def _glob_keeps(folder: str, entry: os.DirEntry) -> bool:
    """Whether Glob's walk may see a name its listing of folder holds: not a link that leaves the
    root (_glob_match_inside, which on Windows looks up nothing beyond the link:
    _windows_link_reaches_share), so that the walk neither prints a path through one nor lists or
    looks up anything below one; and on Windows not a reserved device name, which the walk's next
    lookup would open as the device, nor a name that ends in a dot or a space, for which that
    lookup would answer for the trimmed twin and below which a link would be followed unseen
    (_windows_kept_before_last). Whether a name is a link is read from the listing itself (on
    Windows the reparse attribute, so a link the system cannot read counts), with no lookup: a
    folder without links costs what it did."""
    roots = _GLOB_ROOTS.get()
    if roots is None:
        return True
    path = os.path.join(folder, entry.name)
    try:
        if _WINDOWS:
            if entry.name.endswith((".", " ")) or _windows_device_last(path):
                return False
            attributes = entry.stat(follow_symlinks=False).st_file_attributes
            link = bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        else:
            link = entry.is_symlink()
    except OSError:
        return False
    return not link or _glob_match_inside(roots[0], roots[1], path)


class _GlobListing:
    """os.scandir's answer for Glob's walk, without the names _glob_keeps leaves out."""

    def __init__(self, folder: str) -> None:
        self.folder = folder
        self.listing = os.scandir(folder)

    def __enter__(self) -> Iterator[os.DirEntry]:
        return (entry for entry in self.listing if _glob_keeps(self.folder, entry))

    def __exit__(self, *error: object) -> None:
        self.listing.close()


class _GlobPath:
    """os.path for Glob's walk: a name of the pattern without a wildcard is asked with lexists,
    and one that is a link out of the root is not there for the walk, as in a listing."""

    def __getattr__(self, name: str) -> Any:
        return getattr(os.path, name)

    @staticmethod
    def lexists(path: str) -> bool:
        roots = _GLOB_ROOTS.get()
        if roots is None or not os.path.lexists(path):
            return os.path.lexists(path) if roots is None else False
        if not (os.path.islink(path) or os.path.isjunction(path)):
            return True
        return _glob_match_inside(roots[0], roots[1], path)


class _GlobOs:
    """os for Glob's walk: the listings and the lookups above, everything else as it is (looked
    up when it is called, so that what a test puts in os's place is met here too)."""

    path = _GlobPath()

    def __getattr__(self, name: str) -> Any:
        return getattr(os, name)

    @staticmethod
    def scandir(folder: str) -> _GlobListing:
        return _GlobListing(os.fspath(folder))


def _glob_walk() -> types.SimpleNamespace:
    """The standard library's glob for Glob alone: each function of the glob module, made again
    from its own code over a copy of the module's names in which os is _GlobOs. The walk is the
    library's, unchanged; what it lists and asks is filtered (_glob_keeps); and the process's own
    glob module is left as it is. No module is loaded for it."""
    library = vars(_glob_library)
    names = dict(library)
    names.update(os=_GlobOs())
    for name, function in library.items():
        if isinstance(function, types.FunctionType) and function.__globals__ is library:
            again = types.FunctionType(
                function.__code__, names, function.__name__, function.__defaults__
            )
            again.__kwdefaults__ = function.__kwdefaults__
            names.update({name: again})
    return types.SimpleNamespace(glob=names["glob"])


_glob_module = _glob_walk()


def _glob_match_inside(repo_root: str, root: Path, match: str) -> bool:
    """Whether Glob keeps a match: not through a link that leads to a share (on Windows), and
    resolved inside the root, on Windows until the answer no longer changes (_windows_settled);
    one whose resolve() raises (_resolved) is left out too."""
    if _WINDOWS and _windows_path_reaches_share(repo_root, match):
        return False
    try:
        resolved = _resolved(Path(match))
        if not resolved.is_relative_to(root):
            return False
        # A match that resolve() left as it is, is settled already: only one it changed is asked
        # again.
        if _WINDOWS and resolved != Path(match):
            _windows_settled(resolved, root)
        return True
    except ValueError:
        return False


def _tool_glob(repo_root: str, pattern: str) -> str:
    try:
        # On Windows the walk asks a name of the pattern that holds no wildcard with a lookup,
        # and lists below it, which for a reserved device name opens the device whatever folder
        # it is in (Glob 'con/*', '*/nul/x.txt'): a pattern with one among its names is refused
        # on its text, as one that ends in such a name is.
        if _WINDOWS and any(_is_windows_device(name) for name in re.split(r"[\\/]", pattern)):
            raise ValueError(_OUTSIDE)
        _repository_path(repo_root, pattern)
        root = _resolved(Path(repo_root))
    except ValueError as exc:
        return f"Error: {exc}"
    # The walk meets no link that leaves the root (_glob_keeps), so it prints no path through one
    # and lists nothing below one; before, it walked below every link, and a match through one
    # was printed when a link out there led back into the root.
    walking = _GLOB_ROOTS.set((repo_root, root))
    try:
        matches = _glob_module.glob(os.path.join(repo_root, pattern), recursive=True)
    except RecursionError:
        # glob's walk of "**" recurses once a folder, so a chain of about 1,000 folders raised
        # RecursionError, which ended the run.
        return f"Error: {_OUTSIDE}"
    finally:
        _GLOB_ROOTS.reset(walking)
    # A match is still checked: one through a link that leads to a share (on Windows) or outside
    # the root is left out before resolve() could follow it. The matches are checked in order and
    # only until the cap is reached, so the cost follows the lines returned, not the number of
    # matches.
    kept = (
        os.path.relpath(m, repo_root)
        for m in sorted(matches)
        if _glob_match_inside(repo_root, root, m)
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
