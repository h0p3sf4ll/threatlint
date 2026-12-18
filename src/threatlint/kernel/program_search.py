"""Start programs from PATH only: never from the current folder on Windows, never through a relative PATH entry.

On Windows, a program started by its bare name ("git", "grep") is looked for in the Python process's own current
folder before PATH, so running Threatlint from inside a reviewed repository that holds git.exe would run that file
with the user's rights. NoDefaultCurrentDirectoryInExePath makes CreateProcess search PATH only.

threatlint/__init__.py sets the variable at the package's first import, and every standalone script under
.github/scripts, src/threatlint/data/scripts and scripts sets it in the same three lines (tests/test_program_search.py
holds the list). macOS and Linux never search the current folder unasked and are left as they are. An environment
written from an allow-list for a child loses the variable, so the child's own children would search their current
folder again: build it through with_program_search.

A relative or empty PATH entry (".", "rel\\bin", a trailing separator, a misspelt %VARIABLE% folder that never
expands) names a folder below the reader's working folder: CreateProcess joins it to this process's current folder,
subprocess on macOS and Linux to the child's, the reviewed repository when the review tools start a program there.
threatlint/__init__.py keeps only the absolute entries of PATH at the package's first import (keep_absolute_path,
the rule of web/lib/program-search.cjs), the review tools clean PATH again in every environment they write for a
child, and they start each program by the full name executable_for finds in absolute folders only.

shutil.which honours the variable from Python 3.12, but an empty PATH entry (a trailing ";") still answers with a
file in the current folder, and before 3.12 it always looked there first. Every product lookup of a program goes
through find_program(name, shutil.which), which never answers with a file in the current folder or below a relative
PATH entry; tests/test_program_search.py fails on a direct shutil.which call in the package.
"""

from __future__ import annotations

import os
import sys

# For the annotations only: the package imports this module at its first import (threatlint/__init__.py), and
# loading collections there would cost more than the rest of that import together.
TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, MutableMapping

VARIABLE = "NoDefaultCurrentDirectoryInExePath"


def _in_current_folder(found: str) -> bool:
    path = os.path.abspath(found)
    return os.path.isfile(path) and os.path.normcase(os.path.dirname(path)) == os.path.normcase(
        os.getcwd()
    )


def find_program(
    name: str, which: Callable[[str], str | None], *, platform: str = sys.platform
) -> str | None:
    """What `which` (shutil.which, or a caller's stand-in) finds for the bare program name, except a file found
    while PATH holds a relative or empty entry, or on Windows a file in the current folder: then the absolute PATH
    entries are searched one by one, so the current folder counts only when an absolute entry names it. PATH is
    read as this system reads it. None when nothing is found."""
    found = which(name)
    if found is None or os.path.dirname(name):
        return found
    path = os.environ.get("PATH")
    absolute = path is None or absolute_path(path) == path
    if absolute and (platform != "win32" or not _in_current_folder(found)):
        return found
    for entry in (path or "").split(os.pathsep):
        if _is_absolute_entry(entry, sys.platform):
            candidate = which(os.path.join(entry, name))
            if candidate:
                return candidate
    return None


def with_program_search(env: dict[str, str], platform: str = sys.platform) -> dict[str, str]:
    """env for a child: on Windows a copy that holds the variable when env lacks it (in any case); else env."""
    if platform != "win32" or any(name.upper() == VARIABLE.upper() for name in env):
        return env
    return {**env, VARIABLE: "1"}


# --- PATH: absolute entries only ------------------------------------------------------------------

_SEPARATORS = "\\/"
_DRIVE_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _is_absolute_entry(entry: str, platform: str) -> bool:
    """Whether a PATH entry names the same folder whatever the reader's working folder. On Windows only a
    drive letter, a colon and a separator (C:\\bin, C:/bin) or a share (two separators and a host name) does:
    a rooted entry (\\bin, /bin) names a folder on the drive of the reader's working folder and a
    drive-relative one (C:bin) that drive's own folder. Elsewhere a leading /. An empty entry never does.
    web/lib/program-search.cjs isAbsoluteEntry is the same rule."""
    if platform != "win32":
        return entry.startswith("/")
    if len(entry) < 3:
        return False
    if entry[0] in _DRIVE_LETTERS and entry[1] == ":" and entry[2] in _SEPARATORS:
        return True
    return entry[0] in _SEPARATORS and entry[1] in _SEPARATORS and entry[2] not in _SEPARATORS


def _is_kept_entry(entry: str, platform: str) -> bool:
    """Whether absolute_path keeps a PATH entry: an absolute one, on Windows also once a double quote at
    either end is set aside, which libuv reads the entry without. On Windows an entry that opens a double
    quote and does not close it is never kept: libuv reads such an entry on across every ";" up to the
    closing quote or the end of the value, so the entries after it would be lost. libuv reads a single
    quote at either end of an entry as a quote too; an entry that starts with one is never kept, which
    drops a working single-quoted absolute entry ('C:\\tools') as well, and one that only ends with one
    keeps the drive or share it starts with. So no kept entry starts with a single quote, one that starts
    with a double quote closes it at its end, and libuv reads no kept entry as a relative one."""
    if platform != "win32":
        return _is_absolute_entry(entry, platform)
    if entry.startswith('"') and (len(entry) < 2 or not entry.endswith('"')):
        return False
    return _is_absolute_entry(entry.removeprefix('"').removesuffix('"'), platform)


def _system_folder() -> str:
    """The System32 folder PATH is on Windows when none of its entries is kept: what GetSystemDirectoryW
    answers (read once, with the folders CreateProcess searches before PATH), or C:\\Windows\\System32 when
    it answers nothing absolute or this system is not Windows (a value read as Windows)."""
    folder = _windows_system_folders()[0] if sys.platform == "win32" else ""
    return folder if _is_absolute_entry(folder, "win32") else "C:\\Windows\\System32"


def absolute_path(value: str, platform: str = sys.platform) -> str:
    """The entries of a PATH value on platform that name the same folder whatever the reader's working
    folder, joined, in order and as written: value itself when every entry does. When none does, "" on
    macOS and Linux and the System32 folder on Windows, where PATH is never empty (an MSYS2 program reads
    an empty PATH as the working folder). Split at every separator, inside quotes too, as CreateProcess and
    the C libraries read it. The Workbench's absolutePath is the same (tests/fixtures/path-entries.json
    holds the rows both are read against)."""
    delimiter = ";" if platform == "win32" else ":"
    entries = value.split(delimiter)
    kept = [entry for entry in entries if _is_kept_entry(entry, platform)]
    if len(kept) == len(entries):
        return value
    if not kept and platform == "win32":
        return _system_folder()
    return delimiter.join(kept)


def keep_absolute_path(
    env: MutableMapping[str, str], platform: str = sys.platform
) -> MutableMapping[str, str]:
    """Keeps only the absolute entries of PATH in env, in place (in any case on Windows). When none is
    left it is removed on macOS and Linux: an empty PATH is one empty entry, the working folder, for a
    POSIX reader, while without one each reader takes its own default folders. On Windows it is the
    System32 folder, also when env has no PATH, as the Workbench's rule has it (libuv searches the
    Workbench's own PATH for a child whose env has none). A value whose entries are all absolute is not
    touched. Returns env."""
    names = [key for key in env if (key.upper() if platform == "win32" else key) == "PATH"]
    for name in names:
        kept = absolute_path(env[name], platform)
        if not kept:
            del env[name]
        elif kept != env[name]:
            env[name] = kept
    if platform == "win32" and not names:
        env["PATH"] = _system_folder()
    return env


# --- the file a bare program name starts ----------------------------------------------------------

_windows_folders: list[str] | None = None


def _windows_system_folders() -> list[str]:
    """System32, the 16-bit System folder and the Windows folder: what CreateProcess searches before PATH,
    in its order (read once)."""
    global _windows_folders
    if _windows_folders is None:
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        read = []
        for function in (kernel32.GetSystemDirectoryW, kernel32.GetWindowsDirectoryW):
            buffer = ctypes.create_unicode_buffer(32768)
            length = function(buffer, len(buffer))
            read.append(buffer.value if 0 < length < len(buffer) else "")
        system, windows = read
        _windows_folders = [system, windows and os.path.join(windows, "System"), windows]
    return _windows_folders


def _is_executable_file(file: str) -> bool:
    """Whether file is a regular file this process may execute (macOS and Linux)."""
    import stat

    try:
        mode = os.stat(file).st_mode
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(mode) and os.access(file, os.X_OK)


def program_file(
    name: str,
    path: str | None,
    *,
    platform: str = sys.platform,
    system_folders: Iterable[str] | None = None,
    is_program: Callable[[str], bool] | None = None,
) -> str | None:
    """The file a start of the bare program name runs, looked for in absolute folders only; None when none
    holds it. path is the PATH value the system's own search reads, None when PATH is unset.

    On Windows the folders CreateProcess searches before PATH (System32, the 16-bit System folder, the
    Windows folder; system_folders stands in for them), then the absolute entries of path, each for exactly
    name + ".exe", as CreateProcess looks (never PATHEXT); an entry in quotes, which CreateProcess does not
    read without them, is no folder here. Unlike CreateProcess, the folder of the running python.exe is not
    searched. Elsewhere the absolute entries of path (of subprocess's own default, /bin:/usr/bin, when it
    is unset) for the first executable regular file named name, as subprocess passes over a file it cannot
    execute. is_program stands in for the file check."""
    if platform == "win32":
        import ntpath

        folders = [*(_windows_system_folders() if system_folders is None else system_folders)]
        folders += (path or "").split(";")
        candidates = [
            ntpath.join(folder, name + ".exe")
            for folder in folders
            if _is_absolute_entry(folder, platform)
        ]
        check = is_program or os.path.isfile
    else:
        import posixpath

        folders = (posixpath.defpath if path is None else path).split(":")
        candidates = [
            posixpath.join(folder, name)
            for folder in folders
            if _is_absolute_entry(folder, platform)
        ]
        check = is_program or _is_executable_file
    return next((candidate for candidate in candidates if check(candidate)), None)


def _missing_program(name: str) -> OSError:
    """What subprocess raises for a program no folder it searches holds: on Windows CreateProcess's
    ERROR_FILE_NOT_FOUND, worded as Python words it (the system's message, its closing dot cut), elsewhere
    ENOENT with the name."""
    if sys.platform == "win32":
        import ctypes

        message = ctypes.FormatError(2)
        while message and (message[-1] <= " " or message[-1] == "."):
            message = message[:-1]
        return OSError(0, message, None, 2, None)
    import errno

    return FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), name)


def executable_for(name: str, env: Mapping[str, str] | None = None) -> str | None:
    """The executable to give subprocess when it starts the program name with env (its env argument):
    None for a name with a folder, which starts as it is; otherwise the file program_file finds with the
    PATH the system's own search reads: this process's on Windows (CreateProcess reads the parent's), env's
    elsewhere (this process's when env is None), as subprocess reads it. Started by that full name, the
    program keeps name as its first word. Raises what starting the bare name raises when no absolute folder
    holds the program, so a reply built from the error stays the same."""
    if os.path.dirname(name):
        return None
    source = os.environ if sys.platform == "win32" or env is None else env
    found = program_file(name, source.get("PATH"))
    if found is None:
        raise _missing_program(name)
    return found
