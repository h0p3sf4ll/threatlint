"""The Windows text rules both review-tool modules share: a share, namespace or device word, and a
drive-relative word, decided on the text alone and before any file-system call.

src/threatlint/agent_tools.py (the Bash, Read, Grep and Glob tools) and src/threatlint/git_shadow.py
(the builder of the tool's own git directory) both import them from here, so neither imports the
other. The Workbench's web/lib/windows-paths.cjs holds the same rules.
"""

from __future__ import annotations

import re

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


def _windows_refused(word: str) -> bool:
    """Whether a word names a share, a namespace or a device on its text (see _windows_reading)."""
    if _WINDOWS_REFUSED_START.match(word):
        return True
    return _names_windows_device(
        re.split(r"[\\/]", word[2:] if _WINDOWS_DRIVE.match(word) else word)
    )


def _windows_drive_relative(word: str) -> bool:
    """Whether a word names a drive with no separator after the colon (Q:x, Q:.., Q:): a Win32
    program reads it from its working folder on that drive, which the checks can only assume, and
    an MSYS2 program reads it another way again (it finds nothing where Win32 finds a file). The
    Workbench's windowsDriveRelative is the same."""
    return bool(re.match(r"[A-Za-z]:(?![\\/])", word))
