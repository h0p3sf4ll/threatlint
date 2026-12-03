"""Start programs from PATH only: never from the current folder on Windows.

On Windows, a program started by its bare name ("git", "grep") is looked for in the Python process's own current
folder before PATH, so running Threatlint from inside a reviewed repository that holds git.exe would run that file
with the user's rights. NoDefaultCurrentDirectoryInExePath makes CreateProcess search PATH only.

threatlint/__init__.py sets the variable at the package's first import, and every standalone script under
.github/scripts, src/threatlint/data/scripts and scripts sets it in the same three lines (tests/test_program_search.py
holds the list). macOS and Linux never search the current folder unasked and are left as they are. An environment
written from an allow-list for a child loses the variable, so the child's own children would search their current
folder again: build it through with_program_search.

shutil.which honours the variable from Python 3.12, but an empty PATH entry (a trailing ";") still answers with a
file in the current folder, and before 3.12 it always looked there first. Every product lookup of a program goes
through find_program(name, shutil.which), which never answers with a file in the current folder unless PATH itself
names that folder; tests/test_program_search.py fails on a direct shutil.which call in the package.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable

VARIABLE = "NoDefaultCurrentDirectoryInExePath"


def _in_current_folder(found: str) -> bool:
    path = os.path.abspath(found)
    return os.path.isfile(path) and os.path.normcase(os.path.dirname(path)) == os.path.normcase(
        os.getcwd()
    )


def find_program(
    name: str, which: Callable[[str], str | None], *, platform: str = sys.platform
) -> str | None:
    """What `which` (shutil.which, or a caller's stand-in) finds for the bare program name, except on Windows a
    file in the current folder: then PATH is searched entry by entry, skipping empty entries, so the current
    folder counts only when PATH names it. None when nothing is found."""
    found = which(name)
    if (
        found is None
        or platform != "win32"
        or os.path.dirname(name)
        or not _in_current_folder(found)
    ):
        return found
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry:
            candidate = which(os.path.join(entry, name))
            if candidate:
                return candidate
    return None


def with_program_search(env: dict[str, str], platform: str = sys.platform) -> dict[str, str]:
    """env for a child: on Windows a copy that holds the variable when env lacks it (in any case); else env."""
    if platform != "win32" or any(name.upper() == VARIABLE.upper() for name in env):
        return env
    return {**env, VARIABLE: "1"}
