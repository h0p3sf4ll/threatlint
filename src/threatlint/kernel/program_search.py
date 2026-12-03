"""Start programs from PATH only: never from the current folder on Windows.

On Windows, a program started by its bare name ("git", "grep") is looked for in the Python process's own current
folder before PATH, so running Threatlint from inside a reviewed repository that holds git.exe would run that file
with the user's rights. NoDefaultCurrentDirectoryInExePath makes CreateProcess search PATH only.

threatlint/__init__.py sets the variable at the package's first import, and every standalone script under
.github/scripts, src/threatlint/data/scripts and scripts sets it in the same three lines (tests/test_program_search.py
holds the list). macOS and Linux never search the current folder unasked and are left as they are. An environment
written from an allow-list for a child loses the variable, so the child's own children would search their current
folder again: build it through with_program_search.
"""

from __future__ import annotations

import sys

VARIABLE = "NoDefaultCurrentDirectoryInExePath"


def with_program_search(env: dict[str, str], platform: str = sys.platform) -> dict[str, str]:
    """env for a child: on Windows a copy that holds the variable when env lacks it (in any case); else env."""
    if platform != "win32" or any(name.upper() == VARIABLE.upper() for name in env):
        return env
    return {**env, VARIABLE: "1"}
