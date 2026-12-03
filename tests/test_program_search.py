"""Feature: a program that a reviewed repository brings with it is never started by its bare name.

On Windows, CreateProcess (Python's subprocess) looks for a program named without a folder ("git") in the Python
process's own current folder before PATH, so running the command line from inside a repository that holds its own
git.exe would run that file with the user's rights. shutil.which can likewise answer with a file in the current
folder. macOS and Linux search the current folder only when PATH names it.

The observable is "it started" against "not found": a copy of hostname.exe under a made-up name
(tl-probe-<random>.exe, on no PATH) in the test's own temporary folder. A real program's name is never planted.
Each child starts with the variable that switches the search off (NoDefaultCurrentDirectoryInExePath) removed,
because a shell such as Git Bash exports it.
"""

import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

VARIABLE = "NoDefaultCurrentDirectoryInExePath"
WINDOWS_ONLY = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows only: macOS and Linux never search the current folder for a bare program name",
)


@pytest.fixture
def planted(tmp_path):
    """(folder, name): a copy of hostname.exe named tl-probe-<random>.exe, removed after the test."""
    name = f"tl-probe-{secrets.token_hex(4)}"
    program = tmp_path / f"{name}.exe"
    shutil.copyfile(Path(os.environ["SYSTEMROOT"], "System32", "hostname.exe"), program)
    yield tmp_path, name
    program.unlink(missing_ok=True)


def _without_variable():
    return {key: value for key, value in os.environ.items() if key.upper() != VARIABLE.upper()}


def _start_by_bare_name(folder, name, preamble=""):
    """What an isolated Python child, whose own current folder is `folder`, saw when it started `name`."""
    code = (
        preamble
        + "import subprocess\n"
        + "try:\n"
        + f"    subprocess.run([{name!r}], capture_output=True, check=False)\n"
        + "    print('started')\n"
        + "except FileNotFoundError:\n"
        + "    print('not found')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=folder,
        env=_without_variable(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip().splitlines()[-1]


@WINDOWS_ONLY
def test_given_a_program_only_in_the_process_folder_when_python_starts_its_bare_name_then_it_starts(
    planted,
):
    """Defect, pinned as it is today."""
    folder, name = planted
    assert _start_by_bare_name(folder, name) == "started"


@WINDOWS_ONLY
def test_given_an_empty_path_entry_when_shutil_which_looks_up_a_bare_name_then_it_answers_the_current_folder(
    planted, monkeypatch
):
    """Defect, pinned as it is today: the variable alone does not stop an empty PATH entry (a trailing ";")."""
    folder, name = planted
    monkeypatch.chdir(folder)
    monkeypatch.setenv(VARIABLE, "1")
    monkeypatch.setenv("PATH", os.environ["PATH"] + os.pathsep)
    found = shutil.which(name)
    assert found is not None
    assert Path(found).resolve().parent == folder.resolve()
