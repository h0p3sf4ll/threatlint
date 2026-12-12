"""Feature: the command line's tools when Python raises where a file-system lookup fails.

Python 3.12's Path.exists re-raises every error but ENOENT, ENOTDIR, EBADF and ELOOP (and on Windows
the winerrors 21, 123 and 1921): a name too long (ENAMETOOLONG) and a folder that cannot be read
(PermissionError) end the call where 3.13's answers False. The Bash tool's existence check
(_exists in src/threatlint/agent_tools.py) reads such an error as "exists", so the word is judged as
a path, never taken as missing. These scenarios ask the validator for its verdict only (no program
starts), in a scratch folder in the test's own temporary folder, with Path.exists made to raise as
3.12's does for the paths in that folder. On Windows the POSIX reading is forced too
(agent_tools._WINDOWS False), as tests/test_review_tools_link_walk.py forces it.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
READINGS = ["native", "posix"] if WINDOWS else ["native"]
# A word of 256 characters: one more than the longest name Linux and macOS take.
LONG_NAME = "x" * 256
# A grep pattern of 300 characters without '/': the existence check asks for it as a name.
LONG_PATTERN = "ab" * 150


@pytest.fixture(params=READINGS)
def reading(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """The system's own reading, and on Windows also the POSIX one forced."""
    if request.param == "posix":
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    return request.param


@pytest.fixture
def folder(tmp_path: Path) -> SimpleNamespace:
    """top/repo (the root) with src/a.txt, and top/outside with secret.txt."""
    top = tmp_path / "top"
    (top / "repo" / "src").mkdir(parents=True)
    (top / "repo" / "src" / "a.txt").write_text("alpha one\n", encoding="utf-8")
    (top / "outside").mkdir()
    (top / "outside" / "secret.txt").write_text("outside-secret\n", encoding="utf-8")
    return SimpleNamespace(top=top, repo=str(top / "repo"))


def _link_outside(folder: SimpleNamespace) -> None:
    """repo/lnk, a link to the folder outside (a junction on Windows, which needs no privilege)."""
    link = folder.top / "repo" / "lnk"
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(folder.top / "outside"), str(link))
    else:
        link.symlink_to(folder.top / "outside", target_is_directory=True)


def _exists_raises(monkeypatch: pytest.MonkeyPatch, folder: SimpleNamespace, error: OSError):
    """Path.exists raises error for every path in the test's folder, as Python 3.12's does for an
    error it does not ignore; for any other path it answers as before."""
    original = Path.exists
    top = str(folder.top)

    def exists(self, *args, **kwargs):
        if str(self).startswith(top):
            raise error
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "exists", exists)


def _verdict(root: str, command: str) -> str:
    """runs, or the refusal: outside (the sentence a path outside the folder gets) or the
    message."""
    try:
        agent_tools._validate_bash(root, command)
    except ValueError as error:
        return "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return "runs"


def test_given_a_word_of_256_characters_and_a_grep_pattern_of_300_whose_existence_check_raises_a_name_too_long_as_python_3_12_does_when_validated_then_each_is_judged_as_a_path_inside_the_folder_and_runs(
    folder: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, reading: str
):
    _exists_raises(monkeypatch, folder, OSError(errno.ENAMETOOLONG, "File name too long"))
    for command in (f"cat {LONG_NAME}", f"grep {LONG_PATTERN} src/a.txt"):
        assert _verdict(folder.repo, command) == "runs", command[:20]


def test_given_a_link_in_the_folder_to_a_folder_outside_whose_existence_check_raises_permission_error_as_python_3_12_does_when_validated_then_the_outside_refusal_answers_as_when_the_check_answers(
    folder: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, reading: str
):
    _link_outside(folder)
    assert _verdict(folder.repo, "cat lnk") == "outside"
    _exists_raises(monkeypatch, folder, PermissionError(errno.EACCES, "Permission denied"))
    assert _verdict(folder.repo, "cat lnk") == "outside"
