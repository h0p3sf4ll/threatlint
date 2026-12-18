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
import sys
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


# What resolve() raises where it cannot follow the links: Python 3.12's for a link loop or a chain of
# more than 40 links (ELOOP; on Windows also ERROR_CANT_RESOLVE_FILENAME), and for a chain of about
# 1,000 links, which its recursive realpath walks one call deep a link; and an OSError, which
# realpath raises on Windows for a winerror it does not expect.
RESOLVE_ERRORS = [
    RuntimeError("Symlink loop from 'loop'"),
    RecursionError("maximum recursion depth exceeded"),
    OSError(errno.EIO, "Input/output error"),
]


def _resolve_raises(monkeypatch: pytest.MonkeyPatch, error: BaseException) -> None:
    """Path.resolve raises error for a path whose last name is loop; for any other path it answers
    as before."""
    original = Path.resolve

    def resolve(self, *args, **kwargs):
        if self.name == "loop":
            raise error
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)


@pytest.mark.parametrize("error", RESOLVE_ERRORS, ids=["RuntimeError", "RecursionError", "OSError"])
def test_given_a_file_whose_resolve_raises_as_python_does_where_it_cannot_follow_the_links_when_read_grep_glob_and_bash_ask_for_it_then_the_outside_refusal_answers_glob_leaves_the_match_out_and_no_exception_escapes(
    folder: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, reading: str, error: BaseException
):
    (folder.top / "repo" / "loop").write_text("loop-text\n", encoding="utf-8")
    _resolve_raises(monkeypatch, error)
    refusal = f"Error: {agent_tools._OUTSIDE}"
    asked = {
        "Read": {"file_path": "loop"},
        "Grep": {"pattern": "loop", "path": "loop"},
        "Glob": {"pattern": "loop"},
    }
    for name, args in asked.items():
        assert agent_tools._execute_tool(folder.repo, name, args) == refusal, name
    assert agent_tools._execute_tool(folder.repo, "Glob", {"pattern": "*"}) == "src"
    assert _verdict(folder.repo, "cat loop") == "outside"


@pytest.mark.skipif(
    WINDOWS,
    reason="Windows makes a symbolic link only with a privilege, and there the share walk refuses "
    "a link loop (more than 32 links) before resolve() is asked; the stand-in rows above run here",
)
def test_given_a_link_to_itself_in_the_folder_when_read_grep_and_glob_ask_for_it_then_no_exception_escapes_and_on_python_3_12_the_outside_refusal_answers_and_glob_leaves_it_out(
    folder: SimpleNamespace,
):
    (folder.top / "repo" / "loop").symlink_to("loop")
    read = agent_tools._execute_tool(folder.repo, "Read", {"file_path": "loop"})
    grep = agent_tools._execute_tool(folder.repo, "Grep", {"pattern": "alpha", "path": "loop"})
    glob = agent_tools._execute_tool(folder.repo, "Glob", {"pattern": "*"})
    if sys.version_info < (3, 13):
        # 3.12's resolve() raises RuntimeError for the loop.
        assert read == grep == f"Error: {agent_tools._OUTSIDE}"
        assert glob == "src"
    else:
        # 3.13's resolve() gives the link's own path, inside the folder; opening it fails (ELOOP).
        assert read.startswith("Error: "), read
        assert "alpha" not in grep, grep
        assert glob.splitlines() == ["loop", "src"], glob


def test_given_a_folder_chain_so_deep_that_globs_walk_of_two_stars_raises_recursion_error_when_glob_lists_it_then_the_outside_refusal_answers_and_no_exception_escapes(
    folder: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
):
    # glob's walk of "**" recurses once a folder: a chain of 1,100 folders raised RecursionError
    # (measured with Python 3.13 on Windows); a stand-in raises it here.
    def deep(*args, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(agent_tools._glob_module, "glob", deep)
    answer = agent_tools._execute_tool(folder.repo, "Glob", {"pattern": "**"})
    assert answer == f"Error: {agent_tools._OUTSIDE}"
