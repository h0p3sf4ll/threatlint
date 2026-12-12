"""Feature: the command line Bash tool's path checks and links in the folder.

resolve() and exists() follow a link to its target, so every name of the target is a name looked
up. The rows plant links in the test's own temporary folder (a junction on Windows, where a
symbolic link needs a privilege), start no program (only _validate_bash runs), and judge the work
of the file-system calls the checks make from what they planted, never from the budget's own
count. On Windows the POSIX reading is forced too (agent_tools._WINDOWS False), with symbolic
links, and skipped where none can be made.
"""

import os
from pathlib import Path

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
# The bound, as docs/development.md gives it.
LIMIT = 4096
READINGS = ["native", "posix"] if WINDOWS else ["native"]


@pytest.fixture
def repo(tmp_path) -> Path:
    """A folder with src/a.txt, as resolve() writes it."""
    folder = tmp_path.resolve() / "repo"
    (folder / "src").mkdir(parents=True)
    (folder / "src" / "a.txt").write_text("a\n", encoding="ascii")
    return folder


@pytest.fixture(params=READINGS)
def reading(request, monkeypatch) -> str:
    """The system's own reading, and on Windows also the POSIX one forced."""
    if request.param == "posix":
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    return request.param


def _plant(repo: Path, target: str, at: str, reading: str) -> None:
    """The link repo/at to repo/target: a junction on Windows in its own reading (no privilege
    needed), otherwise a symbolic link that names the target relative to the folder, so the walk
    follows exactly the target's own names."""
    if WINDOWS and reading == "native":
        import _winapi

        _winapi.CreateJunction(str(repo / target), str(repo / at))
        return
    try:
        os.symlink(target, repo / at, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"no symbolic link can be made here ({error.__class__.__name__})")


def _names(path) -> int:
    """The names of a path, its root's excepted."""
    return len([name for name in os.path.abspath(path).split(os.sep) if name])


def _judged(monkeypatch, root: Path, command: str, link: str = "", walked: int = 0) -> tuple:
    """The verdict on command (runs, or outside for the outside refusal) and the work of the
    file-system calls its checks make, in names looked up, as the test computes it from what it
    planted: one for each os.lstat and os.readlink; for each os.stat one, and for a path through
    the link `link` the `walked` names of its target, which the system follows; for each
    os.path.realpath (resolve()) whose own calls are not seen (ntpath asks the system) every name
    of its path and, through the link, the `walked` names of the target."""
    work = 0

    def through(path) -> bool:
        full = os.path.abspath(path)
        return bool(link) and (full == link or full.startswith(link + os.sep))

    def recorded(original, cost):
        def call(path, *args, **kwargs):
            nonlocal work
            work += cost(path)
            return original(path, *args, **kwargs)

        return call

    seen_inside = os.path.__name__ == "posixpath"
    with monkeypatch.context() as patched:
        patched.setattr(os, "lstat", recorded(os.lstat, lambda path: 1))
        patched.setattr(os, "readlink", recorded(os.readlink, lambda path: 1))
        patched.setattr(os, "stat", recorded(os.stat, lambda path: 1 + walked * through(path)))
        patched.setattr(
            os.path,
            "realpath",
            recorded(
                os.path.realpath,
                lambda path: 0 if seen_inside else _names(path) + walked * through(path),
            ),
        )
        try:
            agent_tools._validate_bash(str(root), command)
            verdict = "runs"
        except ValueError as error:
            verdict = "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return verdict, work


def test_given_a_link_in_the_folder_to_a_folder_in_it_when_a_word_through_it_is_validated_then_it_runs_as_before(
    repo, reading, monkeypatch
):
    _plant(repo, "src", "docs", reading)
    verdict, work = _judged(monkeypatch, repo, "cat docs/a.txt", link=str(repo / "docs"), walked=1)
    assert verdict == "runs"
    assert work < LIMIT / 4, work
