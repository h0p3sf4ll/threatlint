"""Feature: the command line Bash tool's checks and a link whose target names the folder through
another spelling of the root.

The tool receives the root as text (cli._review_root, or a test), and its checks compare paths with
the root they use, its resolve(). A link in the folder can name the folder by an absolute target
spelled another way: through a link above the root that the root was opened through (macOS's /var
and /tmp, a junction, an 8.3 name). The rows build their folders in the test's own temporary
folder (a junction on Windows, a symbolic link elsewhere, and in the POSIX reading forced on Windows
where one can be made) and start no program: only _validate_bash runs.
"""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
READINGS = ["native", "posix"] if WINDOWS else ["native"]


@pytest.fixture(params=READINGS)
def reading(request, monkeypatch) -> str:
    """The system's own reading, and on Windows also the POSIX one forced."""
    if request.param == "posix":
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    return request.param


def _link(at: Path, target: Path, reading: str) -> None:
    """The link at to the folder target, named by its absolute path: a junction on Windows in its
    own reading (no privilege needed), otherwise a symbolic link. Only on Windows, where a symbolic
    link needs a privilege, is a row skipped when none can be made."""
    if WINDOWS and reading == "native":
        import _winapi

        _winapi.CreateJunction(str(target), str(at))
        return
    try:
        os.symlink(str(target), at, target_is_directory=True)
    except OSError as error:
        if not WINDOWS:
            raise
        pytest.skip(f"no symbolic link can be made here ({error.__class__.__name__})")


@pytest.fixture
def spelled(tmp_path, reading) -> SimpleNamespace:
    """top/real/repo, the folder, with src/a.txt, and top/alias, a link to top/real, so the folder
    can be given as top/alias/repo; top/real/repox/src/a.txt (a folder whose name starts with the
    folder's), top/outside/dir/a.txt, and top/other, a link to top/outside."""
    top = tmp_path.resolve()
    real = top / "real" / "repo"
    for folder in (real / "src", top / "real" / "repox" / "src", top / "outside" / "dir"):
        folder.mkdir(parents=True)
        (folder / "a.txt").write_text("alpha\n", encoding="ascii")
    _link(top / "alias", top / "real", reading)
    _link(top / "other", top / "outside", reading)
    return SimpleNamespace(top=top, real=real, given=top / "alias" / "repo")


def _verdict(root: Path, command: str) -> str:
    try:
        agent_tools._validate_bash(str(root), command)
    except ValueError as error:
        return "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return "runs"


THROUGH_IN = ["cat in/a.txt", "git show HEAD:in/a.txt", "grep alpha in/a.txt"]


def test_given_a_root_given_through_a_link_above_it_when_a_link_in_it_names_its_src_folder_through_that_spelling_then_words_through_the_link_run(
    spelled, reading
):
    _link(spelled.real / "in", spelled.given / "src", reading)
    for command in THROUGH_IN:
        assert _verdict(spelled.given, command) == "runs", command


@pytest.mark.parametrize("given", [False, True], ids=["real-root", "given-root"])
def test_given_a_link_in_the_folder_that_names_its_src_folder_through_the_root_the_checks_use_when_words_through_it_are_validated_then_they_run(
    spelled, reading, given
):
    _link(spelled.real / "in", spelled.real / "src", reading)
    for command in THROUGH_IN:
        assert _verdict(spelled.given if given else spelled.real, command) == "runs", command


@pytest.mark.parametrize(
    "target",
    [
        # The spelling followed by more of a name, no separator.
        ("alias", "repox", "src"),
        # A target through a link to another folder.
        ("other", "dir"),
    ],
    ids=["spelling-then-more-of-a-name", "through-another-folder"],
)
def test_given_a_root_given_through_a_link_above_it_when_a_link_in_it_names_a_lookalike_of_a_spelling_then_words_through_it_get_the_outside_refusal(
    spelled, reading, target
):
    _link(spelled.real / "in", spelled.top.joinpath(*target), reading)
    for root in (spelled.given, spelled.real):
        for command in THROUGH_IN:
            assert _verdict(root, command) == "outside", (root, command)
