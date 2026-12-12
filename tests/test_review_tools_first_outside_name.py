"""Feature: on Windows the command line Bash tool's checks walk a word that leaves the folder on its
own text no further than its first name outside the folder.

A word that leaves the folder on its own text ('src\\..\\..\\out\\X\\zz', '\\Program Files\\Foo')
was walked by the share walk (_windows_link_reaches_share) from its drive's root, each name looked
up and counted against the command's budget, and its existence was asked of the whole path; so the
count, and near the bound the verdict, told whether X, beyond the folder, was missing, a file, a
folder or a link, and how long a link's target was (security4's three shapes). Now such a word is
walked on its text to its first name outside the folder (the first that is neither the root, nor a
folder above it on its own path, nor inside it), each step counted, and no further. One without '/'
is a path when that name exists, which one lstat (following no link) asks; a path is refused on its
text with the outside sentence. The rows make their folders in the test's own temporary folder
(junctions, and a symbolic link where one can be made) and start no program: only _validate_bash
runs.
"""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
pytestmark = pytest.mark.skipif(
    not WINDOWS, reason="the system reads a word's '..' on its text only on Windows"
)


def _junction(at: Path, target: Path) -> None:
    import _winapi

    _winapi.CreateJunction(str(target), str(at))


def _judged(monkeypatch, root: Path, command: str, lifted: bool = False) -> tuple[str, float]:
    """The verdict on command (runs, outside, or another refusal's text) and its budget's count,
    with the bound lifted when lifted."""
    budgets: list = []

    class Kept(agent_tools._PathBudget):
        def __init__(self) -> None:
            super().__init__()
            budgets.append(self)

    with monkeypatch.context() as patched:
        patched.setattr(agent_tools, "_PathBudget", Kept)
        if lifted:
            patched.setattr(agent_tools, "_PATH_LOOKUP_LIMIT", 10**9)
        try:
            agent_tools._validate_bash(str(root), command)
            verdict = "runs"
        except ValueError as error:
            verdict = "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return verdict, round(budgets[-1].used, 6)


@pytest.fixture
def aliased(tmp_path) -> SimpleNamespace:
    """top/real/repo, the folder, with src/a.txt, and top/alias, a junction to top/real."""
    top = tmp_path.resolve()
    real = top / "real" / "repo"
    (real / "src").mkdir(parents=True)
    (real / "src" / "a.txt").write_text("alpha\n", encoding="ascii")
    _junction(top / "alias", top / "real")
    return SimpleNamespace(top=top, real=real, given=top / "alias" / "repo")


def test_given_the_root_given_through_a_junction_above_it_when_a_word_names_a_file_in_it_through_the_roots_realpath_then_it_runs(
    aliased, monkeypatch
):
    # The word leaves the root as given on its text and comes back through the root's realpath, a
    # spelling of the root: the walk meets no name outside the folder.
    for command in [
        "cat '..\\..\\real\\repo\\src\\a.txt'",
        "cat ../../real/repo/src/a.txt",
        "grep alpha '..\\..\\real\\repo\\src\\a.txt'",
    ]:
        assert _judged(monkeypatch, aliased.given, command)[0] == "runs", command
