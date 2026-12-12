"""Feature: the command line judges a dash-leading git word that holds a separator as a path.

git blame reads the work-tree copy of a path operand that HEAD's tree holds, and the system follows
a link in a leading folder of it, so 'git blame -- -d/secret.txt' printed a file outside the folder
through a folder -d that is a link (weakness A by a fourth route, older than the git isolation).
The command line never judged a git word that starts with '-'. Now such a word that holds a
separator ('/', and on Windows '\\') is judged as a whole relative path for every git subcommand,
exactly as the Workbench's verifyCommandPaths judges it: read the Win32 way on Windows, its links
walked, and refused when it leads outside the folder. A dash-leading word without a separator
(an option, or 'git log -- -lnk') is not judged, as before; on Windows the share walk, which walks
every word, refuses one that is a link out of the folder at the folder's edge. A fake stands in for
every process.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
REFUSAL = f"Error: {agent_tools._OUTSIDE}"


def link_folder(link: Path, target: Path) -> None:
    """A link to a folder: a junction on Windows (no privilege needed), a symlink elsewhere."""
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    """A folder whose -d is a link to a folder outside it, and whose -honest is a plain folder."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.txt").write_text("alpha\n", encoding="utf-8")
    (root / "-honest").mkdir()
    (root / "-honest" / "x.txt").write_text("inside\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("OUTSIDE-TOKEN-b2\n", encoding="utf-8")
    link_folder(root / "-d", outside)
    started: list[list[str]] = []

    def fake(args, **options):
        started.append(args)
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(agent_tools, "_run_program", fake)
    return root, started


REFUSED = [
    "git blame -- -d/secret.txt",
    "git blame --end-of-options -- -d/secret.txt",
    "git blame -w -- -d/secret.txt",
    "git blame -p -- -d/secret.txt",
    "git blame -- -d/./secret.txt",
    "git blame HEAD -- -d/secret.txt",
    "git log -p -- -d/secret.txt",
    "git diff -- -d/secret.txt",
    "git show HEAD -- -d/secret.txt",
    "git grep -n OUTSIDE -- -d/secret.txt",
    "git ls-files -- -d/secret.txt",
    "git status -- -d/secret.txt",
    # A word that climbs out of the folder on its text.
    "git blame -- -x/../../outside/secret.txt",
]
WINDOWS_REFUSED = [
    "git blame -- '-d\\secret.txt'",
    "git blame -- '-d\\.\\secret.txt'",
    # One that names nothing that exists is judged too: it starts with "-" and holds a separator.
    "git log -- '-x\\..\\..\\nothere'",
]


@pytest.mark.parametrize("command", REFUSED + (WINDOWS_REFUSED if WINDOWS else []))
def test_given_a_dash_leading_git_word_with_a_separator_that_leads_outside_when_bash_validates_it_then_it_is_refused_unstarted(
    scratch, command
):
    root, started = scratch
    assert agent_tools._tool_bash(str(root), command) == REFUSAL
    assert started == []


ACCEPTED = [
    "git blame -- -honest/x.txt",
    "git log -- -honest/x.txt",
    "git log --since=2020/01/01",
    "git log --format=%h/%s",
    "git log --author=/x/",
    "git log -G/alpha/",
    "git log --grep=a/b/../../c",
    # No separator: an option, or a name git reads as a link and not as what it points at. On
    # Windows the share walk refuses -d, a link out of the folder, at the folder's edge.
    *([] if WINDOWS else ["git log -- -d"]),
    "git blame -w a.txt",
]
# A git word that does not start with "-" is judged as every other word (a slash, "." or "..", or
# something that exists), as in the Workbench: one with backslashes and no slash that names nothing
# that exists is not judged, and git finds nothing there either.
WINDOWS_ACCEPTED = [
    "git log -- 'src\\..\\..\\nothere'",
    "git blame -- 'x\\..\\..\\nothere'",
]


@pytest.mark.skipif(not WINDOWS, reason="a backslash is a separator only on Windows")
@pytest.mark.parametrize("command", WINDOWS_ACCEPTED)
def test_given_a_git_word_without_a_leading_dash_with_backslashes_naming_nothing_when_bash_validates_it_then_git_starts(
    scratch, command
):
    root, started = scratch
    assert agent_tools._tool_bash(str(root), command) == "ok"
    assert len(started) == 1


@pytest.mark.parametrize("command", ACCEPTED)
def test_given_a_dash_leading_git_word_that_stays_inside_or_holds_no_separator_when_bash_validates_it_then_git_starts(
    scratch, command
):
    root, started = scratch
    assert agent_tools._tool_bash(str(root), command) == "ok"
    assert len(started) == 1


@pytest.mark.skipif(not WINDOWS, reason="only Windows walks every word for a link to a share")
def test_given_a_dash_leading_git_word_without_a_separator_that_names_a_link_out_of_the_folder_when_bash_validates_it_on_windows_then_the_share_walk_refuses_it_at_the_folders_edge_unstarted(
    scratch,
):
    root, started = scratch
    assert agent_tools._tool_bash(str(root), "git log -- -d") == REFUSAL
    assert started == []
