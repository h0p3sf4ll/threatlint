"""Feature: the files git blame opens are judged like path operands by the command line's Bash tool.

git blame opens the file --contents, --ignore-revs-file and -S name and prints what it holds (as the
work-tree version, or a line it cannot read as an object name or graft). The command line judges
that value for containment exactly as it judges a path operand, whether it is attached with '=',
attached to -S, or given as the next word, as the Workbench's verifyCommandPaths already does for
every attached value. Nothing else about attached values changes: a search value such as
git log --author=/x/ still runs. A fake stands in for every process.
"""

from __future__ import annotations

import os
import subprocess

import pytest

from threatlint import agent_tools


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.txt").write_text("alpha\n", encoding="utf-8")
    (root / "revs.txt").write_text("\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    started: list[list[str]] = []

    def fake(args, **options):
        started.append(args)
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(agent_tools, "_run_program", fake)
    return root, str(outside).replace("\\", "/"), started


REFUSED = [
    "git blame --contents={outside} a.txt",
    "git blame --contents {outside} a.txt",
    "git blame --con={outside} a.txt",
    "git blame --cont {outside} a.txt",
    "git blame --ignore-revs-file={outside} a.txt",
    "git blame --ignore-revs-file {outside} a.txt",
    "git blame --ignore-revs={outside} a.txt",
    "git blame -S{outside} a.txt",
    "git blame -S {outside} a.txt",
    "git blame -wS{outside} a.txt",
    "git blame -wS {outside} a.txt",
    "git blame --contents=../outside.txt a.txt",
    "git blame -S../outside.txt a.txt",
    # A revision option takes the next word as its value, and that word may be '--': git keeps
    # reading options after it, so a file option there is still an option.
    *(
        f"git blame {taker} -- {option}{{outside}} a.txt"
        for taker in ("--author", "--since", "--committer", "--grep")
        for option in ("--contents=", "--ignore-revs-file=", "-S")
    ),
    "git blame --author -- --contents {outside} a.txt",
    "git blame a.txt -- --contents={outside}",
    # The same revision option takes a file option's own name as its value, so the word after
    # that name is still read as an option by git and must not be taken as the file value.
    "git blame --author -S --contents={outside} a.txt",
    "git blame --author --contents --contents={outside} a.txt",
    "git blame --since --ignore-revs-file -S{outside} a.txt",
    "git blame --grep -S --ignore-revs-file={outside} a.txt",
]


@pytest.mark.parametrize("command", REFUSED)
def test_given_a_blame_file_value_outside_the_folder_when_bash_validates_it_then_it_is_refused_unstarted(
    scratch, command
):
    root, outside, started = scratch
    reply = agent_tools._tool_bash(str(root), command.replace("{outside}", outside))
    assert reply == f"Error: {agent_tools._OUTSIDE}"
    assert started == []


ACCEPTED = [
    "git blame --contents=a.txt a.txt",
    "git blame --contents a.txt a.txt",
    "git blame --ignore-revs-file=revs.txt a.txt",
    "git blame -Srevs.txt a.txt",
    "git blame -S revs.txt a.txt",
    "git blame -w -M a.txt",
    "git blame --ignore-rev=HEAD a.txt",
    # A search value is not a file: it still runs, as before.
    "git log --author=/x/",
    "git log --grep=/x/",
]


@pytest.mark.parametrize("command", ACCEPTED)
def test_given_a_value_inside_the_folder_or_not_a_file_when_bash_validates_it_then_git_starts(
    scratch, command
):
    root, _outside, started = scratch
    assert agent_tools._tool_bash(str(root), command) == "ok"
    assert len(started) == 1


@pytest.mark.skipif(os.name == "nt", reason="a symbolic link needs a privilege on Windows")
def test_given_a_blame_file_value_through_a_link_leading_outside_when_bash_validates_it_then_it_is_refused(
    scratch, tmp_path
):
    root, _outside, started = scratch
    (root / "-lnk").symlink_to(tmp_path / "outside.txt")
    reply = agent_tools._tool_bash(str(root), "git blame --contents -lnk a.txt")
    assert reply == f"Error: {agent_tools._OUTSIDE}"
    assert started == []
