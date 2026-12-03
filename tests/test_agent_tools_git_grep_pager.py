"""Feature: the Bash inspection tool and git grep's pager option.

git grep -O / --open-files-in-pager hands the matching files of the repository to a program of the
caller's choice, so a model steered by the analysed repository could run code with it. These
scenarios ask the validator the Bash tool uses (_validate_bash) for its verdict only: no command it
accepts is ever run here.
"""

from __future__ import annotations

import pytest

from threatlint import agent_tools

HARDENED_GIT = ["git", "--no-pager", "--no-optional-locks", "-c", "core.fsmonitor=false"]

PAGER_SPELLINGS = [
    "git grep -O token",
    "git grep -Osh -l token",
    "git grep -O sh token",
    "git grep -lO token",
    "git grep -nOsh token",
    "git grep --open-files-in-pager token",
    "git grep --open-files-in-pager=sh token",
    "git grep --op token",
    "git grep --open token",
    "git grep --open-files=sh token",
    # Here "--" is the value of -e, so git still reads -Osh as an option.
    "git grep -e -- -Osh token",
]

CONTROLS = [
    "git grep -n needle",
    "git grep -e needle -- src",
    "git grep -n -- -O",
    "git grep -e needle -- -O",
    "git diff -Oorderfile",
]


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("token = 'inside'\n", encoding="utf-8")
    return root


@pytest.mark.parametrize("command", PAGER_SPELLINGS)
def test_given_a_git_grep_pager_spelling_when_validated_then_it_is_accepted_today(repo, command):
    """Defect, pinned as it is today: the pager option is accepted and returned as a runnable argv."""
    argv = agent_tools._validate_bash(str(repo), command)
    assert argv == HARDENED_GIT + command.split()[1:]


@pytest.mark.parametrize("command", CONTROLS)
def test_given_a_command_without_the_pager_option_when_validated_then_it_is_accepted(repo, command):
    argv = agent_tools._validate_bash(str(repo), command)
    hardening = ["--no-ext-diff", "--no-textconv"] if command.split()[1] == "diff" else []
    assert argv == HARDENED_GIT + command.split()[1:2] + hardening + command.split()[2:]
