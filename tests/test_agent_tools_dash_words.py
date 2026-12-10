"""Feature: the command line's Bash tool on Linux and macOS and a word that starts with a dash.

Every command goes through _validate_bash on the Linux and macOS code path (_WINDOWS is False) with
the reviewed root given as text, on every system: the pathlib class the validator uses is replaced
by a stand-in that answers exists() and resolve() on the text alone, from a made-up tree of files and
links read the way a POSIX kernel reads a path (a link is followed before a ".." after it applies).
Nothing is looked up and no program starts.
"""

from __future__ import annotations

import posixpath
import shlex
from pathlib import PurePosixPath

import pytest

from threatlint import agent_tools

ROOT = "/tl-fake/repo"
# The made-up tree: what exists, and the links (a path mapped to its target, as readlink gives it).
PRESENT = {
    "/",
    "/tl-fake",
    "/tl-fake/outside.txt",
    ROOT,
    ROOT + "/src",
    ROOT + "/src/app.py",
    ROOT + "/-x",
    ROOT + "/-x/app.py",
    ROOT + "/-notes",
    ROOT + "/-n",
}
LINKS = {
    ROOT + "/-lnk": "/tl-fake/outside.txt",
    ROOT + "/lnk": "/tl-fake/outside.txt",
    ROOT + "/-up": "..",
    ROOT + "/-in": "src/app.py",
}
CORPUS = [
    # (command, verdict)
    # A word that starts with "-" is judged as a path by the test every other word gets (after "--"
    # it is an operand the program opens): it holds a slash, or names something that exists, a
    # link included. One without a separator that is a link out of the folder is refused, after
    # "--" or before it, as the same link without the dash is.
    ("cat -- -lnk", "outside"),
    ("ls -- -lnk", "outside"),
    ("find . -newer -lnk", "outside"),
    ("wc -l -- -lnk", "outside"),
    ("grep -rn x -- -lnk", "outside"),
    ("ls -- -up", "outside"),
    ("cat lnk", "outside"),
    ("cat ../outside.txt", "outside"),
    # An option word spelled like such a link is tested as every word is, so it is refused too
    # (an agent writes the option another way, ls -l -n -k); one spelled like a file inside the
    # folder (a file named -n) is a path inside it and runs.
    ("ls -lnk", "outside"),
    ("grep -n x src", "runs"),
    # A dash-leading word that holds a slash is judged whole: one that climbs out is refused.
    ("cat -- -x/../../outside.txt", "outside"),
    ("grep -rn --regexp=../../../etc/passwd tests", "outside"),
    ("grep -rnF -e/../../ src", "outside"),
    # The same search written with the dots in brackets names no climb.
    ("grep -rn '[.][.]/[.][.]/[.][.]/etc/passwd' tests", "runs"),
    # A git word that starts with "-" and holds a slash is judged whole too, for every subcommand:
    # git blame reads the work-tree copy of a path operand through a link in a leading folder.
    ("git blame -- -up/outside.txt", "outside"),
    ("git log -- -x/../../outside.txt", "outside"),
    ("git blame -- -x/app.py", "runs"),
    ("git log --since=2020/01/01", "runs"),
    # Inside the folder, options, and a git word without a slash (a name git reads as a link).
    ("cat -- -in", "runs"),
    ("cat -- -notes", "runs"),
    ("cat -- -x/app.py", "runs"),
    ("cat -- -x/../src/app.py", "runs"),
    ("grep -e../../x src", "runs"),
    ("grep -e/api src", "runs"),
    ("grep --regexp=/api src", "runs"),
    ("cut -d/ -f2 src/app.py", "runs"),
    ("ls -la src", "runs"),
    ("grep -rn -i -e TODO -- src", "runs"),
    ("cat src/app.py", "runs"),
    ("git log -- -lnk", "runs"),
    # Not judged: a value attached to an option, which waits for the per-program option tables
    # (the whole word --file=../outside.txt names root/outside.txt, inside the folder).
    ("grep --file=../outside.txt x src", "runs"),
]


class _TextPath(PurePosixPath):
    """The stand-in for pathlib.Path: exists() and resolve() decided on PRESENT and LINKS."""

    def resolve(self, strict: bool = False) -> _TextPath:
        current = "/"
        pending = list(self.parts[1:]) if self.is_absolute() else list(self.parts)
        hops = 0
        while pending:
            part = pending.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                current = posixpath.dirname(current)
                continue
            candidate = posixpath.join(current, part)
            if candidate in LINKS:
                hops += 1
                assert hops <= agent_tools._WINDOWS_LINK_HOPS, "the stand-in links loop"
                target = PurePosixPath(LINKS[candidate])
                if target.is_absolute():
                    current = "/"
                    pending = list(target.parts[1:]) + pending
                else:
                    pending = list(target.parts) + pending
                continue
            current = candidate
        return type(self)(current)

    def exists(self, *, follow_symlinks: bool = True) -> bool:
        return str(self.resolve()) in PRESENT


@pytest.fixture
def posix_validator(monkeypatch):
    """_validate_bash on the Linux and macOS code path, answered by _TextPath on every system."""
    monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    monkeypatch.setattr(agent_tools, "Path", _TextPath)
    monkeypatch.setattr(agent_tools.subprocess, "run", lambda *a, **k: pytest.fail("started"))

    def verdict(command: str) -> str:
        try:
            agent_tools._validate_bash(ROOT, command)
        except ValueError as error:
            message = str(error)
            if message == agent_tools._OUTSIDE:
                return "outside"
            return "option" if "unsafe inspection option" in message else "denied"
        return "runs"

    return verdict


def test_given_the_corpus_when_counted_then_every_command_is_listed_once():
    assert len({command for command, _ in CORPUS}) == len(CORPUS)
    assert {shlex.split(command)[0] for command, _ in CORPUS} <= agent_tools._BASH_COMMANDS | {
        "git"
    }


@pytest.mark.parametrize(("command", "expected"), CORPUS)
def test_given_a_corpus_command_when_validated_on_the_linux_and_macos_code_path_with_the_root_given_as_text_then_the_verdict_is_as_recorded_on_every_system(
    posix_validator, command, expected
):
    assert posix_validator(command) == expected


def test_given_the_stand_in_tree_when_a_link_is_resolved_then_it_is_followed_before_a_dot_dot_after_it():
    assert str(_TextPath(ROOT + "/-lnk").resolve()) == "/tl-fake/outside.txt"
    assert str(_TextPath(ROOT + "/-up/outside.txt").resolve()) == "/tl-fake/outside.txt"
    assert str(_TextPath(ROOT + "/-in/../x").resolve()) == ROOT + "/src/x"
    assert _TextPath(ROOT + "/-in").exists()
    assert not _TextPath(ROOT + "/nothing").exists()
