"""Feature: a word the system cannot hand to a program is refused before any program starts.

On Linux and macOS a program's arguments are bytes, made from each word as the system's file names
are (os.fsencode: UTF-8 with surrogateescape). A word that holds a lone surrogate (the model's JSON
escape "\\ud800") cannot be made so: Python 3.12's Path.exists answers False for it (a ValueError),
so Bash's checks took it for no path, and starting the program then raised UnicodeEncodeError,
which _tool_bash did not catch, so it ended the run. Now Bash's checks refuse such a word with the
outside sentence before any program starts. A surrogate that stands for a byte (\\udc80) is made
into that byte, as before. On Windows a program's command line is UTF-16, which holds a lone
surrogate, and a word that holds one is refused for another reason: the programs do not read it
alike (tests/test_review_tools_program_readings.py). The rows read the Linux and macOS encoding (forced on
Windows: os.fsencode and the lookups of a name raise as there) and start no program: _run_program
is a stand-in that converts every argument as fork_exec does before it would start one.
"""

import os
import subprocess

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"


def _posix_encoded(name) -> bytes:
    return os.fspath(name).encode("utf-8", "surrogateescape")


@pytest.fixture
def posix(tmp_path, monkeypatch):
    """A folder with src/a.txt, the Linux and macOS reading, and the programs that would start."""
    root = tmp_path.resolve() / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.txt").write_text("alpha\n", encoding="ascii")
    if WINDOWS:
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
        monkeypatch.setattr(os, "fsencode", _posix_encoded)
        for name in ("lstat", "stat"):

            def encoded(path, *args, _call=getattr(os, name), **kwargs):
                if isinstance(path, (str, os.PathLike)):
                    _posix_encoded(path)
                return _call(path, *args, **kwargs)

            monkeypatch.setattr(os, name, encoded)
    started: list[list[str]] = []

    def run_program(args, **options):
        for argument in args:
            os.fsencode(argument)
        started.append(args)
        return subprocess.CompletedProcess(args, 0, "RAN", "")

    monkeypatch.setattr(agent_tools, "_run_program", run_program)
    return root, started


@pytest.mark.parametrize(
    "command",
    [
        "cat '\ud800'",
        "wc -l '\udfff'",
        "grep -n x '\ud800'",
        "grep -e '\ud800' src",
        "cat 'src/\udfff'",
        "head -n 1 src/a.txt '\ud800'",
        "git log -- '\ud800'",
    ],
)
def test_given_a_word_with_a_lone_surrogate_when_bash_is_asked_on_linux_and_macos_then_it_is_refused_unstarted_and_nothing_raises(
    posix, command
):
    root, started = posix
    assert agent_tools._execute_tool(str(root), "Bash", {"command": command}) == (
        f"Error: {agent_tools._OUTSIDE}"
    )
    assert started == []


def test_given_a_word_with_a_surrogate_that_stands_for_a_byte_when_bash_is_asked_on_linux_and_macos_then_the_program_starts_with_that_byte(
    posix,
):
    root, started = posix
    assert agent_tools._execute_tool(str(root), "Bash", {"command": "cat '\udc80'"}) == "RAN"
    assert [[os.fsencode(argument) for argument in args] for args in started] == [[b"cat", b"\x80"]]


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("Grep", {"pattern": "\ud800", "path": "."}),
        ("Grep", {"pattern": "x", "path": "\ud800"}),
        ("Read", {"file_path": "\ud800"}),
        ("Glob", {"pattern": "\ud800*"}),
    ],
)
def test_given_a_lone_surrogate_given_to_grep_read_or_glob_on_linux_and_macos_when_the_tool_is_asked_then_it_answers_and_nothing_raises(
    posix, tool, arguments
):
    root, _ = posix
    assert isinstance(agent_tools._execute_tool(str(root), tool, arguments), str)
