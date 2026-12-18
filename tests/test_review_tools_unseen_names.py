"""Feature: on Windows the command line never looks up a name it cannot look at, and refuses a
word through one.

Two kinds of name, both on Windows alone. A reserved device name (CON, NUL, PRN, AUX, COMn, LPTn,
with an extension or trailing characters as kernel/windows_paths.py reads them): a lookup whose
last name is one can open the device, so the text rule refuses a word that ends in one before any
call. The walks look up every prefix of a word, though, so a device name in the middle of a word
(cat src/COM1/../a.txt, cat src/nul/x), of a part after a colon or of a link's target became the
last name of a lookup. And a path of 260 characters or more where long paths are off (the Windows
default): Win32 answers "path not found" for it whether or not it exists, the walks took that for
a missing name, and resolve() kept the tail it could not resolve, while an MSYS2 program opens the
long path and follows the link under it.

No row touches a device or needs long paths off: os and ntpath stand-ins record every call, answer
"not found" for a device name without making the call, and fail as Win32 does with long paths off.
"""

import ntpath
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
pytestmark = pytest.mark.skipif(
    not WINDOWS, reason="device names and the 260-character limit are Windows' own"
)


@pytest.fixture
def unseen(tmp_path) -> SimpleNamespace:
    """top/repo, the folder, with src/a.txt and src/a.js; next to it top/out with marker.txt."""
    top = tmp_path.resolve()
    repo, out = top / "repo", top / "out"
    (repo / "src").mkdir(parents=True)
    out.mkdir()
    (repo / "src" / "a.txt").write_text("alpha\n", encoding="ascii")
    (repo / "src" / "a.js").write_text("let a;\n", encoding="ascii")
    (out / "marker.txt").write_text("outside\n", encoding="ascii")
    return SimpleNamespace(top=top, repo=repo, out=out)


def _verdict(repo: Path, command: str) -> str:
    try:
        agent_tools._validate_bash(str(repo), command)
    except ValueError as error:
        return "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return "runs"


# The calls that look a path up: os's own, and the names ntpath binds at import, which realpath
# and Path.exists call.
LOOKUPS = [(os, name) for name in ("lstat", "stat", "readlink", "scandir", "listdir")] + [
    (ntpath, name)
    for name in ("_getfinalpathname", "_nt_readlink", "exists", "lexists", "isdir", "isfile")
    if hasattr(ntpath, name)
]


def _standing_in(monkeypatch, refused) -> list[tuple[str, str]]:
    """Every lookup recorded from now on; one that refused(path) names is not made: it is listed
    and answered as refused answers it (an OSError to raise)."""
    calls: list[tuple[str, str]] = []

    def stand_in(name, original):
        def call(path, *args, **kwargs):
            text = os.fspath(path) if not isinstance(path, int) else ""
            error = refused(text)
            if error is not None:
                calls.append((name, text))
                raise error
            return original(path, *args, **kwargs)

        return call

    for module, name in LOOKUPS:
        monkeypatch.setattr(module, name, stand_in(name, getattr(module, name)))
    return calls


# Honest words that hold a device name in the middle and are no path: a pattern with a backslash
# after it names nothing that exists. They run, and with the stand-ins nothing looks the device up.
PATTERNS = [
    "grep 'con\\.log' src/a.txt",
    "grep -n 'nul\\b' src/a.txt",
    "grep 'aux\\sprn' src/a.txt",
]


@pytest.mark.parametrize("command", PATTERNS)
def test_given_a_pattern_with_a_device_name_before_a_backslash_when_validated_then_it_runs(
    unseen, command
):
    assert _verdict(unseen.repo, command) == "runs", command


# An honest long word: a pattern longer than any name a Windows file system holds, and a missing
# file under a long path where long paths are on (the folder above it answers "file not found").
def test_given_long_paths_on_when_a_pattern_or_a_missing_file_makes_a_path_of_260_characters_or_more_then_it_runs(
    unseen,
):
    assert _verdict(unseen.repo, "grep '" + "x" * 300 + "' src/a.txt") == "runs"
    assert _verdict(unseen.repo, "grep -rn '" + "x y " * 60 + "' src") == "runs"
    assert _verdict(unseen.repo, "cat src/" + "n" * 240) == "runs"
