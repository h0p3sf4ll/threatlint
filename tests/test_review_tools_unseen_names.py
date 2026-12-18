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
import re
import stat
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
    """top/repo, the folder, with src/a.txt, src/a.js and the empty folder a; next to it top/out
    with marker.txt."""
    top = tmp_path.resolve()
    repo, out = top / "repo", top / "out"
    (repo / "src").mkdir(parents=True)
    (repo / "a").mkdir()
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


DEVICE = re.compile(r"(?:CON|NUL|PRN|AUX|COM[0-9]|LPT[0-9])(?:\.[^\\/]*)?[ .]*", re.IGNORECASE)


def _through_a_device(text: str):
    """The answer of the stand-ins for a path that holds a device name: never looked up, not found."""
    if any(DEVICE.fullmatch(name) for name in re.split(r"[\\/]", text)):
        return OSError(2, "a device name, not looked up", text, 3)
    return None


def _ends_in_a_device(calls: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The recorded calls whose last name is a device name: the ones Win32 opens the device for."""
    return [
        (name, text)
        for name, text in calls
        if DEVICE.fullmatch(re.split(r"[\\/]", text.rstrip("\\/"))[-1])
    ]


# Honest words that hold a device name in the middle and are no path: a pattern with a backslash
# after it names nothing that exists. They run, and nothing looks the device up.
PATTERNS = [
    "grep 'con\\.log' src/a.txt",
    "grep -n 'nul\\b' src/a.txt",
    "grep 'aux\\sprn' src/a.txt",
    "cat 'src\\nul\\x'",
]


@pytest.mark.parametrize("command", PATTERNS)
def test_given_a_pattern_with_a_device_name_before_a_backslash_when_validated_then_it_runs_and_no_lookup_ends_in_the_device_name(
    unseen, monkeypatch, command
):
    calls = _standing_in(monkeypatch, _through_a_device)
    assert _verdict(unseen.repo, command) == "runs", command
    assert _ends_in_a_device(calls) == [], command


# A word judged as a path, an attached value, a part after a colon and a git blame file value with
# a device name in the middle: no check looks at that name, the lookups end there as they do at a
# name that does not exist, and the word is judged on its text (findings F-4 and SHOULD-1 of the
# sixth reviews: the walks looked up the prefix that ends in the device name, and so did resolve()).
THROUGH_A_DEVICE_NAME = [
    ("cat src/COM1/../a.txt", "runs"),
    ("cat src/CON/../a.txt", "runs"),
    ("ls src/NUL/..", "runs"),
    ("cat src/AUX/x/../../a.txt", "runs"),
    ("cat src/LPT1.txt/../a.txt", "runs"),
    ("cat con/../src/a.js", "runs"),
    ("cat a/NUL/../src/a.js", "runs"),
    ("cat ../repo/COM1/../src/a.txt", "runs"),
    ("cat 'src\\COM1\\..\\a.txt'", "runs"),
    ("grep -n a --file=src/COM1/../a.txt src/a.txt", "runs"),
    ("grep -esrc/prn/../a.txt x src/a.js", "runs"),
    ("grep --file=src/aux/../a.txt x src/a.js", "runs"),
    ("git show HEAD:src/nul/../a.js", "runs"),
    ("git log -- src/CON/../a.txt", "runs"),
    ("git blame --contents src/COM1/../a.txt -- src/a.txt", "runs"),
    ("cat src/nul/x", "runs"),
    ("cat src/COM1/a.txt", "runs"),
    ("cat missing/nul/x", "runs"),
    ("git show HEAD:src/nul/x", "runs"),
    ("git log -- src/con/a.txt", "runs"),
    ("grep 'http://con.example.com/x' src/a.txt", "runs"),
    ("grep 'https://example.com/aux/x' src/a.txt", "runs"),
    ("cat src/NUL/../../../out/marker.txt", "outside"),
    ("cat src/COM1/../../../out/../repo/src/a.txt", "outside"),
    ("cat '..\\nul\\x'", "outside"),
]


@pytest.mark.parametrize(("command", "verdict"), THROUGH_A_DEVICE_NAME)
def test_given_a_word_with_a_device_name_in_the_middle_when_validated_then_it_is_judged_on_its_text_and_no_lookup_ends_in_the_device_name(
    unseen, monkeypatch, command, verdict
):
    calls = _standing_in(monkeypatch, _through_a_device)
    assert _verdict(unseen.repo, command) == verdict, command
    assert _ends_in_a_device(calls) == [], command


@pytest.mark.parametrize("tool", ["Read", "Grep"])
@pytest.mark.parametrize("path", ["src/nul/x", "missing/nul/x", "src/COM1/a.txt", "src/con.log/x"])
def test_given_a_path_with_a_device_name_in_the_middle_when_read_or_grep_gets_it_then_no_lookup_ends_in_the_device_name(
    unseen, monkeypatch, tool, path
):
    calls = _standing_in(monkeypatch, _through_a_device)
    answered = SimpleNamespace(stdout="", stderr="", returncode=2)
    monkeypatch.setattr(agent_tools, "_run_program", lambda *args, **options: answered)
    arguments = {"file_path": path} if tool == "Read" else {"pattern": "x", "path": path}
    agent_tools._execute_tool(str(unseen.repo), tool, arguments)
    assert _ends_in_a_device(calls) == []


@pytest.mark.parametrize("target", ["a\\NUL\\..\\src\\a.txt", "src\\CON\\..\\a.txt", "a\\COM1\\x"])
@pytest.mark.parametrize(
    "command", ["cat T", "cat T/x", "grep --file=T alpha src/a.txt", "git show HEAD:T"]
)
def test_given_a_link_whose_target_holds_a_device_name_in_the_middle_when_a_word_goes_through_it_then_it_gets_the_outside_refusal_and_no_lookup_ends_in_the_device_name(
    unseen, monkeypatch, target, command
):
    # The link is a stand-in too: no link is made with a device name in its target.
    planted = unseen.repo / "T"
    planted.write_text("", encoding="ascii")
    key = os.path.normcase(str(planted))
    lstat, readlink = os.lstat, os.readlink

    def planted_lstat(path, *args, **kwargs):
        if os.path.normcase(os.fspath(path)) == key:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0xA000000C)
        return lstat(path, *args, **kwargs)

    def planted_readlink(path, *args, **kwargs):
        return target if os.path.normcase(os.fspath(path)) == key else readlink(path)

    monkeypatch.setattr(os, "lstat", planted_lstat)
    monkeypatch.setattr(os, "readlink", planted_readlink)
    calls = _standing_in(monkeypatch, _through_a_device)
    assert _verdict(unseen.repo, command) == "outside", (target, command)
    assert _ends_in_a_device(calls) == [], (target, command)


# An honest long word: a pattern longer than any name a Windows file system holds, and a missing
# file under a long path where long paths are on (the folder above it answers "file not found").
def test_given_long_paths_on_when_a_pattern_or_a_missing_file_makes_a_path_of_260_characters_or_more_then_it_runs(
    unseen,
):
    assert _verdict(unseen.repo, "grep '" + "x" * 300 + "' src/a.txt") == "runs"
    assert _verdict(unseen.repo, "grep -rn '" + "x y " * 60 + "' src") == "runs"
    assert _verdict(unseen.repo, "cat src/" + "n" * 240) == "runs"
