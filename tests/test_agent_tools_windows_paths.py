"""Feature: the command line's Bash tool and the way Windows reads a path word.

_validate_bash asks the file system about words that look like paths before subprocess starts the
program, which opens the word through Win32 name handling. These scenarios pin what keeps running
on every system, what the Windows rules leave alone on Linux and macOS, and how the command line
already reads a trimmed name on Windows. They ask the validator for its verdict only: no program
starts, and no word that names a share or a device reaches a real file-system call.
"""

from __future__ import annotations

import json
import ntpath
import os
import re
from pathlib import Path

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
OUTSIDE_REFUSAL = "Access outside the selected repository is denied"
WORD_TABLE = json.loads(
    (Path(__file__).parent / "fixtures" / "windows-path-words.json").read_text(encoding="ascii")
)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("token = 'inside'\n", encoding="utf-8")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "outside.txt").write_text("outside-secret", encoding="utf-8")
    return root


@pytest.mark.parametrize(
    ("command", "tail"),
    [
        ("cat src/app.py", ["cat", "src/app.py"]),
        # Unquoted, the backslash escapes the next letter (shlex): the word is srcapp.py.
        ("cat src\\app.py", ["cat", "srcapp.py"]),
        ("cut -d: -f2 src/app.py", ["cut", "-d:", "-f2", "src/app.py"]),
        ("find . -name '*.py'", ["find", ".", "-name", "*.py"]),
        ("git log -- 'src/*.py'", ["log", "--no-ext-diff", "--no-textconv", "--", "src/*.py"]),
        ("grep -n 'a:b' src/app.py", ["grep", "-n", "a:b", "src/app.py"]),
        (
            "grep 'http://example.com/a.' src/app.py",
            ["grep", "http://example.com/a.", "src/app.py"],
        ),
        (
            "grep 'http://localhost:8080/api' src/app.py",
            ["grep", "http://localhost:8080/api", "src/app.py"],
        ),
        ("grep key:value src/app.py", ["grep", "key:value", "src/app.py"]),
        (r"grep '\d+' src/app.py", ["grep", r"\d+", "src/app.py"]),
        ("git show HEAD:src/app.py", ["show", "--no-ext-diff", "--no-textconv", "HEAD:src/app.py"]),
        ("cat ./src/../src/app.py", ["cat", "./src/../src/app.py"]),
    ],
)
def test_given_an_honest_command_with_slashes_colons_dots_or_patterns_when_validated_then_it_runs_as_given(
    repo, command, tail
):
    argv = agent_tools._validate_bash(str(repo), command)
    assert argv[-len(tail) :] == tail


def test_given_an_absolute_path_inside_the_repository_with_its_own_drive_when_validated_then_it_runs(
    repo,
):
    absolute = (repo / "src" / "app.py").as_posix()
    spellings = [absolute] + ([absolute[0].lower() + absolute[1:]] if WINDOWS else [])
    for spelling in spellings:
        assert agent_tools._validate_bash(str(repo), f"cat '{spelling}'") == ["cat", spelling]


@pytest.mark.skipif(WINDOWS, reason="these words are ordinary names only on POSIX")
@pytest.mark.parametrize(
    "command",
    [
        r"cat '\\host.invalid\share\x'",
        r"grep '--file=\\host.invalid\share\x' x src/app.py",
        "cat NUL",
        "cat con",
        "cat nul.txt",
        "cat 'lnk.'",
        "cat 'lnk '",
        "cat 'lnk:x'",
        "cat D:x",
        r"cat 'C:..\x'",
    ],
)
def test_given_words_windows_would_read_as_a_share_device_stream_or_trimmed_name_when_validated_on_posix_then_they_run(
    repo, symlink, command
):
    symlink(repo / "lnk", repo.parent / "outside", target_is_directory=True)
    assert agent_tools._validate_bash(str(repo), command)[0] in {"cat", "grep"}


@pytest.fixture
def junction(repo):
    """repo/lnk, a junction to the outside folder (no administrator right is needed for one)."""
    if not WINDOWS:
        pytest.skip("junctions exist only on Windows; the POSIX rows cover links there")
    import _winapi

    link = repo / "lnk"
    try:
        _winapi.CreateJunction(str(repo.parent / "outside"), str(link))
    except OSError as error:
        pytest.skip(f"a junction cannot be created here ({error.__class__.__name__})")
    return link


@pytest.mark.parametrize(
    "command",
    [
        "cat lnk",
        "cat 'lnk.'",
        "cat 'lnk..'",
        "cat 'lnk '",
        "cat 'lnk. '",
        "cat 'lnk./outside.txt'",
        r"cat 'lnk.\outside.txt'",
    ],
)
def test_given_a_junction_out_spelled_with_trailing_dots_or_spaces_when_validated_on_windows_then_it_is_refused(
    repo, junction, command
):
    # Path.exists and Path.resolve read the word through Win32, as the started program does, so
    # the trimmed name reaches the junction and the containment check refuses it.
    with pytest.raises(ValueError, match=OUTSIDE_REFUSAL):
        agent_tools._validate_bash(str(repo), command)


def _located(full: str) -> str:
    """A GetFullPathNameW result with each name cut at a colon (the object a stream belongs to)."""
    prefix = "".join(ntpath.splitroot(full)[:2])
    names = (name.split(":", 1)[0] for name in full[len(prefix) :].split("\\"))
    return prefix + "\\".join(name for name in names if name)


@pytest.mark.skipif(
    not WINDOWS,
    reason="GetFullPathNameW exists only on Windows; both runtimes are tested against the table everywhere",
)
def test_given_every_form_in_the_shared_word_table_when_windows_reads_the_word_then_get_full_path_name_agrees():
    import nt

    root = WORD_TABLE["root"]
    checked = 0
    for row in WORD_TABLE["rows"]:
        word = row["word"]
        # A drive-relative word is left out: GetFullPathNameW reads it from this process's own
        # folder on that drive, which it first checks exists, while the started program has none.
        if row.get("refused") or re.match(r"[A-Za-z]:(?![\\/])", word):
            continue
        if word.startswith(("\\", "/")):
            text = root[:2] + word  # rooted on the drive of the program's folder, the root's
        elif re.match(r"[A-Za-z]:", word):
            text = word
        else:
            text = root + "\\" + word
        # nt._getfullpathname is GetFullPathNameW: lexical, it opens no file.
        assert _located(nt._getfullpathname(text)) == row["form"], word
        checked += 1
    assert checked > 80
