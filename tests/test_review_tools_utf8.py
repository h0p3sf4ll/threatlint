"""Feature: the command line's Bash and Grep tools read a started program's output as text.

A reviewed repository can hold any bytes: accented, Cyrillic or Japanese text in UTF-8, a file in a
single-byte encoding (Latin-1, cp1252), a POSIX file name that is not UTF-8. The tools hand what
the program printed to the model as text. These scenarios pin how they read it today: in the
locale's encoding (subprocess's text mode). On Windows, under the usual cp1252 locale, a byte cp1252
leaves undefined (0x81, 0x8D, 0x8F, 0x90, 0x9D) makes the thread that reads the program's output
fail, the output is lost and a TypeError escapes the tool and the inspection batch. Elsewhere, under
a UTF-8 locale, a byte that is not UTF-8 fails the reading in the tool itself.

Rows that start real programs write their files in the test's own temporary folder and start cat,
grep and ls there (on Windows those of Git for Windows' usr/bin, put first on PATH), and git only
in scratch repositories made there, with an empty global configuration and no system one.
"""

from __future__ import annotations

import codecs
import locale
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from threatlint import agent_tools, git_shadow
from threatlint.inspection_batch import run_inspections
from threatlint.kernel import program_search

WINDOWS = os.name == "nt"
# Letters whose UTF-8 bytes hold one that cp1252 leaves undefined: A-acute (C3 81), Cyrillic
# capital A (D0 90), hiragana a (E3 81 82).
UNREADABLE_IN_CP1252 = [chr(0xC1), chr(0x410), chr(0x3042)]
E_ACUTE = chr(0xE9)
TOOLS = {
    "Bash": lambda name: ("Bash", {"command": f"cat {name}"}),
    "Grep": lambda name: ("Grep", {"pattern": "token", "path": name}),
}
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
windows_only = pytest.mark.skipif(
    not WINDOWS,
    reason="the Windows reading: a cp1252 locale and one reader thread per pipe (elsewhere the "
    "POSIX rows)",
)
posix_only = pytest.mark.skipif(
    WINDOWS,
    reason="a POSIX reading: a UTF-8 locale, the output read in the tool itself, and file names "
    "that may hold any byte (on Windows the Windows rows)",
)
# The reader thread's own decoding error, which is how today's reading fails on Windows.
reader_thread_fails = pytest.mark.filterwarnings(
    "ignore::pytest.PytestUnhandledThreadExceptionWarning"
)


def _reads_in_the_usual_locale() -> None:
    """Skips a row that pins today's reading unless the locale's encoding is the usual one, cp1252
    on Windows and UTF-8 elsewhere: today's text mode reads in it (UTF-8 in Python's UTF-8 mode)."""
    encoding = "utf-8" if sys.flags.utf8_mode else locale.getencoding()
    usual = "cp1252" if WINDOWS else "utf-8"
    if codecs.lookup(encoding).name != usual:
        pytest.skip(f"today's reading follows the locale's encoding, here {encoding}, not {usual}")


def _git_usr_bin() -> str | None:
    """The usr/bin folder of Git for Windows beside the git on PATH (cat, grep and ls are there),
    or None. A git on a share is never followed."""
    git = shutil.which("git")
    if not git or git.startswith(("\\\\", "//")):
        return None
    for folder in list(Path(git).parents)[:3]:
        candidate = folder / "usr" / "bin"
        if all((candidate / f"{name}.exe").is_file() for name in ("cat", "grep", "ls")):
            return str(candidate)
    return None


@pytest.fixture
def programs(monkeypatch):
    """cat, grep and ls where the tools look for them: on Windows Git for Windows' usr/bin is put
    first on PATH, which may not hold it."""
    if WINDOWS and (usr_bin := _git_usr_bin()) is not None:
        monkeypatch.setenv("PATH", os.pathsep.join([usr_bin, os.environ.get("PATH", "")]))
    for name in ("cat", "grep", "ls"):
        if program_search.program_file(name, os.environ.get("PATH")) is None:
            pytest.skip(f"no {name} in an absolute folder on PATH")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    return root


def _write(root: Path, name: str, data: bytes) -> str:
    (root / name).write_bytes(data)
    return name


def _one_file_grep(root: Path, name: str, lines: list[str]) -> set[str]:
    """grep's whole answer for one file operand: GNU grep names no file before a line, and BSD
    grep may name the operand, the resolved path the tool hands it."""
    operand = str((root / name).resolve())
    return {
        "".join(f"{line}\n" for line in lines),
        "".join(f"{operand}:{line}\n" for line in lines),
    }


# --- Windows: the cp1252 reading -----------------------------------------------------------------


@windows_only
@reader_thread_fails
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    "letter", UNREADABLE_IN_CP1252, ids=["a-acute", "cyrillic-a", "hiragana-a"]
)
def test_given_a_file_holding_a_letter_cp1252_cannot_read_when_bash_cats_or_grep_searches_it_on_windows_then_a_typeerror_escapes_the_tool(
    repo, programs, tool, letter
):
    _reads_in_the_usual_locale()
    name = _write(repo, "letters.txt", f"token {letter}\n".encode())
    with pytest.raises(TypeError):
        agent_tools._execute_tool(str(repo), *TOOLS[tool](name))


@windows_only
@reader_thread_fails
def test_given_an_inspection_batch_with_a_grep_over_a_file_cp1252_cannot_read_when_it_runs_on_windows_then_a_typeerror_aborts_the_batch(
    repo, programs, monkeypatch
):
    _reads_in_the_usual_locale()
    monkeypatch.delenv("THREATLINT_TOOL_CONCURRENCY", raising=False)
    name = _write(repo, "letters.txt", f"token {UNREADABLE_IN_CP1252[0]}\n".encode())
    calls = [("grep", *TOOLS["Grep"](name)), ("read", "Read", {"file_path": name})]
    with pytest.raises(TypeError):
        run_inspections(calls, str(repo), agent_tools._execute_tool, lambda text: None)


@windows_only
@pytest.mark.parametrize(("tool", "prefix"), [("Bash", ""), ("Grep", "1:")])
def test_given_a_utf8_file_holding_e_acute_when_bash_cats_or_grep_searches_it_on_windows_then_the_reply_reads_its_two_bytes_as_cp1252(
    repo, programs, tool, prefix
):
    _reads_in_the_usual_locale()
    name = _write(repo, "accent.txt", f"token {E_ACUTE}\n".encode())
    reply = agent_tools._execute_tool(str(repo), *TOOLS[tool](name))
    assert reply == f"{prefix}token {E_ACUTE.encode().decode('cp1252')}\n"


@windows_only
def test_given_a_cp1252_file_holding_byte_e9_when_bash_cats_it_on_windows_then_the_reply_reads_e_acute(
    repo, programs
):
    _reads_in_the_usual_locale()
    name = _write(repo, "latin1.txt", b"token caf\xe9 au lait\n")
    reply = agent_tools._execute_tool(str(repo), *TOOLS["Bash"](name))
    assert reply == f"token caf{E_ACUTE} au lait\n"


# --- POSIX: the UTF-8 reading --------------------------------------------------------------------


@posix_only
def test_given_a_latin1_file_when_grep_searches_it_on_posix_then_the_reply_is_the_codec_error(
    repo, programs, monkeypatch
):
    _reads_in_the_usual_locale()
    # In the C locale grep prints the line as it is; in a UTF-8 locale GNU grep would say that a
    # binary file matches, since the line is not UTF-8.
    monkeypatch.setenv("LC_ALL", "C")
    name = _write(repo, "latin1.txt", b"token caf\xe9 au lait\n")
    reply = agent_tools._execute_tool(str(repo), *TOOLS["Grep"](name))
    assert re.fullmatch(
        r"Error: 'utf-8' codec can't decode byte 0xe9 in position \d+: invalid continuation byte",
        reply,
    ), reply


def _name_with_byte_81(folder: Path) -> str:
    """A file named with byte 0x81, which is not UTF-8; skips where the file system refuses such a
    name (APFS takes only UTF-8 names)."""
    name = os.fsdecode(b"name\x81.txt")
    try:
        (folder / name).write_bytes(b"x\n")
    except OSError as error:
        pytest.skip(f"this file system refuses a name that is not UTF-8 ({error.strerror})")
    return name


@posix_only
def test_given_a_file_name_holding_byte_81_when_bash_lists_it_on_posix_then_a_unicodedecodeerror_escapes_the_tool(
    repo, programs
):
    _reads_in_the_usual_locale()
    (repo / "names").mkdir()
    _name_with_byte_81(repo / "names")
    with pytest.raises(UnicodeDecodeError):
        agent_tools._execute_tool(str(repo), "Bash", {"command": "ls names"})


# --- every system: ASCII output ------------------------------------------------------------------


def test_given_ascii_output_with_crlf_a_lone_cr_and_a_tab_when_bash_cats_it_then_each_line_ending_reads_as_a_line_feed(
    repo, programs
):
    name = _write(repo, "endings.txt", b"token one\r\ntoken two\rthree\n\ttoken four")
    reply = agent_tools._execute_tool(str(repo), *TOOLS["Bash"](name))
    assert reply == "token one\ntoken two\nthree\n\ttoken four"


@pytest.mark.parametrize("tool", TOOLS)
def test_given_ascii_output_over_8000_characters_when_bash_or_grep_returns_then_its_first_8000_characters_return(
    repo, programs, tool
):
    lines = [f"token {n:04d} " + "x" * 56 for n in range(200)]
    name = _write(repo, "long.txt", "".join(f"{line}\n" for line in lines).encode("ascii"))
    reply = agent_tools._execute_tool(str(repo), *TOOLS[tool](name))
    if tool == "Bash":
        expected = {"".join(f"{line}\n" for line in lines)}
    else:
        expected = _one_file_grep(repo, name, [f"{n}:{line}" for n, line in enumerate(lines, 1)])
    assert len(reply) == 8000
    assert reply in {whole[:8000] for whole in expected}


# --- every system: the tool's own folder in git's answer -----------------------------------------


def _committed(tmp_path: Path, monkeypatch) -> Path:
    """A repository with one commit, made by real git in the test's own folder with an empty global
    configuration and no system one."""
    home = tmp_path / "home"
    home.mkdir()
    empty = tmp_path / "empty-global"
    empty.write_text("", encoding="utf-8")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(empty),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Scratch Author",
        "GIT_AUTHOR_EMAIL": "author@scratch.invalid",
        "GIT_COMMITTER_NAME": "Scratch Author",
        "GIT_COMMITTER_EMAIL": "author@scratch.invalid",
    }
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if WINDOWS and key in os.environ:
            env[key] = os.environ[key]
    monkeypatch.setenv("HOME", str(home))
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.txt").write_text("alpha\n", encoding="utf-8", newline="\n")
    for args in (
        ["init", "-q", "-b", "main"],
        ["config", "core.autocrlf", "false"],
        ["add", "-A"],
        ["commit", "-q", "-m", "base"],
    ):
        subprocess.run(
            ["git", *args],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            check=True,
            capture_output=True,
        )
    return Path(os.path.realpath(root))


def _git_reply_with_the_tools_folder_below(root: Path, parent: Path, monkeypatch, command: str):
    """Bash's reply to the git command when the builder of the tool's own git directories makes
    its base below parent."""
    builder = git_shadow.ShadowBuilder(base=str(parent))
    monkeypatch.setattr(agent_tools, "_shadow_builder", builder)
    try:
        return agent_tools._execute_tool(str(root), "Bash", {"command": command})
    finally:
        builder.close()


GIT_PRINTS_ITS_DIRECTORY = [
    ("git rev-parse --git-common-dir", ".git\n"),
    ("git rev-parse --git-path info/exclude", ".git/info/exclude\n"),
]


@needs_git
@reader_thread_fails
@pytest.mark.parametrize(("command", "expected"), GIT_PRINTS_ITS_DIRECTORY)
@pytest.mark.parametrize(
    "letter",
    [E_ACUTE, *UNREADABLE_IN_CP1252],
    ids=["e-acute", "a-acute", "cyrillic-a", "hiragana-a"],
)
def test_given_the_tools_temporary_folder_below_a_name_holding_a_non_ascii_letter_when_bash_runs_git_that_prints_it_then_the_reply_names_it_dot_git(
    tmp_path, monkeypatch, letter, command, expected
):
    root = _committed(tmp_path, monkeypatch)
    parent = tmp_path / f"tmp-{letter}"
    parent.mkdir()
    if WINDOWS and letter in UNREADABLE_IN_CP1252:
        _reads_in_the_usual_locale()
        with pytest.raises(TypeError):
            _git_reply_with_the_tools_folder_below(root, parent, monkeypatch, command)
        return
    assert _git_reply_with_the_tools_folder_below(root, parent, monkeypatch, command) == expected


@needs_git
@posix_only
@pytest.mark.parametrize(("command", "expected"), GIT_PRINTS_ITS_DIRECTORY)
def test_given_the_tools_temporary_folder_below_a_name_holding_byte_81_when_bash_runs_git_that_prints_it_on_posix_then_a_unicodedecodeerror_escapes_the_tool(
    tmp_path, monkeypatch, command, expected
):
    _reads_in_the_usual_locale()
    root = _committed(tmp_path, monkeypatch)
    parent = tmp_path / os.fsdecode(b"tmp-\x81")
    try:
        parent.mkdir()
    except OSError as error:
        pytest.skip(f"this file system refuses a name that is not UTF-8 ({error.strerror})")
    with pytest.raises(UnicodeDecodeError):
        _git_reply_with_the_tools_folder_below(root, parent, monkeypatch, command)
