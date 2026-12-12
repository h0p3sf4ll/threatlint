"""Feature: the command line's Bash tool and a git word that holds a colon.

git reads the part of a word after a colon as a path: <rev>:<path> in a tree, :<path> and
:<stage>:<path> in the index, and the pathspec magic :!<path>, :^<path>, :/<path> and
:(<magic>)<path>. When such a word names neither a revision nor a file, git's diagnosis looks the
part up on disk and prints whether it is there ("exists on disk, but not in 'HEAD'"), so a part
outside the folder told whether any file exists. Each such part is now judged as the path word of a
program other than git (_git_colon_path_parts and _check_git_colon_parts in
src/threatlint/agent_tools.py). These scenarios check the validator's verdicts: with made-up files
in the test's own temporary folder, and with the Windows or the POSIX reading forced on a root given
as text, where every file-system call is answered by a stand-in, so no share, namespace or device
word reaches a real file-system call on any system. No program starts, but in one scenario: real git
in a scratch repository in the test's own temporary folder, with a positive control that plain git
looks the part up.
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import shutil
import subprocess
from pathlib import PurePosixPath, PureWindowsPath
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"


def _verdict(root: str, command: str) -> str:
    """runs, or the refusal: outside (the sentence a path outside the folder gets), option (an
    unsafe option) or denied (a program or form not allowed)."""
    try:
        agent_tools._validate_bash(root, command)
    except ValueError as error:
        if str(error) == agent_tools._OUTSIDE:
            return "outside"
        return "option" if "unsafe inspection option" in str(error) else "denied"
    return "runs"


def _oracle_commands(file: str, rooted: str) -> list[str]:
    """The forms the measurement found git looks up on disk, for the absolute path of a file and
    its rooted spelling (without a drive on Windows): after a revision, after the index's stage 0,
    after short pathspec magic (git strips ':!', ':^' or ':/' and looks up the rest), and the path
    after long magic."""
    return (
        [
            f"git {subcommand} HEAD:{file}"
            for subcommand in ("log --oneline", "show", "diff", "rev-list", "shortlog -s")
        ]
        + [f"git rev-parse HEAD:{file}", f"git grep alpha HEAD:{file}"]
        + [f"git grep -e alpha HEAD:{file}", f"git log --oneline v1:{file}"]
        + [f"git log --oneline HEAD~1:{file}"]
        + [f"git {subcommand} :0:{file}" for subcommand in ("log --oneline", "show", "rev-parse")]
        + [f"git log --oneline {magic}{rooted}" for magic in (":!", ":^", ":/")]
        + [f"git grep alpha :!{rooted}", f"git rev-parse :!{rooted}"]
        + [f"git log --oneline -- ':(top){file}'"]
    )


# Words whose part after a colon names a share, a namespace or a device on Windows (hosts only
# under .invalid): validator rows only, with the file system stood in for. With each, its verdict
# on Linux and macOS, where only a part that starts with a slash is absolute.
SHARE_WORDS = [
    ("HEAD:\\\\host.invalid\\share\\x", "runs"),
    ("HEAD://host.invalid/share/x", "outside"),
    (":0:\\\\host.invalid\\share\\x", "runs"),
    ("HEAD:\\\\?\\C:\\x", "runs"),
    ("HEAD:con", "runs"),
    (":!//host.invalid/share/x", "outside"),
    (":^\\\\host.invalid\\share\\x", "runs"),
    (":///host.invalid/share/x", "outside"),
    (":!\\\\.\\pipe\\x", "runs"),
    (":!nul", "runs"),
]
# Words an agent writes honestly: a path inside the folder, a date, a search, a format.
HONEST = [
    "git show HEAD:src/a.txt",
    "git show :src/a.txt",
    "git show :0:src/a.txt",
    "git show HEAD:./src/a.txt",
    "git log ':/fix bug'",
    "git log -1 'HEAD@{2026-01-01 10:00}'",
    "git show 'HEAD^{/fix: typo}'",
    "git diff HEAD:src/a.txt HEAD~1:src/a.txt",
    "git log --format=%h:%s -1",
    "git log --since=2024-01-01T10:00 -1",
    "git log --grep=http://x",
    "git grep -e 'a:b'",
    "git log -- ':(glob)src/**/*.txt'",
]
# Search patterns that hold a URL, given to git as words of their own.
PATTERNS = [
    "git grep 'https://x.com'",
    "git grep -e 'https://x.com/a'",
    "git grep -n 'http://'",
    "git log --grep 'http://x'",
]
# Windows paths that leave the folder, in backslashes or drive-relative.
BACKSLASHED = [
    "git log --oneline 'HEAD:..\\outside\\secret.txt'",
    "git log --oneline 'HEAD:..\\outside\\nothere.txt'",
    "git log --oneline ':0:..\\outside\\secret.txt'",
    "git grep alpha 'HEAD:..\\outside\\secret.txt'",
    "git diff 'HEAD:..\\outside\\secret.txt'",
    "git log --oneline HEAD:C:pat.txt",
]


@pytest.fixture
def folder(tmp_path):
    """A folder (repo) with one file, and beside it a made-up file outside it, in the test's own
    temporary folder."""
    top = tmp_path.resolve()
    repo = top / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.txt").write_text("alpha one\n", encoding="ascii")
    (top / "outside").mkdir()
    (top / "outside" / "secret.txt").write_text("outside-secret\n", encoding="ascii")
    return SimpleNamespace(top=top, repo=str(repo))


def _slashed(path) -> str:
    return str(path).replace("\\", "/")


def _rooted(file: str) -> str:
    """A path's rooted spelling: without its drive on Windows."""
    return file[2:] if ntpath.splitdrive(file)[0] else file


@pytest.fixture
def text_reading(monkeypatch):
    """_validate_bash with one system's reading forced on a root given as text (force(windows)
    returns the root): every file-system call it makes is answered on the text alone and never
    made (nothing exists, no link), the link walk finds no link, and the containment check decides
    on the text, which is what resolve() and is_relative_to decide for a path without links. Every
    path a stand-in was asked about is kept in .asked."""
    asked: list[str] = []

    def missing(path, *args, **kwargs):
        asked.append(os.fspath(path))
        raise FileNotFoundError(2, "answered on text", os.fspath(path))

    def absent(path) -> bool:
        asked.append(os.fspath(path))
        return False

    monkeypatch.setattr(os, "stat", missing)
    monkeypatch.setattr(os, "lstat", missing)
    # A newer pathlib asks os.path.exists (on Windows a C function that never calls os.stat).
    for name in ("exists", "lexists", "isfile", "isdir"):
        monkeypatch.setattr(os.path, name, absent)
    monkeypatch.setattr(os, "readlink", lambda *a, **k: pytest.fail("readlink"))
    monkeypatch.setattr(os.path, "realpath", lambda *a, **k: pytest.fail("realpath"))
    monkeypatch.setattr(agent_tools.subprocess, "run", lambda *a, **k: pytest.fail("started"))

    def no_link(root: str, full: str) -> bool:
        asked.append(full)
        return False

    monkeypatch.setattr(agent_tools, "_windows_link_reaches_share", no_link)

    def force(windows: bool) -> str:
        flavour, pure = (ntpath, PureWindowsPath) if windows else (posixpath, PurePosixPath)

        def contained(root: str, form: str):
            full = flavour.normpath(flavour.join(root, form))
            asked.append(full)
            if not pure(full).is_relative_to(pure(root)):
                raise ValueError(agent_tools._OUTSIDE)
            return pure(full)

        monkeypatch.setattr(agent_tools, "_WINDOWS", windows)
        monkeypatch.setattr(agent_tools, "_repository_path", contained)
        return "C:\\tl-fake\\repo" if windows else "/tl-fake/repo"

    return SimpleNamespace(force=force, asked=asked)


# The outside file of a root given as text (C:\tl-fake\repo or /tl-fake/repo).
WINDOWS_FILE = "C:/tl-fake/outside/secret.txt"
POSIX_FILE = "/tl-fake/outside/secret.txt"


@pytest.mark.parametrize(
    ("words", "parts"),
    [
        (["HEAD:src/a.txt"], ["src/a.txt"]),
        (["v1:/x", "HEAD~1:../x"], ["/x", "../x"]),
        (["HEAD:a:b"], ["a:b", "b"]),
        ([":src/a.txt"], ["src/a.txt"]),
        ([":C:/x"], ["C:/x"]),
        ([":0:src/a.txt"], ["src/a.txt"]),
        ([":3:/x"], ["/x"]),
        ([":!/x"], ["/x", "x"]),
        ([":^/x"], ["/x", "x"]),
        (["://x"], ["/x", "x"]),
        ([":/C:/x"], ["C:/x", "C:/x"]),
        ([":!:/x"], [":/x", "/x"]),
        ([":/fix bug"], ["fix bug", "fix bug"]),
        ([":(top)/x"], ["/x"]),
        ([":(glob)src/**/*.txt"], ["src/**/*.txt"]),
        ([":(top"], []),
        (["HEAD@{2026-01-01 10:00}"], ["00}"]),
        (["HEAD^{/fix: typo}"], [" typo}"]),
        (["HEAD", "HEAD:", ":", ":0:", ":!"], []),
        (["--format=%h:%s", "-e", "a:b"], ["b"]),
        (["-x:/y", "--", "-z:/w", "--", "v:/u"], ["/w", "/u"]),
    ],
)
def test_given_git_words_when_their_path_parts_are_read_then_each_word_that_does_not_start_with_a_dash_and_each_after_a_standalone_end_of_options_marker_gives_the_part_after_each_colon_the_stage_or_the_magic_on_every_system(
    words, parts
):
    assert agent_tools._git_colon_path_parts(words) == parts


def test_given_a_git_word_whose_part_after_a_colon_is_the_absolute_path_of_a_file_outside_the_folder_or_of_one_that_does_not_exist_when_validated_then_the_outside_refusal_answers(
    folder,
):
    for name in ("secret.txt", "nothere.txt"):
        file = _slashed(folder.top / "outside" / name)
        for command in dict.fromkeys(_oracle_commands(file, _rooted(file))):
            assert _verdict(folder.repo, command) == "outside", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_whose_part_after_a_colon_is_the_absolute_path_of_a_file_outside_a_root_given_as_text_when_validated_with_a_forced_reading_then_the_outside_refusal_answers(
    text_reading, windows
):
    root = text_reading.force(windows)
    file = WINDOWS_FILE if windows else POSIX_FILE
    for command in dict.fromkeys(_oracle_commands(file, _rooted(file))):
        assert _verdict(root, command) == "outside", command
    # On Linux and macOS :/<path> is git's top-of-the-folder magic: it looks up <path> there.
    for command in (f"git show :{file}", f"git log --oneline :{file}"):
        assert _verdict(root, command) == ("outside" if windows else "runs"), command
    assert _verdict(root, f"git log --oneline :/{file}") == "outside"


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_whose_part_after_a_colon_is_a_windows_path_that_leaves_the_folder_when_validated_with_a_forced_reading_then_the_outside_refusal_answers_on_windows_and_git_runs_where_a_backslash_is_part_of_a_name(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in BACKSLASHED + ["git log --oneline 'HEAD:C:\\tl-fake\\outside\\secret.txt'"]:
        assert _verdict(root, command) == ("outside" if windows else "runs"), command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_whose_part_after_a_colon_names_a_share_a_namespace_or_a_device_when_validated_with_a_forced_reading_then_the_outside_refusal_answers_on_windows_before_the_part_is_looked_up(
    text_reading, windows
):
    root = text_reading.force(windows)
    for word, posix in SHARE_WORDS:
        text_reading.asked.clear()
        assert _verdict(root, f"git log '{word}'") == ("outside" if windows else posix), word
        if windows:
            # Only places inside the folder were asked about: the part is refused on its text.
            assert all(
                PureWindowsPath(asked).is_relative_to(root) for asked in text_reading.asked
            ), (word, text_reading.asked)


def test_given_a_git_word_that_holds_a_colon_and_names_a_place_inside_the_folder_a_date_a_search_or_a_format_when_validated_then_it_runs(
    folder,
):
    for command in HONEST:
        assert _verdict(folder.repo, command) == "runs", command
    # A reserved device name as the last name stays refused on Windows, as before.
    expected = "outside" if WINDOWS else "runs"
    assert _verdict(folder.repo, "git show HEAD:src/con.py") == expected


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_that_holds_a_colon_and_names_a_place_inside_the_folder_a_date_a_search_or_a_format_when_validated_with_a_forced_reading_then_it_runs(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in HONEST:
        assert _verdict(root, command) == "runs", command
    assert _verdict(root, "git show HEAD:src/con.py") == ("outside" if windows else "runs")


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_search_pattern_that_holds_a_url_as_a_git_word_of_its_own_when_validated_with_a_forced_reading_then_the_outside_refusal_answers_and_as_the_value_of_grep_it_runs(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in PATTERNS:
        assert _verdict(root, command) == "outside", command
    assert _verdict(root, "git log --grep=http://x") == "runs"


def test_given_a_git_word_whose_part_after_a_colon_goes_through_a_link_in_the_folder_to_a_folder_outside_it_when_validated_then_the_outside_refusal_answers(
    folder,
):
    link = folder.top / "repo" / "lnk"
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(folder.top / "outside"), str(link))
    else:
        link.symlink_to(folder.top / "outside", target_is_directory=True)
    for command in ("git show HEAD:lnk/secret.txt", "git log --oneline :0:lnk/nothere.txt"):
        assert _verdict(folder.repo, command) == "outside", command


@pytest.mark.skipif(shutil.which("git") is None, reason="no git on PATH")
def test_given_a_scratch_repository_and_a_file_outside_it_when_bash_runs_git_show_head_and_the_files_absolute_path_then_the_outside_refusal_answers_before_git_starts(
    folder, monkeypatch
):
    home = folder.top / "home"
    home.mkdir()
    empty = folder.top / "empty-global"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    # No system configuration, an empty global one of its own, a private HOME.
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
        "LANG": "C",
    }
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if WINDOWS and key in os.environ:
            env[key] = os.environ[key]

    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", *args],
            cwd=folder.repo,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    for args in (
        ("init", "-q", "-b", "main"),
        ("config", "core.autocrlf", "false"),
        ("add", "-A"),
        ("commit", "-q", "--no-verify", "-m", "base"),
    ):
        assert git(*args).returncode == 0, args
    word = "HEAD:" + _slashed(folder.top / "outside" / "secret.txt")
    # The positive control: plain git looks the part up and says the file is there.
    control = git("show", word)
    assert "exists on disk" in control.stdout + control.stderr
    reply = agent_tools._tool_bash(folder.repo, f"git show {word}")
    assert reply == f"Error: {agent_tools._OUTSIDE}"
