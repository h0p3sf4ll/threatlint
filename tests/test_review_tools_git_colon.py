"""Feature: the command line's Bash tool and a git word that holds a colon.

git reads the part of a word after a colon as a path: <rev>:<path> in a tree, :<path> and
:<stage>:<path> in the index, and the pathspec magic :!<path>, :^<path>, :/<path> and
:(<magic>)<path>. When such a word names neither a revision nor a file, git's diagnosis looks the
part up on disk and prints whether it is there ("exists on disk, but not in 'HEAD'"), so a part
outside the folder tells whether any file exists. These scenarios pin the validator's verdicts on
such words: with made-up files in the test's own temporary folder, and with the Windows or the
POSIX reading forced on a root given as text, where every file-system call is answered by a
stand-in, so no share, namespace or device word reaches a real file-system call on any system. No
program starts.
"""

from __future__ import annotations

import ntpath
import os
import posixpath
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
# under .invalid): validator rows only, with the file system stood in for.
SHARE_WORDS = [
    "HEAD:\\\\host.invalid\\share\\x",
    "HEAD://host.invalid/share/x",
    ":0:\\\\host.invalid\\share\\x",
    "HEAD:\\\\?\\C:\\x",
    "HEAD:con",
    ":!//host.invalid/share/x",
    ":^\\\\host.invalid\\share\\x",
    ":///host.invalid/share/x",
    ":!\\\\.\\pipe\\x",
    ":!nul",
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
    on the text, which is what resolve() and is_relative_to decide for a path without links."""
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
    monkeypatch.setattr(agent_tools, "_windows_link_reaches_share", lambda root, full: False)

    def force(windows: bool) -> str:
        flavour, pure = (ntpath, PureWindowsPath) if windows else (posixpath, PurePosixPath)

        def contained(root: str, form: str):
            full = flavour.normpath(flavour.join(root, form))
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


def test_given_a_git_word_whose_part_after_a_colon_is_the_absolute_path_of_a_file_outside_the_folder_or_of_one_that_does_not_exist_when_validated_then_today_it_runs(
    folder,
):
    for name in ("secret.txt", "nothere.txt"):
        file = _slashed(folder.top / "outside" / name)
        for command in dict.fromkeys(_oracle_commands(file, _rooted(file))):
            assert _verdict(folder.repo, command) == "runs", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_whose_part_after_a_colon_is_the_absolute_path_of_a_file_outside_a_root_given_as_text_when_validated_with_a_forced_reading_then_today_it_runs(
    text_reading, windows
):
    root = text_reading.force(windows)
    file = WINDOWS_FILE if windows else POSIX_FILE
    commands = _oracle_commands(file, _rooted(file)) + [
        f"git show :{file}",
        f"git log --oneline :{file}",
        f"git log --oneline :/{file}",
    ]
    for command in dict.fromkeys(commands):
        assert _verdict(root, command) == "runs", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_whose_part_after_a_colon_is_a_windows_path_that_leaves_the_folder_when_validated_with_a_forced_reading_then_today_it_runs(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in BACKSLASHED + ["git log --oneline 'HEAD:C:\\tl-fake\\outside\\secret.txt'"]:
        assert _verdict(root, command) == "runs", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_whose_part_after_a_colon_names_a_share_a_namespace_or_a_device_when_validated_with_a_forced_reading_then_today_it_runs(
    text_reading, windows
):
    root = text_reading.force(windows)
    for word in SHARE_WORDS:
        assert _verdict(root, f"git log '{word}'") == "runs", word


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
def test_given_a_search_pattern_that_holds_a_url_as_a_git_word_of_its_own_when_validated_with_a_forced_reading_then_today_it_runs(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in PATTERNS:
        assert _verdict(root, command) == "runs", command


def test_given_a_git_word_whose_part_after_a_colon_goes_through_a_link_in_the_folder_to_a_folder_outside_it_when_validated_then_today_it_runs(
    folder,
):
    link = folder.top / "repo" / "lnk"
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(folder.top / "outside"), str(link))
    else:
        link.symlink_to(folder.top / "outside", target_is_directory=True)
    for command in ("git show HEAD:lnk/secret.txt", "git log --oneline :0:lnk/nothere.txt"):
        assert _verdict(folder.repo, command) == "runs", command
