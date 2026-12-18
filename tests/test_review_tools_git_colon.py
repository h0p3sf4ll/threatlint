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
import time
from pathlib import Path, PurePosixPath, PureWindowsPath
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
# git's empty short magic before a share, a namespace or a device on Windows (hosts only under
# .invalid), with its verdict on Linux and macOS, where only a part that starts with a slash is
# absolute and a backslash is part of a name.
EMPTY_MAGIC_SHARE_WORDS = [
    ("::" + "//host.invalid/share/x", "outside"),
    ("::\\\\host.invalid\\share\\x", "runs"),
    ("::\\\\?\\C:\\x", "runs"),
]
# Words with git's short magic or a later colon that an agent writes honestly (the command line
# refuses every git log -L word with the option sentence).
STILL_RUN = [
    "git ls-files ::src/a.txt",
    "git ls-files :src/a.txt",
    "git show :0:src/a.txt",
    "git log ':/fix bug'",
    "git log ':/fix: typo'",
    "git grep -n 'std::string'",
    "git grep 'localhost:8080'",
    "git grep 'fe80::1'",
]
# Search patterns whose part after a colon reads on Windows as a drive-relative path (x:0:0) or a
# device name (con, aux.x), given to git as words of their own (the value of -e and of --grep
# included). git can read any such word as <revision>:<path>, and a branch may be named root.
WINDOWS_COSTS = [
    "git grep 'root:x:0:0'",
    "git grep -n 'nobody:x:'",
    "git grep 'a:b:c'",
    "git grep 'li:a:hover'",
    "git grep -n 'ns::a::b'",
    "git grep -n 'std::a::b'",
    "git log --grep 'fix:a:b'",
    "git grep 'id:con'",
    "git grep 'type:aux.x'",
    "git grep -e 'root:x:0:0'",
]
# One search pattern of up to 8,000 characters that holds thousands of colons.
LONG_COLON_RUNS = [
    "git grep 'x" + ":y/" * 2600 + "'",
    "git grep 'x" + ":" * 7900 + "'",
    "git grep 'x" + ":ab" * 2600 + "'",
    "git grep 'x" + ":src/" * 1500 + "'",
    "git grep 'x" + ":../" * 1900 + "'",
]


# git -L words that name a file in the folder: git log's and git show's -L reads <range>:<path>,
# git grep's -L is a flag (the files without a match) and git blame's -L takes lines only. The
# command line refuses every word that starts with "-L" as an unsafe option.
LINE_RANGES_IN_THE_FOLDER = [
    "git log -L1,2:src/a.txt",
    "git log -L 1,2:src/a.txt",
    "git log '-L1,2:src\\a.txt'",
    "git log -L :main:src/a.txt",
    "git log '-L:main:src\\a.txt'",
    "git log -L '/re/,+1:src/a.txt'",
    "git log -L '^:main:src/a.txt'",
    "git grep -L pattern",
    "git grep -L -e pattern",
    "git grep -L -e'root:x:0:0'",
    "git grep -L -e 'root:x:0:0'",
    "git blame -L 1,2 src/a.txt",
    "git blame -L :main src/a.txt",
]
# On Windows, git words whose part after a colon is a rooted path, or a drive path on another drive
# than the root's: git reads a rooted path on the root's drive.
ROOTED_AND_OTHER_DRIVE_WORDS = [
    "git show HEAD:/x/y",
    "git log HEAD:/x/y",
    "git show 'HEAD:\\x\\y'",
    "git show HEAD:Z:/x/y",
]
# On Windows, git words whose part after a colon that follows a letter is a share (two separators,
# in either spelling), climbs above the drive's root, or names another drive's root folder, and a
# rooted part after a digit: each is refused by the rule for its part, whatever the letter.
LETTER_COLON_EDGE_WORDS = [
    "git show HEAD://host.invalid/share/x",
    "git show 'HEAD:\\\\host.invalid\\share\\x'",
    "git show 'HEAD:/\\host.invalid\\share\\x'",
    "git show HEAD:/../x",
    "git show main:/x",
    "git show v1:/x",
]


def _line_range_words(file: str) -> list[str]:
    """git log's and git show's -L whose path is a Windows path outside the folder (backslashes):
    attached, separate and starting with "-", after a function name, rooted, and a range that
    starts with "-"."""
    rooted = _rooted(file)
    return [
        f"git log '-L1,2:{file}'",
        f"git log -L '-1,2:{file}'",
        f"git log '-L:func:{file}'",
        f"git log '-L:func:{rooted}'",
        f"git log '-L-1,2:{file}'",
        f"git show '-L1,2:{file}'",
    ]


def _cluster_line_range_words(file: str) -> list[str]:
    """git log's -L after -q in one short-option cluster (-qL), attached and separate, whose path is
    outside the folder: the command line's unsafe-option rule refuses only words that start with
    "-L"."""
    return [f"git log '-qL1,2:{file}'", f"git log -qL '-1,2:{file}'"]


def _swallowed_line_range_words(file: str) -> list[str]:
    """git log's and git show's -L after an option that takes the next word (--decorate-refs and
    --decorate-refs-exclude), whose path is outside the folder: git gives the first -L to that
    option as its value, and the second -L takes '-1,2:<file>', also after -q in one short-option
    cluster (-qL)."""
    return [
        f"git log --oneline --decorate-refs -L -L '-1,2:{file}'",
        f"git log --decorate-refs-exclude -L -L '-1,2:{file}'",
        f"git show --decorate-refs -L -L '-1,2:{file}'",
        f"git log --decorate-refs -qL -L '-1,2:{file}'",
    ]


def _drive_path_commands(file: str) -> list[str]:
    """On Windows, git words that name a file by its drive-absolute path (forward slashes): after
    "--", to git blame and after a revision, in forward slashes and in backslashes, and with the
    drive letter in lower case."""
    back = file.replace("/", "\\")
    lower = file[0].lower() + file[1:]
    return [
        f"git log -- {file}",
        f"git log -- '{back}'",
        f"git blame {file}",
        f"git blame '{back}'",
        f"git show HEAD:{file}",
        f"git show 'HEAD:{back}'",
        f"git log -- {lower}",
        f"git show HEAD:{lower}",
    ]


def _empty_magic_commands(file: str) -> list[str]:
    """git's empty short magic for the absolute path of a file: git's parse_short_magic reads ':',
    a run of '/', '!' and '^' that may be empty, and one optional ':', so '::<path>' is the
    pathspec <path>. git looks up each folder of such a path and answers otherwise when one is
    missing ("Invalid path ... No such file or directory" against "is outside repository")."""
    return [
        f"git ls-files ::{file}",
        f"git log --oneline -- ::{file}",
        f"git grep x -- ::{file}",
        f"git status ::{file}",
        f"git ls-tree HEAD ::{file}",
        f"git diff -- ::{file}",
    ]


def _line_log_commands(file: str) -> list[str]:
    """git log -L words whose path follows the function name, after the second colon."""
    return [
        f"git log -L :func:{file}",
        f"git log -L ':/xy:{file}'",
        f"git log -L ':!xy:{file}'",
        f"git log -L ':f\\:x:{file}'",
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
    path a stand-in was asked about is kept in .asked.

    No check reads a link (os.readlink) or resolves a path other than the root (os.path.realpath)
    here: a walk that leaves the root's own names asks for the root the checks use. Each such call
    a check makes is kept and answered on the text (no link; the path as given), and the row fails
    after both stand-ins are gone if a check made another. A stand-in that failed the row itself
    was called again by pytest's own report of the failure, whose traceback code calls
    os.path.realpath, and the session ended with INTERNALERROR."""
    asked: list[str] = []
    followed: list[str] = []
    # Set while the checks run (_validated_bash): pytest's own calls are not kept.
    checking: list[bool] = []

    def missing(path, *args, **kwargs):
        asked.append(os.fspath(path))
        raise FileNotFoundError(2, "answered on text", os.fspath(path))

    def absent(path) -> bool:
        asked.append(os.fspath(path))
        return False

    def no_link(path, *args, **kwargs):
        if checking:
            followed.append(f"readlink {os.fspath(path)}")
        raise OSError(22, "answered on text: no link", os.fspath(path))

    def as_given(path, *args, **kwargs):
        if checking:
            followed.append(f"realpath {os.fspath(path)}")
        return os.fspath(path)

    validated = agent_tools._validated_bash

    def checked(*args, **kwargs):
        checking.append(True)
        try:
            return validated(*args, **kwargs)
        finally:
            checking.pop()

    monkeypatch.setattr(os, "stat", missing)
    monkeypatch.setattr(os, "lstat", missing)
    # A newer pathlib asks os.path.exists (on Windows a C function that never calls os.stat).
    for name in ("exists", "lexists", "isfile", "isdir"):
        monkeypatch.setattr(os.path, name, absent)
    links = pytest.MonkeyPatch()
    links.setattr(os, "readlink", no_link)
    links.setattr(os.path, "realpath", as_given)
    monkeypatch.setattr(agent_tools, "_validated_bash", checked)
    monkeypatch.setattr(agent_tools.subprocess, "run", lambda *a, **k: pytest.fail("started"))

    def no_share(root: str, full: str) -> bool:
        asked.append(full)
        return False

    monkeypatch.setattr(agent_tools, "_windows_link_reaches_share", no_share)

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
        root = "C:\\tl-fake\\repo" if windows else "/tl-fake/repo"
        roots.append(f"realpath {os.fspath(Path(root))}")
        return root

    roots: list[str] = []
    yield SimpleNamespace(force=force, asked=asked)
    links.undo()
    assert [call for call in followed if call not in roots] == [], followed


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
        ([":C:/x"], ["C:/x", "/x"]),
        ([":0:src/a.txt"], ["src/a.txt", "0:src/a.txt"]),
        ([":3:/x"], ["/x", "3:/x"]),
        ([":!/x"], ["/x", "x"]),
        ([":^/x"], ["/x", "x"]),
        (["://x"], ["/x", "x"]),
        ([":/C:/x"], ["C:/x", "/x"]),
        ([":!:/x"], [":/x", "/x"]),
        ([":/fix bug"], ["fix bug"]),
        ([":(top)/x"], ["/x"]),
        ([":(glob)src/**/*.txt"], ["src/**/*.txt"]),
        ([":(top"], []),
        (["HEAD@{2026-01-01 10:00}"], ["00}"]),
        (["HEAD^{/fix: typo}"], [" typo}"]),
        (["HEAD", "HEAD:", ":", ":0:", ":!"], ["0:"]),
        (["--format=%h:%s", "-e", "a:b"], ["b"]),
        (["-x:/y", "--", "-z:/w", "--", "v:/u"], ["/w", "/u"]),
    ],
)
def test_given_git_words_when_their_path_parts_are_read_then_each_word_that_does_not_start_with_a_dash_and_each_after_a_standalone_end_of_options_marker_gives_the_part_after_each_colon_the_stage_or_the_magic_on_every_system(
    words, parts
):
    assert agent_tools._git_colon_path_parts(words) == parts


@pytest.mark.parametrize(
    ("word", "parts"),
    [
        ("::/x", [":/x", "/x"]),
        ("::src/a.txt", [":src/a.txt", "src/a.txt"]),
        (":!::/x", ["::/x", ":/x", "/x"]),
        (":func:/x", ["func:/x", "/x"]),
        (":/xy:/x", ["xy:/x", "/x"]),
        (":f\\:x:/y", ["f\\:x:/y", "x:/y", "/y"]),
        (":(top):/x", [":/x", "/x"]),
        (":(attr:a)x", ["x", "a)x"]),
        (":/fix: typo", ["fix: typo", " typo"]),
    ],
)
def test_given_a_git_word_that_starts_with_a_colon_when_its_path_parts_are_read_then_it_also_gives_what_gits_short_magic_leaves_after_a_run_that_may_be_empty_and_the_part_after_each_later_colon_each_part_once_on_every_system(
    word, parts
):
    assert agent_tools._git_colon_path_parts([word]) == parts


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
    # The positive control: plain git looks the part up and says the file is there. git on Windows
    # first takes the whole word as a file name in the folder, and with core.longpaths off answers
    # "Filename too long" when the two are 260 characters or more (a deep TEMP).
    control = git("-c", "core.longpaths=true", "show", word)
    assert "exists on disk" in control.stdout + control.stderr
    reply = agent_tools._tool_bash(folder.repo, f"git show {word}")
    assert reply == f"Error: {agent_tools._OUTSIDE}"


def test_given_a_git_word_in_gits_empty_short_magic_that_names_the_absolute_path_of_a_file_outside_the_folder_or_of_one_that_does_not_exist_when_validated_then_the_outside_refusal_answers(
    folder,
):
    for name in ("secret.txt", "nothere.txt"):
        file = _slashed(folder.top / "outside" / name)
        for command in _empty_magic_commands(file):
            assert _verdict(folder.repo, command) == "outside", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_in_gits_empty_short_magic_that_names_the_absolute_path_of_a_file_outside_a_root_given_as_text_when_validated_with_a_forced_reading_then_the_outside_refusal_answers(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in _empty_magic_commands(WINDOWS_FILE if windows else POSIX_FILE):
        assert _verdict(root, command) == "outside", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_git_check_ignore_or_a_git_log_l_word_whose_path_follows_the_function_name_when_validated_with_a_forced_reading_then_the_command_line_refuses_it_as_before(
    text_reading, windows
):
    root = text_reading.force(windows)
    file = WINDOWS_FILE if windows else POSIX_FILE
    # The command line runs no git check-ignore, refuses an -L word whose path is outside on that
    # path's text first, and every other -L word as an unsafe option.
    assert _verdict(root, f"git check-ignore ::{file}") == "denied"
    for command in _line_log_commands(file):
        assert _verdict(root, command) == "outside", command
    assert _verdict(root, "git log -L :main:src/a.txt") == "option"


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_gits_empty_short_magic_before_a_share_a_namespace_or_a_device_when_validated_with_a_forced_reading_then_the_outside_refusal_answers_on_windows_before_the_part_is_looked_up(
    text_reading, windows
):
    root = text_reading.force(windows)
    for word, posix in EMPTY_MAGIC_SHARE_WORDS:
        text_reading.asked.clear()
        assert _verdict(root, f"git ls-files '{word}'") == ("outside" if windows else posix), word
        if windows:
            # Only places inside the folder were asked about: the part is refused on its text.
            assert all(
                PureWindowsPath(asked).is_relative_to(root) for asked in text_reading.asked
            ), (word, text_reading.asked)


def test_given_a_git_word_with_gits_short_magic_or_a_later_colon_that_names_a_place_inside_the_folder_a_search_or_an_address_when_validated_then_it_runs(
    folder,
):
    for command in STILL_RUN:
        assert _verdict(folder.repo, command) == "runs", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_with_gits_short_magic_or_a_later_colon_that_names_a_place_inside_the_folder_a_search_or_an_address_when_validated_with_a_forced_reading_then_it_runs(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in STILL_RUN:
        assert _verdict(root, command) == "runs", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_search_pattern_whose_part_after_a_colon_reads_as_a_drive_relative_path_or_a_device_name_on_windows_when_validated_with_a_forced_reading_then_the_outside_refusal_answers_on_windows_and_it_runs_on_posix_and_the_pattern_attached_to_e_runs_everywhere(
    text_reading, windows
):
    root = text_reading.force(windows)
    # The costs of the colon rule on Windows.
    for command in WINDOWS_COSTS:
        assert _verdict(root, command) == ("outside" if windows else "runs"), command
    assert _verdict(root, "git grep -e'root:x:0:0'") == "runs"


@pytest.fixture
def scratch_git(folder):
    """The folder made a scratch repository with one commit, and git there with no system
    configuration, an empty global one of its own and a private HOME."""
    home = folder.top / "home"
    home.mkdir()
    empty = folder.top / "empty-global"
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
    return git


@pytest.mark.skipif(shutil.which("git") is None, reason="no git on PATH")
def test_given_a_scratch_repository_a_folder_outside_it_and_a_folder_that_does_not_exist_when_plain_git_lists_gits_empty_short_magic_for_each_then_the_answers_differ_and_the_validator_refuses_both(
    folder, scratch_git
):
    there = "::" + _slashed(folder.top / "outside" / "z")
    missing = "::" + _slashed(folder.top / "missing" / "z")

    def answer(word: str) -> str:
        result = scratch_git("ls-files", word)
        return result.stdout + result.stderr

    # The positive control: plain git looks each folder up and says when one is missing.
    assert "outside repository" in answer(there)
    assert "outside repository" not in answer(missing)
    for word in (there, missing):
        assert _verdict(folder.repo, f"git ls-files {word}") == "outside", word


def test_given_git_words_that_give_the_same_part_after_a_colon_when_their_path_parts_are_read_then_the_part_is_given_once_on_every_system():
    words = ["HEAD:src/a.txt", "v1:src/a.txt", "HEAD~1:src/a.txt"]
    assert agent_tools._git_colon_path_parts(words) == ["src/a.txt"]


def _honest_words(count: int) -> str:
    """count git words inside the folder, one colon each."""
    return " ".join(["HEAD:src/a.txt"] * count)


def test_given_git_words_that_hold_65_colons_in_all_when_validated_then_the_outside_refusal_answers_and_honest_words_inside_the_folder_that_hold_64_run(
    folder,
):
    assert _verdict(folder.repo, f"git show {_honest_words(64)}") == "runs"
    assert _verdict(folder.repo, f"git show {_honest_words(65)}") == "outside"


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_git_words_that_hold_65_colons_in_all_when_validated_with_a_forced_reading_then_the_outside_refusal_answers_before_their_parts_are_looked_up(
    text_reading, windows
):
    root = text_reading.force(windows)
    part = "C:\\tl-fake\\repo\\src\\a.txt" if windows else "/tl-fake/repo/src/a.txt"
    assert _verdict(root, f"git show {_honest_words(64)}") == "runs"
    assert part in text_reading.asked
    text_reading.asked.clear()
    assert _verdict(root, f"git show {_honest_words(65)}") == "outside"
    assert part not in text_reading.asked, text_reading.asked


def _asked_inside(asked: str, root: str, windows: bool) -> bool:
    """Whether a path a stand-in was asked about is inside the root given as text (a Path of the
    POSIX reading is spelled with backslashes on a Windows host)."""
    if windows:
        return PureWindowsPath(asked).is_relative_to(root)
    return PurePosixPath(asked.replace("\\", "/")).is_relative_to(root)


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_a_git_word_whose_part_after_a_colon_names_a_drive_path_outside_a_root_given_as_text_when_validated_with_a_forced_reading_then_the_outside_refusal_answers_before_anything_outside_the_folder_is_looked_up(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in ("git show HEAD:Z:/x/y", "git ls-files ':!Z:/x/y'"):
        text_reading.asked.clear()
        assert _verdict(root, command) == "outside", command
        assert all(_asked_inside(asked, root, windows) for asked in text_reading.asked), (
            command,
            text_reading.asked,
        )


def test_given_a_git_option_whose_value_holds_more_than_64_colons_when_validated_then_it_runs_as_the_colons_of_words_the_colon_rule_does_not_judge_are_not_counted(
    folder,
):
    for command in ("git log -1 --format=" + "%h:" * 70 + "%s", "git grep -e" + "a:" * 70 + "b"):
        assert _verdict(folder.repo, command) == "runs", command


def test_given_a_git_word_of_up_to_8000_characters_that_holds_thousands_of_colons_when_validated_then_the_outside_refusal_answers_within_a_second(
    folder,
):
    for command in LONG_COLON_RUNS:
        started = time.perf_counter()
        verdict = _verdict(folder.repo, command)
        took = time.perf_counter() - started
        assert verdict == "outside", command[:40]
        assert took < 1, (command[:40], took)


def test_given_git_log_or_git_show_l_with_a_range_of_a_file_in_the_folder_git_grep_l_or_git_blame_l_when_validated_then_the_command_line_refuses_it_as_an_unsafe_option_as_before(
    folder,
):
    for command in LINE_RANGES_IN_THE_FOLDER:
        # On Windows a pattern word with a drive-relative part is refused on its text first.
        refused = "outside" if WINDOWS and command.endswith("-e 'root:x:0:0'") else "option"
        assert _verdict(folder.repo, command) == refused, command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_git_log_or_git_show_l_with_a_range_of_a_file_in_the_folder_git_grep_l_or_git_blame_l_when_validated_with_a_forced_reading_then_the_command_line_refuses_it_as_an_unsafe_option_as_before(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in LINE_RANGES_IN_THE_FOLDER:
        refused = "outside" if windows and command.endswith("-e 'root:x:0:0'") else "option"
        assert _verdict(root, command) == refused, command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_git_log_or_git_show_l_whose_path_is_a_windows_path_outside_a_root_given_as_text_existing_or_not_when_validated_with_a_forced_reading_then_the_command_line_refuses_it_as_an_unsafe_option_or_a_share_as_outside_before_anything_outside_the_folder_is_looked_up(
    text_reading, windows
):
    root = text_reading.force(windows)
    outside = "C:\\tl-fake\\outside"
    words = [
        *_line_range_words(f"{outside}\\secret.txt\\z"),
        *_line_range_words(f"{outside}\\nothere\\z"),
        f"git log '-L-1,2:{outside}\\secret.txt\\..'",
        f"git log '-L-1,2:{outside}\\nothere\\..'",
    ]
    for command in words:
        text_reading.asked.clear()
        # On Windows the path is refused on its text before the option.
        assert _verdict(root, command) == ("outside" if windows else "option"), command
        assert all(_asked_inside(asked, root, windows) for asked in text_reading.asked), (
            command,
            text_reading.asked,
        )
    share = "git log '-L1,2:\\\\host.invalid\\share\\x'"
    text_reading.asked.clear()
    assert _verdict(root, share) == ("outside" if windows else "option")
    assert all(_asked_inside(asked, root, windows) for asked in text_reading.asked)


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_git_log_or_git_show_l_after_an_option_that_takes_the_next_word_whose_path_is_outside_a_root_given_as_text_existing_or_not_when_validated_with_a_forced_reading_then_the_outside_refusal_answers(
    text_reading, windows
):
    root = text_reading.force(windows)
    file = WINDOWS_FILE if windows else POSIX_FILE
    commands = [
        *_swallowed_line_range_words(f"{file}/z"),
        *_swallowed_line_range_words(file.replace("secret.txt", "nothere/z")),
    ]
    if windows:
        commands += [
            *_swallowed_line_range_words("C:\\tl-fake\\outside\\nothere\\z"),
            "git log --decorate-refs -L -L '-1,2:\\Users\\nothere\\z'",
        ]
    for command in commands:
        assert _verdict(root, command) == "outside", command


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_git_log_l_with_a_range_of_a_file_in_the_folder_alone_or_after_an_option_that_takes_the_next_word_when_validated_with_a_forced_reading_then_the_command_line_refuses_it_as_an_unsafe_option_as_before(
    text_reading, windows
):
    root = text_reading.force(windows)
    for command in ("git log -L 1,2:src/a.txt", "git log --decorate-refs -L -L 1,2:src/a.txt"):
        assert _verdict(root, command) == "option", command


def test_given_a_git_word_that_names_a_file_outside_a_root_given_as_text_by_its_drive_absolute_path_after_a_revision_or_a_rooted_path_or_another_drive_after_a_colon_when_validated_with_the_windows_reading_forced_then_the_outside_refusal_answers_and_a_word_after_a_revision_before_anything_outside_the_folder_is_looked_up(
    text_reading,
):
    root = text_reading.force(True)
    for name in ("secret.txt", "nothere.txt"):
        for command in _drive_path_commands(f"C:/tl-fake/outside/{name}"):
            text_reading.asked.clear()
            assert _verdict(root, command) == "outside", command
            if command.startswith("git show"):
                assert all(_asked_inside(asked, root, True) for asked in text_reading.asked), (
                    command,
                    text_reading.asked,
                )
    for command in ("git log -- Z:/x/y", "git blame Z:/x/y"):
        assert _verdict(root, command) == "outside", command
    for command in ROOTED_AND_OTHER_DRIVE_WORDS:
        text_reading.asked.clear()
        assert _verdict(root, command) == "outside", command
        assert all(_asked_inside(asked, root, True) for asked in text_reading.asked), (
            command,
            text_reading.asked,
        )


@pytest.mark.skipif(not WINDOWS, reason="drive letters are read only on Windows")
def test_given_a_git_word_that_names_a_file_outside_the_folder_existing_or_not_by_its_drive_absolute_path_when_validated_on_windows_then_the_outside_refusal_answers(
    folder,
):
    for name in ("secret.txt", "nothere.txt"):
        for command in _drive_path_commands(_slashed(folder.top / "outside" / name)):
            assert _verdict(folder.repo, command) == "outside", command
    for command in ROOTED_AND_OTHER_DRIVE_WORDS:
        assert _verdict(folder.repo, command) == "outside", command


def test_given_a_git_word_whose_part_after_a_colon_that_follows_a_letter_is_a_share_climbs_above_the_drive_root_or_names_another_drive_or_whose_rooted_part_follows_a_digit_when_validated_with_the_windows_reading_forced_then_the_outside_refusal_answers_before_anything_outside_the_folder_is_looked_up(
    text_reading,
):
    root = text_reading.force(True)
    for command in LETTER_COLON_EDGE_WORDS:
        text_reading.asked.clear()
        assert _verdict(root, command) == "outside", command
        assert all(_asked_inside(asked, root, True) for asked in text_reading.asked), (
            command,
            text_reading.asked,
        )
    # Judged on its colon part's text too (the row below).
    assert _verdict(root, "git log -- C:/../x") == "outside"


def test_given_git_log_with_a_drive_path_outside_a_root_given_as_text_after_a_double_dash_or_git_blame_with_one_when_validated_with_the_windows_reading_forced_then_the_outside_refusal_answers_before_anything_outside_the_folder_is_looked_up(
    text_reading,
):
    root = text_reading.force(True)
    for command in ("git log -- Z:/x/y", "git blame Z:/x/y", "git log -- C:/../x"):
        text_reading.asked.clear()
        assert _verdict(root, command) == "outside", command
        assert all(_asked_inside(asked, root, True) for asked in text_reading.asked), (
            command,
            text_reading.asked,
        )


def test_given_a_git_word_that_names_a_file_in_a_root_given_as_text_by_its_drive_absolute_path_when_validated_with_the_windows_reading_forced_then_it_runs_and_nothing_outside_the_folder_is_looked_up(
    text_reading,
):
    root = text_reading.force(True)
    for name in ("a.txt", "nothere.txt"):
        for command in _drive_path_commands(f"C:/tl-fake/repo/src/{name}"):
            text_reading.asked.clear()
            assert _verdict(root, command) == "runs", command
            assert all(_asked_inside(asked, root, True) for asked in text_reading.asked), (
                command,
                text_reading.asked,
            )


@pytest.mark.skipif(not WINDOWS, reason="drive letters are read only on Windows")
def test_given_a_git_word_that_names_a_file_in_the_folder_existing_or_not_by_its_drive_absolute_path_when_validated_on_windows_then_it_runs(
    folder,
):
    for name in ("a.txt", "nothere.txt"):
        for command in _drive_path_commands(_slashed(os.path.join(folder.repo, "src", name))):
            assert _verdict(folder.repo, command) == "runs", command


def test_given_a_folder_that_holds_a_git_entry_reached_through_a_link_when_the_review_tools_root_is_chosen_then_it_is_the_folders_final_path_so_a_rooted_part_after_a_letter_is_judged_on_the_drive_git_reads_it_on(
    tmp_path, monkeypatch
):
    from threatlint import cli

    real = tmp_path / "real"
    (real / ".git").mkdir(parents=True)
    link = tmp_path / "link"
    if WINDOWS:
        import _winapi

        _winapi.CreateJunction(str(real), str(link))
    else:
        link.symlink_to(real, target_is_directory=True)
    monkeypatch.chdir(link)
    final = os.path.realpath(real)
    assert cli._review_root() == (final.replace(os.sep, "/") if WINDOWS else final)


@pytest.mark.parametrize(
    ("word", "parts"),
    [
        ("C:/etc/x", ["C:/etc/x"]),
        ("HEAD:C:/etc/x", ["C:/etc/x"]),
        ("c:/etc/x", ["c:/etc/x"]),
        ("HEAD:C:\\etc\\x", ["C:\\etc\\x"]),
        ("HEAD:/x/y", ["D:/x/y"]),
        ("HEAD:\\x", ["D:\\x"]),
        ("HEAD:Z:/x/y", ["Z:/x/y"]),
        ("main:/x", ["n:/x"]),
        (":C:/x", ["C:/x"]),
        (":/C:/x", ["C:/x"]),
        ("v1:/x", ["/x"]),
        (":!/x", ["/x", "x"]),
        (":0:/x", ["/x", "0:/x"]),
        ("::/x", [":/x", "/x"]),
        (":(top)/x", ["/x"]),
        ("HEAD://host.invalid/share", ["//host.invalid/share"]),
        ("HEAD:/\\host.invalid\\share", ["/\\host.invalid\\share"]),
        ("HEAD:a:b", ["a:b", "b"]),
        ("HEAD:src/a.txt", ["src/a.txt"]),
    ],
)
def test_given_a_git_word_whose_part_after_a_colon_that_follows_a_letter_is_a_rooted_path_when_its_path_parts_are_read_for_windows_then_the_part_is_the_drive_path_the_letter_the_colon_and_the_part_spell(
    word, parts
):
    assert agent_tools._git_colon_path_parts([word], "", True) == parts


def test_given_a_git_word_that_starts_with_a_drive_letter_and_a_colon_when_its_path_parts_are_read_then_the_part_after_the_colon_is_the_rooted_path_on_every_system():
    assert agent_tools._git_colon_path_parts(["C:/etc/x"]) == ["/etc/x"]
    assert agent_tools._git_colon_path_parts(["HEAD:C:/etc/x"]) == ["C:/etc/x", "/etc/x"]


def test_given_git_show_c_etc_x_a_name_in_a_root_given_as_text_whose_part_after_the_colon_is_the_absolute_path_etc_x_when_validated_with_the_posix_reading_forced_then_the_outside_refusal_answers_before_anything_outside_the_folder_is_looked_up(
    text_reading,
):
    root = text_reading.force(False)
    assert _verdict(root, "git show C:/etc/x") == "outside"
    assert all(_asked_inside(asked, root, False) for asked in text_reading.asked), (
        text_reading.asked
    )


@pytest.mark.parametrize(
    ("words", "subcommand", "parts"),
    [
        (["-L1,2:x/y"], "log", ["x/y"]),
        (["-L", "-1,2:/x"], "log", ["/x"]),
        (["-L", "1,2:x", "HEAD:y"], "show", ["x", "y"]),
        (["-L:f:/x"], "log", ["f:/x", "/x"]),
        (["-qL1,2:/x"], "log", ["/x"]),
        (["-qqL", "-1,2:/x"], "show", ["/x"]),
        (["-L", "--", "-x:/u"], "log", ["/u"]),
        (["-L"], "log", []),
        (["-sL1,2:/x", "-pL1,2:/y", "-n1L1,2:/z"], "log", []),
        (["-L1,2:/x"], "blame", []),
        (["-L", "-e", "a:b"], "grep", ["b"]),
        (["-L", "-eroot:x:0:0"], "grep", []),
        (["-L1,2:/x"], "", []),
    ],
)
def test_given_git_logs_or_git_shows_l_with_a_value_when_its_path_parts_are_read_then_the_value_attached_or_the_next_word_whatever_its_first_character_also_after_q_in_one_cluster_is_judged_as_a_word_gits_grep_l_takes_none_and_other_clusters_are_not_l_on_every_system(
    words, subcommand, parts
):
    assert agent_tools._git_colon_path_parts(words, subcommand) == parts


@pytest.mark.parametrize("windows", [False, True], ids=["posix", "windows"])
@pytest.mark.parametrize(
    ("words", "subcommand", "parts"),
    [
        (["--oneline", "--decorate-refs", "-L", "-L", "-1,2:/x"], "log", ["/x"]),
        (["--decorate-refs-exclude", "-L", "-L", "-1,2:/x"], "log", ["/x"]),
        (["--decorate-refs", "-L", "-L", "-1,2:/x"], "show", ["/x"]),
        (["--decorate-refs", "-qL", "-L", "-1,2:/x"], "log", ["/x"]),
        (["--decorate-refs", "-L", "-qL", "-1,2:/x"], "log", ["/x"]),
        (["--decorate-refs", "-L", "-L", "1,2:x"], "log", ["x"]),
        (["-L", "-L", "-L", "-1,2:/x"], "show", ["/x"]),
    ],
)
def test_given_git_logs_or_git_shows_bare_l_whose_next_word_starts_with_a_dash_when_its_path_parts_are_read_then_that_word_is_judged_as_the_value_and_is_still_read_as_a_word_of_its_own_so_an_l_or_ql_there_judges_its_own_next_word_also_after_an_option_that_takes_the_next_word_in_both_readings_on_every_system(
    words, subcommand, parts, windows
):
    assert agent_tools._git_colon_path_parts(words, subcommand, windows) == parts


def test_given_git_logs_l_after_an_option_that_takes_the_next_word_whose_value_is_a_rooted_windows_path_when_its_path_parts_are_read_in_the_windows_reading_then_the_rooted_path_is_judged_on_every_system():
    words = ["--decorate-refs", "-L", "-L", "-1,2:\\Users\\nothere\\z"]
    assert agent_tools._git_colon_path_parts(words, "log", True) == ["\\Users\\nothere\\z"]


@pytest.mark.parametrize("windows", [True, False], ids=["windows", "posix"])
def test_given_git_logs_l_after_q_in_one_cluster_whose_path_is_outside_a_root_given_as_text_existing_or_not_when_validated_with_a_forced_reading_then_the_outside_refusal_answers(
    text_reading, windows
):
    root = text_reading.force(windows)
    file = WINDOWS_FILE if windows else POSIX_FILE
    missing = file.replace("secret.txt", "nothere/z")
    for command in _cluster_line_range_words(file) + _cluster_line_range_words(missing):
        assert _verdict(root, command) == "outside", command


def test_given_git_logs_l_after_q_in_one_cluster_whose_path_is_outside_the_folder_existing_or_not_when_validated_then_the_outside_refusal_answers(
    folder,
):
    for name in ("secret.txt", "nothere/z"):
        file = _slashed(folder.top / "outside" / name)
        for command in _cluster_line_range_words(file):
            assert _verdict(folder.repo, command) == "outside", command


def test_given_git_logs_or_git_shows_l_after_one_or_more_q_in_one_cluster_with_a_range_of_a_file_in_the_folder_existing_or_not_when_validated_then_the_unsafe_option_refusal_answers_as_for_every_l_word(
    folder,
):
    for subcommand in ("log", "show"):
        for word in ("-qL1,2:src/a.txt", "-qqL1,2:src/a.txt", "-qL1,2:src/nothere.txt"):
            command = f"git {subcommand} {word}"
            assert _verdict(folder.repo, command) == "option", command
        for words in ("-qL 1,2:src/a.txt", "-qqL :main:src/a.txt", "-qL '/re/,+1:src/a.txt'"):
            command = f"git {subcommand} {words}"
            assert _verdict(folder.repo, command) == "option", command


def test_given_git_logs_l_after_q_in_one_cluster_whose_path_is_outside_the_folder_when_validated_then_the_outside_refusal_answers_first_as_the_colon_rule_judges_its_value(
    folder,
):
    outside = _slashed(folder.top / "outside" / "secret.txt")
    for command in (f"git log -qL1,2:{outside}", f"git show -qL '1,2:{outside}'"):
        assert _verdict(folder.repo, command) == "outside", command


def test_given_git_grep_l_after_q_in_one_cluster_or_git_log_q_alone_when_validated_then_it_runs_as_before(
    folder,
):
    for command in ("git grep -qL pattern", "git grep -qL -e pattern", "git log -q --oneline"):
        assert _verdict(folder.repo, command) == "runs", command


def test_given_git_words_inside_the_folder_that_hold_64_colons_in_all_and_git_logs_l_after_q_with_a_range_in_the_folder_when_validated_then_the_outside_refusal_answers_as_the_colons_of_ls_value_count(
    folder,
):
    # Within the bound the -qL word is refused as an unsafe option, as every -L word is.
    assert _verdict(folder.repo, f"git log {_honest_words(63)} -qL1,2:src/a.txt") == "option"
    assert _verdict(folder.repo, f"git log {_honest_words(64)} -qL1,2:src/a.txt") == "outside"
