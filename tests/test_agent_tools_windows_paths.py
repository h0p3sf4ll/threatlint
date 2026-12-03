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
import shlex
import stat
from pathlib import Path
from types import SimpleNamespace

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
        # A reserved device name that is not the last name opens nothing special.
        (
            "grep 'http://con.example.com/x' src/app.py",
            ["grep", "http://con.example.com/x", "src/app.py"],
        ),
        (
            "grep 'https://example.com/aux/x' src/app.py",
            ["grep", "https://example.com/aux/x", "src/app.py"],
        ),
        ("cat src/con/x", ["cat", "src/con/x"]),
        # A file named by a value attached to an option.
        ("grep --file=src/app.py x src/app.py", ["grep", "--file=src/app.py", "x", "src/app.py"]),
        ("grep -fsrc/app.py src/app.py", ["grep", "-fsrc/app.py", "src/app.py"]),
        # Listings that report a link without following it (lstat).
        ("ls -l src", ["ls", "-l", "src"]),
        ("ls -p src", ["ls", "-p", "src"]),
        ("find . -type l", ["find", ".", "-type", "l"]),
        ("find . -printf '%p %y'", ["find", ".", "-printf", "%p %y"]),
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


# The pure reading takes the root as text only; this made-up root is never looked up.
ROOT = r"C:\tl-fake\repo"
SHARE_NAMESPACE_DEVICE = [
    r"\\host.invalid\share\x",
    "//host.invalid/share/x",
    r"\/host.invalid/share/x",
    r"/\host.invalid\share\x",
    r"\\?\C:\x",
    r"\\?\UNC\host.invalid\share\x",
    r"\\.\pipe\x",
    r"\\.\C:\x",
    r"\??\C:\x",
    "/??/C:/x",
    "//?/C:/x",
    "//./pipe/x",
    "NUL",
    "nul",
    "CON",
    "PRN",
    "AUX",
    "COM1",
    "COM0",
    "LPT9",
    "COM" + chr(0xB9),
    "CONIN$",
    "CONOUT$",
    "nul.txt",
    "NUL.tar.gz",
    "NUL:",
    "nul ",
    "nul.",
    r"src\NUL",
    "src/nul.txt",
    "C:NUL",
    # The last name the word leaves once "." and ".." are applied.
    r"NUL\.",
    "x/NUL/.",
    "x/../con",
]


@pytest.mark.parametrize(
    "word",
    [
        "src/con/x",
        "con/x",
        r"src\aux\x",
        "lpt1.txt/x",
        "x/nul/..",
        "http://con.example.com/x",
        "https://example.com/aux/x",
    ],
)
def test_given_a_device_name_that_is_not_the_last_name_when_read_for_windows_then_it_is_not_refused(
    word,
):
    assert agent_tools._windows_reading(ROOT, word) is not None


@pytest.mark.parametrize("word", SHARE_NAMESPACE_DEVICE)
def test_given_a_word_that_names_a_share_namespace_or_device_when_read_for_windows_then_it_is_refused_on_every_system(
    word,
):
    assert agent_tools._windows_reading(ROOT, word) is None


def test_given_the_shared_word_table_when_read_for_windows_then_exactly_its_refused_rows_are_refused():
    for row in WORD_TABLE["rows"]:
        refused = agent_tools._windows_reading(WORD_TABLE["root"], row["word"]) is None
        assert refused == bool(row.get("refused")), row["word"]


@pytest.fixture
def recorded_file_system(monkeypatch, repo):
    """Every stat and realpath the validator makes, recorded. A call on the repository reaches
    the real file system; any other is answered without being made: "present" (a path the test
    adds to .present) or "missing" for stat, its own text for realpath. So a share or device word
    never opens a connection, even on code that would try. subprocess.run is a recorder too: no
    program starts."""
    calls = []
    started = []
    present = set()
    stat, realpath = os.stat, os.path.realpath
    base = os.path.normcase(str(repo))

    def within(path):
        # A drive-relative word is never given to GetFullPathNameW, which may look up this
        # process's folder on that drive.
        if re.match(r"[A-Za-z]:(?![\\/])", os.fspath(path)):
            return False
        # Nor is a share, namespace or device path, even one inside the repository.
        if WINDOWS and agent_tools._windows_refused(os.fspath(path)):
            return False
        full = os.path.normcase(ntpath.abspath(os.fspath(path)) if WINDOWS else os.fspath(path))
        return full == base or full.startswith(base + os.sep)

    def recorded_stat(path, *args, **kwargs):
        calls.append(os.fspath(path))
        if within(path):
            return stat(path, *args, **kwargs)
        if os.fspath(path) in present:
            return stat(str(repo))
        raise FileNotFoundError(2, "recorded and not made", os.fspath(path))

    def recorded_realpath(path, *args, **kwargs):
        calls.append(os.fspath(path))
        return realpath(path, *args, **kwargs) if within(path) else os.fspath(path)

    def run(argv, **options):
        started.append(argv)
        return SimpleNamespace(stdout="ran", stderr="", returncode=0)

    def install():
        monkeypatch.setattr(os, "stat", recorded_stat)
        monkeypatch.setattr(os, "lstat", recorded_stat)
        monkeypatch.setattr(os.path, "realpath", recorded_realpath)
        monkeypatch.setattr(agent_tools.subprocess, "run", run)

    return SimpleNamespace(
        install=install, calls=calls, started=started, present=present, undo=monkeypatch.undo
    )


SHARE_NAMESPACE = [w for w in SHARE_NAMESPACE_DEVICE if re.match(r"[\\/]{2}|[\\/]\?\?", w)]
DEVICE = [w for w in SHARE_NAMESPACE_DEVICE if w not in SHARE_NAMESPACE]


@pytest.mark.skipif(not WINDOWS, reason="Windows reads these words as shares and devices")
@pytest.mark.parametrize(
    ("word", "shape"),
    [(w, "cat '{}'") for w in SHARE_NAMESPACE_DEVICE if "$" not in w]
    + [(w, "grep '--file={}' x src/app.py") for w in SHARE_NAMESPACE],
)
def test_given_a_share_namespace_or_device_word_alone_or_attached_when_bash_runs_on_windows_then_it_is_refused_before_any_file_system_call(
    repo, recorded_file_system, word, shape
):
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), shape.format(word))
    recorded_file_system.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert recorded_file_system.started == []
    assert recorded_file_system.calls == []


@pytest.mark.skipif(not WINDOWS, reason="Windows reads these words as devices")
@pytest.mark.parametrize("word", [w for w in DEVICE if "$" not in w])
def test_given_a_device_word_in_a_word_of_grep_when_bash_runs_on_windows_then_grep_starts_and_no_file_system_call_names_it(
    repo, recorded_file_system, word
):
    # A word of grep is something to search for: the device test applies only to the operands of
    # a program that opens every operand. The word itself is never looked up.
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), f"grep '--file={word}' x src/app.py")
    recorded_file_system.undo()
    assert result == "ran"
    assert len(recorded_file_system.started) == 1
    assert [call for call in recorded_file_system.calls if agent_tools._windows_refused(call)] == []


@pytest.mark.skipif(not WINDOWS, reason="Windows reads the word as a share")
def test_given_an_ordinary_path_before_a_share_word_when_bash_runs_on_windows_then_no_file_system_call_is_made(
    repo, recorded_file_system
):
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), r"cat src/app.py '\\host.invalid\share\x'")
    recorded_file_system.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert recorded_file_system.started == []
    assert recorded_file_system.calls == []


def test_given_every_row_of_the_shared_word_table_when_read_for_windows_then_the_form_is_as_recorded_on_every_system():
    assert len(WORD_TABLE["rows"]) > 100
    for row in WORD_TABLE["rows"]:
        expected = None if row.get("refused") else row["form"]
        assert agent_tools._windows_reading(WORD_TABLE["root"], row["word"]) == expected, row[
            "word"
        ]


@pytest.mark.parametrize(
    ("root", "word", "form"),
    [
        (r"D:\work\repo", "D:x", r"D:\work\repo\x"),
        (r"D:\work\repo", "c:x", "c:\\x"),
        (r"D:\work\repo", r"d:..\x", r"D:\work\x"),
        (r"\\server.invalid\share\repo", "C:x", "C:\\x"),
        (r"\\server.invalid\share\repo", r"\x", r"\\server.invalid\share\x"),
        ("C:/work/repo", "src/a.js", r"C:/work\repo\src\a.js"),
    ],
)
def test_given_a_drive_relative_or_rooted_word_when_read_for_windows_then_it_is_read_as_the_started_program_reads_it(
    root, word, form
):
    assert agent_tools._windows_reading(root, word) == form


@pytest.mark.skipif(not WINDOWS, reason="drive-relative words exist only on Windows")
def test_given_a_drive_relative_word_on_another_drive_when_bash_runs_on_windows_then_that_drive_root_is_looked_up(
    repo, recorded_file_system
):
    # The started program has no folder of its own on Q:, so it opens Q:\secret.txt; this process
    # may have one, which Path("Q:secret.txt").exists() would use instead.
    recorded_file_system.present.add("Q:\\secret.txt")
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), "cat Q:secret.txt")
    recorded_file_system.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert recorded_file_system.started == []
    assert "Q:\\secret.txt" in recorded_file_system.calls


@pytest.mark.parametrize("command", ["cat 'lnk:x'", "cat 'lnk:x/outside.txt'"])
def test_given_a_stream_on_a_junction_out_when_validated_on_windows_then_the_object_before_the_colon_is_checked(
    repo, junction, command
):
    with pytest.raises(ValueError, match=OUTSIDE_REFUSAL):
        agent_tools._validate_bash(str(repo), command)


SHARES = [
    r"\\host.invalid\share\x",
    "//host.invalid/share/x",
    r"\\?\UNC\host.invalid\share\x",
    r"\\.\pipe\x",
    "NUL",
]


@pytest.mark.skipif(not WINDOWS, reason="Windows reads these paths as shares and devices")
@pytest.mark.parametrize("share", SHARES)
def test_given_a_share_path_given_to_read_grep_or_glob_when_checked_on_windows_then_it_is_refused_before_any_file_system_call(
    repo, recorded_file_system, share
):
    recorded_file_system.install()
    replies = [
        agent_tools._tool_read(str(repo), share),
        agent_tools._tool_grep(str(repo), "x", share),
        agent_tools._tool_glob(str(repo), share),
    ]
    recorded_file_system.undo()
    # A Glob pattern is something to match: a device name in it is never refused, and matches no
    # file (it is never looked up). Read and Grep open the path, so a device path stays refused.
    glob_reply = "(no matches)" if share == "NUL" else "Error: " + OUTSIDE_REFUSAL
    assert replies == ["Error: " + OUTSIDE_REFUSAL] * 2 + [glob_reply]
    assert recorded_file_system.started == []
    assert recorded_file_system.calls == []


@pytest.mark.skipif(not WINDOWS, reason="a share path exists only on Windows")
def test_given_a_repository_kept_on_a_share_when_a_path_inside_it_is_resolved_then_it_is_not_refused_for_naming_that_share(
    recorded_file_system,
):
    # The made-up share is never looked up: the recorder answers realpath with the text itself.
    root = r"\\server.invalid\share\repo"
    recorded_file_system.install()
    resolved = agent_tools._repository_path(root, root + r"\src\a.js")
    recorded_file_system.undo()
    assert str(resolved) == root + r"\src\a.js"


@pytest.fixture
def planted_share_link(monkeypatch, repo):
    """repo/lnk read as a link a cloned repository planted: an empty file is made so that a
    directory listing shows it, os.lstat calls it a link and os.readlink answers the target the
    test sets. Any call that would follow it (os.stat, os.path.realpath) names lnk or a path through
    it, so it is recorded in .followed and answered "missing" without being made. subprocess.run is
    a recorder: no program starts."""
    (repo / "lnk").write_text("", encoding="utf-8")
    link = os.path.normcase(str(repo / "lnk"))
    state = SimpleNamespace(target=None, followed=[], started=[])
    real_stat, real_lstat, real_readlink, real_realpath = (
        os.stat,
        os.lstat,
        os.readlink,
        os.path.realpath,
    )

    def full(path):
        return os.path.normcase(ntpath.normpath(ntpath.join(str(repo), os.fspath(path))))

    def through(path):
        # A stream of the link ("lnk:x") is a stream of what it points at.
        return full(path) == link or full(path).startswith((link + os.sep, link + ":"))

    def lstat(path, *args, **kwargs):
        if full(path) == link:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0xA000000C)
        if through(path):
            state.followed.append(("lstat", os.fspath(path)))
            raise FileNotFoundError(2, "followed and not made", os.fspath(path))
        return real_lstat(path, *args, **kwargs)

    def readlink(path, *args, **kwargs):
        return state.target if full(path) == link else real_readlink(path, *args, **kwargs)

    def stat_(path, *args, **kwargs):
        if through(path):
            state.followed.append(("stat", os.fspath(path)))
            raise FileNotFoundError(2, "followed and not made", os.fspath(path))
        return real_stat(path, *args, **kwargs)

    def realpath(path, *args, **kwargs):
        if through(path):
            state.followed.append(("realpath", os.fspath(path)))
            return os.fspath(path)
        return real_realpath(path, *args, **kwargs)

    def run(argv, **options):
        state.started.append(argv)
        return SimpleNamespace(stdout="ran", stderr="", returncode=0)

    def install(target):
        state.target = target
        monkeypatch.setattr(os, "lstat", lstat)
        monkeypatch.setattr(os, "readlink", readlink)
        monkeypatch.setattr(os, "stat", stat_)
        monkeypatch.setattr(os.path, "realpath", realpath)
        monkeypatch.setattr(agent_tools.subprocess, "run", run)

    state.install, state.undo = install, monkeypatch.undo
    return state


SHARE_TARGETS = [
    r"\\host.invalid\share",
    r"\\?\UNC\host.invalid\share",
    r"\\.\pipe\x",
]


@pytest.mark.skipif(not WINDOWS, reason="Windows follows a link to a share over SMB")
@pytest.mark.parametrize("target", SHARE_TARGETS)
@pytest.mark.parametrize(
    "command",
    [
        "cat lnk",
        "cat lnk/x",
        r"cat 'lnk\x'",
        "wc src/app.py lnk",
        "grep -r x lnk",
        # A value attached to an option: grep opens lnk as its pattern file.
        "grep --file=lnk x src/app.py",
        "grep -flnk src/app.py",
        "grep -f'lnk/x' src/app.py",
    ],
)
def test_given_a_planted_link_to_a_share_when_bash_names_it_on_windows_then_it_is_refused_and_nothing_follows_it(
    planted_share_link, target, command, repo
):
    planted_share_link.install(target)
    result = agent_tools._tool_bash(str(repo), command)
    planted_share_link.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert planted_share_link.started == []
    assert planted_share_link.followed == []


@pytest.mark.skipif(not WINDOWS, reason="Windows follows a link to a share over SMB")
@pytest.mark.parametrize("target", SHARE_TARGETS)
def test_given_a_planted_link_to_a_share_when_read_grep_or_glob_names_it_on_windows_then_it_is_refused_and_nothing_follows_it(
    planted_share_link, target, repo
):
    planted_share_link.install(target)
    replies = [
        agent_tools._tool_read(str(repo), "lnk"),
        agent_tools._tool_read(str(repo), "lnk/x"),
        agent_tools._tool_grep(str(repo), "x", "lnk"),
        agent_tools._tool_glob(str(repo), "lnk"),
        agent_tools._tool_glob(str(repo), "*"),
    ]
    planted_share_link.undo()
    assert replies == ["Error: " + OUTSIDE_REFUSAL] * 4 + ["src"]
    assert planted_share_link.started == []
    assert planted_share_link.followed == []


@pytest.mark.skipif(not WINDOWS, reason="Windows follows a link to a share over SMB")
@pytest.mark.parametrize("target", SHARE_TARGETS)
@pytest.mark.parametrize("name", ["lnk:x", "lnk::$DATA", "lnk:x/y"])
def test_given_a_stream_of_a_planted_link_to_a_share_when_read_grep_or_glob_names_it_on_windows_then_it_is_refused_and_nothing_follows_it(
    planted_share_link, target, name, repo
):
    # Win32 opens a stream of what lnk points at: the walk looks at lnk, not at "lnk:x".
    planted_share_link.install(target)
    replies = [
        agent_tools._tool_read(str(repo), name),
        agent_tools._tool_grep(str(repo), "x", name),
        agent_tools._tool_glob(str(repo), name),
    ]
    planted_share_link.undo()
    assert replies == ["Error: " + OUTSIDE_REFUSAL] * 3
    assert planted_share_link.started == []
    assert planted_share_link.followed == []


@pytest.mark.parametrize("command", ["cat alias/app.py", "cat alias"])
def test_given_a_junction_inside_the_repository_to_a_folder_inside_it_when_validated_on_windows_then_it_runs(
    repo, command
):
    if not WINDOWS:
        pytest.skip("junctions exist only on Windows; the POSIX link rows cover links there")
    import _winapi

    try:
        _winapi.CreateJunction(str(repo / "src"), str(repo / "alias"))
    except OSError as error:
        pytest.skip(f"a junction cannot be created here ({error.__class__.__name__})")
    assert agent_tools._validate_bash(str(repo), command)[0] == "cat"


# An MSYS2 or Cygwin build (Git for Windows' cat, grep, head, sort) reads its own command line: in
# a word left without quotes it strips single quotes ('..'/x reads ../x), expands braces, wildcards
# and a leading ~ (~/.ssh/id_rsa reads the home folder), and reads more arguments from the file a
# word starting with @ names. Inside double quotes it reads each character as written.
REWRITTEN = [
    "cat \"'..'/x\"",
    "cat \"src/'..'/'..'/x\"",
    "cat \"'//host.invalid/share/x'\"",
    "cat '{..,q}/../x'",
    "head -n 5 '{..,q}/{..,q}/../../x'",
    "cat '~/.ssh/id_rsa'",
    "cat '@//host.invalid/share/x'",
    "cat '@src/app.py'",
    "cat 'src/*.py'",
    # Quotes, backslashes, spaces and an empty word read back exactly.
    r"""grep '"name": "a\\b"' src/app.py""",
    r"""grep 'a\"b' src/app.py""",
    r"grep 'trailing\' src/app.py",
    r"grep -e '' -e 'a b' src/app.py",
]


def _native_reading(command_line: str) -> list[str]:
    """CommandLineToArgvW, which reads a command line by the rules a native program follows; it
    works on the text alone (no file, no process)."""
    import ctypes
    from ctypes import wintypes

    parse = ctypes.windll.shell32.CommandLineToArgvW
    parse.restype = ctypes.POINTER(wintypes.LPWSTR)
    count = ctypes.c_int()
    words = parse(command_line, ctypes.byref(count))
    try:
        return [words[index] for index in range(count.value)]
    finally:
        ctypes.windll.kernel32.LocalFree(words)


@pytest.mark.skipif(not WINDOWS, reason="only a Windows program reads its own command line")
@pytest.mark.parametrize("command", REWRITTEN)
def test_given_words_an_msys2_program_would_rewrite_when_bash_runs_on_windows_then_one_command_line_quotes_every_argument(
    repo, recorded_file_system, command
):
    argv = agent_tools._validate_bash(str(repo), command)
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert result == "ran"
    [started] = recorded_file_system.started
    assert started == agent_tools._windows_command_line(argv)
    assert _native_reading(started) == argv


@pytest.mark.skipif(not WINDOWS, reason="only a Windows program reads its own command line")
def test_given_a_grep_pattern_an_msys2_program_would_rewrite_when_the_grep_tool_runs_on_windows_then_every_argument_is_quoted(
    repo, recorded_file_system
):
    recorded_file_system.install()
    agent_tools._tool_grep(str(repo), "{..,q}'*'", "src")
    recorded_file_system.undo()
    [started] = recorded_file_system.started
    argv = ["grep", "-rnE", "-e", "{..,q}'*'", "--", str((repo / "src").resolve())]
    assert started == agent_tools._windows_command_line(argv)
    assert _native_reading(started) == argv


# The Windows find.exe does not read its command line by the C runtime's rules: it splits a quoted
# word at an embedded double quote and takes no backslash as an escape, so the first word below
# gives it the /V switch and a file outside the repository, whose every line it prints.
FIND_WITH_A_QUOTE = [
    "find NOMATCH 'zz\" /V ../secret.txt \"'",
    "find NOMATCH 'zz\" /V C:/outside/secret.txt \"'",
    "find . -name '\"x'",
    "find . -name 'x\"'",
    "find . -name 'a\"b\"c'",
    "find '\"src'",
]


@pytest.mark.parametrize("command", FIND_WITH_A_QUOTE)
def test_given_a_find_argument_with_a_double_quote_when_bash_runs_on_windows_then_it_is_refused_before_any_check_or_start(
    repo, monkeypatch, command
):
    # Windows is stood in for: the refusal comes before any file-system call, so the row runs on
    # every system, and the program start is a recorder.
    started = []
    monkeypatch.setattr(agent_tools, "_WINDOWS", True)
    monkeypatch.setattr(agent_tools, "_windows_reading", lambda *args: pytest.fail(command))
    monkeypatch.setattr(agent_tools.subprocess, "run", lambda *args, **kw: started.append(args))
    assert agent_tools._tool_bash(str(repo), command) == "Error: " + agent_tools._UNSAFE_OPTION
    assert started == []


@pytest.mark.parametrize("command", ["find . -name '*.py'", "find src -type f"])
def test_given_a_find_command_without_a_double_quote_when_validated_then_it_runs(repo, command):
    assert agent_tools._validate_bash(str(repo), command) == shlex.split(command)


@pytest.mark.skipif(WINDOWS, reason="GNU find on POSIX reads a double quote as part of a pattern")
def test_given_a_find_pattern_with_a_double_quote_when_validated_on_posix_then_it_runs(repo):
    assert agent_tools._validate_bash(str(repo), "find . -name 'a\"b'") == [
        "find",
        ".",
        "-name",
        'a"b',
    ]


def _msys2_reading(quoted: str) -> str:
    """How an MSYS2 or Cygwin program (Git for Windows' grep) reads one double-quoted word of its
    command line: inside the quotes a backslash before a backslash or a double quote stands for
    that next character, so a run of backslashes that is not before a quote is read halved, and
    every other character is read as written. Measured with a renamed copy of Git for Windows'
    printf started with such a command line (12 words, a share path among them, all read back as
    this function reads them); it works on the text alone."""
    assert quoted.startswith('"') and quoted.endswith('"'), quoted
    inner, word, index = quoted[1:-1], [], 0
    while index < len(inner):
        if inner[index] == "\\" and inner[index + 1 : index + 2] in ("\\", '"'):
            index += 1
        word.append(inner[index])
        index += 1
    return "".join(word)


@pytest.mark.parametrize(
    ("root", "operand"),
    [
        # A repository whose resolved root is a share (a UNC root, a WSL path, or a mapped network
        # drive, which resolve() turns into its UNC form): grep gets the forward-slash form.
        (r"\\server.invalid\share\repo", "//server.invalid/share/repo/src"),
        (r"\\host.invalid\Ubuntu\home\me\repo", "//host.invalid/Ubuntu/home/me/repo/src"),
        # A repository on an ordinary drive keeps the path as resolve() writes it.
        (r"C:\tl-fake\repo", r"C:\tl-fake\repo\src"),
    ],
)
def test_given_a_search_path_under_a_share_root_when_the_grep_tool_builds_its_windows_command_line_then_an_msys2_grep_reads_the_same_path(
    monkeypatch, root, operand
):
    # Nothing is looked up: the containment check answers with the text of the made-up root, and
    # the command line is recorded, not started.
    from pathlib import PureWindowsPath

    started = []
    monkeypatch.setattr(agent_tools, "_WINDOWS", True)
    monkeypatch.setattr(
        agent_tools, "_repository_path", lambda repo_root, path: PureWindowsPath(root) / path
    )
    monkeypatch.setattr(
        agent_tools.subprocess,
        "run",
        lambda line, **options: (
            started.append(line) or SimpleNamespace(stdout="", stderr="", returncode=0)
        ),
    )
    agent_tools._tool_grep(root, "TODO", "src")
    assert started == [
        agent_tools._windows_command_line(["grep", "-rnE", "-e", "TODO", "--", operand])
    ]
    read = _msys2_reading(agent_tools._quote_windows_argument(operand))
    assert ntpath.normcase(ntpath.normpath(read)) == ntpath.normcase(root + r"\src")


def test_given_arguments_when_quoted_for_a_windows_command_line_then_each_stands_in_double_quotes_on_every_system():
    assert agent_tools._windows_command_line(
        ["cat", "'..'/x", "", "a b", '"name"', r"a\"b", "trailing" + "\\", r"src\a.js"]
    ) == (r'"cat" "' + "'..'/x" + r'" "" "a b" "\"name\"" "a\\\"b" "trailing\\" "src\a.js"')


@pytest.mark.skipif(WINDOWS, reason="POSIX programs receive an argument vector")
@pytest.mark.parametrize("command", REWRITTEN)
def test_given_the_same_words_when_bash_runs_on_posix_then_the_argument_list_is_passed_as_it_is(
    repo, recorded_file_system, command
):
    argv = agent_tools._validate_bash(str(repo), command)
    recorded_file_system.install()
    agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert recorded_file_system.started == [argv]


# A word that names a device is refused where the program opens it as a file: the operands of a
# program that opens every operand (cat, head, tail, wc, ls, cut). A word that names a share or a
# namespace is refused in every word, a search included, and so is a grep pattern that the
# validator cannot tell from a file.
STAYS_REFUSED = [
    "cat CON",
    r"cat 'src\COM1'",
    "head -n 5 nul",
    "tail aux",
    "wc PRN",
    "ls NUL",
    "cut -f1 con",
    "cat -- con",
    "cat 'NUL:'",
    r"grep -rn x '\\.\NUL'",
    r"grep -rn '\\.\NUL' src",
    "grep -rn '//?/C:/x' src",
    r"grep -rn '\\host.invalid\share\nul' src",
    r"git log '--grep=\\.\NUL'",
    "find . -name '//./NUL'",
    # grep's pattern is told from a file only when no -e, --regexp, -f or --file names the patterns
    # and no long option written without "=" stands before it (it may take the next word).
    r"grep -e '\\d+' src",
    r"grep --recursive '\\d+' src",
    # The pattern is the first operand; the second is a file to open.
    r"grep '\\d+' '\\host.invalid\share\x'",
    # Only the shape of a share frees the pattern from the path checks; any other pattern is
    # checked as before, as on main.
    "grep -rn '/dev/null' src",
    "grep -rn 'D:/data' src",
]


@pytest.mark.skipif(not WINDOWS, reason="Windows reads these words as shares and devices")
@pytest.mark.parametrize("command", STAYS_REFUSED)
def test_given_a_device_name_as_a_file_to_open_or_a_share_word_anywhere_when_bash_runs_on_windows_then_it_stays_refused(
    repo, recorded_file_system, command
):
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert recorded_file_system.started == []
    assert [call for call in recorded_file_system.calls if agent_tools._windows_refused(call)] == []


# Searches a reviewer of code writes: a device name as something to search for (a word of grep,
# git or find, or a letter of an option cluster) and grep patterns that start with two
# backslashes. None of these words is opened as a device or a share.
HONEST_SEARCHES = [
    "grep -rn con src",
    "grep -rni 'con' src",
    "grep -rn 'con.execute' src",
    "grep -rn 'con.cursor()' src",
    "grep -rn aux src",
    "grep -rn 'aux.js' src",
    "grep -rn nul src",
    "grep -rn 'nul.h' src",
    "grep -rn 'NUL:' src",
    "grep -rn prn src",
    "grep -rn 'prn.write' src",
    "grep -rn COM1 src",
    "grep -rn LPT1 src",
    "grep -rn 'src/con' .",
    "find . -name 'con.*'",
    "git log --grep=con",
    "git log --author=Con",
    "git log -S nul",
    "git grep -n 'con.execute'",
    "ls -laux src",
    r"grep -rnE '\\d+' src",
    r"grep -rn '\\n' src",
    r"grep -rn -- '\\d+' src",
    r"grep -m 5 '\\d+' src",
]


@pytest.mark.parametrize("command", HONEST_SEARCHES)
def test_given_a_search_for_a_device_name_or_a_pattern_starting_with_two_backslashes_when_bash_runs_then_it_starts_on_every_system(
    repo, recorded_file_system, command
):
    args = shlex.split(command)
    argv = agent_tools._harden_git(args) if args[0] == "git" else args
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert result == "ran"
    assert recorded_file_system.started == [
        agent_tools._windows_command_line(argv) if WINDOWS else argv
    ]
    # Nothing looks up the device name or the pattern.
    refused = [call for call in recorded_file_system.calls if agent_tools._windows_refused(call)]
    assert refused == [] or not WINDOWS


@pytest.mark.parametrize(
    "pattern", ["**/aux.*", "**/nul.*", "NUL", "src/aux", "*/con", "src/nul.txt"]
)
def test_given_a_glob_pattern_naming_a_device_when_globbed_then_it_matches_nothing_on_every_system(
    repo, recorded_file_system, pattern
):
    recorded_file_system.install()
    result = agent_tools._tool_glob(str(repo), pattern)
    recorded_file_system.undo()
    assert result == "(no matches)"
    refused = [call for call in recorded_file_system.calls if agent_tools._windows_refused(call)]
    assert refused == [] or not WINDOWS


class _ListedEntry:
    """An os.DirEntry as a listing reports it: its name and whether it is a link, a junction or
    another reparse point, answered without opening it."""

    def __init__(self, name: str, kind: str):
        self.name = name
        self.kind = kind

    def is_symlink(self):
        return self.kind == "symlink"

    def is_junction(self):
        return self.kind == "junction"

    def stat(self, *, follow_symlinks=True):
        assert follow_symlinks is False, "a listed entry is never followed"
        reparse = self.kind != "file"
        return SimpleNamespace(st_file_attributes=0x400 if reparse else 0x20, st_mode=0)


@pytest.fixture
def listed_entry(monkeypatch, repo):
    """os.scandir of repo/src also lists the entry a test plants, as a cloned tree could hold it
    (a reserved device name made by MSYS2 tar or core.protectNTFS=false). Nothing is made on
    disk: Win32 would open the device for such a name."""
    real_scandir = os.scandir
    folder = os.path.normcase(str(repo / "src"))
    planted = []

    class Listing:
        def __init__(self, path):
            self.inner = real_scandir(path)
            self.extra = planted if os.path.normcase(os.fspath(path)) == folder else []

        def __enter__(self):
            return iter([*self.inner, *self.extra])

        def __exit__(self, *exc):
            self.inner.close()

        def __iter__(self):
            return iter([*self.inner, *self.extra])

    def plant(name, kind):
        planted.append(_ListedEntry(name, kind))
        monkeypatch.setattr(os, "scandir", Listing)

    return plant


PLANTED_DEVICE_LINKS = [
    ("aux.txt", "symlink", "grep -h '' src/aux.txt"),
    ("aux.txt", "junction", "grep -rn x src/aux.txt"),
    ("aux.txt", "reparse", "grep -h '' src/aux.txt"),
    ("aux.txt", "symlink", "grep -h '' src/AUX.TXT"),
    ("aux.txt", "symlink", "grep -h '' 'src/aux.txt:x'"),
    ("aux.txt" + chr(0xF03A) + "x", "symlink", "grep -h '' 'src/aux.txt:x'"),
    ("con", "symlink", "grep --exclude-from=src/con x ."),
    ("con", "symlink", "grep -fsrc/con src/app.py"),
    ("nul", "junction", "find src/nul -type f"),
    ("aux.txt", "symlink", "git log -- src/aux.txt"),
]


@pytest.mark.skipif(not WINDOWS, reason="Windows reads these words as devices")
@pytest.mark.parametrize(("name", "kind", "command"), PLANTED_DEVICE_LINKS)
def test_given_a_planted_link_named_as_a_device_when_a_search_names_it_on_windows_then_it_is_refused_and_nothing_opens_it(
    repo, recorded_file_system, listed_entry, name, kind, command
):
    # An MSYS2 program opens a device name as an ordinary name, so it would follow such a link.
    listed_entry(name, kind)
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert recorded_file_system.started == []
    assert [call for call in recorded_file_system.calls if agent_tools._windows_refused(call)] == []


@pytest.mark.skipif(not WINDOWS, reason="Windows follows a link to a share over SMB")
@pytest.mark.parametrize(
    "command",
    [
        "grep --exclude-from=src/lnk/con x .",
        "grep -fsrc/lnk/con src",
        "git log --grep=src/lnk/con",
        # A value outside the root is refused as the same word given alone is, never listed.
        "grep --exclude-from=../con x .",
    ],
)
def test_given_an_option_value_naming_a_device_under_a_link_to_a_share_when_bash_runs_on_windows_then_it_is_refused_before_the_folder_is_listed(
    repo, monkeypatch, command
):
    # src\lnk stands for a link or junction to \\host.invalid\share: listing it would follow the
    # link and open an SMB connection, so the share check must decide first.
    link = os.path.normcase(str(repo / "src" / "lnk"))
    listed, started = [], []
    real_scandir = os.scandir

    def reaches_share(repo_root, full):
        normal = os.path.normcase(ntpath.normpath(full))
        return normal == link or normal.startswith(link + os.sep)

    def scandir(path):
        listed.append(os.path.normcase(os.fspath(path)))
        return real_scandir(path)

    def run(argv, **options):
        started.append(argv)
        return SimpleNamespace(stdout="ran", stderr="", returncode=0)

    monkeypatch.setattr(agent_tools, "_windows_link_reaches_share", reaches_share)
    monkeypatch.setattr(os, "scandir", scandir)
    monkeypatch.setattr(agent_tools.subprocess, "run", run)
    result = agent_tools._tool_bash(str(repo), command)
    monkeypatch.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert started == []
    base = os.path.normcase(str(repo))
    inside = [path for path in listed if path == base or path.startswith(base + os.sep)]
    assert inside == listed
    assert [path for path in listed if path == link or path.startswith(link + os.sep)] == []


@pytest.mark.skipif(not WINDOWS, reason="Windows reads these words as devices")
@pytest.mark.parametrize(
    ("name", "kind", "command"),
    [
        ("aux.txt", "file", "grep -h '' src/aux.txt"),
        ("con", "file", "grep --exclude-from=src/con x ."),
        ("aux.txt", "symlink", "grep -rn con src"),
        ("aux.txt", "symlink", "grep -h '' src/nul"),
    ],
)
def test_given_a_plain_entry_or_a_link_with_another_name_when_a_search_names_a_device_on_windows_then_it_runs(
    repo, recorded_file_system, listed_entry, name, kind, command
):
    listed_entry(name, kind)
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert result == "ran"
    assert len(recorded_file_system.started) == 1
    assert [call for call in recorded_file_system.calls if agent_tools._windows_refused(call)] == []


def _msys2_name(name: str) -> str:
    """name as Git for Windows' MSYS2 runtime stores it: each character Win32 forbids in a name as
    U+F000 plus the character (measured with a renamed copy of its touch.exe)."""
    return "".join(chr(0xF000 + ord(c)) if c in ':*?<>|"' else c for c in name)


@pytest.fixture
def msys2_junction(repo, monkeypatch):
    """A junction to the outside folder under the name an MSYS2 program opens for a word, as a
    tree extracted by MSYS2 tar or checked out with core.symlinks could hold it (no administrator
    right is needed for a junction). subprocess.run is a recorder: no program starts."""
    if not WINDOWS:
        pytest.skip("junctions exist only on Windows")
    import _winapi

    made, started = [], []

    def plant(relative):
        link = repo.joinpath(*relative.split("/"))
        try:
            _winapi.CreateJunction(str(repo.parent / "outside"), str(link))
        except OSError as error:
            pytest.skip(f"a junction cannot be created here ({error.__class__.__name__})")
        made.append(link)

    def run(argv, **options):
        started.append(argv)
        return SimpleNamespace(stdout="ran", stderr="", returncode=0)

    monkeypatch.setattr(agent_tools.subprocess, "run", run)
    yield SimpleNamespace(plant=plant, started=started)
    for link in made:
        os.rmdir(link)


MSYS2_JUNCTIONS = [
    (_msys2_name("src:x"), "grep -h '' 'src:x/outside.txt'"),
    ("src/" + _msys2_name("lnk:x"), "cat 'src/lnk:x'"),
    ("src/" + _msys2_name("lnk:x"), "cat 'src/lnk:x/outside.txt'"),
    ("src/" + _msys2_name("lnk?"), "grep -h '' 'src/lnk?'"),
    ("src/" + _msys2_name("lnk*"), "grep -h '' 'src/lnk*/outside.txt'"),
    ("src/" + _msys2_name('lnk"'), "cat 'src/lnk\"/outside.txt'"),
    ("src/" + _msys2_name("a:b?"), "head 'src/a:b?/outside.txt'"),
    # A value attached to an option, which grep opens as its pattern file.
    ("src/" + _msys2_name("lnk:x"), "grep --file='src/lnk:x/outside.txt' x src/app.py"),
    ("src/" + _msys2_name("lnk:x"), "grep -fsrc/lnk:x/outside.txt src/app.py"),
]


@pytest.mark.parametrize(("planted", "command"), MSYS2_JUNCTIONS)
def test_given_a_junction_out_under_the_name_an_msys2_program_opens_when_bash_names_it_on_windows_then_it_is_refused(
    repo, msys2_junction, planted, command
):
    # Win32 reads "src:x" as a stream of src and fails on "lnk?"; an MSYS2 program opens the entry
    # src<U+F03A>x or lnk<U+F03F> and follows the junction there.
    msys2_junction.plant(planted)
    assert agent_tools._tool_bash(str(repo), command) == "Error: " + OUTSIDE_REFUSAL
    assert msys2_junction.started == []


@pytest.mark.parametrize("character", list(':*?<>|"'))
def test_given_a_junction_out_under_the_name_an_msys2_grep_opens_when_the_grep_tool_names_it_on_windows_then_it_is_refused(
    repo, msys2_junction, character
):
    msys2_junction.plant("src/" + _msys2_name("lnk" + character))
    path = "src/lnk" + character
    assert agent_tools._tool_grep(str(repo), "x", path) == "Error: " + OUTSIDE_REFUSAL
    assert msys2_junction.started == []


def test_given_a_device_name_under_a_junction_out_spelled_for_msys2_when_a_search_names_it_on_windows_then_it_is_refused_and_nothing_opens_it(
    repo, msys2_junction, recorded_file_system
):
    msys2_junction.plant(_msys2_name("src:x"))
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), "grep -h '' 'src:x/aux.txt'")
    recorded_file_system.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert recorded_file_system.started == []
    assert [call for call in recorded_file_system.calls if agent_tools._windows_refused(call)] == []


MSYS2_NT_ENTRIES = [
    ("lnk.", "symlink", "cat 'src/lnk.'"),
    ("lnk.", "junction", "grep -h '' 'src/lnk.'"),
    ("lnk ", "symlink", "cat 'src/lnk '"),
    ("lnk..", "reparse", "wc 'src/lnk..'"),
    ("LNK.", "symlink", "cat 'src/lnk.'"),
    # Nothing below a name Win32 cannot reach can be walked.
    ("d.", "file", "grep -h '' 'src/d./x'"),
    ("lnk.", "symlink", "grep --file=src/lnk. x src/app.py"),
]


@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space")
@pytest.mark.parametrize(("name", "kind", "command"), MSYS2_NT_ENTRIES)
def test_given_an_entry_with_a_trailing_dot_or_space_when_bash_names_it_on_windows_then_it_is_refused(
    repo, recorded_file_system, listed_entry, name, kind, command
):
    # Win32 reads "lnk." as lnk; an MSYS2 program opens the NT entry "lnk." itself.
    listed_entry(name, kind)
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert recorded_file_system.started == []


@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space")
def test_given_a_link_with_a_trailing_dot_when_the_grep_tool_names_it_on_windows_then_it_is_refused(
    repo, recorded_file_system, listed_entry
):
    listed_entry("lnk.", "symlink")
    recorded_file_system.install()
    result = agent_tools._tool_grep(str(repo), "x", "src/lnk.")
    recorded_file_system.undo()
    assert result == "Error: " + OUTSIDE_REFUSAL
    assert recorded_file_system.started == []


MSYS2_HONEST = [
    "cat src/app.py.",
    "grep -h '' 'src/app.py:x'",
    "grep -rn 'TODO:' src",
    "grep -rnE 'a*b?' src",
    "grep -rn 'https://example.com' src",
    "grep -rn --include=*.py x .",
    "find . -name '*.py'",
    "git log --grep=fix:",
]


@pytest.mark.parametrize("command", MSYS2_HONEST)
def test_given_a_word_an_msys2_program_spells_differently_but_nothing_planted_when_bash_runs_then_it_starts_on_every_system(
    repo, recorded_file_system, command
):
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert result == "ran"
    assert len(recorded_file_system.started) == 1


@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space")
@pytest.mark.parametrize(
    ("name", "kind", "command"),
    [
        ("lnk.", "file", "cat 'src/lnk.'"),
        ("lnk", "symlink", "cat 'src/app.py.'"),
        (_msys2_name("lnk:x"), "file", "cat 'src/app.py:x'"),
    ],
)
def test_given_a_plain_entry_with_a_trailing_dot_or_a_link_with_another_name_when_bash_runs_on_windows_then_it_starts(
    repo, recorded_file_system, listed_entry, name, kind, command
):
    listed_entry(name, kind)
    recorded_file_system.install()
    result = agent_tools._tool_bash(str(repo), command)
    recorded_file_system.undo()
    assert result == "ran"
    assert len(recorded_file_system.started) == 1
