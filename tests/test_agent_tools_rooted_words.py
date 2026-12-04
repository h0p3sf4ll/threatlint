"""Feature: on Windows a word that starts with one slash or backslash, read by the checks and by the programs.

The command line's checks read such a word the way a Win32 program does: rooted on the drive of the
started program's folder, the reviewed root. A program built on the MSYS2 runtime (Git for Windows'
cat, grep, head and the rest of its usr/bin) reads a slash-leading word through its own mount table
instead. These scenarios measure how each program really reads the spellings, only inside the test's
own temporary folder and with made-up file names: the real cat, cygpath and git found on PATH start
there, and nothing is created, read or looked up at a drive root.
"""

from __future__ import annotations

import os
import shlex
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools
from threatlint.kernel.program_search import with_program_search

WINDOWS = os.name == "nt"
CONTENT = "tl-probe-content-5c1e"


def _msys2_program(name: str) -> str:
    """The program found on PATH, when it is built on the MSYS2 runtime: its import table names
    msys-2.0.dll, which only such a program loads. Skips with the reason otherwise."""
    found = shutil.which(name)
    if not found:
        pytest.skip(f"no {name} on PATH")
    if b"msys-2.0.dll" not in Path(found).read_bytes():
        pytest.skip(f"{found} is not an MSYS2 program (it does not load msys-2.0.dll)")
    return found


@pytest.fixture
def probe(tmp_path):
    """A made-up file in the test's own folder, a separate working folder beside it, and a Win32
    stand-in program: this Python running a script that prints the file its argument names."""
    if not WINDOWS:
        pytest.skip("the spellings differ between a Win32 and an MSYS2 program only on Windows")
    file = tmp_path / "tl-probe-5c1e.txt"
    file.write_text(CONTENT + "\n", encoding="ascii")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    opener = tmp_path / "win32_open.py"
    opener.write_text(
        "import sys\n"
        "try:\n"
        "    print(open(sys.argv[1], encoding='ascii').read().strip())\n"
        "except OSError as error:\n"
        "    print('not opened', error.__class__.__name__)\n",
        encoding="ascii",
    )
    env = with_program_search({**os.environ, "TEMP": str(tmp_path), "TMP": str(tmp_path)})
    file = file.resolve()

    def run(argv: list[str]) -> str:
        # Started as the Bash tool starts a program: one command line with every argument quoted.
        result = agent_tools._run_program(
            argv,
            cwd=str(elsewhere),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return (result.stdout + result.stderr).strip()

    def win32(word: str) -> str:
        return run([sys.executable, "-I", str(opener), word])

    def git(word: str) -> str:
        found = shutil.which("git")
        if not found:
            pytest.skip("no git on PATH")
        # hash-object opens the file it is given and prints its blob name; no repository needed.
        return run([found, "hash-object", "--", word])

    drive, rest = str(file)[0].lower(), str(file)[2:]
    return {
        "file": file,
        "rest": rest,
        "posix": "/" + drive + rest.replace("\\", "/"),
        "drive": drive,
        "run": run,
        "win32": win32,
        "git": git,
        "env": env,
    }


def _blob(text: str) -> str:
    """The blob name git prints for a file holding text."""
    import hashlib

    data = text.encode("ascii")
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def test_given_a_file_spelled_as_a_posix_drive_path_when_cat_git_and_a_win32_program_open_it_then_only_the_msys2_cat_reads_the_file(
    probe,
):
    cat = _msys2_program("cat")
    word = probe["posix"]  # /c/Users/.../tl-probe-5c1e.txt
    assert probe["run"]([cat, word]) == CONTENT
    # A Win32 program, and git, read the word rooted on the drive of their folder: \c\Users\...
    assert probe["win32"](word).startswith("not opened")
    assert "could not open" in probe["git"](word)


def test_given_a_posix_path_with_backslashes_after_its_first_slash_when_the_msys2_cat_opens_it_then_the_leading_slash_decides(
    probe,
):
    cat = _msys2_program("cat")
    word = "/" + probe["drive"] + probe["rest"]  # /c\Users\...
    assert probe["run"]([cat, word]) == CONTENT
    assert probe["win32"](word).startswith("not opened")


def test_given_a_backslash_leading_word_when_cat_git_and_a_win32_program_open_it_then_all_three_read_it_on_the_current_drive(
    probe,
):
    cat = _msys2_program("cat")
    rest = probe["rest"]  # \Users\...\tl-probe-5c1e.txt, on the working folder's drive
    assert probe["run"]([cat, rest]) == CONTENT
    assert probe["win32"](rest) == CONTENT
    assert probe["git"](rest) == _blob(CONTENT + "\n")
    # The MSYS2 runtime reads a backslash-leading word as a Win32 path, slashes after it included:
    # \c\Users\... and \c/Users/... are folders named c on the current drive, for every program.
    for word in ("\\" + probe["drive"] + rest, "\\" + probe["drive"] + rest.replace("\\", "/")):
        assert "No such file" in probe["run"]([cat, word]), word
        assert probe["win32"](word).startswith("not opened"), word


def test_given_a_slash_leading_path_on_the_current_drive_when_cat_git_and_a_win32_program_open_it_then_git_reads_it_the_win32_way(
    probe,
):
    cat = _msys2_program("cat")
    word = probe["rest"].replace("\\", "/")  # /Users/.../tl-probe-5c1e.txt
    assert probe["win32"](word) == CONTENT
    assert probe["git"](word) == _blob(CONTENT + "\n")
    # The MSYS2 cat reads / as the root of its own installation, so the same word names nothing.
    assert "No such file" in probe["run"]([cat, word])


def test_given_a_tmp_word_when_the_msys2_cat_opens_it_then_it_reads_the_folder_its_mount_table_names_for_tmp(
    probe,
):
    cat = _msys2_program("cat")
    cygpath = str(Path(cat).with_name("cygpath.exe"))
    if not Path(cygpath).is_file():
        pytest.skip("no cygpath beside cat")
    # cygpath converts a name with the runtime's mount table; it opens nothing.
    mounted = Path(probe["run"]([cygpath, "-w", "/tmp"])).resolve()
    word = "/tmp/" + probe["file"].name
    if probe["file"].parent != mounted:
        # TEMP and TMP name the test's folder in the child's environment; whether the runtime's
        # /tmp follows them is what this row records: the measured Git for Windows ignores them and
        # mounts the user's own temporary folder, so the made-up name is not found there.
        assert "No such file" in probe["run"]([cat, word])
    if not probe["file"].is_relative_to(mounted):
        pytest.skip(f"the test's folder is not under the folder /tmp names ({mounted})")
    through = "/tmp/" + probe["file"].relative_to(mounted).as_posix()
    assert probe["run"]([cat, through]) == CONTENT
    assert probe["win32"](through).startswith("not opened")
    assert "could not open" in probe["git"](through)


# The corpus: each command through _validate_bash with the reviewed root given as text, an ordinary
# folder and a drive root, every file-system call answered by a stand-in on text (nothing is looked
# up, and no program starts). The verdict is "runs" or the refusal: "outside" (the sentence a path
# outside the folder gets), "option" (an unsafe option) or "denied" (a program or form not allowed).
ORDINARY_ROOT = "C:\\tl-fake\\repo"
DRIVE_ROOTS = ("Q:\\", "Q:/")
# A share's root as resolve() writes it and as git rev-parse --show-toplevel prints it.
SHARE_ROOTS = ("\\\\host.invalid\\share\\", "//host.invalid/share/")
CORPUS = [
    # (command, verdict at an ordinary folder, verdict at a drive root)
    # Defect, pinned as it is today: at a drive root a slash-leading word is read as a path inside it,
    # while an MSYS2 program opens it through its mount table (/c is drive C, /tmp the user's
    # temporary folder, / the Git installation, /dev and /proc virtual trees).
    ("cat /c/Windows/win.ini", "outside", "runs"),
    ("head -n 1 /c/Windows/win.ini", "outside", "runs"),
    ("cat /tmp/x", "outside", "runs"),
    ("cat /dev/clipboard", "outside", "runs"),
    ("cat /proc/version", "outside", "runs"),
    ("ls /", "outside", "runs"),
    ("ls /c", "outside", "runs"),
    ("ls /tmp", "outside", "runs"),
    ("ls /usr/bin", "outside", "runs"),
    ("ls -la /tmp", "outside", "runs"),
    ("ls -l /", "outside", "runs"),
    ("ls /proc", "outside", "runs"),
    ("cat /etc/passwd", "outside", "runs"),
    ("cat /mingw64/etc/gitconfig", "outside", "runs"),
    ("tail -n 5 /c/Users/me/notes.txt", "outside", "runs"),
    ("wc -l /c/Windows/win.ini", "outside", "runs"),
    ("wc -m /dev/null", "outside", "runs"),
    ("cut -c1-5 /c/Windows/win.ini", "outside", "runs"),
    ("head -n 3 /usr/bin/cat", "outside", "runs"),
    ("grep -n x /c/Windows/win.ini", "outside", "runs"),
    ("grep -rn TODO /", "outside", "runs"),
    ("grep -l x /c/Users", "outside", "runs"),
    ("find / -name win.ini", "outside", "runs"),
    ("find /c -name x", "outside", "runs"),
    ("find / -maxdepth 1", "outside", "runs"),
    ("find src -newer /c/Windows/win.ini", "outside", "runs"),
    ("cat src/app.py /c/Windows/win.ini", "outside", "runs"),
    ("cat -- /c/Windows/win.ini", "outside", "runs"),
    # Quoted forms, a doubled slash inside the word, a lone slash and a slash-dot.
    ("cat '/c/Windows/win.ini'", "outside", "runs"),
    ('cat "/c/Windows/win.ini"', "outside", "runs"),
    ("cat /c//Windows/win.ini", "outside", "runs"),
    ("cat '/'", "outside", "runs"),
    ("cat /.", "outside", "runs"),
    # A slash first and backslashes after it: an MSYS2 program reads /c\Windows as /c/Windows.
    ("cat '/c\\Windows\\win.ini'", "outside", "runs"),
    # A backslash first: read as a path when it holds a slash or names something that exists.
    ("cat '\\c/Windows/win.ini'", "outside", "runs"),
    ("cat '\\Windows\\win.ini'", "outside", "runs"),
    ("ls '\\'", "outside", "runs"),
    # The rooted spelling of a path inside the ordinary folder (on its drive).
    ("cat /tl-fake/repo/src/app.py", "runs", "runs"),
    ("head -n 1 /tl-fake/repo/src/app.py", "runs", "runs"),
    ("cat '\\tl-fake\\repo\\src\\app.py'", "runs", "runs"),
    # A separate option value and a search pattern or find expression that start with a slash are
    # judged as paths, as every word that does not start with "-" is.
    ("grep -rn '/api/v1' src", "outside", "runs"),
    ("grep -e /api src", "outside", "runs"),
    ("grep -- /api src", "outside", "runs"),
    ("find . -path '/x'", "outside", "runs"),
    ("cut -d / -f2 src/app.py", "outside", "runs"),
    # A value attached to an option is not judged for containment (the option tables will).
    ("grep -e/api src", "runs", "runs"),
    ("grep --regexp=/api src", "runs", "runs"),
    ("grep --file=/c/Windows/win.ini x src", "runs", "runs"),
    ("cut -d/ -f2 src/app.py", "runs", "runs"),
    # Words that are not paths, or name no rooted place.
    ("cat '\\c\\Windows\\win.ini'", "runs", "runs"),
    ("grep '\\d+' src/app.py", "runs", "runs"),
    ("grep '\\bfoo' src", "runs", "runs"),
    ("find . -name '*.py'", "runs", "runs"),
    ("cat src/app.py", "runs", "runs"),
    ("cat ./src/app.py", "runs", "runs"),
    ("cat C:/Windows/win.ini", "outside", "outside"),
    ("cat Q:/src/app.py", "outside", "runs"),
    ("cat //host.invalid/share/x", "outside", "outside"),
    ("cat '\\\\host.invalid\\share\\x'", "outside", "outside"),
    # git reads a rooted word the Win32 way, as the checks do (the measurement above).
    ("git log -- /src/app.py", "outside", "runs"),
    ("git show HEAD:/x", "runs", "runs"),
    ("git ls-files /c/x", "outside", "runs"),
    ("git status /", "outside", "runs"),
    ("git diff -- /tl-fake/repo/src/app.py", "runs", "runs"),
    ("git blame /src/app.py", "outside", "runs"),
    ("git rev-parse --show-toplevel", "runs", "runs"),
    ("git ls-tree HEAD /x", "outside", "runs"),
    ("git describe", "runs", "runs"),
    ("git shortlog -- /x", "outside", "runs"),
    ("git grep -n /api", "outside", "runs"),
    ("git rev-list HEAD -- /x", "outside", "runs"),
]
# Words whose Win32 reading the stand-in answers as present: a backslash-leading word without a
# slash is taken as a path only when it names something that exists.
PRESENT = {
    "cat '\\Windows\\win.ini'": ["\\Windows\\win.ini"],
    "ls '\\'": ["\\"],
    "cat '\\tl-fake\\repo\\src\\app.py'": ["\\tl-fake\\repo\\src\\app.py"],
}


@pytest.fixture
def text_file_system(monkeypatch):
    """Every file-system call the validator makes, answered on the text alone and never made:
    os.stat and os.lstat find a regular file only at a path in .present (normalized), and nothing
    elsewhere; os.path.realpath gives the normalized text; os.readlink and subprocess.run fail the
    test. So a root given as text (a drive root included) is never looked up."""
    import ntpath
    import stat as stat_module

    present: set[str] = set()

    def key(path) -> str:
        return ntpath.normcase(ntpath.normpath(os.fspath(path)))

    def stat(path, *args, **kwargs):
        if key(path) in present:
            return os.stat_result((stat_module.S_IFREG | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        raise FileNotFoundError(2, "answered on text", os.fspath(path))

    monkeypatch.setattr(os, "stat", stat)
    monkeypatch.setattr(os, "lstat", stat)
    monkeypatch.setattr(os.path, "realpath", lambda path, *a, **k: ntpath.normpath(os.fspath(path)))
    monkeypatch.setattr(os, "readlink", lambda *a, **k: pytest.fail("readlink"))
    monkeypatch.setattr(agent_tools.subprocess, "run", lambda *a, **k: pytest.fail("started"))
    return SimpleNamespace(present=present, key=key)


def _verdict(root: str, command: str) -> str:
    try:
        agent_tools._validate_bash(root, command)
    except ValueError as error:
        message = str(error)
        if message == agent_tools._OUTSIDE:
            return "outside"
        return "option" if "unsafe inspection option" in message else "denied"
    return "runs"


def test_given_the_corpus_when_counted_then_it_holds_sixty_commands_and_every_program_the_validator_allows():
    assert len(CORPUS) >= 60
    assert len({command for command, *_ in CORPUS}) == len(CORPUS)
    programs = {shlex.split(command)[0] for command, *_ in CORPUS}
    assert agent_tools._BASH_COMMANDS <= programs
    subcommands = {shlex.split(c)[1] for c, *_ in CORPUS if c.startswith("git ")}
    assert agent_tools._GIT_SUBCOMMANDS <= subcommands


@pytest.mark.skipif(not WINDOWS, reason="the Windows path rules apply only on Windows")
@pytest.mark.parametrize(("command", "ordinary", "drive"), CORPUS)
def test_given_a_corpus_command_when_validated_at_an_ordinary_folder_and_at_a_drive_root_given_as_text_then_the_verdicts_are_as_recorded(
    text_file_system, command, ordinary, drive
):
    for root, expected in [(ORDINARY_ROOT, ordinary)] + [(d, drive) for d in DRIVE_ROOTS]:
        text_file_system.present.clear()
        for word in PRESENT.get(command, []):
            text_file_system.present.add(
                text_file_system.key(agent_tools._windows_reading(root, word))
            )
        assert _verdict(root, command) == expected, (root, command)


ROOTED_WORDS = [
    "/c/Windows/win.ini",
    "/tmp/x",
    "/dev/clipboard",
    "/proc/version",
    "/usr/bin",
    "/",
    "/c",
    "/c//Windows/win.ini",
    "/c\\Windows\\win.ini",
    "\\c/Windows/win.ini",
]


@pytest.mark.parametrize("word", ROOTED_WORDS)
def test_given_a_rooted_word_and_a_share_root_given_as_text_when_cat_names_it_then_the_verdict_is_as_recorded(
    monkeypatch, word
):
    # Windows is stood in for and the two steps that touch the file system are replaced: the link
    # walk finds no link, and the containment check decides on the text alone (what resolve() and
    # is_relative_to decide for a path without links). The share word reaches no real call, and
    # every word here holds a slash, so the validator asks nothing exists.
    from pathlib import PureWindowsPath

    decided = []

    def contained(root: str, form: str):
        decided.append(form)
        if not PureWindowsPath(form).is_relative_to(PureWindowsPath(root)):
            raise ValueError(agent_tools._OUTSIDE)
        return PureWindowsPath(form)

    monkeypatch.setattr(agent_tools, "_WINDOWS", True)
    monkeypatch.setattr(agent_tools, "_windows_link_reaches_share", lambda root, full: False)
    monkeypatch.setattr(agent_tools, "_repository_path", contained)
    monkeypatch.setattr(agent_tools.subprocess, "run", lambda *a, **k: pytest.fail("started"))
    for root in SHARE_ROOTS:
        decided.clear()
        # Defect, pinned as it is today: on a share root the word is read as a path inside it.
        assert _verdict(root, "cat '" + word + "'") == "runs", root
        assert decided == [agent_tools._windows_reading(root, word)], root
