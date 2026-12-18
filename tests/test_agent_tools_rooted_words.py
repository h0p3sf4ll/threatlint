"""Feature: on Windows a word that starts with one slash or backslash, read by the checks and by the programs.

The command line's checks read such a word the way a Win32 program does: rooted on the drive of the
started program's folder, the reviewed root. A program built on the MSYS2 runtime (Git for Windows'
cat, grep, head and the rest of its usr/bin) reads a slash-leading word through its own mount table
instead. These scenarios measure how each program really reads the spellings, only inside the test's
own temporary folder and with made-up file names: the real cat, cygpath and git found on PATH start
there, and nothing is created, read or looked up at a drive root.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import sys
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest

from threatlint import agent_tools
from threatlint.kernel.program_search import with_program_search

WINDOWS = os.name == "nt"
CONTENT = "tl-probe-content-5c1e"
# The real calls, taken before any stand-in replaces them.
_REAL_FILE_SYSTEM_CALLS = (os.stat, os.lstat, os.path.exists)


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


CLIMB = 40  # more ".." than the working folder has names above it


def test_given_a_relative_word_that_climbs_above_the_drive_root_when_cat_git_and_a_win32_program_open_it_then_only_the_msys2_cat_leaves_the_drive(
    probe,
):
    cat = _msys2_program("cat")
    # ../../(...)/c/Users/.../tl-probe-5c1e.txt from the working folder: Win32 stops each ".." at
    # the drive root, so the word names C:\c\Users\...; the MSYS2 runtime applies ".." to its own
    # path of the folder (/c/Users/.../elsewhere), reaches / (its installation) and then /c/...
    climbing = "../" * CLIMB + probe["posix"][1:]
    assert probe["run"]([cat, climbing]) == CONTENT
    assert probe["win32"](climbing).startswith("not opened")
    assert "could not open" in probe["git"](climbing)
    # The same after a folder that exists: src/../../(...)/c/Users/...
    (probe["file"].parent / "elsewhere" / "src").mkdir()
    through_src = "src/" + climbing
    assert probe["run"]([cat, through_src]) == CONTENT
    assert probe["win32"](through_src).startswith("not opened")
    # Climbing and then naming the path on the current drive: Win32 and git find the file, the
    # MSYS2 cat looks for it under its installation and does not.
    on_drive = "../" * CLIMB + probe["rest"][1:].replace("\\", "/")
    assert probe["win32"](on_drive) == CONTENT
    assert probe["git"](on_drive) == _blob(CONTENT + "\n")
    assert "No such file" in probe["run"]([cat, on_drive])


def test_given_a_climbing_word_with_backslashes_or_a_drive_when_cat_git_and_a_win32_program_open_it_then_all_three_read_it_the_win32_way(
    probe,
):
    cat = _msys2_program("cat")
    # A relative word holding a backslash, and one that names a drive, the MSYS2 runtime reads as a
    # Win32 path: ".." stops at the drive root for all three programs.
    backslashed = "..\\" * CLIMB + probe["drive"] + probe["rest"]  # ..\..\c\Users\...
    assert "No such file" in probe["run"]([cat, backslashed])
    assert probe["win32"](backslashed).startswith("not opened")
    assert "could not open" in probe["git"](backslashed)
    for mixed in (
        "../" * CLIMB + probe["drive"] + probe["rest"],  # ../../c\Users\...
        "..\\" * CLIMB + probe["posix"][1:],  # ..\..\c/Users/...
    ):
        assert "No such file" in probe["run"]([cat, mixed]), mixed
        assert probe["win32"](mixed).startswith("not opened"), mixed
    on_drive = "..\\" * CLIMB + probe["rest"][1:]  # ..\..\Users\...
    assert probe["run"]([cat, on_drive]) == CONTENT
    assert probe["win32"](on_drive) == CONTENT
    with_drive = probe["drive"] + ":/" + "../" * CLIMB + probe["rest"][1:].replace("\\", "/")
    assert probe["run"]([cat, with_drive]) == CONTENT
    assert probe["win32"](with_drive) == CONTENT
    assert probe["git"](with_drive) == _blob(CONTENT + "\n")


def test_given_a_drive_relative_word_that_climbs_when_cat_git_and_a_win32_program_open_it_then_none_leaves_the_drive_through_the_mount_table(
    probe,
):
    cat = _msys2_program("cat")
    (probe["file"].parent / "elsewhere" / "src").mkdir()
    # c:../../(...) names a drive with no separator after the colon. Had the MSYS2 cat climbed past
    # the drive root as it does for a word without a drive, it would reach / and then /c/... (the
    # file): none of the three programs does, in slashes, after a folder or in backslashes.
    drive = probe["drive"] + ":"
    for to_posix in (
        drive + "../" * CLIMB + probe["posix"][1:],  # c:../../c/Users/...
        drive + "src/" + "../" * CLIMB + probe["posix"][1:],  # c:src/../../c/Users/...
        drive + "..\\" * CLIMB + probe["drive"] + probe["rest"],  # c:..\..\c\Users\...
    ):
        assert "No such file" in probe["run"]([cat, to_posix]), to_posix
        assert probe["win32"](to_posix).startswith("not opened"), to_posix
        assert "could not open" in probe["git"](to_posix), to_posix
    # In backslashes the MSYS2 runtime reads it as a Win32 path: its ".." stops at the drive root,
    # as Win32's and git's do. In slashes it finds nothing there (nor through the mount table).
    backslashed = drive + "..\\" * CLIMB + probe["rest"][1:]  # c:..\..\Users\...
    assert probe["run"]([cat, backslashed]) == CONTENT
    assert probe["win32"](backslashed) == CONTENT
    assert probe["git"](backslashed) == _blob(CONTENT + "\n")
    slashed = drive + "../" * CLIMB + probe["rest"][1:].replace("\\", "/")  # c:../../Users/...
    assert "No such file" in probe["run"]([cat, slashed])
    assert probe["win32"](slashed) == CONTENT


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
    # A word judged as a path that starts with one slash or backslash is refused at every root: an
    # MSYS2 program opens a slash-leading word through its mount table (/c is drive C, /tmp the
    # user's temporary folder, / the Git installation, /dev and /proc virtual trees), not where the
    # check reads it. Before the rule a drive root took each of these as a path inside it.
    ("cat /c/Windows/win.ini", "outside", "outside"),
    ("head -n 1 /c/Windows/win.ini", "outside", "outside"),
    ("cat /tmp/x", "outside", "outside"),
    ("cat /dev/clipboard", "outside", "outside"),
    ("cat /proc/version", "outside", "outside"),
    ("ls /", "outside", "outside"),
    ("ls /c", "outside", "outside"),
    ("ls /tmp", "outside", "outside"),
    ("ls /usr/bin", "outside", "outside"),
    ("ls -la /tmp", "outside", "outside"),
    ("ls -l /", "outside", "outside"),
    ("ls /proc", "outside", "outside"),
    ("cat /etc/passwd", "outside", "outside"),
    ("cat /mingw64/etc/gitconfig", "outside", "outside"),
    ("tail -n 5 /c/Users/me/notes.txt", "outside", "outside"),
    ("wc -l /c/Windows/win.ini", "outside", "outside"),
    ("wc -m /dev/null", "outside", "outside"),
    ("cut -c1-5 /c/Windows/win.ini", "outside", "outside"),
    ("head -n 3 /usr/bin/cat", "outside", "outside"),
    ("grep -n x /c/Windows/win.ini", "outside", "outside"),
    ("grep -rn TODO /", "outside", "outside"),
    ("grep -l x /c/Users", "outside", "outside"),
    ("find / -name win.ini", "outside", "outside"),
    ("find /c -name x", "outside", "outside"),
    ("find / -maxdepth 1", "outside", "outside"),
    ("find src -newer /c/Windows/win.ini", "outside", "outside"),
    ("cat src/app.py /c/Windows/win.ini", "outside", "outside"),
    ("cat -- /c/Windows/win.ini", "outside", "outside"),
    # Quoted forms, a doubled slash inside the word, a lone slash and a slash-dot.
    ("cat '/c/Windows/win.ini'", "outside", "outside"),
    ('cat "/c/Windows/win.ini"', "outside", "outside"),
    ("cat /c//Windows/win.ini", "outside", "outside"),
    ("cat '/'", "outside", "outside"),
    ("cat /.", "outside", "outside"),
    # A slash first and backslashes after it: an MSYS2 program reads /c\Windows as /c/Windows.
    ("cat '/c\\Windows\\win.ini'", "outside", "outside"),
    # A backslash first: read as a path when it holds a slash or names something that exists.
    ("cat '\\c/Windows/win.ini'", "outside", "outside"),
    ("cat '\\Windows\\win.ini'", "outside", "outside"),
    ("ls '\\'", "outside", "outside"),
    # The rooted spelling of a path inside the ordinary folder (on its drive): an agent writes the
    # relative path (src/app.py) or the path with its drive letter (C:/tl-fake/repo/src/app.py).
    ("cat /tl-fake/repo/src/app.py", "outside", "outside"),
    ("head -n 1 /tl-fake/repo/src/app.py", "outside", "outside"),
    ("cat '\\tl-fake\\repo\\src\\app.py'", "outside", "outside"),
    # A separate option value and a search pattern or find expression that start with a slash are
    # judged as paths, as every word that does not start with "-" is.
    ("grep -rn '/api/v1' src", "outside", "outside"),
    ("grep -e /api src", "outside", "outside"),
    ("grep -- /api src", "outside", "outside"),
    ("find . -path '/x'", "outside", "outside"),
    ("cut -d / -f2 src/app.py", "outside", "outside"),
    # A value attached to an option is not judged for containment (the option tables will), so the
    # rule, which applies where the check decides containment, leaves it as it was.
    ("grep -e/api src", "runs", "runs"),
    ("grep --regexp=/api src", "runs", "runs"),
    ("grep --file=/c/Windows/win.ini x src", "runs", "runs"),
    ("cut -d/ -f2 src/app.py", "runs", "runs"),
    ("grep -e../c/x src", "runs", "runs"),
    # Words that are not paths, or name no rooted place.
    ("cat '\\c\\Windows\\win.ini'", "runs", "runs"),
    ("grep '\\d+' src/app.py", "runs", "runs"),
    ("grep '\\bfoo' src", "runs", "runs"),
    # find.exe expands the wildcard itself, so no find word may hold one on Windows.
    ("find . -name '*.py'", "option", "option"),
    ("cat src/app.py", "runs", "runs"),
    ("cat ./src/app.py", "runs", "runs"),
    ("cat C:/Windows/win.ini", "outside", "outside"),
    ("cat C:/tl-fake/repo/src/app.py", "runs", "outside"),
    ("cat Q:/src/app.py", "outside", "runs"),
    ("cat //host.invalid/share/x", "outside", "outside"),
    ("cat '\\\\host.invalid\\share\\x'", "outside", "outside"),
    # git reads a rooted word the Win32 way, as the checks do (the measurement above).
    ("git log -- /src/app.py", "outside", "runs"),
    ("git show HEAD:/x", "outside", "outside"),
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
    # A relative word whose ".." goes above the drive root: the checks stop each ".." there, as
    # Win32 does, while an MSYS2 program climbs to / (its installation) and goes on from there
    # (../c/x is C:\x, ../tmp the user's temporary folder).
    # So a non-git program's path word may not climb above the drive or share root, at any root.
    ("cat ../c/Windows/win.ini", "outside", "outside"),
    ("cat src/../../c/Users/me/.ssh/id_rsa", "outside", "outside"),
    ("ls ..", "outside", "outside"),
    ("find .. -name x", "outside", "outside"),
    ("cat ../tmp/x", "outside", "outside"),
    ("cat ../dev/clipboard", "outside", "outside"),
    ("head -n 1 ../../../c/Windows/win.ini", "outside", "outside"),
    ("grep -rn x ../c/Users", "outside", "outside"),
    ("cat ..//c/Windows/win.ini", "outside", "outside"),
    ("cat '../c/Windows/win.ini'", "outside", "outside"),
    ("wc -l ./../c/Windows/win.ini", "outside", "outside"),
    # Climbing above the drive and coming back down to the folder (inside it on Win32's reading)
    # is refused at an ordinary folder too: an agent writes the relative path, src/app.py.
    ("cat ../../../../tl-fake/repo/src/app.py", "outside", "outside"),
    ("cat '..\\..\\..\\..\\tl-fake\\repo\\src\\app.py'", "outside", "outside"),
    # Not judged as a path: a backslash word without a slash that names nothing that exists, and
    # a value attached to an option (the option tables will judge it).
    ("cat '..\\c\\Windows\\win.ini'", "runs", "runs"),
    ("grep --file=../c/Windows/win.ini x src", "runs", "runs"),
    # A drive-relative word (a drive letter and a colon with no separator after it) is read from
    # a per-drive working folder, and the checks, a Win32 program and an MSYS2 program do not read
    # it alike; nobody writes one honestly, so for a program other than git it is refused at every
    # root, a search pattern spelled so included. An agent writes the path relative to the folder
    # (src/app.py) or with a separator after the colon (Q:/src/app.py), and a pattern in brackets.
    ("cat Q:../c/x", "outside", "outside"),
    ("cat Q:src/../../c/x", "outside", "outside"),
    ("cat Q:..", "outside", "outside"),
    ("cat C:../../../tl-fake/repo/src/app.py", "outside", "outside"),
    ("cat Q:x", "outside", "outside"),
    ("cat Q:src/app.py", "outside", "outside"),
    ("cat C:src/app.py", "outside", "outside"),
    ("cat 'Q:..\\c\\x'", "outside", "outside"),
    ("ls Q:", "outside", "outside"),
    ("grep -rn 'a:hover' src", "outside", "outside"),
    ("find . -name 'x:y'", "outside", "outside"),
    ("grep -rn '[a]:hover' src", "runs", "runs"),
    # git reads a drive-relative word the Win32 way, as the checks do (the measurement above).
    ("git log -- Q:x", "runs", "runs"),
    ("git log -- Q:../c/x", "outside", "outside"),
    # The value attached to an option is not judged on its own.
    ("grep --file=Q:../c/x x src", "runs", "runs"),
    # A word that starts with "-" is judged as a path by the test every other word gets (after "--"
    # it is an operand the program opens): it holds a slash, or names something that exists, a
    # link included (on the form Win32 reads, which an MSYS2 program follows for a word with
    # backslashes and no slash, and -x need not exist). One that leaves the folder is refused at
    # every root, after "--" or before it. A git word that starts with "-" and holds a separator
    # is judged as a whole relative path too (git blame opens a path operand through a link in a
    # leading folder), read the Win32 way, so this one leaves an ordinary folder and stays inside
    # a drive's root, as "git log -- ../c/x" does.
    ("cat -- -x/../../c/Windows/win.ini", "outside", "outside"),
    ("cat -- -x/../../../Windows/win.ini", "outside", "outside"),
    ("grep -rn x -- -x/../../c/Users", "outside", "outside"),
    ("head -n 1 -- -n/../../c/x", "outside", "outside"),
    ("cat -- -x/app.py", "runs", "runs"),
    ("git log -- -x/../../c/x", "outside", "runs"),
    # The same with backslashes, a word that names nothing that exists: judged too, because it
    # starts with "-" and holds a separator.
    ("git log -- '-x\\..\\..\\nothere'", "outside", "runs"),
    # A git word that does not start with "-" is judged as every other word (a slash, "." or "..",
    # or something that exists): one with backslashes and no slash that names nothing is not
    # judged, as in the Workbench, and git finds nothing there either.
    ("git log -- 'src\\..\\..\\nothere'", "runs", "runs"),
    ("cat -- '-x\\..\\..\\outside.txt'", "outside", "outside"),
    ("head -n 1 -- '-nope\\..\\..\\outside.txt'", "outside", "outside"),
    ("grep -rn x -- '-x\\..\\..\\..\\Windows\\win.ini'", "outside", "outside"),
    ("cat '-x\\..\\..\\outside.txt'", "outside", "outside"),
    ("cat -- -lnk", "outside", "outside"),
    ("ls -- -lnk", "outside", "outside"),
    ("find . -newer -lnk", "outside", "outside"),
    ("wc -l -- -lnk", "outside", "outside"),
    ("grep -rn x -- -lnk", "outside", "outside"),
    ("ls -- -up", "outside", "outside"),
    ("cat lnk", "outside", "outside"),
    # An option word spelled like such a link is tested as every word is, so it is refused too
    # (an agent writes the option another way, ls -l -n -k); one spelled like a file inside the
    # folder (a file named -n) is a path inside it and runs.
    ("ls -lnk", "outside", "outside"),
    ("grep -n x src", "runs", "runs"),
    # Dash-leading words inside the folder, and options. A word with backslashes and no slash that
    # names nothing that exists is not judged: the program, which reads it as Win32 does, finds
    # nothing there either.
    ("cat -- '-x\\..\\..\\..\\Windows\\nothing.ini'", "runs", "runs"),
    ("cat -- '-x\\app.py'", "runs", "runs"),
    ("cat -- '-x\\..\\src\\app.py'", "runs", "runs"),
    ("cat -- -notes", "runs", "runs"),
    ("cat -- -x/../src/app.py", "runs", "runs"),
    ("grep -rnF '-e..\\..\\..\\x' src", "runs", "runs"),
    ("grep -e../../x src", "runs", "runs"),
    ("ls -la src", "runs", "runs"),
    ("grep -rn -i -e TODO -- src", "runs", "runs"),
    # -lnk is a link out of the folder: the share walk refuses it at the folder's edge.
    ("git log -- -lnk", "outside", "outside"),
    # An option whose whole word holds a slash is judged whole, as every such word since d2f45ff
    # (the value attached to it is not judged on its own): these two leave the folder.
    ("grep -rn --regexp=../../../etc/passwd tests", "outside", "outside"),
    ("grep -rnF -e/../../ src", "outside", "outside"),
    # The same search written with the dots in brackets names no climb.
    ("grep -rn '[.][.]/[.][.]/[.][.]/etc/passwd' tests", "runs", "runs"),
    # git reads ".." the Win32 way, as the checks do (the measurement above).
    ("git log -- ../c/x", "outside", "runs"),
    ("git ls-files ..", "outside", "runs"),
]
# Words whose Win32 reading the stand-in answers as present: a backslash-leading word without a
# slash is taken as a path only when it names something that exists.
PRESENT = {
    "cat '\\Windows\\win.ini'": ["\\Windows\\win.ini"],
    "ls '\\'": ["\\"],
    "cat '\\tl-fake\\repo\\src\\app.py'": ["\\tl-fake\\repo\\src\\app.py"],
    "cat '..\\..\\..\\..\\tl-fake\\repo\\src\\app.py'": [
        "..\\..\\..\\..\\tl-fake\\repo\\src\\app.py"
    ],
    # A drive's root exists.
    "cat Q:..": ["Q:.."],
    "ls Q:": ["Q:"],
    # The file a dash-leading word climbs to with backslashes exists (outside the folder), and
    # so do the files inside it; the others name nothing.
    "cat -- '-x\\..\\..\\outside.txt'": ["-x\\..\\..\\outside.txt"],
    "head -n 1 -- '-nope\\..\\..\\outside.txt'": ["-nope\\..\\..\\outside.txt"],
    "grep -rn x -- '-x\\..\\..\\..\\Windows\\win.ini'": ["-x\\..\\..\\..\\Windows\\win.ini"],
    "cat '-x\\..\\..\\outside.txt'": ["-x\\..\\..\\outside.txt"],
    "cat -- '-x\\app.py'": ["-x\\app.py"],
    "cat -- '-x\\..\\src\\app.py'": ["-x\\..\\src\\app.py"],
    "cat -- -notes": ["-notes"],
    # A file named -n inside the folder.
    "grep -n x src": ["-n"],
}
# A file outside every root of the corpus (a drive root's own drive is another one), and the
# folder that holds it.
OUTSIDE_FILE = "C:\\tl-fake\\outside.txt"
OUTSIDE_FOLDER = "C:\\tl-fake"
# Words the stand-in answers as links to OUTSIDE_FILE, which exists.
LINKS = {
    command: [word]
    for command, word in [
        ("cat -- -lnk", "-lnk"),
        ("ls -- -lnk", "-lnk"),
        ("find . -newer -lnk", "-lnk"),
        ("wc -l -- -lnk", "-lnk"),
        ("grep -rn x -- -lnk", "-lnk"),
        ("cat lnk", "lnk"),
        ("git log -- -lnk", "-lnk"),
        ("ls -lnk", "-lnk"),
    ]
}
# Words the stand-in answers as links to OUTSIDE_FOLDER, which exists.
FOLDER_LINKS = {"ls -- -up": ["-up"]}


@pytest.fixture
def text_file_system(monkeypatch):
    """Every file-system call the validator makes, answered on the text alone and never made:
    os.stat finds a regular file only at a path in .present (normalized), after following the
    stand-in links in .links (a normalized path mapped to an absolute target), a folder at each
    folder above one, and nothing elsewhere; os.lstat reports such a link as a link and os.readlink
    gives its target;
    os.path.realpath gives the normalized text with the links followed; os.readlink of anything
    else and subprocess.run fail the test. So a root given as text (a drive root included) is never
    looked up."""
    import ntpath
    import stat as stat_module

    present: set[str] = set()
    links: dict[str, str] = {}
    # Every path a stand-in was asked about, as given: the real call it stands for never runs.
    asked: list[str] = []

    def key(path) -> str:
        return ntpath.normcase(ntpath.normpath(os.fspath(path)))

    def realpath(path, *args, **kwargs) -> str:
        current = ntpath.normpath(os.fspath(path))
        for _ in range(agent_tools._WINDOWS_LINK_HOPS):
            folded = key(current)
            link = next(
                (name for name in links if folded == name or folded.startswith(name + "\\")),
                None,
            )
            if link is None:
                return current
            current = ntpath.normpath(links[link] + current[len(link) :])
        pytest.fail("the stand-in links loop")

    def regular():
        return os.stat_result((stat_module.S_IFREG | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0))

    def folder():
        return os.stat_result((stat_module.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0))

    def stat(path, *args, **kwargs):
        asked.append(os.fspath(path))
        found = key(realpath(path))
        if found in present:
            return regular()
        if any(name.startswith(found.rstrip("\\") + "\\") for name in present):
            return folder()
        raise FileNotFoundError(2, "answered on text", os.fspath(path))

    def lstat(path, *args, **kwargs):
        if key(path) in links:
            asked.append(os.fspath(path))
            return os.stat_result((stat_module.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return stat(path)

    def readlink(path, *args, **kwargs) -> str:
        if key(path) not in links:
            pytest.fail("readlink")
        return links[key(path)]

    def exists(path) -> bool:
        try:
            stat(path)
        except FileNotFoundError:
            return False
        return True

    monkeypatch.setattr(os, "stat", stat)
    monkeypatch.setattr(os, "lstat", lstat)
    # A newer pathlib asks os.path.exists (on Windows a C function that never calls os.stat).
    for name in ("exists", "lexists", "isfile", "isdir"):
        monkeypatch.setattr(os.path, name, exists)
    monkeypatch.setattr(os.path, "realpath", realpath)
    monkeypatch.setattr(os, "readlink", readlink)
    monkeypatch.setattr(agent_tools.subprocess, "run", lambda *a, **k: pytest.fail("started"))
    return SimpleNamespace(present=present, links=links, key=key, asked=asked)


def _verdict(root: str, command: str) -> str:
    try:
        agent_tools._validate_bash(root, command)
    except ValueError as error:
        message = str(error)
        if message == agent_tools._OUTSIDE:
            return "outside"
        return "option" if "unsafe inspection option" in message else "denied"
    return "runs"


# The one table of the rows where the two runtimes still differ on purpose, each with its reason;
# web/tests/agent-tools-rooted-words.test.cjs reads it too.
DIFFERENCES = json.loads(
    (Path(__file__).parent / "fixtures" / "bash-word-runtime-differences.json").read_text(
        encoding="ascii"
    )
)


def test_given_the_table_of_runtime_differences_when_read_then_each_row_is_a_dash_leading_or_drive_relative_corpus_row_with_its_verdicts_and_the_runtimes_differ_there():
    corpus = {command: (ordinary, drive) for command, ordinary, drive in CORPUS}
    assert DIFFERENCES["rows"]
    for row in DIFFERENCES["rows"]:
        command, verdicts = row["commandLine"], tuple(row["commandLineVerdicts"])
        assert corpus.get(command) == verdicts, command
        words = shlex.split(command)[1:]
        assert any(
            (word.startswith("-") and word != "--") or agent_tools._windows_drive_relative(word)
            for word in words
        ), command
        workbench = row["workbenchVerdicts"]
        pairs = [
            (verdicts[0], workbench[0]),
            (verdicts[1], workbench[1]),
            (verdicts[1], workbench[2]),
        ]
        assert any((mine == "runs") != (theirs == "runs") for mine, theirs in pairs), command
        assert row["reason"].strip(), command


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
        _answer_on_text(text_file_system, root, command)
        assert _verdict(root, command) == expected, (root, command)


def _answer_on_text(text_file_system, root: str, command: str) -> None:
    """Makes the stand-in answer the command's PRESENT words, LINKS and FOLDER_LINKS at root, and
    nothing else."""
    text_file_system.present.clear()
    text_file_system.links.clear()
    for word in PRESENT.get(command, []):
        text_file_system.present.add(text_file_system.key(agent_tools._windows_reading(root, word)))
    for words, target in [
        (LINKS.get(command, []), OUTSIDE_FILE),
        (FOLDER_LINKS.get(command, []), OUTSIDE_FOLDER),
    ]:
        for word in words:
            text_file_system.links[
                text_file_system.key(agent_tools._windows_reading(root, word))
            ] = target
            text_file_system.present.add(text_file_system.key(target))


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


@pytest.mark.parametrize(
    ("word", "rooted"),
    [(word, True) for word in ROOTED_WORDS]
    + [
        ("C:/Windows/win.ini", False),
        ("c:\\x", False),
        ("Q:", False),
        ("Q:x", False),
        ("src/app.py", False),
        ("./src", False),
        ("-e/api", False),
        ("--file=/c/x", False),
        ("//host.invalid/share/x", False),
        ("\\\\host.invalid\\share\\x", False),
        ("", False),
    ],
)
def test_given_a_word_when_asked_whether_it_is_rooted_without_a_drive_then_only_one_leading_slash_or_backslash_counts_on_every_system(
    word, rooted
):
    assert agent_tools._windows_rooted_without_drive(word) is rooted


@pytest.mark.parametrize(
    ("word", "relative"),
    [
        ("Q:", True),
        ("Q:x", True),
        ("q:..", True),
        ("Q:../c/x", True),
        ("Q:..\\c\\x", True),
        ("a:hover", True),
        ("Q:/x", False),
        ("Q:\\x", False),
        ("QQ:x", False),
        ("-Q:x", False),
        ("--file=Q:x", False),
        ("src/app.py", False),
        ("//host.invalid/share/x", False),
        ("", False),
    ],
)
def test_given_a_word_when_asked_whether_it_is_drive_relative_then_only_a_drive_letter_and_a_colon_without_a_separator_count_on_every_system(
    word, relative
):
    assert agent_tools._windows_drive_relative(word) is relative


@pytest.mark.parametrize(
    ("root", "word", "climbs"),
    [
        ("Q:\\", "..", True),
        ("Q:/", "../c/x", True),
        ("Q:\\", "src/../../c/x", True),
        ("Q:\\", "..\\c\\x", True),
        ("Q:\\", "./../x", True),
        ("Q:\\", "src/..", False),
        ("Q:\\", "./src/../x", False),
        ("Q:\\", "src/app.py", False),
        ("Q:\\", "..x", False),
        ("Q:\\", "...", False),
        ("Q:\\", "/..", False),
        ("Q:\\", "\\..", False),
        ("Q:\\", "C:/../x", False),
        ("Q:\\", "Q:..", False),
        (ORDINARY_ROOT, "../../x", False),
        (ORDINARY_ROOT, "../../../x", True),
        (ORDINARY_ROOT, "..\\..\\..\\x", True),
        (ORDINARY_ROOT, "src/../../../../x", True),
        (SHARE_ROOTS[0], "..", True),
        (SHARE_ROOTS[1], "../c/x", True),
        (SHARE_ROOTS[0] + "repo", "../x", False),
        (SHARE_ROOTS[1] + "repo", "../../x", True),
    ],
)
def test_given_a_root_and_a_word_given_as_text_when_asked_whether_the_word_climbs_above_the_volume_then_only_a_dot_dot_past_the_drive_or_share_root_counts_on_every_system(
    root, word, climbs
):
    assert agent_tools._windows_climbs_above_volume(root, word) is climbs


@pytest.fixture
def share_validator(text_file_system, monkeypatch):
    """_validate_bash with Windows stood in for and the steps that touch the file system
    replaced: the link walks find no link, and the containment check decides on the text alone
    (what resolve() and is_relative_to decide for a path without links), recording each form it is
    asked about. The validator still asks whether a word without a slash exists under the root
    (git's "log" and "--", ".."): text_file_system answers that on the text, so no share word
    reaches a real file-system call, which on Windows would look the made-up host up over the
    network."""
    decided: list[str] = []

    def contained(root: str, form: str):
        decided.append(form)
        if not PureWindowsPath(form).is_relative_to(PureWindowsPath(root)):
            raise ValueError(agent_tools._OUTSIDE)
        return PureWindowsPath(form)

    monkeypatch.setattr(agent_tools, "_WINDOWS", True)
    monkeypatch.setattr(agent_tools, "_windows_link_reaches_share", lambda root, full: False)
    monkeypatch.setattr(agent_tools, "_windows_walk_as_written", lambda root, word: None)
    monkeypatch.setattr(agent_tools, "_repository_path", contained)

    def asked_only_stand_ins() -> set[str]:
        """The names of the paths the stand-ins answered; the real calls are never reached."""
        current = (os.stat, os.lstat, os.path.exists)
        assert all(now is not real for now, real in zip(current, _REAL_FILE_SYSTEM_CALLS))
        return {PureWindowsPath(p).name for p in text_file_system.asked}

    def clear() -> None:
        decided.clear()
        text_file_system.asked.clear()

    return SimpleNamespace(decided=decided, asked=asked_only_stand_ins, clear=clear)


@pytest.mark.parametrize("word", ROOTED_WORDS)
def test_given_a_rooted_word_and_a_share_root_given_as_text_when_cat_and_git_name_it_then_cat_is_refused_and_git_keeps_the_containment_verdict(
    share_validator, word
):
    for root in SHARE_ROOTS:
        share_validator.clear()
        # On its text the word lands inside the share (the reading before the rule took it so), and
        # the rule refuses it before the containment check is asked.
        assert PureWindowsPath(agent_tools._windows_reading(root, word)).is_relative_to(root)
        assert agent_tools._windows_rooted_without_drive(word)
        assert _verdict(root, "cat '" + word + "'") == "outside", root
        assert share_validator.decided == [], root
        # git reads the word as the check does, so its verdict is the containment check's.
        assert _verdict(root, "git log -- '" + word + "'") == "runs", root
        assert share_validator.decided == [agent_tools._windows_reading(root, word)], root
        # Each share path the validator asked about went to the stand-in, never to the real call
        # (git's options, "--" included, are never judged, so never looked up).
        assert share_validator.asked() == {"log"}, root


CLIMBING_WORDS = ["../c/Windows/win.ini", "src/../../c/x", "..", "../tmp/x", "../dev/clipboard"]


@pytest.mark.parametrize("word", CLIMBING_WORDS)
def test_given_a_word_that_climbs_above_a_share_root_given_as_text_when_cat_and_git_name_it_then_the_verdicts_are_as_recorded(
    share_validator, word
):
    for root in SHARE_ROOTS:
        share_validator.clear()
        # On its text the word stops at the share's root and lands inside it, where an MSYS2
        # program climbs above the share (to another share of the same host, believed, not run).
        assert PureWindowsPath(agent_tools._windows_reading(root, word)).is_relative_to(root)
        # The rule refuses it for cat before the containment check is asked.
        assert _verdict(root, "cat " + word) == "outside", root
        assert share_validator.decided == [], root
        # git reads ".." the Win32 way, as the check does, so its verdict is the containment check's.
        assert _verdict(root, "git log -- " + word) == "runs", root
        assert share_validator.asked() <= {"log", "--", ".."}, root


def test_given_a_dash_leading_operand_that_climbs_above_a_share_root_given_as_text_when_cat_names_it_after_an_end_of_options_marker_then_the_verdict_is_as_recorded(
    share_validator,
):
    for root in SHARE_ROOTS:
        share_validator.clear()
        # The whole word is judged: the climbing rule refuses it before the containment check.
        # The end-of-options marker is asked about as every word is, through the stand-in.
        assert _verdict(root, "cat -- -x/../../c/Windows/win.ini") == "outside", root
        assert share_validator.decided == [], root
        assert share_validator.asked() == {"--"}, root
        # One that stays inside the share goes to the containment check, on its text.
        assert _verdict(root, "cat -- -x/app.py") == "runs", root
        assert share_validator.decided == [agent_tools._windows_reading(root, "-x/app.py")], root
        assert share_validator.asked() == {"--"}, root


def test_given_a_folder_named_like_an_option_when_a_word_after_an_end_of_options_marker_climbs_through_it_out_of_the_root_then_the_verdict_is_as_recorded_on_every_system(
    tmp_path,
):
    # Made-up names in the test's own folder: repo/-x exists, and the file beside repo is outside.
    repo = tmp_path / "repo"
    (repo / "-x").mkdir(parents=True)
    (repo / "-x" / "app.py").write_text("inside\n", encoding="ascii")
    (tmp_path / "tl-outside-5c1e.txt").write_text("outside\n", encoding="ascii")
    # cat opens -x/../../tl-outside-5c1e.txt, a file outside the root: the whole word is judged.
    with pytest.raises(ValueError) as refused:
        agent_tools._validate_bash(str(repo), "cat -- -x/../../tl-outside-5c1e.txt")
    assert str(refused.value) == agent_tools._OUTSIDE
    assert agent_tools._validate_bash(str(repo), "cat -- -x/app.py")
    assert agent_tools._validate_bash(str(repo), "grep -e/api -- -x/app.py")
    assert agent_tools._validate_bash(str(repo), "cut -d/ -f2 -- -x/app.py")
