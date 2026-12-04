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
import shutil
import sys
from pathlib import Path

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
