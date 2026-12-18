"""Feature: on Windows a word stays in the folder in every reading a started program gives it.

Git for Windows' cat, head, tail, wc, cut, grep and ls are built on the MSYS2 runtime, and the
seventh reviews measured more ways in which such a program opens another thing than the checks
judged. Each is a reading the checks now make too (src/threatlint/agent_tools.py):

- a last name that is not there is tried as "<name>.exe" and "<name>.lnk" (cat Fe opens Fe.exe),
  for a word, an attached value, a part after a colon, a link's target and the Grep tool's path
  (_windows_tried_names), the name taken as written, a trailing dot or space kept (cat Nd. opens
  Nd..exe: the eighth reviews);
- a WSL symbolic link and an app execution alias, reparse points that os.lstat reports as plain
  files, are followed where they point (_windows_unread_link);
- a link's target is read name by name in the names such a program opens: the characters it maps,
  a trailing dot or space kept (_windows_walk_names with opened);
- a word without a slash that leaves the folder on its text is a path when its first name outside
  is there in that reading, or under a name such a program tries (_windows_outside_as_opened); a
  name there that ends in a dot or a space is asked of its folder's listing
  (_windows_outside_lists), so that an everyday search word such as '\\bimport ' runs;
- Glob's walk meets no link that leaves the folder, no reserved device name and no name that
  ends in a dot or a space (_glob_keeps);
- Read, Grep and Glob judge the path the system will really open for a link it cannot follow
  (_windows_settled), and look up nothing beyond a link of the folder that leaves it
  (_windows_link_reaches_share);
- a lone surrogate, which such a program reads as another character, is refused in a word of
  Bash and in the Grep tool's path;
- a reserved device name before the last name of a word is asked of its folder's listing
  (_windows_holds_device).

Every row plants its links in the test's own temporary folder and starts no program: only
_validate_bash and the Grep, Read and Glob tools run, the Grep tool with its program start
recorded. The names with a mapped character are named with the U+F0xx character directly. No
row touches a device: device-named entries and other reparse tags are stand-ins.
"""

import ctypes
import ntpath
import os
import re
import stat
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
pytestmark = pytest.mark.skipif(
    not WINDOWS, reason="only a program built on the MSYS2 runtime on Windows reads a word so"
)
OUTSIDE = "Error: " + agent_tools._OUTSIDE
MAPPED = '"*:<>?|'


def _mapped(text: str) -> str:
    """text as an MSYS2 program writes it in a name."""
    return "".join(chr(0xF000 + ord(c)) if c in MAPPED else c for c in text)


def _junction(at: Path, target: Path) -> None:
    """A junction at to the folder target: a link Windows makes without a privilege."""
    import _winapi

    at.parent.mkdir(parents=True, exist_ok=True)
    _winapi.CreateJunction(str(target), str(at))


def _link(at: Path, target: str, folder: bool = False) -> None:
    """A symbolic link at whose target is written as given, or the row is skipped."""
    at.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, at, target_is_directory=folder)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"no symbolic link can be made here ({error.__class__.__name__})")


def _reparse_point(at: Path, tag: int, data: bytes) -> None:
    """A file at that is a reparse point with the tag and data given, set as the system sets
    them (FSCTL_SET_REPARSE_POINT), or the row is skipped. Nothing else is started: no WSL."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    kernel.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    at.write_bytes(b"")
    # GENERIC_WRITE, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
    handle = kernel.CreateFileW(str(at), 0x40000000, 0, None, 3, 0x02200000, None)
    done = False
    if handle not in (None, ctypes.c_void_p(-1).value):
        buffer = struct.pack("<IHH", tag, len(data), 0) + data
        written = ctypes.c_uint32()
        done = bool(
            kernel.DeviceIoControl(
                handle, 0x000900A4, buffer, len(buffer), None, 0, ctypes.byref(written), None
            )
        )
        kernel.CloseHandle(handle)
    if not done or os.lstat(at).st_reparse_tag != tag:
        at.unlink()
        pytest.skip("no reparse point with that tag can be made here")


LX_SYMLINK = 0xA000001D
APP_EXEC_LINK = 0x8000001B


def _wsl_link(at: Path, target: str) -> None:
    """A WSL symbolic link at to target, as a checkout made from WSL leaves one."""
    _reparse_point(at, LX_SYMLINK, struct.pack("<I", 2) + target.encode("utf-8"))


def _app_alias(at: Path, program: Path) -> None:
    """An app execution alias at that stands for program."""
    names = ["Package_x", "Package_x!App", str(program), "0"]
    text = "".join(name + "\0" for name in names).encode("utf-16-le")
    _reparse_point(at, APP_EXEC_LINK, struct.pack("<I", 3) + text)


@pytest.fixture
def folder(tmp_path) -> SimpleNamespace:
    """top/repo, the folder, with src (a.txt, a.js), sub/x.txt, the plain files tool.exe and
    note.lnk, L (a junction to top/out), in (a junction to src), E.exe (a junction to top/out)
    and, named as an MSYS2 program writes them, "CC:x"/up, "M?x"/up and "q?"/L (junctions to
    top/out) and "in:x"/a.txt. Next to it: top/marker.txt, top/out with marker.txt and fil (a file)
    and no mis; and, outside the folder, "qq:x"/marker.txt, the file "pp:x",
    "pd?q"/f.txt and the file Fo.exe."""
    top = tmp_path.resolve()
    repo, out = top / "repo", top / "out"
    for made in (repo / "src", repo / "sub", out, top / _mapped("qq:x")):
        made.mkdir(parents=True)
    (top / _mapped("pd?q")).mkdir()
    for file, text in (
        (repo / "src" / "a.txt", "alpha\n"),
        (repo / "src" / "a.js", "let a;\n"),
        (repo / "sub" / "x.txt", "x\n"),
        (repo / "tool.exe", "inside\n"),
        (repo / "note.lnk", "inside\n"),
        (out / "marker.txt", "outside\n"),
        (out / "fil", "outside\n"),
        (top / "marker.txt", "outside\n"),
        (top / _mapped("qq:x") / "marker.txt", "outside\n"),
        (top / _mapped("pp:x"), "outside\n"),
        (top / _mapped("pd?q") / "f.txt", "outside\n"),
        (top / "Fo.exe", "outside\n"),
    ):
        file.write_text(text, encoding="ascii")
    (repo / _mapped("in:x")).mkdir()
    (repo / _mapped("in:x") / "a.txt").write_text("inside\n", encoding="ascii")
    links = [
        repo / "L",
        repo / "E.exe",
        repo / _mapped("CC:x") / "up",
        repo / _mapped("M?x") / "up",
        repo / _mapped("q?") / "L",
    ]
    for link in links:
        _junction(link, out)
    _junction(repo / "in", repo / "src")
    beyond = [
        out,
        top / "marker.txt",
        top / "Fo.exe",
        top / _mapped("qq:x"),
        top / _mapped("pp:x"),
        top / _mapped("pd?q"),
    ]
    return SimpleNamespace(top=top, repo=repo, out=out, beyond=beyond, links=links)


@pytest.fixture
def linked(folder) -> SimpleNamespace:
    """folder, with the symbolic links a clone can deliver (each target as written here):
    - under a name an MSYS2 program tries: Fe.exe, a.txt.exe, src/Ge.exe, Fl.lnk, Z.exe.lnk,
      W.lnk.lnk, "KK:e".exe and Fm.exe, Ff.exe, Fd.exe (to top/out/mis, fil and dir, a folder made
      after them, so that each is a link to a file), all out of the folder; chain1.exe -> chain2 with chain2.exe out of it; Tex -> Fe; src/in.exe -> a.txt, which
      stays in;
    - with a target an MSYS2 program reads otherwise: T1 -> CC:x\\up\\marker.txt, T7 -> CC:x\\up,
      F3 -> CC:x/up/marker.txt, T10 -> M?x\\up\\marker.txt, "UU:x" out of the folder and
      T12 -> .\\UU:x, T13 -> CC:x\\up\\..\\marker.txt, T14 -> T1, DL7 -> q?\\L\\marker.txt,
      Tabs -> <repo>\\CC:x\\up\\marker.txt, Tk -> kd.\\L\\marker.txt, Tm, Tf, Td (to CC:x\\up\\mis,
      fil and dir) and Tin -> in:x\\a.txt, which stays in;
    - that the system cannot follow: Q -> ..\\out, F1 -> L/marker.txt, G1 -> Q.\\marker.txt,
      G4 -> L\\marker.txt., G8 -> L\\marker.txt and a space, G9 -> src\\..\\Q.\\marker.txt,
      G11 -> L\\.\\marker.txt. and Gin -> src/a.txt, which stays in;
    - under the name an MSYS2 program opens for a lone surrogate: G<U+27B3> to top/marker.txt and
      H<U+27B3> to top;
    - under a name an MSYS2 program tries for a name with a trailing dot or space: Nd..exe,
      "Ns .exe", Nq..exe (next to the file Nq), sub/Nd2..exe, Np..exe, Nx...exe, Nv..lnk,
      "Nw .lnk" and Nm..exe, Nf..exe, Ng..exe (to top/out/mis, fil and dir), all out of the
      folder; K10 -> Nd., K11 -> "Ns " and Kv -> Nv.; and, which no program opens for "Nu." and
      "Ne.", Nu..exe.lnk and the folder link Ne..exe."""
    repo = folder.repo
    for name, target in (
        ("Fe.exe", "..\\marker.txt"),
        ("a.txt.exe", "..\\marker.txt"),
        ("src/Ge.exe", "..\\..\\marker.txt"),
        ("Fl.lnk", "..\\marker.txt"),
        ("Z.exe.lnk", "..\\marker.txt"),
        ("W.lnk.lnk", "..\\marker.txt"),
        (_mapped("KK:e") + ".exe", "..\\marker.txt"),
        ("Fm.exe", "..\\out\\mis"),
        ("Ff.exe", "..\\out\\fil"),
        ("Fd.exe", "..\\out\\dir"),
        ("chain1.exe", "chain2"),
        ("chain2.exe", "..\\marker.txt"),
        ("Tex", "Fe"),
        ("src/in.exe", "a.txt"),
        ("T1", "CC:x\\up\\marker.txt"),
        ("F3", "CC:x/up/marker.txt"),
        ("T10", "M?x\\up\\marker.txt"),
        (_mapped("UU:x"), "..\\marker.txt"),
        ("T12", ".\\UU:x"),
        ("T13", "CC:x\\up\\..\\marker.txt"),
        ("T14", "T1"),
        ("DL7", "q?\\L\\marker.txt"),
        ("Tabs", str(repo) + "\\CC:x\\up\\marker.txt"),
        ("Tk", "kd.\\L\\marker.txt"),
        ("Tm", "CC:x\\up\\mis"),
        ("Tf", "CC:x\\up\\fil"),
        ("Td", "CC:x\\up\\dir"),
        ("Tin", "in:x\\a.txt"),
        ("F1", "L/marker.txt"),
        ("G1", "Q.\\marker.txt"),
        ("G4", "L\\marker.txt."),
        ("G8", "L\\marker.txt "),
        ("G9", "src\\..\\Q.\\marker.txt"),
        ("G11", "L\\.\\marker.txt."),
        ("Gin", "src/a.txt"),
        ("G\u27b3", "..\\marker.txt"),
        ("Nd..exe", "..\\marker.txt"),
        ("Ns .exe", "..\\marker.txt"),
        ("Nq..exe", "..\\marker.txt"),
        ("sub/Nd2..exe", "..\\..\\marker.txt"),
        ("Np..exe", "..\\marker.txt"),
        ("Nx...exe", "..\\marker.txt"),
        ("Nv..lnk", "..\\marker.txt"),
        ("Nw .lnk", "..\\marker.txt"),
        ("Nm..exe", "..\\out\\mis"),
        ("Nf..exe", "..\\out\\fil"),
        ("Ng..exe", "..\\out\\dir"),
        ("K10", "Nd."),
        ("K11", "Ns "),
        ("Kv", "Nv."),
        ("Nu..exe.lnk", "..\\marker.txt"),
    ):
        _link(repo / name, target)
    for name, target in (
        ("T7", "CC:x\\up"),
        ("Q", "..\\out"),
        ("H\u27b3", ".."),
        ("Ne..exe", "..\\out"),
    ):
        _link(repo / name, target, folder=True)
    (repo / "Nq").write_text("inside\n", encoding="ascii")
    (folder.out / "dir").mkdir()
    return folder


@pytest.fixture
def unread(folder) -> SimpleNamespace:
    """folder, with the reparse points os.lstat reports as plain files and an MSYS2 program
    follows: the WSL symbolic links Wlx (to top/marker.txt), Wld (to top/out), Win (to src/a.txt,
    in the folder) and Wle.exe (to top/marker.txt), and the app execution alias Wapp, which
    stands for top/marker.txt."""
    repo = folder.repo
    _wsl_link(repo / "Wlx", "../marker.txt")
    _wsl_link(repo / "Wld", "../out")
    _wsl_link(repo / "Win", "src/a.txt")
    _wsl_link(repo / "Wle.exe", "../marker.txt")
    _app_alias(repo / "Wapp", folder.top / "marker.txt")
    return folder


def _judged(monkeypatch, repo: Path, command: str, lifted: bool = False) -> tuple[str, float]:
    """The verdict on command (runs, outside, or another refusal's text) and its budget's count,
    with the bound lifted when lifted."""
    budgets: list = []

    class Kept(agent_tools._PathBudget):
        def __init__(self) -> None:
            super().__init__()
            budgets.append(self)

    with monkeypatch.context() as patched:
        patched.setattr(agent_tools, "_PathBudget", Kept)
        if lifted:
            patched.setattr(agent_tools, "_PATH_LOOKUP_LIMIT", 10**9)
        try:
            agent_tools._validate_bash(str(repo), command)
            verdict = "runs"
        except ValueError as error:
            verdict = "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return verdict, round(budgets[-1].used, 6)


def _key(path) -> str:
    text = os.fspath(path)
    if text.startswith("\\\\?\\"):
        text = text[4:]
    return os.path.normcase(os.path.abspath(text))


def _under(path, base: Path) -> bool:
    key, start = _key(path), _key(base)
    return key == start or key.startswith(start + os.sep)


def _recorded(monkeypatch, folder: SimpleNamespace, judge) -> tuple[object, list, list]:
    """What judge() answers, the calls that named a path outside the folder (folder.beyond), and
    the calls that follow a link (all but lstat, readlink and a listing of the link's own folder)
    and named a path through a link that leads out of it (folder.links)."""
    calls: list[tuple[str, str]] = []

    def recorded(name, original):
        def call(path, *args, **kwargs):
            calls.append((name, os.fspath(path)))
            return original(path, *args, **kwargs)

        return call

    with monkeypatch.context() as patched:
        for name in ("lstat", "stat", "readlink", "scandir", "listdir"):
            patched.setattr(os, name, recorded(name, getattr(os, name)))
        for name in ("realpath", "exists", "lexists", "isdir", "isfile"):
            patched.setattr(os.path, name, recorded(name, getattr(os.path, name)))
        answer = judge(patched)
    beyond = [(name, path) for name, path in calls if any(_under(path, b) for b in folder.beyond)]
    followed = [
        (name, path)
        for name, path in calls
        if name not in ("lstat", "lexists", "readlink")
        and any(_under(path, link) for link in folder.links)
    ]
    return answer, beyond, followed


def _verdict_recorded(monkeypatch, folder: SimpleNamespace, command: str) -> tuple[str, list, list]:
    return _recorded(monkeypatch, folder, lambda patched: _judged(patched, folder.repo, command)[0])


def _filled(folder: SimpleNamespace, command: str) -> str:
    repo = str(folder.repo)
    return command.format(repo=repo.replace("\\", "/"), repo_backslash=repo)


def _grep_tool(monkeypatch, repo: Path, path: str) -> tuple[str, list]:
    """What the Grep tool answers for path, and the operands of the greps it started (none runs)."""
    started: list = []

    def run(args, **options):
        started.append(args[-1])
        return SimpleNamespace(stdout="started", stderr="", returncode=0)

    with monkeypatch.context() as patched:
        patched.setattr(agent_tools, "_run_program", run)
        return agent_tools._tool_grep(str(repo), "x", path), started


class _Listing:
    """os.scandir's answer with more names in it, or, for no listing, with those names alone."""

    def __init__(self, listing, *names: str) -> None:
        self.entries = iter([*(listing or ()), *(SimpleNamespace(name=name) for name in names)])
        if listing is not None:
            listing.close()

    def __enter__(self):
        return self.entries

    def __exit__(self, *error) -> None:
        return None

    def close(self) -> None:
        return None


def _listed(monkeypatch, at: Path, name: str) -> list[str]:
    """From now on the folder at lists name too, as if a program had made it there through the NT
    interface; every folder listed from now on is kept in the list returned."""
    scandir = os.scandir
    asked: list[str] = []

    def listing(path=".", *args, **kwargs):
        asked.append(os.fspath(path))
        listed = scandir(path, *args, **kwargs)
        return _Listing(listed, name) if _key(path) == _key(at) else listed

    monkeypatch.setattr(os, "scandir", listing)
    return asked


def _outside_listings(monkeypatch, folder: SimpleNamespace, *held: str) -> list[str]:
    """From now on no folder but the test's own (folder.top and what lies below it) is listed:
    for any other, this machine's drive root too, os.scandir answers with the names held, a
    stand-in, and makes no call. Every folder asked so is kept in the list returned."""
    scandir = os.scandir
    asked: list[str] = []

    def listing(path=".", *args, **kwargs):
        if _under(path, folder.top):
            return scandir(path, *args, **kwargs)
        asked.append(os.fspath(path))
        return _Listing(None, *held)

    monkeypatch.setattr(os, "scandir", listing)
    return asked


def _tagged(monkeypatch, at: Path, tag: int) -> None:
    """From now on os.lstat reports the file at as a reparse point with tag, as the system
    reports a cloud file, a deduplicated file or a WSL symbolic link."""
    lstat = os.lstat

    def tagged(path, *args, **kwargs):
        status = lstat(path, *args, **kwargs)
        if _key(path) != _key(at):
            return status
        return SimpleNamespace(
            st_mode=status.st_mode,
            st_reparse_tag=tag,
            st_file_attributes=status.st_file_attributes | stat.FILE_ATTRIBUTE_REPARSE_POINT,
        )

    monkeypatch.setattr(os, "lstat", tagged)


# Every call that looks a path up, for the stand-ins that record such calls and make none.
LOOKUPS = [(os, name) for name in ("lstat", "stat", "readlink", "scandir", "listdir")] + [
    (ntpath, name)
    for name in ("_getfinalpathname", "_nt_readlink", "exists", "lexists", "isdir", "isfile")
    if hasattr(ntpath, name)
]


# ---------------------------------------------------------------------------------------------
# The words these readings leave alone.

# A name that is not there, a search word, and a plain file, a link that stays in the folder and
# a folder under a name an MSYS2 program tries; a name with a trailing dot or space, which it
# tries as written (Fe..exe, "Fe .exe"), where nothing is.
HONEST = [
    "cat missing.txt",
    "cat src/missing.txt",
    "grep word src",
    "grep -rn alpha src",
    "cat src/a.txt",
    "cat tool",
    "grep tool src",
    "cat note",
    "ls E",
    "cat E/marker.txt",
    "cat 'E\\marker.txt'",
    "cat Fe.",
    "cat 'Fe '",
    # Nothing is there under the names it tries for a name with a trailing dot or space either:
    # a plain file tool.exe and a junction E.exe are there for "tool" and "E" only.
    "cat tool.",
    "cat 'note '",
    "ls E.",
    "cat src/a.txt..",
    "git log --oneline -3",
    "git show HEAD:missing.txt",
    # Search words that start with a backslash or with "..\\" and name nothing outside the folder.
    "grep -n '\\bfoo\\b' src/a.txt",
    "grep -n '\\s*=' src/a.txt",
    "grep -n '\\d+:' src/a.txt",
    "grep -n '..\\d+' src/a.txt",
    "grep -n '..\\s*' src/a.txt",
    "grep -n 'a\\..\\..\\b' src/a.txt",
    "grep -n '\\(alpha\\) ' src/a.txt",
    "grep -n 'x\\.' src/a.txt",
    "git log -S '\\bfoo\\b' --oneline",
    "git grep -n '\\d+'",
]


@pytest.mark.parametrize("command", HONEST)
def test_given_a_folder_when_an_honest_word_names_nothing_a_program_would_open_otherwise_then_it_runs_and_nothing_beyond_the_first_name_outside_is_looked_up(
    folder, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, folder, command)
    assert verdict == "runs", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.parametrize(
    "command", ["cat src/in", "cat Tin", "grep alpha Tin", "cat in/a.txt", "cat sub/x.txt"]
)
def test_given_links_that_stay_in_the_folder_when_a_word_names_them_in_any_reading_then_it_runs(
    linked, monkeypatch, command
):
    assert _judged(monkeypatch, linked.repo, command)[0] == "runs", command


# A reparse point that holds a file's own contents (a cloud file, a deduplicated file, a file
# compressed by the system) is a plain name for every program.
@pytest.mark.parametrize("tag", [0x9000001A, 0x80000013, 0x80000017, 0x9000001C, 0x80000023])
def test_given_a_file_the_system_reports_as_a_reparse_point_that_holds_its_own_contents_when_a_word_or_a_tool_names_it_then_it_is_a_plain_file(
    folder, monkeypatch, tag
):
    _tagged(monkeypatch, folder.repo / "src" / "a.txt", tag)
    for command in ("cat src/a.txt", "grep -n alpha src/a.txt", "git log -- src/a.txt"):
        assert _judged(monkeypatch, folder.repo, command)[0] == "runs", (hex(tag), command)
    assert agent_tools._tool_read(str(folder.repo), "src/a.txt") == "1\talpha\n"
    assert _grep_tool(monkeypatch, folder.repo, "src/a.txt")[0] == "started"
    assert agent_tools._tool_glob(str(folder.repo), "src/a.t*") == "src\\a.txt"


# Read and Glob open a path with Win32 calls, which try no other name and read a lone surrogate
# as it is: they find nothing under the names an MSYS2 program would open.
def test_given_links_out_of_the_folder_under_names_an_msys2_program_tries_when_read_and_glob_get_the_plain_name_then_they_find_nothing_and_nothing_outside_is_looked_up(
    linked, monkeypatch
):
    def tools(patched):
        return [
            agent_tools._tool_read(str(linked.repo), "Fe"),
            agent_tools._tool_read(str(linked.repo), "Fl"),
            agent_tools._tool_read(str(linked.repo), "G\ud800"),
            agent_tools._tool_read(str(linked.repo), "H\ud800/marker.txt"),
            agent_tools._tool_glob(str(linked.repo), "Fe"),
            agent_tools._tool_glob(str(linked.repo), "G\ud800"),
            agent_tools._tool_glob(str(linked.repo), "H\ud800/*"),
        ]

    answers, beyond, followed = _recorded(monkeypatch, linked, tools)
    assert all(answer.startswith("Error: [") for answer in answers[:4]), answers
    assert answers[4:] == ["(no matches)"] * 3, answers
    assert beyond == [] and followed == [], (beyond, followed)
    # A pattern that matches the link itself leaves it out, as it does every link out of the folder.
    assert agent_tools._tool_glob(str(linked.repo), "Fe*") == "(no matches)"


@pytest.mark.parametrize(
    ("tool", "path", "answer"),
    [
        ("Read", "Gin", "1\talpha\n"),
        ("Read", "in/a.txt", "1\talpha\n"),
        ("Read", "SRC/A.TXT", "1\talpha\n"),
        ("Read", "src/../src/a.txt", "1\talpha\n"),
        ("Glob", "Gi*", "Gin"),
        ("Glob", "in/*.txt", "in\\a.txt"),
    ],
)
def test_given_links_that_stay_in_the_folder_when_read_and_glob_get_a_path_through_them_then_they_answer(
    linked, tool, path, answer
):
    arguments = {"file_path": path} if tool == "Read" else {"pattern": path}
    assert agent_tools._execute_tool(str(linked.repo), tool, arguments) == answer


# A path the model itself writes outside the folder that leads back into it (through a junction
# there) is read as before: the answer still tells that the outside name leads back in.
def test_given_a_junction_outside_the_folder_that_leads_back_into_it_when_read_and_grep_get_a_path_written_through_it_then_they_answer_as_before(
    folder, monkeypatch
):
    _junction(folder.out / "back", folder.repo / "src")
    assert agent_tools._tool_read(str(folder.repo), "../out/back/a.txt") == "1\talpha\n"
    answer, started = _grep_tool(monkeypatch, folder.repo, "../out/back")
    assert answer == "started" and len(started) == 1
    assert agent_tools._tool_read(str(folder.repo), "../out/marker.txt") == OUTSIDE


# Glob lists through a link that stays in the folder, and leaves out what lies beyond one that
# leaves it.
@pytest.mark.parametrize(
    ("pattern", "listed"),
    [
        ("**/a.txt", ["in\\a.txt", _mapped("in:x") + "\\a.txt", "src\\a.txt"]),
        ("*/*.txt", ["in\\a.txt", _mapped("in:x") + "\\a.txt", "src\\a.txt", "sub\\x.txt"]),
        ("**/marker.txt", []),
        ("s*/", ["src", "sub"]),
        ("con*", []),
        ("src/c*", []),
    ],
)
def test_given_a_folder_with_links_when_glob_lists_it_then_it_lists_through_those_that_stay_in_and_nothing_beyond_one_that_leaves(
    folder, pattern, listed
):
    answer = agent_tools._tool_glob(str(folder.repo), pattern)
    assert answer == ("\n".join(listed) if listed else "(no matches)"), pattern
    # A pattern written through a link that leaves the folder is refused whole.
    assert agent_tools._tool_glob(str(folder.repo), "L/*") == OUTSIDE


# ---------------------------------------------------------------------------------------------
# A: a last name that is not there is tried as <name>.exe and <name>.lnk (finding MUST-A of the
# seventh security review and M-1 of the seventh correctness review).

TRIED_NAMES = [
    "cat Fe",
    "cat ./Fe",
    "cat FE",
    "head -n 1 Fe",
    "tail -n 1 Fe",
    "cut -c1-7 Fe",
    "grep -n x Fe",
    "ls -l Fe",
    "cat src/Ge",
    "cat 'src\\Ge'",
    "cat {repo}/Fe",
    "cat '{repo_backslash}\\Fe'",
    "cat src/../Fe",
    "cat 'src\\..\\Fe'",
    "cat 'nope\\..\\Fe'",
    "cat '..\\repo\\Fe'",
    "cat in/../Fe",
    # A name with an extension, ".lnk", ".lnk" after ".exe" and after ".lnk", and a mapped name.
    "cat a.txt",
    "cat Fl",
    "cat Z.exe",
    "cat W.lnk",
    "cat 'KK:e'",
    # The last name of a link's target, and of the target of a name that was tried.
    "cat Tex",
    "cat chain1",
    # An attached value, a part after a colon and a git blame file value.
    "grep --file=Fe alpha src/a.txt",
    "grep -nfFe alpha src/a.txt",
    "grep --exclude-from=src/Ge alpha src/a.txt",
    "git log -- Fe",
    "git show HEAD:Fe",
    "git show HEAD:src/Ge",
    "git blame --contents Fe -- src/a.txt",
]


@pytest.mark.parametrize("command", TRIED_NAMES)
def test_given_a_link_out_of_the_folder_under_a_name_an_msys2_program_tries_when_a_word_names_it_without_the_ending_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    linked, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, linked, _filled(linked, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.parametrize("path", ["Fe", "./Fe", "src/Ge", "Fl", "a.txt", "Tex", "{repo}/Fe"])
def test_given_a_link_out_of_the_folder_under_a_name_an_msys2_program_tries_when_the_grep_tool_gets_the_name_without_the_ending_then_it_gets_the_outside_refusal_and_no_grep_starts(
    linked, monkeypatch, path
):
    def tool(patched):
        return _grep_tool(patched, linked.repo, _filled(linked, path))

    (answer, started), beyond, followed = _recorded(monkeypatch, linked, tool)
    assert (answer, started) == (OUTSIDE, []), path
    assert beyond == [] and followed == [], (path, beyond, followed)


@pytest.mark.parametrize("path", ["tool", "note", "src/in", "E", "missing.txt", "Fe."])
def test_given_a_file_a_link_that_stays_in_and_a_folder_under_names_an_msys2_program_tries_when_the_grep_tool_gets_the_name_without_the_ending_then_its_grep_starts(
    linked, monkeypatch, path
):
    answer, started = _grep_tool(monkeypatch, linked.repo, path)
    assert answer == "started" and len(started) == 1, path


@pytest.mark.parametrize("program", ["cat", "git log --", "grep alpha --file="])
def test_given_links_under_a_tried_name_to_a_missing_name_a_file_and_a_folder_outside_when_a_word_names_each_then_the_verdict_and_the_count_are_the_same(
    linked, monkeypatch, program
):
    seen = {}
    for name in ("Fm", "Ff", "Fd"):
        command = f"{program} {name}".replace("= ", "=")
        verdict, used = _judged(monkeypatch, linked.repo, command, lifted=True)
        seen[name] = (verdict, _judged(monkeypatch, linked.repo, command)[0], used)
    assert len(set(seen.values())) == 1, seen
    assert seen["Fm"][:2] == ("outside", "outside"), seen


# The name is tried as it is written: a trailing dot or space is kept, where Win32, and so every
# lookup of the checks, trims it (findings M8-1 and M8-3 of the eighth correctness review, MUST-1
# and MUST-3 of the eighth security review).
TRIED_KEPT_NAMES = [
    "cat Nd.",
    "cat 'Ns '",
    "cat ND.",
    "cat Nx..",
    # Next to a plain file Nq, which the name with the dot does not name for such a program.
    "cat Nq.",
    "head -n 1 ./Nd.",
    "ls -l Nd.",
    "grep -n x Nd.",
    "cat sub/Nd2.",
    "cat 'sub\\Nd2.'",
    "cat src/../Nd.",
    "cat {repo}/Nd.",
    "cat '{repo_backslash}\\Nd.'",
    # ".lnk" for such a name, and the last name of a link's target.
    "cat Nv.",
    "cat 'Nw '",
    "cat K10",
    "cat K11",
    "cat Kv",
    # An attached value, a part after a colon and a git blame file value.
    "grep -n --file=Np. src/a.txt",
    "grep -nfNp. alpha src/a.txt",
    "grep -n alpha --exclude-from=Np. src/a.txt",
    "git log -- Nd.",
    "git show HEAD:Nd.",
    "git blame --contents Nd. -- src/a.txt",
]


@pytest.mark.parametrize("command", TRIED_KEPT_NAMES)
def test_given_a_link_out_of_the_folder_under_a_name_an_msys2_program_tries_for_a_name_with_a_trailing_dot_or_space_when_a_word_names_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    linked, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, linked, _filled(linked, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.parametrize("path", ["Nd.", "Ns ", "Nv.", "sub/Nd2.", "K10", "Kv"])
def test_given_a_link_out_of_the_folder_under_a_name_an_msys2_program_tries_for_a_name_with_a_trailing_dot_or_space_when_the_grep_tool_gets_it_then_it_gets_the_outside_refusal_and_no_grep_starts(
    linked, monkeypatch, path
):
    def tool(patched):
        return _grep_tool(patched, linked.repo, path)

    (answer, started), beyond, followed = _recorded(monkeypatch, linked, tool)
    assert (answer, started) == (OUTSIDE, []), path
    assert beyond == [] and followed == [], (path, beyond, followed)


# Measured with the real programs: "Nu." is tried as Nu..exe and Nu..lnk, never as Nu..exe.lnk; a
# folder under a tried name is not opened; and Fe.exe is tried for "Fe", not for "Fe.".
@pytest.mark.parametrize("word", ["Nu.", "Ne.", "Fe.", "'Fe '", "Fl.", "Z.exe."])
def test_given_names_an_msys2_program_does_not_try_for_a_name_with_a_trailing_dot_or_space_when_a_word_or_the_grep_tool_names_it_then_it_runs(
    linked, monkeypatch, word
):
    assert _judged(monkeypatch, linked.repo, f"cat {word}")[0] == "runs", word
    assert _grep_tool(monkeypatch, linked.repo, word.strip("'"))[0] == "started", word


@pytest.mark.parametrize("program", ["cat", "git log --", "grep alpha --file="])
def test_given_links_under_a_name_tried_for_a_name_with_a_trailing_dot_to_a_missing_name_a_file_and_a_folder_outside_when_a_word_names_each_then_the_verdict_and_the_count_are_the_same(
    linked, monkeypatch, program
):
    seen = {}
    for name in ("Nm.", "Nf.", "Ng."):
        command = f"{program} {name}".replace("= ", "=")
        verdict, used = _judged(monkeypatch, linked.repo, command, lifted=True)
        seen[name] = (verdict, _judged(monkeypatch, linked.repo, command)[0], used)
    assert len(set(seen.values())) == 1, seen
    assert seen["Nm."][:2] == ("outside", "outside"), seen


def _share_link(monkeypatch, at: Path) -> list[tuple[str, str]]:
    """From now on the name at is, for os.lstat and os.readlink, a link to a share on a host that
    does not exist: a stand-in, since no such link is ever made or followed here. Returned: every
    lookup, from now on, of a path that is not on a drive; each is recorded and not made."""
    calls: list[tuple[str, str]] = []
    share = "\\\\host.invalid\\s\\x"

    def stand_in(name, original):
        def call(path, *args, **kwargs):
            text = os.fspath(path) if not isinstance(path, int) else "C:"
            if not re.match(r"[A-Za-z]:", text.removeprefix("\\\\?\\")):
                calls.append((name, text))
                raise OSError(2, "a share, not looked up", text, 3)
            if _key(text) == _key(at) and name == "lstat":
                return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0xA000000C)
            if _key(text) == _key(at) and name == "readlink":
                return share
            return original(path, *args, **kwargs)

        return call

    for module, name in LOOKUPS:
        monkeypatch.setattr(module, name, stand_in(name, getattr(module, name)))
    return calls


@pytest.mark.parametrize(
    ("link", "command"),
    [
        ("sd..exe", "cat sd."),
        ("sv..lnk", "cat sv."),
        ("sw .exe", "cat 'sw '"),
        ("sd..exe", "grep -n --file=sd. src/a.txt"),
        ("sd..exe", "git show HEAD:sd."),
    ],
)
def test_given_a_link_to_a_share_under_a_name_an_msys2_program_tries_for_a_name_with_a_trailing_dot_or_space_when_a_word_or_the_grep_tool_names_it_then_it_gets_the_outside_refusal_and_nothing_looks_up_the_share(
    folder, monkeypatch, link, command
):
    calls = _share_link(monkeypatch, folder.repo / link)
    assert _judged(monkeypatch, folder.repo, command)[0] == "outside", command
    path = link.rsplit(".", 1)[0]
    assert _grep_tool(monkeypatch, folder.repo, path) == (OUTSIDE, []), path
    assert calls == [], (command, calls)


def test_given_a_name_that_is_not_there_when_validated_then_trying_it_costs_at_most_four_lookups_more_and_a_name_that_is_there_costs_none(
    folder, monkeypatch
):
    def counts(command: str) -> tuple[float, float]:
        counted = _judged(monkeypatch, folder.repo, command)[1]
        with monkeypatch.context() as patched:
            patched.setattr(
                agent_tools, "_windows_judged_as_opened", lambda root, word: (None, False)
            )
            return counted, _judged(patched, folder.repo, command)[1]

    tried, plain = counts("cat src/a.txt nope")
    assert 2 <= tried - plain <= 4, (tried, plain)
    tried, plain = counts("cat src/a.txt src/a.js")
    assert tried == plain, (tried, plain)


# ---------------------------------------------------------------------------------------------
# B: a WSL symbolic link and an app execution alias (finding M-5 of the seventh correctness
# review, and the alias this fix measured).

UNREAD_LINKS = [
    "cat Wlx",
    "cat ./Wlx",
    "head -n 1 Wlx",
    "grep -n x Wlx",
    "cat src/../Wlx",
    "ls Wld",
    "cat Wld/marker.txt",
    "cat 'Wld\\marker.txt'",
    "ls Wld/..",
    "grep -rn x Wld",
    "grep --file=Wlx alpha src/a.txt",
    "git log -- Wld/marker.txt",
    "git show HEAD:Wlx",
    "git blame --contents Wlx -- src/a.txt",
    # One that leads into the folder is refused too: nothing here can read where it leads.
    "cat Win",
    # Under a name an MSYS2 program tries, and the app execution alias.
    "cat Wle",
    "cat Wapp",
]


@pytest.mark.parametrize("command", UNREAD_LINKS)
def test_given_a_wsl_symbolic_link_or_an_app_execution_alias_when_a_word_names_it_or_goes_through_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    unread, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, unread, command)
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("Grep", "Wlx"),
        ("Grep", "Wld"),
        ("Grep", "Wld/marker.txt"),
        ("Grep", "Wle"),
        ("Grep", "Wapp"),
        ("Read", "Wlx"),
        ("Read", "Wld/marker.txt"),
        ("Read", "Wapp"),
        ("Glob", "Wld/*"),
    ],
)
def test_given_a_wsl_symbolic_link_or_an_app_execution_alias_when_grep_read_or_glob_gets_a_path_through_it_then_it_gets_the_outside_refusal_and_no_grep_starts(
    unread, monkeypatch, tool, path
):
    def asked(patched):
        if tool == "Grep":
            return _grep_tool(patched, unread.repo, path)
        arguments = {"file_path": path} if tool == "Read" else {"pattern": path}
        return agent_tools._execute_tool(str(unread.repo), tool, arguments), []

    (answer, started), beyond, followed = _recorded(monkeypatch, unread, asked)
    assert (answer, started) == (OUTSIDE, []), (tool, path)
    assert beyond == [] and followed == [], (tool, path, beyond, followed)


def test_given_wsl_symbolic_links_when_glob_lists_their_folder_then_it_leaves_them_out(unread):
    assert agent_tools._tool_glob(str(unread.repo), "W*") == "(no matches)"


# The same with a stand-in for the system's report, which runs where no such link can be made: a
# tag that says the name stands for another place (0xA0000099, an unknown name surrogate, too).
@pytest.mark.parametrize("tag", [LX_SYMLINK, APP_EXEC_LINK, 0xA0000099])
def test_given_a_file_the_system_reports_as_a_reparse_point_that_stands_for_another_place_when_a_word_or_a_tool_names_it_then_it_gets_the_outside_refusal(
    folder, monkeypatch, tag
):
    _tagged(monkeypatch, folder.repo / "src" / "a.txt", tag)
    for command in ("cat src/a.txt", "grep -n alpha src/a.txt", "git log -- src/a.txt"):
        assert _judged(monkeypatch, folder.repo, command)[0] == "outside", (hex(tag), command)
    assert agent_tools._tool_read(str(folder.repo), "src/a.txt") == OUTSIDE
    assert _grep_tool(monkeypatch, folder.repo, "src/a.txt") == (OUTSIDE, [])
    assert agent_tools._tool_glob(str(folder.repo), "src/a.t*") == "(no matches)"


# ---------------------------------------------------------------------------------------------
# C: a link whose target is written with a character an MSYS2 program maps, or with a name it
# keeps (finding MUST-B of the seventh security review and M-2 of the seventh correctness review).

MAPPED_TARGETS = [
    "cat T1",
    "cat ./T1",
    "cat src/../T1",
    "cat {repo}/T1",
    "head -n 1 T1",
    "grep -n x T1",
    "ls T7",
    "cat T7/marker.txt",
    "cat 'T7\\marker.txt'",
    "ls T7/..",
    "grep -rn x T7",
    "cat F3",
    "cat T10",
    "cut -c1-5 T10",
    "cat T12",
    "cat T13",
    "cat T14",
    "cat DL7",
    "cat Tabs",
    "grep --file=T1 alpha src/a.txt",
    "grep -nfT1 alpha src/a.txt",
    "git log -- T1",
    "git show HEAD:T7/marker.txt",
    "git blame --contents T1 -- src/a.txt",
]


@pytest.mark.parametrize("command", MAPPED_TARGETS)
def test_given_a_link_whose_target_is_written_with_a_mapped_character_when_a_word_names_it_or_goes_through_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    linked, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, linked, _filled(linked, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.parametrize(
    "path", ["T1", "T7", "T7/marker.txt", "F3", "T10", "T12", "T13", "T14", "DL7", "Tabs"]
)
def test_given_a_link_whose_target_is_written_with_a_mapped_character_when_the_grep_tool_gets_a_path_through_it_then_it_gets_the_outside_refusal_and_no_grep_starts(
    linked, monkeypatch, path
):
    def tool(patched):
        return _grep_tool(patched, linked.repo, path)

    (answer, started), beyond, followed = _recorded(monkeypatch, linked, tool)
    assert (answer, started) == (OUTSIDE, []), path
    assert beyond == [] and followed == [], (path, beyond, followed)


def test_given_a_link_whose_target_holds_a_name_with_a_trailing_dot_when_its_folder_lists_that_name_then_a_word_and_the_grep_tool_get_the_outside_refusal_and_run_when_it_does_not(
    linked, monkeypatch
):
    # Tk -> kd.\\L\\marker.txt: Win32 trims the dot and finds no kd, an MSYS2 program keeps it.
    assert _judged(monkeypatch, linked.repo, "cat Tk")[0] == "runs"
    assert _grep_tool(monkeypatch, linked.repo, "Tk")[0] == "started"
    _listed(monkeypatch, linked.repo, "kd.")
    assert _judged(monkeypatch, linked.repo, "cat Tk")[0] == "outside"
    assert _grep_tool(monkeypatch, linked.repo, "Tk") == (OUTSIDE, [])


def test_given_a_link_with_a_drive_relative_target_when_a_word_names_it_then_it_gets_the_outside_refusal(
    linked, monkeypatch
):
    _link(linked.repo / "Tdr", "Q:x")
    assert _judged(monkeypatch, linked.repo, "cat Tdr")[0] == "outside"


@pytest.mark.parametrize("program", ["cat", "git log --", "grep alpha --file="])
def test_given_links_with_a_mapped_target_to_a_missing_name_a_file_and_a_folder_outside_when_a_word_names_each_then_the_verdict_and_the_count_are_the_same(
    linked, monkeypatch, program
):
    seen = {}
    for name in ("Tm", "Tf", "Td"):
        command = f"{program} {name}".replace("= ", "=")
        verdict, used = _judged(monkeypatch, linked.repo, command, lifted=True)
        seen[name] = (verdict, _judged(monkeypatch, linked.repo, command)[0], used)
    assert len(set(seen.values())) == 1, seen
    assert seen["Tm"][:2] == ("outside", "outside"), seen


# ---------------------------------------------------------------------------------------------
# D: a word without a slash that leaves the folder on its text, when its first name outside is
# there only as an MSYS2 program opens it (finding MUST-C of the seventh security review and M-3
# of the seventh correctness review), or only under a name such a program tries.

QQ, PP, PD = _mapped("qq:x"), _mapped("pp:x"), _mapped("pd?q")
OPENED_OUTSIDE = [
    # The name Win32 reads (cut at the colon), then the name an MSYS2 program opens.
    ("cat '..\\qq:x\\marker.txt'", ["qq", QQ]),
    ("head -n 1 '..\\qq:x\\marker.txt'", ["qq", QQ]),
    ("grep -n x '..\\qq:x\\marker.txt'", ["qq", QQ]),
    ("ls '..\\qq:x'", ["qq", QQ, QQ + ".exe", QQ + ".lnk"]),
    ("cat '..\\pp:x'", ["pp", PP, PP + ".exe", PP + ".lnk"]),
    ("cat 'src\\..\\..\\pp:x'", ["pp", PP, PP + ".exe", PP + ".lnk"]),
    ("ls '..\\pd?q'", ["pd?q", PD, PD + ".exe", PD + ".lnk"]),
    ("cat '..\\pd?q\\f.txt'", ["pd?q", PD]),
    # Under a name such a program tries: no link is needed, and no mapped character.
    ("cat '..\\Fo'", ["Fo", "Fo.exe", "Fo.lnk"]),
    ("cat '..\\FO'", ["FO", "FO.exe", "FO.lnk"]),
    ("cat 'src\\..\\..\\Fo'", ["Fo", "Fo.exe", "Fo.lnk"]),
    ("grep -n x '..\\Fo'", ["Fo", "Fo.exe", "Fo.lnk"]),
]


@pytest.mark.parametrize(("command", "asked"), OPENED_OUTSIDE)
def test_given_a_name_outside_the_folder_that_only_an_msys2_program_opens_when_a_word_without_a_slash_leaves_the_folder_to_it_then_it_gets_the_outside_refusal_and_only_its_first_name_outside_is_asked(
    folder, monkeypatch, command, asked
):
    calls: list[tuple[str, str]] = []

    def recorded(name, original):
        def call(path, *args, **kwargs):
            if not _under(path, folder.repo):
                calls.append((name, _key(path)))
            return original(path, *args, **kwargs)

        return call

    with monkeypatch.context() as patched:
        for name in ("lstat", "stat", "readlink", "scandir", "listdir"):
            patched.setattr(os, name, recorded(name, getattr(os, name)))
        for name in ("exists", "lexists", "isdir", "isfile"):
            patched.setattr(os.path, name, recorded(name, getattr(os.path, name)))
        verdict = _judged(patched, folder.repo, command)[0]
    assert verdict == "outside", command
    # One os.lstat a name, each a name in the folder above the root, none below one.
    expected = sorted(("lstat", _key(str(folder.top) + "\\" + name)) for name in asked)
    assert sorted(calls) == expected, (command, calls)


@pytest.mark.parametrize(
    ("there", "missing"),
    [
        ("cat '..\\qq:x\\marker.txt'", "cat '..\\qz:x\\marker.txt'"),
        ("cat '..\\pp:x'", "cat '..\\pz:x'"),
        ("cat '..\\Fo'", "cat '..\\Fz'"),
    ],
)
def test_given_a_word_without_a_slash_that_leaves_the_folder_when_its_first_name_outside_is_there_or_not_as_an_msys2_program_opens_it_then_the_count_is_the_same_and_only_the_one_that_is_there_is_refused(
    folder, monkeypatch, there, missing
):
    refused, counted = _judged(monkeypatch, folder.repo, there, lifted=True)
    runs, count = _judged(monkeypatch, folder.repo, missing, lifted=True)
    assert (refused, runs) == ("outside", "runs")
    assert counted == count, (counted, count)


# A first name outside the folder that ends in a dot or a space: Win32 trims it, so no os.lstat
# can ask it. It is asked of the listing of the one folder that would hold it, which rule 1 asks in
# already (finding S8-1 of the eighth correctness review: such a word was refused unasked, and
# with it everyday search words). The name there, or a name such a program tries for it where it
# is the word's last name, makes the word a path; the folder is listed once and nothing in it is
# looked up. The folder is the test's own here (top), with one more name in its listing.
KEPT_OUTSIDE = [
    ("cat '..\\rr.\\marker.txt'", "rr.", ["rr"]),
    ("ls '..\\rr.'", "rr.", ["rr"]),
    ("ls '..\\RR.'", "rr.", ["RR"]),
    ("cat '..\\ss.'", "ss.", ["ss"]),
    ("cat '..\\ss '", "ss ", ["ss"]),
    ("cat 'src\\..\\..\\ss.'", "ss.", ["ss"]),
    ("grep -n x '..\\ss.'", "ss.", ["ss"]),
    # Under a name such a program tries, and a mapped name.
    ("cat '..\\Fod.'", "Fod..exe", ["Fod"]),
    ("cat '..\\Fov '", "Fov .lnk", ["Fov"]),
    ("cat '..\\uu:x.'", _mapped("uu:x."), ["uu"]),
    # ".lnk" is opened for a name before the last too (finding F1 of the ninth correctness
    # review: cat '..\\Xq.\\marker.txt' read through Xq..lnk, a link to a folder).
    ("cat '..\\rq.\\marker.txt'", "rq..lnk", ["rq"]),
    ("ls '..\\rq.\\'", "RQ..LNK", ["rq"]),
    ("cat 'src\\..\\..\\rq \\marker.txt'", "rq .lnk", ["rq"]),
]


@pytest.mark.parametrize(("command", "held", "asked"), KEPT_OUTSIDE)
def test_given_a_name_outside_the_folder_that_ends_in_a_dot_or_a_space_when_a_word_without_a_slash_leaves_the_folder_to_it_then_its_folder_is_listed_once_and_the_word_is_refused_only_when_the_name_is_there(
    folder, monkeypatch, command, held, asked
):
    def judged(listed: bool) -> tuple[str, float, list]:
        calls: list[tuple[str, str]] = []

        def recorded(name, original):
            def call(path=".", *args, **kwargs):
                if not _under(path, folder.repo):
                    calls.append((name, _key(path)))
                return original(path, *args, **kwargs)

            return call

        with monkeypatch.context() as patched:
            if listed:
                _listed(patched, folder.top, held)
            for name in ("lstat", "stat", "readlink", "scandir", "listdir"):
                patched.setattr(os, name, recorded(name, getattr(os, name)))
            for name in ("exists", "lexists", "isdir", "isfile"):
                patched.setattr(os.path, name, recorded(name, getattr(os.path, name)))
            return *_judged(patched, folder.repo, command, lifted=True), calls

    refused, counted, calls = judged(True)
    runs, count, _ = judged(False)
    assert (refused, runs) == ("outside", "runs"), command
    assert counted == count, (command, counted, count)
    # The name Win32 reads is asked as before; the folder above the root is listed, once.
    expected = [("lstat", _key(str(folder.top) + "\\" + name)) for name in asked]
    assert sorted(calls) == sorted([*expected, ("scandir", _key(folder.top))]), (command, calls)


# The search words that were refused unasked: each starts with a backslash, so its text up to the
# next backslash is, for an MSYS2 program given it as a path, a name in the root of the drive.
# That root is never listed here: a stand-in answers for it.
SEARCH_WORDS_ASKED = [
    "\\bTODO ",
    "\\bimport ",
    "\\bclass ",
    "\\breturn ",
    "\\bdef \\w+",
    "\\bif \\(",
    "\\bconst \\w+ =",
    "\\w+ \\w+",
    "\\w+ ",
    "\\w+: ",
    "\\s ",
    "\\( ",
    "\\[ ",
    "\\{ ",
    "\\* ",
    "\\d{3} ",
    "\\b[A-Z]+ ",
    "\\w.",
    "\\d.",
    "\\bfoo.",
    "\\S. ",
    "\\bword. ",
]


OTHER_SEARCHES = [
    "grep -rnE -e '\\bimport ' .",
    "git grep -n '\\bimport '",
    "git log -S '\\bdef \\w+' --oneline",
]


@pytest.mark.parametrize(
    "command", [f"grep -rn '{word}' src" for word in SEARCH_WORDS_ASKED] + OTHER_SEARCHES
)
def test_given_a_search_word_whose_first_name_outside_the_folder_ends_in_a_dot_or_a_space_when_the_root_of_the_drive_holds_no_such_name_then_it_runs_and_that_root_is_listed_once(
    folder, monkeypatch, command
):
    asked = _outside_listings(monkeypatch, folder, "Windows", "Users", "bimport", "w")
    assert _judged(monkeypatch, folder.repo, command)[0] == "runs", command
    assert [_key(path) for path in asked] == [_key(folder.top.anchor)], (command, asked)


@pytest.mark.parametrize(
    ("command", "held", "verdict"),
    [
        ("grep -n '\\bimport ' src/a.txt", "bimport ", "outside"),
        ("grep -n '\\bimport ' src/a.txt", "BIMPORT ", "outside"),
        ("grep -n '\\w.' src/a.txt", "w..exe", "outside"),
        ("grep -n '\\w.' src/a.txt", "w..lnk", "outside"),
        ("grep -n '\\w+: ' src/a.txt", _mapped("w+: "), "outside"),
        # ".lnk" for a name before the last too; ".exe" for the last name alone, and never
        # ".lnk" after ".exe".
        ("grep -n '\\w+ \\w+' src/a.txt", "w+ .lnk", "outside"),
        ("grep -n '\\w+ \\w+' src/a.txt", "w+ .exe", "runs"),
        ("grep -n '\\w.' src/a.txt", "w..exe.lnk", "runs"),
        ("grep -n '\\w.' src/a.txt", "w.exe", "runs"),
    ],
)
def test_given_a_search_word_whose_first_name_outside_the_folder_ends_in_a_dot_or_a_space_when_the_root_of_the_drive_holds_that_name_or_a_name_tried_for_it_then_it_gets_the_outside_refusal(
    folder, monkeypatch, command, held, verdict
):
    _outside_listings(monkeypatch, folder, "Users", held)
    assert _judged(monkeypatch, folder.repo, command)[0] == verdict, (command, held)


def test_given_many_search_words_whose_first_names_outside_the_folder_end_in_a_dot_or_a_space_when_validated_then_the_root_of_the_drive_is_listed_once_and_the_count_is_the_same_whatever_it_holds(
    folder, monkeypatch
):
    command = "grep -n -e '\\w. ' -e '\\d.' -e '\\bimport ' -e '\\s ' src/a.txt"
    seen = set()
    for held in ((), ("Users",), tuple(f"n{index}" for index in range(4096))):
        with monkeypatch.context() as patched:
            asked = _outside_listings(patched, folder, *held)
            seen.add((*_judged(patched, folder.repo, command, lifted=True), len(asked)))
    assert len(seen) == 1 and {(verdict, asks) for verdict, _, asks in seen} == {("runs", 1)}, seen


def test_given_a_folder_above_the_root_that_holds_more_names_than_the_bound_or_cannot_be_listed_when_a_word_asks_for_a_name_there_that_ends_in_a_dot_then_it_gets_the_outside_refusal(
    folder, monkeypatch
):
    assert agent_tools._OUTSIDE_LISTING_LIMIT == 4096
    command = "grep -n '\\w.' src/a.txt"
    with monkeypatch.context() as patched:
        _outside_listings(patched, folder, *(f"n{index}" for index in range(4097)))
        assert _judged(patched, folder.repo, command)[0] == "outside"

    def denied(path=".", *args, **kwargs):
        raise PermissionError(13, "not listed", os.fspath(path))

    monkeypatch.setattr(os, "scandir", denied)
    assert _judged(monkeypatch, folder.repo, command)[0] == "outside"


def test_given_a_search_word_on_another_drive_whose_first_name_ends_in_a_dot_or_a_space_when_validated_then_it_gets_the_outside_refusal_and_no_folder_is_listed(
    folder, monkeypatch
):
    asked = _outside_listings(monkeypatch, folder)
    drive = "Q" if folder.top.drive.upper() != "Q:" else "R"
    command = f"grep -n '{drive}:\\w. ' src/a.txt"
    assert _judged(monkeypatch, folder.repo, command)[0] == "outside"
    assert asked == []


# ---------------------------------------------------------------------------------------------
# E: Read, Grep and Glob judge the path the system will really open for a link it cannot follow
# (finding M-4 of the seventh correctness review).


@pytest.mark.parametrize("path", ["F1", "G1", "G4", "G8", "G9", "G11", "./G1", "src/../G4"])
@pytest.mark.parametrize("tool", ["Read", "Grep"])
def test_given_a_link_the_system_cannot_follow_whose_target_leads_out_of_the_folder_when_read_or_grep_gets_it_then_it_gets_the_outside_refusal_and_nothing_is_opened(
    linked, monkeypatch, tool, path
):
    opened: list[str] = []
    real_open = agent_tools._without_waiting

    def opener(file, flags):
        opened.append(file)
        return real_open(file, flags)

    monkeypatch.setattr(agent_tools, "_without_waiting", opener)
    if tool == "Read":
        answer = agent_tools._tool_read(str(linked.repo), path)
    else:
        answer, opened = _grep_tool(monkeypatch, linked.repo, path)
    assert (answer, opened) == (OUTSIDE, []), (tool, path)


def test_given_links_the_system_cannot_follow_when_glob_lists_their_folder_then_it_leaves_out_those_that_lead_out_of_it(
    linked,
):
    assert agent_tools._tool_glob(str(linked.repo), "G*").split("\n") == ["Gin"]
    assert agent_tools._tool_glob(str(linked.repo), "F1") == OUTSIDE


# Nothing is looked up beyond a link of the folder that leaves it (finding S8-2 of the eighth
# correctness review): before, Read and Grep answered for a path through such a link exactly when
# the name out there was a link back into the folder, which told what lies outside it. L is a
# junction to top/out, where back is a junction to src; Lb -> ..\\out\\back.
@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("Read", "L/back/a.txt"),
        ("Read", "L\\back\\a.txt"),
        ("Read", "src/../L/back/a.txt"),
        ("Read", "{repo}/L/back/a.txt"),
        ("Grep", "L/back"),
        ("Grep", "L/back/a.txt"),
        ("Glob", "L/back/*"),
        ("Glob", "L/back/a.txt"),
        ("Read", "Lb/a.txt"),
        ("Grep", "Lb"),
        ("Glob", "Lb/*.txt"),
        # Through a link that stays in the folder first.
        ("Read", "in/../L/back/a.txt"),
        ("Read", "Lin/back/a.txt"),
    ],
)
def test_given_a_link_out_of_the_folder_to_where_a_link_leads_back_into_it_when_read_grep_or_glob_gets_a_path_through_both_then_it_gets_the_outside_refusal_and_nothing_beyond_the_first_link_is_looked_up(
    folder, monkeypatch, tool, path
):
    _junction(folder.out / "back", folder.repo / "src")
    if path.startswith("Lb"):
        _link(folder.repo / "Lb", "..\\out\\back", folder=True)
    if path.startswith("Lin"):
        _link(folder.repo / "Lin", "L", folder=True)

    def asked(patched):
        if tool == "Grep":
            return _grep_tool(patched, folder.repo, _filled(folder, path))
        arguments = {"file_path" if tool == "Read" else "pattern": _filled(folder, path)}
        return agent_tools._execute_tool(str(folder.repo), tool, arguments), []

    links = [*folder.links, folder.repo / "Lb", folder.repo / "Lin"]
    recorded = SimpleNamespace(beyond=folder.beyond, links=links)
    (answer, started), beyond, followed = _recorded(monkeypatch, recorded, asked)
    assert (answer, started) == (OUTSIDE, []), (tool, path)
    assert beyond == [] and followed == [], (tool, path, beyond, followed)


def test_given_a_link_of_the_folder_whose_target_is_spelled_through_the_folder_the_command_line_runs_in_when_read_gets_a_path_through_it_then_it_reads_the_file(
    folder, monkeypatch
):
    # The folder as the user named it (a junction to top), which npm and pnpm spell their
    # junctions through: such a target is read on the root, as in Bash's walks.
    named = folder.top.parent / (folder.top.name + "-named")
    _junction(named, folder.top)
    _link(folder.repo / "pkg", str(named / "repo" / "src"), folder=True)
    monkeypatch.chdir(named / "repo")
    monkeypatch.delenv("PWD", raising=False)
    try:
        assert agent_tools._tool_read(str(folder.repo), "pkg/a.txt") == "1\talpha\n"
    finally:
        monkeypatch.undo()
        os.rmdir(named)


# Glob's walk lists a folder and asks whether each name is a folder, which follows a link: before,
# it walked below every link, one that leaves the folder too (finding S8-3 of the eighth
# correctness review), and for a link to a share that question alone would have been a lookup on
# the share. Now the walk does not see such a name (_glob_keeps).
def _entry(name: str, asked: list[str], link: bool = True) -> SimpleNamespace:
    """A stand-in for a name in a listing, a link when link; a question that follows it (whether
    it is a folder, or its status) is kept in asked and answers that it is a folder."""

    def status(follow_symlinks: bool = True) -> SimpleNamespace:
        if follow_symlinks:
            asked.append(name)
        return SimpleNamespace(st_file_attributes=0x410 if link else 0x10, st_mode=stat.S_IFDIR)

    def is_dir(follow_symlinks: bool = True) -> bool:
        asked.append(name)
        return True

    return SimpleNamespace(name=name, stat=status, is_dir=is_dir, is_symlink=lambda: link)


class _Entries:
    """os.scandir's answer with the stand-in entries after its own."""

    def __init__(self, listing, entries: list[SimpleNamespace]) -> None:
        self.listing, self.entries = listing, entries

    def __iter__(self):
        return iter([*self.listing, *self.entries])

    def __enter__(self):
        return self

    def __exit__(self, *error) -> None:
        self.close()

    def close(self) -> None:
        self.listing.close()


def _at_or_below(path, at: Path, names: list[str]) -> bool:
    """Whether path is, as text, one of the names in the folder at, or a path below one."""
    text = os.path.normcase(os.fspath(path)) + "\\" if not isinstance(path, int) else ""
    return text.startswith(tuple(os.path.normcase(f"{at}\\{name}\\") for name in names))


def _with_entries(monkeypatch, at: Path, entries: list[SimpleNamespace]) -> list[str]:
    """From now on the listing of the folder at holds the stand-in entries too. Returned: the
    paths below one of them that are listed from now on; each is recorded and not listed. The
    paths are compared as text: Win32 would trim a name that ends in a dot or a space."""
    scandir = os.scandir
    listed: list[str] = []
    names = [entry.name for entry in entries]

    def listing(path=".", *args, **kwargs):
        if _at_or_below(path, at, names):
            listed.append(os.fspath(path))
            raise FileNotFoundError(2, "a stand-in, not listed", os.fspath(path))
        if _key(path) == _key(at):
            return _Entries(scandir(path, *args, **kwargs), entries)
        return scandir(path, *args, **kwargs)

    monkeypatch.setattr(os, "scandir", listing)
    return listed


@pytest.mark.parametrize("pattern", ["**/x.txt", "**", "*/*", "S*/x.txt", "s*/S/x.txt"])
def test_given_a_link_in_the_folder_to_a_share_when_glob_walks_the_folder_then_the_link_is_never_asked_what_it_leads_to_and_nothing_below_it_is_listed(
    folder, monkeypatch, pattern
):
    asked: list[str] = []
    at = folder.repo / ("sub" if pattern.startswith("s*") else "") / "S"
    listed = _with_entries(monkeypatch, at.parent, [_entry("S", asked)])
    calls = _share_link(monkeypatch, at)
    answer = agent_tools._tool_glob(str(folder.repo), pattern)
    assert "S" not in re.split(r"[\\\n]", answer), (pattern, answer)
    assert (asked, listed, calls) == ([], [], []), (pattern, asked, listed, calls)


@pytest.mark.parametrize("name", ["con", "NUL.txt", "ks ", "kd.", "...", ". "])
@pytest.mark.parametrize("pattern", ["**", "**/x.txt", "src/*", "s*/*/x.txt"])
def test_given_a_folder_that_lists_a_reserved_device_name_or_a_name_that_ends_in_a_dot_or_a_space_when_glob_walks_it_then_the_name_is_not_listed_and_nothing_is_looked_up_at_or_below_it(
    folder, monkeypatch, pattern, name
):
    asked: list[str] = []
    listed = _with_entries(monkeypatch, folder.repo / "src", [_entry(name, asked, link=False)])
    looked: list[str] = []

    def recorded(original):
        def call(path, *args, **kwargs):
            if _at_or_below(path, folder.repo / "src", [name]):
                looked.append(os.fspath(path))
                raise FileNotFoundError(2, "a stand-in, not looked up", os.fspath(path))
            return original(path, *args, **kwargs)

        return call

    for module, lookup in LOOKUPS:
        monkeypatch.setattr(module, lookup, recorded(getattr(module, lookup)))
    answer = agent_tools._tool_glob(str(folder.repo), pattern)
    assert name not in re.split(r"[\\\n]", answer), (pattern, answer)
    assert (asked, listed, looked) == ([], [], []), (pattern, name, asked, listed, looked)


# A pattern that holds a reserved device name in any of its names: the walk asks a name without a
# wildcard with a lookup, which for such a name opens the device, whatever folder it is in
# (finding S8-4 of the eighth correctness review). Refused on its text; nothing is looked up.
@pytest.mark.parametrize(
    "pattern",
    [
        "con",
        "con/*",
        "*/con",
        "*/nul/x.txt",
        "src/NUL.txt/*",
        "s*/com1/**",
        "**/aux",
        "**/aux/**",
        "src\\con\\*",
        "*/lpt1.txt",
        "s*/../con/*",
    ],
)
def test_given_a_glob_pattern_with_a_reserved_device_name_in_any_name_when_globbed_then_it_gets_the_outside_refusal_and_nothing_is_looked_up(
    folder, monkeypatch, pattern
):
    calls: list[tuple[str, str]] = []

    def recorded(name):
        def call(path=".", *args, **kwargs):
            calls.append((name, os.fspath(path) if not isinstance(path, int) else ""))
            raise FileNotFoundError(2, "a stand-in, not looked up", None)

        return call

    for module, name in LOOKUPS:
        monkeypatch.setattr(module, name, recorded(name))
    monkeypatch.setattr(agent_tools._glob_module, "glob", recorded("glob"))
    assert agent_tools._execute_tool(str(folder.repo), "Glob", {"pattern": pattern}) == OUTSIDE
    assert calls == [], (pattern, calls)


@pytest.mark.parametrize(
    ("pattern", "listed"),
    [
        ("s*/con*", []),
        ("src/icon*", []),
        ("**/console.txt", []),
        ("*/a.t*", ["in\\a.txt", _mapped("in:x") + "\\a.txt", "src\\a.txt"]),
    ],
)
def test_given_a_glob_pattern_whose_names_are_no_reserved_device_names_when_globbed_then_it_lists_as_before(
    folder, pattern, listed
):
    answer = agent_tools._tool_glob(str(folder.repo), pattern)
    assert answer == ("\n".join(listed) if listed else "(no matches)"), pattern


# ---------------------------------------------------------------------------------------------
# F: a lone surrogate, which an MSYS2 program reads as another character (finding MUST-D of the
# seventh security review): U+D800 is opened as U+27B3.

LONE_SURROGATES = [
    "cat G\ud800",
    "cat ./G\ud800",
    "cat src/../G\ud800",
    "head -n 1 G\ud800",
    "grep -n x G\ud800",
    "ls H\ud800",
    "cat 'H\ud800/marker.txt'",
    "grep --file=G\ud800 alpha src/a.txt",
    "git log -- G\ud800",
    # Any word, a low surrogate too: no program reads such a word as the checks do.
    "grep -n '\ud83d' src/a.txt",
    "cat 'src/\udc00'",
    "cat '\udfff'",
]


@pytest.mark.parametrize("command", LONE_SURROGATES, ids=ascii)
def test_given_a_word_with_a_lone_surrogate_on_windows_when_validated_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    linked, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, linked, command)
    assert verdict == "outside", ascii(command)
    assert beyond == [] and followed == [], (ascii(command), beyond, followed)


@pytest.mark.parametrize(
    "path", ["G\ud800", "H\ud800", "H\ud800/marker.txt", "src/\udc00"], ids=ascii
)
def test_given_a_path_with_a_lone_surrogate_on_windows_when_the_grep_tool_gets_it_then_it_gets_the_outside_refusal_and_no_grep_starts(
    linked, monkeypatch, path
):
    def tool(patched):
        return _grep_tool(patched, linked.repo, path)

    (answer, started), beyond, followed = _recorded(monkeypatch, linked, tool)
    assert (answer, started) == (OUTSIDE, []), ascii(path)
    assert beyond == [] and followed == [], (ascii(path), beyond, followed)


def test_given_a_pattern_with_a_lone_surrogate_on_windows_when_the_grep_tool_gets_it_then_its_grep_starts(
    folder, monkeypatch
):
    # The pattern names no path: only the path is the grep's to open.
    started: list = []

    def run(args, **options):
        started.append(args)
        return SimpleNamespace(stdout="started", stderr="", returncode=0)

    monkeypatch.setattr(agent_tools, "_run_program", run)
    assert agent_tools._tool_grep(str(folder.repo), "\ud800", "src") == "started"
    assert len(started) == 1


# ---------------------------------------------------------------------------------------------
# G: a reserved device name before the last name of a word (finding S-2 of the seventh
# correctness review). No device-named path is made or looked up: the folder's listing is a
# stand-in that holds one more name, and every lookup that would end in a device name is
# recorded and answered "not found" without being made.

DEVICE = re.compile(r"(?:CON|NUL|PRN|AUX|COM[0-9]|LPT[0-9])(?:\.[^\\/]*)?[ .]*", re.IGNORECASE)


def _device_lookups(monkeypatch) -> list[tuple[str, str]]:
    """The lookups, from now on, whose path ends in a device name: the ones Win32 opens the device
    for. No lookup of a path that holds a device name is made: each is answered "not found"."""
    calls: list[tuple[str, str]] = []

    def stand_in(name, original):
        def call(path, *args, **kwargs):
            text = os.fspath(path) if not isinstance(path, int) else ""
            names = re.split(r"[\\/]", text.rstrip("\\/"))
            if any(DEVICE.fullmatch(part) for part in names):
                if DEVICE.fullmatch(names[-1]):
                    calls.append((name, text))
                raise OSError(2, "a device name, not looked up", text, 3)
            return original(path, *args, **kwargs)

        return call

    for module, name in LOOKUPS:
        monkeypatch.setattr(module, name, stand_in(name, getattr(module, name)))
    return calls


THROUGH_A_DEVICE_NAME = [
    ("src", "cat src/COM1/../a.txt"),
    ("src", "cat src/nul/x"),
    ("src", "cat 'src\\nul\\x'"),
    ("src", "ls src/NUL/.."),
    ("src", "cat src/LPT1.txt/../a.txt"),
    ("src", "cat {repo}/src/con/x"),
    ("", "cat con/../src/a.js"),
    ("src", "grep -n a --file=src/COM1/../a.txt src/a.txt"),
    ("src", "grep --file=src/aux/../a.txt x src/a.js"),
    ("src", "git show HEAD:src/nul/../a.js"),
    ("src", "git log -- src/con/a.txt"),
    ("src", "git blame --contents src/COM1/../a.txt -- src/a.txt"),
]


@pytest.mark.parametrize(("listing", "command"), THROUGH_A_DEVICE_NAME)
@pytest.mark.parametrize("held", ["COM1", "nul", "con.x"])
def test_given_a_folder_that_lists_a_device_name_when_a_word_goes_through_a_device_name_there_then_it_gets_the_outside_refusal_and_no_lookup_holds_a_device_name(
    folder, monkeypatch, listing, command, held
):
    # The name the folder holds need not be the word's: any device name there refuses the word.
    calls = _device_lookups(monkeypatch)
    _listed(monkeypatch, folder.repo / listing, held)
    assert _judged(monkeypatch, folder.repo, _filled(folder, command))[0] == "outside", command
    assert calls == [], (command, calls)


@pytest.mark.parametrize(("listing", "command"), THROUGH_A_DEVICE_NAME)
def test_given_a_folder_that_lists_no_device_name_when_a_word_goes_through_a_device_name_there_then_it_runs_as_before_and_only_that_folder_is_listed(
    folder, monkeypatch, listing, command
):
    calls = _device_lookups(monkeypatch)
    asked = _listed(monkeypatch, folder.top, "unused")
    assert _judged(monkeypatch, folder.repo, _filled(folder, command))[0] == "runs", command
    assert calls == [], (command, calls)
    at = folder.repo / listing
    assert asked and {_key(path) for path in asked} == {_key(at.resolve())}, (command, asked)


@pytest.mark.parametrize("tool", ["Read", "Grep"])
@pytest.mark.parametrize("path", ["src/nul/x", "src/COM1/a.txt", "src/con.log/x"])
def test_given_a_folder_that_lists_a_device_name_when_read_or_grep_gets_a_path_through_a_device_name_there_then_it_gets_the_outside_refusal_and_no_lookup_holds_a_device_name(
    folder, monkeypatch, tool, path
):
    calls = _device_lookups(monkeypatch)
    _listed(monkeypatch, folder.repo / "src", "nul")
    if tool == "Read":
        answer = agent_tools._tool_read(str(folder.repo), path)
    else:
        answer = _grep_tool(monkeypatch, folder.repo, path)[0]
    assert answer == OUTSIDE, (tool, path)
    assert calls == [], (tool, path, calls)


def test_given_a_folder_of_many_names_when_a_word_goes_through_a_device_name_there_then_listing_it_counts_one_lookup_and_one_more_for_every_64_names(
    folder, monkeypatch
):
    many = folder.repo / "many"
    many.mkdir()
    for index in range(640):
        (many / f"{index}.txt").write_text("", encoding="ascii")
    _device_lookups(monkeypatch)
    plain = _judged(monkeypatch, folder.repo, "cat many/nope/x")[1]
    listed = _judged(monkeypatch, folder.repo, "cat many/nul/x")[1]
    # The listing (one and ten) in each of the two walks of the word, less the lookup of the name.
    assert 10 <= listed - plain <= 24, (plain, listed)
