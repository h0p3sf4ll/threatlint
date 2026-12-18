"""Feature: the command line Bash tool judges a word as the program opens it, a '..' after a link
included.

On Windows the checks read a word as Win32 opens it, every '..' applied on the text first
(_windows_reading in src/threatlint/agent_tools.py). Git for Windows' cat, head, tail, wc, cut,
grep and ls are built on the MSYS2 runtime, which follows a link first and applies the '..' where
it leads, for a relative word written with '/': cat L/../marker.txt, with L a link out of the
folder, printed a file outside it, and cat ../xj/../repo/src/marker.txt read through a link next
to the folder. The same runtime follows a link's own target name by name, where the system applies
its '..' on the text, so a link in the folder whose target holds a '..' after a link opened a file
outside it too (cat S). git and the Windows find.exe read every word on its text, as does every
program for a word that holds a backslash or a drive. Which build of a program runs, the checks
do not know: every word, attached value and part after a colon of every program is now judged in
both readings (_windows_walk_as_written), as the Workbench walks a word, and a word that leaves
the folder on its own text and comes back is refused, as the Workbench refuses it. On Linux and
macOS _follow_links has walked a word so since the edge rule; the rows pin that there.

The rows plant links in the test's own temporary folder (junctions and symbolic links on Windows,
symbolic links elsewhere, and in the POSIX reading forced on Windows) and start no program: only
_validate_bash runs.
"""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
READINGS = ["native", "posix"] if WINDOWS else ["native"]
# The reading of Linux and macOS alone: their own, and on Windows the one forced.
POSIX_READING = ["posix"] if WINDOWS else ["native"]
# The readings each refusal is pinned in.
AFTER_A_LINK_READINGS = READINGS
COMES_BACK_READINGS = READINGS
DOTTED_TARGET_READINGS = READINGS
# The names next to the folder, each of three letters, so every word through them has one length:
# missing, a file, a folder, and a link to another folder outside.
BEYOND = ["mis", "fil", "dir", "lnk"]
PADDING = " ".join(f"src/f/{index}.txt" for index in range(150))


@pytest.fixture
def reading(request, monkeypatch) -> str:
    """The system's own reading, or on Windows the POSIX one forced."""
    if request.param == "posix":
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    return request.param


def _absolute_link(at: Path, target: Path, reading: str) -> None:
    """The link at to the folder target, named by its absolute path: a junction on Windows in its
    own reading (no privilege needed), otherwise a symbolic link."""
    if WINDOWS and reading == "native":
        import _winapi

        _winapi.CreateJunction(str(target), str(at))
        return
    _relative_link(at, str(target), True)


def _relative_link(at: Path, target: str, folder: bool) -> None:
    """The symbolic link at with the target text target, its names joined with '/' here. Only on
    Windows, where a symbolic link needs a privilege, is a row skipped when none can be made."""
    try:
        os.symlink(target.replace("/", os.sep), at, target_is_directory=folder)
    except OSError as error:
        if not WINDOWS:
            raise
        pytest.skip(f"no symbolic link can be made here ({error.__class__.__name__})")


@pytest.fixture
def written(tmp_path, reading) -> SimpleNamespace:
    """top/repo, the folder, with marker.txt, src (a.txt, a.js, marker.txt, deep/x.txt, and 160
    empty files f/<n>.txt), sub/a.txt and a/b/c/marker.txt; next to it top/marker.txt, top/out with
    fil (a file), dir (a folder), lnk (a link to top/elsewhere) and no mis, top/elsewhere with
    deep, fil and repo/src/marker.txt, and top/xj, a link to top/elsewhere/deep. In the folder: L (a
    link to top/out), Ls (a relative link to it), a/b/up (a relative link to top/out/dir), in (a
    link to src), sub/inl (a link to src/deep), sub/rel (a relative one), a/b/c/shallow (a link to
    the folder itself), and S and Sd, relative links whose targets hold a '..' after that link:
    a/b/c/shallow/../marker.txt and a/b/c/shallow/.."""
    top = tmp_path.resolve()
    repo = top / "repo"
    for folder in ("src/deep", "src/f", "sub", "a/b/c"):
        (repo / folder).mkdir(parents=True)
    for name, text in (
        ("marker.txt", "inside\n"),
        ("src/a.txt", "alpha\n"),
        ("src/a.js", "let a;\n"),
        ("src/marker.txt", "inside\n"),
        ("src/deep/x.txt", "deep\n"),
        ("sub/a.txt", "sub\n"),
        ("a/b/c/marker.txt", "inside\n"),
    ):
        (repo / name).write_text(text, encoding="ascii")
    for index in range(160):
        (repo / "src" / "f" / f"{index}.txt").write_text("", encoding="ascii")
    out, elsewhere = top / "out", top / "elsewhere"
    # No mis: the rows through it name something that does not exist.
    for folder in (out / "dir", elsewhere / "deep", elsewhere / "repo" / "src"):
        folder.mkdir(parents=True)
    for file in (top / "marker.txt", out / "fil", elsewhere / "fil"):
        file.write_text("outside\n", encoding="ascii")
    (elsewhere / "repo" / "src" / "marker.txt").write_text("outside\n", encoding="ascii")
    (elsewhere / "repo" / "src" / "a.js").write_text("outside\n", encoding="ascii")
    _absolute_link(out / "lnk", elsewhere, reading)
    _absolute_link(top / "xj", elsewhere / "deep", reading)
    _absolute_link(repo / "L", out, reading)
    _absolute_link(repo / "in", repo / "src", reading)
    _absolute_link(repo / "sub" / "inl", repo / "src" / "deep", reading)
    _absolute_link(repo / "a" / "b" / "c" / "shallow", repo, reading)
    _relative_link(repo / "Ls", "../out", True)
    _relative_link(repo / "a" / "b" / "up", "../../../out/dir", True)
    _relative_link(repo / "sub" / "rel", "../src/deep", True)
    _relative_link(repo / "S", "a/b/c/shallow/../marker.txt", False)
    _relative_link(repo / "Sd", "a/b/c/shallow/..", True)
    assert not os.path.lexists(out / "mis")
    return SimpleNamespace(
        top=top,
        repo=repo,
        beyond=[out, elsewhere, top / "marker.txt", top / "xj"],
        links=[repo / "L", repo / "Ls", repo / "a" / "b" / "up", repo / "S", repo / "Sd"],
    )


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


def _verdict(monkeypatch, repo: Path, command: str) -> str:
    return _judged(monkeypatch, repo, command)[0]


def _key(path) -> str:
    text = os.fspath(path)
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if text.startswith("\\\\?\\"):
        text = text[4:]
    return os.path.normcase(os.path.abspath(text))


def _under(path, folder: Path) -> bool:
    key, base = _key(path), _key(folder)
    return key == base or key.startswith(base + os.sep)


def _recorded(monkeypatch, written: SimpleNamespace, command: str) -> tuple[str, list, list]:
    """The verdict on command, the calls that named a path outside the folder (written.beyond), and
    the calls that follow a link (all but lstat and readlink) and named a path through a link that
    leads out of it (written.links)."""
    calls: list[tuple[str, str]] = []

    def recorded(name, original):
        def call(path, *args, **kwargs):
            calls.append((name, os.fspath(path)))
            return original(path, *args, **kwargs)

        return call

    with monkeypatch.context() as patched:
        for name in ("lstat", "stat", "readlink"):
            patched.setattr(os, name, recorded(name, getattr(os, name)))
        for name in ("realpath", "exists", "lexists", "isdir", "isfile"):
            patched.setattr(os.path, name, recorded(name, getattr(os.path, name)))
        verdict = _verdict(patched, written.repo, command)
    beyond = [(name, path) for name, path in calls if any(_under(path, b) for b in written.beyond)]
    followed = [
        (name, path)
        for name, path in calls
        if name not in ("lstat", "lexists", "readlink")
        and any(_under(path, link) for link in written.links)
    ]
    return verdict, beyond, followed


# The honest forms: a '..' with no link before it, one after a link that stays in the folder (judged
# where the link leads and on the text, both inside), the folder named from the folder above, a
# name that does not exist, and git's two-dot range, which is no '..' name.
HONEST = [
    "cat src/../src/a.js",
    "cat src/deep/../a.js",
    "cat in/a.txt",
    "cat in/../src/a.js",
    "cat sub/inl/../a.txt",
    "ls sub/inl/..",
    "cat sub/rel/../a.txt",
    "cat ../repo/src/a.js",
    "git log -- ../repo/src/a.js",
    "git log -- src/../src/a.js",
    "git diff HEAD~1..HEAD -- src/a.js",
    "git show HEAD:src/../src/a.js",
    "git show HEAD:in/../src/a.js",
    "git blame --contents in/../src/a.js -- src/a.js",
    "grep -rn alpha src/..",
    "cat nope/../src/a.js",
    "cat src/nope/../a.js",
    "ls a/b/c/shallow",
    "cat a/b/c/shallow/src/a.js",
    "grep --file=in/../src/a.txt alpha src/a.js",
]
# The same in the forms Windows alone reads as paths: backslashes, mixed, and a drive path.
HONEST_ON_WINDOWS = [
    "cat 'src\\..\\src\\a.js'",
    "cat 'sub\\inl\\..\\a.txt'",
    "cat 'sub\\inl/../a.txt'",
    "cat '..\\repo\\src\\a.js'",
    "cat {repo}/src/../src/a.js",
    "cat {repo}/in/../src/a.js",
    "cat '{repo_backslash}\\sub\\inl\\..\\a.txt'",
    "git log -- 'sub\\inl\\..\\a.txt'",
    "grep '-fin\\..\\src\\a.txt' alpha src/a.js",
]


# Words that end above the folder after a link without naming anything there. On Linux and macOS
# resolve() follows the link and refuses them; the POSIX reading forced on Windows still resolves
# the Windows way, the '..' on the text, so it cannot show that refusal.
ENDS_ABOVE = {"ls a/b/c/shallow/..", "ls Sd"}


def _skip_where_the_forced_reading_cannot_tell(reading: str, command: str) -> None:
    if WINDOWS and reading == "posix" and command in ENDS_ABOVE:
        pytest.skip("the forced POSIX reading resolves a path the Windows way")


def _filled(written: SimpleNamespace, command: str) -> str:
    repo = str(written.repo)
    return command.format(repo=repo.replace("\\", "/"), repo_backslash=repo)


@pytest.mark.parametrize("reading", READINGS, indirect=True)
@pytest.mark.parametrize("command", HONEST)
def test_given_links_that_stay_in_the_folder_when_an_honest_word_holds_a_dotdot_then_it_runs(
    written, reading, monkeypatch, command
):
    assert _verdict(monkeypatch, written.repo, command) == "runs", command


@pytest.mark.skipif(not WINDOWS, reason="backslash and drive words are paths on Windows only")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize("command", HONEST_ON_WINDOWS)
def test_given_links_that_stay_in_the_folder_on_windows_when_an_honest_word_with_backslashes_or_a_drive_holds_a_dotdot_then_it_runs(
    written, reading, monkeypatch, command
):
    assert _verdict(monkeypatch, written.repo, _filled(written, command)) == "runs", command


# A word that leaves the folder after following a link: the link leads out and a '..' follows it
# (finding M-1 of the fifth correctness review, every shape), or it leads to the folder itself and
# the '..' climbs out.
AFTER_A_LINK = [
    "cat L/../marker.txt",
    "ls L/..",
    "head -n 1 L/../marker.txt",
    "tail -n 1 L/../marker.txt",
    "wc -l L/../marker.txt",
    "cut -c1-7 L/../marker.txt",
    "grep -rn MARKER L/../marker.txt",
    "grep -rn MARKER L/..",
    "cat Ls/../marker.txt",
    "cat a/b/up/../../marker.txt",
    "cat src/../L/../marker.txt",
    "cat L/dir/../../marker.txt",
    "cat L/../elsewhere/fil",
    "cat ./L/../marker.txt",
    "cat L/./../marker.txt",
    "cat L//../marker.txt",
    "cat L/../repo/src/marker.txt",
    "cat a/b/c/shallow/../marker.txt",
    "ls a/b/c/shallow/..",
    "find L/.. -maxdepth 1 -name marker.txt",
    "git log -- L/../marker.txt",
    "git show HEAD:L/../marker.txt",
    "git grep MARKER -- L/../marker.txt",
    "git blame --contents L/../marker.txt -- src/a.txt",
]


@pytest.mark.parametrize("reading", AFTER_A_LINK_READINGS, indirect=True)
@pytest.mark.parametrize("command", AFTER_A_LINK)
def test_given_a_link_in_the_folder_when_a_word_leaves_the_folder_through_it_and_a_dotdot_after_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    written, reading, monkeypatch, command
):
    _skip_where_the_forced_reading_cannot_tell(reading, command)
    verdict, beyond, followed = _recorded(monkeypatch, written, command)
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


# A word that leaves the folder on its own text and comes back (the Workbench's refusal of fix 5):
# through a link next to the folder, a folder, a missing name and a file there.
COMES_BACK = [
    "cat ../xj/../repo/src/marker.txt",
    "ls ../xj/../repo",
    "cat ../out/dir/../../repo/src/a.txt",
    "cat ../out/mis/../../repo/src/a.txt",
    "cat ../out/fil/../../repo/src/a.txt",
    "grep -rn alpha ../out/../repo/src",
    "git log -- ../xj/../repo/src/a.js",
    "git show HEAD:../xj/../repo/src/a.js",
    "git blame --contents ../xj/../repo/src/a.js -- src/a.js",
]


@pytest.mark.parametrize("reading", COMES_BACK_READINGS, indirect=True)
@pytest.mark.parametrize("command", COMES_BACK)
def test_given_names_next_to_the_folder_when_a_word_leaves_the_folder_on_its_own_text_and_comes_back_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    written, reading, monkeypatch, command
):
    _skip_where_the_forced_reading_cannot_tell(reading, command)
    verdict, beyond, followed = _recorded(monkeypatch, written, command)
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


# A link in the folder whose own target holds a '..' after a link: the system applies that '..' on
# the text and stays in the folder, a program that follows the target name by name leaves it.
DOTTED_TARGET = [
    "cat S",
    "ls Sd",
    "cat Sd/marker.txt",
    "grep MARKER S",
    "wc -l S",
    "git log -- S",
    "git show HEAD:S",
    "git blame --contents S -- src/a.txt",
]


@pytest.mark.parametrize("reading", DOTTED_TARGET_READINGS, indirect=True)
@pytest.mark.parametrize("command", DOTTED_TARGET)
def test_given_a_link_in_the_folder_whose_target_holds_a_dotdot_after_a_link_to_the_folder_itself_when_a_word_names_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    written, reading, monkeypatch, command
):
    _skip_where_the_forced_reading_cannot_tell(reading, command)
    verdict, beyond, followed = _recorded(monkeypatch, written, command)
    assert verdict == "outside", command
    if command in ENDS_ABOVE and not WINDOWS:
        # On Linux and macOS the walk meets no name outside the folder here, and resolve() follows
        # the link to the folder above, on the root's own path, before the word is refused.
        followed = []
    assert beyond == [] and followed == [], (command, beyond, followed)


# The same on Windows in the forms it alone reads as paths, and in a value attached to an option:
# an MSYS2 program reads a word that holds a backslash or a drive on its text, where these stay in
# the folder, and the checks judge both readings whatever the program.
AFTER_A_LINK_ON_WINDOWS = [
    "cat 'L\\..\\marker.txt'",
    "cat 'L\\../marker.txt'",
    "cat 'L/..\\marker.txt'",
    "cat '.\\L/../marker.txt'",
    "cat 'Ls\\..\\marker.txt'",
    "cat {repo}/L/../marker.txt",
    "cat '{repo_backslash}\\L\\..\\marker.txt'",
    "grep --file=L/../marker.txt alpha src/a.txt",
    "grep '--file=L\\..\\marker.txt' alpha src/a.txt",
    "grep -fL/../marker.txt alpha src/a.txt",
    "grep --exclude-from=L/../marker.txt alpha src/a.txt",
    "find MARKER L/../marker.txt",
    "git log -- 'L\\..\\marker.txt'",
    "git blame '--contents=L\\..\\marker.txt' -- src/a.txt",
]


@pytest.mark.skipif(not WINDOWS, reason="backslash and drive words are paths on Windows only")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize("command", AFTER_A_LINK_ON_WINDOWS)
def test_given_a_link_in_the_folder_on_windows_when_a_word_with_backslashes_a_drive_or_an_attached_value_leaves_the_folder_through_it_and_a_dotdot_after_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    written, reading, monkeypatch, command
):
    verdict, beyond, followed = _recorded(monkeypatch, written, _filled(written, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


# A value attached to an option is not judged as a path: one that names a place outside the folder
# on its text, and stays there, runs until the per-program option tables judge it (Release B). Only
# its links are walked, and since fix 11 the walk's answer for one that comes back.
ATTACHED_VALUES_NOT_JUDGED = [
    "grep -n --file=../elsewhere/repo/src/marker.txt src/a.txt",
    "grep -nf../elsewhere/repo/src/marker.txt src/a.txt",
    "grep -n --exclude-from=../out/fil alpha src/a.txt",
    "grep -n --file=../out/mis alpha src/a.txt",
    "grep -n --file=src/../src/a.txt alpha src/a.js",
    "grep -n --file=../repo/src/a.txt alpha src/a.js",
    "grep -e../../x src/a.txt",
    "head -n../x src/a.txt",
]


@pytest.mark.skipif(
    not WINDOWS, reason="only the Windows checks walk a value attached to an option"
)
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize("command", ATTACHED_VALUES_NOT_JUDGED)
def test_given_a_value_attached_to_an_option_on_windows_when_it_stays_in_the_folder_or_stays_outside_it_on_its_text_then_it_still_runs_and_nothing_outside_is_looked_up(
    written, reading, monkeypatch, command
):
    verdict, beyond, followed = _recorded(monkeypatch, written, command)
    assert verdict == "runs", command
    assert beyond == [] and followed == [], (command, beyond, followed)


# A value attached to an option that leaves the folder on its own text and comes back: grep reads
# the file through the names outside the folder (a link next to it), as an operand is read.
ATTACHED_VALUE_COMES_BACK = [
    "grep -n --file=../xj/../repo/src/a.txt src/a.txt",
    "grep -nf../xj/../repo/src/a.txt src/a.txt",
    "grep -n --exclude-from=../xj/../repo/src/a.txt alpha src/a.txt",
    "grep -n --file=../out/dir/../../repo/src/a.txt src/a.txt",
    "grep -n --file=../out/mis/../../repo/src/a.txt src/a.txt",
    "grep -n --file=../out/fil/../../repo/src/a.txt src/a.txt",
    "grep -n '--file=..\\xj\\..\\repo\\src\\a.txt' src/a.txt",
    "grep -n --file={repo}/../xj/../repo/src/a.txt src/a.txt",
    "grep -e../xj/../repo/src/a.txt src/a.txt",
    "head -n../xj/../repo/src/a.txt src/a.txt",
    "git log --format=../xj/../repo/src/a.txt -- src/a.txt",
]


@pytest.mark.skipif(
    not WINDOWS, reason="only the Windows checks walk a value attached to an option"
)
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize("command", ATTACHED_VALUE_COMES_BACK)
def test_given_names_next_to_the_folder_on_windows_when_a_value_attached_to_an_option_leaves_the_folder_on_its_own_text_and_comes_back_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    written, reading, monkeypatch, command
):
    verdict, beyond, followed = _recorded(monkeypatch, written, _filled(written, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.skipif(
    not WINDOWS, reason="only the Windows checks walk a value attached to an option"
)
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize("padding", ["", PADDING], ids=["alone", "padded"])
def test_given_names_next_to_the_folder_on_windows_when_an_attached_value_leaves_the_folder_through_a_missing_name_a_file_a_folder_or_a_link_there_and_comes_back_then_its_verdict_and_its_count_are_the_same_for_each(
    written, reading, monkeypatch, padding
):
    seen = {}
    for name in BEYOND:
        command = f"grep -n --file=../out/{name}/../../repo/src/a.txt alpha {padding}".strip()
        verdict, used = _judged(monkeypatch, written.repo, command, lifted=True)
        bounded, _ = _judged(monkeypatch, written.repo, command)
        seen[name] = (verdict, bounded, used)
    assert len(set(seen.values())) == 1, seen
    assert seen["mis"][:2] == ("outside", "outside"), seen


@pytest.mark.parametrize("reading", READINGS, indirect=True)
@pytest.mark.parametrize("program", ["cat", "git log --"])
@pytest.mark.parametrize("padding", ["", PADDING], ids=["alone", "padded"])
def test_given_a_link_in_the_folder_to_a_folder_outside_when_a_word_through_it_and_two_dotdots_names_a_missing_name_a_file_a_folder_or_a_link_there_then_its_verdict_and_its_count_are_the_same_for_each(
    written, reading, monkeypatch, program, padding
):
    seen = {}
    for name in BEYOND:
        command = f"{program} L/{name}/../../marker.txt {padding}".strip()
        verdict, used = _judged(monkeypatch, written.repo, command, lifted=True)
        bounded, _ = _judged(monkeypatch, written.repo, command)
        seen[name] = (verdict, bounded, used)
    assert len(set(seen.values())) == 1, seen
    assert seen["mis"][:2] == ("outside", "outside"), seen


@pytest.mark.skipif(not WINDOWS, reason="the walk of a word as written is the Windows checks' own")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
def test_given_a_link_in_the_folder_to_a_share_on_windows_when_only_the_word_as_written_passes_it_then_the_word_is_refused_on_the_targets_text_and_nothing_follows_the_link(
    written, reading, monkeypatch
):
    # The reading applies the '..' on the text and never meets U; the word as written does.
    import ntpath
    import stat as stat_module

    planted = written.repo / "U"
    planted.write_text("", encoding="ascii")
    share = "\\\\host.invalid\\share\\x"
    followed: list[tuple[str, str]] = []
    lstat, stat_, readlink = os.lstat, os.stat, os.readlink

    def reaches(path) -> bool:
        text = os.fspath(path)
        return "host.invalid" in text or (_under(path, planted) and _key(path) != _key(planted))

    def planted_lstat(path, *args, **kwargs):
        if _key(path) == _key(planted):
            return SimpleNamespace(st_mode=stat_module.S_IFLNK | 0o777, st_reparse_tag=0xA000000C)
        if reaches(path):
            followed.append(("lstat", os.fspath(path)))
            raise FileNotFoundError(2, "followed and not made", os.fspath(path))
        return lstat(path, *args, **kwargs)

    def planted_stat(path, *args, **kwargs):
        if reaches(path) or _key(path) == _key(planted):
            followed.append(("stat", os.fspath(path)))
            raise FileNotFoundError(2, "followed and not made", os.fspath(path))
        return stat_(path, *args, **kwargs)

    def planted_readlink(path, *args, **kwargs):
        if _key(path) == _key(planted):
            return share
        if reaches(path):
            followed.append(("readlink", os.fspath(path)))
            raise FileNotFoundError(2, "followed and not made", os.fspath(path))
        return readlink(path, *args, **kwargs)

    def guarded(name, original):
        def call(path, *args, **kwargs):
            if reaches(path) or _key(path) == _key(planted):
                followed.append((name, os.fspath(path)))
                raise FileNotFoundError(2, "followed and not made", os.fspath(path))
            return original(path, *args, **kwargs)

        return call

    monkeypatch.setattr(os, "lstat", planted_lstat)
    monkeypatch.setattr(os, "stat", planted_stat)
    monkeypatch.setattr(os, "readlink", planted_readlink)
    # ntpath binds these at import: its own names are the ones realpath calls.
    for name in ("_getfinalpathname", "_nt_readlink", "readlink"):
        if hasattr(ntpath, name):
            monkeypatch.setattr(ntpath, name, guarded(name, getattr(ntpath, name)))
    for command in ("cat U/../src/a.txt", "grep --file=U/../src/a.txt alpha src/a.js"):
        assert _verdict(monkeypatch, written.repo, command) == "outside", command
    assert followed == []


@pytest.mark.skipif(not WINDOWS, reason="the walk of a word as written is the Windows checks' own")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
def test_given_a_link_that_stays_in_the_folder_on_windows_when_one_word_passes_it_and_a_dotdot_then_it_runs_up_to_the_most_links_a_walk_follows_and_gets_the_outside_refusal_beyond(
    written, reading, monkeypatch
):
    most = agent_tools._WINDOWS_LINK_HOPS
    assert _verdict(monkeypatch, written.repo, "cat " + "in/../" * most + "src/a.txt") == "runs"
    beyond = "cat " + "in/../" * (most + 1) + "src/a.txt"
    assert _judged(monkeypatch, written.repo, beyond, lifted=True)[0] == "outside"


@pytest.mark.skipif(not WINDOWS, reason="the walk of a word as written is the Windows checks' own")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
def test_given_a_link_that_stays_in_the_folder_on_windows_when_many_words_pass_it_and_a_dotdot_then_the_command_gets_the_outside_refusal_at_the_bound_and_runs_with_it_lifted(
    written, reading, monkeypatch
):
    command = "cat " + " ".join(["in/../in/../in/../src/a.txt"] * 120)
    assert len(command) <= agent_tools._MAX_BASH_COMMAND
    assert _judged(monkeypatch, written.repo, command)[0] == "outside"
    verdict, used = _judged(monkeypatch, written.repo, command, lifted=True)
    assert verdict == "runs" and used > agent_tools._PATH_LOOKUP_LIMIT, used


# The same on Windows in the forms it alone reads as paths, and after a name that does not exist,
# where the lookups end and the rest of the word is read on its text to the same edge.
COMES_BACK_ON_WINDOWS = [
    "cat '..\\xj\\..\\repo\\src\\marker.txt'",
    "cat '..\\xj/../repo/src/marker.txt'",
    "cat {repo}/../xj/../repo/src/marker.txt",
    "cat '{repo_backslash}\\..\\out\\dir\\..\\..\\repo\\src\\a.txt'",
    "git log -- '..\\xj\\..\\repo\\src\\a.js'",
    "git blame '--contents=..\\xj\\..\\repo\\src\\a.js' -- src/a.js",
    "cat nope/../../xj/../repo/src/a.js",
]


@pytest.mark.skipif(not WINDOWS, reason="backslash and drive words are paths on Windows only")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize("command", COMES_BACK_ON_WINDOWS)
def test_given_names_next_to_the_folder_on_windows_when_a_word_with_backslashes_or_a_drive_leaves_the_folder_on_its_own_text_and_comes_back_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    written, reading, monkeypatch, command
):
    verdict, beyond, followed = _recorded(monkeypatch, written, _filled(written, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.parametrize("reading", READINGS, indirect=True)
@pytest.mark.parametrize("program", ["cat", "git log --"])
@pytest.mark.parametrize("padding", ["", PADDING], ids=["alone", "padded"])
def test_given_names_next_to_the_folder_when_a_word_leaves_the_folder_through_a_missing_name_a_file_a_folder_or_a_link_there_and_comes_back_then_its_verdict_and_its_count_are_the_same_for_each(
    written, reading, monkeypatch, program, padding
):
    seen = {}
    for name in BEYOND:
        command = f"{program} ../out/{name}/../../repo/src/a.txt {padding}".strip()
        verdict, used = _judged(monkeypatch, written.repo, command, lifted=True)
        bounded, _ = _judged(monkeypatch, written.repo, command)
        seen[name] = (verdict, bounded, used)
    assert len(set(seen.values())) == 1, seen
    assert seen["mis"][:2] == ("outside", "outside"), seen


@pytest.mark.skipif(not WINDOWS, reason="a backslash is a name character on Linux and macOS")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize(
    "command",
    [
        # No path: the reading names nothing that exists, in the folder or as its first name outside.
        "grep 'x\\..\\..\\nope\\..\\repo\\y' src/a.txt",
        "grep 'a\\..\\b' src/a.txt",
    ],
)
def test_given_a_pattern_with_backslashes_and_dotdots_on_windows_that_names_nothing_when_validated_then_it_still_runs(
    written, reading, monkeypatch, command
):
    assert _verdict(monkeypatch, written.repo, command) == "runs", command


# The same on Windows with a backslash, a drive, a value attached to an option and the Windows find.exe.
DOTTED_TARGET_ON_WINDOWS = [
    "cat 'Sd\\marker.txt'",
    "cat {repo}/S",
    "grep --file=S alpha src/a.txt",
    "grep --exclude-from=S alpha src/a.txt",
    "find MARKER S",
]


@pytest.mark.skipif(not WINDOWS, reason="backslash and drive words are paths on Windows only")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize("command", DOTTED_TARGET_ON_WINDOWS)
def test_given_a_link_in_the_folder_whose_target_holds_a_dotdot_after_a_link_to_the_folder_itself_on_windows_when_a_word_with_a_backslash_a_drive_or_an_attached_value_names_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    written, reading, monkeypatch, command
):
    verdict, beyond, followed = _recorded(monkeypatch, written, _filled(written, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.parametrize("reading", READINGS, indirect=True)
@pytest.mark.parametrize(
    "command",
    [
        "cat sub/rel/x.txt",
        "ls sub/rel",
        "grep deep sub/rel/x.txt",
        "git log -- sub/rel/x.txt",
        "git show HEAD:sub/rel/x.txt",
    ],
)
def test_given_a_relative_link_whose_target_holds_a_dotdot_and_stays_in_the_folder_when_a_word_goes_through_it_then_it_runs(
    written, reading, monkeypatch, command
):
    assert _verdict(monkeypatch, written.repo, command) == "runs", command


@pytest.mark.skipif(not WINDOWS, reason="the walk of a word as written is the Windows checks' own")
@pytest.mark.parametrize("reading", ["native"], indirect=True)
@pytest.mark.parametrize(
    "chain", ["src/../", "nope/../", "../repo/"], ids=["a-folder", "a-missing-name", "the-folder"]
)
def test_given_a_long_chain_of_names_and_dotdots_on_windows_when_one_word_holds_it_then_every_step_of_its_walk_counts_whether_or_not_anything_is_looked_up(
    written, reading, monkeypatch, chain
):
    # A '..', a name on the root's own path and a name after one that does not exist look nothing
    # up; each still counts one, so the budget bounds the walk's work.
    steps = 600
    command = "cat " + chain * steps + "src/a.txt"
    verdict, used = _judged(monkeypatch, written.repo, command, lifted=True)
    assert verdict == "runs" and used >= 2 * steps, used
