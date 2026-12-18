"""Feature: the command line Bash tool's path checks stop at the folder's edge.

resolve() and exists() follow a link to its target. The checks of one command count what they look
up against its budget (_PATH_LOOKUP_LIMIT in src/threatlint/agent_tools.py) in counted walks: on
Linux and macOS _follow_links, on Windows the share walk (_windows_link_reaches_share). A walk that
followed a link planted in the folder out of it went on looking up names there, so the count, and
near the bound the verdict, told whether a name outside the folder was missing, a file, a folder
or a link. Now every counted walk counts a step before it looks, passes the root and the folders
above it on its own path without a lookup, and refuses the word with the outside sentence at the
first name outside the folder it meets after following a link, before anything looks that name up.
The rows plant links in the test's own temporary folder (junctions on Windows, symbolic links
elsewhere, and in the POSIX reading forced on Windows where one can be made) and start no program:
only _validate_bash runs.
"""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
READINGS = ["native", "posix"] if WINDOWS else ["native"]
# The names beyond the link, each of three letters, so every word through them has one length:
# missing, a file, a folder, and a link to another folder outside.
BEYOND = ["mis", "fil", "dir", "lnk"]


@pytest.fixture(params=READINGS)
def reading(request, monkeypatch) -> str:
    """The system's own reading, and on Windows also the POSIX one forced."""
    if request.param == "posix":
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    return request.param


def _link(at: Path, target: Path, reading: str) -> None:
    """The link at to the folder target, named by its absolute path: a junction on Windows in its
    own reading (no privilege needed), otherwise a symbolic link. Only on Windows, where a symbolic
    link needs a privilege, is a row skipped when none can be made."""
    if WINDOWS and reading == "native":
        import _winapi

        _winapi.CreateJunction(str(target), str(at))
        return
    try:
        os.symlink(str(target), at, target_is_directory=True)
    except OSError as error:
        if not WINDOWS:
            raise
        pytest.skip(f"no symbolic link can be made here ({error.__class__.__name__})")


@pytest.fixture
def edge(tmp_path, reading) -> SimpleNamespace:
    """top/repo, the folder, with src/a.txt and 160 empty files src/f/<n>.txt; top/outside with
    fil (a file), dir (a folder) and lnk (a link to top/elsewhere), and no mis; in the folder, L (a
    link to top/outside), jx (a link to top/outside/mis, which does not exist) and jy (a link to
    top/outside/dir)."""
    top = tmp_path.resolve()
    repo = top / "repo"
    (repo / "src" / "f").mkdir(parents=True)
    (repo / "src" / "a.txt").write_text("alpha\n", encoding="ascii")
    for index in range(160):
        (repo / "src" / "f" / f"{index}.txt").write_text("", encoding="ascii")
    outside = top / "outside"
    for folder in (outside / "dir", outside / "mis", top / "elsewhere"):
        folder.mkdir(parents=True)
    (outside / "fil").write_text("secret\n", encoding="ascii")
    _link(outside / "lnk", top / "elsewhere", reading)
    _link(repo / "L", outside, reading)
    _link(repo / "jx", outside / "mis", reading)
    _link(repo / "jy", outside / "dir", reading)
    # A junction needs its target when it is made: mis goes once jx names it.
    (outside / "mis").rmdir()
    return SimpleNamespace(
        top=top,
        repo=repo,
        beyond=[outside, top / "elsewhere"],
        links=[repo / "L", repo / "jx", repo / "jy"],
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


def _through(reading: str, name: str) -> str:
    """The word L/<name>/zz: with backslashes and no slash on Windows in its own reading (a word
    judged as a path only when it exists there), with slashes elsewhere."""
    return f"'L\\{name}\\zz'" if WINDOWS and reading == "native" else f"L/{name}/zz"


PADDING = " ".join(f"src/f/{index}.txt" for index in range(150))


@pytest.mark.parametrize("program", ["cat", "git log"])
@pytest.mark.parametrize("padding", ["", PADDING], ids=["alone", "padded"])
def test_given_a_link_in_the_folder_to_a_folder_outside_when_a_word_through_it_names_a_missing_name_a_file_a_folder_or_a_link_there_then_its_verdict_and_its_count_are_the_same_for_each(
    edge, reading, monkeypatch, program, padding
):
    seen = {}
    for name in BEYOND:
        command = f"{program} {_through(reading, name)} {padding}".strip()
        verdict, used = _judged(monkeypatch, edge.repo, command, lifted=True)
        bounded, _ = _judged(monkeypatch, edge.repo, command)
        seen[name] = (verdict, bounded, used)
    assert len(set(seen.values())) == 1, seen
    assert seen["mis"][:2] == ("outside", "outside"), seen


@pytest.mark.parametrize("program", ["cat", "git log"])
def test_given_a_bare_link_name_in_the_folder_to_a_missing_name_or_a_folder_outside_when_validated_then_both_get_the_outside_refusal_with_one_count(
    edge, reading, monkeypatch, program
):
    dangling = _judged(monkeypatch, edge.repo, f"{program} jx", lifted=True)
    present = _judged(monkeypatch, edge.repo, f"{program} jy", lifted=True)
    assert dangling == present, (dangling, present)
    assert dangling[0] == "outside"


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


THROUGH_LINKS = [
    "cat L",
    "cat L/x",
    "cat L/mis/zz",
    "cat L/dir/zz",
    "cat L/lnk/zz",
    "git log L/dir/zz",
    "git show HEAD:L/fil",
    "cat jx",
    "cat jy",
    "grep alpha jy",
    "head -n 1 src/a.txt L/fil",
]


def test_given_a_link_in_the_folder_to_a_folder_outside_when_words_through_it_are_validated_then_no_check_looks_up_a_name_outside_the_folder_nor_follows_the_link(
    edge, reading, monkeypatch
):
    commands = THROUGH_LINKS + (["cat 'L\\dir\\zz'"] if WINDOWS and reading == "native" else [])
    for command in commands:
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
            try:
                agent_tools._validate_bash(str(edge.repo), command)
                verdict = "runs"
            except ValueError as error:
                verdict = "outside" if str(error) == agent_tools._OUTSIDE else str(error)
        beyond = [(name, path) for name, path in calls if any(_under(path, b) for b in edge.beyond)]
        # A call that follows a link (all but lstat and readlink) never names a path through one
        # that leads out.
        followed = [
            (name, path)
            for name, path in calls
            if name not in ("lstat", "lexists", "readlink")
            and any(_under(path, link) for link in edge.links)
        ]
        assert verdict == "outside", command
        assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.fixture
def spelled(tmp_path, reading) -> SimpleNamespace:
    """top/real/repo, the folder, with src/a.txt, and top/alias, a link to top/real, so the folder
    can be given as top/alias/repo."""
    top = tmp_path.resolve()
    real = top / "real" / "repo"
    (real / "src").mkdir(parents=True)
    (real / "src" / "a.txt").write_text("alpha\n", encoding="ascii")
    _link(top / "alias", top / "real", reading)
    return SimpleNamespace(top=top, real=real, given=top / "alias" / "repo")


THROUGH_IN = ["cat in/a.txt", "git show HEAD:in/a.txt", "grep alpha in/a.txt"]


def _planted(monkeypatch, spellings: list[Path], target: str) -> list:
    """The link spelled by each of spellings (the first its own path, the others the same place
    through a link above it) read as a link a cloned repository planted, whose target the system
    stores as written (on Windows only a link made without the system's own API keeps a '..' in an
    absolute target): an empty file is made, os.lstat calls it a link and os.readlink gives target.
    A call that would follow it is kept in the list returned: os.stat is answered "missing" without
    being made, and os.path.realpath with the realpath of the target and the rest of the path, as
    the system follows the link."""
    spellings[0].write_text("", encoding="ascii")
    followed: list = []
    keys = [_key(link) for link in spellings]
    lstat, stat_, readlink, realpath = os.lstat, os.stat, os.readlink, os.path.realpath

    def at(path) -> bool:
        return _key(path) in keys

    def through(path) -> bool:
        return any(_key(path).startswith(key + os.sep) for key in keys)

    def planted_lstat(path, *args, **kwargs):
        if at(path):
            import stat as stat_module

            return SimpleNamespace(st_mode=stat_module.S_IFLNK | 0o777, st_reparse_tag=0xA000000C)
        if through(path):
            followed.append(("lstat", os.fspath(path)))
            raise FileNotFoundError(2, "followed and not made", os.fspath(path))
        return lstat(path, *args, **kwargs)

    def planted_stat(path, *args, **kwargs):
        if at(path) or through(path):
            followed.append(("stat", os.fspath(path)))
            raise FileNotFoundError(2, "followed and not made", os.fspath(path))
        return stat_(path, *args, **kwargs)

    def planted_readlink(path, *args, **kwargs):
        return target if at(path) else readlink(path, *args, **kwargs)

    def planted_realpath(path, *args, **kwargs):
        full = os.path.abspath(path)
        for key in keys:
            if _key(full) == key or _key(full).startswith(key + os.sep):
                followed.append(("realpath", os.fspath(path)))
                return realpath(target + full[len(key) :], *args, **kwargs)
        return realpath(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", planted_lstat)
    monkeypatch.setattr(os, "stat", planted_stat)
    monkeypatch.setattr(os, "readlink", planted_readlink)
    monkeypatch.setattr(os.path, "realpath", planted_realpath)
    return followed


@pytest.mark.parametrize(
    "spelling",
    [
        # The root's spelling, then a '..' and the root's own name.
        ["alias", "repo", "..", "repo", "src"],
        # A spelling that holds a '..'.
        ["alias", "x", "..", "repo", "src"],
    ],
    ids=["spelling-dotdot-root-name", "spelling-holding-dotdot"],
)
def test_given_a_root_given_through_a_link_above_it_when_a_link_in_it_names_the_folder_by_a_text_with_a_dotdot_after_that_link_then_words_through_it_get_the_outside_refusal(
    spelled, reading, monkeypatch, spelling
):
    target = os.sep.join([str(spelled.top)] + spelling)
    _planted(monkeypatch, [spelled.real / "in", spelled.given / "in"], target)
    for command in THROUGH_IN:
        verdict, _ = _judged(monkeypatch, spelled.given, command)
        assert verdict == "outside", (target, command)


def test_given_a_root_given_through_a_link_above_it_when_a_link_in_it_names_the_folder_through_that_spelling_with_dot_names_after_it_then_words_through_it_run(
    spelled, reading, monkeypatch
):
    # '.' names in the rest after a spelling are read as usual.
    target = os.sep.join([str(spelled.top), "alias", "repo", ".", "src", "."])
    _planted(monkeypatch, [spelled.real / "in", spelled.given / "in"], target)
    for command in THROUGH_IN:
        assert _judged(monkeypatch, spelled.given, command)[0] == "runs", (target, command)


def test_given_a_root_given_through_a_link_above_it_when_a_link_in_it_names_the_folder_through_that_spelling_with_a_dotdot_name_after_it_that_stays_below_it_then_words_through_it_get_the_outside_refusal(
    spelled, reading, monkeypatch
):
    # A target whose rest after a spelling holds a '..' name is not read through the spelling, even
    # where the '..' stays below it: it is judged as before, and its walk meets top/alias, outside
    # the folder, after following the link.
    target = os.sep.join([str(spelled.top), "alias", "repo", "src", "..", "src"])
    _planted(monkeypatch, [spelled.real / "in", spelled.given / "in"], target)
    for command in THROUGH_IN:
        assert _judged(monkeypatch, spelled.given, command)[0] == "outside", (target, command)


def test_given_the_root_given_by_its_realpath_when_a_link_in_it_names_the_folder_through_a_linked_folder_above_it_then_words_through_it_get_the_outside_refusal(
    spelled, reading, monkeypatch
):
    # The root's spellings come from the root as the tool receives it alone: given as top/real/repo,
    # top/alias/repo is none of them, and the walk meets top/alias, outside the folder, after
    # following the link.
    _link(spelled.real / "in", spelled.given / "src", reading)
    for command in THROUGH_IN:
        assert _judged(monkeypatch, spelled.real, command)[0] == "outside", command


def test_given_a_root_given_with_a_dotdot_after_a_link_on_linux_and_macos_when_a_link_in_it_names_the_folder_its_text_normalises_to_then_words_through_it_are_refused_before_anything_looks_up_that_folder(
    tmp_path, monkeypatch
):
    # top/x/link leads to top/y, so the system opens top/x/link/../repo as top/repo, the root the
    # checks use. The text normalised, top/x/repo, is another folder: on Linux and macOS the root
    # as given is no spelling of the root, since there '..' applies after the links before it.
    top = tmp_path.resolve()
    (top / "repo" / "src").mkdir(parents=True)
    (top / "repo" / "src" / "a.txt").write_text("alpha\n", encoding="ascii")
    decoy = top / "x" / "repo"
    (decoy / "src").mkdir(parents=True)
    (decoy / "src" / "a.txt").write_text("decoy\n", encoding="ascii")
    (top / "y").mkdir()
    try:
        os.symlink(str(top / "y"), top / "x" / "link", target_is_directory=True)
    except OSError as error:
        if not WINDOWS:
            raise
        pytest.skip(f"no symbolic link can be made here ({error.__class__.__name__})")
    os.symlink(str(decoy / "src"), top / "repo" / "in", target_is_directory=True)
    given = os.sep.join([str(top), "x", "link", "..", "repo"])
    monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    if WINDOWS:
        # Windows applies '..' on the text, so there the root as given names top/x/repo. Its
        # resolve() alone is answered as Linux and macOS answer it; every other call is made, so
        # only a command without a bare word (which is looked up from the root as given) is
        # judged here.
        resolved = agent_tools._resolved

        def posix_resolved(path: Path) -> Path:
            return top / "repo" if os.fspath(path) == given else resolved(path)

        monkeypatch.setattr(agent_tools, "_resolved", posix_resolved)
    else:
        assert Path(given).resolve() == top / "repo"
    calls: list[tuple[str, str]] = []

    def recorded(name, original):
        def call(path, *args, **kwargs):
            calls.append((name, os.fspath(path)))
            return original(path, *args, **kwargs)

        return call

    assert _judged(monkeypatch, Path(given), "cat src/a.txt")[0] == "runs"
    with monkeypatch.context() as patched:
        for name in ("lstat", "stat", "readlink"):
            patched.setattr(os, name, recorded(name, getattr(os, name)))
        for name in ("realpath", "exists", "lexists", "isdir", "isfile"):
            patched.setattr(os.path, name, recorded(name, getattr(os.path, name)))
        for command in THROUGH_IN[:1] if WINDOWS else THROUGH_IN:
            assert _judged(monkeypatch, Path(given), command)[0] == "outside", command

    def opened(path: str) -> str:
        """The place the system opens for a recorded path. Linux and macOS apply the '..' of the
        root as given after following top/x/link, so there a path spelled through the root as
        given (the root's own resolve(), a bare word looked up from it) is top/repo and never the
        decoy its text normalises to; Windows applies it on the text, as _under reads a path."""
        if not WINDOWS and (path == given or path.startswith(given + os.sep)):
            return str(top / "repo") + path[len(given) :]
        return path

    looked = [(name, path) for name, path in calls if _under(opened(path), decoy)]
    # Reading the link itself follows nothing; any call on a name below it does.
    link = _key(top / "repo" / "in")
    followed = [
        (name, path)
        for name, path in calls
        if _under(opened(path), top / "repo" / "in")
        and not (name in ("lstat", "lexists", "readlink") and _key(opened(path)) == link)
    ]
    assert looked == [] and followed == [], (looked, followed)


def test_given_the_root_as_text_when_its_spellings_are_taken_then_on_linux_and_macos_one_with_a_dot_or_dotdot_segment_is_dropped_and_on_windows_its_normal_text_is_kept(
    monkeypatch,
):
    real = "/t/repo" if os.sep == "/" else "C:\\t\\repo"
    monkeypatch.setattr(agent_tools, "_root_of", lambda root: real)
    if os.sep == "/":
        assert agent_tools._root_spellings("/t/x/link/../repo", False) == [real]
        assert agent_tools._root_spellings("/t/./repo", False) == [real]
        assert agent_tools._root_spellings("/t/alias/repo", False) == ["/t/alias/repo", real]
    assert agent_tools._root_spellings("C:\\t\\x\\link\\..\\repo", True) == [
        "C:\\t\\x\\repo",
        real,
    ]
