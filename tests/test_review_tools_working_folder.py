"""Feature: the command line Bash tool's checks and the folder threatlint runs in, when that
folder names the root through a link above it.

threatlint run hands the review tools the real path of a folder that holds a .git entry
(cli._review_root), so the root as the tool receives it never is the folder as the user named it.
A link in the folder can name the folder by an absolute target spelled through that name: npm and
pnpm make such junctions on Windows when the user works in a folder opened through a junction, and
on Linux and macOS a link made through /var or /tmp does the same. So the folder the command line
runs in is one of the root's spellings (rule 2) when it names the root itself: on Windows the
process's own working folder, which Windows keeps as it was set for a program started from
PowerShell or cmd.exe, and on every system the shell's PWD: os.getcwd() gives the physical path on
Linux and macOS, and on Windows too for a program started from Git Bash, whose MSYS2 runtime
resolves the folder and keeps the name in PWD. It comes from the process alone, never from a word.

The rows build their folders in the test's own temporary folder (a junction on Windows, a symbolic
link elsewhere, and in the POSIX reading forced on Windows where one can be made) and start no
program: only _validate_bash runs. monkeypatch puts the working folder and PWD back after each row,
also when it fails.
"""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_review_tools_edge_rule import _judged, _link, _planted

from threatlint import agent_tools, cli

WINDOWS = os.name == "nt"
READINGS = ["native", "posix"] if WINDOWS else ["native"]
THROUGH_IN = ["cat in/a.txt", "git show HEAD:in/a.txt", "grep alpha in/a.txt"]


@pytest.fixture(params=READINGS)
def reading(request, monkeypatch) -> str:
    """The system's own reading, and on Windows also the POSIX one forced."""
    if request.param == "posix":
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    return request.param


def _reads_pwd(reading: str) -> bool:
    """Whether the reading takes the working folder from PWD alone (Linux and macOS, and their
    reading forced on Windows) and not from the process first (Windows, which reads PWD too)."""
    return not (WINDOWS and reading == "native")


def _as_review_root_gives(folder: Path) -> str:
    """A repository's top level as cli._review_root spells it: its real path, with forward
    slashes on Windows."""
    real = os.path.realpath(folder)
    return real.replace(os.sep, "/") if WINDOWS else real


@pytest.fixture
def worked(tmp_path, reading) -> SimpleNamespace:
    """top/real/repo, the folder (a repository's top level: it holds a .git entry), with
    src/a.txt, and top/alias, a link to top/real, so the user can work in top/alias/repo;
    top/real/repox/src/a.txt (a folder whose name starts with the folder's), top/outside/dir/a.txt,
    and top/other, a link to top/outside. root is the folder as cli._review_root gives it."""
    top = tmp_path.resolve()
    real = top / "real" / "repo"
    (real / ".git").mkdir(parents=True)
    for folder in (real / "src", top / "real" / "repox" / "src", top / "outside" / "dir"):
        folder.mkdir(parents=True)
        (folder / "a.txt").write_text("alpha\n", encoding="ascii")
    _link(top / "alias", top / "real", reading)
    _link(top / "other", top / "outside", reading)
    return SimpleNamespace(
        top=top, real=real, alias=top / "alias" / "repo", root=_as_review_root_gives(real)
    )


def _stand(monkeypatch, folder: Path, pwd: str | None) -> None:
    """Make folder the process's working folder and pwd the shell's PWD (None: unset)."""
    monkeypatch.chdir(folder)
    if pwd is None:
        monkeypatch.delenv("PWD", raising=False)
    else:
        monkeypatch.setenv("PWD", pwd)


def _work_in(monkeypatch, folder: Path, reading: str) -> None:
    """Work in folder as a user does: the process is there, and where the reading takes the
    working folder from PWD, the shell says so; on Windows in its own reading PWD is unset, so the
    process's own folder alone tells."""
    _stand(monkeypatch, folder, str(folder) if _reads_pwd(reading) else None)


def _verdict(root: str, command: str) -> str:
    try:
        agent_tools._validate_bash(root, command)
    except ValueError as error:
        return "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return "runs"


def test_given_the_working_folder_names_the_root_through_a_link_above_it_when_a_link_in_it_names_its_src_folder_through_that_name_then_words_through_the_link_run(
    worked, reading, monkeypatch
):
    _link(worked.real / "in", worked.alias / "src", reading)
    _work_in(monkeypatch, worked.alias, reading)
    for command in THROUGH_IN:
        assert _verdict(worked.root, command) == "runs", command


def test_given_threatlint_runs_in_a_folder_opened_through_a_link_above_it_when_the_root_is_taken_from_the_review_root_itself_then_words_through_a_link_spelled_through_that_folder_run(
    worked, reading, monkeypatch
):
    _link(worked.real / "in", worked.alias / "src", reading)
    _work_in(monkeypatch, worked.alias, reading)
    root = cli._review_root()
    # The owner's decision of 2026-12-04 stays: the tools receive the real path.
    assert root == worked.root
    for command in THROUGH_IN:
        assert _verdict(root, command) == "runs", command


def test_given_the_working_folder_names_the_root_through_a_link_above_it_when_a_link_in_it_names_the_folder_through_that_name_with_dot_names_after_it_then_words_through_it_run(
    worked, reading, monkeypatch
):
    # '.' names in the rest after a spelling are read as usual.
    target = os.sep.join([str(worked.top), "alias", "repo", ".", "src", "."])
    _planted(monkeypatch, [worked.real / "in", worked.alias / "in"], target)
    _work_in(monkeypatch, worked.alias, reading)
    for command in THROUGH_IN:
        assert _verdict(worked.root, command) == "runs", (target, command)


# Where the process is and what PWD says, each from the names of the fixture (None: PWD unset),
# for the systems that read it, and whether the row is for the reading that takes the working
# folder from PWD alone, from the process first (Windows, where PWD is a second candidate), or for
# both.
NOT_THE_ROOT = [
    # The working folder elsewhere.
    ("elsewhere", ("top",), ("top",), "both"),
    # The working folder names another folder through the link.
    ("another-folder", ("top", "alias", "repox"), ("top", "alias", "repox"), "both"),
    # The process is in the folder through the link, but only PWD is read, and it names another.
    ("pwd-names-another-folder", ("top", "alias", "repo"), ("top", "alias", "repox"), "pwd"),
    ("pwd-names-the-folder-above", ("top", "alias", "repo"), ("top", "alias"), "pwd"),
    # A PWD with a '..' or a '.' name is no spelling: the system applies a '..' after the links
    # before it.
    ("pwd-dotdot", ("top", "alias", "repo"), ("top", "alias", "repo", "..", "repo"), "pwd"),
    ("pwd-dotdot-last", ("top", "alias", "repo"), ("top", "alias", "repo", "src", ".."), "pwd"),
    ("pwd-dot", ("top", "alias", "repo"), ("top", "alias", ".", "repo"), "pwd"),
    ("pwd-unset", ("top", "alias", "repo"), None, "pwd"),
    # On Windows the process is at the real path, as a program started from Git Bash is, and PWD
    # names another folder, holds a '.' or '..' name, or is unset.
    (
        "real-path-pwd-names-another-folder",
        ("top", "real", "repo"),
        ("top", "alias", "repox"),
        "process",
    ),
    ("real-path-pwd-names-the-folder-above", ("top", "real", "repo"), ("top", "alias"), "process"),
    (
        "real-path-pwd-dotdot",
        ("top", "real", "repo"),
        ("top", "alias", "repo", "..", "repo"),
        "process",
    ),
    ("real-path-pwd-dot", ("top", "real", "repo"), ("top", "alias", ".", "repo"), "process"),
    ("real-path-pwd-unset", ("top", "real", "repo"), None, "process"),
]


def _named(worked: SimpleNamespace, names: tuple[str, ...]) -> str:
    return os.sep.join([str(worked.top), *names[1:]])


@pytest.mark.parametrize(
    ("process", "pwd", "source"),
    [row[1:] for row in NOT_THE_ROOT],
    ids=[row[0] for row in NOT_THE_ROOT],
)
def test_given_a_working_folder_that_does_not_name_the_root_when_a_link_in_it_names_its_src_folder_through_a_link_above_it_then_words_through_the_link_get_the_outside_refusal(
    worked, reading, monkeypatch, process, pwd, source
):
    if source != "both" and (source == "pwd") != _reads_pwd(reading):
        pytest.skip("the row is for the other source of the working folder")
    _link(worked.real / "in", worked.alias / "src", reading)
    _stand(monkeypatch, Path(_named(worked, process)), None if pwd is None else _named(worked, pwd))
    for command in THROUGH_IN:
        assert _verdict(worked.root, command) == "outside", command


def test_given_a_relative_pwd_on_linux_and_macos_when_a_link_in_the_folder_names_its_src_folder_through_a_link_above_it_then_words_through_the_link_get_the_outside_refusal(
    worked, reading, monkeypatch
):
    if not _reads_pwd(reading):
        pytest.skip("on Windows the process is in the folder here, and tells")
    _link(worked.real / "in", worked.alias / "src", reading)
    for pwd in (".", "repo", ""):
        _stand(monkeypatch, worked.alias, pwd)
        for command in THROUGH_IN:
            assert _verdict(worked.root, command) == "outside", (pwd, command)


@pytest.mark.parametrize(
    "target",
    [
        # The working folder's name followed by more of a name, no separator.
        ("alias", "repox", "src"),
        # A target through a link to another folder.
        ("other", "dir"),
    ],
    ids=["spelling-then-more-of-a-name", "through-another-folder"],
)
def test_given_the_working_folder_names_the_root_through_a_link_above_it_when_a_link_in_it_names_a_lookalike_of_that_name_then_words_through_it_get_the_outside_refusal(
    worked, reading, monkeypatch, target
):
    _link(worked.real / "in", worked.top.joinpath(*target), reading)
    _work_in(monkeypatch, worked.alias, reading)
    for command in THROUGH_IN:
        assert _verdict(worked.root, command) == "outside", command


@pytest.mark.parametrize(
    "spelling",
    [
        # The working folder's name, then a '..' and the root's own name.
        ["alias", "repo", "..", "repo", "src"],
        # A name that holds a '..'.
        ["alias", "x", "..", "repo", "src"],
        # A '..' after the name that stays below it.
        ["alias", "repo", "src", "..", "src"],
    ],
    ids=["spelling-dotdot-root-name", "spelling-holding-dotdot", "dotdot-below-the-spelling"],
)
def test_given_the_working_folder_names_the_root_through_a_link_above_it_when_a_link_in_it_names_the_folder_by_a_text_with_a_dotdot_after_that_link_then_words_through_it_get_the_outside_refusal(
    worked, reading, monkeypatch, spelling
):
    target = os.sep.join([str(worked.top)] + spelling)
    _planted(monkeypatch, [worked.real / "in", worked.alias / "in"], target)
    _work_in(monkeypatch, worked.alias, reading)
    for command in THROUGH_IN:
        assert _verdict(worked.root, command) == "outside", (target, command)


def test_given_a_link_in_the_folder_that_names_its_src_folder_through_the_real_root_when_the_working_folder_names_the_root_or_not_then_the_words_run_with_the_same_count(
    worked, reading, monkeypatch
):
    # Finding out whether the working folder names the root stays out of the command's count.
    _link(worked.real / "in", worked.real / "src", reading)
    counts = []
    for folder in (worked.alias, worked.top):
        _work_in(monkeypatch, folder, reading)
        judged = [_judged(monkeypatch, Path(worked.root), command) for command in THROUGH_IN]
        assert [verdict for verdict, _ in judged] == ["runs"] * len(THROUGH_IN), folder
        counts.append([count for _, count in judged])
    assert counts[0] == counts[1]


def test_given_the_working_folder_names_the_root_through_a_link_above_it_when_a_word_names_a_file_in_the_folder_by_an_absolute_path_through_that_name_then_it_gets_the_outside_refusal(
    worked, reading, monkeypatch
):
    # Only a link's target is read through the working folder. The model is told the root as the
    # tools receive it, and a word spelled through it runs.
    _work_in(monkeypatch, worked.alias, reading)
    through, real = (
        str(folder / "src" / "a.txt").replace(os.sep, "/") for folder in (worked.alias, worked.real)
    )
    for program in ("cat", "head -n 1", "grep alpha"):
        assert _verdict(worked.root, f"{program} {through}") == "outside", program
        assert _verdict(worked.root, f"{program} {real}") == "runs", program


def _key(path) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(path)))


def _resolving(monkeypatch) -> list[str]:
    """Every path os.path.realpath is asked for from here on, as text."""
    asked: list[str] = []
    realpath = os.path.realpath

    def recorded(path, *args, **kwargs):
        asked.append(_key(path))
        return realpath(path, *args, **kwargs)

    monkeypatch.setattr(os.path, "realpath", recorded)
    return asked


def test_given_the_working_folder_names_the_root_through_a_link_above_it_when_one_command_has_many_words_through_a_link_spelled_through_it_then_the_working_folder_is_resolved_once(
    worked, reading, monkeypatch
):
    _link(worked.real / "in", worked.alias / "src", reading)
    _work_in(monkeypatch, worked.alias, reading)
    asked = _resolving(monkeypatch)
    assert _verdict(worked.root, "cat in/a.txt in/a.txt in/a.txt in/a.txt") == "runs"
    assert asked.count(_key(worked.alias)) == 1, asked


def test_given_a_working_folder_elsewhere_when_no_link_target_is_spelled_through_it_then_it_is_never_resolved(
    worked, reading, monkeypatch
):
    # The working folder is looked up only for a path spelled through its own text, so a command
    # looks up no name of a folder it has nothing to do with.
    _link(worked.real / "in", worked.alias / "src", reading)
    _link(worked.real / "own", worked.real / "src", reading)
    _work_in(monkeypatch, worked.top / "outside", reading)
    asked = _resolving(monkeypatch)
    assert _verdict(worked.root, "cat own/a.txt src/a.txt") == "runs"
    assert _verdict(worked.root, "cat in/a.txt") == "outside"
    assert _key(worked.top / "outside") not in asked, asked


def test_given_the_shells_pwd_when_the_working_folders_are_taken_then_only_an_absolute_one_without_dot_names_counts_and_on_windows_the_process_tells_first(
    monkeypatch, tmp_path
):
    here = str(tmp_path.resolve())
    monkeypatch.chdir(here)
    for pwd in (
        None,
        "",
        ".",
        "repo",
        os.sep.join([here, "x", "..", "repo"]),
        os.sep.join([here, ".", "repo"]),
        os.sep.join([here, "repo", ".."]),
    ):
        _stand(monkeypatch, Path(here), pwd)
        assert agent_tools._working_folders(False) == [], pwd
        if WINDOWS:
            assert [_key(folder) for folder in agent_tools._working_folders(True)] == [_key(here)]
    named = os.sep.join([here, "alias", "repo"])
    _stand(monkeypatch, Path(here), named)
    assert agent_tools._working_folders(False) == [named]
    if WINDOWS:
        assert agent_tools._working_folders(True) == [here, named]


# What Git Bash gives a program started in top/alias/repo on Windows, as measured: os.getcwd() is
# the real path, and PWD the name, a drive path written with '/'.
GIT_BASH_PWD = [
    ("forward-slashes", lambda name: name.replace("\\", "/")),
    ("backslashes", lambda name: name),
    ("another-letter-case", lambda name: name.replace("\\", "/").swapcase()),
    ("a-trailing-slash", lambda name: name.replace("\\", "/") + "/"),
]


@pytest.mark.skipif(not WINDOWS, reason="Windows alone takes PWD as a second candidate")
@pytest.mark.parametrize(
    "spelled", [row[1] for row in GIT_BASH_PWD], ids=[r[0] for r in GIT_BASH_PWD]
)
@pytest.mark.parametrize(
    "process", [("top", "real", "repo"), ("top",)], ids=["real-path", "elsewhere"]
)
def test_given_the_command_line_started_from_git_bash_on_windows_in_a_folder_opened_through_a_link_above_it_when_the_process_has_the_real_path_and_pwd_the_name_then_words_through_a_link_spelled_through_that_name_run(
    worked, reading, monkeypatch, spelled, process
):
    if reading != "native":
        pytest.skip("the row is for Windows in its own reading")
    _link(worked.real / "in", worked.alias / "src", reading)
    _stand(monkeypatch, Path(_named(worked, process)), spelled(str(worked.alias)))
    for command in THROUGH_IN:
        assert _verdict(worked.root, command) == "runs", command


@pytest.mark.skipif(not WINDOWS, reason="Windows alone takes PWD as a second candidate")
def test_given_threatlint_started_from_git_bash_on_windows_in_a_folder_opened_through_a_link_above_it_when_the_root_is_taken_from_the_review_root_itself_then_words_through_a_link_spelled_through_that_folder_run(
    worked, reading, monkeypatch
):
    if reading != "native":
        pytest.skip("the row is for Windows in its own reading")
    _link(worked.real / "in", worked.alias / "src", reading)
    _stand(monkeypatch, worked.real, str(worked.alias).replace("\\", "/"))
    root = cli._review_root()
    assert root == worked.root
    for command in THROUGH_IN:
        assert _verdict(root, command) == "runs", command


@pytest.mark.skipif(not WINDOWS, reason="Windows alone takes PWD as a second candidate")
def test_given_a_pwd_on_windows_that_is_no_drive_path_when_the_working_folders_are_taken_then_it_is_left_out_and_never_resolved(
    worked, reading, monkeypatch
):
    if reading != "native":
        pytest.skip("the row is for Windows in its own reading")
    _link(worked.real / "in", worked.alias / "src", reading)
    name = str(worked.alias)
    asked = _resolving(monkeypatch)
    for pwd in (
        # The MSYS2 form, a rooted path without a drive, a relative and a drive-relative one.
        "/" + name[0].lower() + name[2:].replace("\\", "/"),
        name[2:],
        "alias\\repo",
        name[:2] + "alias\\repo",
        # A share, a namespace path and a device: never given to a call that would open them.
        "//host.invalid/share/repo",
        "\\\\host.invalid\\share\\repo",
        "\\\\?\\" + name,
        name + "\\NUL",
    ):
        _stand(monkeypatch, worked.real, pwd)
        assert [_key(f) for f in agent_tools._working_folders(True)] == [_key(worked.real)], pwd
        for command in THROUGH_IN:
            assert _verdict(worked.root, command) == "outside", (pwd, command)
    assert not [path for path in asked if "host.invalid" in path or path.endswith("nul")], asked
