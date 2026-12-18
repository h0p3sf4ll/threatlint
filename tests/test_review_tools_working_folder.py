"""Feature: the command line Bash tool's checks and the folder threatlint runs in, when that
folder names the root through a link above it.

threatlint run hands the review tools the real path of a folder that holds a .git entry
(cli._review_root), so the root as the tool receives it never is the folder as the user named it.
A link in the folder can name the folder by an absolute target spelled through that name: npm and
pnpm make such junctions on Windows when the user works in a folder opened through a junction, and
on Linux and macOS a link made through /var or /tmp does the same. So the folder the command line
runs in is one of the root's spellings (rule 2) when it names the root itself: on Windows the
process's own working folder, which Windows keeps as it was set, and on Linux and macOS the
shell's PWD, as os.getcwd() gives the physical path there. It comes from the process alone, never
from a word.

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
    """Whether the reading takes the working folder from PWD (Linux and macOS, and their reading
    forced on Windows) and not from the process (Windows)."""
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
# folder from PWD, from the process, or for both.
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
    # On Windows PWD is not read: the process is elsewhere, whatever PWD says.
    ("process-elsewhere-pwd-names-the-root", ("top",), ("top", "alias", "repo"), "process"),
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
        pytest.skip("Windows takes the working folder from the process, not from PWD")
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


def test_given_the_shells_pwd_when_the_working_folder_is_taken_on_linux_and_macos_then_only_an_absolute_one_without_dot_names_counts_and_on_windows_the_process_tells(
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
        assert agent_tools._working_folder(False) is None, pwd
        if WINDOWS:
            assert _key(agent_tools._working_folder(True)) == _key(here), pwd
    _stand(monkeypatch, Path(here), os.sep.join([here, "alias", "repo"]))
    assert agent_tools._working_folder(False) == os.sep.join([here, "alias", "repo"])
