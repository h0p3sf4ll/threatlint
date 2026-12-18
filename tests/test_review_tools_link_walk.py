"""Feature: the command line Bash tool's path checks and links in the folder.

resolve() and exists() follow a link to its target, so every name of the target is a name looked
up. The path checks of one command count each against the command's budget (_PATH_LOOKUP_LIMIT in
src/threatlint/agent_tools.py) before the call that follows it: on Linux and macOS the counted walk
(_follow_links), on Windows the share walk (_windows_link_reaches_share). A walk that follows more
links than its limit (40 on Linux and macOS, 32 on Windows) refuses the command. The rows plant
links in the test's own temporary folder (a junction on Windows, where a symbolic link needs a
privilege), start no program (only _validate_bash runs), and judge the work of the file-system
calls the checks make from what they planted, never from the budget's own count. On Windows the
POSIX reading is forced too (agent_tools._WINDOWS False), with symbolic links, and skipped where
none can be made.
"""

import os
from pathlib import Path

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
# The bound, as docs/development.md gives it.
LIMIT = 4096
READINGS = ["native", "posix"] if WINDOWS else ["native"]


@pytest.fixture
def repo(tmp_path) -> Path:
    """A folder with src/a.txt, as resolve() writes it."""
    folder = tmp_path.resolve() / "repo"
    (folder / "src").mkdir(parents=True)
    (folder / "src" / "a.txt").write_text("a\n", encoding="ascii")
    return folder


@pytest.fixture(params=READINGS)
def reading(request, monkeypatch) -> str:
    """The system's own reading, and on Windows also the POSIX one forced."""
    if request.param == "posix":
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    return request.param


def _plant(repo: Path, target: str, at: str, reading: str) -> None:
    """The link repo/at to repo/target: a junction on Windows in its own reading (no privilege
    needed), otherwise a symbolic link that names the target relative to the folder, so the walk
    follows exactly the target's own names. Only on Windows, where a symbolic link needs a
    privilege, is a row skipped when none can be made."""
    if WINDOWS and reading == "native":
        import _winapi

        _winapi.CreateJunction(str(repo / target), str(repo / at))
        return
    try:
        os.symlink(target, repo / at, target_is_directory=True)
    except OSError as error:
        if not WINDOWS:
            raise
        pytest.skip(f"no symbolic link can be made here ({error.__class__.__name__})")


def _names(path) -> int:
    """The names of a path, its root's excepted."""
    return len([name for name in os.path.abspath(path).split(os.sep) if name])


def _judged(monkeypatch, root: Path, command: str, link: str = "", walked: int = 0) -> tuple:
    """The verdict on command (runs, or outside for the outside refusal) and the work of the
    file-system calls its checks make, in names looked up, as the test computes it from what it
    planted: one for each os.lstat and os.readlink; for each os.stat one, and for a path through
    the link `link` the `walked` names of its target, which the system follows; for each
    os.path.realpath (resolve()) whose own calls are not seen (ntpath asks the system) every name
    of its path and, through the link, the `walked` names of the target."""
    work = 0

    def through(path) -> bool:
        full = os.path.abspath(path)
        return bool(link) and (full == link or full.startswith(link + os.sep))

    def recorded(original, cost):
        def call(path, *args, **kwargs):
            nonlocal work
            work += cost(path)
            return original(path, *args, **kwargs)

        return call

    seen_inside = os.path.__name__ == "posixpath"
    with monkeypatch.context() as patched:
        patched.setattr(os, "lstat", recorded(os.lstat, lambda path: 1))
        patched.setattr(os, "readlink", recorded(os.readlink, lambda path: 1))
        patched.setattr(os, "stat", recorded(os.stat, lambda path: 1 + walked * through(path)))
        patched.setattr(
            os.path,
            "realpath",
            recorded(
                os.path.realpath,
                lambda path: 0 if seen_inside else _names(path) + walked * through(path),
            ),
        )
        try:
            agent_tools._validate_bash(str(root), command)
            verdict = "runs"
        except ValueError as error:
            verdict = "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return verdict, work


def _words_through(at: str, count: int) -> str:
    """count words that each name a different file through the link at."""
    return " ".join(f"{at}/x{index}" for index in range(count))


def test_given_a_link_in_the_folder_to_a_folder_200_names_deep_as_deep_as_windows_allows_there_when_one_word_through_it_and_then_60_are_validated_then_the_first_runs_and_the_second_gets_the_outside_refusal_and_its_checks_look_up_at_most_twice_the_bound(
    repo, reading, monkeypatch
):
    depth = (259 - len(str(repo / "deep"))) // 2 if WINDOWS else 200
    deep = repo / "deep"
    deep.mkdir()
    for _ in range(depth):
        deep = deep / "a"
        deep.mkdir()
    _plant(repo, os.path.join("deep", *["a"] * depth), "lnk", reading)
    through = {"link": str(repo / "lnk"), "walked": depth + 1}
    verdict, _ = _judged(monkeypatch, repo, f"cat {_words_through('lnk', 1)}", **through)
    assert verdict == "runs"
    # Off Windows 60 words name 60 times the names the target holds through the link: more than
    # twice the bound. On Windows the share walk counts them.
    assert WINDOWS or 60 * (depth + 1) > 2 * LIMIT
    verdict, work = _judged(monkeypatch, repo, f"cat {_words_through('lnk', 60)}", **through)
    assert verdict == "outside"
    assert work <= 2 * LIMIT + _names(repo), work


def test_given_a_link_in_the_folder_whose_target_climbs_200_times_when_30_words_through_it_are_validated_in_the_posix_reading_then_the_outside_refusal_answers_and_its_checks_look_up_at_most_twice_the_bound(
    repo, reading, monkeypatch
):
    if WINDOWS and reading == "native":
        pytest.skip("Windows applies a '..' in a link's target on its text, as the share walk does")
    (repo / "a").mkdir()
    # 1,001 characters: macOS takes a link's target of at most 1,023.
    _plant(repo, os.sep.join(["a", ".."] * 200 + ["a"]), "clb", reading)
    # realpath on Linux and macOS, and the system there, follow the target's 201 folders.
    through = {"link": str(repo / "clb"), "walked": 201}
    verdict, _ = _judged(monkeypatch, repo, f"cat {_words_through('clb', 1)}", **through)
    assert verdict == "runs"
    verdict, work = _judged(monkeypatch, repo, f"cat {_words_through('clb', 30)}", **through)
    assert verdict == "outside"
    assert work <= 2 * LIMIT + _names(repo), work


def test_given_a_chain_of_41_links_in_the_folder_or_two_links_to_each_other_when_a_word_through_it_is_validated_then_the_outside_refusal_answers_before_the_bound_past_the_limit_of_40_links_on_linux_and_macos_and_of_32_on_windows(
    repo, reading, monkeypatch
):
    # Each link is made once its target exists, so a junction can be made too.
    _plant(repo, "src", "c40", reading)
    for index in range(39, -1, -1):
        _plant(repo, f"c{index + 1}", f"c{index}", reading)
    (repo / "lb").mkdir()
    _plant(repo, "lb", "la", reading)
    (repo / "lb").rmdir()
    _plant(repo, "la", "lb", reading)
    for command in ("cat c0/a.txt", "cat la/a.txt"):
        verdict, work = _judged(monkeypatch, repo, command)
        assert verdict == "outside", command
        assert work < LIMIT / 4, (command, work)


def test_given_a_link_in_the_folder_to_a_folder_in_it_when_a_word_through_it_is_validated_then_it_runs_as_before(
    repo, reading, monkeypatch
):
    _plant(repo, "src", "docs", reading)
    verdict, work = _judged(monkeypatch, repo, "cat docs/a.txt", link=str(repo / "docs"), walked=1)
    assert verdict == "runs"
    assert work < LIMIT / 4, work
