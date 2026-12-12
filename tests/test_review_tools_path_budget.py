"""Feature: the budget of the command line Bash tool's path checks.

The path checks of one command (_validate_bash and what it calls: the Windows words and share walk,
_check_bash_argument's existence check, the git colon parts and resolve()) count their file-system
lookups, and the text they read, against a budget of the command's own (_PATH_LOOKUP_LIMIT in
src/threatlint/agent_tools.py). A command that would pass the bound is refused with the outside
refusal before the lookup that would pass it, and one that stays within it gets the verdict it had
before. No program starts: these scenarios ask the validator for its verdict only, in a scratch
folder in the test's own temporary folder. Each counts the validator's file-system calls; a call on
a share or device path is recorded and answered "missing" without being made, and after _CALL_CAP
calls every call is answered "missing" without being made, so a scenario stays quick on code that
has no budget. Natively on Windows the calls stay within the bound; on Linux and macOS, where each
counted walk comes before the call it counts for, within twice the bound and the root's names
(_most_calls). On Windows the POSIX reading is forced too (agent_tools._WINDOWS False), so this
machine runs the rows CI runs on Linux and macOS.
"""

from __future__ import annotations

import contextlib
import os
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

# The bound and the characters a lookup counts for, as docs/development.md gives them.
LIMIT = 4096
TEXT_PER_LOOKUP = 1024
_CALL_CAP = 4 * LIMIT
# The longest command the Bash tool takes is 8,000 characters (_MAX_BASH_COMMAND).
LONGEST = 7990
WINDOWS = os.name == "nt"
READINGS = ["native", "posix"] if WINDOWS else ["native"]


@pytest.fixture(params=READINGS)
def reading(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    """The system's own reading, and on Windows also the POSIX one forced (agent_tools._WINDOWS
    False), as tests/test_review_tools_link_walk.py forces it."""
    if request.param == "posix":
        monkeypatch.setattr(agent_tools, "_WINDOWS", False)
    return request.param


@pytest.fixture
def budgets(monkeypatch: pytest.MonkeyPatch) -> list:
    """Every budget _validate_bash makes from now on, kept to be read (none on code that has no
    budget)."""
    kept: list = []
    if hasattr(agent_tools, "_PathBudget"):

        class Kept(agent_tools._PathBudget):
            def __init__(self) -> None:
                super().__init__()
                kept.append(self)

        monkeypatch.setattr(agent_tools, "_PathBudget", Kept)
    return kept


@pytest.fixture
def folder(tmp_path: Path) -> SimpleNamespace:
    """A folder (repo) with the folders a, src and sub, and a chain xx/a/a/.../a as deep as fits
    under Windows' 260-character path limit, given as the command line gives it (resolved)."""
    repo = tmp_path / "repo"
    for name, file in (("a", "a.txt"), ("src", "a.txt"), ("sub", "s.txt")):
        (repo / name).mkdir(parents=True)
        (repo / name / file).write_text(f"{name}\n", encoding="utf-8")
    root = str(repo.resolve())
    depth = (259 - len(os.path.join(root, "xx"))) // 2
    Path(root, "xx", *["a"] * depth).mkdir(parents=True)
    return SimpleNamespace(root=root, depth=depth)


def _names(path) -> int:
    text = os.fspath(path)
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return len([name for name in re.split(r"[\\/]+", os.path.abspath(text)) if name])


def _most_calls(root: str, reading: str) -> int:
    """The most file-system calls this test may count for the checks of one command in root, as
    docs/development.md bounds them. Natively on Windows each lookup the budget counts is at most
    one call (the share walk counts every name a resolve() follows): the bound itself. On Linux and
    macOS, and in the POSIX reading forced on Windows, each counted walk (_follow_links) makes the
    lookups it counts, and the call it counts for (resolve(), exists()) makes at most as many again:
    twice the bound (at most 8,192 lookups), and the root's names, as
    tests/test_review_tools_link_walk.py allows. No further constant is needed: every call is a
    lookup a walk counted, or the resolve() or existence check it counted for, which looks up no
    more names than the walk counted and the one stat counted for Python 3.12 (measured in these
    rows: at most twice the counted lookups)."""
    if WINDOWS and reading == "native":
        return LIMIT
    return 2 * LIMIT + _names(root)


@contextlib.contextmanager
def _counted_file_system():
    """The validator's file-system calls, counted while the block runs: os.lstat, os.stat,
    os.readlink and the os.path existence checks one each, os.path.realpath (Path.resolve) one per
    name of its path, as the budget counts it; a call made inside another is not counted again. A
    call on a share or device path is recorded and answered "missing" without being made, as is
    every call after _CALL_CAP."""
    counted = {"calls": 0, "shares": [], "inside": 0}
    saved = []

    def wrap(holder, name, weight, missing):
        original = getattr(holder, name)
        saved.append((holder, name, original))

        def counter(path, *args, **kwargs):
            text = os.fspath(path)
            if isinstance(text, bytes):
                text = text.decode("utf-8", "replace")
            if re.match(r"[\\/]{2}", text):
                counted["shares"].append(text)
                return missing(path)
            if not counted["inside"]:
                counted["calls"] += weight(path)
            if counted["calls"] > _CALL_CAP:
                return missing(path)
            counted["inside"] += 1
            try:
                return original(path, *args, **kwargs)
            finally:
                counted["inside"] -= 1

        setattr(holder, name, counter)

    def raise_missing(path):
        raise FileNotFoundError(2, "not made", os.fspath(path))

    for name in ("lstat", "stat", "readlink"):
        wrap(os, name, lambda path: 1, raise_missing)
    for name in ("exists", "lexists", "isdir", "isfile"):
        wrap(os.path, name, lambda path: 1, lambda path: False)
    wrap(os.path, "realpath", _names, lambda path: os.path.abspath(path))
    try:
        yield counted
    finally:
        for holder, name, original in reversed(saved):
            setattr(holder, name, original)


def _judged(root: str, command: str, budgets: list) -> dict:
    """The verdict on command (runs, outside, or another refusal's text), the validator's
    file-system calls and seconds, and the budget's count, and whether it reached the bound."""
    budgets.clear()
    started = time.perf_counter()
    with _counted_file_system() as counted:
        try:
            agent_tools._validate_bash(root, command)
            verdict = "runs"
        except ValueError as error:
            verdict = "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    used = budgets[-1].used if budgets else 0.0
    return {
        "verdict": verdict,
        "calls": counted["calls"],
        "shares": counted["shares"],
        "seconds": time.perf_counter() - started,
        "used": used,
        "reached": used > LIMIT,
    }


def _climbs(name: str, n: int) -> str:
    """n folders name/../ then name, the folder the walk ends in."""
    return f"{name}/../" * n + name


def _colon_word(name: str, k: int) -> str:
    """k copies of one part after a revision, joined by colons, filling about 7,800 characters."""
    return "HEAD:" + ":".join([_climbs(name, int((7790 / k - len(name)) // (len(name) + 4)))] * k)


def _shapes(depth: int) -> list[tuple[str, str, str]]:
    """The commands the review measured as slow, with the verdict each got before: the folder a
    after 64, 16 and 1 colons, the src/../ form after 64, a short-option cluster that chains
    src/../ (cat's, and git log's after -n1), and the chain xx/a/.../a after 64 colons and after
    one."""
    chain = "/".join(["xx"] + ["a"] * depth)
    cluster = _climbs("src", 1110)
    return [
        ("a after 64 colons", f"git log {_colon_word('a', 64)}", "runs"),
        ("a after 16 colons", f"git log {_colon_word('a', 16)}", "runs"),
        ("a after 1 colon", f"git log {_colon_word('a', 1)}", "runs"),
        ("src/../ after 64 colons", f"git log {_colon_word('src', 64)}", "runs"),
        ("cat -n<src/../ chain>", f"cat -n{cluster}", "runs"),
        ("git log -n1<src/../ chain>", f"git log -n1{cluster}", "runs"),
        ("the chain after 64 colons", f"git log {'xx:' * 64}{chain}", "runs"),
        ("the chain after 1 colon", f"git log xx:{chain[3:]}", "runs"),
    ]


def _boundary(root: str, budgets: list) -> tuple[int, int, float]:
    """The number of operands q/q0001 ... of cat that is the most within the bound (low) and the
    least past it (high), found on budgets the search reads; each operand costs the same."""

    def used(k: int) -> float:
        budgets.clear()
        try:
            agent_tools._validate_bash(root, _operands_command(k))
        except ValueError as error:
            assert str(error) == agent_tools._OUTSIDE
            assert budgets and budgets[-1].used > LIMIT, f"refused at {k} below the bound"
        return budgets[-1].used if budgets else 0.0

    low, high = 1, (LONGEST - len("cat")) // len(" q/q0000")
    assert used(low) <= LIMIT
    assert used(high) > LIMIT, "the most operands reach the bound"
    while high - low > 1:
        middle = (low + high) // 2
        if used(middle) > LIMIT:
            high = middle
        else:
            low = middle
    return low, high, used(low)


def _operands_command(k: int) -> str:
    return "cat " + " ".join(f"q/q{index:04}" for index in range(k))


def test_given_the_tools_module_then_one_commands_path_checks_may_make_4096_lookups():
    assert agent_tools._PATH_LOOKUP_LIMIT == LIMIT
    assert agent_tools._TEXT_PER_LOOKUP == TEXT_PER_LOOKUP


def test_given_the_commands_the_review_measured_as_slow_when_bash_checks_each_then_its_checks_are_bounded_and_keep_their_verdict_unless_they_reach_the_bound(
    folder: SimpleNamespace, budgets: list, reading: str
):
    for name, command, before in _shapes(folder.depth):
        assert len(command) <= LONGEST, name
        seen = _judged(folder.root, command, budgets)
        assert seen["calls"] <= _most_calls(folder.root, reading), (name, seen["calls"])
        assert seen["shares"] == [], name
        assert seen["seconds"] < 15, (name, seen["seconds"])
        assert seen["verdict"] == ("outside" if seen["reached"] else before), name


def test_given_a_command_one_operand_short_of_the_bound_and_one_that_reaches_it_when_bash_checks_each_then_the_first_runs_and_the_second_is_refused(
    folder: SimpleNamespace, budgets: list, reading: str
):
    low, high, used = _boundary(folder.root, budgets)
    assert high == low + 1
    assert used > LIMIT * 0.99, f"{used} is not just under {LIMIT}"
    most = _most_calls(folder.root, reading)
    under = _judged(folder.root, _operands_command(low), budgets)
    assert under["verdict"] == "runs"
    assert not under["reached"] and under["calls"] <= most, under["calls"]
    over = _judged(folder.root, _operands_command(high), budgets)
    assert over["verdict"] == "outside"
    assert over["reached"] and over["calls"] <= most, over["calls"]


def test_given_a_command_just_under_the_bound_when_bash_checks_it_twice_and_in_two_threads_then_it_runs_each_time(
    folder: SimpleNamespace, budgets: list, reading: str
):
    low, _, _ = _boundary(folder.root, budgets)
    command = _operands_command(low)
    for _ in range(2):
        agent_tools._validate_bash(folder.root, command)
    errors: list[Exception] = []

    def check() -> None:
        try:
            agent_tools._validate_bash(folder.root, command)
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=check) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
