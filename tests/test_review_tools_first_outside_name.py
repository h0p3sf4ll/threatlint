"""Feature: on Windows the command line Bash tool's checks walk a word that leaves the folder on its
own text no further than its first name outside the folder.

A word that leaves the folder on its own text ('src\\..\\..\\out\\X\\zz', '\\Program Files\\Foo')
was walked by the share walk (_windows_link_reaches_share) from its drive's root, each name looked
up and counted against the command's budget, and its existence was asked of the whole path; so the
count, and near the bound the verdict, told whether X, beyond the folder, was missing, a file, a
folder or a link, and how long a link's target was (security4's three shapes). Now such a word is
walked on its text to its first name outside the folder (the first that is neither the root, nor a
folder above it on its own path, nor inside it), each step counted, and no further. One without '/'
is a path when that name exists, which one lstat (following no link) asks; a path is refused on its
text with the outside sentence. The rows make their folders in the test's own temporary folder
(junctions, and a symbolic link where one can be made) and start no program: only _validate_bash
runs.
"""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
pytestmark = pytest.mark.skipif(
    not WINDOWS, reason="the system reads a word's '..' on its text only on Windows"
)


def _junction(at: Path, target: Path) -> None:
    import _winapi

    _winapi.CreateJunction(str(target), str(at))


def _judged(monkeypatch, root: Path, command: str, lifted: bool = False) -> tuple[str, float]:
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
            agent_tools._validate_bash(str(root), command)
            verdict = "runs"
        except ValueError as error:
            verdict = "outside" if str(error) == agent_tools._OUTSIDE else str(error)
    return verdict, round(budgets[-1].used, 6)


@pytest.fixture
def aliased(tmp_path) -> SimpleNamespace:
    """top/real/repo, the folder, with src/a.txt, and top/alias, a junction to top/real."""
    top = tmp_path.resolve()
    real = top / "real" / "repo"
    (real / "src").mkdir(parents=True)
    (real / "src" / "a.txt").write_text("alpha\n", encoding="ascii")
    _junction(top / "alias", top / "real")
    return SimpleNamespace(top=top, real=real, given=top / "alias" / "repo")


def test_given_the_root_given_through_a_junction_above_it_when_a_word_names_a_file_in_it_through_the_roots_realpath_then_it_runs(
    aliased, monkeypatch
):
    # The word leaves the root as given on its text and comes back through the root's realpath, a
    # spelling of the root: the walk meets no name outside the folder.
    for command in [
        "cat '..\\..\\real\\repo\\src\\a.txt'",
        "cat ../../real/repo/src/a.txt",
        "grep alpha '..\\..\\real\\repo\\src\\a.txt'",
    ]:
        assert _judged(monkeypatch, aliased.given, command)[0] == "runs", command


# The first names outside the folder, each of three letters, so every word through them has one
# length: a folder, a file, a junction (to top/elsewhere), and one that does not exist.
FIRSTS = ["out", "ofl", "ojn", "gon"]
# The names beyond the folder out: missing, a folder, a file, two junctions whose targets differ by
# 40 characters, and a symbolic link where one can be made.
BEYOND = ["mis", "dir", "fil", "lnk", "lnq", "sln"]


@pytest.fixture
def beyond(tmp_path) -> SimpleNamespace:
    """top/repo, the folder, with src/a.txt; next to it top/out (a folder holding dir, fil, lnk,
    lnq and sln), top/ofl (a file), top/ojn (a junction to top/elsewhere, which holds the same
    names), and no top/gon."""
    top = tmp_path.resolve()
    repo = top / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.txt").write_text("alpha\n", encoding="ascii")
    elsewhere = top / "elsewhere"
    longer = top / ("elsewhere" + "q" * 40)
    for folder in (top / "out", elsewhere, longer):
        (folder / "dir").mkdir(parents=True)
        (folder / "fil").write_text("secret\n", encoding="ascii")
    _junction(top / "out" / "lnk", elsewhere)
    _junction(top / "out" / "lnq", longer)
    try:
        os.symlink(str(elsewhere), top / "out" / "sln", target_is_directory=True)
    except OSError:
        pass
    (top / "ofl").write_text("secret\n", encoding="ascii")
    _junction(top / "ojn", elsewhere)
    return SimpleNamespace(top=top, repo=repo, out=top / "out", elsewhere=[elsewhere, longer])


def _probe(first: str, name: str) -> str:
    return f"'src\\..\\..\\{first}\\{name}\\zz'"


def _seen(monkeypatch, repo: Path, padding: str) -> dict:
    """For each first name and each name beyond it, the verdict with the bound lifted, the verdict
    with it, and the count with it lifted, of cat with padding and then the word through them."""
    seen = {}
    for first in FIRSTS:
        for name in BEYOND:
            command = f"cat {padding} {_probe(first, name)}".replace("  ", " ")
            verdict, used = _judged(monkeypatch, repo, command, lifted=True)
            bounded, _ = _judged(monkeypatch, repo, command)
            seen[first, name] = (verdict, bounded, used)
    return seen


def _assert_alike(seen: dict) -> None:
    # Whatever lies beyond the first name outside, and whatever that name is if it exists, the
    # verdict and the count are the same; only its existence may change them.
    existing = {seen[first, name] for first in FIRSTS[:3] for name in BEYOND}
    missing = {seen["gon", name] for name in BEYOND}
    assert len(existing) == 1 and len(missing) == 1, seen
    assert next(iter(existing))[:2] == ("outside", "outside"), seen


def test_given_a_word_that_leaves_the_folder_on_its_text_when_what_lies_beyond_its_first_name_outside_differs_then_its_verdict_and_its_count_are_the_same(
    beyond, monkeypatch
):
    seen = _seen(monkeypatch, beyond.repo, "")
    _assert_alike(seen)
    assert seen["gon", "mis"][:2] == ("runs", "runs"), seen


def test_given_padding_that_brings_the_count_to_the_bound_when_what_lies_beyond_a_words_first_name_outside_differs_then_its_verdict_and_its_count_are_the_same(
    beyond, monkeypatch
):
    # security4's shapes: one-name words inside the folder (q1cli3, q1cli4) and words that leave
    # it on their text through a missing name (q1cli2), as many as bring the count of the word
    # through top/out/mis to just below the bound.
    inside = " ".join(f"t{index:03d}" for index in range(400))

    def padding(count: int) -> str:
        return inside + "".join(f" '..\\gon\\p{index:03d}'" for index in range(count))

    one, _ = _judged(monkeypatch, beyond.repo, f"cat {padding(10)} {_probe('out', 'mis')}")
    assert one == "outside"
    low = _judged(monkeypatch, beyond.repo, f"cat {padding(10)} {_probe('out', 'mis')}", True)[1]
    high = _judged(monkeypatch, beyond.repo, f"cat {padding(20)} {_probe('out', 'mis')}", True)[1]
    count = 10 + int((agent_tools._PATH_LOOKUP_LIMIT - low) / ((high - low) / 10))
    near = padding(count)
    assert (
        agent_tools._PATH_LOOKUP_LIMIT - (high - low) / 5
        < _judged(monkeypatch, beyond.repo, f"cat {near} {_probe('out', 'mis')}", True)[1]
    )
    _assert_alike(_seen(monkeypatch, beyond.repo, near))


def _key(path) -> str:
    text = os.fspath(path)
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if text.startswith("\\\\?\\"):
        text = text[4:]
    return os.path.normcase(os.path.abspath(text))


THROUGH_TEXT = [
    "cat 'src\\..\\..\\out\\lnk\\zz'",
    "cat 'src\\..\\..\\out\\dir\\zz'",
    "cat 'src\\..\\..\\out\\mis\\zz'",
    "cat 'src\\..\\..\\out\\*'",
    "cat '..\\out\\lnk'",
    "cat ../out/lnk/zz",
    "grep -rn x -- '..\\out\\fil'",
    "head -n 1 src/a.txt '..\\out\\fil'",
    "git log -- '..\\out\\lnk'",
    "cat '..\\ojn\\fil'",
]


def test_given_a_word_that_leaves_the_folder_on_its_text_when_validated_then_no_check_looks_beyond_its_first_name_outside_and_that_name_is_asked_with_one_lstat_at_most(
    beyond, monkeypatch
):
    for command in THROUGH_TEXT:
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
                agent_tools._validate_bash(str(beyond.repo), command)
                verdict = "runs"
            except ValueError as error:
                verdict = "outside" if str(error) == agent_tools._OUTSIDE else str(error)
        firsts = {_key(beyond.top / first) for first in FIRSTS}
        at_first = [(name, path) for name, path in calls if _key(path) in firsts]
        past_first = [
            (name, path)
            for name, path in calls
            if any(_key(path).startswith(first + os.sep) for first in firsts)
            or any(_key(path).startswith(_key(folder)) for folder in beyond.elsewhere)
        ]
        assert verdict == "outside", command
        assert past_first == [], (command, past_first)
        assert [name for name, _ in at_first] in ([], ["lstat"]), (command, at_first)


def test_given_a_root_given_by_its_realpath_when_a_word_leaves_it_on_its_text_and_comes_back_through_a_junction_above_it_then_it_gets_the_outside_refusal(
    aliased, monkeypatch
):
    # fix 5's class G: top/alias is no name of the root given as top/real/repo, and the word meets
    # it, outside the folder, on its own text.
    for command in [
        "cat '..\\..\\alias\\repo\\src\\a.txt'",
        "cat ../../alias/repo/src/a.txt",
        "grep alpha '..\\..\\alias\\repo\\src\\a.txt'",
    ]:
        assert _judged(monkeypatch, aliased.real, command)[0] == "outside", command


@pytest.mark.parametrize(
    ("command", "first", "verdict", "tried"),
    [
        # A pattern whose first name after a leading backslash names an existing top folder of the
        # root's drive is a path, outside the folder.
        ("grep '\\Program Files\\Foo' src/a.txt", "Program Files", "outside", []),
        # Patterns whose first name names nothing there are no path, as before.
        ("grep '\\bfoo\\b' src/a.txt", "bfoo", "runs", []),
        # One that is that name alone is also asked under the names an MSYS2 program tries for a
        # last name that is not there (cat '..\\Fo' opens ..\\Fo.exe).
        ("grep '\\d+' src/a.txt", "d+", "runs", [".exe", ".lnk"]),
        ("cut -d '\\0' src/a.txt", "0", "runs", [".exe", ".lnk"]),
    ],
)
def test_given_a_pattern_with_a_leading_backslash_when_validated_then_only_its_first_name_on_the_roots_drive_is_asked_and_decides_whether_it_is_a_path(
    beyond, monkeypatch, command, first, verdict, tried
):
    # Every call about a path outside the test's own folder is kept and answered on the text,
    # never made: the drive's top folder "Program Files" exists, and nothing else does.
    drive = os.path.splitdrive(str(beyond.top))[0]
    existing = _key(f"{drive}\\Program Files")
    asked: list[tuple[str, str]] = []

    def answered(name, original, missing):
        def call(path, *args, **kwargs):
            if _key(path).startswith(_key(beyond.top)):
                return original(path, *args, **kwargs)
            asked.append((name, _key(path)))
            if _key(path) == existing:
                return original(beyond.top, *args, **kwargs)
            return missing(path)

        return call

    def not_found(path):
        raise FileNotFoundError(2, "answered on text", os.fspath(path))

    for name in ("lstat", "stat"):
        monkeypatch.setattr(os, name, answered(name, getattr(os, name), not_found))
    for name in ("exists", "lexists", "isdir", "isfile"):
        monkeypatch.setattr(os.path, name, answered(name, getattr(os.path, name), lambda p: False))
    assert _judged(monkeypatch, beyond.repo, command)[0] == verdict
    names = [first + ending for ending in ["", *tried]]
    assert sorted(asked) == sorted(("lstat", _key(f"{drive}\\{name}")) for name in names), asked


@pytest.mark.parametrize(
    "command", ["cat 'src\\..\\..\\out\\*'", "grep secret 'src\\..\\..\\out\\*'"]
)
def test_given_a_wildcard_beyond_a_folder_next_to_the_root_when_validated_then_it_gets_the_outside_refusal(
    beyond, monkeypatch, command
):
    # CR-203's probes: Path.exists of a name with a wildcard answers False on Windows, so the
    # word ran as no path; now its first name outside, top/out, exists, so it is one.
    assert _judged(monkeypatch, beyond.repo, command)[0] == "outside"
