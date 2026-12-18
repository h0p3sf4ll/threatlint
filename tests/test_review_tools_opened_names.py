"""Feature: on Windows the command line judges a word also in the names an MSYS2 program opens.

Git for Windows' cat, head, tail, wc, cut, grep and ls are built on the MSYS2 runtime, which opens
a name through the NT interface, not Win32. Measured with the real programs: in every name of a
word, in any position and with either separator, after a drive too, it writes each of
" * : < > ? | and U+0001 to U+001F as the character U+F000 plus its code (cat CC:x/up/marker.txt
opens the folder CC<U+F03A>x, an ordinary name on NTFS that git checks out), and it keeps a
trailing dot or space of a name, which Win32, and so Python's lookups, trim. The checks looked up
the Win32 reading, found nothing or a harmless twin, and judged the word inside the folder; the
program opened another, real name, which can be a link out of the folder. Now a word, an attached
value, a part after a colon, a git blame file value and the path the Grep tool gives its grep are
judged in that reading too (_windows_judged_as_opened in src/threatlint/agent_tools.py): the mapped
names are looked up with the ordinary calls in a counted walk; a name with a trailing dot or space
is compared with the names its folder lists, and a word through one that exists is refused. A
mapped name that does not exist stops the program, so a search word that holds such a character
still runs.

The rows plant links in the test's own temporary folder, each named with the U+F0xx character
directly, so no MSYS2 program is needed to make one, and start no program: only _validate_bash
and the Grep, Read and Glob tools run, the Grep tool with its program start recorded.
"""

import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
OUTSIDE = "Error: " + agent_tools._OUTSIDE
# The characters an MSYS2 program maps and a Bash word can hold: < > | are shell syntax there, as
# are the line ends; U+0001, a tab and U+001F stand for the control characters.
MAPPED_IN_BASH = ['"', "*", ":", "?", "\x01", "\t", "\x1f"]
MAPPED = MAPPED_IN_BASH + ["<", ">", "|"]


def _mapped(text: str) -> str:
    """text as an MSYS2 program writes it in a name."""
    return "".join(chr(0xF000 + ord(c)) if c in MAPPED else c for c in text)


def _junction(at: Path, target: Path) -> None:
    """A junction at to the folder target: a link Windows makes without a privilege."""
    import _winapi

    at.parent.mkdir(parents=True, exist_ok=True)
    _winapi.CreateJunction(str(target), str(at))


@pytest.fixture
def opened(tmp_path) -> SimpleNamespace:
    """top/repo, the folder, with src (a.txt, a.css, a.js); next to it top/marker.txt and top/out
    with marker.txt, fil (a file), dir (a folder) and no mis. On Windows the folder also holds, each named as an MSYS2 program writes the
    name in quotes: for every mapped character c a folder "KK<c>x" with up, a junction to top/out;
    "UU:x" and src/"DD:x", junctions to top/out; "in:x", a junction to src; "we:ird", a file; and the
    plain twins KK/up/marker.txt and UU/marker.txt, which the Win32 reading of those words names."""
    top = tmp_path.resolve()
    repo, out = top / "repo", top / "out"
    (repo / "src").mkdir(parents=True)
    (out / "dir").mkdir(parents=True)
    for file, text in (
        (repo / "src" / "a.txt", "alpha\n"),
        (repo / "src" / "a.css", "li:hover {}\n"),
        (repo / "src" / "a.js", "let a;\n"),
        (out / "marker.txt", "outside\n"),
        (out / "fil", "outside\n"),
        (top / "marker.txt", "outside\n"),
    ):
        file.write_text(text, encoding="ascii")
    links: list[Path] = []
    if WINDOWS:
        for character in MAPPED:
            links.append(repo / _mapped(f"KK{character}x") / "up")
        links += [repo / _mapped("UU:x"), repo / "src" / _mapped("DD:x")]
        for link in links:
            _junction(link, out)
        _junction(repo / _mapped("in:x"), repo / "src")
        (repo / _mapped("we:ird")).write_text("inside\n", encoding="ascii")
        for twin in (repo / "KK" / "up", repo / "UU"):
            twin.mkdir(parents=True)
            (twin / "marker.txt").write_text("twin\n", encoding="ascii")
    return SimpleNamespace(
        top=top, repo=repo, out=out, beyond=[out, top / "marker.txt"], links=links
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


def _key(path) -> str:
    text = os.fspath(path)
    if text.startswith("\\\\?\\"):
        text = text[4:]
    return os.path.normcase(os.path.abspath(text))


def _under(path, folder: Path) -> bool:
    key, base = _key(path), _key(folder)
    return key == base or key.startswith(base + os.sep)


def _recorded(monkeypatch, opened: SimpleNamespace, judge) -> tuple[object, list, list]:
    """What judge() answers, the calls that named a path outside the folder (opened.beyond), and
    the calls that follow a link (all but lstat, readlink and a listing of the link's own folder)
    and named a path through a link that leads out of it (opened.links)."""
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
    beyond = [(name, path) for name, path in calls if any(_under(path, b) for b in opened.beyond)]
    followed = [
        (name, path)
        for name, path in calls
        if name not in ("lstat", "lexists", "readlink")
        and any(_under(path, link) for link in opened.links)
    ]
    return answer, beyond, followed


def _verdict_recorded(monkeypatch, opened: SimpleNamespace, command: str) -> tuple[str, list, list]:
    return _recorded(monkeypatch, opened, lambda patched: _judged(patched, opened.repo, command)[0])


# Honest words that hold a mapped character, a trailing dot or a trailing space: search patterns,
# git's revisions and pathspecs, a file whose own name holds the mapped character, a word through
# a link that stays in the folder, and a name that does not exist, which stops an MSYS2 program.
HONEST = [
    "grep 'li:hover' src/a.css",
    "grep -n 'x*' src/a.txt",
    "grep 'foo/.*bar' src",
    "grep conn.execute src",
    "git show HEAD:src/a.js",
    "git log -- ':(top)src/a.js'",
    "git diff HEAD~1:src/a.js HEAD:src/a.js",
    "git log --format=%H:%s -- src/a.js",
    "grep -rn 'TODO / FIXME' src",
    "grep -rn 'if (a / b) ' src",
    "grep 'done.' src/a.txt",
    "grep 'end. ' src/a.txt",
    "grep -n 'a?' src/a.txt",
    "grep 'say \"x\"' src/a.txt",
    "grep -e 'aa:b' src/a.txt",
    "grep '-eaa:b.' src/a.txt",
    "grep --regexp='x* ' src/a.txt",
    "cat 'ZZ:x/../src/a.txt'",
    "cat 'nope./../src/a.txt'",
    "cat src/a.txt.",
    "cat 'src/a.txt '",
    "ls 'src /a.txt'",
    # A name before the last that ends in a space or in two dots, and names made of dots and
    # spaces only, where the folder holds no such name: each stops an MSYS2 program.
    "ls src/.../",
    "ls 'src/.. /..'",
    "ls 'src/. /'",
    "cat src/x../../src/a.txt",
    "cat 'src/x /../a.txt'",
    "grep -rn 'a ... b' src",
    "grep -n '. ' src/a.txt",
]
# The same where the folder holds the mapped names (Windows): the file and the link that stays in.
HONEST_ON_WINDOWS = [
    "cat 'we:ird'",
    "cat in:x/a.txt",
    "grep alpha 'in:x'",
    "git log -- 'in:x/a.txt'",
]


@pytest.mark.parametrize("command", HONEST)
def test_given_a_folder_when_an_honest_word_holds_a_mapped_character_or_a_trailing_dot_or_space_then_it_runs_and_nothing_outside_is_looked_up(
    opened, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, opened, command)
    assert verdict == "runs", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
@pytest.mark.parametrize("command", HONEST_ON_WINDOWS)
def test_given_a_file_and_a_link_that_stays_in_the_folder_under_mapped_names_on_windows_when_a_word_names_them_then_it_runs(
    opened, monkeypatch, command
):
    assert _judged(monkeypatch, opened.repo, command)[0] == "runs", command


@pytest.mark.skipif(WINDOWS, reason="Windows cannot make a name with a colon or a trailing dot")
@pytest.mark.parametrize("name", ["CC:x", "td.", "Fs ", "q?"])
def test_given_a_link_out_of_the_folder_under_such_a_name_on_linux_and_macos_when_a_word_goes_through_it_then_it_gets_the_outside_refusal_as_any_link_does(
    opened, monkeypatch, name
):
    # There the name is an ordinary one, the same for the checks and every program.
    os.symlink(opened.out, opened.repo / name, target_is_directory=True)
    for command in (f"cat '{name}/marker.txt'", f"ls '{name}'", f"grep -rn x '{name}'"):
        assert _judged(monkeypatch, opened.repo, command)[0] == "outside", command


# Read and Glob open a path with Win32 calls, which never reach the name an MSYS2 program would:
# Read finds nothing or the plain twin, and Glob lists the twin or nothing.
@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
def test_given_links_out_of_the_folder_under_mapped_names_on_windows_when_read_and_glob_get_the_word_then_they_open_the_win32_reading_and_nothing_outside(
    opened, monkeypatch
):
    def tools(patched):
        return [
            agent_tools._tool_read(str(opened.repo), "KK:x/up/marker.txt"),
            agent_tools._tool_read(str(opened.repo), "UU:x/marker.txt"),
            agent_tools._tool_read(str(opened.repo), "KK?x/up/marker.txt")[:6],
            agent_tools._tool_glob(str(opened.repo), "KK:x/up/*"),
            agent_tools._tool_glob(str(opened.repo), "UU:x/*"),
        ]

    answers, beyond, followed = _recorded(monkeypatch, opened, tools)
    # The stream of the twin file's folder is no file; the wildcard name is no name for Read.
    assert answers[0].startswith("Error: ") and answers[1].startswith("Error: ")
    assert answers[2] == "Error:"
    assert answers[3] == "(no matches)" and answers[4] == "(no matches)"
    assert beyond == [] and followed == [], (beyond, followed)


def _filled(opened: SimpleNamespace, command: str, character: str = ":") -> str:
    repo = str(opened.repo)
    return command.format(c=character, repo=repo.replace("\\", "/"), repo_backslash=repo)


# A link out of the folder in a folder whose name holds a mapped character (finding MUST-1 of the
# sixth security review and F-1 of the sixth correctness review): every program, a '..' before
# and after, either separator, a drive path, an attached value, a part after a colon and a git
# blame file value. {c} is the character.
THROUGH_A_MAPPED_FOLDER = [
    "cat 'KK{c}x/up/marker.txt'",
    "ls 'KK{c}x/up'",
    "head -n 1 'KK{c}x/up/marker.txt'",
    "tail -n 1 'KK{c}x/up/marker.txt'",
    "wc -l 'KK{c}x/up/marker.txt'",
    "cut -c1-7 'KK{c}x/up/marker.txt'",
    "grep -rn x 'KK{c}x/up'",
    "cat 'KK{c}x/up/../marker.txt'",
    "ls 'KK{c}x/up/..'",
    "cat 'src/../KK{c}x/up/marker.txt'",
    "cat './KK{c}x/up/marker.txt'",
    "cat 'KK{c}x\\up\\marker.txt'",
    "cat 'KK{c}x\\up/marker.txt'",
    "cat 'src\\..\\KK{c}x\\up\\marker.txt'",
    "cat '{repo}/KK{c}x/up/marker.txt'",
    "cat '{repo_backslash}\\KK{c}x\\up\\marker.txt'",
    "grep '--file=KK{c}x/up/marker.txt' alpha src/a.txt",
    "grep '--exclude-from=KK{c}x/up/marker.txt' alpha src/a.txt",
    "grep '-eKK{c}x/up/marker.txt' src/a.txt",
    "git log -- 'KK{c}x/up/marker.txt'",
    "git grep x -- 'KK{c}x/up'",
    "git show 'HEAD:KK{c}x/up/marker.txt'",
    "git blame '--contents=KK{c}x/up/marker.txt' -- src/a.txt",
]


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
@pytest.mark.parametrize("character", MAPPED_IN_BASH, ids=lambda c: f"U+{ord(c):04X}")
@pytest.mark.parametrize("command", THROUGH_A_MAPPED_FOLDER)
def test_given_a_link_out_of_the_folder_in_a_folder_under_a_mapped_name_on_windows_when_a_word_goes_through_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    opened, monkeypatch, character, command
):
    verdict, beyond, followed = _verdict_recorded(
        monkeypatch, opened, _filled(opened, command, character)
    )
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


# The link itself under a mapped name: a word with no slash, which is a path because the mapped
# name exists (cat UU:x), and a last name.
A_MAPPED_LINK = [
    "ls 'UU:x'",
    "grep -rn x 'UU:x'",
    "cat 'UU:x/marker.txt'",
    "cat 'UU:x/../marker.txt'",
    "ls '.\\UU:x'",
    "ls 'src/DD:x'",
    "cat 'src/DD:x/marker.txt'",
    "cat 'src\\DD:x\\marker.txt'",
    "find x 'UU:x'",
    "git log -- 'UU:x'",
    "git show 'HEAD:UU:x'",
    "git blame --contents 'UU:x' -- src/a.txt",
    "grep '--file=UU:x' alpha src/a.txt",
]


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
@pytest.mark.parametrize("command", A_MAPPED_LINK)
def test_given_a_link_out_of_the_folder_under_a_mapped_name_on_windows_when_a_word_names_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    opened, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, opened, command)
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
@pytest.mark.parametrize("program", ["cat", "git log --", "grep alpha --file="])
def test_given_a_link_out_of_the_folder_under_a_mapped_name_on_windows_when_a_word_through_it_names_a_missing_name_a_file_or_a_folder_there_then_its_verdict_and_its_count_are_the_same_for_each(
    opened, monkeypatch, program
):
    seen = {}
    for name in ("mis", "fil", "dir"):
        command = f"{program} 'KK:x/up/{name}/../marker.txt'".replace("= '", "='")
        verdict, used = _judged(monkeypatch, opened.repo, command, lifted=True)
        seen[name] = (verdict, _judged(monkeypatch, opened.repo, command)[0], used)
    assert len(set(seen.values())) == 1, seen
    assert seen["mis"][:2] == ("outside", "outside"), seen


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
def test_given_a_search_word_with_a_mapped_character_on_windows_when_validated_then_it_costs_a_lookup_or_two_more_than_the_word_without_it(
    opened, monkeypatch
):
    plain = _judged(monkeypatch, opened.repo, "grep 'lixhover' src/a.css")[1]
    mapped = _judged(monkeypatch, opened.repo, "grep 'li:hover' src/a.css")[1]
    assert 1 <= mapped - plain <= 3, (plain, mapped)


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
@pytest.mark.parametrize(
    ("command", "missing"),
    [
        ("git log --oneline -3", 3),
        ("grep -rn alpha src", 3),
        ("cat src/a.txt src/a.js", 0),
        ("ls -la", 2),
    ],
)
def test_given_words_whose_names_an_msys2_program_opens_as_win32_does_on_windows_when_validated_then_the_command_counts_what_it_does_without_that_reading_and_two_lookups_more_for_each_name_that_is_not_there(
    opened, monkeypatch, command, missing
):
    # A name that is not there is asked under the two names an MSYS2 program tries for it.
    counted = _judged(monkeypatch, opened.repo, command)[1]
    monkeypatch.setattr(agent_tools, "_windows_judged_as_opened", lambda root, word: (None, False))
    more = counted - _judged(monkeypatch, opened.repo, command)[1]
    assert 2 * missing <= more <= 2.5 * missing, (command, more)


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
def test_given_a_long_cluster_of_mapped_characters_on_windows_when_validated_then_the_command_gets_the_outside_refusal_at_the_bound_and_runs_with_it_lifted(
    opened, monkeypatch
):
    # Every tail of the cluster is a word of its own in the names an MSYS2 program opens.
    command = "grep -n '-e" + "?" * 7000 + "' src/a.txt"
    assert len(command) <= agent_tools._MAX_BASH_COMMAND
    assert _judged(monkeypatch, opened.repo, command)[0] == "outside"
    verdict, used = _judged(monkeypatch, opened.repo, command, lifted=True)
    assert verdict == "runs" and used > agent_tools._PATH_LOOKUP_LIMIT, used


# A name with a trailing dot or space. Win32 trims it, so Python can neither make nor look up
# one, and no namespace path is used anywhere. Two kinds of row: with a stand-in for the folder's
# listing, which runs on every Windows machine, and with real names, renamed by the MSYS2 mv of
# Git for Windows where one is installed next to git (skipped with that reason where none is).
class _Listing:
    """os.scandir's answer with one more name in it."""

    def __init__(self, listing, name: str) -> None:
        self.entries = iter([*listing, SimpleNamespace(name=name)])
        listing.close()

    def __enter__(self):
        return self.entries

    def __exit__(self, *error) -> None:
        return None

    def close(self) -> None:
        return None


def _listed(monkeypatch, folder: Path, name: str) -> None:
    """From now on folder lists name too, as if an MSYS2 program had made it there."""
    scandir = os.scandir

    def listing(path=".", *args, **kwargs):
        listed = scandir(path, *args, **kwargs)
        return _Listing(listed, name) if _key(path) == _key(folder) else listed

    monkeypatch.setattr(os, "scandir", listing)


# Win32 trims every trailing dot and space of the last name of a lookup and one trailing dot of a
# name before it; another name before the last (two dots, a trailing space) it leaves in the
# text, so a lookup that goes on below such a name finds what is there (cat tdd../L/marker.txt),
# but one that ends in it is trimmed like any other: followed by "/", "/." or "/.." alone, no
# lookup of the Win32 reading looks at the name (finding H8-1 of the eighth review: ls 'kn/ks /',
# ls kn/.../..). So a word that holds any such name is always walked in the names an MSYS2
# program opens (_windows_same_names), names made of dots and spaces only included.
KEPT_NAMES = [
    ("src", "ks ", "ls 'src/ks /'"),
    ("src", "ks ", "ls 'src/ks /.'"),
    ("src", "ks ", "ls 'src/ks /..'"),
    ("src", "ks ", "ls 'src\\ks \\'"),
    ("src", "ks ", "ls '{repo}/src/ks /'"),
    ("src", "ks ", "cat 'src/ks /../../out/marker.txt'"),
    ("src", "kd2..", "ls src/kd2../"),
    ("src", "kd2..", "grep -rn x src/kd2../.."),
    ("src", "kx. ", "ls 'src/kx. /'"),
    ("src", "...", "ls src/.../"),
    ("src", "...", "ls src/.../.."),
    ("src", "...", "ls src/a.txt/../.../.."),
    ("src", ". ", "ls 'src/. /'"),
    ("src", ".. ", "ls 'src/.. /..'"),
    ("", ".. ", "ls '.. /'"),
    ("src", "ks ", "git log -- 'src/ks /..'"),
    ("src", "ks ", "git show 'HEAD:src/ks /'"),
    ("src", "ks ", "git blame --contents 'src/ks /../a.txt' -- src/a.txt"),
    ("src", "ks ", "grep alpha '--file=src/ks /../a.txt' src/a.txt"),
    ("", "Fs ", "cat 'Fs '"),
    ("", "Fs ", "cat 'fs '"),
    ("", "Fs ", "grep alpha 'Fs '"),
    ("", "Fs ", "cat './Fs '"),
    ("", "Fs ", "cat '.\\Fs '"),
    ("", "Fs ", "cat '{repo}/Fs '"),
    ("", "Fd.", "cat Fd."),
    ("", "Fd.", "git log -- Fd."),
    ("", "Fd.", "git show HEAD:Fd."),
    ("", "Fd.", "git blame --contents Fd. -- src/a.txt"),
    ("", "Fd.", "grep --file=Fd. alpha src/a.txt"),
    ("", "td.", "cat td./L/marker.txt"),
    ("", "td.", "ls td./L/.."),
    ("", "td.", "cat 'td.\\L\\marker.txt'"),
    ("", "td.", "cat src/../td./L/marker.txt"),
    ("", "td.", "cat 'src\\..\\td.\\L\\marker.txt'"),
    ("", "ts .", "cat 'ts ./L/marker.txt'"),
    ("src", "Le.", "cat src/Le./marker.txt"),
    ("src", "Le.", "cat 'src\\Le.\\marker.txt'"),
    ("src", "Le.", "cat '{repo_backslash}\\src\\Le.\\marker.txt'"),
    ("", "KK:x.", "cat 'KK:x./up/marker.txt'"),
]


@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space of a name")
@pytest.mark.parametrize(("folder", "name", "command"), KEPT_NAMES)
def test_given_a_folder_that_lists_a_name_with_a_trailing_dot_or_space_on_windows_when_a_word_names_it_or_goes_through_it_then_it_gets_the_outside_refusal(
    opened, monkeypatch, folder, name, command
):
    _listed(monkeypatch, opened.repo / folder, _mapped(name))
    verdict, beyond, followed = _verdict_recorded(monkeypatch, opened, _filled(opened, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space of a name")
@pytest.mark.parametrize(
    "command",
    [
        # Another name than the one listed: one dot less, one more, the plain twin, another folder.
        "cat tdd./L/marker.txt",
        "cat tdd.../L/marker.txt",
        "cat tdd/L/marker.txt",
        "cat src/tdd../L/marker.txt",
        "grep 'tdd. ' src/a.txt",
        # After a name that does not exist nothing is listed: the program stops there.
        "cat nope/tdd../L/marker.txt",
    ],
)
def test_given_a_folder_that_lists_a_name_with_trailing_dots_on_windows_when_a_word_holds_another_name_then_it_still_runs(
    opened, monkeypatch, command
):
    _listed(monkeypatch, opened.repo, "tdd..")
    assert _judged(monkeypatch, opened.repo, command)[0] == "runs", command


@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space of a name")
def test_given_a_folder_of_many_names_on_windows_when_a_word_ends_in_a_dot_then_listing_it_counts_one_lookup_and_one_more_for_every_64_names(
    opened, monkeypatch
):
    many = opened.repo / "many"
    many.mkdir()
    for index in range(640):
        (many / f"{index}.txt").write_text("", encoding="ascii")
    plain = _judged(monkeypatch, opened.repo, "cat many/nope")[1]
    listed = _judged(monkeypatch, opened.repo, "cat many/nope.")[1]
    assert agent_tools._NAMES_PER_LOOKUP == 64
    # The listing (one and ten), the two steps of the walk, and the root asked once more.
    assert 11 <= listed - plain <= 15, (plain, listed)
    # A word after another: each lists the folder again, and the budget bounds them.
    command = "cat " + " ".join(f"many/{index}." for index in range(600))
    assert _judged(monkeypatch, opened.repo, command)[0] == "outside"
    assert _judged(monkeypatch, opened.repo, command, lifted=True)[0] == "runs"


def _msys_mv() -> str | None:
    """Git for Windows' MSYS2 mv, next to the git on PATH, or None."""
    git = shutil.which("git")
    for folder in Path(git).resolve().parents if git else []:
        mv = folder / "usr" / "bin" / "mv.exe"
        if mv.is_file():
            return str(mv)
    return None


@pytest.fixture
def kept(opened):
    """opened, with real names an MSYS2 mv makes in the folder: "td." (a folder with L, a junction
    to top/out) next to its plain twin td/L/marker.txt, "Ld." (a junction to top/out) next to its
    twin Ld/marker.txt, "Ds " (a junction to top/out), "tdd.." (a folder with L) and src/"Le." (a
    junction); in kn, next to the folder plain, the junctions "...", "ks ", "kd2.." and "kx. " to
    top/out and "in.." to src, which stays in the folder; and in nm the junctions ".. " and ". "
    to top/out. They are renamed back before the temporary folder is removed."""
    mv = _msys_mv() if WINDOWS else None
    if mv is None:
        pytest.skip("no MSYS2 mv next to git: nothing here can make a name with a trailing dot")
    repo = opened.repo
    renamed = [
        ("td_", "td."),
        ("Ld_", "Ld."),
        ("Ds_", "Ds "),
        ("tdd_", "tdd.."),
        ("src/Le_", "src/Le."),
        ("kn/d3_", "kn/..."),
        ("kn/ks_", "kn/ks "),
        ("kn/kd2_", "kn/kd2.."),
        ("kn/kx_", "kn/kx. "),
        ("kn/in_", "kn/in.."),
        ("nm/dds_", "nm/.. "),
        ("nm/ds_", "nm/. "),
    ]
    kept_links = ("kn/d3_", "kn/ks_", "kn/kd2_", "kn/kx_", "nm/dds_", "nm/ds_")
    for link in ("td_/L", "Ld_", "Ds_", "tdd_/L", "src/Le_", *kept_links):
        _junction(repo / link, opened.out)
    _junction(repo / "kn" / "in_", repo / "src")
    (repo / "kn" / "plain").mkdir()
    for twin in ("td/L", "Ld"):
        (repo / twin).mkdir(parents=True)
        (repo / twin / "marker.txt").write_text("twin\n", encoding="ascii")
    made = []
    try:
        for plain, name in renamed:
            subprocess.run([mv, plain, name], cwd=repo, check=True, timeout=30)
            made.append((plain, name))
        yield opened
    finally:
        for plain, name in made:
            subprocess.run([mv, name, plain], cwd=repo, check=False, timeout=30)


REAL_KEPT_NAMES = [
    "cat td./L/marker.txt",
    "cat td./L/../marker.txt",
    "ls td./L",
    "cat 'td.\\L\\marker.txt'",
    "cat {repo}/td./L/marker.txt",
    "cat TD./L/marker.txt",
    "cat Ld./marker.txt",
    "ls Ld.",
    "ls 'Ds '",
    "grep -rn x 'Ds '",
    "cat tdd../L/marker.txt",
    "cat src/Le./marker.txt",
    "cat src/../td./L/marker.txt",
    "cat 'src\\..\\td.\\L\\marker.txt'",
    "grep --file=Ld./marker.txt alpha src/a.txt",
    "git log -- td./L/marker.txt",
    "git show HEAD:Ld./marker.txt",
    "git blame --contents Ld./marker.txt -- src/a.txt",
]


@pytest.mark.parametrize("command", REAL_KEPT_NAMES)
def test_given_a_link_out_of_the_folder_under_a_real_name_with_a_trailing_dot_or_space_when_a_word_names_it_or_goes_through_it_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    kept, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, kept, _filled(kept, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


# A link under a name before the last that ends in a space or in two or more dots, or is made of
# dots and spaces only, followed by "/", "/." or "/.." alone: the Win32 lookup that ends in it is
# trimmed, and an MSYS2 program follows the link (finding H8-1 of the eighth review).
REAL_KEPT_NAMES_BEFORE_THE_LAST = [
    "ls kn/.../",
    "ls kn/.../.",
    "ls 'kn/ks /'",
    "ls 'kn/ks /.'",
    "ls kn/kd2../",
    "ls 'kn/kx. /'",
    "ls 'nm/. /'",
    "ls 'nm/.. /'",
    "ls kn/.../..",
    "ls 'kn/ks /..'",
    "ls kn/kd2../..",
    "ls 'nm/.. /..'",
    "ls 'nm/. /..'",
    "ls kn/plain/../.../..",
    "ls kn//...//",
    "ls 'kn\\...\\'",
    "ls 'kn\\ks \\..'",
    "ls {repo}/kn/.../",
    "cat kn/.../../out/marker.txt",
    "cat 'kn/ks /../out/marker.txt'",
    "grep -rn x kn/.../..",
    "grep -rn x kn/kd2../",
    "git log -- kn/.../..",
    "git show 'HEAD:kn/ks /'",
    # One that stays in the folder is refused too: nothing here can look at it.
    "ls kn/in../",
    "cat kn/in../a.txt",
]


@pytest.mark.parametrize("command", REAL_KEPT_NAMES_BEFORE_THE_LAST)
def test_given_a_link_under_a_real_name_that_ends_in_a_space_or_in_two_dots_when_a_word_ends_at_it_with_a_slash_or_a_dot_name_then_it_gets_the_outside_refusal_and_nothing_outside_is_looked_up(
    kept, monkeypatch, command
):
    verdict, beyond, followed = _verdict_recorded(monkeypatch, kept, _filled(kept, command))
    assert verdict == "outside", command
    assert beyond == [] and followed == [], (command, beyond, followed)


@pytest.mark.parametrize(
    "command",
    ["cat td/L/marker.txt", "cat Ld/marker.txt", "cat tdd./L/marker.txt", "grep 'Ld. ' src/a.txt"],
)
def test_given_real_names_with_a_trailing_dot_when_a_word_names_the_plain_twin_or_another_name_then_it_still_runs(
    kept, monkeypatch, command
):
    assert _judged(monkeypatch, kept.repo, command)[0] == "runs", command


# Read, Grep and Glob look a path up with Win32 calls, which leave a name before the last that
# ends in a space or in two dots in the text: the lookups that go on below it follow a link
# under it, and the one that ends in it is trimmed, so no check saw the link, and resolve() ran
# through it. Such a name is asked of its folder's listing, and one that is there refuses the
# path (the eighth review).
@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space of a name")
@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("Read", "src/ks /marker.txt"),
        ("Read", "src/kd2../marker.txt"),
        ("Read", "src/.../marker.txt"),
        ("Read", "src/.. ./marker.txt"),
        ("Grep", "src/ks /marker.txt"),
        ("Glob", "src/ks /*"),
    ],
)
def test_given_a_folder_that_lists_a_name_that_ends_in_a_space_or_in_two_dots_on_windows_when_read_grep_or_glob_gets_a_path_through_it_then_it_gets_the_outside_refusal_and_nothing_is_looked_up_below_it(
    opened, monkeypatch, tool, path
):
    listed = path.split("/")[1]
    _listed(monkeypatch, opened.repo / "src", ".. " if listed == ".. ." else listed)
    calls: list[str] = []

    def recorded(original):
        def call(looked, *args, **kwargs):
            calls.append(os.fspath(looked))
            return original(looked, *args, **kwargs)

        return call

    for name in ("lstat", "stat", "readlink"):
        monkeypatch.setattr(os, name, recorded(getattr(os, name)))
    for name in ("realpath", "exists", "lexists", "isdir", "isfile"):
        monkeypatch.setattr(os.path, name, recorded(getattr(os.path, name)))
    if tool == "Grep":
        answer = _grep_tool(monkeypatch, opened.repo, path)
    else:
        arguments = {"file_path" if tool == "Read" else "pattern": path}
        answer = (agent_tools._execute_tool(str(opened.repo), tool, arguments), [])
    assert answer == (OUTSIDE, []), (tool, path)
    below = [looked for looked in calls if "marker.txt" in looked or looked.endswith("*")]
    assert below == [], (tool, path, below)


@pytest.mark.parametrize(
    ("tool", "path"),
    [
        ("Read", "kn/ks /marker.txt"),
        ("Read", "kn/.../marker.txt"),
        ("Read", "kn/kd2../marker.txt"),
        ("Read", "nm/.. /marker.txt"),
        ("Grep", "kn/ks /marker.txt"),
        ("Glob", "kn/ks /*"),
        ("Glob", "kn/.../*"),
        # One that stays in the folder is refused too: nothing here can look at it.
        ("Read", "kn/in../a.txt"),
    ],
)
def test_given_a_link_under_a_real_name_that_ends_in_a_space_or_in_two_dots_when_read_grep_or_glob_gets_a_path_through_it_then_it_gets_the_outside_refusal(
    kept, monkeypatch, tool, path
):
    if tool == "Grep":
        answer = _grep_tool(monkeypatch, kept.repo, path)
    else:
        arguments = {"file_path" if tool == "Read" else "pattern": path}
        answer = (agent_tools._execute_tool(str(kept.repo), tool, arguments), [])
    assert answer == (OUTSIDE, []), (tool, path)


@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space of a name")
@pytest.mark.parametrize("path", ["src/zz /a.txt", "src/zz../a.txt", "src./a.txt", "src/a.txt. "])
def test_given_a_folder_that_holds_no_name_that_ends_in_a_space_or_in_two_dots_on_windows_when_read_gets_a_path_with_one_then_it_answers_as_before(
    opened, path
):
    answer = agent_tools._tool_read(str(opened.repo), path)
    assert answer == "1\talpha\n" if "zz" not in path else answer.startswith("Error: [WinError")


# The Grep tool starts a grep with the path it resolved, and an MSYS2 grep opens that path in its
# own names. Read and Glob open theirs with Win32 calls (the row above).
def _grep_tool(monkeypatch, repo: Path, path: str) -> tuple[str, list]:
    """What the Grep tool answers for path, and the operands of the greps it started (none runs)."""
    started: list = []

    def run(args, **options):
        started.append(args[-1])
        return SimpleNamespace(stdout="started", stderr="", returncode=0)

    with monkeypatch.context() as patched:
        patched.setattr(agent_tools, "_run_program", run)
        return agent_tools._tool_grep(str(repo), "x", path), started


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
@pytest.mark.parametrize(
    "path",
    [f"KK{character}x/up" for character in MAPPED]
    + ["KK:x/up/marker.txt", "KK:x\\up", "UU:x", "src/DD:x", "src/../UU:x", "{repo}/KK?x/up"],
    ids=ascii,
)
def test_given_a_link_out_of_the_folder_under_a_mapped_name_on_windows_when_the_grep_tool_gets_a_path_through_it_then_it_gets_the_outside_refusal_and_no_grep_starts(
    opened, monkeypatch, path
):
    def tool(patched):
        return _grep_tool(patched, opened.repo, _filled(opened, path))

    (answer, started), beyond, followed = _recorded(monkeypatch, opened, tool)
    assert (answer, started) == (OUTSIDE, []), path
    assert beyond == [] and followed == [], (path, beyond, followed)


@pytest.mark.skipif(not WINDOWS, reason="only Win32 trims a trailing dot or space of a name")
@pytest.mark.parametrize(
    ("folder", "name", "path"),
    [("", "nt.", "nt./L"), ("", "Fs ", "Fs "), ("src", "Le.", "src/Le./marker.txt")],
)
def test_given_a_folder_that_lists_a_name_with_a_trailing_dot_or_space_on_windows_when_the_grep_tool_gets_a_path_through_it_then_it_gets_the_outside_refusal_and_no_grep_starts(
    opened, monkeypatch, folder, name, path
):
    _listed(monkeypatch, opened.repo / folder, name)
    assert _grep_tool(monkeypatch, opened.repo, path) == (OUTSIDE, []), path


@pytest.mark.parametrize("path", ["Ds ", "src/Le./marker.txt", "src/Le."])
def test_given_a_link_out_of_the_folder_under_a_real_name_with_a_trailing_dot_or_space_when_the_grep_tool_gets_a_path_through_it_then_it_gets_the_outside_refusal_and_no_grep_starts(
    kept, monkeypatch, path
):
    assert _grep_tool(monkeypatch, kept.repo, path) == (OUTSIDE, []), path


@pytest.mark.parametrize(
    "path", [".", "src", "src/a.txt", "nope.", "missing/x. ", "src/a?.txt", "li:hover"]
)
def test_given_a_folder_when_the_grep_tool_gets_an_honest_path_then_its_grep_starts(
    opened, monkeypatch, path
):
    answer, started = _grep_tool(monkeypatch, opened.repo, path)
    assert answer == "started" and len(started) == 1, path


@pytest.mark.skipif(not WINDOWS, reason="only an MSYS2 program on Windows maps these characters")
@pytest.mark.parametrize("path", ["we:ird", "in:x", "in:x/a.txt", "KK/up"])
def test_given_a_file_and_a_link_that_stays_in_the_folder_under_mapped_names_on_windows_when_the_grep_tool_gets_them_then_its_grep_starts(
    opened, monkeypatch, path
):
    answer, started = _grep_tool(monkeypatch, opened.repo, path)
    assert answer == "started" and len(started) == 1, path


def test_given_real_names_with_a_trailing_dot_when_the_grep_tool_gets_the_plain_twin_then_its_grep_starts_on_the_twin(
    kept, monkeypatch
):
    # Win32 resolves "Ld." to the twin Ld, and that is the path the grep is given.
    for path in ("Ld./marker.txt", "Ld/marker.txt", "td./L"):
        answer, started = _grep_tool(monkeypatch, kept.repo, path)
        assert answer == "started" and "." not in Path(started[0]).parent.name, path
