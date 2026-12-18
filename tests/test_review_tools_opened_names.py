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
def test_given_a_long_cluster_of_mapped_characters_on_windows_when_validated_then_the_command_gets_the_outside_refusal_at_the_bound_and_runs_with_it_lifted(
    opened, monkeypatch
):
    # Every tail of the cluster is a word of its own in the names an MSYS2 program opens.
    command = "grep -n '-e" + "?" * 7000 + "' src/a.txt"
    assert len(command) <= agent_tools._MAX_BASH_COMMAND
    assert _judged(monkeypatch, opened.repo, command)[0] == "outside"
    verdict, used = _judged(monkeypatch, opened.repo, command, lifted=True)
    assert verdict == "runs" and used > agent_tools._PATH_LOOKUP_LIMIT, used
