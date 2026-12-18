"""Feature: the command line's Bash tool and option spellings that get round its refusals.

The Windows find.exe's own wildcards, BSD find's leading option clusters, tail's follow forms and
wc --libxo. Each row asks for the reply the Bash tool gives: the exact refusal a model reads, or
"runs" when the validator lets the command through. No program starts (subprocess.run fails the
test), and every path a row names lies in the test's own temporary folder.
web/tests/review-tools-risky-spellings.test.cjs holds the Workbench's rows, file, rg and uniq
included, which the command line does not run.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from threatlint import agent_tools

WINDOWS = os.name == "nt"
RUNS = "runs"
OPTION = "Error: command not permitted " + chr(0x2014) + " unsafe inspection option"
OUTSIDE = "Error: Access outside the selected repository is denied"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """repo/src holds f.txt, a.js and a.txt; outside/secret.txt is the file no command may reach."""
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "f.txt").write_text("line\n", encoding="utf-8")
    (root / "src" / "a.js").write_text("const visible = 1;\n", encoding="utf-8")
    (root / "src" / "a.txt").write_text("visible text\n", encoding="utf-8")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "secret.txt").write_text("outside-secret\n", encoding="utf-8")
    monkeypatch.setattr(agent_tools.subprocess, "run", lambda *a, **k: pytest.fail("started"))
    return root


def _reply(root: Path, command: str) -> str:
    """The Bash tool's reply when the validator refuses the command, or RUNS when it passes."""
    try:
        agent_tools._validate_bash(str(root), command)
    except ValueError:
        return agent_tools._tool_bash(str(root), command)
    return RUNS


# ---------------------------------------------------------------------------------------------
# On Windows the find the command line starts is System32's find.exe, which opens every word after
# its search string as a file and expands * and ? in its last part itself, through links and
# junctions too, while the checks judge such a word as a name that does not exist: so on Windows no
# find word may hold one, as none may hold a double quote.

FIND_WILDCARDS = [
    "find secret 'src\\..\\..\\outside\\*'",
    "find secret '{outside}\\*'",
    "find . -name 'src\\..\\..\\outside\\*'",
    "find . -newer 'src\\..\\..\\outside\\*'",
    "find secret '..\\outside\\*'",
    "find secret '..\\outside\\secre?.txt'",
    "find secret '..\\*'",
    "find '..\\outside\\*'",
    "find secret 'jx\\*'",
    "find . -name '*.py'",
    "find src -name '*.js' -type f",
    "find . -name 'a?.txt'",
    'find . -name "*.py"',
]
FIND_WILDCARDS_THROUGH_FILE_LINKS = [
    "find secret 'links\\*'",
    "find secret 'links\\lnk.tx?'",
    "find secret-line '*'",
    "find secret-line 'z*'",
]


@pytest.fixture
def windows_links(repo):
    """repo/jx, a junction to the outside folder (no privilege needed); the kinds of link made."""
    if not WINDOWS:
        pytest.skip("find.exe and the Windows reading of a word exist only on Windows")
    import _winapi

    _winapi.CreateJunction(str(repo.parent / "outside"), str(repo / "jx"))
    made = {"junction"}
    secret = repo.parent / "outside" / "secret.txt"
    try:
        (repo / "links").mkdir()
        os.symlink(secret, repo / "links" / "lnk.txt")
        os.symlink(secret, repo / "zlink.txt")
        made.add("file")
    except OSError:
        pass
    return made


@pytest.mark.parametrize("command", FIND_WILDCARDS)
def test_given_a_find_word_with_a_wildcard_when_bash_runs_on_windows_then_it_is_refused_with_the_option_sentence(
    repo, windows_links, command
):
    assert _reply(repo, command.replace("{outside}", str(repo.parent / "outside"))) == OPTION


@pytest.mark.parametrize("command", FIND_WILDCARDS_THROUGH_FILE_LINKS)
def test_given_a_find_wildcard_over_links_to_an_outside_file_when_bash_runs_on_windows_then_it_is_refused_with_the_option_sentence(
    repo, windows_links, command
):
    if "file" not in windows_links:
        pytest.skip("a file link cannot be made here")
    assert _reply(repo, command) == OPTION


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        # Before any path check: the outside sentence until the wildcard rule.
        ("find secret '../outside/*'", OPTION),
        ("find src -type f", RUNS),
        ("find . -name a.txt", RUNS),
    ],
)
def test_given_a_find_command_when_bash_runs_on_windows_then_the_reply_is_as_recorded(
    repo, windows_links, command, reply
):
    assert _reply(repo, command) == reply


@pytest.mark.parametrize(
    "command", [*FIND_WILDCARDS, *FIND_WILDCARDS_THROUGH_FILE_LINKS, "find secret '../outside/*'"]
)
def test_given_a_find_word_with_a_wildcard_when_bash_runs_with_the_windows_reading_then_it_is_refused_before_any_check_or_start(
    repo, monkeypatch, command
):
    # Windows is stood in for: the refusal comes before any file-system call, so the row runs on
    # every system ({outside} is only text here), and the program start fails the test.
    monkeypatch.setattr(agent_tools, "_WINDOWS", True)
    monkeypatch.setattr(agent_tools, "_windows_reading", lambda *args: pytest.fail(command))
    written = command.replace("{outside}", "C:\\tl-fake\\outside")
    assert agent_tools._tool_bash(str(repo), written) == OPTION


@pytest.mark.skipif(WINDOWS, reason="the rows for Linux and macOS, where find is GNU or BSD find")
@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("find . -name '*.py'", RUNS),
        ("find src -name '*.js' -type f", RUNS),
        ("find . -name 'a?.txt'", RUNS),
        ("find secret-line '*'", RUNS),
        ("find secret '../outside/*'", OUTSIDE),
    ],
)
def test_given_a_find_word_with_a_wildcard_when_bash_runs_on_linux_or_macos_then_the_reply_is_as_recorded(
    repo, command, reply
):
    assert _reply(repo, command) == reply


# ---------------------------------------------------------------------------------------------
# BSD find (macOS) reads its leading options with getopt("EHLPXdf:sx"): an L in such a cluster
# follows every link as -L does, and -f takes the rest of the word as a start point. A leading word
# that matches ^-[EHLPXdsx]*[Lf] is refused with the option sentence, before any path check.


@pytest.mark.parametrize(
    "command",
    [
        "find -sL .",
        "find -xL src",
        "find -HL .",
        "find -dL .",
        "find -EL src",
        "find -XL .",
        "find -PL .",
        "find -sHL .",
        "find -s -xL .",
        "find -sf../outside",
        "find -Hf../outside",
        "find -f../outside",
        # GNU find reads -false and -fstype written without a start point as tests of ".".
        "find -false",
        "find -fstype nfs",
        "find -Ls .",
        "find -Lf../outside",
        # Before any path check: these got the outside sentence until the leading-cluster rule.
        "find -flags ../outside",
        "find -sL ../outside",
    ],
)
def test_given_a_leading_find_cluster_with_an_l_or_an_f_when_bash_runs_then_it_is_refused_with_the_option_sentence(
    repo, command
):
    assert _reply(repo, command) == OPTION


@pytest.mark.parametrize(
    "command",
    [
        # Clusters with no L or f, words after the first one that does not start with "-", and
        # words after "--" are not leading options.
        "find -s .",
        "find -x src",
        "find -H .",
        "find -P .",
        "find -E . -regex x",
        "find -d .",
        "find . -name L",
        "find src -name '-sL'",
        "find . -false",
        "find src -fstype nfs",
        "find -- -sL",
        "find -name x",
        "find -type f",
        "find -depth",
    ],
)
def test_given_a_find_command_without_a_leading_l_or_f_cluster_when_bash_runs_then_find_runs(
    repo, command
):
    assert _reply(repo, command) == RUNS


@pytest.mark.parametrize(
    "command", ["find -L .", "find -s -L .", "find -L ../outside", "find . -follow", "find -follow"]
)
def test_given_find_with_a_link_following_option_when_bash_runs_then_it_is_refused_with_the_option_sentence(
    repo, command
):
    assert _reply(repo, command) == OPTION


# ---------------------------------------------------------------------------------------------
# ls and find options that print what a link itself holds, its name, its own text and its own
# kind, ask the system for no link's target: they run.

LINKS_OWN = [
    "ls -l src",
    "ls -la",
    "ls -F src",
    "ls --classify src",
    "ls --file-type",
    "ls -1F",
    "ls -lp src",
    "ls -l --indicator-style=slash src",
    "ls -l --indicator-style=none src",
    "ls -l --color src",
    "ls -lh --time-style=long-iso src",
    "ls -lH src",
    "ls -g src",
    "ls -n src",
    "ls --numeric-uid-gid src",
    "ls -lR .",
    "ls -Ilog -F src",
    "ls -w80 -F src",
    "ls -lt src",
    "ls -lS --sort=size src",
    "ls -- -lF",
    # find with no word at all: the walk over its words has nothing to pair.
    "find",
    "find . -type l",
    "find . -lname x",
    "find src -newer src/a.txt",
    "find src -samefile src/a.txt",
    "find . -ls",
    "find . -printf %y:%p:%l",
    "find . -name xtype",
    "find src -perm -u+r",
    # The value of -I and of -w is no option, and "%%" is a percent sign.
    "ls -IlF src",
    "ls -wF -l src",
    "find . -printf %%Y",
    "find . -printf %y%%Y%l",
    # %A, %B, %C and %T take the next character as a time format: %TY is a year, and the
    # percent sign after a width is the directive itself (%5%), so the Y after it is a letter.
    "find . -printf '%TY %AY %CY'",
    "find . -printf %5%Y",
    # -printf as the last word has no format to read.
    "find . -printf",
]


@pytest.mark.parametrize("command", LINKS_OWN)
def test_given_an_ls_or_find_option_that_prints_what_a_link_itself_holds_when_bash_runs_then_it_runs(
    repo, command
):
    assert _reply(repo, command) == RUNS


# ls in its long format with an indicator of each name's kind, and GNU find's -xtype and %Y, look
# up what a link leads to and print its kind, or that it leads nowhere: for a link out of the
# folder that tells what lies outside it (finding H8-2 of the eighth review). Refused as -L is.
TARGETS_TOLD = [
    "ls -lF src",
    "ls -laF",
    "ls -Fl",
    "ls -l -F src",
    "ls -F src -l",
    "ls src -lF",
    "ls -gF",
    "ls -nF src",
    "ls -oF src",
    "ls -AlhF src",
    "ls -w80 -lF src",
    "ls -lI x -F src",
    "ls -l --classify",
    "ls -l --classify=always src",
    "ls --cl -l",
    "ls -l --file-type",
    "ls -l --file src",
    "ls -l --indicator-style=file-type",
    "ls -l --indicator-style=classify",
    "ls -l --ind=c src",
    "ls -l --indicator-style classify src",
    "ls --format=long -F",
    "ls --format long -F src",
    "ls --form=verb --classify",
    "ls --full-time -F",
    "ls --fu --file-type src",
    "ls --numeric-uid-gid -F src",
    "ls --num --classify src",
    "ls -F --numeric-uid-gid",
    "ls --numeric-uid-gid --file-type",
    "ls --nu --indicator-style=classify src",
    "find . -xtype l",
    "find src -xtype d -name x",
    "find . -printf %Y",
    "find . -printf '%p %Y'",
    "find . -type l -printf %-3Y",
    "find . -printf %%%Y",
    # The percent sign after %T (or %A, %B, %C) is that directive's time format, so the %Y
    # after it is read: "%T%%Y" printed [%N], [%f], [%d] for three links (GNU find 4.10).
    "find . -printf %T%%Y",
    "find . -printf '[%A%%Y]'",
    "find . -printf %TY%Y",
    "find . -printf %p -printf %Y",
    "find -xtype",
]


@pytest.mark.parametrize("command", TARGETS_TOLD)
def test_given_an_ls_or_find_form_that_prints_the_kind_of_what_a_link_leads_to_when_bash_runs_then_it_is_refused_with_the_option_sentence(
    repo, command
):
    assert _reply(repo, command) == OPTION


# More forms that look up what a link leads to (measured with GNU ls 8.32 and GNU find 4.10 of Git
# for Windows): ls --hyperlink prints a file:// address with the host's name and the resolved path of
# every name, for a link the place it leads to; ls --group-directories-first lists a link to a
# folder before the files; find -readable, -writable and -executable are true for a link only
# when what it leads to is there.
@pytest.mark.parametrize(
    "command",
    [
        "ls --hyperlink src",
        "ls --hyperlink=always",
        "ls --hyperlink=never src",
        "ls -l --hy src",
        "ls src --hyperlink",
        "ls --group-directories-first",
        "ls -l --group-directories-first src",
        "ls --group-dir src",
        "ls --g src",
        "find . -readable",
        "find . -type l -writable",
        "find src -executable -name x",
    ],
)
def test_given_an_ls_or_find_option_that_tells_where_a_link_leads_or_whether_its_target_is_there_when_bash_runs_then_it_is_refused_with_the_option_sentence(
    repo, command
):
    assert _reply(repo, command) == OPTION


# ---------------------------------------------------------------------------------------------
# tail -f, -F and --follow wait for the file to grow until the tool's time limit. Before "--", a
# word that starts with one "-" or with "+" and holds an f or F, and every abbreviation of
# --follow, are refused as -f is.


@pytest.mark.parametrize(
    "command",
    [
        "tail -F src/f.txt",
        "tail --follow src/f.txt",
        "tail src/f.txt --follow",
        "tail -2f src/f.txt",
        "tail +2f src/f.txt",
        "tail +f src/f.txt",
        "tail -cf src/f.txt",
        "tail -lf src/f.txt",
        "tail -bf src/f.txt",
        "tail -3F src/f.txt",
        "tail -q +2f src/f.txt",
        "tail -nf src/f.txt",
        "tail -fn 2 src/f.txt",
        "tail --f src/f.txt",
        "tail --fo src/f.txt",
        "tail --follow=name src/f.txt",
        "tail --fol=descriptor src/f.txt",
        "tail -n 2 -3f src/f.txt",
        "tail -r -3f src/f.txt",
        "tail -n 1 +3f src/f.txt",
    ],
)
def test_given_a_tail_follow_form_when_bash_runs_then_it_is_refused_with_the_option_sentence(
    repo, command
):
    assert _reply(repo, command) == OPTION


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("tail -n 5 src/f.txt", RUNS),
        ("tail -n +5 src/f.txt", RUNS),
        # After "--" every word is a file name.
        ("tail -- -F", RUNS),
        ("tail -- +2f", RUNS),
        ("tail src/f.txt", RUNS),
        ("tail -5 src/f.txt", RUNS),
        ("tail -q src/f.txt", RUNS),
        # The exact words -f and -c are refused in every program, after "--" too.
        ("tail -f src/f.txt", OPTION),
        ("tail -- -f", OPTION),
        ("tail -c +5 x", OPTION),
        ("tail -c +5 src/f.txt", OPTION),
    ],
)
def test_given_a_tail_command_without_a_follow_form_when_bash_runs_then_the_reply_is_as_recorded(
    repo, command, reply
):
    assert _reply(repo, command) == reply


# ---------------------------------------------------------------------------------------------
# Apple's wc hands its words to libxo, which takes --libxo from any word, after "--" too, and loads
# encoder plug-ins by name. A word that starts with --libxo is refused in every program.


@pytest.mark.parametrize(
    "command",
    [
        "wc --libxo=json src/a.js",
        "wc -- --libxo=json",
        "wc -l src/a.js --libxo json",
        "wc --libxo=encoder=../../x src/a.js",
        "wc --libxo:W src/a.js",
        "wc --libxo json src/a.js",
        "cat --libxo src/a.js",
        "grep --libxo x src",
    ],
)
def test_given_a_libxo_word_when_bash_runs_then_it_is_refused_with_the_option_sentence(
    repo, command
):
    assert _reply(repo, command) == OPTION


@pytest.mark.parametrize(
    ("command", "reply"), [("wc -l src/a.js", RUNS), ("wc --files0-from=src/list", OPTION)]
)
def test_given_a_wc_command_without_a_libxo_word_when_bash_runs_then_the_reply_is_as_recorded(
    repo, command, reply
):
    assert _reply(repo, command) == reply
