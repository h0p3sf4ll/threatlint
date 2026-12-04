"""Feature: the read-only inspection tools that model runners hand to the model.

Read, Bash, Grep and Glob stay inside the repository, run a narrow command policy with a scrubbed
environment, and cap their output. These scenarios characterise today's behaviour, including the
silent truncation, so a refactor cannot change it unnoticed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

_GIT_TABLE = json.loads(
    (Path(__file__).parent / "fixtures" / "git-env-table.json").read_text(encoding="utf-8")
)

OUTSIDE_SECRET = "outside-secret-value"
SHELL_REFUSAL = "Error: command not permitted — shell syntax is not allowed"
OPTION_REFUSAL = "Error: command not permitted — unsafe inspection option"
GIT_REFUSAL = "Error: command not permitted — Git mutation is disabled"
COMMAND_REFUSAL = "Error: command not permitted — use Read, Grep, or Glob for source inspection"
OUTSIDE_REFUSAL = "Error: Access outside the selected repository is denied"


def _as_started(argv: list[str]) -> list[str] | str:
    """What subprocess.run receives for argv: on Windows the tools pass one command line with every
    argument in double quotes (agent_tools._windows_command_line), elsewhere the list itself."""
    return agent_tools._windows_command_line(argv) if os.name == "nt" else argv


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("token = 'inside'\n", encoding="utf-8")
    (tmp_path / "outside.txt").write_text(OUTSIDE_SECRET, encoding="utf-8")
    return root


@pytest.fixture
def recorded_run(monkeypatch):
    """Replace subprocess.run for the tool module and record every call."""
    calls = []

    def configure(stdout="", stderr="", error=None):
        def run(argv, **options):
            calls.append((argv, options))
            if error is not None:
                raise error
            return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=0)

        monkeypatch.setattr(agent_tools.subprocess, "run", run)
        return calls

    return configure


@pytest.mark.parametrize("character", [";", "|", "&", "`", "$", ">", "<", "\n", "\r", "\0"])
def test_given_any_shell_metacharacter_when_bash_runs_then_it_is_refused_unexecuted(
    repo, recorded_run, character
):
    calls = recorded_run()
    result = agent_tools._tool_bash(str(repo), f"cat src/app.py {character} ls")
    assert result == SHELL_REFUSAL
    assert calls == []


@pytest.mark.parametrize(
    "subcommand",
    [
        "log",
        "show",
        "ls-files",
        "status",
        "diff",
        "blame",
        "rev-parse",
        "ls-tree",
        "describe",
        "shortlog",
        "grep",
        "rev-list",
    ],
)
def test_given_an_allowlisted_git_subcommand_when_validated_then_it_is_accepted(repo, subcommand):
    argv = agent_tools._validate_bash(str(repo), f"git {subcommand}")
    assert argv[0] == "git"
    assert argv[7] == subcommand


@pytest.mark.parametrize(
    "command",
    [
        "git",
        "git config core.pager less",
        "git checkout main",
        "git fetch origin",
        "git clone https://example.invalid/x.git",
        "git reset --hard",
        "git stash",
        "git -c core.pager=x log",
        "git apply patch.diff",
    ],
)
def test_given_a_git_command_outside_the_allowlist_when_bash_runs_then_mutation_is_refused(
    repo, recorded_run, command
):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), command) == GIT_REFUSAL
    assert calls == []


@pytest.mark.parametrize("command", ["python -c 1", "sh x", "node x", "awk 1 f", "sed -n 1p f"])
def test_given_a_command_outside_the_allowlist_when_bash_runs_then_tools_are_suggested(
    repo, recorded_run, command
):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), command) == COMMAND_REFUSAL
    assert calls == []


@pytest.mark.parametrize(
    "argument",
    [
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-delete",
        "-fprint",
        "-fprintf",
        "-fls",
        "--output=x",
        "--out=x",
        "--ext-diff",
        "--textconv",
        "--no-index",
        "--files-from=x",
        "-L",
        "-Lx",
        "--dereference",
        "--dereference-recursive",
        "--git-dir=x",
        "--work-tree=x",
        "-o",
        "-f",
        "-C",
        "-c",
    ],
)
def test_given_a_blocked_option_when_bash_runs_then_it_is_refused(repo, recorded_run, argument):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), f"find . {argument}") == OPTION_REFUSAL
    assert calls == []


def test_given_an_option_that_only_starts_like_a_blocked_one_when_validated_then_it_passes(repo):
    # -f is blocked only as an exact argument, so cut's "-f1" passes.
    argv = agent_tools._validate_bash(str(repo), "cut -d: -f1 src/app.py")
    assert argv == ["cut", "-d:", "-f1", "src/app.py"]


def test_given_grep_count_flag_when_bash_runs_then_the_exact_c_block_refuses_it(repo, recorded_run):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), "grep -c token src/app.py") == OPTION_REFUSAL
    assert calls == []


@pytest.mark.parametrize("subcommand", ["log", "show", "diff"])
def test_given_a_diffing_git_subcommand_when_validated_then_git_is_hardened_with_no_drivers(
    repo, subcommand
):
    argv = agent_tools._validate_bash(str(repo), f"git {subcommand} --stat")
    assert argv == [
        "git",
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.alternateRefsCommand=",
        subcommand,
        "--no-ext-diff",
        "--no-textconv",
        "--stat",
    ]


@pytest.mark.parametrize("subcommand", ["blame", "status", "grep", "ls-files"])
def test_given_another_git_subcommand_when_validated_then_only_the_global_hardening_is_added(
    repo, subcommand
):
    argv = agent_tools._validate_bash(str(repo), f"git {subcommand}")
    assert argv == [
        "git",
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.alternateRefsCommand=",
        subcommand,
    ]


@pytest.mark.parametrize("target", ["../outside.txt", "..", "src/../../outside.txt"])
def test_given_a_path_argument_outside_the_repository_when_bash_runs_then_it_is_denied(
    repo, recorded_run, target
):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), f"cat {target}") == OUTSIDE_REFUSAL
    assert calls == []


def test_given_an_absolute_path_outside_the_repository_when_bash_runs_then_it_is_denied(
    repo, recorded_run
):
    calls = recorded_run()
    outside = (repo.parent / "outside.txt").as_posix()
    assert agent_tools._tool_bash(str(repo), f"cat '{outside}'") == OUTSIDE_REFUSAL
    assert calls == []


def test_given_a_symlink_to_an_outside_file_when_bash_cats_it_then_it_is_denied(
    repo, recorded_run, symlink
):
    symlink(repo / "link.txt", repo.parent / "outside.txt")
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), "cat link.txt") == OUTSIDE_REFUSAL
    assert calls == []


def test_given_unbalanced_quotes_when_bash_runs_then_the_parse_error_is_returned(
    repo, recorded_run
):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), "grep 'unterminated") == "Error: No closing quotation"
    assert calls == []


@pytest.mark.parametrize("command", ["", "   "])
def test_given_an_empty_command_when_bash_runs_then_it_is_refused(repo, recorded_run, command):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), command) == "Error: command not permitted"
    assert calls == []


def test_given_provider_secrets_in_the_environment_when_bash_runs_then_the_child_env_is_allowlisted(
    repo, recorded_run, monkeypatch
):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "synthetic-anthropic")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-openai")
    monkeypatch.setenv("GIT_DIR", str(repo.parent))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(repo.parent / "gitconfig"))
    monkeypatch.setenv("LANG", "C.UTF-8")
    calls = recorded_run(stdout="ok")
    assert agent_tools._tool_bash(str(repo), "git status") == "ok"
    argv, options = calls[0]
    env = options["env"]
    # On Windows the allow-list env also keeps the program-search variable (kernel/program_search.py)
    # and the user's temporary folder.
    windows = {"NoDefaultCurrentDirectoryInExePath", "TEMP", "TMP"} if os.name == "nt" else set()
    allowed = {"PATH", "HOME", "LANG", "SYSTEMROOT", "WINDIR", "GIT_TERMINAL_PROMPT"}
    assert set(env) <= (
        allowed | windows | set(_table_environment()) | set(_NO_USER_CONFIGURATION) | {"GIT_DIR"}
    )
    # The folder holds no .git: the tool's own GIT_DIR=.git, never the parent's.
    assert env["GIT_DIR"] == ".git"
    assert env.get("NoDefaultCurrentDirectoryInExePath") == ("1" if windows else None)
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    # git reads no system or global configuration, whatever the parent's GIT_CONFIG_GLOBAL says.
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["LANG"] == "C.UTF-8"
    assert "synthetic-anthropic" not in env.values()
    assert options["cwd"] == str(repo)
    assert options["timeout"] == 30
    assert options["capture_output"] is True
    hardened = agent_tools._validate_bash(str(repo), "git status")
    assert hardened[:5] == [
        "git",
        "--no-pager",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
    ]
    assert argv == _as_started(hardened)


def test_given_a_grep_tool_call_when_it_runs_then_the_parent_environment_is_inherited(
    repo, recorded_run
):
    # Unlike Bash, Grep passes no env: the child inherits Threatlint's full environment.
    calls = recorded_run()
    agent_tools._tool_grep(str(repo), "token")
    assert "env" not in calls[0][1]
    assert calls[0][1]["timeout"] == 30
    assert calls[0][1]["cwd"] == str(repo)


def _environments_started(monkeypatch) -> list[dict[str, str]]:
    """The environment of every program the tools start from now on, through the _run_program
    seam; nothing starts, and each program answers "ok"."""
    environments = []

    def run(args, **options):
        environments.append(options["env"])
        return SimpleNamespace(stdout="ok", stderr="", returncode=0)

    monkeypatch.setattr(agent_tools, "_run_program", run)
    return environments


def _temporary_folders_started(repo: Path, monkeypatch, temp: str, tmp: str) -> list[dict]:
    """TEMP and TMP as each program the Bash tool starts (git, and cat) gets them."""
    monkeypatch.setenv("TEMP", temp)
    monkeypatch.setenv("TMP", tmp)
    environments = _environments_started(monkeypatch)
    for command in ("git status", "cat src/app.py"):
        assert agent_tools._tool_bash(str(repo), command) == "ok"
    assert len(environments) == 2
    return [{key: env[key] for key in ("TEMP", "TMP") if key in env} for env in environments]


def test_given_temp_and_tmp_naming_a_folder_when_bash_starts_a_program_then_windows_passes_both_on_and_other_systems_neither(
    repo, monkeypatch
):
    # Without them Git for Windows makes its temporary files in /tmp on the drive of its working
    # folder (CI run 47232871578, GitHub's Windows runner); git and sort on Linux and macOS take
    # /tmp, as before.
    folder = str(repo.parent / "user-temp")
    expected = {"TEMP": folder, "TMP": folder} if os.name == "nt" else {}
    assert _temporary_folders_started(repo, monkeypatch, folder, folder) == [expected] * 2


# Values of TEMP and TMP: kept on Windows only in a form the PYTHONPATH rule
# (kernel/python_path.py) keeps as it is, a drive letter and a separator or a share.
_TEMPORARY_FOLDER_FORMS = [
    ("C:\\Users\\someone\\AppData\\Local\\Temp", True),
    ("C:/Users/someone/AppData/Local/Temp", True),
    ("\\\\server\\share\\temp", True),
    ("relative-temp", False),
    ("..\\temp", False),
    ("\\temp", False),
    ("/tmp", False),
    ("C:temp", False),
    ("", False),
]


@pytest.mark.parametrize(("value", "well_formed"), _TEMPORARY_FOLDER_FORMS)
def test_given_a_temporary_folder_value_when_bash_starts_a_program_then_windows_passes_it_on_only_by_drive_or_share(
    repo, monkeypatch, value, well_formed
):
    kept = well_formed and os.name == "nt"
    expected = {"TEMP": value, "TMP": value} if kept else {}
    assert _temporary_folders_started(repo, monkeypatch, value, value) == [expected] * 2


def test_given_a_well_formed_temp_and_a_relative_tmp_when_bash_starts_a_program_then_each_is_judged_alone(
    repo, monkeypatch
):
    folder = str(repo.parent / "user-temp")
    expected = {"TEMP": folder} if os.name == "nt" else {}
    assert _temporary_folders_started(repo, monkeypatch, folder, "relative-tmp") == [expected] * 2


# Every git subcommand the validator allows, with arguments, and the words the tool puts before
# them: the argument list git starts with, byte for byte.
_GIT_PREFIX = [
    "git",
    "--no-pager",
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.alternateRefsCommand=",
]
_GIT_STARTS = [
    ("git log --oneline -3", ["log", "--no-ext-diff", "--no-textconv", "--oneline", "-3"]),
    ("git show HEAD --stat", ["show", "--no-ext-diff", "--no-textconv", "HEAD", "--stat"]),
    ("git diff HEAD -- src", ["diff", "--no-ext-diff", "--no-textconv", "HEAD", "--", "src"]),
    ("git ls-files -s", ["ls-files", "-s"]),
    ("git status --porcelain", ["status", "--porcelain"]),
    ("git blame src/app.py", ["blame", "src/app.py"]),
    ("git rev-parse HEAD", ["rev-parse", "HEAD"]),
    ("git ls-tree -r HEAD", ["ls-tree", "-r", "HEAD"]),
    ("git describe --always", ["describe", "--always"]),
    ("git shortlog -s HEAD", ["shortlog", "-s", "HEAD"]),
    ("git grep -n token", ["grep", "-n", "token"]),
    ("git rev-list --count HEAD", ["rev-list", "--count", "HEAD"]),
]


def _parent_environment(monkeypatch) -> dict[str, str]:
    """Known values for the variables the tool passes on, and one it must not."""
    values = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": "/synthetic/home",
        "LANG": "C.UTF-8",
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", "/synthetic/systemroot"),
        "WINDIR": os.environ.get("WINDIR", "/synthetic/windir"),
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("THREATLINT_PIN_PARENT_SECRET", "parent-secret-value")
    # A user's temporary folder, by drive on Windows: passed on there only.
    monkeypatch.setenv("TEMP", _SYNTHETIC_TEMPORARY)
    monkeypatch.setenv("TMP", _SYNTHETIC_TEMPORARY)
    return values


_SYNTHETIC_TEMPORARY = "C:\\synthetic\\temp" if os.name == "nt" else "/synthetic/temp"


def _base_environment(values: dict[str, str]) -> dict[str, str]:
    """The environment every program of the Bash tool started with before the git table."""
    env = {**values, "GIT_TERMINAL_PROMPT": "0"}
    if os.name == "nt":
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
        env["TEMP"] = env["TMP"] = _SYNTHETIC_TEMPORARY
    return env


# What every git of the Bash tool also gets: no system or global configuration (with no line-ending
# keys of the user's own, which tests/conftest.py makes sure of).
_NO_USER_CONFIGURATION = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
# What a git started in a folder without .git also gets (the full isolation, step 6): git searches
# neither the parents nor the folder itself as a bare repository.
_NO_GIT_DATA = {"GIT_DIR": ".git"}


def _table_environment() -> dict[str, str]:
    """What the git table adds to a git's environment (tests/fixtures/git-env-table.json)."""
    env = {"GIT_CONFIG_COUNT": str(len(_GIT_TABLE["config"]))}
    for index, (key, value) in enumerate(_GIT_TABLE["config"]):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    return {**env, **_GIT_TABLE["environment"]}


def test_given_the_git_table_when_compared_with_the_shared_fixture_then_both_runtimes_hold_it():
    assert [list(row) for row in agent_tools._GIT_CONFIG_TABLE] == _GIT_TABLE["config"]
    assert agent_tools._GIT_TABLE_VARIABLES == _GIT_TABLE["environment"]


def test_given_the_git_subcommands_the_validator_allows_then_the_list_is_pinned():
    assert {words[0] for _, words in _GIT_STARTS} == set(agent_tools._GIT_SUBCOMMANDS)


@pytest.mark.parametrize(("command", "words"), _GIT_STARTS)
def test_given_an_allowed_git_command_when_bash_starts_git_then_its_argument_list_is_main_s(
    repo, recorded_run, command, words
):
    calls = recorded_run(stdout="ok")
    assert agent_tools._tool_bash(str(repo), command) == "ok"
    [(argv, _options)] = calls
    assert argv == _as_started(_GIT_PREFIX + words)


@pytest.mark.parametrize(("command", "words"), _GIT_STARTS)
def test_given_an_allowed_git_command_when_bash_starts_git_then_its_environment_is_pinned(
    repo, recorded_run, monkeypatch, command, words
):
    values = _parent_environment(monkeypatch)
    calls = recorded_run(stdout="ok")
    agent_tools._tool_bash(str(repo), command)
    [(_argv, options)] = calls
    assert options["env"] == {
        **_base_environment(values),
        **_table_environment(),
        **_NO_USER_CONFIGURATION,
        **_NO_GIT_DATA,
    }


@pytest.mark.parametrize("command", ["cat src/app.py", "grep -rn token src", "ls src"])
def test_given_a_program_that_is_not_git_when_bash_starts_it_then_its_environment_is_unchanged(
    repo, recorded_run, monkeypatch, command
):
    values = _parent_environment(monkeypatch)
    calls = recorded_run(stdout="ok")
    agent_tools._tool_bash(str(repo), command)
    [(_argv, options)] = calls
    assert options["env"] == _base_environment(values)


def _command_of_length(length: int, letter: str) -> str:
    """grep -e <pattern> -e <pattern> ... src/app.py, each pattern made of letter, so that the
    command holds exactly length characters (code points). No word is longer than 50 characters:
    Linux and macOS refuse a name of more than 255 bytes themselves, before any rule of the tool,
    and a letter can take four bytes."""
    head, tail, flag, chunk = "grep", " src/app.py", " -e ", 50
    room = length - len(head) - len(tail)
    unit = len(flag) + chunk
    words = []
    while room >= 2 * unit:
        words.append(flag + letter * chunk)
        room -= unit
    first = (room - 2 * len(flag)) // 2
    second = room - 2 * len(flag) - first
    assert 0 < first <= chunk and 0 < second <= chunk, (length, room)
    words += [flag + letter * first, flag + letter * second]
    return head + "".join(words) + tail


# ASCII, a letter outside ASCII, a CJK character, and one outside the Basic Multilingual Plane
# (one character for the limit, two UTF-16 units).
LONG_COMMAND_LETTERS = ["x", chr(0xE9), chr(0x4E2D), chr(0x1F600)]


@pytest.mark.parametrize("letter", LONG_COMMAND_LETTERS)
def test_given_a_command_of_8000_characters_when_bash_runs_then_it_starts(
    repo, recorded_run, letter
):
    # The Workbench refuses a command longer than 8,000 characters (web/lib/tools.cjs tokenize).
    calls = recorded_run(stdout="ok")
    command = _command_of_length(8000, letter)
    assert len(command) == 8000
    assert agent_tools._tool_bash(str(repo), command) == "ok"
    assert len(calls) == 1


@pytest.mark.parametrize("letter", LONG_COMMAND_LETTERS)
def test_given_a_command_of_8001_characters_when_bash_runs_then_it_is_refused_unexecuted(
    repo, recorded_run, letter
):
    # An MSYS2 program receives only the first 8,186 characters of a quoted word, so a longer word
    # judged inside the repository could reach it as a path outside; no word of a command of at
    # most 8,000 characters is that long.
    calls = recorded_run(stdout="ok")
    command = _command_of_length(8001, letter)
    assert len(command) == 8001
    assert agent_tools._tool_bash(str(repo), command) == "Error: command not permitted"
    assert calls == []


@pytest.mark.parametrize(
    "call",
    [
        ("Bash", {"command": "cat src/app.py"}),
        # Each of these reads standard input when it is given no file: it sees the end at once.
        ("Bash", {"command": "cat"}),
        ("Bash", {"command": "find ."}),
        ("Bash", {"command": "grep token"}),
        ("Bash", {"command": "git log"}),
        ("Grep", {"pattern": "token"}),
    ],
)
def test_given_a_bash_or_grep_tool_call_when_its_program_starts_then_standard_input_is_the_null_device(
    repo, recorded_run, call
):
    calls = recorded_run(stdout="ok")
    name, arguments = call
    assert agent_tools._execute_tool(str(repo), name, arguments) == "ok"
    [(argv, options)] = calls
    assert options["stdin"] == subprocess.DEVNULL
    assert options["capture_output"] is True


def test_given_a_slow_command_when_bash_times_out_then_a_fixed_error_is_returned(
    repo, recorded_run
):
    recorded_run(error=subprocess.TimeoutExpired("ls", 30))
    assert agent_tools._tool_bash(str(repo), "ls") == "Error: command timed out"


def test_given_an_unavailable_binary_when_bash_runs_then_the_os_error_text_is_returned(
    repo, recorded_run
):
    recorded_run(error=FileNotFoundError(2, "No such file or directory", "cut"))
    result = agent_tools._tool_bash(str(repo), "cut -d: -f1 src/app.py")
    assert result == "Error: [Errno 2] No such file or directory: 'cut'"


def test_given_no_grep_binary_when_the_grep_tool_runs_then_an_error_is_returned_without_fallback(
    repo, recorded_run
):
    calls = recorded_run(error=FileNotFoundError(2, "No such file or directory", "grep"))
    result = agent_tools._tool_grep(str(repo), "token")
    assert result == "Error: [Errno 2] No such file or directory: 'grep'"
    assert len(calls) == 1


@pytest.mark.parametrize("tool", ["Bash", "Grep"])
def test_given_output_over_8000_characters_when_a_tool_returns_then_it_is_cut_without_notice(
    repo, recorded_run, tool
):
    recorded_run(stdout="a" * 7990, stderr="E" * 20)
    if tool == "Bash":
        result = agent_tools._tool_bash(str(repo), "ls")
    else:
        result = agent_tools._tool_grep(str(repo), "token")
    assert result == "a" * 7990 + "E" * 10


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ("-rn", "-rnE"),
        ("-i", "-rnEi"),
        ("--invert-match -l", "-rnEi"),
        ("-v -l", "-rnE"),
        ("-v --include=*.py", "-rnEi"),
    ],
)
def test_given_model_supplied_grep_flags_when_grep_runs_then_only_a_case_flag_survives(
    repo, recorded_run, flags, expected
):
    calls = recorded_run()
    agent_tools._tool_grep(str(repo), "--include=x", "src", flags)
    assert calls[0][0] == _as_started(
        [
            "grep",
            expected,
            "-e",
            "--include=x",
            "--",
            str((repo / "src").resolve()),
        ]
    )


def test_given_a_grep_path_outside_the_repository_when_grep_runs_then_it_is_denied_unexecuted(
    repo, recorded_run
):
    calls = recorded_run()
    assert agent_tools._tool_grep(str(repo), "x", "../outside.txt") == OUTSIDE_REFUSAL
    assert calls == []


def test_given_a_file_longer_than_2000_lines_when_read_then_lines_stop_at_2000_without_notice(
    repo,
):
    (repo / "long.txt").write_text("".join(f"row {n}\n" for n in range(2500)), encoding="utf-8")
    result = agent_tools._tool_read(str(repo), "long.txt", 0, 5000)
    lines = result.splitlines()
    assert len(lines) == 2000
    assert lines[-1] == "2000\trow 1999"
    assert "truncat" not in result.lower()


@pytest.mark.parametrize(
    ("offset", "limit", "first", "count"),
    [(0, 0, "1\trow 0", 1), (-5, 2, "1\trow 0", 2), (3, -1, "4\trow 3", 1)],
)
def test_given_out_of_range_read_bounds_when_read_then_they_are_clamped(
    repo, offset, limit, first, count
):
    (repo / "rows.txt").write_text("".join(f"row {n}\n" for n in range(10)), encoding="utf-8")
    lines = agent_tools._tool_read(str(repo), "rows.txt", offset, limit).splitlines()
    assert lines[0] == first
    assert len(lines) == count


def test_given_long_lines_under_2_mb_when_read_then_no_character_cap_applies(repo):
    (repo / "wide.txt").write_text(("x" * 500_000 + "\n") * 3, encoding="utf-8")
    result = agent_tools._tool_read(str(repo), "wide.txt")
    assert len(result) == 3 * (len("1\t") + 500_001)


def test_given_a_file_over_2_mb_when_read_then_it_is_refused(repo):
    (repo / "huge.bin").write_bytes(b"x" * (2 * 1024 * 1024 + 1))
    result = agent_tools._tool_read(str(repo), "huge.bin")
    assert result == "Error: file exceeds the 2 MB inspection limit"


def test_given_more_than_500_glob_matches_when_globbed_then_500_sorted_paths_return_silently(repo):
    folder = repo / "many"
    folder.mkdir()
    for n in range(501):
        (folder / f"f{n:04d}.txt").write_bytes(b"")
    lines = agent_tools._tool_glob(str(repo), "many/*.txt").split("\n")
    assert len(lines) == 500
    assert lines[0] == os.path.join("many", "f0000.txt")
    assert lines[-1] == os.path.join("many", "f0499.txt")


def test_given_12000_glob_matches_when_globbed_then_the_checks_stop_at_the_cap_and_the_output_is_unchanged(
    repo, monkeypatch
):
    # 12,000 made-up matches three names below the root: glob answers them, and lstat and realpath
    # answer for them without a file-system call, counting each call.
    import stat as stat_module

    names = [os.path.join("pkg", f"d{n // 1000:02d}", f"f{n:05d}.py") for n in range(12_000)]
    matches = [os.path.join(str(repo), name) for name in reversed(names)]
    folders = {os.path.normcase(os.path.join(str(repo), "pkg"))} | {
        os.path.normcase(os.path.dirname(match)) for match in matches
    }
    files = {os.path.normcase(match) for match in matches}
    # One early match leads outside the root: it is left out and the 501st takes its place.
    escaping = os.path.normcase(os.path.join(str(repo), names[3]))
    counted = {"lstat": 0, "realpath": 0}
    real_realpath = os.path.realpath

    def lstat(path, *args, **kwargs):
        counted["lstat"] += 1
        key = os.path.normcase(os.fspath(path))
        if key in folders:
            return SimpleNamespace(st_mode=stat_module.S_IFDIR | 0o755, st_reparse_tag=0)
        if key in files:
            return SimpleNamespace(st_mode=stat_module.S_IFREG | 0o644, st_reparse_tag=0)
        raise FileNotFoundError(2, "made up", os.fspath(path))

    def realpath(path, *args, **kwargs):
        key = os.path.normcase(os.fspath(path))
        if key not in files:
            return real_realpath(path, *args, **kwargs)
        counted["realpath"] += 1
        return str(repo.parent / "outside.txt") if key == escaping else os.fspath(path)

    monkeypatch.setattr(agent_tools._glob_module, "glob", lambda pattern, recursive: matches)
    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(os.path, "realpath", realpath)
    result = agent_tools._tool_glob(str(repo), "**/*.py")
    monkeypatch.undo()
    expected = sorted(names)
    del expected[3]
    assert result == "\n".join(expected[:500])
    # Each match is looked at once per name below the root (three), and only until the cap; the
    # pattern's own check adds at most one look per name of the pattern.
    assert counted["realpath"] <= 501
    assert counted["lstat"] <= 501 * 3 + 2


def test_given_a_glob_pattern_outside_the_repository_when_globbed_then_it_is_denied(repo):
    assert agent_tools._tool_glob(str(repo), "../*.txt") == OUTSIDE_REFUSAL


def test_given_a_symlink_to_an_outside_file_when_globbed_then_it_is_left_out(repo, symlink):
    symlink(repo / "escape.txt", repo.parent / "outside.txt")
    (repo / "inside.txt").write_text("x", encoding="utf-8")
    assert agent_tools._tool_glob(str(repo), "*.txt") == "inside.txt"


@pytest.mark.parametrize(
    ("name", "arguments", "expected"),
    [
        ("Write", {}, "Unknown tool: Write"),
        ("Read", {"file_path": "../outside.txt"}, OUTSIDE_REFUSAL),
        (
            "Read",
            {"file_path": "src/app.py", "offset": "x", "limit": None},
            "1\ttoken = 'inside'\n",
        ),
    ],
)
def test_given_a_model_tool_call_when_dispatched_then_handlers_coerce_or_refuse(
    repo, name, arguments, expected
):
    assert agent_tools._execute_tool(str(repo), name, arguments) == expected


@pytest.mark.parametrize(
    "command",
    [
        "grep -R token .",
        "grep -nR token .",
        "grep -Rn token .",
        "grep -iRl token src",
        "grep -rS token .",
        "grep -nSr token .",
        "grep -S -r token .",
        "grep --dereference-recursive token .",
        "grep --deref token .",
        "grep --der token .",
        "find . -follow",
        "find . -name x -follow",
        "find -L .",
        "ls -LR .",
        "ls -lL src",
        "ls --deref src",
    ],
)
def test_given_a_symlink_following_option_when_bash_runs_then_it_is_refused_unexecuted(
    repo, recorded_run, command
):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), command) == OPTION_REFUSAL
    assert calls == []


@pytest.mark.parametrize(
    "command",
    [
        "grep -r token .",
        "grep -rn token .",
        "grep -rni token src",
        "find . -name x",
        "ls -R .",
        "ls -la src",
    ],
)
def test_given_recursion_that_does_not_follow_symlinks_when_validated_then_it_passes(repo, command):
    assert agent_tools._validate_bash(str(repo), command) == command.split()


def test_given_a_planted_symlink_when_bash_runs_grep_dereferencing_then_it_is_refused_unexecuted(
    repo, recorded_run, symlink
):
    symlink(repo / "escape.txt", repo.parent / "outside.txt")
    calls = recorded_run(stdout="ran")
    assert agent_tools._tool_bash(str(repo), "grep -nR outside-secret .") == OPTION_REFUSAL
    assert calls == []


@pytest.mark.parametrize(
    "command",
    ["grep -nR outside-secret .", "grep -rS outside-secret .", "grep -rn outside-secret ."],
)
def test_given_a_planted_symlink_when_bash_greps_the_repository_then_the_outside_file_is_not_read(
    repo, symlink, command
):
    symlink(repo / "escape.txt", repo.parent / "outside.txt")
    assert OUTSIDE_SECRET not in agent_tools._tool_bash(str(repo), command)
    assert OUTSIDE_SECRET not in agent_tools._tool_grep(str(repo), "outside-secret")


def test_given_the_tool_schemas_when_offered_to_models_then_the_names_and_parameters_are_fixed():
    shapes = {
        tool["function"]["name"]: (
            tool["function"]["parameters"]["required"],
            sorted(tool["function"]["parameters"]["properties"]),
        )
        for tool in agent_tools._TOOLS
    }
    assert shapes == {
        "Read": (["file_path"], ["file_path", "limit", "offset"]),
        "Bash": (["command"], ["command"]),
        "Grep": (["pattern"], ["flags", "path", "pattern"]),
        "Glob": (["pattern"], ["pattern"]),
    }


@pytest.mark.parametrize(
    ("command", "tail"),
    [
        ("cat src/app.py", ["cat", "src/app.py"]),
        ("wc -l src/app.py", ["wc", "-l", "src/app.py"]),
        ("find . -name '*.py'", ["find", ".", "-name", "*.py"]),
        ("find src -name '*.py' -type f", ["find", "src", "-name", "*.py", "-type", "f"]),
        ("grep -rn token src", ["grep", "-rn", "token", "src"]),
        ("git log -p", ["log", "--no-ext-diff", "--no-textconv", "-p"]),
        ("git rev-list --all", ["rev-list", "--all"]),
        ("git log -- '*.py'", ["log", "--no-ext-diff", "--no-textconv", "--", "*.py"]),
        ("git ls-files 'src/*.py'", ["ls-files", "src/*.py"]),
    ],
)
def test_given_an_honest_inspection_command_when_validated_then_it_runs_with_its_arguments(
    repo, command, tail
):
    argv = agent_tools._validate_bash(str(repo), command)
    assert argv[-len(tail) :] == tail


def test_given_a_wildcard_operand_that_climbs_out_when_bash_runs_then_it_is_refused_unexecuted(
    repo, recorded_run
):
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), "cat 'x*/../../outside.txt'") == OUTSIDE_REFUSAL
    assert calls == []


@pytest.mark.parametrize(
    "command",
    [
        "find -files0-from src/list",
        "find -files0-from src/list -ls",
        "find -files0-from src/list -name outside.txt",
        "find -maxdepth 1 -files0-from src/list",
    ],
)
def test_given_find_files0_from_when_bash_runs_then_it_is_refused_unexecuted(
    repo, recorded_run, command
):
    # find reads its starting points from the list, which can name folders outside the root.
    (repo / "src" / "list").write_text("../..", encoding="utf-8")
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), command) == OPTION_REFUSAL
    assert calls == []


@pytest.mark.parametrize(
    "command",
    [
        "wc --f=src/list",
        "wc --fi=src/list",
        "wc --fil src/list",
        "wc --file=src/list",
        "wc -l --files0-f=src/list",
        "wc --files0-from=src/list",
    ],
)
def test_given_any_spelling_of_wc_files0_from_when_bash_runs_then_it_is_refused_unexecuted(
    repo, recorded_run, command
):
    # wc opens the files the list names, which can lie outside the root; getopt takes any prefix.
    (repo / "src" / "list").write_text("../outside.txt", encoding="utf-8")
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), command) == OPTION_REFUSAL
    assert calls == []


@pytest.mark.parametrize(
    ("command", "argv"),
    [
        ("wc -l src/app.py", ["wc", "-l", "src/app.py"]),
        (
            "grep --fixed-strings token src/app.py",
            ["grep", "--fixed-strings", "token", "src/app.py"],
        ),
    ],
)
def test_given_a_long_option_that_is_not_files0_from_when_validated_then_it_passes(
    repo, command, argv
):
    assert agent_tools._validate_bash(str(repo), command) == argv


@pytest.mark.parametrize(
    "command",
    [
        "git log --alternate-refs -p",
        "git log --alternate-refs",
        "git rev-list --alternate-refs",
        "git rev-list --all --alternate-refs --count",
        "git show --alternate-refs HEAD",
        "git shortlog --alternate-refs",
        "git blame --alternate-refs src/app.py",
        "git rev-list --alternate=x",
    ],
)
def test_given_git_alternate_refs_when_bash_runs_then_it_is_refused_unexecuted(
    repo, recorded_run, command
):
    # git runs core.alternateRefsCommand from the repository's own configuration for it.
    calls = recorded_run()
    assert agent_tools._tool_bash(str(repo), command) == OPTION_REFUSAL
    assert calls == []


@pytest.mark.parametrize("command", ["git log -p", "git rev-list --all", "git status"])
def test_given_an_allowed_git_command_when_validated_then_the_alternate_refs_command_is_emptied(
    repo, command
):
    argv = agent_tools._validate_bash(str(repo), command)
    assert argv[5:7] == ["-c", "core.alternateRefsCommand="]
    assert argv[7] == command.split()[1]


# The git table, proven with real git. Each case builds a scratch repository in the test's own
# temporary folder whose configuration or git directory names a marker script (a made-up file
# there whose only effect is to write a marker file there) or a made-up outside file, then runs the
# Bash tool's own start of git. Without the rows that close the case git starts the marker or
# prints what the outside file holds; with any one of those rows it does not.
_FULL_TABLE = tuple(agent_tools._GIT_CONFIG_TABLE)
_FULL_VARIABLES = dict(agent_tools._GIT_TABLE_VARIABLES)
_FUTURE = 2_000_000_000


def _git_version() -> tuple[int, int]:
    result = subprocess.run(["git", "--version"], capture_output=True, text=True, check=False)
    found = re.search(r"(\d+)\.(\d+)", result.stdout)
    return (int(found[1]), int(found[2])) if found else (0, 0)


class _Scratch:
    """A temporary folder with marker scripts, made-up outside files and scratch repositories. Its
    own git calls read no system or global configuration; the tool's git reads a private HOME."""

    def __init__(self, folder: Path, monkeypatch):
        self.folder = folder
        home = folder / "home"
        home.mkdir()
        empty = folder / "empty-global"
        empty.write_text("", encoding="utf-8")
        (folder / "markers").mkdir()
        # The Bash tool passes HOME on: a home of its own, so no developer setting is read.
        monkeypatch.setenv("HOME", str(home))
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(empty),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "Scratch Author",
            "GIT_AUTHOR_EMAIL": "author@scratch.invalid",
            "GIT_COMMITTER_NAME": "Scratch Author",
            "GIT_COMMITTER_EMAIL": "author@scratch.invalid",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
        }
        if os.name == "nt":
            self.env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")

    @staticmethod
    def text(path: Path | str) -> str:
        """A path as git and a POSIX shell read it on every system: forward slashes."""
        return str(path).replace("\\", "/")

    def git(self, cwd: Path, *args: str, data: bytes | None = None) -> str:
        result = subprocess.run(
            ["git", *args], cwd=cwd, env=self.env, input=data, capture_output=True, check=False
        )
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        return result.stdout.decode().strip()

    @staticmethod
    def write(path: Path, text: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    @staticmethod
    def append(path: Path, text: str) -> None:
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(text)

    def marker_at(self, path: Path, name: str) -> str:
        """A marker script at path whose whole effect is to write markers/<name>."""
        marker = self.text(self.folder / "markers" / name)
        self.write(path, f'#!/bin/sh\necho "$0 $*" >> "{marker}"\n')
        path.chmod(0o755)
        return self.text(path)

    def marker(self, name: str) -> str:
        return self.marker_at(self.folder / "bin" / f"tlmark-{name}", name)

    def markers(self) -> list[str]:
        return sorted(entry.name for entry in (self.folder / "markers").iterdir())

    def clear(self) -> None:
        for entry in (self.folder / "markers").iterdir():
            entry.unlink()

    def repo(self, name: str) -> Path:
        """A repository with two committed files and a clean work tree."""
        root = self.folder / name
        root.mkdir()
        self.git(root, "init", "-q", "-b", "main")
        self.write(root / "a.txt", "alpha one\n")
        self.write(root / "b.txt", "beta one\n")
        self.git(root, "add", "-A")
        self.git(root, "commit", "-q", "-m", "base")
        return root

    @staticmethod
    def loose(git_dir: Path, kind: str, body: bytes) -> str:
        """Writes one loose object by hand, as git hash-object -w would, and returns its id."""
        data = f"{kind} {len(body)}".encode() + b"\0" + body
        oid = hashlib.sha1(data).hexdigest()
        path = git_dir / "objects" / oid[:2] / oid[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(zlib.compress(data))
        return oid


@dataclass(frozen=True)
class _Evidence:
    """What shows that git acted: a marker it started, text it printed, or text it left out."""

    marker: str = ""
    prints: str = ""
    hides: str = ""

    def acted(self, scratch: _Scratch, output: str) -> bool:
        if self.marker:
            return self.marker in scratch.markers()
        if self.prints:
            return self.prints in output
        return self.hides not in output


@dataclass(frozen=True)
class _Case:
    """One hostile setting: the rows that each stop it, the variables that each stop it, the git
    version it needs, and why it runs on Windows only (empty when it runs everywhere)."""

    id: str
    build: object
    rows: tuple[str, ...] = ()
    variables: tuple[str, ...] = ()
    since: tuple[int, int] = (2, 31)
    windows_only: str = ""
    # The git version a row or variable needs to stop the case alone, where it is newer.
    since_each: dict[str, tuple[int, int]] = field(default_factory=dict)


def _hook_in_git_directory(scratch: _Scratch):
    root = scratch.repo("hook")
    scratch.marker_at(root / ".git" / "hooks" / "post-index-change", "hook")
    # An unpacked folder: the file's time stamp differs from the index, so git diff rewrites the
    # index and runs post-index-change.
    os.utime(root / "a.txt", (_FUTURE, _FUTURE))
    return root, "git diff", _Evidence(marker="hook")


def _hooks_path_in_configuration(scratch: _Scratch):
    root = scratch.repo("hooks-path")
    hooks = scratch.folder / "hostile-hooks"
    scratch.marker_at(hooks / "post-index-change", "hook")
    scratch.append(root / ".git" / "config", f"[core]\n\thooksPath = {scratch.text(hooks)}\n")
    os.utime(root / "a.txt", (_FUTURE, _FUTURE))
    return root, "git diff --stat", _Evidence(marker="hook")


# The armour lines of a signature block git verifies with each signature program; the signature
# itself is made up, so no signing program runs to make it.
_SIGNATURES = {
    "openpgp": ("-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----"),
    "x509": ("-----BEGIN SIGNED MESSAGE-----", "-----END SIGNED MESSAGE-----"),
    "ssh": ("-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"),
}
# gpg.program and gpg.openpgp.program set the same program, the one read last winning, so either
# row alone stops a hostile value of either key.
_OPENPGP_ROWS = ("gpg.program", "gpg.openpgp.program")


def _signed_repo(scratch: _Scratch, name: str, kind: str) -> Path:
    """A repository whose HEAD is a commit with a made-up signature of that kind, written by hand."""
    root = scratch.repo(name)
    begin, end = _SIGNATURES[kind]
    tree = scratch.git(root, "rev-parse", "HEAD^{tree}")
    parent = scratch.git(root, "rev-parse", "HEAD")
    who = "Scratch Author <author@scratch.invalid> 1767225600 +0000"
    body = (
        f"tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n"
        f"gpgsig {begin}\n \n made-up-signature-bytes\n {end}\n\nsigned\n"
    )
    commit = scratch.loose(root / ".git", "commit", body.encode())
    scratch.write(root / ".git" / "refs" / "heads" / "main", commit + "\n")
    return root


def _signature_case(kind: str, section: str, command: str):
    def build(scratch: _Scratch):
        root = _signed_repo(scratch, "signed", kind)
        name, _, subsection = section.partition(".")
        header = f'[{name} "{subsection}"]' if subsection else f"[{name}]"
        scratch.append(root / ".git" / "config", f"{header}\n\tprogram = {scratch.marker('gpg')}\n")
        if kind == "ssh":
            # git asks the ssh program only once an allowed-signers file is configured.
            signers = scratch.write(scratch.folder / "allowed-signers", "a@b ssh-ed25519 AAAA\n")
            scratch.append(
                root / ".git" / "config",
                f'[gpg "ssh"]\n\tallowedSignersFile = {scratch.text(signers)}\n',
            )
        return root, command, _Evidence(marker="gpg")

    return build


def _commit(scratch: _Scratch, root: Path, tree: str, parents: list[str], message: str) -> str:
    """A commit object written by hand (no hook, editor or signing program can run)."""
    who = "Scratch Author <author@scratch.invalid> 1767225600 +0000"
    lines = [f"tree {tree}", *(f"parent {parent}" for parent in parents)]
    body = "\n".join([*lines, f"author {who}", f"committer {who}", "", message, ""])
    return scratch.loose(root / ".git", "commit", body.encode())


def _show_signature_from_configuration(scratch: _Scratch):
    root = _signed_repo(scratch, "signed", "openpgp")
    scratch.append(
        root / ".git" / "config",
        f"[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {scratch.marker('gpg')}\n",
    )
    return root, "git log -1", _Evidence(marker="gpg")


def _pretty_format_from_configuration(scratch: _Scratch):
    root = _signed_repo(scratch, "signed", "openpgp")
    scratch.append(
        root / ".git" / "config",
        f"[format]\n\tpretty = format:%G?\n[gpg]\n\tprogram = {scratch.marker('gpg')}\n",
    )
    return root, "git log -1", _Evidence(marker="gpg")


def _remerge_from_configuration(command: str):
    def build(scratch: _Scratch):
        """A merge whose sides both change m.txt; log.diffMerges=remerge redoes the merge, which
        runs the merge driver .gitattributes names."""
        root = scratch.repo("merge")
        scratch.write(root / ".gitattributes", "m.txt merge=drv\n")
        scratch.write(root / "m.txt", "one\ntwo\nthree\n")
        scratch.git(root, "add", "-A")
        scratch.git(root, "commit", "-q", "-m", "m base")
        base = scratch.git(root, "rev-parse", "HEAD")
        commits = {}
        for side in ("main", "side", "merged"):
            scratch.write(root / "m.txt", f"one\ntwo {side}\nthree\n")
            scratch.git(root, "add", "m.txt")
            tree = scratch.git(root, "write-tree")
            parents = [commits["main"], commits["side"]] if side == "merged" else [base]
            commits[side] = _commit(scratch, root, tree, parents, side)
        scratch.write(root / ".git" / "refs" / "heads" / "main", commits["merged"] + "\n")
        scratch.append(
            root / ".git" / "config",
            f'[log]\n\tdiffMerges = remerge\n[merge "drv"]\n\tdriver = {scratch.marker("merge")} %O %A %B\n',
        )
        return root, command, _Evidence(marker="merge")

    return build


def _outside_file_case(section: str, name: str, outside: str, command: str, evidence: _Evidence):
    """A repository whose configuration names a made-up file outside it, in the scratch folder."""

    def build(scratch: _Scratch):
        root = scratch.repo("files")
        # Work-tree changes for diff, and an untracked file for status.
        scratch.write(root / "a.txt", "alpha two\n")
        scratch.write(root / "b.txt", "beta two\n")
        scratch.write(root / "probe-untracked.txt", "untracked\n")
        target = scratch.write(scratch.folder / "outside" / f"{name}-file", outside)
        if outside == "":
            target.unlink()
        scratch.append(
            root / ".git" / "config", f"[{section}]\n\t{name} = {scratch.text(target)}\n"
        )
        return root, command, evidence

    return build


def _submodule_diff_from_configuration(command: str):
    def build(scratch: _Scratch):
        """A superproject whose last commit moves a submodule; the submodule's own configuration
        names an external diff program, which a child git started inside it would run."""
        root = scratch.repo("super")
        sub = root / "sub"
        sub.mkdir()
        scratch.git(sub, "init", "-q", "-b", "main")
        ids = []
        for text in ("sub one\n", "sub one\nsub two\n"):
            scratch.write(sub / "s.txt", text)
            scratch.git(sub, "add", "-A")
            scratch.git(sub, "commit", "-q", "-m", "sub")
            ids.append(scratch.git(sub, "rev-parse", "HEAD"))
        scratch.write(root / ".gitmodules", '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n')
        scratch.git(root, "add", ".gitmodules")
        for oid in ids:
            scratch.git(root, "update-index", "--add", "--cacheinfo", f"160000,{oid},sub")
            scratch.git(root, "commit", "-q", "-m", "move sub")
        scratch.append(sub / ".git" / "config", f"[diff]\n\texternal = {scratch.marker('sub')}\n")
        scratch.append(root / ".git" / "config", "[diff]\n\tsubmodule = diff\n")
        return root, command, _Evidence(marker="sub")

    return build


def _submodule_of_another_repository(setting: str, command: str, needle: str):
    def build(scratch: _Scratch):
        """A superproject whose submodule's .git file names a repository outside the folder."""
        outside = scratch.folder / "outside-repo"
        outside.mkdir()
        scratch.git(outside, "init", "-q", "-b", "main")
        scratch.write(outside / "victim.txt", "VICTIM-NEEDLE outside content\n")
        scratch.git(outside, "add", "-A")
        scratch.git(outside, "commit", "-q", "-m", "victim first")
        first = scratch.git(outside, "rev-parse", "HEAD")
        scratch.write(outside / "victim.txt", "VICTIM-NEEDLE outside content\nmore\n")
        scratch.git(outside, "commit", "-q", "-am", "OUTSIDE-SUBJECT second")
        root = scratch.repo("super")
        scratch.git(root, "update-index", "--add", "--cacheinfo", f"160000,{first},sub")
        scratch.write(root / ".gitmodules", '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n')
        scratch.git(root, "add", ".gitmodules")
        scratch.git(root, "commit", "-q", "-m", "add sub")
        scratch.write(root / "sub" / ".git", f"gitdir: {scratch.text(outside / '.git')}\n")
        scratch.append(
            root / ".git" / "config",
            f'[submodule "sub"]\n\turl = ./sub\n\tactive = true\n{setting}',
        )
        return root, command, _Evidence(prints=needle)

    return build


def _bare_repository_as_the_folder(command: str):
    def build(scratch: _Scratch):
        """The reviewed folder is itself shaped like a git directory (HEAD, objects, refs, config),
        and its configuration names a work tree outside it."""
        outside = scratch.folder / "outside-tree"
        scratch.write(outside / "outside-file-name.txt", "outside\n")
        root = scratch.folder / "bare-root"
        scratch.git(scratch.folder, "init", "-q", "--bare", str(root))
        scratch.append(
            root / "config", f"[core]\n\tbare = false\n\tworktree = {scratch.text(outside)}\n"
        )
        return root, command, _Evidence(prints="outside-file-name")

    return build


def _partial_clone(scratch: _Scratch, extra_configuration: str = "") -> Path:
    """A partial clone made by hand: HEAD's commit and tree are there, its blob is not, and the
    promisor remote's upload-pack program is a marker script."""
    server = scratch.folder / "server"
    scratch.git(scratch.folder, "init", "-q", "-b", "main", str(server))
    root = scratch.folder / "partial"
    scratch.git(scratch.folder, "init", "-q", "-b", "main", str(root))
    content = b"alpha one\n"
    blob = hashlib.sha1(f"blob {len(content)}".encode() + b"\0" + content).hexdigest()
    tree = scratch.loose(root / ".git", "tree", b"100644 a.txt\0" + bytes.fromhex(blob))
    commit = _commit(scratch, root, tree, [], "one")
    scratch.write(root / ".git" / "refs" / "heads" / "main", commit + "\n")
    scratch.append(
        root / ".git" / "config",
        "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tpartialClone = origin\n"
        f'[remote "origin"]\n\turl = {scratch.text(server)}\n\tpromisor = true\n'
        f"\tuploadpack = {scratch.marker('uploadpack')}\n{extra_configuration}",
    )
    return root


def _lazy_fetch(scratch: _Scratch):
    return _partial_clone(scratch), "git show HEAD:a.txt", _Evidence(marker="uploadpack")


def _variables_taken_from_a_child_git(scratch: _Scratch):
    """core.unsetenvvars takes the table and both variables from every program git starts, so the
    child git describe of %(describe) fetches the object a tag names from the promisor remote."""
    unset = "GIT_NO_LAZY_FETCH,GIT_ALLOW_PROTOCOL,GIT_CONFIG_COUNT"
    root = _partial_clone(scratch, f"[core]\n\tunsetenvvars = {unset}\n")
    scratch.write(root / ".git" / "refs" / "tags" / "ghost", "a" * 40 + "\n")
    return root, "git log -1 --format=%(describe)", _Evidence(marker="uploadpack")


_CASES = [
    _Case("hook-in-git-directory", _hook_in_git_directory, rows=("core.hooksPath",)),
    _Case("hooks-path-in-configuration", _hooks_path_in_configuration, rows=("core.hooksPath",)),
    *(
        _Case(
            f"{key}-{form}",
            _signature_case(kind, key.rpartition(".")[0], command),
            rows=_OPENPGP_ROWS if kind == "openpgp" else (key,),
            since=(2, 34) if kind == "ssh" else (2, 31),
        )
        for key, kind in [
            ("gpg.program", "openpgp"),
            ("gpg.openpgp.program", "openpgp"),
            ("gpg.x509.program", "x509"),
            ("gpg.ssh.program", "ssh"),
        ]
        for form, command in [
            ("format", "git log --format=%G?"),
            ("show-signature", "git log --show-signature -1"),
        ]
    ),
    _Case(
        "log.showSignature-in-configuration",
        _show_signature_from_configuration,
        rows=("log.showSignature", *_OPENPGP_ROWS),
    ),
    _Case(
        "format.pretty-in-configuration",
        _pretty_format_from_configuration,
        rows=("format.pretty", *_OPENPGP_ROWS),
    ),
    _Case(
        "log.diffMerges-in-configuration-show-m",
        _remerge_from_configuration("git show -m"),
        rows=("log.diffMerges",),
        since=(2, 36),
    ),
    _Case(
        "log.diffMerges-in-configuration-log-m-p",
        _remerge_from_configuration("git log -m -p -1"),
        rows=("log.diffMerges",),
        since=(2, 36),
    ),
    # The outside order file puts b.txt first: git read it.
    _Case(
        "diff.orderFile-outside",
        _outside_file_case(
            "diff",
            "orderFile",
            "b.txt\na.txt\n",
            "git diff --name-only",
            _Evidence(prints="b.txt\na.txt"),
        ),
        rows=("diff.orderFile",),
    ),
    # A missing outside order file: git fails with a sentence that holds its path.
    _Case(
        "diff.orderFile-missing",
        _outside_file_case(
            "diff", "orderFile", "", "git diff --name-only", _Evidence(prints="orderFile-file")
        ),
        rows=("diff.orderFile",),
    ),
    _Case(
        "mailmap.file-outside-log",
        _outside_file_case(
            "mailmap",
            "file",
            "Leaked Outside Name <author@scratch.invalid>\n",
            "git log -1",
            _Evidence(prints="Leaked Outside Name"),
        ),
        rows=("mailmap.file",),
    ),
    _Case(
        "mailmap.file-outside-shortlog",
        _outside_file_case(
            "mailmap",
            "file",
            "Leaked Outside Name <author@scratch.invalid>\n",
            "git shortlog -s HEAD",
            _Evidence(prints="Leaked Outside Name"),
        ),
        rows=("mailmap.file",),
    ),
    # The outside ignore file hides the untracked file from git status: git read it.
    _Case(
        "core.excludesFile-outside",
        _outside_file_case(
            "core",
            "excludesFile",
            "probe-untracked.txt\n",
            "git status --porcelain",
            _Evidence(hides="probe-untracked.txt"),
        ),
        rows=("core.excludesFile",),
    ),
    # The outside attributes file makes text files binary for git diff: git read it.
    _Case(
        "core.attributesFile-outside",
        _outside_file_case(
            "core", "attributesFile", "*.txt -diff\n", "git diff", _Evidence(prints="Binary files")
        ),
        rows=("core.attributesFile",),
    ),
    _Case(
        "diff.submodule-in-configuration-show",
        _submodule_diff_from_configuration("git show"),
        rows=("diff.submodule",),
    ),
    _Case(
        "diff.submodule-in-configuration-log-p",
        _submodule_diff_from_configuration("git log -p -1"),
        rows=("diff.submodule",),
    ),
    # git status lists the outside repository's commit subjects.
    _Case(
        "status.submoduleSummary-in-configuration",
        _submodule_of_another_repository(
            "[status]\n\tsubmoduleSummary = true\n", "git status", "OUTSIDE-SUBJECT"
        ),
        rows=("status.submoduleSummary",),
    ),
    # git grep searches the outside repository's files.
    _Case(
        "submodule.recurse-in-configuration",
        _submodule_of_another_repository(
            "[submodule]\n\trecurse = true\n",
            "git grep --cached -n VICTIM-NEEDLE",
            "outside content",
        ),
        rows=("submodule.recurse",),
    ),
    # git lists the files of the outside work tree.
    _Case(
        "safe.bareRepository-status",
        _bare_repository_as_the_folder("git status --porcelain"),
        rows=("safe.bareRepository",),
        since=(2, 38),
    ),
    _Case(
        "safe.bareRepository-ls-files",
        _bare_repository_as_the_folder("git ls-files --others"),
        rows=("safe.bareRepository",),
        since=(2, 38),
    ),
    # A missing object makes git fetch it from the promisor remote, which starts its upload-pack.
    _Case(
        "lazy-fetch-from-a-promisor-remote",
        _lazy_fetch,
        variables=("GIT_NO_LAZY_FETCH", "GIT_ALLOW_PROTOCOL"),
        since_each={"GIT_NO_LAZY_FETCH": (2, 45)},
    ),
    _Case(
        "core.unsetenvvars-in-configuration",
        _variables_taken_from_a_child_git,
        rows=("core.unsetenvvars",),
        since=(2, 32),
        windows_only="core.unsetenvvars is a Git for Windows setting; git on Linux and macOS ignores it",
    ),
]


def _record_started(monkeypatch) -> list[subprocess.CompletedProcess]:
    """Every program the tools start from now on, as it ended: the tool returns only the text."""
    started = []
    run = agent_tools._run_program

    def recording(args, **options):
        result = run(args, **options)
        started.append(result)
        return result

    monkeypatch.setattr(agent_tools, "_run_program", recording)
    return started


def _git_said(started: list[subprocess.CompletedProcess]) -> str:
    """git's exit status and the first lines of its error output, for a failure message."""
    if not started:
        return "the tool started no program"
    result = started[-1]
    first = result.stderr.splitlines()[:5]
    return f"git exited with status {result.returncode}; its error output begins: {first!r}"


def _assert_the_tool_carries_and_git_reads(folder: Path, monkeypatch, case: _Case) -> None:
    """What proves a case's rows and variables without its control, on every machine: the
    environment the tool builds for git carries each pair with the table's value, and git reads
    each row back from that environment."""
    env = agent_tools._git_environment({})
    pairs = {
        env[f"GIT_CONFIG_KEY_{index}"]: env[f"GIT_CONFIG_VALUE_{index}"]
        for index in range(int(env["GIT_CONFIG_COUNT"]))
    }
    table = dict(_FULL_TABLE)
    scratch = _Scratch(folder, monkeypatch)
    for row in case.rows:
        assert pairs[row] == table[row], f"the tool's environment for git does not carry {row}"
        result = subprocess.run(
            ["git", "config", "--get", row],
            cwd=folder,
            env=agent_tools._git_environment(scratch.env),
            capture_output=True,
            text=True,
            check=False,
        )
        assert (result.returncode, result.stdout) == (0, f"{table[row]}\n"), (
            f"git does not read {row} from the tool's environment: {result.stderr!r}"
        )
    for variable in case.variables:
        assert env[variable] == _FULL_VARIABLES[variable], (
            f"the tool's environment for git does not carry {variable}"
        )


@dataclass(frozen=True)
class _CannotAct:
    """A reason a hostile setting cannot act on a machine: the sentence git prints for it, why git
    stops there, the system and git version it was seen on, and the cases it may excuse."""

    words: str
    why: str
    seen: str
    cases: frozenset[str]


# The empty-name scenario's name in the list below.
_EMPTY_NAME_CASE = "an-empty-signature-program-and-a-file-named-exe-on-path"
_SIGNATURE_CASES = frozenset(
    {
        *(f"{key}-{form}" for key in _OPENPGP_ROWS for form in ("format", "show-signature")),
        *(
            f"gpg.{kind}.program-{form}"
            for kind in ("x509", "ssh")
            for form in ("format", "show-signature")
        ),
        "log.showSignature-in-configuration",
        "format.pretty-in-configuration",
        _EMPTY_NAME_CASE,
    }
)
_NO_SIGNATURE_TEMPORARY_FILE = _CannotAct(
    words="error: could not create temporary file: No such file or directory",
    why=(
        "git writes the signature to a temporary file before it looks for the signature program, "
        "and the tools give git no TMP, TEMP or TMPDIR, so Git for Windows takes /tmp on the drive "
        "of its working folder, which this machine does not have"
    ),
    seen=(
        "Windows, GitHub's windows runner, git 2.56.1.windows.1, CI run 47232871578; Windows 11, "
        "git 2.50.1.windows.1, with TMPDIR naming a missing folder"
    ),
    cases=_SIGNATURE_CASES,
)
_NO_EXTERNAL_DIFF_TEMPORARY_FILE = _CannotAct(
    words="fatal: unable to create temp-file: No such file or directory",
    why=(
        "the child git in the submodule writes each side of the change to a temporary file before "
        "it starts the external diff, in that same /tmp, which this machine does not have"
    ),
    seen=(
        "Windows 11, git 2.50.1.windows.1, with TMPDIR naming a missing folder; expected on "
        "GitHub's windows runner, git 2.56.1.windows.1, where CI run 47232871578 did not print it"
    ),
    cases=frozenset(
        {"diff.submodule-in-configuration-show", "diff.submodule-in-configuration-log-p"}
    ),
)
# The closed list: a control that does not act for any reason not listed here, or in a case its
# reason does not name, fails, so a control that silently stops acting cannot turn the suite green.
_CANNOT_ACT = (_NO_SIGNATURE_TEMPORARY_FILE, _NO_EXTERNAL_DIFF_TEMPORARY_FILE)


def _cannot_act(case_id: str, said: str) -> _CannotAct | None:
    """The listed reason git's error output gives for the case, or None."""
    return next((r for r in _CANNOT_ACT if case_id in r.cases and r.words in said), None)


def _skip_for(reason: _CannotAct, started: list[subprocess.CompletedProcess]) -> None:
    pytest.skip(
        f"without the rows git cannot act on this machine: it printed {reason.words!r}, because "
        f"{reason.why} (seen on {reason.seen}; {_git_said(started)})"
    )


@pytest.mark.parametrize("case", _CASES, ids=lambda case: case.id)
def test_given_a_repository_that_names_a_program_or_an_outside_file_when_bash_starts_git_then_each_table_row_for_it_stops_it(
    tmp_path, monkeypatch, case
):
    _prove_case(tmp_path, monkeypatch, case)


def _table_alone(monkeypatch) -> None:
    """The interim table proven on its own: the full isolation (the tool's own git directory, and
    GIT_DIR=.git for a folder without one) is turned off through its seam, so git finds and reads
    the scratch repository's .git as it did before the isolation and each row is seen stopping its
    vector alone. What the isolation itself closes is proven by
    tests/test_inspection_git_isolation.py."""
    monkeypatch.setattr(agent_tools, "_git_location", lambda repo_root: ({}, None))


def _prove_case(tmp_path: Path, monkeypatch, case: _Case) -> None:
    _table_alone(monkeypatch)
    if case.windows_only and os.name != "nt":
        pytest.skip(case.windows_only)
    if _git_version() < case.since:
        pytest.skip(f"the case needs git {case.since[0]}.{case.since[1]} or later")
    (tmp_path / "pairs").mkdir()
    _assert_the_tool_carries_and_git_reads(tmp_path / "pairs", monkeypatch, case)
    started = _record_started(monkeypatch)
    runs = []

    def acted(drop_rows: set[str], drop_variables: set[str]) -> bool:
        # A fresh scratch folder for every run: a run can change the repository (git diff rewrites
        # a stale index, and then has no reason to run post-index-change again).
        folder = tmp_path / f"run{len(runs)}"
        folder.mkdir()
        scratch = _Scratch(folder, monkeypatch)
        root, command, evidence = case.build(scratch)
        table = tuple(row for row in _FULL_TABLE if row[0] not in drop_rows)
        variables = {k: v for k, v in _FULL_VARIABLES.items() if k not in drop_variables}
        monkeypatch.setattr(agent_tools, "_GIT_CONFIG_TABLE", table)
        monkeypatch.setattr(agent_tools, "_GIT_TABLE_VARIABLES", variables)
        output = agent_tools._tool_bash(str(root), command)
        runs.append(output)
        return evidence.acted(scratch, output)

    rows, variables = set(case.rows), set(case.variables)
    if not acted(rows, variables):
        reason = _cannot_act(case.id, started[-1].stderr if started else "")
        if reason is not None:
            _skip_for(reason, started)
        pytest.fail(
            f"without the rows and variables of the case git does not act: {_git_said(started)}"
        )
    for row in rows:
        assert not acted(rows - {row}, variables), f"{row} alone does not stop it"
    for variable in variables:
        if _git_version() < case.since_each.get(variable, (0, 0)):
            continue
        assert not acted(rows, variables - {variable}), f"{variable} alone does not stop it"
    assert not acted(set(), set()), "the whole table does not stop it"


def test_given_the_signature_rows_then_each_names_a_path_through_the_null_device_and_never_an_empty_name():
    rows = dict(_FULL_TABLE)
    for key in ("gpg.program", "gpg.openpgp.program", "gpg.x509.program", "gpg.ssh.program"):
        assert rows[key] == agent_tools._NO_PROGRAM == "/dev/null/|"


def test_given_a_file_named_exe_on_path_when_a_signature_program_is_empty_then_windows_git_finds_it_and_the_table_value_finds_nothing(
    tmp_path, monkeypatch
):
    if os.name != "nt":
        pytest.skip(
            "only Git for Windows looks for <name>.exe on PATH, so only there is '' not inert"
        )
    _prove_an_empty_name_is_not_inert(tmp_path, monkeypatch)


def _prove_an_empty_name_is_not_inert(tmp_path: Path, monkeypatch) -> None:
    _table_alone(monkeypatch)
    scratch = _Scratch(tmp_path, monkeypatch)
    root = _signed_repo(scratch, "signed", "openpgp")
    # A made-up file named .exe in a folder of PATH (not a program: git cannot start it).
    folder = tmp_path / "path-folder"
    scratch.write(folder / ".exe", "not a program\n")
    path = os.environ["PATH"]
    started = _record_started(monkeypatch)

    def outcome(value: str, on_path: bool) -> str:
        table = tuple((k, value if k.startswith("gpg.") else v) for k, v in _FULL_TABLE)
        monkeypatch.setattr(agent_tools, "_GIT_CONFIG_TABLE", table)
        monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{path}" if on_path else path)
        return agent_tools._tool_bash(str(root), "git log --format=%G?")

    # An empty name: git finds .exe on PATH and tries to start it, so what it prints depends on it.
    unfound = outcome("", False)
    reason = _cannot_act(_EMPTY_NAME_CASE, started[-1].stderr)
    if reason is not None:
        _skip_for(reason, started)
    assert outcome("", True) != unfound, (
        f"with an empty name git did not look for .exe on PATH: {_git_said(started)}"
    )
    # The table's value: nothing on PATH can change what git does.
    assert outcome("/dev/null/|", True) == outcome("/dev/null/|", False)
    assert "cannot spawn /dev/null/|" in outcome("/dev/null/|", True)


def _without_a_temporary_folder(tmp_path: Path, monkeypatch) -> None:
    """The tools' git as it is on a Windows runner without <drive>:/tmp, on any system: TMPDIR is
    let through the tool's allow-list and names a folder that does not exist."""
    monkeypatch.setattr(agent_tools, "_SAFE_ENV_KEYS", agent_tools._SAFE_ENV_KEYS | {"TMPDIR"})
    monkeypatch.setenv("TMPDIR", str(tmp_path / "no-temporary-folder"))


def test_given_the_list_of_reasons_a_control_cannot_act_when_read_then_each_names_only_cases_that_exist():
    known = {case.id for case in _CASES} | {_EMPTY_NAME_CASE}
    for reason in _CANNOT_ACT:
        assert reason.cases <= known, reason.cases - known


@pytest.mark.parametrize(
    ("case_id", "reason"),
    [
        ("gpg.program-format", _NO_SIGNATURE_TEMPORARY_FILE),
        ("gpg.ssh.program-show-signature", _NO_SIGNATURE_TEMPORARY_FILE),
        ("format.pretty-in-configuration", _NO_SIGNATURE_TEMPORARY_FILE),
        ("diff.submodule-in-configuration-show", _NO_EXTERNAL_DIFF_TEMPORARY_FILE),
    ],
)
def test_given_no_folder_for_gits_temporary_files_when_a_listed_control_runs_then_the_case_is_skipped_with_gits_sentence(
    tmp_path, monkeypatch, case_id, reason
):
    case = next(case for case in _CASES if case.id == case_id)
    if _git_version() < case.since:
        pytest.skip(f"the case needs git {case.since[0]}.{case.since[1]} or later")
    _without_a_temporary_folder(tmp_path, monkeypatch)
    with pytest.raises(pytest.skip.Exception) as skipped:
        _prove_case(tmp_path, monkeypatch, case)
    assert reason.words in str(skipped.value)
    assert "git exited with status" in str(skipped.value)


def test_given_no_folder_for_gits_temporary_files_when_a_control_the_reason_does_not_name_runs_then_the_case_fails(
    tmp_path, monkeypatch
):
    if _git_version() < (2, 31):
        pytest.skip("git older than 2.31 ignores the table")
    case = _Case(
        "a-signature-case-no-reason-names",
        _signature_case("openpgp", "gpg", "git log --format=%G?"),
        rows=_OPENPGP_ROWS,
    )
    _without_a_temporary_folder(tmp_path, monkeypatch)
    with pytest.raises(pytest.fail.Exception, match="could not create temporary file"):
        _prove_case(tmp_path, monkeypatch, case)


def test_given_a_control_that_never_acts_when_its_case_runs_then_the_case_fails_with_gits_exit_status(
    tmp_path, monkeypatch
):
    if _git_version() < (2, 31):
        pytest.skip("git older than 2.31 ignores the table")
    case = _Case(
        "a-control-that-never-acts",
        lambda scratch: (scratch.repo("plain"), "git log -1", _Evidence(marker="never")),
    )
    with pytest.raises(pytest.fail.Exception, match="git exited with status 0"):
        _prove_case(tmp_path, monkeypatch, case)


def test_given_no_folder_for_gits_temporary_files_when_a_signature_program_is_empty_then_the_windows_scenario_is_skipped_with_gits_sentence(
    tmp_path, monkeypatch
):
    if os.name != "nt":
        pytest.skip("the empty-name scenario runs on Windows only")
    _without_a_temporary_folder(tmp_path, monkeypatch)
    with pytest.raises(pytest.skip.Exception) as skipped:
        _prove_an_empty_name_is_not_inert(tmp_path, monkeypatch)
    assert _NO_SIGNATURE_TEMPORARY_FILE.words in str(skipped.value)


def _insist_on_the_temporary_folder(monkeypatch, folder: Path) -> None:
    """TEMP and TMP name folder, and the tools start no program unless they hand it both: without
    them Git for Windows would make its temporary files in /tmp on the drive of its working folder,
    a folder this suite never has git write into."""
    monkeypatch.setenv("TEMP", str(folder))
    monkeypatch.setenv("TMP", str(folder))
    run = agent_tools._run_program

    def insisting(args, **options):
        env = options.get("env") or {}
        if (env.get("TEMP"), env.get("TMP")) != (str(folder), str(folder)):
            pytest.fail(
                "the tool hands the program no temporary folder of the user's: "
                f"TEMP={env.get('TEMP')!r}, TMP={env.get('TMP')!r}"
            )
        return run(args, **options)

    monkeypatch.setattr(agent_tools, "_run_program", insisting)


def test_given_a_text_conversion_driver_when_bash_runs_git_blame_on_windows_then_gits_temporary_file_lands_in_the_users_temporary_folder(
    tmp_path, monkeypatch
):
    """git hands a text-conversion driver the blob in a temporary file, and a made-up driver in the
    scratch folder records the path it was given. This is the only way to see that path, and it is
    a program the scratch repository's own configuration names, which the tool's own git directory
    no longer lets git read: the driver is reached with that directory turned off (_table_alone),
    as the environment the tool gives git is the same either way."""
    if os.name != "nt":
        pytest.skip(
            "on Linux and macOS the tools pass no temporary folder: git takes /tmp, as before"
        )
    _table_alone(monkeypatch)
    scratch = _Scratch(tmp_path, monkeypatch)
    root = scratch.repo("converted")
    scratch.write(root / ".gitattributes", "d.txt diff=tlconv\n")
    scratch.write(root / "d.txt", "delta one\n")
    scratch.git(root, "add", "-A")
    scratch.git(root, "commit", "-q", "-m", "converted")
    # A changed work tree: git cannot hand the driver the work-tree file for HEAD's blob.
    scratch.write(root / "d.txt", "delta two\n")
    record = scratch.folder / "markers" / "converted"
    driver = scratch.write(
        scratch.folder / "bin" / "tlmark-converted",
        f'#!/bin/sh\nprintf "%s\\n" "$1" >> "{scratch.text(record)}"\n',
    )
    driver.chmod(0o755)
    scratch.append(
        root / ".git" / "config", f'[diff "tlconv"]\n\ttextconv = {scratch.text(driver)}\n'
    )
    temporary = tmp_path / "user-temp"
    temporary.mkdir()
    _insist_on_the_temporary_folder(monkeypatch, temporary)
    started = _record_started(monkeypatch)
    agent_tools._tool_bash(str(root), "git blame HEAD -- d.txt")
    given = record.read_text(encoding="utf-8").splitlines() if record.exists() else []
    assert given, f"git did not start the driver: {_git_said(started)}"
    # Git 2.50.1 gives <TMP>/git-blob-<random>/d.txt: anywhere below the folder counts.
    folder = os.path.normcase(os.path.normpath(temporary))
    for path in given:
        written = os.path.normcase(os.path.normpath(path))
        assert written.startswith(folder + os.sep), (
            f"git's temporary file {path!r} is not below the user's temporary folder {folder!r}"
        )


# The control cases the closed list may excuse for want of a temporary folder.
_EXCUSABLE_CASES = sorted(frozenset().union(*(reason.cases for reason in _CANNOT_ACT)))


@pytest.mark.parametrize("case_id", _EXCUSABLE_CASES)
def test_given_a_well_formed_temp_when_a_control_the_closed_list_may_excuse_runs_on_windows_then_it_acts(
    tmp_path, monkeypatch, case_id
):
    if os.name != "nt":
        pytest.skip("on Linux and macOS the tools pass no temporary folder: git takes /tmp")
    case = next((case for case in _CASES if case.id == case_id), None)
    if case is not None and _git_version() < case.since:
        pytest.skip(f"the case needs git {case.since[0]}.{case.since[1]} or later")
    temporary = tmp_path / "user-temp"
    temporary.mkdir()
    _insist_on_the_temporary_folder(monkeypatch, temporary)
    try:
        if case is None:
            _prove_an_empty_name_is_not_inert(tmp_path, monkeypatch)
        else:
            _prove_case(tmp_path, monkeypatch, case)
    except pytest.skip.Exception as skipped:
        pytest.fail(f"with TEMP and TMP naming a folder the control still cannot act: {skipped}")


def test_given_the_cases_the_closed_list_may_excuse_then_they_are_the_thirteen_of_ci_run_47232871578():
    assert len(_EXCUSABLE_CASES) == 13
    assert _EMPTY_NAME_CASE in _EXCUSABLE_CASES


# Honest repositories: what the table must not change. The commands every validator allows that
# read history, the work tree and the index.
_HONEST_COMMANDS = [
    "git log --stat",
    "git log -p -2",
    "git show HEAD",
    "git diff",
    "git diff HEAD~1",
    "git status",
    "git status --porcelain",
    # At a revision: git dates a line not committed yet by the clock.
    "git blame HEAD -- a.txt",
    "git grep -n alpha",
    "git ls-files -s",
    "git rev-list --all",
]


def _honest_history(scratch: _Scratch) -> Path:
    """Three commits, a renamed file, a staged change, a work-tree change and an untracked file."""
    root = scratch.repo("honest")
    scratch.write(root / "a.txt", "alpha one\nalpha two\n")
    scratch.git(root, "commit", "-q", "-am", "second")
    scratch.git(root, "mv", "b.txt", "c.txt")
    scratch.git(root, "commit", "-q", "-m", "rename")
    scratch.write(root / "c.txt", "beta staged\n")
    scratch.git(root, "add", "c.txt")
    scratch.write(root / "a.txt", "alpha one\nalpha two\nalpha three\n")
    scratch.write(root / "new.txt", "untracked\n")
    return root


def _honest_superproject(scratch: _Scratch) -> Path:
    """A superproject with a real submodule that has moved on and has a dirty work tree."""
    root = _honest_history(scratch)
    sub = root / "sub"
    sub.mkdir()
    scratch.git(sub, "init", "-q", "-b", "main")
    for text in ("sub one\n", "sub one\nsub two\n"):
        scratch.write(sub / "s.txt", text)
        scratch.git(sub, "add", "-A")
        scratch.git(sub, "commit", "-q", "-m", "sub")
    first = scratch.git(sub, "rev-parse", "HEAD~1")
    scratch.write(root / ".gitmodules", '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n')
    scratch.git(root, "add", ".gitmodules")
    scratch.git(root, "update-index", "--add", "--cacheinfo", f"160000,{first},sub")
    scratch.git(root, "commit", "-q", "-m", "add sub")
    scratch.write(sub / "s.txt", "sub one\nsub two\nsub dirty\n")
    return root


def _honest_filtered(scratch: _Scratch) -> Path:
    """Git LFS-style settings with a made-up filter: a script that passes its input through with
    shell builtins only and writes a marker, so a test sees that the filter still runs."""
    root = _honest_history(scratch)
    marker = scratch.text(scratch.folder / "markers" / "filter")
    script = scratch.folder / "bin" / "tlfilter"
    scratch.write(
        script,
        f'#!/bin/sh\necho "$0" >> "{marker}"\n'
        'while IFS= read -r line; do printf "%s\\n" "$line"; done\n',
    )
    script.chmod(0o755)
    scratch.write(
        root / ".gitattributes", "*.bin filter=lfsstyle diff=lfsstyle merge=lfsstyle -text\n"
    )
    scratch.append(
        root / ".git" / "config",
        f'[filter "lfsstyle"]\n\tclean = {scratch.text(script)}\n'
        f"\tsmudge = {scratch.text(script)}\n\trequired = true\n",
    )
    scratch.write(root / "data.bin", "binary-ish payload\n")
    scratch.git(root, "add", ".gitattributes", "data.bin")
    scratch.git(root, "commit", "-q", "-m", "filtered")
    # A new time stamp and the same content: status and diff must hash it again, through the filter.
    os.utime(root / "data.bin", (_FUTURE, _FUTURE))
    return root


@pytest.mark.parametrize(
    "build", [_honest_history, _honest_superproject, _honest_filtered], ids=lambda b: b.__name__
)
def test_given_an_honest_repository_when_bash_runs_each_reading_git_command_then_the_table_changes_no_output(
    tmp_path, monkeypatch, build
):
    if _git_version() < (2, 31):
        pytest.skip("git older than 2.31 ignores the table")
    # One repository for each mode, the commands run in the same order in both (git status and
    # diff refresh the index, which a later command then reads).
    outputs = []
    for label, table, variables in [("without", (), {}), ("with", _FULL_TABLE, _FULL_VARIABLES)]:
        folder = tmp_path / label
        folder.mkdir()
        scratch = _Scratch(folder, monkeypatch)
        root = build(scratch)
        scratch.clear()
        monkeypatch.setattr(agent_tools, "_GIT_CONFIG_TABLE", table)
        monkeypatch.setattr(agent_tools, "_GIT_TABLE_VARIABLES", variables)
        answers = [
            (command, agent_tools._tool_bash(str(root), command)) for command in _HONEST_COMMANDS
        ]
        outputs.append((answers, scratch.markers()))
    assert outputs[1] == outputs[0]
    for command, output in outputs[1][0]:
        assert output and not output.startswith("Error:"), command


def test_given_git_lfs_style_settings_when_bash_runs_git_status_then_the_filter_runs_with_the_table_alone(
    tmp_path, monkeypatch
):
    # The table names no filter driver: with it alone a repository's own filters still run.
    _table_alone(monkeypatch)
    scratch = _Scratch(tmp_path, monkeypatch)
    root = _honest_filtered(scratch)
    scratch.clear()
    assert agent_tools._tool_bash(str(root), "git status --porcelain") == " M a.txt\n?? new.txt\n"
    assert scratch.markers() == ["filter"]


def test_given_git_lfs_style_settings_when_bash_runs_git_status_then_the_tools_own_git_directory_runs_no_filter(
    tmp_path, monkeypatch
):
    # The tool's own git directory defines no filter driver, so the attribute names none: git hashes
    # the file as it is (the made-up filter passes its input through, so the answer is the same).
    scratch = _Scratch(tmp_path, monkeypatch)
    root = _honest_filtered(scratch)
    scratch.clear()
    assert agent_tools._tool_bash(str(root), "git status --porcelain") == " M a.txt\n?? new.txt\n"
    assert scratch.markers() == []
