"""Feature: a program that a reviewed repository brings with it is never started by its bare name.

On Windows, CreateProcess (Python's subprocess) looks for a program named without a folder ("git") in the Python
process's own current folder before PATH, so running the command line from inside a repository that holds its own
git.exe would run that file with the user's rights. shutil.which can likewise answer with a file in the current
folder. macOS and Linux search the current folder only when PATH names it.

The package sets NoDefaultCurrentDirectoryInExePath at its first import, which makes Windows search PATH only;
each standalone script sets it in the same three lines; every environment written from an allow-list for a child
keeps it (threatlint.kernel.program_search.with_program_search).

The observable is "it started" against "not found": a copy of hostname.exe under a made-up name
(tl-probe-<random>.exe, on no PATH) in the test's own temporary folder. A real program's name is never planted.
Each child starts with the variable removed, because a shell such as Git Bash exports it.

A relative PATH entry (".", "rel\\bin", an empty one) names a folder below whatever folder its reader works in:
CreateProcess joins it to this process's current folder, subprocess on macOS and Linux to the child's working
folder, both the reviewed root when the command line runs there. The scenarios for it plant the program the review
tools start (grep, git) under its own name in such a folder of the test's own temporary folder: on Windows a copy
of System32's find.exe (a read-only text search, whose header line of dashes shows in the reply), elsewhere a shell
script whose whole effect is to write a marker file there.
"""

import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools, git_shadow
from threatlint.kernel import program_search

VARIABLE = "NoDefaultCurrentDirectoryInExePath"
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
WINDOWS = sys.platform == "win32"
# The line-endings reader itself, captured before tests/conftest.py replaces it for every test.
READ_USER_LINE_ENDINGS = agent_tools._read_user_line_endings
# The variable every reduced child environment carries on this platform.
EXPECTED = "1" if sys.platform == "win32" else None
WINDOWS_ONLY = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows only: macOS and Linux never search the current folder for a bare program name",
)


@pytest.fixture
def planted(tmp_path):
    """(folder, name): a copy of hostname.exe named tl-probe-<random>.exe, removed after the test."""
    name = f"tl-probe-{secrets.token_hex(4)}"
    program = tmp_path / f"{name}.exe"
    shutil.copyfile(Path(os.environ["SYSTEMROOT"], "System32", "hostname.exe"), program)
    yield tmp_path, name
    program.unlink(missing_ok=True)


def _without_variable():
    return {key: value for key, value in os.environ.items() if key.upper() != VARIABLE.upper()}


def _start_by_bare_name(folder, name, preamble=""):
    """What an isolated Python child, whose own current folder is `folder`, saw when it started `name`."""
    code = (
        preamble
        + "import subprocess\n"
        + "try:\n"
        + f"    subprocess.run([{name!r}], capture_output=True, check=False)\n"
        + "    print('started')\n"
        + "except FileNotFoundError:\n"
        + "    print('not found')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=folder,
        env=_without_variable(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip().splitlines()[-1]


@WINDOWS_ONLY
def test_given_the_package_imported_first_when_python_starts_a_program_only_in_its_folder_then_it_is_not_found(
    planted,
):
    folder, name = planted
    preamble = f"import sys\nsys.path.insert(0, {str(SRC)!r})\nimport threatlint\n"
    assert _start_by_bare_name(folder, name, preamble) == "not found"


@WINDOWS_ONLY
def test_given_a_program_only_in_the_process_folder_when_python_starts_its_bare_name_then_it_starts(
    planted,
):
    """Control: a child that neither imports the package nor has the variable starts it, so the variable is the
    cause."""
    folder, name = planted
    assert _start_by_bare_name(folder, name) == "started"


def _variable_after_import(tmp_path, start=None):
    env = _without_variable()
    if start is not None:
        env[VARIABLE] = start
    code = (
        f"import os, sys\nsys.path.insert(0, {str(SRC)!r})\nimport threatlint\n"
        f"print(os.environ.get({VARIABLE!r}, '<absent>'))\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_given_a_process_without_the_variable_when_the_package_is_imported_then_it_is_set_on_windows_only(
    tmp_path,
):
    assert _variable_after_import(tmp_path) == ("1" if sys.platform == "win32" else "<absent>")


def test_given_a_value_the_user_set_when_the_package_is_imported_then_that_value_is_kept(tmp_path):
    assert _variable_after_import(tmp_path, "0") == "0"


# The three lines every standalone script and the package's __init__ carry, byte for byte.
BLOCK = (
    "# Windows: start programs from PATH only, never from the current folder (docs/development.md).\n"
    'if os.name == "nt":\n'
    '    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")\n'
)
CARRIERS = (
    "src/threatlint/__init__.py",
    ".github/scripts/appsec_api.py",
    ".github/scripts/create_issues.py",
    ".github/scripts/post_pr_comment.py",
    ".github/scripts/security_scanner_fix.py",
    ".github/scripts/security_scanner_pr.py",
    "src/threatlint/data/scripts/appsec_api.py",
    "src/threatlint/data/scripts/security_scanner_fix.py",
    "src/threatlint/data/scripts/security_scanner_pr.py",
    "scripts/bench.py",
    "scripts/format_proof.py",
)
STANDALONE_FOLDERS = (
    ".github/scripts",
    ".claude/scripts",
    "src/threatlint/data/scripts",
    "scripts",
    "ci",
)
_START = re.compile(r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\b")


def test_given_each_carrier_when_read_then_the_block_stands_once_at_module_level_before_any_start():
    wrong = []
    for name in CARRIERS:
        text = (ROOT / name).read_text(encoding="utf-8")
        at = text.find(BLOCK)
        start = _START.search(text)
        if (
            text.count(BLOCK) != 1
            or (at > 0 and text[at - 1] != "\n")
            or (start and start.start() < at)
        ):
            wrong.append(name)
    assert wrong == [], (
        "each needs the three-line block once, at column 0, before any subprocess call"
    )


def test_given_the_standalone_script_folders_when_scanned_then_every_script_that_imports_subprocess_carries_it():
    found = [
        path.relative_to(ROOT).as_posix()
        for folder in STANDALONE_FOLDERS
        for path in sorted((ROOT / folder).glob("*.py"))
        if re.search(
            r"^\s*(?:import subprocess|from subprocess import)", path.read_text("utf-8"), re.M
        )
    ]
    assert [name for name in found if name not in CARRIERS] == []


def test_given_windows_and_an_env_without_the_variable_when_it_is_applied_then_a_copy_holds_it():
    env = {"PATH": r"C:\Windows\System32"}
    assert program_search.with_program_search(env, "win32") == {**env, VARIABLE: "1"}
    assert env == {"PATH": r"C:\Windows\System32"}


def test_given_windows_and_the_variable_in_another_case_when_it_is_applied_then_the_env_is_unchanged():
    env = {"PATH": r"C:\bin", VARIABLE.upper(): "0"}
    assert program_search.with_program_search(env, "win32") == env


def test_given_macos_or_linux_when_it_is_applied_then_the_env_is_unchanged():
    for platform in ("darwin", "linux"):
        assert program_search.with_program_search({"PATH": "/usr/bin"}, platform) == {
            "PATH": "/usr/bin"
        }


def test_given_a_parent_env_when_codex_and_copilot_build_their_allow_list_envs_then_they_hold_the_variable_on_windows():
    from threatlint import codex_cli, copilot_cli

    source = {"PATH": "/usr/bin", "HOME": "/home/reviewer"}
    assert codex_cli.child_env(source).get(VARIABLE) == EXPECTED
    assert copilot_cli.child_env(source).get(VARIABLE) == EXPECTED


def test_given_the_bash_tool_when_it_starts_git_in_a_repository_then_its_allow_list_env_holds_the_variable_on_windows(
    tmp_path, monkeypatch
):
    from threatlint import agent_tools

    seen = []

    def run(argv, **options):
        seen.append(options)
        return subprocess.CompletedProcess(argv, 0, "ok", "")

    monkeypatch.setattr(agent_tools.subprocess, "run", run)
    assert agent_tools._tool_bash(str(tmp_path), "git status") == "ok"
    assert seen[0]["env"].get(VARIABLE) == EXPECTED


def test_given_the_docker_runner_when_it_runs_docker_then_its_allow_list_env_holds_the_variable_on_windows():
    from threatlint import runtime_env

    seen = []

    def runner(argv, **options):
        seen.append(options)
        return subprocess.CompletedProcess(argv, 0, "", "")

    runtime_env.DockerProvider(runner=runner)._docker(["version"])
    assert seen[0]["env"].get(VARIABLE) == EXPECTED


def test_given_compose_discovery_when_it_runs_docker_compose_then_its_allow_list_env_holds_the_variable_on_windows(
    tmp_path, monkeypatch
):
    from threatlint import runtime_discovery

    seen = []

    def run(argv, **options):
        seen.append(options)
        return subprocess.CompletedProcess(argv, 1, "", "synthetic failure")

    monkeypatch.setattr(runtime_discovery.shutil, "which", lambda name: "/synthetic/docker")
    monkeypatch.setattr(runtime_discovery.subprocess, "run", run)
    with pytest.raises(Exception):
        runtime_discovery.compose_services(str(tmp_path), str(tmp_path / "compose.yml"), {})
    assert seen[0]["env"].get(VARIABLE) == EXPECTED


@WINDOWS_ONLY
def test_given_an_empty_path_entry_when_shutil_which_looks_up_a_bare_name_then_it_answers_the_current_folder(
    planted, monkeypatch
):
    """The standard library as it is: the variable alone does not stop an empty PATH entry (a trailing ";"), which is
    why every product lookup goes through program_search.find_program."""
    folder, name = planted
    monkeypatch.chdir(folder)
    monkeypatch.setenv(VARIABLE, "1")
    monkeypatch.setenv("PATH", os.environ["PATH"] + os.pathsep)
    found = shutil.which(name)
    assert found is not None
    assert Path(found).resolve().parent == folder.resolve()


@WINDOWS_ONLY
def test_given_an_empty_path_entry_when_find_program_looks_up_a_program_only_in_the_current_folder_then_none(
    planted, monkeypatch
):
    folder, name = planted
    monkeypatch.chdir(folder)
    monkeypatch.setenv("PATH", os.environ["PATH"] + os.pathsep)
    assert program_search.find_program(name, shutil.which) is None


@WINDOWS_ONLY
def test_given_the_variable_absent_when_find_program_looks_up_then_the_current_folder_is_still_skipped(
    planted, monkeypatch
):
    folder, name = planted
    monkeypatch.chdir(folder)
    monkeypatch.delenv(VARIABLE, raising=False)
    assert program_search.find_program(name, shutil.which) is None


@WINDOWS_ONLY
def test_given_a_copy_in_the_current_folder_and_one_on_path_when_find_program_looks_up_then_the_path_one_wins(
    planted, monkeypatch, tmp_path_factory
):
    folder, name = planted
    elsewhere = tmp_path_factory.mktemp("on-path")
    shutil.copyfile(folder / f"{name}.exe", elsewhere / f"{name}.exe")
    monkeypatch.chdir(folder)
    monkeypatch.delenv(VARIABLE, raising=False)
    monkeypatch.setenv("PATH", os.pathsep.join(["", str(elsewhere), os.environ["PATH"]]))
    found = program_search.find_program(name, shutil.which)
    assert found is not None and Path(found).resolve().parent == elsewhere.resolve()


@WINDOWS_ONLY
def test_given_path_that_names_the_current_folder_when_find_program_looks_up_then_that_folder_counts(
    planted, monkeypatch
):
    folder, name = planted
    monkeypatch.chdir(folder)
    monkeypatch.setenv("PATH", os.pathsep.join([str(folder), os.environ["PATH"]]))
    found = program_search.find_program(name, shutil.which)
    assert found is not None and Path(found).resolve().parent == folder.resolve()


def test_given_a_lookup_that_answers_elsewhere_when_find_program_asks_it_then_that_answer_is_returned():
    assert program_search.find_program("git", lambda name: f"/synthetic/{name}") == "/synthetic/git"
    assert program_search.find_program("git", lambda name: None) is None
    assert program_search.find_program("git", lambda name: "synthetic-git") == "synthetic-git"


def test_given_macos_or_linux_when_find_program_looks_up_then_the_lookup_answers_unchanged(
    tmp_path,
):
    (tmp_path / "tool").write_text("", encoding="utf-8")
    answer = str(tmp_path / "tool")
    for platform in ("darwin", "linux"):
        assert program_search.find_program("tool", lambda name: answer, platform=platform) == answer


def _direct_which_calls():
    """(file, line) of every call of shutil.which itself in the package; passing it as a reference is fine."""
    import ast

    found = []
    for path in sorted((SRC / "threatlint").rglob("*.py")):
        if "data" in path.relative_to(SRC / "threatlint").parts:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            func = node.func if isinstance(node, ast.Call) else None
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "which"
                and isinstance(func.value, ast.Name)
                and func.value.id == "shutil"
            ):
                found.append(f"{path.relative_to(ROOT).as_posix()}:{node.lineno}")
    return found


def test_given_the_package_when_its_calls_are_read_then_no_module_calls_shutil_which_directly():
    assert _direct_which_calls() == [], "use find_program(name, shutil.which)"


# --- PATH entries that name a folder below the working folder --------------------------------------------------

RELATIVE_FOLDER = os.path.join("rel", "bin")
# The header line find.exe writes before the lines it found in a file.
DASHES = "----------"


def _plant(folder: Path, name: str, marker: Path) -> Path:
    """name as a program in folder: on Windows a copy of System32's find.exe, elsewhere a shell script that
    only appends a line to marker (both in the test's own temporary folder)."""
    folder.mkdir(parents=True, exist_ok=True)
    if WINDOWS:
        program = folder / f"{name}.exe"
        shutil.copyfile(Path(os.environ["SYSTEMROOT"], "System32", "find.exe"), program)
    else:
        program = folder / name
        program.write_text(f"#!/bin/sh\necho ran >> {shlex.quote(str(marker))}\n", encoding="utf-8")
        program.chmod(0o755)
    return program


@pytest.fixture
def relative_path_root(tmp_path, monkeypatch):
    """A scratch root that holds rel/bin/grep and rel/bin/git, with rel/bin as the first entry of PATH and the
    root as this process's current folder (monkeypatch restores both). ran(reply) says whether a planted program
    ran: on Windows find.exe's header line shows in the reply, elsewhere the marker file exists."""
    root = tmp_path / "root"
    root.mkdir()
    # find.exe takes its first argument as the search string: "token" for grep, "--no-pager" for git.
    (root / "a.txt").write_text("alpha token\n--no-pager line\n", encoding="utf-8")
    marker = tmp_path / "planted-program-ran"
    for name in ("grep", "git"):
        _plant(root / RELATIVE_FOLDER, name, marker)
    monkeypatch.setenv("PATH", os.pathsep.join([RELATIVE_FOLDER, os.environ.get("PATH", "")]))
    monkeypatch.chdir(root)

    def ran(reply: str) -> bool:
        return DASHES in reply if WINDOWS else marker.exists()

    return SimpleNamespace(root=root, ran=ran)


# Each start of a program by its bare name in the command line's review tools, by its reply.
TOOL_STARTS = {
    "bash-grep": lambda root: agent_tools._tool_bash(str(root), "grep token a.txt"),
    "bash-git": lambda root: agent_tools._tool_bash(str(root), "git log -- a.txt"),
    "grep-tool": lambda root: agent_tools._tool_grep(str(root), "token", "a.txt"),
}


@pytest.mark.parametrize("start", TOOL_STARTS)
def test_given_a_first_path_entry_relative_to_the_root_that_holds_the_program_when_a_review_tool_starts_it_then_the_planted_program_starts(
    relative_path_root, start
):
    reply = TOOL_STARTS[start](relative_path_root.root)
    assert relative_path_root.ran(reply), reply


@pytest.mark.parametrize(
    ("start", "name"), [("bash-grep", "grep"), ("bash-git", "git"), ("grep-tool", "grep")]
)
def test_given_no_searched_folder_that_holds_the_program_when_a_review_tool_starts_it_then_the_reply_is_the_missing_program_error(
    tmp_path, monkeypatch, start, name
):
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.txt").write_text("alpha token\n", encoding="utf-8")
    empty = tmp_path / "no-programs"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    monkeypatch.chdir(root)
    # What subprocess raises when no folder it searches holds the program, through the tools' "Error: " text:
    # CreateProcess's message on Windows (System32 and the other folders it searches hold neither), the C
    # library's elsewhere.
    expected = (
        "Error: [WinError 2] The system cannot find the file specified"
        if WINDOWS
        else f"Error: [Errno 2] No such file or directory: '{name}'"
    )
    assert TOOL_STARTS[start](root) == expected


def _path_after_import(tmp_path, value):
    """PATH (or <absent>) in an isolated Python child started with PATH=value once it has imported the package."""
    env = {key: item for key, item in os.environ.items() if key.upper() != "PATH"}
    env["PATH"] = value
    code = (
        f"import os, sys\nsys.path.insert(0, {str(SRC)!r})\nimport threatlint\n"
        "print(os.environ.get('PATH', '<absent>'))\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_given_path_with_relative_and_empty_entries_when_the_package_is_imported_then_path_is_left_as_it_is(
    tmp_path,
):
    value = os.pathsep.join(["rel", "", str(tmp_path / "made-up-program-folder"), "."])
    assert _path_after_import(tmp_path, value) == value


def test_given_path_with_relative_entries_only_when_the_package_is_imported_then_path_is_left_as_it_is(
    tmp_path,
):
    value = os.pathsep.join([".", RELATIVE_FOLDER, ""])
    assert _path_after_import(tmp_path, value) == value


def test_given_a_program_only_below_a_relative_path_entry_when_find_program_looks_it_up_then_it_answers_that_relative_file(
    tmp_path, monkeypatch
):
    name = f"tl-probe-{secrets.token_hex(4)}"
    _plant(tmp_path / RELATIVE_FOLDER, name, tmp_path / "planted-program-ran")
    monkeypatch.setenv("PATH", os.pathsep.join([RELATIVE_FOLDER, os.environ.get("PATH", "")]))
    monkeypatch.chdir(tmp_path)
    found = program_search.find_program(name, shutil.which)
    assert found is not None and not os.path.isabs(found)


def _environments_started(monkeypatch) -> list[dict[str, str]]:
    """The environment of every program the Bash tool starts from now on, through the _run_program seam;
    nothing starts, and each program answers "ok"."""
    environments = []

    def run(args, **options):
        environments.append(options["env"])
        return SimpleNamespace(stdout="ok", stderr="", returncode=0)

    monkeypatch.setattr(agent_tools, "_run_program", run)
    return environments


def test_given_a_relative_first_path_entry_when_the_bash_tool_starts_programs_then_each_environment_keeps_it(
    tmp_path, monkeypatch
):
    (tmp_path / "a.txt").write_text("alpha\n", encoding="utf-8")
    monkeypatch.setenv("PATH", os.pathsep.join(["rel", os.environ.get("PATH", "")]))
    environments = _environments_started(monkeypatch)
    for command in ("cat a.txt", "git status"):
        assert agent_tools._tool_bash(str(tmp_path), command) == "ok"
    assert [env["PATH"].split(os.pathsep)[0] for env in environments] == ["rel", "rel"]


def test_given_a_relative_first_path_entry_when_the_line_endings_reader_starts_git_then_its_environment_keeps_it(
    monkeypatch,
):
    seen = []

    def run(args, **options):
        seen.append(options["env"])
        return subprocess.CompletedProcess(args, 1, b"", b"")

    monkeypatch.setattr(agent_tools.subprocess, "run", run)
    environ = {"PATH": os.pathsep.join(["rel", os.environ.get("PATH", "")])}
    assert READ_USER_LINE_ENDINGS(environ) == ()
    assert seen[0]["PATH"].split(os.pathsep)[0] == "rel"


def test_given_a_relative_first_path_entry_when_the_git_builder_writes_its_gits_environment_then_it_keeps_it(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("PATH", os.pathsep.join(["rel", os.environ.get("PATH", "")]))
    assert git_shadow._git_env(str(tmp_path))["PATH"].split(os.pathsep)[0] == "rel"
