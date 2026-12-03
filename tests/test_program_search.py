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
"""

import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from threatlint.kernel import program_search

VARIABLE = "NoDefaultCurrentDirectoryInExePath"
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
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
