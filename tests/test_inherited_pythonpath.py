"""Feature: a program the command line starts gets no PYTHONPATH entry that names a working folder.

Python makes every PYTHONPATH entry absolute against the working folder of the process that reads
it, so an empty entry (a leading, doubled or trailing separator, as setx leaves them) or a relative
one such as "." names that folder. Many programs the command line starts are Python console
scripts (Semgrep, the AWS CLI v1, checkov, a user's own tool), and some run in another folder than
the command line's own: a reviewed repository (guard's git, the agent tools), a checkout in a
temporary folder. tls.tool_env cleans the value for the tools started through it; a start that
inherits os.environ or copies it does not go through tool_env.

Each scenario runs a fresh interpreter (sys.executable) in a folder of its own standing in for the
command line's working folder, imports the package, replaces subprocess.run with a recorder
(nothing real starts) and starts guard's git in a second folder standing in for a repository. It
reports the PYTHONPATH that start gives its child: its own env, or the inherited os.environ.
"""

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"

# Runs in the fresh interpreter: argv[1] is the repository folder.
_PROBE = """
import json, os, subprocess, sys
import threatlint.guard.cli as guard
starts = []
def record(argv, **options):
    env = options.get("env")
    starts.append({"program": argv[0], "cwd": options.get("cwd"),
                   "pythonpath": (os.environ if env is None else env).get("PYTHONPATH")})
    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
subprocess.run = record
guard._git(["status"], cwd=sys.argv[1])
print(json.dumps({"loaded": os.environ.get("PYTHONPATH"), "starts": starts}))
"""


def _command_line(tmp_path, pythonpath, *, cwd=None):
    """Runs the probe with PYTHONPATH set to pythonpath (removed when None); returns its report."""
    cli = cwd or tmp_path / "cli"
    repo = tmp_path / "repo"
    for folder in (cli, repo):
        folder.mkdir(exist_ok=True)
    env = {name: value for name, value in os.environ.items() if name.upper() != "PYTHONPATH"}
    if pythonpath is not None:
        env["PYTHONPATH"] = pythonpath
    result = subprocess.run(
        [sys.executable, "-c", _PROBE, str(repo)],
        cwd=cli,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout.strip().splitlines()[-1])
    assert [start["program"] for start in report["starts"]] == ["git"]
    assert report["starts"][0]["cwd"] == str(repo)
    return report


def test_given_a_pythonpath_with_an_empty_entry_the_package_folder_and_dot_when_guard_starts_git_in_a_repository_then_the_child_gets_the_package_folder_only(
    tmp_path,
):
    report = _command_line(tmp_path, os.pathsep.join(["", str(SRC), "."]))
    assert report["loaded"] == str(SRC)
    assert report["starts"][0]["pythonpath"] == str(SRC)


def test_given_a_relative_entry_other_than_the_working_folder_when_guard_starts_git_in_a_repository_then_the_child_gets_it_absolute_against_the_command_line_folder(
    tmp_path,
):
    report = _command_line(tmp_path, os.pathsep.join([str(SRC), "lib"]))
    expected = os.pathsep.join([str(SRC), str(tmp_path / "cli" / "lib")])
    assert report["starts"][0]["pythonpath"] == expected


def test_given_a_checkout_run_with_the_relative_pythonpath_src_when_a_child_imports_threatlint_from_another_folder_then_it_comes_from_the_checkout(
    tmp_path,
):
    report = _command_line(tmp_path, "src", cwd=SRC.parent)
    assert report["starts"][0]["pythonpath"] == str(SRC)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    result = subprocess.run(
        [sys.executable, "-c", "import threatlint; print(threatlint.__file__)"],
        cwd=elsewhere,
        env={**os.environ, "PYTHONPATH": report["starts"][0]["pythonpath"]},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.strip()).resolve() == (SRC / "threatlint" / "__init__.py").resolve()


def _function_tree(path: Path, name: str) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(found) == 1, f"{name} in {path}"
    return ast.dump(found[0], include_attributes=False)


def test_given_the_kernel_copy_of_child_pythonpath_when_its_syntax_tree_is_compared_with_tls_then_they_are_identical():
    # Kernel leaves cannot import each other (tests/test_architecture.py), so the rule has two copies.
    assert _function_tree(SRC / "threatlint" / "kernel" / "python_path.py", "child_pythonpath") == (
        _function_tree(SRC / "threatlint" / "tls.py", "child_pythonpath")
    )


def test_given_the_kernel_module_when_its_imports_are_read_then_it_imports_only_os():
    tree = ast.parse((SRC / "threatlint" / "kernel" / "python_path.py").read_text(encoding="utf-8"))
    imported = sorted(
        alias.name if isinstance(node, ast.Import) else node.module or ""
        for node in tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    )
    assert imported == ["__future__", "os"]


def test_given_a_pythonpath_of_absolute_folders_only_when_guard_starts_git_in_a_repository_then_the_child_gets_it_unchanged(
    tmp_path,
):
    value = os.pathsep.join([str(SRC), str(tmp_path / "made-up-python-folder")])
    report = _command_line(tmp_path, value)
    assert report["loaded"] == value
    assert report["starts"][0]["pythonpath"] == value
