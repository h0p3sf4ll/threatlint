"""Feature: a Python child of the command line does not import modules from its working folder.

"threatlint run --targets-file" reviews each scope in a child started as sys.executable -m
threatlint, without a cwd: the child's working folder is the folder the command line runs in,
usually the repository under review. A Python started with -m puts that folder first on sys.path.
These scenarios build the child's command with child_command, check that run_child leaves cwd
unset, and run the real interpreter with the same interpreter options (everything before -m) and
environment in a temporary folder that holds a made-up tl_probe_<hex> module.

The tools the command line starts (Semgrep, the AWS CLI, git and others) get their environment
from tls.tool_env(), and a scanner engine runs with the scanned repository as its working folder.
Such a tool is often a Python console script, which honours PYTHONPATH, so the last scenarios
start a stand-in Python through the engine runner with that environment.
"""

import os
import secrets
import subprocess
import sys
from pathlib import Path

from threatlint import agent_batch, tls
from threatlint.cli import build_parser
from threatlint.security_scanner import engines


def _batch_arguments(tmp_path):
    targets = tmp_path / "targets.json"
    targets.write_text('["src/auth"]', encoding="utf-8")
    return build_parser().parse_args(
        [
            "run",
            "auth-review",
            "--targets-file",
            str(targets),
            "--output-dir",
            str(tmp_path / "reports"),
        ]
    )


def _replay(command, environment, folder, code):
    options = command[1 : command.index("-m")]
    return subprocess.run(
        [sys.executable, *options, "-c", code],
        cwd=folder,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_given_a_batch_scope_when_its_child_is_started_then_no_working_folder_is_set(tmp_path):
    command, environment = agent_batch.child_command(
        _batch_arguments(tmp_path), "src/auth", tmp_path / "scope-001"
    )
    started = {}

    def popen(args, **kwargs):
        # Records the start, then runs a child of this test that does nothing, with the same
        # options, so run_child's own wait and clean-up act only on that child.
        started.update(kwargs, args=args)
        return subprocess.Popen([sys.executable, "-c", "pass"], **kwargs)

    (tmp_path / "scope-001").mkdir()
    agent_batch.run_child(
        command, environment, tmp_path / "scope-001", _NeverCancelled(), popen=popen
    )
    assert started["args"] == command
    assert "cwd" not in started


class _NeverCancelled:
    def is_set(self):
        return False

    def wait(self, _timeout):
        return False


# The child is started as python -P -m threatlint, so a made-up module in its working folder is
# not found there.
def test_given_a_made_up_module_in_the_working_folder_when_a_batch_child_starts_then_it_is_not_imported(
    tmp_path,
):
    command, environment = agent_batch.child_command(
        _batch_arguments(tmp_path), "src/auth", tmp_path / "scope-001"
    )
    assert command[1:4] == ["-P", "-m", "threatlint"]
    folder = tmp_path / "working-folder"
    folder.mkdir()
    name = f"tl_probe_{secrets.token_hex(6)}"
    (folder / f"{name}.py").write_text("", encoding="utf-8")
    result = _replay(command, environment, folder, f"import {name}; print({name}.__file__)")
    assert result.returncode != 0
    assert f"ModuleNotFoundError: No module named '{name}'" in result.stderr


# -P leaves out only the folder Python itself would put first. Python makes every PYTHONPATH entry
# absolute against the working folder, so an empty or "." entry names that folder too.
def _probe(folder):
    name = f"tl_probe_{secrets.token_hex(6)}"
    (folder / f"{name}.py").write_text("", encoding="utf-8")
    return name


def _batch_child_with_pythonpath(tmp_path, monkeypatch, entries):
    other = tmp_path / "other-folder"
    other.mkdir(exist_ok=True)
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([*entries, str(other)]))
    command, environment = agent_batch.child_command(
        _batch_arguments(tmp_path), "src/auth", tmp_path / "scope-001"
    )
    return command, environment, other


def test_given_a_pythonpath_with_an_empty_or_dot_entry_when_a_batch_child_starts_then_it_does_not_import_from_the_working_folder(
    tmp_path, monkeypatch
):
    folder = tmp_path / "working-folder"
    folder.mkdir()
    name = _probe(folder)
    # The child's working folder is the one the command line runs in.
    monkeypatch.chdir(folder)
    for entries in ([""], ["."], ["", "."]):
        command, environment, _other = _batch_child_with_pythonpath(tmp_path, monkeypatch, entries)
        result = _replay(command, environment, folder, f"import {name}; print({name}.__file__)")
        assert result.returncode != 0, (entries, result.stdout)
        assert f"ModuleNotFoundError: No module named '{name}'" in result.stderr


def test_given_a_pythonpath_with_an_absolute_folder_when_a_batch_child_starts_then_a_module_there_is_imported(
    tmp_path, monkeypatch
):
    command, environment, other = _batch_child_with_pythonpath(tmp_path, monkeypatch, [""])
    name = _probe(other)
    folder = tmp_path / "working-folder"
    folder.mkdir()
    result = _replay(command, environment, folder, f"import {name}; print({name}.__file__)")
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.strip()).resolve() == (other / f"{name}.py").resolve()


# A relative entry such as src names a folder below the working folder, as the command line itself
# read it at start-up (python -m threatlint with PYTHONPATH=src, from a checkout): the child still
# finds a module there.
def test_given_a_pythonpath_with_a_relative_subfolder_when_a_batch_child_starts_then_a_module_there_is_imported(
    tmp_path, monkeypatch
):
    folder = tmp_path / "working-folder"
    (folder / "pkgs").mkdir(parents=True)
    name = _probe(folder / "pkgs")
    monkeypatch.chdir(folder)
    command, environment, _other = _batch_child_with_pythonpath(tmp_path, monkeypatch, ["pkgs"])
    result = _replay(command, environment, folder, f"import {name}; print({name}.__file__)")
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.strip()).resolve() == (folder / "pkgs" / f"{name}.py").resolve()


def _tool_environment(tmp_path, monkeypatch, entries):
    """tool_env() with a PYTHONPATH of entries and an absolute folder of the test after them."""
    # No CA bundle: tool_env must not build or cache a real one under the developer's home.
    monkeypatch.setattr(tls, "ca_bundle", lambda: None)
    other = tmp_path / "other-folder"
    other.mkdir(exist_ok=True)
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([*entries, str(other)]))
    return tls.tool_env(), other


def _engine_child(root, environment, code):
    """A stand-in Python tool started by the engine runner in root, as an engine is started."""
    return engines._run([sys.executable, "-P", "-c", code], str(root), environment)


def test_given_a_pythonpath_with_an_empty_or_dot_entry_when_tool_env_is_built_then_only_the_absolute_folder_is_kept(
    tmp_path, monkeypatch
):
    cli_folder = tmp_path / "cli-folder"
    cli_folder.mkdir()
    monkeypatch.chdir(cli_folder)
    for entries in ([""], ["."], ["", "."]):
        environment, other = _tool_environment(tmp_path, monkeypatch, entries)
        assert environment["PYTHONPATH"] == str(other), entries


def test_given_no_pythonpath_when_tool_env_is_built_then_none_is_added(monkeypatch):
    monkeypatch.setattr(tls, "ca_bundle", lambda: None)
    monkeypatch.delenv("PYTHONPATH", raising=False)
    assert "PYTHONPATH" not in tls.tool_env()
    assert "PYTHONPATH" not in tls.tool_env({"OTHER": "unchanged"})


def test_given_a_pythonpath_with_an_empty_or_dot_entry_when_an_engine_starts_in_the_scanned_repository_then_it_does_not_import_from_there(
    tmp_path, monkeypatch
):
    root = tmp_path / "scanned-repository"
    root.mkdir()
    name = _probe(root)
    cli_folder = tmp_path / "cli-folder"
    cli_folder.mkdir()
    monkeypatch.chdir(cli_folder)
    for entries in ([""], ["."]):
        environment, _other = _tool_environment(tmp_path, monkeypatch, entries)
        result = _engine_child(root, environment, f"import {name}; print({name}.__file__)")
        assert result.returncode != 0, (entries, result.stdout)


# A relative entry names a folder below the command line's own working folder, as the command line
# read it at start-up, not one below the scanned repository the engine runs in.
def test_given_a_pythonpath_with_a_relative_subfolder_when_an_engine_starts_in_the_scanned_repository_then_the_folder_of_the_command_line_is_used(
    tmp_path, monkeypatch
):
    cli_folder = tmp_path / "cli-folder"
    (cli_folder / "pkgs").mkdir(parents=True)
    root = tmp_path / "scanned-repository"
    (root / "pkgs").mkdir(parents=True)
    name = _probe(cli_folder / "pkgs")
    (root / "pkgs" / f"{name}.py").write_text("", encoding="utf-8")
    monkeypatch.chdir(cli_folder)
    environment, _other = _tool_environment(tmp_path, monkeypatch, ["pkgs"])
    result = _engine_child(root, environment, f"import {name}; print({name}.__file__)")
    assert result.returncode == 0, result.stdout
    assert Path(result.stdout.strip()).resolve() == (cli_folder / "pkgs" / f"{name}.py").resolve()


def test_given_a_pythonpath_with_an_absolute_folder_when_an_engine_starts_then_a_module_there_is_imported(
    tmp_path, monkeypatch
):
    environment, other = _tool_environment(tmp_path, monkeypatch, [""])
    name = _probe(other)
    root = tmp_path / "scanned-repository"
    root.mkdir()
    result = _engine_child(root, environment, f"import {name}; print({name}.__file__)")
    assert result.returncode == 0, result.stdout
    assert Path(result.stdout.strip()).resolve() == (other / f"{name}.py").resolve()
