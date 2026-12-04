"""Feature: the command line's Bash tool starts git without the user's system or global configuration.

A user's own configuration can define drivers that a reviewed folder's .gitattributes assigns (a
clean filter, a text-conversion driver), so the tool's git reads neither file, as the Workbench's
git does (GIT_CONFIG_NOSYSTEM=1, GIT_CONFIG_GLOBAL=<null device>). Decision 3 of the git isolation
(the owner, 2026-12-03): on Windows core.autocrlf and core.eol are read once from the user's own
configuration, closed values only, and reach the tool's git through the configuration of the
tool's own git directory, before the repository's own values, so the repository's own value still
wins.

Real git runs only in scratch repositories in each test's own temporary folder, with synthetic
system and global configuration files there; a marker script there is the only program named.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

# The reader itself, captured before tests/conftest.py replaces it for every test.
READ_USER_LINE_ENDINGS = agent_tools._read_user_line_endings
FUTURE = 2_000_000_000
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def scratch_env(folder: Path, **extra: str) -> dict[str, str]:
    """A neutral environment for the scratch folder's own git calls."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(folder / "home"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(folder / "empty-global"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Scratch Author",
        "GIT_AUTHOR_EMAIL": "author@scratch.invalid",
        "GIT_COMMITTER_NAME": "Scratch Author",
        "GIT_COMMITTER_EMAIL": "author@scratch.invalid",
    }
    for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if os.name == "nt" and key in os.environ:
            env[key] = os.environ[key]
    (folder / "home").mkdir(exist_ok=True)
    (folder / "empty-global").write_text("", encoding="utf-8")
    return {**env, **extra}


def git(cwd: Path, env: dict[str, str], *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    return result.stdout.decode()


def write(path: Path, data: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8", newline="\n")
    return path


def environments_started(monkeypatch) -> list[dict[str, str]]:
    """The environment of every program the tools start from now on; nothing starts."""
    environments = []

    def run(args, **options):
        environments.append(options["env"])
        return SimpleNamespace(stdout="ok", stderr="", returncode=0)

    monkeypatch.setattr(agent_tools, "_run_program", run)
    return environments


def test_given_a_git_command_when_bash_starts_git_then_it_reads_neither_system_nor_global_configuration(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "parent-global"))
    monkeypatch.delenv("GIT_CONFIG_NOSYSTEM", raising=False)
    environments = environments_started(monkeypatch)
    for command in ("git status", "cat a.txt"):
        agent_tools._tool_bash(str(tmp_path), command)
    git_env, cat_env = environments
    assert git_env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert git_env["GIT_CONFIG_GLOBAL"] == os.devnull
    assert "GIT_CONFIG_NOSYSTEM" not in cat_env and "GIT_CONFIG_GLOBAL" not in cat_env


@needs_git
def test_given_a_global_configuration_that_names_a_clean_filter_when_bash_runs_git_status_then_the_filter_does_not_start(
    tmp_path, monkeypatch
):
    env = scratch_env(tmp_path)
    root = tmp_path / "repo"
    root.mkdir()
    git(root, env, "init", "-q", "-b", "main")
    write(root / ".gitattributes", "*.dat filter=tluser\n")
    write(root / "data.dat", "payload\n")
    git(root, env, "add", "-A")
    git(root, env, "commit", "-q", "-m", "base")
    marker = (tmp_path / "markers" / "user-filter").as_posix()
    script = write(
        tmp_path / "bin" / "tlmark-user-filter",
        f'#!/bin/sh\necho "$0" >> "{marker}"\n'
        'while IFS= read -r line || [ -n "$line" ]; do printf "%s\\n" "$line"; done\n',
    )
    script.chmod(0o755)
    (tmp_path / "markers").mkdir()
    write(tmp_path / "home" / ".gitconfig", f'[filter "tluser"]\n\tclean = {script.as_posix()}\n')
    os.utime(root / "data.dat", (FUTURE, FUTURE))
    # Positive control: plain git that reads the home folder's configuration starts the filter.
    control = {key: value for key, value in env.items() if key != "GIT_CONFIG_GLOBAL"}
    git(root, control, "status", "--porcelain")
    if not (tmp_path / "markers" / "user-filter").exists():
        pytest.skip("plain git status does not start a filter of the global configuration here")
    (tmp_path / "markers" / "user-filter").unlink()
    os.utime(root / "data.dat", (FUTURE + 10, FUTURE + 10))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert agent_tools._tool_bash(str(root), "git status --porcelain") == ""
    assert not (tmp_path / "markers" / "user-filter").exists()


def configuration_files(tmp_path: Path, system: str, global_text: str) -> dict[str, str]:
    """An environment whose system and global configuration are synthetic files in tmp_path."""
    env = scratch_env(
        tmp_path,
        GIT_CONFIG_SYSTEM=str(write(tmp_path / "system-config", system)),
        GIT_CONFIG_GLOBAL=str(write(tmp_path / "global-config", global_text)),
    )
    del env["GIT_CONFIG_NOSYSTEM"]
    return env


@needs_git
@pytest.mark.parametrize(
    ("system", "global_text", "expected"),
    [
        ("[core]\n\tautocrlf = true\n", "", (("core.autocrlf", "true"),)),
        (
            "[core]\n\tautocrlf = true\n",
            "[core]\n\tautocrlf = input\n",
            (("core.autocrlf", "input"),),
        ),
        (
            "[core]\n\tAutoCRLF = Yes\n\teol = CRLF\n",
            "",
            (("core.autocrlf", "true"), ("core.eol", "crlf")),
        ),
        ("[core]\n\tautocrlf\n", "", (("core.autocrlf", "true"),)),
        (
            "[core]\n\teol = native\n",
            "[core]\n\tautocrlf = 0\n",
            (("core.autocrlf", "false"), ("core.eol", "native")),
        ),
        ("[core]\n\tautocrlf = sometimes\n\teol = cr\n", "", ()),
        ("[core]\n\tautocrlf = true\n", "[core]\n\tautocrlf = !tlmark\n", ()),
        ("[core]\n\tpager = tlmark\n\tfsmonitor = tlmark\n", "", ()),
        ("", "", ()),
    ],
    ids=[
        "system",
        "global-wins",
        "case-and-words",
        "valueless-autocrlf",
        "both-keys",
        "words-outside-the-closed-lists",
        "a-global-value-outside-the-list-unsets-it",
        "other-keys",
        "none",
    ],
)
def test_given_the_users_own_configuration_when_its_line_endings_are_read_then_only_closed_values_are_kept(
    tmp_path, system, global_text, expected
):
    assert READ_USER_LINE_ENDINGS(configuration_files(tmp_path, system, global_text)) == expected


@needs_git
def test_given_a_repository_and_command_scope_values_when_the_line_endings_are_read_then_only_system_and_global_count(
    tmp_path, monkeypatch
):
    env = configuration_files(tmp_path, "[core]\n\teol = lf\n", "")
    root = tmp_path / "repo"
    root.mkdir()
    git(root, env, "init", "-q")
    git(root, env, "config", "core.autocrlf", "input")
    # The process stands in the repository, and its environment holds a command-scope value.
    monkeypatch.chdir(root)
    env |= {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.eol", "GIT_CONFIG_VALUE_0": "crlf"}
    assert READ_USER_LINE_ENDINGS(env) == (("core.eol", "lf"),)


@pytest.mark.parametrize(
    "answer",
    [
        FileNotFoundError(2, "No such file or directory"),
        subprocess.TimeoutExpired(["git"], 30),
        SimpleNamespace(returncode=1, stdout=b""),
        SimpleNamespace(returncode=128, stdout=b"system\0core.autocrlf\ntrue\0"),
        SimpleNamespace(returncode=0, stdout=b"system\0core.autocrlf\ntrue\0" * 4000),
    ],
    ids=["no-git", "timeout", "nothing-set", "git-fails", "too-long"],
)
def test_given_a_git_that_cannot_answer_when_the_line_endings_are_read_then_both_keys_stay_unset(
    monkeypatch, answer
):
    def run(argv, **options):
        assert options["stdin"] is subprocess.DEVNULL
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(agent_tools.subprocess, "run", run)
    assert READ_USER_LINE_ENDINGS({"PATH": os.environ.get("PATH", "")}) == ()


def hand_made_repository(tmp_path: Path) -> Path:
    """A repository written by hand (no git starts): HEAD, a ref, empty object store, a config."""
    root = tmp_path / "repo"
    write(root / ".git" / "HEAD", "ref: refs/heads/main\n")
    write(root / ".git" / "refs" / "heads" / "main", "a" * 40 + "\n")
    write(root / ".git" / "config", "[core]\n\trepositoryformatversion = 0\n\tautocrlf = input\n")
    (root / ".git" / "objects").mkdir()
    return root


def test_given_the_users_line_endings_when_the_tools_own_git_directory_is_built_then_its_configuration_holds_them_before_the_repositorys_own(
    tmp_path, monkeypatch
):
    values = (("core.autocrlf", "true"), ("core.eol", "lf"))
    monkeypatch.setattr(agent_tools, "_read_user_line_endings", lambda environ: values)
    monkeypatch.setattr(agent_tools, "_READS_USER_LINE_ENDINGS", True)
    shadow = agent_tools._git_shadow_for(str(hand_made_repository(tmp_path)))
    config = (Path(shadow.generation) / "config").read_text(encoding="utf-8")
    user = config.index("\tautocrlf = true\n\teol = lf\n")
    assert user < config.index("\tautocrlf = input\n")


def test_given_another_system_than_windows_when_the_tools_git_starts_then_the_users_configuration_is_not_read(
    monkeypatch,
):
    read = []
    monkeypatch.setattr(agent_tools, "_read_user_line_endings", lambda environ: read.append(1))
    monkeypatch.setattr(agent_tools, "_READS_USER_LINE_ENDINGS", False)
    assert agent_tools._user_line_endings() == ()
    assert read == []


def test_given_two_git_calls_when_the_users_line_endings_are_set_then_they_are_read_once_and_reach_git_through_its_own_directory(
    tmp_path, monkeypatch
):
    calls = []

    def reader(environ):
        calls.append(environ)
        return (("core.autocrlf", "true"),)

    monkeypatch.setattr(agent_tools, "_read_user_line_endings", reader)
    monkeypatch.setattr(agent_tools, "_READS_USER_LINE_ENDINGS", True)
    root = hand_made_repository(tmp_path)
    environments = environments_started(monkeypatch)
    agent_tools._tool_bash(str(root), "git status")
    agent_tools._tool_bash(str(root), "git log -1")
    assert len(calls) == 1
    first, second = environments
    assert first["GIT_CONFIG_GLOBAL"] == second["GIT_CONFIG_GLOBAL"] == os.devnull
    assert first["GIT_DIR"] == second["GIT_DIR"]
    assert "\tautocrlf = true\n" in (Path(first["GIT_DIR"]) / "config").read_text(encoding="utf-8")


def crlf_checkout(tmp_path: Path, env: dict[str, str], repository_setting: str = "") -> Path:
    """A checkout made with core.autocrlf=true: LF in the object store, CRLF in the work tree, and
    a stat-dirty file, as an unpacked folder has."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, env, "init", "-q", "-b", "main")
    write(root / "a.txt", b"alpha one\r\nalpha two\r\n")
    git(root, env, "-c", "core.autocrlf=true", "add", "-A")
    git(root, env, "-c", "core.autocrlf=true", "commit", "-q", "-m", "base")
    if repository_setting:
        git(root, env, "config", "core.autocrlf", repository_setting)
    os.utime(root / "a.txt", (FUTURE, FUTURE))
    return root


@needs_git
@pytest.mark.parametrize(
    ("users", "repository", "expected"),
    [
        ("true", "", ""),
        ("", "", " M a.txt\n"),
        ("true", "false", " M a.txt\n"),
    ],
    ids=["the-users-autocrlf-applies", "without-it", "the-repositorys-own-value-wins"],
)
def test_given_a_crlf_checkout_when_bash_runs_git_status_then_the_users_autocrlf_applies_below_the_repositorys_own(
    tmp_path, monkeypatch, users, repository, expected
):
    env = scratch_env(tmp_path)
    root = crlf_checkout(tmp_path, env, repository)
    system = f"[core]\n\tautocrlf = {users}\n" if users else ""
    synthetic = configuration_files(tmp_path, system, "")
    monkeypatch.setattr(
        agent_tools, "_read_user_line_endings", lambda environ: READ_USER_LINE_ENDINGS(synthetic)
    )
    monkeypatch.setattr(agent_tools, "_READS_USER_LINE_ENDINGS", True)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert agent_tools._tool_bash(str(root), "git status --porcelain") == expected
