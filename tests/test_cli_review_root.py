"""Feature: the command line's run command chooses the folder its review tools are confined to.

cmd_run took that folder from git rev-parse --show-toplevel, run with the reviewed repository's
own configuration, so a .git/config with core.worktree chose where Read, Grep, Glob and Bash may
read (an enclosing folder, a sibling repository, any absolute path). The folder is now chosen
without git: the working folder when it holds a .git entry, else the nearest folder above it that
holds one (by lstat, as the git builder's classification looks), else the working folder as it
is. A user at a repository's top level, or in a folder below it, gets the folder git named before
for an honest repository. No model runs: a recorder stands in for the model call.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from threatlint import cli

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
WINDOWS = os.name == "nt"


@pytest.fixture
def git_env(tmp_path, monkeypatch):
    """git in the scratch folder, and the process's own git, read no system or global
    configuration and a private HOME."""
    home = tmp_path / "home"
    home.mkdir()
    empty = tmp_path / "empty-global"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_CEILING_DIRECTORIES"):
        monkeypatch.delenv(name, raising=False)
    return dict(os.environ)


def git(cwd: Path, env: dict, *args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def repository(base: Path, env: dict, name: str = "repo") -> Path:
    root = base / name
    (root / "src" / "deep").mkdir(parents=True)
    git(root, env, "init", "-q")
    return root


@pytest.fixture
def run_from(monkeypatch, tmp_path):
    """cmd_run started in a folder; answers the folder handed to the review tools."""
    seen: list[str] = []

    def run_model(spec, base_url, model, system_prompt, user_msg, repo_root, *rest, **kwargs):
        seen.append(repo_root)
        return "# Report\n"

    monkeypatch.setattr(cli, "_resolve_provider", lambda args: ("codex", None, ""))
    monkeypatch.setattr(cli, "_semgrep_version", lambda: "1.0")
    monkeypatch.setattr(cli, "_run_model", run_model)
    monkeypatch.setattr(cli, "_report_basename", lambda *args: "report")
    monkeypatch.setattr(cli, "_save_report", lambda *args: tmp_path / "report.md")

    def run(cwd: Path) -> str:
        monkeypatch.chdir(cwd)
        args = cli.build_parser().parse_args(
            ["run", "secrets-scan", "--provider", "codex", "--output-dir", str(tmp_path / "out")]
        )
        assert cli.cmd_run(args) == 0
        return seen[-1]

    return run


def as_git_writes(path: Path) -> str:
    real = os.path.realpath(path)
    return real.replace(os.sep, "/") if WINDOWS else real


@needs_git
@pytest.mark.parametrize("where", [".", "src", "src/deep"])
def test_given_an_honest_repository_when_run_starts_at_its_top_level_or_below_then_the_root_is_the_folder_git_names(
    tmp_path, git_env, run_from, where
):
    root = repository(tmp_path, git_env)
    named_by_git = git(root / where, git_env, "rev-parse", "--show-toplevel")
    chosen = run_from(root / where)
    assert chosen == named_by_git == as_git_writes(root)


@needs_git
@pytest.mark.parametrize("worktree", ["../..", "absolute-elsewhere", "../../sibling"])
def test_given_a_repository_whose_configuration_names_another_work_tree_when_run_starts_there_then_the_root_is_the_repository_folder(
    tmp_path, git_env, run_from, worktree
):
    outer = tmp_path / "outer"
    root = repository(outer, git_env)
    (outer / "sibling").mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    value = elsewhere.as_posix() if worktree == "absolute-elsewhere" else worktree
    with (root / ".git" / "config").open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"[core]\n\tworktree = {value}\n")
    assert git(root, git_env, "rev-parse", "--show-toplevel") != as_git_writes(root)
    assert run_from(root) == as_git_writes(root)
    assert run_from(root / "src") == as_git_writes(root)


def test_given_a_linked_worktree_or_a_gitfile_when_run_starts_below_it_then_the_root_is_the_folder_that_holds_it(
    tmp_path, git_env, run_from
):
    root = tmp_path / "checkout"
    (root / "pkg").mkdir(parents=True)
    (root / ".git").write_text("gitdir: ../store/.git/worktrees/x\n", encoding="utf-8")
    assert run_from(root / "pkg") == as_git_writes(root)


def test_given_a_folder_with_no_git_entry_above_it_when_run_starts_there_then_the_root_is_the_working_folder_as_before(
    tmp_path, git_env, run_from, monkeypatch
):
    plain = tmp_path / "plain"
    plain.mkdir()
    real_lexists = os.path.lexists
    inside = os.path.realpath(tmp_path)
    # No .git above the scratch folder counts, whatever the machine holds there.
    monkeypatch.setattr(
        os.path,
        "lexists",
        lambda path: real_lexists(path) if os.path.realpath(path).startswith(inside) else False,
    )
    assert run_from(plain) == str(Path.cwd())
