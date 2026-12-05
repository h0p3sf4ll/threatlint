"""Feature: the command line's run command chooses the folder its review tools are confined to.

cmd_run took that folder from git rev-parse --show-toplevel, run with the reviewed repository's
own configuration, so a .git/config with core.worktree chose where Read, Grep, Glob and Bash may
read (an enclosing folder, a sibling repository, any absolute path). The folder is now exactly
the folder the user runs threatlint run in, chosen without git and without any search upwards
(the owner's decision of 2026-12-04): a .git above it never widens it, whoever owns it, and a
repository's core.worktree, GIT_DIR, GIT_WORK_TREE and GIT_CEILING_DIRECTORIES never move it. A
user at a repository's top level gets the folder git named before, spelled as git spelled it; a
user in a folder below it gets that folder, where the tools' git finds no repository. No model
runs: a recorder stands in for the model call.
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


def folder_alias(target: Path, alias: Path) -> None:
    """A second spelling of a folder: a symbolic link, or on Windows without the right to make
    one a junction (os.path.realpath resolves both)."""
    try:
        os.symlink(target, alias, target_is_directory=True)
    except OSError:
        if not WINDOWS:
            raise
        import _winapi

        _winapi.CreateJunction(str(target), str(alias))


@needs_git
def test_given_an_honest_repository_when_run_starts_at_its_top_level_then_the_root_is_the_folder_git_names(
    tmp_path, git_env, run_from
):
    root = repository(tmp_path, git_env)
    named_by_git = git(root, git_env, "rev-parse", "--show-toplevel")
    assert run_from(root) == named_by_git == as_git_writes(root)


@needs_git
@pytest.mark.parametrize("where", ["src", "src/deep"])
def test_given_an_honest_repository_when_run_starts_in_a_folder_below_its_top_level_then_the_root_is_that_folder(
    tmp_path, git_env, run_from, monkeypatch, where
):
    root = repository(tmp_path, git_env)
    assert git(root / where, git_env, "rev-parse", "--show-toplevel") == as_git_writes(root)

    def no_program(*args, **kwargs):
        raise AssertionError(f"a program started while the root was chosen: {args!r}")

    # No git (or any program) chooses the root.
    monkeypatch.setattr(subprocess, "Popen", no_program)
    assert run_from(root / where) == str(root / where)


@needs_git
@pytest.mark.parametrize("worktree", ["../..", "absolute-elsewhere", "../../sibling"])
def test_given_a_repository_whose_configuration_names_another_work_tree_when_run_starts_there_then_the_root_is_the_folder_run_in(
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
    assert run_from(root / "src") == str(root / "src")


@needs_git
@pytest.mark.parametrize(
    "variables", ["git-dir-and-work-tree", "work-tree-only", "ceiling-at-it", "ceiling-above"]
)
def test_given_git_variables_naming_other_folders_when_run_starts_at_a_top_level_a_folder_below_or_a_plain_folder_then_they_never_move_the_root(
    tmp_path, git_env, run_from, monkeypatch, variables
):
    root = repository(tmp_path, git_env)
    other = repository(tmp_path, git_env, "other")
    plain = tmp_path / "plain"
    plain.mkdir()
    values = {
        "git-dir-and-work-tree": {"GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other)},
        "work-tree-only": {"GIT_WORK_TREE": str(other)},
        "ceiling-at-it": {"GIT_CEILING_DIRECTORIES": os.path.realpath(root)},
        "ceiling-above": {"GIT_CEILING_DIRECTORIES": os.path.realpath(tmp_path)},
    }[variables]
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    assert run_from(root) == as_git_writes(root)
    assert run_from(root / "src") == str(root / "src")
    assert run_from(plain) == str(plain)


def test_given_a_top_level_reached_through_a_linked_spelling_when_run_starts_there_then_the_root_is_its_real_path_as_git_writes_it(
    tmp_path, git_env, run_from
):
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    alias = tmp_path / "alias"
    folder_alias(root, alias)
    chosen = run_from(alias)
    assert chosen == as_git_writes(root)
    assert chosen != str(alias)


@pytest.mark.parametrize(
    "text",
    [
        "gitdir: ../store/.git/worktrees/x\n",
        "gitdir: ../missing\n",
        "not a gitfile\n",
        "gitdir: \n",
        "gitdir: ../store\x01\n",
    ],
)
def test_given_a_git_file_when_run_starts_beside_it_or_below_it_then_the_root_is_the_folder_run_in(
    tmp_path, git_env, run_from, text
):
    """Whatever the file holds: a linked worktree's honest file, or one git refuses."""
    root = tmp_path / "checkout"
    (root / "pkg").mkdir(parents=True)
    (tmp_path / "store" / ".git" / "worktrees" / "x").mkdir(parents=True)
    (root / ".git").write_text(text, encoding="utf-8")
    assert run_from(root) == as_git_writes(root)
    assert run_from(root / "pkg") == str(root / "pkg")


def test_given_a_folder_with_no_git_entry_when_run_starts_there_then_the_root_is_the_working_folder_as_before(
    tmp_path, git_env, run_from
):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert run_from(plain) == str(Path.cwd())


@pytest.mark.parametrize("above", ["a-folder", "a-file", "a-link"])
def test_given_a_git_entry_above_the_working_folder_when_run_starts_there_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, above
):
    """The user's own .git above never widens the root, so neither does one another account
    planted (C:\\.git or /tmp/.git, CVE-2022-24765): nothing above the folder is read."""
    outer = tmp_path / "planted"
    store = tmp_path / "store"
    (store / ".git").mkdir(parents=True)
    work = outer / "Downloads" / "proj"
    work.mkdir(parents=True)
    if above == "a-folder":
        (outer / ".git").mkdir()
    elif above == "a-file":
        (outer / ".git").write_text("gitdir: ../store/.git\n", encoding="utf-8")
    else:
        folder_alias(store / ".git", outer / ".git")
    assert run_from(work) == str(work)


def test_given_a_git_entry_at_the_root_of_the_file_system_when_run_starts_below_it_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, monkeypatch
):
    """C:\\.git (or /.git) is answered as present, on text: it never widens the root."""
    work = tmp_path / "plain"
    work.mkdir()
    planted = os.path.normcase(os.path.join(Path(os.path.realpath(work)).anchor, ".git"))
    real_lexists = os.path.lexists

    def lexists(path) -> bool:
        return os.path.normcase(os.fspath(path)) == planted or real_lexists(path)

    monkeypatch.setattr(os.path, "lexists", lexists)
    assert run_from(work) == str(work)
