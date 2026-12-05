"""Feature: the command line's run command chooses the folder its review tools are confined to.

cmd_run took that folder from git rev-parse --show-toplevel, run with the reviewed repository's
own configuration, so a .git/config with core.worktree chose where Read, Grep, Glob and Bash may
read (an enclosing folder, a sibling repository, any absolute path). The folder is now chosen
without git: the working folder when it holds a .git entry, else the nearest folder above it that
holds one (by lstat, as the git builder's classification looks), else the working folder as it
is. A user at a repository's top level, or in a folder below it, gets the folder git named before
for an honest repository. A folder above the working folder is taken only as git's own discovery
would trust it: the folder and its .git entry are the current user's own (git's safe.directory
rule: any account may create C:\\.git or /tmp/.git), a .git file has no second hard link and names
a git directory the user owns, it is not the root of a file system or volume, and the climb
does not enter a folder GIT_CEILING_DIRECTORIES names; otherwise the root is the working folder, as
when git refused such a repository. No model runs: a recorder stands in for the model call.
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


@needs_git
@pytest.mark.parametrize(
    "variables", ["git-dir-and-work-tree", "work-tree-only", "ceiling-at-it", "ceiling-above"]
)
def test_given_git_variables_naming_other_folders_when_run_starts_at_a_top_level_or_a_plain_folder_then_they_never_move_the_root(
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


def test_given_a_linked_worktree_or_a_gitfile_when_run_starts_below_it_then_the_root_is_the_folder_that_holds_it(
    tmp_path, git_env, run_from
):
    root = tmp_path / "checkout"
    (root / "pkg").mkdir(parents=True)
    (tmp_path / "store" / ".git" / "worktrees" / "x").mkdir(parents=True)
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


@pytest.fixture
def owners(monkeypatch):
    """The owner check answers from a set of .git entries another account owns (as text)."""
    from threatlint.kernel import file_owner

    foreign: set[str] = set()
    real = file_owner.owned_by_current_user

    def owned(path: str) -> bool:
        if os.path.normcase(os.path.realpath(path)) in foreign:
            return False
        return real(path)

    monkeypatch.setattr(file_owner, "owned_by_current_user", owned)
    return lambda path: foreign.add(os.path.normcase(os.path.realpath(path)))


def test_given_a_git_entry_above_the_working_folder_owned_by_another_account_when_run_starts_there_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, owners
):
    outer = tmp_path / "planted"
    (outer / ".git").mkdir(parents=True)
    work = outer / "Downloads" / "proj"
    work.mkdir(parents=True)
    owners(outer / ".git")
    assert run_from(work) == str(work)
    # The working folder itself holding one is the folder the user named: taken whoever owns it.
    owners(work / ".git")
    (work / ".git").mkdir()
    assert run_from(work) == as_git_writes(work)


def test_given_a_folder_above_owned_by_another_account_that_holds_a_git_entry_of_the_users_when_run_starts_below_it_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, owners
):
    """git checks the work tree's owner as well as the .git entry's (setup.c,
    ensure_valid_ownership): a .git the user owns, hard-linked into a shared folder another account
    owns (/private/tmp), is not a repository git would use."""
    outer = tmp_path / "shared"
    (outer / ".git").mkdir(parents=True)
    work = outer / "proj"
    work.mkdir()
    assert run_from(work) == as_git_writes(outer)
    owners(outer)
    assert run_from(work) == str(work)


def gitfile_checkout(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A folder whose .git file names a git directory beside it; answers the folder, the folder a
    run starts in below it, and the git directory."""
    outer = tmp_path / "checkout"
    work = outer / "pkg"
    work.mkdir(parents=True)
    gitdir = tmp_path / "store" / ".git" / "worktrees" / "x"
    gitdir.mkdir(parents=True)
    (outer / ".git").write_text("gitdir: ../store/.git/worktrees/x\n", encoding="utf-8")
    return outer, work, gitdir


def test_given_a_git_file_above_the_working_folder_with_a_second_hard_link_when_run_starts_below_it_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from
):
    """A hard link keeps the owner of the file it names: on macOS, and on Linux without
    fs.protected_hardlinks, another account can link the user's own file as /tmp/.git."""
    outer, work, _ = gitfile_checkout(tmp_path)
    assert run_from(work) == as_git_writes(outer)
    os.link(outer / ".git", tmp_path / "second-name")
    assert os.lstat(outer / ".git").st_nlink == 2
    assert run_from(work) == str(work)


def test_given_a_git_file_above_the_working_folder_naming_a_git_directory_of_another_account_when_run_starts_below_it_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, owners
):
    outer, work, gitdir = gitfile_checkout(tmp_path)
    assert run_from(work) == as_git_writes(outer)
    owners(gitdir)
    assert run_from(work) == str(work)


@pytest.mark.parametrize(
    "text", ["gitdir: ../missing\n", "not a gitfile\n", "gitdir: \n", "gitdir: ../store\x01\n"]
)
def test_given_a_git_file_above_the_working_folder_that_names_no_git_directory_when_run_starts_below_it_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, text
):
    """git refuses such a file (invalid gitfile format, not a git repository) and the root was the
    working folder; the working folder itself holding one is still the folder the user named."""
    outer, work, _ = gitfile_checkout(tmp_path)
    (outer / ".git").write_text(text, encoding="utf-8")
    assert run_from(work) == str(work)
    assert run_from(outer) == as_git_writes(outer)


@pytest.mark.skipif(WINDOWS, reason="on Windows the owner is a SID, read by the same function")
def test_given_a_git_entry_above_the_working_folder_whose_owner_is_another_user_id_when_run_starts_there_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, monkeypatch
):
    outer = tmp_path / "planted"
    (outer / ".git").mkdir(parents=True)
    work = outer / "proj"
    work.mkdir()
    assert run_from(work) == as_git_writes(outer)
    monkeypatch.setattr(os, "geteuid", lambda: os.lstat(outer / ".git").st_uid + 1)
    assert run_from(work) == str(work)


def test_given_a_git_entry_at_the_root_of_the_file_system_when_run_starts_below_it_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, monkeypatch
):
    """C:\\.git (or /.git) is answered as present, on text, and as the user's own: a volume's or
    file system's root is never the review root of a folder below it."""
    from threatlint.kernel import file_owner

    work = tmp_path / "plain"
    work.mkdir()
    real = os.path.realpath(work)
    top = Path(real).anchor
    planted = os.path.normcase(os.path.join(top, ".git"))
    real_lexists = os.path.lexists
    inside = os.path.realpath(tmp_path)

    def lexists(path) -> bool:
        if os.path.normcase(os.fspath(path)) == planted:
            return True
        return real_lexists(path) if os.path.realpath(path).startswith(inside) else False

    monkeypatch.setattr(os.path, "lexists", lexists)
    monkeypatch.setattr(file_owner, "owned_by_current_user", lambda path: True)
    assert run_from(work) == str(work)


@pytest.mark.parametrize("spelling", ["as-is", "trailing-separator", "among-others"])
def test_given_git_ceiling_directories_naming_the_folder_that_holds_the_git_entry_when_run_starts_below_it_then_the_root_is_the_working_folder(
    tmp_path, git_env, run_from, monkeypatch, spelling
):
    outer = tmp_path / "outer"
    (outer / ".git").mkdir(parents=True)
    work = outer / "src" / "deep"
    work.mkdir(parents=True)
    assert run_from(work) == as_git_writes(outer)
    ceiling = os.path.realpath(outer)
    value = {
        "as-is": ceiling,
        "trailing-separator": ceiling + os.sep,
        "among-others": os.pathsep.join([str(tmp_path / "unrelated"), ceiling]),
    }[spelling]
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", value)
    assert run_from(work) == str(work)
    # A ceiling below the folder that holds .git stops the climb before it, too; one above it or
    # beside it does not.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", os.path.realpath(outer / "src"))
    assert run_from(work) == str(work)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", os.path.realpath(tmp_path))
    assert run_from(work) == as_git_writes(outer)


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


def test_given_git_ceiling_directories_naming_the_folder_through_a_linked_spelling_when_run_starts_below_it_then_the_climb_stops_as_git_resolves_it(
    tmp_path, git_env, run_from, monkeypatch
):
    """git puts each ceiling entry through real_path before it compares (/tmp is /private/tmp on
    macOS), except the entries after an empty one, which it takes as written."""
    outer = tmp_path / "outer"
    (outer / ".git").mkdir(parents=True)
    work = outer / "src" / "deep"
    work.mkdir(parents=True)
    alias = tmp_path / "alias"
    folder_alias(outer, alias)
    assert os.path.realpath(alias) == os.path.realpath(outer)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(alias))
    assert run_from(work) == str(work)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(alias / "src"))
    assert run_from(work) == str(work)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", os.pathsep + str(alias))
    assert run_from(work) == as_git_writes(outer)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", os.pathsep + os.path.realpath(outer))
    assert run_from(work) == str(work)
