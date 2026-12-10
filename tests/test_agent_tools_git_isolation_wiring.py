"""Feature: the command line's Bash tool starts git with the tool's own git directory.

For a folder that holds a .git the tool builds a small git directory of its own
(src/threatlint/git_shadow.py) and starts git with GIT_DIR naming it and GIT_WORK_TREE naming the
folder; the argument list does not change. A folder the builder cannot serve gets the existing
outside refusal and no git starts. Every spelling of the tool's own folder in git's answer is
written .git, so a reply never holds the tool's temporary folder. Rows with a fake process check
what starts; rows with real git run only in scratch repositories in each test's own folder.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import agent_tools

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
REFUSAL = f"Error: {agent_tools._OUTSIDE}"


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def hand_made_repository(base: Path, name: str = "repo") -> Path:
    """A repository written by hand: HEAD, one ref, an empty object store (no git starts)."""
    root = base / name
    write(root / ".git" / "HEAD", "ref: refs/heads/main\n")
    write(root / ".git" / "refs" / "heads" / "main", "a" * 40 + "\n")
    (root / ".git" / "objects").mkdir()
    write(root / "a.txt", "alpha\n")
    return root


@pytest.fixture
def started(monkeypatch):
    """Every program the tool starts from now on, with its options; nothing starts."""
    calls = []

    def run(args, **options):
        calls.append((args, options))
        return SimpleNamespace(stdout="ok", stderr="", returncode=0)

    monkeypatch.setattr(agent_tools, "_run_program", run)
    return calls


def test_given_a_folder_with_a_git_folder_when_bash_starts_git_then_git_dir_names_the_tools_own_directory_outside_the_folder(
    tmp_path, started
):
    root = hand_made_repository(tmp_path)
    assert agent_tools._tool_bash(str(root), "git status") == "ok"
    [(argv, options)] = started
    env = options["env"]
    real = os.path.realpath(root)
    assert env["GIT_WORK_TREE"] == real
    assert "\\" not in env["GIT_DIR"] and os.path.isdir(env["GIT_DIR"])
    assert not os.path.normcase(os.path.realpath(env["GIT_DIR"])).startswith(
        os.path.normcase(real) + os.sep
    )
    assert (Path(env["GIT_DIR"]) / "objects" / "info" / "alternates").exists()
    assert options["cwd"] == str(root)
    # The argument list is the validator's, as before.
    assert argv == agent_tools._validate_bash(str(root), "git status")


def test_given_a_folder_without_git_data_when_bash_starts_git_then_git_dir_is_dot_git_and_no_work_tree_is_named(
    tmp_path, started
):
    root = tmp_path / "plain"
    write(root / "a.txt", "alpha\n")
    agent_tools._tool_bash(str(root), "git status")
    [(_argv, options)] = started
    assert options["env"]["GIT_DIR"] == ".git" and "GIT_WORK_TREE" not in options["env"]
    assert options["cwd"] == str(root)


def forged_gitfile(base: Path) -> Path:
    root = base / "forged"
    write(root / ".git", "gitdir: ../elsewhere/.git\n")
    hand_made_repository(base, "elsewhere")
    return root


def head_link(base: Path) -> Path:
    root = hand_made_repository(base)
    (root / ".git" / "HEAD").unlink()
    try:
        (root / ".git" / "HEAD").symlink_to(base / "outside-head")
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"symbolic links are unavailable on this system ({error.__class__.__name__})")
    write(base / "outside-head", "ref: refs/heads/main\n")
    return root


def alternates(base: Path) -> Path:
    root = hand_made_repository(base)
    write(root / ".git" / "objects" / "info" / "alternates", str(base / "store") + "\n")
    return root


@pytest.mark.parametrize("build", [forged_gitfile, head_link, alternates], ids=lambda b: b.__name__)
def test_given_a_folder_the_builder_cannot_serve_when_bash_runs_git_then_the_outside_refusal_answers_and_nothing_starts(
    tmp_path, started, build
):
    root = build(tmp_path)
    assert agent_tools._tool_bash(str(root), "git log -1") == REFUSAL
    assert started == []


def test_given_a_builder_that_cannot_write_its_directory_when_bash_runs_git_then_the_outside_refusal_answers_and_nothing_starts(
    tmp_path, started, monkeypatch
):
    root = hand_made_repository(tmp_path)

    class Failing:
        def shadow_for(self, root):
            raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(agent_tools, "_shadow_builder_of_process", Failing)
    assert agent_tools._tool_bash(str(root), "git log -1") == REFUSAL
    assert started == []


@pytest.mark.parametrize(
    "failure",
    [
        ValueError("invalid literal for int() with base 10: 'x'"),
        RecursionError("maximum recursion depth exceeded"),
        KeyError("refs"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
    ],
    ids=lambda failure: type(failure).__name__,
)
def test_given_a_builder_that_fails_with_any_error_when_bash_runs_git_then_the_outside_refusal_answers_and_nothing_starts(
    tmp_path, started, monkeypatch, failure
):
    """Every error the builder raises is the outside refusal, as gitShadowFor's catch makes it in
    the Workbench: no raw text of the error reaches the model and the review goes on."""
    root = hand_made_repository(tmp_path)

    class Failing:
        def shadow_for(self, root):
            raise failure

    monkeypatch.setattr(agent_tools, "_shadow_builder_of_process", Failing)
    assert agent_tools._tool_bash(str(root), "git log -1") == REFUSAL
    assert started == []


def test_given_the_walk_for_folder_links_failing_when_bash_runs_git_status_then_the_outside_refusal_answers_and_nothing_starts(
    tmp_path, started, monkeypatch
):
    root = hand_made_repository(tmp_path)

    class Failing:
        def shadow_for(self, root):
            return None

        def links_outside(self, root):
            raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(agent_tools, "_shadow_builder_of_process", Failing)
    monkeypatch.setattr(agent_tools, "_REFUSES_LINKED_FOLDERS", True)
    assert agent_tools._tool_bash(str(root), "git status") == REFUSAL
    assert started == []


def test_given_a_folder_without_git_data_that_holds_the_tools_temporary_folder_when_bash_runs_git_then_git_starts(
    tmp_path, started, monkeypatch
):
    from threatlint import git_shadow

    # A home folder or a drive's root reviewed whole holds the temporary folder of the builder.
    root = tmp_path / "home"
    (root / "temp").mkdir(parents=True)
    monkeypatch.setattr(
        agent_tools, "_shadow_builder", git_shadow.ShadowBuilder(base=str(root / "temp"))
    )
    assert agent_tools._tool_bash(str(root), "git status") == "ok"
    assert started[0][1]["env"]["GIT_DIR"] == ".git"
    # A repository that holds it is still refused: the generation would be one of its files.
    hand_made_repository(tmp_path, "home")
    started.clear()
    assert agent_tools._tool_bash(str(root), "git status") == REFUSAL
    assert started == []


def test_given_a_program_that_is_not_git_when_bash_starts_it_then_no_git_directory_is_built(
    tmp_path, started, monkeypatch
):
    root = hand_made_repository(tmp_path)
    monkeypatch.setattr(agent_tools, "_git_shadow_for", lambda repo_root: pytest.fail("built"))
    assert agent_tools._tool_bash(str(root), "cat a.txt") == "ok"
    assert "GIT_DIR" not in started[0][1]["env"]


def test_given_gits_answer_holding_the_tools_own_directory_when_bash_returns_it_then_every_spelling_reads_dot_git(
    tmp_path, monkeypatch
):
    root = hand_made_repository(tmp_path)
    shadow = agent_tools._git_shadow_for(str(root))
    answer = (
        f"{shadow.git_dir}/info/exclude\n{shadow.generation}\\hooks\n"
        f"{shadow.git_dir.replace('/', chr(92))}\\x\n"
    )
    monkeypatch.setattr(
        agent_tools,
        "_run_program",
        lambda args, **options: SimpleNamespace(stdout=answer, stderr="", returncode=0),
    )
    reply = agent_tools._tool_bash(str(root), "git status")
    assert reply == ".git/info/exclude\n.git\\hooks\n.git\\x\n"


# --- real git ------------------------------------------------------------------------------------


def scratch_env(folder: Path) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(folder / "home"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(write(folder / "empty-global", "")),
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
    return env


def git(cwd: Path, env: dict[str, str], *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=False
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    return result.stdout.decode()


def committed(tmp_path: Path, monkeypatch) -> Path:
    env = scratch_env(tmp_path)
    monkeypatch.setenv("HOME", env["HOME"])
    root = tmp_path / "repo"
    root.mkdir()
    git(root, env, "init", "-q", "-b", "main")
    git(root, env, "config", "core.autocrlf", "false")
    write(root / "a.txt", "alpha one\n")
    git(root, env, "add", "-A")
    git(root, env, "commit", "-q", "-m", "base")
    return root


@needs_git
@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("git rev-parse --git-common-dir", ".git\n"),
        ("git rev-parse --git-path info/exclude", ".git/info/exclude\n"),
        ("git log -1 --format=%s", "base\n"),
        ("git status --porcelain", ""),
    ],
)
def test_given_a_repository_when_bash_runs_git_then_git_answers_from_it_and_names_its_own_directory_dot_git(
    tmp_path, monkeypatch, command, expected
):
    root = committed(tmp_path, monkeypatch)
    assert agent_tools._tool_bash(str(root), command) == expected


@needs_git
@pytest.mark.parametrize("spelling", ["another-letter-case", "non-ascii"])
@pytest.mark.parametrize(
    "command",
    [
        "git rev-parse --git-common-dir",
        "git rev-parse --git-path config",
        "git rev-parse --git-path info/exclude",
        "git rev-parse --shared-index-path",
    ],
)
def test_given_the_tools_temporary_folder_spelled_another_way_when_bash_runs_git_that_prints_its_own_directory_then_no_reply_holds_it(
    tmp_path, monkeypatch, spelling, command
):
    """git prints the tool's own git directory in its own spelling: as GIT_DIR names it, in its
    canonical letter case, relative to the folder (a split index's shared index), as UTF-8 bytes
    the command line decodes in the locale's encoding. None of them reaches the model."""
    from threatlint import git_shadow

    if spelling == "another-letter-case" and os.name != "nt":
        pytest.skip("only Windows reads one folder in any letter case")
    root = committed(tmp_path, monkeypatch)
    git(root, scratch_env(tmp_path), "update-index", "--split-index")
    parent = tmp_path / ("Temp-Case" if spelling == "another-letter-case" else "tmp-" + chr(0xE9))
    parent.mkdir()
    given = str(parent).lower() if spelling == "another-letter-case" else str(parent)
    builder = git_shadow.ShadowBuilder(base=given)
    monkeypatch.setattr(agent_tools, "_shadow_builder", builder)
    try:
        reply = agent_tools._tool_bash(str(root), command)
    finally:
        builder.close()
    assert "threatlint-git-shadow" not in reply, reply
    assert ".git" in reply and not reply.startswith("Error"), reply


@needs_git
@pytest.mark.parametrize(
    "command", ["git rev-parse --shared-index-path", "git rev-parse --git-common-dir"]
)
def test_given_the_reviewed_folder_and_the_temporary_folder_in_a_second_spelling_when_bash_runs_git_then_no_reply_holds_the_tools_own_directory(
    tmp_path, monkeypatch, command
):
    """GitHub's Windows runner spells its temporary folder with an 8.3 short name
    (C:\\Users\\RUNNER~1). git prints a split index's shared index relative to its working folder's
    final path (long names, links followed); the command line takes the folder's os.path.realpath,
    the same final path, so its relative spelling is the one git prints. A junction (a symbolic link
    elsewhere) gives the folder that holds both a second spelling here."""
    from threatlint import git_shadow

    real = tmp_path / "real"
    real.mkdir()
    root = committed(real, monkeypatch)
    git(root, scratch_env(real), "update-index", "--split-index")
    (real / "tmp").mkdir()
    alias = tmp_path / "alias"
    link_folder(alias, real)
    builder = git_shadow.ShadowBuilder(base=str(alias / "tmp"))
    monkeypatch.setattr(agent_tools, "_shadow_builder", builder)
    try:
        reply = agent_tools._tool_bash(str(alias / root.name), command)
    finally:
        builder.close()
    assert "threatlint-git-shadow" not in reply, reply
    assert ".git" in reply and not reply.startswith("Error"), reply


@needs_git
def test_given_the_tools_own_git_directory_changed_after_its_build_when_bash_runs_git_again_then_git_reads_it_as_built(
    tmp_path, monkeypatch
):
    """Another local principal that can write the tool's own git directory adds a pretty alias to
    its configuration between two calls: the builder verifies what it wrote before git starts and
    builds the generation again, so git never reads the alias."""
    root = committed(tmp_path, monkeypatch)
    assert agent_tools._tool_bash(str(root), "git log -1 --format=%s") == "base\n"
    generation = Path(agent_tools._git_shadow_for(str(root)).generation)
    with (generation / "config").open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("[pretty]\n\tmine = format:TAMPERED-%h\n")
    reply = agent_tools._tool_bash(str(root), "git log -1 --pretty=mine")
    assert "TAMPERED" not in reply, reply
    assert "invalid --pretty format: mine" in reply, reply


@needs_git
def test_given_a_repository_whose_configuration_names_an_outside_work_tree_when_bash_runs_git_status_then_git_answers_from_the_reviewed_folder(
    tmp_path, monkeypatch
):
    root = committed(tmp_path, monkeypatch)
    outside = tmp_path / "outside-tree"
    write(outside / "outside-only.txt", "outside\n")
    with (root / ".git" / "config").open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"[core]\n\tworktree = {outside.as_posix()}\n")
    write(root / "inside-new.txt", "new\n")
    reply = agent_tools._tool_bash(str(root), "git status --porcelain")
    assert reply == "?? inside-new.txt\n"


def crafted_index(root: Path, names: list[str]) -> None:
    """A version-2 index written by hand whose entries name names (zero stat data, one blob)."""
    oid = bytes.fromhex("8baef1b4abc478178b004d62031cf7fe6db6f903")
    body = b"DIRC" + struct.pack(">II", 2, len(names))
    for name in sorted(names, key=lambda item: item.encode()):
        encoded = name.encode()
        entry = struct.pack(">10I", 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, 0) + oid
        entry += struct.pack(">H", min(len(encoded), 0xFFF)) + encoded
        body += entry + b"\0" * (8 - (len(entry) % 8))
    (root / ".git" / "index").write_bytes(body + hashlib.sha1(body).digest())


def link_folder(link: Path, target: Path) -> None:
    """A link to a folder: a junction on Windows (no privilege needed), a symlink elsewhere."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


@needs_git
@pytest.mark.parametrize("name", ["../outside/x", "/etc/passwd", "a//b"])
def test_given_an_index_name_that_leaves_the_folder_when_bash_runs_git_then_the_outside_refusal_answers(
    tmp_path, monkeypatch, name
):
    root = committed(tmp_path, monkeypatch)
    crafted_index(root, ["a.txt", name])
    assert agent_tools._tool_bash(str(root), "git diff") == REFUSAL


@needs_git
def test_given_an_index_git_cannot_list_when_bash_runs_git_then_the_outside_refusal_answers(
    tmp_path, monkeypatch
):
    root = committed(tmp_path, monkeypatch)
    (root / ".git" / "index").write_bytes(b"DIRC-not-an-index")
    assert agent_tools._tool_bash(str(root), "git log -1 --format=%s") == REFUSAL


@needs_git
def test_given_an_index_entry_below_a_folder_link_that_leads_outside_when_bash_runs_git_then_the_outside_refusal_answers(
    tmp_path, monkeypatch
):
    root = committed(tmp_path, monkeypatch)
    env = scratch_env(tmp_path)
    write(root / "linked" / "x.txt", "inside\n")
    git(root, env, "add", "-A")
    git(root, env, "commit", "-q", "-m", "linked")
    shutil.rmtree(root / "linked")
    outside = tmp_path / "outside"
    write(outside / "x.txt", "OUTSIDE-TOKEN-91d4\n")
    link_folder(root / "linked", outside)
    assert agent_tools._tool_bash(str(root), "git diff") == REFUSAL


@needs_git
def test_given_an_index_entry_below_a_folder_link_that_stays_inside_when_bash_runs_git_then_git_answers(
    tmp_path, monkeypatch
):
    root = committed(tmp_path, monkeypatch)
    env = scratch_env(tmp_path)
    write(root / "linked" / "x.txt", "inside\n")
    git(root, env, "add", "-A")
    git(root, env, "commit", "-q", "-m", "linked")
    write(root / "real" / "x.txt", "inside\n")
    shutil.rmtree(root / "linked")
    link_folder(root / "linked", root / "real")
    assert agent_tools._tool_bash(str(root), "git log -1 --format=%s") == "linked\n"


def superproject_with_split_index(tmp_path: Path, monkeypatch, name: str = "sub") -> Path:
    """A repository with a split index and a submodule whose work tree is dirty. A name git's
    verify_path rejects (git~1) is recorded with core.protectNTFS off, as a hand-made index could
    hold it."""
    root = committed(tmp_path, monkeypatch)
    env = scratch_env(tmp_path)
    sub = root / name
    # On a volume that makes 8.3 short names, .git already answers to git~1, and mkdir fails.
    if sub.exists():
        pytest.skip(f"the folder {name!r} is another name of .git here")
    sub.mkdir()
    if (root / ".git").samefile(sub):
        pytest.skip(f"the folder {name!r} is another name of .git here")
    git(sub, env, "init", "-q", "-b", "main")
    write(sub / "s.txt", "sub one\n")
    git(sub, env, "add", "-A")
    git(sub, env, "commit", "-q", "-m", "sub")
    pointer = git(sub, env, "rev-parse", "HEAD").strip()
    write(
        root / ".gitmodules",
        f'[submodule "{name}"]\n\tpath = {name}\n\turl = ./{name}\n\tignore = none\n',
    )
    git(root, env, "add", ".gitmodules")
    unchecked = ("-c", "core.protectNTFS=false")
    git(root, env, *unchecked, "update-index", "--add", "--cacheinfo", f"160000,{pointer},{name}")
    git(root, env, *unchecked, "commit", "-q", "-m", "add sub")
    git(root, env, *unchecked, "update-index", "--split-index")
    write(sub / "s.txt", "sub one\nsub dirty\n")
    return root


@needs_git
def test_given_a_submodule_with_a_dirty_work_tree_when_bash_runs_git_status_then_git_opens_no_submodule_and_the_repositorys_index_files_are_unchanged(
    tmp_path, monkeypatch
):
    root = superproject_with_split_index(tmp_path, monkeypatch)
    before = {p.name: p.read_bytes() for p in (root / ".git").glob("*index*")}
    assert any(name.startswith("sharedindex.") for name in before)
    assert agent_tools._tool_bash(str(root), "git status --porcelain") == ""
    assert agent_tools._tool_bash(str(root), "git diff") == ""
    assert agent_tools._tool_bash(str(root), "git ls-files -v sub") == "S sub\n"
    after = {p.name: p.read_bytes() for p in (root / ".git").glob("*index*")}
    assert after == before
    # The copy keeps the source index's times after git marked it.
    shadow = agent_tools._git_shadow_for(str(root))
    copied = os.stat(os.path.join(shadow.generation, "index")).st_mtime_ns
    assert copied <= os.stat(root / ".git" / "index").st_mtime_ns


@needs_git
@pytest.mark.parametrize("command", ["git status --porcelain", "git diff"])
def test_given_a_dirty_submodule_named_git_tilde_1_when_bash_runs_git_then_plain_git_looks_into_it_and_the_outside_refusal_answers(
    tmp_path, monkeypatch, command
):
    """git update-index --skip-worktree prints 'Ignoring path git~1' and exits 0, so an unmarked
    entry would let git open the submodule (and run what its own configuration names)."""
    root = superproject_with_split_index(tmp_path, monkeypatch, "git~1")
    env = scratch_env(tmp_path)
    before = {p.name: p.read_bytes() for p in (root / ".git").glob("*index*")}
    plain = subprocess.run(
        command.split(), cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True
    )
    if b"git~1" not in plain.stdout:
        pytest.skip(f"plain {command} does not look into the submodule: {plain.stdout!r}")
    assert agent_tools._tool_bash(str(root), command) == REFUSAL
    assert {p.name: p.read_bytes() for p in (root / ".git").glob("*index*")} == before


@needs_git
def test_given_a_folder_without_git_data_when_bash_runs_git_diff_of_two_files_then_git_prints_their_diff(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("HOME", scratch_env(tmp_path)["HOME"])
    root = tmp_path / "plain"
    write(root / "a.txt", "alpha\n")
    write(root / "b.txt", "beta\n")
    reply = agent_tools._tool_bash(str(root), "git diff a.txt b.txt")
    assert "-alpha\n+beta\n" in reply


@needs_git
def test_given_a_folder_without_git_data_when_bash_runs_git_then_git_names_the_missing_dot_git_and_searches_nothing(
    tmp_path, monkeypatch
):
    root = tmp_path / "plain"
    write(root / "a.txt", "alpha\n")
    monkeypatch.setenv("HOME", scratch_env(tmp_path)["HOME"])
    assert agent_tools._tool_bash(str(root), "git log -1") == (
        "fatal: not a git repository: '.git'\n"
    )
