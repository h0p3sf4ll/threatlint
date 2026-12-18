"""Feature: every git the command line's review tools start reads a git directory the tool set.

The full git isolation holds three invariants (plan step 14): every git the Bash tool starts carries
a GIT_DIR the tool set (the tool's own generation for a folder with a .git, '.git' for a folder
without one) with an environment from the one builder (agent_tools._git_environment); the
builder's own gits name the generation or an empty folder of the tool's own; and no other place in
the tools' sources starts a program. Mutation rows show that each check fails when the code it
guards is broken: GIT_DIR taken away, or a second place that starts git. Rows with real git build
scratch repositories in the test's own temporary folder; no row starts a program the repository
names.
"""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from threatlint import agent_tools, git_shadow

SOURCES = Path(agent_tools.__file__).parent
# The real reader of the user's line endings (tests/conftest.py replaces it in every test).
READ_USER_LINE_ENDINGS = agent_tools._read_user_line_endings
needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

# Every place in the tools' sources that starts a program, and why: a closed list. A new place
# that starts git (or anything else) fails test_given_the_tools_sources_..., and must either go
# through _run_program with an environment from _git_environment or be added here with its reason.
PROCESS_STARTS = {
    ("agent_tools.py", "_run_program"): "every program the Bash and Grep tools start",
    ("agent_tools.py", "_read_user_line_endings"): (
        "git config of the user's own configuration, once per process; GIT_DIR names an empty "
        "folder of the tool's own"
    ),
    ("git_shadow.py", "_run_git"): "the builder's own git; GIT_DIR names the generation",
    ("git_shadow.py", "protect_folder"): (
        "icacls by its bare name on Windows with a Python older than 3.12.4, twice per builder: "
        "the base folder's explicit entries removed (icacls /reset), then its owner-only access list"
    ),
}
_STARTERS = {
    "subprocess": {"run", "Popen", "call", "check_call", "check_output", "getoutput"},
    "os": {"system", "popen", "startfile", "spawnv", "spawnve", "execv", "execve", "posix_spawn"},
}
COMMANDS = ["git log -1 --format=%s", "git status --porcelain", "git diff HEAD", "git ls-files"]


def process_starts(source: str, file: str) -> set[tuple[str, str]]:
    """(file, innermost function) of every call that starts a program (subprocess or os)."""

    class Visitor(ast.NodeVisitor):
        def __init__(self):
            self.stack: list[str] = []
            self.found: set[tuple[str, str]] = set()

        def visit_FunctionDef(self, node):
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, node):
            callee = node.func
            if (
                isinstance(callee, ast.Attribute)
                and isinstance(callee.value, ast.Name)
                and callee.attr in _STARTERS.get(callee.value.id, ())
            ):
                self.found.add((file, self.stack[-1] if self.stack else "<module>"))
            self.generic_visit(node)

    visitor = Visitor()
    visitor.visit(ast.parse(source))
    return visitor.found


def tools_process_starts(sources: dict[str, str]) -> set[tuple[str, str]]:
    return set().union(*(process_starts(text, file) for file, text in sources.items()))


def real_sources() -> dict[str, str]:
    return {
        file: (SOURCES / file).read_text(encoding="utf-8")
        for file in ("agent_tools.py", "git_shadow.py")
    }


def test_given_the_tools_sources_when_every_process_start_is_found_then_they_are_the_closed_list():
    assert tools_process_starts(real_sources()) == set(PROCESS_STARTS)


def test_given_a_second_place_that_starts_git_when_the_sources_are_read_then_it_is_found():
    sources = real_sources()
    sources["agent_tools.py"] += (
        "\n\ndef _another_git(root):\n"
        "    return subprocess.run(['git', 'log'], cwd=root, check=False)\n"
    )
    assert tools_process_starts(sources) - set(PROCESS_STARTS) == {
        ("agent_tools.py", "_another_git")
    }


def test_given_the_bash_and_grep_tools_when_their_sources_are_read_then_only_they_call_run_program():
    calls = set()
    for node in ast.walk(ast.parse(real_sources()["agent_tools.py"])):
        if isinstance(node, ast.FunctionDef):
            for inner in ast.walk(node):
                if (
                    isinstance(inner, ast.Call)
                    and isinstance(inner.func, ast.Name)
                    and inner.func.id == "_run_program"
                ):
                    calls.add(node.name)
    assert calls == {"_tool_bash", "_tool_grep"}


def started_gits(monkeypatch) -> tuple[list[dict], list[dict]]:
    """Every git the tools start from now on (its options, a fake answer) and every environment the
    one builder returned."""
    starts: list[dict] = []
    built: list[dict] = []
    builder = agent_tools._git_environment

    def recording_builder(env):
        result = builder(env)
        built.append(result)
        return result

    def fake(args, **options):
        if args[0] == "git":
            starts.append(options)
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(agent_tools, "_git_environment", recording_builder)
    monkeypatch.setattr(agent_tools, "_run_program", fake)
    return starts, built


def check_git_starts(starts: list[dict], built: list[dict], git_dirs: set[str]) -> None:
    """Every git start carries a GIT_DIR the tool set, with an environment the one builder made."""
    assert starts, "no git started"
    for options in starts:
        env = options["env"]
        assert any(env is made for made in built), "the environment is not the builder's"
        assert env.get("GIT_DIR") in git_dirs, f"GIT_DIR {env.get('GIT_DIR')!r} is not the tool's"
        # Only the two configuration pairs that leave the user's own ignore and attributes files
        # unread, which the tool's own git directory does not replace.
        assert {name: value for name, value in env.items() if name.startswith("GIT_CONFIG_")} == {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": "core.excludesFile",
            "GIT_CONFIG_VALUE_0": "",
            "GIT_CONFIG_KEY_1": "core.attributesFile",
            "GIT_CONFIG_VALUE_1": "",
        }
        assert {env.get("GIT_NO_LAZY_FETCH"), env.get("GIT_ALLOW_PROTOCOL")} == {"1", "none"}


def scratch_repository(base: Path, name: str = "repo") -> Path:
    root = base / name
    root.mkdir(parents=True)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "Scratch Author",
        "GIT_AUTHOR_EMAIL": "author@scratch.invalid",
        "GIT_COMMITTER_NAME": "Scratch Author",
        "GIT_COMMITTER_EMAIL": "author@scratch.invalid",
    }
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
    for args in (["init", "-q", "-b", "main"], ["config", "core.autocrlf", "false"]):
        subprocess.run(["git", *args], cwd=root, env=env, check=True, capture_output=True)
    (root / "a.txt").write_text("alpha\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=root, env=env, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", "base"], cwd=root, env=env, check=True, capture_output=True
    )
    return Path(os.path.realpath(root))


@needs_git
@pytest.mark.parametrize("command", COMMANDS)
def test_given_a_repository_when_bash_starts_git_then_git_dir_is_the_tools_own_generation(
    tmp_path, monkeypatch, command
):
    root = scratch_repository(tmp_path)
    starts, built = started_gits(monkeypatch)
    agent_tools._tool_bash(str(root), command)
    shadow = agent_tools._git_shadow_for(str(root))
    check_git_starts(starts, built, {shadow.git_dir})
    assert starts[0]["env"]["GIT_WORK_TREE"] == str(root)


@pytest.mark.parametrize("shape", ["a folder without .git", "a folder inside a larger repository"])
@pytest.mark.parametrize("command", COMMANDS)
def test_given_a_folder_without_git_data_when_bash_starts_git_then_git_dir_is_dot_git(
    tmp_path, monkeypatch, shape, command
):
    if shape == "a folder without .git":
        root = tmp_path / "plain"
        root.mkdir()
    else:
        if shutil.which("git") is None:
            pytest.skip("git is not installed")
        root = scratch_repository(tmp_path) / "inner"
        root.mkdir()
    (root / "a.txt").write_text("alpha\n", encoding="utf-8")
    starts, built = started_gits(monkeypatch)
    agent_tools._tool_bash(str(root), command)
    check_git_starts(starts, built, {".git"})
    # No work tree is named; git runs in the folder itself.
    assert all("GIT_WORK_TREE" not in options["env"] for options in starts)
    assert all(options["cwd"] == str(root) for options in starts)


def test_given_git_dir_taken_from_the_environment_when_bash_starts_git_then_the_check_fails(
    tmp_path, monkeypatch
):
    """Mutation row: an environment without the tool's GIT_DIR fails the invariant."""
    root = tmp_path / "plain"
    root.mkdir()
    starts, built = started_gits(monkeypatch)
    monkeypatch.setattr(agent_tools, "_git_location", lambda repo_root: ({}, None))
    agent_tools._tool_bash(str(root), "git log -1")
    with pytest.raises(AssertionError, match="GIT_DIR None is not the tool's"):
        check_git_starts(starts, built, {".git"})


def test_given_an_environment_not_made_by_the_builder_when_bash_starts_git_then_the_check_fails(
    tmp_path, monkeypatch
):
    """Mutation row: a git started with an environment of its own fails the invariant."""
    root = tmp_path / "plain"
    root.mkdir()
    starts, built = started_gits(monkeypatch)
    agent_tools._tool_bash(str(root), "git log -1")
    starts[0] = {"env": dict(starts[0]["env"])}
    with pytest.raises(AssertionError, match="not the builder's"):
        check_git_starts(starts, built, {".git"})


@needs_git
def test_given_the_builders_own_gits_when_they_start_then_git_dir_is_the_generation_or_an_empty_folder(
    tmp_path, monkeypatch
):
    seen: list[dict] = []
    run = subprocess.run

    def recording(args, **options):
        env = options.get("env") or {}
        folder = env.get("GIT_DIR", "")
        seen.append({"args": args, "git_dir": folder, "empty": os.listdir(folder) == []})
        return run(args, **options)

    root = scratch_repository(tmp_path)
    (tmp_path / "base").mkdir()
    made = git_shadow.ShadowBuilder(base=str(tmp_path / "base"))
    monkeypatch.setattr(subprocess, "run", recording)
    try:
        shadow = made.shadow_for(str(root))
    finally:
        listed = [entry for entry in seen if entry["args"][:1] == ["git"]]
        made.close()
    assert listed and all(entry["git_dir"] == shadow.generation for entry in listed)
    seen.clear()
    # A synthetic environment: no system configuration, the null device as the global one.
    synthetic = {"PATH": os.environ.get("PATH", ""), "GIT_CONFIG_NOSYSTEM": "1"}
    synthetic["GIT_CONFIG_GLOBAL"] = os.devnull
    if os.name == "nt":
        synthetic["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
    READ_USER_LINE_ENDINGS(synthetic)
    assert [entry["empty"] for entry in seen] == [True]
