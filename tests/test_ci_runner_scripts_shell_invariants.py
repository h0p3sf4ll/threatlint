"""Feature: the CI runner, composite action and Azure template refuse unsafe inputs first.

ci/threatlint-run.sh (GitLab, Bitbucket, Jenkins), the resolve step of
.github/actions/threatlint/action.yml and the resolve step of
azure-pipelines/templates/threatlint-steps.yml check caller-supplied values with fixed patterns
before any value reaches git, python3, npx or the output directory. Each reports in its own
platform's format: "threatlint: " and exit 2, "::error::" and exit 1, "##vso[...]" and exit 1.
The scenarios run the real shell text with Git Bash or a POSIX bash and stop before python3 and
git, so they need no repository, no model and no network. The agent and skill staging blocks of
all three are run against temporary folders.
"""

import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "ci" / "threatlint-run.sh"
ACTION = ROOT / ".github" / "actions" / "threatlint" / "action.yml"
AZURE_STEPS = ROOT / "azure-pipelines" / "templates" / "threatlint-steps.yml"
AGENT = "appsec-code-reviewer"
SHA40 = "0123456789abcdef0123456789abcdef01234567"
SHA64 = SHA40 + "0123456789abcdef01234567"


def _bash():
    found = shutil.which("bash")
    if not found:
        return None
    # On Windows the System32 / WindowsApps bash is the WSL launcher, not a shell for this checkout.
    lowered = found.lower()
    if os.name == "nt" and ("system32" in lowered or "windowsapps" in lowered):
        return None
    return found


BASH = _bash()
NEEDS_BASH = pytest.mark.skipif(
    BASH is None, reason="needs bash (Git Bash on Windows) to run the runner's shell text"
)


def _base_env(tmp_path):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)}
    for name in ("SYSTEMROOT", "TEMP", "TMP"):
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def _runner(tmp_path, **variables):
    source = tmp_path / "source"
    source.mkdir(exist_ok=True)
    # TL_ROOT is not a Threatlint checkout, so a value that slips through validation stops at the
    # checkout check instead of reaching python3 or git.
    root = tmp_path / "not-threatlint"
    root.mkdir(exist_ok=True)
    env = _base_env(tmp_path)
    env.update(
        {
            "TL_ROOT": str(root),
            "TL_SOURCE": str(source),
            "TL_OUTPUT_DIR": str(tmp_path / "out"),
            "TL_DRY_RUN": "1",
            **variables,
        }
    )
    command = [BASH, str(RUNNER)]
    return subprocess.run(command, capture_output=True, text=True, env=env, timeout=60)


REFUSED = [
    ({"TL_AGENT": "../../etc"}, "invalid agent ID: ../../etc"),
    ({"TL_AGENT": "appsec-a"}, "invalid agent ID"),
    ({"TL_AGENT": "appsec-Code-Reviewer"}, "invalid agent ID"),
    ({"TL_AGENT": "appsec-x$(id)"}, "invalid agent ID"),
    ({"TL_AGENT": "appsec-" + "a" * 61}, "invalid agent ID"),
    ({"TL_PROVIDER": "lmstudio"}, "provider must be claude, openai or github-models"),
    ({"TL_PROVIDER": "Claude"}, "provider must be claude, openai or github-models"),
    ({"TL_MODEL": "gpt-4o; id"}, "invalid model name"),
    ({"TL_MODEL": "gpt 4o"}, "invalid model name"),
    ({"TL_MODEL": "m" * 121}, "invalid model name"),
    ({"TL_FAIL_ON": "severe"}, "TL_FAIL_ON must be none, low, medium, high or critical"),
    ({"TL_GATE_MODE": "off"}, "TL_GATE_MODE must be warn or fail"),
    ({"TL_WARN_EXIT": "-1"}, "TL_WARN_EXIT must be a number"),
    ({"TL_WARN_EXIT": "1000"}, "TL_WARN_EXIT must be a number"),
    ({"TL_MAX_TURNS": "ten"}, "TL_MAX_TURNS must be a number"),
    ({"TL_MAX_TURNS": "1000"}, "TL_MAX_TURNS must be a number"),
    ({"TL_CLAUDE_VERSION": "latest"}, "TL_CLAUDE_VERSION must be an exact version"),
    ({"TL_CLAUDE_VERSION": "^2.1.302"}, "TL_CLAUDE_VERSION must be an exact version"),
    ({"TL_CLAUDE_VERSION": "2.1"}, "TL_CLAUDE_VERSION must be an exact version"),
    ({"TL_BASE_BRANCH": "main; id"}, "invalid base branch"),
    ({"TL_BASE_BRANCH": "main id"}, "invalid base branch"),
    ({"BITBUCKET_PR_DESTINATION_BRANCH": "main$(id)"}, "invalid base branch"),
    ({"CHANGE_TARGET": "main`id`"}, "invalid base branch"),
    ({"CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main;id"}, "invalid base branch"),
    ({"TL_BASE_SHA": "HEAD~1"}, "invalid base commit"),
    ({"TL_BASE_SHA": SHA40[:39]}, "invalid base commit"),
    ({"TL_BASE_SHA": SHA40.upper()}, "invalid base commit"),
    ({"CI_MERGE_REQUEST_DIFF_BASE_SHA": "abc; id"}, "invalid base commit"),
]


@NEEDS_BASH
@pytest.mark.parametrize("variables, message", REFUSED)
def test_given_an_unsafe_runner_input_when_the_runner_starts_then_it_exits_2_before_any_work(
    tmp_path, variables, message
):
    result = _runner(tmp_path, **variables)

    assert result.returncode == 2
    assert result.stderr.startswith("threatlint: ")
    assert message in result.stderr
    # Nothing was planned and the output directory was never made.
    assert result.stdout == ""
    assert not (tmp_path / "out").exists()


ACCEPTED = [
    {"TL_AGENT": "appsec-" + "a" * 60},
    {"TL_AGENT": "appsec-ab"},
    {"TL_MODEL": "Org/model_v1.2:latest@x-" + "m" * 96},
    {"TL_PROVIDER": "github-models"},
    {"TL_FAIL_ON": "CRITICAL", "TL_GATE_MODE": "FAIL"},
    {"TL_FAIL_ON": "none"},
    {"TL_WARN_EXIT": "999", "TL_MAX_TURNS": "0"},
    {"TL_CLAUDE_VERSION": "10.20.30"},
    {"TL_BASE_SHA": SHA40},
    {"TL_BASE_SHA": SHA64},
    {"TL_BASE_BRANCH": "release/2026.11_hotfix-1"},
    # An explicit base branch wins, so GitLab's diff base SHA is never read or checked.
    {"TL_BASE_BRANCH": "main", "CI_MERGE_REQUEST_DIFF_BASE_SHA": "abc; id"},
    # An explicit base branch also shadows the CI system's target branch variables.
    {"TL_BASE_BRANCH": "main", "BITBUCKET_PR_DESTINATION_BRANCH": "x; id"},
]


@NEEDS_BASH
@pytest.mark.parametrize("variables", ACCEPTED)
def test_given_a_documented_runner_input_when_validated_then_only_the_checkout_check_remains(
    tmp_path, variables
):
    result = _runner(tmp_path, **variables)

    # The last check before python3 and git is that TL_ROOT holds Threatlint: reaching it proves
    # every pattern above it accepted the value.
    assert result.returncode == 2
    assert result.stderr.startswith("threatlint: Threatlint was not found at TL_ROOT=")
    assert result.stdout == ""
    assert not (tmp_path / "out").exists()


def _literal_block(path, marker, key):
    """The dedented YAML block scalar of the first `key` line after the `marker` line."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == marker)
    header = next(i for i in range(start, len(lines)) if lines[i].strip().lstrip("- ") == key)
    indent = len(lines[header]) - len(lines[header].lstrip(" -"))
    body = []
    for line in lines[header + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body)) + "\n"


def _resolve_step():
    return _literal_block(ACTION, "id: resolve", "run: |")


def _resolve(tmp_path, **variables):
    script = tmp_path / "resolve.sh"
    script.write_text(_resolve_step(), encoding="utf-8", newline="\n")
    env = _base_env(tmp_path)
    env.update(
        {
            "TL_AGENT": "appsec-code-reviewer",
            "TL_PROVIDER": "claude",
            "TL_SEVERITY": "high",
            "TL_GATE_MODE": "warn",
            "TL_MODEL": "",
            "TL_TURNS": "25",
            "TL_SCRIPTS": str(tmp_path / "missing-scripts"),
            "GITHUB_OUTPUT": str(tmp_path / "github-output"),
            **variables,
        }
    )
    command = [BASH, str(script)]
    return subprocess.run(command, capture_output=True, text=True, env=env, timeout=60)


ACTION_REFUSED = [
    ({"TL_PROVIDER": "lmstudio"}, "::error::provider must be claude, openai, or github-models"),
    ({"TL_SEVERITY": "HIGH"}, "::error::fail-on-severity must be none"),
    ({"TL_GATE_MODE": "off"}, "::error::gate-mode must be warn or fail"),
    ({"TL_AGENT": "../evil"}, "::error::Invalid agent ID"),
    ({"TL_AGENT": "appsec-a"}, "::error::Invalid agent ID"),
    ({"TL_MODEL": "x --dangerously-skip-permissions"}, "::error::Invalid model name"),
    ({"TL_MODEL": "m" * 121}, "::error::Invalid model name"),
    ({"TL_TURNS": "25 --allowedTools Write"}, "::error::max-turns must be an integer"),
    ({"TL_TURNS": ""}, "::error::max-turns must be an integer"),
    ({"TL_TURNS": "1000"}, "::error::max-turns must be an integer"),
]


@NEEDS_BASH
@pytest.mark.parametrize("variables, message", ACTION_REFUSED)
def test_given_an_unsafe_action_input_when_the_resolve_step_runs_then_it_fails_with_an_annotation(
    tmp_path, variables, message
):
    result = _resolve(tmp_path, **variables)

    # The composite action reports on GitHub's annotation channel and exits 1, not the runner's 2.
    assert result.returncode == 1
    assert message in result.stdout
    assert not (tmp_path / "github-output").exists()


@NEEDS_BASH
@pytest.mark.parametrize(
    "variables",
    [
        {},
        {"TL_PROVIDER": "openai", "TL_SEVERITY": "none", "TL_GATE_MODE": "fail"},
        {"TL_MODEL": "claude-opus-5-5", "TL_TURNS": "999"},
        {"TL_AGENT": "appsec-" + "a" * 60},
    ],
)
def test_given_valid_action_inputs_when_the_resolve_step_runs_then_no_annotation_is_raised(
    tmp_path, variables
):
    result = _resolve(tmp_path, **variables)

    # Validation passed; the step then stops at the missing scripts directory, before python3.
    assert result.returncode == 1
    assert "::error::" not in result.stdout
    assert "missing-scripts" in result.stderr
    assert not (tmp_path / "github-output").exists()


def test_given_the_composite_action_when_claude_args_are_read_then_only_checked_inputs_appear():
    text = ACTION.read_text(encoding="utf-8")
    claude_args = re.search(r"(?ms)^        claude_args: \|\n(.*?)\n\n", text)[1]
    resolve_at = text.index("id: resolve")
    claude_at = text.index("claude_args: |")

    # Only the three inputs the resolve step validates reach Claude Code's command line.
    assert set(re.findall(r"inputs\.([\w-]+)", claude_args)) == {"agent", "max-turns", "model"}
    assert resolve_at < claude_at
    assert '--allowedTools "Read,Grep,Glob,Bash"' in claude_args


def test_given_the_composite_action_when_run_steps_are_read_then_inputs_arrive_only_by_env():
    text = ACTION.read_text(encoding="utf-8")
    runs = re.findall(r"(?ms)^      run: \|\n(.*?)(?=^    - |\Z)", text)

    assert len(runs) >= 3
    for body in runs:
        assert "${{" not in body


def _azure_resolve(tmp_path, **variables):
    script = tmp_path / "azure-resolve.sh"
    body = _literal_block(AZURE_STEPS, "steps:", "bash: |")
    script.write_text(body, encoding="utf-8", newline="\n")
    root = tmp_path / "not-threatlint"
    root.mkdir(exist_ok=True)
    env = _base_env(tmp_path)
    env.update(
        {
            "TL_AGENT": AGENT,
            "TL_MODEL": "",
            "TL_PROVIDER": "claude",
            "TL_SEVERITY": "high",
            "TL_ROOT": root.as_posix(),
            "TL_SOURCE": tmp_path.as_posix(),
            "AGENT_TEMPDIRECTORY": tmp_path.as_posix(),
            **variables,
        }
    )
    command = [BASH, str(script)]
    return subprocess.run(command, capture_output=True, text=True, env=env, timeout=60)


AZURE_REFUSED = [
    ({"TL_AGENT": "../evil"}, "Invalid agent ID"),
    ({"TL_AGENT": "appsec-a"}, "Invalid agent ID"),
    ({"TL_AGENT": "appsec-x$(id)"}, "Invalid agent ID"),
    ({"TL_AGENT": "appsec-" + "a" * 61}, "Invalid agent ID"),
    ({"TL_MODEL": "x --dangerously-skip-permissions"}, "Invalid model name"),
    ({"TL_MODEL": "gpt 4o"}, "Invalid model name"),
    ({"TL_MODEL": "m" * 121}, "Invalid model name"),
]


@NEEDS_BASH
@pytest.mark.parametrize("variables, message", AZURE_REFUSED)
def test_given_an_unsafe_azure_input_when_the_resolve_step_runs_then_it_logs_a_vso_error(
    tmp_path, variables, message
):
    result = _azure_resolve(tmp_path, **variables)

    # Azure Pipelines reads errors from the ##vso logging command, not "::error::" or "threatlint:".
    assert result.returncode == 1
    assert result.stdout == f"##vso[task.logissue type=error]{message}\n"
    assert "task.setvariable" not in result.stdout


@NEEDS_BASH
@pytest.mark.parametrize(
    "variables",
    [
        {},
        {"TL_MODEL": "Org/model_v1.2:latest@x-" + "m" * 96},
        {"TL_AGENT": "appsec-" + "a" * 60},
        # Provider and severity are limited by the template's parameter values, not the script.
        {"TL_PROVIDER": "lmstudio", "TL_SEVERITY": "severe"},
    ],
)
def test_given_valid_azure_inputs_when_the_resolve_step_runs_then_only_the_checkout_check_fails(
    tmp_path, variables
):
    result = _azure_resolve(tmp_path, **variables)

    assert result.returncode == 1
    expected = "##vso[task.logissue type=error]Threatlint was not found at threatlintPath."
    assert result.stdout.startswith(expected)
    assert "Invalid" not in result.stdout
    assert "task.setvariable" not in result.stdout


def _fragment(path, last):
    """Lines from the `mkdir -p ... .claude/agents` line to the next `last` line, dedented."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(
        i for i, line in enumerate(lines) if "mkdir -p" in line and ".claude/agents" in line
    )
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == last)
    return "set -euo pipefail\n" + textwrap.dedent("\n".join(lines[start : end + 1])) + "\n"


def _stage_script(which):
    if which == "action":
        marker = "- name: Stage canonical agent and skills for Claude Code"
        return _literal_block(ACTION, marker, "run: |")
    if which == "runner":
        return _fragment(RUNNER, "done")
    return _fragment(AZURE_STEPS, "done")


def _canonical_root(tmp_path):
    root = tmp_path / "threatlint"
    data = root / "src" / "threatlint" / "data"
    (data / "agents").mkdir(parents=True)
    (data / "agents" / f"{AGENT}.md").write_text("CANONICAL AGENT\n", encoding="utf-8")
    for name in ("threatlint-alpha", "threatlint-beta", "other-skill"):
        (data / "skills" / name).mkdir(parents=True)
        text = f"CANONICAL {name}\n"
        (data / "skills" / name / "SKILL.md").write_text(text, encoding="utf-8")
    return root


def _stage(tmp_path, which, workspace):
    script = tmp_path / f"stage-{which}.sh"
    script.write_text(_stage_script(which), encoding="utf-8", newline="\n")
    env = _base_env(tmp_path)
    env.update(
        {
            "TL_AGENT": AGENT,
            "TL_ROOT": _canonical_root(tmp_path).as_posix(),
            "GITHUB_WORKSPACE": workspace.as_posix(),
            "TL_SOURCE": workspace.as_posix(),
        }
    )
    command = [BASH, str(script)]
    return subprocess.run(
        command, capture_output=True, text=True, env=env, cwd=workspace, timeout=60
    )


STAGERS = ["action", "runner", "azure"]


# Pinned as it is today: definitions are copied only when the analysed checkout has none, so a
# pull request that adds .claude/agents/<agent>.md or a threatlint-* skill supplies its own.
@NEEDS_BASH
@pytest.mark.parametrize("which", STAGERS)
def test_given_a_checkout_with_its_own_agent_when_staged_then_the_checkout_copy_is_kept(
    tmp_path, which
):
    workspace = tmp_path / "workspace"
    agents = workspace / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / f"{AGENT}.md").write_text("PR AGENT\n", encoding="utf-8")
    alpha = workspace / ".claude" / "skills" / "threatlint-alpha"
    alpha.mkdir(parents=True)
    (alpha / "SKILL.md").write_text("PR ALPHA\n", encoding="utf-8")

    result = _stage(tmp_path, which, workspace)

    assert result.returncode == 0, result.stderr
    assert (agents / f"{AGENT}.md").read_text(encoding="utf-8") == "PR AGENT\n"
    assert (alpha / "SKILL.md").read_text(encoding="utf-8") == "PR ALPHA\n"
    beta = workspace / ".claude" / "skills" / "threatlint-beta" / "SKILL.md"
    assert beta.read_text(encoding="utf-8") == "CANONICAL threatlint-beta\n"
    assert not (workspace / ".claude" / "skills" / "other-skill").exists()


@NEEDS_BASH
@pytest.mark.parametrize("which", STAGERS)
def test_given_a_checkout_without_definitions_when_staged_then_canonical_ones_are_copied(
    tmp_path, which
):
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    result = _stage(tmp_path, which, workspace)

    assert result.returncode == 0, result.stderr
    agent = workspace / ".claude" / "agents" / f"{AGENT}.md"
    assert agent.read_text(encoding="utf-8") == "CANONICAL AGENT\n"
    skills = sorted(path.name for path in (workspace / ".claude" / "skills").iterdir())
    # Only threatlint-* skills are staged, never other folders under data/skills.
    assert skills == ["threatlint-alpha", "threatlint-beta"]
