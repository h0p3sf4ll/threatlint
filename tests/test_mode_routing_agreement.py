"""Feature: the mode tables of the CLI, the CI script and the composite action agree.

Three literal mode tables route a mode name to an agent: run_context._MODE_TO_AGENT (the CLI),
appsec_api._MODE_TO_AGENT (the CI script, shipped twice byte for byte) and the Teams bot (pinned
in web/tests/teams-bot.test.cjs). Their vocabularies differ on purpose; these scenarios pin that
shared names route alike, that each table covers every agent, the ordered CI table, the
composite action's agent-to-mode inversion (by running its real resolve step), which modes may
be split into parallel source scopes, and that an unknown mode or agent is refused.
Everything runs offline: the CI script is loaded in a separate interpreter and the action step
runs in a temporary git repository with a python3 shim that points at this interpreter.
"""

import functools
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from threatlint import agent_batch
from threatlint.cli import build_parser
from threatlint.run_context import _MODE_TO_AGENT as CLI_MODES
from threatlint.skills import AGENT_ALIASES, skill_map
from helpers.shell import find_bash as _bash

ROOT = Path(__file__).resolve().parents[1]
CI_COPIES = {
    "packaged": ROOT / "src" / "threatlint" / "data" / "scripts" / "appsec_api.py",
    "checkout": ROOT / ".github" / "scripts" / "appsec_api.py",
}
ACTION = ROOT / ".github" / "actions" / "threatlint" / "action.yml"

# The CI table in its own order (the order of the --mode choices), reviewed.
CI_PAIRS = [
    ("pr-review", "appsec-code-reviewer"),
    ("threat-model", "appsec-threat-modeler"),
    ("secrets-scan", "appsec-secrets-scanner"),
    ("iac-review", "appsec-iac-reviewer"),
    ("cicd-audit", "appsec-cicd-auditor"),
    ("dependency-audit", "appsec-dependency-auditor"),
    ("api-security", "appsec-api-security-reviewer"),
    ("auth-review", "appsec-auth-reviewer"),
    ("red-team", "appsec-red-team"),
    ("attack-tree", "appsec-attack-tree"),
    ("compliance-check", "appsec-compliance-checker"),
    ("threat-delta", "appsec-threat-delta"),
    ("verify-fix", "appsec-verify-fix"),
    ("fp-review", "appsec-findings-reviewer"),
    ("runtime-review", "appsec-runtime-reviewer"),
    ("business-logic-review", "appsec-business-logic-reviewer"),
    ("client-security-review", "appsec-client-security-reviewer"),
    ("crypto-review", "appsec-crypto-reviewer"),
    ("ai-security-review", "appsec-ai-security-reviewer"),
    ("security-test-plan", "appsec-security-test-planner"),
    ("secure-codegen-review", "appsec-secure-codegen-reviewer"),
    ("privacy-review", "appsec-privacy-reviewer"),
    ("detect-xshell", "appsec-xshell-detector"),
    ("chain-findings", "appsec-chain-analyst"),
    ("architecture-review", "appsec-architecture-reviewer"),
    ("vulnerability-scan", "appsec-vulnerability-scanner"),
]

# CLI modes whose agent consumes shared findings or runtime evidence, or chains findings across the
# whole repository, so a targets list is refused.
NOT_PARTITIONABLE = {
    "fp-review",
    "compliance-check",
    "attack-tree",
    "red-team",
    "threat-delta",
    "verify-fix",
    "runtime-review",
    "security-test-plan",
    "chain-findings",
    "vulnerability-scan",
}
STAY_TOGETHER = (
    "Parallel target lists require a source-review role; shared findings and runtime evidence "
    "stay together"
)


@functools.lru_cache(maxsize=None)
def _ci_script(copy):
    """The CI table's ordered pairs, its retired-id table and its parser's exit code for an unknown mode."""
    # A separate interpreter, so the script's sys.path and module imports stay out of pytest.
    code = (
        "import json, runpy, sys\n"
        "m = runpy.run_path(sys.argv[1])\n"
        "try:\n"
        "    m['_parse_args'](['--mode', 'no-such-mode', '--provider', 'openai'])\n"
        "    refused = None\n"
        "except SystemExit as stop:\n"
        "    refused = stop.code\n"
        "print(json.dumps({'pairs': list(m['_MODE_TO_AGENT'].items()), 'aliases': m['_AGENT_ALIASES'],"
        " 'refused': refused}))\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", code, str(CI_COPIES[copy])],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    loaded = json.loads(result.stdout)
    return [tuple(pair) for pair in loaded["pairs"]], loaded["aliases"], loaded["refused"]


@pytest.mark.parametrize("copy", sorted(CI_COPIES))
def test_given_each_ci_copy_when_its_table_is_read_then_the_ordered_pairs_are_the_reviewed_ones(
    copy,
):
    pairs, aliases, _ = _ci_script(copy)
    assert pairs == CI_PAIRS
    # The standalone script keeps its own copy of the retired ids; it must match the package's.
    assert aliases == dict(AGENT_ALIASES)


def test_given_the_ci_table_when_inverted_then_each_agent_has_exactly_one_mode():
    agents = [agent for _, agent in CI_PAIRS]
    assert len(set(agents)) == len(agents)


@pytest.mark.parametrize(
    "table",
    [dict(CLI_MODES), dict(CI_PAIRS)],
    ids=["cli", "ci"],
)
def test_given_a_mode_table_when_its_agents_are_collected_then_they_are_every_registered_agent(
    table,
):
    assert set(table.values()) == set(skill_map())


def test_given_the_cli_and_ci_tables_when_a_mode_name_is_shared_then_both_route_it_alike():
    ci = dict(CI_PAIRS)
    shared = sorted(set(CLI_MODES) & set(ci))
    assert len(shared) == 25
    assert {mode: CLI_MODES[mode] for mode in shared} == {mode: ci[mode] for mode in shared}
    assert sorted(set(CLI_MODES) - set(ci)) == ["security-review", "threat-model-deep"]
    assert sorted(set(ci) - set(CLI_MODES)) == ["pr-review"]


def test_given_an_unknown_mode_when_the_cli_parses_it_then_it_exits_2():
    with pytest.raises(SystemExit) as stop:
        build_parser().parse_args(["run", "no-such-mode"])
    assert stop.value.code == 2


@pytest.mark.parametrize("copy", sorted(CI_COPIES))
def test_given_an_unknown_mode_when_the_ci_script_parses_it_then_it_exits_2(copy):
    _, _, refused = _ci_script(copy)
    assert refused == 2


def _batch_arguments(tmp_path, mode):
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps(["src/a", "src/b"]), encoding="utf-8")
    return build_parser().parse_args(
        ["run", mode, "--targets-file", str(targets), "--output-dir", str(tmp_path / "reports")]
    )


def test_given_every_cli_mode_when_a_targets_list_is_loaded_then_exactly_the_shared_evidence_modes_are_refused(
    tmp_path,
):
    refused = set()
    for mode in CLI_MODES:
        try:
            assert agent_batch.load_targets(_batch_arguments(tmp_path, mode)) == ["src/a", "src/b"]
        except ValueError as error:
            assert str(error) == STAY_TOGETHER, mode
            refused.add(mode)
    assert refused == NOT_PARTITIONABLE
    assert not (tmp_path / "reports").exists()


# --- The composite action's resolve step, run as written.


BASH = _bash()
NEEDS_BASH = pytest.mark.skipif(
    BASH is None, reason="needs bash (Git Bash on Windows) to run the action's shell text"
)


def _resolve_step():
    """The dedented `run: |` block of the step with `id: resolve` (reads action.yml)."""
    lines = ACTION.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "id: resolve")
    header = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[header]) - len(lines[header].lstrip())
    body = []
    for line in lines[header + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body)) + "\n"


@pytest.fixture(scope="module")
def action_workspace(tmp_path_factory):
    """A temporary repository with one commit, the step script and a python3 shim."""
    root = tmp_path_factory.mktemp("action-resolve")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(root),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for name in ("SYSTEMROOT", "TEMP", "TMP"):
        if name in os.environ:
            env[name] = os.environ[name]
    repo = root / "repo"
    repo.mkdir()
    for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "one"]):
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
            check=True,
            env=env,
            capture_output=True,
            timeout=60,
        )
    shims = root / "shims"
    shims.mkdir()
    shim = shims / "python3"
    # The runner image has python3; this machine may not, so the step's python3 is this one.
    shim.write_text(
        f"#!/bin/sh\nexec '{Path(sys.executable).as_posix()}' \"$@\"\n",
        encoding="utf-8",
        newline="\n",
    )
    shim.chmod(0o755)
    script = root / "resolve.sh"
    script.write_text(_resolve_step(), encoding="utf-8", newline="\n")
    env["PATH"] = str(shims) + os.pathsep + env["PATH"]
    return root, repo, script, env


def _resolve(workspace, agent):
    root, repo, script, base_env = workspace
    output = root / f"output-{agent}"
    env = dict(base_env)
    env.update(
        {
            "TL_AGENT": agent,
            "TL_PROVIDER": "claude",
            "TL_SEVERITY": "high",
            "TL_GATE_MODE": "warn",
            "TL_MODEL": "",
            "TL_TURNS": "25",
            "TL_FINDINGS": "",
            "TL_SCRIPTS": str(ROOT / ".github" / "scripts"),
            "GITHUB_OUTPUT": str(output),
            "GITHUB_SHA": "HEAD",
            "RUNNER_TEMP": str(root),
        }
    )
    result = subprocess.run(
        [BASH, str(script)], cwd=repo, capture_output=True, text=True, env=env, timeout=120
    )
    return result, output


# Each registered agent resolves to itself; a retired id a caller's workflow may still pin
# resolves to the agent that replaced it, so no later step sees the old id.
RESOLVE_ROWS = [(mode, agent, agent) for mode, agent in CI_PAIRS] + [
    (dict((a, m) for m, a in CI_PAIRS)[current], retired, current)
    for retired, current in sorted(AGENT_ALIASES.items())
]


@NEEDS_BASH
@pytest.mark.parametrize(
    "mode, given, agent", RESOLVE_ROWS, ids=[given for _, given, _ in RESOLVE_ROWS]
)
def test_given_an_agent_input_when_the_action_resolve_step_runs_then_it_outputs_the_agents_mode(
    action_workspace, mode, given, agent
):
    result, output = _resolve(action_workspace, given)

    assert result.returncode == 0, result.stderr
    lines = output.read_text(encoding="utf-8").splitlines()
    assert f"mode={mode}" in lines
    assert f"agent={agent}" in lines
    assert [line for line in lines if line.startswith(("report=", "sarif="))] == [
        f"report={action_workspace[0]}/threatlint-{agent}.md",
        f"sarif={action_workspace[0]}/threatlint-{agent}.sarif",
    ]


@NEEDS_BASH
def test_given_an_unregistered_agent_when_the_action_resolve_step_runs_then_it_fails_closed(
    action_workspace,
):
    result, output = _resolve(action_workspace, "appsec-no-such-agent")

    assert result.returncode != 0
    assert "Unknown Threatlint agent: appsec-no-such-agent" in result.stderr
    assert not output.exists()
