"""Bitbucket Pipelines and Jenkins share ci/threatlint-run.sh; check its resolution, gating and helpers offline."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "ci" / "threatlint-run.sh"
POSIX_SHELL = pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="Requires a POSIX shell (the runner targets Linux CI agents)")


def _source(tmp_path):
    repo = tmp_path / "source"
    repo.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    for args in (["init", "-q", "-b", "main"], ["commit", "-q", "--allow-empty", "-m", "one"], ["commit", "-q", "--allow-empty", "-m", "two"]):
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.test", *args], check=True, env=env, capture_output=True)
    return repo, env


def _run(tmp_path, **variables):
    repo, env = _source(tmp_path)
    env.update({"TL_ROOT": str(ROOT), "TL_SOURCE": str(repo), "TL_DRY_RUN": "1", "TL_OUTPUT_DIR": str(tmp_path / "out"), **variables})
    return subprocess.run(["bash", str(RUNNER)], capture_output=True, text=True, env=env, cwd=repo)


@POSIX_SHELL
def test_runner_resolves_agent_mode_and_commit_range_without_calling_a_model(tmp_path):
    result = _run(tmp_path, TL_AGENT="appsec-code-reviewer")
    assert result.returncode == 0, result.stderr
    assert "agent=appsec-code-reviewer mode=pr-review provider=claude" in result.stdout
    assert "gate=high/warn" in result.stdout and f"report={tmp_path / 'out'}/threatlint-appsec-code-reviewer.md" in result.stdout


@pytest.mark.parametrize("variables, message", [
    ({"TL_AGENT": "../../etc"}, "invalid agent"), ({"TL_PROVIDER": "bash"}, "provider"),
    ({"TL_GATE_MODE": "maybe"}, "TL_GATE_MODE"), ({"TL_BASE_BRANCH": "main; rm -rf /"}, "base branch"),
    ({"TL_CLAUDE_VERSION": "latest"}, "exact version"), ({"TL_AGENT": "appsec-not-a-real-agent"}, "Unknown Threatlint agent"),
])
@POSIX_SHELL
def test_runner_rejects_unsafe_or_unknown_inputs(tmp_path, variables, message):
    result = _run(tmp_path, **variables)
    assert result.returncode != 0 and message in (result.stderr + result.stdout)


def _gate(tmp_path, report_text, *args):
    report = tmp_path / "report.md"
    report.write_text(report_text, encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if key not in ("GITHUB_ACTIONS", "TF_BUILD")}
    return subprocess.run([sys.executable, str(ROOT / ".github/scripts/gate_report.py"), "--report", str(report), *args],
                          capture_output=True, text=True, env=env)


FINDING = "#### [CR-001] — Unsigned webhook\n**Severity**: HIGH\n**Confidence**: CONFIRMED\n"


def test_gate_warn_exit_code_lets_jenkins_mark_a_build_unstable(tmp_path):
    assert _gate(tmp_path, FINDING, "--mode", "warn").returncode == 0
    assert _gate(tmp_path, FINDING, "--mode", "warn", "--warn-exit-code", "3").returncode == 3
    assert _gate(tmp_path, FINDING, "--mode", "fail", "--warn-exit-code", "3").returncode == 1
    assert _gate(tmp_path, "No findings.\n", "--mode", "warn", "--warn-exit-code", "3").returncode == 0


def test_bitbucket_pipeline_files_are_valid_and_pin_threatlint():
    yaml = pytest.importorskip("yaml")
    example = yaml.safe_load((ROOT / "bitbucket-pipelines/bitbucket-pipelines.example.yml").read_text())
    shared = yaml.safe_load((ROOT / "bitbucket-pipelines/threatlint-shared-pipelines.yml").read_text())
    step = example["definitions"]["steps"][0]["step"]
    assert any("threatlint-run.sh" in line for line in step["script"]) and step["artifacts"] == ["threatlint-reports/**"]
    assert "pull-requests" in example["pipelines"]
    assert shared["export"] is True and "threatlint-review" in shared["definitions"]["pipelines"]
    assert any("THREATLINT_REF:?" in line for line in shared["definitions"]["pipelines"]["threatlint-review"][0]["step"]["script"])


def test_bitbucket_pr_comment_skips_outside_pull_requests_and_keeps_the_executive_tier(tmp_path, monkeypatch, capsys):
    sys.path.insert(0, str(ROOT / "ci"))
    import bitbucket_pr_comment as comment
    for name in ("BITBUCKET_PR_ID", "BITBUCKET_ACCESS_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    assert comment.main(["--report", str(tmp_path / "missing.md"), "--agent", "appsec-code-reviewer"]) == 0
    assert "Not a pull request build" in capsys.readouterr().out
    body = comment.body_for("# Review\n\nSummary here\n\n## TIER 2 — TECHNICAL REVIEW\n\nsecret detail", "appsec-code-reviewer", "https://bitbucket.org/x")
    assert "Summary here" in body and "secret detail" not in body and "threatlint:report agent=appsec-code-reviewer" in body
