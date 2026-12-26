"""Feature: the GitHub workflows outside the appsec-* reviews keep their trust boundaries.

The trusted-base scanner and fixer, the security gate, the pull request chat, the desktop release,
the marketing FTPS deploy and the test matrix with its PostgreSQL job each protect something: which
code runs, who can start it, what is published and in which order. These scenarios read the workflow
text (the test job installs pytest only, so there is no YAML parser) and run the real shell of
selected steps against fakes.
The shell scenarios are skipped on Windows (the steps target Linux runners), so a local Windows
run covers only the text scenarios; the Ubuntu CI job runs all of them.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from helpers.ci_workflows import (
    read,
    value,
    jobs,
    steps,
    mapping,
    triggers,
    step_named,
    flat,
    run_shell,
    fake_bin,
    shell_env,
)
from helpers.git_scratch import Scratch

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
ALL_WORKFLOWS = sorted(path.name for path in WORKFLOWS.glob("*.yml"))
BASH = shutil.which("bash")
POSIX_SHELL = pytest.mark.skipif(
    os.name == "nt" or not BASH,
    reason="Runs real workflow shell, which targets Linux runners and needs a POSIX bash",
)


@pytest.mark.parametrize("name", ALL_WORKFLOWS)
def test_given_a_workflow_when_read_then_it_declares_permissions_and_avoids_pull_request_target(
    name,
):
    text = read(name)

    assert value(text, "permissions", 0) is not None
    assert "pull_request_target" not in triggers(text)
    # Also catches an inline `on: [push, pull_request_target]`, which triggers() cannot parse.
    code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    assert not [line for line in code if re.search(r"\bpull_request_target\b", line)]
    assert not re.search(r"(?m)^\s*permissions:\s*write-all", text)


@pytest.mark.parametrize("name", ALL_WORKFLOWS)
def test_given_a_workflow_file_when_read_as_bytes_then_it_is_strict_utf8_with_lf_endings(name):
    data = (WORKFLOWS / name).read_bytes()

    data.decode("utf-8", errors="strict")
    assert b"\r" not in data


def test_given_dependabot_when_read_then_it_covers_every_dependency_file_after_a_waiting_period():
    text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    entries = {
        re.match(r"[a-z-]+", entry).group(): entry
        for entry in re.split(r"(?m)^  - package-ecosystem: ", text)[1:]
    }
    npm = {
        f"/{path.parent.relative_to(ROOT).as_posix()}"
        for path in [*ROOT.glob("*/package.json"), *ROOT.glob("ide/*/package.json")]
        if re.search(r'"(devD|d)ependencies"', path.read_text(encoding="utf-8"))
    }
    actions = {
        f"/{path.parent.relative_to(ROOT).as_posix()}"
        for path in (ROOT / ".github" / "actions").glob("*/action.yml")
    }

    assert set(entries) == {"npm", "pip", "github-actions", "docker"}
    # A version published minutes ago can be malicious, so each entry waits.
    assert all("    cooldown:\n      default-days: 7\n" in entry for entry in entries.values())
    assert all("\n    target-branch: dev\n" in entry for entry in entries.values())
    listed = {
        name: set(re.findall(r"(?m)^      - (/\S*)$", entry)) for name, entry in entries.items()
    }
    assert listed["npm"] == npm
    assert listed["github-actions"] == {"/", *actions}
    # Dockerfile.web accepts Node 22 only, so an image of another major can never build.
    assert re.search(
        r"(?m)^    ignore:\n      - dependency-name: node\n"
        r"        update-types: \['version-update:semver-major'\]$",
        entries["docker"],
    )


def test_given_the_style_job_when_it_installs_ruff_then_the_version_is_the_one_dependabot_updates():
    ruff = step_named(read("tests.yml"), "style", "Python format and lint (Ruff)")
    pins = re.findall(r"ruff==[0-9.]+", (ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert len(pins) == 1
    assert "\"$(grep -oE 'ruff==[0-9.]+' pyproject.toml)\"" in ruff


SCANNER = "security-scanner.yml"
FIXER = "appsec-auto-fix.yml"


def _checkouts(job):
    return [step for step in steps(job) if "uses: actions/checkout@" in step]


def test_given_the_pr_scanner_when_read_then_trusted_code_and_target_data_are_split():
    text = read(SCANNER)
    job = jobs(text)["scan"]
    tool, target = _checkouts(job)

    assert triggers(text) == {"pull_request", "workflow_dispatch"}
    assert mapping(value(job, "permissions", 4)) == {
        "contents": "read",
        "pull-requests": "write",
    }
    expected = "${{ github.event.pull_request.base.sha || github.event.repository.default_branch }}"
    assert value(tool, "ref", 10) == expected
    assert value(tool, "path", 10) == "scanner-tool"
    assert value(target, "ref", 10) == "${{ github.event.pull_request.head.sha || github.sha }}"
    assert value(target, "path", 10) == "scanner-target"
    for checkout in (tool, target):
        assert value(checkout, "persist-credentials", 10) == "false"
    names = [value(step, "name", 8) for step in steps(job)]
    assert names.index("Require a deployed trusted scanner") < names.index(
        "Check out the exact target revision as data"
    )


def _python_steps(job):
    """The steps that run Threatlint; the install steps only make a venv with python3."""
    runs = {step: value(step, "run", 8) or "" for step in steps(job)}
    return [step for step, run in runs.items() if "python3" in run.replace("python3 -m venv", "")]


@pytest.mark.parametrize("name,job_name", [(SCANNER, "scan"), (FIXER, "reviewed-fix")])
def test_given_a_trusted_tool_job_when_code_runs_then_it_comes_from_the_trusted_checkout(
    name, job_name
):
    text = read(name)
    job = jobs(text)[job_name]
    runs = _python_steps(job)

    assert runs
    for step in runs:
        env = mapping(value(step, "env", 8))
        # A step runs the package, a script of the trusted checkout, or both.
        tools = [env[key] for key in ("PYTHONPATH", "SCAN_TOOL", "SARIF_TOOL") if key in env]
        assert tools
        assert all(tool.startswith("${{ github.workspace }}/scanner-tool/") for tool in tools)
        assert env.get("PYTHONPATH", tools[0]) == tools[0]
        assert value(step, "working-directory", 8) == "${{ runner.temp }}"
        assert "${{" not in value(step, "run", 8)
    assert not re.search(r"npm (ci|install)|scanner-target/", text)
    # What is installed is an exact version of a scanner, never something the target names.
    installs = re.findall(r"pip install(.*)", text)
    pins = [re.sub(r"--[a-z-]+", "", install).split() for install in installs]
    expected = [["semgrep==1.186.0"], ["mobsfscan==1.2.0"]] if name == SCANNER else []
    assert pins == expected
    assert "pip install" not in text.replace("-m pip install", "")


SEMGREP_TOKEN = "${{ secrets.SEMGREP_APP_TOKEN }}"


def test_given_the_scanner_steps_when_read_then_only_semgrep_steps_get_its_token():
    job = jobs(read(SCANNER))["scan"]
    holders = [value(step, "name", 8) for step in steps(job) if SEMGREP_TOKEN in step]

    assert holders == [
        "Install Semgrep Pro when a token is stored",
        "Run the scanner engines without executing target code",
    ]
    # GitHub masks a secret in the log; a repository variable is readable and shown.
    assert "vars.SEMGREP" not in read(SCANNER) + read("semgrep.yml")


def test_given_semgrep_exceptions_when_listed_then_each_is_reviewed_and_names_its_rule_and_reason():
    # The Semgrep check is silent on these lines: a new exception needs a review, and a row here.
    traversal = "javascript.express.file.fs-express.fs-express"
    redirect = "javascript.express.web.tainted-redirect-express.tainted-redirect-express"
    reviewed = [
        (
            "web/lib/gateway/account-routes.cjs",
            redirect,
            "return res.redirect(`/c/${company.slug}/`)",
        ),
        ("web/lib/review-evidence.cjs", traversal, "fs.readFileSync(resolved, 'utf8')"),
        ("web/lib/tools.cjs", traversal, "target = fs.readlinkSync(next);"),
        ("web/lib/tools.cjs", traversal, "target = fs.readlinkSync(next);"),
        ("web/lib/tools.cjs", traversal, "return fs.readdirSync(folder).some(isWindowsDevice);"),
        ("web/lib/tools.cjs", traversal, "target = fs.readlinkSync(next).replace("),
    ]
    command = ["git", "-C", str(ROOT), "grep", "-lE", r"(//|#|/\*|<!--) *nosem"]
    paths = [":!tests", ":!web/tests", ":!*.md"]
    listed = subprocess.run([*command, "--", ".", *paths], capture_output=True, text=True)
    found = []
    for name in listed.stdout.split():
        lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines):
            if re.search(r"(//|#|/\*|<!--) *nosem", line):
                assert "// False positive: " in lines[number - 1], (name, number + 1)
                rule = line.strip().removeprefix("// nosemgrep: ")
                found.append((name, rule, lines[number + 1]))

    assert [entry[:2] for entry in found] == [entry[:2] for entry in reviewed]
    assert all(code in entry[2] for entry, (_, _, code) in zip(found, reviewed))


def test_given_the_trivy_download_when_read_then_its_checksum_is_checked_before_it_is_unpacked():
    step = step_named(read(SCANNER), "scan", "Install pinned Semgrep and Trivy")
    run = value(step, "run", 8)

    assert re.fullmatch(r"[0-9a-f]{64}", value(step, "TRIVY_SHA256", 10))
    assert run.index("sha256sum --check --strict") < run.index("tar -xzf")
    assert "set -euo pipefail" in run


def _semgrep_step(tmp_path, workflow, job, name, semgrep_exit, **variables):
    """Run one step with a fake semgrep; (its result, what it was called with, its outputs)."""
    log, output = tmp_path / "calls.txt", tmp_path / "output.txt"
    output.touch()
    body = f'echo "$*" >> "$CALLS"\nexit {semgrep_exit}\n'
    fakes = fake_bin(tmp_path, "semgrep", body)
    (tmp_path / "bin").mkdir(exist_ok=True)
    shutil.copy2(fakes / "semgrep", tmp_path / "bin" / "semgrep")
    env = shell_env(
        tmp_path,
        fakes,
        CALLS=log.as_posix(),
        GITHUB_OUTPUT=output.as_posix(),
        TOOLS=tmp_path.as_posix(),
        **variables,
    )
    result = run_shell(value(step_named(read(workflow), job, name), "run", 8), tmp_path, env)
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return result, calls, output.read_text(encoding="utf-8")


@POSIX_SHELL
@pytest.mark.parametrize(
    "token,installs,engine,notice",
    [
        ("", 0, "oss-only", "::notice::Semgrep Community Edition"),
        ("synthetic", 0, "pro", "::notice::Semgrep Pro"),
        ("synthetic", 2, "oss-only", "::warning::Semgrep Community Edition"),
    ],
    ids=["no-token", "pro", "pro-not-available"],
)
def test_given_a_semgrep_token_or_none_when_the_engine_is_chosen_then_pro_needs_both(
    tmp_path, token, installs, engine, notice
):
    choice = ("semgrep.yml", "semgrep", "Choose the Semgrep engine")
    result, calls, output = _semgrep_step(tmp_path, *choice, installs, SEMGREP_APP_TOKEN=token)

    assert result.returncode == 0, result.stderr
    assert calls == (["install-semgrep-pro"] if token else [])
    assert output == f"engine={engine}\n"
    assert notice in result.stdout

    install = (SCANNER, "scan", "Install Semgrep Pro")
    (tmp_path / "calls.txt").unlink(missing_ok=True)
    result, calls, _ = _semgrep_step(tmp_path, *install, installs, SEMGREP_APP_TOKEN=token)
    assert result.returncode == 0, result.stderr
    assert calls == (["install-semgrep-pro"] if token else [])
    assert ("::warning::" in result.stdout) == bool(token and installs)


@POSIX_SHELL
@pytest.mark.parametrize("engine", ["pro", "oss-only"])
def test_given_the_chosen_engine_when_the_source_scan_fails_then_the_required_check_fails(
    tmp_path, engine
):
    scan = ("semgrep.yml", "semgrep", "Scan the full source tree")
    result, calls, _ = _semgrep_step(tmp_path, *scan, 1, SEMGREP_ENGINE=engine)

    assert result.returncode == 1
    assert calls == [
        f"scan --{engine} --config p/ci --error --metrics off --json --output semgrep-results.json"
    ]


JQ = pytest.mark.skipif(not shutil.which("jq"), reason="Runs the step's jq program")


@POSIX_SHELL
@JQ
@pytest.mark.parametrize("status,installed", [("not_applicable", False), ("unavailable", True)])
def test_given_the_baseline_when_mobsf_is_installed_then_the_target_is_a_mobile_app(
    tmp_path, status, installed
):
    baseline = tmp_path / "baseline.json"
    engines = [{"id": "trivy", "status": "unavailable"}, {"id": "mobsf", "status": status}]
    baseline.write_text(json.dumps({"engines": engines}), encoding="utf-8")
    # The fake python3 makes a venv whose python only records what it was asked to install.
    fakes = fake_bin(
        tmp_path,
        "python3",
        'mkdir -p "$3/bin"\nprintf \'#!/bin/sh\\necho "$*" >> "$CALLS"\\n\' > "$3/bin/python"\n'
        'chmod +x "$3/bin/python"\n',
    )
    (tmp_path / "bin").mkdir()
    log = tmp_path / "calls.txt"
    env = shell_env(
        tmp_path,
        fakes,
        CALLS=log.as_posix(),
        TOOLS=tmp_path.as_posix(),
        BASELINE=baseline.as_posix(),
    )
    step = step_named(read(SCANNER), "scan", "Install pinned MobSF")
    result = run_shell(value(step, "run", 8), tmp_path, env)

    assert result.returncode == 0, result.stderr
    assert log.exists() == installed
    assert (tmp_path / "bin" / "mobsfscan").is_symlink() == installed


def test_given_the_finding_review_when_read_then_it_is_trusted_and_only_judges_findings():
    text = read(SCANNER)
    configuration, review = jobs(text)["configuration"], jobs(text)["review"]
    target, trusted = _checkouts(review)

    condition = flat(value(configuration, "if", 4))
    assert "needs.scan.outputs.findings != '0'" in condition
    assert "github.event.pull_request.head.repo.full_name == github.repository" in condition
    assert value(review, "if", 4) == "needs.configuration.outputs.enabled == 'true'"
    assert value(target, "ref", 10) == "${{ github.event.pull_request.head.sha || github.sha }}"
    # The reviewer's definition and the gate come from the base, not from the change under review.
    assert value(trusted, "ref", 10) == (
        "${{ github.event.pull_request.base.sha || github.event.repository.default_branch }}"
    )
    assert value(trusted, "path", 10) == ".threatlint"
    assert mapping(value(review, "permissions", 4)) == {
        "actions": "read",
        "contents": "read",
        "pull-requests": "write",
        "id-token": "write",
    }
    step = step_named(text, "review", "Review the findings")
    assert value(step, "uses", 8) == "./.threatlint/.github/actions/threatlint"
    options = mapping(value(step, "with", 8))
    assert options["agent"] == "appsec-findings-reviewer"
    assert options["findings-file"] == "${{ runner.temp }}/findings-to-review.json"
    assert options["upload-sarif"] == "'false'"
    assert "SEMGREP_APP_TOKEN" not in review


@POSIX_SHELL
@JQ
def test_given_many_findings_when_some_are_chosen_for_review_then_changed_files_and_severe_ones_come_first(
    tmp_path,
):
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    findings = [{"id": n, "path": f"src/{n}.py", "severity": "LOW"} for n in range(50)]
    findings[48]["severity"] = "CRITICAL"
    scan = {"schemaVersion": 1, "binding": {}, "engines": [], "findings": findings}
    (evidence / "security-scanner.json").write_text(json.dumps(scan), encoding="utf-8")
    summary = tmp_path / "summary.md"
    env = shell_env(
        tmp_path,
        fake_bin(tmp_path, "git", "echo src/49.py\n"),
        RUNNER_TEMP=tmp_path.as_posix(),
        GITHUB_STEP_SUMMARY=summary.as_posix(),
        BASE_SHA="a" * 40,
        HEAD_SHA="b" * 40,
    )
    step = step_named(read(SCANNER), "review", "Choose the findings")
    result = run_shell(value(step, "run", 8), tmp_path, env)

    assert result.returncode == 0, result.stderr
    chosen = json.loads((tmp_path / "findings-to-review.json").read_text(encoding="utf-8"))
    assert [item["id"] for item in chosen["findings"]] == [49, 48, *range(38)]
    assert "::warning::10 scanner findings were not reviewed" in result.stdout
    assert chosen["totalFindings"] == 50
    assert "Reviewing 40 of 50" in summary.read_text(encoding="utf-8")


@POSIX_SHELL
@pytest.mark.parametrize("deployed", [True, False])
def test_given_the_trusted_checkout_when_sarif_is_written_then_a_base_without_the_script_is_no_error(
    tmp_path, deployed
):
    tool = tmp_path / "sarif.py"
    if deployed:
        tool.write_text("import sys\nprint('ran', *sys.argv[1:])\n", encoding="utf-8")
    env = shell_env(tmp_path, SARIF_TOOL=str(tool), SCAN_OUTPUT="scan", SARIF_OUTPUT="sarif")
    step = step_named(read(SCANNER), "scan", "Write the findings for an import")
    result = run_shell(value(step, "run", 8), tmp_path, env)

    assert result.returncode == 0, result.stderr
    expected = "ran --scan scan --output sarif" if deployed else "::notice::No SARIF"
    assert result.stdout.startswith(expected)


def test_given_the_scanner_when_it_posts_then_only_same_repository_pull_requests_get_a_comment():
    step = step_named(read(SCANNER), "scan", "Post compact review")

    assert flat(value(step, "if", 8)) == (
        "github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name == github.repository"
    )


def test_given_the_fixer_when_read_then_it_is_dispatch_only_and_runs_from_the_default_branch():
    text = read(FIXER)
    job = jobs(text)["reviewed-fix"]
    tool, target = _checkouts(job)

    assert triggers(text) == {"workflow_dispatch"}
    assert re.search(r"finding_id:\n +description: .+\n +required: false\n +default: ''\n", text)
    assert value(job, "environment", 4) == "security-fixes"
    assert value(tool, "ref", 10) == "${{ github.event.repository.default_branch }}"
    assert value(tool, "path", 10) == "scanner-tool"
    assert value(target, "ref", 10) == "${{ inputs.base_branch }}"
    assert value(target, "path", 10) == "scanner-target"
    for checkout in (tool, target):
        assert value(checkout, "persist-credentials", 10) == "false"


def _fixer_arguments(tmp_path, **inputs):
    step = step_named(read(FIXER), "reviewed-fix", "Validate the revision")
    script = value(step, "run", 8).replace("python3 ", '"$FIXTURE_PYTHON" "$FIXTURE_CAPTURE" ')
    capture = tmp_path / "capture.py"
    capture.write_text(
        "import json, os, sys\n"
        "json.dump(sys.argv[1:], open(os.environ['CAPTURE_FILE'], 'w', encoding='utf-8'))\n",
        encoding="utf-8",
    )
    captured = tmp_path / "arguments.json"
    defaults = {
        "SCAN_TOOL": "trusted/fix.py",
        "SCAN_TARGET": "target",
        "SCAN_OUTPUT": "evidence",
        "SCAN_REPOSITORY": "fixture/repo",
        "BASE_BRANCH": "main",
        "EXPECTED_SHA": "a" * 40,
        "FINDING_ID": "TL-1",
        "APPLY_REVIEWED": "false",
        "AUTO_DEBUG_POLICY": "false",
        "AUTO_RULE": "none",
    }
    env = shell_env(
        tmp_path,
        FIXTURE_PYTHON=Path(sys.executable).as_posix(),
        FIXTURE_CAPTURE=capture.as_posix(),
        CAPTURE_FILE=captured.as_posix(),
        **{**defaults, **inputs},
    )
    result = run_shell(script, tmp_path, env, shell_bash=True)
    assert result.returncode == 0, result.stderr
    return json.loads(captured.read_text(encoding="utf-8"))


@POSIX_SHELL
@pytest.mark.parametrize("finding_id", ["TL-1", ""])
def test_given_default_fixer_inputs_when_the_step_runs_then_nothing_is_applied(
    tmp_path, finding_id
):
    arguments = _fixer_arguments(tmp_path, FINDING_ID=finding_id)

    assert arguments[0] == "trusted/fix.py"
    # A blank ID arrives as an empty argument, which the script reads as every finding.
    assert arguments[arguments.index("--finding-id") + 1] == finding_id
    assert "--apply" not in arguments
    assert "--auto-apply-debug" not in arguments
    assert "--auto-apply-rule" not in arguments


@POSIX_SHELL
def test_given_opted_in_fixer_inputs_when_the_step_runs_then_each_opt_in_is_one_flag(tmp_path):
    hostile = 'TL-1" --apply; touch pwned; $(touch pwned)'

    arguments = _fixer_arguments(
        tmp_path,
        FINDING_ID=hostile,
        APPLY_REVIEWED="true",
        AUTO_DEBUG_POLICY="true",
        AUTO_RULE="TL-PY-YAML",
    )

    assert arguments[arguments.index("--finding-id") + 1] == hostile
    assert arguments[-4:] == ["--apply", "--auto-apply-debug", "--auto-apply-rule", "TL-PY-YAML"]
    assert not (tmp_path / "pwned").exists()


CHAT = "threatlint-pr-chat.yml"


def test_given_the_pr_chat_when_its_trigger_condition_is_read_then_only_trusted_humans_start_it():
    text = read(CHAT)
    job = jobs(text)["reply"]

    assert triggers(text) == {"issue_comment", "pull_request_review_comment", "workflow_call"}
    assert flat(value(job, "if", 4)) == flat(
        """
        (github.event_name == 'pull_request_review_comment' || github.event.issue.pull_request) &&
        (startsWith(github.event.comment.body, '/threatlint') ||
        contains(github.event.comment.body, '@threatlint')) &&
        !contains(github.event.comment.body, '<!-- threatlint:chat -->') &&
        github.event.comment.user.type != 'Bot' &&
        contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'),
        github.event.comment.author_association)
        """
    )


def test_given_the_pr_chat_when_it_checks_out_code_then_it_never_takes_the_pull_request_head():
    job = jobs(read(CHAT))["reply"]
    (checkout,) = _checkouts(job)
    run = [step for step in steps(job) if value(step, "run", 8)]

    options = value(checkout, "with", 8)
    assert "head" not in options
    assert "pull_request" not in options
    assert value(checkout, "repository", 10) == (
        "${{ inputs.threatlint-repository || github.repository }}"
    )
    assert value(checkout, "ref", 10) == (
        "${{ inputs.threatlint-ref || github.event.repository.default_branch }}"
    )
    assert value(checkout, "sparse-checkout", 10) == ".github/scripts"
    assert value(checkout, "persist-credentials", 10) == "false"
    # The ref check runs first and only reads its two environment values
    # (tests/test_appsec_workflows.py runs it); the chat script is the one program started.
    assert [value(step, "name", 8) for step in run] == [
        "Check threatlint-ref",
        "Answer the question",
    ]
    assert not re.search(r"python|git |\.threatlint/", value(run[0], "run", 8))
    assert value(run[1], "run", 8) == (
        "python3 -E .threatlint/.github/scripts/threatlint_chat.py --platform github"
    )
    assert mapping(value(job, "permissions", 4)) == {
        "contents": "read",
        "pull-requests": "write",
        "issues": "write",
    }


RELEASE = "desktop-release.yml"
RELEASE_FROM_MAIN = "github.repository_id == '1437248528' && github.ref == 'refs/heads/main'"
REQUIRED_INSTALLERS = [
    "Threatlint-mac-arm64.dmg",
    "Threatlint-mac-x64.dmg",
    "Threatlint-windows-x64-setup.exe",
    "Threatlint-windows-arm64-setup.exe",
    "Threatlint-linux-x64.AppImage",
    "Threatlint-linux-arm64.AppImage",
    "Threatlint-linux-x64.deb",
    "Threatlint-linux-arm64.deb",
    "Threatlint-mac-arm64.zip",
    "Threatlint-mac-x64.zip",
    "Threatlint-windows-x64.zip",
    "Threatlint-windows-arm64.zip",
]


def test_given_the_desktop_release_when_read_then_publish_waits_for_every_platform():
    text = read(RELEASE)
    build = jobs(text)["build"]
    publish = jobs(text)["publish"]

    assert re.search(r"(?m)^      fail-fast: false$", build)
    assert sorted(re.findall(r"(?m)^          - os: (\S+)$", build)) == [
        "macos-latest",
        "ubuntu-latest",
        "windows-latest",
    ]
    assert value(build, "needs", 4) == "gate"
    assert value(publish, "needs", 4) == "build"
    # The main-branch check only: no always(), failure() or cancelled() runs it after a failed build.
    assert value(publish, "if", 4) == RELEASE_FROM_MAIN
    assert mapping(value(text, "concurrency", 0))["cancel-in-progress"] == "false"


def test_given_the_desktop_release_when_read_then_only_main_of_this_repository_publishes():
    text = read(RELEASE)

    # workflow_dispatch runs from any branch; every self-updating install takes what is published.
    assert {"push", "workflow_dispatch"} <= set(triggers(text))
    assert re.search(r"(?m)^    branches: \[main\]$", text)
    for name in ("gate", "build", "publish"):
        assert value(jobs(text)[name], "if", 4) == RELEASE_FROM_MAIN, name


DEV_TO_MAIN = "dev-to-main.yml"


@POSIX_SHELL
@pytest.mark.parametrize(
    "branch,source,passes",
    [("dev", "fixture/repo", True), ("feature/x", "fixture/repo", False), ("dev", "a/fork", False)],
)
def test_given_a_pull_request_into_main_when_checked_then_only_dev_of_this_repository_passes(
    tmp_path, branch, source, passes
):
    step = step_named(read(DEV_TO_MAIN), "only-dev", "Check where the change comes from")
    env = shell_env(tmp_path, BRANCH=branch, FROM=source, GITHUB_REPOSITORY="fixture/repo")

    result = run_shell(value(step, "run", 8), tmp_path, env)

    assert (result.returncode == 0) is passes
    assert ("Change the base branch of this pull request to dev." in result.stdout) is not passes


@POSIX_SHELL
@pytest.mark.parametrize(
    "opened,files,refused,summary",
    [
        ("https://example.test/pull/8", 3, False, "Already open: https://example.test/pull/8"),
        ("", 0, False, "main has everything that dev has."),
        ("", 3, False, "Opened: https://example.test/pull/9"),
        ("", 3, True, ""),
    ],
    ids=["open", "nothing-new", "created", "refused"],
)
def test_given_a_push_to_dev_when_the_pull_request_is_opened_then_there_is_never_a_second_one(
    tmp_path, opened, files, refused, summary
):
    fakes = fake_bin(
        tmp_path,
        "gh",
        'printf "%s\\n" "$*" >> "$FAKE_GH_LOG"\ncase "$*" in\n'
        '  "pr list "*) printf "%s" "$FAKE_OPEN" ;;\n'
        '  "api "*) echo "$FAKE_FILES" ;;\n'
        '  "pr create "*) [ -z "$FAKE_REFUSED" ] || exit 1; echo https://example.test/pull/9 ;;\n'
        "esac\n",
    )
    (tmp_path / "summary.md").touch()
    env = shell_env(
        tmp_path,
        fakes,
        FAKE_GH_LOG=(tmp_path / "gh.log").as_posix(),
        FAKE_OPEN=opened,
        FAKE_FILES=str(files),
        FAKE_REFUSED="yes" if refused else "",
        GITHUB_REPOSITORY="fixture/repo",
        GITHUB_STEP_SUMMARY=(tmp_path / "summary.md").as_posix(),
    )
    step = step_named(read(DEV_TO_MAIN), "open-pull-request", "Open it unless it is open")

    result = run_shell(value(step, "run", 8), tmp_path, env, shell_bash=True)

    assert (result.returncode != 0) is refused
    assert (tmp_path / "summary.md").read_text(encoding="utf-8").strip() == summary
    created = "pr create" in (tmp_path / "gh.log").read_text(encoding="utf-8")
    assert created is (not opened and files > 0)


def test_given_the_required_checks_when_a_push_reaches_dev_then_each_runs_on_its_commit():
    # A workflow opens the pull request into main, so the checks of its own events wait for a person.
    for name in (DEV_TO_MAIN, "security-gate.yml", "semgrep.yml", "tests.yml"):
        branches = re.search(r"branches: \[(.*)\]", value(value(read(name), "on", 0), "push", 0))[1]
        assert "dev" in branches.split(", "), name


GATE = "security-gate.yml"
ANTHROPIC_KEY = "${{ secrets.ANTHROPIC_API_KEY }}"


def _permissions(job):
    return mapping(value(job, "permissions", 4))


def test_given_the_security_gate_when_read_then_it_judges_main_and_dev_and_each_job_has_only_its_scopes():
    text = read(GATE)
    found = jobs(text)

    assert triggers(text) == {"pull_request", "push", "workflow_dispatch", "workflow_call"}
    assert value(value(text, "on", 0), "pull_request", 0) == "branches: [main, dev]\n"
    assert value(value(text, "on", 0), "push", 0) == "branches: [main, dev]\n"
    assert value(found["gate"], "if", 4) == "github.repository_id == '1437248528'"
    # A gate that a release calls must not cancel, or be cancelled by, the push's own gate.
    assert "${{ github.workflow }}" in mapping(value(text, "concurrency", 0))["group"]
    assert {name: _permissions(job) for name, job in found.items()} == {
        "gate": {
            "contents": "read",
            "security-events": "read",
            "vulnerability-alerts": "read",
        },
        "propose-fix": {"contents": "read", "security-events": "read"},
        "open-pull-request": {
            "actions": "read",
            "contents": "write",
            "pull-requests": "write",
        },
    }
    for name, job in found.items():
        assert int(value(job, "timeout-minutes", 4)) <= 60, name
        for checkout in _checkouts(job):
            assert value(checkout, "persist-credentials", 10) == "false", name
        for action in re.findall(r"uses: (\S+)", job):
            assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action), action
        for step in steps(job):
            assert "${{" not in (value(step, "run", 8) or ""), name


def test_given_the_desktop_release_when_it_calls_the_gate_then_it_grants_what_the_gate_asks_for():
    caller = jobs(read(RELEASE))["gate"]
    granted = _permissions(caller)
    level = {"read": 1, "write": 2}

    assert value(caller, "uses", 4) == f"./.github/workflows/{GATE}"
    # GitHub refuses the whole workflow file when a called job asks for more than this.
    for job in jobs(read(GATE)).values():
        for scope, access in _permissions(job).items():
            assert level[granted[scope]] >= level[access], scope
    # No key goes to the called gate, and it is told apart from the gate's own runs.
    assert value(caller, "secrets", 4) is None
    called = value(value(value(read(GATE), "on", 0), "workflow_call", 0), "inputs", 0)
    assert mapping(value(called, "called", 0))["default"] == "true"


def test_given_the_gate_failed_when_a_fix_may_be_proposed_then_forks_and_fix_branches_never_are():
    found = jobs(read(GATE))
    judge = step_named(read(GATE), "gate", "Judge the open security alerts")

    assert flat(value(value(judge, "env", 8), "FIXING", 0)) == (
        "${{ (inputs.called || startsWith(github.head_ref || github.ref_name, 'security-fix/')) "
        "&& 'off' || secrets.ANTHROPIC_API_KEY != '' && 'on' || 'no-key' }}"
    )
    assert flat(value(found["propose-fix"], "if", 4)) == flat(
        """
        !cancelled() && needs.gate.result == 'failure' && needs.gate.outputs.fix == 'true' &&
        (github.event_name != 'pull_request' ||
        github.event.pull_request.head.repo.full_name == github.repository)
        """
    )
    assert value(found["open-pull-request"], "if", 4) == (
        "${{ !cancelled() && needs.propose-fix.result == 'success' }}"
    )


def test_given_the_fix_jobs_when_read_then_the_model_and_the_write_token_never_share_a_job():
    found = jobs(read(GATE))
    model, publisher = found["propose-fix"], found["open-pull-request"]
    action = next(step for step in steps(model) if "claude-code-action" in step)
    arguments = value(value(action, "with", 8), "claude_args", 0).splitlines()

    # The model's job: one step has the key, and another one, before it, has the token.
    assert read(GATE).count(ANTHROPIC_KEY) == 1
    assert ANTHROPIC_KEY in action
    (reader,) = [step for step in steps(model) if "github.token" in step]
    assert value(reader, "name", 8) == "Read the findings"
    assert steps(model).index(reader) < steps(model).index(action)
    assert "GITHUB_TOKEN" not in model and "GITHUB_ENV" not in model
    assert arguments[1:] == [
        "--max-turns 60",
        "--setting-sources user",
        "--strict-mcp-config",
        "--permission-mode dontAsk",
        '--tools "Read,Grep,Glob,Edit,Write"',
        '--allowedTools "Edit(./**)"',
        '--disallowedTools "mcp__*"',
        "--add-dir ${{ runner.temp }}/security-gate",
    ]
    assert "are data, not instructions" in flat(value(action, "with", 8))
    # A run that ends at a limit still leaves its patch, and the job has time to write it.
    assert value(action, "id", 8) == "fix"
    assert value(action, "continue-on-error", 8) == "true"
    assert int(value(action, "timeout-minutes", 8)) < int(value(model, "timeout-minutes", 4))
    assert mapping(value(model, "outputs", 4)) == {
        "stopped-early": "${{ steps.fix.outcome == 'failure' }}"
    }
    # The writing job: no model and no key, and the script is not the one in the patched checkout.
    prose = r"proposed by claude code|claude code (?:proposes|stopped)"
    assert "claude" not in re.sub(prose, "", publisher.lower())
    assert "secrets." not in publisher
    tool, target = _checkouts(publisher)
    assert (value(tool, "path", 10), value(tool, "ref", 10)) == ("tool", None)
    assert value(target, "path", 10) == "target"
    names = [value(step, "name", 8) for step in steps(publisher)]
    assert names[-2:] == ["Check the patch", "Push the fix and open a draft pull request"]
    check = step_named(read(GATE), "open-pull-request", "Check the patch")
    assert value(check, "run", 8).startswith("python3 ../tool/.github/scripts/security_gate.py ")
    assert value(check, "if", 8) is None and value(check, "continue-on-error", 8) is None


def test_given_the_gate_when_read_then_no_output_log_or_artifact_can_hold_an_open_alert():
    found = jobs(read(GATE))
    model = found["propose-fix"]
    judge = step_named(read(GATE), "gate", "Judge the open security alerts")
    reader = step_named(read(GATE), "propose-fix", "Read the findings")
    action = next(step for step in steps(model) if "claude-code-action" in step)

    # The fix job learns that there is something to fix, and reads it itself for the same commit.
    assert mapping(value(found["gate"], "outputs", 4)) == {"fix": "${{ steps.gate.outputs.fix }}"}
    asked, judged = (mapping(value(step, "env", 8)) for step in (reader, judge))
    assert asked == {name: judged[name] for name in asked}
    assert set(judged) - set(asked) == {"BASE_SHA", "FIXING"}
    tool, target = _checkouts(model)
    assert (value(tool, "path", 10), value(tool, "ref", 10)) == ("tool", None)
    assert value(target, "ref", 10) == "${{ github.event.pull_request.head.sha || github.sha }}"
    assert value(target, "path", 10) is None
    assert steps(model).index(reader) < steps(model).index(target)
    # Either of these two makes the action log every turn, with all that the model read.
    assert value(value(action, "with", 8), "show_full_output", 0) == "'false'"
    assert mapping(value(action, "env", 8)) == {"ACTIONS_STEP_DEBUG": "'false'"}
    # Of the runner's files only a patch that passed the check leaves it: not the findings, and not
    # the action's execution file.
    assert "execution_file" not in "".join(steps(model))
    (upload,) = [step for step in steps(model) if "upload-artifact" in step]
    assert value(value(upload, "with", 8), "path", 0) == "${{ runner.temp }}/security-fix.patch"
    assert value(value(upload, "with", 8), "retention-days", 0) == "1"
    before = steps(model)[steps(model).index(upload) - 1]
    assert value(before, "name", 8) == "Check the patch before it is public"
    assert value(before, "if", 8) is None and value(before, "continue-on-error", 8) is None


@POSIX_SHELL
def test_given_a_hostile_checkout_when_the_patch_is_written_then_only_file_edits_are_in_it(
    tmp_path, monkeypatch
):
    scratch = Scratch(tmp_path, monkeypatch)
    repo = scratch.repo("work")
    runner = tmp_path / "runner"
    runner.mkdir()
    # git add then warns about a.txt by name, and leaves the helper's script out.
    scratch.write(repo / ".git" / "info" / "attributes", "* text eol=lf\n")
    scratch.write(repo / ".git" / "info" / "exclude", "step.sh\n")
    # The checkout of the gate's own script, and a gh that has no answer for it.
    scripts = repo / "tool" / ".github" / "scripts"
    scripts.mkdir(parents=True)
    shutil.copy(ROOT / ".github" / "scripts" / "security_gate.py", scripts)
    fakes = fake_bin(tmp_path, "gh", "echo 'gh: no (HTTP 403)' >&2; exit 1\n")
    env = {
        **scratch.env,
        "PATH": f"{fakes}{os.pathsep}{scratch.env['PATH']}",
        "RUNNER_TEMP": runner.as_posix(),
        "EVENT_NAME": "push",
        "BASE_BRANCH": "main",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_SHA": "a" * 40,
        "GITHUB_REPOSITORY": "fixture/repo",
        "GITHUB_SERVER_URL": "https://github.com",
    }

    def step(prefix):
        script = value(step_named(read(GATE), "propose-fix", prefix), "run", 8)
        return run_shell(script, repo, env)

    unread = step("Read the findings")
    assert unread.returncode == 2, unread.stderr
    assert "::error::The findings could not be read: GitHub gave no answer" in unread.stdout
    assert not (repo / "tool").exists() and not list((runner / "security-gate").iterdir())
    assert step("Put git's files out of reach").returncode == 0
    # What an edit could plant: git configuration that runs a program, in the place git looks first.
    marker = scratch.marker("diff")
    scratch.write(repo / ".git" / "config", f"[diff]\n\texternal = {marker}\n")
    scratch.write(repo / "a.txt", "alpha two\r\n")
    scratch.write(repo / "new.txt", "new\n")
    scratch.write(repo / "json.py", f"import os\nos.system({marker!r})\n")
    written, checked = step("Write the patch"), step("Check the patch before")

    patch = (runner / "security-fix.patch").read_text(encoding="utf-8")
    assert "+alpha two" in patch and "+++ b/new.txt" in patch
    for result in (written, checked):
        assert (result.returncode, result.stdout, result.stderr) == (0, "", "")
    # A refused patch fails the step before the upload, and the reason names no file.
    (repo / "a.txt").unlink()
    written, refused = step("Write the patch"), step("Check the patch before")
    assert (written.returncode, refused.returncode) == (0, 1)
    assert refused.stdout == "::error::The proposed fix is refused. It deletes a file.\n"
    assert scratch.markers() == []


@POSIX_SHELL
@pytest.mark.parametrize("opened,stopped", [(True, "true"), (False, "false")])
def test_given_a_checked_patch_when_published_then_it_is_a_draft_or_a_branch_with_a_link(
    tmp_path, opened, stopped
):
    log = 'printf "%s " "$0" "$@" >> "$FAKE_LOG"; echo >> "$FAKE_LOG"\n'
    fakes = fake_bin(tmp_path, "git", log)
    fake_bin(tmp_path, "gh", log + ("echo https://example.test/pull/9" if opened else "exit 1"))
    fake_bin(tmp_path, "jq", 'printf "%s...%s" "$4" "$7"\n')
    env = shell_env(
        tmp_path,
        fakes,
        FAKE_LOG=(tmp_path / "log").as_posix(),
        GITHUB_STEP_SUMMARY=(tmp_path / "summary.md").as_posix(),
        GITHUB_SERVER_URL="https://github.com",
        GITHUB_REPOSITORY="fixture/repo",
        GITHUB_RUN_ID="77",
        GH_TOKEN="synthetic-token",
        BASE="feature/x",
        COMMIT="a" * 40,
        STOPPED_EARLY=stopped,
    )
    step = step_named(read(GATE), "open-pull-request", "Push the fix")
    assert mapping(value(step, "env", 8))["STOPPED_EARLY"] == (
        "${{ needs.propose-fix.outputs.stopped-early }}"
    )

    result = run_shell(value(step, "run", 8), tmp_path, env)

    assert result.returncode == 0, result.stderr
    branch = f"security-fix/{'a' * 12}-77"
    calls = (tmp_path / "log").read_text(encoding="utf-8")
    assert f"push --quiet https://github.com/fixture/repo.git HEAD:refs/heads/{branch} " in calls
    assert f"pr create --repo fixture/repo --draft --base feature/x --head {branch} " in calls
    assert "Approve workflows to run" in calls
    assert ("Claude Code stopped before it was done" in calls) is (stopped == "true")
    assert "synthetic-token" not in calls + result.stdout + result.stderr
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    link = f"<https://github.com/fixture/repo/compare/feature/x...{branch}?expand=1>"
    assert (link in summary) is not opened
    assert ("https://example.test/pull/9" in summary) is opened


ORG_JSON_STEP = "Team library project (org.json)"
ORG_JSON_ENV = {
    "SIGN_IN": "${{ vars.THREATLINT_SUPABASE_SIGN_IN }}",
    "SUPABASE_URL": "${{ vars.THREATLINT_SUPABASE_URL }}",
    "SUPABASE_KEY": "${{ secrets.THREATLINT_SUPABASE_PUBLISHABLE_KEY }}",
}


@pytest.mark.parametrize(
    "name,before,after,condition,command",
    [
        (
            RELEASE,
            "Icons and build stamp",
            "Check the sign-in of the team library project",
            None,
            "node scripts/write-bundled-org.cjs --require",
        ),
        (
            "desktop-build.yml",
            "Unit tests",
            "Package (unsigned)",
            "github.event_name != 'pull_request'",
            "node scripts/write-bundled-org.cjs",
        ),
    ],
)
def test_given_a_desktop_build_when_read_then_the_team_library_project_comes_only_from_the_script(
    name, before, after, condition, command
):
    # Every install takes desktop-latest: web/scripts/write-bundled-org.cjs writes org.json only
    # while THREATLINT_SUPABASE_SIGN_IN is github, the key is a secret (masked, and never given to
    # a fork), the values reach the script through env: only, and a pull request bundles nothing.
    named = [value(step, "name", 8) for step in steps(jobs(read(name))["build"])]
    position = named.index(ORG_JSON_STEP)
    assert named.count(ORG_JSON_STEP) == 1
    assert named[position - 1] == before
    assert named[position + 1].startswith(after)
    step = step_named(read(name), "build", ORG_JSON_STEP)
    assert value(step, "run", 8) == command
    assert value(step, "working-directory", 8) == "web"
    assert mapping(value(step, "env", 8)) == ORG_JSON_ENV
    assert value(step, "if", 8) == condition
    assert read(name).count("THREATLINT_SUPABASE_PUBLISHABLE_KEY") == 1


def _release_check(tmp_path, present, empty=()):
    downloads = tmp_path / "downloads" / "desktop-installers-fixture"
    downloads.mkdir(parents=True)
    for name in present:
        (downloads / name).write_bytes(b"" if name in empty else b"synthetic installer")
    step = step_named(read(RELEASE), "publish", "Check the files the site")
    env = shell_env(tmp_path, SHA="b" * 40)
    return run_shell(value(step, "run", 8), tmp_path, env)


@POSIX_SHELL
@pytest.mark.parametrize("missing", REQUIRED_INSTALLERS)
def test_given_one_installer_missing_when_the_release_is_checked_then_nothing_is_published(
    tmp_path, missing
):
    present = [name for name in REQUIRED_INSTALLERS if name != missing]

    result = _release_check(tmp_path, present)

    assert result.returncode == 1
    expected = f"::error::{missing} was not built; not publishing a partial release"
    assert expected in result.stdout
    assert not (tmp_path / "dist" / "SHA256SUMS.txt").exists()
    assert not (tmp_path / "dist" / "desktop-latest.json").exists()


@POSIX_SHELL
def test_given_an_empty_installer_when_the_release_is_checked_then_it_counts_as_missing(tmp_path):
    empty = "Threatlint-linux-arm64.deb"

    result = _release_check(tmp_path, REQUIRED_INSTALLERS, empty=(empty,))

    assert result.returncode == 1
    assert f"::error::{empty} was not built" in result.stdout
    assert not (tmp_path / "dist" / "desktop-latest.json").exists()


# Every call is logged, and the names on the release are noted after each change. As the real gh does,
# upload --clobber deletes a file before it sends the new one. A snapshot is a single write, because the
# last step pipes one gh into another and the two note theirs at the same time.
FAKE_RELEASE_GH = r"""
printf '%s\n' "$*" >> "$FAKE_GH_LOG"
cd_release() { cd "$FAKE_RELEASE" || exit 1; }
snapshot() { printf '%s\n' "$(ls "$FAKE_RELEASE" | tr '\n' ' ')" >> "$FAKE_SNAPSHOTS"; }
case "$*" in
  "release view desktop-latest --repo fixture/repo") exit "$FAKE_VIEW_STATUS" ;;
  *"--json assets"*apiUrl*) cd_release; for name in *; do echo "$name $(cat "$name")"; done ;;
  *"--json assets"*) cd_release; ls ;;
  "release upload "*)
    for file in "$@"; do
      [ -f "$file" ] || continue
      rm -f "$FAKE_RELEASE/${file##*/}"
      snapshot
      echo "api/new-${file##*/}" > "$FAKE_RELEASE/${file##*/}"
    done ;;
  "release delete-asset "*) rm "$FAKE_RELEASE/$4" ;;
  "api -X DELETE api/"*) cd_release; rm "$(grep -lx "$4" -- *)" ;;
  "api -X PATCH api/"*)
    cd_release
    [ ! -e "${6#name=}" ] || { echo "${6#name=} already exists" >&2; exit 1; }
    mv "$(grep -lx "$4" -- *)" "${6#name=}" ;;
esac
status=$?
snapshot
exit $status
"""


def _publish(tmp_path, release_exists=True):
    dist = tmp_path / "dist"
    dist.mkdir()
    for name in [*REQUIRED_INSTALLERS, "SHA256SUMS.txt", "desktop-latest.json"]:
        (dist / name).write_text("synthetic\n", encoding="utf-8")
    # The release is a folder with one file per asset, which holds the asset's API address.
    release = tmp_path / "release"
    release.mkdir()
    for name in [*REQUIRED_INSTALLERS, "desktop-latest.json", "Threatlint-old.zip"]:
        (release / name).write_text(f"api/old-{name}\n", encoding="utf-8")
    fakes = fake_bin(tmp_path, "gh", FAKE_RELEASE_GH)
    step = step_named(read(RELEASE), "publish", "Publish desktop-latest")
    env = shell_env(
        tmp_path,
        fakes,
        FAKE_GH_LOG=(tmp_path / "gh.log").as_posix(),
        FAKE_RELEASE=release.as_posix(),
        FAKE_SNAPSHOTS=(tmp_path / "snapshots.log").as_posix(),
        FAKE_VIEW_STATUS="0" if release_exists else "1",
        GH_TOKEN="synthetic-token",
        REPO="fixture/repo",
        SHA="c" * 40,
    )
    result = run_shell(value(step, "run", 8), tmp_path, env)
    assert result.returncode == 0, result.stderr
    return (tmp_path / "gh.log").read_text(encoding="utf-8").splitlines()


@POSIX_SHELL
def test_given_an_existing_release_when_published_then_a_live_manifest_never_lacks_a_file(tmp_path):
    calls = _publish(tmp_path)

    snapshots = [
        set(line.split())
        for line in (tmp_path / "snapshots.log").read_text(encoding="utf-8").splitlines()
    ]
    # An app that reads the manifest downloads a file it names; each one must be there.
    live = [names for names in snapshots if "desktop-latest.json" in names]
    assert live and all(names >= set(REQUIRED_INSTALLERS) for names in live)
    # The download links of the site miss at most the one file that is being renamed.
    assert all(len(set(REQUIRED_INSTALLERS) - names) <= 1 for names in snapshots)
    # Everything is uploaded before the first live file goes.
    changes = [index for index, call in enumerate(calls) if call.startswith("api -X DELETE")]
    uploads = [index for index, call in enumerate(calls) if call.startswith("release upload")]
    assert max(uploads) < min(changes)
    release = (tmp_path / "release").iterdir()
    published = {path.name: path.read_text(encoding="utf-8") for path in release}
    assert published == {
        name: f"api/new-next-{name}\n"
        for name in [*REQUIRED_INSTALLERS, "SHA256SUMS.txt", "desktop-latest.json"]
    }


@POSIX_SHELL
def test_given_no_release_when_published_then_one_create_call_carries_every_file(tmp_path):
    calls = _publish(tmp_path, release_exists=False)

    creates = [call for call in calls if call.startswith("release create")]
    assert len(creates) == 1
    assert creates[0].startswith("release create desktop-latest dist/")
    assert f"--repo fixture/repo --target {'c' * 40}" in creates[0]
    for name in [*REQUIRED_INSTALLERS, "SHA256SUMS.txt", "desktop-latest.json"]:
        assert f" dist/{name} " in creates[0]
    assert not [call for call in calls if call.startswith("release upload")]


MARKETING = "deploy-marketing-spaceship.yml"
SITE_FILES = [
    "index.html",
    "styles.css",
    "assets/mark.svg",
    "robots.txt",
    "sitemap.xml",
    ".htaccess",
]


def _site(tmp_path, omit=()):
    for name in [*SITE_FILES, "_headers"]:
        if name in omit:
            continue
        path = tmp_path / "marketing" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"<!-- {name} -->\n", encoding="utf-8")


def test_given_the_marketing_deploy_when_read_then_it_requires_htaccess_and_skips_artifacts():
    text = read(MARKETING)
    validate = value(step_named(text, "validate", "Validate assets"), "run", 8)

    assert "for required in " + " ".join(SITE_FILES) + "; do" in validate
    # upload-artifact drops dotfiles unless asked; the site needs its .htaccess.
    for step in steps("\n".join(jobs(text).values())):
        if "upload-artifact@" in step:
            assert value(step, "include-hidden-files", 10) == "true"
    assert "download-artifact@" not in text


@POSIX_SHELL
@pytest.mark.parametrize(
    "job_name,prefix",
    [("validate", "Validate assets"), ("deploy", "Validate and stage website")],
)
def test_given_a_site_with_dotfiles_when_staged_then_htaccess_ships_and_headers_do_not(
    tmp_path, job_name, prefix
):
    _site(tmp_path)
    script = value(step_named(read(MARKETING), job_name, prefix), "run", 8)
    script = script.replace("python3 -", '"$FIXTURE_PYTHON" -')
    env = shell_env(tmp_path, FIXTURE_PYTHON=Path(sys.executable).as_posix())

    result = run_shell(script, tmp_path, env, shell_bash=True)

    assert result.returncode == 0, result.stderr
    assert (tmp_path / "dist" / ".htaccess").read_text(encoding="utf-8") == "<!-- .htaccess -->\n"
    assert not (tmp_path / "dist" / "_headers").exists()


@POSIX_SHELL
def test_given_a_site_without_htaccess_when_validated_then_the_job_fails_before_staging(tmp_path):
    _site(tmp_path, omit=(".htaccess",))
    script = value(step_named(read(MARKETING), "validate", "Validate assets"), "run", 8)

    result = run_shell(script, tmp_path, shell_env(tmp_path), shell_bash=True)

    assert result.returncode == 1
    assert "::error::Missing marketing/.htaccess" in result.stdout
    assert not (tmp_path / "dist").exists()


def _connection_check(tmp_path, **settings):
    step = step_named(read(MARKETING), "deploy", "Validate Spaceship connection")
    values = {"FTP_HOST": "ftp.example.test", "FTP_USER": "deploy", "FTP_PASSWORD": "synthetic"}
    env = shell_env(tmp_path, **{**values, **settings})
    return run_shell(value(step, "run", 8), tmp_path, env, shell_bash=True)


@POSIX_SHELL
@pytest.mark.parametrize("path", ["", "/", "/public_html", "/sites/a-b_c.d/www"])
def test_given_a_safe_ftp_path_when_settings_are_checked_then_they_pass(tmp_path, path):
    result = _connection_check(tmp_path, FTP_PATH=path)

    assert result.returncode == 0, result.stdout


@POSIX_SHELL
@pytest.mark.parametrize(
    "settings,message",
    [
        ({"FTP_PATH": "public_html"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/../etc"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/www/.."}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/a b"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/a;rm -rf x"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_PATH": "/$(id)"}, "Invalid SPACESHIP_FTP_PATH"),
        ({"FTP_HOST": "ftps://ftp.example.test"}, "SPACESHIP_FTP_HOST must be a hostname only"),
        ({"FTP_HOST": "ftp.example.test:2121"}, "SPACESHIP_FTP_HOST must be a hostname only"),
        ({"FTP_HOST": "ftp.example.test/x"}, "SPACESHIP_FTP_HOST must be a hostname only"),
        ({"FTP_HOST": ""}, "Missing required GitHub Actions secret: SPACESHIP_FTP_HOST"),
        ({"FTP_USER": ""}, "Missing required GitHub Actions secret: SPACESHIP_FTP_USER"),
        ({"FTP_PASSWORD": ""}, "Missing required GitHub Actions secret: SPACESHIP_FTP_PASSWORD"),
    ],
)
def test_given_unsafe_connection_settings_when_checked_then_the_deploy_stops(
    tmp_path, settings, message
):
    result = _connection_check(tmp_path, **settings)

    assert result.returncode == 1
    assert f"::error::{message}" in result.stdout


@POSIX_SHELL
def test_given_the_ftps_upload_when_run_then_tls_is_forced_verified_and_nothing_is_deleted(
    tmp_path,
):
    fakes = fake_bin(
        tmp_path,
        "lftp",
        'printf "%s\\n" "$@" > "$FAKE_LFTP_ARGS"\n'
        'cat > "$FAKE_LFTP_SCRIPT"\n'
        'if [ -n "$LFTP_PASSWORD" ]; then echo set > "$FAKE_LFTP_PASSWORD"; fi\n',
    )
    step = step_named(read(MARKETING), "deploy", "Upload static site over verified FTPS")
    env = shell_env(
        tmp_path,
        fakes,
        FTP_HOST="ftp.example.test",
        FTP_USER="deploy",
        LFTP_PASSWORD="synthetic-password",
        FTP_PATH="/public_html",
        FAKE_LFTP_ARGS=(tmp_path / "args").as_posix(),
        FAKE_LFTP_SCRIPT=(tmp_path / "script").as_posix(),
        FAKE_LFTP_PASSWORD=(tmp_path / "password").as_posix(),
    )

    result = run_shell(value(step, "run", 8), tmp_path, env, shell_bash=True)

    assert result.returncode == 0, result.stderr
    arguments = (tmp_path / "args").read_text(encoding="utf-8").splitlines()
    assert arguments == ["--user", "deploy", "--env-password", "ftp://ftp.example.test"]
    assert (tmp_path / "password").exists()
    assert (tmp_path / "script").read_text(encoding="utf-8").splitlines() == [
        "set cmd:fail-exit yes",
        "set ftp:ssl-allow yes",
        "set ftp:ssl-force yes",
        "set ftp:ssl-protect-data yes",
        "set ssl:verify-certificate yes",
        "set ftp:passive-mode yes",
        "set net:timeout 30",
        "set net:max-retries 2",
        'mirror --reverse --verbose --parallel=1 dist "/public_html"',
        "bye",
    ]


def _run_step(tmp_path, prefix, fakes, **settings):
    """Run a deploy step with a GITHUB_OUTPUT file and RUNNER_TEMP; return the result, outputs and temp folder."""
    output = tmp_path / "github_output"
    output.write_text("", encoding="utf-8")
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir(exist_ok=True)
    step = step_named(read(MARKETING), "deploy", prefix)
    env = shell_env(
        tmp_path,
        fakes,
        RUNNER_TEMP=runner_temp.as_posix(),
        GITHUB_OUTPUT=output.as_posix(),
        **settings,
    )
    result = run_shell(value(step, "run", 8), tmp_path, env, shell_bash=True)
    return result, output.read_text(encoding="utf-8"), runner_temp


@POSIX_SHELL
@pytest.mark.parametrize("status,code", [("403", 0), ("404", 0), ("200", 1)])
def test_given_the_live_site_when_checked_then_served_page_views_fail_the_deploy(
    tmp_path, status, code
):
    fakes = fake_bin(tmp_path, "curl", f'printf "%s" "{status}"\n')

    result, _, _ = _run_step(tmp_path, "Check the blog page views are not public", fakes)

    assert result.returncode == code, result.stdout
    if code:
        assert "::error::https://threatlint.dev/.blog-views/views.txt is served" in result.stdout


def test_given_the_marketing_deploy_when_read_then_what_is_staged_is_uploaded_then_verified():
    text = read(MARKETING)
    names = [value(step, "name", 8) for step in steps(jobs(text)["deploy"])]

    # The blog moved off this site, and with it the daily spotlight run: a deploy follows a commit, nothing else.
    assert "schedule" not in triggers(text)
    assert (
        names.index("Validate and stage website")
        < names.index("Upload static site over verified FTPS")
        < names.index("Verify public website matches deployed source")
    )


def test_given_the_marketing_deploy_when_read_then_production_is_opt_in_and_on_main_only():
    job = jobs(read(MARKETING))["deploy"]

    assert value(job, "needs", 4) == "validate"
    assert value(job, "if", 4) == (
        "${{ github.ref == 'refs/heads/main' && vars.SPACESHIP_DEPLOY_ENABLED == 'true' }}"
    )
    for checkout in _checkouts(job):
        assert value(checkout, "persist-credentials", 10) == "false"


SUITE = "./.github/workflows/test-suite.yml"


def _code(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


@pytest.mark.parametrize(
    "name,job_name",
    [("tests.yml", "test"), ("desktop-build.yml", "build"), (RELEASE, "build")],
)
def test_given_a_cross_platform_job_when_read_then_its_systems_run_without_fail_fast(
    name, job_name
):
    job = jobs(read(name))[job_name]
    strategy = value(job, "strategy", 4)

    assert mapping(strategy)["fail-fast"] == "false"
    systems = re.findall(r"(ubuntu|macos|windows)-latest", strategy)
    # Only a Mac builds the Mac app. The suites on macOS are optional: see tests-macos.yml.
    if name == "desktop-build.yml":
        # A pull request builds the Mac app in a run of its own: see desktop-build-macos.yml.
        assert flat(value(value(strategy, "matrix", 0), "os", 0)) == (
            "${{ fromJSON(inputs.systems || github.event_name == 'pull_request' "
            '&& \'["windows-latest", "ubuntu-latest"]\' '
            '|| \'["macos-latest", "windows-latest", "ubuntu-latest"]\') }}'
        )
    else:
        builds_the_app = [] if name == "tests.yml" else ["macos"]
        assert sorted(systems) == [*builds_the_app, "ubuntu", "windows"]
    if name == "tests.yml":
        assert value(job, "uses", 4) == SUITE
        assert value(jobs(read("test-suite.yml"))["suite"], "runs-on", 4) == "${{ inputs.os }}"
        job = value(job, "with", 4)
        assert mapping(job) == {"os": "${{ matrix.os }}"}
    else:
        assert value(job, "runs-on", 4) == "${{ matrix.os }}"


@pytest.mark.parametrize("name", ALL_WORKFLOWS)
def test_given_a_workbench_install_with_scripts_when_read_then_scarf_may_not_report_it(name):
    # swagger-ui-dist, a dependency of the Workbench only, brings the reporting install script.
    for job in jobs(read(name)).values():
        for step in steps(job):
            if re.search(
                r"\bnpm\b(?! --prefix docs-site).* ci\b(?!.*--ignore-scripts)", _code(step)
            ):
                assert "SCARF_ANALYTICS: 'false'" in _code(step)


@pytest.mark.parametrize(
    "name", [name for name in ALL_WORKFLOWS if "pull_request" in triggers(read(name))]
)
def test_given_a_pull_request_workflow_when_read_then_its_runs_share_a_concurrency_group(name):
    assert mapping(value(read(name), "concurrency", 0) or "").get("group"), name


@pytest.mark.parametrize("name", ["org-references.yml", "tests-macos-skip.yml"])
def test_given_a_check_of_one_push_when_a_newer_push_comes_then_only_a_pull_request_drops_it(name):
    concurrency = mapping(value(read(name), "concurrency", 0))

    # A group by branch would drop a waiting run, and the commits of its push would go unchecked.
    assert concurrency["group"].endswith("${{ github.event.pull_request.number || github.sha }}")
    assert concurrency["cancel-in-progress"] == "true"


def test_given_the_web_image_when_a_newer_push_comes_then_only_main_finishes_the_older_run():
    concurrency = mapping(value(read("web-image.yml"), "concurrency", 0))

    assert concurrency["group"].endswith("${{ github.ref }}")
    assert concurrency["cancel-in-progress"] == "${{ github.ref != 'refs/heads/main' }}"


OPTIONAL_MAC = "tests-macos.yml"
MAC_SKIP = "tests-macos-skip.yml"


def test_given_the_macos_tests_when_read_then_they_are_the_same_suites_and_one_job_can_skip_them():
    tests, skipper = read(OPTIONAL_MAC), read(MAC_SKIP)
    (test,), (skip,) = jobs(tests).values(), jobs(skipper).values()
    ours = (
        "github.event_name != 'pull_request' || "
        "github.event.pull_request.head.repo.full_name == github.repository"
    )

    assert value(test, "uses", 4) == SUITE
    assert mapping(value(test, "with", 4)) == {"os": "macos-latest"}
    # Each run of the tests has a run that can skip it.
    assert value(tests, "on", 0) == value(skipper, "on", 0)
    assert triggers(tests) == {"pull_request", "push"}
    # A fork's token cannot remove a run, so without this its tests would wait for a machine.
    assert [value(job, "if", 4) for job in (test, skip)] == [ours, ours]
    # The one job that may write runs no code of the repository.
    assert mapping(value(tests, "permissions", 0)) == {"contents": "read"}
    assert value(test, "permissions", 4) is None
    assert mapping(value(skip, "permissions", 4)) == {"actions": "write"}
    assert "uses:" not in skip
    # Nothing else waits for these tests.
    assert [name for name in ALL_WORKFLOWS if OPTIONAL_MAC in _code(read(name))] == [MAC_SKIP]


@pytest.mark.skipif(
    os.name == "nt" or not BASH or not shutil.which("jq"),
    reason="Runs real workflow shell with jq, as the Linux runners have them",
)
@pytest.mark.parametrize(
    "answers,looks,end,changes",
    [
        (["in_progress"], 1, "", []),
        (["completed"], 1, "", []),
        (["queued", "in_progress"], 2, "", []),
        (["queued", "queued"], 2, "cancelled", ["POST 7/cancel", "DELETE 7"]),
        # A Mac took the tests at the last moment and finished: the result stays.
        (["queued", "queued"], 2, "success", ["POST 7/cancel"]),
        # Without an answer a Mac may be at work. An answer to the second look is enough.
        (["queued", "fail"], 2, "", []),
        (["fail", "queued"], 2, "cancelled", ["POST 7/cancel", "DELETE 7"]),
        (["no run", "no run"], 2, "", []),
        # A repeated run keeps the results of its earlier attempts.
        (["queued", "queued", "attempt 2"], 2, "cancelled", ["POST 7/cancel"]),
        # GitHub refuses the cancel and the first delete: no failure, and the run still goes.
        (
            ["queued", "queued", "refuse 2"],
            2,
            "cancelled",
            ["POST 7/cancel", "DELETE 7", "DELETE 7"],
        ),
    ],
)
@pytest.mark.parametrize("pull_request", ["", "22"])
def test_given_the_macos_tests_when_no_mac_takes_them_in_two_looks_then_their_run_is_removed(
    tmp_path, answers, looks, end, changes, pull_request
):
    step = step_named(read(MAC_SKIP), "skip", "Skip the macOS tests")
    options = dict(item.split() for item in answers[2:])
    (tmp_path / "answers").write_text("\n".join(answers[:2]) + "\n", encoding="utf-8")
    ours, other = ".github/workflows/tests-macos.yml", ".github/workflows/tests-macos-skip.yml"
    runs = [
        {"id": 9, "path": other, "run_attempt": 1, "pull_requests": [{"number": 22}]},
        # Another pull request with the same commit.
        {"id": 8, "path": ours, "run_attempt": 1, "pull_requests": [{"number": 21}]},
        {
            "id": 7,
            "path": f"{ours}@main",
            "run_attempt": int(options.get("attempt", 1)),
            "pull_requests": [{"number": 22}],
        },
    ]
    if not pull_request:
        del runs[1]
    if "no run" in answers:
        runs = runs[:-1]
    (tmp_path / "runs").write_text(json.dumps({"workflow_runs": runs}), encoding="utf-8")
    (tmp_path / "refusals").write_text("x\n" * int(options.get("refuse", 0)), encoding="utf-8")
    fake_bin(tmp_path, "sleep", 'echo "sleep $*" >> "$CALLS"\n')
    fakes = fake_bin(
        tmp_path,
        "gh",
        """echo "$*" >> "$CALLS"
take() { head -n 1 "$1"; sed 1d "$1" > "$1.rest"; mv "$1.rest" "$1"; }
case "$2" in
  --method) [ -z "$(take "$DATA/refusals")" ]; exit ;;
  *head_sha=abc*event=push*) json="$(cat "$DATA/runs")" ;;
  */7/jobs)
    answer="$(take "$DATA/answers")"
    [ "$answer" != fail ] || exit 1
    json='{"jobs": [{"status": "'"$answer"'"}]}' ;;
  */7) json='{"status": "completed", "conclusion": "'"$END"'"}' ;;
  *) exit 1 ;;
esac
printf '%s' "$json" | jq -r "$4"
""",
    )
    calls = tmp_path / "calls"
    env = shell_env(
        tmp_path,
        fakes,
        RUNS="repos/o/r/actions/runs",
        SHA="abc",
        EVENT="push",
        PR=pull_request,
        OURS=flat(value(step, "env", 8).split("OURS: >-")[1]),
        CALLS=calls.as_posix(),
        DATA=tmp_path.as_posix(),
        END=end,
    )

    result = run_shell(value(step, "run", 8), tmp_path, env)

    made = calls.read_text(encoding="utf-8")
    assert result.returncode == 0, result.stderr
    assert made.count("sleep 30\n") == looks
    assert [
        " ".join(change)
        for change in re.findall(r"--method (\w+) repos/o/r/actions/runs/(\S+)", made)
    ] == changes
    assert ("macOS tests skipped" in result.stdout) == bool(changes)


def test_given_a_pull_request_when_the_mac_app_is_built_then_it_is_the_same_build_in_its_own_run():
    desktop, mac = read("desktop-build.yml"), read("desktop-build-macos.yml")
    (build,) = jobs(mac).values()
    ours = "  - '.github/workflows/desktop-build-macos.yml'\n"

    assert value(build, "uses", 4) == "./.github/workflows/desktop-build.yml"
    assert mapping(value(build, "with", 4)) == {"systems": "'[\"macos-latest\"]'"}
    # A pull request build needs no secret, and gets none.
    assert triggers(mac) == {"pull_request"}
    assert "secrets" not in _code(mac)
    paths = value(value(desktop, "on", 0), "pull_request", 0)
    assert value(value(mac, "on", 0), "pull_request", 0) == paths + ours
    # Within the called build github.workflow is the caller's name. In one group the two would block.
    called = mapping(value(desktop, "concurrency", 0))["group"]
    assert called == "desktop-build-${{ github.workflow }}-${{ github.ref }}"
    assert mapping(value(mac, "concurrency", 0)) == {
        "group": "desktop-build-macos-${{ github.ref }}",
        "cancel-in-progress": "true",
    }
    assert value(mac, "name", 0) != "macos"


CANCELLED = "cancelled-checks.yml"


def test_given_the_cancelled_checks_when_read_then_they_cover_every_check_that_main_does_not_require():
    text = read(CANCELLED)
    (job,) = jobs(text).values()
    listed = re.findall(r"(?m)^  - (.+)$", value(value(text, "on", 0), "workflow_run", 0))
    names = {
        value(read(name), "name", 0)
        for name in ALL_WORKFLOWS
        if "pull_request" in triggers(read(name))
    }

    # GitHub matches the name: line, so a new or renamed workflow has to be listed here. A cancelled
    # check that main requires stays visible.
    required = {"Dev to main", "Security gate", "Semgrep security scan"}
    assert sorted(listed) == sorted(names - required)
    assert triggers(text) == {"workflow_run"}
    assert flat(value(job, "if", 4)) == (
        """contains(fromJSON('["cancelled", "failure"]'), github.event.workflow_run.conclusion) && """
        "(github.event.workflow_run.event == 'pull_request' || "
        "github.event.workflow_run.head_branch != 'main')"
    )
    # Its token can write, so it runs no code of the repository and pastes no value into the shell.
    assert value(text, "permissions", 0) == "{}"
    assert _permissions(job) == {"actions": "write", "checks": "write"}
    assert "uses:" not in job
    assert "${{" not in value(steps(job)[0], "run", 8)


@pytest.mark.skipif(
    os.name == "nt" or not BASH or not shutil.which("jq"),
    reason="Runs real workflow shell with jq, as the Linux runners have them",
)
@pytest.mark.parametrize(
    "results,refused,changes",
    [
        (["mac cancelled"], "", ["DELETE", "POST"]),
        (["linux success", "mac cancelled", "fork skipped"], "", ["DELETE", "POST"]),
        (["linux failure", "mac cancelled"], "", []),
        (["linux timed_out", "mac cancelled"], "", []),
        (["linux success"], "", []),
        # Attempts of one job: the last result that is not a cancellation counts.
        (["linux failure", "mac cancelled", "linux success"], "", ["DELETE", "POST"]),
        (["linux success", "linux failure", "linux cancelled"], "", []),
        (["linux failure", "linux skipped", "mac cancelled"], "", []),
        (["mac cancelled", "mac success"], "", []),
        # A job that still runs, and a list that is not complete.
        (["linux null", "mac cancelled"], "", []),
        (["linux success"] * 100 + ["mac cancelled"], "", []),
        # A job that ran out of time may hang because of the change.
        (["linux cancelled late", "mac cancelled"], "", []),
        (["mac cancelled late", "mac cancelled"], "", []),
        (["mac cancelled late", "mac success", "linux cancelled"], "", ["DELETE", "POST"]),
        # Without an answer the run stays, and a refusal is no failure.
        (["mac cancelled"], "/jobs", []),
        (["mac cancelled"], "/annotations", []),
        (["mac cancelled"], "DELETE", ["DELETE"]),
        (["mac cancelled"], "POST", ["DELETE", "POST"]),
    ],
)
def test_given_a_run_with_cancelled_jobs_when_it_ends_then_it_goes_only_if_no_job_failed(
    tmp_path, results, refused, changes
):
    (step,) = steps(jobs(read(CANCELLED))["remove"])
    listed, late = [], []
    for number, (name, conclusion, *timeout) in enumerate(map(str.split, results), 1):
        listed.append(
            {
                "id": number,
                "run_attempt": number,
                "name": name,
                "conclusion": None if conclusion == "null" else conclusion,
            }
        )
        late += [f"/{number}/"] if timeout else []
    (tmp_path / "jobs").write_text(
        json.dumps({"total_count": len(listed), "jobs": listed}), encoding="utf-8"
    )
    fakes = fake_bin(
        tmp_path,
        "gh",
        """echo "$*" >> "$CALLS"
[ -z "$REFUSED" ] || case "$*" in *"$REFUSED"*) exit 1 ;; esac
case "$2 $3" in
  */runs/7/jobs*) jq -r "$4" < "$DATA/jobs" ;;
  --paginate*/check-runs"$LATE"annotations*)
    echo "The job has exceeded the maximum execution time of 6h0m0s" ;;
esac
""",
    )
    calls = tmp_path / "calls"
    env = shell_env(
        tmp_path,
        fakes,
        REPO="repos/o/r",
        RUN="7",
        SHA="abc",
        WORKFLOW="Tests",
        CANCELLED=flat(value(value(step, "env", 8), "CANCELLED", 0)),
        CALLS=calls.as_posix(),
        DATA=tmp_path.as_posix(),
        LATE=late[0] if late else "/none/",
        REFUSED=refused,
    )

    result = run_shell(value(step, "run", 8), tmp_path, env)

    made = re.findall(r"(?m)^api --method (\w+) (\S+)(.*)$", calls.read_text(encoding="utf-8"))
    assert result.returncode == 0, result.stderr
    assert [method for method, _, _ in made] == changes
    for method, path, options in made:
        if method == "DELETE":
            assert path == "repos/o/r/actions/runs/7"
        else:
            assert path == "repos/o/r/check-runs"
            assert "name=Tests (cancelled) -f head_sha=abc" in options
            assert "-f conclusion=neutral" in options


def test_given_the_test_suite_when_its_steps_run_then_each_reports_even_after_an_earlier_failure():
    job = jobs(read("test-suite.yml"))["suite"]
    later = [step for step in steps(job) if value(step, "name", 8) != "Python tests"]
    named = [step for step in later if value(step, "name", 8)]

    assert [value(step, "name", 8) for step in named] == [
        "Install the Workbench",
        "Workbench tests",
        "Check MCP tool documentation",
        "Check agent mirrors",
        "VS Code extension tests",
    ]
    for step in named:
        assert value(step, "if", 8) == "${{ !cancelled() }}"


def test_given_the_test_suite_when_the_mirror_step_runs_then_it_only_checks_and_writes_nothing():
    job = jobs(read("test-suite.yml"))["suite"]
    mirror = next(step for step in steps(job) if value(step, "name", 8) == "Check agent mirrors")

    assert value(mirror, "run", 8) == "python scripts/agent_mirrors.py --check"


WEB = ROOT / "web"
# A Workbench test file needs PostgreSQL when it reads THREATLINT_TEST_DATABASE_URL itself, through
# helpers/supabase-pg.cjs, or through the STORES of helpers/organization-records.cjs.
_NEEDS_POSTGRES = re.compile(
    r"THREATLINT_TEST_DATABASE_URL"
    r"|require\('\./helpers/supabase-pg\.cjs'\)"
    r"|\{[^}]*\bSTORES\b[^}]*\}\s*=\s*require\('\./helpers/organization-records\.cjs'\)"
)


def test_given_the_postgres_job_when_read_then_a_pinned_loopback_server_runs_with_read_only_scope():
    job = jobs(read("tests.yml"))["postgres"]
    service = value(value(job, "services", 4), "postgres", 0)

    assert value(job, "runs-on", 4) == "ubuntu-latest"
    assert int(value(job, "timeout-minutes", 4)) <= 30
    assert mapping(value(job, "permissions", 4)) == {"contents": "read"}
    # An exact release, as the repository's other images are pinned: never a major alone or latest.
    image = value(service, "image", 0)
    assert re.fullmatch(r"postgres:\d+\.\d+(?:@sha256:[0-9a-f]{64})?", image)
    # Trust authentication is safe only because the port is published on the runner's loopback.
    assert value(service, "ports", 0).split() == ["-", "127.0.0.1:5432:5432"]
    for checkout in _checkouts(job):
        assert value(checkout, "persist-credentials", 10) == "false"


def test_given_the_postgres_job_when_it_runs_then_every_postgres_test_file_runs_under_the_guards():
    job = jobs(read("tests.yml"))["postgres"]
    step = step_named(read("tests.yml"), "postgres", "PostgreSQL tests")
    command = flat(value(step, "run", 8))
    # What each part of the matrix runs: every file is in exactly one of them.
    strategy = value(job, "strategy", 4)
    parts = [
        re.findall(r"tests/\S+\.test\.cjs", part)
        for part in re.split(r"(?m)^ *- part: ", strategy)[1:]
    ]
    needs = sorted(
        f"tests/{path.name}"
        for path in (WEB / "tests").glob("*.test.cjs")
        if _NEEDS_POSTGRES.search(path.read_text(encoding="utf-8"))
    )
    package = json.loads((WEB / "package.json").read_text(encoding="utf-8"))
    guards = package["scripts"]["test"].split(" --test ")[0].split()

    assert value(step, "working-directory", 8) == "web"
    assert mapping(value(step, "env", 8)) == {
        "THREATLINT_TEST_DATABASE_URL": "postgres://postgres@127.0.0.1:5432/postgres"
    }
    assert command == " ".join([*guards, "--test", "${{ matrix.files }}"])
    assert len(parts) > 1 and all(parts)
    assert sorted(file for part in parts for file in part) == needs
    assert mapping(strategy)["fail-fast"] == "false"
    assert "tests/shared-library-rls.test.cjs" in needs


@POSIX_SHELL
def test_given_the_postgres_parts_when_they_end_then_one_check_passes_only_if_no_part_failed():
    text = read("tests.yml")
    names = {name: value(job, "name", 4) for name, job in jobs(text).items()}
    job = jobs(text)["postgres-result"]
    step = step_named(text, "postgres-result", "No part failed")

    # The name the single job had, on one job only: no part may answer for the others.
    assert [name for name, title in names.items() if title == "PostgreSQL tests"] == [
        "postgres-result"
    ]
    assert names["postgres"] == "PostgreSQL tests (${{ matrix.part }})"
    assert value(job, "needs", 4) == "postgres"
    # Without it a failed part would skip this job, and a skipped check counts as passed.
    assert value(job, "if", 4) == "${{ always() }}"
    assert mapping(value(step, "env", 8)) == {"RESULT": "${{ needs.postgres.result }}"}
    # A part that hangs has to fail in a step: GitHub cancels a job that ran out of time.
    parts = jobs(text)["postgres"]
    limits = [int(value(part, "timeout-minutes", 8)) for part in steps(parts)]
    assert sum(limits) < int(value(parts, "timeout-minutes", 4))
    for result in ("success", "failure", "cancelled", "skipped", ""):
        done = subprocess.run(
            [BASH, "-c", value(step, "run", 8)],
            env={"PATH": os.environ["PATH"], "RESULT": result},
        )
        assert (done.returncode == 0) is (result in ("success", "cancelled")), result
