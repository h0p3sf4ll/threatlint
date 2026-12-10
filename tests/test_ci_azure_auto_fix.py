"""Feature: Azure auto-fix creates its branch, commit, push and pull request as it does today.

azure-pipelines/auto-fix.yml is the one write-enabled Azure pipeline. Its steps are rendered and run
the way tests/test_ci_azure_per_agent_scripts.py runs the per-agent pipelines (that module's
renderer emulates Azure's expansion; it does not prove it):

- the fix step's `python3 -` program runs with a fake anthropic module in a throwaway git
  repository, which records the model, system string and prompt, and shows what gets staged;
- the branch, commit, push and pull-request steps run in bash with git and curl replaced by
  functions that record their arguments. The curl fake behaves like `curl -s` without `-f`: it
  prints the response body and exits 0 whatever the HTTP status.

The pull request is recorded as the JSON object the request body decodes to. Defects are pinned
as they are today, each saying "Defect, pinned as it is today:"; a security fix changes the pin
on purpose. To record a deliberate change, regenerate and review the diff:

    THREATLINT_UPDATE_AZURE_GOLDENS=1 PYTHONPATH=src py -3 -m pytest -q -p no:cacheprovider \
        tests/test_ci_azure_auto_fix.py
"""

import json
import os
import sys
from pathlib import Path

import pytest
from test_ci_azure_per_agent_scripts import (
    JOB_TOKEN,
    Normalizer,
    claude_steps,
    compare_golden,
    field_text,
    git,
    make_checkout,
    PLANTED,
    SECRET_TEXT,
    plant_module,
    plant_modules,
    replace_with_link,
    render,
    run_program,
    run_shell_steps,
    shell_steps,
    system_variables,
)
from test_ci_azure_per_agent_surface import pipeline_document
from test_ci_other_pipelines_invariants import NEEDS_BASH

CASES = {
    "defaults": {},
    "custom": {
        "model": "custom-model-1",
        "findingIds": "CR-001,CR-002",
        "targetSeverity": "MEDIUM",
        "baseBranch": "release",
        "reportArtifact": "appsec-pr-report-4241",
    },
}
REPORT = "# PR review\n\n#### [CR-001] SQL injection in src/app.py\n**Severity**: HIGH\n"
PR_CREATED = (
    '{"pullRequestId": 17, "url": '
    '"https://dev.azure.example.test/acme/shop/_apis/git/repositories/repo-1/pullRequests/17"}'
)


def _values(case):
    values = {}
    for declared in pipeline_document("auto-fix")["parameters"]:
        values[declared["name"]] = declared.get("default")
    values["anthropicApiKey"] = "test-anthropic-key"
    values.update(CASES[case])
    return values


def _rendered(tmp, head, case="defaults", **variables):
    temp = tmp / "agent-temp"
    temp.mkdir(parents=True, exist_ok=True)
    system = system_variables(temp.as_posix(), head)
    system.update(variables)
    return render(pipeline_document("auto-fix"), "auto-fix", _values(case), system), temp


# --- The fix step -------------------------------------------------------------------------------------


def _fix_run(tmp_path, case="defaults", reports=True, change_checkout=None):
    own = make_checkout(tmp_path / "fresh")
    if change_checkout:
        change_checkout(own.repo)
    rendered, temp = _rendered(tmp_path, own.head, case)
    if reports:
        (temp / "appsec-reports").mkdir()
        (temp / "appsec-reports" / "appsec-pr-report.md").write_text(REPORT, encoding="utf-8")
    (step,) = claude_steps(rendered)
    result, request = run_program(step, rendered, own.repo, tmp_path, own.env)
    staged = git(own.repo, "diff", "--cached", "--name-only", env=own.env).splitlines()
    return own, rendered, step, result, request, staged


@pytest.mark.parametrize("case", sorted(CASES))
def test_given_reports_when_the_auto_fix_step_runs_then_model_system_and_prompt_match(
    tmp_path, case
):
    own, rendered, step, result, request, staged = _fix_run(tmp_path, case)
    normal = Normalizer(**{"checkout": own.repo})

    (message,) = request.pop("messages")
    text = f"# azure-pipelines/auto-fix.yml, fix step, parameters: {case}\n"
    text += field_text("parameters", CASES[case])
    text += f"\n=== step {step.number}: {step.name}\n"
    text += field_text("exit", str(result.returncode))
    text += field_text("stdout", normal(result.stdout))
    for name in sorted(request):
        text += field_text(name, request[name])
    text += field_text("role", message["role"])
    text += field_text("prompt", normal(message["content"]))
    text += field_text("staged afterwards", staged)

    assert result.returncode == 0, result.stderr
    compare_golden(f"auto-fix.{case}.claude.txt", text)


def test_given_a_model_reply_when_the_auto_fix_step_runs_then_only_changes_md_is_staged(tmp_path):
    own, _, _, result, request, staged = _fix_run(tmp_path)

    # Defect, pinned as it is today: auto-fix never applies a fix. It writes the model's reply to
    # CHANGES.md and stages that file alone; the source the findings name is left as it was.
    assert result.returncode == 0, result.stderr
    assert request is not None
    assert staged == ["CHANGES.md"]
    assert (own.repo / "CHANGES.md").read_text(encoding="utf-8") == "FAKE REPORT\n"
    assert (own.repo / "src" / "app.py").read_text(encoding="utf-8") == "print('hello, reviewer')\n"


def test_given_a_package_json_that_links_outside_the_checkout_when_the_fix_step_runs_then_it_is_not_in_the_prompt(
    tmp_path,
):
    # The model's reply is committed and pushed as CHANGES.md: a linked package.json must not
    # put a file from outside the checkout into the prompt it answers.
    outside = tmp_path / "outside.txt"
    outside.write_text(SECRET_TEXT + "\n", encoding="utf-8")

    _, _, _, result, request, _ = _fix_run(
        tmp_path,
        change_checkout=lambda repo: replace_with_link(repo, "package.json", outside),
    )

    assert result.returncode == 0, result.stderr
    prompt = request["messages"][0]["content"]
    assert SECRET_TEXT not in prompt
    assert "## package.json\n" not in prompt
    assert "## requirements.txt\n```\nflask==3.0.0\n" in prompt


def test_given_no_report_when_the_auto_fix_step_runs_then_it_stops_before_the_model(tmp_path):
    own, _, _, result, request, staged = _fix_run(tmp_path, reports=False)

    assert result.returncode == 0, result.stderr
    assert result.stdout == "No reports found — nothing to fix.\n"
    assert request is None
    assert staged == []
    assert not (own.repo / "CHANGES.md").exists()


def test_given_a_checkout_with_its_own_modules_when_the_auto_fix_step_runs_then_none_is_imported(
    tmp_path,
):
    # The fix step imports glob and subprocess after start-up, then the SDK. Its first line takes
    # the working directory, the caller's checkout, off sys.path, so the checkout's own
    # anthropic.py, glob.py or subprocess.py never runs with ANTHROPIC_API_KEY in the environment
    # (and, while the checkout persists them, the job's credentials in .git/config).
    own = make_checkout(tmp_path / "fresh")
    markers = plant_modules(own.repo, tmp_path)
    rendered, temp = _rendered(tmp_path, own.head)
    (temp / "appsec-reports").mkdir()
    (temp / "appsec-reports" / "appsec-pr-report.md").write_text(REPORT, encoding="utf-8")
    (step,) = claude_steps(rendered)
    assert "\nimport os, glob, subprocess\n" in step.script

    result, request = run_program(step, rendered, own.repo, tmp_path, own.env)

    assert result.returncode == 0, result.stderr
    assert {module: marker.exists() for module, marker in markers.items()} == dict.fromkeys(
        PLANTED, False
    )
    assert request is not None


# --- The branch, commit, push and pull-request steps ----------------------------------------------------

PRELUDE = r"""
_tl_record() {
  {
    printf '%s' "$1"
    shift
    for argument in "$@"; do printf '\037%s' "$argument"; done
    printf '\036'
  } >> "$TL_CALLS"
}
git() {
  _tl_record git "$@"
  if [ "$1" = diff ]; then printf '%s' "${FAKE_STAGED:-}"; fi
}
curl() { _tl_record curl "$@"; printf '%s' "$FAKE_CURL_BODY"; }
python3() { "$TL_PYTHON" "$@"; }
"""
BRANCH = "appsec/auto-fix-4242"


def _shell_run(
    tmp_path, case="defaults", staged="CHANGES.md\n", body=PR_CREATED, checkout=None, **variables
):
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    if checkout:
        checkout(cwd)
    if staged:
        variables = {"FIX_BRANCH": BRANCH, "HAS_CHANGES": "true", **variables}
    else:
        variables = {"FIX_BRANCH": BRANCH, **variables}
    rendered, _ = _rendered(tmp_path, "0123456789abcdef0123456789abcdef01234567", case, **variables)
    steps = [step for step in shell_steps(rendered) if "pip install" not in step.script]
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "FAKE_STAGED": staged,
        "FAKE_CURL_BODY": body,
        "TL_PYTHON": Path(sys.executable).as_posix(),
    }
    for name in ("SYSTEMROOT", "TEMP", "TMP"):
        if name in os.environ:
            env[name] = os.environ[name]
    outcomes = run_shell_steps(steps, rendered, cwd, tmp_path, env, prelude=PRELUDE)
    for outcome in outcomes.values():
        # The real python3 answers curl; on Windows its print() ends lines with CRLF.
        outcome["stdout"] = outcome["stdout"].replace("\r\n", "\n")
    return steps, outcomes


def _pull_request(outcomes):
    calls = [call for outcome in outcomes.values() for call in outcome["calls"]]
    (curl,) = [call for call in calls if call[0] == "curl"]
    return curl, json.loads(curl[curl.index("-d") + 1])


@NEEDS_BASH
@pytest.mark.parametrize("case", sorted(CASES))
def test_given_staged_changes_when_auto_fix_publishes_then_branch_push_and_pr_match_the_golden(
    tmp_path, case
):
    text = f"# azure-pipelines/auto-fix.yml, shell steps, parameters: {case}\n"
    text += field_text("parameters", CASES[case])
    for state, staged in (("changes staged", "CHANGES.md\n"), ("nothing staged", "")):
        run = tmp_path / state.replace(" ", "-")
        run.mkdir()
        steps, outcomes = _shell_run(run, case, staged=staged)
        text += f"\n=== {state}\n"
        for step in steps:
            outcome = outcomes[step.number]
            text += f"--- step {step.number}: {step.name}: exit {outcome['exit']}\n"
            for call in outcome["calls"]:
                text += field_text("call", call)
            if outcome["stdout"]:
                text += field_text("stdout", outcome["stdout"])
        if staged:
            text += field_text("pull request", _pull_request(outcomes)[1])

    compare_golden(f"auto-fix.{case}.steps.txt", text)


@NEEDS_BASH
def test_given_staged_changes_when_auto_fix_publishes_then_the_job_token_is_on_curls_argv(tmp_path):
    _, outcomes = _shell_run(tmp_path)

    curl, request = _pull_request(outcomes)

    # Defect, pinned as it is today: the job token is pasted into curl's command line, where any
    # process on the agent can read it.
    assert f"Authorization: Bearer {JOB_TOKEN}" in curl
    assert request == {
        "title": "fix(appsec): automated security remediation (Build 4242)",
        "description": (
            "## Automated AppSec Remediation\n\nThis PR was automatically generated by the"
            " appsec-auto-fix pipeline template.\n\n**Human review and approval is required"
            " before merging.**\n\nSee CHANGES.md for a list of findings addressed.\n\n---\n"
            "*Generated by threatlint appsec-auto-fix — Build 4242*"
        ),
        "sourceRefName": f"refs/heads/{BRANCH}",
        "targetRefName": "refs/heads/main",
        "isDraft": False,
    }


AZURE_ERRORS = {
    401: '{"message": "TF400813: The user is not authorized to access this resource.",'
    ' "typeKey": "UnauthorizedRequestException"}',
    404: '{"message": "TF401019: The Git repository with name or identifier repo-1 does not'
    ' exist.", "typeKey": "GitRepositoryNotFoundException"}',
    409: '{"message": "TF401179: An active pull request for the source and target branch already'
    ' exists.", "typeKey": "GitPullRequestExistsException"}',
}


@NEEDS_BASH
@pytest.mark.parametrize("status", sorted(AZURE_ERRORS))
def test_given_a_refused_pull_request_when_auto_fix_publishes_then_the_step_still_exits_0(
    tmp_path, status
):
    steps, outcomes = _shell_run(tmp_path, body=AZURE_ERRORS[status])

    step = next(step for step in steps if step.name == "Create pull request")
    outcome = outcomes[step.number]

    # Defect, pinned as it is today: curl -s without -f prints the error body and exits 0, the
    # parser finds no pullRequestId, and the step stays green (missing Contribute to pull requests
    # permission, a repository that is not on Azure Repos, a pull request that already exists).
    assert outcome["exit"] == 0
    assert outcome["stdout"] == "PR created: ? \n"


@NEEDS_BASH
def test_given_a_checkout_with_its_own_json_module_when_auto_fix_creates_the_pr_then_it_is_imported(
    tmp_path,
):
    marker = tmp_path / "planted-json-ran"

    steps, outcomes = _shell_run(
        tmp_path, checkout=lambda cwd: plant_module(cwd, "json.py", marker)
    )

    step = next(step for step in steps if step.name == "Create pull request")
    outcome = outcomes[step.number]
    assert 'python3 -c "import sys,json;' in step.script
    # Defect, pinned as it is today: the step pipes the answer into `python3 -c`, which puts the
    # working directory, the caller's checkout, first on sys.path. A json.py the checkout holds
    # runs in place of the real module, in a job whose checkout persists the job token in
    # .git/config. Owner: azure-2b commit A1, which creates the pull request from a Python program
    # that does not read modules from the checkout; it turns this pin round.
    assert marker.exists()
    assert outcome["exit"] == 0
    assert outcome["stdout"] == ""


@NEEDS_BASH
@pytest.mark.parametrize("provider", ["TfsGit", "GitHub", "Bitbucket"])
def test_given_any_repository_provider_when_auto_fix_publishes_then_it_posts_to_azure_repos(
    tmp_path, provider
):
    _, outcomes = _shell_run(tmp_path, BUILD_REPOSITORY_PROVIDER=provider)

    curl, _ = _pull_request(outcomes)

    # As it is today: the provider is not checked, so a GitHub- or Bitbucket-hosted repository
    # gets the same Azure Repos request (which then fails as above).
    url = next(argument for argument in curl if argument.startswith("https://"))
    assert url == (
        "https://dev.azure.example.test/acme/shop/_apis/git/repositories/repo-1"
        "/pullrequests?api-version=7.1"
    )


@NEEDS_BASH
def test_given_staged_changes_when_auto_fix_pushes_then_git_pushes_the_fix_branch_to_origin(
    tmp_path,
):
    steps, outcomes = _shell_run(tmp_path)

    calls = {step.name: outcomes[step.number]["calls"] for step in steps}
    stdout = {step.name: outcomes[step.number]["stdout"] for step in steps}

    assert calls["Create fix branch"] == [["git", "checkout", "-b", BRANCH]]
    assert stdout["Create fix branch"] == f"##vso[task.setvariable variable=FIX_BRANCH]{BRANCH}\n"
    assert calls["Push fix branch"] == [["git", "push", "origin", BRANCH]]
    assert stdout["Commit fixes"] == "##vso[task.setvariable variable=HAS_CHANGES]true\n"


def test_given_the_auto_fix_checkout_when_read_then_it_persists_the_job_credentials():
    (job,) = pipeline_document("auto-fix")["jobs"]

    checkout = job["steps"][0]

    # Defect, pinned as it is today: persistCredentials leaves the job token in .git/config for
    # every later step, the model step included.
    assert checkout == {"checkout": "self", "persistCredentials": "true", "fetchDepth": "0"}
