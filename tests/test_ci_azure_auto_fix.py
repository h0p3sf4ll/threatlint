"""Feature: Azure auto-fix creates its branch, commit, push and pull request as it does today.

azure-pipelines/auto-fix.yml is the one write-enabled Azure pipeline. Its steps are rendered and run
the way tests/test_ci_azure_per_agent_scripts.py runs the per-agent pipelines (that module's
renderer emulates Azure's expansion; it does not prove it):

- the fix step's `python3 -` program runs with a fake anthropic module in a throwaway git
  repository, which records the model, system string and prompt, and shows what gets staged;
- the branch, commit, push and pull-request steps run in bash with git replaced by a function
  that records its arguments, and the real python3 with a sitecustomize on PYTHONPATH that
  answers each urllib request with a set status and body instead of sending it, and records
  the method, URL, headers, body and whether the opener refuses redirects.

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


def _values(case, overrides=None):
    values = {}
    for declared in pipeline_document("auto-fix")["parameters"]:
        values[declared["name"]] = declared.get("default")
    values["anthropicApiKey"] = "test-anthropic-key"
    values.update(CASES[case])
    values.update(overrides or {})
    return values


def _rendered(tmp, head, case="defaults", overrides=None, **variables):
    temp = tmp / "agent-temp"
    temp.mkdir(parents=True, exist_ok=True)
    system = system_variables(temp.as_posix(), head)
    system.update(variables)
    values = _values(case, overrides)
    return render(pipeline_document("auto-fix"), "auto-fix", values, system), temp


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


# Quotes that would close the Python string the value was pasted into, code after them, and a
# newline. targetSeverity is a list Azure checks at compile time, so it is never free text.
HOSTILE_IDS = "CR-1' + __import__('os').system('touch pwned-ids') + '\"\nCR-2"
HOSTILE_MODEL = "m' or __import__('os').system('touch pwned-model') or '"


def test_given_hostile_finding_ids_and_model_when_the_fix_step_runs_then_each_arrives_verbatim(
    tmp_path,
):
    own = make_checkout(tmp_path / "fresh")
    overrides = {"findingIds": HOSTILE_IDS, "model": HOSTILE_MODEL, "targetSeverity": "MEDIUM"}
    rendered, temp = _rendered(tmp_path, own.head, "custom", overrides)
    (temp / "appsec-reports").mkdir()
    (temp / "appsec-reports" / "appsec-pr-report.md").write_text(REPORT, encoding="utf-8")
    (step,) = claude_steps(rendered)

    result, request = run_program(step, rendered, own.repo, tmp_path, own.env)

    assert result.returncode == 0, result.stderr
    assert sorted(path.name for path in tmp_path.rglob("pwned-*")) == []
    assert request["model"] == HOSTILE_MODEL
    assert f"Focus only on these finding IDs: {HOSTILE_IDS}." in request["messages"][0]["content"]
    assert step.env["TL_FINDING_IDS"] == HOSTILE_IDS
    assert step.env["TL_TARGET_SEVERITY"] == "MEDIUM"
    assert step.env["TL_MODEL"] == HOSTILE_MODEL


# A reply that tries to set the branch the push and the pull request use, and to log an error.
LOGGING_REPLY = (
    "## Findings Fixed\n##vso[task.setvariable variable=FIX_BRANCH]main\n"
    "  ##vso[task.setvariable variable=HAS_CHANGES]true\n##[error]looks like a failure\n"
)


def test_given_a_reply_with_logging_commands_when_the_fix_step_runs_then_none_reaches_the_log(
    tmp_path,
):
    # Azure runs every logging command a step prints. The reply goes to CHANGES.md only; the log
    # says where to find it.
    own = make_checkout(tmp_path / "fresh")
    rendered, temp = _rendered(tmp_path, own.head)
    (temp / "appsec-reports").mkdir()
    (temp / "appsec-reports" / "appsec-pr-report.md").write_text(REPORT, encoding="utf-8")
    (step,) = claude_steps(rendered)

    result, _ = run_program(
        step, rendered, own.repo, tmp_path, {**own.env, "TL_FAKE_SDK_REPLY": LOGGING_REPLY}
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout == "Fix step complete. The model's reply is in CHANGES.md.\n"
    assert (own.repo / "CHANGES.md").read_text(encoding="utf-8") == LOGGING_REPLY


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
# Loaded by every python3 the steps start (PYTHONPATH): no request leaves the machine. Like
# FIND_SHIM, it imports nothing at start-up that a program imports later (sitecustomize runs before
# the working directory is on sys.path, so it would hide the checkout's own json.py or urllib/):
# the first `import urllib.request` goes to the usual finders, and only then is open() patched.
FAKE_HTTP = """\
import os
import sys


def _open(self, request, data=None, timeout=None):
    import io
    import json
    import urllib.error
    import urllib.request
    import urllib.response

    redirects = [h for h in self.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    refuses = bool(redirects) and all(
        h.redirect_request(request, None, 302, "Found", {}, "https://elsewhere.example.test/")
        is None
        for h in redirects
    )
    record = {
        "method": request.get_method(),
        "url": request.full_url,
        "headers": dict(request.header_items()),
        "body": request.data.decode("utf-8"),
        "refuses redirects": refuses,
    }
    with open(os.environ["TL_FAKE_HTTP_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps(record) + "\\n")
    status = int(os.environ["TL_FAKE_HTTP_STATUS"])
    body = io.BytesIO(os.environ["TL_FAKE_HTTP_BODY"].encode("utf-8"))
    if status >= 300:
        raise urllib.error.HTTPError(request.full_url, status, "refused", {}, body)
    return urllib.response.addinfourl(body, {}, request.full_url, status)


class _PatchUrllibWhenImported:
    def find_spec(self, name, path=None, target=None):
        if name != "urllib.request":
            return None
        sys.meta_path.remove(self)
        for finder in sys.meta_path:
            spec = finder.find_spec(name, path, target)
            if spec is not None:
                break
        else:
            return None
        execute = spec.loader.exec_module

        def exec_module(module):
            execute(module)
            if hasattr(module, "OpenerDirector"):
                module.OpenerDirector.open = _open

        spec.loader.exec_module = exec_module
        return spec


if os.environ.get("TL_FAKE_HTTP_LOG"):
    sys.meta_path.insert(0, _PatchUrllibWhenImported())
"""


def _shell_run(
    tmp_path,
    case="defaults",
    staged="CHANGES.md\n",
    body=PR_CREATED,
    status=201,
    checkout=None,
    **variables,
):
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    fakes = tmp_path / "fake-http"
    fakes.mkdir()
    (fakes / "sitecustomize.py").write_text(FAKE_HTTP, encoding="utf-8")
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
        "PYTHONPATH": str(fakes),
        "TL_FAKE_HTTP_LOG": str(tmp_path / "http.jsonl"),
        "TL_FAKE_HTTP_STATUS": str(status),
        "TL_FAKE_HTTP_BODY": body,
    }
    for name in ("SYSTEMROOT", "TEMP", "TMP"):
        if name in os.environ:
            env[name] = os.environ[name]
    outcomes = run_shell_steps(steps, rendered, cwd, tmp_path, env, prelude=PRELUDE)
    for outcome in outcomes.values():
        # The real python3 answers curl; on Windows its print() ends lines with CRLF.
        outcome["stdout"] = outcome["stdout"].replace("\r\n", "\n")
    return steps, outcomes


def _requests(tmp_path):
    log = tmp_path / "http.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


def _pull_request(tmp_path):
    (request,) = _requests(tmp_path)
    return request, json.loads(request["body"])


TODAYS_PULL_REQUEST = {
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
        for request in _requests(run):
            body = json.loads(request.pop("body"))
            text += field_text("request", request)
            text += field_text("pull request", body)

    compare_golden(f"auto-fix.{case}.steps.txt", text)


@NEEDS_BASH
def test_given_staged_changes_when_auto_fix_creates_the_pr_then_the_job_token_is_only_in_its_header(
    tmp_path,
):
    _, outcomes = _shell_run(tmp_path)

    request, pull_request = _pull_request(tmp_path)

    # The token reaches the request from the environment, never a command line, and the opener
    # refuses redirects, which would resend it. The body is the same JSON the curl call sent.
    calls = [call for outcome in outcomes.values() for call in outcome["calls"]]
    assert not [call for call in calls if JOB_TOKEN in " ".join(call)]
    assert [call for call in calls if call[0] == "curl"] == []
    assert request["method"] == "POST"
    assert request["headers"] == {
        "Authorization": f"Bearer {JOB_TOKEN}",
        "Content-type": "application/json",
    }
    assert request["refuses redirects"] is True
    assert pull_request == TODAYS_PULL_REQUEST


AZURE_ERRORS = {
    401: '{"message": "TF400813: The user is not authorized to access this resource.",'
    ' "typeKey": "UnauthorizedRequestException"}',
    404: '{"message": "TF401019: The Git repository with name or identifier repo-1 does not'
    ' exist.", "typeKey": "GitRepositoryNotFoundException"}',
    409: '{"message": "TF401179: An active pull request for the source and target branch already'
    ' exists.", "typeKey": "GitPullRequestExistsException"}',
}
# Who sees the step fail now: the build service without Contribute to pull requests (401), a
# repository that is not on Azure Repos (404), and a run whose branch already has an active pull
# request (409). Each used to stay green with "PR created: ?".
REFUSALS = {
    401: "the build service may not create pull requests here (Contribute to pull requests)",
    404: "the repository is not an Azure Repos Git repository of this project",
    409: "an active pull request for this branch already exists",
}


@NEEDS_BASH
@pytest.mark.parametrize("status", sorted(AZURE_ERRORS))
def test_given_a_refused_pull_request_when_auto_fix_publishes_then_the_step_fails_saying_why(
    tmp_path, status
):
    steps, outcomes = _shell_run(tmp_path, body=AZURE_ERRORS[status], status=status)

    step = next(step for step in steps if step.name == "Create pull request")
    outcome = outcomes[step.number]

    assert outcome["exit"] == 1
    assert outcome["stdout"] == (
        f"##vso[task.logissue type=error]Pull request not created: HTTP {status},"
        f" {REFUSALS[status]}.\n"
    )


@NEEDS_BASH
def test_given_a_checkout_with_its_own_json_module_when_auto_fix_creates_the_pr_then_it_is_not_imported(
    tmp_path,
):
    # The pull request is created by a python3 - program whose first line takes the working
    # directory, the caller's checkout, off sys.path: a json.py or urllib/ there never runs with
    # the job token in the environment.
    markers = {name: tmp_path / f"planted-{name.replace('/', '-')}-ran" for name in PLANTED_HTTP}

    def plant(cwd):
        for name, marker in markers.items():
            plant_module(cwd, name, marker)

    steps, outcomes = _shell_run(tmp_path, checkout=plant)

    step = next(step for step in steps if step.name == "Create pull request")
    outcome = outcomes[step.number]
    assert {name: marker.exists() for name, marker in markers.items()} == dict.fromkeys(
        PLANTED_HTTP, False
    )
    assert outcome["exit"] == 0
    assert outcome["stdout"] == (
        "PR created: 17 https://dev.azure.example.test/acme/shop/_apis/git/repositories/repo-1"
        "/pullRequests/17\n"
    )


PLANTED_HTTP = ("json.py", "urllib/request.py")


# A branch the fix-branch step never makes: another branch, shell text, an option, a second line.
FOREIGN_BRANCHES = [
    "main",
    "appsec/auto-fix-4242; touch pwned",
    "--force",
    "appsec/auto-fix-4242\nmain",
    "appsec/auto-fix-",
]


@NEEDS_BASH
@pytest.mark.parametrize("branch", FOREIGN_BRANCHES)
def test_given_a_fix_branch_the_job_never_made_when_auto_fix_publishes_then_nothing_is_pushed_or_proposed(
    tmp_path, branch
):
    steps, outcomes = _shell_run(tmp_path, FIX_BRANCH=branch)

    by_name = {step.name: outcomes[step.number] for step in steps}
    error = "##vso[task.logissue type=error]Unexpected fix branch name; nothing was pushed.\n"
    assert by_name["Push fix branch"] == {"exit": 1, "stdout": error, "calls": []}
    assert by_name["Create pull request"]["exit"] == 1
    assert by_name["Create pull request"]["stdout"] == error.replace("pushed", "proposed")
    assert _requests(tmp_path) == []
    assert list(tmp_path.rglob("pwned")) == []


@NEEDS_BASH
@pytest.mark.parametrize("provider", ["TfsGit", "GitHub", "Bitbucket"])
def test_given_any_repository_provider_when_auto_fix_publishes_then_it_posts_to_azure_repos(
    tmp_path, provider
):
    _shell_run(tmp_path, BUILD_REPOSITORY_PROVIDER=provider)

    request, _ = _pull_request(tmp_path)

    # As it is today: the provider is not checked, so a GitHub- or Bitbucket-hosted repository
    # gets the same Azure Repos request (which then fails as above).
    assert request["url"] == (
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
