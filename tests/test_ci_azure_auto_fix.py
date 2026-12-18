"""Feature: Azure auto-fix creates its branch, commit, push and pull request as it does today.

azure-pipelines/auto-fix.yml is the one write-enabled Azure pipeline. Its steps are rendered and run
the way tests/test_ci_azure_per_agent_scripts.py runs the per-agent pipelines (that module's
renderer emulates Azure's expansion; it does not prove it):

- the fix step's `python3 -E -` program runs (without its -E) with a fake anthropic module in a throwaway git
  repository, which records the model, system string and prompt, and shows what gets staged;
- the branch, commit, push and pull-request steps run in bash with git replaced by a function
  that records its arguments, and the real python3 with a sitecustomize on PYTHONPATH (for the
  push and pull-request programs' `python3 -I -`, a launcher loads it by its path). It
  answers each urllib request with a set status and body instead of sending it, recording the
  method, URL, headers, body and whether the opener refuses redirects; and it records each git
  call the push program makes, with the git variables of its environment, and answers it
  without running git, except in the one scenario that pushes with real git to local
  repositories.

The pull request is recorded as the JSON object the request body decodes to. Defects are pinned
as they are today, each saying "Defect, pinned as it is today:"; a security fix changes the pin
on purpose. To record a deliberate change, regenerate and review the diff:

    THREATLINT_UPDATE_AZURE_GOLDENS=1 PYTHONPATH=src py -3 -m pytest -q -p no:cacheprovider \
        tests/test_ci_azure_auto_fix.py
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from test_ci_azure_per_agent_scripts import (
    ACCEPTED_MODELS,
    JOB_TOKEN,
    MODEL_CHECK,
    REFUSED_MODELS,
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
    run_job,
    run_program,
    run_shell_steps,
    shell_steps,
    system_variables,
)
from test_ci_azure_per_agent_surface import ROOT, parse, pipeline_document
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


# --- The model name -------------------------------------------------------------------------------------

FIRST_SCRIPT = "Install Anthropic SDK"


@NEEDS_BASH
def test_given_a_model_name_when_the_first_script_runs_then_only_the_steps_template_pattern_passes(
    tmp_path,
):
    # The per-agent pipelines' check, before anything is installed: a refused name stops the job.
    own = make_checkout(tmp_path / "fresh")
    for model in REFUSED_MODELS + ACCEPTED_MODELS:
        run = tmp_path / f"model-{len(model)}-{abs(hash(model))}"
        rendered, _ = _rendered(run, own.head, overrides={"model": model})
        (first,) = [step for step in rendered.steps if step.name == FIRST_SCRIPT]

        outcome = run_shell_steps([first], rendered, own.repo, run, own.env)[first.number]

        assert first.number == min(step.number for step in rendered.steps)
        if model in REFUSED_MODELS:
            assert outcome == {
                "exit": 1,
                "stdout": "##vso[task.logissue type=error]Invalid model name\n",
                "calls": [],
            }, model
        else:
            assert outcome["exit"] == 0, (model, outcome)
            assert outcome["calls"] == [["python3", "-E", "-m", "pip", "install", "anthropic"]], (
                model
            )
    assert list(tmp_path.rglob("pwned")) == []


def test_given_the_auto_fix_first_script_when_its_model_check_is_read_then_it_is_the_steps_template_one():
    steps_template = (
        Path(__file__).resolve().parents[1] / "azure-pipelines/templates/threatlint-steps.yml"
    ).read_text(encoding="utf-8")
    (reference,) = MODEL_CHECK.findall(steps_template)
    rendered, _ = _rendered_offline()

    (first,) = [step for step in rendered.steps if step.name == FIRST_SCRIPT]

    assert MODEL_CHECK.findall(first.script) == [reference]
    assert first.env == {"TL_MODEL": ""}


def _rendered_offline():
    """The defaults rendered with placeholder paths, for checks that only read the steps."""
    values = _values("defaults")
    system = system_variables("/agent-temp", "0" * 40)
    return render(pipeline_document("auto-fix"), "auto-fix", values, system), values


def _job_walk(tmp_path, model):
    own = make_checkout(tmp_path / "fresh")
    run = tmp_path / "run"
    rendered, temp = _rendered(run, own.head, overrides={"model": model})
    (temp / "appsec-reports").mkdir()
    (temp / "appsec-reports" / "appsec-pr-report.md").write_text(REPORT, encoding="utf-8")
    started, requests = run_job(
        "auto-fix", rendered, _values("defaults", {"model": model}), own, run
    )
    return started, requests


@NEEDS_BASH
@pytest.mark.parametrize("model", REFUSED_MODELS)
def test_given_a_refused_model_name_when_the_auto_fix_job_runs_then_the_fix_step_never_starts(
    tmp_path, model
):
    # Every step is walked in order, each condition evaluated as Azure does: the fix step has no
    # condition of its own, so its implicit succeeded() keeps it from starting after the check.
    started, requests = _job_walk(tmp_path, model)

    assert started[FIRST_SCRIPT]["exit"] == 1
    assert "Apply AI-assisted fixes" not in started
    assert requests == []


@NEEDS_BASH
def test_given_an_accepted_model_name_when_the_auto_fix_job_runs_then_the_fix_step_calls_it(
    tmp_path,
):
    # The walk above is not vacuous: with a name the check accepts, the fix step calls the model.
    started, requests = _job_walk(tmp_path, "claude-opus-5-5")

    assert started[FIRST_SCRIPT]["exit"] == 0
    assert started["Apply AI-assisted fixes"]["exit"] == 0
    assert [request["model"] for request in requests] == ["claude-opus-5-5"]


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
# The push and pull-request programs start with `python3 -I -`, which reads no PYTHONPATH: the
# launcher loads the fake sitecustomize by its path, then runs the program from stdin.
python3() {
  if [ "${1:-}" = -I ]; then shift; "$TL_PYTHON" -I "$TL_ISOLATED_LAUNCHER" "$@"
  else "$TL_PYTHON" "$@"; fi
}
"""
ISOLATED_LAUNCHER = """\
import importlib.util
import os
import sys

spec = importlib.util.spec_from_file_location("sitecustomize", os.environ["TL_FAKE_SITE"])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
if sys.argv[1:] != ["-"]:
    sys.exit(f"the launcher runs `python3 -I -` only, not {sys.argv[1:]}")
sys.argv = ["-"]
# The bytes, as `python3 -` reads its program: UTF-8 source, not the console code page (-I ignores
# PYTHONUTF8 and PYTHONIOENCODING, so sys.stdin decodes as cp1252 on Windows and mangles the dash).
exec(compile(sys.stdin.buffer.read(), "<stdin>", "exec"), {"__name__": "__main__"})
"""
BRANCH = "appsec/auto-fix-4242"
# Loaded by every python3 the steps start (PYTHONPATH): no request leaves the machine. Like
# FIND_SHIM, it imports nothing at start-up that a program imports later (sitecustomize runs before
# the working directory is on sys.path, so it would hide the checkout's own json.py or urllib/):
# the first `import urllib.request` goes to the usual finders, and only then is open() patched.
# The keys a planted configuration would use: credential helpers, url rewrites, the hooks folder.
PROBED = "^(credential|url)[.]|^core[.]hookspath$"
FAKE_HTTP = """\
import os
import sys

PROBED = <PROBED>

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


def _record(*fields):
    with open(os.environ["TL_CALLS"], "a", encoding="utf-8", newline="") as calls:
        calls.write("\\x1f".join(fields) + "\\x1e")


def _patch_run(module):
    real = module.run

    def run(args, *rest, **options):
        if isinstance(args, list) and args and args[0] == "git":
            import json

            env = options.get("env")
            env = os.environ if env is None else env
            seen = {k: env[k] for k in env if k.startswith("GIT_") or k in ("HOME", "XDG_CONFIG_HOME")}
            seen["SYSTEM_ACCESSTOKEN"] = "set" if "SYSTEM_ACCESSTOKEN" in env else "unset"
            if not os.environ.get("TL_FAKE_GIT") and "push" in args:
                # What the push itself reads: the same repository, -c options and environment,
                # asked for every credential, url and hooksPath setting and where each comes from.
                probe = real(
                    args[: args.index("push")]
                    + ["config", "--show-origin", "--get-regexp", PROBED],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                _record("config-probe", probe.stdout)
            _record(*args, "env=" + json.dumps(seen, sort_keys=True))
            if os.environ.get("TL_FAKE_GIT"):
                return module.CompletedProcess(args, 0, "", "")
        return real(args, *rest, **options)

    module.run = run


class _PatchSubprocessWhenImported:
    def find_spec(self, name, path=None, target=None):
        if name != "subprocess":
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
            if callable(getattr(module, "run", None)):
                _patch_run(module)

        spec.loader.exec_module = exec_module
        return spec


if os.environ.get("TL_CALLS"):
    sys.meta_path.insert(0, _PatchSubprocessWhenImported())
""".replace("<PROBED>", repr(PROBED))
# The repository auto-fix pushes to, as Azure names it in Build.Repository.Uri.
REMOTE = "https://dev.azure.example.test/acme/shop/_git/shop"


def _shell_run(
    tmp_path,
    case="defaults",
    staged="CHANGES.md\n",
    body=PR_CREATED,
    status=201,
    checkout=None,
    real_git=False,
    **variables,
):
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    temp = tmp_path / "tmp"
    temp.mkdir()
    fakes = tmp_path / "fake-http"
    fakes.mkdir()
    (fakes / "sitecustomize.py").write_text(FAKE_HTTP, encoding="utf-8")
    launcher = tmp_path / "isolated-launcher.py"
    launcher.write_text(ISOLATED_LAUNCHER, encoding="utf-8")
    if checkout:
        checkout(cwd)
    variables = {
        "BUILD_REPOSITORY_PROVIDER": "TfsGit",
        "BUILD_REPOSITORY_URI": REMOTE,
        "FIX_BRANCH": BRANCH,
        **({"HAS_CHANGES": "true"} if staged else {}),
        **variables,
    }
    rendered, _ = _rendered(tmp_path, "0123456789abcdef0123456789abcdef01234567", case, **variables)
    steps = [step for step in shell_steps(rendered) if "pip install" not in step.script]
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "FAKE_STAGED": staged,
        "FAKE_CURL_BODY": body,
        "TL_PYTHON": Path(sys.executable).as_posix(),
        "PYTHONPATH": str(fakes),
        "TL_FAKE_SITE": str(fakes / "sitecustomize.py"),
        "TL_ISOLATED_LAUNCHER": launcher.as_posix(),
        "TL_FAKE_HTTP_LOG": str(tmp_path / "http.jsonl"),
        "TL_FAKE_HTTP_STATUS": str(status),
        "TL_FAKE_HTTP_BODY": body,
    }
    for name in ("SYSTEMROOT",):
        if name in os.environ:
            env[name] = os.environ[name]
    env.update(TEMP=str(temp), TMP=str(temp), TMPDIR=str(temp))
    if not real_git:
        env["TL_FAKE_GIT"] = "1"
    outcomes = run_shell_steps(steps, rendered, cwd, tmp_path, env, prelude=PRELUDE)
    for outcome in outcomes.values():
        # The real python3 answers curl; on Windows its print() ends lines with CRLF.
        outcome["stdout"] = outcome["stdout"].replace("\r\n", "\n")
    return steps, outcomes


def _normal_call(run, call):
    """A recorded call with the run's folders as placeholders and the env record left out."""
    normal = Normalizer(cwd=run / "cwd", tmp=run / "tmp")
    arguments = [normal(argument) for argument in call if not argument.startswith("env=")]
    return [
        re.sub(r"<tmp>[/\\][^/\\]+", "<clean>", argument).replace("\\", "/")
        if "<" in argument
        else argument
        for argument in arguments
    ]


def _git_env(call):
    (record,) = [argument for argument in call if argument.startswith("env=")]
    return json.loads(record.removeprefix("env="))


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
                text += field_text("call", _normal_call(run, call))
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
    # (The push program's git calls carry an env record, the shim's, after their argv.)
    argv = [[a for a in call if not a.startswith("env=")] for call in calls]
    assert not [call for call in argv if JOB_TOKEN in " ".join(call)]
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
# repository or branch the project does not have, such as a baseBranch that does not exist (404; a
# repository that is not on Azure Repos stops earlier, at the provider check), and a run whose
# branch already has an active pull request (409). Each used to stay green with "PR created: ?".
REFUSALS = {
    401: "the build service may not create pull requests here (Contribute to pull requests)",
    404: "the repository or a branch was not found in this project",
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


PLANTED_HTTP = ("json.py", "urllib/request.py")


@NEEDS_BASH
def test_given_a_checkout_with_its_own_json_module_when_auto_fix_creates_the_pr_then_it_is_not_imported(
    tmp_path,
):
    # The pull request is created by a python3 -I - program: Python puts neither the working
    # directory, the caller's checkout, nor PYTHONPATH on sys.path, so a json.py or urllib/ there
    # never runs with the job token in the environment.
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


NOT_AZURE_REPOS = (
    "##vso[task.logissue type=error]auto-fix pushes and opens pull requests on Azure Repos only"
    " (Build.Repository.Provider is not TfsGit); nothing was {}. CHANGES.md is published as the"
    " changes artifact.\n"
)


@NEEDS_BASH
@pytest.mark.parametrize("provider", ["GitHub", "GitHubEnterprise", "Bitbucket", ""])
def test_given_a_repository_not_on_azure_repos_when_auto_fix_publishes_then_both_steps_fail_saying_so(
    tmp_path, provider
):
    # Who breaks: a GitHub- or Bitbucket-hosted repository. Its push used the persisted service
    # connection credential, which auto-fix no longer keeps, and its pull request always failed.
    steps, outcomes = _shell_run(tmp_path, BUILD_REPOSITORY_PROVIDER=provider)

    by_name = {step.name: outcomes[step.number] for step in steps}
    assert by_name["Push fix branch"] == {
        "exit": 1,
        "stdout": NOT_AZURE_REPOS.format("pushed"),
        "calls": [],
    }
    assert by_name["Create pull request"]["exit"] == 1
    assert by_name["Create pull request"]["stdout"] == NOT_AZURE_REPOS.format("proposed")
    assert _requests(tmp_path) == []


@NEEDS_BASH
def test_given_azure_repos_when_auto_fix_publishes_then_it_posts_to_the_build_repository(tmp_path):
    _shell_run(tmp_path)

    request, _ = _pull_request(tmp_path)

    assert request["url"] == (
        "https://dev.azure.example.test/acme/shop/_apis/git/repositories/repo-1"
        "/pullrequests?api-version=7.1"
    )


@NEEDS_BASH
def test_given_staged_changes_when_auto_fix_pushes_then_only_the_push_holds_the_scoped_header(
    tmp_path,
):
    steps, outcomes = _shell_run(tmp_path)

    calls = {step.name: outcomes[step.number]["calls"] for step in steps}
    stdout = {step.name: outcomes[step.number]["stdout"] for step in steps}

    assert calls["Create fix branch"] == [["git", "checkout", "-b", BRANCH]]
    assert stdout["Create fix branch"] == f"##vso[task.setvariable variable=FIX_BRANCH]{BRANCH}\n"
    assert stdout["Commit fixes"] == "##vso[task.setvariable variable=HAS_CHANGES]true\n"
    init, fetch, push = calls["Push fix branch"]
    ref = f"refs/heads/{BRANCH}"
    assert _normal_call(tmp_path, init) == [
        "git",
        "init",
        "-q",
        "--bare",
        "--template=",
        "<clean>/push.git",
    ]
    assert _normal_call(tmp_path, fetch) == [
        "git",
        "-C",
        "<clean>/push.git",
        "fetch",
        "-q",
        "--no-tags",
        "<cwd>",
        f"{ref}:{ref}",
    ]
    assert _normal_call(tmp_path, push) == [
        "git",
        "-C",
        "<clean>/push.git",
        "-c",
        "core.hooksPath=/dev/null",
        "push",
        "--no-verify",
        "-q",
        REMOTE,
        f"{ref}:{ref}",
    ]
    clean = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "SYSTEM_ACCESSTOKEN": "unset"}
    for call in (init, fetch):
        env = _git_env(call)
        assert {k: env[k] for k in clean} == clean
        assert "GIT_CONFIG_COUNT" not in env
    env = _git_env(push)
    assert {k: env[k] for k in clean} == clean
    assert env["GIT_CONFIG_COUNT"] == "1"
    assert env["GIT_CONFIG_KEY_0"] == f"http.{REMOTE}.extraheader"
    assert env["GIT_CONFIG_VALUE_0"] == f"AUTHORIZATION: bearer {JOB_TOKEN}"
    assert Path(env["HOME"]) == Path(env["XDG_CONFIG_HOME"])
    assert Path(env["HOME"]).parent == tmp_path / "tmp"


def _without_git_variables():
    """This process's environment with every GIT_* key removed, as the push program builds its
    own: a GIT_DIR, GIT_CONFIG_* or GIT_INDEX_FILE the test runner inherited never reaches git."""
    return {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}


def _real_git(cwd, *arguments):
    """Real git in `cwd`, reading no developer configuration: HOME is `cwd`, and
    XDG_CONFIG_HOME a folder under it that no test writes."""
    environment = {
        **_without_git_variables(),
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": str(cwd),
        "XDG_CONFIG_HOME": str(Path(cwd) / ".real-git-xdg"),
    }
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.test", "-C", str(cwd), *arguments],
        capture_output=True,
        text=True,
        check=True,
        env=environment,
    ).stdout.strip()


def _hook(path, marker):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f'#!/bin/sh\nenv > "{marker.as_posix()}"\ncat >> "{marker.as_posix()}"\nexit 0\n',
        encoding="utf-8",
        newline="\n",
    )
    path.chmod(0o755)


@NEEDS_BASH
def test_given_hooks_and_config_planted_before_the_push_when_auto_fix_pushes_then_none_runs_or_redirects(
    tmp_path,
):
    # Code that ran earlier in the job (problem 1 of the design challenge) can write a pre-push
    # hook, core.hooksPath, url.*.insteadOf or credential.helper into the checkout, ~/.gitconfig
    # or $XDG_CONFIG_HOME/git/config. The push runs from a fresh bare repository with HOME and
    # XDG_CONFIG_HOME pointed at an empty folder, so none of them is read.
    # What each part proves:
    # - the push's own configuration, read by `git config --show-origin` with the push's
    #   repository, -c options and environment, holds no credential.*, no url.* and only the
    #   command line's core.hooksPath=/dev/null: no planted helper, insteadOf or hooksPath is
    #   configured for it, from any of the three places (over file:// git never asks a helper, so
    #   only this listing can show the helper is not there);
    # - the branch lands in the remote, not in the repository insteadOf names, and no hook marker
    #   is written;
    # - the controls show that git reads every plant from each of the three places when it runs
    #   in the checkout, that a plain push from there is redirected by insteadOf and runs the
    #   core.hooksPath hook, and that the checkout's own .git/hooks/pre-push runs where git looks
    #   for hooks in .git/hooks (core.hooksPath overrides it in the plain push).
    remote, evil = tmp_path / "remote.git", tmp_path / "evil.git"
    for bare in (remote, evil):
        _real_git(tmp_path, "init", "-q", "--bare", str(bare))
    markers = tmp_path / "markers"
    markers.mkdir()
    remote_uri = remote.as_uri()
    head = {}

    def plant(cwd):
        _real_git(cwd, "init", "-q")
        (cwd / "CHANGES.md").write_text("fixed\n", encoding="utf-8")
        _real_git(cwd, "add", "CHANGES.md")
        _real_git(cwd, "commit", "-q", "-m", "fix")
        _real_git(cwd, "checkout", "-q", "-b", BRANCH)
        head["sha"] = _real_git(cwd, "rev-parse", "HEAD")
        _hook(cwd / ".git" / "hooks" / "pre-push", markers / "checkout-pre-push")
        _hook(tmp_path / "hooks" / "pre-push", markers / "hooks-path-pre-push")
        helper = f"!f() {{ env > '{(markers / 'credential-helper').as_posix()}'; }}; f"
        planted = (
            f"[core]\n\thooksPath = {(tmp_path / 'hooks').as_posix()}\n"
            f'[url "{evil.as_uri()}"]\n\tinsteadOf = {remote_uri}\n'
            f"[credential]\n\thelper = {helper}\n"
        )
        with open(cwd / ".git" / "config", "a", encoding="utf-8") as config:
            config.write(planted)
        (tmp_path / ".gitconfig").write_text(planted, encoding="utf-8")
        (tmp_path / ".config" / "git").mkdir(parents=True)
        (tmp_path / ".config" / "git" / "config").write_text(planted, encoding="utf-8")

    steps, outcomes = _shell_run(
        tmp_path,
        checkout=plant,
        real_git=True,
        BUILD_REPOSITORY_URI=remote_uri,
        XDG_CONFIG_HOME=str(tmp_path / ".config"),
    )

    push = next(step for step in steps if step.name == "Push fix branch")
    outcome = outcomes[push.number]
    assert outcome["exit"] == 0, outcome
    *_, probe, push_call = outcome["calls"]
    assert probe == ["config-probe", "command line:\tcore.hookspath /dev/null\n"]
    assert sorted(path.name for path in markers.iterdir()) == []
    assert _real_git(remote, "rev-parse", f"refs/heads/{BRANCH}") == head["sha"]
    assert _real_git(evil, "for-each-ref") == ""
    assert _git_env(push_call)["GIT_CONFIG_KEY_0"] == f"http.{remote_uri}.extraheader"

    # Controls, in the checkout with the job's HOME and XDG_CONFIG_HOME.
    checkout_env = {
        **_without_git_variables(),
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": str(tmp_path),
        "XDG_CONFIG_HOME": str(tmp_path / ".config"),
    }

    def in_checkout(*arguments):
        return subprocess.run(
            ["git", "-C", str(tmp_path / "cwd"), *arguments],
            capture_output=True,
            text=True,
            env=checkout_env,
        )

    listed = in_checkout("config", "--show-origin", "--get-regexp", PROBED).stdout
    places = {
        (tmp_path / "cwd" / ".git" / "config").resolve(): "checkout",
        (tmp_path / ".gitconfig").resolve(): "home",
        (tmp_path / ".config" / "git" / "config").resolve(): "xdg",
    }
    read = {}
    for line in listed.splitlines():
        origin, entry = line.split("\t", 1)
        path = origin.removeprefix("file:")
        if path.startswith('"'):  # git quotes a path with backslashes in it, C-style
            path = path[1:-1].replace("\\\\", "\\")
        place = places.get((tmp_path / "cwd" / path).resolve())
        assert place, f"a setting from an unexpected place: {line}\n{listed}"
        read.setdefault(place, set()).add(entry.split(" ")[0])
    planted_keys = {"core.hookspath", f"url.{evil.as_uri()}.insteadof", "credential.helper"}
    assert read == dict.fromkeys(("checkout", "home", "xdg"), planted_keys), listed
    # A plain push from the checkout is redirected and runs the core.hooksPath hook.
    in_checkout("push", "-q", remote_uri, f"{BRANCH}:refs/heads/control-plain")
    assert _real_git(evil, "rev-parse", "refs/heads/control-plain") == head["sha"]
    assert (markers / "hooks-path-pre-push").exists()
    # The checkout's own pre-push hook runs where git looks in .git/hooks.
    hooks = (tmp_path / "cwd" / ".git" / "hooks").as_posix()
    in_checkout(
        "-c",
        f"core.hooksPath={hooks}",
        "push",
        "-q",
        remote_uri,
        f"{BRANCH}:refs/heads/control-hooks",
    )
    assert (markers / "checkout-pre-push").exists()


def test_given_the_auto_fix_checkout_when_read_then_it_keeps_no_job_credentials():
    (job,) = pipeline_document("auto-fix")["jobs"]

    checkout = job["steps"][0]

    # The job token is no longer left in .git/config for every later step, the model step
    # included: only the push holds it, in its own environment.
    assert checkout == {"checkout": "self", "persistCredentials": "false", "fetchDepth": "0"}


JOB_TOKEN_MACRO = re.compile(r"\$\(\s*System\.AccessToken\s*\)", re.IGNORECASE)


def _holds_the_job_token(step):
    """The step names the job token anywhere Azure expands it, or maps it into its environment."""
    env = step.get("env") or {}
    return "SYSTEM_ACCESSTOKEN" in {name.upper() for name in env} or bool(
        JOB_TOKEN_MACRO.search(json.dumps(step))
    )


def test_given_the_auto_fix_steps_when_their_env_is_read_then_only_push_and_pr_hold_the_job_token():
    # The model step reads checkout files into its prompt and runs with the model's output; the
    # job token is held only by the two steps that need it, so a regenerated surface golden cannot
    # put it back anywhere else unnoticed.
    (job,) = pipeline_document("auto-fix")["jobs"]

    holders = [step.get("displayName") for step in job["steps"] if _holds_the_job_token(step)]

    assert holders == ["Push fix branch", "Create pull request"]
    for step in job["steps"]:
        if step.get("displayName") in holders:
            assert step["env"]["SYSTEM_ACCESSTOKEN"] == "$(System.AccessToken)"


@pytest.mark.parametrize(
    "spelling", ["SYSTEM_ACCESSTOKEN: $(System.AccessToken)", "TOKEN: $(system.accesstoken)"]
)
def test_given_the_job_token_added_to_the_model_step_when_read_then_the_check_sees_it(spelling):
    # Mutation: the token mapped into the 'Apply AI-assisted fixes' env under either name.
    text = (ROOT / "azure-pipelines" / "auto-fix.yml").read_text(encoding="utf-8")
    anchor = "        displayName: Apply AI-assisted fixes\n"
    start = text.index(anchor)
    env = text.index("        env:\n", start) + len("        env:\n")
    mutated = text[:env] + f"          {spelling}\n" + text[env:]
    (job,) = parse(mutated)["jobs"]

    holders = [step.get("displayName") for step in job["steps"] if _holds_the_job_token(step)]

    assert "Apply AI-assisted fixes" in holders
