"""Feature: the Azure per-agent pipelines run the same commands and send the same prompts.

Each of the eleven per-agent pipelines (azure-pipelines/<agent>.yml) is rendered the way Azure would
run it, with no model, network or scanner:

- `${{ parameters.X }}` is replaced by the parameter's value, as Azure does when it compiles the
  pipeline (a boolean renders as True or False), and each `$(Name)` macro by its variable, as the
  agent does when the step starts; a macro whose variable is not defined stays as it is.
- Every bash step runs in Git Bash or a POSIX bash with python3, pip and threatlint replaced by
  shell functions that record their arguments: once with the report present, once without.
- Every Claude step runs its `python3 [-E] - << 'PYEOF'` program with a fake anthropic module, in a
  throwaway git repository under GIT_CEILING_DIRECTORIES, and the fake records the model, system
  string and prompt it is sent. A fake find stands in for find, so that the files it lists do not
  depend on the file system's order. On Windows, Python would start System32's find.exe, which
  PATH cannot override, so a sitecustomize shim in the fake folder sends the call to the fake;
  it patches subprocess only once the program imports it, so that a checkout's own
  subprocess.py is still imported the way it would be on the agent. The program runs without
  its -E, so that the fakes on PYTHONPATH load; tests/test_ci_repository_supplied_files.py
  runs it with -E against a planted sitecustomize.

What each run did is compared with tests/fixtures/azure-legacy/<agent>.<case>.<part>.txt, once
with the default parameters and once with a set of non-default ones. The renderer emulates
Azure's expansion; it does not prove it. Only a preview run in a real Azure project shows that
Azure expands these files the same way.

Some scenarios pin defects as they are today, so that no refactoring changes them unnoticed; each
says "Defect, pinned as it is today:".

To record a deliberate change, regenerate and review the diff:

    THREATLINT_UPDATE_AZURE_GOLDENS=1 PYTHONPATH=src py -3 -m pytest -q -p no:cacheprovider \
        tests/test_ci_azure_per_agent_scripts.py
"""

import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from test_ci_azure_per_agent_surface import (
    PER_AGENT,
    ROOT,
    UPDATE,
    job_variables,
    parse,
    pipeline_document,
)
from test_ci_other_pipelines_invariants import BASH, NEEDS_BASH

GOLDENS = ROOT / "tests" / "fixtures" / "azure-legacy"
KEYS = {"anthropicApiKey": "test-anthropic-key", "openaiApiKey": "test-openai-key"}
JOB_TOKEN = "test-ado-job-token"
# A caller always passes its provider key; everything else keeps the file's default.
CUSTOM = {
    "provider": "openai",
    "model": "custom-model-1",
    "gateSeverity": "HIGH",
    "gateMode": "fail",
    "minIssueSeverity": "MEDIUM",
    "createWorkItems": True,
    "githubToken": "test-github-token",
}
CUSTOM_EXTRA = {
    "compliance-check": {"frameworks": "PCI-DSS,HIPAA"},
    "red-team": {"target": "payments service"},
    "threat-model": {"target": "payments service", "deep": True},
    "detect-xshell": {"failOn": "high"},
}
CASES = [(stem, case) for stem in PER_AGENT for case in ("defaults", "custom")]
CASE_IDS = [f"{stem}-{case}" for stem, case in CASES]


# --- The renderer -----------------------------------------------------------------------------------

PARAMETER = re.compile(r"\$\{\{\s*parameters\.(\w+)\s*\}\}")
MACRO = re.compile(r"\$\(([A-Za-z_][\w.]*)\)")


def parameter_values(document, stem, case):
    values = {}
    for declared in document["parameters"]:
        default = declared.get("default")
        values[declared["name"]] = default == "true" if declared["type"] == "boolean" else default
    values.update(KEYS)
    if case == "custom":
        values.update(CUSTOM)
        values.update(CUSTOM_EXTRA.get(stem, {}))
    return values


def _rendered(value):
    if isinstance(value, bool):
        return "True" if value else "False"
    return "" if value is None else str(value)


def compile_time(text, values):
    """`${{ parameters.X }}` replaced by its value; any other expression is refused."""
    if "${{" in PARAMETER.sub("", text):
        raise AssertionError(f"an expression the renderer does not emulate: {text}")
    return PARAMETER.sub(lambda found: _rendered(values[found[1]]), text)


def run_time(text, variables):
    """`$(Name)` replaced by its variable (names ignore case); an undefined one stays."""
    lookup = {name.lower(): value for name, value in variables.items()}
    return MACRO.sub(lambda found: lookup.get(found[1].lower(), found[0]), text)


@dataclass
class Step:
    number: int
    name: str
    script: str
    env: dict
    cwd: str | None = None  # None: wherever the caller's bash starts


@dataclass
class Rendered:
    stem: str
    variables: dict
    exported: dict
    steps: list = field(default_factory=list)


def system_variables(agent_temp, source_version, pull_request=None, workspace=None):
    found = {
        "Agent.TempDirectory": agent_temp,
        "Build.BuildId": "4242",
        "Build.SourceVersion": source_version,
        "Build.Repository.ID": "repo-1",
        "System.AccessToken": JOB_TOKEN,
        "System.TeamFoundationCollectionUri": "https://dev.azure.example.test/acme/",
        "System.TeamProject": "shop",
    }
    if pull_request:
        found["System.PullRequest.TargetBranch"] = pull_request["target"]
        found["System.PullRequest.SourceCommitId"] = pull_request["source"]
    if workspace:
        found["Pipeline.Workspace"] = workspace
    return found


def render(document, stem, values, system):
    """The job's script steps as the agent would start them."""
    (job,) = document["jobs"]
    variables = dict(system)
    for name, value in job_variables(job).items():
        variables[name] = run_time(compile_time(value, values), system)
    # Every variable but a secret reaches scripts as an upper-case environment variable too.
    exported = {
        name.upper().replace(".", "_"): value
        for name, value in variables.items()
        if name != "System.AccessToken"
    }
    rendered = Rendered(stem, variables, exported)
    # A job whose checkouts name a path starts its scripts in $(Pipeline.Workspace)/s, the parent
    # of those checkouts; a job with one plain `checkout: self` starts them in that checkout.
    placed = any("checkout" in step and "path" in step for step in job["steps"])
    default = run_time("$(Pipeline.Workspace)/s", variables) if placed else None
    for number, step in enumerate(job["steps"], 1):
        if "script" not in step:
            continue
        folder = step.get("workingDirectory")
        cwd = run_time(compile_time(folder, values), variables) if folder else default
        env = {
            name: run_time(compile_time(value, values), variables)
            for name, value in (step.get("env") or {}).items()
        }
        script = run_time(compile_time(step["script"], values), variables)
        rendered.steps.append(Step(number, step["displayName"], script, env, cwd))
    return rendered


# --- The synthetic repository and the fakes -----------------------------------------------------------

SOURCE_FILES = {
    "README.md": "# Synthetic service\n",
    "package.json": '{"name": "synthetic-service"}\n',
    "openapi.yml": "openapi: 3.0.0\n",
    "requirements.txt": "flask==3.0.0\n",
    "go.mod": "module example.test/synthetic\n",
    "pyproject.toml": '[project]\nname = "synthetic"\n',
    "Dockerfile": "FROM python:3.12-slim\n",
    "docker-compose.yml": "services: {}\n",
    ".env.example": "API_URL=https://api.example.test\n",
    "Jenkinsfile": "pipeline {}\n",
    ".gitlab-ci.yml": "stages: [test]\n",
    ".github/workflows/ci.yml": "on: push\n",
    ".github/workflows/release.yaml": "on: release\n",
    "azure-pipelines/build.yml": "steps: []\n",
    "terraform/main.tf": 'resource "null_resource" "x" {}\n',
    "terraform/modules/vars.tf": 'variable "region" {}\n',
    "k8s/deployment.yaml": "kind: Deployment\n",
    "src/app.py": "print('hello')\n",
}
CHANGED_APP = "print('hello, reviewer')\n"


def base_env(tmp):
    """A clean environment: no developer config, and git cannot climb out of tmp."""
    config = tmp / "gitconfig"
    config.write_text("", encoding="utf-8")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp),
        "GIT_CONFIG_GLOBAL": str(config),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CEILING_DIRECTORIES": str(tmp),
    }
    for name in ("SYSTEMROOT", "TEMP", "TMP", "COMSPEC", "PATHEXT"):
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def git(repo, *arguments, env):
    result = subprocess.run(
        ["git", "-C", str(repo), *arguments], env=env, capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


@dataclass
class Checkout:
    repo: Path
    head: str
    env: dict
    workspace: Path  # $(Pipeline.Workspace): repo is s/source, a fake Threatlint s/.threatlint


def make_checkout(tmp):
    """Two commits with fixed authors and dates, so that their SHAs are the same everywhere.

    The repository sits where a job with two checkouts puts `self` ($(Pipeline.Workspace)/s/source),
    next to a stand-in for the Threatlint checkout (s/.threatlint) that holds empty helper scripts.
    """
    tmp.mkdir(parents=True, exist_ok=True)
    env = base_env(tmp)
    stamp = "2026-01-01T00:00:00+00:00"
    env.update(
        GIT_AUTHOR_NAME="Synthetic",
        GIT_AUTHOR_EMAIL="synthetic@example.test",
        GIT_COMMITTER_NAME="Synthetic",
        GIT_COMMITTER_EMAIL="synthetic@example.test",
        GIT_AUTHOR_DATE=stamp,
        GIT_COMMITTER_DATE=stamp,
    )
    repo = tmp / "s" / "source"
    repo.mkdir(parents=True)
    helpers = tmp / "s" / ".threatlint" / ".github" / "scripts"
    helpers.mkdir(parents=True)
    for name in ("appsec_api.py", "to_sarif.py", "gate_report.py"):
        (helpers / name).write_text("", encoding="utf-8")
    git(repo, "init", "-q", "-b", "main", env=env)
    for relative, text in SOURCE_FILES.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    git(repo, "add", "-A", env=env)
    git(repo, "commit", "-q", "-m", "Synthetic service", env=env)
    (repo / "src" / "app.py").write_text(CHANGED_APP, encoding="utf-8", newline="\n")
    git(repo, "commit", "-q", "-am", "Greet the reviewer", env=env)
    return Checkout(repo, git(repo, "rev-parse", "HEAD", env=env), env, tmp)


@pytest.fixture(scope="module")
def checkout(tmp_path_factory):
    return make_checkout(tmp_path_factory.mktemp("azure-checkout"))


FAKE_ANTHROPIC = '''\
"""Test fake of the Anthropic SDK: records the request, returns a fixed report."""
import json
import os


class _Text:
    def __init__(self, text):
        self.type = "text"
        self.text = text


class _Message:
    def __init__(self, text):
        self.content = [_Text(text)]


class _Messages:
    def __init__(self, api_key):
        self._api_key = api_key

    def create(self, **request):
        with open(os.environ["TL_FAKE_SDK_LOG"], "w", encoding="utf-8") as handle:
            json.dump({"api_key": self._api_key, **request}, handle)
        return _Message(os.environ.get("TL_FAKE_SDK_REPLY", "FAKE REPORT\\n"))


class Anthropic:
    def __init__(self, api_key=None, **options):
        self.messages = _Messages(api_key)
'''

FAKE_FIND = '''\
"""Test fake of `find DIR -name P [-o -name P ...]`: matching paths, sorted."""
import fnmatch
import os
import sys

root, rest, patterns = sys.argv[1], sys.argv[2:], []
while rest:
    if rest[0] == "-o":
        rest = rest[1:]
    elif rest[0] == "-name" and len(rest) > 1:
        patterns.append(rest[1])
        rest = rest[2:]
    else:
        sys.exit("fake find: unsupported arguments " + " ".join(rest))
if not os.path.isdir(root):
    sys.stderr.write("find: '%s': No such file or directory\\n" % root)
    sys.exit(1)
found = []
for folder, folders, files in os.walk(root):
    for name in folders + files:
        if any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns):
            found.append(os.path.join(folder, name).replace(os.sep, "/"))
for path in sorted(found):
    sys.stdout.write(path + "\\n")
'''

# Windows starts System32's find.exe for `find` before it looks at PATH: send the call to the fake.
# The shim must not import subprocess itself: sitecustomize runs before the working directory is
# put on sys.path, so a module it imported would hide the checkout's own subprocess.py from the
# program. Instead, the first `import subprocess` is let through to the usual finders, wherever
# they find it, and only then is run() patched.
FIND_SHIM = """\
import os
import sys

if os.name == "nt" and os.environ.get("TL_FAKE_FIND"):

    def _fake_find(run):
        def wrapped(args, *rest, **options):
            if isinstance(args, list) and args and args[0] == "find":
                args = [sys.executable, os.environ["TL_FAKE_FIND"], *args[1:]]
            return run(args, *rest, **options)

        return wrapped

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
                    module.run = _fake_find(module.run)

            spec.loader.exec_module = exec_module
            return spec

    sys.meta_path.insert(0, _PatchSubprocessWhenImported())
"""


def write_fakes(tmp):
    fakes = tmp / "fakes"
    (fakes / "bin").mkdir(parents=True, exist_ok=True)
    (fakes / "anthropic.py").write_text(FAKE_ANTHROPIC, encoding="utf-8")
    (fakes / "find.py").write_text(FAKE_FIND, encoding="utf-8")
    (fakes / "sitecustomize.py").write_text(FIND_SHIM, encoding="utf-8")
    if os.name != "nt":
        command = fakes / "bin" / "find"
        command.write_text(f"#!{sys.executable}\n" + FAKE_FIND, encoding="utf-8")
        command.chmod(0o755)
    return fakes


# --- Running the steps ---------------------------------------------------------------------------------

# The model programs start with -E; detect-xshell's frozen program has no option.
HEREDOC = re.compile(r"python3 (?:-E )?- << 'PYEOF'\n(.*\n)PYEOF\n", re.S)


def claude_steps(rendered):
    return [step for step in rendered.steps if HEREDOC.fullmatch(step.script)]


def shell_steps(rendered):
    return [step for step in rendered.steps if not HEREDOC.fullmatch(step.script)]


def agent_temp(tmp):
    folder = tmp / "agent-temp"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def run_program(step, rendered, repo, tmp, env_base):
    """A Claude step's `python3 -` program with the fake SDK; returns (result, SDK request)."""
    program = HEREDOC.fullmatch(step.script)[1]
    fakes = write_fakes(tmp)
    log = tmp / "sdk-request.json"
    paths = [str(fakes)]
    if "from threatlint" in program:
        # detect-xshell installs the package before this step; the checkout's source stands in.
        paths.append(str(ROOT / "src"))
    env = {**env_base, **rendered.exported, **step.env}
    env.update(
        PYTHONPATH=os.pathsep.join(paths),
        TL_FAKE_SDK_LOG=str(log),
        TL_FAKE_FIND=str(fakes / "find.py"),
        PATH=str(fakes / "bin") + os.pathsep + env_base["PATH"],
        # The hosted agents run Linux with a UTF-8 locale: text I/O is UTF-8 there.
        PYTHONUTF8="1",
    )
    result = subprocess.run(
        [sys.executable, "-"],
        input=program,
        cwd=step.cwd or repo,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    request = json.loads(log.read_text(encoding="utf-8")) if log.exists() else None
    return result, request


PRELUDE = r"""
_tl_record() {
  {
    printf '%s' "$1"
    shift
    for argument in "$@"; do printf '\037%s' "$argument"; done
    printf '\036'
  } >> "$TL_CALLS"
}
python3() { _tl_record python3 "$@"; }
pip() { _tl_record pip "$@"; }
threatlint() { _tl_record threatlint "$@"; }
"""


def run_shell_steps(steps, rendered, repo, tmp, env_base, prelude=PRELUDE):
    """Every step in order in one bash, each in its own subshell with its own env and output."""
    out = tmp / "steps"
    out.mkdir(parents=True, exist_ok=True)
    driver = [prelude]
    for step in steps:
        base = (out / str(step.number)).as_posix()
        exports = "".join(
            f"export {name}={shlex.quote(value)}\n" for name, value in step.env.items()
        )
        if step.cwd:
            exports = f"cd {shlex.quote(Path(step.cwd).as_posix())} || exit 99\n" + exports
        driver.append(
            f'export TL_CALLS={shlex.quote(base + ".calls")}\n: > "$TL_CALLS"\n'
            f"(\n{exports}{step.script}\n) > {shlex.quote(base + '.out')} 2> {shlex.quote(base + '.err')}\n"
            f"echo $? > {shlex.quote(base + '.exit')}\n"
        )
    script = tmp / "driver.sh"
    script.write_text("".join(driver), encoding="utf-8", newline="\n")
    env = {**env_base, **rendered.exported}
    result = subprocess.run(
        [BASH, "--noprofile", "--norc", str(script)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    outcomes = {}
    for step in steps:
        base = out / str(step.number)
        records = base.with_suffix(".calls").read_bytes().decode("utf-8").split("\x1e")[:-1]
        outcomes[step.number] = {
            "exit": int(base.with_suffix(".exit").read_text(encoding="utf-8")),
            "stdout": base.with_suffix(".out").read_bytes().decode("utf-8"),
            "calls": [record.split("\x1f") for record in records],
        }
    return outcomes


# --- The goldens ----------------------------------------------------------------------------------------


def field_text(name, value):
    if isinstance(value, str) and "\n" not in value:
        return f"{name}: {json.dumps(value, ensure_ascii=False)}\n"
    if isinstance(value, str):
        lines = "".join(f"  |{' ' + line if line else ''}\n" for line in value.split("\n"))
        return f"{name}:\n{lines}"
    return f"{name}: {json.dumps(value, ensure_ascii=False, sort_keys=True)}\n"


class Normalizer:
    """Puts placeholders where a run's temporary paths appear."""

    def __init__(self, **paths):
        self.paths = sorted(paths.items(), key=lambda item: -len(str(item[1])))

    def __call__(self, value):
        if isinstance(value, str):
            for name, path in self.paths:
                value = value.replace(Path(path).as_posix(), f"<{name}>")
                value = value.replace(str(path), f"<{name}>")
            return value
        if isinstance(value, list):
            return [self(item) for item in value]
        if isinstance(value, dict):
            return {key: self(item) for key, item in value.items()}
        return value


def compare_golden(name, text):
    path = GOLDENS / name
    if UPDATE:
        GOLDENS.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    assert path.exists(), f"no golden {path.name}: run with THREATLINT_UPDATE_AZURE_GOLDENS=1"
    assert text == path.read_text(encoding="utf-8"), f"{path.name} changed"


def golden_header(stem, case, values, part):
    shown = {name: value for name, value in values.items() if name not in KEYS}
    return (
        f"# azure-pipelines/{stem}.yml, {part}, parameters: {case}"
        " (tests/test_ci_azure_per_agent_scripts.py)\n" + field_text("parameters", shown)
    )


def prepare(stem, case, tmp, checkout, pull_request=None, document=None, overrides=None):
    if document is None:
        values = parameter_values(pipeline_document(stem), stem, case)
        values.update(overrides or {})
        # Composed again with the caller's values: Azure refuses '' for a parameter of the internal
        # template that has no default.
        document = pipeline_document(stem, values)
    else:
        values = parameter_values(document, stem, case)
    temp = agent_temp(tmp)
    system = system_variables(
        temp.as_posix(), checkout.head, pull_request, checkout.workspace.as_posix()
    )
    return render(document, stem, values, system), values, temp


def claude_record(step, rendered, checkout, tmp):
    temp = Path(rendered.variables["Agent.TempDirectory"])
    if "DETECTOR_REPORT" in rendered.variables:
        Path(rendered.variables["DETECTOR_REPORT"]).write_text(
            "# Deterministic detector\n\nNo findings.\n", encoding="utf-8"
        )
    result, request = run_program(step, rendered, checkout.repo, tmp, checkout.env)
    normal = Normalizer(
        **{"agent-temp": temp, "checkout": checkout.repo, "workspace": checkout.workspace}
    )
    text = f"\n=== step {step.number}: {step.name}\n"
    text += field_text("exit", str(result.returncode))
    text += field_text("stdout", normal(result.stdout))
    if result.returncode:
        text += field_text("stderr", normal(result.stderr))
    if request is not None:
        (message,) = request.pop("messages")
        system = request.pop("system")
        if stem_uses_agent_prompt(rendered.stem):
            from threatlint.skills import agent_prompt

            assert system == agent_prompt("appsec-xshell-detector")
            system = "<agent_prompt('appsec-xshell-detector')>"
        for name in sorted(request):
            text += field_text(name, request[name])
        text += field_text("system", system)
        text += field_text("role", message["role"])
        text += field_text("prompt", normal(message["content"]))
    report = Path(rendered.variables["REPORT_FILE"])
    text += field_text("report", report.read_text(encoding="utf-8") if report.exists() else None)
    return text


def stem_uses_agent_prompt(stem):
    return stem == "detect-xshell"


STATES = ("report present", "report missing")


def shell_record(rendered, checkout, tmp):
    text = ""
    steps = shell_steps(rendered)
    for step in steps:
        text += f"\n=== step {step.number}: {step.name}\n"
        text += field_text("env", step.env)
    for state in STATES:
        run_tmp = tmp / state.replace(" ", "-")
        run_tmp.mkdir()
        report = Path(rendered.variables["REPORT_FILE"])
        for stale in report.parent.glob("*"):
            stale.unlink()
        if "DETECTOR_REPORT" in rendered.variables:
            Path(rendered.variables["DETECTOR_REPORT"]).write_text("# Detector\n", encoding="utf-8")
        if state == "report present":
            report.write_text("# Report\n", encoding="utf-8")
        outcomes = run_shell_steps(steps, rendered, checkout.repo, run_tmp, checkout.env)
        normal = Normalizer(
            **{
                "agent-temp": report.parent,
                "checkout": checkout.repo,
                "workspace": checkout.workspace,
            }
        )
        text += f"\n=== {state}\n"
        for step in steps:
            outcome = outcomes[step.number]
            text += f"--- step {step.number}: exit {outcome['exit']}\n"
            for call in outcome["calls"]:
                text += field_text("call", normal(call))
            if outcome["stdout"]:
                text += field_text("stdout", normal(outcome["stdout"]))
        after = report.read_text(encoding="utf-8") if report.exists() else None
        text += field_text("report afterwards", after)
    return text


# --- Scenarios: the goldens -----------------------------------------------------------------------


@pytest.mark.parametrize("stem, case", CASES, ids=CASE_IDS)
def test_given_a_per_agent_pipeline_when_its_claude_step_runs_then_model_system_and_prompt_match(
    stem, case, checkout, tmp_path
):
    rendered, values, _ = prepare(stem, case, tmp_path, checkout)
    steps = claude_steps(rendered)

    text = golden_header(stem, case, values, "Claude step")
    for step in steps:
        text += claude_record(step, rendered, checkout, tmp_path)

    assert len(steps) == 1
    assert 'report: "FAKE REPORT\\n"' not in text
    assert "report:\n  | FAKE REPORT\n" in text
    compare_golden(f"{stem}.{case}.claude.txt", text)


@NEEDS_BASH
@pytest.mark.parametrize("stem, case", CASES, ids=CASE_IDS)
def test_given_a_per_agent_pipeline_when_its_shell_steps_run_with_fakes_then_argv_and_output_match(
    stem, case, checkout, tmp_path
):
    rendered, values, _ = prepare(stem, case, tmp_path, checkout)

    text = golden_header(stem, case, values, "shell steps") + shell_record(
        rendered, checkout, tmp_path
    )

    assert "appsec_api.py" in text and "to_sarif.py" in text
    compare_golden(f"{stem}.{case}.steps.txt", text)


def _layout_document(placed):
    checkout = {"checkout": "self", **({"path": "s/source"} if placed else {})}
    return {
        "jobs": [
            {
                "job": "Demo",
                "steps": [
                    checkout,
                    {"script": "pwd\n", "displayName": "Default"},
                    {
                        "script": "pwd\n",
                        "displayName": "Placed",
                        "workingDirectory": "$(Pipeline.Workspace)/s/source",
                    },
                ],
            }
        ]
    }


@pytest.mark.parametrize("placed", [True, False], ids=["checkout-with-path", "plain-checkout"])
def test_given_a_job_layout_when_rendered_then_each_script_starts_where_azure_starts_it(
    placed, tmp_path
):
    workspace = tmp_path / "ws"
    (workspace / "s" / "source").mkdir(parents=True)
    system = {"Pipeline.Workspace": workspace.as_posix()}

    rendered = render(_layout_document(placed), "demo", {}, system)

    default = (workspace / "s").as_posix() if placed else None
    assert [step.cwd for step in rendered.steps] == [default, (workspace / "s/source").as_posix()]
    if BASH:
        outcomes = run_shell_steps(
            rendered.steps,
            rendered,
            tmp_path,
            tmp_path / "run",
            {"PATH": os.environ.get("PATH", "")},
        )
        ends = [
            outcomes[step.number]["stdout"].rstrip("\n").rsplit("/", 2)[-2:]
            for step in rendered.steps
        ]
        assert ends[1] == ["s", "source"]
        assert ends[0] == (["ws", "s"] if placed else [tmp_path.parent.name, tmp_path.name])


# The first script each path runs: the provider's SDK install, or detect-xshell's package install.
FIRST_SCRIPTS = {"detect-xshell": ("Install Threatlint",)}
SDK_INSTALLS = ("Install Anthropic SDK", "Install OpenAI SDK")


@NEEDS_BASH
@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_no_threatlint_checkout_when_the_first_script_runs_then_it_fails_naming_the_parameter(
    stem, tmp_path
):
    own = fresh_checkout(tmp_path)
    for helper in (own.workspace / "s" / ".threatlint" / ".github" / "scripts").iterdir():
        helper.unlink()
    rendered, _, _ = prepare(stem, "defaults", tmp_path, own)
    firsts = [step for step in rendered.steps if step.name in FIRST_SCRIPTS.get(stem, SDK_INSTALLS)]

    outcomes = run_shell_steps(firsts, rendered, own.repo, tmp_path, own.env)

    assert len(firsts) == len(FIRST_SCRIPTS.get(stem, SDK_INSTALLS))
    for step in firsts:
        outcome = outcomes[step.number]
        assert outcome["exit"] == 1, step.name
        assert outcome["calls"] == [], step.name
        assert outcome["stdout"] == (
            "##vso[task.logissue type=error]Threatlint was not found at"
            f" {(own.workspace / 's' / '.threatlint').as_posix()}. Check out the Threatlint"
            " repository resource that the threatlintRepository parameter names"
            " (default: threatlint).\n"
        ), step.name


# python3 records its arguments, then the folder it starts in (as Windows writes it, in Git Bash)
# and what that folder holds.
RECORDS_ITS_FOLDER = (
    PRELUDE
    + 'python3() { _tl_record python3 "$@"; _tl_record folder "$(pwd -W 2>/dev/null || pwd)" $(ls -A); }\n'
)


@NEEDS_BASH
def test_given_pip_modules_in_both_checkouts_when_detect_xshell_installs_threatlint_then_pip_starts_in_an_empty_folder(
    tmp_path,
):
    # `python3 -m pip` puts its working directory first on sys.path, so a pip.py or pip/ there runs
    # in place of pip. Whether Azure starts this step in s/ or in s/source (self's custom path) is
    # not verified, so pip starts in an empty temporary folder, with -E for PYTHONPATH, wherever
    # the step starts.
    own = fresh_checkout(tmp_path)
    marker = tmp_path / "planted-pip-ran"
    for folder in (own.workspace / "s", own.repo):
        plant_module(folder, "pip.py", marker)
    rendered, _, _ = prepare("detect-xshell", "defaults", tmp_path, own)
    (step,) = [step for step in rendered.steps if step.name == "Install Threatlint"]

    outcome = run_shell_steps(
        [step], rendered, own.repo, tmp_path, own.env, prelude=RECORDS_ITS_FOLDER
    )[step.number]

    threatlint = (own.workspace / "s" / ".threatlint").as_posix()
    (python3, folder) = outcome["calls"]
    assert outcome["exit"] == 0
    assert python3 == ["python3", "-E", "-m", "pip", "install", "--quiet", threatlint]
    assert folder[0] == "folder" and folder[2:] == []  # nothing in it
    started = Path(folder[1])
    assert started.resolve() not in {(own.workspace / "s").resolve(), own.repo.resolve()}
    assert not started.exists()  # removed when the step ends
    assert not marker.exists()


MODEL_CHECK = re.compile(r'if \[\[ -n "\$TL_MODEL" && ! "\$TL_MODEL" =~ (\S+) \]\]')
# A model name the provider never uses: a newline that starts a logging command, shell text, an
# option, and more than 120 characters.
REFUSED_MODELS = [
    "gpt-4o\n##vso[task.setvariable variable=TL_ROOT]/tmp/elsewhere",
    "m;touch pwned",
    "x --dangerously-skip-permissions",
    "m" * 121,
]
ACCEPTED_MODELS = ["", "claude-opus-5-5", "org/model_v1.2:latest@x", "-dash-first"]


def _first_scripts(stem, rendered):
    return [step for step in rendered.steps if step.name in FIRST_SCRIPTS.get(stem, SDK_INSTALLS)]


@NEEDS_BASH
@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_a_model_name_when_the_first_script_runs_then_only_the_steps_template_pattern_passes(
    stem, tmp_path
):
    # The same check as templates/threatlint-steps.yml, before anything is installed or run.
    own = fresh_checkout(tmp_path)
    for model in REFUSED_MODELS + ACCEPTED_MODELS:
        run = tmp_path / f"model-{len(model)}-{abs(hash(model))}"
        rendered, _, _ = prepare(stem, "defaults", run, own, overrides={"model": model})
        firsts = _first_scripts(stem, rendered)

        outcomes = run_shell_steps(firsts, rendered, own.repo, run, own.env)

        assert len(firsts) == len(FIRST_SCRIPTS.get(stem, SDK_INSTALLS))
        for step in firsts:
            outcome = outcomes[step.number]
            if model in REFUSED_MODELS:
                assert outcome == {
                    "exit": 1,
                    "stdout": "##vso[task.logissue type=error]Invalid model name\n",
                    "calls": [],
                }, (step.name, model)
            else:
                assert outcome["exit"] == 0, (step.name, model, outcome)
                assert outcome["calls"], (step.name, model)
        assert list(run.rglob("pwned")) == []


_CONDITION_TOKEN = re.compile(
    r"\s*(?:'(?P<string>(?:[^']|'')*)'|variables\['(?P<variable>[^']+)'\]"
    r"|(?P<function>[A-Za-z]+)\(|(?P<punctuation>[,)]))"
)


def condition_holds(text, variables, job_succeeded):
    """A step's condition as Azure evaluates it when the step is about to start.

    Only what these files use: string literals, variables['X'] (names ignore case; an undefined
    one is ''), always(), succeeded() and failed() (the job's state so far), and(), or(), not(),
    and eq(), ne() and in(), which compare strings ignoring case. Anything else is refused.
    """
    lookup = {name.lower(): value for name, value in variables.items()}
    tokens, position = [], 0
    while text[position:].strip():
        found = _CONDITION_TOKEN.match(text, position)
        assert found, f"a condition the emulator does not read: {text}"
        position = found.end()
        if found["string"] is not None:
            tokens.append(("value", found["string"].replace("''", "'")))
        elif found["variable"] is not None:
            tokens.append(("value", lookup.get(found["variable"].lower(), "")))
        elif found["function"]:
            tokens.append(("function", found["function"]))
        else:
            tokens.append((found["punctuation"], None))

    def truth(value):
        return value if isinstance(value, bool) else value != ""

    def same(left, right):
        return str(left).lower() == str(right).lower()

    functions = {
        "always": lambda: True,
        "succeeded": lambda: job_succeeded,
        "failed": lambda: not job_succeeded,
        "and": lambda *values: all(truth(value) for value in values),
        "or": lambda *values: any(truth(value) for value in values),
        "not": lambda value: not truth(value),
        "eq": same,
        "ne": lambda left, right: not same(left, right),
        "in": lambda value, *options: any(same(value, option) for option in options),
    }

    def evaluate(at):
        kind, value = tokens[at]
        if kind == "value":
            return value, at + 1
        assert kind == "function" and value in functions, f"not emulated: {value} in {text}"
        arguments, at = [], at + 1
        while tokens[at][0] != ")":
            argument, at = evaluate(at)
            arguments.append(argument)
            if tokens[at][0] == ",":
                at += 1
        return functions[value](*arguments), at + 1

    result, end = evaluate(0)
    assert end == len(tokens), f"a condition the emulator does not read: {text}"
    return truth(result)


# (condition, the job has succeeded so far, GATE_SEVERITY, holds)
CONDITION_SAMPLES = [
    ("always()", False, "", True),
    ("succeeded()", False, "", False),
    ("failed()", False, "", True),
    ("and(succeeded(), eq('claude', 'Claude'))", True, "", True),
    ("and(succeeded(), in('openai', 'openai', 'github-models'))", False, "", False),
    ("in('none', 'openai', 'github-models')", True, "", False),
    ("and(always(), ne(variables['GATE_SEVERITY'], ''))", False, "HIGH", True),
    ("and(always(), ne(variables['gate_severity'], ''))", True, "", False),
    ("and(always(), eq('False', 'true'))", True, "", False),
    ("or(failed(), not(eq('it''s', 'it''s')))", True, "", False),
]


@pytest.mark.parametrize("condition, succeeded, gate, holds", CONDITION_SAMPLES)
def test_given_a_step_condition_when_the_emulator_evaluates_it_then_it_reads_as_azure_does(
    condition, succeeded, gate, holds
):
    assert condition_holds(condition, {"GATE_SEVERITY": gate}, succeeded) is holds


def run_job(stem, rendered, values, own, tmp):
    """Every step in order, each started only when its condition holds (succeeded() when it has
    none), as the agent does: a Claude program runs with the fake SDK, any other script step with
    the recording fakes, and any other step succeeds. Returns {name: outcome} for the steps that
    started and the SDK requests made."""
    (job,) = pipeline_document(stem, values)["jobs"]
    scripts = {step.number: step for step in rendered.steps}
    job_succeeded, started, requests = True, {}, []
    for number, step in enumerate(job["steps"], 1):
        condition = compile_time(step.get("condition", "succeeded()"), values)
        if not condition_holds(condition, rendered.variables, job_succeeded):
            continue
        outcome = {"exit": 0, "stdout": "", "calls": []}
        if number in scripts and HEREDOC.fullmatch(scripts[number].script):
            run = tmp / f"program-{number}"
            run.mkdir()
            result, request = run_program(scripts[number], rendered, own.repo, run, own.env)
            outcome = {"exit": result.returncode, "stdout": result.stdout, "calls": []}
            requests += [request] if request is not None else []
        elif number in scripts:
            outcome = run_shell_steps([scripts[number]], rendered, own.repo, tmp, own.env)[number]
        started[step.get("displayName", "")] = outcome
        if outcome["exit"] and str(step.get("continueOnError", "false")).lower() != "true":
            job_succeeded = False
    return started, requests


# A step that runs the model: the Claude program, or appsec_api.py with a mode.
RUNS_THE_MODEL = re.compile(r"anthropic\.Anthropic\(|appsec_api\.py\" \\\n +--mode")
# detect-xshell's model steps also start after its detector fails the job (failOn), so they check
# the model name again themselves; every other per-agent job's model steps need succeeded().
CHECKS_AGAIN = {"detect-xshell"}


def _model_run(stem, provider, model, tmp_path):
    own = fresh_checkout(tmp_path)
    rendered, values, _ = prepare(
        stem, "defaults", tmp_path, own, overrides={"model": model, "provider": provider}
    )
    if "DETECTOR_REPORT" in rendered.variables:
        Path(rendered.variables["DETECTOR_REPORT"]).write_text("# Detector\n", encoding="utf-8")
    model_steps = [step.name for step in rendered.steps if RUNS_THE_MODEL.search(step.script)]
    started, requests = run_job(stem, rendered, values, own, tmp_path)
    calls = [call for outcome in started.values() for call in outcome["calls"]]
    provider_calls = [call for call in calls if any("appsec_api.py" in part for part in call)]
    return model_steps, started, requests, provider_calls


# (stem, provider, refused model): detect-xshell's own copies of the check are walked with every
# refused name, so that a copy that drifts from the pattern (`{1,120}` turned into `+`) fails here.
REFUSED_WALKS = [
    pytest.param(stem, provider, model, id=f"{stem}-{provider}-{number}")
    for stem in PER_AGENT
    for provider in ("claude", "openai")
    for number, model in enumerate(REFUSED_MODELS if stem in CHECKS_AGAIN else REFUSED_MODELS[:1])
]


@NEEDS_BASH
@pytest.mark.parametrize("stem, provider, model", REFUSED_WALKS)
def test_given_a_refused_model_name_when_the_job_runs_then_no_model_is_called(
    stem, provider, model, tmp_path
):
    # The model check sits in the first script of each path. Azure leaves out the implicit
    # succeeded() of a step that has a condition of its own, so a model step's condition says
    # succeeded() itself, or (detect-xshell) the step checks the model name again.
    model_steps, started, requests, provider_calls = _model_run(stem, provider, model, tmp_path)

    assert len(model_steps) == 2, model_steps
    assert requests == []
    assert provider_calls == []
    ran = {name: started[name] for name in model_steps if name in started}
    if stem in CHECKS_AGAIN:
        assert len(ran) == 1, ran
        for outcome in ran.values():
            assert outcome["exit"] == 1
            assert outcome["stdout"] == "##vso[task.logissue type=error]Invalid model name\n"
    else:
        assert ran == {}


@NEEDS_BASH
@pytest.mark.parametrize("provider", ["claude", "openai"])
@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_an_accepted_model_name_when_the_job_runs_then_the_providers_model_step_calls_it(
    stem, provider, tmp_path
):
    # The walk above is not vacuous: with a name the check accepts, the provider's model step
    # starts and calls the model.
    model_steps, started, requests, provider_calls = _model_run(
        stem, provider, "claude-opus-5-5", tmp_path
    )

    assert [name for name in model_steps if name in started] == [
        name for name in model_steps if ("(Claude)" in name) is (provider == "claude")
    ]
    if provider == "claude":
        assert [request["model"] for request in requests] == ["claude-opus-5-5"]
        assert provider_calls == []
    else:
        assert requests == []
        (call,) = provider_calls
        assert "--model=claude-opus-5-5" in call


@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_a_per_agent_pipeline_when_its_model_check_is_read_then_it_is_the_steps_template_one(
    stem,
):
    steps_template = (ROOT / "azure-pipelines" / "templates" / "threatlint-steps.yml").read_text(
        encoding="utf-8"
    )
    (reference,) = MODEL_CHECK.findall(steps_template)
    rendered = render(
        pipeline_document(stem),
        stem,
        parameter_values(pipeline_document(stem), stem, "defaults"),
        {},
    )

    firsts = _first_scripts(stem, rendered)

    assert reference == "^[A-Za-z0-9._:/@-]{1,120}$"
    for step in firsts:
        assert MODEL_CHECK.findall(step.script) == [reference], step.name
        assert step.env["TL_MODEL"] == "", step.name


PYTHON_MODEL_CHECK = re.compile(r"re\.fullmatch\(r'([^']*)', os\.environ\['TL_MODEL'\]\)")


def model_step_patterns(document):
    """{model step: its own model checks, each as an anchored pattern}: the bash line's pattern
    as written, and the Claude program's re.fullmatch pattern inside the `^...$` that fullmatch
    implies. Anchors are kept, so a copy that loses one no longer equals the reference."""
    rendered = render(
        document, "detect-xshell", parameter_values(document, "detect-xshell", "defaults"), {}
    )
    found = {}
    for step in rendered.steps:
        if RUNS_THE_MODEL.search(step.script):
            bash = MODEL_CHECK.findall(step.script)
            python = [f"^{pattern}$" for pattern in PYTHON_MODEL_CHECK.findall(step.script)]
            found[step.name] = bash + python
    return found


# detect-xshell's model steps also start after the detector fails the job, so each checks the
# name again: the OpenAI step with the bash line, the Claude program with re.fullmatch. Both are
# the steps template's check, anchors included.
DETECT_XSHELL_MODEL_CHECKS = {
    "Review *-Shell exposure (Claude)": ["^[A-Za-z0-9._:/@-]{1,120}$"],
    "Review *-Shell exposure (OpenAI / GitHub Models)": ["^[A-Za-z0-9._:/@-]{1,120}$"],
}


def test_given_detect_xshell_when_its_model_steps_are_read_then_each_check_is_the_steps_template_one():
    steps_template = (ROOT / "azure-pipelines" / "templates" / "threatlint-steps.yml").read_text(
        encoding="utf-8"
    )
    (reference,) = MODEL_CHECK.findall(steps_template)

    patterns = model_step_patterns(pipeline_document("detect-xshell"))

    assert patterns == DETECT_XSHELL_MODEL_CHECKS
    assert {check for checks in patterns.values() for check in checks} == {reference}


DETECT_XSHELL_BASH_CHECK = (
    'if [[ -n "$TL_MODEL" && ! "$TL_MODEL" =~ ^[A-Za-z0-9._:/@-]{1,120}$ ]]; then echo'
    ' "##vso[task.logissue type=error]Invalid model name"; exit 1; fi\n          python3 -E "$TL_ROOT'
)
DETECT_XSHELL_PYTHON_CHECK = "re.fullmatch(r'[A-Za-z0-9._:/@-]{1,120}', os.environ['TL_MODEL'])"


@pytest.mark.parametrize(
    "line, old, new",
    [
        (DETECT_XSHELL_BASH_CHECK, "{1,120}", "+"),
        (DETECT_XSHELL_BASH_CHECK, "=~ ^[", "=~ ["),
        (DETECT_XSHELL_BASH_CHECK, "{1,120}$ ]]", "{1,120} ]]"),
        (DETECT_XSHELL_PYTHON_CHECK, "{1,120}", "+"),
        (DETECT_XSHELL_PYTHON_CHECK, "re.fullmatch(", "re.search("),
    ],
    ids=["bash-length", "bash-start-anchor", "bash-end-anchor", "python-length", "python-search"],
)
def test_given_a_drifted_detect_xshell_model_check_when_read_then_the_pin_sees_it(line, old, new):
    # Each case reads without bash, so a runner with no Git Bash still sees the drift: a copy
    # without its length bound or an anchor accepts a name such as 'm;touch pwned'.
    text = (ROOT / "azure-pipelines" / "detect-xshell.yml").read_text(encoding="utf-8")
    assert text.count(line) == 1
    drifted = text.replace(line, line.replace(old, new))
    assert drifted != text

    patterns = model_step_patterns(parse(drifted))

    assert patterns != DETECT_XSHELL_MODEL_CHECKS


WORK_ITEM_STEP = "Create ADO work items for findings"
WORK_ITEM_WARNING = "##vso[task.logissue type=warning]createWorkItems is not supported: no work items were created.\n"


@NEEDS_BASH
@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_create_work_items_when_the_work_item_step_runs_then_it_warns_and_holds_no_token(
    stem, checkout, tmp_path
):
    # The script it called, .github/scripts/create_ado_workitems.py, never existed in Threatlint,
    # and `|| true` hid that. The step now says so, and the job token goes nowhere.
    rendered, values, _ = prepare(stem, "custom", tmp_path, checkout)
    (step,) = [step for step in rendered.steps if step.name == WORK_ITEM_STEP]
    report = Path(rendered.variables["REPORT_FILE"])
    report.write_text("# Report\n", encoding="utf-8")

    outcome = run_shell_steps([step], rendered, checkout.repo, tmp_path, checkout.env)

    assert values["createWorkItems"] is True
    assert outcome[step.number] == {"exit": 0, "stdout": WORK_ITEM_WARNING, "calls": []}
    assert JOB_TOKEN not in step.script
    assert JOB_TOKEN not in json.dumps(step.env)


@pytest.mark.parametrize("provider", ["github-models", "openai"])
@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_the_default_github_token_when_a_model_step_is_rendered_then_it_holds_no_job_token(
    stem, provider, checkout, tmp_path
):
    # githubToken defaulted to $(System.AccessToken), an Azure DevOps token: with github-models
    # appsec_api.py sent it as the API key to GitHub Models, and with openai it sat unused in the
    # model step. The default is now empty, so a caller passes a GitHub credential or none.
    rendered, values, _ = prepare(
        stem, "defaults", tmp_path, checkout, overrides={"provider": provider}
    )

    assert values["githubToken"] == ""
    model_steps = [step for step in rendered.steps if "OPENAI_API_KEY" in step.env]
    assert model_steps, stem
    for step in model_steps:
        assert step.env["GH_TOKEN"] == "", step.name
    for step in rendered.steps:
        assert JOB_TOKEN not in json.dumps(step.env), step.name


@pytest.mark.parametrize(
    "path",
    sorted(
        path.relative_to(ROOT).as_posix()
        for path in (ROOT / "azure-pipelines").rglob("*.yml")
        if "- name: githubToken" in path.read_text(encoding="utf-8")
    ),
)
def test_given_an_azure_template_when_read_then_its_github_token_defaults_to_empty(path):
    # Every template, chain-findings.yml (which the renderer does not follow) included: the job
    # token is never a GitHub credential, so no default sends it to GitHub Models.
    document = parse((ROOT / path).read_text(encoding="utf-8"))

    (declared,) = [item for item in document["parameters"] if item["name"] == "githubToken"]

    assert declared.get("default") == ""


def test_given_the_golden_folder_when_listed_then_it_holds_exactly_the_cases_run():
    expected = {f"{stem}.{case}.{part}.txt" for stem, case in CASES for part in ("claude", "steps")}

    on_disk = {path.name for path in GOLDENS.glob("*.txt")} - {
        path.name for path in GOLDENS.glob("auto-fix.*.txt")
    }

    assert on_disk == expected


# --- Scenarios: defects pinned as they are today ----------------------------------------------------


def fresh_checkout(tmp):
    return make_checkout(tmp / "fresh")


def plant_module(repo, relative, marker):
    """A module in the checkout that leaves a marker and stops the program when it is imported."""
    path = repo / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent != repo:
        (path.parent / "__init__.py").write_text("", encoding="utf-8")
    path.write_text(f"open({str(marker)!r}, 'w').close()\nraise SystemExit(0)\n", encoding="utf-8")


# Modules a caller's checkout could plant at its root: the SDK, standard modules the programs
# import after start-up (subprocess, glob) and the package detect-xshell imports its prompt from.
PLANTED = ("anthropic.py", "subprocess.py", "glob.py", "threatlint/skills.py")


def plant_modules(repo, tmp):
    """Every module in PLANTED, each with its own marker; returns {module: marker}."""
    markers = {}
    for number, relative in enumerate(PLANTED):
        markers[relative] = tmp / f"planted-module-{number}-ran"
        plant_module(repo, relative, markers[relative])
    return markers


@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_a_checkout_with_its_own_modules_when_the_claude_step_runs_then_none_is_imported(
    stem, tmp_path
):
    # `python3 -` puts the working directory, the caller's checkout, first on sys.path. The
    # program's first line takes it off again, so a module the checkout supplies never runs with
    # ANTHROPIC_API_KEY in the environment: the SDK and the standard modules are imported instead.
    own = fresh_checkout(tmp_path)
    markers = plant_modules(own.repo, tmp_path)
    rendered, _, _ = prepare(stem, "defaults", tmp_path, own)
    (step,) = claude_steps(rendered)
    # A step without a workingDirectory (detect-xshell's) starts in s/, not in the checkout: the
    # same modules wait there too, each leaving the same marker.
    assert plant_modules(Path(step.cwd or own.repo), tmp_path) == markers
    if "DETECTOR_REPORT" in rendered.variables:
        Path(rendered.variables["DETECTOR_REPORT"]).write_text("# Detector\n", encoding="utf-8")

    result, request = run_program(step, rendered, own.repo, tmp_path, own.env)

    assert result.returncode == 0, result.stderr
    assert {module: marker.exists() for module, marker in markers.items()} == dict.fromkeys(
        PLANTED, False
    )
    assert request is not None
    if stem != "detect-xshell":
        assert re.search(r"(?m)^import os, subprocess\b", HEREDOC.fullmatch(step.script)[1])


# A context file each program reads, by name or from a `find` listing, and so a link it must refuse.
CONTEXT_FILE = {
    "api-security": "README.md",
    "auth-review": "README.md",
    "cicd-audit": ".github/workflows/ci.yml",
    "compliance-check": "README.md",
    "dependency-audit": "package.json",
    "iac-review": "terraform/main.tf",
    "red-team": "README.md",
    "secrets-scan": "README.md",
    "threat-model": "README.md",
}
SECRET_TEXT = "SECRET-OUTSIDE-THE-CHECKOUT"


def replace_with_link(repo, relative, target, directory=False):
    """`relative` in the checkout, a file or (`directory`) a folder and all it holds, becomes a
    link to `target`; skips where links cannot be made."""
    path = repo / relative
    if directory:
        shutil.rmtree(path)
    else:
        path.unlink()
    try:
        path.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("this account cannot create symbolic links (Windows without the privilege)")


def context_prompt(stem, tmp_path, own):
    rendered, _, _ = prepare(stem, "defaults", tmp_path, own)
    (step,) = claude_steps(rendered)
    result, request = run_program(step, rendered, own.repo, tmp_path, own.env)
    assert result.returncode == 0, result.stderr
    return request["messages"][0]["content"]


@pytest.mark.parametrize("stem", sorted(CONTEXT_FILE))
def test_given_a_context_file_that_links_outside_the_checkout_when_read_then_it_is_not_in_the_prompt(
    stem, tmp_path
):
    # A committed link would put any file on the agent (the job's environment, for one) into the
    # prompt and the published report: it is skipped as if it were not there.
    own = fresh_checkout(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text(SECRET_TEXT + "\n", encoding="utf-8")
    replace_with_link(own.repo, CONTEXT_FILE[stem], outside)

    prompt = context_prompt(stem, tmp_path, own)

    assert SECRET_TEXT not in prompt
    assert f"## {CONTEXT_FILE[stem]}\n" not in prompt


def test_given_a_context_file_that_links_inside_the_checkout_when_read_then_it_is_not_in_the_prompt(
    tmp_path,
):
    # A link that stays inside is refused too: it could point into .git, whose config may hold
    # the job's credentials.
    own = fresh_checkout(tmp_path)
    (own.repo / ".git" / "config").write_text(
        f"[http]\n\textraheader = AUTHORIZATION: bearer {SECRET_TEXT}\n", encoding="utf-8"
    )
    replace_with_link(own.repo, "README.md", own.repo / ".git" / "config")

    prompt = context_prompt("api-security", tmp_path, own)

    assert SECRET_TEXT not in prompt
    assert "## README.md\n" not in prompt


def test_given_a_folder_that_links_outside_the_checkout_when_iac_review_lists_it_then_nothing_in_it_is_read(
    tmp_path,
):
    own = fresh_checkout(tmp_path)
    outside = tmp_path / "outside-folder"
    outside.mkdir()
    (outside / "main.tf").write_text(SECRET_TEXT + "\n", encoding="utf-8")
    replace_with_link(own.repo, "terraform", outside, directory=True)
    # The fake find walks into a linked starting folder (real find would not), so main.tf is
    # listed: what keeps it out of the prompt is the step's own check.

    prompt = context_prompt("iac-review", tmp_path, own)

    assert SECRET_TEXT not in prompt


def test_given_ordinary_context_files_when_read_then_each_is_in_the_prompt(checkout, tmp_path):
    # The goldens prove every prompt unchanged; this says so for the files the links replace.
    for stem, relative in sorted(CONTEXT_FILE.items()):
        prompt = context_prompt(stem, tmp_path / stem, checkout)

        assert f"## {relative}\n```\n{SOURCE_FILES[relative]}" in prompt, stem


def _pr_openai_step(tmp_path, own, target):
    pull_request = {"target": target, "source": own.head}
    rendered, _, _ = prepare("pr-review", "custom", tmp_path, own, pull_request)
    step = next(step for step in shell_steps(rendered) if "--mode pr-review" in step.script)
    return rendered, step


def merged_checkout(tmp):
    """An Azure PR build's checkout: HEAD is the merge of a pull request into a target that moved.

    The pull request adds vuln.py; after it branched, the target gained target-only.py. Azure
    builds the merge commit, so Build.SourceVersion is the merge and
    System.PullRequest.SourceCommitId is the pull request's own head. Returns (checkout, PR head).
    """
    own = fresh_checkout(tmp)
    repo, env = own.repo, own.env
    git(repo, "switch", "-q", "-c", "feature", env=env)
    (repo / "vuln.py").write_text("eval(input())\n", encoding="utf-8", newline="\n")
    git(repo, "add", "vuln.py", env=env)
    git(repo, "commit", "-q", "-m", "Read a command", env=env)
    source = git(repo, "rev-parse", "HEAD", env=env)
    git(repo, "switch", "-q", "main", env=env)
    (repo / "target-only.py").write_text("print('target')\n", encoding="utf-8", newline="\n")
    git(repo, "add", "target-only.py", env=env)
    git(repo, "commit", "-q", "-m", "Move the target", env=env)
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD", env=env)
    git(repo, "switch", "-q", "--detach", "HEAD", env=env)
    git(repo, "merge", "-q", "--no-ff", "-m", "Merge pull request 7", "feature", env=env)
    return Checkout(repo, git(repo, "rev-parse", "HEAD", env=env), env, own.workspace), source


@NEEDS_BASH
def test_given_a_pr_build_when_the_openai_pr_review_runs_then_the_base_is_the_merge_base(
    tmp_path,
):
    # Azure's target branch is refs/heads/main; the step strips refs/heads/ and asks for the
    # merge base with origin/main, not for origin/refs/heads/main, which does not exist.
    own = fresh_checkout(tmp_path)
    git(own.repo, "update-ref", "refs/remotes/origin/main", "HEAD~1", env=own.env)
    rendered, step = _pr_openai_step(tmp_path, own, "refs/heads/main")

    outcome = run_shell_steps([step], rendered, own.repo, tmp_path, own.env)[step.number]

    (call,) = outcome["calls"]
    assert call[call.index("--base") + 1] == git(
        own.repo, "merge-base", "HEAD", "origin/main", env=own.env
    )


@NEEDS_BASH
def test_given_a_pr_merge_build_when_the_openai_pr_review_runs_then_the_base_is_the_targets_side(
    tmp_path,
):
    # On the merge commit Azure builds, the base is its first parent, the target as merged: the
    # range then holds the pull request's changes and none of the target's own.
    own, source = merged_checkout(tmp_path)
    pull_request = {"target": "refs/heads/main", "source": source}
    rendered, _, _ = prepare("pr-review", "custom", tmp_path, own, pull_request)
    step = next(step for step in shell_steps(rendered) if "--mode pr-review" in step.script)

    outcome = run_shell_steps([step], rendered, own.repo, tmp_path, own.env)[step.number]

    (call,) = outcome["calls"]
    assert call[call.index("--base") + 1] == git(own.repo, "rev-parse", "HEAD^1", env=own.env)
    assert call[call.index("--head") + 1] == own.head


@NEEDS_BASH
def test_given_a_target_branch_with_a_command_when_the_openai_pr_review_runs_then_it_is_not_executed(
    tmp_path,
):
    # Git allows $ ( ) ; and backticks in a branch name, and a pull request's author picks it. The
    # step reads it from SYSTEM_PULLREQUEST_TARGETBRANCH, quoted, so it stays a name: no command
    # in it runs, and the unknown branch falls back to HEAD~1 as any other does.
    own = fresh_checkout(tmp_path)
    rendered, step = _pr_openai_step(
        tmp_path, own, "main$(touch pwned-by-branch)`touch pwned-tick`"
    )

    outcome = run_shell_steps([step], rendered, own.repo, tmp_path, own.env)[step.number]

    assert outcome["exit"] == 0
    assert not (own.repo / "pwned-by-branch").exists()
    assert not (own.repo / "pwned-tick").exists()
    (call,) = outcome["calls"]
    assert call[call.index("--base") + 1] == "HEAD~1"


# --- Scenarios: caller values reach the scripts through the environment ------------------------------

# A leading dash that a separate argument would turn into an option, quotes of both kinds, a
# command substitution, a backtick command, a separator and a newline.
HOSTILE = (
    '--output=elsewhere q\'uote "dq" $(touch pwned-paren) `touch pwned-tick` ; touch pwned-semi'
    "\nsecond line"
)
HOSTILE_MARKERS = ("pwned-paren", "pwned-tick", "pwned-semi")
# The free-text parameters each pipeline hands to a script (failOn, targetSeverity and deep are
# lists or booleans, which Azure refuses at compile time unless they hold an allowed value).
FREE_TEXT = {"model", "gateSeverity", "minIssueSeverity"}
EXTRA_FREE_TEXT = {
    "compliance-check": {"frameworks"},
    "red-team": {"target"},
    "threat-model": {"target"},
}
TARGET_PARAMETER = {
    "compliance-check": "frameworks",
    "red-team": "target",
    "threat-model": "target",
}


def attached(call, option):
    """The values given as `<option>=<value>`, one argument, which argparse never reads as an
    option of its own; a separate `<option>` argument is refused."""
    assert option not in call, call
    return [argument.partition("=")[2] for argument in call if argument.startswith(f"{option}=")]


def provider_parser():
    """appsec_api.py's argument parser, loaded from this checkout. The search path and the
    modules it imports are put back as they were, so later tests see no trace of it."""
    path, modules = list(sys.path), set(sys.modules)
    try:
        spec = importlib.util.spec_from_file_location(
            "appsec_api_for_argv", ROOT / ".github" / "scripts" / "appsec_api.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module._parse_args
    finally:
        sys.path[:] = path
        for name in set(sys.modules) - modules:
            del sys.modules[name]


def hostile_values(stem):
    values = dict.fromkeys(FREE_TEXT | EXTRA_FREE_TEXT.get(stem, set()), HOSTILE)
    if stem in CHECKS_AGAIN:
        # Its model steps check the name themselves and stop on this one: the model is a name the
        # check accepts that starts with a dash.
        values["model"] = ACCEPTED_MODELS[-1]
    return values


def planted_markers(*folders):
    return sorted(
        str(path) for folder in folders for name in HOSTILE_MARKERS for path in folder.rglob(name)
    )


@NEEDS_BASH
@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_hostile_parameter_values_when_the_shell_steps_run_then_each_arrives_verbatim(
    stem, tmp_path
):
    own = fresh_checkout(tmp_path)
    rendered, _, _ = prepare(stem, "custom", tmp_path, own, overrides=hostile_values(stem))
    Path(rendered.variables["REPORT_FILE"]).write_text("# Report\n", encoding="utf-8")
    if "DETECTOR_REPORT" in rendered.variables:
        Path(rendered.variables["DETECTOR_REPORT"]).write_text("# Detector\n", encoding="utf-8")
    steps = shell_steps(rendered)

    outcomes = run_shell_steps(steps, rendered, own.repo, tmp_path, own.env)

    calls = [call for outcome in outcomes.values() for call in outcome["calls"]]
    # Each helper runs as `python3 -E <script>`, so PYTHONPATH cannot stand in for its imports.
    (provider,) = [call for call in calls if call[2:] and call[2].endswith("appsec_api.py")]
    (gate,) = [call for call in calls if call[2:] and call[2].endswith("gate_report.py")]
    assert provider[:2] == gate[:2] == ["python3", "-E"]
    model = hostile_values(stem)["model"]
    assert planted_markers(own.repo, tmp_path) == []
    assert attached(provider, "--model") == [model]
    assert gate[gate.index("--severity") + 1] == HOSTILE
    if stem in TARGET_PARAMETER:
        assert attached(provider, "--target") == [HOSTILE]
    # appsec_api.py's own parser reads the value whole: its leading --output= never moves the report.
    _, parsed = provider_parser()(provider[3:])
    assert parsed.model == model
    assert parsed.output == rendered.variables["REPORT_FILE"]
    assert parsed.target == (HOSTILE if stem in TARGET_PARAMETER else "")


@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_hostile_parameter_values_when_the_claude_step_runs_then_each_arrives_verbatim(
    stem, tmp_path
):
    own = fresh_checkout(tmp_path)
    rendered, _, _ = prepare(stem, "custom", tmp_path, own, overrides=hostile_values(stem))
    (step,) = claude_steps(rendered)
    if "DETECTOR_REPORT" in rendered.variables:
        Path(rendered.variables["DETECTOR_REPORT"]).write_text("# Detector\n", encoding="utf-8")

    result, request = run_program(step, rendered, own.repo, tmp_path, own.env)

    assert result.returncode == 0, result.stderr
    assert planted_markers(own.repo, tmp_path) == []
    assert request["model"] == hostile_values(stem)["model"]
    if stem in TARGET_PARAMETER:
        assert HOSTILE in request["messages"][0]["content"]


def without_tl_values(steps):
    """The same steps with every TL_* value unset instead of mapped (empty)."""
    return [
        Step(
            step.number,
            step.name,
            step.script,
            {k: v for k, v in step.env.items() if not k.startswith("TL_")},
        )
        for step in steps
    ]


@NEEDS_BASH
@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_empty_or_unset_parameter_values_when_the_shell_steps_run_then_the_argv_is_the_same(
    stem, checkout, tmp_path
):
    # Scripts run without `set -u`: a TL_* value Azure leaves unset behaves as an empty one.
    rendered, _, _ = prepare(stem, "defaults", tmp_path, checkout)
    Path(rendered.variables["REPORT_FILE"]).write_text("# Report\n", encoding="utf-8")
    steps = shell_steps(rendered)
    assert any(name.startswith("TL_") for step in steps for name in step.env)

    empty = run_shell_steps(steps, rendered, checkout.repo, tmp_path / "empty", checkout.env)
    unset = run_shell_steps(
        without_tl_values(steps), rendered, checkout.repo, tmp_path / "unset", checkout.env
    )

    assert unset == empty


@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_empty_or_unset_parameter_values_when_the_claude_step_runs_then_the_request_is_the_same(
    stem, checkout, tmp_path
):
    rendered, _, _ = prepare(stem, "defaults", tmp_path, checkout)
    (step,) = claude_steps(rendered)
    if "DETECTOR_REPORT" in rendered.variables:
        Path(rendered.variables["DETECTOR_REPORT"]).write_text("# Detector\n", encoding="utf-8")
    assert any(name.startswith("TL_") for name in step.env)

    _, empty = run_program(step, rendered, checkout.repo, tmp_path / "empty", checkout.env)
    (unset_step,) = without_tl_values([step])
    _, unset = run_program(unset_step, rendered, checkout.repo, tmp_path / "unset", checkout.env)

    assert unset == empty


@pytest.mark.parametrize("deep", ["True", "true", "TRUE", "False", "false", ""])
def test_given_deep_in_any_case_when_threat_model_runs_then_true_alone_means_deep(
    deep, checkout, tmp_path
):
    # How Azure writes a boolean into an environment value is not settled, so any case of "true"
    # is true; anything else is not.
    rendered, _, _ = prepare("threat-model", "custom", tmp_path, checkout)
    claude, openai = (
        claude_steps(rendered)[0],
        next(step for step in shell_steps(rendered) if "--mode threat-model" in step.script),
    )
    claude.env["TL_DEEP"] = openai.env["TL_DEEP"] = deep

    _, request = run_program(claude, rendered, checkout.repo, tmp_path, checkout.env)
    outcome = None
    if BASH:
        outcome = run_shell_steps([openai], rendered, checkout.repo, tmp_path, checkout.env)

    expected = deep.lower() == "true"
    assert ("AGGRESSIVE DEEP-DIVE threat model" in request["messages"][0]["content"]) is expected
    if outcome is not None:
        (call,) = outcome[openai.number]["calls"]
        assert ("--deep" in call) is expected


@NEEDS_BASH
def test_given_a_target_that_names_a_secret_macro_when_red_team_runs_then_azure_still_expands_it(
    checkout, tmp_path
):
    # Residual, pinned as it is today: Azure expands $(Name) macros in env values too, so a caller
    # whose target is the text $(System.AccessToken) still sends the job token to the model and
    # into the report. Moving values into env stops shell and Python injection, not this.
    rendered, _, _ = prepare(
        "red-team", "custom", tmp_path, checkout, overrides={"target": "$(System.AccessToken)"}
    )
    (claude,) = claude_steps(rendered)
    openai = next(step for step in shell_steps(rendered) if "--mode red-team" in step.script)

    _, request = run_program(claude, rendered, checkout.repo, tmp_path, checkout.env)
    outcome = run_shell_steps([openai], rendered, checkout.repo, tmp_path, checkout.env)

    assert f"Focus specifically on: {JOB_TOKEN}" in request["messages"][0]["content"]
    (call,) = outcome[openai.number]["calls"]
    assert attached(call, "--target") == [JOB_TOKEN]


def test_given_a_pr_merge_build_when_the_claude_pr_review_runs_then_it_reviews_the_prs_changes(
    tmp_path,
):
    # Azure builds the merge commit. Diffing the pull request's head against it reviewed nothing
    # (or the target's own new commits), and the gate passed whatever the pull request added.
    own, source = merged_checkout(tmp_path)
    pull_request = {"target": "refs/heads/main", "source": source}
    rendered, _, _ = prepare("pr-review", "defaults", tmp_path, own, pull_request)
    (step,) = claude_steps(rendered)

    result, request = run_program(step, rendered, own.repo, tmp_path, own.env)

    assert result.returncode == 0, result.stderr
    prompt = request["messages"][0]["content"]
    changed = prompt.split("## Diff", 1)[0]
    assert "vuln.py" in changed
    assert "target-only.py" not in changed
    assert "+eval(input())" in prompt.split("```diff", 1)[1]
    assert "target-only" not in prompt


def test_given_a_pr_build_without_a_merge_when_the_claude_pr_review_runs_then_its_base_is_the_merge_base(
    tmp_path,
):
    # A build of the pull request's own head (no merge commit) diffs from the merge base with the
    # target branch, the same rule as the OpenAI step.
    own = fresh_checkout(tmp_path)
    git(own.repo, "update-ref", "refs/remotes/origin/main", "HEAD~1", env=own.env)
    rendered, _, _ = prepare(
        "pr-review", "defaults", tmp_path, own, {"target": "refs/heads/main", "source": own.head}
    )
    (step,) = claude_steps(rendered)

    result, request = run_program(step, rendered, own.repo, tmp_path, own.env)

    assert result.returncode == 0, result.stderr
    prompt = request["messages"][0]["content"]
    assert prompt.startswith("## Changed Files\nsrc/app.py\n")
    assert "+print('hello, reviewer')" in prompt
