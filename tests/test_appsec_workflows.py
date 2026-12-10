"""Feature: the model workflows keep the text they share identical, and their list closed.

Fourteen .github/workflows/appsec-*.yml files run a model review; appsec-auto-fix.yml runs none.
They hold copies of the same text with no shared source: the owner decided on 2026-12-04 not to
generate them in this phase (decision 1). The copies are the model line, the action pins, the
"Model review configuration" preflight job, the OpenAI setup steps, the SARIF steps and the gate
step. A change across them stays a find-and-replace, and these scenarios prove it complete: every
copy must equal the first one, apart from the differences recorded below, and a failure names the
fragment, the file and the first line that differs. The scenarios read the workflow text only (the
Tests job has no YAML parser), except the SARIF scenarios, which run the real convert step with Git
Bash or a POSIX bash against a fake converter.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, NamedTuple

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SHA40 = "0123456789abcdef0123456789abcdef01234567"

# A new appsec-*.yml file fails the classification scenario until it is listed here, so it cannot
# miss the shared-fragment, golden and run-body scenarios by accident.
MODEL_WORKFLOWS = (
    "appsec-api-security.yml",
    "appsec-attack-tree.yml",
    "appsec-auth-review.yml",
    "appsec-chain-findings.yml",
    "appsec-cicd-audit.yml",
    "appsec-compliance-check.yml",
    "appsec-dependency-audit.yml",
    "appsec-detect-xshell.yml",
    "appsec-iac-review.yml",
    "appsec-pr-review.yml",
    "appsec-red-team.yml",
    "appsec-scheduled.yml",
    "appsec-secrets-scan.yml",
    "appsec-threat-model.yml",
)
NOT_MODEL = {"appsec-auto-fix.yml": "applies a reviewed deterministic fix and rescans; no model"}
# The two dispatch-only reviews start no preflight job (tests/test_ci_github_workflows_appsec_
# invariants.py pins why).
WITHOUT_PREFLIGHT = ("appsec-attack-tree.yml", "appsec-threat-model.yml")
BASE_ACTION = (
    "appsec-chain-findings.yml",
    "appsec-cicd-audit.yml",
    "appsec-detect-xshell.yml",
    "appsec-iac-review.yml",
    "appsec-secrets-scan.yml",
)
FULL_ACTION = tuple(name for name in MODEL_WORKFLOWS if name not in BASE_ACTION)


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
    BASH is None, reason="needs bash (Git Bash on Windows) to run the workflow step's shell text"
)


def read(name):
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _indent(line):
    return len(line) - len(line.lstrip(" "))


# A fragment copy is a list of (line number, line). Section-header comments between steps and
# blank lines after a block are not part of it.


def _block(lines, first, column):
    """Line `first` and every line nested deeper than `column` after it, 1-based numbers."""
    found = [(first + 1, lines[first])]
    for number in range(first + 1, len(lines)):
        line = lines[number]
        if line.strip() and _indent(line) <= column:
            break
        found.append((number + 1, line))
    while found and (not found[-1][1].strip() or found[-1][1].lstrip().startswith("#")):
        found.pop()
    return found


def _job(lines, job):
    starts = [number for number, line in enumerate(lines) if line == f"  {job}:"]
    return [line for first in starts for line in _block(lines, first, 2)]


def _step(lines, name):
    """The step named exactly `name`; every such step when a file has more than one."""
    starts = [number for number, line in enumerate(lines) if line == f"      - name: {name}"]
    return [line for first in starts for line in _block(lines, first, 6)]


def _step_before(lines, name, before):
    """The step named `name` that comes right before the step named `before`, then that step."""
    later = _step(lines, before)
    if not later:
        return []
    starts = [
        number
        for number, line in enumerate(lines)
        if line == f"      - name: {name}" and number < later[0][0] - 1
    ]
    if not starts:
        return []
    previous = _block(lines, starts[-1], 6)
    between = lines[previous[-1][0] : later[0][0] - 1]
    adjacent = all(not line.strip() or line.lstrip().startswith("#") for line in between)
    return previous + later if adjacent else []


def _distinct(numbered):
    seen = {}
    for number, line in numbered:
        seen.setdefault(line.strip().removeprefix("- ").strip(), number)
    return [(number, line) for line, number in seen.items()]


def _uses(action):
    pattern = re.compile(rf"^\s*(?:- )?uses: {re.escape(action)}@")
    return lambda name, lines: _distinct(
        [(number + 1, line) for number, line in enumerate(lines) if pattern.match(line)]
    )


def _sarif_steps(name, lines):
    """The convert and upload steps, with the file's own SARIF path and tool name as tokens.

    The path is the converter's --output; the upload must name the same file, or its line keeps
    the raw path and differs. tests/test_ci_github_workflows_appsec_invariants.py pins the tools.
    """
    found = _step(lines, "Convert report to SARIF") + _step(
        lines, "Upload SARIF to GitHub Code Scanning"
    )
    text = "\n".join(line for _, line in found)
    output = re.search(r"--output (\S+)", text)
    tool = re.search(r'--tool "([^"]+)"', text)
    if not (output and tool):
        return found
    return [
        (number, line.replace(output[1], "<sarif>").replace(f'"{tool[1]}"', '"<tool>"'))
        for number, line in found
    ]


class Fragment(NamedTuple):
    name: str
    holders: tuple[str, ...]
    copy: Callable[[str, list[str]], list[tuple[int, str]]]


ACTIONS = {
    "actions/checkout": MODEL_WORKFLOWS,
    "actions/setup-python": MODEL_WORKFLOWS,
    "actions/upload-artifact": MODEL_WORKFLOWS,
    "github/codeql-action/upload-sarif": MODEL_WORKFLOWS,
    "anthropics/claude-code-action": FULL_ACTION,
    "anthropics/claude-code-action/base-action": BASE_ACTION,
}

FRAGMENTS = (
    Fragment(
        "model line",
        MODEL_WORKFLOWS,
        lambda name, lines: [
            (number + 1, line) for number, line in enumerate(lines) if "--model " in line
        ],
    ),
    *(Fragment(f"{action} pin", holders, _uses(action)) for action, holders in ACTIONS.items()),
    Fragment(
        "Model review configuration job",
        tuple(name for name in MODEL_WORKFLOWS if name not in WITHOUT_PREFLIGHT),
        lambda name, lines: _job(lines, "configuration"),
    ),
    Fragment(
        "OpenAI setup pair",
        tuple(name for name in MODEL_WORKFLOWS if name != "appsec-detect-xshell.yml"),
        lambda name, lines: _step_before(lines, "Set up Python", "Install openai SDK"),
    ),
    Fragment(
        "OpenAI SDK install step",
        MODEL_WORKFLOWS,
        lambda name, lines: _step(lines, "Install openai SDK"),
    ),
    Fragment("SARIF steps", MODEL_WORKFLOWS, _sarif_steps),
    Fragment(
        "gate step",
        MODEL_WORKFLOWS,
        lambda name, lines: _step(lines, "Gate on severity threshold"),
    ),
)

# (fragment, file) -> (line as the first copy has it, line as this file has it), each a deliberate
# difference. A recorded line that is no longer in the file fails, so the table cannot go stale.
_OPENAI = "        if: env.PROVIDER == 'openai' || env.PROVIDER == 'github-models'"
RECORDED = {
    # PR review skips drafts before the preflight, instead of admitting non-PR events.
    ("Model review configuration job", "appsec-pr-review.yml"): (
        (
            "      github.event_name != 'pull_request' ||",
            "      github.event.pull_request.draft == false &&",
        ),
    ),
    # Chain findings offers only the openai provider, and only when it collected prior findings.
    ("OpenAI setup pair", "appsec-chain-findings.yml"): (
        (_OPENAI, "        if: env.PROVIDER == 'openai' && steps.collect.outputs.count != '0'"),
    ),
    ("OpenAI SDK install step", "appsec-chain-findings.yml"): (
        (_OPENAI, "        if: env.PROVIDER == 'openai' && steps.collect.outputs.count != '0'"),
    ),
    # PR review records alerts against the pull request head it reviewed.
    ("SARIF steps", "appsec-pr-review.yml"): (
        (
            '              --commit-sha "${{ github.sha }}"',
            '              --commit-sha "${{ github.event.pull_request.head.sha }}"',
        ),
    ),
}


def _recorded(fragment, name, numbered):
    """The copy with its recorded differences put back to the first copy's lines."""
    problems = []
    for expected, found in RECORDED.get((fragment, name), ()):
        if not any(line == found for _, line in numbered):
            problems.append(
                f"{fragment}: {name} no longer has the recorded line {found.strip()!r}: "
                "delete the recorded difference"
            )
        numbered = [(number, expected if line == found else line) for number, line in numbered]
    return numbered, problems


def fragment_problems(fragment, texts=None):
    """Each copy that differs from the first, named with the file and its first differing line."""
    texts = texts or {}
    copies = {}
    problems = []
    for name in MODEL_WORKFLOWS:
        lines = (texts.get(name) or read(name)).splitlines()
        numbered = fragment.copy(name, lines)
        if name not in fragment.holders:
            if numbered:
                where = f"{name}:{numbered[0][0]}"
                problems.append(
                    f"{fragment.name}: {where} has a copy but is not listed as a holder"
                )
            continue
        if not numbered:
            problems.append(f"{fragment.name}: {name} has no copy")
            continue
        numbered, stale = _recorded(fragment.name, name, numbered)
        problems += stale
        copies[name] = numbered
    if not copies:
        return problems
    first_name, first = next(iter(copies.items()))
    for name, numbered in copies.items():
        for index in range(max(len(first), len(numbered))):
            expected = first[index] if index < len(first) else None
            found = numbered[index] if index < len(numbered) else None
            if expected and found and expected[1] == found[1]:
                continue
            at = f"{name}:{found[0]}" if found else f"{name} (after line {numbered[-1][0]})"
            reference = f"{first_name}:{expected[0]}" if expected else f"the end of {first_name}"
            problems.append(
                f"{fragment.name}: {at} differs from {reference}\n"
                f"  expected: {expected[1] if expected else '(nothing)'!r}\n"
                f"  found:    {found[1] if found else '(nothing)'!r}"
            )
            break
    return problems


def test_given_the_appsec_workflow_files_when_listed_then_each_is_classified():
    on_disk = sorted(path.name for path in WORKFLOWS.glob("appsec-*.yml"))

    assert on_disk == sorted([*MODEL_WORKFLOWS, *NOT_MODEL]), (
        "Classify every appsec-*.yml file in MODEL_WORKFLOWS or NOT_MODEL, then update every "
        "table in this file that lists the model workflows."
    )


@pytest.mark.parametrize("fragment", FRAGMENTS, ids=[fragment.name for fragment in FRAGMENTS])
def test_given_a_shared_fragment_when_its_copies_are_compared_then_they_are_identical(fragment):
    problems = fragment_problems(fragment)

    assert problems == [], (
        "These copies have no shared source on purpose (owner decision 1, 2026-12-04): change "
        "every copy the same way in the same commit, or record a deliberate difference.\n"
        + "\n".join(problems)
    )


def test_given_the_workflows_when_actions_are_listed_then_each_is_a_pinned_fragment():
    used = set()
    for name in MODEL_WORKFLOWS:
        used.update(re.findall(r"(?m)^\s*(?:- )?uses: ([^@\s]+)@", read(name)))

    assert used == set(ACTIONS)


def test_given_the_recorded_differences_when_read_then_each_names_a_fragment_and_a_holder():
    holders = {fragment.name: fragment.holders for fragment in FRAGMENTS}

    assert [key for key in RECORDED if key[1] not in holders.get(key[0], ())] == []


def _mutated(text, number):
    """`text` with the third character from the end of line `number` (1-based) changed.

    Near the end, so the line still matches what finds the copy (an action name, a step name).
    """
    lines = text.splitlines(keepends=True)
    line = lines[number - 1]
    at = len(line.rstrip("\n")) - 3
    lines[number - 1] = line[:at] + ("R" if line[at] == "Q" else "Q") + line[at + 1 :]
    return "".join(lines)


@pytest.mark.parametrize("fragment", FRAGMENTS, ids=[fragment.name for fragment in FRAGMENTS])
def test_given_one_changed_character_in_a_copy_when_compared_then_the_file_and_line_are_named(
    fragment,
):
    name = fragment.holders[-1]
    text = read(name)
    numbered = fragment.copy(name, text.splitlines())
    number = numbered[len(numbered) // 2][0]

    problems = fragment_problems(fragment, {name: _mutated(text, number)})

    assert len(problems) == 1
    assert problems[0].startswith(f"{fragment.name}: {name}:{number} differs from ")
    assert f"{fragment.holders[0]}:" in problems[0]


def test_given_a_holder_without_its_copy_when_compared_then_the_file_is_named():
    fragment = next(item for item in FRAGMENTS if item.name == "gate step")
    name = fragment.holders[-1]
    text = read(name).replace("- name: Gate on severity threshold", "- name: Gate renamed")

    assert fragment_problems(fragment, {name: text}) == [f"gate step: {name} has no copy"]


def test_given_a_recorded_difference_that_is_gone_when_compared_then_it_must_be_deleted():
    fragment = next(item for item in FRAGMENTS if item.name == "SARIF steps")
    name = "appsec-pr-review.yml"
    text = read(name).replace(
        '${{ github.event.pull_request.head.sha }}"\n', '${{ github.sha }}"\n'
    )

    problems = fragment_problems(fragment, {name: text})

    assert len(problems) == 1
    assert "delete the recorded difference" in problems[0]


# ── The chain-findings trigger ─────────────────────────────────────────────────────────────────


def _workflow_names():
    names = {}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        found = re.search(r"(?m)^name: (.+)$", path.read_text(encoding="utf-8"))
        if found:
            names[found[1].strip().strip("'\"")] = path.name
    return names


def test_given_the_chain_findings_trigger_when_read_then_it_names_an_existing_workflow():
    text = read("appsec-chain-findings.yml")
    block = re.search(r"(?m)^  workflow_run:\n((?:    .*\n)+)", text)[1]
    listed = re.search(r"(?m)^    workflows: \[(.*)\]$", block)[1]
    workflows = [item.strip().strip("'\"") for item in listed.split(",")]

    names = _workflow_names()

    # GitHub matches workflow_run on the name: line, so renaming the scheduled review would
    # silently stop chain findings from starting after it.
    assert {workflow: names.get(workflow) for workflow in workflows} == {
        "AppSec Scheduled Review": "appsec-scheduled.yml"
    }


# ── A failed SARIF conversion (owner decision 12) ──────────────────────────────────────────────
#
# Known difference, pinned as it is today: when to_sarif.py fails, these workflows fail the
# convert step, as the composite action does, while ci/threatlint-run.sh warns and goes on
# (tests/test_ci_runner_scripts_shell_invariants.py pins those two). The step has always() and no
# continue-on-error, so the steps after it still run and the job ends failed. The upload step
# after it does continue on error.


def _convert_step(name):
    numbered = _step(read(name).splitlines(), "Convert report to SARIF")
    return "\n".join(line for _, line in numbered)


def _run_body(step):
    lines = step.splitlines()
    first = next(index for index, line in enumerate(lines) if line == "        run: |")
    return "\n".join(line[10:] for line in lines[first + 1 :]) + "\n"


@pytest.mark.parametrize("name", MODEL_WORKFLOWS)
def test_given_a_model_workflow_when_its_convert_step_is_read_then_a_failure_fails_the_step(name):
    step = _convert_step(name)
    upload = "\n".join(
        line for _, line in _step(read(name).splitlines(), "Upload SARIF to GitHub Code Scanning")
    )

    assert re.findall(r"(?m)^        ([\w-]+):", step) == ["if", "run"]
    assert "        if: always()" in step.splitlines()
    assert "||" not in _run_body(step)
    assert "        continue-on-error: true" in upload.splitlines()


def _python3_shim(tmp_path):
    """A python3 first on PATH that runs this interpreter, under Git Bash on Windows too."""
    shims = tmp_path / "bin"
    shims.mkdir(exist_ok=True)
    shim = shims / "python3"
    executable = Path(sys.executable).as_posix()
    shim.write_text(f'#!/bin/sh\nexec "{executable}" "$@"\n', encoding="utf-8", newline="\n")
    shim.chmod(0o755)
    return shims


FAILING_TO_SARIF = "import sys\nsys.exit(1)\n"
RECORDING_TO_SARIF = "import sys\nopen('called', 'w').write(' '.join(sys.argv[1:]))\n"


def _run_convert(tmp_path, name, converter, report):
    workspace = tmp_path / "workspace"
    (workspace / ".github" / "scripts").mkdir(parents=True)
    (workspace / ".github" / "scripts" / "to_sarif.py").write_text(converter, encoding="utf-8")
    report_file = tmp_path / "report.md"
    if report:
        report_file.write_text("# Report\n", encoding="utf-8")
    # GitHub replaces each expression before the shell starts.
    body = re.sub(r"\$\{\{ [\w.]+ \}\}", SHA40, _run_body(_convert_step(name)))
    script = tmp_path / "step.sh"
    script.write_text(body, encoding="utf-8", newline="\n")
    env = {"PATH": str(_python3_shim(tmp_path)) + os.pathsep + os.environ.get("PATH", "")}
    for variable in ("SYSTEMROOT", "TEMP", "TMP"):
        if variable in os.environ:
            env[variable] = os.environ[variable]
    env.update({"HOME": tmp_path.as_posix(), "REPORT_FILE": report_file.as_posix()})
    # A run step with no shell: key runs as bash -e {0} on a Linux runner.
    command = [BASH, "-e", str(script)]
    return subprocess.run(
        command, cwd=workspace, capture_output=True, text=True, env=env, timeout=60
    ), workspace


@NEEDS_BASH
@pytest.mark.parametrize("name", MODEL_WORKFLOWS)
def test_given_a_failing_to_sarif_when_a_model_workflow_converts_then_the_step_fails(
    tmp_path, name
):
    result, _ = _run_convert(tmp_path, name, FAILING_TO_SARIF, report=True)

    assert (result.returncode, result.stdout, result.stderr) == (1, "", "")


@NEEDS_BASH
@pytest.mark.parametrize("name", MODEL_WORKFLOWS)
def test_given_no_report_when_a_model_workflow_converts_then_the_step_passes_without_converting(
    tmp_path, name
):
    result, workspace = _run_convert(tmp_path, name, RECORDING_TO_SARIF, report=False)

    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")
    assert not (workspace / "called").exists()
