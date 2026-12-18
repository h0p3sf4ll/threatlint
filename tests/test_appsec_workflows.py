"""Feature: the model workflows keep the text they share identical, and their list closed.

Fourteen .github/workflows/appsec-*.yml files run a model review; appsec-auto-fix.yml runs none.
They hold copies of the same text with no shared source: the owner decided on 2026-12-04 not to
generate them in this phase (decision 1). The copies are the model line, the action pins, the
"Model review configuration" preflight job, the OpenAI setup steps, the SARIF steps and the gate
step. A change across them stays a find-and-replace, and these scenarios prove it complete: every
copy must equal the first one, apart from the differences recorded below, and a failure names the
fragment, the file and the first line that differs.

The sections, in order:
- Shared fragments: the copies above, compared across the fourteen files.
- Prompt goldens: a SHA-256 per prompt and claude_args block, changed only after sign-off.
- Expressions inside run: bodies: a closed list per file of the ${{ }} GitHub pastes into them.
- The chain-findings trigger: the workflow_run name it waits for exists.
- A failed SARIF conversion: the convert step fails, and is skipped without a report.
- threatlint-ref of the reusable workflows: threatlint-reusable.yml and threatlint-pr-chat.yml
  refuse anything but a 40-character commit SHA before a secret is in reach.
- The ref checks cannot be disarmed silently: the structure of those checks, and mutations of it.
- The bash that runs the workflow steps: Git Bash on Windows, never WSL; no silent skip under CI.

The scenarios read the workflow text only (the Tests job has no YAML parser), with two
exceptions marked NEEDS_BASH, which run a step's shell text with Git Bash or a POSIX bash inside
a tmp folder, never in the checkout: the SARIF scenarios run the real convert step against a
fake converter, and the threatlint-ref scenarios run each "Check threatlint-ref" step.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, NamedTuple

import pytest

from test_ci_contracts import script_bodies  # one reader of run: bodies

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
# Report-only reviews run no gate: their reports have no finding headings the gate reads
# (tests/test_ci_github_workflows_appsec_invariants.py pins why).
REPORT_ONLY = ("appsec-attack-tree.yml", "appsec-red-team.yml")


def find_bash(which=shutil.which, windows=os.name == "nt"):
    """Git Bash on Windows, else the bash on PATH, never the WSL launcher; None without one.

    On Windows the System32 / WindowsApps bash.exe is the WSL launcher, not a shell for these
    steps, and it can come first on PATH, so Git Bash is looked for beside git first.
    """
    if windows:
        git = which("git")
        # A share is never probed: only a local git is followed to its bash.
        if git and not git.startswith(("\\\\", "//")):
            for folder in list(Path(git).parents)[:3]:
                if folder == Path(folder.anchor):
                    break
                for candidate in (folder / "usr" / "bin" / "bash.exe", folder / "bin" / "bash.exe"):
                    if candidate.is_file():
                        return str(candidate)
    found = which("bash")
    if not found:
        return None
    lowered = found.lower()
    if windows and ("system32" in lowered or "windowsapps" in lowered):
        return None
    return found


def missing_bash(environ):
    """Skip a scenario that needs bash, or fail it when the CI variable is set."""
    if environ.get("CI", "").strip().lower() not in ("", "0", "false"):
        pytest.fail("CI is set and no usable bash was found (Git Bash on Windows, never WSL)")
    pytest.skip("needs bash (Git Bash on Windows) to run the workflow step's shell text")


BASH = find_bash()


@pytest.fixture
def needs_bash():
    if BASH is None:
        missing_bash(os.environ)


NEEDS_BASH = pytest.mark.usefixtures("needs_bash")


def read(name):
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _indent(line):
    return len(line) - len(line.lstrip(" "))


# A fragment copy is a list of (line number, line). Section-header comments between steps and
# blank lines after a block are not part of it.


def _block(lines, first, column):
    """Line `first` and every line nested deeper than `column` after it, 1-based numbers.

    A comment line never ends the block, at any column: YAML reads it as a comment wherever it
    stands (a block scalar ends before a line indented less than its text), so a key after it
    still belongs to the block.
    """
    found = [(first + 1, lines[first])]
    for number in range(first + 1, len(lines)):
        line = lines[number]
        if line.strip() and not line.lstrip().startswith("#") and _indent(line) <= column:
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
        tuple(name for name in MODEL_WORKFLOWS if name not in REPORT_ONLY),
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
    # Red team runs no gate, so a repo-wide APPSEC_GATE_MODE=fail must not enable its review.
    ("Model review configuration job", "appsec-red-team.yml"): (
        (
            "          APPSEC_GATE_MODE: ${{ vars.APPSEC_GATE_MODE }}",
            "          APPSEC_GATE_MODE: ''  # No gate here, so a repo-wide fail gate must not "
            "enable this review.",
        ),
    ),
    # Chain findings offers only the openai provider, and only when it collected prior findings.
    ("OpenAI setup pair", "appsec-chain-findings.yml"): (
        (_OPENAI, "        if: env.PROVIDER == 'openai' && steps.collect.outputs.count != '0'"),
    ),
    ("OpenAI SDK install step", "appsec-chain-findings.yml"): (
        (_OPENAI, "        if: env.PROVIDER == 'openai' && steps.collect.outputs.count != '0'"),
    ),
    # Chain findings writes no report, so runs no gate, when it collected nothing to chain.
    ("gate step", "appsec-chain-findings.yml"): (
        (
            "        if: always() && env.GATE_SEVERITY != ''",
            "        if: always() && env.GATE_SEVERITY != '' && steps.collect.outputs.count != '0'",
        ),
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


# ── Text a model reads: prompt goldens ─────────────────────────────────────────────────────────
#
# The prompt: | and claude_args: | blocks of the model workflows are what the Claude steps hand
# the model. They change only after the owner signs off on the exact diff. Each golden is the
# SHA-256 of a block's value as GitHub hands it to the action (the literal block with its
# indentation removed and one final newline), before GitHub replaces its ${{ }} expressions, so a
# move that keeps the YAML value keeps the golden, and any other byte change fails.
# scripts/prompt_surfaces.py does not carry these blocks: it renders what production code composes
# and replaces canonical agent and skill text with markers, and these blocks are static workflow
# text that no code composes, so a digest per block is the whole pin.

SIGN_OFF = (
    "Text a model reads changes only after the owner signs off on the exact diff (unified diff "
    "and the composed prompt before and after); only then update PROMPT_GOLDENS."
)
MODEL_TEXT_KEYS = ("prompt", "claude_args")


def model_text_blocks(text):
    """Every prompt and claude_args block: {(key, line number): its value}, from text alone."""
    lines = text.splitlines()
    found = {}
    for number, line in enumerate(lines):
        match = re.fullmatch(rf"( *)({'|'.join(MODEL_TEXT_KEYS)}):[ \t]*(.*)", line)
        if not match:
            continue
        column, key, indicator = len(match[1]), match[2], match[3]
        block = []
        for following in lines[number + 1 :]:
            if following.strip() and _indent(following) <= column:
                break
            block.append(following)
        while block and not block[-1].strip():
            block.pop()
        content = [row for row in block if row.strip()]
        depth = _indent(content[0]) if content else 0
        value = "".join(row[depth:] + "\n" for row in block)
        # Only a clip literal block keeps the text as written; anything else is a change too.
        found[(key, number + 1)] = value if indicator == "|" else f"{indicator}\n{value}"
    return found


def golden_problems(texts=None):
    texts = texts or {}
    seen = {}
    lines = {}
    for name in MODEL_WORKFLOWS:
        for (key, number), value in model_text_blocks(texts.get(name) or read(name)).items():
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
            seen.setdefault((name, key), []).append(digest)
            lines.setdefault((name, key), []).append(number)
    problems = []
    for block in sorted(set(seen) | set(PROMPT_GOLDENS)):
        found, expected = seen.get(block), PROMPT_GOLDENS.get(block)
        if found != ([expected] if expected else None):
            where = f"{block[0]}:{','.join(map(str, lines.get(block, [])))} {block[1]}"
            problems.append(f"{where}: sha256 {found} instead of {expected}")
    return problems


PROMPT_GOLDENS = {
    (
        "appsec-api-security.yml",
        "prompt",
    ): "7917b648d97722fde8db40d571df029c2f02899154fc01b4c9f857479e0f50f1",
    (
        "appsec-api-security.yml",
        "claude_args",
    ): "4699cbe2f3af9b078a15551cfce65576b1cdf19289e091f68d15fa7b1288062f",
    (
        "appsec-attack-tree.yml",
        "prompt",
    ): "22d8d7c9f0c192efb41953bbafc03b264e96b7ee186bdd19dcc6e8081e11ebbe",
    (
        "appsec-attack-tree.yml",
        "claude_args",
    ): "90f9eb0f2715bcc6c04cb4fc1c81728b3003af27e999244569efbf54a6288a1e",
    (
        "appsec-auth-review.yml",
        "prompt",
    ): "f0562a6c15c9d87e7903615ef3d451955f4dcf4609b63a584365350963dd36da",
    (
        "appsec-auth-review.yml",
        "claude_args",
    ): "ea9245e1eedcce085ba665e75c7de3f3a74a657a56fe088443a9f30a64d3f175",
    (
        "appsec-chain-findings.yml",
        "prompt",
    ): "8859dce1de993cbd1cf25aceaf57bb752324a3f5292c9edaa9cd6119d529dab6",
    (
        "appsec-chain-findings.yml",
        "claude_args",
    ): "f9836f772a8b7c2f29541b50fe168c3cc6d760f7f025606c5561f3f98c8fe2b7",
    (
        "appsec-cicd-audit.yml",
        "prompt",
    ): "b777d1a1562c5f609dc8bd75dd639d9db4cd6d73789e259bee63a6353cad702b",
    (
        "appsec-cicd-audit.yml",
        "claude_args",
    ): "3bcf4a1180612b2592fe3272157ad96b8fba1f8047375e10be6dbc7ec2dce404",
    (
        "appsec-compliance-check.yml",
        "prompt",
    ): "d0ce58473e5c6b74002ca8d729d3d5325dc52716520ec3d46e00825d14282762",
    (
        "appsec-compliance-check.yml",
        "claude_args",
    ): "38969dec6a833bfdb5912c34e73ea43a9d0456cfdfd920f1a7ab276cda149110",
    (
        "appsec-dependency-audit.yml",
        "prompt",
    ): "d9ffdfc89cf55e17d06f04b9981404f89b5fece257859f6b23406242d22e9f6c",
    (
        "appsec-dependency-audit.yml",
        "claude_args",
    ): "9a5e5f39de6969cd7875c577b4e335d6bdda3461c02b053f7874dfc35839efe6",
    (
        "appsec-detect-xshell.yml",
        "prompt",
    ): "5bffec3005bfe5b4d8fd5c9859a383bcfe906c749e8c412318d527d4b644efeb",
    (
        "appsec-detect-xshell.yml",
        "claude_args",
    ): "feaad44101c54b8f8b0f630570f631b9235699ded90b16a5fb2e445c604b7ed6",
    (
        "appsec-iac-review.yml",
        "prompt",
    ): "773657d59ca1e3b1a80c7173de1f7f5e086eba4d1e3951ddf884f1c68c0e5110",
    (
        "appsec-iac-review.yml",
        "claude_args",
    ): "a2fd53e23dee3e9933ea234c8302da9ac3eb4f8fa84111eabc6cb67e2456455e",
    (
        "appsec-pr-review.yml",
        "prompt",
    ): "55f5a53b1de57099b435f9557bf4f954df2e6a7b81e774799a39ae6effc1cd07",
    (
        "appsec-pr-review.yml",
        "claude_args",
    ): "47e26222e469c157efcdd419b295768d5041ace1e8521de3abab72f81fa76fc0",
    (
        "appsec-red-team.yml",
        "prompt",
    ): "d5378040fa25b1b781e36051c7b980ce6b15218e0fd58f76a2a922177e58fc70",
    (
        "appsec-red-team.yml",
        "claude_args",
    ): "3d331c2e22c871e6ca26775928449cc100f43dad5c984dc96e77cc3ba38782bc",
    (
        "appsec-scheduled.yml",
        "prompt",
    ): "1686316606e16654d1a7c758bf1bf44c80680d228969972f28150936d9f22c9f",
    (
        "appsec-scheduled.yml",
        "claude_args",
    ): "98beb5b8ca6e64a53354b8a6328f4a706e2cef5b9247a3557faa7595660068ae",
    (
        "appsec-secrets-scan.yml",
        "prompt",
    ): "39ba2fb94789eaf9c1a2b427ce23ba34153a559422aabe554db0e9b34aae94d6",
    (
        "appsec-secrets-scan.yml",
        "claude_args",
    ): "87e4e8bec4d69ac16fe20df401839b0f1b5861c0db5649e3d3ff42611ce92e4c",
    (
        "appsec-threat-model.yml",
        "prompt",
    ): "0a1eed5d602a03c431fbe3eaf63903a84e02763b9e29cea4af7e38f87da682ba",
    (
        "appsec-threat-model.yml",
        "claude_args",
    ): "98beb5b8ca6e64a53354b8a6328f4a706e2cef5b9247a3557faa7595660068ae",
}


def test_given_the_model_workflows_when_their_model_text_is_hashed_then_it_equals_the_goldens():
    problems = golden_problems()

    assert problems == [], SIGN_OFF + "\n" + "\n".join(problems)


def test_given_the_goldens_when_listed_then_every_model_workflow_has_a_prompt_and_its_arguments():
    assert sorted(PROMPT_GOLDENS) == sorted(
        (name, key) for name in MODEL_WORKFLOWS for key in MODEL_TEXT_KEYS
    )


@pytest.mark.parametrize("key", MODEL_TEXT_KEYS)
def test_given_one_changed_byte_in_model_text_when_hashed_then_the_file_and_block_are_named(key):
    name = "appsec-pr-review.yml"
    text = read(name)
    (key_line,) = [number for found, number in model_text_blocks(text) if found == key]
    lines = text.splitlines(keepends=True)
    # key_line is 1-based, so as a 0-based index it is the block's first line after the key.
    lines[key_line] = lines[key_line].replace("e", "E", 1)

    problems = golden_problems({name: "".join(lines)})

    assert len(problems) == 1
    assert problems[0].startswith(f"{name}:{key_line} {key}: sha256 ")


def test_given_a_re_indented_block_when_hashed_then_the_golden_still_holds():
    name = "appsec-api-security.yml"
    text = read(name)
    # Every line at column 12, which holds both blocks, moves two columns right.
    moved = re.sub(r"(?m)^( {12})(?=\S)", r"\1  ", text)

    assert moved != text
    assert golden_problems({name: moved}) == []


# ── Expressions inside run: bodies ─────────────────────────────────────────────────────────────
#
# GitHub pastes each ${{ }} into a run: body before the shell starts, so a caller-supplied value
# there is shell code. Caller values reach these scripts through env:, and the only expressions a
# body may hold are values GitHub generates itself: a commit SHA or a pull request number. The list
# per file is closed, so a new expression (an input, a branch name, comment text) fails until it is
# reviewed and recorded. Bodies are read with tests/test_ci_contracts.py's script reader; unlike
# its env-only contract, every line counts here, comments too, because GitHub expands those as
# well.

SAFE_RUN_EXPRESSIONS = {
    "${{ github.sha }}",
    "${{ github.event.pull_request.number }}",
    "${{ github.event.pull_request.base.sha }}",
    "${{ github.event.pull_request.head.sha }}",
}
_PR_NUMBER_AND_SHA = ["${{ github.event.pull_request.number }}", "${{ github.sha }}"]
RUN_EXPRESSIONS = {
    **{name: ["${{ github.sha }}"] for name in MODEL_WORKFLOWS},
    "appsec-api-security.yml": _PR_NUMBER_AND_SHA,
    "appsec-auth-review.yml": _PR_NUMBER_AND_SHA,
    "appsec-dependency-audit.yml": _PR_NUMBER_AND_SHA,
    "appsec-iac-review.yml": _PR_NUMBER_AND_SHA,
    "appsec-pr-review.yml": [
        "${{ github.event.pull_request.base.sha }}",
        "${{ github.event.pull_request.head.sha }}",
        "${{ github.event.pull_request.number }}",
    ],
    "appsec-auto-fix.yml": [],
    "threatlint-reusable.yml": [],
    "threatlint-pr-chat.yml": [],
}


def run_expressions(text):
    found = set()
    for body in script_bodies(text, "github"):
        found.update(re.findall(r"\$\{\{.*?\}\}", body))
    return sorted(found)


def test_given_the_run_expression_files_when_listed_then_they_are_the_appsec_and_reusable_ones():
    appsec = [path.name for path in WORKFLOWS.glob("appsec-*.yml")]

    assert sorted(RUN_EXPRESSIONS) == sorted(
        [*appsec, "threatlint-reusable.yml", "threatlint-pr-chat.yml"]
    )


@pytest.mark.parametrize("name", sorted(RUN_EXPRESSIONS))
def test_given_a_workflow_when_its_run_bodies_are_read_then_only_recorded_expressions_appear(name):
    assert run_expressions(read(name)) == RUN_EXPRESSIONS[name], (
        f"{name}: pass caller values to run: bodies through env:, never as ${{{{ }}}}"
    )


def test_given_the_recorded_run_expressions_when_read_then_each_is_a_value_github_generates():
    recorded = {expression for found in RUN_EXPRESSIONS.values() for expression in found}

    assert recorded <= SAFE_RUN_EXPRESSIONS


@pytest.mark.parametrize(
    "line",
    [
        "          echo ${{ inputs.target }}",
        "          # ${{ github.event.comment.body }}",
        "          python3 x.py --base ${{ github.head_ref }} \\",
    ],
    ids=["command", "shell-comment", "continuation"],
)
def test_given_a_pasted_expression_when_run_bodies_are_read_then_it_is_found(line):
    name = "appsec-scheduled.yml"
    text = read(name).replace("        run: |\n", f"        run: |\n{line}\n", 1)
    pasted = re.search(r"\$\{\{.*?\}\}", line)[0]

    assert set(run_expressions(text)) - set(RUN_EXPRESSIONS[name]) == {pasted}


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


# ── threatlint-ref of the reusable workflows (owner decision 3 (c)) ─────────────────────────────
#
# The reusable workflows check out Threatlint (its action, scripts and agent definitions) from
# threatlint-repository at threatlint-ref, in a job that holds the caller's secrets. A branch or a
# tag there runs moving, unreviewed code with those secrets even when the caller pins `uses:`, so
# the ref is required and must be a 40-character commit SHA, refused with GitLab's wording before
# any job or step that holds a secret.

REUSABLE = "threatlint-reusable.yml"
REF_MESSAGE = "::error::threatlint: threatlint-ref must be a reviewed 40-character commit SHA\n"
NOT_A_SHA = [
    "",
    "main",
    "v1.2.3",
    "<reviewed-commit-sha>",
    SHA40.upper(),
    SHA40[:39],
    SHA40 + "0",
    SHA40[:39] + "g",
    SHA40 + " ",
    " " + SHA40[1:],
    SHA40[:39] + "\n",
    SHA40[:39] + chr(0xE9),
    "refs/heads/main",
]


def _input(text, name):
    lines = text.splitlines()
    return [line for _, line in _block(lines, lines.index(f"      {name}:"), 6)]


def _job_names(text):
    lines = text.splitlines()
    start = lines.index("jobs:")
    return [m[1] for line in lines[start:] if (m := re.fullmatch(r"  ([\w-]+):", line))]


def _first_step(job):
    """The first line of a job's first step, comments above it skipped."""
    after = job[job.index("    steps:") + 1 :]
    return next(line for line in after if not line.lstrip().startswith("#"))


def _ref_check(name):
    """The run body of the file's "Check threatlint-ref" step."""
    step = _step(read(name).splitlines(), "Check threatlint-ref")
    return _run_body("\n".join(line for _, line in step))


def _check_ref(tmp_path, body, variables):
    script = tmp_path / "check.sh"
    script.write_text(body, encoding="utf-8", newline="\n")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp_path.as_posix(), **variables}
    for variable in ("SYSTEMROOT", "TEMP", "TMP"):
        if variable in os.environ:
            env[variable] = os.environ[variable]
    # GitHub runs a run step with no shell: key as bash -e {0} on a Linux runner. The step runs in
    # the tmp folder, never in the checkout that pytest started in.
    result = subprocess.run(
        [BASH, "-e", str(script)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    return result.returncode, result.stdout, result.stderr


def test_given_the_reusable_workflow_when_threatlint_ref_is_declared_then_it_is_required():
    block = _input(read(REUSABLE), "threatlint-ref")

    assert "        required: true" in block
    assert not [line for line in block if line.lstrip().startswith("default:")]


def test_given_the_reusable_workflow_when_its_jobs_are_read_then_plan_checks_the_ref_first():
    lines = read(REUSABLE).splitlines()
    plan = [line for _, line in _job(lines, "plan")]
    analyze = [line for _, line in _job(lines, "analyze")]
    first = _step(lines, "Check threatlint-ref")

    assert _job_names(read(REUSABLE)) == ["plan", "analyze"]
    # The first step of plan, a job that holds no secret.
    assert _first_step(plan) == "      - name: Check threatlint-ref"
    assert not [line for line in plan if "secrets." in line]
    assert "          TL_REF: ${{ inputs.threatlint-ref }}" in [line for _, line in first]
    # analyze needs plan and has no status function, so a failed check skips it.
    assert "    needs: plan" in analyze
    assert not [line for line in analyze if re.search(r"always\(|cancelled\(|failure\(", line)]


@NEEDS_BASH
def test_given_a_commit_sha_when_the_reusable_workflow_checks_the_ref_then_it_passes(tmp_path):
    body = _ref_check(REUSABLE)

    assert _check_ref(tmp_path, body, {"TL_REF": SHA40}) == (0, "", "")


@NEEDS_BASH
@pytest.mark.parametrize("ref", NOT_A_SHA, ids=[repr(ref) for ref in NOT_A_SHA])
def test_given_anything_but_a_commit_sha_when_the_reusable_workflow_checks_the_ref_then_it_refuses(
    tmp_path, ref
):
    body = _ref_check(REUSABLE)

    assert _check_ref(tmp_path, body, {"TL_REF": ref}) == (1, REF_MESSAGE, "")


# PR chat runs on comment triggers too, as a copied file, where the inputs context is empty and the
# chat script comes from the repository's own default branch. That path keeps working. A caller
# can empty every input it passes, so a call is told apart by toJSON(inputs): GitHub fills in the
# declared defaults (provider is claude), so a call's object always has keys, while a comment
# trigger gives {} or null. An empty ref in a call is refused, whatever the other inputs hold.

CHAT = "threatlint-pr-chat.yml"
UPSTREAM = "InfoSec-Actions/threatlint"


def _call_inputs(ref, repository=UPSTREAM, provider="claude", model=""):
    """toJSON(inputs) of a call, pretty-printed the way GitHub prints it."""
    inputs = {
        "provider": provider,
        "model": model,
        "threatlint-repository": repository,
        "threatlint-ref": ref,
    }
    return json.dumps(inputs, indent=2)


# toJSON(inputs) on a comment trigger: no inputs at all.
NO_INPUTS = ["{}", "null", "", "{\n}"]


def test_given_the_pr_chat_workflow_when_threatlint_ref_is_declared_then_it_is_required():
    block = _input(read(CHAT), "threatlint-ref")

    assert "        required: true" in block
    assert not [line for line in block if line.lstrip().startswith("default:")]


def test_given_the_pr_chat_reply_job_when_read_then_it_checks_the_ref_before_the_checkout():
    lines = read(CHAT).splitlines()
    reply = [line for _, line in _job(lines, "reply")]
    check = [line for _, line in _step(lines, "Check threatlint-ref")]

    assert _job_names(read(CHAT)) == ["reply"]
    assert _first_step(reply) == "      - name: Check threatlint-ref"
    assert "          TL_REF: ${{ inputs.threatlint-ref }}" in check
    # A call is told apart by a value the caller cannot empty, not by threatlint-repository.
    assert "          TL_INPUTS: ${{ toJSON(inputs) }}" in check
    assert not [line for line in check if "TL_REPOSITORY" in line]


@NEEDS_BASH
def test_given_a_call_with_a_commit_sha_when_pr_chat_checks_the_ref_then_it_passes(tmp_path):
    variables = {"TL_REF": SHA40, "TL_INPUTS": _call_inputs(SHA40)}

    assert _check_ref(tmp_path, _ref_check(CHAT), variables) == (0, "", "")


@NEEDS_BASH
@pytest.mark.parametrize("inputs", NO_INPUTS, ids=[repr(inputs) for inputs in NO_INPUTS])
def test_given_a_copied_file_on_a_comment_when_pr_chat_checks_the_ref_then_it_passes(
    tmp_path, inputs
):
    variables = {"TL_REF": "", "TL_INPUTS": inputs}

    assert _check_ref(tmp_path, _ref_check(CHAT), variables) == (0, "", "")


@NEEDS_BASH
@pytest.mark.parametrize("called", [True, False], ids=["called", "no-inputs"])
@pytest.mark.parametrize("ref", NOT_A_SHA[1:], ids=[repr(ref) for ref in NOT_A_SHA[1:]])
def test_given_a_ref_that_is_not_a_commit_sha_when_pr_chat_checks_it_then_it_refuses(
    tmp_path, ref, called
):
    variables = {"TL_REF": ref, "TL_INPUTS": _call_inputs(ref) if called else "{}"}

    assert _check_ref(tmp_path, _ref_check(CHAT), variables) == (1, REF_MESSAGE, "")


EMPTY_REF_CALLS = {
    "upstream-repository": _call_inputs(""),
    "empty-repository": _call_inputs("", repository=""),
    "every-input-empty": _call_inputs("", repository="", provider=""),
    "compact-json": '{"provider":"claude","threatlint-ref":"","threatlint-repository":""}',
}


@NEEDS_BASH
@pytest.mark.parametrize("inputs", EMPTY_REF_CALLS.values(), ids=EMPTY_REF_CALLS.keys())
def test_given_a_call_with_an_empty_ref_when_pr_chat_checks_it_then_it_refuses(tmp_path, inputs):
    variables = {"TL_REF": "", "TL_INPUTS": inputs}

    assert _check_ref(tmp_path, _ref_check(CHAT), variables) == (1, REF_MESSAGE, "")


# ── The ref checks cannot be disarmed silently ─────────────────────────────────────────────────
#
# A "Check threatlint-ref" step refuses a ref only while it runs first in its job, every time,
# under GitHub's default bash -e, with no secret in reach, and while the job that holds the
# secrets waits for it. One added key (continue-on-error, if, shell), a move, or a job that stops
# waiting would let a branch or a tag reach the secrets while every scenario above stays green, so
# the structure is pinned from the text, and each mutation below, written to a copy in tmp, must
# be reported.

REF_CHECK = "Check threatlint-ref"
REF_CHECK_JOB = {REUSABLE: "plan", CHAT: "reply"}
REF_CHECK_JOB_KEYS = {
    REUSABLE: ["name", "runs-on", "timeout-minutes", "outputs", "steps"],
    CHAT: ["name", "if", "runs-on", "timeout-minutes", "permissions", "steps"],
}
REF_CHECK_ENV = {
    REUSABLE: ["TL_REF: ${{ inputs.threatlint-ref }}"],
    CHAT: ["TL_REF: ${{ inputs.threatlint-ref }}", "TL_INPUTS: ${{ toJSON(inputs) }}"],
}
# GitHub matches context and function names in any case, and reads a secret through an index
# (secrets['NAME']) or whole (toJSON(secrets)) as well as through a dot. Any of the four status
# functions, success() included, drops the implicit success() that keeps analyze behind plan.
STATUS_FUNCTION = re.compile(r"\b(?:always|success|cancelled|failure)\s*\(", re.IGNORECASE)
SECRET = re.compile(r"\bsecrets\s*[.\[)}]", re.IGNORECASE)


def ref_check_problems(name, workflows=WORKFLOWS):
    """What would let the file's ref check be skipped, ignored or bypassed, from its text alone."""
    lines = (workflows / name).read_text(encoding="utf-8").splitlines()
    header = f"      - name: {REF_CHECK}"
    if lines.count(header) != 1:
        return [f"{name}: has {lines.count(header)} {REF_CHECK!r} steps instead of one"]
    job_id = REF_CHECK_JOB[name]
    job = [line for _, line in _job(lines, job_id)]
    step = [line for _, line in _step(lines, REF_CHECK)]
    problems = []
    if _first_step(job) != header:
        problems.append(f"{name}: {REF_CHECK!r} is not the first step of {job_id}")
    keys = ["name", *_keys(enumerate(step[1:]), 8)]
    if keys != ["name", "env", "run"]:
        problems.append(f"{name}: {REF_CHECK!r} has the keys {keys} instead of name, env and run")
    env = []
    if "        env:" in step:
        env = [
            line.strip()
            for _, line in _block(step, step.index("        env:"), 8)[1:]
            if not line.lstrip().startswith("#")
        ]
    if env != REF_CHECK_ENV[name] or _secret_lines(step):
        problems.append(f"{name}: {REF_CHECK!r} reads {env} instead of {REF_CHECK_ENV[name]}")
    # What a job or the workflow sets reaches the check too: env (a secret in reach), defaults
    # (another shell), continue-on-error. YAML takes a job key after the steps list as well as
    # before it, so the job's keys are compared whole, in order, with the ones recorded: a new key
    # fails until it is recorded here. reply's own if is fine: a skipped job checks nothing out.
    # reply's last step holds the provider secrets; plan holds none at all.
    job_keys = _keys(enumerate(job[1:]), 4)
    if job_keys != REF_CHECK_JOB_KEYS[name]:
        problems.append(
            f"{name}: {job_id} has the job-level keys {job_keys}"
            f" instead of {REF_CHECK_JOB_KEYS[name]}"
        )
    for key in ("env", "defaults"):
        if key in _keys(enumerate(lines), 0):
            problems.append(f"{name}: has a workflow-level {key}")
    head = job[: job.index("    steps:")] if "    steps:" in job else job
    if _secret_lines(head):
        problems.append(f"{name}: {job_id} holds a secret above its steps")
    if name == REUSABLE:
        if _secret_lines(job):
            problems.append(f"{name}: {job_id} holds a secret")
        analyze = [line for _, line in _job(lines, "analyze")]
        if "    needs: plan" not in analyze:
            problems.append(f"{name}: analyze does not need plan")
        if [line for line in analyze if STATUS_FUNCTION.search(line)]:
            problems.append(f"{name}: analyze runs whatever plan's result")
    return problems


def _secret_lines(lines):
    """The lines that read a secret. Comment lines are searched too: inside a run body a line
    that starts with # is script text, and GitHub fills in its ${{ }} before the shell runs."""
    return [line for line in lines if SECRET.search(line)]


def _keys(numbered, column):
    """The mapping keys written at exactly `column`, as written; blank and comment lines skipped."""
    return [
        line.strip().split(":", 1)[0]
        for _, line in numbered
        if line.strip() and not line.lstrip().startswith("#") and _indent(line) == column
    ]


def _under_ref_check(text, added):
    header = f"      - name: {REF_CHECK}\n"
    return text.replace(header, header + added, 1)


def _step_span(lines, name):
    """Start and end (exclusive) of the step named `name` in keepends lines, blank lines after it
    included."""
    start = lines.index(f"      - name: {name}\n")
    end = start + 1
    while end < len(lines) and not (lines[end].strip() and _indent(lines[end]) <= 6):
        end += 1
    return start, end


def _after_ref_check(text, added):
    """The ref check step, then a comment line at the step's column, then `added`."""
    lines = text.splitlines(keepends=True)
    _, end = _step_span(lines, REF_CHECK)
    while not lines[end - 1].strip():
        end -= 1
    return "".join(lines[:end] + ["      # keep going\n", added] + lines[end:])


def _after_job_steps(name, text, added):
    """`added` written after the steps of the job that holds the ref check: job keys again."""
    lines = text.splitlines(keepends=True)
    start = lines.index(f"  {REF_CHECK_JOB[name]}:\n")
    end = start + 1
    while end < len(lines) and not (lines[end].strip() and _indent(lines[end]) <= 2):
        end += 1
    while not lines[end - 1].strip():
        end -= 1
    return "".join(lines[:end] + [added] + lines[end:])


def _in_ref_check_run(text, added):
    """`added` as the first line of the ref check's run body."""
    header = f"      - name: {REF_CHECK}\n"
    start = text.index(header)
    run = text.index("        run: |\n", start) + len("        run: |\n")
    return text[:run] + added + text[run:]


def _ref_check_moved_after(text, target):
    lines = text.splitlines(keepends=True)
    start, end = _step_span(lines, REF_CHECK)
    moved = lines[start:end]
    rest = lines[:start] + lines[end:]
    _, after = _step_span(rest, target)
    return "".join(rest[:after] + moved + rest[after:])


_SECRET_ENV = "    env:\n      TL_KEY: ${{ secrets.ANTHROPIC_API_KEY }}\n"
REF_CHECK_MUTATIONS = [
    *(
        pytest.param(name, mutate, expected, id=f"{name}-{label}")
        for name in (REUSABLE, CHAT)
        for label, mutate, expected in [
            (
                "continue-on-error",
                lambda name, text: _under_ref_check(text, "        continue-on-error: true\n"),
                "has the keys",
            ),
            (
                "if-false",
                lambda name, text: _under_ref_check(text, "        if: false\n"),
                "has the keys",
            ),
            (
                "shell",
                lambda name, text: _under_ref_check(text, "        shell: sh {0}\n"),
                "has the keys",
            ),
            (
                "secret-in-step-env",
                lambda name, text: text.replace(
                    "          TL_REF: ${{ inputs.threatlint-ref }}\n",
                    "          TL_REF: ${{ inputs.threatlint-ref }}\n"
                    "          TL_KEY: ${{ secrets.ANTHROPIC_API_KEY }}\n",
                    1,
                ),
                "reads",
            ),
            # A comment line never ends a YAML block, so a key after one still belongs to the step.
            (
                "comment-then-continue-on-error",
                lambda name, text: _after_ref_check(text, "        continue-on-error: true\n"),
                "has the keys",
            ),
            (
                "comment-then-if-false",
                lambda name, text: _after_ref_check(text, "        if: false\n"),
                "has the keys",
            ),
            (
                "comment-then-shell",
                lambda name, text: _after_ref_check(text, "        shell: true {0}\n"),
                "has the keys",
            ),
            (
                "comment-then-secret-in-step-env",
                lambda name, text: text.replace(
                    "          TL_REF: ${{ inputs.threatlint-ref }}\n",
                    "          TL_REF: ${{ inputs.threatlint-ref }}\n"
                    "        # keep going\n"
                    "          TL_KEY: ${{ secrets['ANTHROPIC_API_KEY'] }}\n",
                    1,
                ),
                "reads",
            ),
            # GitHub fills in ${{ }} in run text before the shell reads it, so a secret on a bash
            # comment line still lands in the step's script.
            (
                "secret-in-run-comment",
                lambda name, text: _in_ref_check_run(
                    text, "          # ${{ secrets.ANTHROPIC_API_KEY }}\n"
                ),
                "reads",
            ),
            (
                "moved-after-checkout",
                lambda name, text: _ref_check_moved_after(
                    text,
                    {
                        REUSABLE: "Check out Threatlint",
                        CHAT: "Check out Threatlint (never the pull request head)",
                    }[name],
                ),
                "is not the first step",
            ),
            (
                "job-env",
                lambda name, text: re.sub(
                    r"(?m)^(  " + REF_CHECK_JOB[name] + r":\n(?:    .*\n)*?)(    steps:\n)",
                    lambda match: match[1] + _SECRET_ENV + match[2],
                    text,
                    count=1,
                ),
                "job-level",
            ),
            # YAML takes a job key written after the steps list as well as one before it.
            (
                "job-defaults-after-steps",
                lambda name, text: _after_job_steps(
                    name, text, "    defaults:\n      run:\n        shell: true {0}\n"
                ),
                "job-level",
            ),
            (
                "job-continue-on-error-after-steps",
                lambda name, text: _after_job_steps(name, text, "    continue-on-error: true\n"),
                "job-level",
            ),
            (
                "job-env-after-steps",
                lambda name, text: _after_job_steps(
                    name, text, "    env:\n      TL_KEY: ${{ secrets['ANTHROPIC_API_KEY'] }}\n"
                ),
                "job-level",
            ),
            (
                "comment-then-job-env-after-steps",
                lambda name, text: _after_job_steps(
                    name,
                    text,
                    "  # keep going\n    env:\n      TL_KEY: ${{ secrets['ANTHROPIC_API_KEY'] }}\n",
                ),
                "job-level",
            ),
            (
                "workflow-defaults-shell",
                lambda name, text: text.replace(
                    "\njobs:\n", "\ndefaults:\n  run:\n    shell: sh {0}\n\njobs:\n", 1
                ),
                "workflow-level",
            ),
        ]
    ),
    pytest.param(
        REUSABLE,
        lambda name, text: text.replace("    needs: plan\n", "", 1),
        "analyze does not need plan",
        id=f"{REUSABLE}-analyze-without-needs",
    ),
    pytest.param(
        REUSABLE,
        lambda name, text: text.replace(
            "    if: >-\n      github.event_name",
            "    if: >-\n      always() &&\n      github.event_name",
            1,
        ),
        "analyze runs whatever",
        id=f"{REUSABLE}-analyze-always",
    ),
    pytest.param(
        REUSABLE,
        lambda name, text: text.replace(
            "    if: >-\n      github.event_name",
            "  # keep going\n    if: >-\n      always() &&\n      github.event_name",
            1,
        ),
        "analyze runs whatever",
        id=f"{REUSABLE}-analyze-comment-then-always",
    ),
    # GitHub reads a secret through an index as well as a dot, and a function name in any case.
    pytest.param(
        REUSABLE,
        lambda name, text: text.replace(
            "          TL_AGENTS: ${{ inputs.agents }}\n",
            "          TL_AGENTS: ${{ inputs.agents }}\n"
            "          TL_KEY: ${{ secrets['ANTHROPIC_API_KEY'] }}\n",
            1,
        ),
        "plan holds a secret",
        id=f"{REUSABLE}-plan-secret-by-index",
    ),
    # A comment line inside a run body is script text: the secret is filled in all the same.
    pytest.param(
        REUSABLE,
        lambda name, text: text.replace(
            "          python3 -I - <<'PY'\n",
            "          # ${{ secrets.ANTHROPIC_API_KEY }}\n          python3 -I - <<'PY'\n",
            1,
        ),
        "plan holds a secret",
        id=f"{REUSABLE}-plan-secret-in-bash-comment",
    ),
    pytest.param(
        REUSABLE,
        lambda name, text: text.replace(
            "          import json, os, re, sys\n",
            "          import json, os, re, sys\n          # ${{ secrets.ANTHROPIC_API_KEY }}\n",
            1,
        ),
        "plan holds a secret",
        id=f"{REUSABLE}-plan-secret-in-python-comment",
    ),
    pytest.param(
        REUSABLE,
        lambda name, text: text.replace(
            "    if: >-\n      github.event_name",
            "    if: >-\n      Always() &&\n      github.event_name",
            1,
        ),
        "analyze runs whatever",
        id=f"{REUSABLE}-analyze-always-capitalised",
    ),
    # GitHub adds its implicit success() only when the if names none of the four status
    # functions, and success() is one of them: "success() || x" runs analyze after plan fails.
    *(
        pytest.param(
            REUSABLE,
            lambda name, text, prefix=prefix: text.replace(
                "    if: >-\n      github.event_name",
                f"    if: >-\n      {prefix} ||\n      github.event_name",
                1,
            ),
            "analyze runs whatever",
            id=f"{REUSABLE}-analyze-{label}",
        )
        for label, prefix in [
            ("success-or", "success()"),
            ("not-success-or", "!success()"),
            ("success-capitalised-spaced", "Success ()"),
        ]
    ),
]


@pytest.mark.parametrize("name", [REUSABLE, CHAT])
def test_given_a_ref_check_when_its_structure_is_read_then_nothing_can_disarm_it(name):
    assert ref_check_problems(name) == []


@pytest.mark.parametrize(("name", "mutate", "expected"), REF_CHECK_MUTATIONS)
def test_given_a_disarmed_ref_check_in_a_copy_when_read_then_it_is_reported(
    tmp_path, name, mutate, expected
):
    text = read(name)
    mutated = mutate(name, text)
    assert mutated != text
    (tmp_path / name).write_text(mutated, encoding="utf-8", newline="\n")

    problems = ref_check_problems(name, tmp_path)

    assert [problem for problem in problems if expected in problem], problems


# ── The bash that runs the workflow steps ──────────────────────────────────────────────────────
#
# The scenarios marked NEEDS_BASH run a step's shell text in tmp. On Windows the bash.exe in
# System32 or WindowsApps starts WSL, which these tests never do, and it can come first on PATH, so
# Git Bash is looked for next to git first. Without a usable bash the scenarios skip on a
# developer's machine, and fail when the CI variable is set, where a silent skip would hide them.

WSL_LAUNCHERS = [
    "C:\\Windows\\System32\\bash.exe",
    "C:\\Users\\dev\\AppData\\Local\\Microsoft\\WindowsApps\\bash.exe",
]


def _git_install(tmp_path, git, bash):
    """A fake Git for Windows folder: `git` and `bash` relative to it, each an empty file."""
    root = tmp_path / "Git"
    for relative in (git, bash):
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_bytes(b"")
    return root


@pytest.mark.parametrize("launcher", WSL_LAUNCHERS, ids=["System32", "WindowsApps"])
@pytest.mark.parametrize(
    "git", ["cmd/git.exe", "bin/git.exe", "mingw64/bin/git.exe"], ids=["cmd", "bin", "mingw64"]
)
def test_given_windows_with_the_wsl_launcher_first_on_path_when_bash_is_found_then_git_bash_is_used(
    tmp_path, launcher, git
):
    root = _git_install(tmp_path, git, "usr/bin/bash.exe")
    which = {"git": str(root / git), "bash": launcher}.get

    assert find_bash(which, windows=True) == str(root / "usr" / "bin" / "bash.exe")


def test_given_windows_with_git_bash_only_under_bin_when_bash_is_found_then_it_is_used(tmp_path):
    root = _git_install(tmp_path, "cmd/git.exe", "bin/bash.exe")
    which = {"git": str(root / "cmd" / "git.exe"), "bash": WSL_LAUNCHERS[0]}.get

    assert find_bash(which, windows=True) == str(root / "bin" / "bash.exe")


@pytest.mark.parametrize("launcher", WSL_LAUNCHERS, ids=["System32", "WindowsApps"])
def test_given_windows_with_only_the_wsl_launcher_when_bash_is_found_then_none_is_used(launcher):
    which = {"bash": launcher}.get

    assert find_bash(which, windows=True) is None


def test_given_windows_with_git_but_no_bash_beside_it_when_bash_is_found_then_path_decides(
    tmp_path,
):
    git = tmp_path / "Git" / "cmd" / "git.exe"
    git.parent.mkdir(parents=True)
    git.write_bytes(b"")
    msys = "C:\\msys64\\usr\\bin\\bash.exe"

    assert find_bash({"git": str(git), "bash": msys}.get, windows=True) == msys
    assert find_bash({"git": str(git), "bash": WSL_LAUNCHERS[0]}.get, windows=True) is None


def test_given_a_posix_system_when_bash_is_found_then_the_bash_on_path_is_used():
    asked = []

    def which(name):
        asked.append(name)
        return {"bash": "/usr/bin/bash", "git": "/usr/bin/git"}.get(name)

    assert find_bash(which, windows=False) == "/usr/bin/bash"
    assert asked == ["bash"]


def test_given_no_bash_anywhere_when_bash_is_found_then_none_is_used():
    assert find_bash(lambda name: None, windows=True) is None
    assert find_bash(lambda name: None, windows=False) is None


@pytest.mark.parametrize("value", ["true", "1", "yes"])
def test_given_ci_is_set_when_bash_is_missing_then_the_scenario_fails(value):
    with pytest.raises(pytest.fail.Exception, match="CI"):
        missing_bash({"CI": value})


@pytest.mark.parametrize("environ", [{}, {"CI": ""}, {"CI": "false"}, {"CI": "0"}])
def test_given_ci_is_not_set_when_bash_is_missing_then_the_scenario_skips(environ):
    with pytest.raises(pytest.skip.Exception):
        missing_bash(environ)
