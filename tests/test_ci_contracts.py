"""Feature: every CI variant of the Threatlint job keeps the same contract.

GitHub Actions, Azure Pipelines, Bitbucket Pipelines, GitLab CI/CD and Jenkins each ship their own
copy of the same job. The copies are compared here against ci/threatlint-run.sh (the shared runner)
and the canonical agent registry, so that restructuring one of them cannot move it away from the
others unnoticed.

Each contract is a small checker that reads a variant as text and returns the problems it sees. A
variant that already differs has a row in DRIFT with exactly what it does instead; fixing the
variant means deleting the row. The checkers work on text, not on parsed YAML, because the test
workflow installs pytest only: a check that needs PyYAML would be skipped on every CI run.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import pytest
from test_ci_azure_per_agent_surface import INTERNAL_TEMPLATE, composed_text

ROOT = Path(__file__).resolve().parents[1]
PLACEHOLDER = "<reviewed-commit-sha>"
POSIX_SHELL = pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash"),
    reason="Requires a POSIX shell (the runner targets Linux CI agents)",
)
YAML_KINDS = ("github", "azure", "gitlab", "bitbucket")
CORE = ("agent", "provider", "gate", "fail_on")


@dataclass(frozen=True)
class Variant:
    """One CI file: `traits` pick its contracts, `declares` lists the settings it defaults."""

    name: str
    path: str
    kind: str
    traits: tuple = ()
    declares: tuple = ()

    def text(self):
        # An Azure per-agent pipeline that wraps templates/internal-per-agent-job.yml is read
        # with the template written out in place of its job, as Azure compiles it, so every
        # contract and DRIFT row holds for what the caller runs, not for the wrapper's text.
        if self.kind == "azure":
            return composed_text(ROOT / self.path)
        return (ROOT / self.path).read_text(encoding="utf-8")


# Azure pipelines written before the generic templates: each sends its own prompt to the provider
# API instead of running an agent through templates/threatlint-steps.yml.
LEGACY_REPORT_SLUGS = {
    "api-security": "api",
    "auth-review": "auth",
    "cicd-audit": "cicd",
    "compliance-check": "compliance",
    "dependency-audit": "dep",
    "detect-xshell": "xshell",
    "iac-review": "iac",
    "pr-review": "pr",
    "red-team": "redteam",
    "secrets-scan": "secrets",
    "threat-model": "threat",
}
LEGACY = tuple(f"azure-{stem}" for stem in LEGACY_REPORT_SLUGS)


def _legacy(stem):
    declares = ("provider", "gate", "fail_on")
    traits = ("appsec-artifacts", "literal-mode", "runs-in-checkout")
    return Variant(f"azure-{stem}", f"azure-pipelines/{stem}.yml", "azure", traits, declares)


VARIANTS = [
    Variant(
        "runner",
        "ci/threatlint-run.sh",
        "shell",
        ("names-reports", "runs-claude", "validates-agent"),
        CORE + ("max_turns", "claude_version"),
    ),
    Variant(
        "github-action",
        ".github/actions/threatlint/action.yml",
        "github",
        ("names-reports", "runs-claude", "validates-agent"),
        CORE + ("max_turns",),
    ),
    Variant(
        "github-reusable",
        ".github/workflows/threatlint-reusable.yml",
        "github",
        ("validates-agent",),
        CORE + ("max_turns",),
    ),
    Variant(
        "github-pr-chat",
        ".github/workflows/threatlint-pr-chat.yml",
        "github",
        ("no-agents",),
        ("provider",),
    ),
    Variant(
        "azure-steps",
        "azure-pipelines/templates/threatlint-steps.yml",
        "azure",
        # Its resolve and comment steps run in the default working directory (s/, or s/source with
        # a custom self path: unverified): it holds what the caller checked out there, and it is
        # where the agent (Bash allowed) runs by default.
        ("names-reports", "runs-claude", "validates-agent", "runs-in-checkout"),
        CORE + ("max_turns", "claude_version"),
    ),
    Variant(
        "azure-job",
        "azure-pipelines/templates/threatlint-job.yml",
        "azure",
        (),
        CORE + ("max_turns", "claude_version"),
    ),
    Variant(
        "azure-pr-chat",
        "azure-pipelines/templates/threatlint-pr-chat.yml",
        "azure",
        # Its step runs in the default working directory, which holds whatever the caller checked
        # out there: the documented caller checks out only Threatlint, but nothing enforces it.
        ("no-agents", "runs-in-checkout"),
        ("provider",),
    ),
    Variant(
        "azure-chain-findings",
        "azure-pipelines/chain-findings.yml",
        "azure",
        ("appsec-artifacts",),
        ("provider", "gate", "fail_on"),
    ),
    Variant(
        "azure-auto-fix",
        "azure-pipelines/auto-fix.yml",
        "azure",
        ("appsec-artifacts", "no-agents", "runs-in-checkout"),
    ),
    *(_legacy(stem) for stem in LEGACY_REPORT_SLUGS),
    Variant(
        "bitbucket-example",
        "bitbucket-pipelines/bitbucket-pipelines.example.yml",
        "bitbucket",
        ("runner", "names-reports"),
        ("agent", "gate", "fail_on"),
    ),
    Variant(
        "bitbucket-shared",
        "bitbucket-pipelines/threatlint-shared-pipelines.yml",
        "bitbucket",
        ("runner", "names-reports"),
        ("agent", "gate", "fail_on"),
    ),
    Variant(
        "gitlab-template",
        "gitlab-ci/threatlint.gitlab-ci.yml",
        "gitlab",
        ("runner", "names-reports", "validates-agent"),
        CORE,
    ),
    Variant("gitlab-example", "gitlab-ci/gitlab-ci.example.yml", "gitlab", (), CORE),
    Variant(
        "jenkins-step", "vars/threatlint.groovy", "groovy", ("runner", "validates-agent"), CORE
    ),
    Variant(
        "jenkins-example",
        "jenkins/Jenkinsfile.example",
        "groovy",
        ("runner",),
        ("agent", "gate", "fail_on"),
    ),
]
BY_NAME = {variant.name: variant for variant in VARIANTS}


# --- Reading the variants as text --------------------------------------------------------------


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def nested_blocks(text, key, item=False):
    """Every YAML `key:` (optionally a list item), as (inline value, the lines nested under it).

    With `item`, the block is the rest of the mapping the key sits in: its sibling keys too.
    """
    lines = text.splitlines()
    found = []
    for number, line in enumerate(lines):
        match = re.match(rf"^( *)(- )?(?:{key}):[ \t]*(.*)$", line)
        if not match:
            continue
        column = len(match[1]) + len(match[2] or "")
        block = []
        for following in lines[number + 1 :]:
            if following.strip() and _indent(following) < column + (0 if item else 1):
                break
            block.append(following)
        found.append((match[3].strip(), "\n".join(block)))
    return found


SCRIPT_KEYS = "run|script|bash|pwsh|powershell|before_script|after_script|after-script"


def script_bodies(text, kind):
    """The shell a variant runs: the whole file for shell and Groovy, the script keys for YAML."""
    if kind not in YAML_KINDS:
        return [text]
    bodies = []
    for inline, block in nested_blocks(text, SCRIPT_KEYS):
        # A block scalar indicator (| or >) is YAML syntax, not part of the script.
        first = "" if re.fullmatch(r"[|>][+-]?", inline) else inline
        bodies.append(f"{first}\n{block}")
    return bodies


def code_lines(body):
    """Script lines without blank lines and whole-line comments."""
    stripped = (line.strip() for line in body.splitlines())
    return [line for line in stripped if line and not line.startswith(("#", "//"))]


def child_keys(text, parent):
    """The keys directly under the first `parent:` mapping."""
    for _, block in nested_blocks(text, re.escape(parent)):
        rows = [line for line in block.splitlines() if line.strip()]
        rows = [line for line in rows if not line.lstrip().startswith("#")]
        if not rows:
            continue
        depth = _indent(rows[0])
        keys = (re.match(r" *([\w-]+):", line) for line in rows if _indent(line) == depth)
        return [key[1] for key in keys if key]
    return []


def _scalar(value):
    """A YAML or Groovy scalar as plain text: no quotes, no trailing comment, lists joined."""
    value = re.sub(r"\s+#.*$", "", value).strip()
    if value.startswith("[") and value.endswith("]"):
        value = ",".join(item.strip() for item in value[1:-1].split(","))
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value


SETTING_ALIASES = {
    "agent": ("agent", "agents", "TL_AGENT"),
    "provider": ("provider", "TL_PROVIDER"),
    "gate": ("gate", "gate-mode", "gateMode", "TL_GATE_MODE"),
    "fail_on": ("fail-on", "fail-on-severity", "failOnSeverity", "gateSeverity", "TL_FAIL_ON"),
    "max_turns": ("max-turns", "maxTurns", "TL_MAX_TURNS"),
    "claude_version": ("claudeCodeVersion", "TL_CLAUDE_VERSION"),
}
ALIASES = "|".join(alias for aliases in SETTING_ALIASES.values() for alias in aliases)


def _block_default(block):
    default = re.search(r"(?m)^ *default:[ \t]*(\S.*)$", block)
    return _scalar(default[1]) if default else None


def setting_blocks(text, kind):
    """(name, block) of every Azure parameter and of every GitHub or GitLab input a setting has."""
    if kind == "azure":
        return nested_blocks(text, "name", item=True)
    found = []
    if kind in ("github", "gitlab"):
        for alias in ALIASES.split("|"):
            blocks = nested_blocks(text, re.escape(alias))
            found += [(alias, block) for inline, block in blocks if not inline]
    return found


def _setting(name):
    return next((setting for setting, aliases in SETTING_ALIASES.items() if name in aliases), None)


def declared_options(text, kind):
    """The values a variant allows for a shared setting: Azure `values`, GitLab `options`."""
    options = {}
    for name, block in setting_blocks(text, kind):
        listed = re.search(r"(?m)^ *(?:values|options):[ \t]*\[([^\]\n]*)\]", block)
        if listed and _setting(name):
            options[_setting(name)] = [item.strip() for item in listed[1].split(",")]
    return options


def declared_settings(text, kind):
    """The defaults a variant gives the shared settings, keyed by the setting's canonical name."""
    raw = {}
    for name, block in setting_blocks(text, kind):
        if _block_default(block) is not None:
            raw[name] = _block_default(block)
    if kind == "gitlab":
        # The example passes settings as `inputs:` values; `$[[ ... ]]` pass-throughs do not count.
        for alias, value in re.findall(rf"(?m)^ +({ALIASES}):[ \t]+([^$\s].*)$", text):
            raw[alias] = _scalar(value)
    for name, value in re.findall(r"\$\{(TL_[A-Z_]+):-([^}$\"]+)\}", text):
        raw.setdefault(name, value)
    for name, value in re.findall(r"config\.get\('(\w+)', '([^']*)'\)", text):
        raw[name] = value
    for name, value in re.findall(r"(?m)^\s*(TL_[A-Z_]+)\s*=\s*'([^']*)'", text):
        raw[name] = value
    found = {}
    for setting, aliases in SETTING_ALIASES.items():
        values = [raw[alias] for alias in aliases if alias in raw]
        if values:
            found[setting] = values[0]
    return found


def enumerations(text):
    """Every list of alternatives a file spells out: `a | b`, `(a|b)`, `a|b)` and `[a, b]`."""
    word = r"[A-Za-z][\w-]*"
    lists = [found.split(" | ") for found in re.findall(rf"{word}(?: \| {word})+", text)]
    lists += [found.split("|") for found in re.findall(rf"{word}(?:\|{word})+", text)]
    for found in re.findall(r"(?:values|options): \[([^\]\n]+)\]", text):
        lists.append([item.strip() for item in found.split(",")])
    return lists


# --- Reference data: the shared runner, the agent registry and the mode table -------------------


@cache
def runner_text():
    return BY_NAME["runner"].text()


def runner_vocabulary(text):
    """The values the runner accepts, read from its own `[[ "$TL_X" =~ ^(a|b)$ ]]` checks."""
    checks = dict(re.findall(r'\[\[ "\$(TL_[A-Z_]+)" =~ \^\(([a-z|-]+)\)\$ \]\]', text))
    names = {"gate": "TL_GATE_MODE", "fail_on": "TL_FAIL_ON", "provider": "TL_PROVIDER"}
    return {setting: checks[name].split("|") for setting, name in names.items()}


@cache
def registry():
    path = ROOT / "src" / "threatlint" / "data" / "agent-skills.json"
    return frozenset(json.loads(path.read_text(encoding="utf-8")))


@cache
def mode_agents():
    """appsec_api.py's mode table, which is what the runner resolves an agent ID against."""
    text = (ROOT / ".github" / "scripts" / "appsec_api.py").read_text(encoding="utf-8")
    # Either quote style: the table reads the same whichever one the formatter settles on.
    return dict(re.findall(r"""['"]([a-z][a-z-]+)['"]:\s*['"](appsec-[a-z0-9-]+)['"]""", text))


@cache
def upstream():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    return re.search(r'(?m)^Repository = "https://github\.com/([\w.-]+)/threatlint"', text)[1]


# --- Checkers: each returns the problems it sees, an empty list when the contract holds --------

AGENT_ID = re.compile(r"appsec-[a-z0-9]+(?:-[a-z0-9]+)*")


def agent_ids(text, tool_ids_only=False):
    """The agents a variant names: every appsec-* word, or, for the Azure pipelines that also
    name artifacts and jobs appsec-*, only the SARIF tool and `agents:` lists."""
    if not tool_ids_only:
        return set(AGENT_ID.findall(text))
    named = set(re.findall(r'--tool "?(appsec-[a-z0-9-]+)', text))
    for listed in re.findall(r"agents: \[([^\]\n]*)\]", text):
        named.update(item.strip() for item in listed.split(","))
    return named


def unknown_agents(text, known, tool_ids_only=False, required=True):
    ids = agent_ids(text, tool_ids_only)
    problems = sorted(f"{agent} is not a registered agent" for agent in ids - set(known))
    if required and not ids:
        problems.append("names no agent")
    return problems


def mode_problems(text, modes):
    """A pipeline that passes a literal --mode must label its SARIF with that mode's agent."""
    literal = set(re.findall(r"--mode ([a-z][a-z-]+)", text))
    tools = set(re.findall(r'--tool "?(appsec-[a-z0-9-]+)', text))
    problems = sorted(f"--mode {mode} is not a known mode" for mode in literal - set(modes))
    expected = {modes[mode] for mode in literal if mode in modes}
    if not literal:
        problems.append("passes no literal --mode")
    elif expected != tools:
        problems.append(f"--mode means {sorted(expected)} but --tool says {sorted(tools)}")
    return problems


def vocabulary_problems(text, vocabulary, kind="shell"):
    """Wherever a variant lists gate modes, fail-on levels or providers, it lists the runner's."""
    lists = []
    for listed in enumerations(text):
        overlap = {name: len(set(listed) & set(allowed)) for name, allowed in vocabulary.items()}
        setting = max(overlap, key=overlap.get)
        # One shared word is a coincidence (provider "none"), two make it a list of that setting.
        if overlap[setting] >= 2:
            lists.append((setting, listed))
    # A list attached to the setting by name counts whatever it holds, even a single value.
    lists += [item for item in declared_options(text, kind).items() if item[0] in vocabulary]
    drifted = {
        (setting, "|".join(listed))
        for setting, listed in lists
        if set(listed) != set(vocabulary[setting])
    }
    return sorted(f"{setting}: {listed}" for setting, listed in drifted)


def default_problems(found, expected, declares):
    problems = []
    for setting in declares:
        if setting not in found:
            problems.append(f"{setting}: no default found")
        elif found[setting] != expected[setting]:
            problems.append(f"{setting}: {found[setting]!r} instead of {expected[setting]!r}")
    undeclared = sorted(set(found) - set(declares))
    return problems + [
        f"{setting}: default missing from the variant table" for setting in undeclared
    ]


def agent_pattern_problems(text, reference, required=False):
    """Variants that validate an agent ID themselves use the runner's pattern."""
    patterns = set(re.findall(r"appsec-\[a-z0-9-\]\{\d+,\d+\}", text))
    problems = sorted(f"validates agents with {pattern}" for pattern in patterns - {reference})
    if required and not patterns:
        problems.append("does not validate the agent ID")
    return problems


SEGMENT = r"(?:[\w*-]|\$\{[^}\n]*\}|\$\w+|\$\([\w.]+\))+"
REPORT_PATH = re.compile(rf"(?<![\w.$}})-])(?:({SEGMENT})/)?({SEGMENT})\.(md|sarif)(?![.\w])")
CANONICAL_REPORT = re.compile(r"threatlint-(?:\$TL_AGENT|\$\{TL_AGENT(?::-[\w-]+)?\})|\*")
REPORT_DIRECTORY = "threatlint-reports"


def report_files(text):
    """(directory, base name, extension) of every report or SARIF path a variant spells out."""
    found = REPORT_PATH.findall(text)
    return [
        (folder, base, ext)
        for folder, base, ext in found
        if ext == "sarif" or base.startswith("threatlint-") or "report" in base
    ]


def report_problems(text, names_reports=False, check_directory=True):
    """Reports are threatlint-<agent>.md and .sarif, kept under threatlint-reports/."""
    files = report_files(text)
    odd_names = {f"{base}.{ext}" for _, base, ext in files if not CANONICAL_REPORT.fullmatch(base)}
    problems = sorted(f"names a report {name}" for name in odd_names)
    if names_reports and not any(CANONICAL_REPORT.fullmatch(base) for _, base, _ in files):
        problems.append("names no threatlint-<agent> report")
    if check_directory:
        folders = {folder for folder, _, _ in files} - {REPORT_DIRECTORY}
        problems += sorted(
            f"keeps reports under {folder or 'the working directory'}" for folder in folders
        )
    return problems


def runner_wiring_problems(text):
    """A variant that hands over to the shared runner points it at the pinned checkout, keeps the
    report directory, archives it, and turns warn-mode findings (exit 3) into a soft state."""
    problems = []
    if not re.search(r'bash "?(?:\.threatlint|\$TL_ROOT)/ci/threatlint-run\.sh', text):
        problems.append("does not run ci/threatlint-run.sh from the pinned checkout")
    roots = set(re.findall(r"TL_ROOT\s*[:=]\s*['\"]?([^\s'\"]+)", text))
    if not roots or roots - {".threatlint", "$WORKSPACE/.threatlint"}:
        problems.append(f"TL_ROOT is {sorted(roots)}")
    folders = set(re.findall(r"TL_OUTPUT_DIR\s*[:=]\s*['\"]?([^\s'\"]+)", text))
    if folders != {REPORT_DIRECTORY}:
        problems.append(f"TL_OUTPUT_DIR is {sorted(folders)}")
    if not re.search(r"(?m)(?:artifacts:\s*'|^\s*- )threatlint-reports/(?:\*\*)?(?:'|\s*$)", text):
        problems.append("does not archive threatlint-reports/")
    warn_exits = set(re.findall(r"TL_WARN_EXIT\s*[:=]\s*['\"]?(\d+)", text))
    if not warn_exits:
        problems.append("TL_WARN_EXIT is not set: warn-mode findings leave the step green")
    elif warn_exits != {"3"} or not re.search(r"exit_codes: \[3\]|status == 3", text):
        problems.append(f"TL_WARN_EXIT is {sorted(warn_exits)} or exit 3 is not handled")
    return problems


FETCH = re.compile(
    r'git -C \.threatlint (?:-c "[^"]*" )?fetch (-q --depth 1 )?("[^"]*"|\S+) ("[^"]*"|\S+)'
)


def fetch_problems(text):
    """Threatlint is fetched shallow, over https, at one commit the caller pinned."""
    fetches = FETCH.findall(text)
    problems = [] if fetches else ["no fetch of Threatlint into .threatlint"]
    for shallow, url, ref in fetches:
        url = url.strip('"')
        if not shallow:
            problems.append("the fetch is not `-q --depth 1`")
        if url.startswith("$"):
            if not re.search(r"\^https:|in https://\*\)", text):
                problems.append(f"{url} is not checked to be an https URL")
        elif not url.startswith("https://") or "@" in url:
            problems.append(f"{url} is not a plain https URL")
        variable = re.fullmatch(r'"\$\{?(\w+)[^"]*"', ref)
        if not variable:
            problems.append(f"fetches the literal ref {ref}")
            continue
        name = variable[1]
        checked = re.search(r"\[0-9a-f\]\{40\}", text)
        default = re.search(rf"{name}\s*(?:=|:-)\s*['\"]?{re.escape(PLACEHOLDER)}", text)
        if not checked and not default:
            problems.append(f"{name} has neither a commit SHA check nor the placeholder default")
    if fetches and "checkout -q FETCH_HEAD" not in text:
        problems.append("does not check out FETCH_HEAD")
    if re.search(r"\bgit clone\b", text):
        problems.append("clones a branch instead of fetching one commit")
    return problems


PIN = re.compile(r"[0-9a-f]{40}|<(?:[a-z]+ )?(?:reviewed|full)-commit-sha>")
REF_SOURCES = (
    r"uses:\s*[^\s@]+@(\S+)",
    r"@Library\('[\w-]+@([^']+)'\)",
    r"raw\.githubusercontent\.com/[^/\s]+/[^/\s]+/([^/\s]+)/",
    r"\bref:[ \t]+(<[^>\n]*>|[^\s$]\S*)",
)
REF_DEFAULT = re.compile(r"(?m)^( *)([\w-]*ref):[ \t]*\n(?:\1 +\S.*\n)*?\1 +default:[ \t]*(\S+)")


def moving_refs(text):
    """Refs a variant uses or tells its callers to use (comments count: they get copied) are a
    40-hex commit or the documented placeholder, never a branch or a tag."""
    problems = set()
    for source in REF_SOURCES:
        refs = re.findall(source, text)
        problems.update(f"{ref} is not a commit" for ref in refs if not PIN.fullmatch(ref))
    for _, name, default in REF_DEFAULT.findall(text):
        if not PIN.fullmatch(default):
            problems.add(f"{name} defaults to {default}")
    for invitation in re.findall(r"<[^<>\n]*(?:tag|branch)[^<>\n]*>", text):
        problems.add(f"{invitation} invites a moving ref")
    return sorted(problems)


USES = re.compile(r"(?m)^\s*(?:- )?uses:\s*(\S+)")


def unpinned_actions(text):
    """GitHub actions outside this repository are pinned to a full commit SHA."""
    used = USES.findall(text)
    return sorted(
        {ref for ref in used if not ref.startswith("./") and not re.search(r"@[0-9a-f]{40}$", ref)}
    )


UPSTREAM = re.compile(
    r"(?:github(?:usercontent)?\.com/|uses: |name: |default: )([\w.-]+)/threatlint(?=[/.\s]|$)"
)


def upstream_problems(text, owner):
    """Every variant points its callers at the same upstream repository."""
    owners = set(UPSTREAM.findall(text)) - {owner}
    return sorted(f"points at {other}/threatlint" for other in owners)


SECRET_NAME = re.compile(
    r"(?:[A-Z0-9_]+_)?(?:API_KEY|TOKEN|ACCESSTOKEN|SECRET|PASSWORD|AUTH)(?:_[A-Z0-9_]+)?"
)
EMPTINESS_TEST = re.compile(r'\[ -[nz] "\$\{\w+:-\}" \]')
SECRET_WORDS = r"(?i:key|token|secret|password)"
SECRET_INPUT = rf"(?:inputs|parameters)\.[\w-]*{SECRET_WORDS}[\w-]*"
SECRET_EXPRESSIONS = (
    rf"\$\((?:System\.AccessToken|\w*{SECRET_WORDS}\w*)\)",
    rf"\$\{{\{{\s*(?:secrets\.[\w-]+|github\.token|{SECRET_INPUT})\s*\}}\}}",
)


def secret_exposures(bodies):
    """No script line expands a secret: not into echo, not onto a command line. Testing that a
    secret is set (`[ -n "${NAME:-}" ]`) is the one use a script may make of it."""
    exposed = set()
    for body in bodies:
        for line in code_lines(body):
            line = EMPTINESS_TEST.sub("", line)
            names = re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", line)
            exposed.update(f"${name}" for name in names if SECRET_NAME.fullmatch(name))
            for expression in SECRET_EXPRESSIONS:
                exposed.update(re.findall(expression, line))
    return sorted(exposed)


AZURE_MACROS = "$(Pipeline.Variable) macros"


def interpolations(bodies, text="", kind="github"):
    """Caller values reach scripts through the environment, never by being pasted into them."""
    if kind == "groovy":
        # A double-quoted Groovy string is interpolated before the shell sees it.
        pasted = re.findall(r'(?:(?<![\w.-])sh\s*\(?\s*|script:\s*)("""|")', text)
        return ["a sh step runs a double-quoted (interpolated) script"] if pasted else []
    found = set()
    for body in bodies:
        for line in code_lines(body):
            found.update(re.findall(r"\$\{\{.*?\}\}|\$\[\[.*?\]\]", line))
            # Azure pastes $(Name) macros into the script too; a shell $(command) has no capital.
            if kind == "azure" and re.search(r"\$\([A-Z][\w.]*\)", line):
                found.add(AZURE_MACROS)
    return sorted(found)


def credential_problems(text, kind):
    """The checkout never leaves the job's Git credentials behind for the agent to find."""
    problems = []
    if kind == "github":
        for action, block in nested_blocks(text, "uses", item=True):
            if action.startswith("actions/checkout@") and "persist-credentials: false" not in block:
                problems.append("a checkout does not set persist-credentials: false")
    if kind == "azure":
        for repository, block in nested_blocks(text, "checkout", item=True):
            if re.search(r"persistCredentials:\s*true", block):
                problems.append(f"checkout: {repository} sets persistCredentials: true")
    return problems


def undeclared_references(text, kind):
    """Every parameter, input or secret a template reads is one it declares."""
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    if kind == "azure":
        declared = {name for name, _ in nested_blocks(text, "name")}
        used = set(re.findall(r"parameters\.(\w+)", code))
        return sorted(f"parameters.{name}" for name in used - declared)
    if kind == "gitlab":
        used = set(re.findall(r"\$\[\[\s*inputs\.([\w-]+)\s*\]\]", code))
        return sorted(f"inputs.{name}" for name in used - set(child_keys(text, "inputs")))
    missing = set()
    for scope in ("inputs", "secrets"):
        used = set(re.findall(rf"\b{scope}\.([\w-]+)", code))
        missing.update(f"{scope}.{name}" for name in used - set(child_keys(text, scope)))
    return sorted(missing)


SCRIPT_ROOTS = ('"$TL_ROOT/', '"$TL_SCRIPTS/', ".threatlint/")


def script_root_problems(text):
    """Threatlint's helper scripts run from the pinned Threatlint checkout, not from the caller's
    repository, which has no .github/scripts of its own."""
    # Options such as -E may come before the script: `python3 -E "$TL_ROOT/x.py"` is read too.
    scripts = set(re.findall(r"python3(?:[ \t]+-[A-Za-z]+)*[ \t]+(\"?[^\s\"]+\.py)", text))
    return sorted(f"runs {script}" for script in scripts if not script.startswith(SCRIPT_ROOTS))


# The first line of a program that python3 reads from stdin or from -c in the caller's checkout.
# For such a program Python puts the working directory first on sys.path, so without this line a
# module the checkout holds (anthropic.py, subprocess.py, json.py, ...) runs in place of the real
# one, with the step's API key or token within reach.
CHECKOUT_GUARD = (
    "import os, sys; sys.path[:] = [p for p in sys.path if p and not"
    " (os.path.realpath(p) + os.sep).startswith(os.path.realpath('.') + os.sep)]"
)
# Every python3 command, python3.12 and the like too; its arguments are read as shell words.
PYTHON3 = re.compile(r"(?<![\w.-])python3(?:\.\d+)?(?![\w.-])")
# A redirection with its optional file descriptor: `<<'PY'`, `<<<`, `> out.json`, `2>/dev/null`.
REDIRECTION = re.compile(r"\d*(?:<<<|<<-|<<|<>|>>|>&|<&|>\||<|>)|&>>?")
# Outside quotes, these end a simple command (a pipe, a list, a subshell, a backtick, the line) or
# a word.
COMMAND_END = frozenset("|&;()`\n")
WORD_END = frozenset(" \t\n|&;()<>`")
STDIN_PROBLEM = "a python3 - program can import modules from the caller's checkout"
INLINE_PROBLEM = "a python3 -c program can import modules from the caller's checkout"


def _word(text, at):
    """The shell word that starts at `at`, its quotes and escapes removed, and where it ends."""
    value = []
    while at < len(text):
        char = text[at]
        if text.startswith("\\\n", at):
            at += 2  # a continued line
        elif char == "\\":
            value.append(text[at + 1 : at + 2])
            at += 2
        elif char == "'":
            end = text.find("'", at + 1)
            end = len(text) if end < 0 else end
            value.append(text[at + 1 : end])
            at = end + 1
        elif char == '"':
            at += 1
            while at < len(text) and text[at] != '"':
                if text.startswith("\\\n", at):
                    at += 2
                    continue
                if text[at] == "\\" and text[at + 1 : at + 2] in ("$", "`", '"', "\\"):
                    at += 1
                value.append(text[at])
                at += 1
            at += 1
        elif text.startswith("$(", at):
            start, depth = at, 0
            while at < len(text):
                depth += {"(": 1, ")": -1}.get(text[at], 0)
                if text[at] == ")" and depth == 0:
                    break
                at += 1
            value.append(text[start : at + 1])
            at += 1
        elif char in WORD_END:
            break
        else:
            value.append(char)
            at += 1
    return "".join(value), at


def _command(text, at):
    """The words and redirections (operator, target, end) of the simple command at `at`, up to
    the first operator, comment or line end outside quotes, and where it stops."""
    words, redirections = [], []
    while at < len(text):
        redirection = REDIRECTION.match(text, at)
        if text[at] in " \t":
            at += 1
        elif text.startswith("\\\n", at):
            at += 2
        elif redirection:
            at = redirection.end()
            while at < len(text) and text[at] in " \t":
                at += 1
            target, at = _word(text, at)
            redirections.append((redirection[0].lstrip("0123456789"), target, at))
        elif text[at] in COMMAND_END or text[at] == "#":
            break
        else:
            word, at = _word(text, at)
            words.append(word)
    return words, redirections, at


def _program(arguments):
    """Where python3 with these arguments reads its program: ("c", code), ("stdin", ""), or
    (None, "") for a script by path, a module (-m), no program (-V, --help) or -I.

    Options are read from left to right as Python reads them: the letters after c, m, W or X in a
    cluster are that option's value, and -W and -X take the next word when nothing is attached."""
    isolated = False
    at = 0
    while at < len(arguments):
        word = arguments[at]
        if word == "-" or (word == "--" and at + 1 == len(arguments)):
            break
        if word.startswith("--") or not word.startswith("-"):
            plain = word in ("--version", "--help", "--help-env", "--help-xoptions", "--help-all")
            if word.startswith("--") and not plain and word != "--":
                at += 2 if word == "--check-hash-based-pycs" else 1
                continue
            return None, ""  # a script by path, or no program at all
        for column, letter in enumerate(word[1:], start=2):
            value = word[column:]
            if letter == "c":
                code = value or (arguments[at + 1] if at + 1 < len(arguments) else "")
                return (None, "") if isolated else ("c", code)
            if letter in "mVh?":
                return None, ""
            if letter in "WX":
                at += 0 if value else 1
                break
            isolated = isolated or letter == "I"
        at += 1
    return (None, "") if isolated else ("stdin", "")


def _heredoc(text, start, delimiter):
    """The heredoc body that starts at `start`, up to the line that holds only the delimiter,
    and where that line ends."""
    body = []
    while start < len(text):
        stop = text.find("\n", start)
        stop = len(text) if stop < 0 else stop
        line, start = text[start:stop], stop + 1
        if line.strip() == delimiter:
            break
        body.append(line)
    return "\n".join(body), min(start, len(text))


def _in_comment(prefix):
    """Whether a `#` that starts a word, outside quotes, comes before the end of `prefix`."""
    quote = None
    for column, char in enumerate(prefix):
        if quote:
            quote = None if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char == "#" and (column == 0 or prefix[column - 1] in " \t"):
            return True
    return False


# An import statement, the only kind that may follow the guard on its line: `import a.b as c, d`
# or `from a.b import c as d, e`.
_IMPORTED = r"[\w.]+(?:\s+as\s+\w+)?"
IMPORT_STATEMENT = re.compile(
    rf"import\s+{_IMPORTED}(?:\s*,\s*{_IMPORTED})*"
    r"|from\s+[\w.]+\s+import\s+\w+(?:\s+as\s+\w+)?(?:\s*,\s*\w+(?:\s+as\s+\w+)?)*"
)


def _guarded(program):
    """The program's first line of code is the guard, alone or followed on its line by `;` and
    import statements only. Anything else there could put the checkout back: `<GUARD> + ['']`,
    `<GUARD> if 0 else list(sys.path)`, `; sys.path.insert(0, '')`, or the same through an alias,
    `; import sys as s; s.path.insert(0, '')`.

    The checker catches such accidental forms on the guard's own line. It trusts the
    repository's authors, who review every change to these files, about the lines after it: a
    later `sys.path.insert(0, '')` is not looked for (a SOUND case records that limit)."""
    code = [line.strip() for line in program.splitlines() if line.strip()]
    if not code or not code[0].startswith(CHECKOUT_GUARD):
        return False
    rest = code[0][len(CHECKOUT_GUARD) :].strip()
    if not rest:
        return True
    statements = [statement.strip() for statement in rest.split(";")]
    return statements[0] == "" and all(
        IMPORT_STATEMENT.fullmatch(statement) for statement in statements[1:] if statement
    )


def checkout_program_problems(text):
    """Every program python3 reads from stdin (`python3 -`, `python3 <<X`, a pipe, a file, a
    here-string) or from -c in the caller's checkout first takes the checkout off sys.path, or
    runs under -I, so that the modules it imports cannot come from there. A script run by path
    (sys.path[0] is its own folder) and -m (P1-7's rule) are not this checker's.

    Each python3 on a line is read, continued lines joined, as far as the next operator outside
    quotes; the text of a -c program and the body of a python3 heredoc are Python, not commands.
    Each unguarded program is one problem."""
    problems, read_until, python_bodies = [], 0, []
    for match in PYTHON3.finditer(text):
        start = match.start()
        if start < read_until or any(first <= start < last for first, last in python_bodies):
            continue
        if _in_comment(text[text.rfind("\n", 0, start) + 1 : start]):
            continue
        words, redirections, read_until = _command(text, match.end())
        stdin = None
        for operator, target, end in redirections:
            if operator in ("<<", "<<-"):
                newline = text.find("\n", end)
                body_start = len(text) if newline < 0 else newline + 1
                stdin, body_end = _heredoc(text, body_start, target)
                python_bodies.append((body_start, body_end))
            elif operator == "<<<":
                stdin = target
            elif operator == "<":
                stdin = None  # a file, which is no guarded program either
        kind, code = _program(words)
        if kind == "c" and not _guarded(code):
            problems.append(INLINE_PROBLEM)
        elif kind == "stdin" and not (stdin and _guarded(stdin)):
            problems.append(STDIN_PROBLEM)
    return sorted(problems)


def tool_problems(text, reference, required=False):
    """The agent gets the same read-only tool list wherever Claude Code is started."""
    tools = set(re.findall(r'--allowedTools "([^"]*)"', text))
    problems = sorted(f"allows {listed}" for listed in tools - {reference})
    if required and not tools:
        problems.append("passes no --allowedTools")
    return problems


UNVERIFIED_PARENT = re.compile(r"git rev-parse (?!--quiet --verify )[^\n|)]*HEAD~1")


def diff_base_problems(text):
    """A script that falls back to the previous commit asks git to verify it, quietly.

    A clone holding one commit has no HEAD~1. Plain `git rev-parse HEAD~1` then prints the
    unresolved "HEAD~1" before it fails, so `|| echo "$head"` adds the head to it and the diff
    base is two lines. With `--quiet --verify` git prints nothing and the fallback stands alone.
    """
    unverified = UNVERIFIED_PARENT.search(text)
    return ["falls back to HEAD~1 without --quiet --verify"] if unverified else []


# A step that runs the model, or prints model, report or caller text. Azure runs every logging
# command a step prints, so a `##vso[task.setvariable ...]` line in that text would change a job
# variable for every later step (TL_ROOT, the report, the gate).
SPEAKS_FOR_OTHERS = re.compile(
    r"anthropic\.Anthropic\(|@anthropic-ai/claude-code|threatlint detect-xshell"
    r"|python3(?:[ \t]+-[A-Za-z]+)*[ \t]+\"?\S*(?:appsec_api|gate_report|threatlint_chat)\.py"
)
SETTABLE = re.compile(r"(?m)^( *)target:[ \t]*\n(?:\1 +\S.*\n)*?\1 +settableVariables:")
# settableVariables limits only ##vso[task.setvariable]; restricted mode refuses most other
# logging commands (artifact uploads, endpoints and the like) for the step.
RESTRICTED = re.compile(
    r"(?m)^( *)target:[ \t]*\n(?:\1 +\S.*\n)*?\1 +commands:[ \t]*restricted(?:[ \t]+#.*)?$"
)


def settable_problems(text):
    """An Azure step that runs the model or prints its, the report's or a caller's text names the
    variables it may set (`target: settableVariables:`), none where it sets none, and runs in
    restricted mode (`target: commands: restricted`)."""
    problems = []
    for inline, block in nested_blocks(text, "script|bash", item=True):
        if not SPEAKS_FOR_OTHERS.search(f"{inline}\n{block}"):
            continue
        name = re.search(r"(?m)^ *displayName:[ \t]*(\S.*)$", block)
        name = _scalar(name[1]) if name else "a step"
        if not SETTABLE.search(block):
            problems.append(f"{name} can set any variable")
        if not RESTRICTED.search(block):
            problems.append(f"{name} may run any logging command")
    return problems


# --- Contracts: which variants each applies to, and its checker --------------------------------


def _has(trait):
    return lambda variant: trait in variant.traits


def _kind(*kinds):
    return lambda variant: variant.kind in kinds


def _everywhere(variant):
    return True


def _runner_settings():
    return declared_settings(runner_text(), "shell")


def _agents(variant, text):
    tool_ids_only = "appsec-artifacts" in variant.traits
    return unknown_agents(text, registry(), tool_ids_only, "no-agents" not in variant.traits)


def _defaults(variant, text):
    found = declared_settings(text, variant.kind)
    return default_problems(found, _runner_settings(), variant.declares)


def _reports(variant, text):
    # The runner writes to "$output", TL_OUTPUT_DIR resolved; its default is pinned further down.
    return report_problems(text, "names-reports" in variant.traits, variant.name != "runner")


def _agent_pattern(variant, text):
    reference = re.search(r"appsec-\[a-z0-9-\]\{\d+,\d+\}", runner_text())[0]
    return agent_pattern_problems(text, reference, "validates-agent" in variant.traits)


def _script_root(variant, text):
    problems = script_root_problems(text)
    if "runs-in-checkout" in variant.traits:
        # Its scripts run in the caller's checkout: inline programs must not import from it.
        problems += checkout_program_problems(text)
    return problems


def _tools(variant, text):
    reference = re.search(r'--allowedTools "([^"]*)"', runner_text())[1]
    return tool_problems(text, reference, "runs-claude" in variant.traits)


CONTRACTS = {
    "agents": (_everywhere, _agents),
    "modes": (_has("literal-mode"), lambda v, text: mode_problems(text, mode_agents())),
    "vocabulary": (
        _everywhere,
        lambda v, text: vocabulary_problems(text, runner_vocabulary(runner_text()), v.kind),
    ),
    "defaults": (_everywhere, _defaults),
    "agent-pattern": (_everywhere, _agent_pattern),
    "reports": (_everywhere, _reports),
    "runner-wiring": (_has("runner"), lambda v, text: runner_wiring_problems(text)),
    "fetch": (_has("runner"), lambda v, text: fetch_problems(text)),
    "refs": (_everywhere, lambda v, text: moving_refs(text)),
    "actions": (_kind("github"), lambda v, text: unpinned_actions(text)),
    "upstream": (_everywhere, lambda v, text: upstream_problems(text, upstream())),
    "secrets": (_everywhere, lambda v, text: secret_exposures(script_bodies(text, v.kind))),
    "env-only": (
        _kind("groovy", *YAML_KINDS),
        lambda v, text: interpolations(script_bodies(text, v.kind), text, v.kind),
    ),
    "credentials": (_kind("github", "azure"), lambda v, text: credential_problems(text, v.kind)),
    "declared": (
        _kind("github", "azure", "gitlab"),
        lambda v, text: undeclared_references(text, v.kind),
    ),
    "script-root": (_everywhere, _script_root),
    "tools": (_everywhere, _tools),
    "diff-base": (_everywhere, lambda v, text: diff_base_problems(text)),
    "settable": (_kind("azure"), lambda v, text: settable_problems(text)),
}
CASES = [
    (variant.name, contract)
    for variant in VARIANTS
    for contract, (applies, _) in CONTRACTS.items()
    if applies(variant)
]

# --- Known drift --------------------------------------------------------------------------------
# (variant, contract) -> exactly what the checker reports today, which is what the variant does
# instead of the contract. Fix the variant, then delete its row: a row that no longer matches
# fails the suite, so the table cannot go stale.

DRIFT = {
    # GitHub Actions and Azure Pipelines write the report to the agent's temp directory and
    # publish it as a build artifact; only the runner-based variants use threatlint-reports/.
    ("github-action", "reports"): ["keeps reports under $RUNNER_TEMP"],
    ("azure-steps", "reports"): ["keeps reports under $AGENT_TEMPDIRECTORY"],
    # The threatlint-repository input defaults of the reusable workflow and PR chat still name
    # InfoSec-Actions/threatlint, a functional value that owner decision 4 (a) keeps; the usage
    # notes, like pyproject.toml and the other variants, name h0p3sf4ll/threatlint.
    ("github-reusable", "upstream"): ["points at InfoSec-Actions/threatlint"],
    ("github-pr-chat", "upstream"): ["points at InfoSec-Actions/threatlint"],
    # The usage note pins the repository resource to a tag; the README says a commit SHA.
    ("azure-job", "refs"): ["refs/tags/<version> is not a commit"],
    # The import note offers a tag or a branch, and the step accepts any ref in THREATLINT_REF
    # without checking that it is a commit SHA.
    ("bitbucket-shared", "refs"): ["<reviewed-tag-or-branch> invites a moving ref"],
    ("bitbucket-shared", "fetch"): [
        "THREATLINT_REF has neither a commit SHA check nor the placeholder default"
    ],
    # Bitbucket has no "passed with warnings" state, so both files leave TL_WARN_EXIT at 0.
    ("bitbucket-example", "runner-wiring"): [
        "TL_WARN_EXIT is not set: warn-mode findings leave the step green"
    ],
    ("bitbucket-shared", "runner-wiring"): [
        "TL_WARN_EXIT is not set: warn-mode findings leave the step green"
    ],
    # GitLab does not offer github-models, which the runner accepts.
    ("gitlab-template", "vocabulary"): ["provider: claude|openai"],
    # A boolean-typed input pasted into after_script; GitLab rejects anything but true or false.
    ("gitlab-template", "env-only"): ["$[[ inputs.comment ]]"],
    # PR chat goes through appsec_api.py, which also knows lmstudio; the runner does not.
    ("azure-pr-chat", "vocabulary"): ["provider: claude|openai|github-models|lmstudio"],
    # The allowedAuthors check reads the comment's author with `python3 -c` in the default working
    # directory, with SYSTEM_ACCESSTOKEN and the provider keys in its env, so a json.py there runs
    # first. Owner: the package isolation's P1-7b, which gives this line -I.
    ("azure-pr-chat", "script-root"): [INLINE_PROBLEM],
    # The reply step runs threatlint_chat.py, which prints the model's answer, with no restriction
    # on the variables it may set or the logging commands it may run. Owner: the decision-9 Part 1
    # package (P1-7b), which owns this template; the per-agent pipelines and the steps template
    # already restrict theirs.
    ("azure-pr-chat", "settable"): [
        "Threatlint: reply to PR comment can set any variable",
        "Threatlint: reply to PR comment may run any logging command",
    ],
    # The detector's own threshold has no "low", and provider "none" runs the detector alone.
    ("azure-detect-xshell", "vocabulary"): [
        "fail_on: none|medium|high|critical",
        "provider: claude|openai|github-models|none",
    ],
    # Red team is advisory: its gate is off unless the caller sets gateSeverity.
    ("azure-red-team", "defaults"): ["fail_on: '' instead of 'high'"],
}
for _name in LEGACY:
    _slug = LEGACY_REPORT_SLUGS[_name.removeprefix("azure-")]
    # They gate on gateSeverity, an upper-case level with no "none", defaulting to CRITICAL
    # (README, "Existing per-agent templates"); the generic templates use failOnSeverity: high.
    DRIFT.setdefault((_name, "defaults"), ["fail_on: 'CRITICAL' instead of 'high'"])
    # Reports are appsec-<slug>-report.md and appsec-<slug>.sarif in the agent temp directory,
    # spelled $(Agent.TempDirectory) where Azure reads it and $AGENT_TEMPDIRECTORY in scripts.
    DRIFT[(_name, "reports")] = [
        f"names a report appsec-{_slug}-report.md",
        f"names a report appsec-{_slug}.sarif",
        "keeps reports under $(Agent.TempDirectory)",
        "keeps reports under $AGENT_TEMPDIRECTORY",
    ]


# --- The contracts, one scenario per variant and contract ---------------------------------------


@pytest.mark.parametrize("name, contract", CASES, ids=[":".join(case) for case in CASES])
def test_given_a_ci_variant_when_a_contract_is_checked_then_only_recorded_drift_shows(
    name, contract
):
    variant = BY_NAME[name]
    _, check = CONTRACTS[contract]
    recorded = DRIFT.get((name, contract), [])

    problems = check(variant, variant.text())

    stale = recorded and not problems
    hint = "delete the DRIFT row" if stale else "fix the variant or record the drift"
    assert problems == recorded, f"{variant.path} against '{contract}': {hint}"


def test_given_the_drift_table_when_read_then_every_row_is_a_contract_that_is_checked():
    unchecked = sorted(set(DRIFT) - set(CASES))

    assert unchecked == []
    assert all(DRIFT.values()), "an empty row excuses nothing: delete it"


def test_given_the_ci_folders_when_listed_then_every_file_is_a_variant_under_contract():
    patterns = (
        ".github/actions/*/action.yml",
        "azure-pipelines/**/*.yml",
        "bitbucket-pipelines/*.yml",
        "gitlab-ci/*.yml",
        "jenkins/Jenkinsfile*",
        "vars/*.groovy",
        "ci/*.sh",
    )
    found = (path for pattern in patterns for path in ROOT.glob(pattern))
    on_disk = {path.relative_to(ROOT).as_posix() for path in found}

    listed = {variant.path for variant in VARIANTS}

    # A new CI file joins the table, and so every contract, before it ships. The internal
    # per-agent template is the one exception: no caller names it, and every contract reads it
    # through each wrapper that composes it (next scenario). The two reusable workflows are
    # variants that live outside the folders searched above.
    reusable_workflows = {
        ".github/workflows/threatlint-reusable.yml",
        ".github/workflows/threatlint-pr-chat.yml",
    }
    assert on_disk == (listed - reusable_workflows) | {INTERNAL_PATH}
    assert len(BY_NAME) == len(VARIANTS), "variant names must be unique"


# --- Usage notes, caller documents and examples -------------------------------------------------
# Owner decision 4 (a): the usage notes, the caller documents and the examples send callers to the
# upstream that pyproject.toml names. Two functional values stay on another repository until the
# owner decides them: the threatlint-repository input defaults of the reusable workflow and of PR
# chat, and the ci-templates.md row that documents those defaults. They are found by where they
# are, not by what they say, and a location that is gone fails.

USAGE_FILES = (
    ".github/actions/threatlint/action.yml",
    ".github/workflows/threatlint-reusable.yml",
    ".github/workflows/threatlint-pr-chat.yml",
    "azure-pipelines/README.md",
    "azure-pipelines/templates/threatlint-job.yml",
    "docs/ci-templates.md",
)
EXAMPLES = "docs/examples/*.yml"
DEFAULT_INPUTS = {
    ".github/workflows/threatlint-reusable.yml": "threatlint-repository",
    ".github/workflows/threatlint-pr-chat.yml": "threatlint-repository",
}
DEFAULT_ROWS = {"docs/ci-templates.md": "| `threatlint-repository` / `threatlint-ref` |"}
# A repository named after a GitHub host, a uses:, name: or default: key, or an opening backtick;
# a path such as .github/actions/threatlint or gitlab-ci/threatlint.gitlab-ci.yml is not one.
REPOSITORY_MENTION = re.compile(
    r"(?:github(?:usercontent)?\.com/|(?:uses|name|default):[ \t]+|`)"
    r"([\w.-]+)/threatlint(?=/|\.git\b(?!-)|@|[\s`]|$)"
)


def input_default_line(text, name):
    """The line number of the default: of the input called name, or None."""
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if line.strip() != f"{name}:":
            continue
        indent = len(line) - len(line.lstrip())
        for inner_number, inner in enumerate(lines[number:], number + 1):
            if inner.strip() and len(inner) - len(inner.lstrip()) <= indent:
                break
            if inner.strip().startswith("default:"):
                return inner_number
    return None


def functional_lines(path, text):
    """The lines of path that hold or document a functional repository default."""
    found = set()
    if path in DEFAULT_INPUTS:
        number = input_default_line(text, DEFAULT_INPUTS[path])
        found |= {number} if number else set()
    if path in DEFAULT_ROWS:
        found |= {
            number
            for number, line in enumerate(text.splitlines(), 1)
            if line.startswith(DEFAULT_ROWS[path])
        }
    return found


def repository_mentions(text):
    """(line, owner) for every repository text names, in order."""
    return [
        (number, owner)
        for number, line in enumerate(text.splitlines(), 1)
        for owner in REPOSITORY_MENTION.findall(line)
    ]


def other_repositories(path, text, owner):
    """Mentions of a repository other than owner/threatlint outside the functional lines."""
    allowed = functional_lines(path, text)
    return [
        (number, f"{other}/threatlint")
        for number, other in repository_mentions(text)
        if other != owner and number not in allowed
    ]


def test_given_usage_text_when_repositories_are_read_then_only_repository_mentions_count():
    text = (
        "#   - uses: SomeOrg/threatlint/.github/actions/threatlint@<sha>\n"
        "      name: SomeOrg/threatlint\n"
        "git clone https://github.com/Other/threatlint.git\n"
        "  - remote: https://raw.githubusercontent.com/Third/threatlint/<sha>/gitlab-ci/x.yml\n"
        "| `threatlint-repository` | `Fourth/threatlint` |\n"
        "See `gitlab-ci/threatlint.gitlab-ci.yml`, `.github/actions/threatlint/action.yml`,\n"
        "`src/threatlint` is a path too, and so is ./.github/actions/threatlint.\n"
    )
    assert repository_mentions(text) == [
        (1, "SomeOrg"),
        (2, "SomeOrg"),
        (3, "Other"),
        (4, "Third"),
        (5, "Fourth"),
        (7, "src"),
    ]


def test_given_a_workflow_default_when_other_repositories_are_listed_then_only_it_is_excused():
    text = (
        "#       uses: SomeOrg/threatlint/.github/workflows/x.yml@<sha>\n"
        "      threatlint-repository:\n"
        "        description: Repository that hosts Threatlint.\n"
        "        type: string\n"
        "        default: SomeOrg/threatlint\n"
        "      threatlint-mirror:\n"
        "        default: SomeOrg/threatlint\n"
    )
    path = ".github/workflows/threatlint-reusable.yml"
    assert functional_lines(path, text) == {5}
    assert other_repositories(path, text, "upstream") == [
        (1, "SomeOrg/threatlint"),
        (7, "SomeOrg/threatlint"),
    ]
    assert other_repositories("docs/examples/x.yml", text, "upstream") == [
        (1, "SomeOrg/threatlint"),
        (5, "SomeOrg/threatlint"),
        (7, "SomeOrg/threatlint"),
    ]


def test_given_the_usage_notes_documents_and_examples_when_read_then_they_name_only_the_upstream():
    owner = upstream()
    examples = sorted(path.relative_to(ROOT).as_posix() for path in ROOT.glob(EXAMPLES))
    assert examples
    texts = {path: (ROOT / path).read_text(encoding="utf-8") for path in (*USAGE_FILES, *examples)}

    others = {path: other_repositories(path, text, owner) for path, text in texts.items()}
    silent = [
        path
        for path, text in texts.items()
        if owner not in {named for _, named in repository_mentions(text)}
    ]

    assert {path: found for path, found in others.items() if found} == {}
    assert silent == []


def test_given_the_caller_examples_when_their_refs_are_read_then_each_is_a_commit_or_placeholder():
    # The examples are not variants, so no refs contract reads them; callers copy them as they are.
    examples = sorted(path.relative_to(ROOT).as_posix() for path in ROOT.glob(EXAMPLES))
    assert examples

    moving = {path: moving_refs((ROOT / path).read_text(encoding="utf-8")) for path in examples}

    assert {path: found for path, found in moving.items() if found} == {}


def test_given_the_functional_repository_defaults_when_located_then_each_is_where_it_is_listed():
    located = {
        path: functional_lines(path, (ROOT / path).read_text(encoding="utf-8"))
        for path in {*DEFAULT_INPUTS, *DEFAULT_ROWS}
    }

    assert {path: len(lines) for path, lines in located.items()} == {path: 1 for path in located}


INTERNAL_PATH = f"azure-pipelines/{INTERNAL_TEMPLATE}"
WRAPPERS = (
    "azure-api-security",
    "azure-auth-review",
    "azure-cicd-audit",
    "azure-compliance-check",
    "azure-dependency-audit",
    "azure-iac-review",
    "azure-red-team",
    "azure-secrets-scan",
)


def test_given_the_internal_per_agent_template_when_a_wrapper_is_read_then_each_contract_sees_the_whole_job():
    template = (ROOT / INTERNAL_PATH).read_text(encoding="utf-8")
    job = template[template.index("\njobs:\n") :]

    wrappers = [
        variant
        for variant in VARIANTS
        if f"- template: {INTERNAL_TEMPLATE}" in (ROOT / variant.path).read_text(encoding="utf-8")
    ]

    assert [variant.name for variant in wrappers] == list(WRAPPERS)
    for variant in wrappers:
        composed = variant.text()
        # Each contract sees the whole job: every line of the template, the expressions filled in.
        assert composed != (ROOT / variant.path).read_text(encoding="utf-8")
        assert composed.count("\n") > job.count("\n"), variant.name
        assert "${{ parameters.jobName }}" not in composed, variant.name
        assert 'python3 "$TL_ROOT/.github/scripts/appsec_api.py" \\\n' in composed, variant.name


def test_given_the_chain_findings_wrapper_when_it_hands_on_its_defaults_then_the_job_allows_them():
    wrapper = BY_NAME["azure-chain-findings"]
    allowed = declared_options(BY_NAME["azure-job"].text(), "azure")

    defaults = declared_settings(wrapper.text(), "azure")

    # The wrapper passes these straight to templates/threatlint-job.yml, which lists the values
    # it accepts. A default outside that list is a pipeline that cannot start as documented.
    assert set(wrapper.declares) == set(allowed)
    outside = {name: value for name, value in defaults.items() if value not in allowed[name]}
    assert outside == {}
    # It lists the same values itself, so a wrong one is refused here, under the wrapper's name.
    assert declared_options(wrapper.text(), "azure") == allowed


# --- The reference the variants are held to ------------------------------------------------------


def test_given_the_shared_runner_when_its_checks_are_read_then_the_vocabulary_is_as_documented():
    vocabulary = runner_vocabulary(runner_text())

    assert vocabulary == {
        "gate": ["warn", "fail"],
        "fail_on": ["none", "low", "medium", "high", "critical"],
        "provider": ["claude", "openai", "github-models"],
    }


def test_given_the_shared_runner_when_its_defaults_are_read_then_they_are_as_documented():
    settings = _runner_settings()

    assert settings == {
        "agent": "appsec-code-reviewer",
        "provider": "claude",
        "gate": "warn",
        "fail_on": "high",
        "max_turns": "25",
        "claude_version": "2.1.302",
    }
    assert "${TL_OUTPUT_DIR:-threatlint-reports}" in runner_text()
    # Warn mode stays green unless the caller (GitLab, Jenkins) asks for a soft-failure exit code.
    assert "${TL_WARN_EXIT:-0}" in runner_text()


def test_given_the_agent_registry_when_compared_with_the_runner_modes_then_the_agents_match():
    modes = mode_agents()

    assert set(modes.values()) == set(registry())
    assert len(modes) == len(registry()), "one mode per agent"
    assert "appsec-code-reviewer" in registry(), "the default agent of every variant"


WORKFLOWS = sorted(
    path.relative_to(ROOT).as_posix()
    for pattern in (".github/workflows/*.yml", ".github/actions/*/action.yml")
    for path in ROOT.glob(pattern)
)


@pytest.mark.parametrize("path", WORKFLOWS)
def test_given_a_github_workflow_when_its_actions_are_listed_then_each_is_pinned_to_a_commit(path):
    text = (ROOT / path).read_text(encoding="utf-8")

    assert unpinned_actions(text) == []


def test_given_the_github_workflows_when_read_together_then_the_pin_check_had_actions_to_check():
    texts = [(ROOT / path).read_text(encoding="utf-8") for path in WORKFLOWS]

    used = [ref for text in texts for ref in USES.findall(text)]

    assert len(used) >= len(WORKFLOWS)
    assert any(ref.startswith("anthropics/claude-code-action@") for ref in used)


def _parsed_scripts(node):
    """Every script string in a parsed YAML document, found by key the way script_bodies does."""
    if isinstance(node, dict):
        for key, value in node.items():
            items = value if isinstance(value, list) else [value]
            if key in SCRIPT_KEYS.split("|"):
                yield from (item for item in items if isinstance(item, str))
            else:
                yield from _parsed_scripts(value)
    elif isinstance(node, list):
        for item in node:
            yield from _parsed_scripts(item)


YAML_VARIANTS = [variant.name for variant in VARIANTS if variant.kind in YAML_KINDS]
SCRIPTLESS = ("azure-job", "azure-chain-findings", "gitlab-example")


@pytest.mark.parametrize("name", YAML_VARIANTS)
def test_given_a_yaml_variant_when_parsed_then_the_text_reader_saw_every_script_line(name):
    yaml = pytest.importorskip("yaml")
    variant = BY_NAME[name]
    seen = "\n".join(script_bodies(variant.text(), variant.kind))

    documents = list(yaml.safe_load_all(variant.text()))
    parsed = [script for document in documents for script in _parsed_scripts(document)]

    # The secret and interpolation checks read scripts as text. A line PyYAML sees and the text
    # reader does not would be a line nothing checks.
    missed = [line for script in parsed for line in code_lines(script) if line not in seen]
    assert missed == []
    assert bool(parsed) != (name in SCRIPTLESS)


def _dry_run(tmp_path, commits=2, **variables):
    """ci/threatlint-run.sh up to its plan line, in a throwaway repository, calling no model."""
    repo = tmp_path / f"source-{commits}"
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    env.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
    if not repo.exists():
        repo.mkdir()
        git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.test"]
        subprocess.run([*git, "init", "-q", "-b", "main"], check=True, env=env, capture_output=True)
        for number in range(commits):
            commit = ["commit", "-q", "--allow-empty", "-m", f"commit {number}"]
            subprocess.run([*git, *commit], check=True, env=env, capture_output=True)
    env.update({"TL_ROOT": str(ROOT), "TL_SOURCE": str(repo), "TL_DRY_RUN": "1"})
    env.update({"TL_OUTPUT_DIR": str(tmp_path / "out"), **variables})
    runner = str(ROOT / "ci" / "threatlint-run.sh")
    return subprocess.run(["bash", runner], capture_output=True, text=True, env=env, cwd=repo)


@POSIX_SHELL
def test_given_each_documented_value_when_the_runner_plans_a_run_then_it_accepts_only_those(
    tmp_path,
):
    vocabulary = runner_vocabulary(runner_text())

    for provider in vocabulary["provider"]:
        result = _dry_run(tmp_path, TL_PROVIDER=provider)
        assert result.returncode == 0, result.stderr
        assert f"provider={provider} " in result.stdout
    for gate in vocabulary["gate"]:
        for level in vocabulary["fail_on"]:
            result = _dry_run(tmp_path, TL_GATE_MODE=gate, TL_FAIL_ON=level)
            assert result.returncode == 0, result.stderr
            assert f"gate={level}/{gate}" in result.stdout

    # What the drifted variants offer on top: the runner refuses their extra providers, and reads
    # the legacy upper-case level because it lower-cases TL_FAIL_ON before checking it.
    assert _dry_run(tmp_path, TL_PROVIDER="lmstudio").returncode == 2
    assert _dry_run(tmp_path, TL_PROVIDER="none").returncode == 2
    assert "gate=critical/warn" in _dry_run(tmp_path, TL_FAIL_ON="CRITICAL").stdout


@POSIX_SHELL
def test_given_a_single_commit_when_the_runner_plans_a_run_then_the_base_is_the_head(tmp_path):
    result = _dry_run(tmp_path, commits=1)

    # With no parent commit there is nothing to diff against: the range is head..head, one line.
    assert result.returncode == 0, result.stderr
    assert re.search(r"(?m) range=([0-9a-f]{40})\.\.\1 gate=", result.stdout)
    assert "HEAD~1" not in result.stdout


@POSIX_SHELL
def test_given_two_commits_when_the_runner_plans_a_run_then_the_base_is_the_previous_commit(
    tmp_path,
):
    result = _dry_run(tmp_path, commits=2)

    base, head = re.search(r" range=([0-9a-f]{40})\.\.([0-9a-f]{40}) gate=", result.stdout).groups()
    assert result.returncode == 0, result.stderr
    assert base != head


def shell_commands(block):
    """The commands of a YAML script list: each `- ` item, a `- |` item being the block under it."""
    commands, depth = [], None
    for line in block.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        item = re.match(r"^( *)- (.*)$", line)
        if item and depth in (None, len(item[1])):
            depth = len(item[1])
            commands.append("" if item[2].strip() == "|" else item[2])
        else:
            commands[-1] += f"\n{line.strip()}"
    return [command.strip() for command in commands]


# Stands in for git: records its arguments and the configuration its environment carries.
RECORDING_GIT = """#!/bin/sh
{
  printf 'argv'
  for argument in "$@"; do printf ' <%s>' "$argument"; done
  printf '\\n'
  env | grep '^GIT_CONFIG_' | sort
  printf 'end\\n'
} >> "$GIT_LOG"
"""


def _bitbucket_fetch(tmp_path, token):
    """The shared pipeline's commands up to the checkout of Threatlint, as (argv, environment)
    of every git call, followed by the GIT_CONFIG_* variables left behind for the next command."""
    (_, block), *_ = nested_blocks(BY_NAME["bitbucket-shared"].text(), "script")
    commands = shell_commands(block)
    last = next(n for n, command in enumerate(commands) if "checkout -q FETCH_HEAD" in command)
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "git").write_text(RECORDING_GIT, encoding="utf-8", newline="\n")
    (tools / "git").chmod(0o755)
    log, after = tmp_path / "git.log", tmp_path / "after.txt"
    env = {"PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path)}
    env.update({"GIT_LOG": str(log), "BITBUCKET_WORKSPACE": "acme", "THREATLINT_REF": "a" * 40})
    if token:
        env["THREATLINT_CLONE_TOKEN"] = token
    # Bitbucket runs a step's commands as one script that stops at the first failure.
    script = "\n".join(
        ["set -e", *commands[: last + 1], f"env | grep '^GIT_CONFIG_' > '{after}' || true"]
    )

    result = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, env=env, cwd=tmp_path
    )

    assert result.returncode == 0, result.stderr
    calls = [record.splitlines() for record in log.read_text(encoding="utf-8").split("end\n")]
    return [(lines[0], lines[1:]) for lines in calls if lines], after.read_text(encoding="utf-8")


def _subcommand(argv):
    return next(word for word in ("init", "fetch", "checkout") if f"<{word}>" in argv)


@POSIX_SHELL
def test_given_a_private_mirror_when_bitbucket_fetches_threatlint_then_git_gets_the_token_by_env(
    tmp_path,
):
    token = "mirror-token-0123456789"
    encoded = base64.b64encode(f"x-token-auth:{token}".encode()).decode()

    calls, left_behind = _bitbucket_fetch(tmp_path, token)

    arguments = "\n".join(argv for argv, _ in calls)
    carried = {_subcommand(argv): environment for argv, environment in calls}
    # Nothing secret is on a command line, where the process list would show it.
    assert token not in arguments and encoded not in arguments and "Authorization" not in arguments
    assert "<fetch>" in arguments and "<https://bitbucket.org/acme/threatlint.git>" in arguments
    # The header reaches the fetch through git's environment, and only the fetch.
    assert carried == {
        "init": [],
        "fetch": [
            "GIT_CONFIG_COUNT=1",
            "GIT_CONFIG_KEY_0=http.extraHeader",
            f"GIT_CONFIG_VALUE_0=Authorization: Basic {encoded}",
        ],
        "checkout": [],
    }
    # Later git commands, the runner and the agent do not inherit it.
    assert left_behind == ""


@POSIX_SHELL
def test_given_a_public_mirror_when_bitbucket_fetches_threatlint_then_no_header_is_sent(tmp_path):
    calls, left_behind = _bitbucket_fetch(tmp_path, token="")

    assert [environment for _, environment in calls] == [[], [], []]
    assert not any("Authorization" in argv for argv, _ in calls)
    assert left_behind == ""


def test_given_a_yaml_script_list_when_its_commands_are_read_then_blocks_stay_whole():
    block = "  # a note\n  - one && two\n  - |\n    if x; then\n      y\n    fi\n  - three\n"

    assert shell_commands(block) == ["one && two", "if x; then\ny\nfi", "three"]


@pytest.mark.parametrize("mode, code", [("warn", 0), ("fail", 1), ("", 2)])
def test_given_a_report_over_the_threshold_when_the_gate_runs_then_only_a_named_mode_decides(
    tmp_path, mode, code
):
    report = tmp_path / "report.md"
    lines = [
        "### [RT-001] — Reachable admin API",
        "**Severity**: CRITICAL",
        "**Confidence**: CONFIRMED",
    ]
    report.write_text("\n".join(lines), encoding="utf-8")
    script = str(ROOT / ".github" / "scripts" / "gate_report.py")
    arguments = ["--report", str(report), "--severity", "CRITICAL", "--mode", mode]
    ci_markers = ("GITHUB_ACTIONS", "TF_BUILD")
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("APPSEC_") and name not in ci_markers
    }

    result = subprocess.run([sys.executable, script, *arguments], capture_output=True, env=env)

    # An empty mode is a usage error, not a verdict: a pipeline that hands the gate a parameter
    # it never declared fails this step whatever the report says.
    assert result.returncode == code


# --- The checkers bite: real variants broken in memory -------------------------------------------

# variant, contract, text to replace, replacement, what the checker must then report.
MUTATIONS = [
    (
        "bitbucket-example",
        "agents",
        "appsec-threat-modeler",
        "appsec-threat-modeller",
        ["appsec-threat-modeller is not a registered agent"],
    ),
    (
        "azure-chain-findings",
        "agents",
        "agents: [appsec-chain-analyst]",
        "agents: [appsec-chain-analyst, appsec-chainer]",
        ["appsec-chainer is not a registered agent"],
    ),
    (
        "azure-secrets-scan",
        "modes",
        "--mode secrets-scan",
        "--mode pr-review",
        ["--mode means ['appsec-code-reviewer'] but --tool says ['appsec-secrets-scanner']"],
    ),
    ("azure-steps", "vocabulary", "values: [warn, fail]", "values: [warn]", ["gate: warn"]),
    ("github-action", "vocabulary", "warn|fail)", "warn|fail|off)", ["gate: warn|fail|off"]),
    (
        "jenkins-example",
        "defaults",
        "TL_GATE_MODE   = 'warn'",
        "TL_GATE_MODE   = 'fail'",
        ["gate: 'fail' instead of 'warn'"],
    ),
    (
        "azure-job",
        "defaults",
        "default: 2.1.302",
        "default: 2.1.0",
        ["claude_version: '2.1.0' instead of '2.1.302'"],
    ),
    (
        "jenkins-step",
        "agent-pattern",
        "appsec-[a-z0-9-]{2,60}",
        "appsec-[a-z0-9-]{2,90}",
        ["validates agents with appsec-[a-z0-9-]{2,90}"],
    ),
    (
        "gitlab-template",
        "reports",
        "threatlint-reports/threatlint-$TL_AGENT.sarif",
        "reports/$TL_AGENT.sarif",
        ["names a report $TL_AGENT.sarif", "keeps reports under reports"],
    ),
    (
        "gitlab-template",
        "runner-wiring",
        'TL_WARN_EXIT: "3"',
        'TL_WARN_EXIT: "0"',
        ["TL_WARN_EXIT is ['0'] or exit 3 is not handled"],
    ),
    (
        "jenkins-step",
        "runner-wiring",
        "TL_OUTPUT_DIR=threatlint-reports",
        "TL_OUTPUT_DIR=reports",
        ["TL_OUTPUT_DIR is ['reports']"],
    ),
    (
        "jenkins-step",
        "fetch",
        "/^[0-9a-f]{40}$/",
        "/^.+$/",
        ["TL_REF has neither a commit SHA check nor the placeholder default"],
    ),
    ("jenkins-example", "fetch", '"$THREATLINT_REF"', "main", ["fetches the literal ref main"]),
    (
        "bitbucket-example",
        "fetch",
        "fetch -q --depth 1 https://",
        "fetch -q --depth 1 http://",
        ["http://github.com/h0p3sf4ll/threatlint.git is not a plain https URL"],
    ),
    (
        "gitlab-example",
        "refs",
        f"threatlint/{PLACEHOLDER}/gitlab-ci",
        "threatlint/main/gitlab-ci",
        ["main is not a commit"],
    ),
    (
        "github-reusable",
        "actions",
        "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
        "actions/checkout@v6",
        ["actions/checkout@v6"],
    ),
    (
        "jenkins-step",
        "upstream",
        "github.com/h0p3sf4ll/threatlint.git",
        "github.com/somebody-else/threatlint.git",
        ["points at somebody-else/threatlint"],
    ),
    (
        "azure-steps",
        "secrets",
        '"$claude_dir/node_modules/.bin/claude"',
        'echo "$ANTHROPIC_API_KEY"; "$claude_dir/node_modules/.bin/claude"',
        ["$ANTHROPIC_API_KEY"],
    ),
    (
        "azure-steps",
        "secrets",
        'python3 -E "$TL_ROOT/.github/scripts/gate_report.py"',
        'python3 -E "$TL_ROOT/.github/scripts/gate_report.py" --token "$(System.AccessToken)"',
        ["$(System.AccessToken)"],
    ),
    (
        "github-action",
        "env-only",
        '--report "$TL_REPORT" --severity',
        '--report "${{ inputs.target }}" --severity',
        ["${{ inputs.target }}"],
    ),
    (
        "jenkins-step",
        "env-only",
        """script: 'bash "$TL_ROOT/ci/threatlint-run.sh"'""",
        'script: "bash ${config.root}/ci/threatlint-run.sh"',
        ["a sh step runs a double-quoted (interpolated) script"],
    ),
    (
        "azure-job",
        "credentials",
        "persistCredentials: false",
        "persistCredentials: true",
        [
            "checkout: self sets persistCredentials: true",
            "checkout: ${{ parameters.threatlintRepository }} sets persistCredentials: true",
        ],
    ),
    (
        "github-reusable",
        "credentials",
        "          persist-credentials: false\n",
        "",
        ["a checkout does not set persist-credentials: false"] * 2,
    ),
    (
        "azure-steps",
        "declared",
        "${{ parameters.gateMode }}",
        "${{ parameters.gateStyle }}",
        ["parameters.gateStyle"],
    ),
    (
        "github-reusable",
        "declared",
        "secrets.OPENAI_API_KEY }}",
        "secrets.AZURE_OPENAI_KEY }}",
        ["secrets.AZURE_OPENAI_KEY"],
    ),
    (
        "azure-pr-chat",
        "script-root",
        'python3 "$TL_ROOT/.github/scripts/threatlint_chat.py"',
        "python3 .github/scripts/threatlint_chat.py",
        ["runs .github/scripts/threatlint_chat.py", INLINE_PROBLEM],
    ),
    (
        "azure-auto-fix",
        "script-root",
        CHECKOUT_GUARD + "\n",
        "",
        [STDIN_PROBLEM, STDIN_PROBLEM, STDIN_PROBLEM],
    ),
    (
        "azure-pr-review",
        "script-root",
        "python3 - << 'PYEOF'\n" + " " * 10 + CHECKOUT_GUARD + "\n",
        "python3 << 'PYEOF'\n",
        [STDIN_PROBLEM],
    ),
    (
        "azure-detect-xshell",
        "script-root",
        'python3 -E -m pip install --quiet "$TL_ROOT"',
        "python3 -E -c 'import pip; pip.main()' install --quiet \"$TL_ROOT\"",
        [INLINE_PROBLEM],
    ),
    (
        "azure-steps",
        "tools",
        '--allowedTools "Read,Grep,Glob,Bash"',
        '--allowedTools "Read,Grep,Glob,Bash,Write"',
        ["allows Read,Grep,Glob,Bash,Write"],
    ),
    (
        "azure-steps",
        "diff-base",
        "git rev-parse --quiet --verify HEAD~1",
        "git rev-parse HEAD~1",
        ["falls back to HEAD~1 without --quiet --verify"],
    ),
    (
        "azure-steps",
        "settable",
        "      condition: always()\n      target:\n        settableVariables: none",
        "      condition: always()\n      timeoutInMinutes: 5",
        [
            "Threatlint: ${{ parameters.gateMode }} on ${{ parameters.failOnSeverity }}+ can set any variable",
            "Threatlint: ${{ parameters.gateMode }} on ${{ parameters.failOnSeverity }}+ may run any logging command",
        ],
    ),
    (
        "azure-red-team",
        "settable",
        "        condition: always()\n        target:\n          settableVariables: none",
        "        condition: always()",
        [
            "Gate on severity threshold can set any variable",
            "Gate on severity threshold may run any logging command",
        ],
    ),
    # Restricted mode alone taken off the model steps: settableVariables stays.
    (
        "azure-pr-review",
        "settable",
        "\n          commands: restricted  # Azure's restricted set of logging commands",
        "",
        [
            "Run PR security review (Claude) may run any logging command",
            "Run PR security review (OpenAI / GitHub Models) may run any logging command",
            "Gate on severity threshold may run any logging command",
        ],
    ),
    # threatlint-ref is required with no default; a branch default would be reported again.
    (
        "github-reusable",
        "refs",
        "        required: true\n",
        "        default: main\n",
        ["threatlint-ref defaults to main"],
    ),
    # The other direction: once a drifted variant is fixed, its DRIFT row stops matching.
    ("gitlab-template", "vocabulary", "[claude, openai]", "[claude, openai, github-models]", []),
    # The pull-request program alone without its guard line.
    (
        "azure-auto-fix",
        "script-root",
        f"python3 - << 'PYEOF'\n          {CHECKOUT_GUARD}\n          # The line above takes the"
        " working directory, the caller's checkout, off sys.path: a json.py",
        "python3 - << 'PYEOF'\n          # a json.py",
        [STDIN_PROBLEM],
    ),
    ("azure-pr-chat", "script-root", "$(python3 -c 'import", "$(python3 -I -c 'import", []),
    # azure-steps: the mode heredoc without -I, and the comment heredoc without -I and its guard
    # line, each show one problem.
    (
        "azure-steps",
        "script-root",
        'mode="$(python3 -I - "$TL_ROOT/',
        'mode="$(python3 - "$TL_ROOT/',
        [STDIN_PROBLEM],
    ),
    (
        "azure-steps",
        "script-root",
        f"python3 -I - <<'PY'\n        {CHECKOUT_GUARD}\n",
        "python3 - <<'PY'\n",
        [STDIN_PROBLEM],
    ),
]


@pytest.mark.parametrize(
    "name, contract, old, new, expected",
    MUTATIONS,
    ids=[f"{row[0]}:{row[1]}:{number}" for number, row in enumerate(MUTATIONS)],
)
def test_given_a_variant_changed_in_memory_when_its_contract_is_checked_then_the_change_shows(
    name, contract, old, new, expected
):
    variant = BY_NAME[name]
    _, check = CONTRACTS[contract]
    original = variant.text()
    assert old in original, "the fixture no longer applies: this text has left the variant"

    problems = check(variant, original.replace(old, new))

    assert problems == expected
    assert problems != check(variant, original), "the change must be visible to the contract"


def test_given_the_mutations_when_listed_then_every_contract_is_proven_to_bite():
    proven = {contract for _, contract, _, _, expected in MUTATIONS if expected}

    assert proven == set(CONTRACTS)


# --- The checkers bite: small broken fixtures ---------------------------------------------------

KNOWN = {"appsec-code-reviewer", "appsec-secrets-scanner"}
MODES = {"pr-review": "appsec-code-reviewer", "secrets-scan": "appsec-secrets-scanner"}
VOCABULARY = {
    "gate": ["warn", "fail"],
    "fail_on": ["none", "low", "medium", "high", "critical"],
    "provider": ["claude", "openai", "github-models"],
}
DEFAULTS = {
    "agent": "appsec-code-reviewer",
    "provider": "claude",
    "gate": "warn",
    "fail_on": "high",
}

BROKEN_AZURE = """\
parameters:
  - name: agent
    type: string
    default: appsec-ghost
  - name: gateMode
    type: string
    default: block
    values: [warn, fail, block]
  - name: githubToken
    type: string
    default: ''
steps:
  - checkout: self
    persistCredentials: true
  - bash: |
      # A comment may name $(System.AccessToken) and "$GH_TOKEN" without leaking them.
      echo "$ANTHROPIC_API_KEY"
      curl -H "Authorization: Bearer $(System.AccessToken)" "https://x.test/${{ parameters.path }}"
      python3 .github/scripts/gate_report.py --report "$(Agent.TempDirectory)/appsec-pr-report.md"
    env:
      GH_TOKEN: ${{ parameters.githubToken }}
"""

BROKEN_GITHUB = """\
on:
  workflow_call:
    inputs:
      gate-mode:
        type: string
        default: fail
      threatlint-ref:
        type: string
        default: main
    secrets:
      ANTHROPIC_API_KEY:
        required: false
jobs:
  analyze:
    steps:
      - uses: actions/checkout@v4
      - name: Check out Threatlint
        uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
        with:
          persist-credentials: false
      - uses: SomeOrg/threatlint/.github/actions/threatlint@main
        with:
          agent: ${{ inputs.agent }}
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
      - run: |
          echo "${{ secrets.OPENAI_API_KEY }}" "${{ inputs.target }}"
          npx claude --allowedTools "Read,Write,Bash"
"""

BROKEN_RUNNER_STEP = """\
script:
  - export THREATLINT_REF="${THREATLINT_REF:-main}"
  - git clone https://github.com/h0p3sf4ll/threatlint.git .threatlint
  - git -C .threatlint fetch http://token@example.test/threatlint.git "$THREATLINT_REF"
  - git -C .threatlint fetch -q --depth 1 "$MIRROR" main
  - export TL_ROOT=/opt/threatlint TL_OUTPUT_DIR=out TL_WARN_EXIT=1
  - export TL_GATE_MODE="${TL_GATE_MODE:-fail}"
  - bash ./threatlint-run.sh
after-script:
  - python3 ci/bitbucket_pr_comment.py --report "out/report-$TL_AGENT.md"
artifacts:
  - out/**
"""

SOUND_RUNNER_STEP = """\
script:
  - export THREATLINT_REF="${THREATLINT_REF:-<reviewed-commit-sha>}"
  - git init -q .threatlint
  - git -C .threatlint fetch -q --depth 1 https://example.test/threatlint.git "$THREATLINT_REF"
  - git -C .threatlint checkout -q FETCH_HEAD
  - export TL_ROOT=.threatlint TL_OUTPUT_DIR=threatlint-reports TL_WARN_EXIT=3
  - bash .threatlint/ci/threatlint-run.sh
after-script:
  - python3 .threatlint/ci/comment.py --report "threatlint-reports/threatlint-$TL_AGENT.md"
allow_failure:
  exit_codes: [3]
artifacts:
  - threatlint-reports/**
"""

BROKEN_GROOVY = """\
// @Library('threatlint@main') _
def call(Map config = [:]) {
  def gateMode = config.get('gateMode', 'fail')
  if (!(agent ==~ /^appsec-[a-z0-9-]{2,80}$/)) { error('bad agent') }
  withCredentials([string(credentialsId: 'key', variable: 'ANTHROPIC_API_KEY')]) {
    sh "curl -H 'x-api-key: $ANTHROPIC_API_KEY' ${config.url}"
    sh(script: 'echo "$GH_TOKEN"; bash "$TL_ROOT/ci/threatlint-run.sh"')
  }
}
"""

BROKEN_GITLAB = """\
spec:
  inputs:
    provider:
      default: claude
      options: [claude, openai, bedrock]
    fail-on:
      default: critical
---
job:
  script:
    - echo "$THREATLINT_GITLAB_TOKEN $[[ inputs.undeclared ]]"
include:
  - remote: https://raw.githubusercontent.com/h0p3sf4ll/threatlint/main/gitlab-ci/threatlint.yml
    inputs:
      threatlint-ref: v1.2.3
      gate: fail
"""

SOUND_SHELL = """\
[ -n "${ANTHROPIC_API_KEY:-}" ] || die "ANTHROPIC_API_KEY is not set"
unset THREATLINT_GITLAB_TOKEN
# echo "$GH_TOKEN" is only a comment
if [ -n "$TL_ALLOWED_AUTHORS" ]; then a="$(printf '%s' "$TL_EVENT_JSON" | base64 | tr -d x)"; fi
case "$TL_GATE_MODE" in warn|fail) ;; *) exit 1;; esac
#   TL_PROVIDER   claude | openai | github-models
"""

SOUND_REFS = """\
- uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
- uses: ./.threatlint/.github/actions/threatlint
#   uses: h0p3sf4ll/threatlint/.github/actions/threatlint@<full-commit-sha>
#     threatlint-ref: <reviewed-commit-sha>
  ref: ${{ inputs.threatlint-ref }}
- template: azure-pipelines/templates/threatlint-job.yml@threatlint
"""

SOUND_AZURE = """\
parameters:
  - name: values
    type: object
    default: [CRITICAL, HIGH, MEDIUM]
steps:
  - checkout: self
    persistCredentials: false
  - bash: python3 "$TL_ROOT/.github/scripts/gate_report.py" --report "$TL_REPORT" --mode "$(tr a b)"
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
      TL_MODEL: ${{ parameters.values }}
"""

# One unguarded program each, in a form that is easy to miss: after another command on its line, a
# redirection before the heredoc, an option with a separate value, a continued line, option
# letters that are a value, a versioned interpreter, a backtick substitution or a file on stdin.
UNSEEN_PROGRAMS = {
    "a -c program after a script by path on its line": (
        'python3 "$TL_ROOT/x.py" | python3 -c "import json"\n',
        INLINE_PROBLEM,
    ),
    "a -c program after an isolated python3 on its line": (
        'python3 -I --version && echo 1 | python3 -c "import json"\n',
        INLINE_PROBLEM,
    ),
    "a -c program after a guarded one on its line": (
        f'python3 -c "{CHECKOUT_GUARD}; import os" && python3 -c "import json"\n',
        INLINE_PROBLEM,
    ),
    "a heredoc program after a redirection of stdout": (
        "python3 > out.json <<'PY'\nimport json\nPY\n",
        STDIN_PROBLEM,
    ),
    "a heredoc program after a redirection of stderr": (
        "python3 2>/dev/null <<'PY'\nimport json\nPY\n",
        STDIN_PROBLEM,
    ),
    "a -c program after -X and its separate value": (
        'python3 -X utf8 -c "import json"\n',
        INLINE_PROBLEM,
    ),
    "a stdin program after -W and its separate value": (
        "python3 -W ignore - <<'PY'\nimport json\nPY\n",
        STDIN_PROBLEM,
    ),
    "a -c program on a continued line": ('python3 \\\n  -c "import json"\n', INLINE_PROBLEM),
    "a -c program after -W with its value attached": (
        'python3 -Wmodule -c "import json"\n',
        INLINE_PROBLEM,
    ),
    "a -c program attached to its option": ("python3 -cimport\\ json\n", INLINE_PROBLEM),
    "a -c program whose first letter looks like -I": ("python3 -cIMPORT\n", INLINE_PROBLEM),
    "a -c program run by a versioned python3": (
        'python3.12 -c "import json"\n',
        INLINE_PROBLEM,
    ),
    "a program piped into python3 in a backtick substitution": (
        "x=`cat a.py | python3`\n",
        STDIN_PROBLEM,
    ),
    "a program read from a file on stdin": ("python3 < prog.py\n", STDIN_PROBLEM),
    "a program in a here-string": ("python3 <<< 'import json'\n", STDIN_PROBLEM),
    "a heredoc program with no space after its dash": (
        "python3 -<<'PY'\nimport json\nPY\n",
        STDIN_PROBLEM,
    ),
    "a -c program after -W and its separate value": (
        'python3 -W ignore -c "import json"\n',
        INLINE_PROBLEM,
    ),
    "a -c program after -X with its value attached": (
        'python3 -Xutf8 -c "import json"\n',
        INLINE_PROBLEM,
    ),
    "a stdin program after a redirection of stderr": (
        "python3 2>/dev/null - <<PY\nimport json\nPY\n",
        STDIN_PROBLEM,
    ),
    # The guard counts only as a whole line, or with further statements after a `;`.
    "a heredoc guard that adds the working directory back": (
        f"python3 - <<'PY'\n{CHECKOUT_GUARD} + ['']\nimport json\nPY\n",
        STDIN_PROBLEM,
    ),
    "a -c guard that keeps sys.path as it was": (
        f'python3 -c "{CHECKOUT_GUARD} if 0 else list(sys.path); import json"\n',
        INLINE_PROBLEM,
    ),
    "a -c guard followed by a statement that puts the checkout back": (
        f"python3 -c \"{CHECKOUT_GUARD}; sys.path.insert(0, ''); import json\"\n",
        INLINE_PROBLEM,
    ),
    # Only import statements may follow it there: sys under another name is still sys.
    "a heredoc guard followed by an aliased sys that puts the checkout back": (
        f"python3 - <<'PY'\n{CHECKOUT_GUARD}; import sys as s; s.path.insert(0, '')\n"
        "import json\nPY\n",
        STDIN_PROBLEM,
    ),
}

# Each kind of step that runs the model or prints its text, with no `target: settableVariables:`.
UNLIMITED_STEPS = """\
steps:
  - script: |
      python3 - << 'PYEOF'
      client = anthropic.Anthropic(api_key=os.environ['ANTHROPIC_API_KEY'])
      PYEOF
    displayName: Run review (Claude)
  - script: |
      python3 "$TL_ROOT/.github/scripts/appsec_api.py" --mode pr-review
    displayName: Run review (OpenAI)
    target:
      container: host
  - script: python3 "$TL_ROOT/.github/scripts/gate_report.py" --report "$REPORT_FILE"
    displayName: Gate
  - script: python3 -E "$TL_ROOT/.github/scripts/gate_report.py" --report "$REPORT_FILE"
    displayName: Gate with -E
  - script: threatlint detect-xshell scan --path .
    displayName: 'Detect'
  - bash: npx --yes "@anthropic-ai/claude-code@$TL_CLAUDE_VERSION" -p "$prompt"
    displayName: "Run Claude Code"
  - bash: python3 "$TL_ROOT/.github/scripts/threatlint_chat.py" --platform azure-devops
"""
LIMITED_STEPS = """\
steps:
  - script: |
      python3 - << 'PYEOF'
      client = anthropic.Anthropic(api_key=os.environ['ANTHROPIC_API_KEY'])
      PYEOF
    displayName: Run review (Claude)
    target:
      settableVariables: none
      commands: restricted
  - script: python3 "$TL_ROOT/.github/scripts/gate_report.py" --report "$REPORT_FILE"
    displayName: Gate
    target:
      commands: restricted  # the agent's restricted set
      container: host
      settableVariables:
        - GATE_RESULT
  - script: |
      if [ ! -f "$TL_ROOT/.github/scripts/appsec_api.py" ]; then exit 1; fi
      pip install anthropic
    displayName: Install Anthropic SDK
  - bash: |
      spec = importlib.util.spec_from_file_location('appsec_api', f'{sys.argv[1]}/appsec_api.py')
    displayName: Resolve the mode
"""


# Each limits the variables it sets, but not the logging commands it runs: commands: any, a
# restricted that is only a comment, and restricted under another key than target.
SETTABLE_ONLY_STEPS = """\
steps:
  - script: |
      python3 - << 'PYEOF'
      client = anthropic.Anthropic(api_key=os.environ['ANTHROPIC_API_KEY'])
      PYEOF
    displayName: Run review (Claude)
    target:
      settableVariables: none
      commands: any
  - script: python3 "$TL_ROOT/.github/scripts/gate_report.py" --report "$REPORT_FILE"
    displayName: Gate
    target:
      settableVariables: none  # commands: restricted
  - script: python3 "$TL_ROOT/.github/scripts/appsec_api.py" --mode pr-review
    displayName: Run review (OpenAI)
    target:
      settableVariables: none
    env:
      commands: restricted
"""


BROKEN = {
    "an agent the registry does not know": (
        lambda: unknown_agents(BROKEN_AZURE, KNOWN),
        ["appsec-ghost is not a registered agent", "appsec-pr-report is not a registered agent"],
    ),
    "an unknown SARIF tool next to an appsec-* artifact name": (
        lambda: unknown_agents('artifact: appsec-pr-report\n--tool "appsec-ghost"', KNOWN, True),
        ["appsec-ghost is not a registered agent"],
    ),
    "a variant that names no agent at all": (
        lambda: unknown_agents("displayName: Threatlint", KNOWN),
        ["names no agent"],
    ),
    "a mode the mode table does not know": (
        lambda: mode_problems("--mode nonsense", MODES),
        ["--mode nonsense is not a known mode"],
    ),
    "a pipeline whose mode is only a variable": (
        lambda: mode_problems('--mode "$TL_MODE"', MODES),
        ["passes no literal --mode"],
    ),
    "an Azure values list with an extra gate mode": (
        lambda: vocabulary_problems(BROKEN_AZURE, VOCABULARY, "azure"),
        ["gate: warn|fail|block"],
    ),
    "a GitLab options list with an unknown provider": (
        lambda: vocabulary_problems(BROKEN_GITLAB, VOCABULARY, "gitlab"),
        ["provider: claude|openai|bedrock"],
    ),
    "a documented level list that lost a level": (
        lambda: vocabulary_problems("# TL_FAIL_ON   none | low | high | critical", VOCABULARY),
        ["fail_on: none|low|high|critical"],
    ),
    "defaults that differ, are missing, or are not in the table": (
        lambda: default_problems(
            {"gate": "fail", "agent": "appsec-x"}, DEFAULTS, ("gate", "provider")
        ),
        [
            "gate: 'fail' instead of 'warn'",
            "provider: no default found",
            "agent: default missing from the variant table",
        ],
    ),
    "a variant that should validate the agent ID and does not": (
        lambda: agent_pattern_problems("TL_AGENT=$1", "appsec-[a-z0-9-]{2,60}", True),
        ["does not validate the agent ID"],
    ),
    "a looser agent ID pattern": (
        lambda: agent_pattern_problems(BROKEN_GROOVY, "appsec-[a-z0-9-]{2,60}"),
        ["validates agents with appsec-[a-z0-9-]{2,80}"],
    ),
    "an Azure report under another name and directory": (
        lambda: report_problems(BROKEN_AZURE),
        ["names a report appsec-pr-report.md", "keeps reports under $(Agent.TempDirectory)"],
    ),
    "a runner step with its own report name and directory": (
        lambda: report_problems(BROKEN_RUNNER_STEP, True),
        [
            "names a report report-$TL_AGENT.md",
            "names no threatlint-<agent> report",
            "keeps reports under out",
        ],
    ),
    "a runner step wired to the wrong places": (
        lambda: runner_wiring_problems(BROKEN_RUNNER_STEP),
        [
            "does not run ci/threatlint-run.sh from the pinned checkout",
            "TL_ROOT is ['/opt/threatlint']",
            "TL_OUTPUT_DIR is ['out']",
            "does not archive threatlint-reports/",
            "TL_WARN_EXIT is ['1'] or exit 3 is not handled",
        ],
    ),
    "a runner step that never sets the warn exit code": (
        lambda: runner_wiring_problems(SOUND_RUNNER_STEP.replace(" TL_WARN_EXIT=3", "")),
        ["TL_WARN_EXIT is not set: warn-mode findings leave the step green"],
    ),
    "fetches of a branch, over http, unshallow, after a clone": (
        lambda: fetch_problems(BROKEN_RUNNER_STEP),
        [
            "the fetch is not `-q --depth 1`",
            "http://token@example.test/threatlint.git is not a plain https URL",
            "THREATLINT_REF has neither a commit SHA check nor the placeholder default",
            "$MIRROR is not checked to be an https URL",
            "fetches the literal ref main",
            "does not check out FETCH_HEAD",
            "clones a branch instead of fetching one commit",
        ],
    ),
    "a variant that should fetch Threatlint and does not": (
        lambda: fetch_problems("bash .threatlint/ci/threatlint-run.sh"),
        ["no fetch of Threatlint into .threatlint"],
    ),
    "GitHub refs that are a tag, a branch and a branch default": (
        lambda: moving_refs(BROKEN_GITHUB),
        ["main is not a commit", "threatlint-ref defaults to main", "v4 is not a commit"],
    ),
    "a GitLab include of a branch with a tag as threatlint-ref": (
        lambda: moving_refs(BROKEN_GITLAB),
        ["main is not a commit", "v1.2.3 is not a commit"],
    ),
    "a Jenkins library pinned to a branch in a usage comment": (
        lambda: moving_refs(BROKEN_GROOVY),
        ["main is not a commit"],
    ),
    "a placeholder that invites a branch": (
        lambda: moving_refs("# ref: <your-branch>"),
        ["<your-branch> invites a moving ref", "<your-branch> is not a commit"],
    ),
    "GitHub actions pinned to a tag and a branch": (
        lambda: unpinned_actions(BROKEN_GITHUB),
        ["SomeOrg/threatlint/.github/actions/threatlint@main", "actions/checkout@v4"],
    ),
    "a usage line that points at another upstream": (
        lambda: upstream_problems(BROKEN_GITHUB, "h0p3sf4ll"),
        ["points at SomeOrg/threatlint"],
    ),
    "an Azure script that echoes a key and puts the job token on a command line": (
        lambda: secret_exposures(script_bodies(BROKEN_AZURE, "azure")),
        ["$(System.AccessToken)", "$ANTHROPIC_API_KEY"],
    ),
    "a GitHub run block with a secret pasted in": (
        lambda: secret_exposures(script_bodies(BROKEN_GITHUB, "github")),
        ["${{ secrets.OPENAI_API_KEY }}"],
    ),
    "a GitLab script that echoes its token": (
        lambda: secret_exposures(script_bodies(BROKEN_GITLAB, "gitlab")),
        ["$THREATLINT_GITLAB_TOKEN"],
    ),
    "a Groovy step that puts a key on a curl command line": (
        lambda: secret_exposures(script_bodies(BROKEN_GROOVY, "groovy")),
        ["$ANTHROPIC_API_KEY", "$GH_TOKEN"],
    ),
    "an Azure script with a parameter and a macro pasted in": (
        lambda: interpolations(script_bodies(BROKEN_AZURE, "azure"), BROKEN_AZURE, "azure"),
        [AZURE_MACROS, "${{ parameters.path }}"],
    ),
    "a GitHub run block with inputs pasted in": (
        lambda: interpolations(script_bodies(BROKEN_GITHUB, "github"), BROKEN_GITHUB, "github"),
        ["${{ inputs.target }}", "${{ secrets.OPENAI_API_KEY }}"],
    ),
    "a GitLab script with an input pasted in": (
        lambda: interpolations(script_bodies(BROKEN_GITLAB, "gitlab"), BROKEN_GITLAB, "gitlab"),
        ["$[[ inputs.undeclared ]]"],
    ),
    "a Groovy sh step with a double-quoted script": (
        lambda: interpolations([], BROKEN_GROOVY, "groovy"),
        ["a sh step runs a double-quoted (interpolated) script"],
    ),
    "an Azure checkout that keeps credentials": (
        lambda: credential_problems(BROKEN_AZURE, "azure"),
        ["checkout: self sets persistCredentials: true"],
    ),
    "a GitHub checkout that keeps credentials by default": (
        lambda: credential_problems(BROKEN_GITHUB, "github"),
        ["a checkout does not set persist-credentials: false"],
    ),
    "an Azure template that reads an undeclared parameter": (
        lambda: undeclared_references(BROKEN_AZURE, "azure"),
        ["parameters.path"],
    ),
    "a GitHub workflow that reads undeclared inputs and secrets": (
        lambda: undeclared_references(BROKEN_GITHUB, "github"),
        ["inputs.agent", "inputs.target", "secrets.OPENAI_API_KEY"],
    ),
    "a GitLab template that reads an undeclared input": (
        lambda: undeclared_references(BROKEN_GITLAB, "gitlab"),
        ["inputs.undeclared"],
    ),
    "a python3 - program that imports from the caller's checkout": (
        lambda: checkout_program_problems(
            "python3 - << 'PYEOF'\nimport os, subprocess\nimport anthropic\nPYEOF\n"
        ),
        ["a python3 - program can import modules from the caller's checkout"],
    ),
    # One form per fixture, so that a form the checker stops seeing cannot hide behind another.
    "a heredoc program without the dash": (
        lambda: checkout_program_problems("python3 <<'PY'\nimport json\nPY\n"),
        [STDIN_PROBLEM],
    ),
    "a heredoc program with arguments and an unquoted delimiter": (
        lambda: checkout_program_problems(
            'mode="$(python3 - "$TL_ROOT/.github/scripts" "$TL_AGENT" <<PY\nimport json\nPY\n)"\n'
        ),
        [STDIN_PROBLEM],
    ),
    "a program piped into python3 -": (
        lambda: checkout_program_problems("printf 'import json' | python3 -\n"),
        [STDIN_PROBLEM],
    ),
    "a program piped into a bare python3": (
        lambda: checkout_program_problems("cat x.py | python3\n"),
        [STDIN_PROBLEM],
    ),
    "a python3 -c program that parses a piped answer": (
        lambda: checkout_program_problems(
            """curl -s "$URL" | python3 -c "import sys,json; print(json.load(sys.stdin))"\n"""
        ),
        [INLINE_PROBLEM],
    ),
    "a python3 -u -c program in a command substitution": (
        lambda: checkout_program_problems(
            """author="$(python3 -u -c 'import json,os; print(1)')"\n"""
        ),
        [INLINE_PROBLEM],
    ),
    **{
        name: (lambda text=text: checkout_program_problems(text), [problem])
        for name, (text, problem) in UNSEEN_PROGRAMS.items()
    },
    "two unguarded programs, each reported": (
        lambda: checkout_program_problems(
            "python3 - <<'PY'\nimport json\nPY\npython3 - <<'PY'\nimport json\nPY\n"
            'python3 -c "import json"\n'
        ),
        [STDIN_PROBLEM, STDIN_PROBLEM, INLINE_PROBLEM],
    ),
    "helper scripts run from the caller's checkout": (
        lambda: script_root_problems(BROKEN_AZURE + BROKEN_RUNNER_STEP),
        ["runs .github/scripts/gate_report.py", "runs ci/bitbucket_pr_comment.py"],
    ),
    "helper scripts after an option run from the caller's checkout": (
        lambda: script_root_problems(
            "python3 -E .github/scripts/gate_report.py --report r\npython3 -s -E ci/x.py\n"
        ),
        ["runs .github/scripts/gate_report.py", "runs ci/x.py"],
    ),
    "a wider tool list": (
        lambda: tool_problems(BROKEN_GITHUB, "Read,Grep,Glob,Bash"),
        ["allows Read,Write,Bash"],
    ),
    "a variant that starts Claude Code without a tool list": (
        lambda: tool_problems("npx claude -p hi", "Read,Grep,Glob,Bash", True),
        ["passes no --allowedTools"],
    ),
    "a fallback to a previous commit that may not exist": (
        lambda: diff_base_problems('base="$(git rev-parse HEAD~1 2>/dev/null || echo "$head")"'),
        ["falls back to HEAD~1 without --quiet --verify"],
    ),
    "steps that run the model or print its text with no limit on the variables they set": (
        lambda: settable_problems(UNLIMITED_STEPS),
        [
            "Run review (Claude) can set any variable",
            "Run review (Claude) may run any logging command",
            "Run review (OpenAI) can set any variable",
            "Run review (OpenAI) may run any logging command",
            "Gate can set any variable",
            "Gate may run any logging command",
            "Gate with -E can set any variable",
            "Gate with -E may run any logging command",
            "Detect can set any variable",
            "Detect may run any logging command",
            "Run Claude Code can set any variable",
            "Run Claude Code may run any logging command",
            "a step can set any variable",
            "a step may run any logging command",
        ],
    ),
    "model steps that limit the variables they set but not the logging commands they run": (
        lambda: settable_problems(SETTABLE_ONLY_STEPS),
        [
            "Run review (Claude) may run any logging command",
            "Gate may run any logging command",
            "Run review (OpenAI) may run any logging command",
        ],
    ),
}


@pytest.mark.parametrize("scenario", BROKEN)
def test_given_a_deliberately_broken_fixture_when_checked_then_the_problem_is_reported(scenario):
    check, expected = BROKEN[scenario]

    assert expected, "a broken fixture has to expect a problem"
    assert check() == expected


SOUND = {
    "registered agents only": lambda: unknown_agents("agents: [appsec-code-reviewer]", KNOWN),
    "a mode and the tool it means": lambda: mode_problems(
        '--mode secrets-scan\n--tool "appsec-secrets-scanner"', MODES
    ),
    "the runner's lists, shell pipes and an unrelated upper-case list": lambda: vocabulary_problems(
        SOUND_SHELL + SOUND_AZURE, VOCABULARY
    ),
    "exactly the declared defaults": lambda: default_problems(DEFAULTS, DEFAULTS, tuple(DEFAULTS)),
    "the canonical report names under threatlint-reports": lambda: report_problems(
        SOUND_RUNNER_STEP + "# see docs/ci-templates.md and .claude/agents/$TL_AGENT.md", True
    ),
    "a runner step wired as documented": lambda: runner_wiring_problems(SOUND_RUNNER_STEP),
    "one shallow https fetch of a placeholder-pinned commit": lambda: fetch_problems(
        SOUND_RUNNER_STEP
    ),
    "commits, placeholders, expressions and repository aliases": lambda: moving_refs(SOUND_REFS),
    "pinned and local actions": lambda: unpinned_actions(SOUND_REFS),
    "the canonical upstream": lambda: upstream_problems(SOUND_REFS, "h0p3sf4ll"),
    "a set-or-die test, an unset, a comment and a look-alike name": lambda: secret_exposures(
        [SOUND_SHELL]
    ),
    "an Azure step that maps secrets and parameters through env": lambda: secret_exposures(
        script_bodies(SOUND_AZURE, "azure")
    )
    + interpolations(script_bodies(SOUND_AZURE, "azure"), SOUND_AZURE, "azure"),
    "a Groovy sh step with a single-quoted script, double-quoted label": lambda: interpolations(
        [],
        """sh(label: "Threatlint: ${agent}", script: 'bash "$TL_ROOT/ci/threatlint-run.sh"')""",
        "groovy",
    ),
    "an Azure checkout that drops credentials": lambda: credential_problems(SOUND_AZURE, "azure"),
    "only declared parameters": lambda: undeclared_references(SOUND_AZURE, "azure"),
    "a python3 - program that first takes the checkout off sys.path": lambda: (
        checkout_program_problems(
            f"python3 - << 'PYEOF'\n  {CHECKOUT_GUARD}\n  import anthropic\n  PYEOF\n"
        )
    ),
    "guards followed on their line by import statements only": lambda: (
        checkout_program_problems(
            f'python3 -c "{CHECKOUT_GUARD}; import json, os.path as p; from re import fullmatch"\n'
            f"python3 - <<'PY'\n{CHECKOUT_GUARD};\nimport json\nPY\n"
        )
    ),
    # A documented limit, not a guarantee: the checker trusts the repository's authors about the
    # lines after the guard (see _guarded), so a later line that puts the checkout back is not
    # reported. Review catches it; this case fails if the checker starts reading later lines.
    "a later line that puts the checkout back (trusted to the authors, see _guarded)": lambda: (
        checkout_program_problems(
            f"python3 - <<'PY'\n{CHECKOUT_GUARD}\nimport sys\nsys.path.insert(0, '')\n"
            "import json\nPY\n"
        )
    ),
    "guarded -c and heredoc programs, -I, scripts by path, -m and comments": lambda: (
        checkout_program_problems(
            f'curl -s "$URL" | python3 -c "{CHECKOUT_GUARD}; import json"\n'
            f"python3 <<-PY\n\t{CHECKOUT_GUARD}\n\timport json\n\tPY\n"
            "python3 -I -c 'import json'\nprintf 'import json' | python3 -I -\n"
            "python3 -I - \"$TL_ROOT\" <<'PY'\nimport json\nPY\n"
            'python3 "$TL_ROOT/.github/scripts/gate_report.py" --report "$TL_REPORT"\n'
            'python3 -m pip install --quiet "$TL_ROOT"\npython3 --version\n'
            "  # Not python3 -c, and not python3 - either.\n"
        )
    ),
    "options with values, redirections, continued lines, comments and Python's own text": lambda: (
        checkout_program_problems(
            'python3 -X utf8 "$TL_ROOT/x.py"\npython3 -W ignore -m pip --version\n'
            "python3 -Ic 'import json'\npython3 -X utf8 -I -c 'import json'\n"
            'python3 > out.txt "$TL_ROOT/x.py"\n'
            "python3 2>/dev/null -I - <<'PY'\nimport json\nPY\n"
            'python3 \\\n  -I -c "import json"\n'
            "python3 -V | python3 -I -c 'import json'\n"
            "echo hi  # then python3 -c 'import json'\n"
            'python3.12 "$TL_ROOT/x.py" | python3 -I -\n'
            f'python3 -c "{CHECKOUT_GUARD}; import json" | python3 "$TL_ROOT/x.py"\n'
            "python3 -I - <<'PY'\nimport subprocess\nsubprocess.run('python3 -c x', shell=True)\nPY\n"
        )
    ),
    "helper scripts from the pinned checkout": lambda: script_root_problems(
        SOUND_AZURE + SOUND_RUNNER_STEP
    ),
    "model and report steps that name what they may set, and steps that only check for files": (
        lambda: settable_problems(LIMITED_STEPS)
    ),
    "a verified fallback, a merge base, and HEAD~1 as a word": lambda: diff_base_problems(
        'base="$(git rev-parse --quiet --verify HEAD~1 || echo "$head")"\n'
        'BASE=$(git merge-base HEAD origin/main 2>/dev/null || echo "HEAD~1")\n'
        "head=$(git rev-parse HEAD)  # then HEAD~1"
    ),
}


@pytest.mark.parametrize("scenario", SOUND)
def test_given_a_sound_fixture_when_checked_then_nothing_is_reported(scenario):
    assert SOUND[scenario]() == []


@pytest.mark.parametrize(
    "kind, text, expected",
    [
        ("azure", BROKEN_AZURE, {"agent": "appsec-ghost", "gate": "block"}),
        ("github", BROKEN_GITHUB, {"gate": "fail"}),
        ("gitlab", BROKEN_GITLAB, {"provider": "claude", "fail_on": "critical", "gate": "fail"}),
        ("bitbucket", BROKEN_RUNNER_STEP, {"gate": "fail"}),
        ("groovy", BROKEN_GROOVY, {"gate": "fail"}),
        ("groovy", "environment {\n  TL_FAIL_ON = 'low'  // none | low\n}", {"fail_on": "low"}),
        ("shell", 'TL_MAX_TURNS="${TL_MAX_TURNS:-9}"', {"max_turns": "9"}),
        (
            "azure",
            "  - name: agents\n    default: [appsec-a, appsec-b]  # two",
            {"agent": "appsec-a,appsec-b"},
        ),
    ],
)
def test_given_a_variant_of_each_kind_when_its_settings_are_read_then_the_defaults_are_found(
    kind, text, expected
):
    assert declared_settings(text, kind) == expected


def test_given_a_yaml_fixture_when_its_scripts_are_read_then_only_script_keys_are_returned():
    bodies = script_bodies(BROKEN_AZURE, "azure") + script_bodies(BROKEN_GITLAB, "gitlab")

    lines = [line for body in bodies for line in code_lines(body)]

    assert lines[0] == 'echo "$ANTHROPIC_API_KEY"'
    assert lines[-1] == '- echo "$THREATLINT_GITLAB_TOKEN $[[ inputs.undeclared ]]"'
    assert len(lines) == 4
    # An `env:` mapping is how a secret is meant to reach a step, so it is not script text.
    assert not any("GH_TOKEN" in line for line in lines)
    assert script_bodies("echo hi", "shell") == ["echo hi"]
