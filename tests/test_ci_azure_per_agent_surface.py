"""Feature: the hand-written Azure per-agent pipelines keep their public surface.

azure-pipelines/<agent>.yml (eleven files) and azure-pipelines/auto-fix.yml are called by name
from other repositories: their parameters, job ids, display names, conditions, checkouts,
environment mappings and artifact names are what a caller's pipeline depends on. Nothing else
pins them, so this module records them in tests/fixtures/azure-legacy-surface.json and fails
when one moves.

The files are read by a small text reader for the subset of YAML they use (mappings, sequences,
plain and quoted scalars, flow lists and `|` block scalars). It does not need PyYAML, which the
Tests workflow does not install, so the golden holds on every CI run; where PyYAML is installed a
cross-check proves the reader parses each file the way PyYAML does. Each script body is recorded
as its SHA-256, so that a change to any byte of a script is a change to the surface too; what the
scripts do is pinned by tests/test_ci_azure_per_agent_scripts.py.

To record a deliberate change, regenerate and review the diff:

    THREATLINT_UPDATE_AZURE_GOLDENS=1 PYTHONPATH=src py -3 -m pytest -q -p no:cacheprovider \
        tests/test_ci_azure_per_agent_surface.py
"""

import hashlib
import json
import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AZURE = ROOT / "azure-pipelines"
SURFACE_GOLDEN = ROOT / "tests" / "fixtures" / "azure-legacy-surface.json"
UPDATE = os.environ.get("THREATLINT_UPDATE_AZURE_GOLDENS") == "1"

PER_AGENT = (
    "api-security",
    "auth-review",
    "cicd-audit",
    "compliance-check",
    "dependency-audit",
    "detect-xshell",
    "iac-review",
    "pr-review",
    "red-team",
    "secrets-scan",
    "threat-model",
)
HAND_WRITTEN = (*PER_AGENT, "auto-fix")
SCRIPT_KEYS = ("script", "bash", "pwsh", "powershell")


# --- The text reader ------------------------------------------------------------------------------


class YamlSubsetError(ValueError):
    """The file uses YAML this reader does not understand: extend the reader, do not guess."""


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _significant(line):
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith("#")


def _is_item(line):
    stripped = line.lstrip(" ")
    return stripped == "-" or stripped.startswith("- ")


KEY = re.compile(r"^([^\s:#'\"\[{][^:]*?):(?:[ \t]+(.*?))?[ \t]*$")
BLOCK = re.compile(r"^\|([+-]?)$")


def _strip_comment(text):
    """A plain scalar ends where ` #` starts a comment."""
    return re.sub(r"[ \t]+#.*$", "", text).strip()


def _quoted(text):
    """A single- or double-quoted scalar and whatever follows it (a comment, or nothing)."""
    quote = text[0]
    if quote == "'":
        match = re.match(r"'((?:[^']|'')*)'", text)
        value = match[1].replace("''", "'") if match else None
    else:
        match = re.match(r'"((?:[^"\\]|\\.)*)"', text)
        escapes = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "/": "/"}
        value = re.sub(r"\\(.)", lambda found: escapes[found[1]], match[1]) if match else None
    rest = text[match.end() :].strip() if match else "?"
    if value is None or (rest and not rest.startswith("#")):
        raise YamlSubsetError(f"unsupported quoted scalar: {text}")
    return value


def scalar(text):
    """A one-line YAML scalar as the reader keeps it: plain scalars stay text, flow lists are
    lists of text, and only quotes are removed."""
    text = text.strip()
    if text.startswith(("'", '"')):
        return _quoted(text)
    if text.startswith("["):
        inner = _strip_comment(text)
        if not inner.endswith("]") or "[" in inner[1:]:
            raise YamlSubsetError(f"unsupported flow sequence: {text}")
        items = [item.strip() for item in inner[1:-1].split(",")]
        return [scalar(item) for item in items if item]
    if _strip_comment(text) == "{}":
        return {}
    if text.startswith(("{", "&", "*", "!", ">", "|")):
        raise YamlSubsetError(f"unsupported scalar: {text}")
    return _strip_comment(text)


class _Reader:
    def __init__(self, text):
        self.lines = text.split("\n")
        self.at = 0

    def peek(self):
        while self.at < len(self.lines) and not _significant(self.lines[self.at]):
            self.at += 1
        return self.lines[self.at] if self.at < len(self.lines) else None

    def node(self, indent):
        line = self.peek()
        if line is None:
            return None
        if _indent(line) < indent:
            raise YamlSubsetError(f"line {self.at + 1}: expected indentation {indent}")
        return self.sequence(_indent(line)) if _is_item(line) else self.mapping(_indent(line))

    def block(self, parent, chomp):
        """A `|` block scalar: the lines indented deeper than its parent, dedented."""
        start = self.at
        depth = None
        end = start
        for number in range(start, len(self.lines)):
            line = self.lines[number]
            if not line.strip():
                continue
            if _indent(line) <= parent:
                break
            depth = _indent(line) if depth is None else depth
            if _indent(line) < depth:
                raise YamlSubsetError(f"line {number + 1}: under-indented block scalar")
            end = number + 1
        self.at = end
        if depth is None:
            return ""
        body = []
        for line in self.lines[start:end]:
            body.append(line[depth:] if len(line) > depth and not line[:depth].strip() else "")
        text = "\n".join(body)
        if chomp == "-":
            return text.rstrip("\n")
        if chomp == "+":
            trailing = 0
            for line in self.lines[end:]:
                if line.strip():
                    break
                trailing += 1
            return text + "\n" * (trailing + 1)
        return text.rstrip("\n") + "\n"

    def value(self, rest, parent):
        """What follows `key:` or `- `: a block scalar, a nested node, or a one-line scalar."""
        block = BLOCK.match(rest)
        if block:
            return self.block(parent, block[1])
        if rest:
            return scalar(rest)
        line = self.peek()
        if line is not None and (
            _indent(line) > parent or (_indent(line) == parent and _is_item(line))
        ):
            return self.node(_indent(line))
        return None

    def mapping(self, indent):
        found = {}
        while True:
            line = self.peek()
            if line is None or _indent(line) < indent:
                return found
            if _indent(line) > indent or _is_item(line):
                if _is_item(line) and _indent(line) == indent:
                    return found
                raise YamlSubsetError(f"line {self.at + 1}: unexpected indentation")
            match = KEY.match(line.strip())
            if not match:
                raise YamlSubsetError(f"line {self.at + 1}: not a `key: value` line: {line}")
            key, rest = match[1], (match[2] or "")
            if key in found:
                raise YamlSubsetError(f"line {self.at + 1}: duplicate key {key}")
            self.at += 1
            found[key] = self.value(rest, indent)

    def sequence(self, indent):
        items = []
        while True:
            line = self.peek()
            if line is None or _indent(line) < indent:
                return items
            if _indent(line) > indent:
                raise YamlSubsetError(f"line {self.at + 1}: unexpected indentation")
            if not _is_item(line):
                return items
            content = line.strip()[1:].lstrip(" ")
            if content and KEY.match(content) and not content.startswith(("'", '"')):
                # A mapping that starts on the item's own line, its keys two columns in.
                self.lines[self.at] = " " * (indent + 2) + content
                items.append(self.mapping(indent + 2))
            else:
                self.at += 1
                items.append(self.value(content, indent))


def parse(text):
    """The document as dicts, lists and text (see `scalar`)."""
    reader = _Reader(text)
    document = reader.node(0)
    if reader.peek() is not None:
        raise YamlSubsetError(f"line {reader.at + 1}: text after the document")
    return document


def load(path):
    return parse(Path(path).read_text(encoding="utf-8"))


# --- The surface ------------------------------------------------------------------------------------


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def surface(document):
    """Everything in the document, with each script body replaced by its SHA-256."""
    if isinstance(document, dict):
        return {
            key: digest(value) if key in SCRIPT_KEYS and isinstance(value, str) else surface(value)
            for key, value in document.items()
        }
    if isinstance(document, list):
        return [surface(item) for item in document]
    return document


def documented_job_ids():
    """The job ids azure-pipelines/chain-findings.yml tells callers to name in `dependsOn`."""
    text = (AZURE / "chain-findings.yml").read_text(encoding="utf-8")
    listed = re.search(r"(?m)^#\s+dependsOn: \[([^\]\n]*)\]", text)
    return [item.strip() for item in listed[1].split(",")]


def pipeline_document(stem):
    """The pipeline a caller gets from azure-pipelines/<stem>.yml."""
    return load(AZURE / f"{stem}.yml")


def current_surface():
    return {
        "files": {
            f"azure-pipelines/{stem}.yml": surface(pipeline_document(stem)) for stem in HAND_WRITTEN
        },
        "chain-findings documents dependsOn": documented_job_ids(),
    }


def _golden():
    if UPDATE:
        text = json.dumps(current_surface(), indent=2, sort_keys=True, ensure_ascii=False)
        SURFACE_GOLDEN.write_text(text + "\n", encoding="utf-8", newline="\n")
    return json.loads(SURFACE_GOLDEN.read_text(encoding="utf-8"))


# --- Scenarios --------------------------------------------------------------------------------------


@pytest.mark.parametrize("stem", HAND_WRITTEN)
def test_given_a_hand_written_azure_pipeline_when_read_then_its_surface_matches_the_golden(stem):
    path = f"azure-pipelines/{stem}.yml"
    golden = _golden()["files"][path]

    found = surface(pipeline_document(stem))

    hint = "a caller-visible change: regenerate the golden only if it is deliberate"
    assert found == golden, f"{path}: {hint}"


def test_given_the_surface_golden_when_read_then_it_records_each_part_of_every_pipeline():
    files = _golden()["files"]

    assert sorted(files) == sorted(f"azure-pipelines/{stem}.yml" for stem in HAND_WRITTEN)
    for path, recorded in files.items():
        names = [parameter["name"] for parameter in recorded["parameters"]]
        assert len(names) == len(set(names)) > 0, path
        (job,) = recorded["jobs"]
        assert {"job", "displayName", "pool", "timeoutInMinutes", "steps"} <= set(job), path
        assert all("displayName" in step for step in job["steps"] if "checkout" not in step), path
        checkouts = [step for step in job["steps"] if "checkout" in step]
        assert checkouts == job["steps"][:1], path
        published = [step for step in job["steps"] if "publish" in step]
        assert published and all("artifact" in step for step in published), path


def test_given_chain_findings_usage_note_when_read_then_each_job_id_it_names_still_exists():
    golden = _golden()
    ids = {
        job["job"]: path for path, recorded in golden["files"].items() for job in recorded["jobs"]
    }

    documented = documented_job_ids()

    assert documented == golden["chain-findings documents dependsOn"]
    assert documented == ["AppsecSecretsScan", "AppsecDetectXShell"]
    assert {name: ids.get(name) for name in documented} == {
        "AppsecSecretsScan": "azure-pipelines/secrets-scan.yml",
        "AppsecDetectXShell": "azure-pipelines/detect-xshell.yml",
    }


READER_SAMPLE = """\
# comment
parameters:
  - name: gate   # trailing comment
    type: string
    default: ''  # empty
    values: [warn, 'fail']
jobs:
  - job: One
    steps:
      - script: |
          echo "a # not a comment"

            indented
          done
        displayName: Step
      - script: |-
          kept
      - bash: plain $(Value)
    variables:
      A: "x\\"y"
"""


def test_given_a_sample_of_the_yaml_subset_when_read_then_each_construct_has_its_yaml_value():
    document = parse(READER_SAMPLE)

    assert document == {
        "parameters": [
            {"name": "gate", "type": "string", "default": "", "values": ["warn", "fail"]}
        ],
        "jobs": [
            {
                "job": "One",
                "steps": [
                    {
                        "script": 'echo "a # not a comment"\n\n  indented\ndone\n',
                        "displayName": "Step",
                    },
                    {"script": "kept"},
                    {"bash": "plain $(Value)"},
                ],
                "variables": {"A": 'x"y'},
            }
        ],
    }


@pytest.mark.parametrize("text", ["a: >\n  folded\n", "a: {b: c}\n", "a: b\n   c: d\n"])
def test_given_yaml_the_reader_does_not_know_when_read_then_it_refuses_instead_of_guessing(text):
    with pytest.raises(YamlSubsetError):
        parse(text)


def _yaml_value(node):
    """PyYAML's value in the reader's terms: plain scalars as their text."""
    if isinstance(node, bool):
        return "true" if node else "false"
    if isinstance(node, int):
        return str(node)
    if isinstance(node, dict):
        return {str(key): _yaml_value(value) for key, value in node.items()}
    if isinstance(node, list):
        return [_yaml_value(item) for item in node]
    return node


READ_FILES = sorted(
    path.relative_to(ROOT).as_posix()
    for path in AZURE.rglob("*.yml")
    if "${{ each" not in path.read_text(encoding="utf-8")
    and "${{ if" not in path.read_text(encoding="utf-8")
)


@pytest.mark.parametrize("relative", READ_FILES)
def test_given_an_azure_file_when_parsed_by_pyyaml_then_the_text_reader_agrees(relative):
    yaml = pytest.importorskip("yaml")
    text = (ROOT / relative).read_text(encoding="utf-8")

    expected = _yaml_value(yaml.safe_load(text))

    # Runs where PyYAML is installed (not in CI): it proves the reader the golden relies on.
    assert parse(text) == expected


def test_given_the_azure_folder_when_listed_then_the_reader_covers_every_hand_written_file():
    assert {f"azure-pipelines/{stem}.yml" for stem in HAND_WRITTEN} <= set(READ_FILES)
