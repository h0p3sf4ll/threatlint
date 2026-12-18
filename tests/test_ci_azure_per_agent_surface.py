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

A per-agent pipeline that is a thin wrapper over templates/internal-per-agent-job.yml is read
through that template, the way Azure compiles it (see "Following a template" below), so the
golden describes what a caller gets whichever file holds each line.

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


# --- Following a template ---------------------------------------------------------------------------
# A per-agent pipeline may be a thin wrapper whose one job is the internal template below. Azure
# compiles such a file by inserting the arguments the wrapper passes (or the template's defaults)
# wherever the template says `${{ parameters.X }}`: a value that is a whole scalar replaces it, and
# one inside text is inserted into that text, after YAML has read the block scalar, so the lines of a
# multi-line value keep their own indentation. compose() does the same on the parsed documents.
# The wrapper's own expressions stay as they are, so the composed pipeline can be compared with the
# hand-written one it replaced. composed_text() writes the same composition as YAML text, for the
# checks that read files as text; a scenario below proves both agree.
#
# Only the internal template is followed: templates/threatlint-job.yml, which chain-findings.yml
# calls, loops with `${{ each }}`, which this reader does not evaluate, so that file is read as
# written.

INTERNAL_TEMPLATE = "templates/internal-per-agent-job.yml"
FOLLOWED = (INTERNAL_TEMPLATE,)
EXPRESSION = re.compile(r"\$\{\{\s*parameters\.(\w+)\s*\}\}")
# Any compile-time `${{ }}` or runtime `$[ ]` expression (one level of brackets inside).
OTHER_EXPRESSION = re.compile(r"\$\{\{.*?\}\}|\$\[(?:[^\[\]]|\[[^\[\]]*\])*\]", re.S)


def _supplied(argument, caller, where):
    """The value the template receives: a wrapper's own `${{ parameters.X }}` is the caller's X."""
    whole = EXPRESSION.fullmatch(argument) if isinstance(argument, str) else None
    if whole and caller is not None:
        if whole[1] not in caller:
            raise YamlSubsetError(f"{where}: passes parameters.{whole[1]}, which has no value")
        return caller[whole[1]]
    return argument


def _arguments(template, passed, where, caller=None):
    """The template's parameters: what the wrapper passes, else the template's default.

    Azure may refuse to compile a template call that gives an empty string to a parameter
    without a default ("A value for the 'X' parameter must be provided"); the owner's preview
    checklist confirms it in a real project. The reader assumes it does: an argument that is '',
    or is a wrapper parameter whose value in `caller` is '', counts as not passed. Whether Azure
    then uses a non-empty default instead is not settled here: that case is refused too.
    """
    declared = {parameter["name"]: parameter for parameter in template.get("parameters") or []}
    unknown = sorted(set(passed) - set(declared))
    if unknown:
        raise YamlSubsetError(
            f"{where}: passes parameters the template does not declare: {unknown}"
        )
    values = {}
    for name, parameter in declared.items():
        empty = name in passed and _supplied(passed[name], caller, where) == ""
        if name in passed and not empty:
            values[name] = passed[name]
        elif "default" not in parameter:
            raise YamlSubsetError(
                f"{where}: a value for the required parameter {name} must be provided"
            )
        elif empty and parameter["default"] != "":
            raise YamlSubsetError(f"{where}: an empty {name} whose default is not empty")
        else:
            # An empty argument keeps its expression text (the default is '' too), so the
            # composed text stays byte-identical to the file the wrapper replaced.
            values[name] = passed[name] if empty else parameter["default"]
    return values


def _refuse_other_expressions(text):
    """Only `${{ parameters.X }}` is evaluated: any other expression fails the read."""
    rest = EXPRESSION.sub("", text)
    if "${{" in rest or "$[" in rest:
        raise YamlSubsetError(f"an expression the reader does not evaluate: {text}")


def insert(node, values):
    """Azure's compile-time insertion of a template's parameters into its nodes."""
    if isinstance(node, str):
        _refuse_other_expressions(node)
        whole = EXPRESSION.fullmatch(node)
        if whole:
            value = values[whole[1]]
            if isinstance(value, str):
                _refuse_other_expressions(value)
            return value
        return EXPRESSION.sub(lambda found: _inserted(values[found[1]]), node)
    if isinstance(node, dict):
        for key in node:
            _refuse_other_expressions(key)
        return {key: insert(value, values) for key, value in node.items()}
    if isinstance(node, list):
        return [insert(item, values) for item in node]
    return node


def _inserted(value):
    if not isinstance(value, str):
        raise YamlSubsetError(f"a value that is not text inserted into text: {value!r}")
    # The template's own lines are checked where they are read; a value is checked here.
    _refuse_other_expressions(value)
    return value


def _followed_jobs(document):
    jobs = document.get("jobs") if isinstance(document, dict) else None
    return [job for job in jobs or [] if isinstance(job, dict) and job.get("template") in FOLLOWED]


def compose(path, caller=None):
    """The pipeline in the file, with each job that is the internal template expanded.

    With `caller`, the wrapper's own parameter values, an empty value is checked the way Azure
    checks it (see _arguments); without it, only an argument written as '' is.
    """
    path = Path(path)
    document = load(path)
    if not _followed_jobs(document):
        return document
    jobs = []
    for job in document["jobs"]:
        if not isinstance(job, dict) or job.get("template") not in FOLLOWED:
            jobs.append(job)
            continue
        if set(job) - {"template", "parameters"}:
            raise YamlSubsetError(f"{path.name}: a template job with keys of its own")
        template = load(path.parent / job["template"])
        where = f"{path.name} -> {job['template']}"
        values = _arguments(template, job.get("parameters") or {}, where, caller)
        jobs.extend(insert(template["jobs"], values))
    return {**document, "jobs": jobs}


BLOCK_HEADER = re.compile(r"^ *(?:- )?(?:[^\s:#'\"][^:]*:[ \t]+)?\|[+-]?$")


def _block_depths(lines):
    """For each line, the indentation of the block scalar content it belongs to, or None."""
    depths = [None] * len(lines)
    number = 0
    while number < len(lines):
        header = lines[number]
        number += 1
        if not BLOCK_HEADER.match(header.rstrip()):
            continue
        depth, end = None, number
        for following in range(number, len(lines)):
            line = lines[following]
            if not line.strip():
                continue
            if depth is None:
                if _indent(line) <= _indent(header):
                    break
                depth = _indent(line)
            if _indent(line) < depth:
                break
            end = following + 1
        for inside in range(number, end):
            depths[inside] = depth
        number = end
    return depths


def _expand_lines(lines, values):
    expanded = []
    for line, depth in zip(lines, _block_depths(lines)):
        if depth is None and line.lstrip().startswith("#"):
            expanded.append(line)
            continue
        _refuse_other_expressions(line)

        def value_text(found, depth=depth):
            value = _inserted(values[found[1]])
            if "\n" not in value:
                return value
            if depth is None:
                raise YamlSubsetError(f"a multi-line value outside a block scalar: {line}")
            first, *rest = value.split("\n")
            return first + "".join("\n" + (" " * depth + more if more else "") for more in rest)

        expanded.append(EXPRESSION.sub(value_text, line))
    return expanded


def composed_text(path):
    """The file as YAML text, with the internal template written out in place of its job."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    document = parse(text)
    followed = _followed_jobs(document)
    if not followed:
        return text
    if document["jobs"] != followed or len(followed) != 1:
        raise YamlSubsetError(f"{path.name}: text is composed only for a single template job")
    (job,) = followed
    template_text = (path.parent / job["template"]).read_text(encoding="utf-8")
    where = f"{path.name} -> {job['template']}"
    values = _arguments(parse(template_text), job.get("parameters") or {}, where)
    lines = text.split("\n")
    template_lines = template_text.split("\n")
    head = lines[: lines.index("jobs:") + 1]
    body = template_lines[template_lines.index("jobs:") + 1 :]
    return "\n".join(head + _expand_lines(body, values))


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


def pipeline_document(stem, caller=None):
    """The pipeline a caller gets from azure-pipelines/<stem>.yml, the internal template expanded."""
    return compose(AZURE / f"{stem}.yml", caller)


def job_variables(job):
    """A job's variables as {name: value}, written as a mapping or as a list of `- name:` items."""
    declared = job.get("variables") or {}
    if isinstance(declared, list):
        return {item["name"]: item["value"] for item in declared}
    return dict(declared)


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
        # self first; a per-agent pipeline then checks out the pinned Threatlint resource.
        checkouts = [step for step in job["steps"] if "checkout" in step]
        assert checkouts == job["steps"][: len(checkouts)], path
        assert checkouts[0]["checkout"] == "self", path
        assert len(checkouts) == (1 if path.endswith("/auto-fix.yml") else 2), path
        published = [step for step in job["steps"] if "publish" in step]
        assert published and all("artifact" in step for step in published), path


SOURCE_FOLDER = "$(Pipeline.Workspace)/s/source"
THREATLINT_CHECKOUT = {
    "checkout": "${{ parameters.threatlintRepository }}",
    "fetchDepth": "1",
    "persistCredentials": "false",
    "path": "s/.threatlint",
}


def _reads_the_repository(script):
    """A script that reads the caller's files: a Claude program that builds context or a diff,
    appsec_api.py, or the deterministic detector."""
    if "threatlint detect-xshell" in script or re.search(
        r"python3 (?:-[A-Za-z]+ )*\S*appsec_api\.py", script
    ):
        return True
    return bool(re.search(r"python3 (?:-[A-Za-z]+ )*- <<", script)) and (
        "['git'" in script or "inside_checkout(" in script
    )


@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_a_per_agent_pipeline_when_read_then_its_helpers_come_from_the_pinned_threatlint_checkout(
    stem,
):
    document = pipeline_document(stem)
    (job,) = document["jobs"]
    declared = {parameter["name"]: parameter for parameter in document["parameters"]}
    scripts = [step for step in job["steps"] if "script" in step]

    assert declared["threatlintRepository"] == {
        "name": "threatlintRepository",
        "type": "string",
        "default": "threatlint",
    }
    # self at s/source, then the Threatlint resource at s/.threatlint without credentials, both
    # before any script runs.
    assert {key: job["steps"][0][key] for key in ("checkout", "path")} == {
        "checkout": "self",
        "path": "s/source",
    }
    assert job["steps"][1] == THREATLINT_CHECKOUT
    assert job_variables(job)["TL_ROOT"] == "$(Pipeline.Workspace)/s/.threatlint"
    for step in scripts:
        name = step["displayName"]
        # Options such as -E may come before the script: `python3 -E "$TL_ROOT/x.py"`.
        helpers = re.findall(r"python3 (?:-[A-Za-z]+ )*(\"?[^\s\"]+\.py)", step["script"])
        assert all(helper.startswith('"$TL_ROOT/.github/scripts/') for helper in helpers), name
        # Only a step that reads the repository runs in it.
        reads = _reads_the_repository(step["script"])
        assert (step.get("workingDirectory") == SOURCE_FOLDER) is reads, name
        assert "pip install --quiet ." not in step["script"], name
    if stem == "detect-xshell":
        (install,) = [step for step in scripts if step["displayName"] == "Install Threatlint"]
        assert install["script"].endswith(
            'cd "$pip_dir" && python3 -E -m pip install --quiet "$TL_ROOT"\n'
        )


@pytest.mark.parametrize("stem", PER_AGENT)
def test_given_a_per_agent_pipeline_when_its_job_variables_are_read_then_each_is_read_only(stem):
    # Azure runs every `##vso[task.setvariable variable=TL_ROOT]...` line a step prints, and the
    # model's text, a report or a caller's value can carry one. A read-only variable keeps its
    # value for every later step, so the helpers, the report and the gate stay where the job put
    # them. The renderer does not run logging commands, so the declaration is pinned here and
    # Azure's refusal is on the owner's preview checklist.
    (job,) = pipeline_document(stem)["jobs"]

    declared = job["variables"]

    assert isinstance(declared, list)
    assert {"TL_ROOT", "REPORT_FILE", "GATE_SEVERITY"} <= {item["name"] for item in declared}
    for item in declared:
        assert sorted(item) == ["name", "readonly", "value"], item
        assert item["readonly"] == "true", item["name"]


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


RESOURCE_CHECKOUT = "checkout: ${{ parameters.threatlintRepository }}"


def _checks_out_the_resource(path):
    """The file checks out the Threatlint resource itself or through a job template it calls."""
    if RESOURCE_CHECKOUT in path.read_text(encoding="utf-8"):
        return True
    jobs = load(path).get("jobs") or []
    templates = [job.get("template") for job in jobs if isinstance(job, dict)]
    return any(
        RESOURCE_CHECKOUT in (path.parent / template).read_text(encoding="utf-8")
        for template in templates
        if template
    )


@pytest.mark.parametrize(
    "name", sorted(path.name for path in AZURE.glob("*.yml") if _checks_out_the_resource(path))
)
def test_given_a_template_that_checks_out_threatlint_when_read_then_it_takes_the_resource_alias(
    name,
):
    # The README tells a caller that imported Threatlint under another alias to pass it as
    # threatlintRepository. Azure refuses a template call with an undeclared parameter, and
    # without one the job checks out the alias `threatlint`, which that pipeline does not declare.
    path = AZURE / name
    document = load(path)
    declared = {parameter["name"]: parameter for parameter in document["parameters"]}

    assert declared.get("threatlintRepository") == {
        "name": "threatlintRepository",
        "type": "string",
        "default": "threatlint",
    }
    for job in document["jobs"]:
        if "template" in job:
            passed = job["parameters"]["threatlintRepository"]
            assert passed == "${{ parameters.threatlintRepository }}", job["template"]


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


WRAPPED = tuple(stem for stem in PER_AGENT if _followed_jobs(load(AZURE / f"{stem}.yml")))
MACRO_LIKE = re.compile(r"\$\([A-Za-z_][\w.]*\)")


def azure_expansions(text):
    """What Azure would expand in `text`: `$(Name)` macros, every `${{ }}` compile-time expression
    (parameters, variables, conditionals) and every `$[ ]` runtime expression."""
    found = MACRO_LIKE.findall(text)
    found += OTHER_EXPRESSION.findall(text)
    return found


@pytest.mark.parametrize("stem", WRAPPED)
def test_given_a_wrapper_when_its_model_text_is_read_then_azure_has_nothing_to_expand_in_it(stem):
    (job,) = load(AZURE / f"{stem}.yml")["jobs"]
    passed = job["parameters"]

    model_text = "\n".join(passed[name] for name in ("system", "context", "prompt"))

    # Azure expands a $(Name) macro anywhere in a script, and a caller's value pasted into the
    # program could break out of its string: text the model reads holds no macro and no
    # expression. Caller values (red-team's target, compliance-check's frameworks) come from env.
    assert azure_expansions(model_text) == []


@pytest.mark.parametrize(
    "value",
    [
        "${{ variables['System.AccessToken'] }}",
        "${{ if eq(parameters.target, '') }}",
        "$[ variables['System.AccessToken'] ]",
        "$(System.AccessToken)",
    ],
    ids=["variables-expression", "conditional-expression", "runtime-expression", "macro"],
)
def test_given_model_text_with_an_expression_when_the_guard_reads_it_then_it_is_reported(value):
    model_text = f"prompt = f'''Focus on {value}'''"

    assert azure_expansions(model_text) == [value]


def test_given_the_per_agent_pipelines_when_read_then_eight_wrap_the_internal_template():
    # detect-xshell, pr-review and threat-model keep steps of their own and stay hand-written.
    assert WRAPPED == (
        "api-security",
        "auth-review",
        "cicd-audit",
        "compliance-check",
        "dependency-audit",
        "iac-review",
        "red-team",
        "secrets-scan",
    )


# --- Scenarios: following the internal template ------------------------------------------------------

SPEC_TEMPLATE = """\
# internal
parameters:
  - name: jobName
    type: string
  - name: model
    type: string
  - name: body
    type: string
  - name: options
    type: string
    default: '--quiet \\'
  - name: when
    type: string
    default: always()

jobs:
  - job: ${{ parameters.jobName }}
    steps:
      - script: |
          run \\
            ${{ parameters.options }}
            --model "${{ parameters.model }}"
          ${{ parameters.body }}
          done
        displayName: Run ${{ parameters.jobName }}
        condition: ${{ parameters.when }}
"""

SPEC_WRAPPER = """\
# usage note
parameters:
  - name: model
    type: string
    default: ''

jobs:
  - template: templates/internal-per-agent-job.yml
    parameters:
      jobName: Demo
      model: ${{ parameters.model }}
      options: |-
        --quiet \\
          --target "${{ parameters.model }}" \\
      body: |-
        if true; then
          echo "x"

        fi
"""

SPEC_COMPOSED = {
    "parameters": [{"name": "model", "type": "string", "default": ""}],
    "jobs": [
        {
            "job": "Demo",
            "steps": [
                {
                    "script": (
                        "run \\\n"
                        "  --quiet \\\n"
                        '  --target "${{ parameters.model }}" \\\n'
                        '  --model "${{ parameters.model }}"\n'
                        "if true; then\n"
                        '  echo "x"\n'
                        "\n"
                        "fi\n"
                        "done\n"
                    ),
                    "displayName": "Run Demo",
                    "condition": "always()",
                }
            ],
        }
    ],
}


def _spec_files(tmp_path, wrapper=SPEC_WRAPPER, template=SPEC_TEMPLATE):
    (tmp_path / "templates").mkdir(exist_ok=True)
    (tmp_path / INTERNAL_TEMPLATE).write_text(template, encoding="utf-8")
    path = tmp_path / "demo.yml"
    path.write_text(wrapper, encoding="utf-8")
    return path


def test_given_a_wrapper_of_the_internal_template_when_composed_then_azure_insertion_is_emulated(
    tmp_path,
):
    path = _spec_files(tmp_path)

    composed = compose(path)

    # Whole-scalar arguments replace the expression, text arguments are inserted, a multi-line one
    # keeps its own indentation, a missing one takes the default, and the wrapper's own expressions
    # stay for the renderer to fill in.
    assert composed == SPEC_COMPOSED


def test_given_a_wrapper_when_composed_as_text_then_the_text_reads_as_the_composed_pipeline(
    tmp_path,
):
    path = _spec_files(tmp_path)

    text = composed_text(path)

    assert text.startswith("# usage note\nparameters:\n")
    assert "# internal" not in text
    assert parse(text) == compose(path) == SPEC_COMPOSED


def test_given_a_file_that_is_not_a_wrapper_when_composed_then_it_is_read_as_written(tmp_path):
    path = _spec_files(tmp_path, wrapper="jobs:\n  - template: templates/other.yml\n")

    assert compose(path) == load(path)
    assert composed_text(path) == path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "wrapper_change, template_change, message",
    [
        (("jobName: Demo", "jobName: Demo\n      extra: x"), None, "does not declare"),
        (("      jobName: Demo\n", ""), None, "required parameter jobName"),
        (None, ("condition: ${{ parameters.when }}", "condition: ${{ if true }}"), "evaluate"),
    ],
    ids=["undeclared-argument", "missing-argument", "conditional-insertion"],
)
def test_given_a_wrapper_azure_would_refuse_or_the_reader_cannot_follow_when_composed_then_it_fails(
    tmp_path, wrapper_change, template_change, message
):
    wrapper, template = SPEC_WRAPPER, SPEC_TEMPLATE
    if wrapper_change:
        wrapper = wrapper.replace(*wrapper_change)
    if template_change:
        template = template.replace(*template_change)
    path = _spec_files(tmp_path, wrapper, template)

    with pytest.raises(YamlSubsetError, match=message):
        compose(path)
    with pytest.raises(YamlSubsetError, match=message):
        composed_text(path)


@pytest.mark.parametrize(
    "value",
    [
        "echo ${{ variables['System.AccessToken'] }}",
        "${{ if eq(parameters.model, '') }}",
        "echo $[ variables['System.AccessToken'] ]",
    ],
    ids=["variables-expression", "conditional-expression", "runtime-expression"],
)
def test_given_a_wrapper_value_with_another_expression_when_composed_then_it_is_refused(
    tmp_path, value
):
    # The template's own lines are checked; a value the wrapper inserts must be checked too, or an
    # expression the reader does not evaluate would reach the composed pipeline unseen.
    wrapper = SPEC_WRAPPER.replace('  echo "x"', f"  {value}")
    path = _spec_files(tmp_path, wrapper)

    with pytest.raises(YamlSubsetError, match="does not evaluate"):
        compose(path)
    with pytest.raises(YamlSubsetError, match="does not evaluate"):
        composed_text(path)


def test_given_a_wrapper_scalar_value_with_another_expression_when_composed_then_it_is_refused(
    tmp_path,
):
    wrapper = SPEC_WRAPPER.replace("jobName: Demo", "jobName: ${{ variables.name }}")
    path = _spec_files(tmp_path, wrapper)

    with pytest.raises(YamlSubsetError, match="does not evaluate"):
        compose(path)
    with pytest.raises(YamlSubsetError, match="does not evaluate"):
        composed_text(path)


def test_given_an_empty_value_for_a_template_parameter_without_a_default_when_composed_then_it_is_refused(
    tmp_path,
):
    # SPEC_TEMPLATE's model has no default; the wrapper passes its own model, whose default is ''.
    path = _spec_files(tmp_path)

    with pytest.raises(YamlSubsetError, match="a value for the required parameter model"):
        compose(path, {"model": ""})
    assert compose(path, {"model": "custom-model-1"}) == SPEC_COMPOSED


def test_given_caller_values_without_a_wrapper_parameter_when_composed_then_the_file_is_named(
    tmp_path,
):
    path = _spec_files(tmp_path)

    with pytest.raises(YamlSubsetError, match=r"demo\.yml .*parameters\.model, which has no value"):
        compose(path, {})


def test_given_an_empty_literal_for_a_template_parameter_without_a_default_when_composed_then_it_is_refused(
    tmp_path,
):
    path = _spec_files(
        tmp_path, wrapper=SPEC_WRAPPER.replace("model: ${{ parameters.model }}", "model: ''")
    )

    with pytest.raises(YamlSubsetError, match="a value for the required parameter model"):
        compose(path)
    with pytest.raises(YamlSubsetError, match="a value for the required parameter model"):
        composed_text(path)


def test_given_an_empty_value_for_a_parameter_whose_default_is_not_empty_when_composed_then_it_is_refused(
    tmp_path,
):
    # Whether Azure would use '' or the default here is not settled, so the reader does not guess.
    path = _spec_files(
        tmp_path, wrapper=SPEC_WRAPPER.replace("jobName: Demo", "jobName: Demo\n      when: ''")
    )

    with pytest.raises(YamlSubsetError, match="an empty when whose default is not empty"):
        compose(path)


def _defaults(stem):
    return {
        parameter["name"]: parameter.get("default")
        for parameter in load(AZURE / f"{stem}.yml")["parameters"]
    }


DOCUMENTED_CALLERS = {
    "claude": {"anthropicApiKey": "test-anthropic-key"},
    "openai": {"provider": "openai", "openaiApiKey": "test-openai-key"},
}


@pytest.mark.parametrize("provider", sorted(DOCUMENTED_CALLERS))
@pytest.mark.parametrize("stem", WRAPPED)
def test_given_a_wrapper_called_with_its_defaults_when_composed_then_every_template_parameter_has_a_value(
    stem, provider
):
    # A Claude caller passes anthropicApiKey alone, an OpenAI caller its provider and
    # openaiApiKey: model, the other key and (in red-team) gateSeverity are then '', and the
    # internal template must accept that.
    caller = {**_defaults(stem), **DOCUMENTED_CALLERS[provider]}

    composed = compose(AZURE / f"{stem}.yml", caller)

    assert composed == pipeline_document(stem)
