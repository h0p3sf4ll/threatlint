#!/usr/bin/env python3
"""Prompt surfaces: what each Python surface hands a model, in full and as a golden skeleton.

Usage:
  py -3 scripts/prompt_surfaces.py --list
  py -3 scripts/prompt_surfaces.py <surface> <case>              print the full text
  py -3 scripts/prompt_surfaces.py --skeleton <surface> <case>   print the golden form
  THREATLINT_UPDATE_PROMPT_GOLDENS=1 py -3 scripts/prompt_surfaces.py --write-goldens

A golden, tests/fixtures/prompts/<surface>/<case>.txt, is the exact text one surface composes for one
case, with canonical source text replaced by markers <<tl:KIND:ARG>> from a closed vocabulary:

  agent-file:ID       the agent's Markdown file as read in text mode (frontmatter included)
  agent-body:ID       the agent's Markdown body (frontmatter removed, trimmed)
  skill-body:ID       a skill's Markdown body (frontmatter removed, trimmed)
  report-style        the shared report-writing rule (agent-contracts.json reportStyle, trimmed)
  contract-inputs:ID, contract-outputs:ID, contract-boundaries:ID
                      the agent's handoff contract fields
  agent-prompt:ID     threatlint.skills.agent_prompt(ID): allowed only on surfaces that wrap it
  input:NAME          a value the renderer supplies for this run (a temporary path)
  repeat:UNIT.COUNT   COUNT copies of a filler unit, so a truncated fake input stays short

Everything that makes up the composition stays literal: headings, contract sentences, envelopes, the
CI runner's legacy templates and appended text. Each surface has a closed list of the marker kinds it
may use, and no surface may use the marker its own function defines, so the agent-prompt golden shows
how agent_prompt is composed instead of shrinking to one marker. A case's markers are limited to its
own agent and that agent's skills.

Renderers call production code with fakes, at the model-call boundary where one exists (the call to
the provider client, the stdin a CLI receives). Nothing starts a process or opens a connection, and
every file a renderer writes lands under its own temporary folder: an audit hook refuses any other
write while a renderer runs, and an installer runs only with its destination and its home lookup
pointed at that folder.

Regenerating the goldens is a separate command that also needs THREATLINT_UPDATE_PROMPT_GOLDENS=1 (not
THREATLINT_UPDATE_GOLDEN, which the requirement ledger uses). A golden never changes to make a test
pass: it changes only together with a change in what a model is told. Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "src" / "threatlint" / "data"
GOLDENS = ROOT / "tests" / "fixtures" / "prompts"
MARKER_HASHES = GOLDENS / "markers.sha256.json"
UPDATE_VARIABLE = "THREATLINT_UPDATE_PROMPT_GOLDENS"
RUNTIME = "py"

if importlib.util.find_spec("threatlint") is None:  # run as a command, outside PYTHONPATH=src
    sys.path.insert(0, str(ROOT / "src"))

MARKER = re.compile(r"<<tl:([a-z][a-z-]*)(?::([A-Za-z0-9._=-]+))?>>")
MARKER_START = "<<tl:"
# The kinds whose values both runtimes read from the same source files (markers.sha256.json).
SHARED_KINDS = (
    "agent-file",
    "agent-body",
    "skill-body",
    "report-style",
    "contract-inputs",
    "contract-outputs",
    "contract-boundaries",
)
KINDS = (*SHARED_KINDS, "agent-prompt", "input", "repeat")
CONTRACT_FIELDS = ("inputs", "outputs", "boundaries")
# A filler unit for large fake inputs; a run of at least REPEAT_MINIMUM copies becomes one marker.
REPEAT_UNITS = {"digits": "0123456789"}
REPEAT_MINIMUM = 4
# What a golden must not hold: a drive letter (not after a letter or a backslash, so a JSON-escaped
# "question:\n" does not match), a home or temporary folder, or this script's temporary prefix.
MACHINE_PATH = re.compile(
    r"(?<![A-Za-z\\])[A-Za-z]:[\\/]|/Users/|/home/|/private/var/|/var/folders/|AppData|tl-prompt-"
)
TEMPORARY_PREFIX = "tl-prompt-"


@dataclass(frozen=True)
class Rendered:
    """One case's full text, and the per-run values (temporary paths) its input markers stand for."""

    text: str
    inputs: Mapping[str, str]


@dataclass(frozen=True)
class Surface:
    """One composing surface: its cases, how each is rendered, and the marker kinds it may use.

    `defines` is the marker kind of the function under test, if it has one: it is never allowed here."""

    name: str
    allowed: frozenset[str]
    cases: Callable[[], tuple[str, ...]]
    render: Callable[[str], Rendered]
    agent_of: Callable[[str], str | None]
    defines: str | None = None


def parts(*named: tuple[str, str]) -> str:
    """Join named parts so that a golden shows where each starts and ends, trailing newlines included."""
    return "".join(f"=== {name} ===\n{text}\n=== end {name} ===\n" for name, text in named)


def skill_map() -> dict[str, list[str]]:
    return json.loads((DATA / "agent-skills.json").read_text(encoding="utf-8"))


def _contracts() -> dict:
    return json.loads((DATA / "agent-contracts.json").read_text(encoding="utf-8"))


def _markdown_body(raw: str) -> str:
    from threatlint.skills import markdown_body  # noqa: PLC0415

    return markdown_body(raw)


def canonical_values(
    agent_id: str, kinds: frozenset[str] | tuple[str, ...] = KINDS
) -> dict[str, str]:
    """Marker -> value for one agent and its own skills, limited to `kinds`. Fails closed on an unknown
    agent, an empty value, or a value that already holds a marker."""
    registry = skill_map()
    if agent_id not in registry:
        raise KeyError(f"unknown agent: {agent_id}")
    values: dict[str, str] = {}
    raw = (DATA / "agents" / f"{agent_id}.md").read_text(encoding="utf-8")
    values[f"<<tl:agent-file:{agent_id}>>"] = raw
    values[f"<<tl:agent-body:{agent_id}>>"] = _markdown_body(raw)
    for skill in registry[agent_id]:
        source = (DATA / "skills" / skill / "SKILL.md").read_text(encoding="utf-8")
        values[f"<<tl:skill-body:{skill}>>"] = _markdown_body(source)
    contracts = _contracts()
    values["<<tl:report-style>>"] = str(contracts.get("reportStyle", "")).strip()
    for field in CONTRACT_FIELDS:
        values[f"<<tl:contract-{field}:{agent_id}>>"] = contracts["agents"][agent_id][field]
    if "agent-prompt" in kinds:
        from threatlint.skills import agent_prompt  # noqa: PLC0415

        values[f"<<tl:agent-prompt:{agent_id}>>"] = agent_prompt(agent_id)
    chosen = {marker: value for marker, value in values.items() if _kind(marker) in kinds}
    for marker, value in chosen.items():
        if not value or MARKER_START in value:
            raise ValueError(f"canonical value for {marker} is empty or holds a marker")
    return chosen


def shared_marker_hashes() -> dict[str, str]:
    """SHA-256 of every shared marker's value, for all agents and skills (markers.sha256.json)."""
    hashes: dict[str, str] = {}
    for agent_id in skill_map():
        for marker, value in canonical_values(agent_id, SHARED_KINDS).items():
            hashes[marker] = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return dict(sorted(hashes.items()))


def _kind(marker: str) -> str:
    match = MARKER.fullmatch(marker)
    if not match:
        raise ValueError(f"malformed marker: {marker}")
    return match.group(1)


def compress(text: str, values: Mapping[str, str], *, repeat: bool = False) -> str:
    """Replace each value (longest first) with its marker, then runs of a filler unit when `repeat`."""
    if MARKER_START in text:
        raise ValueError("rendered text already contains '<<tl:'; a golden would be ambiguous")
    for marker, value in sorted(values.items(), key=lambda item: (-len(item[1]), item[0])):
        if not value or MARKER_START in value:
            raise ValueError(f"value for {marker} is empty or holds a marker")
        text = text.replace(value, marker)
    if repeat:
        for name, unit in REPEAT_UNITS.items():
            pattern = re.compile(f"(?:{re.escape(unit)}){{{REPEAT_MINIMUM},}}")
            text = pattern.sub(
                lambda match, name=name, unit=unit: (
                    f"<<tl:repeat:{name}.{len(match.group()) // len(unit)}>>"
                ),
                text,
            )
    return text


def expand(
    skeleton: str, values: Mapping[str, str], allowed: frozenset[str] | tuple[str, ...] = KINDS
) -> str:
    """Replace every marker with its value. Fails closed (KeyError naming the marker) on a malformed or
    unknown marker, a kind outside `allowed`, or a marker with no value."""
    if skeleton.count(MARKER_START) != len(MARKER.findall(skeleton)):
        bad = re.search(r"<<tl:[^\n]{0,60}", skeleton)
        raise KeyError(f"malformed marker: {bad.group() if bad else MARKER_START}")

    def value(match: re.Match[str]) -> str:
        kind, argument = match.group(1), match.group(2) or ""
        if kind not in KINDS or kind not in allowed:
            raise KeyError(f"marker not allowed here: {match.group()}")
        if kind == "repeat":
            name, _, count = argument.partition(".")
            if name not in REPEAT_UNITS or not count.isdigit():
                raise KeyError(f"unknown marker: {match.group()}")
            return REPEAT_UNITS[name] * int(count)
        if match.group() not in values:
            raise KeyError(f"unknown marker: {match.group()}")
        return values[match.group()]

    return MARKER.sub(value, skeleton)


def machine_paths(text: str) -> list[str]:
    """Every place in a golden that looks like a machine path."""
    return [match.group() for match in MACHINE_PATH.finditer(text)]


# ── Surfaces ─────────────────────────────────────────────────────────────────────────────────────

SURFACES: dict[str, Surface] = {}


def surface(name: str) -> Surface:
    if name not in SURFACES:
        raise KeyError(f"unknown surface: {name}; known: {', '.join(SURFACES) or 'none'}")
    return SURFACES[name]


def _checked(name: str, case: str) -> Surface:
    found = surface(name)
    if case not in found.cases():
        raise KeyError(f"unknown case for {name}: {case}")
    return found


def values_for(found: Surface, case: str, rendered: Rendered) -> dict[str, str]:
    """The marker values one case may use: its agent's canonical values and the run's inputs."""
    agent = found.agent_of(case)
    values = canonical_values(agent, found.allowed) if agent else {}
    if "input" in found.allowed:
        values.update({f"<<tl:input:{key}>>": value for key, value in rendered.inputs.items()})
    elif rendered.inputs:
        raise ValueError(f"{found.name} renders inputs but does not allow input markers")
    return values


def render(name: str, case: str) -> Rendered:
    """Render one case in full. KeyError for an unknown surface or case, before anything runs."""
    return _checked(name, case).render(case)


def skeleton(name: str, case: str, rendered: Rendered | None = None) -> str:
    found = _checked(name, case)
    rendered = rendered or found.render(case)
    return compress(
        rendered.text, values_for(found, case, rendered), repeat="repeat" in found.allowed
    )


def expand_golden(name: str, case: str, golden: str, rendered: Rendered) -> str:
    found = _checked(name, case)
    return expand(golden, values_for(found, case, rendered), found.allowed)


def golden_path(name: str, case: str) -> Path:
    return GOLDENS / name / f"{case}.txt"


def write_goldens(environ: Mapping[str, str] = os.environ, root: Path = GOLDENS) -> list[Path]:
    """Rewrite this runtime's goldens and markers.sha256.json. Refuses unless UPDATE_VARIABLE is 1."""
    if environ.get(UPDATE_VARIABLE) != "1":
        raise PermissionError(f"set {UPDATE_VARIABLE}=1 to rewrite the prompt goldens")
    written = []
    for name, found in SURFACES.items():
        directory = root / name
        directory.mkdir(parents=True, exist_ok=True)
        cases = found.cases()
        for stale in directory.glob("*.txt"):
            if stale.stem not in cases:
                stale.unlink()
        for case in cases:
            path = directory / f"{case}.txt"
            path.write_bytes(skeleton(name, case).encode("utf-8"))
            written.append(path)
    root.mkdir(parents=True, exist_ok=True)
    hashes = root / MARKER_HASHES.name
    hashes.write_bytes((json.dumps(shared_marker_hashes(), indent=2) + "\n").encode("utf-8"))
    written.append(hashes)
    return written


# ── Command line ─────────────────────────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None, out=None) -> int:
    out = out or sys.stdout
    parser = argparse.ArgumentParser(description="Render Threatlint prompt surfaces and goldens.")
    parser.add_argument("--list", action="store_true", help="list every surface and its cases")
    parser.add_argument("--skeleton", action="store_true", help="print the golden form")
    parser.add_argument(
        "--write-goldens", action="store_true", help=f"rewrite goldens ({UPDATE_VARIABLE}=1)"
    )
    parser.add_argument("names", nargs="*", metavar="surface case")
    args = parser.parse_args(argv)
    if args.list:
        for name, found in SURFACES.items():
            print(f"{name}: {' '.join(found.cases())}", file=out)
        return 0
    if args.write_goldens:
        try:
            written = write_goldens()
        except PermissionError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 2
        print(
            f"{len(written)} files written under {GOLDENS.relative_to(ROOT).as_posix()}", file=out
        )
        return 0
    if len(args.names) != 2:
        print("ERROR: give a surface and a case, or --list", file=sys.stderr)
        return 2
    name, case = args.names
    try:
        rendered = render(name, case)
        text = skeleton(name, case, rendered) if args.skeleton else rendered.text
    except KeyError as error:
        print(f"ERROR: {error.args[0]}", file=sys.stderr)
        print(f"Known surfaces: {', '.join(SURFACES) or 'none'}", file=sys.stderr)
        return 2
    out.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
