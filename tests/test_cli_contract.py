"""Feature: the command-line contract stays the same while the CLI is restructured.

The golden file records every command, flag, choice, default and help string that `threatlint` accepts, read from
the argparse tree itself rather than from rendered help text (whose layout differs between Python versions).

When a command or flag is changed on purpose, regenerate the golden and review its diff:

    THREATLINT_UPDATE_GOLDEN=1 python -m pytest tests/test_cli_contract.py
"""

import argparse
import json
import os
from pathlib import Path

import pytest

GOLDEN = Path(__file__).parent / "fixtures" / "cli-contract.json"


def _text(value):
    """Help text with whitespace collapsed, so re-wrapping a source string is not a contract change."""
    return None if value in (None, argparse.SUPPRESS) else " ".join(str(value).split())


def _plain(value, replacements):
    """Defaults as plain data; machine-specific paths become placeholders."""
    if value is argparse.SUPPRESS:
        return "<suppressed>"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        for needle, placeholder in replacements:
            value = value.replace(needle, placeholder)
        return value
    if isinstance(value, (list, tuple)):
        return [_plain(item, replacements) for item in value]
    return f"<{type(value).__name__}>"


# A positional with one of these nargs may be left out. CPython before 3.12.7 also marked nargs='*'
# required, so a positional's required flag is derived from nargs, the rule argparse follows since.
_OPTIONAL_POSITIONAL_NARGS = (
    argparse.OPTIONAL,
    argparse.ZERO_OR_MORE,
    argparse.REMAINDER,
    argparse.SUPPRESS,
    0,
)


def _required(action):
    """An option's own required flag; for a positional, whether its nargs demands at least one value."""
    if action.option_strings:
        return bool(action.required)
    return action.nargs not in _OPTIONAL_POSITIONAL_NARGS


def _argument(action, replacements):
    return {
        "flags": list(action.option_strings),
        "dest": action.dest,
        "kind": type(action).__name__.lstrip("_"),
        "nargs": action.nargs
        if action.nargs is None or isinstance(action.nargs, int)
        else str(action.nargs),
        "required": _required(action),
        "default": _plain(action.default, replacements),
        "choices": None
        if action.choices is None
        else sorted(str(choice) for choice in action.choices),
        "type": getattr(action.type, "__name__", None) if action.type else None,
        "metavar": action.metavar
        if action.metavar is None or isinstance(action.metavar, str)
        else list(action.metavar),
        "help": _text(action.help),
        "hidden": action.help is argparse.SUPPRESS,
    }


def describe(parser, replacements=()):
    """The parser tree as plain data: arguments, exclusive groups, parser defaults and sub-commands, recursively."""
    arguments, commands, summaries = [], {}, {}
    for action in parser._actions:
        if isinstance(action, argparse._HelpAction):
            continue
        if isinstance(action, argparse._SubParsersAction):
            summaries.update(
                {choice.dest: _text(choice.help) for choice in action._choices_actions}
            )
            seen = {}
            for name, child in action.choices.items():
                # An alias points at the same parser; record it as an alias instead of describing it twice.
                if id(child) in seen:
                    commands[seen[id(child)]].setdefault("aliases", []).append(name)
                    continue
                seen[id(child)] = name
                commands[name] = {"summary": summaries.get(name), **describe(child, replacements)}
            continue
        arguments.append(_argument(action, replacements))
    return {
        "description": _text(parser.description),
        "epilog": _text(parser.epilog),
        "arguments": arguments,
        "exclusive": [
            {"required": group.required, "dests": [action.dest for action in group._group_actions]}
            for group in parser._mutually_exclusive_groups
        ],
        "defaults": {
            key: ("<callable>" if callable(value) else _plain(value, replacements))
            for key, value in sorted(parser._defaults.items())
        },
        "commands": commands,
    }


def _paths(tree, prefix="threatlint"):
    """Every command path with a fingerprint of its own contract, for a readable failure message."""
    own = {key: value for key, value in tree.items() if key != "commands"}
    found = {prefix: json.dumps(own, sort_keys=True)}
    for name, child in tree["commands"].items():
        found.update(_paths(child, f"{prefix} {name}"))
    return found


def _current(monkeypatch):
    from threatlint import cli

    # Defaults must not depend on the developer's shell: drop Threatlint settings other than the isolated home.
    for name in [
        name for name in os.environ if name.startswith("THREATLINT_") and name != "THREATLINT_HOME"
    ]:
        monkeypatch.delenv(name, raising=False)
    replacements = [
        (os.environ["THREATLINT_HOME"], "<threatlint-home>"),
        (str(Path.home()), "<home>"),
        (os.getcwd(), "<cwd>"),
    ]
    return describe(cli.build_parser(), replacements)


def test_given_the_cli_when_it_is_restructured_then_every_command_flag_default_and_help_string_is_unchanged(
    monkeypatch,
):
    update = (
        os.environ.get("THREATLINT_UPDATE_GOLDEN") == "1"
    )  # read before the environment is cleaned
    current = _current(monkeypatch)
    if update:
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(
            json.dumps(current, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
        )
        pytest.skip(f"Golden rewritten: {GOLDEN.name}")
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    before, after = _paths(golden), _paths(current)
    changed = sorted(path for path in before.keys() & after.keys() if before[path] != after[path])
    assert (
        sorted(before.keys() - after.keys()),
        sorted(after.keys() - before.keys()),
        changed,
    ) == ([], [], []), (
        "The command-line contract changed (removed, added, changed). If that is intended, regenerate the golden with "
        "THREATLINT_UPDATE_GOLDEN=1 and review its diff."
    )
    assert current == golden


def test_given_the_golden_then_it_covers_the_whole_command_tree():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    paths = _paths(golden)
    assert len(golden["commands"]) >= 20, "every top-level command is recorded"
    assert len(paths) >= 60, "sub-commands are recorded recursively"
    for expected in (
        "threatlint run",
        "threatlint install",
        "threatlint gitlab login",
        "threatlint detect-xshell fleet",
    ):
        assert expected in paths


@pytest.mark.parametrize(
    ("nargs", "required"),
    [
        (None, True),
        (1, True),
        (2, True),
        ("+", True),
        ("?", False),
        ("*", False),
        (argparse.REMAINDER, False),
    ],
)
def test_given_a_positional_when_described_then_required_follows_its_nargs_on_every_patch_release(
    nargs, required
):
    parser = argparse.ArgumentParser()
    action = parser.add_argument("paths", nargs=nargs)
    # CPython 3.12.0 to 3.12.6 marked nargs='*' required: the recorded field must not follow it.
    action.required = not required

    assert describe(parser)["arguments"][0]["required"] is required


@pytest.mark.parametrize("required", [True, False])
def test_given_an_option_when_described_then_its_own_required_flag_is_recorded(required):
    parser = argparse.ArgumentParser()
    parser.add_argument("--paths", nargs="*", required=required)

    assert describe(parser)["arguments"][0]["required"] is required
