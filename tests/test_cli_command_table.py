"""Feature: one command table drives the top-level parser and main's dispatch.

The table names cli-level functions only, so it never imports anything from a string and tests can still
patch the functions it names. Plugins are disabled or synthetic; handlers are fakes.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest
from test_cli_contract import describe
from test_cli_dispatch_invariants import DISPATCH

SRC = Path(__file__).resolve().parents[1] / "src"


@pytest.fixture
def cli(monkeypatch):
    from threatlint import cli as module
    from threatlint import integrations as registry

    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", "1")
    registry.reload()
    yield module
    registry.reload()


# These dispatch through the integration_handler default their own parsers set.
INTEGRATION_HANDLED = {
    "abap",
    "mobsf",
    "dojo",
    "sonar",
    "integrations",
    "security-scanner",
    "detect-xshell",
    "detect-2shell",
    "detect-4shell",
    "bom",
}


def _top_level(parser) -> list[str]:
    subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return list(subparsers.choices)


def _expanded(table) -> list[str]:
    return [name for row in table for names in row.names for name in names]


def test_given_the_command_table_with_plugins_disabled_then_its_names_are_the_parsers_in_order(cli):
    assert _expanded(cli._COMMANDS) == _top_level(cli.build_parser())


def test_given_the_command_table_then_every_reference_is_a_cli_level_function(cli):
    for row in cli._COMMANDS:
        for reference in (row.register, row.handler):
            if reference is None:
                continue
            assert ":" not in reference and "." not in reference
            assert callable(vars(cli)[reference]), reference


def test_given_the_command_table_then_only_integration_handler_commands_lack_a_table_handler(cli):
    handlers = {name: row.handler for row in cli._COMMANDS for names in row.names for name in names}
    assert {name for name, handler in handlers.items() if handler is None} == INTEGRATION_HANDLED


def test_given_a_registration_function_patched_on_cli_when_the_parser_builds_then_it_is_used(
    cli, monkeypatch
):
    calls = []
    original = cli._add_list_parser
    monkeypatch.setattr(cli, "_add_list_parser", lambda sub: calls.append(1) or original(sub))
    cli.build_parser()
    assert calls == [1]


def test_given_handlers_patched_on_cli_after_import_when_looked_up_then_the_patches_are_returned(
    cli, monkeypatch
):
    def fake_run(args):
        return 0

    def fake_ado(args):
        return 0

    monkeypatch.setattr(cli, "cmd_run", fake_run)
    monkeypatch.setattr(cli, "_cmd_ado", fake_ado)
    assert cli._handler_for("run") is fake_run
    assert cli._handler_for("ado") is fake_ado


@pytest.mark.parametrize(
    "command", [None, "", "dojo", "detect-2shell", "a-plugin-command", "cmd_run"]
)
def test_given_a_command_without_a_table_handler_when_looked_up_then_none_is_returned(cli, command):
    assert cli._handler_for(command) is None


# ── Fast path: a built-in command builds only its own parser ──────────────────


def _subparser(parser, name):
    subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return subparsers.choices[name]


def _fast_names(cli):
    return sorted(cli._FAST)


def test_given_the_fast_set_then_it_is_every_built_in_name_except_the_registry_commands(cli):
    names = {name for row in cli._COMMANDS for group in row.names for name in group}
    assert cli._FAST == frozenset(names - {"dojo", "sonar", "integrations"})


def test_given_each_fast_command_when_its_parser_is_built_then_it_matches_the_full_parser(
    cli, monkeypatch
):
    monkeypatch.setenv("COLUMNS", "100")
    full = cli.build_parser()
    for name in _fast_names(cli):
        fast = cli._parser_for([name])
        assert fast is not full
        assert describe(_subparser(fast, name)) == describe(_subparser(full, name)), name
        assert _subparser(fast, name).format_help() == _subparser(full, name).format_help(), name
        assert fast.format_usage() == full.format_usage(), name
        assert _top_level(fast) == _top_level(full), name


def test_given_each_fast_command_when_a_minimal_command_line_is_parsed_then_the_namespace_matches(
    cli,
):
    full = cli.build_parser()
    for name in _fast_names(cli):
        argv = DISPATCH[name][0]
        assert vars(cli._parser_for(argv).parse_args(argv)) == vars(full.parse_args(argv)), name


@pytest.mark.parametrize(
    "argv",
    [[], ["--version"], ["--he"], ["dojo"], ["sonar", "login"], ["integrations"], ["bogus"]],
)
def test_given_a_command_line_outside_the_fast_set_when_the_parser_is_chosen_then_it_is_full(
    cli, argv
):
    parser = cli._parser_for(argv)
    assert describe(parser) == describe(cli.build_parser())


def test_given_a_plugin_command_when_the_parser_is_chosen_then_plugins_are_discovered(
    cli, monkeypatch
):
    import importlib.metadata as metadata

    from threatlint import integrations as registry
    from threatlint.integrations.findings_management import FindingsManagementPlatform

    class Plugin(FindingsManagementPlatform):
        name, label, command = "synthetic-findings", "Synthetic", "synthetic"
        summary = "Synthetic plugin command"
        reference_example = "SYN-1"

    class Entry:
        name, value = "synthetic", "threatlint-synthetic:Plugin"
        dist = types.SimpleNamespace(name="threatlint-synthetic")

        def load(self):
            return Plugin

    monkeypatch.setattr(
        metadata,
        "entry_points",
        lambda: types.SimpleNamespace(
            select=lambda *, group: [Entry()] if group == registry.ENTRY_POINT_GROUP else []
        ),
    )
    monkeypatch.delenv("THREATLINT_DISABLE_PLUGINS", raising=False)
    registry.reload()
    assert "synthetic" in _top_level(cli._parser_for(["synthetic", "login"]))


def test_given_each_fast_command_when_built_and_parsed_then_plugin_discovery_never_runs(
    cli, monkeypatch
):
    import importlib.metadata as metadata

    from threatlint import integrations as registry

    def forbidden(*args, **kwargs):
        raise AssertionError("plugin discovery must not run for a built-in command")

    forbidden.cache_clear = lambda: None  # the fixture's registry.reload() still runs at teardown
    monkeypatch.delenv("THREATLINT_DISABLE_PLUGINS", raising=False)
    monkeypatch.setattr(metadata, "entry_points", forbidden)
    monkeypatch.setattr(registry, "_all", forbidden)
    for name in _fast_names(cli):
        argv = DISPATCH[name][0]
        cli._parser_for(argv).parse_args(argv)


@pytest.mark.parametrize("command", ["threatlint.guard:cmd_guard", "cmd_run", "_cmd_ado"])
def test_given_a_function_name_as_the_command_when_main_runs_then_it_is_an_invalid_choice(
    cli, monkeypatch, capsys, command
):
    monkeypatch.setattr(cli, "cmd_run", lambda args: pytest.fail("nothing may dispatch"))
    monkeypatch.setattr(sys, "argv", ["threatlint", command])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 2
    assert f"invalid choice: {command!r}" in capsys.readouterr().err


def test_given_each_fast_command_when_main_prints_its_help_then_it_is_the_full_parsers_help(
    cli, monkeypatch
):
    monkeypatch.setenv("COLUMNS", "100")
    full = cli.build_parser()
    for name in _fast_names(cli):
        out = io.StringIO()
        monkeypatch.setattr(sys, "argv", ["threatlint", name, "--help"])
        with contextlib.redirect_stdout(out), pytest.raises(SystemExit) as exit_info:
            cli.main()
        assert exit_info.value.code == 0, name
        assert out.getvalue() == _subparser(full, name).format_help(), name


def _fresh_process_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        PYTHONPATH=str(SRC),
        THREATLINT_HOME=str(tmp_path / "home"),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
        PYTHONIOENCODING="utf-8",
    )
    env.update(extra)
    return env


_FULL_HELP: dict[str, str] = {}


def _full_parser_help(cli, name: str) -> str:
    """Each subcommand's help from one full parser built with COLUMNS=100 and plugins disabled."""
    if not _FULL_HELP:
        full = cli.build_parser()
        _FULL_HELP.update({each: _subparser(full, each).format_help() for each in cli._FAST})
    return _FULL_HELP[name]


def _fast_command_names() -> list[str]:
    from threatlint import cli as module

    return sorted(module._FAST)


# A fresh process imports only what the fast path loads, so a fast command whose parser or handler relied
# on a module some other command's parser used to import would fail here, never in-process.
@pytest.mark.parametrize("name", _fast_command_names())
def test_given_a_fresh_process_when_a_fast_command_prints_its_help_then_it_is_the_full_parsers_help(
    cli, monkeypatch, tmp_path, name
):
    monkeypatch.setenv("COLUMNS", "100")
    expected = _full_parser_help(cli, name)
    result = subprocess.run(
        [sys.executable, "-m", "threatlint", name, "--help"],
        env=_fresh_process_env(tmp_path, COLUMNS="100", THREATLINT_DISABLE_PLUGINS="1"),
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert result.stdout == expected


_SMOKE = """
import importlib.metadata, sys
def forbidden(*args, **kwargs):
    raise AssertionError("plugin entry points read for a built-in command")
importlib.metadata.entry_points = forbidden
sys.argv = ["threatlint", "list"]
from threatlint.cli import main
main()
"""


def test_given_a_fresh_process_when_list_runs_then_no_plugin_entry_point_is_read(tmp_path):
    env = {key: value for key, value in os.environ.items() if key != "THREATLINT_DISABLE_PLUGINS"}
    env.update(
        PYTHONPATH=str(SRC),
        THREATLINT_HOME=str(tmp_path / "home"),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
    )
    result = subprocess.run(
        [sys.executable, "-c", _SMOKE],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "appsec-threat-modeler" in result.stdout
    assert result.stderr == ""


# ── Literal top-level help lines: --help lists fast commands without importing them ──


def _listing(parser) -> dict[str, tuple[str, str | None]]:
    """Each top-level command's line in the help listing: (name and aliases as shown, help text)."""
    subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return {action.dest: (action.metavar, action.help) for action in subparsers._choices_actions}


def _fast_rows(cli):
    return [row for row in cli._COMMANDS if row.fast]


def test_given_the_command_table_then_each_fast_row_has_one_name_group_and_a_literal_help_line(cli):
    fast = _fast_rows(cli)
    assert all(len(row.names) == 1 for row in fast)
    assert list(cli._TOP_LEVEL_HELP) == [row.names[0][0] for row in fast]
    assert all(isinstance(text, str) and text for text in cli._TOP_LEVEL_HELP.values())
    registry = {
        name for row in cli._COMMANDS if not row.fast for names in row.names for name in names
    }
    assert not registry & set(cli._TOP_LEVEL_HELP)


def test_given_the_full_parser_when_each_fast_commands_line_is_read_then_it_is_the_literal_help_line(
    cli,
):
    listing = _listing(cli.build_parser())
    for row in _fast_rows(cli):
        name = row.names[0][0]
        assert listing[name][1] == cli._TOP_LEVEL_HELP[name], (
            f"The top-level help line of {name!r} changed. It lives in three places: the help= "
            f"that cli.{row.register} passes to sub.add_parser (or the function it calls in the "
            "module cli imports for this row), _TOP_LEVEL_HELP in src/threatlint/cli.py, and "
            "tests/fixtures/cli-contract.json (held by test_cli_contract). "
            "Change all three together."
        )


# ── Which rows a command line builds in full: one pure decision ───────────────


def _row(cli, name):
    return next(row for row in cli._COMMANDS if any(name in names for names in row.names))


def _full_rows(cli, argv) -> list[str]:
    return [row.register for row in cli._COMMANDS if cli._in_full(row, argv)]


@pytest.mark.parametrize(
    ("argv", "name"),
    [
        (["gitlab", "status", "--json"], "gitlab"),
        (["detect-2shell", "scan"], "detect-xshell"),
        (["list"], "list"),
        (["run", "--help"], "run"),
    ],
)
def test_given_a_fast_command_line_when_each_row_is_decided_then_only_the_named_row_is_full(
    cli, argv, name
):
    assert _full_rows(cli, argv) == [_row(cli, name).register]


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--version"],
        ["--he"],
        ["dojo"],
        ["sonar", "login"],
        ["integrations", "list"],
        ["synthetic"],
        ["bogus"],
        ["cmd_run"],
        ["threatlint.guard:cmd_guard"],
    ],
)
def test_given_a_command_line_outside_the_fast_set_when_each_row_is_decided_then_every_row_is_full(
    cli, argv
):
    assert _full_rows(cli, argv) == [row.register for row in cli._COMMANDS]


@pytest.mark.parametrize(
    "argv", [["-h"], ["--help"], ["--help", "gitlab"], ["-h", "list", "--bogus"]]
)
def test_given_a_help_flag_when_each_row_is_decided_then_only_the_registry_row_is_full(cli, argv):
    assert _full_rows(cli, argv) == [row.register for row in cli._COMMANDS if not row.fast]


REGISTRY_COMMANDS = ("dojo", "sonar", "integrations")


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_given_a_help_flag_when_the_parser_is_chosen_then_its_help_usage_and_registry_match_the_full_one(
    cli, monkeypatch, flag
):
    monkeypatch.setenv("COLUMNS", "100")
    full = cli.build_parser()
    parser = cli._parser_for([flag])
    assert parser.format_help() == full.format_help()
    assert parser.format_usage() == full.format_usage()
    assert _top_level(parser) == _top_level(full)
    assert _listing(parser) == _listing(full)
    for name in REGISTRY_COMMANDS:
        assert describe(_subparser(parser, name)) == describe(_subparser(full, name)), name


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_given_a_synthetic_plugin_when_the_help_parser_is_chosen_then_discovery_runs_once_and_lists_it(
    cli, monkeypatch, flag
):
    import importlib.metadata as metadata

    from threatlint import integrations as registry
    from threatlint.integrations.findings_management import FindingsManagementPlatform

    class Plugin(FindingsManagementPlatform):
        name, label, command = "synthetic-findings", "Synthetic", "synthetic"
        summary = "Synthetic plugin command"
        reference_example = "SYN-1"

    class Entry:
        name, value = "synthetic", "threatlint-synthetic:Plugin"
        dist = types.SimpleNamespace(name="threatlint-synthetic")

        def load(self):
            return Plugin

    reads = []

    def entry_points():
        reads.append(1)
        return types.SimpleNamespace(
            select=lambda *, group: [Entry()] if group == registry.ENTRY_POINT_GROUP else []
        )

    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.setattr(metadata, "entry_points", entry_points)
    monkeypatch.delenv("THREATLINT_DISABLE_PLUGINS", raising=False)
    registry.reload()
    parser = cli._parser_for([flag])
    assert reads == [1]
    full = cli.build_parser()
    assert "synthetic" in _top_level(parser)
    assert parser.format_help() == full.format_help()
    for name in (*REGISTRY_COMMANDS, "synthetic"):
        assert describe(_subparser(parser, name)) == describe(_subparser(full, name)), name


def test_given_discovery_and_imports_that_raise_when_rows_are_decided_then_the_decision_still_returns(
    cli, monkeypatch
):
    import builtins
    import importlib.metadata as metadata

    from threatlint import integrations as registry

    def forbidden(*args, **kwargs):
        raise AssertionError("deciding which rows build must not discover, import or load anything")

    forbidden.cache_clear = lambda: None  # the fixture's registry.reload() still runs at teardown
    monkeypatch.setattr(metadata, "entry_points", forbidden)
    monkeypatch.setattr(registry, "_all", forbidden)
    argvs = [[], ["-h"], ["--help"], ["gitlab"], ["detect-4shell"], ["dojo"], ["cmd_run"], ["x:y"]]
    with monkeypatch.context() as patch:
        patch.setattr(builtins, "__import__", forbidden)
        decisions = [[cli._in_full(row, argv) for row in cli._COMMANDS] for argv in argvs]
    assert all(isinstance(each, bool) for row in decisions for each in row)


def test_given_a_fast_command_line_when_its_parser_is_built_then_each_stub_carries_its_help_line_only(
    cli,
):
    parser = cli._parser_for(["gitlab", "status"])
    listing = _listing(parser)
    for row in cli._COMMANDS:
        for name, *_aliases in row.names:
            if name == "gitlab":
                continue
            stub = _subparser(parser, name)
            assert [a for a in stub._actions if not isinstance(a, argparse._HelpAction)] == []
            assert listing.get(name, (name, None))[1] == cli._TOP_LEVEL_HELP.get(name), name
