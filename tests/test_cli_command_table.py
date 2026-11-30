"""Feature: one command table drives the top-level parser and main's dispatch.

The table names cli-level functions only, so it never imports anything from a string and tests can still
patch the functions it names. Plugins are disabled or synthetic; handlers are fakes.
"""

from __future__ import annotations

import argparse

import pytest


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
