"""Feature: every top-level command keeps its order, its dispatch, its errors and its plugin warnings.

Characterisation pins for building the parser from a command table: the ordered top-level names, the
handler each name reaches through main(), top-level help and argparse errors, plugin warnings, and the
`python -m threatlint.cli` form CI uses. Handlers are fakes, plugins are synthetic entry points, and
child processes get a private THREATLINT_HOME, so nothing real runs.
"""

from __future__ import annotations

import argparse
import importlib
import io
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

TOP_LEVEL = [
    "install",
    "run",
    "one-pager",
    "list",
    "uninstall",
    "guard",
    "ide",
    "avit",
    "orchestrator",
    "aws",
    "ado",
    "bitbucket",
    "gitlab",
    "github",
    "semgrep",
    "abap",
    "mobsf",
    "setup",
    "sctask",
    "isst",
    "sidekick",
    "dojo",
    "sonar",
    "integrations",
    "redteam",
    "assure",
    "security-scanner",
    "code-scan",
    "detect-xshell",
    "detect-2shell",
    "detect-4shell",
    "bom",
]

# name -> (minimal valid argv, module the handler is patched on, handler attribute)
DISPATCH = {
    "install": (["install"], "threatlint.cli", "cmd_install"),
    "run": (["run", "threat-model"], "threatlint.cli", "cmd_run"),
    "one-pager": (["one-pager", "r.md", "o.pdf"], "threatlint.cli", "_cmd_one_pager"),
    "list": (["list"], "threatlint.cli", "cmd_list"),
    "uninstall": (["uninstall"], "threatlint.cli", "cmd_uninstall"),
    "guard": (["guard"], "threatlint.guard", "cmd_guard"),
    "ide": (["ide", "install"], "threatlint.ide", "cmd_ide"),
    "avit": (["avit", "tuning-backlog"], "threatlint.cli", "cmd_avit"),
    "orchestrator": (["orchestrator", "queue"], "threatlint.cli", "_cmd_orchestrator"),
    "aws": (["aws", "status"], "threatlint.cli", "_cmd_aws"),
    "ado": (["ado", "login"], "threatlint.cli", "_cmd_ado"),
    "bitbucket": (["bitbucket", "status"], "threatlint.cli", "_cmd_bitbucket"),
    "gitlab": (["gitlab", "login"], "threatlint.cli", "_cmd_gitlab"),
    "github": (["github", "login"], "threatlint.cli", "_cmd_github"),
    "semgrep": (["semgrep", "login"], "threatlint.cli", "_cmd_semgrep"),
    "abap": (
        ["abap", "convert", "r.xlsx", "-o", "o.sarif"],
        "threatlint.abap_scanner",
        "cmd_abap",
    ),
    "mobsf": (["mobsf", "ruleset", "show"], "threatlint.mobsf_ruleset", "cmd_mobsf"),
    "setup": (["setup"], "threatlint.cli", "_cmd_setup"),
    "sctask": (["sctask", "avits", "SCTASK0000001"], "threatlint.cli", "_cmd_sctask"),
    "isst": (["isst", "avits", "ISST0000001"], "threatlint.cli", "_cmd_isst"),
    "sidekick": (["sidekick", "loadouts"], "threatlint.cli", "_cmd_sidekick"),
    "dojo": (["dojo", "login"], "threatlint.integrations.verbs", "cmd_integration"),
    "sonar": (["sonar", "login"], "threatlint.integrations.verbs", "cmd_integration"),
    "integrations": (
        ["integrations", "list"],
        "threatlint.integrations.cli",
        "cmd_integrations",
    ),
    "redteam": (["redteam", "rules", "list"], "threatlint.cli", "_cmd_redteam"),
    "assure": (
        ["assure", "run", "--repo", "r", "--branch", "main"],
        "threatlint.cli",
        "_cmd_assure",
    ),
    "security-scanner": (
        ["security-scanner", "scan"],
        "threatlint.security_scanner.cli",
        "cmd_security_scanner",
    ),
    "code-scan": (["code-scan"], "threatlint.cli", "_cmd_code_scan"),
    "detect-xshell": (
        ["detect-xshell", "scan"],
        "threatlint.detect_xshell.cli",
        "cmd_detect_xshell",
    ),
    "detect-2shell": (
        ["detect-2shell", "scan"],
        "threatlint.detect_xshell.cli",
        "cmd_detect_xshell",
    ),
    "detect-4shell": (
        ["detect-4shell", "scan"],
        "threatlint.detect_xshell.cli",
        "cmd_detect_xshell",
    ),
    "bom": (["bom", "store"], "threatlint.bom.cli", "cmd_bom"),
}


@pytest.fixture
def cli(monkeypatch):
    from threatlint import cli as module
    from threatlint import integrations as registry

    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", "1")
    registry.reload()
    yield module
    registry.reload()


@pytest.fixture
def plugin(monkeypatch):
    """Install one synthetic entry point: an integration claiming a command, or a load that raises."""
    import importlib.metadata as metadata

    from threatlint import integrations as registry
    from threatlint.integrations.findings_management import FindingsManagementPlatform

    def install(*, command="", failure=None):
        class Claimant(FindingsManagementPlatform):
            name, label = "claimant-findings", "Claimant"
            summary = "Synthetic plugin that claims a command name"
            reference_example = "CLM-1"

        Claimant.command = command

        class Entry:
            name, value = "claimant", "threatlint-claimant:Claimant"
            dist = types.SimpleNamespace(name="threatlint-claimant")

            def load(self):
                if failure is not None:
                    raise failure
                return Claimant

        def select(*, group):
            return [Entry()] if group == registry.ENTRY_POINT_GROUP else []

        monkeypatch.setattr(metadata, "entry_points", lambda: types.SimpleNamespace(select=select))
        monkeypatch.delenv("THREATLINT_DISABLE_PLUGINS", raising=False)
        registry.reload()

    yield install
    registry.reload()


def _top_level(parser) -> list[str]:
    subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return list(subparsers.choices)


def _main(cli, monkeypatch, argv) -> int:
    monkeypatch.setattr(sys, "argv", ["threatlint", *argv])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


def test_given_plugins_are_disabled_when_the_parser_builds_then_the_top_level_names_keep_their_order(
    cli,
):
    assert _top_level(cli.build_parser()) == TOP_LEVEL
    assert len(TOP_LEVEL) == 32
    assert set(DISPATCH) == set(TOP_LEVEL)


@pytest.mark.parametrize("name", TOP_LEVEL)
def test_given_a_minimal_command_line_when_main_runs_then_it_reaches_that_commands_handler(
    cli, monkeypatch, name
):
    argv, module_name, attribute = DISPATCH[name]
    seen = []
    monkeypatch.setattr(
        importlib.import_module(module_name),
        attribute,
        lambda args: seen.append(args.command) or 7,
    )
    assert _main(cli, monkeypatch, argv) == 7
    assert seen == [name]


def test_given_no_arguments_when_main_runs_then_help_lists_every_command_and_exits_zero(
    cli, monkeypatch, capsys
):
    assert _main(cli, monkeypatch, []) == 0
    out = capsys.readouterr().out
    assert out.startswith("usage: threatlint ")
    for name in TOP_LEVEL:
        assert name in out


def test_given_an_unknown_command_when_main_runs_then_argparse_rejects_it_with_exit_two(
    cli, monkeypatch, capsys
):
    assert _main(cli, monkeypatch, ["bogus"]) == 2
    assert "invalid choice: 'bogus'" in capsys.readouterr().err


def test_given_an_extra_argument_when_main_runs_then_the_top_level_usage_names_every_command(
    cli, monkeypatch, capsys
):
    monkeypatch.setattr(cli, "cmd_list", lambda args: pytest.fail("dispatch must not be reached"))
    assert _main(cli, monkeypatch, ["list", "extra"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("usage: threatlint ")
    assert "unrecognized arguments: extra" in err
    usage = err.split("threatlint: error:")[0]
    for name in TOP_LEVEL:
        assert name in usage


GITLAB_SKIPPED = "  ! threatlint plugin skipped: command 'gitlab' is already a Threatlint command"
LOAD_FAILED = "  ! threatlint plugin skipped: claimant (threatlint-claimant): RuntimeError: synthetic load failure"


# A built-in command builds only its own parser, so it never loads plugin entry points or prints
# their warnings; the full parser (help, a bare command line, the registry and plugin commands) does.
def test_given_a_plugin_claiming_gitlab_when_main_runs_list_then_no_plugin_warning_is_printed(
    cli, plugin, monkeypatch, capsys
):
    plugin(command="gitlab")
    monkeypatch.setattr(cli, "cmd_list", lambda args: 0)
    assert _main(cli, monkeypatch, ["list"]) == 0
    assert capsys.readouterr().err == ""


def test_given_a_plugin_whose_load_raises_when_main_runs_list_then_no_plugin_warning_is_printed(
    cli, plugin, monkeypatch, capsys
):
    plugin(failure=RuntimeError("synthetic load failure"))
    monkeypatch.setattr(cli, "cmd_list", lambda args: 0)
    assert _main(cli, monkeypatch, ["list"]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("argv", [[], ["integrations", "list"], ["--help"], ["-h"]])
def test_given_a_plugin_claiming_gitlab_when_the_full_parser_runs_then_the_skip_warning_is_printed(
    cli, plugin, monkeypatch, capsys, argv
):
    plugin(command="gitlab")
    monkeypatch.setattr(
        importlib.import_module("threatlint.integrations.cli"), "cmd_integrations", lambda a: 0
    )
    assert _main(cli, monkeypatch, argv) == 0
    assert GITLAB_SKIPPED in capsys.readouterr().err


@pytest.mark.parametrize("argv", [[], ["integrations", "list"], ["--help"], ["-h"]])
def test_given_a_plugin_whose_load_raises_when_the_full_parser_runs_then_the_load_warning_is_printed(
    cli, plugin, monkeypatch, capsys, argv
):
    plugin(failure=RuntimeError("synthetic load failure"))
    monkeypatch.setattr(
        importlib.import_module("threatlint.integrations.cli"), "cmd_integrations", lambda a: 0
    )
    assert _main(cli, monkeypatch, argv) == 0
    assert LOAD_FAILED in capsys.readouterr().err


def test_given_a_cp1252_pipe_when_the_full_parser_warns_then_the_warning_is_written_as_utf8(
    cli, plugin, monkeypatch, capsys
):
    plugin(failure=RuntimeError("synthetic ✓ failure"))
    raw = io.BytesIO()
    stderr = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stderr", stderr)
    assert _main(cli, monkeypatch, []) == 0
    stderr.flush()
    assert "synthetic ✓ failure".encode() in raw.getvalue()


def _child(tmp_path: Path, *argv: str) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if key != "SSL_CERT_FILE"}
    env.update(
        PYTHONPATH=str(SRC),
        THREATLINT_HOME=str(tmp_path / "home"),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
        THREATLINT_DISABLE_PLUGINS="1",
    )
    return subprocess.run(
        [sys.executable, "-m", "threatlint.cli", *argv],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )


def test_given_cli_run_as_main_when_list_runs_then_it_lists_the_bundled_agents(tmp_path):
    result = _child(tmp_path, "list")
    assert result.returncode == 0, result.stderr
    assert "Agents" in result.stdout
    assert "appsec-threat-modeler" in result.stdout


def test_given_cli_run_as_main_when_security_scanner_help_runs_then_it_prints_that_usage(tmp_path):
    result = _child(tmp_path, "security-scanner", "--help")
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("usage: threatlint security-scanner ")


# Top-level help: --help and -h print exactly what the full parser prints, whatever follows them, and
# plugin discovery still runs on them, so plugin commands and the name-squatting warnings stay visible.
@pytest.mark.parametrize("argv", [["--help"], ["-h"]])
def test_given_a_synthetic_plugin_when_main_prints_top_level_help_then_it_is_the_full_help_with_the_plugin(
    cli, plugin, monkeypatch, capsys, argv
):
    monkeypatch.setenv("COLUMNS", "100")
    plugin(command="synthetic")
    expected = cli.build_parser().format_help()
    capsys.readouterr()
    assert _main(cli, monkeypatch, argv) == 0
    captured = capsys.readouterr()
    assert captured.out == expected
    assert "\n    synthetic " in captured.out
    assert captured.err == ""


def _child_help(tmp_path: Path, home: Path, *argv: str) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if key != "SSL_CERT_FILE"}
    env.update(
        PYTHONPATH=str(SRC),
        THREATLINT_HOME=str(home),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
        THREATLINT_DISABLE_PLUGINS="1",
        COLUMNS="100",
    )
    return subprocess.run(
        [sys.executable, "-m", "threatlint", *argv],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )


@pytest.mark.parametrize(
    "argv",
    [[], ["--help"], ["-h"], ["-h", "list", "--bogus"], ["--help", "--version"], ["--he"]],
)
def test_given_a_fresh_process_when_top_level_help_is_asked_for_then_it_is_the_full_parsers_help(
    cli, monkeypatch, tmp_path, argv
):
    monkeypatch.setenv("COLUMNS", "100")
    expected = cli.build_parser().format_help()
    result = _child_help(tmp_path, tmp_path / "home", *argv)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert result.stdout == expected


def test_given_unreadable_saved_settings_when_a_fresh_process_prints_help_then_stderr_stays_empty(
    cli, monkeypatch, tmp_path
):
    monkeypatch.setenv("COLUMNS", "100")
    expected = cli.build_parser().format_help()
    home = tmp_path / "home"
    home.mkdir()
    for name in ("servicenow.json", "org.json"):
        (home / name).write_text("{not json", encoding="utf-8")
    for argv in (["--help"], []):
        result = _child_help(tmp_path, home, *argv)
        assert result.returncode == 0, result.stderr
        assert result.stderr == ""
        assert result.stdout == expected
