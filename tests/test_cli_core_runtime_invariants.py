"""Feature: CLI composition and dispatch keep their runtime contracts.

Pins what the command-registry and provider-registry refactors must preserve: plugin isolation,
stream encoding, environment hand-off, the `python -c` launcher the Workbench uses, call-time
lookup of module globals and the names other modules import from cli and runtime_env.
Every threatlint module that builds a TLS opener at import is imported inside a test, after the
autouse fixture has pointed THREATLINT_HOME at a temporary directory.
"""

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


@pytest.fixture
def cli():
    from threatlint import cli as module

    return module


@pytest.fixture
def plugin_with_command(monkeypatch):
    """Install one fake entry point whose integration claims the given CLI command."""
    import importlib.metadata as metadata

    from threatlint import integrations as registry
    from threatlint.integrations.findings_management import FindingsManagementPlatform

    def install(command):
        class Claimant(FindingsManagementPlatform):
            name, label = "claimant-findings", "Claimant"
            summary = "Synthetic plugin that claims a command name"
            reference_example = "CLM-1"

        Claimant.command = command

        class Entry:
            name, value = "claimant", "threatlint-claimant:Claimant"
            dist = types.SimpleNamespace(name="threatlint-claimant")

            def load(self):
                return Claimant

        def select(*, group):
            return [Entry()] if group == registry.ENTRY_POINT_GROUP else []

        monkeypatch.setattr(metadata, "entry_points", lambda: types.SimpleNamespace(select=select))
        monkeypatch.delenv("THREATLINT_DISABLE_PLUGINS", raising=False)
        registry.reload()

    yield install
    registry.reload()


LATE_BUILT_INS = [
    "integrations",
    "redteam",
    "assure",
    "security-scanner",
    "code-scan",
    "detect-xshell",
    "detect-2shell",
    "detect-4shell",
]


# integrations/__init__.py promises that a plugin reusing a built-in command "never breaks the CLI".
# Built-in names registered after the integration commands (and `integrations` itself, and aliases)
# are reserved, so the plugin is skipped with the same warning an early collision prints.
@pytest.mark.parametrize("command", LATE_BUILT_INS)
def test_given_a_plugin_claiming_a_late_built_in_command_when_main_runs_then_the_built_in_wins(
    cli, plugin_with_command, monkeypatch, capsys, command
):
    from threatlint import integrations as registry

    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", "1")
    registry.reload()
    built_in = _command_parser(cli.build_parser(), command)
    plugin_with_command(command)
    parser = cli.build_parser()
    claimed = _command_parser(parser, command)
    handler = "integration_handler"
    assert claimed.get_default(handler) is built_in.get_default(handler)
    assert claimed.format_help() == built_in.format_help()
    warnings = capsys.readouterr().err
    assert f"command {command!r} is already a Threatlint command" in warnings
    seen = []
    monkeypatch.setattr(cli, "cmd_run", lambda args: seen.append(args.mode) or 0)
    monkeypatch.setattr(sys, "argv", ["threatlint", "run", "threat-model"])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0
    assert seen == ["threat-model"]


def test_given_the_reserved_names_then_they_are_every_built_in_except_the_registry_commands(cli):
    names = {name for row in cli._COMMANDS for group in row.names for name in group}
    assert cli._RESERVED == frozenset(names - {"dojo", "sonar"})
    assert "integrations" in cli._RESERVED
    assert {"detect-2shell", "detect-4shell"} <= cli._RESERVED
    assert not {"dojo", "sonar"} & cli._RESERVED


def test_given_plugins_disabled_when_the_parser_builds_then_dojo_and_sonar_are_still_commands(
    cli, monkeypatch
):
    from threatlint import integrations as registry

    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", "1")
    registry.reload()
    parser = cli.build_parser()
    for command in ("dojo", "sonar"):
        assert _command_parser(parser, command).get_default("integration") is not None


# A reserved name stops the plugin's command, but the registry still lists the plugin with the
# command it claims (as it already did for early collisions).
def test_given_a_plugin_claiming_a_reserved_name_when_integrations_are_listed_then_it_keeps_its_claim(
    cli, plugin_with_command, monkeypatch, capsys
):
    import json

    plugin_with_command("redteam")
    monkeypatch.setattr(sys, "argv", ["threatlint", "integrations", "list", "--json"])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0
    rows = json.loads(capsys.readouterr().out)
    assert {"name": "claimant-findings", "command": "redteam"}.items() <= next(
        row for row in rows if row["name"] == "claimant-findings"
    ).items()


EARLY_BUILT_INS = [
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
]


def _command_parser(parser, command):
    subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return subparsers.choices[command]


@pytest.mark.parametrize("command", EARLY_BUILT_INS)
def test_given_a_plugin_claiming_an_early_built_in_command_when_main_runs_then_the_built_in_wins(
    cli, plugin_with_command, monkeypatch, capsys, command
):
    from threatlint import integrations as registry

    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", "1")
    registry.reload()
    built_in = _command_parser(cli.build_parser(), command)
    plugin_with_command(command)
    parser = cli.build_parser()
    claimed = _command_parser(parser, command)
    # abap and mobsf dispatch through integration_handler themselves, so compare, not "is None".
    handler = "integration_handler"
    assert claimed.get_default(handler) is built_in.get_default(handler)
    assert claimed.format_help() == built_in.format_help()
    parsed = parser.parse_args(["run", "threat-model"])
    assert getattr(parsed, "integration_handler", None) is None
    warnings = capsys.readouterr().err
    assert f"command {command!r} is already a Threatlint command" in warnings
    seen = []
    monkeypatch.setattr(cli, "cmd_run", lambda args: seen.append(args.mode) or 0)
    monkeypatch.setattr(sys, "argv", ["threatlint", "run", "threat-model"])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0
    assert seen == ["threat-model"]


@pytest.mark.parametrize(
    ("value", "disabled"),
    [("1", True), ("true", True), (" YES ", True), ("on", True), ("0", False), ("", False)],
)
def test_given_the_disable_plugins_variable_when_the_registry_loads_then_plugin_code_never_runs(
    monkeypatch, value, disabled
):
    import importlib.metadata as metadata

    from threatlint import integrations as registry

    discovered = []

    def discover():
        discovered.append(True)
        return types.SimpleNamespace(select=lambda *, group: [])

    monkeypatch.setattr(metadata, "entry_points", discover)
    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", value)
    registry.reload()
    try:
        assert set(registry.reviewable()) == {"dojo", "sonar"}
        assert registry.plugins_disabled() is disabled
        assert bool(discovered) is not disabled
    finally:
        registry.reload()


class _LegacyConsole(io.TextIOWrapper):
    """A cp1252 stream with strict errors, like a legacy Windows console or pipe."""

    def __init__(self, tty):
        super().__init__(io.BytesIO(), encoding="cp1252", errors="strict")
        self._tty = tty

    def isatty(self):
        return self._tty

    def written(self):
        self.flush()
        return self.buffer.getvalue()


def _run_printing_symbols(cli, monkeypatch):
    def command(_args):
        print("✓ → done")
        print("✓ warned", file=sys.stderr)
        return 0

    monkeypatch.setattr(cli, "cmd_run", command)
    monkeypatch.setattr(sys, "argv", ["threatlint", "run", "threat-model"])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


def test_given_piped_legacy_streams_when_main_runs_then_output_is_utf8_with_replacement(
    cli, monkeypatch
):
    stdout, stderr = _LegacyConsole(tty=False), _LegacyConsole(tty=False)
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)
    assert _run_printing_symbols(cli, monkeypatch) == 0
    for stream in (stdout, stderr):
        assert stream.encoding.lower().replace("-", "") == "utf8"
        assert stream.errors == "replace"
    assert "✓ → done".encode("utf-8") in stdout.written()
    assert "✓ warned".encode("utf-8") in stderr.written()


def test_given_legacy_terminal_streams_when_main_runs_then_unencodable_text_is_replaced(
    cli, monkeypatch
):
    stdout, stderr = _LegacyConsole(tty=True), _LegacyConsole(tty=True)
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)
    assert _run_printing_symbols(cli, monkeypatch) == 0
    for stream in (stdout, stderr):
        assert stream.encoding.lower() == "cp1252"
        assert stream.errors == "replace"
    assert b"? ? done" in stdout.written()
    assert b"? warned" in stderr.written()


def test_given_streams_without_reconfigure_when_main_runs_then_they_are_used_unchanged(
    cli, monkeypatch
):
    stdout, stderr = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)
    assert _run_printing_symbols(cli, monkeypatch) == 0
    assert stdout.getvalue() == "✓ → done\n"


def test_given_the_workbench_launcher_when_it_runs_then_argv_after_c_is_parsed_and_home_kept(
    tmp_path,
):
    home, user, cwd = tmp_path / "threatlint-home", tmp_path / "user", tmp_path / "cwd"
    for folder in (home, user, cwd):
        folder.mkdir()
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(SRC), env.get("PYTHONPATH", "")]))
    env.update(THREATLINT_HOME=str(home), HOME=str(user), USERPROFILE=str(user))
    # A legacy code page on the pipe: main() must still write UTF-8 for the Workbench to read.
    env.update(PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
    launcher = "from threatlint.cli import main; main()"
    result = subprocess.run(
        [sys.executable, "-u", "-c", launcher, "run", "--help"],
        capture_output=True,
        cwd=cwd,
        env=env,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    text = result.stdout.decode("utf-8")
    assert text.startswith("usage: threatlint run ")
    # The --workers help reads "(1–8": cp1252 would have written the en dash as 0x96.
    assert "(1–8" in text
    # macOS may let `security` create Library/ under HOME, so only threatlint's own files count.
    assert not (user / ".threatlint").exists()
    assert sorted(user.rglob("ca-bundle-*")) == []
    assert list(cwd.iterdir()) == []
    assert sorted(home.glob("ca-bundle-*.pem")) == []


@pytest.fixture
def batch_args(cli, tmp_path):
    def build(*extra):
        targets = tmp_path / "targets.json"
        targets.write_text('["src/a"]', encoding="utf-8")
        argv = ["run", "threat-model", "--targets-file", str(targets), *extra]
        return cli.build_parser().parse_args(argv)

    return build


@pytest.fixture
def fake_batch(monkeypatch):
    from threatlint import agent_batch

    calls = []

    def run_batch(args):
        calls.append(
            {
                "inherited": os.environ.get("_THREATLINT_BATCH_API_KEY"),
                "api_key": args.api_key,
            }
        )
        return 7

    monkeypatch.setattr(agent_batch, "run_batch", run_batch)
    return calls


def test_given_an_inherited_batch_key_when_run_starts_then_it_leaves_the_environment_first(
    cli, monkeypatch, batch_args, fake_batch
):
    monkeypatch.setenv("_THREATLINT_BATCH_API_KEY", "fixture-batch-key")
    assert cli.cmd_run(batch_args()) == 7
    assert fake_batch == [{"inherited": None, "api_key": "fixture-batch-key"}]
    assert "_THREATLINT_BATCH_API_KEY" not in os.environ


def test_given_an_explicit_api_key_when_a_batch_key_is_inherited_then_the_flag_wins(
    cli, monkeypatch, batch_args, fake_batch
):
    monkeypatch.setenv("_THREATLINT_BATCH_API_KEY", "fixture-batch-key")
    assert cli.cmd_run(batch_args("--api-key", "fixture-flag-key")) == 7
    assert fake_batch == [{"inherited": None, "api_key": "fixture-flag-key"}]


def test_given_a_rejected_single_run_when_a_batch_key_is_inherited_then_it_is_still_removed(
    cli, monkeypatch, capsys
):
    monkeypatch.setenv("_THREATLINT_BATCH_API_KEY", "fixture-batch-key")
    args = cli.build_parser().parse_args(["run", "threat-model", "--workers", "2"])
    assert cli.cmd_run(args) == 1
    assert "_THREATLINT_BATCH_API_KEY" not in os.environ
    assert "--workers and --max-model-runs require --targets-file." in capsys.readouterr().out


def test_given_a_targets_file_when_flags_would_be_rejected_then_the_batch_runs_before_validation(
    cli, batch_args, fake_batch
):
    args = batch_args("--workers", "3", "--isst", "ISST0000001", "--yes")
    assert cli.cmd_run(args) == 7
    assert len(fake_batch) == 1


@pytest.mark.parametrize("error", [OSError("targets unreadable"), ValueError("targets invalid")])
def test_given_a_failing_batch_when_run_dispatches_then_it_reports_and_returns_one(
    cli, monkeypatch, capsys, batch_args, error
):
    from threatlint import agent_batch

    def run_batch(_args):
        raise error

    monkeypatch.setattr(agent_batch, "run_batch", run_batch)
    assert cli.cmd_run(batch_args()) == 1
    assert f"ERROR: {error}" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("extra", "expected"), [(["--aws-profile", "audit-reader"], "audit-reader"), ([], "previous")]
)
def test_given_an_aws_profile_flag_when_main_dispatches_then_handlers_see_it_in_the_environment(
    cli, monkeypatch, extra, expected
):
    monkeypatch.setenv("THREATLINT_AWS_PROFILE", "previous")
    seen = []
    monkeypatch.setattr(
        cli, "_cmd_ado", lambda args: seen.append(os.environ.get("THREATLINT_AWS_PROFILE")) or 0
    )
    argv = ["threatlint", "ado", "token", "--organization", "contoso", *extra]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0
    assert seen == [expected]


def test_given_dast_review_with_a_local_provider_when_it_runs_then_cli_globals_are_used(
    cli, monkeypatch, tmp_path
):
    from threatlint import dast

    monkeypatch.setattr(dast, "review_request", lambda state: "Synthetic DAST evidence")
    monkeypatch.setattr(dast, "save_state", lambda state: None)
    monkeypatch.setattr(
        cli, "_resolve_provider", lambda args: ("lmstudio", "http://127.0.0.1:9/v1", "")
    )
    monkeypatch.setattr(
        cli, "_run_claude_api", lambda *a, **k: pytest.fail("the Messages API must not be used")
    )
    seen = []
    monkeypatch.setattr(cli, "_run_agent", lambda *a, **k: seen.append(a[:2]) or "# Review\n")
    state = {"work": str(tmp_path), "checkout": str(tmp_path), "avit": "AVIT-SYNTHETIC"}
    args = types.SimpleNamespace(
        review_provider="lmstudio", api_key="", base_url="", model="fixture-model"
    )
    assert dast.step_review(args, state)["report"] == str(tmp_path / dast.REPORT_FILE)
    assert seen == [("http://127.0.0.1:9/v1", "fixture-model")]


@pytest.mark.parametrize(
    ("name", "module", "attribute"),
    [
        ("_run_agent", "threatlint.agent_runner", "_run_agent"),
        ("_stream_turn", "threatlint.agent_runner", "_stream_turn"),
        ("_lmstudio_models", "threatlint.agent_runner", "_lmstudio_models"),
        ("_tool_bash", "threatlint.agent_tools", "_tool_bash"),
        ("_tool_glob", "threatlint.agent_tools", "_tool_glob"),
        ("_tool_grep", "threatlint.agent_tools", "_tool_grep"),
        ("_tool_read", "threatlint.agent_tools", "_tool_read"),
        ("_validate_bash", "threatlint.agent_tools", "_validate_bash"),
        ("_run_claude_api", "threatlint.claude_api", "run_agent"),
        ("_run_responses_agent", "threatlint.responses_api", "run_agent"),
        ("cmd_install", "threatlint.installation", "cmd_install"),
        ("cmd_list", "threatlint.installation", "cmd_list"),
        ("cmd_uninstall", "threatlint.installation", "cmd_uninstall"),
        ("_MODE_TO_AGENT", "threatlint.run_context", "_MODE_TO_AGENT"),
        ("_OPENAI_DEFAULT_MODEL", "threatlint.run_context", "_OPENAI_DEFAULT_MODEL"),
        ("_default_run_model", "threatlint.run_context", "_default_run_model"),
        ("_load_requested_avits", "threatlint.run_context", "_load_requested_avits"),
        ("cmd_avit", "threatlint.servicenow", "cmd_avit"),
    ],
)
def test_given_a_name_other_modules_import_from_cli_when_read_then_it_is_the_original(
    cli, name, module, attribute
):
    assert getattr(cli, name) is getattr(importlib.import_module(module), attribute)


@pytest.mark.parametrize(
    ("name", "module"),
    [
        ("detect", "threatlint.runtime_discovery"),
        ("generated_dockerfile", "threatlint.runtime_discovery"),
        ("EnvError", "threatlint.runtime_models"),
        ("Limits", "threatlint.runtime_models"),
        ("plan_dict", "threatlint.runtime_models"),
        ("plan_from", "threatlint.runtime_models"),
        ("os", None),
        ("shutil", None),
        ("subprocess", None),
        ("tempfile", None),
    ],
)
def test_given_a_name_callers_read_from_runtime_env_when_read_then_it_is_the_original(name, module):
    runtime_env = importlib.import_module("threatlint.runtime_env")
    original = importlib.import_module(module or name)
    expected = original if module is None else getattr(original, name)
    assert getattr(runtime_env, name) is expected


# On top-level help, a plugin claiming a built-in name (one registered before the integration commands or
# one reserved after them) is skipped with one warning, and the listing shows the built-in's line once.
@pytest.mark.parametrize("command", ["gitlab", *LATE_BUILT_INS])
@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_given_a_plugin_claiming_a_built_in_when_top_level_help_prints_then_it_warns_once(
    cli, plugin_with_command, monkeypatch, capsys, command, flag
):
    from threatlint import integrations as registry

    monkeypatch.setenv("COLUMNS", "100")
    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", "1")
    registry.reload()
    expected = cli.build_parser().format_help()
    plugin_with_command(command)
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["threatlint", flag])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0
    captured = capsys.readouterr()
    assert captured.out == expected
    assert captured.err.count(f"command {command!r} is already a Threatlint command") == 1
    # The help is the plugin-free listing: the built-in's line once, nothing of the claimant.
    assert "Claimant" not in captured.out
