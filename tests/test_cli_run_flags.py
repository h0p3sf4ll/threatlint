"""Feature: `threatlint run` refuses conflicting flags before it resolves a provider.

Characterization pins for the flag checks at the top of cmd_run: each refusal's exact text on stdout, exit 1, the
order in which the checks run when several apply, and that a refused line never reaches the provider resolver or
the agent-file lookup. The same table is then asked of _run_flag_error, the pure decision cmd_run prints: it
returns the refusal text without the ERROR prefix, or None, and neither prints nor changes the parsed arguments.
Every scenario parses a real command line; nothing is read from disk and nothing runs.
"""

import pytest

WORKERS = "--workers and --max-model-runs require --targets-file."
PROVIDER = "--resolve-avits requires `run fp-review` with --provider claude, claude-code, codex, or copilot."
CONSENT = "--resolve-avits requires --yes for headless ServiceNow and Semgrep updates."
ISST_CONFLICT = "--isst discovers associated AVITs; omit --avit and --avit-file."
TEMPORARY_REPORTS = (
    "--resolve-avits uses ServiceNow AVITs and temporary reports; omit --findings, --design, and "
    "--output-dir."
)
ISST_ALONE = "--isst requires --resolve-avits --yes."
YES_ALONE = "--yes is only used with --resolve-avits on this command."
SEMGREP_FLAGS = "--semgrep-deployment and --semgrep-rule-hash-id require --resolve-avits."

RESOLVE = ["fp-review", "--resolve-avits", "--yes", "--provider", "claude"]
ISST = ["--isst", "ISST0000001"]

# (case id, argv after `run`, the one refusal expected). Rows marked "first:" pin precedence between two checks.
REFUSALS = [
    ("workers", ["threat-model", "--workers", "3"], WORKERS),
    ("max model runs", ["threat-model", "--max-model-runs", "10"], WORKERS),
    (
        "non-fp-review mode",
        ["threat-model", "--resolve-avits", "--yes", "--provider", "claude"],
        PROVIDER,
    ),
    (
        "non-headless provider",
        ["fp-review", "--resolve-avits", "--yes", "--provider", "lmstudio"],
        PROVIDER,
    ),
    ("missing --yes", ["fp-review", "--resolve-avits", "--provider", "claude"], CONSENT),
    ("--isst with --avit", [*RESOLVE, *ISST, "--avit", "AVIT0000001"], ISST_CONFLICT),
    ("--isst with --avit-file", [*RESOLVE, *ISST, "--avit-file", "avits.txt"], ISST_CONFLICT),
    ("--findings", [*RESOLVE, "--findings", "findings.json"], TEMPORARY_REPORTS),
    ("--design", [*RESOLVE, "--design", "design.md"], TEMPORARY_REPORTS),
    ("--output-dir", [*RESOLVE, "--output-dir", "reports"], TEMPORARY_REPORTS),
    ("--isst alone", ["fp-review", *ISST], ISST_ALONE),
    ("--isst with --yes alone", ["fp-review", *ISST, "--yes"], ISST_ALONE),
    ("--yes alone", ["threat-model", "--yes"], YES_ALONE),
    ("--semgrep-deployment alone", ["fp-review", "--semgrep-deployment", "fixture"], SEMGREP_FLAGS),
    (
        "--semgrep-rule-hash-id alone",
        ["fp-review", "--semgrep-rule-hash-id", "hash"],
        SEMGREP_FLAGS,
    ),
    (
        "first: workers before resolve-avits",
        ["fp-review", "--workers", "3", "--resolve-avits", "--provider", "lmstudio"],
        WORKERS,
    ),
    (
        "first: provider before missing --yes",
        ["fp-review", "--resolve-avits", "--provider", "lmstudio"],
        PROVIDER,
    ),
    (
        "first: missing --yes before the --isst conflict",
        ["fp-review", "--resolve-avits", "--provider", "claude", *ISST, "--avit", "AVIT0000001"],
        CONSENT,
    ),
    (
        "first: the --isst conflict before --findings",
        [*RESOLVE, *ISST, "--avit", "AVIT0000001", "--findings", "findings.json"],
        ISST_CONFLICT,
    ),
    (
        "first: --isst alone before --yes alone",
        ["fp-review", *ISST, "--yes", "--semgrep-deployment", "fixture"],
        ISST_ALONE,
    ),
    (
        "first: --yes alone before the Semgrep flags",
        ["fp-review", "--yes", "--semgrep-deployment", "fixture"],
        YES_ALONE,
    ),
]

ACCEPTED = [
    ("defaults", ["threat-model"]),
    ("headless resolve", [*RESOLVE, "--avit", "AVIT0000001"]),
    ("headless resolve by ISST", [*RESOLVE, *ISST]),
]


@pytest.fixture
def cli():
    from threatlint import cli as module

    return module


@pytest.fixture
def reached(cli, monkeypatch):
    """What cmd_run reached after its flag checks: the provider resolver and agent-file lookup become recorders."""
    calls = []
    monkeypatch.setattr(cli, "_resolve_provider", lambda args: calls.append("provider"))
    monkeypatch.setattr(cli, "_resolve_agent_file", lambda mode: calls.append("agent"))
    return calls


def _args(cli, argv):
    return cli.build_parser().parse_args(["run", *argv])


@pytest.mark.parametrize(
    ("argv", "message"), [row[1:] for row in REFUSALS], ids=[row[0] for row in REFUSALS]
)
def test_given_a_refused_flag_combination_when_cmd_run_starts_then_it_prints_one_error_and_returns_one(
    cli, reached, capsys, argv, message
):
    assert cli.cmd_run(_args(cli, argv)) == 1
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (cli._red(f"ERROR: {message}") + "\n", "")
    assert reached == []


@pytest.mark.parametrize("argv", [row[1] for row in ACCEPTED], ids=[row[0] for row in ACCEPTED])
def test_given_an_accepted_flag_combination_when_cmd_run_starts_then_it_reaches_the_provider_resolver(
    cli, reached, capsys, argv
):
    assert cli.cmd_run(_args(cli, argv)) == 1
    assert capsys.readouterr().out == ""
    assert reached == ["provider"]


# ── _run_flag_error: the same table, asked of the pure decision ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("argv", "message"), [row[1:] for row in REFUSALS], ids=[row[0] for row in REFUSALS]
)
def test_given_a_refused_flag_combination_when_run_flag_error_decides_then_it_returns_that_message(
    cli, argv, message
):
    assert cli._run_flag_error(_args(cli, argv)) == message


@pytest.mark.parametrize("argv", [row[1] for row in ACCEPTED], ids=[row[0] for row in ACCEPTED])
def test_given_an_accepted_flag_combination_when_run_flag_error_decides_then_it_returns_none(
    cli, argv
):
    assert cli._run_flag_error(_args(cli, argv)) is None


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"mode": "threat-model"}, None),
        ({}, None),
        ({"mode": "fp-review", "resolve_avits": True, "provider": "codex"}, CONSENT),
        ({"mode": "fp-review", "isst": ["ISST0000001"]}, ISST_ALONE),
    ],
    ids=["mode only", "empty", "resolve without yes", "isst without resolve"],
)
def test_given_a_partial_namespace_when_run_flag_error_decides_then_absent_flags_take_their_defaults(
    cli, fields, message
):
    import types

    assert cli._run_flag_error(types.SimpleNamespace(**fields)) == message


def test_given_a_namespace_without_mode_when_cmd_run_starts_then_it_raises_before_any_refusal(
    cli, reached, capsys
):
    import types

    with pytest.raises(AttributeError, match="mode"):
        cli.cmd_run(types.SimpleNamespace(yes=True))
    assert capsys.readouterr() == ("", "")
    assert reached == []


@pytest.mark.parametrize(
    "argv", [row[1] for row in REFUSALS + ACCEPTED], ids=[row[0] for row in REFUSALS + ACCEPTED]
)
def test_given_any_flags_when_run_flag_error_decides_then_it_changes_nothing_and_prints_nothing(
    cli, capsys, argv
):
    args = _args(cli, argv)
    before = dict(vars(args))
    cli._run_flag_error(args)
    assert vars(args) == before
    assert capsys.readouterr() == ("", "")
