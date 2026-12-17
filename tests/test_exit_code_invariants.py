"""Feature: every exit code above 1 keeps its value, its command line and its message.

The codes 2 to 5 come from nine return statements in six modules (avit_cli, detect_xshell.cli, guard.cli, ide,
one_pager and sidekick.cli). CI templates, the Workbench and Claude Code's hook protocol read them as literals, so
each scenario drives `threatlint ...` through cli.main with the command line that produces the code and pins the
code with its stream. The neighbouring codes those scenarios could be confused with (one-pager's 1, detect-xshell's
0 for THEORETICAL-only findings, an AVIT write that another Threatlint process holds the lock for (1), and a close
skipped because the AVIT is already closed (0)) are pinned beside them. Handlers that would reach ServiceNow or git are fakes, and
every file is synthetic under tmp_path.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys

import pytest

NO_FINDINGS = "ERROR: The report has no structured finding to summarize\n"


@pytest.fixture
def cli(monkeypatch):
    from threatlint import cli as module
    from threatlint import integrations as registry

    monkeypatch.setenv("THREATLINT_DISABLE_PLUGINS", "1")
    registry.reload()
    yield module
    registry.reload()


def _main(cli, monkeypatch, argv) -> int:
    monkeypatch.setattr(sys, "argv", ["threatlint", *argv])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


def _write(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            content if isinstance(content, str) else json.dumps(content), encoding="utf-8"
        )
    return root


# ── avit: 5, 4 and 3 from avit_cli.run ───────────────────────────────────────────────────────────────────────────


def _closed_avit_semgrep_error():
    from threatlint.avit_report import ClosedAvitSemgrepError

    return ClosedAvitSemgrepError("readback failed")


def _rule_not_tuned():
    from threatlint.avit_report import RuleNotTuned

    return RuleNotTuned("fixture failed")


def _triage_scope_blocked():
    from threatlint.avit_semgrep import TriageScopeBlocked

    return TriageScopeBlocked("Semgrep triage blocked: peers")


def _write_back_incomplete():
    from threatlint import servicenow as sn

    error = sn.ServiceNowUnreachable(
        "AVIT0000001 was not changed: Could not reach ServiceNow.", received=False
    )
    error.write_back_incomplete = True
    return error


@pytest.mark.parametrize(
    ("make_error", "code", "out", "err"),
    [
        (
            _closed_avit_semgrep_error,
            5,
            "  ! Semgrep follow-up needed (logged for repair later): readback failed\n",
            "",
        ),
        (_rule_not_tuned, 4, "  ! Rule not tuned: fixture failed\n", ""),
        (_triage_scope_blocked, 3, "", "BLOCKED: Semgrep triage blocked: peers\n"),
        (
            _write_back_incomplete,
            6,
            "",
            "ERROR: AVIT0000001 was not changed: Could not reach ServiceNow.\n",
        ),
    ],
    ids=["5 semgrep follow-up", "4 rule not tuned", "3 scope blocked", "6 write-back incomplete"],
)
def test_given_an_avit_command_whose_handler_raises_when_main_runs_then_it_exits_with_the_mapped_code(
    cli, monkeypatch, capsys, make_error, code, out, err
):
    from threatlint import avit_resolve

    def handler(_args):
        raise make_error()

    monkeypatch.setattr(avit_resolve, "cmd_note", handler)
    argv = ["avit", "note", "AVIT0000001", "--message", "synthetic note", "--yes"]
    assert _main(cli, monkeypatch, argv) == code
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (out, err)


def _avit_record(fields):
    return {"sys_id": "a" * 32, "fields": fields, "context": {}, "in_view": False}


def test_given_another_process_holds_the_avit_lock_when_avit_note_runs_then_it_exits_one_and_sends_nothing(
    cli, monkeypatch, capsys
):
    from test_record_lock import held_elsewhere
    from threatlint import avit_resolve

    monkeypatch.setenv("THREATLINT_LOCK_TIMEOUT", "0")
    monkeypatch.setattr(
        avit_resolve, "_session", lambda _args: ("https://example.service-now.com", "t")
    )
    monkeypatch.setattr(avit_resolve, "_record", lambda *_args: _avit_record({"state": "Open"}))
    monkeypatch.setattr(
        avit_resolve, "update", lambda *_args: pytest.fail("no write without the lock")
    )
    argv = ["avit", "note", "AVIT0000001", "--message", "synthetic note", "--yes"]
    with held_elsewhere("avit", "AVIT0000001") as other:
        assert _main(cli, monkeypatch, argv) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"ERROR: Another Threatlint process (pid {other.pid}, since ")
    assert captured.err.endswith(
        " UTC) is updating AVIT0000001; this step waited 0 s and sent no write. "
        "Retry once that process finishes (THREATLINT_LOCK_TIMEOUT sets how long to wait).\n"
    )


def test_given_an_avit_already_closed_when_close_removed_runs_then_it_exits_zero_with_a_skipped_line(
    cli, monkeypatch, capsys
):
    from threatlint import avit_resolve, servicenow

    monkeypatch.setattr(
        avit_resolve, "_session", lambda _args: ("https://example.service-now.com", "t")
    )
    monkeypatch.setattr(avit_resolve, "_record", lambda *_args: _avit_record({"state": "Closed"}))
    monkeypatch.setattr(
        servicenow, "repository_target", lambda _context: {"name": "web", "organization": "contoso"}
    )
    monkeypatch.setattr(avit_resolve, "repository_removed", lambda _target: True)
    monkeypatch.setattr(avit_resolve, "renamed_ado_repository", lambda *_args: False)
    monkeypatch.setattr(
        avit_resolve, "update", lambda *_args: pytest.fail("a closed AVIT is not closed again")
    )
    assert _main(cli, monkeypatch, ["avit", "close-removed", "AVIT0000001", "--yes"]) == 0
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "  SKIPPED: AVIT0000001 is already closed in ServiceNow (state Closed). This run attached no report, "
        "did not close it again and left Semgrep unchanged.\n",
        "",
    )


# ── avit resolve: 6 when ServiceNow did not complete the write-back, 1 beside it ─────────────────────────────────

AVIT = "AVIT0000001"
KEPT = f"{AVIT}-threatlint-fp-review-20261204T101500123456Z.pdf"
NEWER = f"{AVIT}-threatlint-fp-review-20261205T080000000000Z.pdf"
RESOLVE_REPORT = f"""# FP Review

#### [FP-001] — Synthetic finding

**Original finding**: {AVIT}; synthetic.rule; Semgrep Code; src/app.py:3
**Disposition**: TRUE POSITIVE
**Severity**: LOW
**Confidence**: CONFIRMED
**Evidence**: `src/app.py:3` — the synthetic sink receives the request value.
"""


def _resolve_servicenow(listed: str, *, delete_error=None):
    """A ServiceNow fake for `avit resolve`: one AVIT with one earlier Threatlint report named `listed`."""
    import urllib.parse

    from threatlint import servicenow as sn

    calls = []

    def request(url, *, data=None, headers, method=None):
        verb = method or ("POST" if data is not None else "GET")
        path = urllib.parse.urlsplit(url).path
        calls.append((verb, path))
        if path.endswith("/oauth_token.do"):
            return {"access_token": "synthetic-token"}
        if path.endswith("/api/now/attachment"):
            row = {"sys_id": "d" * 32, "file_name": listed}
            return {"result": [{**row, "table_name": sn.AVIT_TABLE, "table_sys_id": "a" * 32}]}
        if verb == "DELETE":
            raise delete_error
        if path.endswith(f"/table/{sn.AVIT_TABLE}"):
            return {"result": [{"sys_id": {"value": "a" * 32}, "number": {"value": AVIT}}]}
        return {"result": []}

    return request, calls


@pytest.mark.parametrize(
    ("listed", "delete_error", "code", "err"),
    [
        (
            NEWER,
            None,
            1,
            f"ERROR: A newer Threatlint report ({NEWER}) is already on {AVIT}, so this kept review was not "
            "written. Discard it, or review the AVIT again.\n",
        ),
        (
            KEPT,
            "ServiceNow returned HTTP 503 (after 3 attempts).",
            6,
            f"ERROR: Could not remove the previous Threatlint report for {AVIT} from {AVIT}; no new report was "
            "uploaded. ServiceNow returned HTTP 503 (after 3 attempts).\n",
        ),
    ],
    ids=["1 newer report refused", "6 earlier report not deleted"],
)
def test_given_a_kept_review_when_avit_resolve_unless_newer_report_runs_then_only_a_servicenow_failure_exits_six(
    cli, monkeypatch, capsys, tmp_path, listed, delete_error, code, err
):
    from threatlint import servicenow as sn

    request, calls = _resolve_servicenow(
        listed, delete_error=sn.ServiceNowError(delete_error) if delete_error else None
    )
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _profile: ("id", "secret"))
    report, pdf = tmp_path / "report.md", tmp_path / "report.pdf"
    report.write_text(RESOLVE_REPORT, encoding="utf-8")
    pdf.write_bytes(b"%PDF-1.4 synthetic")
    argv = ["avit", "resolve", AVIT, "--report", str(report), "--pdf", str(pdf)]
    argv += ["--attachment-name", KEPT, "--unless-newer-report", "--yes"]
    argv += ["--snow-instance", "https://example.service-now.com"]
    assert _main(cli, monkeypatch, argv) == code
    assert capsys.readouterr().err == err
    assert not [call for call in calls if call[0] in ("POST", "PATCH") and "oauth" not in call[1]]


# ── detect-xshell: 3 from --fail-on ──────────────────────────────────────────────────────────────────────────────

APP_ROUTER = {
    "package.json": {"dependencies": {"next": "15.1.0"}},
    "package-lock.json": {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"next": "15.1.0"}},
            "node_modules/next": {"version": "15.1.0"},
        },
    },
    "app/page.js": "",
}
PAGES_ROUTER = {
    "package.json": {"dependencies": {"next": "15.1.0"}},
    "yarn.lock": 'next@15.1.0:\n  version "15.1.0"\n',
    "pages/index.js": "",
}


@pytest.mark.parametrize(
    ("files", "code", "confidences"),
    [(APP_ROUTER, 3, {"CONFIRMED"}), (PAGES_ROUTER, 0, {"THEORETICAL"})],
    ids=["3 confirmed finding", "0 theoretical only"],
)
def test_given_a_fail_on_threshold_when_detect_xshell_scans_then_only_non_theoretical_findings_exit_three(
    cli, monkeypatch, capsys, tmp_path, files, code, confidences
):
    target = _write(tmp_path / "web", files)
    argv = [
        "detect-xshell",
        "scan",
        "--path",
        str(target),
        "--format",
        "json",
        "--fail-on",
        "CRITICAL",
    ]
    assert _main(cli, monkeypatch, argv) == code
    findings = [f for r in json.loads(capsys.readouterr().out)["results"] for f in r["findings"]]
    assert any(f["severity"] == "CRITICAL" for f in findings)
    assert {f["confidence"] for f in findings} == confidences


# ── guard: 2 from the hook and from --staged ─────────────────────────────────────────────────────────────────────


def test_given_a_written_file_with_a_blocking_finding_when_the_guard_hook_runs_then_it_exits_two_with_the_findings_on_standard_error(
    cli, monkeypatch, capsys, tmp_path
):
    written = tmp_path / "bad.js"
    written.write_text("el.innerHTML = userHtml;\n", encoding="utf-8")
    monkeypatch.setattr(
        sys, "stdin", io.StringIO(json.dumps({"tool_input": {"file_path": str(written)}}))
    )
    assert _main(cli, monkeypatch, ["guard", "--hook"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(
        "threatlint guard found insecure patterns in the code you just wrote."
    )
    assert "TL-JS-INNERHTML" in captured.err


def test_given_git_finds_no_repository_when_guard_staged_runs_then_it_exits_two(
    cli, monkeypatch, capsys
):
    from threatlint.guard import cli as guard_cli

    def no_repository(cwd=None):
        raise subprocess.CalledProcessError(128, ["git", "rev-parse", "--show-toplevel"])

    monkeypatch.setattr(guard_cli, "_repository_root", no_repository)
    assert _main(cli, monkeypatch, ["guard", "--staged"]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        "threatlint guard: --staged requires a git repository\n",
    )


# ── ide: 2 for an unknown editor and for a target that is not a directory ────────────────────────────────────────


def test_given_an_unknown_editor_when_ide_install_runs_then_it_exits_two_and_writes_nothing(
    cli, monkeypatch, capsys, tmp_path
):
    argv = ["ide", "install", "--target", str(tmp_path), "--editors", "vscode,notepad"]
    assert _main(cli, monkeypatch, argv) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "Unknown editor(s): notepad. Choose from: vscode, cursor, claude, copilot, windsurf\n"
    )
    assert list(tmp_path.iterdir()) == []


def test_given_a_target_that_is_not_a_directory_when_ide_install_runs_then_it_exits_two(
    cli, monkeypatch, capsys, tmp_path
):
    target = tmp_path / "a-file"
    target.write_text("x", encoding="utf-8")
    assert _main(cli, monkeypatch, ["ide", "install", "--target", str(target)]) == 2
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", f"Target is not a directory: {target}\n")


# ── one-pager: 3 for a report with no finding, 1 for every other failure ─────────────────────────────────────────


def test_given_a_report_with_no_structured_finding_when_one_pager_runs_then_it_exits_three(
    cli, monkeypatch, capsys, tmp_path
):
    report = (
        _write(tmp_path, {"review.md": "# Finding Review: Empty\n\nNo findings.\n"}) / "review.md"
    )
    out = tmp_path / "summary.pdf"
    assert _main(cli, monkeypatch, ["one-pager", str(report), str(out)]) == 3
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", NO_FINDINGS)
    assert not out.exists()


def test_given_a_missing_report_when_one_pager_runs_then_it_exits_one(
    cli, monkeypatch, capsys, tmp_path
):
    argv = ["one-pager", str(tmp_path / "absent.md"), str(tmp_path / "summary.pdf")]
    assert _main(cli, monkeypatch, argv) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("ERROR: ")
    assert captured.err != NO_FINDINGS


# ── sidekick: its 2 is unreachable from a command line ───────────────────────────────────────────────────────────


def test_given_an_unknown_sidekick_subcommand_when_main_parses_it_then_argparse_exits_two_first(
    cli, monkeypatch, capsys
):
    # cmd_sidekick's own `return 2` is a fallthrough for a parsed action with no branch; argparse rejects an unknown
    # one first (tests/test_integrations_sidekick_sidekick_invariants.py pins the handler's 2 directly).
    assert _main(cli, monkeypatch, ["sidekick", "nope"]) == 2
    assert "invalid choice: 'nope'" in capsys.readouterr().err
