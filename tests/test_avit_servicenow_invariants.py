"""Feature: ServiceNow AVIT, ISST and SCTASK write-back keeps its security and outcome contracts.

Characterisation pins for the AVIT workflow: write confirmation, identifier and number guards before
any ServiceNow query, credential-free error text, the headless JSON allowlist, per-AVIT
authentication, the CLI exit-code and status-line contract, and the CA bundle lifecycle.
Every ServiceNow call goes through a fake `servicenow._request_json` or `servicenow._OPENER`.
servicenow builds its TLS opener and CA bundle on first use; the modules that import it are still
imported by an autouse fixture after THREATLINT_HOME points at the isolated home.
"""

from __future__ import annotations

import argparse
import ast
import importlib
import io
import json
import os
import subprocess
import sys
import types
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

from threatlint import tls, tuning_backlog
from threatlint.avit_report import ClosedAvitSemgrepError, ResolveError, RuleNotTuned, safe_error

# Bound by the autouse _servicenow_modules fixture, never at collection time.
sn = ar = avit_cli = avit_headless = isst = sctask = None
TriageScopeBlocked = None
_FIRST_IMPORT: dict[str, object] = {}

SRC = Path(__file__).resolve().parents[1] / "src"
SYNTHETIC_ROOT = Path(__file__).resolve().parent / "fixtures" / "py-avit-servicenow" / "root.pem"
INSTANCE = "https://example.service-now.com"
AVIT = "AVIT000000095938462"
SECOND_AVIT = "AVIT000000095938463"
SYS_ID = "a" * 32
REPORT_ID = "c" * 32
ISST_NUMBER = "ISST1234567"
SCTASK_NUMBER = "SCTASK1412056"
SECRET = "synthetic-client-secret-value"
HEADLESS_KEYS = {
    "avit",
    "disposition",
    "completed",
    "status",
    "closed",
    "reason",
    "triage_reason",
    "kind",
    "unverified",
    "decision_basis",
    "pull_request",
}


def _report(disposition: str) -> str:
    return (
        "# FP Review\n\n#### [FR-001] — Literal query in synthetic handler\n\n"
        f"**Original finding**: {AVIT}; python.synthetic.rule; Semgrep; src/app.py:12\n"
        f"**Disposition**: {disposition}\n**Severity**: INFO\n**Confidence**: CONFIRMED\n"
        "**Evidence**: `src/app.py:12` passes a bound value.\n"
        "**Verified Safe Behavior**: The binding treats the value as data.\n"
    )


class FakeServiceNow:
    """Records every Table/Attachment API call and answers like a minimal AVR instance."""

    def __init__(self, *, sys_id=SYS_ID, tokens=("token-1",)):
        self.sys_id = sys_id
        self.tokens = list(tokens)
        self.calls = []

    def __call__(self, url, *, data=None, headers, method=None):
        verb = method or ("POST" if data is not None else "GET")
        self.calls.append((verb, url, dict(headers), data))
        path = urllib.parse.urlsplit(url).path
        if path.endswith("/oauth_token.do"):
            return {"access_token": self.tokens.pop(0)}
        if path.endswith(("/sys_documentation", "/sysrule_view", "/api/now/attachment")):
            return {"result": []}
        if path.endswith(f"/table/{sn.AVIT_TABLE}"):
            row = {
                "sys_id": {"value": self.sys_id},
                "number": {"value": AVIT},
                "state": {"value": "1"},
            }
            return {"result": [row]}
        if path.endswith("/api/now/attachment/file"):
            return {"result": {"sys_id": "b" * 32}}
        if verb == "PATCH":
            body = json.loads(data)
            return {
                "result": {"state": body.get("state", "1"), "substate": body.get("substate", "")}
            }
        raise AssertionError(f"unexpected request {verb} {url}")

    def writes(self):
        return [
            call
            for call in self.calls
            if call[0] in ("POST", "PATCH", "DELETE") and not call[1].endswith("/oauth_token.do")
        ]


def _resolve_args(
    tmp_path, disposition="TRUE POSITIVE", *, document=b"%PDF-1.4 synthetic", **extra
):
    report, pdf = tmp_path / "report.md", tmp_path / "report.pdf"
    report.write_text(_report(disposition), encoding="utf-8")
    pdf.write_bytes(document)
    values = dict(
        number=AVIT,
        report=str(report),
        document=str(pdf),
        snow_instance=INSTANCE,
        aws_profile=None,
        semgrep_deployment=None,
        semgrep_rule_hash_id=None,
        skip_semgrep=False,
        skip_rule_tuning=True,
        checkout=None,
        yes=True,
        attachment_name=None,
        tuning_reason="",
        avit_command="resolve",
        keep_checkout=True,
    )
    values.update(extra)
    return types.SimpleNamespace(**values)


@pytest.fixture(autouse=True)
def _servicenow_modules(_isolated_threatlint_home):
    global sn, ar, avit_cli, avit_headless, isst, sctask, TriageScopeBlocked
    if sn is None:
        _FIRST_IMPORT["fresh"] = "threatlint.servicenow" not in sys.modules and not tls._built
        sn = importlib.import_module("threatlint.servicenow")
        ar = importlib.import_module("threatlint.avit_resolve")
        avit_cli = importlib.import_module("threatlint.avit_cli")
        avit_headless = importlib.import_module("threatlint.avit_headless")
        isst = importlib.import_module("threatlint.isst")
        sctask = importlib.import_module("threatlint.sctask")
        TriageScopeBlocked = importlib.import_module("threatlint.avit_semgrep").TriageScopeBlocked
        _FIRST_IMPORT["built_after_import"] = tls._built


def test_given_this_module_imports_servicenow_when_it_is_imported_then_no_bundle_is_built():
    if not _FIRST_IMPORT.get("fresh"):
        pytest.skip("another test module imported servicenow or built the bundle first")
    assert _FIRST_IMPORT["built_after_import"] is False


@pytest.fixture
def fake_now(monkeypatch):
    fake = FakeServiceNow(tokens=("token-1", "token-2"))
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _profile: ("client-id", SECRET))
    return fake


class _Tty(io.StringIO):
    def isatty(self):
        return True


def test_given_a_non_tty_without_yes_when_a_note_is_requested_then_nothing_is_written(
    fake_now, monkeypatch, capsys
):
    monkeypatch.setattr(sys, "stdin", io.StringIO("y\n"))
    args = types.SimpleNamespace(
        number=AVIT,
        message="Could not review",
        yes=False,
        snow_instance=INSTANCE,
        aws_profile=None,
        avit_command="note",
    )
    assert ar.run(ar.cmd_note, args) == 1
    expected = "ERROR: Confirmation required: rerun with --yes after reviewing the verdict\n"
    assert capsys.readouterr().err == expected
    assert fake_now.writes() == []


@pytest.mark.parametrize("answer", ["y", "YES", "  yes  "])
def test_given_a_tty_when_the_user_answers_yes_then_the_write_is_allowed(monkeypatch, answer):
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr("builtins.input", lambda prompt: answer)
    assert avit_cli.confirm("Close it?", False) is None


@pytest.mark.parametrize("answer", ["", "n", "no", "yep", "y es"])
def test_given_a_tty_when_the_user_does_not_answer_yes_then_the_write_is_cancelled(
    monkeypatch, answer
):
    prompts = []
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr("builtins.input", lambda prompt: prompts.append(prompt) or answer)
    with pytest.raises(ResolveError, match=r"^Cancelled; nothing was changed$"):
        avit_cli.confirm("Close it?", False)
    assert prompts == ["Close it? [y/N] "]


def test_given_yes_when_confirming_then_stdin_is_never_consulted(monkeypatch):
    monkeypatch.setattr(sys, "stdin", None)
    assert avit_cli.confirm("Close it?", True) is None


@pytest.mark.parametrize(
    ("code", "message"),
    [
        (401, "ServiceNow returned HTTP 401. Check the client ID and secret."),
        (403, "ServiceNow returned HTTP 403. The OAuth client may not read the AVIT table."),
        (
            302,
            "ServiceNow returned HTTP 302. The instance redirected (likely an SSO page); "
            "use the instance's direct URL.",
        ),
        (500, "ServiceNow returned HTTP 500."),
    ],
)
def test_given_an_http_error_when_requesting_a_token_then_only_status_and_hint_are_reported(
    monkeypatch, code, message
):
    body = f'{{"error": "client_secret={SECRET}"}}'.encode()

    def fail(request, timeout):
        raise urllib.error.HTTPError(request.full_url, code, "Failure", {}, io.BytesIO(body))

    monkeypatch.setattr(sn, "_OPENER", types.SimpleNamespace(open=fail))
    with pytest.raises(sn.ServiceNowError) as error:
        sn.access_token(INSTANCE, "client-id", SECRET)
    assert str(error.value) == message
    assert SECRET not in str(error.value)


def test_given_a_transport_error_when_requesting_a_token_then_the_body_secret_is_not_echoed(
    monkeypatch,
):
    seen = []

    def fail(request, timeout):
        seen.append(request)
        raise urllib.error.URLError("timed out")

    monkeypatch.setattr(sn, "_OPENER", types.SimpleNamespace(open=fail))
    with pytest.raises(sn.ServiceNowError) as error:
        sn.access_token(INSTANCE, "client-id", SECRET)
    assert str(error.value) == "ServiceNow request failed: <urlopen error timed out>"
    assert SECRET not in seen[0].full_url, "the client secret travels in the body, not the URL"


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("client_secret=abc123 next", "client_secret=[REDACTED] next"),
        ("Password : hunter2", "Password=[REDACTED]"),
        ("api-key=k1 and access_token:t2", "api-key=[REDACTED] and access_token=[REDACTED]"),
        ("prefix sk-abc_DEF-1 ghp_xyz github_pat_11AA", "prefix [REDACTED] [REDACTED] [REDACTED]"),
        ("first line\nsecond line", "first line second line"),
        ("", "RuntimeError"),
    ],
)
def test_given_credential_like_text_when_an_error_is_shown_then_values_are_scrubbed(
    message, expected
):
    assert safe_error(RuntimeError(message)) == expected


def test_given_a_very_long_error_when_it_is_shown_then_it_is_cut_to_500_characters():
    assert safe_error(RuntimeError("x" * 900)) == "x" * 500


@pytest.mark.parametrize("limit", [500, tuning_backlog._MAX_TEXT])
def test_given_a_quoted_credential_across_the_cut_when_it_is_shown_then_no_part_of_it_is_left(
    limit,
):
    # The cut falls inside the quoted value, after its second word.
    message = "x" * (limit - 30) + ' password="synthetic pass phrase value"'
    if limit == 500:
        shown = safe_error(RuntimeError(message))
    else:
        assert tuning_backlog.record(AVIT, "semgrep", message, triage_reason=message)
        [entry] = tuning_backlog.entries()
        shown = entry["reason"]
        assert entry["triage_reason"] == shown
    assert shown == "x" * (limit - 30) + " password=[REDACTED]"


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("Authorization: Bearer synthetic-bearer-token", "Authorization=[REDACTED]"),
        ("authorization=bearer synthetic-bearer-token", "authorization=[REDACTED]"),
        ("Authorization:Bearer   synthetic-bearer-token next", "Authorization=[REDACTED] next"),
        ("Proxy-Authorization: Bearer synthetic-bearer-token", "Proxy-Authorization=[REDACTED]"),
        ("Authorization: Basic c3ludGhldGljLWJlYXJlci10b2tlbg==", "Authorization=[REDACTED]"),
        ("Authorization: token synthetic-bearer-token", "Authorization=[REDACTED]"),
        ("Authorization: TOKEN synthetic-bearer-token", "Authorization=[REDACTED]"),
        (
            "{'Authorization': 'Bearer synthetic-bearer-token'}",
            "{'Authorization=[REDACTED]}",
        ),
        ('Authorization: "Bearer synthetic-bearer-token"', "Authorization=[REDACTED]"),
        ("authorization='Bearer synthetic-bearer-token'", "authorization=[REDACTED]"),
        (
            "{'Authorization': 'Basic c3ludGhldGljLWJlYXJlci10b2tlbg=='}",
            "{'Authorization=[REDACTED]}",
        ),
        ('{"Authorization": "token synthetic-bearer-token"}', '{"Authorization=[REDACTED]}'),
        (
            '{"password": "synthetic-bearer-token", "user": "u"}',
            '{"password=[REDACTED], "user": "u"}',
        ),
        ('password="synthetic-bearer-token', "password=[REDACTED]"),
        ("Authorization: Negotiate synthetic-bearer-token", "Authorization=[REDACTED]"),
        ("Authorization: NTLM synthetic-bearer-token", "Authorization=[REDACTED]"),
        (
            'Authorization: Digest username="u", response="synthetic-bearer-token" next',
            "Authorization=[REDACTED] next",
        ),
        ("PRIVATE-TOKEN: synthetic-bearer-token", "PRIVATE-TOKEN=[REDACTED]"),
        ("refresh_token=synthetic-bearer-token&x=1", "refresh_token=[REDACTED]"),
        ("sent Bearer synthetic-bearer-token upstream", "sent Bearer [REDACTED] upstream"),
        ("sent basic c3ludGhldGljLWJlYXJlci10b2tlbg== on", "sent basic [REDACTED] on"),
        ("the bearer of bad news", "the bearer of bad news"),
        ("basic authentication failed", "basic authentication failed"),
    ],
)
def test_given_an_authorization_credential_when_an_error_is_shown_then_the_credential_is_redacted(
    message, expected
):
    shown = safe_error(RuntimeError(message))
    assert shown == expected
    assert "synthetic-bearer-token" not in shown
    assert "c3ludGhldGljLWJlYXJlci10b2tlbg" not in shown


def _headless_args():
    return argparse.Namespace(
        avit=[AVIT], avit_file=None, isst=None, snow_instance=INSTANCE, aws_profile=None
    )


def test_given_outcomes_with_report_bytes_when_headless_prints_json_then_only_allowlisted_keys(
    monkeypatch, capsys
):
    monkeypatch.setattr(sn, "requested_avits", lambda _args: [AVIT, SECOND_AVIT])
    monkeypatch.setattr(ar, "_session", lambda _args: (INSTANCE, "synthetic-oauth-token"))
    item = {"fields": {"number": AVIT}, "context": {}}
    monkeypatch.setattr(sn, "fetch_avits", lambda *_args: ([item], [SECOND_AVIT], []))
    leaky = {key: f"value-{key}" for key in HEADLESS_KEYS}
    leaky.update(
        avit=AVIT,
        completed=True,
        report_bytes=b"%PDF-synthetic-report",
        summary_bytes=b"%PDF-summary",
        attachment_name=f"{AVIT}-threatlint-fp-review.pdf",
        excerpt="password = 'synthetic-source-line'",
        token="synthetic-oauth-token",
    )

    monkeypatch.setattr(avit_headless, "_review_one", lambda *_args, **_kwargs: dict(leaky))
    assert avit_headless.run(_headless_args(), "system", "", "1.0") == 1
    out = capsys.readouterr().out
    result = json.loads(out.splitlines()[-1])
    reviewed, missing = result["outcomes"]
    assert set(reviewed) == HEADLESS_KEYS
    assert missing == {"avit": SECOND_AVIT, "disposition": "NOT REVIEWED", "completed": False}
    for leaked in ("synthetic-oauth-token", "synthetic-source-line", "PDF", "attachment_name"):
        assert leaked not in out


@pytest.mark.parametrize(
    ("make_error", "expected"),
    [
        (
            lambda: KeyError(f"provider body client_secret={SECRET}"),
            "ERROR: AVIT setup failed (KeyError)\n",
        ),
        (
            lambda: sn.ServiceNowError(f"ServiceNow request failed: client_secret={SECRET}"),
            "ERROR: ServiceNow request failed: client_secret=[REDACTED]\n",
        ),
    ],
)
def test_given_a_setup_failure_when_headless_starts_then_no_secret_or_body_is_printed(
    monkeypatch, capsys, make_error, expected
):
    monkeypatch.setattr(sn, "requested_avits", lambda _args: [AVIT])

    def fail(_args):
        raise make_error()

    monkeypatch.setattr(ar, "_session", fail)
    assert avit_headless.run(_headless_args(), "system", "", "1.0") == 1
    captured = capsys.readouterr()
    assert captured.err == expected
    assert captured.out == "", "no outcome JSON follows a setup failure"


def test_given_an_unexpected_review_error_when_headless_runs_then_only_its_type_is_printed(
    monkeypatch, capsys
):
    monkeypatch.setattr(sn, "requested_avits", lambda _args: [AVIT])
    monkeypatch.setattr(ar, "_session", lambda _args: (INSTANCE, "token"))
    item = {"fields": {"number": AVIT}, "context": {}}
    monkeypatch.setattr(sn, "fetch_avits", lambda *_args: ([item], [], []))

    def explode(*_args, **_kwargs):
        raise LookupError(f"model output with {SECRET}")

    monkeypatch.setattr(avit_headless, "_review_one", explode)
    assert avit_headless.run(_headless_args(), "system", "", "1.0") == 1
    captured = capsys.readouterr()
    assert captured.err == f"ERROR: {AVIT}: unexpected LookupError\n"
    assert SECRET not in captured.out


@pytest.mark.parametrize(
    "number",
    [
        "AVIT0000001^ORactive=true",
        "AVIT0000001=x",
        "AVIT0000001^NQnumberISNOTEMPTY",
        "AVIT000000",
        "AVIT0000000000000001",
        "AVIT00000009593846X",
        "CVE-2024-0001",
    ],
)
def test_given_an_avit_number_with_query_syntax_when_parsed_then_it_is_refused(number):
    # Only AVIT followed by 7 to 15 digits is a number; anything else never reaches a query.
    with pytest.raises(sn.ServiceNowError, match=r"^Not an AVIT number: .*7 to 15 digits"):
        sn.parse_avit_numbers(number)


@pytest.mark.parametrize(
    "number", ["ISST1234567^ORnumber=ISST7654321", "ISST1234567=1", "ISST123456", "ISST12345\n67"]
)
def test_given_an_isst_number_with_query_syntax_when_discovering_then_nothing_is_queried(
    monkeypatch, number
):
    calls = []
    monkeypatch.setattr(sn, "_request_json", lambda url, **_kwargs: calls.append(url))
    with pytest.raises(ResolveError, match="Expected an ISST number followed by 7 to 15 digits"):
        isst.discover(INSTANCE, "token", number)
    assert calls == []


@pytest.mark.parametrize(
    "repository", ["repo^ORnumber=AVIT0000001", "repo=x", "repo\rx", "repo\nx"]
)
def test_given_an_isst_repository_with_query_syntax_when_listing_avits_then_nothing_is_queried(
    monkeypatch, repository
):
    calls = []
    monkeypatch.setattr(sn, "_request_json", lambda url, **_kwargs: calls.append(url))
    with pytest.raises(ResolveError, match="cannot be used safely in a ServiceNow query"):
        isst._candidate_rows(INSTANCE, "token", repository)
    assert calls == []


def test_given_an_sctask_argument_with_query_syntax_when_listing_then_only_the_number_is_queried(
    monkeypatch, capsys
):
    queries = []

    def request(url, **_kwargs):
        queries.append(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["sysparm_query"][0])
        return {
            "result": [{"sys_id": SYS_ID, "number": SCTASK_NUMBER, "description": f"Review {AVIT}"}]
        }

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sctask, "_session", lambda _args: (INSTANCE, "token"))
    args = types.SimpleNamespace(
        number=f"{SCTASK_NUMBER}^ORactive=true",
        sctask_command="avits",
        snow_instance=INSTANCE,
        aws_profile=None,
    )
    assert sctask.cmd_sctask(args) == 0
    assert queries == [f"number={SCTASK_NUMBER}"]
    assert capsys.readouterr().out.splitlines()[0] == AVIT


@pytest.mark.parametrize("sys_id", ["", "A" * 32, "a" * 31, "../../sys_user/" + "a" * 18])
def test_given_an_avit_with_a_malformed_sys_id_when_resolving_then_no_further_request_is_made(
    monkeypatch, sys_id
):
    fake = FakeServiceNow(sys_id=sys_id)
    monkeypatch.setattr(sn, "_request_json", fake)
    with pytest.raises(ResolveError, match=f"^{AVIT} returned an unexpected sys_id$"):
        ar._record(INSTANCE, "token", AVIT)
    assert len(fake.calls) == 1


@pytest.mark.parametrize("result", [None, {}, {"sys_id": "../" + "b" * 29}, {"sys_id": "B" * 32}])
def test_given_an_unconfirmed_attachment_id_when_attaching_then_the_upload_is_not_accepted(
    monkeypatch, result
):
    monkeypatch.setattr(sn, "_request_json", lambda url, **_kwargs: {"result": result})
    with pytest.raises(ResolveError, match="did not confirm the new report attachment"):
        ar.attach(INSTANCE, "token", SYS_ID, f"{AVIT}-threatlint-fp-review.pdf", b"%PDF-", "x")


def test_given_a_previous_report_with_a_path_like_id_when_replacing_then_nothing_is_deleted(
    monkeypatch,
):
    calls = []
    row = {
        "sys_id": "../table/sys_user/" + "d" * 16,
        "file_name": f"{AVIT}-threatlint-fp-review.pdf",
        "table_name": sn.AVIT_TABLE,
        "table_sys_id": SYS_ID,
    }

    def request(url, *, method=None, data=None, headers):
        calls.append((method or ("POST" if data else "GET"), url))
        return {"result": [row]}

    monkeypatch.setattr(sn, "_request_json", request)
    files = [(f"{AVIT}-threatlint-fp-review.pdf", b"%PDF-", "application/pdf")]
    with pytest.raises(ResolveError, match="did not identify a previous report"):
        ar.replace_reports(INSTANCE, "token", SYS_ID, AVIT, files, out=io.StringIO())
    assert [method for method, _url in calls] == ["GET"]


def _isst_request(row, calls):
    def request(url, *, data=None, headers, method=None):
        calls.append((method or "GET", url))
        return {"result": [row]}

    return request


def test_given_an_isst_with_a_malformed_sys_id_when_discovering_then_it_is_refused(monkeypatch):
    calls = []
    row = {
        "sys_id": {"value": "not-a-sys-id"},
        "number": {"value": ISST_NUMBER},
        "sys_class_name": {"value": "u_isst_task"},
    }
    monkeypatch.setattr(sn, "_request_json", _isst_request(row, calls))
    with pytest.raises(ResolveError, match=f"{ISST_NUMBER} returned an unexpected record identity"):
        isst.discover(INSTANCE, "token", ISST_NUMBER)
    assert {method for method, _url in calls} == {"GET"}


@pytest.mark.parametrize("value", ["", "x" * 32, "a" * 31 + "/", "A" * 32])
def test_given_an_assessment_reference_with_a_malformed_id_when_read_then_it_is_ignored(
    monkeypatch, value
):
    calls = []
    monkeypatch.setattr(sn, "_request_json", lambda url, **_kwargs: calls.append(url))
    reference = {"value": value, "link": f"{INSTANCE}/api/now/table/x/{value}"}
    assert isst._assessment_fields(INSTANCE, "token", reference) == {}
    assert calls == []


def test_given_an_sctask_with_a_malformed_sys_id_when_fetched_then_it_is_refused(monkeypatch):
    row = {"sys_id": "a" * 31 + "^", "number": SCTASK_NUMBER}
    monkeypatch.setattr(sn, "_request_json", lambda url, **_kwargs: {"result": [row]})
    with pytest.raises(ResolveError, match=f"^{SCTASK_NUMBER} returned an unexpected sys_id$"):
        sctask.fetch(INSTANCE, "token", SCTASK_NUMBER)


def _outcome_request(avit_sys_id, attachments, queries):
    def request(url, **_kwargs):
        queries.append(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["sysparm_query"][0])
        if "/api/now/attachment?" in url:
            return {"result": attachments}
        return {
            "result": [
                {"sys_id": avit_sys_id, "number": AVIT, "work_notes": ar.TRUE_POSITIVE_COMMENT}
            ]
        }

    return request


def test_given_report_attachments_with_malformed_ids_when_reading_an_outcome_then_none_is_used(
    monkeypatch,
):
    name = f"{AVIT}-threatlint-fp-review.pdf"
    attachments = [
        {"sys_id": "../" + "c" * 29, "file_name": name},
        {"sys_id": "C" * 32, "file_name": name},
    ]
    monkeypatch.setattr(sn, "_request_json", _outcome_request(SYS_ID, attachments, []))
    outcome = sctask.avit_outcome(INSTANCE, "token", AVIT)
    assert outcome["disposition"] == "TRUE POSITIVE"
    assert outcome["report"] is None


@pytest.mark.parametrize(
    ("summary_id", "used"),
    [("d" * 32, True), ("../" + "d" * 29, False), ("D" * 32, False), ("d" * 31, False)],
)
def test_given_a_summary_attachment_id_when_reading_an_outcome_then_only_a_hex_id_is_used(
    monkeypatch, summary_id, used
):
    name = f"{AVIT}-threatlint-fp-review.pdf"
    summary_name = f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review.pdf"
    attachments = [
        {"sys_id": REPORT_ID, "file_name": name},
        {"sys_id": summary_id, "file_name": summary_name},
    ]
    monkeypatch.setattr(sn, "_request_json", _outcome_request(SYS_ID, attachments, []))
    outcome = sctask.avit_outcome(INSTANCE, "token", AVIT)
    assert outcome["report"] == REPORT_ID
    if used:
        assert (outcome["summary"], outcome["summary_name"]) == (summary_id, summary_name)
    else:
        assert "summary" not in outcome
        assert "summary_name" not in outcome


@pytest.mark.parametrize(
    "sys_id",
    [
        "x^ORtable_name=sys_user",
        "a" * 32 + "^ORtable_name=sys_user",
        "a" * 31 + "^",
        "a" * 16 + "\r\n" + "a" * 16,
        "A" * 32,
        "a" * 31,
        "",
        None,
    ],
)
def test_given_an_avit_sys_id_with_query_syntax_when_reading_an_outcome_then_it_is_refused(
    monkeypatch, sys_id
):
    queries = []
    monkeypatch.setattr(sn, "_request_json", _outcome_request(sys_id, [], queries))
    with pytest.raises(ResolveError, match=f"^{AVIT} returned an unexpected sys_id$"):
        sctask.avit_outcome(INSTANCE, "token", AVIT)
    assert queries == [f"number={AVIT}"], "no attachment query follows a malformed sys_id"


def test_given_the_shared_opener_when_built_then_it_refuses_redirects():
    assert any(isinstance(handler, sn._NoRedirect) for handler in sn._OPENER.handlers)
    redirect = sn._NoRedirect().redirect_request(
        None, None, 302, "Found", {}, "https://elsewhere.test/"
    )
    assert redirect is None


# Defect, pinned as it is today: when ServiceNow keeps the task open, close() still reports
# closed=True and the command exits 0; only a "!" line tells the user.
def test_given_servicenow_keeps_an_sctask_open_when_closing_then_success_is_still_reported(
    monkeypatch,
):
    def request(url, *, data=None, headers, method=None):
        if "/table/sc_task?" in url:
            row = {"sys_id": SYS_ID, "number": SCTASK_NUMBER, "description": AVIT}
            return {"result": [row]}
        if f"/table/{sn.AVIT_TABLE}?" in url:
            row = {
                "sys_id": "e" * 32,
                "number": AVIT,
                "state": "Closed",
                "work_notes": ar.CLOSING_COMMENT,
            }
            return {"result": [row]}
        if "/api/now/attachment?" in url:
            if "sc_task" in url:
                return {"result": []}
            return {
                "result": [{"sys_id": REPORT_ID, "file_name": f"{AVIT}-threatlint-fp-review.pdf"}]
            }
        if "/attachment/file" in url:
            return {"result": {"sys_id": "d" * 32}}
        if method == "PATCH":
            return {"result": {"state": "-5"}}
        raise AssertionError(url)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sctask, "_download", lambda *_args: b"%PDF-report")
    out = io.StringIO()
    result = sctask.close(INSTANCE, "token", SCTASK_NUMBER, True, out=out)
    assert result["closed"] is True
    assert f"  ! ServiceNow kept {SCTASK_NUMBER} in state -5" in out.getvalue().splitlines()


@pytest.mark.parametrize(
    ("problem", "message"),
    [
        ("name", "The AVIT report attachment name is invalid"),
        ("empty", "The new AVIT report is not a valid PDF document"),
        ("word bytes", "The new AVIT report is not a valid PDF document"),
    ],
)
def test_given_an_invalid_report_when_resolving_then_it_fails_before_confirmation_or_any_write(
    fake_now, monkeypatch, tmp_path, problem, message
):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    document = {"name": b"%PDF-1.4", "empty": b"", "word bytes": b"PK\x03\x04"}[problem]
    name = f"{AVIT}-other.pdf" if problem == "name" else None
    args = _resolve_args(tmp_path, document=document, attachment_name=name, yes=False)
    with pytest.raises(ResolveError, match=f"^{message}$"):
        ar.cmd_resolve(args)
    assert fake_now.writes() == []


def test_given_two_resolves_when_run_back_to_back_then_each_authenticates_and_uses_its_own_token(
    fake_now, tmp_path, capsys
):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    assert ar.cmd_resolve(_resolve_args(first)) == 0
    assert ar.cmd_resolve(_resolve_args(second)) == 0
    token_calls = [
        index for index, call in enumerate(fake_now.calls) if call[1].endswith("/oauth_token.do")
    ]
    assert len(token_calls) == 2
    split = token_calls[1]
    for index, (_verb, url, headers, _data) in enumerate(fake_now.calls):
        if url.endswith("/oauth_token.do"):
            continue
        expected = "Bearer token-1" if index < split else "Bearer token-2"
        assert headers["Authorization"] == expected
    write_tokens = {headers["Authorization"] for _verb, _url, headers, _data in fake_now.writes()}
    assert write_tokens == {"Bearer token-1", "Bearer token-2"}
    lines = capsys.readouterr().out.splitlines()
    assert f"  ✓ Attached {AVIT}-threatlint-fp-review.pdf" in lines
    assert f"  ✓ Attached [ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review.pdf" in lines
    assert "  ✓ Work note added; AVIT left open" in lines


def test_given_a_semgrep_failure_after_closure_when_resolving_then_the_avit_stays_closed(
    fake_now, monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(sn, "in_code_security_view", lambda _record: True)

    def semgrep_fails(*_args, **_kwargs):
        raise ClosedAvitSemgrepError("Policy readback failed")

    monkeypatch.setattr(ar, "_closed_semgrep", semgrep_fails)
    assert ar.run(ar.cmd_resolve, _resolve_args(tmp_path, "FALSE POSITIVE")) == 5
    patches = [json.loads(data) for verb, _url, _headers, data in fake_now.calls if verb == "PATCH"]
    assert [patch["state"] for patch in patches] == [ar.CLOSED_STATE]
    assert [entry["stage"] for entry in tuning_backlog.entries()] == ["semgrep"]
    lines = capsys.readouterr().out.splitlines()
    assert "  ✓ Closed as false positive" in lines
    assert "  ! Semgrep follow-up needed (logged for repair later): Policy readback failed" in lines


@pytest.mark.parametrize(
    ("reason", "stored"),
    [
        (f"Semgrep said client_secret={SECRET}", "Semgrep said client_secret=[REDACTED]"),
        (f"Password : {SECRET} retry", "Password=[REDACTED] retry"),
        (f"Authorization: Bearer {SECRET}", "Authorization=[REDACTED]"),
        (f"sent Bearer {SECRET} upstream", "sent Bearer [REDACTED] upstream"),
        (f"key sk-{SECRET} and ghp_{SECRET}", "key [REDACTED] and [REDACTED]"),
        (f"line one\napi_key={SECRET}", "line one\napi_key=[REDACTED]"),
    ],
)
def test_given_a_reason_with_a_credential_when_logging_a_followup_then_it_is_scrubbed(
    reason, stored
):
    assert tuning_backlog.record(AVIT, "semgrep", reason, triage_reason=reason, out=io.StringIO())
    [entry] = tuning_backlog.entries()
    assert (entry["reason"], entry["triage_reason"]) == (stored, stored)
    assert SECRET not in tuning_backlog.path().read_text(encoding="utf-8")


def test_given_an_unwritable_backlog_when_a_reason_has_a_credential_then_the_notice_is_scrubbed(
    monkeypatch, tmp_path, capsys
):
    # A logging failure never raises: record returns False and tells stderr.
    blocker = tmp_path / "file-not-folder"
    blocker.write_text("x")
    monkeypatch.setenv("THREATLINT_HOME", str(blocker))
    assert tuning_backlog.record(AVIT, "semgrep", f"client_secret={SECRET}") is False
    err = capsys.readouterr().err
    assert "could not be logged" in err and SECRET not in err
    assert err.endswith("note it manually: client_secret=[REDACTED]\n")


@pytest.mark.parametrize(
    ("make_error", "code", "out", "err"),
    [
        (
            lambda: ClosedAvitSemgrepError("readback"),
            5,
            "  ! Semgrep follow-up needed (logged for repair later): readback\n",
            "",
        ),
        (
            lambda: RuleNotTuned("fixture failed", "shared fingerprint"),
            4,
            "  ! shared fingerprint\n  ! Rule not tuned: fixture failed\n",
            "",
        ),
        (lambda: RuleNotTuned("fixture failed"), 4, "  ! Rule not tuned: fixture failed\n", ""),
        (
            lambda: TriageScopeBlocked("Semgrep triage blocked: peers"),
            3,
            "",
            "BLOCKED: Semgrep triage blocked: peers\n",
        ),
        (lambda: ResolveError("bad report"), 1, "", "ERROR: bad report\n"),
        (
            lambda: sn.ServiceNowError("ServiceNow returned HTTP 403."),
            1,
            "",
            "ERROR: ServiceNow returned HTTP 403.\n",
        ),
        (lambda: OSError("disk"), 1, "", "ERROR: disk\n"),
    ],
)
def test_given_a_handler_outcome_when_the_avit_cli_maps_it_then_exit_code_and_lines_are_stable(
    capsys, make_error, code, out, err
):
    def handler(_args):
        raise make_error()

    args = types.SimpleNamespace(avit_command="note")
    assert avit_cli.run(handler, args, remove_checkout=lambda _path: True) == code
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (out, err)


def test_given_a_resolve_with_a_checkout_when_it_ends_then_the_deletion_line_is_printed(capsys):
    args = types.SimpleNamespace(
        avit_command="resolve", checkout="synthetic-checkout", keep_checkout=False
    )
    assert avit_cli.run(lambda _args: 0, args, remove_checkout=lambda _path: True) == 0
    assert capsys.readouterr().out == "  ✓ Deleted the local checkout synthetic-checkout\n"


def test_given_a_user_git_ca_file_when_building_tool_env_then_it_is_kept(monkeypatch):
    monkeypatch.setattr(tls, "ca_bundle", lambda: "/synthetic/generated.pem")
    env = tls.tool_env({"GIT_SSL_CAINFO": "/synthetic/user.pem"})
    assert env == {
        "GIT_SSL_CAINFO": "/synthetic/user.pem",
        "AWS_CA_BUNDLE": "/synthetic/generated.pem",
    }


_CHILD = (
    "import os, sys\n"
    "from pathlib import Path\n"
    "from threatlint import tls\n"
    "tls._os_roots = lambda: [Path(sys.argv[2]).read_text(encoding='utf-8')]\n"
    "from threatlint import servicenow\n"
    "home = Path(os.environ['THREATLINT_HOME'])\n"
    "imported = (tls._built, sorted(p.name for p in home.glob('ca-bundle-*.pem')))\n"
    "assert servicenow._OPENER.handlers\n"
    "print(repr((imported, tls._built, tls._bundle)), flush=True)\n"
    "if sys.argv[1] == 'kill':\n"
    "    os._exit(0)\n"
)


# Importing servicenow exports nothing; the first use of its opener exports the CA bundle, and only
# atexit removes it, so a process that used TLS and then dies without atexit leaves its PEM behind.
# The child reports a synthetic OS root, so Linux (no OS roots) takes the same path as Windows/macOS.
@pytest.mark.parametrize("ending", ["exit", "kill"])
def test_given_a_fresh_process_when_the_servicenow_opener_is_first_used_then_the_bundle_lives_until_atexit(
    tmp_path, ending
):
    home = tmp_path / "home"
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("SSL_CERT_FILE", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO")
    }
    env.update(
        PYTHONPATH=str(SRC),
        THREATLINT_HOME=str(home),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
    )
    result = subprocess.run(
        [sys.executable, "-c", _CHILD, ending, str(SYNTHETIC_ROOT)],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    imported, built, bundle = ast.literal_eval(result.stdout.strip())
    assert imported == (False, []), "importing servicenow must not export the CA bundle"
    assert built is True, "the CA bundle is resolved when the opener is first used"
    assert bundle is not None
    assert Path(bundle).parent == home
    assert Path(bundle).name.startswith("ca-bundle-")
    leftovers = sorted(home.glob("ca-bundle-*.pem"))
    if ending == "exit":
        assert leftovers == []
    else:
        assert leftovers == [Path(bundle)]
        synthetic = SYNTHETIC_ROOT.read_text(encoding="utf-8").strip()
        assert synthetic in Path(bundle).read_text(encoding="utf-8")
