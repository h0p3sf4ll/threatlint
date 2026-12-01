"""Feature: ServiceNow Table and Attachment API requests keep their exact shape.

Characterisation pins, recorded on the code as it was before the request grammar moved into one module.
Every call site that builds a ServiceNow URL in avit_resolve, isst and sctask is driven through a recording
fake for `servicenow._request_json` (or `servicenow._OPENER` for the download), and the exact method, full
URL, headers in order and body bytes are compared. The two query encodings stay apart on purpose:
collection queries go through urlencode (',' becomes %2C, '=' %3D, '^' %5E, a space '+'), while record
URLs carry literal commas in sysparm_fields. Phase 1 fixed query injection at some of these sites, so a
byte that changes here is a change to a security guard.

The file also pins which report attachment names each acceptor takes today, the 32-digit JSON integer
that the attachment sys_id check accepts through str(), the scan-assessment reference guard, and that
`import threatlint.cli` and `threatlint --help` load none of these modules.
"""

from __future__ import annotations

import io
import json
import types
from datetime import datetime, timezone

import pytest

from threatlint import avit_resolve as ar
from threatlint import isst, sctask
from threatlint import servicenow as sn
from threatlint.avit_report import ResolveError
from test_cli_start_up import _modules_after  # one copy of the child-process module report

INSTANCE = "https://example.service-now.com"
TOKEN = "synthetic-token"
AVIT = "AVIT0000001"
OTHER_AVIT = "AVIT0000002"
SYS_ID = "a" * 32
REPORT_ID = "c" * 32
ASSESSMENT_ID = "d" * 32
ISST_NUMBER = "ISST1234567"
SCTASK_NUMBER = "SCTASK1412056"
AVR = "sn_vul_app_vulnerable_item"
AUTH = [("Authorization", f"Bearer {TOKEN}")]
JSON_AUTH = AUTH + [("Content-Type", "application/json")]


class Recorder:
    """A fake `_request_json` that records each call and answers from a list or a function."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, url, *, data=None, headers, method=None):
        self.calls.append((method, url, list(headers.items()), data))
        answer = self.answers.pop(0) if self.answers else {"result": []}
        return answer(url) if callable(answer) else answer


def _record(monkeypatch, *answers) -> Recorder:
    recorder = Recorder(*answers)
    monkeypatch.setattr(sn, "_request_json", recorder)
    return recorder


# ── avit_resolve ─────────────────────────────────────────────────────────────


def test_given_an_avit_when_its_record_is_read_then_the_table_query_is_urlencoded(monkeypatch):
    fake = _record(monkeypatch, {"result": [{"sys_id": {"value": SYS_ID}}]})
    monkeypatch.setattr(sn, "view_members", lambda *_args: None)
    monkeypatch.setattr(sn, "field_labels", lambda *_args: {})
    ar._record(INSTANCE, TOKEN, AVIT)
    assert fake.calls == [
        (
            None,
            f"{INSTANCE}/api/now/table/{AVR}?sysparm_query=number%3D{AVIT}"
            "&sysparm_display_value=all&sysparm_limit=1",
            AUTH,
            None,
        )
    ]


def test_given_a_one_pager_name_when_attaching_then_the_upload_url_encodes_brackets_and_spaces(
    monkeypatch,
):
    fake = _record(monkeypatch, {"result": {"sys_id": "b" * 32}})
    name = f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review.pdf"
    assert ar.attach(INSTANCE, TOKEN, SYS_ID, name, b"%PDF-1.4", "application/pdf") == "b" * 32
    assert fake.calls == [
        (
            None,
            f"{INSTANCE}/api/now/attachment/file?table_name={AVR}&table_sys_id={SYS_ID}"
            f"&file_name=%5BONE+PAGER+SUMMARY%5D+{AVIT}-threatlint-fp-review.pdf",
            AUTH + [("Content-Type", "application/pdf")],
            b"%PDF-1.4",
        )
    ]


def _attachment_page(offset: int, table: str = AVR) -> str:
    return (
        f"{INSTANCE}/api/now/attachment?sysparm_query=table_name%3D{table}%5Etable_sys_id%3D{SYS_ID}"
        f"%5Efile_nameLIKE{AVIT}-threatlint-%5EORDERBYsys_id"
        "&sysparm_fields=sys_id%2Cfile_name%2Ctable_name%2Ctable_sys_id"
        f"&sysparm_limit=200&sysparm_offset={offset}"
    )


@pytest.mark.parametrize("table", [AVR, "sc_task"])
def test_given_two_pages_of_attachments_when_listing_reports_then_each_page_query_is_exact(
    monkeypatch, table
):
    full_page = {"result": [{"file_name": f"unrelated-{index}.txt"} for index in range(200)]}
    fake = _record(monkeypatch, full_page, {"result": []})
    assert ar._report_attachments(INSTANCE, TOKEN, SYS_ID, AVIT, table) == set()
    assert fake.calls == [
        (None, _attachment_page(0, table), AUTH, None),
        (None, _attachment_page(200, table), AUTH, None),
    ]


def test_given_a_previous_report_when_replacing_then_the_delete_names_the_attachment_path(
    monkeypatch,
):
    previous = {
        "result": [
            {
                "sys_id": REPORT_ID,
                "file_name": f"{AVIT}-threatlint-fp-review.pdf",
                "table_name": AVR,
                "table_sys_id": SYS_ID,
            }
        ]
    }
    fake = _record(monkeypatch, previous, {}, {"result": []}, {"result": {"sys_id": "b" * 32}})
    ar.replace_reports(
        INSTANCE,
        TOKEN,
        SYS_ID,
        AVIT,
        [(f"{AVIT}-threatlint-fp-review.pdf", b"%PDF-1.4", "application/pdf")],
        out=io.StringIO(),
    )
    assert fake.calls[1] == ("DELETE", f"{INSTANCE}/api/now/attachment/{REPORT_ID}", AUTH, None)


def test_given_new_values_when_updating_an_avit_then_the_patch_keeps_literal_commas(monkeypatch):
    fake = _record(monkeypatch, {"result": {"state": "3"}})
    values = {"state": "3", "substate": "3", "work_notes": "note"}
    ar.update(INSTANCE, TOKEN, SYS_ID, values)
    assert fake.calls == [
        (
            "PATCH",
            f"{INSTANCE}/api/now/table/{AVR}/{SYS_ID}?sysparm_fields=number,state,substate",
            JSON_AUTH,
            json.dumps(values).encode(),
        )
    ]


# ── isst ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("table", "query", "encoded"),
    [
        ("task", f"number={ISST_NUMBER}", f"number%3D{ISST_NUMBER}"),
        (AVR, "u_repository=compliance backend", "u_repository%3Dcompliance+backend"),
        ("sys_db_object", "labelLIKEInformation Security", "labelLIKEInformation+Security"),
    ],
)
def test_given_an_isst_query_when_rows_are_read_then_the_table_query_is_urlencoded(
    monkeypatch, table, query, encoded
):
    fake = _record(monkeypatch, {"result": []})
    assert isst._rows(INSTANCE, TOKEN, table, query, 200, 400) == []
    assert fake.calls == [
        (
            None,
            f"{INSTANCE}/api/now/table/{table}?sysparm_query={encoded}"
            "&sysparm_display_value=all&sysparm_limit=200&sysparm_offset=400",
            AUTH,
            None,
        )
    ]


ASSESSMENTS = "x_inpe_information_scan_assessments"


def test_given_an_assessment_reference_without_a_link_when_read_then_the_record_url_is_built(
    monkeypatch,
):
    fake = _record(monkeypatch, {"result": {"sys_id": ASSESSMENT_ID}})
    isst._assessment_fields(INSTANCE, TOKEN, {"value": ASSESSMENT_ID})
    assert fake.calls == [
        (
            None,
            f"{INSTANCE}/api/now/table/{ASSESSMENTS}/{ASSESSMENT_ID}?sysparm_display_value=all",
            AUTH,
            None,
        )
    ]


def test_given_a_same_instance_assessment_link_when_read_then_it_is_requested_as_resolved(
    monkeypatch,
):
    fake = _record(monkeypatch, {"result": {"sys_id": ASSESSMENT_ID}})
    link = f"{INSTANCE}/api/now/table/{ASSESSMENTS}/{ASSESSMENT_ID}?sysparm_view=raw"
    isst._assessment_fields(INSTANCE, TOKEN, {"value": ASSESSMENT_ID, "link": link})
    assert fake.calls == [
        (
            None,
            f"{INSTANCE}/api/now/table/{ASSESSMENTS}/{ASSESSMENT_ID}"
            "?sysparm_display_value=true&sysparm_exclude_reference_link=true",
            AUTH,
            None,
        )
    ]


@pytest.mark.parametrize(
    "path",
    [f"/api/now/table/sys_user/{ASSESSMENT_ID}", f"/api/now/table/{ASSESSMENTS}/{'e' * 32}"],
)
def test_given_an_assessment_link_to_another_table_or_record_when_read_then_nothing_is_requested(
    monkeypatch, path
):
    fake = _record(monkeypatch)
    reference = {"value": ASSESSMENT_ID, "link": f"{INSTANCE}{path}"}
    with pytest.raises(
        ResolveError,
        match="^The ISST assessment reference points to an unexpected table or record$",
    ):
        isst._assessment_fields(INSTANCE, TOKEN, reference)
    assert fake.calls == []


def test_given_isst_outcomes_when_summarised_then_the_comment_patch_keeps_literal_commas(
    monkeypatch,
):
    record = {"number": ISST_NUMBER, "sys_id": SYS_ID, "table": "u_isst_task", "avits": [AVIT]}
    fake = _record(monkeypatch, {"result": {"number": ISST_NUMBER}})
    outcome = {"avit": AVIT, "disposition": "FALSE POSITIVE", "completed": True}
    summary = isst.summarize(INSTANCE, TOKEN, record, [outcome])
    assert fake.calls == [
        (
            "PATCH",
            f"{INSTANCE}/api/now/table/u_isst_task/{SYS_ID}?sysparm_fields=number,sys_id,comments",
            JSON_AUTH,
            json.dumps({"comments": summary["comment"]}).encode(),
        )
    ]


# ── sctask ───────────────────────────────────────────────────────────────────


def test_given_an_sctask_when_fetched_then_the_table_query_is_urlencoded(monkeypatch):
    fake = _record(monkeypatch, {"result": [{"sys_id": {"value": SYS_ID}}]})
    sctask.fetch(INSTANCE, TOKEN, SCTASK_NUMBER)
    assert fake.calls == [
        (
            None,
            f"{INSTANCE}/api/now/table/sc_task?sysparm_query=number%3D{SCTASK_NUMBER}"
            "&sysparm_display_value=all&sysparm_limit=1"
            "&sysparm_fields=sys_id%2Cnumber%2Cstate%2Cshort_description%2Cdescription%2Cactive",
            AUTH,
            None,
        )
    ]


def test_given_an_avit_when_its_outcome_is_read_then_both_queries_are_urlencoded(monkeypatch):
    fake = _record(monkeypatch, {"result": [{"sys_id": {"value": SYS_ID}}]}, {"result": []})
    sctask.avit_outcome(INSTANCE, TOKEN, AVIT)
    assert fake.calls == [
        (
            None,
            f"{INSTANCE}/api/now/table/{AVR}?sysparm_query=number%3D{AVIT}"
            "&sysparm_display_value=all&sysparm_limit=1"
            "&sysparm_fields=sys_id%2Cnumber%2Cstate%2Cwork_notes",
            AUTH,
            None,
        ),
        (
            None,
            f"{INSTANCE}/api/now/attachment?sysparm_query=table_name%3D{AVR}"
            f"%5Etable_sys_id%3D{SYS_ID}%5EORDERBYDESCsys_created_on"
            "&sysparm_fields=sys_id%2Cfile_name%2Csys_created_on&sysparm_limit=200",
            AUTH,
            None,
        ),
    ]


def test_given_an_attachment_sys_id_that_is_a_32_digit_json_integer_when_read_then_it_is_accepted(
    monkeypatch,
):
    number_id = 10**31 + 7
    attachment = {"sys_id": number_id, "file_name": f"{AVIT}-threatlint-fp-review.pdf"}
    _record(monkeypatch, {"result": [{"sys_id": {"value": SYS_ID}}]}, {"result": [attachment]})
    assert sctask.avit_outcome(INSTANCE, TOKEN, AVIT)["report"] == number_id


def test_given_an_attachment_when_downloaded_then_the_request_url_and_headers_are_exact(
    monkeypatch,
):
    seen = []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def open_request(request, timeout):
        seen.append(request)
        return Response(b"%PDF-1.4")

    monkeypatch.setattr(sn, "_OPENER", types.SimpleNamespace(open=open_request))
    sctask._download(INSTANCE, TOKEN, REPORT_ID)
    [request] = seen
    assert (request.get_method(), request.full_url, request.header_items(), request.data) == (
        "GET",
        f"{INSTANCE}/api/now/attachment/{REPORT_ID}/file",
        [("Authorization", f"Bearer {TOKEN}"), ("Accept", "*/*")],
        None,
    )


def test_given_an_sctask_left_open_when_closing_then_the_patch_keeps_literal_commas(monkeypatch):
    task = {
        "sys_id": {"value": SYS_ID},
        "number": {"value": SCTASK_NUMBER},
        "description": {"value": f"Please review {AVIT}"},
    }
    fake = _record(monkeypatch, {"result": [task]}, {"result": []}, {"result": {"state": "2"}})
    sctask.close(INSTANCE, TOKEN, SCTASK_NUMBER, True, out=io.StringIO())
    method, url, headers, data = fake.calls[-1]
    assert (method, url, headers) == (
        "PATCH",
        f"{INSTANCE}/api/now/table/sc_task/{SYS_ID}?sysparm_fields=number,state",
        JSON_AUTH,
    )
    body = json.loads(data)
    assert list(body) == ["comments", "work_notes"]
    assert data == json.dumps(body).encode()


# ── report attachment names ──────────────────────────────────────────────────

STAMPED = f"{AVIT}-threatlint-fp-review-20261104T190000123456Z"
ONE_PAGER = "[ONE PAGER SUMMARY] "
# name: (cmd_resolve accepts, isst number or None, sctask reads it, member of report_family)
NAMES = {
    f"{AVIT}-threatlint-fp-review.pdf": (True, AVIT, True, True),
    f"{AVIT}-threatlint-fp-review.docx": (True, AVIT, True, True),
    f"{STAMPED}.pdf": (True, AVIT, True, True),
    f"{STAMPED}.docx": (True, AVIT, True, True),
    f"{AVIT}-threatlint-fp-review.md": (False, None, False, True),
    f"{AVIT}-threatlint-review-0123456789abcdef0123.pdf": (False, None, False, True),
    f"{AVIT}-threatlint-review-0123456789abcdef0123.md": (False, None, False, True),
    f"{ONE_PAGER}{AVIT}-threatlint-fp-review.pdf": (False, None, False, True),
    f"{ONE_PAGER}{STAMPED}.pdf": (False, None, False, True),
    f"{OTHER_AVIT}-threatlint-fp-review.pdf": (False, OTHER_AVIT, False, False),
    f"{AVIT}-threatlint-fp-review-unsafe.docx": (False, None, False, False),
    f"{AVIT}-threatlint-fp-review.PDF": (False, None, False, False),
    f"{AVIT}-threatlint-fp-review-20261104T19000012345Z.pdf": (False, None, False, False),
    f"{AVIT}-threatlint-fp-review.exe": (False, None, False, False),
    f"{AVIT}-threatlint-review-0123456789abcdef012.pdf": (False, None, False, False),
}
REPORT_MARKDOWN = (
    "# FP Review\n\n#### [FP-001] — Literal query in synthetic handler\n\n"
    f"**Original finding**: {AVIT}; python.synthetic.rule; Semgrep; src/app.py:12\n"
    "**Disposition**: TRUE POSITIVE\n**Severity**: INFO\n**Confidence**: CONFIRMED\n"
    "**Evidence**: `src/app.py:12` passes a bound value.\n"
)


def _resolve_name_accepted(monkeypatch, tmp_path, name: str) -> bool:
    """Drive cmd_resolve to its attachment-name check; an accepted name fails next on the document."""
    report, document = tmp_path / "report.md", tmp_path / "report.bin"
    report.write_text(REPORT_MARKDOWN, encoding="utf-8")
    document.write_bytes(b"not a document")
    record = {"sys_id": SYS_ID, "fields": {}, "context": {}, "references": {}, "in_view": True}
    monkeypatch.setattr(ar, "_session", lambda _args: (INSTANCE, TOKEN))
    monkeypatch.setattr(ar, "_record", lambda *_args: record)
    args = types.SimpleNamespace(
        number=AVIT, report=str(report), document=str(document), attachment_name=name, yes=True
    )
    with pytest.raises(ResolveError) as raised:
        ar.cmd_resolve(args)
    if str(raised.value) == "The AVIT report attachment name is invalid":
        return False
    assert "is not a valid" in str(raised.value)
    return True


def _sctask_reads(monkeypatch, *names: str):
    attachments = [
        {"sys_id": format(index + 1, "032x"), "file_name": name} for index, name in enumerate(names)
    ]
    _record(monkeypatch, {"result": [{"sys_id": {"value": SYS_ID}}]}, {"result": attachments})
    return sctask.avit_outcome(INSTANCE, TOKEN, AVIT)["report_name"]


@pytest.mark.parametrize("name", sorted(NAMES))
def test_given_a_report_attachment_name_when_each_acceptor_reads_it_then_todays_answer_holds(
    monkeypatch, tmp_path, name
):
    resolve_accepts, isst_number, sctask_reads, family_member = NAMES[name]
    assert _resolve_name_accepted(monkeypatch, tmp_path, name) is resolve_accepts
    match = isst._REPORT.fullmatch(name)
    assert (match.group(1) if match else None) == isst_number
    assert (_sctask_reads(monkeypatch, name) == name) is sctask_reads
    assert bool(ar.report_family(AVIT).fullmatch(name)) is family_member


def test_given_several_reports_on_an_avit_when_read_then_the_latest_stamp_wins_over_unstamped(
    monkeypatch,
):
    names = (
        f"{AVIT}-threatlint-fp-review.pdf",
        f"{AVIT}-threatlint-fp-review-20261105T000000000001Z.docx",
        f"{AVIT}-threatlint-fp-review-20261104T235959999999Z.pdf",
    )
    assert _sctask_reads(monkeypatch, *names) == names[1]
    assert _sctask_reads(monkeypatch, names[0]) == names[0]


@pytest.mark.parametrize(
    "moment",
    [
        datetime(2026, 11, 4, 19, 0, 0, 123456, tzinfo=timezone.utc),
        datetime(2026, 1, 2, 3, 4, 5, 0, tzinfo=timezone.utc),
    ],
)
def test_given_the_headless_review_stamp_format_when_a_name_is_produced_then_every_acceptor_takes_it(
    monkeypatch, tmp_path, moment
):
    # avit_headless names each review f"{avit}-threatlint-fp-review-{now:%Y%m%dT%H%M%S%fZ}.pdf".
    name = f"{AVIT}-threatlint-fp-review-{moment:%Y%m%dT%H%M%S%fZ}.pdf"
    assert _resolve_name_accepted(monkeypatch, tmp_path, name)
    assert isst._REPORT.fullmatch(name).group(1) == AVIT
    assert _sctask_reads(monkeypatch, name) == name
    assert ar.report_family(AVIT).fullmatch(name)


# ── start-up ─────────────────────────────────────────────────────────────────

WRITE_BACK_MODULES = (
    "threatlint.servicenow_table",
    "threatlint.servicenow_report_names",
    "threatlint.avit_resolve",
    "threatlint.isst",
    "threatlint.sctask",
)


# Top-level help builds the integration registry, and integrations/common.py imports avit_resolve's
# work-note constants, so avit_resolve loads there; whatever it needs only on use must not.
@pytest.mark.parametrize(
    ("argv", "loaded"),
    [(("--import-only",), []), (("--help",), ["threatlint.avit_resolve"])],
)
def test_given_a_fresh_process_when_the_cli_starts_then_only_the_known_write_back_module_loads(
    tmp_path, argv, loaded
):
    assert sorted(set(WRITE_BACK_MODULES) & _modules_after(tmp_path, *argv)) == loaded
