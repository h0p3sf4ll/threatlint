"""Feature: ServiceNow record and attachment requests are built from validated identifiers only.

servicenow_table owns the identity check (is_sys_id) and the three builders that put an identifier into a
URL path or an encoded query: record_url, attachment_url and attachments_query. Each builder refuses an
identifier that is not a 32-hex sys_id, or a table that is not a plain table name, before it returns a
URL, so the class of defect Phase 1 fixed in sctask.avit_outcome cannot return at a new call site.
"""

from __future__ import annotations

import pytest

from threatlint import servicenow_table as st

INSTANCE = "https://example.service-now.com"
SYS_ID = "a" * 32
REPORT_ID = "c" * 32
MALFORMED_IDS = [
    "A" * 32,
    "a" * 31,
    "a" * 33,
    "a" * 32 + "\n",
    "a" * 31 + "^",
    "x^ORtable_name=sys_user",
    "../table/sys_user/" + "d" * 14,
    "",
    None,
    10**30,
]


def test_given_a_lower_case_32_hex_value_when_checked_then_it_is_a_sys_id():
    assert st.is_sys_id("a" * 32)
    assert st.is_sys_id("0123456789abcdef" * 2)


@pytest.mark.parametrize("value", MALFORMED_IDS)
def test_given_a_malformed_value_when_checked_then_it_is_not_a_sys_id(value):
    assert not st.is_sys_id(value)


def test_given_a_32_digit_json_integer_when_checked_then_it_passes_as_the_str_check_did():
    assert st.is_sys_id(10**31)
    assert st.is_sys_id(10**32 - 1)


@pytest.mark.parametrize(
    ("table", "params", "suffix"),
    [
        ("sc_task", {"sysparm_fields": "number,state"}, "?sysparm_fields=number,state"),
        (
            "u_isst_task",
            {"sysparm_fields": "number,sys_id,comments"},
            "?sysparm_fields=number,sys_id,comments",
        ),
        ("x_inpe_scan", {"sysparm_display_value": "all"}, "?sysparm_display_value=all"),
    ],
)
def test_given_a_table_and_sys_id_when_a_record_url_is_built_then_field_commas_stay_literal(
    table, params, suffix
):
    url = st.record_url(INSTANCE, table, SYS_ID, params)
    assert url == f"{INSTANCE}/api/now/table/{table}/{SYS_ID}{suffix}"


def test_given_two_parameters_when_a_record_url_is_built_then_they_keep_their_order():
    params = {"sysparm_fields": "number,state", "sysparm_display_value": "all"}
    assert st.record_url(INSTANCE, "sc_task", SYS_ID, params).endswith(
        "?sysparm_fields=number,state&sysparm_display_value=all"
    )


def test_given_an_attachment_id_when_its_url_is_built_then_the_file_form_appends_file():
    assert st.attachment_url(INSTANCE, REPORT_ID) == f"{INSTANCE}/api/now/attachment/{REPORT_ID}"
    assert (
        st.attachment_url(INSTANCE, REPORT_ID, file=True)
        == f"{INSTANCE}/api/now/attachment/{REPORT_ID}/file"
    )


def test_given_a_32_digit_integer_attachment_id_when_its_url_is_built_then_the_digits_are_used():
    assert st.attachment_url(INSTANCE, 10**31, file=True) == (
        f"{INSTANCE}/api/now/attachment/1{'0' * 31}/file"
    )


def test_given_a_record_when_its_attachments_query_is_built_then_conditions_follow_each_after_a_caret():
    assert st.attachments_query("sc_task", SYS_ID) == f"table_name=sc_task^table_sys_id={SYS_ID}"
    assert st.attachments_query(
        "sn_vul_app_vulnerable_item",
        SYS_ID,
        "file_nameLIKEAVIT0000001-threatlint-",
        "ORDERBYsys_id",
    ) == (
        f"table_name=sn_vul_app_vulnerable_item^table_sys_id={SYS_ID}"
        "^file_nameLIKEAVIT0000001-threatlint-^ORDERBYsys_id"
    )


@pytest.mark.parametrize("sys_id", MALFORMED_IDS)
def test_given_a_malformed_sys_id_when_any_builder_runs_then_no_url_is_returned(sys_id):
    for build in (
        lambda: st.record_url(INSTANCE, "sc_task", sys_id, {"sysparm_fields": "number"}),
        lambda: st.attachment_url(INSTANCE, sys_id),
        lambda: st.attachment_url(INSTANCE, sys_id, file=True),
        lambda: st.attachments_query("sc_task", sys_id),
    ):
        with pytest.raises(ValueError, match="^unexpected ServiceNow identifier$"):
            build()


@pytest.mark.parametrize(
    "table", ["Bad-Name", "sc_task^ORactive=true", "sc_task/../sys_user", "a", "1table", "", None]
)
def test_given_a_malformed_table_when_a_table_builder_runs_then_no_url_is_returned(table):
    with pytest.raises(ValueError, match="^unexpected ServiceNow identifier$"):
        st.record_url(INSTANCE, table, SYS_ID, {"sysparm_fields": "number"})
    with pytest.raises(ValueError, match="^unexpected ServiceNow identifier$"):
        st.attachments_query(table, SYS_ID)


def test_given_a_condition_with_query_syntax_when_the_query_is_built_then_it_is_not_sanitised():
    # ServiceNow encoded queries cannot be escaped: each caller keeps its own allowlist guard.
    assert st.attachments_query("sc_task", SYS_ID, "file_nameLIKEx^ORactive=true").endswith(
        "^file_nameLIKEx^ORactive=true"
    )


def test_given_the_table_name_rule_when_read_then_it_matches_the_tables_threatlint_writes():
    for table in ("sn_vul_app_vulnerable_item", "sc_task", "x_inpe_information_scan_assessments"):
        assert st.TABLE_NAME.fullmatch(table)


# ── callers: the guard fires before any request ──────────────────────────────


class _NoRequests:
    def __init__(self):
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((kwargs.get("method"), url))
        return {"result": []}


@pytest.fixture
def no_requests(monkeypatch):
    from threatlint import servicenow as sn

    fake = _NoRequests()
    monkeypatch.setattr(sn, "_request_json", fake)
    return fake


FILES = [("AVIT0000001-threatlint-fp-review.pdf", b"%PDF-1.4", "application/pdf")]


@pytest.mark.parametrize(
    ("sys_id", "table"),
    [("a" * 31 + "^", "sc_task"), ("../" + "a" * 29, "sc_task"), (SYS_ID, "sc_task^ORactive=true")],
)
def test_given_a_malformed_record_when_replacing_reports_then_nothing_is_listed_deleted_or_uploaded(
    no_requests, sys_id, table
):
    from threatlint import avit_resolve as ar

    with pytest.raises(ValueError, match="^unexpected ServiceNow identifier$"):
        ar.replace_reports(INSTANCE, "token", sys_id, "AVIT0000001", FILES, table=table)
    assert no_requests.calls == []


@pytest.mark.parametrize("sys_id", ["a" * 31 + "^", "a" * 32 + "\n", ""])
def test_given_a_malformed_sys_id_when_updating_an_avit_then_no_patch_is_sent(no_requests, sys_id):
    from threatlint import avit_resolve as ar

    with pytest.raises(ValueError, match="^unexpected ServiceNow identifier$"):
        ar.update(INSTANCE, "token", sys_id, {"work_notes": "note"})
    assert no_requests.calls == []


# A declared refusal since 6965739: no command line reaches _download with an id sctask has not checked,
# and the builder's refusal is the safer behaviour, so it stays.
@pytest.mark.parametrize("attachment_id", ["a" * 31 + "^", "../" + "a" * 29, "A" * 32, "", None])
def test_given_a_malformed_attachment_id_when_sctask_downloads_then_nothing_is_opened(
    monkeypatch, attachment_id
):
    from types import SimpleNamespace

    from threatlint import sctask
    from threatlint import servicenow as sn

    opened = []
    monkeypatch.setattr(sn, "_OPENER", SimpleNamespace(open=lambda *a, **k: opened.append(a)))
    with pytest.raises(ValueError, match="^unexpected ServiceNow identifier$"):
        sctask._download(INSTANCE, "token", attachment_id)
    assert opened == []


@pytest.mark.parametrize(
    ("sys_id", "table"),
    [("a" * 31 + "^", "u_isst_task"), (SYS_ID, "u_isst_task/../sys_user"), ("", "u_isst_task")],
)
@pytest.mark.parametrize("disposition", ["TRUE POSITIVE", "FALSE POSITIVE"])
def test_given_a_malformed_isst_record_when_summarising_then_no_request_is_made(
    no_requests, sys_id, table, disposition
):
    from threatlint import isst

    avit = "AVIT0000001"
    record = {"number": "ISST1234567", "sys_id": sys_id, "table": table, "avits": [avit]}
    outcome = {
        "avit": avit,
        "disposition": disposition,
        "completed": True,
        "attachment_name": f"{avit}-threatlint-fp-review.pdf",
        "report_bytes": b"%PDF-1.4 synthetic",
    }
    with pytest.raises(ValueError, match="^unexpected ServiceNow identifier$"):
        isst.summarize(INSTANCE, "token", record, [outcome])
    assert no_requests.calls == []
