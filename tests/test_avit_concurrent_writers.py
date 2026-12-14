"""Feature: two Threatlint processes never write the same AVIT, Semgrep finding or Semgrep rule at once.

A Workbench plus a terminal `threatlint avit resolve`, or two Workbenches, are separate processes. Each AVIT,
Semgrep finding and Semgrep rule write holds that record's advisory lock (threatlint.kernel.record_lock); under it,
a close re-reads the AVIT and is skipped with a SKIPPED line and exit 0 when another writer already closed or
changed it. A second process here is a real child process holding the lock. ServiceNow and Semgrep are fakes, and
every name is a synthetic contoso/example fixture.
"""

from __future__ import annotations

import io
import json
import re
import threading
from argparse import Namespace
from pathlib import Path

import pytest

from test_avit_resolve import AVIT, INSTANCE, REPORT, ROW, FakeServiceNow, _args
from test_record_lock import held_elsewhere, release
from threatlint import avit_headless, avit_resolve as ar, servicenow as sn
from threatlint.avit_review_state import ReviewPlan, ReviewState

TRUE_POSITIVE = REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE")
CLOSED_BY_THREATLINT = {
    "state": {"display_value": "Closed", "value": "3"},
    "close_notes": {"display_value": ar.CLOSING_COMMENT},
    "sys_updated_on": {"display_value": "2026-12-12 10:05:00"},
}


class ChangingServiceNow(FakeServiceNow):
    """ServiceNow whose AVIT reads return `rows` in turn (the last one repeats); `row` can also be replaced."""

    def __init__(self, *rows):
        super().__init__()
        self.rows = list(rows) or [ROW]
        self.reads = 0

    @property
    def row(self):
        return self.rows[min(self.reads, len(self.rows) - 1)]

    def change(self, **fields):
        """Another writer updates the AVIT: every later read sees the new fields."""
        self.rows = [{**self.row, **fields}]
        self.reads = 0

    def __call__(self, url, *, data=None, headers, method=None):
        if "sysparm_query=number%3D" in url and method is None and data is None:
            self.calls.append(("GET", url.split("?")[0], None))
            row = self.row
            self.reads += 1
            return {"result": [row]}
        return super().__call__(url, data=data, headers=headers, method=method)

    def writes(self):
        return [
            (method, url.rsplit("/api/now/", 1)[-1])
            for method, url, _data in self.calls
            if method in ("POST", "PATCH", "DELETE") and "/api/now/" in url
        ]


@pytest.fixture
def servicenow(monkeypatch):
    def install(*rows):
        fake = ChangingServiceNow(*rows)
        monkeypatch.setattr(sn, "_request_json", fake)
        monkeypatch.setattr(sn, "resolve_credentials", lambda _profile: ("id", "secret"))
        monkeypatch.setattr(
            ar, "semgrep_token", lambda _p: pytest.fail("a skipped close never reaches Semgrep")
        )
        return fake

    return install


def _resolve(tmp_path, report=REPORT):
    args = _args(tmp_path, report)
    args.avit_command = "resolve"
    return args, ar.run(ar.cmd_resolve, args)


# ── Two processes ────────────────────────────────────────────────────────────────────────────────────────────────


def test_given_another_process_is_updating_the_avit_when_resolve_cannot_wait_then_it_exits_one_and_writes_nothing(
    servicenow, monkeypatch, tmp_path, capsys
):
    fake = servicenow()
    monkeypatch.setenv("THREATLINT_LOCK_TIMEOUT", "0.2")
    with held_elsewhere("avit", AVIT) as other:
        args, code = _resolve(tmp_path)
    assert code == 1
    captured = capsys.readouterr()
    assert re.fullmatch(
        rf"ERROR: Another Threatlint process \(pid {other.pid}, since \d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d UTC\) "
        rf"is updating {AVIT}; this step waited 0\.2 s and sent no write\. Retry once that process finishes "
        r"\(THREATLINT_LOCK_TIMEOUT sets how long to wait\)\.\n",
        captured.err,
    )
    assert fake.writes() == [], "no report, attachment deletion or state change was sent"
    assert "SKIPPED" not in captured.out


def test_given_another_process_closes_the_avit_while_resolve_waits_then_resolve_skips_with_a_line_and_exits_zero(
    servicenow, monkeypatch, tmp_path, capsys
):
    fake = servicenow()
    monkeypatch.setenv("THREATLINT_LOCK_TIMEOUT", "20")
    with held_elsewhere("avit", AVIT) as other:

        def other_writer_closes_then_lets_go():
            fake.change(**CLOSED_BY_THREATLINT)
            release(other)

        timer = threading.Timer(0.5, other_writer_closes_then_lets_go)
        timer.start()
        try:
            args, code = _resolve(tmp_path)
        finally:
            timer.cancel()
    assert code == 0 and args.write_skipped == "closed"
    captured = capsys.readouterr()
    assert captured.err == ""
    assert (
        f"  SKIPPED: {AVIT} is already closed in ServiceNow (state Closed, updated 2026-12-12 10:05:00). "
        "This run attached no report, did not close it again and left Semgrep unchanged. If its Semgrep "
        f"finding still needs triage, run `threatlint avit semgrep {AVIT}`.\n"
    ) in captured.out
    assert fake.writes() == []
    # The Workbench reads these phrases as a close, a note or an attachment; a skip must not look like any.
    for phrase in (
        "Closed as false positive",
        "AVIT left open",
        "ServiceNow kept state",
        "✓ Attached",
    ):
        assert phrase not in captured.out


def test_given_another_process_is_updating_a_semgrep_finding_when_triage_cannot_wait_then_nothing_is_sent(
    monkeypatch, tmp_path
):
    from threatlint import avit_semgrep_triage as triage

    def query(*_args, **_kwargs):
        pytest.fail("no Semgrep read or write while another process holds it")

    monkeypatch.setenv("THREATLINT_LOCK_TIMEOUT", "0")
    key = triage.finding_lock_key("example_org", "sast", 55)
    with held_elsewhere("semgrep-finding", key):
        with pytest.raises(ar.ResolveError) as failure:
            triage.ignore(
                "synthetic",
                "example_org",
                "sast",
                [55],
                "reviewed FP",
                repository="contoso/Platform/web",
                ref="main",
                rule="synthetic.rule",
                query=query,
            )
    assert (
        "is updating Semgrep finding #55 (example_org); this step waited 0 s and sent no write"
        in str(failure.value)
    )
    assert not (tmp_path / "triage").exists(), (
        "no triage audit is opened for a write that never started"
    )


def test_given_another_process_is_tuning_the_rule_when_tuning_cannot_wait_then_it_stops_before_any_semgrep_call(
    monkeypatch,
):
    from threatlint import semgrep_platform as sp

    monkeypatch.setenv("THREATLINT_LOCK_TIMEOUT", "0")
    monkeypatch.setattr(
        sp,
        "_start_tuning",
        lambda *_a, **_k: pytest.fail("tuning must not start without the rule lock"),
    )
    dep = {"id": 12345, "slug": "example_org"}
    with held_elsewhere("semgrep-rule", "example_org/sast/synthetic.rule"):
        with pytest.raises(sp.SemgrepError) as failure:
            sp.tune_rule(
                REPORT, "sast", "synthetic.rule", "file.py", 2, "token", dep, io.StringIO()
            )
    assert "is updating Semgrep rule synthetic.rule; this step waited 0 s and sent no write" in str(
        failure.value
    )
    assert not failure.value.tuning_write_uncertain


# ── Freshness: the AVIT as it stands under the lock decides ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("first", "fresh", "hint"),
    [
        ({}, CLOSED_BY_THREATLINT, True),
        (
            {"state": {"display_value": "Closed", "value": "3"}},
            {"state": {"display_value": "Closed", "value": "3"}, "close_notes": "Risk accepted"},
            False,
        ),
    ],
    ids=[
        "closed by another Threatlint run while this one prepared",
        "closed by a person before this run",
    ],
)
def test_given_a_closed_avit_when_a_false_positive_is_resolved_then_it_is_skipped_not_closed_again(
    servicenow, tmp_path, capsys, first, fresh, hint
):
    fake = servicenow({**ROW, **first}, {**ROW, **fresh})
    args, code = _resolve(tmp_path)
    assert (code, args.write_skipped) == (0, "closed")
    out = capsys.readouterr().out
    assert f"  SKIPPED: {AVIT} is already closed in ServiceNow (state Closed" in out
    assert ("threatlint avit semgrep" in out) is hint
    assert fake.writes() == []


@pytest.mark.parametrize(
    ("fresh", "listed"),
    [
        ({"state": {"display_value": "In Progress", "value": "2"}}, "state 1 → In Progress"),
        (
            {"sys_updated_on": {"display_value": "2026-12-12 10:07:00"}},
            "sys_updated_on blank → 2026-12-12 10:07:00",
        ),
        ({"substate": {"display_value": "Deferred"}}, "substate blank → Deferred"),
    ],
    ids=["state", "updated", "substate"],
)
def test_given_another_writer_changed_the_avit_after_it_was_read_when_closing_then_the_close_is_skipped(
    servicenow, tmp_path, capsys, fresh, listed
):
    fake = servicenow(ROW, {**ROW, **fresh})
    args, code = _resolve(tmp_path)
    assert (code, args.write_skipped) == (0, "changed")
    out = capsys.readouterr().out
    assert (
        f"  SKIPPED: {AVIT} changed in ServiceNow after this run read it ({listed}); another writer updated it. "
        "This run attached no report and did not close it. Review the current record, then run resolve again.\n"
    ) in out
    assert fake.writes() == []


def test_given_an_unchanged_open_avit_when_a_false_positive_is_resolved_then_it_closes_under_the_lock(
    servicenow, monkeypatch, tmp_path, capsys
):
    fake = servicenow()
    args = _args(tmp_path, REPORT)
    args.skip_semgrep = True
    assert ar.cmd_resolve(args) == 0
    assert not hasattr(args, "write_skipped")
    assert ("PATCH", f"table/{sn.AVIT_TABLE}/{'a' * 32}") in fake.writes()
    assert "✓ Closed as false positive" in capsys.readouterr().out


def test_given_another_writer_changed_the_avit_when_a_true_positive_is_noted_then_the_note_still_goes_in(
    servicenow, tmp_path, capsys
):
    """Only a close is gated on freshness; a true-positive note leaves the state alone and only takes the lock."""
    fake = servicenow(ROW, {**ROW, "sys_updated_on": {"display_value": "2026-12-12 10:07:00"}})
    args, code = _resolve(tmp_path, TRUE_POSITIVE)
    assert code == 0 and not hasattr(args, "write_skipped")
    patch = next(json.loads(data) for method, _url, data in fake.calls if method == "PATCH")
    assert patch == {"work_notes": ar.TRUE_POSITIVE_COMMENT}
    assert "✓ Work note added; AVIT left open" in capsys.readouterr().out


def test_given_an_already_closed_avit_when_close_removed_runs_then_it_is_skipped(
    servicenow, monkeypatch, tmp_path, capsys
):
    fake = servicenow({**ROW, "state": {"display_value": "Closed", "value": "3"}})
    monkeypatch.setattr(ar, "repository_removed", lambda _target: True)
    monkeypatch.setattr(ar, "renamed_ado_repository", lambda _target, _args: False)
    args = Namespace(number=AVIT, yes=True, snow_instance=INSTANCE, aws_profile=None)
    assert ar.run(ar.cmd_close_removed, args) == 0
    assert args.write_skipped == "closed"
    assert (
        f"  SKIPPED: {AVIT} is already closed in ServiceNow (state Closed)."
        in capsys.readouterr().out
    )
    assert fake.writes() == []


# ── Headless: a skipped close is reported for what it is ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("skipped", "resolved"), [("closed", True), ("changed", False), (None, True)]
)
def test_given_a_skipped_close_when_the_headless_runner_writes_back_then_only_a_changed_record_is_not_completed(
    monkeypatch, skipped, resolved
):
    def cmd_resolve(args):
        if skipped:
            args.write_skipped = skipped
        return 0

    monkeypatch.setattr(ar, "cmd_resolve", cmd_resolve)
    plan = ReviewPlan(
        avit=AVIT,
        item={"fields": {"number": AVIT}, "context": {}},
        kind="sast",
        work="/synthetic/work",
        repo=Path("/synthetic/work/repo"),
        target={"scm": "github"},
        source="AVIT evidence",
        rule_base="",
        prompt="prompt",
        prepare_fix=False,
        file_path="src/app.js",
        evidence_target={},
    )
    write_back = avit_headless._write_back(
        plan,
        ReviewState(),
        Namespace(snow_instance=INSTANCE, aws_profile=None),
        Path("/synthetic/work/review.md"),
        Path("/synthetic/work/review.pdf"),
    )
    assert write_back.resolved is resolved
