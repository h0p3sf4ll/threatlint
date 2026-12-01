"""Feature: the state one headless AVIT review carries from stage to stage.

avit_review_state is pure: it holds the review's typed state and builds its outcome without importing any other
Threatlint module, so these specs need no fakes.
"""

from __future__ import annotations

import ast
import dataclasses
from pathlib import Path

import pytest

from threatlint.avit_review_state import (
    PUBLIC_OUTCOME_KEYS,
    ReviewPlan,
    ReviewState,
    WriteBack,
    public_outcome,
    review_outcome,
    scanner_status,
)

MODULE = Path(__file__).resolve().parents[1] / "src" / "threatlint" / "avit_review_state.py"


def _plan(**overrides) -> ReviewPlan:
    values = {
        "avit": "AVIT0000001",
        "item": {"fields": {"number": "AVIT0000001"}, "context": {"file_path": "src/app.js"}},
        "kind": "sast",
        "work": "/synthetic/work",
        "repo": Path("/synthetic/work/repo"),
        "target": {"scm": "github"},
        "source": "AVIT evidence with ticket-secret-123",
        "rule_base": "rules: []",
        "prompt": "the review prompt with ticket-secret-123",
        "prepare_fix": True,
        "file_path": "src/app.js",
        "evidence_target": {"scm": "github", "file_path": "src/app.js", "line": "2"},
    }
    return ReviewPlan(**{**values, **overrides})


def test_given_a_constructed_plan_when_a_field_is_assigned_then_it_is_refused():
    plan = _plan()

    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.prepare_fix = False


def test_given_a_plan_carrying_ticket_text_when_repr_is_called_then_the_ticket_text_is_not_shown():
    shown = repr(_plan())

    assert "ticket-secret-123" not in shown
    assert "AVIT0000001" in shown and "sast" in shown


def test_given_two_new_review_states_when_compared_then_each_has_its_own_follow_up_budget():
    first, second = ReviewState(), ReviewState()

    first.followups["evidence"] += 1

    assert first.followups == {"evidence": 1, "patch": 0}
    assert second.followups == {"evidence": 0, "patch": 0}


def test_given_a_new_review_state_when_read_then_it_starts_with_no_draft_verdict_or_tuning_reason():
    state = ReviewState()

    assert (state.output, state.redacted, state.verdict, state.readiness) == ("", 0, {}, None)
    assert (state.overturned, state.tuning_reason) == (False, "")


def test_given_a_review_state_holding_a_draft_and_a_readiness_prompt_when_repr_is_called_then_neither_is_shown():
    # The readiness prompt quotes the draft and cited checkout source back to the model.
    state = ReviewState(
        output="report text with a synthetic-value-123",
        readiness={"status": "refine", "prompt": "Cite src/app.js: synthetic-value-456"},
    )

    shown = repr(state)

    assert "synthetic-value-123" not in shown
    assert "synthetic-value-456" not in shown


def test_given_a_review_state_when_an_unknown_field_is_assigned_then_it_is_refused():
    state = ReviewState()

    try:
        state.outptu = "typo"
    except AttributeError:
        return
    raise AssertionError("a misspelt field must not create a second copy of the review text")


def test_given_the_state_module_when_its_imports_are_read_then_it_imports_no_threatlint_module():
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    imported = [
        node.module or ""
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and (node.level or "threatlint" in (node.module or ""))
    ] + [
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
        if alias.name.startswith("threatlint")
    ]
    assert imported == []


# The outcome of one review


def _write_back(**overrides) -> WriteBack:
    values = {
        "resolved": True,
        "triage_reason": "",
        "scanner_error": "",
        "attachment_name": "AVIT0000001-review.pdf",
    }
    return WriteBack(**{**values, **overrides})


def _state(disposition: str, **overrides) -> ReviewState:
    state = ReviewState(verdict={"disposition": disposition, "id": "FP-001"})
    for name, value in overrides.items():
        setattr(state, name, value)
    return state


def _outcome(disposition="FALSE POSITIVE", *, completed=True, pull_request=None, wb=None, **state):
    return review_outcome(
        _plan(),
        _state(disposition, **state),
        wb or _write_back(),
        completed,
        pull_request,
        report_bytes=b"%PDF-report",
        summary_bytes=b"%PDF-summary",
    )


def test_given_a_scanner_error_when_the_status_is_built_then_it_is_a_semgrep_follow_up_whatever_else_is_set():
    wb = _write_back(scanner_error="Semgrep follow-up", triage_reason="peer findings")

    assert scanner_status(True, "rule reason", wb) == {
        "status": "semgrep_followup",
        "reason": "Semgrep follow-up",
    }


def test_given_a_completed_review_with_a_tuning_reason_when_the_status_is_built_then_the_rule_was_not_tuned():
    assert scanner_status(True, "rule reason", _write_back()) == {
        "status": "rule_not_tuned",
        "reason": "rule reason",
    }


def test_given_an_incomplete_review_with_a_triage_reason_when_the_status_is_built_then_triage_was_blocked():
    wb = _write_back(triage_reason="peer findings")

    assert scanner_status(False, "rule reason", wb) == {
        "status": "triage_blocked",
        "reason": "peer findings",
    }


def test_given_a_fix_pr_error_that_cleared_completed_when_the_status_is_built_then_rule_not_tuned_is_dropped():
    assert scanner_status(False, "rule reason", _write_back()) == {}


def test_given_a_completed_false_positive_when_the_outcome_is_built_then_its_keys_are_in_today_s_order():
    outcome = _outcome()

    assert list(outcome) == [
        "avit",
        "disposition",
        "completed",
        "kind",
        "closed",
        "unverified",
        "decision_basis",
        "attachment_name",
        "report_bytes",
        "summary_bytes",
    ]
    assert outcome["closed"] is True and outcome["decision_basis"] == ""
    assert (outcome["avit"], outcome["kind"]) == ("AVIT0000001", "sast")
    assert outcome["attachment_name"] == "AVIT0000001-review.pdf"
    assert (outcome["report_bytes"], outcome["summary_bytes"]) == (b"%PDF-report", b"%PDF-summary")


def test_given_an_incomplete_false_positive_with_a_scanner_error_when_the_outcome_is_built_then_it_is_closed():
    outcome = _outcome(completed=False, wb=_write_back(scanner_error="Semgrep follow-up"))

    assert outcome["closed"] is True and outcome["status"] == "semgrep_followup"


def test_given_an_incomplete_false_positive_without_a_scanner_error_when_the_outcome_is_built_then_it_is_not_closed():
    assert "closed" not in _outcome(completed=False)


def test_given_a_resolved_write_back_whose_fix_pr_cleared_completion_when_the_outcome_is_built_then_it_is_incomplete():
    outcome = _outcome("TRUE POSITIVE", completed=False, wb=_write_back(resolved=True))

    assert outcome["completed"] is False


def test_given_a_true_positive_when_the_outcome_is_built_then_it_is_never_closed_and_optional_keys_need_values():
    plain = _outcome("TRUE POSITIVE", pull_request={})
    with_pr = _outcome(
        "TRUE POSITIVE",
        pull_request={"status": "created"},
        wb=_write_back(triage_reason="peer findings"),
    )

    assert not {"closed", "pull_request", "triage_reason", "status"} & set(plain)
    assert with_pr["pull_request"] == {"status": "created"}
    assert with_pr["triage_reason"] == "peer findings" and with_pr["status"] == "triage_blocked"
    assert "closed" not in with_pr


def test_given_an_unverified_verdict_or_readiness_when_the_outcome_is_built_then_it_is_unverified():
    verdict = {
        "disposition": "TRUE POSITIVE",
        "unverified": "yes",
        "decision_basis": "CONSERVATIVE",
    }

    assert _outcome("TRUE POSITIVE", verdict=verdict)["unverified"] is True
    assert _outcome("TRUE POSITIVE", verdict=verdict)["decision_basis"] == "CONSERVATIVE"
    assert _outcome("TRUE POSITIVE", readiness={"unverified": True})["unverified"] is True
    assert _outcome("TRUE POSITIVE", readiness={"status": "ready"})["unverified"] is False
    assert _outcome("TRUE POSITIVE")["unverified"] is False


def test_given_an_outcome_with_report_bytes_and_secrets_when_published_then_only_allowlisted_keys_remain_in_order():
    outcome = {
        "pull_request": {"status": "created"},
        "token": "synthetic-oauth-token",
        "excerpt": "password = 'synthetic'",
        "report_bytes": b"%PDF-report",
        "summary_bytes": b"%PDF-summary",
        "attachment_name": "AVIT0000001-review.pdf",
        "completed": True,
        "avit": "AVIT0000001",
        "disposition": "TRUE POSITIVE",
    }

    published = public_outcome(outcome)

    assert list(published) == ["avit", "disposition", "completed", "pull_request"]
    assert PUBLIC_OUTCOME_KEYS == (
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
    )
