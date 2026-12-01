"""Feature: the state one headless AVIT review carries from stage to stage.

avit_review_state is pure: it holds the review's typed state and builds its outcome without importing any other
Threatlint module, so these specs need no fakes.
"""

from __future__ import annotations

import ast
import dataclasses
from pathlib import Path

import pytest

from threatlint.avit_review_state import ReviewPlan, ReviewState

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


def test_given_a_review_state_holding_a_draft_when_repr_is_called_then_the_draft_text_is_not_shown():
    state = ReviewState(output="report text with a synthetic-value-123")

    assert "synthetic-value-123" not in repr(state)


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
