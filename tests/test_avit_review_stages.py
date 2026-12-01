"""Feature: the stages of one headless AVIT review call the model and build the write-back request.

The stages live in avit_headless.py so the late-bound seams tests patch there (_run_review_model, _checkout,
_rule_base, _guard_fp_rule, _prove_tuned_rule) keep working.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

import pytest

from threatlint import avit_headless
from threatlint.avit_review_state import ReviewPlan, ReviewState

AVIT = "AVIT0000001"
NOW = datetime(2026, 12, 1, 10, 20, 30, 123456, tzinfo=timezone.utc)


def _plan(target) -> ReviewPlan:
    return ReviewPlan(
        avit=AVIT,
        item={"fields": {"number": AVIT}, "context": {}},
        kind="sast",
        work="/synthetic/work",
        repo=Path("/synthetic/work/repo"),
        target=target,
        source="AVIT evidence",
        rule_base="",
        prompt="prompt",
        prepare_fix=False,
        file_path="src/app.js",
        evidence_target={},
    )


def _request(*, target=None, tuning_reason="", **args):
    namespace = argparse.Namespace(
        **{"snow_instance": "https://test.service-now.com", "aws_profile": "audit", **args}
    )
    return avit_headless._resolve_request(
        _plan({"scm": "github"} if target is None else target),
        namespace,
        Path("/synthetic/work/AVIT0000001-review.md"),
        Path("/synthetic/work/AVIT0000001-review.pdf"),
        tuning_reason,
        now=NOW,
    )


def test_given_a_moment_when_the_write_back_request_is_built_then_the_attachment_is_stamped_with_it():
    assert _request().attachment_name == f"{AVIT}-threatlint-fp-review-20261201T102030123456Z.pdf"


@pytest.mark.parametrize("tuning_reason", ["", "The Semgrep CLI is unavailable"])
def test_given_any_review_when_the_write_back_request_is_built_then_it_demands_a_complete_confirmed_write(
    tuning_reason,
):
    request = _request(tuning_reason=tuning_reason)

    assert (request.yes, request.require_complete_semgrep, request.skip_semgrep) == (
        True,
        True,
        False,
    )
    assert request.skip_rule_tuning is bool(tuning_reason)
    assert request.tuning_reason == tuning_reason
    assert request.number == AVIT
    assert request.report == str(Path("/synthetic/work/AVIT0000001-review.md"))
    assert request.document == str(Path("/synthetic/work/AVIT0000001-review.pdf"))


def test_given_no_checkout_target_when_the_write_back_request_is_built_then_no_checkout_is_named():
    assert _request(target={}).checkout is None
    assert _request().checkout == str(Path("/synthetic/work/repo"))


def test_given_args_without_semgrep_options_when_the_write_back_request_is_built_then_they_are_none():
    request = _request()

    assert (request.semgrep_deployment, request.semgrep_rule_hash_id) == (None, None)
    assert (request.snow_instance, request.aws_profile) == ("https://test.service-now.com", "audit")
    named = _request(semgrep_deployment="acme", semgrep_rule_hash_id="abc123")
    assert (named.semgrep_deployment, named.semgrep_rule_hash_id) == ("acme", "abc123")


def test_given_the_write_back_request_when_listed_then_it_has_exactly_today_s_fields():
    assert list(vars(_request())) == [
        "number",
        "report",
        "document",
        "checkout",
        "attachment_name",
        "snow_instance",
        "aws_profile",
        "semgrep_deployment",
        "semgrep_rule_hash_id",
        "skip_semgrep",
        "skip_rule_tuning",
        "tuning_reason",
        "require_complete_semgrep",
        "yes",
    ]


def _call(**overrides) -> avit_headless.ModelCall:
    values = {
        "provider": "claude",
        "system_prompt": "reviewer instructions",
        "model": "fixture-model",
        "args": argparse.Namespace(api_key="sk-synthetic-args-key"),
        "base_url": "https://api.example.test/v1",
        "api_key": "sk-synthetic",
    }
    return avit_headless.ModelCall(**{**values, **overrides})


def test_given_a_model_call_holding_keys_when_repr_is_called_then_neither_key_nor_instructions_appear():
    shown = repr(_call())

    assert "sk-synthetic" not in shown and "reviewer instructions" not in shown
    assert "claude" in shown and "fixture-model" in shown


def test_given_a_model_call_when_a_field_is_assigned_then_it_is_refused():
    call = _call()

    try:
        call.api_key = "other"
    except AttributeError:
        return
    raise AssertionError("a ModelCall must be immutable")


def test_given_a_patched_review_model_when_asked_then_it_gets_today_s_positional_arguments(
    monkeypatch, tmp_path
):
    call = _call()
    seen = []
    monkeypatch.setattr(
        avit_headless,
        "_run_review_model",
        lambda *values, **options: seen.append((values, options)) or "# Review",
    )

    assert avit_headless._ask(call, "the prompt", tmp_path) == "# Review"

    assert seen == [
        (
            (
                "claude",
                "reviewer instructions",
                "the prompt",
                tmp_path,
                "fixture-model",
                call.args,
                "https://api.example.test/v1",
                "sk-synthetic",
            ),
            {},
        )
    ]


def test_given_a_model_call_built_before_a_patch_when_asked_then_the_patched_model_answers(
    monkeypatch,
):
    call = _call()
    monkeypatch.setattr(avit_headless, "_run_review_model", lambda *_values: "patched")

    assert avit_headless._ask(call, "prompt", Path(".")) == "patched"


def _state_with_earlier_reason(disposition: str) -> ReviewState:
    state = ReviewState(output="# The reviewed report", verdict={"disposition": disposition})
    state.tuning_reason = "A reason an earlier stage recorded"
    return state


def test_given_a_true_positive_whose_tuning_reason_was_set_earlier_when_tuning_is_repaired_then_the_reason_is_dropped(
    capsys,
):
    state = _state_with_earlier_reason("TRUE POSITIVE")

    avit_headless._repair_tuning(_plan({}), _call(), state, "1.0.0", argparse.Namespace())

    assert state.tuning_reason == ""
    assert state.output == "# The reviewed report"
    assert "Rule not tuned" not in capsys.readouterr().out


def test_given_a_false_positive_whose_tuning_reason_was_set_earlier_when_its_rule_is_proven_then_the_reason_is_dropped(
    monkeypatch, capsys
):
    state = _state_with_earlier_reason("FALSE POSITIVE")
    monkeypatch.setattr(avit_headless, "_guard_fp_rule", lambda *_values: None)
    monkeypatch.setattr(avit_headless, "_prove_tuned_rule", lambda *_values: None)

    avit_headless._repair_tuning(_plan({}), _call(), state, "1.0.0", argparse.Namespace())

    assert state.tuning_reason == ""
    assert state.output == "# The reviewed report"
    assert "Rule not tuned" not in capsys.readouterr().out
