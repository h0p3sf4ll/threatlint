"""Feature: the stages of one headless AVIT review call the model and build the write-back request.

The stages live in avit_headless.py so the late-bound seams tests patch there (_run_review_model, _checkout,
_rule_base, _guard_fp_rule, _prove_tuned_rule) keep working.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from threatlint import avit_headless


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
