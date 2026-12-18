"""Feature: Threatlint never attempts rule tuning for SCA (Semgrep Supply Chain) findings.

An SCA finding names a vulnerable package, not code a Semgrep rule can exclude. It may still be triaged,
but no path classifies it as tunable, asks the reviewer for a tuned rule, or tunes its rule.
"""

from __future__ import annotations

import json

import pytest

from threatlint import semgrep_platform as sp
from threatlint import semgrep_review
from threatlint import servicenow as sn
from threatlint.integrations import verbs
from test_avit_review_invariants import _PromptSeen, _Review
from test_semgrep_review import report
from threatlint import avit_headless

SSC_RULE = "ssc-7ae6e5c3-b6de-4d40-8faa-c9762551977a"


def _item(source: str, rule: str = "") -> dict:
    return {"context": {"finding_source": source, "rule": rule}}


@pytest.mark.parametrize(
    ("source", "rule", "kind"),
    [
        ("SCA", "", "sca"),
        ("", SSC_RULE, "sca"),
        ("", "ssc-dc3aa06a", "sca"),
        ("SAST", "python.lang.security.audit.eval", "sast"),
        ("", "python.lang.security.audit.eval", "sast"),
        ("Secrets", "generic.secrets.aws-key", "secrets"),
    ],
)
def test_servicenow_kind_marks_supply_chain_rules_as_sca(source, rule, kind):
    assert sn.finding_kind(_item(source, rule)) == kind


@pytest.mark.parametrize(
    ("source", "rule", "kind"),
    [
        ("SCA", "", "sca"),
        ("Semgrep JSON Report", SSC_RULE, "sca"),
        ("Semgrep Supply Chain", "", "sca"),
        ("Semgrep JSON Report", "python.lang.security.audit.eval", "sast"),
        ("Semgrep Secrets", "generic.secrets.aws-key", "secrets"),
    ],
)
def test_integration_kind_marks_sca_sources_and_supply_chain_rules_as_sca(source, rule, kind):
    assert verbs.finding_kind(_item(source, rule)) == kind


@pytest.mark.parametrize(("kind", "rule"), [("sca", "any.rule"), ("sast", SSC_RULE)])
def test_tune_rule_refuses_sca_before_any_semgrep_call(monkeypatch, kind, rule):
    def unexpected(*_args, **_kwargs):
        raise AssertionError("SCA tuning reached Semgrep")

    monkeypatch.setattr(sp, "_start_tuning", unexpected)
    with pytest.raises(sp.SemgrepError, match="do not have a tunable"):
        sp.tune_rule("report", kind, rule, "package-lock.json", 40, "token", {})


@pytest.mark.parametrize(("kind", "rule"), [("sca", "any.rule"), ("sast", SSC_RULE)])
def test_rule_base_refuses_sca_before_any_semgrep_call(monkeypatch, kind, rule):
    def unexpected(*_args, **_kwargs):
        raise AssertionError("SCA rule source was fetched for tuning")

    monkeypatch.setattr(sp, "existing_tuning", unexpected)
    monkeypatch.setattr(sp, "original_rule_yaml", unexpected)
    with pytest.raises(sp.SemgrepError, match="do not have a tunable"):
        sp.rule_base(rule, kind, "token", {})


def test_local_tune_report_skips_sca_false_positives():
    sca = report(rule=SSC_RULE)
    sast = report().replace("# Finding Review: example\n", "").replace("FR-001", "FR-002")
    assert [row["finding"] for row in semgrep_review.candidates(sca + sast)] == ["FR-002"]


def test_local_rule_context_supplies_no_sca_rule_for_tuning(tmp_path, monkeypatch):
    def unexpected(*_args, **_kwargs):
        raise AssertionError("A Semgrep login was requested for SCA-only findings")

    monkeypatch.setattr(sp, "resolve_token", unexpected)
    findings = tmp_path / "findings.json"
    findings.write_text(
        json.dumps(
            {
                "results": [
                    {"check_id": SSC_RULE, "path": "package-lock.json", "start": {"line": 40}}
                ]
            }
        ),
        encoding="utf-8",
    )
    assert semgrep_review.rule_context(findings) == ""


@pytest.mark.parametrize("kind", ["sca", "sast"])
def test_review_prompt_asks_for_a_tuned_rule_only_outside_sca(monkeypatch, kind):
    def stop():
        raise _PromptSeen

    review = _Review(monkeypatch, [stop], kind=kind)
    with pytest.raises(_PromptSeen):
        review.one()

    [prompt] = review.prompts
    if kind == "sca":
        assert avit_headless._SCA_GUIDANCE in prompt
        assert avit_headless._TUNING_GUIDANCE not in prompt
        assert "`**Tuned rule**:`" not in prompt
    else:
        assert avit_headless._RULE_GUIDANCE in prompt
        assert avit_headless._SCA_GUIDANCE not in prompt
