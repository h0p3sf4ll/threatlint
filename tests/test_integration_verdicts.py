"""Pure report syntax and compatibility of the integration base's verdict-selection seam."""

import re

import pytest

from threatlint.integrations import common as base, verdicts


def finding(reference="DOJO-123", disposition="FALSE POSITIVE", identifier="FR-001"):
    return (
        f"#### [{identifier}] — Example\n\n"
        f"**Original finding**: {reference}; rule; tool; src/file.py:42\n"
        f"**Disposition**: {disposition}\n"
        "**Confidence**: CONFIRMED (source inspected)\n"
        "**Evidence**: `src/file.py:42` binds the supplied value.\n"
        "**Verified Safe Behavior**: This bound parameter cannot alter SQL syntax.\n"
    )


def test_candidates_retain_original_finding_and_normalize_fields():
    [(original, verdict)] = verdicts.candidates(
        "# Report\n\n" + finding(disposition="false positive")
    )
    assert original == "DOJO-123; rule; tool; src/file.py:42"
    assert verdict == {
        "id": "FR-001",
        "title": "Example",
        "disposition": "FALSE POSITIVE",
        "confidence": "CONFIRMED",
    }


def test_reports_written_before_the_fr_prefix_still_parse():
    """Finding reviews number findings FR-NNN; saved reports and ticket attachments still say FP-NNN."""
    [(_, verdict)] = verdicts.candidates("# Report\n\n" + finding(identifier="FP-001"))
    assert (verdict["id"], verdict["disposition"]) == ("FP-001", "FALSE POSITIVE")
    assert base.verdict_for(finding(identifier="FP-004"), "DOJO-123")["id"] == "FP-004"


@pytest.mark.parametrize("heading", ["##", "###", "####", "#####", "######"])
def test_heading_fallback_and_verdict_alias(heading):
    report = f"{heading} [FR-009] SONAR-abcdef\nVerdict: ambiguous\n"
    verdict = base.verdict_for(report, "SONAR-abcdef")
    assert {key: verdict[key] for key in ("id", "title", "disposition", "confidence")} == {
        "id": "FR-009",
        "title": "SONAR-abcdef",
        "disposition": "TRUE POSITIVE",
        "confidence": "",
    }
    assert verdict["unverified"] is True


def test_original_finding_takes_precedence_over_a_reference_in_the_title():
    report = finding().replace("Example", "DOJO-999")
    with pytest.raises(base.IntegrationError, match="no finding"):
        base.verdict_for(report, "DOJO-999")


def test_conflicting_dispositions_remain_an_actionable_error():
    report = finding() + "\n" + finding(disposition="TRUE POSITIVE", identifier="FR-002")
    with pytest.raises(base.IntegrationError, match="conflicting dispositions"):
        base.verdict_for(report, "DOJO-123")


def test_repeated_consistent_dispositions_keep_first_verdict():
    report = finding() + "\n" + finding(identifier="FR-002")
    assert base.verdict_for(report, "DOJO-123")["id"] == "FR-001"


def test_missing_disposition_is_not_inferred():
    with pytest.raises(base.IntegrationError, match="has no TRUE POSITIVE"):
        base.verdict_for(finding(disposition="UNKNOWN"), "DOJO-123")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("DOJO-123", True),
        ("(dojo-123)", True),
        ("DOJO-1234", False),
        ("X-DOJO-123", False),
        ("DOJO-123-X", False),
    ],
)
def test_reference_token_boundaries(text, expected):
    assert verdicts.mentions(text, "DOJO-123") is expected
    assert base.mentions(text, "DOJO-123") is expected


def test_report_line_and_base_import_remain_compatible():
    assert base.report_line is verdicts.report_line
    assert base.report_line(finding(), "DOJO-123") == 42
    assert base.report_line(finding("DOJO-1234"), "DOJO-123") is None


def test_base_reference_matcher_remains_patchable(monkeypatch):
    monkeypatch.setattr(base, "mentions", lambda text, reference: reference == "synthetic")
    assert base.verdict_for(finding(), "synthetic")["id"] == "FR-001"


def test_base_disposition_pattern_remains_patchable(monkeypatch):
    monkeypatch.setattr(base, "_DISPOSITION", re.compile("AMBIGUOUS"))
    assert (
        base.verdict_for(finding(disposition="AMBIGUOUS"), "DOJO-123")["disposition"]
        == "TRUE POSITIVE"
    )
    with pytest.raises(base.IntegrationError, match="has no TRUE POSITIVE"):
        base.verdict_for(finding(disposition="FALSE POSITIVE"), "DOJO-123")
