"""Feature: the CI scripts read Threat Model and Architecture Review reports in the three-tier layout.

The threat model (TM-NNN) and the architecture review (SA-NNN) use the Finding Review's tiers: an
executive summary with an Overall risk, a Priority Actions table and, for the architecture review, a
Decision; finding cards with a one-line Classification; and a Remediation Roadmap in Tier 3 with rows
shaped like the Priority Actions. These scenarios pin what three scripts make of the two fixtures:

- .github/scripts/post_pr_comment.py, the pull-request summary;
- .github/scripts/to_sarif.py, the Code Scanning upload;
- src/threatlint/data/scripts/md_to_pdf.py, the finding cards of the detailed PDF.

Nothing reaches a network or a model.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".github" / "scripts"
MD_TO_PDF = ROOT / "src" / "threatlint" / "data" / "scripts" / "md_to_pdf.py"
THREAT_MODEL = (ROOT / "tests" / "fixtures" / "threat-model-report.md").read_text(encoding="utf-8")
ARCHITECTURE = (ROOT / "tests" / "fixtures" / "architecture-review-report.md").read_text(
    encoding="utf-8"
)
RUN_URL = "https://github.test/run/1"
TM_001_CLASSIFICATION = (
    "**Classification**: Information Disclosure; CWE-639; OWASP A01:2021 Broken Access Control"
)
# The value appsec-threat-modeler.md prescribes for a logging finding: about 190 characters.
LOGGING_CLASSIFICATION = (
    "**Classification**: Repudiation (logging gaps) or Information Disclosure (over-logging); "
    "OWASP A09:2021 Security Logging and Monitoring Failures; OWASP ASVS §7.1.1 through §7.1.4 "
    "(log content), §7.2.1 (log processing)"
)


def load_script(name):
    spec = importlib.util.spec_from_file_location(f"review_ci_{name}", SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def replaced(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def summary_of(report):
    return load_script("post_pr_comment").extract_summary(report)


def comment_of(report):
    module = load_script("post_pr_comment")
    return module.build_comment(module.extract_summary(report), RUN_URL)


# ── post_pr_comment.py: top issues ───────────────────────────────────────────────────────────


def test_given_a_threat_model_when_summarized_then_the_top_issues_are_its_priority_actions_only():
    summary = summary_of(THREAT_MODEL)

    assert summary.top_issues == [
        {"id": "[TM-001]", "detail": "Scope the order lookup to the signed-in customer"},
        {"id": "[TM-002]", "detail": "Remove the signature bypass flag from the webhook handler"},
    ]


def test_given_an_architecture_review_when_summarized_then_no_roadmap_row_repeats_a_priority_action():
    summary = summary_of(ARCHITECTURE)

    assert summary.top_issues == [
        {"id": "[SA-001]", "detail": "Enforce ownership in one shared data-access layer"},
        {"id": "[SA-002]", "detail": "Verify webhook signatures in every environment"},
        {"id": "[SA-003]", "detail": "Record authorization failures in the audit log"},
    ]


def test_given_a_report_without_a_priority_actions_table_when_summarized_then_roadmap_rows_are_not_top_issues():
    report = replaced(THREAT_MODEL, "**Priority Actions**:", "**Next steps**:")

    assert summary_of(report).top_issues == []


def test_given_priority_actions_as_a_heading_with_prose_before_the_table_when_summarized_then_its_rows_are_read():
    report = replaced(
        THREAT_MODEL,
        "**Priority Actions**:",
        "### Priority Actions\n\nDo these before the release.",
    )

    assert [issue["id"] for issue in summary_of(report).top_issues] == ["[TM-001]", "[TM-002]"]


def test_given_a_priority_actions_label_with_no_table_when_summarized_then_no_later_table_is_read():
    # A heading stops the search, so the Tier 3 Remediation Roadmap is never taken for it.
    report = re.sub(
        r"(?ms)^\*\*Priority Actions\*\*:.*?(?=^## TIER 2)",
        "**Priority Actions**: none this release.\n\n",
        THREAT_MODEL,
    )

    assert "| P1 | TM-001" in report
    assert summary_of(report).top_issues == []


def test_given_overall_risk_and_decision_in_other_cases_when_summarized_then_they_are_read():
    report = replaced(
        ARCHITECTURE, "**Decision**: CHANGES REQUIRED", "**Decision**: Changes required"
    )
    report = re.sub(r"\*\*Overall risk\*\*: HIGH", "**Overall Risk**: High", report)
    summary = summary_of(report)

    assert (summary.risk_level, summary.decision) == ("HIGH", "CHANGES REQUIRED")


# ── post_pr_comment.py: the architecture decision ───────────────────────────────────────────


def test_given_an_architecture_review_when_the_comment_is_built_then_it_states_the_decision():
    lines = comment_of(ARCHITECTURE).split("\n")

    assert lines[1:13] == [
        "## 🟠 AppSec Architecture Review: **HIGH**",
        "",
        "**Architecture decision**: 🚫 **CHANGES REQUIRED**",
        "",
        "| Severity | Total | Confirmed | Plausible | Theoretical |",
        "|----------|-------|-----------|-----------|-------------|",
        "| 🟠 High | 1 | 1 | 0 | 0 |",
        "| 🟡 Medium | 2 | 1 | 1 | 0 |",
        "",
        "**Top issues:**",
        "- **[SA-001]** Enforce ownership in one shared data-access layer",
        "- **[SA-002]** Verify webhook signatures in every environment",
    ]


@pytest.mark.parametrize(
    "line,decision,shown",
    [
        ("**Decision**: APPROVED", "APPROVED", "✅ **APPROVED**"),
        (
            "**Decision**: APPROVED WITH CONDITIONS",
            "APPROVED WITH CONDITIONS",
            "⚠️ **APPROVED WITH CONDITIONS**",
        ),
        ("**Decision:** **CHANGES REQUIRED**", "CHANGES REQUIRED", "🚫 **CHANGES REQUIRED**"),
    ],
    ids=["approved", "approved-with-conditions", "bold-value-colon-in-bold"],
)
def test_given_each_decision_when_the_comment_is_built_then_it_is_read_and_shown(
    line, decision, shown
):
    report = replaced(ARCHITECTURE, "**Decision**: CHANGES REQUIRED", line)

    assert summary_of(report).decision == decision
    assert f"**Architecture decision**: {shown}" in comment_of(report).split("\n")


def test_given_a_threat_model_when_the_comment_is_built_then_it_states_no_architecture_decision():
    assert summary_of(THREAT_MODEL).decision == ""
    assert "Architecture decision" not in comment_of(THREAT_MODEL)


# ── post_pr_comment.py: the overall risk ─────────────────────────────────────────────────────


def test_given_an_overall_risk_and_a_bold_severity_when_summarized_then_the_overall_risk_wins():
    report = replaced(THREAT_MODEL, "**Overall risk**: HIGH", "**Overall risk**: CRITICAL")
    report = replaced(report, "**Severity**: LOW\n", "**Severity**: **HIGH**\n")

    assert summary_of(report).risk_level == "CRITICAL"
    assert comment_of(report).split("\n")[1] == "## 🔴 AppSec Threat Model: **CRITICAL**"


def test_given_a_report_without_an_overall_risk_when_summarized_then_the_bold_severity_is_read():
    report = "**HIGH**\n\n### Top Issues\n\n- **[CR-001]** Leak\n"

    assert summary_of(report).risk_level == "HIGH"


# ── post_pr_comment.py: the report type ──────────────────────────────────────────────────────


def test_given_an_architecture_review_that_cites_a_threat_model_finding_when_summarized_then_it_stays_an_architecture_review():
    report = replaced(
        ARCHITECTURE, "(SA-001) before release", "(SA-001, see [TM-004]) before release"
    )

    assert summary_of(report).report_type == "architecture-review"
    assert comment_of(report).split("\n")[1] == "## 🟠 AppSec Architecture Review: **HIGH**"


def test_given_no_reviewed_by_line_when_summarized_then_the_title_decides_the_type():
    report = replaced(ARCHITECTURE, "**Reviewed by**: appsec-architecture-reviewer\n", "")
    report = replaced(report, "(SA-001) before release", "(SA-001, see [TM-004]) before release")

    assert summary_of(report).report_type == "architecture-review"


def test_given_a_threat_model_that_cites_an_architecture_finding_when_summarized_then_it_stays_a_threat_model():
    report = replaced(THREAT_MODEL, "Fix TM-001 before", "Fix [SA-002] and TM-001 before")

    assert summary_of(report).report_type == "threat-model"


def test_given_a_code_review_that_cites_a_threat_model_finding_when_summarized_then_it_is_a_code_review():
    report = (
        "# Security Review: app\n**Reviewed by**: appsec-code-reviewer\n\n"
        "#### [CR-001] — Leak\n\nSee also [TM-004].\n"
    )

    assert summary_of(report).report_type == "code-review"


@pytest.mark.parametrize(
    "report,report_type",
    [
        ("#### [SA-001] — Gap\n", "architecture-review"),
        ("#### [TM-001] — Threat\n", "threat-model"),
        (
            "# Review\n**Reviewed by**: appsec-unknown-agent\n\n#### [DA-001] — Old\n",
            "dependency-audit",
        ),
    ],
    ids=["sa-heading", "tm-heading", "unknown-agent"],
)
def test_given_no_known_header_when_summarized_then_the_finding_ids_decide_the_type(
    report, report_type
):
    assert summary_of(report).report_type == report_type


# ── to_sarif.py ──────────────────────────────────────────────────────────────────────────────


def _sarif_rows(report):
    return [
        (item["id"], item["severity"], item["confidence"], item["file"], item["line"])
        for item in load_script("to_sarif").extract_findings(report)
    ]


def test_given_an_architecture_review_when_converted_then_every_sa_finding_is_a_result():
    assert _sarif_rows(ARCHITECTURE) == [
        ("SA-001", "HIGH", "CONFIRMED", "example/api/orders.py", 41),
        ("SA-002", "MEDIUM", "PLAUSIBLE", "example/api/webhooks.py", 18),
        ("SA-003", "MEDIUM", "CONFIRMED", "example/api/app.py", 40),
    ]


def test_given_the_architecture_review_file_when_the_converter_runs_then_the_sarif_has_three_results(
    tmp_path,
):
    report, output = tmp_path / "report.md", tmp_path / "results.sarif"
    report.write_text(ARCHITECTURE, encoding="utf-8")

    result = subprocess.run(
        [
            sys.executable,
            "-I",
            str(SCRIPTS / "to_sarif.py"),
            "--report",
            str(report),
            "--output",
            str(output),
            "--tool",
            "appsec-architecture-reviewer",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, result.stderr
    run = json.loads(output.read_text(encoding="utf-8"))["runs"][0]
    assert [item["ruleId"] for item in run["results"]] == ["SA-001", "SA-002", "SA-003"]
    assert "(3 findings, 3 rules)" in result.stdout


def test_given_a_threat_model_when_converted_then_cwe_and_owasp_come_from_the_classification():
    findings = load_script("to_sarif").extract_findings(THREAT_MODEL)

    assert [(item["id"], item["owasp"], item["cwe"]) for item in findings] == [
        ("TM-001", "A01:2021 Broken Access Control", "CWE-639"),
        ("TM-002", "A08:2021 Software and Data Integrity Failures", "CWE-347"),
        ("TM-003", None, "CWE-330"),
    ]


def test_given_a_threat_model_when_converted_then_the_rules_carry_the_cwe_tag_and_owasp_help():
    module = load_script("to_sarif")

    sarif = module.findings_to_sarif(module.extract_findings(THREAT_MODEL), "tm", "", "r.md")

    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["id"] == "TM-001"
    assert rule["properties"]["tags"] == ["security", "cwe-639"]
    assert rule["help"] == {"text": "OWASP: A01:2021 Broken Access Control"}


def test_given_the_prescribed_logging_classification_when_converted_then_the_first_owasp_entry_is_read():
    report = replaced(
        THREAT_MODEL, TM_001_CLASSIFICATION, LOGGING_CLASSIFICATION.replace("**:", ":**")
    )

    first = load_script("to_sarif").extract_findings(report)[0]

    assert (first["owasp"], first["cwe"]) == (
        "A09:2021 Security Logging and Monitoring Failures",
        None,
    )


def test_given_the_old_field_table_when_converted_then_cwe_and_owasp_are_read_as_before():
    report = (
        "#### [TM-001] — Old layout\n\n**Severity**: HIGH\n**Confidence**: CONFIRMED\n\n"
        "| Field | Detail |\n|-------|--------|\n| OWASP | A01:2021 Broken Access Control |\n"
        "| CWE | CWE-639 Authorization Bypass Through User-Controlled Key |\n"
    )

    first = load_script("to_sarif").extract_findings(report)[0]

    assert (first["owasp"], first["cwe"]) == ("A01:2021 Broken Access Control", "CWE-639")


@pytest.mark.parametrize(
    "prefix", ["TM", "CR", "DA", "IC", "CI", "AR", "AU", "SS", "TS", "FC", "SA"]
)
def test_given_a_titled_report_with_two_findings_when_converted_then_each_is_its_own_result(prefix):
    report = (
        f"# Report\n\n#### [{prefix}-001] — First\n\n**Severity**: HIGH\n\n"
        f"#### [{prefix}-002] — Second\n\n**Severity**: LOW\n"
    )

    found = load_script("to_sarif").extract_findings(report)

    assert [(item["id"], item["severity"]) for item in found] == [
        (f"{prefix}-001", "HIGH"),
        (f"{prefix}-002", "LOW"),
    ]


# ── md_to_pdf.py: the finding card's fact grid ───────────────────────────────────────────────


@pytest.fixture
def pdf(monkeypatch):
    # dataclasses resolve postponed annotations through sys.modules, so register the module.
    spec = importlib.util.spec_from_file_location("md_to_pdf_review_cards", MD_TO_PDF)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def cards(pdf, monkeypatch, report):
    """Each finding's grid facts and the fields it draws as body text, by finding ID."""
    laid_out = {}
    grid, block, header = pdf.Layout._fact_grid, pdf.Layout._block, pdf.Layout._finding_header
    current = {}

    def record_header(self, finding, blocks, position):
        current["id"] = finding["id"]
        laid_out[finding["id"]] = {"grid": [], "body": []}
        return header(self, finding, blocks, position)

    def record_grid(self, facts, *args, **kwargs):
        if current:
            laid_out[current["id"]]["grid"] = [key for key, _value in facts]
        return grid(self, facts, *args, **kwargs)

    def record_block(self, item, finding):
        if finding and item.kind == "field":
            laid_out[finding["id"]]["body"].append(item.marker)
        return block(self, item, finding)

    monkeypatch.setattr(pdf.Layout, "_finding_header", record_header)
    monkeypatch.setattr(pdf.Layout, "_fact_grid", record_grid)
    monkeypatch.setattr(pdf.Layout, "_block", record_block)
    pdf.Layout(pdf.parse(report)).build()
    return laid_out


THREAT_FACTS = ["Location", "Classification", "Persona", "Owner", "Effort"]
THREAT_BODY = [
    "Finding and impact",
    "Evidence",
    "Attack path",
    "Assessment and alternative interpretation",
]


def test_given_a_long_classification_when_a_threat_card_is_laid_out_then_its_fact_grid_stays_whole(
    pdf, monkeypatch
):
    report = replaced(THREAT_MODEL, TM_001_CLASSIFICATION, LOGGING_CLASSIFICATION)

    laid_out = cards(pdf, monkeypatch, report)

    assert laid_out["TM-001"] == {"grid": THREAT_FACTS, "body": THREAT_BODY}
    assert laid_out["TM-002"] == {"grid": THREAT_FACTS, "body": THREAT_BODY}
    assert pdf.render(report).startswith(b"%PDF-")


def test_given_an_architecture_review_when_its_cards_are_laid_out_then_each_grid_holds_the_header_facts(
    pdf, monkeypatch
):
    laid_out = cards(pdf, monkeypatch, ARCHITECTURE)

    assert {key: value["grid"] for key, value in laid_out.items()} == {
        finding: ["Location", "Control domain", "Principle", "Owner", "Effort"]
        for finding in ("SA-001", "SA-002", "SA-003")
    }


FINDING_REVIEW = """# Finding Review: app
**Reviewed by**: appsec-findings-reviewer

#### [FR-001] — Search results echo the query

**Original finding**: AVIT000000095938462; javascript.express.security.audit.xss.direct-response-write; Semgrep 1.99; src/routes/view.js:42
**Disposition**: TRUE POSITIVE
**Severity**: HIGH
**Confidence**: CONFIRMED
**Owner**: Web team (suggested)
**Effort**: Small
**Finding and impact**:

The handler writes the query into the page.
"""


def test_given_a_long_original_finding_when_a_finding_review_card_is_laid_out_then_it_stays_in_the_grid(
    pdf, monkeypatch
):
    laid_out = cards(pdf, monkeypatch, FINDING_REVIEW)

    assert laid_out["FR-001"] == {
        "grid": ["Original finding", "Owner", "Effort"],
        "body": ["Finding and impact"],
    }


def test_given_a_stored_report_naming_a_retired_agent_id_when_its_cover_is_drawn_then_it_keeps_the_current_agents_kind(
    pdf, monkeypatch
):
    # The standalone script cannot import threatlint.skills, so it keeps each retired key itself.
    monkeypatch.syspath_prepend(str(ROOT / "src"))
    from threatlint.skills import AGENT_ALIASES

    for retired, current in AGENT_ALIASES.items():
        assert pdf.REVIEW_KINDS.get(retired, "") == pdf.REVIEW_KINDS.get(current, "")


def test_given_a_card_fact_longer_than_the_limit_when_laid_out_then_it_starts_the_body(
    pdf, monkeypatch
):
    long_value = "Information Disclosure; " + "CWE-639; " * 50
    report = replaced(THREAT_MODEL, TM_001_CLASSIFICATION, f"**Classification**: {long_value}")
    assert len(long_value) > pdf.CARD_FACT_LIMIT

    laid_out = cards(pdf, monkeypatch, report)

    assert laid_out["TM-001"]["grid"] == ["Location"]
    assert laid_out["TM-001"]["body"][:4] == ["Classification", "Persona", "Owner", "Effort"]


def test_given_another_agents_long_field_when_its_card_is_laid_out_then_it_still_starts_the_body(
    pdf, monkeypatch
):
    report = (
        "# Review\n\n#### [CR-001] — Leak\n\n**Severity**: HIGH\n**CWE**: CWE-79\n"
        f"**Description**: {'words ' * 20}\n**Status**: Open\n"
    )

    laid_out = cards(pdf, monkeypatch, report)

    assert laid_out["CR-001"] == {"grid": ["CWE"], "body": ["Description", "Status"]}
