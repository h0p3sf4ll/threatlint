"""Feature: a Threat Model and an AppSec Architecture Review each get a one-page summary in the
Finding Review layout.

The page is drawn by threatlint/one_pager.py, so it has the Finding Review summary's masthead, title,
verdict badge and chips, BOTTOM LINE box, facts grid, two columns and footer. The verdict is the
review's overall risk (threat model) or its architecture decision (architecture review). Every value
comes from the report; a missing field falls back to what the findings say. The fixtures are
synthetic reports: threat-model-report.md and architecture-review-report.md in the documented
format, and review-one-pager-*.md, which follow each report template word for word (the
appsec-threat-modeler and appsec-architecture-reviewer agent formats, and the CI THREAT_MODEL_TEMPLATE
and THREAT_MODEL_DEEP_TEMPLATE) once with every value after its label and once with labels on their
own line followed by lists. Nothing here runs a model or a network call.
"""

from __future__ import annotations

import ast
import importlib.util
import re
import time
import sys
from pathlib import Path

import pytest

from threatlint import one_pager, review_one_pager

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
THREAT_MODEL = (FIXTURES / "threat-model-report.md").read_text(encoding="utf-8")
ARCHITECTURE = (FIXTURES / "architecture-review-report.md").read_text(encoding="utf-8")
FINDING_REVIEW = (ROOT / "web" / "examples" / "fp-review.md").read_text(encoding="utf-8")
# review-one-pager-<name>.md: each report template followed word for word, with every value after
# its label (colon form) and with labels on their own line followed by lists ("-lists").
TEMPLATE_FIXTURES = (
    "threat-model-agent",
    "threat-model-agent-lists",
    "threat-model-ci",
    "threat-model-ci-lists",
    "threat-model-ci-deep",
    "threat-model-ci-deep-lists",
    "architecture-review",
    "architecture-review-lists",
)


def _template_report(name: str) -> str:
    return (FIXTURES / f"review-one-pager-{name}.md").read_text(encoding="utf-8")


# The Finding Review suite's page readers: drawn text, page count and the overlap check.
_spec = importlib.util.spec_from_file_location(
    "one_pager_suite", ROOT / "tests" / "test_one_pager.py"
)
_suite = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_suite)


def _finding(finding_id: str, severity: str, confidence: str, title: str, path: str) -> str:
    return (
        f"#### [{finding_id}] — {title}\n\n"
        f"**Severity**: {severity}\n**Confidence**: {confidence}\n**Location**: `{path}`\n"
        "**Owner**: Platform team (suggested)\n**Effort**: Small\n\n"
        "**Finding and impact**: An attacker can read records across tenants.\n\n"
        "- **Proposed Fix**: **PROPOSED — NOT APPLIED**. Scope the query to the caller.\n"
        "- **Acceptance Criteria**: A cross-tenant read returns 404.\n"
    )


def _one_pager_cli(tmp_path, monkeypatch, report: str, *options: str) -> tuple[int, Path]:
    """Runs `threatlint one-pager REPORT OUT [options]`: its exit code and the PDF path."""
    from threatlint import cli

    source, out = tmp_path / "report.md", tmp_path / "summary.pdf"
    source.write_text(report, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["threatlint", "one-pager", str(source), str(out), *options])
    with pytest.raises(SystemExit) as result:
        cli.main()
    return result.value.code, out


# ── Which reports get a review page ──────────────────────────────────────────


@pytest.mark.parametrize(
    ("report", "expected"),
    [
        (THREAT_MODEL, review_one_pager.THREAT_MODEL),
        (ARCHITECTURE, review_one_pager.ARCHITECTURE_REVIEW),
        (FINDING_REVIEW, ""),
        ("# Threat Model: demo\n**Date**: 2026-12-11\n", review_one_pager.THREAT_MODEL),
        ("# Security Architecture Review: demo\n", review_one_pager.ARCHITECTURE_REVIEW),
        ("# Review: demo\n**Reviewed by**: appsec-architecture-reviewer\n", "architecture-review"),
        (
            "# Security Code Review: demo\n**Reviewed by**: appsec-code-reviewer\n",
            "security-review",
        ),
        ("# Security Code Review: demo\n", ""),
        ("# Test Plan: demo\n**Reviewed by**: appsec-security-test-planner\n", ""),
        ("# Attack Tree: demo\n**Reviewed by**: appsec-attack-tree\n", ""),
    ],
)
def test_given_a_report_when_its_kind_is_read_then_only_the_review_types_are_named(
    report, expected
):
    assert review_one_pager.kind(report) == expected


def test_given_a_threat_model_and_no_finding_when_built_then_the_page_covers_the_whole_review():
    pdf = review_one_pager.build_page(THREAT_MODEL)
    text = _suite._text(pdf)

    assert _suite._pages(pdf) == 1
    assert "THREAT MODEL SUMMARY" in text
    assert "HIGH RISK" in text
    assert "Threat Model Summary" in pdf.decode("latin-1")  # The PDF title.


def test_given_a_threat_model_and_a_named_finding_when_built_then_that_finding_gets_its_own_page():
    text = _suite._text(review_one_pager.build_page(THREAT_MODEL, finding_id="TM-002"))

    assert "FINDING REVIEW SUMMARY" in text
    assert "THREAT MODEL SUMMARY" not in text


def test_given_a_finding_review_when_built_then_its_page_is_unchanged():
    assert review_one_pager.build_page(FINDING_REVIEW) == one_pager.build(FINDING_REVIEW)


def test_given_the_one_pager_module_alone_when_a_threat_model_is_built_then_it_keeps_the_finding_page():
    # one_pager knows nothing of reviews, so it imports nothing back from review_one_pager.
    assert "FINDING REVIEW SUMMARY" in _suite._text(one_pager.build(THREAT_MODEL))


@pytest.mark.parametrize(
    ("report", "masthead"),
    [
        (THREAT_MODEL, "THREAT MODEL SUMMARY"),
        (ARCHITECTURE, "ARCHITECTURE REVIEW SUMMARY"),
        (
            "# AppSec Architecture Review: demo\n**Date**: 2026-12-11\n\n"
            "No material findings in the inspected scope.\n",
            "ARCHITECTURE REVIEW SUMMARY",
        ),
        (FINDING_REVIEW, "FINDING REVIEW SUMMARY"),
    ],
    ids=["threat-model", "architecture-review", "review-without-findings", "finding-review"],
)
def test_given_threatlint_one_pager_when_run_on_a_report_then_it_writes_that_kind_of_page(
    report, masthead, tmp_path, monkeypatch
):
    code, out = _one_pager_cli(tmp_path, monkeypatch, report)

    assert code == 0
    assert masthead in _suite._text(out.read_bytes())
    assert _suite._pages(out.read_bytes()) == 1


def test_given_a_finding_review_when_summarised_as_a_review_then_it_is_refused():
    with pytest.raises(one_pager.OnePagerError):
        review_one_pager.summary(FINDING_REVIEW)


# ── The threat model page ────────────────────────────────────────────────────


def test_given_the_threat_model_when_summarised_then_the_verdict_chips_and_bottom_line_are_its_own():
    page = review_one_pager.summary(THREAT_MODEL)

    assert page["review_kind"] == "threat-model"
    assert page["masthead"] == "THREAT MODEL SUMMARY"
    assert page["disposition"] == "HIGH RISK"
    assert page["colors"][0] == one_pager._RED
    assert page["chips"] == ["Findings · 3", "High · 1", "Medium · 1", "Low · 1", "Confirmed · 1"]
    assert page["bottom_line"].startswith("An authenticated customer can read any other")
    assert page["title"] == "example-payments-api"
    assert dict(page["facts"]) == {
        "Repository": "example-payments-api",
        "Scope": "Payments API (example/api/) and its order store",
        "Revision": "main @ 4f2c9a1 (fictional)",
        "Design inputs": "payments.drawio (fictional)",
        "Suggested owner": "Payments API team",
        "Reviewed": "2026-12-11",
    }


def test_given_the_threat_model_when_summarised_then_the_columns_lead_with_what_to_fix_first():
    page = review_one_pager.summary(THREAT_MODEL)
    left, right = dict(page["left"]), dict(page["right"])

    threats = left["Top threats"].splitlines()
    assert threats[0] == (
        "• TM-001 · HIGH · CONFIRMED: Order lookup returns any customer's order by ID "
        "(orders.py:41)"
    )
    assert [line.split(" · ")[0] for line in threats] == ["• TM-001", "• TM-002", "• TM-003"]
    assert left["Crown jewels"].startswith("Order history with billing addresses")
    assert "TM-003" in left["Attack chains"]
    assert (
        right["Do first"]
        .splitlines()[0]
        .startswith("• P1 · TM-001: Scope the order lookup to the signed-in customer.")
    )
    assert right["Done when"].splitlines() == [
        "• TM-001: Another customer's order ID returns 404",
        "• TM-002: Unsigned webhook is rejected in every environment",
    ]
    assert right["Open questions"].startswith("Runtime Blindspot")
    assert page["footer"].startswith("Analysis only: no code was changed")


# ── The architecture review page ─────────────────────────────────────────────


def test_given_the_architecture_review_when_summarised_then_the_decision_is_the_verdict():
    page = review_one_pager.summary(ARCHITECTURE)
    left, right = dict(page["left"]), dict(page["right"])

    assert page["masthead"] == "ARCHITECTURE REVIEW SUMMARY"
    assert page["disposition"] == "CHANGES REQUIRED"
    assert page["colors"][0] == one_pager._RED
    assert left["Control gaps"].splitlines() == [
        "• Authorization and tenant isolation: Missing (SA-001)",
        "• Service boundaries and input handling: Partial (SA-002)",
        "• Logging, monitoring and audit: Partial (SA-003)",
        "• Secrets and key management: Not verifiable",
    ]
    assert right["Conditions for approval"].startswith("SA-001 must land before release")
    assert list(right) == ["Do first", "Conditions for approval", "Done when", "Open questions"]


@pytest.mark.parametrize(
    ("decision", "colour"),
    [
        ("APPROVED", one_pager._GREEN),
        ("APPROVED WITH CONDITIONS", review_one_pager._AMBER),
        ("CHANGES REQUIRED", one_pager._RED),
    ],
)
def test_given_each_architecture_decision_when_summarised_then_the_badge_takes_its_colour(
    decision, colour
):
    report = ARCHITECTURE.replace("**Decision**: CHANGES REQUIRED", f"**Decision**: {decision}")
    page = review_one_pager.summary(report)

    assert page["disposition"] == decision
    assert page["colors"][0] == colour


# ── Missing fields fall back to the findings ─────────────────────────────────


def test_given_no_tier_one_fields_when_summarised_then_risk_decision_and_actions_come_from_findings():
    report = (
        "# AppSec Architecture Review: demo\n**Date**: 2026-12-11\n\n"
        "## TIER 2 — DETAILED FINDINGS\n\n"
        + _finding("SA-002", "MEDIUM", "THEORETICAL", "Logs keep tokens", "src/log.py:9")
        + _finding("SA-001", "HIGH", "PLAUSIBLE", "Tenant filter is optional", "src/db.py:12")
    )
    page = review_one_pager.summary(report)

    assert page["disposition"] == "CHANGES REQUIRED"
    assert dict(page["left"])["Design findings"].splitlines()[0].startswith("• SA-001 · HIGH")
    assert dict(page["right"])["Do first"] == (
        "• P1 · SA-001: Scope the query to the caller. (Platform team; Small)"
    )
    assert page["bottom_line"] == (
        "Changes required: Tenant filter is optional (db.py:12). Fix first: Scope the query to the "
        "caller."
    )


def test_given_a_threat_model_in_the_earlier_layout_when_summarised_then_its_fields_still_fill_the_page():
    report = (
        "# Threat Model: demo\n**Date**: 2026-12-11\n**Scope**: API\n"
        "**Reviewed by**: appsec-threat-modeler\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n### Risk Posture\n\nThe API trusts client-supplied roles.\n\n"
        "## TIER 2 — TECHNICAL THREAT MODEL\n\n#### [TM-001] — *Role taken from a header*\n\n"
        "**Severity**: CRITICAL\n**Confidence**: CONFIRMED\n\n| Field | Detail |\n|---|---|\n"
        "| Evidence | `src/auth.py:7` |\n| Mitigation | Read the role from the session. |\n"
        "| Effort | Immediate |\n\n**Validation**: A forged header gets 403.\n"
    )
    page = review_one_pager.summary(report)
    right = dict(page["right"])

    assert page["disposition"] == "CRITICAL RISK"
    assert page["bottom_line"] == "The API trusts client-supplied roles."
    assert right["Do first"] == "• P1 · TM-001: Read the role from the session."
    assert right["Done when"] == "• TM-001: A forged header gets 403."
    assert "(auth.py:7)" in dict(page["left"])["Top threats"]


def test_given_no_findings_when_summarised_then_the_page_says_so_and_approves():
    report = "# AppSec Architecture Review: demo\n**Date**: 2026-12-11\n\nNo material findings in the inspected scope.\n"
    page = review_one_pager.summary(report)

    assert page["disposition"] == "APPROVED"
    assert page["colors"][0] == one_pager._GREEN
    assert page["chips"] == ["Findings · 0"]
    assert page["bottom_line"] == "No material findings in the inspected scope."
    assert _suite._pages(review_one_pager.build(report)) == 1


# ── Reports written from the templates ───────────────────────────────────────


def _labels(text: str) -> list[str]:
    """The bold labels that start a line from TIER 1 on, each once, in order of first use."""
    text = text[text.index("## TIER 1") :]
    found = re.findall(r"(?m)^\*\*([A-Z][^*\n]+?)\*\*(?:[ \t]*\([^()\n]*\))?:", text)
    return list(dict.fromkeys(found))


def _template(source: str) -> str:
    """A report format: an agent's `## Report Format` (`agents/<agent>.md`), or a template string of
    the CI threat-model prompts, read without importing the script."""
    data = ROOT / "src" / "threatlint" / "data"
    if source.startswith("agents/"):
        text = (data / source).read_text(encoding="utf-8")
        return text[text.index("## Report Format") :]
    script = data / "scripts" / "_appsec_prompts_modeling.py"
    for node in ast.parse(script.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and [getattr(t, "id", "") for t in node.targets] == [
            source
        ]:
            return ast.literal_eval(node.value)
    raise AssertionError(f"{source} is not in {script.name}")


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("threat-model-agent", "agents/appsec-threat-modeler.md"),
        ("threat-model-ci", "THREAT_MODEL_TEMPLATE"),
        ("threat-model-ci-deep", "THREAT_MODEL_DEEP_TEMPLATE"),
        ("architecture-review", "agents/appsec-architecture-reviewer.md"),
    ],
)
@pytest.mark.parametrize("form", ["", "-lists"])
def test_given_a_template_fixture_when_its_labels_are_read_then_they_are_the_templates_in_order(
    name, source, form
):
    # A label added, renamed or moved in a template fails here until its fixture follows it.
    assert _labels(_template_report(name + form)) == _labels(_template(source))


_TM_PAGE = {
    "verdict": "HIGH RISK",
    "bottom_line": "Any signed-in user can export another tenant's invoices because the export "
    "endpoint takes the tenant ID from the request body. The payment webhook accepts replayed "
    "events. Fix TM-001 before the next release and add replay protection within the sprint.",
    "Top threats": "• TM-001 · HIGH · CONFIRMED: Invoice export trusts the tenant ID in the request "
    "body (exports.py:57)\n"
    "• TM-002 · MEDIUM · PLAUSIBLE: Payment webhook accepts replayed events (payment.py:22)\n"
    "• TM-003 · MEDIUM · THEORETICAL: Export files may be publicly readable (bucket.tf:14)",
    "Do first": "• P1 · TM-001: Take the tenant from the session in the export endpoint. "
    "(Billing team; Small; Immediate)\n"
    "• P2 · TM-002: Reject replayed webhook events. (Payments team; Short-term)",
    "Done when": "• TM-001: An export naming another tenant returns 403\n"
    "• TM-002: A replayed event changes no balance",
}
_TM_COLON = {
    "Crown jewels": "Invoices with customer billing addresses (Confidential); the credit ledger "
    "(Restricted). Neither has controls commensurate with its value.",
    "Attack chains": "Foothold [TM-001] → escalation [TM-003] → every tenant's invoices in a public "
    "bucket. Rated HIGH, the same as TM-001, because TM-003 is THEORETICAL.",
    "Open questions": "TM-003 needs the effective bucket policy, which is outside the repository. "
    "Runtime Blindspot: the webhook tolerance is set by the deployment. The proposals were not "
    "applied.",
}
_TM_LISTS = {
    "Crown jewels": "• Invoices with customer billing addresses (Confidential): their controls are "
    "weaker than the data warrants.\n• The credit ledger (Restricted).",
    "Attack chains": "1. Bulk invoice export (HIGH): foothold [TM-001] → escalation [TM-003] → "
    "every tenant's invoices in a public bucket. Rated HIGH because TM-003 is THEORETICAL.",
    "Open questions": "• TM-003 needs the effective bucket policy, which is outside the repository.\n"
    "• Runtime Blindspot: the webhook tolerance is set by the deployment.\n"
    "• The proposals were not applied.",
}
_SA_PAGE = {
    "verdict": "APPROVED WITH CONDITIONS",
    "bottom_line": "Tenant isolation is enforced in the API but not in the export worker, which "
    "trusts the tenant on the queue message. An attacker who can queue a message could export "
    "another tenant's invoices. Approve on the condition that SA-001 lands before exports are "
    "enabled for every tenant.",
    "Design findings": "• SA-001 · MEDIUM · CONFIRMED: Export worker trusts the tenant on the queue "
    "message (export_worker.py:31)\n"
    "• SA-002 · MEDIUM · PLAUSIBLE: Payment key is stored in the task definition (task.tf:40)\n"
    "• SA-003 · LOW · THEORETICAL: Exports leave no audit record (export_worker.py:60)",
    "Control gaps": "• Authorization and tenant isolation: Partial (SA-001)\n"
    "• Secrets and key management: Missing (SA-002)\n"
    "• Logging, monitoring and audit: Not verifiable (SA-003)",
    "Do first": "• P1 · SA-001: Sign queue messages and check the tenant again in the worker. "
    "(Billing team; Medium)\n"
    "• P2 · SA-002: Move the payment key to the secrets manager. (Platform team; Small)",
    "Done when": "• SA-001: A forged message is rejected\n• SA-002: No key in the task definition",
}
_SA_COLON = {
    "Conditions for approval": "SA-001 lands before exports are enabled for every tenant; the "
    "evidence is the worker test that rejects a forged message. SA-002 lands within 30 days; the "
    "evidence is the rendered task definition.",
    "Open questions": "Logging, monitoring and audit is Not verifiable from the repository. Who can "
    "send to the queue is set by IAM policies outside the repository. The proposals were not "
    "applied.",
}
_SA_LISTS = {
    "Conditions for approval": "1. SA-001 lands before exports are enabled for every tenant. "
    "Evidence: the worker test that rejects a forged message.\n"
    "2. SA-002 lands within 30 days. Evidence: the rendered task definition.",
    "Open questions": "• Logging, monitoring and audit is Not verifiable from the repository.\n"
    "• Who can send to the queue is set by IAM policies outside the repository.\n"
    "• The proposals were not applied.",
}


def _expected_page(name: str) -> dict:
    """What each block of the page says for a review-one-pager-<name>.md fixture."""
    lists = name.endswith("-lists")
    if name.startswith("architecture-review"):
        return {**_SA_PAGE, **(_SA_LISTS if lists else _SA_COLON)}
    return {**_TM_PAGE, **(_TM_LISTS if lists else _TM_COLON)}


@pytest.mark.parametrize("name", TEMPLATE_FIXTURES)
def test_given_a_report_written_from_its_template_when_summarised_then_each_block_holds_only_its_own_section(
    name,
):
    page = review_one_pager.summary(_template_report(name))

    # Every block, exactly: the section after it (Suggested Focused Follow-Ups, Coverage Audit, the
    # next System Model item) never runs into it.
    assert {
        "verdict": page["verdict"],
        "bottom_line": page["bottom_line"],
        **dict(page["left"]),
        **dict(page["right"]),
    } == _expected_page(name)


# ── Label forms ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("section", "label", "block"),
    [
        ("Limitations and Open Questions", "Runtime Blindspot", "Open questions"),
        ("Chained Attack Scenarios", "Bulk invoice export", "Attack chains"),
    ],
)
def test_given_a_bold_sub_label_opening_a_line_in_a_section_when_summarised_then_it_stays_in_that_section(
    section, label, block
):
    # Only the review formats' own labels end a section; an entry the model names in bold does not.
    report = re.sub(
        rf"\*\*{re.escape(section)}\*\*:[^\n]*\n",
        f"**{section}**:\n**{label}** (HIGH): first entry.\n\nA second paragraph.\n",
        THREAT_MODEL,
    )
    text = dict(
        review_one_pager.summary(report)["left"] + review_one_pager.summary(report)["right"]
    )[block]

    assert f"**{label}** (HIGH): first entry." in report
    assert text.startswith(label)
    assert "A second paragraph." in text


def test_given_the_four_templates_when_their_labels_are_listed_then_each_one_ends_a_section_on_the_page():
    labels = set()
    for source in (
        "agents/appsec-threat-modeler.md",
        "THREAT_MODEL_TEMPLATE",
        "THREAT_MODEL_DEEP_TEMPLATE",
        "agents/appsec-architecture-reviewer.md",
    ):
        labels |= set(
            re.findall(
                r"(?m)^[ \t]*(?:[-*+][ \t]+)?\*\*([A-Z][^*\n]+?)\*\*(?:[ \t]*\([^()\n]*\))?:",
                _template(source),
            )
        )

    assert {label.lower() for label in labels} <= review_one_pager._SECTION_LABELS


@pytest.mark.parametrize(
    ("source", "labels"),
    [
        (
            "agents/appsec-threat-modeler.md",
            ["Overall risk", "Risk and decision", "Priority Actions", "Crown jewels",
             "Chained Attack Scenarios", "Limitations and Open Questions", "Threats reviewed"],
        ),
        (
            "THREAT_MODEL_TEMPLATE",
            ["Overall risk", "Risk and decision", "Priority Actions", "Crown jewels",
             "Chained Attack Scenarios", "Limitations and Open Questions"],
        ),
        (
            "THREAT_MODEL_DEEP_TEMPLATE",
            ["Overall risk", "Risk and decision", "Priority Actions", "Crown jewels",
             "Chained Attack Scenarios", "Limitations and Open Questions"],
        ),
        (
            "agents/appsec-architecture-reviewer.md",
            ["Decision", "Overall risk", "Risk and decision", "Priority Actions",
             "Control Assessment", "Decision Conditions", "Limitations and Open Questions",
             "Findings reviewed"],
        ),
    ],
)  # fmt: skip
def test_given_the_labels_the_page_reads_when_each_template_is_searched_then_it_prescribes_them(
    source, labels
):
    # A label renamed in a template, list items included, fails here until the page reads the new one.
    text = _template(source)

    assert [label for label in labels if f"**{label}**" not in text] == []


@pytest.mark.parametrize("dash", ["—", "–", "-"])
@pytest.mark.parametrize(
    "name", ["threat-model-agent", "threat-model-agent-lists", "architecture-review-lists"]
)
def test_given_every_label_written_with_a_dash_when_summarised_then_the_page_is_the_colon_forms(
    name, dash
):
    report = _template_report(name)
    dashed = re.sub(
        r"(?m)^([ \t]*(?:- )?\*\*[^*\n]+\*\*(?: \([^()\n]*\))?):", rf"\1 {dash}", report
    )

    assert "**Risk and decision** " + dash in dashed
    assert review_one_pager.summary(dashed) == review_one_pager.summary(report)


def test_given_an_overall_risk_written_with_an_em_dash_when_summarised_then_it_is_the_verdict():
    report = _template_report("threat-model-agent").replace(
        "**Overall risk**: HIGH — the highest severity among CONFIRMED and PLAUSIBLE findings.",
        "**Overall risk** — CRITICAL: the chain reaches every tenant.",
    )

    assert review_one_pager.summary(report)["verdict"] == "CRITICAL RISK"


def test_given_a_priority_action_naming_two_findings_when_listed_then_both_show_and_the_first_fills_empty_cells():
    report = _template_report("threat-model-agent").replace(
        "| P1 | TM-001 | Take the tenant from the session in the export endpoint | Stops cross-tenant "
        "invoice disclosure | Billing team | Small; Immediate | An export naming another tenant "
        "returns 403 |",
        "| P1 | TM-001, TM-003 | | Stops cross-tenant invoice disclosure | | | |",
    )
    right = dict(review_one_pager.summary(report)["right"])

    assert right["Do first"].splitlines()[0] == (
        "• P1 · TM-001, TM-003: Take the tenant from the session. (Billing team; Small; Immediate)"
    )
    assert right["Done when"].splitlines()[0] == (
        "• TM-001, TM-003: An export naming another tenant returns 403 and queues nothing."
    )


def test_given_an_effective_control_whose_other_cells_say_missing_when_listed_then_it_is_no_gap():
    report = _template_report("architecture-review").replace(
        "| Identity and authentication | `billing/app.py:30` | Effective | — |",
        "| Identity and authentication | `billing/app.py:30` (no missing routes; partial MFA "
        "rollout tracked separately) | Effective | — |",
    )

    gaps = dict(review_one_pager.summary(report)["left"])["Control gaps"]

    assert gaps == _SA_PAGE["Control gaps"]


@pytest.mark.parametrize(
    ("value", "identifier"),
    [
        (
            "2026-12-10 (analysis of the working tree; design input revised 2026-12-09)",
            "2026-12-10",
        ),
        ("the tenth of December 2026, after the design review", "the tenth of…"),
    ],
    ids=["iso-date-with-a-note", "no-iso-date"],
)
def test_given_a_long_date_field_when_drawn_then_the_masthead_shows_a_short_date_and_nothing_overlaps(
    value, identifier
):
    report = _template_report("architecture-review").replace(
        "**Date**: 2026-12-10", f"**Date**: {value}"
    )
    page = review_one_pager.summary(report)
    pdf = review_one_pager.build(report)

    assert page["identifier"] == identifier
    assert dict(page["facts"])["Reviewed"] == value
    assert _suite._pages(pdf) == 1
    _suite._assert_no_overlap(pdf)


# ── Reports the page cannot read ─────────────────────────────────────────────


def test_given_a_review_whose_finding_headings_cannot_be_read_when_run_then_it_exits_three_and_writes_nothing(
    tmp_path, monkeypatch, capsys
):
    # "#### [SA-001]: Title" instead of "#### [SA-001] — Title"; the decision and tables are there.
    report = re.sub(
        r"(?m)^#### \[(SA-\d+)\] — ", r"#### [\1]: ", _template_report("architecture-review")
    )
    with pytest.raises(one_pager.NoFindings):
        review_one_pager.summary(report)

    code, out = _one_pager_cli(tmp_path, monkeypatch, report)

    assert code == 3
    assert not out.exists()
    assert capsys.readouterr().err == "ERROR: The report has no structured finding to summarize\n"


@pytest.mark.parametrize(
    ("statement", "verdict"),
    [
        (
            "# AppSec Architecture Review: demo\n\nNo material findings in the inspected scope.\n",
            "APPROVED",
        ),
        (
            "# Threat Model: demo\n\nNo material threats were found in the reviewed scope.\n",
            "LOW RISK",
        ),
        (
            "# Threat Model: demo\n**Threats reviewed**: 0\n\nNo threats were identified.\n",
            "LOW RISK",
        ),
        ("# AppSec Architecture Review: demo\n**Findings reviewed**: none\n", "APPROVED"),
    ],
    ids=[
        "no-material-findings",
        "no-material-threats",
        "zero-threats-reviewed",
        "no-findings-reviewed",
    ],
)
def test_given_a_review_that_states_it_has_no_material_findings_when_summarised_then_the_page_is_green(
    statement, verdict
):
    page = review_one_pager.summary(statement)

    assert page["verdict"] == verdict
    assert page["colors"][0] == one_pager._GREEN


# ── Command line ─────────────────────────────────────────────────────────────


def test_given_python_m_threatlint_one_pager_when_asked_for_help_then_it_offers_finding_review_pages_only(
    capsys,
):
    with pytest.raises(SystemExit) as result:
        one_pager.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())

    assert result.value.code == 0
    assert "Write the one-page PDF summary of a Finding Review." in text
    assert "Threat Model" not in text
    assert "--review" not in text


def test_given_python_m_threatlint_one_pager_when_given_review_then_it_rejects_it(tmp_path):
    with pytest.raises(SystemExit) as result:
        one_pager.main(["r.md", str(tmp_path / "o.pdf"), "--review", "threat-model"])

    assert result.value.code == 2


def test_given_threatlint_one_pager_when_asked_for_help_then_it_names_the_reviews_and_review(
    capsys,
):
    with pytest.raises(SystemExit) as result:
        review_one_pager.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())

    assert result.value.code == 0
    assert (
        "a Finding Review, a Threat Model, an AppSec Architecture Review, or a specialist "
        "security review" in text
    )
    assert "--review {threat-model,architecture-review,security-review}" in text


def test_given_each_review_kind_when_passed_to_the_cli_then_review_accepts_it():
    from threatlint import cli

    parser = cli.build_parser()
    for review in sorted(set(review_one_pager.AGENTS.values())):
        assert (
            parser.parse_args(["one-pager", "r.md", "o.pdf", "--review", review]).review == review
        )


# The shape the Workbench writes for several models' assessments (web/lib/review-evidence.cjs):
# its header names neither a threat model nor its agent as the reviewer.
_CONSOLIDATED = (
    "# Consolidated Security Review: appsec-threat-modeler\n\n"
    "**Date**: 2026-12-11\n"
    "**Reviewed by**: deterministic orchestration of independent model assessments\n\n"
    "## TIER 1 — EXECUTIVE SUMMARY\n\n"
    "1 distinct candidate finding(s) retained for verification. 0 disputed; 0 unresolved.\n\n"
    "## TIER 2 — EVIDENCE AND COVERAGE\n\n"
    "### [TM-001] — Order lookup trusts the order ID in the URL\n\n"
    "**Severity**: HIGH\n**Confidence**: PLAUSIBLE\n**Consensus status**: agreed\n\n"
    "**Source citations**\n"
    '- `api/orders.py:41` — literal quote matched (not exploit proof): "Order.get(order_id)"\n'
)


@pytest.mark.parametrize(
    ("options", "masthead"),
    [
        ((), "FINDING REVIEW SUMMARY"),
        (("--review", "threat-model"), "THREAT MODEL SUMMARY"),
        (("--review", "architecture-review"), "ARCHITECTURE REVIEW SUMMARY"),
    ],
    ids=["header-only", "review-threat-model", "review-architecture-review"],
)
def test_given_a_consolidated_review_when_run_then_only_review_gives_it_a_whole_review_page(
    options, masthead, tmp_path, monkeypatch
):
    code, out = _one_pager_cli(tmp_path, monkeypatch, _CONSOLIDATED, *options)

    assert review_one_pager.kind(_CONSOLIDATED) == ""
    assert code == 0
    assert masthead in _suite._text(out.read_bytes())


def test_given_a_consolidated_review_when_summarised_as_a_threat_model_then_the_agent_is_not_the_repository():
    page = review_one_pager.summary(_CONSOLIDATED, review_one_pager.THREAT_MODEL)

    assert page["verdict"] == "HIGH RISK"
    assert page["title"] == "Threat model"
    assert dict(page["facts"])["Repository"] == ""
    assert dict(page["left"])["Top threats"] == (
        "• TM-001 · HIGH · PLAUSIBLE: Order lookup trusts the order ID in the URL (orders.py:41)"
    )


def test_given_a_consolidated_review_without_candidates_when_run_with_review_then_it_exits_three(
    tmp_path, monkeypatch
):
    # A model's report quoted inside it may say "No material findings"; the consolidation does not.
    report = (
        _CONSOLIDATED.split("### [TM-001]")[0]
        + "## Complete specialist assessments\n\n> No material findings in the inspected scope.\n"
    )
    code, out = _one_pager_cli(tmp_path, monkeypatch, report, "--review", "threat-model")

    assert code == 3
    assert not out.exists()


def test_given_review_and_finding_together_when_threatlint_one_pager_runs_then_it_is_refused(
    tmp_path, monkeypatch, capsys
):
    code, out = _one_pager_cli(
        tmp_path, monkeypatch, THREAT_MODEL, "--review", "threat-model", "--finding", "TM-001"
    )

    assert code == 2
    assert "not allowed with argument" in capsys.readouterr().err
    assert not out.exists()


def test_given_review_and_finding_together_when_review_one_pager_main_runs_then_it_is_refused(
    tmp_path,
):
    argv = ["r.md", str(tmp_path / "o.pdf"), "--finding", "TM-001", "--review", "threat-model"]
    with pytest.raises(SystemExit) as result:
        review_one_pager.main(argv)

    assert result.value.code == 2


# ── --avit on a review ───────────────────────────────────────────────────────


def test_given_an_avit_no_finding_names_when_a_review_is_run_then_the_page_covers_the_whole_review(
    tmp_path, monkeypatch
):
    code, out = _one_pager_cli(tmp_path, monkeypatch, THREAT_MODEL, "--avit", "AVIT0000001")
    text = _suite._text(out.read_bytes())

    assert code == 0
    assert "THREAT MODEL SUMMARY" in text
    assert "FINDING REVIEW SUMMARY" not in text


def test_given_an_avit_only_in_a_finding_heading_when_a_review_is_run_then_the_page_covers_the_whole_review(
    tmp_path, monkeypatch
):
    # one_pager selects a finding by its Original finding line only, so a heading match would draw
    # the highest-severity finding under the AVIT instead.
    report = THREAT_MODEL.replace("#### [TM-003] — ", "#### [TM-003] — AVIT0000009: ")
    code, out = _one_pager_cli(tmp_path, monkeypatch, report, "--avit", "AVIT0000009")

    assert "AVIT0000009: " in report
    assert code == 0
    assert "THREAT MODEL SUMMARY" in _suite._text(out.read_bytes())


def test_given_an_avit_a_finding_names_when_a_review_is_run_then_that_finding_gets_its_own_page(
    tmp_path, monkeypatch
):
    report = THREAT_MODEL.replace(
        "**Persona**: External / Unauthenticated\n**Owner**: Payments API team (suggested)\n"
        "**Effort**: Small; remove the flag and add a test",
        "**Persona**: External / Unauthenticated\n**Original finding**: AVIT0000002\n"
        "**Owner**: Payments API team (suggested)\n**Effort**: Small; remove the flag and add a test",
    )
    code, out = _one_pager_cli(tmp_path, monkeypatch, report, "--avit", "AVIT0000002")
    text = _suite._text(out.read_bytes())

    assert "**Original finding**: AVIT0000002" in report
    assert code == 0
    assert "FINDING REVIEW SUMMARY" in text
    assert "Payment webhook skips signature checks" in text


# ── Layout ───────────────────────────────────────────────────────────────────


def _stress(prefix: str, title: str) -> str:
    long = "An attacker who controls the tenant header can read and change records. " * 6
    findings = "".join(
        _finding(
            f"{prefix}-{number:03d}",
            ("CRITICAL", "HIGH", "MEDIUM", "LOW")[number % 4],
            ("CONFIRMED", "PLAUSIBLE", "THEORETICAL")[number % 3],
            f"A long design finding title number {number} that keeps going (with \\ and ) marks)",
            f"services/very/deep/folder/structure/component_{number}/handler_module.py:{number}",
        )
        for number in range(1, 31)
    )
    rows = "".join(
        f"| P{n} | {prefix}-{n:03d} | {long[:180]} | {long[:120]} | Team {n} | Large | {long[:150]} |\n"
        for n in range(1, 9)
    )
    return (
        f"# {title}: a-very-long-repository-name-for-the-stress-case\n**Date**: 2026-12-11\n"
        f"**Scope**: {long[:300]}\n**Revision**: {'f' * 120}\n**Design inputs**: {long[:200]}\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n**Decision**: CHANGES REQUIRED\n\n"
        f"**Risk and decision**: {long * 2}\n\n**Priority Actions**:\n\n"
        "| Priority | ID | Required action | Business impact | Suggested owner | Effort | Acceptance criterion |\n"
        "|---|---|---|---|---|---|---|\n"
        + rows
        + "\n## TIER 2 — DETAILED FINDINGS\n\n"
        + findings
        + f"\n## TIER 3 — ENGINEERING ACTION PLAN\n\n**Decision Conditions**: {long}\n\n"
        f"**Limitations and Open Questions**: {long}\n"
    )


@pytest.mark.parametrize(
    "report",
    [
        THREAT_MODEL,
        ARCHITECTURE,
        _stress("TM", "Threat Model"),
        _stress("SA", "AppSec Architecture Review"),
        *map(_template_report, TEMPLATE_FIXTURES),
    ],
    ids=[
        "threat-model",
        "architecture-review",
        "threat-model-stress",
        "architecture-stress",
        *TEMPLATE_FIXTURES,
    ],
)
def test_given_a_review_when_drawn_then_it_is_one_page_and_nothing_overlaps_or_leaves_the_margins(
    report,
):
    pdf = review_one_pager.build(report)

    assert pdf.startswith(b"%PDF-")
    assert _suite._pages(pdf) == 1
    _suite._assert_no_overlap(pdf)


def test_given_thirty_findings_when_listed_then_six_are_shown_and_the_rest_are_counted():
    page = review_one_pager.summary(_stress("TM", "Threat Model"))
    listed = dict(page["left"])["Top threats"].splitlines()

    assert len(listed) == 7
    assert listed[-1] == "24 more in the detailed report."
    assert re.match(r"• TM-\d{3} · CRITICAL · (CONFIRMED|PLAUSIBLE)", listed[0])


# ── Specialist security reviews ──────────────────────────────────────────────

SECURITY = (FIXTURES / "security-review-report.md").read_text(encoding="utf-8")


def test_given_the_cli_review_choices_when_read_then_they_are_the_kinds_the_page_draws():
    from threatlint import cli

    action = next(
        action
        for action in cli.build_parser()._subparsers._group_actions[0].choices["one-pager"]._actions
        if action.dest == "review"
    )
    assert tuple(action.choices) == review_one_pager.KINDS


def test_given_each_specialist_reviewer_when_its_kind_is_read_then_it_is_a_security_review():
    agents = {path.stem for path in (ROOT / "src/threatlint/data/agents").glob("appsec-*.md")}

    assert set(review_one_pager.SECURITY_REVIEWERS) <= agents
    for agent in review_one_pager.SECURITY_REVIEWERS:
        report = f"# Review: demo\n**Reviewed by**: {agent}\n"
        assert review_one_pager.kind(report) == review_one_pager.SECURITY_REVIEW, agent


def test_given_each_specialist_reviewer_when_its_template_is_read_then_findings_are_xx_nnn_headings():
    for agent in review_one_pager.SECURITY_REVIEWERS:
        template = (ROOT / "src/threatlint/data/agents" / f"{agent}.md").read_text(encoding="utf-8")
        assert re.search(r"#### \[[A-Z]{2,3}-NNN\]", template), agent


def test_given_an_auth_review_when_summarised_then_its_risk_heading_and_roadmap_fill_the_page():
    page = review_one_pager.summary(SECURITY)

    assert page["review_kind"] == "security-review"
    assert page["masthead"] == "AUTH SECURITY REVIEW SUMMARY"
    assert page["verdict"] == "HIGH RISK"
    assert page["colors"] == (one_pager._RED, one_pager._RED_TINT)
    assert page["chips"] == ["Findings · 3", "High · 1", "Medium · 1", "Low · 1", "Confirmed · 1"]
    assert page["bottom_line"] == (
        "Any signed-in customer can read another customer's orders because the order lookup "
        "never checks ownership, and refresh tokens never expire."
    )
    assert dict(page["facts"])["Reviewed by"] == "appsec-auth-reviewer"
    assert "Design inputs" not in dict(page["facts"])
    assert page["pdf_title"] == "example-payments-api Auth Security Review Summary"


def test_given_an_auth_review_when_summarised_then_do_first_uses_each_findings_mitigation():
    page = review_one_pager.summary(SECURITY)
    right = dict(page["right"])

    assert right["Do first"] == (
        "• P1 · AU-001: Filter the query by the session's customer ID. (Immediate)\n"
        "• P2 · AU-002: Give refresh tokens a 30-day lifetime and rotate them on use. (Short-term)"
    )
    assert right["Done when"] == (
        "• AU-001: Another customer's order ID returns 404.\n"
        "• AU-002: A refresh token older than 30 days is rejected."
    )
    assert right["Open questions"].startswith("AU-003 needs a runtime check")
    assert dict(page["left"])["Escalation paths"].startswith("A customer reaches")


def test_given_a_code_review_when_summarised_then_its_merge_recommendation_is_on_the_page():
    report = (
        "# Security Code Review: demo\n**Reviewed by**: appsec-code-reviewer\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n### Change Risk Level\n\n**MEDIUM**\n\n"
        "One new endpoint skips the CSRF check.\n\n"
        "### Merge Recommendation\n\n**MERGE WITH ACTION** — track CR-001 before release.\n\n"
        "## TIER 2 — TECHNICAL REVIEW\n\n"
        + _finding("CR-001", "MEDIUM", "PLAUSIBLE", "New endpoint skips CSRF", "app/views.py:9")
    )
    page = review_one_pager.summary(report)

    assert page["masthead"] == "SECURITY CODE REVIEW SUMMARY"
    assert page["verdict"] == "MEDIUM RISK"
    assert page["bottom_line"] == "One new endpoint skips the CSRF check."
    # The page writes a dash label in the colon form, as it does for every label.
    assert dict(page["left"])["Merge recommendation"] == (
        "MERGE WITH ACTION: track CR-001 before release."
    )


def test_given_a_specialist_review_with_only_a_risk_word_when_summarised_then_the_action_is_the_bottom_line():
    report = SECURITY.replace(
        "Any signed-in customer can read another customer's orders because the order lookup never "
        "checks ownership, and refresh tokens never expire.\n",
        "",
    )
    assert review_one_pager.summary(report)["bottom_line"] == (
        "Scope the order lookup to the signed-in customer."
    )


def test_given_a_clean_specialist_review_when_summarised_then_the_page_says_so():
    report = (
        "# Secrets Scan: demo\n**Reviewed by**: appsec-secrets-scanner\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n### Secrets Risk Level\n\n**CLEAN**\n\n"
        "No material findings in the inspected scope.\n"
    )
    page = review_one_pager.summary(report)

    assert page["verdict"] == "LOW RISK"
    assert page["colors"] == (one_pager._GREEN, one_pager._GREEN_TINT)
    assert page["bottom_line"] == "No material findings in the inspected scope."


def test_given_a_specialist_review_with_no_readable_finding_when_summarised_then_it_is_refused():
    report = (
        "# Secrets Scan: demo\n**Reviewed by**: appsec-secrets-scanner\n\nSomething was found.\n"
    )

    with pytest.raises(one_pager.NoFindings):
        review_one_pager.summary(report)


def test_given_a_specialist_review_when_built_then_the_pdf_is_one_page_with_its_title():
    pdf = review_one_pager.build(SECURITY)

    assert pdf.startswith(b"%PDF-")
    assert b"/Count 1" in pdf
    assert b"Auth Security Review Summary" in pdf


# Every agent's one-page summary is a decision: the whole review (by its kind) or its top finding.
# A new agent fails here until it is put in AGENTS or given a reason below.
TOP_FINDING_PAGE = {
    "appsec-findings-reviewer": "a Finding Review: each finding has its own page",
    "appsec-security-test-planner": "its ST-NNN items are test cases, not findings",
    "appsec-compliance-checker": "a control mapping has no stated risk level or roadmap",
    "appsec-threat-delta": "a change report: New/Resolved/Regressed, not a risk level",
    "appsec-attack-tree": "a tree of one goal, not a list of findings",
    "appsec-red-team": "scenarios, not findings with a stated risk level",
    "appsec-verify-fix": "one finding's verdict",
}


def test_given_every_agent_when_classified_then_it_has_a_whole_review_kind_or_a_reason_for_none():
    agents = {path.stem for path in (ROOT / "src/threatlint/data/agents").glob("appsec-*.md")}

    assert set(review_one_pager.AGENTS).isdisjoint(TOP_FINDING_PAGE)
    assert set(review_one_pager.AGENTS) | set(TOP_FINDING_PAGE) == agents


def _clean_secrets(level_line: str) -> str:
    return (
        "# Secrets Scan: demo\n**Reviewed by**: appsec-secrets-scanner\n\n"
        f"## TIER 1 — EXECUTIVE SUMMARY\n\n### Secrets Risk Level\n\n{level_line}\n\n"
        "No hardcoded credentials or private keys were found in the working tree or history.\n\n"
        "## TIER 2 — TECHNICAL REVIEW\n\n### Findings\n\nNone.\n"
    )


@pytest.mark.parametrize(
    "report",
    [
        _clean_secrets("**CLEAN**"),
        _clean_secrets("CLEAN — nothing to rotate."),
        "# Security Code Review: demo\n**Reviewed by**: appsec-code-reviewer\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n**Change Risk Level**: CLEAN\n\n"
        "### Merge Recommendation\n\n**MERGE** — no material security regressions.\n",
        "# Finding Chain Analysis: demo\n**Reviewed by**: appsec-chain-analyst\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n### Chained Risk Level\n\n**NO CHAINS**\n\n"
        "No chains in the supplied findings.\n",
    ],
    ids=["bold-clean", "clean-sentence", "clean-field", "no-chains"],
)
def test_given_a_clean_specialist_review_in_its_template_when_summarised_then_it_gets_a_low_risk_page(
    report,
):
    page = review_one_pager.summary(report)

    assert page["verdict"] == "LOW RISK"
    assert page["colors"] == (one_pager._GREEN, one_pager._GREEN_TINT)
    assert review_one_pager._NO_MATERIAL.search(report)


def test_given_a_clean_secrets_scan_when_summarised_then_its_sentence_is_the_bottom_line():
    page = review_one_pager.summary(_clean_secrets("**CLEAN**"))

    assert page["bottom_line"] == (
        "No hardcoded credentials or private keys were found in the working tree or history."
    )


def test_given_the_template_choice_list_left_in_when_read_then_it_states_no_level():
    report = SECURITY.replace(
        "### Auth Risk Level\n\n**HIGH**",
        "### Auth Risk Level\n\n**CRITICAL** / **HIGH** / **MEDIUM** / **LOW** / **CLEAN**",
    )
    assert report != SECURITY
    page = review_one_pager.summary(report)

    # The verdict falls back to the worst CONFIRMED or PLAUSIBLE finding, and no choice list leaks.
    assert page["verdict"] == "HIGH RISK"
    assert not page["bottom_line"].startswith("/")
    assert "CLEAN" not in page["bottom_line"]
    assert not review_one_pager._NO_MATERIAL.search(report)


@pytest.mark.parametrize(
    "opening",
    [
        "Low-privileged customers can read any order: **HIGH**.",
        "Low effort fixes close a serious exposure.",
    ],
)
def test_given_prose_that_starts_with_a_level_word_when_read_then_it_states_no_level(opening):
    report = SECURITY.replace(
        "### Auth Risk Level\n\n**HIGH**", f"### Auth Risk Level\n\n{opening}"
    )
    assert report != SECURITY

    assert review_one_pager.summary(report)["verdict"] == "HIGH RISK"


def test_given_a_residual_risk_heading_when_read_then_it_is_not_the_risk_level():
    report = (
        "# Privacy Review: demo\n**Reviewed by**: appsec-privacy-reviewer\n\n"
        "## Tier 1 — Executive Summary\n\nEmail addresses reach the analytics vendor.\n\n"
        + _finding("PD-001", "HIGH", "CONFIRMED", "Email sent to analytics", "app/track.py:4")
        + "\n### Residual Risk\n\nLow. The vendor's retention terms were not available.\n"
    )
    page = review_one_pager.summary(report)

    assert page["verdict"] == "HIGH RISK"
    assert dict(page["right"])["Open questions"] == (
        "Low. The vendor's retention terms were not available."
    )


def test_given_a_finding_with_its_own_residual_risk_when_summarised_then_open_questions_come_from_the_section():
    finding = _finding("PD-001", "HIGH", "CONFIRMED", "Email sent to analytics", "app/track.py:4")
    report = (
        "# Privacy Review: demo\n**Reviewed by**: appsec-privacy-reviewer\n\n"
        "## Tier 1 — Executive Summary\n\nEmail addresses reach the analytics vendor.\n\n"
        "## Tier 2 — Technical Review\n\n"
        + finding
        + "\n**Residual risk**: Low once hashed; a hashed email is still a stable identifier.\n\n"
        "### Residual Risk\n\nThe vendor's retention terms were not available; mobile SDK flows "
        "were not inspected.\n"
    )

    assert dict(review_one_pager.summary(report)["right"])["Open questions"] == (
        "The vendor's retention terms were not available; mobile SDK flows were not inspected."
    )


def test_given_a_risk_level_field_when_read_then_it_is_the_verdict():
    report = (
        "# Security Code Review: demo\n**Reviewed by**: appsec-code-reviewer\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n**Change Risk Level**: MEDIUM\n\n"
        "## TIER 2 — TECHNICAL REVIEW\n\n"
        + _finding("CR-001", "HIGH", "THEORETICAL", "Possible SSRF", "app/fetch.py:3")
    )

    assert review_one_pager.summary(report)["verdict"] == "MEDIUM RISK"


def test_given_a_roadmap_row_naming_several_findings_when_read_then_each_finding_gives_its_fix():
    report = SECURITY.replace("| P2 | AU-002 |", "| P2 | AU-002, AU-003 |")
    assert report != SECURITY
    actions = review_one_pager._actions(
        review_one_pager._tier(report, 1),
        [
            review_one_pager._finding_facts(finding, review_one_pager.SECURITY_REVIEW)
            for finding in review_one_pager._findings(report)
        ],
        report,
    )

    # One action per finding, each with its own fix, sharing the row's priority and effort.
    assert [(action["priority"], action["id"], action["effort"]) for action in actions] == [
        ("P1", "AU-001", "Immediate"),
        ("P2", "AU-002", "Short-term"),
        ("P2", "AU-003", "Short-term"),
    ]
    assert actions[1]["action"] != actions[2]["action"]
    assert all(action["action"] for action in actions)


CHAIN = (
    "# Finding Chain Analysis: demo\n**Reviewed by**: appsec-chain-analyst\n\n"
    "## TIER 1 — EXECUTIVE SUMMARY\n\n### Chained Risk Level\n\n**CRITICAL**\n\n"
    "An SSRF and the instance metadata service give cloud credentials.\n\n"
    "### Fix These First\n\n"
    "1. FC-001: require IMDSv2 tokens in infra/workers.tf:31.\n\n"
    "## TIER 2 — TECHNICAL REVIEW\n\n### Chains\n\n"
    "#### [FC-001] — Cloud credentials via the image fetcher\n\n"
    "**Severity**: CRITICAL\n**Confidence**: PLAUSIBLE\n**Location**: `app/fetch.py:12`\n\n"
    '**Weakest link**: set http_tokens = "required" in infra/workers.tf:31.\n\n'
    "**Regression tests (NOT RUN)**: a fetch of 169.254.169.254 is refused.\n"
)


def test_given_a_chain_analysis_when_summarised_then_fix_these_first_and_its_tests_fill_the_page():
    page = review_one_pager.summary(CHAIN)
    right = dict(page["right"])

    assert page["verdict"] == "CRITICAL RISK"
    assert "FC-001" in right["Do first"]
    assert "require IMDSv2 tokens in infra/workers.tf:31" in right["Do first"]


def test_given_a_chain_with_no_fix_list_when_summarised_then_its_weakest_link_and_tests_are_used():
    report = CHAIN.replace(
        "### Fix These First\n\n1. FC-001: require IMDSv2 tokens in infra/workers.tf:31.\n\n", ""
    )
    right = dict(review_one_pager.summary(report)["right"])

    assert 'http_tokens = "required"' in right["Do first"]
    assert "169.254.169.254 is refused" in right["Done when"]


@pytest.mark.parametrize(
    "report",
    [
        "# Review: demo\n**Reviewer**: appsec-privacy-reviewer\n",
        "# Privacy and Sensitive Data Review: demo\nRepository demo, limitations below.\n",
        "**Privacy and Sensitive Data Review**\n\nRepository demo.\n",
        "# *-Shell Exposure Review: demo\n",
    ],
)
def test_given_a_report_that_names_its_reviewer_another_way_when_read_then_it_is_a_security_review(
    report,
):
    assert review_one_pager.kind(report) == review_one_pager.SECURITY_REVIEW


def test_given_each_prose_contract_when_read_then_its_required_title_names_that_agent():
    titles = {}
    for agent in review_one_pager.SECURITY_REVIEWERS:
        template = (ROOT / "src/threatlint/data/agents" / f"{agent}.md").read_text(encoding="utf-8")
        required = re.search(r"Begin with \*\*([^*]+)\*\*", template)
        if required:
            titles[required.group(1).strip().lower()] = agent

    assert titles == review_one_pager._REPORT_TITLES


@pytest.mark.parametrize(
    "report",
    [
        # A test plan names the review it builds on before itself.
        "**Security Test Plan**\n\nInput provenance: AU-001 from the auth review by reviewer "
        "`appsec-auth-reviewer`. Prepared by reviewer `appsec-security-test-planner`.\n",
        "# Fix Verification: demo\n**Finding ID**: AU-001 (reported by reviewer `appsec-auth-reviewer`)\n",
        "# Threat Delta: demo\n**Prior Report Agent**: reviewer `appsec-threat-modeler`\n",
    ],
)
def test_given_a_report_that_cites_an_upstream_reviewer_when_its_kind_is_read_then_it_is_not_theirs(
    report,
):
    assert review_one_pager.kind(report) == ""


def test_given_a_threat_model_finding_with_guidance_and_a_mitigation_row_when_read_then_guidance_leads():
    # The Mitigation row comes first only on a specialist's page; a Threat Model keeps its guidance.
    finding = {
        "id": "TM-001",
        "title": "Role read from a header",
        "body": "| Field | Value |\n|---|---|\n| Mitigation | Read the role from the session |\n\n"
        "**Remediation Guidance**:\n\n1. Delete the X-Role header read in src/auth.py:7.\n",
    }

    assert review_one_pager._finding_facts(finding)["action"].startswith("1. Delete the X-Role")
    assert review_one_pager._finding_facts(finding, review_one_pager.SECURITY_REVIEW)["action"] == (
        "Read the role from the session"
    )


@pytest.mark.parametrize(
    "noise",
    [
        "```yaml\n- uses: actions/checkout@v4\n  with:\n    clean: false\n```\n",
        "```make\nclean:\n\trm -rf build\n```\n",
        "Clean: the runner image is rebuilt nightly.\n",
        "**Clean** builds are cached.\n",
    ],
)
def test_given_a_report_that_only_mentions_clean_when_no_finding_is_read_then_it_is_refused(noise):
    # A bare "Clean" is not a clean review: a report whose findings the parser missed gets no page.
    for header in (
        "**Reviewed by**: appsec-threat-modeler",
        "**Reviewed by**: appsec-cicd-auditor",
    ):
        report = f"# Review: demo\n{header}\n\n## TIER 1 — EXECUTIVE SUMMARY\n\n{noise}"
        assert not review_one_pager._NO_MATERIAL.search(report)
        with pytest.raises(one_pager.NoFindings):
            review_one_pager.summary(report)


@pytest.mark.parametrize(
    "statement",
    [
        "### Secrets Risk Level\n\nCLEAN (no credentials found)",
        "**Secrets Exposure Level:** CLEAN",
        "**Secrets Exposure Level** — CLEAN",
        "Overall exposure level: CLEAN. No package root is vulnerable.",
        "The overall exposure level is **CLEAN**: no package root is vulnerable.",
    ],
)
def test_given_a_clean_level_written_another_way_when_summarised_then_it_gets_a_low_risk_page(
    statement,
):
    report = (
        "# Secrets Scan: demo\n**Reviewed by**: appsec-secrets-scanner\n\n"
        f"## TIER 1 — EXECUTIVE SUMMARY\n\n{statement}\n"
    )

    assert review_one_pager.summary(report)["verdict"] == "LOW RISK"


@pytest.mark.parametrize(
    ("statement", "level"),
    [
        ("### Change Risk Level\n\nHIGH risk: one route skips the ownership check.", "HIGH"),
        ("### Change Risk Level\n\n**HIGH RISK**", "HIGH"),
        ("### Change Risk Level\n\nMEDIUM (one plausible CSRF gap)", "MEDIUM"),
        ("### Change Risk Level\n\n`HIGH`", "HIGH"),
        ("### Change Risk Level\n\nCritical risk: tokens are logged.", "CRITICAL"),
        ("**Change Risk Level**: MEDIUM (one plausible CSRF gap)", "MEDIUM"),
        ("**Change Risk Level:** MEDIUM", "MEDIUM"),
    ],
)
def test_given_a_stated_level_in_common_forms_when_read_then_it_is_the_verdict(statement, level):
    report = (
        "# Security Code Review: demo\n**Reviewed by**: appsec-code-reviewer\n\n"
        f"## TIER 1 — EXECUTIVE SUMMARY\n\n{statement}\n\n"
        "## TIER 2 — TECHNICAL REVIEW\n\n"
        + _finding("CR-001", "LOW", "THEORETICAL", "Possible SSRF", "app/fetch.py:3")
    )

    assert review_one_pager.summary(report)["verdict"] == f"{level} RISK"


def test_given_a_stated_level_and_no_actionable_finding_when_summarised_then_the_bottom_line_says_so():
    report = (
        "# Security Code Review: demo\n**Reviewed by**: appsec-code-reviewer\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n**Change Risk Level**: MEDIUM\n\n"
        "## TIER 2 — TECHNICAL REVIEW\n\n"
        + _finding("CR-001", "HIGH", "THEORETICAL", "Possible SSRF", "app/fetch.py:3")
    )

    assert review_one_pager.summary(report)["bottom_line"] == (
        "Medium risk as stated; no finding is confirmed or plausible."
    )


def test_given_text_after_the_stated_level_when_read_then_it_is_a_sentence_of_its_own():
    report = SECURITY.replace(
        "### Auth Risk Level\n\n**HIGH**", "### Auth Risk Level\n\n**HIGH** — two routes are open"
    )
    assert report != SECURITY

    assert review_one_pager.summary(report)["bottom_line"].startswith("Two routes are open. ")


def test_given_a_finding_level_field_after_tier_one_when_read_then_it_is_not_the_review_level():
    report = (
        "# Privacy Review: demo\n**Reviewed by**: appsec-privacy-reviewer\n\n"
        "## Tier 1 — Executive Summary\n\nEmail addresses reach the analytics vendor.\n\n"
        + _finding("PD-001", "HIGH", "CONFIRMED", "Email sent to analytics", "app/track.py:4")
        + "**Exposure Level**: LOW for hashed values.\n"
    )
    page = review_one_pager.summary(report)

    assert page["verdict"] == "HIGH RISK"
    assert page["bottom_line"] != "For hashed values."


def test_given_a_report_that_lists_prior_agents_when_its_kind_is_read_then_they_are_not_its_reviewer():
    report = (
        "# Compliance Mapping: demo\n"
        "**Prior Analysis**: appsec-auth-reviewer, appsec-threat-modeler\n\n"
        "## Tier 1 — Executive Summary\n"
    )

    assert review_one_pager.kind(report) == ""
    # A Reviewed by field wins over any sentence that names an agent.
    assert (
        review_one_pager.kind(
            "# Review: demo\n**Reviewed by**: appsec-red-team\n"
            "Inputs from the reviewer `appsec-auth-reviewer`.\n"
        )
        == ""
    )


def test_given_a_chain_analysis_in_its_template_when_summarised_then_done_when_has_its_tests():
    right = dict(review_one_pager.summary(CHAIN)["right"])

    assert "169.254.169.254 is refused" in right["Done when"]


def test_given_fix_these_first_with_owner_and_effort_sub_items_when_read_then_they_fill_one_action():
    report = CHAIN.replace(
        "1. FC-001: require IMDSv2 tokens in infra/workers.tf:31.\n",
        "1. FC-001: require IMDSv2 tokens in infra/workers.tf:31.\n"
        "   - Owner: platform team\n   - Effort: one hour\n"
        "2. FC-002: block link-local addresses in the image fetcher.\n",
    )
    assert report != CHAIN
    actions = review_one_pager._actions(
        review_one_pager._tier(report, 1),
        [
            review_one_pager._finding_facts(finding, review_one_pager.SECURITY_REVIEW)
            for finding in review_one_pager._findings(report)
        ],
        report,
    )

    assert [(action["id"], action["owner"], action["effort"]) for action in actions] == [
        ("FC-001", "platform team", "one hour"),
        ("FC-002", "", ""),
    ]


@pytest.mark.parametrize(
    "line",
    [" " * 50_000, "### " + " " * 50_000, "- " + " " * 50_000 + "x", "**" + " " * 50_000],
    ids=["line", "heading", "bullet", "bold"],
)
def test_given_a_long_run_of_spaces_when_the_level_patterns_read_it_then_they_finish_quickly(line):
    report = (
        "# Security Code Review: demo\n**Reviewed by**: appsec-code-reviewer\n\n"
        f"## TIER 1 — EXECUTIVE SUMMARY\n\n{line}\n"
    )
    started = time.perf_counter()
    for pattern in (
        review_one_pager._NO_MATERIAL,
        review_one_pager._RISK_FIELD,
        review_one_pager._RISK_HEADING,
    ):
        pattern.search(report)
    with pytest.raises(one_pager.NoFindings):
        review_one_pager.summary(report)

    assert time.perf_counter() - started < 0.5


@pytest.mark.parametrize(
    ("statement", "bottom_line"),
    [
        ("MEDIUM (one plausible CSRF gap)", "One plausible CSRF gap"),
        (
            "**HIGH** risk: one route skips the ownership check.",
            "One route skips the ownership check.",
        ),
        (
            "HIGH — app.py:12 builds SQL from request input.",
            "app.py:12 builds SQL from request input.",
        ),
    ],
)
def test_given_text_around_the_stated_level_when_read_then_the_bottom_line_is_that_text(
    statement, bottom_line
):
    report = (
        "# Security Code Review: demo\n**Reviewed by**: appsec-code-reviewer\n\n"
        f"## TIER 1 — EXECUTIVE SUMMARY\n\n### Change Risk Level\n\n{statement}\n\n"
        "## TIER 2 — TECHNICAL REVIEW\n\n"
        + _finding("CR-001", "MEDIUM", "PLAUSIBLE", "CSRF gap", "app/views.py:9")
    )
    page = review_one_pager.summary(report)

    assert page["verdict"] in ("MEDIUM RISK", "HIGH RISK")
    assert page["bottom_line"] == bottom_line


def test_given_a_clean_level_written_with_a_dash_label_when_read_then_it_is_clean():
    report = (
        "# Secrets Scan: demo\n**Reviewed by**: appsec-secrets-scanner\n\n"
        "## TIER 1 — EXECUTIVE SUMMARY\n\n**Secrets Risk Level** - CLEAN\n"
    )

    # The raw text matches too, as the Workbench (which does not rewrite dash labels) reads it.
    assert review_one_pager._NO_MATERIAL.search(report)
    assert review_one_pager.summary(report)["verdict"] == "LOW RISK"


def test_given_a_paragraph_after_fix_these_first_when_read_then_it_is_not_part_of_the_last_fix():
    report = CHAIN.replace(
        "1. FC-001: require IMDSv2 tokens in infra/workers.tf:31.\n",
        "1. FC-001: require IMDSv2 tokens in infra/workers.tf:31.\n"
        "2. FC-002: verify the webhook signature.\n\n"
        "Together these two fixes break FC-001, FC-002 and FC-003.\n",
    )
    actions = review_one_pager._actions(
        review_one_pager._tier(report, 1),
        [
            review_one_pager._finding_facts(finding, review_one_pager.SECURITY_REVIEW)
            for finding in review_one_pager._findings(report)
        ],
        report,
    )

    assert [(action["id"], action["action"]) for action in actions] == [
        ("FC-001", "require IMDSv2 tokens in infra/workers.tf:31."),
        ("FC-002", "verify the webhook signature."),
    ]


def test_given_a_roadmap_with_no_priority_column_when_a_row_is_split_then_its_actions_share_a_priority():
    report = re.sub(
        r"### Prioritized Remediation Roadmap\n\n(?:\|[^\n]*\n)+",
        "### Prioritized Remediation Roadmap\n\n| ID | Title | Effort |\n|----|-------|--------|\n"
        "| AU-001, AU-003 | Ownership and logging | Immediate |\n"
        "| AU-002 | Refresh tokens never expire | Short-term |\n",
        SECURITY,
    )
    assert report != SECURITY
    actions = review_one_pager._actions(
        review_one_pager._tier(report, 1),
        [
            review_one_pager._finding_facts(finding, review_one_pager.SECURITY_REVIEW)
            for finding in review_one_pager._findings(report)
        ],
        report,
    )

    assert [(action["priority"], action["id"]) for action in actions] == [
        ("P1", "AU-001"),
        ("P1", "AU-003"),
        ("P2", "AU-002"),
    ]
