"""One-page PDF summary of a Threat Model, an AppSec Architecture Review, or a specialist security review.

It is the Finding Review summary page (threatlint/one_pager.py) for a whole review: the same
masthead, title, verdict badge and chips, BOTTOM LINE box, facts grid, two columns and footer, drawn
by the same code. Where a Finding Review page shows one finding's verdict, risk and fix, this page
shows the review's verdict (the overall risk, or the architecture decision), the findings that
matter most, what to do first, when it is done, and what is still open. A specialist security
review (auth, API, IaC, secrets and the other XX-NNN reviewers in SECURITY_REVIEWERS) gets the same
page from its `### … Risk Level`, findings, remediation roadmap and residual risk.

Every value comes from the report's own fields and tables. When a field is missing, the page falls
back to what the findings say (for example the highest CONFIRMED or PLAUSIBLE severity), never to
invented text. A review with no finding the page can read is refused (one_pager.NoFindings, exit 3)
unless it states that there are no material findings or threats.

`threatlint one-pager` runs main() here, the only entry point that draws review pages: a Threat
Model, Architecture Review or specialist security review gets this page unless a finding is named
(--finding, or an --avit that a finding names); --review gives it to any report; every other report
gets the Finding Review page.
`python -m threatlint.one_pager` draws Finding Review pages only.

    threatlint one-pager REPORT.md OUT.pdf [--avit AVIT] [--finding FR-001 | --review KIND]
"""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from threatlint import one_pager as page_kit
from threatlint.one_pager import _cut, _field, _findings, _prose, _section

THREAT_MODEL = "threat-model"
ARCHITECTURE_REVIEW = "architecture-review"
SECURITY_REVIEW = "security-review"
# The specialists whose report has a TIER 1 summary (most also state a risk level, under a
# `### … Risk Level` heading or in a `… Level` field) over XX-NNN findings with a severity and
# confidence. Besides these and the threat modeler and architecture reviewer (AGENTS), every agent's
# page is its top finding's, for the reason given in TOP_FINDING_PAGE in
# tests/test_review_one_pager.py: the Finding Review, the test planner's ST-NNN test cases, the
# compliance mapping, the threat delta, the attack tree, the red team and fix verification.
SECURITY_REVIEWERS = (
    "appsec-ai-security-reviewer",
    "appsec-api-security-reviewer",
    "appsec-auth-reviewer",
    "appsec-business-logic-reviewer",
    "appsec-chain-analyst",
    "appsec-cicd-auditor",
    "appsec-client-security-reviewer",
    "appsec-code-reviewer",
    "appsec-crypto-reviewer",
    "appsec-dependency-auditor",
    "appsec-iac-reviewer",
    "appsec-privacy-reviewer",
    "appsec-runtime-reviewer",
    "appsec-secrets-scanner",
    "appsec-secure-codegen-reviewer",
    "appsec-vulnerability-scanner",
    "appsec-xshell-detector",
)
AGENTS = {
    "appsec-threat-modeler": THREAT_MODEL,
    "appsec-architecture-reviewer": ARCHITECTURE_REVIEW,
    **dict.fromkeys(SECURITY_REVIEWERS, SECURITY_REVIEW),
}
KINDS = (THREAT_MODEL, ARCHITECTURE_REVIEW, SECURITY_REVIEW)
_MASTHEAD = {
    THREAT_MODEL: "THREAT MODEL SUMMARY",
    ARCHITECTURE_REVIEW: "ARCHITECTURE REVIEW SUMMARY",
    SECURITY_REVIEW: "SECURITY REVIEW SUMMARY",
}
# A specialist report's own H1 names it ("# Auth Security Review: repo"); the masthead takes that name.
_REPORT_NAME = re.compile(r"(?m)^#[ \t]+([A-Za-z][A-Za-z0-9 /&()*.-]{2,60}?)[ \t]*:")
# `### Auth Risk Level`, `### Change Risk Level`, `### Chained Risk Level`: the heading a specialist's
# TIER 1 states its risk under. `### Residual Risk` and the like state no level.
_RISK_HEADING = re.compile(
    r"(?im)^[ \t]{0,3}#{2,6}[ \t]+((?:\S[^\n]*?[ \t])?risk[ \t]+level|overall[ \t]+risk)[ \t]*$"
)
# `**Change Risk Level**: HIGH`, `**API Security Level:** HIGH`, `Overall exposure level: HIGH`: the same
# statement as a field, the form the CI prompts and the *-Shell contract ask for. Group 2 is the value.
_RISK_FIELD = re.compile(
    r"(?im)^[ \t]*(?:[-*+][ \t]+)?(?:\*\*[ \t]*)?((?:[^\s*:][^*\n:]*?)?\b(?:risk|security|exposure)[ \t]+level)"
    r"(?:\*\*)?[ \t]*(?::|[—–]|-(?=[ \t]))(?:\*\*)?[ \t]*(.*)$"
)
# A finding's own heading (`#### [AU-001] — …`): a review states its level before the first one.
_FINDING_HEADING = re.compile(r"(?m)^[ \t]{0,3}#{2,6}[ \t]+\[[A-Z][A-Z0-9]*-(?:\d+|NNN)\]")
_LEVEL_WORDS = r"CRITICAL|HIGH|MEDIUM|LOW|CLEAN|NO CHAINS"
# A stated level opens its line: bold (`**HIGH** Customers…`, `**HIGH RISK**`), or on its own (`HIGH —
# why`, `High risk: why`, `MEDIUM (two findings)`, `` `CLEAN` ``). Prose that merely starts with a level
# word ("Low-privileged customers…", "Low effort…") states none.
_LEADING_LEVEL = re.compile(
    rf"(?i)^[ \t]*(?:\*\*({_LEVEL_WORDS})(?:[ \t]+risk)?\*\*(?:[ \t]+risk\b)?[ \t]*(?:[—–:.,-][ \t]*)?"
    rf"|`?({_LEVEL_WORDS})`?(?:[ \t]+risk)?(?![-\w])"
    rf"(?:[ \t]*(?:[—–:.,]|-(?=[ \t]|$))|[ \t]*(?=\()|[ \t]*$)[ \t]*)"
)
# The template's own choice list, left unfilled: `**CRITICAL** / **HIGH** / … / **CLEAN**`.
_LEVEL_CHOICES = re.compile(rf"(?i)^[\s*/|,]*(?:(?:{_LEVEL_WORDS}|INFO)[\s*/|,]*)+$")
_TITLE = re.compile(
    r"(?im)^#[ \t]+(Threat Model|(?:AppSec[ \t]+)?(?:Security[ \t]+)?Architecture Review)\b[^\n]*$"
)
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_CONFIDENCES = ("CONFIRMED", "PLAUSIBLE", "THEORETICAL")
_DECISIONS = ("CHANGES REQUIRED", "APPROVED WITH CONDITIONS", "APPROVED")
_AMBER, _AMBER_TINT = (0.66, 0.40, 0.03), (0.992, 0.961, 0.906)
_LOCATION = re.compile(r"`?((?:[\w.@~-]+/)*[\w.@-]+\.[A-Za-z0-9]{1,8}:\d+(?:[-–]\d+)?)`?")
_LIST_LIMIT = 6  # Findings and actions listed on the page; the detailed report has the rest.
_BULLET = "\u2022 "  # Each list item starts with one, so a wrapped item never reads as the next.
# `**Label** —`, `**Label** –` or `**Label** -` at the start of a line (or of a list item).
_DASH_LABEL = re.compile(
    r"(?m)^([ \t]*(?:[-*+][ \t]+)?\*\*[A-Za-z][^*\n]{0,80}?\*\*(?:[ \t]*\([^()\n]*\))?)"
    r"(?:[ \t]*[—–]|[ \t]+-(?=[ \t]|$))[ \t]*"
)
# What ends a section: a heading, or one of the review formats' own labels at the very start of a
# line. Any other bold label (`**Runtime Blindspot**:`, `**Bulk export** (HIGH):`) is part of the
# section, and so is a label inside a list item. tests/test_review_one_pager.py checks that every
# label the four templates use is here.
_SECTION_LABELS = frozenset(
    label.lower()
    for label in (
        # Header fields.
        "Date", "Reviewed by", "Scope", "Revision", "Design inputs", "Threats reviewed",
        "Findings reviewed",
        # TIER 1.
        "Decision", "Overall risk", "Risk and decision", "Finding Summary", "Priority Actions",
        # TIER 2: the model and each finding's fields.
        "Scope and assumptions", "Crown jewels", "Actors and entry points", "Trust boundaries",
        "Components and deployment", "Trust boundaries and identities", "Sensitive data",
        "Data flow diagram", "Control Assessment", "Severity", "Confidence", "Location",
        "Classification", "Persona", "Control domain", "Principle", "Owner", "Effort",
        "Finding and impact", "Evidence", "Attack path", "Assessment and alternative interpretation",
        "Proposed Fix", "Regression Tests", "Acceptance Criteria",
        # TIER 3.
        "Control Bypass Analysis", "Chained Attack Scenarios", "Coverage Audit",
        "Decision Conditions", "Systemic Root Causes", "Remediation Roadmap", "Acceptance Matrix",
        "Limitations and Open Questions", "Suggested Focused Follow-Ups",
        # The earlier threat-model layout the page still reads.
        "Risk Posture", "Top Immediate Actions", "Recommended Next Step", "Residual Risk",
        "Residual Risk and Open Questions", "Prioritized Remediation Roadmap",
    )
)  # fmt: skip
_LINE_LABEL = re.compile(r"\*\*([^*\n]+?)(?::\*\*|\*\*(?:[ \t]*\([^()\n]*\))?[ \t]*:)")
_HEADING = re.compile(r"[ \t]{0,3}#{1,6}[ \t]")
_FENCE = re.compile(r"[ \t]*(?:```|~~~)")
# The report says it found nothing: "No material findings/threats/security regressions", "No chains in
# the supplied findings", a header count of 0 threats or findings reviewed, or a specialist's stated
# level of CLEAN or NO CHAINS, either first under its `### … Risk Level` heading or as the value of
# its `… Risk/Security/Exposure Level` field. A bare "Clean:" anywhere else (a YAML key, a Makefile
# target) does not count, and neither does a quoted line (a model's report quoted in a consolidated
# review). The Workbench keeps the same pattern twice (web/lib/one-pager.cjs NO_MATERIAL and
# web/public/workbench-reports.js NO_MATERIAL_FINDINGS); web/tests/one-pager.test.cjs keeps all three
# equal.
_NO_MATERIAL = re.compile(
    r"(?im)^(?![ \t]*>)(?:.*(?:\bno material (?:findings|threats|security regressions)\b|\bno chains in the supplied findings\b|\*\*(?:threats|findings) reviewed\*\*(?::|[ \t]*[—–-])[ \t]*(?:0|none)\b)|[ \t]{0,3}#{2,6}[ \t]+(?:\S[^\n]*?[ \t])?(?:risk[ \t]+level|overall[ \t]+risk)[ \t]*\r?\n(?:[ \t]*\r?\n)*[ \t]*(?:\*\*)?(?:clean|no chains)\b|[ \t]*(?:[-*+][ \t]+)?(?:\*\*[ \t]*)?(?:[^\s*:][^*\n:]*?)?\b(?:risk|security|exposure)[ \t]+level(?:\*\*)?[ \t]*(?::|[—–]|-(?=[ \t])|is\b)(?:\*\*)?[ \t]*(?:\*\*)?(?:clean|no chains)\b)"
)
# The title each prose-style specialist's contract tells it to begin with ("Begin with **…**"), for a
# report with no Reviewed by field. A sentence naming an agent is not used: a test plan or fix
# verification names the upstream reviewer it builds on. tests/test_review_one_pager.py checks this
# table against the contracts.
_REPORT_TITLES = {
    "privacy and sensitive data review": "appsec-privacy-reviewer",
    "cryptography security review": "appsec-crypto-reviewer",
    "client security review": "appsec-client-security-reviewer",
    "ai application security review": "appsec-ai-security-reviewer",
    "business logic security review": "appsec-business-logic-reviewer",
    "runtime security review": "appsec-runtime-reviewer",
    "secure code generation review": "appsec-secure-codegen-reviewer",
    "shell exposure review": "appsec-xshell-detector",
}
_OPENING_TITLE = re.compile(r"(?m)^(?:#{1,3}[ \t]+|\*\*)(?:\\?\*-)?([^*\n:]+)")


def _colon_labels(report: str) -> str:
    """The report with each dash label written as `**Label**:`, the form the field readers take."""
    return _DASH_LABEL.sub(r"\1: ", report)


def _reviewer(head: str) -> str:
    """The agent a report names as its reviewer: its Reviewed by (or Reviewer) field, else the agent
    whose contract requires the report's opening title ("Privacy and Sensitive Data Review")."""
    reviewer = _field(head, "Reviewed by", "Reviewer").strip("`* ").lower()
    if reviewer:
        return reviewer
    title = _OPENING_TITLE.search(head)
    # "*-Shell Exposure Review" opens with its wildcard.
    name = re.sub(r"^[^a-z]+", "", title.group(1).strip().lower()) if title else ""
    return _REPORT_TITLES.get(re.sub(r"\s+", " ", name), "")


def kind(report: str) -> str:
    """THREAT_MODEL, ARCHITECTURE_REVIEW, SECURITY_REVIEW (by the reviewer the header names), or ""
    for any other report (a Finding Review, say)."""
    head = _colon_labels(page_kit._report_head(report))
    reviewer = _reviewer(head)
    if reviewer in AGENTS:
        return AGENTS[reviewer]
    title = _TITLE.search(head)
    if not title:
        return ""
    return THREAT_MODEL if title.group(1).lower().startswith("threat") else ARCHITECTURE_REVIEW


# ── Report parsing ───────────────────────────────────────────────────────────


def _indent(line: str) -> int:
    line = line.expandtabs(4)
    return len(line) - len(line.lstrip())


def _ends_section(line: str) -> bool:
    """A heading, or a review-format label at the very start of the line."""
    label = _LINE_LABEL.match(line)
    return bool(
        _HEADING.match(line) or (label and label.group(1).strip().lower() in _SECTION_LABELS)
    )


def _block(text: str, *names: str) -> str:
    """A section of the review: the rest of its label line and the lines under it, up to the next
    heading or review-format label at the start of a line. Under a label written as a list item
    (`- **Crown jewels**:`) only the lines indented below it count, so the next item is not read."""
    for name in names:
        label = re.search(
            rf"(?im)^[ \t]*(?P<item>[-*+][ \t]+)?\*\*{re.escape(name)}"
            rf"(?:\*\*(?:[ \t]*\([^()\n]*\))?[ \t]*(?::|$)|:\*\*)(?P<rest>.*)$"
            rf"|^[ \t]{{0,3}}#{{2,6}}[ \t]+{re.escape(name)}\b.*$",
            text,
        )
        if not label:
            continue
        rest = (label.group("rest") or "").strip()
        lines = [re.sub(r"^(?:[:—–]+|-+(?=[ \t]))[ \t]*", "", rest)] if rest else []
        fenced = False
        for line in text[label.end() :].splitlines()[1:]:
            if (
                not fenced
                and line.strip()
                and (
                    _ends_section(line)
                    or (label.group("item") and _indent(line) <= _indent(label.group(0)))
                )
            ):
                break
            if _FENCE.match(line):
                fenced = not fenced
            lines.append(line)
        found = "\n".join(lines).strip()
        if found:
            return found
    return ""


def _tier(report: str, number: int) -> str:
    """The text of `## TIER n …` up to the next tier (or the end)."""
    match = re.search(rf"(?im)^#{{1,3}}[ \t]+TIER[ \t]+{number}\b.*$", report)
    if not match:
        return ""
    rest = report[match.end() :]
    following = re.search(r"(?im)^#{1,3}[ \t]+TIER[ \t]+\d\b", rest)
    return rest[: following.start()] if following else rest


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _table(text: str, label: str) -> list[dict]:
    """The rows of the first table after a `**label**` field or `### label` heading, keyed by header."""
    start = re.search(
        rf"(?im)^[ \t]*(?:#{{2,6}}[ \t]+|(?:[-*+][ \t]+)?\*\*){re.escape(label)}\b", text
    )
    if not start:
        return []
    lines = text[start.end() :].splitlines()
    rows: list[dict] = []
    header: list[str] = []
    for line in lines[1:] if lines else []:
        stripped = line.strip()
        if not header:
            if stripped.startswith("|"):
                header = [cell.lower() for cell in _cells(stripped)]
            elif re.match(r"^(?:#{1,6}[ \t]|\*\*[A-Z])", stripped):
                return []  # The next section began before any table.
            continue
        if not stripped.startswith("|"):
            break
        cells = _cells(stripped)
        if all(re.fullmatch(r":?-{2,}:?", cell) for cell in cells if cell):
            continue
        row = dict(zip(header, cells))
        if any(value and value not in ("-", "—") for value in row.values()):
            rows.append(row)
    return rows


def _column(row: dict, *names: str) -> str:
    for name in names:
        for key, value in row.items():
            if key == name or key.startswith(name):
                return _prose(value, 400)
    return ""


def _word(text: str, words: tuple[str, ...]) -> str:
    found = re.search(r"\b(" + "|".join(re.escape(word) for word in words) + r")\b", text.upper())
    return found.group(1) if found else ""


def _table_field(body: str, name: str) -> str:
    """A `| Name | value |` row of a finding's field table, the layout threat models used before."""
    row = re.search(rf"(?im)^\|[ \t]*{re.escape(name)}[ \t]*\|[ \t]*(.+?)[ \t]*\|[ \t]*$", body)
    return row.group(1) if row else ""


def _finding_facts(finding: dict, review: str = "") -> dict:
    body = finding["body"]
    if review == SECURITY_REVIEW:
        # A specialist's one-line Mitigation row reads better on the page than its numbered
        # guidance; a chain's fix is its weakest link, and its tests are the regression tests.
        action = (
            _section(body, "Proposed Fix")
            or _table_field(body, "Mitigation")
            or _section(body, "Remediation Guidance", "Weakest link")
        )
        acceptance = _section(
            body,
            "Acceptance Criteria",
            "Validation",
            "Regression tests (NOT RUN)",
            "Regression Tests",
            "Test Case",
        )
    else:
        action = _section(body, "Proposed Fix", "Remediation Guidance") or _table_field(
            body, "Mitigation"
        )
        acceptance = _section(body, "Acceptance Criteria", "Validation")
    location = _field(body, "Location").strip("`")
    if not _LOCATION.search(location):
        cited = _LOCATION.search(_section(body, "Evidence") or body)
        location = cited.group(1) if cited else ""
    else:
        location = _LOCATION.search(location).group(1)
    return {
        "id": finding["id"],
        "title": _prose(finding["title"], 150) or finding["id"],
        "severity": _word(_field(body, "Severity", "Risk"), _SEVERITIES) or "UNSPECIFIED",
        "confidence": _word(_field(body, "Confidence"), _CONFIDENCES),
        "location": location,
        "owner": _prose(re.sub(r"\s*\(suggested\)", "", _field(body, "Owner")), 120),
        "effort": _prose(_field(body, "Effort"), 120),
        "action": _prose(action, 400),
        "acceptance": _prose(acceptance, 300),
    }


def _actionable(finding: dict) -> bool:
    return finding["confidence"] in ("CONFIRMED", "PLAUSIBLE")


def _rank(finding: dict) -> tuple:
    severity = _SEVERITIES.index(finding["severity"]) if finding["severity"] in _SEVERITIES else 9
    return (not _actionable(finding), severity)


def _heading_block(text: str, name: str) -> str:
    """The section under a `## name…` heading only; a bold `**name**:` label (a finding's own
    residual risk, say) does not count."""
    heading = re.search(rf"(?im)^[ \t]{{0,3}}#{{2,6}}[ \t]+{re.escape(name)}\b.*$", text)
    return _block(text[heading.start() :], name) if heading else ""


def _stated_level(tier_one: str) -> tuple[str, str]:
    """The level a specialist states (CRITICAL, HIGH, MEDIUM, LOW, CLEAN or NO CHAINS, else "") and
    the sentence that goes with it: under its `### … Risk Level` heading, or on its `**… Level**:`
    field line."""
    finding = _FINDING_HEADING.search(tier_one)
    lead = tier_one[: finding.start()] if finding else tier_one
    heading = _RISK_HEADING.search(lead)
    if heading:
        text = _block(lead[heading.start() :], heading.group(1))
    else:
        field = _RISK_FIELD.search(lead)
        text = field.group(2) if field else ""
    first, _, rest = text.strip().partition("\n")
    if _LEVEL_CHOICES.match(first) and len(re.findall(_LEVEL_WORDS, first, re.I)) > 1:
        first, level = "", None  # The template's choice list, left unfilled.
    else:
        level = _LEADING_LEVEL.match(first)
        first = first[level.end() :] if level else first
    first, rest = first.strip().strip("*").strip(), rest.strip()
    # "MEDIUM (one plausible CSRF gap)": the parenthesis is the reason.
    first = re.sub(r"^\((.*)\)\.?$", r"\1", first).strip()
    if first:
        # What follows the level reads as a sentence of its own: "HIGH — one route…" → "One route…";
        # an identifier ("app.py:12 builds…") keeps its case.
        first = _sentence_case(first)
        if rest and first[-1] not in ".!?:":
            first += "."
    said = "\n".join(part for part in (first, rest) if part)
    return ((level.group(1) or level.group(2)).upper() if level else ""), said


def _overall_risk(tier_one: str, findings: list[dict], review: str = "") -> str:
    stated = _word(_field(tier_one, "Overall risk", "Risk level"), _SEVERITIES[:4])
    if not stated and review == SECURITY_REVIEW:
        level = _stated_level(tier_one)[0]
        stated = level if level in _SEVERITIES[:4] else ""
    if stated:
        return stated
    ranked = sorted((f for f in findings if _actionable(f)), key=_rank)
    worst = ranked[0]["severity"] if ranked else "LOW"
    return worst if worst in _SEVERITIES[:4] else "LOW"


def _decision(tier_one: str, risk: str, findings: list[dict]) -> str:
    stated = _word(_field(tier_one, "Decision", "Architecture decision"), _DECISIONS)
    if stated:
        return stated
    if risk in ("CRITICAL", "HIGH"):
        return "CHANGES REQUIRED"
    return "APPROVED WITH CONDITIONS" if any(map(_actionable, findings)) else "APPROVED"


_LIST_ITEM = re.compile(r"^([ \t]*)(?:\d+[.)]|[-*+])[ \t]+(.+)$")
_SUB_FIELD = re.compile(r"(?i)^\W*(?:suggested[ \t]+)?(owner|effort)\W*[:—–-][ \t]*(.+)$")


def _fix_first_list(tier_one: str, by_id: dict) -> list[dict]:
    """The top-level items of a chain analysis's `### Fix These First`, each with any Owner and Effort
    sub-item and the acceptance of the chains it names."""
    items: list[dict] = []
    indent = None
    blank = False
    for line in _heading_block(tier_one, "Fix These First").splitlines():
        item = _LIST_ITEM.match(line)
        depth = len(line.expandtabs(4)) - len(line.expandtabs(4).lstrip())
        if item and (indent is None or depth <= indent):
            indent = depth
            items.append({"text": [item.group(2)], "owner": "", "effort": ""})
        elif not line.strip():
            blank = True
            continue
        elif items and blank and not item and depth <= (indent or 0):
            break  # A paragraph after the list closes it.
        elif items:
            text = item.group(2) if item else line.strip()
            sub = _SUB_FIELD.match(text)
            if sub:
                items[-1][sub.group(1).lower()] = sub.group(2)
            else:
                items[-1]["text"].append(text)
        blank = False
    actions = []
    for item in items[:_LIST_LIMIT]:
        text = " ".join(item["text"])
        ids = list(dict.fromkeys(re.findall(r"[A-Z][A-Z0-9]*-\d+", text)))
        named = [by_id[finding_id] for finding_id in ids if finding_id in by_id]
        actions.append(
            {
                "priority": f"P{len(actions) + 1}",
                "id": ", ".join(ids),
                "action": _prose(
                    re.sub(r"^(?:\*\*)?[A-Z][A-Z0-9]*-\d+(?:\*\*)?[ \t]*[:—–-]?[ \t]*", "", text),
                    400,
                ),
                "owner": _prose(item["owner"], 120) or (named[0]["owner"] if named else ""),
                "effort": _prose(item["effort"], 120) or (named[0]["effort"] if named else ""),
                "acceptance": next((f["acceptance"] for f in named if f["acceptance"]), ""),
            }
        )
    return actions


def _actions(tier_one: str, findings: list[dict], roadmap: str = "") -> list[dict]:
    """Priority Actions rows, else the rows of the remediation roadmap in `roadmap` (a specialist's
    report) or its Fix These First list, else the CONFIRMED and PLAUSIBLE findings."""
    by_id = {finding["id"]: finding for finding in findings}
    actions = []
    rows = (
        _table(tier_one, "Priority Actions")
        or _table(roadmap, "Prioritized Remediation Roadmap")
        or _table(roadmap, "Remediation Roadmap")
    )
    for number, row in enumerate(rows, 1):
        ids = re.findall(r"[A-Z][A-Z0-9]*-\d+", _column(row, "id", "finding"))
        priority = _column(row, "priority") or f"P{number}"
        action = _column(row, "required action", "required change", "action", "change")
        # A specialist's roadmap has no action column: a row that names several findings becomes one
        # action per finding, each with its own fix, sharing the row's priority and effort.
        # Otherwise the first finding a row names ("TM-001, TM-003") fills any empty cell.
        groups = [[finding_id] for finding_id in ids] if roadmap and not action and ids else [ids]
        for group in groups:
            finding = by_id.get(group[0] if group else "", {})
            actions.append(
                {
                    "priority": priority,
                    "id": ", ".join(group),
                    "action": action or finding.get("action", ""),
                    "owner": _column(row, "suggested owner", "owner") or finding.get("owner", ""),
                    "effort": _column(row, "effort") or finding.get("effort", ""),
                    "acceptance": _column(row, "acceptance") or finding.get("acceptance", ""),
                }
            )
    if not actions and roadmap:
        actions = _fix_first_list(tier_one, by_id)
    if actions:
        return actions
    return [
        {
            "priority": f"P{number}",
            "id": finding["id"],
            "action": finding["action"],
            "owner": finding["owner"],
            "effort": finding["effort"],
            "acceptance": finding["acceptance"],
        }
        for number, finding in enumerate(
            sorted((f for f in findings if _actionable(f)), key=_rank), 1
        )
    ]


# ── Page model ───────────────────────────────────────────────────────────────


def _counts(findings: list[dict]) -> dict:
    return {
        severity: sum(1 for finding in findings if finding["severity"] == severity)
        for severity in _SEVERITIES
    }


def _chips(findings: list[dict]) -> list[str]:
    counts = _counts(findings)
    chips = [f"Findings · {len(findings)}"]
    chips += [
        f"{severity.title()} · {counts[severity]}"
        for severity in _SEVERITIES[:4]
        if counts[severity]
    ]
    confirmed = sum(1 for finding in findings if finding["confidence"] == "CONFIRMED")
    if confirmed:
        chips.append(f"Confirmed · {confirmed}")
    return chips


def _verdict_colors(verdict: str) -> tuple:
    if verdict in ("CRITICAL RISK", "HIGH RISK", "CHANGES REQUIRED"):
        return page_kit._RED, page_kit._RED_TINT
    if verdict in ("MEDIUM RISK", "APPROVED WITH CONDITIONS"):
        return _AMBER, _AMBER_TINT
    return page_kit._GREEN, page_kit._GREEN_TINT


def _sentence_case(text: str) -> str:
    """Capitalize a section that opens with an ordinary lower-case word; identifiers keep their case."""
    return text[:1].upper() + text[1:] if re.match(r"[a-z]+\b(?![_./(])", text) else text


def _place(location: str) -> str:
    return f" ({Path(location.split(':')[0]).name}:{location.split(':', 1)[1]})" if location else ""


def _finding_list(findings: list[dict]) -> str:
    ranked = sorted(findings, key=_rank)
    lines = [
        f"{_BULLET}{f['id']} · {f['severity']}{' · ' + f['confidence'] if f['confidence'] else ''}: "
        f"{f['title']}{_place(f['location'])}"
        for f in ranked[:_LIST_LIMIT]
    ]
    if len(ranked) > _LIST_LIMIT:
        lines.append(f"{len(ranked) - _LIST_LIMIT} more in the detailed report.")
    return "\n".join(lines)


def _action_list(actions: list[dict]) -> str:
    lines = []
    for action in [action for action in actions if action["action"]][:4]:
        who = "; ".join(part for part in (action["owner"], action["effort"]) if part)
        lines.append(
            f"{_BULLET}{action['priority']}{' · ' + action['id'] if action['id'] else ''}: "
            f"{_cut(action['action'], 150).rstrip('.')}.{f' ({who})' if who else ''}"
        )
    return "\n".join(lines)


def _done_when(actions: list[dict]) -> str:
    return "\n".join(
        f"{_BULLET}{action['id'] or action['priority']}: {_cut(action['acceptance'], 160)}"
        for action in actions[:4]
        if action["acceptance"]
    )


def _control_gaps(report: str) -> str:
    rows = _table(report, "Control Assessment")
    gaps = [
        f"{_BULLET}{_column(row, 'control domain', 'control', 'domain')}: "
        f"{_column(row, 'rating', 'verdict', 'status')}"
        + (f" ({_column(row, 'finding')})" if _column(row, "finding") not in ("", "-", "—") else "")
        for row in rows
        if re.search(
            r"(?i)\b(?:partial|missing|not verifiable)\b",
            _column(row, "rating", "verdict", "status"),
        )
    ]
    return "\n".join(gaps[:_LIST_LIMIT])


def _bottom_line(
    review: str, tier_one: str, verdict: str, top: dict | None, action: dict | None
) -> str:
    stated = _prose(_block(tier_one, "Risk and decision", "Risk Posture"), 900)
    if not stated and review == SECURITY_REVIEW:
        stated = _prose(_stated_level(tier_one)[1], 900) or _prose(
            _block(tier_one, "Recommended Immediate Action", "Recommended Immediate Actions"), 600
        )
    if stated:
        return re.sub(r"\s*\n\s*", " ", stated)
    if not top:
        if review == SECURITY_REVIEW and verdict not in ("LOW RISK", ""):
            return f"{verdict.capitalize()} as stated; no finding is confirmed or plausible."
        return "No material findings in the inspected scope."
    lead = f"{verdict.capitalize()}: {top['title'].rstrip('.')}{_place(top['location'])}."
    fix = f" Fix first: {action['action']}" if action and action["action"] else ""
    return lead + fix


def summary(report: str, review: str = "") -> dict:
    """The page model for a whole review: what the one-pager says, independent of layout.

    `review` (THREAT_MODEL, ARCHITECTURE_REVIEW or SECURITY_REVIEW) sets the kind of review; without it, kind()
    reads it from the report's header. It carries every key one_pager.render() reads, plus the
    review-page keys masthead, identifier, colors, chips, facts, pointer and pdf_title, and
    review_kind, verdict and findings for callers."""
    report = _colon_labels(report)
    review = review or kind(report)
    if review not in _MASTHEAD:
        raise page_kit.OnePagerError(
            "The report is not a Threat Model, an Architecture Review or a specialist security review"
        )
    head = page_kit._report_head(report)
    tier_one = _tier(report, 1) or head
    findings = [_finding_facts(finding, review) for finding in _findings(report)]
    if not findings and not _NO_MATERIAL.search(report):
        # A green page for findings the parser missed would read as a clean review.
        raise page_kit.NoFindings("The report has no structured finding to summarize")
    risk = _overall_risk(tier_one, findings, review)
    verdict = (
        _decision(tier_one, risk, findings) if review == ARCHITECTURE_REVIEW else f"{risk} RISK"
    )
    actions = _actions(tier_one, findings, report if review == SECURITY_REVIEW else "")
    ranked = sorted(findings, key=_rank)
    top = next((finding for finding in ranked if _actionable(finding)), None)
    repository = re.search(r"^# [^:\n]+:\s*(.+)$", report, re.M)
    repository = _prose(repository.group(1), 80) if repository else ""
    if repository.lower() in AGENTS:
        repository = ""  # A consolidated review is titled with its agent, not a repository.
    first = actions[0] if actions else {}
    reviewed = _field(head, "Date") or date.today().isoformat()
    # The masthead has room for a date, not a sentence; the Reviewed fact keeps the whole field.
    stamp = re.search(r"\d{4}-\d{2}-\d{2}", reviewed)
    heading = {THREAT_MODEL: "Top threats", ARCHITECTURE_REVIEW: "Design findings"}
    left = [(heading.get(review, "Top findings"), _finding_list(findings))]
    if review == ARCHITECTURE_REVIEW:
        left.append(("Control gaps", _control_gaps(report)))
    elif review == SECURITY_REVIEW:
        left.append(
            (
                "Merge recommendation",
                _sentence_case(_prose(_block(tier_one, "Merge Recommendation"), 240)),
            )
        )
        left.append(
            (
                "Escalation paths",
                _sentence_case(_prose(_block(report, "Privilege Escalation Paths"), 320)),
            )
        )
    else:
        left.append(("Crown jewels", _sentence_case(_prose(_block(report, "Crown jewels"), 360))))
        left.append(
            (
                "Attack chains",
                _sentence_case(_prose(_block(report, "Chained Attack Scenarios"), 320)),
            )
        )
    right = [("Do first", _action_list(actions))]
    if review == ARCHITECTURE_REVIEW:
        right.append(
            ("Conditions for approval", _prose(_block(report, "Decision Conditions"), 320))
        )
    right += [
        ("Done when", _done_when(actions)),
        (
            "Open questions",
            _prose(
                _block(report, "Limitations and Open Questions", "Residual Risk and Open Questions")
                # A specialist's closing `### Residual Risk` section, not a finding's own
                # `**Residual risk**:` line.
                or (_heading_block(report, "Residual Risk") if review == SECURITY_REVIEW else ""),
                300,
            ),
        ),
    ]
    masthead = _MASTHEAD[review]
    if review == SECURITY_REVIEW:
        named = _REPORT_NAME.search(head)
        name = re.sub(r"[*()]", "", named.group(1)).strip() if named else ""
        if name and not re.search(r"(?i)summary", name):
            masthead = _cut(f"{name.upper()} SUMMARY", 48)
    agent = _reviewer(head)
    return {
        "review_kind": review,
        "false_positive": False,
        "disposition": verdict,
        "verdict": verdict,
        "id": "",
        "avit": "",
        "title": repository
        or {THREAT_MODEL: "Threat model", ARCHITECTURE_REVIEW: "Architecture review"}.get(
            review, "Security review"
        ),
        "masthead": masthead,
        "identifier": stamp.group(0) if stamp else _cut(reviewed, 20),
        "colors": _verdict_colors(verdict),
        "chips": _chips(findings),
        "bottom_line": _bottom_line(review, tier_one, verdict, top, first or None),
        "facts": [
            ("Repository", repository),
            ("Scope", _prose(_field(head, "Scope"), 160)),
            ("Revision", _prose(_field(head, "Revision", "Scan / current revision"), 120)),
            (
                ("Reviewed by", _prose(agent, 80))
                if review == SECURITY_REVIEW
                else ("Design inputs", _prose(_field(head, "Design inputs"), 160) or "None")
            ),
            ("Suggested owner", first.get("owner", "")),
            ("Reviewed", reviewed),
        ],
        "findings": [finding["id"] for finding in ranked],
        "location": "",
        "code": [],
        "fix": [],
        "left": left,
        "right": right,
        "footer": "Analysis only: no code was changed and the proposed tests were not run. "
        "Ratings come from the detailed report.",
        "pointer": "Full evidence: the detailed PDF report",
        "pdf_title": f"{repository or 'Review'} {masthead.title()}",
    }


def build(report: str, review: str = "") -> bytes:
    """The one-page PDF for a whole review (`review` gives the kind)."""
    return page_kit.render(summary(report, review))


def _names_avit(report: str, avit: str) -> bool:
    """True when a finding's Original finding line names the AVIT, the line one_pager selects by."""
    number = re.compile(rf"(?<![A-Z0-9]){re.escape(avit)}(?![A-Z0-9])", re.I)
    return any(
        number.search(_field(finding["body"], "Original finding")) for finding in _findings(report)
    )


def build_page(report: str, avit: str = "", finding_id: str = "", review: str = "") -> bytes:
    """The page `threatlint one-pager` writes. A Threat Model, an Architecture Review or a
    specialist security review, or any report when `review` names its kind, gets the whole-review
    page unless a finding is named: by
    `finding_id`, or by an `avit` that a finding names. Every other report gets the Finding Review
    page."""
    review = review or kind(report)
    if review and not finding_id and not (avit and _names_avit(report, avit)):
        return build(report, review)
    return page_kit.build(report, avit, finding_id)


def main(argv: list[str] | None = None) -> int:
    """`threatlint one-pager`: the one_pager command line, with review pages and --review."""
    return page_kit.main(
        argv,
        build_page,
        description="Write the one-page PDF summary of a Finding Review, a Threat Model, an "
        "AppSec Architecture Review, or a specialist security review.",
        report_help="Finding Review, Threat Model, Architecture Review, or specialist review Markdown report",
        reviews=KINDS,
    )


if __name__ == "__main__":
    raise SystemExit(main())
