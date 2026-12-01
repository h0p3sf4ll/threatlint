"""The typed state of one headless AVIT review (avit_headless._review_one).

Pure: standard library only, and no import of any other Threatlint module. The review's stages read and write one
ReviewState, so the text that is rendered, attached and written back has exactly one owner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ReviewPlan:
    """What the prepare stage settles before the first model call; no later stage changes it.

    item carries the scanner snippet location found in the checkout. source is the AVIT evidence plus the rule
    source, which redaction also reads. The ticket text, prompt and repository target are left out of repr.
    """

    avit: str
    item: dict = field(repr=False)
    kind: str
    work: str
    repo: Path
    target: dict = field(repr=False)
    source: str = field(repr=False)
    rule_base: str = field(repr=False)
    prompt: str = field(repr=False)
    prepare_fix: bool
    file_path: str
    evidence_target: dict = field(repr=False)


def _no_followups() -> dict[str, int]:
    return {"evidence": 0, "patch": 0}


@dataclass(slots=True)
class ReviewState:
    """What the review has established so far; each stage updates it in place.

    output is the sanitized report that will be rendered and written back. redacted counts the credential values
    removed from every sanitized draft, discarded revisions included. followups is the evidence and patch follow-up
    budget, shared by every investigation in one review. output and readiness (whose prompt quotes the draft and
    cited checkout source) are left out of repr.
    """

    output: str = field(default="", repr=False)
    redacted: int = 0
    verdict: dict = field(default_factory=dict)
    readiness: dict | None = field(default=None, repr=False)
    overturned: bool = False
    # Owned by avit_headless._repair_tuning, which clears it first; _write_back may then replace it.
    tuning_reason: str = ""
    followups: dict[str, int] = field(default_factory=_no_followups)


@dataclass(frozen=True, slots=True)
class WriteBack:
    """What ServiceNow write-back reported: whether cmd_resolve completed, a blocked triage, a Semgrep follow-up, the
    attachment name.

    resolved is completion as write-back left it. The fix-PR stage can still clear it, so the outcome always takes
    completion from the fix-PR stage, never from here.
    """

    resolved: bool
    triage_reason: str
    scanner_error: str
    attachment_name: str


def scanner_status(completed: bool, tuning_reason: str, wb: WriteBack) -> dict[str, str]:
    """The Semgrep status of a review, from completion as it stands after the fix-PR stage."""
    if wb.scanner_error:
        return {"status": "semgrep_followup", "reason": wb.scanner_error}
    if completed and tuning_reason:
        return {"status": "rule_not_tuned", "reason": tuning_reason}
    if wb.triage_reason:
        return {"status": "triage_blocked", "reason": wb.triage_reason}
    return {}


def review_outcome(
    plan: ReviewPlan,
    state: ReviewState,
    wb: WriteBack,
    completed: bool,
    pull_request: dict | None,
    *,
    report_bytes: bytes,
    summary_bytes: bytes,
) -> dict:
    """One review's outcome; only PUBLIC_OUTCOME_KEYS of it are ever printed."""
    verdict = state.verdict
    readiness = state.readiness
    return {
        "avit": plan.avit,
        "disposition": verdict["disposition"],
        "completed": completed,
        "kind": plan.kind,
        **scanner_status(completed, state.tuning_reason, wb),
        **({"pull_request": pull_request} if pull_request else {}),
        **(
            {"closed": True}
            if verdict["disposition"] == "FALSE POSITIVE" and (completed or wb.scanner_error)
            else {}
        ),
        **({"triage_reason": wb.triage_reason} if wb.triage_reason else {}),
        "unverified": bool(
            verdict.get("unverified") or (readiness and readiness.get("unverified"))
        ),
        "decision_basis": verdict.get("decision_basis", ""),
        "attachment_name": wb.attachment_name,
        "report_bytes": report_bytes,
        "summary_bytes": summary_bytes,
    }


# Explicit allowlist: never serialize report contents, source excerpts, tokens, or binary attachments.
PUBLIC_OUTCOME_KEYS = (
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


def public_outcome(outcome: dict) -> dict:
    """The printable part of one outcome: its PUBLIC_OUTCOME_KEYS, in that order, absent keys omitted."""
    return {key: outcome[key] for key in PUBLIC_OUTCOME_KEYS if key in outcome}
