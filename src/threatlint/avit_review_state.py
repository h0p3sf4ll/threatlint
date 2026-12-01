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
    budget, shared by every investigation in one review.
    """

    output: str = field(default="", repr=False)
    redacted: int = 0
    verdict: dict = field(default_factory=dict)
    readiness: dict | None = None
    overturned: bool = False
    tuning_reason: str = ""
    followups: dict[str, int] = field(default_factory=_no_followups)
