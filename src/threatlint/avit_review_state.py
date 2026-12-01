"""The typed state of one headless AVIT review (avit_headless._review_one).

Pure: standard library only, and no import of any other Threatlint module. The review's stages read and write one
ReviewState, so the text that is rendered, attached and written back has exactly one owner.
"""

from __future__ import annotations

from dataclasses import dataclass, field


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
