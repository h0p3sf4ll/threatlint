"""Threatlint report attachment names on ServiceNow records.

An AVIT review is attached as {AVIT}-threatlint-fp-review[-<UTC stamp>].pdf|.docx: fp_review_name
produces it and fp_review_pattern accepts it. report_family is every name a new report replaces by
deletion; it is deliberately wider than the names a new review may have.

The Workbench keeps its own copies (reportFamily in web/lib/servicenow-records.cjs, reviewAttachmentName
in web/lib/avit-batch.cjs); tests/test_report_name_drift.py fails when they disagree with these.
"""

from __future__ import annotations

import re
from datetime import datetime

from threatlint import one_pager, report_document

FP_REVIEW_STEM = "-threatlint-fp-review"
_STAMP = r"\d{8}T\d{12}Z"  # %Y%m%dT%H%M%S%fZ: date, time and microseconds.


def report_family(number: str) -> re.Pattern[str]:
    """Every Threatlint report file for one AVIT or ticket number: the PDF (or earlier Word) or Markdown report and its
    one-page summary.

    Covers AVIT reports ({AVIT}-threatlint-fp-review[-<timestamp>].pdf|.docx) and Workbench reviews
    ({number}-threatlint-review-<fingerprint>.pdf|.docx|.md). ServiceNow cannot overwrite an attachment,
    so a new report replaces this whole family by deletion before upload.
    """
    # Both families share "-threatlint-"; the fp-review rest of FP_REVIEW_STEM holds no regex syntax.
    fp_review = FP_REVIEW_STEM.removeprefix("-threatlint-")
    stem = rf"{re.escape(number)}-threatlint-(?:{fp_review}(?:-{_STAMP})?|review-[0-9a-f]{{20}})"
    return re.compile(rf"{stem}\.(?:pdf|docx|md)|{re.escape(one_pager.PREFIX)}{stem}\.pdf")


def fp_review_pattern(number: str | None = None) -> re.Pattern[str]:
    """An AVIT review attachment name, for one AVIT or any; groups `number` and `stamp` (None when unstamped)."""
    owner = r"AVIT\d{7,15}" if number is None else re.escape(number)
    return re.compile(
        rf"(?P<number>{owner}){re.escape(FP_REVIEW_STEM)}(?:-(?P<stamp>{_STAMP}))?"
        rf"\.{report_document.EXTENSIONS}"
    )


def fp_review_name(number: str, extension: str, stamp: datetime | None = None) -> str:
    """The attachment name for an AVIT review, stamped with a UTC moment when given; the extension is not checked."""
    suffix = f"-{stamp:%Y%m%dT%H%M%S%fZ}" if stamp is not None else ""
    return f"{number}{FP_REVIEW_STEM}{suffix}.{extension}"
