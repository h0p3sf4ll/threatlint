"""Threatlint report attachment names on ServiceNow records.

report_family is every name a new report replaces by deletion; it is deliberately wider than the names
`threatlint avit resolve` accepts for a new report.
"""

from __future__ import annotations

import re

from threatlint import one_pager


def report_family(number: str) -> re.Pattern[str]:
    """Every Threatlint report file for one AVIT or ticket number: the PDF (or earlier Word) or Markdown report and its
    one-page summary.

    Covers AVIT reports ({AVIT}-threatlint-fp-review[-<timestamp>].pdf|.docx) and Workbench reviews
    ({number}-threatlint-review-<fingerprint>.pdf|.docx|.md). ServiceNow cannot overwrite an attachment,
    so a new report replaces this whole family by deletion before upload.
    """
    stem = rf"{re.escape(number)}-threatlint-(?:fp-review(?:-\d{{8}}T\d{{12}}Z)?|review-[0-9a-f]{{20}})"
    return re.compile(rf"{stem}\.(?:pdf|docx|md)|{re.escape(one_pager.PREFIX)}{stem}\.pdf")
