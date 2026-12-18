"""Feature: the Workbench's copies of the report attachment-name grammar match the Python one.

The Python grammar decides which attachments a new report deletes (report_family) and which names
`threatlint avit resolve --attachment-name` accepts. The Workbench keeps its own copies: reportFamily in
web/lib/servicenow-records.cjs decides what the Workbench deletes, and reviewAttachmentName in
web/lib/avit-review.cjs produces the timestamped name it passes to `avit resolve`, and stampedReviewName in
web/lib/pending-writebacks.cjs decides which names a kept review may be retried under. This read-only test
compares the JavaScript pattern with the Python one as written, evaluates it in Python over one shared
table of names, and names the file that disagrees. The table escapes with the Workbench's own
escapeRegExp, rebuilt from its source, so a weaker escaper changes what the rebuilt pattern matches.
When one of those files is restructured, update its extraction here in the same commit.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import pytest

from threatlint import avit_resolve as ar
from threatlint import isst, one_pager, servicenow_report_names

ROOT = Path(__file__).resolve().parents[1]
RECORDS = "web/lib/servicenow-records.cjs"
REVIEW = "web/lib/avit-review.cjs"
PENDING = "web/lib/pending-writebacks.cjs"
AVIT = "AVIT0000001"
STAMPED = f"{AVIT}-threatlint-fp-review-20261104T190000123456Z"
NAMES = (
    f"{AVIT}-threatlint-fp-review.pdf",
    f"{AVIT}-threatlint-fp-review.docx",
    f"{AVIT}-threatlint-fp-review.md",
    f"{STAMPED}.pdf",
    f"{STAMPED}.docx",
    f"{STAMPED}.md",
    f"{AVIT}-threatlint-review-0123456789abcdef0123.pdf",
    f"{AVIT}-threatlint-review-0123456789abcdef0123.docx",
    f"{AVIT}-threatlint-review-0123456789abcdef0123.md",
    f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review.pdf",
    f"[ONE PAGER SUMMARY] {STAMPED}.pdf",
    f"[ONE PAGER SUMMARY] {AVIT}-threatlint-review-0123456789abcdef0123.pdf",
    f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review.docx",
    "AVIT0000002-threatlint-fp-review.pdf",
    f"{AVIT}-threatlint-fp-review-unsafe.docx",
    f"{AVIT}-threatlint-fp-review.PDF",
    f"{AVIT}-threatlint-fp-review-20261104T19000012345Z.pdf",
    f"{AVIT}-threatlint-review-0123456789abcdef012.pdf",
    f"{AVIT}-threatlint-review-0123456789ABCDEF0123.pdf",
    f"{AVIT}-threatlint-fp-review.exe",
    f"x{AVIT}-threatlint-fp-review.pdf",
    # What "[ONE PAGER SUMMARY] " would match as a character class if escapeRegExp stopped escaping [ and ].
    f"S {AVIT}-threatlint-fp-review.pdf",
)


def _source(relative: str) -> str:
    return ROOT.joinpath(*relative.split("/")).read_text(encoding="utf-8")


def _one(pattern: str, text: str, relative: str, what: str) -> str:
    found = re.findall(pattern, text, re.S)
    assert len(found) == 1, f"{relative}: {what} was not found exactly once; update this test"
    return found[0]


# The Workbench's escapeRegExp as written: reportFamily escapes the one-pager prefix and the number with it, so a
# weaker escaper turns "[ONE PAGER SUMMARY] " into a character class that matches unrelated attachment names.
ESCAPE_REGEXP = r"const escapeRegExp = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');"


def _js_escape_regexp() -> Callable[[str], str]:
    """escapeRegExp from the Workbench, rebuilt in Python from the character class in its source text."""
    text = _source(RECORDS)
    characters = _one(
        r"\nconst escapeRegExp = value => value\.replace\(/\[((?:\\.|[^\]\\])*)\]/g, '\\\\\$&'\);\n",
        text,
        RECORDS,
        "escapeRegExp",
    )
    special = set(re.sub(r"\\(.)", r"\1", characters))
    return lambda value: "".join("\\" + char if char in special else char for char in value)


def _js_report_family(number: str, escape: Callable[[str], str] = re.escape) -> re.Pattern[str]:
    """reportFamily(number) from the Workbench, rebuilt as a Python pattern from its source text.

    escape stands for the Workbench's escapeRegExp: re.escape to compare the pattern as written with the
    Python one, which escapes with re.escape, or _js_escape_regexp() to evaluate it as the Workbench does.
    """
    text = _source(RECORDS)
    prefix = _one(r"const ONE_PAGER_PREFIX = '([^'\\]*)';", text, RECORDS, "ONE_PAGER_PREFIX")
    body = _one(r"\nfunction reportFamily\(number\) \{\n(.*?)\n\}\n", text, RECORDS, "reportFamily")
    stem = _one(r"const stem = `([^`]*)`;", body, RECORDS, "reportFamily's stem")
    whole = _one(r"new RegExp\(\s*`([^`]*)`,?\s*\)", body, RECORDS, "reportFamily's RegExp")
    assert prefix == one_pager.PREFIX, f"{RECORDS}: ONE_PAGER_PREFIX differs from one_pager.PREFIX"

    def expand(template: str, values: dict[str, str]) -> str:
        expanded = template.replace("\\\\", "\\")  # The template literal's escaped backslashes.
        for placeholder, value in values.items():
            expanded = expanded.replace("${" + placeholder + "}", value)
        assert "${" not in expanded, (
            f"{RECORDS}: reportFamily uses a placeholder this test cannot read"
        )
        return expanded

    stem_pattern = expand(stem, {"escapeRegExp(number)": escape(number)})
    values = {"stem": stem_pattern, "escapeRegExp(ONE_PAGER_PREFIX)": escape(prefix)}
    return re.compile(expand(whole, values))


def test_given_the_workbench_escaper_when_read_then_it_is_written_as_today():
    written = ESCAPE_REGEXP in _source(RECORDS).splitlines()
    assert written, (
        f"{RECORDS} escapeRegExp changed; reportFamily escapes the one-pager prefix with it and decides "
        "which attachments the Workbench deletes, so check every NAMES row and update this test"
    )


def test_given_the_workbench_report_family_when_read_then_it_is_the_python_pattern_anchored():
    # A fixed list of names cannot catch a widened pattern, so the two are compared as written.
    assert _js_report_family(AVIT).pattern == "^(?:" + ar.report_family(AVIT).pattern + ")$", (
        f"{RECORDS} reportFamily is no longer written as the Python report_family; it decides which "
        "attachments the Workbench deletes, so change both together"
    )


@pytest.mark.parametrize("name", NAMES)
def test_given_a_report_name_when_both_report_families_read_it_then_they_agree(name):
    python = bool(ar.report_family(AVIT).fullmatch(name))
    # Escaped with the Workbench's own escapeRegExp, so a weaker escaper changes what this pattern matches.
    workbench = bool(_js_report_family(AVIT, _js_escape_regexp()).search(name))
    assert workbench is python, (
        f"{RECORDS} reportFamily and the Python report_family disagree about {name!r}"
    )


def _workbench_review_name(avit: str, micros: int) -> str:
    """reviewAttachmentName(avit) at one microsecond, following the lines the test reads from its source."""
    text = _source(REVIEW)
    body = _one(
        r"\nfunction reviewAttachmentName\(avit\) \{\n(.*?)\n\}\n",
        text,
        REVIEW,
        "reviewAttachmentName",
    )
    for line in (
        ".toISOString()",
        ".replace(/[-:.]/g, '')",
        ".slice(0, -1);",
        "String(lastAttachmentMicros % 1000n).padStart(3, '0');",
        "return `${avit}-threatlint-fp-review-${milliseconds}${remainder}Z.pdf`;",
    ):
        assert line in body, (
            f"{REVIEW} reviewAttachmentName no longer has {line!r}; check that the names it "
            "produces are still accepted by the Python grammar, then update this test"
        )
    moment = datetime.fromtimestamp(micros // 1000 / 1000, tz=timezone.utc)
    iso = moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"
    milliseconds = re.sub(r"[-:.]", "", iso)[:-1]
    return f"{avit}-threatlint-fp-review-{milliseconds}{micros % 1000:03d}Z.pdf"


@pytest.mark.parametrize("micros", [1_793_818_800_123_456, 1_767_225_600_000_000])
def test_given_a_workbench_review_name_when_python_reads_it_then_it_is_an_accepted_report(micros):
    name = _workbench_review_name(AVIT, micros)
    accepted = servicenow_report_names.fp_review_pattern(AVIT).fullmatch(name)
    assert accepted and accepted["stamp"], (
        f"{REVIEW} produces {name!r}, which avit resolve --attachment-name refuses or reads unstamped"
    )
    match = isst._REPORT.fullmatch(name)
    assert match and match.group(1) == AVIT, f"{REVIEW} produces {name!r}, which isst refuses"
    assert ar.report_family(AVIT).fullmatch(name), (
        f"{REVIEW} produces {name!r} outside report_family"
    )


def _js_kept_review_name(avit: str) -> re.Pattern[str]:
    """stampedReviewName's pattern from web/lib/pending-writebacks.cjs, rebuilt in Python from its source text."""
    body = _one(
        r"\nfunction stampedReviewName\(avit, name\) \{\n(.*?)\n\}\n",
        _source(PENDING),
        PENDING,
        "stampedReviewName",
    )
    template = _one(r"new RegExp\(`([^`]*)`\)", body, PENDING, "stampedReviewName's RegExp")
    # The template literal's escaped backslashes; avit is a checked AVIT number, so it needs no escaping.
    return re.compile(template.replace("\\\\", "\\").replace("${avit}", avit))


@pytest.mark.parametrize(
    "name",
    NAMES + tuple(_workbench_review_name(AVIT, micros) for micros in (1_793_818_800_123_456, 0)),
)
def test_given_a_report_name_when_the_kept_review_store_reads_it_then_it_agrees_with_python(name):
    # A kept review is retried with --unless-newer-report, which needs a stamped PDF name; the store refuses others.
    accepted = servicenow_report_names.fp_review_pattern(AVIT).fullmatch(name)
    python = bool(accepted and accepted["stamp"] and name.endswith(".pdf"))
    assert bool(_js_kept_review_name(AVIT).search(name)) is python, (
        f"{PENDING} stampedReviewName and the Python stamped review name disagree about {name!r}; "
        "a review it refuses is not kept, and one it accepts must be accepted by avit resolve"
    )
