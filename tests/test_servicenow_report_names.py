"""Feature: every Threatlint report attachment-name rule lives in servicenow_report_names.

report_family decides which earlier attachments a new report deletes. The acceptance table in
test_servicenow_request_shapes.py and the Workbench drift test in test_report_name_drift.py pin what
each rule accepts; this file specifies where the rules live and how they relate.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

import pytest

from threatlint import servicenow_report_names as names


def test_given_avit_resolve_when_report_family_is_imported_from_it_then_it_is_the_moved_function():
    from threatlint import avit_resolve
    from threatlint.avit_resolve import report_family

    assert report_family is names.report_family
    assert avit_resolve.report_family is names.report_family


AVIT = "AVIT0000001"
STAMP = "20261104T190000123456Z"


def test_given_an_unstamped_review_name_when_any_avit_pattern_reads_it_then_the_number_is_captured():
    match = names.fp_review_pattern().fullmatch(f"{AVIT}-threatlint-fp-review.pdf")
    assert (match["number"], match["stamp"]) == (AVIT, None)


def test_given_a_stamped_review_name_when_read_then_the_stamp_is_captured():
    match = names.fp_review_pattern(AVIT).fullmatch(f"{AVIT}-threatlint-fp-review-{STAMP}.docx")
    assert (match["number"], match["stamp"]) == (AVIT, STAMP)


@pytest.mark.parametrize(
    "name",
    [
        f"{AVIT}-threatlint-fp-review.md",
        f"{AVIT}-threatlint-fp-review-unsafe.docx",
        f"{AVIT}-threatlint-fp-review.PDF",
        f"{AVIT}-threatlint-fp-review-20261104T19000012345Z.pdf",
        f"{AVIT}-threatlint-review-0123456789abcdef0123.pdf",
        f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review.pdf",
        "AVIT000001-threatlint-fp-review.pdf",
        "AVIT0000000000000001-threatlint-fp-review.pdf",
        f"{AVIT}-threatlint-fp-review.pdf\n",
    ],
)
def test_given_a_name_outside_the_review_grammar_when_read_then_no_pattern_matches(name):
    assert names.fp_review_pattern().fullmatch(name) is None
    assert names.fp_review_pattern(AVIT).fullmatch(name) is None


def test_given_another_avits_review_when_read_for_one_avit_then_it_does_not_match():
    other = f"AVIT0000002-threatlint-fp-review-{STAMP}.pdf"
    assert names.fp_review_pattern(AVIT).fullmatch(other) is None
    assert names.fp_review_pattern().fullmatch(other)["number"] == "AVIT0000002"


def test_given_a_number_with_regex_syntax_when_a_pattern_is_built_then_it_is_matched_literally():
    assert (
        names.fp_review_pattern("AVIT.000001").fullmatch("AVITx000001-threatlint-fp-review.pdf")
        is None
    )


# report_family as it is written today, byte for byte: the Workbench copy in web/lib/servicenow-records.cjs
# is compared with it, so a respelling here is a change to review there too.
FAMILY_PATTERN = (
    r"AVIT0000001-threatlint-(?:fp-review(?:-\d{8}T\d{12}Z)?|review-[0-9a-f]{20})\.(?:pdf|docx|md)"
    r"|\[ONE\ PAGER\ SUMMARY\]\ AVIT0000001-threatlint-(?:fp-review(?:-\d{8}T\d{12}Z)?"
    r"|review-[0-9a-f]{20})\.pdf"
)


def test_given_an_avit_when_its_report_family_is_built_then_the_pattern_is_the_recorded_literal():
    assert names.report_family(AVIT).pattern == FAMILY_PATTERN


def test_given_the_fp_review_stem_when_report_family_inserts_its_rest_unescaped_then_it_is_literal():
    # report_family puts the rest of FP_REVIEW_STEM into its pattern without re.escape, to keep the pinned
    # text above; this holds its comment that the rest holds no regex syntax. re.escape also escapes a
    # hyphen, which is literal outside a character class, so the rest may hold hyphens and nothing else.
    assert names.FP_REVIEW_STEM.startswith("-threatlint-")
    inserted = names.FP_REVIEW_STEM.removeprefix("-threatlint-")
    assert inserted and re.escape(inserted.replace("-", "")) == inserted.replace("-", "")
    # The pattern holds that rest verbatim, so the escape check above is about the text it really matches.
    assert f"-threatlint-(?:{inserted}(?:-" in names.report_family(AVIT).pattern


def test_given_a_number_and_extension_when_a_name_is_produced_then_it_is_the_fixed_name():
    assert names.fp_review_name(AVIT, "pdf") == f"{AVIT}-threatlint-fp-review.pdf"
    assert names.fp_review_name(AVIT, "docx") == f"{AVIT}-threatlint-fp-review.docx"


def test_given_a_utc_moment_when_a_name_is_produced_then_it_carries_a_microsecond_stamp():
    moment = datetime(2026, 11, 4, 19, 0, 0, 123456, tzinfo=timezone.utc)
    assert names.fp_review_name(AVIT, "pdf", moment) == f"{AVIT}-threatlint-fp-review-{STAMP}.pdf"
    midnight = datetime(2026, 1, 2, tzinfo=timezone.utc)
    assert names.fp_review_name(AVIT, "pdf", midnight).endswith("-20260102T000000000000Z.pdf")


def test_given_an_unsupported_extension_when_a_name_is_produced_then_it_is_not_refused_there():
    # The pinned refusal "The AVIT report attachment name is invalid" stays the only one a user sees.
    assert names.fp_review_name(AVIT, "md") == f"{AVIT}-threatlint-fp-review.md"


@pytest.mark.parametrize("number", ["AVIT0000001", "AVIT000000095938462", "AVIT123456789012345"])
@pytest.mark.parametrize("extension", ["pdf", "docx"])
@pytest.mark.parametrize(
    "stamp",
    [
        None,
        datetime(2026, 11, 4, 19, 0, 0, 123456, tzinfo=timezone.utc),
        datetime(1999, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc),
        datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
    ],
)
def test_given_any_produced_review_name_when_read_then_every_acceptor_and_the_family_take_it(
    number, extension, stamp
):
    name = names.fp_review_name(number, extension, stamp)
    for pattern in (names.fp_review_pattern(number), names.fp_review_pattern()):
        match = pattern.fullmatch(name)
        assert match and match["number"] == number
        assert match["stamp"] == (None if stamp is None else f"{stamp:%Y%m%dT%H%M%S%fZ}")
    assert names.report_family(number).fullmatch(name)
