"""Feature: the one-page summary keeps every page model and every PDF byte while its builder is reshaped.

Each golden under tests/fixtures/py-one-pager-pages records, for one report shape, the page model
that summary() returns (as JSON), its key order, the decompressed content stream with one PDF
operator per line, and the /Info dictionary that carries the PDF title. Report text comes from
findings, tickets and model output, which are untrusted, so one case is hostile: parentheses,
backslashes and PDF operators in the title, the location, the code, the disposition and (since
fe89a55) the chip and fact values: severity, confidence, decision basis, effort and scanner rule.
Severity and confidence keep only their first word, so their operators never reach the page. A
carriage return is in the location only, on purpose: the location is drawn as written, while the
title passes through _prose, which turns a carriage return into a space. One case has a disposition
long enough that the chips start on the row below the badge. Today is fixed, so an undated review
draws the same page on every day, and every fixture is read with its line endings normalised.
"""

from __future__ import annotations

import ast
import datetime
import json
import re
import zlib
from pathlib import Path

import pytest

from threatlint import one_pager

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
GOLDENS = FIXTURES / "py-one-pager-pages"
MD_TO_PDF = ROOT / "src" / "threatlint" / "data" / "scripts" / "md_to_pdf.py"
AVIT = "AVIT000000000000001"
GOLDEN_DAY = (2026, 11, 29)
CR = chr(13)
BACKSLASH = chr(92)


class _GoldenDay(datetime.date):
    """datetime.date whose today() is the day the goldens were drawn."""

    @classmethod
    def today(cls):
        return cls(*GOLDEN_DAY)


@pytest.fixture(autouse=True)
def golden_day(monkeypatch):
    """The one-pager dates an undated review with date.today(); fix today for every scenario."""
    monkeypatch.setattr(one_pager, "date", _GoldenDay)


def _read(path: Path) -> str:
    return path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")


EXAMPLE = _read(ROOT / "web" / "examples" / "fp-review.md")
LIVE_SHAPE = _read(FIXTURES / "one-pager-live-shape.md")
STRESS = _read(FIXTURES / "one-pager-stress.md")

CONSERVATIVE = """# Finding Review: Synthetic Billing Service

**Status**: SYNTHETIC FIXTURE for one-pager characterisation tests

## TIER 2 - DETAILED FINDINGS

#### [FP-001] - Refund handler trusts a client-supplied amount

**Original finding**: AVIT000000000000002; synthetic.trusted-amount; Semgrep 1.99; billing/refund.py:30
**Disposition**: TRUE POSITIVE
**Severity**: MEDIUM
**Decision basis**: CONSERVATIVE DEFAULT
**Owner**: Billing engineering (suggested)
**Effort**: Small; one handler and one regression test

**Finding and impact**: The refund handler reads the amount from the request body. An attacker can
request a refund larger than the original charge and move money out of the merchant account.

**Evidence**: Synthetic `billing/refund.py:28-30`:

```python
amount = request.json["amount"]
refund(order, amount)
```

**Assessment and alternative interpretation**: The inspected code never compares the amount with
the order total.

**Blocking Evidence**: Whether an upstream gateway caps the amount was not inspected.

**Proposed Fix**: Read the refundable amount from the stored order and reject any request above it.

**Regression Tests**: A refund above the order total is rejected with a client error.

**Acceptance Criteria**: Every refund is capped at the stored order total.
"""

FALSE_POSITIVE_WITHOUT_SAFE_TEXT = """# Finding Review: Synthetic Build Tools

## TIER 2 - DETAILED FINDINGS

#### [FP-001] - Scanner flags a constant command list

**Original finding**: synthetic.command-injection; tools/build.py:7
**Disposition**: FALSE POSITIVE
**Severity**: LOW
**Confidence**: CONFIRMED

**Assessment and alternative interpretation**: The command is a literal list with no caller input.

**Proposed Tuning**: Exclude literal argument lists from the rule.
"""

AMBIGUOUS = """# Finding Review: Synthetic Storage Service

**Date**: 2026-10-17
**Risk and decision**: An attacker who controls the name can write outside the upload folder.

## TIER 2 - DETAILED FINDINGS

#### [FP-003] - Upload path may escape the storage folder

**Disposition**: AMBIGUOUS
**Severity**: High.
**Confidence**: PLAUSIBLE
**Location**: `storage/upload.py:52`
**Semgrep rule**: `synthetic.path-traversal`

**Finding and impact**: The upload handler joins a caller-supplied name to the storage root.

**Exploit path**: A name such as ../../etc/cron.d/job is joined without normalisation.

**Proposed fix patch**:

```diff
--- a/storage/upload.py
+++ b/storage/upload.py
-path = root / name
+path = safe_join(root, name)
```

**Acceptance Criteria**: A name with a parent segment is rejected.
"""

HOSTILE_TITLE = "a) Tj ET BT /F1 99 Tf (b " + BACKSLASH + " c"
HOSTILE_LOCATION = "src/a.py:10" + CR + ") Tj ET BT (x"
HOSTILE_DISPOSITION = "TRUE POSITIVE) /S /JavaScript (X"
# The values the chips and the facts grid carry: each closes the string and adds operators, or puts a
# backslash before a parenthesis. The scanner rule is read from its own field, which the one-pager uses
# when the original finding names no rule.
HOSTILE_SEVERITY = "CRITICAL) Tj ET BT /F1 99 Tf (S"
HOSTILE_CONFIDENCE = "CONFIRMED" + BACKSLASH + ") Tj (C"
HOSTILE_BASIS = "MANUAL) Tj ET (B " + BACKSLASH + "(b"
HOSTILE_EFFORT = "Small) Tj ET BT /F3 99 Tf (E " + BACKSLASH + "(e"
HOSTILE_RULE = "synthetic.rule) Tj ET (R " + BACKSLASH + "(r"
HOSTILE = f"""# Finding Review: Synthetic (PDF) {BACKSLASH} Service

## TIER 2 - DETAILED FINDINGS

#### [FP-001] - {HOSTILE_TITLE}

**Original finding**: AVIT000000000000666; {HOSTILE_LOCATION}
**Semgrep rule**: {HOSTILE_RULE}
**Disposition**: {HOSTILE_DISPOSITION}
**Severity**: {HOSTILE_SEVERITY}
**Confidence**: {HOSTILE_CONFIDENCE}
**Decision basis**: {HOSTILE_BASIS}
**Owner**: Team (x) {BACKSLASH} y (suggested)
**Effort**: {HOSTILE_EFFORT}

**Finding and impact**: An attacker can close the string with ) Tj and draw text such as (PAID)
on the page.

**Evidence**: Synthetic `src/a.py:9-10`:

```python
cmd = "{BACKSLASH}) Tj ET (" + name
draw(cmd)
```

**Proposed fix patch**:

```diff
-cmd = "{BACKSLASH}) Tj ET (" + name
+cmd = name.replace("(", "{BACKSLASH}{BACKSLASH}(")
```

**Proposed Fix**: Escape every parenthesis and backslash before drawing.
"""


def _long_disposition(extra: int) -> str:
    """CONSERVATIVE with a disposition of TRUE POSITIVE and `extra` characters in parentheses."""
    line = "**Disposition**: TRUE POSITIVE\n"
    assert line in CONSERVATIVE
    return CONSERVATIVE.replace(line, f"**Disposition**: TRUE POSITIVE ({'x' * extra})\n")


def _chip_room(report: str) -> float:
    """The width beside this page's verdict badge that _header gave the chips before a long disposition
    moved them to the next row."""
    badge = one_pager._encode(one_pager.summary(report)["disposition"])
    badge_width = one_pager._spaced_width(badge, "B", 9.4, 0.6) + 22
    return one_pager._PAGE_W - one_pager._RIGHT - (one_pager._LEFT + badge_width + 9) - 16


def _first_extra_leaving_no_room() -> int:
    """The fewest extra characters for which the badge leaves the chips a negative width: the shortest
    disposition that made build divide by zero before the chips moved to the next row."""
    return next(extra for extra in range(400) if _chip_room(_long_disposition(extra)) < 0)


# Case name -> (report, avit, finding id).
CASES = {
    "fp-review-fp-001": (EXAMPLE, "", "FP-001"),
    "fp-review-fp-002": (EXAMPLE, "", "FP-002"),
    "live-shape": (LIVE_SHAPE, AVIT, ""),
    "stress": (STRESS, AVIT, ""),
    "conservative-prose-fix": (CONSERVATIVE, "", ""),
    "false-positive-without-safe-text": (FALSE_POSITIVE_WITHOUT_SAFE_TEXT, "", ""),
    "ambiguous": (AMBIGUOUS, "", ""),
    "hostile": (HOSTILE, "", ""),
    "long-disposition": (_long_disposition(_first_extra_leaving_no_room()), "", ""),
}

COMMON_KEYS = [
    "false_positive",
    "disposition",
    "id",
    "title",
    "avit",
    "severity",
    "confidence",
    "basis",
    "owner",
    "effort",
    "repository",
    "location",
    "rule",
    "reviewed",
    "code",
]


def _pdf_parts(pdf: bytes) -> tuple[str, str]:
    """The decompressed content stream and the /Info dictionary, decoded from WinAnsi."""
    stream = zlib.decompress(re.search(rb"stream\n(.*?)\nendstream", pdf, re.S).group(1))
    info = re.search(rb"\d+ 0 obj\n(<< /Title .*?)\nendobj\n", pdf, re.S).group(1)
    return stream.decode("cp1252"), info.decode("cp1252")


def _operators(line: str) -> list[str]:
    """One content-stream line split after each PDF operator; a string operand stays whole."""
    parts: list[str] = []
    current: list[str] = []
    for token in re.findall(r"\((?:\\.|[^\\)])*\)|\S+", line):
        current.append(token)
        if re.fullmatch(r"[A-Za-z*'\"]+", token):
            parts.append(" ".join(current))
            current = []
    if current:
        parts.append(" ".join(current))
    return parts


def _joined(operators: list[list[str]]) -> str:
    return "\n".join(" ".join(line) for line in operators)


def _record(report: str, avit: str, finding_id: str) -> dict:
    page = one_pager.summary(report, avit, finding_id)
    stream, info = _pdf_parts(one_pager.render(page))
    operators = [_operators(line) for line in stream.split("\n")]
    assert _joined(operators) == stream, "the operator split must give back the stream exactly"
    return {
        "keys": list(page),
        "page": json.loads(json.dumps(page)),
        "info": info,
        "stream": operators,
    }


def _golden(case: str) -> dict:
    return json.loads(_read(GOLDENS / f"{case}.json"))


def _content_stream(pdf: bytes) -> bytes:
    return zlib.decompress(re.search(rb"stream\n(.*?)\nendstream", pdf, re.S).group(1))


# -- Goldens: the page model and every content-stream byte, per report shape ------------------------


@pytest.mark.parametrize("case", sorted(CASES))
def test_given_each_report_shape_when_summarised_and_drawn_then_page_stream_and_title_are_golden(
    case,
):
    report, avit, finding_id = CASES[case]
    expected = _golden(case)
    actual = _record(report, avit, finding_id)
    assert actual["keys"] == expected["keys"]
    assert actual["page"] == expected["page"]
    assert actual["info"] == expected["info"]
    assert actual["stream"] == expected["stream"]
    pdf = one_pager.build(report, avit, finding_id)
    assert _content_stream(pdf) == _joined(expected["stream"]).encode("cp1252")


@pytest.mark.parametrize("case", sorted(CASES))
def test_given_a_golden_when_read_then_it_is_ascii_with_one_operator_per_line(case):
    text = (GOLDENS / f"{case}.json").read_bytes()
    assert text.isascii() and b"\r" not in text
    for line in _golden(case)["stream"]:
        assert all(_operators(part) == [part] for part in line)


# -- Key order: 15 common keys, then the verdict's own --------------------------------------------


def test_given_a_true_positive_when_summarised_then_the_keys_are_the_common_ones_then_its_own():
    page = one_pager.summary(EXAMPLE, finding_id="FP-001")
    assert list(page) == COMMON_KEYS + [
        "bottom_line",
        "left",
        "fix",
        "fix_kind",
        "right",
        "footer",
    ]


def test_given_a_false_positive_when_summarised_then_it_has_the_same_keys_without_fix_kind():
    page = one_pager.summary(EXAMPLE, finding_id="FP-002")
    assert list(page) == COMMON_KEYS + ["bottom_line", "left", "fix", "right", "footer"]


# -- Verdict routing: only a disposition that starts with FALSE says no code change is needed -------

_FALSE_FOOTER = (
    "No vulnerability was confirmed. Any scanner suppression requires validated fixtures and "
    "scanner-owner approval."
)
_TRUE_FOOTER = "Analysis only: no code was changed and the proposed tests were not run."


def _with_disposition(disposition: str | None) -> str:
    line = "**Disposition**: TRUE POSITIVE\n"
    assert line in CONSERVATIVE
    return CONSERVATIVE.replace(line, f"**Disposition**: {disposition}\n" if disposition else "")


@pytest.mark.parametrize(
    ("disposition", "false_positive"),
    [
        ("FALSE POSITIVE", True),
        ("False positive (scanner)", True),
        ("AMBIGUOUS", False),
        ("TRUE POSITIVE", False),
        (None, False),
    ],
)
def test_given_a_disposition_when_summarised_then_only_false_ones_get_the_false_positive_page(
    disposition, false_positive
):
    page = one_pager.summary(_with_disposition(disposition))
    assert page["false_positive"] is false_positive
    if false_positive:
        assert page["footer"] == _FALSE_FOOTER and page["fix"] == []
        assert "fix_kind" not in page
    else:
        assert page["footer"] == _TRUE_FOOTER and "fix_kind" in page
    if disposition is None:
        assert page["disposition"] == "REPORTED FINDING"


# -- Escaping: untrusted text reaches PDF operators only as escaped string operands ----------------


@pytest.mark.parametrize(
    ("raw", "escaped"),
    [
        (b"plain", b"(plain)"),
        (b"a(b", b"(a\\(b)"),
        (b"a)b", b"(a\\)b)"),
        (b"a\\b", b"(a\\\\b)"),
        (b"a\rb", b"(ab)"),
        (b"\\) Tj ET (", b"(\\\\\\) Tj ET \\()"),
    ],
)
def test_given_a_byte_string_when_made_a_pdf_literal_then_backslash_and_parentheses_are_escaped(
    raw, escaped
):
    assert one_pager._literal(raw) == escaped


def test_given_a_hostile_location_when_drawn_then_it_is_one_escaped_operand_without_the_cr():
    stream = _content_stream(one_pager.build(HOSTILE))
    lines = [line for line in stream.split(b"\n") if b"src/a.py:10" in line]
    assert lines == [
        b"BT /F2 8.30 Tf 0.110 0.150 0.130 rg 0.00 Tc 222.67 577.39 Td "
        b"(src/a.py:10\\) Tj ET BT \\(x) Tj ET"
    ]
    assert b"\r" not in stream


def test_given_a_hostile_title_and_code_when_drawn_then_each_stays_one_escaped_operand():
    stream = _content_stream(one_pager.build(HOSTILE))
    assert b" Td (A\\) Tj ET BT /F1 99 Tf \\(b \\\\ c) Tj ET\n" in stream
    assert b' Td (cmd = "\\\\\\) Tj ET \\(" + name) Tj ET\n' in stream


def test_given_hostile_chip_and_fact_values_when_drawn_then_each_is_one_escaped_operand():
    page = one_pager.summary(HOSTILE)
    stream = _content_stream(one_pager.build(HOSTILE))
    # Severity and confidence keep only their first word, so their operators never reach the page.
    assert (page["severity"], page["confidence"]) == ("CRITICAL", "CONFIRMED")
    for drawn in (
        b"(Severity \xb7 CRITICAL)",
        b"(Confidence \xb7 CONFIRMED)",
        b"(Manual\\) tj et \\(b \\\\\\(b)",  # The decision basis chip.
        b"(synthetic.rule\\) Tj ET \\(R \\\\\\(r)",  # The scanner rule fact.
        b"(Small\\) Tj ET BT /F3 99 Tf \\(E \\\\\\(e)",  # The effort fact.
    ):
        assert re.fullmatch(rb"\((?:\\.|[^\\()])*\)", drawn), drawn
        lines = [line for line in stream.split(b"\n") if drawn in line]
        text_op = rb"BT /F[123] [\d.]+ Tf [\d.]+ [\d.]+ [\d.]+ rg [\d.]+ Tc [\d.]+ [\d.]+ Td "
        assert len(lines) == 1 and re.fullmatch(text_op + re.escape(drawn) + rb" Tj ET", lines[0])
    for raw in (HOSTILE_SEVERITY, HOSTILE_CONFIDENCE, HOSTILE_EFFORT, HOSTILE_RULE):
        assert raw.split(" ", 1)[1].encode("cp1252") not in stream, raw


_STRING = rb"\((?:\\.|[^\\)])*\)"
_CANVAS_OPS = (
    rb"BT /F[123] [\d.]+ Tf [\d.]+ [\d.]+ [\d.]+ rg [\d.]+ Tc [\d.]+ [\d.]+ Td \(\) Tj ET",
    rb"[\d.]+ [\d.]+ [\d.]+ rg [\d.]+ [\d.]+ [\d.]+ [\d.]+ re f",
    rb"[\d.]+ [\d.]+ [\d.]+ RG [\d.]+ w [\d.]+ [\d.]+ [\d.]+ [\d.]+ re S",
)


@pytest.mark.parametrize("case", sorted(CASES))
def test_given_any_report_when_drawn_then_every_line_is_a_canvas_operation_with_no_stray_operator(
    case,
):
    stream = _content_stream(one_pager.build(*CASES[case]))
    for line in stream.split(b"\n"):
        bare = re.sub(_STRING, b"()", line)
        assert any(re.fullmatch(op, bare) for op in _CANVAS_OPS), line


def test_given_a_hostile_disposition_when_drawn_then_the_pdf_title_escapes_it():
    _stream, info = _pdf_parts(one_pager.build(HOSTILE))
    assert info == (
        "<< /Title (AVIT000000000000666 True Positive\\) /S /Javascript \\(X summary) "
        "/Producer (Threatlint) >>"
    )


# -- A long disposition: the chips start on the next row when the badge leaves them no room ---------

_CHIP_AT_MARGIN = rb"BT /F1 7\.80 Tf [\d.]+ [\d.]+ [\d.]+ rg 0\.00 Tc 48\.00 [\d.]+ Td \(%s\) Tj ET"


def test_given_the_disposition_that_divided_by_zero_when_built_then_the_chips_start_on_the_next_row():
    report = CASES["long-disposition"][0]
    assert _chip_room(report) < 0
    stream = _content_stream(one_pager.build(report))
    # Each chip's text starts 8 points inside the left margin, on the row below the badge.
    chip = [line for line in stream.split(b"\n") if b"(Severity \xb7 MEDIUM)" in line]
    assert len(chip) == 1
    assert re.fullmatch(
        _CHIP_AT_MARGIN % re.escape("Severity \xb7 MEDIUM".encode("cp1252")), chip[0]
    )


_NO_ROOM = _first_extra_leaving_no_room()


@pytest.mark.parametrize("extra", [0, _NO_ROOM - 1, _NO_ROOM, _NO_ROOM + 1, 2 * _NO_ROOM, 300])
def test_given_a_disposition_of_any_length_when_built_then_the_page_renders(extra):
    assert one_pager.build(_long_disposition(extra)).startswith(b"%PDF-")


def test_given_a_badge_that_leaves_room_for_the_first_chip_when_built_then_it_stays_beside_the_badge():
    stream = _content_stream(one_pager.build(_long_disposition(0)))
    chip = [line for line in stream.split(b"\n") if b"(Severity \xb7 MEDIUM)" in line]
    assert len(chip) == 1 and b" 48.00 " not in chip[0]


def _first_chip_line(extra: int) -> bytes:
    """The content-stream line that draws the first chip's text for a disposition of `extra` characters."""
    stream = _content_stream(one_pager.build(_long_disposition(extra)))
    lines = [line for line in stream.split(b"\n") if b"7.80 Tf" in line and b"(Severity" in line]
    assert len(lines) == 1
    return lines[0]


def _first_extra_without_room_for_the_whole_first_chip() -> int:
    """The fewest extra characters for which the first chip no longer fits whole beside the badge."""
    report = _long_disposition(0)
    chip = one_pager._chips(one_pager.summary(report))[0]
    width = one_pager._width(one_pager._encode(chip), "R", 7.8)
    return next(extra for extra in range(400) if width > _chip_room(_long_disposition(extra)))


def test_given_the_shortest_disposition_whose_first_chip_no_longer_fits_beside_the_badge_when_built_then_the_chips_start_on_the_next_row():
    boundary = _first_extra_without_room_for_the_whole_first_chip()
    # The switch comes before the old crash point: from here up to it a disposition used to draw a
    # first chip cut mid-word beside the badge, and now starts the chips on the next row.
    assert 0 < boundary < _NO_ROOM
    whole = re.escape("Severity \xb7 MEDIUM".encode("cp1252"))
    assert re.fullmatch(_CHIP_AT_MARGIN % whole, _first_chip_line(boundary))
    beside = _first_chip_line(boundary - 1)
    assert b"(Severity \xb7 MEDIUM)" in beside and b" 48.00 " not in beside


# -- Command line: exit 3 for no finding, 1 for an unknown one, with the message on stderr ---------


def test_given_a_report_without_findings_when_main_runs_then_it_returns_three_with_the_reason(
    tmp_path, capsys
):
    report = tmp_path / "review.md"
    report.write_text("# Finding Review: Empty\n\nNo findings.\n", encoding="utf-8")
    assert one_pager.main([str(report), str(tmp_path / "summary.pdf")]) == 3
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (
        "",
        "ERROR: The report has no structured finding to summarize\n",
    )
    assert not (tmp_path / "summary.pdf").exists()


def test_given_an_unknown_finding_when_main_runs_then_it_returns_one_with_the_finding_named(
    tmp_path, capsys
):
    report = tmp_path / "review.md"
    report.write_text(EXAMPLE, encoding="utf-8")
    assert one_pager.main([str(report), str(tmp_path / "x.pdf"), "--finding", "FP-404"]) == 1
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "ERROR: The report has no finding FP-404\n")


# -- Glyph widths: the one-pager and md_to_pdf measure text with the same tables ------------------


def _tables(path: Path) -> dict[str, tuple]:
    """Module-level glyph tables, read as literals: md_to_pdf's code is never run."""
    found = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            name = getattr(node.targets[0], "id", "")
            if name in ("_HELVETICA", "_HELVETICA_BOLD"):
                found[name] = ast.literal_eval(node.value)
    return found


def test_given_both_pdf_writers_when_their_glyph_tables_are_read_then_they_are_identical():
    ours = _tables(ROOT / "src" / "threatlint" / "one_pager.py")
    theirs = _tables(MD_TO_PDF)
    assert set(ours) == set(theirs) == {"_HELVETICA", "_HELVETICA_BOLD"}
    for name in ours:
        assert len(ours[name]) == 224, name
        assert ours[name] == theirs[name], name
    assert ours["_HELVETICA"] == one_pager._HELVETICA
    assert ours["_HELVETICA_BOLD"] == one_pager._HELVETICA_BOLD


# -- Specs: the facts every page shares ------------------------------------------------------------


def _finding_report(fields: str, head: str = "", evidence: str = "") -> str:
    return (
        f"# Finding Review: Synthetic Repository\n{head}\n## TIER 2 - DETAILED FINDINGS\n\n"
        f"#### [FP-001] - Synthetic finding title\n\n{fields}\n\n{evidence}\n"
    )


def _facts_of(report: str, avit: str = "") -> dict:
    return one_pager._facts(report, one_pager._findings(report)[0], avit)


def test_given_a_report_with_a_second_level_heading_when_its_head_is_taken_then_it_ends_there():
    assert (
        one_pager._report_head("# Review\n**Date**: x\n## TIER 2\nbody") == "# Review\n**Date**: x"
    )


def test_given_a_report_without_a_second_level_heading_when_its_head_is_taken_then_it_is_2000_chars():
    report = "# Review\n" + "x" * 3000
    assert one_pager._report_head(report) == report[:2000]


@pytest.mark.parametrize("case", sorted(CASES))
def test_given_each_golden_report_when_its_facts_are_taken_then_they_are_the_goldens_common_keys(
    case,
):
    report, avit, finding_id = CASES[case]
    finding = one_pager._select(report, one_pager._findings(report), avit, finding_id)
    facts = one_pager._facts(report, finding, avit)
    assert list(facts) == COMMON_KEYS
    expected = _golden(case)["page"]
    assert json.loads(json.dumps(facts)) == {key: expected[key] for key in COMMON_KEYS}


def test_given_the_live_shape_without_an_avit_when_its_facts_are_taken_then_the_avit_comes_from_it():
    facts = _facts_of(LIVE_SHAPE)
    assert facts["avit"] == AVIT
    assert not {"bottom_line", "left", "right", "fix", "fix_kind", "footer"} & set(facts)


def test_given_an_original_finding_list_when_its_facts_are_taken_then_avit_rule_and_place_are_split():
    facts = _facts_of(
        _finding_report("**Original finding**: AVIT0000001; semgrep; app.rules.sqli; src/a.py:10")
    )
    assert (facts["avit"], facts["rule"], facts["location"]) == (
        "AVIT0000001",
        "app.rules.sqli",
        "src/a.py:10",
    )


def test_given_no_original_location_when_its_facts_are_taken_then_evidence_then_location_field_is_used():
    cited = _finding_report(
        "**Location**: `src/c.py:1`", evidence="**Evidence**: Read `src/b.cs:87-94` first."
    )
    assert _facts_of(cited)["location"] == "src/b.cs:87-94"
    assert _facts_of(_finding_report("**Location**: `src/c.py:1`"))["location"] == "src/c.py:1"


def test_given_a_dated_or_undated_head_when_its_facts_are_taken_then_reviewed_is_that_date_or_today():
    assert _facts_of(_finding_report("**Severity**: LOW"))["reviewed"] == "2026-11-29"
    dated = _finding_report("**Severity**: LOW", head="**Date**: 2026-10-17\n")
    assert _facts_of(dated)["reviewed"] == "2026-10-17"


def test_given_sparse_labels_when_its_facts_are_taken_then_defaults_fill_severity_and_disposition():
    facts = _facts_of(_finding_report("**Severity**: High."))
    assert (facts["severity"], facts["confidence"]) == ("HIGH", "")
    facts = _facts_of(_finding_report("**Owner**: Platform"))
    assert facts["severity"] == "UNSPECIFIED"
    assert (facts["disposition"], facts["false_positive"]) == ("REPORTED FINDING", False)


# -- Specs: what a false-positive page says --------------------------------------------------------

_SAFE = (
    "**Verified Safe Behavior**: The query binds the identifier as a parameter before execution.\n"
)


def test_given_a_safe_behaviour_sentence_when_the_false_positive_part_is_built_then_it_leads_the_page():
    part = one_pager._false_positive_part(_SAFE, "x/y/z.py:3")
    assert list(part) == ["bottom_line", "left", "fix", "right", "footer"]
    assert part["bottom_line"] == (
        "False positive at z.py:3: the query binds the identifier as a parameter before execution. "
        "No code change is needed."
    )
    assert part["fix"] == [] and part["footer"] == _FALSE_FOOTER


def test_given_no_safe_behaviour_when_the_false_positive_part_is_built_then_a_generic_line_is_used():
    part = one_pager._false_positive_part("**Severity**: LOW\n", "")
    assert part["bottom_line"] == "The inspected code does not support the scanner's claim."
    assert [body for _heading, body in part["left"]] == ["", ""]


def test_given_tuning_text_when_the_false_positive_part_is_built_then_follow_up_prefers_tuning_status():
    part = one_pager._false_positive_part("**Proposed Tuning**: Narrow the rule.\n", "")
    assert [heading for heading, _body in part["left"]] == [
        "Why it is not exploitable",
        "Decisive evidence",
    ]
    assert part["right"][0] == ("Scanner follow-up", "Narrow the rule.")
    assert [heading for heading, _body in part["right"]] == [
        "Scanner follow-up",
        "Blast radius of any suppression",
        "Before a rule change",
    ]
    both = "**Tuning Status**: Not proposed yet.\n\n**Proposed Tuning**: Narrow the rule.\n"
    assert one_pager._false_positive_part(both, "")["right"][0][1] == "Not proposed yet."


@pytest.mark.parametrize("case", ["fp-review-fp-002", "false-positive-without-safe-text"])
def test_given_a_golden_false_positive_when_its_part_is_built_then_it_is_the_goldens_tail(case):
    report, avit, finding_id = CASES[case]
    finding = one_pager._select(report, one_pager._findings(report), avit, finding_id)
    location = one_pager._facts(report, finding, avit)["location"]
    part = one_pager._false_positive_part(finding["body"], location)
    expected = _golden(case)["page"]
    assert json.loads(json.dumps(part)) == {key: expected[key] for key in part}
    assert list(part) == _golden(case)["keys"][len(COMMON_KEYS) :]


# -- Specs: what every other page says (true positive, AMBIGUOUS, or no disposition) ---------------

_TRUE_KEYS = ["bottom_line", "left", "fix", "fix_kind", "right", "footer"]


def _true_part(report: str, avit: str = "", finding_id: str = "") -> dict:
    finding = one_pager._select(report, one_pager._findings(report), avit, finding_id)
    page = one_pager._facts(report, finding, avit)
    head = one_pager._report_head(report)
    return one_pager._true_positive_part(page, finding["body"], head, finding["title"])


def test_given_a_conservative_default_when_the_true_positive_part_is_built_then_evidence_comes_first():
    part = _true_part(CONSERVATIVE)
    assert list(part) == _TRUE_KEYS
    assert part["right"][0] == (
        "Evidence still needed",
        "Whether an upstream gateway caps the amount was not inspected.",
    )
    assert part["bottom_line"].startswith("Unconfirmed medium-severity finding at refund.py:30")


def test_given_a_fix_without_code_when_the_true_positive_part_is_built_then_it_is_prose_only():
    part = _true_part(CONSERVATIVE)
    assert (part["fix"], part["fix_kind"]) == ([], "")
    assert part["right"][1] == (
        "Proposed fix (not applied)",
        "Read the refundable amount from the stored order and reject any request above it.",
    )
    assert not part["bottom_line"].endswith("(code below).")
    assert part["footer"] == _TRUE_FOOTER


def test_given_a_diff_when_the_true_positive_part_is_built_then_its_file_headers_are_dropped():
    part = _true_part(AMBIGUOUS)
    assert list(part) == _TRUE_KEYS
    assert part["fix_kind"] == "diff"
    assert part["fix"] == ["-path = root / name", "+path = safe_join(root, name)"]
    assert part["right"][0][0] == "How to apply the fix"


@pytest.mark.parametrize(
    "case",
    ["fp-review-fp-001", "live-shape", "stress", "conservative-prose-fix", "ambiguous", "hostile"],
)
def test_given_a_golden_true_positive_when_its_part_is_built_then_it_is_the_goldens_tail(case):
    report, avit, finding_id = CASES[case]
    part = _true_part(report, avit, finding_id)
    expected = _golden(case)
    assert list(part) == expected["keys"][len(COMMON_KEYS) :] == _TRUE_KEYS
    assert json.loads(json.dumps(part)) == {key: expected["page"][key] for key in part}


def test_given_no_finding_heading_when_summarised_then_no_findings_is_raised_with_the_reason():
    with pytest.raises(
        one_pager.NoFindings, match="^The report has no structured finding to summarize$"
    ):
        one_pager.summary("# Finding Review: Empty\n\nNo findings.\n")


# -- Specs: the header's decisions -----------------------------------------------------------------

DOT = chr(0xB7)


def test_given_only_a_severity_when_chips_are_chosen_then_there_is_one_chip():
    page = {"severity": "HIGH", "confidence": "", "basis": ""}
    assert one_pager._chips(page) == [f"Severity {DOT} HIGH"]


def test_given_confidence_and_an_evidence_basis_when_chips_are_chosen_then_all_three_show():
    page = {
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "basis": "SUPPORTED BY INSPECTED EVIDENCE (NOT A CONSERVATIVE DEFAULT)",
    }
    assert one_pager._chips(page) == [
        f"Severity {DOT} HIGH",
        f"Confidence {DOT} CONFIRMED",
        "Evidence-supported",
    ]


def test_given_a_conservative_default_when_chips_are_chosen_then_the_last_chip_says_so():
    page = {"severity": "MEDIUM", "confidence": "", "basis": "CONSERVATIVE DEFAULT"}
    assert one_pager._chips(page)[-1] == "Conservative default"


def test_given_the_facts_grid_when_its_cells_are_listed_then_six_labels_name_their_page_keys():
    assert one_pager._FACTS == (
        ("Repository", "repository"),
        ("Location", "location"),
        ("Scanner rule", "rule"),
        ("Suggested owner", "owner"),
        ("Effort", "effort"),
        ("Reviewed", "reviewed"),
    )
    assert set(one_pager._FACT_LINES) <= {label for label, _key in one_pager._FACTS}
