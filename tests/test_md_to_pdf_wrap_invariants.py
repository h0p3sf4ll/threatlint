"""Feature: the PDF renderer breaks long words, code lines and footer titles exactly as it does today.

md_to_pdf.py measures text to decide where a line breaks: inside a long word (after a slash, dot or
underscore where possible), inside a long code line (after a space, comma, semicolon, bracket or dot in
the last third), and where the footer title is cut short with "...". These scenarios record today's
results for those paths, so a faster way of measuring can be proven to change nothing.

Line lists are recorded as the font and byte length of every piece, plus the rejoined bytes, which
pins every break exactly while keeping the expectations short. Whole documents are pinned as hashes of
their decompressed page operators, never of PDF bytes, because zlib builds differ. All inputs are
synthetic and short enough to render quickly with today's code.
"""

import hashlib
import importlib.util
import re
import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "src" / "threatlint" / "data" / "scripts" / "md_to_pdf.py"


@pytest.fixture
def pdf(monkeypatch):
    # dataclasses resolve postponed annotations through sys.modules, so register the module.
    spec = importlib.util.spec_from_file_location("md_to_pdf_wrap_invariants", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def _shape(lines):
    return [[(atom.font, len(atom.data)) for atom in line] for line in lines]


def _joined(lines):
    return b"".join(atom.data for line in lines for atom in line)


def _operators_sha256(data):
    streams = re.findall(rb"stream\n(.*?)\nendstream", data, re.S)
    operators = b"\n%%page\n".join(zlib.decompress(stream) for stream in streams)
    return hashlib.sha256(operators).hexdigest(), len(streams)


class _Recorder:
    """Stands in for a Canvas and keeps what was painted."""

    def __init__(self):
        self.texts = []
        self.fills = []

    def text(self, x, top, data, font="R", size=9.6, color=None):
        self.texts.append((data, font, size, color))

    def rect(self, x, top, width, height, fill=None, stroke=None, line=0.6):
        self.fills.append(fill)

    def hline(self, x, top, width, color=None, weight=0.6):
        pass


# ── Glyph widths ─────────────────────────────────────────────────────────────

# sha256 of repr([int(_width(bytes([b]), font, 1000.0)) for b in range(256)]), recorded today.
WIDTH_TABLE_SHA256 = {
    "R": "2132762c65b46e0394a475f19f8df24ff21bf2d60617467282df59282b174c3d",
    "B": "7990cb85e4468524bcede6b86e20ea9decdf5e9346964d7f7c4f5105e085dc25",
}


@pytest.mark.parametrize("font", ["R", "B", "C", "I"])
def test_given_every_byte_value_when_measured_then_widths_follow_the_helvetica_tables(pdf, font):
    table = pdf._HELVETICA_BOLD if font == "B" else pdf._HELVETICA
    widths = [pdf._width(bytes([byte]), font, 1000.0) for byte in range(256)]

    assert widths == [556.0] * 32 + [float(width) for width in table]
    assert widths[127] == 761.0  # DEL is measured like any other glyph, not as zero.
    assert [byte for byte in range(256) if widths[byte] == 0] == [129, 141, 143, 144, 157]
    recorded = WIDTH_TABLE_SHA256["B" if font == "B" else "R"]
    assert hashlib.sha256(repr([int(w) for w in widths]).encode()).hexdigest() == recorded


def test_given_text_with_a_mixed_run_when_measured_then_the_width_is_the_integer_sum_scaled(pdf):
    data = b"Ab/\x01\x7f\xe9"

    assert pdf._width(data, "R", 9.6) == (667 + 556 + 278 + 556 + 761 + 556) * 9.6 / 1000.0
    assert pdf._width(data, "B", 8.2) == (722 + 611 + 278 + 556 + 761 + 556) * 8.2 / 1000.0
    assert pdf._width(b"", "R", 9.6) == 0.0


def test_given_the_zero_width_code_points_when_encoded_then_they_become_question_marks(pdf):
    # Only bytes 129, 141, 143, 144 and 157 have no width, and render() can never produce them.
    assert pdf._encode("\x81\x8d\x8f\x90\x9d") == b"?????"
    assert pdf._encode("\x01\x7f") == b"\x01\x7f"


# ── wrap_runs ────────────────────────────────────────────────────────────────


def _path(segments):
    return "/".join("segment%03d" % number for number in range(segments))


def _one_mark(mark, at, length=200):
    return "a" * at + mark + "a" * (length - at - 1)


WRAP_CASES = {
    "inline-code-600": ("runs", "A long token: `" + "a" * 600 + "` ends here.", 9.6, 512.0),
    "word-spans-runs": ("runs", "see `" + "a" * 400 + "`, next", 9.6, 512.0),
    # Bold glyphs are wider, so a bold token must be measured with the bold widths where it breaks.
    "bold-slash-path": ("runs", "**" + "path/to/" * 60 + "**", 9.6, 512.0),
    "slash-path-500": ("plain", _path(46)[:500], 9.6, 512.0),
    "slash-early-only": ("plain", "ab/" + "a" * 300, 9.6, 512.0),
    # With one 278-unit mark among 556-unit glyphs, 96 bytes fit, so cut // 2 is 48.
    "slash-at-half": ("plain", _one_mark("/", 48), 9.6, 512.0),
    "slash-before-half": ("plain", _one_mark("/", 47), 9.6, 512.0),
    "dot-at-half": ("plain", _one_mark(".", 48), 9.6, 512.0),
    "dot-before-half": ("plain", _one_mark(".", 47), 9.6, 512.0),
    # "_" is 556 units like "a", so 95 bytes fit and cut // 2 is 47.
    "underscore-at-half": ("plain", _one_mark("_", 47), 9.6, 512.0),
    "underscore-before-half": ("plain", _one_mark("_", 46), 9.6, 512.0),
    "narrow-column": ("items", [("R", "W" * 20)], 9.6, 3.0),
    "glued-atom-negative-room": ("items", [("R", "WW"), ("B", "WW")], 9.6, 3.0),
    "exact-fit-room": ("items", [("R", "a" * 50)], 9.6, 11120 * 9.6 / 1000.0),
    "zero-width-title": ("items", [("B", "Title words")], 11.6, 0.0),
    "negative-width-title": ("items", [("B", "Title words")], 11.6, -5.0),
    "control-bytes": ("items", [("C", "a" * 94 + "\x01\x7f" + "a" * 120)], 9.6, 512.0),
}

WRAP_EXPECTED = {
    "bold-slash-path": [[("B", 117)], [("B", 115)]] * 2 + [[("B", 16)]],
    "control-bytes": [[("C", 95)]] * 2 + [[("C", 26)]],
    "dot-at-half": [[("R", 49)]] + [[("R", 95)]] + [[("R", 56)]],
    "dot-before-half": [[("R", 96)]] + [[("R", 95)]] + [[("R", 9)]],
    "exact-fit-room": [[("R", 20)]] * 2 + [[("R", 10)]],
    "glued-atom-negative-room": [[("R", 1)]] * 2 + [[("B", 1)]] * 2,
    "inline-code-600": [[("R", 1), ("R", 1), ("R", 4), ("R", 1), ("R", 6)]]
    + [[("C", 95)]] * 6
    + [[("C", 30), ("R", 1), ("R", 4), ("R", 1), ("R", 5)]],
    "narrow-column": [[("R", 1)]] * 20,
    "negative-width-title": [[("B", 1)]] * 10,
    "slash-at-half": [[("R", 49)]] + [[("R", 95)]] + [[("R", 56)]],
    "slash-before-half": [[("R", 96)]] + [[("R", 95)]] + [[("R", 9)]],
    "slash-early-only": [[("R", 96)]] + [[("R", 95)]] * 2 + [[("R", 17)]],
    "slash-path-500": [[("R", 99)]] * 5 + [[("R", 5)]],
    "underscore-at-half": [[("R", 48)]] + [[("R", 95)]] + [[("R", 57)]],
    "underscore-before-half": [[("R", 95)]] * 2 + [[("R", 10)]],
    "word-spans-runs": [[("R", 3)]]
    + [[("C", 95)]] * 4
    + [[("C", 20), ("R", 1), ("R", 1), ("R", 4)]],
    "zero-width-title": [[("B", 1)]] * 10,
}


@pytest.mark.parametrize("name", sorted(WRAP_CASES))
def test_given_a_long_word_when_wrapped_then_the_lines_break_where_they_do_today(pdf, name):
    how, source, size, width = WRAP_CASES[name]
    items = pdf.runs(source) if how == "runs" else [("R", source)] if how == "plain" else source

    lines = pdf.wrap_runs(items, size, width)

    assert _shape(lines) == WRAP_EXPECTED[name]
    words = b"".join(pdf._encode(text) for _font, text in items)
    assert _joined(lines).replace(b" ", b"") == words.replace(b" ", b"")


def test_given_a_room_exactly_equal_to_a_prefix_width_when_wrapped_then_that_prefix_fits(pdf):
    # 20 glyphs of 556 at 9.6 pt measure exactly the room, which is not more than the room.
    lines = pdf.wrap_runs([("R", "a" * 50)], 9.6, pdf._width(b"a" * 20, "R", 9.6))

    assert [len(atom.data) for line in lines for atom in line] == [20, 20, 10]


def test_given_a_one_pixel_column_when_wrapped_then_every_glyph_gets_its_own_line(pdf):
    lines = pdf.wrap_runs([("R", "W" * 20)], 9.6, 3.0)

    assert _shape(lines) == [[("R", 1)]] * 20


# ── Code lines ───────────────────────────────────────────────────────────────


# Ink colours of plain, added and deleted code rows.
CODE_INK, ADD_INK, DEL_INK = (0.13, 0.20, 0.27), (0.07, 0.38, 0.20), (0.62, 0.12, 0.10)


def _code_rows(pdf, lines, lang="", width=512.0):
    block = pdf.Block("code", lines=list(lines), lang=lang)
    painted = []
    for row in pdf.Layout([])._code(block, width):
        canvas = _Recorder()
        row.paint(canvas, 0.0, 0.0, width)
        texts = [(data, color) for data, _font, _size, color in canvas.texts]
        painted.append(texts[0] if texts else (b"", None))
    return painted


CODE_CASES = {
    "no-break-600": ([("a" * 600)], ""),
    "comma-in-last-third": (["call(" + "a" * 80 + ", " + "b" * 200 + ")"], ""),
    "comma-before-last-third": (["a" * 60 + "," + "b" * 300], ""),
    "break-at-two-thirds": (["a" * 72 + "," + "b" * 200], ""),
    "break-before-two-thirds": (["a" * 71 + "," + "b" * 200], ""),
    "diff-add-long": (["-old()", "+" + "x = 1; " * 60, "+short"], "diff"),
    "diff-del-long": (["+new()", "-" + "y = 2; " * 60, "-short"], "diff"),
    "leading-space-remainder": (["a" * 105 + "        " + "b" * 200], ""),
    "spaces-and-brackets": (["f(a, b); g(c.d); " * 30], "python"),
}

CODE_EXPECTED = {
    "break-at-two-thirds": (
        [(73, CODE_INK), (110, CODE_INK), (98, CODE_INK)],
        "200f5e953c0830d37388d612ad705dcf151da8ad8e9c8a5ab1cdea1a33030898",
    ),
    "break-before-two-thirds": (
        [(109, CODE_INK), (110, CODE_INK), (61, CODE_INK)],
        "4b566ce5c39be23d2b16239190f2572e446f3c2b58614314c4a63d708f175b78",
    ),
    "comma-before-last-third": (
        [(109, CODE_INK), (110, CODE_INK), (110, CODE_INK), (44, CODE_INK)],
        "fe8b8e86b6e515864f0a2d8ac208d491eaa53c4e091fb3af998e9350521d41ff",
    ),
    "comma-in-last-third": (
        [(86, CODE_INK), (110, CODE_INK), (99, CODE_INK)],
        "8577fbabb42607ced6458dc9a8c85b2b60a32041d4d5db5f2b081c14018858be",
    ),
    "diff-add-long": (
        [(6, DEL_INK), (151, ADD_INK), (153, ADD_INK), (122, ADD_INK), (6, ADD_INK)],
        "cb4a168e69cb8a0c3e596a08a7f79a7e0c2312e75c5b52a13f4fcef3cb6019f0",
    ),
    "diff-del-long": (
        [(6, ADD_INK), (151, DEL_INK), (153, DEL_INK), (122, DEL_INK), (6, DEL_INK)],
        "fef1d6d2ef3392077208ce52675887e20996ef7c33433e953a518720b11c1b10",
    ),
    "leading-space-remainder": (
        [(105, CODE_INK), (110, CODE_INK), (98, CODE_INK)],
        "445a4b38e6db63d0a3d079a0cefa2cc1d09a0ad741d0b9e5dbd4baf07299c7a6",
    ),
    "no-break-600": (
        [
            (108, CODE_INK),
            (110, CODE_INK),
            (110, CODE_INK),
            (110, CODE_INK),
            (110, CODE_INK),
            (72, CODE_INK),
        ],
        "619a22a2b38e7b820a73ec3307d7b7b107aec2acac04d5b5f0c8d235320eb0ae",
    ),
    "spaces-and-brackets": (
        [(161, CODE_INK), (164, CODE_INK), (161, CODE_INK), (32, CODE_INK)],
        "ae67361828c65bcda4ca57786cca9f8fd09ee8776eda46360f97fda70a8aead0",
    ),
}


@pytest.mark.parametrize("name", sorted(CODE_CASES))
def test_given_a_long_code_line_when_laid_out_then_its_rows_are_the_ones_painted_today(pdf, name):
    lines, lang = CODE_CASES[name]

    rows = _code_rows(pdf, lines, lang)

    shape, digest = CODE_EXPECTED[name]
    assert [(len(data), color) for data, color in rows] == shape
    assert hashlib.sha256(b"\n".join(data for data, _ in rows)).hexdigest() == digest


def test_given_a_wrapped_code_line_when_it_continues_then_the_remainder_is_indented_four_spaces(
    pdf,
):
    rows = _code_rows(pdf, ["a" * 105 + "        " + "b" * 200])

    assert rows[0][0] == b"a" * 105
    assert all(data.startswith(b"    b") for data, _ in rows[1:])
    assert b"".join(data[4:] for data, _ in rows[1:]) == b"b" * 200


# ── Footer ───────────────────────────────────────────────────────────────────


def _footer_label(pdf, title):
    canvas = _Recorder()
    pdf._footer(canvas, 1, 3, title)
    return canvas.texts[0][0]


# The footer allows WIDTH - 90 = 422 pt at 7.2 pt, so 58,611 glyph units fit and 58,612 do not.
# "Threatlint \xb7 " is 5,002 units; x = 500, r = 333, i = 222, W = 944 and "..." = 834.
FOOTER_CASES = {
    "short-title": "Synthetic report",
    "fits-to-the-unit": "x" * 103 + "r" * 3 + "i" * 5,
    "one-unit-over": "x" * 105 + "i" * 5,
    # Dropping three W (2,832) for "..." (834) would fit, but the cut always drops four bytes first.
    "wide-tail": "x" * 100 + "r" * 5 + "i" * 5 + "WWW",
    "multi-word-300": " ".join(["Finding%03d" % number for number in range(28)])[:300],
    "unbroken-300": "W" * 300,
    "escaped-and-high-bytes": "Path (C:\\temp\\r\u00e9sum\u00e9) \u00b7 " * 12,
}

FOOTER_EXPECTED = {
    "escaped-and-high-bytes": b"Threatlint \xb7 Path (C:\\temp\\r\xe9sum\xe9) \xb7 Path (C:\\temp\\r\xe9sum\xe9) \xb7 Path (C:\\temp\\r\xe9sum\xe9) \xb7 Path (C:\\temp\\r\xe9sum\xe9) \xb7 Path (C:\\temp\\r\xe9su...",
    "fits-to-the-unit": b"Threatlint \xb7 xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxrrriiiii",
    "multi-word-300": b"Threatlint \xb7 Finding000 Finding001 Finding002 Finding003 Finding004 Finding005 Finding006 Finding007 Finding008 Finding009 ...",
    "one-unit-over": b"Threatlint \xb7 xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxi...",
    "short-title": b"Threatlint \xb7 Synthetic report",
    "unbroken-300": b"Threatlint \xb7 WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW...",
    "wide-tail": b"Threatlint \xb7 xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxrrrrriiii...",
}


@pytest.mark.parametrize("name", sorted(FOOTER_CASES))
def test_given_a_report_title_when_the_footer_is_drawn_then_the_label_is_cut_as_today(pdf, name):
    assert _footer_label(pdf, FOOTER_CASES[name]) == FOOTER_EXPECTED[name]


# ── Whole documents ──────────────────────────────────────────────────────────

_PARAGRAPHS = "".join(
    "Paragraph %d keeps the report long enough for several pages of footers. %s\n\n"
    % (number, "Evidence words follow here. " * 6)
    for number in range(60)
)

RENDER_CASES = {
    "cover-unbroken-word": "# " + "W" * 300 + "\n\nA short body.\n",
    "multi-page-long-title": "# "
    + " ".join(["Finding%03d" % number for number in range(28)])[:300]
    + "\n\n**Date**: 2026-11-28\n\n"
    + _PARAGRAPHS
    + "```diff\n-old()\n+"
    + "value = compute(a, b); " * 20
    + "\n```\n",
    "tables": "# Tables\n\n| Field | Value |\n| --- | --- |\n| token | `"
    + "t" * 400
    + "` |\n| short | ok |\n\n| A | B | C | D | E | F |\n|---|---|---|---|---|---|\n| "
    + " | ".join("cell %d holds a long value with several words in it" % n for n in range(6))
    + " |\n| two | x | y | z | w | v |\n",
    "code-and-inline": "# Code\n\nToken `"
    + "q" * 500
    + "` and a path src/"
    + "/".join("dir%02d" % n for n in range(60))
    + "/file.py here.\n\n```python\n"
    + "a" * 600
    + "\n    call("
    + "argument, " * 50
    + ")\n```\n",
}

RENDER_EXPECTED = {
    "code-and-inline": ("56a67f8e2675eba317ced64493bf9c54f130762a746f50aadf63b5544bef4955", 1),
    "cover-unbroken-word": ("b8fec0bfa39b4bbd62dd5773a074ec9854da235e0da64fff2ad934ad11e62a6c", 1),
    "multi-page-long-title": (
        "a8da1e568d164272af3207bda72c4229779bb22cb5d83979282cd4ddc151cc6d",
        5,
    ),
    "tables": ("da767993e431fc598ea1992f30e6f349ae0158f626ee4fb2b1f1acc9f102e303", 1),
}


@pytest.mark.parametrize("name", sorted(RENDER_CASES))
def test_given_a_synthetic_report_when_rendered_then_the_page_operators_are_unchanged(pdf, name):
    assert _operators_sha256(pdf.render(RENDER_CASES[name])) == RENDER_EXPECTED[name]
