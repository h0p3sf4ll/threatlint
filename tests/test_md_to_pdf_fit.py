"""Feature: the PDF renderer finds where text overflows in one pass, so long tokens render in linear time.

md_to_pdf.py used to find a line break by measuring data[:cut] again for every cut from the end down,
which made a long token cost cubic time and let a minified line or a base64 blob push the Workbench
past its conversion timeout. _fit finds the same cut in one forward scan, and the footer title is cut
short the same way. These scenarios specify _fit against a reference copy of the old search, and pin
the amount of measuring each path does, so a return to the old search fails fast instead of hanging.
"""

import importlib.util
import random
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "src" / "threatlint" / "data" / "scripts" / "md_to_pdf.py"
SIZES = (6.8, 7.2, 8.2, 8.6, 9.6, 11.0)


@pytest.fixture
def pdf(monkeypatch):
    # dataclasses resolve postponed annotations through sys.modules, so register the module.
    spec = importlib.util.spec_from_file_location("md_to_pdf_fit", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def _reference_width(pdf, data, font, size):
    """The width measure as it was written before _WIDTHS."""
    table = pdf._HELVETICA_BOLD if font == "B" else pdf._HELVETICA
    return sum(table[byte - 32] if 32 <= byte <= 255 else 556 for byte in data) * size / 1000.0


def _reference_cut(pdf, data, font, size, room):
    """The downward search wrap_runs and Layout._code used before _fit."""
    cut = len(data)
    while cut > 1 and _reference_width(pdf, data[:cut], font, size) > room:
        cut -= 1
    return cut


# ── _WIDTHS ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("font", ["R", "B", "C", "I"])
def test_given_every_byte_value_when_looked_up_then_the_width_table_agrees_with_the_measure(
    pdf, font
):
    for byte in range(256):
        assert pdf._widths(font)[byte] * 9.6 / 1000.0 == pdf._width(bytes([byte]), font, 9.6)
        assert pdf._width(bytes([byte]), font, 9.6) == _reference_width(
            pdf, bytes([byte]), font, 9.6
        )
    assert len(pdf._widths(font)) == 256
    assert pdf._widths(font)[:32] == (556,) * 32


# ── _fit ─────────────────────────────────────────────────────────────────────


def test_given_data_that_fits_when_fitted_then_all_of_it_is_kept(pdf):
    data = b"abc/def"

    assert pdf._fit(data, "R", 9.6, pdf._width(data, "R", 9.6)) == len(data)
    assert pdf._fit(data, "R", 9.6, 1000.0) == len(data)


@pytest.mark.parametrize("room", [0.0, 1.0, -5.0])
def test_given_a_room_narrower_than_the_first_glyph_when_fitted_then_one_byte_is_kept(pdf, room):
    assert pdf._fit(b"WWWW", "R", 9.6, room) == 1


def test_given_a_room_exactly_equal_to_a_prefix_width_when_fitted_then_that_prefix_is_kept(pdf):
    data = b"segment/segment/segment"

    for cut in range(1, len(data)):
        room = pdf._width(data[:cut], "B", 11.0)
        assert pdf._fit(data, "B", 11.0, room) >= cut
        assert pdf._fit(data, "B", 11.0, room) == _reference_cut(pdf, data, "B", 11.0, room)


def test_given_zero_width_bytes_after_the_last_glyph_that_fits_when_fitted_then_they_are_kept(pdf):
    # Bytes 0x81 and 0x8d measure zero; render() never produces them (_encode turns them into "?").
    data = b"aa\x81\x8daa"
    room = pdf._width(b"aa", "R", 9.6)

    assert pdf._fit(data, "R", 9.6, room) == 4
    assert _reference_cut(pdf, data, "R", 9.6, room) == 4


def test_given_each_font_when_fitted_then_bold_uses_the_bold_table_and_others_the_regular(pdf):
    data = b"Ab" * 20
    room = pdf._width(b"Ab" * 7, "R", 9.6)

    assert pdf._fit(data, "R", 9.6, room) == 14
    assert pdf._fit(data, "C", 9.6, room) == 14
    assert pdf._fit(data, "I", 9.6, room) == 14
    assert pdf._fit(data, "B", 9.6, room) == _reference_cut(pdf, data, "B", 9.6, room) < 14


def test_given_control_bytes_when_fitted_then_each_measures_556(pdf):
    data = b"\x01" * 10

    assert pdf._fit(data, "R", 10.0, 5.56 * 4) == 4


def test_given_no_data_when_fitted_then_nothing_is_kept(pdf):
    assert pdf._fit(b"", "R", 9.6, 100.0) == 0


def test_given_seeded_random_text_when_fitted_then_every_cut_equals_the_old_search(pdf):
    chance = random.Random(20261130)
    for _ in range(2000):
        data = bytes(chance.randrange(256) for _ in range(chance.randrange(65)))
        font = chance.choice("RBCI")
        size = chance.choice(SIZES)
        if data and chance.random() < 0.4:
            room = _reference_width(pdf, data[: chance.randrange(1, len(data) + 1)], font, size)
        else:
            room = chance.uniform(-5.0, 300.0)
        assert pdf._fit(data, font, size, room) == _reference_cut(pdf, data, font, size, room)


# ── _truncate ────────────────────────────────────────────────────────────────


def _reference_truncate(pdf, label, font, size, limit):
    """The footer loop before _truncate; it never ends when b"..." itself does not fit."""
    while label and _reference_width(pdf, label, font, size) > limit:
        label = label[:-4] + b"..."
    return label


def test_given_a_label_that_fits_when_truncated_then_it_is_returned_unchanged(pdf):
    label = b"Threatlint \xb7 Synthetic report"

    assert pdf._truncate(label, "R", 7.2, pdf._width(label, "R", 7.2)) == label
    assert pdf._truncate(label, "R", 7.2, 422.0) == label
    assert pdf._truncate(b"", "R", 7.2, -1.0) == b""


def test_given_a_label_one_unit_too_wide_when_truncated_then_the_last_four_bytes_become_dots(pdf):
    label = b"x" * 40 + b"WWW"
    limit = (pdf._widths("R")[ord("x")] * 40 + 944 * 3 - 1) * 7.2 / 1000.0

    # Dropping three W for "..." would fit, but the cut always drops four bytes first.
    assert pdf._truncate(label, "R", 7.2, limit) == b"x" * 39 + b"..."


def test_given_a_limit_equal_to_a_cut_width_when_truncated_then_that_cut_is_kept(pdf):
    label = b"abcdefghijklmnopqrstuvwxyz"

    for keep in range(len(label) - 4):
        limit = pdf._width(label[:keep] + b"...", "B", 7.2)
        assert pdf._truncate(label, "B", 7.2, limit) == label[:keep] + b"..."


def test_given_a_limit_narrower_than_the_dots_when_truncated_then_only_the_dots_are_returned(pdf):
    # The old loop never ended here; the footer's constant limit of 422 pt never reaches it.
    assert pdf._truncate(b"Threatlint \xb7 report", "R", 7.2, 1.0) == b"..."
    assert pdf._truncate(b"WWW", "R", 7.2, 0.0) == b"..."


def test_given_seeded_random_labels_when_truncated_then_every_result_equals_the_old_loop(pdf):
    chance = random.Random(20261130)
    for _ in range(1000):
        label = bytes(chance.randrange(256) for _ in range(chance.randrange(4, 161)))
        font = chance.choice("RB")
        size = chance.choice(SIZES)
        floor = _reference_width(pdf, b"...", font, size)
        limit = chance.uniform(floor, _reference_width(pdf, label, font, size) + 10.0)
        expected = _reference_truncate(pdf, label, font, size, limit)
        result = pdf._truncate(label, font, size, limit)
        assert result == expected
        assert result == label or result.endswith(b"...")


# ── Measuring stays linear ───────────────────────────────────────────────────


@pytest.fixture
def measured(pdf, monkeypatch):
    """Counts every lookup in the width tables: the work _width, _fit and _truncate really do."""
    count = [0]

    class CountingWidths(tuple):
        def __getitem__(self, index):
            count[0] += 1
            return tuple.__getitem__(self, index)

    tables = {font: CountingWidths(table) for font, table in pdf._WIDTHS.items()}
    monkeypatch.setattr(pdf, "_WIDTHS", tables)
    return count


def test_given_counting_tables_when_text_is_measured_then_every_lookup_is_counted(pdf, measured):
    label = b"Threatlint \xb7 Synthetic report"

    assert pdf._width(label, "R", 7.2) == _reference_width(pdf, label, "R", 7.2)
    assert measured[0] == len(label)
    assert pdf._fit(b"abcdef", "B", 7.2, pdf._width(b"abc", "B", 7.2)) == 3
    assert measured[0] == len(label) + 3 + 4
    assert pdf._truncate(label, "R", 7.2, 422.0) == label
    assert measured[0] == 2 * len(label) + 7
    # Too wide: the whole label, the dots, and each kept byte plus the one that overflows.
    assert pdf._truncate(b"WWWWWWWW", "R", 7.2, pdf._width(b"WW...", "R", 7.2)) == b"WW..."
    assert measured[0] == 2 * len(label) + 7 + len(b"WW...") + 8 + 3 + 3


def test_given_a_1200_char_inline_token_when_wrapped_then_measuring_is_linear(pdf, measured):
    data = "q" * 1200

    lines = pdf.wrap_runs([("C", data)], pdf.BODY, pdf.WIDTH)

    assert sum(len(atom.data) for line in lines for atom in line) == 1200
    # Each byte is measured for the word, scanned by _fit, rechecked and measured as a piece.
    assert measured[0] <= 5 * len(data)


def test_given_a_1200_char_code_line_when_laid_out_then_measuring_is_linear(pdf, measured):
    rows = pdf.Layout([])._code(pdf.Block("code", lines=["a" * 1200]), pdf.WIDTH)

    assert len(rows) == 12
    assert measured[0] <= 5 * 1200


def test_given_a_2000_char_title_when_the_footer_is_drawn_then_measuring_is_linear(pdf, measured):
    title = " ".join("Finding%04d" % n for n in range(200))[:2000]

    pdf._footer(pdf.Canvas(), 1, 9, title)

    assert measured[0] <= 5 * len(title)


# ── Rendering ────────────────────────────────────────────────────────────────

_SMOKE = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location("md_to_pdf_smoke", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
title = " ".join("Finding%04d" % n for n in range(800))[:8000]
body = "".join("Paragraph %d. " % n + "Evidence words. " * 10 + "\\n\\n" for n in range(300))
data = module.render(
    "# " + title + "\\n\\nToken `" + "q" * 8000 + "`.\\n\\n```\\n" + "a" * 8000 + "\\n```\\n\\n" + body
)
assert data.startswith(b"%PDF-1.4")
"""


def test_given_8000_char_tokens_and_title_when_rendered_then_it_finishes_within_seconds():
    # Before _fit the token, the code line and the footers of this report each took well over 6 s
    # on a fast machine; the timeout fails a regression fast instead of hanging.
    done = subprocess.run(
        [sys.executable, "-c", _SMOKE, str(SCRIPT)], capture_output=True, text=True, timeout=6
    )

    assert done.returncode == 0, done.stderr
