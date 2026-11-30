"""Feature: saved reports and the one-page summary keep their shape and their temporary files.

_save_report writes the report to a temporary Markdown file before converting it, and the one-pager
draws exactly one cp1252 page whose decompressed content stream is a stable golden. The fixture
review has no Date field, so the page shows today's date: every scenario fixes today to the day
the golden was drawn, and both fixtures are read with line endings normalised, so neither the
runner's clock and time zone nor the checkout's line endings can change the result.
"""

from __future__ import annotations

import datetime
import re
import tempfile
import zlib
from pathlib import Path

import pytest

from threatlint import one_pager, report_output

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "py-agent-runners-reports"
AVIT = "AVIT000000000000001"
GOLDEN_DAY = (2026, 11, 29)


class _GoldenDay(datetime.date):
    """datetime.date whose today() is the day the golden content stream was drawn."""

    @classmethod
    def today(cls):
        return cls(*GOLDEN_DAY)


@pytest.fixture(autouse=True)
def golden_day(monkeypatch):
    """The one-pager dates an undated review with date.today(); fix today for every scenario."""
    monkeypatch.setattr(one_pager, "date", _GoldenDay)


@pytest.fixture
def private_temp(monkeypatch, tmp_path):
    """Send tempfile's default directory to a folder this test owns."""
    folder = tmp_path / "system-temp"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


@pytest.fixture
def converter(monkeypatch, tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / report_output._PDF_SCRIPT).write_text("# synthetic converter", encoding="utf-8")
    monkeypatch.setattr(report_output, "_SCRIPTS_SRC", scripts)
    return scripts


def test_given_a_converter_that_raises_when_saving_then_the_temporary_markdown_is_left_behind(
    monkeypatch, tmp_path, private_temp, converter
):
    # Defect, pinned as it is today: the temporary Markdown (which may hold secrets) is not removed
    # when the converter raises, and no timeout bounds the converter.
    calls = []

    def run(command, **options):
        calls.append((command, options))
        raise OSError("synthetic converter failure")

    monkeypatch.setattr(report_output.subprocess, "run", run)
    with pytest.raises(OSError, match="synthetic converter failure"):
        report_output._save_report("# Secret-bearing report", tmp_path / "out", "base", "test")
    command, options = calls[0]
    leftover = Path(command[-2])
    assert leftover.parent == private_temp
    assert leftover.name.startswith("test_")
    assert leftover.suffix == ".md"
    assert leftover.read_text(encoding="utf-8") == "# Secret-bearing report"
    assert "timeout" not in options
    assert not (tmp_path / "out" / "base.md").exists()


def test_given_an_fp_review_when_saved_then_the_normalised_report_is_what_reaches_disk(
    monkeypatch, tmp_path, private_temp
):
    monkeypatch.setattr(report_output, "_SCRIPTS_SRC", tmp_path / "missing")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(report_output, "normalize_report", lambda text: "NORMALISED\n" + text)
    saved = report_output._save_report("body", tmp_path / "out", "base", "fp-review")
    assert saved == tmp_path / "out" / "base.md"
    assert saved.read_text(encoding="utf-8") == "NORMALISED\nbody"
    assert list(private_temp.iterdir()) == []


def _content_stream(pdf: bytes) -> bytes:
    return zlib.decompress(re.search(rb"stream\n(.*?)\nendstream", pdf, re.S).group(1))


def _lf(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def _report(path: Path = FIXTURES / "one-pager-review.md") -> str:
    return _lf(path.read_bytes()).decode("utf-8")


def _golden(path: Path = FIXTURES / "one-pager-content.golden") -> bytes:
    return _lf(path.read_bytes())


def test_given_the_fixture_review_when_the_one_pager_is_drawn_then_the_content_stream_is_golden():
    assert _content_stream(one_pager.build(_report(), AVIT)) == _golden()


@pytest.mark.parametrize("ending", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_given_fixtures_checked_out_with_either_line_ending_when_drawn_then_the_stream_is_golden(
    tmp_path, ending
):
    copies = {}
    for name in ("one-pager-review.md", "one-pager-content.golden"):
        copies[name] = tmp_path / name
        copies[name].write_bytes(_lf((FIXTURES / name).read_bytes()).replace(b"\n", ending))
    stream = _content_stream(one_pager.build(_report(copies["one-pager-review.md"]), AVIT))
    assert stream == _golden(copies["one-pager-content.golden"]) == _golden()


def test_given_an_undated_review_when_drawn_then_the_page_shows_today():
    stream = _content_stream(one_pager.build(_report(), AVIT))
    assert b"(2026-11-29) Tj" in stream


def test_given_the_fixture_review_when_the_one_pager_is_drawn_then_it_is_one_winansi_page():
    pdf = one_pager.build(_report(), AVIT)
    assert pdf.startswith(b"%PDF-1.4\n")
    assert pdf.count(b"/Type /Page ") == 1
    assert b"/Type /Pages /Kids [3 0 R] /Count 1" in pdf
    assert pdf.count(b"/Encoding /WinAnsiEncoding") == 3
    assert pdf.endswith(b"%%EOF\n")
    length = int(re.search(rb"/Length (\d+) /Filter /FlateDecode", pdf).group(1))
    stream = re.search(rb"stream\n(.*?)\nendstream", pdf, re.S).group(1)
    assert length == len(stream)


def test_given_text_outside_cp1252_when_drawn_then_it_is_replaced_not_rejected():
    report = _report().replace("Invoice export builds", "Invoice export → 顧客 builds")
    stream = _content_stream(one_pager.build(report, AVIT))
    stream.decode("cp1252")
    assert b"(Invoice export -> ?? builds a shell command from the file name) Tj" in stream


def test_given_the_same_review_when_drawn_twice_then_the_content_stream_is_identical():
    first = _content_stream(one_pager.build(_report(), AVIT))
    second = _content_stream(one_pager.build(_report(), AVIT))
    assert first == second
