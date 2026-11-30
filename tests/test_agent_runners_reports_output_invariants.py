"""Feature: saved reports and the one-page summary keep their shape and their temporary files.

_save_report writes the report to a temporary Markdown file before converting it, and the one-pager
draws exactly one cp1252 page whose decompressed content stream is a stable golden.
"""

from __future__ import annotations

import re
import tempfile
import zlib
from pathlib import Path

import pytest

from threatlint import one_pager, report_output

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "py-agent-runners-reports"
AVIT = "AVIT000000000000001"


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


def _report() -> str:
    return (FIXTURES / "one-pager-review.md").read_text(encoding="utf-8")


def test_given_the_fixture_review_when_the_one_pager_is_drawn_then_the_content_stream_is_golden():
    golden = (FIXTURES / "one-pager-content.golden").read_bytes().replace(b"\r\n", b"\n")
    assert _content_stream(one_pager.build(_report(), AVIT)) == golden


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
