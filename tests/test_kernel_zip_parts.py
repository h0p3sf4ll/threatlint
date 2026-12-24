"""Bounded reads of the parts of an untrusted ZIP file (threatlint.kernel.zip_parts), and the readers built on it."""

import io
import struct
import tracemalloc
import xml.etree.ElementTree as ET
import zipfile
from contextlib import contextmanager

import pytest

from threatlint import abap_scanner, design_inputs
from threatlint.kernel.zip_parts import (
    MAX_DEPTH,
    PartTooLarge,
    column_index,
    elements,
    read_part,
)
from threatlint.sidekick import xlsx

SHEET = "xl/worksheets/sheet1.xml"
FAR_COLUMNS = ["XFE", "Z" * 400]


def _zip(
    name: str, content: bytes, declared: int | None = None, method: int = zipfile.ZIP_DEFLATED
) -> io.BytesIO:
    """A ZIP file with one part; declared is a false inflated size for its directory entry."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        archive.writestr(name, content)
    if declared is not None:
        data = bytearray(buffer.getvalue())
        struct.pack_into("<I", data, data.rfind(b"PK\x01\x02") + 24, declared)
        buffer = io.BytesIO(data)
    return buffer


def _sheet(tmp_path, *rows: str):
    namespace = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    body = "".join(f"<row>{row}</row>" for row in rows)
    path = tmp_path / "book.xlsx"
    path.write_bytes(
        _zip(
            SHEET,
            f'<worksheet xmlns="{namespace}"><sheetData>{body}</sheetData></worksheet>'.encode(),
        ).getvalue()
    )
    return path


@contextmanager
def _peak_below(size: int):
    tracemalloc.start()
    try:
        yield
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < size


def _cell(column: str, text: str) -> str:
    return f'<c r="{column}1" t="inlineStr"><is><t>{text}</t></is></c>'


def test_given_a_part_when_read_then_its_bytes_are_returned_up_to_the_limit():
    with zipfile.ZipFile(_zip("a.xml", b"12345")) as archive:
        assert read_part(archive, "a.xml", 5) == b"12345"
        with pytest.raises(PartTooLarge, match="a.xml is too large"):
            read_part(archive, "a.xml", 4)
    with zipfile.ZipFile(_zip("empty.xml", b"")) as archive:
        assert read_part(archive, "empty.xml") == b""


@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_given_a_part_that_understates_its_size_when_read_then_it_is_refused_before_it_inflates(
    method,
):
    book = _zip("a.xml", b" " * 32 * 1024 * 1024, declared=4, method=method)
    with zipfile.ZipFile(book) as archive, _peak_below(1024 * 1024):
        with pytest.raises(zipfile.BadZipFile):
            read_part(archive, "a.xml")


def test_given_xml_when_its_elements_are_read_then_each_outermost_one_is_complete():
    xml = "<a><b>1<b>2</b></b>" + " " * 70_000 + "<c><b x='3'/></c>4</a>"
    assert [ET.tostring(b, "unicode").strip() for b in elements(xml, "b")] == [
        "<b>1<b>2</b></b>",
        '<b x="3" />',
    ]
    [root] = elements(xml.encode())
    assert [node.tag for node in root.iter()] == ["a", "b", "b", "c", "b"]
    for broken in ("", "<a>", "<a/><b/>"):
        with pytest.raises(ET.ParseError):
            list(elements(broken))


def test_given_many_elements_when_read_then_memory_and_each_yielded_element_are_bounded():
    with _peak_below(4 * 1024 * 1024):
        assert not list(elements(b"<a>" + b"<c/>" * 200_000 + b"</a>", "row"))
    assert len(list(elements("<a><b><c/></b><b><c/></b></a>", "b", limit=2))) == 2
    with pytest.raises(PartTooLarge, match="too many elements"):
        list(elements("<a><b><c/><c/></b></a>", "b", limit=2))


@pytest.mark.parametrize("tag", ["", "row"], ids=["whole tree", "rows"])
def test_given_nested_elements_when_read_then_a_depth_over_the_limit_is_refused_before_it_fills_memory(
    tag,
):
    def nested(depth: int) -> bytes:
        return b"<a>" * depth + b"</a>" * depth

    assert len(list(elements(nested(MAX_DEPTH), tag))) == (0 if tag else 1)
    for depth in (MAX_DEPTH + 1, 200_000):
        with _peak_below(4 * 1024 * 1024), pytest.raises(PartTooLarge, match="too deeply"):
            list(elements(nested(depth), tag))


@pytest.mark.parametrize(
    ("reference", "index"),
    [("A1", 0), ("Z9", 25), ("AB7", 27), ("XFD1", 16383), ("", 0), (None, 0), ("7", 0)],
)
def test_given_a_cell_reference_when_read_then_its_column_is_zero_based(reference, index):
    assert column_index(reference) == index


def test_given_an_office_part_with_a_false_size_when_extracted_then_the_file_is_refused(tmp_path):
    path = tmp_path / "design.docx"
    path.write_bytes(_zip("word/document.xml", b"<p><t>Hidden</t></p>", declared=4).getvalue())
    with pytest.raises(
        design_inputs.DesignInputError, match="design.docx: not a valid Office file"
    ):
        design_inputs.extract(path)


def test_given_nested_paragraphs_when_extracted_then_each_text_is_read_once_and_in_its_own_line(
    tmp_path,
):
    path = tmp_path / "design.docx"
    box = "<p><t>Browser</t></p><p><t>API</t></p>"
    path.write_bytes(
        _zip(
            "word/document.xml", f"<d><p><t>Fig</t><box>{box}</box><t>ure</t></p></d>".encode()
        ).getvalue()
    )
    assert design_inputs.extract(path).text == "Figure\nBrowser\nAPI"


def test_given_a_document_over_the_xml_limits_when_extracted_then_the_error_says_what_to_do(
    tmp_path,
):
    path = tmp_path / "design.docx"
    path.write_bytes(_zip("word/document.xml", b"<p>" * 201 + b"</p>" * 201).getvalue())
    with pytest.raises(
        design_inputs.DesignInputError, match="too large to read .*; split the document"
    ):
        design_inputs.extract(path)


def test_given_slides_that_share_their_data_when_extracted_then_the_file_is_refused(tmp_path):
    text = "".join(chr(0x4E00 + number * 37 % 20_000) for number in range(3000))
    data = _zip("ppt/slides/slide1.xml", f"<s><p><t>{text}</t></p></s>".encode()).getvalue()
    start, end = data.rfind(b"PK\x01\x02"), data.rfind(b"PK\x05\x06")
    tail = bytearray(data[end:])
    struct.pack_into("<HHI", tail, 8, 3, 3, 3 * (end - start))
    path = tmp_path / "deck.pptx"
    path.write_bytes(data[:start] + 3 * data[start:end] + tail)
    with pytest.raises(design_inputs.DesignInputError, match="inflates beyond the size limit"):
        design_inputs.extract(path)


@pytest.mark.parametrize("far", FAR_COLUMNS, ids=len)
def test_given_a_cell_far_to_the_right_when_a_scanner_report_is_read_then_only_its_columns_are_kept(
    tmp_path, far
):
    path = _sheet(tmp_path, _cell("B", "Custom check") + _cell(far, "x"))
    assert abap_scanner.read_xlsx_rows(path) == [["", "Custom check"]]


@pytest.mark.parametrize("far", FAR_COLUMNS, ids=len)
def test_given_a_cell_past_the_last_excel_column_when_a_workbook_is_imported_then_it_is_refused(
    tmp_path, far
):
    with pytest.raises(ValueError, match="too large to import"):
        xlsx.read_xlsx(str(_sheet(tmp_path, _cell(far, "x"))))


def test_given_rows_that_pad_too_many_cells_when_a_workbook_is_imported_then_it_is_refused(
    tmp_path, monkeypatch
):
    path = _sheet(tmp_path, _cell("C", "x"), _cell("B", "y"))
    monkeypatch.setattr(xlsx, "_MAX_CELLS", 5)
    assert xlsx.read_xlsx(str(path)) == [[None, None, "x"], [None, "y"]]
    monkeypatch.setattr(xlsx, "_MAX_CELLS", 4)
    with pytest.raises(ValueError, match="too large to import"):
        xlsx.read_xlsx(str(path))
