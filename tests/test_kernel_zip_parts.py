"""Bounded reads of the parts of an untrusted ZIP file (threatlint.kernel.zip_parts), and the readers built on it."""

import io
import struct
import tracemalloc
import zipfile

import pytest

from threatlint import abap_scanner, design_inputs
from threatlint.kernel.zip_parts import PartTooLarge, column_index, read_part
from threatlint.sidekick import xlsx

SHEET = "xl/worksheets/sheet1.xml"
FAR_COLUMNS = ["XFE", "Z" * 400]


def _zip(name: str, content: bytes, declared: int | None = None) -> io.BytesIO:
    """A ZIP file with one part; declared is a false inflated size for its directory entry."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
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


def _cell(column: str, text: str) -> str:
    return f'<c r="{column}1" t="inlineStr"><is><t>{text}</t></is></c>'


def test_given_a_part_when_read_then_its_bytes_are_returned_up_to_the_limit():
    with zipfile.ZipFile(_zip("a.xml", b"12345")) as archive:
        assert read_part(archive, "a.xml", 5) == b"12345"
        with pytest.raises(PartTooLarge, match="a.xml is too large"):
            read_part(archive, "a.xml", 4)
    with zipfile.ZipFile(_zip("empty.xml", b"")) as archive:
        assert read_part(archive, "empty.xml") == b""


def test_given_a_part_that_understates_its_size_when_read_then_it_is_refused_before_it_inflates():
    with zipfile.ZipFile(_zip("a.xml", b" " * 32 * 1024 * 1024, declared=4)) as archive:
        tracemalloc.start()
        try:
            with pytest.raises(zipfile.BadZipFile):
                read_part(archive, "a.xml")
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    assert peak < 1024 * 1024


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
