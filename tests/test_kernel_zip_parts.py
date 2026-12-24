"""Bounded reads of the parts of an untrusted ZIP file (threatlint.kernel.zip_parts), and the readers built on it."""

import io
import re
import struct
import tracemalloc
import xml.etree.ElementTree as ET
import zipfile
from contextlib import contextmanager, suppress
from pathlib import Path

import pytest

from threatlint import abap_scanner, design_inputs
from threatlint.kernel.zip_parts import (
    ATTRIBUTES_PER_ELEMENT,
    MAX_DEPTH,
    MAX_ELEMENTS,
    MAX_NAMES,
    MAX_TAG_ATTRIBUTES,
    PartTooLarge,
    column_index,
    elements,
    open_archive,
    read_part,
    shared_string,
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


@pytest.mark.parametrize(
    ("signature", "offset", "value"),
    [
        (b"PK\x01\x02", 8, b"\x01"),
        (b"PK\x01\x02", 8, b"\x20"),
        (b"PK\x01\x02", 6, b"\xff"),
        (b"PK\x01\x02", 46, b"\xff"),
        (b"PK\x03\x04", 36, b"\xff" * 4),
        (b"PK\x05\x06", 16, b"\xff\xff"),
    ],
    ids=["encrypted", "patch data", "later version", "name", "content", "offset"],
)
def test_given_a_damaged_or_encrypted_file_when_read_then_it_is_a_bad_zip_file(
    tmp_path, signature, offset, value
):
    data = bytearray(_zip("\u00e9.xml", b"<a>1234567890</a>").getvalue())
    at = data.rfind(signature) + offset
    data[at : at + len(value)] = value
    path = tmp_path / "book.xlsx"
    path.write_bytes(data)
    with pytest.raises(zipfile.BadZipFile), open_archive(path) as archive:
        read_part(archive, "\u00e9.xml")


def test_given_xml_when_its_elements_are_read_then_each_outermost_one_is_complete():
    xml = "<a><b>1<b>2</b></b>" + " " * 70_000 + "<c><b x='3'/></c>4</a>"
    assert [ET.tostring(b, "unicode").strip() for b in elements(xml, "b")] == [
        "<b>1<b>2</b></b>",
        '<b x="3" />',
    ]
    [root] = elements(xml.encode())
    assert [node.tag for node in root.iter()] == ["a", "b", "b", "c", "b"]
    unknown = [f"<?xml version='1.0' encoding='{name}'?><a/>".encode() for name in ("nope", "big5")]
    doctype = "<!DOCTYPE a><a/>"
    for broken in ("", "<a>", "<a/><b/>", doctype, doctype.encode("utf-16"), *unknown):
        with pytest.raises(ET.ParseError):
            list(elements(broken))


def test_given_a_long_namespace_when_read_then_it_is_not_repeated_in_each_name():
    names = [f"p:n{number}" for number in range(200)]
    xml = f"<p:a xmlns:p='{'u' * 100_000}'><p:b {"='' ".join(names)}=''/></p:a>"
    with _peak_below(2 * 1024 * 1024):
        [found] = elements(xml, "b")
    assert (found.tag, list(found.attrib)) == ("b", names)


def test_given_many_elements_when_read_then_memory_and_each_yielded_element_are_bounded():
    with _peak_below(4 * 1024 * 1024):
        assert not list(elements(b"<a>" + b"<c/>" * 200_000 + b"</a>", "row"))
    gap = (
        " " * 5000
    )  # more than the parser gets at a time, so what is finished before it is dropped
    for rows in (f"<b><c/></b>{gap}<b><c/></b>", f"<b/><b>{gap}<c/></b>"):
        assert len(list(elements(f"<a>{rows}</a>", "b", limit=2))) == 2
    row = "<a z=''><b{}><c d='' e='' f='' g=''/></b></a>".format
    assert len(list(elements(row(" h='' i='' j='' k=''"), "b", limit=2))) == 1
    for over in (
        "<a><b><c/><c/></b></a>",
        "<a><b><c/></b><b><c/></b></a>",
        f"<a><b/><b><c/>{gap}<c/></b></a>",
        row(" h='' i='' j='' k='' l=''"),
    ):
        with pytest.raises(PartTooLarge, match="too many elements or attributes"):
            list(elements(over, "b", limit=2))


def test_given_rows_after_a_long_comment_when_read_then_those_the_parser_held_back_are_bounded():
    # The parser tries an unfinished comment again each time its data has doubled: this one ends just after a try.
    xml = f"<a><!--{'x' * 2**20}-->{'<b/>' * 200_000}</a>"
    # An older parser holds nothing back, and then every row is read.
    with _peak_below(4 * 1024 * 1024), suppress(PartTooLarge):
        assert sum(1 for _row in elements(xml, "b", limit=2000)) == 200_000


@pytest.mark.parametrize("encoding", ["", "utf-8", "utf-16", "utf-16-le", "utf-16-be"])
def test_given_a_tag_with_many_attributes_when_read_then_it_is_refused_before_they_are_made(
    encoding,
):
    def tag(count: int) -> bytes | str:
        xml = "<a" + "".join(f" n{number} = '>'" for number in range(count)) + "/>"
        return xml.encode(encoding) if encoding else xml

    [element] = elements(tag(MAX_TAG_ATTRIBUTES))
    assert len(element.attrib) == MAX_TAG_ATTRIBUTES
    for xml in (tag(MAX_TAG_ATTRIBUTES + 1), tag(50_000)):
        with _peak_below(4 * 1024 * 1024), pytest.raises(PartTooLarge, match="or attributes"):
            list(elements(xml))


@pytest.mark.parametrize("element", ["<{}/>", "<b {}=''/>", "<b xmlns:{}='u'/>"])
def test_given_many_different_names_around_the_rows_when_read_then_they_are_bounded(element):
    def named(count: int) -> str:
        return "<a><b/>" + "".join(element.format(f"n{number}") for number in range(count)) + "</a>"

    assert not list(elements(named(MAX_NAMES - 2), "row"))
    with pytest.raises(PartTooLarge, match="too many elements"):
        list(elements(named(MAX_NAMES - 1), "row"))


def test_given_the_xml_limits_when_compared_then_the_workbench_has_the_same():
    source = (Path(__file__).parents[1] / "web" / "lib" / "xml.cjs").read_text(encoding="utf-8")
    limits = dict(re.findall(r"^const ([A-Z_]+) = ([\d_]+);", source, re.M))
    assert {name: int(value) for name, value in limits.items()} == {
        "MAX_XML_ELEMENTS": MAX_ELEMENTS,
        "ATTRIBUTES_PER_ELEMENT": ATTRIBUTES_PER_ELEMENT,
        "MAX_TAG_ATTRIBUTES": MAX_TAG_ATTRIBUTES,
        "MAX_XML_NAMES": MAX_NAMES,
        "MAX_XML_DEPTH": MAX_DEPTH,
    }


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


@pytest.mark.parametrize(
    ("index", "text"),
    [
        ("1", "b"),
        (" 0 ", "a"),
        ("2", ""),
        ("-1", ""),
        ("x", ""),
        ("\u00b2", ""),
        ("", ""),
        (None, ""),
    ]
    + [("9" * 5000, "")],
    ids=lambda value: str(value)[:5],
)
def test_given_a_shared_string_index_when_read_then_a_bad_one_is_empty(index, text):
    assert shared_string(["a", "b"], index) == text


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


@pytest.mark.parametrize(("limit", "enough"), [("_MAX_XLSX_ROWS", 2), ("_MAX_XLSX_TEXT", 4)])
def test_given_a_scanner_report_when_read_then_only_rows_with_text_are_kept_up_to_a_limit(
    tmp_path, monkeypatch, limit, enough
):
    shared = '<c r="A1" t="s"><v>0</v></c>'  # its two bytes count for each row that names it
    path = _sheet(tmp_path, "", shared, "<c/>", _cell("B", ""), shared, "")
    with zipfile.ZipFile(path, "a") as book:
        book.writestr("xl/sharedStrings.xml", "<sst><si><t>\u00e9</t></si></sst>")
    monkeypatch.setattr(abap_scanner, limit, enough)
    assert abap_scanner.read_xlsx_rows(path) == [["\u00e9"], ["\u00e9"]]
    monkeypatch.setattr(abap_scanner, limit, enough - 1)
    with pytest.raises(abap_scanner.AbapError, match="sheet1.xml in the XLSX is too large"):
        abap_scanner.read_xlsx_rows(path)


@pytest.mark.parametrize("far", FAR_COLUMNS, ids=len)
def test_given_a_cell_past_the_last_excel_column_when_a_workbook_is_imported_then_it_is_refused(
    tmp_path, far
):
    with pytest.raises(ValueError, match="too large to import"):
        xlsx.read_xlsx(str(_sheet(tmp_path, _cell(far, "x"))))


@pytest.mark.parametrize(
    ("limit", "enough"), [("_MAX_CELLS", 5), ("_MAX_ROWS", 2), ("_MAX_TEXT", 5)]
)
def test_given_a_workbook_when_imported_then_its_padded_cells_rows_and_text_are_bounded(
    tmp_path, monkeypatch, limit, enough
):
    shared = (
        '<c r="{}1" t="s"><v>0</v></c>'.format
    )  # its two bytes count for each cell that names it
    path = _sheet(tmp_path, shared("C"), '<c r="A1"><v/></c><c r="A1"><v>7</v></c>' + shared("B"))
    with zipfile.ZipFile(path, "a") as book:
        book.writestr("xl/sharedStrings.xml", "<sst><si><t>\u00e9</t></si></sst>")
    monkeypatch.setattr(xlsx, limit, enough)
    assert xlsx.read_xlsx(str(path)) == [[None, None, "\u00e9"], [7, "\u00e9"]]
    monkeypatch.setattr(xlsx, limit, enough - 1)
    with pytest.raises(ValueError, match="too large to import"):
        xlsx.read_xlsx(str(path))


def test_given_a_workbook_without_a_worksheet_when_imported_then_the_error_says_so(tmp_path):
    path = tmp_path / "book.xlsx"
    path.write_bytes(_zip("xl/workbook.xml", b"<workbook/>").getvalue())
    with pytest.raises(ValueError, match="no worksheet"):
        xlsx.read_xlsx(str(path))
