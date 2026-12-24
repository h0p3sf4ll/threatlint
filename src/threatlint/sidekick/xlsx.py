"""Minimal .xlsx writer and reader (stdlib zipfile + XML), so Sidekick reports need no extra dependency.

Writes one sheet with a styled header, 14-pt cells, auto-fit widths, hyperlinks and an Excel table
(TableStyleMedium2, auto-filter). Every text value is an inline string, never a formula, so a repository
or user name starting with `=` cannot run as a formula when the workbook is opened.
"""

from __future__ import annotations

import contextlib
import re
import zipfile
from xml.sax.saxutils import escape

from threatlint.kernel.zip_parts import (
    column_index,
    elements,
    open_archive,
    read_part,
    shared_string,
)

# An Excel sheet ends at column XFD. A row is padded to its last cell, so the padded cells are counted too.
_MAX_COLUMNS = 16_384
_MAX_CELLS = 2_000_000
_MAX_ROWS = 150_000  # a vReport has 15 columns, so it reaches the cell limit first
# UTF-8 bytes of all cells: a shared string counts for each cell that names it, as each imported row stores its own copy.
_MAX_TEXT = 64 * 1024 * 1024


def _col(index: int) -> str:
    name = ""
    index += 1
    while index:
        index, rest = divmod(index - 1, 26)
        name = chr(65 + rest) + name
    return name


def _clean(text: str) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(text))


def write_xlsx(
    path: str,
    headers: list[str],
    rows: list[list],
    *,
    links: dict[int, int] | None = None,
    table_name: str = "Report",
) -> None:
    """`links` maps a column index to itself when that column holds URLs to render as hyperlinks."""
    links = links or {}
    widths = [len(h) for h in headers]
    for row in rows:
        for i, value in enumerate(row):
            widths[i] = max(widths[i], len(str(value)) if value is not None else 0)
    sheet = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">',
        "<cols>"
        + "".join(
            f'<col min="{i + 1}" max="{i + 1}" width="{min(80, w * 1.25 + 4):.1f}" customWidth="1"/>'
            for i, w in enumerate(widths)
        )
        + "</cols>",
        "<sheetData>",
    ]

    def cell(ref: str, value, style: int) -> str:
        if value is None or value == "":
            return f'<c r="{ref}" s="{style}"/>'
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return f'<c r="{ref}" s="{style}" t="inlineStr"><is><t xml:space="preserve">{escape(_clean(value))}</t></is></c>'
        return f'<c r="{ref}" s="{style}"><v>{value}</v></c>'

    sheet.append(
        '<row r="1">' + "".join(cell(f"{_col(i)}1", h, 1) for i, h in enumerate(headers)) + "</row>"
    )
    hyperlinks = []
    for r, row in enumerate(rows, start=2):
        cells = []
        for i, value in enumerate(row):
            ref = f"{_col(i)}{r}"
            if i in links and value:
                hyperlinks.append((ref, str(value)))
                cells.append(cell(ref, value, 2))
            else:
                cells.append(cell(ref, value, 0))
        sheet.append(f'<row r="{r}">' + "".join(cells) + "</row>")
    sheet.append("</sheetData>")
    if hyperlinks:
        sheet.append(
            "<hyperlinks>"
            + "".join(
                f'<hyperlink ref="{ref}" r:id="rId{n + 2}"/>'
                for n, (ref, _url) in enumerate(hyperlinks)
            )
            + "</hyperlinks>"
        )
    if rows:
        sheet.append('<tableParts count="1"><tablePart r:id="rId1"/></tableParts>')
    sheet.append("</worksheet>")
    last = f"{_col(len(headers) - 1)}{len(rows) + 1}"
    sheet_rels = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    ]
    if rows:
        sheet_rels.append(
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/table" Target="../tables/table1.xml"/>'
        )
    for n, (_ref, url) in enumerate(hyperlinks):
        sheet_rels.append(
            f'<Relationship Id="rId{n + 2}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="{escape(url, {chr(34): "&quot;"})}" TargetMode="External"/>'
        )
    sheet_rels.append("</Relationships>")
    table = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<table xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" id="1" name="{table_name}" displayName="{table_name}" ref="A1:{last}">'
        f'<autoFilter ref="A1:{last}"/><tableColumns count="{len(headers)}">'
        + "".join(f'<tableColumn id="{i + 1}" name="{escape(h)}"/>' for i, h in enumerate(headers))
        + '</tableColumns><tableStyleInfo name="TableStyleMedium2" showFirstColumn="0" showLastColumn="0" showRowStripes="1" showColumnStripes="0"/></table>'
    )
    styles = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="3"><font><sz val="14"/><name val="Calibri"/></font><font><b/><sz val="14"/><name val="Calibri"/></font>'
        '<font><u/><sz val="14"/><color rgb="FF0563C1"/><name val="Calibri"/></font></fonts>'
        '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
        '<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs></styleSheet>'
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as book:
        book.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            + (
                '<Override PartName="/xl/tables/table1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.table+xml"/>'
                if rows
                else ""
            )
            + "</Types>",
        )
        book.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        )
        book.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        book.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>',
        )
        book.writestr("xl/styles.xml", styles)
        book.writestr("xl/worksheets/sheet1.xml", "".join(sheet))
        book.writestr("xl/worksheets/_rels/sheet1.xml.rels", "".join(sheet_rels))
        if rows:
            book.writestr("xl/tables/table1.xml", table)


def read_xlsx(path: str) -> list[list]:
    """Rows of the first sheet as Python values (numbers, strings, None). Handles shared and inline strings.
    The workbook is untrusted: ValueError when a part or the sheet is too large, or there is no sheet."""
    with open_archive(path) as book:
        names = book.namelist()
        shared = []
        if "xl/sharedStrings.xml" in names:
            strings = read_part(book, "xl/sharedStrings.xml")
            shared = ["".join(t.text or "" for t in si.iter("t")) for si in elements(strings, "si")]
        sheets = sorted(n for n in names if n.startswith("xl/worksheets/sheet"))
        if not sheets:
            raise ValueError("The workbook has no worksheet")
        sheet = "xl/worksheets/sheet1.xml" if "xl/worksheets/sheet1.xml" in names else sheets[0]
        data = read_part(book, sheet)
    rows, cells, size = [], 0, 0
    for row in elements(data, "row"):
        values = {}
        for c in row.findall("c"):
            kind, value = c.get("t"), c.findtext("v") or None
            if kind == "s":
                value = shared_string(shared, value)
            elif kind == "inlineStr":
                value = "".join(t.text or "" for t in c.iter("t"))
            size += len((value or "").encode())
            if size > _MAX_TEXT:
                raise ValueError("The worksheet is too large to import")
            if value and kind not in ("s", "inlineStr"):
                with contextlib.suppress(ValueError):
                    value = int(value) if re.fullmatch(r"-?\d+", value) else float(value)
            values[column_index(c.get("r"))] = value
        if values:
            width = max(values) + 1
            cells += width
            if width > _MAX_COLUMNS or cells > _MAX_CELLS or len(rows) >= _MAX_ROWS:
                raise ValueError("The worksheet is too large to import")
            rows.append([values.get(i) for i in range(width)])
    return rows
