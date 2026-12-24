"""Bounded reads of the parts of an untrusted ZIP file (.xlsx, .docx, .pptx, .vsdx).

A ZIP file states each part's inflated size itself, and zipfile.ZipFile.read inflates everything a part
holds before it cuts the result to that size. A small file that states a small size could therefore still
fill the memory, and so can the objects a parser makes for the elements of a part within its size. This
module imports only the standard library, as every kernel leaf does.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterator

MAX_PART = 64 * 1024 * 1024
# As MAX_XML_ELEMENTS and MAX_XML_DEPTH in web/lib/xml.cjs.
MAX_ELEMENTS = 500_000
MAX_DEPTH = 200
_CHUNK = 4 * 1024  # small, so that few finished elements wait to be dropped
# zipfile bounds what one read inflates for these methods only; Office files use no other.
_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)


class PartTooLarge(ValueError):
    """A part states an inflated size, or holds more or deeper nested XML elements, over the limit."""


def read_part(
    archive: zipfile.ZipFile, name: str | zipfile.ZipInfo, limit: int = MAX_PART
) -> bytes:
    """The bytes of one part, inflating no more than its stated size. PartTooLarge over the limit;
    zipfile.BadZipFile when the part does not have the size and content the archive states, or uses a
    compression method Office files do not."""
    info = name if isinstance(name, zipfile.ZipInfo) else archive.getinfo(name)
    if info.compress_type not in _METHODS:
        raise zipfile.BadZipFile(f"{info.filename} uses an unsupported compression method")
    if info.file_size > limit:
        raise PartTooLarge(f"{info.filename} is too large")
    with archive.open(info) as part:
        return part.read(info.file_size + 1)


def elements(data: bytes | str, tag: str = "", limit: int = MAX_ELEMENTS) -> Iterator[ET.Element]:
    """Each complete element named tag, outermost ones only, or the root without a tag. The rest of the tree is
    dropped as it is read, so memory follows the largest of them: PartTooLarge when one holds over limit elements,
    or when any element, collected or not, is nested over MAX_DEPTH deep."""
    parser = ET.XMLPullParser(("start", "end"))
    open_elements: list[ET.Element] = []
    depth = count = 0  # where the element being collected starts, and its elements so far
    for at in range(0, len(data) + _CHUNK, _CHUNK):
        if at < len(data):
            parser.feed(data[at : at + _CHUNK])
        else:
            parser.close()
        for event, element in parser.read_events():
            if event == "start":
                open_elements.append(element)
                if len(open_elements) > MAX_DEPTH:
                    raise PartTooLarge("The XML nests its elements too deeply")
                if not depth and element.tag == (tag or element.tag):
                    depth, count = len(open_elements), 0
                count += 1
                if depth and count > limit:
                    raise PartTooLarge("The XML holds too many elements")
                continue
            open_elements.pop()
            if len(open_elements) < depth:
                yield element
                depth = 0
            if not depth and open_elements:
                open_elements[-1].remove(element)


def column_index(reference: str | None) -> int:
    """The zero-based column of a worksheet cell reference: 0 for A1, 27 for AB7, 0 without letters.
    The reference is untrusted, so a caller bounds the result before it pads a row to it."""
    index = 0
    for letter in re.match(r"[A-Z]*", reference or "").group(0)[:8] or "A":
        index = index * 26 + ord(letter) - 64
    return index - 1
