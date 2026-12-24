"""Bounded reads of the parts of an untrusted ZIP file (.xlsx, .docx, .pptx, .vsdx).

A ZIP file states each part's inflated size itself, and zipfile.ZipFile.read inflates everything a part
holds before it cuts the result to that size. A small file that states a small size could therefore still
fill the memory, and so can the objects a parser makes for the elements, attributes and names of a part within
its size. This module imports only the standard library, as every kernel leaf does.
"""

from __future__ import annotations

import codecs
import re
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterator
from xml.parsers import expat

MAX_PART = 64 * 1024 * 1024
# The same limits as in web/lib/xml.cjs.
MAX_ELEMENTS = 500_000
ATTRIBUTES_PER_ELEMENT = 4  # on average: MAX_ELEMENTS elements have at most 2,000,000 attributes
MAX_TAG_ATTRIBUTES = 1_000  # of one element
MAX_NAMES = 10_000  # different ones of elements and attributes: a parser keeps each until the end
MAX_DEPTH = 200
_CHUNK = 4 * 1024  # small, so that few finished elements wait to be dropped
# zipfile bounds what one read inflates for these methods only; Office files use no other.
_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
# A start tag over MAX_TAG_ATTRIBUTES. The parser makes all attributes of a tag before it reports the tag. A tag
# has no "<" inside and nothing here backtracks, so the search takes one pass.
_CROWDED_TAG = r"""<[^<>"'=]*+(?:=[^<>"'=]*+(?:"[^"<]*+"|'[^'<]*+')[^<>"'=]*+){%d}""" % (
    MAX_TAG_ATTRIBUTES + 1
)
_CROWDED = {str: re.compile(_CROWDED_TAG), bytes: re.compile(_CROWDED_TAG.encode())}
_UTF_16 = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
_TOO_MANY = "The XML holds too many elements or attributes"


class PartTooLarge(ValueError):
    """A part states an inflated size, or holds more or deeper nested XML, over the limit."""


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


class _Collector:
    """The handlers of a parser: builds the elements named tag, and nothing for the ones around them."""

    def __init__(self, names: dict[str, str], tag: str, limit: int) -> None:
        self.finished: list[ET.Element] = []
        self._names, self._tag, self._limit = names, tag, limit
        self._builder: ET.TreeBuilder | None = None
        self._depth = self._top = self._elements = self._attributes = 0

    def doctype(self, *_declaration: object) -> None:
        raise ET.ParseError("XML with a DOCTYPE or entity declarations is not accepted")

    def start(self, name: str, attributes: dict[str, str]) -> None:
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise PartTooLarge("The XML nests its elements too deeply")
        name = name.rpartition(":")[2]
        if self._builder is None and name == (self._tag or name):
            self._builder, self._top = ET.TreeBuilder(), self._depth
            self._elements = self._attributes = 0
        if self._builder is not None:
            self._elements += 1
            self._attributes += len(attributes)
            self._builder.start(name, attributes)
        if (
            self._elements > self._limit
            or self._attributes > self._limit * ATTRIBUTES_PER_ELEMENT
            or len(self._names) > MAX_NAMES
        ):
            raise PartTooLarge(_TOO_MANY)

    def text(self, text: str) -> None:
        if self._builder is not None:
            self._builder.data(text)

    def end(self, name: str) -> None:
        if self._builder is not None:
            self._builder.end(name)
            if self._depth == self._top:
                self.finished.append(self._builder.close())
                self._builder = None
        self._depth -= 1


def elements(data: bytes | str, tag: str = "", limit: int = MAX_ELEMENTS) -> Iterator[ET.Element]:
    """Each complete element named tag, outermost ones only, or the root without a tag. Element names are given
    without their namespace prefix. Nothing is built for the rest, so memory follows the largest of them:
    PartTooLarge when one holds over limit elements or ATTRIBUTES_PER_ELEMENT times as many attributes, or when
    any element, collected or not, is nested over MAX_DEPTH deep, has over MAX_TAG_ATTRIBUTES attributes or brings
    the part over MAX_NAMES names. ET.ParseError for broken XML and for a DOCTYPE, which could declare more."""
    if isinstance(data, bytes) and (data.startswith(_UTF_16) or 0 in data[:2]):
        data = data.decode("utf-16", "replace")
    if _CROWDED[type(data)].search(data):
        raise PartTooLarge(_TOO_MANY)
    # Without namespaces, so that a long namespace is not repeated in each name that uses it.
    parser = expat.ParserCreate()
    parser.buffer_text = True
    collector = _Collector(parser.intern, tag, limit)
    parser.StartDoctypeDeclHandler = collector.doctype
    parser.StartElementHandler = collector.start
    parser.CharacterDataHandler = collector.text
    parser.EndElementHandler = collector.end
    try:
        for at in range(0, len(data) + _CHUNK, _CHUNK):
            parser.Parse(data[at : at + _CHUNK], at >= len(data))
            yield from collector.finished
            collector.finished.clear()
    except expat.ExpatError as exc:
        raise ET.ParseError(str(exc)) from exc


def column_index(reference: str | None) -> int:
    """The zero-based column of a worksheet cell reference: 0 for A1, 27 for AB7, 0 without letters.
    The reference is untrusted, so a caller bounds the result before it pads a row to it."""
    index = 0
    for letter in re.match(r"[A-Z]*", reference or "").group(0)[:8] or "A":
        index = index * 26 + ord(letter) - 64
    return index - 1
