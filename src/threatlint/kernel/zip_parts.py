"""Bounded reads of the parts of an untrusted ZIP file (.xlsx, .docx, .pptx, .vsdx).

A ZIP file states each part's inflated size itself, and zipfile.ZipFile.read inflates everything a part
holds before it cuts the result to that size. A small file that states a small size could therefore still
fill the memory. This module imports only the standard library, as every kernel leaf does.
"""

from __future__ import annotations

import re
import zipfile

MAX_PART = 64 * 1024 * 1024


class PartTooLarge(ValueError):
    """A part states an inflated size over the limit."""


def read_part(
    archive: zipfile.ZipFile, name: str | zipfile.ZipInfo, limit: int = MAX_PART
) -> bytes:
    """The bytes of one part, inflating no more than its stated size. PartTooLarge over the limit;
    zipfile.BadZipFile when the part does not have the size and content the archive states."""
    info = name if isinstance(name, zipfile.ZipInfo) else archive.getinfo(name)
    if info.file_size > limit:
        raise PartTooLarge(f"{info.filename} is too large")
    with archive.open(info) as part:
        return part.read(info.file_size + 1)


def column_index(reference: str | None) -> int:
    """The zero-based column of a worksheet cell reference: 0 for A1, 27 for AB7, 0 without letters.
    The reference is untrusted, so a caller bounds the result before it pads a row to it."""
    index = 0
    for letter in re.match(r"[A-Z]*", reference or "").group(0)[:8] or "A":
        index = index * 26 + ord(letter) - 64
    return index - 1
