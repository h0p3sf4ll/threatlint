#!/usr/bin/env python3
"""Convert a Threatlint Markdown report to a readable PDF, using only the Python standard library.

Usage: md_to_pdf.py <input.md> <output.pdf>

The layout is built for two readers:

- Leaders get a first page with the decision: the report's facts as a compact grid, finding counts, and a short
  index of every finding by severity and location, before the executive summary.
- Developers get one card per finding: a severity bar, the verdict as chips, then the evidence and the fix, with
  code shown full width and diffs coloured.

Tables never squeeze: columns are sized from their content, and a table that cannot fit its columns legibly is
shown as one stacked record per row. Horizontal rules, empty template tables and empty sections are left out.
One typeface, Helvetica (regular and bold), is used throughout, including code, so no font or PDF library is needed.
"""

from __future__ import annotations

import re
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

# ── Fonts ─────────────────────────────────────────────────────────────────────
# Glyph widths (per 1000 em) of the standard Helvetica fonts for WinAnsi codes 32-255.
_HELVETICA = (
    278,
    278,
    355,
    556,
    556,
    889,
    667,
    191,
    333,
    333,
    389,
    584,
    278,
    333,
    278,
    278,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    278,
    278,
    584,
    584,
    584,
    556,
    1015,
    667,
    667,
    722,
    722,
    667,
    611,
    778,
    722,
    278,
    500,
    667,
    556,
    833,
    722,
    778,
    667,
    778,
    722,
    667,
    611,
    722,
    667,
    944,
    667,
    667,
    611,
    278,
    278,
    278,
    469,
    556,
    333,
    556,
    556,
    500,
    556,
    556,
    278,
    556,
    556,
    222,
    222,
    500,
    222,
    833,
    556,
    556,
    556,
    556,
    333,
    500,
    278,
    556,
    500,
    722,
    500,
    500,
    500,
    334,
    260,
    334,
    584,
    761,
    556,
    0,
    222,
    556,
    333,
    1000,
    556,
    556,
    333,
    1000,
    667,
    333,
    1000,
    0,
    611,
    0,
    0,
    222,
    222,
    333,
    333,
    350,
    556,
    1000,
    333,
    1000,
    500,
    333,
    944,
    0,
    500,
    667,
    278,
    333,
    556,
    556,
    556,
    556,
    260,
    556,
    333,
    737,
    370,
    556,
    584,
    333,
    737,
    333,
    400,
    584,
    333,
    333,
    333,
    556,
    537,
    278,
    333,
    333,
    365,
    556,
    834,
    834,
    834,
    611,
    667,
    667,
    667,
    667,
    667,
    667,
    1000,
    722,
    667,
    667,
    667,
    667,
    278,
    278,
    278,
    278,
    722,
    722,
    778,
    778,
    778,
    778,
    778,
    584,
    778,
    722,
    722,
    722,
    722,
    667,
    667,
    611,
    556,
    556,
    556,
    556,
    556,
    556,
    889,
    500,
    556,
    556,
    556,
    556,
    278,
    278,
    278,
    278,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    584,
    611,
    556,
    556,
    556,
    556,
    500,
    556,
    500,
)
_HELVETICA_BOLD = (
    278,
    333,
    474,
    556,
    556,
    889,
    722,
    238,
    333,
    333,
    389,
    584,
    278,
    333,
    278,
    278,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    556,
    333,
    333,
    584,
    584,
    584,
    611,
    975,
    722,
    722,
    722,
    722,
    667,
    611,
    778,
    722,
    278,
    556,
    722,
    611,
    833,
    722,
    778,
    667,
    778,
    722,
    667,
    611,
    722,
    667,
    944,
    667,
    667,
    611,
    333,
    278,
    333,
    584,
    556,
    333,
    556,
    611,
    556,
    611,
    556,
    333,
    611,
    611,
    278,
    278,
    556,
    278,
    889,
    611,
    611,
    611,
    611,
    389,
    556,
    333,
    611,
    556,
    778,
    556,
    556,
    500,
    389,
    280,
    389,
    584,
    761,
    556,
    0,
    278,
    556,
    500,
    1000,
    556,
    556,
    333,
    1000,
    667,
    333,
    1000,
    0,
    611,
    0,
    0,
    278,
    278,
    500,
    500,
    350,
    556,
    1000,
    333,
    1000,
    556,
    333,
    944,
    0,
    500,
    667,
    278,
    333,
    556,
    556,
    556,
    556,
    280,
    556,
    333,
    737,
    370,
    556,
    584,
    333,
    737,
    333,
    400,
    584,
    333,
    333,
    333,
    611,
    556,
    278,
    333,
    333,
    365,
    556,
    834,
    834,
    834,
    611,
    722,
    722,
    722,
    722,
    722,
    722,
    1000,
    722,
    667,
    667,
    667,
    667,
    278,
    278,
    278,
    278,
    722,
    722,
    778,
    778,
    778,
    778,
    778,
    584,
    778,
    722,
    722,
    722,
    722,
    667,
    667,
    611,
    556,
    556,
    556,
    556,
    556,
    556,
    889,
    556,
    556,
    556,
    556,
    556,
    278,
    278,
    278,
    278,
    611,
    611,
    611,
    611,
    611,
    611,
    611,
    584,
    611,
    611,
    611,
    611,
    611,
    556,
    611,
    556,
)
_REPLACE = {
    "\u2192": "->",
    "\u2190": "<-",
    "\u21d2": "=>",
    "\u2264": "<=",
    "\u2265": ">=",
    "\u2260": "!=",
    "\u2713": "v",
    "\u2714": "v",
    "\u2717": "x",
    "\u2718": "x",
    "\u00a0": " ",
    "\u2009": " ",
    "\u202f": " ",
    "\u2011": "-",
    "\u2212": "-",
    "\u2502": "|",
    "\u251c": "+",
    "\u2514": "+",
    "\u2500": "-",
    "\u2026": "...",
    "\u2192\ufe0f": "->",
    "\u26a0": "!",
    "\u26a0\ufe0f": "!",
    "\u2705": "v",
    "\u274c": "x",
    "\u2022": "\u2022",
    "\u25cf": "\u2022",
}

# ── Page and palette ──────────────────────────────────────────────────────────
PAGE_W, PAGE_H = 612.0, 792.0  # US Letter
LEFT, RIGHT, TOP, BOTTOM = 50.0, 50.0, 46.0, 54.0
WIDTH = PAGE_W - LEFT - RIGHT
BODY, LEAD = 9.6, 13.6  # body size and line height
SMALL, SMALL_LEAD = 8.6, 11.8  # tables and facts
CODE, CODE_LEAD = 8.2, 11.0
CARD_INDENT = 14.0

INK, MUTED, FAINT, RULE = (
    (0.10, 0.13, 0.17),
    (0.34, 0.39, 0.45),
    (0.52, 0.57, 0.62),
    (0.86, 0.88, 0.91),
)
ACCENT, ACCENT_TINT = (0.05, 0.36, 0.42), (0.92, 0.96, 0.96)
PANEL, CODE_BG, ADD_BG, DEL_BG = (
    (0.965, 0.970, 0.976),
    (0.957, 0.961, 0.969),
    (0.886, 0.953, 0.906),
    (0.988, 0.906, 0.902),
)
ADD_INK, DEL_INK, CODE_INK = (0.07, 0.38, 0.20), (0.62, 0.12, 0.10), (0.13, 0.20, 0.27)
SEVERITY = {
    "CRITICAL": (0.60, 0.06, 0.12),
    "HIGH": (0.82, 0.27, 0.07),
    "MEDIUM": (0.72, 0.50, 0.02),
    "LOW": (0.16, 0.42, 0.70),
    "INFO": (0.42, 0.47, 0.53),
    "INFORMATIONAL": (0.42, 0.47, 0.53),
}
VERDICT = {
    "TRUE POSITIVE": (0.70, 0.15, 0.12),
    "FALSE POSITIVE": (0.12, 0.48, 0.33),
    "AMBIGUOUS": (0.55, 0.42, 0.05),
    "CONFIRMED": (0.30, 0.34, 0.40),
    "PLAUSIBLE": (0.30, 0.34, 0.40),
    "THEORETICAL": (0.30, 0.34, 0.40),
}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _encode(text: str) -> bytes:
    text = "".join(_REPLACE.get(char, char) for char in str(text))
    return text.encode("cp1252", errors="replace")


# The width of every byte value 0-255, built from the tables above; bytes below 32 measure 556.
_WIDTHS = {"R": (556,) * 32 + _HELVETICA, "B": (556,) * 32 + _HELVETICA_BOLD}


def _widths(font: str) -> tuple:
    """Bold text is measured with the bold table; regular, italic and code text with the regular one."""
    return _WIDTHS["B"] if font == "B" else _WIDTHS["R"]


def _width(data: bytes, font: str, size: float) -> float:
    return sum(map(_widths(font).__getitem__, data)) * size / 1000.0


def _fit(data: bytes, font: str, size: float, room: float) -> int:
    """How many leading bytes of data fit in room: the most whose width is not more than room, at least one.

    No glyph is narrower than zero, so the first byte that overflows ends the scan, and the cut is the one
    a byte-by-byte search from the end finds, in one pass. The comparison is _width's own expression.
    """
    widths = _widths(font)
    total = 0
    for index, byte in enumerate(data):
        total += widths[byte]
        if total * size / 1000.0 > room:
            return index or 1
    return len(data)


def _truncate(label: bytes, font: str, size: float, limit: float) -> bytes:
    """label when it fits in limit, else its longest start that fits followed by "...", in one pass.

    The cut drops at least the last four bytes, as the footer always has, and gives b"..." when even
    that does not fit. Each candidate is measured as one integer sum, as _width measures it.
    """
    widths = _widths(font)
    if not label or sum(map(widths.__getitem__, label)) * size / 1000.0 <= limit:
        return label
    total = sum(map(widths.__getitem__, b"..."))
    keep = 0
    for index in range(len(label) - 4):
        total += widths[label[index]]
        if total * size / 1000.0 > limit:
            break
        keep = index + 1
    return label[:keep] + b"..."


def _literal(data: bytes) -> bytes:
    return (
        b"("
        + data.replace(b"\\", b"\\\\")
        .replace(b"(", b"\\(")
        .replace(b")", b"\\)")
        .replace(b"\r", b"")
        + b")"
    )


class Canvas:
    """One page, drawn in top-left coordinates."""

    FONTS = {
        "R": b"/F1",
        "B": b"/F2",
        "C": b"/F1",
        "I": b"/F1",
    }  # One typeface: code and emphasis use Helvetica too.

    def __init__(self) -> None:
        self.ops: list[bytes] = []

    def text(
        self, x: float, top: float, data: bytes, font: str = "R", size: float = BODY, color=INK
    ) -> None:
        if not data:
            return
        y = PAGE_H - top - size * 0.82
        self.ops.append(
            b"BT %s %.2f Tf %.3f %.3f %.3f rg %.2f %.2f Td %s Tj ET"
            % (self.FONTS[font], size, *color, x, y, _literal(data))
        )

    def rect(
        self,
        x: float,
        top: float,
        width: float,
        height: float,
        fill=None,
        stroke=None,
        line: float = 0.6,
    ) -> None:
        y = PAGE_H - top - height
        if fill:
            self.ops.append(
                b"%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (*fill, x, y, width, height)
            )
        if stroke:
            self.ops.append(
                b"%.3f %.3f %.3f RG %.2f w %.2f %.2f %.2f %.2f re S"
                % (*stroke, line, x, y, width, height)
            )

    def hline(self, x: float, top: float, width: float, color=RULE, weight: float = 0.6) -> None:
        self.rect(x, top, width, weight, fill=color)


# ── Inline text ───────────────────────────────────────────────────────────────
_INLINE = re.compile(
    r"(\*\*[^*\n]+?\*\*|__[^_\n]+?__|`[^`\n]+`|\[[^\]\n]+\]\([^)\s]+\)|(?<![\w*])\*[^*\n]+?\*(?![\w*])|(?<!\w)_[^_\n]+?_(?!\w))"
)


def runs(text: str, font: str = "R") -> list[tuple[str, str]]:
    """Markdown inline text as (font, text) runs: **bold**, `code`, *italic*, and [links](url) as their text."""
    out: list[tuple[str, str]] = []
    for part in _INLINE.split(text):
        if not part:
            continue
        if (part.startswith("**") and part.endswith("**")) or (
            part.startswith("__") and part.endswith("__")
        ):
            out.append(("B", part[2:-2]))
        elif part.startswith("`") and part.endswith("`"):
            out.append(("C", part[1:-1]))
        elif part.startswith("[") and "](" in part:
            out.append((font, part[1 : part.index("](")]))
        elif len(part) > 2 and part[0] == part[-1] and part[0] in "*_":
            out.append(("I" if font == "R" else font, part[1:-1]))
        else:
            out.append((font, part))
    return out


def plain(text: str) -> str:
    return "".join(piece for _font, piece in runs(text))


@dataclass
class Atom:
    font: str
    data: bytes
    size: float
    color: tuple

    @property
    def width(self) -> float:
        return _width(self.data, self.font, self.size)


def _atom_font(font: str) -> str:
    return "R" if font == "I" else font


def wrap_runs(
    items: list[tuple[str, str]], size: float, width: float, color=INK, code_color=CODE_INK
) -> list[list[Atom]]:
    """Greedy line breaking across mixed-font runs; a word that spans runs (`code`,) never breaks between them."""
    words: list[list[Atom]] = []
    current: list[Atom] = []
    pending_space = False
    for font, text in items:
        for piece in re.split(r"(\s+)", text.replace("\n", " ")):
            if not piece:
                continue
            if piece.isspace():
                if current:
                    words.append(current)
                    current = []
                pending_space = True
                continue
            if pending_space and current:
                words.append(current)
                current = []
            pending_space = False
            atom_size = size
            current.append(
                Atom(font, _encode(piece), atom_size, code_color if font == "C" else color)
            )
    if current:
        words.append(current)

    space = _width(b" ", "R", size)
    lines: list[list[Atom]] = []
    line: list[Atom] = []
    used = 0.0
    for word in words:
        word_width = sum(atom.width for atom in word)
        if (
            word_width > width
        ):  # A long path or identifier breaks inside itself, after a slash where possible.
            if line:
                lines.append(line)
                line, used = [], 0.0
            for atom in word:
                data = atom.data
                while data:
                    room = width - used
                    cut = _fit(data, atom.font, atom.size, room)
                    if cut < len(data):
                        slash = max(
                            data.rfind(b"/", 0, cut),
                            data.rfind(b".", 0, cut),
                            data.rfind(b"_", 0, cut),
                        )
                        if slash >= cut // 2:
                            cut = slash + 1
                    if _width(data[:cut], atom.font, atom.size) > room and line:
                        lines.append(line)
                        line, used = [], 0.0
                        continue
                    piece = Atom(atom.font, data[:cut], atom.size, atom.color)
                    line.append(piece)
                    used += piece.width
                    data = data[cut:]
                    if data:
                        lines.append(line)
                        line, used = [], 0.0
            continue
        extra = word_width + (space if line else 0.0)
        if line and used + extra > width:
            lines.append(line)
            line, used = [], 0.0
            extra = word_width
        if line:
            line.append(Atom("R", b" ", size, color))
        line.extend(word)
        used += extra
    if line:
        lines.append(line)
    return lines or [[]]


def draw_line(canvas: Canvas, x: float, top: float, line: list[Atom], lead: float) -> None:
    cursor = x
    for atom in line:
        offset = (lead - atom.size) / 2 - 0.6
        canvas.text(cursor, top + offset, atom.data, atom.font, atom.size, atom.color)
        cursor += atom.width


# ── Markdown blocks ───────────────────────────────────────────────────────────
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
BULLET = re.compile(r"^(\s*)([-*+])\s+(.*)$")
NUMBERED = re.compile(r"^(\s*)(\d+)[.)]\s+(.*)$")
FIELD = re.compile(r"^\s*\*\*([^*\n]{1,60}?)(?:\s*:\*\*|\*\*\s*:)\s*(.*)$")
LABEL_ONLY = re.compile(r"^\*\*([^*\n]{1,80})\*\*\s*[.:]?$")
TABLE_SEPARATOR = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")
RULE_LINE = re.compile(r"^\s*([-*_])(\s*\1){2,}\s*$")
FINDING = re.compile(
    r"^\s*\[?\s*((?:[A-Z][A-Z0-9]{0,9})-\d{1,5})\s*\]?\s*(?:[\u2014\u2013:|-]+\s*)?(.*)$"
)
LOCATION = re.compile(r"`?((?:[\w.@~-]+/)*[\w.@-]+\.[A-Za-z0-9]{1,8}:\d+(?:[-\u2013]\d+)?)`?")
TIER = re.compile(r"^TIER\s+(\d+)\s*[\u2014\u2013:-]+\s*(.+)$", re.I)
# The eyebrow of the three review types that share one layout and have a one-page summary.
REVIEW_KINDS = {
    "appsec-findings-reviewer": "FINDING REVIEW",
    # The retired id a stored report may still name (AGENT_ALIASES in threatlint/skills.py and
    # web/lib/agents.cjs); this standalone script cannot import them.
    "appsec-fp-reviewer": "FINDING REVIEW",
    "appsec-threat-modeler": "THREAT MODEL",
    "appsec-architecture-reviewer": "ARCHITECTURE REVIEW",
}
# The short facts at the top of a finding card. The three reviews above write them, but the limit
# goes by field name in any report: the card's grid wraps these fields, so they stay in it up to
# CARD_FACT_LIMIT characters; any other field over 90 characters starts the body, and so does the
# reviews' first body field, CARD_BODY, even when it is short or empty.
CARD_FACTS = frozenset(
    {
        "original finding",
        "disposition",
        "decision basis",
        "severity",
        "confidence",
        "location",
        "classification",
        "persona",
        "control domain",
        "principle",
        "owner",
        "effort",
    }
)
CARD_FACT_LIMIT = 400  # One grid row never splits, so a longer fact is drawn as body text instead.
CARD_BODY = "finding and impact"


@dataclass
class Block:
    kind: str  # heading, para, field, item, code, table, quote
    text: str = ""
    level: int = 0
    marker: str = ""
    lines: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    lang: str = ""


def _cells(line: str) -> list[str]:
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|") and not body.endswith("\\|"):
        body = body[:-1]
    return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", body)]


def parse(markdown: str) -> list[Block]:
    blocks: list[Block] = []
    lines = markdown.replace("\r\n", "\n").replace("\t", "    ").split("\n")
    index = 0
    open_block: Block | None = (
        None  # A paragraph, field or list item that soft-wrapped lines continue.
    )
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        index += 1
        fence = re.match(r"^\s*(```+|~~~+)\s*([\w+#.-]*)", line)
        if fence:
            marker, code = fence.group(1), []
            while index < len(lines) and not lines[index].strip().startswith(marker):
                code.append(lines[index].rstrip())
                index += 1
            index += 1
            while code and not code[-1].strip():
                code.pop()
            if code:
                blocks.append(Block("code", lines=code, lang=fence.group(2).lower()))
            open_block = None
            continue
        if not stripped:
            open_block = None
            continue
        if stripped.startswith("|") and index < len(lines) and TABLE_SEPARATOR.match(lines[index]):
            rows = [_cells(line)]
            index += 1
            while index < len(lines) and lines[index].strip().startswith("|"):
                rows.append(_cells(lines[index]))
                index += 1
            blocks.append(Block("table", rows=rows))
            open_block = None
            continue
        if RULE_LINE.match(stripped):
            open_block = None
            continue
        heading = HEADING.match(stripped)
        if heading:
            blocks.append(
                Block("heading", text=heading.group(2).strip(), level=len(heading.group(1)))
            )
            open_block = None
            continue
        if stripped.startswith(">"):
            text = stripped.lstrip(">").strip()
            if open_block and open_block.kind == "quote":
                open_block.text += " " + text
            else:
                open_block = Block("quote", text=text)
                blocks.append(open_block)
            continue
        bullet, numbered = BULLET.match(line), NUMBERED.match(line)
        if bullet or numbered:
            match = bullet or numbered
            depth = min(3, len(match.group(1).replace("\t", "    ")) // 2)
            marker = "\u2022" if bullet else f"{match.group(2)}."
            open_block = Block("item", text=match.group(3).strip(), level=depth, marker=marker)
            blocks.append(open_block)
            continue
        fieldmatch = FIELD.match(line)
        if fieldmatch:
            open_block = Block(
                "field",
                text=fieldmatch.group(2).strip(),
                marker=fieldmatch.group(1).strip().rstrip(":"),
            )
            blocks.append(open_block)
            continue
        if open_block and open_block.kind in ("para", "field", "item", "quote"):
            open_block.text += " " + stripped
            continue
        open_block = Block("para", text=stripped)
        blocks.append(open_block)
    return blocks


# ── Layout rows ───────────────────────────────────────────────────────────────
Painter = Callable[[Canvas, float, float, float], None]  # canvas, x, top, width


@dataclass
class Row:
    height: float
    paint: Painter | None = None
    gap: bool = False
    keep: float = 0.0  # Space that must follow on the same page (headings keep with their content).
    header: "list[Row] | None" = (
        None  # Table header rows repeated when the table continues on a new page.
    )
    bar: tuple | None = None  # Finding cards draw a severity bar beside every row.
    indent: float = 0.0
    page_break: bool = False


def gap(height: float) -> Row:
    return Row(height, gap=True)


def text_rows(
    items: list[tuple[str, str]],
    width: float,
    size: float = BODY,
    lead: float = LEAD,
    color=INK,
    indent: float = 0.0,
    first_prefix: Painter | None = None,
) -> list[Row]:
    rows = []
    for number, line in enumerate(wrap_runs(items, size, width - indent, color)):

        def paint(canvas, x, top, _w, line=line, number=number):
            if number == 0 and first_prefix:
                first_prefix(canvas, x, top, _w)
            draw_line(canvas, x + indent, top, line, lead)

        rows.append(Row(lead, paint))
    return rows


def _severity_of(text: str) -> str:
    upper = plain(text).upper()
    if "/" in upper and sum(word in upper for word in SEVERITY_ORDER) > 1:
        return ""  # An unfilled template ("CRITICAL / HIGH / ...") is not a severity.
    for word in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "INFO"]:
        if re.search(rf"\b{word}\b", upper):
            return "INFO" if word == "INFORMATIONAL" else word
    return ""


def _verdict_of(text: str) -> str:
    upper = plain(text).upper()
    for word in VERDICT:
        if word in upper and not ("/" in upper and sum(w in upper for w in VERDICT) > 1):
            return word
    return ""


def _cell_color(text: str):
    value = plain(text).strip().upper()
    if value in SEVERITY:
        return SEVERITY[value], "B"
    if value in VERDICT and value in ("TRUE POSITIVE", "FALSE POSITIVE", "AMBIGUOUS"):
        return VERDICT[value], "B"
    if value in ("NOT RUN", "BLOCKED", "BLOCK"):
        return DEL_INK, "B"
    return None, None


class Layout:
    """Turns parsed blocks into page rows, applying the report's reader-first structure."""

    def __init__(self, blocks: list[Block]):
        self.blocks = blocks
        self.rows: list[Row] = []
        self.title = "Security report"
        self.facts: list[tuple[str, str]] = []
        self.findings: list[dict] = []

    # Document structure -----------------------------------------------------
    def build(self) -> list[Row]:
        body = self._split_header()
        self.findings = self._collect_findings(body)
        self._cover()
        self._body(self._drop_empty_sections(body))
        return self.rows

    def _split_header(self) -> list[Block]:
        blocks = list(self.blocks)
        if blocks and blocks[0].kind == "heading" and blocks[0].level == 1:
            self.title = plain(blocks.pop(0).text) or self.title
        while blocks and blocks[0].kind == "field" and len(plain(blocks[0].text)) <= 160:
            item = blocks.pop(0)
            self.facts.append((item.marker, item.text))
        return blocks

    def _collect_findings(self, blocks: list[Block]) -> list[dict]:
        findings = []
        current = None
        for block in blocks:
            if block.kind == "heading":
                match = FINDING.match(plain(block.text)) if block.level >= 2 else None
                if match and match.group(1) and not re.fullmatch(r"[A-Z]+-N+", match.group(1)):
                    current = {
                        "id": match.group(1),
                        "title": match.group(2).strip(" *_") or match.group(1),
                        "severity": "",
                        "verdict": "",
                        "location": "",
                        "block": block,
                    }
                    findings.append(current)
                    block.marker = "finding"
                    continue
                if block.level <= 2:
                    current = None
                continue
            if current is None:
                continue
            text = (
                block.text
                if block.kind != "table"
                else " ".join(" ".join(row) for row in block.rows)
            )
            if block.kind == "field":
                key = block.marker.lower()
                if key in ("severity", "risk", "risk level", "rating") and not current["severity"]:
                    current["severity"] = _severity_of(block.text)
                if key in ("disposition", "verdict", "status") and not current["verdict"]:
                    current["verdict"] = _verdict_of(block.text)
            if block.kind == "table":
                for row in block.rows[1:]:
                    if len(row) >= 2 and row[0].strip().lower() in ("severity", "risk"):
                        current["severity"] = current["severity"] or _severity_of(row[1])
            if not current["location"]:
                found = LOCATION.search(text if block.kind != "code" else "")
                if found:
                    current["location"] = found.group(1)
        return findings

    def _drop_empty_sections(self, blocks: list[Block]) -> list[Block]:
        kept = []
        for position, block in enumerate(blocks):
            if block.kind == "table" and not any(
                cell.strip() and cell.strip() not in ("-", "\u2014")
                for row in block.rows[1:]
                for cell in row
            ):
                continue  # An empty template table says nothing.
            if block.kind == "heading" and block.marker != "finding":
                following = next((b for b in blocks[position + 1 :]), None)
                if following is None or (
                    following.kind == "heading"
                    and following.level <= block.level
                    and following.marker != "finding"
                ):
                    continue
            kept.append(block)
        return kept

    # First page -------------------------------------------------------------
    def _cover(self) -> None:
        kind = "SECURITY REPORT"
        reviewed_by = next(
            (plain(v) for k, v in self.facts if k.lower() in ("reviewed by", "agent")), ""
        )
        if reviewed_by:
            # The three review types name the report they produce; other agents name the reviewer.
            kind = REVIEW_KINDS.get(
                reviewed_by.strip().lower(),
                reviewed_by.replace("appsec-", "").replace("-", " ").upper(),
            )

        def eyebrow(canvas, x, top, width):
            canvas.text(x, top, _encode("THREATLINT"), "B", 7.6, ACCENT)
            canvas.text(
                x + _width(b"THREATLINT", "B", 7.6) + 8,
                top,
                _encode("\u00b7  " + kind),
                "R",
                7.6,
                FAINT,
            )

        self.rows.append(Row(14, eyebrow))
        for row in text_rows([("B", self.title)], WIDTH, 18.5, 23.0):
            self.rows.append(row)
        self.rows.append(gap(6))
        if self.facts:
            self._fact_grid(
                [(k, v) for k, v in self.facts if k.lower() not in ("reviewed by",)],
                WIDTH,
                columns=2,
            )
            self.rows.append(gap(10))
        if self.findings:
            self._tiles()
            self.rows.append(gap(12))
            self._finding_index()
            self.rows.append(gap(8))

    def _fact_grid(
        self, facts: list[tuple[str, str]], width: float, columns: int = 2, indent: float = 0.0
    ) -> None:
        if not facts:
            return
        col_w = (width - indent - 14 * (columns - 1)) / columns
        label_w = min(118.0, col_w * 0.42)
        for start in range(0, len(facts), columns):
            chunk = facts[start : start + columns]
            wrapped = [(k, wrap_runs(runs(v), SMALL, col_w - label_w - 6)) for k, v in chunk]
            height = max(len(lines) for _k, lines in wrapped) * SMALL_LEAD + 5

            def paint(canvas, x, top, _w, wrapped=wrapped, height=height):
                for column, (key, lines) in enumerate(wrapped):
                    left = x + indent + column * (col_w + 14)
                    label = wrap_runs([("B", key.upper())], 6.9, label_w)[0]
                    draw_line(
                        canvas,
                        left,
                        top + 1.0,
                        [Atom(a.font, a.data, a.size, MUTED) for a in label],
                        SMALL_LEAD,
                    )
                    for number, line in enumerate(lines):
                        draw_line(
                            canvas, left + label_w + 6, top + number * SMALL_LEAD, line, SMALL_LEAD
                        )
                canvas.hline(x + indent, top + height - 2.5, width - indent, RULE, 0.4)

            self.rows.append(Row(height, paint))

    def _tiles(self) -> None:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            if finding["severity"]:
                counts[finding["severity"]] += 1
        verdicts = {
            name: sum(1 for f in self.findings if f["verdict"] == name)
            for name in ("TRUE POSITIVE", "FALSE POSITIVE", "AMBIGUOUS")
        }
        tiles = [("Findings", str(len(self.findings)), ACCENT)]
        if any(verdicts.values()):
            tiles += [
                (name.title(), str(count), VERDICT[name])
                for name, count in verdicts.items()
                if count or name != "AMBIGUOUS"
            ]
        tiles += [
            (name.title(), str(counts[name]), SEVERITY[name])
            for name in SEVERITY_ORDER
            if counts[name] or name in ("CRITICAL", "HIGH")
        ]
        tiles = tiles[:6]
        tile_w = (WIDTH - 8 * (len(tiles) - 1)) / len(tiles)

        def paint(canvas, x, top, _w):
            for number, (label, value, color) in enumerate(tiles):
                left = x + number * (tile_w + 8)
                canvas.rect(left, top, tile_w, 44, fill=PANEL)
                canvas.rect(left, top, 3, 44, fill=color)
                canvas.text(
                    left + 11, top + 7, _encode(value), "B", 17, color if value != "0" else FAINT
                )
                canvas.text(left + 11, top + 29, _encode(label.upper()), "B", 6.6, MUTED)

        self.rows.append(Row(44, paint))

    def _finding_index(self) -> None:
        rank = {name: number for number, name in enumerate(SEVERITY_ORDER)}
        ordered = sorted(
            self.findings,
            key=lambda f: (f["verdict"] == "FALSE POSITIVE", rank.get(f["severity"], 9)),
        )
        shown = ordered[:30]
        rows = [["ID", "Severity", "Finding", "Where"]]
        for finding in shown:
            label = finding["severity"] or "\u2014"
            if finding["verdict"] in ("TRUE POSITIVE", "FALSE POSITIVE"):
                label += " \u00b7 " + ("TP" if finding["verdict"] == "TRUE POSITIVE" else "FP")
            rows.append(
                [
                    finding["id"],
                    label,
                    finding["title"],
                    f"`{finding['location']}`" if finding["location"] else "\u2014",
                ]
            )
        self._section_label("Findings at a glance")
        self._table(rows, WIDTH, colored_column=1)
        if len(ordered) > len(shown):
            self.rows.extend(
                text_rows(
                    [
                        (
                            "I",
                            f"{len(ordered) - len(shown)} more findings follow in the detailed section.",
                        )
                    ],
                    WIDTH,
                    SMALL,
                    SMALL_LEAD,
                    MUTED,
                )
            )

    def _section_label(self, text: str, color=ACCENT, indent: float = 0.0) -> None:
        def paint(canvas, x, top, _w):
            canvas.text(x + indent, top + 2, _encode(text.upper()), "B", 7.4, color)

        self.rows.append(Row(15, paint, keep=40))

    # Body -------------------------------------------------------------------
    def _body(self, blocks: list[Block]) -> None:
        in_finding: dict | None = None
        findings = {id(f["block"]): f for f in self.findings}
        first_h2 = True
        position = 0
        while position < len(blocks):
            block = blocks[position]
            position += 1
            if block.kind == "heading":
                if block.marker == "finding":
                    in_finding = findings[id(block)]
                    position = self._finding_header(in_finding, blocks, position)
                    continue
                if block.level <= 2:
                    in_finding = None
                    self._h2(block, first_h2)
                    first_h2 = False
                    continue
                self._subheading(block, in_finding)
                continue
            self._block(block, in_finding)

    def _context(self, finding: dict | None) -> tuple[float, tuple | None]:
        if not finding:
            return 0.0, None
        color = VERDICT.get(finding["verdict"]) if finding["verdict"] == "FALSE POSITIVE" else None
        return CARD_INDENT, color or SEVERITY.get(finding["severity"], ACCENT)

    def _push(self, rows: list[Row], finding: dict | None) -> None:
        indent, bar = self._context(finding)
        for row in rows:
            if not row.gap:
                row.indent, row.bar = indent, bar
            self.rows.append(row)

    def _h2(self, block: Block, first: bool) -> None:
        text = plain(block.text)
        tier = TIER.match(text)
        eyebrow, title = (
            (f"TIER {tier.group(1)}", tier.group(2).strip().capitalize()) if tier else ("", text)
        )
        if tier and tier.group(1) != "1" and not first:
            self.rows.append(Row(0, page_break=True))
        else:
            self.rows.append(gap(14 if not first else 6))
        title_lines = wrap_runs([("B", title)], 14.0, WIDTH)

        def paint(canvas, x, top, _w):
            offset = 0.0
            if eyebrow:
                canvas.text(x, top, _encode(eyebrow), "B", 7.4, ACCENT)
                offset = 12.0
            for number, line in enumerate(title_lines):
                draw_line(canvas, x, top + offset + number * 18.0, line, 18.0)
            canvas.hline(x, top + offset + len(title_lines) * 18.0 + 3, WIDTH, ACCENT, 1.1)

        height = (12.0 if eyebrow else 0.0) + len(title_lines) * 18.0 + 10
        self.rows.append(Row(height, paint, keep=60))

    def _subheading(self, block: Block, finding: dict | None) -> None:
        text = plain(block.text)
        fix = re.search(r"\b(fix|remediation|patch|mitigation|tuning)\b", text, re.I)
        color = ADD_INK if fix else (INK if not finding else MUTED)
        self.rows.append(gap(8))
        indent, _bar = self._context(finding)
        size = 11.0 if not finding and block.level <= 3 else 9.4
        lines = wrap_runs(
            [("B", text.upper() if finding else text)], size if not finding else 7.8, WIDTH - indent
        )
        height = len(lines) * (size + 4)

        def paint(canvas, x, top, _w):
            for number, line in enumerate(lines):
                draw_line(
                    canvas,
                    x,
                    top + number * (size + 4),
                    [Atom(a.font, a.data, a.size, color) for a in line],
                    size + 4,
                )

        self._push([Row(height + 3, paint, keep=34)], finding)

    def _finding_header(self, finding: dict, blocks: list[Block], position: int) -> int:
        """Card title, then the finding's short facts as chips and a compact grid."""
        self.rows.append(gap(12))
        indent, bar = self._context(finding)
        chips, facts = [], []
        while position < len(blocks) and blocks[position].kind == "field":
            item = blocks[position]
            key, value = item.marker, plain(item.text)
            lower = key.lower()
            if lower == CARD_BODY or len(value) > (CARD_FACT_LIMIT if lower in CARD_FACTS else 90):
                break
            position += 1
            if lower in ("severity", "risk") and _severity_of(value):
                chips.append((_severity_of(value), SEVERITY[_severity_of(value)]))
            elif lower in ("disposition", "verdict") and _verdict_of(value):
                chips.append((_verdict_of(value), VERDICT[_verdict_of(value)]))
            elif lower == "confidence":
                chips.append((value.upper()[:24], VERDICT.get(value.upper(), MUTED)))
            else:
                facts.append((key, item.text))
        if not chips and finding["severity"]:
            chips.append((finding["severity"], SEVERITY[finding["severity"]]))

        title_lines = wrap_runs(
            [("B", finding["title"])],
            11.6,
            WIDTH - indent - 4 - _width(_encode(finding["id"]), "B", 8.0) - 18,
        )

        def paint(canvas, x, top, _w):
            id_width = _width(_encode(finding["id"]), "B", 8.0) + 10
            canvas.rect(x + indent, top + 1.5, id_width, 13, fill=bar or ACCENT)
            canvas.text(x + indent + 5, top + 4.2, _encode(finding["id"]), "B", 8.0, (1, 1, 1))
            for number, line in enumerate(title_lines):
                draw_line(canvas, x + indent + id_width + 8, top + number * 15.0, line, 15.5)

        header_height = len(title_lines) * 15.0 + 4
        self.rows.append(Row(header_height, paint, keep=60, bar=bar, indent=0))

        if chips:

            def chips_paint(canvas, x, top, _w):
                cursor = x + indent
                for label, color in chips:
                    data = _encode(label)
                    chip_w = _width(data, "B", 7.0) + 12
                    canvas.rect(cursor, top + 1, chip_w, 12.5, stroke=color, line=0.8)
                    canvas.text(cursor + 6, top + 3.8, data, "B", 7.0, color)
                    cursor += chip_w + 6

            self.rows.append(Row(17, chips_paint, bar=bar))
        if facts:
            start = len(self.rows)
            self._fact_grid(facts, WIDTH, columns=2, indent=indent)
            for row in self.rows[start:]:
                row.bar = bar
        self.rows.append(Row(4, None, bar=bar))
        return position

    def _block(self, block: Block, finding: dict | None) -> None:
        indent, _bar = self._context(finding)
        width = WIDTH - indent
        label = LABEL_ONLY.match(block.text.strip()) if block.kind == "para" else None
        if label and len(label.group(1).split()) <= 8:
            color, _font = _cell_color(label.group(1))
            if color:
                self._push(
                    text_rows([("B", label.group(1))], width, 11.0, 15.0, color) + [gap(4)], finding
                )
            else:
                self._subheading(Block("heading", text=label.group(1), level=4), finding)
            return
        if block.kind == "para":
            rows = text_rows(runs(block.text), width)
            self._push(rows + [gap(5)], finding)
        elif block.kind == "field":
            label = block.marker
            value = block.text
            rows = text_rows([("B", label + ": ")] + runs(value), width)
            self._push(rows + [gap(5)], finding)
        elif block.kind == "item":
            pad = 12.0 * block.level
            marker = _encode(block.marker)
            marker_w = 12.0 if block.marker == "\u2022" else _width(marker, "R", BODY) + 5

            def prefix(canvas, x, top, _w, marker=marker, pad=pad):
                canvas.text(x + pad, top + (LEAD - BODY) / 2 - 0.6, marker, "R", BODY, MUTED)

            rows = text_rows(runs(block.text), width, indent=pad + marker_w, first_prefix=prefix)
            self._push(rows + [gap(2.5)], finding)
        elif block.kind == "quote":
            lines = wrap_runs(runs(block.text), BODY, width - 20, MUTED)
            rows = []
            for number, line in enumerate(lines):

                def paint(canvas, x, top, w, line=line, number=number):
                    canvas.rect(x, top, w, LEAD, fill=ACCENT_TINT)
                    canvas.rect(x, top, 2.5, LEAD, fill=ACCENT)
                    draw_line(canvas, x + 12, top, line, LEAD)

                rows.append(Row(LEAD, paint))
            self._push(rows + [gap(6)], finding)
        elif block.kind == "code":
            self._push(self._code(block, width) + [gap(7)], finding)
        elif block.kind == "table":
            start = len(self.rows)
            self._table(block.rows, width)
            moved = self.rows[start:]
            del self.rows[start:]
            self._push(moved + [gap(7)], finding)

    # Code -------------------------------------------------------------------
    def _code(self, block: Block, width: float) -> list[Row]:
        diff = block.lang in ("diff", "patch") or (
            sum(1 for line in block.lines if line[:1] in "+-") >= max(2, len(block.lines) // 3)
            and not block.lang.startswith(("yaml", "yml", "md", "markdown"))
        )
        room = width - 16
        wrapped: list[tuple[bytes, str]] = []
        for line in block.lines:
            kind = ""
            if diff and line.startswith("+") and not line.startswith("+++"):
                kind = "add"
            elif diff and line.startswith("-") and not line.startswith("---"):
                kind = "del"
            data = _encode(line.rstrip())
            if not data:
                wrapped.append((b"", kind))
            while data:
                cut = _fit(data, "R", CODE, room)
                if cut < len(data):
                    breaks = [
                        i + 1 for i in range(cut * 2 // 3, cut) if data[i : i + 1] in b" ,;(."
                    ]
                    cut = breaks[-1] if breaks else cut
                wrapped.append((data[:cut].rstrip(), kind))
                data = data[cut:]
                if data:
                    data = b"    " + data.lstrip()
        rows = []
        last = len(wrapped) - 1
        for number, (data, kind) in enumerate(wrapped):
            top_pad = 6.0 if number == 0 else 0.0
            bottom_pad = 6.0 if number == last else 0.0
            height = CODE_LEAD + top_pad + bottom_pad

            def paint(canvas, x, top, w, data=data, kind=kind, top_pad=top_pad, height=height):
                canvas.rect(x, top, w, height, fill=CODE_BG)
                if kind:
                    canvas.rect(
                        x, top + top_pad, w, CODE_LEAD, fill=ADD_BG if kind == "add" else DEL_BG
                    )
                color = ADD_INK if kind == "add" else DEL_INK if kind == "del" else CODE_INK
                canvas.text(x + 8, top + top_pad + (CODE_LEAD - CODE) / 2, data, "R", CODE, color)

            rows.append(Row(height, paint))
        return rows

    # Tables -----------------------------------------------------------------
    def _table(
        self, raw_rows: list[list[str]], width: float, colored_column: int | None = None
    ) -> None:
        columns = max(len(row) for row in raw_rows)
        rows = [row + [""] * (columns - len(row)) for row in raw_rows]
        keep = [c for c in range(columns) if any(row[c].strip() for row in rows[1:])] or list(
            range(columns)
        )
        rows = [[row[c] for c in keep] for row in rows]
        columns = len(keep)
        header, body = rows[0], rows[1:]
        pad = 7.0

        def word_max(text: str, font: str = "R") -> float:
            widest = 0.0
            for font_name, piece in runs(text, font):
                for word in piece.split():
                    widest = max(
                        widest,
                        _width(
                            _encode(word),
                            "B" if font_name == "B" else ("C" if font_name == "C" else "R"),
                            SMALL,
                        ),
                    )
            return widest

        def text_w(text: str, font: str = "R") -> float:
            return sum(
                _width(_encode(piece), "B" if f == "B" else ("C" if f == "C" else "R"), SMALL)
                for f, piece in runs(text, font)
            )

        minimum = [
            min(
                max([word_max(header[c].upper(), "B")] + [word_max(row[c], "B") for row in body]),
                width * 0.42,
            )
            + 2 * pad
            + 1
            for c in range(columns)
        ]
        natural = [
            max([text_w(header[c].upper(), "B")] + [text_w(row[c], "B") for row in body])
            + 2 * pad
            + 1
            for c in range(columns)
        ]
        # Two columns of label/value stay a table; wide tables become stacked records instead of squeezed columns.
        stacked = (
            sum(minimum) > width
            or (columns >= 5 and sum(natural) > width * 1.4)
            or (columns >= 3 and sum(min(n, width * 0.5) for n in natural) > width * 1.9)
        )
        if stacked:
            self._records(header, body, width)
            return
        if sum(natural) <= width:
            widths = natural if sum(natural) > width * 0.6 else natural
            widths = list(widths)
        else:
            spare = width - sum(minimum)
            want = [max(0.0, n - m) for n, m in zip(natural, minimum)]
            total = sum(want) or 1.0
            widths = [m + spare * w / total for m, w in zip(minimum, want)]
        table_w = sum(widths)

        def wrap_cell(text: str, c: int, font: str = "R") -> tuple[list[list[Atom]], object]:
            color, forced = (
                _cell_color(text) if c == colored_column or columns <= 4 else (None, None)
            )
            if colored_column == c and color is None:
                severity = _severity_of(text)
                color = SEVERITY.get(severity)
                forced = "B" if color else None
            items = runs(text, forced or font)
            return wrap_runs(
                items, SMALL, widths[c] - 2 * pad, color or (MUTED if font == "B" else INK)
            ), color

        def make_row(cells: list[str], head: bool) -> Row:
            wrapped = [
                wrap_cell(cell if not head else cell.upper(), c, "B" if head else "R")[0]
                for c, cell in enumerate(cells)
            ]
            size_lead = SMALL_LEAD if not head else 10.5
            if head:
                wrapped = [
                    wrap_runs([("B", cell.upper())], 6.8, widths[c] - 2 * pad, MUTED)
                    for c, cell in enumerate(cells)
                ]
            height = max(len(cell) for cell in wrapped) * size_lead + 8

            def paint(canvas, x, top, _w, wrapped=wrapped, head=head, height=height):
                if head:
                    canvas.rect(x, top, table_w, height, fill=PANEL)
                left = x
                for c, lines in enumerate(wrapped):
                    for number, line in enumerate(lines):
                        draw_line(canvas, left + pad, top + 4 + number * size_lead, line, size_lead)
                    left += widths[c]
                canvas.hline(x, top + height - 0.5, table_w, RULE, 0.5)

            return Row(height, paint)

        head_row = make_row(header, True)
        head_row.keep = 30
        self.rows.append(head_row)
        for cells in body:
            row = make_row(cells, False)
            row.header = [make_row(header, True)]
            self.rows.append(row)

    def _records(self, header: list[str], body: list[list[str]], width: float) -> None:
        """One block per row: the first cell as its title, the rest as label: value lines."""
        label_w = min(
            max(_width(_encode(plain(h).upper()), "B", 6.8) for h in header[1:]) + 10, width * 0.3
        )
        for cells in body:
            title_lines = wrap_runs(runs(cells[0], "B"), SMALL + 0.4, width - 16)
            pairs = [
                (header[c], cells[c])
                for c in range(1, len(cells))
                if cells[c].strip() and cells[c].strip() != "\u2014"
            ]
            wrapped = []
            for key, value in pairs:
                color, forced = _cell_color(value)
                wrapped.append(
                    (
                        key,
                        wrap_runs(
                            runs(value, forced or "R"), SMALL, width - 16 - label_w, color or INK
                        ),
                    )
                )
            rows: list[Row] = []

            def title_paint(canvas, x, top, w, title_lines=title_lines):
                canvas.rect(x, top, w, len(title_lines) * SMALL_LEAD + 8, fill=PANEL)
                for number, line in enumerate(title_lines):
                    draw_line(canvas, x + 8, top + 4 + number * SMALL_LEAD, line, SMALL_LEAD)

            rows.append(Row(len(title_lines) * SMALL_LEAD + 8, title_paint, keep=SMALL_LEAD * 2))
            for key, lines in wrapped:
                for number, line in enumerate(lines):

                    def paint(canvas, x, top, w, key=key, line=line, number=number):
                        if number == 0:
                            label = wrap_runs([("B", plain(key).upper())], 6.8, label_w - 6)[0]
                            draw_line(
                                canvas,
                                x + 8,
                                top + 0.8,
                                [Atom(a.font, a.data, a.size, MUTED) for a in label],
                                SMALL_LEAD,
                            )
                        draw_line(canvas, x + 8 + label_w, top, line, SMALL_LEAD)

                    rows.append(Row(SMALL_LEAD + (2 if number == len(lines) - 1 else 0), paint))

            def close(canvas, x, top, w):
                canvas.hline(x, top + 2, w, RULE, 0.5)

            rows.append(Row(7, close))
            self.rows.extend(rows)


# ── Pagination and PDF ────────────────────────────────────────────────────────
def paginate(rows: list[Row]) -> list[Canvas]:
    pages = [Canvas()]
    y = TOP
    bottom = PAGE_H - BOTTOM

    def new_page():
        nonlocal y
        pages.append(Canvas())
        y = TOP

    def place(row: Row):
        nonlocal y
        if row.bar:
            pages[-1].rect(LEFT, y, 2.6, row.height, fill=row.bar)
        if row.paint:
            row.paint(pages[-1], LEFT + row.indent, y, WIDTH - row.indent)
        y += row.height

    index = 0
    while index < len(rows):
        row = rows[index]
        index += 1
        if row.page_break:
            # A new tier starts a page only when most of this one is used, so no page is left half empty.
            if y > TOP + (bottom - TOP) * 0.6:
                new_page()
            elif y > TOP:
                y += 18
            continue
        if row.gap:
            if y > TOP:
                y = min(y + row.height, bottom)
            continue
        if y + row.height + row.keep > bottom and y > TOP + 1:
            new_page()
            if row.header:
                for header in row.header:
                    header.bar, header.indent = row.bar, row.indent
                    place(header)
        place(row)
    return pages


def _footer(page: Canvas, number: int, total: int, title: str) -> None:
    page.hline(LEFT, PAGE_H - BOTTOM + 16, WIDTH, RULE, 0.5)
    label = _truncate(_encode(f"Threatlint \u00b7 {title}"), "R", 7.2, WIDTH - 90)
    page.text(LEFT, PAGE_H - BOTTOM + 22, label, "R", 7.2, FAINT)
    count = _encode(f"Page {number} of {total}")
    page.text(
        PAGE_W - RIGHT - _width(count, "R", 7.2), PAGE_H - BOTTOM + 22, count, "R", 7.2, FAINT
    )


def pdf_bytes(pages: list[Canvas], title: str) -> bytes:
    fonts = [b"/Helvetica", b"/Helvetica-Bold"]
    count = len(pages)
    first_page = 3
    font_base = first_page + 2 * count
    font_refs = b" ".join(b"/F%d %d 0 R" % (n + 1, font_base + n) for n in range(len(fonts)))
    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [%s] /Count %d >>"
        % (b" ".join(b"%d 0 R" % (first_page + 2 * n) for n in range(count)), count),
    ]
    for number, page in enumerate(pages):
        stream = zlib.compress(b"\n".join(page.ops))
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents %d 0 R "
            b"/Resources << /Font << %s >> >> >>" % (first_page + 2 * number + 1, font_refs)
        )
        objects.append(
            b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream)
            + stream
            + b"\nendstream"
        )
    objects += [
        b"<< /Type /Font /Subtype /Type1 /BaseFont %s /Encoding /WinAnsiEncoding >>" % font
        for font in fonts
    ]
    objects.append(b"<< /Title %s /Producer (Threatlint) >>" % _literal(_encode(title)))
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        len(objects),
        xref,
    )
    return bytes(out)


def render(markdown: str) -> bytes:
    layout = Layout(parse(markdown))
    rows = layout.build()
    pages = paginate(rows)
    for number, page in enumerate(pages, 1):
        _footer(page, number, len(pages), layout.title)
    return pdf_bytes(pages, layout.title)


def convert(md_text: str, output_path: str) -> None:
    Path(output_path).write_bytes(render(md_text))
    print(f"Saved: {output_path}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: md_to_pdf.py <input.md> <output.pdf>", file=sys.stderr)
        sys.exit(1)
    source = Path(sys.argv[1])
    if not source.exists():
        print(f"Input file not found: {source}", file=sys.stderr)
        sys.exit(1)
    convert(source.read_text(encoding="utf-8"), sys.argv[2])
