"""Feature: tracked files hold no character a reviewer cannot see.

A zero-width space, a byte order mark, a soft hyphen, a bidirectional control, an unusual space or a control
character changes what code does without showing in a diff or an editor. An editor can silently strip one that a
security control depends on (the GitLab comment poster defuses @-mentions with a zero-width space), and
bidirectional controls can make code read differently from how it runs. Every such character is therefore written
as an escape or built in code: a backslash escape or chr(0x200B) in Python, an escape or String.fromCharCode(0x200b)
in JavaScript, a quoted escape in JSON and YAML, an entity in HTML and Markdown.
"""

from __future__ import annotations

import re
import subprocess
import unicodedata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
# Anything but printable ASCII and the three layout controls is looked at one character at a time.
CANDIDATE = re.compile(r"[^\t\n\r\x20-\x7e]")


# Why a reader cannot see a character, by its Unicode category.
REASONS = {
    "Cf": "format character",
    "Zl": "line or paragraph separator",
    "Zp": "line or paragraph separator",
    "Zs": "space that is not U+0020",
    "Cc": "control character",
}


def _unseen_in(text: str) -> list[tuple[int, str, str]]:
    """The line number, character and reason for each character in text that a reader cannot see."""
    found = []
    for match in CANDIDATE.finditer(text):
        reason = REASONS.get(unicodedata.category(match.group()))
        if reason:
            found.append((text.count("\n", 0, match.start()) + 1, match.group(), reason))
    return found


def _tracked_files() -> list[str]:
    try:
        listing = subprocess.run(
            ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("the tracked files can only be listed in a git checkout")
    return [name.decode("utf-8", "surrogateescape") for name in listing.split(b"\0") if name]


def test_given_the_tracked_files_when_read_then_none_holds_a_character_a_reviewer_cannot_see():
    found = []
    for name in _tracked_files():
        try:
            text = (ROOT / name).read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # Removed from the working tree, or not UTF-8 text (images, fonts, archives).
        found += [
            f"{name}:{line}: U+{ord(character):04X} {unicodedata.name(character, 'unnamed')} ({reason})"
            for line, character, reason in _unseen_in(text)
        ]

    assert not found, (
        "write each of these as an escape, or build it in code (see this module's docstring):\n"
        + "\n".join(found)
    )


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        pytest.param(0x200B, "format character", id="zero-width-space"),
        pytest.param(0xFEFF, "format character", id="byte-order-mark"),
        pytest.param(0x00AD, "format character", id="soft-hyphen"),
        pytest.param(0x202E, "format character", id="right-to-left-override"),
        pytest.param(0x2066, "format character", id="left-to-right-isolate"),
        pytest.param(0x2028, "line or paragraph separator", id="line-separator"),
        pytest.param(0x00A0, "space that is not U+0020", id="no-break-space"),
        pytest.param(0x001B, "control character", id="escape"),
        pytest.param(0x0000, "control character", id="null"),
    ],
)
def test_given_a_character_a_reader_cannot_see_when_text_is_searched_then_it_is_found_with_its_reason(
    code, reason
):
    assert _unseen_in("a" + chr(code) + "b") == [(1, chr(code), reason)]


@pytest.mark.parametrize(
    "code",
    [
        pytest.param(0x09, id="tab"),
        pytest.param(0x0A, id="line-feed"),
        pytest.param(0x0D, id="carriage-return"),
        pytest.param(0x20, id="space"),
        pytest.param(0xE9, id="accented-letter"),
        pytest.param(0x2192, id="arrow"),
        pytest.param(0x2705, id="emoji"),
        pytest.param(0xFE0F, id="emoji-variation-selector"),
    ],
)
def test_given_an_ordinary_character_when_text_is_searched_then_nothing_is_found(code):
    assert _unseen_in("a" + chr(code) + "b") == []


def test_given_such_characters_on_several_lines_when_text_is_searched_then_each_carries_its_line():
    text = "first\nsecond" + chr(0x200B) + "\r\n" + chr(0x202E) + "third\tend\n"

    assert _unseen_in(text) == [
        (2, chr(0x200B), "format character"),
        (3, chr(0x202E), "format character"),
    ]
