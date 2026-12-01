"""Feature: tracked files hold no character a reviewer cannot see.

A zero-width space, a byte order mark, a soft hyphen, a bidirectional control, an unusual space, a control
character, a blank filler, a variation selector, a private-use character or another default-ignorable code point
(the ones listed below) changes what code does without showing in a diff or an editor. An editor can silently strip
one that a security control depends on (the GitLab comment poster defuses @-mentions with a zero-width space), and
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
    "Co": "private-use character",
}

# Characters a reader cannot see in a category that also holds visible ones, by code point. U+FE0F, the
# emoji presentation selector, stays allowed: tracked docs use it after emoji.
_HANGUL_FILLERS = (0x115F, 0x1160, 0x3164, 0xFFA0)
_VARIATION_SELECTORS = (
    *range(0x180B, 0x180E),
    0x180F,
    *range(0xFE00, 0xFE0F),
    *range(0xE0100, 0xE01F0),
)
# Default-ignorable code points that the categories above miss: two Khmer vowels that render as nothing (and
# may sit inside an identifier), and the ranges unassigned in Unicode 15.1. The whole unassigned category is
# not flagged: a Python with older Unicode data would then flag emoji assigned since.
_DEFAULT_IGNORABLE = (
    0x17B4,
    0x17B5,
    0x2065,
    *range(0xFFF0, 0xFFF9),
    0xE0000,
    *range(0xE0002, 0xE0020),
    *range(0xE0080, 0xE0100),
    *range(0xE01F0, 0xE1000),
)
UNSEEN = {
    0x034F: "combining grapheme joiner",
    **dict.fromkeys(_HANGUL_FILLERS, "Hangul filler"),
    0x2800: "blank Braille pattern",
    **dict.fromkeys(_VARIATION_SELECTORS, "variation selector"),
    **dict.fromkeys(_DEFAULT_IGNORABLE, "default-ignorable character"),
}


def _unseen_in(text: str) -> list[tuple[int, str, str]]:
    """The line number, character and reason for each character in text that a reader cannot see."""
    found = []
    for match in CANDIDATE.finditer(text):
        character = match.group()
        reason = REASONS.get(unicodedata.category(character)) or UNSEEN.get(ord(character))
        if reason:
            found.append((text.count("\n", 0, match.start()) + 1, character, reason))
    return found


def _tracked_files(root: Path = ROOT, run=subprocess.run) -> list[str]:
    """The tracked file names. Skips only outside a git checkout (a source distribution); in a
    checkout, a git that fails or cannot start fails the test with its message."""
    if not (root / ".git").exists():
        pytest.skip("the tracked files can only be listed in a git checkout")
    try:
        listing = run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    except subprocess.CalledProcessError as exc:
        message = (exc.stderr or b"").decode("utf-8", "replace").strip()
        pytest.fail(f"git ls-files failed in a git checkout: {message or exc}")
    except OSError as exc:
        pytest.fail(f"git ls-files could not start in a git checkout: {exc}")
    return [name.decode("utf-8", "surrogateescape") for name in listing.split(b"\0") if name]


# Tracked text files that are deliberately not UTF-8, and so are not checked, with the reason.
NOT_UTF8 = {
    "tests/fixtures/py-agent-runners-reports/one-pager-content.golden": (
        "a PDF content stream: its text is WinAnsi bytes, compared byte for byte"
    ),
}
_UTF16_BYTE_ORDER_MARKS = (bytes((0xFF, 0xFE)), bytes((0xFE, 0xFF)))
# Source and document types are always read as text, so a NUL byte cannot hide the rest of such a file.
ALWAYS_TEXT = frozenset(
    (".py", ".js", ".cjs", ".mjs", ".ts", ".json", ".yml", ".yaml", ".toml", ".cfg", ".ini")
    + (".md", ".txt", ".html", ".css", ".svg", ".xml", ".sh", ".ps1")
)


def _read_text(data: bytes, always_text: bool = False) -> str | None:
    """The text of a tracked file, or None for a binary one, told apart as git does: a NUL byte in
    the first 8,000 bytes means binary, unless the file's type is always text. Raises ValueError
    for text that cannot be checked."""
    if data.startswith(_UTF16_BYTE_ORDER_MARKS):
        raise ValueError("UTF-16: save it as UTF-8 so that it can be checked")
    if not always_text and 0 in data[:8000]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("not UTF-8: save it as UTF-8 so that it can be checked") from None


def test_given_the_tracked_files_when_read_then_none_holds_a_character_a_reviewer_cannot_see():
    found = []
    for name in _tracked_files():
        if name in NOT_UTF8:
            continue
        try:
            data = (ROOT / name).read_bytes()
            text = _read_text(data, always_text=Path(name).suffix.lower() in ALWAYS_TEXT)
        except OSError:
            continue  # Removed from the working tree.
        except ValueError as problem:
            found.append(f"{name}: {problem}")
            continue
        if text is None:
            continue  # Binary: images, fonts, archives.
        found += [
            f"{name}:{line}: U+{ord(character):04X} {unicodedata.name(character, 'unnamed')} ({reason})"
            for line, character, reason in _unseen_in(text)
        ]

    assert not found, (
        "write each character as an escape or build it in code, and save each file as UTF-8 (see "
        "this module's docstring):\n" + "\n".join(found)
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
        pytest.param(0x034F, "combining grapheme joiner", id="combining-grapheme-joiner"),
        pytest.param(0x115F, "Hangul filler", id="hangul-choseong-filler"),
        pytest.param(0x1160, "Hangul filler", id="hangul-jungseong-filler"),
        pytest.param(0x3164, "Hangul filler", id="hangul-filler"),
        pytest.param(0xFFA0, "Hangul filler", id="halfwidth-hangul-filler"),
        pytest.param(0x2800, "blank Braille pattern", id="braille-pattern-blank"),
        pytest.param(0x180B, "variation selector", id="mongolian-selector-first"),
        pytest.param(0x180D, "variation selector", id="mongolian-selector-third"),
        pytest.param(0x180F, "variation selector", id="mongolian-selector-fourth"),
        pytest.param(0xFE00, "variation selector", id="variation-selector-first"),
        pytest.param(0xFE0E, "variation selector", id="text-presentation-selector"),
        pytest.param(0xE0100, "variation selector", id="variation-selector-supplement-first"),
        pytest.param(0xE01EF, "variation selector", id="variation-selector-supplement-last"),
        pytest.param(0xE000, "private-use character", id="private-use-first"),
        pytest.param(0xF8FF, "private-use character", id="private-use-last-of-bmp"),
        pytest.param(0x17B4, "default-ignorable character", id="khmer-vowel-inherent-aq"),
        pytest.param(0x17B5, "default-ignorable character", id="khmer-vowel-inherent-aa"),
        pytest.param(0x2065, "default-ignorable character", id="unassigned-in-invisible-operators"),
        pytest.param(0xFFF0, "default-ignorable character", id="unassigned-before-specials-first"),
        pytest.param(0xFFF8, "default-ignorable character", id="unassigned-before-specials-last"),
        pytest.param(0xE0000, "default-ignorable character", id="unassigned-before-language-tag"),
        pytest.param(
            0xE0002, "default-ignorable character", id="unassigned-after-language-tag-first"
        ),
        pytest.param(
            0xE001F, "default-ignorable character", id="unassigned-after-language-tag-last"
        ),
        pytest.param(0xE0080, "default-ignorable character", id="unassigned-after-tags-first"),
        pytest.param(0xE00FF, "default-ignorable character", id="unassigned-after-tags-last"),
        pytest.param(0xE01F0, "default-ignorable character", id="unassigned-after-selectors-first"),
        pytest.param(0xE0FFF, "default-ignorable character", id="unassigned-after-selectors-last"),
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


NO_BREAK_SPACE_IN_LATIN_1 = b"a" + bytes((0xA0,)) + b"b"
NOT_UTF8_PROBLEM = "^not UTF-8: save it as UTF-8 so that it can be checked$"


def test_given_utf8_text_when_read_then_its_text_is_returned():
    assert _read_text(("caf" + chr(0xE9) + "\n").encode("utf-8")) == "caf" + chr(0xE9) + "\n"


def test_given_latin1_text_holding_a_no_break_space_when_read_then_it_is_reported_as_not_utf8():
    with pytest.raises(ValueError, match=NOT_UTF8_PROBLEM):
        _read_text(NO_BREAK_SPACE_IN_LATIN_1)


@pytest.mark.parametrize(
    ("bom", "codec"),
    [
        pytest.param(bytes((0xFF, 0xFE)), "utf-16-le", id="little-endian"),
        pytest.param(bytes((0xFE, 0xFF)), "utf-16-be", id="big-endian"),
    ],
)
def test_given_text_that_starts_with_a_utf16_byte_order_mark_when_read_then_it_is_reported(
    bom, codec
):
    with pytest.raises(ValueError, match="^UTF-16: save it as UTF-8 so that it can be checked$"):
        _read_text(bom + "ab".encode(codec))


def test_given_a_nul_byte_in_the_first_8000_bytes_when_read_then_the_file_is_binary_and_skipped():
    assert _read_text(b"x" * 7999 + bytes((0,)) + NO_BREAK_SPACE_IN_LATIN_1) is None


def test_given_a_nul_byte_in_a_file_type_that_is_always_text_when_read_then_it_is_read_and_reported():
    text = _read_text(b"x = 1" + bytes((0,)) + chr(0x202E).encode("utf-8"), always_text=True)

    assert _unseen_in(text) == [
        (1, chr(0), "control character"),
        (1, chr(0x202E), "format character"),
    ]


def test_given_a_nul_byte_only_after_the_first_8000_bytes_when_read_then_the_file_is_text():
    with pytest.raises(ValueError, match=NOT_UTF8_PROBLEM):
        _read_text(b"x" * 8000 + bytes((0,)) + NO_BREAK_SPACE_IN_LATIN_1)


def test_given_the_files_exempt_from_utf8_when_read_then_each_is_tracked_and_not_utf8():
    tracked = set(_tracked_files())
    for name in NOT_UTF8:
        assert name in tracked
        with pytest.raises(ValueError, match=NOT_UTF8_PROBLEM):
            _read_text((ROOT / name).read_bytes())


def _git_must_not_run(*_args, **_kwargs):
    raise AssertionError("git must not run outside a git checkout")


def test_given_a_folder_without_git_metadata_when_files_are_listed_then_the_check_is_skipped(
    tmp_path,
):
    with pytest.raises(pytest.skip.Exception):
        _tracked_files(tmp_path, run=_git_must_not_run)


def test_given_a_checkout_where_git_ls_files_fails_when_files_are_listed_then_it_fails_with_gits_message(
    tmp_path,
):
    (tmp_path / ".git").mkdir()

    def failing(command, **_kwargs):
        raise subprocess.CalledProcessError(
            128, command, output=b"", stderr=b"fatal: synthetic index file is corrupt\n"
        )

    with pytest.raises(pytest.fail.Exception) as caught:
        _tracked_files(tmp_path, run=failing)
    assert "fatal: synthetic index file is corrupt" in str(caught.value)


def test_given_a_checkout_where_git_cannot_start_when_files_are_listed_then_it_fails_with_the_reason(
    tmp_path,
):
    (tmp_path / ".git").write_text("gitdir: elsewhere\n", encoding="utf-8")

    def missing(_command, **_kwargs):
        raise FileNotFoundError("synthetic: git is not installed")

    with pytest.raises(pytest.fail.Exception) as caught:
        _tracked_files(tmp_path, run=missing)
    assert "synthetic: git is not installed" in str(caught.value)


def test_given_a_checkout_when_files_are_listed_then_each_tracked_name_is_returned(tmp_path):
    (tmp_path / ".git").mkdir()
    seen = []

    def listing(command, **kwargs):
        seen.append((command, kwargs["cwd"]))
        return subprocess.CompletedProcess(command, 0, stdout=b"a.py\0docs/b.md\0", stderr=b"")

    assert _tracked_files(tmp_path, run=listing) == ["a.py", "docs/b.md"]
    assert seen == [(["git", "ls-files", "-z"], tmp_path)]
