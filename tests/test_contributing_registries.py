"""Feature: CONTRIBUTING.md's 'Registries at a glance' tells the truth about the Python SCM registry's lookups.

The section is read as text and checked against src/threatlint/scm/registry.py itself, so a new lookup, or one that
hands out an adapter for an id it does not own, cannot go undocumented. Nothing outside the repository is read.
"""

import ast
from pathlib import Path

from threatlint.scm import registry

ROOT = Path(__file__).resolve().parents[1]
CONTRIBUTING = ROOT / "CONTRIBUTING.md"
REGISTRY_SOURCE = ROOT / "src" / "threatlint" / "scm" / "registry.py"
HEADING = "## Registries at a glance"
ROW = "| Source providers (Python) |"
UNOWNED_IDS = ("git", "not-a-registered-scm")


def section() -> str:
    text = CONTRIBUTING.read_text(encoding="utf-8")
    start = text.index(HEADING) + len(HEADING)
    end = text.find("\n## ", start)
    return text[start : end if end != -1 else len(text)]


def table_row() -> str:
    rows = [line for line in section().splitlines() if line.startswith(ROW)]
    assert len(rows) == 1, rows
    return rows[0]


def prose_paragraphs() -> list[str]:
    paragraphs = [block.strip() for block in section().split("\n\n")]
    return [block for block in paragraphs if block and not block.startswith("|")]


def public_lookups() -> list[str]:
    tree = ast.parse(REGISTRY_SOURCE.read_text(encoding="utf-8"))
    return [
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and not node.name.startswith("_")
    ]


def defaulting_lookups() -> list[str]:
    """The public lookups that return an adapter for at least one id no adapter owns."""
    found = []
    for name in public_lookups():
        for value in UNOWNED_IDS:
            assert registry.find(value) is None, value
            try:
                result = getattr(registry, name)(value)
            except registry.UnknownScm:
                continue
            if result is not None:
                found.append(name)
                break
    return found


def test_given_the_python_scm_registry_when_its_row_is_read_then_it_names_every_public_lookup():
    row = table_row()
    missing = [name for name in public_lookups() if f"`{name}`" not in row]
    assert public_lookups(), "no public lookups found in scm/registry.py"
    assert missing == []


def test_given_lookups_that_answer_for_an_unowned_id_when_the_prose_is_read_then_each_is_named():
    defaults = defaulting_lookups()
    assert defaults == ["for_checkout", "for_hint"]
    prose = "\n\n".join(prose_paragraphs())
    assert [name for name in defaults if f"`{name}`" not in prose] == []


def test_given_the_hint_default_when_the_prose_names_it_then_it_forbids_its_credential_and_git_host():
    paragraphs = [block for block in prose_paragraphs() if "`for_hint`" in block]
    assert paragraphs
    for block in paragraphs:
        assert "`credential`" in block and "`git_host`" in block, block


def test_given_the_section_when_read_then_it_never_says_an_unknown_id_never_reaches_another_row():
    assert "unknown id never falls through" not in " ".join(section().split())
