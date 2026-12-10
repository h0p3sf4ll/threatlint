"""Feature: CONTRIBUTING.md's 'Registries at a glance' tells the truth about the Python SCM registry's lookups.

The section is read as text and checked against src/threatlint/scm/registry.py itself, so a new lookup, or one that
hands out an adapter for an id it does not own, cannot go undocumented. Nothing outside the repository is read.

Every row of the table is also checked against the files it names: each name in its Contract, Table, Returns
nothing and Refuses cells is defined at the top level of one of them (Python read with ast, JavaScript by its
top-level function, const, let, var or class lines), so a renamed contract, table or lookup cannot leave a stale
row. A name the row uses but its files do not define is listed in ELSEWHERE with where it is, and an entry that is
no longer needed fails. The table's header is pinned cell for cell, every row must have that many cells, and
every row must yield a checked name, so a renamed, dropped or short column fails instead of going unread.
"""

import ast
import re
from pathlib import Path

import pytest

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


# Every row: the names in its Contract, Table, Returns nothing and Refuses cells are defined in its
# files.

NAME_CELLS = ("Contract", "Table", "Returns nothing", "Refuses")
# The table's header, cell for cell: a renamed, dropped or added column fails instead of leaving a
# name cell unread.
TABLE_HEADER = (
    "Registry",
    "File",
    "Contract",
    "Table",
    "Returns nothing",
    "Refuses",
    "Conformance suite",
)
IDENTIFIER = re.compile(r"^[A-Za-z_]\w*$")
INLINE_CODE = re.compile(r"`([^`\n]+)`")
JS_DEFINITION = re.compile(
    r"^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)|^(?:const|let|var|class)\s+([A-Za-z_$][\w$]*)"
)
CONTRACT_ENTRY = r"^\s*\*\s+{name}\b"

# Names a row uses that its own files do not define, each with where it is. Closed and reviewed: an
# entry fails once a row stops naming it, its row's files define it, or it is no longer where it says.
ELSEWHERE = {
    # The facade operation the Issue trackers row's adapterWithoutStoredCheck serves.
    "reviewReference": ("web/lib/issue-trackers.cjs", "defined"),
    # An adapter method: named in the adapter contract comment, defined by each adapter.
    "checkStored": ("web/lib/trackers/registry.cjs", "adapter contract"),
}


def table_rows(text: str) -> list[dict[str, str]]:
    """The section's table as one dict per row, keyed by the header cells.

    Raises ValueError when the header is not TABLE_HEADER or a row has another number of cells, so
    no name cell can go unread.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip().startswith("|")]
    header = tuple(cell.strip() for cell in lines[0].strip("|").split("|"))
    if header != TABLE_HEADER:
        raise ValueError(f"the table header is {header}, not {TABLE_HEADER}")
    rows = []
    for line in lines[2:]:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != len(header):
            raise ValueError(f"{len(cells)} cells, not {len(header)}: {line}")
        rows.append(dict(zip(header, cells)))
    return rows


def checked_names(row: dict[str, str]) -> list[str]:
    return [
        token
        for cell in NAME_CELLS
        for token in INLINE_CODE.findall(row[cell])
        if IDENTIFIER.match(token)
    ]


def row_files(row: dict[str, str]) -> list[str]:
    """The File cell's path, then any path the name cells give for a name (`x` (`path`))."""
    return [
        token
        for cell in ("File", *NAME_CELLS)
        for token in INLINE_CODE.findall(row[cell])
        if "/" in token
    ]


def defined_names(path: Path) -> set[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix != ".py":
        matches = (JS_DEFINITION.match(line) for line in text.splitlines())
        return {match.group(1) or match.group(2) for match in matches if match}
    names = set()

    def targets(node):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for element in node.elts:
                targets(element)

    for node in ast.parse(text).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                targets(target)
        elif isinstance(node, ast.AnnAssign):
            targets(node.target)
    return names


def row_definitions(root: Path, row: dict[str, str]) -> set[str]:
    return set().union(*(defined_names(root / path) for path in row_files(row)))


def undefined_names(root: Path, rows, elsewhere) -> list[tuple[str, str]]:
    found = []
    for row in rows:
        defined = row_definitions(root, row)
        found.extend(
            (row["Registry"], name)
            for name in checked_names(row)
            if name not in defined and name not in elsewhere
        )
    return found


def unneeded_elsewhere(root: Path, rows, elsewhere) -> list[str]:
    """Entries no row names any more, or that a row naming them already defines."""
    needed = {
        name
        for row in rows
        for name in checked_names(row)
        if name not in row_definitions(root, row)
    }
    return [name for name in elsewhere if name not in needed]


def elsewhere_without_evidence(root: Path, elsewhere) -> list[str]:
    """Entries whose name is not defined in, or not an adapter contract entry of, the file given."""
    missing = []
    for name, (path, how) in elsewhere.items():
        if how == "defined":
            present = name in defined_names(root / path)
        else:
            text = (root / path).read_text(encoding="utf-8")
            present = re.search(CONTRACT_ENTRY.format(name=re.escape(name)), text, re.M) is not None
        if not present:
            missing.append(name)
    return missing


SYNTHETIC_SECTION = """
Intro prose.

| Registry | File | Contract | Table | Returns nothing | Refuses | Conformance suite |
| --- | --- | --- | --- | --- | --- | --- |
| Py | `pkg/registry.py` | `Spec` (`pkg/spec.py`) | `SCMS` | `find`, `for_checkout` (except for `'git'`); `None` | `get` | `tests/t.py` |
| Js | `web/reg.cjs` | the comment above `ADAPTERS` | `ADAPTERS` | none | `entryFor` (in `web/vocab.cjs`); `missing` | `web/t.cjs` |

After the table.
"""


def write_synthetic_sources(root, get_name="get"):
    (root / "pkg").mkdir()
    (root / "web").mkdir()
    (root / "pkg" / "registry.py").write_text(
        "SCMS, _TOOLS = _index(())\n"
        "def find(x):\n    return None\n"
        "def for_checkout(x):\n    return None\n"
        f"def {get_name}(x):\n    return None\n",
        encoding="utf-8",
    )
    (root / "pkg" / "spec.py").write_text("class Spec:\n    pass\n", encoding="utf-8")
    (root / "web" / "reg.cjs").write_text(
        "const ADAPTERS = Object.freeze({});\nfunction helper() {\n  const missing = 1;\n}\n",
        encoding="utf-8",
    )
    (root / "web" / "vocab.cjs").write_text(
        "const entryFor = source => source;\n", encoding="utf-8"
    )


def test_given_a_registry_table_when_its_rows_are_read_then_only_the_name_cells_are_checked():
    rows = table_rows(SYNTHETIC_SECTION)
    assert [row["Registry"] for row in rows] == ["Py", "Js"]
    assert checked_names(rows[0]) == ["Spec", "SCMS", "find", "for_checkout", "None", "get"]
    assert row_files(rows[0]) == ["pkg/registry.py", "pkg/spec.py"]
    assert checked_names(rows[1]) == ["ADAPTERS", "ADAPTERS", "entryFor", "missing"]
    assert row_files(rows[1]) == ["web/reg.cjs", "web/vocab.cjs"]


def test_given_python_and_javascript_sources_when_definitions_are_read_then_only_top_level_count(
    tmp_path,
):
    write_synthetic_sources(tmp_path)
    assert {"SCMS", "_TOOLS", "find", "for_checkout", "get"} <= defined_names(
        tmp_path / "pkg" / "registry.py"
    )
    assert defined_names(tmp_path / "web" / "reg.cjs") == {"ADAPTERS", "helper"}
    assert defined_names(tmp_path / "web" / "vocab.cjs") == {"entryFor"}


def test_given_a_renamed_lookup_when_the_rows_are_checked_then_the_row_and_the_name_are_reported(
    tmp_path,
):
    write_synthetic_sources(tmp_path, get_name="fetch")
    rows = table_rows(SYNTHETIC_SECTION)
    assert undefined_names(tmp_path, rows, {}) == [("Py", "None"), ("Py", "get"), ("Js", "missing")]
    elsewhere = {"None": ("pkg/registry.py", "defined"), "missing": ("web/reg.cjs", "defined")}
    assert undefined_names(tmp_path, rows, elsewhere) == [("Py", "get")]


def test_given_an_elsewhere_entry_when_it_is_no_longer_needed_then_it_is_reported(tmp_path):
    write_synthetic_sources(tmp_path)
    rows = table_rows(SYNTHETIC_SECTION)
    elsewhere = {
        "find": ("pkg/registry.py", "defined"),
        "gone": ("pkg/registry.py", "defined"),
        "missing": ("web/reg.cjs", "defined"),
    }
    assert unneeded_elsewhere(tmp_path, rows, elsewhere) == ["find", "gone"]


def test_given_an_elsewhere_entry_when_its_evidence_is_read_then_the_name_is_where_it_says(
    tmp_path,
):
    write_synthetic_sources(tmp_path)
    (tmp_path / "web" / "contract.cjs").write_text(
        "/**\n * The adapter contract:\n *   checkStored(c)   Re-runs the rules.\n */\n",
        encoding="utf-8",
    )
    elsewhere = {
        "entryFor": ("web/vocab.cjs", "defined"),
        "checkStored": ("web/contract.cjs", "adapter contract"),
        "helper": ("web/vocab.cjs", "defined"),
        "validate": ("web/contract.cjs", "adapter contract"),
    }
    assert elsewhere_without_evidence(tmp_path, elsewhere) == ["helper", "validate"]


@pytest.mark.parametrize("column", ("File", *NAME_CELLS))
def test_given_a_renamed_file_or_name_column_when_the_table_is_read_then_it_fails(column):
    renamed = SYNTHETIC_SECTION.replace(f"| {column} |", f"| {column} (renamed) |", 1)
    assert renamed != SYNTHETIC_SECTION
    with pytest.raises(ValueError, match="header"):
        table_rows(renamed)


def test_given_a_dropped_name_column_when_the_table_is_read_then_it_fails():
    dropped = SYNTHETIC_SECTION.replace("| Refuses |", "|", 1)
    assert dropped != SYNTHETIC_SECTION
    with pytest.raises(ValueError, match="header"):
        table_rows(dropped)


def test_given_a_row_with_fewer_cells_than_the_header_when_the_table_is_read_then_it_fails():
    short = SYNTHETIC_SECTION.replace(" | `tests/t.py` |", " |", 1)
    assert short != SYNTHETIC_SECTION
    with pytest.raises(ValueError, match="cells"):
        table_rows(short)


@pytest.mark.parametrize("column", NAME_CELLS)
def test_given_a_row_without_a_name_cell_when_its_names_are_read_then_it_fails(column):
    row = dict(table_rows(SYNTHETIC_SECTION)[0])
    del row[column]
    with pytest.raises(KeyError):
        checked_names(row)
    with pytest.raises(KeyError):
        row_files(row)


def test_given_the_real_section_when_its_table_is_read_then_every_row_has_the_pinned_columns():
    rows = table_rows(section())
    assert rows
    assert [row["Registry"] for row in rows if tuple(row) != TABLE_HEADER] == []


def test_given_every_real_registry_row_when_its_names_are_read_then_each_row_yields_one_or_more():
    rows = table_rows(section())
    assert rows
    assert [row["Registry"] for row in rows if not checked_names(row)] == []


def test_given_every_registry_row_when_its_names_are_checked_then_each_is_defined_in_its_files():
    assert undefined_names(ROOT, table_rows(section()), ELSEWHERE) == []


def test_given_the_reviewed_elsewhere_list_when_checked_then_each_entry_is_needed_and_true():
    rows = table_rows(section())
    assert unneeded_elsewhere(ROOT, rows, ELSEWHERE) == []
    assert elsewhere_without_evidence(ROOT, ELSEWHERE) == []
