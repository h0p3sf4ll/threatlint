"""Feature: ResolveError has one home, threatlint.avit_report.

Every module that imports ResolveError must expose the very class avit_report defines, so that
"except ResolveError" in any caller matches an error raised by any other module. The pin guards
against a future second class definition, which would let a resolve error escape as a traceback
that prints request context. The importers are found by reading the source, so a new importer is
covered without editing this file.
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

from threatlint import avit_report

SRC = Path(__file__).resolve().parents[1] / "src"


def _importers() -> list[str]:
    """Modules under src/threatlint (except data/) that import ResolveError at module level."""
    found = []
    for path in sorted((SRC / "threatlint").rglob("*.py")):
        relative = path.relative_to(SRC).with_suffix("")
        if relative.parts[1] == "data":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
        if any(
            isinstance(node, ast.ImportFrom)
            and any(alias.name == "ResolveError" for alias in node.names)
            for node in tree.body
        ):
            parts = relative.parts[:-1] if relative.name == "__init__" else relative.parts
            found.append(".".join(parts))
    return found


IMPORTERS = _importers()


def test_given_the_source_tree_when_importers_are_found_then_the_known_ones_are_among_them():
    assert len(IMPORTERS) >= 20
    assert {"threatlint.avit_resolve", "threatlint.runtime_env", "threatlint.redteam.cli"} <= set(
        IMPORTERS
    )


@pytest.mark.parametrize("name", IMPORTERS)
def test_given_a_module_that_imports_resolve_error_when_loaded_then_it_is_the_avit_report_class(
    name,
):
    assert importlib.import_module(name).ResolveError is avit_report.ResolveError
