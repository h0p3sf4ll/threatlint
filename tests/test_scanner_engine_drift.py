"""Feature: the Workbench's copies of the scanner engine ids match the Python registry.

The engine registry (security_scanner.engines.ENGINE_IDS) is the gate in Python. The Workbench keeps
its own literal copies: the HTTP validator, the published MCP schema enum, the browser's engine list
and the scan form's checkboxes. This read-only test names each copy that disagrees. When one of
those files is restructured, update its pattern here in the same commit.
"""

import re
from pathlib import Path

import pytest

from threatlint.security_scanner import engines

ROOT = Path(__file__).resolve().parents[1]
QUOTED = re.compile(r"'([a-z0-9-]+)'")

# (file, pattern whose first group holds the engine list, how to read the ids out of it)
COPIES = {
    "web/lib/security-scanner.cjs": (r"\[([^\]]*)\]\.includes\(engine\)", QUOTED),
    "web/lib/mcp-workflows.cjs": (r"z\.enum\(\[([^\]]*'semgrep'[^\]]*)\]\)", QUOTED),
    "web/public/security-platform.js": (r"\[([^\]]*)\]\.filter\(id => \$\(`security-", QUOTED),
    "web/public/index.html": (
        r'<fieldset id="security-scan-options">(.*?)</fieldset>',
        re.compile(r'<input id="security-([a-z0-9]+)" type="checkbox"'),
    ),
}


def _ids(relative):
    pattern, item = COPIES[relative]
    text = ROOT.joinpath(*relative.split("/")).read_text(encoding="utf-8")
    blocks = re.findall(pattern, text, re.S)
    assert len(blocks) == 1, f"{relative}: the engine list was not found exactly once"
    return tuple(item.findall(blocks[0]))


@pytest.mark.parametrize("relative", sorted(COPIES))
def test_given_a_workbench_copy_of_the_engine_ids_when_read_then_it_matches_the_registry(
    relative,
):
    assert _ids(relative) == engines.ENGINE_IDS, f"{relative} disagrees with ENGINE_IDS"


def test_given_the_python_gates_when_read_then_they_come_from_the_registry():
    scan = (ROOT / "src/threatlint/security_scanner/scan.py").read_text(encoding="utf-8")
    cli = (ROOT / "src/threatlint/security_scanner/cli.py").read_text(encoding="utf-8")
    assert "item not in ENGINES" in scan
    assert "choices=ENGINE_IDS" in cli
