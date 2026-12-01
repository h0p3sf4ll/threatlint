"""Feature: what a fresh threatlint process imports before it does any work.

A bare `threatlint` builds the full parser, so it imports every command's parser module: an installed package
whose module is missing or broken fails there (the Dockerfile.web smoke check runs it). Each command line is
run in a child process with plugins disabled and a private home, and the child reports its sys.modules.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"

# The module each command row's cli-level registration function imports when it runs.
REGISTRAR_MODULES = (
    "threatlint.guard",
    "threatlint.ide",
    "threatlint.avit_orchestrator",
    "threatlint.aws_login",
    "threatlint.ado_login",
    "threatlint.bitbucket_login",
    "threatlint.gitlab_login",
    "threatlint.github_app",
    "threatlint.semgrep_platform",
    "threatlint.abap_scanner",
    "threatlint.mobsf_ruleset",
    "threatlint.setup_wizard",
    "threatlint.sctask",
    "threatlint.isst_cli",
    "threatlint.sidekick.cli",
    "threatlint.integrations.cli",
    "threatlint.redteam.cli",
    "threatlint.assurance.cli",
    "threatlint.security_scanner.cli",
    "threatlint.detect_xshell.cli",
)

_REPORT_MODULES = """
import json, sys
out, argv = sys.argv[1], sys.argv[2:]
sys.argv = ["threatlint", *argv]
code = 0
try:
    if argv != ["--import-only"]:
        from threatlint.cli import main
        main()
    else:
        import threatlint.cli
except SystemExit as exit_info:
    code = exit_info.code
with open(out, "w", encoding="utf-8") as handle:
    json.dump(sorted(sys.modules), handle)
sys.exit(code)
"""


def _modules_after(tmp_path: Path, *argv: str) -> set[str]:
    env = {key: value for key, value in os.environ.items() if key != "SSL_CERT_FILE"}
    env.update(
        PYTHONPATH=str(SRC),
        THREATLINT_HOME=str(tmp_path / "home"),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
        THREATLINT_DISABLE_PLUGINS="1",
        COLUMNS="100",
    )
    out = tmp_path / "modules.json"
    result = subprocess.run(
        [sys.executable, "-c", _REPORT_MODULES, str(out), *argv],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    return set(json.loads(out.read_text(encoding="utf-8")))


def test_given_a_fresh_process_when_threatlint_runs_bare_then_every_registrar_module_is_imported(
    tmp_path,
):
    modules = _modules_after(tmp_path)
    assert [name for name in REGISTRAR_MODULES if name not in modules] == []


# Top-level help lists the fast commands from literal help lines, so it imports none of their parser
# modules; only the integration registry (plugin discovery and its warnings) is built in full.
def test_given_a_fresh_process_when_top_level_help_prints_then_only_the_registry_parser_module_loads(
    tmp_path,
):
    for flag in ("--help", "-h"):
        modules = _modules_after(tmp_path, flag)
        assert [name for name in REGISTRAR_MODULES if name in modules] == [
            "threatlint.integrations.cli"
        ], flag
