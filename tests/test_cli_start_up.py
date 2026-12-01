"""Feature: what a fresh threatlint process imports before it does any work.

A bare `threatlint` builds the full parser, so it imports every command's parser module: an installed package
whose module is missing or broken fails there (the Dockerfile.web smoke check runs it). Each command line is
run in a child process with plugins disabled and a private home, and the child reports its sys.modules.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
CLI_SOURCE = SRC / "threatlint" / "cli.py"


def _is_module(name: str) -> bool:
    path = SRC.joinpath(*name.split("."))
    return path.with_suffix(".py").is_file() or (path / "__init__.py").is_file()


def _imported_modules(function: ast.FunctionDef) -> list[str]:
    """The threatlint modules a function imports in its body, absolute or relative to the threatlint package.

    `from X import name` counts as X.name when that is a module of its own (`from . import foo_cli` and
    `from threatlint import foo_cli` both name threatlint.foo_cli), and as X otherwise.
    """
    modules = []
    for node in ast.walk(function):
        if isinstance(node, ast.Import):
            modules += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            # cli.py is a module of the threatlint package, so a relative import starts there.
            package = ".".join(
                filter(None, ("threatlint" if node.level else "", node.module or ""))
            )
            for alias in node.names:
                candidate = f"{package}.{alias.name}"
                modules.append(candidate if _is_module(candidate) else package)
    return [name for name in modules if name.split(".")[0] == "threatlint"]


def _defined_functions() -> dict[str, ast.FunctionDef]:
    tree = ast.parse(CLI_SOURCE.read_text(encoding="utf-8"))
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


# The registrars that build their parser in cli.py itself and import nothing. A new row's registrar that
# imports its module in a form _imported_modules cannot read also imports "nothing", and fails here.
_INLINE_REGISTRARS = (
    "_add_install_parser",
    "_add_run_parser",
    "_add_one_pager_parser",
    "_add_list_parser",
    "_add_uninstall_parser",
)


def _registrar_modules() -> tuple[str, ...]:
    """The module each command row's cli-level registration function imports when it runs, in table order.

    Derived from cli._COMMANDS and the registrars cli.py defines, so a new row whose parser lives in a module of
    its own joins both start-up pins below without an edit here. A registrar cli.py does not define is one it
    imports at module level, so its module is loaded with cli and has nothing to pin.
    """
    from threatlint import cli

    defined = _defined_functions()
    modules = [
        name
        for row in cli._COMMANDS
        if row.register in defined
        for name in _imported_modules(defined[row.register])
    ]
    return tuple(dict.fromkeys(modules))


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


@pytest.mark.parametrize(
    ("statement", "module"),
    [
        ("from .guard import add_guard_parser", "threatlint.guard"),
        ("from threatlint.guard import add_guard_parser", "threatlint.guard"),
        ("from . import guard", "threatlint.guard"),
        ("from threatlint import guard", "threatlint.guard"),
        ("import threatlint.guard", "threatlint.guard"),
        ("from .sidekick import cli", "threatlint.sidekick.cli"),
        ("from threatlint import __version__", "threatlint"),
    ],
)
def test_given_an_import_form_in_a_registrar_when_its_modules_are_derived_then_it_names_the_module(
    statement, module
):
    function = ast.parse(f"def _add_example_parser(sub):\n    {statement}\n").body[0]
    assert _imported_modules(function) == [module]


def test_given_the_command_table_when_registrar_modules_are_derived_then_no_row_escapes_the_derivation():
    from threatlint import cli

    tree = ast.parse(CLI_SOURCE.read_text(encoding="utf-8"))
    defined = _defined_functions()
    imported = {
        alias.asname or alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    # A registrar cli.py does not define must be one it imports at module level, loaded with cli itself.
    elsewhere = [row.register for row in cli._COMMANDS if row.register not in defined]
    assert [name for name in elsewhere if name not in imported] == []
    # Every registrar cli.py defines either imports a module the derivation names or builds its parser inline.
    inline = [
        row.register
        for row in cli._COMMANDS
        if row.register in defined and not _imported_modules(defined[row.register])
    ]
    assert inline == list(_INLINE_REGISTRARS), (
        "a registrar in src/threatlint/cli.py imports no module this test can name; import its parser "
        "module by name, or list it in _INLINE_REGISTRARS if it builds its parser in cli.py"
    )
    modules = _registrar_modules()
    # The threatlint package itself is always loaded, so a pin on it would pass whatever start-up loads.
    assert "threatlint" not in modules, (
        "a registrar in src/threatlint/cli.py imports the threatlint package itself; import its parser module"
    )
    assert "threatlint.integrations.cli" in modules
    assert all(module != "threatlint.cli" for module in modules)


def test_given_a_fresh_process_when_threatlint_runs_bare_then_every_registrar_module_is_imported(
    tmp_path,
):
    modules = _modules_after(tmp_path)
    assert [name for name in _registrar_modules() if name not in modules] == []


# Top-level help lists the fast commands from literal help lines, so it imports none of their parser
# modules; only the integration registry (plugin discovery and its warnings) is built in full.
def test_given_a_fresh_process_when_top_level_help_prints_then_only_the_registry_parser_module_loads(
    tmp_path,
):
    for flag in ("--help", "-h"):
        modules = _modules_after(tmp_path, flag)
        assert [name for name in _registrar_modules() if name in modules] == [
            "threatlint.integrations.cli"
        ], flag


# Bounded parallel work (a thread pool, logging and queues) is needed only once a model turn runs tools.
def test_given_a_fresh_process_when_the_cli_is_imported_then_no_thread_pool_module_is_loaded(
    tmp_path,
):
    modules = _modules_after(tmp_path, "--import-only")
    assert "threatlint.cli" in modules
    assert {"threatlint.bounded_work", "concurrent.futures"} & modules == set()


_INSPECT_TWICE = """
import json, sys
from threatlint.inspection_batch import run_inspections
before = "threatlint.bounded_work" in sys.modules
calls = [("call-0", "Read", {"index": 0}), ("call-1", "Read", {"index": 1})]
results = run_inspections(calls, ".", lambda _root, _name, arguments: arguments["index"], lambda _: None)
print(json.dumps([before, results, "threatlint.bounded_work" in sys.modules]))
"""


def test_given_two_inspection_calls_when_run_in_a_fresh_process_then_the_pool_loads_on_first_use(
    tmp_path,
):
    env = {key: value for key, value in os.environ.items() if key != "SSL_CERT_FILE"}
    env.update(
        PYTHONPATH=str(SRC),
        THREATLINT_HOME=str(tmp_path / "home"),
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
        THREATLINT_TOOL_CONCURRENCY="2",
    )
    result = subprocess.run(
        [sys.executable, "-c", _INSPECT_TWICE],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [False, ["0", "1"], True]
