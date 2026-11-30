"""Feature: Python provider literals match the integration catalog.

src/threatlint/data/integrations.json is the reference copy of the source and model provider lists.
Nothing reads it at runtime: the Python gates below stay literals on purpose (several route an unknown
provider to a default client or tool, so deriving them from data could send a credential elsewhere).
This test names each copy that a catalog edit leaves behind. Everything it reads is repository source.
"""

from __future__ import annotations

import ast
import fnmatch
import json
import re
import tomllib
from importlib import resources
from pathlib import Path

from threatlint import gitlab_login, run_context
from threatlint.detect_xshell import fleet
from threatlint.integrations.findings_management.defectdojo import DefectDojo
from threatlint.integrations.scanning.sonarqube import SonarQube

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "threatlint"
FIX_PR_GATE_FILES = ("avit_evidence.py", "avit_headless.py", "avit_pr.py")


def _catalog() -> dict:
    text = (resources.files("threatlint") / "data" / "integrations.json").read_text(
        encoding="utf-8"
    )
    return json.loads(text)


def _source(catalog: dict, provider: str) -> dict:
    return next(item for item in catalog["sourceProviders"] if item["id"] == provider)


def _ids(catalog: dict, flag: str | None = None) -> list[str]:
    return [item["id"] for item in catalog["sourceProviders"] if flag is None or item[flag]]


def test_given_the_package_data_when_the_catalog_is_looked_up_then_it_parses_as_version_1():
    catalog = _catalog()
    assert catalog["version"] == 1
    assert _ids(catalog) == ["github", "azure-devops", "bitbucket", "bitbucket-server", "gitlab"]
    assert len(catalog["modelProviders"]) == len(set(catalog["modelProviders"])) == 10


def test_given_the_pyproject_package_data_when_matched_then_a_glob_ships_the_catalog():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    globs = pyproject["tool"]["setuptools"]["package-data"]["threatlint"]
    assert (PACKAGE / "data" / "integrations.json").is_file()
    assert any(fnmatch.fnmatchcase("data/integrations.json", pattern) for pattern in globs)


def test_given_the_fleet_collector_when_compared_then_its_providers_and_origins_match_the_catalog():
    catalog = _catalog()
    assert list(fleet.PROVIDERS) == _ids(catalog, "xshellFleet")
    assert fleet.BITBUCKET_API == _source(catalog, "bitbucket")["apiOrigin"]
    assert fleet.GITLAB_URL == _source(catalog, "gitlab")["apiOrigin"]


def test_given_the_detect_xshell_connection_help_when_compared_then_it_lists_the_fleet_providers():
    source = (PACKAGE / "detect_xshell" / "cli.py").read_text(encoding="utf-8")
    listed = re.findall(r"one credential id or provider \(([^)]*)\)", source)
    assert len(listed) == 1, "detect_xshell/cli.py: expected one --connection provider list"
    assert listed[0].split(", ") == _ids(_catalog(), "xshellFleet")


def test_given_gitlab_login_when_compared_then_its_default_base_is_the_catalog_gitlab_origin():
    assert gitlab_login.DEFAULT_BASE == _source(_catalog(), "gitlab")["gitOrigin"]


def _scm_gates(path: Path) -> list[tuple[str, set[str]]]:
    """Every `target.get("scm") in (...)` or `not in (...)` comparison in a module."""
    gates = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        left = node.left
        if not (
            isinstance(left, ast.Call)
            and isinstance(left.func, ast.Attribute)
            and left.func.attr == "get"
            and isinstance(left.func.value, ast.Name)
            and left.func.value.id == "target"
            and [ast.literal_eval(arg) for arg in left.args] == ["scm"]
        ):
            continue
        if not isinstance(node.ops[0], (ast.In, ast.NotIn)):
            continue
        try:
            values = ast.literal_eval(node.comparators[0])
        except ValueError:
            shown = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name
            raise AssertionError(
                f"{shown}:{node.lineno}: the scm gate's providers are not an inline literal tuple. "
                "Keep the gate an inline literal tuple, or teach _scm_gates to resolve the constant."
            ) from None
        gates.append((type(node.ops[0]).__name__, set(values)))
    return gates


def test_given_a_gate_whose_providers_moved_into_a_constant_when_collected_then_the_failure_names_file_and_line(
    tmp_path,
):
    module = tmp_path / "moved_gate.py"
    module.write_text(
        'PROVIDERS = ("github", "gitlab")\n\n\ndef gate(target):\n'
        '    return target.get("scm") not in PROVIDERS\n',
        encoding="utf-8",
    )
    try:
        _scm_gates(module)
    except AssertionError as error:
        message = str(error)
    else:
        raise AssertionError("_scm_gates accepted a gate it cannot read")
    assert message.startswith("moved_gate.py:5: ")
    assert "inline literal tuple" in message and "resolve the constant" in message


def test_given_the_fix_pr_gates_when_collected_then_exactly_three_exist_and_each_holds_the_catalog_providers():
    expected = set(_ids(_catalog(), "fixPullRequests"))
    found = {name: _scm_gates(PACKAGE / name) for name in FIX_PR_GATE_FILES}
    assert {name: [op for op, _ in gates] for name, gates in found.items()} == {
        "avit_evidence.py": ["NotIn"],
        "avit_headless.py": ["In"],
        "avit_pr.py": ["NotIn"],
    }
    for name, gates in found.items():
        assert [values for _, values in gates] == [expected], name


def test_given_the_run_providers_when_compared_then_they_are_the_catalog_model_providers_in_their_own_order():
    providers = run_context._RUN_PROVIDERS
    assert len(providers) == len(set(providers))
    assert set(providers) == set(_catalog()["modelProviders"])


def _workbench_tools() -> dict[str, dict[str, str]]:
    source = (ROOT / "web" / "lib" / "scanners.cjs").read_text(encoding="utf-8")
    block = re.search(r"\nconst TOOLS = \{\n(.*?)\n\};\n", source, re.S)
    assert block, "web/lib/scanners.cjs: cannot find const TOOLS"
    tools = {}
    for key, body in re.findall(r"^  (\w+): \{\n(.*?)\n  \},?$", block.group(1), re.S | re.M):
        tools[key] = dict(re.findall(r"^    (\w+): '([^']*)',$", body, re.M))
    return tools


def test_given_the_finding_platform_plugins_when_compared_with_workbench_tools_then_their_attributes_agree():
    tools = _workbench_tools()
    assert sorted(tools) == ["dojo", "sonar"]
    for plugin in (DefectDojo, SonarQube):
        tool = tools[plugin.command]
        assert tool["id"] == plugin.command
        assert tool["name"] == plugin.name
        assert tool["kind"] == plugin.kind
        assert tool["label"] == plugin.label
        assert tool["file"] == plugin.config_file
        assert tool["urlEnv"] == plugin.url_env
        assert tool["tokenEnv"] == plugin.token_env
        # The Workbench shows the first example; the CLI may list more after it.
        assert plugin.reference_example.startswith(tool["example"]), plugin.name
