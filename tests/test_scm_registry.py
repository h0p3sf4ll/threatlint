"""Feature: the SCM registry is closed, frozen and lazy, and fails closed for an unknown id or SCM Tool.

Specifications for src/threatlint/scm/registry.py and spec.py. No network, keyring or real home is used.
"""

import ast
import dataclasses
import json
import os
import subprocess
import sys
from importlib import resources
from pathlib import Path

import pytest

from threatlint.scm import registry
from threatlint.scm.spec import ScmSpec

SRC = str(Path(__file__).resolve().parents[1] / "src")
LAZY = r"threatlint\.(\w+_login|github_repository|github_app|avit_\w+|servicenow\w*)$"


def fresh(code: str) -> str:
    result = subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONPATH": SRC},
        timeout=120,
    )
    return result.stdout.strip()


def spec(scm_id, *aliases):
    return ScmSpec(
        id=scm_id,
        aliases=aliases,
        canonical_tool=aliases[0] if aliases else scm_id,
        build_target=lambda *a, **k: {},
        credential=lambda organization, *, run_tool: ("", ""),
        git_host=lambda organization: "https://scm.example/",
        auth_failure_hint="Repository authentication or read access was rejected.",
        login_hint=lambda organization: "threatlint example login",
    )


def test_given_the_registry_when_its_ids_are_listed_then_they_equal_the_catalog_source_providers():
    catalog = json.loads(
        (resources.files("threatlint") / "data" / "integrations.json").read_text(encoding="utf-8")
    )
    assert list(registry.SCMS) == [item["id"] for item in catalog["sourceProviders"]]


def fix_pr_gate() -> list[str]:
    """The providers in avit_pr.create_fix_pr's literal `target.get("scm") not in (...)` gate."""
    tree = ast.parse((Path(SRC) / "threatlint" / "avit_pr.py").read_text(encoding="utf-8"))
    function = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "create_fix_pr"
    )
    gates = [
        ast.literal_eval(node.comparators[0])
        for node in ast.walk(function)
        if isinstance(node, ast.Compare)
        and [type(op) for op in node.ops] == [ast.NotIn]
        and ast.unparse(node.left) == "target.get('scm')"
    ]
    assert len(gates) == 1, "avit_pr.create_fix_pr: expected one literal scm gate"
    return list(gates[0])


def test_given_the_fix_pr_gate_when_its_providers_are_listed_then_it_admits_only_registered_providers():
    # A registered provider may stay outside the gate (fixPullRequests false: create_fix_pr skips it), but the gate
    # never admits an id no adapter owns. tests/test_integration_catalog.py ties the gate to the catalog flag.
    unregistered = sorted(set(fix_pr_gate()) - set(registry.SCMS))
    assert not unregistered, (
        f"avit_pr.create_fix_pr's scm gate admits unregistered ids: {unregistered}"
    )


def test_given_the_registry_when_an_entry_is_assigned_then_type_error_is_raised():
    with pytest.raises(TypeError):
        registry.SCMS["perforce"] = spec("perforce", "p4")
    with pytest.raises(TypeError):
        registry._TOOLS["p4"] = spec("perforce", "p4")


def test_given_a_spec_when_a_field_is_set_then_it_is_refused():
    one = spec("example", "ex")
    with pytest.raises(dataclasses.FrozenInstanceError):
        one.id = "other"
    with pytest.raises((AttributeError, TypeError)):
        one.extra = "field"


@pytest.mark.parametrize("value", ["perforce", "Github", "gitlab ", "git", "", None, 7])
def test_given_an_unknown_or_misspelled_id_when_looked_up_then_nothing_is_found(value):
    assert registry.find(value) is None
    with pytest.raises(registry.UnknownScm) as raised:
        registry.spec_for(value)
    assert str(raised.value) == f"Unknown SCM: {str(value)[:80]}"
    assert isinstance(raised.value, LookupError)


def test_given_a_long_unknown_id_when_spec_for_runs_then_the_message_is_cut_to_eighty_characters():
    with pytest.raises(registry.UnknownScm, match="^Unknown SCM: x{80}$"):
        registry.spec_for("x" * 500)


@pytest.mark.parametrize("scm_id", list(registry.SCMS))
def test_given_a_registered_id_when_the_raising_lookup_runs_then_it_returns_that_ids_own_adapter(
    scm_id,
):
    assert registry.spec_for(scm_id) is registry.SCMS[scm_id]


@pytest.mark.parametrize("scm_id", list(registry.SCMS))
def test_given_a_registered_id_when_a_checkout_adapter_is_asked_then_it_is_that_ids_own_adapter(
    scm_id,
):
    assert registry.for_checkout(scm_id) is registry.SCMS[scm_id]


def test_given_dasts_generic_git_when_a_checkout_adapter_is_asked_then_it_is_the_github_adapter():
    assert registry.for_checkout("git") is registry.SCMS["github"]
    assert registry.find("git") is None


@pytest.mark.parametrize(
    "value", ["perforce", "Git", "git ", " git", "Github", "", None, 7, ["git"]]
)
def test_given_an_unknown_id_when_a_checkout_adapter_is_asked_then_nothing_is_found(value):
    assert registry.for_checkout(value) is None


@pytest.mark.parametrize("scm_id", list(registry.SCMS))
def test_given_a_registered_id_when_hint_text_is_asked_then_it_is_that_ids_own_adapter(scm_id):
    assert registry.for_hint(scm_id) is registry.SCMS[scm_id]


@pytest.mark.parametrize("value", ["git", "perforce", "Github", "", None, 7, ["github"]])
def test_given_any_other_id_when_hint_text_is_asked_then_it_is_the_github_adapters_text_only(value):
    # Hint text only: the credential and its header host come from for_checkout, which finds nothing for these
    # (except dast's 'git').
    assert registry.for_hint(value) is registry.SCMS["github"]
    assert registry.find(value) is None


@pytest.mark.parametrize("value", ["perforce", "", "  ", None, 7, "git"])
def test_given_an_unknown_scm_tool_when_looked_up_then_nothing_is_found(value):
    assert registry.for_tool(value) is None


def test_given_two_specs_sharing_an_id_when_indexed_then_the_duplicate_is_named():
    with pytest.raises(ValueError, match="^Duplicate SCM id: example$"):
        registry._index([spec("example", "ex"), spec("example", "other")])


def test_given_two_specs_sharing_an_alias_when_indexed_then_both_owners_are_named():
    with pytest.raises(ValueError, match="^Duplicate SCM Tool alias 'ex': first and second$"):
        registry._index([spec("first", "ex"), spec("second", "ex")])


def test_given_distinct_specs_when_indexed_then_ids_keep_their_order_and_aliases_resolve():
    by_id, by_alias = registry._index([spec("b", "bee"), spec("a", "ay", "eh")])
    assert list(by_id) == ["b", "a"]
    assert {alias: owner.id for alias, owner in by_alias.items()} == {
        "bee": "b",
        "ay": "a",
        "eh": "a",
    }


def test_given_an_installed_entry_point_when_the_registry_loads_then_entry_points_are_never_read():
    code = (
        "import importlib.metadata as m\n"
        "def refuse(*a, **k):\n"
        "    raise SystemExit('entry points were read')\n"
        "m.entry_points = refuse\n"
        "from threatlint.scm import registry\n"
        "print(list(registry.SCMS))\n"
    )
    assert fresh(code) == str(list(registry.SCMS))


def test_given_a_fresh_interpreter_when_the_cli_is_imported_then_no_scm_module_is_loaded():
    code = (
        "import sys\nimport threatlint.cli\n"
        "print(sorted(m for m in sys.modules if m.startswith('threatlint.scm')))\n"
    )
    assert fresh(code) == "[]"


def test_given_a_fresh_interpreter_when_the_registry_is_imported_then_no_login_publisher_or_caller_loads():
    code = (
        f"import re, sys\npattern = re.compile(r'{LAZY}')\n"
        "import threatlint.scm.registry\n"
        "print(sorted(m for m in sys.modules if pattern.match(m)))\n"
    )
    # Adapters read shared name patterns from servicenow_checkout, which the CLI already loads.
    assert fresh(code) == "['threatlint.servicenow_checkout']"


DAST_URLS = [
    "https://dev.azure.com/contoso/Platform/_git/api",
    "https://bitbucket.org/acme/store.git",
    "https://gitlab.com/acme/platform/api.git",
    "https://github.com/acme/app.git",
    "https://git.example.test/acme/app.git",
]


def test_given_the_dast_url_parser_when_it_names_an_scm_then_it_is_registered_or_generic_git():
    from threatlint import dast

    found = {dast.repository_target(url, "main")["scm"] for url in DAST_URLS}
    # 'git' is dast's generic https Git (GitHub credential scoped to the configured GitHub host).
    assert found - set(registry.SCMS) == {"git"}


REPOSITORY_URLS = [
    "https://dev.azure.com/contoso/Platform/_git/api",
    "https://contoso.visualstudio.com/Platform/_git/api",
    "https://github.com/acme/app",
]


def test_given_the_isst_and_integration_url_parsers_when_they_name_an_scm_tool_then_the_registry_resolves_it():
    from threatlint import isst
    from threatlint.integrations.common import context_from_repository_url

    tools = {isst._repo_url(url)["scm_tool"] for url in REPOSITORY_URLS}
    tools |= {context_from_repository_url(url)["scm_tool"] for url in REPOSITORY_URLS}
    tools |= {isst._scm_kind(tool) for tool in tools}
    assert tools == {"ADO", "GitHub"}
    assert all(registry.for_tool(tool) is not None for tool in tools)


# setup_instruction adds the unconfigured-server note from a declared value: the spec's own server_placeholder.
NOTE = "The AVIT named this server: check that it is yours before you save a token for it"


def test_given_the_self_hosted_adapters_when_their_placeholders_are_read_then_each_declares_its_own():
    from threatlint.scm import bitbucket, gitlab

    declared = {scm_id: one.server_placeholder for scm_id, one in registry.SCMS.items()}
    assert declared == {
        "github": "",
        "azure-devops": "",
        "bitbucket": "",
        "bitbucket-server": bitbucket.SERVER_PLACEHOLDER,
        "gitlab": gitlab.SERVER_PLACEHOLDER,
    }


@pytest.mark.parametrize("scm_id", ["bitbucket-server", "gitlab"])
def test_given_a_command_ending_in_the_specs_placeholder_when_the_setup_instruction_is_built_then_the_note_follows(
    scm_id,
):
    from threatlint.scm.spec import setup_instruction

    owner = registry.SCMS[scm_id]
    command = f"threatlint example login --base-url {owner.server_placeholder}"
    assert setup_instruction(owner, command, "first") == f"run `{command}` first. {NOTE}"


def test_given_a_command_ending_in_another_specs_placeholder_when_the_setup_instruction_is_built_then_no_note_follows():
    from threatlint.scm.spec import setup_instruction

    gitlab = registry.SCMS["gitlab"]
    command = f"threatlint example login --base-url {registry.SCMS['bitbucket-server'].server_placeholder}"
    assert setup_instruction(gitlab, command, "first") == f"run `{command}` first"
    assert setup_instruction(spec("example"), command, "first") == f"run `{command}` first"


@pytest.mark.parametrize(
    "command",
    [
        "threatlint example login --workspace <id>",
        "threatlint example login --base-url <its URL>",
        "threatlint example login --base-url https://bb.corp.example",
        "threatlint example login",
    ],
)
@pytest.mark.parametrize("scm_id", list(registry.SCMS))
def test_given_a_command_without_a_declared_placeholder_when_the_setup_instruction_is_built_then_no_note_follows(
    scm_id, command
):
    from threatlint.scm.spec import setup_instruction

    owner = registry.SCMS[scm_id]
    assert (
        setup_instruction(owner, command, "with write access")
        == f"run `{command}` with write access"
    )
