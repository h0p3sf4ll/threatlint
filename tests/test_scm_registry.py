"""Feature: the SCM registry is closed, frozen and lazy, and fails closed for an unknown id or SCM Tool.

Specifications for src/threatlint/scm/registry.py and spec.py. No network, keyring or real home is used.
"""

import dataclasses
import os
import subprocess
import sys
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
    loaded = fresh(code)
    # Adapters read shared name patterns from servicenow_checkout, which the CLI already loads.
    assert loaded in ("[]", "['threatlint.servicenow_checkout']")
