"""Feature: every SCM adapter keeps its targets, credentials and Git header on its own provider's hosts.

One conformance suite, parametrized over threatlint.scm.registry.SCMS, with one fixture per adapter. A
registered adapter without a fixture fails the suite. Credentials are synthetic and live in a private home;
no keyring, gh login, az call or network is used.
"""

from __future__ import annotations

import base64
import dataclasses
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from threatlint import ado_login, bitbucket_login as bl, github_app, github_repository as gh
from threatlint import gitlab_login as gl, org_config
from threatlint.scm import registry

SRC = str(Path(__file__).resolve().parents[1] / "src")
SECRET = "conformance-synthetic-secret-0123456789"
REJECTED = "Repository authentication or read access was rejected."


@dataclasses.dataclass(frozen=True)
class Fixture:
    alias_context: dict
    """Fields every alias builds a target from, with alias_env set (no explicit instance URL)."""
    alias_env: dict
    context: dict
    """Organization, project and repository for the canonical target."""
    target: dict
    own_env: Callable
    """Configures this adapter's credential for the fixture instance through its environment variables."""
    own_store: Callable
    """Configures it through the adapter's saved-login store."""
    other_instance: str
    """An organization naming another instance or tenant of the same provider."""
    same_kind: Callable
    """Configures a credential (environment and store) only for other_instance."""
    multi_host: bool
    """True when a target can name another host of this provider (a self-hosted base URL)."""
    env_names: tuple[str, ...]
    """Every environment variable this adapter's credential, host or hints read. The isolated fixture clears
    them for every scenario, so a real credential on the machine never reaches the suite."""
    same_kind_defect: str = ""
    """Set when another tenant's credential is used today: 'Defect, pinned as it is today'."""


def _github_env(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", SECRET)


def _github_login(monkeypatch):
    monkeypatch.setattr(gh, "_gh_cli_token", lambda host: SECRET if host == "github.com" else "")


def _github_other_host(monkeypatch):
    # A GitHub Enterprise Server token and gh login, while the configured host is github.com.
    monkeypatch.setenv("GH_ENTERPRISE_TOKEN", SECRET)
    monkeypatch.setattr(
        gh, "_gh_cli_token", lambda host: SECRET if host == "git.example.test" else ""
    )


def _ado_env(monkeypatch):
    monkeypatch.setenv("THREATLINT_ADO_PAT", SECRET)


def _ado_store(monkeypatch):
    ado_login.save("contoso", SECRET)


def _ado_other_organization(monkeypatch):
    ado_login.save("fabrikam", SECRET)


DC_BASE = "https://bb.corp.example/bb"
DC_OTHER = "https://bb.other.example"


def _cloud_env(monkeypatch):
    # THREATLINT_BITBUCKET_TOKEN belongs to Bitbucket Cloud when THREATLINT_BITBUCKET_URL is not set.
    monkeypatch.setenv(bl.ENV_TOKEN, SECRET)


def _cloud_store(monkeypatch):
    bl.save("bitbucket", SECRET, workspace="acme")


def _cloud_other_workspace(monkeypatch):
    bl.save("bitbucket", SECRET, workspace="other")


def _server_env(monkeypatch):
    monkeypatch.setenv(bl.ENV_TOKEN, SECRET)
    monkeypatch.setenv(bl.ENV_URL, DC_BASE)


def _server_store(monkeypatch):
    bl.save("bitbucket-server", SECRET, base_url=DC_BASE)


def _server_other_instance(monkeypatch):
    monkeypatch.setenv(bl.ENV_TOKEN, SECRET)
    monkeypatch.setenv(bl.ENV_URL, DC_OTHER)
    bl.save("bitbucket-server", SECRET, base_url=DC_OTHER)


GITLAB_BASE = "https://gitlab.corp.example"
GITLAB_OTHER = "https://gitlab.other.example"


def _gitlab_env(monkeypatch):
    monkeypatch.setenv(gl.ENV_TOKEN, SECRET)
    monkeypatch.setenv(gl.ENV_URL, GITLAB_BASE)


def _gitlab_store(monkeypatch):
    gl.save(SECRET, base_url=GITLAB_BASE)


def _gitlab_other_instance(monkeypatch):
    monkeypatch.setenv(gl.ENV_TOKEN, SECRET)
    monkeypatch.setenv(gl.ENV_URL, GITLAB_OTHER)
    gl.save(SECRET, base_url=GITLAB_OTHER)


FIXTURES: dict[str, Fixture] = {
    "gitlab": Fixture(
        alias_context={"organization": "acme/platform", "repository": "api"},
        alias_env={gl.ENV_URL: GITLAB_BASE},
        context={"organization": GITLAB_BASE, "project": "acme/platform", "repository": "api"},
        target={
            "scm": "gitlab",
            "clone_url": f"{GITLAB_BASE}/acme/platform/api.git",
            "web_url": f"{GITLAB_BASE}/acme/platform/api",
            "branch": "main",
            "name": "api",
            "organization": GITLAB_BASE,
            "project": "acme/platform",
        },
        own_env=_gitlab_env,
        own_store=_gitlab_store,
        other_instance=GITLAB_OTHER,
        same_kind=_gitlab_other_instance,
        multi_host=True,
        env_names=(gl.ENV_TOKEN, gl.ENV_URL),
    ),
    "bitbucket": Fixture(
        alias_context={"organization": "acme", "repository": "store"},
        alias_env={},
        context={"organization": "acme", "repository": "store"},
        target={
            "scm": "bitbucket",
            "clone_url": "https://bitbucket.org/acme/store.git",
            "web_url": "https://bitbucket.org/acme/store",
            "branch": "main",
            "name": "store",
            "organization": "acme",
            "project": "",
        },
        own_env=_cloud_env,
        own_store=_cloud_store,
        other_instance="other",
        same_kind=_cloud_other_workspace,
        multi_host=False,
        env_names=(bl.ENV_TOKEN, bl.ENV_EMAIL, bl.ENV_URL),
    ),
    "bitbucket-server": Fixture(
        alias_context={"project": "PAY", "repository": "billing"},
        alias_env={bl.ENV_URL: DC_BASE},
        context={"organization": DC_BASE, "project": "PAY", "repository": "billing"},
        target={
            "scm": "bitbucket-server",
            "clone_url": f"{DC_BASE}/scm/pay/billing.git",
            "web_url": f"{DC_BASE}/projects/PAY/repos/billing",
            "branch": "main",
            "name": "billing",
            "organization": DC_BASE,
            "project": "PAY",
        },
        own_env=_server_env,
        own_store=_server_store,
        other_instance=DC_OTHER,
        same_kind=_server_other_instance,
        multi_host=True,
        env_names=(bl.ENV_TOKEN, bl.ENV_EMAIL, bl.ENV_URL),
    ),
    "azure-devops": Fixture(
        alias_context={"organization": "contoso", "project": "Platform", "repository": "api"},
        alias_env={},
        context={"organization": "contoso", "project": "Platform", "repository": "api"},
        target={
            "scm": "azure-devops",
            "clone_url": "https://dev.azure.com/contoso/Platform/_git/api",
            "web_url": "https://dev.azure.com/contoso/Platform/_git/api",
            "branch": "main",
            "name": "api",
            "organization": "contoso",
            "project": "Platform",
        },
        own_env=_ado_env,
        own_store=_ado_store,
        other_instance="fabrikam",
        same_kind=_ado_other_organization,
        multi_host=False,
        env_names=ado_login.ENV_NAMES,
        same_kind_defect=(
            "Defect, pinned as it is today: with no az login, the PAT saved for fabrikam is sent "
            "for contoso. Every organization shares the dev.azure.com header host."
        ),
    ),
    "github": Fixture(
        alias_context={"organization": "acme", "repository": "app"},
        alias_env={},
        context={"organization": "acme", "repository": "app"},
        target={
            "scm": "github",
            "clone_url": "https://github.com/acme/app.git",
            "web_url": "https://github.com/acme/app",
            "branch": "main",
            "name": "app",
            "organization": "acme",
            "project": "",
        },
        own_env=_github_env,
        own_store=_github_login,
        other_instance="acme",
        same_kind=_github_other_host,
        multi_host=False,
        env_names=(*gh._TOKEN_ENV, "THREATLINT_GITHUB_API_URL"),
    ),
}


# Read by every adapter's login module (the AWS Parameter Store settings), so cleared for all of them.
SHARED_ENV = tuple(org_config.ENV.values())
ISOLATED_ENV = tuple(
    dict.fromkeys((*SHARED_ENV, *(name for row in FIXTURES.values() for name in row.env_names)))
)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    home = tmp_path / "profile"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "threatlint-home"))
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    monkeypatch.setenv("THREATLINT_PROFILE_WORKER", "1")
    for name in ISOLATED_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(gh, "_gh_cli_token", lambda _hostname: "")
    github_app.clear_cache()


def no_tool(*_args, **_kwargs):
    return ""


def build(spec, tool, fields, *, organization=None):
    return spec.build_target(
        tool,
        fields.get("organization", "") if organization is None else organization,
        fields.get("project", ""),
        fields.get("repository", ""),
        "main",
        error_type=ValueError,
    )


def check_owns_hosts(spec, fixture):
    """git_host is https, ends in '/', and prefixes the clone and web URLs the adapter builds."""
    target = build(spec, spec.canonical_tool, fixture.context)
    host = spec.git_host(target["organization"])
    assert host.startswith("https://") and host.endswith("/"), host
    assert target["clone_url"].startswith(host), (host, target["clone_url"])
    assert target["web_url"].startswith(host), (host, target["web_url"])


IDS = list(registry.SCMS)


def test_given_the_registry_when_the_suite_is_collected_then_every_adapter_has_exactly_one_fixture():
    assert sorted(FIXTURES) == sorted(registry.SCMS)


@pytest.mark.parametrize("scm_id", IDS)
def test_given_each_fixture_when_its_environment_is_listed_then_it_names_at_least_one_variable(
    scm_id,
):
    names = FIXTURES[scm_id].env_names
    assert names, (
        f"{scm_id}: list the environment variables the adapter reads in its fixture's env_names"
    )
    # ISOLATED_ENV is built from these rows, so every name listed here is cleared for every scenario.
    assert all(isinstance(name, str) and name for name in names)


@pytest.mark.parametrize("scm_id", IDS)
def test_given_each_alias_when_a_target_is_built_then_it_carries_the_adapter_id(
    scm_id, monkeypatch
):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    for name, value in fixture.alias_env.items():
        monkeypatch.setenv(name, value)
    assert spec.canonical_tool in spec.aliases
    for alias in spec.aliases:
        assert alias == alias.strip().lower()
        assert registry.for_tool(alias.upper()) is spec
        assert build(spec, alias, fixture.alias_context)["scm"] == scm_id


@pytest.mark.parametrize("scm_id", IDS)
def test_given_a_target_when_rebuilt_from_its_own_fields_with_the_canonical_tool_then_it_is_identical(
    scm_id,
):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    target = build(spec, spec.canonical_tool, fixture.context)
    assert target == fixture.target
    again = spec.build_target(
        spec.canonical_tool,
        target["organization"],
        target["project"],
        target["name"],
        target["branch"],
        error_type=ValueError,
    )
    assert again == target


@pytest.mark.parametrize("scm_id", IDS)
def test_given_a_target_when_its_git_host_is_asked_then_the_adapter_owns_every_url_it_built(scm_id):
    check_owns_hosts(registry.SCMS[scm_id], FIXTURES[scm_id])


@pytest.mark.parametrize("scm_id", IDS)
def test_given_an_adapter_whose_git_host_is_another_adapters_when_checked_then_the_suite_fails(
    scm_id,
):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    own = spec.git_host(organization)
    for other in registry.SCMS.values():
        if other is spec or other.git_host(organization) == own:
            continue
        with pytest.raises(AssertionError):
            check_owns_hosts(dataclasses.replace(spec, git_host=other.git_host), fixture)


@pytest.mark.parametrize("scm_id", IDS)
def test_given_no_credential_anywhere_when_the_credential_is_read_then_it_is_empty(scm_id):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    assert spec.credential(organization, run_tool=no_tool) == ("", "")


def carried_secret(header: str) -> str:
    """The secret an Authorization header value carries: Basic is decoded (the part after the user), Bearer
    is stripped. Any other scheme fails the suite."""
    scheme, _, value = header.partition(" ")
    if scheme == "Basic":
        return base64.b64decode(value, validate=True).decode().partition(":")[2]
    if scheme == "Bearer":
        return value
    raise AssertionError(f"unexpected Authorization scheme {scheme!r}")


@pytest.mark.parametrize("way", ["own_env", "own_store"])
@pytest.mark.parametrize("scm_id", IDS)
def test_given_its_own_credential_when_the_credential_is_read_then_the_header_carries_its_own_secret(
    scm_id, way, monkeypatch
):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    getattr(fixture, way)(monkeypatch)
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    header, source = spec.credential(organization, run_tool=no_tool)
    assert header and source
    assert carried_secret(header) == SECRET, "the header must carry this fixture's own secret"


@pytest.mark.parametrize(
    "scm_id,other_id", [(one, other) for one in IDS for other in IDS if one != other]
)
def test_given_credentials_for_another_adapter_only_when_this_one_reads_then_it_is_empty(
    scm_id, other_id, monkeypatch
):
    spec, fixture, other = registry.SCMS[scm_id], FIXTURES[scm_id], FIXTURES[other_id]
    other.own_env(monkeypatch)
    other.own_store(monkeypatch)
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    assert spec.credential(organization, run_tool=no_tool) == ("", "")


@pytest.mark.parametrize("scm_id", IDS)
def test_given_a_credential_for_another_instance_only_when_this_one_reads_then_it_is_empty(
    scm_id, monkeypatch
):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    fixture.same_kind(monkeypatch)
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    header, _source = spec.credential(organization, run_tool=no_tool)
    if fixture.same_kind_defect:
        assert header, fixture.same_kind_defect
    else:
        assert header == ""
    if fixture.multi_host:
        other_clone = build(
            spec, spec.canonical_tool, fixture.context, organization=fixture.other_instance
        )["clone_url"]
        assert not other_clone.startswith(spec.git_host(organization))


@pytest.mark.parametrize("scm_id", IDS)
def test_given_the_auth_failure_hint_when_read_then_it_starts_with_the_shared_sentence(scm_id):
    hint = registry.SCMS[scm_id].auth_failure_hint
    assert hint.startswith(REJECTED + " ") and SECRET not in hint


BITBUCKET_IDS = ("bitbucket", "bitbucket-server")
TOKEN_SETUPS = {
    "no-token": {},
    "token-for-cloud": {bl.ENV_TOKEN: SECRET},
    "token-for-this-server": {bl.ENV_TOKEN: SECRET, bl.ENV_URL: DC_BASE},
    "token-for-another-server": {bl.ENV_TOKEN: SECRET, bl.ENV_URL: DC_OTHER},
}


@pytest.mark.parametrize("setup", list(TOKEN_SETUPS))
@pytest.mark.parametrize("scm_id", IDS)
def test_given_each_adapter_when_its_withheld_hint_is_asked_then_it_answers_a_string_without_the_token(
    scm_id, setup, monkeypatch
):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    for name, value in TOKEN_SETUPS[setup].items():
        monkeypatch.setenv(name, value)
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    hint = spec.withheld_hint(organization)
    assert isinstance(hint, str) and SECRET not in hint


@pytest.mark.parametrize("setup", list(TOKEN_SETUPS))
@pytest.mark.parametrize("scm_id", [one for one in IDS if one not in BITBUCKET_IDS])
def test_given_a_bitbucket_env_token_when_a_non_bitbucket_adapter_is_asked_then_its_withheld_hint_is_empty(
    scm_id, setup, monkeypatch
):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    for name, value in TOKEN_SETUPS[setup].items():
        monkeypatch.setenv(name, value)
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    assert spec.withheld_hint(organization) == ""
    assert spec.withheld_hint(DC_OTHER) == ""


@pytest.mark.parametrize("setup", list(TOKEN_SETUPS))
@pytest.mark.parametrize("scm_id", BITBUCKET_IDS)
def test_given_a_bitbucket_adapter_when_its_withheld_hint_is_asked_then_it_is_the_login_modules_hint(
    scm_id, setup, monkeypatch
):
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    for name, value in TOKEN_SETUPS[setup].items():
        monkeypatch.setenv(name, value)
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    expected = bl.environment_hint(scm_id, base_url=organization)
    assert spec.withheld_hint(organization) == expected
    # The hint is given exactly when this adapter's own credential lookup withholds the env token.
    own_env = spec.credential(organization, run_tool=no_tool)[1] == bl.ENV_TOKEN
    assert bool(expected) is (setup != "no-token" and not own_env)


@pytest.mark.parametrize("scm_id", IDS)
def test_given_the_login_hint_when_read_then_it_names_a_registered_threatlint_command(scm_id):
    from threatlint import cli

    names = {name for command in cli._COMMANDS for group in command.names for name in group}
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    organization = build(spec, spec.canonical_tool, fixture.context)["organization"]
    words = spec.login_hint(organization).split()
    assert words[:1] == ["threatlint"] and words[1:2] and words[1] in names, (
        f"{scm_id}: login_hint gives {' '.join(words)!r}; register its login command in _COMMANDS in "
        "src/threatlint/cli.py (with its _add_<name>_parser and _cmd_<name> functions)"
    )


@pytest.mark.parametrize("configured", ["nothing", "another-instance"])
@pytest.mark.parametrize("scm_id", IDS)
def test_given_an_organization_the_operator_has_not_configured_when_the_login_hint_is_read_then_no_base_url_names_it(
    scm_id, configured, monkeypatch
):
    # The organization comes from a ticket, which is untrusted: a ready-to-run login command for it would send
    # the token the operator pastes to that server.
    spec, fixture = registry.SCMS[scm_id], FIXTURES[scm_id]
    organizations = [
        build(spec, spec.canonical_tool, fixture.context)["organization"],
        "https://unconfigured.example",
    ]
    if configured == "another-instance":
        fixture.same_kind(monkeypatch)
    else:
        organizations.append(fixture.other_instance)
    for organization in organizations:
        words = spec.login_hint(organization).split()
        named = [after for word, after in zip(words, words[1:]) if word == "--base-url"]
        assert all(organization not in after for after in named), (organization, words)


@pytest.mark.parametrize("scm_id", IDS)
def test_given_a_server_the_operator_has_not_configured_when_the_login_hint_is_read_then_it_ends_with_the_declared_placeholder(
    scm_id,
):
    # setup_instruction adds the unconfigured-server note after a command that ends with the spec's own
    # server_placeholder, so a self-hosted adapter declares the placeholder its login_hint gives.
    spec = registry.SCMS[scm_id]
    placeholder = spec.server_placeholder
    assert isinstance(placeholder, str)
    hint = spec.login_hint("https://unconfigured.example")
    if FIXTURES[scm_id].multi_host:
        assert placeholder.startswith("<") and placeholder.endswith(">"), (
            f"{scm_id}: a self-hosted adapter declares server_placeholder in its ScmSpec"
        )
        assert hint.endswith(" " + placeholder), (hint, placeholder)
    else:
        assert placeholder == "" and "<" not in hint, hint


@pytest.mark.parametrize("scm_id", IDS)
def test_given_a_fresh_interpreter_when_the_adapter_module_is_imported_then_no_login_or_caller_loads(
    scm_id,
):
    module = registry.SCMS[scm_id].build_target.__module__
    code = (
        "import re, sys\n"
        "pattern = re.compile(r'threatlint\\.(\\w+_login|github_repository|github_app|avit_\\w+|servicenow)$')\n"
        f"import {module}\n"
        "print(sorted(m for m in sys.modules if pattern.match(m)))\n"
    )
    result = subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONPATH": SRC},
        timeout=120,
    )
    assert result.stdout.strip() == "[]"
