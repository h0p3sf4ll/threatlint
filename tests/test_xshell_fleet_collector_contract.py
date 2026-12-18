"""Feature: the *-Shell fleet collector reads every credential shape the Workbench's source adapters send.

web/tests/fixtures/js-source-control/scm-collector-credentials.json lists, per way of connecting, the fields the
Workbench's source adapters hand to the Python collector, and the Workbench conformance suite compares its adapters
with it. These scenarios prove the Python side reads the same shapes: they load that file read-only, add a synthetic
token and an id to each entry, and pass them through detect_xshell.fleet.load_connections as the credentials
environment JSON. No network, no home directory, no saved login.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from threatlint.detect_xshell import fleet

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = (
    ROOT / "web" / "tests" / "fixtures" / "js-source-control" / "scm-collector-credentials.json"
)
TOKEN = "collector-contract-synthetic-token-0123456789"
# The fields the collector reads, and the Connection attribute each one lands in.
READ = {
    "provider": "provider",
    "organization": "organization",
    "apiBase": "api_base",
    "email": "email",
}
# The Workbench's own fields: account labels the connection and kind tells a GitHub user token from an
# installation. The collector ignores both.
IGNORED = ("account", "kind")
# GitHub Enterprise sessions are the GitHub adapter on their own API base: the collector reads them as github
# (web/lib/two-shell-fleet.cjs sends them so, and scm/handoff.py reads either spelling).
READ_AS = {"github-enterprise-cloud": "github", "github-enterprise-server": "github"}
# The API base a credential without apiBase gets (reviewed literals; Bitbucket Data Center and GitLab always send one).
DEFAULT_API = {
    "github": "https://api.github.com",
    "azure-devops": "https://dev.azure.com/{organization}",
    "bitbucket": "https://api.bitbucket.org",
}


def workbench_credentials() -> dict[str, dict]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


ENTRIES = workbench_credentials()


def load(*items: dict) -> list[fleet.Connection]:
    return fleet.load_connections({fleet.CREDENTIALS_ENV: json.dumps({"connections": list(items)})})


def sent(name: str, entry: dict) -> dict:
    """The entry as the Workbench sends it, with a synthetic token and an id."""
    return {**entry, "token": TOKEN, "id": f"workbench-{name}"}


def test_given_the_workbench_fixture_when_read_then_every_field_is_read_by_the_collector_or_named_as_ignored():
    for name, entry in ENTRIES.items():
        assert set(entry) <= set(READ) | set(IGNORED), (name, sorted(entry))


def test_given_the_workbench_fixture_when_read_then_it_covers_every_provider_the_collector_accepts():
    assert {READ_AS.get(entry["provider"], entry["provider"]) for entry in ENTRIES.values()} == set(
        fleet.PROVIDERS
    )


@pytest.mark.parametrize("name", list(ENTRIES))
def test_given_a_workbench_credential_when_the_collector_loads_it_then_the_connection_carries_what_was_sent(
    name,
):
    entry = ENTRIES[name]
    [connection] = load(sent(name, entry))
    organization = entry.get("organization", "")
    default = DEFAULT_API.get(entry["provider"], "").format(organization=organization)
    assert connection.id == f"workbench-{name}"
    assert connection.provider == READ_AS.get(entry["provider"], entry["provider"])
    assert connection.token == TOKEN
    assert connection.organization == organization
    assert connection.api_base == (entry.get("apiBase") or default)
    assert connection.email == entry.get("email", "")


@pytest.mark.parametrize("name", list(ENTRIES))
def test_given_a_workbench_credential_when_its_own_fields_are_dropped_then_the_collector_builds_the_same_connection(
    name,
):
    entry = ENTRIES[name]
    without = {key: value for key, value in entry.items() if key not in IGNORED}
    assert load(sent(name, without)) == load(sent(name, entry))


def test_given_every_workbench_credential_at_once_when_loaded_then_each_keeps_its_place_and_its_own_fields():
    connections = load(*(sent(name, entry) for name, entry in ENTRIES.items()))
    assert [connection.id for connection in connections] == [
        f"workbench-{name}" for name in ENTRIES
    ]
    for connection, entry in zip(connections, ENTRIES.values()):
        assert connection.provider == READ_AS.get(entry["provider"], entry["provider"])
        assert connection.organization == entry.get("organization", "")
        assert connection.email == entry.get("email", "")
