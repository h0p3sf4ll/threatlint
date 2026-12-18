"""The Workbench's source-control hand-off (THREATLINT_SCM_CREDENTIALS): parsing, taking it from the
environment, picking a connection, and being the only source while present (all synthetic, no network).

The row rules shared with THREATLINT_XSHELL_CREDENTIALS (API bases, organizations, one-line tokens) are
pinned through fleet.load_connections in test_xshell_fleet_invariants; only the hand-off's own fields are
pinned here.
"""

import json
import os

import pytest
from helpers.scm_handoff import ado, github, handed

from threatlint import ado_login, bitbucket_login, cli, gitlab_login, github_repository
from threatlint.scm import handoff

TOKEN = "synthetic-handoff-token-0123456789"


def _parse(*rows: dict, **document) -> tuple[handoff.Handed, ...]:
    return handoff.parse(json.dumps({"version": 1, "connections": list(rows), **document}))


# ── Parsing ───────────────────────────────────────────────────────────────────

# name: (raw variable value, the fixed message)
REFUSED = {
    "not-json": ("{", f"{handoff.ENV} is not valid JSON"),
    "not-an-object": ("[]", f"{handoff.ENV} is not valid JSON"),
    "version-2": (json.dumps({"version": 2, "connections": []}), "unsupported format"),
    "connections-not-a-list": (json.dumps({"version": 1, "connections": {}}), "unsupported format"),
    "bearer-on-github": (
        json.dumps({"connections": [github(TOKEN, tokenType="bearer")]}),
        "does not take that token type",
    ),
    "installation-on-ado": (
        json.dumps({"connections": [ado("contoso", TOKEN, tokenType="installation")]}),
        "does not take that token type",
    ),
    "expiry-as-text": (
        json.dumps({"connections": [ado("contoso", TOKEN, expiresAt="soon")]}),
        "expiresAt must be a time in milliseconds",
    ),
    "expiry-as-bool": (
        json.dumps({"connections": [ado("contoso", TOKEN, expiresAt=True)]}),
        "expiresAt must be a time in milliseconds",
    ),
    "kind-not-text": (
        json.dumps({"connections": [github(TOKEN, kind=1)]}),
        "kind must be text",
    ),
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_given_a_malformed_hand_off_when_parsed_then_a_fixed_message_names_no_value(name):
    raw, message = REFUSED[name]
    with pytest.raises(handoff.HandoffError, match=message) as error:
        handoff.parse(raw)
    assert TOKEN not in str(error.value)


@pytest.mark.parametrize(
    ("provider", "api_base", "expected"),
    [
        ("github-enterprise-cloud", "https://api.acme.ghe.com/", "https://api.acme.ghe.com"),
        (
            "github-enterprise-server",
            "https://git.example.test/api/v3",
            "https://git.example.test/api/v3",
        ),
        ("github", "", handoff.GITHUB_API),
    ],
)
def test_given_a_github_family_row_when_parsed_then_it_is_github_on_its_api_base(
    provider, api_base, expected
):
    [row] = _parse(
        {
            "id": "g",
            "provider": provider,
            "apiBase": api_base,
            "token": TOKEN,
            "kind": "installation",
        }
    )
    assert (row.provider, row.api_base, row.kind) == ("github", expected, "installation")
    assert TOKEN not in repr(row)


def test_given_an_entra_row_with_an_expiry_when_parsed_then_type_and_expiry_are_kept():
    [row] = _parse(ado("contoso", TOKEN, tokenType="bearer", expiresAt=1_900_000_000_000))
    assert (row.token_type, row.expires_at, row.api_base) == (
        "bearer",
        1_900_000_000_000,
        "https://dev.azure.com/contoso",
    )
    assert handoff.ado_authorization(row) == f"Bearer {TOKEN}"


# ── Taking it from the environment ───────────────────────────────────────────


def test_given_a_hand_off_when_the_cli_starts_then_it_is_popped_before_any_command_and_kept_in_memory(
    monkeypatch,
):
    monkeypatch.setattr(handoff, "_rows", None)
    monkeypatch.setattr(handoff, "_invalid", False)
    monkeypatch.setenv(
        handoff.ENV, json.dumps({"version": 1, "connections": [ado("contoso", TOKEN)]})
    )
    monkeypatch.setattr("sys.argv", ["threatlint", "--version"])
    with pytest.raises(SystemExit):
        cli.main()
    assert handoff.ENV not in os.environ  # a child process this one starts never inherits it
    assert [row.organization for row in handoff.connections()] == ["contoso"]


def test_given_a_malformed_hand_off_when_taken_then_every_reader_fails_closed(monkeypatch):
    handed(monkeypatch, raw="{")
    assert handoff.active()
    with pytest.raises(ado_login.AdoLoginError, match="reopen the review set from the Workbench"):
        ado_login.authorization("contoso")
    with pytest.raises(github_repository.GitHubAppError, match="reopen the review set"):
        github_repository.token("acme")


def test_given_an_expired_minted_row_when_connections_are_read_then_it_is_left_out(monkeypatch):
    handed(
        monkeypatch, ado("contoso", TOKEN, tokenType="bearer", expiresAt=1), ado("fabrikam", TOKEN)
    )
    assert [row.organization for row in handoff.connections()] == ["fabrikam"]


# ── Picking a connection ─────────────────────────────────────────────────────

GHE = "https://git.example.test/api/v3"

# name: (rows, owner, the picked row's token, or the HandoffError message)
GITHUB_PICKS = {
    "owner-row-wins": (
        [github("unscoped"), github("named", GHE, organization="Acme")],
        "acme",
        "named",
    ),
    "unscoped-on-one-host": ([github("one"), github("two")], "acme", "one"),
    "named-rows-span-hosts": (
        [github("one", organization="acme"), github("two", GHE, organization="acme")],
        "acme",
        "more than one host",
    ),
    "unscoped-rows-span-hosts": ([github("one"), github("two", GHE)], "acme", "more than one host"),
    "only-another-owner": ([github("other", organization="other")], "acme", None),
}


@pytest.mark.parametrize("name", sorted(GITHUB_PICKS))
def test_given_github_rows_when_an_owner_is_resolved_then_the_host_is_never_guessed(
    monkeypatch, name
):
    rows, owner, expected = GITHUB_PICKS[name]
    handed(monkeypatch, *rows)
    if expected and " " in expected:
        with pytest.raises(handoff.HandoffError, match=expected):
            handoff.github(owner)
        return
    row = handoff.github(owner)
    assert (row.token if row else None) == expected


def test_given_instance_rows_when_one_is_found_then_the_login_modules_rule_matches_and_unscoped_wins(
    monkeypatch,
):
    handed(
        monkeypatch,
        {
            "id": "g1",
            "provider": "gitlab",
            "apiBase": "https://GitLab.Example.test/",
            "organization": "grp",
            "token": "grouped",
        },
        {
            "id": "g2",
            "provider": "gitlab",
            "apiBase": "https://gitlab.example.test",
            "token": "unscoped",
        },
        {
            "id": "d1",
            "provider": "bitbucket-server",
            "apiBase": "https://bb.example.test/ctx",
            "token": "dc",
        },
    )
    found = handoff.find(
        "gitlab", base_url="https://gitlab.example.test", normalize=gitlab_login.instance
    )
    assert found.token == "unscoped"
    assert (
        handoff.find(
            "gitlab", base_url="https://other.example.test", normalize=gitlab_login.instance
        )
        is None
    )
    assert (
        handoff.find(
            "gitlab", base_url="http://gitlab.example.test", normalize=gitlab_login.instance
        )
        is None
    )
    dc = handoff.find(
        "bitbucket-server",
        base_url="https://BB.example.test/ctx/",
        normalize=bitbucket_login.normalize_base,
    )
    assert dc.token == "dc"


# ── Authoritative: no saved, environment or service-account fallback ─────────


@pytest.fixture
def everything_else_configured(monkeypatch, tmp_path):
    """Every non-hand-off source holds a credential: a reader that falls back would find one."""
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    ado_login.save("contoso", "saved-" + TOKEN)
    gitlab_login.save("saved-" + TOKEN)
    bitbucket_login.save("bitbucket", "saved-" + TOKEN, workspace="acme")
    bitbucket_login.save("bitbucket-server", "saved-" + TOKEN, base_url="https://bb.example.test")
    monkeypatch.setenv(gitlab_login.ENV_TOKEN, "env-" + TOKEN)
    monkeypatch.setenv(bitbucket_login.ENV_TOKEN, "env-" + TOKEN)
    monkeypatch.setenv("GH_TOKEN", "env-" + TOKEN)
    monkeypatch.setattr(
        ado_login, "service_account_pat", lambda *_a: ("ssm-" + TOKEN, "AWS Parameter Store")
    )
    monkeypatch.setattr(github_repository, "_gh_cli_token", lambda _h: pytest.fail("no gh"))


# name: (read, what it answers with an empty hand-off)
READERS = {
    "ado-read": (lambda: ado_login.authorization("contoso"), ("", "", "")),
    "ado-write": (lambda: ado_login.authorization("contoso", write=True), ("", "", "")),
    "ado-organizations": (ado_login.organizations, []),
    "gitlab": (lambda: gitlab_login.load(), ("", "")),
    "gitlab-instances": (gitlab_login.instances, []),
    "bitbucket-cloud": (lambda: bitbucket_login.load("bitbucket", workspace="acme"), ("", "", "")),
    "bitbucket-dc": (
        lambda: bitbucket_login.load("bitbucket-server", base_url="https://bb.example.test"),
        ("", "", ""),
    ),
}


@pytest.mark.usefixtures("everything_else_configured")
@pytest.mark.parametrize("name", sorted(READERS))
def test_given_an_empty_hand_off_when_a_credential_is_read_then_no_other_source_is_used(
    monkeypatch, name
):
    read, expected = READERS[name]
    assert read() not in ((), "", None)  # the other sources really are configured
    handed(monkeypatch)
    assert read() == expected


@pytest.mark.usefixtures("everything_else_configured")
def test_given_an_empty_hand_off_when_github_is_resolved_then_the_owner_has_no_connection(
    monkeypatch,
):
    handed(monkeypatch)
    with pytest.raises(
        github_repository.GitHubAppError, match="No Workbench connection for GitHub owner acme"
    ):
        github_repository.token("acme")


@pytest.mark.usefixtures("everything_else_configured")
def test_given_a_hand_off_when_each_provider_is_read_then_only_its_rows_answer(monkeypatch):
    handed(
        monkeypatch,
        ado("contoso", TOKEN),
        {"id": "gl", "provider": "gitlab", "apiBase": handoff.GITLAB_URL, "token": TOKEN},
        {
            "id": "bb",
            "provider": "bitbucket",
            "organization": "ACME",
            "email": "dev@example.com",
            "token": TOKEN,
        },
        {
            "id": "dc",
            "provider": "bitbucket-server",
            "apiBase": "https://bb.example.test/",
            "token": TOKEN,
        },
    )
    assert ado_login.authorization("CONTOSO")[1:] == (handoff.SOURCE, TOKEN)
    assert ado_login.organizations() == ["contoso"]
    assert gitlab_login.load() == (TOKEN, handoff.SOURCE)
    assert gitlab_login.instances() == [handoff.GITLAB_URL]
    assert bitbucket_login.load("bitbucket", workspace="acme") == (
        TOKEN,
        "dev@example.com",
        handoff.SOURCE,
    )
    assert bitbucket_login.load("bitbucket-server", base_url="https://bb.example.test")[0] == TOKEN
    assert bitbucket_login.server_base() == "https://bb.example.test"
