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

from threatlint import ado_login, bitbucket_login, cli, github_repository, gitlab_login, servicenow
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
    "policy-not-a-bool": (
        json.dumps({"allowPrivate": "no", "connections": []}),
        "unsupported format",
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


def _gitlab(group: str, token: str, base: str = "https://gitlab.example.test") -> dict:
    return {
        "id": f"gl-{group or 'all'}",
        "provider": "gitlab",
        "apiBase": base,
        **({"organization": group} if group else {}),
        "token": token,
    }


# name: (handed rows, the project's group, the token chosen or None)
GITLAB_GROUPS = {
    "own-group": ([_gitlab("team-a", "a"), _gitlab("team-b", "b")], "team-b", "b"),
    "group-in-any-case": ([_gitlab("team-a", "a"), _gitlab("Team-B", "b")], "team-b/sub", "b"),
    "deepest-group-wins": ([_gitlab("team", "t"), _gitlab("team/web", "w")], "team/web/ui", "w"),
    "unscoped-when-no-group-covers": (
        [_gitlab("team-a", "a"), _gitlab("", "all")],
        "team-b",
        "all",
    ),
    "never-another-group": ([_gitlab("team-a", "a")], "team-b", None),
    "not-a-name-prefix": ([_gitlab("team", "t")], "team-b", None),
    "no-group-the-only-row": ([_gitlab("team-a", "a")], "", "a"),
    "no-group-two-group-rows": ([_gitlab("team-a", "a"), _gitlab("team-b", "b")], "", None),
}


@pytest.mark.parametrize("name", sorted(GITLAB_GROUPS))
def test_given_gitlab_rows_for_groups_when_a_project_reads_its_token_then_only_its_group_or_an_unscoped_row_answers(
    monkeypatch, name
):
    rows, group, expected = GITLAB_GROUPS[name]
    handed(monkeypatch, *rows)
    token, _source = gitlab_login.load("https://gitlab.example.test", group=group)
    assert (token or None) == expected


def test_given_two_group_connections_when_a_project_of_the_second_is_checked_out_then_git_gets_its_group_token(
    monkeypatch,
):
    handed(monkeypatch, _gitlab("team-a", "token-a"), _gitlab("team-b", "token-b"))
    target = {
        "scm": "gitlab",
        "organization": "https://gitlab.example.test",
        "project": "team-b/web",
    }
    header, source = servicenow.git_credential(
        target["scm"], target["organization"], **servicenow.credential_scope(target)
    )
    assert (header, source) == (gitlab_login.authorization("token-b", git=True), handoff.SOURCE)


def _answers(*addresses: str):
    """A resolver that answers the given addresses for any name, as socket.getaddrinfo shapes them."""

    def resolve(host, port, **_kwargs):
        assert host and port == 443
        return [(0, 0, 0, "", (address, port)) for address in addresses]

    return resolve


GHES = github(TOKEN, "https://ghes.example.test/api/v3", organization="acme")
GITLAB_SELF = _gitlab("", TOKEN)
DATA_CENTER = {
    "id": "dc",
    "provider": "bitbucket-server",
    "apiBase": "https://bb.example.test",
    "token": TOKEN,
}


def _read(row: dict):
    """The hand-off's own pick for a row of each custom-host provider."""
    if row["provider"] == "github":
        return handoff.github("acme")
    if row["provider"] == "gitlab":
        return handoff.find("gitlab", base_url=row["apiBase"], normalize=gitlab_login.instance)
    return handoff.find(
        "bitbucket-server", base_url=row["apiBase"], normalize=bitbucket_login.normalize_base
    )


# name: (row, allowPrivate, resolved addresses, the fixed refusal or None for the row)
HOST_POLICY = {
    "ghes-public-hosted": (GHES, False, ("140.82.112.4",), None),
    "ghes-private-hosted": (GHES, False, ("10.0.0.5",), handoff.PRIVATE_HOST),
    "gitlab-private-allowed": (GITLAB_SELF, True, ("10.0.0.5",), None),
    "gitlab-loopback-hosted": (GITLAB_SELF, False, ("127.0.0.1",), handoff.RESERVED_HOST),
    "gitlab-loopback-allowed": (GITLAB_SELF, True, ("127.0.0.1",), handoff.RESERVED_HOST),
    "gitlab-one-private-answer": (
        GITLAB_SELF,
        False,
        ("140.82.112.4", "192.168.1.2"),
        handoff.PRIVATE_HOST,
    ),
    "dc-metadata-mapped": (DATA_CENTER, True, ("::ffff:169.254.169.254",), handoff.RESERVED_HOST),
    "dc-unresolved": (DATA_CENTER, True, (), handoff.UNRESOLVED_HOST),
}


@pytest.mark.parametrize("name", sorted(HOST_POLICY))
def test_given_a_custom_host_row_and_the_handed_policy_when_it_is_picked_then_its_host_is_resolved_and_checked_first(
    monkeypatch, name
):
    row, allow_private, addresses, refusal = HOST_POLICY[name]
    monkeypatch.setattr(handoff, "_resolve", _answers(*addresses))
    handed(monkeypatch, row, allow_private=allow_private)
    if refusal:
        with pytest.raises(handoff.HandoffError, match=refusal) as error:
            _read(row)
        assert TOKEN not in str(error.value)
    else:
        assert _read(row).token == TOKEN


@pytest.mark.parametrize("allow_private", [None, False])
def test_given_a_fixed_cloud_host_or_no_handed_policy_when_a_row_is_picked_then_nothing_is_resolved(
    monkeypatch, allow_private
):
    monkeypatch.setattr(handoff, "_resolve", lambda *_a, **_k: pytest.fail("resolved"))
    rows = [github(TOKEN, organization="acme"), _gitlab("", TOKEN, handoff.GITLAB_URL)]
    if allow_private is None:
        rows += [GHES | {"organization": "other"}]
    handed(monkeypatch, *rows, allow_private=allow_private)
    assert handoff.github("acme").token == TOKEN
    assert gitlab_login.load()[0] == TOKEN
    if allow_private is None:
        assert handoff.github("other").token == TOKEN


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
