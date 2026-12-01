"""Bitbucket credential store, authorization headers and AVIT repository mapping (all synthetic)."""

import base64
import io
import json
import os

import pytest

from threatlint import bitbucket_login as bl, servicenow as sn


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(bl, "store_path", lambda: tmp_path / "bitbucket.json")
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    for name in (bl.ENV_TOKEN, bl.ENV_EMAIL, bl.ENV_URL):
        monkeypatch.delenv(name, raising=False)


class Response(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_headers_follow_bitbucket_rules():
    assert (
        bl.authorization("bitbucket", "tok-12345678", "dev@example.test")
        == "Basic " + base64.b64encode(b"dev@example.test:tok-12345678").decode()
    )
    assert bl.authorization("bitbucket", "tok-12345678") == "Bearer tok-12345678"
    assert (
        bl.authorization("bitbucket", "tok-12345678", "dev@example.test", git=True)
        == "Basic " + base64.b64encode(b"x-bitbucket-api-token-auth:tok-12345678").decode()
    )
    assert (
        bl.authorization("bitbucket", "tok-12345678", git=True)
        == "Basic " + base64.b64encode(b"x-token-auth:tok-12345678").decode()
    )
    assert bl.authorization("bitbucket-server", "tok-12345678", git=True) == "Bearer tok-12345678"


@pytest.mark.parametrize(
    "value",
    [
        "http://bb.example",
        "https://user:p@bb.example",
        "https://10.0.0.1",
        "https://bb.example/?q=1",
        "https://bb.example/#x",
        "",
    ],
)
def test_base_urls_must_be_plain_https_hostnames(value):
    with pytest.raises(bl.BitbucketLoginError):
        bl.normalize_base(value)


INVALID_BASE = "Use the https:// base URL of your Bitbucket Data Center server, without credentials, query or fragment"


@pytest.mark.parametrize("value", ["https://[x", "https://[bb.corp", "https://bb.corp]/"])
def test_given_a_url_urlsplit_cannot_parse_when_normalized_then_the_invalid_base_error_is_raised(
    value,
):
    with pytest.raises(bl.BitbucketLoginError) as raised:
        bl.normalize_base(value)
    assert str(raised.value) == INVALID_BASE
    assert isinstance(raised.value, ValueError)


def test_given_an_env_token_and_a_malformed_url_when_loaded_then_no_target_gets_the_env_token(
    monkeypatch,
):
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    monkeypatch.setenv(bl.ENV_URL, "https://[bb.corp")
    assert bl.load("bitbucket-server", base_url="https://bb.corp.example") == ("", "", "")
    assert bl.load("bitbucket", workspace="acme") == ("", "", "")
    assert bl.load("bitbucket-server", base_url="https://[bb.corp") == ("", "", "")


def test_given_a_malformed_base_url_when_login_runs_then_the_invalid_base_error_is_printed(
    monkeypatch, capsys
):
    from threatlint.cli import build_parser

    monkeypatch.setattr("sys.stdin", io.StringIO("server-token-1234\n"))
    args = build_parser().parse_args(
        ["bitbucket", "login", "--base-url", "https://[bb.corp", "--token-stdin"]
    )
    assert bl.cmd_bitbucket(args) == 1
    assert capsys.readouterr().err == f"ERROR: {INVALID_BASE}\n"


def test_validate_save_load_and_logout_per_workspace_and_server(tmp_path):
    seen = []
    opener = lambda request, timeout: seen.append(
        (request.full_url, request.get_header("Authorization"))
    ) or Response(b'{"values":[]}')
    bl.validate(
        "bitbucket", "cloud-token-1234", workspace="acme", email="dev@example.test", opener=opener
    )
    bl.validate(
        "bitbucket-server",
        "server-token-1234",
        base_url="https://BB.corp.example/bb/",
        opener=opener,
    )
    assert seen[0][0] == "https://api.bitbucket.org/2.0/repositories/acme?pagelen=1"
    assert seen[1] == (
        "https://bb.corp.example/bb/rest/api/1.0/repos?limit=1",
        "Bearer server-token-1234",
    )
    bl.save("bitbucket", "cloud-token-1234", workspace="acme", email="dev@example.test")
    bl.save("bitbucket-server", "server-token-1234", base_url="https://bb.corp.example/bb")
    assert bl.load("bitbucket", workspace="ACME")[:2] == ("cloud-token-1234", "dev@example.test")
    assert (
        bl.load("bitbucket-server", base_url="https://bb.corp.example/bb/")[0]
        == "server-token-1234"
    )
    assert bl.server_base() == "https://bb.corp.example/bb"
    listed = bl.targets()
    assert all("token" not in item for item in listed) and {
        item["provider"] for item in listed
    } == {"bitbucket", "bitbucket-server"}
    if os.name != "nt":
        assert oct((tmp_path / "bitbucket.json").stat().st_mode & 0o777) == "0o600"
    assert bl.logout(workspace="acme") and bl.load("bitbucket", workspace="acme") == ("", "", "")
    assert bl.logout() and not (tmp_path / "bitbucket.json").exists()


def test_given_the_env_token_without_a_url_when_loading_then_only_bitbucket_cloud_gets_it(
    monkeypatch,
):
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    monkeypatch.setenv(bl.ENV_EMAIL, "ci@example.test")
    assert bl.load("bitbucket", workspace="acme") == (
        "env-token-1234",
        "ci@example.test",
        bl.ENV_TOKEN,
    )
    assert bl.load("bitbucket", workspace="other")[0] == "env-token-1234"
    assert bl.load("bitbucket-server", base_url="https://bb.corp.example") == ("", "", "")
    assert bl.load("Bitbucket", workspace="acme") == ("", "", "")


def test_given_the_env_token_with_a_url_when_loading_then_only_that_data_center_server_gets_it(
    monkeypatch,
):
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    monkeypatch.setenv(bl.ENV_EMAIL, "ci@example.test")
    monkeypatch.setenv(bl.ENV_URL, "https://BB.corp.example/bb/")
    for base in ("https://bb.corp.example/bb", "https://bb.corp.example/bb/"):
        assert bl.load("bitbucket-server", base_url=base) == ("env-token-1234", "", bl.ENV_TOKEN)
    assert bl.load("bitbucket-server", base_url="https://bb.corp.example") == ("", "", "")
    assert bl.load("bitbucket-server", base_url="https://bb.elsewhere.example/bb") == ("", "", "")
    assert bl.load("bitbucket", workspace="acme") == ("", "", "")


def test_given_the_env_token_with_an_invalid_url_when_loading_then_no_target_gets_it(monkeypatch):
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    monkeypatch.setenv(bl.ENV_URL, "http://bb.corp.example")
    assert bl.load("bitbucket", workspace="acme") == ("", "", "")
    assert bl.load("bitbucket-server", base_url="http://bb.corp.example") == ("", "", "")


def test_given_the_env_token_for_one_target_when_another_has_a_saved_token_then_the_saved_one_is_used(
    monkeypatch,
):
    bl.save("bitbucket-server", "saved-dc-token-123", base_url="https://bb.elsewhere.example")
    bl.save("bitbucket", "saved-cloud-token-123", workspace="acme")
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    monkeypatch.setenv(bl.ENV_URL, "https://bb.corp.example")
    assert (
        bl.load("bitbucket-server", base_url="https://bb.elsewhere.example")[0]
        == "saved-dc-token-123"
    )
    assert bl.load("bitbucket", workspace="acme")[0] == "saved-cloud-token-123"
    assert bl.load("bitbucket-server", base_url="https://bb.corp.example")[0] == "env-token-1234"


CLOUD_HINT = (
    "THREATLINT_BITBUCKET_TOKEN is withheld from Bitbucket Cloud because THREATLINT_BITBUCKET_URL is set; "
    "save a Cloud token with `threatlint bitbucket login --workspace <id>`."
)
SERVER_HINT = (
    "THREATLINT_BITBUCKET_TOKEN is withheld: it is sent only to the Data Center server THREATLINT_BITBUCKET_URL "
    "names (or to Bitbucket Cloud when THREATLINT_BITBUCKET_URL is not set), never to a server an AVIT names. "
    "If this server is yours, save its own token with `threatlint bitbucket login --base-url <its URL>`; "
    "set THREATLINT_BITBUCKET_URL only to a server you control."
)


INVALID_URL_HINT = (
    "THREATLINT_BITBUCKET_TOKEN is withheld: THREATLINT_BITBUCKET_URL is not a valid https:// base URL, so the "
    "token is sent to no server. If this server is yours, save its own token with "
    "`threatlint bitbucket login --base-url <its URL>`; set THREATLINT_BITBUCKET_URL to the https:// base URL "
    "of a server you control."
)


@pytest.mark.parametrize(
    "configured", ["http://bb.corp.example", "https://[bb.corp", "https://user@bb.corp.example"]
)
def test_given_an_env_token_and_an_invalid_url_when_the_server_hint_is_built_then_it_says_the_token_goes_nowhere(
    configured, monkeypatch
):
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    monkeypatch.setenv(bl.ENV_URL, configured)
    for base_url in ("https://bb.corp.example", "https://bb.attacker.example/scm", ""):
        hint = bl.environment_hint("bitbucket-server", base_url=base_url)
        assert hint == INVALID_URL_HINT
    # The Cloud hint is still true (the variable is set, so Cloud gets no environment token): unchanged.
    assert bl.environment_hint("bitbucket") == CLOUD_HINT


def test_given_a_withheld_env_token_when_a_hint_is_asked_then_it_names_the_variable_to_set(
    monkeypatch,
):
    assert bl.environment_hint("bitbucket") == ""
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    assert bl.environment_hint("bitbucket") == ""
    assert (
        bl.environment_hint("bitbucket-server", base_url="https://bb.corp.example/") == SERVER_HINT
    )
    monkeypatch.setenv(bl.ENV_URL, "https://bb.corp.example")
    assert bl.environment_hint("bitbucket-server", base_url="https://bb.corp.example") == ""
    assert bl.environment_hint("bitbucket") == CLOUD_HINT
    assert "env-token-1234" not in bl.environment_hint("bitbucket")


@pytest.mark.parametrize("configured", ["", "https://bb.corp.example"], ids=["no-url", "url"])
@pytest.mark.parametrize(
    "provider", ["gitlab", "github", "azure-devops", "git", "Bitbucket", "bitbucket ", "", None]
)
def test_given_a_provider_that_is_not_bitbucket_when_the_hint_is_built_then_it_is_empty(
    provider, configured, monkeypatch
):
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    if configured:
        monkeypatch.setenv(bl.ENV_URL, configured)
    assert bl.environment_hint(provider, base_url="https://bb.other.example") == ""
    assert bl.environment_hint(provider) == ""


@pytest.mark.parametrize("configured", ["", "https://bb.corp.example"], ids=["no-url", "url"])
def test_given_an_avit_naming_another_server_when_the_hint_is_built_then_it_never_suggests_that_server(
    configured, monkeypatch
):
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    if configured:
        monkeypatch.setenv(bl.ENV_URL, configured)
    hint = bl.environment_hint("bitbucket-server", base_url="https://bb.attacker.example/scm")
    assert "THREATLINT_BITBUCKET_URL" in hint
    assert "attacker" not in hint
    assert "unset" not in hint.lower()
    assert "env-token-1234" not in hint


def test_given_a_data_center_url_when_the_cloud_hint_is_built_then_it_never_says_to_unset_it(
    monkeypatch,
):
    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    monkeypatch.setenv(bl.ENV_URL, "https://bb.corp.example")
    hint = bl.environment_hint("bitbucket")
    assert "THREATLINT_BITBUCKET_URL" in hint
    assert "unset" not in hint.lower()
    assert "threatlint bitbucket login --workspace" in hint


def test_given_a_withheld_env_token_when_the_token_command_runs_then_the_error_names_the_variable(
    monkeypatch, capsys
):
    from threatlint.cli import build_parser

    monkeypatch.setenv(bl.ENV_TOKEN, "env-token-1234")
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    args = build_parser().parse_args(
        ["bitbucket", "token", "--base-url", "https://bb.corp.example"]
    )
    assert bl.cmd_bitbucket(args) == 1
    err = capsys.readouterr().err
    assert "No token saved for https://bb.corp.example. " in err
    assert SERVER_HINT in err
    assert "set THREATLINT_BITBUCKET_URL to https://bb.corp.example" not in err
    assert "env-token-1234" not in err


def test_avit_repository_targets_for_bitbucket(monkeypatch):
    cloud = sn.repository_target(
        {
            "scm_tool": "Bitbucket Cloud",
            "organization": "acme",
            "repository": "store",
            "branch": "refs/heads/main",
        }
    )
    assert cloud == {
        "scm": "bitbucket",
        "clone_url": "https://bitbucket.org/acme/store.git",
        "web_url": "https://bitbucket.org/acme/store",
        "branch": "main",
        "name": "store",
        "organization": "acme",
        "project": "",
    }
    monkeypatch.setenv(bl.ENV_URL, "https://bb.corp.example/bb")
    server = sn.repository_target(
        {
            "scm_tool": "Bitbucket Data Center",
            "project": "PAY",
            "repository": "billing",
            "branch": "develop",
        }
    )
    assert (
        server["clone_url"] == "https://bb.corp.example/bb/scm/pay/billing.git"
        and server["organization"] == "https://bb.corp.example/bb"
    )
    explicit = sn.repository_target(
        {
            "scm_tool": "stash",
            "organization": "https://other.corp.example",
            "project": "OPS",
            "repository": "tools",
        }
    )
    assert explicit["clone_url"] == "https://other.corp.example/scm/ops/tools.git"
    with pytest.raises(sn.ServiceNowError, match="workspace"):
        sn.repository_target(
            {
                "scm_tool": "bitbucket",
                "organization": "https://bitbucket.org/acme",
                "repository": "store",
            }
        )


def test_status_json_never_prints_tokens(capsys):
    bl.save("bitbucket", "cloud-token-1234", workspace="acme")
    from threatlint.cli import build_parser

    assert bl.cmd_bitbucket(build_parser().parse_args(["bitbucket", "status", "--json"])) == 0
    out = capsys.readouterr().out
    assert "cloud-token-1234" not in out and json.loads(out)["targets"][0]["workspace"] == "acme"
