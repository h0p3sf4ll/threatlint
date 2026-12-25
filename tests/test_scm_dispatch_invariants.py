"""Feature: per-provider SCM dispatch routes every target, credential, header and hint to its own provider.

Characterization pins for the ServiceNow SCM Tool aliases, the checkout credential and its scoped Git header,
the auth-failure and setup texts, the fix-PR re-derivation, and the dast generic-Git path. Where today's
behaviour is a defect it is marked "Defect, pinned as it is today", so the change that fixes it is deliberate.
Everything is synthetic: a private home, no keyring, no network, no real Git remote.
"""

import base64
import json
import os
import subprocess
import sys
import types
import urllib.parse
from importlib import resources
from pathlib import Path

import pytest

from helpers.scm_handoff import handed

from threatlint import ado_login, avit_headless, bitbucket_login as bl, dast, github_app
from threatlint import github_repository as gh, gitlab_login as gl, org_config
from threatlint import servicenow as sn
from threatlint.avit_report import ResolveError
from threatlint.servicenow_checkout import checkout_failure

GHES_API = "https://git.example.test/api/v3"
DC_BASE = "https://bb.corp.example/bb"
GITLAB_BASE = "https://gitlab.corp.example"
HEADER = "Basic synthetic-header"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    """A private profile home, no keyring, no gh login and no ambient SCM credentials."""
    home = tmp_path / "profile"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "threatlint-home"))
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    monkeypatch.setenv("THREATLINT_PROFILE_WORKER", "1")
    names = (
        *ado_login.ENV_NAMES,
        *org_config.ENV.values(),
        *gh._TOKEN_ENV,
        gl.ENV_TOKEN,
        gl.ENV_URL,
        bl.ENV_TOKEN,
        bl.ENV_EMAIL,
        bl.ENV_URL,
        "THREATLINT_GITHUB_API_URL",
        "THREATLINT_GITHUB_APP_ID",
    )
    for name in names:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(gh, "_gh_cli_token", lambda _hostname: "")
    github_app.clear_cache()
    return home


# ── repository_target: every ServiceNow SCM Tool alias ──────────────────────

ADO_TOOLS = ("ado", "azure devops", "azuredevops", "azure repos", "vsts", "tfs")
GITHUB_TOOLS = (
    "github",
    "gh",
    "github enterprise",
    "github enterprise cloud",
    "ghec",
    "github enterprise server",
    "ghes",
)
BITBUCKET_TOOLS = ("bitbucket", "bitbucket cloud", "bitbucket.org", "bb")
DC_TOOLS = (
    "bitbucket server",
    "bitbucket data center",
    "bitbucket dc",
    "bitbucket datacenter",
    "stash",
)
GITLAB_COM_TOOLS = ("gitlab.com", "gitlab saas", "gitlab cloud")
GITLAB_SELF_MANAGED_TOOLS = (
    "gitlab self-managed",
    "gitlab self managed",
    "gitlab selfmanaged",
    "gitlab dedicated",
    "gitlab server",
    "gitlab enterprise",
    "gitlab ee",
    "gitlab on-premises",
    "gitlab on-prem",
    "gitlab onprem",
)
GITLAB_ANY_TOOLS = ("gitlab", "gl")

ADO_TARGET = {
    "scm": "azure-devops",
    "clone_url": "https://dev.azure.com/contoso/Platform/_git/api",
    "web_url": "https://dev.azure.com/contoso/Platform/_git/api",
    "branch": "main",
    "name": "api",
    "organization": "contoso",
    "project": "Platform",
}
GITHUB_TARGET = {
    "scm": "github",
    "clone_url": "https://github.com/acme/app.git",
    "web_url": "https://github.com/acme/app",
    "branch": "main",
    "name": "app",
    "organization": "acme",
    "project": "",
}
BITBUCKET_TARGET = {
    "scm": "bitbucket",
    "clone_url": "https://bitbucket.org/acme/store.git",
    "web_url": "https://bitbucket.org/acme/store",
    "branch": "main",
    "name": "store",
    "organization": "acme",
    "project": "",
}
DC_TARGET = {
    "scm": "bitbucket-server",
    "clone_url": f"{DC_BASE}/scm/pay/billing.git",
    "web_url": f"{DC_BASE}/projects/PAY/repos/billing",
    "branch": "main",
    "name": "billing",
    "organization": DC_BASE,
    "project": "PAY",
}


def gitlab_target(base):
    return {
        "scm": "gitlab",
        "clone_url": f"{base}/acme/platform/api.git",
        "web_url": f"{base}/acme/platform/api",
        "branch": "main",
        "name": "api",
        "organization": base,
        "project": "acme/platform",
    }


GOLDEN = [
    *[
        (tool, {"organization": "contoso", "project": "Platform", "repository": "api"}, ADO_TARGET)
        for tool in ADO_TOOLS
    ],
    *[
        (tool, {"organization": "acme", "repository": "app"}, GITHUB_TARGET)
        for tool in GITHUB_TOOLS
    ],
    *[
        (tool, {"organization": "acme", "repository": "store"}, BITBUCKET_TARGET)
        for tool in BITBUCKET_TOOLS
    ],
    *[(tool, {"project": "PAY", "repository": "billing"}, DC_TARGET) for tool in DC_TOOLS],
    *[
        (
            tool,
            {"organization": "acme/platform", "repository": "api"},
            gitlab_target(gl.DEFAULT_BASE),
        )
        for tool in GITLAB_COM_TOOLS
    ],
    *[
        (tool, {"organization": "acme/platform", "repository": "api"}, gitlab_target(GITLAB_BASE))
        for tool in GITLAB_SELF_MANAGED_TOOLS + GITLAB_ANY_TOOLS
    ],
]


def test_given_the_golden_table_when_counted_then_it_holds_all_thirty_seven_aliases_once():
    tools = [tool for tool, _context, _expected in GOLDEN]
    assert len(tools) == 37 and len(set(tools)) == 37


@pytest.mark.parametrize("tool,fields,expected", GOLDEN, ids=[row[0] for row in GOLDEN])
def test_given_a_servicenow_scm_tool_alias_when_targeting_then_the_golden_target_is_built(
    tool, fields, expected, monkeypatch
):
    monkeypatch.setenv(bl.ENV_URL, DC_BASE)
    monkeypatch.setenv(gl.ENV_URL, GITLAB_BASE)
    context = {"scm_tool": tool.upper(), "branch": "refs/heads/main", **fields}
    assert sn.repository_target(context) == expected


@pytest.mark.parametrize("tool,shown", [("Perforce", "Perforce"), ("", "not set")])
def test_given_an_unknown_or_missing_scm_tool_when_targeting_then_the_fixed_refusal_names_the_supported_providers(
    tool, shown
):
    with pytest.raises(sn.ServiceNowError) as raised:
        sn.repository_target({"scm_tool": tool, "organization": "acme", "repository": "app"})
    assert str(raised.value) == (
        f"Unsupported or missing SCM Tool on the AVIT: {shown} "
        "(Azure DevOps, GitHub, Bitbucket Cloud, Bitbucket Data Center and GitLab are supported)"
    )


def test_given_an_unknown_tool_and_a_bad_branch_when_targeting_then_the_branch_is_refused_first():
    with pytest.raises(sn.ServiceNowError, match="not a valid branch name: bad..branch"):
        sn.repository_target({"scm_tool": "perforce", "branch": "bad..branch"})


# ── checkout_failure: the auth-failure text per scm ─────────────────────────

GITHUB_APP_TEXT = (
    "Repository authentication or read access was rejected. "
    "Check the GitHub App installation and Contents: Read permission."
)
AUTH_TEXTS = {
    "azure-devops": "Repository authentication or read access was rejected. Check the Azure DevOps connection (PAT or Microsoft Entra sign-in) and Code: Read permission.",
    "bitbucket": "Repository authentication or read access was rejected. Check the saved Bitbucket token (`threatlint bitbucket status`) and its read:repository:bitbucket scope.",
    "bitbucket-server": "Repository authentication or read access was rejected. Check the saved Bitbucket Data Center HTTP access token and its Repository read permission.",
    "gitlab": "Repository authentication or read access was rejected. Check the saved GitLab token (`threatlint gitlab status`) and its read_repository scope.",
    "github": GITHUB_APP_TEXT,
    # dast's generic https Git, which is how a GitHub Enterprise Server clone arrives: the GitHub text is right.
    "git": GITHUB_APP_TEXT,
    # No producer emits another scm; the GitHub text is the default for every other value.
    "perforce": GITHUB_APP_TEXT,
}


@pytest.mark.parametrize("scm", sorted(AUTH_TEXTS))
def test_given_an_auth_rejection_when_classified_then_the_scm_names_its_own_credential(scm):
    stderr = "remote: denied\nfatal: Authentication failed for 'https://example.test/x.git/'"
    assert checkout_failure(stderr, {"scm": scm}) == AUTH_TEXTS[scm]


# ── _git_auth_env: the header is scoped to the provider's own host ──────────

AUTH_HOSTS = {
    ("azure-devops", "contoso"): "https://dev.azure.com/",
    ("bitbucket", "acme"): "https://bitbucket.org/",
    ("bitbucket-server", DC_BASE): DC_BASE + "/",
    ("bitbucket-server", DC_BASE + "/"): DC_BASE + "/",
    ("gitlab", GITLAB_BASE): GITLAB_BASE + "/",
    ("github", "acme"): "https://git.example.test/",
    ("git", "acme"): "https://git.example.test/",
}


@pytest.mark.parametrize("scm,organization", sorted(AUTH_HOSTS))
def test_given_a_credential_when_the_git_env_is_built_then_the_header_is_scoped_to_the_scm_host(
    scm, organization, monkeypatch
):
    monkeypatch.setenv("THREATLINT_GITHUB_API_URL", GHES_API)
    calls = []
    monkeypatch.setattr(
        sn, "git_credential", lambda *a, **_: calls.append(a) or (HEADER, "synthetic")
    )
    assert sn._git_auth_env(scm, organization) == {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.{AUTH_HOSTS[scm, organization]}.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: {HEADER}",
        "GIT_TERMINAL_PROMPT": "0",
    }
    assert calls == [(scm, organization)]


HANDED = "synthetic-handed-token-0123456789"

# (scm, organization): (the handed row, the header git receives, its host). The CLI's own settings point
# elsewhere (GHES_API, saved logins); while the Workbench hands connections over only they are read.
HANDED_GIT = {
    ("azure-devops", "contoso"): (
        {"provider": "azure-devops", "organization": "Contoso", "tokenType": "bearer"},
        f"Bearer {HANDED}",
        "https://dev.azure.com/",
    ),
    ("github", "acme"): (
        {
            "provider": "github-enterprise-cloud",
            "apiBase": "https://api.acme.ghe.com",
            "organization": "acme",
        },
        "Basic " + base64.b64encode(f"x-access-token:{HANDED}".encode()).decode(),
        "https://acme.ghe.com/",
    ),
    ("gitlab", GITLAB_BASE): (
        {"provider": "gitlab", "apiBase": GITLAB_BASE},
        "Basic " + base64.b64encode(f"oauth2:{HANDED}".encode()).decode(),
        GITLAB_BASE + "/",
    ),
    ("bitbucket-server", DC_BASE): (
        {"provider": "bitbucket-server", "apiBase": DC_BASE},
        f"Bearer {HANDED}",
        DC_BASE + "/",
    ),
}


@pytest.mark.parametrize("scm,organization", sorted(HANDED_GIT))
def test_given_a_workbench_hand_off_when_the_git_env_is_built_then_its_connection_sets_header_and_host(
    scm, organization, monkeypatch
):
    monkeypatch.setenv("THREATLINT_GITHUB_API_URL", GHES_API)
    row, header, host = HANDED_GIT[scm, organization]
    handed(monkeypatch, {"id": "w1", "token": HANDED, **row})
    assert sn._git_auth_env(scm, organization) == {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.{host}.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: {header}",
        "GIT_TERMINAL_PROMPT": "0",
    }


@pytest.mark.parametrize(
    "scm", ["azure-devops", "bitbucket", "bitbucket-server", "gitlab", "github", "git"]
)
def test_given_no_credential_when_the_git_env_is_built_then_it_is_empty_without_a_prompt_setting(
    scm, monkeypatch
):
    monkeypatch.setattr(sn, "git_credential", lambda *a, **_: ("", ""))
    assert sn._git_auth_env(scm, "acme") == {}


def test_given_token_and_host_both_failing_when_the_git_env_is_built_then_the_credential_error_wins(
    monkeypatch,
):
    def token(*_):
        raise gh.GitHubAppError("token-first")

    def endpoints(*_):
        raise gh.GitHubAppError("host-second")

    monkeypatch.setattr(gh, "token", token)
    monkeypatch.setattr(gh, "endpoints", endpoints)
    with pytest.raises(sn.ServiceNowError, match="^token-first$"):
        sn._git_auth_env("github", "acme")


def test_given_a_broken_github_host_when_the_git_env_is_built_then_the_error_is_wrapped_from_none(
    monkeypatch,
):
    def endpoints(*_):
        raise gh.GitHubAppError("host-broken")

    monkeypatch.setattr(sn, "git_credential", lambda *a, **_: (HEADER, "synthetic"))
    monkeypatch.setattr(gh, "endpoints", endpoints)
    with pytest.raises(sn.ServiceNowError, match="^host-broken$") as raised:
        sn._git_auth_env("github", "acme")
    assert raised.value.__cause__ is None and raised.value.__suppress_context__


# ── git_credential: exception surface ───────────────────────────────────────


def test_given_an_ado_or_github_error_when_resolving_then_it_becomes_a_servicenow_error_from_it(
    monkeypatch,
):
    def ado_load(*_a):
        raise ado_login.AdoLoginError("ado-broken")

    monkeypatch.setattr(ado_login, "load", ado_load)
    with pytest.raises(sn.ServiceNowError, match="^ado-broken$") as raised:
        sn.git_credential("azure-devops", "contoso")
    assert isinstance(raised.value.__cause__, ado_login.AdoLoginError)

    def token(*_):
        raise gh.GitHubAppError("github-broken")

    monkeypatch.setattr(gh, "token", token)
    with pytest.raises(sn.ServiceNowError, match="^github-broken$") as raised:
        sn.git_credential("github", "acme")
    assert isinstance(raised.value.__cause__, gh.GitHubAppError)


def test_given_a_gitlab_or_bitbucket_error_when_resolving_then_it_escapes_unwrapped(monkeypatch):
    def gitlab_load(*_a):
        raise gl.GitLabLoginError("gitlab-broken")

    def bitbucket_load(*_a, **_k):
        raise bl.BitbucketLoginError("bitbucket-broken")

    monkeypatch.setattr(gl, "load", gitlab_load)
    monkeypatch.setattr(bl, "load", bitbucket_load)
    with pytest.raises(gl.GitLabLoginError, match="gitlab-broken"):
        sn.git_credential("gitlab", GITLAB_BASE)
    for scm, organization in (("bitbucket", "acme"), ("bitbucket-server", DC_BASE)):
        with pytest.raises(bl.BitbucketLoginError, match="bitbucket-broken"):
            sn.git_credential(scm, organization)


# ── Unknown scm and dast's generic Git ──────────────────────────────────────


def github_basic(token):
    return "Basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode()


@pytest.mark.parametrize("scm", ["perforce", "Github", "github ", "gitlab.com", "local", ""])
def test_given_an_unknown_or_misspelled_scm_and_saved_credentials_when_resolving_then_none_is_read(
    scm, monkeypatch
):
    monkeypatch.setenv("GH_TOKEN", "github-synthetic-token")
    monkeypatch.setenv(bl.ENV_TOKEN, "bitbucket-synthetic-token")
    monkeypatch.setenv(gl.ENV_TOKEN, "gitlab-synthetic-token")
    monkeypatch.setenv("THREATLINT_ADO_PAT", "ado-synthetic-pat")
    monkeypatch.setattr(
        gh, "token", lambda *_: pytest.fail("the GitHub credential must not be read")
    )
    tools = []
    assert sn.git_credential(scm, "acme") == ("", "")
    assert sn._git_auth_env(scm, "acme") == {}
    monkeypatch.setattr(sn, "_run_tool", lambda *a, **k: tools.append(a) or "az-token")
    assert sn.git_credential(scm, "acme") == ("", "") and tools == []


def test_given_an_unknown_scm_and_no_github_token_when_the_git_env_is_built_then_it_is_empty():
    assert sn.git_credential("perforce", "acme") == ("", "")
    assert sn._git_auth_env("perforce", "acme") == {}


def recording_git(monkeypatch, returncode=0):
    seen = []
    monkeypatch.setattr(sn.shutil, "which", lambda name: f"/synthetic/{name}")
    monkeypatch.setattr(
        sn.subprocess,
        "run",
        lambda command, **kw: (
            seen.append((command, kw["env"]))
            or types.SimpleNamespace(returncode=returncode, stderr="")
        ),
    )
    return seen


def test_given_a_dast_repository_on_the_configured_ghes_host_when_cloning_then_the_github_header_is_scoped_to_it(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_GITHUB_API_URL", GHES_API)
    monkeypatch.setenv("GH_ENTERPRISE_TOKEN", "enterprise-synthetic-token")
    target = dast.repository_target("https://git.example.test/acme/app.git", "main")
    assert target["scm"] == "git" and target["organization"] == "acme"
    seen = recording_git(monkeypatch)
    dast.clone(target, str(tmp_path / "checkout"))
    [(command, env)] = seen
    assert command[-2] == "https://git.example.test/acme/app.git"
    assert env["GIT_CONFIG_KEY_0"] == "http.https://git.example.test/.extraHeader"
    assert env["GIT_CONFIG_VALUE_0"] == "Authorization: " + github_basic(
        "enterprise-synthetic-token"
    )
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert "enterprise-synthetic-token" not in " ".join(command)


def test_given_a_dast_repository_on_another_host_when_cloning_then_the_github_header_never_names_that_host(
    monkeypatch, tmp_path
):
    # Defect, pinned as it is today: the GitHub token is read for an unrelated host. It is not leaked,
    # because the header is scoped to the GitHub host and Git sends it only there.
    monkeypatch.setenv("GH_TOKEN", "github-synthetic-token")
    target = dast.repository_target("https://git.other.example/acme/app.git", "main")
    seen = recording_git(monkeypatch)
    dast.clone(target, str(tmp_path / "checkout"))
    [(_command, env)] = seen
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraHeader"
    assert "git.other.example" not in env["GIT_CONFIG_KEY_0"]


def test_given_an_incomplete_github_app_when_dast_clones_another_host_then_the_clone_fails(
    monkeypatch, tmp_path
):
    # Defect, pinned as it is today: a broken GitHub App configuration fails an unrelated generic-Git clone.
    monkeypatch.setenv("THREATLINT_GITHUB_APP_ID", "123")
    target = dast.repository_target("https://git.other.example/acme/app.git", "main")
    monkeypatch.setattr(sn.shutil, "which", lambda name: f"/synthetic/{name}")
    monkeypatch.setattr(sn.subprocess, "run", lambda *a, **k: pytest.fail("no clone may run"))
    with pytest.raises(sn.ServiceNowError, match="GitHub App is incomplete"):
        dast.clone(target, str(tmp_path / "checkout"))


# ── Bitbucket environment token ─────────────────────────────────────────────


def test_given_the_bitbucket_env_token_for_a_data_center_server_when_a_cloud_workspace_is_cloned_then_it_is_withheld(
    monkeypatch,
):
    monkeypatch.setenv(bl.ENV_TOKEN, "bitbucket-dc-synthetic-token")
    monkeypatch.setenv(bl.ENV_URL, DC_BASE)
    assert sn.git_credential("bitbucket", "acme") == ("", "")
    assert sn._git_auth_env("bitbucket", "acme") == {}
    header, source = sn.git_credential("bitbucket-server", DC_BASE)
    assert (header, source) == ("Bearer bitbucket-dc-synthetic-token", bl.ENV_TOKEN)
    assert sn._git_auth_env("bitbucket-server", DC_BASE)["GIT_CONFIG_KEY_0"] == (
        f"http.{DC_BASE}/.extraHeader"
    )


def test_given_the_bitbucket_env_token_when_a_ticket_names_another_data_center_server_then_it_is_withheld(
    monkeypatch,
):
    monkeypatch.setenv(bl.ENV_TOKEN, "bitbucket-dc-synthetic-token")
    monkeypatch.setenv(bl.ENV_URL, DC_BASE)
    target = sn.repository_target(
        {
            "scm_tool": "Bitbucket Data Center",
            "organization": "https://bb.elsewhere.example",
            "project": "OPS",
            "repository": "tools",
        }
    )
    assert sn._git_auth_env(target["scm"], target["organization"]) == {}


def test_given_the_bitbucket_env_token_without_a_url_when_a_ticket_names_a_data_center_server_then_it_is_withheld(
    monkeypatch,
):
    monkeypatch.setenv(bl.ENV_TOKEN, "bitbucket-cloud-synthetic-token")
    assert sn._git_auth_env("bitbucket-server", "https://bb.elsewhere.example") == {}
    assert sn._git_auth_env("bitbucket", "acme")["GIT_CONFIG_KEY_0"] == (
        "http.https://bitbucket.org/.extraHeader"
    )


CLOUD_WITHHELD = (
    "THREATLINT_BITBUCKET_TOKEN is withheld from Bitbucket Cloud because THREATLINT_BITBUCKET_URL is set; "
    "save a Cloud token with `threatlint bitbucket login --workspace <id>`."
)
SERVER_WITHHELD = (
    "THREATLINT_BITBUCKET_TOKEN is withheld: it is sent only to the Data Center server THREATLINT_BITBUCKET_URL "
    "names (or to Bitbucket Cloud when THREATLINT_BITBUCKET_URL is not set), never to a server an AVIT names. "
    "If this server is yours, save its own token with `threatlint bitbucket login --base-url <its URL>`; "
    "set THREATLINT_BITBUCKET_URL only to a server you control."
)
# THREATLINT_BITBUCKET_URL is set but is not a valid https base: the token goes to no server.
INVALID_URL_WITHHELD = (
    "THREATLINT_BITBUCKET_TOKEN is withheld: THREATLINT_BITBUCKET_URL is not a valid https:// base URL, so the "
    "token is sent to no server. If this server is yours, save its own token with "
    "`threatlint bitbucket login --base-url <its URL>`; set THREATLINT_BITBUCKET_URL to the https:// base URL "
    "of a server you control."
)
# The set-up command for a self-hosted server a ticket names, which the operator has not configured: AVIT text is
# untrusted, so the command carries a placeholder and the note, never the ticket's URL.
SERVER_NOTE = "The AVIT named this server: check that it is yours before you save a token for it"
DC_PLACEHOLDER = "threatlint bitbucket login --base-url <your Data Center server URL>"
GITLAB_PLACEHOLDER = "threatlint gitlab login --base-url <your GitLab instance URL>"
WITHHELD = [
    (
        BITBUCKET_TARGET,
        {bl.ENV_URL: DC_BASE},
        CLOUD_WITHHELD,
        "threatlint bitbucket login --workspace acme",
        "",
    ),
    (DC_TARGET, {}, SERVER_WITHHELD, DC_PLACEHOLDER, f". {SERVER_NOTE}"),
    (
        DC_TARGET,
        {bl.ENV_URL: "https://bb.other.example"},
        SERVER_WITHHELD,
        DC_PLACEHOLDER,
        f". {SERVER_NOTE}",
    ),
    (
        DC_TARGET,
        {bl.ENV_URL: "http://bb.corp.example/bb"},
        INVALID_URL_WITHHELD,
        DC_PLACEHOLDER,
        f". {SERVER_NOTE}",
    ),
    (
        DC_TARGET,
        {bl.ENV_URL: "https://[bb.corp"},
        INVALID_URL_WITHHELD,
        DC_PLACEHOLDER,
        f". {SERVER_NOTE}",
    ),
]


@pytest.mark.parametrize(
    "target,env,hint,setup,note",
    WITHHELD,
    ids=["cloud", "data-center", "another-server", "http-url", "malformed-url"],
)
def test_given_a_withheld_bitbucket_env_token_when_a_user_message_is_shown_then_it_names_the_variable(
    target, env, hint, setup, note, monkeypatch, tmp_path
):
    from threatlint import avit_bitbucket_pr

    monkeypatch.setenv(bl.ENV_TOKEN, "bitbucket-synthetic-token")
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sn, "repository_target", lambda _context: dict(target))
    with pytest.raises(ResolveError) as raised:
        avit_headless._checkout({"context": {}}, types.SimpleNamespace(), tmp_path / "repo")
    checkout_message = str(raised.value)
    assert checkout_message == (
        f"No noninteractive read credential for {target['web_url']}; run `{setup}` first{note}. {hint}"
    )
    stderr = "fatal: Authentication failed for 'https://example.test/x.git/'"
    failure_message = checkout_failure(stderr, target)
    assert failure_message == f"{AUTH_TEXTS[target['scm']]} {hint}"
    with pytest.raises(ResolveError) as raised:
        avit_bitbucket_pr.publish(AVIT, {}, tmp_path, dict(target), "", "", [], "", AVIT)
    publish_message = str(raised.value)
    assert publish_message == (
        f"No Bitbucket token is saved for this repository; run `{setup}` with write access{note}. {hint}"
    )
    # The withheld hint each message ends with, as the code produced it. The AVIT names the server, and AVIT text
    # is untrusted: that hint never repeats the target's host or says to unset the URL.
    host = urllib.parse.urlsplit(target["web_url"]).hostname
    produced_hints = (
        checkout_message.split(f" first{note}. ", 1)[1],
        failure_message.removeprefix(f"{AUTH_TEXTS[target['scm']]} "),
        publish_message.split(f" with write access{note}. ", 1)[1],
    )
    for produced in produced_hints:
        assert host not in produced and "unset" not in produced.lower()
    # None of the three messages carries the token or a ready-to-run command for the ticket's server (its web_url
    # names the host, which is right: it is the repository the AVIT gave).
    for message in (checkout_message, failure_message, publish_message):
        assert "bitbucket-synthetic-token" not in message
        assert f"--base-url {target['organization']}" not in message


def test_given_an_env_token_for_the_operators_server_when_a_ticket_names_another_data_center_then_no_message_offers_its_login(
    monkeypatch, tmp_path
):
    from threatlint import avit_bitbucket_pr

    monkeypatch.setenv(bl.ENV_TOKEN, "bitbucket-synthetic-token")
    monkeypatch.setenv(bl.ENV_URL, "https://bb.corp.example")
    context = {
        "scm_tool": "Bitbucket Data Center",
        "organization": "https://bb.attacker.example",
        "project": "OPS",
        "repository": "tools",
    }
    target = sn.repository_target(context)
    assert target["organization"] == "https://bb.attacker.example"
    with pytest.raises(ResolveError) as raised:
        avit_headless._checkout({"context": context}, types.SimpleNamespace(), tmp_path / "repo")
    checkout_message = str(raised.value)
    with pytest.raises(ResolveError) as raised:
        avit_bitbucket_pr.publish(AVIT, {}, tmp_path, target, "", "", [], "", AVIT)
    publish_message = str(raised.value)
    for message in (checkout_message, publish_message):
        assert "--base-url https://bb.attacker.example" not in message
        assert f"`{DC_PLACEHOLDER}`" in message and SERVER_NOTE in message
        assert "bitbucket-synthetic-token" not in message


def test_given_a_gitlab_ticket_naming_an_unconfigured_instance_when_no_token_applies_then_no_message_offers_its_login(
    monkeypatch, tmp_path
):
    from threatlint import avit_gitlab_mr

    monkeypatch.setenv(gl.ENV_TOKEN, "gitlab-synthetic-token")
    monkeypatch.setenv(gl.ENV_URL, GITLAB_BASE)
    context = {
        "scm_tool": "GitLab Self-Managed",
        "organization": "https://gitlab.attacker.example",
        "project": "acme/platform",
        "repository": "api",
    }
    target = sn.repository_target(context)
    assert target["organization"] == "https://gitlab.attacker.example"
    with pytest.raises(ResolveError) as raised:
        avit_headless._checkout({"context": context}, types.SimpleNamespace(), tmp_path / "repo")
    checkout_message = str(raised.value)
    assert checkout_message == (
        f"No noninteractive read credential for {target['web_url']}; run `{GITLAB_PLACEHOLDER}` first. "
        f"{SERVER_NOTE}"
    )
    with pytest.raises(ResolveError) as raised:
        avit_gitlab_mr.publish(AVIT, {}, tmp_path, target, "", "", [], "", AVIT)
    publish_message = str(raised.value)
    assert publish_message == (
        f"No GitLab token is saved for https://gitlab.attacker.example; run `{GITLAB_PLACEHOLDER}` with a token "
        f"that has the api and write_repository scopes. {SERVER_NOTE}"
    )
    for message in (checkout_message, publish_message):
        assert "--base-url https://gitlab.attacker.example" not in message
        assert "gitlab-synthetic-token" not in message


# ── avit_headless setup hint ────────────────────────────────────────────────

# With nothing configured, a self-hosted server comes only from the ticket: a placeholder and the note.
SETUP_HINTS = [
    (ADO_TARGET, "threatlint ado login", ""),
    (GITHUB_TARGET, "threatlint github login", ""),
    (BITBUCKET_TARGET, "threatlint bitbucket login --workspace acme", ""),
    (DC_TARGET, DC_PLACEHOLDER, f". {SERVER_NOTE}"),
    (gitlab_target(GITLAB_BASE), GITLAB_PLACEHOLDER, f". {SERVER_NOTE}"),
    (gitlab_target(gl.DEFAULT_BASE), "threatlint gitlab login", ""),
    # repository_target builds only targets an adapter owns; any other scm gets the GitHub hint text (text only).
    ({**GITHUB_TARGET, "scm": "git"}, "threatlint github login", ""),
    ({**GITHUB_TARGET, "scm": "perforce"}, "threatlint github login", ""),
]


@pytest.mark.parametrize(
    "target,hint,note", SETUP_HINTS, ids=[f"{row[0]['scm']}:{row[1]}" for row in SETUP_HINTS]
)
def test_given_no_noninteractive_credential_when_checking_out_then_the_hint_names_the_scm_login(
    target, hint, note, monkeypatch, tmp_path
):
    monkeypatch.setattr(sn, "repository_target", lambda _context: dict(target))
    monkeypatch.setattr(sn, "git_credential", lambda *a, **_: ("", ""))
    with pytest.raises(ResolveError) as raised:
        avit_headless._checkout({"context": {}}, types.SimpleNamespace(), tmp_path / "repo")
    assert str(raised.value) == (
        f"No noninteractive read credential for {target['web_url']}; run `{hint}` first{note}"
    )
    assert f"--base-url {target['organization']}" not in str(raised.value)


SAVED_TOKEN = "synthetic-saved-token-0123456789"


def configure_server(scm, way, monkeypatch):
    """The operator configures the fixture server: its URL variable ('env') or its one saved login ('saved')."""
    if scm == "bitbucket-server":
        if way == "env":
            monkeypatch.setenv(bl.ENV_URL, DC_BASE)
        else:
            bl.save("bitbucket-server", SAVED_TOKEN, base_url=DC_BASE)
    elif way == "env":
        monkeypatch.setenv(gl.ENV_URL, GITLAB_BASE)
    else:
        gl.save(SAVED_TOKEN, base_url=GITLAB_BASE)


CONFIGURED_SETUP = [
    (DC_TARGET, f"threatlint bitbucket login --base-url {DC_BASE}"),
    (gitlab_target(GITLAB_BASE), f"threatlint gitlab login --base-url {GITLAB_BASE}"),
]


@pytest.mark.parametrize("way", ["env", "saved"])
@pytest.mark.parametrize(
    "target,hint", CONFIGURED_SETUP, ids=[row[0]["scm"] for row in CONFIGURED_SETUP]
)
def test_given_the_server_the_operator_configured_when_checking_out_without_a_credential_then_the_hint_names_it(
    target, hint, way, monkeypatch, tmp_path
):
    configure_server(target["scm"], way, monkeypatch)
    monkeypatch.setattr(sn, "repository_target", lambda _context: dict(target))
    monkeypatch.setattr(sn, "git_credential", lambda *a, **_: ("", ""))
    with pytest.raises(ResolveError) as raised:
        avit_headless._checkout({"context": {}}, types.SimpleNamespace(), tmp_path / "repo")
    assert str(raised.value) == (
        f"No noninteractive read credential for {target['web_url']}; run `{hint}` first"
    )


DC_CONFIGURED = f"threatlint bitbucket login --base-url {DC_BASE}"
DC_LOGIN_HINTS = [
    ("nothing", DC_BASE, DC_PLACEHOLDER),
    ("nothing", "", DC_PLACEHOLDER),
    ("env", DC_BASE, DC_CONFIGURED),
    ("env", "HTTPS://BB.CORP.EXAMPLE/bb/", DC_CONFIGURED),
    ("env", "https://bb.other.example", DC_PLACEHOLDER),
    ("env", "http://bb.corp.example/bb", DC_PLACEHOLDER),
    ("env", "", DC_PLACEHOLDER),
    ("saved", "https://bb.corp.example/bb/", DC_CONFIGURED),
    ("saved", "https://user@bb.corp.example/bb", DC_PLACEHOLDER),
]


@pytest.mark.parametrize(
    "way,organization,hint",
    DC_LOGIN_HINTS,
    ids=[f"{row[0]}-{row[1] or 'empty'}" for row in DC_LOGIN_HINTS],
)
def test_given_the_operators_configuration_when_the_data_center_login_hint_is_built_then_only_that_server_is_named(
    way, organization, hint, monkeypatch
):
    from threatlint.scm import bitbucket as bitbucket_scm

    if way != "nothing":
        configure_server("bitbucket-server", way, monkeypatch)
    assert bitbucket_scm.server_login_hint(organization) == hint


GITLAB_CONFIGURED = f"threatlint gitlab login --base-url {GITLAB_BASE}"
GITLAB_LOGIN_HINTS = [
    # Any spelling of GitLab.com is the plain command: its host is fixed.
    ("nothing", "", "threatlint gitlab login"),
    ("nothing", "https://GitLab.com/", "threatlint gitlab login"),
    ("env", "HTTPS://GITLAB.COM", "threatlint gitlab login"),
    # The configured instance in another spelling is named; a base that fails to normalize never is.
    ("env", "https://GITLAB.corp.example/", GITLAB_CONFIGURED),
    ("saved", "https://gitlab.corp.example/", GITLAB_CONFIGURED),
    ("env", "http://gitlab.corp.example", GITLAB_PLACEHOLDER),
    ("env", "https://[gitlab.corp.example", GITLAB_PLACEHOLDER),
    ("env", "https://gitlab.com/acme", GITLAB_PLACEHOLDER),
    ("nothing", "https://[gitlab.corp.example", GITLAB_PLACEHOLDER),
]


@pytest.mark.parametrize(
    "way,organization,hint",
    GITLAB_LOGIN_HINTS,
    ids=[f"{row[0]}-{row[1] or 'empty'}" for row in GITLAB_LOGIN_HINTS],
)
def test_given_another_spelling_or_an_invalid_base_when_the_gitlab_login_hint_is_built_then_it_is_normalized_first(
    way, organization, hint, monkeypatch
):
    if way != "nothing":
        configure_server("gitlab", way, monkeypatch)
    assert gl.login_hint(organization) == hint


MALFORMED_DC_URL = "https://[x"


def test_given_a_malformed_bitbucket_url_when_a_data_center_target_has_no_credential_then_the_hint_is_the_placeholder_and_the_note(
    monkeypatch, tmp_path
):
    from threatlint import avit_bitbucket_pr

    # An invalid THREATLINT_BITBUCKET_URL configures no server: the set-up hint is the placeholder and the note.
    monkeypatch.setenv(bl.ENV_URL, MALFORMED_DC_URL)
    monkeypatch.setattr(sn, "repository_target", lambda _context: dict(DC_TARGET))
    monkeypatch.setattr(sn, "git_credential", lambda *a, **_: ("", ""))
    with pytest.raises(ResolveError) as raised:
        avit_headless._checkout({"context": {}}, types.SimpleNamespace(), tmp_path / "repo")
    assert str(raised.value) == (
        f"No noninteractive read credential for {DC_TARGET['web_url']}; run `{DC_PLACEHOLDER}` first. "
        f"{SERVER_NOTE}"
    )
    with pytest.raises(ResolveError) as raised:
        avit_bitbucket_pr.publish(AVIT, {}, tmp_path, dict(DC_TARGET), "", "", [], "", AVIT)
    assert str(raised.value) == (
        f"No Bitbucket token is saved for this repository; run `{DC_PLACEHOLDER}` with write access. "
        f"{SERVER_NOTE}"
    )


def test_given_a_malformed_bitbucket_url_when_a_ticket_names_only_project_and_repository_then_the_mapping_error_is_raised(
    monkeypatch,
):
    monkeypatch.setenv(bl.ENV_URL, MALFORMED_DC_URL)
    context = {"scm_tool": "Bitbucket Data Center", "project": "PAY", "repository": "billing"}
    with pytest.raises(sn.ServiceNowError) as raised:
        sn.repository_target(context)
    assert str(raised.value) == (
        "Use the https:// base URL of your Bitbucket Data Center server, without credentials, query or fragment"
    )


PUBLISH_SETUP = [
    (
        BITBUCKET_TARGET,
        "No Bitbucket token is saved for this repository; run "
        "`threatlint bitbucket login --workspace acme` with write access",
    ),
    (
        DC_TARGET,
        "No Bitbucket token is saved for this repository; run "
        f"`threatlint bitbucket login --base-url {DC_BASE}` with write access",
    ),
    (
        gitlab_target(GITLAB_BASE),
        f"No GitLab token is saved for {GITLAB_BASE}; run `threatlint gitlab login --base-url {GITLAB_BASE}` "
        "with a token that has the api and write_repository scopes",
    ),
    (
        gitlab_target(gl.DEFAULT_BASE),
        f"No GitLab token is saved for {gl.DEFAULT_BASE}; run `threatlint gitlab login` "
        "with a token that has the api and write_repository scopes",
    ),
]


@pytest.mark.parametrize(
    "target,message",
    PUBLISH_SETUP,
    ids=["cloud", "data-center", "gitlab-self-managed", "gitlab-com"],
)
def test_given_a_fixed_host_or_the_configured_server_when_a_fix_pr_has_no_token_then_the_message_is_unchanged(
    target, message, monkeypatch, tmp_path
):
    import importlib

    if target["scm"] != "bitbucket":
        configure_server(target["scm"], "env", monkeypatch)
    module = importlib.import_module(PUBLISHERS[target["scm"]])
    with pytest.raises(ResolveError) as raised:
        module.publish(AVIT, {}, tmp_path, dict(target), "", "", [], "", AVIT)
    assert str(raised.value) == message


NOT_BITBUCKET_AUTH = sorted(set(AUTH_TEXTS) - {"bitbucket", "bitbucket-server"})
NOT_BITBUCKET_SETUP = [row for row in SETUP_HINTS if not row[0]["scm"].startswith("bitbucket")]


@pytest.mark.parametrize("url", ["", "https://bb.other.example"], ids=["no-url", "url"])
@pytest.mark.parametrize("scm", NOT_BITBUCKET_AUTH)
def test_given_a_bitbucket_env_token_when_another_scm_is_rejected_then_no_withheld_hint_is_added(
    scm, url, monkeypatch
):
    monkeypatch.setenv(bl.ENV_TOKEN, "bitbucket-synthetic-token")
    if url:
        monkeypatch.setenv(bl.ENV_URL, url)
    stderr = "fatal: Authentication failed for 'https://example.test/x.git/'"
    assert checkout_failure(stderr, {"scm": scm, "organization": DC_BASE}) == AUTH_TEXTS[scm]


@pytest.mark.parametrize("url", ["", "https://bb.other.example"], ids=["no-url", "url"])
@pytest.mark.parametrize(
    "target,hint,note", NOT_BITBUCKET_SETUP, ids=[row[1] for row in NOT_BITBUCKET_SETUP]
)
def test_given_a_bitbucket_env_token_when_another_scm_has_no_credential_then_no_withheld_hint_is_added(
    target, hint, note, url, monkeypatch, tmp_path
):
    monkeypatch.setenv(bl.ENV_TOKEN, "bitbucket-synthetic-token")
    if url:
        monkeypatch.setenv(bl.ENV_URL, url)
    monkeypatch.setattr(sn, "repository_target", lambda _context: dict(target))
    monkeypatch.setattr(sn, "git_credential", lambda *a, **_: ("", ""))
    with pytest.raises(ResolveError) as raised:
        avit_headless._checkout({"context": {}}, types.SimpleNamespace(), tmp_path / "repo")
    assert str(raised.value) == (
        f"No noninteractive read credential for {target['web_url']}; run `{hint}` first{note}"
    )


# ── create_fix_pr: re-derived origin and publisher per scm ──────────────────

AVIT = "AVIT000000000000001"
SOURCE = "def parse(value):\n    return eval(value)\n"
PATCH = """diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -1,2 +1,4 @@
+import ast
+
 def parse(value):
-    return eval(value)
+    return ast.literal_eval(value)
"""
REPORT = (
    f"#### [FR-001] — Unsafe expression evaluation\n**Original finding**: {AVIT}; rule; scanner; app.py:2\n"
    "**Disposition**: TRUE POSITIVE\n**Confidence**: CONFIRMED\n"
    "**Evidence**: `app.py:1-2` passes the caller's value to `eval(value)` without validation.\n"
    "**Exploit path**: The caller controls value, which reaches eval at app.py:2 without a guard.\n"
    "**Fix rationale**: Literal parsing accepts existing literals without evaluating expressions.\n"
    "**Regression assertions**: Accept a list literal and reject a function call. Tests NOT RUN.\n"
    "**Verified Safe Behavior**: Synthetic proof for the false-positive test only.\n"
    f"**Proposed fix patch**:\n```diff\n{PATCH}```\n"
)


def git(repo, *args):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, env=env
    ).stdout.decode()


def checkout_for(tmp_path, origin):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.name", "Fixture")
    git(repo, "config", "user.email", "fixture@example.test")
    (repo / "app.py").write_bytes(SOURCE.encode("utf-8"))
    git(repo, "add", "app.py")
    git(repo, "commit", "-m", "fixture")
    git(repo, "remote", "add", "origin", origin)
    return repo


PUBLISHERS = {
    "github": "threatlint.avit_github_pr",
    "bitbucket": "threatlint.avit_bitbucket_pr",
    "bitbucket-server": "threatlint.avit_bitbucket_pr",
    "gitlab": "threatlint.avit_gitlab_mr",
}
FIX_TARGETS = [ADO_TARGET, GITHUB_TARGET, BITBUCKET_TARGET, DC_TARGET, gitlab_target(GITLAB_BASE)]


@pytest.mark.parametrize("target", FIX_TARGETS, ids=[row["scm"] for row in FIX_TARGETS])
def test_given_a_checkout_of_each_provider_when_a_fix_pr_is_requested_then_its_origin_is_re_derived_and_its_publisher_runs(
    target, monkeypatch, tmp_path
):
    import importlib

    from threatlint import avit_pr

    repo = checkout_for(tmp_path, target["clone_url"])
    calls = []
    for module in set(PUBLISHERS.values()):
        monkeypatch.setattr(
            importlib.import_module(module),
            "publish",
            lambda *args, _module=module: (
                calls.append((_module, args[3])) or {"status": "recorded"}
            ),
        )

    def ado_path(organization, profile=None):
        raise ado_login.AdoLoginError(f"ado publisher for {organization}")

    monkeypatch.setattr(ado_login, "service_account_pat", ado_path)
    monkeypatch.setattr(avit_pr, "_request", lambda *a, **k: pytest.fail("no ADO request"))
    fields = {key: target[key] for key in ("scm", "organization", "project", "name", "branch")}
    if target["scm"] == "azure-devops":
        with pytest.raises(ResolveError, match="^ado publisher for contoso$"):
            avit_pr.create_fix_pr(AVIT, REPORT, str(repo), fields)
        assert calls == []
        return
    assert avit_pr.create_fix_pr(AVIT, REPORT, str(repo), fields) == {"status": "recorded"}
    [(module, canonical)] = calls
    assert module == PUBLISHERS[target["scm"]] and canonical == target


def test_given_the_fix_pr_publishers_when_listed_then_they_are_frozen_and_keyed_by_the_catalog_fix_pr_providers():
    from threatlint import avit_pr

    assert list(avit_pr._PUBLISHERS) == [
        "azure-devops",
        "github",
        "bitbucket",
        "bitbucket-server",
        "gitlab",
    ]
    catalog = json.loads(
        (resources.files("threatlint") / "data" / "integrations.json").read_text(encoding="utf-8")
    )
    # Equal to the providers flagged fixPullRequests, which tests/test_integration_catalog.py makes each literal
    # fix-PR gate admit: every admitted provider has a publisher, and a checkout-only provider needs none.
    flagged = {item["id"] for item in catalog["sourceProviders"] if item["fixPullRequests"]}
    assert set(avit_pr._PUBLISHERS) == flagged, "avit_pr._PUBLISHERS"
    with pytest.raises(TypeError):
        avit_pr._PUBLISHERS["perforce"] = avit_pr._publish_github


def test_given_a_canonical_scm_without_a_publisher_when_publishing_then_it_is_refused(
    monkeypatch, tmp_path
):
    from threatlint import avit_pr

    repo = checkout_for(tmp_path, GITHUB_TARGET["clone_url"])
    monkeypatch.setattr(
        sn, "repository_target", lambda _context: {**GITHUB_TARGET, "scm": "perforce"}
    )
    fields = {
        key: GITHUB_TARGET[key] for key in ("scm", "organization", "project", "name", "branch")
    }
    with pytest.raises(
        ResolveError, match="^No fix-PR publisher exists for this repository's SCM$"
    ):
        avit_pr.create_fix_pr(AVIT, REPORT, str(repo), fields)


# ── Fix and checkout paths that reuse the scoped header ─────────────────────


@pytest.mark.parametrize("target", FIX_TARGETS, ids=[row["scm"] for row in FIX_TARGETS])
def test_given_a_recorded_commit_when_it_is_fetched_then_the_fetch_carries_the_scm_scoped_header(
    target, monkeypatch, tmp_path
):
    import shutil

    from threatlint.integrations import verbs

    (tmp_path / ".git").mkdir()
    marker = {"GIT_CONFIG_KEY_0": "marker"}
    asked = []
    monkeypatch.setattr(sn, "_git_auth_env", lambda *a, **_: asked.append(a) or marker)
    monkeypatch.setattr(shutil, "which", lambda name: f"/synthetic/{name}")
    runs = []
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kw: (
            runs.append((argv, kw["env"]))
            or types.SimpleNamespace(returncode=1 if "checkout" in argv and len(runs) == 1 else 0)
        ),
    )
    assert verbs._checkout_commit(target, str(tmp_path), "abcdef1") is True
    assert asked == [(target["scm"], target["organization"])]
    assert [argv[3] for argv, _env in runs] == ["checkout", "fetch", "checkout"]
    assert all(env["GIT_CONFIG_KEY_0"] == "marker" for _argv, env in runs)


# ── isst: the URL parser and repository_target agree on identity ────────────


@pytest.mark.parametrize(
    "url,context",
    [
        (
            "https://dev.azure.com/contoso/Platform/_git/api",
            {
                "scm_tool": "Azure Repos",
                "organization": "contoso",
                "project": "Platform",
                "repository": "api",
            },
        ),
        (
            "https://contoso.visualstudio.com/Platform/_git/api",
            {
                "scm_tool": "VSTS",
                "organization": "Contoso",
                "project": "platform",
                "repository": "API",
            },
        ),
        (
            "https://github.com/acme/app.git",
            {"scm_tool": "GHEC", "organization": "acme", "repository": "app"},
        ),
    ],
)
def test_given_an_isst_repository_url_when_targeted_then_its_identity_matches_the_avit_target(
    url, context
):
    from threatlint import isst

    def identity(item):
        return (
            item["scm"],
            item["organization"].casefold(),
            item["project"].casefold(),
            item["name"].casefold(),
            item["branch"],
        )

    from_url = sn.repository_target({**isst._repo_url(url), "branch": "main"})
    from_avit = sn.repository_target({**context, "branch": "main"})
    assert identity(from_url) == identity(from_avit)


# ── Import cost ─────────────────────────────────────────────────────────────


def test_given_a_fresh_interpreter_when_the_cli_and_the_fix_pr_module_load_then_no_login_or_publisher_module_loads():
    code = (
        "import re, sys\n"
        "pattern = re.compile(r'threatlint\\.(\\w+_login|github_repository|avit_\\w+_pr|avit_gitlab_mr)$')\n"
        "import threatlint.cli\n"
        "first = sorted(m for m in sys.modules if pattern.match(m))\n"
        "import threatlint.avit_pr\n"
        "second = sorted(m for m in sys.modules if pattern.match(m))\n"
        "print(first, second)\n"
    )
    src = str(Path(__file__).resolve().parents[1] / "src")
    result = subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONPATH": src},
        timeout=120,
    )
    assert result.stdout.strip() == "[] []"
