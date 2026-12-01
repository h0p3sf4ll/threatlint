"""Bitbucket Cloud (bitbucket.org) and Bitbucket Data Center (a self-hosted base URL): two adapters, two specs."""

from __future__ import annotations

import re
import urllib.parse

from threatlint.scm.spec import ScmSpec

CLOUD_ALIASES = ("bitbucket", "bitbucket cloud", "bitbucket.org", "bb")
SERVER_ALIASES = (
    "bitbucket server",
    "bitbucket data center",
    "bitbucket dc",
    "bitbucket datacenter",
    "stash",
)
CLOUD_HOST = "https://bitbucket.org/"
_WORKSPACE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?")
_SLUG = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_PROJECT = re.compile(r"~?[A-Za-z0-9_.-]{1,128}")


def build_cloud_target(
    tool: str, org: str, project: str, repo: str, branch: str, *, error_type
) -> dict[str, str]:
    workspace = org or project
    if not (_WORKSPACE.fullmatch(workspace) and _SLUG.fullmatch(repo)):
        raise error_type(
            "The AVIT needs a valid workspace (Organization Name) and Repository for Bitbucket Cloud"
        )
    web = f"{CLOUD_HOST}{workspace}/{repo}"
    return {
        "scm": "bitbucket",
        "clone_url": f"{web}.git",
        "web_url": web,
        "branch": branch,
        "name": repo,
        "organization": workspace,
        "project": "",
    }


def build_server_target(
    tool: str, org: str, project: str, repo: str, branch: str, *, error_type
) -> dict[str, str]:
    from threatlint import bitbucket_login  # noqa: PLC0415

    explicit = org.lower().startswith("https://")
    try:
        # The Organization Name may carry the server URL; otherwise the one configured server is used.
        base = bitbucket_login.normalize_base(org) if explicit else bitbucket_login.server_base()
    except bitbucket_login.BitbucketLoginError as exc:
        raise error_type(str(exc)) from None
    key = project or ("" if explicit else org)
    if not (_PROJECT.fullmatch(key) and _SLUG.fullmatch(repo)):
        raise error_type(
            "The AVIT needs a valid Project Name (project key) and Repository for Bitbucket Data Center"
        )
    return {
        "scm": "bitbucket-server",
        "clone_url": f"{base}/scm/{_quote(key.lower())}/{_quote(repo)}.git",
        "web_url": f"{base}/projects/{_quote(key)}/repos/{_quote(repo)}",
        "branch": branch,
        "name": repo,
        "organization": base,
        "project": key,
    }


def _quote(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def cloud_credential(organization: str = "", *, run_tool) -> tuple[str, str]:
    """The workspace's saved token, or THREATLINT_BITBUCKET_TOKEN when it belongs to Bitbucket Cloud."""
    from threatlint import bitbucket_login  # noqa: PLC0415

    token, email, source = bitbucket_login.load("bitbucket", workspace=organization)
    if not token:
        return "", ""
    return bitbucket_login.authorization("bitbucket", token, email, git=True), source


def server_credential(organization: str = "", *, run_tool) -> tuple[str, str]:
    """The server's saved token, or THREATLINT_BITBUCKET_TOKEN when THREATLINT_BITBUCKET_URL names this server."""
    from threatlint import bitbucket_login  # noqa: PLC0415

    token, email, source = bitbucket_login.load("bitbucket-server", base_url=organization)
    if not token:
        return "", ""
    return bitbucket_login.authorization("bitbucket-server", token, email, git=True), source


def cloud_git_host(organization: str = "") -> str:
    return CLOUD_HOST


def server_git_host(organization: str = "") -> str:
    """The target's normalized Data Center base URL."""
    return organization.rstrip("/") + "/"


def cloud_withheld_hint(organization: str = "") -> str:
    """Why THREATLINT_BITBUCKET_TOKEN is withheld from Bitbucket Cloud; '' when it is not."""
    from threatlint import bitbucket_login  # noqa: PLC0415

    return bitbucket_login.environment_hint("bitbucket", base_url=organization)


def server_withheld_hint(organization: str = "") -> str:
    """Why THREATLINT_BITBUCKET_TOKEN is withheld from this Data Center server; '' when it is not."""
    from threatlint import bitbucket_login  # noqa: PLC0415

    return bitbucket_login.environment_hint("bitbucket-server", base_url=organization)


def cloud_login_hint(organization: str = "") -> str:
    return f"threatlint bitbucket login --workspace {organization}"


SERVER_PLACEHOLDER = "<your Data Center server URL>"


def server_login_hint(organization: str = "") -> str:
    """The set-up command for a Data Center server. The organization usually comes from an AVIT, which is untrusted,
    and the token pasted into a command that named it would be sent there; so the command names the server only when
    it is the one the operator configured (bitbucket_login.server_base: THREATLINT_BITBUCKET_URL, or the one saved
    server), and SERVER_PLACEHOLDER otherwise, including when no server is configured."""
    from threatlint import bitbucket_login  # noqa: PLC0415

    placeholder = f"threatlint bitbucket login --base-url {SERVER_PLACEHOLDER}"
    try:
        configured = bitbucket_login.server_base()
    except bitbucket_login.BitbucketLoginError:
        return placeholder
    try:
        named = bitbucket_login.normalize_base(organization)
    except bitbucket_login.BitbucketLoginError:
        return placeholder
    return (
        f"threatlint bitbucket login --base-url {configured}"
        if named == configured
        else placeholder
    )


CLOUD = ScmSpec(
    id="bitbucket",
    aliases=CLOUD_ALIASES,
    canonical_tool="bitbucket",
    build_target=build_cloud_target,
    credential=cloud_credential,
    git_host=cloud_git_host,
    auth_failure_hint=(
        "Repository authentication or read access was rejected. Check the saved Bitbucket token "
        "(`threatlint bitbucket status`) and its read:repository:bitbucket scope."
    ),
    login_hint=cloud_login_hint,
    withheld_hint=cloud_withheld_hint,
)
SERVER = ScmSpec(
    id="bitbucket-server",
    aliases=SERVER_ALIASES,
    canonical_tool="bitbucket data center",
    build_target=build_server_target,
    credential=server_credential,
    git_host=server_git_host,
    auth_failure_hint=(
        "Repository authentication or read access was rejected. Check the saved Bitbucket Data "
        "Center HTTP access token and its Repository read permission."
    ),
    login_hint=server_login_hint,
    withheld_hint=server_withheld_hint,
    server_placeholder=SERVER_PLACEHOLDER,
)
