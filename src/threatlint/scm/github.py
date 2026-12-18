"""GitHub (github.com, GitHub Enterprise Cloud and Server): the host the Workbench connection or trusted
configuration names."""

from __future__ import annotations

import base64

from threatlint.scm.spec import ScmSpec
from threatlint.servicenow_checkout import _GH_NAME

ALIASES = (
    "github",
    "gh",
    "github enterprise",
    "github enterprise cloud",
    "ghec",
    "github enterprise server",
    "ghes",
)
AUTH_FAILURE_HINT = (
    "Repository authentication or read access was rejected. "
    "Check the GitHub App installation and Contents: Read permission."
)


def build_target(
    tool: str, org: str, project: str, repo: str, branch: str, *, error_type
) -> dict[str, str]:
    owner = org or project
    if not (_GH_NAME.fullmatch(owner) and _GH_NAME.fullmatch(repo)):
        raise error_type("The AVIT needs a valid Organization Name and Repository for GitHub")
    from threatlint.github_repository import GitHubAppError, endpoints  # noqa: PLC0415

    try:
        origin = endpoints(owner)["web_url"]
    except GitHubAppError as exc:
        raise error_type(str(exc)) from None
    return {
        "scm": "github",
        "clone_url": f"{origin}/{owner}/{repo}.git",
        "web_url": f"{origin}/{owner}/{repo}",
        "branch": branch,
        "name": repo,
        "organization": owner,
        "project": "",
    }


def credential(organization: str = "", *, run_tool) -> tuple[str, str]:
    """The Workbench connection for the owner, else the GitHub App, host-specific environment or gh token for
    the configured host."""
    from threatlint.github_repository import token as github_token  # noqa: PLC0415

    token, source = github_token(organization)
    return (
        ("Basic " + base64.b64encode(f"x-access-token:{token}".encode()).decode(), source)
        if token
        else ("", "")
    )


def git_host(organization: str = "") -> str:
    """The configured web origin; raises GitHubAppError when the configuration is invalid."""
    from threatlint.github_repository import endpoints  # noqa: PLC0415

    return endpoints(organization)["web_url"] + "/"


def login_hint(organization: str = "") -> str:
    return "threatlint github login"


SPEC = ScmSpec(
    id="github",
    aliases=ALIASES,
    canonical_tool="github",
    build_target=build_target,
    credential=credential,
    git_host=git_host,
    auth_failure_hint=AUTH_FAILURE_HINT,
    login_hint=login_hint,
)
