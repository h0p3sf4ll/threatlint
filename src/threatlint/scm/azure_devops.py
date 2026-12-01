"""Azure DevOps Services: repositories under https://dev.azure.com/{organization}/{project}/_git/{repository}."""

from __future__ import annotations

import base64
import urllib.parse

from threatlint.scm.spec import ScmSpec
from threatlint.servicenow_checkout import _ADO_NAME, _ADO_ORG

ALIASES = ("ado", "azure devops", "azuredevops", "azure repos", "vsts", "tfs")
HOST = "https://dev.azure.com/"
AUTH_FAILURE_HINT = (
    "Repository authentication or read access was rejected. "
    "Check the configured Azure DevOps PAT and Code: Read permission."
)
# The Azure DevOps resource id an `az login` token is requested for.
_AZ_RESOURCE = "499b84ac-1321-427f-aa17-267ca6975798"


def build_target(
    tool: str, org: str, project: str, repo: str, branch: str, *, error_type
) -> dict[str, str]:
    if not (_ADO_ORG.fullmatch(org) and _ADO_NAME.fullmatch(project) and _ADO_NAME.fullmatch(repo)):
        raise error_type(
            "The AVIT needs a valid Organization Name, Project Name, and Repository for Azure DevOps"
        )
    url = f"{HOST}{_quote(org)}/{_quote(project)}/_git/{_quote(repo)}"
    return {
        "scm": "azure-devops",
        "clone_url": url,
        "web_url": url,
        "branch": branch,
        "name": repo,
        "organization": org,
        "project": project,
    }


def _quote(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _basic(pat: str) -> str:
    return "Basic " + base64.b64encode(f":{pat}".encode()).decode()


def credential(organization: str = "", *, run_tool) -> tuple[str, str]:
    """The PAT saved for the organization, then the `az login` token, then any saved PAT.

    The last fallback sends a PAT saved for another organization (Defect, pinned as it is today)."""
    from threatlint.ado_login import load  # noqa: PLC0415

    pat, source = load(organization) if organization else load()
    if pat:
        return _basic(pat), source
    token = run_tool(
        "az",
        [
            "account",
            "get-access-token",
            "--resource",
            _AZ_RESOURCE,
            "--query",
            "accessToken",
            "-o",
            "tsv",
        ],
    )
    if token:
        return f"Bearer {token}", "az login"
    pat, source = load()
    return (_basic(pat), source) if pat else ("", "")


def git_host(organization: str = "") -> str:
    return HOST


def login_hint(organization: str = "") -> str:
    return "threatlint ado login"


SPEC = ScmSpec(
    id="azure-devops",
    aliases=ALIASES,
    canonical_tool="ado",
    build_target=build_target,
    credential=credential,
    git_host=git_host,
    auth_failure_hint=AUTH_FAILURE_HINT,
    login_hint=login_hint,
)
