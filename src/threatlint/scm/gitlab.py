"""GitLab.com and GitLab Self-Managed or Dedicated instances: the instance base URL names the credential."""

from __future__ import annotations

from threatlint.scm.spec import ScmSpec

# ServiceNow SCM Tool values for GitLab: GitLab.com, a Self-Managed/Dedicated instance, or whichever one is configured.
COM_ALIASES = ("gitlab.com", "gitlab saas", "gitlab cloud")
SELF_MANAGED_ALIASES = (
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
ANY_ALIASES = ("gitlab", "gl")
# The placeholder gitlab_login.login_hint gives for an instance the operator has not configured. This is its one
# source: gitlab_login reads it from here when it builds that hint, and this module imports no login module.
SERVER_PLACEHOLDER = "<your GitLab instance URL>"
AUTH_FAILURE_HINT = (
    "Repository authentication or read access was rejected. Check the saved GitLab token "
    "(`threatlint gitlab status`) and its read_repository scope."
)


def build_target(
    tool: str, org: str, project: str, repo: str, branch: str, *, error_type
) -> dict[str, str]:
    """GitLab project from the Organization Name (group path, or the instance's https:// base URL with the group in
    Project Name) and the Repository (project path, relative to the group or its full path_with_namespace)."""
    from threatlint import gitlab_login  # noqa: PLC0415

    explicit = org.lower().startswith("https://")
    try:
        if explicit:
            base = gitlab_login.normalize_base(org)
        elif tool in COM_ALIASES:
            base = gitlab_login.DEFAULT_BASE
        elif tool in SELF_MANAGED_ALIASES:
            base = gitlab_login.server_base()
        else:
            base = gitlab_login.default_base()
    except gitlab_login.GitLabLoginError as exc:
        raise error_type(str(exc)) from None
    if tool in COM_ALIASES and base != gitlab_login.DEFAULT_BASE:
        raise error_type(
            "A GitLab.com AVIT cannot name another GitLab instance; set SCM Tool to GitLab Self-Managed"
        )
    namespace = (project if explicit else org or project).strip("/")
    path = repo.strip("/")
    if namespace and not path.lower().startswith(namespace.lower() + "/"):
        path = f"{namespace}/{path}"
    if not gitlab_login.valid_project_path(path):
        raise error_type(
            "The AVIT needs a valid GitLab group path (Organization Name) and project (Repository)"
        )
    group, name = path.rsplit("/", 1)
    return {
        "scm": "gitlab",
        "clone_url": f"{base}/{path}.git",
        "web_url": f"{base}/{path}",
        "branch": branch,
        "name": name,
        "organization": base,
        "project": group,
    }


def credential(organization: str = "", *, run_tool, group: str = "") -> tuple[str, str]:
    """The token for the target's normalized instance base URL (saved, or THREATLINT_GITLAB_TOKEN for its own
    instance); a Workbench hand-off picks the connection of the project's group."""
    from threatlint import gitlab_login  # noqa: PLC0415

    token, source = gitlab_login.load(organization, **({"group": group} if group else {}))
    return (gitlab_login.authorization(token, git=True), source) if token else ("", "")


def git_host(organization: str = "") -> str:
    """The target's normalized instance base URL."""
    return organization.rstrip("/") + "/"


def login_hint(organization: str = "") -> str:
    from threatlint.gitlab_login import login_hint as hint  # noqa: PLC0415

    return hint(organization)


SPEC = ScmSpec(
    id="gitlab",
    aliases=COM_ALIASES + SELF_MANAGED_ALIASES + ANY_ALIASES,
    # Not "gitlab.com": that alias refuses a self-managed base, so a round trip would fail for one.
    canonical_tool="gitlab",
    build_target=build_target,
    credential=credential,
    git_host=git_host,
    auth_failure_hint=AUTH_FAILURE_HINT,
    login_hint=login_hint,
    server_placeholder=SERVER_PLACEHOLDER,
)
