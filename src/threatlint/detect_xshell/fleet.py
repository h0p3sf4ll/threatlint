"""Scan many repositories and branches across every connected SCM, without cloning.

For each target the scanner lists the branch's file tree through the SCM API, then
downloads only manifests, lockfiles and runtime version files (Dockerfiles, .nvmrc,
.tool-versions, composer files, CI workflow files, wp-includes/version.php). Nothing is written to any SCM.

Credentials come from ``THREATLINT_XSHELL_CREDENTIALS`` (JSON, set by the Workbench; the older
``THREATLINT_2SHELL_CREDENTIALS`` name is still read
for the connections a user picked) or, when absent, from ThreatLint's saved logins:
the GitHub App / GH_TOKEN / ``gh auth token``, saved Azure DevOps PATs, and saved Bitbucket and GitLab tokens.
Tokens are only ever sent to the configured API host and are never logged.
"""

from __future__ import annotations

import base64
import fnmatch
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Iterator

from .lockfiles import MAX_FILE_BYTES, excluded, is_lockfile, is_manifest
from .runtimes import is_runtime_file
from .report import document, target_result
from .scanner import scan_source

CREDENTIALS_ENV = "THREATLINT_XSHELL_CREDENTIALS"
LEGACY_CREDENTIALS_ENV = "THREATLINT_2SHELL_CREDENTIALS"
PROVIDERS = ("github", "azure-devops", "bitbucket", "bitbucket-server", "gitlab")
BITBUCKET_API = "https://api.bitbucket.org"
# The API base a credential without apiBase gets, for each provider this loader handles (GitLab connections go
# through _gitlab_connection instead), with no fall-through. Bitbucket Data Center has no default: it must name
# its own server.
_DEFAULT_API = MappingProxyType(
    {
        "github": "https://api.github.com",
        "azure-devops": "https://dev.azure.com/{organization}",
        "bitbucket": BITBUCKET_API,
        "bitbucket-server": "",
    }
)
GITLAB_URL = "https://gitlab.com"  # GitLab connections name the instance base URL; the API root is <base>/api/v4.
MAX_TREE_PAGES = (
    200  # Bitbucket and GitLab file listings are paged; stop and mark the tree truncated past this.
)
DEFAULT_MAX_REPOSITORIES = 500
HARD_MAX_REPOSITORIES = 10_000
DEFAULT_MAX_BRANCHES = 50
HARD_MAX_BRANCHES = 500
MAX_WORKERS = 16
HTTP_TIMEOUT_S = 30
_NAME = re.compile(r"^[A-Za-z0-9._/*?\[\]-][A-Za-z0-9 ._/*?\[\]-]{0,199}$")
_SAFE_ORG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_EMAIL = re.compile(r"^[^\s@:]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,24}$")
_CONTROL = re.compile(
    r"[\x00-\x1f\x7f]"
)  # CR, LF, NUL and the other controls: a header value must be one line


class FleetError(Exception):
    pass


class ResponseTooLarge(FleetError):
    pass


class PageLimitExceeded(FleetError):
    """A listing named more pages than its cap; tree listings report the source as truncated."""


class HttpError(FleetError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


# ─── Configuration ──────────────────────────────────────────────────────────


@dataclass
class Connection:
    id: str
    provider: str
    token: str = field(repr=False)
    organization: str = (
        ""  # Azure DevOps organization, Bitbucket Cloud workspace or optional GitLab group path
    )
    api_base: str = ""
    email: str = field(
        default="", repr=False
    )  # Atlassian account email for a Bitbucket Cloud API token


@dataclass
class Selection:
    connection: str
    repositories: str | list[str] = "all"
    branches: str | list[str] = "default"


def _validate_patterns(value, label: str, limit: int):
    if isinstance(value, str):
        return value
    if not isinstance(value, list) or not value or len(value) > limit:
        raise FleetError(f'{label} must be "all"/"default" or a list of 1-{limit} names')
    for item in value:
        if not isinstance(item, str) or not _NAME.match(item) or ".." in item:
            raise FleetError(f"Invalid {label[:-1]} name: {str(item)[:60]!r}")
    return value


def load_targets(data: dict) -> tuple[list[Selection], int, int]:
    if not isinstance(data, dict):
        raise FleetError("Targets must be a JSON object")
    raw = data.get("connections") or [{"connection": "*"}]
    if not isinstance(raw, list) or len(raw) > 32:
        raise FleetError("connections must be a list of at most 32 selections")
    selections = []
    for item in raw:
        if not isinstance(item, dict):
            raise FleetError("Each connection selection must be an object")
        repos = _validate_patterns(item.get("repositories", "all"), "repositories", 1000)
        branches = _validate_patterns(item.get("branches", "default"), "branches", 20)
        if isinstance(repos, str) and repos != "all":
            raise FleetError('repositories must be "all" or a list')
        if isinstance(branches, str) and branches not in ("default", "all"):
            raise FleetError('branches must be "default", "all" or a list')
        selections.append(Selection(str(item.get("connection") or "*"), repos, branches))
    try:
        max_repos = int(data.get("maxRepositories", DEFAULT_MAX_REPOSITORIES))
        max_branches = int(data.get("maxBranchesPerRepository", DEFAULT_MAX_BRANCHES))
    except (TypeError, ValueError):
        raise FleetError("maxRepositories and maxBranchesPerRepository must be integers") from None
    if not 1 <= max_repos <= HARD_MAX_REPOSITORIES or not 1 <= max_branches <= HARD_MAX_BRANCHES:
        raise FleetError(
            f"maxRepositories must be 1-{HARD_MAX_REPOSITORIES}; maxBranchesPerRepository 1-{HARD_MAX_BRANCHES}"
        )
    return selections, max_repos, max_branches


def _https_base(value: str, default: str) -> str:
    base = (value or default).rstrip("/")
    parsed = urllib.parse.urlsplit(base)
    # Any "@", "?" or "#" counts, even with nothing around it: ":pw@host", "@host", "host?" and "host#".
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or "@" in parsed.netloc
        or "?" in base
        or "#" in base
    ):
        raise FleetError("API base must be an https:// URL without credentials or query")
    return base


def _one_line(value) -> bool:
    return isinstance(value, str) and value == value.strip() and not _CONTROL.search(value)


def load_connections(environ=os.environ) -> list[Connection]:
    raw = environ.get(CREDENTIALS_ENV, "") or environ.get(LEGACY_CREDENTIALS_ENV, "")
    if raw:
        try:
            items = json.loads(raw).get("connections", [])
        except (ValueError, AttributeError):
            raise FleetError(f"{CREDENTIALS_ENV} is not valid JSON") from None
        connections = []
        for index, item in enumerate(items):
            provider = item.get("provider")
            if provider not in PROVIDERS or not item.get("token"):
                raise FleetError(
                    f"Credential {index + 1} needs a provider ({', '.join(PROVIDERS)}) and a token"
                )
            if not _one_line(item["token"]):
                raise FleetError(
                    f"Credential {index + 1}: the token must be one line without surrounding spaces"
                )
            org = str(item.get("organization") or "")
            if provider == "azure-devops" and not _SAFE_ORG.match(org):
                raise FleetError(f"Credential {index + 1}: Azure DevOps needs a valid organization")
            if provider == "bitbucket" and not _SAFE_ORG.match(org):
                raise FleetError(f"Credential {index + 1}: Bitbucket Cloud needs a valid workspace")
            if provider == "bitbucket-server" and not item.get("apiBase"):
                raise FleetError(
                    f"Credential {index + 1}: Bitbucket Data Center needs its https:// base URL"
                )
            email = str(item.get("email") or "")
            if email and (provider != "bitbucket" or not _EMAIL.match(email)):
                raise FleetError(
                    f"Credential {index + 1}: an email is only used with a Bitbucket Cloud API token"
                )
            if provider == "gitlab":
                connections.append(_gitlab_connection(item, index, org))
                continue
            default = _DEFAULT_API[provider].format(organization=org)
            connections.append(
                Connection(
                    str(item.get("id") or f"{provider}-{index + 1}"),
                    provider,
                    item["token"],
                    org,
                    _https_base(item.get("apiBase", ""), default),
                    email,
                )
            )
        return connections
    return _saved_connections()


def _gitlab_connection(item: dict, index: int, group: str) -> Connection:
    """GitLab.com or a Self-Managed/Dedicated instance: https base URL (no /api/v4), optional group full path."""
    from threatlint import gitlab_login  # noqa: PLC0415

    if group and not gitlab_login.valid_group(group):
        raise FleetError(
            f"Credential {index + 1}: GitLab needs a group full path such as acme or acme/platform"
        )
    try:
        base = gitlab_login.instance(str(item.get("apiBase") or ""))
    except gitlab_login.GitLabLoginError:
        raise FleetError(
            f"Credential {index + 1}: GitLab needs its https:// instance base URL, without credentials, "
            "query or fragment"
        ) from None
    return Connection(
        str(item.get("id") or f"gitlab-{index + 1}"), "gitlab", item["token"], group, base
    )


def _saved_connections() -> list[Connection]:
    connections: list[Connection] = []
    try:
        from threatlint import github_app  # noqa: PLC0415

        token, _source = github_app.github_token(warn=False)
        if token:
            api = os.environ.get("THREATLINT_GITHUB_API_URL") or "https://api.github.com"
            connections.append(Connection("github", "github", token, "", _https_base(api, api)))
    except Exception:  # noqa: BLE001 - a broken GitHub login must not hide Azure DevOps
        pass
    try:
        from threatlint import ado_login  # noqa: PLC0415

        orgs = list(ado_login.organizations())
        # CI: THREATLINT_ADO_ORG names the organization for an environment PAT (THREATLINT_ADO_PAT etc.).
        env_org = (
            os.environ.get("THREATLINT_ADO_ORG") or os.environ.get("AZURE_DEVOPS_ORG") or ""
        ).strip()
        if env_org and env_org.lower() not in {o.lower() for o in orgs}:
            orgs.append(env_org)
        for org in orgs:
            pat, _source = ado_login.load(org)
            if pat and _SAFE_ORG.match(org):
                connections.append(
                    Connection(
                        f"azure-devops:{org}",
                        "azure-devops",
                        pat,
                        org,
                        f"https://dev.azure.com/{org}",
                    )
                )
    except Exception:  # noqa: BLE001
        pass
    try:
        from threatlint import bitbucket_login  # noqa: PLC0415

        for target in bitbucket_login.targets():
            provider = target.get("provider")
            if provider == "bitbucket" and _SAFE_ORG.match(target.get("workspace", "")):
                token, email, _source = bitbucket_login.load(
                    provider, workspace=target["workspace"]
                )
                if token:
                    connections.append(
                        Connection(
                            f"bitbucket:{target['workspace'].lower()}",
                            provider,
                            token,
                            target["workspace"],
                            BITBUCKET_API,
                            email,
                        )
                    )
            elif provider == "bitbucket-server" and target.get("baseUrl"):
                token, _email, _source = bitbucket_login.load(provider, base_url=target["baseUrl"])
                if token:
                    connections.append(
                        Connection(
                            f"bitbucket-server:{target['baseUrl']}",
                            provider,
                            token,
                            "",
                            _https_base(target["baseUrl"], target["baseUrl"]),
                        )
                    )
    except Exception:  # noqa: BLE001 - a broken Bitbucket login must not hide the other providers
        pass
    try:
        from threatlint import gitlab_login  # noqa: PLC0415

        for (
            base
        ) in gitlab_login.instances():  # THREATLINT_GITLAB_TOKEN's instance first, then saved ones
            token, _source = gitlab_login.load(base)
            if token:
                connections.append(Connection(f"gitlab:{base}", "gitlab", token, "", base))
    except Exception:  # noqa: BLE001 - a broken GitLab login must not hide the other providers
        pass
    return connections


# ─── HTTP ───────────────────────────────────────────────────────────────────


def _opener(*handlers):
    try:
        from threatlint.tls import ssl_context  # noqa: PLC0415

        return urllib.request.build_opener(
            *handlers, urllib.request.HTTPSHandler(context=ssl_context())
        )
    except Exception:  # noqa: BLE001
        return urllib.request.build_opener(*handlers)


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """urllib forwards Authorization on redirect; follow one only on the same https host (custom GitLab instances)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        if (
            target.scheme != "https"
            or target.hostname != urllib.parse.urlsplit(req.full_url).hostname
        ):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Http:
    def __init__(self, base: str, headers: dict, opener=None, sleep=time.sleep):
        self.base, self.headers, self.sleep = base, headers, sleep
        self.opener = opener or _opener()
        self.host = urllib.parse.urlsplit(base).hostname
        if not all(_one_line(value) for value in headers.values()):
            raise FleetError(
                f"Refusing a credential for {self.host} that is not one line without surrounding spaces"
            )

    def get(self, url: str, *, accept: str = "", raw: bool = False, limit: int = 20_000_000):
        url = url if url.startswith("https://") else self.base + url
        if urllib.parse.urlsplit(url).hostname != self.host:
            raise FleetError("Refusing to send credentials to a different host")
        headers = dict(self.headers, **({"Accept": accept} if accept else {}))
        for attempt in range(4):
            request = urllib.request.Request(url, headers=headers)
            try:
                with self.opener.open(request, timeout=HTTP_TIMEOUT_S) as response:
                    body = response.read(limit + 1)
                    if len(body) > limit:
                        path = urllib.parse.urlsplit(url).path
                        raise ResponseTooLarge(
                            f"Response too large from {self.host}{path} (over {limit // 1_000_000} MB)"
                        )
                    meta = {
                        "link": response.headers.get("Link", ""),
                        "continuation": response.headers.get("x-ms-continuationtoken", ""),
                        "next_page": response.headers.get("x-next-page", ""),
                        "status": getattr(response, "status", 200),
                    }
                    if raw:
                        return body.decode("utf-8", errors="replace"), meta
                    if meta["status"] == 203 or body.lstrip()[:1] not in (b"{", b"["):
                        raise HttpError(
                            401, "The SCM returned a sign-in page; the credential was not accepted"
                        )
                    return json.loads(body), meta
            except urllib.error.HTTPError as exc:
                retry = exc.code in (429, 500, 502, 503, 504) or (
                    exc.code == 403 and exc.headers.get("x-ratelimit-remaining") == "0"
                )
                if retry and attempt < 3:
                    wait = exc.headers.get("Retry-After")
                    self.sleep(min(float(wait), 60.0) if wait and wait.isdigit() else 2**attempt)
                    continue
                raise HttpError(exc.code, _http_message(exc.code)) from None
            except urllib.error.URLError as exc:
                if attempt < 3:
                    self.sleep(2**attempt)
                    continue
                raise FleetError(f"Could not reach {self.host}: {exc.reason}") from None
        raise FleetError("Request failed after retries")


def _http_message(code: int) -> str:
    return {
        401: "credential rejected (HTTP 401)",
        403: "access denied or rate limited (HTTP 403)",
        404: "not found or no access (HTTP 404)",
        409: "repository is empty (HTTP 409)",
    }.get(code, f"HTTP {code}")


# ─── Providers ──────────────────────────────────────────────────────────────


@dataclass
class Repo:
    provider: str
    organization: str
    project: str
    name: str  # "owner/name" GitHub, "project/repo" Azure DevOps, "workspace/repo" Bitbucket, "PROJECT/repo" Data Center,
    #            "group/subgroup/project" GitLab (path_with_namespace)
    id: str
    default_branch: str


@dataclass
class Target:
    connection: Connection
    repo: Repo
    branch: str
    commit: str


class RemoteSource:
    def __init__(
        self, entries: dict[str, int | None], reader: Callable[[str], str], truncated: bool
    ):
        self.entries, self.reader, self.truncated = entries, reader, truncated

    def paths(self) -> list[str]:
        return list(self.entries)

    def size(self, path: str) -> int | None:
        return self.entries.get(path)

    def read(self, path: str) -> str:
        if not (is_manifest(path) or is_lockfile(path) or is_runtime_file(path)):
            raise FleetError("Only manifests, lockfiles and runtime version files are downloaded")
        return self.reader(path)


class GitHub:
    def __init__(self, connection: Connection, opener=None, sleep=time.sleep):
        self.connection = connection
        self.http = Http(
            connection.api_base,
            {
                "Authorization": f"Bearer {connection.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "threatlint-detect-xshell",
            },
            opener,
            sleep,
        )

    def _pages(self, url: str, key: str | None = None) -> Iterator[dict]:
        while url:
            data, meta = self.http.get(url)
            yield from (data.get(key, []) if key else data)
            match = re.search(r'<([^>]+)>;\s*rel="next"', meta["link"])
            url = match.group(1) if match else ""

    def repositories(self) -> Iterator[Repo]:
        try:
            items = self._pages("/installation/repositories?per_page=100", "repositories")
            first = next(items, None)
            stream = ([first] if first else []) + list(items)
        except HttpError as exc:
            if exc.status not in (401, 403, 404):
                raise
            stream = self._pages(
                "/user/repos?per_page=100&affiliation=owner,collaborator,organization_member"
            )
        for repo in stream:
            if repo.get("archived") or repo.get("disabled"):
                continue
            yield Repo(
                "github",
                repo["owner"]["login"],
                "",
                repo["full_name"],
                repo["full_name"],
                repo.get("default_branch") or "main",
            )

    def branches(self, repo: Repo) -> Iterator[tuple[str, str]]:
        for branch in self._pages(f"/repos/{_q(repo.name, '/')}/branches?per_page=100"):
            yield branch["name"], branch["commit"]["sha"]

    def commit(self, repo: Repo, branch: str) -> str:
        data, _ = self.http.get(
            f"/repos/{_q(repo.name, '/')}/commits/{_q(branch)}",
            accept="application/vnd.github.sha",
            raw=True,
        )
        return data.strip()

    def source(self, target: Target) -> RemoteSource:
        repo = _q(target.repo.name, "/")
        data, _ = self.http.get(f"/repos/{repo}/git/trees/{target.commit}?recursive=1")
        entries = {
            item["path"]: item.get("size")
            for item in data.get("tree", [])
            if item.get("type") == "blob"
        }

        def read(path: str) -> str:
            text, _ = self.http.get(
                f"/repos/{repo}/contents/{_q(path, '/')}?ref={target.commit}",
                accept="application/vnd.github.raw",
                raw=True,
                limit=MAX_FILE_BYTES,
            )
            return text

        return RemoteSource(entries, read, bool(data.get("truncated")))


class AzureDevOps:
    API = "api-version=7.1"

    def __init__(self, connection: Connection, opener=None, sleep=time.sleep):
        self.connection = connection
        basic = base64.b64encode(f":{connection.token}".encode()).decode()
        self.http = Http(
            connection.api_base,
            {
                "Authorization": f"Basic {basic}",
                "Accept": "application/json",
                "User-Agent": "threatlint-detect-xshell",
            },
            opener,
            sleep,
        )

    def repositories(self) -> Iterator[Repo]:
        try:
            data, _ = self.http.get(f"/_apis/git/repositories?{self.API}")
            listed = data.get("value", [])
        except ResponseTooLarge:
            # Large organizations return one huge unpaged list; walk projects (paged) and list each one instead.
            listed = self._repositories_by_project()
        for repo in listed:
            if repo.get("isDisabled"):
                continue
            project = repo.get("project", {}).get("name", "")
            branch = (repo.get("defaultBranch") or "").removeprefix("refs/heads/")
            yield Repo(
                "azure-devops",
                self.connection.organization,
                project,
                f"{project}/{repo['name']}",
                repo["id"],
                branch,
            )

    def _projects(self) -> Iterator[str]:
        token = ""
        while True:
            suffix = f"&continuationToken={_q(token)}" if token else ""
            data, meta = self.http.get(f"/_apis/projects?$top=100&{self.API}{suffix}")
            for project in data.get("value", []):
                if project.get("name"):
                    yield project["name"]
            token = meta["continuation"]
            if not token:
                return

    def _repositories_by_project(self) -> Iterator[dict]:
        for project in self._projects():
            data, _ = self.http.get(f"/{_q(project)}/_apis/git/repositories?{self.API}")
            yield from data.get("value", [])

    def _repo_url(self, repo: Repo) -> str:
        return f"/{_q(repo.project)}/_apis/git/repositories/{_q(repo.id)}"

    def branches(self, repo: Repo) -> Iterator[tuple[str, str]]:
        token = ""
        while True:
            suffix = f"&continuationToken={_q(token)}" if token else ""
            data, meta = self.http.get(
                f"{self._repo_url(repo)}/refs?filter=heads/&$top=1000&{self.API}{suffix}"
            )
            for ref in data.get("value", []):
                yield ref["name"].removeprefix("refs/heads/"), ref["objectId"]
            token = meta["continuation"]
            if not token:
                return

    def commit(self, repo: Repo, branch: str) -> str:
        data, _ = self.http.get(
            f"{self._repo_url(repo)}/refs?filter=heads/{_q(branch, '/')}&{self.API}"
        )
        for ref in data.get("value", []):
            if ref["name"] == f"refs/heads/{branch}":
                return ref["objectId"]
        raise HttpError(404, f"branch {branch} not found")

    def source(self, target: Target) -> RemoteSource:
        base = self._repo_url(target.repo)
        version = f"versionDescriptor.version={target.commit}&versionDescriptor.versionType=commit"
        data, _ = self.http.get(f"{base}/items?recursionLevel=Full&{version}&{self.API}")
        entries = {
            item["path"].lstrip("/"): item.get("size")
            for item in data.get("value", [])
            if item.get("gitObjectType") == "blob"
        }

        def read(path: str) -> str:
            text, _ = self.http.get(
                f"{base}/items?path={_q('/' + path, '/')}&{version}&download=false&{self.API}",
                accept="text/plain",
                raw=True,
                limit=MAX_FILE_BYTES,
            )
            return text

        return RemoteSource(entries, read, False)


def _bitbucket_headers(connection: Connection) -> dict:
    if (
        connection.email
    ):  # A personal API token authenticates with the Atlassian account email (Basic).
        auth = (
            "Basic " + base64.b64encode(f"{connection.email}:{connection.token}".encode()).decode()
        )
    else:  # Workspace, project and repository access tokens use Bearer.
        auth = f"Bearer {connection.token}"
    return {
        "Authorization": auth,
        "Accept": "application/json",
        "User-Agent": "threatlint-detect-xshell",
    }


class BitbucketCloud:
    def __init__(self, connection: Connection, opener=None, sleep=time.sleep):
        self.connection = connection
        self.workspace = connection.organization
        self.http = Http(
            connection.api_base or BITBUCKET_API, _bitbucket_headers(connection), opener, sleep
        )

    def _pages(self, url: str, limit: int = 10_000) -> Iterator[dict]:
        """Follows `next`; Http refuses any URL on a different host, so a forged link cannot leak the token."""
        pages = 0
        while url and pages < limit:
            data, _ = self.http.get(url)
            yield from data.get("values", [])
            url, pages = data.get("next") or "", pages + 1
        if url:
            raise PageLimitExceeded("The Bitbucket listing exceeded the page limit")

    def _repo(self, repo: Repo) -> str:
        return f"/2.0/repositories/{_q(self.workspace)}/{_q(repo.name.split('/', 1)[1])}"

    def repositories(self) -> Iterator[Repo]:
        for repo in self._pages(
            f"/2.0/repositories/{_q(self.workspace)}?pagelen=100&sort=full_name"
        ):
            slug = str(repo.get("slug") or "")
            if not slug:
                continue
            yield Repo(
                "bitbucket",
                self.workspace,
                "",
                f"{self.workspace}/{slug}",
                str(repo.get("uuid") or slug),
                (repo.get("mainbranch") or {}).get("name") or "",
            )

    def branches(self, repo: Repo) -> Iterator[tuple[str, str]]:
        for branch in self._pages(f"{self._repo(repo)}/refs/branches?pagelen=100&sort=name"):
            yield branch["name"], branch["target"]["hash"]

    def commit(self, repo: Repo, branch: str) -> str:
        data, _ = self.http.get(f"{self._repo(repo)}/refs/branches/{_q(branch, '/')}")
        return data["target"]["hash"]

    def source(self, target: Target) -> RemoteSource:
        base = f"{self._repo(target.repo)}/src/{_q(target.commit)}"
        entries: dict[str, int | None] = {}
        truncated = False
        try:
            for item in self._pages(f"{base}/?max_depth=50&pagelen=100", limit=MAX_TREE_PAGES):
                if item.get("type") == "commit_file":
                    entries[item["path"]] = item.get("size")
        except PageLimitExceeded:
            truncated = True

        def read(path: str) -> str:
            text, _ = self.http.get(f"{base}/{_q(path, '/')}", raw=True, limit=MAX_FILE_BYTES)
            return text

        return RemoteSource(entries, read, truncated)


class BitbucketServer:
    """Bitbucket Data Center REST 1.0. Paths are built from validated keys and slugs, never from response links."""

    def __init__(self, connection: Connection, opener=None, sleep=time.sleep):
        self.connection = connection
        self.host = urllib.parse.urlsplit(connection.api_base).netloc
        self.http = Http(
            connection.api_base,
            {
                "Authorization": f"Bearer {connection.token}",
                "Accept": "application/json",
                "User-Agent": "threatlint-detect-xshell",
            },
            opener,
            sleep,
        )

    def _paged(self, path: str, limit: int = 10_000) -> Iterator:
        start, pages = 0, 0
        joiner = "&" if "?" in path else "?"
        while pages < limit:
            data, _ = self.http.get(
                f"{path}{joiner}limit=1000&start={start}"
                if "/files" in path
                else f"{path}{joiner}limit=100&start={start}"
            )
            yield from data.get("values", [])
            pages += 1
            following = data.get("nextPageStart")
            if data.get("isLastPage", True) or not isinstance(following, int) or following <= start:
                return
            start = following
        raise PageLimitExceeded("The Bitbucket listing exceeded the page limit")

    @staticmethod
    def _repo(repo: Repo) -> str:
        key, slug = repo.project, repo.name.split("/", 1)[1]
        owner = f"users/{_q(key[1:])}" if key.startswith("~") else f"projects/{_q(key)}"
        return f"/rest/api/1.0/{owner}/repos/{_q(slug)}"

    def _default_branch(self, repo: Repo) -> str:
        for path in (
            "/default-branch",
            "/branches/default",
        ):  # The second is Bitbucket Server before 7.6.
            try:
                data, _ = self.http.get(self._repo(repo) + path)
                return str(data.get("displayId") or "")
            except HttpError as exc:
                if exc.status not in (404, 405):
                    return ""
        return ""

    def repositories(self) -> Iterator[Repo]:
        for repo in self._paged("/rest/api/1.0/repos"):
            key, slug = (
                str((repo.get("project") or {}).get("key") or ""),
                str(repo.get("slug") or ""),
            )
            if not key or not slug:
                continue
            found = Repo(
                "bitbucket-server",
                self.host,
                key,
                f"{key}/{slug}",
                str(repo.get("id") or f"{key}/{slug}"),
                "",
            )
            found.default_branch = self._default_branch(found)
            yield found

    def branches(self, repo: Repo) -> Iterator[tuple[str, str]]:
        for branch in self._paged(f"{self._repo(repo)}/branches?orderBy=ALPHABETICAL"):
            yield branch["displayId"], branch["latestCommit"]

    def commit(self, repo: Repo, branch: str) -> str:
        data, _ = self.http.get(f"{self._repo(repo)}/branches?filterText={_q(branch)}&limit=100")
        for ref in data.get("values", []):
            if ref.get("id") == f"refs/heads/{branch}":
                return ref["latestCommit"]
        raise HttpError(404, f"branch {branch} not found")

    def source(self, target: Target) -> RemoteSource:
        base = self._repo(target.repo)
        entries: dict[str, int | None] = {}
        truncated = False
        try:
            for path in self._paged(f"{base}/files?at={_q(target.commit)}", limit=MAX_TREE_PAGES):
                if isinstance(path, str):
                    entries[path] = (
                        None  # The files listing carries no sizes; downloads stay bounded by MAX_FILE_BYTES.
                    )
        except PageLimitExceeded:
            truncated = True

        def read(path: str) -> str:
            text, _ = self.http.get(
                f"{base}/raw/{_q(path, '/')}?at={_q(target.commit)}", raw=True, limit=MAX_FILE_BYTES
            )
            return text

        return RemoteSource(entries, read, truncated)


class GitLab:
    """GitLab REST v4 (GitLab.com, Self-Managed, Dedicated). Projects are addressed by numeric id; paging takes only the
    page number from x-next-page and keeps the request path, never a response link or host."""

    def __init__(self, connection: Connection, opener=None, sleep=time.sleep):
        self.connection = connection
        base = connection.api_base or GITLAB_URL
        # Repo.organization names the instance (host, port and context path), so two instances never share a folder.
        self.instance = base.removeprefix("https://")
        self.http = Http(
            f"{base}/api/v4",
            {
                "Authorization": f"Bearer {connection.token}",
                "Accept": "application/json",
                "User-Agent": "threatlint-detect-xshell",
            },
            opener or _opener(_SameHostRedirect()),
            sleep,
        )

    def _paged(self, path: str, limit: int = 10_000) -> Iterator[dict]:
        joiner = "&" if "?" in path else "?"
        page, pages = 1, 0
        while pages < limit:
            data, meta = self.http.get(f"{path}{joiner}page={page}")
            if not isinstance(data, list):
                raise FleetError("GitLab returned an unexpected listing")
            yield from (item for item in data if isinstance(item, dict))
            pages += 1
            following = str(meta.get("next_page") or "").strip()
            if not following.isdigit() or int(following) <= page:
                return
            page = int(following)
        raise PageLimitExceeded("The GitLab listing exceeded the page limit")

    def repositories(self) -> Iterator[Repo]:
        from threatlint.gitlab_login import valid_project_path  # noqa: PLC0415

        group = self.connection.organization
        path = (
            f"/groups/{_q(group)}/projects?include_subgroups=true&archived=false&per_page=100"
            if group
            else "/projects?membership=true&archived=false&per_page=100"
        )
        for project in self._paged(path):
            name, number = str(project.get("path_with_namespace") or ""), project.get("id")
            if (
                project.get("archived")
                or type(number) is not int
                or number < 1
                or not valid_project_path(name)
            ):
                continue
            yield Repo(
                "gitlab",
                self.instance,
                "",
                name,
                str(number),
                str(project.get("default_branch") or ""),
            )

    def branches(self, repo: Repo) -> Iterator[tuple[str, str]]:
        for branch in self._paged(f"/projects/{_q(repo.id)}/repository/branches?per_page=100"):
            yield branch["name"], branch["commit"]["id"]

    def commit(self, repo: Repo, branch: str) -> str:
        data, _ = self.http.get(f"/projects/{_q(repo.id)}/repository/branches/{_q(branch)}")
        return data["commit"]["id"]

    def source(self, target: Target) -> RemoteSource:
        base = f"/projects/{_q(target.repo.id)}/repository"
        entries: dict[str, int | None] = {}
        truncated = False
        try:
            for item in self._paged(
                f"{base}/tree?recursive=true&ref={_q(target.commit)}&per_page=100",
                limit=MAX_TREE_PAGES,
            ):
                if item.get("type") == "blob" and isinstance(item.get("path"), str):
                    entries[item["path"]] = (
                        None  # The tree carries no sizes; downloads stay bounded by MAX_FILE_BYTES.
                    )
        except PageLimitExceeded:
            truncated = True

        def read(path: str) -> str:
            text, _ = self.http.get(
                f"{base}/files/{_q(path)}/raw?ref={_q(target.commit)}",
                raw=True,
                limit=MAX_FILE_BYTES,
            )
            return text

        return RemoteSource(entries, read, truncated)


def _q(value: str, safe: str = "") -> str:
    return urllib.parse.quote(value, safe=safe)


# Each provider's client owns its API host. A provider without a client here is refused, never routed to another
# provider's client with this connection's credential.
_CLIENTS = MappingProxyType(
    {
        "github": GitHub,
        "azure-devops": AzureDevOps,
        "bitbucket": BitbucketCloud,
        "bitbucket-server": BitbucketServer,
        "gitlab": GitLab,
    }
)


def client(connection: Connection, opener=None, sleep=time.sleep):
    # Only a string names a client: a list or dict would raise TypeError from the lookup, not FleetError.
    provider = connection.provider
    if not isinstance(provider, str):
        # A container's repr could carry part of a credential, so only its type is named.
        raise FleetError(f"Unsupported source provider of type {type(provider).__name__}")
    kind = _CLIENTS.get(provider)
    if kind is None:
        raise FleetError(f"Unsupported source provider: {provider[:40]!r}")
    return kind(connection, opener, sleep)


# ─── Planning and execution ─────────────────────────────────────────────────


def _matches(name: str, patterns) -> bool:
    lower = name.lower()
    return any(
        fnmatch.fnmatchcase(lower, p.lower()) or lower.endswith("/" + p.lower()) for p in patterns
    )


def _selected_connections(selection: Selection, connections: list[Connection]) -> list[Connection]:
    if selection.connection in ("*", "all"):
        return connections
    found = [c for c in connections if selection.connection in (c.id, c.provider)]
    if not found:
        raise FleetError(f"No credential is available for connection {selection.connection!r}")
    return found


def plan(
    selections, connections, max_repos, max_branches, *, clients=None, notes=None
) -> list[Target]:
    notes = notes if notes is not None else []
    clients = clients or {}
    targets: list[Target] = []
    seen = set()
    repo_count = 0
    for selection in selections:
        for connection in _selected_connections(selection, connections):
            api = clients.get(connection.id) or client(connection)
            clients[connection.id] = api
            for repo in api.repositories():
                if selection.repositories != "all" and not _matches(
                    repo.name, selection.repositories
                ):
                    continue
                if repo_count >= max_repos:
                    notes.append(f"Stopped at {max_repos} repositories (maxRepositories).")
                    return targets
                repo_count += 1
                try:
                    if selection.branches == "default":
                        if not repo.default_branch:
                            notes.append(f"{repo.name}: no default branch (empty repository).")
                            continue
                        branches = [(repo.default_branch, "")]
                    else:
                        listed = list(api.branches(repo))
                        if selection.branches != "all":
                            listed = [b for b in listed if _matches(b[0], selection.branches)]
                        if len(listed) > max_branches:
                            notes.append(
                                f"{repo.name}: scanned {max_branches} of {len(listed)} branches."
                            )
                            listed = sorted(listed, key=lambda b: b[0] != repo.default_branch)[
                                :max_branches
                            ]
                        branches = listed
                except FleetError as exc:
                    notes.append(f"{repo.name}: could not list branches ({exc}).")
                    continue
                for branch, commit in branches:
                    key = (connection.id, repo.id, branch)
                    if key not in seen:
                        seen.add(key)
                        targets.append(Target(connection, repo, branch, commit))
    return targets


def scan_target(target: Target, api) -> dict:
    meta = {
        "provider": target.repo.provider,
        "organization": target.repo.organization,
        "project": target.repo.project,
        "repository": target.repo.name,
        "branch": target.branch,
    }
    try:
        if not target.commit:
            target.commit = api.commit(target.repo, target.branch)
        source = api.source(target)
        scan = scan_source(source)
        if source.truncated:
            scan.coverage.append(
                "The SCM truncated the file tree; very large repositories may be partly covered."
            )
        return target_result(scan, commit=target.commit, **meta)
    except FleetError as exc:
        return target_result(None, commit=target.commit, error=str(exc), **meta)
    except Exception as exc:  # noqa: BLE001 - one bad repository must not stop the fleet
        return target_result(
            None, commit=target.commit, error=f"unexpected {type(exc).__name__}", **meta
        )


def run_fleet(
    targets_data: dict,
    *,
    workers: int = 4,
    progress: Callable[[dict], None] | None = None,
    environ=os.environ,
    clients=None,
) -> dict:
    selections, max_repos, max_branches = load_targets(targets_data)
    connections = load_connections(environ)
    if not connections:
        raise FleetError(
            "No SCM credentials are available. Connect a source in ThreatLint, run `threatlint github "
            "login`, `threatlint ado login`, `threatlint bitbucket login` or `threatlint gitlab login`, or set GH_TOKEN."
        )
    notes: list[str] = []
    clients = clients if clients is not None else {}
    targets = plan(selections, connections, max_repos, max_branches, clients=clients, notes=notes)
    emit = progress or (lambda _event: None)
    emit({"event": "plan", "total": len(targets)})
    results: list[dict | None] = [None] * len(targets)
    lock = threading.Lock()
    done = 0

    def work(index: int):
        nonlocal done
        target = targets[index]
        result = scan_target(target, clients[target.connection.id])
        results[index] = result
        with lock:
            done += 1
            emit(
                {
                    "event": "target",
                    "index": done,
                    "total": len(targets),
                    "provider": result["provider"],
                    "repository": result["repository"],
                    "branch": result["branch"],
                    "status": result["status"],
                }
            )

    with ThreadPoolExecutor(max_workers=max(1, min(int(workers), MAX_WORKERS))) as pool:
        list(pool.map(work, range(len(targets))))
    providers = sorted({c.provider for c in connections})
    doc = document(
        [r for r in results if r], scope=f"{len(targets)} target(s) across {', '.join(providers)}"
    )
    doc["notes"] = notes
    emit({"event": "done"})
    return doc


# ─── Collect-only mode ──────────────────────────────────────────────────────
# Downloads the same allow-listed files the scanner would read (manifests, lockfiles, build and runtime version
# files) into a folder per repository branch, plus a paths-only listing of the branch. Nothing is evaluated: the
# Workbench hands the folder to the appsec-xshell-detector agent on the model the user selected.

COLLECTION_SCHEMA = "threatlint.detect-xshell.collection/v1"
INDEX_FILE = "index.json"
TREE_FILE = ".threatlint-tree.txt"
DEFAULT_MAX_TARGETS = 200
HARD_MAX_TARGETS = 1000
MAX_COLLECT_FILES = 400  # per repository branch
MAX_COLLECT_BYTES = 256_000_000  # whole collection
MAX_TREE_PATHS = 20_000
_UNSAFE_SEGMENT = re.compile(r"[^A-Za-z0-9._-]+")


class _Budget:
    def __init__(self, limit: int):
        self.limit, self.used, self.lock = limit, 0, threading.Lock()

    def take(self, size: int) -> bool:
        with self.lock:
            if self.used + size > self.limit:
                return False
            self.used += size
            return True


def collectable(path: str) -> bool:
    return not excluded(path) and (is_lockfile(path) or is_manifest(path) or is_runtime_file(path))


def _relative_parts(path: str) -> list[str] | None:
    parts = path.split("/")
    if (
        not path
        or path.startswith("/")
        or "\\" in path
        or "\x00" in path
        or ":" in path
        or any(part in ("", ".", "..") for part in parts)
    ):
        return None
    return parts


def _folders(targets: list[Target]) -> list[str]:
    used: set[str] = set()
    folders = []
    for target in targets:
        raw = [
            target.repo.provider,
            *(
                [target.repo.organization]
                if target.repo.provider in ("azure-devops", "bitbucket-server", "gitlab")
                else []
            ),
            *target.repo.name.split("/"),
            target.branch,
        ]
        base = "/".join(
            (_UNSAFE_SEGMENT.sub("_", part).strip("._") or "_")[:80] for part in raw if part
        )
        folder, n = base, 2
        while folder.lower() in used:
            folder, n = f"{base}-{n}", n + 1
        used.add(folder.lower())
        folders.append(folder)
    return folders


def collect_target(target: Target, api, root: str, folder: str, budget: _Budget) -> dict:
    result = {
        "provider": target.repo.provider,
        "organization": target.repo.organization,
        "project": target.repo.project,
        "repository": target.repo.name,
        "branch": target.branch,
        "commit": target.commit,
        "folder": folder,
        "status": "error",
        "files": [],
        "skipped": [],
        "notes": [],
    }
    try:
        if not target.commit:
            target.commit = api.commit(target.repo, target.branch)
        result["commit"] = target.commit
        source = api.source(target)
        paths = sorted(source.paths())
        base = os.path.join(root, *folder.split("/"))
        os.makedirs(base, exist_ok=True)
        with open(os.path.join(base, TREE_FILE), "w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(paths[:MAX_TREE_PATHS]) + "\n")
        if source.truncated:
            result["notes"].append(
                "The SCM truncated the file tree; very large repositories may be partly covered."
            )
        if len(paths) > MAX_TREE_PATHS:
            result["notes"].append(
                f"{TREE_FILE} lists the first {MAX_TREE_PATHS} of {len(paths)} paths."
            )
        wanted = [path for path in paths if collectable(path)]
        if len(wanted) > MAX_COLLECT_FILES:
            result["notes"].append(
                f"Downloaded the first {MAX_COLLECT_FILES} of {len(wanted)} relevant files."
            )
            wanted = wanted[:MAX_COLLECT_FILES]
        for path in wanted:
            parts = _relative_parts(path)
            size = source.size(path)
            if parts is None:
                result["skipped"].append({"path": path[:300], "reason": "unsupported path"})
                continue
            if size is not None and size > MAX_FILE_BYTES:
                result["skipped"].append(
                    {"path": path[:300], "reason": f"larger than {MAX_FILE_BYTES // 1_000_000} MB"}
                )
                continue
            data = source.read(path).encode("utf-8")
            if not budget.take(len(data)):
                result["notes"].append(
                    "The collection size limit was reached; remaining files were not downloaded."
                )
                break
            destination = os.path.join(base, *parts)
            try:
                os.makedirs(os.path.dirname(destination), exist_ok=True)
                with open(destination, "wb") as handle:
                    handle.write(data)
            except OSError:
                result["skipped"].append({"path": path[:300], "reason": "could not be written"})
                continue
            result["files"].append(path)
        result["status"] = "collected" if result["files"] else "not-applicable"
    except FleetError as exc:
        result["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001 - one bad repository must not stop the fleet
        result["error"] = f"unexpected {type(exc).__name__}"
    return result


def collect_fleet(
    targets_data: dict,
    collect_dir: str,
    *,
    workers: int = 4,
    progress: Callable[[dict], None] | None = None,
    environ=os.environ,
    clients=None,
) -> dict:
    """Download allow-listed files for each selected repository branch; evaluate nothing."""
    selections, max_repos, max_branches = load_targets(targets_data)
    try:
        max_targets = int(targets_data.get("maxTargets", DEFAULT_MAX_TARGETS))
    except (TypeError, ValueError):
        raise FleetError("maxTargets must be an integer") from None
    if not 1 <= max_targets <= HARD_MAX_TARGETS:
        raise FleetError(f"maxTargets must be 1-{HARD_MAX_TARGETS}")
    connections = load_connections(environ)
    if not connections:
        raise FleetError("No SCM credentials are available. Connect a source in ThreatLint first.")
    root = os.path.abspath(collect_dir)
    os.makedirs(root, exist_ok=True)
    if os.listdir(root):
        raise FleetError("The collection folder must be empty")
    notes: list[str] = []
    clients = clients if clients is not None else {}
    targets = plan(selections, connections, max_repos, max_branches, clients=clients, notes=notes)
    if len(targets) > max_targets:
        notes.append(f"Collected {max_targets} of {len(targets)} repository branches (maxTargets).")
        targets = targets[:max_targets]
    folders = _folders(targets)
    emit = progress or (lambda _event: None)
    emit({"event": "plan", "total": len(targets)})
    budget = _Budget(MAX_COLLECT_BYTES)
    results: list[dict | None] = [None] * len(targets)
    lock = threading.Lock()
    done = 0

    def work(index: int):
        nonlocal done
        target = targets[index]
        result = collect_target(target, clients[target.connection.id], root, folders[index], budget)
        results[index] = result
        with lock:
            done += 1
            emit(
                {
                    "event": "target",
                    "index": done,
                    "total": len(targets),
                    "provider": result["provider"],
                    "repository": result["repository"],
                    "branch": result["branch"],
                    "status": result["status"],
                }
            )

    with ThreadPoolExecutor(max_workers=max(1, min(int(workers), MAX_WORKERS))) as pool:
        list(pool.map(work, range(len(targets))))
    items = [r for r in results if r]
    index = {
        "schema": COLLECTION_SCHEMA,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "summary": {
            "targets": len(items),
            "collected": sum(r["status"] == "collected" for r in items),
            "notApplicable": sum(r["status"] == "not-applicable" for r in items),
            "errors": sum(r["status"] == "error" for r in items),
            "files": sum(len(r["files"]) for r in items),
            "bytes": budget.used,
        },
        "results": items,
        "notes": notes,
    }
    with open(os.path.join(root, INDEX_FILE), "w", encoding="utf-8") as handle:
        json.dump(index, handle, indent=2)
    emit({"event": "done"})
    return index


def stderr_progress(event: dict) -> None:
    print(json.dumps(event), file=sys.stderr, flush=True)
