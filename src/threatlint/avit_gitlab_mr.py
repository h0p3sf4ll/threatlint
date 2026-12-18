"""Publish a validated AVIT proposal as a GitLab merge request (GitLab.com, Self-Managed or Dedicated).

The verified tree is rebuilt in a temporary object store from the reviewed commit and the proposal, committed
deterministically (same proposal, same commit), and pushed to one `threatlint/<avit>-<fingerprint>` branch with a
header scoped to the clone URL. The checkout, its refs and its configuration are never changed. One merge request is
opened against the reviewed branch (an open one for the same branches is reused), asking the developers who last
changed the files to review it; GitLab deletes the fix branch when the merge request is merged. Every request goes
to the project's own instance. Nothing is approved or merged.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import gitlab_login, tls
from .kernel import transport
from .kernel.program_search import with_program_search
from .avit_pr import (
    _AUTOMATION,
    _MAX_REVIEWERS,
    _SHA,
    _git,
    _summary,
    notice,
    recent_authors,
)
from .avit_report import ResolveError
from .scm import gitlab as gitlab_scm
from .scm.spec import setup_instruction

_NoRedirect = transport.NoRedirect  # the handler every opener here is built with

_BOT_NAME, _BOT_EMAIL = "Threatlint", "threatlint@users.noreply.threatlint.dev"
_NETWORK_ENV = (
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)
_LABEL = "GitLab"


class _HttpFailure(ResolveError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _request(url: str, authorization: str, *, body=None, missing_ok: bool = False):
    """One GitLab API call without redirects; returns the parsed JSON object or list (None for a tolerated 404)."""
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode() if body is not None else None,
        method="POST" if body is not None else "GET",
        headers={
            "Authorization": authorization,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "threatlint",
        },
    )
    opener = transport.no_redirect_opener(tls.ssl_context())
    try:
        with opener.open(request, timeout=45) as response:
            data = response.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ResolveError("GitLab returned an oversized response")
        result = json.loads(data)
    except urllib.error.HTTPError as exc:
        if missing_ok and body is None and exc.code == 404:
            return None
        raise _HttpFailure(
            exc.code,
            f"GitLab merge request operation failed (HTTP {exc.code}); check the token's api and "
            "write_repository scopes and Developer access to the project",
        ) from None
    except (urllib.error.URLError, TimeoutError, ValueError):
        raise ResolveError(
            "GitLab merge request operation failed; check connectivity and the saved GitLab token"
        ) from None
    if not isinstance(result, (dict, list)):
        raise ResolveError("GitLab returned an unreadable merge request response")
    return result


class _Project:
    """One project on one instance; after identify() every call uses its numeric id."""

    def __init__(self, canonical: dict, token: str):
        self.root = f"{canonical['organization']}/api/v4"
        self.path = f"{canonical['project']}/{canonical['name']}"
        self.auth = gitlab_login.authorization(token)
        self.web = canonical["web_url"]
        self.id = 0

    def identify(self) -> int:
        data = _request(f"{self.root}/projects/{urllib.parse.quote(self.path, safe='')}", self.auth)
        number = data.get("id") if isinstance(data, dict) else None
        if (
            type(number) is not int
            or number < 1
            or str(data.get("path_with_namespace", "")).lower() != self.path.lower()
        ):
            raise ResolveError(
                "GitLab did not identify the AVIT project; check the repository path and the token's access"
            )
        self.id = number
        return number

    @property
    def base(self) -> str:
        return f"{self.root}/projects/{self.id}"

    def head(self, branch: str) -> str:
        data = _request(
            f"{self.base}/repository/branches/{urllib.parse.quote(branch, safe='')}",
            self.auth,
            missing_ok=True,
        )
        if data is None:
            return ""
        commit = ((data.get("commit") or {}).get("id") if isinstance(data, dict) else "") or ""
        if not isinstance(data, dict) or data.get("name") != branch or not _SHA.fullmatch(commit):
            raise ResolveError("GitLab returned an invalid branch revision")
        return commit

    def merge_requests(self, source: str, target: str) -> list[dict]:
        query = urllib.parse.urlencode(
            {"state": "opened", "source_branch": source, "target_branch": target, "per_page": 100}
        )
        values = _request(f"{self.base}/merge_requests?{query}", self.auth)
        if not isinstance(values, list) or any(not isinstance(item, dict) for item in values):
            raise ResolveError("GitLab did not return an unambiguous fix merge request lookup")
        return [
            item
            for item in values
            if item.get("source_branch") == source
            and item.get("target_branch") == target
            and item.get("source_project_id") == self.id
            and item.get("target_project_id") == self.id
        ]

    def me(self) -> int:
        try:
            data = _request(f"{self.root}/user", self.auth)
        except ResolveError:
            return 0
        number = data.get("id") if isinstance(data, dict) else None
        return number if type(number) is int else 0

    def _users(self, search: str) -> list[dict]:
        query = urllib.parse.urlencode({"search": search, "per_page": 20})
        try:
            values = _request(f"{self.base}/users?{query}", self.auth)
        except ResolveError:
            return []
        if not isinstance(values, list):
            return []
        return [
            user
            for user in values
            if isinstance(user, dict)
            and type(user.get("id")) is int
            and user.get("state") == "active"
            and not user.get("bot")
            and not _AUTOMATION.search(f"{user.get('username', '')} {user.get('name', '')}")
        ]

    def reviewer(self, name: str, email: str, me: int) -> int:
        """A project member who authored a commit, found only through the project's own user search (no admin API):
        a public-email match first, then one member with exactly the commit's author name."""
        found = self._users(email)
        if len(found) != 1:
            found = [
                user
                for user in self._users(name)
                if str(user.get("name", "")).casefold() == name.casefold()
            ]
        number = found[0]["id"] if len(found) == 1 else 0
        return number if number and number != me else 0

    def create(
        self, source: str, target: str, title: str, description: str, reviewers: list[int]
    ) -> dict:
        body = {
            "source_branch": source,
            "target_branch": target,
            "title": title,
            "description": description,
            "remove_source_branch": True,
            **({"reviewer_ids": reviewers} if reviewers else {}),
        }
        result = _request(f"{self.base}/merge_requests", self.auth, body=body)
        if not isinstance(result, dict):
            raise ResolveError("GitLab returned an unreadable merge request")
        return result

    def describe(self, merge_request: dict, source: str, target: str) -> tuple[int, str]:
        number = merge_request.get("iid")
        if (
            type(number) is not int
            or number < 1
            or merge_request.get("source_branch") != source
            or merge_request.get("target_branch") != target
            or merge_request.get("project_id") != self.id
        ):
            raise ResolveError(
                "GitLab returned a merge request for unexpected branches; inspect the fix branch before retrying"
            )
        return number, f"{self.web}/-/merge_requests/{number}"


def _commit_and_push(
    repo: Path,
    patch: str,
    head: str,
    tree: str,
    message: str,
    canonical: dict,
    git_header: str,
    source: str,
    *,
    push: bool,
) -> str:
    """Rebuild the reviewed tree in a temporary object store, commit it, and (optionally) push that commit only."""
    with tempfile.TemporaryDirectory(prefix="threatlint-gitlab-fix-") as temporary:
        objects = Path(temporary) / "objects"
        objects.mkdir()
        source_objects = _git(repo, ["rev-parse", "--git-path", "objects"]).decode().strip()
        extra = {
            "GIT_INDEX_FILE": str(Path(temporary) / "index"),
            "GIT_OBJECT_DIRECTORY": str(objects),
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": str((repo / source_objects).resolve()),
        }
        _git(repo, ["read-tree", head], extra=extra)
        _git(
            repo,
            ["apply", "--cached", "--whitespace=nowarn", "-"],
            data=patch.encode(),
            extra=extra,
        )
        if _git(repo, ["write-tree"], extra=extra).decode().strip() != tree:
            raise ResolveError("The rebuilt proposal does not match the validated tree")
        # Dates come from the reviewed commit, so the same proposal always yields the same commit.
        when = _git(repo, ["show", "-s", "--format=%ct", head]).decode().strip()
        identity = {
            "GIT_AUTHOR_NAME": _BOT_NAME,
            "GIT_AUTHOR_EMAIL": _BOT_EMAIL,
            "GIT_COMMITTER_NAME": _BOT_NAME,
            "GIT_COMMITTER_EMAIL": _BOT_EMAIL,
            "GIT_AUTHOR_DATE": f"{when} +0000",
            "GIT_COMMITTER_DATE": f"{when} +0000",
        }
        commit = (
            _git(
                repo,
                ["commit-tree", tree, "-p", head, "-F", "-"],
                data=message.encode(),
                extra={**extra, **identity},
            )
            .decode()
            .strip()
        )
        if not _SHA.fullmatch(commit):
            raise ResolveError("Git did not produce a valid fix commit")
        if not push:
            return commit
        env = {
            key: os.environ[key]
            for key in ("PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "HOME", "USERPROFILE")
            if key in os.environ
        }
        env.update({key: value for key, value in tls.tool_env().items() if key in _NETWORK_ENV})
        settings = [
            ("credential.helper", ""),
            ("protocol.allow", "never"),
            ("protocol.https.allow", "always"),
            ("http.followRedirects", "false"),
            ("core.hooksPath", os.devnull),
            ("core.fsmonitor", "false"),
            (f"http.{canonical['clone_url']}.extraHeader", f"Authorization: {git_header}"),
        ]
        env.update(
            {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_CONFIG_COUNT": str(len(settings)),
                **extra,
            }
        )
        for index, (key, value) in enumerate(settings):
            env[f"GIT_CONFIG_KEY_{index}"], env[f"GIT_CONFIG_VALUE_{index}"] = key, value
        env = with_program_search(env)
        try:
            result = subprocess.run(
                [
                    "git",
                    "--no-pager",
                    "-C",
                    str(repo),
                    "push",
                    "--no-verify",
                    "--porcelain",
                    "--",
                    canonical["clone_url"],
                    f"{commit}:refs/heads/{source}",
                ],
                capture_output=True,
                timeout=180,
                check=False,
                env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ResolveError(
                "Pushing the fix branch to GitLab did not complete; inspect the repository before retrying"
            ) from exc
        if result.returncode:
            # Git diagnostics can echo URLs and headers; report only the classification.
            denied = re.search(
                rb"(?i)HTTP 40[13]|authentication|permission|denied|not allowed",
                result.stderr or b"",
            )
            raise ResolveError(
                "GitLab rejected the fix branch push; the token needs the write_repository scope and Developer access"
                if denied
                else "Pushing the fix branch to GitLab failed; check protected branches, push rules and connectivity"
            )
        return commit


def publish(
    avit,
    verdict,
    repo: Path,
    canonical: dict,
    patch: str,
    head: str,
    changes: list,
    tree: str,
    avit_label: str,
) -> dict:
    instance = canonical["organization"]
    token, _source = gitlab_login.load(instance, group=canonical["project"])
    if not token:
        setup = setup_instruction(
            gitlab_scm.SPEC,
            gitlab_login.login_hint(instance),
            "with a token that has the api and write_repository scopes",
        )
        raise ResolveError(f"No GitLab token is saved for {instance}; {setup}")
    if token in patch or token in json.dumps(changes):
        raise ResolveError("The proposed fix contains the GitLab credential")
    api = _Project(canonical, token)
    api.identify()
    target = canonical["branch"]
    if api.head(target) != head:
        raise ResolveError(
            "The target branch changed since review; review its current revision before opening a fix merge request"
        )
    fingerprint = hashlib.sha256(f"refs/heads/{target}\n{head}\n{patch}".encode()).hexdigest()[:16]
    source = f"threatlint/{avit.lower()}-{fingerprint}"
    summary = _summary(verdict.get("title", ""))
    message = f"Propose remediation for {avit}\n\n{summary}\n"
    git_header = gitlab_login.authorization(token, git=True)
    expected = _commit_and_push(
        repo, patch, head, tree, message, canonical, git_header, source, push=False
    )
    existing = api.head(source)
    if existing and existing != expected:
        raise ResolveError(
            "The existing fix branch differs from the reviewed proposal; it was not overwritten"
        )
    open_requests = api.merge_requests(source, target)
    if len(open_requests) > 1:
        raise ResolveError(
            "GitLab returned more than one open fix merge request for the same branches"
        )
    if not existing:
        pushed = _commit_and_push(
            repo, patch, head, tree, message, canonical, git_header, source, push=True
        )
        if pushed != expected or api.head(source) != expected:
            raise ResolveError(
                "GitLab did not confirm the proposed fix commit; inspect the fix branch before retrying"
            )
    result = {
        "status": "existing" if open_requests else "created",
        "branch": source,
        "draft": False,
        "reviewers": [],
        "unresolved_reviewers": [],
    }
    if open_requests:
        number, url = api.describe(open_requests[0], source, target)
        result.update(
            number=number,
            url=url,
            draft=open_requests[0].get("draft") is True,
            reason="Existing fix merge request reused",
        )
        return result
    me = api.me()
    picked, names, unresolved = [], {}, []
    for name, mail, _sha in recent_authors(repo, head, changes):
        if len(picked) >= _MAX_REVIEWERS:
            break
        if _AUTOMATION.search(f"{name} {mail}"):
            continue
        found = api.reviewer(name, mail, me)
        if found and found not in picked:
            picked.append(found)
            names[found] = name
        elif not found:
            unresolved.append(name)
    description = (
        f"{summary}. This merge request proposes the source fix from the Threatlint review of {avit_label}.\n\n"
        f"Reviewed target: `{target}` at `{head}`.\n"
        f"Changed files: {', '.join('`' + change['item']['path'].lstrip('/') + '`' for change in changes)}.\n\n"
        "Validation: the proposed diff applies cleanly to the reviewed revision. "
        "Application and regression tests: NOT RUN. Human review and CI validation are required before merge."
    )
    title = f"Fix {avit}: {summary}"
    try:
        merge_request = api.create(source, target, title, description, picked)
    except _HttpFailure as exc:
        if exc.status not in (400, 422) or not picked:
            raise
        # A reviewer GitLab will not accept must not block the fix merge request.
        merge_request = api.create(source, target, title, description, [])
        unresolved, names = unresolved + list(names.values()), {}
    number, url = api.describe(merge_request, source, target)
    if names and isinstance(merge_request.get("reviewers"), list):
        # GitLab Free keeps one reviewer; report only the reviewers the merge request actually has.
        kept = {user.get("id") for user in merge_request["reviewers"] if isinstance(user, dict)}
        unresolved += [name for user_id, name in names.items() if user_id not in kept]
        names = {user_id: name for user_id, name in names.items() if user_id in kept}
    result.update(
        number=number, url=url, reviewers=list(names.values()), unresolved_reviewers=unresolved
    )
    result["reason"] = f"Merge request opened with the proposed fix; {notice(result)}"
    return result
