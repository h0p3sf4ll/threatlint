"""Publish a validated AVIT proposal as a Bitbucket Cloud or Bitbucket Data Center pull request.

The verified tree is rebuilt in a temporary object store from the reviewed commit and the proposal, committed
deterministically (same proposal, same commit), and pushed to one `threatlint/<avit>-<fingerprint>` branch with a
header scoped to the clone URL. The checkout, its refs and its configuration are never changed. One published PR is
opened (or reused) against the reviewed branch, asking the developers who last changed the files to review it.
Nothing is approved or merged.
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

from . import bitbucket_login, tls
from .kernel import transport
from .kernel.program_search import with_program_search
from .scm import bitbucket as bitbucket_scm
from .scm.spec import setup_instruction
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


def _request(
    url: str,
    authorization: str,
    *,
    body=None,
    missing_ok: bool = False,
    text: bool = False,
    label: str = "Bitbucket",
):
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
            raise ResolveError(f"{label} returned an oversized response")
        if text:
            return data.decode("utf-8", "replace").strip()
        result = json.loads(data)
    except urllib.error.HTTPError as exc:
        if missing_ok and body is None and exc.code == 404:
            return None
        raise _HttpFailure(
            exc.code,
            f"{label} PR operation failed (HTTP {exc.code}); check the token's repository write "
            "and pull request permissions",
        ) from None
    except (urllib.error.URLError, TimeoutError, ValueError):
        raise ResolveError(
            f"{label} PR operation failed; check connectivity and the saved Bitbucket token"
        ) from None
    if not isinstance(result, dict):
        raise ResolveError(f"{label} returned an unreadable PR response")
    return result


class _HttpFailure(ResolveError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class _Cloud:
    label = "Bitbucket Cloud"

    def __init__(self, canonical: dict, token: str, email: str):
        quote = lambda value: urllib.parse.quote(value, safe="")
        self.base = f"{bitbucket_login.CLOUD_API}/2.0/repositories/{quote(canonical['organization'])}/{quote(canonical['name'])}"
        self.auth = bitbucket_login.authorization("bitbucket", token, email)
        self.web = canonical["web_url"]

    def head(self, branch: str) -> str:
        data = _request(
            f"{self.base}/refs/branches/{urllib.parse.quote(branch, safe='/')}",
            self.auth,
            missing_ok=True,
            label=self.label,
        )
        commit = ((data or {}).get("target") or {}).get("hash", "") if data else ""
        if data and (data.get("name") != branch or not _SHA.fullmatch(commit or "")):
            raise ResolveError("Bitbucket Cloud returned an invalid branch revision")
        return commit

    def pulls(self, source: str, target: str) -> list[dict]:
        query = urllib.parse.urlencode(
            [
                ("q", f'source.branch.name="{source}" AND destination.branch.name="{target}"'),
                *[("state", state) for state in ("OPEN", "MERGED", "DECLINED", "SUPERSEDED")],
                ("pagelen", "50"),
            ]
        )
        values = _request(f"{self.base}/pullrequests?{query}", self.auth, label=self.label).get(
            "values"
        )
        if not isinstance(values, list) or any(not isinstance(pull, dict) for pull in values):
            raise ResolveError("Bitbucket Cloud did not return an unambiguous fix PR lookup")
        return [
            pull
            for pull in values
            if ((pull.get("source") or {}).get("branch") or {}).get("name") == source
            and ((pull.get("destination") or {}).get("branch") or {}).get("name") == target
        ]

    def reviewer(self, sha: str, me: str) -> object | None:
        author = (
            _request(f"{self.base}/commit/{sha}", self.auth, missing_ok=True, label=self.label)
            or {}
        ).get("author") or {}
        uuid = (author.get("user") or {}).get("uuid")
        return {"uuid": uuid} if isinstance(uuid, str) and uuid and uuid != me else None

    def me(self) -> str:
        try:
            return str(
                (
                    _request(f"{bitbucket_login.CLOUD_API}/2.0/user", self.auth, label=self.label)
                    or {}
                ).get("uuid")
                or ""
            )
        except ResolveError:
            return ""  # Access tokens may not read /user; Bitbucket then rejects a self-review, handled below.

    def create(
        self, source: str, target: str, title: str, description: str, reviewers: list
    ) -> dict:
        return _request(
            f"{self.base}/pullrequests",
            self.auth,
            label=self.label,
            body={
                "title": title,
                "description": description,
                "close_source_branch": False,
                "source": {"branch": {"name": source}},
                "destination": {"branch": {"name": target}},
                "reviewers": reviewers,
            },
        )

    def describe(self, pull: dict, source: str, target: str) -> tuple[int, str]:
        number = pull.get("id")
        if (
            type(number) is not int
            or number < 1
            or ((pull.get("source") or {}).get("branch") or {}).get("name") != source
            or ((pull.get("destination") or {}).get("branch") or {}).get("name") != target
        ):
            raise ResolveError(
                "Bitbucket Cloud returned a PR for unexpected branches; inspect the fix branch before retrying"
            )
        return number, f"{self.web}/pull-requests/{number}"


class _Server:
    label = "Bitbucket Data Center"

    def __init__(self, canonical: dict, token: str):
        quote = lambda value: urllib.parse.quote(value, safe="")
        key, slug = canonical["project"], canonical["name"]
        owner = f"users/{quote(key[1:])}" if key.startswith("~") else f"projects/{quote(key)}"
        self.root = canonical["organization"]
        self.base = f"{self.root}/rest/api/1.0/{owner}/repos/{quote(slug)}"
        self.repository = {"slug": slug, "project": {"key": key}}
        self.auth = bitbucket_login.authorization("bitbucket-server", token)
        self.web = canonical["web_url"]

    def head(self, branch: str) -> str:
        values = _request(
            f"{self.base}/branches?filterText={urllib.parse.quote(branch)}&limit=100",
            self.auth,
            label=self.label,
        ).get("values")
        if not isinstance(values, list):
            raise ResolveError("Bitbucket Data Center did not return readable branches")
        found = [
            ref.get("latestCommit", "")
            for ref in values
            if isinstance(ref, dict) and ref.get("id") == f"refs/heads/{branch}"
        ]
        if len(found) > 1 or (found and not _SHA.fullmatch(found[0] or "")):
            raise ResolveError("Bitbucket Data Center returned an invalid branch revision")
        return found[0] if found else ""

    def pulls(self, source: str, target: str) -> list[dict]:
        values = _request(
            f"{self.base}/pull-requests?state=ALL&direction=OUTGOING&limit=100&at={urllib.parse.quote(f'refs/heads/{source}')}",
            self.auth,
            label=self.label,
        ).get("values")
        if not isinstance(values, list) or any(not isinstance(pull, dict) for pull in values):
            raise ResolveError("Bitbucket Data Center did not return an unambiguous fix PR lookup")
        return [
            pull
            for pull in values
            if (pull.get("fromRef") or {}).get("id") == f"refs/heads/{source}"
            and (pull.get("toRef") or {}).get("id") == f"refs/heads/{target}"
        ]

    def reviewer(self, sha: str, me: str) -> object | None:
        author = (
            _request(f"{self.base}/commits/{sha}", self.auth, missing_ok=True, label=self.label)
            or {}
        ).get("author") or {}
        name = (
            author.get("name") if author.get("slug") else None
        )  # Only authors linked to a Bitbucket user have a slug.
        return {"user": {"name": name}} if isinstance(name, str) and name and name != me else None

    def me(self) -> str:
        try:
            return _request(
                f"{self.root}/plugins/servlet/applinks/whoami",
                self.auth,
                text=True,
                label=self.label,
            )
        except ResolveError:
            return ""

    def create(
        self, source: str, target: str, title: str, description: str, reviewers: list
    ) -> dict:
        return _request(
            f"{self.base}/pull-requests",
            self.auth,
            label=self.label,
            body={
                "title": title,
                "description": description,
                "state": "OPEN",
                "open": True,
                "closed": False,
                "fromRef": {"id": f"refs/heads/{source}", "repository": self.repository},
                "toRef": {"id": f"refs/heads/{target}", "repository": self.repository},
                "reviewers": reviewers,
            },
        )

    def describe(self, pull: dict, source: str, target: str) -> tuple[int, str]:
        number = pull.get("id")
        if (
            type(number) is not int
            or number < 1
            or (pull.get("fromRef") or {}).get("id") != f"refs/heads/{source}"
            or (pull.get("toRef") or {}).get("id") != f"refs/heads/{target}"
        ):
            raise ResolveError(
                "Bitbucket Data Center returned a PR for unexpected branches; inspect the fix branch before retrying"
            )
        return number, f"{self.web}/pull-requests/{number}/overview"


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
    with tempfile.TemporaryDirectory(prefix="threatlint-bitbucket-fix-") as temporary:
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
                "Pushing the fix branch to Bitbucket did not complete; inspect the repository before retrying"
            ) from exc
        if result.returncode:
            # Git diagnostics can echo URLs and headers; report only the classification.
            denied = re.search(
                rb"(?i)HTTP 40[13]|authentication|permission|denied", result.stderr or b""
            )
            raise ResolveError(
                "Bitbucket rejected the fix branch push; the token needs repository write access"
                if denied
                else "Pushing the fix branch to Bitbucket failed; check branch restrictions and connectivity"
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
    provider = canonical["scm"]
    token, email, _source = (
        bitbucket_login.load(provider, workspace=canonical["organization"])
        if provider == "bitbucket"
        else bitbucket_login.load(provider, base_url=canonical["organization"])
    )
    if not token:
        # The adapters' own login hint, as the checkout shows it: never a ready-to-run command for a server that
        # only the ticket names.
        spec = bitbucket_scm.CLOUD if provider == "bitbucket" else bitbucket_scm.SERVER
        setup = setup_instruction(
            spec, spec.login_hint(canonical["organization"]), "with write access"
        )
        hint = bitbucket_login.environment_hint(provider, base_url=canonical["organization"])
        raise ResolveError(
            f"No Bitbucket token is saved for this repository; {setup}"
            + (f". {hint}" if hint else "")
        )
    if token in patch or token in json.dumps(changes):
        raise ResolveError("The proposed fix contains the Bitbucket credential")
    api = _Cloud(canonical, token, email) if provider == "bitbucket" else _Server(canonical, token)
    target = canonical["branch"]
    if api.head(target) != head:
        raise ResolveError(
            "The target branch changed since review; review its current revision before opening a fix PR"
        )
    fingerprint = hashlib.sha256(f"refs/heads/{target}\n{head}\n{patch}".encode()).hexdigest()[:16]
    source = f"threatlint/{avit.lower()}-{fingerprint}"
    summary = _summary(verdict.get("title", ""))
    message = f"Propose remediation for {avit}\n\n{summary}\n"
    git_header = bitbucket_login.authorization(provider, token, email, git=True)
    expected = _commit_and_push(
        repo, patch, head, tree, message, canonical, git_header, source, push=False
    )
    existing = api.head(source)
    if existing and existing != expected:
        raise ResolveError(
            "The existing fix branch differs from the reviewed proposal; it was not overwritten"
        )
    pulls = api.pulls(source, target)
    if len(pulls) > 1:
        raise ResolveError(f"{api.label} returned more than one fix PR for the same branches")
    if not existing:
        pushed = _commit_and_push(
            repo, patch, head, tree, message, canonical, git_header, source, push=True
        )
        if pushed != expected or api.head(source) != expected:
            raise ResolveError(
                f"{api.label} did not confirm the proposed fix commit; inspect the fix branch before retrying"
            )
    result = {
        "status": "existing" if pulls else "created",
        "branch": source,
        "draft": False,
        "reviewers": [],
        "unresolved_reviewers": [],
    }
    if pulls:
        number, url = api.describe(pulls[0], source, target)
        result.update(number=number, url=url, reason="Existing fix PR reused")
        return result
    me = api.me()
    authors = recent_authors(repo, head, changes)
    picked, names, unresolved = [], [], []
    for name, mail, sha in authors:
        if len(picked) >= _MAX_REVIEWERS:
            break
        if _AUTOMATION.search(f"{name} {mail}"):
            continue
        found = api.reviewer(sha, me)
        if found and found not in picked:
            picked.append(found)
            names.append(name)
        elif not found:
            unresolved.append(name)
    description = (
        f"{summary}. This PR proposes the source fix from the Threatlint review of {avit_label}.\n\n"
        f"Reviewed target: `{target}` at `{head}`.\n"
        f"Changed files: {', '.join('`' + change['item']['path'].lstrip('/') + '`' for change in changes)}.\n\n"
        "Validation: the proposed diff applies cleanly to the reviewed revision. "
        "Application and regression tests: NOT RUN. Human review and CI validation are required before merge."
    )
    title = f"Fix {avit}: {summary}"
    try:
        pull = api.create(source, target, title, description, picked)
    except _HttpFailure as exc:
        if exc.status != 400 or not picked:
            raise
        # A reviewer the server will not accept (for example the token's own user) must not block the fix PR.
        pull = api.create(source, target, title, description, [])
        unresolved, names = unresolved + names, []
    number, url = api.describe(pull, source, target)
    result.update(number=number, url=url, reviewers=names, unresolved_reviewers=unresolved)
    result["reason"] = f"PR opened with the proposed fix; {notice(result)}"
    return result
