"""Publish a bounded reviewer proposal as an Azure DevOps, GitHub or Bitbucket pull request, or a GitLab merge request.

The reviewer remains read-only. This host workflow proves the diff against an
isolated Git index, then uses the configured credential for one branch and one
published (not draft) PR, so branch-policy reviewers and CODEOWNERS are notified.
It also requests review from the developers who most recently changed the files.
It never modifies the checkout, runs repository code, approves, or merges a PR.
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
from pathlib import Path, PurePosixPath
from types import MappingProxyType

from . import servicenow as sn, tls
from .kernel import secret_box, transport
from .kernel.program_search import with_program_search
from .avit_redaction import KNOWN_TOKENS, token_matches
from .avit_report import ResolveError, verdict_for
from .finding_review import _structure, is_conservative, report_fields
from .scm import handoff

_MAX_PATCH = 256 * 1024
_MAX_FILE = 1024 * 1024
_MAX_FILES = 20
_SHA = re.compile(r"[a-f0-9]{40}")
# Credential shapes a fix patch, a changed file or a PR title may never contain; mask_secrets also hides them from
# the evidence follow-up prompt. A match is masked from its only group on, or whole without one, so an authorization
# scheme or XML tag stays readable. Each pattern searches the whole text: one that began at a name's or a tag's start
# would miss a name that directly follows another pattern's match. (?>...) reads such a name or tag once.
_SECRETS = (
    re.compile(
        KNOWN_TOKENS + r"|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"
        # Authorization: Bearer <token> or SSWS <Okta API token>, with a digit so prose ("Bearer authentication") is not.
        r"|(?i:\b(?:bearer|basic|ssws)[ \t]+)((?=[A-Za-z0-9._~+/=-]*[0-9])[A-Za-z0-9._~+/=-]{16,})"
    ),
    # db_password = "...", with a name of any length.
    re.compile(
        r"(?<![\w.-])(?>[\w.-]*?((?:password|passwd|secret|token|api[_-]?key|connection[_-]?string)))[\w.-]*+[\"']?"
        r"\s*[:=]\s*[\"'][A-Za-z0-9+/=._~-]{16,}[\"']",
        re.I,
    ),
    # <password>…</password>, <con:clientSecret>…, <stringProp name="password">…: a credential-named XML element's text.
    re.compile(
        r"(?:<[\w.:-]{0,64}(?:password|passwd|secret|token|api[_-]?key|credential)[\w.:-]{0,64}(?:\s[^<>]*)?"
        r"|(?<![^<>])(?>[^<>]*?\b(?:name|key)\s*=\s*[\"'][\w.-]{0,64}"
        r"(?:password|passwd|secret|token|api[_-]?key|credential)[\w.-]{0,64}[\"'])[^<>]*+)>"
        r"([^<>\s${}]{8,})(?=<)",
        re.I,
    ),
)
# A diff that removes a hardcoded credential must repeat it on its removed lines, which the reviewer may never
# write, and removing it from HEAD leaves it in Git history: a confirmed Secrets finding gets no source-fix PR.
SECRETS_FIX_SKIPPED = (
    "A confirmed Secrets finding is remediated by revoking and rotating the credential, loading it from a "
    "secret store, and removing it from source and Git history; no automatic fix PR is prepared because "
    "its patch would have to reproduce the credential"
)
# A Secrets true positive's Proposed Fix is rotation, never code that repeats the credential. The headless runner's
# first prompt, the evidence follow-up, and the Workbench's reviewGuidance (web/lib/avit-review-policy.cjs, which
# must carry these texts word for word) all use them in place of the before/after fix-code instruction.
SECRETS_EVIDENCE = (
    "For a supported TRUE POSITIVE, include Evidence with checkout file:line references, the credential's key "
    "name and type, and an exposure assessment, writing the value itself as [REDACTED]. If the evidence is "
    "inconclusive, name the exact Blocking Evidence and Resolution Plan."
)
SECRETS_REMEDIATION = (
    "This is a Secrets finding. For a TRUE POSITIVE, Threatlint prepares no source patch or fix PR: the "
    "remediation is rotation. Under **Proposed Fix**, give the steps for this credential: revoke and rotate it "
    "with its issuer, load the replacement at runtime from a secret store or a CI/CD secret variable, and remove "
    "the value from source and from Git history. Never write before/after code or a diff that contains the "
    "credential, any part of it, or a look-alike value; if code helps, show only how the replacement is loaded, "
    "by environment-variable or secret name, with a placeholder in place of any value."
)


def mask_secrets(text: str) -> str:
    """Replace each _SECRETS match with [REDACTED], keeping a matched scheme word or XML tag in front of it."""

    masked, read = "", 0
    for start, end in sorted(
        (match.start(match.lastindex or 0), match.end())
        for pattern in _SECRETS
        for match in token_matches(pattern, text)
    ):
        if start >= read:
            masked += text[read:start] + "[REDACTED]"
        read = max(read, end)
    return masked + text[read:]


def _has_secret(text: str) -> bool:
    return any(any(token_matches(pattern, text)) for pattern in _SECRETS)


def _skip(reason: str) -> dict:
    return {"status": "skipped", "reason": reason}


def _summary(value: str) -> str:
    raw = str(value or "")
    text = " ".join(re.sub(r"[\x00-\x1f\x7f`*<>\[\]]", " ", raw).split())[:140]
    # The raw value too: an XML credential element is only recognizable before its brackets are removed.
    if (
        not text
        or _has_secret(raw)
        or _has_secret(text)
        or re.search(r"[A-Za-z0-9_+/.=-]{24,}", text)
    ):
        return "Remediate the reviewed security finding"
    return text


def _git(
    repo: Path,
    args: list[str],
    *,
    data: bytes | None = None,
    extra: dict | None = None,
    allow_failure: bool = False,
) -> bytes:
    # Do not pass AWS, PAT, provider, or user Git configuration to child processes.
    env = {
        key: os.environ[key]
        for key in ("PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP")
        if key in os.environ
    }
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_NO_LAZY_FETCH": "1",
        }
    )
    env.update(extra or {})
    env = with_program_search(env)
    command = [
        "git",
        "--no-pager",
        "-C",
        str(repo),
        "-c",
        "core.fsmonitor=false",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        f"core.attributesFile={os.devnull}",
        *args,
    ]
    try:
        result = subprocess.run(
            command, input=data, capture_output=True, timeout=30, check=False, env=env
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ResolveError("Could not validate the proposed fix with Git") from exc
    if result.returncode and not allow_failure:
        # Git diagnostics can echo source lines or repository credentials.
        raise ResolveError(
            "The proposed fix could not be validated against the clean reviewed checkout"
        )
    return result.stdout


def _patch(report: str) -> str:
    markers = list(
        re.finditer(
            r"(?im)^ {0,3}(?:[-*+][ \t]+)?(?:\*\*Proposed fix patch(?:\*\*[ \t]*:|[ \t]*:\*\*)"
            r"|#{2,6}[ \t]+Proposed fix patch[ \t]*:?)[ \t]*$",
            _structure(report),
        )
    )
    if not markers:
        return ""
    if len(markers) != 1:
        raise ResolveError("The report needs exactly one complete Proposed fix patch diff block")
    match = re.match(
        r"\n[ \t]*(?P<fence>`{3,}|~{3,})diff[ \t]*\n(?P<patch>.*?)^(?P=fence)[ \t]*$",
        report[markers[0].end() :],
        re.M | re.S,
    )
    if not match:
        raise ResolveError("The report needs exactly one complete Proposed fix patch diff block")
    patch = match["patch"]
    if not patch.strip() or len(patch.encode()) > _MAX_PATCH or "\x00" in patch:
        raise ResolveError("The proposed fix patch is empty, binary, or too large")
    if _has_secret(patch) or "[REDACTED]" in patch:
        raise ResolveError(
            "The proposed fix contains credential-like or redacted content; prepare a safe patch manually"
        )
    return patch


def _path(value: str, repo: Path) -> str:
    path = PurePosixPath(value)
    if (
        not value
        or path.is_absolute()
        or str(path) != value
        or "\\" in value
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
        or any(
            part in (".", "..")
            or part.casefold()
            in (".git", ".gitmodules", ".gitattributes", ".gitconfig", ".lfsconfig")
            for part in path.parts
        )
    ):
        raise ResolveError("The proposed fix contains an unsupported file path")
    current = repo
    for part in path.parts:
        current /= part
        if current.is_symlink():
            raise ResolveError("The proposed fix cannot touch symlinks")
    if not current.resolve().is_relative_to(repo):
        raise ResolveError("The proposed fix escapes the reviewed checkout")
    return value


def _prepare(repo: Path, patch: str, head: str) -> tuple[list[dict], str]:
    headers = re.findall(r"(?m)^diff --git a/(.+) b/\1$", patch)
    if not headers or len(headers) > _MAX_FILES or len(headers) != len(set(headers)):
        raise ResolveError("The proposed fix must contain 1–20 distinct regular-file diffs")
    if len(headers) != len(re.findall(r"(?m)^diff --git ", patch)):
        raise ResolveError("The proposed fix cannot rename files or use quoted paths")
    paths = {_path(value, repo) for value in headers}
    if re.search(r"(?m)^(?:old mode|new mode|rename |copy |GIT binary patch|Binary files)", patch):
        raise ResolveError("Binary, rename, copy, and file-mode changes are not supported")
    for mode in re.findall(r"(?m)^(?:new file mode|deleted file mode) (\d+)$", patch):
        if mode != "100644":
            raise ResolveError(
                "The proposed fix can only add or delete regular non-executable files"
            )
    for value in re.findall(r"(?m)^(?:---|\+\+\+) (.+)$", patch):
        if value != "/dev/null" and (
            value[:2] not in ("a/", "b/") or _path(value[2:], repo) not in paths
        ):
            raise ResolveError("The proposed fix has inconsistent file headers")
    with tempfile.TemporaryDirectory(prefix="threatlint-fix-") as temporary:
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
            ["apply", "--cached", "--check", "--whitespace=nowarn", "-"],
            data=patch.encode(),
            extra=extra,
        )
        _git(
            repo,
            ["apply", "--cached", "--whitespace=nowarn", "-"],
            data=patch.encode(),
            extra=extra,
        )
        changed = (
            _git(
                repo,
                [
                    "diff",
                    "--cached",
                    "--name-status",
                    "--no-renames",
                    "--no-ext-diff",
                    "--no-textconv",
                    "-z",
                    head,
                    "--",
                ],
                extra=extra,
            )
            .decode()
            .split("\x00")[:-1]
        )
        if len(changed) % 2 or not changed or len(changed) // 2 > _MAX_FILES:
            raise ResolveError("The proposed fix produced no valid file changes")
        changes = []
        for action, value in zip(changed[::2], changed[1::2]):
            if action not in ("A", "M", "D") or _path(value, repo) not in paths:
                raise ResolveError("The proposed fix produced unsupported file changes")
            old = _git(repo, ["ls-tree", head, "--", value]).decode().split()
            new = _git(repo, ["ls-files", "--stage", "--", value], extra=extra).decode().split()
            if (
                (old and old[0] not in ("100644", "100755"))
                or (new and new[0] not in ("100644", "100755"))
                or (old and new and old[0] != new[0])
            ):
                raise ResolveError("The proposed fix cannot change file modes or non-regular files")
            change = {
                "changeType": {"A": "add", "M": "edit", "D": "delete"}[action],
                "item": {"path": "/" + value},
            }
            if action != "D":
                if int(_git(repo, ["cat-file", "-s", new[1]], extra=extra)) > _MAX_FILE:
                    raise ResolveError("A proposed fix file exceeds the 1 MiB limit")
                raw = _git(repo, ["cat-file", "blob", new[1]], extra=extra)
                try:
                    content = raw.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise ResolveError("The proposed fix requires UTF-8 text files") from exc
                if "\x00" in content or _has_secret(content):
                    raise ResolveError(
                        "The proposed fix contains binary or credential-like content"
                    )
                change["newContent"] = {"content": content, "contentType": "rawtext"}
            changes.append(change)
        tree = _git(repo, ["write-tree"], extra=extra).decode().strip()
        return changes, tree


_NoRedirect = transport.NoRedirect


def _request(
    base: str,
    authorization: str,
    path: str = "",
    *,
    params: dict | None = None,
    body: dict | None = None,
    method: str | None = None,
) -> dict:
    query = urllib.parse.urlencode({"api-version": "7.1", **(params or {})})
    encoded = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        f"{base}{path}?{query}",
        data=encoded,
        method=method,
        headers={
            "Authorization": authorization,
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    opener = transport.no_redirect_opener(tls.ssl_context())
    try:
        try:
            with opener.open(request, timeout=45) as response:
                data = response.read(2 * 1024 * 1024 + 1)
        except (urllib.error.URLError, TimeoutError) as exc:
            if body is not None or isinstance(exc, urllib.error.HTTPError):
                raise
            with opener.open(request, timeout=45) as response:  # one retry for a dropped read
                data = response.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ResolveError("Azure DevOps returned an oversized response")
        result = json.loads(data)
    except urllib.error.HTTPError as exc:
        raise ResolveError(
            f"Azure DevOps PR operation failed (HTTP {exc.code}); check the Azure DevOps connection's Code write and PR permissions"
        ) from None
    except (urllib.error.URLError, TimeoutError, ValueError):
        raise ResolveError(
            "Azure DevOps PR operation failed; check connectivity and the Azure DevOps connection's access"
        ) from None
    if not isinstance(result, dict):
        raise ResolveError("Azure DevOps returned an unreadable PR response")
    return result


_AUTOMATION = re.compile(
    r"(?i)\[bot\]|\bbot\b|no-?reply|automation|pipeline|build[-_. ]?service|svc[-_.]|threatlint"
)
_MAX_REVIEWERS = 3


def recent_authors(
    repo: Path, head: str, changes: list[dict], limit: int = _MAX_REVIEWERS * 2
) -> list[tuple[str, str, str]]:
    """(name, email, latest commit) of the people who most recently changed the files a fix touches; no bots.

    Files the fix adds have no history and contribute nothing.
    """
    paths = [change["item"]["path"].removeprefix("/") for change in changes]
    raw = _git(
        repo,
        ["log", "-n", "200", "--no-merges", "--format=%H%x00%an%x00%ae", head, "--", *paths],
        allow_failure=True,
    )
    authors, seen = [], set()
    for line in raw.decode("utf-8", "replace").splitlines():
        sha, _, rest = line.partition("\x00")
        name, _, email = rest.partition("\x00")
        key = email.strip().casefold()
        if (
            not _SHA.fullmatch(sha)
            or "@" not in key
            or key in seen
            or _AUTOMATION.search(name)
            or _AUTOMATION.search(email)
        ):
            continue
        seen.add(key)
        authors.append((name.strip() or email.strip(), email.strip(), sha))
        if len(authors) >= limit:
            break
    return authors


_IDENTITY = re.compile(
    r"[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}"
)


def _ado_identity(
    base: str, identities: str, authorization: str, email: str, sha: str
) -> tuple[str, str]:
    """(id, display name) of the account behind a commit, or ("", "").

    The account that pushed the commit is a real Azure DevOps identity even when the commit email is a vendor or
    personal address, and needs no extra PAT scope. Identity search by email is the fallback.
    """
    try:
        pusher = (_request(base, authorization, f"/commits/{sha}").get("push") or {}).get(
            "pushedBy"
        ) or {}
        if (
            isinstance(pusher.get("id"), str)
            and _IDENTITY.fullmatch(pusher["id"])
            and not _AUTOMATION.search(str(pusher.get("displayName", "")))
            and not _AUTOMATION.search(str(pusher.get("uniqueName", "")))
        ):
            return pusher["id"], str(pusher.get("displayName") or "")
    except ResolveError:
        pass
    try:
        rows = _request(
            identities,
            authorization,
            params={"searchFilter": "General", "filterValue": email, "queryMembership": "None"},
        ).get("value")
    except ResolveError:
        return "", ""
    rows = [
        row
        for row in rows or []
        if isinstance(row, dict) and row.get("isActive", True) is not False
    ]
    if len(rows) == 1 and isinstance(rows[0].get("id"), str) and _IDENTITY.fullmatch(rows[0]["id"]):
        return rows[0]["id"], str(rows[0].get("providerDisplayName") or "")
    return "", ""


def _branch_pushers(base: str, authorization: str, branch_ref: str) -> list[tuple[str, str]]:
    """(id, display name) of the people who most recently pushed to the target branch; no automation."""
    try:
        rows = _request(
            base,
            authorization,
            "/pushes",
            params={"searchCriteria.refName": branch_ref, "$top": 50},
        ).get("value")
    except ResolveError:
        return []
    pushers = []
    for row in rows if isinstance(rows, list) else []:
        user = (row.get("pushedBy") or {}) if isinstance(row, dict) else {}
        if (
            isinstance(user.get("id"), str)
            and _IDENTITY.fullmatch(user["id"])
            and user["id"] not in (item[0] for item in pushers)
            and not _AUTOMATION.search(str(user.get("displayName", "")))
            and not _AUTOMATION.search(str(user.get("uniqueName", "")))
        ):
            pushers.append((user["id"], str(user.get("displayName") or "")))
    return pushers


def _ado_reviewers(
    base: str,
    authorization: str,
    organization: str,
    number: int,
    authors: list[tuple[str, str, str]],
    creator: str,
    branch_ref: str = "",
) -> dict:
    """Add up to three recent authors as optional reviewers, which notifies them. Never fails the PR.

    An author who cannot be matched, or who can no longer see the repository, is listed. When no author could be
    added, the people who most recently pushed to the target branch are asked instead.
    """
    added, unresolved, ids = [], [], {creator.casefold()}
    identities = (
        f"https://vssps.dev.azure.com/{urllib.parse.quote(organization, safe='')}/_apis/identities"
    )

    def add(identity: str, label: str) -> bool:
        if identity.casefold() in ids:
            return False
        ids.add(identity.casefold())
        try:
            _request(
                base,
                authorization,
                f"/pullrequests/{number}/reviewers/{identity}",
                body={"vote": 0},
                method="PUT",
            )
        except ResolveError:
            return False
        added.append(label)
        return True

    for name, email, sha in authors:
        if len(added) >= _MAX_REVIEWERS:
            break
        identity, display = _ado_identity(base, identities, authorization, email, sha)
        if not identity or (identity.casefold() not in ids and not add(identity, display or name)):
            unresolved.append(name)
    if not added and branch_ref:
        for identity, display in _branch_pushers(base, authorization, branch_ref):
            if len(added) >= _MAX_REVIEWERS:
                break
            add(identity, display)
    return {"reviewers": added, "unresolved_reviewers": unresolved}


def notice(result: dict) -> str:
    """One line on who was asked to review a published fix PR."""
    reviewers = result.get("reviewers") or []
    text = (
        ("review requested from " + ", ".join(reviewers))
        if reviewers
        else "no recent author could be added as a reviewer"
    )
    if result.get("unresolved_reviewers"):
        text += "; could not request review from " + ", ".join(result["unresolved_reviewers"])
    return text + "; branch-policy reviewers and code owners are notified where configured"


def _ref(base: str, authorization: str, name: str) -> str:
    rows = _request(
        base, authorization, "/refs", params={"filter": name.removeprefix("refs/"), "$top": 100}
    ).get("value")
    if not isinstance(rows, list):
        raise ResolveError("Azure DevOps did not return readable branch references")
    found = [
        row.get("objectId", "") for row in rows if isinstance(row, dict) and row.get("name") == name
    ]
    if len(found) > 1 or (
        found and (not isinstance(found[0], str) or not _SHA.fullmatch(found[0]))
    ):
        raise ResolveError("Azure DevOps returned an invalid branch revision")
    return found[0] if found else ""


def create_fix_pr(
    avit: str, report: str, checkout: str, target: dict, *, profile=None, instance=""
) -> dict:
    """Create/reuse one published PR, or explain why this review has no publishable fix."""
    if not re.fullmatch(r"AVIT\d{7,15}", avit):
        raise ResolveError("A fix PR requires a valid AVIT number")
    verdict = verdict_for(report, avit)
    if verdict["disposition"] != "TRUE POSITIVE":
        return _skip("False positives do not require a source-fix PR")
    if target.get("kind") == "secrets":
        return _skip(SECRETS_FIX_SKIPPED)
    if is_conservative(verdict):
        return _skip(
            "The report marks this TRUE POSITIVE as unverified (conservative default); no automatic fix PR was opened"
        )
    originals = report_fields(report, "Original finding")
    if len(originals) != 1 or re.findall(
        r"(?i)(?<![A-Z0-9])AVIT\d{7,15}(?![A-Z0-9])", originals[0]
    ) != [avit]:
        return _skip("Automatic fix PRs require a report for this AVIT alone")
    if target.get("scm") not in (
        "azure-devops",
        "github",
        "bitbucket",
        "bitbucket-server",
        "gitlab",
    ):
        return _skip(
            "Automatic fix PRs support Azure DevOps, GitHub, Bitbucket and GitLab repositories"
        )
    if not target.get("branch") or target.get("branch_deleted"):
        return _skip("A fix PR requires the exact reviewed AVIT branch")
    repo = Path(checkout).resolve()
    if not (repo / ".git").is_dir() or (repo / ".git").is_symlink():
        return _skip("A fix PR requires a complete Git checkout")
    from .scm import registry

    # The gate above admits only registered providers; canonical_tool rebuilds the same origin.
    tool = registry.get(target["scm"]).canonical_tool
    canonical = sn.repository_target(
        {
            "scm_tool": tool,
            "organization": target.get("organization", ""),
            "project": target.get("project", ""),
            "repository": target.get("renamed_to") or target.get("name", ""),
            "branch": target["branch"],
        }
    )
    if _git(repo, ["remote", "get-url", "origin"]).decode().strip().removesuffix(
        ".git"
    ) != canonical["clone_url"].removesuffix(".git"):
        raise ResolveError("The checkout origin does not match the AVIT repository")
    target_ref = "refs/heads/" + canonical["branch"]
    if _git(repo, ["symbolic-ref", "HEAD"]).decode().strip() != target_ref:
        raise ResolveError("The checkout branch does not match the AVIT branch")
    # A local filter could execute repository code during status; fail before status.
    if _git(repo, ["config", "--get-regexp", r"^filter\."], allow_failure=True):
        raise ResolveError("A checkout with Git content filters requires manual PR preparation")
    if _git(repo, ["status", "--porcelain", "--untracked-files=all", "--ignore-submodules=all"]):
        raise ResolveError("The reviewed checkout must be clean before preparing a fix PR")
    head = _git(repo, ["rev-parse", "HEAD"]).decode().strip()
    if not _SHA.fullmatch(head):
        raise ResolveError("The reviewed checkout has an unsupported commit ID")
    from .avit_evidence import fix_evidence_issues, review_evidence

    evidence = review_evidence(avit, report, repo, target, verdict)
    issues = evidence.issues or fix_evidence_issues(report)
    if issues:
        return _skip("; ".join(issues))
    patch = _patch(report)
    if not patch:
        return _skip("The report has no concrete proposed fix patch")
    changes, tree = _prepare(repo, patch, head)
    avit_label = avit
    if instance:
        origin = sn.validate_instance_url(instance)
        uri = f"{sn.AVIT_TABLE}.do?sysparm_query=number={avit}"
        avit_label = f"[{avit}]({origin}/nav_to.do?uri={urllib.parse.quote(uri, safe='')})"
    publisher = _PUBLISHERS.get(canonical["scm"])
    if publisher is None:  # The gate above admits only providers with a publisher.
        raise ResolveError("No fix-PR publisher exists for this repository's SCM")
    try:
        return publisher(
            avit, verdict, repo, canonical, patch, head, changes, tree, avit_label, profile=profile
        )
    except (
        secret_box.SecretBoxError,
        handoff.HandoffError,
    ) as exc:  # fixed sentences that never hold a secret
        raise ResolveError(str(exc)) from None


def _publish_github(
    avit, verdict, repo, canonical, patch, head, changes, tree, avit_label, *, profile
) -> dict:
    from .avit_github_pr import publish

    return publish(avit, verdict, repo, canonical, patch, head, changes, tree, avit_label)


def _publish_bitbucket(
    avit, verdict, repo, canonical, patch, head, changes, tree, avit_label, *, profile
) -> dict:
    from .avit_bitbucket_pr import publish

    return publish(avit, verdict, repo, canonical, patch, head, changes, tree, avit_label)


def _publish_gitlab(
    avit, verdict, repo, canonical, patch, head, changes, tree, avit_label, *, profile
) -> dict:
    from .avit_gitlab_mr import publish

    return publish(avit, verdict, repo, canonical, patch, head, changes, tree, avit_label)


def _publish_azure_devops(
    avit, verdict, repo, canonical, patch, head, changes, tree, avit_label, *, profile
) -> dict:
    """Create or reuse the Azure DevOps fix PR over REST with the organization's PR identity (the Workbench
    connection, or the CLI's Parameter Store service account)."""
    target_ref = "refs/heads/" + canonical["branch"]
    from . import ado_login

    try:
        authorization, _source, secret = ado_login.authorization(
            canonical["organization"], profile, write=True
        )
    except ado_login.AdoLoginError as exc:
        raise ResolveError(str(exc)) from None
    if not authorization:
        raise ResolveError(
            handoff.missing(f"Azure DevOps organization {canonical['organization']}")
        )
    if secret in patch or secret in json.dumps(changes):
        raise ResolveError("The proposed fix contains the Azure DevOps credential")
    quote = lambda value: urllib.parse.quote(value, safe="")
    base = f"https://dev.azure.com/{quote(canonical['organization'])}/{quote(canonical['project'])}/_apis/git/repositories/{quote(canonical['name'])}"
    repository = _request(base, authorization)
    repo_id = repository.get("id")
    if not isinstance(repo_id, str) or not re.fullmatch(r"[a-fA-F0-9-]{36}", repo_id):
        raise ResolveError("Azure DevOps did not identify the target repository")
    if _ref(base, authorization, target_ref) != head:
        raise ResolveError(
            "The target branch changed since review; review its current revision before opening a fix PR"
        )
    fingerprint = hashlib.sha256(f"{target_ref}\n{head}\n{patch}".encode()).hexdigest()[:16]
    source_ref = f"refs/heads/threatlint/{avit.lower()}-{fingerprint}"
    pulls = _request(
        base,
        authorization,
        "/pullrequests",
        params={
            "searchCriteria.sourceRefName": source_ref,
            "searchCriteria.targetRefName": target_ref,
            "searchCriteria.status": "all",
            "$top": 100,
        },
    ).get("value")
    if (
        not isinstance(pulls, list)
        or len(pulls) > 1
        or any(not isinstance(pull, dict) for pull in pulls)
    ):
        raise ResolveError("Azure DevOps did not return an unambiguous fix PR lookup")
    branch_commit = _ref(base, authorization, source_ref)
    if branch_commit:
        commit = _request(base, authorization, f"/commits/{branch_commit}")
        if commit.get("parents") != [head] or commit.get("treeId") != tree:
            raise ResolveError(
                "The existing fix branch differs from the reviewed proposal; it was not overwritten"
            )
    if pulls:
        pull = pulls[0]
        if (
            not branch_commit
            or pull.get("sourceRefName") != source_ref
            or pull.get("targetRefName") != target_ref
            or (pull.get("repository") or {}).get("id") != repo_id
        ):
            raise ResolveError(
                "The existing fix PR does not match the reviewed repository and branches"
            )
    else:
        if not branch_commit:
            pushed = _request(
                base,
                authorization,
                "/pushes",
                body={
                    "refUpdates": [{"name": source_ref, "oldObjectId": "0" * 40}],
                    "commits": [
                        {
                            "parents": [head],
                            "comment": f"Propose remediation for {avit}",
                            "changes": changes,
                        }
                    ],
                },
            )
            commits = pushed.get("commits") or []
            refs = pushed.get("refUpdates") or []
            if (
                not isinstance(commits, list)
                or len(commits) != 1
                or not isinstance(commits[0], dict)
                or commits[0].get("treeId") != tree
                or commits[0].get("parents") != [head]
                or not isinstance(refs, list)
                or not any(
                    isinstance(ref, dict)
                    and ref.get("name") == source_ref
                    and ref.get("newObjectId") == commits[0].get("commitId")
                    for ref in refs
                )
            ):
                raise ResolveError(
                    "Azure DevOps did not confirm the proposed fix commit; inspect the fix branch before retrying"
                )
        summary = _summary(verdict.get("title", ""))
        description = (
            f"{summary}. This PR proposes the source fix from the Threatlint review of {avit_label}.\n\n"
            f"Reviewed target: `{canonical['branch']}` at `{head}`.\n"
            f"Changed files: {', '.join('`' + change['item']['path'] + '`' for change in changes)}.\n\n"
            "Validation: the proposed diff applies cleanly to the reviewed revision. "
            "Application and regression tests: NOT RUN. Human review and CI validation are required before merge."
        )
        pull = _request(
            base,
            authorization,
            "/pullrequests",
            body={
                "sourceRefName": source_ref,
                "targetRefName": target_ref,
                "title": f"Fix {avit}: {summary}",
                "description": description,
                "isDraft": False,
            },
        )
        if pull.get("isDraft") is not False:
            raise ResolveError(
                "Azure DevOps did not confirm a published PR; inspect the PR before retrying"
            )
    if (
        pull.get("sourceRefName") != source_ref
        or pull.get("targetRefName") != target_ref
        or (pull.get("repository") or {}).get("id") != repo_id
    ):
        raise ResolveError("Azure DevOps returned a PR for unexpected repository or branches")
    number = pull.get("pullRequestId")
    if type(number) is not int or number < 1:
        raise ResolveError(
            "Azure DevOps did not return a valid PR number; inspect the fix branch before retrying"
        )
    published = False
    if pulls and pull.get("isDraft") is True and pull.get("status") == "active":
        # Earlier Threatlint versions opened drafts, which notify no one; publish them now.
        pull = _request(
            base, authorization, f"/pullrequests/{number}", body={"isDraft": False}, method="PATCH"
        )
        if pull.get("isDraft") is not False:
            raise ResolveError(
                "Azure DevOps did not publish the existing draft fix PR; publish it manually"
            )
        published = True
    result = {
        "status": "existing" if pulls else "created",
        "url": f"{canonical['web_url']}/pullrequest/{number}",
        "number": number,
        "branch": source_ref.removeprefix("refs/heads/"),
        "draft": pull.get("isDraft") is True,
        "reviewers": [],
        "unresolved_reviewers": [],
    }
    if not pulls or published:
        creator = (pull.get("createdBy") or {}).get("id") or ""
        result.update(
            _ado_reviewers(
                base,
                authorization,
                canonical["organization"],
                number,
                recent_authors(repo, head, changes),
                creator,
                target_ref,
            )
        )
    lead = (
        "PR opened with the proposed fix"
        if not pulls
        else "Existing draft fix PR published"
        if published
        else "Existing fix PR reused"
    )
    result["reason"] = lead if pulls and not published else f"{lead}; {notice(result)}"
    return result


# Fix-PR publishers by scm id, each importing its module at call time so test patches apply. The literal gate
# in create_fix_pr admits exactly these providers; an id missing here is refused, never sent to another one.
_PUBLISHERS = MappingProxyType(
    {
        "azure-devops": _publish_azure_devops,
        "github": _publish_github,
        "bitbucket": _publish_bitbucket,
        "bitbucket-server": _publish_bitbucket,
        "gitlab": _publish_gitlab,
    }
)
