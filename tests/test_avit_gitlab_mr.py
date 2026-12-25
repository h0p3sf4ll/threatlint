"""GitLab fix merge requests: a real temporary Git repository, a fake GitLab API, and an intercepted push."""

import base64
import subprocess
import urllib.parse
from pathlib import Path

import pytest

from threatlint import avit_gitlab_mr as gm, avit_pr
from threatlint.avit_report import ResolveError

AVIT = "AVIT0000000123456"
VULNERABLE = b"query = f\"SELECT * FROM t WHERE id = '{value}'\"\n"
PATCH = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-query = f"SELECT * FROM t WHERE id = '{value}'"
+query = "SELECT * FROM t WHERE id = ?"
"""
VERDICT = {"disposition": "TRUE POSITIVE", "title": "Bind the identifier instead of formatting SQL"}
TOKEN = "gltest-synthetic-write-token"
CLOUD = {
    "scm": "gitlab",
    "clone_url": "https://gitlab.com/acme/platform/store.git",
    "web_url": "https://gitlab.com/acme/platform/store",
    "branch": "main",
    "name": "store",
    "organization": "https://gitlab.com",
    "project": "acme/platform",
}
SELF = "https://gitlab.corp.example/gitlab"
MANAGED = {
    "scm": "gitlab",
    "clone_url": f"{SELF}/pay/billing.git",
    "web_url": f"{SELF}/pay/billing",
    "branch": "develop",
    "name": "billing",
    "organization": SELF,
    "project": "pay",
}


def _repo(
    tmp_path: Path,
    clone_url: str,
    branch: str = "main",
    history=(("Dana Dev", "dana@example.test", VULNERABLE),),
) -> tuple[Path, str]:
    repo = tmp_path / "checkout"
    repo.mkdir()
    run = lambda *args, **env: subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env={
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "HOME": str(tmp_path),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            **env,
        },
    )
    run("init", "-q", "-b", branch)
    for name, email, content in history:
        (repo / "app.py").write_bytes(content)
        run("add", "app.py")
        run(
            "commit",
            "-q",
            "-m",
            f"change by {name}",
            GIT_AUTHOR_NAME=name,
            GIT_AUTHOR_EMAIL=email,
            GIT_COMMITTER_NAME=name,
            GIT_COMMITTER_EMAIL=email,
        )
    run("remote", "add", "origin", clone_url)
    return repo, run("rev-parse", "HEAD").stdout.decode().strip()


@pytest.fixture
def pushes(monkeypatch):
    calls, real = [], subprocess.run

    def fake(command, *args, **kwargs):
        if "push" in command:
            calls.append({"command": command, "env": kwargs.get("env", {})})
            return subprocess.CompletedProcess(command, 0, b"", b"")
        return real(command, *args, **kwargs)

    monkeypatch.setattr(gm.subprocess, "run", fake)
    return calls


def _api(monkeypatch, routes):
    requests = []

    def fake(url, authorization, *, body=None, missing_ok=False):
        requests.append((url, authorization, body))
        for prefix, answer in sorted(routes.items(), key=lambda item: -len(item[0])):
            if url.startswith(prefix):
                value = answer(url, body) if callable(answer) else answer
                if isinstance(value, Exception):
                    raise value
                if value is None and not missing_ok:
                    raise AssertionError(f"404 without missing_ok for {url}")
                return value
        raise AssertionError(f"unexpected request {url}")

    monkeypatch.setattr(gm, "_request", fake)
    return requests


def _expected(repo, canonical, head, tree):
    return gm._commit_and_push(
        repo,
        PATCH,
        head,
        tree,
        f"Propose remediation for {AVIT}\n\n{VERDICT['title']}\n",
        canonical,
        "unused",
        "unused",
        push=False,
    )


def _search(url):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["search"][0]


def test_gitlab_com_pushes_one_deterministic_commit_and_opens_a_reviewed_merge_request(
    tmp_path, monkeypatch, pushes
):
    history = (
        ("Dana Dev", "dana@example.test", b"query = 1\n"),
        ("Eli Dev", "eli@example.test", VULNERABLE),
    )
    repo, head = _repo(tmp_path, CLOUD["clone_url"], history=history)
    changes, tree = avit_pr._prepare(repo, PATCH, head)
    monkeypatch.setattr(
        gm.gitlab_login,
        "load",
        lambda base, **_: (TOKEN, "test") if base == "https://gitlab.com" else ("", ""),
    )
    api, base = "https://gitlab.com/api/v4", "https://gitlab.com/api/v4/projects/11"
    expected = _expected(repo, CLOUD, head, tree)

    def users(url, _body):
        return {
            "eli@example.test": [
                {"id": 43, "username": "eli", "name": "Eli Dev", "state": "active"}
            ],
            "dana@example.test": [],
            "Dana Dev": [
                {"id": 42, "username": "dana", "name": "Dana Dev", "state": "active"},
                {"id": 99, "username": "dana2", "name": "Dana Developer", "state": "active"},
            ],
        }[_search(url)]

    def source_head(url, _body):
        name = urllib.parse.unquote(url.split("/repository/branches/")[1])
        return {"name": name, "commit": {"id": expected}} if pushes else None

    requests = _api(
        monkeypatch,
        {
            f"{api}/projects/acme%2Fplatform%2Fstore": {
                "id": 11,
                "path_with_namespace": "acme/platform/store",
            },
            f"{base}/repository/branches/main": {"name": "main", "commit": {"id": head}},
            f"{base}/repository/branches/threatlint%2F": source_head,
            f"{base}/merge_requests?": [],
            f"{api}/user": {"id": 1, "username": "project_11_bot"},
            f"{base}/users?": users,
            # GitLab Free keeps one reviewer: the merge request comes back with the first only.
            f"{base}/merge_requests": lambda _u, body: {
                "iid": 7,
                "project_id": 11,
                "source_branch": body["source_branch"],
                "target_branch": body["target_branch"],
                "reviewers": [{"id": 43}],
            },
        },
    )
    result = gm.publish(AVIT, VERDICT, repo, CLOUD, PATCH, head, changes, tree, AVIT)
    assert (
        result["status"] == "created"
        and result["url"] == "https://gitlab.com/acme/platform/store/-/merge_requests/7"
    )
    assert result["number"] == 7 and result["branch"].startswith(f"threatlint/{AVIT.lower()}-")
    assert result["reviewers"] == ["Eli Dev"] and result["unresolved_reviewers"] == ["Dana Dev"]
    [push] = pushes
    assert (
        push["command"][-1] == f"{expected}:refs/heads/{result['branch']}"
        and push["command"][-2] == CLOUD["clone_url"]
    )
    header = "Authorization: Basic " + base64.b64encode(f"oauth2:{TOKEN}".encode()).decode()
    assert (
        push["env"]["GIT_CONFIG_KEY_6"] == f"http.{CLOUD['clone_url']}.extraHeader"
        and push["env"]["GIT_CONFIG_VALUE_6"] == header
    )
    assert TOKEN not in " ".join(push["command"])
    [created] = [body for _url, _auth, body in requests if body]
    assert (
        created["reviewer_ids"] == [43, 42]
        and created["remove_source_branch"] is True
        and created["target_branch"] == "main"
    )
    assert {auth for _url, auth, _body in requests} == {f"Bearer {TOKEN}"}
    assert all(url.startswith(api + "/") for url, _auth, _body in requests)
    # The checkout is untouched: no new refs, no new objects in its own store.
    assert (
        subprocess.run(
            ["git", "-C", str(repo), "status", "--porcelain"], capture_output=True
        ).stdout
        == b""
    )
    assert (
        subprocess.run(
            ["git", "-C", str(repo), "cat-file", "-e", expected], capture_output=True
        ).returncode
        != 0
    )


def test_gitlab_refuses_a_moved_target_branch(tmp_path, monkeypatch, pushes):
    repo, head = _repo(tmp_path, CLOUD["clone_url"])
    changes, tree = avit_pr._prepare(repo, PATCH, head)
    monkeypatch.setattr(gm.gitlab_login, "load", lambda base, **_: (TOKEN, "test"))
    _api(
        monkeypatch,
        {
            "https://gitlab.com/api/v4/projects/acme%2Fplatform%2Fstore": {
                "id": 11,
                "path_with_namespace": "acme/platform/store",
            },
            "https://gitlab.com/api/v4/projects/11/repository/branches/main": {
                "name": "main",
                "commit": {"id": "f" * 40},
            },
        },
    )
    with pytest.raises(ResolveError, match="changed since review"):
        gm.publish(AVIT, VERDICT, repo, CLOUD, PATCH, head, changes, tree, AVIT)
    assert pushes == []


def test_gitlab_refuses_a_project_it_cannot_identify(tmp_path, monkeypatch, pushes):
    monkeypatch.setattr(gm.gitlab_login, "load", lambda base, **_: (TOKEN, "test"))
    _api(
        monkeypatch,
        {
            "https://gitlab.com/api/v4/projects/acme%2Fplatform%2Fstore": {
                "id": 11,
                "path_with_namespace": "other/store",
            }
        },
    )
    with pytest.raises(ResolveError, match="did not identify"):
        gm.publish(AVIT, VERDICT, tmp_path, CLOUD, PATCH, "a" * 40, [], "", AVIT)
    assert pushes == []


def test_self_managed_retries_without_a_rejected_reviewer(tmp_path, monkeypatch, pushes):
    repo, head = _repo(tmp_path, MANAGED["clone_url"], branch="develop")
    changes, tree = avit_pr._prepare(repo, PATCH, head)
    monkeypatch.setattr(
        gm.gitlab_login, "load", lambda base, **_: (TOKEN, "test") if base == SELF else ("", "")
    )
    api, base = f"{SELF}/api/v4", f"{SELF}/api/v4/projects/5"
    expected = _expected(repo, MANAGED, head, tree)
    attempts = []

    def create(_url, body):
        attempts.append(body.get("reviewer_ids"))
        if body.get("reviewer_ids"):
            return gm._HttpFailure(422, "reviewer rejected")
        return {
            "iid": 12,
            "project_id": 5,
            "source_branch": body["source_branch"],
            "target_branch": body["target_branch"],
            "reviewers": [],
        }

    _api(
        monkeypatch,
        {
            f"{api}/projects/pay%2Fbilling": {"id": 5, "path_with_namespace": "pay/billing"},
            f"{base}/repository/branches/develop": {"name": "develop", "commit": {"id": head}},
            f"{base}/repository/branches/threatlint%2F": lambda url, _b: (
                {
                    "name": urllib.parse.unquote(url.split("/repository/branches/")[1]),
                    "commit": {"id": expected},
                }
                if pushes
                else None
            ),
            f"{base}/merge_requests?": [],
            f"{api}/user": gm._HttpFailure(403, "insufficient scope"),
            f"{base}/users?": lambda url, _b: (
                [{"id": 8, "username": "dana", "name": "Dana Dev", "state": "active"}]
                if _search(url) == "dana@example.test"
                else []
            ),
            f"{base}/merge_requests": create,
        },
    )
    result = gm.publish(AVIT, VERDICT, repo, MANAGED, PATCH, head, changes, tree, AVIT)
    assert attempts == [[8], None]
    assert result["url"] == f"{SELF}/pay/billing/-/merge_requests/12"
    assert result["reviewers"] == [] and result["unresolved_reviewers"] == ["Dana Dev"]
    header = "Authorization: Basic " + base64.b64encode(f"oauth2:{TOKEN}".encode()).decode()
    assert pushes[0]["env"]["GIT_CONFIG_KEY_6"] == f"http.{MANAGED['clone_url']}.extraHeader"
    assert pushes[0]["env"]["GIT_CONFIG_VALUE_6"] == header


def test_an_open_merge_request_for_the_same_branches_is_reused(tmp_path, monkeypatch, pushes):
    repo, head = _repo(tmp_path, CLOUD["clone_url"])
    changes, tree = avit_pr._prepare(repo, PATCH, head)
    monkeypatch.setattr(gm.gitlab_login, "load", lambda base, **_: (TOKEN, "test"))
    base = "https://gitlab.com/api/v4/projects/11"
    expected = _expected(repo, CLOUD, head, tree)

    def lookup(url, _body):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        assert query["state"] == ["opened"] and query["target_branch"] == ["main"]
        source = query["source_branch"][0]
        return [
            {
                "iid": 3,
                "project_id": 11,
                "source_project_id": 11,
                "target_project_id": 11,
                "source_branch": source,
                "target_branch": "main",
            },
            {
                "iid": 4,
                "project_id": 11,
                "source_project_id": 99,
                "target_project_id": 11,
                "source_branch": source,
                "target_branch": "main",
            },
        ]  # a fork's merge request is not ours

    _api(
        monkeypatch,
        {
            "https://gitlab.com/api/v4/projects/acme%2Fplatform%2Fstore": {
                "id": 11,
                "path_with_namespace": "acme/platform/store",
            },
            f"{base}/repository/branches/main": {"name": "main", "commit": {"id": head}},
            f"{base}/repository/branches/threatlint%2F": lambda url, _b: {
                "name": urllib.parse.unquote(url.split("/repository/branches/")[1]),
                "commit": {"id": expected},
            },
            f"{base}/merge_requests?": lookup,
            f"{base}/merge_requests": lambda *_a: pytest.fail(
                "an open merge request is reused, not duplicated"
            ),
        },
    )
    result = gm.publish(AVIT, VERDICT, repo, CLOUD, PATCH, head, changes, tree, AVIT)
    assert (
        result["status"] == "existing"
        and result["number"] == 3
        and result["reason"] == "Existing fix merge request reused"
    )
    assert (
        result["url"] == "https://gitlab.com/acme/platform/store/-/merge_requests/3"
        and pushes == []
    )


def test_a_different_existing_fix_branch_is_never_overwritten(tmp_path, monkeypatch, pushes):
    repo, head = _repo(tmp_path, CLOUD["clone_url"])
    changes, tree = avit_pr._prepare(repo, PATCH, head)
    monkeypatch.setattr(gm.gitlab_login, "load", lambda base, **_: (TOKEN, "test"))
    base = "https://gitlab.com/api/v4/projects/11"
    _api(
        monkeypatch,
        {
            "https://gitlab.com/api/v4/projects/acme%2Fplatform%2Fstore": {
                "id": 11,
                "path_with_namespace": "acme/platform/store",
            },
            f"{base}/repository/branches/main": {"name": "main", "commit": {"id": head}},
            f"{base}/repository/branches/threatlint%2F": lambda url, _b: {
                "name": urllib.parse.unquote(url.split("/repository/branches/")[1]),
                "commit": {"id": "e" * 40},
            },
        },
    )
    with pytest.raises(ResolveError, match="not overwritten"):
        gm.publish(AVIT, VERDICT, repo, CLOUD, PATCH, head, changes, tree, AVIT)
    assert pushes == []


@pytest.mark.parametrize(
    "canonical, hint",
    [
        (CLOUD, "`threatlint gitlab login`"),
        (MANAGED, f"`threatlint gitlab login --base-url {SELF}`"),
    ],
)
def test_a_missing_gitlab_token_names_the_login_command(tmp_path, monkeypatch, canonical, hint):
    # A private profile, and the operator's own instance in THREATLINT_GITLAB_URL: the configured server.
    home = tmp_path / "profile"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    monkeypatch.delenv(gm.gitlab_login.ENV_TOKEN, raising=False)
    monkeypatch.setenv(gm.gitlab_login.ENV_URL, SELF)
    monkeypatch.setattr(gm.gitlab_login, "load", lambda base, **_: ("", ""))
    with pytest.raises(ResolveError, match="write_repository") as error:
        gm.publish(AVIT, VERDICT, tmp_path, canonical, PATCH, "a" * 40, [], "", AVIT)
    assert hint in str(error.value)


def test_fix_prs_dispatch_gitlab_targets_to_merge_requests(tmp_path, monkeypatch):
    from test_avit_pr import AVIT as REVIEWED, SOURCE, confirmed_report, git

    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-b", "develop")
    git(repo, "config", "user.name", "Fixture")
    git(repo, "config", "user.email", "fixture@example.test")
    (repo / "app.py").write_bytes(SOURCE.encode("utf-8"))
    git(repo, "add", "app.py")
    git(repo, "commit", "-m", "fixture")
    git(repo, "remote", "add", "origin", MANAGED["clone_url"])
    seen = {}
    monkeypatch.setattr(
        gm,
        "publish",
        lambda avit, verdict, repo_, canonical, *rest: (
            seen.update(avit=avit, canonical=canonical)
            or {"status": "created", "url": f"{SELF}/pay/billing/-/merge_requests/1"}
        ),
    )
    target = {key: MANAGED[key] for key in ("scm", "organization", "project", "name", "branch")}
    result = avit_pr.create_fix_pr(REVIEWED, confirmed_report(), str(repo), target)
    assert result["status"] == "created" and seen["avit"] == REVIEWED
    assert seen["canonical"] == MANAGED
