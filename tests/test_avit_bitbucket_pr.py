"""Bitbucket fix PRs: a real temporary Git repository, a fake Bitbucket API, and an intercepted push."""

import subprocess
from pathlib import Path

import pytest

from threatlint import avit_bitbucket_pr as bb, avit_pr
from threatlint.avit_report import ResolveError

AVIT = "AVIT0000000123456"
PATCH = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1 +1 @@
-query = f"SELECT * FROM t WHERE id = '{value}'"
+query = "SELECT * FROM t WHERE id = ?"
"""
VERDICT = {"disposition": "TRUE POSITIVE", "title": "Bind the identifier instead of formatting SQL"}


def _repo(tmp_path: Path, clone_url: str) -> tuple[Path, str]:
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
    run("init", "-q", "-b", "main")
    (repo / "app.py").write_bytes(b"query = f\"SELECT * FROM t WHERE id = '{value}'\"\n")
    run("add", "app.py")
    run(
        "commit",
        "-q",
        "-m",
        "init",
        GIT_AUTHOR_NAME="Dana Dev",
        GIT_AUTHOR_EMAIL="dana@example.test",
        GIT_COMMITTER_NAME="Dana Dev",
        GIT_COMMITTER_EMAIL="dana@example.test",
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

    monkeypatch.setattr(bb.subprocess, "run", fake)
    return calls


def _api(monkeypatch, routes):
    requests = []

    def fake(url, authorization, *, body=None, missing_ok=False, text=False, label="Bitbucket"):
        requests.append((url, authorization, body))
        for prefix, answer in sorted(routes.items(), key=lambda item: -len(item[0])):
            if url.startswith(prefix):
                value = answer(url, body) if callable(answer) else answer
                if isinstance(value, Exception):
                    raise value
                if value is None and missing_ok:
                    return None
                return value
        raise AssertionError(f"unexpected request {url}")

    monkeypatch.setattr(bb, "_request", fake)
    return requests


def test_bitbucket_cloud_pushes_one_deterministic_commit_and_opens_a_reviewed_pr(
    tmp_path, monkeypatch, pushes
):
    canonical = {
        "scm": "bitbucket",
        "clone_url": "https://bitbucket.org/acme/store.git",
        "web_url": "https://bitbucket.org/acme/store",
        "branch": "main",
        "name": "store",
        "organization": "acme",
        "project": "",
    }
    repo, head = _repo(tmp_path, canonical["clone_url"])
    changes, tree = avit_pr._prepare(repo, PATCH, head)
    monkeypatch.setattr(
        bb.bitbucket_login,
        "load",
        lambda *a, **k: ("bb-synthetic-write-token", "bot@example.test", "test"),
    )
    base = "https://api.bitbucket.org/2.0/repositories/acme/store"
    state = {"pushed": ""}
    expected = bb._commit_and_push(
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

    def source_head(url, _body):
        return (
            {"name": url.split("/refs/branches/")[1], "target": {"hash": expected}}
            if pushes
            else None
        )

    requests = _api(
        monkeypatch,
        {
            f"{base}/refs/branches/main": {"name": "main", "target": {"hash": head}},
            f"{base}/refs/branches/threatlint/": source_head,
            f"{base}/pullrequests?": {"values": []},
            "https://api.bitbucket.org/2.0/user": {"uuid": "{bot}"},
            f"{base}/commit/": {"author": {"user": {"uuid": "{dana}"}}},
            f"{base}/pullrequests": lambda _u, body: {
                "id": 7,
                "source": body["source"],
                "destination": body["destination"],
            },
        },
    )
    result = bb.publish(AVIT, VERDICT, repo, canonical, PATCH, head, changes, tree, AVIT)
    assert (
        result["status"] == "created"
        and result["url"] == "https://bitbucket.org/acme/store/pull-requests/7"
    )
    assert result["reviewers"] == ["Dana Dev"] and result["branch"].startswith(
        f"threatlint/{AVIT.lower()}-"
    )
    [push] = pushes
    assert (
        push["command"][-1] == f"{expected}:refs/heads/{result['branch']}"
        and push["command"][-2] == canonical["clone_url"]
    )
    headers = [
        value
        for key, value in push["env"].items()
        if key.startswith("GIT_CONFIG_VALUE_") and value.startswith("Authorization:")
    ]
    assert headers and "bb-synthetic-write-token" not in " ".join(push["command"])
    created = [body for url, _auth, body in requests if body]
    assert created[0]["reviewers"] == [{"uuid": "{dana}"}] and created[0]["destination"] == {
        "branch": {"name": "main"}
    }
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


def test_bitbucket_refuses_a_moved_target_branch(tmp_path, monkeypatch, pushes):
    canonical = {
        "scm": "bitbucket",
        "clone_url": "https://bitbucket.org/acme/store.git",
        "web_url": "https://bitbucket.org/acme/store",
        "branch": "main",
        "name": "store",
        "organization": "acme",
        "project": "",
    }
    repo, head = _repo(tmp_path, canonical["clone_url"])
    changes, tree = avit_pr._prepare(repo, PATCH, head)
    monkeypatch.setattr(
        bb.bitbucket_login, "load", lambda *a, **k: ("bb-synthetic-write-token", "", "test")
    )
    _api(
        monkeypatch,
        {
            "https://api.bitbucket.org/2.0/repositories/acme/store/refs/branches/main": {
                "name": "main",
                "target": {"hash": "f" * 40},
            }
        },
    )
    with pytest.raises(ResolveError, match="changed since review"):
        bb.publish(AVIT, VERDICT, repo, canonical, PATCH, head, changes, tree, AVIT)
    assert pushes == []


def test_bitbucket_data_center_retries_without_a_rejected_reviewer(tmp_path, monkeypatch, pushes):
    base_url = "https://bitbucket.corp.example/bb"
    canonical = {
        "scm": "bitbucket-server",
        "clone_url": f"{base_url}/scm/pay/billing.git",
        "web_url": f"{base_url}/projects/PAY/repos/billing",
        "branch": "develop",
        "name": "billing",
        "organization": base_url,
        "project": "PAY",
    }
    repo, head = _repo(tmp_path, canonical["clone_url"])
    changes, tree = avit_pr._prepare(repo, PATCH, head)
    monkeypatch.setattr(
        bb.bitbucket_login, "load", lambda *a, **k: ("dc-synthetic-write-token", "", "test")
    )
    api = f"{base_url}/rest/api/1.0/projects/PAY/repos/billing"
    expected = bb._commit_and_push(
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
    attempts = []

    def branches(url, _body):
        if "filterText=develop" in url:
            return {"values": [{"id": "refs/heads/develop", "latestCommit": head}]}
        name = url.split("filterText=")[1].split("&")[0].replace("%2F", "/")
        return {
            "values": [{"id": f"refs/heads/{name}", "latestCommit": expected}] if pushes else []
        }

    def create(_url, body):
        attempts.append(body["reviewers"])
        if body["reviewers"]:
            return bb._HttpFailure(400, "reviewer rejected")
        return {"id": 12, "fromRef": body["fromRef"], "toRef": body["toRef"]}

    _api(
        monkeypatch,
        {
            f"{api}/branches?": branches,
            f"{api}/pull-requests?": {"values": []},
            f"{base_url}/plugins/servlet/applinks/whoami": "svc-threatlint",
            f"{api}/commits/": {"author": {"name": "dana", "slug": "dana"}},
            f"{api}/pull-requests": create,
        },
    )
    result = bb.publish(AVIT, VERDICT, repo, canonical, PATCH, head, changes, tree, AVIT)
    assert attempts == [[{"user": {"name": "dana"}}], []]
    assert result["url"] == f"{base_url}/projects/PAY/repos/billing/pull-requests/12/overview"
    assert result["reviewers"] == [] and result["unresolved_reviewers"] == ["Dana Dev"]
    assert any(
        value == "Authorization: Bearer dc-synthetic-write-token"
        for value in pushes[0]["env"].values()
    )


def test_a_missing_bitbucket_token_names_the_login_command(tmp_path, monkeypatch):
    canonical = {
        "scm": "bitbucket",
        "clone_url": "https://bitbucket.org/acme/store.git",
        "web_url": "https://bitbucket.org/acme/store",
        "branch": "main",
        "name": "store",
        "organization": "acme",
        "project": "",
    }
    monkeypatch.setattr(bb.bitbucket_login, "load", lambda *a, **k: ("", "", ""))
    with pytest.raises(ResolveError, match="threatlint bitbucket login --workspace acme"):
        bb.publish(AVIT, VERDICT, tmp_path, canonical, PATCH, "a" * 40, [], "", AVIT)
