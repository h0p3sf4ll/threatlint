"""Feature: fix publishing keeps credentials, Git configuration and report text out of reach.

Characterization pins for avit_pr, avit_bitbucket_pr, avit_gitlab_mr and avit_github_pr. Every
scenario uses a real temporary Git repository, intercepted pushes and fake provider APIs.
"""

import base64
import hashlib
import os
import subprocess
import urllib.parse
from pathlib import Path

import pytest

from threatlint import ado_login, avit_bitbucket_pr as bb, avit_gitlab_mr as gm, avit_pr as pr
from threatlint import avit_github_pr as gh, github_repository, servicenow as sn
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
TITLE = "Bind the identifier instead of formatting SQL"
VERDICT = {"disposition": "TRUE POSITIVE", "title": TITLE}
TOKEN = "synthetic-publisher-write-token"
EMAIL = "bot@example.test"
REVIEWED_AT = "1700000000"
BOT = "Threatlint <threatlint@users.noreply.threatlint.dev>"
BITBUCKET = {
    "scm": "bitbucket",
    "clone_url": "https://bitbucket.org/acme/store.git",
    "web_url": "https://bitbucket.org/acme/store",
    "branch": "main",
    "name": "store",
    "organization": "acme",
    "project": "",
}
GITLAB = {
    "scm": "gitlab",
    "clone_url": "https://gitlab.com/acme/platform/store.git",
    "web_url": "https://gitlab.com/acme/platform/store",
    "branch": "main",
    "name": "store",
    "organization": "https://gitlab.com",
    "project": "acme/platform",
}
GITHUB = {
    "scm": "github",
    "clone_url": "https://github.com/acme/store.git",
    "web_url": "https://github.com/acme/store",
    "branch": "main",
    "name": "store",
    "organization": "acme",
    "project": "",
}
PROVIDERS = {"bitbucket": (bb, BITBUCKET), "gitlab": (gm, GITLAB)}
SETTINGS = {
    "credential.helper": "",
    "protocol.allow": "never",
    "protocol.https.allow": "always",
    "http.followRedirects": "false",
    "core.hooksPath": os.devnull,
    "core.fsmonitor": "false",
}


def _git_env(home: Path, **extra) -> dict:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for name in ("SYSTEMROOT", "WINDIR", "TMP", "TEMP"):
        if name in os.environ:
            env[name] = os.environ[name]
    env.update(extra)
    return env


def _run(repo: Path, *args, **extra) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env=_git_env(repo.parent, **extra),
    )
    return result.stdout.decode().strip()


def _reviewed_repo(tmp_path: Path, clone_url: str, content: bytes = VULNERABLE) -> tuple[Path, str]:
    """One commit by a human author; committer date and author date differ on purpose."""
    repo = tmp_path / "checkout"
    repo.mkdir()
    _run(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_bytes(content)
    _run(repo, "add", "app.py")
    _run(
        repo,
        "commit",
        "-q",
        "-m",
        "init",
        GIT_AUTHOR_NAME="Dana Dev",
        GIT_AUTHOR_EMAIL="dana@example.test",
        GIT_COMMITTER_NAME="Dana Dev",
        GIT_COMMITTER_EMAIL="dana@example.test",
        GIT_AUTHOR_DATE="1600000000 +0000",
        GIT_COMMITTER_DATE=f"{REVIEWED_AT} +0000",
    )
    _run(repo, "remote", "add", "origin", clone_url)
    return repo, _run(repo, "rev-parse", "HEAD")


def _commit_sha(tree: str, head: str, message: str) -> str:
    """The object ID Git must produce for the bot commit, computed without Git."""
    stamp = f"{BOT} {REVIEWED_AT} +0000"
    body = f"tree {tree}\nparent {head}\nauthor {stamp}\ncommitter {stamp}\n\n{message}".encode()
    return hashlib.sha1(b"commit %d\x00" % len(body) + body).hexdigest()


class _Pushes(list):
    outcome: dict


@pytest.fixture
def pushes(monkeypatch):
    """Intercept only `git push`; every other Git command runs for real."""
    calls, real = _Pushes(), subprocess.run
    outcome = {"returncode": 0, "stderr": b""}

    def fake(command, *args, **kwargs):
        if "push" in command:
            calls.append({"command": list(command), "env": dict(kwargs.get("env") or {})})
            return subprocess.CompletedProcess(
                command, outcome["returncode"], b"", outcome["stderr"]
            )
        return real(command, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake)
    calls.outcome = outcome
    return calls


def _config_pairs(env: dict) -> dict:
    count = int(env["GIT_CONFIG_COUNT"])
    return {
        env[f"GIT_CONFIG_KEY_{index}"]: env[f"GIT_CONFIG_VALUE_{index}"] for index in range(count)
    }


def _bitbucket_routes(head: str, pushes: list, requests: list):
    base = "https://api.bitbucket.org/2.0/repositories/acme/store"

    def fake(url, authorization, *, body=None, missing_ok=False, text=False, label="Bitbucket"):
        requests.append((url, authorization, body))
        if url == f"{base}/refs/branches/main":
            return {"name": "main", "target": {"hash": head}}
        if url.startswith(f"{base}/refs/branches/threatlint/"):
            if not pushes:
                return None
            name = url.split("/refs/branches/")[1]
            return {"name": name, "target": {"hash": pushes[-1]["command"][-1].split(":")[0]}}
        if url.startswith(f"{base}/pullrequests?"):
            return {"values": []}
        if url == "https://api.bitbucket.org/2.0/user":
            return {"uuid": "{bot}"}
        if url.startswith(f"{base}/commit/"):
            return {"author": {"user": {"uuid": "{dana}"}}}
        if url == f"{base}/pullrequests" and body is not None:
            return {"id": 7, "source": body["source"], "destination": body["destination"]}
        raise AssertionError(f"unexpected request {url}")

    return fake


def _gitlab_routes(head: str, pushes: list, requests: list):
    root = "https://gitlab.com/api/v4"
    base = f"{root}/projects/11"

    def fake(url, authorization, *, body=None, missing_ok=False):
        requests.append((url, authorization, body))
        if url == f"{root}/projects/acme%2Fplatform%2Fstore":
            return {"id": 11, "path_with_namespace": "acme/platform/store"}
        if url == f"{base}/repository/branches/main":
            return {"name": "main", "commit": {"id": head}}
        if url.startswith(f"{base}/repository/branches/threatlint%2F"):
            if not pushes:
                return None
            name = url.split("/repository/branches/")[1].replace("%2F", "/")
            return {"name": name, "commit": {"id": pushes[-1]["command"][-1].split(":")[0]}}
        if url.startswith(f"{base}/merge_requests?"):
            return []
        if url == f"{root}/user":
            return {"id": 1}
        if url.startswith(f"{base}/users?"):
            return []
        if url == f"{base}/merge_requests" and body is not None:
            return {
                "iid": 7,
                "project_id": 11,
                "source_branch": body["source_branch"],
                "target_branch": body["target_branch"],
            }
        raise AssertionError(f"unexpected request {url}")

    return fake


def _publish(provider, tmp_path, monkeypatch, pushes, verdict=VERDICT):
    module, canonical = PROVIDERS[provider]
    repo, head = _reviewed_repo(tmp_path, canonical["clone_url"])
    changes, tree = pr._prepare(repo, PATCH, head)
    requests = []
    if provider == "bitbucket":
        monkeypatch.setattr(bb.bitbucket_login, "load", lambda *a, **k: (TOKEN, EMAIL, "test"))
        monkeypatch.setattr(bb, "_request", _bitbucket_routes(head, pushes, requests))
    else:
        monkeypatch.setattr(gm.gitlab_login, "load", lambda base, **_: (TOKEN, "test"))
        monkeypatch.setattr(gm, "_request", _gitlab_routes(head, pushes, requests))
    result = module.publish(AVIT, verdict, repo, canonical, PATCH, head, changes, tree, AVIT)
    return result, requests, head, tree


@pytest.mark.parametrize("provider", sorted(PROVIDERS))
def test_given_a_validated_fix_when_the_branch_is_pushed_then_the_token_is_only_a_scoped_header(
    provider, tmp_path, monkeypatch, pushes
):
    module, canonical = PROVIDERS[provider]
    repo, head = _reviewed_repo(tmp_path, canonical["clone_url"])
    _changes, tree = pr._prepare(repo, PATCH, head)
    header = "Basic " + base64.b64encode(f"x-token-auth:{TOKEN}".encode()).decode()
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-aws-secret")
    monkeypatch.setenv("THREATLINT_ADO_PAT", "ambient-personal-pat")
    monkeypatch.setenv("GIT_ASKPASS", "ambient-askpass-helper")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.test:3128")
    source = f"threatlint/{AVIT.lower()}-0123456789abcdef"
    message = f"Propose remediation for {AVIT}\n\n{TITLE}\n"
    commit = module._commit_and_push(
        repo, PATCH, head, tree, message, canonical, header, source, push=True
    )
    [push] = pushes
    assert push["command"] == [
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
    ]
    scoped = f"http.{canonical['clone_url']}.extraHeader"
    assert _config_pairs(push["env"]) == {**SETTINGS, scoped: f"Authorization: {header}"}
    env = push["env"]
    assert (env["GIT_CONFIG_GLOBAL"], env["GIT_CONFIG_NOSYSTEM"]) == (os.devnull, "1")
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    for name in ("AWS_SECRET_ACCESS_KEY", "THREATLINT_ADO_PAT", "GIT_ASKPASS"):
        assert name not in env
    assert env["HTTPS_PROXY"] == "http://proxy.example.test:3128"
    # The env is an allow-list, so on Windows it carries the program-search variable itself.
    assert env.get("NoDefaultCurrentDirectoryInExePath") == ("1" if os.name == "nt" else None)
    argv = " ".join(push["command"])
    assert TOKEN not in argv and header not in argv


@pytest.mark.parametrize(
    "provider,stderr,message",
    [
        (
            "bitbucket",
            b"fatal: Authentication failed for 'https://x-token-auth:leaked-value@bitbucket.org/'",
            "Bitbucket rejected the fix branch push; the token needs repository write access",
        ),
        (
            "bitbucket",
            b"remote: branch restriction leaked-value",
            "Pushing the fix branch to Bitbucket failed; check branch restrictions "
            "and connectivity",
        ),
        (
            "gitlab",
            b"remote: HTTP 403 leaked-value",
            "GitLab rejected the fix branch push; the token needs the write_repository scope "
            "and Developer access",
        ),
        (
            "gitlab",
            b"remote: pre-receive hook declined leaked-value",
            "Pushing the fix branch to GitLab failed; check protected branches, push rules "
            "and connectivity",
        ),
        (
            "gitlab",
            b"remote: You are not allowed to push code to protected branches leaked-value",
            "GitLab rejected the fix branch push; the token needs the write_repository scope "
            "and Developer access",
        ),
        (
            "bitbucket",
            b"remote: You are not allowed to push code to protected branches leaked-value",
            "Pushing the fix branch to Bitbucket failed; check branch restrictions "
            "and connectivity",
        ),
    ],
)
def test_given_a_rejected_push_when_git_fails_then_only_a_classification_is_reported(
    provider, stderr, message, tmp_path, pushes
):
    module, canonical = PROVIDERS[provider]
    repo, head = _reviewed_repo(tmp_path, canonical["clone_url"])
    _changes, tree = pr._prepare(repo, PATCH, head)
    pushes.outcome.update(returncode=128, stderr=stderr)
    with pytest.raises(ResolveError) as error:
        module._commit_and_push(
            repo, PATCH, head, tree, "message\n", canonical, "Bearer x", "threatlint/x", push=True
        )
    assert str(error.value) == message
    assert "leaked-value" not in str(error.value)


@pytest.mark.parametrize("provider", sorted(PROVIDERS))
def test_given_a_reviewed_commit_when_a_fix_is_published_then_the_bot_commit_is_deterministic(
    provider, tmp_path, monkeypatch, pushes
):
    result, _requests, head, tree = _publish(provider, tmp_path, monkeypatch, pushes)
    # Bot identity, the reviewed commit's committer date and the fixed message decide the ID.
    expected = _commit_sha(tree, head, f"Propose remediation for {AVIT}\n\n{TITLE}\n")
    [push] = pushes
    assert push["command"][-1] == f"{expected}:refs/heads/{result['branch']}"
    fingerprint = hashlib.sha256(f"refs/heads/main\n{head}\n{PATCH}".encode()).hexdigest()[:16]
    assert result["branch"] == f"threatlint/{AVIT.lower()}-{fingerprint}"


@pytest.mark.parametrize("provider", sorted(PROVIDERS))
@pytest.mark.parametrize(
    "title,summary",
    [
        (
            "<script>alert(1)</script> use `bind` and [docs](x)\n**next**",
            "script alert(1) /script use bind and docs (x) next",
        ),
        ("Rotate ghp_" + "x" * 30 + " now", "Remediate the reviewed security finding"),
        ("Mask " + "A" * 30, "Remediate the reviewed security finding"),
    ],
)
def test_given_raw_report_text_when_a_fix_is_published_then_title_and_description_use_the_summary(
    provider, title, summary, tmp_path, monkeypatch, pushes
):
    verdict = {"disposition": "TRUE POSITIVE", "title": title}
    _result, requests, head, tree = _publish(provider, tmp_path, monkeypatch, pushes, verdict)
    [created] = [body for _url, _auth, body in requests if body is not None]
    assert created["title"] == f"Fix {AVIT}: {summary}"
    noun = "PR" if provider == "bitbucket" else "merge request"
    assert created["description"].startswith(
        f"{summary}. This {noun} proposes the source fix from the Threatlint review of {AVIT}.\n\n"
        f"Reviewed target: `main` at `{head}`.\nChanged files: `app.py`.\n\n"
    )
    assert title not in created["description"]
    expected = _commit_sha(tree, head, f"Propose remediation for {AVIT}\n\n{summary}\n")
    assert pushes[0]["command"][-1].startswith(f"{expected}:")


def _with_token_in_patch(repo: Path, head: str) -> tuple[str, list, str]:
    patch = PATCH.replace('= ?"', f'= ?"  # {TOKEN}')
    changes, tree = pr._prepare(repo, patch, head)
    return patch, changes, tree


@pytest.mark.parametrize(
    "provider,message",
    [
        ("bitbucket", "The proposed fix contains the Bitbucket credential"),
        ("gitlab", "The proposed fix contains the GitLab credential"),
    ],
)
def test_given_a_patch_holding_the_publishing_token_when_publishing_then_nothing_is_sent(
    provider, message, tmp_path, monkeypatch, pushes
):
    module, canonical = PROVIDERS[provider]
    repo, head = _reviewed_repo(tmp_path, canonical["clone_url"])
    patch, changes, tree = _with_token_in_patch(repo, head)
    if provider == "bitbucket":
        monkeypatch.setattr(bb.bitbucket_login, "load", lambda *a, **k: (TOKEN, "", "test"))
    else:
        monkeypatch.setattr(gm.gitlab_login, "load", lambda base, **_: (TOKEN, "test"))
    monkeypatch.setattr(module, "_request", lambda *a, **k: pytest.fail("no API call"))
    with pytest.raises(ResolveError) as error:
        module.publish(AVIT, VERDICT, repo, canonical, patch, head, changes, tree, AVIT)
    assert str(error.value) == message
    assert pushes == []


def test_given_a_patch_holding_the_github_token_when_publishing_then_nothing_is_sent(
    tmp_path, monkeypatch
):
    canonical = GITHUB
    repo, head = _reviewed_repo(tmp_path, canonical["clone_url"])
    patch, changes, tree = _with_token_in_patch(repo, head)
    endpoints = {"api_url": "https://api.github.com", "web_url": "https://github.com"}
    monkeypatch.setattr(github_repository, "endpoints", lambda *_: endpoints)
    monkeypatch.setattr(github_repository, "token", lambda *_: (TOKEN, "test"))
    monkeypatch.setattr(gh, "_request", lambda *a, **k: pytest.fail("no API call"))
    with pytest.raises(ResolveError, match="^The proposed fix contains the GitHub credential$"):
        gh.publish(AVIT, VERDICT, repo, canonical, patch, head, changes, tree, AVIT)


def _proposal(patch: str) -> str:
    return f"**Proposed fix patch**:\n```diff\n{patch}```\n"


@pytest.mark.parametrize(
    "secret",
    [
        "sk-" + "a" * 20,
        "ghp_" + "b" * 24,
        "github_pat_" + "c" * 24,
        "AKIA" + "D" * 16,
        "-----BEGIN RSA " + "PRIVATE KEY-----",
        'password = "' + "e" * 20 + '"',
        "api_key: '" + "f" * 20 + "'",
        'connection_string = "' + "g" * 20 + '"',
        'secret = "' + "h" * 20 + '"',
        "token: '" + "i" * 20 + "'",
        'passwd = "' + "j" * 20 + '"',
        "[REDACTED]",
    ],
)
def test_given_credential_like_patch_text_when_the_proposal_is_read_then_it_is_refused(secret):
    patch = PATCH.replace('= ?"', f'= ?"  # {secret}')
    with pytest.raises(ResolveError) as error:
        pr._patch(_proposal(patch))
    assert str(error.value) == (
        "The proposed fix contains credential-like or redacted content; "
        "prepare a safe patch manually"
    )


def test_given_a_secret_outside_the_hunk_when_the_fix_is_prepared_then_the_new_content_is_refused(
    tmp_path,
):
    secret = "AKIA" + "Q" * 16
    lines = [VULNERABLE.decode().rstrip("\n")] + [f"line_{n} = {n}" for n in range(2, 10)]
    content = "\n".join([*lines, f'key = "{secret}"']) + "\n"
    repo, head = _reviewed_repo(tmp_path, "https://example.test/r.git", content.encode())
    patch = (
        "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,4 +1,4 @@\n"
        f'-{lines[0]}\n+query = "SELECT * FROM t WHERE id = ?"\n'
        f" {lines[1]}\n {lines[2]}\n {lines[3]}\n"
    )
    assert secret not in patch and pr._patch(_proposal(patch)) == patch
    with pytest.raises(ResolveError, match="^The proposed fix contains binary or credential-like"):
        pr._prepare(repo, patch, head)


def test_given_hostile_parent_environment_when_avit_runs_git_then_only_allowlisted_values_pass(
    tmp_path, monkeypatch
):
    repo, head = _reviewed_repo(tmp_path, "https://example.test/r.git")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-aws-secret")
    monkeypatch.setenv("THREATLINT_ADO_PAT", "ambient-personal-pat")
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "not-a-repository"))
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=evil'")
    seen, real = [], subprocess.run

    def spy(command, *args, **kwargs):
        seen.append((list(command), dict(kwargs["env"])))
        return real(command, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy)
    # GIT_DIR from the parent would point Git elsewhere; the allowlist keeps it out.
    assert pr._git(repo, ["rev-parse", "HEAD"]).decode().strip() == head
    [(command, env)] = seen
    assert command[:10] == [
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
    ]
    fixed = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_NO_LAZY_FETCH": "1",
    }
    assert {key: env[key] for key in fixed} == fixed
    # On Windows the allow-list env also keeps the program-search variable (kernel/program_search.py).
    windows = {"NoDefaultCurrentDirectoryInExePath"} if os.name == "nt" else set()
    assert set(env) <= {"PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", *fixed, *windows}
    assert env.get("NoDefaultCurrentDirectoryInExePath") == ("1" if windows else None)


def test_given_a_failing_git_command_when_avit_runs_it_then_git_diagnostics_are_not_echoed(
    tmp_path,
):
    repo, _head = _reviewed_repo(tmp_path, "https://example.test/r.git")
    with pytest.raises(ResolveError) as error:
        pr._git(repo, ["rev-parse", "--verify", "refs/heads/leaky-diagnostic-value"])
    assert str(error.value) == (
        "The proposed fix could not be validated against the clean reviewed checkout"
    )
    assert "leaky-diagnostic-value" not in str(error.value)
    assert error.value.__cause__ is None


AVIT_ADO = "AVIT000000000000001"
ADO_TARGET = {
    "scm": "azure-devops",
    "organization": "contoso",
    "project": "Platform",
    "name": "api",
    "branch": "main",
}
ADO_ORIGIN = "https://dev.azure.com/contoso/Platform/_git/api"
ADO_PAT = "synthetic-service-account-pat-value"
ADO_SOURCE = b"def parse(value):\n    return eval(value)\n"
ADO_PATCH = """diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -1,2 +1,4 @@
+import ast
+
 def parse(value):
-    return eval(value)
+    return ast.literal_eval(value)
"""


def _confirmed_report(patch: str = ADO_PATCH) -> str:
    return (
        f"#### [FR-001] — Unsafe expression evaluation\n"
        f"**Original finding**: {AVIT_ADO}; rule; scanner; app.py:2\n"
        "**Disposition**: TRUE POSITIVE\n**Confidence**: CONFIRMED\n"
        "**Evidence**: `app.py:1-2` passes the caller's value to `eval(value)` "
        "without validation.\n"
        "**Exploit path**: The caller controls value, which reaches eval at app.py:2 "
        "without a guard.\n"
        "**Fix rationale**: Literal parsing accepts existing literals "
        "without evaluating expressions.\n"
        "**Regression assertions**: Accept a list literal and reject a function call. "
        "Tests NOT RUN.\n"
        "**Verified Safe Behavior**: Synthetic proof for the false-positive test only.\n"
        + _proposal(patch)
    )


@pytest.fixture
def ado_checkout(tmp_path):
    repo, _head = _reviewed_repo(tmp_path, ADO_ORIGIN, ADO_SOURCE)
    return repo


@pytest.fixture
def no_credentials(monkeypatch):
    lookups = []

    def refuse(*args, **kwargs):
        lookups.append(args)
        raise AssertionError("no credential lookup")

    monkeypatch.setattr(ado_login, "service_account_pat", refuse)
    monkeypatch.setattr(ado_login, "load", refuse)
    monkeypatch.setattr(pr, "_request", lambda *a, **k: pytest.fail("no network"))
    return lookups


def test_given_a_patch_holding_the_service_account_pat_when_publishing_then_no_request_is_made(
    ado_checkout, monkeypatch
):
    monkeypatch.setattr(
        ado_login, "service_account_pat", lambda organization, profile=None: (ADO_PAT, "test")
    )
    monkeypatch.setattr(pr, "_request", lambda *a, **k: pytest.fail("no network"))
    patch = ADO_PATCH.replace("+import ast\n", f"+import ast  # {ADO_PAT}\n")
    with pytest.raises(
        ResolveError, match="^The proposed fix contains the Azure DevOps credential$"
    ):
        pr.create_fix_pr(AVIT_ADO, _confirmed_report(patch), str(ado_checkout), ADO_TARGET)


@pytest.mark.parametrize(
    "change,message",
    [
        ("origin", "The checkout origin does not match the AVIT repository"),
        ("branch", "The checkout branch does not match the AVIT branch"),
        ("avit", "A fix PR requires a valid AVIT number"),
        ("filter", "A checkout with Git content filters requires manual PR preparation"),
        ("dirty", "The reviewed checkout must be clean before preparing a fix PR"),
    ],
)
def test_given_a_checkout_that_drifted_from_the_avit_when_publishing_then_no_credential_is_read(
    change, message, ado_checkout, monkeypatch, no_credentials
):
    monkeypatch.setattr(pr, "_prepare", lambda *a: pytest.fail("no patch preparation"))
    avit = AVIT_ADO
    if change == "origin":
        _run(ado_checkout, "remote", "set-url", "origin", ADO_ORIGIN.replace("/api", "/other"))
    elif change == "branch":
        _run(ado_checkout, "checkout", "-q", "-b", "elsewhere")
    elif change == "filter":
        # Configured only; the guard refuses before any status call could run it.
        _run(ado_checkout, "config", "filter.synthetic.clean", "synthetic-filter-command")
    elif change == "dirty":
        (ado_checkout / "app.py").write_bytes(ADO_SOURCE + b"# local edit\n")
    else:
        avit = "AVIT12"
    with pytest.raises(ResolveError) as error:
        pr.create_fix_pr(avit, _confirmed_report(), str(ado_checkout), ADO_TARGET)
    assert str(error.value) == message
    assert no_credentials == []


def test_given_an_unsafe_avit_organization_when_publishing_then_the_clone_url_is_never_built(
    ado_checkout, monkeypatch, no_credentials
):
    monkeypatch.setattr(pr, "_git", lambda *a, **k: pytest.fail("no Git before validation"))
    target = {**ADO_TARGET, "organization": "evil.example/x"}
    # The AVIT fields are re-validated by repository_target, which raises its own error type.
    with pytest.raises(sn.ServiceNowError, match="valid Organization Name"):
        pr.create_fix_pr(AVIT_ADO, _confirmed_report(), str(ado_checkout), target)
    assert no_credentials == []


class _Created(Exception):
    """Stops a publisher once the PR creation body has been captured."""


HOSTILE_TITLES = [
    (
        "<script>alert(1)</script> use `bind` and [docs](x) **next**",
        "script alert(1) /script use bind and docs (x) next",
    ),
    ("Rotate ghp_" + "x" * 30 + " now", "Remediate the reviewed security finding"),
    ("Mask " + "A" * 30, "Remediate the reviewed security finding"),
]
REPO_ID = "11111111-2222-3333-4444-555555555555"
FIX_COMMIT = "a" * 40


def _ado_routes(head: str, tree: str, created: list):
    def fake(base, pat, path="", *, params=None, body=None, method=None):
        if path == "":
            return {"id": REPO_ID}
        if path == "/refs":
            name = "refs/" + params["filter"]
            found = [{"name": name, "objectId": head}] if name == "refs/heads/main" else []
            return {"value": found}
        if path == "/pullrequests" and body is None:
            return {"value": []}
        if path == "/pushes" and body is not None:
            commit = {"commitId": FIX_COMMIT, "treeId": tree, "parents": [head]}
            ref = {"name": body["refUpdates"][0]["name"], "newObjectId": FIX_COMMIT}
            return {"commits": [commit], "refUpdates": [ref]}
        if path == "/pullrequests":
            created.append(body)
            raise _Created
        raise AssertionError(f"unexpected request {path}")

    return fake


@pytest.mark.parametrize("title,summary", HOSTILE_TITLES)
def test_given_raw_report_text_when_an_ado_pr_is_opened_then_title_and_description_use_the_summary(
    title, summary, ado_checkout, monkeypatch
):
    head = _run(ado_checkout, "rev-parse", "HEAD")
    _changes, tree = pr._prepare(ado_checkout, ADO_PATCH, head)
    created = []
    monkeypatch.setattr(
        ado_login, "service_account_pat", lambda organization, profile=None: (ADO_PAT, "test")
    )
    monkeypatch.setattr(pr, "_request", _ado_routes(head, tree, created))
    report = _confirmed_report().replace("Unsafe expression evaluation", title, 1)
    with pytest.raises(_Created):
        pr.create_fix_pr(AVIT_ADO, report, str(ado_checkout), ADO_TARGET)
    [body] = created
    assert body["title"] == f"Fix {AVIT_ADO}: {summary}"
    assert body["description"].startswith(
        f"{summary}. This PR proposes the source fix from the Threatlint review of {AVIT_ADO}.\n\n"
        f"Reviewed target: `main` at `{head}`.\nChanged files: `/app.py`.\n\n"
    )
    assert title not in body["description"]


def _github_routes(head: str, tree: str, created: list):
    def fake(base, token, path="", *, params=None, body=None, missing_ok=False):
        assert base == "https://api.github.com/repos/acme/store"
        if path == "":
            return {"id": 5, "full_name": "acme/store"}
        if path.startswith("/git/ref/heads/"):
            branch = urllib.parse.unquote(path.removeprefix("/git/ref/heads/"))
            sha = head if branch == "main" else FIX_COMMIT
            return {"ref": f"refs/heads/{branch}", "object": {"type": "commit", "sha": sha}}
        if path == f"/git/commits/{FIX_COMMIT}":
            return {"parents": [{"sha": head}], "tree": {"sha": tree}}
        if path == "/pulls" and body is None:
            return []
        if path == "/pulls":
            created.append(body)
            raise _Created
        raise AssertionError(f"unexpected request {path}")

    return fake


@pytest.mark.parametrize("title,summary", HOSTILE_TITLES)
def test_given_raw_report_text_when_a_github_pr_is_opened_then_title_and_body_use_the_summary(
    title, summary, tmp_path, monkeypatch
):
    canonical = GITHUB
    repo, head = _reviewed_repo(tmp_path, canonical["clone_url"])
    changes, tree = pr._prepare(repo, PATCH, head)
    created = []
    endpoints = {"api_url": "https://api.github.com", "web_url": "https://github.com"}
    monkeypatch.setattr(github_repository, "endpoints", lambda *_: endpoints)
    monkeypatch.setattr(github_repository, "token", lambda *_: (TOKEN, "test"))
    monkeypatch.setattr(gh, "_request", _github_routes(head, tree, created))
    verdict = {"disposition": "TRUE POSITIVE", "title": title}
    with pytest.raises(_Created):
        gh.publish(AVIT, verdict, repo, canonical, PATCH, head, changes, tree, AVIT)
    [body] = created
    assert body["title"] == f"Fix {AVIT}: {summary}"
    assert body["body"].startswith(
        f"{summary}. This PR proposes the source fix from the Threatlint review of {AVIT}.\n\n"
        f"Reviewed target: `main` at `{head}`.\nChanged files: `/app.py`.\n\n"
    )
    assert title not in body["body"]
