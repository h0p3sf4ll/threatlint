"""GitLab credential store, authorization headers, CLI and AVIT repository mapping (all synthetic, no network)."""

import base64
import io
import json
import os
import urllib.error
from email.message import Message

import pytest

from threatlint import gitlab_login as gl, servicenow as sn


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(gl, "store_path", lambda: tmp_path / "gitlab.json")
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    for name in (gl.ENV_TOKEN, gl.ENV_URL):
        monkeypatch.delenv(name, raising=False)


class Response(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def user_opener(seen, username="alice"):
    def opener(request, timeout):
        seen.append((request.full_url, request.get_header("Authorization")))
        return Response(json.dumps({"id": 7, "username": username}).encode())

    return opener


def test_headers_follow_gitlab_rules():
    assert gl.authorization("gltest-synthetic-1234") == "Bearer gltest-synthetic-1234"
    assert (
        gl.authorization("gltest-synthetic-1234", git=True)
        == "Basic " + base64.b64encode(b"oauth2:gltest-synthetic-1234").decode()
    )


@pytest.mark.parametrize(
    "value, expected",
    [
        ("https://GitLab.Example.com/", "https://gitlab.example.com"),
        ("https://gitlab.example.com:443/gitlab/", "https://gitlab.example.com/gitlab"),
        (
            "https://gitlab.example.com:8443/scm/gitlab",
            "https://gitlab.example.com:8443/scm/gitlab",
        ),
        ("https://gitlab.com", "https://gitlab.com"),
    ],
)
def test_base_urls_are_normalized(value, expected):
    assert gl.normalize_base(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "http://gitlab.example.com",
        "https://user:p@gitlab.example.com",
        "https://10.0.0.1",
        "https://[::1]",
        "https://gitlab.example.com/?q=1",
        "https://gitlab.example.com/#x",
        "",
        "https://gitlab.example.com/a b",
        "https://gitlab.example.com:99999",
        "https://gitlab.com/acme",
        "https://gitlab.example.com/a/b/c/d/e",
        "https://gitlab.example.com./",
        "https://gitlab.example.com/gitlab/api/v4",
    ],
)
def test_base_urls_must_be_plain_https_hostnames(value):
    with pytest.raises(gl.GitLabLoginError):
        gl.normalize_base(value)


def test_group_and_project_paths():
    assert (
        gl.valid_group("acme") and gl.valid_group("acme/platform/team") and gl.valid_group("_a.b-c")
    )
    assert not any(
        gl.valid_group(value)
        for value in (
            "",
            "acme/",
            "/acme",
            "acme/../x",
            "-acme",
            "a b",
            "/".join(["g"] * 21),
            "g" * 256,
        )
    )
    assert gl.valid_project_path("acme/api") and gl.valid_project_path(
        "/".join(["g"] * 20 + ["api"])
    )
    assert not any(
        gl.valid_project_path(value)
        for value in ("api", "acme/", "acme//api", "acme/.../api", "/".join(["g"] * 21 + ["api"]))
    )


def test_validate_save_load_and_logout_per_instance(tmp_path):
    seen = []
    assert gl.validate("gltest-cloud-token-1", opener=user_opener(seen)) == "alice"
    assert (
        gl.validate(
            "gltest-self-token-12",
            base_url="https://GITLAB.corp.example/gitlab/",
            opener=user_opener(seen, "svc_bot"),
        )
        == "svc_bot"
    )
    assert seen == [
        ("https://gitlab.com/api/v4/user", "Bearer gltest-cloud-token-1"),
        ("https://gitlab.corp.example/gitlab/api/v4/user", "Bearer gltest-self-token-12"),
    ]
    gl.save("gltest-cloud-token-1", username="alice")
    gl.save(
        "gltest-self-token-12", base_url="https://gitlab.corp.example/gitlab", username="svc_bot"
    )
    assert gl.load() == ("gltest-cloud-token-1", str(tmp_path / "gitlab.json"))
    assert gl.load("https://gitlab.corp.example/gitlab/")[0] == "gltest-self-token-12"
    assert gl.load("https://other.example") == ("", "") and gl.load("http://bad") == ("", "")
    assert (
        gl.server_base() == "https://gitlab.corp.example/gitlab"
        and gl.default_base() == "https://gitlab.com"
    )
    assert gl.targets() == [
        {"provider": "gitlab", "baseUrl": "https://gitlab.com", "username": "alice"},
        {
            "provider": "gitlab",
            "baseUrl": "https://gitlab.corp.example/gitlab",
            "username": "svc_bot",
        },
    ]
    if os.name != "nt":
        assert oct((tmp_path / "gitlab.json").stat().st_mode & 0o777) == "0o600"
    assert gl.logout(base_url="https://gitlab.corp.example/gitlab") == 1 and gl.load(
        "https://gitlab.corp.example/gitlab"
    ) == ("", "")
    assert gl.default_base() == "https://gitlab.com"
    with pytest.raises(gl.GitLabLoginError, match="THREATLINT_GITLAB_URL"):
        gl.server_base()
    assert gl.logout() == 1 and not (tmp_path / "gitlab.json").exists()


@pytest.mark.parametrize(
    "failure, message",
    [(401, "invalid, expired or revoked"), (403, "read_api"), (404, "no GitLab API")],
)
def test_validation_names_the_rejection_without_echoing_the_token(failure, message):
    def opener(request, timeout):
        raise urllib.error.HTTPError(request.full_url, failure, "nope", Message(), None)

    with pytest.raises(gl.GitLabLoginError, match=message) as error:
        gl.validate("gltest-synthetic-1234", opener=opener)
    assert "gltest-synthetic-1234" not in str(error.value)
    with pytest.raises(gl.GitLabLoginError, match="whitespace"):
        gl.validate("short tok", opener=opener)


def test_redirects_are_not_followed():
    handler = gl._NoRedirect()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/") is None


def test_environment_token_wins_only_for_its_instance(monkeypatch):
    gl.save("gltest-saved-cloud-1", username="alice")
    gl.save("gltest-saved-self-12", base_url="https://gitlab.corp.example", username="bob")
    monkeypatch.setenv(gl.ENV_TOKEN, "gltest-env-token-12")
    assert gl.load() == ("gltest-env-token-12", gl.ENV_TOKEN)
    assert (
        gl.load("https://gitlab.corp.example")[0] == "gltest-saved-self-12"
    )  # never sent to another instance
    monkeypatch.setenv(gl.ENV_URL, "https://gitlab.corp.example/")
    assert gl.load("https://gitlab.corp.example") == ("gltest-env-token-12", gl.ENV_TOKEN)
    assert gl.load()[0] == "gltest-saved-cloud-1"
    assert gl.instances() == ["https://gitlab.corp.example", "https://gitlab.com"]
    assert gl.server_base() == gl.default_base() == "https://gitlab.corp.example"


def _cli(*argv):
    from threatlint.cli import build_parser

    return gl.cmd_gitlab(build_parser().parse_args(["gitlab", *argv]))


def test_login_status_token_and_logout_commands(monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(gl, "_urlopen", user_opener(seen))
    monkeypatch.setattr("sys.stdin", io.StringIO("gltest-cli-token-123\n"))
    assert _cli("login", "--base-url", "https://gitlab.corp.example", "--token-stdin") == 0
    assert seen == [("https://gitlab.corp.example/api/v4/user", "Bearer gltest-cli-token-123")]
    assert "@alice" in capsys.readouterr().out
    assert _cli("status", "--json") == 0
    out = capsys.readouterr().out
    assert json.loads(out) == {
        "targets": [
            {"provider": "gitlab", "baseUrl": "https://gitlab.corp.example", "username": "alice"}
        ],
        "environment": False,
    }
    assert "gltest-cli-token-123" not in out
    assert (
        _cli("token", "--base-url", "https://gitlab.corp.example/") == 0
        and capsys.readouterr().out == "gltest-cli-token-123"
    )
    assert _cli("token") == 1 and "No token saved for https://gitlab.com" in capsys.readouterr().err
    monkeypatch.setenv(gl.ENV_TOKEN, "gltest-env-token-12")
    assert (
        _cli("status", "--json") == 0 and json.loads(capsys.readouterr().out)["environment"] is True
    )
    assert _cli("logout") == 0 and "Removed 1 saved token" in capsys.readouterr().out
    assert (
        _cli("logout", "--base-url", "https://gitlab.corp.example") == 0
        and "No saved token" in capsys.readouterr().out
    )


def test_login_refuses_an_invalid_base_url_before_any_request(monkeypatch, capsys):
    monkeypatch.setattr(
        gl, "_urlopen", lambda *a, **k: pytest.fail("no request for an invalid base URL")
    )
    monkeypatch.setattr("sys.stdin", io.StringIO("gltest-cli-token-123\n"))
    assert _cli("login", "--base-url", "http://gitlab.corp.example", "--token-stdin") == 1
    assert "https://" in capsys.readouterr().err and not gl.targets()


def test_avit_repository_targets_for_gitlab(monkeypatch):
    cloud = sn.repository_target(
        {
            "scm_tool": "GitLab.com",
            "organization": "acme/platform",
            "repository": "store",
            "branch": "refs/heads/main",
        }
    )
    assert cloud == {
        "scm": "gitlab",
        "clone_url": "https://gitlab.com/acme/platform/store.git",
        "web_url": "https://gitlab.com/acme/platform/store",
        "branch": "main",
        "name": "store",
        "organization": "https://gitlab.com",
        "project": "acme/platform",
    }
    full = sn.repository_target(
        {"scm_tool": "gitlab", "organization": "acme", "repository": "acme/platform/store"}
    )
    relative = sn.repository_target(
        {"scm_tool": "gitlab", "organization": "acme", "repository": "platform/store"}
    )
    assert (
        full["clone_url"] == relative["clone_url"] == "https://gitlab.com/acme/platform/store.git"
    )
    monkeypatch.setenv(gl.ENV_URL, "https://gitlab.corp.example/gitlab")
    managed = sn.repository_target(
        {
            "scm_tool": "GitLab Self-Managed",
            "organization": "pay",
            "repository": "billing",
            "branch": "develop",
        }
    )
    assert managed["clone_url"] == "https://gitlab.corp.example/gitlab/pay/billing.git"
    assert (
        managed["organization"] == "https://gitlab.corp.example/gitlab"
        and managed["project"] == "pay"
    )
    assert (
        sn.repository_target(
            {"scm_tool": "GitLab", "organization": "pay", "repository": "billing"}
        )["clone_url"]
        == managed["clone_url"]
    )
    explicit = sn.repository_target(
        {
            "scm_tool": "GitLab Dedicated",
            "organization": "https://tenant.gitlab-dedicated.example",
            "project": "ops/infra",
            "repository": "tools",
        }
    )
    assert explicit["clone_url"] == "https://tenant.gitlab-dedicated.example/ops/infra/tools.git"
    # A canonical target round-trips through its own fields, as the fix MR flow rebuilds it.
    again = sn.repository_target(
        {
            "scm_tool": "gitlab",
            "organization": explicit["organization"],
            "project": explicit["project"],
            "repository": explicit["name"],
        }
    )
    assert again["clone_url"] == explicit["clone_url"]
    for bad in (
        {"scm_tool": "gitlab", "organization": "acme", "repository": "../escape"},
        {"scm_tool": "gitlab", "organization": "", "repository": "store"},
        {"scm_tool": "gitlab", "organization": "https://gitlab.com/acme", "repository": "store"},
        {
            "scm_tool": "gitlab",
            "organization": "http://gitlab.corp.example",
            "project": "a",
            "repository": "b",
        },
        {
            "scm_tool": "GitLab.com",
            "organization": "https://gitlab.corp.example",
            "project": "a",
            "repository": "b",
        },
    ):
        with pytest.raises(sn.ServiceNowError):
            sn.repository_target(bad)


def test_self_managed_avits_need_a_known_instance():
    with pytest.raises(sn.ServiceNowError, match="THREATLINT_GITLAB_URL"):
        sn.repository_target(
            {"scm_tool": "GitLab Self-Managed", "organization": "pay", "repository": "billing"}
        )
    gl.save("gltest-saved-self-12", base_url="https://gitlab.corp.example", username="bob")
    assert (
        sn.repository_target(
            {"scm_tool": "gitlab self managed", "organization": "pay", "repository": "billing"}
        )["organization"]
        == "https://gitlab.corp.example"
    )


def test_git_credentials_are_scoped_to_the_instance(monkeypatch):
    gl.save("gltest-saved-self-12", base_url="https://gitlab.corp.example/gitlab", username="bob")
    env = sn._git_auth_env("gitlab", "https://gitlab.corp.example/gitlab")
    assert env["GIT_CONFIG_KEY_0"] == "http.https://gitlab.corp.example/gitlab/.extraHeader"
    assert (
        env["GIT_CONFIG_VALUE_0"]
        == "Authorization: Basic " + base64.b64encode(b"oauth2:gltest-saved-self-12").decode()
    )
    assert sn._git_auth_env("gitlab", "https://gitlab.com") == {}
