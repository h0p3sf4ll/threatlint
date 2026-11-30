"""Feature: saved SCM credentials stay in their store and reach only a pipe or memory.

Characterization pins for the ado, gitlab and bitbucket login commands, their stores, and the
GitHub App signer and installation-token cache. No network, keyring, openssl or real home is used.
"""

import io
import json
import os
import subprocess
import types

import pytest

from threatlint import ado_login, bitbucket_login as bl, github_app, gitlab_login as gl, org_config
from threatlint.cli import build_parser
from threatlint.kernel import secret_store

ADO_PAT = "synthetic-ado-pat-value-0123456789"
GITLAB_TOKEN = "gltest-synthetic-token-123"
BITBUCKET_TOKEN = "bbtest-synthetic-token-123"


@pytest.fixture(autouse=True)
def isolated_stores(tmp_path, monkeypatch):
    """A private profile home, no keyring and no ambient SCM credentials for every scenario."""
    home = tmp_path / "profile"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "threatlint-home"))
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    monkeypatch.setenv("THREATLINT_PROFILE_WORKER", "1")
    names = (*ado_login.ENV_NAMES, *org_config.ENV.values(), gl.ENV_TOKEN, gl.ENV_URL)
    for name in (*names, bl.ENV_TOKEN, bl.ENV_EMAIL, bl.ENV_URL):
        monkeypatch.delenv(name, raising=False)
    return home


def _cli(*argv) -> int:
    args = build_parser().parse_args(list(argv))
    handler = {"ado": ado_login.cmd_ado, "gitlab": gl.cmd_gitlab, "bitbucket": bl.cmd_bitbucket}
    return handler[argv[0]](args)


TOKEN_COMMANDS = {
    "ado": (ado_login, ["ado", "token", "--organization", "contoso"], "PAT"),
    "gitlab": (gl, ["gitlab", "token", "--base-url", "https://gitlab.corp.example"], "token"),
    "bitbucket": (bl, ["bitbucket", "token", "--workspace", "acme"], "token"),
}


@pytest.mark.parametrize("provider", sorted(TOKEN_COMMANDS))
def test_given_a_terminal_when_the_token_command_runs_then_it_refuses_before_reading_a_secret(
    provider, monkeypatch, capsys
):
    module, argv, noun = TOKEN_COMMANDS[provider]
    monkeypatch.setattr(module, "load", lambda *a, **k: pytest.fail("no secret lookup"))
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    assert _cli(*argv) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"ERROR: Refusing to print a {noun} to a terminal\n"


def _save_all():
    ado_login.save("contoso", ADO_PAT)
    gl.save(GITLAB_TOKEN, base_url="https://gitlab.corp.example", username="alice")
    bl.save("bitbucket", BITBUCKET_TOKEN, workspace="acme", email="dev@example.test")


@pytest.mark.parametrize(
    "provider,secret",
    [("ado", ADO_PAT), ("gitlab", GITLAB_TOKEN), ("bitbucket", BITBUCKET_TOKEN)],
)
def test_given_a_pipe_when_the_token_command_runs_then_stdout_is_exactly_the_secret(
    provider, secret, monkeypatch, capsys
):
    _save_all()
    capsys.readouterr()
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    assert _cli(*TOKEN_COMMANDS[provider][1]) == 0
    captured = capsys.readouterr()
    # The Workbench reads the whole of stdout as the secret: no newline, no banner.
    assert captured.out == secret
    assert captured.err == ""


@pytest.mark.parametrize(
    "saved_as,status_field,flag",
    [
        (("bitbucket", {"workspace": "Acme-Team"}), "workspace", "--workspace"),
        (
            ("bitbucket-server", {"base_url": "https://BB.Corp.Example/bb/"}),
            "baseUrl",
            "--base-url",
        ),
        (("gitlab", {"base_url": "https://GitLab.Corp.Example:8443/gl/"}), "baseUrl", "--base-url"),
    ],
)
def test_given_a_saved_target_when_status_json_is_fed_back_to_token_then_the_same_secret_returns(
    saved_as, status_field, flag, monkeypatch, capsys
):
    provider, where = saved_as
    command = "gitlab" if provider == "gitlab" else "bitbucket"
    if provider == "gitlab":
        gl.save(GITLAB_TOKEN, **where)
    else:
        bl.save(provider, BITBUCKET_TOKEN, **where)
    secret = GITLAB_TOKEN if provider == "gitlab" else BITBUCKET_TOKEN
    assert _cli(command, "status", "--json") == 0
    status = capsys.readouterr().out
    assert secret not in status
    [target] = json.loads(status)["targets"]
    assert target["provider"] == provider
    monkeypatch.setattr("sys.stdout.isatty", lambda: False)
    assert _cli(command, "token", flag, target[status_field]) == 0
    assert capsys.readouterr().out == secret


@pytest.mark.parametrize(
    "module,save,name",
    [
        (gl, lambda: gl.save(GITLAB_TOKEN, base_url="https://gitlab.corp.example"), "gitlab.json"),
        (bl, lambda: bl.save("bitbucket", BITBUCKET_TOKEN, workspace="acme"), "bitbucket.json"),
    ],
)
def test_given_a_profile_home_when_a_token_is_saved_then_the_store_lives_inside_that_profile(
    module, save, name, isolated_stores
):
    expected = isolated_stores / ".threatlint" / name
    assert module.store_path() == expected
    assert save() == str(expected)
    assert expected.is_file()


def test_given_threatlint_home_when_an_ado_pat_is_saved_then_the_store_lives_there(tmp_path):
    expected = tmp_path / "threatlint-home" / "ado.json"
    assert ado_login.store_path() == expected
    assert ado_login.save("contoso", ADO_PAT) == str(expected)
    assert expected.is_file()


STORE_WRITERS = [
    (ado_login, lambda: ado_login.save("contoso", ADO_PAT)),
    (gl, lambda: gl.save(GITLAB_TOKEN, base_url="https://gitlab.corp.example")),
    (bl, lambda: bl.save("bitbucket", BITBUCKET_TOKEN, workspace="acme")),
]


def _os_view(module, monkeypatch, name: str, chmods: list) -> None:
    """Swap os for a view with another os.name in the module and the shared store writer.

    chmod only records its arguments.
    """
    names = {key: getattr(os, key) for key in dir(os) if not key.startswith("__")}
    view = types.SimpleNamespace(**{**names, "name": name, "chmod": lambda *a: chmods.append(a)})
    monkeypatch.setattr(module, "os", view)
    monkeypatch.setattr(secret_store, "os", view)


@pytest.mark.parametrize("module,save", STORE_WRITERS)
def test_given_windows_when_a_store_is_written_then_chmod_is_skipped_for_the_profile_acl(
    module, save, monkeypatch
):
    chmods = []
    _os_view(module, monkeypatch, "nt", chmods)
    save()
    assert module.store_path().is_file()
    assert chmods == []


@pytest.mark.parametrize("module,save", STORE_WRITERS)
def test_given_posix_when_a_store_is_written_then_it_is_made_owner_only(module, save, monkeypatch):
    chmods = []
    _os_view(module, monkeypatch, "posix", chmods)
    save()
    path = module.store_path()
    assert [(os.fspath(target), mode) for target, mode in chmods] == [(os.fspath(path), 0o600)]


APP_ID, INSTALLATION_ID = "1000001", "2000002"
INSTALLATION_TOKEN = "ghs_" + "S" * 36


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeGitHub:
    def __init__(self):
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request.full_url)
        body = {"token": INSTALLATION_TOKEN, "expires_at": "2099-01-01T00:00:00Z"}
        return _Response(json.dumps(body).encode())


def _files_containing(root, needle: bytes) -> list:
    found = []
    for directory, _dirs, files in os.walk(root):
        for name in files:
            path = os.path.join(directory, name)
            with open(path, "rb") as handle:
                if needle in handle.read():
                    found.append(path)
    return found


def test_given_an_installation_token_when_it_is_minted_then_it_is_kept_only_in_memory(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(github_app, "_sign", lambda signing_input, config: b"synthetic-signature")
    config = {
        "appId": APP_ID,
        "installationId": INSTALLATION_ID,
        "privateKeyFile": str(tmp_path / "unused.pem"),
        "apiUrl": "https://api.github.test",
    }
    fake = _FakeGitHub()
    assert github_app.installation_token(config, opener=fake) == INSTALLATION_TOKEN
    assert github_app.installation_token(config, opener=fake) == INSTALLATION_TOKEN
    assert len(fake.requests) == 1
    assert _files_containing(tmp_path, INSTALLATION_TOKEN.encode()) == []
    # Clearing the in-process cache forces a new exchange: nothing was persisted to reuse.
    github_app.clear_cache()
    assert github_app.installation_token(config, opener=fake) == INSTALLATION_TOKEN
    assert len(fake.requests) == 2


def test_given_a_parameter_store_key_when_signing_then_openssl_reads_it_from_an_inherited_pipe(
    monkeypatch,
):
    pem = "-----BEGIN PRIVATE KEY-----\nsynthetic-key-material\n-----END PRIVATE KEY-----\n"
    names = {name: getattr(os, name) for name in dir(os) if not name.startswith("__")}
    # A POSIX view of os lets the pipe branch run on every platform; subprocess is faked.
    monkeypatch.setattr(github_app, "os", types.SimpleNamespace(**{**names, "name": "posix"}))
    monkeypatch.setattr(github_app, "_openssl", lambda: "openssl")
    monkeypatch.setattr(github_app, "_read_parameter", lambda name: pem)
    seen = {}

    def fake_run(command, **kwargs):
        [descriptor] = kwargs["pass_fds"]
        seen.update(command=list(command), descriptor=descriptor, data=os.read(descriptor, 4096))
        return subprocess.CompletedProcess(command, 0, b"synthetic-signature", b"")

    monkeypatch.setattr(github_app.subprocess, "run", fake_run)
    config = {
        "appId": APP_ID,
        "installationId": INSTALLATION_ID,
        "privateKeyFile": "",
        "privateKeyParameter": "/example/github-app-key",
    }
    assert github_app.app_jwt(config, 1_700_000_000).count(".") == 2
    descriptor = seen["descriptor"]
    assert seen["command"] == ["openssl", "dgst", "-sha256", "-sign", f"/dev/fd/{descriptor}"]
    assert seen["data"] == pem.encode()
    assert all("PRIVATE KEY" not in argument for argument in seen["command"])
    with pytest.raises(OSError):
        os.fstat(descriptor)
