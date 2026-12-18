"""Feature: the credential stores keep their bytes, logout contracts and keyring rules, and seal secrets at rest.

Characterisation pins for ado.json, gitlab.json, bitbucket.json, semgrep.json and the ServiceNow file
the setup wizard writes: the exact bytes and key order on each platform, how logout answers and what
it rewrites, what a failing keyring does, which keyring user each store reads, and which kill switch
each store obeys. The login validators' redirect handling is pinned too, against loopback servers.
The sealed stores (kernel/secret_box.py) share one table: a saved secret is only in encrypted<Field>,
a plaintext file an older build wrote still reads and seal_saved() seals it, and a sealed value fails
closed without its key or in another file.
Every scenario uses a private home, a fake keyring (or none) and no network.
"""

from __future__ import annotations

import os
import ssl
import sys
import threading
import types
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import json

import pytest
from helpers.fake_os import OsView as _OsView, assert_private_replace
from helpers.integrations import sealed_file

from threatlint import ado_login, org_config, servicenow_credentials, setup_wizard
from threatlint import bitbucket_login as bl
from threatlint import gitlab_login as gl
from threatlint import semgrep_platform as sp
from threatlint.integrations import common
from threatlint.integrations.findings_management import defectdojo
from threatlint.integrations.scanning import sonarqube
from threatlint.kernel import keyed_store, secret_box, secret_store, transport
from threatlint.sidekick import clients

PAT = "synthetic-ado-pat-0123456789"
TOKEN = "synthetic-store-token-0123456789"
GITLAB_BASE = "https://gitlab.corp.example"
BITBUCKET_DC = "https://bitbucket.example.test/ctx"


class FakeKeyring:
    """An OS credential store stand-in; it records every call."""

    def __init__(self, *, fail_set: bool = False, fail_delete: bool = False):
        self.passwords: dict[tuple[str, str], str] = {}
        self.reads: list[tuple[str, str]] = []
        self.deleted: list[tuple[str, str]] = []
        self.fail_set = fail_set
        self.fail_delete = fail_delete

    def get_keyring(self):
        return self

    def set_password(self, service, user, secret):
        if self.fail_set:
            raise RuntimeError("keyring locked")
        self.passwords[(service, user)] = secret

    def get_password(self, service, user):
        self.reads.append((service, user))
        return self.passwords.get((service, user))

    def delete_password(self, service, user):
        self.deleted.append((service, user))
        if self.fail_delete:
            raise RuntimeError("already gone")
        self.passwords.pop((service, user), None)


@pytest.fixture(autouse=True)
def homes(tmp_path, monkeypatch):
    """Private homes, no kill switch, no ambient credentials, and no importable keyring."""
    profile = tmp_path / "profile"
    profile.mkdir()
    monkeypatch.setenv("HOME", str(profile))
    monkeypatch.setenv("USERPROFILE", str(profile))
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "threatlint-home"))
    for name in (
        "THREATLINT_NO_KEYRING",
        "THREATLINT_PROFILE_WORKER",
        "SEMGREP_APP_TOKEN",
        "THREATLINT_DOJO_TOKEN",
        "THREATLINT_SONAR_TOKEN",
        *ado_login.ENV_NAMES,
        *org_config.ENV.values(),
        gl.ENV_TOKEN,
        gl.ENV_URL,
        bl.ENV_TOKEN,
        bl.ENV_EMAIL,
        bl.ENV_URL,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setitem(sys.modules, "keyring", None)
    return profile


def _use_keyring(monkeypatch, keyring: FakeKeyring) -> FakeKeyring:
    monkeypatch.setitem(sys.modules, "keyring", keyring)
    return keyring


def _text(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


# ── Golden bytes ──────────────────────────────────────────────────────────────


def _envelopes(path: Path, field: str, section: str) -> dict[str, str]:
    """Each record's sealed field, so a golden can name the bytes it cannot predict."""
    records = json.loads(_text(path))[section]
    return {key: record.get(secret_box.sealed_field(field), "") for key, record in records.items()}


def test_given_no_keyring_when_an_ado_pat_is_saved_then_the_file_holds_only_the_sealed_record():
    assert ado_login.save("Contoso", PAT) == str(ado_login.store_path())
    sealed = _envelopes(ado_login.store_path(), "pat", "organizations")
    assert _text(ado_login.store_path()) == (
        '{"version": 2, "organizations": {"contoso": {"organization": "Contoso", "storage": "file", '
        '"encryptedPat": "' + sealed["contoso"] + '"}}}'
    )


def test_given_a_keyring_when_an_ado_pat_is_saved_then_the_file_names_only_the_keyring_user(
    monkeypatch,
):
    keyring = _use_keyring(monkeypatch, FakeKeyring())
    assert ado_login.save("Contoso", PAT) == "the OS credential store"
    assert keyring.passwords == {(ado_login.KEYRING_SERVICE, "pat:contoso"): PAT}
    assert _text(ado_login.store_path()) == (
        '{"version": 2, "organizations": {"contoso": '
        '{"organization": "Contoso", "storage": "keyring", "keyring_user": "pat:contoso"}}}'
    )


def test_given_two_organizations_when_the_first_is_saved_again_then_it_keeps_its_position():
    ado_login.save("Contoso", PAT)
    ado_login.save("Fabrikam", "second-" + PAT)
    ado_login.save("CONTOSO", "third-" + PAT)
    sealed = _envelopes(ado_login.store_path(), "pat", "organizations")
    assert _text(ado_login.store_path()) == (
        '{"version": 2, "organizations": {"contoso": {"organization": "CONTOSO", "storage": "file", '
        '"encryptedPat": "' + sealed["contoso"] + '"}, "fabrikam": {"organization": "Fabrikam", '
        '"storage": "file", "encryptedPat": "' + sealed["fabrikam"] + '"}}}'
    )
    assert ado_login.load("contoso")[0] == "third-" + PAT


def test_given_a_legacy_single_pat_file_when_another_organization_is_saved_then_both_are_kept_sealed():
    path = ado_login.store_path()
    path.parent.mkdir(parents=True)
    path.write_text(
        '{"organization": "Contoso", "storage": "file", "pat": "' + PAT + '"}', encoding="utf-8"
    )
    assert ado_login.load("contoso")[0] == PAT
    ado_login.save("Fabrikam", "second-" + PAT)
    sealed = _envelopes(path, "pat", "organizations")
    assert _text(path) == (
        '{"version": 2, "organizations": {"contoso": {"organization": "Contoso", "storage": "file", '
        '"keyring_user": "pat", "encryptedPat": "' + sealed["contoso"] + '"}, "fabrikam": '
        '{"organization": "Fabrikam", "storage": "file", "encryptedPat": "'
        + sealed["fabrikam"]
        + '"}}}'
    )
    assert ado_login.load("contoso")[0] == PAT


def test_given_an_ado_store_on_disk_when_a_record_makes_the_payload_fail_then_the_file_keeps_its_bytes():
    # The payload is built before ado.json is opened, so a failure cannot leave a truncated store.
    ado_login.save("Contoso", PAT)
    path = ado_login.store_path()
    before = path.read_bytes()
    with pytest.raises(TypeError):
        ado_login._write_store({"contoso": ["not", "a", "record"]})
    assert path.read_bytes() == before


def test_given_no_keyring_when_a_gitlab_token_is_saved_then_the_file_has_version_and_targets():
    assert gl.save(TOKEN, base_url=GITLAB_BASE + "/", username="dev") == str(gl.store_path())
    assert gl.store_path() == _home() / "gitlab.json"
    sealed = _envelopes(gl.store_path(), "token", "targets")
    assert _text(gl.store_path()) == (
        '{"version": 1, "targets": {"https://gitlab.corp.example": {"provider": "gitlab", '
        '"baseUrl": "https://gitlab.corp.example", "username": "dev", "storage": "file", '
        '"encryptedToken": "' + sealed[GITLAB_BASE] + '"}}}'
    )


def test_given_a_keyring_when_a_gitlab_token_is_saved_then_the_file_names_only_the_keyring_user(
    monkeypatch,
):
    keyring = _use_keyring(monkeypatch, FakeKeyring())
    assert gl.save(TOKEN) == "the OS credential store"
    assert keyring.passwords == {(gl.KEYRING_SERVICE, "token:https://gitlab.com"): TOKEN}
    assert _text(gl.store_path()) == (
        '{"version": 1, "targets": {"https://gitlab.com": {"provider": "gitlab", '
        '"baseUrl": "https://gitlab.com", "storage": "keyring", '
        '"keyring_user": "token:https://gitlab.com"}}}'
    )


def test_given_cloud_and_data_center_tokens_when_saved_then_bitbucket_json_keeps_both_in_order():
    bl.save("bitbucket", TOKEN, workspace="Acme", email="dev@example.com")
    bl.save("bitbucket-server", "dc-" + TOKEN, base_url="https://Bitbucket.Example.test/ctx/")
    assert bl.store_path() == _home() / "bitbucket.json"
    sealed = _envelopes(bl.store_path(), "token", "targets")
    assert _text(bl.store_path()) == (
        '{"version": 1, "targets": {"bitbucket.org/acme": {"provider": "bitbucket", '
        '"workspace": "Acme", "email": "dev@example.com", "storage": "file", "encryptedToken": "'
        + sealed["bitbucket.org/acme"]
        + '"}, "https://bitbucket.example.test/ctx": {"provider": "bitbucket-server", '
        '"baseUrl": "https://bitbucket.example.test/ctx", "storage": "file", "encryptedToken": "'
        + sealed[BITBUCKET_DC]
        + '"}}}'
    )
    assert bl.load("bitbucket-server", base_url=BITBUCKET_DC)[0] == "dc-" + TOKEN


def test_given_a_keyring_when_a_bitbucket_token_is_saved_then_the_file_names_only_the_keyring_user(
    monkeypatch,
):
    keyring = _use_keyring(monkeypatch, FakeKeyring())
    assert bl.save("bitbucket", TOKEN, workspace="acme") == "the OS credential store"
    assert keyring.passwords == {(bl.KEYRING_SERVICE, "token:bitbucket.org/acme"): TOKEN}
    assert _text(bl.store_path()) == (
        '{"version": 1, "targets": {"bitbucket.org/acme": {"provider": "bitbucket", '
        '"workspace": "acme", "storage": "keyring", "keyring_user": "token:bitbucket.org/acme"}}}'
    )


def test_given_file_or_keyring_storage_when_a_semgrep_token_is_saved_then_the_record_is_exact(
    monkeypatch,
):
    assert sp.save_token(TOKEN, "example_org") == str(sp.store_path())
    envelope = json.loads(_text(sp.store_path()))["encryptedToken"]
    assert _text(sp.store_path()) == (
        '{"deployment": "example_org", "storage": "file", "encryptedToken": "' + envelope + '"}'
    )
    keyring = _use_keyring(monkeypatch, FakeKeyring())
    assert sp.save_token(TOKEN) == "the OS credential store"
    assert keyring.passwords == {(sp.KEYRING_SERVICE, "token"): TOKEN}
    assert _text(sp.store_path()) == '{"deployment": "", "storage": "keyring"}'


def test_given_the_setup_wizard_when_it_saves_servicenow_then_lines_follow_the_platform_newline(
    tmp_path,
):
    path = setup_wizard._save_servicenow("https://acme.service-now.com", "client", TOKEN)
    assert path == tmp_path / "threatlint-home" / "servicenow.json"
    envelope = json.loads(_text(path))["encryptedClientSecret"]
    text = (
        '{\n  "instance": "https://acme.service-now.com",\n  "clientId": "client",\n'
        '  "encryptedClientSecret": "' + envelope + '"\n}'
    )
    assert servicenow_credentials.saved_config()["clientSecret"] == TOKEN
    # Text mode with default newline translation: CRLF on Windows, LF elsewhere, no final newline.
    assert path.read_bytes() == text.replace("\n", os.linesep).encode("utf-8")


@pytest.mark.parametrize(("name", "chmods"), [("posix", 1), ("nt", 0)])
def test_given_an_os_when_the_setup_wizard_saves_servicenow_then_it_is_created_owner_only(
    monkeypatch, tmp_path, name, chmods
):
    view = _OsView(name)
    monkeypatch.setattr(setup_wizard, "os", view)
    monkeypatch.setattr(secret_store, "os", view)  # the shared writer the wizard may use
    path = setup_wizard._save_servicenow("https://acme.service-now.com", "client", TOKEN)
    assert_private_replace(view, path, chmods)


# ── Secrets at rest ───────────────────────────────────────────────────────────

DOJO = "https://dojo.example.test"
SONAR = "https://sonar.example.test"
SNOW = (("instance", "https://example.service-now.com"), ("clientId", "client-1"))


def _home() -> Path:
    return Path(os.environ["THREATLINT_HOME"])


def _scanner(integration, url: str):
    filename = integration.config_file
    return (
        lambda: common.save_config(filename, {"url": url, "token": TOKEN}),
        lambda: integration.token(interactive=False),
        lambda: common.seal_saved(filename),
        lambda: _home() / filename,
        "token",
        {"url": url},
    )


# name: (save, read, seal_saved, path, secret field, the record beside the secret)
SEALED_STORES = {
    "semgrep": (
        lambda: sp.save_token(TOKEN, "example_org"),
        lambda: sp.saved_token()[0],
        sp.seal_saved,
        sp.store_path,
        "token",
        {"deployment": "example_org", "storage": "file"},
    ),
    "defectdojo": _scanner(defectdojo.INTEGRATION, DOJO),
    "sonarqube": _scanner(sonarqube.INTEGRATION, SONAR),
    # Python only reads it: the Workbench writes it (sealed_file stands in for that writer).
    "servicenow": (
        lambda: sealed_file(_home() / "servicenow.json", "servicenow", "clientSecret", TOKEN, SNOW),
        lambda: servicenow_credentials.saved_config().get("clientSecret", ""),
        servicenow_credentials.seal_saved,
        lambda: _home() / "servicenow.json",
        "clientSecret",
        dict(SNOW),
    ),
}


@pytest.mark.parametrize("name", sorted(SEALED_STORES))
def test_given_a_sealed_store_when_its_secret_is_saved_then_only_the_sealed_field_holds_it(name):
    save, read, _seal, path, field, record = SEALED_STORES[name]
    save()
    assert TOKEN not in _text(path())
    assert list(json.loads(_text(path()))) == [*record, secret_box.sealed_field(field)]
    assert read() == TOKEN


@pytest.mark.parametrize("name", sorted(SEALED_STORES))
def test_given_a_plaintext_file_from_an_older_build_when_read_then_sealed_then_only_the_pass_writes(
    name,
):
    _save, read, seal, path, field, record = SEALED_STORES[name]
    path().parent.mkdir(parents=True, exist_ok=True)
    path().write_text(json.dumps({**record, field: TOKEN}), encoding="utf-8")
    before = path().read_bytes()
    assert read() == TOKEN
    assert path().read_bytes() == before
    assert not (path().parent / "secrets.key").exists()
    assert seal() == 1
    assert TOKEN not in _text(path())
    assert read() == TOKEN
    assert seal() == 0


@pytest.mark.parametrize("name", sorted(SEALED_STORES))
def test_given_a_sealed_store_when_its_key_is_lost_or_its_envelope_moved_then_the_read_fails_closed(
    name,
):
    save, read, _seal, path, field, record = SEALED_STORES[name]
    other = sorted(SEALED_STORES)[(sorted(SEALED_STORES).index(name) + 1) % len(SEALED_STORES)]
    *_, other_path, other_field, other_record = SEALED_STORES[other]
    save()
    envelope = json.loads(_text(path()))[secret_box.sealed_field(field)]
    other_path().write_text(
        json.dumps({**other_record, secret_box.sealed_field(other_field): envelope}),
        encoding="utf-8",
    )
    # Each store answers the fixed sentence (a SecretBoxError, or its own error carrying it).
    with pytest.raises(RuntimeError, match="could not be decrypted"):
        SEALED_STORES[other][1]()
    (path().parent / "secrets.key").unlink()
    with pytest.raises(RuntimeError, match=r"secrets key \(secrets.key\) is missing"):
        read()


# Keyed files: name -> (module, read, section, key, the plaintext record an older build saved there).
# gitlab.json and bitbucket.json lived in ~/.threatlint whatever THREATLINT_HOME said; ado.json did not.
KEYED_STORES = {
    "ado": (
        ado_login,
        lambda: ado_login.load("contoso")[0],
        "organizations",
        "contoso",
        {"organization": "Contoso", "storage": "file", "pat": TOKEN},
    ),
    "gitlab": (
        gl,
        lambda: gl.load(GITLAB_BASE)[0],
        "targets",
        GITLAB_BASE,
        {
            "provider": "gitlab",
            "baseUrl": GITLAB_BASE,
            "username": "dev",
            "storage": "file",
            "token": TOKEN,
        },
    ),
    "bitbucket": (
        bl,
        lambda: bl.load("bitbucket", workspace="acme")[0],
        "targets",
        "bitbucket.org/acme",
        {
            "provider": "bitbucket",
            "workspace": "acme",
            "email": "dev@example.com",
            "storage": "file",
            "token": TOKEN,
        },
    ),
}


def _older_file(name: str) -> Path:
    module, _read, section, key, record = KEYED_STORES[name]
    path = module.store_path() if module is ado_login else keyed_store.legacy(module.store_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, section: {key: record}}), encoding="utf-8")
    return path


@pytest.mark.parametrize("name", sorted(KEYED_STORES))
def test_given_a_keyed_plaintext_file_from_an_older_build_when_sealed_then_it_moves_home_and_only_the_pass_writes(
    name,
):
    module, read, section, key, record = KEYED_STORES[name]
    older = _older_file(name)
    before = older.read_bytes()
    assert read() == TOKEN
    assert older.read_bytes() == before and not (_home() / "secrets.key").exists()
    assert module.seal_saved() == 1
    assert module.store_path() == _home() / older.name and module.store_path().exists()
    assert older == module.store_path() or not older.exists()
    assert TOKEN not in _text(module.store_path())
    saved = json.loads(_text(module.store_path()))[section][key]
    secret = "pat" if module is ado_login else "token"
    assert list(saved) == [
        *(name for name in record if name != secret),
        secret_box.sealed_field(secret),
    ]
    assert read() == TOKEN
    assert module.seal_saved() == 0


# The keyed files ~/.threatlint shares with THREATLINT_HOME: name -> (save the record KEYED_STORES reads,
# save another target, read that one).
MOVED_STORES = {
    "gitlab": (
        lambda: gl.save(TOKEN, base_url=GITLAB_BASE, username="dev"),
        lambda: gl.save("synthetic-second-token", base_url="https://gitlab.other.example"),
        lambda: gl.load("https://gitlab.other.example")[0],
    ),
    "bitbucket": (
        lambda: bl.save("bitbucket", TOKEN, workspace="acme", email="dev@example.com"),
        lambda: bl.save("bitbucket", "synthetic-second-token", workspace="beta"),
        lambda: bl.load("bitbucket", workspace="beta")[0],
    ),
}


def _save_in_default_home(name: str, monkeypatch) -> Path:
    """The record saved by this build while THREATLINT_HOME was unset: sealed under ~/.threatlint's key."""
    module, *_ = KEYED_STORES[name]
    custom = os.environ["THREATLINT_HOME"]
    default = keyed_store.legacy(module.store_path())
    monkeypatch.setenv("THREATLINT_HOME", str(default.parent))
    MOVED_STORES[name][0]()
    monkeypatch.setenv("THREATLINT_HOME", custom)
    assert TOKEN not in _text(default) and (default.parent / "secrets.key").exists()
    return default


@pytest.mark.parametrize("name", sorted(MOVED_STORES))
def test_given_a_file_sealed_in_the_default_home_when_a_custom_home_seals_and_saves_then_both_homes_keep_the_token(
    name, monkeypatch
):
    """Given a token this build sealed in ~/.threatlint, when THREATLINT_HOME points elsewhere and the seal
    pass, a save and a logout run there, then the token is sealed again under the new home's key, new
    saves seal, and the ~/.threatlint file is never deleted."""
    module, read, section, key, _record = KEYED_STORES[name]
    save, save_other, read_other = MOVED_STORES[name]
    default = _save_in_default_home(name, monkeypatch)
    before = default.read_bytes()
    assert read() == TOKEN  # opened with ~/.threatlint's key while the new file is missing
    assert module.seal_saved() == 1
    assert default.read_bytes() == before
    envelope = json.loads(_text(module.store_path()))[section][key]["encryptedToken"]
    assert envelope not in before.decode("utf-8") and (_home() / "secrets.key").exists()
    assert read() == TOKEN
    save_other()
    assert read_other() == "synthetic-second-token" and read() == TOKEN
    module.logout()
    assert not module.store_path().exists() and default.read_bytes() == before
    monkeypatch.setenv("THREATLINT_HOME", str(default.parent))
    assert read() == TOKEN


@pytest.mark.parametrize("name", sorted(MOVED_STORES))
def test_given_a_default_home_record_that_no_longer_opens_when_a_custom_home_seals_or_saves_then_it_is_never_copied_or_deleted(
    name, monkeypatch
):
    """Given a ~/.threatlint record whose key is lost, when the seal pass runs under another home, then it
    refuses the move and writes nothing; when a save runs, then the new file holds only what opens, it
    seals under a key of its own, and the ~/.threatlint file stays."""
    module, read, section, key, _record = KEYED_STORES[name]
    _save, save_other, read_other = MOVED_STORES[name]
    default = _save_in_default_home(name, monkeypatch)
    (default.parent / "secrets.key").unlink()
    before = default.read_bytes()
    assert module.seal_saved() == 0
    assert not module.store_path().exists() and default.read_bytes() == before
    save_other()
    assert read_other() == "synthetic-second-token"
    assert key not in json.loads(_text(module.store_path()))[section]
    assert default.read_bytes() == before


@pytest.mark.parametrize(
    ("name", "bound"), [("ado", "organization"), ("gitlab", "username"), ("bitbucket", "email")]
)
def test_given_a_sealed_keyed_record_when_its_context_changes_or_its_key_is_lost_then_the_read_fails_closed(
    name, bound
):
    module, read, section, key, _record = KEYED_STORES[name]
    _older_file(name)
    module.seal_saved()
    path = module.store_path()
    sealed = path.read_bytes()
    data = json.loads(sealed)
    data[section][key][bound] = "other@example.com"  # the envelope is bound to the record's context
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RuntimeError, match="could not be decrypted"):
        read()
    path.write_bytes(sealed)
    (_home() / "secrets.key").unlink()
    with pytest.raises(RuntimeError, match=r"secrets key \(secrets.key\) is missing"):
        read()


def test_given_plaintext_files_from_an_older_build_when_setup_seals_them_as_json_then_it_names_files_and_counts_only(
    capsys,
):
    for name in sorted(SEALED_STORES):
        _save, _read, _seal, path, field, record = SEALED_STORES[name]
        path().parent.mkdir(parents=True, exist_ok=True)
        path().write_text(json.dumps({**record, field: TOKEN}), encoding="utf-8")
    for name in sorted(KEYED_STORES):
        _older_file(name)
    args = types.SimpleNamespace(
        seal_secrets=True,
        json=True,
        check=False,
        aws_profile="appsec",
        org_parameter="",
        aws_region=None,
    )
    assert setup_wizard.cmd_setup(args) == 0
    out = capsys.readouterr().out
    assert json.loads(out) == [
        {"file": name, "sealed": 1} for name, _seal in setup_wizard.SEAL_PASSES
    ]
    assert TOKEN not in out and str(_home()) not in out
    assert setup_wizard.cmd_setup(args) == 0
    assert {item["sealed"] for item in json.loads(capsys.readouterr().out)} == {0}


def test_given_a_sealed_servicenow_file_without_its_key_when_instance_only_callers_read_then_no_decryption_runs():
    save, *_ = SEALED_STORES["servicenow"]
    save()
    (_home() / "secrets.key").unlink()
    assert servicenow_credentials.saved_config(secret=False) == dict(SNOW)
    assert servicenow_credentials.has_saved_secret() is True


# ── Logout ────────────────────────────────────────────────────────────────────


def test_given_ado_records_when_logging_out_then_it_answers_a_bool_and_unlinks_the_last():
    assert ado_login.logout() is False
    assert ado_login.logout("contoso") is False
    ado_login.save("Contoso", PAT)
    ado_login.save("Fabrikam", PAT)
    before = ado_login.store_path().read_bytes()
    assert ado_login.logout("nobody") is False
    assert ado_login.store_path().read_bytes() == before
    assert ado_login.logout("CONTOSO") is True
    assert list(ado_login._read_store()) == ["fabrikam"]
    assert ado_login.logout() is True
    assert not ado_login.store_path().exists()


def test_given_gitlab_records_when_logging_out_then_it_answers_how_many_were_removed():
    assert gl.logout() == 0
    gl.save(TOKEN)
    gl.save(TOKEN, base_url=GITLAB_BASE)
    before = gl.store_path().read_bytes()
    assert gl.logout(base_url="https://other.example") == 0
    assert gl.store_path().read_bytes() == before
    assert gl.logout(base_url=GITLAB_BASE + "/") == 1
    assert list(gl._read_store()) == ["https://gitlab.com"]
    gl.save(TOKEN, base_url=GITLAB_BASE)
    assert gl.logout() == 2
    assert not gl.store_path().exists()


def test_given_bitbucket_records_when_logging_out_then_it_answers_a_bool_and_unlinks_the_last():
    assert bl.logout() is False
    bl.save("bitbucket", TOKEN, workspace="acme")
    bl.save("bitbucket-server", TOKEN, base_url=BITBUCKET_DC)
    before = bl.store_path().read_bytes()
    assert bl.logout(workspace="other") is False
    assert bl.store_path().read_bytes() == before
    assert bl.logout(workspace="ACME") is True
    assert list(bl._read_store()) == [BITBUCKET_DC]
    assert bl.logout(base_url=BITBUCKET_DC + "/") is True
    assert not bl.store_path().exists()


LOGOUTS = {
    "ado": (
        ado_login,
        lambda: ado_login.save("Contoso", PAT),
        lambda: ado_login.logout(),
        "pat:contoso",
    ),
    "gitlab": (gl, lambda: gl.save(TOKEN), lambda: gl.logout(), "token:https://gitlab.com"),
    "bitbucket": (
        bl,
        lambda: bl.save("bitbucket", TOKEN, workspace="acme"),
        lambda: bl.logout(),
        "token:bitbucket.org/acme",
    ),
}


@pytest.mark.parametrize("name", sorted(LOGOUTS))
def test_given_a_keyring_that_fails_to_delete_when_logging_out_then_the_error_is_swallowed(
    monkeypatch, name
):
    module, save, logout, user = LOGOUTS[name]
    keyring = _use_keyring(monkeypatch, FakeKeyring(fail_delete=True))
    save()
    assert logout()
    assert keyring.deleted == [(module.KEYRING_SERVICE, user)]
    assert not module.store_path().exists()


SAVES = {
    "ado": (ado_login, lambda: ado_login.save("Fabrikam", PAT)),
    "gitlab": (gl, lambda: gl.save(TOKEN, base_url=GITLAB_BASE)),
    "bitbucket": (bl, lambda: bl.save("bitbucket", TOKEN, workspace="fabrikam")),
    "semgrep": (sp, lambda: sp.save_token(TOKEN, "other")),
}


@pytest.mark.parametrize("name", sorted(SAVES))
def test_given_set_password_raises_when_saving_then_it_propagates_and_the_file_is_untouched(
    monkeypatch, name
):
    module, save = SAVES[name]
    path = module.store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b'{"untouched": true}')
    _use_keyring(monkeypatch, FakeKeyring(fail_set=True))
    with pytest.raises(RuntimeError, match="keyring locked"):
        save()
    assert path.read_bytes() == b'{"untouched": true}'


# ── Keyring users and kill switches ───────────────────────────────────────────


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_given_an_ado_keyring_record_without_a_user_when_read_then_the_user_is_pat(monkeypatch):
    keyring = _use_keyring(monkeypatch, FakeKeyring())
    keyring.passwords[(ado_login.KEYRING_SERVICE, "pat")] = PAT
    _write(
        ado_login.store_path(),
        '{"organizations": {"contoso": {"organization": "contoso", "storage": "keyring"}}}',
    )
    assert ado_login.load("contoso") == (PAT, "OS credential store")
    assert keyring.reads == [(ado_login.KEYRING_SERVICE, "pat")]


@pytest.mark.parametrize(
    ("module", "key", "load"),
    [
        (gl, "https://gitlab.com", lambda: gl.load()[0]),
        (bl, "bitbucket.org/acme", lambda: bl.load("bitbucket", workspace="acme")[0]),
    ],
    ids=["gitlab", "bitbucket"],
)
def test_given_a_gitlab_or_bitbucket_keyring_record_without_a_user_when_read_then_the_user_is_empty(
    monkeypatch, module, key, load
):
    keyring = _use_keyring(monkeypatch, FakeKeyring())
    keyring.passwords[(module.KEYRING_SERVICE, "")] = TOKEN
    _write(
        module.store_path(),
        '{"version": 1, "targets": {"'
        + key
        + '": {"provider": "x", "baseUrl": "'
        + key
        + '", "workspace": "acme", "storage": "keyring"}}}',
    )
    assert load() == TOKEN
    assert keyring.reads == [(module.KEYRING_SERVICE, "")]


def test_given_a_gitlab_entry_whose_base_url_differs_from_its_key_when_read_then_it_is_ignored():
    _write(
        gl.store_path(),
        '{"version": 1, "targets": {'
        '"https://gitlab.com": {"baseUrl": "https://evil.example", "storage": "file", "token": "a-token-1"},'
        '"https://gitlab.corp.example": {"baseUrl": "https://gitlab.corp.example", "storage": "file", '
        '"token": "b-token-2"}}}',
    )
    assert list(gl._read_store()) == [GITLAB_BASE]
    assert gl.load() == ("", "")
    assert gl.load(GITLAB_BASE)[0] == "b-token-2"


KEYRING_READERS = {
    "ado": (
        ado_login,
        '{"organizations": {"contoso": {"organization": "contoso", "storage": "keyring", '
        '"keyring_user": "pat:contoso"}}}',
        "pat:contoso",
        lambda: ado_login.load("contoso")[0],
    ),
    "semgrep": (
        sp,
        '{"deployment": "", "storage": "keyring"}',
        "token",
        lambda: sp.saved_token()[0],
    ),
    "gitlab": (
        gl,
        '{"version": 1, "targets": {"https://gitlab.com": {"provider": "gitlab", '
        '"baseUrl": "https://gitlab.com", "storage": "keyring", "keyring_user": "u"}}}',
        "u",
        lambda: gl.load()[0],
    ),
    "bitbucket": (
        bl,
        '{"version": 1, "targets": {"bitbucket.org/acme": {"provider": "bitbucket", '
        '"workspace": "acme", "storage": "keyring", "keyring_user": "u"}}}',
        "u",
        lambda: bl.load("bitbucket", workspace="acme")[0],
    ),
}
# The kill switch each store obeys today: ADO and Semgrep the profile-worker flag, GitLab and
# Bitbucket THREATLINT_NO_KEYRING. Each ignores the other one.
OBEYS = {
    "ado": "THREATLINT_PROFILE_WORKER",
    "semgrep": "THREATLINT_PROFILE_WORKER",
    "gitlab": "THREATLINT_NO_KEYRING",
    "bitbucket": "THREATLINT_NO_KEYRING",
}


@pytest.mark.parametrize("name", sorted(KEYRING_READERS))
@pytest.mark.parametrize("switch", ["THREATLINT_PROFILE_WORKER", "THREATLINT_NO_KEYRING"])
def test_given_an_existing_keyring_record_when_a_kill_switch_is_set_then_only_its_own_switch_hides_it(
    monkeypatch, name, switch
):
    module, text, user, load = KEYRING_READERS[name]
    keyring = _use_keyring(monkeypatch, FakeKeyring())
    keyring.passwords[(module.KEYRING_SERVICE, user)] = TOKEN
    _write(module.store_path(), text)
    monkeypatch.setenv(switch, "1")
    assert load() == ("" if OBEYS[name] == switch else TOKEN)


@pytest.mark.parametrize(
    ("module", "save"),
    [
        (gl, lambda: gl.save(TOKEN)),
        (bl, lambda: bl.save("bitbucket", TOKEN, workspace="acme")),
    ],
    ids=["gitlab", "bitbucket"],
)
def test_defect_pinned_as_it_is_today_given_a_profile_worker_with_keyring_when_saving_then_the_keyring_is_used(
    monkeypatch, module, save
):
    """Defect, pinned as it is today: profile workers run a null keyring backend, so this token is lost."""
    keyring = _use_keyring(monkeypatch, FakeKeyring())
    monkeypatch.setenv("THREATLINT_PROFILE_WORKER", "1")
    assert save() == "the OS credential store"
    assert len(keyring.passwords) == 1
    assert '"storage": "keyring"' in _text(module.store_path())


# ── Login validation and redirects ────────────────────────────────────────────


@pytest.fixture
def loopback(monkeypatch):
    """Two loopback servers: origin redirects, elsewhere records what reached it."""
    seen: dict[str, list] = {"origin": [], "elsewhere": []}
    servers = {}

    def handler(name, answer):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):  # noqa: N802 - http.server naming
                seen[name].append((self.path, self.headers.get("Authorization")))
                status, location, body = answer(self.path)
                self.send_response(status)
                if location:
                    self.send_header("Location", location(servers))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler

    def start(name, answer):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(name, answer))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers[name] = (f"http://127.0.0.1:{server.server_port}", server, thread)
        return servers[name][0]

    monkeypatch.setattr(urllib.request, "getproxies", dict)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    try:
        yield start, seen
    finally:
        for _origin, server, thread in servers.values():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


def _elsewhere_answer(_path):
    return 200, None, b'{"values": []}'


def _redirect_elsewhere(_path):
    return 302, lambda servers: servers["elsewhere"][0] + "/landed", b""


def _via(origin: str, real_open):
    """Send a validator's https request to a loopback origin, through the module's real opener."""

    def opener(request, timeout):
        path = request.full_url.split("/", 3)[3]
        local = urllib.request.Request(f"{origin}/{path}", headers=dict(request.header_items()))
        return real_open(local, timeout)

    return opener


REDIRECTED = (
    "Bitbucket redirected the token check (HTTP {status}) and the token was not sent on; "
    "use the server's direct base URL"
)


def test_given_a_redirecting_server_when_bitbucket_validates_then_the_token_stays_put(loopback):
    start, seen = loopback
    start("elsewhere", _elsewhere_answer)
    origin = start("origin", _redirect_elsewhere)
    with pytest.raises(bl.BitbucketLoginError) as caught:
        bl.validate(
            "bitbucket-server",
            TOKEN,
            base_url=BITBUCKET_DC,
            opener=_via(origin, lambda request, timeout: bl._urlopen(request, timeout)),
        )
    assert str(caught.value) == REDIRECTED.format(status=302)
    assert seen["origin"] == [("/ctx/rest/api/1.0/repos?limit=1", "Bearer " + TOKEN)]
    assert seen["elsewhere"] == []


def test_given_a_server_that_adds_a_trailing_slash_when_bitbucket_validates_then_it_names_the_redirect(
    loopback,
):
    start, seen = loopback

    def slash(path):
        if "/repos?" in path:
            return 301, lambda servers: path.replace("/repos?", "/repos/?"), b""
        return 200, None, b'{"values": []}'

    origin = start("origin", slash)
    with pytest.raises(bl.BitbucketLoginError) as caught:
        bl.validate(
            "bitbucket-server",
            TOKEN,
            base_url=BITBUCKET_DC,
            opener=_via(origin, lambda request, timeout: bl._urlopen(request, timeout)),
        )
    assert str(caught.value) == REDIRECTED.format(status=301)
    assert TOKEN not in str(caught.value)
    assert [path for path, _ in seen["origin"]] == ["/ctx/rest/api/1.0/repos?limit=1"]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_a_redirect_status_when_bitbucket_validates_then_it_names_the_redirect_not_the_token(
    status,
):
    def opener(request, timeout):
        raise urllib.error.HTTPError(request.full_url, status, "no", {}, None)

    with pytest.raises(bl.BitbucketLoginError) as caught:
        bl.validate("bitbucket", TOKEN, workspace="acme", opener=opener)
    assert str(caught.value) == REDIRECTED.format(status=status)


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (401, "the token is invalid, expired, or needs an email (API token)"),
        (403, "the token lacks repository read access"),
        (404, "the workspace or server path was not found"),
        (304, "HTTP 304"),
        (500, "HTTP 500"),
    ],
)
def test_given_an_http_error_when_bitbucket_validates_then_the_reason_is_mapped(status, reason):
    def opener(request, timeout):
        raise urllib.error.HTTPError(request.full_url, status, "no", {}, None)

    with pytest.raises(bl.BitbucketLoginError) as caught:
        bl.validate("bitbucket", TOKEN, workspace="acme", opener=opener)
    assert str(caught.value) == f"Bitbucket rejected the token: {reason}. {bl.TOKEN_HELP}"
    assert TOKEN not in str(caught.value)


def test_given_a_redirecting_server_when_gitlab_validates_then_it_stops_at_the_redirect(loopback):
    start, seen = loopback
    start("elsewhere", _elsewhere_answer)
    origin = start("origin", _redirect_elsewhere)
    with pytest.raises(gl.GitLabLoginError) as caught:
        gl.validate(
            TOKEN,
            base_url=GITLAB_BASE,
            opener=_via(origin, lambda request, timeout: gl._urlopen(request, timeout)),
        )
    assert str(caught.value) == f"GitLab rejected the token: HTTP 302. {gl.TOKEN_HELP}"
    assert seen["elsewhere"] == []


ADO_REDIRECTED = "Azure DevOps redirected the PAT check (HTTP {status}) and the PAT was not sent on"


def test_given_a_redirect_when_ado_validates_then_the_pat_stays_put(loopback, monkeypatch):
    start, seen = loopback
    start("elsewhere", _elsewhere_answer)
    origin = start("origin", _redirect_elsewhere)
    monkeypatch.setattr(
        "threatlint.tls.ssl_context", lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    )
    with pytest.raises(ado_login.AdoLoginError) as caught:
        ado_login.validate(
            "contoso",
            PAT,
            opener=_via(origin, lambda request, timeout: ado_login._urlopen(request, timeout)),
        )
    assert str(caught.value) == ADO_REDIRECTED.format(status=302)
    [(_path, authorization)] = seen["origin"]
    assert authorization is not None
    assert seen["elsewhere"] == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_a_redirect_status_when_ado_validates_then_it_names_the_redirect_not_the_pat(status):
    def opener(request, timeout):
        raise urllib.error.HTTPError(request.full_url, status, "no", {}, None)

    with pytest.raises(ado_login.AdoLoginError) as caught:
        ado_login.validate("contoso", PAT, opener=opener)
    assert str(caught.value) == ADO_REDIRECTED.format(status=status)
    assert PAT not in str(caught.value)
    assert ado_login.PAT_HELP not in str(caught.value)


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (401, "the PAT is invalid or expired"),
        (403, "the PAT lacks access to this organization"),
        (304, "HTTP 304"),
        (404, "HTTP 404"),
        (500, "HTTP 500"),
    ],
)
def test_given_an_http_error_when_ado_validates_then_the_reason_is_mapped(status, reason):
    def opener(request, timeout):
        raise urllib.error.HTTPError(request.full_url, status, "no", {}, None)

    with pytest.raises(ado_login.AdoLoginError) as caught:
        ado_login.validate("contoso", PAT, opener=opener)
    assert str(caught.value) == f"Azure DevOps rejected the PAT: {reason}. {ado_login.PAT_HELP}"


def test_given_the_tls_context_when_ado_opens_a_request_then_it_refuses_redirects_with_it(
    monkeypatch,
):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    built = []

    class Opener:
        def open(self, request, timeout):
            return ("opened", request, timeout)

    def build_opener(*handlers):
        built.append(handlers)
        return Opener()

    monkeypatch.setattr("threatlint.tls.ssl_context", lambda: context)
    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *a, **k: pytest.fail("no default redirect handling")
    )
    assert ado_login._urlopen("request", 30) == ("opened", "request", 30)
    [handlers] = built
    [redirect] = [h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    assert isinstance(redirect, transport.NoRedirect)
    assert [h._context for h in handlers if isinstance(h, urllib.request.HTTPSHandler)] == [context]


def test_given_a_redirect_when_sidekick_calls_then_authorization_stays_put_and_it_is_not_retried(
    loopback, monkeypatch
):
    start, seen = loopback
    start("elsewhere", _elsewhere_answer)

    def redirect_with_a_body(_path):
        return 302, lambda servers: servers["elsewhere"][0] + "/landed", b"redirect-body-marker"

    origin = start("origin", redirect_with_a_body)
    slept = []
    monkeypatch.setattr(clients, "ssl_context", lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    monkeypatch.setattr(clients.time, "sleep", slept.append)
    with pytest.raises(clients.SidekickError) as caught:
        clients._http(
            f"{origin}/api/now/table/x", headers={"Authorization": "Bearer " + TOKEN}, attempts=5
        )
    host = origin.split("//", 1)[1]
    assert str(caught.value) == (
        f"HTTP 302 from {host}: the request was redirected and was not sent on"
    )
    assert "redirect-body-marker" not in str(caught.value)
    assert TOKEN not in str(caught.value)
    assert seen["origin"] == [("/api/now/table/x", "Bearer " + TOKEN)]
    assert seen["elsewhere"] == []
    assert slept == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_given_a_redirect_status_when_servicenow_requests_then_the_token_is_not_refreshed(
    monkeypatch, status
):
    tokens = []
    monkeypatch.setattr(clients.sn, "access_token", lambda *a: tokens.append(a) or "tok")
    snow = clients.ServiceNow("https://example.service-now.com", "id", "secret")
    opened = []

    class Opener:
        def open(self, request, timeout):
            opened.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, status, "moved", {}, None)

    monkeypatch.setattr(clients.transport, "no_redirect_opener", lambda context=None: Opener())
    monkeypatch.setattr(clients.time, "sleep", lambda _s: pytest.fail("a redirect is not retried"))
    with pytest.raises(clients.SidekickError) as caught:
        snow.request("/api/now/x")
    assert str(caught.value) == (
        f"HTTP {status} from example.service-now.com: the request was redirected and was not sent on"
    )
    assert opened == ["https://example.service-now.com/api/now/x"]
    assert len(tokens) == 1


def test_given_the_tls_context_when_sidekick_opens_a_request_then_it_refuses_redirects_with_it(
    monkeypatch,
):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    built = []

    class Response:
        status, headers = 200, {"Content-Type": "application/json"}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b"{}"

    class Opener:
        def open(self, request, timeout):
            return Response()

    def build_opener(*handlers):
        built.append(handlers)
        return Opener()

    monkeypatch.setattr(clients, "ssl_context", lambda: context)
    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *a, **k: pytest.fail("no default redirect handling")
    )
    assert clients._http("https://example.test/x", headers={}) == (
        200,
        {"Content-Type": "application/json"},
        b"{}",
    )
    [handlers] = built
    [redirect] = [h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    assert isinstance(redirect, transport.NoRedirect)
    assert [h._context for h in handlers if isinstance(h, urllib.request.HTTPSHandler)] == [context]
