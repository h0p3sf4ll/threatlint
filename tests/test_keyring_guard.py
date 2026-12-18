"""Feature: the test suite cannot reach the developer's OS keyring.

An autouse fixture in conftest.py makes the real `keyring` package unimportable while a test runs, so a credential
store that saves a synthetic token takes its no-keyring path instead of writing into Credential Manager, Keychain or
Secret Service. The keyring below is a stand-in package written into the test's own folder that records every call
in a file; nothing here touches a real keyring, with or without the guard, or the developer's home folder.
"""

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

from threatlint import ado_login, bitbucket_login as bl, gitlab_login as gl, org_config
from threatlint import semgrep_platform as sp

TOKEN = "keyring-guard-synthetic-token-0123456789"

STAND_IN = """
import json

LOG = {log!r}


def _record(*call):
    with open(LOG, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(call) + "\\n")


def get_keyring():
    _record("get_keyring")
    return "stand-in-backend"


def set_password(service, user, secret):
    _record("set_password", service, user)


def get_password(service, user):
    _record("get_password", service, user)


def delete_password(service, user):
    _record("delete_password", service, user)
"""

# Each store's own save, and the path it reports when it took the no-keyring path.
STORES = {
    "ado": (lambda: ado_login.save("contoso", TOKEN), ado_login.store_path),
    "bitbucket": (lambda: bl.save("bitbucket", TOKEN, workspace="acme"), bl.store_path),
    "gitlab": (lambda: gl.save(TOKEN), gl.store_path),
    "semgrep": (lambda: sp.save_token(TOKEN), sp.store_path),
}


# Where the stand_in fixture writes the stand-in package, relative to the folder that holds its call log.
STAND_IN_INIT = Path("site", "keyring", "__init__.py")


@pytest.fixture
def stand_in(tmp_path, tmp_path_factory, monkeypatch):
    """A recording `keyring` package first on sys.path, every kill switch unset and a private home folder; answers
    the call log's path."""
    init = tmp_path / STAND_IN_INIT
    init.parent.mkdir(parents=True)
    log = tmp_path / "keyring-calls.log"
    init.write_text(STAND_IN.format(log=str(log)), encoding="utf-8")
    monkeypatch.syspath_prepend(str(init.parent.parent))
    # The Bitbucket and GitLab stores keep their files under the home folder (Path.home(): USERPROFILE on Windows,
    # HOME elsewhere), not under THREATLINT_HOME, so without this the saves here write into the developer's profile.
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    # A precondition of every save here: a store whose file is outside this run's temporary folder stops the
    # scenario before it writes anything.
    base = tmp_path_factory.getbasetemp().resolve()
    outside = [
        name for name, (_save, path) in STORES.items() if not path().resolve().is_relative_to(base)
    ]
    assert not outside, f"store files outside this run's temporary folder: {outside}"
    for name in (
        "THREATLINT_NO_KEYRING",
        "THREATLINT_PROFILE_WORKER",
        "SEMGREP_APP_TOKEN",
        *ado_login.ENV_NAMES,
        *org_config.ENV.values(),
        gl.ENV_TOKEN,
        gl.ENV_URL,
        bl.ENV_TOKEN,
        bl.ENV_EMAIL,
        bl.ENV_URL,
    ):
        monkeypatch.delenv(name, raising=False)
    return log


def _calls(log):
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("store", list(STORES))
def test_given_the_stand_in_when_each_store_names_its_file_then_the_file_is_in_this_runs_temporary_folder(
    stand_in, store, tmp_path_factory
):
    # The scenarios below save a synthetic token through each store's own save. A store file in the developer's
    # home folder would put that token into the developer's own ~/.threatlint; this names the file and saves nothing.
    _save, store_path = STORES[store]

    assert store_path().resolve().is_relative_to(tmp_path_factory.getbasetemp().resolve())


@pytest.mark.parametrize("store", list(STORES))
def test_given_a_recording_keyring_on_sys_path_when_each_store_saves_a_credential_then_no_call_is_recorded(
    keyring_guard, stand_in, store
):
    save, store_path = STORES[store]

    assert save() == str(store_path())

    assert _calls(stand_in) == []
    # The credential went to the file (sealed or not, the store's own business), not to the keyring.
    assert '"storage": "file"' in store_path().read_text(encoding="utf-8")


def test_given_a_recording_keyring_on_sys_path_when_keyring_is_imported_then_the_import_fails(
    keyring_guard, stand_in
):
    with pytest.raises(ImportError):
        import keyring  # noqa: F401, PLC0415
    assert _calls(stand_in) == []


def _load_stand_in(log):
    """The stand-in package that the stand_in fixture wrote beside log, loaded from its own file, never found
    through sys.path."""
    spec = importlib.util.spec_from_file_location("keyring", log.parent / STAND_IN_INIT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("store", list(STORES))
def test_given_the_guard_is_lifted_when_each_store_saves_then_the_stand_in_records_the_call(
    keyring_guard, stand_in, monkeypatch, store
):
    # The control for the scenario above: without the guard the same save reaches the stand-in, so its empty log
    # proves the guard, not a broken stand-in or a kill switch. The stand-in is put in sys.modules explicitly: were
    # the real `keyring` resolved first through sys.path, these saves would write into the developer's OS store.
    module = _load_stand_in(stand_in)
    monkeypatch.setitem(sys.modules, "keyring", module)
    save, _store_path = STORES[store]

    assert sys.modules["keyring"] is module
    assert save() == "the OS credential store"

    assert [call[0] for call in _calls(stand_in)] == ["get_keyring", "set_password"]


def test_given_a_test_installs_its_own_fake_keyring_when_a_store_saves_then_its_fake_records_the_call(
    keyring_guard, stand_in, monkeypatch
):
    stored = []
    fake = types.SimpleNamespace(
        get_keyring=lambda: "fake-backend",
        set_password=lambda *values: stored.append(values),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake)

    assert ado_login.save("contoso", TOKEN) == "the OS credential store"

    assert stored == [(ado_login.KEYRING_SERVICE, "pat:contoso", TOKEN)]
    assert _calls(stand_in) == []


@pytest.mark.parametrize("before", ["a module", "absent"])
def test_given_the_guard_is_installed_when_its_patch_is_undone_then_sys_modules_is_restored(
    keyring_guard, before
):
    # This checks the patch mechanism the fixture uses, not the fixture's own teardown.
    outer, inner = pytest.MonkeyPatch(), pytest.MonkeyPatch()
    previous = types.ModuleType("keyring")
    try:
        if before == "a module":
            outer.setitem(sys.modules, "keyring", previous)
        else:
            outer.delitem(sys.modules, "keyring", raising=False)

        keyring_guard.install(inner)
        assert sys.modules["keyring"] is None
        inner.undo()

        if before == "a module":
            assert sys.modules["keyring"] is previous
        else:
            assert "keyring" not in sys.modules
    finally:
        inner.undo()
        outer.undo()
    # The autouse guard is in place again for the rest of this test.
    assert sys.modules["keyring"] is None
