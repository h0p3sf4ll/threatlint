"""Feature: every security scanner engine is a registered, frozen EngineSpec that fails closed.

Specifications for the engine registry in security_scanner.engines: its ids and order, that it
cannot be changed at run time, that an unknown or misspelled name is refused rather than routed to a
default engine, and the shared conformance every adapter must pass. No scanner is ever started.
"""

import dataclasses
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint.security_scanner import engines, mobile
from threatlint.security_scanner.snapshot import ScannerCancelled, ScannerError

IDS = ("semgrep", "trivy", "mobsf")
CATEGORIES = {"sast", "sca", "secrets", "iac"}
UNKNOWN_NAMES = ["bogus", "trivyy", "Semgrep", " trivy", "trivy ", "", "MOBSF", "mobsfscan"]


def test_given_the_registry_when_read_then_its_ids_are_fixed_ordered_and_unique():
    assert tuple(engines.ENGINES) == IDS
    assert engines.ENGINE_IDS == IDS
    assert [spec.id for spec in engines.ENGINES.values()] == list(IDS)


def test_given_the_registry_when_code_tries_to_change_it_then_it_is_refused():
    spec = engines.ENGINES["trivy"]
    with pytest.raises(TypeError):
        engines.ENGINES["extra"] = spec
    with pytest.raises(TypeError):
        del engines.ENGINES["trivy"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.executable = "semgrep"
    assert not hasattr(engines, "register")
    assert not hasattr(engines.ENGINES, "setdefault")


@pytest.mark.parametrize("name", IDS)
def test_given_a_registered_name_when_looked_up_then_its_own_spec_is_returned(name):
    assert engines.engine_spec(name) is engines.ENGINES[name]


@pytest.mark.parametrize("name", UNKNOWN_NAMES)
def test_given_an_unknown_name_when_looked_up_then_it_is_refused_not_defaulted(name):
    with pytest.raises(ScannerError) as raised:
        engines.engine_spec(name)
    assert str(raised.value) == "Unknown scanner engine"


@pytest.mark.parametrize("name", IDS)
def test_given_each_spec_when_checked_then_its_categories_are_a_known_non_empty_tuple(name):
    spec = engines.ENGINES[name]
    assert isinstance(spec.categories, tuple) and spec.categories
    assert set(spec.categories) <= CATEGORIES
    assert spec.executable and isinstance(spec.install_hint, str)


@pytest.mark.parametrize("name", IDS)
def test_given_each_spec_when_provenance_is_read_then_its_own_rule_pack_and_version_key_apply(
    name,
):
    spec = engines.ENGINES[name]
    output = json.dumps({spec.version_key: "1.2.3", "other": "4.5.6", "token": "never-display"})
    provenance = engines.engine_provenance(name, output)
    assert provenance["engineVersion"] == "1.2.3"
    assert provenance["rulePack"] == {
        "source": spec.rule_pack,
        "revision": "unrecorded",
        "pinned": False,
    }
    assert ("databases" in provenance) is bool(spec.databases)
    assert "never-display" not in json.dumps(provenance)


# Each registered engine's conformance fixture. A new engine must add a row here: the completeness
# scenario below fails until it does, so it cannot skip the shared suite.
ENGINE_FIXTURES = {
    "semgrep": {"profile": None},
    "trivy": {"profile": None},
    "mobsf": {"profile": {"platforms": ["android"]}},
}
SNAPSHOT = {"AndroidManifest.xml": b"<manifest/>", "app/Main.java": b"class Main {}\n"}


def test_given_the_conformance_fixtures_when_collected_then_every_engine_has_one():
    assert set(ENGINE_FIXTURES) == set(engines.ENGINES)


class _Process:
    """A fake engines._run: records each call, answers like the engine, can raise on one call."""

    def __init__(self, raise_on=None):
        self.calls = []
        self.raise_on = raise_on

    def __call__(self, args, root, env):
        self.calls.append({"args": list(args), "root": root, "env": dict(env)})
        if self.raise_on == len(self.calls) - 1:
            raise ScannerCancelled("synthetic")
        if "--version" in args or list(args[1:2]) == ["version"]:
            stdout = '{"Version": "0.1.0"}' if "version" in args else "mobsfscan 0.4.0"
        elif "-o" in args:
            Path(args[args.index("-o") + 1]).write_text('{"results": {}}', encoding="utf-8")
            stdout = ""
        else:
            stdout = '{"results": [], "Results": [], "version": "1.0.0"}'
        return subprocess.CompletedProcess(args, 0, stdout, "")


@pytest.fixture
def boundary(monkeypatch, tmp_path):
    """Fakes at the process boundary only; the adapters' own code runs."""
    from threatlint import semgrep_engine, semgrep_platform, tls

    monkeypatch.setattr(tls, "ca_bundle", lambda: None)
    for name in ("SEMGREP_APP_TOKEN", "THREATLINT_REVIEWED_TRIVY_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("THREATLINT_MOBSF_RULESET", str(tmp_path / "absent-ruleset.json"))
    monkeypatch.setattr(semgrep_platform, "resolve_token", lambda: ("synthetic-credential", "t"))
    selected = {"cli_version": "1.0", "engine": "oss", "descriptor": "synthetic"}
    monkeypatch.setattr(semgrep_engine, "scanner_status", lambda **_: selected)
    monkeypatch.setattr(engines, "shutil", SimpleNamespace(which=lambda _name: None))
    monkeypatch.setattr(mobile, "shutil", SimpleNamespace(which=lambda n: "/synthetic/" + n))
    root = tmp_path / "snapshot"
    for name, data in SNAPSHOT.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)

    def install(raise_on=None):
        process = _Process(raise_on)
        monkeypatch.setattr(engines, "_run", process)
        return process

    return SimpleNamespace(root=root, install=install)


def _tree(root):
    return sorted(
        (path.relative_to(root).as_posix(), path.read_bytes())
        for path in root.rglob("*")
        if path.is_file()
    )


@pytest.mark.parametrize("name", IDS)
def test_given_each_adapter_when_it_runs_then_it_calls_only_its_executable_in_the_snapshot(
    boundary, name
):
    spec = engines.ENGINES[name]
    process = boundary.install()
    before, environ = _tree(boundary.root), dict(os.environ)
    completed = spec.run(str(boundary.root), ENGINE_FIXTURES[name]["profile"])
    assert process.calls
    for call in process.calls:
        assert Path(call["args"][0]).stem == spec.executable
        assert call["root"] == str(boundary.root)
        # Every temporary file the adapter named is gone after the run.
        for arg in call["args"][1:]:
            if os.path.isabs(arg):
                assert not Path(arg).exists()
    assert _tree(boundary.root) == before
    assert dict(os.environ) == environ
    assert isinstance(completed.provenance["engineVersion"], str)
    assert set(completed.provenance["rulePack"]) == {"source", "revision", "pinned"}


@pytest.mark.parametrize("name", IDS)
def test_given_each_adapter_when_any_of_its_processes_is_cancelled_then_cancellation_propagates(
    boundary, name
):
    spec = engines.ENGINES[name]
    process = boundary.install()
    spec.run(str(boundary.root), ENGINE_FIXTURES[name]["profile"])
    count = len(process.calls)
    assert count >= 1
    for index in range(count):
        boundary.install(raise_on=index)
        with pytest.raises(ScannerCancelled):
            spec.run(str(boundary.root), ENGINE_FIXTURES[name]["profile"])


@pytest.mark.parametrize("name", IDS)
def test_given_a_resolved_credential_when_each_adapter_runs_then_only_its_owner_receives_it(
    boundary, name
):
    # Credentials resolved by an adapter (not exported by the user) stay with their owner. An
    # exported credential still reaches every engine: see the tool_env defect pin.
    spec = engines.ENGINES[name]
    process = boundary.install()
    spec.run(str(boundary.root), ENGINE_FIXTURES[name]["profile"])
    foreign = {
        credential
        for other in engines.ENGINES.values()
        if other is not spec
        for credential in other.credential_env
    }
    for call in process.calls:
        assert not foreign & set(call["env"])
        for credential in spec.credential_env:
            assert call["env"][credential] == "synthetic-credential"
