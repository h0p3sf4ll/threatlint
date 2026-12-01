"""Feature: every security scanner engine is a registered, frozen EngineSpec that fails closed.

Specifications for the engine registry in security_scanner.engines: its ids and order, that it
cannot be changed at run time, that an unknown or misspelled name is refused rather than routed to a
default engine, and the shared conformance every adapter must pass. No scanner is ever started.
"""

import dataclasses
import inspect
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint.security_scanner import engines, mobile
from threatlint.security_scanner.normalize import MAX_FINDINGS
from threatlint.security_scanner.snapshot import ScannerCancelled, ScannerError

# The reviewed pin of the engine ids and their order, read only by the ids scenario. Every other scenario is
# parametrized over engines.ENGINE_IDS, so a new engine with an ENGINE_FIXTURES row runs through all of them.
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


def test_given_the_spec_contract_when_read_then_every_engine_decides_its_version_key_and_error_coverage():
    # No default: a new engine that returns an "errors" list must say whether that means partial coverage.
    required = {
        field.name
        for field in dataclasses.fields(engines.EngineSpec)
        if field.default is dataclasses.MISSING and field.default_factory is dataclasses.MISSING
    }
    assert {"version_key", "reports_errors"} <= required


def test_given_two_specs_sharing_an_id_when_indexed_then_the_duplicate_is_named():
    # A copied spec that keeps id='trivy' is refused, never silently put in Trivy's place.
    copy = dataclasses.replace(engines.SEMGREP, id="trivy")
    with pytest.raises(ValueError, match="^Duplicate scanner engine: trivy$"):
        engines._index((engines.TRIVY, copy))


def test_given_distinct_specs_when_indexed_then_they_keep_their_order_in_a_read_only_mapping():
    indexed = engines._index((engines.MOBSF, engines.SEMGREP))
    assert list(indexed) == ["mobsf", "semgrep"]
    assert indexed["semgrep"] is engines.SEMGREP
    with pytest.raises(TypeError):
        indexed["trivy"] = engines.TRIVY


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_a_registered_name_when_looked_up_then_its_own_spec_is_returned(name):
    assert engines.engine_spec(name) is engines.ENGINES[name]


@pytest.mark.parametrize("name", UNKNOWN_NAMES)
def test_given_an_unknown_name_when_looked_up_then_it_is_refused_not_defaulted(name):
    with pytest.raises(ScannerError) as raised:
        engines.engine_spec(name)
    assert str(raised.value) == "Unknown scanner engine"


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_each_spec_when_checked_then_its_categories_are_a_known_non_empty_tuple(name):
    spec = engines.ENGINES[name]
    assert isinstance(spec.categories, tuple) and spec.categories
    assert set(spec.categories) <= CATEGORIES
    assert spec.executable and isinstance(spec.install_hint, str)


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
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
def _semgrep_payload(matches):
    return {
        "results": [
            {"check_id": rule, "path": path, "start": {"line": 1}, "extra": {}}
            for rule, path in matches
        ]
    }


def _trivy_payload(matches):
    return {"Results": [{"Target": path, "Secrets": [{"RuleID": rule}]} for rule, path in matches]}


def _mobsf_payload(matches):
    return {
        "results": {
            rule: {"files": [{"file_path": path}], "metadata": {}} for rule, path in matches
        }
    }


# "payload" builds the engine's own JSON from (rule, path) matches; "outside" is what today's
# normaliser keeps for a match outside the snapshot (Semgrep and Trivy keep it without a path).
# "finished" holds status fields a completed run of one inside match ends with, given the provenance
# FINISH_PROVENANCE: finish's fields, or the shared completed detail for an engine without finish.
# "reviewed_exceptions" is the provenance's reviewedExceptions (None: absent, normalize counts none).
ENGINE_FIXTURES = {
    "semgrep": {
        "profile": None,
        "payload": _semgrep_payload,
        "outside": [""],
        "finished": {"mode": "oss", "descriptor": "d"},
        "reviewed_exceptions": None,
    },
    "trivy": {
        "profile": None,
        "payload": _trivy_payload,
        "outside": [""],
        "finished": {"detail": "Scanned the bounded text snapshot; engine matches require review."},
        "reviewed_exceptions": None,
    },
    "mobsf": {
        "profile": {"platforms": ["android"]},
        "payload": _mobsf_payload,
        "outside": [],
        "finished": {
            "detail": "Scanned android source with Threatlint's reviewed ruleset; matches require review."
        },
        "reviewed_exceptions": 0,
    },
}
FINISH_PROVENANCE = {"engineVersion": "1.0.0", "engineMode": "oss", "descriptor": "d"}
SNAPSHOT = {"AndroidManifest.xml": b"<manifest/>", "app/Main.java": b"class Main {}\n"}


def test_given_the_conformance_fixtures_when_collected_then_every_engine_has_one():
    assert set(ENGINE_FIXTURES) == set(engines.ENGINES)


class _Process:
    """A fake engines._run: records each call, answers like the engine, can raise on one call."""

    def __init__(self, raise_on=None, output=None):
        self.calls = []
        self.raise_on = raise_on
        self.output = output

    def __call__(self, args, root, env):
        self.calls.append({"args": list(args), "root": root, "env": dict(env)})
        if self.raise_on == len(self.calls) - 1:
            raise ScannerCancelled("synthetic")
        if "--version" in args or list(args[1:2]) == ["version"]:
            stdout = '{"Version": "0.1.0"}' if "version" in args else "mobsfscan 0.4.0"
        elif "-o" in args:
            text = self.output or '{"results": {}}'
            Path(args[args.index("-o") + 1]).write_text(text, encoding="utf-8")
            stdout = ""
        else:
            stdout = self.output or '{"results": [], "Results": [], "version": "1.0.0"}'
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

    def install(raise_on=None, output=None):
        process = _Process(raise_on, output)
        monkeypatch.setattr(engines, "_run", process)
        return process

    return SimpleNamespace(root=root, install=install)


def _tree(root):
    return sorted(
        (path.relative_to(root).as_posix(), path.read_bytes())
        for path in root.rglob("*")
        if path.is_file()
    )


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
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
    assert completed.provenance["rulePack"]["source"] == spec.rule_pack


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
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


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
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


def _scan(boundary, name, payload):
    boundary.install(output=json.dumps(payload))
    return engines.external_scans(SNAPSHOT, [name], which=lambda n: "/synthetic/" + n)


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_a_match_inside_and_one_outside_when_each_engine_scans_then_no_outside_path_leaks(
    boundary, name
):
    fixture = ENGINE_FIXTURES[name]
    payload = fixture["payload"]([("inside", "app/Main.java"), ("outside", "/elsewhere/b.java")])
    findings, statuses = _scan(boundary, name, payload)
    assert sorted(item["path"] for item in findings) == sorted(
        ["app/Main.java", *fixture["outside"]]
    )
    assert all(item["path"] in ("", *SNAPSHOT) for item in findings)
    assert {item["source"] for item in findings} == {name}
    assert "/elsewhere" not in json.dumps(findings)
    status = next(item for item in statuses if item["id"] == name)
    assert (status["status"], status["findings"]) == ("completed", len(findings))


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_more_matches_than_the_cap_when_each_engine_scans_then_the_cap_is_kept_and_partial(
    boundary, name
):
    matches = [(f"rule{n}", "app/Main.java") for n in range(MAX_FINDINGS + 5)]
    findings, statuses = _scan(boundary, name, ENGINE_FIXTURES[name]["payload"](matches))
    status = next(item for item in statuses if item["id"] == name)
    assert len(findings) == MAX_FINDINGS
    assert (status["status"], status["findings"]) == ("partial", MAX_FINDINGS)


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_a_payload_with_errors_when_each_engine_scans_then_partial_follows_reports_errors(
    boundary, name
):
    spec = engines.ENGINES[name]
    payload = ENGINE_FIXTURES[name]["payload"]([("inside", "app/Main.java")])
    _findings, statuses = _scan(boundary, name, {**payload, "errors": [{"message": "x"}]})
    status = next(item for item in statuses if item["id"] == name)
    assert status["status"] == ("partial" if spec.reports_errors else "completed")


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_each_spec_when_it_normalizes_then_it_returns_findings_and_an_exception_count(
    monkeypatch, name
):
    # MobSF's normalize reads the reviewed-exception manifest named here; the real environment never applies.
    monkeypatch.delenv("THREATLINT_REVIEWED_TRIVY_POLICY", raising=False)
    spec = engines.ENGINES[name]
    payload = ENGINE_FIXTURES[name]["payload"]([("inside", "app/Main.java")])
    findings, excepted = spec.normalize(payload, "/snapshot", SNAPSHOT)
    assert [item["source"] for item in findings] == [name]
    assert excepted is None or isinstance(excepted, int)


IDLE = "Available but not requested; opt-in may download rules or vulnerability databases."
FAILED = "Engine failed or returned invalid output; no clean result is claimed."


def _status_of(statuses, name):
    return next(item for item in statuses if item["id"] == name)


def _never(*_args):
    pytest.fail("the engine must not run")


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_an_installed_engine_not_requested_when_scanned_then_it_is_idle_and_never_runs(name):
    spec = engines.ENGINES[name]
    _findings, statuses = engines.external_scans(
        SNAPSHOT, [], runner=_never, which=lambda n: "/synthetic/" + n
    )
    status = _status_of(statuses, name)
    assert status["status"] == "not_requested"
    assert {key: status[key] for key, _value in spec.idle} == dict(spec.idle)
    assert status["detail"] == dict(spec.idle).get("detail", IDLE)


@pytest.mark.parametrize("requested", [[], list(engines.ENGINE_IDS)])
@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_a_missing_executable_when_scanned_then_it_is_unavailable_even_if_not_requested(
    name, requested
):
    spec = engines.ENGINES[name]
    _findings, statuses = engines.external_scans(
        SNAPSHOT, requested, runner=_never, which=lambda _n: None
    )
    status = _status_of(statuses, name)
    assert status["status"] == "unavailable"
    assert status["detail"] == (
        f"{spec.executable} is not installed; its detection coverage was not evaluated."
        + spec.install_hint
    )


@pytest.mark.parametrize(
    "name", [name for name in engines.ENGINE_IDS if engines.ENGINES[name].applies]
)
def test_given_an_engine_that_does_not_apply_when_scanned_then_not_applicable_comes_first(name):
    spec = engines.ENGINES[name]
    files = {"a.py": b"x = 1\n"}
    _profile, _fields, detail = spec.applies(files)
    assert detail
    for which in (lambda _n: None, lambda n: "/synthetic/" + n):
        _findings, statuses = engines.external_scans(
            files,
            [name],
            runner=_never,
            which=which,
        )
        status = _status_of(statuses, name)
        assert (status["status"], status["detail"]) == ("not_applicable", detail)


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_a_requested_engine_when_run_then_it_sees_only_the_snapshot_and_its_profile_rule(
    name,
):
    spec = engines.ENGINES[name]
    seen = []

    def runner(engine, directory, *profile):
        root = Path(directory)
        seen.append(
            (
                engine,
                sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()),
                profile,
            )
        )
        return subprocess.CompletedProcess([], 2, "stdout-credential", "stderr-credential")

    _findings, statuses = engines.external_scans(
        SNAPSHOT, [name], runner=runner, which=lambda n: "/synthetic/" + n
    )
    [(engine, listing, profile)] = seen
    assert (engine, listing) == (name, sorted(SNAPSHOT))
    # The runner receives a profile argument if and only if the spec decides applicability.
    assert len(profile) == (1 if spec.applies else 0)
    if spec.applies:
        assert profile[0] == spec.applies(SNAPSHOT)[0]
    status = _status_of(statuses, name)
    assert (status["status"], status["detail"]) == ("failed", FAILED)
    assert "credential" not in json.dumps(statuses)


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_a_cancelled_runner_when_each_engine_scans_then_cancellation_propagates(name):
    def runner(*_args):
        raise ScannerCancelled("synthetic")

    with pytest.raises(ScannerCancelled):
        engines.external_scans(SNAPSHOT, [name], runner=runner, which=lambda n: "/synthetic/" + n)


@pytest.mark.parametrize(
    "name", [name for name in engines.ENGINE_IDS if engines.ENGINES[name].finish]
)
def test_given_an_engine_with_finish_when_its_parameters_are_read_then_they_are_provenance_and_profile(
    name,
):
    parameters = inspect.signature(engines.ENGINES[name].finish).parameters
    assert len(parameters) == 2, list(parameters)


@pytest.mark.parametrize("name", engines.ENGINE_IDS)
def test_given_a_completed_engine_when_its_status_is_finished_then_shared_keys_lead_and_fields_merge(
    monkeypatch, name
):
    monkeypatch.delenv("THREATLINT_REVIEWED_TRIVY_POLICY", raising=False)
    fixture = ENGINE_FIXTURES[name]
    payload = fixture["payload"]([("inside", "app/Main.java")])

    def runner(engine, directory, *profile):
        result = subprocess.CompletedProcess([], 0, json.dumps(payload), "")
        result.provenance = dict(FINISH_PROVENANCE)
        return result

    _findings, statuses = engines.external_scans(
        SNAPSHOT, [name], runner=runner, which=lambda n: "/synthetic/" + n
    )
    status = _status_of(statuses, name)
    assert list(status)[:5] == ["id", "categories", "status", "findings", "detail"]
    assert status["status"] == "completed"
    expected = fixture["finished"]
    assert {key: status.get(key) for key in expected} == expected
    excepted = fixture["reviewed_exceptions"]
    provenance = dict(FINISH_PROVENANCE)
    if excepted is not None:
        provenance["reviewedExceptions"] = excepted
    assert status["provenance"] == provenance
