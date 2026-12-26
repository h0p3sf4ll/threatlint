"""Feature: security scanner engines start with exact arguments, environments and provenance.

Characterisation pins for engines.run_engine and engines.engine_provenance and for the gates in front
of them (scan_repository's engine check and the security-scanner --engine choices). The process
boundary (engines._run) is a fake, so no scanner is ever started. Scenarios marked "Defect, pinned as
it is today" record behaviour a later commit is expected to change.
"""

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import semgrep_engine, semgrep_platform, tls
from threatlint.security_scanner import engines, mobile
from threatlint.security_scanner.cli import add_security_scanner_parser
from threatlint.security_scanner.scan import scan_repository
from threatlint.security_scanner.snapshot import ScannerCancelled, ScannerError

ANDROID = {"AndroidManifest.xml": b"<manifest/>", "app/Main.java": b"class Main {}\n"}
UNRECORDED = {"revision": "unrecorded", "pinned": False}
TRIVY_VERSION = {
    "Version": "0.50.1",
    "VulnerabilityDB": {"Version": 2, "UpdatedAt": "2026-11-07T12:00:00Z", "secret": "x"},
}


class _Engines:
    """A fake engines._run that records each call and answers per executable."""

    def __init__(self, monkeypatch, *, which=None, answers=None):
        self.calls = []
        self.answers = answers or {}
        monkeypatch.setattr(tls, "ca_bundle", lambda: None)
        monkeypatch.delenv("SEMGREP_APP_TOKEN", raising=False)
        monkeypatch.delenv("THREATLINT_REVIEWED_TRIVY_POLICY", raising=False)
        # tool_env makes relative PYTHONPATH entries absolute (tests/test_python_module_path.py
        # pins that), so the shell's own value (PYTHONPATH=src) must not reach these pins.
        monkeypatch.delenv("PYTHONPATH", raising=False)
        monkeypatch.setattr(engines, "_run", self)
        monkeypatch.setattr(engines, "shutil", SimpleNamespace(which=which or (lambda _n: None)))
        monkeypatch.setattr(mobile, "shutil", SimpleNamespace(which=lambda n: "/synthetic/" + n))

    def __call__(self, args, root, env):
        name = Path(args[0]).stem
        record = {"name": name, "args": list(args), "root": root, "env": env, "files": {}}
        for flag in ("--config", "--ignorefile"):
            path = Path(args[args.index(flag) + 1]) if flag in args else None
            if path is not None and path.is_file():
                record["files"][flag] = path.read_text(encoding="utf-8")
        self.calls.append(record)
        answer = self.answers.get((name, "--version" in args or "version" in args[1:2]))
        if isinstance(answer, BaseException):
            raise answer
        if callable(answer):
            return answer(args)
        return subprocess.CompletedProcess(args, 0, answer if answer is not None else "{}", "")


def _added(env):
    """What an engine environment holds beyond the process environment."""
    return {key: value for key, value in env.items() if os.environ.get(key) != value}


def _semgrep(monkeypatch, *, engine="oss", token="synthetic-sg-token", version="1.0"):
    seen = {}
    selected = {"cli_version": version, "engine": engine, "descriptor": "synthetic descriptor"}

    def status(**kwargs):
        seen.update(kwargs)
        return selected

    def resolve():
        if token is None:
            raise semgrep_platform.SemgrepError("no token")
        return token, "synthetic"

    monkeypatch.setattr(semgrep_engine, "scanner_status", status)
    monkeypatch.setattr(semgrep_platform, "resolve_token", resolve)
    return seen


SEMGREP_ARGS = [
    "--config",
    "p/security-audit",
    "--json",
    "--quiet",
    "--metrics",
    "off",
    "--disable-version-check",
    "--no-secrets-validation",
    ".",
]


@pytest.mark.parametrize(("mode", "flag"), [("oss", "--oss-only"), ("pro", "--pro")])
def test_given_semgrep_when_run_then_argv_environment_and_provenance_are_exact(
    monkeypatch, mode, flag
):
    seen = _semgrep(monkeypatch, engine=mode)
    fake = _Engines(
        monkeypatch,
        which=lambda n: "/synthetic/" + n,
        answers={("semgrep", False): '{"results": [], "version": "1.100.0", "token": "x"}'},
    )
    result = engines.run_engine("semgrep", "/snapshot")
    [call] = fake.calls
    assert call["args"] == ["/synthetic/semgrep", "scan", flag, *SEMGREP_ARGS]
    assert call["root"] == "/snapshot"
    assert _added(call["env"]) == {
        "SEMGREP_APP_TOKEN": "synthetic-sg-token",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    assert seen == {"environment": tls.tool_env, "token": "synthetic-sg-token"}
    assert json.dumps(result.provenance) == json.dumps(
        {
            "engineVersion": "1.100.0",
            "rulePack": {"source": "p/security-audit", **UNRECORDED},
            "engineMode": mode,
            "descriptor": "synthetic descriptor",
        }
    )


def test_given_no_semgrep_token_and_no_path_entry_when_run_then_no_token_and_a_bare_name(
    monkeypatch,
):
    seen = _semgrep(monkeypatch, token=None)
    fake = _Engines(monkeypatch)
    engines.run_engine("semgrep", "/snapshot")
    [call] = fake.calls
    assert call["args"][:3] == ["semgrep", "scan", "--oss-only"]
    assert "SEMGREP_APP_TOKEN" not in call["env"]
    assert seen["token"] is None


def test_given_no_semgrep_cli_when_scanned_then_engine_unavailable_becomes_the_status(monkeypatch):
    _semgrep(monkeypatch, version="")
    fake = _Engines(monkeypatch)
    _findings, statuses = engines.external_scans(
        {"a.py": b"x\n"}, ["semgrep"], which=lambda n: "/synthetic/" + n
    )
    assert fake.calls == []
    assert statuses[0]["status"] == "unavailable"
    assert statuses[0]["detail"] == (
        "Semgrep CLI is unavailable; detection coverage was not evaluated"
    )


TRIVY_FS = ["--scanners", "vuln,misconfig,secret", "--format", "json", "--quiet", "."]


def test_given_trivy_when_run_then_argv_config_ignore_file_and_version_call_are_exact(
    monkeypatch,
):
    fake = _Engines(monkeypatch, answers={("trivy", True): json.dumps(TRIVY_VERSION)})
    result = engines.run_engine("trivy", "/snapshot")
    scan, version = fake.calls
    config, ignore = scan["args"][3], scan["args"][5]
    assert scan["args"] == ["trivy", "fs", "--config", config, "--ignorefile", ignore, *TRIVY_FS]
    assert Path(config).name == "config.yaml" and Path(ignore).name == "ignore.yaml"
    assert Path(config).parent == Path(ignore).parent
    assert Path(config).parent.name.startswith("threatlint-trivy-policy-")
    assert scan["files"] == {"--config": "{}\n", "--ignorefile": "{}"}
    assert version["args"] == ["trivy", "version", "--format", "json"]
    assert scan["root"] == version["root"] == "/snapshot"
    # One tool_env() copy serves both calls, and it adds nothing to the process environment.
    assert scan["env"] is version["env"]
    assert _added(scan["env"]) == {}
    assert not Path(config).parent.exists()
    assert json.dumps(result.provenance) == json.dumps(
        {
            "engineVersion": "0.50.1",
            "rulePack": {"source": "Trivy built-in checks", **UNRECORDED},
            "databases": {
                "VulnerabilityDB": {"schemaVersion": 2, "updatedAt": "2026-11-07T12:00:00Z"}
            },
            "reviewedExceptions": 0,
        }
    )


@pytest.mark.parametrize(
    "answer",
    [
        lambda args: subprocess.CompletedProcess(args, 1, json.dumps(TRIVY_VERSION), ""),
        OSError("gone"),
        ScannerError("budget"),
        subprocess.SubprocessError("x"),
    ],
)
def test_given_a_failing_trivy_version_call_when_run_then_provenance_is_unrecorded(
    monkeypatch, answer
):
    _Engines(monkeypatch, answers={("trivy", True): answer})
    result = engines.run_engine("trivy", "/snapshot")
    assert result.provenance == {
        "engineVersion": "unrecorded",
        "rulePack": {"source": "Trivy built-in checks", **UNRECORDED},
        "databases": {},
        "reviewedExceptions": 0,
    }


def test_given_a_cancelled_trivy_version_call_when_run_then_cancellation_propagates(monkeypatch):
    _Engines(monkeypatch, answers={("trivy", True): ScannerCancelled("synthetic")})
    with pytest.raises(ScannerCancelled):
        engines.run_engine("trivy", "/snapshot")


def test_given_a_reviewed_trivy_exception_when_run_then_the_ignore_file_and_count_carry_it(
    monkeypatch, tmp_path
):
    fake = _Engines(monkeypatch)
    root = tmp_path / "snapshot"
    root.mkdir()
    (root / "package-lock.json").write_text("{}", encoding="utf-8")
    entry = {
        "kind": "vulnerabilities",
        "id": "CVE-2026-1",
        "path": "package-lock.json",
        "expires": "2999-01-01",
        "fileHash": hashlib.sha256(b"{}").hexdigest(),
        "reportId": "report",
        "findingId": "FR-001",
        "purl": "pkg:npm/x@1",
    }
    manifest = tmp_path / "reviewed.json"
    manifest.write_text(json.dumps([entry]), encoding="utf-8")
    monkeypatch.setenv("THREATLINT_REVIEWED_TRIVY_POLICY", str(manifest))
    result = engines.run_engine("trivy", str(root))
    assert json.loads(fake.calls[0]["files"]["--ignorefile"]) == {
        "vulnerabilities": [
            {
                "id": "CVE-2026-1",
                "paths": ["package-lock.json"],
                "expired_at": "2999-01-01",
                "statement": "Threatlint reviewed false positive report/FR-001",
                "purls": ["pkg:npm/x@1"],
            }
        ]
    }
    assert result.provenance["reviewedExceptions"] == 1


def test_given_an_invalid_reviewed_policy_when_scanned_then_trivy_failed_before_running(
    monkeypatch, tmp_path
):
    fake = _Engines(monkeypatch)
    manifest = tmp_path / "reviewed.json"
    manifest.write_text(json.dumps([{"kind": "unknown", "path": "a.py"}]), encoding="utf-8")
    monkeypatch.setenv("THREATLINT_REVIEWED_TRIVY_POLICY", str(manifest))
    _findings, statuses = engines.external_scans(
        {"a.py": b"x\n"}, ["trivy"], which=lambda n: "/synthetic/" + n
    )
    assert fake.calls == []
    assert statuses[1]["status"] == "failed"
    assert statuses[1]["detail"] == (
        "Engine failed or returned invalid output; no clean result is claimed."
    )


def _mobsf_output(args):
    Path(args[args.index("-o") + 1]).write_text('{"results": {}, "errors": []}', encoding="utf-8")
    return subprocess.CompletedProcess(args, 0, "ignored stdout", "")


@pytest.mark.parametrize(("platforms", "kind"), [(["android"], "android"), ([], "auto")])
def test_given_mobsf_when_run_then_argv_environment_and_provenance_are_exact(
    monkeypatch, tmp_path, platforms, kind
):
    monkeypatch.setenv("THREATLINT_MOBSF_RULESET", str(tmp_path / "absent-ruleset.json"))
    fake = _Engines(
        monkeypatch,
        answers={("mobsfscan", False): _mobsf_output, ("mobsfscan", True): "mobsfscan v0.4.0"},
    )
    profile = {"platforms": platforms} if platforms else None
    result = engines.run_engine("mobsf", "/snapshot", profile)
    scan, version = fake.calls
    output, config = scan["args"][3], scan["args"][5]
    assert scan["args"] == [
        "/synthetic/mobsfscan",
        "--json",
        "-o",
        output,
        "--config",
        config,
        "--type",
        kind,
        "--no-fail",
        "-mp",
        "thread",
        ".",
    ]
    assert Path(output).name == "results.json" and Path(config).name == "ruleset.mobsf"
    assert Path(config).parent.name.startswith("threatlint-mobsf-")
    assert scan["files"]["--config"] == mobile.mobsf_config(mobile.empty_ruleset())
    assert version["args"] == ["/synthetic/mobsfscan", "--version"]
    assert scan["root"] == version["root"] == "/snapshot"
    # One environment copy serves the scan and the version call, as for Trivy.
    assert scan["env"] is version["env"]
    assert _added(scan["env"]) == {} and _added(version["env"]) == {}
    assert result.stdout == '{"results": {}, "errors": []}'
    assert json.dumps(result.provenance) == json.dumps(
        {
            "engineVersion": "0.4.0",
            "platforms": platforms,
            "rulePack": {"source": "mobsfscan built-in rules", **UNRECORDED},
            "ruleset": {"ignoredRules": 0, "ignoredPaths": 0, "severityOverrides": 0},
        }
    )


def test_given_a_cancelled_mobsf_version_call_when_run_then_cancellation_propagates(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_MOBSF_RULESET", str(tmp_path / "absent-ruleset.json"))
    _Engines(monkeypatch, answers={("mobsfscan", True): ScannerCancelled("synthetic")})
    with pytest.raises(ScannerCancelled):
        engines.run_engine("mobsf", "/snapshot", {"platforms": ["android"]})


def test_given_mobsfscan_missing_from_mobile_path_when_scanned_then_mobsf_failed(monkeypatch):
    fake = _Engines(monkeypatch)
    monkeypatch.setattr(mobile, "shutil", SimpleNamespace(which=lambda _n: None))
    _findings, statuses = engines.external_scans(
        ANDROID, ["mobsf"], which=lambda n: "/synthetic/" + n
    )
    assert fake.calls == []
    assert statuses[2]["status"] == "failed"
    assert statuses[2]["detail"] == (
        "Engine failed or returned invalid output; no clean result is claimed."
    )


# tls.tool_env() copies the whole process environment; engines.engine_env() takes the credentials of
# the other engines out, so a SEMGREP_APP_TOKEN exported by the user or CI reaches only Semgrep.
def test_given_an_exported_semgrep_token_when_all_engines_run_then_only_semgrep_receives_it(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_MOBSF_RULESET", str(tmp_path / "absent-ruleset.json"))
    fake = _Engines(
        monkeypatch,
        answers={
            ("semgrep", False): '{"results": []}',
            ("trivy", False): '{"Results": []}',
            ("mobsfscan", False): '{"results": {}}',
        },
    )
    seen = _semgrep(monkeypatch)
    monkeypatch.setattr(
        semgrep_platform, "resolve_token", lambda: (os.environ["SEMGREP_APP_TOKEN"], "env")
    )
    monkeypatch.setenv("SEMGREP_APP_TOKEN", "synthetic-exported-token")
    _findings, statuses = engines.external_scans(
        ANDROID, ["semgrep", "trivy", "mobsf"], which=lambda n: "/synthetic/" + n
    )
    assert [status["status"] for status in statuses] == ["completed"] * 3
    assert seen["token"] == "synthetic-exported-token"
    assert sorted({call["name"] for call in fake.calls}) == ["mobsfscan", "semgrep", "trivy"]
    for call in fake.calls:
        expected = "synthetic-exported-token" if call["name"] == "semgrep" else None
        assert call["env"].get("SEMGREP_APP_TOKEN") == expected


def test_given_semgrep_settings_when_all_engines_run_then_only_semgrep_gets_them(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_MOBSF_RULESET", str(tmp_path / "absent-ruleset.json"))
    _semgrep(monkeypatch)
    fake = _Engines(
        monkeypatch,
        answers={
            ("semgrep", False): '{"results": []}',
            ("trivy", False): '{"Results": []}',
            ("mobsfscan", False): '{"results": {}}',
        },
    )
    monkeypatch.delenv("SEMGREP_SEND_METRICS", raising=False)
    monkeypatch.delenv("SEMGREP_ENABLE_VERSION_CHECK", raising=False)
    engines.external_scans(ANDROID, ["semgrep", "trivy", "mobsf"], which=lambda n: "/x/" + n)
    settings = ("SEMGREP_SEND_METRICS", "SEMGREP_ENABLE_VERSION_CHECK")
    for call in fake.calls:
        held = {key: call["env"][key] for key in settings if key in call["env"]}
        expected = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
        assert held == (expected if call["name"] == "semgrep" else {})


UNKNOWN_NAMES = ["bogus", "trivyy", "Semgrep", " trivy", "trivy ", "", "MOBSF", "mobsfscan"]
# Not a name at all: an unhashable list or dict is refused the same way, never as a TypeError.
UNHASHABLE = [["trivy"], {"trivy": "trivy"}]


@pytest.mark.parametrize("name", UNKNOWN_NAMES + UNHASHABLE)
def test_given_an_unknown_engine_name_when_run_then_it_is_refused_and_nothing_runs(
    monkeypatch, name
):
    fake = _Engines(monkeypatch)
    with pytest.raises(ScannerError) as raised:
        engines.run_engine(name, "/snapshot", {"platforms": ["android"]})
    assert str(raised.value) == "Unknown scanner engine"
    assert fake.calls == []


@pytest.mark.parametrize("name", UNKNOWN_NAMES + UNHASHABLE)
def test_given_an_unknown_engine_name_when_provenance_is_read_then_it_is_refused(name):
    with pytest.raises(ScannerError) as raised:
        engines.engine_provenance(name, '{"Version": "1.2.3"}')
    assert str(raised.value) == "Unknown scanner engine"


GATE = "Choose semgrep, trivy and/or mobsf; the baseline always runs"


@pytest.mark.parametrize(
    "requested", [["trivy", "bogus"], ["Semgrep"], ["trivy "], [""], "trivy", ("trivy",), {"x": 1}]
)
def test_given_an_unknown_or_non_list_engine_value_when_scanning_then_it_is_refused_first(
    requested,
):
    def external(*_args):
        pytest.fail("no engine may run")

    with pytest.raises(ScannerError) as raised:
        scan_repository("/does/not/exist", engines=requested, external=external)
    assert str(raised.value) == GATE


def test_given_an_unhashable_engine_item_when_scanning_then_type_error_is_raised():
    with pytest.raises(TypeError):
        scan_repository("/does/not/exist", engines=[["trivy"]])


def test_given_the_gate_message_when_read_then_it_names_every_registered_engine():
    assert engines.ENGINE_IDS == ("semgrep", "trivy", "mobsf")
    for engine in engines.ENGINE_IDS:
        assert engine in GATE


def _engine_action():
    parser = argparse.ArgumentParser()
    add_security_scanner_parser(parser.add_subparsers())
    return parser, next(
        action
        for sub in parser._subparsers._group_actions
        for action in sub.choices["security-scanner"]._actions
        if action.dest == "engine"
    )


def test_given_the_security_scanner_parser_when_read_then_engine_choices_are_exact():
    parser, action = _engine_action()
    assert action.choices == ("semgrep", "trivy", "mobsf")
    # The choices are the registry's ids, not a second copy of them.
    assert action.choices is engines.ENGINE_IDS
    args = parser.parse_args(["security-scanner", "scan", "--engine", "mobsf", "--engine", "trivy"])
    assert args.engine == ["mobsf", "trivy"]


@pytest.mark.parametrize("value", ["bogus", "Trivy", "trivyy"])
def test_given_an_invalid_engine_choice_when_parsed_then_argparse_exits(value):
    parser, _action = _engine_action()
    with pytest.raises(SystemExit) as raised:
        parser.parse_args(["security-scanner", "scan", "--engine", value])
    assert raised.value.code == 2
