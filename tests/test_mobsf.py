"""MobSF (mobsfscan) in the security scanner: mobile-app detection, reviewed ruleset, exceptions, and ruleset tuning."""

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from threatlint import mobsf_ruleset as tuning
from threatlint.security_scanner import engines, mobile
from threatlint.security_scanner.snapshot import snapshot

ANDROID = {
    "app/src/main/AndroidManifest.xml": b"<manifest/>",
    "app/src/main/java/com/x/Login.java": b'class Login {\n  String password = "x";\n}\n',
}
IOS = {
    "App.xcodeproj/project.pbxproj": b"// pbx",
    "App/Info.plist": b"<plist/>",
    "App/Login.swift": b'let key = "x"\n',
}
MOBSF_JSON = {
    "results": {
        "android_hardcoded": {
            "files": [
                {
                    "file_path": "app/src/main/java/com/x/Login.java",
                    "match_lines": [2, 2],
                    "match_string": "password",
                }
            ],
            "metadata": {
                "cwe": "CWE-798: Use of Hard-coded Credentials",
                "owasp-mobile": "M9",
                "masvs": "MSTG-STORAGE-14",
                "description": "Files may contain hardcoded sensitive information like usernames, passwords, keys etc.",
                "severity": "WARNING",
                "reference": "https://mas.owasp.org/",
            },
        },
        "android_logging": {
            "files": [{"file_path": "/outside/evil.java", "match_lines": [1, 1]}],
            "metadata": {"severity": "INFO", "description": "Logging"},
        },
    },
    "errors": [],
}


def test_detection_needs_a_platform_marker_and_matching_source():
    assert mobile.mobile_profile(ANDROID)["platforms"] == ["android"]
    assert mobile.mobile_profile(IOS)["platforms"] == ["ios"]
    assert mobile.mobile_profile({**ANDROID, **IOS})["platforms"] == ["android", "ios"]
    gradle = {
        "build.gradle.kts": b'plugins { id("com.android.application") }',
        "src/A.kt": b"fun a() {}",
    }
    assert mobile.mobile_profile(gradle)["platforms"] == ["android"]
    assert mobile.mobile_profile({"server/app.py": b"print(1)"}) is None
    manifest_only = mobile.mobile_profile({"AndroidManifest.xml": b"<manifest/>"})
    assert (
        manifest_only["platforms"] == []
        and "no Java or Kotlin source" in manifest_only["missing"][0]
    )


def test_snapshot_includes_swift_and_xcode_files(tmp_path):
    for name, data in IOS.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    _binding, files, _coverage = snapshot(str(tmp_path))
    assert {"App/Login.swift", "App.xcodeproj/project.pbxproj", "App/Info.plist"} <= set(files)


def test_ruleset_becomes_valid_mobsf_yaml_and_rejects_unsafe_entries(tmp_path, monkeypatch):
    yaml = pytest.importorskip("yaml")
    path = tmp_path / "rs.json"
    path.write_text(
        json.dumps(
            {
                "schema": mobile.RULESET_SCHEMA,
                "ignore_rules": [{"rule": "android_logging"}],
                "ignore_paths": [{"path": "app/src/test"}],
                "severity_overrides": {"ios_log": "ERROR"},
            }
        )
    )
    config = yaml.safe_load(mobile.mobsf_config(mobile.read_ruleset(path)))
    assert config == [
        {
            "ignore-rules": ["android_logging"],
            "ignore-paths": ["app/src/test"],
            "severity-filter": ["INFO", "WARNING", "ERROR"],
            "severity-overrides": {"ios_log": "ERROR"},
        }
    ]
    assert yaml.safe_load(mobile.mobsf_config(mobile.empty_ruleset()))[0]["ignore-rules"] == []
    path.write_text(
        json.dumps({"schema": mobile.RULESET_SCHEMA, "ignore_paths": [{"path": "../../etc"}]})
    )
    with pytest.raises(ValueError, match="unsafe path"):
        mobile.read_ruleset(path)
    monkeypatch.setenv("THREATLINT_MOBSF_RULESET", str(tmp_path / "custom.json"))
    assert mobile.ruleset_path() == tmp_path / "custom.json"


def test_normalize_keeps_metadata_drops_outside_paths_and_applies_exceptions(tmp_path):
    findings, excepted = mobile.normalize(MOBSF_JSON, str(tmp_path), ANDROID, engines._path)
    assert len(findings) == 1 and excepted == 0
    item = findings[0]
    assert (item["source"], item["ruleId"], item["severity"], item["line"]) == (
        "mobsf",
        "android_hardcoded",
        "MEDIUM",
        2,
    )
    assert item["cwe"] == ["CWE-798"] and "OWASP Mobile M9" in item["impact"]
    findings, excepted = mobile.normalize(
        MOBSF_JSON,
        str(tmp_path),
        ANDROID,
        engines._path,
        [{"rule": "android_hardcoded", "path": "app/src/main/java/com/x/Login.java"}],
    )
    assert findings == [] and excepted == 1


def test_reviewed_exceptions_are_bound_to_exact_file_bytes(tmp_path, monkeypatch):
    source = tmp_path / "Login.java"
    source.write_bytes(b"class A {}")
    manifest = tmp_path / "policy.json"
    entry = {
        "kind": "mobsf",
        "id": "android_hardcoded",
        "path": "Login.java",
        "expires": "2999-01-01",
        "fileHash": hashlib.sha256(b"class A {}").hexdigest(),
        "reportId": "r",
        "findingId": "f",
    }
    manifest.write_text(json.dumps([entry, {**entry, "kind": "vulnerabilities", "id": "CVE-1"}]))
    monkeypatch.setenv("THREATLINT_REVIEWED_TRIVY_POLICY", str(manifest))
    assert mobile.reviewed_exceptions(str(tmp_path)) == [
        {"rule": "android_hardcoded", "path": "Login.java"}
    ]
    source.write_bytes(b"class A { changed }")
    assert mobile.reviewed_exceptions(str(tmp_path)) == []
    assert "vulnerabilities" not in json.dumps(
        engines.reviewed_trivy_policy(str(tmp_path))
    )  # file changed; and mobsf entries are skipped, not rejected


def test_engine_status_is_not_applicable_for_non_mobile_repos_and_runs_for_apps():
    _findings, statuses = engines.external_scans(
        {"app.py": b"x"}, ["mobsf"], which=lambda name: "/synthetic/" + name
    )
    mobsf = next(s for s in statuses if s["id"] == "mobsf")
    assert mobsf["status"] == "not_applicable" and "Not a mobile app" in mobsf["detail"]
    _findings, statuses = engines.external_scans(ANDROID, ["mobsf"], which=lambda name: None)
    assert "pip install mobsfscan" in next(s for s in statuses if s["id"] == "mobsf")["detail"]
    seen = {}

    def runner(engine, directory, profile=None):
        seen.update(engine=engine, profile=profile)
        result = subprocess.CompletedProcess([], 0, json.dumps(MOBSF_JSON), "")
        result.provenance = {"engineVersion": "0.4.5"}
        return result

    findings, statuses = engines.external_scans(
        ANDROID, ["mobsf"], runner=runner, which=lambda name: "/synthetic/" + name
    )
    status = next(s for s in statuses if s["id"] == "mobsf")
    assert seen == {"engine": "mobsf", "profile": mobile.mobile_profile(ANDROID)}
    assert (
        status["status"] == "completed"
        and status["platforms"] == ["android"]
        and [f["source"] for f in findings] == ["mobsf"]
    )


def test_mobsf_is_never_run_unless_requested():
    _findings, statuses = engines.external_scans(
        ANDROID, [], which=lambda name: "/synthetic/" + name, runner=lambda *a: pytest.fail("ran")
    )
    assert next(s for s in statuses if s["id"] == "mobsf")["status"] == "not_requested"


def _report(tmp_path, entries):
    body = "\n".join(
        f"### [FR-{n:03d}] f\n**Original finding**: {orig}\n**Disposition**: {disp}\n"
        + (
            "**Evidence**: Test-only code.\n**Verified Safe Behavior**: Not compiled into the release build.\n"
            if disp == "FALSE POSITIVE"
            else ""
        )
        for n, (orig, disp) in enumerate(entries, 1)
    )
    path = tmp_path / "review.md"
    path.write_text(body)
    return str(path)


def test_plan_ignores_non_shipping_paths_lists_inline_items_and_never_ignores_high_rules(tmp_path):
    findings = [
        {
            "check": "android_logging",
            "path": f"app/src/test/java/T{i}.java",
            "line": i + 1,
            "severity": "LOW",
            "fingerprint": "",
        }
        for i in range(4)
    ]
    findings += [
        {
            "check": "android_logging",
            "path": "app/src/main/java/Main.java",
            "line": 9,
            "severity": "LOW",
            "fingerprint": "",
        }
    ]
    findings += [
        {
            "check": "android_hardcoded",
            "path": f"lib/H{i}.java",
            "line": 1,
            "severity": "HIGH",
            "fingerprint": "",
        }
        for i in range(12)
    ]
    verdicts = [
        (f"android_logging; app/src/test/java/T{i}.java:{i + 1}", "FALSE POSITIVE")
        for i in range(4)
    ]
    verdicts += [("android_logging; app/src/main/java/Main.java:9", "FALSE POSITIVE")]
    verdicts += [(f"android_hardcoded; lib/H{i}.java:1", "FALSE POSITIVE") for i in range(12)]
    from threatlint.abap_scanner import reviewed_verdicts

    plan = tuning.build_plan(findings, reviewed_verdicts([_report(tmp_path, verdicts)]))
    actions = [(p["action"], p["rule"], p.get("path")) for p in plan["proposals"]]
    assert ("ignore-path", "android_logging", "app/src/test/java") in actions
    assert ("inline", "android_logging", "app/src/main/java/Main.java") in actions
    assert not any(
        a == "ignore-rule" and r == "android_hardcoded" for a, r, _p in actions
    )  # HIGH severity stays on


def test_apply_requires_approval_refuses_shipping_paths_and_rolls_back(tmp_path):
    path = tmp_path / "rs.json"
    plan = {
        "schema": tuning.PLAN_SCHEMA,
        "proposals": [
            {
                "action": "ignore-path",
                "rule": "android_logging",
                "path": "app/src/test",
                "reason": "r",
            },
            {"action": "ignore-rule", "rule": "android_logging", "reason": "r"},
        ],
    }
    with pytest.raises(tuning.RulesetError, match="allow-ignore-rule"):
        tuning.apply_plan(plan, approved_by="Lead", path=path)
    with pytest.raises(tuning.RulesetError, match="approved-by"):
        tuning.apply_plan(plan, approved_by=" ", path=path, allow_ignore_rule=True)
    applied = tuning.apply_plan(plan, approved_by="Lead", path=path, allow_ignore_rule=True)
    ruleset = mobile.read_ruleset(path)
    assert [e["path"] for e in ruleset["ignore_paths"]] == ["app/src/test"] and ruleset[
        "ignore_rules"
    ][0]["approved_by"] == "Lead"
    tuning.rollback(applied)
    assert mobile.read_ruleset(path) == mobile.empty_ruleset()
    bad = {
        "schema": tuning.PLAN_SCHEMA,
        "proposals": [
            {"action": "ignore-path", "rule": "x", "path": "app/src/main", "reason": "r"}
        ],
    }
    with pytest.raises(tuning.RulesetError, match="non-shipping"):
        tuning.apply_plan(bad, approved_by="Lead", path=path)


def test_scan_findings_reads_both_scan_formats():
    assert tuning.scan_findings(MOBSF_JSON)[0]["check"] == "android_hardcoded"
    assert (
        tuning.scan_findings(
            {
                "findings": [
                    {"source": "mobsf", "ruleId": "r", "path": "a.java", "line": 3},
                    {"source": "trivy"},
                ]
            }
        )[0]["line"]
        == 3
    )
    with pytest.raises(tuning.RulesetError):
        tuning.scan_findings({"nope": 1})
