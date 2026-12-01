"""Feature: security scanner engine statuses are reported byte for byte as they are today.

Characterisation pins for engines.external_scans: every status text, field and key order the Workbench
and the CI scripts read, the precedence between not_applicable, unavailable and not_requested, the
partial rules per engine, and the provenance fallback for injected runners. Runners are fakes; no
scanner is ever started.
"""

import json
import subprocess

import pytest

from threatlint.security_scanner import engines
from threatlint.security_scanner.normalize import MAX_FINDINGS
from threatlint.security_scanner.snapshot import ScannerCancelled, ScannerError

ANDROID = {"AndroidManifest.xml": b"<manifest/>", "app/Main.java": b"class Main {}\n"}
PLAIN = {"a.py": b"eval(data)\n"}
MIXED = {**ANDROID, **PLAIN}
ALL = ["semgrep", "trivy", "mobsf"]

IDLE = "Available but not requested; opt-in may download rules or vulnerability databases."
DONE = "Scanned the bounded text snapshot; engine matches require review."
PARTIAL = "Engine reported incomplete coverage."
FAILED = "Engine failed or returned invalid output; no clean result is claimed."
MOBSF_DONE = "Scanned android source with Threatlint's reviewed ruleset; matches require review."
MOBSF_IDLE = "Runs for Android and iOS apps; opt-in."
NOT_MOBILE = (
    "Not a mobile app: No AndroidManifest.xml or Xcode project with mobile source was found."
)

PAYLOADS = {
    "semgrep": {"results": [{"check_id": "r", "path": "a.py", "start": {"line": 1}, "extra": {}}]},
    "trivy": {"Results": [{"Target": "a.py", "Secrets": [{"RuleID": "s", "Severity": "HIGH"}]}]},
    "mobsf": {
        "results": {
            "rule": {
                "files": [{"file_path": "app/Main.java", "match_lines": [1, 1]}],
                "metadata": {"severity": "ERROR", "description": "D"},
            }
        }
    },
}


@pytest.fixture(autouse=True)
def _no_reviewed_policy(monkeypatch):
    monkeypatch.delenv("THREATLINT_REVIEWED_TRIVY_POLICY", raising=False)


def _present(name):
    return "/synthetic/" + name


def _absent(_name):
    return None


def _runner(payloads, *, provenance=True, code=0, calls=None):
    def runner(engine, directory, profile=None):
        if calls is not None:
            calls.append(engine)
        stdout = (
            payloads[engine] if isinstance(payloads[engine], str) else json.dumps(payloads[engine])
        )
        result = subprocess.CompletedProcess([], code, stdout, "")
        if provenance:
            result.provenance = {"engineVersion": "9.9.9", "synthetic": engine}
        return result

    return runner


def _status(engine, status, findings, detail, **extra):
    categories = {"semgrep": ["sast"], "trivy": ["sca", "secrets", "iac"], "mobsf": ["sast"]}
    return {
        "id": engine,
        "categories": categories[engine],
        "status": status,
        "findings": findings,
        "detail": detail,
        **extra,
    }


def _same(statuses, expected):
    assert json.dumps(statuses) == json.dumps(expected)


def test_given_installed_engines_none_requested_when_scanned_then_idle_statuses_are_exact():
    findings, statuses = engines.external_scans(
        ANDROID, [], which=_present, runner=lambda *_: pytest.fail("ran")
    )
    assert findings == []
    _same(
        statuses,
        [
            _status("semgrep", "not_requested", 0, IDLE, mode="auto"),
            _status("trivy", "not_requested", 0, IDLE),
            _status("mobsf", "not_requested", 0, MOBSF_IDLE, platforms=["android"]),
        ],
    )


def test_given_missing_engines_not_requested_when_scanned_then_unavailable_beats_not_requested():
    _findings, statuses = engines.external_scans(ANDROID, [], which=_absent)
    hint = " Install it with `pip install mobsfscan`."
    _same(
        statuses,
        [
            _status(
                "semgrep",
                "unavailable",
                0,
                "semgrep is not installed; its detection coverage was not evaluated.",
                mode="auto",
            ),
            _status(
                "trivy",
                "unavailable",
                0,
                "trivy is not installed; its detection coverage was not evaluated.",
            ),
            _status(
                "mobsf",
                "unavailable",
                0,
                "mobsfscan is not installed; its detection coverage was not evaluated." + hint,
                platforms=["android"],
            ),
        ],
    )


def test_given_a_non_mobile_snapshot_when_scanned_then_not_applicable_beats_unavailable():
    for which in (_absent, _present):
        _findings, statuses = engines.external_scans(PLAIN, ALL, which=which, runner=_runner({}))
        _same(statuses[2:], [_status("mobsf", "not_applicable", 0, NOT_MOBILE)])


def test_given_an_android_manifest_without_source_when_scanned_then_the_missing_part_is_named():
    files = {"AndroidManifest.xml": b"<manifest/>"}
    _findings, statuses = engines.external_scans(files, [], which=_present)
    detail = "Not a mobile app: Android manifest found but no Java or Kotlin source."
    _same(statuses[2:], [_status("mobsf", "not_applicable", 0, detail)])


def test_given_every_engine_completes_when_scanned_then_statuses_and_key_order_are_exact():
    findings, statuses = engines.external_scans(
        MIXED, ALL, which=_present, runner=_runner(PAYLOADS)
    )
    assert [item["source"] for item in findings] == ["semgrep", "trivy", "mobsf"]
    _same(
        statuses,
        [
            _status(
                "semgrep",
                "completed",
                1,
                DONE,
                mode="unrecorded",
                provenance={"engineVersion": "9.9.9", "synthetic": "semgrep"},
                descriptor="Semgrep engine mode not recorded",
            ),
            _status(
                "trivy",
                "completed",
                1,
                DONE,
                provenance={"engineVersion": "9.9.9", "synthetic": "trivy"},
            ),
            _status(
                "mobsf",
                "completed",
                1,
                MOBSF_DONE,
                platforms=["android"],
                provenance={
                    "engineVersion": "9.9.9",
                    "synthetic": "mobsf",
                    "reviewedExceptions": 0,
                },
            ),
        ],
    )


def test_given_payload_errors_when_scanned_then_semgrep_and_mobsf_are_partial_and_trivy_is_not():
    payloads = {
        "semgrep": {"results": [], "errors": [{"x": 1}]},
        "trivy": {"Results": [], "errors": [1]},
        "mobsf": {"results": {}, "errors": [1]},
    }
    _findings, statuses = engines.external_scans(
        MIXED, ALL, which=_present, runner=_runner(payloads)
    )
    _same(
        statuses,
        [
            _status(
                "semgrep",
                "partial",
                0,
                PARTIAL,
                mode="unrecorded",
                provenance={"engineVersion": "9.9.9", "synthetic": "semgrep"},
                descriptor="Semgrep engine mode not recorded",
            ),
            _status(
                "trivy",
                "completed",
                0,
                DONE,
                provenance={"engineVersion": "9.9.9", "synthetic": "trivy"},
            ),
            # MobSF keeps its own detail even when partial.
            _status(
                "mobsf",
                "partial",
                0,
                MOBSF_DONE,
                platforms=["android"],
                provenance={
                    "engineVersion": "9.9.9",
                    "synthetic": "mobsf",
                    "reviewedExceptions": 0,
                },
            ),
        ],
    )


def _over_cap():
    many = MAX_FINDINGS + 5
    return {
        "semgrep": {
            "results": [
                {"check_id": f"r{n}", "path": "a.py", "start": {"line": 1}, "extra": {}}
                for n in range(many)
            ]
        },
        "trivy": {
            "Results": [
                {
                    "Target": "a.py",
                    "Misconfigurations": [{"ID": f"m{n}", "Severity": "LOW"} for n in range(many)],
                }
            ]
        },
        "mobsf": {
            "results": {
                f"rule{n}": {"files": [{"file_path": "app/Main.java"}], "metadata": {}}
                for n in range(many)
            }
        },
    }


@pytest.mark.parametrize("engine", ALL)
def test_given_more_findings_than_the_cap_when_scanned_then_the_cap_is_kept_and_partial(engine):
    findings, statuses = engines.external_scans(
        MIXED, [engine], which=_present, runner=_runner(_over_cap())
    )
    status = next(item for item in statuses if item["id"] == engine)
    assert len(findings) == MAX_FINDINGS
    assert (status["status"], status["findings"]) == ("partial", MAX_FINDINGS)
    expected = MOBSF_DONE if engine == "mobsf" else PARTIAL
    assert status["detail"] == expected


@pytest.mark.parametrize(
    "stdout",
    ["[]", "not json", '"text"'],
)
def test_given_a_non_object_or_invalid_payload_when_scanned_then_every_engine_failed(stdout):
    payloads = dict.fromkeys(ALL, stdout)
    _findings, statuses = engines.external_scans(
        MIXED, ALL, which=_present, runner=_runner(payloads)
    )
    _same(
        statuses,
        [
            _status("semgrep", "failed", 0, FAILED, mode="auto"),
            _status("trivy", "failed", 0, FAILED),
            _status("mobsf", "failed", 0, FAILED, platforms=["android"]),
        ],
    )


# Engine JSON that is an object but whose findings container or items are not the objects the normaliser reads.
MALFORMED = [
    ("semgrep", {"results": "x"}),
    ("semgrep", {"results": ["finding"]}),
    ("semgrep", {"results": [{"check_id": "r", "extra": "x"}]}),
    ("semgrep", {"results": [{"check_id": "r", "start": 5}]}),
    ("trivy", {"Results": "x"}),
    ("trivy", {"Results": ["target"]}),
    ("trivy", {"Results": [{"Target": "a.py", "Vulnerabilities": ["v"]}]}),
    ("trivy", {"Results": [{"Target": "a.py", "Secrets": "ab"}]}),
    ("trivy", {"Results": [{"Misconfigurations": [{"ID": "m", "CauseMetadata": "x"}]}]}),
    ("mobsf", {"results": "x"}),
    ("mobsf", {"results": ["rule"]}),
    ("mobsf", {"results": {"rule": {"metadata": "x"}}}),
    ("mobsf", {"results": {"rule": {"files": ["app/Main.java"]}}}),
]


@pytest.mark.parametrize(
    "engine,payload", MALFORMED, ids=[f"{row[0]}-{json.dumps(row[1])}" for row in MALFORMED]
)
def test_given_engine_output_whose_findings_are_not_objects_when_scanned_then_that_engine_failed_and_the_others_completed(
    engine, payload
):
    # Scanner output is untrusted: findings that are not objects make that engine failed, exactly like any
    # other invalid output, and the other engines keep their results. The process boundary is faked.
    payloads = {**PAYLOADS, engine: payload}
    findings, statuses = engines.external_scans(
        MIXED, ALL, which=_present, runner=_runner(payloads)
    )
    others = [one for one in ALL if one != engine]
    assert [item["source"] for item in findings] == others
    by_id = {status["id"]: status for status in statuses}
    assert (by_id[engine]["status"], by_id[engine]["findings"], by_id[engine]["detail"]) == (
        "failed",
        0,
        FAILED,
    )
    assert "provenance" not in by_id[engine]
    assert [by_id[one]["status"] for one in others] == ["completed", "completed"]


# Engine stdout that parses to a value the normaliser cannot turn into a finding line: a line number of 1e999 or
# Infinity (json.loads gives float('inf'), which int() refuses), or nesting deeper than json.loads can recurse.
# Raw stdout, so the exact text reaches json.loads.
DEEP = "[" * 100000
ESCAPING = [
    (
        "semgrep",
        '{"results":[{"check_id":"r","path":"a.py","start":{"line":1e999},"extra":{}}]}',
    ),
    (
        "semgrep",
        '{"results":[{"check_id":"r","path":"a.py","start":{"line":Infinity},"extra":{}}]}',
    ),
    (
        "trivy",
        '{"Results":[{"Target":"a.py","Misconfigurations":[{"ID":"m","CauseMetadata":{"StartLine":1e999}}]}]}',
    ),
    (
        "trivy",
        '{"Results":[{"Target":"a.py","Secrets":[{"RuleID":"s","StartLine":1e999}]}]}',
    ),
    ("semgrep", DEEP),
    ("trivy", DEEP),
    ("mobsf", DEEP),
]


@pytest.mark.parametrize(
    "engine,stdout",
    ESCAPING,
    ids=[
        "semgrep-line-1e999",
        "semgrep-line-Infinity",
        "trivy-misconfiguration-StartLine-1e999",
        "trivy-secret-StartLine-1e999",
        "semgrep-deep-nesting",
        "trivy-deep-nesting",
        "mobsf-deep-nesting",
    ],
)
def test_given_engine_output_with_an_infinite_line_or_deep_nesting_when_scanned_then_that_engine_failed_and_the_others_completed(
    engine, stdout
):
    # Scanner output is untrusted: a line that is not a finite number, or nesting the parser cannot follow, makes
    # that engine failed exactly like any other invalid output, and the other engines keep their results.
    payloads = {**PAYLOADS, engine: stdout}
    findings, statuses = engines.external_scans(
        MIXED, ALL, which=_present, runner=_runner(payloads)
    )
    others = [one for one in ALL if one != engine]
    assert [item["source"] for item in findings] == others
    by_id = {status["id"]: status for status in statuses}
    assert (by_id[engine]["status"], by_id[engine]["findings"], by_id[engine]["detail"]) == (
        "failed",
        0,
        FAILED,
    )
    assert "provenance" not in by_id[engine]
    assert [by_id[one]["status"] for one in others] == ["completed", "completed"]


def test_given_a_non_zero_exit_with_secret_output_when_scanned_then_failed_shows_neither_text():
    def runner(engine, directory, profile=None):
        return subprocess.CompletedProcess([], 2, "stdout-credential", "stderr-credential")

    _findings, statuses = engines.external_scans(MIXED, ALL, which=_present, runner=runner)
    _same(
        statuses,
        [
            _status("semgrep", "failed", 0, FAILED, mode="auto"),
            _status("trivy", "failed", 0, FAILED),
            _status("mobsf", "failed", 0, FAILED, platforms=["android"]),
        ],
    )
    assert "credential" not in json.dumps(statuses)


@pytest.mark.parametrize("error", [ScannerError("budget"), OSError("x"), KeyError("k")])
def test_given_a_runner_error_when_scanned_then_the_status_is_failed_with_the_generic_detail(
    error,
):
    def runner(engine, directory, profile=None):
        raise error

    _findings, statuses = engines.external_scans(PLAIN, ["trivy"], which=_present, runner=runner)
    assert statuses[1]["status"] == "failed"
    assert statuses[1]["detail"] == FAILED


def test_given_an_engine_unavailable_error_when_scanned_then_its_message_becomes_the_detail():
    def runner(engine, directory, profile=None):
        raise engines.EngineUnavailable(
            "Semgrep CLI is unavailable; detection coverage was not evaluated"
        )

    _findings, statuses = engines.external_scans(PLAIN, ["semgrep"], which=_present, runner=runner)
    _same(
        statuses[:1],
        [
            _status(
                "semgrep",
                "unavailable",
                0,
                "Semgrep CLI is unavailable; detection coverage was not evaluated",
                mode="auto",
            )
        ],
    )


@pytest.mark.parametrize("engine", ALL)
def test_given_a_cancelled_runner_when_scanned_then_cancellation_propagates(engine):
    def runner(engine, directory, profile=None):
        raise ScannerCancelled("synthetic")

    with pytest.raises(ScannerCancelled):
        engines.external_scans(MIXED, [engine], which=_present, runner=runner)


@pytest.mark.parametrize(
    "requested",
    [["mobsf", "trivy", "semgrep"], ["trivy", "trivy"], ["mobsf", "mobsf", "semgrep"]],
)
def test_given_any_requested_order_or_duplicates_when_scanned_then_order_is_fixed_and_runs_once(
    requested,
):
    calls = []
    _findings, statuses = engines.external_scans(
        MIXED, requested, which=_present, runner=_runner(PAYLOADS, calls=calls)
    )
    assert [item["id"] for item in statuses] == ALL
    assert calls == [engine for engine in ALL if engine in requested]


def test_given_any_status_when_reported_then_categories_is_a_list():
    _findings, statuses = engines.external_scans(MIXED, ALL, which=_present, runner=_runner({}))
    assert [item["categories"] for item in statuses] == [
        ["sast"],
        ["sca", "secrets", "iac"],
        ["sast"],
    ]
    assert all(type(item["categories"]) is list for item in statuses)


def test_given_two_and_three_argument_runners_when_scanned_then_only_mobsf_receives_a_profile():
    seen = []

    def runner(engine, directory, *profile):
        seen.append((engine, len(profile)))
        return _runner(PAYLOADS)(engine, directory)

    engines.external_scans(MIXED, ALL, which=_present, runner=runner)
    assert seen == [("semgrep", 0), ("trivy", 0), ("mobsf", 1)]


def test_given_runners_without_provenance_when_scanned_then_the_fallback_provenance_is_exact():
    payloads = {
        "semgrep": {"results": [], "version": "1.2.3"},
        "trivy": {"Results": [], "Version": "0.50.0"},
        "mobsf": {"results": {}, "Version": "0.4.0"},
    }
    _findings, statuses = engines.external_scans(
        MIXED, ALL, which=_present, runner=_runner(payloads, provenance=False)
    )
    unrecorded = {"revision": "unrecorded", "pinned": False}
    _same(
        statuses,
        [
            _status(
                "semgrep",
                "completed",
                0,
                DONE,
                mode="unrecorded",
                provenance={
                    "engineVersion": "1.2.3",
                    "rulePack": {"source": "p/security-audit", **unrecorded},
                },
                descriptor="Semgrep engine mode not recorded",
            ),
            # Trivy's fallback reads "{}", never the scan output.
            _status(
                "trivy",
                "completed",
                0,
                DONE,
                provenance={
                    "engineVersion": "unrecorded",
                    "rulePack": {"source": "Trivy built-in checks", **unrecorded},
                    "databases": {},
                },
            ),
            # The MobSF fallback (an injected runner that sets no provenance) names mobsfscan's
            # own rule pack, as mobile.run does.
            _status(
                "mobsf",
                "completed",
                0,
                MOBSF_DONE,
                platforms=["android"],
                provenance={
                    "engineVersion": "unrecorded",
                    "rulePack": {"source": "mobsfscan built-in rules", **unrecorded},
                    "reviewedExceptions": 0,
                },
            ),
        ],
    )


def test_given_one_mixed_payload_when_normalized_then_semgrep_and_trivy_keep_outside_findings():
    payloads = {
        "semgrep": {
            "results": [
                {"check_id": "in", "path": "a.py", "start": {"line": 1}, "extra": {}},
                {"check_id": "out", "path": "/elsewhere/b.py", "start": {"line": 1}, "extra": {}},
            ]
        },
        "trivy": {
            "Results": [
                {"Target": "a.py", "Secrets": [{"RuleID": "in"}]},
                {"Target": "/elsewhere/b.py", "Secrets": [{"RuleID": "out"}]},
            ]
        },
        "mobsf": {
            "results": {
                "in": {"files": [{"file_path": "app/Main.java"}], "metadata": {}},
                "out": {"files": [{"file_path": "/elsewhere/b.java"}], "metadata": {}},
            }
        },
    }
    counts = {}
    for engine in ALL:
        findings, _statuses = engines.external_scans(
            MIXED, [engine], which=_present, runner=_runner(payloads)
        )
        counts[engine] = sorted(item["path"] for item in findings)
        assert "/elsewhere" not in json.dumps(findings)
    # Semgrep and Trivy keep the finding without its path; mobsf drops it.
    assert counts == {"semgrep": ["", "a.py"], "trivy": ["", "a.py"], "mobsf": ["app/Main.java"]}
