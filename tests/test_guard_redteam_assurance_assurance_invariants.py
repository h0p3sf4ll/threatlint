"""Feature: the assurance gate fails closed, never falls back, and always tears down.

Characterisation pins for threatlint.assurance with an injected SAST runner, faked Semgrep
seams and a fake environment provider: no Semgrep, no Docker, no network.
"""

import json
import os
import types
from urllib.parse import unquote

import pytest

from threatlint import dast, semgrep_engine, semgrep_platform
from threatlint import runtime_env as rt
from threatlint.assurance import appclass, gate, pipeline, sast, vendors
from threatlint.assurance import dast as dynamic
from threatlint.avit_resolve import ResolveError
from threatlint.runtime_models import Plan, Service


class FakeEnv:
    name = "fake"

    def __init__(self, fail=None, reflect=False):
        self.fail = fail or {}
        self.reflect = reflect
        self.calls = []

    def _step(self, name):
        self.calls.append(name)
        if name in self.fail:
            raise self.fail[name]

    def provision(self, state, plan):
        self._step("provision")

    def deploy(self, state):
        self._step("deploy")
        state["health"] = {"healthy": True, "default_route": False, "path": "/health"}

    def run_tests(self, state):
        self._step("run_tests")

    def probe(self, state, requests):
        self.calls.append("probe")
        if self.reflect:
            return [
                {
                    "id": r["id"],
                    "status": 200,
                    "headers": [["content-type", "text/html"]],
                    "body": "<html>" + unquote(r["path"] + (r.get("body") or "")) + "</html>",
                }
                for r in requests
            ]
        headers = [
            ["content-type", "text/html"],
            ["x-content-type-options", "nosniff"],
            ["content-security-policy", "default-src 'self'"],
            ["x-frame-options", "DENY"],
        ]
        return [{"id": r["id"], "status": 200, "headers": headers, "body": "ok"} for r in requests]

    def teardown(self, state):
        self._step("teardown")
        state["teardown"] = {"containers": 1}


def _plan():
    service = Service("app", "node:20-slim", role="app", port=3000)
    return Plan(
        stack="node",
        services=[service],
        app="app",
        port=3000,
        health_paths=["/health"],
        test_command="npm test",
    )


def _runner(*severities):
    results = [
        {
            "check_id": f"rule.{index}",
            "path": "app.py",
            "start": {"line": index + 1},
            "extra": {"message": "m", "severity": "ERROR", "metadata": {"severity": severity}},
        }
        for index, severity in enumerate(severities)
    ]
    stdout = json.dumps({"results": results})
    return lambda checkout, config: types.SimpleNamespace(stdout=stdout, stderr="", returncode=0)


def _failing_runner(checkout, config):
    raise ResolveError("Semgrep scan failed; no fallback engine was run")


def _args(tmp_path, **overrides):
    base = dict(
        repo=str(tmp_path / "src"),
        branch="main",
        work=str(tmp_path / "run"),
        semgrep_config="auto",
        env_provider="fake",
        keep_checkout=False,
        _sast_runner=None,
    )
    base.update(overrides)
    return types.SimpleNamespace(**base)


@pytest.fixture
def fake_repo(monkeypatch, tmp_path):
    (tmp_path / "src").mkdir(exist_ok=True)

    def clone(target, directory):
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "server.js"), "w", encoding="utf-8") as handle:
            handle.write("app.get('/search', (req, res) => res.send(req.query['q']));\n")

    monkeypatch.setattr(dast, "clone", clone)
    monkeypatch.setattr(rt, "detect", lambda *a, **k: _plan())


@pytest.fixture
def removed(monkeypatch):
    calls = []

    def remove(path):
        calls.append(path)
        return False

    monkeypatch.setattr(pipeline.ar, "remove_checkout", remove)
    return calls


@pytest.fixture
def fake_semgrep(monkeypatch):
    calls = {"run": []}

    def install(engine="oss", returncode=0, stdout='{"results": []}', token=None):
        def status(*, environment, token=None):
            calls["status_token"] = token
            return {"engine": engine, "descriptor": f"{engine} engine"}

        def run(args, cwd=None, token=None, *, environment, error_type):
            calls["run"].append(list(args))
            return types.SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")

        def resolve_token(profile=None):
            if token is None:
                raise semgrep_platform.SemgrepError("no token")
            return token, "env"

        monkeypatch.setattr(semgrep_engine, "scanner_status", status)
        monkeypatch.setattr(semgrep_engine, "run", run)
        monkeypatch.setattr(semgrep_platform, "resolve_token", resolve_token)
        return calls

    return install


def _state(tmp_path):
    return json.loads((tmp_path / "run" / pipeline.STATE_FILE).read_text(encoding="utf-8"))


def test_given_semgrep_exits_non_zero_when_the_runner_runs_then_it_raises_with_no_fallback(
    fake_semgrep,
):
    calls = fake_semgrep(returncode=2)

    with pytest.raises(ResolveError, match="no fallback engine was run"):
        sast._semgrep_runner("checkout-dir", "auto")

    assert len(calls["run"]) == 1


@pytest.mark.parametrize(("engine", "flag"), [("oss", "--oss-only"), ("pro", "--pro")])
def test_given_the_verified_engine_when_semgrep_runs_then_one_scan_uses_that_engine_without_metrics(
    fake_semgrep, engine, flag
):
    calls = fake_semgrep(engine=engine)

    completed = sast._semgrep_runner("checkout-dir", "p/default")

    [argv] = calls["run"]
    assert argv[:2] == ["scan", flag]
    assert argv[argv.index("--config") + 1] == "p/default"
    assert argv[argv.index("--metrics") + 1] == "off"
    assert "--json" in argv
    assert argv[-1] == "checkout-dir"
    assert completed.threatlint_engine == f"{engine} engine"


def test_given_no_semgrep_token_when_the_runner_runs_then_it_scans_without_a_token(fake_semgrep):
    calls = fake_semgrep(token=None)

    sast._semgrep_runner("checkout-dir", "auto")

    assert calls["status_token"] is None
    assert len(calls["run"]) == 1


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        (json.dumps({"results": [], "errors": [{"message": "parse"}]}), "scan errors"),
        ("Traceback: semgrep crashed", "did not return readable JSON: Traceback: semgrep crashed"),
    ],
)
def test_given_a_broken_semgrep_result_when_scanned_then_it_raises_instead_of_reporting_clean(
    stdout, message
):
    def runner(checkout, config):
        return types.SimpleNamespace(stdout=stdout, stderr="", returncode=0)

    with pytest.raises(ResolveError, match=message):
        sast.scan("checkout-dir", runner=runner)


def test_given_a_tripped_stage_and_an_errored_stage_when_judged_then_the_run_is_disqualified():
    stages = [
        {"name": "static analysis (SAST)", "status": "error", "gate": {}},
        {"name": "dynamic analysis (Invicti)", "status": "ran", "gate": {"tripped": True}},
    ]

    assert gate.verdict(stages) == ("DISQUALIFIED", "dynamic analysis (Invicti)")


@pytest.mark.parametrize(
    ("severities", "tripped"),
    [
        (["HIGH"], True),
        (["CRITICAL"], True),
        (["high"], True),
        (["Critical"], True),
        (["MEDIUM", "LOW"], False),
        (["BLOCKER"], False),
        ([None], False),
        ([], False),
    ],
)
def test_given_any_casing_or_unknown_severity_when_gated_then_only_critical_or_high_trip(
    severities, tripped
):
    result = gate.evaluate([{"severity": severity} for severity in severities])

    assert result["tripped"] is tripped
    assert sum(result["counts"].values()) == len(severities)


def test_given_semgrep_cannot_run_when_dynamic_is_clean_then_the_verdict_is_error_not_qualified(
    tmp_path, fake_repo, removed
):
    env = FakeEnv()

    code = pipeline.run(_args(tmp_path, _sast_runner=_failing_runner), env=env)

    state = _state(tmp_path)
    sast_stage, dynamic_stage = state["stages"]
    assert code == 1
    assert state["verdict"] == "ERROR"
    assert sast_stage["status"] == "error"
    assert "no fallback engine" in sast_stage["note"]
    assert dynamic_stage["status"] == "ran"
    assert "probe" in env.calls
    assert "_sast_runner" not in state
    assert removed == [os.path.join(os.path.realpath(str(tmp_path / "run")), "repo")]


def test_given_semgrep_cannot_run_when_dynamic_trips_then_the_run_is_disqualified_at_dynamic(
    tmp_path, fake_repo, removed
):
    code = pipeline.run(_args(tmp_path, _sast_runner=_failing_runner), env=FakeEnv(reflect=True))

    state = _state(tmp_path)
    assert code == 1
    assert state["verdict"] == "DISQUALIFIED"
    assert state["disqualified_at"] == "dynamic analysis (Invicti)"


def test_given_teardown_raises_when_the_web_stage_runs_then_its_findings_still_stand(
    tmp_path, fake_repo
):
    env = FakeEnv(fail={"teardown": RuntimeError("docker gone")}, reflect=True)
    checkout = tmp_path / "repo"
    dast.clone({}, str(checkout))

    result = dynamic.web_dynamic(str(checkout), str(tmp_path), {"web_url": "x"}, "tl-r1", env=env)

    assert result["teardown"] == {"error": "teardown failed"}
    assert any(item["severity"] in ("HIGH", "CRITICAL") for item in result["findings"])
    assert gate.evaluate(result["findings"])["tripped"] is True


def test_given_provision_fails_when_the_web_stage_runs_then_teardown_runs_and_invicti_is_skipped(
    tmp_path, fake_repo, monkeypatch
):
    submitted = []
    monkeypatch.setattr(vendors, "submit_invicti", lambda context: submitted.append(context) or {})
    env = FakeEnv(fail={"provision": RuntimeError("build failed")})

    with pytest.raises(RuntimeError, match="build failed"):
        dynamic.web_dynamic(str(tmp_path), str(tmp_path), {}, "tl-r1", env=env)

    assert env.calls == ["provision", "teardown"]
    assert submitted == []


def test_given_provision_fails_when_the_pipeline_runs_then_the_stage_errors_and_teardown_ran(
    tmp_path, fake_repo, removed
):
    env = FakeEnv(fail={"provision": RuntimeError("build failed")})

    code = pipeline.run(_args(tmp_path, _sast_runner=_runner("LOW")), env=env)

    state = _state(tmp_path)
    assert code == 1
    assert state["verdict"] == "ERROR"
    assert state["stages"][1]["status"] == "error"
    assert state["stages"][1]["note"] == "build failed"
    assert env.calls[-1] == "teardown"
    assert (tmp_path / "run" / pipeline.REPORT_FILE).is_file()


# Defect, pinned as it is today: the provider lookup sits outside any try, so an unknown provider
# raises after SAST ran, leaving no verdict, no report and the checkout on disk.
def test_given_an_unknown_provider_when_the_pipeline_runs_then_it_raises_with_no_verdict(
    tmp_path, fake_repo, removed
):
    args = _args(tmp_path, _sast_runner=_runner("LOW"), env_provider="no-such-provider")

    with pytest.raises(rt.EnvError, match="Unknown environment provider"):
        pipeline.run(args, env=None)

    state = _state(tmp_path)
    assert [stage["kind"] for stage in state["stages"]] == ["sast"]
    assert "verdict" not in state
    assert not (tmp_path / "run" / pipeline.REPORT_FILE).exists()
    assert removed == []


# Defect, pinned as it is today: clone and classification sit outside any try, so a classification
# error leaves no state, no report and the checkout on disk.
def test_given_classification_fails_when_the_pipeline_runs_then_nothing_is_recorded_or_cleaned(
    tmp_path, fake_repo, removed, monkeypatch
):
    def broken(checkout):
        raise OSError("unreadable checkout")

    monkeypatch.setattr(appclass, "classify", broken)

    with pytest.raises(OSError, match="unreadable checkout"):
        pipeline.run(_args(tmp_path, _sast_runner=_runner("LOW")), env=FakeEnv())

    assert not (tmp_path / "run" / pipeline.STATE_FILE).exists()
    assert (tmp_path / "run" / "repo").is_dir()
    assert removed == []


def test_given_a_directory_symlink_to_a_mobile_project_when_classified_then_it_is_not_followed(
    tmp_path, symlink
):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
    checkout = tmp_path / "repo"
    checkout.mkdir()
    symlink(checkout / "linked", outside, target_is_directory=True)

    assert appclass.classify(str(checkout))["type"] == "web"


@pytest.mark.parametrize(
    ("name", "marker", "limit"),
    [
        ("package.json", '"react-native"', 40000),
        ("build.gradle", "com.android.application", 20000),
        ("pubspec.yaml", "flutter:", 20000),
    ],
)
def test_given_a_mobile_marker_beyond_the_read_bound_when_classified_then_it_is_not_seen(
    tmp_path, name, marker, limit
):
    near = tmp_path / "near"
    far = tmp_path / "far"
    near.mkdir()
    far.mkdir()
    (near / name).write_text(" " * (limit - len(marker)) + marker, encoding="utf-8")
    (far / name).write_text(" " * (limit - len(marker) + 1) + marker, encoding="utf-8")

    assert appclass.classify(str(near))["type"] == "mobile"
    assert appclass.classify(str(far))["type"] == "web"


def test_given_more_files_than_the_scan_cap_when_classified_then_later_files_are_not_examined(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(appclass, "MAX_SCAN_FILES", 3)
    for index in range(3):
        (tmp_path / f"a{index}.txt").write_text("x", encoding="utf-8")
    late = tmp_path / "zz"
    late.mkdir()
    (late / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")

    assert appclass.classify(str(tmp_path))["type"] == "web"


def test_given_a_mobile_signal_when_classified_then_the_result_names_files_not_their_content(
    tmp_path,
):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react-native": "1"}}', encoding="utf-8"
    )

    result = appclass.classify(str(tmp_path))

    assert result == {
        "type": "mobile",
        "platform": "react-native",
        "signals": ["package.json (React Native)"],
    }


def test_given_a_stale_assurance_state_file_when_a_run_starts_then_it_is_overwritten_not_resumed(
    tmp_path, fake_repo, removed
):
    work = tmp_path / "run"
    work.mkdir()
    stale = {"planted": "marker", "verdict": "QUALIFIED", "stages": [{"name": "stale"}]}
    (work / pipeline.STATE_FILE).write_text(json.dumps(stale), encoding="utf-8")

    code = pipeline.run(_args(tmp_path, _sast_runner=_runner("HIGH")), env=FakeEnv())

    state = _state(tmp_path)
    assert code == 1
    assert "planted" not in state
    assert state["verdict"] == "DISQUALIFIED"
    assert len(state["stages"]) == 2
    assert {"name": "stale"} not in state["stages"]
