"""Feature: red-team probe bounds, redaction, fail-closed runs and the learned store.

Characterisation pins for threatlint.redteam with a fake provider: no Docker, no network,
no scanner. The clone and stack detection are synthetic stand-ins in a temporary directory.
"""

import html
import json
import os
import types
import urllib.parse
from dataclasses import replace

import pytest

from threatlint import dast
from threatlint import runtime_env as rt
from threatlint.avit_resolve import ResolveError
from threatlint.redteam import assessment, credentials, discovery, engine, servicenow_stub
from threatlint.redteam import cli as redteam_cli
from threatlint.redteam import rules as rules_mod
from threatlint.redteam.rules import BUILT_IN, Ruleset
from threatlint.runtime_models import Plan, Service

SECRET = "supersecretvalue-4821"


class FakeEnv:
    """The provider lifecycle with switches for unhealthy deploys and failing steps."""

    name = "fake"

    def __init__(self, health=None, fail=None, headers=None, body="<html>ok</html>"):
        self.health = health or {"healthy": True, "default_route": False, "path": "/health"}
        self.fail = fail or {}
        self.headers = headers or [["content-type", "text/html"]]
        self.body = body
        self.requests = []
        self.calls = []
        self.provisioned_plan = None

    def _step(self, name):
        self.calls.append(name)
        if name in self.fail:
            raise self.fail[name]

    def provision(self, state, plan):
        self._step("provision")
        self.provisioned_plan = plan
        state.update(built=["app:fake"], network="tl-net-fake")

    def deploy(self, state):
        self._step("deploy")
        state["health"] = dict(self.health)

    def run_tests(self, state):
        self._step("run_tests")
        state["tests"] = {"status": "PASSED"}

    def probe(self, state, requests):
        self.calls.append("probe")
        self.requests.extend(requests)
        return [
            {"id": request["id"], "status": 200, "headers": self.headers, "body": self.body}
            for request in requests
        ]

    def teardown(self, state):
        self._step("teardown")
        state["teardown"] = {"containers": 1, "networks": 1, "volumes": 0, "images": 1}


def _args(tmp_path, **overrides):
    base = dict(
        repo=str(tmp_path),
        branch="main",
        routes=None,
        credentials=None,
        rules=str(tmp_path / "ruleset.json"),
        work=str(tmp_path / "run"),
        env_provider="fake",
        service=None,
        port=None,
        health_path=None,
        start_command=None,
        keep_checkout=False,
        aws_profile=None,
        test_command=None,
    )
    base.update(overrides)
    return types.SimpleNamespace(**base)


def _plan():
    services = [
        Service("app", "node:20-slim", role="app", port=3000),
        Service("db", "postgres:16", role="db", port=5432),
    ]
    return Plan(
        stack="node",
        services=services,
        app="app",
        port=3000,
        health_paths=["/health"],
        test_command="npm test",
    )


@pytest.fixture
def fake_repo(monkeypatch):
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

    monkeypatch.setattr(assessment.ar, "remove_checkout", remove)
    return calls


@pytest.fixture
def creds_config(tmp_path, monkeypatch):
    def install(resolved):
        config = tmp_path / "creds.json"
        payload = {"store": "aws-parameter-store", "secrets": {name: "/app/x" for name in resolved}}
        config.write_text(json.dumps(payload), encoding="utf-8")
        monkeypatch.setattr(credentials, "resolve", lambda cfg, profile=None, **k: dict(resolved))
        return str(config)

    return install


def _only(*rule_ids):
    return Ruleset([replace(rule) for rule in BUILT_IN if rule.id in rule_ids])


def _read(path):
    return path.read_text(encoding="utf-8")


def test_given_the_engine_defaults_when_read_then_the_probe_and_parameter_caps_hold():
    assert engine.MAX_PROBES == 400
    assert engine.MAX_PARAMS_PER_RULE == 4
    assert engine.Budget().remaining == 400


def test_given_a_budget_short_of_a_request_batch_when_taken_then_it_refuses_without_spending():
    budget = engine.Budget(3)

    assert budget.take(2) is True
    assert budget.take(2) is False
    assert budget.remaining == 1


def test_given_an_endpoint_with_six_params_when_an_active_rule_runs_then_only_four_are_targeted(
    monkeypatch,
):
    targeted = []
    real_plan = engine.plan_requests

    def recording_plan(finding, run_id):
        targeted.append(finding["parameter"])
        return real_plan(finding, run_id)

    monkeypatch.setattr(engine, "plan_requests", recording_plan)
    endpoint = {"method": "GET", "path": "/search", "params": ["a", "b", "c", "d", "e", "f"]}

    engine.assess_endpoint(
        {"stack": "node"}, FakeEnv(), _only("RT-RT-XSS"), endpoint, "r1", engine.Budget()
    )

    assert targeted == ["a", "b", "c", "d"]


def test_given_a_budget_that_runs_out_mid_rule_when_assessed_then_probing_stops_within_the_budget():
    env = FakeEnv()
    budget = engine.Budget(3)
    endpoint = {"method": "GET", "path": "/search", "params": ["a", "b", "c"]}

    engine.assess_endpoint({"stack": "node"}, env, _only("RT-RT-XSS"), endpoint, "r1", budget)

    assert 0 < len(env.requests) <= 3
    assert budget.remaining == 3 - len(env.requests)


# Defect, pinned as it is today: with the budget spent, no baseline request is sent, yet every
# passive rule is recorded as one more run that observed nothing, so learned yield drifts down
# without evidence.
def test_given_an_exhausted_budget_when_a_passive_endpoint_is_assessed_then_runs_still_increase():
    env = FakeEnv()
    ruleset = Ruleset.seed()
    endpoint = {"method": "GET", "path": "/", "params": []}

    findings = engine.assess_endpoint(
        {"stack": "node"}, env, ruleset, endpoint, "r1", engine.Budget(0)
    )

    passive = [rule for rule in ruleset.rules.values() if not rule.applies.get("needs_param")]
    assert findings == []
    assert env.requests == []
    assert passive
    assert all(rule.runs == 1 and rule.hits == 0 for rule in passive)


def test_given_responses_with_secrets_when_a_candidate_is_built_then_only_redacted_evidence_exits():
    headers = [
        ["content-type", "text/html"],
        ["set-cookie", "session=SESSIONVALUE123; Path=/"],
        ["authorization", "Bearer RAWBEARER999"],
    ]
    body = "password=hunter2xyz " + "AKIA" + "IOSFODNN7EXAMPLE"
    env = FakeEnv(headers=headers, body=body)
    endpoint = {"method": "GET", "path": "/", "params": []}

    findings = engine.assess_endpoint(
        {"stack": "node"}, env, _only("RT-RT-HEADERS"), endpoint, "r1", engine.Budget()
    )

    assert [finding["rule_id"] for finding in findings] == ["RT-RT-HEADERS"]
    dumped = json.dumps(findings)
    for raw in ("SESSIONVALUE123", "RAWBEARER999", "hunter2xyz", "IOSFODNN7EXAMPLE"):
        assert raw not in dumped
    assert all("body" not in item and "body_excerpt" in item for item in findings[0]["evidence"])


def test_given_many_parameterised_endpoints_when_a_run_assesses_them_then_probes_stay_capped(
    tmp_path, fake_repo, removed
):
    routes = tmp_path / "routes.json"
    params = [f"p{index}" for index in range(8)]
    endpoints = [{"method": "GET", "path": f"/e{index}", "params": params} for index in range(60)]
    routes.write_text(json.dumps(endpoints), encoding="utf-8")
    env = FakeEnv()

    code = assessment.run(_args(tmp_path, routes=str(routes)), env=env)

    state = json.loads(_read(tmp_path / "run" / "redteam-state.json"))
    assert code == 0
    assert len(state["endpoints"]) == discovery.MAX_ENDPOINTS
    assert len(env.requests) <= engine.MAX_PROBES
    assert state["probe_count"] == len(env.requests)


@pytest.mark.parametrize(
    ("health", "message"),
    [
        ({"healthy": True, "default_route": True, "path": "/health"}, "default route"),
        ({"healthy": False, "default_route": False, "responses": [503]}, "did not become healthy"),
    ],
)
def test_given_an_unsafe_or_unhealthy_sandbox_when_deployed_then_the_run_fails_closed(
    tmp_path, fake_repo, removed, capsys, monkeypatch, health, message
):
    env = FakeEnv(health=health)
    monkeypatch.setattr(rt, "provider", lambda name="docker", **kwargs: env)
    args = _args(tmp_path, keep_checkout=True, redteam_command="run")

    code = redteam_cli.cmd_redteam(args)

    assert code == 1
    assert message in capsys.readouterr().out
    assert "probe" not in env.calls
    assert "run_tests" not in env.calls
    assert env.calls[-1] == "teardown"
    assert removed == [os.path.join(os.path.realpath(str(tmp_path / "run")), "repo")]
    with pytest.raises(ResolveError, match=message):
        assessment.run(_args(tmp_path), env=FakeEnv(health=health))


def test_given_a_failing_step_when_run_then_finalize_and_teardown_still_run_and_the_checkout_goes(
    tmp_path, fake_repo, removed
):
    env = FakeEnv(fail={"run_tests": RuntimeError("tests crashed")})

    with pytest.raises(RuntimeError, match="tests crashed"):
        assessment.run(_args(tmp_path, keep_checkout=True), env=env)

    assert env.calls[-1] == "teardown"
    assert len(removed) == 1
    assert (tmp_path / "run" / assessment.REPORT_FILE).is_file()


def test_given_report_rendering_fails_when_run_then_teardown_runs_and_the_result_stands(
    tmp_path, fake_repo, removed, monkeypatch, capsys
):
    def broken_render(*args, **kwargs):
        raise ValueError("render broke")

    monkeypatch.setattr(assessment.report, "render", broken_render)
    env = FakeEnv()

    code = assessment.run(_args(tmp_path, keep_checkout=True), env=env)

    assert code == 0
    assert env.calls[-1] == "teardown"
    assert removed == []
    assert "Report not written: render broke" in capsys.readouterr().out


# Defect, pinned as it is today: assessment.run does not guard teardown, so a teardown error
# replaces the run's exit code with an exception even though every step succeeded.
def test_given_teardown_raises_after_a_clean_run_when_run_then_the_error_escapes(
    tmp_path, fake_repo, removed
):
    env = FakeEnv(fail={"teardown": RuntimeError("docker gone")})

    with pytest.raises(RuntimeError, match="docker gone"):
        assessment.run(_args(tmp_path), env=env)

    assert (tmp_path / "run" / assessment.REPORT_FILE).is_file()


def test_given_a_stale_state_file_when_a_run_starts_then_it_is_overwritten_not_resumed(
    tmp_path, fake_repo, removed
):
    work = tmp_path / "run"
    work.mkdir()
    (work / "redteam-state.json").write_text(json.dumps({"planted": "marker"}), encoding="utf-8")

    assessment.run(_args(tmp_path), env=FakeEnv())

    state = json.loads(_read(work / "redteam-state.json"))
    assert "planted" not in state
    assert state["provider"] == "fake"


def test_given_a_store_reader_error_naming_the_secret_when_resolved_then_the_error_is_value_free():
    config = {"store": "aws-parameter-store", "secrets": {"TOKEN": "/app/token"}}

    def reader(reference):
        raise RuntimeError(f"denied while returning {SECRET}")

    with pytest.raises(ResolveError) as caught:
        credentials.resolve(config, reader=reader)

    assert SECRET not in str(caught.value)
    assert str(caught.value) == (
        "Could not resolve TOKEN from aws-parameter-store (/app/token): RuntimeError"
    )


def test_given_an_empty_store_value_when_resolved_then_it_is_refused():
    config = {"store": "aws-parameter-store", "secrets": {"TOKEN": "/app/token"}}

    with pytest.raises(ResolveError, match="empty value for /app/token"):
        credentials.resolve(config, reader=lambda reference: "")


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"store": "aws-parameter-store", "secrets": {"TOKEN": SECRET}}, "literal secrets"),
        ({"store": "vault", "secrets": {"TOKEN": "/app/token"}}, "must set"),
        ({"store": "aws-parameter-store", "secrets": {}}, "non-empty"),
    ],
)
def test_given_a_bad_credentials_config_when_loaded_then_it_is_refused_without_echoing_values(
    tmp_path, payload, message
):
    config = tmp_path / "creds.json"
    config.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ResolveError, match=message) as caught:
        credentials.load_config(str(config))

    assert SECRET not in str(caught.value)


def test_given_resolved_credentials_when_provisioned_then_only_the_app_env_holds_them_in_memory(
    tmp_path, fake_repo, creds_config
):
    work = tmp_path / "run"
    work.mkdir()
    state = {"work": str(work), "run_id": "tl-dast-0000000000"}
    env = FakeEnv()

    assessment.provision(_args(tmp_path, credentials=creds_config({"TOKEN": SECRET})), state, env)

    services = {service["name"]: service for service in state["plan"]["services"]}
    assert services["app"]["env"]["TOKEN"] == SECRET
    assert "TOKEN" not in services["db"]["env"]
    assert env.provisioned_plan.services[0].env["TOKEN"] == SECRET
    assert state["credential_mode"] == "resolved from aws-parameter-store (1 secret(s))"


# No redteam-state.json write carries a resolved credential value: not the plan's service env,
# not a finding or draft that echoed it, not a run that failed part way. The env keeps names only.
@pytest.mark.parametrize(
    ("echoed", "fail"),
    [(False, {}), (True, {}), (False, {"deploy": RuntimeError("deploy failed")})],
)
def test_given_resolved_credentials_when_a_run_ends_then_the_state_file_holds_no_value(
    tmp_path, fake_repo, removed, creds_config, monkeypatch, echoed, fail
):
    if echoed:
        monkeypatch.setattr(engine, "assess_endpoint", lambda *a, **k: [_finding_with(SECRET)])

    args = _args(tmp_path, credentials=creds_config({"TOKEN": SECRET}))
    if fail:
        with pytest.raises(RuntimeError, match="deploy failed"):
            assessment.run(args, env=FakeEnv(fail=fail))
    else:
        assert assessment.run(args, env=FakeEnv()) == 0

    work = tmp_path / "run"
    raw = _read(work / "redteam-state.json")
    state = json.loads(raw)
    assert "_resolved" not in state
    assert SECRET not in raw
    app = next(service for service in state["plan"]["services"] if service["name"] == "app")
    assert "TOKEN" in app["env"]
    assert SECRET not in _read(work / assessment.REPORT_FILE)


def test_given_resolved_credentials_when_provisioned_then_the_state_file_written_holds_no_value(
    tmp_path, fake_repo, creds_config
):
    work = tmp_path / "run"
    work.mkdir()
    state = {"work": str(work), "run_id": "tl-dast-0000000000"}

    assessment.provision(
        _args(tmp_path, credentials=creds_config({"TOKEN": SECRET})), state, FakeEnv()
    )

    raw = _read(work / "redteam-state.json")
    assert SECRET not in raw
    assert "_resolved" not in json.loads(raw)
    assert state["_resolved"] == {"TOKEN": SECRET}


# The learned ruleset store outlives the run, so a resolved credential the app echoes into a probe
# signal is redacted before the signal is recorded and cut to 200 characters: neither the value
# nor a partial value left by the cut lands in the store.
@pytest.mark.parametrize(
    "headers",
    [
        [["set-cookie", f"{SECRET}=1; Path=/"]],
        [["server", "s" * 28 + SECRET], ["x-powered-by", "Express/4.0 " + "y" * 68]],
    ],
    ids=["echoed-in-a-cookie-name", "cut-inside-the-value"],
)
def test_given_an_app_echoing_a_credential_when_assessed_then_the_ruleset_store_holds_no_value(
    tmp_path, fake_repo, removed, creds_config, headers
):
    env = FakeEnv(headers=[["content-type", "text/html"], *headers])

    assert (
        assessment.run(_args(tmp_path, credentials=creds_config({"TOKEN": SECRET})), env=env) == 0
    )

    raw = _read(tmp_path / "ruleset.json")
    assert SECRET[:8] not in raw
    assert "<resolved-credential>" in raw


def _finding_with(text):
    return {
        "rule_id": "RT-RT-XSS",
        "title": f"Reflected {text}",
        "category": "A03:2021-Injection",
        "cwe": "CWE-79",
        "severity": "HIGH",
        "kind": "xss",
        "method": "GET",
        "path": "/search",
        "parameter": "q",
        "signals": [f"echoed {text}"],
        "evidence": [],
    }


def test_given_a_secret_in_a_finding_when_finalized_then_report_and_avits_json_are_redacted(
    tmp_path, fake_repo, removed, creds_config, monkeypatch
):
    monkeypatch.setattr(engine, "assess_endpoint", lambda *a, **k: [_finding_with(SECRET)])

    assessment.run(_args(tmp_path, credentials=creds_config({"TOKEN": SECRET})), env=FakeEnv())

    work = tmp_path / "run"
    report = _read(work / assessment.REPORT_FILE)
    avits = _read(work / assessment.AVITS_FILE)
    assert SECRET not in report
    assert SECRET not in avits
    assert "<resolved-credential>" in avits
    assert "<resolved-credential>" in report


# Redact first, publish second: a registered publisher never receives a resolved credential, in
# the title, the evidence or a value JSON would escape, and a publisher error that echoes the
# draft it was given cannot carry one into avits.json or the report either.
@pytest.mark.parametrize("secret", [SECRET, 'q"uote-secret-77', "p|pe-secret-88"])
@pytest.mark.parametrize("fails", [False, True])
def test_given_a_registered_publisher_when_finalized_then_it_receives_only_redacted_drafts(
    tmp_path, fake_repo, removed, creds_config, monkeypatch, secret, fails
):
    monkeypatch.setattr(engine, "assess_endpoint", lambda *a, **k: [_finding_with(secret)])
    received = []

    def publisher(draft):
        received.append(draft)
        if fails:
            raise RuntimeError(f"rejected {draft['short_description']}")
        return "AVIT0001"

    monkeypatch.setattr(servicenow_stub, "_PUBLISHER", publisher)
    assessment.run(_args(tmp_path, credentials=creds_config({"TOKEN": secret})), env=FakeEnv())

    assert len(received) == 1
    assert secret not in repr(received[0])
    assert "<resolved-credential>" in received[0]["short_description"]
    assert "<resolved-credential>" in received[0]["evidence"][0]
    avits = json.loads(_read(tmp_path / "run" / assessment.AVITS_FILE))
    assert secret not in repr(avits)
    assert avits[0]["posted"] is not fails


# Resolved values are redacted before anything is serialised, so no encoded form survives: not the
# JSON escape of a quote, backslash, newline or non-ASCII letter in avits.json or the state file,
# and not the Markdown table escape of a pipe in the report.
@pytest.mark.parametrize(
    "secret",
    [
        'q"uote-secret-77',
        "p|pe-secret-88",
        "back\\slash-secret-55",
        "new\nline-secret-44",
        "sécret-66",
    ],
)
def test_given_secrets_with_escaped_characters_when_finalized_then_no_encoded_form_survives(
    tmp_path, fake_repo, removed, creds_config, monkeypatch, secret
):
    found = [_finding_with(secret)]
    monkeypatch.setattr(engine, "assess_endpoint", lambda *a, **k: found)

    assessment.run(_args(tmp_path, credentials=creds_config({"A": secret})), env=FakeEnv())

    work = tmp_path / "run"
    forms = {secret, json.dumps(secret)[1:-1], secret.replace("|", "\\|")}
    written = {
        name: _read(work / name)
        for name in (assessment.AVITS_FILE, assessment.REPORT_FILE, "redteam-state.json")
    }
    for name, text in written.items():
        for form in forms:
            assert form not in text, name
    assert secret not in repr(json.loads(written[assessment.AVITS_FILE]))
    assert "Reflected <resolved-credential>" in written[assessment.REPORT_FILE]


def _strings(data):
    if isinstance(data, str):
        yield data
    elif isinstance(data, dict):
        for key, item in data.items():
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(data, list):
        for item in data:
            yield from _strings(item)


def _json_escaped(value):
    return json.dumps(value)[1:-1]


# A credential the app encoded itself before echoing it is redacted too: its JSON escape (ASCII or
# not, with an escaped solidus), its HTML escape and its URL encoding (either hex case) never reach
# the publisher, avits.json, the report or the state file.
@pytest.mark.parametrize(
    ("secret", "encode"),
    [
        ('q"u\\ote-secret-77', _json_escaped),
        ("sécret-66", _json_escaped),
        ('q"sécret-67', lambda value: json.dumps(value, ensure_ascii=False)[1:-1]),
        ("a/b-secret-33", lambda value: _json_escaped(value).replace("/", "\\/")),
        ("q\"u'o<te>&-22", html.escape),
        ("q'uote-secret-11", lambda value: value.replace("'", "&#39;")),
        ("k/ey+b64=-secret", lambda value: urllib.parse.quote(value, safe="")),
        ("k/ey+b64 =-secret", urllib.parse.quote_plus),
        ("k/ey+b64=-secret", lambda value: urllib.parse.quote(value, safe="").lower()),
    ],
    ids=[
        "json",
        "json-ascii",
        "json-utf8",
        "json-solidus",
        "html",
        "html-39",
        "url",
        "url-plus",
        "url-lower",
    ],
)
def test_given_a_credential_the_app_encoded_when_finalized_then_no_encoded_form_survives(
    tmp_path, fake_repo, removed, creds_config, monkeypatch, secret, encode
):
    encoded = encode(secret)
    assert encoded != secret
    monkeypatch.setattr(engine, "assess_endpoint", lambda *a, **k: [_finding_with(encoded)])
    received = []
    monkeypatch.setattr(servicenow_stub, "_PUBLISHER", lambda draft: received.append(draft) or "A1")

    assessment.run(_args(tmp_path, credentials=creds_config({"A": secret})), env=FakeEnv())

    work = tmp_path / "run"
    report = _read(work / assessment.REPORT_FILE)
    written = {
        "publisher": received,
        "avits.json": json.loads(_read(work / assessment.AVITS_FILE)),
        "state": json.loads(_read(work / "redteam-state.json")),
        "report": report,
    }
    for name, data in written.items():
        assert not [text for text in _strings(data) if encoded in text], name
    assert "Reflected <resolved-credential>" in report


def test_given_threatlint_home_when_the_store_is_saved_without_a_path_then_it_lands_under_home(
    tmp_path, monkeypatch
):
    home = tmp_path / "tl-home"
    monkeypatch.setenv("THREATLINT_HOME", str(home))
    made = []
    real_mkstemp = rules_mod.tempfile.mkstemp

    def recording_mkstemp(*args, **kwargs):
        made.append(kwargs.get("dir"))
        return real_mkstemp(*args, **kwargs)

    monkeypatch.setattr(rules_mod.tempfile, "mkstemp", recording_mkstemp)

    written = rules_mod.save_ruleset(Ruleset.seed())

    target = os.path.join(str(home), "redteam", "ruleset.json")
    assert written == target == rules_mod.store_path()
    assert made == [os.path.dirname(target)]
    assert sorted(os.listdir(os.path.dirname(target))) == ["ruleset.json"]
    assert json.loads(_read(home / "redteam" / "ruleset.json"))["version"] == 1


def test_given_the_platform_when_the_store_is_saved_then_chmod_runs_only_off_windows(
    tmp_path, monkeypatch
):
    modes = []
    monkeypatch.setattr(rules_mod.os, "chmod", lambda path, mode: modes.append(mode))

    rules_mod.save_ruleset(Ruleset.seed(), str(tmp_path / "rs.json"))

    assert modes == ([] if os.name == "nt" else [0o600])


# Defect, pinned as it is today: a learned store with a non-numeric count is not ignored like other
# malformed content; load_ruleset raises, and assess loads it only after the sandbox is built.
def test_given_a_store_with_a_non_numeric_count_when_loaded_then_it_raises(tmp_path):
    store = tmp_path / "rs.json"
    store.write_text(json.dumps({"rules": [{"id": "RT-RT-XSS", "runs": "many"}]}), encoding="utf-8")

    with pytest.raises(ValueError):
        rules_mod.load_ruleset(str(store))


def _route_file(folder, route):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "server.js").write_text(f"app.get('{route}', h);\n", encoding="utf-8")


def test_given_a_directory_symlink_in_a_clone_when_discovered_then_it_is_not_followed(
    tmp_path, symlink
):
    outside = tmp_path / "outside"
    _route_file(outside, "/outside-route")
    checkout = tmp_path / "repo"
    _route_file(checkout, "/inside-route")
    symlink(checkout / "linked", outside, target_is_directory=True)

    paths = {endpoint["path"] for endpoint in discovery.from_source(str(checkout))}

    assert paths == {"/inside-route"}


def test_given_a_file_symlink_in_a_clone_when_discovered_then_its_target_is_read(tmp_path, symlink):
    outside = tmp_path / "outside"
    _route_file(outside, "/outside-route")
    checkout = tmp_path / "repo"
    checkout.mkdir()
    symlink(checkout / "server.js", outside / "server.js")

    paths = {endpoint["path"] for endpoint in discovery.from_source(str(checkout))}

    assert paths == {"/outside-route"}


def test_given_a_route_beyond_the_read_bound_when_discovered_then_it_is_not_found(tmp_path):
    checkout = tmp_path / "repo"
    checkout.mkdir()
    near = "app.get('/near', h);\n"
    far = "app.get('/far', h);\n"
    padding = "/" * (512 * 1024 - len(near))
    (checkout / "server.js").write_text(near + padding + far, encoding="utf-8")

    paths = {endpoint["path"] for endpoint in discovery.from_source(str(checkout))}

    assert paths == {"/near"}


def test_given_test_and_hidden_directories_when_discovered_then_they_are_skipped(tmp_path):
    checkout = tmp_path / "repo"
    _route_file(checkout, "/kept")
    for skipped in ("tests", ".hidden", "node_modules", "spec"):
        _route_file(checkout / skipped, f"/{skipped.strip('.')}-route")

    paths = {endpoint["path"] for endpoint in discovery.from_source(str(checkout))}

    assert paths == {"/kept"}


def test_given_unsafe_route_text_when_discovered_then_only_bounded_printable_paths_are_kept(
    tmp_path,
):
    checkout = tmp_path / "repo"
    checkout.mkdir()
    lines = ["app.get('/ok', h);", "app.get('/café', h);", "app.get('/" + "a" * 220 + "', h);"]
    (checkout / "server.js").write_text("\n".join(lines) + "\n", encoding="utf-8")

    endpoints = discovery.from_source(str(checkout))

    assert [endpoint["path"] for endpoint in endpoints] == ["/ok"]
    assert set(endpoints[0]) == {"method", "path", "params", "source"}


def test_given_more_source_files_than_the_cap_when_discovered_then_reading_stops_at_the_cap(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(discovery, "MAX_FILES", 2)
    checkout = tmp_path / "repo"
    checkout.mkdir()
    for index in range(4):
        (checkout / f"r{index}.js").write_text(f"app.get('/r{index}', h);\n", encoding="utf-8")

    assert len(discovery.from_source(str(checkout))) == 2


def test_given_reflected_requests_when_probed_then_only_sandbox_relative_paths_are_requested():
    env = FakeEnv()
    endpoint = {"method": "GET", "path": "/search", "params": ["q"]}

    engine.assess_endpoint({"stack": "node"}, env, Ruleset.seed(), endpoint, "r1", engine.Budget())

    assert env.requests
    for request in env.requests:
        parts = urllib.parse.urlsplit(request["path"])
        assert parts.scheme == "" and parts.netloc == ""
        assert request["path"].startswith("/search")


class _FakeDocker:
    """Records docker argv; the health probe reports a healthy app and nothing is left over."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kwargs):
        args = list(argv[1:])
        self.calls.append(args)
        stdout = ""
        if args[:3] == ["run", "--rm", "-i"]:
            stdout = json.dumps({"healthy": "/health", "routes": [], "results": []})
        return types.SimpleNamespace(returncode=0, stdout=stdout, stderr="")


def _docker_state(work):
    app = Service("app", "node:20-slim", role="app", port=3000, env={"TOKEN": SECRET, "M": "a\nb"})
    db = Service("db", "postgres:16", env={"DB_PASSWORD": SECRET})
    plan = Plan(
        stack="node",
        services=[db, app],
        app="app",
        port=3000,
        health_paths=["/health"],
        test_command="",
    )
    return {
        "work": str(work),
        "run_id": "tl-dast-0123456789",
        "network": "tl-dast-0123456789-net",
        "images": {"app": "node:20-slim", "db": "postgres:16"},
        "plan": rt.plan_dict(plan),
    }


def test_given_resolved_env_when_docker_deploys_then_values_go_by_env_file_and_teardown_drops_it(
    tmp_path,
):
    fake = _FakeDocker()
    provider = rt.DockerProvider(runner=fake)
    state = _docker_state(tmp_path)
    (tmp_path / ".env.stale").write_text("OLD=1\n", encoding="utf-8")
    (tmp_path / "keep.txt").write_text("kept\n", encoding="utf-8")

    provider.deploy(state)

    app_env = tmp_path / ".env.app"
    assert app_env.read_text(encoding="utf-8") == f"TOKEN={SECRET}\nM=a b\n"
    assert (tmp_path / ".env.db").read_text(encoding="utf-8") == f"DB_PASSWORD={SECRET}\n"
    assert all(SECRET not in " ".join(call) for call in fake.calls)
    app_run = next(call for call in fake.calls if "tl-dast-0123456789-app" in call)
    assert app_run[app_run.index("--env-file") + 1] == str(app_env)

    provider.teardown(state)

    assert sorted(path.name for path in tmp_path.iterdir()) == ["keep.txt"]
