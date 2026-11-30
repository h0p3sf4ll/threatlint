"""SonarQube rule tuning: evidence-based plans, preflight guardrails, apply with a rollback record, and rollback. Mocked HTTP only."""

import json
import types
import urllib.parse

import pytest

from threatlint import cli
from threatlint.integrations.common import IntegrationError
from threatlint.integrations.scanning import sonarqube, sonarqube_tuning as tuning

SONAR = "https://sonar.example.test"
SONAR_IMPL = sonarqube.INTEGRATION


class Fake:
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def __call__(self, url, *, label, headers, method="GET", data=None, hints=None):
        parts = urllib.parse.urlsplit(url)
        body = urllib.parse.parse_qsl(data.decode()) if data else []
        call = {
            "method": method,
            "path": parts.path,
            "query": dict(urllib.parse.parse_qsl(parts.query)),
            "body": body,
        }
        self.calls.append(call)
        for (route_method, prefix), response in sorted(
            self.routes.items(), key=lambda e: -len(e[0][1])
        ):
            if route_method == method and parts.path.startswith(prefix):
                return response(call) if callable(response) else response
        raise AssertionError(f"unexpected {method} {url}")

    def writes(self):
        return [(c["method"], c["path"]) for c in self.calls if c["method"] != "GET"]


def issue(rule, path, resolution="FALSE-POSITIVE", kind="CODE_SMELL"):
    return {
        "key": f"K{abs(hash((rule, path, resolution))) % 10**8:08d}",
        "rule": rule,
        "component": f"web:{path}",
        "resolution": resolution,
        "type": kind,
    }


RULES = {
    "pythonsecurity:S3649": {
        "rule": {
            "key": "pythonsecurity:S3649",
            "type": "VULNERABILITY",
            "lang": "py",
            "name": "SQL injection",
        },
        "actives": [{"qProfile": "qp-web", "severity": "CRITICAL", "params": []}],
    },
    "python:S1192": {
        "rule": {
            "key": "python:S1192",
            "type": "CODE_SMELL",
            "lang": "py",
            "name": "Duplicated literals",
        },
        "actives": [
            {
                "qProfile": "qp-web",
                "severity": "MINOR",
                "params": [{"key": "threshold", "value": "3"}],
            }
        ],
    },
}
CLOSED = [
    issue("pythonsecurity:S3649", f"tests/fixtures/case{i}.py", kind="VULNERABILITY")
    for i in range(5)
] + [
    issue("python:S1192", f"{d}/m{i}.py")
    for i, d in enumerate(
        ["api", "core", "jobs", "web", "cli", "db", "auth", "ui", "lib", "ops", "etl", "cfg"]
    )
]


def routes(profile=None, exclusions=None, shared=1):
    profile = profile or {
        "key": "qp-web",
        "name": "Web Python",
        "language": "py",
        "isBuiltIn": False,
        "isDefault": False,
    }

    def search(call):
        q = call["query"]
        if q.get("resolutions") == "FALSE-POSITIVE,WONTFIX":
            return {"issues": CLOSED if q.get("p") == "1" else []}
        if q.get("resolutions") == "FIXED":
            return {
                "issues": [],
                "facets": [
                    {"property": "rules", "values": [{"val": "pythonsecurity:S3649", "count": 1}]}
                ],
            }
        return {
            "issues": [],
            "facets": [{"property": "rules", "values": [{"val": "python:S1192", "count": 4}]}],
        }

    return {
        ("GET", "/api/issues/search"): search,
        ("GET", "/api/rules/show"): lambda call: RULES[call["query"]["key"]],
        ("GET", "/api/qualityprofiles/search"): {"profiles": [profile]},
        ("GET", "/api/qualityprofiles/projects"): {"paging": {"total": shared}},
        ("GET", "/api/settings/values"): {
            "settings": [{"key": tuning.MULTICRITERIA, "fieldValues": exclusions}]
        }
        if exclusions
        else {"settings": []},
        ("POST", "/api/settings/set"): None,
        ("POST", "/api/settings/reset"): None,
        ("POST", "/api/qualityprofiles/deactivate_rule"): None,
        ("POST", "/api/qualityprofiles/activate_rule"): None,
    }


@pytest.fixture
def fake(monkeypatch):
    holder = {}

    def install(**kwargs):
        holder["fake"] = Fake(routes(**kwargs))
        monkeypatch.setattr(sonarqube, "request", holder["fake"])
        return holder["fake"]

    return install


def test_concentration_finds_the_narrowest_shared_directory():
    assert (
        tuning.concentration(["tests/fixtures/a.py", "tests/fixtures/b.py", "tests/unit/c.py"], 0.6)
        == "tests/fixtures/**"
    )
    assert tuning.concentration(["a/test/x.py", "b/test/y.py", "c/test/z.py"]) == "**/test/**"
    assert tuning.concentration(["api/a.py", "core/b.py", "jobs/c.py"]) == ""


def test_plan_scopes_security_rules_to_a_path_and_deactivates_only_spread_non_security_rules(fake):
    fake()
    plan = tuning.build_plan(SONAR_IMPL, SONAR, "tok", "web")
    by_rule = {p["rule"]: p for p in plan["proposals"]}
    assert by_rule["pythonsecurity:S3649"]["action"] == "exclude"
    assert by_rule["pythonsecurity:S3649"]["resource"] == "tests/fixtures/**"
    assert "security rule" in by_rule["pythonsecurity:S3649"]["reason"]
    assert by_rule["python:S1192"] == {
        **by_rule["python:S1192"],
        "action": "deactivate",
        "profile": "qp-web",
    }
    assert plan["schema"] == tuning.PLAN_SCHEMA and "Nothing has changed" in tuning.plan_markdown(
        plan
    )


def test_plan_never_writes(fake):
    f = fake()
    tuning.build_plan(SONAR_IMPL, SONAR, "tok", "web")
    assert f.writes() == []


def test_preflight_refuses_built_in_and_shared_profiles_and_security_deactivation(fake):
    fake(profile={"key": "qp-web", "name": "Sonar way", "isBuiltIn": True})
    plan = {
        "project": "web",
        "proposals": [
            {"action": "deactivate", "rule": "python:S1192", "profile": "qp-web"},
            {"action": "deactivate", "rule": "pythonsecurity:S3649", "profile": "qp-web"},
        ],
    }
    problems = tuning.preflight(SONAR_IMPL, SONAR, "tok", plan)
    assert any("built-in" in p for p in problems) and any(
        "never deactivates security" in p for p in problems
    )
    fake(shared=4)
    problems = tuning.preflight(
        SONAR_IMPL, SONAR, "tok", {"project": "web", "proposals": plan["proposals"][:1]}
    )
    assert problems and "shared by 4 projects" in problems[0]
    assert (
        tuning.preflight(
            SONAR_IMPL,
            SONAR,
            "tok",
            {"project": "web", "proposals": plan["proposals"][:1]},
            allow_shared=True,
        )
        == []
    )


def test_apply_requires_an_approver_and_changes_nothing_when_preflight_fails(fake):
    f = fake(shared=3)
    plan = tuning.build_plan(SONAR_IMPL, SONAR, "tok", "web")
    with pytest.raises(IntegrationError, match="approved-by"):
        tuning.apply_plan(SONAR_IMPL, SONAR, "tok", plan, approved_by=" ")
    with pytest.raises(IntegrationError, match="Preflight failed"):
        tuning.apply_plan(SONAR_IMPL, SONAR, "tok", plan, approved_by="Lead")
    assert f.writes() == []


def test_apply_keeps_existing_exclusions_records_prior_state_and_rollback_restores_it(fake):
    existing = [{"ruleKey": "js:S100", "resourceKey": "legacy/**"}]
    f = fake(exclusions=existing)
    plan = tuning.build_plan(SONAR_IMPL, SONAR, "tok", "web")
    applied = tuning.apply_plan(SONAR_IMPL, SONAR, "tok", plan, approved_by="AppSec lead")
    sets = [c for c in f.calls if c["path"] == "/api/settings/set"]
    values = [json.loads(v) for k, v in sets[0]["body"] if k == "fieldValues"]
    assert values == [
        *existing,
        {"ruleKey": "pythonsecurity:S3649", "resourceKey": "tests/fixtures/**"},
    ]
    assert ("POST", "/api/qualityprofiles/deactivate_rule") in f.writes()
    assert applied["approved_by"] == "AppSec lead" and applied["changes"][0]["before"] == existing
    f.calls.clear()
    tuning.rollback(SONAR_IMPL, SONAR, "tok", applied)
    restored = [
        json.loads(v)
        for c in f.calls
        if c["path"] == "/api/settings/set"
        for k, v in c["body"]
        if k == "fieldValues"
    ]
    assert restored == existing
    activate = next(c for c in f.calls if c["path"] == "/api/qualityprofiles/activate_rule")
    assert dict(activate["body"]) == {
        "key": "qp-web",
        "rule": "python:S1192",
        "severity": "MINOR",
        "params": "threshold=3",
    }


def test_rollback_resets_exclusions_that_did_not_exist_before(fake):
    f = fake()
    tuning.rollback(
        SONAR_IMPL,
        SONAR,
        "tok",
        {
            "schema": tuning.PLAN_SCHEMA + "/applied",
            "project": "web",
            "changes": [
                {
                    "action": "exclude",
                    "before": [],
                    "after": [{"ruleKey": "a:b", "resourceKey": "x/**"}],
                }
            ],
        },
    )
    assert f.writes() == [("POST", "/api/settings/reset")]


def test_load_plan_rejects_unsafe_patterns(tmp_path):
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "schema": tuning.PLAN_SCHEMA,
                "project": "web",
                "proposals": [{"action": "exclude", "rule": "a:b", "resource": "x/**\n;rm"}],
            }
        )
    )
    with pytest.raises(IntegrationError, match="Unsafe exclusion"):
        tuning.load_plan(str(path))


def test_cli_plan_writes_json_and_markdown_and_apply_asks_first(fake, tmp_path, monkeypatch):
    fake()
    monkeypatch.setenv("THREATLINT_SONAR_TOKEN", "tok")
    out = tmp_path / "plan.json"
    args = types.SimpleNamespace(
        integration=SONAR_IMPL,
        command="sonar",
        integration_command="tune",
        tune_command="plan",
        project="web",
        branch=None,
        organization=None,
        min_false_positives=3,
        output=str(out),
        url=SONAR,
        aws_profile=None,
    )
    from threatlint.integrations import verbs

    assert verbs.cmd_integration(args) == 0
    assert json.loads(out.read_text())["proposals"] and (
        tmp_path / "plan.md"
    ).read_text().startswith("# SonarQube tuning plan")
    monkeypatch.setattr("builtins.input", lambda *_: "n")
    monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: True, read=lambda: ""))
    apply = types.SimpleNamespace(
        **{
            **vars(args),
            "tune_command": "apply",
            "plan": str(out),
            "approved_by": "Lead",
            "allow_shared": False,
            "yes": False,
        }
    )
    assert verbs.cmd_integration(apply) == 1
    assert not (tmp_path / "plan.applied.json").exists()
