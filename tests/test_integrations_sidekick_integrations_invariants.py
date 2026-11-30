"""Feature: integration plumbing keeps tokens, trackers and checkouts safe.

Characterization pins for threatlint.integrations (common, verbs, findings-management base,
DefectDojo) ahead of the refactoring programme. Mocked HTTP only: every tracker call goes
through a fake patched on the module-level `request` seam.
"""

import getpass
import inspect
import io
import json
import os
import types
import urllib.error
import urllib.parse

import pytest

from threatlint import cli
from threatlint import servicenow as sn
from threatlint.integrations import common as base
from threatlint.integrations import reviewable, verbs
from threatlint.integrations.common import IntegrationError
from threatlint.integrations.findings_management import defectdojo
from threatlint.integrations.scanning import sonarqube
from threatlint.servicenow_checkout import mark_checkout

DOJO = "https://dojo.example.test"
SONAR = "https://sonar.example.test"


class Fake:
    """Stands in for the module-level `request`; records every call and serves canned routes."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, *, label, headers, method="GET", data=None, hints=None):
        parts = urllib.parse.urlsplit(url)
        call = {"method": method, "path": parts.path, "data": data, "headers": headers}
        self.calls.append(call)
        ordered = sorted(self.routes.items(), key=lambda entry: -len(entry[0][1]))
        for (route_method, prefix), response in ordered:
            if route_method == method and parts.path.startswith(prefix):
                return response(call) if callable(response) else response
        raise AssertionError(f"unexpected {method} {url}")

    def writes(self):
        return [(call["method"], call["path"]) for call in self.calls if call["method"] != "GET"]


def http_error(status):
    error = IntegrationError(f"HTTP {status}")
    error.status = status
    return error


def raising(status):
    def respond(_call):
        raise http_error(status)

    return respond


FINDING = {
    "id": 123,
    "title": "SQL injection in search",
    "severity": "High",
    "file_path": "src/app/search.py",
    "line": 42,
    "vuln_id_from_tool": "python.lang.security.audit.formatted-sql-query",
    "test": 7,
    "active": True,
    "verified": False,
    "false_p": False,
}
TEST = {"id": 7, "engagement": 3, "test_type": 11, "title": "Semgrep scan", "branch_tag": ""}
ENGAGEMENT = {
    "id": 3,
    "source_code_management_uri": "https://github.com/acme/web",
    "branch_tag": "release/1.2",
}


def dojo_routes(finding=None, extra=None):
    finding = finding or FINDING
    routes = {
        ("GET", "/api/v2/findings/123/files/"): {"files": []},
        ("GET", "/api/v2/findings/123/"): finding,
        ("GET", "/api/v2/tests/7/"): TEST,
        ("GET", "/api/v2/engagements/3/"): ENGAGEMENT,
        ("GET", "/api/v2/test_types/11/"): {"id": 11, "name": "Semgrep JSON Report"},
        ("POST", "/api/v2/findings/123/files/"): {"id": 1},
        ("POST", "/api/v2/findings/123/notes/"): {"id": 2},
        ("PATCH", "/api/v2/findings/123/"): lambda call: {**finding, **json.loads(call["data"])},
    }
    return {**routes, **(extra or {})}


REPORT = """# FP Review

#### [FP-001] - Parameterized query, not injectable

**Original finding**: {reference}; python.lang.security.audit.formatted-sql-query; Semgrep; x.py:42
**Disposition**: {disposition}
**Confidence**: CONFIRMED
**Evidence**: `src/synthetic.py:12` - the inspected sink receives a bound value.
**Verified Safe Behavior**: The binding treats the supplied value as data, never query syntax.
"""


def resolve_args(tmp_path, disposition="FALSE POSITIVE", reference="DOJO-123", **extra):
    report = tmp_path / "fp.md"
    document = tmp_path / "fp.docx"
    report.write_text(REPORT.format(reference=reference, disposition=disposition), encoding="utf-8")
    document.write_bytes(b"PK-docx")
    values = {
        "command": "dojo",
        "integration_command": "resolve",
        "reference": "DOJO-123",
        "report": str(report),
        "document": str(document),
        "url": DOJO,
        "aws_profile": None,
        "yes": True,
        "skip_semgrep": True,
        "skip_rule_tuning": True,
        "semgrep_deployment": None,
        "checkout": None,
        "keep_checkout": False,
    }
    values.update(extra)
    return types.SimpleNamespace(**values)


def run(args):
    args.integration = reviewable()[args.command]
    return verbs.cmd_integration(args)


def owned_checkout(tmp_path):
    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    (checkout / "src" / "app").mkdir(parents=True)
    (checkout / "src" / "app" / "search.py").write_text("query = 1\n", encoding="utf-8")
    assert mark_checkout(str(checkout))
    return checkout


class TTY(io.StringIO):
    def isatty(self):
        return True


class FakeHTTPResponse:
    def __init__(self, body):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class RecordingOpener:
    def __init__(self, outcome):
        self.outcome = outcome
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return FakeHTTPResponse(self.outcome)


@pytest.fixture
def dojo(monkeypatch):
    def install(routes=None):
        fake = Fake(routes or dojo_routes())
        monkeypatch.setattr(defectdojo, "request", fake)
        monkeypatch.setenv("THREATLINT_DOJO_TOKEN", "synthetic-dojo-token")
        return fake

    return install


def _replace_fails(monkeypatch):
    def broken_replace(_source, _target):
        raise OSError("disk full")

    monkeypatch.setattr(base.os, "replace", broken_replace)


def _write_fails(monkeypatch):
    def broken_dump(values, handle, **_options):
        handle.write(json.dumps(values)[:-1])
        raise OSError("disk full")

    monkeypatch.setattr(base.json, "dump", broken_dump)


def _interrupted(monkeypatch):
    def interrupted_replace(_source, _target):
        raise KeyboardInterrupt

    monkeypatch.setattr(base.os, "replace", interrupted_replace)


@pytest.mark.parametrize(
    "failure, error",
    [(_replace_fails, OSError), (_write_fails, OSError), (_interrupted, KeyboardInterrupt)],
    ids=["replace", "write", "interrupt"],
)
def test_given_an_existing_config_when_a_save_fails_then_it_is_intact_and_no_temp_remains(
    monkeypatch, tmp_path, failure, error
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    path = base.save_config("defectdojo.json", {"url": DOJO, "token": "old-token"})
    assert (tmp_path / "defectdojo.json").read_text(encoding="utf-8").endswith("}\n")
    failure(monkeypatch)
    with pytest.raises(error):
        base.save_config("defectdojo.json", {"url": DOJO, "token": "new-token"})
    assert json.loads(open(path, encoding="utf-8").read())["token"] == "old-token"
    assert sorted(os.listdir(tmp_path)) == ["defectdojo.json"]


def test_given_a_saved_config_when_written_then_no_temporary_file_is_left_beside_it(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "home"))
    base.save_config("sonarqube.json", {"url": SONAR, "token": "a"})
    base.save_config("sonarqube.json", {"url": SONAR, "token": "b"})
    assert sorted(os.listdir(tmp_path / "home")) == ["sonarqube.json"]
    assert base.saved_config("sonarqube.json") == {"url": SONAR, "token": "b"}


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes are not enforced on Windows")
def test_given_posix_when_a_config_is_saved_then_file_is_0600_and_new_directory_is_0700(
    monkeypatch, tmp_path
):
    home = tmp_path / "fresh-home"
    monkeypatch.setenv("THREATLINT_HOME", str(home))
    old_umask = os.umask(0)
    try:
        path = base.save_config("defectdojo.json", {"url": DOJO, "token": "t"})
    finally:
        os.umask(old_umask)
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert os.stat(home).st_mode & 0o777 == 0o700


@pytest.mark.parametrize(
    "content",
    ['["not", "an", "object"]', "{not json", '{"url": ["list"], "token": {"x": 1}}'],
)
def test_given_a_malformed_saved_config_when_read_then_no_value_is_taken_from_it(
    monkeypatch, tmp_path, content
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    (tmp_path / "defectdojo.json").write_text(content, encoding="utf-8")
    assert base.saved_config("defectdojo.json") == {}


def test_given_no_stored_token_and_a_terminal_when_prompted_then_the_typed_token_is_not_saved(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.delenv("THREATLINT_DOJO_TOKEN", raising=False)
    monkeypatch.delenv("THREATLINT_DOJO_TOKEN_PARAMETER", raising=False)
    monkeypatch.setattr(base.sys, "stdin", TTY(""))
    prompts = []

    def typed(prompt):
        prompts.append(prompt)
        return " typed "

    monkeypatch.setattr(getpass, "getpass", typed)
    assert defectdojo.INTEGRATION.token() == "typed"
    assert prompts == ["DefectDojo API token (not saved): "]
    assert os.listdir(tmp_path) == []


def test_given_no_stored_token_when_not_interactive_then_it_fails_without_prompting(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.delenv("THREATLINT_DOJO_TOKEN", raising=False)
    monkeypatch.delenv("THREATLINT_DOJO_TOKEN_PARAMETER", raising=False)
    monkeypatch.setattr(base.sys, "stdin", TTY(""))
    monkeypatch.setattr(getpass, "getpass", lambda _prompt: pytest.fail("must not prompt"))
    with pytest.raises(IntegrationError, match="No DefectDojo token"):
        defectdojo.INTEGRATION.token(interactive=False)


def test_given_an_env_token_with_whitespace_when_resolved_then_it_wins_and_is_stripped(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    base.save_config("defectdojo.json", {"url": DOJO, "token": "saved"})
    monkeypatch.setenv("THREATLINT_DOJO_TOKEN", "  env-token \n")
    assert defectdojo.INTEGRATION.token(interactive=False) == "env-token"


def test_given_an_opener_replaced_after_import_when_requesting_then_the_new_one_is_used(
    monkeypatch,
):
    opener = RecordingOpener(b'{"ok": true}')
    monkeypatch.setattr(sn, "_OPENER", opener)
    result = base.request(
        f"{DOJO}/api/v2/findings/1/", label="DefectDojo", headers={"Authorization": "Token t"}
    )
    assert result == {"ok": True}
    request, timeout = opener.requests[0]
    assert timeout == base.HTTP_TIMEOUT_S == 120
    assert request.get_header("Accept") == "application/json"
    assert request.get_header("Authorization") == "Token t"


@pytest.mark.parametrize(
    "outcome, expected",
    [
        (b"   ", None),
        (b"<html>login</html>", "DefectDojo returned a non-JSON response (check the URL)"),
        (urllib.error.URLError("boom"), "DefectDojo request failed: <urlopen error boom>"),
    ],
)
def test_given_an_empty_html_or_unreachable_answer_when_requesting_then_the_contract_holds(
    monkeypatch, outcome, expected
):
    monkeypatch.setattr(sn, "_OPENER", RecordingOpener(outcome))
    url = f"{DOJO}/api/v2/findings/1/"
    if expected is None:
        assert base.request(url, label="DefectDojo", headers={}) is None
        return
    with pytest.raises(IntegrationError) as error:
        base.request(url, label="DefectDojo", headers={})
    assert str(error.value) == expected


def test_given_an_http_error_with_an_errors_list_when_requesting_then_status_and_msgs_are_kept(
    monkeypatch,
):
    body = io.BytesIO(b'{"errors": [{"msg": "Insufficient privileges"}, {"msg": "Second"}]}')
    failure = urllib.error.HTTPError(f"{SONAR}/api/x", 403, "Forbidden", {}, body)
    monkeypatch.setattr(sn, "_OPENER", RecordingOpener(failure))
    with pytest.raises(IntegrationError) as error:
        base.request(f"{SONAR}/api/x", label="SonarQube", headers={}, hints={403: " Hint."})
    assert error.value.status == 403
    assert (
        str(error.value) == "SonarQube returned HTTP 403. Hint. (Insufficient privileges; Second)"
    )


def test_given_the_documented_plugin_api_when_inspected_then_its_signatures_are_unchanged():
    request = inspect.signature(base.request)
    assert [(p.name, p.kind.name) for p in request.parameters.values()] == [
        ("url", "POSITIONAL_OR_KEYWORD"),
        ("label", "KEYWORD_ONLY"),
        ("headers", "KEYWORD_ONLY"),
        ("method", "KEYWORD_ONLY"),
        ("data", "KEYWORD_ONLY"),
        ("hints", "KEYWORD_ONLY"),
    ]
    assert request.parameters["method"].default == "GET"
    assert list(inspect.signature(base.validate_base_url).parameters) == ["value", "label"]
    assert list(inspect.signature(base.save_config).parameters) == ["filename", "values"]
    assert issubclass(IntegrationError, RuntimeError)


@pytest.mark.parametrize(
    "line",
    ["\n", "has space\n", "tab\tinside\n", "x" * 401 + "\n"],
    ids=["empty", "space", "tab", "too-long"],
)
def test_given_a_malformed_token_on_stdin_when_logging_in_then_nothing_is_checked_or_saved(
    monkeypatch, tmp_path, capsys, line
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    fake = Fake({("GET", "/api/v2/findings/"): {"count": 0}})
    monkeypatch.setattr(defectdojo, "request", fake)
    monkeypatch.setattr("sys.stdin", io.StringIO(line))
    args = cli.build_parser().parse_args(["dojo", "login", "--url", DOJO, "--token-stdin"])
    assert verbs.cmd_integration(args) == 1
    assert "ERROR: Enter the API token (one line, no spaces)" in capsys.readouterr().err
    assert fake.calls == []
    assert not (tmp_path / "defectdojo.json").exists()


def test_given_a_400_character_token_then_a_second_line_when_logging_in_then_only_line_one_is_saved(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    fake = Fake({("GET", "/api/v2/findings/"): {"count": 0}})
    monkeypatch.setattr(defectdojo, "request", fake)
    token = "t" * 400
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{token}\nsecond-line\n"))
    args = cli.build_parser().parse_args(["dojo", "login", "--url", DOJO, "--token-stdin"])
    assert verbs.cmd_integration(args) == 0
    saved = json.loads((tmp_path / "defectdojo.json").read_text(encoding="utf-8"))
    assert saved == {"url": DOJO, "token": token}
    output = capsys.readouterr()
    assert token not in output.out and token not in output.err


def test_given_a_sonar_resolve_without_yes_and_no_terminal_when_run_then_nothing_is_written(
    monkeypatch, tmp_path, capsys
):
    issue = {
        "key": "AYxExampleKey01",
        "rule": "pythonsecurity:S3649",
        "component": "web:src/app/search.py",
        "project": "web",
        "line": 42,
        "type": "VULNERABILITY",
    }
    fake = Fake(
        {
            ("GET", "/api/issues/search"): {"issues": [issue], "components": []},
            ("GET", "/api/project_links/search"): {"links": []},
            ("GET", "/api/alm_settings/get_binding"): raising(403),
            ("POST", "/api/"): {},
        }
    )
    monkeypatch.setattr(sonarqube, "request", fake)
    monkeypatch.setenv("THREATLINT_SONAR_TOKEN", "synthetic-sonar-token")
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    args = resolve_args(
        tmp_path,
        reference="SONAR-AYxExampleKey01",
        command="sonar",
        url=SONAR,
        yes=False,
        report_url="https://wiki.example.test/r/1",
    )
    args.reference = "SONAR-AYxExampleKey01"
    assert run(args) == 1
    assert "Confirmation required" in capsys.readouterr().err
    assert fake.writes() == []


def test_given_a_tuning_rollback_without_yes_and_no_terminal_when_run_then_nothing_is_written(
    monkeypatch, tmp_path, capsys
):
    fake = Fake({("POST", "/api/"): None})
    monkeypatch.setattr(sonarqube, "request", fake)
    monkeypatch.setenv("THREATLINT_SONAR_TOKEN", "synthetic-sonar-token")
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    applied = tmp_path / "plan.applied.json"
    change = {
        "action": "exclude",
        "before": [],
        "after": [{"ruleKey": "a:b", "resourceKey": "x/**"}],
    }
    applied.write_text(json.dumps({"project": "web", "changes": [change]}), encoding="utf-8")
    args = types.SimpleNamespace(
        integration=sonarqube.INTEGRATION,
        command="sonar",
        integration_command="tune",
        tune_command="rollback",
        applied=str(applied),
        yes=False,
        url=SONAR,
        aws_profile=None,
    )
    assert verbs.cmd_integration(args) == 1
    assert "Confirmation required" in capsys.readouterr().err
    assert fake.calls == []


def test_given_a_terminal_answer_of_no_when_adding_a_note_then_it_is_cancelled_unwritten(
    monkeypatch, dojo, capsys
):
    fake = dojo()
    monkeypatch.setattr("sys.stdin", TTY(""))
    monkeypatch.setattr("builtins.input", lambda _question: "n")
    note = types.SimpleNamespace(
        command="dojo",
        integration_command="note",
        reference="123",
        message="Could not review",
        yes=False,
        url=DOJO,
        aws_profile=None,
    )
    assert run(note) == 1
    assert "ERROR: Cancelled; nothing was changed" in capsys.readouterr().err
    assert fake.writes() == []


def _semgrep_resolve(tmp_path, file_path):
    checkout = tmp_path / "checkout"
    (checkout / "src").mkdir(parents=True, exist_ok=True)
    (checkout / "src" / "inside.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "outside.py").write_text("secret = 1\n", encoding="utf-8")
    finding = {**FINDING, "file_path": file_path}
    args = resolve_args(
        tmp_path, skip_semgrep=False, skip_rule_tuning=False, checkout=str(checkout)
    )
    return finding, args


@pytest.mark.parametrize(
    "file_path",
    ["../outside.py", "src/../../outside.py", "OUTSIDE_ABSOLUTE", "src/missing.py"],
    ids=["parent", "nested-parent", "absolute", "missing"],
)
def test_given_a_semgrep_fp_whose_file_is_not_inside_the_checkout_when_resolved_then_no_write(
    tmp_path, dojo, capsys, file_path
):
    if file_path == "OUTSIDE_ABSOLUTE":
        file_path = str(tmp_path / "outside.py")
    finding, args = _semgrep_resolve(tmp_path, file_path)
    fake = dojo(dojo_routes(finding))
    assert run(args) == 1
    message = "The Semgrep finding file is unavailable in the checkout; tracker unchanged"
    assert f"ERROR: {message}" in capsys.readouterr().err
    assert fake.writes() == []


def test_given_a_semgrep_fp_whose_file_links_outside_the_checkout_when_resolved_then_no_write(
    tmp_path, dojo, capsys, symlink
):
    finding, args = _semgrep_resolve(tmp_path, "src/link.py")
    symlink(tmp_path / "checkout" / "src" / "link.py", tmp_path / "outside.py")
    fake = dojo(dojo_routes(finding))
    assert run(args) == 1
    assert "unavailable in the checkout; tracker unchanged" in capsys.readouterr().err
    assert fake.writes() == []


def test_given_a_semgrep_fp_without_a_checkout_when_resolved_then_it_is_refused_before_writing(
    tmp_path, dojo, capsys
):
    fake = dojo()
    args = resolve_args(tmp_path, skip_semgrep=False, skip_rule_tuning=False, checkout=None)
    assert run(args) == 1
    expected = (
        "Semgrep rule tuning requires the exact finding checkout, rule and file before closure"
    )
    assert expected in capsys.readouterr().err
    assert fake.writes() == []


def test_given_a_semgrep_fp_whose_file_is_inside_the_checkout_then_the_next_gate_is_reached(
    tmp_path, dojo, capsys
):
    finding, args = _semgrep_resolve(tmp_path, "src/inside.py")
    fake = dojo(dojo_routes(finding))
    assert run(args) == 1
    error = capsys.readouterr().err
    assert "unavailable in the checkout" not in error
    assert "require complete tuned rule and TP/FP fixtures before closure" in error
    assert fake.writes() == []


def test_given_an_owned_checkout_when_the_tracker_write_fails_then_the_checkout_is_still_deleted(
    tmp_path, dojo, capsys
):
    fake = dojo(dojo_routes(extra={("PATCH", "/api/v2/findings/123/"): raising(500)}))
    checkout = owned_checkout(tmp_path)
    assert run(resolve_args(tmp_path, checkout=str(checkout))) == 1
    assert ("PATCH", "/api/v2/findings/123/") in fake.writes()
    assert not checkout.exists()
    assert f"Deleted the local checkout {checkout}" in capsys.readouterr().out


def test_given_an_owned_checkout_when_the_report_names_no_verdict_then_it_is_still_deleted(
    tmp_path, dojo
):
    dojo()
    checkout = owned_checkout(tmp_path)
    args = resolve_args(tmp_path, reference="DOJO-999", checkout=str(checkout))
    assert run(args) == 1
    assert not checkout.exists()


def test_given_keep_checkout_when_resolve_succeeds_then_the_owned_checkout_is_kept(tmp_path, dojo):
    dojo()
    checkout = owned_checkout(tmp_path)
    assert run(resolve_args(tmp_path, checkout=str(checkout), keep_checkout=True)) == 0
    assert (checkout / "src" / "app" / "search.py").is_file()


def test_given_a_checkout_threatlint_does_not_own_when_resolve_ends_then_it_is_not_deleted(
    tmp_path, dojo
):
    dojo()
    checkout = tmp_path / "someone-elses"
    (checkout / ".git").mkdir(parents=True)
    (checkout / "keep.txt").write_text("mine\n", encoding="utf-8")
    assert run(resolve_args(tmp_path, checkout=str(checkout))) == 0
    assert (checkout / "keep.txt").is_file()


def test_given_an_owned_checkout_when_a_note_command_ends_then_cleanup_leaves_it(tmp_path, dojo):
    dojo()
    checkout = owned_checkout(tmp_path)
    note = types.SimpleNamespace(
        command="dojo",
        integration_command="note",
        reference="123",
        message="Noted",
        yes=True,
        url=DOJO,
        aws_profile=None,
        checkout=str(checkout),
        keep_checkout=False,
    )
    assert run(note) == 0
    assert checkout.is_dir()


@pytest.mark.parametrize("unreadable", ["tests", "engagements", "test_types"])
def test_given_a_token_that_cannot_read_related_records_when_fetching_then_the_finding_is_kept(
    monkeypatch, unreadable
):
    extra = {
        "tests": {("GET", "/api/v2/tests/7/"): raising(403)},
        "engagements": {("GET", "/api/v2/engagements/3/"): raising(403)},
        "test_types": {("GET", "/api/v2/test_types/11/"): raising(500)},
    }[unreadable]
    monkeypatch.setattr(defectdojo, "request", Fake(dojo_routes(extra=extra)))
    items, missing = defectdojo.INTEGRATION.fetch(DOJO, "tok", ["DOJO-123"])
    assert missing == []
    context = items[0]["context"]
    assert context["file_path"] == "src/app/search.py"
    assert context["rule"] == FINDING["vuln_id_from_tool"]
    if unreadable in ("tests", "engagements"):
        assert "repository" not in context
    if unreadable in ("tests", "test_types"):
        assert "finding_source" not in context
