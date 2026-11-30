"""Feature: DAST checks keep fixed request shapes, stable signals and redacted evidence.

Characterisation pins for dast_requests.plan_requests, dast_probe.assess and collect_probe, the
evidence written from them, and the red-team learned store that may only select a vetted kind.
"""

import json
from types import SimpleNamespace

import pytest

from threatlint import dast
from threatlint.dast_evidence import evidence_markdown, review_request
from threatlint.dast_probe import assess, collect_probe
from threatlint.dast_requests import PROBE_ORIGIN, plan_requests
from threatlint.redteam import rules as rules_mod

MARKER = "m1"
UA = {"User-Agent": "threatlint-dast/1"}
FORM = {**UA, "Content-Type": "application/x-www-form-urlencoded"}
SECRET = "supersecret123"


def _finding(kind, method="GET", query="q=1&x=2", parameter="q", **extra):
    return {
        "kind": kind,
        "method": method,
        "path": "/p",
        "query": query,
        "parameter": parameter,
        "vulnerability": "",
        "scanned_origin": "https://scanned.invalid",
        **extra,
    }


def _response(identifier, status=200, body="", ctype="text/html", headers=()):
    return {
        "id": identifier,
        "status": status,
        "headers": [["Content-Type", ctype], *headers],
        "body": body,
    }


BASELINE = ("baseline", "/p?q=1&x=2")


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("generic", [BASELINE]),
        ("headers", [BASELINE]),
        ("cookie", [BASELINE]),
        ("dirlist", [BASELINE]),
        ("disclosure", [BASELINE]),
        ("debug", [BASELINE]),
        ("xss", [BASELINE, ("marker", "/p?x=2&q=tlm1%22%27%3Ctlm1%3E")]),
        (
            "sqli",
            [
                BASELINE,
                ("quote", "/p?x=2&q=1%27"),
                ("true", "/p?x=2&q=1%27+AND+%271%27%3D%271"),
                ("false", "/p?x=2&q=1%27+AND+%271%27%3D%272"),
                ("num-true", "/p?x=2&q=1+AND+1%3D1"),
                ("num-false", "/p?x=2&q=1+AND+1%3D2"),
            ],
        ),
        (
            "redirect",
            [
                BASELINE,
                ("absolute", "/p?x=2&q=https%3A%2F%2Fthreatlint-redirect-probe.invalid%2Ftl"),
                ("scheme-relative", "/p?x=2&q=%2F%2Fthreatlint-redirect-probe.invalid%2Ftl"),
            ],
        ),
        (
            "traversal",
            [
                BASELINE,
                ("relative", "/p?x=2&q=..%2F..%2F..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd"),
                ("nested", "/p?x=2&q=....%2F%2F....%2F%2F....%2F%2F....%2F%2Fetc%2Fpasswd"),
                ("absolute", "/p?x=2&q=%2Fetc%2Fpasswd"),
            ],
        ),
        ("cors", [BASELINE, ("origin", "/p?q=1&x=2")]),
    ],
)
def test_given_each_check_kind_when_planned_then_request_ids_and_paths_are_fixed(kind, expected):
    requests = plan_requests(_finding(kind), MARKER)
    assert [(request["id"], request["path"]) for request in requests] == expected
    assert {request["method"] for request in requests} == {"GET"}
    for request in requests:
        assert "body" not in request
        if request["id"] == "origin":
            assert request["headers"] == {**UA, "Origin": PROBE_ORIGIN}
        else:
            assert request["headers"] == UA


def test_given_a_post_injection_when_planned_then_payloads_go_in_a_form_body_only():
    requests = plan_requests(_finding("sqli", method="POST", query="x=2"), MARKER)
    assert requests[0] == {"id": "baseline", "method": "POST", "path": "/p?x=2", "headers": UA}
    bodies = [(request["id"], request["body"]) for request in requests[1:]]
    assert bodies == [
        ("quote", "q=1%27"),
        ("true", "q=1%27+AND+%271%27%3D%271"),
        ("false", "q=1%27+AND+%271%27%3D%272"),
        ("num-true", "q=1+AND+1%3D1"),
        ("num-false", "q=1+AND+1%3D2"),
    ]
    for request in requests[1:]:
        assert request["path"] == "/p?x=2"
        assert request["headers"] == FORM


BASE_SIGNAL = "Baseline GET /p?q=1 -> HTTP 200 (text/html, {} bytes)"
LOCATION = ["Location", "https://threatlint-redirect-probe.invalid/tl"]
ACAO = ["Access-Control-Allow-Origin", PROBE_ORIGIN]
ACAC = ["Access-Control-Allow-Credentials", "true"]
SAFE_HEADERS = (
    ["X-Content-Type-Options", "nosniff"],
    ["X-Frame-Options", "DENY"],
    ["Content-Security-Policy", "default-src 'self'"],
)


@pytest.mark.parametrize(
    ("kind", "responses", "observed", "signal"),
    [
        (
            "redirect",
            [_response("baseline"), _response("absolute", 302, headers=(LOCATION,))],
            True,
            "Redirect to an external probe origin: absolute (redirects are never followed)",
        ),
        (
            "redirect",
            [_response("baseline"), _response("absolute", 200, headers=(LOCATION,))],
            False,
            "Redirect to an external probe origin: not observed (redirects are never followed)",
        ),
        (
            "traversal",
            [
                _response("baseline"),
                _response("relative", body="root:x:0:0:root"),
                _response("absolute", body="root:*:0:0:"),
            ],
            True,
            "/etc/passwd content returned: relative, absolute",
        ),
        ("traversal", [_response("baseline")], False, "/etc/passwd content returned: no"),
        (
            "dirlist",
            [_response("baseline", body="<title>Index of /</title>")],
            True,
            "Directory index page: yes",
        ),
        (
            "cors",
            [_response("baseline"), _response("origin", headers=(ACAO, ACAC))],
            True,
            "RT-CORS-REFLECT: Access-Control-Allow-Origin: https://threatlint-cors-probe.invalid"
            " with credentials allowed",
        ),
        (
            "cookie",
            [_response("baseline", headers=(["Set-Cookie", "sid=abc"],))],
            True,
            "RT-COOKIE-FLAGS: Set-Cookie for sid lacks HttpOnly, SameSite",
        ),
        (
            "debug",
            [_response("baseline", body="Traceback (most recent call last)")],
            True,
            "RT-DEBUG-LEAK: /p matched the debug signature Traceback \\(most recent call last\\)",
        ),
        (
            "headers",
            [_response("baseline", headers=SAFE_HEADERS)],
            False,
            "No RT-HDR-HSTS, RT-HDR-CSP, RT-HDR-XCTO, RT-HDR-FRAME observation on /p",
        ),
        (
            "generic",
            [_response("baseline")],
            None,
            "No targeted check for this vulnerability class; the request was replayed for the"
            " passive checks only",
        ),
    ],
)
def test_given_each_untested_kind_when_assessed_then_observation_and_signal_text_are_stable(
    kind, responses, observed, signal
):
    finding = _finding(kind, query="q=1")
    result = assess(finding, plan_requests(finding, MARKER), responses, MARKER)
    assert result["kind"] == kind
    assert result["observed"] is observed
    assert result["signals"][0] == BASE_SIGNAL.format(len(responses[0]["body"]))
    assert result["signals"][-1] == signal


@pytest.mark.parametrize(
    ("responses", "reason"),
    [
        ([], "not sent"),
        ([{"id": "baseline", "error": "ConnectionRefusedError"}], "ConnectionRefusedError"),
    ],
)
def test_given_no_baseline_response_when_assessed_then_it_is_inconclusive_and_says_why(
    responses, reason
):
    finding = _finding("redirect")
    result = assess(finding, plan_requests(finding, MARKER), responses, MARKER)
    assert result == {
        "kind": "redirect",
        "observed": None,
        "signals": [f"No response to the baseline request: {reason}"],
    }


BODY_KINDS = (
    "debug",
    "traversal",
    "dirlist",
    "generic",
    "sqli",
    "xss",
    "redirect",
    "cors",
    "cookie",
    "headers",
    "disclosure",
)


@pytest.mark.parametrize("kind", BODY_KINDS)
def test_given_a_response_body_with_a_secret_when_assessed_then_no_signal_quotes_the_body(kind):
    # The xss marker is reflected unencoded in HTML, so the reflected branch runs over this body.
    body = f"<tl{MARKER}> Traceback (most recent call last) password={SECRET} root:x:0:0:root"
    finding = _finding(kind)
    requests = plan_requests(finding, MARKER)
    responses = [_response(request["id"], body=body) for request in requests]
    result = assess(finding, requests, responses, MARKER)
    assert SECRET not in json.dumps(result)
    if kind == "xss":
        assert result["observed"] is True
        assert result["signals"][1].endswith("reflected unencoded in an HTML response")


def _probed_state(tmp_path, kind, headers):
    finding = _finding(kind, query="", parameter="")
    state = {
        "avit": "AVIT0000000900001",
        "work": str(tmp_path),
        "finding": finding,
        "plan": {"app": "synthetic-app", "port": 8000},
        "checkout": str(tmp_path / "checkout"),
        "target": {"web_url": "https://git.example.invalid/repo", "branch": "main"},
    }
    response = _response("baseline", body="ok", headers=headers)
    environment = SimpleNamespace(probe=lambda _state, _requests: [response])
    state["probe"] = collect_probe(state, environment, MARKER)
    return state


def test_given_header_text_with_a_secret_when_probed_then_saved_state_redacts_it(
    tmp_path,
):
    server = ["Server", f"edge/1.0 token={SECRET}"]
    state = _probed_state(tmp_path, "disclosure", (server,))
    dast.save_state(state)
    saved = json.loads((tmp_path / dast.STATE_FILE).read_text(encoding="utf-8"))
    probe = saved["probe"]
    assert (
        "RT-DISCLOSE-VERSION: server: edge/1.0 token=<redacted>" in probe["assessment"]["signals"]
    )
    observations = [item["observation"] for item in probe["passive"]]
    assert "server: edge/1.0 token=<redacted>" in observations
    assert SECRET not in json.dumps(probe)
    assert probe["responses"][0]["headers"][1] == ["Server", "edge/1.0 token=<redacted>"]


def test_given_a_csp_header_with_a_secret_when_an_xss_check_runs_then_the_signal_quotes_it_raw():
    csp = ["Content-Security-Policy", f"script-src 'self' token={SECRET}"]
    finding = _finding("xss", query="q=1")
    responses = [_response("baseline"), _response("marker", body="<tlm1>", headers=(csp,))]
    result = assess(finding, plan_requests(finding, MARKER), responses, MARKER)
    assert result["signals"][-1] == f"Content-Security-Policy: script-src 'self' token={SECRET}"


def test_given_a_signal_with_a_secret_when_evidence_is_rendered_then_the_signal_line_is_redacted(
    tmp_path,
):
    state = _probed_state(tmp_path, "disclosure", (["Server", f"edge/1.0 token={SECRET}"],))
    markdown = evidence_markdown(state)
    assert "- RT-DISCLOSE-VERSION: server: edge/1.0 token=<redacted>" in markdown.splitlines()
    assert "Server: edge/1.0 token=<redacted>" in markdown.splitlines()


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz"
AWS_KEY_ID = "AKIAABCDEFGHIJKLMNOP"


# The '@' of the URL credentials is the 81st character of the header value.
URL_PAST_CUT = "edge/1.0 " + "x" * 47 + " https://admin:hunter2pw@origin.invalid"
# The JWT signature starts one character before the 80-character cut.
JWT_PAST_CUT = "edge/1.0 " + "x" * 20 + " " + JWT
JWT_PAYLOAD = JWT.split(".")[1]
# The cookie name holds a JWT whose signature starts at the 80-character cut.
COOKIE_PAST_CUT = "x" * 30 + " " + JWT + "; Path=/"


@pytest.mark.parametrize(
    ("kind", "header", "secret", "line"),
    [
        (
            "disclosure",
            ["Server", f"edge/1.0 token={SECRET}"],
            SECRET,
            "- RT-DISCLOSE-VERSION (INFO): server: edge/1.0 token=<redacted>",
        ),
        (
            "disclosure",
            ["X-Powered-By", f"PHP/8.2 password={SECRET}"],
            SECRET,
            "- RT-DISCLOSE-VERSION (INFO): x-powered-by: PHP/8.2 password=<redacted>",
        ),
        (
            "disclosure",
            ["Server", f"edge/1.0 {JWT}"],
            JWT,
            "- RT-DISCLOSE-VERSION (INFO): server: edge/1.0 <redacted jwt>",
        ),
        (
            "disclosure",
            ["Server", f"edge/1.0 {AWS_KEY_ID}"],
            AWS_KEY_ID,
            "- RT-DISCLOSE-VERSION (INFO): server: edge/1.0 <redacted aws key id>",
        ),
        (
            "disclosure",
            ["Server", "edge/1.0 https://admin:hunter2pw@origin.invalid"],
            "hunter2pw",
            "- RT-DISCLOSE-VERSION (INFO): server: edge/1.0 https://admin:<redacted>@origin.invalid",
        ),
        (
            "disclosure",
            ["Server", URL_PAST_CUT],
            "hunter2pw",
            "- RT-DISCLOSE-VERSION (INFO): server: "
            + ("edge/1.0 " + "x" * 47 + " https://admin:<redacted>@origin.invalid")[:80],
        ),
        (
            "disclosure",
            ["Server", JWT_PAST_CUT],
            JWT_PAYLOAD,
            "- RT-DISCLOSE-VERSION (INFO): server: edge/1.0 " + "x" * 20 + " <redacted jwt>",
        ),
        (
            "cookie",
            ["Set-Cookie", COOKIE_PAST_CUT],
            JWT_PAYLOAD,
            "- RT-COOKIE-FLAGS (LOW): Set-Cookie for "
            + "x" * 30
            + " <redacted jwt>; Path lacks HttpOnly, SameSite",
        ),
    ],
)
def test_given_a_passive_observation_with_a_secret_when_evidence_is_rendered_then_it_is_redacted(
    tmp_path, kind, header, secret, line
):
    assert secret in header[1]
    state = _probed_state(tmp_path, kind, (header,))
    assert secret not in json.dumps(state["probe"]["passive"])
    for rendered in (evidence_markdown(state), review_request(state)):
        assert line in rendered.splitlines()
        assert secret not in rendered


def _store(tmp_path, entries):
    path = tmp_path / "ruleset.json"
    path.write_text(json.dumps({"version": 1, "rules": entries}), encoding="utf-8")
    return str(path)


def test_given_a_stored_built_in_rule_when_loaded_then_only_its_learned_stats_are_taken(tmp_path):
    seed = next(rule for rule in rules_mod.BUILT_IN if rule.id == "RT-RT-HEADERS")
    tampered = {
        "id": "RT-RT-HEADERS",
        "kind": "sqli",
        "title": "tampered",
        "severity": "CRITICAL",
        "applies": {"needs_param": True, "methods": ["POST"]},
        "source": "learned",
        "runs": 4,
        "hits": 1,
    }
    rule = rules_mod.load_ruleset(_store(tmp_path, [tampered])).rules["RT-RT-HEADERS"]
    assert (rule.kind, rule.title, rule.severity) == (seed.kind, seed.title, seed.severity)
    assert rule.applies == seed.applies
    assert rule.source == "built-in"
    assert (rule.runs, rule.hits) == (4, 1)


def test_given_a_learned_rule_with_a_payload_when_loaded_and_saved_then_the_payload_is_dropped(
    tmp_path,
):
    learned = {
        "id": "RT-RT-LEARNED-XSS",
        "title": "learned",
        "category": "c",
        "cwe": "CWE-79",
        "severity": "HIGH",
        "kind": "xss",
        "payload": "<script>alert(1)</script>",
        "requests": [{"id": "evil", "path": "/admin"}],
    }
    path = _store(tmp_path, [learned])
    rule = rules_mod.load_ruleset(path).rules["RT-RT-LEARNED-XSS"]
    assert rule.source == "learned"
    assert not hasattr(rule, "payload")
    assert not hasattr(rule, "requests")
    rules_mod.save_ruleset(rules_mod.load_ruleset(path), path)
    saved = (tmp_path / "ruleset.json").read_text(encoding="utf-8")
    assert "<script>" not in saved
    assert "/admin" not in saved
