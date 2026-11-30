"""Feature: the Workbench sandbox bridge removes every echoed credential from its result.

The Workbench sandbox (web/lib/runtime-sandbox.cjs) redacts the same credential keys again in
Node; these scenarios pin the Python side of that pair with a fake provider and no Docker.
"""

import json

import pytest

from threatlint import runtime_workbench as bridge

REDACTED = "<redacted credential>"


class EchoProvider:
    """Answers every probe with a body that echoes the configured text."""

    def __init__(self, echo):
        self.echo = echo

    def provision(self, state, plan):
        pass

    def deploy(self, state):
        pass

    def run_tests(self, state):
        return {"tests": {"status": "PASSED"}}

    def probe(self, state, requests):
        return [
            {"id": request["id"], "status": 200, "headers": [], "body": self.echo}
            for request in requests
        ]

    def teardown(self, state):
        state["teardown"] = {"remaining": []}


def scan_config(tmp_path, auth, roles=()):
    repo = tmp_path / "source"
    repo.mkdir()
    (repo / "package.json").write_text('{"scripts":{"start":"node app.js"}}', encoding="utf-8")
    return {
        "repoPath": str(repo),
        "paths": ["/"],
        "auth": auth,
        "roles": list(roles),
        "limits": {"maxRequests": 20, "timeoutMs": 1000},
    }


def bodies(result):
    return [response["body"] for response in result["responses"]]


@pytest.mark.parametrize(
    ("auth", "secret"),
    [
        ({"type": "bearer", "token": "token-synthetic"}, "token-synthetic"),
        (
            {"type": "basic", "username": "u", "password": 'pass"word-synthetic'},
            'pass"word-synthetic',
        ),
        ({"type": "cookie", "cookie": "sid=cookie-synthetic"}, "sid=cookie-synthetic"),
        (
            {"type": "api-key", "name": "X-Key", "value": "key-synthetic", "location": "header"},
            "key-synthetic",
        ),
        ({"type": "headers", "headers": {"X-Synthetic": "hdr\\synthetic"}}, "hdr\\synthetic"),
    ],
    ids=["token", "password", "cookie", "value", "header"],
)
def test_given_an_echoed_credential_when_the_bridge_runs_then_the_body_is_redacted(
    tmp_path, auth, secret
):
    result = bridge.run(scan_config(tmp_path, auth), provider=EchoProvider(f"echo {secret}"))
    assert bodies(result) == [f"echo {REDACTED}"]
    assert secret not in json.dumps(result)


def test_given_a_secret_that_prefixes_another_when_redacted_then_the_longer_goes_first(tmp_path):
    auth = {"type": "bearer", "token": "prefix-secret"}
    roles = [
        {
            "label": "reader",
            "auth": {"type": "basic", "username": "u", "password": "prefix-secret-tail"},
        }
    ]
    provider = EchoProvider("prefix-secret-tail and prefix-secret")
    result = bridge.run(scan_config(tmp_path, auth, roles), provider=provider)
    # Shortest-first would leave "<redacted credential>-tail" in the first body.
    assert bodies(result) == [f"{REDACTED} and {REDACTED}"] * 2


def test_given_a_basic_password_when_echoed_then_the_username_is_kept(tmp_path):
    auth = {"type": "basic", "username": "visible-user", "password": "hidden-password"}
    provider = EchoProvider("visible-user hidden-password")
    result = bridge.run(scan_config(tmp_path, auth), provider=provider)
    assert bodies(result) == [f"visible-user {REDACTED}"]
