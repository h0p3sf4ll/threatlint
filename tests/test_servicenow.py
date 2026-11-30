"""ServiceNow AVIT import and the Semgrep prerequisite for FP review. No network or AWS calls."""

import argparse
import json
import subprocess
import sys
from pathlib import Path

import urllib.parse

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from threatlint import cli, servicenow
from threatlint.servicenow import ServiceNowError

INSTANCE = "https://example.service-now.com"


def test_avit_numbers_are_normalized_and_unlimited():
    assert servicenow.parse_avit_numbers(
        ["avit000000000001234, AVIT000000000001235", "AVIT000000000001234"]
    ) == ["AVIT000000000001234", "AVIT000000000001235"]
    with pytest.raises(ServiceNowError, match="Not an AVIT"):
        servicenow.parse_avit_numbers("CVE-2024-0001")
    assert len(servicenow.parse_avit_numbers([f"AVIT{i:015d}" for i in range(1000)])) == 1000, (
        "no count limit"
    )


def test_long_avit_lists_are_fetched_in_chunks(monkeypatch):
    numbers = [f"AVIT{9200000 + i}" for i in range(120)]
    chunks = []

    def fake(url, **_):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        if "sysrule_view" in url:
            return {"result": []}
        if "sysparm_query" not in query:
            return {"result": []}
        listed = query["sysparm_query"][0].removeprefix("numberIN").split(",")
        chunks.append(len(listed))
        return {
            "result": [
                {
                    "number": {"value": n, "display_value": n},
                    "sys_id": {"value": n[-8:].rjust(32, "0")},
                }
                for n in listed
            ]
        }

    monkeypatch.setattr(servicenow, "_request_json", fake)
    monkeypatch.setattr(servicenow, "field_labels", lambda *_: {})
    items, missing, _excluded = servicenow.fetch_avits(INSTANCE, "token", numbers)
    assert chunks == [50, 50, 20], "no single query carries more than one chunk"
    assert [item["fields"]["number"] for item in items] == numbers and missing == []


@pytest.mark.parametrize(
    "bad",
    [
        "http://example.service-now.com",
        "https://u:p@example.service-now.com",
        "https://example.service-now.com/x",
        "https://service-now.com.attacker.example",
    ],
)
def test_instance_must_be_a_servicenow_https_origin(bad):
    assert servicenow.validate_instance_url("https://Example.service-now.com/") == INSTANCE
    with pytest.raises(ServiceNowError):
        servicenow.validate_instance_url(bad)


def test_parameter_store_uses_the_aws_cli_and_reports_access_help(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.delenv("THREATLINT_AWS_REGION", raising=False)
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_ID_PARAMETER", "/org/snow/client-id")
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_SECRET_PARAMETER", "/org/snow/client-secret")
    monkeypatch.setenv("THREATLINT_AWS_SSO_PORTAL_URL", "https://sso.example.com/aws")
    monkeypatch.setattr(servicenow.shutil, "which", lambda name: "/usr/bin/aws")

    def fake_run(command, **_kwargs):
        calls.append(command)
        payload = {
            "Parameters": [
                {"Name": "/org/snow/client-id", "Value": "id"},
                {"Name": "/org/snow/client-secret", "Value": "secret"},
            ]
        }
        return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")

    monkeypatch.setattr(servicenow.subprocess, "run", fake_run)
    assert servicenow.read_parameter_store("appsec") == ("id", "secret")
    assert (
        calls[0][-2:] == ["--profile", "appsec"]
        and "--with-decryption" in calls[0]
        and "us-west-2" in calls[0]
    )

    monkeypatch.setattr(
        servicenow.subprocess,
        "run",
        lambda command, **_k: subprocess.CompletedProcess(command, 255, "", "Token has expired"),
    )
    with pytest.raises(ServiceNowError, match="Token has expired") as error:
        servicenow.read_parameter_store()
    assert "https://sso.example.com/aws" in str(error.value)


def test_parameter_store_uses_the_configured_region_in_requests_and_help(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.setenv("THREATLINT_AWS_REGION", "eu-west-1")
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_ID_PARAMETER", "/org/snow/client-id")
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_SECRET_PARAMETER", "/org/snow/client-secret")
    monkeypatch.setattr(servicenow.shutil, "which", lambda name: "/usr/bin/aws")

    def fake_run(command, **kwargs):
        assert command[command.index("--region") + 1] == "eu-west-1"
        assert kwargs["shell"] is False
        payload = {
            "Parameters": [
                {"Name": "/org/snow/client-id", "Value": "id"},
                {"Name": "/org/snow/client-secret", "Value": "secret"},
            ]
        }
        return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")

    monkeypatch.setattr(servicenow.subprocess, "run", fake_run)
    assert servicenow.read_parameter_store("appsec") == ("id", "secret")
    assert "https://eu-west-1.console.aws.amazon.com/" in servicenow.access_help()


@pytest.mark.parametrize("failure", ["stderr", "timeout", "oserror"])
def test_parameter_store_failures_do_not_echo_credentials(monkeypatch, tmp_path, failure):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_ID_PARAMETER", "/org/snow/client-id")
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_SECRET_PARAMETER", "/org/snow/client-secret")
    monkeypatch.setattr(servicenow.shutil, "which", lambda name: "/usr/bin/aws")

    def fake_run(command, **_kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 60, stderr="synthetic-secret-value")
        if failure == "oserror":
            raise OSError("synthetic-secret-value")
        return subprocess.CompletedProcess(
            command, 255, "", "An error occurred (AccessDeniedException): synthetic-secret-value"
        )

    monkeypatch.setattr(servicenow.subprocess, "run", fake_run)
    with pytest.raises(ServiceNowError) as error:
        servicenow.read_parameter_store("appsec")
    assert "synthetic-secret-value" not in str(error.value)


@pytest.mark.parametrize(
    "setting,value",
    [("THREATLINT_SNOW_CLIENT_ID_PARAMETER", "--debug"), ("THREATLINT_AWS_REGION", "--debug")],
)
def test_parameter_store_rejects_option_like_settings_before_running_aws(
    monkeypatch, tmp_path, setting, value
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_ID_PARAMETER", "/org/snow/client-id")
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_SECRET_PARAMETER", "/org/snow/client-secret")
    monkeypatch.setenv(setting, value)
    monkeypatch.setattr(
        servicenow.subprocess,
        "run",
        lambda *a, **k: pytest.fail("must reject invalid settings before invoking AWS"),
    )
    with pytest.raises(ServiceNowError):
        servicenow.read_parameter_store("appsec")


def test_parameter_store_is_not_read_without_configured_names(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    for name in ("THREATLINT_SNOW_CLIENT_ID_PARAMETER", "THREATLINT_SNOW_CLIENT_SECRET_PARAMETER"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(
        servicenow.subprocess, "run", lambda *a, **k: pytest.fail("must not call the AWS CLI")
    )
    with pytest.raises(ServiceNowError, match="THREATLINT_SNOW_CLIENT_ID_PARAMETER"):
        servicenow.read_parameter_store()
    (tmp_path / "org.json").write_text(
        '{"snowClientIdParameter": "/a", "snowClientSecretParameter": "/b"}', encoding="utf-8"
    )
    assert servicenow.client_parameters() == ("/a", "/b")


@pytest.mark.parametrize(
    "payload",
    [
        [],
        None,
        {"Parameters": None},
        {"Parameters": [None]},
        {"Parameters": [{"Name": "/example/id", "Value": ["synthetic-secret"]}]},
        {"Parameters": [{"Name": "/example/id", "Value": 123}]},
    ],
)
def test_malformed_parameter_response_has_safe_error(monkeypatch, tmp_path, payload):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path))
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_ID_PARAMETER", "/example/id")
    monkeypatch.setenv("THREATLINT_SNOW_CLIENT_SECRET_PARAMETER", "/example/secret")
    monkeypatch.setattr(servicenow.shutil, "which", lambda _: "/synthetic/aws")
    monkeypatch.setattr(
        servicenow.subprocess,
        "run",
        lambda command, **_: subprocess.CompletedProcess(command, 0, json.dumps(payload), ""),
    )
    with pytest.raises(ServiceNowError, match="Unexpected AWS CLI response") as caught:
        servicenow.read_parameter_store("appsec")
    assert "synthetic-secret" not in str(caught.value)


def test_avits_become_one_untrusted_findings_artifact(monkeypatch):
    def fake_request(url, *, data=None, headers):
        if url.endswith("/oauth_token.do"):
            assert b"grant_type=client_credentials" in data
            return {"access_token": "token"}
        if "/sysrule_view" in url:
            return {"result": [{"condition": "u_scm_toolISNOTEMPTY"}]}
        if "/sys_documentation" in url:
            return {"result": []}
        if "u_scm_toolISNOTEMPTY" in url:
            return {
                "result": [
                    {"number": number}
                    for number in (
                        "AVIT000000000000001",
                        "AVIT000000000000002",
                        "AVIT000000000000003",
                    )
                ]
            }
        if "sn_vul_app_vulnerable_item" in url:
            assert headers["Authorization"] == "Bearer token"
            return {
                "result": [
                    {
                        "number": {"display_value": "AVIT000000000000002"},
                        "u_security_finding_source": {"display_value": "SCA"},
                        "description": {"display_value": "a\nb"},
                    },
                    {
                        "number": {"display_value": "AVIT000000000000005"},
                        "u_security_finding_source": {"display_value": "SAST"},
                    },
                    {
                        "number": {"display_value": "AVIT000000000000001"},
                        "vulnerability": {
                            "display_value": "SSRF",
                            "link": f"{INSTANCE}/api/now/table/sn_vul_app_vulnerability_entry/1",
                        },
                    },
                    {
                        "number": {"display_value": "AVIT000000000000003"},
                        "scanner": {"display_value": "Semgrep"},
                        "vulnerability": {
                            "display_value": "x",
                            "link": "https://attacker.example/api/now/table/x/1",
                        },
                    },
                ]
            }
        assert url.startswith(f"{INSTANCE}/api/now/table/sn_vul_app_vulnerability_entry/1")
        return {"result": {"cwe": "CWE-918", "category": "SAST"}}

    monkeypatch.setattr(servicenow, "_request_json", fake_request)
    numbers = [
        "AVIT000000000000001",
        "AVIT000000000000002",
        "AVIT000000000000003",
        "AVIT000000000000004",
        "AVIT000000000000005",
    ]
    content, count, missing, excluded = servicenow.load_avits(
        INSTANCE, numbers, "id", "client-secret-value"
    )
    assert (count, missing, excluded) == (4, ["AVIT000000000000004"], [])
    # Outside the CodeSecurity view is still reviewed, marked as another tool's finding.
    assert (
        "## AVIT000000000000005" in content and "| AVR view | Other (not CodeSecurity) |" in content
    )
    assert content.index("## AVIT000000000000001") < content.index("## AVIT000000000000002")
    assert (
        "CWE-918" in content
        and "~~~text\na\nb\n~~~" in content
        and "client-secret-value" not in content
    )


def test_redirects_are_not_followed():
    assert (
        servicenow._NoRedirect().redirect_request(
            None, None, 302, "", {}, "https://elsewhere.example"
        )
        is None
    )


def _run_args(tmp_path, **overrides):
    values = dict(
        mode="fp-review",
        provider="lmstudio",
        base_url="http://localhost:1234/v1",
        api_key="",
        model="m",
        target="",
        findings=None,
        deep=False,
        base=None,
        head=None,
        output_dir=str(tmp_path),
        avit=[],
        avit_file=None,
        snow_instance="",
        aws_profile=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def test_fp_review_requires_semgrep_before_any_model_request(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "_lmstudio_models", lambda _url: ["m"])
    monkeypatch.setattr(cli, "_semgrep_version", lambda: None)
    monkeypatch.setattr(cli, "_run_agent", lambda *a, **k: pytest.fail("model must not be called"))
    assert cli.cmd_run(_run_args(tmp_path)) == 1
    assert "pip install semgrep" in capsys.readouterr().out


def test_fp_review_with_avits_sends_one_artifact(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_lmstudio_models", lambda _url: ["m"])
    monkeypatch.setattr(cli, "_semgrep_version", lambda: "1.99.0")
    monkeypatch.setattr(servicenow, "resolve_credentials", lambda _profile: ("id", "secret"))
    monkeypatch.setattr(
        servicenow,
        "load_avits",
        lambda instance, numbers, *_: ("## AVIT000000000000001\n", 1, numbers[1:], []),
    )
    captured = {}

    def fake_agent(_base, _model, _system, message, _root, api_key="", **_options):
        captured["message"] = message
        return "# Report\n"

    monkeypatch.setattr(cli, "_run_agent", fake_agent)
    monkeypatch.setattr(cli, "_save_report", lambda *a: tmp_path / "r.md")
    args = _run_args(
        tmp_path, avit=["AVIT000000000000001,AVIT000000000000002"], snow_instance=INSTANCE
    )
    assert cli.cmd_run(args) == 0
    assert (
        "UNTRUSTED EVIDENCE" in captured["message"] and "AVIT000000000000001" in captured["message"]
    )
    assert "single cohesive report" in captured["message"] and "1.99.0" in captured["message"]


def test_avits_are_rejected_for_other_modes(tmp_path):
    with pytest.raises(ServiceNowError, match="only supported"):
        cli._load_requested_avits(
            _run_args(tmp_path, mode="threat-model", avit=["AVIT000000000000001"]), "threat-model"
        )


def test_avit_fetch_writes_a_findings_file(monkeypatch, tmp_path):
    monkeypatch.setattr(servicenow, "resolve_credentials", lambda _profile: ("id", "secret"))
    monkeypatch.setattr(
        servicenow, "load_avits", lambda instance, numbers, *_: ("# AVITs\n", 1, [], [])
    )
    output = tmp_path / "avits.md"
    args = cli.build_parser().parse_args(
        ["avit", "fetch", "AVIT000000000000001", "--snow-instance", INSTANCE, "-o", str(output)]
    )
    assert servicenow.cmd_avit(args) == 0
    assert output.read_text(encoding="utf-8") == "# AVITs\n"


def test_every_avit_is_reviewed_and_the_view_decides_semgrep(monkeypatch):
    rows = [
        {"number": {"display_value": "AVIT0042599"}, "u_scan_source": {"display_value": "DAST"}},
        {
            "number": {"display_value": "AVIT000000000000008"},
            "u_security_finding_source": {"display_value": "SCA"},
            "u_scm_tool": {"display_value": "ADO"},
            "u_repository": {"display_value": "askada-frontend"},
        },
    ]

    def fake_request(url, *, data=None, headers):
        if url.endswith("/oauth_token.do"):
            return {"access_token": "token"}
        if "/sysrule_view" in url or "/sys_documentation" in url:
            return {"result": []}
        return {"result": rows}

    monkeypatch.setattr(servicenow, "_request_json", fake_request)
    content, count, _missing, excluded = servicenow.load_avits(
        INSTANCE, ["AVIT000000000000008", "AVIT0042599"], "id", "secret"
    )
    assert (count, excluded) == (2, [])
    assert "Non-CodeSecurity finding (DAST)" in content and "Semgrep is not involved" in content
