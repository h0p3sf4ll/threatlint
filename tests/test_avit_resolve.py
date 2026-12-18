"""AVIT -> repository/branch/file context, checkout, and resolve (upload, close FP, tune Semgrep)."""

import io
import os
import json
import types
import urllib.parse
from pathlib import Path

import pytest

from threatlint import avit_resolve as ar
from threatlint import servicenow as sn

AVIT = "AVIT000000095938462"
INSTANCE = "https://example.service-now.com"
SYS_ID = "a" * 32
# Shaped like the AVIT form: custom u_ columns, labels from sys_documentation.
ROW = {
    "sys_id": {"value": SYS_ID},
    "number": {"value": AVIT},
    "state": {"value": "1"},
    "u_scm_tool": {"display_value": "ADO"},
    "u_organization_name": {"display_value": "contoso"},
    "u_project_name": {"display_value": "Platform"},
    "u_repository": {"display_value": "infra-terraform"},
    "u_project_branch": {"display_value": "feature-branch"},
    "u_file_path": {
        "display_value": "src/aisp/nonprod/resources/ap-south-1/s3/kubecost-aps1-metricsbucket/terraform.tfvars"
    },
    "u_security_finding_source": {"display_value": "Secret"},
    "u_line_number": {"display_value": "12"},
    "vulnerability": {"display_value": "generic.secrets.aws-access-key"},
}
LABELS = [
    {"name": sn.AVIT_TABLE, "element": element, "label": label}
    for element, label in [
        ("u_scm_tool", "SCM Tool"),
        ("u_organization_name", "Organization Name"),
        ("u_project_name", "Project Name"),
        ("u_repository", "Repository"),
        ("u_project_branch", "Project Branch"),
        ("u_file_path", "File Path"),
        ("u_security_finding_source", "Security Finding Source"),
    ]
]
REPORT = f"""# FP Review

#### [FR-001] — AWS key placeholder in terraform.tfvars

**Original finding**: {AVIT}; generic.secrets.aws-access-key; Semgrep Secrets; src/aisp/nonprod/resources/ap-south-1/s3/kubecost-aps1-metricsbucket/terraform.tfvars:12
**Disposition**: FALSE POSITIVE
**Severity**: INFO
**Confidence**: CONFIRMED
**Evidence**: `src/synthetic.py:12` — the inspected sink receives a bound value.
**Verified Safe Behavior**: The binding treats the supplied value as data, never query syntax.
"""


def _with_tuning(report, rule, *, fixtures=True):
    report += f"\n**Tuned rule**:\n```yaml\nrules:\n- id: {rule}.tuned\n```\n"
    if fixtures:
        report += f"\n**Tuned rule fixtures**:\n```python\n# ruleid: {rule}.tuned\nfirst()\n# ok: {rule}.tuned\nsecond()\n```\n"
    return report


@pytest.fixture(autouse=True)
def isolate_operation_audits(monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "threatlint-home"))


def test_avit_numbers_are_avit_plus_7_to_15_digits():
    assert sn.parse_avit_numbers(f"{AVIT.lower()}, AVIT0042599") == [AVIT, "AVIT0042599"]
    for bad in ("AVIT123456", "AVIT0000000959384621", "AVIT00000009593846X"):
        with pytest.raises(sn.ServiceNowError, match="7 to 15 digits"):
            sn.parse_avit_numbers(bad)


def test_context_comes_from_form_labels_and_targets_the_ado_repo_branch_and_file():
    fields = sn._flatten(ROW)
    labels = {row["label"].lower(): row["element"] for row in LABELS}
    context = sn.avit_context(fields, labels)
    assert context["branch"] == "feature-branch" and context["file_path"].endswith(
        "terraform.tfvars"
    )
    target = sn.repository_target(context)
    assert target["clone_url"] == "https://dev.azure.com/contoso/Platform/_git/infra-terraform"
    assert target["branch"] == "feature-branch"
    assert sn.finding_kind({"fields": fields, "context": context}) == "secrets"
    # Without readable labels, column names still resolve.
    assert sn.avit_context(fields)["repository"] == "infra-terraform"


def test_finding_source_only_selects_the_semgrep_product():
    kind = lambda source: sn.finding_kind({"fields": {}, "context": {"finding_source": source}})
    assert (kind("SAST"), kind("SCA"), kind("Secrets"), kind("Secret"), kind("")) == (
        "sast",
        "sca",
        "secrets",
        "secrets",
        "sast",
    )
    assert (
        sn.in_code_security_view(
            {"in_view": False, "context": {"scm_tool": "ADO", "repository": "r"}}
        )
        is False
    )
    assert (
        sn.in_code_security_view(
            {"in_view": None, "context": {"scm_tool": "ADO", "repository": "r"}}
        )
        is True
    )


def test_unsafe_repository_values_are_refused():
    base = {"scm_tool": "ADO", "organization": "contoso", "project": "EIP", "repository": "repo"}
    for change in (
        {"branch": "-c core.sshCommand=x"},
        {"branch": "a..b"},
        {"organization": "evil.com/x"},
        {"scm_tool": "Mercurial"},
        {"scm_tool": "Bitbucket", "organization": "evil.com/x"},
        {"scm_tool": "Bitbucket", "repository": "../escape"},
        {"scm_tool": "GitLab.com", "repository": "../escape"},
        {"scm_tool": "GitLab.com", "organization": "http://gitlab.evil.example"},
        {"scm_tool": "GitLab.com", "organization": "https://gitlab.evil.example"},
        {"scm_tool": "GitLab.com", "repository": "a b"},
        {"scm_tool": "GitLab.com", "organization": "https://user:pw@gitlab.com"},
    ):
        with pytest.raises(sn.ServiceNowError):
            sn.repository_target({**base, **change})
    assert (
        sn.repository_target({"scm_tool": "GitHub", "organization": "acme", "repository": "web"})[
            "clone_url"
        ]
        == "https://github.com/acme/web.git"
    )
    assert (
        sn.repository_target(
            {"scm_tool": "GitLab.com", "organization": "acme/platform", "repository": "web"}
        )["clone_url"]
        == "https://gitlab.com/acme/platform/web.git"
    )


def test_checkout_clones_only_the_avit_branch_with_credentials_out_of_argv(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setenv("THREATLINT_ADO_PAT", "pat-value")
    monkeypatch.setattr(sn.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        sn.subprocess,
        "run",
        lambda command, **kw: seen.update(command=command, env=kw["env"])
        or types.SimpleNamespace(returncode=0, stderr=""),
    )
    target = sn.repository_target(
        {
            "scm_tool": "ADO",
            "organization": "contoso",
            "project": "Platform",
            "repository": "r",
            "branch": "feature-branch",
        }
    )
    sn.checkout_repository(target, str(tmp_path / "co"))
    assert seen["command"][0] == "/usr/bin/git" and seen["command"][-2:] == [
        target["clone_url"],
        str(tmp_path / "co"),
    ]
    assert ["--branch", "feature-branch"] == seen["command"][
        seen["command"].index("--branch") : seen["command"].index("--branch") + 2
    ]
    assert "pat-value" not in " ".join(seen["command"])
    assert seen["env"]["GIT_CONFIG_KEY_0"] == "http.https://dev.azure.com/.extraHeader"


def test_gitlab_checkout_scopes_the_token_to_its_instance(monkeypatch, tmp_path):
    import base64
    from threatlint import gitlab_login

    monkeypatch.setattr(gitlab_login, "store_path", lambda: tmp_path / "gitlab.json")
    monkeypatch.setenv("THREATLINT_NO_KEYRING", "1")
    monkeypatch.setenv(gitlab_login.ENV_TOKEN, "gltest-env-token-12")
    monkeypatch.setenv(gitlab_login.ENV_URL, "https://gitlab.corp.example/gitlab")
    seen = {}
    monkeypatch.setattr(sn.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        sn.subprocess,
        "run",
        lambda command, **kw: seen.update(command=command, env=kw["env"])
        or types.SimpleNamespace(returncode=0, stderr=""),
    )
    target = sn.repository_target(
        {
            "scm_tool": "GitLab",
            "organization": "pay/team",
            "project": "",
            "repository": "billing",
            "branch": "feature-branch",
        }
    )
    assert target["clone_url"] == "https://gitlab.corp.example/gitlab/pay/team/billing.git"
    sn.checkout_repository(target, str(tmp_path / "co"))
    assert seen["command"][-2:] == [
        target["clone_url"],
        str(tmp_path / "co"),
    ] and "gltest-env-token-12" not in " ".join(seen["command"])
    assert seen["env"]["GIT_CONFIG_KEY_0"] == "http.https://gitlab.corp.example/gitlab/.extraHeader"
    assert (
        seen["env"]["GIT_CONFIG_VALUE_0"]
        == "Authorization: Basic " + base64.b64encode(b"oauth2:gltest-env-token-12").decode()
    )
    # The environment token belongs to one instance; a GitLab.com repository gets no header from it.
    seen.clear()
    sn.checkout_repository(
        sn.repository_target(
            {"scm_tool": "GitLab.com", "organization": "acme", "repository": "web"}
        ),
        str(tmp_path / "co2"),
    )
    assert "GIT_CONFIG_KEY_0" not in seen["env"]
    from threatlint.servicenow_checkout import checkout_failure

    assert "threatlint gitlab status" in checkout_failure(
        "fatal: Authentication failed for the repository", target
    )


def test_verdict_is_read_from_the_original_finding_line():
    assert ar.verdict_for(REPORT, AVIT)["disposition"] == "FALSE POSITIVE"
    with pytest.raises(ar.ResolveError, match="no finding"):
        ar.verdict_for(REPORT, "AVIT000000000000001")


class FakeServiceNow:
    def __init__(self):
        self.calls = []
        self.attachments = []

    def __call__(self, url, *, data=None, headers, method=None):
        self.calls.append(
            (method or ("POST" if data is not None else "GET"), url.split("?")[0], data)
        )
        if url.endswith("/oauth_token.do"):
            return {"access_token": "t"}
        if "/sys_documentation" in url:
            return {"result": LABELS}
        if "/sysrule_view" in url:
            return {"result": [{"condition": "u_scm_toolISNOTEMPTY"}]}
        if "u_scm_toolISNOTEMPTY" in url:
            return {"result": [{"number": AVIT}]}
        if "/sys_choice" in url:
            return {
                "result": [
                    {"name": sn.AVIT_TABLE, "element": "state", "value": "3", "label": "Closed"},
                    {
                        "name": sn.AVIT_TABLE,
                        "element": "substate",
                        "value": "6",
                        "label": "False Positive",
                    },
                ]
            }
        if url.split("?")[0].endswith("/api/now/attachment"):
            return {"result": self.attachments}
        if method == "DELETE":
            attachment_id = url.rsplit("/", 1)[1]
            self.attachments = [
                row for row in self.attachments if row.get("sys_id") != attachment_id
            ]
            return {}
        if "/attachment/file" in url:
            fields = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            result = {key: values[0] for key, values in fields.items()}
            result["sys_id"] = "b" * 32
            self.attachments.append(result)
            return {"result": result}
        if method == "PATCH":
            body = json.loads(data)
            return {
                "result": {"state": body.get("state", "1"), "substate": body.get("substate", "")}
            }
        return {"result": [ROW]}


def _args(tmp_path, report, **extra):
    path, docx = tmp_path / "report.md", tmp_path / "report.docx"
    path.write_text(report, encoding="utf-8")
    docx.write_bytes(b"PK-docx")
    return types.SimpleNamespace(
        number=AVIT,
        report=str(path),
        document=str(docx),
        snow_instance=INSTANCE,
        aws_profile=None,
        semgrep_deployment=None,
        semgrep_rule_hash_id="synthetic-hash",
        skip_semgrep=False,
        skip_rule_tuning=True,
        checkout=None,
        yes=True,
        **extra,
    )


@pytest.mark.parametrize("command", ["resolve", "semgrep"])
@pytest.mark.parametrize(
    ("scm_context", "canonical"),
    [
        (
            {"scm_tool": "GitHub", "organization": "synthetic-owner", "repository": "repo"},
            "synthetic-owner/repo",
        ),
        (
            {
                "scm_tool": "ADO",
                "organization": "synthetic-org",
                "project": "Project Name",
                "repository": "repo",
            },
            "synthetic-org/Project Name/repo",
        ),
    ],
)
@pytest.mark.parametrize("matched", [False, True])
def test_tuning_commands_pass_the_exact_project_name(
    monkeypatch, tmp_path, command, scm_context, canonical, matched
):
    from threatlint import semgrep_platform as sp

    context = {
        **scm_context,
        "file_path": "file.py",
        "line": "12",
        "rule": "synthetic.rule",
        "finding_source": "SAST",
    }
    closed = {"state": "Closed", "work_notes": ar.CLOSING_COMMENT}
    record = {
        "sys_id": "a" * 32,
        # `avit semgrep` acts on an AVIT Threatlint closed; `avit resolve` skips one already closed.
        "fields": closed if command == "semgrep" else {"state": "Open"},
        "context": context,
        "in_view": True,
    }
    matches = (
        [
            {
                "id": 1,
                "rule": "synthetic.rule",
                "path": "file.py",
                "line": 12,
                "ref": "feature",
                "project": canonical,
                "product": "sast",
            }
        ]
        if matched
        else []
    )
    monkeypatch.setattr(ar, "_session", lambda args: (INSTANCE, "synthetic"))
    monkeypatch.setattr(ar, "_record", lambda *args: record)
    monkeypatch.setattr(ar, "_report_files", lambda *args: {})
    monkeypatch.setattr(ar, "attach", lambda *args: None)
    monkeypatch.setattr(ar, "update", lambda *args: {"state": "3", "substate": "3"})
    monkeypatch.setattr(ar, "semgrep_token", lambda *args: "synthetic")
    monkeypatch.setattr(
        ar, "semgrep_matches", lambda *args: ({"id": 7, "slug": "synthetic"}, matches)
    )
    monkeypatch.setattr(ar, "semgrep_ignore", lambda *args, **kwargs: len(matches))
    calls = []
    monkeypatch.setattr(sp, "tune_rule", lambda *args, **kwargs: calls.append(kwargs) or [])
    (tmp_path / "file.py").write_text("synthetic = True\n", encoding="utf-8")
    args = _args(tmp_path, _with_tuning(REPORT, context["rule"]))
    args.checkout, args.skip_rule_tuning, args.line = str(tmp_path), False, None
    assert (ar.cmd_resolve(args) if command == "resolve" else ar.cmd_semgrep(args)) == 0
    assert calls == [{"project": canonical, "verified_finding": False}]


@pytest.mark.parametrize("command", ["resolve", "semgrep"])
@pytest.mark.parametrize("finding_source", ["SAST", "Secrets"])
@pytest.mark.parametrize("live", ["absent", "still-matches", "covers-line"])
def test_incomplete_proposal_can_close_an_avit_but_cannot_publish_a_rule(
    monkeypatch,
    tmp_path,
    capsys,
    command,
    finding_source,
    live,
):
    from threatlint import semgrep_platform as sp

    rule = "synthetic.rule"
    context = {
        "scm_tool": "GitHub",
        "organization": "fixture",
        "repository": "repo",
        "branch": "main",
        "file_path": "file.py",
        "line": "2",
        "rule": rule,
        "finding_source": finding_source,
    }
    closed = {"state": "Closed", "work_notes": ar.CLOSING_COMMENT}
    record = {
        "sys_id": "a" * 32,
        # `avit semgrep` acts on an AVIT Threatlint closed; `avit resolve` skips one already closed.
        "fields": closed if command == "semgrep" else {"state": "Open"},
        "context": context,
        "in_view": True,
    }
    flagged = tmp_path / "file.py"
    flagged.write_text("first()\nsecond()\n", encoding="utf-8")
    steps = []
    kind = finding_source.lower()
    matches = [
        {
            "id": 1,
            "rule": rule,
            "path": "file.py",
            "line": 2,
            "ref": "main",
            "project": "fixture/repo",
            "product": kind,
        }
    ]
    active = [{"policy": "fixture", "tuned": f"fixture.{rule}.tuned", "mode": "MODE_MONITOR"}]
    monkeypatch.setattr(ar, "_session", lambda *_args: (INSTANCE, "synthetic"))
    monkeypatch.setattr(ar, "_record", lambda *_args: record)
    monkeypatch.setattr(ar, "_replace_report", lambda *_args, **_kw: steps.append("attach"))
    monkeypatch.setattr(
        ar, "update", lambda *_args: steps.append("close") or {"state": "3", "substate": "3"}
    )
    monkeypatch.setattr(ar, "semgrep_token", lambda *_args: "synthetic")
    monkeypatch.setattr(
        ar, "semgrep_matches", lambda *_args: ({"id": 7, "slug": "fixture"}, matches)
    )
    monkeypatch.setattr(ar, "ignore_matches", lambda *_args: steps.append("triage") or 1)
    monkeypatch.setattr(
        sp, "existing_tuning", lambda *_args, **_kwargs: [] if live == "absent" else active
    )
    monkeypatch.setattr(sp, "policy_reads", lambda *_args: [])
    monkeypatch.setattr(
        sp, "original_rule_yaml", lambda *_args: f"rules:\n- id: fixture.{rule}.tuned\n"
    )
    monkeypatch.setattr(
        sp, "disable_originals", lambda *_args, **_kwargs: steps.append("policy check") or []
    )
    monkeypatch.setattr(
        sp,
        "validate_tuned_rule",
        lambda *_args: pytest.fail("An incomplete proposal cannot be validated"),
    )
    monkeypatch.setattr(
        sp, "publish", lambda *_args: pytest.fail("An incomplete proposal cannot be published")
    )

    def scan(_config, target, line, *, exact):
        steps.append("live scan")
        assert (Path(target), line, exact) == (flagged, 2, True)
        return [2] if live == "still-matches" else []

    monkeypatch.setattr(sp, "_matches", scan)
    args = _args(tmp_path, _with_tuning(REPORT, rule, fixtures=False))
    args.checkout, args.skip_rule_tuning, args.line = str(tmp_path), False, None
    result = ar.run(ar.cmd_resolve if command == "resolve" else ar.cmd_semgrep, args)
    initial = ["attach", "close", "triage"] if command == "resolve" else []
    if live == "covers-line":
        assert result == 0
        standalone_triage = ["triage"] if command == "semgrep" else []
        assert steps == [*initial, "live scan", *standalone_triage, "live scan", "policy check"]
    else:
        assert result == (4 if command == "resolve" else 1)
        assert steps == initial + (["live scan"] if live == "still-matches" else [])
        assert "fixtures" in capsys.readouterr().out


def test_rule_tuning_fetches_the_exact_avit_branch_when_checkout_is_missing(monkeypatch):
    from pathlib import Path
    from threatlint import semgrep_platform as sp

    target = {"organization": "synthetic-org", "project": "P", "name": "repo", "branch": "develop"}
    context = {"rule": "synthetic.rule", "file_path": "src/flagged.py", "line": "2"}
    checked_out = []
    tuned = []

    def checkout(requested, directory, path):
        checked_out.append((requested.copy(), path))
        flagged = Path(directory) / path
        flagged.parent.mkdir(parents=True)
        flagged.write_text("first\nflagged()\n", encoding="utf-8")

    monkeypatch.setattr(sn, "checkout_repository", checkout)
    monkeypatch.setattr(
        sp,
        "tune_rule",
        lambda _report, _kind, _rule, file, line, *_rest, **_kw: tuned.append(
            (file, line, Path(file).read_text(encoding="utf-8"))
        ),
    )
    ar._tune_verified_rule(
        types.SimpleNamespace(checkout=None),
        REPORT,
        AVIT,
        "sast",
        context,
        "synthetic-token",
        {"id": 7, "slug": "synthetic"},
        target,
        [{"project": "synthetic-org/P/repo"}],
    )
    assert checked_out == [(target, "src/flagged.py")]
    assert tuned[0][1:] == (2, "first\nflagged()\n")
    assert not Path(tuned[0][0]).exists(), "temporary repository must be removed"


def test_matching_and_tuning_use_the_same_punctuated_report_line_when_avit_line_is_missing(
    monkeypatch, tmp_path
):
    from threatlint import semgrep_platform as sp

    target = {"organization": "synthetic-org", "project": "P", "name": "repo", "branch": "develop"}
    context = {"avit": AVIT, "rule": "synthetic.rule", "file_path": "app/utils/auth.py", "line": ""}
    markdown = (
        f"**Original finding**: {AVIT}; synthetic.rule; Semgrep Code; app/utils/auth.py:97.  \n"
    )
    monkeypatch.setattr(sp, "deployment", lambda *_args: {"id": 7, "slug": "synthetic"})

    def query(path, token, **kwargs):
        page = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["page"][0]
        return {
            "findings": [
                {
                    "id": 1,
                    "rule_name": "synthetic.rule",
                    "repository": {"name": "synthetic-org/P/repo"},
                    "ref": "develop",
                    "status": "open",
                    "location": {"file_path": "app/utils/auth.py", "line": 97},
                }
            ]
            if page == "0"
            else []
        }

    monkeypatch.setattr(ar, "_semgrep", query)
    dep, matches = ar.semgrep_matches(
        "synthetic-token", "sast", target, context, report_text=markdown
    )
    assert [match["line"] for match in matches] == [97]
    flagged = tmp_path / "app/utils/auth.py"
    flagged.parent.mkdir(parents=True)
    flagged.write_text("# synthetic fixture\n" * 97, encoding="utf-8")
    monkeypatch.setattr(
        sn,
        "checkout_repository",
        lambda *_args: pytest.fail("the supplied checkout must be reused"),
    )
    tuned = []
    monkeypatch.setattr(sp, "tune_rule", lambda *args, **kwargs: tuned.append((args, kwargs)))
    ar._tune_verified_rule(
        types.SimpleNamespace(checkout=str(tmp_path)),
        markdown,
        AVIT,
        "sast",
        context,
        "synthetic-token",
        dep,
        target,
        matches,
    )
    assert len(tuned) == 1
    args, kwargs = tuned[0]
    assert args[:5] == (markdown, "sast", "synthetic.rule", str(flagged), 97)
    assert kwargs == {"project": "synthetic-org/P/repo", "verified_finding": True}


def test_rule_tuning_rejects_flagged_path_escape_before_checkout(monkeypatch):
    monkeypatch.setattr(
        sn, "checkout_repository", lambda *_args: pytest.fail("unsafe path must not be checked out")
    )
    with pytest.raises(ar.ResolveError, match="escapes"):
        ar._tune_verified_rule(
            types.SimpleNamespace(checkout=None),
            REPORT,
            AVIT,
            "sast",
            {"rule": "synthetic.rule", "file_path": "../outside.py", "line": "2"},
            "synthetic-token",
            {"id": 7, "slug": "synthetic"},
            {"branch": "develop"},
            [],
        )


def test_ruleset_tuning_requires_an_exact_open_semgrep_finding():
    target = {"organization": "synthetic-org", "project": "P", "name": "repo", "branch": "develop"}
    context = {"rule": "synthetic.rule", "file_path": "src/flagged.py"}
    found = {
        "status": "open",
        "product": "sast",
        "project": "synthetic-org/P/repo",
        "ref": "develop",
        "rule": "synthetic.rule",
        "path": "src/flagged.py",
        "line": 2,
    }
    assert ar._verified_tuning_match(target, context, "sast", 2, [found])
    for change in (
        {"ref": "main"},
        {"line": 3},
        {"path": "src/other.py"},
        {"status": "ignored"},
        {"project": "another/P/repo"},
        {"rule": "other.rule"},
    ):
        assert not ar._verified_tuning_match(target, context, "sast", 2, [{**found, **change}])


def test_false_positive_attaches_then_closes_with_the_threatlint_comment_and_ignores_semgrep(
    monkeypatch, tmp_path
):
    fake, semgrep_calls = FakeServiceNow(), []
    ignored = set()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(ar, "semgrep_token", lambda _p: "sg")

    def semgrep(path, token, *, body=None):
        semgrep_calls.append((path, body))
        if path == "/deployments":
            return {"deployments": [{"id": 12345, "slug": "example_org"}]}
        if "/projects" in path:
            return {"projects": []}
        if "/findings?" in path:
            return {"findings": []}
        if "/secrets" in path:
            assert (
                path.startswith("/deployments/12345/secrets")
                and "repo=contoso%2FPlatform%2Finfra-terraform" in path
            )
            common = {
                "type": "AWS",
                "ruleHashId": "synthetic-hash",
                "repository": {"name": "contoso/Platform/infra-terraform"},
                "ref": "feature-branch",
            }
            return {
                "findings": [
                    {
                        "id": str(identifier),
                        **common,
                        "findingPath": path,
                        "status": "FINDING_STATUS_IGNORED"
                        if identifier in ignored
                        else "FINDING_STATUS_OPEN",
                    }
                    for identifier, path in [
                        (
                            55,
                            "src/aisp/nonprod/resources/ap-south-1/s3/kubecost-aps1-metricsbucket/terraform.tfvars:12",
                        ),
                        (56, "src/other.tfvars:12"),
                    ]
                ]
            }
        ignored.update(body["issue_ids"])
        return {"num_triaged": len(body["issue_ids"]), "triaged_issues": body["issue_ids"]}

    monkeypatch.setattr(ar, "_semgrep", semgrep)
    monkeypatch.setattr(
        "threatlint.semgrep_platform.deployment",
        lambda token, wanted="": {"id": 12345, "slug": "example_org"},
    )
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    assert ar.cmd_resolve(_args(tmp_path, REPORT)) == 0
    methods = [(m, u.rsplit("/api/now/", 1)[-1]) for m, u, _d in fake.calls if "/api/now/" in u]
    attach = methods.index(("POST", "attachment/file"))
    patch = next(i for i, (m, _u) in enumerate(methods) if m == "PATCH")
    assert attach < patch, "the report is attached before the AVIT is closed"
    body = json.loads(next(d for m, _u, d in fake.calls if m == "PATCH"))
    assert (body["state"], body["substate"]) == ("3", "3")
    assert body["work_notes"] == "Closed by Threatlint as a false positive, see attached report."
    uploads = [u for m, u, _d in fake.calls if u.endswith("/attachment/file")]
    assert len(uploads) == 2, "the Word report and its one-page summary are attached"
    names = [row["file_name"] for row in fake.attachments]
    assert names == [
        f"{AVIT}-threatlint-fp-review.docx",
        f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review.pdf",
    ]
    pdf = [d for m, u, d in fake.calls if u.endswith("/attachment/file")][1]
    assert pdf.startswith(b"%PDF-") and pdf.count(b"/Type /Page ") == 1
    triage = next(body for _path, body in semgrep_calls if body is not None)
    assert (
        triage["issue_type"] == "secrets"
        and triage["issue_ids"] == [55]
        and triage["new_triage_reason"] == "false_positive"
    )
    assert "Closed as false positive" in out.getvalue()


@pytest.mark.parametrize("failure", ["scope", "write", "scope-and-tuning", "uncertain-rule-write"])
def test_scope_block_allows_proven_tuning_only_after_a_verified_no_write(
    monkeypatch, tmp_path, capsys, failure
):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(ar, "semgrep_token", lambda _p: "sg")
    match = {"id": 7, "path": "file.py", "line": 2, "ref": "main", "rule": "fixture"}
    monkeypatch.setattr(ar, "semgrep_matches", lambda *_a: ({"id": 1, "slug": "fixture"}, [match]))

    def ignore(*_args):
        if failure == "write":
            raise ar.ResolveError("Unverified Semgrep write")
        raise ar.avit_semgrep_triage.TriageScopeBlocked(
            "Semgrep triage blocked: shared fingerprint"
        )

    tuned = []

    def tune(*_args):
        tuned.append(True)
        if failure == "scope-and-tuning":
            raise ar.ResolveError("fixture check failed")
        if failure == "uncertain-rule-write":
            from threatlint.semgrep_platform import SemgrepError

            error = SemgrepError("Policy readback failed after submission")
            error.tuning_write_uncertain = True
            raise error

    monkeypatch.setattr(ar, "ignore_matches", ignore)
    monkeypatch.setattr(ar, "_tune_verified_rule", tune)
    args = _args(tmp_path, _with_tuning(REPORT, "generic.secrets.aws-access-key"))
    args.skip_rule_tuning = False
    code = ar.run(ar.cmd_resolve, args)
    # An uncertain Semgrep step after closure is logged for repair later (exit 5), not a failed resolve.
    assert (
        code == {"scope": 3, "write": 5, "scope-and-tuning": 4, "uncertain-rule-write": 5}[failure]
    )
    from threatlint import tuning_backlog

    assert [item["stage"] for item in tuning_backlog.entries()] == [
        {
            "scope": "triage",
            "write": "semgrep",
            "scope-and-tuning": "tuning",
            "uncertain-rule-write": "semgrep",
        }[failure]
    ]
    assert len(tuned) == int(failure != "write")
    output = capsys.readouterr()
    assert "✓ Closed as false positive" in output.out
    assert "✓ Semgrep ignored" not in output.out
    if failure == "scope-and-tuning":
        assert "shared fingerprint" in output.out and "fixture check failed" in output.out
    elif failure == "scope":
        assert "BLOCKED: Semgrep triage blocked:" in output.err
    elif failure == "uncertain-rule-write":
        assert "could not verify the rule update" in output.out
        assert "Rule not tuned:" not in output.out


@pytest.mark.parametrize("tuning", ["verified", "failed"])
def test_peer_fingerprint_block_needs_no_triage_once_tuning_is_verified(
    monkeypatch, tmp_path, capsys, tuning
):
    """A fingerprint shared with other branches blocks triage. A verified tuned rule makes that write unnecessary."""
    from threatlint import tuning_backlog

    monkeypatch.setattr(sn, "_request_json", FakeServiceNow())
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(ar, "semgrep_token", lambda _p: "sg")
    match = {"id": 7, "path": "file.py", "line": 2, "ref": "test/feature", "rule": "fixture"}
    monkeypatch.setattr(ar, "semgrep_matches", lambda *_a: ({"id": 1, "slug": "fixture"}, [match]))
    peers = [
        {"id": 8, "ref": "release", "status": "open"},
        {"id": 9, "ref": "prod", "status": "open"},
    ]

    def ignore(*_args):
        raise ar.avit_semgrep_triage.TriageScopeBlocked(
            "Semgrep triage blocked: shared fingerprint (2 outside)", peers=peers
        )

    def tune(*_args):
        if tuning == "failed":
            raise ar.ResolveError("fixture check failed")
        print("  ✓ Rule tuning verified: fixture.tuned selected in the detection policy")

    monkeypatch.setattr(ar, "ignore_matches", ignore)
    monkeypatch.setattr(ar, "_tune_verified_rule", tune)
    args = _args(tmp_path, _with_tuning(REPORT, "generic.secrets.aws-access-key"))
    args.skip_rule_tuning = False
    code = ar.run(ar.cmd_resolve, args)
    output = capsys.readouterr()
    if tuning == "verified":
        assert code == 0
        assert (
            "✓ Semgrep triage not needed: the verified tuned rule no longer reports this code"
            in output.out
        )
        assert "2 finding(s) on other branches (prod, release)" in output.out
        assert "BLOCKED" not in output.err and tuning_backlog.entries() == [], (
            "nothing to repair later"
        )
    else:
        assert code == 4
        assert [item["stage"] for item in tuning_backlog.entries()] == ["tuning"]
        assert "Semgrep triage not needed" not in output.out


@pytest.mark.parametrize(
    "phase,expected",
    [
        ("attachment", ["attach"]),
        ("closure", ["attach", "close"]),
        ("ambiguous-location", ["attach", "close", "locate"]),
    ],
)
def test_semgrep_location_work_requires_acknowledged_fp_attachment_and_closure(
    monkeypatch, tmp_path, phase, expected
):
    steps = []

    def attach(*_args, **_kwargs):
        steps.append("attach")
        if phase == "attachment":
            raise ar.ResolveError("ServiceNow did not confirm the attachment")

    def close(*_args):
        steps.append("close")
        return {"state": "1" if phase == "closure" else "3", "substate": "3"}

    def locate(*_args):
        steps.append("locate")
        raise ar.avit_semgrep.TriageScopeBlocked(
            "Semgrep triage blocked: Multiple snippet locations"
        )

    monkeypatch.setattr(ar, "_session", lambda *_: (INSTANCE, "test"))
    monkeypatch.setattr(
        ar,
        "_record",
        lambda *_: {
            "sys_id": SYS_ID,
            "in_view": True,
            "fields": {},
            "context": {"finding_source": "SAST"},
        },
    )
    monkeypatch.setattr(ar, "_replace_report", attach)
    monkeypatch.setattr(ar, "update", close)
    monkeypatch.setattr(ar, "_locate_scanner_snippet", locate)
    monkeypatch.setattr(
        ar, "_semgrep_resolution", lambda *_: pytest.fail("Ambiguous finding must remain untouched")
    )
    args = _args(tmp_path, REPORT)
    args.skip_rule_tuning = False
    assert ar.run(ar.cmd_resolve, args) == (4 if phase == "ambiguous-location" else 1)
    assert steps == expected


def test_headless_false_positive_still_tunes_rule_without_semgrep_match_and_reports_partial_completion(
    monkeypatch, tmp_path
):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(ar, "semgrep_token", lambda _p: "sg")
    monkeypatch.setattr(ar, "semgrep_matches", lambda *_args: ({"id": 7, "slug": "synthetic"}, []))
    tuned = []
    monkeypatch.setattr(
        "threatlint.semgrep_platform.tune_rule", lambda *_args, **_kwargs: tuned.append(True)
    )
    args = _args(tmp_path, _with_tuning(REPORT, "generic.secrets.aws-access-key"))
    args.require_complete_semgrep = True
    args.skip_rule_tuning = False
    path = sn._flatten(ROW)["u_file_path"]
    flagged = tmp_path / path
    flagged.parent.mkdir(parents=True)
    flagged.write_text("flagged\n", encoding="utf-8")
    args.checkout = str(tmp_path)
    assert ar.run(ar.cmd_resolve, args) == 3
    assert tuned == [True], "missing triage match must not suppress a proven rule update"
    assert any(method == "PATCH" for method, _url, _data in fake.calls)
    assert any("/attachment/file" in url for _method, url, _data in fake.calls)


def test_true_positive_attaches_the_report_and_leaves_the_avit_open(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(
        ar, "_semgrep", lambda *a, **k: pytest.fail("Semgrep must not change for a true positive")
    )
    monkeypatch.setattr("sys.stdout", io.StringIO())
    assert ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))) == 0
    body = json.loads(next(d for m, _u, d in fake.calls if m == "PATCH"))
    assert "state" not in body and body["work_notes"] == "True positive, see attached report."
    assert any("attachment/file" in u for _m, u, _d in fake.calls)


def test_ambiguous_attaches_the_report_with_a_note_and_leaves_the_avit_open(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(
        ar,
        "_semgrep",
        lambda *a, **k: pytest.fail("Semgrep must not change for an ambiguous finding"),
    )
    monkeypatch.setattr("sys.stdout", io.StringIO())
    assert ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "AMBIGUOUS"))) == 0
    body = json.loads(next(d for m, _u, d in fake.calls if m == "PATCH"))
    assert "state" not in body and body["work_notes"].startswith(ar.TRUE_POSITIVE_COMMENT)
    assert "not proven beyond reasonable doubt" in body["work_notes"]
    assert any("attachment/file" in u for _m, u, _d in fake.calls)


def test_note_adds_a_work_note_without_changing_state(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr("sys.stdout", io.StringIO())
    args = types.SimpleNamespace(
        number=AVIT,
        message="Not reviewed: repository not found.",
        snow_instance=INSTANCE,
        aws_profile=None,
        yes=True,
    )
    assert ar.cmd_note(args) == 0
    patches = [json.loads(d) for m, _u, d in fake.calls if m == "PATCH"]
    assert patches == [{"work_notes": "Not reviewed: repository not found."}]
    assert not any("attachment" in u for _m, u, _d in fake.calls)


def test_a_clone_that_times_out_retries_as_a_sparse_checkout(monkeypatch, tmp_path):
    import subprocess

    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if "--depth" in command and "50" in command:
            raise subprocess.TimeoutExpired(command, 600)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(sn.subprocess, "run", run)
    monkeypatch.setattr(sn.shutil, "which", lambda name: "/usr/bin/git")
    monkeypatch.setattr(sn, "_git_auth_env", lambda *a: {})
    monkeypatch.setattr("sys.stdout", io.StringIO())
    target = {
        "scm": "github",
        "clone_url": "https://github.com/o/r.git",
        "web_url": "u",
        "branch": "b",
        "organization": "o",
    }
    sn.checkout_repository(target, str(tmp_path / "co"), "force-app/classes/A.cls")
    assert "--filter=blob:none" in calls[1] and calls[2][-2:] == [
        "--no-cone",
        "/force-app/classes/",
    ]
    assert calls[3][-3:] == ["read-tree", "-mu", "HEAD"], (
        "a --no-checkout clone needs read-tree to populate the sparse tree"
    )


def test_sca_false_positive_ignores_the_supply_chain_finding(monkeypatch, tmp_path):
    row = {key: value for key, value in ROW.items() if key != "u_line_number"}
    row.update(
        {
            "u_security_finding_source": {"display_value": "SCA"},
            "u_file_path": {"display_value": "package-lock.json"},
            "vulnerability": {"display_value": "ssc-dc3aa06a"},
        }
    )
    fake = FakeServiceNow()
    original = fake.__call__
    monkeypatch.setattr(
        sn,
        "_request_json",
        lambda url, **kw: {"result": [row]}
        if "sysparm_query=number%3D" in url
        else original(url, **kw),
    )
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(ar, "semgrep_token", lambda _p: "sg")
    calls, ignored = [], set()

    def semgrep(path, token, *, body=None):
        calls.append((path, body))
        if path == "/deployments":
            return {"deployments": [{"id": 12345, "slug": "example_org"}]}
        if "/projects" in path:
            return {"projects": []}
        if "/findings?" in path:
            assert (
                "issue_type=sca" in path
                and path.startswith("/deployments/example_org/findings")
                and "Platform%2Finfra-terraform" in path
            )
            page = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["page"][0]
            return {
                "findings": [
                    {
                        "id": 91,
                        "rule": {"name": "ssc-dc3aa06a"},
                        "repository": {"name": "contoso/Platform/infra-terraform"},
                        "ref": "feature-branch",
                        "status": "ignored" if 91 in ignored else "open",
                        "match_based_id": "synthetic-fingerprint",
                        "location": {"file_path": "package-lock.json", "line": 40},
                    }
                ]
                if page == "0"
                else []
            }
        ignored.update(body["issue_ids"])
        return {"num_triaged": len(body["issue_ids"]), "triaged_issues": body["issue_ids"]}

    monkeypatch.setattr(ar, "_semgrep", semgrep)
    monkeypatch.setattr(
        "threatlint.semgrep_platform.deployment",
        lambda token, wanted="": {"id": 12345, "slug": "example_org"},
    )
    monkeypatch.setattr("sys.stdout", io.StringIO())
    report = REPORT.replace(
        "src/aisp/nonprod/resources/ap-south-1/s3/kubecost-aps1-metricsbucket/terraform.tfvars:12",
        "package-lock.json:40",
    )
    assert ar.cmd_resolve(_args(tmp_path, report)) == 0
    triage = next(body for _path, body in calls if body is not None)
    assert triage["issue_type"] == "sca" and triage["issue_ids"] == [91]


def _old_report(name, attachment_id, record_id=SYS_ID):
    return {
        "file_name": name,
        "sys_id": attachment_id,
        "table_name": sn.AVIT_TABLE,
        "table_sys_id": record_id,
    }


@pytest.mark.parametrize("suffix", [".docx", "-20261104T180000123456Z.docx"])
def test_replaces_previous_reports_before_attaching_a_new_review(monkeypatch, tmp_path, suffix):
    fake = FakeServiceNow()
    unrelated = _old_report(f"{AVIT}-supporting-evidence.docx", "c" * 32)
    fake.attachments = [
        _old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32),
        _old_report(f"{AVIT}-threatlint-fp-review-20261103T180000123456Z.docx", "e" * 32),
        _old_report(
            f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review-20261103T180000123456Z.pdf", "f" * 32
        ),
        unrelated,
    ]
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    args.attachment_name = f"{AVIT}-threatlint-fp-review{suffix}"
    assert ar.cmd_resolve(args) == 0
    writes = [
        (method, url.split("/api/now/")[-1])
        for method, url, _data in fake.calls
        if "/api/now/" in url and method in ("POST", "DELETE", "PATCH")
    ]
    assert writes == [
        ("DELETE", f"attachment/{'d' * 32}"),
        ("DELETE", f"attachment/{'e' * 32}"),
        ("DELETE", f"attachment/{'f' * 32}"),
        ("POST", "attachment/file"),
        ("POST", "attachment/file"),
        ("PATCH", f"table/{sn.AVIT_TABLE}/{SYS_ID}"),
    ]
    summary = f"[ONE PAGER SUMMARY] {args.attachment_name[:-5]}.pdf"
    assert fake.attachments == [
        unrelated,
        _old_report(args.attachment_name, "b" * 32),
        _old_report(summary, "b" * 32),
    ]


def test_replacement_covers_every_threatlint_report_name_for_the_avit_only(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    kept = [
        _old_report(f"{AVIT}-threatlint-fp-review-unsafe.docx", "1" * 32),
        _old_report(f"AVIT000000000000999-threatlint-fp-review.docx", "2" * 32),
        _old_report(f"[ONE PAGER SUMMARY] AVIT000000000000999-threatlint-fp-review.pdf", "3" * 32),
        _old_report(f"{AVIT}-threatlint-review-{'a' * 20}.exe", "4" * 32),
    ]
    fake.attachments = [
        _old_report(f"{AVIT}-threatlint-review-{'0123456789abcdef0123'}.docx", "d" * 32),
        _old_report(f"{AVIT}-threatlint-review-{'fedcba9876543210fedc'}.md", "e" * 32),
        _old_report(
            f"[ONE PAGER SUMMARY] {AVIT}-threatlint-review-{'0123456789abcdef0123'}.pdf", "f" * 32
        ),
        *kept,
    ]
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    assert ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))) == 0
    deleted = [url.rsplit("/", 1)[1] for method, url, _data in fake.calls if method == "DELETE"]
    assert deleted == ["d" * 32, "e" * 32, "f" * 32]
    assert fake.attachments[: len(kept)] == kept and len(fake.attachments) == len(kept) + 2


def test_one_pager_failure_leaves_the_avit_unchanged(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(
        ar.one_pager, "build", lambda *_a, **_k: (_ for _ in ()).throw(ValueError("no finding"))
    )
    with pytest.raises(
        ar.ResolveError, match="one-page summary could not be generated; the AVIT was not changed"
    ):
        ar.cmd_resolve(_args(tmp_path, REPORT))
    assert not any(
        method in ("POST", "PATCH", "DELETE") and "/oauth_token.do" not in url
        for method, url, _data in fake.calls
    )


def test_unconfirmed_summary_attachment_stops_before_the_state_change(monkeypatch, tmp_path):
    fake = FakeServiceNow()

    def request(url, **kwargs):
        if "/attachment/file" in url and "ONE+PAGER+SUMMARY" in url:
            return {"result": {}}
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    with pytest.raises(
        ar.ResolveError,
        match="one-page summary could not be confirmed; the AVIT state was not changed",
    ):
        ar.cmd_resolve(_args(tmp_path, REPORT))
    assert not any(method == "PATCH" for method, _url, _data in fake.calls)


@pytest.mark.parametrize("failure", ["denied", "still listed", "missing id", "wrong record"])
def test_replacement_failure_prevents_attachment_and_avit_update(monkeypatch, tmp_path, failure):
    fake = FakeServiceNow()
    attachment_id = "d" * 32 if failure != "missing id" else ""
    record_id = SYS_ID if failure != "wrong record" else "e" * 32
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", attachment_id, record_id)]

    def request(url, **kwargs):
        if kwargs.get("method") == "DELETE":
            if failure == "denied":
                raise sn.ServiceNowError("ServiceNow returned HTTP 403")
            if failure == "still listed":
                return {}
            pytest.fail("No deletion with an unverified attachment ID or record")
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    with pytest.raises(ar.ResolveError, match="no new report was uploaded"):
        ar.cmd_resolve(args)
    assert fake.attachments
    assert not any(
        method == "PATCH" or "/attachment/file" in url for method, url, _data in fake.calls
    )


def test_timed_out_delete_that_succeeded_still_uploads_the_replacement(monkeypatch, tmp_path):
    """ServiceNow can finish a DELETE after the client times out; the re-listing decides, not the request result."""
    fake = FakeServiceNow()
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32)]

    def request(url, **kwargs):
        if kwargs.get("method") == "DELETE":
            fake(url, **kwargs)  # The server removes it...
            raise sn.ServiceNowError(
                "ServiceNow request failed: The read operation timed out"
            )  # ...but the reply is lost.
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    assert ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))) == 0
    names = [row["file_name"] for row in fake.attachments]
    assert names == [
        f"{AVIT}-threatlint-fp-review.docx",
        f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review.pdf",
    ]
    assert all(row["sys_id"] == "b" * 32 for row in fake.attachments), (
        "the new report replaced the old one"
    )


def test_unconfirmable_removal_uploads_nothing(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32)]
    deleted = []

    def request(url, **kwargs):
        if kwargs.get("method") == "DELETE":
            deleted.append(url)
            return fake(url, **kwargs)
        if url.split("?")[0].endswith("/api/now/attachment") and deleted:
            raise sn.ServiceNowError("ServiceNow request failed: The read operation timed out")
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    with pytest.raises(
        ar.ResolveError, match="Could not confirm removal.*no new report was uploaded"
    ):
        ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE")))
    assert not any(
        "/attachment/file" in url or method == "PATCH" for method, url, _data in fake.calls
    )


def test_rejects_unrelated_attachment_name(monkeypatch, tmp_path):
    monkeypatch.setattr(sn, "_request_json", FakeServiceNow())
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    args.attachment_name = f"{AVIT}-other.docx"
    with pytest.raises(ar.ResolveError, match="attachment name is invalid"):
        ar.cmd_resolve(args)


def test_invalid_new_report_preserves_an_existing_attachment(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32)]
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    with open(args.document, "wb") as report:
        report.write(b"Invalid document")
    with pytest.raises(ar.ResolveError, match="not a valid DOCX document"):
        ar.cmd_resolve(args)
    assert fake.attachments and not any(method == "DELETE" for method, _, _ in fake.calls)


def test_replacement_upload_failure_does_not_update_the_avit(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32)]

    def request(url, **kwargs):
        if "/attachment/file" in url:
            raise sn.ServiceNowError("Upload failed")
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    with pytest.raises(
        ar.ResolveError, match="removed.*replacement attachment could not be confirmed"
    ):
        ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE")))
    assert not fake.attachments and not any(method == "PATCH" for method, _, _ in fake.calls)


def test_attachment_delete_accepts_a_no_content_response(monkeypatch):
    class NoContent(io.BytesIO):
        status = 204

    def open_request(request, *, timeout):
        assert request.get_method() == "DELETE"
        return NoContent()

    monkeypatch.setattr(sn, "_OPENER", types.SimpleNamespace(open=open_request))
    assert (
        sn._request_json(f"{INSTANCE}/api/now/attachment/{'d' * 32}", headers={}, method="DELETE")
        == {}
    )


def test_attachment_listing_failure_prevents_avit_update(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    original = fake.__call__

    def failing(url, **kwargs):
        if url.split("?")[0].endswith("/api/now/attachment"):
            raise sn.ServiceNowError("Attachment list unavailable")
        return original(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", failing)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    with pytest.raises(sn.ServiceNowError, match="Attachment list unavailable"):
        ar.cmd_resolve(args)
    assert not any(
        method == "PATCH" or "/attachment/file" in url for method, url, _data in fake.calls
    )


def test_malformed_attachment_listing_prevents_avit_update(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    original = fake.__call__

    def malformed(url, **kwargs):
        if url.split("?")[0].endswith("/api/now/attachment"):
            return {"result": {"file_name": "not a list"}}
        return original(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", malformed)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    with pytest.raises(ar.ResolveError, match="readable attachment list"):
        ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE")))
    assert not any(
        method == "PATCH" or "/attachment/file" in url for method, url, _data in fake.calls
    )


@pytest.mark.parametrize("stored_state", ["3", "Closed", {"display_value": "Closed", "value": "3"}])
def test_true_positive_on_previously_closed_avit_is_informational(
    monkeypatch, tmp_path, stored_state
):
    fake = FakeServiceNow()
    old_row = {**ROW, "state": {"display_value": "Closed", "value": "3"}}
    original = fake.__call__

    def previously_closed(url, **kwargs):
        if "sysparm_query=number%3D" in url:
            return {"result": [old_row]}
        if kwargs.get("method") == "PATCH":
            fake.calls.append(("PATCH", url.split("?")[0], kwargs.get("data")))
            return {"result": {"state": stored_state, "substate": "3"}}
        return original(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", previously_closed)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    output = io.StringIO()
    monkeypatch.setattr("sys.stdout", output)
    assert ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))) == 0
    assert any("/attachment/file" in url for _m, url, _d in fake.calls)
    patch = next(json.loads(data) for method, _url, data in fake.calls if method == "PATCH")
    assert patch == {"work_notes": ar.TRUE_POSITIVE_COMMENT}
    assert (
        "INFO: AVIT is already closed in ServiceNow; work note added and report attached."
        in output.getvalue()
    )
    assert "AVIT left open" not in output.getvalue()


@pytest.mark.parametrize("stored", [{}, {"state": ""}, {"state": None}, {"state": {}}])
def test_true_positive_with_unreadable_stored_state_remains_an_error(monkeypatch, tmp_path, stored):
    fake = FakeServiceNow()
    original = fake.__call__

    def unreadable_state(url, **kwargs):
        if kwargs.get("method") == "PATCH":
            return {"result": stored}
        return original(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", unreadable_state)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    output = io.StringIO()
    monkeypatch.setattr("sys.stdout", output)
    assert ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))) == 1
    assert "could not be confirmed" in output.getvalue()
    assert "INFO:" not in output.getvalue()
    assert "AVIT left open" not in output.getvalue()


def test_true_positive_uses_stored_open_state_when_business_rule_reopens_avit(
    monkeypatch, tmp_path
):
    fake = FakeServiceNow()
    old_row = {**ROW, "state": {"display_value": "Closed", "value": "3"}}
    original = fake.__call__

    def reopened(url, **kwargs):
        if "sysparm_query=number%3D" in url:
            return {"result": [old_row]}
        return original(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", reopened)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    output = io.StringIO()
    monkeypatch.setattr("sys.stdout", output)
    assert ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))) == 0
    assert "AVIT left open" in output.getvalue()


def test_the_checkout_is_deleted_after_resolve_even_on_error(tmp_path, monkeypatch):
    checkout = tmp_path / "repo"
    (checkout / ".git" / "objects").mkdir(parents=True)
    (checkout / ".git" / "objects" / "pack").write_text("x", encoding="utf-8")
    os.chmod(checkout / ".git" / "objects" / "pack", 0o444)
    from threatlint.servicenow_checkout import mark_checkout

    mark_checkout(str(checkout))
    args = types.SimpleNamespace(
        avit_command="resolve", checkout=str(checkout), keep_checkout=False
    )
    monkeypatch.setattr("sys.stdout", io.StringIO())

    def fails(_args):
        raise ar.ResolveError("boom")

    assert ar.run(fails, args) == 1
    assert not checkout.exists()
    assert ar.remove_checkout(str(tmp_path)) is False, "only git checkouts are deleted"


def test_existing_unmarked_user_repository_is_not_deleted_after_triage(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "user-source.py").write_text("preserve", encoding="utf-8")
    args = types.SimpleNamespace(
        avit_command="resolve", checkout=str(tmp_path), keep_checkout=False
    )
    assert ar.run(lambda _args: 0, args) == 0
    assert (tmp_path / "user-source.py").read_text(encoding="utf-8") == "preserve"


@pytest.mark.parametrize("failure", [FileNotFoundError, PermissionError])
def test_checkout_cleanup_failure_does_not_override_success(tmp_path, monkeypatch, failure):
    from threatlint import servicenow_checkout

    (tmp_path / ".git").mkdir()
    servicenow_checkout.mark_checkout(str(tmp_path))

    def unavailable(_path):
        raise failure("synthetic unavailable storage")

    monkeypatch.setattr(servicenow_checkout, "remove_checkout", unavailable)
    args = types.SimpleNamespace(
        avit_command="resolve", checkout=str(tmp_path), keep_checkout=False
    )
    assert ar.run(lambda _args: 0, args) == 0


def test_semgrep_rerun_requires_a_threatlint_false_positive_closure(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(
        ar, "semgrep_token", lambda _p: pytest.fail("Semgrep must not be touched for an open AVIT")
    )
    args = types.SimpleNamespace(
        number=AVIT, snow_instance=INSTANCE, aws_profile=None, line=None, semgrep_deployment=None
    )
    with pytest.raises(ar.ResolveError, match="not closed as a false positive"):
        ar.cmd_semgrep(args)


def test_a_renamed_ado_repository_is_followed_through_its_guid(monkeypatch):
    target = sn.repository_target(
        {
            "scm_tool": "ADO",
            "organization": "contoso",
            "project": "AI_Projects",
            "repository": "workflow-api",
            "branch": "b",
        }
    )
    import threatlint.semgrep_platform as sp

    monkeypatch.setattr(sp, "resolve_token", lambda *_a: ("t", "x"))
    monkeypatch.setattr(sp, "deployment", lambda *_a: {"id": 12345, "slug": "example_org"})
    seen = {}

    def call(path, token, **_k):
        seen["path"] = path
        return {
            "project": {
                "url": "https://dev.azure.com/contoso/698f/_apis/git/repositories/b13a53cc-86f7-4d90-a055-b754186e580f"
            }
        }

    monkeypatch.setattr(sp, "call", call)
    monkeypatch.setattr(
        "threatlint.ado_login.load",
        lambda organization="", profile=None: seen.update(profile=profile) or ("pat", "x"),
    )

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(
        "threatlint.avit_repositories._open",
        lambda request, **_k: Response(b'{"name": "workflow-pro-api"}')
        if "b13a53cc" in request.full_url
        else pytest.fail(request.full_url),
    )
    assert (
        ar.renamed_ado_repository(
            target, types.SimpleNamespace(aws_profile="service-account-reader")
        )
        == "workflow-pro-api"
    )
    assert seen["path"].endswith("/projects/AI_Projects/workflow-api")
    assert seen["profile"] == "service-account-reader"


def test_rename_lookup_credential_failure_uses_the_cli_error_boundary(monkeypatch, capsys):
    from threatlint import ado_login, semgrep_platform as sp

    monkeypatch.setattr(sp, "resolve_token", lambda *_a: ("t", "x"))
    monkeypatch.setattr(sp, "deployment", lambda *_a: {"slug": "example"})
    monkeypatch.setattr(
        sp,
        "call",
        lambda *a, **k: {
            "project": {
                "url": "https://dev.azure.com/contoso/p/_apis/git/repositories/b13a53cc-86f7-4d90-a055-b754186e580f"
            }
        },
    )

    def denied(*args, **kwargs):
        raise ado_login.AdoLoginError("AWS SSO session has expired")

    monkeypatch.setattr(ado_login, "load", denied)
    target = {"organization": "contoso", "project": "P", "name": "repo"}
    args = types.SimpleNamespace(avit_command="checkout", aws_profile="appsec")
    assert ar.run(lambda call: ar.renamed_ado_repository(target, call), args) == 1
    assert capsys.readouterr().err.strip() == "ERROR: AWS SSO session has expired"


def test_semgrep_is_never_matched_without_a_line(monkeypatch):
    import threatlint.semgrep_platform as sp

    monkeypatch.setattr(sp, "deployment", lambda *_a: {"id": 12345, "slug": "example_org"})
    monkeypatch.setattr(
        ar, "_semgrep", lambda *a, **k: pytest.fail("no Semgrep query without a line")
    )
    target = {"name": "r", "project": "P", "organization": "O", "branch": "feature"}
    with pytest.raises(ar.ResolveError, match="flagged line"):
        ar.semgrep_matches("t", "sast", target, {"file_path": "a.js", "rule": "x.y"})
    report = "**Original finding**: AVIT000000000000001; x.y; Semgrep Code; a.js:268\n"

    def findings(path, token, **kwargs):
        page = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["page"][0]
        return {
            "findings": [
                {
                    "id": identifier,
                    "rule_name": "x.y",
                    "repository": {"name": "O/P/r"},
                    "ref": "feature",
                    "status": "open",
                    "location": {"file_path": "a.js", "line": line},
                }
                for identifier, line in [(1, 268), (2, 109)]
            ]
            if page == "0"
            else []
        }

    monkeypatch.setattr(ar, "_semgrep", findings)
    _dep, matches = ar.semgrep_matches(
        "t",
        "sast",
        target,
        {"file_path": "a.js", "rule": "x.y", "avit": "AVIT000000000000001"},
        report_text=report,
    )
    assert [m["id"] for m in matches] == [1]


def test_a_non_codesecurity_false_positive_closes_without_semgrep(monkeypatch, tmp_path):
    fake = FakeServiceNow()
    original = fake.__call__

    def outside_view(url, **kw):
        if "u_scm_toolISNOTEMPTY" in url:
            return {"result": []}
        return original(url, **kw)

    monkeypatch.setattr(sn, "_request_json", outside_view)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(
        ar, "semgrep_token", lambda _p: pytest.fail("Semgrep must not be used outside CodeSecurity")
    )
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    assert ar.cmd_resolve(_args(tmp_path, REPORT)) == 0
    body = json.loads(next(d for m, _u, d in fake.calls if m == "PATCH"))
    assert (body["state"], body["substate"]) == ("3", "3")
    assert "Semgrep not applicable" in out.getvalue()


def test_a_huge_ado_repository_falls_back_to_downloading_the_flagged_folder(monkeypatch, tmp_path):
    import subprocess

    monkeypatch.setattr(
        sn.subprocess,
        "run",
        lambda command, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired(command, 600)),
    )
    monkeypatch.setattr(sn.shutil, "which", lambda name: "/usr/bin/git")
    monkeypatch.setattr(sn, "_git_auth_env", lambda *a: {})
    monkeypatch.setattr(sn, "git_credential", lambda *a: ("Basic x", "store"))
    monkeypatch.setattr("sys.stdout", io.StringIO())
    seen = []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(request, timeout):
        seen.append(request.full_url)
        if "scopePath" in request.full_url:
            return Response(
                json.dumps(
                    {
                        "value": [
                            {"path": "/force-app/classes", "isFolder": True},
                            {"path": "/force-app/classes/A.cls"},
                            {"path": "/force-app/classes/B.cls"},
                        ]
                    }
                ).encode()
            )
        return Response(b"public class A {}")

    # The folder download opens every request through an opener from threatlint.kernel.transport.
    monkeypatch.setattr(
        sn.urllib.request, "build_opener", lambda *handlers: types.SimpleNamespace(open=urlopen)
    )
    target = {
        "scm": "azure-devops",
        "clone_url": "https://dev.azure.com/o/p/_git/r",
        "web_url": "u",
        "branch": "feat/x",
        "organization": "o",
    }
    out = sn.checkout_repository(target, str(tmp_path / "co"), "force-app/classes/A.cls")
    assert (tmp_path / "co/force-app/classes/A.cls").read_text(
        encoding="utf-8"
    ) == "public class A {}" and (tmp_path / "co/force-app/classes/B.cls").exists()
    assert out == str(tmp_path / "co") and all(
        "versionDescriptor.version=feat%2Fx" in url for url in seen
    )


def test_close_removed_closes_only_after_azure_devops_confirms_the_repository_is_gone(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    monkeypatch.setattr(sn, "git_credential", lambda *a: ("Basic x", "store"))
    monkeypatch.setattr(ar, "renamed_ado_repository", lambda *a: None)
    monkeypatch.setattr("sys.stdout", io.StringIO())
    listing = {"value": [{"name": "other-repo"}]}

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(
        "threatlint.avit_repositories._open", lambda *a, **k: Response(json.dumps(listing).encode())
    )
    args = types.SimpleNamespace(number=AVIT, snow_instance=INSTANCE, aws_profile=None, yes=True)
    assert ar.cmd_close_removed(args) == 0
    body = json.loads(next(d for m, _u, d in fake.calls if m == "PATCH"))
    assert body["state"] == "3" and body["work_notes"] == "Closed by Threatlint, repo removed."
    assert not any("attachment/file" in u for _m, u, _d in fake.calls), "no report is attached"
    listing["value"].append({"name": "infra-terraform"})
    with pytest.raises(ar.ResolveError, match="still exists"):
        ar.cmd_close_removed(args)


def test_a_renamed_repository_whose_branch_was_deleted_falls_back_to_the_default_branch(
    tmp_path, monkeypatch
):
    clones = []

    def checkout(target, directory, path):
        clones.append((target["clone_url"].rsplit("/", 1)[-1], target["branch"]))
        if not target["clone_url"].endswith("new-name"):
            raise sn.ServiceNowError(f"Could not clone: repository '{target['name']}' not found")
        if target["branch"]:
            raise sn.ServiceNowError("fatal: Remote branch feat/x not found in upstream origin")
        os.makedirs(os.path.join(directory, "src"), exist_ok=True)
        open(os.path.join(directory, path), "w", encoding="utf-8").close()

    monkeypatch.setattr(sn, "checkout_repository", checkout)
    monkeypatch.setattr(ar, "renamed_ado_repository", lambda *a: "new-name")
    target = {
        "scm": "azure-devops",
        "clone_url": "https://dev.azure.com/o/p/_git/old",
        "web_url": "u",
        "branch": "feat/x",
        "organization": "o",
        "project": "p",
        "name": "old",
    }
    monkeypatch.setattr(ar, "_session", lambda args: (INSTANCE, "t"))
    monkeypatch.setattr(ar, "_record", lambda *a: {"context": {"file_path": "src/a.js"}})
    monkeypatch.setattr(sn, "finding_kind", lambda record: "sca")
    monkeypatch.setattr(sn, "repository_target", lambda context: dict(target))
    monkeypatch.setattr(sn, "git_credential", lambda *a: ("Basic x", "store"))
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    assert (
        ar.cmd_checkout(
            types.SimpleNamespace(number=AVIT, dir=str(tmp_path / "co"), aws_profile=None)
        )
        == 0
    )
    assert clones == [("old", "feat/x"), ("new-name", "feat/x"), ("new-name", "")]
    result = json.loads(out.getvalue().strip().splitlines()[-1])
    assert result["renamed_to"] == "new-name" and result["branch_deleted"] == "feat/x"


def test_verdict_is_found_under_an_unbracketed_finding_heading():
    report = REPORT.replace("#### [FR-001] —", "## FR-001 —")
    verdict = ar.verdict_for(report, AVIT)
    assert (verdict["id"], verdict["disposition"], verdict["title"]) == (
        "FR-001",
        "FALSE POSITIVE",
        "AWS key placeholder in terraform.tfvars",
    )


def test_a_single_finding_report_without_a_finding_id_heading_uses_its_original_finding_line():
    report = REPORT.replace("#### [FR-001] — AWS key placeholder in terraform.tfvars", "## Finding")
    assert ar.verdict_for(report, AVIT)["disposition"] == "FALSE POSITIVE"
    two = (
        report
        + "\n**Original finding**: AVIT0042599; r; Semgrep Secrets; a:1\n**Disposition**: TRUE POSITIVE\n"
    )
    with pytest.raises(ar.ResolveError):
        ar.verdict_for(two, AVIT)  # several findings without headings are not guessed apart


# ── Network failures during write-back say what was left on the AVIT ─────────


def test_given_servicenow_unreachable_when_resolving_then_the_workbench_line_says_the_avit_was_not_changed(
    monkeypatch, tmp_path, capsys
):
    """A Workbench row once read "ServiceNow request failed: <urlopen error [Errno 60] Operation timed out>" after a
    finished TRUE POSITIVE review. The connection timed out before ServiceNow received anything."""
    import errno
    import urllib.error

    opened = []

    def unreachable(request, timeout):
        opened.append(request.full_url)
        raise urllib.error.URLError(OSError(errno.ETIMEDOUT, "Operation timed out"))

    monkeypatch.setattr(sn, "_OPENER", types.SimpleNamespace(open=unreachable))
    monkeypatch.setattr(sn, "_sleep", lambda _seconds: None)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    assert ar.run(ar.cmd_resolve, args) == 6, (
        "write-back incomplete: the Workbench keeps the review"
    )
    assert opened == [f"{INSTANCE}/oauth_token.do"] * 3, (
        "the token request was tried three times, nothing else"
    )
    [line] = [line for line in capsys.readouterr().err.splitlines() if line.startswith("ERROR:")]
    assert line == (
        f"ERROR: {AVIT} was not changed: Could not reach ServiceNow at example.service-now.com: "
        "the connection timed out (after 3 attempts). ServiceNow did not receive the request. "
        "Check the network or VPN connection, then retry."
    )


@pytest.mark.parametrize(
    ("disposition", "what"), [("TRUE POSITIVE", "work note"), ("FALSE POSITIVE", "closure")]
)
def test_given_the_reply_to_the_avit_update_is_lost_then_the_error_says_the_report_is_attached(
    monkeypatch, tmp_path, disposition, what
):
    fake = FakeServiceNow()
    lost = sn.ServiceNowUnreachable(
        "The request to ServiceNow at example.service-now.com was sent, but no reply arrived: the connection timed "
        "out before ServiceNow replied. ServiceNow may or may not have applied this PATCH; check the record before "
        "retrying.",
        received=None,
    )

    def request(url, **kwargs):
        if kwargs.get("method") == "PATCH":
            raise lost
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    with pytest.raises(sn.ServiceNowUnreachable) as error:
        ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", disposition)))
    assert (
        str(error.value)
        == f"The report is attached to {AVIT}, but the {what} was not confirmed: {lost}"
    )
    assert error.value.received is None, (
        "the step context keeps whether ServiceNow received the request"
    )
    assert fake.attachments, "the report and summary were attached before the update"


def test_given_the_report_upload_cannot_connect_then_the_error_says_the_state_was_not_changed(
    monkeypatch, tmp_path
):
    fake = FakeServiceNow()

    def request(url, **kwargs):
        if "/attachment/file" in url:
            raise sn.ServiceNowUnreachable(
                "Could not reach ServiceNow at example.service-now.com.", received=False
            )
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    unchanged = (
        rf"^The report was not confirmed on {AVIT}, and its state was not changed: Could not"
    )
    with pytest.raises(sn.ServiceNowUnreachable, match=unchanged):
        ar.cmd_resolve(_args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE")))
    assert not any(method == "PATCH" for method, _url, _data in fake.calls)


@pytest.mark.parametrize(
    ("failing", "code"),
    [
        pytest.param("oauth", 6, id="token-unreachable"),
        pytest.param("attach", 6, id="upload-unreachable"),
        pytest.param("patch", 6, id="update-reply-lost"),
        pytest.param("listing-unreadable", 1, id="deterministic-listing-error"),
    ],
)
def test_given_a_write_back_step_fails_when_resolve_runs_then_only_servicenow_failures_exit_six(
    monkeypatch, tmp_path, capsys, failing, code
):
    fake = FakeServiceNow()

    def request(url, **kwargs):
        if failing == "oauth" and url.endswith("/oauth_token.do"):
            raise sn.ServiceNowUnreachable("Could not reach ServiceNow.", received=False)
        if failing == "attach" and "/attachment/file" in url:
            raise sn.ServiceNowUnreachable("Could not reach ServiceNow.", received=False)
        if failing == "patch" and kwargs.get("method") == "PATCH":
            raise sn.ServiceNowUnreachable("No reply arrived.", received=None)
        if failing == "listing-unreadable" and url.split("?")[0].endswith("/api/now/attachment"):
            return {"result": "not a list"}
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    assert ar.run(ar.cmd_resolve, args) == code
    assert capsys.readouterr().err.startswith("ERROR: ")


def test_given_a_partial_replacement_caused_by_servicenow_then_resolve_exits_six_with_its_own_wording(
    monkeypatch, tmp_path, capsys
):
    fake = FakeServiceNow()
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32)]

    def request(url, **kwargs):
        if "/attachment/file" in url:
            raise sn.ServiceNowUnreachable("Could not reach ServiceNow.", received=False)
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    assert ar.run(ar.cmd_resolve, args) == 6
    err = capsys.readouterr().err
    assert err.startswith(f"ERROR: The previous Threatlint report for {AVIT} was removed"), err


@pytest.mark.parametrize(
    "failure",
    [
        pytest.param(
            sn.ServiceNowError("ServiceNow returned HTTP 429 (after 3 attempts)."), id="refused"
        ),
        pytest.param(
            sn.ServiceNowUnreachable(
                "The request to ServiceNow at example.service-now.com was sent, but no reply arrived: the "
                "connection was dropped (after 3 attempts). Check the network or VPN connection, then retry.",
                received=None,
            ),
            id="reply-lost",
        ),
    ],
)
def test_given_the_previous_report_cannot_be_deleted_when_resolving_then_it_exits_six(
    monkeypatch, tmp_path, capsys, failure
):
    """A Workbench retry always deletes its first attempt's upload first. A DELETE that failed was once reported
    without its ServiceNow cause, so resolve exited 1 and the Workbench dropped the kept review."""
    fake = FakeServiceNow()
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32)]

    def request(url, **kwargs):
        if kwargs.get("method") == "DELETE":
            fake.calls.append(("DELETE", url, None))
            raise failure
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    assert ar.run(ar.cmd_resolve, args) == 6
    [line] = [line for line in capsys.readouterr().err.splitlines() if line.startswith("ERROR:")]
    assert line == (
        f"ERROR: Could not remove the previous Threatlint report for {AVIT} from {AVIT}; no new report was "
        f"uploaded. {failure}"
    )
    assert not any(
        "/attachment/file" in url or method == "PATCH" for method, url, _data in fake.calls
    )


def test_given_servicenow_still_lists_a_report_it_said_it_deleted_then_resolve_still_exits_one(
    monkeypatch, tmp_path, capsys
):
    fake = FakeServiceNow()
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32)]

    def request(url, **kwargs):
        return {} if kwargs.get("method") == "DELETE" else fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    assert ar.run(ar.cmd_resolve, args) == 1
    assert capsys.readouterr().err.rstrip().endswith("ServiceNow still lists a previous report")


def test_given_an_unreadable_listing_after_the_earlier_report_was_deleted_then_resolve_exits_six(
    monkeypatch, tmp_path, capsys
):
    # The earlier report is gone and no new one is attached: the Workbench keeps the review to retry its update.
    fake = FakeServiceNow()
    fake.attachments = [_old_report(f"{AVIT}-threatlint-fp-review.docx", "d" * 32)]
    listings = []

    def request(url, **kwargs):
        if url.split("?")[0].endswith("/api/now/attachment") and kwargs.get("method") is None:
            listings.append(url)
            if len(listings) > 1:
                return {"result": None}
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    assert ar.run(ar.cmd_resolve, args) == 6
    assert any(method == "DELETE" for method, _url, _data in fake.calls)
    [line] = [line for line in capsys.readouterr().err.splitlines() if line.startswith("ERROR:")]
    assert line == (
        f"ERROR: Could not confirm removal of the previous Threatlint report for {AVIT} from {AVIT}; "
        "no new report was uploaded. ServiceNow did not return a readable attachment list"
    )
    assert not any(
        "/attachment/file" in url or method == "PATCH" for method, url, _data in fake.calls
    )


@pytest.mark.parametrize(
    ("unconfirmed", "message"),
    [
        pytest.param(0, "ServiceNow did not confirm the new report attachment", id="report"),
        pytest.param(
            1,
            f"The PDF report for {AVIT} was attached to {AVIT}, but its one-page summary could not be confirmed; "
            "the AVIT state was not changed. Run resolve again to replace both. "
            "ServiceNow did not confirm the new report attachment",
            id="summary",
        ),
    ],
)
def test_given_servicenow_answers_an_upload_without_its_record_id_then_resolve_exits_six(
    monkeypatch, tmp_path, capsys, unconfirmed, message
):
    """ServiceNow may have stored the file it did not confirm; resolving again replaces it, so it is kept for that."""
    fake = FakeServiceNow()
    uploads = []

    def request(url, **kwargs):
        if "/attachment/file" in url:
            uploads.append(url)
            if len(uploads) - 1 == unconfirmed:
                return {"result": {}}
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"))
    assert ar.run(ar.cmd_resolve, args) == 6
    [line] = [line for line in capsys.readouterr().err.splitlines() if line.startswith("ERROR:")]
    assert line == f"ERROR: {message}"
    assert not any(method == "PATCH" for method, _url, _data in fake.calls)


# ── --unless-newer-report: a kept review never replaces a newer one ──────────

STAMP = "20261204T101500123456Z"
KEPT_NAME = f"{AVIT}-threatlint-fp-review-{STAMP}.docx"


def _kept_review(tmp_path, **extra):
    return _args(
        tmp_path,
        REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"),
        unless_newer_report=True,
        **{"attachment_name": KEPT_NAME, **extra},
    )


def _writes(fake):
    return [
        (method, url.split("/api/now/")[-1])
        for method, url, _data in fake.calls
        if method in ("POST", "DELETE", "PATCH") and not url.endswith("/oauth_token.do")
    ]


def test_given_a_newer_report_on_the_avit_when_a_kept_review_is_resolved_then_nothing_is_changed(
    monkeypatch, tmp_path, capsys
):
    newer = f"{AVIT}-threatlint-fp-review-20261204T101500123457Z.pdf"
    newest = f"{AVIT}-threatlint-fp-review-20261205T080000000000Z.pdf"
    fake = FakeServiceNow()
    fake.attachments = [
        _old_report(KEPT_NAME, "c" * 32),  # This review's own earlier upload.
        _old_report(newer, "d" * 32),
        _old_report(newest, "e" * 32),
        _old_report(f"[ONE PAGER SUMMARY] {newest}", "f" * 32),
    ]
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    assert ar.run(ar.cmd_resolve, _kept_review(tmp_path)) == 1, "not 6: retrying cannot help"
    assert capsys.readouterr().err.splitlines()[-1] == (
        f"ERROR: A newer Threatlint report ({newest}) is already on {AVIT}, so this kept review was not "
        "written. Discard it, or review the AVIT again."
    )
    assert _writes(fake) == [], "nothing deleted, uploaded or updated"
    assert len(fake.attachments) == 4
    listings = [url for _m, url, _d in fake.calls if url.endswith("/api/now/attachment")]
    assert len(listings) == 1, "the check reads the listing replace_reports makes anyway"


@pytest.mark.parametrize(
    "existing",
    [
        pytest.param(KEPT_NAME, id="same-stamp-own-earlier-upload"),
        pytest.param(f"{AVIT}-threatlint-fp-review-20261204T101500123455Z.pdf", id="older"),
        pytest.param(f"{AVIT}-threatlint-fp-review.pdf", id="unstamped"),
        pytest.param(f"{AVIT}-threatlint-review-0123456789abcdef0123.pdf", id="workbench-review"),
    ],
)
def test_given_no_newer_report_when_a_kept_review_is_resolved_then_it_replaces_the_earlier_ones(
    monkeypatch, tmp_path, existing
):
    fake = FakeServiceNow()
    fake.attachments = [_old_report(existing, "d" * 32)]
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    assert ar.cmd_resolve(_kept_review(tmp_path)) == 0
    writes = _writes(fake)
    assert writes[0] == ("DELETE", f"attachment/{'d' * 32}")
    assert [method for method, _url in writes] == ["DELETE", "POST", "POST", "PATCH"]
    assert {row["file_name"] for row in fake.attachments} == {
        KEPT_NAME,
        f"[ONE PAGER SUMMARY] {KEPT_NAME[:-5]}.pdf",
    }


@pytest.mark.parametrize(
    "name",
    [None, f"{AVIT}-threatlint-fp-review.docx", f"{AVIT}-other.docx"],
    ids=["default-name", "unstamped", "not-a-review-name"],
)
def test_given_no_stamped_attachment_name_when_unless_newer_report_is_set_then_servicenow_is_not_contacted(
    monkeypatch, tmp_path, capsys, name
):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    assert ar.run(ar.cmd_resolve, _kept_review(tmp_path, attachment_name=name)) == 1
    assert capsys.readouterr().err == (
        f"ERROR: --unless-newer-report needs a stamped --attachment-name "
        f"({AVIT}-threatlint-fp-review-<YYYYMMDDTHHMMSSffffffZ>.pdf); {AVIT} was not changed\n"
    )
    assert fake.calls == []


def test_given_a_newer_report_without_unless_newer_report_then_it_is_replaced_as_before(
    monkeypatch, tmp_path
):
    newer = f"{AVIT}-threatlint-fp-review-20261205T080000000000Z.pdf"
    fake = FakeServiceNow()
    fake.attachments = [_old_report(newer, "d" * 32)]
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    args = _args(
        tmp_path, REPORT.replace("FALSE POSITIVE", "TRUE POSITIVE"), attachment_name=KEPT_NAME
    )
    assert ar.cmd_resolve(args) == 0
    assert _writes(fake)[0] == ("DELETE", f"attachment/{'d' * 32}")
    assert newer not in {row["file_name"] for row in fake.attachments}


def test_given_the_command_line_then_unless_newer_report_is_off_unless_named():
    from threatlint import cli

    parser = cli.build_parser()
    base = ["avit", "resolve", AVIT, "--report", "r.md", "--pdf", "r.pdf"]
    assert parser.parse_args(base).unless_newer_report is False
    assert parser.parse_args([*base, "--unless-newer-report"]).unless_newer_report is True


# The Workbench reads these lines of resolve's output to tell whether a review's update is already on the AVIT
# (web/lib/avit-review-policy.cjs resolveOutcome, web/lib/avit-review.cjs writtenToServiceNow). A review whose update
# is written is never kept for a retry, since a retry would add the work note or closure again. Each case pins the
# line resolve prints and the fragment the Workbench matches it with: change both together.
_WORKBENCH_POLICY = Path(__file__).resolve().parents[1] / "web" / "lib" / "avit-review-policy.cjs"
_WORKBENCH_REVIEW = Path(__file__).resolve().parents[1] / "web" / "lib" / "avit-review.cjs"


def _patch_reply(stored):
    def reply(fake):
        original = fake.__call__

        def answer(url, **kwargs):
            if kwargs.get("method") == "PATCH":
                fake.calls.append(("PATCH", url.split("?")[0], kwargs.get("data")))
                return {"result": stored}
            return original(url, **kwargs)

        return answer

    return reply


# Each pattern is the Workbench's regex source, character for character, as /<source>/m in the named file. Python's re
# reads these the same way, so the test runs the Workbench's own pattern on the line resolve prints.
_ATTACHED = (_WORKBENCH_POLICY, r"^\s*✓ (?:Attached .+|.+ is already attached)\s*$")


@pytest.mark.parametrize(
    ("disposition", "reply", "code", "patterns"),
    [
        (
            "FALSE POSITIVE",
            None,
            0,
            [(_WORKBENCH_POLICY, r"^\s*✓ Closed as false positive\b")],
        ),
        (
            "FALSE POSITIVE",
            _patch_reply({"state": "1", "substate": ""}),
            1,
            [(_WORKBENCH_POLICY, r"^\s*! ServiceNow kept state\b")],
        ),
        (
            "TRUE POSITIVE",
            None,
            0,
            [
                (_WORKBENCH_POLICY, r"^\s*✓ Work note added; AVIT left open\b"),
                (_WORKBENCH_REVIEW, r"^\s*✓ Work note added; AVIT left open\b"),
            ],
        ),
        (
            "TRUE POSITIVE",
            _patch_reply({}),
            1,
            [(_WORKBENCH_REVIEW, r"^\s*! Work note added and report attached\b")],
        ),
        (
            "TRUE POSITIVE",
            _patch_reply({"state": "3", "substate": "3"}),
            0,
            [
                (
                    _WORKBENCH_POLICY,
                    r"^\s*INFO: (AVIT is already closed in ServiceNow; work note added and report attached\.)\s*$",
                )
            ],
        ),
    ],
    ids=[
        "fp-closed",
        "fp-state-kept",
        "tp-left-open",
        "tp-open-state-unconfirmed",
        "tp-already-closed",
    ],
)
def test_the_lines_the_workbench_reads_to_tell_an_update_was_written_are_printed_as_it_matches_them(
    monkeypatch, tmp_path, disposition, reply, code, patterns
):
    import re

    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", reply(fake) if reply else fake)
    monkeypatch.setattr(sn, "resolve_credentials", lambda _p: ("id", "secret"))
    output = io.StringIO()
    monkeypatch.setattr("sys.stdout", output)
    args = _args(tmp_path, REPORT.replace("FALSE POSITIVE", disposition))
    args.skip_semgrep = True
    assert ar.cmd_resolve(args) == code
    printed = output.getvalue()
    for source, pattern in [_ATTACHED, *patterns]:
        # Exactly the m flag: g or y would change what the Workbench matches.
        literal = re.escape(f"/{pattern}/m") + r"(?![A-Za-z])"
        assert re.search(literal, source.read_text(encoding="utf-8")), (
            f"{source.name} no longer matches with /{pattern}/m; change resolve's line and the Workbench together"
        )
        assert re.search(pattern, printed, re.MULTILINE), (pattern, printed)
