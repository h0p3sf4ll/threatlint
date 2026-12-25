"""Headless Codex AVIT review joins model output to the existing resolver."""

from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import avit_headless, avit_resolve, cli, codex_cli, dast, isst, servicenow as sn


AVIT_FP = "AVIT000000095938462"
AVIT_TP = "AVIT000000095938463"


def _args(*avits: str) -> argparse.Namespace:
    return cli.build_parser().parse_args(
        [
            "run",
            "fp-review",
            "--provider",
            "codex",
            *(part for avit in avits for part in ("--avit", avit)),
            "--resolve-avits",
            "--yes",
            "--snow-instance",
            "https://test.service-now.com",
        ]
    )


def _item(avit: str) -> dict:
    return {
        "fields": {"number": avit},
        "context": {"file_path": "src/flagged.js", "line": "2", "rule": "js.rule"},
    }


def test_headless_batch_attaches_each_verdict_from_temporary_artifacts(monkeypatch, tmp_path):
    args = _args(AVIT_FP, AVIT_TP)
    monkeypatch.setattr(sn, "requested_avits", lambda _args: [AVIT_FP, AVIT_TP])
    monkeypatch.setattr(
        avit_resolve, "_session", lambda _args: ("https://test.service-now.com", "token")
    )
    monkeypatch.setattr(sn, "fetch_avits", lambda *_: ([_item(AVIT_FP), _item(AVIT_TP)], [], []))
    monkeypatch.setattr(sn, "finding_kind", lambda _item: "sast")
    monkeypatch.setattr(
        sn, "avits_markdown", lambda _instance, _items, numbers, *_: f"Evidence for {numbers[0]}"
    )
    monkeypatch.setattr(
        avit_headless, "_checkout", lambda _item, _args, repo: repo.mkdir() or {"name": "repo"}
    )
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_: "\n```yaml\nrules: []\n```\n")
    reviewed = []

    def model(_system, prompt, repo, _model, **_kwargs):
        avit = AVIT_FP if AVIT_FP in prompt else AVIT_TP
        reviewed.append((avit, repo, prompt))
        disposition = "FALSE POSITIVE" if avit == AVIT_FP else "TRUE POSITIVE"
        return f"# False Positive Review\n\n#### [FR-001] — Finding\n**Original finding**: {avit}; js.rule; Semgrep; src/flagged.js:2\n**Disposition**: {disposition}\n**Confidence**: CONFIRMED\n**Evidence**: `src/flagged.js:2` uses a literal.\n**Verified Safe Behavior**: The literal cannot be influenced by a caller.\n"

    monkeypatch.setattr(codex_cli, "run_agent", model)
    monkeypatch.setattr(
        dast, "to_pdf", lambda _markdown, pdf: Path(pdf).write_bytes(b"%PDF-report")
    )
    resolved = []

    def resolve(call):
        assert call.attachment_name.startswith(f"{call.number}-threatlint-fp-review-")
        assert call.attachment_name.endswith("Z.pdf")
        assert call.require_complete_semgrep is True
        resolved.append(
            (
                call.number,
                Path(call.report).read_text(),
                Path(call.document).read_bytes(),
                call.yes,
                call.checkout,
            )
        )
        return 0

    monkeypatch.setattr(avit_resolve, "cmd_resolve", resolve)
    assert avit_headless.run(args, "reviewer instructions", "", "1.99") == 0
    assert [row[0] for row in resolved] == [AVIT_FP, AVIT_TP]
    assert ["FALSE POSITIVE" in row[1] for row in resolved] == [True, False]
    assert all(row[2] == b"%PDF-report" and row[3] is True for row in resolved)
    assert all("Evidence for " + row[0] in row[2] for row in reviewed)
    assert all(not Path(row[1]).exists() for row in reviewed), "temporary checkouts must be removed"


@pytest.mark.parametrize(
    "pr_status", ["created", "existing", "skipped", "error", "spawn-error", "disabled"]
)
@pytest.mark.parametrize("scm", ["azure-devops", "github"])
def test_headless_true_positive_runs_draft_pr_after_report_writeback(monkeypatch, pr_status, scm):
    from threatlint import avit_evidence, avit_pr

    args = _args(AVIT_TP)
    args.no_fix_pr = pr_status == "disabled"
    target = {
        "scm": scm,
        "organization": "contoso",
        "project": "project",
        "name": "repo",
        "branch": "main",
    }
    url = (
        "https://dev.azure.com/contoso/project/_git/repo/pullrequest/42"
        if scm == "azure-devops"
        else "https://git.example.com/contoso/repo/pull/42"
    )
    monkeypatch.setattr(
        avit_headless, "_checkout", lambda _item, _args, repo: repo.mkdir() or target
    )
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_: "")
    monkeypatch.setattr(sn, "avits_markdown", lambda *_: "AVIT evidence")
    markdown = (
        f"# Finding Review\n\n#### [FR-001] — Finding\n**Original finding**: {AVIT_TP}; rule; scanner; src/flagged.js:2\n"
        "**Disposition**: TRUE POSITIVE\n**Confidence**: CONFIRMED\n**Evidence**: src/flagged.js:2\n"
    )

    def review(_provider, _system, prompt, *_):
        assert "**Proposed fix patch**:" not in prompt
        assert ("Wait for Threatlint to explicitly request a unified diff" in prompt) is (
            pr_status != "disabled"
        )
        return markdown

    monkeypatch.setattr(avit_headless, "_run_review_model", review)
    monkeypatch.setattr(
        avit_evidence, "assess_review", lambda *_: {"status": "ready", "issues": [], "prompt": ""}
    )
    monkeypatch.setattr(dast, "to_pdf", lambda _md, pdf: Path(pdf).write_bytes(b"%PDF-word"))
    calls = []
    monkeypatch.setattr(avit_resolve, "cmd_resolve", lambda _args: calls.append("resolve") or 0)

    def publish(avit, report, checkout, reviewed_target, **options):
        assert calls == ["resolve"]
        assert avit == AVIT_TP and report == markdown and Path(checkout).is_dir()
        assert reviewed_target == {
            **target,
            "kind": "sast",
            "file_path": "src/flagged.js",
            "line": "2",
        }
        assert options["instance"] == "https://test.service-now.com"
        calls.append("pr")
        if pr_status == "error":
            raise avit_pr.ResolveError("The repository provider rejected the draft PR")
        if pr_status == "spawn-error":
            raise OSError("Git could not start")
        return (
            {"status": pr_status, "url": url}
            if pr_status != "skipped"
            else {"status": "skipped", "reason": "No applicable proposed fix"}
        )

    monkeypatch.setattr(avit_pr, "create_fix_pr", publish)
    outcome = avit_headless._review_one(
        args, _item(AVIT_TP), "https://test.service-now.com", "reviewer", "", "1.99"
    )
    assert outcome["completed"] is (pr_status not in ("error", "spawn-error"))
    assert outcome["report_bytes"] == b"%PDF-word", (
        "a PR failure must preserve the completed report outcome"
    )
    if pr_status == "disabled":
        assert calls == ["resolve"] and "pull_request" not in outcome
    else:
        assert calls == ["resolve", "pr"] and outcome["pull_request"]["status"] == (
            "error" if pr_status == "spawn-error" else pr_status
        )
        if pr_status in ("created", "existing"):
            assert outcome["pull_request"]["url"] == url


class _PromptSeen(Exception):
    """Stops a review once the first model prompt has been captured."""


@pytest.mark.parametrize(
    "scm, no_fix_pr, appended",
    [
        ("azure-devops", False, True),
        ("github", False, True),
        ("bitbucket", False, True),
        ("bitbucket-server", False, True),
        ("gitlab", False, True),
        ("gitlab", True, False),
        ("perforce", False, False),
        ("", False, False),
    ],
)
def test_given_a_target_scm_when_the_review_prompt_is_built_then_only_the_five_providers_get_the_fix_pr_section(
    monkeypatch, scm, no_fix_pr, appended
):
    args = _args(AVIT_TP)
    args.no_fix_pr = no_fix_pr
    target = {"scm": scm, "organization": "contoso", "name": "repo", "branch": "main"}
    monkeypatch.setattr(
        avit_headless, "_checkout", lambda _item, _args, repo: repo.mkdir() or target
    )
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_: "")
    monkeypatch.setattr(sn, "avits_markdown", lambda *_: "AVIT evidence")
    prompts = []

    def review(_provider, _system, prompt, *_):
        prompts.append(prompt)
        raise _PromptSeen

    monkeypatch.setattr(avit_headless, "_run_review_model", review)
    with pytest.raises(_PromptSeen):
        avit_headless._review_one(
            args, _item(AVIT_TP), "https://test.service-now.com", "reviewer", "", "1.99"
        )
    assert len(prompts) == 1
    assert ("Wait for Threatlint to explicitly request a unified diff" in prompts[0]) is appended


@pytest.mark.parametrize("no_fix_pr", [False, True])
def test_given_a_secrets_avit_when_the_review_prompt_is_built_then_it_asks_for_rotation_not_fix_code(
    monkeypatch, no_fix_pr
):
    from threatlint import avit_pr

    args = _args(AVIT_TP)
    args.no_fix_pr = no_fix_pr
    target = {"scm": "github", "organization": "contoso", "name": "repo", "branch": "main"}
    monkeypatch.setattr(
        avit_headless, "_checkout", lambda _item, _args, repo: repo.mkdir() or target
    )
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_: "")
    monkeypatch.setattr(sn, "avits_markdown", lambda *_: "AVIT evidence")
    monkeypatch.setattr(sn, "finding_kind", lambda _item: "secrets")
    prompts = []

    def review(_provider, _system, prompt, *_):
        prompts.append(prompt)
        raise _PromptSeen

    monkeypatch.setattr(avit_headless, "_run_review_model", review)
    with pytest.raises(_PromptSeen):
        avit_headless._review_one(
            args, _item(AVIT_TP), "https://test.service-now.com", "reviewer", "", "1.99"
        )
    [prompt] = prompts
    assert prompt.endswith("\n" + avit_pr.SECRETS_REMEDIATION)
    assert (avit_pr.SECRETS_EVIDENCE in prompt) is not no_fix_pr
    assert "Wait for Threatlint to explicitly request a unified diff" not in prompt
    assert "fenced before/after code blocks" not in prompt


def test_no_resolve_when_word_report_fails_but_later_avit_continues(monkeypatch):
    args = _args(AVIT_FP, AVIT_TP)
    monkeypatch.setattr(sn, "requested_avits", lambda _args: [AVIT_FP, AVIT_TP])
    monkeypatch.setattr(
        avit_resolve, "_session", lambda _args: ("https://test.service-now.com", "token")
    )
    monkeypatch.setattr(sn, "fetch_avits", lambda *_: ([_item(AVIT_FP), _item(AVIT_TP)], [], []))
    monkeypatch.setattr(sn, "finding_kind", lambda _item: "sca")
    monkeypatch.setattr(sn, "avits_markdown", lambda _instance, _items, numbers, *_: numbers[0])
    monkeypatch.setattr(
        avit_headless, "_checkout", lambda _item, _args, repo: repo.mkdir() or {"name": "repo"}
    )
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_: "")
    monkeypatch.setattr(
        codex_cli,
        "run_agent",
        lambda _system, prompt, *_args, **_kwargs: (
            f"# Review\n\n#### [FR-001] — Finding\n**Original finding**: {AVIT_FP if AVIT_FP in prompt else AVIT_TP}; rule; scanner; src/flagged.js:2\n**Disposition**: TRUE POSITIVE\n"
        ),
    )
    converted = []

    def convert(markdown, docx):
        converted.append(markdown)
        if len(converted) == 1:
            raise RuntimeError("converter failed")
        Path(docx).write_bytes(b"%PDF-report")

    monkeypatch.setattr(dast, "to_pdf", convert)
    resolved = []
    monkeypatch.setattr(avit_resolve, "cmd_resolve", lambda call: resolved.append(call.number) or 0)
    assert avit_headless.run(args, "reviewer", "", "1.99") == 1
    assert resolved == [AVIT_TP]
    assert all(not Path(path).exists() for path in converted)


def test_review_does_not_require_an_upfront_semgrep_connection(monkeypatch):
    args = _args(AVIT_FP, AVIT_TP)
    monkeypatch.setattr(sn, "requested_avits", lambda _args: [AVIT_FP, AVIT_TP])
    monkeypatch.setattr(
        avit_resolve, "_session", lambda _args: ("https://test.service-now.com", "token")
    )
    monkeypatch.setattr(
        sn,
        "fetch_avits",
        lambda *_args: (
            [{**_item(AVIT_FP), "in_view": True}, {**_item(AVIT_TP), "in_view": False}],
            [],
            [],
        ),
    )
    monkeypatch.setattr(
        avit_resolve,
        "semgrep_token",
        lambda _profile: (_ for _ in ()).throw(avit_headless.ResolveError("missing token")),
    )
    reviewed = []
    monkeypatch.setattr(
        avit_headless,
        "_review_one",
        lambda _args, item, *_rest, **_kwargs: reviewed.append(item["fields"]["number"]) or True,
    )
    assert avit_headless.run(args, "reviewer", "", "1.99") == 0
    assert reviewed == [AVIT_FP, AVIT_TP]


def test_report_redacts_credential_assignments_from_flagged_directory(tmp_path):
    repo = tmp_path / "repo"
    target = repo / "src" / "flagged.js"
    target.parent.mkdir(parents=True)
    target.write_text("client_secret = abcdefghijk123456789\n", encoding="utf-8")
    (target.parent / "config.js").write_text("api_key: zyxwvutsrq987654321\n", encoding="utf-8")
    text, count = avit_headless.redact_secrets(
        "abcdefghijk123456789 and zyxwvutsrq987654321", repo, "src/flagged.js"
    )
    assert text == "[REDACTED] and [REDACTED]" and count == 2
    evidence_only, count = avit_headless.redact_secrets(
        "sk-abcdefghijklmnop1234", repo, "missing", "credential: sk-abcdefghijklmnop1234"
    )
    assert evidence_only == "[REDACTED]" and count == 1
    assert avit_headless.redact_secrets("unchanged", repo, "../../elsewhere") == ("unchanged", 0)


def test_signing_template_remains_intact_in_rule_and_fixtures(tmp_path):
    signing = '`sha256=${createHmac("sha256", webhookSecret).update(body).digest("hex")}`'
    header = f'"X-Hub-Signature-256": {signing},'
    (tmp_path / "webhook.ts").write_text(header, encoding="utf-8")
    report = (
        f"**Tuned rule**:\n```yaml\npattern: |\n  const signature = {signing};\n```\n"
        f"**Tuned rule fixtures**:\n```typescript\nconst signature = {signing};\n```\n"
    )
    assert avit_headless.redact_secrets(report, tmp_path, "webhook.ts", header) == (report, 0)


def test_python_computed_value_survives_redaction_in_tuning_and_fixtures(tmp_path):
    expression = "uuid.uuid4().hex[:8]"
    direct, nested = "Synthet1c-private-value", "Nested-Synthet1c-Value"
    pattern = "account_number_[0-9]+"
    source = (
        f"suffix = {expression}\npassword = '{direct}'\n"
        f"api_token = wrapper(decode(value='{nested}'))\npattern = re.compile('{pattern}')\n"
    )
    flagged = tmp_path / "database.py"
    flagged.write_text(source)
    report = (
        f"**Tuned rule**:\n```yaml\npattern: |\n  suffix = {expression}\n```\n"
        f"**Tuned rule fixtures**:\n```python\n{source}```\n"
    )
    result, count = avit_headless.redact_secrets(report, tmp_path, flagged.name, source)
    assert (result, count) == (
        report.replace(direct, "[REDACTED]").replace(nested, "[REDACTED]"),
        2,
    )


def test_redacts_static_credentials_in_js_templates_and_quoted_values(tmp_path):
    prefix, suffix = "synthetic-A1b2c3d4", "synthetic-Z9y8x7w6"
    quoted, known = "mixed!P4ssword(value)", "sk-syntheticAbc1234567890"
    argument, static = "synthetic{Arg}12345678", "plain!Synthet1cValue"
    file = tmp_path / "secrets.js"
    file.write_text(
        f'const value = `{prefix}${{scope}}{suffix}`;\nquoted = "{quoted}";\n'
        f'const computed = `${{lookup("{known}", "{argument}")}}`;\n'
        f"const token = `{static}`;\n",
        encoding="utf-8",
    )
    report = f"{prefix} {suffix} {quoted} {known} {argument} {static}"
    assert avit_headless.redact_secrets(report, tmp_path, file.name) == (
        " ".join(["[REDACTED]"] * 6),
        6,
    )


def test_fp_tuning_guard_requires_rule_source_fixture_and_real_line(tmp_path):
    repo = tmp_path / "repo"
    flagged = repo / "src" / "flagged.js"
    flagged.parent.mkdir(parents=True)
    flagged.write_text("first\nsecond\n", encoding="utf-8")
    item = {**_item(AVIT_FP), "in_view": True}
    report = (
        f"**Original finding**: {AVIT_FP}; js.rule; Semgrep; src/flagged.js:2\n"
        "**Tuned rule**:\n```yaml\nrules:\n  - id: js.rule.tuned\n    pattern: foo(...)\n```\n"
        "**Tuned rule fixtures**:\n```javascript\n// ruleid: js.rule.tuned\nfoo(user);\n"
        "// ok: js.rule.tuned\nfoo(safe);\n```\n"
    )
    avit_headless._guard_fp_rule(item, repo, "original rule source", report, AVIT_FP)
    with pytest.raises(avit_headless.ResolveError, match="rule source"):
        avit_headless._guard_fp_rule(item, repo, "", report, AVIT_FP)
    with pytest.raises(avit_headless.ResolveError, match="fixtures"):
        avit_headless._guard_fp_rule(
            item,
            repo,
            "original rule source",
            report.replace("// ok: js.rule.tuned", "// ordinary comment"),
            AVIT_FP,
        )
    with pytest.raises(avit_headless.ResolveError, match="rule ID"):
        avit_headless._guard_fp_rule(
            item,
            repo,
            "original rule source",
            report.replace("js.rule.tuned", "other.rule.tuned"),
            AVIT_FP,
        )
    flagged.unlink()
    with pytest.raises(avit_headless.ResolveError, match="checkout file"):
        avit_headless._guard_fp_rule(item, repo, "original rule source", report, AVIT_FP)


def test_headless_rule_repair_precedes_any_avit_write(monkeypatch):
    args = _args(AVIT_FP)
    item = {**_item(AVIT_FP), "in_view": True}
    item["context"]["finding_source"] = "SAST"
    monkeypatch.setattr(sn, "avits_markdown", lambda *_args: "AVIT evidence")

    def checkout(_item, _args, repo):
        flagged = repo / "src" / "flagged.js"
        flagged.parent.mkdir(parents=True)
        flagged.write_text("first\nfoo(safe)\n", encoding="utf-8")
        return {"name": "repo"}

    monkeypatch.setattr(avit_headless, "_checkout", checkout)
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_args: "original rule source")
    header = (
        f"#### [FR-001] — Finding\n**Original finding**: {AVIT_FP}; js.rule; Semgrep; src/flagged.js:2\n"
        "**Disposition**: FALSE POSITIVE\n**Evidence**: `src/flagged.js:2` uses a literal.\n**Verified Safe Behavior**: The literal cannot be influenced by a caller.\n"
    )
    complete = (
        header
        + "**Tuned rule**:\n```yaml\nrules:\n  - id: js.rule.tuned\n    pattern: foo(...)\n```\n"
        "**Tuned rule fixtures**:\n```javascript\n// ruleid: js.rule.tuned\nfoo(user);\n"
        "// ok: js.rule.tuned\nfoo(safe);\n```\n"
    )
    responses = iter([header, complete])
    prompts = []
    monkeypatch.setattr(
        avit_headless,
        "_run_review_model",
        lambda _provider, _system, prompt, *_args: prompts.append(prompt) or next(responses),
    )
    proof = []
    monkeypatch.setattr(
        avit_headless, "_prove_tuned_rule", lambda *_args: proof.append("validated")
    )
    monkeypatch.setattr(dast, "to_pdf", lambda _markdown, pdf: Path(pdf).write_bytes(b"%PDF-word"))
    writes = []
    monkeypatch.setattr(avit_resolve, "cmd_resolve", lambda _args: writes.append("resolved") or 0)
    outcome = avit_headless._review_one(
        args, item, "https://test.service-now.com", "reviewer", "", "1.99"
    )
    assert outcome["completed"] and outcome["disposition"] == "FALSE POSITIVE"
    assert len(prompts) == 2 and "Revise the complete prior report" in prompts[1]
    assert proof == ["validated"] and writes == ["resolved"]


def test_tuned_rule_is_proven_against_flagged_file_before_writeback(monkeypatch, tmp_path):
    from threatlint import semgrep_platform as sp

    item = {**_item(AVIT_FP), "in_view": True}
    item["context"]["finding_source"] = "SAST"
    flagged = tmp_path / "src" / "flagged.js"
    flagged.parent.mkdir(parents=True)
    flagged.write_text("first\nfoo(safe)\n", encoding="utf-8")
    report = (
        "**Tuned rule**:\n```yaml\nrules:\n  - id: js.rule.tuned\n    pattern: foo(...)\n```\n"
        "**Tuned rule fixtures**:\n```javascript\n// ruleid: js.rule.tuned\nfoo(user);\n"
        "// ok: js.rule.tuned\nfoo(safe);\n```\n"
    )
    monkeypatch.setattr(avit_resolve, "semgrep_token", lambda _profile: "synthetic-token")
    checked = []
    monkeypatch.setattr(
        sp, "validate_tuned_rule", lambda *values, work: checked.append(values) or {"dropped": True}
    )
    avit_headless._prove_tuned_rule(item, tmp_path, report, AVIT_FP, _args(AVIT_FP))
    assert checked[0][1:4] == ("js.rule", str(flagged), 2)
    assert checked[0][5] == "synthetic-token"
    assert "ruleid: js.rule.tuned" in checked[0][4]


@pytest.mark.parametrize(
    ("case", "reviews", "reason"),
    [
        ("exhausted", 3, "still reports"),
        ("missing-line", 1, "source line is unavailable"),
        ("missing-verdict", 2, "lost the reviewed AVIT verdict"),
        ("scope", 1, "Semgrep triage blocked"),
        ("provider-error", 2, "tuning revision failed"),
        ("publication", 1, "project policy cannot activate the rule"),
        ("uncertain", 1, "unverified scanner write"),
        ("unexpected", 1, "Local rule validation failed (TypeError)"),
    ],
)
def test_headless_reports_fp_closure_independently_from_semgrep(
    monkeypatch, capsys, case, reviews, reason
):
    from threatlint import semgrep_platform as sp

    args = _args(AVIT_FP)
    monkeypatch.setattr(
        avit_resolve, "_session", lambda *_: ("https://test.service-now.com", "token")
    )
    monkeypatch.setattr(sn, "fetch_avits", lambda *_: ([_item(AVIT_FP)], [], []))
    monkeypatch.setattr(sn, "avits_markdown", lambda *_: "AVIT evidence")
    monkeypatch.setattr(sn, "finding_kind", lambda *_: "sast")
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_: "original rule")
    monkeypatch.setattr(
        avit_headless, "_checkout", lambda _item, _args, repo: repo.mkdir() or {"scm": "github"}
    )
    prompts = []

    def model(_provider, _system, prompt, *_rest):
        prompts.append(prompt)
        if case == "missing-verdict" and len(prompts) > 1:
            return "# Revised tuning without AVIT identity"
        if case == "provider-error" and len(prompts) > 1:
            raise RuntimeError("Synthetic provider unavailable")
        disposition = "FALSE POSITIVE"
        return (
            f"#### [FR-001] — Finding\n**Original finding**: {AVIT_FP}; js.rule; Semgrep; src/flagged.js:2\n"
            f"**Disposition**: {disposition}\n**Evidence**: `src/flagged.js:2` uses a literal.\n"
            "**Verified Safe Behavior**: The literal cannot be influenced by a caller.\n"
        )

    def prove(*_args):
        if case == "missing-line":
            raise avit_headless.ResolveError("The flagged source line is unavailable")
        if case == "unexpected":
            raise TypeError("Unexpected implementation error")
        if case not in ("scope", "publication", "uncertain"):
            raise sp.SemgrepError("The tuned rule still reports the false-positive location")

    resolved = []

    def resolve(call):
        resolved.append(call.number)
        assert Path(call.document).read_bytes() == b"%PDF-word"
        assert (
            avit_headless.verdict_for(Path(call.report).read_text(), AVIT_FP)["disposition"]
            == "FALSE POSITIVE"
        )
        assert call.skip_rule_tuning == (case not in ("scope", "publication", "uncertain"))
        if case == "scope":
            raise avit_headless.TriageScopeBlocked(
                "Semgrep triage blocked: Peer findings outside the requested write"
            )
        if case == "publication":
            raise avit_headless.RuleNotTuned(
                "The project policy cannot activate the rule", "shared fingerprint"
            )
        if case == "uncertain":
            raise avit_headless.ClosedAvitSemgrepError(
                "An unverified scanner write requires inspection"
            )
        assert "Rule not tuned." in Path(call.report).read_text()
        return 0

    monkeypatch.setattr(avit_headless, "_run_review_model", model)
    monkeypatch.setattr(avit_headless, "_prove_tuned_rule", prove)
    monkeypatch.setattr(dast, "to_pdf", lambda _md, pdf: Path(pdf).write_bytes(b"%PDF-word"))
    monkeypatch.setattr(avit_resolve, "cmd_resolve", resolve)
    assert avit_headless.run(args, "reviewer", "", "1.99") == 0, (
        "Semgrep follow-ups never fail the review"
    )
    assert len(prompts) == reviews
    captured = capsys.readouterr()
    result = json.loads(captured.out.splitlines()[-1])
    [outcome] = result["outcomes"]
    if case == "uncertain":
        assert resolved == [AVIT_FP]
        assert (result["completed"], result["failed"]) == (1, 0)
        assert (
            outcome["closed"]
            and outcome["completed"]
            and outcome["disposition"] == "FALSE POSITIVE"
        )
        assert outcome["status"] == "semgrep_followup" and reason in outcome["reason"]
    else:
        assert resolved == [AVIT_FP]
        assert (result["completed"], result["failed"], result["blocked"]) == (1, 0, 0)
        assert outcome["completed"] and outcome["disposition"] == "FALSE POSITIVE"
        assert outcome["status"] == ("triage_blocked" if case == "scope" else "rule_not_tuned")
        assert reason in outcome["reason"]
        if case == "publication":
            assert outcome["triage_reason"] == "shared fingerprint"


def test_isst_discovery_drives_same_avit_review_and_summary(monkeypatch):
    args = _args()
    args.isst = ["ISST0035374"]
    record = {"number": args.isst[0], "avits": [AVIT_FP, AVIT_TP]}
    monkeypatch.setattr(sn, "requested_avits", lambda _args: [])
    monkeypatch.setattr(
        avit_resolve, "_session", lambda _args: ("https://test.service-now.com", "token")
    )
    monkeypatch.setattr(
        isst, "discover", lambda _instance, _token, _number: (record, record["avits"])
    )
    monkeypatch.setattr(
        sn, "fetch_avits", lambda *_args: ([_item(AVIT_FP), _item(AVIT_TP)], [], [])
    )
    monkeypatch.setattr(sn, "in_code_security_view", lambda _item: False)
    outcomes = []

    def review(_args, item, *_rest, **_kwargs):
        avit = item["fields"]["number"]
        return {
            "avit": avit,
            "disposition": "FALSE POSITIVE" if avit == AVIT_FP else "TRUE POSITIVE",
            "completed": True,
            "attachment_name": f"{avit}-threatlint-fp-review.pdf",
            "report_bytes": b"%PDF-word" if avit == AVIT_TP else b"",
        }

    monkeypatch.setattr(avit_headless, "_review_one", review)
    monkeypatch.setattr(
        isst, "summarize", lambda _instance, _token, _record, result: outcomes.extend(result)
    )
    assert avit_headless.run(args, "reviewer", "", "1.99", provider="claude-code") == 0
    assert [item["avit"] for item in outcomes] == record["avits"]
    assert [item["disposition"] for item in outcomes] == ["FALSE POSITIVE", "TRUE POSITIVE"]


def test_repeated_isst_inputs_review_shared_avits_once_and_summarize_each(monkeypatch):
    args = _args()
    args.isst = ["ISST0035374", "ISST0035375"]
    records = {
        args.isst[0]: {"number": args.isst[0], "avits": [AVIT_FP, AVIT_TP]},
        args.isst[1]: {"number": args.isst[1], "avits": [AVIT_TP]},
    }
    monkeypatch.setattr(sn, "requested_avits", lambda _args: [])
    monkeypatch.setattr(
        avit_resolve, "_session", lambda _args: ("https://test.service-now.com", "token")
    )
    monkeypatch.setattr(
        isst,
        "discover",
        lambda _instance, _token, number: (records[number], records[number]["avits"]),
    )
    monkeypatch.setattr(
        sn,
        "fetch_avits",
        lambda _instance, _token, numbers: ([_item(number) for number in numbers], [], []),
    )
    monkeypatch.setattr(sn, "in_code_security_view", lambda _item: False)
    reviewed, summaries = [], {}

    def review(_args, item, *_rest, **_kwargs):
        number = item["fields"]["number"]
        reviewed.append(number)
        return {
            "avit": number,
            "disposition": "TRUE POSITIVE",
            "completed": True,
            "attachment_name": f"{number}-threatlint-fp-review.pdf",
            "report_bytes": b"%PDF-word",
        }

    monkeypatch.setattr(avit_headless, "_review_one", review)
    monkeypatch.setattr(
        isst,
        "summarize",
        lambda _instance, _token, record, outcomes: summaries.update(
            {record["number"]: [item["avit"] for item in outcomes]}
        ),
    )
    assert avit_headless.run(args, "reviewer", "", "1.99") == 0
    assert reviewed == [AVIT_FP, AVIT_TP]
    assert summaries == {args.isst[0]: [AVIT_FP, AVIT_TP], args.isst[1]: [AVIT_TP]}


@pytest.mark.parametrize(
    ("provider", "module_name"),
    [
        ("claude-code", "claude_code"),
        ("codex", "codex_cli"),
        ("copilot", "copilot_cli"),
        ("claude", "claude_api"),
    ],
)
def test_all_headless_providers_invoke_their_runner(monkeypatch, tmp_path, provider, module_name):
    module = importlib.import_module(f"threatlint.{module_name}")
    calls = []
    monkeypatch.setattr(
        module, "run_agent", lambda *values, **kwargs: calls.append((values, kwargs)) or "# Review"
    )
    assert (
        avit_headless._run_review_model(
            provider,
            "role",
            "evidence",
            tmp_path,
            "model",
            _args(AVIT_FP),
            "https://api.anthropic.com/v1",
            "key",
        )
        == "# Review"
    )
    assert len(calls) == 1
    assert "evidence" in calls[0][0]
    if provider == "claude":
        assert calls[0][0][0] == "https://api.anthropic.com/v1/messages"
        assert calls[0][1]["api_key"] == "key"


def test_deleted_avit_branch_cannot_auto_close_false_positive(monkeypatch):
    args = _args(AVIT_FP)
    item = {**_item(AVIT_FP), "in_view": False}
    monkeypatch.setattr(sn, "finding_kind", lambda _item: "sca")
    monkeypatch.setattr(sn, "avits_markdown", lambda *_args: "AVIT evidence")
    monkeypatch.setattr(
        avit_headless,
        "_checkout",
        lambda _item, _args, repo: repo.mkdir() or {"name": "repo", "branch_deleted": "develop"},
    )
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_args: "")
    monkeypatch.setattr(
        codex_cli,
        "run_agent",
        lambda *_args, **_kwargs: (
            f"#### [FR-001] — Finding\n**Original finding**: {AVIT_FP}; rule; scanner; src/flagged.js:2\n**Disposition**: FALSE POSITIVE\n**Evidence**: `src/flagged.js:2` uses a literal.\n**Verified Safe Behavior**: The literal cannot be influenced by a caller.\n"
        ),
    )
    monkeypatch.setattr(
        avit_resolve, "cmd_resolve", lambda *_args: pytest.fail("deleted-branch FP must stay open")
    )
    with pytest.raises(avit_headless.ResolveError, match="branch was deleted"):
        avit_headless._review_one(
            args, item, "https://test.service-now.com", "reviewer", "", "1.99"
        )


def test_checkout_requires_noninteractive_credential(monkeypatch, tmp_path):
    monkeypatch.setattr(
        sn,
        "repository_target",
        lambda _context: {
            "scm": "azure-devops",
            "organization": "Org",
            "web_url": "https://dev.azure.com/Org/P/_git/R",
        },
    )
    monkeypatch.setattr(sn, "git_credential", lambda *_args: ("", ""))
    with pytest.raises(avit_headless.ResolveError, match="threatlint ado login"):
        avit_headless._checkout(
            _item(AVIT_FP), SimpleNamespace(aws_profile=None), tmp_path / "repo"
        )


@pytest.mark.parametrize(
    "argv, error",
    [
        (
            ["run", "fp-review", "--provider", "codex", "--avit", AVIT_FP, "--resolve-avits"],
            "requires --yes",
        ),
        (
            [
                "run",
                "fp-review",
                "--provider",
                "lmstudio",
                "--avit",
                AVIT_FP,
                "--resolve-avits",
                "--yes",
            ],
            "requires `run fp-review`",
        ),
        (
            [
                "run",
                "threat-model",
                "--provider",
                "codex",
                "--avit",
                AVIT_FP,
                "--resolve-avits",
                "--yes",
            ],
            "requires `run fp-review`",
        ),
    ],
)
def test_resolve_flags_reject_unsupported_invocations(argv, error, capsys):
    assert cli.cmd_run(cli.build_parser().parse_args(argv)) == 1
    assert error in capsys.readouterr().out


def test_plain_avit_review_remains_report_only(monkeypatch, tmp_path):
    args = cli.build_parser().parse_args(
        ["run", "fp-review", "--provider", "codex", "--avit", AVIT_FP]
    )
    from threatlint import run_context

    monkeypatch.setattr(
        run_context, "_resolve_provider", lambda _args, **_kwargs: ("codex", "", "")
    )
    monkeypatch.setattr(cli, "_semgrep_version", lambda: "1.99")
    monkeypatch.setattr(cli, "_review_root", lambda *_args: str(tmp_path))
    monkeypatch.setattr(cli, "_load_requested_avits", lambda *_args: ("AVIT", "finding"))
    monkeypatch.setattr(codex_cli, "run_agent", lambda *_args, **_kwargs: "# Report\n")
    monkeypatch.setattr(cli, "_save_report", lambda *_args: tmp_path / "report.md")
    monkeypatch.setattr(
        avit_resolve,
        "cmd_resolve",
        lambda *_args: pytest.fail("report-only mode must not resolve AVITs"),
    )
    assert cli.cmd_run(args) == 0


@pytest.mark.parametrize("version", ["1.99", None])
def test_cli_routes_explicit_headless_run_to_per_avit_orchestrator(monkeypatch, version):
    args = _args(AVIT_FP)
    from threatlint import run_context

    monkeypatch.setattr(
        run_context, "_resolve_provider", lambda _args, **_kwargs: ("codex", "", "")
    )
    monkeypatch.setattr(cli, "_semgrep_version", lambda: version)
    seen = []
    monkeypatch.setattr(
        avit_headless, "run", lambda *values, **kwargs: seen.append((values, kwargs)) or 0
    )
    monkeypatch.setattr(
        cli,
        "_load_requested_avits",
        lambda *_args: pytest.fail("combined AVIT loading must not run"),
    )
    assert cli.cmd_run(args) == 0
    assert seen[0][0][0] is args and seen[0][0][3] == (version or "")
    assert seen[0][1] == {"provider": "codex", "base_url": "", "api_key": ""}


def _overturn_setup(monkeypatch, revisions, prepare_fix=False, readiness=None):
    """A FALSE POSITIVE whose tuning fails, then the repair (and any later revision) returns the given dispositions."""
    from threatlint import avit_evidence, semgrep_platform as sp

    args = _args(AVIT_FP)
    args.no_fix_pr = not prepare_fix
    monkeypatch.setattr(
        avit_resolve, "_session", lambda *_: ("https://test.service-now.com", "token")
    )
    monkeypatch.setattr(sn, "fetch_avits", lambda *_: ([_item(AVIT_FP)], [], []))
    monkeypatch.setattr(sn, "avits_markdown", lambda *_: "AVIT evidence")
    monkeypatch.setattr(sn, "finding_kind", lambda *_: "sast")
    monkeypatch.setattr(avit_headless, "_rule_base", lambda *_: "original rule")
    monkeypatch.setattr(
        avit_headless, "_checkout", lambda _item, _args, repo: repo.mkdir() or {"scm": "github"}
    )
    dispositions = ["FALSE POSITIVE", *revisions]
    prompts = []

    def model(_provider, _system, prompt, *_rest):
        prompts.append(prompt)
        disposition = dispositions[min(len(prompts), len(dispositions)) - 1]
        return (
            f"#### [FR-001] — Finding\n**Original finding**: {AVIT_FP}; js.rule; Semgrep; src/flagged.js:2\n"
            f"**Disposition**: {disposition}\n**Confidence**: CONFIRMED\n**Evidence**: `src/flagged.js:2` passes caller input.\n"
            "**Verified Safe Behavior**: Synthetic.\n"
        )

    def prove(*_args):
        raise sp.SemgrepError("The tuned rule still reports the false-positive location")

    monkeypatch.setattr(avit_headless, "_run_review_model", model)
    monkeypatch.setattr(avit_headless, "_prove_tuned_rule", prove)
    if readiness is not None:
        monkeypatch.setattr(avit_evidence, "assess_review", readiness)
    monkeypatch.setattr(dast, "to_pdf", lambda _md, pdf: Path(pdf).write_bytes(b"%PDF-word"))
    resolved = []
    monkeypatch.setattr(avit_resolve, "cmd_resolve", lambda call: resolved.append(call) or 0)
    return args, prompts, resolved


def test_tuning_repair_that_finds_a_true_positive_reports_it_and_keeps_the_avit_open(
    monkeypatch, capsys
):
    args, prompts, resolved = _overturn_setup(monkeypatch, ["TRUE POSITIVE"])
    assert avit_headless.run(args, "reviewer", "", "1.99") == 0
    assert len(prompts) == 2 and len(resolved) == 1
    call = resolved[0]
    assert call.skip_rule_tuning is False
    out = capsys.readouterr().out
    assert "found a TRUE POSITIVE; continuing as a true positive (the AVIT stays open)" in out
    assert "TRUE POSITIVE · PDF report ready" in out


def test_overturned_report_carries_the_disposition_history(monkeypatch):
    args, _prompts, resolved = _overturn_setup(monkeypatch, ["TRUE POSITIVE"])
    reports = []
    monkeypatch.setattr(
        avit_resolve, "cmd_resolve", lambda call: reports.append(Path(call.report).read_text()) or 0
    )
    assert avit_headless.run(args, "reviewer", "", "1.99") == 0
    assert avit_headless.verdict_for(reports[0], AVIT_FP)["disposition"] == "TRUE POSITIVE"
    assert "**Disposition history**: The first review proposed FALSE POSITIVE" in reports[0]
    assert "Rule not tuned" not in reports[0]


def test_a_later_revision_that_flips_back_to_false_positive_changes_nothing(monkeypatch, capsys):
    states = iter(
        [
            {"status": "skipped", "issues": [], "prompt": ""},
            {"status": "refine", "issues": ["Provide evidence"], "prompt": "Investigate"},
            {"status": "skipped", "issues": [], "prompt": ""},
        ]
    )
    args, prompts, resolved = _overturn_setup(
        monkeypatch,
        ["TRUE POSITIVE", "FALSE POSITIVE"],
        prepare_fix=True,
        readiness=lambda *_a: next(states),
    )
    assert avit_headless.run(args, "reviewer", "", "1.99") == 1
    assert resolved == []
    assert "The reviews disagree" in capsys.readouterr().err


def test_an_ambiguous_tuning_revision_is_reported_as_an_unverified_true_positive(
    monkeypatch, capsys
):
    # A legacy AMBIGUOUS verdict normalizes to a conservative TRUE POSITIVE, so it too keeps the AVIT open.
    args, _prompts, resolved = _overturn_setup(monkeypatch, ["AMBIGUOUS"])
    assert avit_headless.run(args, "reviewer", "", "1.99") == 0
    assert len(resolved) == 1
    assert '"unverified": true' in capsys.readouterr().out
