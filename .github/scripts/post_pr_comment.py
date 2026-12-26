#!/usr/bin/env python3
"""
Post a security review summary as a comment on a GitHub pull request.

Usage:
    GH_TOKEN=... python post_pr_comment.py \
        --report /tmp/appsec-report.md \
        --pr 42 \
        --run-url https://github.com/org/repo/actions/runs/123

Without GH_TOKEN / GITHUB_TOKEN, a configured Threatlint GitHub App (threatlint github login) or `gh auth token` is used.
"""

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")


# threatlint_chat.py locates the latest report comment on a PR by this hidden marker.
REPORT_MARKER = "<!-- threatlint:report -->"

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFORMATIONAL"]

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "INFO": "⚪",
    "INFORMATIONAL": "⚪",
}

MERGE_REC_STYLE = {
    "BLOCK": "🚫 **BLOCK**",
    "MERGE WITH ACTION": "⚠️ **MERGE WITH ACTION**",
    "MERGE": "✅ **MERGE**",
}

# An architecture review's headline: **Decision**: APPROVED | APPROVED WITH CONDITIONS | CHANGES REQUIRED
DECISION_STYLE = {
    "CHANGES REQUIRED": "🚫 **CHANGES REQUIRED**",
    "APPROVED WITH CONDITIONS": "⚠️ **APPROVED WITH CONDITIONS**",
    "APPROVED": "✅ **APPROVED**",
}


DEFAULT_REPORT_TYPE = "code-review"

# The agent a report names in its header (**Reviewed by**: appsec-...) decides its type, so a finding ID it only
# cites, such as a prior threat model's [TM-004] in an architecture review, does not.
AGENT_REPORT_TYPES = {
    "appsec-threat-modeler": "threat-model",
    "appsec-architecture-reviewer": "architecture-review",
    "appsec-code-reviewer": DEFAULT_REPORT_TYPE,
    "appsec-dependency-auditor": "dependency-audit",
    "appsec-secrets-scanner": "secrets-scan",
    "appsec-iac-reviewer": "iac-review",
    "appsec-cicd-auditor": "cicd-audit",
    "appsec-api-security-reviewer": "api-security",
    "appsec-auth-reviewer": "auth-review",
}
# Without that line, the report's title: "# Threat Model: <repo>" or "# AppSec Architecture Review: <repo>".
TITLE_REPORT_TYPES = (
    (re.compile(r"(?:AppSec\s+)?Architecture Review\b"), "architecture-review"),
    (re.compile(r"(?:AppSec\s+)?Threat Model\b"), "threat-model"),
)


def _field(name):
    """A bold field at the start of a line, **Name**: or **Name:**, with an optional bold value after it."""
    return rf"^\*\*{name}(?:\*\*:|:\*\*)[ \t]*\**"


# The rule of ci/gitlab_mr_comment.py and ci/bitbucket_pr_comment.py, extended to HTML character references; this
# script runs standalone, so it keeps its own copy (create_issues.py has the same lines).
# GitHub decodes a reference before it looks for mentions, so an "@" written as one (&#64; &#x40; &commat;, with or
# without leading zeros, a numeric one also without its semicolon) counts as an "@", and a reference after an "@"
# may spell the name (@&#97;lice). A numeric reference that runs on into more digits is another character.
# Markdown drops the backslash of an escaped punctuation character, so an "@" before a backslash escape of a name's
# first character counts too (@\_alice is drawn @_alice). GitHub names start with a letter or digit, which no escape
# produces; the four posters keep one rule for GitLab's and Bitbucket's names, which may start with "_".
# A name that starts with "." or "-" counts too (@.name, @-name), escaped or not (@\.name is drawn @.name).
_MENTION = re.compile(
    r"(?:@|&#0*64(?![0-9]);?|&#[xX]0*40(?![0-9A-Fa-f]);?|&commat;)(?=[A-Za-z0-9_.&-]|\\[_.-])"
)

# Markdown and HTML images load as soon as a comment is viewed, so "![" and "<img" (any case) get a zero-width
# space after the "!" or "<" and nothing loads without a click. Links, autolinks and bare URLs stay clickable.
# Code spans and fences get it too. The four posters keep the same rule.
_IMAGE = re.compile(r"!(?=\[)|<(?=(?i:img))")


def neutralize(markdown):
    """Stop report text from notifying anyone: every "@" before a name gets a zero-width space (@name, @org/team).

    An "@" written as an HTML character reference, or followed by one, gets it too (&#64;name, @&#97;lice), and so
    does an "@" before a backslash-escaped underscore, which Markdown draws as "@_name".
    Code spans and fences get it too, so a span or fence the report fakes or leaves open cannot shield a mention.
    An image ("![", "<img") gets a zero-width space too, so it does not load without a click.
    """
    text = _MENTION.sub(lambda match: match.group(0) + "\u200b", markdown)
    return _IMAGE.sub(lambda match: match.group(0) + "\u200b", text)


@dataclass
class Summary:
    report_type: str = DEFAULT_REPORT_TYPE
    risk_level: str = "UNKNOWN"
    merge_recommendation: str = ""
    decision: str = ""
    findings_by_severity: dict = field(default_factory=dict)
    top_issues: list = field(default_factory=list)


def _detect_report_type(report_text):
    m = re.search(_field("Reviewed by") + r"`?(appsec-[a-z-]+)", report_text, re.M)
    if m and m.group(1) in AGENT_REPORT_TYPES:
        return AGENT_REPORT_TYPES[m.group(1)]
    title = re.search(r"^#[ \t]+(.*)$", report_text, re.M)
    for pattern, report_type in TITLE_REPORT_TYPES:
        if title and pattern.match(title.group(1)):
            return report_type
    for prefix, report_type in [
        ("[TM-", "threat-model"),
        ("[SA-", "architecture-review"),
        ("[DA-", "dependency-audit"),
        ("[SS-", "secrets-scan"),
        ("[IC-", "iac-review"),
        ("[CI-", "cicd-audit"),
        ("[AR-", "api-security"),
        ("[AU-", "auth-review"),
        ("[CR-", DEFAULT_REPORT_TYPE),
    ]:
        if prefix in report_text:
            return report_type
    return DEFAULT_REPORT_TYPE


def extract_summary(report_text):
    """Parse the executive summary section of a threatlint report."""
    summary = Summary(report_type=_detect_report_type(report_text))

    # Threat models and architecture reviews state the risk as a field (**Overall risk**: HIGH — ...), and it wins
    # over a bold severity elsewhere in the report. Other reports put it in bold: Risk level / Change Risk Level.
    m = re.search(
        _field("Overall risk") + r"(CRITICAL|HIGH|MEDIUM|LOW)\b", report_text, re.M | re.I
    )
    if not m:
        m = re.search(
            r"\*\*(CRITICAL|HIGH|MEDIUM|LOW|CLEAN)\*\*\s*(?:/\s*\*\*(CRITICAL|HIGH|MEDIUM|LOW|CLEAN)\*\*\s*)*\n",
            report_text,
        )
    if m:
        summary.risk_level = m.group(1).upper()

    # Merge recommendation
    m = re.search(r"\*\*(BLOCK|MERGE WITH ACTION|MERGE)\*\*", report_text)
    if m:
        summary.merge_recommendation = m.group(1)

    # Architecture decision
    m = re.search(
        _field("Decision") + r"(CHANGES REQUIRED|APPROVED WITH CONDITIONS|APPROVED)\b",
        report_text,
        re.M | re.I,
    )
    if m:
        summary.decision = m.group(1).upper()

    # Finding summary table
    table_pattern = re.compile(
        r"\|\s*(Critical|High|Medium|Low|Informational)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|",
        re.IGNORECASE,
    )
    for row in table_pattern.finditer(report_text):
        sev = row.group(1).upper()
        count = int(row.group(2))
        if count > 0:
            summary.findings_by_severity[sev] = {
                "total": count,
                "confirmed": int(row.group(3)),
                "plausible": int(row.group(4)),
                "theoretical": int(row.group(5)),
            }

    # Top issues (bullet points under ### Top Issues or ### Top Immediate Actions)
    top_section = re.search(
        r"### Top (?:Issues|Immediate Actions)\n+(.*?)(?=\n###|\Z)", report_text, re.DOTALL
    )
    if top_section:
        for line in top_section.group(1).strip().split("\n"):
            m = re.match(r"\s*[-*]\s*\*\*(\[(?:TM|CR|DA|IC|CI|AR|AU|SS)-\d+\])\*\*\s*(.*)", line)
            if m:
                summary.top_issues.append({"id": m.group(1), "detail": m.group(2).strip()})
    else:
        # The Finding Review layout: the Priority Actions table of | P1 | TM-001 | required action | ... in Tier 1.
        # Only that table: the Remediation Roadmap in Tier 3 has rows of the same shape for every finding.
        # The label may be a bold field or a heading, with prose lines before the table.
        table = re.search(
            r"^(?:#{2,6}[ \t]+Priority Actions\b|\*\*Priority Actions(?:\*\*|:\*\*))[^\n]*\n"
            r"(?:(?![ \t]*\||[ \t]{0,3}#)[^\n]*\n)*?((?:[ \t]*\|[^\n]*(?:\n|\Z))+)",
            report_text,
            re.M | re.I,
        )
        for m in re.finditer(
            r"^[ \t]*\|\s*P\d+\s*\|\s*\[?((?:TM|SA)-\d+)\]?\s*\|\s*([^|\n]+?)\s*\|",
            table.group(1) if table else "",
            re.M,
        ):
            summary.top_issues.append({"id": f"[{m.group(1)}]", "detail": m.group(2)})

    return summary


def build_comment(summary, run_url):
    lines = [REPORT_MARKER]
    risk = summary.risk_level
    emoji = SEVERITY_EMOJI.get(risk, "⚪")

    report_type_label = {
        "threat-model": "Threat Model",
        "architecture-review": "Architecture Review",
        DEFAULT_REPORT_TYPE: "Code Review",
        "dependency-audit": "Dependency Audit",
        "secrets-scan": "Secrets Scan",
        "iac-review": "IaC Review",
        "cicd-audit": "CI/CD Audit",
        "api-security": "API Security Review",
        "auth-review": "Auth Review",
    }.get(summary.report_type, "Security Review")
    lines.append(f"## {emoji} AppSec {report_type_label}: **{risk}**")
    lines.append("")

    if summary.decision:
        lines.append(f"**Architecture decision**: {DECISION_STYLE[summary.decision]}")
        lines.append("")

    if summary.merge_recommendation:
        rec = summary.merge_recommendation
        lines.append(f"**Merge recommendation**: {MERGE_REC_STYLE.get(rec, rec)}")
        lines.append("")

    # Findings table
    findings = summary.findings_by_severity
    if findings:
        lines.append("| Severity | Total | Confirmed | Plausible | Theoretical |")
        lines.append("|----------|-------|-----------|-----------|-------------|")
        for sev in SEVERITY_ORDER:
            if sev in findings:
                f = findings[sev]
                em = SEVERITY_EMOJI.get(sev, "")
                lines.append(
                    f"| {em} {sev.title()} | {f['total']} | {f['confirmed']} | {f['plausible']} | {f['theoretical']} |"
                )
        lines.append("")

    # Top issues
    if summary.top_issues:
        lines.append("**Top issues:**")
        for issue in summary.top_issues[:5]:
            # The detail is a model's report text: no name in it may notify anyone.
            lines.append(f"- **{issue['id']}** {neutralize(issue['detail'])}")
        lines.append("")

    lines.append(f"[View full report in workflow run]({run_url})")
    lines.append("")
    lines.append(
        "💬 Ask about these findings: comment `/threatlint <question>` (for example `/threatlint suggest a fix for the top issue`)."
    )
    lines.append("")
    lines.append("<sub>Generated by [threatlint](https://github.com/Threatlint/threatlint)</sub>")

    return "\n".join(lines)


def github_token():
    """GH_TOKEN / GITHUB_TOKEN; when neither is set, a Threatlint GitHub App installation token (when threatlint is
    installed and an App is configured in ~/.threatlint/github-app.json), then `gh auth token`. Never printed."""
    for name in ("GH_TOKEN", "GITHUB_TOKEN"):
        if os.environ.get(name):
            return os.environ[name]
    try:
        from threatlint import github_app
    except ImportError:
        github_app = None
    if github_app is not None and github_app.configured():
        try:
            return github_app.installation_token()
        except github_app.GitHubAppError as exc:
            print(
                f"WARNING: GitHub App token unavailable ({exc}); trying `gh auth token`",
                file=sys.stderr,
            )
    try:
        result = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def warn(message):
    """A warning that never fails the job: an annotation on GitHub Actions, and on stderr."""
    message = " ".join(str(message).split())
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::warning::{message}", flush=True)
    print(f"WARNING: {message}", file=sys.stderr)


def post_comment(pr_number, comment_body):
    """Post the comment. A comment is a convenience: a failed post warns and never fails the job,
    as in ci/gitlab_mr_comment.py and ci/bitbucket_pr_comment.py; only the gate decides the result."""
    token = github_token()
    if not token:
        warn(
            "Skipping the PR comment: set GH_TOKEN or GITHUB_TOKEN, run `threatlint github login` "
            "(GitHub App), or `gh auth login`."
        )
        return False

    try:
        result = subprocess.run(
            ["gh", "pr", "comment", str(pr_number), "--body", comment_body],
            capture_output=True,
            text=True,
            env={**os.environ, "GH_TOKEN": token},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        warn(f"Could not post the PR comment: {type(exc).__name__}")
        return False
    if result.returncode != 0:
        warn(
            f"Could not post the PR comment (gh exit {result.returncode}); check that the token "
            f"has pull-requests: write. {result.stderr}"
        )
        return False
    print(f"PR comment posted to PR #{pr_number}.", flush=True)
    return True


def main():
    parser = argparse.ArgumentParser(description="Post AppSec summary as PR comment")
    parser.add_argument("--report", required=True, help="Path to Markdown report")
    parser.add_argument("--pr", required=True, type=int, help="Pull request number")
    parser.add_argument("--run-url", required=True, help="GitHub Actions run URL")
    args = parser.parse_args()

    # Read leniently, as the other posters do: a stray byte becomes U+FFFD instead of a traceback.
    try:
        with open(args.report, encoding="utf-8", errors="replace") as f:
            report_text = f.read()
    except OSError as e:
        warn(f"No readable report; skipping the PR comment ({e.strerror or e}).")
        return

    summary = extract_summary(report_text)
    comment = build_comment(summary, args.run_url)
    post_comment(args.pr, comment)


if __name__ == "__main__":
    main()
