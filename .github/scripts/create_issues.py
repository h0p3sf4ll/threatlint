#!/usr/bin/env python3
"""
Parse an AppSec report (Markdown) and open GitHub issues for qualifying findings.

Findings are identified by the standardized heading format:
  #### [TM-NNN] — Title   (threat model)
  #### [CR-NNN] — Title   (code review)

Filters applied before creating an issue:
  - Not judged FALSE POSITIVE, with its proof, by appsec-findings-reviewer
  - Severity at or above --min-severity (default: HIGH)
  - Confidence is CONFIRMED or PLAUSIBLE (THEORETICAL skipped by default)
  - No existing open GitHub issue whose title contains the finding ID

Requires the GitHub CLI (gh) and a GH_TOKEN with issues:write permission; without GH_TOKEN / GITHUB_TOKEN, a
configured Threatlint GitHub App (threatlint github login, Issues: read & write) or `gh auth token` is used.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

SEVERITY_COLORS = {
    "severity:critical": "b91c1c",
    "severity:high": "ef4444",
    "severity:medium": "f97316",
    "severity:low": "eab308",
    "severity:info": "6b7280",
}

# The rule of ci/gitlab_mr_comment.py and ci/bitbucket_pr_comment.py, extended to HTML character references; this
# script runs standalone, so it keeps its own copy (post_pr_comment.py has the same lines).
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


DISPOSITION_RE = re.compile(r"(?m)^\*\*Disposition\*\*:[ \t]*(.*?)[ \t]*$")
SAFE_BEHAVIOR_RE = re.compile(
    r"(?m)^ {0,3}(?:[-*+][ \t]+)?\*\*Verified Safe Behavior(?:\*\*:|:\*\*)"
)


def false_positive(finding_id, block):
    """Whether appsec-findings-reviewer (FR-NNN) judged this finding a false positive and said why.

    Only its one verdict line counts, with the proof its report format requires. A second verdict, one
    in another agent's report, or one without the proof leaves the finding open. gate_report.py has
    the same lines.
    """
    return (
        finding_id.startswith("FR-")
        and DISPOSITION_RE.findall(block) == ["FALSE POSITIVE"]
        and SAFE_BEHAVIOR_RE.search(block) is not None
    )


def extract_findings(report_path):
    # Read leniently, as the comment posters do: a stray byte becomes U+FFFD instead of a traceback.
    with open(report_path, encoding="utf-8", errors="replace") as f:
        content = f.read()

    findings = []

    # Split on finding headings; keep the heading in the block
    # Any capital-letter ID prefix, as gate_report.py reads, so a finding that fails the gate is filed.
    heading_re = re.compile(r"(?m)^#{4}\s+\[([A-Z][A-Z0-9]*-\d+)\]\s+[—\-–—]+\s+(.+)$")
    positions = [(m.start(), m.group(1), m.group(2).strip()) for m in heading_re.finditer(content)]

    for i, (start, fid, title) in enumerate(positions):
        end = positions[i + 1][0] if i + 1 < len(positions) else len(content)
        block = content[start:end].strip()
        if false_positive(fid, block):
            continue

        sev_m = re.search(r"\*\*Severity\*\*[:\s]+([A-Z]+)", block)
        conf_m = re.search(r"\*\*Confidence\*\*[:\s]+([A-Z]+)", block)

        findings.append(
            {
                "id": fid,
                "title": title,
                "severity": sev_m.group(1) if sev_m else "UNKNOWN",
                "confidence": conf_m.group(1) if conf_m else "UNKNOWN",
                "body": block,
            }
        )

    return findings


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


_TOKEN = None


def gh(*args):
    global _TOKEN
    if _TOKEN is None:
        _TOKEN = github_token()
    env = {**os.environ, "GH_TOKEN": _TOKEN} if _TOKEN else None
    result = subprocess.run(["gh", *args], capture_output=True, text=True, env=env)
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def ensure_label(name, color, description=""):
    code, out, _ = gh("label", "list", "--json", "name")
    if code != 0:
        return
    existing = {l["name"] for l in json.loads(out or "[]")}
    if name not in existing:
        gh("label", "create", name, "--color", color, "--description", description)


def issue_already_open(finding_id):
    code, out, _ = gh(
        "issue",
        "list",
        "--search",
        f'"{finding_id}" in:title',
        "--label",
        "security",
        "--state",
        "open",
        "--json",
        "number",
    )
    if code != 0:
        return False
    return len(json.loads(out or "[]")) > 0


def create_issue(finding, pr_number="", run_url=""):
    # The title and body come from a model's report: no name in them may notify anyone.
    finding = {
        **finding,
        "title": neutralize(finding["title"]),
        "body": neutralize(finding["body"]),
    }
    title = f"[{finding['severity']}] {finding['id']}: {finding['title']}"

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    meta_rows = [
        f"| **Severity** | {finding['severity']} |",
        f"| **Confidence** | {finding['confidence']} |",
        f"| **Date** | {date_str} |",
    ]
    if pr_number:
        meta_rows.append(f"| **Detected in** | PR #{pr_number} |")
    if run_url:
        meta_rows.append(f"| **Workflow run** | [Actions run]({run_url}) |")

    meta_table = "| | |\n|---|---|\n" + "\n".join(meta_rows)

    body = f"## {finding['id']}: {finding['title']}\n\n{meta_table}\n\n---\n\n{finding['body']}"

    sev_label = f"severity:{finding['severity'].lower()}"
    ensure_label("security", "e11d48", "Security finding from threatlint")
    ensure_label(sev_label, SEVERITY_COLORS.get(sev_label, "6b7280"))

    code, out, err = gh(
        "issue",
        "create",
        "--title",
        title,
        "--body",
        body,
        "--label",
        f"security,{sev_label}",
    )
    if code == 0:
        print(f"  Created: {out}")
        return True
    print(f"  Failed ({finding['id']}): {err}", file=sys.stderr)
    return False


def main():
    parser = argparse.ArgumentParser(description="Create GitHub issues from AppSec report findings")
    parser.add_argument("--report", required=True, help="Path to the Markdown report")
    parser.add_argument("--pr", default="", help="PR number (optional)")
    parser.add_argument("--run-url", default="", help="Workflow run URL (optional)")
    parser.add_argument(
        "--min-severity",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Minimum severity to file as issue (default: HIGH)",
    )
    parser.add_argument(
        "--include-theoretical",
        action="store_true",
        help="Also file issues for THEORETICAL confidence findings",
    )
    args = parser.parse_args()

    min_rank = SEVERITY_RANK.get(args.min_severity, 4)

    findings = extract_findings(args.report)
    print(f"Parsed {len(findings)} finding(s) from report.")

    created = skipped = 0
    for f in findings:
        rank = SEVERITY_RANK.get(f["severity"], 0)
        if rank < min_rank:
            print(f"  Skip {f['id']} — {f['severity']} below {args.min_severity} threshold")
            skipped += 1
            continue

        if not args.include_theoretical and f["confidence"] == "THEORETICAL":
            print(f"  Skip {f['id']} — THEORETICAL confidence")
            skipped += 1
            continue

        if issue_already_open(f["id"]):
            print(f"  Skip {f['id']} — open issue already exists")
            skipped += 1
            continue

        print(f"  Filing {f['id']} ({f['severity']} / {f['confidence']}) ...")
        if create_issue(f, pr_number=args.pr, run_url=args.run_url):
            created += 1

    print(f"\nResult: {created} issue(s) created, {skipped} skipped.")
    if created == 0 and skipped == 0:
        print("No qualifying findings found in report.")


if __name__ == "__main__":
    main()
