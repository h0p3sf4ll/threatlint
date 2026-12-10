#!/usr/bin/env python3
"""Post the executive tier of a Threatlint report as a Bitbucket Cloud pull request comment.

Runs inside Bitbucket Pipelines on a pull-request build. Needs a repository (or workspace) access token with
Pull requests: Write in a secured variable, BITBUCKET_ACCESS_TOKEN by default. Skips quietly outside a PR build.

    python3 ci/bitbucket_pr_comment.py --report threatlint-reports/threatlint-appsec-code-reviewer.md --agent appsec-code-reviewer
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.bitbucket.org/2.0"
MAX_REPORT = 4 * 30000  # characters of the report read; the executive tier keeps 30000 of them
_SLUG = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
SECRET_VARIABLES = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "BITBUCKET_ACCESS_TOKEN",
    "THREATLINT_CLONE_TOKEN",
)
# Bitbucket draws an HTML character reference as the character, so an "@" written as one (&#64; &#x40; &commat;, with
# or without leading zeros, a numeric one also without its semicolon) counts as an "@", and a reference after an "@"
# may spell the name or the id (@&#97;lice, @&#123;id}). A numeric reference that runs on into more digits is another
# character. Markdown drops the backslash of an escaped punctuation character, so an "@" before a backslash escape of
# a name's or id's first character counts too: Bitbucket names may start with "_" and an account id starts with "{"
# (@\_alice is drawn @_alice, @\{id} is drawn @{id}). The other three posters keep the same rule.
# A name that starts with "." or "-" counts too (@.name, @-name), escaped or not (@\.name is drawn @.name).
_MENTION = re.compile(
    r"(?:@|&#0*64(?![0-9]);?|&#[xX]0*40(?![0-9A-Fa-f]);?|&commat;)(?=[A-Za-z0-9_{.&-]|\\[_{.-])"
)

# Markdown and HTML images load as soon as a comment is viewed, so "![" and "<img" (any case) get a zero-width
# space after the "!" or "<" and nothing loads without a click. Links, autolinks and bare URLs stay clickable.
# Code spans and fences get it too. The four posters keep the same rule.
_IMAGE = re.compile(r"!(?=\[)|<(?=(?i:img))")


def neutralize(markdown: str) -> str:
    """Stop report text from notifying anyone: every "@" gets a zero-width space (@name, @{id}).

    An "@" written as an HTML character reference, or followed by one, gets it too (&#64;name, @&#97;lice), and so
    does an "@" before a backslash-escaped underscore or brace, which Markdown draws as "@_name" or "@{id}".
    Code fences get it too, so a fence the report fakes or leaves open cannot shield a mention.
    An image ("![", "<img") gets a zero-width space too, so it does not load without a click.
    """
    text = _MENTION.sub(lambda match: match.group(0) + "\u200b", markdown)
    return _IMAGE.sub(lambda match: match.group(0) + "\u200b", text)


def redact(text: str, environ=os.environ, names=SECRET_VARIABLES) -> str:
    """Replace the values of known credential variables, in case a prompt-injected agent echoed one into the report."""
    for name in names:
        value = environ.get(name, "")
        if len(value) >= 8:
            text = text.replace(value, f"[REDACTED {name}]")
    return text


def body_for(
    report: str, agent: str, run_url: str, environ=os.environ, names=SECRET_VARIABLES
) -> str:
    # Executive tier only; the full report stays in the pipeline artifact.
    # Redact before the cut, so a credential that crosses it cannot survive as a prefix.
    report = redact(report, environ, names)
    summary = re.split(
        r"(?:^|\n) {0,3}#{1,6}[ \t]+.*(?i:TIER 2)|\n#{1,2} Technical", report, maxsplit=1
    )[0][:30000]
    summary = neutralize(summary)
    return (
        f"<!-- threatlint:report agent={agent} -->\n## Threatlint · {agent}\n\n{summary}\n\n---\n"
        f"[Full report and SARIF]({run_url}) · Proposed fixes are advisory and NOT APPLIED."
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect: urllib would resend the Authorization header to wherever it points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib hook
        return None


def _urlopen(request, timeout):
    # A 3xx then reaches main as the HTTPError it already reports; the response body is never read.
    return urllib.request.build_opener(_NoRedirect()).open(request, timeout=timeout)  # noqa: S310 - fixed Bitbucket API host


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--report", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--token-variable", default="BITBUCKET_ACCESS_TOKEN")
    args = parser.parse_args(argv)
    pr_id = os.environ.get("BITBUCKET_PR_ID", "")
    workspace, slug = (
        os.environ.get("BITBUCKET_WORKSPACE", ""),
        os.environ.get("BITBUCKET_REPO_SLUG", ""),
    )
    token = os.environ.get(args.token_variable, "")
    if not pr_id.isdigit():
        print("Not a pull request build; skipping the PR comment.")
        return 0
    if not (_SLUG.fullmatch(workspace) and _SLUG.fullmatch(slug)):
        print(
            "Bitbucket workspace or repository variables are missing; skipping the PR comment.",
            file=sys.stderr,
        )
        return 0
    if not token:
        print(
            f"{args.token_variable} is not set; skipping the PR comment. Add a repository access token with Pull requests: Write.",
            file=sys.stderr,
        )
        return 0
    try:
        with open(args.report, encoding="utf-8", errors="replace") as handle:
            report = handle.read(MAX_REPORT)
    except OSError:
        print("No report; skipping the PR comment.")
        return 0
    run_url = (
        f"https://bitbucket.org/{workspace}/{slug}/pipelines/results/{os.environ.get('BITBUCKET_BUILD_NUMBER', '')}"
        if os.environ.get("BITBUCKET_BUILD_NUMBER", "").isdigit()
        else f"https://bitbucket.org/{workspace}/{slug}/pipelines"
    )
    url = f"{API}/repositories/{urllib.parse.quote(workspace)}/{urllib.parse.quote(slug)}/pullrequests/{pr_id}/comments"
    request = urllib.request.Request(
        url,
        method="POST",
        data=json.dumps(
            {
                "content": {
                    "raw": body_for(
                        report,
                        args.agent,
                        run_url,
                        os.environ,
                        SECRET_VARIABLES + (args.token_variable,),
                    )
                }
            }
        ).encode(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with _urlopen(request, timeout=30) as response:
            print(f"PR comment posted (HTTP {response.status}).")
    except urllib.error.HTTPError as exc:
        print(
            f"Bitbucket refused the PR comment (HTTP {exc.code}); check the token's Pull requests: Write permission.",
            file=sys.stderr,
        )
    except urllib.error.URLError as exc:
        print(f"Could not reach Bitbucket to post the PR comment: {exc.reason}", file=sys.stderr)
    except (ValueError, OSError, http.client.HTTPException) as exc:
        print(f"Could not post the PR comment: {type(exc).__name__}", file=sys.stderr)
    return 0  # A comment is a convenience; it never fails the build.


if __name__ == "__main__":
    sys.exit(main())
