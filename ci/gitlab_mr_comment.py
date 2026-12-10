#!/usr/bin/env python3
"""Create or update one Threatlint note on a GitLab merge request with the executive tier of a report.

Runs inside a GitLab CI/CD merge-request pipeline. Needs a project access token with the `api` scope and the
Reporter role in a masked CI/CD variable, THREATLINT_GITLAB_TOKEN by default (CI_JOB_TOKEN cannot write notes).
Skips quietly outside a merge-request pipeline or without a token, and never fails the build.

    python3 ci/gitlab_mr_comment.py --report threatlint-reports/threatlint-appsec-code-reviewer.md --agent appsec-code-reviewer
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

MAX_SUMMARY = (
    30000  # characters of the executive tier kept in the note; the full report is an artifact
)
MAX_RESPONSE = 5 * 1024 * 1024
PER_PAGE, MAX_PAGES = 100, 10
SECRET_VARIABLES = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "CI_JOB_TOKEN",
    "THREATLINT_GITLAB_TOKEN",
)
_AGENT = re.compile(r"^appsec-[a-z0-9-]{2,60}$")
_FENCE = re.compile(r"^ {0,3}(```|~~~)")
_SLASH_LINE = re.compile(r"^(\s*)/")
# GitLab draws an HTML character reference as the character, so an "@" written as one (&#64; &#x40; &commat;, with
# or without leading zeros, a numeric one also without its semicolon) counts as an "@", and a reference after an "@"
# may spell the name (@&#97;lice). A numeric reference that runs on into more digits is another character.
# Markdown drops the backslash of an escaped punctuation character, so an "@" before a backslash escape of a name's
# first character counts too: GitLab user and group paths may start with "_" (@\_alice is drawn @_alice). The other
# three posters keep the same rule.
# A name that starts with "." or "-" counts too (@.name, @-name), escaped or not (@\.name is drawn @.name).
_MENTION = re.compile(
    r"(?:@|&#0*64(?![0-9]);?|&#[xX]0*40(?![0-9A-Fa-f]);?|&commat;)(?=[A-Za-z0-9_.&-]|\\[_.-])"
)

# Markdown and HTML images load as soon as a comment is viewed, so "![" and "<img" (any case) get a zero-width
# space after the "!" or "<" and nothing loads without a click. Links, autolinks and bare URLs stay clickable.
# Code spans and fences get it too. The four posters keep the same rule.
_IMAGE = re.compile(r"!(?=\[)|<(?=(?i:img))")


def marker_for(agent: str) -> str:
    return f"<!-- threatlint:report agent={agent} -->"


def neutralize(markdown: str) -> str:
    """Stop report text from acting in GitLab: no quick actions (/merge, /approve, ...) and no @mentions.

    Outside code fences a leading slash is backslash-escaped (renders as "/"). Inside fences it gets a zero-width space
    instead, so code stays readable. Either way no line starts with "/", even if GitLab's own fence detection disagrees
    with ours. For the same reason every "@" gets a zero-width space, in fences too, also an "@" written as an HTML
    character reference or followed by one (&#64;name, @&#97;lice), and an "@" before a backslash-escaped underscore,
    which Markdown draws as "@_name". An image ("![", "<img") gets a zero-width space too, so it does not
    load without a click.
    """
    lines, fenced = [], False
    for line in markdown.split("\n"):
        if _FENCE.match(line):
            fenced = not fenced
            lines.append(line)
        elif fenced:
            lines.append(_SLASH_LINE.sub(lambda m: m.group(1) + "\u200b/", line, count=1))
        else:
            lines.append(_SLASH_LINE.sub(lambda m: m.group(1) + "\\/", line, count=1))
    text = _MENTION.sub(lambda match: match.group(0) + "\u200b", "\n".join(lines))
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
    # Executive tier only; the full report and SARIF stay in the job artifacts.
    # Redact before the cut, so a credential that crosses it cannot survive as a prefix.
    report = redact(report, environ, names)
    summary = re.split(
        r"(?:^|\n) {0,3}#{1,6}[ \t]+.*(?i:TIER 2)|\n#{1,2} Technical", report, maxsplit=1
    )[0][:MAX_SUMMARY]
    summary = neutralize(summary)
    link = f"[Full report and SARIF]({run_url}) · " if run_url else ""
    return (
        f"{marker_for(agent)}\n## Threatlint · {agent}\n\n{summary}\n\n---\n"
        f"{link}Proposed fixes are advisory and NOT APPLIED."
    )


def api_base(url: str) -> str | None:
    """Return the API URL when it is a plain https URL (no credentials, query or fragment), else None."""
    parsed = urllib.parse.urlsplit(url.strip())
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or "@" in parsed.netloc
        or parsed.query
        or parsed.fragment
    ):
        return None
    return url.strip().rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: urllib would resend the PRIVATE-TOKEN header to wherever the redirect points."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib hook
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _urlopen(request, timeout):
    return _OPENER.open(request, timeout=timeout)  # noqa: S310 - https-only API URL checked in main()


class GitLab:
    def __init__(self, api: str, project_id: str, mr_iid: str, token: str):
        self.notes = f"{api}/projects/{urllib.parse.quote(project_id, safe='')}/merge_requests/{mr_iid}/notes"
        self.user = f"{api}/user"
        self._token = token

    def call(self, method: str, url: str, payload=None):
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"PRIVATE-TOKEN": self._token, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        with _urlopen(request, timeout=30) as response:
            raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError("GitLab response too large")
        return json.loads(raw.decode("utf-8")) if raw.strip() else None

    def current_user_id(self):
        try:
            user = self.call("GET", self.user)
        except (urllib.error.URLError, ValueError, OSError):
            return None
        return user.get("id") if isinstance(user, dict) else None

    def find_note(self, marker: str, author_id):
        for page in range(1, MAX_PAGES + 1):
            notes = self.call(
                "GET", f"{self.notes}?sort=asc&order_by=created_at&per_page={PER_PAGE}&page={page}"
            )
            if not isinstance(notes, list):
                return None
            for note in notes:
                if (
                    not isinstance(note, dict)
                    or note.get("system")
                    or not str(note.get("body", "")).startswith(marker)
                ):
                    continue
                author = note.get("author")
                if (
                    author_id is not None
                    and (author.get("id") if isinstance(author, dict) else None) != author_id
                ):
                    continue
                if isinstance(note.get("id"), int):
                    return note["id"]
            if len(notes) < PER_PAGE:
                return None
        return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--report", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--token-variable", default="THREATLINT_GITLAB_TOKEN")
    args = parser.parse_args(argv)
    env = os.environ
    mr_iid, project_id = env.get("CI_MERGE_REQUEST_IID", ""), env.get("CI_PROJECT_ID", "")
    token = env.get(args.token_variable, "")
    if not mr_iid.isdigit():
        print("Not a merge request pipeline; skipping the MR comment.")
        return 0
    if not _AGENT.fullmatch(args.agent):
        print("Invalid agent ID; skipping the MR comment.", file=sys.stderr)
        return 0
    if not project_id.isdigit():
        print("CI_PROJECT_ID is missing; skipping the MR comment.", file=sys.stderr)
        return 0
    if not token:
        print(
            f"{args.token_variable} is not set; skipping the MR comment. Add a project access token with the api scope "
            "and the Reporter role as a masked CI/CD variable.",
            file=sys.stderr,
        )
        return 0
    api = api_base(env.get("CI_API_V4_URL", ""))
    if not api:
        print(
            "CI_API_V4_URL is not an https URL; refusing to send the token. Skipping the MR comment.",
            file=sys.stderr,
        )
        return 0
    try:
        with open(args.report, encoding="utf-8", errors="replace") as handle:
            report = handle.read(4 * MAX_SUMMARY)
    except OSError:
        print("No report; skipping the MR comment.")
        return 0
    run_url = env.get("CI_JOB_URL") or env.get("CI_PIPELINE_URL") or ""
    run_url = (
        run_url
        if run_url.startswith(("https://", "http://")) and not re.search(r"[\s()<>]", run_url)
        else ""
    )
    body = body_for(report, args.agent, run_url, env, SECRET_VARIABLES + (args.token_variable,))
    gitlab = GitLab(api, project_id, mr_iid, token)
    try:
        note_id = gitlab.find_note(marker_for(args.agent), gitlab.current_user_id())
        if note_id is not None:
            try:
                gitlab.call("PUT", f"{gitlab.notes}/{note_id}", {"body": body})
                print(f"MR comment updated (note {note_id}).")
                return 0
            except urllib.error.HTTPError as exc:
                if exc.code not in (403, 404):
                    raise
                print(
                    f"Could not update note {note_id} (HTTP {exc.code}); adding a new one.",
                    file=sys.stderr,
                )
        created = gitlab.call("POST", gitlab.notes, {"body": body})
        note = created.get("id") if isinstance(created, dict) else None
        print(f"MR comment posted (note {note}).")
    except urllib.error.HTTPError as exc:
        print(
            f"GitLab refused the MR comment (HTTP {exc.code}); check the token's api scope, Reporter role and expiry.",
            file=sys.stderr,
        )
    except urllib.error.URLError as exc:
        print(f"Could not reach GitLab to post the MR comment: {exc.reason}", file=sys.stderr)
    except (ValueError, OSError, http.client.HTTPException) as exc:
        print(f"Could not post the MR comment: {type(exc).__name__}", file=sys.stderr)
    return 0  # A comment is a convenience; it never fails the build.


if __name__ == "__main__":
    sys.exit(main())
