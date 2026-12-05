"""Feature: the comment posters turn report text into the same bytes until a reviewed change says so.

ci/gitlab_mr_comment.py, ci/bitbucket_pr_comment.py, .github/scripts/post_pr_comment.py and
.github/scripts/create_issues.py put model-written report text where people are notified. These
scenarios record, byte for byte, what each poster does to a generated, closed corpus:

- every form of the at-sign (and two references that only look like one) before every kind of
  next character, in every position (alone, in a line, in a fence, in a fence left open, in a
  code span);
- GitLab's quick-action lines, links, images and HTML;
- the cut of the executive tier and the redaction of credential values, for the two posters that
  build a whole body;
- the requests main() sends and the lines it prints, through a fake opener, for every skip,
  success and failure branch.

A mutation table removes each alternative of the rules in memory, on a freshly imported copy of
the poster, and checks that at least one recorded row changes, so the corpus is shown to notice
every part of every rule. Nothing reaches a network, a model or a real credential.

After a reviewed change of behaviour, regenerate the goldens and review the diff:

    THREATLINT_UPDATE_COMMENT_GOLDENS=1 PYTHONPATH=src py -3 -m pytest -q -p no:cacheprovider \
        tests/test_comment_posters_golden.py
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import importlib.util
import inspect
import io
import json
import os
import re
import textwrap
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
GOLDENS = ROOT / "tests" / "fixtures" / "comment-posters-goldens.json"
UPDATE = os.environ.get("THREATLINT_UPDATE_COMMENT_GOLDENS") == "1"
REGENERATE = (
    "If this change of behaviour is reviewed, regenerate the goldens and review the diff:\n"
    "  THREATLINT_UPDATE_COMMENT_GOLDENS=1 PYTHONPATH=src py -3 -m pytest -q -p no:cacheprovider "
    "tests/test_comment_posters_golden.py"
)

# The closed table of posters that put report text in front of people.
POSTERS = {
    "gitlab": ROOT / "ci" / "gitlab_mr_comment.py",
    "bitbucket": ROOT / "ci" / "bitbucket_pr_comment.py",
    "github-comment": ROOT / ".github" / "scripts" / "post_pr_comment.py",
    "github-issues": ROOT / ".github" / "scripts" / "create_issues.py",
}
BODY_POSTERS = ("gitlab", "bitbucket")
AGENT = "appsec-code-reviewer"
LINK = "https://ci.example.test/acme/app/-/jobs/9"
LONG = 2000  # longer outputs are stored as their sha256 and length

# ── The generated corpus ─────────────────────────────────────────────────────────────────────

LEADS = {
    "at": "@",
    "decimal": "&#64;",
    "decimal-bare": "&#64",
    "decimal-zero": "&#064;",
    "decimal-zero-bare": "&#064",
    "hex": "&#x40;",
    "hex-bare": "&#x40",
    "hex-upper-zero": "&#X040;",
    "hex-upper-zero-bare": "&#X040",
    "named": "&commat;",
    # Not at-signs: a numeric reference that runs on into more digits is another character.
    "decimal-runs-on": "&#640",
    "hex-runs-on": "&#x40a",
}
FOLLOWERS = {
    "lower": "alice",
    "upper": "Alice",
    "digit": "7team",
    "underscore": "_team",
    "reference": "&#97;lice",
    "brace": "{557058:abc}",
    "escaped-underscore": "\\_team",
    "escaped-brace": "\\{557058:abc}",
    "dot": ".alice",
    "dash": "-alice",
    "escaped-dot": "\\.alice",
    "escaped-dash": "\\-alice",
    "space": " alice",
    "end": "",
}
FENCE = "`" * 3
POSITIONS = {
    "alone": "TOKEN",
    "in-a-line": "cc TOKEN ok",
    "in-a-fence": f"{FENCE}\nTOKEN\n{FENCE}",
    "in-an-open-fence": f"{FENCE}\nTOKEN",
    "in-a-code-span": "`TOKEN`",
}
SLASH_LINES = {
    "slash": "/merge",
    "space-slash": " /merge",
    "tab-slash": "\t/merge",
    "carriage-return-slash": "\r/merge",
    "quote-slash": "> /merge",
    "four-space-slash": "    /merge",
    "second-line-slash": "Summary\n/approve now",
    "slash-mid-line": "see a/b and /c",
    "escaped-slash": "\\/merge",
    "backtick-fence": f"{FENCE}\n/close\n{FENCE}\n/after",
    "tilde-fence": "~~~\n/close\n~~~\n/after",
    "backtick-opened-tilde-closed": f"{FENCE}\n/close\n~~~\n/after",
    "three-space-fence": f"   {FENCE}\n/close\n   {FENCE}\n/after",
    "four-space-fence": f"    {FENCE}\n/close\n    {FENCE}\n/after",
    "four-backtick-fence": f"````\n{FENCE}\n/close\n````\n/after",
    "open-fence": f"{FENCE}\n/close",
    "slash-and-mention": " /assign @alice",
}
MARKUP = {
    "inline-link": "[advisory](https://cve.example.test/CVE-2026-1)",
    "autolink": "<https://cve.example.test/CVE-2026-1>",
    "bare-url": "https://cve.example.test/CVE-2026-1",
    "image": "![chart](https://tracker.example.test/pixel.png)",
    "image-reference": "![chart][pixel]\n\n[pixel]: https://tracker.example.test/pixel.png",
    "image-in-a-code-span": "`![chart](https://tracker.example.test/pixel.png)`",
    "image-in-a-fence": f"{FENCE}\n![chart](https://tracker.example.test/pixel.png)\n{FENCE}",
    "linked-image": "[![b](https://tracker.example.test/b.png)](https://x.example.test)",
    "html-img": '<img src="https://tracker.example.test/pixel.png">',
    "html-img-upper": '<IMG SRC="https://tracker.example.test/pixel.png">',
    "html-img-mixed": '<iMg src="https://tracker.example.test/pixel.png"/>',
    "html-img-in-a-code-span": '`<img src="x.png">`',
    "html-anchor": '<a href="https://x.example.test">click</a>',
    "html-picture": '<picture><source srcset="https://tracker.example.test/p.png"></picture>',
    "exclamation-text": "Fix this! [see](https://x.example.test)",
    "imgur-word": "<imgur> is not a tag",
    "mention-address": "mail user@host.example.test",
    "references-that-are-no-mention": (
        "R&amp;D &lt;b&gt; &#169; &#641; &#x40a; &#64; alone, mail&#64;"
    ),
    "visible-backslash": "@\\\\_victim @\\victim",
}


def _mention_rows():
    rows = {}
    for lead_name, lead in LEADS.items():
        for follower_name, follower in FOLLOWERS.items():
            for position_name, position in POSITIONS.items():
                rows[f"mention/{lead_name}/{follower_name}/{position_name}"] = position.replace(
                    "TOKEN", lead + follower
                )
    return rows


def neutralize_rows():
    rows = _mention_rows()
    rows.update({f"slash/{name}": text for name, text in SLASH_LINES.items()})
    rows.update({f"markup/{name}": text for name, text in MARKUP.items()})
    return rows


HEADINGS = {
    "h1": "# TIER 2 — TECHNICAL REVIEW",
    "h2": "## TIER 2 — TECHNICAL REVIEW",
    "h3": "### TIER 2 — TECHNICAL REVIEW",
    "h6": "###### TIER 2 — TECHNICAL REVIEW",
    "h7": "####### TIER 2 — TECHNICAL REVIEW",
    "title-case": "### Tier 2 — Technical Review",
    "lower-case": "## tier 2 — technical review",
    "indented-3": "   ### TIER 2 — TECHNICAL FINDINGS",
    "indented-4": "    ### TIER 2 — TECHNICAL FINDINGS",
    "tab": "####\tTIER 2 — DETAILED FINDINGS",
    "no-space": "##TIER 2 — TECHNICAL REVIEW",
    "tier-2-later-in-heading": "## Findings (TIER 2)",
    "h1-technical": "# Technical",
    "h2-technical": "## Technical",
    "h3-technical": "### Technical",
    "tier-2-in-text": "This is TIER 2 material.",
}
SECRETS = {
    "ANTHROPIC_API_KEY": "synthetic-anthropic-key-0001",
    "OPENAI_API_KEY": "synthetic-openai-key-0002",
    "GH_TOKEN": "synthetic-gh-token-0003",
    "GITHUB_TOKEN": "synthetic-github-token-0004",
    "CI_JOB_TOKEN": "synthetic-ci-job-token-0005",
    "THREATLINT_GITLAB_TOKEN": "synthetic-gl-token-0006",
    "BITBUCKET_ACCESS_TOKEN": "synthetic-bb-token-0007",
    "THREATLINT_CLONE_TOKEN": "synthetic-clone-token-0008",
    "TEAM_TOKEN": "synthetic-team-token-0009",
}


def body_rows():
    """(report, run URL, environment) by row name."""
    rows = {}
    for name, heading in HEADINGS.items():
        rows[f"cut/{name}"] = (
            f"# Review\n\nSummary cc @before\n\n{heading}\n\ndetail cc @after\n",
            LINK,
            {},
        )
        rows[f"cut/{name}/at-the-start"] = (f"{heading}\n\ndetail cc @after\n", LINK, {})
    rows["cut/none"] = ("# Review\n\nSummary only\n", LINK, {})
    rows["cut/first-of-two"] = (
        "Summary\n## TIER 2 one\nmiddle\n## TIER 2 two\nend\n",
        LINK,
        {},
    )
    rows["cut/carriage-return-line-ends"] = (
        "Summary\r\n## TIER 2 — TECHNICAL REVIEW\r\ndetail\r\n",
        LINK,
        {},
    )
    rows["length/30000"] = ("x" * 30000, LINK, {})
    rows["length/30001"] = ("x" * 30001, LINK, {})
    rows["length/heading-after-the-cut"] = ("x" * 30010 + "\n## TIER 2\ndetail", LINK, {})
    rows["length/mention-across-the-cut"] = ("x" * 29999 + "@alice", LINK, {})
    rows["frame/empty-link"] = ("Summary\n", "", {})
    rows["frame/link"] = ("Summary\n", LINK, {})
    rows["frame/agent-text"] = ("", LINK, {})
    rows["redact/every-known-variable"] = (
        "Leaked: " + " | ".join(f"{name}={value}" for name, value in SECRETS.items()) + "\n",
        LINK,
        dict(SECRETS),
    )
    rows["redact/seven-characters"] = ("Leaked: abcdefg\n", LINK, {"ANTHROPIC_API_KEY": "abcdefg"})
    rows["redact/eight-characters"] = (
        "Leaked: abcdefgh\n",
        LINK,
        {"ANTHROPIC_API_KEY": "abcdefgh"},
    )
    rows["redact/regular-expression-characters"] = (
        "Leaked: a.b*c+d?(e)[f] and aXbbbcd(e)f\n",
        LINK,
        {"ANTHROPIC_API_KEY": "a.b*c+d?(e)[f]"},
    )
    rows["redact/one-value-inside-another"] = (
        "Leaked: xtoken12345678x and token12345678\n",
        LINK,
        {"OPENAI_API_KEY": "token12345678", "GH_TOKEN": "xtoken12345678x"},
    )
    rows["redact/same-value-in-two-variables"] = (
        "Leaked: shared-secret-value\n",
        LINK,
        {"GH_TOKEN": "shared-secret-value", "GITHUB_TOKEN": "shared-secret-value"},
    )
    rows["redact/value-with-an-at-sign"] = (
        "Leaked: user@example.token1\n",
        LINK,
        {"OPENAI_API_KEY": "user@example.token1"},
    )
    rows["redact/value-that-starts-a-quick-action"] = (
        "Summary\n/approve-token-123\n",
        LINK,
        {"OPENAI_API_KEY": "/approve-token-123"},
    )
    rows["redact/value-across-the-cut"] = (
        "x" * 29990 + "SECRETTOKEN123456" * 3,
        LINK,
        {"ANTHROPIC_API_KEY": "SECRETTOKEN123456"},
    )
    rows["redact/value-inside-tier-2"] = (
        "Summary\n## TIER 2\nsynthetic-openai-key-0002\n",
        LINK,
        {"OPENAI_API_KEY": "synthetic-openai-key-0002"},
    )
    rows["redact/variable-not-in-the-list"] = (
        "Leaked: synthetic-team-token-0009\n",
        LINK,
        {"TEAM_TOKEN": "synthetic-team-token-0009"},
    )
    return rows


# ── Loading and recording ────────────────────────────────────────────────────────────────────

_LOADED = 0


def load(poster):
    """A fresh, private copy of the poster's module: no sys.path or sys.modules change."""
    global _LOADED
    _LOADED += 1
    name = f"comment_golden_{poster.replace('-', '_')}_{_LOADED}"
    spec = importlib.util.spec_from_file_location(name, POSTERS[poster])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stored(text):
    if not isinstance(text, str) or len(text) <= LONG:
        return text
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return f"sha256={digest} length={len(text)} tail={text[-60:]!r}"


def record_neutralize(module):
    return {name: stored(module.neutralize(text)) for name, text in neutralize_rows().items()}


def record_bodies(module):
    return {
        name: stored(module.body_for(report, AGENT, link, environ))
        for name, (report, link, environ) in body_rows().items()
    }


class _Response(io.BytesIO):
    def __init__(self, payload, status=200):
        super().__init__(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
        self.status = status


def _request_record(request):
    url = urllib.parse.urlsplit(request.full_url)
    data = request.data
    payload = None
    if data:
        payload = json.loads(data, object_hook=lambda o: {k: stored(v) for k, v in o.items()})
    return {
        "method": request.get_method(),
        "url": f"{url.scheme}://{url.netloc}{url.path}" + (f"?{url.query}" if url.query else ""),
        "headers": sorted(name for name, _ in request.header_items()),
        "payload": payload,
    }


class FakeGitLab:
    """The notes API of project 42, merge request !7; the token's user is id 5 unless user is None."""

    NOTES = "/api/v4/projects/42/merge_requests/7/notes"

    def __init__(self, notes=(), user=5, put=None, post=None, fail=None, garbage=None):
        self.notes, self.user, self.put, self.post = list(notes), user, put, post
        self.fail, self.garbage, self.requests = fail or {}, garbage, []

    def __call__(self, request, timeout):
        self.requests.append(_request_record(request))
        index = len(self.requests) - 1
        if index in self.fail:
            raise self.fail[index]()
        if index == self.garbage:
            return _Response(b"{not json")
        url = urllib.parse.urlsplit(request.full_url)
        method = request.get_method()
        if (method, url.path) == ("GET", "/api/v4/user"):
            if self.user is None:
                raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)
            return _Response({"id": self.user})
        if (method, url.path) == ("GET", self.NOTES):
            page = int(urllib.parse.parse_qs(url.query)["page"][0])
            return _Response(self.notes[(page - 1) * 100 : page * 100])
        if (method, url.path) == ("POST", self.NOTES):
            if self.post:
                raise urllib.error.HTTPError(request.full_url, self.post, "No", {}, None)
            return _Response({"id": 201}, 201)
        if method == "PUT" and url.path.startswith(self.NOTES + "/"):
            if self.put:
                raise urllib.error.HTTPError(request.full_url, self.put, "No", {}, None)
            return _Response({"id": int(url.path.rsplit("/", 1)[1])})
        raise AssertionError(f"unexpected GitLab call {method} {url.path}")


class FakeBitbucket:
    def __init__(self, fail=None):
        self.fail, self.requests = fail, []

    def __call__(self, request, timeout):
        self.requests.append(_request_record(request))
        if self.fail:
            raise self.fail()
        return _Response({}, 201)


def _note(note_id, body, author=5):
    return {"id": note_id, "body": body, "author": {"id": author}, "system": False}


GL_TOKEN = "synthetic-gl-token-0006"
TEAM_GL_TOKEN = "synthetic-team-gl-token-0010"
BB_TOKEN = "synthetic-bb-token-0007"
TEAM_BB_TOKEN = "synthetic-team-bb-token-0011"
MARKER = f"<!-- threatlint:report agent={AGENT} -->"
OTHER_MARKER = "<!-- threatlint:report agent=appsec-other-agent -->"
REPORT = (
    "# Security review\n\nSummary: one HIGH finding.\n/merge\n  /approve\ncc @all and @maintainer\n"
    "Leaked: TOKEN_HERE\n\n```\n/close\n```\n\n## TIER 2 — TECHNICAL REVIEW\n\nfull detail\n"
)
GITLAB_ENV = {
    "CI_MERGE_REQUEST_IID": "7",
    "CI_PROJECT_ID": "42",
    "CI_API_V4_URL": "https://gitlab.example.test/api/v4",
    "THREATLINT_GITLAB_TOKEN": GL_TOKEN,
    "CI_JOB_URL": "https://gitlab.example.test/acme/app/-/jobs/9",
}
BITBUCKET_ENV = {
    "BITBUCKET_PR_ID": "9",
    "BITBUCKET_WORKSPACE": "acme",
    "BITBUCKET_REPO_SLUG": "app",
    "BITBUCKET_ACCESS_TOKEN": BB_TOKEN,
    "BITBUCKET_BUILD_NUMBER": "12",
}


def _report(token):
    return REPORT.replace("TOKEN_HERE", token).encode("utf-8")


def _gitlab_scenarios():
    """name: (environment changes, extra arguments, report bytes or None, fake GitLab)."""
    own = _note(3, f"{MARKER}\n## Threatlint · {AGENT}\n\nold")
    others = [_note(n, f"comment {n}", author=7) for n in range(1, 101)]
    unreachable = urllib.error.URLError("offline")
    return {
        "skip/not-a-merge-request": ({"CI_MERGE_REQUEST_IID": None}, [], _report(GL_TOKEN), None),
        "skip/merge-request-iid-not-a-number": (
            {"CI_MERGE_REQUEST_IID": "7a"},
            [],
            _report(GL_TOKEN),
            None,
        ),
        "skip/invalid-agent": ({}, ["--agent", "appsec-X!"], _report(GL_TOKEN), None),
        "skip/no-project": ({"CI_PROJECT_ID": ""}, [], _report(GL_TOKEN), None),
        "skip/no-token": ({"THREATLINT_GITLAB_TOKEN": None}, [], _report(GL_TOKEN), None),
        "skip/custom-token-variable-unset": (
            {},
            ["--token-variable", "TEAM_GL_TOKEN"],
            _report(GL_TOKEN),
            None,
        ),
        "skip/api-not-https": (
            {"CI_API_V4_URL": "http://gitlab.example.test/api/v4"},
            [],
            _report(GL_TOKEN),
            None,
        ),
        "skip/api-with-credentials": (
            {"CI_API_V4_URL": "https://u:p@gitlab.example.test/api/v4"},
            [],
            _report(GL_TOKEN),
            None,
        ),
        "skip/api-with-query": (
            {"CI_API_V4_URL": "https://gitlab.example.test/api/v4?x=1"},
            [],
            _report(GL_TOKEN),
            None,
        ),
        "skip/no-report": ({}, [], None, None),
        "create/first-note": ({}, [], _report(GL_TOKEN), FakeGitLab()),
        "update/own-note": ({}, [], _report(GL_TOKEN), FakeGitLab([own])),
        "update/own-note-on-page-2": ({}, [], _report(GL_TOKEN), FakeGitLab([*others, own])),
        "create/note-by-another-author": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab([_note(4, f"{MARKER} spoofed", author=99)]),
        ),
        "create/system-note": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab([{**own, "system": True}]),
        ),
        "create/own-note-of-another-agent-quoting-the-marker": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab([_note(6, f"{OTHER_MARKER}\nquoted: {MARKER}")]),
        ),
        "fallback/user-unknown-foreign-note-put-403": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab([_note(8, f"{MARKER}\nby someone else", author=99)], user=None, put=403),
        ),
        "fallback/own-note-put-404": ({}, [], _report(GL_TOKEN), FakeGitLab([own], put=404)),
        "error/put-500": ({}, [], _report(GL_TOKEN), FakeGitLab([own], put=500)),
        "error/post-401": ({}, [], _report(GL_TOKEN), FakeGitLab(post=401)),
        "error/unreachable": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab(fail={1: lambda: unreachable}),
        ),
        "error/user-unreachable": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab(fail={0: lambda: unreachable}),
        ),
        "error/answer-not-json": ({}, [], _report(GL_TOKEN), FakeGitLab(garbage=1)),
        "error/timeout-on-post": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab(fail={2: lambda: TimeoutError("timed out")}),
        ),
        "error/http-exception-on-post": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab(fail={2: lambda: http.client.BadStatusLine("garbage")}),
        ),
        "error/incomplete-read-on-notes": (
            {},
            [],
            _report(GL_TOKEN),
            FakeGitLab(fail={1: lambda: http.client.IncompleteRead(b"[")}),
        ),
        "redact/custom-token-variable-echoed": (
            {"THREATLINT_GITLAB_TOKEN": None, "TEAM_GL_TOKEN": TEAM_GL_TOKEN},
            ["--token-variable", "TEAM_GL_TOKEN"],
            _report(TEAM_GL_TOKEN),
            FakeGitLab(),
        ),
        "read/invalid-utf8": ({}, [], b"# Review\n\nbad byte \xff here\n", FakeGitLab()),
        "read/over-the-cap": (
            {},
            [],
            ("x" * 119995 + GL_TOKEN).encode(),
            FakeGitLab(),
        ),
        "link/none": (
            {"CI_JOB_URL": None, "CI_PIPELINE_URL": None},
            [],
            _report(GL_TOKEN),
            FakeGitLab(),
        ),
        "link/pipeline-url": (
            {"CI_JOB_URL": None, "CI_PIPELINE_URL": "https://gitlab.example.test/p/1"},
            [],
            _report(GL_TOKEN),
            FakeGitLab(),
        ),
        "link/not-a-web-url": (
            {"CI_JOB_URL": "javascript:alert(1)"},
            [],
            _report(GL_TOKEN),
            FakeGitLab(),
        ),
        "link/with-a-parenthesis": (
            {"CI_JOB_URL": "https://gitlab.example.test/a)(b"},
            [],
            _report(GL_TOKEN),
            FakeGitLab(),
        ),
    }


def _bitbucket_scenarios():
    return {
        "skip/not-a-pull-request": ({"BITBUCKET_PR_ID": None}, [], _report(BB_TOKEN), None),
        "skip/bad-workspace": ({"BITBUCKET_WORKSPACE": "ac me"}, [], _report(BB_TOKEN), None),
        "skip/no-repository": ({"BITBUCKET_REPO_SLUG": None}, [], _report(BB_TOKEN), None),
        "skip/no-token": ({"BITBUCKET_ACCESS_TOKEN": None}, [], _report(BB_TOKEN), None),
        "skip/custom-token-variable-unset": (
            {},
            ["--token-variable", "TEAM_BB_TOKEN"],
            _report(BB_TOKEN),
            None,
        ),
        "skip/no-report": ({}, [], None, None),
        "post/with-build-number": ({}, [], _report(BB_TOKEN), FakeBitbucket()),
        "post/without-build-number": (
            {"BITBUCKET_BUILD_NUMBER": None},
            [],
            _report(BB_TOKEN),
            FakeBitbucket(),
        ),
        "redact/custom-token-variable-echoed": (
            {"BITBUCKET_ACCESS_TOKEN": None, "TEAM_BB_TOKEN": TEAM_BB_TOKEN},
            ["--token-variable", "TEAM_BB_TOKEN"],
            _report(TEAM_BB_TOKEN),
            FakeBitbucket(),
        ),
        "error/http-403": (
            {},
            [],
            _report(BB_TOKEN),
            FakeBitbucket(
                lambda: urllib.error.HTTPError("https://api.bitbucket.org", 403, "No", {}, None)
            ),
        ),
        "error/unreachable": (
            {},
            [],
            _report(BB_TOKEN),
            FakeBitbucket(lambda: urllib.error.URLError("offline")),
        ),
        "error/timeout-in-getresponse": (
            {},
            [],
            _report(BB_TOKEN),
            FakeBitbucket(lambda: TimeoutError("timed out")),
        ),
        "error/connection-reset": (
            {},
            [],
            _report(BB_TOKEN),
            FakeBitbucket(lambda: ConnectionResetError("reset")),
        ),
        "error/http-exception": (
            {},
            [],
            _report(BB_TOKEN),
            FakeBitbucket(lambda: http.client.BadStatusLine("garbage")),
        ),
        "read/invalid-utf8": ({}, [], b"# Review\n\nbad byte \xff here\n", FakeBitbucket()),
        "read/large": ({}, [], ("y" * 150000).encode(), FakeBitbucket()),
    }


SCENARIOS = {"gitlab": _gitlab_scenarios, "bitbucket": _bitbucket_scenarios}
BASE_ENV = {"gitlab": GITLAB_ENV, "bitbucket": BITBUCKET_ENV}
SECRET_VALUES = (GL_TOKEN, TEAM_GL_TOKEN, BB_TOKEN, TEAM_BB_TOKEN)


def run_main(module, poster, scenario, folder):
    changes, extra, report, fake = scenario
    environment = {**BASE_ENV[poster], **changes}
    environment = {name: value for name, value in environment.items() if value is not None}
    path = folder / "report.md"
    if path.exists():
        path.unlink()
    if report is not None:
        path.write_bytes(report)
    argv = ["--report", str(path), "--agent", AGENT, *extra]

    def no_network(request, timeout):
        raise AssertionError("no request was expected")

    module._urlopen = fake if fake is not None else no_network
    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch.dict(os.environ, environment, clear=True),
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
    ):
        try:
            result = module.main(argv)
        except Exception as exc:  # noqa: BLE001 - the golden records what escapes main()
            result = f"raises {type(exc).__name__}"
    printed = out.getvalue() + err.getvalue()
    for value in SECRET_VALUES:
        assert value not in printed, "a token was printed"
    return {
        "exit": result,
        "stdout": out.getvalue(),
        "stderr": err.getvalue().replace(str(path), "<report>"),
        "requests": fake.requests if fake is not None else [],
    }


def record_requests(poster, folder):
    module = load(poster)
    return {
        name: run_main(module, poster, scenario, folder)
        for name, scenario in SCENARIOS[poster]().items()
    }


def current(folder):
    document = {"neutralize": {}, "body": {}, "requests": {}}
    for poster in POSTERS:
        document["neutralize"][poster] = record_neutralize(load(poster))
    for poster in BODY_POSTERS:
        document["body"][poster] = record_bodies(load(poster))
        document["requests"][poster] = record_requests(poster, folder)
    return document


def _write(document):
    text = json.dumps(
        {
            "about": (
                "What each comment poster makes of a generated corpus, byte for byte. Written by "
                "tests/test_comment_posters_golden.py; do not edit by hand."
            ),
            **document,
        },
        ensure_ascii=True,
        indent=1,
        sort_keys=True,
    )
    GOLDENS.write_bytes((text + "\n").encode("ascii"))


@pytest.fixture(scope="module")
def recorded(tmp_path_factory):
    folder = tmp_path_factory.mktemp("comment-goldens")
    actual = current(folder)
    if UPDATE:
        _write(actual)
    document = json.loads(GOLDENS.read_text(encoding="ascii"))
    return actual, document


def _changed(actual, expected):
    return sorted(
        set(actual) ^ set(expected)
        | {k for k in actual if k in expected and actual[k] != expected[k]}
    )


# ── Scenarios ─────────────────────────────────────────────────────────────────────────────────


def test_given_the_goldens_file_when_read_then_it_is_ascii_and_names_exactly_the_closed_poster_table(
    recorded,
):
    _actual, document = recorded

    GOLDENS.read_bytes().decode("ascii")
    assert sorted(document["neutralize"]) == sorted(POSTERS)
    assert sorted(document["body"]) == sorted(BODY_POSTERS)
    assert sorted(document["requests"]) == sorted(BODY_POSTERS)


def test_given_the_corpus_when_generated_then_it_is_every_lead_by_every_follower_by_every_position():
    rows = _mention_rows()

    assert len(rows) == len(LEADS) * len(FOLLOWERS) * len(POSITIONS)
    assert (
        rows["mention/hex-bare/escaped-brace/in-a-fence"]
        == f"{FENCE}\n&#x40\\{{557058:abc}}\n{FENCE}"
    )


@pytest.mark.parametrize("poster", list(POSTERS))
def test_given_the_corpus_when_a_poster_neutralizes_it_then_every_row_matches_the_goldens(
    recorded, poster
):
    actual, document = recorded

    changed = _changed(actual["neutralize"][poster], document["neutralize"][poster])

    assert changed == [], (
        f"{poster} neutralizes these rows differently: {changed[:20]}. {REGENERATE}"
    )


@pytest.mark.parametrize("poster", BODY_POSTERS)
def test_given_reports_and_environments_when_a_poster_builds_the_body_then_it_matches_the_goldens(
    recorded, poster
):
    actual, document = recorded

    changed = _changed(actual["body"][poster], document["body"][poster])

    assert changed == [], f"{poster} builds these bodies differently: {changed}. {REGENERATE}"


@pytest.mark.parametrize("poster", BODY_POSTERS)
def test_given_each_pipeline_situation_when_main_runs_then_its_requests_and_lines_match_the_goldens(
    recorded, poster
):
    actual, document = recorded

    changed = _changed(actual["requests"][poster], document["requests"][poster])

    assert changed == [], f"{poster} main() behaves differently in: {changed}. {REGENERATE}"


# ── The mutation table ───────────────────────────────────────────────────────────────────────


class _MutatedSplit:
    """The re module, except that split() runs a pattern with one part replaced."""

    def __init__(self, old, new):
        self.old, self.new = old, new

    def __getattr__(self, name):
        return getattr(re, name)

    def split(self, pattern, *args, **kwargs):
        assert pattern.count(self.old) == 1, (pattern, self.old)
        return re.split(pattern.replace(self.old, self.new), *args, **kwargs)


def _mutate(module, path, kind, target, old, new):
    if kind == "pattern":
        pattern = getattr(module, target)
        assert pattern.pattern.count(old) == 1, (target, old)
        setattr(module, target, re.compile(pattern.pattern.replace(old, new), pattern.flags))
    elif kind == "split":
        module.re = _MutatedSplit(old, new)
    elif kind == "value":
        assert getattr(module, target) == old
        setattr(module, target, new)
    elif kind == "source":
        source = textwrap.dedent(inspect.getsource(getattr(module, target)))
        assert source.count(old) == 1, (target, old)
        exec(compile(source.replace(old, new), str(path), "exec"), vars(module))
    else:
        raise AssertionError(kind)


_LEAD = [
    ("drop-at", "(?:@|", "(?:"),
    ("drop-decimal", "|&#0*64(?![0-9]);?", ""),
    ("drop-hex", "|&#[xX]0*40(?![0-9A-Fa-f]);?", ""),
    ("drop-named", "|&commat;", ""),
    ("decimal-may-run-on", "(?![0-9])", ""),
    ("hex-may-run-on", "(?![0-9A-Fa-f])", ""),
    ("decimal-no-leading-zeros", "0*64", "64"),
    ("hex-no-leading-zeros", "0*40", "40"),
    ("hex-lower-x-only", "[xX]", "x"),
    ("decimal-needs-semicolon", "64(?![0-9]);?", "64(?![0-9]);"),
    ("hex-needs-semicolon", "40(?![0-9A-Fa-f]);?", "40(?![0-9A-Fa-f]);"),
]


def _class_mutations(members):
    """Remove each member of the first-character class in turn."""
    whole = "[" + "".join(members) + "]"
    return [
        (f"class-drops-{member}", whole, "[" + "".join(m for m in members if m != member) + "]")
        for member in members
    ]


def _escaped_mutations(members):
    """Drop the backslash-escape branch, then remove each member of its class in turn."""
    whole = "\\\\[" + "".join(members) + "]"
    return [("drop-escaped-name-start", "|" + whole + ")", ")")] + [
        (
            f"escaped-drops-{member}",
            whole,
            "\\\\[" + "".join(m for m in members if m != member) + "]",
        )
        for member in members
    ]


_GITHUB_STYLE = [
    *_LEAD,
    *_class_mutations(["A-Z", "a-z", "0-9", "_", ".", "&", "-"]),
    *_escaped_mutations(["_", ".", "-"]),
]
_BITBUCKET = [
    *_LEAD,
    *_class_mutations(["A-Z", "a-z", "0-9", "_", "{", ".", "&", "-"]),
    *_escaped_mutations(["_", "{", ".", "-"]),
]
_CUT = [
    ("cut-drop-technical", "|\\n#{1,2} Technical", ""),
    ("cut-drop-start-of-text", "(?:^|\\n)", "\\n"),
    ("cut-case-sensitive", "(?i:TIER 2)", "TIER 2"),
    ("cut-no-indent", " {0,3}#", "#"),
    ("cut-h1-h2-only", "#{1,6}", "#{1,2}"),
    ("cut-space-only", "[ \\t]+", " +"),
    ("cut-technical-h1-only", "#{1,2} Technical", "# Technical"),
]


_IMAGE_RULE = [
    ("image-drop-markdown", "!(?=\\[)|", ""),
    ("image-drop-html", "|<(?=(?i:img))", ""),
    ("image-html-case-sensitive", "(?i:img)", "img"),
]


def _mutations():
    table = []
    for poster in POSTERS:
        rules = _BITBUCKET if poster == "bitbucket" else _GITHUB_STYLE
        table += [(poster, name, "pattern", "_MENTION", old, new) for name, old, new in rules]
        table += [(poster, name, "pattern", "_IMAGE", old, new) for name, old, new in _IMAGE_RULE]
    table += [
        ("gitlab", "slash-no-leading-space", "pattern", "_SLASH_LINE", "(\\s*)", "()"),
        ("gitlab", "fence-backticks-only", "pattern", "_FENCE", "(```|~~~)", "(```)"),
        ("gitlab", "fence-tildes-only", "pattern", "_FENCE", "(```|~~~)", "(~~~)"),
        ("gitlab", "fence-no-indent", "pattern", "_FENCE", " {0,3}", ""),
        ("gitlab", "fence-zwsp-becomes-escape", "source", "neutralize", '"\\u200b/"', '"\\\\/"'),
        ("gitlab", "cut-length", "value", "MAX_SUMMARY", 30000, 29999),
        ("bitbucket", "cut-length", "source", "body_for", "[:30000]", "[:29999]"),
        ("gitlab", "redact-from-9", "source", "redact", "len(value) >= 8", "len(value) >= 9"),
        ("gitlab", "redact-from-7", "source", "redact", "len(value) >= 8", "len(value) >= 7"),
        (
            "gitlab",
            "redact-reversed",
            "source",
            "redact",
            "in names",
            "in reversed(names)",
        ),
        ("bitbucket", "redact-from-9", "source", "redact", "len(value) >= 8", "len(value) >= 9"),
        ("bitbucket", "redact-from-7", "source", "redact", "len(value) >= 8", "len(value) >= 7"),
        ("bitbucket", "redact-reversed", "source", "redact", "in names", "in reversed(names)"),
    ]
    for poster in BODY_POSTERS:
        table += [(poster, name, "split", None, old, new) for name, old, new in _CUT]
    return table


MUTATIONS = _mutations()


@pytest.mark.parametrize(
    "poster,name,kind,target,old,new",
    MUTATIONS,
    ids=[f"{poster}-{name}" for poster, name, *_ in MUTATIONS],
)
def test_given_one_part_of_a_rule_removed_when_the_corpus_runs_then_a_golden_row_changes(
    recorded, poster, name, kind, target, old, new
):
    _actual, document = recorded
    module = load(poster)

    _mutate(module, POSTERS[poster], kind, target, old, new)
    changed = _changed(record_neutralize(module), document["neutralize"][poster])
    if poster in BODY_POSTERS:
        changed += _changed(record_bodies(module), document["body"][poster])

    assert changed, f"the corpus does not notice {poster}: {name}; add a row that does"


# ── Behavioural parity ───────────────────────────────────────────────────────────────────────
# The posters keep their own copies of the shared rules on purpose (no shared module: the owner's
# decision 1 of Phase 8). These scenarios run the copies on the corpus and require the same
# result wherever the rule is meant to be the same, so a copy that drifts is caught by behaviour,
# never by comparing source text.

_HOST_ONLY_FOLLOWERS = ("brace", "escaped-brace")  # Bitbucket account ids start with "{"


def test_given_the_corpus_when_the_github_posters_and_gitlab_neutralize_it_then_they_agree():
    gitlab, comment, issues = load("gitlab"), load("github-comment"), load("github-issues")
    rows = {**_mention_rows(), **{f"markup/{name}": text for name, text in MARKUP.items()}}

    differing = [
        name
        for name, text in rows.items()
        if not gitlab.neutralize(text) == comment.neutralize(text) == issues.neutralize(text)
    ]

    assert differing == []


def test_given_the_corpus_when_bitbucket_and_gitlab_neutralize_it_then_only_account_ids_differ():
    gitlab, bitbucket = load("gitlab"), load("bitbucket")
    rows = {**_mention_rows(), **{f"markup/{name}": text for name, text in MARKUP.items()}}

    differing = {
        name.split("/")[2]
        for name, text in rows.items()
        if gitlab.neutralize(text) != bitbucket.neutralize(text)
    }

    assert differing == set(_HOST_ONLY_FOLLOWERS)


def _without_neutralize(poster):
    module = load(poster)
    module.neutralize = lambda text: text
    return module


def test_given_the_body_corpus_when_both_posters_redact_with_gitlabs_names_then_they_agree():
    gitlab, bitbucket = load("gitlab"), load("bitbucket")
    reports = [(report, environ) for report, _link, environ in body_rows().values()]
    reports.append((" ".join(SECRETS.values()), dict(SECRETS)))

    differing = [
        report[:40]
        for report, environ in reports
        if gitlab.redact(report, environ)
        != bitbucket.redact(report, environ, gitlab.SECRET_VARIABLES)
    ]

    assert differing == []


def test_given_the_body_corpus_when_both_posters_cut_and_frame_it_then_only_the_empty_link_differs():
    gitlab, bitbucket = _without_neutralize("gitlab"), _without_neutralize("bitbucket")
    empty_link = "[Full report and SARIF]() · "

    for name, (report, link, environ) in body_rows().items():
        ours = gitlab.body_for(report, AGENT, link, environ)
        theirs = bitbucket.body_for(report, AGENT, link, environ, gitlab.SECRET_VARIABLES)
        if not link:
            # Bitbucket always writes the link; its main() never passes an empty one.
            ours = ours.replace("Proposed fixes", empty_link + "Proposed fixes")
        assert ours == theirs, name


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_given_a_redirect_when_either_posters_handler_sees_it_then_both_refuse_it(code):
    for poster in BODY_POSTERS:
        handler = load(poster)._NoRedirect()

        assert isinstance(handler, urllib.request.HTTPRedirectHandler)
        assert handler.redirect_request(None, None, code, "Moved", {}, "https://x.test/") is None
