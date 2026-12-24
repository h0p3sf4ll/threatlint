#!/usr/bin/env python3
"""
Block a commit of this repository on its open critical, high and medium security alerts.

Usage (.github/workflows/security-gate.yml):
  python3 security_gate.py check                     wait for CodeQL, then judge the open alerts
  python3 security_gate.py check-patch --patch FILE  judge a proposed fix and put it in git's index

check exits 0 only when every answer was read and nothing blocks. It exits 1 when an alert blocks,
and 2 when the gate could not be evaluated: an answer that is missing, refused or malformed, an
analysis with an error, or a CodeQL run that did not finish in time is never a pass.

GitHub's default CodeQL setup analyzes the head commit of a pull request under refs/pull/N/head; a
CodeQL workflow would analyze the merge commit under refs/pull/N/merge. Either is accepted, and the
alerts are read for the ref that was analyzed. They describe the last commit analyzed there, so a
commit is judged only while it is that one.

Dependabot alerts belong to the default branch. On a pull request the ones it fixes do not block it,
and a vulnerable package that it adds does.

This is a repository tool: standard library, git and gh only, and no packaged copy.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import quote

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

PASSED, BLOCKED, NOT_EVALUATED = 0, 1, 2
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
BLOCKING = ("critical", "high", "medium")
# For a rule without a security severity: the severity of the rule itself.
RULE_SEVERITY = {"error": "high", "warning": "medium", "note": "low"}
CLOSED = ("dismissed", "fixed")

WAIT_SECONDS = 45 * 60
POLL_SECONDS = 30
ATTEMPTS = 3
# The newest commit may lack a category: its upload is late, or that language failed. With one commit
# to compare with, the next one would then pass without that language.
EARLIER_COMMITS = 3

AI_SCAN = "AI Scan"
AI_SCAN_HINT = (
    "GitHub closes an AI Scan alert by itself only when the line it names changes, and a push starts "
    "no AI Scan. After the fix, start an AI Scan on the default branch. If the alert stays open "
    "although the code is fixed, close it on GitHub with the owner's yes."
)

SUMMARY_ROWS = 1000
# What one model run can finish: a fix and its test for each finding stay below MAX_PATCH_FILES.
FIX_FINDINGS = 10
# The findings travel to the fix job in one environment variable, which Linux limits to 128 KiB.
FIX_INPUT_CHARACTERS = 60000

MAX_PATCH_BYTES = 100000
MAX_PATCH_FILES = 40
FILE_MODES = ("100644", "100755")
PROTECTED_NAMES = {
    ".agents",
    ".claude",
    ".codex",
    ".mcp.json",
    "agents",
    "agents.md",
    "claude.local.md",
    "claude.md",
    "commands",
    "conftest.py",
    "skill.md",
    "skills",
}
# .git* covers .github, .githooks, .gitattributes, .gitignore and .gitmodules.
PROTECTED_PREFIXES = (".git", ".semgrep")
# What a build installs or runs, and how the tests are collected.
MANIFESTS = {
    ".npmrc",
    "bun.lockb",
    "go.mod",
    "go.sum",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "package.json",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "pytest.ini",
    "setup.cfg",
    "setup.py",
    "tox.ini",
}
MANIFEST_NAME = re.compile(r".+\.lock|requirements[\w.-]*\.(?:in|txt)")
# These two match to the end of the line: a changed line may keep the comment or the skip it had.
SILENCED = re.compile(
    r"(?:nosem|codeql|lgtm|threatlint-ignore|eslint-disable|noqa).*", re.IGNORECASE
)
SKIPPED = re.compile(
    r"""(?:\bmark\.(?:skip|xfail)|\bpytest\.(?:skip|xfail|importorskip)\b
    |\bunittest\.skip|\b[sS]kipTest\b|\bcollect_ignore|\b__test__\s*=
    |\bx(?:it|test|describe)\s*\(
    |\.(?:skip|skipIf|runIf|todo|only|fixme|fails|failing)\s*[(.`]
    |[{,]\s*['"]?(?:skip|todo|only)['"]?\s*:|\{\s*(?:skip|todo)\s*[,}]|^\s*(?:skip|todo)\s*:
    ).*""",
    re.VERBOSE,
)
TEST_START = re.compile(
    r"""\s*(?:(?:async\s+)?def\s+test_
    |(?:await\s+)?(?:t\.)?(?:it|test|describe|suite)
    (?:\.(?:each|for|concurrent|serial|parallel|describe|skip|skipIf|runIf|todo|only|fixme|fails|failing))*
    \s*[(`])""",
    re.VERBOSE,
)


class NotEvaluated(Exception):
    """The gate has no answer. Never a pass."""


def github(endpoint, *, pages=False, run=subprocess.run, sleep=time.sleep):
    """One GET through gh; with pages, every page of a list as one list."""
    name = endpoint.split("?")[0]
    args = ["gh", "api", *(["--paginate", "--slurp"] if pages else []), endpoint]
    for attempt in range(1, ATTEMPTS + 1):
        status = ""
        try:
            result = run(args, capture_output=True, text=True, encoding="utf-8", timeout=120)
        except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
            result = None
        if result is not None and result.returncode == 0:
            break
        if result is not None:
            status = "".join(re.findall(r"\(HTTP (\d{3})\)", result.stderr or "")[-1:])
        # A refusal stays one; a server error or a lost connection may not.
        if status.startswith("4") or attempt == ATTEMPTS:
            raise NotEvaluated(f"GitHub gave no answer for {name} (HTTP {status or 'unknown'}).")
        sleep(POLL_SECONDS)
    try:
        answer = json.loads(result.stdout)
        if pages:
            answer = [item for page in answer for item in listed(page, name)]
    except (TypeError, ValueError):
        raise NotEvaluated(f"The answer for {name} is not the JSON that was asked for.") from None
    return listed(answer, name)


def listed(answer, name):
    if not isinstance(answer, list) or not all(isinstance(item, dict) for item in answer):
        raise NotEvaluated(f"The answer for {name} is not a list of records.")
    return answer


def field(record, *path):
    for key in path:
        record = record.get(key) if isinstance(record, dict) else None
    return record


def text(value):
    return value if isinstance(value, str) else ""


def target(env):
    """What to look for: the refs with their commits, and the branch the commit is compared with."""
    if env.get("EVENT_NAME") != "pull_request":
        base = f"refs/heads/{env['BASE_BRANCH']}"
        if env["GITHUB_REF"] != base:
            raise NotEvaluated(
                f"GitHub runs CodeQL for {env['BASE_BRANCH']} and for pull requests into it, not for "
                f"{env['GITHUB_REF']}. Open a pull request into {env['BASE_BRANCH']} instead."
            )
        return [(env["GITHUB_REF"], env["GITHUB_SHA"])], base
    if env.get("HEAD_REPOSITORY") != env["GITHUB_REPOSITORY"]:
        raise NotEvaluated(
            "This pull request comes from a fork, and GitHub runs no CodeQL analysis for it. A "
            "maintainer who has read the change can push it to a branch of this repository and "
            "open a pull request from there."
        )
    number = int(env["PR_NUMBER"])
    refs = [
        (f"refs/pull/{number}/head", env["HEAD_SHA"]),
        (f"refs/pull/{number}/merge", env["GITHUB_SHA"]),
    ]
    return refs, f"refs/heads/{env['BASE_BRANCH']}"


def analyses(api, repository, ref):
    """The newest 100 CodeQL analyses of a ref, newest first."""
    query = f"tool_name=CodeQL&per_page=100&ref={quote(ref)}"
    found = api(f"repos/{repository}/code-scanning/analyses?{query}")
    for item in found:
        if not all(isinstance(item.get(key), str) for key in ("commit_sha", "category", "error")):
            raise NotEvaluated("A CodeQL analysis has no commit, category or error field.")
    return found


def expected_categories(api, repository, base, commits):
    earlier = [
        item for item in analyses(api, repository, base) if item["commit_sha"] not in commits
    ]
    recent = list(dict.fromkeys(item["commit_sha"] for item in earlier))[:EARLIER_COMMITS]
    expected = {item["category"] for item in earlier if item["commit_sha"] in recent}
    if not expected:
        raise NotEvaluated(f"CodeQL has no earlier analysis of {base} to compare with.")
    return expected


def wait_for_codeql(api, repository, refs, expected, *, clock=time.monotonic, sleep=time.sleep):
    """The analyzed ref, its commit and its results, once every expected category is there."""
    deadline = clock() + WAIT_SECONDS
    while True:
        missing = expected
        for ref, commit in refs:
            newest = {}
            for item in analyses(api, repository, ref):
                if item["commit_sha"] == commit:
                    newest.setdefault(item["category"], item)
            for category, item in newest.items():
                if item["error"]:
                    raise NotEvaluated(f"The CodeQL analysis {category} ended with an error.")
            if expected <= set(newest):
                results = [item.get("results_count") for item in newest.values()]
                if not all(isinstance(count, int) for count in results):
                    raise NotEvaluated("A CodeQL analysis does not say how many results it has.")
                return ref, commit, sum(results)
            missing = min(missing, expected - set(newest), key=len)
        if clock() >= deadline:
            raise NotEvaluated(
                f"CodeQL did not finish within {WAIT_SECONDS // 60} minutes. "
                f"Missing: {', '.join(sorted(missing))}. If that language was removed from the "
                f"CodeQL setup, this ends once {EARLIER_COMMITS} later commits were analyzed."
            )
        print(
            f"Waiting for CodeQL: {len(missing)} of {len(expected)} analyses missing.", flush=True
        )
        sleep(POLL_SECONDS)


def still_the_newest(api, repository, ref, commit, expected):
    """Refuse alerts that were read after a newer commit of the ref had been analyzed."""
    newest = {}
    for item in analyses(api, repository, ref):
        newest.setdefault(item["category"], item["commit_sha"])
    if any(newest.get(category) != commit for category in expected):
        raise NotEvaluated(
            f"A newer commit of {ref} was analyzed, so the open alerts are no longer about this one. "
            "Use the run of the newest commit. For a desktop release, start Desktop release again."
        )


def rule_severity(rule):
    level = rule.get("security_severity_level")
    if level is None:
        return RULE_SEVERITY.get(rule.get("severity"), "medium")
    return level if level in RANK else "medium"


def is_open(alert, ref):
    """Whether an alert is open on this ref. Only a state that says closed closes it."""
    state = alert.get("state")
    if state == "dismissed":
        return False
    if field(alert, "most_recent_instance", "ref") == ref:
        state = field(alert, "most_recent_instance", "state")
    return state not in CLOSED


def numbered(alert, kind, repository, server):
    if type(alert.get("number")) is not int:
        raise NotEvaluated("An alert has no number.")
    return f"{server}/{repository}/security/{kind}/{alert['number']}"


def code_alerts(api, repository, server, ref, results):
    query = f"per_page=100&ref={quote(ref)}"
    found = api(f"repos/{repository}/code-scanning/alerts?{query}", pages=True)
    # The list holds closed alerts too, so results without any alert mean that it is incomplete.
    if results and not found:
        raise NotEvaluated(f"CodeQL reports {results} results for this commit, but no alert.")
    alerts = []
    for alert in found:
        rule = alert.get("rule")
        if not isinstance(rule, dict):
            raise NotEvaluated("A code scanning alert has no rule.")
        if not is_open(alert, ref):
            continue
        alerts.append(
            {
                "severity": rule_severity(rule),
                "tool": text(field(alert, "tool", "name")),
                "rule": text(rule.get("id")),
                "description": text(rule.get("description"))[:300],
                "file": text(field(alert, "most_recent_instance", "location", "path")),
                "line": field(alert, "most_recent_instance", "location", "start_line"),
                "message": text(field(alert, "most_recent_instance", "message", "text"))[:600],
                "url": numbered(alert, "code-scanning", repository, server),
            }
        )
    return alerts


def dependency_alerts(api, repository, server):
    """The open Dependabot alerts, each with what identifies it in a comparison of dependencies."""
    alerts = []
    for alert in api(f"repos/{repository}/dependabot/alerts?state=open&per_page=100", pages=True):
        level = field(alert, "security_vulnerability", "severity")
        package = text(field(alert, "dependency", "package", "name"))
        advisory = text(field(alert, "security_advisory", "ghsa_id"))
        manifest = text(field(alert, "dependency", "manifest_path"))
        url = numbered(alert, "dependabot", repository, server)
        item = dependency(level, manifest, package, advisory, url)
        alerts.append(((manifest, package, advisory), item))
    return alerts


def dependency(level, manifest, package, advisory, url):
    return {
        "severity": level if level in RANK else "medium",
        "tool": "Dependabot",
        "rule": f"{package} {advisory}".strip(),
        "file": manifest,
        "line": None,
        "url": url,
    }


def dependency_changes(api, env):
    """The advisories a pull request brings in, and the ones it ends, by manifest and package."""
    found = {"added": {}, "removed": {}}
    commits = f"{env['BASE_SHA']}...{env['HEAD_SHA']}"
    changes = api(
        f"repos/{env['GITHUB_REPOSITORY']}/dependency-graph/compare/{commits}", pages=True
    )
    for change in changes:
        kind, manifest, package = (change.get(key) for key in ("change_type", "manifest", "name"))
        if kind not in found or not isinstance(manifest, str) or not isinstance(package, str):
            raise NotEvaluated("A changed dependency has no type, manifest or name.")
        for item in listed(change.get("vulnerabilities"), "the advisories of a changed dependency"):
            advisory = item.get("advisory_ghsa_id")
            if not re.fullmatch(r"GHSA(-\w{4}){3}", text(advisory)):
                raise NotEvaluated("An advisory of a changed dependency has no identifier.")
            url = f"{env['GITHUB_SERVER_URL']}/advisories/{advisory}"
            found[kind][manifest, package, advisory] = dependency(
                item.get("severity"), manifest, package, advisory, url
            )
    added, removed = found["added"], found["removed"]
    return [added[key] for key in added if key not in removed], removed.keys() - added.keys()


def evaluate(api, env, **timing):
    """The blocking alerts of the commit under test, most severe first, and notes on the rest."""
    repository, server = env["GITHUB_REPOSITORY"], env["GITHUB_SERVER_URL"]
    refs, base = target(env)
    expected = expected_categories(api, repository, base, {commit for _, commit in refs})
    ref, commit, results = wait_for_codeql(api, repository, refs, expected, **timing)
    found = code_alerts(api, repository, server, ref, results)
    still_the_newest(api, repository, ref, commit, expected)
    dependencies = dependency_alerts(api, repository, server)
    notes = []
    if env["EVENT_NAME"] == "pull_request":
        new, ended = dependency_changes(api, env)
        kept = [(key, item) for key, item in dependencies if key not in ended]
        if len(kept) < len(dependencies):
            count = len(dependencies) - len(kept)
            notes.append(f"Open Dependabot alerts that this pull request fixes: {count}.")
        found, dependencies = found + new, kept
    found += [item for _, item in dependencies]
    blocking = [item for item in found if item["severity"] in BLOCKING]
    if any(item["tool"] == AI_SCAN for item in blocking):
        notes.append(AI_SCAN_HINT)
    return sorted(blocking, key=lambda item: RANK[item["severity"]]), notes


def markdown(value, limit=300):
    """Text from an alert, on one line, that Markdown draws as it is."""
    line = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
    return re.sub(r"([!-/:-@\[-`{-~])", r"\\\1", line[:limit])


def command(value):
    """Text for the message of a workflow command."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def place(item):
    return f"{item['file']}:{item['line']}" if item["line"] else item["file"]


def for_the_fix(blocking):
    """The first findings a source change can fix, as one line of JSON, as many as one run takes."""
    chosen = []
    for item in blocking:
        # Manifests, workflows and the like are refused in a patch; Dependabot updates packages.
        if item["tool"] == "Dependabot" or not item["file"] or protected(item["file"]):
            continue
        if len(chosen) == FIX_FINDINGS or len(json.dumps([*chosen, item])) > FIX_INPUT_CHARACTERS:
            break
        chosen.append(item)
    return json.dumps(chosen) if chosen else ""


def fixing(api, env, blocking):
    """What the summary says about a fix, and the findings for the fix job (or nothing)."""
    if env.get("FIXING") == "no-key":
        return (
            "No fix is proposed: add the Actions secret ANTHROPIC_API_KEY, and Claude Code "
            "proposes one as a draft pull request."
        ), ""
    if env.get("FIXING") != "on":
        return "This run proposes no fix.", ""
    findings = for_the_fix(blocking)
    if not findings:
        return "No fix is proposed: none of these is fixed by a change to the source.", ""
    branch = f"security-fix/{(env.get('HEAD_SHA') or env['GITHUB_SHA'])[:12]}-"
    try:
        tried = api(f"repos/{env['GITHUB_REPOSITORY']}/git/matching-refs/heads/{branch}")
    except NotEvaluated as error:
        return f"No fix is proposed. {markdown(error)}", ""
    if tried:
        return "No fix is proposed: this commit has a security-fix/ branch already.", ""
    count = len(json.loads(findings))
    return (
        f"Claude Code now tries to fix {count} of these {len(blocking)}, the most severe that a "
        "change to the source can fix. A person reviews the result."
    ), findings


def summary(title, lines):
    covered = (
        "Read: open code scanning alerts and open Dependabot alerts. Not covered: secret scanning "
        "alerts, which the workflow's token cannot read. Push protection stops new secrets."
    )
    return "\n".join([f"## Security gate: {title}", "", *lines, "", covered, ""])


def check(env, api=github, **timing):
    """The exit code, the summary and the findings for the fix job."""
    try:
        blocking, notes = evaluate(api, env, **timing)
    except NotEvaluated as error:
        print(f"::error::Security gate not evaluated: {command(error)}")
        return NOT_EVALUATED, summary("not evaluated", [markdown(error, 600)]), ""
    if not blocking:
        print("No open critical, high or medium alert.")
        return PASSED, summary("passed", ["No open critical, high or medium alert.", *notes]), ""
    for item in blocking:
        found = f"{item['severity']}: {item['rule']} in {place(item)} {item['url']}"
        print(f"::error::{command(found)}")
    message, findings = fixing(api, env, blocking)
    rows = [
        f"| {item['severity']} | {markdown(item['rule'])} | {markdown(place(item))} "
        f"| [{markdown(item['tool'])}]({item['url']}) |"
        for item in blocking[:SUMMARY_ROWS]
    ]
    if len(blocking) > SUMMARY_ROWS:
        rows += ["", f"{len(blocking) - SUMMARY_ROWS} more are not listed."]
    counts = [(level, sum(item["severity"] == level for item in blocking)) for level in BLOCKING]
    lines = [
        ", ".join(f"{count} {level}" for level, count in counts if count) + ".",
        "",
        "| Severity | Rule | Place | Alert |",
        "| --- | --- | --- | --- |",
        *rows,
        *(line for note in [*notes, message] for line in ("", note)),
    ]
    return BLOCKED, summary("blocked", lines), findings


def protected(path):
    parts = path.lower().split("/")
    return (
        any(part in PROTECTED_NAMES or part.startswith(PROTECTED_PREFIXES) for part in parts)
        or parts[-1] in MANIFESTS
        or MANIFEST_NAME.fullmatch(parts[-1]) is not None
    )


def changed_lines(part):
    """The lines one file of a diff loses and gains, without the file names in its header."""
    lines = part.partition("\n@@")[2].split("\n")
    return [[line[1:] for line in lines if line.startswith(sign)] for sign in "-+"]


def gains(pattern, removed, added):
    """Whether the added lines hold a match that the removed lines did not."""
    old, new = (
        Counter(match[0].strip() for match in map(pattern.search, lines) if match)
        for lines in (removed, added)
    )
    return bool(new - old)


def patch_problems(entries, diff):
    """Why a staged patch is refused: entries are (old mode, new mode, status, path)."""
    if not entries:
        return ["It changes nothing."]
    problems = []
    if len(entries) > MAX_PATCH_FILES:
        problems.append(f"It changes more than {MAX_PATCH_FILES} files.")
    for old, new, status, path in entries:
        if status == "D":
            problems.append(f"It deletes {path}.")
        elif new not in FILE_MODES or old not in (*FILE_MODES, "000000"):
            problems.append(f"It changes a link or a submodule: {path}.")
        if protected(path):
            problems.append(f"It changes a protected file: {path}.")
    for part in re.split(r"(?m)^diff --git ", diff)[1:]:
        removed, added = changed_lines(part)
        if gains(SILENCED, removed, added):
            problems.append("It adds a comment that silences a scanner.")
        if gains(SKIPPED, removed, added):
            problems.append("It skips a test.")
        if sum(map(bool, map(TEST_START.match, removed))) > sum(
            map(bool, map(TEST_START.match, added))
        ):
            problems.append("It removes a test.")
    return list(dict.fromkeys(problems))


def git(root, *args):
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, timeout=60)
    if result.returncode:
        raise ValueError(f"git {args[0]} failed")
    return result.stdout.decode("utf-8", errors="replace")


def check_patch(patch, root):
    """Put the patch in the index of a clean checkout, and say why it is refused."""
    size = patch.stat().st_size
    if not size:
        return ["It changes nothing."]
    if size > MAX_PATCH_BYTES:
        return [f"It is larger than {MAX_PATCH_BYTES} bytes."]
    try:
        git(root, "apply", "--cached", "--whitespace=nowarn", str(patch.resolve()))
    except ValueError:
        return ["It does not apply to the commit it was made for."]
    diff = ("diff", "--cached", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color")
    raw = git(root, *diff, "--raw", "-z", "HEAD").split("\0")[:-1]
    entries = []
    for info, path in zip(raw[::2], raw[1::2]):
        old, new, _, _, status = info.lstrip(":").split(" ")
        entries.append((old, new, status, path))
    return patch_problems(entries, git(root, *diff, "--text", "--unified=0", "HEAD"))


def append(name, value):
    if os.environ.get(name):
        with open(os.environ[name], "a", encoding="utf-8", newline="\n") as handle:
            handle.write(value)


def main(argv=None):
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("check")
    patch = commands.add_parser("check-patch")
    patch.add_argument("--patch", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.action == "check":
        code, report, findings = check(os.environ)
        append("GITHUB_STEP_SUMMARY", report)
        append("GITHUB_OUTPUT", f"findings={findings}\n")
        return code
    problems = check_patch(args.patch, Path.cwd())
    for problem in problems:
        print(f"::error::The proposed fix is refused. {command(problem)}")
    if problems:
        lines = ["The proposed fix is refused:", "", *(f"- {markdown(p)}" for p in problems), ""]
        append("GITHUB_STEP_SUMMARY", "\n".join(lines))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
