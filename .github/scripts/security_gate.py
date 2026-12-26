#!/usr/bin/env python3
"""
Block a commit of this repository on its critical, high and medium security alerts and advisories.

Usage (.github/workflows/security-gate.yml):
  python3 security_gate.py check                     wait for CodeQL, then judge the open alerts
  python3 security_gate.py findings --output FILE    write what the model gets to fix to a file
  python3 security_gate.py check-patch --patch FILE  judge a proposed fix and put it in git's index

check exits 0 only when every answer was read and nothing blocks. It exits 1 when an alert blocks,
and 2 when the gate could not be evaluated: an answer that is missing, refused or malformed, an
analysis with an error, or a CodeQL run that did not finish in time is never a pass.

GitHub's default CodeQL setup analyzes the head commit of a pull request under refs/pull/N/head; a
CodeQL workflow would analyze the merge commit under refs/pull/N/merge. Either is accepted. CodeQL's
alerts describe the last commit analyzed there, so a commit is judged only while it is that one. The
alerts of both refs are read, because the model reviews upload theirs under refs/pull/N/merge. The
gate waits for CodeQL only, so an alert of another tool can be from an earlier commit: it blocks, and
no fix is started for it.

An empty list of Dependabot alerts proves nothing: GitHub can know an advisory and have no alert. So
the gate also reads the advisories that GitHub lists for the packages of the commit, on a pull
request of its merge commit. GitHub leaves files out of that list without a word, so every lockfile
has to be in it, and the actions and the exactly pinned Python packages are looked up one by one in
GitHub's advisory database, under every spelling that it has of their names. Each advisory blocks
unless a person dismissed its Dependabot alert. An open alert blocks too, except on a pull request
or on dev when the commit no longer has what it is about: alerts describe main.

Anyone can read the log, the summary, the annotations and the outputs of a run, and GitHub shows an
open alert only to people with write access. So what is printed here holds counts by severity and
tool, and alert numbers with links: never a rule, file, line, message or package. The findings go
to a file only.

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
# Every change is merged here first, and from here into the default branch.
DEVELOPMENT = "refs/heads/dev"
# How GitHub writes the author of a pull request that Dependabot opened. No person can have this name.
DEPENDABOT = "dependabot[bot]"

WAIT_SECONDS = 45 * 60
POLL_SECONDS = 30
# For every page of an answer: the Python advisories were 72 pages in December 2026 and took a minute.
ANSWER_SECONDS = 5 * 60
ATTEMPTS = 3
# The newest commit may lack a category: its upload is late, or that language failed. With one commit
# to compare with, the next one would then pass without that language.
EARLIER_COMMITS = 3

# The first commit of this repository. It has no lockfile, so GitHub's comparison with it lists every
# package of a later commit's lockfiles, with its advisories. Of several files of one kind in a
# folder, such as workflows, it lists only one, and nothing in the answer says so.
FIRST_COMMIT = "c0655f04b8256fb039b0a958866abb24e041c073"
# GitHub sends this header with every comparison of dependencies, and fills it when a part is missing.
INCOMPLETE = re.compile(r"(?im)^x-github-dependency-graph-snapshot-warnings:[ \t]*\S")
HEADERS = re.compile(r"(?m)^HTTP/\S+ \d{3}.*\n(?:.+\n)*\n")

LOCKFILE = re.compile(
    r"(?:.*/)?(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|bun\.lockb|[^/]+\.lock)"
)
# The files that name exact versions and that the comparison can leave out, by ecosystem, and how
# they name one: uses: owner/action@commit # v1.2.3, and package==1.2.3.
PINS = {
    "actions": (
        re.compile(r"\.github/workflows/[^/]+\.ya?ml|(?:.*/)?action\.ya?ml"),
        re.compile(
            r"""(?m)^[^#\n]*\buses["']?:\s*["']?([\w.-]+/[\w.-]+)(?:/[\w./-]+)?"""
            r"""@(?:[0-9a-f]{40}\b["']?(?:[ \t]+\#[ \t]*(\S+))?|([^\s"'#,}]+))"""
        ),
    ),
    "pip": (
        re.compile(
            r"(?:.*/)?(?:pyproject\.toml|[\w.-]*requirements[\w.-]*\.(?:in|txt)"
            r"|requirements/[^/]+\.(?:in|txt))"
        ),
        re.compile(
            r"""(?m)(?:^[ \t]*|["'])([A-Za-z0-9][\w.-]*)[ \t]*(?:\[[\w., \t-]*\])?[ \t]*"""
            r"""={2,3}[ \t]*([\w.!+-]+)(?![\w.!+*-])"""
        ),
    ),
}
RELEASE = re.compile(r"v?\d+\.\d+\.\d+")
VERSION = re.compile(r"v?(\d+(?:\.\d+)*)(-[\w.-]+|\.?(?:a|b|rc|dev)\d+)?(?:\+[\w.-]+)?")
BOUND = re.compile(r"(<=|>=|<|>|=)\s*(\d+(?:\.\d+)*)")

AI_SCAN = "AI Scan"
AI_SCAN_HINT = (
    "GitHub closes an AI Scan alert by itself only when the line it names changes, and a push starts "
    "no AI Scan. After the fix, start an AI Scan on the default branch. If the alert stays open "
    "although the code is fixed, close it on GitHub with the owner's yes."
)

LISTED = "Dependency graph"
LISTED_HINT = (
    "Dependency graph counts the advisories that GitHub lists for the packages of this commit and that "
    "have no open alert. To see them, run npm audit next to each npm lockfile, and look up the actions "
    "and the pinned Python packages on https://github.com/advisories. Then update them. An action "
    "without an exact version, such as v1.2.3, counts with every advisory it ever had."
)
EARLIER_HINT = (
    "Alerts from an earlier commit: {}. The review that found them has not reported on this commit. "
    "They block, and no fix is proposed for them. Run the gate again when the review ends."
)
WHERE = (
    "Select an alert number for its rule and place, then fix the cause and push. The links open only "
    "for people with write access. This page is public, so it says no more."
)

SUMMARY_LINKS = 500
# What one model run can finish: a fix and its test for each finding stay below MAX_PATCH_FILES.
FIX_FINDINGS = 10
# What the model can read of the file at once.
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
PROTECTED_PREFIXES = (".git", ".semgrep", ".eslint", "eslint.config.")
# What a build installs or runs, how the tests are collected and what the linter checks.
MANIFESTS = {
    ".npmrc",
    ".ruff.toml",
    "bun.lockb",
    "go.mod",
    "go.sum",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "package.json",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "pytest.ini",
    "ruff.toml",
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


def github(endpoint, *, pages=False, comparison=False, run=subprocess.run, sleep=time.sleep):
    """
    One GET through gh; with pages, every page of a list as one list.

    A comparison of dependencies has pages too, and is no answer while GitHub marks it as incomplete.
    """
    name = endpoint.split("?")[0]
    options = ["--paginate", "--include" if comparison else "--slurp"]
    args = ["gh", "api", *(options if pages or comparison else []), endpoint]
    for attempt in range(1, ATTEMPTS + 1):
        status = ""
        try:
            result = run(
                args, capture_output=True, text=True, encoding="utf-8", timeout=ANSWER_SECONDS
            )
        except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError):
            result = None
        if result is not None and result.returncode == 0:
            if not (comparison and INCOMPLETE.search(result.stdout)):
                break
            problem = (
                "GitHub marks its comparison of the dependencies as incomplete. Run the gate again "
                "in a few minutes."
            )
        else:
            if result is not None:
                status = "".join(re.findall(r"\(HTTP (\d{3})\)", result.stderr or "")[-1:])
            problem = f"GitHub gave no answer for {name} (HTTP {status or 'unknown'})."
        # A refusal stays one; a server error, a lost connection or a missing part may not.
        if status.startswith("4") or attempt == ATTEMPTS:
            raise NotEvaluated(problem)
        sleep(POLL_SECONDS)
    try:
        if comparison:
            # Without the headers nothing says that the comparison is complete.
            start, *bodies = HEADERS.split(result.stdout)
            answer = [json.loads(body) for body in bodies]
            if start or not bodies:
                raise ValueError
        else:
            answer = json.loads(result.stdout)
        if pages or comparison:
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
        if env["GITHUB_REF"] not in (base, DEVELOPMENT):
            raise NotEvaluated(
                f"GitHub runs CodeQL for {env['BASE_BRANCH']}, dev and pull requests into them, not for "
                f"{env['GITHUB_REF']}. Open a pull request into dev instead."
            )
        return [(env["GITHUB_REF"], env["GITHUB_SHA"])], base
    if env.get("HEAD_REPOSITORY") != env["GITHUB_REPOSITORY"]:
        raise NotEvaluated(
            "This pull request comes from a fork, and GitHub runs no CodeQL analysis for it. A "
            "maintainer who has read the change can push it to a branch of this repository and "
            "open a pull request from there."
        )
    if env.get("PR_AUTHOR") == DEPENDABOT:
        raise NotEvaluated(
            "Dependabot opened this pull request, and GitHub runs no CodeQL analysis for it. A "
            "maintainer who has read the change can push it to a new branch of this repository and "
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


def wait_for_codeql(
    api, repository, refs, expected, *, wait=WAIT_SECONDS, clock=time.monotonic, sleep=time.sleep
):
    """The analyzed ref, its commit and its results, once every expected category is there."""
    deadline = clock() + wait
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
                f"CodeQL did not finish within {wait // 60} minutes. "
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


def code_alerts(api, repository, server, ref, commit, results, analyzed):
    """The open alerts of a ref. One that was found on another commit is marked as earlier."""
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
        item = {
            "severity": rule_severity(rule),
            "tool": text(field(alert, "tool", "name")),
            "rule": text(rule.get("id")),
            "description": text(rule.get("description"))[:300],
            "file": text(field(alert, "most_recent_instance", "location", "path")),
            "line": field(alert, "most_recent_instance", "location", "start_line"),
            "message": text(field(alert, "most_recent_instance", "message", "text"))[:600],
            "url": numbered(alert, "code-scanning", repository, server),
        }
        # Where CodeQL has analyzed the commit, its alerts are about this commit.
        current = analyzed and item["tool"] == "CodeQL"
        if not current and field(alert, "most_recent_instance", "commit_sha") != commit:
            item["earlier"] = True
        alerts.append(item)
    return alerts


def dependency(level, tool, url=None):
    return {"severity": level if level in RANK else "medium", "tool": tool, "url": url}


def one_spelling(package, ecosystem="pip"):
    """The same package can be written Pillow and pillow, or a_b and a-b."""
    # For actions, a_b and a-b are two repositories.
    return package.lower() if ecosystem == "actions" else re.sub(r"[-_.]+", "-", package.lower())


def advisory_key(manifest, package, identifier):
    return manifest, one_spelling(package), identifier


def ordered(version):
    """A version that can be compared, a pre-release before its release, or nothing."""
    match = VERSION.fullmatch(version)
    if not match:
        return None
    numbers = [int(part) for part in match[1].split(".")]
    while numbers and not numbers[-1]:
        numbers.pop()
    return numbers, not match[2]


def within(version, limits):
    """Whether a version is in a range such as ">= 2.0.0, < 2.1.3". What is unclear is not."""
    version = ordered(version)
    bounds = [BOUND.fullmatch(limit.strip()) for limit in limits.split(",")]
    if not version or not all(bounds):
        return False
    compared = [(bound[1], ordered(bound[2])) for bound in bounds]
    return all(
        (sign in ("<", "<=") and version < limit)
        or (sign in (">", ">=") and version > limit)
        or (sign in ("<=", ">=", "=") and version == limit)
        for sign, limit in compared
    )


def dependency_alerts(api, repository, server):
    """The open Dependabot alerts, and the ranges a person dismissed, by their advisory's key."""
    opened, dismissed = [], {}
    query = "state=open,dismissed&per_page=100"
    for alert in api(f"repos/{repository}/dependabot/alerts?{query}", pages=True):
        key = advisory_key(
            text(field(alert, "dependency", "manifest_path")),
            text(field(alert, "dependency", "package", "name")),
            text(field(alert, "security_advisory", "ghsa_id")),
        )
        # A rule or an app can dismiss an alert too. Only a person's decision counts.
        by_a_person = field(alert, "dismissed_by", "type") == "User"
        if alert.get("state") == "dismissed" and by_a_person:
            limits = text(field(alert, "security_vulnerability", "vulnerable_version_range"))
            dismissed.setdefault(key, []).append(limits)
            continue
        level = field(alert, "security_vulnerability", "severity")
        url = numbered(alert, "dependabot", repository, server)
        opened.append((key, dependency(level, "Dependabot", url)))
    return opened, dismissed


def add_advisory(found, manifest, package, version, identifier, level):
    if not re.fullmatch(r"GHSA(-\w{4}){3}", text(identifier)):
        raise NotEvaluated("An advisory of a package has no identifier.")
    key = advisory_key(manifest, package, identifier)
    found.setdefault(key, (dependency(level, LISTED), set()))[1].add(version)


def advisories(api, repository, commit):
    """The advisories and their versions that GitHub's comparison lists, and the files in it."""
    found, manifests = {}, set()
    endpoint = f"repos/{repository}/dependency-graph/compare/{FIRST_COMMIT}...{commit}"
    for item in api(endpoint, comparison=True):
        manifest, package = text(item.get("manifest")), text(item.get("name"))
        change = item.get("change_type")
        if change not in ("added", "removed") or not manifest or not package:
            raise NotEvaluated("A package that GitHub lists has no type, manifest or name.")
        # Only the first commit had it.
        if change == "removed":
            continue
        manifests.add(manifest)
        for advisory in listed(item.get("vulnerabilities"), "the advisories of a package"):
            identifier, level = advisory.get("advisory_ghsa_id"), advisory.get("severity")
            add_advisory(found, manifest, package, text(item.get("version")), identifier, level)
    if not manifests:
        raise NotEvaluated("GitHub lists no packages for this commit.")
    return found, manifests


def tracked(commit, root="."):
    """The path of every file of a commit, with its text when it can name an exact version."""
    try:
        paths = git(root, "ls-tree", "-r", "-z", "--full-tree", "--name-only", commit).split("\0")
        return {
            path: git(root, "show", f"{commit}:{path}")
            if any(name.fullmatch(path) for name, _ in PINS.values())
            else ""
            for path in paths
            if path
        }
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise NotEvaluated("The files of this commit cannot be read.") from None


def pins(files):
    """The files by ecosystem, package and version. An action without an exact version has none."""
    found = {}
    for path, content in files.items():
        for ecosystem, (name, pin) in PINS.items():
            for package, *versions in pin.findall(content) if name.fullmatch(path) else ():
                version = "".join(versions)
                if ecosystem == "actions":
                    version = version.lstrip("v") if RELEASE.fullmatch(version) else ""
                found.setdefault((ecosystem, package, version), set()).add(path)
    return found


def spellings(api, ecosystem):
    """The names that GitHub's advisories have for each package, by their one spelling."""
    names = {}
    for advisory in api(f"advisories?ecosystem={ecosystem}&per_page=100", pages=True):
        for affected in listed(advisory.get("vulnerabilities"), "the packages of an advisory"):
            name = text(field(affected, "package", "name"))
            names.setdefault(one_spelling(name, ecosystem), set()).add(name)
    if not names:
        raise NotEvaluated(f"GitHub lists no advisories for {ecosystem}.")
    return names


def add_pinned(api, files, found):
    """Add what GitHub's advisory database has on the versions that the files of a commit name."""
    spelled = {}
    for (ecosystem, package, version), paths in sorted(pins(files).items()):
        if ecosystem not in spelled:
            spelled[ecosystem] = spellings(api, ecosystem)
        # GitHub looks a name up letter for letter, and its advisories have both Pillow and pillow.
        names = {package, *spelled[ecosystem].get(one_spelling(package, ecosystem), ())}
        # Without a version, GitHub answers with every advisory of the package.
        affects = ",".join(f"{name}@{version}" if version else name for name in sorted(names))
        query = f"ecosystem={ecosystem}&affects={quote(affects, safe='')}&per_page=100"
        for advisory in api(f"advisories?{query}", pages=True):
            if advisory.get("withdrawn_at"):
                continue
            identifier, level = advisory.get("ghsa_id"), advisory.get("severity")
            for path in paths:
                add_advisory(found, path, package, version, identifier, level)


def judged_dependencies(api, files, env):
    """The open alerts and the advisories without one, and how many alerts the change fixes."""
    repository = env["GITHUB_REPOSITORY"]
    # On a pull request this is the merge commit: what the base branch would have.
    present, manifests = advisories(api, repository, env["GITHUB_SHA"])
    paths = files(env["GITHUB_SHA"])
    left_out = sorted(path for path in paths if LOCKFILE.fullmatch(path) and path not in manifests)
    if left_out:
        raise NotEvaluated(
            f"GitHub's comparison of the dependencies leaves out {', '.join(left_out)}, so nothing "
            "says which advisories its packages have. Run the gate again in a few minutes."
        )
    add_pinned(api, paths, present)
    opened, dismissed = dependency_alerts(api, repository, env["GITHUB_SERVER_URL"])
    fixed = set()
    if env["EVENT_NAME"] == "pull_request" or env["GITHUB_REF"] == DEVELOPMENT:
        # That a file is left out says nothing about the alert, unless the file is gone.
        fixed = {
            key
            for key, _ in opened
            if key not in present and (key[0] in manifests or key[0] not in paths)
        }
    if fixed:
        # GitHub lists no advisory for a range of versions. So an alert is fixed only when its advisory
        # was listed before.
        fixed &= advisories(api, repository, env["BASE_SHA"])[0].keys()
    kept = [(key, item) for key, item in opened if key not in fixed]
    alerted = {key for key, item in kept if item["severity"] in BLOCKING}
    unalerted = [
        item
        for key, (item, versions) in present.items()
        if key not in alerted
        # A dismissed alert was about its range of versions, and about no other version.
        and not all(
            any(within(version, limits) for limits in dismissed.get(key, ()))
            for version in versions
        )
    ]
    return [item for _, item in kept] + unalerted, len(opened) - len(kept)


def judged_code_alerts(api, env, **timing):
    """The open code scanning alerts of the commit under test, and of no other commit."""
    repository, server = env["GITHUB_REPOSITORY"], env["GITHUB_SERVER_URL"]
    refs, base = target(env)
    expected = expected_categories(api, repository, base, {commit for _, commit in refs})
    analyzed, commit, results = wait_for_codeql(api, repository, refs, expected, **timing)
    found = {}
    # An alert that is open on either ref is open.
    for ref, tested in refs:
        count = results if ref == analyzed else 0
        for item in code_alerts(api, repository, server, ref, tested, count, ref == analyzed):
            if item["url"] not in found or "earlier" not in item:
                found[item["url"]] = item
    still_the_newest(api, repository, analyzed, commit, expected)
    return list(found.values())


def worst_first(found):
    blocking = [item for item in found if item["severity"] in BLOCKING]
    return sorted(blocking, key=lambda item: RANK[item["severity"]])


def evaluate(api, files, env, **timing):
    """The blocking alerts of the commit under test, most severe first, and notes on the rest."""
    found = judged_code_alerts(api, env, **timing)
    dependencies, fixed = judged_dependencies(api, files, env)
    blocking = worst_first(found + dependencies)
    notes = [f"Open Dependabot alerts that this change fixes: {fixed}."] if fixed else []
    earlier = sum("earlier" in item for item in blocking)
    if earlier:
        notes.append(EARLIER_HINT.format(earlier))
    for tool, hint in ((AI_SCAN, AI_SCAN_HINT), (LISTED, LISTED_HINT)):
        if any(item["tool"] == tool for item in blocking):
            notes.append(hint)
    return blocking, notes


def markdown(value, limit=300):
    """Text from an alert, on one line, that Markdown draws as it is."""
    line = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
    return re.sub(r"([!-/:-@\[-`{-~])", r"\\\1", line[:limit])


def command(value):
    """Text for the message of a workflow command."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def for_the_fix(blocking):
    """The first findings a source change can fix, as JSON, as many as one run takes, or nothing."""
    chosen, content = [], ""
    for item in blocking:
        # A fix is public and costs money, and this commit may already have fixed an earlier alert.
        # Manifests, workflows and the like are refused in a patch; Dependabot updates packages.
        if "earlier" in item or not item.get("file") or protected(item["file"]):
            continue
        # One field to a line: the model's Read tool can cut a long line.
        longer = json.dumps([*chosen, item], indent=1)
        if len(chosen) == FIX_FINDINGS or len(longer) > FIX_INPUT_CHARACTERS:
            break
        chosen.append(item)
        content = longer
    return content


def fixing(api, env, blocking):
    """What the summary says about a fix, and whether the fix job has something to do."""
    if env.get("FIXING") == "no-key":
        return (
            "No fix is proposed: add the Actions secret ANTHROPIC_API_KEY, and Claude Code "
            "proposes one as a draft pull request, which is public."
        ), False
    if env.get("FIXING") != "on":
        return "This run proposes no fix.", False
    findings = for_the_fix(blocking)
    if not findings:
        return "No fix is proposed: no alert of this commit is fixed by a source change.", False
    branch = f"security-fix/{(env.get('HEAD_SHA') or env['GITHUB_SHA'])[:12]}-"
    try:
        tried = api(f"repos/{env['GITHUB_REPOSITORY']}/git/matching-refs/heads/{branch}")
    except NotEvaluated as error:
        return f"No fix is proposed. {markdown(error)}", False
    if tried:
        return "No fix is proposed: this commit has a security-fix/ branch already.", False
    count = len(json.loads(findings))
    return (
        f"Claude Code now tries to fix {count} of these {len(blocking)}, the most severe that a "
        "change to the source can fix. The proposal is public, and a person reviews it."
    ), True


def write_findings(env, output, api=github, **timing):
    """The exit code of the fix job's own reading: the gate's checks, and nothing printed of it."""
    try:
        # The gate has waited for CodeQL already.
        found = judged_code_alerts(api, env, wait=0, **timing)
    except NotEvaluated as error:
        print(f"::error::The findings could not be read: {command(error)}")
        return NOT_EVALUATED
    findings = for_the_fix(worst_first(found))
    if not findings:
        print("::error::The gate's findings are closed by now, so there is nothing to fix.")
        return BLOCKED
    output.write_text(findings + "\n", encoding="utf-8", newline="\n")
    return PASSED


def summary(title, lines):
    covered = (
        "Read: open code scanning alerts, open Dependabot alerts and the advisories that GitHub lists "
        "for the packages and the actions. Not covered: secret scanning alerts, which the workflow's token cannot "
        "read. Push protection stops new secrets."
    )
    return "\n".join([f"## Security gate: {title}", "", *lines, "", covered, ""])


def check(env, api=github, files=tracked, **timing):
    """The exit code, the summary and whether the fix job has something to do."""
    try:
        blocking, notes = evaluate(api, files, env, **timing)
    except NotEvaluated as error:
        print(f"::error::Security gate not evaluated: {command(error)}")
        return NOT_EVALUATED, summary("not evaluated", [markdown(error, 600)]), False
    if not blocking:
        clear = "No critical, high or medium alert or advisory."
        print(clear)
        return PASSED, summary("passed", [clear, *notes]), False
    counts = Counter(item["severity"] for item in blocking)
    total = ", ".join(f"{counts[level]} {level}" for level in BLOCKING if counts[level]) + "."
    print(f"::error::Security gate blocked: {total}")
    groups = {}
    for item in blocking:
        groups.setdefault((item["severity"], item["tool"]), []).append(item["url"])
    rows = []
    for (level, tool), urls in groups.items():
        known = [url for url in urls if url]
        print(command(f"{level}, {tool}: {len(urls)} {' '.join(known)}".rstrip()))
        links = [f"[{url.rpartition('/')[2]}]({url})" for url in known[:SUMMARY_LINKS]]
        if len(known) > SUMMARY_LINKS:
            links.append(f"{len(known) - SUMMARY_LINKS} more")
        rows.append(f"| {level} | {markdown(tool)} | {len(urls)} | {', '.join(links)} |")
    message, fix = fixing(api, env, blocking)
    lines = [
        total,
        "",
        "| Severity | Tool | Open | Alerts |",
        "| --- | --- | --- | --- |",
        *rows,
        *(line for note in [WHERE, *notes, message] for line in ("", note)),
    ]
    return BLOCKED, summary("blocked", lines), fix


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
    """
    Why a staged patch is refused: entries are (old mode, new mode, status, path).

    The reasons are public and a refused patch is not, so they name no file.
    """
    if not entries:
        return ["It changes nothing."]
    problems = []
    if len(entries) > MAX_PATCH_FILES:
        problems.append(f"It changes more than {MAX_PATCH_FILES} files.")
    for old, new, status, path in entries:
        if status == "D":
            problems.append("It deletes a file.")
        elif new not in FILE_MODES or old not in (*FILE_MODES, "000000"):
            problems.append("It changes a link or a submodule.")
        if protected(path):
            problems.append("It changes a protected file.")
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
    findings = commands.add_parser("findings")
    findings.add_argument("--output", required=True, type=Path)
    patch = commands.add_parser("check-patch")
    patch.add_argument("--patch", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.action == "check":
        code, report, fix = check(os.environ)
        append("GITHUB_STEP_SUMMARY", report)
        append("GITHUB_OUTPUT", f"fix={str(fix).lower()}\n")
        return code
    if args.action == "findings":
        return write_findings(os.environ, args.output)
    problems = check_patch(args.patch, Path.cwd())
    for problem in problems:
        print(f"::error::The proposed fix is refused. {command(problem)}")
    if problems:
        lines = ["The proposed fix is refused:", "", *(f"- {markdown(p)}" for p in problems), ""]
        append("GITHUB_STEP_SUMMARY", "\n".join(lines))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
