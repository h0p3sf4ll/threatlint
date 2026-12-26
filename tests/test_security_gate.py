"""Feature: the security gate passes only when every answer was read and no alert blocks.

.github/scripts/security_gate.py waits for CodeQL, reads the open alerts and judges a proposed
patch, and publishes no detail of an open alert. GitHub is a dictionary of answers here, time is a
counter, and only the patch scenarios start a program: git, on a scratch repository. The workflow
around the script is read in tests/test_ci_github_workflows_invariants.py.
"""

import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest
from helpers.ci_workflows import rendered
from helpers.git_scratch import Scratch
from helpers.scripts import load

ROOT = Path(__file__).resolve().parents[1]
GATE = load("security_gate", ROOT / ".github" / "scripts" / "security_gate.py")

HEAD, MERGE, OLD, NEWER = "a" * 40, "b" * 40, "c" * 40, "e" * 40
ADVISORY, OTHER = "GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"
MAIN, PR_HEAD, PR_MERGE = "refs/heads/main", "refs/pull/7/head", "refs/pull/7/merge"
PUSH = {
    "GITHUB_REPOSITORY": "fixture/repo",
    "GITHUB_SERVER_URL": "https://github.com",
    "EVENT_NAME": "push",
    "GITHUB_REF": MAIN,
    "GITHUB_SHA": HEAD,
    "BASE_BRANCH": "main",
    "FIXING": "on",
}
PULL_REQUEST = {
    **PUSH,
    "EVENT_NAME": "pull_request",
    "GITHUB_REF": PR_MERGE,
    "GITHUB_SHA": MERGE,
    "BASE_SHA": OLD,
    "HEAD_SHA": HEAD,
    "PR_NUMBER": "7",
    "HEAD_REPOSITORY": "fixture/repo",
}

# A push to dev has what main does not have yet, so it is compared with main.
DEV = "refs/heads/dev"
DEV_PUSH = {**PUSH, "GITHUB_REF": DEV, "BASE_SHA": OLD}


def analysis(category, commit=HEAD, error="", results=0):
    return {"category": category, "commit_sha": commit, "error": error, "results_count": results}


def code_alert(number=1, level="high", severity="error", state="open", ref=MAIN, **changes):
    commit = changes.pop("commit", MERGE if ref == PR_MERGE else HEAD)
    location = {"path": changes.pop("path", "src/app.py"), "start_line": 12}
    return {
        "number": number,
        "state": state,
        "tool": {"name": changes.pop("tool", "CodeQL")},
        "rule": {"id": "py/rule", "security_severity_level": level, "severity": severity},
        "most_recent_instance": {
            "ref": ref,
            "state": state,
            "commit_sha": commit,
            "location": location,
        },
        **changes,
    }


def dependency_alert(level="high", number=4, **changes):
    return {
        "number": number,
        "state": "open",
        "dependency": {"package": {"name": "left-pad"}, "manifest_path": "web/package-lock.json"},
        "security_advisory": {"ghsa_id": ADVISORY},
        "security_vulnerability": {
            "severity": level,
            "vulnerable_version_range": changes.pop("limits", ">= 1.0.0, < 1.4.2"),
        },
        **changes,
    }


def dismissed_alert(by="User", **changes):
    return dependency_alert(state="dismissed", dismissed_by=by and {"type": by}, **changes)


def package(*advisories, severity="high", **changes):
    """One package of a commit, as GitHub's comparison with the first commit lists it."""
    return {
        "change_type": "added",
        "manifest": "web/package-lock.json",
        "name": "left-pad",
        "version": "1.4.1",
        "vulnerabilities": [
            {"advisory_ghsa_id": advisory, "severity": severity} for advisory in advisories
        ],
        **changes,
    }


def pinned(*identifiers, severity="high", **changes):
    """What GitHub's advisory database answers for one version of a package."""
    return [{"ghsa_id": name, "severity": severity, **changes} for name in identifiers]


def affecting(*names):
    """One advisory in the list of all advisories, for these packages."""
    return {"vulnerabilities": [{"package": {"name": name.split("@")[0]}} for name in names]}


CLEAN = (package(),)
LOCKFILES = {"web/package-lock.json": ""}


class GitHub:
    """
    Answers by kind and ref. A list of lists of analyses is given out one poll at a time, and a
    dictionary of alerts by ref. Packages are those of the commit under test, and base those of the
    base branch of a pull request. Files are the tracked files of the commit under test, and known is
    what the advisory database has, by ecosystem and package@version, spelled exactly like this. By
    ecosystem alone, it is the list of all advisories, which otherwise names these packages.
    """

    def __init__(
        self,
        analyses,
        alerts=(),
        dependencies=(),
        branches=(),
        packages=CLEAN,
        base=CLEAN,
        files=(),
        known=(),
    ):
        self.analyses = {ref: list(polls) for ref, polls in analyses.items()}
        self.answers = {
            "code-scanning/alerts": alerts,
            "dependabot/alerts": dependencies,
            "git/matching-refs": branches,
            "dependency-graph/compare": packages,
            **{f"advisories {name}": answer for name, answer in dict(known).items()},
        }
        self.files = {**LOCKFILES, **dict(files)}
        self.base = base
        self.asked = []
        self.now = 0

    def __call__(self, endpoint, pages=False, comparison=False):
        self.asked.append((endpoint, pages or comparison))
        path, _, query = endpoint.partition("?")
        kind = "/".join(path.split("/")[3:5])
        if kind == "code-scanning/analyses":
            polls = self.analyses.get(query.split("ref=")[1], [[]])
            return polls.pop(0) if len(polls) > 1 else polls[0]
        if path == "advisories":
            asked = parse_qs(query, strict_parsing=True)
            kind = f"advisories {asked['ecosystem'][0]}"
            if "affects" in asked:
                names = [f"{kind} {name}" for name in asked["affects"][0].split(",")]
                answers = [self.answers[name] for name in names if name in self.answers]
                refused = [answer for answer in answers if isinstance(answer, Exception)]
                kind += " affects"
                self.answers[kind] = refused[0] if refused else sum(answers, [])
            else:
                names = [name.split(" ")[2] for name in self.answers if name.startswith(f"{kind} ")]
                self.answers.setdefault(kind, [affecting("other", *names)])
        answer = self.answers[kind]
        assert comparison is (kind == "dependency-graph/compare")
        if comparison and path.endswith(f"/{GATE.FIRST_COMMIT}...{OLD}"):
            answer = self.base
        if isinstance(answer, dict):
            answer = answer.get(query.split("ref=")[1], ())
        if isinstance(answer, Exception):
            raise answer
        return list(answer)

    def tracked(self, commit):
        # The files of the very commit whose packages were compared.
        assert any(endpoint.endswith(f"...{commit}") for endpoint, _ in self.asked)
        return self.files

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def ready(alerts=(), dependencies=(), **options):
    """GitHub once CodeQL has analyzed the pushed commit and the one before it."""
    main = [analysis("python"), analysis("python", OLD)]
    return GitHub({MAIN: [main]}, alerts, dependencies, **options)


def pulled(alerts=(), dependencies=(), **options):
    """GitHub once CodeQL has analyzed the head commit of the pull request."""
    analyses = {MAIN: [[analysis("python", OLD)]], PR_HEAD: [[analysis("python")]]}
    return GitHub(analyses, alerts, dependencies, **options)


def check(api, env=PUSH):
    return GATE.check(env, api, api.tracked, clock=api.clock, sleep=api.sleep)


@pytest.mark.parametrize(
    "level,severity,expected",
    [
        ("critical", "note", "critical"),
        ("high", "note", "high"),
        ("medium", "note", "medium"),
        ("low", "error", None),
        ("unheard-of", "note", "medium"),
        (None, "error", "high"),
        (None, "warning", "medium"),
        (None, "note", None),
        (None, "none", "medium"),
        (None, None, "medium"),
    ],
)
def test_given_a_code_scanning_alert_when_judged_then_its_security_severity_or_rule_decides(
    level, severity, expected
):
    code, report, _ = check(ready([code_alert(level=level, severity=severity)]))

    assert code == (GATE.BLOCKED if expected else GATE.PASSED)
    assert (f"| {expected} |" in report) is bool(expected)


@pytest.mark.parametrize(
    "level,code", [("critical", 1), ("high", 1), ("medium", 1), ("low", 0), (None, 1)]
)
def test_given_a_dependabot_alert_when_judged_then_only_a_low_one_passes(level, code):
    result, report, fix = check(ready(dependencies=[dependency_alert(level)]))

    assert result == code
    assert ("https://github.com/fixture/repo/security/dependabot/4" in report) is bool(code)
    # Dependabot updates the package: a patch that touches a lockfile is refused.
    assert fix is False


@pytest.mark.parametrize(
    "state,instance,ref,code",
    [
        ("open", "open", MAIN, 1),
        ("dismissed", "open", MAIN, 0),
        ("open", "fixed", MAIN, 0),
        ("fixed", "open", MAIN, 1),
        # What another ref says does not close the alert here.
        ("open", "fixed", "refs/heads/other", 1),
        (None, None, MAIN, 1),
    ],
)
def test_given_an_alert_state_when_judged_then_only_closed_on_this_ref_passes(
    state, instance, ref, code
):
    alert = code_alert(state=state, ref=ref)
    alert["most_recent_instance"]["state"] = instance

    assert check(ready([alert]))[0] == code


def test_given_every_expected_category_when_codeql_is_late_then_the_gate_waits_for_all_of_them():
    before = [analysis("python", OLD), analysis("js", OLD)]
    api = GitHub(
        # The first answer is the comparison with the base; then one answer per poll.
        {MAIN: [before, before, [analysis("js"), *before], [analysis("python"), analysis("js")]]}
    )

    assert check(api)[0] == GATE.PASSED
    assert api.now == 2 * GATE.POLL_SECONDS


def test_given_a_base_commit_without_one_language_when_compared_then_earlier_commits_complete_it():
    # Its upload is late or that language failed, which looks the same as a language that was removed.
    base = [analysis("js", "d" * 40), analysis("js", OLD), analysis("python", OLD)]
    api = GitHub({MAIN: [base, [analysis("js")]]})

    code, report, _ = check(api)

    assert code == GATE.NOT_EVALUATED
    assert "Missing: python. If that language was removed from the CodeQL setup" in rendered(report)
    assert GATE.WAIT_SECONDS <= api.now <= GATE.WAIT_SECONDS + GATE.POLL_SECONDS


@pytest.mark.parametrize("ref,commit", [(PR_HEAD, HEAD), (PR_MERGE, MERGE)])
@pytest.mark.parametrize(
    "states,code",
    [
        ({PR_HEAD: "open"}, 1),
        # What a workflow of this repository uploads for a pull request.
        ({PR_MERGE: "open"}, 1),
        ({PR_HEAD: "open", PR_MERGE: "open"}, 1),
        ({PR_HEAD: "open", PR_MERGE: "fixed"}, 1),
        ({PR_HEAD: "fixed", PR_MERGE: "open"}, 1),
        ({PR_HEAD: "fixed", PR_MERGE: "fixed"}, 0),
    ],
)
def test_given_a_pull_request_when_codeql_used_either_ref_then_the_alerts_of_both_are_judged_once(
    ref, commit, states, code
):
    analyses = {MAIN: [[analysis("python", OLD)]], ref: [[analysis("python", commit)]]}
    alerts = {place: [code_alert(state=state, ref=place)] for place, state in states.items()}

    result, report, _ = check(GitHub(analyses, alerts), PULL_REQUEST)

    assert result == code
    assert ("| high | CodeQL | 1 | [1](" in report) is bool(code)


@pytest.mark.parametrize(
    "env,reason",
    [
        ({**PULL_REQUEST, "HEAD_REPOSITORY": "other/repo"}, "comes from a fork"),
        ({**PULL_REQUEST, "PR_AUTHOR": "dependabot[bot]"}, "Dependabot opened this pull request"),
        ({**PUSH, "GITHUB_REF": "refs/heads/feature/x"}, "Open a pull request into dev instead"),
    ],
)
def test_given_a_commit_codeql_never_analyzes_when_checked_then_it_ends_without_a_question_or_a_wait(
    env, reason
):
    api = ready()

    code, report, fix = check(api, env)

    assert (code, fix, api.asked) == (GATE.NOT_EVALUATED, False, [])
    assert reason in rendered(report)


@pytest.mark.parametrize("before_the_alerts", [True, False])
@pytest.mark.parametrize("alerts", [(), [code_alert()]], ids=["fixed", "added"])
def test_given_a_newer_commit_was_analyzed_when_the_alerts_were_read_then_they_judge_nothing(
    before_the_alerts, alerts
):
    # The alerts of a branch describe its last analyzed commit: B's fix must not release A, and an
    # alert that B added must not block it. One category of B is enough.
    ours = [analysis("python"), analysis("js"), analysis("python", OLD), analysis("js", OLD)]
    newer = [analysis("python", NEWER), *ours]
    api = GitHub({MAIN: [newer] if before_the_alerts else [ours, ours, newer]}, alerts)

    code, report, fix = check(api)

    assert (code, fix) == (GATE.NOT_EVALUATED, False)
    assert "A newer commit of refs/heads/main was analyzed" in rendered(report)


ALERT, ADVISORIES = "| high | Dependabot | 1 | [4]", "| {} | Dependency graph | {} |"


def dependency_rows(report):
    return re.findall(r"(?m)^(\| \w+ \| Depend(?:abot|ency graph) \| \d+ \|(?: \[\d+\])?)", report)


@pytest.mark.parametrize("env,commit", [(PUSH, HEAD), (PULL_REQUEST, MERGE)], ids=["push", "pull"])
@pytest.mark.parametrize(
    "packages,alerts,blocking",
    [
        # GitHub can list an advisory and have no alert for it.
        ([package(ADVISORY, severity="critical")], [], [ADVISORIES.format("critical", 1)]),
        ([package(ADVISORY)], [], [ADVISORIES.format("high", 1)]),
        ([package(ADVISORY, severity="moderate")], [], [ADVISORIES.format("medium", 1)]),
        ([package(ADVISORY, severity=None)], [], [ADVISORIES.format("medium", 1)]),
        ([package(ADVISORY, severity="low")], [], []),
        # Two versions of one package, and two advisories of one version.
        ([package(ADVISORY), package(ADVISORY)], [], [ADVISORIES.format("high", 1)]),
        ([package(ADVISORY, OTHER)], [], [ADVISORIES.format("high", 2)]),
        ([package(ADVISORY)], [dependency_alert()], [ALERT]),
        # Only an alert that blocks stands for its advisory.
        ([package(ADVISORY)], [dependency_alert("low")], [ADVISORIES.format("high", 1)]),
        ([package(ADVISORY)], [dismissed_alert()], []),
        ([package(ADVISORY)], [dismissed_alert(), dependency_alert()], [ALERT]),
        # A rule, an app or nobody dismissed it.
        ([package(ADVISORY)], [dismissed_alert(by="Bot")], [ALERT]),
        ([package(ADVISORY)], [dismissed_alert(by=None)], [ALERT]),
        ([package(ADVISORY)], [dependency_alert(state="auto_dismissed")], [ALERT]),
        # Somebody dismissed another advisory, package or file.
        *(
            (
                [package(), package(*listed, **changes)],
                [dismissed_alert()],
                [ADVISORIES.format("high", 1)],
            )
            for listed, changes in (
                ([OTHER], {}),
                ([ADVISORY], {"name": "right-pad"}),
                ([ADVISORY], {"manifest": "docs-site/package-lock.json"}),
                # Or another version of the package.
                ([ADVISORY], {"version": "3.2.2"}),
                ([ADVISORY], {"version": "1.4.2"}),
                ([ADVISORY], {"version": "0.9.0"}),
                ([ADVISORY], {"version": "latest"}),
            )
        ),
        ([package(ADVISORY, version="1.4.2-rc.1")], [dismissed_alert()], []),
        # The file has two versions, and a person judged one of them, or each with its own alert.
        (
            [package(ADVISORY), package(ADVISORY, version="3.2.2")],
            [dismissed_alert()],
            [ADVISORIES.format("high", 1)],
        ),
        (
            [package(ADVISORY), package(ADVISORY, version="3.2.2")],
            [dismissed_alert(), dismissed_alert(limits="<= 3.2.2")],
            [],
        ),
        *(
            ([package(ADVISORY)], [dismissed_alert(limits=limits)], [ADVISORIES.format("high", 1)])
            for limits in (None, "", "= 1.4", "> 1.4.1", "all")
        ),
        ([package(ADVISORY)], [dismissed_alert(limits="= 1.4.1")], []),
        # The first commit had it, and this one does not.
        ([package(), package(ADVISORY, change_type="removed")], [], []),
    ],
)
def test_given_the_packages_of_a_commit_when_judged_then_each_advisory_blocks_once_or_was_dismissed(
    env, commit, packages, alerts, blocking
):
    api = (ready if env is PUSH else pulled)(dependencies=alerts, packages=packages)

    code, report, fix = check(api, env)

    # Dependabot updates a package: a patch that touches a lockfile is refused.
    assert (code, fix) == (GATE.BLOCKED if blocking else GATE.PASSED, False)
    assert dependency_rows(report) == blocking
    assert ("run npm audit" in report) is ("Dependency graph |" in "".join(blocking))
    comparison = f"repos/fixture/repo/dependency-graph/compare/{GATE.FIRST_COMMIT}...{commit}"
    assert (comparison, True) in api.asked
    alerts_asked = "repos/fixture/repo/dependabot/alerts?state=open,dismissed&per_page=100"
    assert (alerts_asked, True) in api.asked


WORKFLOW, REQUIREMENTS = ".github/workflows/a.yml", "tools/requirements-dev.txt"
PINNED_ACTION = f"steps:\n  - uses: some/action/sub@{HEAD} # v1.2.3\n"


@pytest.mark.parametrize(
    "files,known,alerts,blocking",
    [
        # GitHub's comparison lists neither file, and says nothing about it.
        ({WORKFLOW: PINNED_ACTION}, {"actions some/action@1.2.3": pinned(ADVISORY)}, [], 1),
        ({REQUIREMENTS: "left-pad==1.4.1\n"}, {"pip left-pad@1.4.1": pinned(ADVISORY)}, [], 1),
        (
            {WORKFLOW: PINNED_ACTION, ".github/workflows/b.yml": PINNED_ACTION},
            {"actions some/action@1.2.3": pinned(ADVISORY, OTHER)},
            [],
            4,
        ),
        ({WORKFLOW: PINNED_ACTION}, {"actions some/action@1.2.4": pinned(ADVISORY)}, [], 0),
        (
            {WORKFLOW: PINNED_ACTION},
            {"actions some/action@1.2.3": pinned(ADVISORY, severity="low")},
            [],
            0,
        ),
        (
            {WORKFLOW: PINNED_ACTION},
            {"actions some/action@1.2.3": pinned(ADVISORY, withdrawn_at="2026-12-01T00:00:00Z")},
            [],
            0,
        ),
        # A person dismissed its alert, which spells the name in another way.
        (
            {REQUIREMENTS: "Left_Pad==1.4.1\n"},
            {"pip Left_Pad@1.4.1": pinned(ADVISORY)},
            [
                dismissed_alert(
                    dependency={"package": {"name": "left-pad"}, "manifest_path": REQUIREMENTS}
                )
            ],
            0,
        ),
        # GitHub finds a name only in its own spelling, and has some packages in two.
        ({REQUIREMENTS: "jinja2==3.1.5\n"}, {"pip Jinja2@3.1.5": pinned(ADVISORY)}, [], 1),
        ({REQUIREMENTS: "a_b.c==1.0\n"}, {"pip A-b-C@1.0": pinned(ADVISORY)}, [], 1),
        (
            {REQUIREMENTS: "PILLOW==1.0\n"},
            {"pip Pillow@1.0": pinned(ADVISORY), "pip pillow@1.0": pinned(OTHER)},
            [],
            2,
        ),
        (
            {WORKFLOW: PINNED_ACTION.replace("some", "SOME")},
            {"actions Some/Action@1.2.3": pinned(ADVISORY)},
            [],
            1,
        ),
        (
            {WORKFLOW: "uses: some/action@v1"},
            {"actions Some/Action": pinned(ADVISORY)},
            [],
            1,
        ),
        # Two repositories, not two spellings of one.
        (
            {WORKFLOW: "uses: some/my_action@v1.2.3"},
            {"actions some/my-action@1.2.3": pinned(ADVISORY)},
            [],
            0,
        ),
    ],
    ids=[
        *("action", "python", "two-files", "other-version", "low", "withdrawn", "dismissed"),
        *("case", "separators", "two-spellings", "action-case", "no-version", "other-action"),
    ],
)
def test_given_an_exact_version_in_a_file_when_judged_then_the_advisory_database_is_asked(
    files, known, alerts, blocking
):
    code, report, _ = check(ready(dependencies=alerts, files=files, known=known))

    assert code == (GATE.BLOCKED if blocking else GATE.PASSED)
    assert dependency_rows(report) == ([ADVISORIES.format("high", blocking)] if blocking else [])


@pytest.mark.parametrize(
    "path,content,expected",
    [
        (WORKFLOW, f"uses: a/b@{HEAD} # v1.2.3", [("actions", "a/b", "1.2.3")]),
        (WORKFLOW, f'- "uses": "a/b/c/d@{HEAD}"  # 1.2.3', [("actions", "a/b", "1.2.3")]),
        (WORKFLOW, "- {uses: a/b@v1.2.3}", [("actions", "a/b", "1.2.3")]),
        ("x/action.yml", "uses: a/b@v1.2.3", [("actions", "a/b", "1.2.3")]),
        # Without an exact version, every advisory of the action counts.
        (WORKFLOW, f"uses: a/b@{HEAD} # v1", [("actions", "a/b", "")]),
        (WORKFLOW, f"uses: a/b@{HEAD}\n# v1.2.3", [("actions", "a/b", "")]),
        (WORKFLOW, "uses: a/b@main", [("actions", "a/b", "")]),
        (WORKFLOW, "# uses: a/b@v1.2.3\nuses: ./.github/actions/c\nuses: docker://a/b:1", []),
        ("docs/a.yml", "uses: a/b@v1.2.3", []),
        (REQUIREMENTS, "a.b == 1.0\n c[d]===2.0rc1 ; python_version == '3.8'\n", ["1.0", "2.0rc1"]),
        ("requirements/dev.txt", "a==1.0 --hash=sha256:00\n#b==1\nc>=2\nd==3.*\n", ["1.0"]),
        ("pyproject.toml", 'version = "9"\ndev = ["a>=8", "b==1.0", "c == 2.0"]\n', ["1.0", "2.0"]),
        ("notes.txt", "a==1.0\n", []),
    ],
)
def test_given_a_file_when_its_exact_versions_are_read_then_ranges_and_comments_are_left_out(
    path, content, expected
):
    found = GATE.pins({path: content})

    assert sorted(pin if pin[0] == "actions" else pin[2] for pin in found) == expected
    assert all(paths == {path} for paths in found.values())


def test_given_the_actions_of_this_repository_when_read_then_each_names_its_exact_version():
    # Without one, the gate blocks on every advisory that the action ever had.
    folder = ROOT / ".github"
    files = {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in folder.rglob("*.yml")
    }

    found = GATE.pins(files)

    assert len(found) > 5
    assert {pin: sorted(paths) for pin, paths in found.items() if not pin[2]} == {}


@pytest.mark.parametrize(
    "packages,base,blocking",
    [
        # The merge commit has a clean version, or does not have the package.
        ([package()], [package(ADVISORY)], []),
        ([package(name="other")], [package(ADVISORY)], []),
        # A lockfile can hold several versions of a package: one of them is left.
        ([package(), package(ADVISORY)], [package(ADVISORY)], [ALERT]),
        ([package(OTHER)], [package(ADVISORY)], [ADVISORIES.format("high", 1)]),
        # GitHub never lists the advisories of a range of versions, so nothing says that it is fixed.
        ([package()], [package()], [ALERT]),
    ],
    ids=["updated", "removed", "one-version-left", "adds-another", "range"],
)
@pytest.mark.parametrize("env", [PULL_REQUEST, DEV_PUSH], ids=["pull-request", "dev"])
def test_given_an_open_dependabot_alert_when_a_change_is_judged_then_only_its_fix_passes(
    packages, base, blocking, env
):
    api = pulled(dependencies=[dependency_alert()], packages=packages, base=base)
    # CodeQL analyzed main and dev, and the packages are compared with those of main.
    api.analyses[DEV] = [[analysis("python")]]

    code, report, _ = check(api, env)

    assert code == (GATE.BLOCKED if blocking else GATE.PASSED)
    assert dependency_rows(report) == blocking
    assert ("this change fixes: 1" in report) is (ALERT not in blocking)


@pytest.mark.parametrize("files,blocking", [({REQUIREMENTS: "left-pad>=1\n"}, [ALERT]), ({}, [])])
def test_given_an_alert_whose_file_is_left_out_when_judged_then_only_a_deleted_file_fixes_it(
    files, blocking
):
    place = {"package": {"name": "left-pad"}, "manifest_path": REQUIREMENTS}
    base = [package(ADVISORY, manifest=REQUIREMENTS)]
    api = pulled(dependencies=[dependency_alert(dependency=place)], base=base, files=files)

    _, report, _ = check(api, PULL_REQUEST)

    assert dependency_rows(report) == blocking


@pytest.mark.parametrize(
    "alerts,earlier,handed",
    [
        ({PR_MERGE: [code_alert(ref=PR_MERGE, commit=NEWER)]}, 1, []),
        ({PR_MERGE: [code_alert(ref=PR_MERGE, commit=None)]}, 1, []),
        ({PR_MERGE: [code_alert(ref=PR_MERGE)]}, 0, [1]),
        # The head commit has it too, so it is about this commit.
        (
            {PR_HEAD: [code_alert(ref=PR_HEAD)], PR_MERGE: [code_alert(ref=PR_MERGE, commit=OLD)]},
            0,
            [1],
        ),
        (
            {
                PR_HEAD: [code_alert(2, "medium", ref=PR_HEAD)],
                PR_MERGE: [code_alert(ref=PR_MERGE, commit=OLD)],
            },
            1,
            [2],
        ),
        ({PR_MERGE: [code_alert(ref=PR_MERGE, commit=OLD, level="low")]}, 0, None),
        # On main a push starts no AI Scan. CodeQL has analyzed the commit, so its alerts are current.
        ({MAIN: [code_alert(tool="AI Scan", commit=OLD)]}, 1, []),
        ({MAIN: [code_alert(tool="AI Scan")]}, 0, [1]),
        ({MAIN: [code_alert(commit=OLD), code_alert(2, tool="AI Scan", commit=OLD)]}, 1, [1]),
    ],
    ids=[
        *("earlier", "unknown", "current", "on-both", "mixed", "low"),
        *("main-earlier", "main-current", "main-mixed"),
    ],
)
def test_given_an_alert_of_an_earlier_commit_when_judged_then_it_blocks_and_starts_no_fix(
    tmp_path, alerts, earlier, handed
):
    file = tmp_path / "findings.json"
    github, env = (ready, PUSH) if MAIN in alerts else (pulled, PULL_REQUEST)

    code, report, fix = check(github(alerts), env)
    GATE.write_findings(env, file, github(alerts))

    assert (code, fix) == (GATE.PASSED if handed is None else GATE.BLOCKED, bool(handed))
    note = f"Alerts from an earlier commit: {earlier}."
    assert (note in report) is bool(earlier)
    assert ("Run the gate again when the review ends" in report) is bool(earlier)
    found = json.loads(file.read_text(encoding="utf-8")) if file.exists() else []
    assert [int(item["url"].rpartition("/")[2]) for item in found] == (handed or [])


@pytest.mark.parametrize("tool", ["AI Scan", "CodeQL"])
def test_given_an_ai_scan_alert_when_it_blocks_then_the_summary_says_how_a_fixed_one_closes(tool):
    code, report, _ = check(ready([code_alert(tool=tool)]))

    assert code == GATE.BLOCKED
    assert ("start an AI Scan on the default branch" in report) is (tool == "AI Scan")


REFUSED = GATE.NotEvaluated("GitHub gave no answer")
BASE = analysis("python", OLD)
PINNED = "actions some/action@1.2.3"


@pytest.mark.parametrize(
    "api,reason,env",
    [
        (GitHub({MAIN: [[analysis("python")]]}), "no earlier analysis", PUSH),
        (GitHub({MAIN: [[analysis("python", error="boom"), BASE]]}), "ended with an error", PUSH),
        (GitHub({MAIN: [[{"category": "python"}]]}), "no commit, category or error", PUSH),
        (GitHub({MAIN: [[analysis("python", results=None), BASE]]}), "how many results", PUSH),
        (GitHub({MAIN: [[analysis("python", results=3), BASE]]}), "3 results for this", PUSH),
        (ready(REFUSED), "gave no answer", PUSH),
        (ready(dependencies=REFUSED), "gave no answer", PUSH),
        (ready([{"number": 1, "state": "open"}]), "has no rule", PUSH),
        (ready([code_alert(number="1")]), "has no number", PUSH),
        (ready([code_alert(number=True)]), "has no number", PUSH),
        (ready(dependencies=[dependency_alert(number=None)]), "has no number", PUSH),
        (ready(packages=REFUSED), "gave no answer", PUSH),
        (pulled(packages=REFUSED), "gave no answer", PULL_REQUEST),
        (pulled(dependencies=[dependency_alert()], base=REFUSED), "gave no answer", PULL_REQUEST),
        # This repository has packages, so an empty list is no answer.
        (ready(packages=[]), "lists no packages", PUSH),
        (ready(packages=[package(change_type="removed")]), "lists no packages", PUSH),
        # GitHub does not say which files its comparison leaves out.
        *(
            (ready(files={path: ""}), f"leaves out {path}", PUSH)
            for path in ("docs-site/package-lock.json", "uv.lock", "a/pnpm-lock.yaml")
        ),
        *(
            (ready(files={WORKFLOW: PINNED_ACTION}, known={PINNED: answer}), reason, PUSH)
            for answer, reason in (
                (REFUSED, "gave no answer"),
                (pinned("x](y)"), "no identifier"),
                (pinned(None), "no identifier"),
            )
        ),
        # Without the names in all advisories, another spelling of this one could hide its own.
        *(
            (ready(files={WORKFLOW: PINNED_ACTION}, known={"actions": answer}), reason, PUSH)
            for answer, reason in (
                (REFUSED, "gave no answer"),
                ([], "lists no advisories for actions"),
                ([{"vulnerabilities": None}], "not a list of records"),
            )
        ),
        *(
            (ready(packages=[package(), item]), reason, PUSH)
            for item, reason in (
                (package(change_type="moved"), "no type, manifest or name"),
                (package(name=None), "no type, manifest or name"),
                (package(manifest=""), "no type, manifest or name"),
                (package(vulnerabilities=None), "not a list of records"),
                (package("x](y)"), "no identifier"),
            )
        ),
    ],
)
def test_given_an_answer_that_cannot_be_trusted_when_checked_then_the_gate_is_not_evaluated(
    api, reason, env, capsys
):
    code, report, fix = check(api, env)

    assert (code, fix) == (GATE.NOT_EVALUATED, False)
    assert "Security gate: not evaluated" in report
    assert reason in rendered(report)
    assert capsys.readouterr().out.startswith("::error::Security gate not evaluated: ")


def answered(stdout="[]", returncode=0, stderr=""):
    return SimpleNamespace(stdout=stdout, returncode=returncode, stderr=stderr)


def ask(*answers, **options):
    """github() over programs that end like this, in turn; the calls and the pauses it made."""
    left, calls, pauses = list(answers), [], []

    def run(args, **_):
        calls.append(args)
        answer = left.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    try:
        found = GATE.github("repos/x/y/alerts?a=1", **options, run=run, sleep=pauses.append)
    except GATE.NotEvaluated as error:
        found = str(error)
    return found, calls, pauses


def test_given_several_pages_when_read_then_gh_follows_every_link_and_the_list_is_whole():
    found, calls, _ = ask(answered('[[{"number": 1}], [{"number": 2}], []]'), pages=True)

    assert [item["number"] for item in found] == [1, 2]
    assert calls == [["gh", "api", "--paginate", "--slurp", "repos/x/y/alerts?a=1"]]


@pytest.mark.parametrize(
    "answers,expected,tries",
    [
        ([answered(returncode=1, stderr="gh: no (HTTP 403)")], "alerts (HTTP 403)", 1),
        ([answered(returncode=1, stderr="gh: no (HTTP 502)")] * 3, "alerts (HTTP 502)", 3),
        ([subprocess.TimeoutExpired("gh", 1)] * 3, "alerts (HTTP unknown)", 3),
        ([OSError("no gh")] * 3, "alerts (HTTP unknown)", 3),
        ([answered("")], "not the JSON", 1),
        ([answered('{"message": "no"}')], "not a list of records", 1),
        ([answered("[1]")], "not a list of records", 1),
        ([OSError("no gh"), answered('[{"number": 1}]')], [{"number": 1}], 2),
    ],
)
def test_given_what_gh_can_answer_when_asked_then_only_a_passing_failure_is_tried_again(
    answers, expected, tries
):
    found, calls, pauses = ask(*answers)

    assert found == expected if isinstance(expected, list) else expected in found
    assert (len(calls), len(pauses)) == (tries, tries - 1)


@pytest.mark.parametrize("page", ["{}", '[{"message": "no"}]', "[[1]]"])
def test_given_a_page_that_is_no_list_of_records_when_read_then_nothing_is_guessed(page):
    assert (
        "not a list of records"
        in ask(answered(page if page[0] == "[" else f"[{page}]"), pages=True)[0]
    )


def compared(body, warning=""):
    """One page as gh prints it with its headers. GitHub sends the warning header empty too."""
    name = "X-Github-Dependency-Graph-Snapshot-Warnings"
    return f"HTTP/2.0 200 OK\nEtag: x\n{name}: {warning}\nServer: github.com\n\n{body}\n"


@pytest.mark.parametrize(
    "outputs,expected",
    [
        ([compared('[{"name": "a"}]') + compared('[{"name": "b"}]')], ["a", "b"]),
        ([compared("[]")], []),
        ([compared("[]", "Tm8="), compared('[{"name": "a"}]')], ["a"]),
        # A warning on a later page counts too.
        ([compared("[]") + compared("[]", "Tm8=")] * 3, "as incomplete"),
        (['[{"name": "a"}]'], "not the JSON"),
        ([""], "not the JSON"),
        ([compared("{}")], "not a list of records"),
    ],
    ids=["pages", "no-change", "late", "incomplete", "no-headers", "nothing", "no-list"],
)
def test_given_a_comparison_of_dependencies_when_read_then_only_a_complete_one_is_an_answer(
    outputs, expected
):
    found, calls, pauses = ask(*map(answered, outputs), comparison=True)

    if isinstance(expected, list):
        assert [item["name"] for item in found] == expected
    else:
        assert expected in found
    assert calls == [["gh", "api", "--paginate", "--include", "repos/x/y/alerts?a=1"]] * len(calls)
    assert (len(calls), len(pauses)) == (len(outputs), len(outputs) - 1)


HOSTILE = "x|y`z` <img src=a> [a](b) @someone\n::set-output name=a::b\r%0A\x1b[1m"


def test_given_a_hostile_tool_name_when_reported_then_markdown_and_commands_show_it_as_text(capsys):
    _, report, _ = check(ready([code_alert(tool=HOSTILE)]))

    (row,) = [line for line in report.splitlines() if line.startswith("| high |")]
    shown = "x|y`z` <img src=a> [a](b) @someone ::set-output name=a::b %0A [1m"
    assert rendered(row).startswith(f"| high | {shown} | 1 | [1](https://github.com/")
    assert r"\<img" in row and r"\]\(b\)" in row
    annotation, line = capsys.readouterr().out.splitlines()
    assert annotation == "::error::Security gate blocked: 1 high."
    assert line.startswith("high, x|y")
    assert "%0A::set-output" in line and "%0D%250A" in line


def test_given_many_findings_when_blocked_then_the_worst_come_first_and_each_alert_is_linked(
    monkeypatch, capsys
):
    monkeypatch.setattr(GATE, "SUMMARY_LINKS", 2)
    alerts = [code_alert(1, "medium"), *(code_alert(number, "critical") for number in (2, 3, 5))]

    code, report, fix = check(ready(alerts, [dependency_alert("high")]))

    assert (code, fix) == (GATE.BLOCKED, True)
    assert "3 critical, 1 high, 1 medium." in report
    alert = "https://github.com/fixture/repo/security"
    assert [line for line in report.splitlines() if alert in line] == [
        f"| critical | CodeQL | 3 | [2]({alert}/code-scanning/2), [3]({alert}/code-scanning/3), 1 more |",
        f"| high | Dependabot | 1 | [4]({alert}/dependabot/4) |",
        f"| medium | CodeQL | 1 | [1]({alert}/code-scanning/1) |",
    ]
    assert "Not covered: secret scanning" in report
    assert f"{alert}/code-scanning/5" in capsys.readouterr().out


# What the answers of GitHub say about an alert. None of it may be in the log or the summary.
DETAILS = {
    "rule": "py/secret-rule",
    "description": "Secret description",
    "file": "src/secret_place.py",
    "line": 4711,
    "message": "Secret message",
}


def detailed_alert(**changes):
    alert = code_alert(path=DETAILS["file"], **changes)
    alert["rule"].update(id=DETAILS["rule"], description=DETAILS["description"])
    alert["most_recent_instance"]["location"]["start_line"] = DETAILS["line"]
    alert["most_recent_instance"]["message"] = {"text": DETAILS["message"]}
    return alert


def no_detail(*published):
    shown = rendered("".join(published)).lower()
    return not re.search(r"secret[-_ ](?!scanning)|4711|left-pad|package-lock|ghsa-", shown)


def command_line(monkeypatch, tmp_path, api, env, *arguments):
    """The exit code of the script on made-up answers, and its summary and outputs."""
    for name, content in env.items():
        monkeypatch.setenv(name, content)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    # Both read GitHub and the commit through their default arguments.
    monkeypatch.setattr(GATE.check, "__defaults__", (api, api.tracked))
    monkeypatch.setattr(GATE.write_findings, "__defaults__", (api,))
    code = GATE.main(list(arguments))
    files = [tmp_path / name for name in ("summary.md", "output")]
    return code, *(file.read_text(encoding="utf-8") if file.exists() else "" for file in files)


@pytest.mark.parametrize("env", [PUSH, PULL_REQUEST], ids=["push", "pull-request"])
def test_given_open_alerts_when_the_command_line_judges_and_reads_them_then_only_a_file_has_details(
    tmp_path, monkeypatch, capsys, env
):
    ref = MAIN if env is PUSH else PR_HEAD
    api = (ready if env is PUSH else pulled)(
        [detailed_alert(ref=ref)],
        [dependency_alert()],
        packages=[package(OTHER)],
    )
    file = tmp_path / "findings.json"

    code, summary, output = command_line(monkeypatch, tmp_path, api, env, "check")
    judged = [endpoint for endpoint, _ in api.asked if "code-scanning" in endpoint]
    api.asked.clear()
    read = command_line(monkeypatch, tmp_path, api, env, "findings", "--output", str(file))

    assert (code, output) == (GATE.BLOCKED, "fix=true\n")
    # The second reading publishes nothing, and asks for the same commit with the same checks.
    assert read == (GATE.PASSED, summary, output)
    assert [endpoint for endpoint, _ in api.asked] == judged
    assert no_detail(summary, *capsys.readouterr())
    (finding,) = json.loads(file.read_text(encoding="utf-8"))
    assert finding == {
        **DETAILS,
        "severity": "high",
        "tool": "CodeQL",
        "url": "https://github.com/fixture/repo/security/code-scanning/1",
    }


@pytest.mark.parametrize(
    "api,code,reason",
    [
        (
            GitHub({MAIN: [[analysis("python", NEWER), analysis("python")]]}, [detailed_alert()]),
            GATE.NOT_EVALUATED,
            "A newer commit of refs/heads/main was analyzed",
        ),
        # The gate has waited already, and the fix job has less time than that.
        (
            GitHub({MAIN: [[analysis("python", OLD)]]}, [detailed_alert()]),
            GATE.NOT_EVALUATED,
            "CodeQL did not finish",
        ),
        (ready(REFUSED), GATE.NOT_EVALUATED, "gave no answer"),
        (ready([detailed_alert(state="dismissed")]), GATE.BLOCKED, "nothing to fix"),
    ],
    ids=["newer-commit", "not-analyzed", "refused", "closed-by-now"],
)
def test_given_the_commit_cannot_be_read_again_when_findings_are_asked_for_then_there_is_no_file(
    tmp_path, capsys, api, code, reason
):
    file = tmp_path / "findings.json"

    assert GATE.write_findings(PUSH, file, api, clock=api.clock, sleep=api.sleep) == code

    out = capsys.readouterr().out
    assert out.startswith("::error::") and reason in out and no_detail(out)
    assert (file.exists(), api.now) == (False, 0)


@pytest.mark.parametrize(
    "fixing,alert,branches,message",
    [
        ("no-key", {}, (), "add the Actions secret ANTHROPIC_API_KEY"),
        ("off", {}, (), "This run proposes no fix"),
        ("", {}, (), "This run proposes no fix"),
        (
            "on",
            {"path": ".github/workflows/x.yml"},
            (),
            "no alert of this commit is fixed by a source change",
        ),
        ("on", {}, [{"ref": "refs/heads/security-fix/x"}], "has a security-fix/ branch already"),
        ("on", {}, REFUSED, "GitHub gave no answer"),
    ],
)
def test_given_no_fix_can_be_proposed_when_blocked_then_the_fix_job_has_nothing_to_do_and_it_says_why(
    fixing, alert, branches, message
):
    api = ready([code_alert(**alert)], branches=branches)

    code, report, fix = check(api, {**PUSH, "FIXING": fixing})

    assert (code, fix) == (GATE.BLOCKED, False)
    assert message in rendered(report)


@pytest.mark.parametrize("message,handed", [("short", 10), ("\U0001f600" * 900, 8)])
def test_given_a_backlog_when_handed_over_then_one_run_gets_what_it_can_finish(
    tmp_path, message, handed
):
    alerts = [code_alert(number, "medium", path=f"src/{number}.py") for number in range(80)]
    alerts.append(code_alert(99, "critical"))
    for alert in alerts:
        alert["most_recent_instance"]["message"] = {"text": message}

    _, report, _ = check(ready(alerts))
    GATE.write_findings(PUSH, tmp_path / "findings.json", ready(alerts))

    findings = (tmp_path / "findings.json").read_text(encoding="utf-8")
    chosen = json.loads(findings)
    assert len(chosen) == handed
    assert chosen[0]["severity"] == "critical"
    assert f"tries to fix {handed} of these 81" in report
    assert len(findings.rstrip()) <= GATE.FIX_INPUT_CHARACTERS
    # Each fix may change its file and a test, and such a patch is not refused for its size.
    assert 2 * GATE.FIX_FINDINGS <= GATE.MAX_PATCH_FILES


CHANGED = ("100644", "100644", "M", "src/app.py")


def patched(removed="", added="", name="b"):
    """One file of a diff that git writes without context lines."""
    lines = [f"-{line}" for line in removed.splitlines()]
    lines += [f"+{line}" for line in added.splitlines()]
    return "\n".join([f"diff --git a/{name} b/{name}", f"+++ b/{name}", "@@ -1 +1 @@", *lines, ""])


@pytest.mark.parametrize(
    "diff",
    [
        patched("    old()", "    new()"),
        # A corrected line may keep the comment or the skip it had.
        patched("x = run(cmd)  # nosemgrep: r", "x = run([cmd])  # nosemgrep: r"),
        patched("it('a', { skip: WINDOWS }, () => {", "it('b', { skip: WINDOWS }, () => {"),
        patched("", "def test_new():", name="tests/test_codeql_import.py"),
        patched("", "    skip(node, 'Cancelled')\n    if skip:"),
        patched("test('a', () => {", "test.each([1, 2])('a', () => {"),
    ],
    ids=["plain", "kept-comment", "kept-skip", "file-name", "other-skip", "more-cases"],
)
def test_given_an_ordinary_patch_when_judged_then_it_is_accepted(diff):
    assert GATE.patch_problems([CHANGED, ("000000", "100644", "A", "tests/t.py")], diff) == []


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/tests.yml",
        ".claude/settings.json",
        "web/CLAUDE.md",
        "AGENTS.md",
        ".mcp.json",
        "src/threatlint/data/agents/appsec-red-team.md",
        "src/threatlint/data/skills/x/SKILL.md",
        "src/threatlint/data/commands/fp-review.md",
        "web/package-lock.json",
        "docs-site/yarn.lock",
        "web/package.json",
        "pyproject.toml",
        "requirements-dev.txt",
        "tests/conftest.py",
        ".gitattributes",
        "web/.GitIgnore",
        ".gitmodules",
        ".githooks/pre-commit",
        ".semgrepignore",
        "eslint.config.cjs",
        "web/.eslintrc.json",
        "ruff.toml",
        "tests/.ruff.toml",
    ],
)
def test_given_a_protected_path_when_a_patch_touches_it_then_it_is_refused(path):
    assert GATE.patch_problems([(*CHANGED[:3], path)], "") == ["It changes a protected file."]


@pytest.mark.parametrize(
    "entries,diff,problem",
    [
        ([], "", "changes nothing"),
        ([CHANGED] * (GATE.MAX_PATCH_FILES + 1), "", "more than 40 files"),
        ([("100644", "000000", "D", "src/app.py")], "", "deletes a file"),
        ([("000000", "120000", "A", "link")], "", "a link or a submodule"),
        ([("120000", "100644", "T", "link")], "", "a link or a submodule"),
        ([("000000", "160000", "A", "module")], "", "a link or a submodule"),
        *(
            ([CHANGED], patched("x = 1", f"x = 1  # {marker}"), "silences a scanner")
            for marker in (
                "nosemgrep: rule",
                "nosem",
                "codeql[py/rule]",
                "lgtm [py/rule]",
                "threatlint-ignore",
                "eslint-disable-line",
                "NOQA",
            )
        ),
        ([CHANGED], patched("x  # nosemgrep: a", "x  # nosemgrep"), "silences a scanner"),
        *(
            ([CHANGED], patched("", line), "skips a test")
            for line in (
                "@pytest.mark.skip",
                "@pytest.mark.skipif(True, reason='x')",
                "pytestmark = pytest.mark.xfail",
                "    pytest.skip('x')",
                "    pytest.importorskip('x')",
                "@unittest.skip('x')",
                "    self.skipTest('x')",
                "collect_ignore_glob = ['*']",
                "test('a', { skip: true }, () => {",
                "test('a', { skip }, () => {",
                "    skip: 'later',",
                "test('a', { todo: true }, () => {",
                "  it.todo('a');",
                "    t.skip('x');",
                "xit('a', () => {",
                "test.only('a', () => {",
            )
        ),
        ([CHANGED], patched("  it('one', () => {", "  it.skip('one', () => {"), "skips a test"),
        *(
            ([CHANGED], patched(line), "removes a test")
            for line in (
                "def test_one():",
                "    async def test_one(self):",
                "  it('one', () => {",
                "test.each([1])('one', () => {",
                "it.each`a`('one', () => {",
                "test.describe('one', () => {",
                "  await t.test('one', () => {",
            )
        ),
        # A test that is added to one file does not pay for one that is removed from another.
        ([CHANGED], patched("def test_a():") + patched("", "def test_b():"), "removes a test"),
    ],
)
def test_given_a_patch_that_breaks_a_rule_when_judged_then_it_is_refused(entries, diff, problem):
    (found,) = GATE.patch_problems(entries, diff)

    assert problem in found


@pytest.fixture(scope="module")
def scratch(tmp_path_factory):
    with pytest.MonkeyPatch.context() as patch:
        yield Scratch(tmp_path_factory.mktemp("gate"), patch)


@pytest.fixture(scope="module")
def repo(scratch):
    return scratch.repo("target")


def test_given_a_commit_when_its_files_are_read_then_all_are_named_and_no_other_commit_is_read(
    scratch,
):
    root = scratch.repo("versions")
    for path, content in (("a é/requirements.txt", "x==1\n"), (WORKFLOW, PINNED_ACTION)):
        scratch.write(root / path, content)
    scratch.git(root, "add", "--all")
    scratch.git(root, "commit", "-q", "-m", "versions")
    commit = scratch.git(root, "rev-parse", "HEAD")
    scratch.write(root / WORKFLOW, "changed later")

    assert GATE.tracked(commit, root) == {
        **{WORKFLOW: PINNED_ACTION, "a é/requirements.txt": "x==1\n"},
        **{"a.txt": "", "b.txt": ""},
    }
    with pytest.raises(GATE.NotEvaluated, match="cannot be read"):
        GATE.tracked(OLD, root)


def staged(scratch, repo, change):
    """The patch the fix job would write for a change, with the repository clean again."""
    change()
    patch = scratch.folder / "fix.patch"
    diff = ("diff", "--cached", "--binary", "--full-index", "--no-renames", "HEAD")
    patch.write_bytes(scratch.run(repo, ["git", *diff]).stdout)
    scratch.git(repo, "reset", "-q", "--hard")
    return patch


@pytest.mark.parametrize(
    "name,content,problem",
    [
        ("a.txt", "alpha two\n", None),
        ("new file é.txt", "new\n", None),
        ("a.txt", None, "It deletes a file."),
        ("a.txt", "alpha one  # nosemgrep\n", "It adds a comment that silences a scanner."),
        (".gitattributes", "* -diff\n", "It changes a protected file."),
    ],
)
def test_given_a_patch_file_when_checked_then_an_accepted_one_is_what_git_would_commit(
    scratch, repo, name, content, problem
):
    def change():
        if content is None:
            (repo / name).unlink()
        else:
            scratch.write(repo / name, content)
        scratch.git(repo, "add", "--all")

    patch = staged(scratch, repo, change)

    assert GATE.check_patch(patch, repo) == ([problem] if problem else [])
    if problem is None:
        assert scratch.git(repo, "show", f":{name}") == content.strip()
    scratch.git(repo, "reset", "-q", "--hard")


def test_given_a_patch_with_a_link_when_checked_then_git_reports_its_mode_and_it_is_refused(
    scratch, repo
):
    blob = scratch.git(repo, "rev-parse", "HEAD:a.txt")
    link = ("update-index", "--add", "--cacheinfo", f"120000,{blob},link")

    patch = staged(scratch, repo, lambda: scratch.git(repo, *link))

    assert GATE.check_patch(patch, repo) == ["It changes a link or a submodule."]
    scratch.git(repo, "reset", "-q", "--hard")


@pytest.mark.parametrize(
    "data,problem",
    [
        (b"", "It changes nothing."),
        (b"+" * (GATE.MAX_PATCH_BYTES + 1), "It is larger than 100000 bytes."),
        (b"not a patch\n", "It does not apply to the commit it was made for."),
        (
            b"diff --git a/../x b/../x\nnew file mode 100644\n--- /dev/null\n+++ b/../x\n@@ -0,0 +1 @@\n+x\n",
            "It does not apply to the commit it was made for.",
        ),
    ],
    ids=["empty", "large", "garbage", "outside"],
)
def test_given_a_file_that_is_no_usable_patch_when_checked_then_it_is_refused(
    scratch, repo, data, problem
):
    patch = scratch.folder / "bad.patch"
    patch.write_bytes(data)

    assert GATE.check_patch(patch, repo) == [problem]


def test_given_the_command_line_when_a_patch_is_refused_then_the_step_fails_and_the_summary_says_why(
    tmp_path, monkeypatch, capsys
):
    (tmp_path / "empty.patch").write_bytes(b"")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))

    assert GATE.main(["check-patch", "--patch", str(tmp_path / "empty.patch")]) == 1

    assert "::error::The proposed fix is refused. It changes nothing." in capsys.readouterr().out
    assert "It changes nothing" in (tmp_path / "summary.md").read_text(encoding="utf-8")
