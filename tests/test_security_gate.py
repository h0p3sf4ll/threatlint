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

import pytest
from helpers.ci_workflows import rendered
from helpers.git_scratch import Scratch
from helpers.scripts import load

ROOT = Path(__file__).resolve().parents[1]
GATE = load("security_gate", ROOT / ".github" / "scripts" / "security_gate.py")

HEAD, MERGE, OLD, NEWER = "a" * 40, "b" * 40, "c" * 40, "e" * 40
ADVISORY = "GHSA-aaaa-bbbb-cccc"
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


def analysis(category, commit=HEAD, error="", results=0):
    return {"category": category, "commit_sha": commit, "error": error, "results_count": results}


def code_alert(number=1, level="high", severity="error", state="open", ref=MAIN, **changes):
    location = {"path": changes.pop("path", "src/app.py"), "start_line": 12}
    return {
        "number": number,
        "state": state,
        "tool": {"name": changes.pop("tool", "CodeQL")},
        "rule": {"id": "py/rule", "security_severity_level": level, "severity": severity},
        "most_recent_instance": {"ref": ref, "state": state, "location": location},
        **changes,
    }


def dependency_alert(level="high", number=4):
    return {
        "number": number,
        "dependency": {"package": {"name": "left-pad"}, "manifest_path": "web/package-lock.json"},
        "security_advisory": {"ghsa_id": ADVISORY},
        "security_vulnerability": {"severity": level},
    }


def dependency_change(kind, advisory=ADVISORY, severity="high", **changes):
    """One entry of GitHub's comparison of the dependencies of two commits."""
    advisories = [{"advisory_ghsa_id": advisory, "severity": severity}]
    return {
        "change_type": kind,
        "manifest": "web/package-lock.json",
        "name": "left-pad",
        "vulnerabilities": advisories,
        **changes,
    }


class GitHub:
    """
    Answers by kind and ref. A list of lists of analyses is given out one poll at a time, and a
    dictionary of alerts by ref. Left is what a comparison with the first commit lists.
    """

    def __init__(self, analyses, alerts=(), dependencies=(), branches=(), changes=(), left=None):
        self.analyses = {ref: list(polls) for ref, polls in analyses.items()}
        self.answers = {
            "code-scanning/alerts": alerts,
            "dependabot/alerts": dependencies,
            "git/matching-refs": branches,
            "dependency-graph/compare": changes,
        }
        self.left = changes if left is None else left
        self.asked = []
        self.now = 0

    def __call__(self, endpoint, pages=False, comparison=False):
        self.asked.append((endpoint, pages or comparison))
        path, _, query = endpoint.partition("?")
        kind = "/".join(path.split("/")[3:5])
        if kind == "code-scanning/analyses":
            polls = self.analyses.get(query.split("ref=")[1], [[]])
            return polls.pop(0) if len(polls) > 1 else polls[0]
        answer = self.answers[kind]
        assert comparison is (kind == "dependency-graph/compare")
        if comparison and f"/{GATE.FIRST_COMMIT}..." in path:
            answer = [item for item in self.left if item["change_type"] == "added"]
        if isinstance(answer, dict):
            answer = answer.get(query.split("ref=")[1], ())
        if isinstance(answer, Exception):
            raise answer
        return list(answer)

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
    return GATE.check(env, api, clock=api.clock, sleep=api.sleep)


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
        ({**PUSH, "GITHUB_REF": "refs/heads/feature/x"}, "Open a pull request into main instead"),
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


@pytest.mark.parametrize(
    "changes,blocking",
    [
        # Only main's own alert is left when the pull request does not touch the package.
        ([], ["| high | Dependabot | 1 | [4]"]),
        ([dependency_change("removed")], []),
        # An update from one affected version to another fixes nothing.
        (
            [dependency_change("removed"), dependency_change("added")],
            ["| high | Dependabot | 1 | [4]"],
        ),
        (
            [dependency_change("removed", manifest="package-lock.json")],
            ["| high | Dependabot | 1 | [4]"],
        ),
        (
            [
                dependency_change("removed"),
                dependency_change("added", "GHSA-dddd-eeee-ffff", "moderate"),
                dependency_change("added", "GHSA-gggg-hhhh-jjjj", "low"),
            ],
            ["| medium | Dependency review | 1 |"],
        ),
        ([dependency_change("removed"), dependency_change("added", vulnerabilities=[])], []),
    ],
    ids=["untouched", "fixed", "still-affected", "other-manifest", "adds-another", "clean-update"],
)
def test_given_an_open_dependabot_alert_when_a_pull_request_is_judged_then_only_its_fix_passes(
    changes, blocking
):
    api = pulled(dependencies=[dependency_alert()], changes=changes)

    code, report, fix = check(api, PULL_REQUEST)

    assert (code, fix) == (GATE.BLOCKED if blocking else GATE.PASSED, False)
    assert re.findall(r"(?m)^(\| (?:high|medium) \|.*? \| \d+ \|(?: \[\d+\])?)", report) == blocking
    assert ("this pull request fixes: 1" in report) is ("[4]" not in "".join(blocking))
    assert ("They have no alert yet" in report) is ("Dependency review" in "".join(blocking))
    compared = f"repos/fixture/repo/dependency-graph/compare/{OLD}...{HEAD}"
    assert (compared, True) in api.asked


def test_given_another_vulnerable_version_stays_when_one_is_removed_then_all_its_alerts_block():
    # A lockfile can hold several versions of a package, and one advisory several ranges of them. The
    # comparison of the pull request lists the removed version only.
    api = pulled(
        dependencies=[dependency_alert(), dependency_alert(number=5)],
        changes=[dependency_change("removed")],
        left=[dependency_change("added")],
    )

    code, report, _ = check(api, PULL_REQUEST)

    assert code == GATE.BLOCKED
    assert "| high | Dependabot | 2 | [4](" in report
    assert "this pull request fixes" not in report
    # What is left is read where the pull request is merged with its base.
    compared = f"repos/fixture/repo/dependency-graph/compare/{GATE.FIRST_COMMIT}...{MERGE}"
    assert (compared, True) in api.asked


@pytest.mark.parametrize("tool", ["AI Scan", "CodeQL"])
def test_given_an_ai_scan_alert_when_it_blocks_then_the_summary_says_how_a_fixed_one_closes(tool):
    code, report, _ = check(ready([code_alert(tool=tool)]))

    assert code == GATE.BLOCKED
    assert ("start an AI Scan on the default branch" in report) is (tool == "AI Scan")


REFUSED = GATE.NotEvaluated("GitHub gave no answer")
BASE = analysis("python", OLD)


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
        (pulled(changes=REFUSED), "gave no answer", PULL_REQUEST),
        *(
            (pulled(changes=[change]), reason, PULL_REQUEST)
            for change, reason in (
                (dependency_change("moved"), "no type, manifest or name"),
                (dependency_change("added", name=None), "no type, manifest or name"),
                (dependency_change("added", vulnerabilities=None), "not a list of records"),
                (dependency_change("added", "x](y)"), "no identifier"),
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
    # Both read GitHub through their default argument.
    monkeypatch.setattr(GATE.check, "__defaults__", (api,))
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
        changes=[dependency_change("added", "GHSA-dddd-eeee-ffff")],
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
        ("on", {"path": ".github/workflows/x.yml"}, (), "none of these is fixed by a change"),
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
