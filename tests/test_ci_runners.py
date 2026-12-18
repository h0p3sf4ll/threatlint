"""GitLab CI/CD, Bitbucket Pipelines and Jenkins share ci/threatlint-run.sh; check its resolution, gating and helpers offline."""

import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "ci" / "threatlint-run.sh"
GITLAB_TEMPLATE = ROOT / "gitlab-ci" / "threatlint.gitlab-ci.yml"
GITLAB_EXAMPLE = ROOT / "gitlab-ci" / "gitlab-ci.example.yml"
POSIX_SHELL = pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash"),
    reason="Requires a POSIX shell (the runner targets Linux CI agents)",
)


def _source(tmp_path):
    repo = tmp_path / "source"
    repo.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for args in (
        ["init", "-q", "-b", "main"],
        ["commit", "-q", "--allow-empty", "-m", "one"],
        ["commit", "-q", "--allow-empty", "-m", "two"],
    ):
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
            check=True,
            env=env,
            capture_output=True,
        )
    return repo, env


def _run(tmp_path, repo_env=None, **variables):
    repo, env = repo_env or _source(tmp_path)
    env.update(
        {
            "TL_ROOT": str(ROOT),
            "TL_SOURCE": str(repo),
            "TL_DRY_RUN": "1",
            "TL_OUTPUT_DIR": str(tmp_path / "out"),
            **variables,
        }
    )
    return subprocess.run(["bash", str(RUNNER)], capture_output=True, text=True, env=env, cwd=repo)


@POSIX_SHELL
def test_runner_resolves_agent_mode_and_commit_range_without_calling_a_model(tmp_path):
    result = _run(tmp_path, TL_AGENT="appsec-code-reviewer")
    assert result.returncode == 0, result.stderr
    assert "agent=appsec-code-reviewer mode=pr-review provider=claude" in result.stdout
    assert (
        "gate=high/warn" in result.stdout
        and f"report={tmp_path / 'out'}/threatlint-appsec-code-reviewer.md" in result.stdout
    )


@pytest.mark.parametrize(
    "variables, message",
    [
        ({"TL_AGENT": "../../etc"}, "invalid agent"),
        ({"TL_PROVIDER": "bash"}, "provider"),
        ({"TL_GATE_MODE": "maybe"}, "TL_GATE_MODE"),
        ({"TL_BASE_BRANCH": "main; rm -rf /"}, "base branch"),
        ({"TL_CLAUDE_VERSION": "latest"}, "exact version"),
        ({"TL_AGENT": "appsec-not-a-real-agent"}, "Unknown Threatlint agent"),
        ({"TL_BASE_SHA": "HEAD~1"}, "invalid base commit"),
        ({"CI_MERGE_REQUEST_DIFF_BASE_SHA": "abc; id"}, "invalid base commit"),
        ({"CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main; id"}, "base branch"),
    ],
)
@POSIX_SHELL
def test_runner_rejects_unsafe_or_unknown_inputs(tmp_path, variables, message):
    result = _run(tmp_path, **variables)
    assert result.returncode != 0 and message in (result.stderr + result.stdout)


@pytest.mark.parametrize("source", ["not-git", "missing"])
@POSIX_SHELL
def test_runner_exits_2_when_the_source_is_not_a_git_checkout(tmp_path, source):
    """Setup errors exit 2, never git's 128 or another code a CI system could map to a warning."""
    repo, env = _source(tmp_path)
    folder = tmp_path / source
    if source == "not-git":
        folder.mkdir()
    env["GIT_CEILING_DIRECTORIES"] = str(tmp_path)
    result = _run(tmp_path, (repo, env), TL_SOURCE=str(folder))
    assert result.returncode == 2, result.stderr
    assert "threatlint: " in result.stderr


def _gate(tmp_path, report_text, *args):
    report = tmp_path / "report.md"
    report.write_text(report_text, encoding="utf-8")
    env = {
        key: value for key, value in os.environ.items() if key not in ("GITHUB_ACTIONS", "TF_BUILD")
    }
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / ".github/scripts/gate_report.py"),
            "--report",
            str(report),
            *args,
        ],
        capture_output=True,
        text=True,
        env=env,
    )


FINDING = "#### [CR-001] — Unsigned webhook\n**Severity**: HIGH\n**Confidence**: CONFIRMED\n"


def test_gate_warn_exit_code_lets_jenkins_mark_a_build_unstable(tmp_path):
    assert _gate(tmp_path, FINDING, "--mode", "warn").returncode == 0
    assert _gate(tmp_path, FINDING, "--mode", "warn", "--warn-exit-code", "3").returncode == 3
    assert _gate(tmp_path, FINDING, "--mode", "fail", "--warn-exit-code", "3").returncode == 1
    assert (
        _gate(tmp_path, "No findings.\n", "--mode", "warn", "--warn-exit-code", "3").returncode == 0
    )


def test_bitbucket_pipeline_files_are_valid_and_pin_threatlint():
    yaml = pytest.importorskip("yaml")
    example = yaml.safe_load(
        (ROOT / "bitbucket-pipelines/bitbucket-pipelines.example.yml").read_text()
    )
    shared = yaml.safe_load(
        (ROOT / "bitbucket-pipelines/threatlint-shared-pipelines.yml").read_text()
    )
    step = example["definitions"]["steps"][0]["step"]
    assert any("threatlint-run.sh" in line for line in step["script"]) and step["artifacts"] == [
        "threatlint-reports/**"
    ]
    assert "pull-requests" in example["pipelines"]
    assert shared["export"] is True and "threatlint-review" in shared["definitions"]["pipelines"]
    assert any(
        "THREATLINT_REF:?" in line
        for line in shared["definitions"]["pipelines"]["threatlint-review"][0]["step"]["script"]
    )


def test_bitbucket_pr_comment_skips_outside_pull_requests_and_keeps_the_executive_tier(
    tmp_path, monkeypatch, capsys
):
    sys.path.insert(0, str(ROOT / "ci"))
    import bitbucket_pr_comment as comment

    for name in ("BITBUCKET_PR_ID", "BITBUCKET_ACCESS_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    assert (
        comment.main(["--report", str(tmp_path / "missing.md"), "--agent", "appsec-code-reviewer"])
        == 0
    )
    assert "Not a pull request build" in capsys.readouterr().out
    body = comment.body_for(
        "# Review\n\nSummary here\n\n## TIER 2 — TECHNICAL REVIEW\n\nsecret detail",
        "appsec-code-reviewer",
        "https://bitbucket.org/x",
    )
    assert (
        "Summary here" in body
        and "secret detail" not in body
        and "threatlint:report agent=appsec-code-reviewer" in body
    )


# --- GitLab CI/CD -------------------------------------------------------------------------------------------------


def _git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, env=env, capture_output=True, text=True
    ).stdout.strip()


def _three_commits(tmp_path):
    """one <- two <- three, so the diff base SHA, the target branch and HEAD~1 are all different commits."""
    repo, env = _source(tmp_path)
    _git(
        repo,
        env,
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.test",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "three",
    )
    first, parent, head = (
        _git(repo, env, "rev-parse", ref) for ref in ("HEAD~2", "HEAD~1", "HEAD")
    )
    return repo, env, first, parent, head


def _range(result):
    assert result.returncode == 0, result.stderr
    return re.search(r"range=(\S+)\.\.(\S+)", result.stdout).groups()


@POSIX_SHELL
def test_runner_diffs_from_the_gitlab_merge_request_diff_base_sha(tmp_path):
    repo, env, first, parent, head = _three_commits(tmp_path)
    assert _range(
        _run(
            tmp_path,
            (repo, dict(env)),
            CI_MERGE_REQUEST_DIFF_BASE_SHA=first,
            CI_MERGE_REQUEST_TARGET_BRANCH_NAME="main",
        )
    ) == (first, head)


@POSIX_SHELL
def test_runner_falls_back_to_the_gitlab_target_branch_then_head_parent(tmp_path):
    repo, env, first, parent, head = _three_commits(tmp_path)
    _git(
        repo, env, "update-ref", "refs/remotes/origin/main", first
    )  # what the runner's fetch would leave behind
    missing = "0" * 40  # a diff base commit this clone does not have and cannot fetch
    assert _range(
        _run(
            tmp_path,
            (repo, dict(env)),
            CI_MERGE_REQUEST_DIFF_BASE_SHA=missing,
            CI_MERGE_REQUEST_TARGET_BRANCH_NAME="main",
        )
    ) == (first, head)
    _git(repo, env, "update-ref", "-d", "refs/remotes/origin/main")
    assert _range(
        _run(tmp_path, (repo, dict(env)), CI_MERGE_REQUEST_TARGET_BRANCH_NAME="main")
    ) == (parent, head)


@POSIX_SHELL
def test_runner_prefers_an_explicit_base_branch_over_the_gitlab_diff_base(tmp_path):
    repo, env, first, parent, head = _three_commits(tmp_path)
    _git(repo, env, "update-ref", "refs/remotes/origin/release", first)
    assert _range(
        _run(
            tmp_path,
            (repo, dict(env)),
            TL_BASE_BRANCH="release",
            CI_MERGE_REQUEST_DIFF_BASE_SHA=head,
        )
    ) == (first, head)


TOKEN = "gltest-test-token-0123456789"
API = "https://gitlab.example.test/api/v4"


class _Response:
    def __init__(self, status, payload):
        self.status, self._data = status, json.dumps(payload).encode("utf-8")

    def read(self, size=-1):
        return self._data if size is None or size < 0 else self._data[:size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeGitLab:
    """An in-memory GitLab notes API for one merge request (project 42, MR !7); the token user is id 5."""

    NOTES = "/api/v4/projects/42/merge_requests/7/notes"

    def __init__(self, notes=()):
        self.notes, self.calls, self.next_id = [dict(note) for note in notes], [], 100

    def __call__(self, request, timeout):
        assert request.get_header("Private-token") == TOKEN and timeout
        url = urllib.parse.urlsplit(request.full_url)
        assert f"{url.scheme}://{url.netloc}" == "https://gitlab.example.test"
        method, payload = request.get_method(), json.loads(request.data) if request.data else None
        self.calls.append((method, url.path))
        if (method, url.path) == ("GET", "/api/v4/user"):
            return _Response(200, {"id": 5, "username": "project_42_bot"})
        if (method, url.path) == ("GET", self.NOTES):
            page = int(urllib.parse.parse_qs(url.query)["page"][0])
            return _Response(200, self.notes[(page - 1) * 100 : page * 100])
        if (method, url.path) == ("POST", self.NOTES):
            self.next_id += 1
            self.notes.append(
                {"id": self.next_id, "body": payload["body"], "author": {"id": 5}, "system": False}
            )
            return _Response(201, self.notes[-1])
        note_id = re.fullmatch(rf"{self.NOTES}/(\d+)", url.path)
        if method == "PUT" and note_id:
            note = next(n for n in self.notes if n["id"] == int(note_id.group(1)))
            if note["author"]["id"] != 5:
                raise urllib.error.HTTPError(request.full_url, 403, "Forbidden", {}, None)
            note["body"] = payload["body"]
            return _Response(200, note)
        raise AssertionError(f"unexpected GitLab call {method} {url.path}")


def _gitlab_comment(monkeypatch, fake, **env):
    monkeypatch.syspath_prepend(str(ROOT / "ci"))
    import gitlab_mr_comment

    for name in (
        "CI_MERGE_REQUEST_IID",
        "CI_PROJECT_ID",
        "CI_API_V4_URL",
        "THREATLINT_GITLAB_TOKEN",
        "CI_JOB_URL",
        "CI_PIPELINE_URL",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GH_TOKEN",
        "CI_JOB_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    defaults = {
        "CI_MERGE_REQUEST_IID": "7",
        "CI_PROJECT_ID": "42",
        "CI_API_V4_URL": API,
        "THREATLINT_GITLAB_TOKEN": TOKEN,
        "CI_JOB_URL": "https://gitlab.example.test/acme/app/-/jobs/9",
    }
    for name, value in {**defaults, **env}.items():
        if value is not None:
            monkeypatch.setenv(name, value)
    monkeypatch.setattr(gitlab_mr_comment, "_urlopen", fake)
    return gitlab_mr_comment


REPORT = (
    b"# Security review\n\nSummary: one HIGH finding.\n/merge\n  /approve\ncc @all and @maintainer\n"
    b"Leaked: "
    + TOKEN.encode()
    + b"\n\n```\n/close\n```\n\n## TIER 2 \xe2\x80\x94 TECHNICAL REVIEW\n\nfull detail\n"
)


def test_gitlab_mr_comment_creates_one_note_then_updates_it(tmp_path, monkeypatch, capsys):
    report = tmp_path / "report.md"
    report.write_bytes(REPORT)
    spoof = {
        "id": 3,
        "body": "<!-- threatlint:report agent=appsec-code-reviewer --> spoofed",
        "author": {"id": 99},
        "system": False,
    }
    fake = FakeGitLab([spoof])
    comment = _gitlab_comment(monkeypatch, fake)
    args = ["--report", str(report), "--agent", "appsec-code-reviewer"]

    assert comment.main(args) == 0
    assert ("POST", FakeGitLab.NOTES) in fake.calls and len(fake.notes) == 2
    body = fake.notes[-1]["body"]
    assert (
        body.startswith("<!-- threatlint:report agent=appsec-code-reviewer -->")
        and "Summary: one HIGH finding." in body
    )
    assert "full detail" not in body and "https://gitlab.example.test/acme/app/-/jobs/9" in body
    assert not re.search(r"(?m)^\s*/", body), (
        "a line starting with / would run as a GitLab quick action"
    )
    assert (
        "@all" not in body
        and "@maintainer" not in body
        and TOKEN not in body
        and "[REDACTED THREATLINT_GITLAB_TOKEN]" in body
    )

    report.write_bytes(REPORT.replace(b"one HIGH finding", b"no findings"))
    fake.calls.clear()
    assert comment.main(args) == 0
    assert ("PUT", f"{FakeGitLab.NOTES}/101") in fake.calls and (
        "POST",
        FakeGitLab.NOTES,
    ) not in fake.calls
    assert (
        len(fake.notes) == 2 and "no findings" in fake.notes[-1]["body"] and fake.notes[0] == spoof
    )
    out = capsys.readouterr()
    assert "posted" in out.out and "updated" in out.out and TOKEN not in out.out + out.err


@pytest.mark.parametrize(
    "env, message",
    [
        ({"CI_MERGE_REQUEST_IID": None}, "Not a merge request pipeline"),
        ({"THREATLINT_GITLAB_TOKEN": None}, "THREATLINT_GITLAB_TOKEN is not set"),
        ({"CI_API_V4_URL": "http://gitlab.example.test/api/v4"}, "not an https URL"),
        ({"CI_API_V4_URL": "https://user:pw@gitlab.example.test/api/v4"}, "not an https URL"),
    ],
)
def test_gitlab_mr_comment_skips_safely_without_calling_gitlab(
    tmp_path, monkeypatch, capsys, env, message
):
    report = tmp_path / "report.md"
    report.write_bytes(REPORT)

    def no_network(request, timeout):
        raise AssertionError("GitLab must not be called")

    comment = _gitlab_comment(monkeypatch, no_network, **env)
    assert comment.main(["--report", str(report), "--agent", "appsec-code-reviewer"]) == 0
    out = capsys.readouterr()
    assert message in out.out + out.err and TOKEN not in out.out + out.err


def test_gitlab_mr_comment_never_fails_the_build_or_follows_redirects(
    tmp_path, monkeypatch, capsys
):
    report = tmp_path / "report.md"
    report.write_bytes(REPORT)

    def refused(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)

    comment = _gitlab_comment(monkeypatch, refused)
    assert comment.main(["--report", str(report), "--agent", "appsec-code-reviewer"]) == 0
    assert "HTTP 401" in capsys.readouterr().err
    assert (
        comment._NoRedirect().redirect_request(
            None, None, 302, "Found", {}, "https://elsewhere.test/"
        )
        is None
    )


def _sarif_result(rule_id, uri=None, line=None, **extra):
    result = {"ruleId": rule_id, "message": {"text": f"{rule_id} message"}, **extra}
    if uri is not None:
        region = {"startLine": line} if line is not None else {}
        result["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                    "region": region,
                }
            }
        ]
    return result


def test_sarif_converts_to_gitlab_code_quality(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "ci"))
    import sarif_to_gitlab_codequality as cq

    root = "/builds/acme/app"
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "appsec-code-reviewer",
                        "rules": [
                            {
                                "id": "CR-001",
                                "shortDescription": {"text": "Unsigned webhook"},
                                "properties": {"security-severity": "8.0"},
                            },
                            {"id": "CR-002", "defaultConfiguration": {"level": "note"}},
                        ],
                    }
                },
                "results": [
                    _sarif_result(
                        "CR-001", "src/app.py", 12, level="error", properties={"severity": "HIGH"}
                    ),
                    _sarif_result(
                        "CR-003", f"{root}/src/db.py", 40, properties={"severity": "CRITICAL"}
                    ),
                    _sarif_result("CR-004", f"file://{root}/lib/my%20file.py", 3, level="warning"),
                    _sarif_result("CR-002", "src\\win\\mod.py", 0),
                    _sarif_result(
                        "CR-005", "/elsewhere/report.md", 1, properties={"severity": "INFO"}
                    ),
                    _sarif_result("CR-006", "./src/../src/x.py", 2, level="none"),
                    _sarif_result("CR-007", "src/ok.py", 5, suppressions=[{"kind": "inSource"}]),
                    _sarif_result("CR-008"),
                    {},
                    "not-a-result",
                ],
            }
        ],
    }
    issues = cq.convert(sarif, root, "threatlint-reports/out.sarif")
    by_check = {issue["check_name"]: issue for issue in issues}
    assert "CR-007" not in by_check, "suppressed results are dropped"
    assert {
        check: (i["severity"], i["location"]["path"], i["location"]["lines"]["begin"])
        for check, i in by_check.items()
    } == {
        "CR-001": ("critical", "src/app.py", 12),
        "CR-003": ("blocker", "src/db.py", 40),
        "CR-004": ("major", "lib/my file.py", 3),
        "CR-002": ("minor", "src/win/mod.py", 1),
        "CR-005": ("info", "elsewhere/report.md", 1),
        "CR-006": ("info", "src/x.py", 2),
        "CR-008": ("major", "threatlint-reports/out.sarif", 1),
        "appsec-code-reviewer": ("major", "threatlint-reports/out.sarif", 1),
    }
    assert by_check["CR-001"]["description"] == "[CR-001] Unsigned webhook: CR-001 message"
    assert all(re.fullmatch(r"[0-9a-f]{64}", i["fingerprint"]) for i in issues)
    assert len({i["fingerprint"] for i in issues}) == len(issues)
    assert issues == cq.convert(sarif, root, "threatlint-reports/out.sarif"), (
        "fingerprints must be stable"
    )
    moved = json.loads(json.dumps(sarif))
    moved["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 13
    assert cq.convert(moved, root, "x")[0]["fingerprint"] != issues[0]["fingerprint"]
    assert cq.relative_path("file:///C:/build/app/src/a.py", "C:\\Build\\App") == "src/a.py"
    assert cq.convert({"runs": "nope"}, root) == [] and cq.convert(None, root) == []


def test_threatlint_sarif_round_trips_into_a_code_quality_file(tmp_path, monkeypatch, capsys):
    monkeypatch.syspath_prepend(str(ROOT / "ci"))
    import sarif_to_gitlab_codequality as cq

    (tmp_path / "src").mkdir()
    report, sarif, output = (
        tmp_path / "report.md",
        tmp_path / "out" / "report.sarif",
        tmp_path / "out" / "gl-code-quality-report.json",
    )
    sarif.parent.mkdir()
    report.write_bytes(
        b"#### [CR-001] \xe2\x80\x94 SQL injection in search\n**Severity**: CRITICAL\n**Confidence**: CONFIRMED\n\n"
        b"User input reaches `src/search.py:27` unparameterized.\n\n"
        b"#### [CR-002] \xe2\x80\x94 Verbose errors\n**Severity**: LOW\n**Confidence**: PLAUSIBLE\n\nNo file reference.\n"
    )
    subprocess.run(
        [
            sys.executable,
            str(ROOT / ".github/scripts/to_sarif.py"),
            "--report",
            str(report),
            "--output",
            str(sarif),
            "--tool",
            "appsec-code-reviewer",
        ],
        check=True,
        capture_output=True,
    )
    assert cq.main(["--sarif", str(sarif), "--output", str(output), "--root", str(tmp_path)]) == 0
    issues = json.loads(output.read_bytes())
    assert [
        (i["check_name"], i["severity"], i["location"]["path"], i["location"]["lines"]["begin"])
        for i in issues
    ] == [("CR-001", "blocker", "src/search.py", 27), ("CR-002", "minor", "report.md", 1)]

    assert (
        cq.main(
            [
                "--sarif",
                str(tmp_path / "missing.sarif"),
                "--output",
                str(output),
                "--root",
                str(tmp_path),
            ]
        )
        == 0
    )
    assert json.loads(output.read_bytes()) == []
    sarif.write_bytes(b"{not json")
    assert cq.main(["--sarif", str(sarif), "--output", str(output), "--root", str(tmp_path)]) == 1
    assert json.loads(output.read_bytes()) == []
    sarif.write_bytes(b'{"runs": []}' + b" " * 64)
    monkeypatch.setattr(cq, "MAX_INPUT", 32)
    assert cq.main(["--sarif", str(sarif), "--output", str(output), "--root", str(tmp_path)]) == 1
    assert json.loads(output.read_bytes()) == [] and "larger than" in capsys.readouterr().err


RAW_URL = re.compile(
    r"https://raw\.githubusercontent\.com/h0p3sf4ll/threatlint/([^/\s]+)/gitlab-ci/threatlint\.gitlab-ci\.yml"
)
PLACEHOLDER = "<reviewed-commit-sha>"


def test_gitlab_template_and_example_are_valid_and_pin_threatlint():
    yaml = pytest.importorskip("yaml")
    header, body = yaml.safe_load_all(GITLAB_TEMPLATE.read_text(encoding="utf-8"))
    inputs = header["spec"]["inputs"]
    ref_rule = re.compile(inputs["threatlint-ref"]["regex"])
    assert "default" not in inputs["threatlint-ref"], (
        "the Threatlint commit must be chosen by the caller"
    )
    assert ref_rule.fullmatch(
        "0123456789abcdef0123456789abcdef01234567"
    ) and not ref_rule.fullmatch(PLACEHOLDER)
    assert not ref_rule.fullmatch("main") and not ref_rule.fullmatch("v1.2.3")
    assert inputs["gate"]["options"] == ["warn", "fail"] and inputs["gate"]["default"] == "warn"
    assert inputs["fail-on"]["options"] == ["none", "low", "medium", "high", "critical"]
    assert {"agent", "provider", "stage", "image", "rules", "comment"} <= set(inputs)
    assert (
        inputs["rules"]["type"] == "array"
        and "merge_request_event" in inputs["rules"]["default"][0]["if"]
    )
    used = set(
        re.findall(
            r"\$\[\[\s*inputs\.([A-Za-z0-9_-]+)\s*\]\]", GITLAB_TEMPLATE.read_text(encoding="utf-8")
        )
    )
    assert used <= set(inputs), f"undeclared inputs: {used - set(inputs)}"

    ((name, job),) = body.items()
    assert name == "$[[ inputs.job-name ]]" and job["rules"] == "$[[ inputs.rules ]]"
    script = "\n".join(job["script"])
    assert script.index("unset THREATLINT_GITLAB_TOKEN") < script.index("threatlint-run.sh")
    assert '"$THREATLINT_REF"' in script and "FETCH_HEAD" in script
    after = "\n".join(job["after_script"])
    assert "sarif_to_gitlab_codequality.py" in after and "gitlab_mr_comment.py" in after
    assert job["variables"]["TL_WARN_EXIT"] == "3" and job["allow_failure"] == {"exit_codes": [3]}
    assert job["variables"]["GIT_DEPTH"] == "0"
    assert job["artifacts"]["when"] == "always" and job["artifacts"]["paths"] == [
        "threatlint-reports/"
    ]
    assert (
        job["artifacts"]["reports"]["codequality"]
        == "threatlint-reports/gl-code-quality-report.json"
    )

    example = yaml.safe_load(GITLAB_EXAMPLE.read_text(encoding="utf-8"))
    remotes = [entry for entry in example["include"] if "remote" in entry]
    assert remotes, "the example includes the template remotely"
    for entry in remotes:
        ref = RAW_URL.fullmatch(entry["remote"]).group(1)
        assert ref == entry["inputs"]["threatlint-ref"], (
            "pin the URL and threatlint-ref to the same commit"
        )
        assert ref_rule.fullmatch(ref) or ref == PLACEHOLDER
        assert set(entry["inputs"]) <= set(inputs)


@pytest.mark.parametrize(
    "path",
    [
        "gitlab-ci/gitlab-ci.example.yml",
        "gitlab-ci/threatlint.gitlab-ci.yml",
        "gitlab-ci/README.md",
        "docs/ci-templates.md",
    ],
)
def test_gitlab_include_snippets_never_point_at_a_moving_branch(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    refs = RAW_URL.findall(text)
    assert all(re.fullmatch(r"[0-9a-f]{40}", ref) or ref == PLACEHOLDER for ref in refs), refs
    assert "raw.githubusercontent.com/h0p3sf4ll/threatlint/main" not in text
