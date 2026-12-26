"""Feature: security scanner engines run bounded, see only the snapshot, keep secrets apart.

Characterisation pins for the opt-in engine runner (engines._run), engine environments, engine path
normalisation, reviewed exception manifests, snapshot budgets and the CI-facing import surface.
"""

import ast
import hashlib
import json
import ntpath
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint.security_scanner import engines, mobile
from threatlint.security_scanner import snapshot as snapshot_module
from threatlint.security_scanner.snapshot import ScannerCancelled, ScannerError
from helpers.tracked_files import tracked_files

ROOT = Path(__file__).resolve().parents[1]
PID = 4242
# The tree kill names taskkill under the system folder of this process's environment.
TASKKILL = ntpath.join(os.environ.get("SYSTEMROOT") or r"C:\Windows", "System32", "taskkill.exe")


class _OsProxy:
    """The real os module with a chosen platform name and a recording killpg."""

    def __init__(self, name, killpg):
        self.name = name
        self.killpg = killpg

    def __getattr__(self, attribute):
        return getattr(os, attribute)


class _FakeEngine:
    """A Popen stand-in: writes canned output, then follows a script of wait outcomes."""

    def __init__(self, outcomes, stdout=b"", stderr=b""):
        self.outcomes = list(outcomes)
        self.output = (stdout, stderr)
        self.pid = PID
        self.returncode = None
        self.popen_args = None
        self.popen_kwargs = None
        self.waits = 0

    def popen(self, args, **kwargs):
        self.popen_args = args
        self.popen_kwargs = kwargs
        kwargs["stdout"].write(self.output[0])
        kwargs["stdout"].flush()
        kwargs["stderr"].write(self.output[1])
        kwargs["stderr"].flush()
        return self

    def wait(self, timeout=None):
        self.waits += 1
        outcome = self.outcomes.pop(0) if self.outcomes else 0
        if isinstance(outcome, BaseException):
            raise outcome
        if outcome == "running":
            raise subprocess.TimeoutExpired(self.popen_args, timeout)
        self.returncode = outcome
        return outcome

    def poll(self):
        return self.returncode


def _install(monkeypatch, engine, os_name, *, killpg=None, monotonic=None):
    killed, taskkills = [], []

    def record_kill(pid, sig):
        killed.append((pid, sig))
        if killpg:
            killpg(pid, sig)

    monkeypatch.setattr(engines, "os", _OsProxy(os_name, record_kill))
    monkeypatch.setattr(engines, "signal", SimpleNamespace(SIGKILL="SIGKILL"))
    fake_subprocess = SimpleNamespace(
        Popen=engine.popen,
        TimeoutExpired=subprocess.TimeoutExpired,
        CompletedProcess=subprocess.CompletedProcess,
        SubprocessError=subprocess.SubprocessError,
        run=lambda args, **kwargs: taskkills.append((args, kwargs)),
    )
    monkeypatch.setattr(engines, "subprocess", fake_subprocess)
    if monotonic is not None:
        monkeypatch.setattr(engines, "time", SimpleNamespace(monotonic=monotonic))
    return killed, taskkills


def test_given_a_real_engine_writing_stderr_when_run_then_only_stdout_and_exit_code_return(
    tmp_path,
):
    code = (
        "import sys; sys.stdout.write('engine-out'); sys.stderr.write('engine-secret'); sys.exit(3)"
    )
    result = engines._run([sys.executable, "-c", code], str(tmp_path), dict(os.environ))
    assert result.stdout == "engine-out"
    assert result.stderr == ""
    assert result.returncode == 3


def test_given_posix_when_the_engine_exits_then_its_session_is_started_and_its_group_killed(
    monkeypatch, tmp_path
):
    engine = _FakeEngine([0], stdout=b'{"results": []}', stderr=b"token=never-returned")
    killed, taskkills = _install(monkeypatch, engine, "posix")
    environment = {"SYNTHETIC": "1"}
    result = engines._run(["engine", "scan"], str(tmp_path), environment)
    assert result.stdout == '{"results": []}'
    assert result.stderr == ""
    assert engine.popen_kwargs["shell"] is False
    assert engine.popen_kwargs["start_new_session"] is True
    assert engine.popen_kwargs["cwd"] == str(tmp_path)
    assert engine.popen_kwargs["env"] == {"SYNTHETIC": "1"}
    assert killed == [(PID, "SIGKILL")]
    assert taskkills == []


def test_given_posix_and_an_already_gone_group_when_killed_then_the_result_still_returns(
    monkeypatch, tmp_path
):
    def gone(_pid, _sig):
        raise ProcessLookupError

    engine = _FakeEngine([0], stdout=b"{}")
    killed, _taskkills = _install(monkeypatch, engine, "posix", killpg=gone)
    assert engines._run(["engine"], str(tmp_path), {}).stdout == "{}"
    assert killed == [(PID, "SIGKILL")]


@pytest.mark.parametrize("os_name", ["posix", "nt"])
def test_given_cancellation_while_waiting_when_run_then_it_propagates_after_the_tree_kill(
    monkeypatch, tmp_path, os_name
):
    engine = _FakeEngine(["running", ScannerCancelled("synthetic SIGTERM")])
    killed, taskkills = _install(monkeypatch, engine, os_name)
    with pytest.raises(ScannerCancelled):
        engines._run(["engine"], str(tmp_path), {})
    if os_name == "posix":
        assert killed == [(PID, "SIGKILL")]
    else:
        assert [args for args, _ in taskkills] == [[TASKKILL, "/PID", str(PID), "/T", "/F"]]
    # The final reap after the kill.
    assert engine.waits == 3


@pytest.mark.parametrize("os_name", ["posix", "nt"])
def test_given_the_300_second_deadline_passes_when_run_then_it_fails_and_kills_the_tree(
    monkeypatch, tmp_path, os_name
):
    clock = iter([0.0, 299.9, 300.0])
    engine = _FakeEngine(["running"])
    killed, taskkills = _install(monkeypatch, engine, os_name, monotonic=lambda: next(clock))
    with pytest.raises(ScannerError, match="runtime or output budget"):
        engines._run(["engine"], str(tmp_path), {})
    if os_name == "posix":
        assert killed == [(PID, "SIGKILL")]
        assert taskkills == []
    else:
        assert killed == []
        assert taskkills == [
            (
                [TASKKILL, "/PID", str(PID), "/T", "/F"],
                {"capture_output": True, "timeout": 10, "check": False},
            )
        ]


@pytest.mark.parametrize(
    ("system_root", "expected"),
    [
        (r"D:\SyntheticRoot", r"D:\SyntheticRoot\System32\taskkill.exe"),
        (None, r"C:\Windows\System32\taskkill.exe"),
    ],
)
def test_given_windows_and_a_system_root_when_the_tree_is_killed_then_taskkill_is_named_by_its_full_path(
    monkeypatch, tmp_path, system_root, expected
):
    if system_root is None:
        monkeypatch.delenv("SYSTEMROOT", raising=False)
    else:
        monkeypatch.setenv("SYSTEMROOT", system_root)
    engine = _FakeEngine(["running", ScannerCancelled("synthetic SIGTERM")])
    _killed, taskkills = _install(monkeypatch, engine, "nt")
    with pytest.raises(ScannerCancelled):
        engines._run(["engine"], str(tmp_path), {})
    assert [args for args, _ in taskkills] == [[expected, "/PID", str(PID), "/T", "/F"]]


class _LateWriter(_FakeEngine):
    """Writes its oversized output during the wait that reports a normal exit."""

    def __init__(self, stream):
        super().__init__([0])
        self.stream = stream
        self.files = None

    def popen(self, args, **kwargs):
        self.files = kwargs
        return super().popen(args, **kwargs)

    def wait(self, timeout=None):
        if self.waits == 0:
            self.files[self.stream].write(b"x" * 20_000_001)
            self.files[self.stream].flush()
        return super().wait(timeout)


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_given_more_than_20_mb_while_the_engine_runs_when_run_then_the_loop_check_fails_it(
    monkeypatch, tmp_path, stream
):
    output = {"stdout": b"", "stderr": b""}
    output[stream] = b"x" * 20_000_001
    engine = _FakeEngine([], **output)
    killed, _taskkills = _install(monkeypatch, engine, "posix")
    with pytest.raises(ScannerError) as raised:
        engines._run(["engine"], str(tmp_path), {})
    # The in-loop check raises before any wait; the one wait is the reap after the kill.
    assert str(raised.value) == "Engine exceeded its runtime or output budget"
    assert engine.waits == 1
    assert killed == [(PID, "SIGKILL")]


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_given_more_than_20_mb_written_as_the_engine_exits_when_run_then_the_exit_check_fails_it(
    monkeypatch, tmp_path, stream
):
    engine = _LateWriter(stream)
    killed, _taskkills = _install(monkeypatch, engine, "posix")
    with pytest.raises(ScannerError) as raised:
        engines._run(["engine"], str(tmp_path), {})
    assert str(raised.value) == "Engine exceeded its output budget"
    assert engine.waits == 2
    assert killed == [(PID, "SIGKILL")]


def test_given_exactly_20_mb_of_output_when_run_then_it_is_accepted(monkeypatch, tmp_path):
    engine = _FakeEngine([0], stdout=b"x" * 20_000_000)
    _install(monkeypatch, engine, "posix")
    assert len(engines._run(["engine"], str(tmp_path), {}).stdout) == 20_000_000


# Defect, pinned as it is today: on Windows the tree kill (taskkill /T /F) runs only while the
# engine itself is still running, so child processes that outlive a normally exiting engine are
# never killed; POSIX kills the whole process group on every exit path.
def test_given_windows_when_the_engine_exits_normally_then_no_tree_kill_is_attempted(
    monkeypatch, tmp_path
):
    engine = _FakeEngine([0], stdout=b"{}")
    killed, taskkills = _install(monkeypatch, engine, "nt")
    assert engines._run(["engine"], str(tmp_path), {}).stdout == "{}"
    assert engine.popen_kwargs["start_new_session"] is False
    assert killed == []
    assert taskkills == []


def _fake_engine_runs(monkeypatch):
    from threatlint import semgrep_engine, semgrep_platform, tls

    calls = []
    outputs = {
        "semgrep": '{"results": []}',
        "trivy": '{"Results": []}',
        "mobsfscan": '{"results": {}}',
    }

    def fake_run(args, root, env):
        name = Path(args[0]).stem
        calls.append((name, list(args), dict(env)))
        stdout = "mobsfscan 0.4.0" if "--version" in args else outputs[name]
        return SimpleNamespace(returncode=0, stdout=stdout)

    monkeypatch.delenv("SEMGREP_APP_TOKEN", raising=False)
    # Keep tool_env from building or caching a real CA bundle for this test.
    monkeypatch.setattr(tls, "ca_bundle", lambda: None)
    monkeypatch.delenv("THREATLINT_REVIEWED_TRIVY_POLICY", raising=False)
    monkeypatch.setattr(semgrep_platform, "resolve_token", lambda: ("synthetic-sg-token", "test"))
    selected = {"cli_version": "1.0", "engine": "oss", "descriptor": "synthetic"}
    monkeypatch.setattr(semgrep_engine, "scanner_status", lambda **_: selected)
    monkeypatch.setattr(engines, "_run", fake_run)
    monkeypatch.setattr(engines, "shutil", SimpleNamespace(which=lambda name: None))
    monkeypatch.setattr(mobile, "shutil", SimpleNamespace(which=lambda name: "/synthetic/" + name))
    return calls


def test_given_a_resolved_semgrep_token_when_all_engines_run_then_only_semgrep_receives_it(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("THREATLINT_MOBSF_RULESET", str(tmp_path / "absent-ruleset.json"))
    calls = _fake_engine_runs(monkeypatch)
    files = {"AndroidManifest.xml": b"<manifest/>", "app/Main.java": b"class Main {}\n"}
    _findings, statuses = engines.external_scans(
        files, ["semgrep", "trivy", "mobsf"], which=lambda name: "/synthetic/" + name
    )
    assert [status["status"] for status in statuses] == ["completed"] * 3
    assert sorted({name for name, _args, _env in calls}) == ["mobsfscan", "semgrep", "trivy"]
    for name, _args, env in calls:
        if name == "semgrep":
            assert env["SEMGREP_APP_TOKEN"] == "synthetic-sg-token"
        else:
            assert "SEMGREP_APP_TOKEN" not in env
    assert "SEMGREP_APP_TOKEN" not in os.environ


SCAN_ROOT = "/scan"
FILES = {"a.py": b"eval(data)\n"}


@pytest.mark.parametrize(
    "raw",
    [
        "/etc/passwd",
        "/scanner/a.py",
        "/scan/../a.py",
        "../a.py",
        "C:\\other\\a.py",
        "/scan/missing.py",
        "",
    ],
)
def test_given_an_engine_path_outside_the_snapshot_when_normalized_then_the_path_is_dropped(raw):
    semgrep = engines.normalize_semgrep(
        {"results": [{"check_id": "r", "path": raw, "start": {"line": 1}, "extra": {}}]},
        SCAN_ROOT,
        FILES,
    )
    trivy = engines.normalize_trivy(
        {"Results": [{"Target": raw, "Misconfigurations": [{"ID": "m", "Severity": "LOW"}]}]},
        SCAN_ROOT,
        FILES,
    )
    for item in semgrep + trivy:
        assert item["path"] == ""
        assert item["evidence"][0]["path"] == ""
        assert item["snippet"] == ""
        if raw:
            assert raw.replace("\\", "/") not in json.dumps(item).replace("\\\\", "/")


@pytest.mark.parametrize(
    ("raw", "root"),
    [
        ("/scan/a.py", "/scan"),
        ("./a.py", "/scan"),
        ("a.py", "/scan"),
        ("C:\\scan\\a.py", "C:\\scan"),
    ],
)
def test_given_an_engine_path_inside_the_snapshot_when_normalized_then_it_is_relative(raw, root):
    payload = {"results": [{"check_id": "r", "path": raw, "start": {"line": 1}, "extra": {}}]}
    [item] = engines.normalize_semgrep(payload, root, FILES)
    assert item["path"] == "a.py"
    assert item["snippet"] == "eval(data)"


def test_given_an_engine_reporting_a_path_beside_its_copy_when_scanned_then_no_finding_names_it():
    def runner(engine, directory):
        outside = str(Path(directory).parent / "outside-secret.py")
        result = {"check_id": "r", "path": outside, "start": {"line": 1}, "extra": {}}
        return SimpleNamespace(returncode=0, stdout=json.dumps({"results": [result]}))

    findings, _statuses = engines.external_scans(
        dict(FILES), ["semgrep"], runner=runner, which=lambda name: "/synthetic/" + name
    )
    assert len(findings) == 1
    assert findings[0]["path"] == ""
    assert "outside-secret" not in json.dumps(findings)


def _entry(source, kind, **extra):
    record = {
        "kind": kind,
        "id": "synthetic-rule",
        "path": "Login.java",
        "expires": "2999-01-01",
        "fileHash": hashlib.sha256(source.read_bytes()).hexdigest(),
        "reportId": "report",
        "findingId": "FR-001",
    }
    record.update(extra)
    return record


def _manifest(tmp_path, monkeypatch, entries):
    manifest = tmp_path / "reviewed.json"
    manifest.write_text(json.dumps(entries), encoding="utf-8")
    monkeypatch.setenv("THREATLINT_REVIEWED_TRIVY_POLICY", str(manifest))


def test_given_a_malformed_mobsf_entry_when_the_trivy_policy_loads_then_it_is_skipped(
    tmp_path, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    source = repo / "Login.java"
    source.write_text("class Login {}\n", encoding="utf-8")
    malformed = {"kind": "mobsf", "path": "/absolute/*.java"}
    _manifest(tmp_path, monkeypatch, [malformed, _entry(source, "secrets")])
    policy = engines.reviewed_trivy_policy(str(repo))
    assert list(policy) == ["secrets"]
    assert policy["secrets"][0]["paths"] == ["Login.java"]


def test_given_a_malformed_trivy_entry_when_mobsf_exceptions_load_then_it_is_skipped(
    tmp_path, monkeypatch
):
    repo = tmp_path / "repo"
    repo.mkdir()
    source = repo / "Login.java"
    source.write_text("class Login {}\n", encoding="utf-8")
    malformed = {"kind": "vulnerabilities", "path": "/absolute/*.json"}
    _manifest(tmp_path, monkeypatch, [malformed, _entry(source, "mobsf")])
    assert mobile.reviewed_exceptions(str(repo)) == [
        {"rule": "synthetic-rule", "path": "Login.java"}
    ]
    # The same entry is refused by the Trivy loader, which owns its validation.
    with pytest.raises(ScannerError, match="exact relative file"):
        engines.reviewed_trivy_policy(str(repo))


def _write(root, relative, text):
    path = root.joinpath(*relative.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _budgeted_snapshot(monkeypatch, root, *, files=None, total=None):
    monkeypatch.setattr(snapshot_module, "git", lambda *_args: "")
    if files is not None:
        monkeypatch.setattr(snapshot_module, "MAX_FILES", files)
    if total is not None:
        monkeypatch.setattr(snapshot_module, "MAX_BYTES", total)
    return snapshot_module.snapshot(str(root))


def test_given_a_file_budget_when_snapshotted_then_files_precede_sub_directories(
    tmp_path, monkeypatch
):
    for name in ("z.py", "m.py", "a/first.py"):
        _write(tmp_path, name, "x = 1\n")
    binding, files, coverage = _budgeted_snapshot(monkeypatch, tmp_path, files=2)
    assert sorted(files) == ["m.py", "z.py"]
    assert coverage["skipped"]["budget"] == 1
    assert binding["contentDigest"] == snapshot_module.content_digest(files)


def test_given_a_one_file_budget_when_snapshotted_then_names_and_directories_go_in_sorted_order(
    tmp_path, monkeypatch
):
    for name in ("b/x.py", "a/y.py"):
        _write(tmp_path, name, "x = 1\n")
    _binding, files, _coverage = _budgeted_snapshot(monkeypatch, tmp_path, files=1)
    assert list(files) == ["a/y.py"]
    for name in ("b.py", "a.py"):
        _write(tmp_path / "flat", name, "x = 1\n")
    _binding, files, _coverage = _budgeted_snapshot(monkeypatch, tmp_path / "flat", files=1)
    assert list(files) == ["a.py"]


def test_given_a_byte_budget_when_a_file_overflows_it_then_later_smaller_files_still_fit(
    tmp_path, monkeypatch
):
    _write(tmp_path, "a.py", "aaaaaa")
    _write(tmp_path, "b.py", "bbbbbb")
    _write(tmp_path, "c.py", "ccc")
    _binding, files, coverage = _budgeted_snapshot(monkeypatch, tmp_path, total=10)
    assert sorted(files) == ["a.py", "c.py"]
    assert coverage["bytes"] == 9
    assert coverage["skipped"]["budget"] == 1


def test_given_this_repository_when_its_tracked_files_are_added_up_then_a_scan_skips_none_for_budget():
    # By name and size only: a checkout can hold other worktrees, which CI does not scan.
    sizes = [
        size
        for name in tracked_files(ROOT)
        if snapshot_module.supported(ROOT / name)
        and snapshot_module.SKIP_DIRS.isdisjoint(name.split("/")[:-1])
        and (size := (ROOT / name).stat().st_size) <= snapshot_module.MAX_FILE_BYTES
    ]
    advice = "raise the limit in security_scanner/snapshot.py after checking its memory and time"
    assert 0 < len(sizes) <= snapshot_module.MAX_FILES, advice
    assert sum(sizes) <= snapshot_module.MAX_BYTES, advice


def test_given_the_pr_workflow_when_read_then_its_trusted_scanner_probe_names_a_real_file():
    workflow = (ROOT / ".github" / "workflows" / "security-scanner.yml").read_text(encoding="utf-8")
    line = next(text for text in workflow.splitlines() if "TRUSTED_SCANNER:" in text)
    relative = line.split("/scanner-tool/", 1)[1].strip()
    assert relative == "src/threatlint/security_scanner/cli.py"
    assert ROOT.joinpath(*relative.split("/")).is_file()
    assert '-m threatlint.cli security-scanner scan --repo "$SCAN_TARGET"' in workflow
    from threatlint.cli import build_parser

    args = build_parser().parse_args(["security-scanner", "scan", "--repo", "synthetic"])
    assert callable(args.integration_handler)


def _workflow_steps(text):
    """The first job's steps as {key: value}, `with` and `env` as nested dicts (no YAML parser)."""
    lines = text.splitlines()
    steps, section = [], None
    for line in lines[lines.index("    steps:") + 1 :]:
        if line.startswith("      - "):
            steps.append({})
            line = "        " + line[8:]
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip())
        if indent < 6:
            break
        key, _, value = stripped.partition(":")
        if indent == 8:
            section = key
            steps[-1][key] = value.strip() or {}
        elif indent == 10 and isinstance(steps[-1].get(section), dict):
            steps[-1][section][key] = value.strip()
    return {step["name"]: step for step in steps}


def test_given_the_pr_workflow_when_read_then_scanner_code_comes_from_base_and_head_is_data():
    workflow = (ROOT / ".github" / "workflows" / "security-scanner.yml").read_text(encoding="utf-8")
    steps = _workflow_steps(workflow)
    tool = steps["Check out trusted scanner implementation"]
    target = steps["Check out the exact target revision as data"]
    scan = steps["Run bounded baseline without executing target code"]
    engines = steps["Run the scanner engines without executing target code"]
    post = steps["Post compact review for same-repository PRs"]
    assert list(steps).index(tool["name"]) < list(steps).index(target["name"])
    base_ref = "${{ github.event.pull_request.base.sha || github.event.repository.default_branch }}"
    assert tool["with"] == {"ref": base_ref, "path": "scanner-tool", "persist-credentials": "false"}
    head_ref = "${{ github.event.pull_request.head.sha || github.sha }}"
    assert target["with"] == {
        "ref": head_ref,
        "path": "scanner-target",
        "persist-credentials": "false",
    }
    tool_src = "${{ github.workspace }}/scanner-tool/src"
    for step in (scan, engines, post):
        assert step["env"]["PYTHONPATH"] == tool_src
        # Outside both checkouts, so `python3 -m` cannot import modules from the target tree.
        assert step["working-directory"] == "${{ runner.temp }}"
    assert scan["env"]["SCAN_TARGET"] == "${{ github.workspace }}/scanner-target"
    assert scan["run"] == (
        'python3 -m threatlint.cli security-scanner scan --repo "$SCAN_TARGET" > "$SCAN_OUTPUT"'
    )
    assert engines["run"] == (
        'PATH="$TOOLS/bin:$PATH" python3 -m threatlint.cli security-scanner scan '
        '--repo "$SCAN_TARGET" --engine semgrep --engine trivy --engine mobsf > "$SCAN_OUTPUT"'
    )
    for step in (scan, engines):
        assert step["env"]["SCAN_TARGET"] == "${{ github.workspace }}/scanner-target"
        assert "GH_TOKEN" not in step["env"]
    pr_script = "${{ github.workspace }}/scanner-tool/.github/scripts/security_scanner_pr.py"
    assert post["env"]["SCAN_TOOL"] == pr_script
    assert post["run"].startswith('python3 "$SCAN_TOOL" ')
    same_repo = "github.event.pull_request.head.repo.full_name == github.repository"
    assert post["if"] == f"github.event_name == 'pull_request' && {same_repo}"
    target_uses = [
        (name, key)
        for name, step in steps.items()
        for key, value in step.get("env", {}).items()
        if "scanner-target" in value
    ]
    assert target_uses == [(scan["name"], "SCAN_TARGET"), (engines["name"], "SCAN_TARGET")]


EXPECTED_SCRIPT_IMPORTS = {
    "security_scanner_pr.py": {
        ("threatlint.security_scanner.github", "build_comment"),
        ("threatlint.security_scanner.github", "suggestion_payload"),
        ("threatlint.security_scanner.github", "_cell"),
        ("threatlint.security_scanner.fixes", "propose_fix"),
        ("threatlint.security_scanner.normalize", "sort_findings"),
        ("threatlint.security_scanner.snapshot", "ScannerError"),
    },
    "security_scanner_fix.py": {
        ("threatlint.security_scanner.scan", "scan_repository"),
        ("threatlint.security_scanner.fixes", "RULES"),
        ("threatlint.security_scanner.fixes", "propose_fix"),
        ("threatlint.security_scanner.fixes", "propose_fixes"),
        ("threatlint.security_scanner.fixes", "apply_fix"),
        ("threatlint.security_scanner.fixes", "apply_fixes"),
        ("threatlint.security_scanner.github", "code_cell"),
        ("threatlint.security_scanner.snapshot", "git"),
    },
}


@pytest.mark.parametrize("script", sorted(EXPECTED_SCRIPT_IMPORTS))
@pytest.mark.parametrize("folder", [".github/scripts", "src/threatlint/data/scripts"])
def test_given_a_trusted_ci_script_when_parsed_then_its_threatlint_imports_resolve(folder, script):
    import importlib

    path = ROOT.joinpath(*folder.split("/"), script)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported = {
        (node.module, alias.name)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("threatlint")
        for alias in node.names
    }
    assert imported == EXPECTED_SCRIPT_IMPORTS[script]
    for module, name in sorted(imported):
        assert hasattr(importlib.import_module(module), name)
