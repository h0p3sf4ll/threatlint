"""Feature: detect-xshell local scan, metrics, report and CLI characterization.

Pins today's behaviour of LocalSource, the regex-only Java reader, counts-only metrics, the
Markdown report and the CLI error contract the Workbench relies on. Everything runs on small
synthetic trees in temporary folders; no scanner, network or model is used.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import pytest

from threatlint.detect_xshell import cli as xcli
from threatlint.detect_xshell import metrics, scanner
from threatlint.detect_xshell.advisories import LOG4J_CORE
from threatlint.detect_xshell.fleet import FleetError
from threatlint.detect_xshell.report import document, markdown, target_result

ROOT = Path(__file__).resolve().parents[1]
VULNERABLE_MANIFEST = json.dumps({"dependencies": {"next": "16.0.3"}})
VULNERABLE_LOCK = json.dumps(
    {"lockfileVersion": 3, "packages": {"node_modules/next": {"version": "16.0.3"}}}, indent=2
)
ESCAPE_NOTE = "Could not parse package.json: ValueError."


def write(root: Path, files: dict) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


def parser_args(*argv):
    from threatlint.cli import build_parser

    return build_parser().parse_args(["detect-xshell", *argv])


def test_given_a_symlinked_directory_when_scanning_then_it_is_not_walked(tmp_path, symlink):
    outside = write(
        tmp_path / "outside",
        {"package.json": VULNERABLE_MANIFEST, "package-lock.json": VULNERABLE_LOCK},
    )
    repo = write(tmp_path / "repo", {"package.json": "{}"})
    symlink(repo / "vendor", outside, target_is_directory=True)
    assert scanner.LocalSource(str(repo)).paths() == ["package.json"]
    result = scanner.scan_path(str(repo))
    assert result.findings == []
    assert result.coverage == []


def test_given_a_manifest_symlink_leaving_the_root_when_scanning_then_it_is_not_read(
    tmp_path, symlink
):
    outside = write(tmp_path / "outside", {"package.json": VULNERABLE_MANIFEST})
    assert scanner.scan_path(str(outside)).findings
    repo = (tmp_path / "repo").resolve()
    repo.mkdir()
    symlink(repo / "package.json", outside / "package.json")
    result = scanner.scan_path(str(repo))
    assert result.findings == []
    assert result.inventory == []
    assert result.coverage == [ESCAPE_NOTE]


@pytest.mark.parametrize(
    "name, content",
    [
        ("package-lock.json", VULNERABLE_LOCK),
        ("yarn.lock", 'next@16.0.3:\n  version "16.0.3"\n'),
        ("Dockerfile", "FROM node:20\n"),
        (".nvmrc", "20\n"),
    ],
)
def test_given_a_lockfile_symlink_leaving_the_root_when_scanning_then_it_is_skipped_with_a_note(
    name, content, tmp_path, symlink
):
    outside = write(tmp_path / "outside", {name: content})
    repo = (tmp_path / "repo").resolve()
    write(repo, {"app/package.json": VULNERABLE_MANIFEST})
    (repo / "linked").mkdir()
    symlink(repo / "linked" / name, outside / name)
    result = scanner.scan_path(str(repo))
    assert result.coverage == [f"Could not parse linked/{name}: ValueError."]
    assert [f["file"] for f in result.findings] == ["app/package.json"]
    assert all(not entry["file"].startswith("linked/") for entry in result.inventory)


GRADLE_MANIFEST = 'dependencies { implementation("org.apache.logging.log4j:log4j-core:2.11.0") }\n'
UNPARSED_LOCKS = [
    ("package-lock.json", "package.json", VULNERABLE_MANIFEST),
    ("yarn.lock", "package.json", VULNERABLE_MANIFEST),
    ("pnpm-lock.yaml", "package.json", VULNERABLE_MANIFEST),
    ("gradle.lockfile", "build.gradle.kts", GRADLE_MANIFEST),
]


@pytest.mark.parametrize(
    "lock, manifest, manifest_text", UNPARSED_LOCKS, ids=[row[0] for row in UNPARSED_LOCKS]
)
@pytest.mark.parametrize("subdir", ["", "app/"], ids=["root", "subdir"])
def test_given_a_lockfile_link_beside_a_manifest_when_scanning_then_the_manifest_finding_stays(
    lock, manifest, manifest_text, subdir, tmp_path, symlink
):
    outside = write(tmp_path / "outside", {lock: VULNERABLE_LOCK})
    repo = (tmp_path / "repo").resolve()
    write(repo, {f"{subdir}{manifest}": manifest_text, f"{subdir}app/page.tsx": ""})
    symlink(repo / f"{subdir}{lock}", outside / lock)
    result = scanner.scan_path(str(repo))
    assert result.coverage == [f"Could not parse {subdir}{lock}: ValueError."]
    assert [(f["file"], f["confidence"]) for f in result.findings] == [
        (f"{subdir}{manifest}", "PLAUSIBLE")
    ]
    assert result.status not in ("clean", "not-applicable")


@pytest.mark.parametrize(
    "lock, manifest, manifest_text, how",
    [(*row, "oversized") for row in UNPARSED_LOCKS]
    + [("package-lock.json", "package.json", VULNERABLE_MANIFEST, "malformed")],
    ids=[f"{row[0]}-oversized" for row in UNPARSED_LOCKS] + ["package-lock.json-malformed"],
)
def test_given_a_lockfile_that_is_not_parsed_when_scanning_then_it_covers_no_manifest(
    lock, manifest, manifest_text, how, tmp_path, monkeypatch
):
    lock_text = "{not json\n" if how == "malformed" else VULNERABLE_LOCK
    if how == "oversized":
        monkeypatch.setattr(scanner, "MAX_FILE_BYTES", len(lock_text) - 1)
    repo = write(tmp_path / "repo", {manifest: manifest_text, lock: lock_text})
    result = scanner.scan_path(str(repo))
    assert len(result.coverage) == 1 and lock in result.coverage[0]
    assert [f["file"] for f in result.findings] == [manifest]


def test_given_a_root_reached_through_a_symlink_when_scanning_then_it_reads_the_same_files(
    tmp_path, symlink
):
    real = write(
        tmp_path / "real",
        {"package.json": VULNERABLE_MANIFEST, "package-lock.json": VULNERABLE_LOCK},
    )
    link = tmp_path / "link"
    symlink(link, real, target_is_directory=True)
    direct = scanner.scan_path(str(real))
    through_link = scanner.scan_path(str(link))
    assert direct.findings
    assert through_link.coverage == []
    assert through_link.findings == direct.findings
    assert through_link.files_examined == direct.files_examined == 2


@pytest.mark.parametrize("outside_name", ["outside", "real-sibling"])
def test_given_a_symlinked_root_with_a_manifest_link_leaving_it_when_scanning_then_it_is_not_read(
    outside_name, tmp_path, symlink
):
    outside = write(tmp_path / outside_name, {"package.json": VULNERABLE_MANIFEST})
    real = tmp_path / "real"
    real.mkdir()
    symlink(real / "package.json", outside / "package.json")
    link = tmp_path / "link"
    symlink(link, real, target_is_directory=True)
    result = scanner.scan_path(str(link))
    assert result.findings == []
    assert result.inventory == []
    assert result.coverage == [ESCAPE_NOTE]


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows case-insensitive paths")
@pytest.mark.parametrize(
    "recase",
    [
        lambda path: path.parent / path.name.swapcase(),
        lambda path: Path(str(path).lower()),
        lambda path: Path(str(path).upper()),
    ],
    ids=["folder-swapped", "all-lower", "all-upper"],
)
def test_given_a_differently_cased_windows_path_when_scanning_then_it_reads_the_same_files(
    recase, tmp_path
):
    real = write(
        tmp_path / "CaseRepo",
        {"package.json": VULNERABLE_MANIFEST, "package-lock.json": VULNERABLE_LOCK},
    )
    direct = scanner.scan_path(str(real))
    result = scanner.scan_path(str(recase(real)))
    assert direct.findings
    assert result.coverage == []
    assert result.findings == direct.findings


def pom(version: str, doctype: str = "") -> str:
    return (
        '<?xml version="1.0"?>\n'
        f"{doctype}\n"
        "<project><dependencies>\n"
        "<dependency><groupId>org.apache.logging.log4j</groupId>"
        f"<artifactId>log4j-core</artifactId><version>{version}</version></dependency>\n"
        "</dependencies></project>\n"
    )


@pytest.mark.parametrize("entity", ["internal", "external"])
def test_given_a_pom_whose_version_is_an_xml_entity_when_scanning_then_it_is_never_expanded(
    entity, tmp_path
):
    secret = write(tmp_path / "secret", {"version.txt": "2.14.1"}) / "version.txt"
    doctype = (
        '<!DOCTYPE project [<!ENTITY v "2.14.1">]>'
        if entity == "internal"
        else f'<!DOCTYPE project [<!ENTITY v SYSTEM "{secret.as_uri()}">]>'
    )
    control = write(tmp_path / "control", {"pom.xml": pom("2.14.1")})
    assert [f["package"] for f in scanner.scan_path(str(control)).findings] == [LOG4J_CORE]
    repo = write(tmp_path / "repo", {"pom.xml": pom("&v;", doctype)})
    result = scanner.scan_path(str(repo))
    assert result.findings == []
    assert [(i["package"], i["version"]) for i in result.inventory] == [(LOG4J_CORE, "&v;")]


def fleet_doc(tmp_path: Path) -> dict:
    repo = write(
        tmp_path / "secret-checkout",
        {
            "package.json": VULNERABLE_MANIFEST,
            "package-lock.json": VULNERABLE_LOCK,
            "app/page.tsx": "",
        },
    )
    scan = scanner.scan_path(str(repo))
    assert scan.findings
    result = target_result(
        scan,
        provider="github",
        organization="secret-org",
        project="secret-project",
        repository="secret-org/secret-repo",
        branch="secret-branch",
        commit="f00d" * 10,
    )
    return document([result], scope="secret-scope")


def test_given_a_scan_when_metrics_are_recorded_then_only_counts_are_appended(tmp_path):
    doc = fleet_doc(tmp_path)
    environ = {"THREATLINT_HOME": str(tmp_path / "home")}
    path = metrics.record(doc, mode="fleet", environ=environ)
    metrics.record(doc, mode="fleet", environ=environ)
    assert path == tmp_path / "home" / "detect-xshell" / "metrics.jsonl"
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    assert len(lines) == 2
    entry = json.loads(lines[0])
    assert set(entry) == {"at", "mode", "providers", "summary", "findings"}
    assert entry["mode"] == "fleet"
    assert entry["providers"] == ["github"]
    assert entry["findings"]["total"] == len(doc["results"][0]["findings"])
    for private in (
        "secret-org",
        "secret-project",
        "secret-repo",
        "secret-branch",
        "secret-scope",
        "secret-checkout",
        "f00d",
        "package-lock.json",
        "page.tsx",
    ):
        assert private not in text


@pytest.mark.parametrize("name", [metrics.DISABLE_ENV, metrics.LEGACY_DISABLE_ENV])
@pytest.mark.parametrize("value", ["off", "OFF", " No ", "0", "false"])
def test_given_metrics_turned_off_when_recording_then_nothing_is_written(name, value, tmp_path):
    environ = {"THREATLINT_HOME": str(tmp_path / "home"), name: value}
    assert metrics.record(document([], scope="x"), mode="scan", environ=environ) is None
    assert not (tmp_path / "home").exists()


@pytest.mark.parametrize("value", ["on", "1", ""])
def test_given_metrics_left_on_when_recording_then_a_line_is_written(value, tmp_path):
    environ = {"THREATLINT_HOME": str(tmp_path / "home"), metrics.DISABLE_ENV: value}
    path = metrics.record(document([], scope="x"), mode="scan", environ=environ)
    assert path is not None
    assert len(path.read_text(encoding="utf-8").splitlines()) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes are not enforced on Windows")
def test_given_a_new_metrics_file_when_recorded_then_only_the_owner_can_read_it(tmp_path):
    environ = {"THREATLINT_HOME": str(tmp_path / "home")}
    path = metrics.record(document([], scope="x"), mode="scan", environ=environ)
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_given_a_new_metrics_file_when_recorded_then_it_is_opened_owner_only_for_append(
    monkeypatch, tmp_path
):
    real_open = os.open
    calls = []

    def recording_open(path, flags, mode=0o777, *args, **kwargs):
        calls.append((Path(path).name, flags, mode))
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(metrics.os, "open", recording_open)
    environ = {"THREATLINT_HOME": str(tmp_path / "home")}
    path = metrics.record(document([], scope="x"), mode="scan", environ=environ)
    monkeypatch.undo()
    opened = [call for call in calls if call[0] == path.name]
    assert len(opened) == 1
    _, flags, mode = opened[0]
    assert mode == 0o600
    wanted = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    assert flags & wanted == wanted
    assert not flags & os.O_TRUNC


def test_given_an_unwritable_metrics_home_when_recording_then_the_scan_is_not_broken(tmp_path):
    home = tmp_path / "home"
    home.write_text("a file, not a folder", encoding="utf-8")
    environ = {"THREATLINT_HOME": str(home)}
    assert metrics.record(document([], scope="x"), mode="scan", environ=environ) is None


def test_given_a_cli_scan_when_it_finishes_then_one_scan_metrics_line_is_appended(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("THREATLINT_HOME", str(tmp_path / "home"))
    monkeypatch.delenv(metrics.DISABLE_ENV, raising=False)
    monkeypatch.delenv(metrics.LEGACY_DISABLE_ENV, raising=False)
    repo = write(tmp_path / "repo", {"package.json": "{}"})
    assert xcli.cmd_detect_xshell(parser_args("scan", "--path", str(repo), "--format", "json")) == 0
    capsys.readouterr()
    lines = metrics.metrics_path().read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["mode"] for line in lines] == ["scan"]


@pytest.mark.parametrize(
    "error",
    [FleetError("no access to acme"), ValueError("Not a directory: x"), OSError("disk gone")],
    ids=["fleet-error", "value-error", "os-error"],
)
@pytest.mark.parametrize("collect", [False, True], ids=["fleet", "collect"])
def test_given_a_known_failure_when_json_is_requested_then_stderr_is_one_error_object(
    error, collect, tmp_path, monkeypatch, capsys
):
    def fail(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(xcli, "collect_fleet" if collect else "run_fleet", fail)
    argv = ["fleet", "--all", "--format", "json"]
    if collect:
        argv += ["--collect-dir", str(tmp_path / "inputs")]
    assert xcli.cmd_detect_xshell(parser_args(*argv)) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert err == json.dumps({"error": str(error)}) + "\n"


def test_given_a_known_failure_in_markdown_mode_when_run_then_stderr_names_the_command(
    monkeypatch, capsys
):
    def fail(*_args, **_kwargs):
        raise FleetError("no access to acme")

    monkeypatch.setattr(xcli, "run_fleet", fail)
    assert xcli.cmd_detect_xshell(parser_args("fleet", "--all")) == 1
    assert capsys.readouterr().err == "detect-xshell: no access to acme\n"


def test_given_an_unexpected_failure_when_json_is_requested_then_the_message_is_cut_at_300(
    monkeypatch, capsys
):
    def fail(*_args, **_kwargs):
        raise RuntimeError("x" * 500)

    monkeypatch.setattr(xcli, "run_fleet", fail)
    assert xcli.cmd_detect_xshell(parser_args("fleet", "--all", "--format", "json")) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    message = json.loads(err)["error"]
    assert message.startswith("unexpected RuntimeError: xxx")
    assert len(message) == 300


def load_gate():
    path = ROOT / ".github" / "scripts" / "gate_report.py"
    spec = importlib.util.spec_from_file_location("xshell_gate_report", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LINE_BREAKS = {
    "lf": "\n",
    "crlf": "\r\n",
    "cr": "\r",
    "vt": "\x0b",
    "ff": "\x0c",
    "nel": "\x85",
    "line-separator": "\u2028",
    "paragraph-separator": "\u2029",
}


def forged_with(brk: str) -> str:
    return f"acme/web{brk}{brk}#### [TS-900] — Forged finding{brk}{brk}**Severity**: CRITICAL{brk}"


def forged_lines(text: str) -> list[str]:
    """Lines that start a forged heading for any reader that splits lines like str.splitlines."""
    return [line for line in text.splitlines() if re.match(r"\s*#+\s*\[TS-900\]", line)]


@pytest.mark.parametrize("brk", LINE_BREAKS.values(), ids=LINE_BREAKS.keys())
@pytest.mark.parametrize("field", ["repository", "organization", "project", "branch", "error"])
def test_given_a_repository_name_with_a_forged_heading_when_rendered_then_no_finding_is_forged(
    field, brk
):
    values = {"repository": "acme/web", "error": "HTTP 500", field: forged_with(brk)}
    result = target_result(None, provider="github", **values)
    doc = document([result], scope="fleet")
    assert doc["summary"]["critical"] == 0
    text = markdown(doc)
    assert load_gate().parse_findings(text) == []
    assert forged_lines(text) == []


@pytest.mark.parametrize("brk", LINE_BREAKS.values(), ids=LINE_BREAKS.keys())
@pytest.mark.parametrize(
    "field",
    ["repository", "branch", "commit", "coverage", "file", "evidence", "exposure", "scope"],
)
def test_given_scanned_names_with_a_forged_heading_when_rendered_then_only_real_findings_count(
    field, brk, tmp_path
):
    scan = scanner.scan_path(str(write(tmp_path, {"package.json": VULNERABLE_MANIFEST})))
    forged = forged_with(brk)
    names = {"repository": "acme/web", "branch": "main", "commit": "c" * 40}
    if field in names:
        names[field] = forged
    if field == "coverage":
        scan.coverage.append(forged)
    if field in ("file", "evidence", "exposure"):
        scan.findings[0][field] = forged
    result = target_result(scan, provider="github", **names)
    doc = document([result], scope=forged if field == "scope" else "fleet")
    text = markdown(doc)
    assert [f.id for f in load_gate().parse_findings(text)] == ["TS-001"]
    assert forged_lines(text) == []


def test_given_a_repository_name_with_backticks_and_pipes_when_rendered_then_the_tables_hold(
    tmp_path,
):
    scan = scanner.scan_path(str(write(tmp_path, {"package.json": VULNERABLE_MANIFEST})))
    result = target_result(scan, provider="github", repository="acme/`web`|x", branch="m|n")
    lines = markdown(document([result], scope="fleet")).splitlines()
    target = next(line for line in lines if line.startswith("| `acme/"))
    detail = next(line for line in lines if line.startswith("| Target | `"))
    assert len(re.findall(r"(?<!\\)\|", target)) == 6
    assert len(re.findall(r"(?<!\\)\|", detail)) == 3
    assert target.count("`") == detail.count("`") == 2


class MemorySource:
    """A FileSource over in-memory files, for names a Windows checkout cannot hold."""

    def __init__(self, files: dict):
        self.files = files

    def paths(self):
        return sorted(self.files)

    def size(self, path):
        return len(self.files[path].encode("utf-8"))

    def read(self, path):
        return self.files[path]


HOSTILE_NAMES = {
    "backtick": "we`b",
    "link": "[Upgrade here](https:evil.example)",
    "image": "![i](https:evil.example)",
    "html": "<img src=x>",
    "backslash-link": "a\\[Upgrade](https:evil.example)",
    "backtick-link": "w`[Upgrade](https:evil.example)`",
}
GRADLE_WAR = "plugins {\n  id 'war'\n  id 'org.springframework.boot' version '2.5.10'\n}\n"
HOSTILE_PLACES = {
    "app-router-exposure": lambda n: {"package.json": VULNERABLE_MANIFEST, f"app/{n}/page.tsx": ""},
    "lockfile-evidence": lambda n: {
        f"{n}/package.json": VULNERABLE_MANIFEST,
        f"{n}/package-lock.json": VULNERABLE_LOCK,
    },
    "war-exposure": lambda n: {f"{n}/build.gradle": GRADLE_WAR},
    "php-exposure": lambda n: {
        "Dockerfile": "FROM php:8.4.20-apache\n",
        f"{n}/php.ini": "session.upload_progress.enabled = On\n",
    },
    "coverage-note": lambda n: {"package.json": VULNERABLE_MANIFEST, f"{n}/package-lock.json": "{"},
    "manifest-spec": lambda n: {
        "package.json": json.dumps({"dependencies": {"next": f"16.0.3 {n}"}})
    },
}


def plain_markdown(line: str) -> str:
    """The unescaped characters of a line outside its code spans, as CommonMark reads them."""
    out, i = [], 0
    while i < len(line):
        if line[i] == "\\" and i + 1 < len(line) and not line[i + 1].isalnum():
            out.append("  ")
            i += 2
            continue
        if line[i] == "`":
            run = len(line[i:]) - len(line[i:].lstrip("`"))
            close = re.search(rf"(?<!`)`{{{run}}}(?!`)", line[i + run :])
            if close:
                i += run + close.end()
                continue
            out.append(" " * run)
            i += run
            continue
        out.append(line[i])
        i += 1
    return "".join(out)


@pytest.mark.parametrize("name", HOSTILE_NAMES.values(), ids=HOSTILE_NAMES.keys())
@pytest.mark.parametrize("place", HOSTILE_PLACES.values(), ids=HOSTILE_PLACES.keys())
def test_given_a_repository_path_with_markdown_when_rendered_then_it_stays_literal_text(
    place, name
):
    scan = scanner.scan_source(MemorySource(place(name)))
    assert scan.findings
    reached = " ".join(
        [*scan.coverage, *(f[key] for f in scan.findings for key in ("exposure", "evidence"))]
    )
    assert name in reached or name.replace("`", chr(92) + "u0060") in reached
    result = target_result(scan, provider="github", repository=f"acme/{name}", branch=name)
    text = markdown(document([result], scope=name))
    for line in text.splitlines():
        plain = plain_markdown(line)
        assert "](" not in plain, line
        assert not re.search(r"<[A-Za-z/!?]", plain), line
    assert [piece for piece in re.findall(r".`.", name) if piece in text] == []
