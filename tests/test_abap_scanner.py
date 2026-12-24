"""OWASP ABAP Code Scanner: XLSX reading, redaction, SARIF with suppressions, scanner runs, and ruleset tuning."""

import json
import os
import re
import sys
import textwrap
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from threatlint import abap_scanner as abap

HEADER = list(abap.HEADERS)
SECRET_LINE = "lv_password = 'Sup3rS3cret!'."
ROWS = [
    HEADER,
    ["High", "Hardcoded Credential Detection", "/src/sap/zfi/zcl_pay.abap", "12", SECRET_LINE],
    [
        "High",
        "OS Command Injection Vulnerability in CALL SYSTEM statement",
        "/src/sap/zfi/zrun.abap",
        "40",
        "CALL 'SYSTEM' ID 'COMMAND' FIELD lv_cmd.",
    ],
    [
        "Medium",
        "Exposed Hardcoded URL Detection",
        "/src/sap/tests/fixtures/a.abap",
        "3",
        "lv_url = 'http://example.test'.",
    ],
    [
        "Medium",
        "Exposed Hardcoded URL Detection",
        "/src/sap/tests/fixtures/b.abap",
        "4",
        "lv_url = 'http://example.test/b'.",
    ],
    [
        "Medium",
        "Exposed Hardcoded URL Detection",
        "/src/sap/tests/fixtures/c.abap",
        "5",
        "lv_url = 'http://example.test/c'.",
    ],
    ["Low", "My Team Custom Check", "/src/sap/zfi/zx.abap", "7.0", "WRITE x."],
]


def write_xlsx(path: Path, rows, *, shared=True) -> Path:
    """A minimal real XLSX: shared strings for text (like openpyxl) or inline strings."""
    strings, sheet_rows = [], []
    for r, row in enumerate(rows, 1):
        cells = []
        for c, value in enumerate(row):
            ref = f"{chr(65 + c)}{r}"
            text = str(value).replace("&", "&amp;").replace("<", "&lt;").replace("'", "&apos;")
            if shared:
                strings.append(text)
                cells.append(f'<c r="{ref}" t="s"><v>{len(strings) - 1}</v></c>')
            else:
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{text}</t></is></c>')
        sheet_rows.append(f'<row r="{r}">{"".join(cells)}</row>')
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("xl/workbook.xml", f"<workbook {ns}/>")
        archive.writestr(
            "xl/worksheets/sheet1.xml",
            f"<worksheet {ns}><sheetData>{''.join(sheet_rows)}</sheetData></worksheet>",
        )
        if shared:
            archive.writestr(
                "xl/sharedStrings.xml",
                f"<sst {ns}>{''.join(f'<si><t>{s}</t></si>' for s in strings)}</sst>",
            )
    return path


@pytest.mark.parametrize("shared", [True, False])
def test_xlsx_rows_map_titles_to_checks_and_redact_secrets(tmp_path, shared):
    findings = abap.findings_from_rows(
        abap.read_xlsx_rows(write_xlsx(tmp_path / "r.xlsx", ROWS, shared=shared)), "/src/sap"
    )
    cred = findings[0]
    assert (cred["check"], cred["path"], cred["line"]) == (
        "CheckHardcodedCredentials",
        "zfi/zcl_pay.abap",
        12,
    )
    assert "Sup3rS3cret" not in json.dumps(findings) and "[REDACTED]" in cred["snippet"]
    assert findings[1]["check"] == "CheckOSCommandInjectionCallSystem"
    assert findings[-1]["check"] == "CustomMyTeamCustomCheck" and findings[-1]["line"] == 7


def test_a_long_title_is_cut_a_long_path_is_refused_and_a_long_line_number_is_unknown():
    path = "p" * abap._MAX_PATH
    row = ["Low", "\u00e9" * 5000, "/src/" + path, "9" * 400, "WRITE x."]
    [finding] = abap.findings_from_rows([HEADER, row], "/src")
    assert finding["title"] == "\u00e9" * 500
    assert (finding["path"], finding["line"]) == (path, 0)
    row[2] += "p"
    with pytest.raises(abap.AbapError, match="more than 4096 characters"):
        abap.findings_from_rows([HEADER, row], "/src")


def test_each_check_takes_its_first_title_without_reading_the_findings_again():
    class Findings(list):
        reads = 0

        def __iter__(self):
            self.reads += 1
            return super().__iter__()

    titles = ["Check n0", "check N0", *(f"Check n{number}" for number in range(1, 9))]
    rows = [HEADER, *(["Low", title, "a.abap", "1", ""] for title in titles)]
    findings = Findings(abap.findings_from_rows(rows))
    [run] = abap.to_sarif(findings)["runs"]
    names = [rule["shortDescription"]["text"] for rule in run["tool"]["driver"]["rules"]]
    assert names == [title for title in titles if title != "check N0"]
    assert findings.reads == 2


def test_convert_writes_the_sarif_without_making_it_one_text_or_escaping_it(tmp_path, monkeypatch):
    report = write_xlsx(tmp_path / "r.xlsx", [HEADER, ["Low", "Pr\u00fcfung", "a.abap", "1", "x"]])
    # Half of a surrogate pair is valid in JSON, but not in UTF-8: it stays an escape.
    entry = {"check": "CustomPrFung", "path": "a.abap", "reason": "\ud800"}
    tuning = tmp_path / "tuning.json"
    tuning.write_text(json.dumps({"schema": abap.TUNING_SCHEMA, "suppressions": [entry]}))
    monkeypatch.setattr(abap.json, "dumps", lambda *_a, **_k: pytest.fail("one text in memory"))
    args = SimpleNamespace(
        abap_command="convert",
        report=report,
        source_root=None,
        config=None,
        tuning=tuning,
        output=tmp_path / "o.sarif",
    )
    assert abap.cmd_abap(args) == 0
    text = args.output.read_text(encoding="utf-8")
    assert '"text": "Pr\u00fcfung: x"' in text and text.endswith("}\n")
    [result] = json.loads(text)["runs"][0]["results"]
    assert result["suppressions"][0]["justification"] == "\ud800"


def test_non_abap_workbooks_and_dtds_are_refused(tmp_path):
    with pytest.raises(abap.AbapError, match="Not an OWASP ABAP"):
        abap.findings_from_rows(
            abap.read_xlsx_rows(write_xlsx(tmp_path / "x.xlsx", [["Name", "Value"]]))
        )
    bomb = tmp_path / "dtd.xlsx"
    with zipfile.ZipFile(bomb, "w") as archive:
        archive.writestr(
            "xl/worksheets/sheet1.xml", '<!DOCTYPE x [<!ENTITY a "aaaa">]><worksheet/>'
        )
    with pytest.raises(abap.AbapError, match="DTD"):
        abap.read_xlsx_rows(bomb)


def test_sarif_has_rules_cwe_fingerprints_and_honours_exclude_patterns_and_tuning(tmp_path):
    findings = abap.findings_from_rows(ROWS, "/src/sap")
    tuning = {
        "schema": abap.TUNING_SCHEMA,
        "suppressions": [
            {
                "check": "CheckOSCommandInjectionCallSystem",
                "path": "zfi/zrun.abap",
                "fingerprint": findings[1]["fingerprint"],
                "reason": "Constant command",
                "approved_by": "Lead",
            },
            {
                "check": "CheckHardcodedCredentials",
                "path": "zfi/*",
                "reason": "expired",
                "expires": "2000-01-01",
            },
        ],
        "disabled_checks": [],
    }
    sarif = abap.to_sarif(
        findings,
        tuning=tuning,
        config={"exclude_patterns": ["**/fixtures/**"], "checks": list(abap.CHECKS)},
    )
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == abap.TOOL
    rule = next(
        r for r in run["tool"]["driver"]["rules"] if r["id"] == "CheckOSCommandInjectionCallSystem"
    )
    assert "external/cwe/cwe-78" in rule["properties"]["tags"]
    suppressed = {
        r["ruleId"] + r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r.get(
            "suppressions"
        )
        for r in run["results"]
    }
    assert (
        suppressed["CheckOSCommandInjectionCallSystemzfi/zrun.abap"][0]["justification"]
        == "Constant command"
    )
    assert suppressed["CheckHardcodedUrlstests/fixtures/a.abap"][0]["justification"].startswith(
        "Excluded by scanner config"
    )
    assert (
        suppressed["CheckHardcodedCredentialszfi/zcl_pay.abap"] is None
    )  # the expired entry no longer applies


def test_fingerprint_survives_path_style_and_line_moves():
    assert abap.fingerprint("CheckX", "/abs/a.abap", "WRITE  x.") == abap.fingerprint(
        "CheckX", "a.abap", "write x."
    )


def test_scan_runs_the_scanner_in_a_temp_dir_with_the_config(tmp_path):
    scanner = tmp_path / "scanner"
    (scanner / "checks").mkdir(parents=True)
    fixture = write_xlsx(tmp_path / "fixture.xlsx", ROWS[:3])
    (scanner / "main.py").write_text(
        textwrap.dedent(f"""
        import shutil, sys
        assert sys.argv[2] == "-c" or sys.argv[2:4][0] == "-c"
        shutil.copyfile({str(fixture)!r}, "abap_security_scan_report.xlsx")
    """)
    )
    source = tmp_path / "src"
    source.mkdir()
    report = abap.run_scanner(str(source), str(scanner), None, python=sys.executable)
    assert report.name == abap.REPORT_NAME and report.parent != Path.cwd()
    with pytest.raises(abap.AbapError, match="not an OWASP ABAP"):
        abap.run_scanner(str(source), str(tmp_path), None, python=sys.executable)


def _report(tmp_path, entries):
    body = "# Review\n\n" + "\n".join(
        f"### [FR-{n:03d}] finding\n**Original finding**: {orig}\n**Disposition**: {disp}\n**Confidence**: High\n"
        + (
            "**Evidence**: The value is a constant from the configuration table.\n**Verified Safe Behavior**: No user input reaches the statement.\n"
            if disp == "FALSE POSITIVE"
            else ""
        )
        for n, (orig, disp) in enumerate(entries, 1)
    )
    path = tmp_path / "review.md"
    path.write_text(body)
    return str(path)


def test_plan_scopes_concentrated_false_positives_and_keeps_exact_suppressions_elsewhere(tmp_path):
    findings = abap.sarif_findings(abap.to_sarif(abap.findings_from_rows(ROWS, "/src/sap")))
    report = _report(
        tmp_path,
        [
            (f"CheckHardcodedUrls; tests/fixtures/{x}.abap:{n}", "FALSE POSITIVE")
            for x, n in (("a", 3), ("b", 4), ("c", 5))
        ]
        + [
            ("CheckOSCommandInjectionCallSystem; zfi/zrun.abap:40", "FALSE POSITIVE"),
            ("CheckHardcodedCredentials; zfi/zcl_pay.abap:12", "TRUE POSITIVE"),
        ],
    )
    plan = abap.build_plan(findings, abap.reviewed_verdicts([report]))
    actions = {(p["action"], p["check"]): p for p in plan["proposals"]}
    assert actions[("scope", "CheckHardcodedUrls")]["path"] == "tests/fixtures/**"
    assert actions[("suppress", "CheckOSCommandInjectionCallSystem")]["fingerprint"]
    assert not any(p["check"] == "CheckHardcodedCredentials" for p in plan["proposals"])
    assert plan["matched"] == 5 and "Nothing has changed" in abap.plan_markdown(plan)


def test_unproven_false_positives_never_tune(tmp_path):
    path = tmp_path / "r.md"
    path.write_text(
        "### [FR-001] x\n**Original finding**: CheckHardcodedUrls; tests/fixtures/a.abap:3\n**Disposition**: FALSE POSITIVE\n"
    )
    assert abap.reviewed_verdicts([str(path)]) == []


def test_disable_needs_evidence_permission_and_never_applies_to_critical_checks(tmp_path):
    fps = [
        {
            "check": "CheckHardcodedIpAddresses",
            "path": f"d{i}/x.abap",
            "line": i + 1,
            "fingerprint": f"{i:032x}",
        }
        for i in range(10)
    ]
    plan = abap.build_plan(
        fps,
        [(f"CheckHardcodedIpAddresses; d{i}/x.abap:{i + 1}", "FALSE POSITIVE") for i in range(10)],
    )
    assert [p["action"] for p in plan["proposals"]][0] == "disable"
    config = tmp_path / "config.yml"
    config.write_text(
        'checks:\n  - CheckHardcodedIpAddresses\n  - CheckSQLInjection\nfile_extensions:\n  - .abap\nexclude_patterns:\n  - "**/test/**"\n'
    )
    tuning = tmp_path / "tuning.json"
    with pytest.raises(abap.AbapError, match="allow-disable"):
        abap.apply_plan(plan, approved_by="Lead", tuning_path=str(tuning), config_path=str(config))
    critical = {
        "schema": abap.PLAN_SCHEMA,
        "proposals": [{"action": "disable", "check": "CheckWeakHashingAlgorithms", "reason": "x"}],
    }
    with pytest.raises(abap.AbapError, match="Critical"):
        abap.apply_plan(
            critical,
            approved_by="Lead",
            tuning_path=str(tuning),
            config_path=str(config),
            allow_disable=True,
        )
    applied = abap.apply_plan(
        plan,
        approved_by="Lead",
        tuning_path=str(tuning),
        config_path=str(config),
        allow_disable=True,
    )
    assert abap.read_config(str(config))["checks"] == ["CheckSQLInjection"]
    assert abap.read_config(str(config))["exclude_patterns"] == ["**/test/**"]
    assert json.loads(tuning.read_text())["disabled_checks"][0]["approved_by"] == "Lead"
    abap.rollback(applied)
    assert "CheckHardcodedIpAddresses" in abap.read_config(str(config))["checks"]
    assert json.loads(tuning.read_text())["disabled_checks"] == []


def test_apply_merges_suppressions_and_requires_an_approver(tmp_path):
    plan = {
        "schema": abap.PLAN_SCHEMA,
        "proposals": [
            {
                "action": "suppress",
                "check": "CheckHardcodedUrls",
                "path": "a.abap",
                "fingerprint": "f" * 32,
                "reason": "r",
                "expires": "2999-01-01",
            }
        ],
    }
    tuning = tmp_path / "t.json"
    with pytest.raises(abap.AbapError, match="approved-by"):
        abap.apply_plan(plan, approved_by="", tuning_path=str(tuning), config_path=None)
    abap.apply_plan(plan, approved_by="Lead", tuning_path=str(tuning), config_path=None)
    abap.apply_plan(plan, approved_by="Lead", tuning_path=str(tuning), config_path=None)
    assert len(json.loads(tuning.read_text())["suppressions"]) == 1


def test_tuning_files_with_unsafe_patterns_are_refused(tmp_path):
    bad = tmp_path / "t.json"
    bad.write_text(
        json.dumps(
            {
                "schema": abap.TUNING_SCHEMA,
                "suppressions": [{"check": "CheckX1", "path": "a\n;rm -rf"}],
            }
        )
    )
    with pytest.raises(abap.AbapError, match="Unsafe"):
        abap.read_tuning(str(bad))


def test_workbench_check_table_matches_the_cli():
    source = (Path(abap.__file__).parents[2] / "web" / "lib" / "abap-checks.cjs").read_text()
    for name, (title, severity, kind) in abap.CHECKS.items():
        assert re.search(
            rf'{name}: \[{re.escape(json.dumps(title))}, "{severity}", {re.escape(json.dumps(kind))}, {abap._CWE.get(kind, 0)}\]',
            source,
        ), name


def test_cli_convert_writes_sarif(tmp_path, capsys):
    from threatlint import cli

    xlsx = write_xlsx(tmp_path / "r.xlsx", ROWS)
    out = tmp_path / "out.sarif"
    args = cli.build_parser().parse_args(
        [
            "abap",
            "convert",
            str(xlsx),
            "--source-root",
            "/src/sap",
            "-o",
            str(out),
            "--tuning",
            str(tmp_path / "none.json"),
        ]
    )
    assert args.integration_handler(args) == 0
    assert len(json.loads(out.read_text())["runs"][0]["results"]) == 6
    assert "to review" in capsys.readouterr().out


@pytest.mark.parametrize(
    "path, root, expected",
    [
        (
            "/src/sap/zfi/zcl_pay.abap",
            "/src/sap",
            "zfi/zcl_pay.abap",
        ),  # Linux report converted on any OS
        (r"C:\Work\Repo\zfi\zcl_pay.abap", r"c:\work\repo", "zfi/zcl_pay.abap")
        if os.name == "nt"
        else ("/work/repo/zfi/zcl_pay.abap", "/work/repo/", "zfi/zcl_pay.abap"),
        (
            "./.github/workflows/scan.yml",
            None,
            ".github/workflows/scan.yml",
        ),  # keep dot directories
        ("src2/zcl_pay.abap", "src", "src2/zcl_pay.abap"),  # a lookalike prefix is not the root
    ],
)
def test_paths_become_repository_relative_on_every_os(path, root, expected):
    assert abap._relative(path, root) == expected
