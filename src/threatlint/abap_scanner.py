"""OWASP ABAP Code Scanner: run it, convert its XLSX report to SARIF, and tune its ruleset from reviewed evidence.

The open-source scanner (https://github.com/OWASP/abap-code-scanner) is a Python CLI:

    python main.py PATH -c config.yml        writes abap_security_scan_report.xlsx in the working directory

Its config.yml selects the checks to run (`checks:` class names), `file_extensions:` and `exclude_patterns:`.
Its report has five columns (Severity, Title, File Path, Line Number, Message). The Title is the check's title,
not its class, and Message is the matched source line, so this module maps titles back to checks and redacts
literals from credential checks before anything leaves the machine.

  threatlint abap scan PATH --scanner DIR [-c config.yml] [--tuning FILE] -o results.sarif
  threatlint abap convert REPORT.xlsx --source-root PATH [-c config.yml] [--tuning FILE] -o results.sarif
  threatlint abap tune plan --sarif results.sarif --report FP-REVIEW.md [...] -o plan.json
  threatlint abap tune apply --plan plan.json --approved-by NAME [-c config.yml] [--tuning FILE]
  threatlint abap tune rollback --applied plan.applied.json

Tuning has three levels, narrowest first:
  suppress  one reviewed false positive: check + file + fingerprint of the matched line (moves with the line)
  scope     a check on a directory glob where its reviewed false positives concentrate and no true positive exists
  disable   remove a check from config.yml; only when every decided finding was a false positive, never for a
            Critical check, and only with --allow-disable at apply

Suppressed results stay in the SARIF with a standard `suppressions` entry (justification, approver, expiry), so
code-scanning tools and Threatlint's import both hide them and auditors can still see them. Scanner versions that
ignore `exclude_patterns` are covered too: the patterns are applied here as suppressions.
"""

from __future__ import annotations

import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from threatlint.kernel.program_search import find_program
from threatlint.kernel.zip_parts import (
    PartTooLarge,
    column_index,
    elements,
    open_archive,
    read_part,
    shared_string,
)

TOOL = "OWASP ABAP Code Scanner"
TOOL_URI = "https://owasp.org/abap-code-scanner/"
REPORT_NAME = "abap_security_scan_report.xlsx"
TUNING_SCHEMA = "threatlint.abap-tuning/1"
PLAN_SCHEMA = "threatlint.abap-tuning-plan/1"
HEADERS = ("Severity", "Title", "File Path", "Line Number", "Message")
SCAN_TIMEOUT_S = 3600

_CWE = {
    "Cross-Site Scripting": 79,
    "OS Command injection": 78,
    "Path Traversal": 22,
    "Directory Traversal": 22,
    "Hard-coded credentials": 798,
    "ADBC Injection": 89,
    "Code Injection": 94,
    "XML Injection": 91,
    "Weak Cryptography": 328,
    "Access Control Bypass": 285,
    "Insecure Authorization": 285,
    "Information Exposure": 200,
    "Information Disclosure": 200,
    "Unencrypted Communications": 319,
    "DOS": 400,
    "Denial of Service": 400,
    "Danger System Call": 749,
    "Validation Required": 20,
}

# class: (title, severity, vulnerability type), from the scanner's checks/ directory.
CHECKS = {
    "CheckAbapOutgoingFtpConn": (
        "Insecure Outgoing FTP Connection",
        "Low",
        "Unencrypted Communications",
    ),
    "CheckBrokenAuthCheck": (
        "Insufficient Authorization Check Vulnerability",
        "Medium",
        "Access Control Bypass",
    ),
    "CheckCallTransformation": (
        "Possible XML Injection Vulnerability in CALL TRANSFORMATION",
        "High",
        "XML Injection",
    ),
    "CheckCrossSiteScripting": (
        "Cross-Site Scripting (XSS) Vulnerability in Output Handling",
        "High",
        "Cross-Site Scripting",
    ),
    "CheckDangerousAbapCommands": (
        "High-Risk ABAP Statement Usage",
        "Medium",
        "Validation Required",
    ),
    "CheckDeleteDynpro": ("Unauthorized Screen Deletion Risk", "High", "Denial of Service"),
    "CheckDirectoryTraversalCRstrbReadBuffered": (
        "Directory Traversal Vulnerability in C_RSTRB_READ_BUFFERED Call",
        "Medium",
        "Path Traversal",
    ),
    "CheckDirectoryTraversalCallAlerts": (
        "Directory Traversal Vulnerability in CALL ALERTS",
        "Medium",
        "Path Traversal",
    ),
    "CheckDirectoryTraversalDeleteDataset": (
        "Directory Traversal Vulnerability in DELETE DATASET",
        "High",
        "Path Traversal",
    ),
    "CheckDirectoryTraversalReadDataset": (
        "Directory Traversal Vulnerability in READ DATASET",
        "High",
        "Path Traversal",
    ),
    "CheckDirectoryTraversalRfcRemoteFile": (
        "Directory Traversal Vulnerability in RFC_REMOTE_FILE",
        "High",
        "Path Traversal",
    ),
    "CheckDirectoryTraversalTransfer": (
        "Directory Traversal Vulnerability via TRANSFER",
        "High",
        "Directory Traversal",
    ),
    "CheckDosInDoLoop": (
        "Potential Denial of Service (DoS) Vulnerability in DO/ENDDO Loop Construction",
        "Medium",
        "DOS",
    ),
    "CheckDummyAuthCheck": (
        "Ineffective Authorization Checks Detected",
        "High",
        "Access Control Bypass",
    ),
    "CheckExecuteProcedure": (
        "ADBC Injection Vulnerability in execute_procedure Method",
        "High",
        "ADBC Injection",
    ),
    "CheckExposedSystemCalls": (
        "Unsafe Exposure of System Call Functionality",
        "High",
        "Danger System Call",
    ),
    "CheckGenerateSubroutinePool": (
        "Arbitrary Code Execution Risk via Subroutine Pool Generation",
        "High",
        "Code Injection",
    ),
    "CheckGetPersistentByQuery": (
        "ADBC Injection Vulnerability in get_persistent_by_query Method",
        "High",
        "ADBC Injection",
    ),
    "CheckHardcodedCredentials": (
        "Hardcoded Credential Detection",
        "High",
        "Hard-coded credentials",
    ),
    "CheckHardcodedITIN": (
        "Exposed Individual Taxpayer Identification Number (ITIN) Detection",
        "High",
        "Information Exposure",
    ),
    "CheckHardcodedIpAddresses": (
        "Using hardcoded IP addresses is security-sensitive",
        "Low",
        "Information Disclosure",
    ),
    "CheckHardcodedUrls": ("Exposed Hardcoded URL Detection", "Medium", "Information Disclosure"),
    "CheckHardcodedUserAuth": (
        "Insecure Authorization: Hardcoded User Property Dependency",
        "Critical",
        "Insecure Authorization",
    ),
    "CheckOSCommandInjectionCFunction": (
        "OS Command Injection Vulnerability in C Function Calls",
        "High",
        "OS Command injection",
    ),
    "CheckOSCommandInjectionCallSystem": (
        "OS Command Injection Vulnerability in CALL SYSTEM statement",
        "High",
        "OS Command injection",
    ),
    "CheckOSCommandInjectionClientOS": (
        "OS Command Injection Vulnerability in GUI Function statement",
        "High",
        "OS Command injection",
    ),
    "CheckOSCommandInjectionOpenDatasetFilter": (
        "OS Command Injection Vulnerability in OPEN DATASET FILTER statement",
        "High",
        "OS Command injection",
    ),
    "CheckOSCommandInjectionRfcRemoteExec": (
        "OS Command Injection Vulnerability in RFC_REMOTE_EXEC statement",
        "High",
        "OS Command injection",
    ),
    "CheckOSCommandInjectionRfcRemotePipe": (
        "OS Command Injection Vulnerability in RFC_REMOTE_PIPE statement",
        "High",
        "OS Command injection",
    ),
    "CheckOSCommandInjectionSxpg": (
        "OS Command Injection Vulnerability in SXPG Function",
        "High",
        "OS Command injection",
    ),
    "CheckWeakHashingAlgorithms": (
        "Using weak hashing algorithms",
        "Critical",
        "Weak Cryptography",
    ),
}
_BY_TITLE = {title.lower(): name for name, (title, _s, _t) in CHECKS.items()}
_SECRET_CHECKS = frozenset(
    {"CheckHardcodedCredentials", "CheckHardcodedITIN", "CheckHardcodedUserAuth"}
)
_CHECK_NAME = re.compile(r"^Check[A-Za-z0-9]{2,80}$")
_GLOB = re.compile(r"^[\w./*?\-]{1,300}$")
_YAML_SPECIAL = re.compile(r"[:#*{}\[\],&!|>%@`]")
_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
_SECURITY_SEVERITY = {
    "Critical": "9.5",
    "High": "8.0",
    "Medium": "5.5",
    "Low": "3.0",
    "Info": "1.0",
}


class AbapError(Exception):
    """A user-facing ABAP scanner or tuning problem."""


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


# ── XLSX (stdlib only) ────────────────────────────────────────────────────────

_MAX_XLSX_PART = 64 * 1024 * 1024
_MAX_XLSX_ROWS = 400_000  # with text: a real report of five columns reaches the part limit first
# UTF-8 bytes of all kept cells: a shared string counts for each cell that names it, as each finding copies it.
_MAX_XLSX_TEXT = 128 * 1024 * 1024
_MAX_TEXT = 500  # characters kept of a title and of a matched line: the SARIF repeats them
_MAX_PATH = 4096  # as on Linux. A longer path is refused: cut, two files could become the same one


def read_xlsx_rows(path: str | os.PathLike) -> list[list[str]]:
    """Rows of the first worksheet as strings. Refuses oversized parts (zip bombs) and external entities, and keeps
    only the report's own columns, so a cell reference far to the right pads nothing.
    Rows without text are skipped."""
    try:
        with open_archive(path) as archive:
            names = set(archive.namelist())
            for info in archive.infolist():
                if info.file_size > _MAX_XLSX_PART:
                    raise AbapError(f"{info.filename} in the XLSX is too large")

            def xml(name: str, tag: str):
                data = read_part(archive, name, _MAX_XLSX_PART)
                if b"<!DOCTYPE" in data[:2048] or b"<!ENTITY" in data:
                    raise AbapError("The XLSX contains a DTD; refusing to parse it")
                return elements(data, tag)

            shared = []
            if "xl/sharedStrings.xml" in names:
                for item in xml("xl/sharedStrings.xml", "si"):
                    shared.append("".join(text.text or "" for text in item.iter("t")))
            sheets = sorted(n for n in names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n))
            if not sheets:
                raise AbapError("The XLSX has no worksheet")
            sheet = "xl/worksheets/sheet1.xml" if "xl/worksheets/sheet1.xml" in names else sheets[0]
            rows, size = [], 0
            for row in xml(sheet, "row"):
                values: list[str] = []
                for cell in row.findall("c"):
                    position = column_index(cell.get("r"))
                    if max(position, len(values)) >= len(HEADERS):
                        continue
                    kind, text = cell.get("t"), cell.findtext("v") or ""
                    if kind == "s":
                        text = shared_string(shared, text)
                    elif kind == "inlineStr":
                        text = "".join(t.text or "" for t in cell.iter("t"))
                    while len(values) < position:
                        values.append("")
                    values.append(text)
                if any(values):
                    rows.append(values)
                    size += sum(len(text.encode()) for text in values)
                if len(rows) > _MAX_XLSX_ROWS or size > _MAX_XLSX_TEXT:
                    raise AbapError(f"{sheet} in the XLSX is too large")
            return rows
    except (zipfile.BadZipFile, KeyError, ET.ParseError, PartTooLarge) as exc:
        raise AbapError(f"Not a readable XLSX report: {exc}") from exc


def check_for_title(title: str) -> str:
    """The check class for a report Title; custom checks get a stable synthetic ID."""
    known = _BY_TITLE.get(title.strip().lower())
    if known:
        return known
    slug = re.sub(r"[^A-Za-z0-9]+", " ", title).title().replace(" ", "")[:60]
    return f"Custom{slug or 'Check'}"


def redact(check: str, line: str) -> str:
    """Matched lines from secret checks keep their shape, not their literals."""
    line = re.sub(r"\s+", " ", str(line or "")).strip()[:_MAX_TEXT]
    if check in _SECRET_CHECKS:
        line = re.sub(r"'[^']*'|`[^`]*`|\"[^\"]*\"", "'[REDACTED]'", line)
        line = re.sub(r"\b\d{3}-?\d{2}-?\d{4}\b", "[REDACTED]", line)
    return line


def fingerprint(check: str, path: str, line_text: str) -> str:
    """Check plus the normalized matched text, hashed before redaction. Stable when the line moves; the path is
    matched separately (by glob), so absolute and repository-relative report paths give the same fingerprint."""
    del path
    normalized = re.sub(r"\s+", " ", str(line_text or "")).strip().lower()
    return hashlib.sha256(f"{check}\0{normalized}".encode()).hexdigest()[:32]


def _relative(path: str, root: str | None) -> str:
    text = str(path or "").replace("\\", "/")
    if root:
        # Match the root as given and as resolved: on Windows, resolving a POSIX root such as /src/sap adds a
        # drive letter, so a report path from a Linux scan would otherwise never match. Windows paths ignore case.
        bases = [str(root).replace("\\", "/").rstrip("/") + "/"]
        try:
            bases.append(str(Path(root).resolve()).replace("\\", "/").rstrip("/") + "/")
        except (OSError, RuntimeError):
            pass
        fold = (lambda value: value.lower()) if os.name == "nt" else (lambda value: value)
        for base in bases:
            if fold(text).startswith(fold(base)):
                text = text[len(base) :]
                break
    while text.startswith("./"):
        text = text[2:]
    return text


def findings_from_rows(rows: list[list[str]], source_root: str | None = None) -> list[dict]:
    if not rows:
        raise AbapError("The XLSX report is empty")
    header = [cell.strip() for cell in rows[0]]
    if tuple(header[:5]) != HEADERS:
        raise AbapError(
            f"Not an OWASP ABAP Code Scanner report (expected columns {', '.join(HEADERS)})"
        )
    findings = []
    for row in rows[1:]:
        row = (row + [""] * 5)[:5]
        severity, title, path, line, message = (
            cell.strip() if isinstance(cell, str) else str(cell) for cell in row
        )
        if not title and not path:
            continue
        check = check_for_title(title)
        rel = _relative(path, source_root)
        if len(rel) > _MAX_PATH:
            raise AbapError(f"A file path in the report has more than {_MAX_PATH} characters")
        line_no = int(float(line)) if re.fullmatch(r"\d{1,9}(?:\.0)?", line or "") else 0
        findings.append(
            {
                "check": check,
                "title": title[:_MAX_TEXT],
                "severity": severity
                if severity in _LEVEL
                else CHECKS.get(check, ("", "Medium"))[1],
                "path": rel,
                "line": line_no,
                "snippet": redact(check, message),
                "fingerprint": fingerprint(check, rel, message),
            }
        )
    return findings


# ── config.yml (the scanner's) ───────────────────────────────────────────────


def read_config(path: str | os.PathLike | None) -> dict:
    if not path:
        return {
            "checks": list(CHECKS),
            "file_extensions": [".abap", ".txt"],
            "exclude_patterns": [],
        }
    text = Path(path).read_text(encoding="utf-8")
    try:
        import yaml  # noqa: PLC0415

        data = yaml.safe_load(text) or {}
    except ImportError:
        data, key = {}, None
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].rstrip()
            if not line.strip():
                continue
            top = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
            if top:
                key = top.group(1)
                data[key] = [] if not top.group(2) else top.group(2)
            elif key and re.match(r"^\s+-\s+", line):
                data.setdefault(key, [])
                data[key].append(re.sub(r"^\s+-\s+", "", line).strip().strip("'\""))
    if not isinstance(data, dict):
        raise AbapError("config.yml must be a mapping")
    return {
        key: [str(item) for item in data.get(key) or []]
        for key in ("checks", "file_extensions", "exclude_patterns")
    } | {
        key: value
        for key, value in data.items()
        if key not in ("checks", "file_extensions", "exclude_patterns")
    }


def write_config(path: str | os.PathLike, config: dict) -> None:
    lines = []
    for key in ("checks", "file_extensions", "exclude_patterns"):
        lines.append(f"{key}:")
        lines += [
            "  - " + (json.dumps(item) if _YAML_SPECIAL.search(item) else item)
            for item in config.get(key) or []
        ]
        lines.append("")
    Path(path).write_text("\n".join(lines), encoding="utf-8")


# ── Tuning file ──────────────────────────────────────────────────────────────


def empty_tuning() -> dict:
    return {"schema": TUNING_SCHEMA, "suppressions": [], "disabled_checks": []}


def read_tuning(path: str | os.PathLike | None) -> dict:
    if not path or not Path(path).exists():
        return empty_tuning()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != TUNING_SCHEMA:
        raise AbapError(f"{path} is not a Threatlint ABAP tuning file")
    for entry in data.get("suppressions") or []:
        if not _CHECK_NAME.fullmatch(str(entry.get("check", ""))) and not str(
            entry.get("check", "")
        ).startswith("Custom"):
            raise AbapError(f"Malformed check in tuning file: {entry.get('check')!r}")
        if not _GLOB.fullmatch(str(entry.get("path", ""))):
            raise AbapError(f"Unsafe path pattern in tuning file: {entry.get('path')!r}")
    return {
        "schema": TUNING_SCHEMA,
        "suppressions": list(data.get("suppressions") or []),
        "disabled_checks": list(data.get("disabled_checks") or []),
    }


def _glob(path: str, pattern: str) -> bool:
    if fnmatch.fnmatchcase(path, pattern):
        return True
    if pattern.startswith("**/") and fnmatch.fnmatchcase(path, pattern[3:]):
        return True
    return pattern.startswith("**/") and any(
        fnmatch.fnmatchcase(path[slash.end() :], pattern[3:]) for slash in re.finditer("/", path)
    )


def suppression_for(finding: dict, tuning: dict, config: dict, today: str) -> dict | None:
    """The first active suppression matching this finding, as a SARIF suppression object."""
    for pattern in config.get("exclude_patterns") or []:
        if _glob(finding["path"], pattern):
            return {
                "kind": "external",
                "status": "accepted",
                "justification": f"Excluded by scanner config exclude_patterns: {pattern}",
            }
    for entry in tuning.get("suppressions") or []:
        if entry.get("check") != finding["check"] or (
            entry.get("expires") and str(entry["expires"]) < today
        ):
            continue
        if not _glob(finding["path"], entry["path"]):
            continue
        if entry.get("fingerprint") and entry["fingerprint"] != finding["fingerprint"]:
            continue
        return {
            "kind": "external",
            "status": "accepted",
            "justification": str(entry.get("reason", "Reviewed false positive"))[:500],
            "properties": {
                k: entry[k] for k in ("approved_by", "review", "expires") if entry.get(k)
            },
        }
    return None


# ── SARIF ────────────────────────────────────────────────────────────────────


def to_sarif(
    findings: list[dict],
    *,
    tuning: dict | None = None,
    config: dict | None = None,
    version: str = "",
) -> dict:
    tuning, config = tuning or empty_tuning(), config or {"exclude_patterns": []}
    today = _now().date().isoformat()
    titles: dict[str, str] = {}  # the first title of each check
    for f in findings:
        titles.setdefault(f["check"], f["title"])
    rules = []
    for check in sorted(titles):
        title, severity, kind = CHECKS.get(check, (titles[check], "Medium", ""))
        tags = ["security", "abap", *([f"external/cwe/cwe-{_CWE[kind]}"] if kind in _CWE else [])]
        rules.append(
            {
                "id": check,
                "name": check,
                "shortDescription": {"text": title},
                "fullDescription": {"text": f"{title} ({kind or 'custom check'})"},
                "defaultConfiguration": {"level": _LEVEL.get(severity, "warning")},
                "properties": {
                    "tags": tags,
                    "security-severity": _SECURITY_SEVERITY.get(severity, "5.5"),
                    "problem.severity": severity,
                },
            }
        )
    index = {rule["id"]: n for n, rule in enumerate(rules)}
    results = []
    for f in findings:
        result = {
            "ruleId": f["check"],
            "ruleIndex": index[f["check"]],
            "level": _LEVEL.get(f["severity"], "warning"),
            "message": {"text": f"{f['title']}: {f['snippet']}" if f["snippet"] else f["title"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["path"]},
                        **({"region": {"startLine": f["line"]}} if f["line"] else {}),
                    }
                }
            ],
            "partialFingerprints": {"threatlintAbap/v1": f["fingerprint"]},
            "properties": {
                "security-severity": _SECURITY_SEVERITY.get(f["severity"], "5.5"),
                "scannerSeverity": f["severity"],
            },
        }
        suppression = suppression_for(f, tuning, config, today)
        if suppression:
            result["suppressions"] = [suppression]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL,
                        "informationUri": TOOL_URI,
                        **({"version": version} if version else {}),
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "convertedBy": "threatlint abap",
                    "disabledChecks": sorted(set(CHECKS) - set(config.get("checks") or CHECKS))
                    if config.get("checks")
                    else [],
                },
            }
        ],
    }


def sarif_findings(document: dict) -> list[dict]:
    """Back from Threatlint ABAP SARIF to findings (for tune plan)."""
    findings = []
    for run in document.get("runs") or []:
        for item in run.get("results") or []:
            location = (item.get("locations") or [{}])[0].get("physicalLocation") or {}
            findings.append(
                {
                    "check": item.get("ruleId", ""),
                    "path": (location.get("artifactLocation") or {}).get("uri", ""),
                    "line": (location.get("region") or {}).get("startLine", 0) or 0,
                    "fingerprint": (item.get("partialFingerprints") or {}).get(
                        "threatlintAbap/v1", ""
                    ),
                    "severity": (item.get("properties") or {}).get("scannerSeverity", ""),
                    "suppressed": bool(item.get("suppressions")),
                }
            )
    return findings


def run_scanner(
    source: str,
    scanner_dir: str,
    config_path: str | None,
    *,
    python: str | None = None,
    threads: int = 8,
) -> Path:
    """Run main.py in a temporary working directory (it writes its report to the cwd); return the report path."""
    scanner = Path(scanner_dir).expanduser().resolve()
    if not (scanner / "main.py").is_file() or not (scanner / "checks").is_dir():
        raise AbapError(
            f"{scanner} is not an OWASP ABAP Code Scanner checkout (main.py and checks/ expected)"
        )
    target = Path(source).expanduser().resolve()
    if not target.exists():
        raise AbapError(f"{target} does not exist")
    interpreter = python or find_program("python3", shutil.which) or sys.executable
    work = Path(tempfile.mkdtemp(prefix="threatlint-abap-"))
    config = Path(config_path).expanduser().resolve() if config_path else scanner / "config.yml"
    command = [
        interpreter,
        str(scanner / "main.py"),
        str(target),
        "-c",
        str(config),
        "-t",
        str(max(1, min(threads, 64))),
    ]
    try:
        completed = subprocess.run(
            command,
            cwd=work,
            capture_output=True,
            text=True,
            timeout=SCAN_TIMEOUT_S,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AbapError(f"The ABAP scanner did not finish: {exc}") from exc
    report = work / REPORT_NAME
    if completed.returncode != 0 or not report.is_file():
        tail = (completed.stderr or completed.stdout or "").strip().splitlines()[-3:]
        hint = (
            " Install its requirements (pip install -r requirements.txt) into the --python interpreter."
            if "ModuleNotFoundError" in (completed.stderr or "")
            else ""
        )
        raise AbapError(
            f"The ABAP scanner failed (exit {completed.returncode}).{hint} {' / '.join(tail)}".strip()
        )
    return report


# ── Tuning plans ─────────────────────────────────────────────────────────────


def reviewed_verdicts(report_paths: list[str]) -> list[tuple[str, str]]:
    """(original finding text, disposition) from Threatlint FP-review reports."""
    from threatlint.integrations.verdicts import candidates  # noqa: PLC0415

    verdicts = []
    for report in report_paths:
        for original, verdict in candidates(Path(report).expanduser().read_text(encoding="utf-8")):
            # Unproven false positives come back as unverified true positives; they prove neither side, so they never tune.
            if verdict.get("disposition") in (
                "TRUE POSITIVE",
                "FALSE POSITIVE",
            ) and not verdict.get("unverified"):
                verdicts.append((original, verdict["disposition"]))
    return verdicts


def match_verdicts(findings: list[dict], verdicts: list[tuple[str, str]]) -> list[tuple[dict, str]]:
    """Match each verdict to one finding: fingerprint first, then check plus path:line."""
    matched = []
    for original, disposition in verdicts:
        hit = next((f for f in findings if f["fingerprint"] and f["fingerprint"] in original), None)
        if not hit:
            located = re.search(r"([\w./-]+\.\w+):(\d+)", original)
            checks = [
                f
                for f in findings
                if f["check"] in original
                or (f["check"] in CHECKS and CHECKS[f["check"]][0] in original)
            ]
            if located:
                hit = next(
                    (
                        f
                        for f in checks or findings
                        if f["path"].endswith(located.group(1))
                        and str(f["line"]) == located.group(2)
                    ),
                    None,
                )
        if hit:
            matched.append((hit, disposition))
    return matched


def build_plan(
    findings: list[dict],
    verdicts: list[tuple[str, str]],
    *,
    min_scope: int = 3,
    min_disable: int = 10,
    expires_days: int = 180,
) -> dict:
    from threatlint.integrations.scanning.sonarqube_tuning import concentration  # noqa: PLC0415

    matched = match_verdicts(findings, verdicts)
    by_check: dict[str, dict[str, list[dict]]] = {}
    for finding, disposition in matched:
        by_check.setdefault(finding["check"], {"FALSE POSITIVE": [], "TRUE POSITIVE": []})[
            disposition
        ].append(finding)
    expires = (_now() + _dt.timedelta(days=expires_days)).date().isoformat()
    proposals, evidence = [], []
    for check, groups in sorted(by_check.items()):
        fps, tps = groups["FALSE POSITIVE"], groups["TRUE POSITIVE"]
        severity = CHECKS.get(check, ("", "Medium"))[1]
        pattern = concentration([f["path"] for f in fps]) if len(fps) >= min_scope else ""
        if pattern and any(_glob(tp["path"], pattern) for tp in tps):
            pattern = ""  # a real issue lives there; stay exact
        evidence.append(
            {
                "check": check,
                "severity": severity,
                "false_positives": len(fps),
                "true_positives": len(tps),
                "pattern": pattern,
            }
        )
        if fps and not tps and len(fps) >= min_disable and severity != "Critical":
            proposals.append(
                {
                    "action": "disable",
                    "check": check,
                    "reason": f"All {len(fps)} reviewed findings were false positives; no true positive",
                }
            )
        elif pattern:
            proposals.append(
                {
                    "action": "scope",
                    "check": check,
                    "path": pattern,
                    "expires": expires,
                    "reason": f"{len(fps)} reviewed false positives under {pattern}; no true positive there",
                }
            )
            fps = [f for f in fps if not _glob(f["path"], pattern)]
        for f in fps:
            proposals.append(
                {
                    "action": "suppress",
                    "check": check,
                    "path": f["path"],
                    "fingerprint": f["fingerprint"],
                    "line": f["line"],
                    "expires": expires,
                    "reason": "Reviewed false positive",
                }
            )
    return {
        "schema": PLAN_SCHEMA,
        "created": _now().isoformat(),
        "matched": len(matched),
        "unmatched": len(verdicts) - len(matched),
        "proposals": proposals,
        "evidence": evidence,
    }


def load_plan(path: str) -> dict:
    plan = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA:
        raise AbapError("Not a Threatlint ABAP tuning plan")
    for p in plan.get("proposals") or []:
        if p.get("action") not in ("suppress", "scope", "disable"):
            raise AbapError(f"Unsupported proposal {p.get('action')!r}")
        if not (
            _CHECK_NAME.fullmatch(str(p.get("check", "")))
            or str(p.get("check", "")).startswith("Custom")
        ):
            raise AbapError(f"Malformed check {p.get('check')!r}")
        if p["action"] != "disable" and not _GLOB.fullmatch(str(p.get("path", ""))):
            raise AbapError(f"Unsafe path pattern for {p['check']}")
    return plan


def apply_plan(
    plan: dict,
    *,
    approved_by: str,
    tuning_path: str,
    config_path: str | None,
    allow_disable: bool = False,
) -> dict:
    if not approved_by.strip():
        raise AbapError("--approved-by is required: name the person who approved this tuning")
    disables = [p for p in plan["proposals"] if p["action"] == "disable"]
    if disables and not allow_disable:
        raise AbapError(
            f"The plan disables {', '.join(p['check'] for p in disables)}; pass --allow-disable to remove checks from config.yml, "
            "or edit the plan to keep them"
        )
    if disables and not config_path:
        raise AbapError("Disabling a check needs -c/--config with the scanner's config.yml")
    for p in disables:
        if CHECKS.get(p["check"], ("", ""))[1] == "Critical":
            raise AbapError(
                f"{p['check']} is a Critical check; Threatlint never disables it (suppress or scope findings instead)"
            )
    tuning_before = (
        Path(tuning_path).read_text(encoding="utf-8") if Path(tuning_path).exists() else None
    )
    tuning = read_tuning(tuning_path)
    who, when = approved_by.strip()[:200], _now().isoformat()
    added = 0
    for p in plan["proposals"]:
        if p["action"] == "disable":
            continue
        entry = {
            "check": p["check"],
            "path": p["path"],
            **({"fingerprint": p["fingerprint"]} if p.get("fingerprint") else {}),
            "reason": p["reason"],
            "approved_by": who,
            "approved": when,
            "expires": p.get("expires", ""),
        }
        if not any(
            e.get("check") == entry["check"]
            and e.get("path") == entry["path"]
            and e.get("fingerprint") == entry.get("fingerprint")
            for e in tuning["suppressions"]
        ):
            tuning["suppressions"].append(entry)
            added += 1
    config_before = None
    if disables:
        config_before = Path(config_path).read_text(encoding="utf-8")
        config = read_config(config_path)
        config["checks"] = [c for c in config["checks"] if c not in {p["check"] for p in disables}]
        for p in disables:
            tuning["disabled_checks"].append(
                {"check": p["check"], "reason": p["reason"], "approved_by": who, "approved": when}
            )
        write_config(config_path, config)
    Path(tuning_path).write_text(json.dumps(tuning, indent=2) + "\n", encoding="utf-8")
    return {
        "schema": PLAN_SCHEMA + "/applied",
        "approved_by": who,
        "applied": when,
        "tuning_path": str(Path(tuning_path).resolve()),
        "tuning_before": tuning_before,
        "config_path": str(Path(config_path).resolve()) if config_before is not None else None,
        "config_before": config_before,
        "added_suppressions": added,
        "disabled": [p["check"] for p in disables],
    }


def rollback(applied: dict) -> None:
    if not isinstance(applied, dict) or applied.get("schema") != PLAN_SCHEMA + "/applied":
        raise AbapError("Not a Threatlint ABAP applied-tuning record")
    tuning = Path(applied["tuning_path"])
    if applied.get("tuning_before") is None:
        tuning.write_text(json.dumps(empty_tuning(), indent=2) + "\n", encoding="utf-8")
    else:
        tuning.write_text(applied["tuning_before"], encoding="utf-8")
    if applied.get("config_path") and applied.get("config_before") is not None:
        Path(applied["config_path"]).write_text(applied["config_before"], encoding="utf-8")


def plan_markdown(plan: dict) -> str:
    lines = [
        "# OWASP ABAP Code Scanner tuning plan",
        "",
        f"Created {plan['created']} · {plan['matched']} reviewed finding(s) matched"
        + (f", {plan['unmatched']} not matched to this scan" if plan["unmatched"] else ""),
        "",
        "Nothing has changed. Apply with `threatlint abap tune apply --plan … --approved-by NAME`.",
        "",
    ]
    if plan["proposals"]:
        lines += ["| # | Action | Check | Scope | Why |", "|---|---|---|---|---|"]
        for n, p in enumerate(plan["proposals"], 1):
            scope = (
                "config.yml"
                if p["action"] == "disable"
                else f"{p['path']}" + (f":{p['line']}" if p.get("line") else "")
            )
            lines.append(f"| {n} | {p['action']} | `{p['check']}` | {scope} | {p['reason']} |")
    else:
        lines.append("No reviewed false positives to tune.")
    return "\n".join(lines) + "\n"


# ── CLI ──────────────────────────────────────────────────────────────────────


def add_abap_parser(sub) -> None:
    parser = sub.add_parser(
        "abap", help="OWASP ABAP Code Scanner: run, convert to SARIF, and tune its ruleset"
    )
    parser.set_defaults(integration_handler=cmd_abap)
    actions = parser.add_subparsers(dest="abap_command", required=True)

    def outputs(p, *, sarif_required=True):
        p.add_argument(
            "-c",
            "--config",
            help="The scanner's config.yml (checks, file_extensions, exclude_patterns)",
        )
        p.add_argument(
            "--tuning",
            default="threatlint-abap-tuning.json",
            help="Threatlint ABAP tuning file (default: threatlint-abap-tuning.json)",
        )
        p.add_argument("-o", "--output", required=sarif_required, help="SARIF file to write")

    scan = actions.add_parser("scan", help="Run the scanner and write SARIF with tuning applied")
    scan.add_argument("path", help="Exported ABAP source (file or directory)")
    scan.add_argument(
        "--scanner",
        required=True,
        help="Checkout of github.com/OWASP/abap-code-scanner (with its requirements installed)",
    )
    scan.add_argument(
        "--python", help="Python interpreter that has the scanner's requirements (default: python3)"
    )
    scan.add_argument("--threads", type=int, default=8, help="Scanner threads (default 8)")
    scan.add_argument("--xlsx", help="Also keep the scanner's XLSX report here")
    outputs(scan)
    convert = actions.add_parser(
        "convert", help="Convert an existing abap_security_scan_report.xlsx to SARIF"
    )
    convert.add_argument("report", help="The scanner's XLSX report")
    convert.add_argument(
        "--source-root", help="Directory that was scanned, so paths become repository-relative"
    )
    outputs(convert)
    tune = actions.add_parser(
        "tune", help="Plan, apply, or roll back ruleset tuning from reviewed findings"
    )
    steps = tune.add_subparsers(dest="tune_command", required=True)
    plan = steps.add_parser(
        "plan", help="Read-only: propose suppressions, scoped exclusions, or disabled checks"
    )
    plan.add_argument("--sarif", required=True, help="SARIF from `threatlint abap scan|convert`")
    plan.add_argument(
        "--report",
        action="append",
        required=True,
        help="Threatlint FP-review report (Markdown); repeatable",
    )
    plan.add_argument(
        "--expires-days", type=int, default=180, help="Suppression lifetime (default 180 days)"
    )
    plan.add_argument(
        "-o",
        "--output",
        default="abap-tuning-plan.json",
        help="Plan file (a Markdown summary is written beside it)",
    )
    apply = steps.add_parser(
        "apply",
        help="Write the approved plan into the tuning file (and config.yml for disabled checks)",
    )
    apply.add_argument("--plan", required=True)
    apply.add_argument(
        "--approved-by", required=True, help="Person who approved the change (recorded)"
    )
    apply.add_argument(
        "--allow-disable", action="store_true", help="Allow removing checks from config.yml"
    )
    apply.add_argument("--yes", action="store_true", help="Apply without prompting")
    apply.add_argument("-c", "--config", help="The scanner's config.yml (needed to disable checks)")
    apply.add_argument("--tuning", default="threatlint-abap-tuning.json")
    back = steps.add_parser(
        "rollback", help="Restore the tuning file and config.yml from an applied record"
    )
    back.add_argument("--applied", required=True)
    back.add_argument("--yes", action="store_true")


def _confirm(question: str, yes: bool) -> None:
    if yes:
        return
    if not sys.stdin.isatty():
        raise AbapError("Confirmation required: re-run with --yes after reviewing the change")
    if input(f"{question} [y/N] ").strip().lower() not in ("y", "yes"):
        raise AbapError("Cancelled; nothing was changed")


def _write_sarif(findings: list[dict], args) -> int:
    config = read_config(args.config)
    tuning = read_tuning(args.tuning)
    document = to_sarif(findings, tuning=tuning, config=config)
    # In pieces, not as one text in memory, and without \u escapes, which take six bytes for each character. Only half
    # of a surrogate pair, which UTF-8 cannot hold, is written as one: a failure here leaves a broken file.
    with (
        Path(args.output)
        .expanduser()
        .open("w", encoding="utf-8", errors="backslashreplace") as output
    ):
        json.dump(document, output, indent=2, ensure_ascii=False)
        output.write("\n")
    suppressed = sum(1 for r in document["runs"][0]["results"] if r.get("suppressions"))
    print(
        f"✓ {len(findings)} finding(s) → {args.output} ({suppressed} suppressed by tuning or exclude_patterns, {len(findings) - suppressed} to review)"
    )
    return 0


def cmd_abap(args) -> int:
    try:
        if args.abap_command == "scan":
            report = run_scanner(
                args.path, args.scanner, args.config, python=args.python, threads=args.threads
            )
            if args.xlsx:
                shutil.copyfile(report, Path(args.xlsx).expanduser())
            root = args.path if Path(args.path).is_dir() else str(Path(args.path).parent)
            findings = findings_from_rows(read_xlsx_rows(report), root)
            shutil.rmtree(report.parent, ignore_errors=True)
            return _write_sarif(findings, args)
        if args.abap_command == "convert":
            return _write_sarif(
                findings_from_rows(read_xlsx_rows(args.report), args.source_root), args
            )
        if args.tune_command == "plan":
            findings = sarif_findings(
                json.loads(Path(args.sarif).expanduser().read_text(encoding="utf-8"))
            )
            plan = build_plan(
                findings, reviewed_verdicts(args.report), expires_days=max(1, args.expires_days)
            )
            out = Path(args.output).expanduser()
            out.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
            out.with_suffix(".md").write_text(plan_markdown(plan), encoding="utf-8")
            print(
                f"✓ {len(plan['proposals'])} proposal(s) from {plan['matched']} matched review verdict(s) → {out} and {out.with_suffix('.md')}"
            )
            return 0
        if args.tune_command == "apply":
            plan = load_plan(args.plan)
            if not plan["proposals"]:
                print("Nothing to apply: the plan has no proposals.")
                return 0
            listing = "\n".join(
                f"  - {p['action']} {p['check']} {p.get('path', 'config.yml')}"
                for p in plan["proposals"][:40]
            )
            _confirm(
                f"Apply {len(plan['proposals'])} ABAP tuning change(s)?\n{listing}\n", args.yes
            )
            applied = apply_plan(
                plan,
                approved_by=args.approved_by,
                tuning_path=args.tuning,
                config_path=args.config,
                allow_disable=args.allow_disable,
            )
            record = Path(
                re.sub(r"\.json$", "", str(Path(args.plan).expanduser())) + ".applied.json"
            )
            record.write_text(json.dumps(applied, indent=2) + "\n", encoding="utf-8")
            print(
                f"✓ {applied['added_suppressions']} suppression(s) added to {args.tuning}"
                + (
                    f"; disabled {', '.join(applied['disabled'])} in {args.config}"
                    if applied["disabled"]
                    else ""
                )
                + f". Rollback record: {record}"
            )
            return 0
        applied = json.loads(Path(args.applied).expanduser().read_text(encoding="utf-8"))
        _confirm(
            "Restore the tuning file and config.yml to their state before this plan?", args.yes
        )
        rollback(applied)
        print("✓ Rolled back")
        return 0
    except (AbapError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
