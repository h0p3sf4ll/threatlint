#!/usr/bin/env python3
"""
Convert a threatlint Markdown report to GitHub Code Scanning SARIF format.

Usage:
    python to_sarif.py --report /tmp/appsec-report.md --output results.sarif
    python to_sarif.py --report /tmp/appsec-report.md --output results.sarif \
                       --tool appsec-threat-modeler --commit-sha abc123def456
"""

import argparse
import json
import re
import sys
from datetime import datetime, timezone


SEVERITIES = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
    "INFORMATIONAL": "note",
}

SECURITY_SEVERITY = {
    "CRITICAL": "9.8",
    "HIGH": "8.0",
    "MEDIUM": "6.5",
    "LOW": "3.9",
    "INFO": "1.0",
    "INFORMATIONAL": "1.0",
}

# Any capital-letter finding ID prefix (TM, CR, SA, threat-delta's DELTA and NEW, ...), the same
# form gate_report.py's HEADING_RE reads, so every finding that can fail the gate gets a result.
PREFIXES = "[A-Z][A-Z0-9]*"

FINDING_PATTERN = re.compile(
    rf"^#### \[((?:{PREFIXES})-\d+)\] — (.+)$",
    re.MULTILINE,
)

SEVERITY_PATTERN = re.compile(
    r"\*\*Severity\*\*:\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO|INFORMATIONAL)", re.IGNORECASE
)
CONFIDENCE_PATTERN = re.compile(
    r"\*\*Confidence\*\*:\s*(CONFIRMED|PLAUSIBLE|THEORETICAL)", re.IGNORECASE
)
FILE_PATTERN = re.compile(
    r"`([^`]+\.(?:py|js|ts|go|java|rb|php|rs|cs|cpp|c|kt|swift|yaml|yml|tf|json|toml)):(\d+)`"
)
OWASP_PATTERN = re.compile(r"\|\s*OWASP\s*\|\s*(.+?)\s*\|")
CWE_PATTERN = re.compile(r"\|\s*CWE\s*\|\s*(CWE-\d+)", re.IGNORECASE)
# The threat model's one-line form of those rows:
# **Classification**: Information Disclosure; CWE-639; OWASP A01:2021 Broken Access Control
CLASSIFICATION_PATTERN = re.compile(r"^[ \t]*\*\*Classification(?:\*\*:|:\*\*)(.*)$", re.MULTILINE)
CLASSIFICATION_OWASP = re.compile(r"\bOWASP\s+([^;\n]+)")
CLASSIFICATION_CWE = re.compile(r"\b(CWE-\d+)", re.IGNORECASE)

DISPOSITION_RE = re.compile(r"(?m)^\*\*Disposition\*\*:[ \t]*(.*?)[ \t]*$")
SAFE_BEHAVIOR_RE = re.compile(
    r"(?m)^ {0,3}(?:[-*+][ \t]+)?\*\*Verified Safe Behavior(?:\*\*:|:\*\*)"
)


def false_positive(finding_id, block):
    """Whether appsec-findings-reviewer (FR-NNN) judged this finding a false positive and said why.

    Only its one verdict line counts, with the proof its report format requires. A second verdict, one
    in another agent's report, or one without the proof leaves the finding open. gate_report.py has
    the same lines.
    """
    return (
        finding_id.startswith("FR-")
        and DISPOSITION_RE.findall(block) == ["FALSE POSITIVE"]
        and SAFE_BEHAVIOR_RE.search(block) is not None
    )


def extract_findings(report_text):
    """Extract the finding data of a threatlint Markdown report, without reviewed false positives."""
    findings = []
    # Split on finding headers
    sections = re.split(rf"(?=^#### \[(?:{PREFIXES})-\d+\])", report_text, flags=re.MULTILINE)

    for section in sections:
        m = FINDING_PATTERN.match(section.strip())
        if not m:
            continue

        finding_id = m.group(1)
        title = m.group(2).strip()
        if false_positive(finding_id, section):
            continue

        sev_m = SEVERITY_PATTERN.search(section)
        severity = sev_m.group(1).upper() if sev_m else "MEDIUM"

        conf_m = CONFIDENCE_PATTERN.search(section)
        confidence = conf_m.group(1).upper() if conf_m else "THEORETICAL"

        file_matches = FILE_PATTERN.findall(section)
        location_file = file_matches[0][0] if file_matches else None
        location_line = int(file_matches[0][1]) if file_matches else 1

        classification_m = CLASSIFICATION_PATTERN.search(section)
        classification = classification_m.group(1) if classification_m else ""

        owasp_m = OWASP_PATTERN.search(section) or CLASSIFICATION_OWASP.search(classification)
        owasp = owasp_m.group(1).strip() if owasp_m else None

        cwe_m = CWE_PATTERN.search(section) or CLASSIFICATION_CWE.search(classification)
        cwe = cwe_m.group(1).upper() if cwe_m else None

        # Extract the paragraph after the finding header as the description
        # (everything up to the first table row or **Severity** line)
        desc_match = re.search(
            r"\*\*Confidence\*\*:.+?\n\n(.*?)(?:\n\||\n\*\*|\Z)", section, re.DOTALL
        )
        description = desc_match.group(1).strip() if desc_match else title

        findings.append(
            {
                "id": finding_id,
                "title": title,
                "severity": severity,
                "confidence": confidence,
                "file": location_file,
                "line": location_line,
                "owasp": owasp,
                "cwe": cwe,
                "description": description[:1000],  # SARIF message limit
            }
        )

    return findings


def findings_to_sarif(findings, tool_name, commit_sha, report_path):
    rules = []
    rule_ids_seen = set()
    results = []

    for finding in findings:
        rule_id = finding["id"]

        if rule_id not in rule_ids_seen:
            rule_ids_seen.add(rule_id)
            rule = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]", "", finding["title"].title()),
                "shortDescription": {"text": finding["title"]},
                "fullDescription": {"text": finding["title"]},
                "defaultConfiguration": {
                    "level": SEVERITIES.get(finding["severity"], "warning"),
                },
                "properties": {
                    "security-severity": SECURITY_SEVERITY.get(finding["severity"], "5.0"),
                    "confidence": finding["confidence"],
                    "tags": ["security"],
                },
            }
            if finding["owasp"]:
                rule["help"] = {"text": f"OWASP: {finding['owasp']}"}
            if finding["cwe"]:
                rule["properties"]["tags"].append(finding["cwe"].lower())
            rules.append(rule)

        result = {
            "ruleId": rule_id,
            "level": SEVERITIES.get(finding["severity"], "warning"),
            "message": {"text": finding["description"] or finding["title"]},
            "properties": {
                "confidence": finding["confidence"],
                "severity": finding["severity"],
            },
        }

        if finding["file"]:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding["file"], "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": finding["line"]},
                    },
                }
            ]
        else:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": report_path, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": 1},
                    },
                }
            ]

        results.append(result)

    sarif = {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Documents/CommitteeSpecifications/2.1.0/sarif-schema-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": "1.0.0",
                        "informationUri": "https://github.com/Threatlint/threatlint",
                        "rules": rules,
                    },
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                ],
                "versionControlProvenance": [{"revisionId": commit_sha}] if commit_sha else [],
            }
        ],
    }
    return sarif


def main():
    parser = argparse.ArgumentParser(description="Convert threatlint report to SARIF")
    parser.add_argument("--report", required=True, help="Path to Markdown report")
    parser.add_argument("--output", required=True, help="Output SARIF file path")
    parser.add_argument("--tool", default="threatlint", help="Tool name for SARIF driver")
    parser.add_argument("--commit-sha", default="", help="Git commit SHA for provenance")
    args = parser.parse_args()

    # Read leniently, as the posters do: a stray byte becomes U+FFFD instead of a traceback, and a
    # report that cannot be opened is a warning, so only the gate decides the job result.
    try:
        with open(args.report, encoding="utf-8", errors="replace") as f:
            report_text = f.read()
    except OSError as e:
        print(f"WARNING: Cannot read report; no SARIF written: {e}", file=sys.stderr)
        return

    findings = extract_findings(report_text)
    if not findings:
        print(f"No findings extracted from {args.report} — writing empty SARIF.", flush=True)

    sarif = findings_to_sarif(findings, args.tool, args.commit_sha, args.report)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(sarif, f, indent=2)

    print(
        f"SARIF written to {args.output} ({len(findings)} findings, {len(sarif['runs'][0]['tool']['driver']['rules'])} rules).",
        flush=True,
    )


if __name__ == "__main__":
    main()
