#!/usr/bin/env python3
"""
Write the findings of a security scanner report as SARIF, one run per engine.

Usage:
    python security_scanner_sarif.py --scan security-scanner.json --output security-scanner.sarif

The Workbench imports this file (Finding triage → Scan report upload): the findings are reviewed
there, and those its library already has count as found again. The report's texts are redacted
already; nothing is added to them.
"""

import argparse
import json
from pathlib import Path


# The severity and the CVSS band that code scanning and the Workbench read a result's severity from.
LEVELS = {
    "CRITICAL": ("error", "9.5"),
    "HIGH": ("error", "8.0"),
    "MEDIUM": ("warning", "5.5"),
    "LOW": ("note", "2.0"),
}
UNRATED = ("note", "0.0")


def result(item: dict) -> dict:
    level, score = LEVELS.get(item["severity"], UNRATED)
    location = {"artifactLocation": {"uri": item["path"]}, "region": {"startLine": item["line"]}}
    return {
        "ruleId": item["ruleId"],
        "level": level,
        "message": {"text": item["title"]},
        **({"locations": [{"physicalLocation": location}]} if item["path"] else {}),
        "partialFingerprints": {"threatlint/v1": item["fingerprint"]},
        "properties": {"security-severity": score, "tags": list(item["cwe"])},
    }


def to_sarif(scan: dict) -> dict:
    engines = sorted({item["source"] for item in scan["findings"]})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": engine}},
                "results": [result(item) for item in scan["findings"] if item["source"] == engine],
            }
            for engine in engines
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    scan = json.loads(args.scan.read_text(encoding="utf-8"))
    args.output.write_text(json.dumps(to_sarif(scan), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
