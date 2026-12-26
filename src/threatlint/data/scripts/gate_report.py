#!/usr/bin/env python3
"""
Gate a CI pipeline based on findings in an AppSec report.

Modes (--mode, or APPSEC_GATE_MODE; default: warn):
  warn  Findings at or above the threshold are reported as pipeline warnings; exit 0.
  fail  Findings at or above the threshold fail the step; exit 1.

A missing, unreadable or empty report warns in warn mode and fails (exit 2) in fail mode.
A report with text but no finding headings passes.
A finding that appsec-findings-reviewer proved to be a false positive does not count.
Warnings use GitHub Actions (::warning::) or Azure Pipelines (##vso[...]) annotations when
running on those platforms; Azure warn results mark the step SucceededWithIssues.

Usage:
  python3 gate_report.py --report /tmp/appsec-report.md
  python3 gate_report.py --report /tmp/appsec-report.md --severity HIGH --mode fail
  python3 gate_report.py --report /tmp/appsec-report.md --severity CRITICAL --confidence CONFIRMED

Severity thresholds (high to low): CRITICAL > HIGH > MEDIUM > LOW > INFO
Confidence filter: CONFIRMED, PLAUSIBLE, THEORETICAL (default: CONFIRMED+PLAUSIBLE)
"""

import argparse
import os
import re
import sys
from typing import NamedTuple

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
CONFIDENCE_RANK = {"CONFIRMED": 3, "PLAUSIBLE": 2, "THEORETICAL": 1}
DEFAULT_CONFIDENCE = "PLAUSIBLE"
THEORETICAL = "THEORETICAL"
UNKNOWN = "UNKNOWN"
WARN, FAIL = "warn", "fail"
MODES = (WARN, FAIL)
LEVEL_WARNING, LEVEL_ERROR = "warning", "error"
GITHUB, AZURE, PLAIN = "github", "azure", "plain"
BYTE_ORDER_MARK = "\ufeff"
NUL = "\x00"
NOT_UTF8 = "the report is not UTF-8 text"


class Finding(NamedTuple):
    id: str
    title: str
    severity: str
    confidence: str
    false_positive: bool = False


# Any agent prefix (TM, CR, SG, PD, DX, DELTA, ...), so newly added specialists gate too. The ID
# form is the one the one-pager and the Workbench read: a capital letter, then capitals or digits.
HEADING_RE = re.compile(r"(?m)^#{3,5}\s+\[([A-Z][A-Z0-9]*-\d+)\]\s+[—\-–]+\s+(.+)$")
DISPOSITION_RE = re.compile(r"(?m)^\*\*Disposition\*\*:[ \t]*(.*?)[ \t]*$")
SAFE_BEHAVIOR_RE = re.compile(
    r"(?m)^ {0,3}(?:[-*+][ \t]+)?\*\*Verified Safe Behavior(?:\*\*:|:\*\*)"
)


def false_positive(finding_id, block):
    """Whether appsec-findings-reviewer (FR-NNN) judged this finding a false positive and said why.

    Only its one verdict line counts, with the proof its report format requires. A second verdict, one
    in another agent's report, or one without the proof leaves the finding open. to_sarif.py and
    create_issues.py run standalone and keep the same lines.
    """
    return (
        finding_id.startswith("FR-")
        and DISPOSITION_RE.findall(block) == ["FALSE POSITIVE"]
        and SAFE_BEHAVIOR_RE.search(block) is not None
    )


def field_value(block, name, ranks):
    """First known value of a field: **Name**: X, **Name:** X, __Name__: X, | Name | X |, Name: X; any letter case.

    The value is the first word on the same line, past any marks, emoji or brackets ("**Name**: [HIGH]").
    """
    pattern = (
        r"(?im)(?:(?:\*\*|__)"
        + name
        + r"[ \t]*:?[ \t]*(?:\*\*|__)|^[ \t>*+\-|]*"
        + name
        + r"\b)[^A-Za-z\n]*([A-Za-z]+)"
    )
    for match in re.finditer(pattern, block):
        if match.group(1).upper() in ranks:
            return match.group(1).upper()
    return UNKNOWN


def parse_findings(text):
    findings = []
    positions = [(m.start(), m.group(1), m.group(2).strip()) for m in HEADING_RE.finditer(text)]
    for i, (start, fid, title) in enumerate(positions):
        end = positions[i + 1][0] if i + 1 < len(positions) else len(text)
        block = text[start:end]
        findings.append(
            Finding(
                fid,
                title,
                field_value(block, "Severity", SEVERITY_RANK),
                field_value(block, "Confidence", CONFIDENCE_RANK),
                false_positive(fid, block),
            )
        )
    return findings


def platform():
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return GITHUB
    if os.environ.get("TF_BUILD"):
        return AZURE
    return PLAIN


def annotate(level, message):
    """Emit a warning/error the CI system shows on the run summary."""
    message = message.replace("\r", " ").replace("\n", " ")
    where = platform()
    if where == GITHUB:
        print(f"::{level}::{message}")
    elif where == AZURE:
        print(f"##vso[task.logissue type={level}]{message}")
    else:
        print(f"{level.upper()}: {message}")


def level_for(mode):
    return LEVEL_ERROR if mode == FAIL else LEVEL_WARNING


WARN_EXIT = 0  # Set from --warn-exit-code; lets Jenkins mark a warn-mode build UNSTABLE.


def finish(mode):
    """Exit according to the gate mode once a gate condition has been met."""
    if mode == FAIL:
        sys.exit(1)
    if platform() == AZURE:
        print("##vso[task.complete result=SucceededWithIssues;]Threatlint gate in warn mode")
    sys.exit(WARN_EXIT)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Gate CI on AppSec report severity")
    parser.add_argument("--report", required=True, help="Path to Markdown report")
    parser.add_argument(
        "--severity",
        default="HIGH",
        type=str.upper,
        choices=list(SEVERITY_RANK),
        help="Minimum severity to gate on (default: HIGH)",
    )
    parser.add_argument(
        "--confidence",
        default=DEFAULT_CONFIDENCE,
        choices=list(CONFIDENCE_RANK),
        help=f"Minimum confidence to gate on (default: {DEFAULT_CONFIDENCE})",
    )
    parser.add_argument(
        "--allow-theoretical",
        action="store_true",
        help=f"Include {THEORETICAL} findings (equivalent to --confidence {THEORETICAL})",
    )
    parser.add_argument(
        "--mode",
        type=str.lower,
        choices=MODES,
        default=(os.environ.get("APPSEC_GATE_MODE") or WARN).lower(),
        help="warn (default) reports findings without failing; fail exits 1",
    )
    parser.add_argument(
        "--warn-exit-code",
        type=int,
        default=int(os.environ.get("APPSEC_GATE_WARN_EXIT") or 0),
        help="exit code in warn mode for findings at the threshold or no readable report (default 0; Jenkins can map 3 to UNSTABLE)",
    )
    args = parser.parse_args(argv)
    global WARN_EXIT
    if not 0 <= args.warn_exit_code <= 125:
        parser.error("--warn-exit-code must be between 0 and 125")
    WARN_EXIT = args.warn_exit_code
    if args.mode not in MODES:
        parser.error("APPSEC_GATE_MODE must be warn or fail")
    if args.allow_theoretical:
        args.confidence = THEORETICAL
    return args


def no_report(mode, reason):
    """There is no report to gate: warn in warn mode, fail (exit 2) in fail mode. Never returns."""
    annotate(
        level_for(mode),
        f"Threatlint gate: no readable report ({reason}); severity was not evaluated.",
    )
    if mode == FAIL:
        sys.exit(2)
    finish(mode)


def read_report(path, mode):
    """The report's text. A missing, unreadable or empty report ends the gate through no_report.

    A report that is not UTF-8 text is unreadable, and so is one that holds a NUL: UTF-16 without a
    byte-order mark decodes as UTF-8 with a NUL beside every ASCII character, which hides each finding
    heading, and no Markdown report holds one. Byte-order marks are dropped wherever they are: one
    before a finding heading would hide it from HEADING_RE. Empty then means nothing but white space:
    the model returned nothing, so a pass would claim a review that never happened.
    """
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read().replace(BYTE_ORDER_MARK, "")
    except OSError as exc:
        no_report(mode, exc.strerror or exc)
    except UnicodeDecodeError:
        no_report(mode, NOT_UTF8)
    if NUL in text:
        no_report(mode, NOT_UTF8)
    if not text.strip():
        no_report(mode, "the report is empty")
    return text


def gated(findings, severity, confidence):
    min_sev, min_conf = SEVERITY_RANK[severity], CONFIDENCE_RANK[confidence]
    return [
        f
        for f in findings
        if SEVERITY_RANK.get(f.severity, 0) >= min_sev
        and CONFIDENCE_RANK.get(f.confidence, 0) >= min_conf
    ]


def unreadable(findings, severity, confidence):
    """Findings with an unreadable severity or confidence that could still be at or above the threshold."""
    min_sev, min_conf = SEVERITY_RANK[severity], CONFIDENCE_RANK[confidence]
    return [
        f
        for f in findings
        if UNKNOWN in (f.severity, f.confidence)
        and (f.severity == UNKNOWN or SEVERITY_RANK[f.severity] >= min_sev)
        and (f.confidence == UNKNOWN or CONFIDENCE_RANK[f.confidence] >= min_conf)
    ]


def main(argv=None):
    args = parse_args(argv)
    reported = parse_findings(read_report(args.report, args.mode))
    findings = [f for f in reported if not f.false_positive]
    if len(findings) < len(reported):
        print(
            f"gate: {len(reported) - len(findings)} finding(s) reviewed as false positives do not count."
        )
    threshold = f"{args.severity}/{args.confidence}"
    blocking = gated(findings, args.severity, args.confidence)
    unclear = unreadable(findings, args.severity, args.confidence)
    if not blocking and not unclear:
        print(f"gate: PASS — {len(findings)} finding(s) total, 0 at or above {threshold}.")
        sys.exit(0)
    verdict = "BLOCK" if args.mode == FAIL else "WARN"
    if blocking:
        print(f"gate: {verdict} — {len(blocking)} finding(s) at or above {threshold}:")
    for f in blocking:
        annotate(level_for(args.mode), f"[{f.id}] {f.severity}/{f.confidence} — {f.title}")
    if unclear:
        print(
            f"gate: {verdict} — {len(unclear)} finding(s) whose severity or confidence could not be read:"
        )
    for f in unclear:
        fields = " and ".join(
            name
            for name, value in (("severity", f.severity), ("confidence", f.confidence))
            if value == UNKNOWN
        )
        annotate(level_for(args.mode), f"[{f.id}] {fields} unreadable — {f.title}")
    if unclear:
        print(
            'Write each finding as "**Severity**: HIGH" and "**Confidence**: CONFIRMED" so the gate can read it.'
        )
    print()
    if args.mode == FAIL:
        print(
            "Resolve these findings, raise the gate severity, or set the gate mode to warn to allow merge."
        )
    else:
        print(
            "Warn mode: the pipeline stays green. Set the gate mode to fail to block merges on these findings."
        )
    finish(args.mode)


if __name__ == "__main__":
    main()
