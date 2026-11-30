#!/usr/bin/env python3
"""Convert a SARIF 2.1.0 log into a GitLab Code Quality report, so findings show in the merge-request widget.

    python3 ci/sarif_to_gitlab_codequality.py --sarif threatlint-reports/threatlint-appsec-code-reviewer.sarif \
        --output threatlint-reports/gl-code-quality-report.json --root "$CI_PROJECT_DIR"

Severity: Threatlint's own label (CRITICAL/HIGH/MEDIUM/LOW/INFO) maps to blocker/critical/major/minor/info; other
tools fall back to security-severity scores, then the SARIF level. A missing, oversized or invalid SARIF file still
produces an empty report ([]), so the artifact always exists; the exit code is 1 only for unusable input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import sys
import urllib.parse

MAX_INPUT = 20 * 1024 * 1024
MAX_ISSUES = 5000
MAX_DESCRIPTION = 1000
THREATLINT_SEVERITY = {
    "CRITICAL": "blocker",
    "HIGH": "critical",
    "MEDIUM": "major",
    "LOW": "minor",
    "INFO": "info",
    "INFORMATIONAL": "info",
}
SARIF_LEVEL = {"error": "critical", "warning": "major", "note": "minor", "none": "info"}
_DRIVE = re.compile(r"^/?([A-Za-z]:/)")


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _text(value) -> str:
    if isinstance(value, dict):
        value = value.get("text") or value.get("markdown") or ""
    return " ".join(value.split()) if isinstance(value, str) else ""


def _score_severity(score: float) -> str:
    if score >= 9.0:
        return "blocker"
    if score >= 7.0:
        return "critical"
    if score >= 4.0:
        return "major"
    return "minor" if score > 0 else "info"


def severity_for(result: dict, rule: dict) -> str:
    label = str(_dict(result.get("properties")).get("severity", "")).strip().upper()
    if label in THREATLINT_SEVERITY:
        return THREATLINT_SEVERITY[label]
    for properties in (_dict(result.get("properties")), _dict(rule.get("properties"))):
        try:
            return _score_severity(float(properties["security-severity"]))
        except (KeyError, TypeError, ValueError):
            continue
    level = result.get("level") or _dict(rule.get("defaultConfiguration")).get("level") or "warning"
    return SARIF_LEVEL.get(str(level).lower(), "major")


def _is_absolute(path: str) -> bool:
    return path.startswith("/") or bool(_DRIVE.match(path))


def _uri_to_path(uri: str) -> str:
    parsed = urllib.parse.urlsplit(uri)
    if (
        len(parsed.scheme) > 1
    ):  # file:///builds/x, https://host/x; a one-letter "scheme" is a Windows drive
        path = urllib.parse.unquote(parsed.path)
    else:
        path = urllib.parse.unquote(uri)
    path = path.replace("\\", "/")
    drive = _DRIVE.match(path)
    return path[1:] if drive and path.startswith("/") else path


def relative_path(uri: str, root: str, base: str = "") -> str:
    """Return uri as a forward-slash path relative to the repository root (never absolute, never above the root)."""
    path = _uri_to_path(uri.strip())
    if base and path and not _is_absolute(path):
        path = _uri_to_path(base).rstrip("/") + "/" + path
    root = root.replace("\\", "/").rstrip("/")
    if _is_absolute(path):
        fold = bool(_DRIVE.match(root))  # Windows paths compare case-insensitively
        candidate, prefix = (path.lower(), root.lower()) if fold else (path, root)
        if root and (candidate == prefix or candidate.startswith(prefix + "/")):
            path = path[len(root) :]
        else:
            path = _DRIVE.sub(
                "", path
            )  # outside the repository: keep the tail, not the runner's absolute path
    path = posixpath.normpath(path.lstrip("/")) if path.strip("/") else "."
    while path.startswith("../"):
        path = path[3:]
    return "." if path in ("", "..") else path


def _line(region: dict) -> int:
    line = region.get("startLine")
    return line if isinstance(line, int) and not isinstance(line, bool) and line >= 1 else 1


def _suppressed(result: dict) -> bool:
    if result.get("kind") in ("pass", "notApplicable"):
        return True
    return any(
        isinstance(s, dict) and s.get("status", "accepted") == "accepted"
        for s in _list(result.get("suppressions"))
    )


def _rule_for(result: dict, rules: list, by_id: dict) -> dict:
    index = result.get("ruleIndex", _dict(result.get("rule")).get("index"))
    if isinstance(index, int) and not isinstance(index, bool) and 0 <= index < len(rules):
        return _dict(rules[index])
    rule_id = result.get("ruleId") or _dict(result.get("rule")).get("id")
    return by_id.get(rule_id, {}) if isinstance(rule_id, str) else {}


def _location(result: dict, run: dict, root: str, default_path: str):
    bases = _dict(run.get("originalUriBaseIds"))
    artifacts = _list(run.get("artifacts"))
    for location in _list(result.get("locations")):
        physical = _dict(_dict(location).get("physicalLocation"))
        artifact = _dict(physical.get("artifactLocation"))
        uri = artifact.get("uri")
        index = artifact.get("index")
        if not isinstance(uri, str) and isinstance(index, int) and 0 <= index < len(artifacts):
            artifact = _dict(_dict(artifacts[index]).get("location"))
            uri = artifact.get("uri")
        if isinstance(uri, str) and uri.strip():
            base = _dict(bases.get(artifact.get("uriBaseId"))).get("uri")
            return relative_path(uri, root, base if isinstance(base, str) else ""), _line(
                _dict(physical.get("region"))
            )
    return default_path, 1


def _description(result: dict, rule: dict, check: str) -> str:
    message = _text(result.get("message"))
    if not message:
        message_id = _dict(result.get("message")).get("id")
        message = (
            _text(_dict(rule.get("messageStrings")).get(message_id))
            if isinstance(message_id, str)
            else ""
        )
    title = _text(rule.get("shortDescription")) or _text(rule.get("name"))
    text = (
        f"{title}: {message}"
        if title and message and title.lower() not in message.lower()
        else (message or title)
    )
    text = f"[{check}] {text}" if text else check
    return text if len(text) <= MAX_DESCRIPTION else text[: MAX_DESCRIPTION - 3] + "..."


def convert(sarif, root: str, default_path: str = ".") -> list:
    """Return GitLab Code Quality issues for every unsuppressed SARIF result (tolerant of missing fields)."""
    issues, seen = [], set()
    for run in _list(_dict(sarif).get("runs")):
        run = _dict(run)
        driver = _dict(_dict(run.get("tool")).get("driver"))
        tool = str(driver.get("name") or "threatlint")[:100]
        rules = _list(driver.get("rules"))
        by_id = {
            rule.get("id"): rule
            for rule in rules
            if isinstance(rule, dict) and isinstance(rule.get("id"), str)
        }
        for result in _list(run.get("results")):
            if len(issues) >= MAX_ISSUES:
                print(f"Code Quality: kept the first {MAX_ISSUES} results.", file=sys.stderr)
                return issues
            if not isinstance(result, dict) or _suppressed(result):
                continue
            rule = _rule_for(result, rules, by_id)
            check = str(result.get("ruleId") or rule.get("id") or tool)[:200]
            path, line = _location(result, run, root, default_path)
            description = _description(result, rule, check)
            stable = result.get("fingerprints") or result.get("partialFingerprints")
            if isinstance(stable, dict) and stable:
                material = [
                    tool,
                    check,
                    path,
                    json.dumps(sorted((str(k), str(v)) for k, v in stable.items())),
                ]
            else:
                material = [tool, check, path, str(line), description]
            fingerprint = hashlib.sha256("\x1f".join(material).encode("utf-8")).hexdigest()
            occurrence = 1
            while (
                fingerprint in seen
            ):  # GitLab collapses equal fingerprints; keep repeated findings distinct
                occurrence += 1
                fingerprint = hashlib.sha256(
                    f"{fingerprint}\x1f{occurrence}".encode("utf-8")
                ).hexdigest()
            seen.add(fingerprint)
            issues.append(
                {
                    "type": "issue",
                    "check_name": check,
                    "description": description,
                    "categories": ["Security"],
                    "severity": severity_for(result, rule),
                    "fingerprint": fingerprint,
                    "engine_name": tool,
                    "location": {"path": path, "lines": {"begin": line}},
                }
            )
    return issues


def load(path: str):
    """Return (sarif, problem); problem is None when the file is usable or simply absent."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return None, None
    if size > MAX_INPUT:
        return None, f"{path} is larger than {MAX_INPUT} bytes"
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_INPUT + 1)
        return json.loads(data.decode("utf-8-sig")), None
    except (OSError, ValueError) as exc:
        return None, f"{path} is not valid SARIF JSON ({type(exc).__name__})"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sarif", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument(
        "--root",
        default=os.environ.get("CI_PROJECT_DIR") or os.getcwd(),
        help="repository root that location paths are made relative to (default: CI_PROJECT_DIR or cwd)",
    )
    args = parser.parse_args(argv)
    sarif, problem = load(args.sarif)
    root = os.path.abspath(args.root)
    issues = (
        convert(sarif, root, relative_path(os.path.abspath(args.sarif), root))
        if sarif is not None
        else []
    )
    if problem:
        print(f"Code Quality: {problem}; writing an empty report.", file=sys.stderr)
    elif sarif is None:
        print(f"Code Quality: no SARIF at {args.sarif}; writing an empty report.")
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(issues, handle, indent=2)
        handle.write("\n")
    print(f"Code Quality report written: {args.output} ({len(issues)} issue(s)).")
    return 1 if problem else 0


if __name__ == "__main__":
    sys.exit(main())
