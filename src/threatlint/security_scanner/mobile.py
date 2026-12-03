"""MobSF (mobsfscan) for repositories that are mobile apps: detection, a Threatlint-owned ruleset, and exceptions.

mobsfscan (https://github.com/MobSF/mobsfscan) is MobSF's static analyzer for Android (Java, Kotlin) and iOS
(Swift, Objective-C) source. It runs only when the snapshot is a mobile app with the files it needs:

  Android  an AndroidManifest.xml, or a Gradle build applying com.android.application/library, plus .java/.kt source
  iOS      an Xcode project (project.pbxproj), Info.plist or Podfile, plus .swift/.m/.mm source

React Native, Flutter and Capacitor apps qualify through their android/ and ios/ folders.

Ruleset: mobsfscan reads a `.mobsf` YAML file (ignore-filenames, ignore-paths, ignore-rules, severity-filter,
severity-overrides). A scanned repository's own `.mobsf` is never trusted, just as its trivy.yaml is not: the
engine always passes `--config` with Threatlint's reviewed ruleset (THREATLINT_MOBSF_RULESET, default
~/.threatlint/mobsf-ruleset.json, managed by `threatlint mobsf ruleset`). Per-finding exceptions approved in the
Workbench are bound to the exact file bytes, like Trivy exceptions, and filtered after the scan.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from datetime import date
from pathlib import Path

from .normalize import finding, MAX_FINDINGS
from .snapshot import ScannerError
from threatlint.kernel.program_search import find_program

RULESET_SCHEMA = "threatlint.mobsf-ruleset/1"
SEVERITY = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
_RULE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
_PATH = re.compile(r"^[\w./-]{1,300}$")
ANDROID_SOURCE = (".java", ".kt")
IOS_SOURCE = (".swift", ".m", ".mm")
# Snapshot additions the shared text scanner does not read but mobsfscan needs.
MOBILE_EXTENSIONS = frozenset(
    {
        ".swift",
        ".m",
        ".mm",
        ".h",
        ".plist",
        ".gradle",
        ".kts",
        ".entitlements",
        ".pbxproj",
        ".storyboard",
        ".xib",
    }
)


def mobile_profile(files: dict[str, bytes]) -> dict | None:
    """Which mobile platforms the snapshot is, with the evidence; None when it is not a mobile app."""
    names = list(files)
    android_markers = [n for n in names if n.endswith("AndroidManifest.xml")]
    android_markers += [
        n
        for n in names
        if re.search(r"(?:^|/)build\.gradle(?:\.kts)?$", n)
        and re.search(
            rb"com\.android\.(?:application|library)|id\s*\(?\s*['\"]com\.android", files[n]
        )
    ]
    ios_markers = [
        n
        for n in names
        if n.endswith("project.pbxproj")
        or n.endswith("Info.plist")
        or re.search(r"(?:^|/)Podfile$", n)
    ]
    android_source = [n for n in names if n.endswith(ANDROID_SOURCE)]
    ios_source = [n for n in names if n.endswith(IOS_SOURCE)]
    platforms = []
    if android_markers and android_source:
        platforms.append("android")
    if ios_markers and ios_source:
        platforms.append("ios")
    if not platforms:
        missing = []
        if android_markers and not android_source:
            missing.append("Android manifest found but no Java or Kotlin source")
        if ios_markers and not ios_source:
            missing.append("Xcode project found but no Swift or Objective-C source")
        return (
            {
                "platforms": [],
                "evidence": sorted(set(android_markers + ios_markers))[:5],
                "missing": missing,
            }
            if missing
            else None
        )
    return {
        "platforms": platforms,
        "evidence": sorted(set(android_markers + ios_markers))[:5],
        "sourceFiles": len(android_source) * ("android" in platforms)
        + len(ios_source) * ("ios" in platforms),
    }


# ── Ruleset ──────────────────────────────────────────────────────────────────


def ruleset_path() -> Path:
    explicit = os.environ.get("THREATLINT_MOBSF_RULESET", "")
    if explicit:
        return Path(explicit).expanduser()
    return (
        Path(os.environ.get("THREATLINT_HOME") or Path.home() / ".threatlint")
        / "mobsf-ruleset.json"
    )


def empty_ruleset() -> dict:
    return {
        "schema": RULESET_SCHEMA,
        "ignore_rules": [],
        "ignore_paths": [],
        "severity_overrides": {},
    }


def read_ruleset(path: Path | None = None) -> dict:
    path = path or ruleset_path()
    if not path.is_file():
        return empty_ruleset()
    raw = path.read_bytes()
    if len(raw) > 1_000_000:
        raise ScannerError("The MobSF ruleset exceeds its budget")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("schema") != RULESET_SCHEMA:
        raise ScannerError(f"{path} is not a Threatlint MobSF ruleset")
    for entry in data.get("ignore_rules") or []:
        if not _RULE.fullmatch(str(entry.get("rule", ""))):
            raise ScannerError("The MobSF ruleset names an invalid rule")
    for entry in data.get("ignore_paths") or []:
        if not _PATH.fullmatch(str(entry.get("path", ""))) or ".." in str(
            entry.get("path", "")
        ).split("/"):
            raise ScannerError("The MobSF ruleset names an unsafe path")
    for rule, severity in (data.get("severity_overrides") or {}).items():
        if not _RULE.fullmatch(str(rule)) or severity not in SEVERITY:
            raise ScannerError("The MobSF ruleset has an invalid severity override")
    return {
        "schema": RULESET_SCHEMA,
        "ignore_rules": list(data.get("ignore_rules") or []),
        "ignore_paths": list(data.get("ignore_paths") or []),
        "severity_overrides": dict(data.get("severity_overrides") or {}),
    }


def mobsf_config(ruleset: dict) -> str:
    """The `.mobsf` YAML for a ruleset. Values are validated identifiers, quoted as JSON (valid YAML)."""
    rules = [json.dumps(e["rule"]) for e in ruleset["ignore_rules"]]
    paths = [json.dumps(e["path"]) for e in ruleset["ignore_paths"]]
    lines = [
        "---",
        "- ignore-rules:" + ("" if rules else " []"),
        *(f"  - {r}" for r in rules),
        "  ignore-paths:" + ("" if paths else " []"),
        *(f"  - {p}" for p in paths),
        "  severity-filter:",
        "  - INFO",
        "  - WARNING",
        "  - ERROR",
    ]
    if ruleset["severity_overrides"]:
        lines.append("  severity-overrides:")
        lines += [
            f"    {json.dumps(rule)}: {severity}"
            for rule, severity in sorted(ruleset["severity_overrides"].items())
        ]
    return "\n".join(lines) + "\n"


# ── Reviewed per-finding exceptions (Workbench) ──────────────────────────────


def reviewed_exceptions(root: str) -> list[dict]:
    """Host-approved, unexpired MobSF exceptions whose file bytes still match what was reviewed."""
    manifest = os.environ.get("THREATLINT_REVIEWED_TRIVY_POLICY", "")
    if not manifest:
        return []
    entries = json.loads(Path(manifest).read_bytes())
    kept = []
    for entry in entries if isinstance(entries, list) else []:
        if entry.get("kind") != "mobsf":
            continue
        relative = entry.get("path", "")
        if (
            not isinstance(relative, str)
            or not relative
            or Path(relative).is_absolute()
            or any(p in {"..", "."} for p in relative.split("/"))
        ):
            continue
        path = Path(root) / relative
        if (
            not path.is_file()
            or path.is_symlink()
            or not path.resolve().is_relative_to(Path(root).resolve())
        ):
            continue
        if date.fromisoformat(entry["expires"]) < date.today() or hashlib.sha256(
            path.read_bytes()
        ).hexdigest() != entry.get("fileHash"):
            continue
        kept.append({"rule": entry.get("id"), "path": relative})
    return kept


# ── Run and normalize ────────────────────────────────────────────────────────


def run(root: str, profile: dict, runner) -> tuple[object, dict]:
    """Run mobsfscan on the snapshot directory with Threatlint's ruleset. `runner` is engines._run."""
    from threatlint.tls import tool_env  # noqa: PLC0415

    executable = find_program("mobsfscan", shutil.which)
    if not executable:
        raise FileNotFoundError("mobsfscan")
    ruleset = read_ruleset()
    platform = profile["platforms"][0] if len(profile["platforms"]) == 1 else "auto"
    with tempfile.TemporaryDirectory(prefix="threatlint-mobsf-") as directory:
        config = Path(directory) / "ruleset.mobsf"
        config.write_text(mobsf_config(ruleset), encoding="utf-8")
        output = Path(directory) / "results.json"
        completed = runner(
            [
                executable,
                "--json",
                "-o",
                str(output),
                "--config",
                str(config),
                "--type",
                platform,
                "--no-fail",
                "-mp",
                "thread",
                ".",
            ],
            root,
            tool_env(),
        )
        completed.stdout = (
            output.read_text(encoding="utf-8", errors="replace")
            if output.is_file()
            else completed.stdout
        )
    version = ""
    try:
        meta = runner([executable, "--version"], root, tool_env())
        match = re.search(r"\d+(?:\.\d+){1,3}", meta.stdout or "")
        version = match.group(0) if match else ""
    except (OSError, ValueError):
        pass
    return completed, {
        "engineVersion": version or "unrecorded",
        "platforms": profile["platforms"],
        "rulePack": {
            "source": "mobsfscan built-in rules",
            "revision": "unrecorded",
            "pinned": False,
        },
        "ruleset": {
            "ignoredRules": len(ruleset["ignore_rules"]),
            "ignoredPaths": len(ruleset["ignore_paths"]),
            "severityOverrides": len(ruleset["severity_overrides"]),
        },
    }


def _cwe(value) -> list[str]:
    found = re.findall(r"CWE-\d{1,5}", str(value or ""), re.I)
    return [item.upper() for item in found]


def normalize(
    payload: dict, root: str, files: dict, path_of, exceptions: list[dict] | None = None
) -> tuple[list[dict], int]:
    """Findings from mobsfscan JSON, minus reviewed exceptions. Returns (findings, excepted count)."""
    excepted, result = 0, []
    skip = {(e["rule"], e["path"]) for e in exceptions or []}
    for rule, item in (payload.get("results") or {}).items():
        if not isinstance(item, dict):
            continue
        metadata = item.get("metadata") or {}
        description = re.sub(r"\s+", " ", str(metadata.get("description", "MobSF finding"))).strip()
        title = description.split(". ")[0][:160] or rule
        references = (
            [metadata["reference"]]
            if isinstance(metadata.get("reference"), str)
            and metadata["reference"].startswith("https://")
            else []
        )
        for match in item.get("files") or []:
            path = path_of(match.get("file_path"), root, files)
            if not path:
                continue
            if (rule, path) in skip:
                excepted += 1
                continue
            lines = match.get("match_lines") or [1, 1]
            line = (
                int(lines[0])
                if isinstance(lines, (list, tuple)) and lines and str(lines[0]).isdigit()
                else 1
            )
            source = files.get(path, b"").decode("utf-8", errors="replace").splitlines()
            result.append(
                finding(
                    source="mobsf",
                    category="sast",
                    rule=rule,
                    title=title,
                    severity=SEVERITY.get(str(metadata.get("severity", "")).upper(), "MEDIUM"),
                    path=path,
                    line=line,
                    snippet=source[line - 1] if 0 < line <= len(source) else "",
                    cwe=_cwe(metadata.get("cwe")),
                    references=references,
                    impact=f"{description[:600]}"
                    + (
                        f" (OWASP Mobile {metadata['owasp-mobile']}"
                        + (f", MASVS {metadata['masvs']})" if metadata.get("masvs") else ")")
                        if metadata.get("owasp-mobile")
                        else ""
                    ),
                    confidence="ENGINE_REPORTED",
                )
            )
            if len(result) >= MAX_FINDINGS:
                return result, excepted
    return result, excepted
