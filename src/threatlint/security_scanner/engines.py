"""Opt-in installed scanners. No installs, project hooks, or secret validation."""

from __future__ import annotations

import json
import hashlib
import ntpath
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from types import MappingProxyType

from threatlint.assurance.sast import _severity

from .normalize import finding, MAX_FINDINGS
from .snapshot import ScannerError
from threatlint.kernel.program_search import find_program


class EngineUnavailable(ScannerError):
    pass


@dataclass(frozen=True, slots=True)
class EngineSpec:
    """One opt-in scanner engine (security-scanner --engine). The frozen dataclass is the contract."""

    id: str
    categories: tuple[str, ...]
    executable: str
    rule_pack: str
    # The key holding the engine version in the JSON engine_provenance reads.
    version_key: str
    # run(snapshot_root, profile) starts the engine through engines._run and returns its
    # CompletedProcess with .provenance set. It builds its own tool_env() copy and adds the
    # credentials it resolves itself.
    run: Callable[[str, dict | None], subprocess.CompletedProcess]
    # normalize(payload, snapshot_root, files) returns (findings, reviewed exceptions applied, or
    # None for an engine that applies none after its scan). Paths outside the snapshot never leak.
    normalize: Callable[[dict, str, dict], tuple[list[dict], int | None]]
    # Whether an "errors" entry in the engine's JSON means incomplete coverage (status "partial"). No
    # default: every engine decides, so one that reports errors is never shown as a completed scan.
    reports_errors: bool
    install_hint: str = ""
    # Static status fields while the engine has not run, as (key, value) pairs.
    idle: tuple[tuple[str, str], ...] = ()
    # applies(files) returns (profile, status fields, not-applicable detail). When it is set, the
    # engine runs only for a snapshot it applies to, and its runner also receives the profile.
    applies: Callable[[dict], tuple[dict | None, dict, str]] | None = None
    # finish(provenance, profile) returns status fields merged after a run. The reviewed-exception
    # count is already in the provenance (reviewedExceptions) when the engine applied any.
    finish: Callable[[dict, dict | None], dict] | None = None
    # The credentials this adapter itself resolves and adds to its environment. Nothing enforces
    # this at run time; only the conformance suite (tests/test_scanner_engine_conformance.py)
    # checks it. tool_env() still passes on every exported variable, credentials included, to
    # every engine: see the defect pin
    # test_given_an_exported_semgrep_token_when_all_engines_run_then_trivy_and_mobsf_receive_it
    # in tests/test_scanner_engine_run_pins.py.
    credential_env: tuple[str, ...] = ()
    # Database records that engine_provenance keeps from that JSON (non-secret fields only).
    databases: tuple[str, ...] = ()


def engine_spec(engine: object) -> EngineSpec:
    """Fail closed: an unknown or misspelled engine, or anything that is not a str, never falls through to
    another engine and is refused with the same ScannerError."""
    spec = ENGINES.get(engine) if isinstance(engine, str) else None
    if spec is None:
        raise ScannerError("Unknown scanner engine")
    return spec


def reviewed_trivy_policy(root: str) -> dict:
    """Only host-approved, unexpired exceptions for the exact captured file bytes."""
    manifest = os.environ.get("THREATLINT_REVIEWED_TRIVY_POLICY", "")
    if not manifest:
        return {}
    raw = Path(manifest).read_bytes()
    if len(raw) > 2_000_000:
        raise ScannerError("Reviewed Trivy policy exceeds its budget")
    entries = json.loads(raw)
    if not isinstance(entries, list) or len(entries) > 2000:
        raise ScannerError("Reviewed Trivy policy is invalid")
    policy = {}
    for entry in entries:
        kind, relative = entry.get("kind"), entry.get("path", "")
        if kind == "mobsf":
            continue  # MobSF exceptions are applied by security_scanner.mobile after its scan.
        if kind not in {
            "vulnerabilities",
            "misconfigurations",
            "secrets",
            "licenses",
        } or not isinstance(relative, str):
            raise ScannerError("Reviewed Trivy policy has an invalid finding scope")
        if (
            not relative
            or Path(relative).is_absolute()
            or any(part in {"..", "."} for part in relative.split("/"))
            or re.search(r"[\r\n*?\[\]{}]", relative)
        ):
            raise ScannerError("Reviewed Trivy policy must name an exact relative file")
        path = Path(root) / relative
        if (
            not path.is_file()
            or path.is_symlink()
            or not path.resolve().is_relative_to(Path(root).resolve())
        ):
            continue
        if (
            date.fromisoformat(entry["expires"]) < date.today()
            or hashlib.sha256(path.read_bytes()).hexdigest() != entry["fileHash"]
        ):
            continue
        exception = {
            "id": entry["id"],
            "paths": [relative],
            "expired_at": entry["expires"],
            "statement": f"Threatlint reviewed false positive {entry['reportId']}/{entry['findingId']}",
        }
        if kind == "vulnerabilities" and entry.get("purl"):
            exception["purls"] = [entry["purl"]]
        policy.setdefault(kind, []).append(exception)
    return policy


def _path(raw: str, root: str, files: dict) -> str:
    value = str(raw or "").replace("\\", "/")
    prefix = str(root).replace("\\", "/") + "/"
    if value.startswith(prefix):
        value = value[len(prefix) :]
    if value.startswith("./"):
        value = value[2:]
    # Never propagate an engine-supplied outside path into a fix plan.
    return value if value in files else ""


def normalize_semgrep(payload: dict, root: str, files: dict) -> list[dict]:
    result = []
    for item in payload.get("results", []):
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        path = _path(item.get("path"), root, files)
        line = (item.get("start") or {}).get("line", 1)
        source = files.get(path, b"").decode("utf-8", errors="replace").splitlines()
        cwe = metadata.get("cwe") or []
        result.append(
            finding(
                source="semgrep",
                category="sast",
                rule=item.get("check_id", "semgrep"),
                title=extra.get("message", "Semgrep finding"),
                severity=_severity(item),
                path=path,
                line=line,
                snippet=source[line - 1] if 0 < line <= len(source) else "",
                cwe=[cwe] if isinstance(cwe, str) else cwe,
                references=metadata.get("references")
                if isinstance(metadata.get("references"), list)
                else [],
                confidence="ENGINE_REPORTED",
            )
        )
        if len(result) >= MAX_FINDINGS:
            return result
    return result


def normalize_trivy(payload: dict, root: str, files: dict) -> list[dict]:
    result = []
    for target in payload.get("Results", []):
        path = _path(target.get("Target", ""), root, files)
        for item in target.get("Vulnerabilities") or []:
            result.append(
                finding(
                    source="trivy",
                    category="sca",
                    rule=item.get("VulnerabilityID", "trivy-vulnerability"),
                    title=item.get("Title") or item.get("VulnerabilityID"),
                    severity=item.get("Severity"),
                    path=path,
                    impact=item.get(
                        "Description", "Known dependency vulnerability reported by Trivy."
                    ),
                    recommendation=f"Upgrade {item.get('PkgName', 'dependency')} to a verified fixed version: {item.get('FixedVersion') or 'not supplied by engine'}.",
                    references=item.get("References", []),
                    confidence="ENGINE_REPORTED",
                    package={
                        "name": item.get("PkgName", ""),
                        "version": item.get("InstalledVersion", ""),
                        "fixedVersion": item.get("FixedVersion", ""),
                    },
                )
            )
            if len(result) >= MAX_FINDINGS:
                return result
        for item in target.get("Misconfigurations") or []:
            cause = item.get("CauseMetadata") or {}
            result.append(
                finding(
                    source="trivy",
                    category="iac",
                    rule=item.get("ID", "trivy-misconfiguration"),
                    title=item.get("Title", "Infrastructure misconfiguration"),
                    severity=item.get("Severity"),
                    path=path,
                    line=cause.get("StartLine", 1),
                    impact=item.get("Description"),
                    recommendation=item.get("Resolution"),
                    references=item.get("References", []),
                    confidence="ENGINE_REPORTED",
                )
            )
            if len(result) >= MAX_FINDINGS:
                return result
        for item in target.get("Secrets") or []:
            result.append(
                finding(
                    source="trivy",
                    category="secrets",
                    rule=item.get("RuleID", "trivy-secret"),
                    title="Credential-like value reported by Trivy",
                    severity=item.get("Severity"),
                    path=path,
                    line=item.get("StartLine", 1),
                    recommendation="Revoke and rotate the credential; remove it from source and use a secret store.",
                    confidence="ENGINE_REPORTED",
                )
            )
            if len(result) >= MAX_FINDINGS:
                return result
    return result


def _run(args: list[str], root: str, env: dict):
    """Bound output and drain an engine process group even when Python is cancelled."""
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(
            args,
            cwd=root,
            env=env,
            stdout=stdout,
            stderr=stderr,
            shell=False,
            start_new_session=os.name != "nt",
        )
        deadline = time.monotonic() + 300
        try:
            while True:
                if (
                    time.monotonic() >= deadline
                    or max(os.fstat(stdout.fileno()).st_size, os.fstat(stderr.fileno()).st_size)
                    > 20_000_000
                ):
                    raise ScannerError("Engine exceeded its runtime or output budget")
                try:
                    process.wait(timeout=0.1)
                    break
                except subprocess.TimeoutExpired:
                    continue
            if (
                max(os.fstat(stdout.fileno()).st_size, os.fstat(stderr.fileno()).st_size)
                > 20_000_000
            ):
                raise ScannerError("Engine exceeded its output budget")
            stdout.seek(0)
            return subprocess.CompletedProcess(
                args,
                process.returncode,
                stdout.read(20_000_001).decode("utf-8", errors="replace"),
                "",
            )
        finally:
            if os.name != "nt":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            elif process.poll() is None:
                # By its full path under the system folder, never by a bare name.
                taskkill = ntpath.join(
                    os.environ.get("SYSTEMROOT") or r"C:\Windows",
                    "System32",
                    "taskkill.exe",
                )
                subprocess.run(
                    [taskkill, "/PID", str(process.pid), "/T", "/F"],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
            process.wait(timeout=10)


def _run_semgrep(root: str, profile: dict | None = None):
    """Semgrep adapter: adds the resolved token and Semgrep settings to its own tool_env() copy.

    An exported SEMGREP_APP_TOKEN still reaches every engine, because tool_env() copies the
    whole environment; see the tool_env defect pin in tests/test_scanner_engine_run_pins.py.
    """
    from threatlint import semgrep_engine, semgrep_platform
    from threatlint.tls import tool_env

    environment = tool_env()
    token = None
    try:
        token = semgrep_platform.resolve_token()[0]
        environment["SEMGREP_APP_TOKEN"] = token
    except semgrep_platform.SemgrepError:
        pass
    selected = semgrep_engine.scanner_status(environment=tool_env, token=token)
    if not selected.get("cli_version"):
        raise EngineUnavailable("Semgrep CLI is unavailable; detection coverage was not evaluated")
    flags = ["--pro"] if selected["engine"] == "pro" else ["--oss-only"]
    environment.update(SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
    completed = _run(
        [
            find_program("semgrep", shutil.which) or "semgrep",
            "scan",
            *flags,
            "--config",
            "p/security-audit",
            "--json",
            "--quiet",
            "--metrics",
            "off",
            "--disable-version-check",
            "--no-secrets-validation",
            ".",
        ],
        root,
        environment,
    )
    # Semgrep includes its engine version in scan JSON. The mutable registry
    # rule pack has no proven immutable revision here; say so explicitly.
    completed.provenance = {
        **engine_provenance("semgrep", completed.stdout),
        "engineMode": selected["engine"],
        "descriptor": selected["descriptor"],
    }
    return completed


def _run_trivy(root: str, profile: dict | None = None):
    """Trivy adapter: one environment copy serves its scan and its version call."""
    from threatlint.tls import tool_env

    environment = tool_env()
    # Do not interpret a scanned repository's trivy.yaml or .trivyignore as trusted scanner policy.
    with tempfile.TemporaryDirectory(prefix="threatlint-trivy-policy-") as directory:
        config = Path(directory) / "config.yaml"
        ignore = Path(directory) / "ignore.yaml"
        config.write_text("{}\n", encoding="utf-8")
        policy = reviewed_trivy_policy(root)
        ignore.write_text(json.dumps(policy), encoding="utf-8")
        completed = _run(
            [
                find_program("trivy", shutil.which) or "trivy",
                "fs",
                "--config",
                str(config),
                "--ignorefile",
                str(ignore),
                "--scanners",
                "vuln,misconfig,secret",
                "--format",
                "json",
                "--quiet",
                ".",
            ],
            root,
            environment,
        )
        version = "{}"
        try:
            metadata = _run(
                [find_program("trivy", shutil.which) or "trivy", "version", "--format", "json"],
                root,
                environment,
            )
            if metadata.returncode == 0:
                version = metadata.stdout
        except (OSError, ValueError, subprocess.SubprocessError):
            pass  # Missing provenance is explicit, never fabricated from the current time.
        completed.provenance = engine_provenance("trivy", version)
        completed.provenance["reviewedExceptions"] = sum(
            len(entries) for entries in policy.values()
        )
        return completed


def _run_mobsf(root: str, profile: dict | None = None):
    """MobSF adapter: security_scanner.mobile owns mobsfscan's ruleset, argv and environment."""
    from . import mobile

    completed, provenance = mobile.run(root, profile or {"platforms": []}, _run)
    completed.provenance = provenance
    return completed


def _normalize_semgrep(payload: dict, root: str, files: dict) -> tuple[list[dict], None]:
    return normalize_semgrep(payload, root, files), None


def _normalize_trivy(payload: dict, root: str, files: dict) -> tuple[list[dict], None]:
    return normalize_trivy(payload, root, files), None


def _normalize_mobsf(payload: dict, root: str, files: dict) -> tuple[list[dict], int]:
    from . import mobile

    return mobile.normalize(payload, root, files, _path, mobile.reviewed_exceptions(root))


def _applies_mobsf(files: dict) -> tuple[dict | None, dict, str]:
    from . import mobile

    profile = mobile.mobile_profile(files)
    if profile is None or not profile["platforms"]:
        why = (
            "; ".join((profile or {}).get("missing") or [])
            or "No AndroidManifest.xml or Xcode project with mobile source was found"
        )
        return profile, {}, f"Not a mobile app: {why}."
    return profile, {"platforms": profile["platforms"]}, ""


def _finish_semgrep(provenance: dict, _profile: dict | None) -> dict:
    return {
        "mode": provenance.get("engineMode", "unrecorded"),
        "descriptor": provenance.get("descriptor", "Semgrep engine mode not recorded"),
    }


def _finish_mobsf(_provenance: dict, profile: dict | None) -> dict:
    platforms = ", ".join(profile["platforms"])
    return {
        "detail": f"Scanned {platforms} source with Threatlint's reviewed ruleset; matches require review."
    }


SEMGREP = EngineSpec(
    id="semgrep",
    categories=("sast",),
    executable="semgrep",
    rule_pack="p/security-audit",
    version_key="version",
    run=_run_semgrep,
    normalize=_normalize_semgrep,
    idle=(("mode", "auto"),),
    finish=_finish_semgrep,
    reports_errors=True,
    credential_env=("SEMGREP_APP_TOKEN",),
)
TRIVY = EngineSpec(
    id="trivy",
    categories=("sca", "secrets", "iac"),
    executable="trivy",
    rule_pack="Trivy built-in checks",
    version_key="Version",
    run=_run_trivy,
    normalize=_normalize_trivy,
    reports_errors=False,
    databases=("VulnerabilityDB", "JavaDB", "CheckBundle"),
)
MOBSF = EngineSpec(
    id="mobsf",
    categories=("sast",),
    executable="mobsfscan",
    rule_pack="mobsfscan built-in rules",
    version_key="Version",
    run=_run_mobsf,
    normalize=_normalize_mobsf,
    idle=(("detail", "Runs for Android and iOS apps; opt-in."),),
    applies=_applies_mobsf,
    finish=_finish_mobsf,
    reports_errors=True,
    install_hint=" Install it with `pip install mobsfscan`.",
)


def _index(specs: Iterable[EngineSpec]) -> Mapping[str, EngineSpec]:
    """id -> spec, read-only and in the given order; raises ValueError naming a duplicate id."""
    by_id: dict[str, EngineSpec] = {}
    for spec in specs:
        if spec.id in by_id:
            raise ValueError(f"Duplicate scanner engine: {spec.id}")
        by_id[spec.id] = spec
    return MappingProxyType(by_id)


# Read-only, in status order. There is no register() and no default engine.
ENGINES = _index((SEMGREP, TRIVY, MOBSF))
ENGINE_IDS = tuple(ENGINES)


def run_engine(engine: object, root: str, profile: dict | None = None):
    return engine_spec(engine).run(root, profile)


def engine_provenance(engine: object, output: str) -> dict:
    """Retain only non-secret version/database fields from engine-owned output."""
    spec = engine_spec(engine)
    provenance = {
        "engineVersion": "unrecorded",
        "rulePack": {
            "source": spec.rule_pack,
            "revision": "unrecorded",
            "pinned": False,
        },
    }
    try:
        payload = json.loads(output)
        if not isinstance(payload, dict):
            return provenance
        version = payload.get(spec.version_key)
        if isinstance(version, str) and re.fullmatch(
            r"[vV]?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?", version
        ):
            provenance["engineVersion"] = version
        if spec.databases:
            provenance["databases"] = {}
            for name in spec.databases:
                database = payload.get(name)
                if not isinstance(database, dict):
                    continue
                values = {}
                if type(database.get("Version")) is int and database["Version"] >= 0:
                    values["schemaVersion"] = database["Version"]
                for key in ("UpdatedAt", "NextUpdate", "DownloadedAt"):
                    value = database.get(key)
                    if isinstance(value, str) and re.fullmatch(
                        r"\d{4}-\d{2}-\d{2}T[0-9:.+Z-]{8,40}", value
                    ):
                        values[key[0].lower() + key[1:]] = value
                if values:
                    provenance["databases"][name] = values
    except (ValueError, TypeError):
        pass
    return provenance


def external_scans(
    files: dict[str, bytes], requested: list[str], *, runner=run_engine, which=shutil.which
) -> tuple[list, list]:
    findings, statuses = [], []
    for engine, spec in ENGINES.items():
        status = {
            "id": engine,
            "categories": list(spec.categories),
            "status": "not_requested",
            "findings": 0,
            "detail": "Available but not requested; opt-in may download rules or vulnerability databases.",
        }
        status.update(spec.idle)
        profile = None
        if spec.applies is not None:
            profile, fields, not_applicable = spec.applies(files)
            if not_applicable:
                status.update(status="not_applicable", detail=not_applicable)
                statuses.append(status)
                continue
            status.update(fields)
        if not find_program(spec.executable, which):
            status.update(
                status="unavailable",
                detail=f"{spec.executable} is not installed; its detection coverage was not evaluated.{spec.install_hint}",
            )
        elif engine in requested:
            try:
                # Engines see only the bounded captured text snapshot, never repository hooks/config outside it.
                with tempfile.TemporaryDirectory(prefix="threatlint-security-scan-") as directory:
                    for name, data in files.items():
                        target = Path(directory) / name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                    # Injected runners may take two arguments; only engines with applies get a profile.
                    completed = (
                        runner(engine, directory)
                        if spec.applies is None
                        else runner(engine, directory, profile)
                    )
                    if completed.returncode != 0:
                        raise ScannerError("Engine exited unsuccessfully")
                    try:
                        payload = json.loads(completed.stdout)
                    except RecursionError:
                        # Untrusted output nested deeper than the parser can recurse is invalid output.
                        raise ScannerError("Engine returned JSON nested too deeply") from None
                    if not isinstance(payload, dict):
                        raise ScannerError("Engine returned an invalid object")
                    try:
                        normalized, excepted = spec.normalize(payload, directory, files)
                    except (AttributeError, ArithmeticError):
                        # Untrusted output whose findings are not the objects the normaliser reads (a str
                        # or list where an object belongs), or whose line is not a finite number (1e999 and
                        # Infinity parse to inf, which int() refuses), fails like any other invalid output.
                        raise ScannerError("Engine returned invalid findings") from None
                    findings.extend(normalized)
                    partial = (spec.reports_errors and bool(payload.get("errors"))) or len(
                        normalized
                    ) >= MAX_FINDINGS
                    status.update(
                        status="partial" if partial else "completed",
                        findings=len(normalized),
                        detail="Engine reported incomplete coverage."
                        if partial
                        else "Scanned the bounded text snapshot; engine matches require review.",
                    )
                    # The fallback serves only injected runners: every adapter sets provenance.
                    # Semgrep's version is in its scan output; the others' comes from a version
                    # call the runner did not make, so it is recorded as unknown. A new engine
                    # whose scan output carries its version adds its name to this comparison
                    # (CONTRIBUTING, "Add a scanner engine"); it is not a spec flag on purpose.
                    status["provenance"] = getattr(
                        completed,
                        "provenance",
                        engine_provenance(
                            engine, completed.stdout if engine == "semgrep" else "{}"
                        ),
                    )
                    if excepted is not None:
                        status["provenance"]["reviewedExceptions"] = excepted
                    if spec.finish is not None:
                        status.update(spec.finish(status["provenance"], profile))
            except EngineUnavailable as exc:
                status.update(status="unavailable", detail=str(exc))
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                # stderr may contain credentials or source; report only the failure class.
                status.update(
                    status="failed",
                    detail="Engine failed or returned invalid output; no clean result is claimed.",
                )
        statuses.append(status)
    return findings, statuses
