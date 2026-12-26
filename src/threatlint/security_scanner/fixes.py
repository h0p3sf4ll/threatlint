"""A tiny deterministic edit allowlist, bound to the reviewed snapshot.

No model output or user-supplied replacement text is executed. Validation parses
Python without importing the repository. Unknown fixes remain advisory.
"""

from __future__ import annotations

import ast
import hashlib
import os
import stat
import secrets
from pathlib import Path

from .snapshot import ScannerError, safe_file, snapshot, content_digest
from .normalize import redacted
from .source_edits import RULES, replacement

PROTECTED = {".git", ".github", ".gitlab", ".circleci", ".codex", ".claude", ".agents"}
UNSUPPORTED_APPLY = "Safe directory-relative replacement is unavailable on this platform; apply the reviewed diff manually and scan again. No files were changed."


def supports_safe_replacement() -> bool:
    """Require every filesystem primitive used by the anchored writer."""
    return (
        all(function in os.supports_dir_fd for function in (os.open, os.rename, os.stat, os.unlink))
        and os.stat in os.supports_follow_symlinks
        and all(hasattr(os, name) for name in ("O_NOFOLLOW", "O_DIRECTORY", "fchmod"))
    )


def _require_safe_replacement() -> None:
    if not supports_safe_replacement():
        raise ScannerError(UNSUPPORTED_APPLY)


def protected(path: str) -> bool:
    parts = path.lower().split("/")
    return (
        any(
            part in PROTECTED
            or part.startswith(".env")
            or any(word in part for word in ("secret", "credential"))
            for part in parts
        )
        or parts[-1] in {"agents.md", "jenkinsfile"}
        or Path(path).suffix.lower() in {".pem", ".key", ".p12", ".pfx"}
    )


def _replacement(item: dict, files: dict[str, bytes]) -> tuple[bytes, bytes] | None:
    path = item.get("path", "")
    if (
        item.get("source") != "guard"
        or item.get("ruleId") not in RULES
        or not path.endswith(".py")
        or protected(path)
    ):
        return None
    before = files.get(path)
    if before is None:
        return None
    module = {"TL-PY-YAML": "yaml", "TL-TLS-VERIFY-OFF": "requests"}.get(item.get("ruleId"))
    if module and any(
        Path(name).name == module + ".py" or module in Path(name).parts[:-1] for name in files
    ):
        return None  # A local module/package may shadow the library whose API we recognize.
    try:
        text = before.decode("utf-8")
        lines = text.splitlines(keepends=True)
        index = int(item.get("line", 0)) - 1
        if not 0 <= index < len(lines):
            return None
        if redacted(lines[index].rstrip("\r\n")) != lines[index].rstrip("\r\n"):
            return None  # Never send a secret-bearing edit to a browser, artifact, or suggestion.
        changed = replacement(text, item["ruleId"], index + 1)
        if changed is None:
            return None
        after = changed.encode("utf-8")
        ast.parse(after.decode("utf-8"))
        return before, after
    except (ValueError, UnicodeError, SyntaxError):
        return None


def eligible(item: dict, files: dict[str, bytes]) -> bool:
    return _replacement(item, files) is not None


def _scanned_files(report: dict) -> dict[str, bytes]:
    """The files a report describes; a repository that changed since the scan is refused."""
    binding = report.get("binding", {})
    current, files, _coverage = snapshot(binding.get("repository", ""))
    if current != binding:
        raise ScannerError(
            "Repository, branch, commit, or current content changed; scan again before proposing a fix"
        )
    return files


def _plan(binding: dict, item: dict, edit: tuple[bytes, bytes]) -> dict:
    before, after = edit
    line = item["line"]
    can_apply = supports_safe_replacement()
    return {
        "schemaVersion": 1,
        "binding": binding,
        "findingId": item["id"],
        "ruleId": item["ruleId"],
        "path": item["path"],
        "line": line,
        "beforeSha256": hashlib.sha256(before).hexdigest(),
        "afterSha256": hashlib.sha256(after).hexdigest(),
        "before": before.decode("utf-8").splitlines()[line - 1],
        "after": after.decode("utf-8").splitlines()[line - 1],
        "description": RULES[item["ruleId"]],
        "validation": "Python syntax parsing and a fresh baseline security scan; application tests are not run.",
        "status": "proposed",
        "requiresReview": True,
        "canApply": can_apply,
        "applyUnavailableReason": "" if can_apply else UNSUPPORTED_APPLY,
    }


def propose_fix(report: dict, finding_id: str) -> dict:
    files = _scanned_files(report)
    item = next((item for item in report.get("findings", []) if item["id"] == finding_id), None)
    edit = _replacement(item or {}, files)
    if not edit:
        raise ScannerError(
            "This finding has no eligible deterministic fix; follow the advisory recommendation"
        )
    return _plan(report["binding"], item, edit)


def propose_fixes(report: dict) -> list[dict]:
    """One proposal for each eligible finding, in report order; each is made against the scanned file."""
    files = _scanned_files(report)
    items = {item["id"]: item for item in report.get("findings", [])}
    edits = ((item, _replacement(item, files)) for item in items.values())
    return [_plan(report["binding"], item, edit) for item, edit in edits if edit]


def _replace(root: Path, relative: str, data: bytes, expected: bytes) -> None:
    # Anchor traversal and replacement to open directories; parent symlink swaps
    # cannot redirect the write outside the reviewed checkout.
    _require_safe_replacement()
    safe_file(root, relative)
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temporary = ".threatlint-fix-" + secrets.token_hex(12)
    name = relative.split("/")[-1]
    try:
        for part in relative.split("/")[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        original = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=descriptor)
        with os.fdopen(original, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or stream.read(len(expected) + 1) != expected:
                raise ScannerError("File changed during validation; nothing was overwritten")
        output = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            stat.S_IMODE(metadata.st_mode),
            dir_fd=descriptor,
        )
        with os.fdopen(output, "wb") as stream:
            os.fchmod(stream.fileno(), stat.S_IMODE(metadata.st_mode))
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        current = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        if (current.st_dev, current.st_ino, current.st_mtime_ns, current.st_size) != (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mtime_ns,
            metadata.st_size,
        ):
            raise ScannerError("File changed before replacement")
        os.replace(temporary, name, src_dir_fd=descriptor, dst_dir_fd=descriptor)
    finally:
        try:
            os.unlink(temporary, dir_fd=descriptor)
        except FileNotFoundError:
            pass
        os.close(descriptor)


def _auto_rules(policy: dict | None) -> list[str]:
    """The rules a policy authorizes without per-edit approval; one unknown rule voids them all."""
    policy = policy or {}
    rules = policy.get("rules", [])
    valid = (
        policy.get("autoApply") is True
        and isinstance(rules, list)
        and all(isinstance(rule, str) and rule in RULES for rule in rules)
    )
    return rules if valid else []


def _write_and_validate(
    binding: dict,
    files: dict[str, bytes],
    edits: dict[str, bytes],
    finding_ids: set[str],
    scan,
) -> dict:
    """Write every edited file, rescan once, and restore them all unless the rescan validates them."""
    repository = binding["repository"]
    root = Path(repository).resolve()
    try:
        for path, after in edits.items():
            _replace(root, path, after, files[path])
        rescanned = scan(repository)
        expected_binding = {**binding, "contentDigest": content_digest({**files, **edits})}
        final_binding, _final_files, _coverage = snapshot(repository)
        if rescanned.get("binding") != expected_binding or final_binding != expected_binding:
            raise ScannerError("Repository changed during fix validation")
        engine = next(
            (engine for engine in rescanned.get("engines", []) if engine.get("id") == "baseline"),
            {},
        )
        if (
            rescanned.get("status") not in {"completed", "partial"}
            or engine.get("status") != "completed"
            or rescanned.get("coverage", {}).get("findingLimitReached")
        ):
            raise ScannerError("Baseline rescan did not complete within its finding budget")
        if any(item["id"] in finding_ids for item in rescanned.get("findings", [])):
            raise ScannerError("The finding remains after the edit")
    except BaseException:
        conflict = False
        for path, after in edits.items():
            # One file that cannot be restored must not leave the others edited.
            try:
                current = safe_file(root, path).read_bytes()
                if current == after:
                    _replace(root, path, files[path], after)
                elif current != files[path]:
                    conflict = True
            except (ScannerError, OSError):
                conflict = True
        if conflict:
            raise ScannerError(
                "Fix validation was interrupted and the file changed concurrently; inspect it and rescan"
            ) from None
        restored = "file was" if len(edits) == 1 else "files were"
        raise ScannerError(
            f"Rescan did not validate the correction; the original {restored} restored"
        ) from None
    return {
        "validation": {
            "syntax": "passed",
            "baselineRescan": "passed",
            "applicationTests": "not_run",
        },
        "scan": rescanned,
    }


def apply_fix(plan: dict, *, confirm=False, policy=None, scan=None) -> dict:
    from .scan import scan_repository

    auto = plan.get("ruleId") in _auto_rules(policy)
    if confirm is not True and not auto:
        raise ScannerError(
            "Review and explicitly confirm this fix, or opt in to its specific auto-apply rule"
        )
    # Capability denial is advisory, not a failed rescan or an asserted rollback.
    # Check before any write and retain the independent gate in the writer itself.
    _require_safe_replacement()
    repository = plan.get("binding", {}).get("repository", "")
    report = scan_repository(repository)
    canonical = propose_fix(report, plan.get("findingId", ""))
    # Compare every signed-by-construction field; the browser cannot supply arbitrary edits.
    if any(plan.get(key) != canonical[key] for key in canonical):
        raise ScannerError("Fix plan is stale or modified; generate a new proposal")
    path, finding_id = canonical["path"], canonical["findingId"]
    safe_file(Path(repository).resolve(), path)
    files = _scanned_files(report)
    item = next(item for item in report["findings"] if item["id"] == finding_id)
    _before, after = _replacement(item, files)
    return {
        "status": "applied",
        "path": path,
        "findingId": finding_id,
        **_write_and_validate(
            canonical["binding"], files, {path: after}, {finding_id}, scan or scan_repository
        ),
        "reviewRequiredBeforeMerge": True,
        "autoApplied": auto and confirm is not True,
    }


def apply_fixes(plans: list[dict], *, confirm=False, policy=None, scan=None) -> dict:
    """Apply the authorized proposals of one scan together, with one rescan for all of them.

    A proposal that is not authorized, or whose edit would leave its finding, is skipped with a
    reason. A rescan that does not validate the rest restores every file.
    """
    from .baseline import baseline
    from .scan import scan_repository

    rules = _auto_rules(policy)
    if confirm is not True and not rules:
        raise ScannerError(
            "Review and explicitly confirm these fixes, or opt in to a specific auto-apply rule"
        )
    if not plans:
        raise ScannerError("There is no proposal to apply")
    _require_safe_replacement()
    repository = plans[0].get("binding", {}).get("repository", "")
    report = scan_repository(repository)
    canonical = {plan["findingId"]: plan for plan in propose_fixes(report)}
    if any(plan != canonical.get(plan.get("findingId")) for plan in plans):
        raise ScannerError("Fix plan is stale or modified; generate a new proposal")
    files = _scanned_files(report)
    items = {item["id"]: item for item in report["findings"]}
    edits, applied, skipped = {}, [], []
    for finding_id in dict.fromkeys(plan["findingId"] for plan in plans):
        item = items[finding_id]
        entry = {"findingId": finding_id, **{key: item[key] for key in ("ruleId", "path", "line")}}
        if confirm is not True and item["ruleId"] not in rules:
            skipped.append({**entry, "reason": "Its rule was not authorized"})
            continue
        # An earlier edit to the same file is kept: every edit changes only its own line.
        edit = _replacement(item, {**files, **edits})
        if not edit or any(
            found["id"] == finding_id for found in baseline({item["path"]: edit[1]})
        ):
            skipped.append({**entry, "reason": "The edit does not clear the finding"})
            continue
        safe_file(Path(repository).resolve(), item["path"])
        edits[item["path"]] = edit[1]
        applied.append(entry)
    outcome = {"scan": report}
    if applied:
        outcome = _write_and_validate(
            report["binding"],
            files,
            edits,
            {entry["findingId"] for entry in applied},
            scan or scan_repository,
        )
    return {
        "status": "applied" if applied else "unchanged",
        "applied": applied,
        "skipped": skipped,
        **outcome,
        "reviewRequiredBeforeMerge": True,
        "autoApplied": bool(applied) and confirm is not True,
    }
