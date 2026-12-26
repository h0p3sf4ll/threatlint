#!/usr/bin/env python3
"""Trusted workflow-only deterministic fixes and draft PR; never interprets issue comments.

One finding ID fixes that finding. Without an ID, every eligible finding at the commit is fixed.
"""

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

MAX_ROWS = 50  # keeps the draft PR text under GitHub's length limit


def run(args, *, cwd, env=None):
    result = subprocess.run(
        args, cwd=cwd, env=env, capture_output=True, text=True, timeout=60, check=False, shell=False
    )
    if result.returncode:
        raise ValueError(
            f"{args[0]} operation failed; inspect the workflow step without exposing credentials"
        )
    return result.stdout.strip()


def table(entries, column="", text=None):
    """A Markdown table of findings; `text` fills an optional last column."""
    from threatlint.security_scanner.github import code_cell

    headings = ["Finding ID", "Rule", "Location"] + ([column] if column else [])
    lines = ["| " + " | ".join(headings) + " |", "| " + " | ".join("---" for _ in headings) + " |"]
    for entry in entries[:MAX_ROWS]:
        cells = [entry["findingId"], entry["ruleId"], f"{entry['path']}:{entry['line']}"]
        cells += [text(entry)] if column else []
        lines.append("| " + " | ".join(map(code_cell, cells)) + " |")
    if len(entries) > MAX_ROWS:
        lines += ["", f"Showing {MAX_ROWS} of {len(entries)}; the evidence artifact has the rest."]
    return "\n".join(lines) + "\n"


def summarize(text):
    """Add to the run's summary page, where the finding IDs can be copied from."""
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8", newline="\n") as handle:
            handle.write(text + "\n")


def main(argv=None):
    from threatlint.security_scanner.scan import scan_repository
    from threatlint.security_scanner.fixes import (
        RULES,
        apply_fix,
        apply_fixes,
        propose_fix,
        propose_fixes,
    )
    from threatlint.security_scanner.snapshot import git

    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--base-branch", required=True)
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument(
        "--finding-id", default="", help="Fix only this finding; empty fixes every eligible one"
    )
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument(
        "--auto-apply-debug",
        action="store_true",
        help="Compatibility option: explicitly authorize only the DEBUG correction",
    )
    parser.add_argument(
        "--auto-apply-rule",
        action="append",
        choices=tuple(RULES),
        default=[],
        help="Explicitly authorize this supported rule without per-edit approval",
    )
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[a-f0-9]{40,64}", args.expected_sha):
        raise ValueError("Expected head must be a full commit SHA")
    # Only an empty ID means every finding: a mistyped one is refused, never widened.
    if args.finding_id and not re.fullmatch(r"[a-f0-9]{24}", args.finding_id):
        raise ValueError("Use the exact normalized finding ID from the scanner artifact")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository):
        raise ValueError("Invalid repository")
    root = Path(args.repo).resolve()
    run(["git", "check-ref-format", "--branch", args.base_branch], cwd=root)
    head = git(root, "rev-parse", "HEAD")
    if head != args.expected_sha:
        raise ValueError(
            f"Branch head changed, or the SHA is from another branch: {args.base_branch} is at {head}. "
            "Enter the branch the SHA belongs to, or scan the new revision and review a fresh proposal"
        )
    if git(root, "status", "--porcelain"):
        raise ValueError("CI remediation requires a clean checkout")
    output = Path(args.output_dir).resolve()
    if output == root or root in output.parents:
        raise ValueError("Evidence output must be outside the target checkout")
    output.mkdir(parents=True, exist_ok=True)
    report = scan_repository(str(root))
    eligible = propose_fixes(report)
    # Both are written before the ID is looked up, so a wrong ID still shows the right ones.
    (output / "proposals.json").write_text(
        json.dumps({"binding": report["binding"], "proposals": eligible}, indent=2),
        encoding="utf-8",
    )
    summarize(
        f"## Eligible fixes at `{args.expected_sha}`\n\n"
        + (
            table(eligible, "Proposed line", lambda plan: plan["after"].strip())
            + "\nRun the workflow again with one of these IDs, or leave the ID blank for all of them."
            if eligible
            else "No finding at this commit has an eligible deterministic fix."
        )
        + "\n"
    )
    plans = eligible
    if args.finding_id:
        plans = [propose_fix(report, args.finding_id)]
        (output / "proposal.json").write_text(json.dumps(plans[0], indent=2), encoding="utf-8")
    if not plans:
        print("::notice::No finding at this commit has an eligible deterministic fix.")
        return 0
    rules = list(
        dict.fromkeys(
            args.auto_apply_rule + (["TL-DEBUG-ENABLED"] if args.auto_apply_debug else [])
        )
    )
    if not args.apply and not rules:
        return 0
    policy = {"autoApply": True, "rules": rules} if rules else None
    if args.finding_id:
        result = apply_fix(plans[0], confirm=args.apply, policy=policy)
        applied, skipped = plans, []
    else:
        result = apply_fixes(plans, confirm=args.apply, policy=policy)
        applied, skipped = result["applied"], result["skipped"]
    (output / "rescan.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    left = ""
    if skipped:
        left = "\n## Not fixed\n\n" + table(skipped, "Reason", lambda entry: entry["reason"])
        summarize(left)
    if not applied:
        print("::warning::No eligible fix was applied; the run summary gives the reasons.")
        return 0
    # Only the validated paths may enter the commit. No `git add -A` or project test hooks.
    paths = sorted({entry["path"] for entry in applied})

    def require_only_validated(*staged):
        changed = run(["git", "diff", *staged, "--name-only", "-z"], cwd=root).split("\0")
        if sorted(filter(None, changed)) != paths:
            raise ValueError("Unexpected changed paths; refusing to commit")

    require_only_validated()
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if not run_id.isdigit():
        raise ValueError("This publication path requires a trusted GitHub workflow run")
    branch = "security-fix/" + run_id
    run(["git", "-c", "core.hooksPath=/dev/null", "checkout", "-b", branch], cwd=root)
    # Literal: a file may be named like a pathspec, such as ":(exclude)app.py".
    run(["git", "--literal-pathspecs", "add", "--", *paths], cwd=root)
    require_only_validated("--cached")
    correction = (
        applied[0]["ruleId"] + " correction"
        if len(applied) == 1
        else f"{len(applied)} security scanner corrections"
    )
    run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "user.name=github-actions[bot]",
            "-c",
            "user.email=41898282+github-actions[bot]@users.noreply.github.com",
            "commit",
            "-m",
            "fix(security): apply reviewed " + correction,
        ],
        cwd=root,
    )
    # GitHub authentication is configured only for the trusted git client, never repository code.
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+", server):
        raise ValueError("Invalid GitHub server")
    git_env = dict(
        os.environ,
        GIT_CONFIG_COUNT="2",
        GIT_CONFIG_KEY_0="credential.helper",
        GIT_CONFIG_VALUE_0="",
        GIT_CONFIG_KEY_1="credential.helper",
        GIT_CONFIG_VALUE_1="!gh auth git-credential",
    )
    remote_head = run(
        [
            "git",
            "ls-remote",
            server + "/" + args.repository + ".git",
            "refs/heads/" + args.base_branch,
        ],
        cwd=root,
        env=git_env,
    )
    if not remote_head or remote_head.split()[0] != args.expected_sha:
        raise ValueError("Remote base branch changed; refusing to publish a stale correction")
    run(
        ["git", "push", server + "/" + args.repository + ".git", "HEAD:refs/heads/" + branch],
        cwd=root,
        env=git_env,
    )
    body_file = output / "pull-request.md"
    body_file.write_text(
        f"This draft applies the deterministic corrections below at `{args.expected_sha}`.\n\n"
        + table(applied)
        + left
        + "\nPython syntax validation and a baseline rescan passed. "
        "Application tests were not run. Review runtime behavior and run the application checks before merging.\n",
        encoding="utf-8",
    )
    run(
        [
            "gh",
            "pr",
            "create",
            "--repo",
            args.repository,
            "--draft",
            "--base",
            args.base_branch,
            "--head",
            branch,
            "--title",
            "fix(security): apply " + correction,
            "--body-file",
            str(body_file),
        ],
        cwd=root,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
