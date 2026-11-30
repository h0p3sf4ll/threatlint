"""Guard CLI and post-tool hook adapters."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from .models import SEVERITIES, _rank
from .rules import RULES
from .scanning import scan_paths
from .output import failing, to_json, to_sarif, to_text


HOOK_BLOCKING_SEVERITY = "medium"


def _git(arguments: list[str], cwd: str | None) -> str:
    # Git prints names in UTF-8 on every platform, so the locale's encoding (cp1252 on Windows) would garble or
    # reject them; surrogateescape keeps other POSIX bytes as os.fsdecode does.
    result = subprocess.run(
        ["git", *arguments],
        cwd=cwd,
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        check=True,
    )
    return result.stdout


def staged_files(cwd: str | None = None) -> list[str]:
    """The names git has staged (added, copied, modified or renamed), each from the repository root."""
    listing = _git(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], cwd)
    return [name for name in listing.split("\0") if name]


def _repository_root(cwd: str | None = None) -> str:
    return _git(["rev-parse", "--show-toplevel"], cwd).rstrip("\r\n")


def _staged_paths(names: list[str], root: str) -> list[str]:
    """Each staged name as a path the scan can open from the working folder.

    Git lists names from the repository root wherever the command runs, so anywhere else each name is joined to it.
    """
    if os.path.samefile(root, os.curdir):
        return names
    return [os.path.join(root, name) for name in names]


def run_hook(stdin_text: str) -> int:
    """Claude Code PostToolUse hook: exit 2 with findings on stderr so the model fixes them."""
    try:
        payload = json.loads(stdin_text or "{}")
    except json.JSONDecodeError:
        return 0
    tool_input = payload.get("tool_input") or {}
    paths = [
        p
        for p in [tool_input.get("file_path"), tool_input.get("notebook_path")]
        if isinstance(p, str)
    ]
    findings = scan_paths(paths) if paths else []
    blocking = [f for f in findings if _rank(f.severity) >= _rank(HOOK_BLOCKING_SEVERITY)]
    if not blocking:
        return 0
    sys.stderr.write(
        "threatlint guard found insecure patterns in the code you just wrote. "
        "Rewrite them using the secure alternative (or add a justified "
        "`threatlint-ignore: RULE-ID reason` comment if it is a verified false positive):\n"
        + to_text(blocking)
        + "\n"
    )
    return 2


def cmd_guard(args) -> int:
    if getattr(args, "hook", False):
        return run_hook(sys.stdin.read())
    if args.list_rules:
        for rule in RULES:
            print(f"{rule.id:30} {rule.severity:8} {rule.cwe:8} {rule.message}")
        return 0
    paths = list(args.paths) or ["."]
    root = None
    if args.staged:
        try:
            # Git stores a link, not what it points to: a staged name that resolves outside the repository is not
            # what is being committed, so it is not read. Names given on the command line are read as named.
            root = _repository_root()
            staged = _staged_paths(staged_files(), root)
        except (OSError, subprocess.CalledProcessError):
            print("threatlint guard: --staged requires a git repository", file=sys.stderr)
            return 2
        # Git stages files and links, never folders: a staged name that is a folder here is a link to one or an
        # embedded repository, and none of its files is part of the commit. Only an empty staged selection falls
        # back to the current directory (docs/ide.md).
        paths = [path for path in staged if not os.path.isdir(path)] if staged else ["."]
    findings = scan_paths(paths, root=root)
    rendered = {"text": to_text, "json": to_json, "sarif": to_sarif}[args.format](findings)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 1 if failing(findings, args.fail_on) else 0


def add_guard_parser(sub) -> None:
    p = sub.add_parser(
        "guard", help="Fast local secure-coding checks for IDE, AI-assistant hooks, and pre-commit"
    )
    p.add_argument("paths", nargs="*", help="Files or directories (default: current directory)")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument(
        "--fail-on",
        choices=list(SEVERITIES) + ["none"],
        default="high",
        help="Exit 1 when any finding is at or above this severity (default: high)",
    )
    p.add_argument("--staged", action="store_true", help="Scan only files staged in git")
    p.add_argument(
        "--hook",
        action="store_true",
        help="Claude Code PostToolUse hook mode (reads hook JSON on stdin)",
    )
    p.add_argument("--list-rules", action="store_true", help="List rules and exit")
    p.add_argument("-o", "--output", metavar="FILE", help="Write output to FILE")
