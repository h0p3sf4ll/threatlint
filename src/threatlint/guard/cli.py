"""Guard CLI and post-tool hook adapters."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from . import scanning
from .models import SEVERITIES, Finding, _rank
from .rules import RULES
from .scanning import scan_paths
from .output import failing, to_json, to_sarif, to_text


HOOK_BLOCKING_SEVERITY = "medium"
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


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
    """The names git has staged (added, copied, modified, renamed or changed in type), each from the repository root."""
    # diff.relative=true would print names relative to the working folder, and only those beneath it. The option
    # goes before the command so that every git version accepts it (--no-relative needs git 2.28).
    listing = _git(
        [
            "-c",
            "diff.relative=false",
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMRT",
            "-z",
        ],
        cwd,
    )
    return [name for name in listing.split("\0") if name]


def _repository_root(cwd: str | None = None) -> str:
    """The repository's top-level folder, as a path this Python can open.

    A git built for another path style (MSYS2 or Cygwin git under a native Windows Python) prints a top level such
    as /c/Users/... that cannot be opened here. The relative way up from the working folder means the same in every
    git build, so it is used whenever the printed top level is not a full path to a folder here.
    """
    top = _git(["rev-parse", "--show-toplevel"], cwd).rstrip("\r\n")
    # Trusted only as a complete path. Windows takes one without a drive or share (/c/Users/...) from the current
    # drive and a drive-relative one (C:name) from the working folder, where either may name some other folder.
    complete = os.path.isabs(top) and (os.name != "nt" or bool(os.path.splitdrive(top)[0]))
    if complete and os.path.isdir(top):
        return top
    up = _git(["rev-parse", "--show-cdup"], cwd).rstrip("\r\n")
    return os.path.abspath(os.path.join(cwd or os.curdir, up))


def _staged_paths(names: list[str], root: str) -> list[str]:
    """Each staged name as a path the scan can open from the working folder.

    Git lists names from the repository root wherever the command runs, so anywhere else each name is joined to it.
    """
    if os.path.samefile(root, os.curdir):
        return names
    return [os.path.join(root, name) for name in names]


def _printable(path: object) -> str:
    """A path as a message may show it: a control character in a file name is replaced, never sent to a terminal."""
    return _CONTROL_CHARACTERS.sub("?", str(path))


def _staged_blob(name: str, root: str) -> bytes | None:
    """The content git staged for ``name`` when it is a regular file of a scannable size, else None.

    A staged link (mode 120000) or embedded repository (160000) has no content to scan. An answer from git that
    cannot be read raises OSError, ValueError or CalledProcessError.
    """
    listing = _git(["ls-files", "--stage", "-z", "--", f":(top,literal){name}"], root)
    for entry in filter(None, listing.split("\0")):
        fields, _, listed = entry.partition("\t")
        mode, object_id, stage = fields.split(" ")
        if listed == name and stage == "0" and mode in ("100644", "100755"):
            if int(_git(["cat-file", "-s", object_id], root)) > scanning.MAX_FILE_BYTES:
                return None
            # Bytes, not _git's text: the caller decodes them as a working-tree file is decoded.
            return subprocess.run(
                ["git", "cat-file", "blob", object_id], cwd=root, capture_output=True, check=True
            ).stdout
    return None


def _scan_staged_blobs(entries: list[tuple[str, str]], root: str) -> list[Finding]:
    """Findings in the content git staged for each (name, path) pair, reported under the path."""
    findings: list[Finding] = []
    for name, path in entries:
        shown = Path(path)
        if not scanning._scannable(shown):
            continue
        try:
            blob = _staged_blob(name, root)
        except (OSError, ValueError, subprocess.CalledProcessError):
            # This file is certainly part of the commit, so say that it went unread.
            print(
                f"threatlint guard: could not read the staged content of {_printable(shown)}; "
                "it was not scanned",
                file=sys.stderr,
            )
            continue
        if blob is not None:
            findings.extend(scanning.scan_text(blob.decode("utf-8", errors="replace"), str(shown)))
    return findings


def _scan_staged() -> list[Finding] | None:
    """Findings in the files git has staged, or None when git finds no repository here.

    - Names come from git with diff.relative off, so each one is relative to the repository root.
    - Away from the root each name is joined to it, so the staged file is read and not a namesake here.
    - A name that is a file inside the repository is read where it is: the working tree, not the index
      (docs/ide.md).
    - Any other name is not read from the working tree: the file is gone, the name is a folder now, or its path
      leads outside the repository (through a Windows junction, or a folder since swapped for a link). When git
      staged a regular file for it, that staged content is scanned under the same path; a staged link or
      embedded repository has none. If git cannot produce the content, the path is named on standard error.
    - Nothing staged falls back to scanning the current directory (docs/ide.md).
    """
    try:
        root = _repository_root()
        names = staged_files()
        staged = _staged_paths(names, root)
    except (OSError, subprocess.CalledProcessError):
        return None
    if not staged:
        return scan_paths(["."], root=root)
    bounds = scanning._RootBounds(Path(root))
    readable: list[str] = []
    staged_only: list[tuple[str, str]] = []
    for name, path in zip(names, staged):
        if os.path.isfile(path) and bounds.contains(path):
            readable.append(path)
        else:
            staged_only.append((name, path))
    return scan_paths(readable, root=root) + _scan_staged_blobs(staged_only, root)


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
    if args.staged:
        findings = _scan_staged()
        if findings is None:
            print("threatlint guard: --staged requires a git repository", file=sys.stderr)
            # Exit 2: --staged outside a git repository (2 is also the hook's findings code and
            # argparse's usage code; docs/ci-templates.md#exit-codes).
            return 2
    else:
        # Names given on the command line are read as named, wherever they point.
        findings = scan_paths(list(args.paths) or ["."])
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
