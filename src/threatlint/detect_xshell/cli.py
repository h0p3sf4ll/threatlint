"""`threatlint detect-xshell` (aliases `detect-2shell`, `detect-4shell`): find *-2Shell and *-4Shell exposure in one repo or a fleet."""

from __future__ import annotations

import json
import os
import sys

from . import metrics
from .fleet import FleetError, collect_fleet, run_fleet, stderr_progress
from .report import document, markdown, target_result
from .scanner import SEVERITY_RANK, scan_path

EPILOG = (
    """examples:
  threatlint detect-xshell scan --path .
  threatlint detect-xshell scan --path . --format json --fail-on CRITICAL
  threatlint detect-xshell fleet --all
  threatlint detect-xshell fleet --all --branches all --format markdown --output xshell.md
  threatlint detect-xshell fleet --repo "my-org/*" --repo "Payments/checkout-web" --branches "main,release/*"
  threatlint detect-xshell fleet --all --connection gitlab --branches default
  threatlint detect-xshell fleet --targets-file targets.json --progress
  threatlint detect-xshell fleet --all --collect-dir ./xshell-inputs   # download inputs only; no evaluation

metrics:
  """
    + metrics.NOTICE
    + "\n"
)


def add_detect_xshell_parser(sub) -> None:
    import argparse  # noqa: PLC0415

    parser = sub.add_parser(
        "detect-xshell",
        aliases=["detect-2shell", "detect-4shell"],
        help="Find *-2Shell (React2Shell, Next.js) and *-4Shell (Log4Shell, Spring4Shell, Text4Shell) exposure "
        "in one repo or across every connected SCM",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    actions = parser.add_subparsers(dest="action", required=True)

    scan = actions.add_parser("scan", help="Scan a local checkout")
    scan.add_argument(
        "--path", default=".", help="Repository directory (default: current directory)"
    )
    _output_args(scan)

    fleet = actions.add_parser(
        "fleet",
        help="Scan repositories and branches through GitHub / Azure DevOps / Bitbucket / GitLab APIs (no clone)",
    )
    which = fleet.add_mutually_exclusive_group(required=True)
    which.add_argument(
        "--targets-file",
        metavar="FILE",
        help="JSON selection (connections, repositories, branches)",
    )
    which.add_argument(
        "--all", action="store_true", help="Every repository every available credential can read"
    )
    which.add_argument(
        "--repo",
        action="append",
        metavar="PATTERN",
        help="owner/name, project/repo or GitLab group/project; wildcards allowed; repeatable",
    )
    fleet.add_argument(
        "--branches",
        default="default",
        help='"default" (default), "all", or comma-separated names/patterns',
    )
    fleet.add_argument(
        "--connection",
        default="*",
        help="Limit --all/--repo to one credential id or provider (github, azure-devops, bitbucket, bitbucket-server, gitlab)",
    )
    fleet.add_argument("--max-repositories", type=int, default=0)
    fleet.add_argument("--workers", type=int, default=4, help="Parallel targets (1-16)")
    fleet.add_argument(
        "--progress", action="store_true", help="Write NDJSON progress events to stderr"
    )
    fleet.add_argument(
        "--collect-dir",
        metavar="DIR",
        help="Only download manifests, lockfiles and runtime version files into DIR (one folder per "
        "repository branch, plus index.json) for a model-driven review; nothing is evaluated",
    )
    _output_args(fleet)
    parser.set_defaults(integration_handler=cmd_detect_xshell)


def _output_args(parser) -> None:
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--output", metavar="FILE", help="Write the report here instead of stdout")
    parser.add_argument(
        "--fail-on",
        type=str.upper,
        choices=tuple(SEVERITY_RANK),
        metavar="SEVERITY",
        help="Exit 3 when a CONFIRMED/PLAUSIBLE finding at or above this severity exists",
    )


def _targets_from_args(args) -> dict:
    if args.targets_file:
        with open(args.targets_file, encoding="utf-8") as handle:
            return json.load(handle)
    branches = args.branches.strip()
    if branches not in ("default", "all"):
        branches = [b.strip() for b in branches.split(",") if b.strip()]
    data = {
        "connections": [
            {
                "connection": args.connection,
                "repositories": "all" if args.all else args.repo,
                "branches": branches,
            }
        ]
    }
    if args.max_repositories:
        data["maxRepositories"] = args.max_repositories
    return data


def cmd_detect_xshell(args) -> int:
    try:
        if args.action == "scan":
            path = os.path.abspath(args.path)
            doc = document(
                [target_result(scan_path(path), repository=os.path.basename(path))],
                scope=os.path.basename(path),
            )
        elif args.collect_dir:
            index = collect_fleet(
                _targets_from_args(args),
                args.collect_dir,
                workers=args.workers,
                progress=stderr_progress if args.progress else None,
            )
        else:
            doc = run_fleet(
                _targets_from_args(args),
                workers=args.workers,
                progress=stderr_progress if args.progress else None,
            )
    except (FleetError, ValueError, OSError) as exc:
        print(
            json.dumps({"error": str(exc)}) if args.format == "json" else f"detect-xshell: {exc}",
            file=sys.stderr,
        )
        return 1
    except Exception as exc:  # noqa: BLE001 - the Workbench never shows tracebacks, so name the failure
        message = f"unexpected {type(exc).__name__}: {exc}"[:300]
        print(
            json.dumps({"error": message})
            if args.format == "json"
            else f"detect-xshell: {message}",
            file=sys.stderr,
        )
        return 1
    if args.action == "fleet" and args.collect_dir:
        # Collection only: nothing was evaluated, so no findings, metrics or --fail-on gate apply.
        text = json.dumps(index, indent=2)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(text)
        else:
            sys.stdout.write(text + "\n")
        summary = index["summary"]
        print(
            f"detect-xshell: collected {summary['files']} file(s) from {summary['collected']} of "
            f"{summary['targets']} repository branches ({summary['errors']} errors) -> {args.collect_dir}",
            file=sys.stderr,
        )
        return 0
    metrics.record(doc, mode=args.action)
    text = json.dumps(doc, indent=2) if args.format == "json" else markdown(doc)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text)
        summary = doc["summary"]
        print(
            f"detect-xshell: {summary['vulnerable']} vulnerable / {summary['scanned']} scanned "
            f"({summary['errors']} errors) -> {args.output}",
            file=sys.stderr,
        )
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(
            SEVERITY_RANK[f["severity"]] >= threshold and f["confidence"] != "THEORETICAL"
            for r in doc["results"]
            for f in r["findings"]
        ):
            # Exit 3: CI pipelines fail on it (docs/ci-templates.md#exit-codes).
            return 3
    return 0
