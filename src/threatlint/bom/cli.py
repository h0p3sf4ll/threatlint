"""`threatlint bom`: collect a software (SBOM) or AI (AIBOM) bill of materials and store it anywhere on disk."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from . import ai, cyclonedx, packages, source, spdx, store
from .meta import Subject, created_at

HELP = "Collect a software (SBOM) or AI (AIBOM) bill of materials and store it anywhere on disk"
EPILOG = """examples:
  threatlint bom sbom                                    # CycloneDX SBOM of the current directory
  threatlint bom sbom --path ../payments --format spdx --output-dir ~/boms
  threatlint bom sbom --format both --output-dir /mnt/share/boms/payments
  threatlint bom aibom --path . --output ./reports/aibom.cdx.json
  threatlint bom collect --path . --output-dir ~/boms    # the SBOM and the AIBOM together
  threatlint bom sbom --output - | jq '.components | length'
  threatlint bom store --set ~/security/boms             # the default folder from now on
  threatlint bom store                                   # where documents go, and why
  threatlint bom store --clear

where documents go (the first that applies):
  --output FILE (exactly that file; "-" is standard output), --output-dir DIR, the THREATLINT_BOM_DIR
  environment variable, the folder saved with `bom store --set DIR`, the current directory.
  Folders are created when missing. A named file never replaces another: a taken name gets a -2 suffix.

what is read:
  lockfiles and manifests (npm, Yarn, pnpm, Bun, pip, Poetry, uv, PDM, Pipenv, Go, Cargo, Maven, Gradle,
  RubyGems, Composer, NuGet, SwiftPM, Dart), source and configuration text, MCP client configuration and
  model files. Nothing is installed, built or run, git is not started, and no registry is contacted.
"""

_LABELS = {"cyclonedx": "CycloneDX 1.6", "spdx": "SPDX 2.3"}


class BomError(Exception):
    """A request that cannot be carried out, said so the user can fix it."""


def add_bom_parser(sub) -> None:
    import argparse  # noqa: PLC0415

    parser = sub.add_parser(
        "bom", help=HELP, epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    actions = parser.add_subparsers(dest="action", required=True)

    sbom = actions.add_parser(
        "sbom", help="Collect a software bill of materials (CycloneDX 1.6 or SPDX 2.3 JSON)"
    )
    _subject_args(sbom)
    sbom.add_argument(
        "--format",
        choices=("cyclonedx", "spdx", "both"),
        default="cyclonedx",
        help="Document format (default: cyclonedx); both writes one file of each",
    )
    _exclude_dev(sbom)
    _destination_args(sbom)

    aibom = actions.add_parser(
        "aibom",
        help="Collect an AI bill of materials (CycloneDX 1.6 JSON): AI libraries, models, datasets, "
        "AI services, MCP servers and agent instructions",
    )
    _subject_args(aibom)
    _exclude_dev(aibom)
    _hash_limit(aibom)
    _destination_args(aibom)

    collect = actions.add_parser("collect", help="Collect the SBOM and the AIBOM into one folder")
    _subject_args(collect)
    collect.add_argument(
        "--sbom-format",
        choices=("cyclonedx", "spdx", "both"),
        default="cyclonedx",
        help="SBOM format (default: cyclonedx); the AIBOM is always CycloneDX",
    )
    _exclude_dev(collect)
    _hash_limit(collect)
    collect.add_argument(
        "--output-dir",
        metavar="DIR",
        help="Folder to write the documents into (default: THREATLINT_BOM_DIR, the saved folder, "
        "then the current directory)",
    )

    location = actions.add_parser(
        "store", help="Show, set or clear the default folder BOM documents are written to"
    )
    which = location.add_mutually_exclusive_group()
    which.add_argument(
        "--set",
        metavar="DIR",
        dest="set_dir",
        help="Save DIR (created when missing) as the default",
    )
    which.add_argument("--clear", action="store_true", help="Forget the saved default folder")
    parser.set_defaults(integration_handler=cmd_bom)


def _subject_args(parser) -> None:
    parser.add_argument(
        "--path", default=".", help="Folder to collect from (default: current directory)"
    )
    parser.add_argument(
        "--name", help="Name of the described application (default: the folder's name)"
    )


def _exclude_dev(parser) -> None:
    parser.add_argument(
        "--exclude-dev",
        action="store_true",
        help="Leave out development and test dependencies",
    )


def _hash_limit(parser) -> None:
    parser.add_argument(
        "--max-hash-mb",
        type=int,
        default=ai.DEFAULT_MAX_HASH_BYTES // (1024 * 1024),
        metavar="MB",
        help="Hash model files up to this size (default: 512); larger ones are listed unhashed",
    )


def _destination_args(parser) -> None:
    where = parser.add_mutually_exclusive_group()
    where.add_argument(
        "--output",
        metavar="FILE",
        help='Write the document to exactly this file ("-" for standard output)',
    )
    where.add_argument(
        "--output-dir",
        metavar="DIR",
        help="Folder to write a named document into (default: THREATLINT_BOM_DIR, the saved folder, "
        "then the current directory)",
    )


# ─── store ──────────────────────────────────────────────────────────────────


def _store(args) -> int:
    if args.set_dir:
        directory = store.save_directory(args.set_dir)
        print(directory)
        print(f"bom: documents will be written to {directory}", file=sys.stderr)
        if os.environ.get(store.ENV_DIRECTORY, "").strip():
            print(
                f"bom: {store.ENV_DIRECTORY} is set in this environment and takes precedence",
                file=sys.stderr,
            )
        return 0
    if args.clear:
        cleared = store.clear_directory()
        print(
            "bom: forgot the saved folder" if cleared else "bom: no folder was saved",
            file=sys.stderr,
        )
        return 0
    destination = store.resolve()
    origins = {
        store.ENV_DIRECTORY: f"from the {store.ENV_DIRECTORY} environment variable",
        "saved": f"saved in {store.config_path()}",
        "current directory": "the current directory: no folder is saved",
    }
    print(destination.directory)
    print(
        f"bom: documents are written to {destination.directory} ({origins[destination.origin]})",
        file=sys.stderr,
    )
    return 0


# ─── collection ─────────────────────────────────────────────────────────────


def _formats(args) -> list[str]:
    if args.action == "aibom":
        return []
    chosen = args.format if args.action == "sbom" else args.sbom_format
    return ["cyclonedx", "spdx"] if chosen == "both" else [chosen]


def _plural(count: int, word: str, plural: str = "") -> str:
    return f"{count} {word if count == 1 else plural or word + 's'}"


def _aibom_summary(inventory: ai.AiInventory) -> str:
    counts: dict[str, int] = {}
    for asset in inventory.assets:
        counts[asset.kind] = counts.get(asset.kind, 0) + 1
    parts = [
        _plural(len(inventory.libraries), "AI library", "AI libraries"),
        _plural(counts.get("model", 0), "model"),
        _plural(counts.get("dataset", 0), "dataset"),
        _plural(counts.get("service", 0), "AI service"),
        _plural(counts.get("mcp-server", 0), "MCP server"),
        _plural(counts.get("agent-instructions", 0), "agent instruction file"),
    ]
    return ", ".join(parts)


def _collect(args) -> int:
    root = Path(args.path).expanduser().resolve()
    if not root.is_dir():
        raise BomError(f"{root} is not a folder.")
    if getattr(args, "max_hash_mb", 0) < 0:
        raise BomError("--max-hash-mb cannot be negative.")
    formats = _formats(args)
    count = len(formats) + (args.action in ("aibom", "collect"))
    output = getattr(args, "output", None)
    if output and count > 1:
        raise BomError("--format both writes two documents: use --output-dir instead of --output.")
    destination = store.resolve(output, args.output_dir)

    walked = source.walk(root)
    facts = source.git_facts(root)
    subject = Subject(args.name or root.name, facts.branch, facts.commit)
    moment = created_at()
    components, sources = packages.collect(root, walked.files)
    if args.exclude_dev:
        components = [component for component in components if not component.development]

    documents: list[tuple[str, str, dict, str]] = []  # (kind, format, document, summary)
    read = [s for s in sources if s.status == "read"]
    for fmt in formats:
        document = (
            cyclonedx.sbom(subject, components, sources, moment, truncated=walked.truncated)
            if fmt == "cyclonedx"
            else spdx.sbom(subject, components, moment)
        )
        summary = (
            f"{_plural(len(components), 'component')} from {_plural(len(read), 'dependency file')}"
        )
        documents.append(("sbom", fmt, document, summary))
    if args.action in ("aibom", "collect"):
        inventory = ai.collect(
            root, walked.files, components, max_hash_bytes=args.max_hash_mb * 1024 * 1024
        )
        document = cyclonedx.aibom(subject, inventory, moment, truncated=walked.truncated)
        documents.append(("aibom", "cyclonedx", document, _aibom_summary(inventory)))

    if walked.truncated:
        print(
            f"bom: warning: stopped after {source.MAX_FILES} files; the documents are incomplete",
            file=sys.stderr,
        )
    for error in [s for s in sources if s.status == "error"]:
        print(f"bom: warning: {error.file} {error.detail}", file=sys.stderr)
    for kind, fmt, document, summary in documents:
        text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
        label = f"{kind.upper()} ({_LABELS[fmt]})"
        if destination.stdout:
            sys.stdout.write(text)
            print(f"bom: {label}: {summary}", file=sys.stderr)
            continue
        name = store.file_name(subject.name, subject.branch, kind, fmt, moment)
        path = store.write(destination, name, text)
        print(path)
        print(f"bom: {label}: {summary} -> {path}", file=sys.stderr)
    return 0


def cmd_bom(args) -> int:
    try:
        return _store(args) if args.action == "store" else _collect(args)
    except (BomError, store.StoreError) as exc:
        print(f"bom: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"bom: {exc.strerror or exc}: {exc.filename or ''}".rstrip(": "), file=sys.stderr)
        return 1
