#!/usr/bin/env python3
"""Benchmarks that record a baseline before an optimization and prove the result after it.

    py -3 scripts/bench.py                       run every benchmark and print a table
    py -3 scripts/bench.py --json out.json       also write the machine-readable report
    py -3 scripts/bench.py --compare base.json   run, then exit 1 on a regression against base.json
    py -3 scripts/bench.py --only cli-help --runs 9

Timings are only comparable on the same machine, so CI pins structure, not milliseconds. Nothing here calls a
model, a scanner or the network, and every run uses a private Threatlint home. Each command runs once untimed
before it is sampled, with a bytecode cache of its own under that home, so no timing includes compiling a module.
The report format is the one web/scripts/bench.cjs writes.

To add a benchmark, add one Bench entry to BENCHES.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

# Windows: start programs from PATH only, never from the current folder (docs/development.md).
if os.name == "nt":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")

SCHEMA = "threatlint.bench/v1"
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNS = 5
DEFAULT_TOLERANCE = 0.25


def summarize(name: str, unit: str, samples: Sequence[float], extra: dict | None = None) -> dict:
    if not samples:
        raise ValueError(f"Benchmark {name} needs at least one sample")
    return {
        "name": name,
        "unit": unit,
        "samples": list(samples),
        "median": statistics.median(samples),
        "min": min(samples),
        "max": max(samples),
        "extra": extra or {},
    }


def report(results: list[dict], now: datetime | None = None) -> dict:
    return {
        "schema": SCHEMA,
        "recordedAt": (now or datetime.now(timezone.utc)).isoformat(),
        "machine": {
            "platform": sys.platform,
            "arch": platform.machine(),
            "cpus": os.cpu_count(),
            "python": platform.python_version(),
        },
        "results": results,
    }


def _results(value) -> dict[str, dict]:
    if (
        not isinstance(value, dict)
        or value.get("schema") != SCHEMA
        or not isinstance(value.get("results"), list)
    ):
        raise ValueError("This is not a Threatlint benchmark report")
    return {item["name"]: item for item in value["results"]}


def compare(baseline: dict, current: dict, *, tolerance: float = DEFAULT_TOLERANCE) -> dict:
    """Compare two reports by median: slower than the tolerance is a regression, faster is an improvement."""
    before, after = _results(baseline), _results(current)
    outcome: dict[str, list] = {
        "regressions": [],
        "improvements": [],
        "unchanged": [],
        "missing": [],
        "added": [],
    }
    for name, was in before.items():
        now = after.get(name)
        if now is None:
            outcome["missing"].append(name)
            continue
        change = round((now["median"] - was["median"]) / was["median"], 2)
        row = {
            "name": name,
            "unit": was["unit"],
            "baseline": was["median"],
            "current": now["median"],
            "change": change,
        }
        bucket = (
            "regressions"
            if change > tolerance
            else "improvements"
            if change < -tolerance
            else "unchanged"
        )
        outcome[bucket].append(row)
    outcome["added"] = [name for name in after if name not in before]
    return outcome


def _environment(home: str) -> dict[str, str]:
    """This checkout's package first on the path, a private home so no real settings are read, and a
    private bytecode cache inside it.

    A caller that sets PYTHONDONTWRITEBYTECODE would make every timed run recompile each module edited
    since its .pyc was written, and a fresh checkout compile everything, so two trees could not be
    compared. Every child writes and reads its bytecode under the home instead.
    """
    source = str(ROOT / "src")
    existing = os.environ.get("PYTHONPATH")
    environment = {
        **os.environ,
        "PYTHONPATH": source + (os.pathsep + existing if existing else ""),
        "THREATLINT_HOME": home,
        "PYTHONPYCACHEPREFIX": str(Path(home) / "pycache"),
    }
    environment.pop("PYTHONDONTWRITEBYTECODE", None)
    return environment


def _run(command: list[str], home: str) -> tuple[float, subprocess.CompletedProcess]:
    started = time.perf_counter()
    done = subprocess.run(
        command, capture_output=True, text=True, env=_environment(home), timeout=120, check=False
    )
    elapsed = (time.perf_counter() - started) * 1000
    if done.returncode != 0:
        raise RuntimeError(f"Benchmark command failed ({done.returncode}): {' '.join(command[1:])}")
    return elapsed, done


def _sampled(
    command: list[str], runs: int, home: str
) -> list[tuple[float, subprocess.CompletedProcess]]:
    """`runs` timed runs of a command, after one untimed run that fills the bytecode cache, so a timing
    never includes compiling."""
    _run(command, home)
    return [_run(command, home) for _ in range(runs)]


def _wall(name: str, arguments: list[str]) -> Callable[[int, str], dict]:
    """Wall-clock time of one Python command, in milliseconds."""

    def run(runs: int, home: str) -> dict:
        timed = _sampled([sys.executable, *arguments], runs, home)
        return summarize(name, "ms", [round(elapsed) for elapsed, _done in timed])

    return run


def _import_time(runs: int, home: str) -> dict:
    """Cumulative import time of threatlint.cli, with the package modules that cost the most on their own."""
    samples, slowest = [], {}
    command = [sys.executable, "-X", "importtime", "-c", "import threatlint.cli"]
    for _elapsed, done in _sampled(command, runs, home):
        own: dict[str, float] = {}
        total = 0.0
        for line in done.stderr.splitlines():
            parts = line.removeprefix("import time:").split("|")
            if len(parts) != 3 or not parts[0].strip().isdigit():
                continue
            module = parts[2].strip()
            if module == "threatlint.cli":
                total = int(parts[1]) / 1000
            if module.startswith("threatlint"):
                own[module] = round(int(parts[0]) / 1000, 1)
        samples.append(round(total, 1))
        slowest = dict(sorted(own.items(), key=lambda item: item[1], reverse=True)[:5])
    return summarize("cli-import", "ms", samples, {"slowest": slowest})


_PDF_SCRIPT = ROOT / "src" / "threatlint" / "data" / "scripts" / "md_to_pdf.py"
# Renders a synthetic report in memory with the packaged PDF converter: no file is written. "long" has a
# 2,000-char inline token, a 2,000-char code line and a 600-char title on every footer of about ten pages;
# "typical" is the same report without the long tokens, as a control.
_PDF_BENCH = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location("md_to_pdf_bench", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
long = sys.argv[2] == "long"
title = " ".join("Finding%03d" % n for n in range(60))[: 600 if long else 60]
body = "".join("Paragraph %d of evidence. " % n + "Words follow here. " * 8 + "\\n\\n" for n in range(160))
token = "q" * 2000 if long else "short_token"
code = "a" * 2000 if long else "call(a, b)"
module.render("# " + title + "\\n\\nToken `" + token + "` here.\\n\\n```\\n" + code + "\\n```\\n\\n" + body)
"""


_GUARD_FINDING = "result = eval(user_input)\n"
# Times the guard's directory walk alone, in the same process: the command-line benchmark also pays start-up.
_GUARD_WALK = """
import sys, time
from threatlint.guard import iter_files
started = time.perf_counter()
count = len(list(iter_files([sys.argv[1]])))
print(count, round((time.perf_counter() - started) * 1000, 1))
"""


def _guard_tree(home: str) -> tuple[Path, int, int]:
    """A reproducible tree in the private home: 300 Python files with one finding each and 100 images, beside a
    node_modules and a .git that hold most of the entries, as a dependency install and a clone do."""
    tree = Path(home) / "guard-tree"
    files = 0

    def write(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    for package in range(30):
        for module in range(10):
            write(tree / "src" / f"pkg{package:02}" / f"mod{module:02}.py", _GUARD_FINDING)
            files += 1
        for image in range(3 if package % 3 else 4):
            write(tree / "src" / f"pkg{package:02}" / f"image{image}.png", "not text\n")
    for package in range(60):
        for folder in ("lib", "dist", "src", "test"):
            for module in range(12):
                write(tree / "node_modules" / f"dep{package:02}" / folder / f"m{module}.js", "x\n")
    for prefix in range(256):
        for blob in range(6):
            write(tree / ".git" / "objects" / f"{prefix:02x}" / f"{blob:038x}", "blob\n")
    return tree, sum(1 for _ in tree.rglob("*")), files


def _guard_scan(runs: int, home: str) -> dict:
    """threatlint guard over a generated tree, with the in-process walk time and the counts that prove parity."""
    tree, entries, files = _guard_tree(home)
    command = ["-m", "threatlint", "guard", str(tree), "--format", "json", "--fail-on", "none"]
    samples, findings = [], 0
    for elapsed, done in _sampled([sys.executable, *command], runs, home):
        samples.append(round(elapsed))
        findings = len(json.loads(done.stdout)["findings"])
    _elapsed, done = _run([sys.executable, "-c", _GUARD_WALK, str(tree)], home)
    walked, walk_ms = done.stdout.split()
    extra = {
        "entries": entries,
        "files": files,
        "walked": int(walked),
        "findings": findings,
        "walkMs": float(walk_ms),
    }
    return summarize("guard-tree", "ms", samples, extra)


# The git isolation's builder (threatlint.git_shadow) over a generated repository, in one process: a first
# build of the tool's own git directory, then a reuse of it. web/scripts/bench.cjs times the Workbench's
# builder over the same repository.
_SHADOW_BENCH = """
import sys, time
from threatlint import git_shadow
builder = git_shadow.ShadowBuilder(base=sys.argv[2])
started = time.perf_counter()
builder.shadow_for(sys.argv[1])
built = time.perf_counter()
builder.shadow_for(sys.argv[1])
reused = time.perf_counter()
builder.close()
print(round((built - started) * 1000, 2), round((reused - built) * 1000, 2))
"""


def _bench_index(entries: int = 40_000) -> bytes:
    """A version-2 index of entries names in 200 folders (src/dNNN/fNNNNN.txt), zero stat data and
    one made-up object id, sorted as git sorts them."""
    import hashlib
    import struct

    head = struct.pack(">10I", 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, 0) + bytes(20)
    parts = [b"DIRC" + struct.pack(">II", 2, entries)]
    for n in range(entries):
        name = f"src/d{n // 200:03}/f{n:05}.txt".encode()
        entry = head + struct.pack(">H", len(name)) + name
        parts.append(entry + bytes(8 - len(entry) % 8))
    body = b"".join(parts)
    return body + hashlib.sha1(body).digest()


def _shadow_repository(home: str) -> tuple[Path, dict]:
    """A repository written by hand in the private home: 10,000 packed refs, 500 loose branches and
    500 loose tags, an index of 40,000 entries in 200 folders (the builder lists it with one git
    ls-files, the only git it starts) and a 2 MiB logs/HEAD."""
    root = Path(home) / "git-shadow-repo"
    git = root / ".git"
    if not git.exists():
        for folder in ("objects/info", "objects/pack", "refs/heads", "refs/tags"):
            (git / folder).mkdir(parents=True, exist_ok=True)
        (git / "HEAD").write_bytes(b"ref: refs/heads/main\n")
        (git / "config").write_bytes(
            b'[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n[remote "origin"]\n'
            b"\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        )
        packed = "".join(f"{n:040x} refs/remotes/origin/branch-{n:05}\n" for n in range(10_000))
        (git / "packed-refs").write_bytes(f"# pack-refs with: peeled sorted \n{packed}".encode())
        (git / "refs" / "heads" / "main").write_bytes(f"{1:040x}\n".encode())
        for n in range(500):
            (git / "refs" / "heads" / f"topic-{n:03}").write_bytes(f"{n + 2:040x}\n".encode())
            (git / "refs" / "tags" / f"v{n:03}").write_bytes(f"{n + 600:040x}\n".encode())
        (git / "index").write_bytes(_bench_index())
        line = f"{0:040x} {1:040x} Bench <bench@example.invalid> 1767225600 +0000\tcommit\n"
        (git / "logs").mkdir()
        (git / "logs" / "HEAD").write_bytes(line.encode() * (2 * 1024 * 1024 // len(line)))
    index = (git / "index").stat().st_size
    return root, {
        "packedRefs": 10_000,
        "looseRefs": 1001,
        "indexEntries": 40_000,
        "indexBytes": index,
    }


def _git_shadow(field: int, name: str) -> Callable[[int, str], dict]:
    """One field of the builder's timing (0: a first build, 1: a reuse), in milliseconds."""

    def run(runs: int, home: str) -> dict:
        root, extra = _shadow_repository(home)
        base = Path(home) / "git-shadow-base"
        base.mkdir(exist_ok=True)
        command = [sys.executable, "-c", _SHADOW_BENCH, str(root.resolve()), str(base)]
        samples = [float(done.stdout.split()[field]) for _ms, done in _sampled(command, runs, home)]
        return summarize(name, "ms", samples, extra)

    return run


@dataclass(frozen=True, slots=True)
class Bench:
    name: str
    unit: str
    about: str
    run: Callable[[int, str], dict]


BENCHES: tuple[Bench, ...] = (
    Bench(
        "interpreter-start",
        "ms",
        "A bare interpreter start, for reference",
        _wall("interpreter-start", ["-c", "pass"]),
    ),
    Bench(
        "cli-help",
        "ms",
        "threatlint --help: top-level help (literal help lines plus the plugin registry); "
        "cli-import is the floor every command pays; "
        "cli-gitlab-status is a typical fast command on top of it",
        _wall("cli-help", ["-m", "threatlint", "--help"]),
    ),
    Bench(
        "cli-import",
        "ms",
        "Importing threatlint.cli, and which modules cost the most",
        _import_time,
    ),
    Bench(
        "cli-gitlab-status",
        "ms",
        "A command that needs no network: threatlint gitlab status --json",
        _wall("cli-gitlab-status", ["-m", "threatlint", "gitlab", "status", "--json"]),
    ),
    Bench(
        "runtime-workbench-import",
        "ms",
        "Importing threatlint.runtime_workbench, which the Workbench spawns for each runtime "
        "sandbox operation",
        _wall("runtime-workbench-import", ["-c", "import threatlint.runtime_workbench"]),
    ),
    Bench(
        "pdf-long-token",
        "ms",
        "md_to_pdf: a report with a 2,000-char token, a 2,000-char code line and a 600-char title",
        _wall("pdf-long-token", ["-c", _PDF_BENCH, str(_PDF_SCRIPT), "long"]),
    ),
    Bench(
        "pdf-typical",
        "ms",
        "md_to_pdf: the same report without long tokens, as a control",
        _wall("pdf-typical", ["-c", _PDF_BENCH, str(_PDF_SCRIPT), "typical"]),
    ),
    Bench(
        "guard-tree",
        "ms",
        "threatlint guard over a generated tree: 300 Python files, 100 images, a big node_modules and .git",
        _guard_scan,
    ),
    Bench(
        "git-shadow-build",
        "ms",
        "The git isolation's builder: a first build of the tool's own git directory for a generated "
        "repository (10,000 packed and 1,001 loose refs, an index of 40,000 entries that git lists "
        "once), in one process",
        _git_shadow(0, "git-shadow-build"),
    ),
    Bench(
        "git-shadow-reuse",
        "ms",
        "The git isolation's builder: the same repository asked again, unchanged, so the generation "
        "is reused (the fingerprint only)",
        _git_shadow(1, "git-shadow-reuse"),
    ),
)


def run_benches(
    *, only: Sequence[str] = (), runs: int = DEFAULT_RUNS, home: str | None = None
) -> list[dict]:
    known = {entry.name: entry for entry in BENCHES}
    unknown = [name for name in only if name not in known]
    if unknown:
        raise ValueError(f"Unknown benchmark: {', '.join(unknown)}")
    selected = [known[name] for name in only] if only else list(BENCHES)
    if home is not None:
        return [entry.run(runs, home) for entry in selected]
    with tempfile.TemporaryDirectory(prefix="threatlint-bench-") as private:
        return [entry.run(runs, private) for entry in selected]


def _table(results: list[dict]) -> str:
    rows = [
        (
            item["name"],
            f"{item['median']} {item['unit']}",
            f"{item['min']}-{item['max']}",
            " ".join(f"{name}={cost}" for name, cost in item["extra"].get("slowest", {}).items()),
        )
        for item in results
    ]
    widths = [max(len(row[column]) for row in rows) for column in range(3)]
    return "\n".join(
        "  ".join([*(row[column].ljust(widths[column]) for column in range(3)), row[3]]).rstrip()
        for row in rows
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Record or compare Threatlint command-line benchmarks."
    )
    parser.add_argument(
        "--only", action="append", default=[], help="Benchmark name; repeat or separate with commas"
    )
    parser.add_argument("--runs", type=int, default=DEFAULT_RUNS)
    parser.add_argument("--json", help="Write the report to this file")
    parser.add_argument(
        "--compare",
        help="Baseline report; exit 1 when a benchmark is slower than the tolerance allows",
    )
    parser.add_argument("--tolerance", type=float, default=DEFAULT_TOLERANCE)
    args = parser.parse_args(argv)
    if not 1 <= args.runs <= 50:
        parser.error("--runs must be between 1 and 50")
    only = [name for value in args.only for name in value.split(",") if name]
    current = report(run_benches(only=only, runs=args.runs))
    print(_table(current["results"]))
    if args.json:
        Path(args.json).write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
    if not args.compare:
        return 0
    outcome = compare(
        json.loads(Path(args.compare).read_text(encoding="utf-8")),
        current,
        tolerance=args.tolerance,
    )
    for title, key in (
        ("Faster than the baseline:", "improvements"),
        ("Slower than the baseline:", "regressions"),
    ):
        if outcome[key]:
            print(title)
            for item in outcome[key]:
                print(
                    f"  {item['name']}: {item['baseline']} -> {item['current']} {item['unit']} ({item['change']:+.0%})"
                )
    return 1 if outcome["regressions"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
