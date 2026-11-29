# Benchmarks

Baselines recorded before an optimization, so the result can be proven afterwards.

Timings only compare on the same machine. CI therefore pins structure (for example, which packages a module loads), and these files record milliseconds for the machine named inside each report.

## Run

```bash
npm --prefix web run bench                                 # Workbench: load time, modules, heavy packages
PYTHONPATH=src python scripts/bench.py                     # command line: start-up and import time
```

Add `--json <file>` to save a report, `--only <name>` to run one benchmark, and `--runs <n>` to change the sample count.

## Compare with a baseline

```bash
npm --prefix web run bench -- --compare ../benchmarks/baseline-2026-11-29-win32-node.json
PYTHONPATH=src python scripts/bench.py --compare benchmarks/baseline-2026-11-29-win32-python.json
```

The command exits 1 when a benchmark's median is more than 25% slower than the baseline (`--tolerance` changes that) and lists what got faster.

## Baseline of 2026-11-29 (Windows 11, 24 cores, Node 24.11, Python 3.13; median of 7 runs)

| Benchmark | Result | Notes |
| --- | --- | --- |
| `workbench-load` | 1,013 ms | 830 modules; the Anthropic SDK, MCP SDK and zod load before they are needed |
| `providers-load` | 421 ms | 329 modules, almost all the Anthropic SDK |
| `scan-import-load` | 473 ms | pulls in the provider adapters |
| `mcp-load` | 308 ms | MCP SDK and zod |
| `agents-load` | 11 ms | 24 agents and 28 skills |
| `interpreter-start` | 52 ms | reference |
| `cli-help` | 850 ms | `threatlint --help` |
| `cli-import` | 373 ms | `threatlint.servicenow` costs 184 ms by itself (a TLS opener built at import) |
| `cli-gitlab-status` | 875 ms | a command that needs no network |

## Add a benchmark

Add one entry to `BENCHES` in `web/scripts/bench.cjs` or `scripts/bench.py`. Each entry has a name, a unit, a one-line description and a run function that returns `summarize(...)`. Benchmarks must not call a model, a scanner or the network, and must use the private home they are given.
