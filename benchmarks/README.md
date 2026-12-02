# Benchmarks

Baselines recorded before an optimization, so the result can be proven afterwards.

Timings only compare on the same machine. CI therefore pins structure (for example, which packages a module loads), and these files record milliseconds for the machine named inside each report.

## Run

```bash
npm --prefix web run bench                                 # Workbench: load time, modules, first calls, server hot paths
PYTHONPATH=src python scripts/bench.py                     # command line: start-up, import time, PDF rendering, guard
```

Add `--json <file>` to save a report, `--only <name>` to run one benchmark (or several, separated by commas), and `--runs <n>` to change the sample count.

## Compare with a baseline

```bash
npm --prefix web run bench -- --compare ../benchmarks/baseline-2026-11-29-win32-node.json
PYTHONPATH=src python scripts/bench.py --compare benchmarks/baseline-2026-11-29-win32-python.json
```

The command exits 1 when a benchmark's median is more than 25% slower than the baseline (`--tolerance` changes that) and lists what got faster.

A recorded file is a rough guide only. To prove a change, measure both commits in one sitting:

- **Same day.** One commit has read a third slower on another day on the same machine.
- **Same kind of folder.** A fresh worktree under the temp folder read its files slower than the working checkout: `agents-load`, whose code had not changed, took 35 ms there against 10 ms. Put both commits in fresh worktrees side by side.
- **Python files recorded before 2026-11-30** can include the time to compile modules whose bytecode was stale. Since then every command runs once untimed first, with a bytecode cache of its own, so no timing includes compiling.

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

## Result of the kernels and quick wins phase, 2026-11-30

`main` at `f006b6e` against the phase's branch at `327f56f`, in one sitting on the machine above. Both commits were fresh worktrees side by side. Each number is the median of 9 runs; the two numbers are two alternating rounds.

| Benchmark | Before | After | Change | Notes |
| --- | --- | --- | --- | --- |
| `interpreter-start` | 40, 40 ms | 40, 41 ms | none | reference |
| `cli-help` | 840, 786 ms | 463, 453 ms | -42% | the HTTPS openers are built on first use; the goal of 250 ms is not reached |
| `cli-import` | 332, 329 ms | 189, 194 ms | -43% | |
| `cli-gitlab-status` | 801, 782 ms | 245, 248 ms | -69% | a built-in command builds only its own parser and skips plugin discovery |
| `pdf-long-token` | 1,564, 1,574 ms | 139, 141 ms | -91% | a report with a 2,000-character token and code line; wrapping is now linear |
| `pdf-typical` | 141, 140 ms | 139, 139 ms | none | the same report without long tokens, as a control |
| `workbench-load` | 1,163, 1,195 ms | 424, 418 ms | -64% | 830 modules became 255: the Anthropic SDK, MCP SDK and zod load on first use |
| `workbench-create` | 1,206, 1,191 ms | 434, 426 ms | -64% | desktop launch |
| `agents-load` | 35, 38 ms | 35, 35 ms | none | unchanged code, as a control |
| `providers-load` | 499, 514 ms | 5, 5 ms | -99% | 329 modules became 2 |
| `scan-import-load` | 596, 590 ms | 114, 113 ms | -81% | 373 modules became 47 |
| `mcp-load` | 355, 348 ms | 57, 59 ms | -84% | 264 modules became 15 |
| `claude-first-call` | 495, 508 ms | 515, 515 ms | none to +4% | the first Claude run in a process now pays for loading the SDK |
| `mcp-first-post` | 866, 874 ms | 404, 415 ms | -53% | the first MCP request pays for the MCP SDK and zod |

In the working checkout itself the branch loaded the Workbench in 338 to 341 ms; the goal was 600 ms.

The server hot paths run in one process and do not depend on where the tree lives. Same sitting, median of 3 runs before and 5 after:

| Benchmark | Before | After | What it measures |
| --- | --- | --- | --- |
| `rbac-admin-check` | 671.8 ms | 0.8 ms | one proxied request from a company administrator with 2,000 saved members |
| `rbac-access-route` | 2,018.8 ms | 12.7 ms | `GET /api/access` with 2,000 saved members |
| `intel-overview` | 2,895 ms | 291 ms | one finding-intelligence overview: 200 scans of 100 recurring lineages (20,000 findings) |
| `intel-overview-distinct` | 3,664 ms | 1,034 ms | the same with 100 new lineages in every scan |
| `intel-overview-400` | 18,510 ms | 813 ms | 400 scans (40,000 findings) |
| `agent-tools-loop-block` | 393.5 ms | 16.2 ms | longest event-loop delay while Glob and Grep inspect 10,000 files |
| `agent-tools-wall` | 370.9 ms | 117.2 ms | wall time of the same Glob and Grep |

`guard-tree` was measured when its change was made, also in one sitting: 656 ms before the pruned walk and 414 ms after (the walk alone 218 ms and 24 ms). The later fixes that keep the walk inside its root did not slow it: the walk alone took 18.5 ms before them and 17.6 ms after, again in one sitting.

## Result of the integration adapters phase, 2026-12-01

`main` at `5570d10` against the phase's branch at `61cf448`, in one sitting on the machine above. Both commits were fresh worktrees side by side. Each number is the median of 9 runs; the two numbers are two alternating rounds. The phase turned per-provider branches into adapters and registries and was not meant to change speed, so this table is a check that it did not.

| Benchmark | Before | After | Change | Notes |
| --- | --- | --- | --- | --- |
| `interpreter-start` | 32, 32 ms | 32, 30 ms | none | reference |
| `cli-help` | 348, 334 ms | 356, 344 ms | +3% | about the spread between two rounds; one new module, the model provider registry |
| `cli-import` | 147, 140 ms | 142, 140 ms | none | the source-control adapters load on first use |
| `cli-gitlab-status` | 193, 181 ms | 190, 185 ms | none | within the spread between rounds |
| `pdf-long-token` | 112, 110 ms | 112, 117 ms | none | unchanged code, as a control |
| `pdf-typical` | 111, 108 ms | 110, 110 ms | none | unchanged code, as a control |
| `workbench-load` | 292, 287 ms | 305, 299 ms | +4% | 255 modules became 272: every source-control and tracker adapter is its own file |
| `workbench-create` | 290, 287 ms | 304, 299 ms | +4% | desktop launch |
| `agents-load` | 24, 25 ms | 25, 23 ms | none | unchanged code, as a control |
| `providers-load` | 4, 4 ms | 4, 4 ms | none | |
| `scan-import-load` | 82, 79 ms | 81, 81 ms | none | 47 modules became 50 |
| `mcp-load` | 38, 39 ms | 38, 38 ms | none | |
| `claude-first-call` | 364, 364 ms | 368, 361 ms | none | |
| `mcp-first-post` | 308, 305 ms | 307, 310 ms | none | 431 modules became 432 |

The one measured cost is the Workbench's start-up: seventeen more small modules, about 12 ms in all. The numbers are lower than in the table above only because the machine was quieter; compare within a table, never across two.

## Result of the decomposition phase, 2026-12-01

`main` at `ff5161f` against the phase's branch at `3f1f091`, in one sitting on the machine above. Both commits were fresh worktrees side by side. Each number is the median of 9 runs; the two numbers are two alternating rounds. The phase split the largest modules behind facades that keep their exports, loads what start-up does not need on first use, and builds top-level `--help` from one literal line per command.

| Benchmark | Before | After | Change | Notes |
| --- | --- | --- | --- | --- |
| `interpreter-start` | 31, 34 ms | 34, 35 ms | none | reference: its own two rounds differ by as much as the two commits |
| `cli-help` | 369, 376 ms | 241, 246 ms | -35% | top-level help no longer imports every command's module |
| `cli-import` | 160, 153 ms | 134, 144 ms | -13% | inspection batching loads its thread pool on first use |
| `cli-gitlab-status` | 203, 203 ms | 185, 190 ms | -9% | a fast command still builds its own parser in full |
| `runtime-workbench-import` | 186, 191 ms | 115, 118 ms | -38% | new entry: the sandbox bridge loads 9 of the product's modules where it loaded 28 |
| `pdf-long-token` | 120, 120 ms | 117, 121 ms | none | unchanged code, as a control |
| `pdf-typical` | 119, 120 ms | 119, 120 ms | none | unchanged code, as a control |
| `workbench-load` | 322, 323 ms | 324, 329 ms | +1% | 272 modules became 279; within the spread between rounds |
| `workbench-create` | 328, 328 ms | 322, 325 ms | none | desktop launch |
| `agents-load` | 26, 26 ms | 25, 26 ms | none | unchanged code, as a control |
| `providers-load` | 4, 4 ms | 4, 4 ms | none | |
| `scan-import-load` | 86, 89 ms | 98, 94 ms | +9% | 50 modules became 59: see below |
| `mcp-load` | 41, 42 ms | 45, 41 ms | none | |
| `claude-first-call` | 391, 394 ms | 401, 395 ms | none | |
| `mcp-first-post` | 325, 330 ms | 327, 333 ms | none | 432 modules became 436 |

Top-level `--help` is the gain: 369 ms became 241 ms, under the 250 ms goal of the first phase in this sitting. A command that needs its parser in full still pays for it, as `cli-gitlab-status` shows. At start-up the Workbench now loads ten of the phase's new modules (three for the AVIT review, four for finding intelligence, three pieces of scan import) and three fewer of the old ones: 279 where it loaded 272. It reads the same within the spread between rounds, so the 12 ms of the previous phase is not won back.

`scan-import-load` requires `web/lib/scan-import.cjs`, which is now a facade that loads every stage of the import pipeline at once. No production module requires that facade any more: the Workbench loads the stages one by one on the first upload. So this entry now measures the whole pipeline's load, not something a user waits for at start-up. Compare within a table, never across two.

## Result of the front-end phase, 2026-12-02

`main` at `74b9c89` against the phase's branch at `4d3f41f`, in one sitting on the machine above. Both commits were fresh worktrees side by side. Each number is the median of 9 runs; the two numbers are two alternating rounds. The phase changed what the browser loads (`web/public`). On the server it changed two small things only (a profile worker extends its `PATH` without starting a login shell, and a cancelled AWS sign-in ends a stand-in child through that child's own handle), so this table is a check that the server and the CLI did not move.

| Benchmark | Before | After | Change | Notes |
| --- | --- | --- | --- | --- |
| `interpreter-start` | 32, 31 ms | 31, 30 ms | none | reference |
| `cli-help` | 225, 219 ms | 221, 217 ms | none | unchanged code |
| `cli-import` | 127, 124 ms | 126, 124 ms | none | unchanged code |
| `cli-gitlab-status` | 170, 167 ms | 169, 167 ms | none | unchanged code |
| `runtime-workbench-import` | 106, 103 ms | 106, 101 ms | none | unchanged code |
| `pdf-long-token` | 109, 107 ms | 108, 107 ms | none | unchanged code, as a control |
| `pdf-typical` | 107, 106 ms | 106, 106 ms | none | unchanged code, as a control |
| `workbench-load` | 325, 311 ms | 319, 317 ms | none | 279 modules on both sides; one round reads faster and the other slower |
| `workbench-create` | 320, 315 ms | 324, 312 ms | none | desktop launch; 279 modules on both sides |
| `agents-load` | 24, 24 ms | 24, 24 ms | none | |
| `providers-load` | 4, 4 ms | 4, 4 ms | none | |
| `scan-import-load` | 90, 90 ms | 91, 91 ms | none | 59 modules on both sides |
| `mcp-load` | 41, 40 ms | 42, 40 ms | none | |
| `claude-first-call` | 357, 348 ms | 358, 343 ms | none | |
| `mcp-first-post` | 302, 299 ms | 300, 297 ms | none | 436 modules on both sides |

Nothing moved: every entry that counts modules loads the same number on both sides, and no median moved by more than 6 ms in either round. No benchmark in this folder starts a browser, so what the phase did to the page is counted below, not timed.

### What the browser downloads

Counted from git for the Workbench page at `74b9c89` and at `bcc1c84`, the last commit of the phase that changes what the browser loads (after the benchmark above, two small packages changed browser scripts only): `index.html`, every script it names and its four stylesheets. The number in brackets is the same files, each compressed on its own with `gzip -9`.

| What | Before | After | Change |
| --- | --- | --- | --- |
| Requests | 29 | 41 | twelve more script files |
| `index.html` | 152,986 bytes (34,432) | 223,029 bytes (40,042) | +46% (+16%): formatted by Prettier |
| The product's own scripts | 22 files, 691,326 bytes (181,640) | 34 files, 741,357 bytes (206,498) | +7% (+14%) |
| The four stylesheets | 129,924 bytes (27,435) | 170,907 bytes (30,734) | +32% (+12%): formatted by Prettier |
| The whole page, with its two vendor scripts | 1,060,609 bytes (272,855) | 1,221,666 bytes (306,622) | +15% (+12%) |

The page is 161,057 bytes larger as files and 33,767 bytes larger compressed, and it asks for twelve more files. Nothing in this repository compresses responses (neither the Workbench's static route nor the nginx site files in `deploy/`), so unless something in front of the app does, a browser downloads the larger number. The sign-in page loads the same five files as before and is 3,070 bytes larger (267,167 bytes became 270,237).

### What the scripts stopped doing

Counted in the fake DOM the tests use, which lays nothing out and measures no time: these are amounts of work, not milliseconds. The "before" numbers were counted on `main` when each change was made; `web/tests/ui-performance-budgets.test.cjs` holds the activity log and the replay to a budget.

| What | Before | After |
| --- | --- | --- |
| Activity log, one agent streaming 2,000 chunks of 20 characters: times the log's text is read back | 6,001 | 2 |
| The same stream: characters read back | 120,068,008 | 16 |
| Replaying a 500-event finding triage: rebuilds of the run summary | 500 | 1 |
| The same replay: reads of the log's height, each of which a browser answers with a layout | 572 | 1 |
| Selecting a node in a 300-node attack chain: searches over the chain's edges | 301 | 2 |

## Add a benchmark

Add one entry to `BENCHES` in `web/scripts/bench.cjs` or `scripts/bench.py`; the server hot-path entries (`rbac-*`, `intel-overview*`, `agent-tools-*`) live in `web/scripts/bench-hot-paths.cjs`. Each entry has a name, a unit, a one-line description and a run function that returns `summarize(...)`. Benchmarks must not call a model, a scanner or the network, and must use the private home they are given.
