'use strict';

/**
 * Benchmarks that record a baseline before an optimization and prove the result after it.
 *
 *   node web/scripts/bench.cjs                        run every benchmark and print a table
 *   node web/scripts/bench.cjs --json out.json        also write the machine-readable report
 *   node web/scripts/bench.cjs --compare base.json    run, then exit 1 on a regression against base.json
 *   node web/scripts/bench.cjs --only workbench-load --runs 9
 *
 * Timings are only comparable on the same machine, so CI pins structure (what gets loaded), not milliseconds.
 * Nothing here calls a model, a scanner or the network, and every run uses a private Threatlint home.
 *
 * To add a benchmark, add one entry to BENCHES: { name, unit, about, run({ runs, home }) -> summarize(...) }.
 */
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const SCHEMA = 'threatlint.bench/v1';
const WEB = path.resolve(__dirname, '..');
const DEFAULT_RUNS = 5;
const DEFAULT_TOLERANCE = 0.25;

/** Packages that are expensive to load; a load benchmark records which of them a module pulls in. */
const HEAVY_PACKAGES = Object.freeze({
  anthropic: '@anthropic-ai/',
  auth0: '@auth0/',
  jszip: 'jszip/',
  mcp: '@modelcontextprotocol/',
  pdfjs: 'pdfjs-dist/',
  zod: 'zod/',
});

function median(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}

function summarize(name, unit, samples, extra = {}) {
  if (!Array.isArray(samples) || !samples.length)
    throw new Error(`Benchmark ${name} needs at least one sample`);
  return {
    name,
    unit,
    samples,
    median: median(samples),
    min: Math.min(...samples),
    max: Math.max(...samples),
    extra,
  };
}

function report(results, now = new Date()) {
  return {
    schema: SCHEMA,
    recordedAt: now.toISOString(),
    machine: {
      platform: process.platform,
      arch: process.arch,
      cpus: os.cpus().length,
      node: process.version,
    },
    results,
  };
}

function assertReport(value) {
  if (value?.schema !== SCHEMA || !Array.isArray(value.results))
    throw new Error('This is not a Threatlint benchmark report');
  return value;
}

/**
 * Compare two reports by median. A benchmark regresses when it is slower than the baseline by more than the
 * tolerance, and improves when it is faster by more than the tolerance.
 */
function compare(baseline, current, { tolerance = DEFAULT_TOLERANCE } = {}) {
  const before = new Map(assertReport(baseline).results.map(item => [item.name, item]));
  const after = new Map(assertReport(current).results.map(item => [item.name, item]));
  const outcome = { regressions: [], improvements: [], unchanged: [], missing: [], added: [] };
  for (const [name, was] of before) {
    const now = after.get(name);
    if (!now) {
      outcome.missing.push(name);
      continue;
    }
    const change = Math.round(((now.median - was.median) / was.median) * 100) / 100;
    const row = { name, unit: was.unit, baseline: was.median, current: now.median, change };
    const bucket =
      change > tolerance
        ? outcome.regressions
        : change < -tolerance
          ? outcome.improvements
          : outcome.unchanged;
    bucket.push(row);
  }
  for (const name of after.keys()) if (!before.has(name)) outcome.added.push(name);
  return outcome;
}

/** Run a snippet in a fresh Node process that sees only a private Threatlint home; the snippet prints one JSON line. */
async function isolatedNode(code, home) {
  const { stdout } = await execFileAsync(process.execPath, ['-e', code], {
    cwd: WEB,
    timeout: 120_000,
    env: { ...process.env, THREATLINT_HOME: home, THREATLINT_STATE_DIR: path.join(home, 'state') },
  });
  return JSON.parse(stdout.trim().split('\n').at(-1));
}

/** Snippet: time require(specifier), count the modules it loaded and note which heavy packages are among them. */
function loadProbe(specifier) {
  return `
    const heavy = ${JSON.stringify(HEAVY_PACKAGES)};
    const started = process.hrtime.bigint();
    const loaded = require(${JSON.stringify(specifier)});
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    const files = Object.keys(require.cache).map(file => file.split(String.fromCharCode(92)).join('/'));
    const found = Object.fromEntries(Object.entries(heavy).map(([name, needle]) => [name, files.some(file => file.includes('/node_modules/' + needle))]));
    console.log(JSON.stringify({ ms, modules: files.length, heavy: found }));
    Promise.resolve(typeof loaded.close === 'function' ? loaded.close() : null).catch(() => {}).finally(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  `;
}

async function loadBench(name, specifier, { runs, home }) {
  const samples = [];
  let last;
  for (let index = 0; index < runs; index++) {
    last = await isolatedNode(loadProbe(specifier), home);
    samples.push(Math.round(last.ms));
  }
  return summarize(name, 'ms', samples, { modules: last.modules, heavy: last.heavy });
}

const load = (name, specifier, about) =>
  Object.freeze({ name, unit: 'ms', about, run: options => loadBench(name, specifier, options) });

const BENCHES = Object.freeze([
  load(
    'workbench-load',
    './server.js',
    'Load the Workbench in a fresh process: paid at desktop launch and by every hosted profile worker',
  ),
  load(
    'agents-load',
    './lib/agents.cjs',
    'Read and assemble the 24 agent and 28 skill definitions',
  ),
  load('providers-load', './lib/providers.cjs', 'Load the model provider adapters'),
  load('scan-import-load', './lib/scan-import.cjs', 'Load the scan and report import pipeline'),
  load('mcp-load', './lib/mcp.cjs', 'Load the MCP server and its tools'),
]);

async function runBenches({ only = [], runs = DEFAULT_RUNS, home } = {}) {
  const selected = only.length ? BENCHES.filter(entry => only.includes(entry.name)) : BENCHES;
  const unknown = only.filter(name => !BENCHES.some(entry => entry.name === name));
  if (unknown.length) throw new Error(`Unknown benchmark: ${unknown.join(', ')}`);
  const ownHome = home ? null : fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-bench-'));
  try {
    const results = [];
    for (const entry of selected) results.push(await entry.run({ runs, home: home || ownHome }));
    return results;
  } finally {
    if (ownHome) fs.rmSync(ownHome, { recursive: true, force: true });
  }
}

function table(results) {
  const rows = results.map(item => [
    item.name,
    `${item.median} ${item.unit}`,
    `${item.min}-${item.max}`,
    item.extra?.modules ? `${item.extra.modules} modules` : '',
    item.extra?.heavy
      ? Object.entries(item.extra.heavy)
          .filter(([, loaded]) => loaded)
          .map(([name]) => name)
          .join(' ')
      : '',
  ]);
  const widths = [0, 1, 2, 3].map(column => Math.max(...rows.map(row => row[column].length), 6));
  return rows
    .map(row =>
      row.map((cell, column) => (column < 4 ? cell.padEnd(widths[column]) : cell)).join('  '),
    )
    .join('\n');
}

function parseArguments(argv) {
  const options = {
    only: [],
    runs: DEFAULT_RUNS,
    json: null,
    compare: null,
    tolerance: DEFAULT_TOLERANCE,
  };
  for (let index = 0; index < argv.length; index++) {
    const flag = argv[index],
      value = argv[index + 1];
    if (flag === '--only') {
      options.only.push(...String(value).split(','));
      index++;
    } else if (flag === '--runs') {
      options.runs = Number(value);
      index++;
    } else if (flag === '--json') {
      options.json = value;
      index++;
    } else if (flag === '--compare') {
      options.compare = value;
      index++;
    } else if (flag === '--tolerance') {
      options.tolerance = Number(value);
      index++;
    } else throw new Error(`Unknown option: ${flag}`);
  }
  if (!Number.isInteger(options.runs) || options.runs < 1 || options.runs > 50)
    throw new Error('--runs must be between 1 and 50');
  if (!(options.tolerance > 0 && options.tolerance < 5))
    throw new Error('--tolerance must be a fraction such as 0.25');
  return options;
}

async function main(argv = process.argv.slice(2)) {
  const options = parseArguments(argv);
  const current = report(await runBenches(options));
  console.log(table(current.results));
  if (options.json) fs.writeFileSync(options.json, `${JSON.stringify(current, null, 2)}\n`);
  if (!options.compare) return 0;
  const outcome = compare(JSON.parse(fs.readFileSync(options.compare, 'utf8')), current, options);
  const line = item =>
    `  ${item.name}: ${item.baseline} -> ${item.current} ${item.unit} (${item.change > 0 ? '+' : ''}${Math.round(item.change * 100)}%)`;
  if (outcome.improvements.length)
    console.log(`Faster than the baseline:\n${outcome.improvements.map(line).join('\n')}`);
  if (outcome.regressions.length)
    console.log(`Slower than the baseline:\n${outcome.regressions.map(line).join('\n')}`);
  return outcome.regressions.length ? 1 : 0;
}

if (require.main === module) {
  main().then(
    code => {
      process.exitCode = code;
    },
    error => {
      console.error(error.message);
      process.exitCode = 2;
    },
  );
}

module.exports = {
  BENCHES,
  SCHEMA,
  HEAVY_PACKAGES,
  median,
  summarize,
  report,
  compare,
  runBenches,
  parseArguments,
  main,
};
