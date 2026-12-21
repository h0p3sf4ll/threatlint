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
 * The server hot-path entries (rbac-*, intel-overview*, agent-tools-*) live in web/scripts/bench-hot-paths.cjs;
 * their baseline on unchanged code is benchmarks/baseline-2026-11-30-win32-node-hot-paths.json.
 */
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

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

/**
 * Snippet: run `setup` untimed, then time `timed` (async code that may `await`), count the modules loaded so far
 * and note which heavy packages are among them, then run `cleanup` untimed.
 */
function probe({ setup = '', timed, cleanup = '' }) {
  return `
    const heavy = ${JSON.stringify(HEAVY_PACKAGES)};
    (async () => {
      ${setup}
      const started = process.hrtime.bigint();
      ${timed}
      const ms = Number(process.hrtime.bigint() - started) / 1e6;
      const files = Object.keys(require.cache).map(file => file.split(String.fromCharCode(92)).join('/'));
      const found = Object.fromEntries(Object.entries(heavy).map(([name, needle]) => [name, files.some(file => file.includes('/node_modules/' + needle))]));
      console.log(JSON.stringify({ ms, modules: files.length, heavy: found }));
      // Only the clean-up is cut short: a slow machine must still get to print its measurement.
      // A probe that hangs before then is stopped by isolatedNode's timeout.
      setTimeout(() => process.exit(0), 5000).unref();
      try { ${cleanup} } catch {}
    })().then(() => process.exit(0), error => { console.error(error.message); process.exit(1); });
  `;
}

/** Snippet: time require(specifier), reading `touch` inside the timed window, then close what it built. */
function loadProbe(specifier, touch) {
  return probe({
    timed: `const loaded = require(${JSON.stringify(specifier)});${touch ? ` void loaded[${JSON.stringify(touch)}];` : ''}`,
    cleanup: `if (typeof loaded.close === 'function') await loaded.close();`,
  });
}

async function probeBench(name, code, { runs, home }) {
  const samples = [];
  let last;
  for (let index = 0; index < runs; index++) {
    last = await isolatedNode(code, home);
    samples.push(Math.round(last.ms));
  }
  return summarize(name, 'ms', samples, { modules: last.modules, heavy: last.heavy });
}

const load = (name, specifier, about, touch) =>
  Object.freeze({
    name,
    unit: 'ms',
    about,
    run: options => probeBench(name, loadProbe(specifier, touch), options),
  });

const timedProbe = (name, about, code) =>
  Object.freeze({ name, unit: 'ms', about, run: options => probeBench(name, code, options) });

/** Desktop launch: main.cjs requires server.js, then builds its own Workbench on the state directory. */
const WORKBENCH_CREATE = probe({
  timed: `
    const loaded = require('./server.js');
    const created = loaded.createWorkbench({ storageDir: process.env.THREATLINT_STATE_DIR });`,
  cleanup: `await created.close(); await loaded.close();`,
});

/** The first Claude run in a process, against a stubbed fetch that serves one short Messages stream. */
const CLAUDE_FIRST_CALL = probe({
  setup: `
    const frames = [
      { type: 'message_start', message: { id: 'msg_bench', type: 'message', role: 'assistant', model: 'bench', content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 0 } } },
      { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
      { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: '# Report' } },
      { type: 'content_block_stop', index: 0 },
      { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: 1 } },
      { type: 'message_stop' },
    ];
    const body = frames.map(frame => 'event: ' + frame.type + '\\ndata: ' + JSON.stringify(frame) + '\\n\\n').join('');
    globalThis.fetch = async () => new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });`,
  timed: `
    const { runClaude } = require('./lib/providers.cjs');
    const text = await runClaude({ systemPrompt: 'bench', userMessage: 'bench', model: 'bench', key: 'k-bench', baseUrl: 'http://127.0.0.1:9', onEvent: () => {}, execute: async () => '' });
    if (text !== '# Report') throw new Error('Unexpected Claude benchmark result');`,
});

/** The first Streamable HTTP request to /api/mcp in a process: load the MCP route, then answer initialize. */
const MCP_FIRST_POST = probe({
  setup: `
    const express = require('express');
    const app = express();
    app.use(express.json());
    const listener = app.listen(0, '127.0.0.1');
    await new Promise(resolve => listener.once('listening', resolve));`,
  timed: `
    require('./lib/mcp.cjs').registerMcpRoutes(app, { store: { sessions: new Map() }, reports: {}, intelligence: {} });
    const response = await fetch('http://127.0.0.1:' + listener.address().port + '/api/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'bench', version: '1' } } }),
    });
    if (response.status !== 200) throw new Error('Unexpected MCP benchmark status ' + response.status);
    await response.json();`,
  cleanup: `await new Promise(resolve => listener.close(resolve));`,
});

/**
 * A version-2 index of `entries` names in 200 folders (src/dNNN/fNNNNN.txt), zero stat data and one
 * made-up object id, sorted as git sorts them; the same bytes as scripts/bench.py _bench_index.
 */
function benchIndex(entries = 40_000) {
  const head = Buffer.alloc(60);
  head.writeUInt32BE(0o100644, 24);
  const parts = [Buffer.from('DIRC'), Buffer.alloc(8)];
  parts[1].writeUInt32BE(2, 0);
  parts[1].writeUInt32BE(entries, 4);
  for (let n = 0; n < entries; n++) {
    const folder = String(Math.floor(n / 200)).padStart(3, '0');
    const name = Buffer.from(`src/d${folder}/f${String(n).padStart(5, '0')}.txt`);
    const length = Buffer.alloc(2);
    length.writeUInt16BE(name.length);
    const entry = Buffer.concat([head, length, name]);
    parts.push(entry, Buffer.alloc(8 - (entry.length % 8)));
  }
  const body = Buffer.concat(parts);
  return Buffer.concat([body, require('node:crypto').createHash('sha1').update(body).digest()]);
}

/**
 * A repository written by hand in the private home for the git isolation's builder: 10,000 packed
 * refs, 500 loose branches and 500 loose tags, an index of 40,000 entries in 200 folders (the builder
 * lists it with one git ls-files, the only git it starts) and a 2 MiB logs/HEAD; the same repository
 * as scripts/bench.py _shadow_repository.
 */
function shadowRepository(home) {
  const root = path.join(home, 'git-shadow-repo');
  const git = path.join(root, '.git');
  fs.mkdirSync(path.join(home, 'git-shadow-base'), { recursive: true });
  if (fs.existsSync(git)) return root;
  const hex = n => n.toString(16).padStart(40, '0');
  for (const folder of ['objects/info', 'objects/pack', 'refs/heads', 'refs/tags', 'logs'])
    fs.mkdirSync(path.join(git, folder), { recursive: true });
  fs.writeFileSync(path.join(git, 'HEAD'), 'ref: refs/heads/main\n');
  fs.writeFileSync(
    path.join(git, 'config'),
    '[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n[remote "origin"]\n' +
      '\tfetch = +refs/heads/*:refs/remotes/origin/*\n',
  );
  const packed = Array.from(
    { length: 10_000 },
    (_, n) => `${hex(n)} refs/remotes/origin/branch-${String(n).padStart(5, '0')}\n`,
  ).join('');
  fs.writeFileSync(path.join(git, 'packed-refs'), `# pack-refs with: peeled sorted \n${packed}`);
  fs.writeFileSync(path.join(git, 'refs', 'heads', 'main'), `${hex(1)}\n`);
  for (let n = 0; n < 500; n++) {
    const number = String(n).padStart(3, '0');
    fs.writeFileSync(path.join(git, 'refs', 'heads', `topic-${number}`), `${hex(n + 2)}\n`);
    fs.writeFileSync(path.join(git, 'refs', 'tags', `v${number}`), `${hex(n + 600)}\n`);
  }
  fs.writeFileSync(path.join(git, 'index'), benchIndex());
  const line = `${hex(0)} ${hex(1)} Bench <bench@example.invalid> 1767225600 +0000\tcommit\n`;
  fs.writeFileSync(
    path.join(git, 'logs', 'HEAD'),
    line.repeat(Math.floor((2 * 1024 * 1024) / line.length)),
  );
  return root;
}

/** Snippet: the builder over the generated repository; with reuse, the timed call finds it built. */
function shadowProbe(reuse) {
  return probe({
    setup: `
      const shadow = require('./lib/git-shadow.cjs');
      const home = process.env.THREATLINT_HOME;
      const root = require('node:fs').realpathSync(require('node:path').join(home, 'git-shadow-repo'));
      const builder = shadow.createShadowBuilder({ base: require('node:path').join(home, 'git-shadow-base') });
      ${reuse ? 'await builder.shadowFor(root);' : ''}`,
    timed: `await builder.shadowFor(root);`,
    cleanup: `builder.close();`,
  });
}

/** The git isolation's builder in a fresh process, in hundredths of a millisecond. */
const shadowBench = (name, about, reuse) =>
  Object.freeze({
    name,
    unit: 'ms',
    about,
    run: async ({ runs, home }) => {
      shadowRepository(home);
      const samples = [];
      let last;
      for (let index = 0; index < runs; index++) {
        last = await isolatedNode(shadowProbe(reuse), home);
        samples.push(Math.round(last.ms * 100) / 100);
      }
      return summarize(name, 'ms', samples, { modules: last.modules, heavy: last.heavy });
    },
  });

const BENCHES = Object.freeze([
  load(
    'workbench-load',
    './server.js',
    'Require server.js and build its default Workbench in a fresh process: paid by every hosted profile worker and the MCP stdio server',
    'server',
  ),
  timedProbe(
    'workbench-create',
    'Require server.js, then createWorkbench on the state directory: paid at desktop launch',
    WORKBENCH_CREATE,
  ),
  load(
    'agents-load',
    './lib/agents.cjs',
    'Read and assemble the 26 agent and 30 skill definitions',
  ),
  load('providers-load', './lib/providers.cjs', 'Load the model provider adapters'),
  load('scan-import-load', './lib/scan-import.cjs', 'Load the scan and report import pipeline'),
  load('mcp-load', './lib/mcp.cjs', 'Load the MCP server and its tools'),
  timedProbe(
    'claude-first-call',
    'Load the provider adapters and complete a first Claude run against a stubbed fetch: paid at the first review in a process',
    CLAUDE_FIRST_CALL,
  ),
  timedProbe(
    'mcp-first-post',
    'Load the MCP route and answer a first Streamable HTTP initialize on loopback: paid at the first MCP request in a process',
    MCP_FIRST_POST,
  ),
  ...require('./bench-hot-paths.cjs').hotPathBenches(summarize),
  shadowBench(
    'git-shadow-build',
    "The git isolation's builder: a first build of the tool's own git directory for a generated repository (10,000 packed and 1,001 loose refs, an index of 40,000 entries that git lists once), in a fresh process",
    false,
  ),
  shadowBench(
    'git-shadow-reuse',
    "The git isolation's builder: the same repository asked again, unchanged, so the generation is reused (the fingerprint only)",
    true,
  ),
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
