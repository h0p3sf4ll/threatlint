'use strict';
// Prompt surfaces: what each JavaScript surface hands a model, in full and as a golden skeleton.
//
// Usage:
//   node web/scripts/prompt-surfaces.cjs --list
//   node web/scripts/prompt-surfaces.cjs <surface> <case>              print the full text
//   node web/scripts/prompt-surfaces.cjs --skeleton <surface> <case>   print the golden form
//   THREATLINT_UPDATE_PROMPT_GOLDENS=1 node web/scripts/prompt-surfaces.cjs --write-goldens
//
// The JavaScript half of scripts/prompt_surfaces.py, with the same marker grammar <<tl:KIND:ARG>>
// (see that file's docstring). A golden, tests/fixtures/prompts/js.<surface>/<case>.txt, is the exact
// text one surface composes, with canonical agent and skill text replaced by markers; the composition
// stays literal. Each surface has a closed list of marker kinds and never uses the marker its own
// function defines, so the system-prompt golden shows how AGENTS[id].systemPrompt is composed. Shared
// marker values are checked against tests/fixtures/prompts/markers.sha256.json, which the Python
// kernel writes, so both runtimes' markers mean the same bytes.
//
// Renderers call production code with fakes at the model-call boundary (the provider override, the
// stdin a CLI child receives, the Anthropic client's stream call). Every render runs inside a guard
// that refuses and records each process start, connection and file-system write outside a temporary
// folder the renderer makes and removes (see withGuard, which names what it does not cover), whether
// the file is run by npm test or as a command.
// Regenerating needs THREATLINT_UPDATE_PROMPT_GOLDENS=1 (not THREATLINT_UPDATE_GOLDEN, which the
// requirement ledger uses); a golden never changes to make a test pass.
//
// Tests a move will disturb: these renderers reach production code by name, so moving or renaming
// one of these breaks this file although behaviour is unchanged (fix it in the same commit):
// agents.cjs (AGENTS, SKILLS, SKILL_MAP, CONTRACTS, DATA_DIR, parseMarkdown), codex.cjs (runCodex
// and its spawnImpl, codexPath and env options), pipeline.cjs (createPipeline's override, sessions,
// reports and integrations options; buildUserMessage), providers.cjs (TOOL_SCHEMAS), chat.cjs
// (SYSTEM_PROMPT), scan-import.cjs (parseScanReport, triage and its override option) with the
// fixture web/tests/fixtures/scan-import/invicti.json, and teams-app/bot.js through its behaviour:
// the module names it requires, its help reply listing "• `/command`" (sent before its first
// await), its "Running **<agent>**" reply, and the client's messages.stream request.

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');
const DATA = path.join(ROOT, 'src', 'threatlint', 'data');
const GOLDENS = path.join(ROOT, 'tests', 'fixtures', 'prompts');
const MARKER_HASHES = path.join(GOLDENS, 'markers.sha256.json');
const UPDATE_VARIABLE = 'THREATLINT_UPDATE_PROMPT_GOLDENS';
const RUNTIME = 'js';
const MARKER_SOURCE = '<<tl:([a-z][a-z-]*)(?::([A-Za-z0-9._=-]+))?>>';
const MARKER_START = '<<tl:';
// The kinds whose values both runtimes read from the same source files (markers.sha256.json).
const SHARED_KINDS = Object.freeze([
  'agent-file',
  'agent-body',
  'skill-body',
  'report-style',
  'contract-inputs',
  'contract-outputs',
  'contract-boundaries',
]);
const KINDS = Object.freeze([...SHARED_KINDS, 'system-prompt', 'input', 'repeat']);
const CONTRACT_FIELDS = Object.freeze(['inputs', 'outputs', 'boundaries']);
// A filler unit for large fake inputs; a run of at least REPEAT_MINIMUM copies becomes one marker.
const REPEAT_UNITS = Object.freeze({ digits: '0123456789' });
const REPEAT_MINIMUM = 4;
// What a golden must not hold (the same rule as the Python kernel): a drive letter not after a letter
// or a backslash, a home or temporary folder, or this script's temporary prefix.
const MACHINE_PATH =
  /(?<![A-Za-z\\])[A-Za-z]:[\\/]|\/Users\/|\/home\/|\/private\/var\/|\/var\/folders\/|AppData|tl-prompt-/g;
const TEMPORARY_PREFIX = 'tl-prompt-';

/** Join named parts so a golden shows where each starts and ends, trailing newlines included. */
function parts(...named) {
  return named.map(([name, text]) => `=== ${name} ===\n${text}\n=== end ${name} ===\n`).join('');
}

/** agents.cjs, refusing a THREATLINT_DATA_DIR that points away from the repository's data. */
function agentsModule() {
  const agents = require('../lib/agents.cjs');
  checkDataDir(agents.DATA_DIR);
  return agents;
}

function checkDataDir(dataDir) {
  if (path.resolve(dataDir) !== DATA)
    throw new Error(
      'THREATLINT_DATA_DIR points away from the repository data; the goldens describe the repository',
    );
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(path.join(DATA, file), 'utf8'));
}

function kindOf(marker) {
  const match = new RegExp(`^${MARKER_SOURCE}$`).exec(marker);
  if (!match) throw new Error(`malformed marker: ${marker}`);
  return match[1];
}

/**
 * Marker -> value for one agent and its own skills, limited to `kinds`. Fails closed on an unknown
 * agent, an empty value, or a value that already holds a marker.
 */
function canonicalValues(agentId, kinds = KINDS) {
  const { AGENTS, SKILLS, SKILL_MAP, CONTRACTS, parseMarkdown } = agentsModule();
  if (!Object.hasOwn(SKILL_MAP, agentId)) throw new Error(`unknown agent: ${agentId}`);
  const raw = fs.readFileSync(path.join(DATA, 'agents', `${agentId}.md`), 'utf8');
  const values = {
    [`<<tl:agent-file:${agentId}>>`]: raw,
    [`<<tl:agent-body:${agentId}>>`]: parseMarkdown(raw).body,
  };
  for (const skill of SKILL_MAP[agentId]) values[`<<tl:skill-body:${skill}>>`] = SKILLS[skill].body;
  values['<<tl:report-style>>'] = String(readJson('agent-contracts.json').reportStyle ?? '').trim();
  for (const field of CONTRACT_FIELDS)
    values[`<<tl:contract-${field}:${agentId}>>`] = CONTRACTS[agentId][field];
  values[`<<tl:system-prompt:${agentId}>>`] = AGENTS[agentId].systemPrompt;
  const allowed = new Set(kinds);
  const chosen = Object.fromEntries(
    Object.entries(values).filter(([marker]) => allowed.has(kindOf(marker))),
  );
  for (const [marker, value] of Object.entries(chosen))
    if (!value || value.includes(MARKER_START))
      throw new Error(`canonical value for ${marker} is empty or holds a marker`);
  return chosen;
}

/** SHA-256 of every shared marker's value, for all agents and skills (markers.sha256.json). */
function sharedMarkerHashes() {
  const hashes = {};
  for (const agentId of Object.keys(agentsModule().SKILL_MAP))
    for (const [marker, value] of Object.entries(canonicalValues(agentId, SHARED_KINDS)))
      hashes[marker] = crypto.createHash('sha256').update(value, 'utf8').digest('hex');
  return Object.fromEntries(
    Object.entries(hashes).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  );
}

/** Replace each value (longest first) with its marker, then runs of a filler unit when `repeat`. */
function compress(text, values, { repeat = false } = {}) {
  if (text.includes(MARKER_START))
    throw new Error("rendered text already contains '<<tl:'; a golden would be ambiguous");
  const ordered = Object.entries(values).sort(
    ([a, left], [b, right]) => right.length - left.length || (a < b ? -1 : a > b ? 1 : 0),
  );
  for (const [marker, value] of ordered) {
    if (!value || value.includes(MARKER_START))
      throw new Error(`value for ${marker} is empty or holds a marker`);
    text = text.split(value).join(marker);
  }
  if (repeat)
    for (const [name, unit] of Object.entries(REPEAT_UNITS)) {
      const escaped = unit.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      text = text.replace(
        new RegExp(`(?:${escaped}){${REPEAT_MINIMUM},}`, 'g'),
        run => `<<tl:repeat:${name}.${run.length / unit.length}>>`,
      );
    }
  return text;
}

/**
 * Replace every marker with its value. Fails closed (an error naming the marker) on a malformed or
 * unknown marker, a kind outside `allowed`, or a marker with no value.
 */
function expand(skeleton, values, allowed = KINDS) {
  const found = skeleton.match(new RegExp(MARKER_SOURCE, 'g')) || [];
  if (skeleton.split(MARKER_START).length - 1 !== found.length) {
    const bad = /<<tl:[^\n]{0,60}/.exec(skeleton);
    throw new Error(`malformed marker: ${bad ? bad[0] : MARKER_START}`);
  }
  const permitted = new Set(allowed);
  return skeleton.replace(new RegExp(MARKER_SOURCE, 'g'), (marker, kind, argument = '') => {
    if (!KINDS.includes(kind) || !permitted.has(kind))
      throw new Error(`marker not allowed here: ${marker}`);
    if (kind === 'repeat') {
      const [name, count] = argument.split('.');
      if (!Object.hasOwn(REPEAT_UNITS, name) || !/^\d+$/.test(count ?? ''))
        throw new Error(`unknown marker: ${marker}`);
      return REPEAT_UNITS[name].repeat(Number(count));
    }
    if (!Object.hasOwn(values, marker)) throw new Error(`unknown marker: ${marker}`);
    return values[marker];
  });
}

/** Every place in a golden that looks like a machine path. */
function machinePaths(text) {
  return [...text.matchAll(MACHINE_PATH)].map(match => match[0]);
}

// The file-system functions withScratch makes and removes its folder with, taken before the guard
// wraps them: the folder's parent is the system temporary folder, which a render may not write.
const FS_ORIGINAL = Object.freeze({ mkdtempSync: fs.mkdtempSync, rmSync: fs.rmSync });

/**
 * Run `work` with a temporary folder that is removed afterwards, whatever happens. While it lives,
 * and until its removal has finished, it is a folder a guarded render may write in: Node 22's
 * fs.rmSync is written in JavaScript and removes the folder and its files through the public
 * fs.rmdirSync and fs.unlinkSync, which the guard has wrapped (Node 24's is native and calls
 * neither). `remove(folder, options)` removes it (default: fs.rmSync as it was before the guard
 * wrapped it); a test passes one that removes through the public fs functions.
 */
async function withScratch(work, { remove = FS_ORIGINAL.rmSync } = {}) {
  const root = FS_ORIGINAL.mkdtempSync(path.join(os.tmpdir(), TEMPORARY_PREFIX));
  const key = comparable(fs.realpathSync.native(root));
  GUARD.roots.add(key);
  try {
    return await work(root);
  } finally {
    try {
      remove(root, { recursive: true, force: true });
    } finally {
      GUARD.roots.delete(key);
    }
  }
}

// ── Guard: a renderer starts no process, opens no connection and writes only its own folder ───────
//
// Every render runs inside withGuard. While one runs, each way Node starts a process (spawn, exec,
// execFile and fork, which all end in ChildProcess.prototype.spawn, and spawnSync, execSync and
// execFileSync) and each way it reaches the network (net and tls connects, which http, https, ws and
// fetch end in; http and https requests; dns lookups; globalThis.fetch) is refused, loopback
// included, and recorded. So is each file-system write whose path, after links are resolved, is not
// inside a folder withScratch made for the render (FS_WRITES: writes, appends, opens for writing,
// write streams, folders made or removed, renames, copies, links, removals, truncation, and mode and
// time changes through chmod and utimes, in fs and fs.promises). A recorded refusal fails the render even when the code under
// test caught it, so a fake that a move or rename leaves unapplied fails here instead of starting the
// real Semgrep or Codex CLI or writing into the home folder. The wrappers are installed once, when
// this file loads, and call the original whenever no render runs, so a module a render loads keeps
// working afterwards.
//
// Each top-level withGuard call is its own render, held in an AsyncLocalStorage store: renders that
// overlap each keep their own guard and refusals, and the timers, promises and callbacks a render
// starts inherit its store, so a process start, connection or write they make after the render has
// returned is refused too (only where it happens: the render has already been judged). The folders
// withScratch makes are writable to every render while they exist. Not covered: a module loaded
// before this file that kept its own reference to a synchronous child_process function or to an fs
// function (the asynchronous child_process ones still end in the prototype); a write through a file
// descriptor opened before the render; work that does not carry the render's async context, such
// as a callback of an event emitter, stream or socket made before the render and fired after it;
// a worker thread (worker_threads), whose own copies of these modules are not wrapped; and the ways
// out the gate review of phase 7 reproduced: fs.lutimes, fs.chown and fs.lchown (with their Sync
// and promises forms), which FS_WRITES does not list; a datagram (dgram) send with the caller's own
// lookup function, which never reaches dns.lookup; and process.binding('spawn_sync'), Node's
// internal process start, which bypasses child_process and starts a real process.

const GUARD = { renders: new (require('node:async_hooks').AsyncLocalStorage)(), roots: new Set() };

/** A path in the form the guard compares: Windows paths ignore case. */
function comparable(file) {
  return process.platform === 'win32' ? file.toLowerCase() : file;
}

/**
 * Where a write to `target` would land, with every link that exists resolved; null for a file
 * descriptor (it was opened through the guarded open) or a missing path. A dangling link is
 * returned unresolved, so it is never inside a folder and a write through it is refused.
 */
function writeTarget(target) {
  if (target === null || target === undefined || typeof target === 'number') return null;
  const text =
    target instanceof URL
      ? require('node:url').fileURLToPath(target)
      : Buffer.isBuffer(target)
        ? target.toString('utf8')
        : String(target);
  let existing = path.resolve(text);
  const rest = [];
  for (;;) {
    try {
      return comparable(path.join(fs.realpathSync.native(existing), ...rest));
    } catch {
      let present = false;
      try {
        present = Boolean(fs.lstatSync(existing));
      } catch {
        present = false;
      }
      const parent = path.dirname(existing);
      if (present || parent === existing) return `dangling or unreadable: ${existing}`;
      rest.unshift(path.basename(existing));
      existing = parent;
    }
  }
}

function insideScratch(real) {
  for (const root of GUARD.roots)
    if (real === root || real.startsWith(root.endsWith(path.sep) ? root : root + path.sep))
      return true;
  return false;
}

const WRITE_OPEN_FLAGS =
  fs.constants.O_WRONLY |
  fs.constants.O_RDWR |
  fs.constants.O_CREAT |
  fs.constants.O_APPEND |
  fs.constants.O_TRUNC;

/** Whether open flags (a string such as 'w' or 'r+', or a number) can change the file. */
function opensForWriting(flags) {
  if (flags === undefined || flags === null) return false;
  if (typeof flags === 'number') return (flags & WRITE_OPEN_FLAGS) !== 0;
  return /[wa+]/.test(String(flags));
}

// name -> the argument positions that name a path the call changes. open and openSync change a file
// only when their flags (argument 1) open it for writing.
const FS_WRITES = Object.freeze({
  writeFile: [0],
  appendFile: [0],
  createWriteStream: [0],
  open: [0],
  mkdir: [0],
  mkdtemp: [0],
  rename: [0, 1],
  copyFile: [1],
  cp: [1],
  symlink: [1],
  link: [1],
  rm: [0],
  rmdir: [0],
  unlink: [0],
  truncate: [0],
  chmod: [0],
  utimes: [0],
});
const OPENS = new Set(['open', 'openSync']);

function guardWrite(target, name, label, positions) {
  const original = target[name];
  if (typeof original !== 'function') return;
  const guarded = function (...args) {
    const render = GUARD.renders.getStore();
    if (render && (!OPENS.has(name) || opensForWriting(args[1])))
      for (const index of positions) {
        const real = writeTarget(args[index]);
        if (real !== null && !insideScratch(real))
          refuse(render, `${label} outside the temporary folder: ${real}`);
      }
    return original.apply(this, args);
  };
  const { promisify } = require('node:util');
  if (original[promisify.custom]) guarded[promisify.custom] = original[promisify.custom];
  target[name] = guarded;
}

function refuse(render, what) {
  render.violations.push(what);
  const after = render.open ? '' : ' after its render returned';
  const error = new Error(`prompt renderer guard refused ${what}${after}`);
  error.code = 'ERR_PROMPT_RENDER_GUARD';
  throw error;
}

function guardFunction(target, name, label) {
  const original = target[name];
  if (typeof original !== 'function') return;
  const guarded = function (...args) {
    const render = GUARD.renders.getStore();
    if (render) refuse(render, label);
    return original.apply(this, args);
  };
  const { promisify } = require('node:util');
  if (original[promisify.custom]) guarded[promisify.custom] = original[promisify.custom];
  target[name] = guarded;
}

function installGuard() {
  const childProcess = require('node:child_process');
  for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'])
    guardFunction(childProcess, name, `child_process.${name}`);
  guardFunction(childProcess.ChildProcess.prototype, 'spawn', 'a child process');
  const net = require('node:net');
  guardFunction(net.Socket.prototype, 'connect', 'a socket connect');
  for (const name of ['connect', 'createConnection']) guardFunction(net, name, `net.${name}`);
  const tls = require('node:tls');
  guardFunction(tls, 'connect', 'tls.connect');
  for (const [label, module] of [
    ['http', require('node:http')],
    ['https', require('node:https')],
  ])
    for (const name of ['request', 'get']) guardFunction(module, name, `${label}.${name}`);
  const dns = require('node:dns');
  for (const name of ['lookup', 'lookupService', 'resolve', 'resolve4', 'resolve6', 'resolveAny'])
    guardFunction(dns, name, `dns.${name}`);
  for (const name of ['lookup', 'lookupService', 'resolve', 'resolve4', 'resolve6', 'resolveAny'])
    guardFunction(dns.promises, name, `dns.promises.${name}`);
  guardFunction(globalThis, 'fetch', 'fetch');
  for (const [name, positions] of Object.entries(FS_WRITES)) {
    guardWrite(fs, name, `fs.${name}`, positions);
    guardWrite(fs, `${name}Sync`, `fs.${name}Sync`, positions);
    guardWrite(fs.promises, name, `fs.promises.${name}`, positions);
  }
}
installGuard();

/** Close a render: a recorded refusal fails it, before the work's own error or result. */
function settle(render, outcome) {
  render.open = false;
  const violations = render.violations.splice(0);
  if (violations.length)
    throw new Error(`prompt renderer guard violated: ${violations.join('; ')}`);
  if (outcome.failed) throw outcome.error;
  return outcome.value;
}

/**
 * Run `work` (sync or async) as one guarded render; a recorded refusal fails it. A call made inside
 * a render joins that render; overlapping top-level calls are separate renders.
 */
async function withGuard(work) {
  if (GUARD.renders.getStore()) return work();
  const render = { violations: [], open: true };
  let outcome;
  try {
    outcome = { value: await GUARD.renders.run(render, work) };
  } catch (error) {
    outcome = { failed: true, error };
  }
  return settle(render, outcome);
}

/** withGuard for synchronous work, such as reading the Teams bot's commands. */
function withGuardSync(work) {
  if (GUARD.renders.getStore()) return work();
  const render = { violations: [], open: true };
  let outcome;
  try {
    outcome = { value: GUARD.renders.run(render, work) };
  } catch (error) {
    outcome = { failed: true, error };
  }
  return settle(render, outcome);
}

// ── Surfaces ──────────────────────────────────────────────────────────────────────────────────────

/**
 * name -> { name, allowed: Set, cases(), render(case) -> Promise<{text, inputs}>,
 * agentOf(case, rendered), defines }; agentOf may read the case's own render result.
 */
const SURFACES = new Map();

function surface(name) {
  if (!SURFACES.has(name))
    throw new Error(
      `unknown surface: ${name}; known: ${[...SURFACES.keys()].join(', ') || 'none'}`,
    );
  return SURFACES.get(name);
}

function checked(name, kase) {
  const found = surface(name);
  if (found.defines && found.allowed.has(found.defines))
    throw new Error(`${name} may not use the marker its own function defines: ${found.defines}`);
  if (!found.cases().includes(kase)) throw new Error(`unknown case for ${name}: ${kase}`);
  return found;
}

/** The marker values one case may use: its agent's canonical values and the run's inputs. */
function valuesFor(found, kase, rendered) {
  // agentOf gives one agent, several (a run that chains agents), or none.
  const values = {};
  for (const agent of [].concat(found.agentOf(kase, rendered) || []))
    Object.assign(values, canonicalValues(agent, found.allowed));
  const inputs = Object.entries(rendered.inputs || {});
  if (inputs.length && !found.allowed.has('input'))
    throw new Error(`${found.name} renders inputs but does not allow input markers`);
  for (const [key, value] of inputs) values[`<<tl:input:${key}>>`] = value;
  return values;
}

/** Render one case in full. Rejects for an unknown surface or case before anything runs. */
async function render(name, kase) {
  const found = checked(name, kase);
  return withGuard(() => found.render(kase));
}

async function skeleton(name, kase, rendered) {
  const found = checked(name, kase);
  const result = rendered || (await withGuard(() => found.render(kase)));
  return compress(result.text, valuesFor(found, kase, result), {
    repeat: found.allowed.has('repeat'),
  });
}

function expandGolden(name, kase, golden, rendered) {
  const found = checked(name, kase);
  return expand(golden, valuesFor(found, kase, rendered), found.allowed);
}

function goldenPath(name, kase) {
  return path.join(GOLDENS, name, `${kase}.txt`);
}

/** Rewrite this runtime's goldens. Refuses unless UPDATE_VARIABLE is 1. Python writes the hashes. */
async function writeGoldens(env = process.env, root = GOLDENS) {
  if (env[UPDATE_VARIABLE] !== '1')
    throw new Error(`set ${UPDATE_VARIABLE}=1 to rewrite the prompt goldens`);
  const written = [];
  for (const [name, found] of SURFACES) {
    const directory = path.join(root, name);
    fs.mkdirSync(directory, { recursive: true });
    const cases = found.cases();
    for (const file of fs.readdirSync(directory))
      if (file.endsWith('.txt') && !cases.includes(file.slice(0, -4)))
        fs.rmSync(path.join(directory, file));
    for (const kase of cases) {
      const file = path.join(directory, `${kase}.txt`);
      fs.writeFileSync(file, Buffer.from(await skeleton(name, kase), 'utf8'));
      written.push(file);
    }
  }
  return written;
}

// ── The Workbench system prompt (AGENTS[id].systemPrompt) ────────────────────────────────────────

const BODY_KINDS = Object.freeze([
  'agent-body',
  'skill-body',
  'report-style',
  ...CONTRACT_FIELDS.map(field => `contract-${field}`),
]);
const agentIds = () => Object.keys(agentsModule().SKILL_MAP);
const SYNTHETIC_REPO = '/synthetic/repo';
const FAKE_MODEL = 'fake-model';
const SYNTHETIC_TARGET = 'Synthetic target: the login flow';
const FINDINGS_TEXT = '# Synthetic findings\n\nTL-001: synthetic finding in src/app.py:12.\n';

async function renderSystemPrompt(agentId) {
  return { text: parts(['prompt', agentsModule().AGENTS[agentId].systemPrompt]), inputs: {} };
}

// ── The Codex CLI runner (codex.cjs): the argv and stdin a Codex child would receive ─────────────

/** A spawn() stand-in that records its argv and stdin, then closes with exit 1: nothing starts. */
function recordingSpawn(seen) {
  const { EventEmitter } = require('node:events');
  const { PassThrough } = require('node:stream');
  return (command, argv) => {
    const child = new EventEmitter();
    const stdin = [];
    child.stdin = new PassThrough();
    child.stdin.on('data', chunk => stdin.push(chunk));
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = () => true;
    seen.push({ command, argv: [...argv], stdin });
    process.nextTick(() => child.emit('close', 1));
    return child;
  };
}

async function renderCodexStdin(agentId) {
  const { runCodex } = require('../lib/codex.cjs');
  const { buildUserMessage } = require('../lib/pipeline.cjs');
  const seen = [];
  await runCodex({
    systemPrompt: agentsModule().AGENTS[agentId].systemPrompt,
    userMessage: buildUserMessage(SYNTHETIC_REPO),
    model: FAKE_MODEL,
    repoPath: SYNTHETIC_REPO,
    env: {},
    codexPath: 'fake-cli',
    spawnImpl: recordingSpawn(seen),
  }).catch(() => null);
  if (seen.length !== 1)
    throw new Error(`${agentId}: expected one Codex child, saw ${seen.length}`);
  return {
    text: parts(
      ['argv', JSON.stringify([seen[0].command, ...seen[0].argv])],
      ['stdin', Buffer.concat(seen[0].stdin).toString('utf8')],
    ),
    inputs: {},
  };
}

// ── Tool schemas and the guided chat ─────────────────────────────────────────────────────────────

async function renderToolSchemas() {
  const { TOOL_SCHEMAS } = require('../lib/providers.cjs');
  return { text: parts(['tools', JSON.stringify(TOOL_SCHEMAS, null, 2)]), inputs: {} };
}

async function renderGuidedChat() {
  const { SYSTEM_PROMPT } = require('../lib/chat.cjs');
  return { text: parts(['system', SYSTEM_PROMPT]), inputs: {} };
}

// ── A Workbench review run (pipeline.cjs), captured at the provider override ─────────────────────

const PROVENANCE = Object.freeze({
  provider: 'github',
  repository: 'fixture/repo',
  branch: 'main',
  commit: 'a'.repeat(40),
});
const SOURCE_FILE = 'const access = true;\nhandle(access);\n';
// One request per case. agentIds: the selected agents; the rest is merged into the run message.
const REVIEW_CASES = Object.freeze({
  plain: { agentIds: ['appsec-auth-reviewer'] },
  target: { agentIds: ['appsec-auth-reviewer'], target: SYNTHETIC_TARGET },
  attachment: {
    agentIds: ['appsec-auth-reviewer'],
    attachment: { name: 'findings.md', content: FINDINGS_TEXT },
  },
  'attachment-truncated': {
    agentIds: ['appsec-auth-reviewer'],
    attachment: { name: 'findings.json', content: '0123456789'.repeat(10_050) },
  },
  semgrep: { agentIds: ['appsec-findings-reviewer'] },
  provenance: { agentIds: ['appsec-auth-reviewer'], provenance: PROVENANCE },
  chain: { agentIds: ['appsec-code-reviewer', 'appsec-security-test-planner'] },
  'chain-truncated': {
    agentIds: ['appsec-code-reviewer', 'appsec-security-test-planner'],
    upstreamFindings: [{ id: 'CR-001', title: '0123456789'.repeat(5_000) }],
  },
  ensemble: {
    agentIds: ['appsec-auth-reviewer'],
    ensemble: {
      enabled: true,
      consent: true,
      challengeRounds: 1,
      participants: [
        { id: 'local', consent: true, settings: { provider: 'lmstudio', model: 'fixture-local' } },
        { id: 'codex', consent: true, settings: { provider: 'codex', model: 'fixture-codex' } },
      ],
    },
  },
});

/** The model's answers in an ensemble run: an assessment per scope, then a challenge response. */
function ensembleAnswer(args) {
  if (args.maxIterations === 4) {
    const bundle = JSON.parse(args.userMessage.slice(args.userMessage.indexOf('{"candidates":')));
    return JSON.stringify({
      schemaVersion: 1,
      coverage: { assessment: 'unresolved', reason: 'Synthetic.', assumptions: [] },
      responses: bundle.candidates.map(item => ({
        findingId: item.id,
        assessment: 'supported',
        reason: 'Synthetic.',
        evidence: [],
        assumptions: [],
      })),
    });
  }
  const match = /PRIMARY SOURCE ASSIGNMENT[^\n]*\n([^\n]+)/.exec(args.userMessage);
  const files = match ? JSON.parse(match[1]) : [];
  return JSON.stringify({
    schemaVersion: 1,
    summary: 'Synthetic scoped review.',
    report: '# Synthetic report',
    coverage: { reviewedFiles: files, limitations: [] },
    findings: [
      {
        id: 'AUTH-1',
        title: 'Synthetic missing authorization',
        severity: 'HIGH',
        confidence: 'CONFIRMED',
        cwe: 'CWE-862',
        disposition: '',
        evidence: [{ path: files[0], line: 1, quote: 'const access = true;' }],
        assumptions: [],
        rationale: 'Synthetic.',
        remediation: 'Synthetic.',
        validation: 'NOT RUN: synthetic.',
      },
    ],
  });
}

async function renderReviewRun(kase) {
  const { createPipeline } = require('../lib/pipeline.cjs');
  const spec = REVIEW_CASES[kase];
  return withScratch(async scratch => {
    const repoPath = fs.realpathSync(scratch);
    fs.mkdirSync(path.join(repoPath, 'src'));
    for (const name of ['0000.js', '0001.js'])
      fs.writeFileSync(path.join(repoPath, 'src', name), SOURCE_FILE);
    const session = { id: 'session', repoPath, provenance: spec.provenance };
    const calls = [];
    const pipeline = createPipeline({
      sessions: { get: id => (id === 'session' ? session : null) },
      reports: {
        save: async agentId => ({
          id: `report-${agentId}`,
          summary: 'Synthetic summary.',
          findings: spec.upstreamFindings || [],
        }),
        metadata: report => ({ id: report.id }),
      },
      integrations: { semgrepVersion: async () => '1.99.0-fake' },
      override: async args => {
        calls.push(args);
        return spec.ensemble ? ensembleAnswer(args) : '# Synthetic report\nNo material findings.\n';
      },
    });
    const { agentIds, target, attachment, ensemble } = spec;
    const status = await pipeline.run(
      {
        sessionId: 'session',
        agentIds,
        provider: 'lmstudio',
        model: FAKE_MODEL,
        target,
        attachment,
        ensemble,
      },
      () => {},
      new AbortController(),
    );
    await pipeline.close();
    if (status !== 'complete') throw new Error(`${kase}: the run ended ${status}`);
    const order = args => JSON.stringify([args.agentId, args.maxIterations ?? 0, args.provider]);
    calls.sort((a, b) => (order(a) < order(b) ? -1 : order(a) > order(b) ? 1 : 0));
    const text = calls
      .map((args, index) => {
        const head = {
          agentId: args.agentId,
          provider: args.provider,
          transport: args.transport ?? null,
          purpose: args.purpose,
          maxIterations: args.maxIterations ?? null,
          images: args.images.length,
          history: args.history.length,
          repoPath: args.repoPath === repoPath ? '<the session repository>' : args.repoPath,
        };
        return parts(
          [`call ${index + 1}`, JSON.stringify(head)],
          [`system ${index + 1}`, args.systemPrompt],
          [`user ${index + 1}`, args.userMessage],
        );
      })
      .join('');
    return { text, inputs: { repo: repoPath } };
  });
}

/** The agents whose markers a review-run case may use: the agents it selects. */
const reviewAgent = kase => REVIEW_CASES[kase].agentIds;

// ── The Teams bot (teams-app/bot.js), captured at the Anthropic client's stream call ─────────────

const TEAMS_DIR = path.join(ROOT, 'teams-app');
const TEAMS_BOT = path.join(TEAMS_DIR, 'bot.js');
const TEAMS_TARGET = 'Synthetic target: the login flow';
let teamsBot = null;

/**
 * Load bot.js with fake framework modules (Bot Framework, restify, the Anthropic SDK) and a fake
 * model policy: no listener, no credentials, no model. Other repository modules it requires load
 * as they are, so a bot that composes through web/lib still renders here unchanged.
 */
function loadTeamsBot() {
  if (teamsBot) return teamsBot;
  const vm = require('node:vm');
  const seen = { handler: null, streams: [] };
  const fakes = {
    restify: {
      createServer: () => ({
        use() {},
        post() {},
        listen() {
          throw new Error('the Teams bot must not listen while rendering a golden');
        },
      }),
      plugins: { bodyParser: () => () => {} },
    },
    botbuilder: {
      BotFrameworkAdapter: class {},
      TurnContext: { removeRecipientMention: activity => activity.text },
      ActivityHandler: class {
        onMessage(handler) {
          seen.handler = handler;
        }
        onMembersAdded() {}
      },
    },
    '@anthropic-ai/sdk': class {
      constructor() {
        this.messages = {
          stream: async request => {
            seen.streams.push(request);
            return [];
          },
        };
      }
    },
    '../web/lib/model-policy.cjs': { scanModel: () => 'policy-scan-model' },
  };
  const fakeRequire = id => {
    if (Object.hasOwn(fakes, id)) return fakes[id];
    if (id.startsWith('node:')) return require(id);
    if (id.startsWith('.')) return require(path.resolve(TEAMS_DIR, id));
    throw new Error(`unexpected require ${id}`);
  };
  const module = { exports: {} };
  const params = 'exports, require, module, __filename, __dirname, process, console';
  const source = fs.readFileSync(TEAMS_BOT, 'utf8');
  const wrapper = vm.runInThisContext(`(function (${params}) {${source}\n})`, {
    filename: TEAMS_BOT,
  });
  const env = { BOT_APP_ID: 'fake-app-id', BOT_APP_PASSWORD: 'fake-app-password' };
  const quiet = { log() {}, error() {}, warn() {} };
  wrapper(module.exports, fakeRequire, module, TEAMS_BOT, TEAMS_DIR, { env }, quiet);
  teamsBot = seen;
  return seen;
}

/** Send one Teams message and return the replies and the model request it made, if any. */
async function teamsSay(text) {
  const seen = loadTeamsBot();
  const replies = [];
  const before = seen.streams.length;
  await seen.handler(
    { activity: { text }, sendActivity: async reply => replies.push(reply) },
    async () => {},
  );
  return { replies, requests: seen.streams.slice(before) };
}

/**
 * The bot's commands, read from its own help reply. The help path sends its reply before its first
 * await, so the list is read synchronously; a bot that stops doing so fails here, loudly.
 */
let teamsCommands = null;
function teamsCases() {
  if (!teamsCommands) {
    const replies = [];
    withGuardSync(() =>
      loadTeamsBot().handler(
        { activity: { text: 'help' }, sendActivity: async reply => replies.push(reply) },
        async () => {},
      ),
    );
    const commands = [...replies.join('\n').matchAll(/• `\/([a-z0-9-]+)`/g)].map(match => match[1]);
    if (!commands.length) throw new Error('the Teams help reply listed no commands');
    teamsCommands = [...commands, `${commands[0]}.target`];
  }
  return teamsCommands;
}

/** Each case's result carries the agent it ran, from the bot's own "Running **<agent>**" reply. */
async function renderTeams(kase) {
  const [command, variant] = kase.split('.');
  const { replies, requests } = await teamsSay(
    variant ? `/${command} ${TEAMS_TARGET}` : `/${command}`,
  );
  if (requests.length !== 1) throw new Error(`${kase}: expected one model request`);
  const running = /^Running \*\*([a-z0-9-]+)\*\*/.exec(replies[0] || '');
  if (!running) throw new Error(`${kase}: the bot did not say which agent it runs`);
  const { system, ...request } = requests[0];
  return {
    text: parts(['request', JSON.stringify(request, null, 2)], ['system', system]),
    inputs: {},
    agent: running[1],
  };
}

/** The agent a Teams case ran: read from that case's own render result, never from module state. */
function teamsAgent(_kase, rendered) {
  if (!rendered || typeof rendered.agent !== 'string')
    throw new Error('a Teams case names its agent only in its own render result');
  return rendered.agent;
}

// ── Scan-import triage (scan-import/model-triage.cjs), captured at the provider override ─────────

const TRIAGE_FIXTURE = path.join(ROOT, 'web', 'tests', 'fixtures', 'scan-import', 'invicti.json');
const TRIAGE_CASES = Object.freeze({
  'no-workspace': {},
  workspace: { workspace: { id: 'session-1', repoPath: SYNTHETIC_REPO } },
});

async function renderTriage(kase) {
  const scan = require('../lib/scan-import.cjs');
  const parsed = await scan.parseScanReport(fs.readFileSync(TRIAGE_FIXTURE));
  const calls = [];
  await withScratch(async emptyRepo => {
    await scan.triage(parsed, {
      settings: { provider: 'lmstudio', model: FAKE_MODEL },
      emptyRepo,
      filename: 'invicti.json',
      override: async args => {
        calls.push(args);
        return '{"verdicts":[]}';
      },
      ...TRIAGE_CASES[kase],
    });
  });
  return {
    text: calls
      .map((args, index) =>
        parts(
          [`call ${index + 1}`, JSON.stringify({ agentId: args.agentId, purpose: args.purpose })],
          [`system ${index + 1}`, args.systemPrompt],
          [`user ${index + 1}`, args.userMessage],
        ),
      )
      .join(''),
    inputs: {},
  };
}

// Surfaces whose composition differs from the Workbench system prompt today. A golden is not an
// approval: each row is a sign-off item for the owner.
const KNOWN_DRIFTS = Object.freeze({});

// ── The surface table ────────────────────────────────────────────────────────────────────────────

function register(...found) {
  for (const item of found)
    SURFACES.set(item.name, { defines: null, ...item, allowed: new Set(item.allowed) });
}

register(
  {
    name: 'js.system-prompt',
    allowed: BODY_KINDS,
    cases: agentIds,
    render: renderSystemPrompt,
    agentOf: kase => kase,
    defines: 'system-prompt',
  },
  {
    name: 'js.codex-stdin',
    allowed: ['system-prompt'],
    cases: agentIds,
    render: renderCodexStdin,
    agentOf: kase => kase,
  },
  {
    name: 'js.tool-schemas',
    allowed: [],
    cases: () => ['tools'],
    render: renderToolSchemas,
    agentOf: () => null,
  },
  {
    name: 'js.guided-chat',
    allowed: [],
    cases: () => ['system'],
    render: renderGuidedChat,
    agentOf: () => null,
  },
  {
    name: 'js.review-run',
    allowed: ['system-prompt', 'input', 'repeat'],
    cases: () => Object.keys(REVIEW_CASES),
    render: renderReviewRun,
    agentOf: reviewAgent,
  },
  {
    name: 'js.teams',
    allowed: ['system-prompt'],
    cases: teamsCases,
    render: renderTeams,
    agentOf: teamsAgent,
  },
  {
    name: 'js.scan-import-triage',
    allowed: ['system-prompt'],
    cases: () => Object.keys(TRIAGE_CASES),
    render: renderTriage,
    agentOf: () => 'appsec-findings-reviewer',
  },
);

// ── Command line ──────────────────────────────────────────────────────────────────────────────────

async function main(argv, io = { out: text => process.stdout.write(text), err: console.error }) {
  const flags = new Set(argv.filter(arg => arg.startsWith('--')));
  const names = argv.filter(arg => !arg.startsWith('--'));
  if (flags.has('--list')) {
    for (const [name, found] of SURFACES) io.out(`${name}: ${found.cases().join(' ')}\n`);
    return 0;
  }
  if (flags.has('--write-goldens')) {
    try {
      const written = await writeGoldens();
      io.out(`${written.length} files written under tests/fixtures/prompts\n`);
      return 0;
    } catch (error) {
      io.err(`ERROR: ${error.message}`);
      return 2;
    }
  }
  if (names.length !== 2) {
    io.err('ERROR: give a surface and a case, or --list');
    return 2;
  }
  const [name, kase] = names;
  try {
    checked(name, kase);
  } catch (error) {
    io.err(`ERROR: ${error.message}`);
    io.err(`Known surfaces: ${[...SURFACES.keys()].join(', ') || 'none'}`);
    return 2;
  }
  const rendered = await render(name, kase);
  io.out(flags.has('--skeleton') ? await skeleton(name, kase, rendered) : rendered.text);
  return 0;
}

module.exports = {
  ROOT,
  DATA,
  GOLDENS,
  MARKER_HASHES,
  UPDATE_VARIABLE,
  RUNTIME,
  SHARED_KINDS,
  KINDS,
  REPEAT_UNITS,
  SURFACES,
  KNOWN_DRIFTS,
  parts,
  checkDataDir,
  canonicalValues,
  sharedMarkerHashes,
  compress,
  expand,
  machinePaths,
  withScratch,
  withGuard,
  withGuardSync,
  surface,
  render,
  skeleton,
  expandGolden,
  goldenPath,
  writeGoldens,
  main,
};

if (require.main === module)
  main(process.argv.slice(2)).then(code => {
    process.exitCode = code;
  });
