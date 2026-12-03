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
// stdin a CLI child receives, the Anthropic client's stream call). Nothing starts a process or opens a
// connection; the only files written are under a temporary folder the renderer makes and removes.
// Regenerating needs THREATLINT_UPDATE_PROMPT_GOLDENS=1 (not THREATLINT_UPDATE_GOLDEN, which the
// requirement ledger uses); a golden never changes to make a test pass.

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

/** Run `work` with a temporary folder that is removed afterwards, whatever happens. */
async function withScratch(work) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), TEMPORARY_PREFIX));
  try {
    return await work(root);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

// ── Surfaces ──────────────────────────────────────────────────────────────────────────────────────

/** name -> { name, allowed: Set, cases(), render(case) -> Promise<{text, inputs}>, agentOf(case), defines } */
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
  const agent = found.agentOf(kase);
  const values = agent ? canonicalValues(agent, found.allowed) : {};
  const inputs = Object.entries(rendered.inputs || {});
  if (inputs.length && !found.allowed.has('input'))
    throw new Error(`${found.name} renders inputs but does not allow input markers`);
  for (const [key, value] of inputs) values[`<<tl:input:${key}>>`] = value;
  return values;
}

/** Render one case in full. Rejects for an unknown surface or case before anything runs. */
async function render(name, kase) {
  return checked(name, kase).render(kase);
}

async function skeleton(name, kase, rendered) {
  const found = checked(name, kase);
  const result = rendered || (await found.render(kase));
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
  parts,
  checkDataDir,
  canonicalValues,
  sharedMarkerHashes,
  compress,
  expand,
  machinePaths,
  withScratch,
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
