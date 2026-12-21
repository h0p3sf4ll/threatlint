'use strict';

/**
 * One harness for Workbench server tests: a private home and storage directory, a Workbench on a
 * free loopback port, JSON and WebSocket clients, and teardown registered on the test.
 *
 *   it('Scenario: ...', async t => {
 *     const harness = await startWorkbench(t, { runProvider: async () => '# Report\n' });
 *     const { sessionId } = await harness.createWorkspace('api', { 'app.py': 'print(1)\n' });
 *     const socket = await harness.connect();
 *     const events = await harness.run(socket, { action: 'run_pipeline', sessionId, ... });
 *   });
 *
 * For one Workbench shared by a suite, pass null instead of a test and close it yourself:
 *
 *   before(async () => { harness = await startWorkbench(null, options); });
 *   after(() => harness?.close());
 *
 * (node:test runs an after() registered inside a before() hook as soon as that hook returns, so
 * the suite has to own the teardown.)
 *
 * Require this helper instead of ../server.js. server.js builds a default Workbench as a side
 * effect of require, and a Workbench reads THREATLINT_HOME both when it is created (saved AWS
 * settings, which can start a sign-in on listen) and on every settings request. The private home
 * is therefore in place before the server is first required and stays until the Workbench closes.
 *
 * External I/O fails closed: without a runProvider no model is called, and the integrations default
 * to "Semgrep is not installed", no network and no threatlint CLI. Pass fakes for what a test uses.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { WebSocket } = require('ws');
const { collectRun } = require('./socket-run.cjs');
const { convertToPdf } = require('./pdf.cjs');

const DIRECTORY_PREFIX = 'threatlint-harness-';
/** The team library's settings (lib/shared-library/config.cjs), unset unless a test passes them. */
const SHARED_LIBRARY_OFF = Object.freeze({
  THREATLINT_SUPABASE_URL: undefined,
  THREATLINT_SUPABASE_PUBLISHABLE_KEY: undefined,
  THREATLINT_SUPABASE_ALLOWED_HOSTS: undefined,
  THREATLINT_SUPABASE_SIGN_IN: undefined,
});
/** The GitHub App's settings (lib/github-app.cjs ENV and its key), which override the private home's file. */
const GITHUB_APP_OFF = Object.freeze({
  THREATLINT_GITHUB_APP_ID: undefined,
  THREATLINT_GITHUB_APP_INSTALLATION_ID: undefined,
  THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE: undefined,
  THREATLINT_GITHUB_APP_PRIVATE_KEY: undefined,
  THREATLINT_GITHUB_API_URL: undefined,
});

// process.env is shared by every harness in the process, so overrides are layered: the newest live
// harness wins, and a variable returns to its original value only when no live harness sets it.
// Closing harnesses in any order therefore never points the process at a removed directory while
// another Workbench is running, and never leaves a private home behind in the environment.
const layers = [];
const originals = new Map();

function applyEnvironment() {
  for (const [name, original] of [...originals]) {
    const layer = layers.findLast(values => Object.hasOwn(values, name));
    const value = layer ? layer[name] : original;
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
    if (!layer) originals.delete(name);
  }
}

/** Applies { NAME: value | undefined (unset) } and returns the function that withdraws it. */
function pushEnvironment(values) {
  for (const name of Object.keys(values)) {
    if (!originals.has(name)) originals.set(name, process.env[name]);
  }
  layers.push(values);
  applyEnvironment();
  return () => {
    const index = layers.indexOf(values);
    if (index === -1) return;
    layers.splice(index, 1);
    applyEnvironment();
  };
}

function refuseModelCalls() {
  throw new Error('The test harness makes no model calls: pass a runProvider fake');
}

/**
 * Deterministic on every machine: no local Semgrep probe, no CLI login probe, no network, no
 * Python CLI (the Sidekick CLI included) and no Python PDF converter. The page asks for /api/config
 * (the login probes), /api/semgrep/engine (a Python probe of the Semgrep engine) and, on the
 * Sidekick page, /api/sidekick/loadouts and /api/sidekick/actions at load.
 */
const OFFLINE_INTEGRATIONS = Object.freeze({
  semgrepVersion: async () => null,
  // No claude, codex or gh login is consulted: no credential sources.
  credentialSources: async () => ({}),
  semgrepEngineStatus: async () => {
    const hint = 'pass integrations.semgrepEngineStatus';
    throw new Error(`The test harness runs no Semgrep engine probe: ${hint}`);
  },
  // Writes a PDF-signed file instead of running md_to_pdf.py (see helpers/pdf.cjs).
  convertToPdf,
  fetchImpl: async url => {
    const hint = 'pass integrations.fetchImpl';
    throw new Error(`The test harness makes no network calls (${url}): ${hint}`);
  },
  threatlintCli: async args => {
    const command = Array.isArray(args) ? args.join(' ') : String(args);
    throw new Error(`The test harness runs no CLI (${command}): pass integrations.threatlintCli`);
  },
  // The Sidekick routes run `threatlint sidekick …` through Python, after the launcher's probe of
  // every interpreter on PATH; the Sidekick page asks for loadouts and actions at load.
  sidekickCli: async args => {
    const command = ['sidekick', ...(Array.isArray(args) ? args : [args])].join(' ');
    throw new Error(
      `The test harness runs no Sidekick CLI (${command}): pass integrations.sidekickCli`,
    );
  },
});

function offlineIntegrations(overrides = {}) {
  return { ...OFFLINE_INTEGRATIONS, ...overrides };
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
}

/**
 * options are createWorkbench options (runProvider, integrations, sourceManagers, runtimeScanner)
 * plus `env`: extra environment for the life of the Workbench, undefined to unset a variable. The
 * THREATLINT_SUPABASE_* and GitHub App variables are unset unless `env` sets them.
 * storageDir is not accepted: the harness owns storage so that teardown can remove it.
 *
 * Returns { workbench, base, api, request, connect, run, createWorkspace, close, root, home,
 * storage }. Everything the harness creates lives under `root`, which close() removes.
 */
async function startWorkbench(t, options = {}) {
  if (t != null && typeof t.after !== 'function') {
    throw new TypeError('startWorkbench(t, options) needs the test context, or null');
  }
  const { env = {}, ...workbenchOptions } = options;
  if (Object.hasOwn(workbenchOptions, 'storageDir')) {
    throw new TypeError('storageDir belongs to the harness; read harness.storage instead');
  }

  const root = fs.mkdtempSync(path.join(os.tmpdir(), DIRECTORY_PREFIX));
  const home = path.join(root, 'home');
  const storage = path.join(root, 'storage');
  const sockets = new Set();
  let workbench = null;
  let restoreEnvironment = () => {};
  let closing = null;

  async function teardown() {
    try {
      for (const socket of sockets) socket.terminate();
      if (workbench) await workbench.close();
    } finally {
      restoreEnvironment();
      // Windows can hold a just-closed file for a moment; retry rather than leave the directory.
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    }
  }
  /** Idempotent, so a test may close early and the registered teardown still passes. */
  const close = () => {
    closing ||= teardown();
    return closing;
  };
  if (t) t.after(close);

  let base;
  try {
    fs.mkdirSync(home);
    restoreEnvironment = pushEnvironment({
      // No team library (a Supabase project) unless the test names one: the developer's own
      // configuration never reaches a test Workbench.
      ...SHARED_LIBRARY_OFF,
      // Nor does a saved GitHub App: listing the source connections would mint a token with its key.
      ...GITHUB_APP_OFF,
      ...env,
      THREATLINT_HOME: home,
      // Outside node --test the default Workbench built by require('../server.js') keeps state on
      // disk; this keeps that state out of ~/.threatlint/workbench as well.
      THREATLINT_STATE_DIR: path.join(root, 'default-state'),
    });
    const integrations = offlineIntegrations(workbenchOptions.integrations);
    // Required here, not at the top of the file: see the note on THREATLINT_HOME above.
    const { createWorkbench } = require('../../server.js');
    workbench = createWorkbench({
      ...workbenchOptions,
      // After the spread: an explicit `runProvider: undefined` must not reach a real model either.
      runProvider: workbenchOptions.runProvider ?? refuseModelCalls,
      integrations,
      storageDir: storage,
    });
    await listen(workbench.server);
    base = `http://127.0.0.1:${workbench.server.address().port}`;
  } catch (error) {
    await close();
    throw error;
  }

  /**
   * One JSON request. `body` is the parsed JSON, the text of a non-JSON response, or null when the
   * response is empty (204). Fetch binary downloads from `base` directly.
   */
  async function request(method, route, payload, headers = {}) {
    const response = await fetch(base + route, {
      method,
      headers: { 'Content-Type': 'application/json', ...headers },
      ...(payload === undefined ? {} : { body: JSON.stringify(payload) }),
    });
    const text = await response.text();
    const json = /\bjson\b/i.test(response.headers.get('content-type') || '');
    let body = null;
    if (text) body = json ? JSON.parse(text) : text;
    return { status: response.status, body, headers: response.headers };
  }

  /** GET without a payload, POST with one; request() covers the other methods. */
  function api(route, payload, headers) {
    return request(payload === undefined ? 'GET' : 'POST', route, payload, headers);
  }

  /** An open WebSocket from the Workbench's own origin; teardown terminates it. */
  function connect(socketOptions = {}) {
    return new Promise((resolve, reject) => {
      const address = base.replace('http:', 'ws:');
      const socket = new WebSocket(address, { origin: base, ...socketOptions });
      sockets.add(socket);
      // Stays attached after open: a later connection error then reaches the run collector (or
      // nobody) instead of crashing the test process as an unhandled 'error' event.
      socket.on('error', reject);
      socket.once('open', () => resolve(socket));
      socket.once('close', () => sockets.delete(socket));
    });
  }

  function run(socket, payload, runOptions) {
    return collectRun(socket, payload, runOptions);
  }

  /**
   * A synthetic repository under the harness root, opened as a workspace.
   * files maps 'posix/relative/path' to content. Returns { sessionId, repoPath }.
   */
  async function createWorkspace(name, files = { 'README.md': '# Synthetic fixture\n' }) {
    if (!name || path.basename(name) !== name) throw new TypeError('Use a plain directory name');
    const repoPath = path.join(root, 'workspaces', name);
    fs.mkdirSync(repoPath, { recursive: true });
    for (const [relative, content] of Object.entries(files)) {
      const file = path.join(repoPath, ...relative.split('/'));
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, content);
    }
    const opened = await api('/api/session/local', { repoPath });
    if (opened.status !== 200) {
      throw new Error(`Workspace ${name} was not opened: ${JSON.stringify(opened.body)}`);
    }
    return opened.body;
  }

  return {
    workbench,
    base,
    api,
    request,
    connect,
    run,
    createWorkspace,
    close,
    root,
    home,
    storage,
  };
}

module.exports = { startWorkbench, offlineIntegrations, OFFLINE_INTEGRATIONS, DIRECTORY_PREFIX };
