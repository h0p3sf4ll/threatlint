'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const { providerRequest, runModel } = require('../lib/pipeline.cjs');
const { credentialSources } = require('../lib/model-catalog.cjs');
const { registerWorkspaceRoutes } = require('../lib/routes/workspace.cjs');

function isolatedCodex(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-daybreak-access-'));
  const original = Object.fromEntries(
    ['OPENAI_API_KEY', 'CODEX_HOME', 'PATH'].map(name => [name, process.env[name]]),
  );
  delete process.env.OPENAI_API_KEY;
  process.env.CODEX_HOME = directory;
  t.after(() => {
    for (const [name, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return directory;
}

test('Daybreak with no API key uses Codex login and preserves its selected provider', async t => {
  const directory = isolatedCodex(t);
  fs.writeFileSync(
    path.join(directory, 'auth.json'),
    JSON.stringify({
      auth_mode: 'chatgpt',
      tokens: { access_token: 'synthetic-oauth-must-not-be-an-api-key' },
    }),
  );
  const settings = providerRequest({ provider: 'daybreak', codexDaybreak: false });
  assert.equal(settings.provider, 'daybreak');
  assert.equal(settings.transport, 'codex');
  assert.equal(settings.daybreakBlue, true);
  assert.equal(settings.model, 'gpt-6-sol');
  assert.equal(settings.key, null);
  assert.equal(settings.baseUrl, null);
  let observed;
  await runModel({
    settings,
    systemPrompt: 'Rules',
    userMessage: 'Review',
    repoPath: directory,
    override: args => {
      observed = args;
      return '# Report';
    },
  });
  assert.equal(observed.provider, 'daybreak');
  assert.equal(observed.transport, 'codex');
  assert.equal(observed.daybreakBlue, true);
  assert.equal(observed.key, null);
});

/**
 * pipeline.cjs and codex.cjs loaded again as a pair whose Codex runs on spawnImpl, a stand-in.
 * codex.cjs takes node:child_process's spawn when it loads and runModel passes no spawn seam to
 * it, so both are loaded with spawn replaced; the cached copies come back after the test. The
 * child-process guard refuses a real codex, a stub one included, and this starts nothing.
 */
function pipelineWithSpawn(t, spawnImpl) {
  const names = ['../lib/pipeline.cjs', '../lib/codex.cjs'].map(name => require.resolve(name));
  const cached = names.map(name => require.cache[name]);
  t.after(() => {
    names.forEach((name, index) => {
      if (cached[index]) require.cache[name] = cached[index];
      else delete require.cache[name];
    });
  });
  t.mock.method(require('node:child_process'), 'spawn', spawnImpl);
  for (const name of names) delete require.cache[name];
  return require('../lib/pipeline.cjs');
}

/** A stand-in Codex process: once its prompt has been written, it reports one finished report. */
function codexStandIn(events) {
  const child = new EventEmitter();
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.kill = () => true;
  child.stdin.resume();
  child.stdin.on('finish', () => {
    child.stdout.end(events.map(event => `${JSON.stringify(event)}\n`).join(''));
    child.stderr.end();
    setImmediate(() => child.emit('close', 0));
  });
  return child;
}

test('Daybreak fallback executes Codex with Blue enabled and never calls the API', async t => {
  const directory = isolatedCodex(t);
  // Only found on PATH, never started: Codex's executable() looks for codex.exe on Windows.
  const executable = path.join(directory, process.platform === 'win32' ? 'codex.exe' : 'codex');
  fs.writeFileSync(executable, '', { mode: 0o700 });
  process.env.PATH = `${directory}${path.delimiter}${process.env.PATH}`;
  t.mock.method(global, 'fetch', () => {
    throw new Error('No API request is allowed for a Codex login');
  });
  const calls = [];
  const fresh = pipelineWithSpawn(t, (file, args, options) => {
    calls.push({ file, args, env: options.env });
    return codexStandIn([
      {
        type: 'item.completed',
        item: { type: 'agent_message', text: '# Codex Daybreak report' },
      },
      { type: 'turn.completed', turn: { status: 'completed' } },
    ]);
  });
  const result = await fresh.runModel({
    settings: fresh.providerRequest({ provider: 'daybreak' }),
    systemPrompt: 'Rules',
    userMessage: 'Review',
    repoPath: directory,
    onEvent: () => {},
  });
  assert.equal(result, '# Codex Daybreak report');
  assert.equal(calls.length, 1);
  const [{ file, args, env }] = calls;
  assert.equal(file, executable);
  assert.ok(args.includes('daybreak=true'), JSON.stringify(args));
  assert.ok(args.includes('read-only'), JSON.stringify(args));
  assert.equal(args[args.indexOf('--model') + 1], 'gpt-6-sol');
  assert.equal(env.OPENAI_API_KEY, undefined);
});

test('Daybreak API credentials take priority over the Codex fallback', t => {
  const directory = isolatedCodex(t);
  fs.writeFileSync(
    path.join(directory, 'auth.json'),
    JSON.stringify({ auth_mode: 'apikey', OPENAI_API_KEY: 'synthetic-saved-key' }),
  );
  assert.equal(providerRequest({ provider: 'daybreak' }).key, 'synthetic-saved-key');
  process.env.OPENAI_API_KEY = 'synthetic-env-key';
  const configured = providerRequest({ provider: 'daybreak' });
  assert.equal(configured.key, 'synthetic-env-key');
  const explicit = providerRequest({ provider: 'daybreak', openaiApiKey: 'synthetic-session-key' });
  assert.equal(explicit.key, 'synthetic-session-key');
  for (const settings of [configured, explicit]) {
    assert.equal(settings.transport, undefined);
    assert.equal(settings.baseUrl, 'https://api.openai.com/v1');
    assert.equal(settings.daybreakBlue, false);
  }
});

test('Daybreak credential discovery reports Codex login without asserting program entitlement', async t => {
  const home = isolatedCodex(t);
  const options = {
    home,
    env: { CODEX_HOME: home },
    run: async () => ({ stdout: '' }),
    claudeCodeStatus: async () => ({ source: null }),
    codexStatus: async () => ({ installed: true, loggedIn: true, source: 'Codex login (ChatGPT)' }),
  };
  assert.equal((await credentialSources(options)).daybreak, 'Codex login (ChatGPT)');
  assert.equal(
    (
      await credentialSources({
        ...options,
        env: { ...options.env, OPENAI_API_KEY: 'synthetic-key' },
      })
    ).daybreak,
    'OPENAI_API_KEY',
  );
  assert.equal(
    (
      await credentialSources({
        ...options,
        codexStatus: async () => ({ installed: true, loggedIn: false, source: null }),
      })
    ).daybreak,
    null,
  );
});

async function modelRoute(integrations, body = { provider: 'daybreak' }) {
  const routes = new Map();
  registerWorkspaceRoutes(
    {
      get() {},
      delete() {},
      post(route, handler) {
        routes.set(route, handler);
      },
    },
    { store: { sessions: new Map() }, reports: {}, integrations },
  );
  let status, payload;
  await routes.get('/api/models')(
    { body },
    {
      headersSent: false,
      status(code) {
        status = code;
        return this;
      },
      json(value) {
        payload = value;
      },
    },
  );
  return { status, payload };
}

test('Daybreak model route detects a signed-in Codex account when no API key is configured', async () => {
  const result = await modelRoute({
    resolveKey: async () => ({ key: '', source: null }),
    codexStatus: async () => ({ installed: true, loggedIn: true, source: 'Codex login (ChatGPT)' }),
    fetchImpl: () => {
      throw new Error('Codex login must not query the API');
    },
  });
  assert.equal(result.status, 200);
  assert.deepEqual(result.payload, {
    source: 'Codex login (ChatGPT)',
    transport: 'codex',
    models: [{ id: 'gpt-6-sol', name: 'GPT-6 Sol · Daybreak Blue' }],
  });
});

test('Daybreak model route preserves API-key priority without checking Codex', async () => {
  const result = await modelRoute({
    resolveKey: async () => ({ key: 'synthetic-key', source: 'session' }),
    codexStatus: () => {
      throw new Error('An API key must not switch accounts');
    },
  });
  assert.equal(result.status, 200);
  assert.equal(result.payload.source, 'session');
  assert.equal(result.payload.transport, undefined);
});

for (const installed of [true, false])
  test(`Daybreak model route explains missing Codex ${installed ? 'login' : 'installation'}`, async () => {
    const result = await modelRoute({
      resolveKey: async () => ({ key: '', source: null }),
      codexStatus: async () => ({ installed, loggedIn: false, source: null }),
    });
    assert.equal(result.status, 401);
    assert.match(result.payload.error, installed ? /codex login/ : /Install Codex/);
    assert.match(result.payload.error, /API key/);
  });

for (const provider of ['codex', 'daybreak'])
  for (const installed of [true, false])
    test(`Given the web version and ${installed ? 'a signed-out' : 'no'} Codex, when ${provider} models are loaded, then the error points to Settings and not to a terminal`, async () => {
      const result = await modelRoute(
        {
          env: { THREATLINT_PROFILE_WORKER: '1' },
          resolveKey: async () => ({ key: '', source: null }),
          codexStatus: async () => ({ installed, loggedIn: false, source: null }),
        },
        { provider },
      );
      assert.equal(result.status, 401);
      assert.match(
        result.payload.error,
        installed ? /Sign in to Codex in Settings/ : /profile runtime/,
      );
      assert.doesNotMatch(result.payload.error, /codex login/);
      if (provider === 'daybreak') assert.match(result.payload.error, /API key/);
    });
