'use strict';

/**
 * Feature: what loading a Workbench module costs, and what it must keep doing.
 *
 * Every scenario that loads a module runs it in a fresh child process with a decoy home, so the
 * module cache, the default Workbench and the state directory belong to that scenario alone.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const WEB = path.resolve(__dirname, '..');

/** Prints which SDK families are in require.cache. Child code; used inside template strings. */
const HEAVY = `
  const heavy = () => {
    const files = Object.keys(require.cache).map(file => file.split(String.fromCharCode(92)).join('/'));
    const has = needle => files.some(file => file.includes('/node_modules/' + needle));
    return { anthropic: has('@anthropic-ai/'), mcp: has('@modelcontextprotocol/'), zod: has('zod/') };
  };
`;

/**
 * Runs `code` with `node -e` from web/ and returns the last JSON line it prints. The child gets a
 * decoy HOME and USERPROFILE, and SHELL=/bin/false so that outside node --test the Workbench never
 * starts the developer's login shell to read PATH. Test and state variables are removed unless the
 * scenario sets them through `env(decoy)`.
 */
function runChild(t, code, env = () => ({})) {
  const decoy = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-lazy-'));
  t.after(() => fs.rmSync(decoy, { recursive: true, force: true, maxRetries: 10 }));
  const childEnv = { ...process.env, HOME: decoy, USERPROFILE: decoy, SHELL: '/bin/false' };
  for (const name of ['NODE_TEST_CONTEXT', 'THREATLINT_HOME', 'THREATLINT_STATE_DIR']) {
    delete childEnv[name];
  }
  Object.assign(childEnv, env(decoy));
  const child = spawnSync(process.execPath, ['-e', code], {
    cwd: WEB,
    env: childEnv,
    encoding: 'utf8',
    timeout: 60_000,
  });
  assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
  return { decoy, seen: JSON.parse(child.stdout.trim().split('\n').at(-1)) };
}

/** A node --test-like child: the default Workbench keeps its state in memory. */
const inMemory = decoy => ({
  NODE_TEST_CONTEXT: 'child-v8',
  THREATLINT_HOME: path.join(decoy, 'config'),
  THREATLINT_STATE_DIR: path.join(decoy, 'state'),
});

/** A script outside node --test: the default Workbench keeps its state in THREATLINT_STATE_DIR. */
const onDisk = decoy => ({
  THREATLINT_HOME: path.join(decoy, 'config'),
  THREATLINT_STATE_DIR: path.join(decoy, 'state'),
});

const EXPORTS = {
  './server.js': [
    ['app', 'function'],
    ['server', 'object'],
    ['wss', 'object'],
    ['store', 'object'],
    ['close', 'function'],
    ['scanImports', 'object'],
    ['securityScanner', 'object'],
    ['intelligence', 'object'],
    ['generateReport', 'function'],
    ['createMcpServer', 'function'],
    ['createWorkbench', 'function'],
    ['buildUserMessage', 'function'],
    ['validateAttachment', 'function'],
    ['localRequest', 'function'],
  ],
  './lib/providers.cjs': [
    ['runClaude', 'function'],
    ['runOpenAi', 'function'],
    ['runResponses', 'function'],
    ['validateBaseUrl', 'function'],
    ['openAiTurn', 'function'],
    ['responsesTurn', 'function'],
    ['TOOL_SCHEMAS', 'object'],
    ['executeInspectionCalls', 'function'],
  ],
  './lib/mcp.cjs': [
    ['createMcpServer', 'function'],
    ['registerMcpRoutes', 'function'],
    ['MAX_REQUEST_BYTES', 'number'],
    ['MAX_RESULT_BYTES', 'number'],
  ],
  './lib/pipeline.cjs': [
    ['createPipeline', 'function'],
    ['runModel', 'function'],
    ['providerRequest', 'function'],
    ['validateAttachment', 'function'],
    ['buildUserMessage', 'function'],
    ['redact', 'function'],
  ],
};

describe('Feature: Workbench modules keep their exports', () => {
  for (const [specifier, expected] of Object.entries(EXPORTS)) {
    it(`Scenario: Given a fresh process, when ${specifier} is required, then its export names, order and value types are unchanged`, t => {
      const { seen } = runChild(
        t,
        `
          const loaded = require(${JSON.stringify(specifier)});
          const entries = Object.entries(loaded).map(([name, value]) => [name, typeof value]);
          console.log(JSON.stringify(entries));
          process.exit(0);
        `,
        inMemory,
      );
      assert.deepEqual(seen, expected);
    });
  }

  it('Scenario: Given a fresh process, when mcp.cjs is required, then its request and result limits are unchanged', t => {
    const { seen } = runChild(
      t,
      `
        const { MAX_REQUEST_BYTES, MAX_RESULT_BYTES } = require('./lib/mcp.cjs');
        console.log(JSON.stringify({ MAX_REQUEST_BYTES, MAX_RESULT_BYTES }));
      `,
    );
    assert.deepEqual(seen, { MAX_REQUEST_BYTES: 37748736, MAX_RESULT_BYTES: 2097152 });
  });
});

/** Which SDK families requiring each module puts in require.cache. */
const LOADS = {
  './server.js': { anthropic: false, mcp: true, zod: true },
  './lib/providers.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/pipeline.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/chat.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/scan-import.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/model-discovery.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/model-preferences.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/mcp.cjs': { anthropic: false, mcp: true, zod: true },
  './lib/agents.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/tools.cjs': { anthropic: false, mcp: false, zod: false },
};

describe('Feature: which SDKs loading a Workbench module pulls in', () => {
  for (const [specifier, expected] of Object.entries(LOADS)) {
    const loaded = Object.entries(expected)
      .filter(([, value]) => value)
      .map(([name]) => name);
    it(`Scenario: Given a fresh process, when ${specifier} is required, then the SDKs loaded are: ${loaded.join(', ') || 'none'}`, t => {
      const { seen } = runChild(
        t,
        `${HEAVY}
          require(${JSON.stringify(specifier)});
          console.log(JSON.stringify(heavy()));
          process.exit(0);
        `,
        inMemory,
      );
      assert.deepEqual(seen, expected);
    });
  }

  it('Scenario: Given a fresh process, when the SDK specifiers are resolved from web/lib, then each resolves without being loaded', t => {
    const { seen } = runChild(
      t,
      `${HEAVY}
        const paths = [require('node:path').join(process.cwd(), 'lib')];
        const specifiers = [
          '@anthropic-ai/sdk',
          '@modelcontextprotocol/sdk/server/mcp.js',
          '@modelcontextprotocol/sdk/server/streamableHttp.js',
          'zod',
        ];
        const resolved = specifiers.map(specifier => typeof require.resolve(specifier, { paths }));
        console.log(JSON.stringify({ resolved, heavy: heavy() }));
      `,
    );
    assert.deepEqual(seen.resolved, ['string', 'string', 'string', 'string']);
    assert.deepEqual(seen.heavy, { anthropic: false, mcp: false, zod: false });
  });
});

/** Child code: counts reads of sessions.json, then requires server.js. */
const COUNT_READS = `
  const fs = require('node:fs');
  const reads = [];
  const readFileSync = fs.readFileSync;
  fs.readFileSync = (file, ...rest) => {
    if (String(file).endsWith('sessions.json')) reads.push(String(file));
    return readFileSync(file, ...rest);
  };
`;

describe('Feature: requiring server.js builds the default Workbench (pinned as it is today)', () => {
  it('Scenario: Given a script outside node --test, when it only requires server.js, then the state directory is created', t => {
    const { decoy, seen } = runChild(
      t,
      `
        require('./server.js');
        console.log(JSON.stringify({ ok: true }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.equal(seen.ok, true);
    assert.equal(fs.existsSync(path.join(decoy, 'state')), true);
    assert.equal(fs.existsSync(path.join(decoy, '.threatlint')), false);
  });

  it('Scenario: Given saved session history, when a script only requires server.js, then sessions.json is read once', t => {
    const { seen } = runChild(
      t,
      `${COUNT_READS}
        const path = require('node:path');
        fs.mkdirSync(process.env.THREATLINT_STATE_DIR, { recursive: true });
        fs.writeFileSync(path.join(process.env.THREATLINT_STATE_DIR, 'sessions.json'), '[]');
        require('./server.js');
        console.log(JSON.stringify({ reads: reads.length }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.deepEqual(seen, { reads: 1 });
  });

  it('Scenario: Given a corrupt sessions.json, when a script requires server.js, then the require throws and the file is kept', t => {
    const { decoy, seen } = runChild(
      t,
      `
        const fs = require('node:fs');
        const path = require('node:path');
        fs.mkdirSync(process.env.THREATLINT_STATE_DIR, { recursive: true });
        fs.writeFileSync(path.join(process.env.THREATLINT_STATE_DIR, 'sessions.json'), '{corrupt');
        let message = null;
        try {
          require('./server.js');
        } catch (error) {
          message = error.message;
        }
        console.log(JSON.stringify({ message }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.match(seen.message, /^Session history could not be read; original data was preserved: /);
    const index = path.join(decoy, 'state', 'sessions.json');
    assert.equal(fs.readFileSync(index, 'utf8'), '{corrupt');
  });

  it('Scenario: Given the desktop start-up shape, when server.js is required and createWorkbench opens the same directory, then two stores read that directory', t => {
    const { seen } = runChild(
      t,
      `${COUNT_READS}
        const path = require('node:path');
        const directory = process.env.THREATLINT_STATE_DIR;
        fs.mkdirSync(directory, { recursive: true });
        fs.writeFileSync(path.join(directory, 'sessions.json'), '[]');
        const storeModule = require('./lib/store.cjs');
        const opened = [];
        const createStore = storeModule.createStore;
        storeModule.createStore = dir => {
          opened.push(dir);
          return createStore(dir);
        };
        const { createWorkbench } = require('./server.js');
        createWorkbench({ storageDir: directory });
        console.log(JSON.stringify({
          opened: opened.map(dir => dir === directory),
          reads: reads.length,
        }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.deepEqual(seen, { opened: [true, true], reads: 2 });
  });

  it('Scenario: Given server.js is required, when THREATLINT_STATE_DIR changes afterwards, then the default store keeps the directory it was built with', t => {
    const { decoy, seen } = runChild(
      t,
      `
        const path = require('node:path');
        const first = process.env.THREATLINT_STATE_DIR;
        const loaded = require('./server.js');
        process.env.THREATLINT_STATE_DIR = path.join(path.dirname(first), 'moved');
        console.log(JSON.stringify({ directory: loaded.store.directory }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.equal(fs.realpathSync(seen.directory), fs.realpathSync(path.join(decoy, 'state')));
    assert.equal(fs.existsSync(path.join(decoy, 'moved')), false);
  });

  it('Scenario: Given server.js is required, when its default exports are read twice, then they are the same objects and close stops that same server', t => {
    const { seen } = runChild(
      t,
      `
        const loaded = require('./server.js');
        const server = loaded.server;
        const store = loaded.store;
        server.listen(0, '127.0.0.1', async () => {
          const listening = loaded.server.listening;
          await loaded.close();
          console.log(JSON.stringify({
            sameServer: loaded.server === server,
            sameStore: loaded.store === store,
            listening,
            closed: !server.listening,
          }));
          process.exit(0);
        });
      `,
      inMemory,
    );
    assert.deepEqual(seen, { sameServer: true, sameStore: true, listening: true, closed: true });
  });
});

describe('Feature: runClaude honours cancellation before any provider work', () => {
  it('Scenario: Given an already-aborted signal, when runClaude is called, then it rejects with Cancelled, emits no event and sends no request', async t => {
    const { runClaude } = require('../lib/providers.cjs');
    const original = global.fetch;
    let requests = 0;
    global.fetch = async () => {
      requests++;
      throw new Error('no request may be sent');
    };
    t.after(() => {
      global.fetch = original;
    });
    const controller = new AbortController();
    controller.abort();
    const events = [];
    await assert.rejects(
      runClaude({
        systemPrompt: 'skills',
        userMessage: 'inspect',
        model: 'fixture',
        key: 'k-fixture',
        baseUrl: 'http://127.0.0.1:9/',
        onEvent: event => events.push(event),
        signal: controller.signal,
        execute: async () => '',
      }),
      { message: 'Cancelled' },
    );
    assert.deepEqual(events, []);
    assert.equal(requests, 0);
  });
});

/** Child code: a fetch stub that records requests and serves one short Anthropic Messages stream. */
const CLAUDE_FETCH = `
  const requests = [];
  const frames = [
    { type: 'message_start', message: { id: 'msg_pin', type: 'message', role: 'assistant', model: 'fixture', content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 0 } } },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: '# Report' } },
    { type: 'content_block_stop', index: 0 },
    { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: 1 } },
    { type: 'message_stop' },
  ];
  const newline = String.fromCharCode(10);
  const body = frames
    .map(frame => 'event: ' + frame.type + newline + 'data: ' + JSON.stringify(frame) + newline + newline)
    .join('');
  globalThis.fetch = async (url, init = {}) => {
    const headers = new Headers(init.headers);
    requests.push({
      url: String(url),
      redirect: init.redirect,
      apiKey: headers.get('x-api-key'),
      authorization: headers.get('authorization'),
      body: JSON.parse(init.body),
    });
    return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });
  };
  const claudeArgs = {
    systemPrompt: 'skills',
    userMessage: 'inspect',
    model: 'fixture',
    key: 'k-fixture',
    baseUrl: 'http://127.0.0.1:9',
    onEvent: () => {},
    execute: async () => '',
  };
`;

/** Child code: makes require('@anthropic-ai/sdk') fail the way a broken install does, with a path. */
const BREAK_ANTHROPIC = `
  const Module = require('node:module');
  const resolveFilename = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === '@anthropic-ai/sdk') {
      const error = new Error("Cannot find module '@anthropic-ai/sdk'" + String.fromCharCode(10) + 'Require stack:' + String.fromCharCode(10) + '- ' + __filename);
      error.code = 'MODULE_NOT_FOUND';
      throw error;
    }
    return resolveFilename.call(this, request, ...rest);
  };
`;

const MODEL_FAILED =
  'Model request failed. Check the model, credentials, region, and provider availability.';

describe('Feature: the Anthropic SDK loads on the first Claude run', () => {
  it('Scenario: Given providers.cjs is loaded, when the first runClaude completes against a stubbed stream, then the SDK is loaded and the request and result are unchanged', t => {
    const { seen } = runChild(
      t,
      `${HEAVY}${CLAUDE_FETCH}
        const { runClaude } = require('./lib/providers.cjs');
        const before = heavy().anthropic;
        runClaude(claudeArgs).then(text => {
          console.log(JSON.stringify({ before, after: heavy().anthropic, text, requests }));
        });
      `,
    );
    assert.equal(seen.before, false);
    assert.equal(seen.after, true);
    assert.equal(seen.text, '# Report');
    assert.equal(seen.requests.length, 1);
    const [request] = seen.requests;
    assert.equal(request.url, 'http://127.0.0.1:9/v1/messages');
    assert.equal(request.redirect, 'error');
    // SDK 1.x sends a direct API key as a bearer token; only the Bedrock route uses X-Api-Key.
    assert.equal(request.authorization, 'Bearer k-fixture');
    assert.equal(request.apiKey, null);
    assert.equal(request.body.model, 'fixture');
    assert.equal(request.body.max_tokens, 64000);
    assert.equal(request.body.system, 'skills');
    assert.equal(request.body.stream, true);
    assert.deepEqual(request.body.messages, [{ role: 'user', content: 'inspect' }]);
  });

  it('Scenario: Given the Anthropic SDK cannot be loaded, when runClaude is called twice, then each call rejects with the generic model message and no path or require stack', t => {
    const { seen } = runChild(
      t,
      `${BREAK_ANTHROPIC}${CLAUDE_FETCH}
        const { runClaude } = require('./lib/providers.cjs');
        const events = [];
        const attempt = () =>
          runClaude({ ...claudeArgs, onEvent: event => events.push(event) }).then(
            () => null,
            error => error.message,
          );
        (async () => {
          const messages = [await attempt(), await attempt()];
          console.log(JSON.stringify({ messages, events, requests: requests.length }));
        })();
      `,
    );
    assert.deepEqual(seen.messages, [MODEL_FAILED, MODEL_FAILED]);
    assert.deepEqual(seen.events, []);
    assert.equal(seen.requests, 0);
  });

  it('Scenario: Given an already-aborted signal and an SDK that cannot be loaded, when runClaude is called, then it rejects with Cancelled', t => {
    const { seen } = runChild(
      t,
      `${BREAK_ANTHROPIC}${CLAUDE_FETCH}
        const { runClaude } = require('./lib/providers.cjs');
        const controller = new AbortController();
        controller.abort();
        runClaude({ ...claudeArgs, signal: controller.signal }).then(
          () => console.log(JSON.stringify({ message: null })),
          error => console.log(JSON.stringify({ message: error.message })),
        );
      `,
    );
    assert.deepEqual(seen, { message: 'Cancelled' });
  });
});
