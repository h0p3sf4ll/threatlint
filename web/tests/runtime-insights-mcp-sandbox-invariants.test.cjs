'use strict';

const { describe, it, before, after, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createSandboxRuntime } = require('../lib/runtime-sandbox.cjs');
const { AUTH_TYPES } = require('../lib/runtime.cjs');
const { pythonPath } = require('../lib/avit-batch.cjs');
const { VALID_AUTH } = require('./helpers/runtime-auth-fixtures.cjs');

const BRIDGE = path.join(__dirname, '..', '..', 'src', 'threatlint', 'runtime_workbench.py');
// python() would otherwise probe every interpreter on PATH; the fake spawn never runs it.
const FAKE_PYTHON = 'synthetic-python-not-run';
const FAKE_PYTHONPATH = path.join(os.tmpdir(), 'synthetic-pythonpath');
const saved = {};
const spawned = [];
let repo;

before(() => {
  for (const name of ['THREATLINT_PYTHON', 'PYTHONPATH']) saved[name] = process.env[name];
  process.env.THREATLINT_PYTHON = FAKE_PYTHON;
  process.env.PYTHONPATH = FAKE_PYTHONPATH;
  repo = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-sandbox-invariants-'));
});
after(() => {
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(repo, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});
// Every child must close: an open one keeps its real 30-minute timer alive.
afterEach(() => {
  for (const child of spawned.splice(0)) {
    if (!child.closed) child.emit('close', null);
  }
});

function harness() {
  const children = [];
  const liveCalls = [];
  const live = {
    active: false,
    start: config => {
      liveCalls.push(['start', config]);
      return { id: 'live' };
    },
    get: id => {
      liveCalls.push(['get', id]);
      throw new Error('Scan not found');
    },
    cancel: id => {
      liveCalls.push(['cancel', id]);
      return true;
    },
    exportScan: id => {
      liveCalls.push(['export', id]);
      return {};
    },
  };
  const spawnImpl = (command, args, options) => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kills = [];
    child.kill = signal => {
      child.kills.push(signal);
    };
    child.stdin = {
      end: text => {
        child.input = JSON.parse(text);
      },
    };
    Object.assign(child, { command, args, options, closed: false });
    child.once('close', () => {
      child.closed = true;
    });
    children.push(child);
    spawned.push(child);
    return child;
  };
  const store = { sessions: new Map([['ws', { id: 'ws', repoPath: repo }]]) };
  const runtime = createSandboxRuntime({
    live,
    store,
    spawnImpl,
    resolveSource: async () => {
      throw new Error('resolveSource is not used by these scenarios');
    },
  });
  return { runtime, children, liveCalls };
}

function config(overrides = {}) {
  return {
    source: { workspaceId: 'ws', confirmBuild: true },
    authorization: { confirmed: true, reason: 'owned synthetic sandbox' },
    paths: ['/'],
    auth: { type: 'bearer', token: 'synthetic-token' },
    limits: { maxRequests: 10 },
    ...overrides,
  };
}

const line = value => `${JSON.stringify(value)}\n`;
const result = (extra = {}) => ({
  responses: [
    { id: '0', status: 200, headers: [['content-type', 'text/plain']], body: 'ok', elapsed_ms: 12 },
  ],
  identities: { 0: { path: '/', identity: 'primary' } },
  cleanup: 'complete',
  ...extra,
});

function complete(child, payload = result()) {
  child.stdout.emit('data', line({ result: payload }));
  child.emit('close', 0);
}

describe('Feature: isolated scans accept only sandbox test credentials', () => {
  for (const type of [
    'oauth-client-credentials',
    'oauth-refresh-token',
    'oauth-password',
    'form-login',
    'mtls',
    'browser-state',
    'browser-session',
  ]) {
    it(`Scenario: Given ${type} authentication when an isolated scan starts then it is refused`, async () => {
      const { runtime, children } = harness();
      await assert.rejects(
        () => runtime.start(config({ auth: VALID_AUTH[type] })),
        /use sandbox test credentials: bearer, basic, cookie, API key, or custom headers/,
      );
      const roles = [{ label: 'reader', auth: VALID_AUTH[type] }];
      await assert.rejects(() => runtime.start(config({ roles })), /sandbox test credentials/);
      assert.equal(children.length, 0);
    });
  }

  it('Scenario: Given an API key placed in the query when an isolated scan starts then refused', async () => {
    const { runtime, children } = harness();
    const auth = { ...VALID_AUTH['api-key'], location: 'query' };
    await assert.rejects(
      () => runtime.start(config({ auth })),
      /Isolated scans support API keys in headers; query placement is unavailable/,
    );
    assert.equal(children.length, 0);
  });

  it('Scenario: Given the Python bridge when compared then both accept the same auth types', async () => {
    const source = fs.readFileSync(BRIDGE, 'utf8');
    const block = source.slice(source.indexOf('def auth_headers'), source.indexOf('def run('));
    const python = new Set([...block.matchAll(/kind == "([a-z-]+)"/g)].map(match => match[1]));
    const { runtime, children } = harness();
    const accepted = new Set();
    for (const type of AUTH_TYPES) {
      const source = { workspaceId: 'ws', confirmBuild: true, anonymousConfirmed: true };
      try {
        await runtime.start(config({ source, auth: VALID_AUTH[type] }));
        accepted.add(type);
        complete(children.at(-1));
      } catch (error) {
        assert.match(error.message, /sandbox test credentials|API keys in headers/, type);
      }
    }
    assert.deepEqual([...accepted].sort(), [...python].sort());
    assert.deepEqual([...python].sort(), [
      'api-key',
      'basic',
      'bearer',
      'cookie',
      'headers',
      'none',
    ]);
  });
});

describe('Feature: isolated scan admission rules and resource bounds', () => {
  const refusals = [
    ['more than 40 requests', { limits: { maxRequests: 41 } }, /supports at most 40 requests/],
    [
      'paths times identities above the budget',
      {
        paths: ['/a', '/b', '/c'],
        roles: [{ label: 'reader', auth: { type: 'bearer', token: 'r' } }],
        checks: { compareAnonymous: true },
        limits: { maxRequests: 8 },
      },
      /exceed the shared sandbox request budget/,
    ],
    [
      'a role named primary',
      { roles: [{ label: 'Primary', auth: VALID_AUTH.bearer }] },
      /distinct role names other than primary or anonymous/,
    ],
    [
      'a role named anonymous',
      { roles: [{ label: 'anonymous', auth: VALID_AUTH.bearer }] },
      /distinct role names/,
    ],
    [
      'duplicate role names',
      {
        roles: [
          { label: 'r', auth: VALID_AUTH.bearer },
          { label: 'r', auth: VALID_AUTH.basic },
        ],
      },
      /distinct role names/,
    ],
    [
      'assertions without anonymous comparison',
      { assertions: [{ path: '/', expectedAnonymousStatus: [401] }] },
      /Enable anonymous comparison/,
    ],
    [
      'an anonymous scan without explicit choice',
      { auth: { type: 'none' } },
      /explicitly choose an anonymous-only scan/,
    ],
    [
      'both a workspace and a URL',
      { source: { workspaceId: 'ws', url: 'https://example.com/r', confirmBuild: true } },
      /Choose a workspace or a source URL/,
    ],
    ['no source-build consent', { source: { workspaceId: 'ws' } }, /Authorize building/],
  ];
  for (const [label, overrides, expected] of refusals) {
    it(`Scenario: Given ${label} when an isolated scan starts then it is refused`, async () => {
      const { runtime, children } = harness();
      await assert.rejects(() => runtime.start(config(overrides)), expected);
      assert.equal(children.length, 0);
    });
  }

  it('Scenario: Given an unknown workspace when an isolated scan starts then it is not found', async () => {
    const { runtime } = harness();
    const source = { workspaceId: 'missing', confirmBuild: true };
    await assert.rejects(
      () => runtime.start(config({ source })),
      error => error.status === 404,
    );
  });

  it('Scenario: Given exactly 40 requests within the budget when started then it is admitted', async () => {
    const { runtime, children } = harness();
    await runtime.start(config({ limits: { maxRequests: 40 } }));
    const paths = ['/a', '/b', '/c'];
    const roles = [{ label: 'reader', auth: VALID_AUTH.basic }];
    const checks = { compareAnonymous: true };
    await runtime.start(config({ paths, roles, checks, limits: { maxRequests: 9 } }));
    assert.equal(children.length, 2);
    assert.equal(children[0].input.limits.maxRequests, 40);
  });

  it('Scenario: Given two running children when a third scan starts then it waits for capacity', async () => {
    const { runtime, children } = harness();
    await runtime.start(config());
    await runtime.start(config());
    assert.equal(runtime.active, true);
    await assert.rejects(
      () => runtime.start(config()),
      error => error.status === 429 && /Two source-backed runtime scans/.test(error.message),
    );
    assert.equal(children.length, 2);
    complete(children[0]);
    await runtime.start(config());
    assert.equal(children.length, 3);
  });

  it('Scenario: Given a child that writes more than 20MB when reading then it is terminated', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config());
    children[0].stdout.emit('data', 'x'.repeat(20 * 1024 * 1024 + 1));
    assert.deepEqual(children[0].kills, ['SIGTERM']);
    children[0].emit('close', null);
    const scan = runtime.get(id);
    assert.equal(scan.status, 'failed');
    assert.equal(scan.coverage.cleanup, 'unverified');
  });

  it('Scenario: Given a child that runs for 30 minutes when the timer fires then it is stopped', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const { runtime, children } = harness();
    const { id } = await runtime.start(config());
    t.mock.timers.tick(30 * 60_000 - 1);
    assert.deepEqual(children[0].kills, []);
    t.mock.timers.tick(1);
    assert.deepEqual(children[0].kills, ['SIGTERM']);
    children[0].emit('close', null);
    assert.equal(runtime.get(id).status, 'failed');
  });

  it('Scenario: Given a finished child when the timer would fire then it is not killed', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const { runtime, children } = harness();
    await runtime.start(config());
    complete(children[0]);
    t.mock.timers.tick(30 * 60_000);
    assert.deepEqual(children[0].kills, []);
  });
});

describe('Feature: the Python bridge child is hidden and finds its package on PYTHONPATH', () => {
  it('Scenario: Given an isolated scan when the child spawns then its options are fixed', async () => {
    const { runtime, children } = harness();
    await runtime.start(config());
    const [child] = children;
    assert.equal(child.command, FAKE_PYTHON);
    assert.deepEqual(child.args, ['-P', '-m', 'threatlint.runtime_workbench']);
    assert.equal(child.options.windowsHide, true);
    assert.equal(
      child.options.env.PYTHONPATH,
      [pythonPath(), FAKE_PYTHONPATH].join(path.delimiter),
    );
    assert.equal(child.options.env.PYTHONIOENCODING, 'utf-8');
    assert.deepEqual(child.input, {
      repoPath: repo,
      paths: ['/'],
      auth: { type: 'bearer', token: 'synthetic-token' },
      roles: [],
      checks: { compareAnonymous: false },
      limits: { maxRequests: 10, timeoutMs: 10_000, delayMs: 150 },
    });
  });
});

describe('Feature: sandbox results never carry credentials or build output', () => {
  it('Scenario: Given echoed secrets with JSON escapes when the result arrives then redacted', async () => {
    const { runtime, children } = harness();
    const header = 'hdr"sec\\ret';
    const token = 'tok"en\\value';
    const roles = [{ label: 'reader', auth: { type: 'bearer', token } }];
    const auth = { type: 'headers', headers: { 'X-Synthetic': header } };
    const { id } = await runtime.start(config({ auth, roles }));
    complete(
      children[0],
      result({
        responses: [
          {
            id: '0',
            status: 200,
            headers: [['server', `app/1.0 ${header}`]],
            body: `echo ${token}`,
          },
        ],
        isolation: `observed ${token}`,
        tests: { status: `passed ${header}` },
      }),
    );
    const scan = runtime.get(id);
    const serialized = JSON.stringify(scan);
    for (const secret of [header, token]) {
      assert.equal(serialized.includes(secret), false);
      assert.equal(serialized.includes(JSON.stringify(secret).slice(1, -1)), false);
    }
    assert.equal(scan.coverage.isolation, 'observed <redacted credential>');
    assert.equal(scan.coverage.tests.status, 'passed <redacted credential>');
    const version = scan.findings.find(finding => finding.rule === 'RT-DISCLOSE-VERSION');
    assert.equal(version.description, 'server: app/1.0 <redacted credential>');
  });

  it('Scenario: Given stderr output and long stage text when streamed then neither leaks', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config());
    children[0].stderr.emit('data', 'build log synthetic-token');
    children[0].stdout.emit('data', line({ stage: 's'.repeat(500) }));
    complete(children[0]);
    const scan = runtime.get(id);
    assert.doesNotMatch(JSON.stringify(scan), /synthetic-token|build log/);
    assert.equal(scan.events[0].message.length, 200);
  });

  it(
    'Scenario: Given an echoed password, cookie and API key value when the result arrives ' +
      'then each is redacted',
    async () => {
      const { runtime, children } = harness();
      const password = 'pass"word-synthetic';
      const cookie = 'sid=cookie-synthetic';
      const value = 'apikey-synthetic';
      const auth = { type: 'basic', username: 'synthetic-user', password };
      const roles = [
        { label: 'cookie-role', auth: { type: 'cookie', cookie } },
        { label: 'key-role', auth: { type: 'api-key', name: 'X-Key', value, location: 'header' } },
      ];
      const { id } = await runtime.start(config({ auth, roles }));
      complete(children[0], result({ isolation: `observed ${password} ${cookie} ${value}` }));
      const scan = runtime.get(id);
      const redacted = '<redacted credential>';
      assert.equal(scan.coverage.isolation, `observed ${redacted} ${redacted} ${redacted}`);
    },
  );

  it(
    'Scenario: Given one secret that is a prefix of another when redacted then the longer goes ' +
      'first',
    async () => {
      const { runtime, children } = harness();
      const auth = { type: 'bearer', token: 'prefix-secret' };
      const roles = [{ label: 'reader', auth: { type: 'bearer', token: 'prefix-secret-tail' } }];
      const { id } = await runtime.start(config({ auth, roles }));
      complete(children[0], result({ isolation: 'observed prefix-secret-tail and prefix-secret' }));
      const scan = runtime.get(id);
      // Shortest-first would leave "<redacted credential>-tail".
      assert.equal(
        scan.coverage.isolation,
        'observed <redacted credential> and <redacted credential>',
      );
    },
  );

  it('Scenario: Given a stage line with a bearer credential when streamed then it is redacted', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config());
    const credential = ['stage', 'credential', 'synthetic'].join('-');
    children[0].stdout.emit('data', line({ stage: `pulling with Bearer ${credential}` }));
    complete(children[0]);
    const message = runtime.get(id).events[0].message;
    assert.equal(message.includes(credential), false);
    assert.match(message, /^pulling with Bearer <redacted: \d+ chars, [a-z0-9 -]+>$/i);
  });

  it(
    'Scenario: Given the bridge and the sandbox when their secret key lists are compared then ' +
      'they match',
    () => {
      const bridge = fs.readFileSync(BRIDGE, 'utf8');
      const pythonKeys = bridge.match(/if key in \(([^)]*)\) and value/)[1];
      const sandboxSource = path.join(__dirname, '..', 'lib', 'runtime-sandbox.cjs');
      const sandbox = fs.readFileSync(sandboxSource, 'utf8');
      const sandboxKeys = sandbox.match(/: \[([^\]]*)\]\.includes\(key\)/)[1];
      const keys = text => [...text.matchAll(/["']([a-z]+)["']/g)].map(match => match[1]).sort();
      assert.deepEqual(keys(pythonKeys), ['cookie', 'password', 'token', 'value']);
      assert.deepEqual(keys(sandboxKeys), keys(pythonKeys));
    },
  );
});

describe('Feature: sandbox child failures are reported, never treated as clean', () => {
  it('Scenario: Given the child cannot spawn when it errors then the scan is failed', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config());
    children[0].emit('error', new Error('spawn ENOENT'));
    const scan = runtime.get(id);
    assert.equal(scan.status, 'failed');
    assert.ok(scan.events.some(item => item.message === 'Python runtime bridge could not start'));
  });

  const failures = [
    [
      'malformed NDJSON before a result',
      child => {
        child.stdout.emit('data', 'not json\n');
        complete(child);
      },
    ],
    [
      'a bridge error line',
      child => {
        child.stdout.emit('data', line({ error: 'Isolated runtime scan could not complete.' }));
        child.emit('close', 1);
      },
    ],
    [
      'a non-zero exit after a result',
      child => {
        child.stdout.emit('data', line({ result: result() }));
        child.emit('close', 1);
      },
    ],
    ['a clean exit with no result', child => child.emit('close', 0)],
  ];
  for (const [label, act] of failures) {
    it(`Scenario: Given ${label} when the child closes then the scan is failed`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(config());
      act(children[0]);
      assert.equal(runtime.get(id).status, 'failed');
    });
  }

  it('Scenario: Given no result when the child closes then cleanup is reported unverified', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config());
    children[0].emit('close', null);
    const scan = runtime.get(id);
    assert.equal(scan.coverage.cleanup, 'unverified');
    assert.ok(scan.events.some(item => /^Scan incomplete\./.test(item.message)));
  });

  it('Scenario: Given a running scan when cancelled then it is cancelled after the child exits', async () => {
    const { runtime, children, liveCalls } = harness();
    const { id } = await runtime.start(config());
    assert.equal(runtime.cancel(id), true);
    assert.deepEqual(children[0].kills, ['SIGTERM']);
    assert.equal(runtime.get(id).status, 'cancelling');
    children[0].emit('close', null);
    assert.equal(runtime.get(id).status, 'cancelled');
    runtime.cancel('unknown-live-id');
    assert.deepEqual(liveCalls, [['cancel', 'unknown-live-id']]);
  });

  it('Scenario: Given 25 finished scans when another starts then the oldest one is evicted', async () => {
    const { runtime, children, liveCalls } = harness();
    const ids = [];
    for (let index = 0; index < 25; index++) {
      ids.push((await runtime.start(config())).id);
      complete(children.at(-1));
    }
    await runtime.start(config());
    assert.throws(() => runtime.get(ids[0]), /Scan not found/);
    assert.deepEqual(liveCalls, [['get', ids[0]]]);
    assert.equal(runtime.get(ids[1]).status, 'complete');
  });
});

describe('Feature: sandbox snapshots and exports', () => {
  // Defect, pinned as it is today: sandbox records use elapsedMs and {at}, unlike live scans
  // (durationMs, {timestamp}), so the Markdown request log shows a dash; there are no edges,
  // Markdown has no charset, and an unknown format falls through to HTML instead of an error.
  it('Scenario: Given a completed sandbox scan when exported then it diverges from live scans', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config());
    children[0].stdout.emit('data', line({ stage: 'Building application' }));
    complete(children[0]);
    const scan = runtime.get(id);
    assert.equal(scan.requests[0].elapsedMs, 12);
    assert.equal(Object.hasOwn(scan.requests[0], 'durationMs'), false);
    assert.equal(typeof scan.events[0].at, 'number');
    assert.equal(Object.hasOwn(scan.events[0], 'timestamp'), false);
    assert.deepEqual(scan.edges, []);
    const markdown = runtime.exportScan(id, 'md');
    assert.equal(markdown.contentType, 'text/markdown');
    assert.match(markdown.body, /^\| primary \| GET \| \/ \| 200 \| — \|$/m);
    assert.equal(runtime.exportScan(id, 'pdf').contentType, 'text/html');
  });

  it('Scenario: Given a sandbox snapshot when it is modified then the stored scan is unchanged', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config());
    complete(children[0]);
    const scan = runtime.get(id);
    scan.findings.length = 0;
    scan.coverage.cleanup = 'tampered';
    assert.notEqual(runtime.get(id).findings.length, 0);
    assert.equal(runtime.get(id).coverage.cleanup, 'complete');
  });
});

// Every secret below is distinctive, carries a quote where the type allows one, and appears nowhere
// in the result structure, so a row tests redaction and nothing else.
const SECRET_ROWS = {
  bearer: {
    auth: { type: 'bearer', token: 'tok"en-distinct-4f2a' },
    secrets: ['tok"en-distinct-4f2a'],
  },
  basic: {
    auth: { type: 'basic', username: 'synthetic-user', password: 'pa"ss-distinct-81c7' },
    secrets: ['pa"ss-distinct-81c7'],
  },
  'api-key': {
    auth: { type: 'api-key', name: 'X-Key', value: 'key"value-distinct-5e90', location: 'header' },
    secrets: ['key"value-distinct-5e90'],
  },
  headers: {
    auth: {
      type: 'headers',
      headers: { 'X-One': 'hdr"one-distinct-3b11', 'X-Two': 'hdr-two-distinct-9d04' },
    },
    secrets: ['hdr"one-distinct-3b11', 'hdr-two-distinct-9d04'],
  },
  cookie: {
    auth: { type: 'cookie', cookie: 'sid=cookie-distinct-77aa' },
    secrets: ['sid=cookie-distinct-77aa'],
  },
};
const ANONYMOUS_SOURCE = { workspaceId: 'ws', confirmBuild: true, anonymousConfirmed: true };

describe('Feature: sandbox redaction covers every accepted auth type', () => {
  it('Scenario: Given the auth types isolated scans accept when compared with the rows then each one with a secret has a row', async () => {
    const { runtime, children } = harness();
    const accepted = [];
    for (const type of AUTH_TYPES) {
      try {
        await runtime.start(config({ source: ANONYMOUS_SOURCE, auth: VALID_AUTH[type] }));
        accepted.push(type);
        complete(children.at(-1));
      } catch (error) {
        // Only the sandbox's admission refusal counts a type as refused (those types are covered by the admission
        // scenarios above); any other error fails here instead of hiding a type that needs a row.
        assert.deepEqual(
          { message: error.message, status: error.status },
          {
            message:
              'For isolated scans, use sandbox test credentials: bearer, basic, cookie, API key, or custom headers',
            status: 400,
          },
          type,
        );
      }
    }
    const withSecrets = accepted.filter(type => type !== 'none').sort();
    assert.deepEqual(Object.keys(SECRET_ROWS).sort(), withSecrets);
  });

  for (const [type, row] of Object.entries(SECRET_ROWS)) {
    for (const [where, auth, roles] of [
      ['the primary identity', row.auth, []],
      ['a role', { type: 'none' }, [{ label: 'reader', auth: row.auth }]],
    ]) {
      it(`Scenario: Given ${type} as ${where} when the result echoes each secret raw and JSON-escaped then every occurrence is redacted`, async () => {
        const { runtime, children } = harness();
        const { id } = await runtime.start(config({ source: ANONYMOUS_SOURCE, auth, roles }));
        const echo = row.secrets.join(' ');
        complete(
          children[0],
          result({
            responses: [
              {
                id: '0',
                status: 200,
                headers: [['server', `app/1.0 ${echo}`]],
                body: `echo ${echo}`,
                elapsed_ms: 12,
              },
            ],
            isolation: `observed ${echo}`,
            tests: { status: `passed ${echo}` },
          }),
        );
        const scan = runtime.get(id);
        assert.equal(scan.status, 'complete');
        const serialized = JSON.stringify(scan);
        for (const secret of row.secrets) {
          assert.equal(serialized.includes(secret), false, secret);
          assert.equal(serialized.includes(JSON.stringify(secret).slice(1, -1)), false, secret);
        }
        const redacted = row.secrets.map(() => '<redacted credential>').join(' ');
        assert.equal(scan.coverage.isolation, `observed ${redacted}`);
        assert.equal(scan.coverage.tests.status, `passed ${redacted}`);
      });
    }
  }
});

describe('Feature: the encoded Basic pair is redacted like the password', () => {
  for (const [where, auth, roles] of [
    ['the primary identity', SECRET_ROWS.basic.auth, []],
    ['a role', { type: 'none' }, [{ label: 'reader', auth: SECRET_ROWS.basic.auth }]],
  ]) {
    it(`Scenario: Given basic auth as ${where} when the result echoes the encoded pair bare and in a header value then neither survives`, async () => {
      const { runtime, children } = harness();
      const basic = SECRET_ROWS.basic.auth;
      const encoded = Buffer.from(`${basic.username}:${basic.password}`).toString('base64');
      const { id } = await runtime.start(config({ source: ANONYMOUS_SOURCE, auth, roles }));
      complete(
        children[0],
        result({
          responses: [
            {
              id: '0',
              status: 200,
              headers: [['server', `app/1.0 ${encoded}`]],
              body: `echo ${encoded}`,
              elapsed_ms: 12,
            },
          ],
          isolation: `sent Authorization: Basic ${encoded}`,
          tests: { status: `passed ${encoded}` },
        }),
      );
      const scan = runtime.get(id);
      assert.equal(scan.status, 'complete');
      assert.equal(JSON.stringify(scan).includes(encoded), false);
      assert.equal(scan.coverage.isolation, 'sent Authorization: Basic <redacted credential>');
      assert.equal(scan.coverage.tests.status, 'passed <redacted credential>');
      const version = scan.findings.find(finding => finding.rule === 'RT-DISCLOSE-VERSION');
      assert.equal(version.description, 'server: app/1.0 <redacted credential>');
    });
  }

  it('Scenario: Given a result the bridge already redacted when the encoded pair is gone then the coverage text is kept', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config({ auth: SECRET_ROWS.basic.auth }));
    const isolation = 'sent Authorization: Basic <redacted credential>';
    complete(children[0], result({ isolation }));
    assert.equal(runtime.get(id).coverage.isolation, isolation);
  });
});

// Each credential needs JSON escaping: a double quote, a backslash and a non-ASCII character (built in code).
const ESCAPED = {
  primary: `pri"me\\${String.fromCharCode(0xe9)}-distinct-01`,
  reader: `rea"der\\${String.fromCharCode(0x2603)}-distinct-02`,
};
const ESCAPED_SCOPE = {
  paths: ['/api/account'],
  auth: { type: 'bearer', token: ESCAPED.primary },
  roles: [{ label: 'reader', auth: { type: 'bearer', token: ESCAPED.reader } }],
};

describe('Feature: sandbox redaction keeps escaped credentials out and request ids matched', () => {
  it('Scenario: Given credentials that need JSON escaping when two bodies differ only by them then both bodies are redacted and compared equal', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config(ESCAPED_SCOPE));
    const response = (rid, token) => ({
      id: rid,
      status: 200,
      headers: [['server', `app/1.0 ${token}`]],
      body: `account for ${token}`,
      elapsed_ms: 12,
    });
    complete(
      children[0],
      result({
        responses: [response('0', ESCAPED.primary), response('1', ESCAPED.reader)],
        identities: {
          0: { path: '/api/account', identity: 'primary' },
          1: { path: '/api/account', identity: 'reader' },
        },
      }),
    );
    const scan = runtime.get(id);
    assert.equal(scan.status, 'complete');
    const serialized = JSON.stringify(scan);
    for (const secret of Object.values(ESCAPED)) {
      assert.equal(serialized.includes(secret), false);
      assert.equal(serialized.includes(JSON.stringify(secret).slice(1, -1)), false);
    }
    // The bodies match only once each echoed credential is replaced by the same marker.
    assert.ok(scan.findings.some(finding => finding.rule === 'RT-AUTHZ-ROLE-EQUAL'));
    const versions = scan.findings.filter(finding => finding.rule === 'RT-DISCLOSE-VERSION');
    assert.deepEqual(
      versions.map(finding => finding.description),
      ['server: app/1.0 <redacted credential>', 'server: app/1.0 <redacted credential>'],
    );
  });

  const credentialId = responseId =>
    result({
      responses: [{ id: responseId, status: 200, headers: [], body: 'ok', elapsed_ms: 12 }],
      identities: { [`req-${ESCAPED.primary}`]: { path: '/api/account', identity: 'primary' } },
    });

  it('Scenario: Given a request id that contains the credential and a bridge that has not redacted it when the result arrives then the response finds its identity and path', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config({ ...ESCAPED_SCOPE, roles: [] }));
    complete(children[0], credentialId(`req-${ESCAPED.primary}`));
    const scan = runtime.get(id);
    assert.equal(scan.status, 'complete');
    assert.deepEqual(
      { path: scan.requests[0].path, identity: scan.requests[0].identity },
      { path: '/api/account', identity: 'primary' },
    );
    assert.equal(scan.nodes[0].label, '/api/account · 200');
    assert.equal(JSON.stringify(scan).includes(ESCAPED.primary), false);
  });

  it('Scenario: Given a request id the bridge has already redacted when the result arrives then the response is attributed to no identity and one event says it was not matched', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config({ ...ESCAPED_SCOPE, roles: [] }));
    complete(children[0], credentialId('req-<redacted credential>'));
    const scan = runtime.get(id);
    assert.equal(scan.status, 'complete');
    assert.deepEqual(
      [Object.hasOwn(scan.requests[0], 'path'), Object.hasOwn(scan.requests[0], 'identity')],
      [false, false],
    );
    assert.deepEqual(
      scan.events.map(item => item.message),
      [
        '1 of 1 sandbox responses could not be matched to a request; their comparisons were skipped',
      ],
    );
    assert.equal(JSON.stringify(scan).includes(ESCAPED.primary), false);
  });
});

describe('Feature: a short credential or one equal to a key never changes the result structure', () => {
  const twoPaths = (ids, extra = {}) =>
    result({
      responses: ids.map(rid => ({
        id: rid,
        status: 200,
        headers: [['content-type', 'text/plain']],
        body: 'ok 1',
        elapsed_ms: 12,
      })),
      identities: {
        0: { path: '/a', identity: 'primary' },
        1: { path: '/b', identity: 'primary' },
      },
      isolation: 'observed 1 container',
      ...extra,
    });
  for (const [label, ids, second, events] of [
    [
      'has not redacted it',
      ['0', '1'],
      { route: '/b', identity: 'primary', statusCode: 200, elapsedMs: 12 },
      [],
    ],
    // Ids are the bridge's own request indexes: a redacted one matches no request and is reported, not guessed.
    [
      'already redacted the response id',
      ['0', '<redacted credential>'],
      { route: undefined, identity: undefined, statusCode: 200, elapsedMs: 12 },
      [
        '1 of 2 sandbox responses could not be matched to a request; their comparisons were skipped',
      ],
    ],
  ]) {
    it(`Scenario: Given a one-character header secret and a bridge that ${label} when the result arrives then numbers and keys keep their shape and each response is joined by its raw id`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(config({ auth: VALID_AUTH.headers, paths: ['/a', '/b'] }));
      complete(children[0], twoPaths(ids));
      const scan = runtime.get(id);
      assert.equal(scan.status, 'complete');
      assert.equal(scan.coverage.cleanup, 'complete');
      assert.equal(scan.coverage.isolation, 'observed <redacted credential> container');
      assert.deepEqual(
        scan.requests.map(({ path: route, identity, statusCode, elapsedMs }) => ({
          route,
          identity,
          statusCode,
          elapsedMs,
        })),
        [{ route: '/a', identity: 'primary', statusCode: 200, elapsedMs: 12 }, second],
      );
      assert.deepEqual(
        scan.events.map(item => item.message),
        events,
      );
    });
  }

  for (const secret of ['status', 'test', 'id', 'path', 'body', 'error']) {
    it(`Scenario: Given the credential '${secret}' when the result arrives then every key is kept and each response is read as it was`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(
        config({
          auth: { type: 'bearer', token: secret },
          paths: ['/api/account', '/down'],
          checks: { compareAnonymous: true },
        }),
      );
      const observed = rid => ({ id: rid, status: 200, headers: [], body: 'account data' });
      const failed = rid => ({ id: rid, status: 0, headers: [], error: 'connection refused' });
      complete(
        children[0],
        result({
          responses: [observed('0'), observed('1'), failed('2'), failed('3')],
          identities: {
            0: { path: '/api/account', identity: 'primary' },
            1: { path: '/api/account', identity: 'anonymous' },
            2: { path: '/down', identity: 'primary' },
            3: { path: '/down', identity: 'anonymous' },
          },
          isolation: `observed ${secret}`,
          tests: { status: 'passed' },
        }),
      );
      const scan = runtime.get(id);
      assert.equal(scan.status, 'complete');
      assert.deepEqual(
        scan.requests.map(({ path: route, identity, statusCode, error }) => ({
          route,
          identity,
          statusCode,
          error,
        })),
        [
          { route: '/api/account', identity: 'primary', statusCode: 200, error: null },
          { route: '/api/account', identity: 'anonymous', statusCode: 200, error: null },
          {
            route: '/down',
            identity: 'primary',
            statusCode: null,
            error: 'Sandbox request failed',
          },
          {
            route: '/down',
            identity: 'anonymous',
            statusCode: null,
            error: 'Sandbox request failed',
          },
        ],
      );
      assert.deepEqual(
        scan.nodes.map(node => node.status),
        ['observed', 'observed', 'failed', 'failed'],
      );
      // The identical bodies are still compared, so a body key that survived is proven read.
      assert.ok(scan.findings.some(finding => finding.rule === 'RT-AUTHZ-ANON-EQUAL'));
      assert.deepEqual(scan.coverage.tests, { status: 'passed' });
      assert.equal(scan.coverage.isolation, 'observed <redacted credential>');
    });
  }
});

const same = rid => ({ id: rid, status: 200, headers: [], body: 'user list', elapsed_ms: 12 });
// A credential that also appears in a scope path or a role label, as a development password often does.
const OVERLAP_ROWS = [
  {
    rule: 'RT-AUTHZ-ROLE-EQUAL',
    label: "a role 'admin' whose Basic password is 'admin' on /admin/users",
    scope: {
      paths: ['/admin/users'],
      roles: [{ label: 'admin', auth: { type: 'basic', username: 'admin', password: 'admin' } }],
    },
    identities: {
      0: { path: '/admin/users', identity: 'primary' },
      1: { path: '/admin/users', identity: 'admin' },
    },
    path: '/admin/users',
    identity: 'admin',
  },
  {
    rule: 'RT-AUTHZ-ANON-EQUAL',
    label: "the bearer token 'test' on /api/test compared with anonymous",
    scope: {
      paths: ['/api/test'],
      auth: { type: 'bearer', token: 'test' },
      checks: { compareAnonymous: true },
    },
    identities: {
      0: { path: '/api/test', identity: 'primary' },
      1: { path: '/api/test', identity: 'anonymous' },
    },
    path: '/api/test',
    identity: 'anonymous',
  },
  {
    rule: 'RT-AUTHZ-ASSERT',
    label: "the bearer token 'test' on /api/test asserted to answer anonymous with 401",
    scope: {
      paths: ['/api/test'],
      auth: { type: 'bearer', token: 'test' },
      checks: { compareAnonymous: true },
      assertions: [{ path: '/api/test', expectedAnonymousStatus: [401] }],
    },
    identities: {
      0: { path: '/api/test', identity: 'primary' },
      1: { path: '/api/test', identity: 'anonymous' },
    },
    path: '/api/test',
    identity: 'anonymous',
  },
];

describe('Feature: a credential that appears in a scope path or role label still raises its access-control finding', () => {
  for (const row of OVERLAP_ROWS) {
    it(`Scenario: Given ${row.label} and identical bodies when the result arrives then ${row.rule} is raised for that path`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(config(row.scope));
      complete(
        children[0],
        result({ responses: [same('0'), same('1')], identities: row.identities }),
      );
      const scan = runtime.get(id);
      assert.equal(scan.status, 'complete');
      const finding = scan.findings.find(item => item.rule === row.rule);
      assert.ok(finding, `${row.rule} is raised`);
      assert.deepEqual(
        { path: finding.path, identity: finding.identity },
        { path: row.path, identity: row.identity },
      );
      // The public records still carry the redacted path, as before.
      assert.equal(scan.requests[1].path.includes('<redacted credential>'), true);
    });
  }
});

describe('Feature: sandbox events carry no credential', () => {
  it('Scenario: Given a child error line that echoes a scope secret and a bearer credential when streamed then both are redacted and the event is bounded', async () => {
    const { runtime, children } = harness();
    const auth = SECRET_ROWS.bearer.auth;
    const { id } = await runtime.start(config({ auth }));
    const credential = ['error', 'credential', 'synthetic'].join('-');
    const message = `docker build failed with ${auth.token} as Bearer ${credential} ${'e'.repeat(300)}`;
    children[0].stdout.emit('data', line({ error: message }));
    children[0].emit('close', 1);
    const scan = runtime.get(id);
    assert.equal(scan.status, 'failed');
    const event = scan.events[0].message;
    assert.equal(event.length, 200);
    assert.equal(event.includes(auth.token), false);
    assert.equal(event.includes(credential), false);
    assert.match(
      event,
      /^docker build failed with <redacted credential> as Bearer <redacted: \d+ chars, [a-z0-9 -]+> e+$/i,
    );
  });

  it('Scenario: Given a stage line that echoes a scope secret when streamed then the secret is redacted before the pattern redaction', async () => {
    const { runtime, children } = harness();
    const auth = SECRET_ROWS['api-key'].auth;
    const roles = [{ label: 'reader', auth: SECRET_ROWS.cookie.auth }];
    const { id } = await runtime.start(config({ auth, roles }));
    const stage = `probing with ${auth.value} and ${roles[0].auth.cookie}`;
    children[0].stdout.emit('data', line({ stage }));
    complete(children[0]);
    const scan = runtime.get(id);
    assert.equal(
      scan.events[0].message,
      'probing with <redacted credential> and <redacted credential>',
    );
  });
});

// A long credential whose marker contains a short credential: 'e' occurs four times in '<redacted credential>'.
const MARKER_SCOPE = {
  auth: { type: 'headers', headers: { Authorization: 'Basic c3ludGhldGljOnBhaXI=' } },
  roles: [{ label: 'reader', auth: { type: 'headers', headers: { 'X-Short': 'e' } } }],
};

describe('Feature: each credential is replaced in one pass, whatever the order of the credentials', () => {
  it('Scenario: Given a long credential and a short one that occurs in the marker when an event line and the result echo the long one then each shows one whole marker', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config(MARKER_SCOPE));
    const echo = `saw ${MARKER_SCOPE.auth.headers.Authorization}`;
    children[0].stdout.emit('data', line({ stage: echo }));
    complete(children[0], result({ isolation: echo }));
    const scan = runtime.get(id);
    assert.equal(scan.events[0].message, 'saw <redacted credential>');
    assert.equal(scan.coverage.isolation, 'saw <redacted credential>');
  });

  it('Scenario: Given a short credential that occurs in the text around a long one when the result echoes both then each is replaced once and the text between is kept', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config(MARKER_SCOPE));
    const echo = `seen ${MARKER_SCOPE.auth.headers.Authorization} here`;
    complete(children[0], result({ isolation: echo }));
    const marker = '<redacted credential>';
    assert.equal(
      runtime.get(id).coverage.isolation,
      `s${marker}${marker}n ${marker} h${marker}r${marker}`,
    );
  });

  // Two credentials whose occurrences overlap: the short one starts first and ends inside the long one, the long
  // one starts first and the short one runs past its end, or one credential's occurrences overlap each other.
  for (const [label, short, long, echo] of [
    [
      'a short credential that ends inside a long one',
      'ab12',
      '12-secret-token-value',
      'ab12-secret-token-value',
    ],
    [
      'a short credential that starts inside a long one and runs past it',
      'value-zz',
      '12-secret-token-value',
      '12-secret-token-value-zz',
    ],
    [
      'one credential whose two occurrences overlap',
      'abab-distinct-abab',
      'abab-distinct-abab',
      'abab-distinct-abab-distinct-abab',
    ],
  ]) {
    it(`Scenario: Given ${label} when an event line and the result echo the overlapping text then the whole overlapping run is one marker`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(
        config({
          auth: { type: 'bearer', token: long },
          roles: [{ label: 'reader', auth: { type: 'bearer', token: short } }],
        }),
      );
      children[0].stdout.emit('data', line({ stage: `saw ${echo} end` }));
      complete(children[0], result({ isolation: `saw ${echo} end` }));
      const scan = runtime.get(id);
      assert.equal(scan.events[0].message, 'saw <redacted credential> end');
      assert.equal(scan.coverage.isolation, 'saw <redacted credential> end');
    });
  }

  it('Scenario: Given the short credential on the main identity and the long one on a role, so the scope lists the short one first, when an event line and the result echo them then each overlapping run and each echo is one whole marker', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(
      config({
        auth: { type: 'headers', headers: { 'X-Short': 'ab12' } },
        roles: [{ label: 'reader', auth: { type: 'bearer', token: '12-secret-token-value' } }],
      }),
    );
    const echo = 'saw ab12-secret-token-value and 12-secret-token-value end';
    children[0].stdout.emit('data', line({ stage: echo }));
    complete(children[0], result({ isolation: echo }));
    const scan = runtime.get(id);
    const expected = 'saw <redacted credential> and <redacted credential> end';
    assert.equal(scan.events[0].message, expected);
    assert.equal(scan.coverage.isolation, expected);
  });

  it('Scenario: Given a credential made of regular-expression metacharacters when the result echoes it then only that text is replaced', async () => {
    const { runtime, children } = harness();
    const token = '.*+?^${}()|[]-distinct';
    const { id } = await runtime.start(config({ auth: { type: 'bearer', token } }));
    complete(children[0], result({ isolation: `plain words then ${token} end` }));
    assert.equal(runtime.get(id).coverage.isolation, 'plain words then <redacted credential> end');
  });
});

// Two digit credentials, as development passwords often are: the bridge numbers its requests '0', '1', '2', so a
// bridge that redacts response ids turns ids '1' and '2' into the same marker.
const DIGIT_SCOPE = {
  paths: ['/admin/users'],
  auth: { type: 'basic', username: 'synthetic-user', password: '1' },
  roles: [
    { label: 'reader', auth: { type: 'basic', username: 'synthetic-reader', password: '2' } },
  ],
  checks: { compareAnonymous: true },
};
const digitResult = ids =>
  result({
    responses: [
      { id: ids[0], status: 200, headers: [], body: 'user list', elapsed_ms: 12 },
      { id: ids[1], status: 200, headers: [], body: 'user list', elapsed_ms: 12 },
      { id: ids[2], status: 403, headers: [], body: 'denied', elapsed_ms: 12 },
    ],
    identities: {
      0: { path: '/admin/users', identity: 'primary' },
      1: { path: '/admin/users', identity: 'reader' },
      2: { path: '/admin/users', identity: 'anonymous' },
    },
  });
const UNMATCHED = /could not be matched to a request/;

describe('Feature: a sandbox response is joined to its identity by its raw request id', () => {
  it('Scenario: Given two digit credentials and a bridge that has not redacted the request ids when the result arrives then each response keeps its own identity and the role comparison runs', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config(DIGIT_SCOPE));
    complete(children[0], digitResult(['0', '1', '2']));
    const scan = runtime.get(id);
    assert.equal(scan.status, 'complete');
    assert.deepEqual(
      scan.requests.map(request => request.identity),
      ['primary', 'reader', 'anonymous'],
    );
    const role = scan.findings.find(finding => finding.rule === 'RT-AUTHZ-ROLE-EQUAL');
    assert.deepEqual(
      { path: role?.path, identity: role?.identity },
      { path: '/admin/users', identity: 'reader' },
    );
    assert.equal(
      scan.events.some(item => UNMATCHED.test(item.message)),
      false,
    );
  });

  it('Scenario: Given a credential equal to every request id when the result arrives then each response is read with its raw id and keeps its own identity and path', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(
      config({
        paths: ['/a', '/b', '/c'],
        auth: { type: 'basic', username: 'synthetic-user', password: '0' },
        roles: [
          { label: 'reader', auth: { type: 'basic', username: 'synthetic-reader', password: '1' } },
          { label: 'writer', auth: { type: 'bearer', token: '2' } },
        ],
      }),
    );
    complete(
      children[0],
      result({
        responses: ['0', '1', '2'].map(rid => ({
          id: rid,
          status: 200,
          headers: [],
          body: 'ok',
          elapsed_ms: 12,
        })),
        identities: {
          0: { path: '/a', identity: 'primary' },
          1: { path: '/b', identity: 'reader' },
          2: { path: '/c', identity: 'writer' },
        },
      }),
    );
    const scan = runtime.get(id);
    assert.equal(scan.status, 'complete');
    assert.deepEqual(
      scan.requests.map(request => [request.id, request.identity, request.path]),
      [
        ['request-0', 'primary', '/a'],
        ['request-1', 'reader', '/b'],
        ['request-2', 'writer', '/c'],
      ],
    );
    assert.deepEqual(
      scan.nodes.map(node => node.label),
      ['/a · 200', '/b · 200', '/c · 200'],
    );
    assert.equal(
      scan.events.some(item => UNMATCHED.test(item.message)),
      false,
    );
  });

  // Until the bridge stops redacting ids, a redacted id is a response that matches no request.
  it('Scenario: Given two digit credentials and a bridge that has redacted the request ids when the result arrives then those two responses are attributed to no one and one event says their comparisons were skipped', async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config(DIGIT_SCOPE));
    const marker = '<redacted credential>';
    complete(children[0], digitResult(['0', marker, marker]));
    const scan = runtime.get(id);
    assert.equal(scan.status, 'complete');
    assert.deepEqual(
      scan.requests.map(request => [request.identity, request.path]),
      [
        ['primary', '/admin/users'],
        [undefined, undefined],
        [undefined, undefined],
      ],
    );
    assert.equal(
      scan.findings.some(finding => finding.rule.startsWith('RT-AUTHZ')),
      false,
    );
    assert.deepEqual(
      scan.events.map(item => item.message),
      [
        '2 of 3 sandbox responses could not be matched to a request; their comparisons were skipped',
      ],
    );
  });
});

// A pair whose Base64 has '=' padding and a '+', so the unpadded and base64url forms both differ from the padded one.
const PADDED_BASIC = { type: 'basic', username: 'synthetic-user', password: 'pa"ss-distinct-??>1' };

describe('Feature: every form of a Basic pair is redacted', () => {
  for (const [where, auth, roles] of [
    ['the primary identity', PADDED_BASIC, []],
    ['a role', { type: 'none' }, [{ label: 'reader', auth: PADDED_BASIC }]],
  ]) {
    it(`Scenario: Given basic auth as ${where} when the result echoes the pair unpadded, in base64url and padded then each is one whole marker`, async () => {
      const { runtime, children } = harness();
      const pair = Buffer.from(`${PADDED_BASIC.username}:${PADDED_BASIC.password}`);
      const padded = pair.toString('base64');
      const unpadded = padded.replace(/=+$/, '');
      const url = pair.toString('base64url');
      assert.deepEqual(
        [padded.endsWith('='), padded.includes('+'), url !== unpadded],
        [true, true, true],
      );
      const { id } = await runtime.start(config({ source: ANONYMOUS_SOURCE, auth, roles }));
      complete(
        children[0],
        result({ isolation: `unpadded ${unpadded} url ${url} padded ${padded} end` }),
      );
      const scan = runtime.get(id);
      assert.equal(
        scan.coverage.isolation,
        'unpadded <redacted credential> url <redacted credential> padded <redacted credential> end',
      );
    });
  }

  for (const [header, scheme] of [
    ['Authorization', 'basic'],
    ['authorization', 'BASIC'],
  ]) {
    it(`Scenario: Given a headers profile whose ${header} value starts with '${scheme} ' when the result echoes the bare value after it then it is redacted`, async () => {
      const { runtime, children } = harness();
      const bare = Buffer.from('synthetic-header-user:hdr-pair-distinct-6c1e').toString('base64');
      const auth = { type: 'headers', headers: { [header]: `${scheme} ${bare}` } };
      const { id } = await runtime.start(config({ auth }));
      complete(children[0], result({ isolation: `echoed ${bare} and ${scheme} ${bare}` }));
      const scan = runtime.get(id);
      assert.equal(JSON.stringify(scan).includes(bare), false);
      assert.equal(
        scan.coverage.isolation,
        'echoed <redacted credential> and <redacted credential>',
      );
    });
  }

  // A headers profile's own Basic pair; the application echoes one form of it.
  const headerPair = Buffer.from(`${PADDED_BASIC.username}:${PADDED_BASIC.password}`);
  const headerPadded = headerPair.toString('base64');
  const headerUnpadded = headerPadded.replace(/=+$/, '');
  const headerUrl = headerPair.toString('base64url');
  for (const [typed, value, echoed, form] of [
    ["'Basic' and the padded pair", `Basic ${headerPadded}`, 'the pair unpadded', headerUnpadded],
    ["'Basic' and the padded pair", `Basic ${headerPadded}`, 'the pair in base64url', headerUrl],
    [
      "'Basic' and the unpadded pair",
      `Basic ${headerUnpadded}`,
      'the pair in base64url',
      headerUrl,
    ],
    ["a space before 'Basic'", ` Basic ${headerPadded}`, 'the bare pair', headerPadded],
    ["a tab between 'Basic' and the pair", `Basic\t${headerPadded}`, 'the bare pair', headerPadded],
  ]) {
    it(`Scenario: Given a headers profile whose Authorization value is ${typed} when the result echoes ${echoed} then it is redacted`, async () => {
      const { runtime, children } = harness();
      const auth = { type: 'headers', headers: { Authorization: value } };
      const { id } = await runtime.start(config({ auth }));
      complete(children[0], result({ isolation: `echoed ${form} end` }));
      const scan = runtime.get(id);
      assert.equal(scan.coverage.isolation, 'echoed <redacted credential> end');
      assert.equal(JSON.stringify(scan).includes(form), false);
    });
  }
});

// The decoded Basic pair of a headers profile: 'dev:s3cret' and its password, as an application may echo them.
const DECODED_PAIR = 'dev:s3cret';
const DECODED_PASSWORD = 's3cret';
const decodedHeaders = encoded => ({
  type: 'headers',
  headers: { Authorization: `Basic ${encoded}` },
});

describe('Feature: the decoded Basic pair of a headers profile is a secret', () => {
  const padded = Buffer.from(DECODED_PAIR).toString('base64');

  it("Scenario: Given a headers profile whose Authorization value is 'Basic' and the padded pair when an error line and the primary body echo the decoded pair then both are redacted and the bodies compare equal", async () => {
    const { runtime, children } = harness();
    const reader = 'reader-token-distinct-5a1f';
    const { id } = await runtime.start(
      config({
        paths: ['/api/account'],
        auth: decodedHeaders(padded),
        roles: [{ label: 'reader', auth: { type: 'bearer', token: reader } }],
      }),
    );
    children[0].stdout.emit('data', line({ error: `login failed for ${DECODED_PAIR}` }));
    const response = (rid, echo) => ({
      id: rid,
      status: 200,
      headers: [],
      body: `account for ${echo}`,
      elapsed_ms: 12,
    });
    complete(
      children[0],
      result({
        responses: [response('0', DECODED_PAIR), response('1', reader)],
        identities: {
          0: { path: '/api/account', identity: 'primary' },
          1: { path: '/api/account', identity: 'reader' },
        },
      }),
    );
    const scan = runtime.get(id);
    assert.equal(scan.events[0].message, 'login failed for <redacted credential>');
    assert.equal(JSON.stringify(scan).includes(DECODED_PASSWORD), false);
    // The bodies match only once the decoded pair and the reader's token are replaced by the same marker.
    assert.ok(scan.findings.some(finding => finding.rule === 'RT-AUTHZ-ROLE-EQUAL'));
  });

  for (const [typed, encoded] of [
    ['the padded pair', padded],
    ['the unpadded pair', padded.replace(/=+$/, '')],
  ]) {
    it(`Scenario: Given a headers profile whose Authorization value is 'Basic' and ${typed} when a stage line and the result echo only the password then it is redacted`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(config({ auth: decodedHeaders(encoded) }));
      const echo = `password was ${DECODED_PASSWORD} end`;
      children[0].stdout.emit('data', line({ stage: echo }));
      complete(children[0], result({ isolation: echo }));
      const scan = runtime.get(id);
      assert.equal(scan.events[0].message, 'password was <redacted credential> end');
      assert.equal(scan.coverage.isolation, 'password was <redacted credential> end');
    });
  }

  // 'B' leaves nonzero bits after the last byte; Node, the npm basic-auth package, Python and Go still decode it.
  it("Scenario: Given a headers profile whose Authorization value is 'Basic ZGV2OnMzY3JldB' when a stage line and the result echo the decoded pair and the password then both are redacted", async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config({ auth: decodedHeaders('ZGV2OnMzY3JldB') }));
    const echo = `pair ${DECODED_PAIR} password ${DECODED_PASSWORD} end`;
    const redacted = 'pair <redacted credential> password <redacted credential> end';
    children[0].stdout.emit('data', line({ stage: echo }));
    complete(children[0], result({ isolation: echo }));
    const scan = runtime.get(id);
    assert.equal(scan.events[0].message, redacted);
    assert.equal(scan.coverage.isolation, redacted);
  });

  // One empty side still leaves a credential: the decoded text, and the password when it is not empty.
  for (const [label, decoded, echo, redacted] of [
    [
      'an empty user',
      ':s3cret',
      'pair :s3cret password s3cret end',
      'pair <redacted credential> password <redacted credential> end',
    ],
    ['an empty password', 'dev:', 'pair dev: end', 'pair <redacted credential> end'],
  ]) {
    it(`Scenario: Given a headers profile whose Basic pair decodes to ${label} when the result echoes it then the nonempty credentials are redacted`, async () => {
      const { runtime, children } = harness();
      const encoded = Buffer.from(decoded).toString('base64');
      const { id } = await runtime.start(config({ auth: decodedHeaders(encoded) }));
      complete(children[0], result({ isolation: echo }));
      assert.equal(runtime.get(id).coverage.isolation, redacted);
    });
  }

  // Servers such as Tomcat read Basic credentials as ISO-8859-1; the non-ASCII bytes are built here, never typed.
  for (const [label, bytes] of [
    [
      'an ISO-8859-1 password',
      Buffer.concat([Buffer.from('dev:p'), Buffer.from([0xe4]), Buffer.from('ss')]),
    ],
    [
      'bytes that are not valid UTF-8',
      Buffer.concat([Buffer.from('dev:'), Buffer.from([0xff]), Buffer.from('x')]),
    ],
  ]) {
    it(`Scenario: Given a headers profile whose Basic pair holds ${label} when a stage line and the result echo its ISO-8859-1 reading then the pair and the password are redacted`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(
        config({ auth: decodedHeaders(bytes.toString('base64')) }),
      );
      const text = bytes.toString('latin1');
      const echo = `pair ${text} password ${text.slice(text.indexOf(':') + 1)} end`;
      const redacted = 'pair <redacted credential> password <redacted credential> end';
      children[0].stdout.emit('data', line({ stage: echo }));
      complete(children[0], result({ isolation: echo }));
      const scan = runtime.get(id);
      assert.equal(scan.events[0].message, redacted);
      assert.equal(scan.coverage.isolation, redacted);
    });
  }

  // Accepted gaps, not the right outcome: the rule lists one reading of the bytes, as the Python bridge does. A
  // server that decodes UTF-8 with replacement characters, or reads valid UTF-8 bytes as ISO-8859-1, may echo a
  // reading neither side lists. The non-ASCII bytes are built here, never typed.
  for (const [label, bytes, echoedAs] of [
    [
      'bytes that are not valid UTF-8, echoed with replacement characters',
      Buffer.concat([Buffer.from('dev:hunter2'), Buffer.from([0xff])]),
      'utf8',
    ],
    [
      'a UTF-8 password, echoed in its ISO-8859-1 reading',
      Buffer.concat([Buffer.from('dev:p'), Buffer.from([0xc3, 0xa4]), Buffer.from('ss')]),
      'latin1',
    ],
  ]) {
    it(`Scenario: Given a headers profile whose Basic pair holds ${label} when the result holds that reading then it stays (an accepted gap)`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(
        config({ auth: decodedHeaders(bytes.toString('base64')) }),
      );
      const echo = `pair ${bytes.toString(echoedAs)} end`;
      complete(children[0], result({ isolation: echo }));
      assert.equal(runtime.get(id).coverage.isolation, echo);
    });
  }

  // ':' alone (empty user and password) carries no credential and would replace every colon.
  it("Scenario: Given a headers profile whose Authorization value is 'Basic Og==' when a stage line and the result hold colons then they stay", async () => {
    const { runtime, children } = harness();
    const { id } = await runtime.start(config({ auth: decodedHeaders('Og==') }));
    const echo = 'at 12:30 status:ok';
    children[0].stdout.emit('data', line({ stage: echo }));
    complete(children[0], result({ isolation: echo }));
    const scan = runtime.get(id);
    assert.equal(scan.events[0].message, echo);
    assert.equal(scan.coverage.isolation, echo);
  });

  // Buffer.from(text, 'base64') would drop the '*', or read '-_' as '+/', and still decode the pair.
  const lenient = Buffer.from(DECODED_PAIR).toString('base64').replace(/=+$/, '');
  for (const [label, encoded, echo] of [
    [
      "text after 'Basic ' that is not Base64",
      `${lenient}*`,
      `${DECODED_PAIR} and ${DECODED_PASSWORD}`,
    ],
    // An accepted gap, not the right outcome: a lenient server may decode a pair written in the URL-safe
    // alphabet, so its password can stay visible; both sides skip it, as the shared rule says.
    [
      "text after 'Basic ' in base64url (an accepted gap)",
      Buffer.from('dev:s3cret>?').toString('base64url'),
      'dev:s3cret>? and s3cret>?',
    ],
    [
      "Base64 that decodes to text without ':'",
      Buffer.from('devs3cret').toString('base64'),
      'devs3cret',
    ],
    // As in the bridge's b64decode(validate=True): '=' only at the end, and never one character past a quartet.
    ["Base64 with '=' before its last character", 'ZGV2Og==ZGV2', 'dev:'],
    [
      'Base64 one character longer than a multiple of four',
      `${Buffer.from('dev:s3cre').toString('base64')}A`,
      'dev:s3cre and s3cre',
    ],
  ]) {
    it(`Scenario: Given a headers profile whose Authorization value is 'Basic' and ${label} when the result echoes what a lenient decoder would read then nothing more is redacted and the scan completes`, async () => {
      const { runtime, children } = harness();
      const { id } = await runtime.start(config({ auth: decodedHeaders(encoded) }));
      complete(children[0], result({ isolation: `echoed ${echo} end` }));
      const scan = runtime.get(id);
      assert.equal(scan.status, 'complete');
      assert.equal(scan.coverage.isolation, `echoed ${echo} end`);
    });
  }

  it('Scenario: Given a basic profile when the result echoes its decoded pair then only the password is redacted, as before', async () => {
    const { runtime, children } = harness();
    const auth = { type: 'basic', username: 'dev', password: 's3cret-basic-distinct' };
    const { id } = await runtime.start(config({ auth }));
    complete(children[0], result({ isolation: 'echoed dev:s3cret-basic-distinct end' }));
    assert.equal(runtime.get(id).coverage.isolation, 'echoed dev:<redacted credential> end');
  });
});
