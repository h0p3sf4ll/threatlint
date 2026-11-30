'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createTrackerMetrics } = require('../lib/tracker-metrics.cjs');
const { createAvitAggregateStore } = require('../lib/avit-aggregate-store.cjs');
const { createFindingIntelligenceStore } = require('../lib/finding-intelligence.cjs');
const { createManagementStore } = require('../lib/integration-management.cjs');

// A ledger's temporary file is "<ledger file>.<random UUID>.tmp".
const TEMPORARY_SUFFIX = /^\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/;
const TRACKER_TOKEN = 'fixture-private-token';

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-ledger-pins-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  return root;
}

const leftovers = root => fs.readdirSync(root).filter(name => name.endsWith('.tmp'));

/** Runs action with process.platform reading as `platform`, then restores it. */
function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

function avitSummary(total) {
  return {
    source: 'servicenow-avit',
    mode: 'aggregate',
    scope: 'all-readable-avits',
    total,
    asOf: '2026-11-30T00:00:00.000Z',
    filters: {},
    riskRating: [{ key: 'High', count: total }],
    state: null,
    substate: null,
  };
}

function ingestion(sourceId) {
  return {
    repo: { id: '/repos/shop', name: 'shop' },
    branch: 'main',
    commit: 'abc123',
    contentDigest: `digest-${sourceId}`,
    source: 'guard',
    sourceId,
    observedAt: 1000,
    coverage: { status: 'partial', scope: 'SAST baseline' },
    findings: [
      {
        id: 'a',
        ruleId: 'missing-auth',
        fingerprint: `stable-${sourceId}`,
        title: 'Missing authorization',
        severity: 'MEDIUM',
        confidence: 'PATTERN_MATCH',
        path: 'api.js',
        line: 10,
        snippet: 'readObject(id)',
        recommendation: 'Enforce resource ownership.',
      },
    ],
  };
}

/**
 * Each ledger as { name, file, format, write(n), memory() }: write(n) performs the nth write
 * through the ledger's public API, and memory() shows what the open ledger currently holds.
 */
function ledgers(root) {
  const tracker = path.join(root, 'tracker');
  const avit = path.join(root, 'avit');
  const intel = path.join(root, 'intel');
  const management = path.join(root, 'management');
  const trackerStore = createTrackerMetrics(tracker);
  const avitStore = createAvitAggregateStore(avit);
  const intelStore = createFindingIntelligenceStore({ directory: intel });
  fs.mkdirSync(management);
  const managementStore = createManagementStore(management);
  return [
    {
      name: 'tracker-metrics',
      file: path.join(tracker, 'tracker-metrics.json'),
      format: 'compact',
      write: n =>
        trackerStore.replace('github', [
          { id: `GH-${n}`, fingerprint: `f${n}`, severity: 'HIGH', timestamp: 1 },
        ]),
      memory: () => trackerStore.snapshot('github')?.items[0]?.findingId ?? null,
    },
    {
      name: 'avit-aggregate-store',
      file: path.join(avit, 'avit-aggregate.json'),
      format: 'compact',
      write: n => avitStore.replace(avitSummary(n)),
      memory: () => avitStore.get()?.total ?? null,
    },
    {
      name: 'finding-intelligence',
      file: path.join(intel, 'finding-intelligence.json'),
      format: 'compact',
      write: n => intelStore.ingest(ingestion(`scan-${n}`)),
      memory: () => intelStore.snapshot().ingestions.length,
    },
    {
      name: 'integration-management',
      file: path.join(management, 'integration-management.json'),
      format: 'pretty',
      write: n =>
        managementStore.transaction(() =>
          managementStore.upsert({
            provider: 'github-issues',
            kind: 'tracker',
            name: `Issues ${n}`,
            repository: 'example/app',
            token: TRACKER_TOKEN,
          }),
        ),
      memory: () => managementStore.listConnections().length,
    },
  ];
}

describe('Feature: finding and tracker ledgers are replaced through a temporary file', () => {
  it('Scenario: Given each ledger when it is written then the bytes are its own JSON format with no trailing newline and no temporary file remains', t => {
    const root = directory(t);
    for (const ledger of ledgers(root)) {
      ledger.write(1);
      const raw = fs.readFileSync(ledger.file, 'utf8');
      const parsed = JSON.parse(raw);
      const expected =
        ledger.format === 'compact' ? JSON.stringify(parsed) : JSON.stringify(parsed, null, 2);
      assert.equal(raw, expected, ledger.name);
      assert.deepEqual(leftovers(path.dirname(ledger.file)), [], ledger.name);
    }
  });

  it('Scenario: Given the avit aggregate summary when it is written then the file is exactly its compact JSON', t => {
    const root = directory(t);
    const summary = avitSummary(7);
    createAvitAggregateStore(root).replace(summary);
    assert.equal(
      fs.readFileSync(path.join(root, 'avit-aggregate.json'), 'utf8'),
      JSON.stringify(summary),
    );
  });

  it('Scenario: Given a tracker connection with a token when the integration registry is saved then only an encrypted token is written', t => {
    const root = directory(t);
    const [, , , management] = ledgers(root);
    management.write(1);
    const raw = fs.readFileSync(management.file, 'utf8');
    assert.equal(raw.includes(TRACKER_TOKEN), false);
    const [connection] = JSON.parse(raw).connections;
    assert.equal(typeof connection.encryptedToken, 'string');
    assert.equal(Object.hasOwn(connection, 'token'), false);
  });

  it('Scenario: Given each ledger when it is written then one exclusive write goes to a UUID sibling with mode 0600, then one rename onto the ledger', t => {
    const root = directory(t);
    for (const ledger of ledgers(root)) {
      const calls = [];
      const { writeFileSync, renameSync } = fs;
      const write = t.mock.method(fs, 'writeFileSync', (file, data, options) => {
        calls.push({ op: 'write', file: String(file), options });
        return writeFileSync.call(fs, file, data, options);
      });
      const rename = t.mock.method(fs, 'renameSync', (from, to) => {
        calls.push({ op: 'rename', from: String(from), to: String(to) });
        return renameSync.call(fs, from, to);
      });
      ledger.write(1);
      write.mock.restore();
      rename.mock.restore();
      const mine = calls.filter(call => (call.file ?? call.to).startsWith(ledger.file));
      assert.equal(mine.length, 2, ledger.name);
      const [first, second] = mine;
      assert.equal(first.op, 'write', ledger.name);
      assert.match(first.file.slice(ledger.file.length), TEMPORARY_SUFFIX, ledger.name);
      assert.deepEqual(first.options, { mode: 0o600, flag: 'wx' }, ledger.name);
      assert.deepEqual(second, { op: 'rename', from: first.file, to: ledger.file }, ledger.name);
    }
  });

  it('Scenario: Given each ledger already written when a later rename fails then the same error surfaces, the ledger file is unchanged and no temporary file remains', t => {
    const root = directory(t);
    for (const ledger of ledgers(root)) {
      ledger.write(1);
      const before = fs.readFileSync(ledger.file);
      const failure = Object.assign(new Error('injected rename failure'), { code: 'EIO' });
      const { renameSync } = fs;
      const rename = t.mock.method(fs, 'renameSync', (from, to) => {
        if (String(to) !== ledger.file) return renameSync.call(fs, from, to);
        throw failure;
      });
      assert.throws(
        () => ledger.write(2),
        error => error === failure,
        ledger.name,
      );
      rename.mock.restore();
      assert.deepEqual(fs.readFileSync(ledger.file), before, ledger.name);
      assert.deepEqual(leftovers(path.dirname(ledger.file)), [], ledger.name);
    }
  });

  it('Scenario: Given each ledger on a POSIX platform when it is written then only its UUID temporary file is set to 0600 and never the ledger file', t => {
    const root = directory(t);
    for (const ledger of ledgers(root)) {
      const chmod = t.mock.method(fs, 'chmodSync', () => {});
      onPlatform('linux', () => ledger.write(1));
      const calls = chmod.mock.calls.map(call => call.arguments);
      chmod.mock.restore();
      assert.equal(calls.length, 1, ledger.name);
      const [[temporary, mode]] = calls;
      assert.ok(String(temporary).startsWith(ledger.file), ledger.name);
      assert.match(String(temporary).slice(ledger.file.length), TEMPORARY_SUFFIX, ledger.name);
      assert.equal(mode, 0o600, ledger.name);
    }
  });

  it('Scenario: Given each ledger when process.platform reads win32 at write time then chmodSync is never called', t => {
    const root = directory(t);
    for (const ledger of ledgers(root)) {
      const chmod = t.mock.method(fs, 'chmodSync', () => {});
      onPlatform('win32', () => ledger.write(1));
      const count = chmod.mock.callCount();
      chmod.mock.restore();
      assert.equal(count, 0, ledger.name);
    }
  });

  it('Scenario: Given each ledger already written on a POSIX platform when the volume refuses chmod with EPERM then the write succeeds, the ledger file and the open ledger hold the new contents and no temporary file remains', t => {
    const root = directory(t);
    for (const ledger of ledgers(root)) {
      ledger.write(1);
      const before = fs.readFileSync(ledger.file);
      const remembered = ledger.memory();
      const chmod = t.mock.method(fs, 'chmodSync', () => {
        throw Object.assign(new Error('injected chmod refusal'), { code: 'EPERM' });
      });
      onPlatform('linux', () => ledger.write(2));
      const calls = chmod.mock.callCount();
      chmod.mock.restore();
      assert.equal(calls, 1, ledger.name);
      assert.notDeepEqual(fs.readFileSync(ledger.file), before, ledger.name);
      assert.notDeepEqual(ledger.memory(), remembered, ledger.name);
      assert.deepEqual(leftovers(path.dirname(ledger.file)), [], ledger.name);
    }
  });

  it('Scenario: Given each ledger already written when chmod fails with EIO then the error surfaces, the ledger file keeps its old bytes, the open ledger keeps its old contents and no temporary file remains', t => {
    const root = directory(t);
    for (const ledger of ledgers(root)) {
      ledger.write(1);
      const before = fs.readFileSync(ledger.file);
      const remembered = ledger.memory();
      const chmod = t.mock.method(fs, 'chmodSync', () => {
        throw Object.assign(new Error('injected chmod failure'), { code: 'EIO' });
      });
      assert.throws(
        () => onPlatform('linux', () => ledger.write(2)),
        /injected chmod failure/,
        ledger.name,
      );
      chmod.mock.restore();
      assert.deepEqual(fs.readFileSync(ledger.file), before, ledger.name);
      assert.deepEqual(ledger.memory(), remembered, ledger.name);
      assert.deepEqual(leftovers(path.dirname(ledger.file)), [], ledger.name);
    }
  });

  it('Scenario: Given the integration registry when a save succeeds then the cleanup of the already renamed temporary file does not throw', t => {
    const root = directory(t);
    const [, , , management] = ledgers(root);
    assert.doesNotThrow(() => management.write(1));
    assert.doesNotThrow(() => management.write(2));
    assert.deepEqual(leftovers(path.dirname(management.file)), []);
  });

  it(
    'Scenario: Given each ledger written on POSIX when its mode is read then it is owner read-write only',
    { skip: process.platform === 'win32' && 'POSIX file modes are not enforced on Windows' },
    t => {
      const root = directory(t);
      for (const ledger of ledgers(root)) {
        ledger.write(1);
        assert.equal(fs.statSync(ledger.file).mode & 0o777, 0o600, ledger.name);
      }
    },
  );
});
