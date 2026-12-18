'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createScannerPolicies } = require('../lib/scanner-policies.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

// A writer's temporary file is "<target file>.<random UUID>.tmp".
const TEMPORARY_SUFFIX = /^\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/;
const FOREVER = '9999-12-31';

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-route-pins-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  return root;
}

const leftovers = (root, prefix) =>
  fs.readdirSync(root).filter(name => name.startsWith(`${prefix}.`) && name.endsWith('.tmp'));

/** Records the write and rename calls aimed at `target` while action runs. */
async function recordWrites(t, target, action) {
  const calls = [];
  const { writeFileSync, renameSync } = fs;
  const write = t.mock.method(fs, 'writeFileSync', (file, data, options) => {
    if (String(file).startsWith(target)) calls.push({ op: 'write', file: String(file), options });
    return writeFileSync.call(fs, file, data, options);
  });
  const rename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (String(to) === target) calls.push({ op: 'rename', from: String(from), to: String(to) });
    return renameSync.call(fs, from, to);
  });
  try {
    await action();
  } finally {
    write.mock.restore();
    rename.mock.restore();
  }
  return calls;
}

/** Makes every rename onto `target` fail with one injected error while action runs. */
async function failRenames(t, target, action) {
  const failure = Object.assign(new Error('injected rename failure'), { code: 'EIO' });
  const { renameSync } = fs;
  const rename = t.mock.method(fs, 'renameSync', (from, to) => {
    if (String(to) !== target) return renameSync.call(fs, from, to);
    throw failure;
  });
  try {
    return await action(failure);
  } finally {
    rename.mock.restore();
  }
}

function assertOneTemporaryWrite(calls, target, options, label) {
  assert.equal(calls.length, 2, label);
  const [write, rename] = calls;
  assert.equal(write.op, 'write', label);
  assert.match(write.file.slice(target.length), TEMPORARY_SUFFIX, label);
  assert.deepEqual(write.options, options, label);
  assert.deepEqual(rename, { op: 'rename', from: write.file, to: target }, label);
}

function policyFixture(t) {
  const root = directory(t);
  const repo = path.join(root, 'repo');
  const state = path.join(root, 'state');
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(path.join(repo, 'package-lock.json'), '{"lockfileVersion":3}');
  fs.writeFileSync(path.join(repo, 'yarn.lock'), '# yarn');
  const session = { repoPath: repo };
  const target = relative => ({ path: relative, kind: 'vulnerabilities', rule: 'CVE-2026-1111' });
  return { state, session, target, file: path.join(state, 'reviewed-scanner-policies.json') };
}

/** Runs action with process.platform reading as `platform` until it settles, then restores it. */
async function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return await action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

/**
 * Replaces chmodSync with `fake` while action runs and returns the calls aimed at target or at a
 * file whose name starts with it (its temporary siblings).
 */
async function withChmod(t, target, fake, action) {
  const chmod = t.mock.method(fs, 'chmodSync', fake);
  try {
    await action();
  } finally {
    chmod.mock.restore();
  }
  return chmod.mock.calls
    .map(call => call.arguments)
    .filter(([file]) => String(file).startsWith(target));
}

/** A volume that refuses file modes (a CIFS mount owned by another uid). */
const chmodRefusal = () => {
  throw Object.assign(new Error('injected chmod refusal'), { code: 'EPERM' });
};

/** A chmod that fails for a reason other than a refused mode. */
const chmodFailure = () => {
  throw Object.assign(new Error('injected chmod failure'), { code: 'EIO' });
};

/** Exactly one chmod 0600, aimed at a UUID temporary sibling of target and never at target. */
function assertTemporaryChmod(calls, target, label) {
  assert.equal(calls.length, 1, label);
  const [[file, mode]] = calls;
  assert.match(String(file).slice(target.length), TEMPORARY_SUFFIX, label);
  assert.equal(mode, 0o600, label);
}

describe('Feature: route-level settings are replaced through a temporary file', () => {
  it('Scenario: Given chosen metrics sources when they are saved then the preference file is their compact JSON written through an exclusive UUID sibling with mode 0600', async t => {
    const harness = await startWorkbench(t);
    const file = path.join(harness.storage, 'metrics-preferences.json');
    const calls = await recordWrites(t, file, async () => {
      const saved = await harness.api('/api/metrics/preferences', { sources: ['report'] });
      assert.equal(saved.status, 200);
    });
    assertOneTemporaryWrite(calls, file, { mode: 0o600, flag: 'wx' }, 'metrics preferences');
    assert.equal(fs.readFileSync(file, 'utf8'), '{"sources":["report"]}');
  });

  it('Scenario: Given a reviewed scanner policy when it is saved then the policy file is compact JSON written through an exclusive UUID sibling with mode 0600', async t => {
    const { state, session, target, file } = policyFixture(t);
    const policies = createScannerPolicies(state);
    const calls = await recordWrites(t, file, () =>
      policies.save(session, target('package-lock.json'), FOREVER, 'r', 'FR-1'),
    );
    assertOneTemporaryWrite(calls, file, { mode: 0o600, flag: 'wx' }, 'scanner policies');
    const raw = fs.readFileSync(file, 'utf8');
    assert.equal(raw, JSON.stringify(JSON.parse(raw)));
    assert.deepEqual(leftovers(state, 'reviewed-scanner-policies.json'), []);
  });

  it('Scenario: Given a saved scanner policy when a later rename fails then the same error surfaces, the policies stay as they were and no temporary file remains', async t => {
    const { state, session, target, file } = policyFixture(t);
    const policies = createScannerPolicies(state);
    policies.save(session, target('package-lock.json'), FOREVER, 'r', 'FR-1');
    const before = fs.readFileSync(file);
    await failRenames(t, file, failure =>
      assert.throws(
        () => policies.save(session, target('yarn.lock'), FOREVER, 'r', 'FR-2'),
        error => error === failure,
      ),
    );
    assert.deepEqual(fs.readFileSync(file), before);
    assert.deepEqual(
      policies.forSession(session).map(entry => entry.path),
      ['package-lock.json'],
    );
    assert.deepEqual(leftovers(state, 'reviewed-scanner-policies.json'), []);
  });

  it('Scenario: Given each route-level writer on a POSIX platform when it saves then only its UUID temporary file is set to 0600 and never the saved file, and nothing when the platform reads win32', async t => {
    const harness = await startWorkbench(t);
    const { state, session, target, file: policyFile } = policyFixture(t);
    const policies = createScannerPolicies(state);
    const writers = [
      {
        name: 'metrics preferences',
        file: path.join(harness.storage, 'metrics-preferences.json'),
        save: () => harness.api('/api/metrics/preferences', { sources: ['report'] }),
      },
      {
        name: 'scanner policies',
        file: policyFile,
        save: async () => policies.save(session, target('package-lock.json'), FOREVER, 'r', 'FR-1'),
      },
    ];
    for (const writer of writers) {
      const posix = await withChmod(
        t,
        writer.file,
        () => {},
        () => onPlatform('linux', writer.save),
      );
      assertTemporaryChmod(posix, writer.file, writer.name);
      const windows = await withChmod(
        t,
        writer.file,
        () => {},
        () => onPlatform('win32', writer.save),
      );
      assert.deepEqual(windows, [], writer.name);
    }
  });

  it('Scenario: Given saved metrics sources when chmod fails with EIO then the route answers 400, keeps serving the old sources and the file keeps them', async t => {
    const harness = await startWorkbench(t);
    const file = path.join(harness.storage, 'metrics-preferences.json');
    await harness.api('/api/metrics/preferences', { sources: ['report'] });
    let saved;
    await withChmod(t, file, chmodFailure, async () => {
      saved = await onPlatform('linux', () =>
        harness.api('/api/metrics/preferences', { sources: ['runtime'] }),
      );
    });
    assert.equal(saved.status, 400);
    assert.equal(fs.readFileSync(file, 'utf8'), '{"sources":["report"]}');
    assert.deepEqual((await harness.api('/api/metrics/preferences')).body, { sources: ['report'] });
    assert.deepEqual(leftovers(harness.storage, 'metrics-preferences.json'), []);
  });

  it('Scenario: Given a saved scanner policy when chmod fails with EIO on the next save then the error surfaces, the open policies keep their old entries and the policy file is unchanged', async t => {
    const { state, session, target, file } = policyFixture(t);
    const policies = createScannerPolicies(state);
    policies.save(session, target('package-lock.json'), FOREVER, 'r', 'FR-1');
    const before = fs.readFileSync(file, 'utf8');
    await withChmod(t, file, chmodFailure, () =>
      onPlatform('linux', async () =>
        assert.throws(
          () => policies.save(session, target('yarn.lock'), FOREVER, 'r', 'FR-2'),
          /injected chmod failure/,
        ),
      ),
    );
    assert.equal(fs.readFileSync(file, 'utf8'), before);
    assert.deepEqual(
      policies.forSession(session).map(entry => entry.path),
      ['package-lock.json'],
    );
    assert.deepEqual(leftovers(state, 'reviewed-scanner-policies.json'), []);
  });

  it('Scenario: Given saved metrics sources on a POSIX platform when the volume refuses chmod then the route answers 200, serves the new sources and the file holds them', async t => {
    const harness = await startWorkbench(t);
    const file = path.join(harness.storage, 'metrics-preferences.json');
    await harness.api('/api/metrics/preferences', { sources: ['report'] });
    let saved;
    const calls = await withChmod(t, file, chmodRefusal, async () => {
      saved = await onPlatform('linux', () =>
        harness.api('/api/metrics/preferences', { sources: ['runtime'] }),
      );
    });
    assertTemporaryChmod(calls, file, 'metrics preferences');
    assert.equal(saved.status, 200);
    assert.equal(fs.readFileSync(file, 'utf8'), '{"sources":["runtime"]}');
    assert.deepEqual((await harness.api('/api/metrics/preferences')).body, {
      sources: ['runtime'],
    });
    assert.deepEqual(leftovers(harness.storage, 'metrics-preferences.json'), []);
  });

  it('Scenario: Given a saved scanner policy on a POSIX platform when the volume refuses chmod on the next save then the save succeeds and the open policies and the policy file hold both entries', async t => {
    const { state, session, target, file } = policyFixture(t);
    const policies = createScannerPolicies(state);
    policies.save(session, target('package-lock.json'), FOREVER, 'r', 'FR-1');
    const calls = await withChmod(t, file, chmodRefusal, () =>
      onPlatform('linux', async () =>
        policies.save(session, target('yarn.lock'), FOREVER, 'r', 'FR-2'),
      ),
    );
    assertTemporaryChmod(calls, file, 'scanner policies');
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).length, 2);
    assert.deepEqual(
      policies.forSession(session).map(entry => entry.path),
      ['package-lock.json', 'yarn.lock'],
    );
    assert.deepEqual(leftovers(state, 'reviewed-scanner-policies.json'), []);
  });
});
