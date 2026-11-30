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
const WINDOWS_MODES =
  process.platform === 'win32' && 'POSIX file modes are not enforced on Windows';
const FOREVER = '9999-12-31';
const TRACKER_TOKEN = 'ghp_atomicWriterPinSecret0001';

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

const trackerFetch = async () => ({
  ok: true,
  status: 200,
  text: async () => JSON.stringify({ id: 1 }),
  json: async () => ({ id: 1 }),
});

describe('Feature: route-level settings are replaced through a temporary file', () => {
  it('Scenario: Given chosen metrics sources when they are saved then the preference file is their compact JSON written through a UUID sibling with mode 0600 and no exclusive flag', async t => {
    const harness = await startWorkbench(t);
    const file = path.join(harness.storage, 'metrics-preferences.json');
    const calls = await recordWrites(t, file, async () => {
      const saved = await harness.api('/api/metrics/preferences', { sources: ['report'] });
      assert.equal(saved.status, 200);
    });
    assertOneTemporaryWrite(calls, file, { mode: 0o600 }, 'metrics preferences');
    assert.equal(fs.readFileSync(file, 'utf8'), '{"sources":["report"]}');
  });

  it('Scenario: Given a reviewed scanner policy when it is saved then the policy file is compact JSON written through a UUID sibling with mode 0600 and no exclusive flag', async t => {
    const { state, session, target, file } = policyFixture(t);
    const policies = createScannerPolicies(state);
    const calls = await recordWrites(t, file, () =>
      policies.save(session, target('package-lock.json'), FOREVER, 'r', 'FP-1'),
    );
    assertOneTemporaryWrite(calls, file, { mode: 0o600 }, 'scanner policies');
    const raw = fs.readFileSync(file, 'utf8');
    assert.equal(raw, JSON.stringify(JSON.parse(raw)));
    assert.deepEqual(leftovers(state, 'reviewed-scanner-policies.json'), []);
  });

  // Defect, pinned as it is today: the policy writer has no cleanup, so a failed rename leaves
  // its temporary file in the state directory.
  it('Scenario: Given a saved scanner policy when a later rename fails then the same error surfaces, the policies stay as they were and a temporary file remains', async t => {
    const { state, session, target, file } = policyFixture(t);
    const policies = createScannerPolicies(state);
    policies.save(session, target('package-lock.json'), FOREVER, 'r', 'FP-1');
    const before = fs.readFileSync(file);
    await failRenames(t, file, failure =>
      assert.throws(
        () => policies.save(session, target('yarn.lock'), FOREVER, 'r', 'FP-2'),
        error => error === failure,
      ),
    );
    assert.deepEqual(fs.readFileSync(file), before);
    assert.deepEqual(
      policies.forSession(session).map(entry => entry.path),
      ['package-lock.json'],
    );
    assert.equal(leftovers(state, 'reviewed-scanner-policies.json').length, 1);
  });

  it('Scenario: Given a GitHub tracker connection when its settings are saved then the token file is compact JSON with the token, written through a UUID sibling with mode 0600 and no exclusive flag', async t => {
    const harness = await startWorkbench(t, { integrations: { fetchImpl: trackerFetch } });
    const file = path.join(harness.home, 'tracker-github.json');
    const calls = await recordWrites(t, file, async () => {
      const saved = await harness.api('/api/issue-trackers/github/settings', {
        token: TRACKER_TOKEN,
        repository: 'owner/repo',
      });
      assert.equal(saved.status, 200, JSON.stringify(saved.body));
    });
    assertOneTemporaryWrite(calls, file, { mode: 0o600 }, 'tracker settings');
    const raw = fs.readFileSync(file, 'utf8');
    assert.equal(raw, JSON.stringify(JSON.parse(raw)));
    assert.equal(JSON.parse(raw).token, TRACKER_TOKEN);
    assert.deepEqual(leftovers(harness.home, 'tracker-github.json'), []);
  });

  // Defect, pinned as it is today: the tracker settings writer has no cleanup, so a failed
  // rename leaves a temporary copy of the token file in the Threatlint home.
  it('Scenario: Given saved GitHub tracker settings when a later rename fails then the route answers 400, the token file is unchanged and a temporary file remains', async t => {
    const harness = await startWorkbench(t, { integrations: { fetchImpl: trackerFetch } });
    const file = path.join(harness.home, 'tracker-github.json');
    const body = { token: TRACKER_TOKEN, repository: 'owner/repo' };
    assert.equal((await harness.api('/api/issue-trackers/github/settings', body)).status, 200);
    const before = fs.readFileSync(file);
    const saved = await failRenames(t, file, () =>
      harness.api('/api/issue-trackers/github/settings', { ...body, repository: 'owner/next' }),
    );
    assert.equal(saved.status, 400);
    assert.doesNotMatch(JSON.stringify(saved.body), /atomicWriterPinSecret/);
    assert.deepEqual(fs.readFileSync(file), before);
    assert.equal(leftovers(harness.home, 'tracker-github.json').length, 1);
  });

  it(
    'Scenario: Given saved GitHub tracker settings on POSIX when the file mode is read then the token file is owner read-write only',
    { skip: WINDOWS_MODES },
    async t => {
      const harness = await startWorkbench(t, { integrations: { fetchImpl: trackerFetch } });
      await harness.api('/api/issue-trackers/github/settings', {
        token: TRACKER_TOKEN,
        repository: 'owner/repo',
      });
      const file = path.join(harness.home, 'tracker-github.json');
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    },
  );
});
