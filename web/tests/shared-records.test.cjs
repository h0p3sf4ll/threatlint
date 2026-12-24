'use strict';

/**
 * Feature: two processes that keep the same data folder open lose nothing of each other's
 * (lib/shared-records.cjs): an app, and a stdio MCP server that began a job before the app opened. Two
 * stores on one folder stand for the two processes.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const onePager = require('../lib/one-pager.cjs');
const { createStore } = require('../lib/store.cjs');
const { createConversations } = require('../lib/chat.cjs');
const { createFindingIntelligenceStore } = require('../lib/finding-intelligence.cjs');
const { mergeRecords } = require('../lib/shared-records.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');
const { createScanImports } = require('../lib/scan-import.cjs');
const { temporaryDirectory, withEnvironment } = require('./helpers/fs-env.cjs');
const { verifiedEvidence } = require('./helpers/intelligence-ledger.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');

const INVICTI = path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json');
const scanReport = fields => ({
  ...{ filename: 'invicti.json', content: fs.readFileSync(INVICTI), fields },
});
const folder = t => temporaryDirectory(t, 'threatlint-shared-records-');
const saved = (root, name) => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'));
const idsIn = (root, name) =>
  saved(root, name)
    .map(({ id }) => id)
    .sort();
/** The scan imports of one more process on root. */
function importsOn(root, options = {}) {
  const store = createStore(root);
  const reports = createReportWriter(store, { convertToPdf });
  return createScanImports({ store, reports, ...options });
}
const report = timestamp => ({ id: `r${timestamp}`, timestamp });

describe('Feature: what two processes changed becomes one list', () => {
  const base = [
    { id: 'a', n: 1 },
    { id: 'b', n: 1 },
  ];
  for (const [what, ours, theirs, expected, options] of [
    ['nothing new', base, base, base],
    ['one added by each', [...base, { id: 'c' }], [...base, { id: 'd' }], 'a1 b1 c d'],
    ['one changed by each', [{ id: 'a', n: 2 }, base[1]], [base[0], { id: 'b', n: 3 }], 'a2 b3'],
    ['one deleted here', [base[1]], base, 'b1'],
    ['one deleted there', base, [base[1]], 'b1'],
    ['one changed here and deleted there', [{ id: 'a', n: 2 }, base[1]], [base[1]], 'a2 b1'],
    ['one changed by both', [{ id: 'a', n: 2 }, base[1]], [{ id: 'a', n: 3 }, base[1]], 'a2 b1'],
    ['work here on what changed there', base, [{ id: 'b', n: 3 }], 'a1 b1', { isOwn: () => true }],
  ])
    it(`Scenario: Given ${what}, when they are merged, then each change is kept, and this process's own where both changed one`, () => {
      const line = records => records.map(({ id, n = '' }) => `${id}${n}`).join(' ');
      const merged = line(mergeRecords(base, ours, theirs, options));
      assert.equal(merged, typeof expected === 'string' ? expected : line(expected));
    });
});

describe('Feature: a store takes over what another process saved', () => {
  it('Scenario: Given a workspace in two processes, when each opens one, saves a report in the shared one or deletes one, then the file and both have all of it', t => {
    const root = folder(t);
    const first = createStore(root);
    const shared = first.create('/repo/shared');
    const gone = first.create('/repo/gone');
    first.sessions.get(shared).reports.push(report(1));
    first.save();
    const second = createStore(root);
    // Work that runs holds the workspace itself, with what is never saved of it.
    const held = Object.assign(first.sessions.get(shared), { apiKey: 'synthetic' });

    const organization = { project: 'p.example.test', githubId: '1', org: 'org_acme' };
    const theirs = second.create('/repo/theirs', false, null, organization);
    second.sessions.delete(gone);
    second.sessions.get(shared).reports.push(report(2));
    second.save();
    const ours = first.create('/repo/ours');
    held.reports.push(report(3));
    first.save();

    const all = [shared, theirs, ours].sort();
    assert.deepEqual(idsIn(root, 'sessions.json'), all);
    assert.deepEqual([...first.sessions.keys()].sort(), all);
    assert.equal(first.sessions.get(shared), held);
    assert.equal(held.apiKey, 'synthetic');
    assert.deepEqual(first.sessions.get(theirs).organization, organization);
    second.refresh();
    for (const store of [first, second])
      assert.deepEqual(
        store.sessions.get(shared).reports.map(({ id }) => id),
        ['r1', 'r2', 'r3'],
      );
    assert.deepEqual([...second.sessions.keys()].sort(), all);
  });

  it('Scenario: Given a workspace that an earlier version saved, when another process deletes it, then it does not come back', t => {
    const root = folder(t);
    const old = { id: 'old', repoPath: '/repo/old', createdAt: 1, updatedAt: 1, reports: [] };
    fs.writeFileSync(path.join(root, 'sessions.json'), JSON.stringify([old]));
    const [first, second] = [1, 2].map(() => createStore(root));
    second.sessions.delete('old');
    second.save();
    const kept = first.create('/repo/kept');
    assert.deepEqual(idsIn(root, 'sessions.json'), [kept]);
  });

  it('Scenario: Given a file that was removed or damaged meanwhile, when a store saves, then it writes what it has', t => {
    const root = folder(t);
    const store = createStore(root);
    const made = [store.create('/repo/one')];
    const file = path.join(root, 'sessions.json');
    for (const spoil of [() => fs.rmSync(file), () => fs.writeFileSync(file, '{')]) {
      spoil();
      made.push(store.create('/repo/next'));
      assert.deepEqual(idsIn(root, 'sessions.json'), [...made].sort());
    }
  });

  it('Scenario: Given a report that cannot be deleted because the history cannot be written, when another process has saved one there, then neither is lost', async t => {
    const root = folder(t);
    const store = createStore(root);
    const reports = createReportWriter(store, { convertToPdf });
    const id = store.create(root);
    const mine = await reports.save('appsec-code-reviewer', '# Review\n', id);
    const other = createStore(root);
    other.sessions.get(id).reports.push(report(1));
    other.save();
    t.mock.method(fs, 'renameSync', (from, to) => {
      if (path.basename(to) === 'sessions.json') throw new Error('The disk is full');
      fs.copyFileSync(from, to);
      fs.unlinkSync(from);
    });
    assert.throws(() => reports.remove(mine), /The disk is full/);
    t.mock.restoreAll();
    store.save();
    const [{ reports: kept }] = saved(root, 'sessions.json');
    assert.deepEqual(
      kept.map(item => item.id),
      ['r1', mine.id],
    );
  });

  it('Scenario: Given conversations and scan imports in two processes, when each changes its own, then the files have both', async t => {
    const root = folder(t);
    const list = ['c1', 'c2', 'c3'].map(id => ({ id, sessionId: 's', title: id, messages: [] }));
    fs.writeFileSync(path.join(root, 'conversations.json'), JSON.stringify(list));
    const chats = [1, 2].map(() => createConversations({ store: { directory: root } }));
    chats[0].remove('c1');
    chats[1].remove('c2');
    assert.deepEqual(idsIn(root, 'conversations.json'), ['c3']);

    const imports = [1, 2].map(() => importsOn(root));
    const made = [];
    for (const one of imports) made.push((await one.create(scanReport())).job);
    await Promise.all(imports.map(one => one.idle()));
    assert.deepEqual(idsIn(root, 'scan-imports.json'), made.map(({ id }) => id).sort());
    assert.ok(saved(root, 'scan-imports.json').every(({ status }) => status === 'done'));
  });

  it('Scenario: Given the findings ledger in two processes, when one decides about a finding and the other ends a scan, then both are kept and seen by both', t => {
    const root = folder(t);
    const [first, second] = [1, 2].map(() => createFindingIntelligenceStore({ directory: root }));
    const scan = sourceId => ({
      repo: { id: '/repos/shop', name: 'shop' },
      ...{ branch: 'main', commit: 'abc123', contentDigest: `digest-${sourceId}` },
      ...{ source: 'guard', sourceId, observedAt: 1000 },
      coverage: { status: 'partial', scope: 'SAST baseline' },
      findings: [
        {
          ...{ id: 'a', ruleId: 'missing-auth', fingerprint: `stable-${sourceId}` },
          ...{ title: 'Missing authorization', severity: 'MEDIUM', confidence: 'PATTERN_MATCH' },
          ...{ path: 'api.js', line: 10, snippet: 'readObject(id)' },
          recommendation: 'Enforce resource ownership.',
        },
      ],
    });
    first.ingest(scan('one'));
    const [{ id }] = second.snapshot().findings;
    second.review(id, {
      disposition: 'TRUE POSITIVE',
      reason: 'The caller demonstrates the missing control.',
      newEvidence: [verifiedEvidence('No ownership check precedes this read.')],
      basis: [{ claim: 'The route is reachable without it.', evidenceIds: [0] }],
      at: 2000,
    });
    first.ingest(scan('two'));
    for (const ledger of [first, second]) {
      assert.equal(ledger.snapshot().findings.length, 2);
      assert.equal(ledger.getFinding(id).reviewHistory.length, 1);
    }
  });
});

describe('Feature: only the process that runs an import changes it while it runs', () => {
  const NAME = 'scan-imports.json';
  /** Work that waits: wait(signal) until open() or an abort; reached settles when it first waits. */
  function gate() {
    const [reached, opened] = [Promise.withResolvers(), Promise.withResolvers()];
    const wait = signal =>
      new Promise((resolve, reject) => {
        opened.promise.then(resolve);
        signal.addEventListener('abort', () => reject(new Error('Stopped')), { once: true });
        reached.resolve();
      });
    return { reached: reached.promise, open: opened.resolve, wait };
  }
  const statuses = root => saved(root, NAME).map(({ status }) => status);

  it('Scenario: Given two imports under way, when another process opens the folder, then both go on, only their own process can stop one, and one that is done has no error in either', async t => {
    const root = folder(t);
    const model = gate();
    const override = async ({ signal }) => {
      await model.wait(signal);
      return '[]';
    };
    const first = importsOn(root, { override });
    t.after(() => first.close());
    const fields = { provider: 'lmstudio', model: 'stub' };
    const [one, two] = [
      await first.create(scanReport(fields)),
      await first.create(scanReport(fields)),
    ];
    await model.reached;
    const second = importsOn(root);
    t.after(() => second.close());
    assert.deepEqual(statuses(root), ['triaging', 'triaging']);
    const shown = second.get(one.job.id);
    assert.deepEqual([shown.status, shown.error, 'owner' in shown], ['triaging', undefined, false]);
    assert.throws(() => second.cancel(two.job.id), {
      status: 409,
      message: /cannot be stopped here/,
    });
    assert.equal(first.cancel(two.job.id).accepted, true);
    await two.done;
    assert.deepEqual(statuses(root), ['triaging', 'cancelled']);
    model.open();
    await one.done;
    const done = second.get(one.job.id);
    assert.deepEqual([done.status, done.error, done.reportUnavailable], ['done', undefined, false]);
    await (
      await second.create(scanReport())
    ).done;
    assert.deepEqual(statuses(root), ['done', 'cancelled', 'done']);
    assert.ok(saved(root, NAME).every(job => !job.owner));
  });

  for (const when of ['before', 'after'])
    it(`Scenario: Given a process that opened the folder ${when} another began to upload a report, when it is asked to upload it too and then closes, then it refuses, and the upload stays under way until its own process ends it`, async t => {
      withEnvironment(t, {
        THREATLINT_HOME: folder(t),
        THREATLINT_SNOW_INSTANCE: 'https://example.service-now.com',
        THREATLINT_SNOW_CLIENT_ID: 'fixture-client',
        THREATLINT_SNOW_CLIENT_SECRET: 'fixture-secret',
      });
      t.mock.method(onePager, 'optionalAttachment', async (_file, name) => ({ name, content: '' }));
      const root = folder(t);
      const upload = gate();
      const fetchImpl = (_url, { signal }) => upload.wait(signal);
      const first = importsOn(root, { integrations: { fetchImpl } });
      t.after(() => first.close());
      const early = when === 'before' && importsOn(root);
      const { job, done } = await first.create(scanReport({ number: 'ISST0012345' }));
      await Promise.race([upload.reached, done]);
      const second = early || importsOn(root);
      assert.equal(second.get(job.id).upload.state, 'uploading');
      await assert.rejects(second.upload(job.id, { confirm: true }), {
        ...{ status: 409, message: /already being uploaded/ },
      });
      await second.close();
      const state = () => saved(root, NAME)[0].upload.state;
      assert.equal(state(), 'uploading');
      await first.close();
      assert.equal(state(), 'failed');
      assert.match(importsOn(root).get(job.id).upload.message, /^Interrupted: /);
    });

  it('Scenario: Given imports that others left under way, when a process reads them, then one whose owner is gone is interrupted, at the start or once it is gone, and one whose owner may work is left alone', t => {
    const root = folder(t);
    const [now, other] = [Date.now(), process.ppid];
    const owners = {
      unnamed: undefined,
      crashed: { id: 'x', pid: 11, since: now },
      restarted: { id: 'x', pid: other, since: 1 },
      reused: { id: 'x', pid: process.pid, since: now },
      group: { id: 'x', pid: 0, since: now },
      running: { id: 'x', pid: other, since: now },
      protected: { id: 'x', pid: 12, since: now },
    };
    const list = Object.entries(owners).map(([id, owner]) => ({ id, status: 'triaging', owner }));
    fs.writeFileSync(path.join(root, NAME), JSON.stringify(list));
    const codes = { 11: 'ESRCH', 12: 'EPERM' };
    t.mock.method(process, 'kill', (pid, signal) => {
      assert.equal(signal, 0);
      if (codes[pid]) throw Object.assign(new Error('No signal'), { code: codes[pid] });
    });
    const imports = importsOn(root);
    const live = () =>
      saved(root, NAME)
        .filter(({ status }) => status === 'triaging')
        .map(({ id }) => id);
    assert.deepEqual(live(), ['running', 'protected']);
    assert.match(imports.get('crashed').error, /^Interrupted: /);
    codes[other] = 'ESRCH';
    assert.equal(imports.get('running').status, 'error');
    assert.deepEqual(live(), ['protected']);
  });
});
