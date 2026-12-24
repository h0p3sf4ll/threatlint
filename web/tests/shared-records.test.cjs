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
const { createStore } = require('../lib/store.cjs');
const { createConversations } = require('../lib/chat.cjs');
const { createFindingIntelligenceStore } = require('../lib/finding-intelligence.cjs');
const { mergeRecords } = require('../lib/shared-records.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');
const { createScanImports } = require('../lib/scan-import.cjs');
const { temporaryDirectory } = require('./helpers/fs-env.cjs');
const { verifiedEvidence } = require('./helpers/intelligence-ledger.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');

const INVICTI = path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json');
const folder = t => temporaryDirectory(t, 'threatlint-shared-records-');
const saved = (root, name) => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'));
const idsIn = (root, name) =>
  saved(root, name)
    .map(({ id }) => id)
    .sort();
const report = timestamp => ({ id: `r${timestamp}`, timestamp });

describe('Feature: what two processes changed becomes one list', () => {
  const base = [
    { id: 'a', n: 1 },
    { id: 'b', n: 1 },
  ];
  for (const [what, ours, theirs, expected] of [
    ['nothing new', base, base, base],
    ['one added by each', [...base, { id: 'c' }], [...base, { id: 'd' }], 'a1 b1 c d'],
    ['one changed by each', [{ id: 'a', n: 2 }, base[1]], [base[0], { id: 'b', n: 3 }], 'a2 b3'],
    ['one deleted here', [base[1]], base, 'b1'],
    ['one deleted there', base, [base[1]], 'b1'],
    ['one changed here and deleted there', [{ id: 'a', n: 2 }, base[1]], [base[1]], 'a2 b1'],
    ['one changed by both', [{ id: 'a', n: 2 }, base[1]], [{ id: 'a', n: 3 }, base[1]], 'a2 b1'],
  ])
    it(`Scenario: Given ${what}, when they are merged, then each change is kept, and this process's own where both changed one`, () => {
      const line = records => records.map(({ id, n = '' }) => `${id}${n}`).join(' ');
      const merged = line(mergeRecords(base, ours, theirs));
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

    const content = fs.readFileSync(INVICTI);
    const imports = [1, 2].map(() => {
      const store = createStore(root);
      const reports = createReportWriter(store, { convertToPdf });
      return createScanImports({ store, reports });
    });
    const made = [];
    for (const one of imports)
      made.push((await one.create({ filename: 'invicti.json', content })).job);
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
