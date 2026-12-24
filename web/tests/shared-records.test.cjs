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
const { createOwner, mergeRecords } = require('../lib/shared-records.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');
const { createScanImports } = require('../lib/scan-import.cjs');
const scanners = require('../lib/scanners.cjs');
const servicenow = require('../lib/servicenow.cjs');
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
/** While on(), fs[method] refuses the file called name, as Windows does while a program holds it. */
function holding(t, method, name) {
  const original = fs[method];
  let held = false;
  t.mock.method(Atomics, 'wait', () => 'timed-out');
  t.mock.method(fs, method, (...args) => {
    if (held && args.some(arg => path.basename(String(arg)) === name))
      throw Object.assign(new Error(`EBUSY: resource busy or locked, open '${args[0]}'`), {
        ...{ code: 'EBUSY', path: args[0] },
      });
    return original.apply(fs, args);
  });
  return { on: () => (held = true), off: () => (held = false) };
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

  it('Scenario: Given a file that another program holds, when a store saves, then it writes nothing over it, and the next save has the work of both', t => {
    const root = folder(t);
    const [first, second] = [1, 2].map(() => createStore(root));
    const theirs = second.create('/repo/theirs');
    const file = holding(t, 'readFileSync', 'sessions.json');
    file.on();
    assert.throws(() => first.create('/repo/ours'), { code: 'EBUSY' });
    file.off();
    assert.deepEqual(idsIn(root, 'sessions.json'), [theirs]);
    first.save();
    assert.equal(first.sessions.size, 2);
    assert.deepEqual(idsIn(root, 'sessions.json'), [...first.sessions.keys()].sort());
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

  it('Scenario: Given a workspace that waits to be saved, when another process has filled the history meanwhile, then it is given up, nothing saved is lost, and later saves work', async t => {
    const root = folder(t);
    const store = createStore(root, { indexLimit: 6000 });
    const reports = createReportWriter(store, { convertToPdf });
    const id = store.create(root);
    const mine = await reports.save('appsec-code-reviewer', '# Review\n', id);
    const file = holding(t, 'renameSync', 'sessions.json');
    file.on();
    assert.throws(() => store.create('x'.repeat(4000)), { code: 'EBUSY' });
    file.off();
    const theirs = createStore(root).create('y'.repeat(4000));
    const before = saved(root, 'sessions.json');
    // Neither a deletion nor a new workspace makes the list short enough while the first one waits.
    assert.throws(() => reports.remove(mine), RangeError);
    assert.deepEqual(saved(root, 'sessions.json'), before);
    assert.deepEqual([...store.sessions.keys()], [id, theirs]);
    assert.deepEqual(
      store.sessions.get(id).reports.map(item => item.id),
      [mine.id],
    );
    assert.ok(fs.existsSync(mine.mdPath));
    const next = store.create('/repo/next');
    assert.deepEqual(idsIn(root, 'sessions.json'), [id, theirs, next].sort());
  });

  it('Scenario: Given a report that waits to be saved, when something else is too long for the history, then only that is given up, and the report is saved', async t => {
    /** The history with one report, and how many bytes one more takes. */
    async function history(indexLimit) {
      const root = folder(t);
      const store = createStore(root, { indexLimit });
      const reports = createReportWriter(store, { convertToPdf });
      const id = store.create(root);
      const size = () => fs.statSync(path.join(root, 'sessions.json')).size;
      const empty = size();
      const save = () => reports.save('appsec-code-reviewer', '# Review\n', id);
      await save();
      return { root, store, id, save, empty, each: size() - empty };
    }
    const { empty, each } = await history();
    const { root, store, id, save } = await history(empty + Math.round(2.5 * each));
    const kept = () => saved(root, 'sessions.json').map(({ reports }) => reports.length);
    const file = holding(t, 'renameSync', 'sessions.json');
    for (const [change, error] of [
      [save, /no room for this report/],
      [async () => store.create('x'.repeat(each)), RangeError],
      [
        async () => {
          store.sessions.get(id).provenance = { repository: 'x'.repeat(each) };
          store.save(); // nobody takes this out
        },
        RangeError,
      ],
    ]) {
      if (kept()[0] === 1) {
        file.on();
        await assert.rejects(save(), { code: 'EBUSY' });
        file.off();
        assert.deepEqual(kept(), [1]);
      }
      await assert.rejects(change(), error);
      assert.deepEqual(kept(), [2]);
      store.save();
      assert.deepEqual(kept(), [2], 'later saves work');
      assert.ok(!store.sessions.get(id).provenance);
    }
    assert.equal(fs.readdirSync(path.join(root, 'reports', id)).length, 4);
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
  /** The saved settings of ServiceNow and SonarQube, which the test answers for. */
  const trackers = t =>
    withEnvironment(t, {
      THREATLINT_HOME: folder(t),
      THREATLINT_SNOW_INSTANCE: 'https://example.service-now.com',
      THREATLINT_SNOW_CLIENT_ID: 'fixture-client',
      THREATLINT_SNOW_CLIENT_SECRET: 'fixture-secret',
      THREATLINT_SONAR_URL: 'https://sonar.example.test',
      THREATLINT_SONAR_TOKEN: 'fixture-token',
    });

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
    const told = [];
    second.subscribe(({ id, status }) => told.push([id, status]));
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
    second.list();
    assert.deepEqual(told, [
      [one.job.id, 'done'],
      [two.job.id, 'cancelled'],
    ]);
    await (
      await second.create(scanReport())
    ).done;
    assert.deepEqual(statuses(root), ['done', 'cancelled', 'done']);
    assert.ok(saved(root, NAME).every(job => !job.owner));
  });

  for (const when of ['before', 'after'])
    it(`Scenario: Given a process that opened the folder ${when} another began to upload a report, when it is asked to upload it too, posts it to SonarQube and then closes, then it refuses the upload, which stays under way until its own process ends it, and the post is kept`, async t => {
      trackers(t);
      t.mock.method(scanners, 'resolveSonar', async () => ({ attachments: [], closed: true }));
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
      const post = { tool: 'sonar', references: 'SONAR-AYxExampleKey01', confirm: true };
      assert.equal((await second.postScanner(job.id, post)).ok, true);
      await second.close();
      const state = () => saved(root, NAME)[0].upload.state;
      assert.equal(state(), 'uploading');
      await first.close();
      assert.equal(state(), 'failed');
      const left = importsOn(root).get(job.id);
      assert.match(left.upload.message, /^Interrupted: /);
      assert.equal(left.scanners.sonar?.ok, true);
      assert.equal(first.get(job.id).scanners.sonar?.ok, true);
    });

  it('Scenario: Given imports whose state cannot be saved during triage and after ServiceNow took the report, when they go on, then they end as they should, and that is saved a little later', async t => {
    trackers(t);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const root = folder(t);
    const file = holding(t, 'renameSync', NAME);
    t.mock.method(servicenow, 'attachReview', async () => {
      assert.equal(saved(root, NAME)[0].status, 'done', 'saved with the next change');
      file.on();
      return { attachments: [{ name: 'review.md' }] };
    });
    const override = async () => {
      file.on();
      return '[]';
    };
    const imports = importsOn(root, { override });
    t.after(() => imports.close());
    imports.subscribe(({ scanImport }) => {
      if (scanImport.status === 'done' && !scanImport.upload) file.off();
    });
    const fields = { provider: 'lmstudio', model: 'stub', number: 'ISST0012345' };
    const { job, done } = await imports.create(scanReport(fields));
    await done;
    const { status, upload } = imports.get(job.id);
    assert.deepEqual([status, upload.state], ['done', 'succeeded']);
    file.off();
    assert.equal(saved(root, NAME)[0].upload.state, 'uploading');
    t.mock.timers.tick(5000);
    assert.equal(saved(root, NAME)[0].upload.state, 'succeeded');
  });

  for (const [held, method, busy, released] of [
    ['written', 'renameSync', false, false],
    ['read', 'readFileSync', true, false],
    ['read until the request was checked', 'readFileSync', true, true],
  ])
    it(`Scenario: Given a failed upload ${busy ? 'that its process has begun again' : 'of another process'}, when a process is asked to retry or post it while the file cannot be ${held}, then it refuses, sends nothing and leaves the upload to the other`, async t => {
      trackers(t);
      const root = folder(t);
      const upload = gate();
      let answer = async () => assert.fail('ServiceNow is not available');
      const attach = t.mock.method(servicenow, 'attachReview', (...args) => answer(...args));
      const first = importsOn(root);
      const { job, done } = await first.create(scanReport({ number: 'ISST0012345' }));
      await done;
      const second = importsOn(root);
      t.after(() => Promise.all([first.close(), second.close()]));
      answer = (_to, _number, _report, { signal }) => upload.wait(signal);
      if (busy) await first.upload(job.id, { confirm: true });
      answer = async () => ({ attachments: [{ name: 'review.md' }] });
      const before = saved(root, NAME);
      const file = holding(t, method, NAME);
      const body = {
        confirm: true,
        get number() {
          if (released) file.off();
          return 'ISST0012345';
        },
      };
      for (const ask of [second.upload, second.post]) {
        file.on();
        await assert.rejects(ask(job.id, body), released ? { status: 409 } : { code: 'EBUSY' });
        file.off();
      }
      assert.deepEqual(saved(root, NAME), before);
      assert.equal(attach.mock.callCount(), busy ? 2 : 1);
      assert.equal(second.get(job.id).upload.state, busy ? 'uploading' : 'failed');
      if (!busy) await first.upload(job.id, { confirm: true });
      assert.equal(attach.mock.callCount(), 2);
    });

  for (const [what, status, state, message] of [
    ['cannot be saved since triage', 'triaging', 'succeeded', /^Uploaded to /],
    ['cannot be saved once triage is done', 'done', 'failed', /^Not uploaded: [^,\\/]+$/],
    ['was begun by another process', null, 'uploading', /^Uploading /],
  ])
    it(`Scenario: Given an import whose upload ${what}, when its turn comes, then the report is sent by one process at most`, async t => {
      trackers(t);
      const root = folder(t);
      const upload = gate();
      const attach = t.mock.method(servicenow, 'attachReview', async (...args) => {
        if (!status && !attach.mock.callCount()) await upload.wait(args[3].signal);
        return { attachments: [{ name: 'review.md' }] };
      });
      const file = holding(t, 'renameSync', NAME);
      const [first, second] = [1, 2].map(() => importsOn(root));
      t.after(() => Promise.all([first.close(), second.close()]));
      let theirs;
      first.subscribe(({ id, scanImport }) => {
        if (scanImport.status === status) file.on();
        if (!status && scanImport.status === 'done')
          theirs ??= second.upload(id, { confirm: true });
      });
      const { job, done } = await first.create(scanReport({ number: 'ISST0012345' }));
      await done;
      await theirs;
      file.off();
      const shown = first.get(job.id).upload;
      assert.deepEqual([shown.state, attach.mock.callCount()], [state, state === 'failed' ? 0 : 1]);
      assert.match(shown.message, message);
    });

  it('Scenario: Given a full list of imports, when a new one cannot be saved, then it is refused and the oldest stays', async t => {
    const root = folder(t);
    const list = Array.from({ length: 200 }, (_, n) => ({ id: `i${n}`, status: 'done' }));
    fs.writeFileSync(path.join(root, NAME), JSON.stringify(list));
    const imports = importsOn(root);
    const file = holding(t, 'renameSync', NAME);
    file.on();
    await assert.rejects(imports.create(scanReport()), { code: 'EBUSY' });
    file.off();
    assert.deepEqual(
      imports.list().map(({ id }) => id),
      list.map(({ id }) => id),
    );
  });

  it('Scenario: Given a finished import that waits to be saved, when another process has filled the list meanwhile, then its findings are left to the report, those of the other stay, and later imports are saved', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const threatlintFindings = Array.from({ length: 40 }, (_, n) => ({
      id: `T-${n}`,
      title: 'Flaw',
    }));
    const large = {
      ...{ filename: 'tickets.json', content: Buffer.from(JSON.stringify({ threatlintFindings })) },
    };
    const measured = folder(t);
    await (
      await importsOn(measured).create(large)
    ).done;
    const size = fs.statSync(path.join(measured, NAME)).size;
    const root = folder(t);
    const options = { indexLimit: 2 * size - 100 };
    const [first, second] = [1, 2].map(() => importsOn(root, options));
    const file = holding(t, 'renameSync', NAME);
    const stop = first.subscribe(({ status }) => status === 'parsing' && file.on());
    const ours = await first.create(large);
    await ours.done;
    stop();
    file.off();
    const theirs = await second.create(large);
    await theirs.done;
    const [, kept] = saved(root, NAME);
    assert.ok(kept.findings.length);
    assert.equal(saved(root, NAME)[0].status, 'parsing');
    t.mock.timers.tick(5000);
    const [done, other] = saved(root, NAME);
    assert.deepEqual([done.status, done.findings], ['done', []]);
    assert.match(done.warning, /they are only in the report\.$/);
    assert.deepEqual(other, kept);
    await (
      await first.create(scanReport())
    ).done;
    const [, still, later] = saved(root, NAME);
    assert.deepEqual([still, later.status], [kept, 'done']);
    assert.ok(later.findings.length);
  });

  for (const during of ['triaging', 'done'])
    it(`Scenario: Given a list that another process made too long while the import was ${during}, when an upload is to begin after triage or on request, then nothing is sent or written and nothing is tried again, and once there is room it works`, async t => {
      trackers(t);
      t.mock.timers.enable({ apis: ['setTimeout'] });
      const attach = t.mock.method(servicenow, 'attachReview', async () => ({
        attachments: [{ name: 'review.md' }],
      }));
      const root = folder(t);
      const imports = importsOn(root, { indexLimit: 20_000 });
      t.after(() => imports.close());
      const theirs = { id: 'theirs', status: 'done', findings: [{ id: 'x'.repeat(20_000) }] };
      const write = list => fs.writeFileSync(path.join(root, NAME), JSON.stringify(list));
      let full;
      imports.subscribe(({ scanImport }) => {
        if (scanImport.status !== during || full) return;
        full = [...saved(root, NAME), theirs];
        write(full);
      });
      const { job, done } = await imports.create(scanReport({ number: 'ISST0012345' }));
      await done;
      const { status, upload } = imports.get(job.id);
      assert.deepEqual([status, upload.state], ['done', 'failed']);
      assert.match(upload.message, /^Not uploaded: The saved list of imports has no room/);
      for (const ask of [imports.upload, imports.post])
        await assert.rejects(ask(job.id, { confirm: true }), { status: 413, message: /no room/ });
      assert.deepEqual(saved(root, NAME), full);
      assert.equal(attach.mock.callCount(), 0);
      write(full.slice(0, 1));
      t.mock.timers.tick(60_000);
      assert.deepEqual(saved(root, NAME), full.slice(0, 1), 'not saved on its own');
      await imports.upload(job.id, { confirm: true });
      await imports.idle();
      assert.equal(attach.mock.callCount(), 1);
      assert.equal(saved(root, NAME)[0].upload.state, 'succeeded');
    });

  it('Scenario: Given an import that a crashed process left in a list that is too long, when it is read, then it shows as interrupted, and that is not saved on its own', t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const root = folder(t);
    const crashed = { id: 'crashed', status: 'triaging' };
    const write = list => fs.writeFileSync(path.join(root, NAME), JSON.stringify(list));
    write([crashed, { id: 'theirs', status: 'done', title: 'x'.repeat(1000) }]);
    const imports = importsOn(root, { indexLimit: 1000 });
    assert.equal(imports.get('crashed').status, 'error');
    write([crashed]);
    t.mock.timers.tick(60_000);
    assert.deepEqual(saved(root, NAME), [crashed]);
  });

  it('Scenario: Given a full list, when a process uploads the report of a finished import, then the findings of that import make room for the upload, and the other imports stay as they are', async t => {
    trackers(t);
    const attach = t.mock.method(servicenow, 'attachReview', async () => ({ attachments: [] }));
    const root = folder(t);
    const first = importsOn(root);
    const { job, done } = await first.create(scanReport());
    await done;
    await (
      await first.create(scanReport())
    ).done;
    const [, other] = saved(root, NAME);
    const second = importsOn(root, { indexLimit: fs.statSync(path.join(root, NAME)).size + 10 });
    await second.upload(job.id, { confirm: true, number: 'ISST0012345' });
    await second.idle();
    assert.equal(attach.mock.callCount(), 1);
    const shown = first.get(job.id);
    assert.deepEqual([shown.status, shown.upload.state], ['done', 'succeeded']);
    assert.deepEqual(shown.findings, []);
    assert.match(shown.warning, /they are only in the report\.$/);
    assert.deepEqual(saved(root, NAME)[1], other);
  });

  for (const full of [true, false])
    for (const seen of ['while it is sent', 'once it is there'])
      it(`Scenario: Given an upload of a crashed process that one process shows as interrupted but cannot save so (${full ? 'no room' : 'a held file'}), when another begins it again and the first looks ${seen}, then it takes that over, and the report is sent once`, async t => {
        trackers(t);
        t.mock.timers.enable({ apis: ['setTimeout'] });
        const root = folder(t);
        const upload = gate();
        const attach = t.mock.method(servicenow, 'attachReview', async (...args) => {
          await upload.wait(args[3].signal);
          return { attachments: [{ name: 'review.md' }] };
        });
        const { job, done } = await importsOn(root).create(scanReport());
        await done;
        const crashed = createOwner();
        crashed.release();
        const number = 'ISST0012345';
        const records = [{ number, state: 'uploading' }];
        const [made] = saved(root, NAME);
        Object.assign(made, { number, owner: crashed.name });
        made.upload = { trigger: 'auto', state: 'uploading', records, attempts: 1, startedAt: 1 };
        const text = JSON.stringify([made], null, 2);
        fs.writeFileSync(path.join(root, NAME), text);
        const options = full ? { indexLimit: text.length } : {};
        const file = holding(t, 'renameSync', NAME);
        if (!full) file.on();
        const [first, second] = [1, 2].map(() => importsOn(root, options));
        t.after(() => Promise.all([first.close(), second.close()]));
        assert.equal(first.get(job.id).upload.retryable, true);
        assert.equal(saved(root, NAME)[0].upload.state, 'uploading');
        file.off();
        await second.upload(job.id, { confirm: true });
        await upload.reached;
        if (seen === 'while it is sent') {
          assert.equal(first.get(job.id).upload.state, 'uploading');
          await assert.rejects(first.upload(job.id, { confirm: true }), { status: 409 });
          t.mock.timers.tick(5000);
        }
        upload.open();
        await second.idle();
        t.mock.timers.tick(5000);
        const { state, retryable } = first.get(job.id).upload;
        assert.deepEqual([state, retryable, attach.mock.callCount()], ['succeeded', false, 1]);
        assert.equal(saved(root, NAME)[0].upload.state, 'succeeded');
      });

  it('Scenario: Given an upload that ended while the list was full, when its process closes once there is room, then that is saved, and the next one does not send the report again', async t => {
    trackers(t);
    const root = folder(t);
    const write = list => fs.writeFileSync(path.join(root, NAME), JSON.stringify(list));
    t.mock.method(servicenow, 'attachReview', async () => {
      write([...saved(root, NAME), { id: 'theirs', status: 'done', title: 'x'.repeat(20_000) }]);
      return { attachments: [{ name: 'review.md' }] };
    });
    const imports = importsOn(root, { indexLimit: 20_000 });
    const { job, done } = await imports.create(scanReport({ number: 'ISST0012345' }));
    await done;
    assert.equal(imports.get(job.id).upload.state, 'succeeded');
    const [left] = saved(root, NAME);
    assert.equal(left.upload.state, 'uploading');
    write([left]);
    await imports.close();
    assert.equal(importsOn(root).get(job.id).upload.state, 'succeeded');
  });

  it('Scenario: Given an upload under way, when its process closes and cannot save that, then the next one on the folder reads it as interrupted', async t => {
    trackers(t);
    const root = folder(t);
    const upload = gate();
    t.mock.method(servicenow, 'attachReview', (_to, _number, _report, { signal }) =>
      upload.wait(signal),
    );
    const first = importsOn(root);
    const { job } = await first.create(scanReport({ number: 'ISST0012345' }));
    await upload.reached;
    const file = holding(t, 'renameSync', NAME);
    file.on();
    await first.close();
    file.off();
    assert.equal(saved(root, NAME)[0].upload.state, 'uploading');
    const next = importsOn(root).get(job.id);
    assert.deepEqual([next.upload.state, next.upload.retryable], ['failed', true]);
  });

  it('Scenario: Given an import that another process saved, when the file cannot be read, then a new import is refused and nothing is written over, and once it can be read both work', async t => {
    const root = folder(t);
    const [first, second] = [1, 2].map(() => importsOn(root));
    t.after(() => second.close());
    const one = await first.create(scanReport());
    await one.done;
    const file = holding(t, 'readFileSync', NAME);
    file.on();
    assert.deepEqual(second.list(), []);
    await assert.rejects(second.create(scanReport()), { code: 'EBUSY' });
    file.off();
    assert.deepEqual(idsIn(root, NAME), [one.job.id]);
    assert.deepEqual(
      second.list().map(({ id }) => id),
      [one.job.id],
    );
    const two = await second.create(scanReport());
    await two.done;
    // The report of an import that ended elsewhere is in the store, a file of its own.
    const store = holding(t, 'readFileSync', 'sessions.json');
    store.on();
    assert.equal(first.get(two.job.id).reportUnavailable, true);
    store.off();
    assert.equal(first.get(two.job.id).reportUnavailable, false);
    const both = [one.job.id, two.job.id].sort();
    assert.deepEqual(idsIn(root, NAME), both);
  });

  it('Scenario: Given imports that others left under way, when a process reads them, then one whose owner is gone is interrupted, at the start or once it is gone, and one whose owner may work is left alone, also when the clock was set forward', t => {
    const root = folder(t);
    const other = process.ppid;
    const { name, release } = createOwner();
    release();
    const owners = {
      unnamed: undefined,
      crashed: { ...name, pid: 11 },
      restarted: { ...name, pid: other, uptime: name.uptime + 3600 },
      reused: name,
      group: { ...name, pid: 0 },
      running: { ...name, pid: other },
      protected: { ...name, pid: 12 },
    };
    const clock = Date.now() + (name.uptime + 3600) * 1000;
    t.mock.method(Date, 'now', () => clock);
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
