'use strict';

/**
 * Feature: the one scope of locally kept work (lib/work-scope.cjs) and the services that carry it, over
 * two people and two organizations on one store: who owns an item, which running work stops, the
 * findings ledger of each scope, what a restart reads, the limits, and what a set or a writer is told
 * about a set of another scope. work-scope-desktop.test.cjs is the same through the whole Workbench.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  createWorkScope,
  sameScope,
  scopeKey,
  ACCESS_ENDED,
  OWN_WORK,
} = require('../lib/work-scope.cjs');
const { createStore } = require('../lib/store.cjs');
const { createScopedIntelligence } = require('../lib/scoped-intelligence.cjs');
const { createConversations } = require('../lib/chat.cjs');
const { createScanImports } = require('../lib/scan-import/jobs.cjs');
const { createPendingWritebacks } = require('../lib/pending-writebacks.cjs');
const { createReviewSetRegistry } = require('../lib/review-set-registry.cjs');
const { createScannerRuns } = require('../lib/scanner-runs.cjs');
const { createAvitBatch } = require('../lib/avit-batch.cjs');
const { registerSidekickRoutes } = require('../lib/routes/sidekick.cjs');
const { createClaims, claimKey } = require('../lib/review-claims.cjs');
const {
  checkAccess,
  createManualWrites,
  serviceNowInstance,
  serviceNowRecord,
} = require('../lib/manual-writes.cjs');

const scopeOf = (githubId, org, project = 'project-1') => ({ project, githubId, org });
const ACME = scopeOf('1', 'org_acme');
const BETA = scopeOf('1', 'org_beta');
const SOMEONE_ELSE = scopeOf('2', 'org_acme');
const OTHER_PROJECT = scopeOf('1', 'org_acme', 'project-2');
const SCOPES = [null, ACME, BETA, SOMEONE_ELSE, OTHER_PROJECT];
const INSTANCE = 'https://acme.service-now.com';
const AVIT = 'AVIT0000001';
const MODEL = { provider: 'lmstudio', model: 'fixture' };

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-work-scope-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
/** A scope that a test switches: at.now is the open one, at.ended says whose work must stop. */
function switching(options = {}) {
  const at = { now: null, ended: () => false };
  const work = createWorkScope({
    current: () => at.now,
    start: () => at.now,
    endsWork: scope => at.ended(scope),
    ...options,
  });
  return { at, work };
}

describe('Feature: an item belongs to one scope', () => {
  it('Scenario: Given items of two people, two organizations, two projects and none, when each scope is open, then exactly its own item belongs to it', () => {
    const { at, work } = switching();
    const items = SCOPES.map(organization => ({ organization }));
    for (const [index, scope] of SCOPES.entries()) {
      at.now = scope;
      assert.deepEqual(
        items.map(work.owns),
        SCOPES.map((_, other) => other === index),
      );
    }
    at.now = null;
    assert.equal(work.owns({}), true, 'an item without a stamp is own work');
    assert.equal(work.owns(undefined), false);
    assert.equal(sameScope({ ...ACME, at: 5 }, ACME), true, 'the time of a stamp is no part of it');
  });

  it('Scenario: Given a service without organizations, when it asks, then everything is own work and nothing is ever stopped', () => {
    assert.equal(OWN_WORK.owns({}), true);
    assert.equal(OWN_WORK.start('org_acme'), null);
    OWN_WORK.track(ACME, () => assert.fail('nothing stops'));
    OWN_WORK.stopEnded();
  });
});

describe('Feature: running work stops when its person may not work there any more', () => {
  it('Scenario: Given work for Acme, Beta and nobody, when the role in Acme ends, then only Acme’s stops, once, and work that had ended is left alone', () => {
    const { at, work } = switching();
    const stopped = [];
    work.track(ACME, () => stopped.push('acme'));
    work.track(BETA, () => stopped.push('beta'));
    work.track(null, () => stopped.push('own'));
    work.track(ACME, () => stopped.push('ended'))();
    work.stopEnded();
    assert.deepEqual(stopped, []);
    at.ended = scope => sameScope(scope, ACME);
    work.stopEnded();
    work.stopEnded();
    assert.deepEqual(stopped, ['acme']);
  });

  it('Scenario: Given a role that ended while work was prepared, when the work is tracked, then it stops at once', () => {
    const { at, work } = switching();
    at.ended = () => true;
    let stopped = 0;
    work.track(ACME, () => (stopped += 1));
    assert.equal(stopped, 1);
  });

  it('Scenario: Given work whose stop throws, when the role ends, then the rest stops too and the log names no organization', () => {
    const logged = [];
    const { at, work } = switching({ log: line => logged.push(line) });
    let stopped = 0;
    work.track(ACME, () => {
      throw new Error('org_acme');
    });
    work.track(ACME, () => (stopped += 1));
    at.ended = () => true;
    work.stopEnded();
    assert.equal(stopped, 1);
    assert.equal(logged.length, 1);
    assert.doesNotMatch(logged[0], /acme/i);
  });
});

describe('Feature: the store and the ledger of the open scope', () => {
  it('Scenario: Given workspaces of every scope on disk, when they are loaded again, then each scope lists and reads only its own, and an old workspace is own work', t => {
    const root = directory(t);
    const { at, work } = switching();
    const first = work.store(createStore(root));
    const ids = SCOPES.map(scope => {
      at.now = scope;
      return first.create(root);
    });
    first.save();
    const again = work.store(createStore(root));
    for (const [index, scope] of SCOPES.entries()) {
      at.now = scope;
      assert.deepEqual([...again.sessions.keys()], [ids[index]]);
      assert.equal(again.sessions.size, 1);
      assert.deepEqual(
        ids.map(id => [again.sessions.has(id), again.sessions.get(id) !== undefined]),
        ids.map((_, other) => [other === index, other === index]),
      );
    }
  });

  it('Scenario: Given a ledger from before organizations, when Acme and Beta open, then it stays own work, each has a file of its own, and one put in another’s place is not read', t => {
    const root = directory(t);
    const file = path.join(root, 'finding-intelligence.json');
    const { at, work } = switching();
    createScopedIntelligence({ directory: root, work }).ingest(ingestion('own'));
    const before = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(before, /"organization"/);
    const ledger = createScopedIntelligence({ directory: root, work });
    const titles = () => ledger.snapshot().findings.map(finding => finding.title);
    assert.deepEqual(titles(), ['own']);
    at.now = ACME;
    assert.deepEqual(titles(), []);
    ledger.ingest(ingestion('acme'));
    at.now = BETA;
    assert.deepEqual(titles(), []);
    ledger.ledgerOf(ACME).ingest(ingestion('late'));
    assert.deepEqual(titles(), [], 'a scan that ends after a switch goes to its own ledger');
    at.now = ACME;
    assert.deepEqual(titles().sort(), ['acme', 'late']);
    assert.equal(fs.readFileSync(file, 'utf8'), before);
    const theirs = fs.readdirSync(root).filter(name => /^finding-intelligence-/.test(name));
    assert.equal(theirs.length, 1);
    assert.doesNotMatch(theirs[0], /acme/);
    fs.copyFileSync(path.join(root, theirs[0]), file);
    assert.throws(
      () => createScopedIntelligence({ directory: root }),
      /Invalid finding intelligence/,
    );
  });
});

/** One verified finding, as a scan hands it to the ledger. */
function ingestion(title) {
  return {
    repo: { id: '/repos/shop', name: 'shop' },
    branch: 'main',
    commit: 'abc123',
    source: 'guard',
    sourceId: `scan-${title}`,
    findings: [
      {
        id: title,
        ruleId: title,
        fingerprint: title,
        title,
        severity: 'HIGH',
        path: 'a.js',
        line: 1,
      },
    ],
  };
}

describe('Feature: conversations and imports after a restart', () => {
  it('Scenario: Given an import of Acme and an own one on disk, when they are loaded, then each shows in its scope, posts and stops nowhere else, and no answer names the organization', async t => {
    const root = directory(t);
    const row = (id, more = {}) => ({
      id,
      status: 'done',
      createdAt: 1,
      updatedAt: 1,
      findings: [],
      ...more,
    });
    fs.writeFileSync(
      path.join(root, 'scan-imports.json'),
      JSON.stringify([row('own'), row('acme', { organization: ACME })]),
    );
    const { at, work } = switching();
    const imports = createScanImports({
      store: createStore(root),
      reports: { find: () => null, metadata: () => null },
      work,
    });
    t.after(() => imports.close());
    const listed = () => imports.list().map(job => job.id);
    assert.deepEqual(listed(), ['own']);
    for (const call of [
      () => imports.get('acme'),
      () => imports.cancel('acme'),
      () => imports.upload('acme', { confirm: true }),
      () => imports.post('acme', { confirm: true }),
      () => imports.postScanner('acme', { confirm: true }),
    ])
      await assert.rejects(async () => call(), { message: 'Scan import not found', status: 404 });
    at.now = ACME;
    assert.deepEqual(listed(), ['acme']);
    assert.doesNotMatch(JSON.stringify(imports.get('acme')), /organization|githubId/);
    assert.equal(imports.listAll().length, 2, 'the report library sees both');
  });

  it('Scenario: Given a conversation of Acme on disk, when it is loaded and Beta is open, then it is not listed, read, continued or removed', async t => {
    const root = directory(t);
    const { at, work } = switching();
    const raw = createStore(root);
    const make = () =>
      createConversations({
        store: work.store(raw),
        reports: { find: () => null },
        override: async () => 'An answer',
        work,
      });
    at.now = ACME;
    const sessionId = raw.create(root, false, null, ACME);
    const events = [];
    const ask = (service, more = {}) =>
      service.ask(
        { sessionId, question: 'Why?', provider: 'lmstudio', model: 'fixture', ...more },
        event => events.push(event),
        new AbortController().signal,
      );
    await ask(make());
    const { id } = events[0].conversation;
    const loaded = make();
    assert.deepEqual(
      loaded.list().map(item => item.id),
      [id],
    );
    for (const other of [null, BETA, SOMEONE_ELSE]) {
      at.now = other;
      assert.deepEqual(loaded.list(), []);
      assert.throws(() => loaded.get(id), { status: 404 });
      assert.equal(loaded.remove(id), false);
      await assert.rejects(ask(loaded, { conversationId: id }));
    }
    at.now = ACME;
    assert.equal(loaded.get(id).id, id);
    assert.equal(loaded.remove(id), true);
  });
});

describe('Feature: the limits count one scope at a time', () => {
  it('Scenario: Given an own conversation, when Acme has more of them than are kept, then the own one is still there', async t => {
    const root = directory(t);
    const { at, work } = switching();
    const raw = createStore(root);
    const conversations = createConversations({
      store: work.store(raw),
      reports: { find: () => null },
      override: async () => 'An answer',
      work,
    });
    const ask = () =>
      conversations.ask(
        { sessionId: raw.create(root, false, null, at.now), question: 'Why?', ...MODEL },
        () => {},
        new AbortController().signal,
      );
    await ask();
    at.now = ACME;
    for (let count = 0; count < 201; count += 1) await ask();
    assert.equal(conversations.list().length, 200);
    at.now = null;
    assert.equal(conversations.list().length, 1);
  });

  it('Scenario: Given an own import, when Acme has more of them than are kept, then the own one is still there', async t => {
    const root = directory(t);
    const row = (id, more) => ({
      id,
      status: 'done',
      createdAt: 1,
      updatedAt: 1,
      findings: [],
      ...more,
    });
    const acme = Array.from({ length: 200 }, (_, index) =>
      row(`acme-${index}`, { organization: ACME }),
    );
    fs.writeFileSync(path.join(root, 'scan-imports.json'), JSON.stringify([row('own'), ...acme]));
    const { at, work } = switching();
    at.now = ACME;
    const imports = createScanImports({
      store: createStore(root),
      reports: { find: () => null, metadata: () => null, save: async () => ({ id: 'report-1' }) },
      work,
    });
    t.after(() => imports.close());
    const { done } = await imports.create({
      filename: 'invicti.json',
      content: fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json')),
      context: ACME,
    });
    await done;
    assert.equal(imports.list().length, 200);
    at.now = null;
    assert.deepEqual(
      imports.list().map(job => job.id),
      ['own'],
    );
  });
});

describe('Feature: kept ServiceNow reviews of each scope', () => {
  function kept(t, options) {
    const root = directory(t);
    const mdPath = path.join(root, 'r.md');
    fs.writeFileSync(mdPath, 'synthetic');
    const pending = createPendingWritebacks({ directory: root, ...options });
    const keep = (organization, avit = AVIT) =>
      pending.keep({
        avit,
        mdPath,
        pdfPath: mdPath,
        disposition: 'TRUE POSITIVE',
        url: '',
        plan: {},
        error: 'refused',
        instance: INSTANCE,
        attachmentName: `${avit}-threatlint-fp-review-20261201T090000000000Z.pdf`,
        organization,
      });
    const of = organization => pending.list(entry => sameScope(entry.organization, organization));
    return { root, pending, keep, of };
  }

  it('Scenario: Given the same AVIT kept for Acme, Beta and nobody, when a newer review of Acme replaces or supersedes its own, then the others stay', t => {
    const { pending, keep, of } = kept(t);
    keep(null);
    keep(BETA);
    const older = keep(ACME);
    const newer = keep(ACME);
    assert.deepEqual(
      of(ACME).map(item => item.id),
      [newer.id],
    );
    assert.equal(pending.get(older.id), null);
    assert.equal(pending.supersede(AVIT, INSTANCE, ACME), 1);
    assert.deepEqual(
      [ACME, BETA, null].map(scope => of(scope).length),
      [0, 1, 1],
    );
  });

  it('Scenario: Given Acme at its limit, when own work keeps a review, then it is kept; Acme’s next is refused', t => {
    const { keep, of } = kept(t, { maxEntries: 1 });
    keep(ACME);
    keep(null);
    assert.throws(() => keep(ACME, 'AVIT0000002'), /already waiting/);
    assert.equal(of(null).length, 1);
  });

  it('Scenario: Given a kept review whose organization is damaged, when it is read, then it shows nowhere instead of as own work', t => {
    const { root, pending, keep } = kept(t);
    const { id } = keep(ACME);
    const file = path.join(root, 'pending-writebacks', id, 'entry.json');
    const entry = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const organization of [null, {}, 'org_acme', { ...ACME, org: 7 }]) {
      fs.writeFileSync(file, JSON.stringify({ ...entry, organization }));
      assert.equal(pending.status(id), 'invalid');
    }
  });
});

describe('Feature: review sets of each scope', () => {
  function sets(work) {
    const registry = createReviewSetRegistry({ work, maxSets: 8 });
    const family = registry.family({
      messages: { update: 'updated', removed: 'removed', complete: 'complete', error: 'failed' },
      item: { type: 'item', key: 'record', call: 'tool', result: () => 'done' },
      results: ['done'],
      plan: message => ({
        kind: 'synthetic',
        status: 'running',
        fields: {},
        organization: work.start(),
        event: { type: 'started' },
        execute: message.execute,
      }),
      account: () => false,
    });
    return { registry, family };
  }

  it('Scenario: Given a page that follows the sets and the page that started one, when that set of Acme runs on after Beta opened, then neither page hears nothing of it, and cannot list, replay, stop or dismiss it', async () => {
    const { at, work } = switching();
    const { registry, family } = sets(work);
    const heard = [];
    const page = event => heard.push(event.type);
    family.watch(page);
    const starter = event => heard.push(`starter: ${event.type}`);
    at.now = ACME;
    let send, finish;
    const runId = family.start(
      {
        execute: (emit, _controller, context) => {
          send = emit;
          assert.equal('organization' in context, false);
          return new Promise(resolve => (finish = resolve));
        },
      },
      starter,
    );
    assert.ok(heard.includes('started') && heard.includes('starter: started'));
    at.now = BETA;
    heard.length = 0;
    send({ type: 'item', record: 'A-1', done: true });
    assert.deepEqual(family.list(), []);
    assert.equal(family.summary(runId), null);
    assert.equal(family.attach(runId, page).missing, true);
    assert.equal(family.attach(null, page).runId, null);
    assert.deepEqual(family.watch(page).logs, []);
    assert.equal(family.cancel(runId), false);
    assert.equal(family.cancel(), false, 'nor as the only running set');
    assert.equal(
      family.find('A-1', () => true),
      null,
    );
    assert.equal(registry.list().length, 1, 'quitting the app still counts it');
    send({ type: 'complete', cancelled: false });
    finish();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(family.dismiss(runId), false);
    assert.deepEqual(heard, []);
    at.now = ACME;
    assert.equal(family.list()[0].status, 'complete');
    assert.equal(family.list()[0].organization, undefined);
    assert.equal(family.dismiss(runId), true);
  });

  it('Scenario: Given a finding of a DefectDojo set of Acme that is being posted, when Beta opens before the post ends, then the set still records it, and a set that shares its report too', async () => {
    const { at, work } = switching();
    at.now = ACME;
    const batch = {
      slots: 2,
      plan: () => ({
        toolId: 'dojo',
        references: ['DOJO-1'],
        filter: '',
        execution: { maxConcurrency: 1 },
        organization: work.current(),
      }),
      run: async (_message, send) => {
        send({
          type: 'scanner_item',
          tool: 'dojo',
          reference: 'DOJO-1',
          stage: 'reported',
          disposition: 'FALSE POSITIVE',
          report: { id: 'report-1' },
          done: true,
        });
        send({ type: 'scanner_batch_complete', cancelled: false });
      },
    };
    const runs = createScannerRuns(batch, { registry: createReviewSetRegistry({ work }) });
    const sets = [runs.start({}, () => {}), runs.start({}, () => {})];
    await new Promise(resolve => setTimeout(resolve, 20));
    const post = { tool: 'dojo', reference: 'DOJO-1', reportId: 'report-1', lines: ['Posted'] };
    at.now = BETA;
    assert.equal(runs.posted(sets[0], { ...post, reportId: 'another' }), false);
    assert.equal(runs.posted(sets[0], post), true);
    at.now = ACME;
    assert.deepEqual(
      sets.map(id => runs.summary(id).posted),
      [1, 1],
    );
  });
});

describe('Feature: a write of a person stops with their role', () => {
  const RECORD = serviceNowRecord(INSTANCE, AVIT);
  const ends = at => (at.ended = scope => sameScope(scope, ACME));

  it('Scenario: Given a write of Acme that waits for its turn behind another, when the role in Acme ends, then it never runs and says why; own work waits on and runs', async () => {
    const { at, work } = switching();
    const writes = createManualWrites({ work });
    const busy = Promise.withResolvers();
    const first = writes.run([], () => busy.promise);
    const waiting = writes.run([RECORD], () => assert.fail('written'), { organization: ACME });
    const own = writes.run([RECORD], () => 'written');
    ends(at);
    work.stopEnded();
    await assert.rejects(waiting, { message: ACCESS_ENDED, status: 403, code: 'role_forbidden' });
    busy.resolve('done');
    assert.deepEqual([await first, await own], ['done', 'written']);
  });

  it('Scenario: Given a write of Acme to several records, when the role ends during the first, then that one finishes and the next is refused; a caller that stops it itself is told what it always was', async () => {
    const { at, work } = switching();
    at.now = ACME;
    const writes = createManualWrites({ work });
    const written = [];
    const several = signal => {
      for (const record of ['A', 'B']) {
        checkAccess(signal);
        written.push(record);
        ends(at);
        work.stopEnded();
      }
    };
    await assert.rejects(writes.run([RECORD], several), { message: ACCESS_ENDED });
    assert.deepEqual(written, ['A']);
    const stop = new AbortController();
    stop.abort();
    at.ended = () => false;
    await assert.rejects(
      writes.run([RECORD], () => assert.fail('written'), { signal: stop.signal }),
      { name: 'AbortError' },
    );
  });
});

describe('Feature: what a person is told about a set of another scope', () => {
  const other = { runId: null, name: 'another review set' };

  it('Scenario: Given a set of Acme that holds an AVIT, when a writer of Beta or of nobody meets it, then the write is refused without its name or its record; a writer of Acme is told both', async () => {
    const claims = createClaims();
    const set = claims.join({ runId: 'three', name: 'Set 3 · Payroll', scope: scopeKey(ACME) });
    set.claim(claimKey(INSTANCE, AVIT));
    assert.deepEqual(claims.holder(claimKey(INSTANCE, AVIT), scopeKey(BETA)), other);
    const refused = async (scope, record) => {
      const writes = createManualWrites({
        claims,
        work: createWorkScope({ current: () => scope }),
      });
      const error = await writes
        .run([record], () => assert.fail('written'))
        .catch(caught => caught);
      assert.deepEqual([error.status, error.code], [409, 'record_in_review_set']);
      return error.message;
    };
    for (const scope of [BETA, SOMEONE_ELSE, null]) {
      assert.match(
        await refused(scope, serviceNowRecord(INSTANCE, AVIT)),
        /^Another review set is \w+ AVIT0000001; try again when it finishes\.$/,
      );
      const message = await refused(scope, serviceNowInstance(INSTANCE));
      assert.match(message, /^Another review set is updating a ServiceNow record; try again/);
      assert.doesNotMatch(message, /Payroll|AVIT/);
    }
    assert.match(await refused(ACME, serviceNowRecord(INSTANCE, AVIT)), /^Set 3 · Payroll is/);
  });

  it('Scenario: Given an upload that goes on for Acme after Beta opened, when a set of Acme holds its record, then it is told that set’s name', async () => {
    const claims = createClaims();
    claims
      .join({ runId: 'three', name: 'Set 3', scope: scopeKey(ACME) })
      .claim(claimKey(INSTANCE, AVIT));
    const writes = createManualWrites({ claims, work: createWorkScope({ current: () => BETA }) });
    await assert.rejects(
      writes.run([serviceNowRecord(INSTANCE, AVIT)], () => {}, { organization: ACME }),
      /^HttpError: Set 3 is|^Error: Set 3 is/,
    );
  });
});

describe('Feature: imports, Sidekick jobs and grouped tickets follow the same rules', () => {
  it('Scenario: Given an import that is being reviewed for Acme, when the role in Acme ends, then the model call stops and the import says cancelled', async t => {
    const root = directory(t);
    const { at, work } = switching();
    at.now = ACME;
    let stopped = 0;
    const reviewing = Promise.withResolvers();
    const imports = createScanImports({
      store: createStore(root),
      reports: { find: () => null, metadata: () => null, save: () => assert.fail('saved') },
      work,
      override: (...args) =>
        new Promise((_resolve, reject) => {
          const { signal } = args.find(value => value?.signal instanceof AbortSignal);
          signal.addEventListener('abort', () => {
            stopped += 1;
            reject(new DOMException('Stopped', 'AbortError'));
          });
          reviewing.resolve();
        }),
    });
    t.after(() => imports.close());
    const { accepted, done } = await imports.create({
      filename: 'invicti.json',
      content: fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json')),
      fields: { provider: 'lmstudio', model: 'fixture', review: true },
      context: work.start(),
    });
    await reviewing.promise;
    at.ended = scope => sameScope(scope, ACME);
    work.stopEnded();
    await done;
    assert.ok(stopped > 0);
    assert.equal(imports.get(accepted.id).status, 'cancelled');
  });

  it('Scenario: Given a Sidekick job of Acme, when Beta is open, then it is not read or cancelled there, and it stops when the role in Acme ends', async () => {
    const { at, work } = switching();
    const routes = {};
    const app = new Proxy(
      {},
      { get: (_app, verb) => (route, run) => (routes[`${verb} ${route}`] = run) },
    );
    const call = async (route, params = {}, body = {}) => {
      const answer = { status: 200 };
      const res = {
        headersSent: false,
        status(code) {
          answer.status = code;
          return res;
        },
        json(value) {
          answer.body = value;
          return res;
        },
      };
      await routes[route]({ params, body, query: {} }, res);
      return answer;
    };
    let cancelFile;
    const finished = Promise.withResolvers();
    registerSidekickRoutes(app, {
      work,
      integrations: {
        sidekickCli: args => {
          cancelFile = args.at(-1);
          return finished.promise;
        },
      },
    });
    at.now = ACME;
    const { body } = await call('post /api/sidekick/jobs', {}, { kind: 'find', names: 'app' });
    const id = { id: body.jobId };
    await new Promise(resolve => setImmediate(resolve));
    at.now = BETA;
    assert.equal((await call('get /api/sidekick/jobs/:id', id)).status, 404);
    assert.equal((await call('post /api/sidekick/jobs/:id/cancel', id)).status, 404);
    assert.equal(fs.existsSync(cancelFile), false);
    at.ended = scope => sameScope(scope, ACME);
    work.stopEnded();
    assert.equal(fs.existsSync(cancelFile), true);
    finished.resolve({ code: 1, json: null, error: '' });
    await new Promise(resolve => setImmediate(resolve));
    at.now = ACME;
    assert.equal((await call('get /api/sidekick/jobs/:id', id)).body.state, 'cancelled');
  });

  it('Scenario: Given a set of Acme that updates a task, when a set of Beta names the same task, then it leaves it, and is not told which set or what came of it', async t => {
    const reading = Promise.withResolvers();
    const batch = createAvitBatch({
      store: createStore(directory(t)),
      reports: {},
      integrations: {
        keepAwake: () => () => {},
        semgrepVersion: async () => null,
        threatlintCli: async args => {
          if (args[0] === 'setup') return { code: 0, stdout: '[]', stderr: '' };
          await reading.promise;
          return { code: 1, stdout: '', stderr: 'ERROR: synthetic' };
        },
      },
    });
    const task = 'SCTASK0000001';
    const run = (organization, name) => {
      const events = [];
      const done = batch.run(
        { avits: task, provider: 'lmstudio', model: 'fixture' },
        event => events.push(event),
        new AbortController(),
        { runId: name, name, organization },
      );
      return { events, done };
    };
    const theirs = run(ACME, 'Set 1 · Payroll');
    while (!theirs.events.length) await new Promise(resolve => setImmediate(resolve));
    const mine = run(BETA, 'Set 2');
    await mine.done.catch(() => {});
    const last = mine.events.findLast(event => event.sctask === task);
    assert.deepEqual([last.stage, last.result, last.done], ['cancelled', 'skipped', true]);
    assert.match(last.detail, /^Another review set is updating it now/);
    assert.doesNotMatch(JSON.stringify(mine.events), /Payroll/);
    reading.resolve();
    await theirs.done.catch(() => {});
  });
});
