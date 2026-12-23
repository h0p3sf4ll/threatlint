'use strict';

/**
 * Feature: a report is stamped for the organization that was open when its work started.
 *
 * The stamp decides where a report is delivered, and it can never be corrected, so nothing that
 * happens while the work runs (another organization, none, a sign-out, another person, another role)
 * may change it, and work that started with none open never gets one. Each real path that saves a
 * report is held in the middle of its work during such a change. The provider is a stand-in with the
 * contract of lib/shared-library/organizations.cjs workContext(); the model, the Threatlint CLI and the
 * PDF converter are stand-ins too. No network and no child process is used.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-stamps-'));
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');
process.env.THREATLINT_MODEL_CONCURRENCY = '8';
process.env.THREATLINT_DOJO_URL = 'https://dojo.example.test';
process.env.THREATLINT_DOJO_TOKEN = 'synthetic-token';
for (const name of ['INSTANCE', 'CLIENT_ID', 'CLIENT_SECRET'])
  delete process.env[`THREATLINT_SNOW_${name}`];

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const { createAvitBatch } = require('../lib/avit-batch.cjs');
const { createMcpServer } = require('../lib/mcp.cjs');
const { createPipeline } = require('../lib/pipeline.cjs');
const { createLocalReportLibrary } = require('../lib/report-library.cjs');
const { createReportWriter, stampFrom } = require('../lib/report-writer.cjs');
const { createScanImports } = require('../lib/scan-import.cjs');
const { createStore } = require('../lib/store.cjs');
const { registerIssueTrackerRoutes } = require('../lib/ticket-ingestion.cjs');
const { createTwoShellFleet, COLLECTION_SCHEMA } = require('../lib/two-shell-fleet.cjs');
const { OWN_WORK } = require('../lib/work-scope.cjs');
const { avit, bounded, fixture: avitFixture } = require('./helpers/avit-batch-fixture.cjs');
const { scanners } = require('./helpers/scanner-batch-fixture.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');

after(() => {
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const PROJECT = 'abcdefghijklmnopqrst.supabase.co';
const ACME = `org_${'a'.repeat(32)}`;
const BETA = `org_${'b'.repeat(32)}`;
const ALICE = '583231';
const BOB = '1024025';
const NOW = 1_797_000_000_000;
const AGENT = 'appsec-code-reviewer';
const REVIEW = '# Code review\n\nNo material findings in the synthetic fixture.\n';
const MODEL = { provider: 'lmstudio', model: 'fixture' };
const INVICTI = fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'));

const started = (org, githubId = ALICE) => ({ project: PROJECT, githubId, org });

/** The provider's contract over a state the test changes: Alice, an analyst, with Acme open. */
function people() {
  const state = { githubId: ALICE, org: ACME, role: 'analyst' };
  const asked = [];
  const workContext = () => {
    asked.push(state.org);
    if (!state.githubId || !state.org) return null;
    if (state.role === 'viewer')
      throw Object.assign(new Error('You are a viewer in Acme.'), { status: 403, code: 'viewer' });
    return Object.freeze(started(state.org, state.githubId));
  };
  return { state, asked, workContext };
}

/** What can happen between the start of the work and its end. */
const CHANGES = [
  ['nothing changes', () => {}],
  ['the person switches to Beta', state => (state.org = BETA)],
  ['the person chooses to work without an organization', state => (state.org = null)],
  ['the person signs out', state => (state.githubId = null)],
  ['another person signs in with Acme open', state => (state.githubId = BOB)],
  ['the role becomes viewer', state => (state.role = 'viewer')],
];

function deferred() {
  let resolve;
  const promise = new Promise(yes => {
    resolve = yes;
  });
  return { promise, resolve };
}

/** A store and a stamping writer over it. */
function fixture(t, { convert = convertToPdf } = {}) {
  const root = fs.mkdtempSync(path.join(SANDBOX, 'store-'));
  const store = createStore(root);
  const who = people();
  const reports = createReportWriter(store, {
    convertToPdf: convert,
    workContext: who.workContext,
  });
  const sessionId = store.create(root);
  /** A workspace opened now: it belongs to who is signed in and what is open (work-scope.cjs). */
  const workspace = (folder = root) => {
    const { githubId, org } = who.state;
    return store.create(folder, false, null, githubId && org ? started(org, githubId) : null);
  };
  return { root, store, reports, sessionId, workspace, ...who };
}

const saved = store => [...store.sessions.values()].flatMap(session => session.reports);
/** What each saved report is stamped for, or null; at is only checked. */
const organizations = store =>
  saved(store).map(({ organization }) => {
    if (!organization) return null;
    const { at, ...stamp } = organization;
    assert.ok(Number.isSafeInteger(at) && at <= Date.now());
    return stamp;
  });

describe('Feature: the writer stamps a report for what its work was started for', () => {
  for (const [name, change] of CHANGES)
    it(`Scenario: Given work started by Alice in Acme, when ${name} before the save, then the report is stamped for Alice and Acme`, async t => {
      const { root, reports, sessionId, state } = fixture(t);
      const context = reports.startWork();
      change(state);
      await reports.save(AGENT, REVIEW, sessionId, { context });
      assert.deepEqual(organizations(createStore(root)), [started(ACME)]);
    });

  for (const [name, state] of [
    ['signed out', { githubId: null }],
    ['not in an organization now', { org: null }],
  ])
    it(`Scenario: Given the person is ${name}, when work starts and Acme is opened before its end, then its report has no stamp`, async t => {
      const f = fixture(t);
      Object.assign(f.state, state);
      const context = f.reports.startWork();
      assert.equal(context, null);
      Object.assign(f.state, { githubId: ALICE, org: ACME });
      const report = await f.reports.save(AGENT, REVIEW, f.sessionId, { context });
      assert.equal(Object.hasOwn(report, 'organization'), false);
    });

  it('Scenario: Given a viewer, when work starts, then the refusal is passed on', async t => {
    const { reports, state } = fixture(t);
    state.role = 'viewer';
    assert.throws(() => reports.startWork(), { status: 403, code: 'viewer' });
  });

  it('Scenario: Given Acme is open, when a report is saved without a context, then the writer never falls back to Acme', async t => {
    const { reports, sessionId, asked } = fixture(t);
    for (const options of [undefined, {}, { context: null }, { context: undefined }]) {
      const report = await reports.save(AGENT, REVIEW, sessionId, options);
      assert.equal(Object.hasOwn(report, 'organization'), false);
    }
    assert.equal(asked.length, 0);
  });

  it('Scenario: Given a writer without a provider, when work starts, then it is the person’s own', async t => {
    const { store } = fixture(t);
    assert.equal(createReportWriter(store, { convertToPdf }).startWork(), null);
  });

  it('Scenario: Given a context that is not whole, when a report is saved with it, then nothing is saved, and only the four fields of a stamp are ever kept', async t => {
    const { store, reports, sessionId } = fixture(t);
    const whole = started(ACME);
    for (const context of [
      true,
      ACME,
      Promise.resolve(whole),
      {},
      { ...whole, project: 'https://abcdefghijklmnopqrst.supabase.co/' },
      { ...whole, githubId: 583231 },
      { ...whole, org: '__proto__' },
    ])
      await assert.rejects(reports.save(AGENT, REVIEW, sessionId, { context }), TypeError);
    assert.deepEqual(saved(store), []);
    for (const at of ['today', undefined, -1]) assert.equal(stampFrom({ ...whole, at }), null);
    const stamp = { ...whole, at: NOW };
    assert.deepEqual(stampFrom({ ...stamp, epoch: 7, token: 'never kept' }), stamp);
  });
});

describe('Feature: a stamp stays inside the store', () => {
  it('Scenario: Given the same report with and without a stamp, when it is shown, versioned and published, then nothing differs', async t => {
    const { store, reports, sessionId } = fixture(t);
    const report = await reports.save(AGENT, REVIEW, sessionId, { context: reports.startWork() });
    const library = createLocalReportLibrary({ store, reports });
    const answers = which =>
      JSON.stringify([
        reports.metadata(report),
        library.list({}, which),
        library.facets(which),
        library.get(report.id, which),
        library.published(report.id),
      ]);
    const stamp = started(ACME);
    const stamped = answers({ stamp });
    const { version } = library.manifest({ stamp }).reports[0];
    assert.doesNotMatch(stamped, new RegExp(`${ACME}|${PROJECT}|organization`));
    delete report.organization;
    assert.equal(answers(), stamped);
    assert.equal(library.manifest().reports[0].version, version);
  });

  it('Scenario: Given a stamped report, when the store is loaded and saved again twice, then the stamp is as it was written', async t => {
    const { root, reports, sessionId } = fixture(t);
    await reports.save(AGENT, REVIEW, sessionId, { context: reports.startWork() });
    await reports.save(AGENT, REVIEW, sessionId);
    for (let round = 0; round < 2; round++) {
      const loaded = createStore(root);
      assert.deepEqual(organizations(loaded), [started(ACME), null]);
      loaded.save();
    }
  });
});

/**
 * Runs one path that saves a report: path(t, f, hold) starts the work and calls hold() in its middle.
 * f.reports is the stamping writer; the change happens while the work is held.
 */
async function during(t, f, start, change) {
  const reached = deferred();
  const gate = deferred();
  const hold = async () => {
    reached.resolve();
    await gate.promise;
  };
  const work = start(hold);
  await bounded(Promise.race([reached.promise, Promise.resolve(work).then(() => {})]));
  change(f.state);
  gate.resolve();
  await bounded(work);
}

function reviewRun(t, f, hold) {
  const pipeline = createPipeline({
    sessions: f.store.sessions,
    reports: f.reports,
    override: async () => {
      await hold();
      return REVIEW;
    },
  });
  return pipeline.run(
    { sessionId: f.workspace(), agentIds: [AGENT, 'appsec-auth-reviewer'], ...MODEL },
    () => {},
    new AbortController(),
  );
}

async function scanImport(t, f, hold) {
  const imports = createScanImports({
    store: f.store,
    reports: f.reports,
    override: async () => {
      await hold();
      return '[]';
    },
  });
  t.after(() => imports.close());
  const { done } = await imports.create({
    filename: 'invicti.json',
    content: INVICTI,
    fields: { ...MODEL },
  });
  await done;
}

/** A *-Shell fleet review held while its inputs are collected, long before the pipeline runs. */
async function fleetReview(t, f, hold) {
  const pipeline = createPipeline({
    sessions: f.store.sessions,
    reports: f.reports,
    override: async () => REVIEW,
  });
  const source = { id: 'source-1', provider: 'github', account: 'acme', connected: true };
  const sources = {
    list: async () => [source],
    credentialFor: async () => ({ provider: 'github', token: 'synthetic-source-token' }),
  };
  const fleet = createTwoShellFleet({
    sources,
    store: f.store,
    pipeline,
    // The test follows the review from outside, also after its person switched.
    work: { ...OWN_WORK, owns: () => true },
    integrations: {
      tmpdir: f.root,
      twoShellCli: async args => {
        await hold();
        const summary = { targets: 1, collected: 1, notApplicable: 0, errors: 0 };
        fs.writeFileSync(
          args[args.indexOf('--output') + 1],
          JSON.stringify({ schema: COLLECTION_SCHEMA, summary, results: [], notes: [] }),
        );
        return { code: 0, stdout: '', stderr: '' };
      },
    },
  });
  t.after(() => fleet.close());
  const { id } = await fleet.start({ connections: [{ connectionId: source.id }], ...MODEL });
  while (fleet.get(id).status === 'running') await new Promise(done => setTimeout(done, 5));
  assert.equal(fleet.get(id).status, 'completed', fleet.get(id).error);
}

const JIRA = {
  id: 'jira-1',
  provider: 'jira',
  kind: 'tracker',
  name: 'Jira',
  baseUrl: 'https://team.atlassian.net',
  username: 'analyst@example.test',
  project: 'SEC',
  issueType: 'Task',
  enabled: true,
  isDefault: true,
  token: 'synthetic-jira-token',
};

/** Imports, and what a ticket fetch needs: held while the tracker answers, before the import exists. */
function ticketImports(t, f, hold) {
  const started = [];
  const scanImports = createScanImports({ store: f.store, reports: f.reports });
  t.after(() => scanImports.close());
  const { create } = scanImports;
  scanImports.create = async upload => {
    const made = await create(upload);
    started.push(made.done);
    return made;
  };
  const fetchImpl = async () => {
    await hold();
    return Response.json({
      key: 'SEC-7',
      fields: { summary: 'Synthetic', status: { statusCategory: { key: 'new' } } },
    });
  };
  return {
    scanImports,
    connections: async () => [JIRA],
    integrations: { fetchImpl },
    done: () => Promise.all(started),
  };
}

/** POST /api/issue-trackers/jira/triage, as its route handles it. */
async function ticketRoute(t, f, hold) {
  const { done, ...parts } = ticketImports(t, f, hold);
  const routes = new Map();
  const app = Object.fromEntries(
    ['get', 'delete', 'post'].map(method => [
      method,
      (route, handler) => routes.set(`${method} ${route}`, handler),
    ]),
  );
  registerIssueTrackerRoutes(app, parts);
  const answer = await new Promise(resolve => {
    const res = {
      statusCode: 200,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(body) {
        resolve({ status: this.statusCode, body });
      },
    };
    const req = { params: { id: 'jira' }, query: {}, body: { references: 'SEC-7' } };
    routes.get('post /api/issue-trackers/:id/triage')(req, res);
  });
  assert.equal(answer.status, 201, JSON.stringify(answer.body));
  assert.doesNotMatch(JSON.stringify(answer.body), /org_|supabase/);
  await done();
}

/** An MCP client of the Workbench's tools over dependencies; call(name, arguments) answers a result. */
async function mcpClient(t, dependencies) {
  const server = createMcpServer({ intelligence: {}, workspaces: {}, ...dependencies });
  const client = new Client({ name: 'stamps', version: '1' });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  t.after(async () => {
    await client.close();
    await server.close();
  });
  return async (name, args) => {
    const answer = await client.callTool({ name, arguments: { ...args, confirm: true } });
    assert.notEqual(answer.isError, true, answer.content?.[0]?.text);
    assert.doesNotMatch(JSON.stringify(answer), /org_|supabase/);
    return answer;
  };
}

/** The MCP tool triage_tickets. */
async function ticketTool(t, f, hold) {
  const { done, connections, ...parts } = ticketImports(t, f, hold);
  const call = await mcpClient(t, { ...f, ...parts, trackerConnections: connections });
  await call('triage_tickets', { tracker: 'jira', references: 'SEC-7' });
  await done();
}

/** A DefectDojo batch of two findings over the shared scanner fixture, with the stamping writer. */
function scannerBatch(t, f, hold) {
  const base = avitFixture(t);
  Object.assign(base, { store: f.store, reports: f.reports });
  return scanners(base, { model: hold }).run(['DOJO-1', 'DOJO-2']);
}

describe('Feature: every path that saves a report takes its organization when the work starts', () => {
  const PATHS = [
    ['a review run of two agents', reviewRun, 2],
    ['a scanner batch of two findings', scannerBatch, 2],
    ['a scan import', scanImport, 1],
    ['a *-Shell fleet review that still collects its inputs', fleetReview, 1],
    ['an import of tickets that are still fetched', ticketRoute, 1],
    ['an MCP import of tickets that are still fetched', ticketTool, 1],
  ];
  for (const [name, start, count] of PATHS)
    for (const [change, apply] of CHANGES)
      it(`Scenario: Given ${name} started by Alice in Acme, when ${change} while it runs, then every report is stamped for Alice and Acme`, async t => {
        const f = fixture(t);
        await during(t, f, hold => start(t, f, hold), apply);
        assert.deepEqual(organizations(f.store), Array(count).fill(started(ACME)));
      });

  it('Scenario: Given work started while signed out or with no organization open, when the person opens Acme while it runs, then no path stamps its report', async t => {
    for (const before of [{ githubId: null }, { org: null }])
      for (const [, start] of PATHS) {
        const f = fixture(t);
        Object.assign(f.state, before);
        await during(
          t,
          f,
          hold => start(t, f, hold),
          state => Object.assign(state, { githubId: ALICE, org: ACME }),
        );
        assert.ok(saved(f.store).length);
        assert.ok(organizations(f.store).every(value => value === null));
      }
  });

  /**
   * Two scanner sets of one finding: the second starts, with `after` changed since, while the model
   * still reviews it for the first.
   */
  async function twoSets(t, before, after) {
    const f = fixture(t);
    const base = avitFixture(t);
    Object.assign(base, { store: f.store, reports: f.reports });
    const reviewing = deferred();
    const gate = deferred();
    const batch = scanners(base, {
      model: async () => {
        reviewing.resolve();
        await gate.promise;
      },
    });
    const start = number =>
      batch.run(['DOJO-1'], {}, undefined, { runId: `r-${number}`, name: `Set ${number}` });
    Object.assign(f.state, before);
    const first = start(1);
    await bounded(reviewing.promise);
    Object.assign(f.state, after);
    const second = start(2);
    await new Promise(done => setTimeout(done, 20));
    gate.resolve();
    await bounded(Promise.all([first, second]));
    return { f, reviews: base.models.length, said: JSON.stringify(base.events) };
  }

  for (const [what, before, after, stamps] of [
    ['Acme, then Beta', {}, { org: BETA }, [started(ACME), started(BETA)]],
    ['no organization, then Acme', { org: null }, { org: ACME }, [null, started(ACME)]],
    [
      'octocat in Acme, then Bob in Beta',
      {},
      { githubId: BOB, org: BETA },
      [started(ACME), started(BETA, BOB)],
    ],
  ])
    it(`Scenario: Given two scanner sets of one finding for ${what}, when they run at the same time, then each reviews it for its own, and the second is not told of the first`, async t => {
      const { f, reviews, said } = await twoSets(t, before, after);
      assert.equal(reviews, 2);
      assert.deepEqual(organizations(f.store), stamps);
      const shared = [...f.store.sessions.values()].filter(session => session.reports.length);
      assert.deepEqual(
        shared.map(session => session.organization ?? null),
        stamps,
        'each has a workspace of its own',
      );
      assert.match(said, /Waiting for another review of the same record to end/);
      assert.doesNotMatch(said, /Set 1|sharedFrom|waitingOn/);
    });

  it('Scenario: Given two scanner sets of one finding for the same person and organization, when they run at the same time, then it is reviewed once', async t => {
    const { f, reviews, said } = await twoSets(t, {}, {});
    assert.equal(reviews, 1);
    assert.deepEqual(organizations(f.store), [started(ACME)]);
    assert.match(said, /reviewed in Set 1/);
  });

  it('Scenario: Given a viewer, when any path is started, then it is refused before anything is read, reviewed or saved', async t => {
    for (const [name, start] of PATHS) {
      const f = fixture(t);
      f.state.role = 'viewer';
      let reached = false;
      await assert.rejects(
        Promise.resolve().then(() => start(t, f, async () => void (reached = true))),
        /viewer in Acme/,
        name,
      );
      assert.equal(reached, false, name);
      assert.deepEqual(saved(f.store), [], name);
    }
  });

  it('Scenario: Given a page that reviews two repositories one after the other, when the person switches to Beta after the first, then both are for Acme, which was open when the run started', async t => {
    const f = fixture(t);
    const second = f.workspace(fs.mkdtempSync(path.join(SANDBOX, 'repo-')));
    const pipeline = createPipeline({
      sessions: f.store.sessions,
      reports: f.reports,
      override: async () => REVIEW,
    });
    const controller = new AbortController();
    const run = (sessionId, using) =>
      pipeline.run({ sessionId, agentIds: [AGENT], ...MODEL }, () => {}, using);
    await run(f.workspace(), controller);
    f.state.org = BETA;
    await run(second, controller);
    assert.deepEqual(organizations(f.store), [started(ACME), started(ACME)]);
    // A new start is new work, for Beta, in a workspace of Beta.
    await assert.rejects(run(second, new AbortController()), /Choose an existing repository/);
    await run(f.workspace(), new AbortController());
    assert.deepEqual(organizations(f.store), [started(ACME), started(ACME), started(BETA)]);
  });

  it('Scenario: Given a *-Shell collection kept as a workspace, when it is reviewed again, then it is for Acme, whose workspace it is, also when Beta opened after the start; from Beta it cannot be started', async t => {
    const f = fixture(t);
    const sessionId = f.workspace();
    f.store.sessions.get(sessionId).provenance = { kind: 'xshell-collection' };
    const pipeline = createPipeline({
      sessions: f.store.sessions,
      reports: f.reports,
      override: async () => REVIEW,
    });
    const run = controller =>
      pipeline.run({ sessionId, agentIds: [AGENT], ...MODEL }, () => {}, controller);
    await run(new AbortController());
    const kept = new AbortController();
    pipeline.startWork(kept);
    f.state.org = BETA;
    await run(kept);
    await assert.rejects(run(new AbortController()), /Choose an existing repository/);
    assert.deepEqual(organizations(f.store), [started(ACME), started(ACME)]);
  });

  it('Scenario: Given an import that waits before its job exists, when the person switches during that wait, then the report and the import are for the one open at its start', async t => {
    const f = fixture(t);
    const imports = createScanImports({ store: f.store, reports: f.reports });
    t.after(() => imports.close());
    const upload = () => imports.create({ filename: 'invicti.json', content: INVICTI });
    const creating = upload();
    f.state.org = BETA;
    await (
      await creating
    ).done;
    await (
      await upload()
    ).done;
    assert.deepEqual(organizations(f.store), [started(ACME), started(BETA)]);
    const index = fs.readFileSync(path.join(f.root, 'scan-imports.json'), 'utf8');
    assert.deepEqual(
      JSON.parse(index).map(job => job.organization),
      [started(ACME), started(BETA)],
    );
  });

  it('Scenario: Given tracker tickets that were fetched before the import, when they are imported, then the report is for the context taken before the fetch, also when that was none', async t => {
    const f = fixture(t);
    const imports = createScanImports({ store: f.store, reports: f.reports });
    t.after(() => imports.close());
    const tickets = async options => {
      const { done } = await imports.create({
        filename: 'jira-tickets.json',
        content: Buffer.from(
          JSON.stringify({
            threatlintFindings: [{ id: 'SEC-1', title: 'Synthetic', severity: 'HIGH' }],
            target: 'Jira',
            tracker: 'jira',
          }),
        ),
        fields: { source: 'tickets' },
        ...options,
      });
      await done;
    };
    const context = imports.startWork();
    f.state.org = BETA;
    await tickets({ context });
    await tickets({ context: null });
    assert.deepEqual(organizations(f.store), [started(ACME), null]);
  });

  it('Scenario: Given two MCP saves around a switch, when the first is held in its PDF conversion during it, then each is stamped for the organization open at its call', async t => {
    const converting = deferred();
    const gate = deferred();
    const f = fixture(t, {
      convert: async (...files) => {
        converting.resolve();
        await gate.promise;
        return convertToPdf(...files);
      },
    });
    const call = await mcpClient(t, { ...f, reviews: {} });
    const save = () =>
      call('save_report', { sessionId: f.sessionId, agentId: AGENT, markdown: REVIEW });
    const first = save();
    await bounded(converting.promise);
    f.state.org = BETA;
    gate.resolve();
    await save();
    await first;
    assert.deepEqual(organizations(f.store), [started(ACME), started(BETA)]);
  });

  it('Scenario: Given an AVIT set that was started for Acme, or for nobody, when Beta opened since, then its report and its review workspace are for what it was started for', async t => {
    for (const organization of [started(ACME), null]) {
      const f = fixture(t);
      f.state.org = BETA;
      const base = avitFixture(t);
      const workspaces = [];
      const reports = {
        ...f.reports,
        save: (agentId, markdown, sessionId, options) => {
          workspaces.push(f.store.sessions.get(sessionId).organization ?? null);
          return f.reports.save(agentId, markdown, sessionId, options);
        },
      };
      let report = null;
      const batch = createAvitBatch({
        ...base,
        store: f.store,
        reports: { ...reports, save: async (...args) => (report = await reports.save(...args)) },
      });
      const set = { runId: 'r-1', name: 'Set 1', organization };
      await bounded(
        base.track(
          batch.run({ ...base.message, avits: avit(1) }, base.send, new AbortController(), set),
        ),
      );
      assert.deepEqual(workspaces, [organization]);
      const { at: _at, ...stamp } = report.organization ?? {};
      assert.deepEqual(stamp, organization ?? {});
    }
  });
});
