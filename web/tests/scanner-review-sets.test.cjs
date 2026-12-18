'use strict';
/**
 * DefectDojo and SonarQube reviews as review sets: one registry for every kind of set (review-set-registry.cjs: one
 * set limit, one sequence of names, families that list, watch and address only their own sets), the scanner family
 * (scanner-runs.cjs), scanner runs sharing the review slots and record claims of ServiceNow runs (scanner-batch.cjs,
 * review-claims.cjs), and the scanner_* WebSocket protocol (socket.cjs). Runs use the scripted CLIs and stub models
 * of helpers/avit-batch-fixture.cjs and helpers/scanner-batch-fixture.cjs; registry-only scenarios use scripted
 * runners.
 */
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scanner-sets-home-'));
const environment = {
  THREATLINT_HOME: home,
  THREATLINT_DOJO_URL: 'https://dojo.example.test',
  THREATLINT_DOJO_TOKEN: 'synthetic-dojo-token',
  // The Workbench-wide model limit stays above the review slots, so the slots are what a scenario measures.
  THREATLINT_MODEL_CONCURRENCY: '16',
};
const cleared = [
  'THREATLINT_SNOW_INSTANCE',
  'THREATLINT_SNOW_CLIENT_ID',
  'THREATLINT_SNOW_CLIENT_SECRET',
  'THREATLINT_SONAR_URL',
  'THREATLINT_SONAR_TOKEN',
  'THREATLINT_PROFILE_WORKER',
  'THREATLINT_REVIEW_SETS',
  'THREATLINT_REVIEW_SLOTS',
];
const previousEnvironment = Object.fromEntries(
  [...Object.keys(environment), ...cleared].map(name => [name, process.env[name]]),
);
for (const name of cleared) delete process.env[name];
Object.assign(process.env, environment);
after(() => {
  for (const [name, value] of Object.entries(previousEnvironment)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(home, { recursive: true, force: true });
});

const { createReviewSetRegistry } = require('../lib/review-set-registry.cjs');
const { createAvitRuns } = require('../lib/avit-runs.cjs');
const { createScannerRuns } = require('../lib/scanner-runs.cjs');
const { createScannerBatch } = require('../lib/scanner-batch.cjs');
const { avit, bounded, abortable, fixture } = require('./helpers/avit-batch-fixture.cjs');
const { scanners } = require('./helpers/scanner-batch-fixture.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const WAITING_FOR_SLOT = 'Waiting for a free review slot (shared by all review sets)';
const SET_LIMIT = count =>
  `${count} review sets are already running, the most this Workbench runs at once. Stop one or wait for one to finish.`;
const DOJO = { tool: 'dojo', provider: 'lmstudio', model: 'fixture' };
// Checks a scanner start exactly as a set does; it touches no store, report or CLI.
const { plan } = createScannerBatch({ store: {}, reports: {}, override: null, slots: 1 });
const turn = () => new Promise(resolve => setImmediate(resolve));
/** Waits, a turn at a time, until `check()` holds; fails after five seconds instead of polling on. */
async function until(check) {
  const deadline = Date.now() + 5000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error('The scenario did not reach the expected state');
    await turn();
  }
}

/** A scripted runner of one kind: each set waits until the test ends it, fails it, or stops it. */
function scripted(complete, extra = {}) {
  const live = new Map();
  return {
    slots: 6,
    live,
    ...extra,
    run: (_message, send, controller, set) =>
      new Promise((resolve, reject) => {
        let settled = false;
        const settle = action => {
          if (settled) return;
          settled = true;
          action();
        };
        const done = cancelled =>
          settle(() => {
            send({ type: complete, cancelled });
            resolve();
          });
        live.set(set.runId, { send, done, fail: error => settle(() => reject(error)) });
        // Like the real runners, a stopped set finishes after the Stop returns.
        controller.signal.addEventListener(
          'abort',
          () => Promise.resolve().then(() => done(true)),
          { once: true },
        );
      }),
  };
}

/** ServiceNow and DefectDojo sets in one registry over the fixtures' runners; a watcher records every event. */
function sets(t, hooks = {}, scannerHooks = {}) {
  const f = fixture(t, { slots: 8, ...hooks });
  const s = scanners(f, scannerHooks);
  const registry = createReviewSetRegistry({ maxSets: 4, slots: f.reviewSlots.limit });
  // Each set's run is tracked, so the fixture's cleanup waits for every set before removing its files.
  const tracked = batch => ({ ...batch, run: (...args) => f.track(batch.run(...args)) });
  const avitRuns = createAvitRuns(tracked(f.batch), { registry });
  const scannerRuns = createScannerRuns(tracked(s.batch), { registry });
  avitRuns.watch(f.send);
  scannerRuns.watch(f.send);
  return Object.assign(f, {
    s,
    registry,
    avitRuns,
    scannerRuns,
    /** A set's last summary, once it is no longer active. */
    finished: async runId =>
      (
        await f.event(
          event =>
            ['avit_run_update', 'scanner_run_update'].includes(event.type) &&
            event.run.runId === runId &&
            !event.run.active,
        )
      ).run,
    /** The final events one set sent for a finding. */
    finals: (runId, reference) =>
      f.events.filter(
        event => event.runId === runId && event.done && event.reference === reference,
      ),
  });
}

describe('Feature: one registry for every kind of review set', () => {
  it('Scenario: Given ServiceNow and DefectDojo sets in one registry, when they start, then they share one set limit and one sequence of names, and each family lists, watches and addresses only its own sets', async () => {
    const registry = createReviewSetRegistry({ maxSets: 3, slots: 6 });
    const servicenow = scripted('avit_batch_complete'),
      dojo = scripted('scanner_batch_complete', { plan });
    const avitRuns = createAvitRuns(servicenow, { registry }),
      scannerRuns = createScannerRuns(dojo, { registry });
    const avitSeen = [],
      scannerSeen = [];
    const avitWatched = avitRuns.watch(event => avitSeen.push(event));
    const scannerWatched = scannerRuns.watch(event => scannerSeen.push(event));
    // One Workbench lists every family with one instance id; a restarted one (a new registry) with another.
    assert.equal(avitWatched.instance, scannerWatched.instance);
    assert.notEqual(
      avitWatched.instance,
      createAvitRuns(scripted('avit_batch_complete'), {
        registry: createReviewSetRegistry(),
      }).watch(() => {}).instance,
    );
    const one = avitRuns.start({ avits: avit(1) }),
      two = scannerRuns.start({ ...DOJO, references: 'DOJO-1' }),
      three = scannerRuns.start({ ...DOJO, references: 'DOJO-2', label: 'Nightly' });
    assert.deepEqual(
      registry.list().map(summary => [summary.seq, summary.name, summary.kind]),
      [
        [3, 'Set 3 · Nightly', 'dojo'],
        [2, 'Set 2', 'dojo'],
        [1, 'Set 1', 'servicenow'],
      ],
    );
    for (const start of [
      () => avitRuns.start({ avits: avit(2) }),
      () => scannerRuns.start({ ...DOJO, references: 'DOJO-3' }),
    ])
      assert.throws(start, { status: 409, code: 'set_limit', message: SET_LIMIT(3) });
    assert.throws(
      () => scannerRuns.start({ ...DOJO, references: 'not-a-reference' }),
      /^Error: Not a DefectDojo finding id/,
      'input is checked before the limit',
    );
    assert.deepEqual(
      [registry.activeCount, avitRuns.activeCount, scannerRuns.activeCount],
      [3, 1, 2],
    );
    assert.equal(avitRuns.limits, scannerRuns.limits);
    assert.deepEqual(avitRuns.limits, { sets: 3, slots: 6 });

    assert.deepEqual(
      avitRuns.list().map(summary => summary.runId),
      [one],
    );
    assert.deepEqual(
      scannerRuns.list().map(summary => summary.runId),
      [three, two],
    );
    assert.equal(scannerRuns.summary(one), null);
    assert.deepEqual(avitRuns.attach(two), {
      runId: two,
      active: false,
      events: [],
      missing: true,
    });
    assert.equal(avitRuns.attach().runId, one, 'the most recent set of its own kind');
    assert.equal(avitRuns.cancel(two), false, 'a family never stops another kind’s set');
    assert.equal(
      scannerRuns.cancel(),
      false,
      'two scanner sets: a Stop without a runId never guesses',
    );
    assert.equal(scannerRuns.summary(two).active, true);
    assert.equal(
      avitSeen.some(event => event.runId !== undefined && event.runId !== one),
      false,
      'a ServiceNow watcher sees only ServiceNow sets',
    );
    assert.deepEqual(
      [...new Set(scannerSeen.filter(event => event.runId).map(event => event.runId))],
      [two, three],
    );
    assert.ok(scannerSeen.some(event => event.type === 'scanner_run_update'));
    assert.equal(
      scannerSeen.some(event => event.type.startsWith('avit_')),
      false,
    );

    dojo.live.get(two).done(false);
    await turn();
    const four = avitRuns.start({ avits: avit(2) });
    assert.equal(avitRuns.summary(four).name, 'Set 4', 'a finished set of any kind frees a place');
    assert.equal(registry.activeCount, 3);
    assert.equal(scannerRuns.dismiss(two), true);
    assert.deepEqual(scannerSeen.at(-1), { type: 'scanner_run_removed', runId: two });
    assert.equal(
      avitSeen.some(event => event.type === 'avit_run_removed'),
      false,
    );
    await registry.close();
    assert.deepEqual(
      registry.list().map(summary => summary.status),
      ['cancelled', 'cancelled', 'cancelled'],
    );
    assert.throws(() => scannerRuns.start({ ...DOJO, references: 'DOJO-4' }), { status: 503 });
    assert.throws(() => avitRuns.start({ avits: avit(3) }), { status: 503 });
  });

  it('Scenario: Given set names that show as nothing or as another set’s number, when sets start, then every name pages and other sets show carries the set’s own number', async () => {
    const registry = createReviewSetRegistry({ maxSets: 8 });
    const dojo = scripted('scanner_batch_complete', { plan });
    const contexts = new Map();
    const { run } = dojo;
    // The name a set's runner gets is the one its claims show other sets ("Being reviewed in …").
    dojo.run = (message, send, controller, context) => {
      contexts.set(context.runId, context.name);
      return run(message, send, controller, context);
    };
    const scannerRuns = createScannerRuns(dojo, { registry });
    const seen = [];
    scannerRuns.watch(event => seen.push(event));
    // Zero-width spaces; a word joiner and a soft hyphen; tag letters; a Hangul filler; a blank
    // braille cell; a zero-width joiner with a variation selector. Each renders as nothing.
    for (const label of [
      '\u200B\u200B',
      '\u2060\u00AD',
      '\u{E0041}\u{E0042}',
      '\u3164',
      '\u2800',
      '\u200D\uFE0F',
      'Set\u200B 1',
      'Pay\u200Bments \u00AD team',
    ])
      scannerRuns.start({ ...DOJO, references: 'DOJO-1', label });
    assert.deepEqual(
      scannerRuns.list().map(summary => [summary.seq, summary.label, summary.name]),
      [
        [8, 'Payments team', 'Set 8 · Payments team'],
        [7, 'Set 1', 'Set 7 · Set 1'],
        [6, null, 'Set 6'],
        [5, null, 'Set 5'],
        [4, null, 'Set 4'],
        [3, null, 'Set 3'],
        [2, null, 'Set 2'],
        [1, null, 'Set 1'],
      ],
    );
    for (const summary of scannerRuns.list())
      assert.equal(contexts.get(summary.runId), summary.name);
    assert.deepEqual(
      seen.filter(event => event.type === 'scanner_run_start').map(event => event.label),
      [null, null, null, null, null, null, 'Set 1', 'Payments team'],
    );
    await registry.close();
  });

  it('Scenario: Given finished sets of both kinds past the retention count, when another finishes, then the oldest finished set goes first whatever its kind', async () => {
    const registry = createReviewSetRegistry({ maxSets: 4, maxFinished: 2 });
    const servicenow = scripted('avit_batch_complete'),
      dojo = scripted('scanner_batch_complete', { plan });
    const avitRuns = createAvitRuns(servicenow, { registry }),
      scannerRuns = createScannerRuns(dojo, { registry });
    const avitSeen = [];
    avitRuns.watch(event => avitSeen.push(event));
    const oldest = avitRuns.start({ avits: avit(1) }),
      middle = scannerRuns.start({ ...DOJO, references: 'DOJO-1' }),
      newest = scannerRuns.start({ ...DOJO, references: 'DOJO-2' });
    servicenow.live.get(oldest).done(false);
    dojo.live.get(middle).done(false);
    dojo.live.get(newest).done(false);
    await turn();
    assert.deepEqual(
      registry.list().map(summary => summary.runId),
      [newest, middle],
    );
    assert.deepEqual(avitSeen.at(-1), { type: 'avit_run_removed', runId: oldest });
    await registry.close();
  });

  it('Scenario: Given the environment, when a scanner runner is created, then its review slots follow THREATLINT_REVIEW_SLOTS, lower in a hosted worker', () => {
    const read = values => {
      Object.assign(process.env, values);
      try {
        return createScannerBatch({ store: {}, reports: {}, override: null }).slots;
      } finally {
        for (const name of Object.keys(values)) delete process.env[name];
      }
    };
    assert.equal(read({}), 8);
    assert.equal(read({ THREATLINT_PROFILE_WORKER: '1' }), 4);
    assert.equal(read({ THREATLINT_REVIEW_SLOTS: '12' }), 12);
    assert.throws(() => read({ THREATLINT_REVIEW_SLOTS: '17' }), /from 1 to 16/);
  });
});

describe('Feature: a DefectDojo or SonarQube review set', () => {
  it('Scenario: Given a filtered DefectDojo set’s events, when they arrive, then its summary counts each finding’s last verdict and watchers see its lifecycle', async () => {
    const batch = scripted('scanner_batch_complete', { plan });
    const runs = createScannerRuns(batch, { maxSets: 4 });
    const seen = [];
    runs.watch(event => seen.push(event));
    const updates = () => seen.filter(event => event.type === 'scanner_run_update').map(e => e.run);
    const id = runs.start({
      ...DOJO,
      filter: { product: 3 },
      label: ' Pay\u202Ements\n\tnightly ',
      modelLabel: 'Fixture model',
      execution: { maxConcurrency: 2 },
    });
    const created = updates()[0];
    assert.equal(typeof created.createdAt, 'string');
    assert.deepEqual(
      { ...created, createdAt: null },
      {
        runId: id,
        seq: 1,
        label: 'Payments nightly',
        name: 'Set 1 · Payments nightly',
        kind: 'dojo',
        origin: 'page',
        status: 'searching',
        active: true,
        createdAt: null,
        finishedAt: null,
        input: { references: 0, filter: true },
        preview: ['filter'],
        total: null,
        done: 0,
        results: { falsePositive: 0, truePositive: 0, ambiguous: 0, error: 0, skipped: 0 },
        shared: 0,
        execution: { maxConcurrency: 2 },
        posted: 0,
        model: 'Fixture model',
        error: null,
      },
    );
    const start = seen.find(event => event.type === 'scanner_run_start');
    assert.deepEqual(Object.keys(start).sort(), [
      'at',
      'execution',
      'filter',
      'label',
      'model',
      'origin',
      'references',
      'runId',
      'seq',
      'tool',
      'type',
    ]);
    assert.deepEqual(
      [start.tool, start.references, start.filter, start.seq, start.execution.maxConcurrency],
      ['dojo', [], true, 1, 2],
    );

    const { send } = batch.live.get(id);
    const found = ['DOJO-1', 'DOJO-2', 'DOJO-3', 'DOJO-4', 'DOJO-5', 'DOJO-6'];
    send({ type: 'scanner_batch_start', tool: 'dojo', references: found });
    assert.deepEqual(
      [updates().at(-1).status, updates().at(-1).total, updates().at(-1).preview],
      ['running', 6, ['DOJO-1', 'DOJO-2', 'DOJO-3']],
    );
    const item = (reference, extra) =>
      send({ type: 'scanner_item', tool: 'dojo', reference, ...extra });
    item('DOJO-1', { stage: 'reported', disposition: 'FALSE POSITIVE', done: true });
    item('DOJO-2', { stage: 'reported', disposition: 'TRUE POSITIVE', done: true });
    item('DOJO-3', { stage: 'reported', disposition: 'AMBIGUOUS', done: true });
    item('DOJO-4', {
      stage: 'reported',
      disposition: 'UNSPECIFIED',
      done: true,
      sharedFrom: { runId: 'other', name: 'Set 9' },
    });
    item('DOJO-5', { stage: 'error', detail: 'Checkout failed', done: true });
    item('DOJO-6', { stage: 'triage', agentTool: 'read_file' });
    item('DOJO-6', { stage: 'triage', agentTool: 'search' });
    item('DOJO-6', { stage: 'cancelled', detail: 'Cancelled', done: true });
    assert.deepEqual(
      [runs.summary(id).done, runs.summary(id).results, runs.summary(id).shared],
      [6, { falsePositive: 1, truePositive: 1, ambiguous: 2, error: 1, skipped: 1 }, 1],
    );
    // A later final event for the same finding replaces its earlier one.
    item('DOJO-5', { stage: 'reported', disposition: 'FALSE POSITIVE', done: true });
    assert.deepEqual(
      [
        runs.summary(id).done,
        runs.summary(id).results.falsePositive,
        runs.summary(id).results.error,
      ],
      [6, 2, 0],
    );
    assert.deepEqual(
      runs
        .attach(id)
        .events.filter(event => event.agentTool)
        .map(event => event.repeat),
      [2],
      'consecutive tool calls on one finding collapse into one entry',
    );
    assert.equal(runs.cancel(id), true);
    assert.equal(updates().at(-1).status, 'stopping');
    await turn();
    const last = updates().at(-1);
    assert.deepEqual([last.status, last.active], ['cancelled', false]);
    assert.equal(typeof last.finishedAt, 'string');

    const failing = runs.start({ ...DOJO, references: 'DOJO-7', origin: 'mcp' });
    batch.live.get(failing).fail(new Error('The DefectDojo search failed'));
    await turn();
    const failed = runs.summary(failing);
    assert.deepEqual(
      [failed.status, failed.error, failed.origin, failed.name, failed.preview, failed.input],
      [
        'error',
        { message: 'The DefectDojo search failed', code: null },
        'mcp',
        'Set 2',
        ['DOJO-7'],
        { references: 1, filter: false },
      ],
    );
    const error = seen.find(event => event.type === 'scanner_batch_error');
    assert.deepEqual(
      [error.runId, error.tool, error.message],
      [failing, 'dojo', 'The DefectDojo search failed'],
    );
    assert.equal(runs.dismiss(id), true);
    assert.deepEqual(seen.at(-1), { type: 'scanner_run_removed', runId: id });
    await runs.close();
  });

  it('Scenario: Given a reviewed finding, when its confirmed post names the set it was posted from, then that set’s log records the post for every page and replay, and its summary counts it', async () => {
    const batch = scripted('scanner_batch_complete', { plan });
    const runs = createScannerRuns(batch, { maxSets: 4 });
    const seen = [];
    runs.watch(event => seen.push(event));
    const id = runs.start({ ...DOJO, references: 'DOJO-1,DOJO-2' });
    const { send } = batch.live.get(id);
    send({ type: 'scanner_batch_start', tool: 'dojo', references: ['DOJO-1', 'DOJO-2'] });
    send({
      type: 'scanner_item',
      tool: 'dojo',
      reference: 'DOJO-1',
      stage: 'reported',
      disposition: 'FALSE POSITIVE',
      done: true,
      report: { id: 'rep-1', sessionId: 's1' },
    });
    send({ type: 'scanner_item', tool: 'dojo', reference: 'DOJO-2', stage: 'triage' });
    const post = (runId, fields = {}) =>
      runs.posted(runId, {
        tool: 'dojo',
        reference: 'DOJO-1',
        reportId: 'rep-1',
        lines: ['  ✓ Attached report', '  ! Semgrep rule tuned', 7],
        ...fields,
      });
    const posts = () => seen.filter(event => event.type === 'scanner_posted');
    for (const [runId, fields, why] of [
      ['unknown', {}, 'a set the Workbench does not have'],
      [undefined, {}, 'no set named'],
      [id, { tool: 'sonar' }, 'another tool than the set’s'],
      [id, { reportId: 'rep-other' }, 'another report than the set’s result'],
      [id, { reference: 'DOJO-2' }, 'a finding the set has not decided'],
      [id, { reference: 'DOJO-9' }, 'a finding not in the set'],
    ])
      assert.equal(post(runId, fields), false, why);
    assert.deepEqual(posts(), []);

    assert.equal(post(id), true);
    const [recorded] = posts();
    assert.deepEqual(Object.keys(recorded).sort(), [
      'at',
      'lines',
      'reference',
      'runId',
      'tool',
      'type',
    ]);
    assert.deepEqual(
      [recorded.runId, recorded.tool, recorded.reference, recorded.lines],
      [id, 'dojo', 'DOJO-1', ['Attached report', 'Semgrep rule tuned']],
      'only the reference, the tool and the outcome lines the page shows',
    );
    assert.equal(typeof recorded.at, 'string');
    assert.equal(runs.summary(id).posted, 1);

    batch.live.get(id).done(false);
    await turn();
    assert.equal(post(id, { lines: ['Note added'] }), true, 'a finished set still records a post');
    assert.equal(runs.summary(id).posted, 1, 'a finding posted again counts once');
    assert.deepEqual(
      runs
        .attach(id)
        .events.filter(event => event.type === 'scanner_posted')
        .map(event => event.lines),
      [['Attached report', 'Semgrep rule tuned'], ['Note added']],
      'a replay has every post',
    );
    assert.equal(posts().length, 2, 'pages watching get a finished set’s post at once');
    await new Promise(resolve => setTimeout(resolve, 300));
    assert.equal(
      seen.filter(event => event.type === 'scanner_run_update').at(-1).run.posted,
      1,
      'the summary pages compare with says how many findings were posted',
    );
    assert.equal(runs.dismiss(id), true);
    assert.equal(post(id), false, 'a dismissed set records nothing');
    await runs.close();
  });

  it('Scenario: Given a finding two sets shared, when it is posted from one set’s view, then every set showing that report records the post and offers Post no more, and a set showing another report does not', async () => {
    const batch = scripted('scanner_batch_complete', { plan });
    const runs = createScannerRuns(batch, { maxSets: 4 });
    const seen = [];
    runs.watch(event => seen.push(event));
    const reviewed = (runId, reportId, fields = {}) =>
      batch.live.get(runId).send({
        type: 'scanner_item',
        tool: 'dojo',
        reference: 'DOJO-1',
        stage: 'reported',
        disposition: 'FALSE POSITIVE',
        done: true,
        report: { id: reportId, sessionId: 's1' },
        ...fields,
      });
    const owner = runs.start({ ...DOJO, references: 'DOJO-1' }),
      sharing = runs.start({ ...DOJO, references: 'DOJO-1' }),
      rerun = runs.start({ ...DOJO, references: 'DOJO-1' });
    reviewed(owner, 'rep-1');
    reviewed(sharing, 'rep-1', { sharedFrom: { runId: owner, name: 'Set 1' } });
    reviewed(rerun, 'rep-2');
    batch.live.get(owner).done(false);
    await turn();
    const recordedIn = () =>
      seen.filter(event => event.type === 'scanner_posted').map(event => event.runId);
    assert.equal(
      runs.posted(sharing, { tool: 'dojo', reference: 'DOJO-1', reportId: 'rep-1', lines: [] }),
      true,
    );
    assert.deepEqual(
      recordedIn().sort(),
      [owner, sharing].sort(),
      'the set it was posted from, and the finished set whose result it shared',
    );
    assert.deepEqual(
      [runs.summary(owner).posted, runs.summary(sharing).posted, runs.summary(rerun).posted],
      [1, 1, 0],
    );
    assert.equal(
      runs.attach(owner).events.filter(event => event.type === 'scanner_posted').length,
      1,
      'a replay of the other set has the post',
    );
    await runs.close();
  });

  it('Scenario: Given a DefectDojo set searching by filter, when it is stopped during the search, then it ends stopped, not failed, and each finding entered by reference is cancelled before starting', async t => {
    const f = sets(t, {}, { search: ({ signal }) => abortable(new Promise(() => {}), signal) });
    const id = f.scannerRuns.start({
      ...f.s.message,
      references: 'DOJO-1',
      filter: { product: 3, active: 'true' },
    });
    await until(() =>
      f.calls.some(call => call.args[1] === 'fetch' && call.args[2] === '--product'),
    );
    assert.equal(f.scannerRuns.summary(id).status, 'searching');
    assert.equal(f.scannerRuns.cancel(id), true);
    const summary = await f.finished(id);
    assert.deepEqual(
      [summary.status, summary.error, summary.total, summary.done, summary.results.skipped],
      ['cancelled', null, 1, 1, 1],
    );
    assert.deepEqual(
      f.finals(id, 'DOJO-1').map(event => [event.stage, event.detail]),
      [['cancelled', 'Cancelled before starting']],
    );
    assert.equal(
      f.events.some(event => event.runId === id && event.type === 'scanner_batch_error'),
      false,
    );
    assert.equal(f.models.length, 0, 'nothing was reviewed');
  });

  for (const allowPrivate of [true, false])
    it(`Scenario: Given a Workbench that ${allowPrivate ? 'allows' : 'refuses'} private networks, when a DefectDojo set fetches and checks out a finding, then every CLI child is handed that decision`, async t => {
      const f = fixture(t, { slots: 1 });
      const s = scanners(f, { allowPrivate });
      await s.run(['DOJO-1']);
      const calls = f.calls.filter(call => call.args[0] === 'dojo');
      assert.deepEqual(
        ['fetch', 'checkout'].filter(command => calls.some(call => call.args[1] === command)),
        ['fetch', 'checkout'],
      );
      for (const call of calls)
        assert.equal(
          call.options.env.THREATLINT_INTEGRATIONS_ALLOW_PRIVATE_HOSTS,
          allowPrivate ? '1' : '0',
          call.args.join(' '),
        );
    });

  it('Scenario: Given a set whose runner throws because the set was stopped, when it ends, then the set is stopped, not failed', async () => {
    const runs = createScannerRuns(
      {
        plan,
        slots: 2,
        run: (_message, _send, { signal }) => abortable(new Promise(() => {}), signal),
      },
      { maxSets: 2 },
    );
    const id = runs.start({ ...DOJO, references: 'DOJO-1' });
    assert.equal(runs.cancel(id), true);
    await until(() => !runs.summary(id).active);
    assert.deepEqual([runs.summary(id).status, runs.summary(id).error], ['cancelled', null]);
    assert.deepEqual(
      runs
        .attach(id)
        .events.filter(event =>
          ['scanner_batch_complete', 'scanner_batch_error'].includes(event.type),
        )
        .map(event => [event.type, event.tool, event.cancelled]),
      [['scanner_batch_complete', 'dojo', true]],
    );
  });
});

describe('Feature: scanner sets share review slots and finding claims with every set', () => {
  it('Scenario: Given two DefectDojo sets and a ServiceNow set, when they run at once, then reviews in progress never exceed the shared review slots', async t => {
    const f = sets(
      t,
      { slots: 2, model: (_id, args) => abortable(hold.promise, args.signal) },
      { model: (_reference, args) => abortable(hold.promise, args.signal) },
    );
    const hold = f.gate();
    const execution = { maxConcurrency: 2 };
    const ids = [
      f.scannerRuns.start({ ...f.s.message, references: 'DOJO-1 DOJO-2', execution }),
      f.scannerRuns.start({ ...f.s.message, references: 'DOJO-3 DOJO-4', execution }),
      f.avitRuns.start({ ...f.message, avits: `${avit(1)} ${avit(2)}`, execution }),
    ];
    const waiting = () => f.events.filter(event => event.detail === WAITING_FOR_SLOT);
    // Six reviews want to start: two hold the slots and four wait, whatever their kind.
    await until(() => f.modelActive >= 2 && waiting().length >= 4);
    for (let index = 0; index < 20; index++) await turn();
    assert.equal(f.modelActive, 2);
    assert.equal(waiting().length, 4);
    hold.release();
    const summaries = await Promise.all(ids.map(id => f.finished(id)));
    assert.equal(f.maxModelActive, 2, 'never more reviews than slots');
    assert.deepEqual(
      summaries.map(summary => [summary.status, summary.done]),
      [
        ['complete', 2],
        ['complete', 2],
        ['complete', 2],
      ],
    );
    assert.equal(f.models.length, 6);
  });

  it('Scenario: Given a finding one DefectDojo set is reviewing, when another set names it, then that set waits, shows the result once, and takes the finding over when the first set stops first', async t => {
    const f = sets(
      t,
      {},
      {
        model: (reference, args) =>
          gates[reference] ? abortable(gates[reference].promise, args.signal) : undefined,
      },
    );
    const gates = { 'DOJO-1': f.gate(), 'DOJO-5': f.gate() };
    const one = f.scannerRuns.start({ ...f.s.message, references: 'DOJO-1' });
    await f.event(
      event => event.runId === one && event.reference === 'DOJO-1' && event.stage === 'triage',
    );
    const two = f.scannerRuns.start({ ...f.s.message, references: 'DOJO-1 DOJO-2' });
    const waiting = await f.event(
      event => event.runId === two && event.reference === 'DOJO-1' && event.stage === 'queued',
    );
    assert.deepEqual(
      [waiting.detail, waiting.waitingOn],
      ['Being reviewed in Set 1; this set will use that result', { runId: one, name: 'Set 1' }],
    );
    await f.event(event => event.runId === two && event.reference === 'DOJO-2' && event.done);
    gates['DOJO-1'].release();
    const [, second] = await Promise.all([f.finished(one), f.finished(two)]);
    const [own] = f.finals(one, 'DOJO-1'),
      shown = f.finals(two, 'DOJO-1');
    assert.equal(shown.length, 1, 'exactly one final event');
    assert.deepEqual(
      [
        shown[0].stage,
        shown[0].disposition,
        shown[0].findingId,
        shown[0].report.id,
        shown[0].detail,
        shown[0].sharedFrom,
      ],
      [
        'reported',
        own.disposition,
        own.findingId,
        own.report.id,
        `${own.detail} · reviewed in Set 1`,
        { runId: one, name: 'Set 1' },
      ],
    );
    assert.equal(own.disposition, 'FALSE POSITIVE');
    assert.equal(f.s.fetches('DOJO-1'), 1, 'the finding is reviewed once');
    assert.deepEqual([second.done, second.shared, second.results.falsePositive], [2, 1, 2]);

    const three = f.scannerRuns.start({ ...f.s.message, references: 'DOJO-5' });
    await f.event(
      event => event.runId === three && event.reference === 'DOJO-5' && event.stage === 'triage',
    );
    const four = f.scannerRuns.start({ ...f.s.message, references: 'DOJO-5' });
    await f.event(
      event => event.runId === four && event.reference === 'DOJO-5' && event.stage === 'queued',
    );
    assert.equal(f.scannerRuns.cancel(three), true);
    assert.equal((await f.finished(three)).status, 'cancelled');
    gates['DOJO-5'].release();
    const takenOver = await f.finished(four);
    assert.deepEqual(
      [takenOver.status, takenOver.shared, takenOver.results.falsePositive],
      ['complete', 0, 1],
    );
    assert.deepEqual(
      f.finals(three, 'DOJO-5').map(event => event.stage),
      ['cancelled'],
    );
    const finals = f.finals(four, 'DOJO-5');
    assert.deepEqual(
      [finals.length, finals[0].stage, finals[0].sharedFrom],
      [1, 'reported', undefined],
    );
    assert.equal(f.s.fetches('DOJO-5'), 2, 'the set that took over reviewed it itself');
  });

  it('Scenario: Given the set reviewing a finding fails, when another set was waiting for it, then that set reviews it with its own settings instead of showing the error', async t => {
    const f = sets(
      t,
      {},
      {
        model: async (_reference, args) => {
          if (args.model !== 'broken') return;
          await abortable(hold.promise, args.signal);
          throw new Error('401 invalid x-api-key');
        },
      },
    );
    const hold = f.gate();
    const one = f.scannerRuns.start({ ...f.s.message, model: 'broken', references: 'DOJO-1' });
    await f.event(
      event => event.runId === one && event.reference === 'DOJO-1' && event.stage === 'triage',
    );
    const two = f.scannerRuns.start({ ...f.s.message, references: 'DOJO-1' });
    await f.event(event => event.runId === two && event.reference === 'DOJO-1' && event.waitingOn);
    hold.release();
    const [, second] = await Promise.all([f.finished(one), f.finished(two)]);
    assert.deepEqual(
      f.finals(one, 'DOJO-1').map(event => [event.stage, event.detail]),
      [['error', '401 invalid x-api-key']],
    );
    const taken = f.finals(two, 'DOJO-1');
    assert.deepEqual(
      [taken.length, taken[0].stage, taken[0].sharedFrom],
      [1, 'reported', undefined],
    );
    assert.deepEqual([second.results.error, second.results.falsePositive], [0, 1]);
    assert.equal(f.s.fetches('DOJO-1'), 2, 'the waiting set reviewed it itself');
  });
});

describe('Feature: pages follow scanner sets over the WebSocket', () => {
  const open = async harness => {
    const socket = await harness.connect();
    socket.seen = [];
    socket.on('message', raw => socket.seen.push(JSON.parse(raw)));
    return socket;
  };
  /** The first message after `from` (an index into socket.seen) that matches. */
  const next = (socket, predicate, from = 0) =>
    bounded(
      new Promise(resolve => {
        const check = () => {
          const found = socket.seen.slice(from).find(predicate);
          if (!found) return false;
          socket.off('message', listener);
          resolve(found);
          return true;
        };
        const listener = () => check();
        if (!check()) socket.on('message', listener);
      }),
    );
  const send = (socket, message) => socket.send(JSON.stringify(message));
  /** A model call of the pipeline: it waits until it is stopped. */
  const silent = args =>
    new Promise((_resolve, reject) => {
      const stop = () => reject(new Error('Cancelled'));
      if (args.signal.aborted) stop();
      else args.signal.addEventListener('abort', stop, { once: true });
    });

  it('Scenario: Given a page watching scanner sets, when another page starts one and disconnects, then the set keeps running and the watcher gets the snapshot, the replay, each event once with its runId, and the lifecycle', async t => {
    const f = fixture(t);
    const hold = f.gate();
    const s = scanners(f, { model: (_reference, args) => abortable(hold.promise, args.signal) });
    const harness = await startWorkbench(t, {
      runProvider: s.model,
      integrations: { ...f.integrations, threatlintCli: s.cli },
    });
    const watcher = await open(harness),
      starter = await open(harness);
    send(watcher, { action: 'scanner_runs_attach' });
    const listed = await next(watcher, event => event.type === 'scanner_runs');
    assert.match(listed.instance, /^[0-9a-f-]{36}$/);
    assert.deepEqual(listed, {
      type: 'scanner_runs',
      runs: [],
      limits: { sets: 4, slots: 8 },
      instance: listed.instance,
    });
    send(starter, {
      action: 'run_scanner_batch',
      ...s.message,
      references: 'DOJO-1 DOJO-2',
      requestId: 'scan-1',
      label: 'Nightly',
    });
    const created = await next(starter, event => event.type === 'scanner_run_created');
    assert.deepEqual(created, {
      type: 'scanner_run_created',
      requestId: 'scan-1',
      tool: 'dojo',
      runId: created.runId,
    });
    const update = await next(watcher, event => event.type === 'scanner_run_update');
    assert.deepEqual(
      [update.run.runId, update.run.name, update.run.kind, update.run.status],
      [created.runId, 'Set 1 · Nightly', 'dojo', 'running'],
    );
    const start = await next(watcher, event => event.type === 'scanner_run_start');
    assert.deepEqual(
      [start.runId, start.seq, start.label, start.origin, start.tool, start.references],
      [created.runId, 1, 'Nightly', 'page', 'dojo', ['DOJO-1', 'DOJO-2']],
    );
    await next(watcher, event => event.reference === 'DOJO-2' && event.stage === 'triage');

    // The page that started the set leaves; the set does not depend on it.
    const closed = new Promise(resolve => starter.once('close', resolve));
    starter.terminate();
    await closed;
    const mark = watcher.seen.length;
    send(watcher, { action: 'scanner_runs_attach' });
    const again = await next(watcher, event => event.type === 'scanner_runs', mark);
    assert.deepEqual(
      again.runs.map(summary => [summary.runId, summary.active]),
      [[created.runId, true]],
    );
    const replay = await next(watcher, event => event.type === 'scanner_batch_replay', mark);
    assert.deepEqual(
      [replay.runId, replay.active, replay.events[0].type],
      [created.runId, true, 'scanner_run_start'],
    );
    send(watcher, { action: 'scanner_batch_attach', runId: 'unknown' });
    assert.deepEqual(
      await next(watcher, event => event.type === 'scanner_batch_replay' && event.missing),
      { type: 'scanner_batch_replay', runId: 'unknown', active: false, events: [], missing: true },
    );
    send(watcher, {
      action: 'run_scanner_batch',
      ...s.message,
      references: 'not-a-reference',
      requestId: 'scan-2',
    });
    const refused = await next(watcher, event => event.type === 'scanner_batch_error');
    assert.deepEqual(
      [refused.requestId, refused.tool, refused.runId],
      ['scan-2', 'dojo', undefined],
    );
    assert.match(refused.message, /^Not a DefectDojo finding id/);

    hold.release();
    const complete = await next(
      watcher,
      event => event.type === 'scanner_batch_complete' && event.runId === created.runId,
    );
    assert.equal(complete.cancelled, false);
    const finished = await next(
      watcher,
      event => event.type === 'scanner_run_update' && !event.run.active,
    );
    assert.deepEqual(
      [finished.run.status, finished.run.done, finished.run.results.falsePositive],
      ['complete', 2, 2],
    );
    assert.ok(
      watcher.seen
        .filter(event => event.type === 'scanner_item')
        .every(event => event.runId === created.runId),
    );
    for (const type of ['scanner_run_start', 'scanner_batch_complete'])
      assert.equal(
        watcher.seen.filter(event => event.type === type).length,
        1,
        `${type} reaches a page that attached twice once`,
      );
    assert.equal(
      watcher.seen.some(event => event.type === 'error'),
      false,
      'a scanner set never answers with a bare error',
    );
    send(watcher, { action: 'scanner_run_dismiss', runId: created.runId });
    assert.deepEqual(await next(watcher, event => event.type === 'scanner_run_removed'), {
      type: 'scanner_run_removed',
      runId: created.runId,
    });
    assert.deepEqual(await next(watcher, event => event.type === 'scanner_run_dismiss_ack'), {
      type: 'scanner_run_dismiss_ack',
      runId: created.runId,
      accepted: true,
    });
    assert.deepEqual(harness.workbench.reviewSets.list(), []);
  });

  it('Scenario: Given a pipeline, a ServiceNow set and two DefectDojo sets on one connection, when one set is stopped by runId and then cancel is sent, then only that set stops, cancel stops only the pipeline, and a start past the shared set limit is refused', async t => {
    const f = fixture(t, { model: (_id, args) => abortable(avitHold.promise, args.signal) });
    const avitHold = f.gate(),
      scanHold = f.gate();
    const s = scanners(f, {
      model: (_reference, args) => abortable(scanHold.promise, args.signal),
    });
    const harness = await startWorkbench(t, {
      env: { THREATLINT_REVIEW_SETS: '3' },
      runProvider: args =>
        /(?:servicenow|defectdojo)-/.test(args.userMessage) ? s.model(args) : silent(args),
      integrations: { ...f.integrations, threatlintCli: s.cli },
    });
    const { sessionId } = await harness.createWorkspace('scanner-sets');
    const socket = await open(harness);
    send(socket, { action: 'scanner_runs_attach' });
    send(socket, { action: 'avit_runs_attach' });
    await next(socket, event => event.type === 'avit_runs');
    send(socket, {
      action: 'run_pipeline',
      agentIds: ['appsec-threat-modeler'],
      provider: 'lmstudio',
      model: 'fixture',
      sessionId,
    });
    await next(socket, event => event.type === 'agent_start');
    send(socket, { action: 'run_avit_batch', ...f.message, avits: avit(1), requestId: 'sn' });
    for (const [requestId, references] of [
      ['a', 'DOJO-1'],
      ['b', 'DOJO-2'],
      ['c', 'DOJO-3'],
    ])
      send(socket, { action: 'run_scanner_batch', ...s.message, references, requestId });
    const created = Object.fromEntries(
      await Promise.all(
        ['sn', 'a', 'b'].map(async requestId => [
          requestId,
          (
            await next(
              socket,
              event => event.type.endsWith('_run_created') && event.requestId === requestId,
            )
          ).runId,
        ]),
      ),
    );
    const refused = await next(
      socket,
      event => event.type === 'scanner_batch_error' && event.requestId === 'c',
    );
    assert.deepEqual(
      [refused.code, refused.message, refused.tool],
      ['set_limit', SET_LIMIT(3), 'dojo'],
    );
    assert.deepEqual(
      harness.workbench.reviewSets.list().map(summary => [summary.name, summary.kind]),
      [
        ['Set 3', 'dojo'],
        ['Set 2', 'dojo'],
        ['Set 1', 'servicenow'],
      ],
      'one sequence of names across kinds',
    );
    for (const reference of ['DOJO-1', 'DOJO-2'])
      await next(socket, event => event.reference === reference && event.stage === 'triage');

    send(socket, { action: 'scanner_batch_cancel' });
    assert.deepEqual(
      await next(socket, event => event.type === 'scanner_batch_cancel_ack'),
      { type: 'scanner_batch_cancel_ack', runId: null, accepted: false },
      'a scanner Stop must name its set',
    );
    send(socket, { action: 'scanner_batch_cancel', runId: created.a });
    assert.deepEqual(
      await next(socket, event => event.type === 'scanner_batch_cancel_ack' && event.accepted),
      { type: 'scanner_batch_cancel_ack', runId: created.a, accepted: true },
    );
    const stopped = await next(
      socket,
      event => event.type === 'scanner_batch_complete' && event.runId === created.a,
    );
    assert.equal(stopped.cancelled, true);
    const status = () =>
      Object.fromEntries(
        harness.workbench.reviewSets.list().map(summary => [summary.runId, summary.status]),
      );
    assert.equal(
      socket.seen.some(event => event.type === 'pipeline_complete'),
      false,
      'stopping a set never stops the pipeline',
    );
    assert.deepEqual([status()[created.b], status()[created.sn]], ['running', 'running']);

    send(socket, { action: 'cancel' });
    const pipeline = await next(socket, event => event.type === 'pipeline_complete');
    assert.equal(pipeline.status, 'cancelled');
    assert.deepEqual(
      [status()[created.b], status()[created.sn]],
      ['running', 'running'],
      'cancel stops only the pipeline',
    );
    scanHold.release();
    avitHold.release();
    const [scanned, triaged] = await Promise.all([
      next(socket, event => event.type === 'scanner_batch_complete' && event.runId === created.b),
      next(socket, event => event.type === 'avit_batch_complete' && event.runId === created.sn),
    ]);
    assert.deepEqual([scanned.cancelled, triaged.cancelled], [false, false]);
  });
});
