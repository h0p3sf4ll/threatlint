'use strict';
/**
 * ServiceNow review sets running side by side: the batch runner's shared review slots, single update lane and
 * record claims (avit-batch.cjs, review-claims.cjs), the set registry (avit-runs.cjs), the WebSocket protocol
 * (socket.cjs) and the MCP tools (mcp-workflows.cjs). Sets run over the scripted CLI and stub model of
 * helpers/avit-batch-fixture.cjs; registry-only scenarios drive a scripted runner instead.
 */
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const WebSocket = require('ws');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-review-sets-home-'));
const environmentNames = [
  'THREATLINT_HOME',
  'THREATLINT_SNOW_INSTANCE',
  'THREATLINT_SNOW_CLIENT_ID',
  'THREATLINT_SNOW_CLIENT_SECRET',
  'THREATLINT_PROFILE_WORKER',
  'THREATLINT_REVIEW_SETS',
  'THREATLINT_REVIEW_SLOTS',
  'THREATLINT_MODEL_CONCURRENCY',
];
const previousEnvironment = Object.fromEntries(
  environmentNames.map(name => [name, process.env[name]]),
);
for (const name of environmentNames) delete process.env[name];
process.env.THREATLINT_HOME = home;
// The Workbench-wide model limit stays above the review slots, so the slots are what a scenario measures.
process.env.THREATLINT_MODEL_CONCURRENCY = '16';
after(() => {
  for (const name of environmentNames) {
    if (previousEnvironment[name] === undefined) delete process.env[name];
    else process.env[name] = previousEnvironment[name];
  }
  fs.rmSync(home, { recursive: true, force: true });
});

const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const { createAvitBatch } = require('../lib/avit-batch.cjs');
const { createAvitRuns } = require('../lib/avit-runs.cjs');
const { createMcpServer } = require('../lib/mcp.cjs');
const { avit, bounded, abortable, fixture } = require('./helpers/avit-batch-fixture.cjs');

const WAITING_FOR_LANE =
  'Waiting for another service update to finish (updates run one at a time across all review sets)';
const WAITING_FOR_SLOT = 'Waiting for a free review slot (shared by all review sets)';
const TASK = 'SCTASK1000001';

/** Review sets over the fixture's batch runner; a watcher records every event and lifecycle message. */
function sets(t, hooks = {}, options = {}) {
  const f = fixture(t, { slots: 8, ...hooks });
  // Each set's batch run is tracked, so the fixture's cleanup waits for every set before removing its files.
  const runs = createAvitRuns(
    { ...f.batch, run: (...args) => f.track(f.batch.run(...args)) },
    { maxSets: 4, ...options },
  );
  runs.watch(f.send);
  return Object.assign(f, {
    runs,
    start: (ids, extra = {}) => runs.start({ ...f.message, avits: ids.join(' '), ...extra }),
    /** The set's last summary, once it is no longer active. */
    finished: async runId =>
      (
        await f.event(
          event =>
            event.type === 'avit_run_update' && event.run.runId === runId && !event.run.active,
        )
      ).run,
    /** The final events one set sent for an AVIT, SCTASK or ISST. */
    finals: (runId, number) =>
      f.events.filter(
        event =>
          event.runId === runId && event.done && (event.avit === number || event.sctask === number),
      ),
    count: (command, number) =>
      f.calls.filter(call => call.args[1] === command && call.args[2] === number).length,
  });
}

/** A scripted batch runner: each set waits until the test ends it, fails it, or stops it. */
function scriptedBatch() {
  const live = new Map();
  return {
    slots: 6,
    live,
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
            send({ type: 'avit_batch_complete', cancelled });
            resolve();
          });
        live.set(set.runId, { send, set, done, fail: error => settle(() => reject(error)) });
        // Like the real runner, a stopped set finishes after the Stop returns.
        controller.signal.addEventListener(
          'abort',
          () => Promise.resolve().then(() => done(true)),
          {
            once: true,
          },
        );
      }),
  };
}
const turn = () => new Promise(resolve => setImmediate(resolve));

describe('Feature: review sets run side by side through one Workbench', () => {
  it('Scenario: Given two sets with different AVITs, when both start, then their reviews overlap and both complete', async t => {
    let allStarted;
    const started = new Promise(resolve => {
      allStarted = resolve;
    });
    const f = sets(t, {
      model: async (_id, args, context) => {
        if (context.models.length === 4) allStarted();
        await abortable(hold.promise, args.signal);
      },
    });
    const hold = f.gate();
    const one = f.start([avit(1), avit(2)]),
      two = f.start([avit(3), avit(4)]);
    await bounded(started);
    assert.equal(f.modelActive, 4, 'all four reviews are in progress at once');
    assert.equal(f.runs.activeCount, 2);
    hold.release();
    const [first, second] = await Promise.all([f.finished(one), f.finished(two)]);
    for (const [summary, ids] of [
      [first, [avit(1), avit(2)]],
      [second, [avit(3), avit(4)]],
    ]) {
      assert.equal(summary.status, 'complete');
      assert.equal(summary.done, 2);
      assert.equal(summary.results.noted, 2);
      for (const id of ids) assert.equal(f.finals(summary.runId, id).length, 1);
    }
    assert.deepEqual([first.name, second.name], ['Set 1', 'Set 2']);
    assert.equal(f.runs.activeCount, 0);
  });

  it('Scenario: Given two running sets, when one is stopped by its runId, then only that set stops', async t => {
    const f = sets(t, { model: (_id, args) => abortable(hold.promise, args.signal) });
    const hold = f.gate();
    const one = f.start([avit(1), avit(2)], { execution: { maxConcurrency: 1 } }),
      two = f.start([avit(3)]);
    await f.event(
      event => event.runId === one && event.avit === avit(1) && event.stage === 'triage',
    );
    await f.event(
      event => event.runId === two && event.avit === avit(3) && event.stage === 'triage',
    );
    assert.equal(f.runs.cancel(one), true);
    assert.equal(f.runs.summary(one).status, 'stopping');
    const stopped = await f.finished(one);
    assert.equal(stopped.status, 'cancelled');
    assert.deepEqual(
      [avit(1), avit(2)].map(id => f.finals(one, id).map(event => event.stage)),
      [['cancelled'], ['cancelled']],
    );
    assert.equal(f.finals(one, avit(2))[0].detail, 'Cancelled before starting');
    assert.equal(f.runs.summary(two).active, true, 'the other set keeps running');
    assert.equal(f.finals(two, avit(3)).length, 0);
    assert.equal(f.runs.cancel(one), false, 'a finished set cannot be stopped again');
    hold.release();
    const kept = await f.finished(two);
    assert.equal(kept.status, 'complete');
    assert.equal(f.finals(two, avit(3))[0].stage, 'done');
  });

  it('Scenario: Given updates from two sets, when they write back, then one update runs at a time across both and a waiting AVIT says so', async t => {
    let first = null,
      entered;
    const enteredPromise = new Promise(resolve => {
      entered = resolve;
    });
    const f = sets(t, {
      write: async args => {
        if (first) return;
        first = args[2];
        entered();
        await writeHold.promise;
      },
    });
    const writeHold = f.gate();
    const one = f.start([avit(1), avit(2)]),
      two = f.start([avit(3), avit(4)]);
    await bounded(enteredPromise);
    const other = [avit(1), avit(2)].includes(first) ? two : one;
    const waiting = await f.event(
      event => event.runId === other && event.detail === WAITING_FOR_LANE,
    );
    assert.equal(waiting.stage, 'resolving');
    assert.equal(f.writeActive, 1);
    writeHold.release();
    await Promise.all([f.finished(one), f.finished(two)]);
    assert.equal(f.maxWriteActive, 1, 'never two external updates at once, across sets');
    assert.equal(f.calls.filter(call => call.args[1] === 'resolve').length, 4);
  });

  it('Scenario: Given more reviews than review slots across sets, when they start, then the slots cap reviews in progress and the next one says it is waiting', async t => {
    let threeStarted;
    const three = new Promise(resolve => {
      threeStarted = resolve;
    });
    const f = sets(t, {
      slots: 3,
      model: async (_id, args, context) => {
        if (context.models.length === 3) threeStarted();
        await abortable(hold.promise, args.signal);
      },
    });
    const hold = f.gate();
    const execution = { maxConcurrency: 2 };
    const one = f.start([avit(1), avit(2)], { execution }),
      two = f.start([avit(3), avit(4)], { execution });
    await bounded(three);
    const queued = await f.event(event => event.detail === WAITING_FOR_SLOT);
    assert.equal(queued.stage, 'queued');
    assert.equal(f.modelActive, 3);
    assert.equal(
      f.calls.filter(call => call.args[1] === 'fetch').length,
      3,
      'the fourth review has not started',
    );
    hold.release();
    await Promise.all([f.finished(one), f.finished(two)]);
    assert.equal(f.maxModelActive, 3);
    assert.deepEqual(f.runs.limits, { sets: 4, slots: 3 });
  });
});

describe('Feature: a record named by two sets is reviewed and updated once', () => {
  it('Scenario: Given an AVIT another set is reviewing, when a second set reaches it, then it waits and shows that result', async t => {
    const f = sets(t, {
      model: async (id, args) => {
        if (id === avit(1)) await abortable(hold.promise, args.signal);
      },
    });
    const hold = f.gate();
    const one = f.start([avit(1)]);
    await f.event(
      event => event.runId === one && event.avit === avit(1) && event.stage === 'triage',
    );
    // AVIT 1 is listed first, but the set does its own work before the record another set holds.
    const two = f.start([avit(1), avit(2)], { execution: { maxConcurrency: 1 } });
    const waiting = await f.event(
      event => event.runId === two && event.avit === avit(1) && event.waitingOn,
    );
    assert.deepEqual(waiting.waitingOn, { runId: one, name: 'Set 1' });
    assert.equal(waiting.stage, 'queued');
    assert.equal(waiting.detail, 'Being reviewed in Set 1; this set will use that result');
    assert.equal(f.finals(two, avit(2)).length, 1, 'its own AVIT was reviewed first');
    hold.release();
    const [, second] = await Promise.all([f.finished(one), f.finished(two)]);
    const [owned] = f.finals(one, avit(1)),
      mirrored = f.finals(two, avit(1));
    assert.equal(mirrored.length, 1);
    assert.deepEqual(mirrored[0].sharedFrom, { runId: one, name: 'Set 1' });
    assert.equal(mirrored[0].detail, `${owned.detail} · reviewed in Set 1`);
    for (const key of ['stage', 'result', 'disposition', 'url', 'outcome'])
      assert.deepEqual(mirrored[0][key], owned[key], key);
    assert.equal(f.count('fetch', avit(1)), 1);
    assert.equal(f.count('resolve', avit(1)), 1);
    assert.equal(second.shared, 1);
    assert.equal(second.done, 2);
  });

  it('Scenario: Given an AVIT decided while a second set was busy, when that set reaches it, then it uses the result without waiting; a set started afterwards reviews it again', async t => {
    const f = sets(t, {
      model: async (id, args) => {
        if (id === avit(2)) await abortable(hold.promise, args.signal);
      },
    });
    const hold = f.gate();
    const first = f.start([avit(2), avit(1)], { execution: { maxConcurrency: 1 } });
    await f.event(
      event => event.runId === first && event.avit === avit(2) && event.stage === 'triage',
    );
    const second = f.start([avit(1)]);
    assert.equal((await f.finished(second)).status, 'complete');
    hold.release();
    await f.finished(first);
    const [mirrored] = f.finals(first, avit(1));
    assert.deepEqual(mirrored.sharedFrom, { runId: second, name: 'Set 2' });
    assert.equal(
      f.events.some(event => event.runId === first && event.waitingOn),
      false,
      'an already decided record is shown at once',
    );
    assert.equal(f.count('fetch', avit(1)), 1);
    const rerun = f.start([avit(1)]);
    await f.finished(rerun);
    assert.equal(f.finals(rerun, avit(1))[0].sharedFrom, undefined);
    assert.equal(f.count('fetch', avit(1)), 2);
  });

  it('Scenario: Given an AVIT decided while a set was busy, when a set started afterwards reruns it and is stopped, then the busy set still uses the decision and the AVIT is updated once', async t => {
    const f = sets(t, {
      model: async (id, args) => {
        if (id === avit(2)) await abortable(busy.promise, args.signal);
        if (id === avit(1) && args.model === 'rerun')
          await abortable(rerunning.promise, args.signal);
      },
    });
    const busy = f.gate(),
      rerunning = f.gate();
    const first = f.start([avit(2), avit(1)], { execution: { maxConcurrency: 1 } });
    await f.event(
      event => event.runId === first && event.avit === avit(2) && event.stage === 'triage',
    );
    const second = f.start([avit(1)]);
    await f.finished(second);
    const rerun = f.start([avit(1)], { model: 'rerun' });
    await f.event(
      event => event.runId === rerun && event.avit === avit(1) && event.stage === 'triage',
    );
    busy.release();
    const reached = await f.event(
      event => event.runId === first && event.avit === avit(1) && (event.done || event.waitingOn),
    );
    assert.equal(reached.waitingOn, undefined, 'it does not wait on the rerun');
    f.runs.cancel(rerun);
    const [summary] = await Promise.all([f.finished(first), f.finished(rerun)]);
    assert.equal(summary.status, 'complete');
    const shown = f.finals(first, avit(1));
    assert.deepEqual(
      [shown.length, shown[0].stage, shown[0].sharedFrom],
      [1, 'done', { runId: second, name: 'Set 2' }],
    );
    assert.equal(f.finals(rerun, avit(1))[0].stage, 'cancelled');
    assert.equal(f.count('resolve', avit(1)), 1, 'only the deciding set updated it');
  });

  it('Scenario: Given the owning set is stopped before deciding an AVIT, when it releases it, then the waiting set reviews it itself', async t => {
    let reviews = 0;
    const f = sets(t, {
      model: async (id, args) => {
        if (id === avit(1) && reviews++ === 0) await abortable(hold.promise, args.signal);
      },
    });
    const hold = f.gate();
    const one = f.start([avit(1)]);
    await f.event(
      event => event.runId === one && event.avit === avit(1) && event.stage === 'triage',
    );
    const two = f.start([avit(1)]);
    await f.event(event => event.runId === two && event.avit === avit(1) && event.waitingOn);
    f.runs.cancel(one);
    const [first, second] = await Promise.all([f.finished(one), f.finished(two)]);
    assert.equal(first.status, 'cancelled');
    assert.equal(f.finals(one, avit(1))[0].stage, 'cancelled');
    const taken = f.finals(two, avit(1));
    assert.equal(taken.length, 1);
    assert.equal(taken[0].stage, 'done');
    assert.equal(taken[0].sharedFrom, undefined);
    assert.equal(second.status, 'complete');
    assert.equal(f.count('fetch', avit(1)), 2);
    assert.equal(f.count('resolve', avit(1)), 1);
  });

  it('Scenario: Given the set reviewing an AVIT fails before updating it, when a second set was waiting, then that set reviews it with its own settings; a failure once the update began is shown as is', async t => {
    const f = sets(t, {
      model: async (_id, args) => {
        if (args.model !== 'broken') return;
        await abortable(hold.promise, args.signal);
        throw new Error('401 invalid x-api-key');
      },
      write: async args => {
        if (args[1] !== 'resolve' || args[2] !== avit(2)) return;
        await updating.promise;
        throw new Error('ServiceNow refused the update');
      },
    });
    const hold = f.gate(),
      updating = f.gate();
    const one = f.start([avit(1)], { model: 'broken' });
    await f.event(
      event => event.runId === one && event.avit === avit(1) && event.stage === 'triage',
    );
    const two = f.start([avit(1)]);
    await f.event(event => event.runId === two && event.avit === avit(1) && event.waitingOn);
    hold.release();
    const [, second] = await Promise.all([f.finished(one), f.finished(two)]);
    assert.deepEqual(
      f.finals(one, avit(1)).map(event => [event.stage, event.detail]),
      [['error', '401 invalid x-api-key']],
    );
    const taken = f.finals(two, avit(1));
    assert.deepEqual([taken.length, taken[0].stage, taken[0].sharedFrom], [1, 'done', undefined]);
    assert.deepEqual([second.results.error, second.results.noted], [0, 1]);
    assert.equal(f.count('resolve', avit(1)), 1);

    // An error once the update began may have half-updated the AVIT: no other set updates it again.
    const three = f.start([avit(2)]);
    await f.event(
      event => event.runId === three && event.avit === avit(2) && event.stage === 'resolving',
    );
    const four = f.start([avit(2)]);
    await f.event(event => event.runId === four && event.avit === avit(2) && event.waitingOn);
    updating.release();
    await Promise.all([f.finished(three), f.finished(four)]);
    const shown = f.finals(four, avit(2));
    assert.deepEqual(
      [shown.length, shown[0].stage, shown[0].result, shown[0].sharedFrom],
      [1, 'error', 'error', { runId: three, name: 'Set 3' }],
    );
    assert.equal(f.count('resolve', avit(2)), 1);
  });

  it('Scenario: Given the set updating a task is stopped while reading it, when a second set was showing it, then the second asks for a new set instead of reporting an error', async t => {
    let reads = 0;
    const f = sets(t, {
      groups: { [TASK]: [avit(1)] },
      cli: async (args, options) => {
        if (args[1] === 'avits' && reads++ === 0) await abortable(hold.promise, options.signal);
      },
    });
    const hold = f.gate();
    const one = f.start([TASK]);
    await f.event(
      event => event.runId === one && event.sctask === TASK && event.stage === 'expanding',
    );
    const two = f.start([TASK]);
    await f.event(event => event.runId === two && event.sctask === TASK && event.waitingOn);
    f.runs.cancel(one);
    const [first, second] = await Promise.all([f.finished(one), f.finished(two)]);
    const ending = number =>
      f.finals(number, TASK).map(event => [event.stage, event.result, event.detail]);
    assert.equal(first.status, 'cancelled');
    assert.deepEqual(ending(one), [['cancelled', 'skipped', 'Cancelled before the task was read']]);
    assert.equal(second.status, 'complete');
    assert.deepEqual(ending(two), [
      [
        'cancelled',
        'skipped',
        'Set 1 stopped before updating it; start it again in a new set to finish it',
      ],
    ]);
    assert.equal(f.count('close', TASK), 0);
  });

  it('Scenario: Given a task another set is updating, when a second set lists it, then it is expanded and closed once and the second set shows that result', async t => {
    const f = sets(t, {
      groups: { [TASK]: [avit(1), avit(2)] },
      model: async (id, args) => {
        if (id !== avit(3)) await abortable(hold.promise, args.signal);
      },
    });
    const hold = f.gate();
    const one = f.start([TASK]);
    await f.event(event => event.runId === one && event.sctask === TASK && event.avits);
    const two = f.start([TASK, avit(3)]);
    const waiting = await f.event(
      event => event.runId === two && event.sctask === TASK && event.waitingOn,
    );
    assert.equal(waiting.detail, 'Being updated by Set 1; this set will show that result');
    const start = await f.event(event => event.runId === two && event.type === 'avit_batch_start');
    assert.deepEqual(
      [start.avits, start.sctasks, start.requested],
      [[avit(3)], [], [TASK]],
      'a task shown from another set has no AVITs of its own here',
    );
    await f.event(event => event.runId === two && event.avit === avit(3) && event.done);
    assert.equal(
      f.events.some(event => event.runId === two && event.type === 'avit_batch_complete'),
      false,
      'the set waits for the task it shows',
    );
    hold.release();
    const [, second] = await Promise.all([f.finished(one), f.finished(two)]);
    const [owned] = f.finals(one, TASK),
      mirrored = f.finals(two, TASK);
    assert.equal(mirrored.length, 1);
    assert.deepEqual(
      [mirrored[0].stage, mirrored[0].result, mirrored[0].detail],
      [owned.stage, 'closed', `${owned.detail} · updated by Set 1`],
    );
    assert.deepEqual(mirrored[0].sharedFrom, { runId: one, name: 'Set 1' });
    assert.equal(
      f.calls.filter(call => call.args[0] === 'sctask' && call.args[1] === 'avits').length,
      1,
    );
    assert.equal(f.count('close', TASK), 1);
    assert.deepEqual(second.groups, { total: 1, done: 1 });
    const events = f.events.filter(event => event.runId === two);
    assert.ok(
      events.indexOf(mirrored[0]) < events.findIndex(event => event.type === 'avit_batch_complete'),
    );
  });

  it('Scenario: Given the set updating a task stops first, when the second set was showing it, then it asks for a new set instead of updating it', async t => {
    const f = sets(t, {
      groups: { [TASK]: [avit(1)] },
      model: (_id, args) => abortable(hold.promise, args.signal),
    });
    const hold = f.gate();
    const one = f.start([TASK]);
    await f.event(
      event => event.runId === one && event.avit === avit(1) && event.stage === 'triage',
    );
    const two = f.start([TASK]);
    await f.event(event => event.runId === two && event.sctask === TASK && event.waitingOn);
    f.runs.cancel(one);
    const second = await f.finished(two);
    assert.equal(second.status, 'complete');
    assert.deepEqual(
      f.finals(two, TASK).map(event => [event.stage, event.result, event.detail]),
      [
        [
          'cancelled',
          'skipped',
          'Set 1 stopped before updating it; start it again in a new set to finish it',
        ],
      ],
    );
    assert.equal(f.count('close', TASK), 0);
  });

  it('Scenario: Given a set waiting on another set’s AVIT and task, when it is stopped, then each gets exactly one cancelled final event', async t => {
    const f = sets(t, {
      groups: { [TASK]: [avit(2)] },
      model: (_id, args) => abortable(hold.promise, args.signal),
    });
    const hold = f.gate();
    const one = f.start([avit(1), TASK]);
    await f.event(
      event => event.runId === one && event.avit === avit(2) && event.stage === 'triage',
    );
    const two = f.start([avit(1), TASK]);
    await f.event(event => event.runId === two && event.avit === avit(1) && event.waitingOn);
    await f.event(event => event.runId === two && event.sctask === TASK && event.waitingOn);
    assert.equal(f.runs.cancel(two), true);
    assert.equal((await f.finished(two)).status, 'cancelled');
    assert.equal(f.runs.summary(one).active, true, 'the owner keeps going');
    hold.release();
    await f.finished(one);
    assert.deepEqual(
      f.finals(two, avit(1)).map(event => [event.stage, event.result, event.detail]),
      [['cancelled', 'skipped', 'Cancelled before starting']],
    );
    assert.deepEqual(
      f.finals(two, TASK).map(event => [event.stage, event.result, event.detail]),
      [['cancelled', 'skipped', 'Cancelled while waiting for Set 1, which shows the result']],
    );
    assert.equal(
      f.events.filter(event => event.runId === two && event.done).length,
      2,
      'nothing arrives for a stopped set after its owner finishes',
    );
    assert.equal(f.count('fetch', avit(1)), 1);
  });
});

describe('Feature: the review-set registry', () => {
  it('Scenario: Given the set limit is reached, when another set starts, then it is refused until one finishes, after input validation and before shutdown', async () => {
    const batch = scriptedBatch();
    const runs = createAvitRuns(batch, { maxSets: 2 });
    const one = runs.start({ avits: avit(1) });
    runs.start({ avits: avit(2) });
    assert.throws(() => runs.start({ avits: 'BAD' }), /^Error: Not an AVIT/);
    assert.throws(
      () => runs.start({ avits: avit(3) }),
      error =>
        error.status === 409 &&
        error.code === 'set_limit' &&
        error.message ===
          '2 review sets are already running, the most this Workbench runs at once. Stop one or wait for one to finish.',
    );
    batch.live.get(one).done(false);
    await turn();
    assert.equal(runs.activeCount, 1);
    runs.start({ avits: avit(3) });
    const single = createAvitRuns(batch, { maxSets: 1 });
    single.start({ avits: avit(4) });
    assert.throws(() => single.start({ avits: avit(5) }), {
      message:
        'A review set is already running, the most this Workbench runs at once. Stop one or wait for one to finish.',
    });
    await Promise.all([runs.close(), single.close()]);
    assert.equal(runs.activeCount, 0);
    assert.throws(() => runs.start({ avits: avit(6) }), { status: 503 });
  });

  it('Scenario: Given the environment, when the registry and runner are created, then the set and slot limits follow it, lower in a hosted worker', () => {
    const read = environment => {
      Object.assign(process.env, environment);
      try {
        return {
          sets: createAvitRuns(scriptedBatch()).limits.sets,
          // Creating the runner reads its limits and touches nothing else.
          slots: createAvitBatch({ store: {}, reports: {}, override: null }).slots,
        };
      } finally {
        for (const name of Object.keys(environment)) delete process.env[name];
      }
    };
    assert.deepEqual(read({}), { sets: 4, slots: 8 });
    assert.deepEqual(read({ THREATLINT_PROFILE_WORKER: '1' }), { sets: 2, slots: 4 });
    assert.deepEqual(read({ THREATLINT_REVIEW_SETS: '8', THREATLINT_REVIEW_SLOTS: '16' }), {
      sets: 8,
      slots: 16,
    });
    assert.throws(() => read({ THREATLINT_REVIEW_SETS: '9' }), /from 1 to 8/);
    assert.throws(() => read({ THREATLINT_REVIEW_SLOTS: '0' }), /from 1 to 16/);
  });

  it('Scenario: Given a set’s events, when they arrive, then its summary counts them and watchers get status changes at once and progress at most every 250 ms', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const batch = scriptedBatch();
    const runs = createAvitRuns(batch, { maxSets: 4 });
    const seen = [];
    runs.watch(event => seen.push(event));
    const updates = () => seen.filter(event => event.type === 'avit_run_update').map(e => e.run);
    const id = runs.start({
      avits: `${TASK} ${avit(1)} ${avit(2)} ISST0012345`,
      label: ' Pay\u202ements\n\tteam ',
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
        label: 'Payments team',
        name: 'Set 1 · Payments team',
        kind: 'servicenow',
        origin: 'page',
        status: 'expanding',
        active: true,
        createdAt: null,
        finishedAt: null,
        input: { avits: 2, sctasks: 1, issts: 1 },
        preview: [TASK, avit(1), avit(2)],
        total: null,
        done: 0,
        results: { closed: 0, noted: 0, blocked: 0, error: 0, skipped: 0 },
        groups: { total: 2, done: 0 },
        shared: 0,
        execution: { maxConcurrency: 2 },
        model: 'Fixture model',
        error: null,
      },
    );
    assert.equal(
      seen.find(event => event.type === 'fp_run_start').label,
      'Payments team',
      'the start event carries the cleaned name',
    );
    const { send } = batch.live.get(id);
    send({ type: 'avit_batch_start', avits: [avit(1), avit(2), avit(3)] });
    assert.deepEqual(
      [updates().length, updates().at(-1).status, updates().at(-1).total],
      [2, 'running', 3],
    );
    const owner = { runId: 'other', name: 'Set 9' };
    send({ type: 'avit_item', avit: avit(1), stage: 'done', done: true, result: 'noted' });
    send({
      type: 'avit_item',
      avit: avit(2),
      stage: 'done',
      done: true,
      result: 'closed',
      sharedFrom: owner,
    });
    send({ type: 'avit_item', avit: avit(3), stage: 'triage', tool: 'read_file' });
    send({ type: 'sctask_item', sctask: TASK, stage: 'done', done: true, result: 'closed' });
    t.mock.timers.tick(249);
    assert.equal(updates().length, 2, 'progress waits for the interval');
    t.mock.timers.tick(1);
    assert.equal(updates().length, 3, 'one update for all of it');
    assert.deepEqual(
      [
        updates().at(-1).done,
        updates().at(-1).results,
        updates().at(-1).shared,
        updates().at(-1).groups,
      ],
      [2, { closed: 1, noted: 1, blocked: 0, error: 0, skipped: 0 }, 1, { total: 2, done: 1 }],
    );
    // A later final event for the same AVIT replaces its earlier one.
    send({ type: 'avit_item', avit: avit(2), stage: 'error', done: true, result: 'error' });
    t.mock.timers.tick(250);
    assert.deepEqual(
      [updates().at(-1).done, updates().at(-1).results, updates().at(-1).shared],
      [2, { closed: 0, noted: 1, blocked: 0, error: 1, skipped: 0 }, 0],
    );
    assert.equal(runs.cancel(id), true);
    assert.equal(updates().at(-1).status, 'stopping');
    await turn();
    const last = updates().at(-1);
    assert.deepEqual([last.status, last.active], ['cancelled', false]);
    assert.equal(typeof last.finishedAt, 'string');
    assert.equal(
      seen.filter(event => event.type === 'avit_run_update' && !event.run.active).length,
      1,
    );
    assert.deepEqual(runs.summary(id), last);

    const failing = runs.start({ avits: avit(4), origin: 'mcp' });
    batch.live
      .get(failing)
      .fail(Object.assign(new Error('Finish setup first'), { code: 'setup_incomplete' }));
    await turn();
    const failed = runs.summary(failing);
    assert.deepEqual(
      [failed.status, failed.error, failed.origin, failed.name],
      ['error', { message: 'Finish setup first', code: 'setup_incomplete' }, 'mcp', 'Set 2'],
    );
    assert.deepEqual(
      runs.list().map(summary => summary.runId),
      [failing, id],
      'newest first',
    );
    const error = seen.find(event => event.type === 'avit_batch_error');
    assert.deepEqual([error.runId, error.code], [failing, 'setup_incomplete']);
  });

  it('Scenario: Given finished sets past the count or event budget, when another finishes or one is dismissed, then the oldest finished go first and active sets stay', async () => {
    const batch = scriptedBatch();
    const runs = createAvitRuns(batch, { maxSets: 4, maxFinished: 2 });
    const seen = [];
    runs.watch(event => seen.push(event));
    const ids = [avit(1), avit(2), avit(3)].map(id => runs.start({ avits: id }));
    for (const id of ids) {
      batch.live.get(id).done(false);
      await turn();
    }
    assert.deepEqual(
      runs.list().map(summary => summary.runId),
      [ids[2], ids[1]],
    );
    assert.deepEqual(
      seen.filter(event => event.type === 'avit_run_removed'),
      [{ type: 'avit_run_removed', runId: ids[0] }],
    );
    assert.deepEqual(runs.attach(ids[0]), {
      runId: ids[0],
      active: false,
      events: [],
      missing: true,
    });
    const active = runs.start({ avits: avit(4) });
    assert.equal(runs.dismiss(active), false, 'an active set is never dismissed');
    assert.equal(runs.dismiss('unknown'), false);
    assert.equal(runs.dismiss(ids[1]), true);
    assert.equal(runs.dismiss(ids[1]), false);
    assert.deepEqual(seen.at(-1), { type: 'avit_run_removed', runId: ids[1] });
    assert.deepEqual(
      runs.list().map(summary => summary.runId),
      [active, ids[2]],
    );

    const tight = createAvitRuns(batch, { maxSets: 4, finishedEventBudget: 1 });
    const done = tight.start({ avits: avit(5) }),
      running = tight.start({ avits: avit(6) });
    batch.live.get(done).done(false);
    await turn();
    assert.deepEqual(
      tight.list().map(summary => summary.runId),
      [running],
      'a finished set past the event budget goes; the active one stays',
    );
    await Promise.all([runs.close(), tight.close()]);
  });

  it('Scenario: Given a long set started first, when it finishes after newer sets, then the sets that finished before it go first and it stays, dropping only stages when alone over the event budget', async () => {
    const batch = scriptedBatch();
    const runs = createAvitRuns(batch, { maxSets: 4, maxFinished: 2 });
    const seen = [];
    runs.watch(event => seen.push(event));
    const [long, early, later] = [avit(1), avit(2), avit(3)].map(id => runs.start({ avits: id }));
    for (const id of [early, later, long]) {
      batch.live.get(id).done(false);
      await turn();
    }
    assert.deepEqual(
      runs.list().map(summary => summary.runId),
      [later, long],
    );
    assert.deepEqual(
      seen.filter(event => event.type === 'avit_run_removed').map(event => event.runId),
      [early],
      'the set that finished first goes, not the one created first',
    );
    assert.equal(runs.attach(long).missing, undefined, 'its final result stays available');

    // Over the event budget: the long set alone holds more than the budget, so it keeps its outcomes and set events.
    const tight = createAvitRuns(batch, { maxSets: 4, finishedEventBudget: 6 });
    const big = tight.start({ avits: avit(4) }),
      small = [avit(5), avit(6)].map(id => tight.start({ avits: id }));
    for (let index = 0; index < 5; index++)
      batch.live.get(big).send({ type: 'avit_item', avit: avit(4), stage: `stage-${index}` });
    batch.live
      .get(big)
      .send({ type: 'avit_item', avit: avit(4), stage: 'done', done: true, result: 'closed' });
    for (const id of small) {
      batch.live.get(id).done(false);
      await turn();
    }
    batch.live.get(big).done(false);
    await turn();
    assert.deepEqual(
      tight.list().map(summary => summary.runId),
      [small[1], big],
      'the set that finished first goes until the rest fit',
    );
    assert.deepEqual(
      tight.attach(big).events.map(event => event.stage || event.type),
      ['fp_run_start', 'done', 'avit_batch_complete'],
    );
    await Promise.all([runs.close(), tight.close()]);
  });

  it('Scenario: Given running sets past the event budget they share, when more stages arrive, then no set keeps more stages, every final and set event is kept, and a finished set frees its share', async () => {
    const batch = scriptedBatch();
    const runs = createAvitRuns(batch, { maxSets: 4, activeEventBudget: 10 });
    const seen = [];
    runs.watch(event => seen.push(event));
    const big = runs.start({ avits: avit(1) }),
      small = runs.start({ avits: avit(2) });
    const stage = (id, number, name, extra = {}) =>
      batch.live.get(id).send({ type: 'avit_item', avit: number, stage: name, ...extra });
    // Two start events, then eight stages of one set reach the budget the two share.
    for (let index = 0; index < 12; index++) stage(big, avit(1), `stage-${index}`);
    stage(small, avit(2), 'fetching');
    batch.live.get(small).send({ type: 'avit_batch_start', avits: [avit(2)] });
    stage(small, avit(2), 'done', { done: true, result: 'closed' });
    const kept = id => runs.attach(id).events.map(event => event.stage || event.type);
    assert.deepEqual(
      kept(big),
      ['fp_run_start', ...Array.from({ length: 8 }, (_, index) => `stage-${index}`)],
      'past the shared budget a set keeps no more intermediate stages',
    );
    assert.deepEqual(
      kept(small),
      ['fp_run_start', 'avit_batch_start', 'done'],
      'the other set keeps its set events and final outcomes, never its stages',
    );
    const snapshot = runs.watch(() => {});
    assert.equal(
      snapshot.logs.reduce((sum, log) => sum + log.events.length, 0),
      12,
      'what a page replays on connect stays within the one budget (plus finals and set events)',
    );
    assert.equal(
      seen.filter(event => event.runId === small && event.stage === 'fetching').length,
      1,
      'pages watching still get every stage live',
    );

    batch.live.get(big).done(false);
    await turn();
    const another = runs.start({ avits: avit(3) });
    stage(another, avit(3), 'fetching');
    assert.deepEqual(
      kept(another),
      ['fp_run_start', 'fetching'],
      'a finished set returns its share of the budget',
    );
    await runs.close();
  });

  it('Scenario: Given pages from before review sets, when they attach or stop without a runId, then they get the most recent set and stop only an unambiguous one', async () => {
    const batch = scriptedBatch();
    const runs = createAvitRuns(batch, { maxSets: 4 });
    assert.deepEqual(runs.attach(), { runId: null, active: false, events: [] });
    assert.equal(runs.cancel(), false);
    const one = runs.start({ avits: avit(1) });
    const followed = [];
    assert.equal(runs.attach(undefined, event => followed.push(event)).runId, one);
    const two = runs.start({ avits: avit(2) });
    assert.equal(runs.attach().runId, two, 'the most recent set');
    assert.equal(runs.cancel(), false, 'a Stop without a runId never guesses between two sets');
    batch.live.get(two).done(false);
    await turn();
    assert.deepEqual([runs.attach().runId, runs.attach().active], [two, false]);
    assert.equal(runs.cancel(), true, 'the only active set');
    await turn();
    assert.equal(runs.summary(one).status, 'cancelled');
    assert.ok(followed.length > 0 && followed.every(event => event.runId === one));
    assert.equal(followed.at(-1).type, 'avit_batch_complete');
    // A page that both watches and attached to a set gets each of its events once.
    const both = [];
    const listener = event => both.push(event);
    runs.watch(listener);
    const three = runs.start({ avits: avit(3) });
    runs.attach(three, listener);
    batch.live.get(three).send({ type: 'avit_item', avit: avit(3), stage: 'fetching' });
    assert.equal(both.filter(event => event.stage === 'fetching').length, 1);
    runs.detach(listener);
    batch.live.get(three).send({ type: 'avit_item', avit: avit(3), stage: 'checkout' });
    assert.equal(
      both.some(event => event.stage === 'checkout'),
      false,
      'detach ends both',
    );
    await runs.close();
  });

  it('Scenario: Given sets cleaning up after a Stop, when the Workbench closes, then close waits for every set and later starts are refused', async t => {
    const cleanups = [];
    const f = sets(t, {
      model: (_id, args) => abortable(hold.promise, args.signal),
      cleanup: async () => {
        const gate = f.gate();
        cleanups.push(gate);
        await gate.promise;
      },
    });
    const hold = f.gate();
    const one = f.start([avit(1)]),
      two = f.start([avit(2)]);
    await f.event(event => event.runId === one && event.stage === 'triage');
    await f.event(event => event.runId === two && event.stage === 'triage');
    let settled = false;
    const closing = f.runs.close().then(() => {
      settled = true;
    });
    await bounded(
      (async () => {
        while (cleanups.length < 2) await turn();
      })(),
    );
    cleanups[0].release();
    await turn();
    assert.equal(settled, false, 'one set is still cleaning up');
    cleanups[1].release();
    await bounded(closing);
    assert.equal(f.runs.activeCount, 0);
    assert.deepEqual(
      [f.runs.summary(one).status, f.runs.summary(two).status],
      ['cancelled', 'cancelled'],
    );
    assert.throws(() => f.start([avit(3)]), { status: 503 });
  });
});

describe('Feature: pages and MCP clients address review sets by runId', () => {
  const open = async origin => {
    const socket = new WebSocket(origin.replace('http:', 'ws:'), { origin });
    socket.seen = [];
    socket.on('message', raw => socket.seen.push(JSON.parse(raw)));
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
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

  it('Scenario: Given a page that watches every set, when sets start, finish and are dismissed, then it gets the snapshot, each event once with its runId, and the lifecycle', async t => {
    const f = fixture(t, {
      model: async (id, args) => {
        if (id === avit(1)) await abortable(hold.promise, args.signal);
      },
    });
    const hold = f.gate();
    const { createWorkbench } = require('../server.js');
    const workbench = createWorkbench({
      storageDir: f.directory,
      runProvider: f.override,
      integrations: {
        ...f.integrations,
        convertToPdf: async (_md, docx) => fs.writeFileSync(docx, 'Synthetic Word artifact'),
      },
    });
    await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
    const origin = 'http://127.0.0.1:' + workbench.server.address().port;
    const watcher = await open(origin),
      starter = await open(origin);
    try {
      watcher.send(JSON.stringify({ action: 'avit_runs_attach' }));
      const listed = await next(watcher, event => event.type === 'avit_runs');
      // The instance id tells a page a restarted Workbench (a new id) from the same one.
      assert.match(listed.instance, /^[0-9a-f-]{36}$/);
      assert.deepEqual(listed, {
        type: 'avit_runs',
        runs: [],
        limits: { sets: 4, slots: 8 },
        instance: listed.instance,
      });
      starter.send(
        JSON.stringify({
          action: 'run_avit_batch',
          ...f.message,
          avits: avit(1),
          requestId: 'start-1',
          label: 'Payments',
        }),
      );
      const created = await next(starter, event => event.type === 'avit_run_created');
      assert.deepEqual(created, {
        type: 'avit_run_created',
        requestId: 'start-1',
        runId: created.runId,
      });
      const update = await next(watcher, event => event.type === 'avit_run_update');
      assert.deepEqual(
        [update.run.runId, update.run.name, update.run.status],
        [created.runId, 'Set 1 · Payments', 'running'],
      );
      const start = await next(watcher, event => event.type === 'fp_run_start');
      assert.deepEqual(
        [start.runId, start.seq, start.label, start.origin],
        [created.runId, 1, 'Payments', 'page'],
      );
      await next(watcher, event => event.avit === avit(1) && event.stage === 'triage');
      assert.ok(
        watcher.seen.filter(event => event.avit).every(event => event.runId === created.runId),
      );

      const mark = watcher.seen.length;
      watcher.send(JSON.stringify({ action: 'avit_runs_attach' }));
      const again = await next(watcher, event => event.type === 'avit_runs', mark);
      assert.deepEqual(
        again.runs.map(summary => summary.runId),
        [created.runId],
      );
      assert.equal(again.instance, listed.instance, 'the same Workbench lists with the same id');
      const replay = await next(watcher, event => event.type === 'avit_batch_replay', mark);
      assert.deepEqual(
        [replay.runId, replay.active, replay.events[0].type],
        [created.runId, true, 'fp_run_start'],
      );
      watcher.send(
        JSON.stringify({ action: 'run_avit_batch', avits: 'BAD', requestId: 'start-2' }),
      );
      const refused = await next(watcher, event => event.type === 'avit_batch_error');
      assert.equal(refused.requestId, 'start-2');
      assert.match(refused.message, /^Not an AVIT/);
      assert.equal(refused.runId, undefined);

      watcher.send(
        JSON.stringify({
          action: 'run_avit_batch',
          ...f.message,
          avits: avit(2),
          requestId: 'start-3',
        }),
      );
      const own = await next(
        watcher,
        event => event.type === 'avit_run_created' && event.requestId === 'start-3',
      );
      await next(
        watcher,
        event => event.type === 'avit_batch_complete' && event.runId === own.runId,
      );
      hold.release();
      await next(
        watcher,
        event => event.type === 'avit_batch_complete' && event.runId === created.runId,
      );
      const finished = await next(
        watcher,
        event =>
          event.type === 'avit_run_update' &&
          event.run.runId === created.runId &&
          !event.run.active,
      );
      assert.equal(finished.run.status, 'complete');
      for (const runId of [created.runId, own.runId])
        for (const type of ['fp_run_start', 'avit_batch_complete'])
          assert.equal(
            watcher.seen.filter(event => event.type === type && event.runId === runId).length,
            1,
            `${type} of a set reaches a page that attached twice once`,
          );
      assert.ok(
        starter.seen.some(event => event.type === 'avit_batch_complete'),
        'the starting page follows its own set',
      );
      assert.equal(
        starter.seen.some(event => event.runId === own.runId),
        false,
        'and only that set',
      );
      watcher.send(JSON.stringify({ action: 'avit_run_dismiss', runId: created.runId }));
      assert.deepEqual(await next(watcher, event => event.type === 'avit_run_removed'), {
        type: 'avit_run_removed',
        runId: created.runId,
      });
      assert.deepEqual(await next(watcher, event => event.type === 'avit_run_dismiss_ack'), {
        type: 'avit_run_dismiss_ack',
        runId: created.runId,
        accepted: true,
      });
      assert.deepEqual(
        workbench.reviewSets.list().map(summary => summary.runId),
        [own.runId],
      );
      assert.equal(workbench.reviewSets.activeCount, 0);
    } finally {
      hold.release();
      watcher.terminate();
      starter.terminate();
      await workbench.close();
    }
  });

  it('Scenario: Given running sets, when an MCP client lists, polls and stops one by runId, then only that set is addressed', async t => {
    const f = sets(t, { model: (_id, args) => abortable(hold.promise, args.signal) });
    const hold = f.gate();
    const one = f.start([avit(1)]),
      two = f.start([avit(2)]);
    const server = createMcpServer({
      store: { sessions: new Map() },
      intelligence: { overview: () => ({ findings: [] }) },
      reports: { metadata: value => value, read: () => ({ findings: [] }) },
      avitRuns: f.runs,
    });
    const client = new Client({ name: 'review-sets', version: '1' });
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    t.after(async () => {
      await client.close();
      await server.close();
    });
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    const call = async (name, args) => {
      const response = await client.callTool({ name, arguments: args });
      return response.isError
        ? { error: response.content[0].text }
        : JSON.parse(response.content[0].text);
    };
    const listed = await call('list_avit_reviews', {});
    assert.deepEqual(
      listed.items.map(summary => summary.runId),
      [two, one],
    );
    assert.deepEqual(
      [listed.total, listed.nextOffset, listed.limits],
      [2, null, { sets: 4, slots: 8 }],
    );
    const polled = await call('get_avit_review', { runId: one });
    assert.deepEqual(
      [polled.runId, polled.active, polled.items[0].type],
      [one, true, 'fp_run_start'],
    );
    assert.match((await call('get_avit_review', { runId: 'unknown' })).error, /not found/);
    assert.match(
      (await call('cancel_avit_review', { runId: 'unknown', confirm: true })).error,
      /not found/,
    );
    assert.deepEqual(await call('cancel_avit_review', { runId: one, confirm: true }), {
      accepted: true,
    });
    assert.equal((await f.finished(one)).status, 'cancelled');
    assert.equal(f.runs.summary(two).active, true);
    assert.deepEqual(await call('cancel_avit_review', { runId: one, confirm: true }), {
      accepted: false,
    });
    const { runId } = await call('start_avit_review', {
      references: avit(3),
      label: 'From a client',
      provider: 'lmstudio',
      model: 'fixture',
      options: { servicenow: f.message.servicenow },
      confirmWriteback: true,
      confirm: true,
    });
    assert.deepEqual(
      [f.runs.summary(runId).origin, f.runs.summary(runId).name],
      ['mcp', 'Set 3 · From a client'],
    );
    // A label is taken as a page's is: 80 visible characters with spaces around them and a
    // character that shows as nothing (84 in all) are 80 once made safe to show, not too long.
    const visible = 'A'.repeat(80);
    const { runId: labelled } = await call('start_avit_review', {
      references: avit(4),
      label: `  ${visible}\u200b `,
      provider: 'lmstudio',
      model: 'fixture',
      options: { servicenow: f.message.servicenow },
      confirmWriteback: true,
      confirm: true,
    });
    assert.equal(f.runs.summary(labelled).name, `Set 4 · ${visible}`);
    hold.release();
    await Promise.all([f.finished(two), f.finished(runId), f.finished(labelled)]);
  });
});
