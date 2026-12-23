'use strict';

/**
 * Feature: a kept review's ServiceNow update is retried by the Workbench's ServiceNow review sets (avit-runs.cjs),
 * one retry at a time, beside any running sets. Every page that watches the sets follows it (avit_writeback_started,
 * its steps, then avit_writeback_done or avit_writeback_error), and its steps join the log of the set whose own
 * final event kept the review, as that set's events.
 *
 * Most scenarios drive createAvitRuns over a fake batch whose sets and retries wait on gates the test releases; the
 * last ones drive the real batch (helpers/avit-review-fixture.cjs) from a kept review to a completed retry, with the
 * record claims and update lane every set shares.
 */
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  ID,
  OTHER,
  isolateEnvironment,
  avitReviewFixture: fixture,
} = require('./helpers/avit-review-fixture.cjs');

isolateEnvironment(after);

const { createAvitRuns } = require('../lib/avit-runs.cjs');
const { HttpError } = require('../lib/http.cjs');
const { createWorkScope } = require('../lib/work-scope.cjs');
const { WRITE_BACK_INCOMPLETE } = require('../lib/avit-review.cjs');

const KEPT = '11111111-1111-4111-8111-111111111111';
const SECOND = '22222222-2222-4222-8222-222222222222';
const EXPIRES = '2026-12-25T09:00:00.000Z';
const DETAIL = 'Report attached to the AVIT in ServiceNow (not kept locally)';
const RETRY_TYPES = ['avit_writeback_started', 'avit_item', 'avit_item', 'avit_writeback_done'];

function gate() {
  let release;
  const promise = new Promise(resolve => {
    release = resolve;
  });
  return { promise, release };
}

/** Waits, a turn of the event loop at a time, until a condition holds; fails instead of hanging. */
async function until(predicate, ms = 5000) {
  const deadline = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error('The runner did not reach the expected state');
    await new Promise(resolve => setImmediate(resolve));
  }
}

const refused = (status, code) => error => {
  assert.ok(error instanceof HttpError, String(error));
  assert.equal(error.status, status);
  assert.equal(error.code, code);
  return true;
};

/**
 * The batch avit-runs.cjs drives: run() and retryWriteback() wait for their gates (a set also stops on its signal,
 * a retry on its own); keptReview(), prepareRetry() and discardWriteback() refuse an id that is not kept, as
 * avit-batch.cjs does, and prepareRetry() refuses a message whose instance is 'other'. A set's AVIT ends with the
 * kept review `keeps` (KEPT unless changed; null for a set that updated ServiceNow).
 */
function fakeBatch() {
  const kept = new Map([
    [KEPT, { id: KEPT, avit: ID, mdPath: '/kept/report.md', pdfPath: '/kept/report.pdf' }],
    [SECOND, { id: SECOND, avit: OTHER, mdPath: '/kept/2.md', pdfPath: '/kept/2.pdf' }],
  ]);
  const batch = {
    kept,
    runGate: gate(),
    retryGate: gate(),
    retryFailure: null,
    keeps: KEPT,
    calls: { run: [], prepare: [], retry: [], discard: [] },
    async run(message, send, controller) {
      batch.calls.run.push(message);
      const avits = String(message.avits).split(' ');
      send({ type: 'avit_batch_start', at: new Date().toISOString(), avits });
      await Promise.race([
        batch.runGate.promise,
        new Promise(resolve => controller.signal.addEventListener('abort', resolve)),
      ]);
      for (const avit of avits)
        send(
          avit === ID && batch.keeps
            ? {
                type: 'avit_item',
                avit,
                stage: 'error',
                detail: 'Kept',
                done: true,
                result: 'error',
                writeback: { id: batch.keeps, expiresAt: EXPIRES },
              }
            : {
                type: 'avit_item',
                avit,
                stage: 'done',
                detail: DETAIL,
                done: true,
                result: 'closed',
              },
        );
      send({ type: 'avit_batch_complete', cancelled: controller.signal.aborted });
    },
    keptReview(id) {
      const entry = kept.get(id);
      if (!entry)
        throw Object.assign(new HttpError('This kept review is no longer available.', 404), {
          code: 'writeback_missing',
        });
      return entry;
    },
    keptReviews: () => [...kept.values()].map(({ id, avit }) => ({ id, avit })),
    prepareRetry(message, owner) {
      const entry = batch.keptReview(message?.id);
      batch.calls.prepare.push({ message, owner });
      if (message.servicenow?.instance === 'other')
        throw Object.assign(new HttpError('This review was kept for another instance.', 409), {
          code: 'instance_mismatch',
        });
      return { entry, env: {}, profile: [] };
    },
    async retryWriteback(prepared, send, { signal }) {
      const { entry } = prepared;
      batch.calls.retry.push({ prepared, signal });
      const step = (stage, extra = {}) =>
        send({ type: 'avit_item', avit: entry.avit, stage, writebackRetry: entry.id, ...extra });
      step('resolving', { detail: 'Retrying the ServiceNow update with the kept review.' });
      await batch.retryGate.promise;
      if (batch.retryFailure) throw batch.retryFailure;
      step('done', { detail: DETAIL, done: true, result: 'closed' });
      kept.delete(entry.id);
      return {
        id: entry.id,
        avit: entry.avit,
        kept: false,
        updated: true,
        stage: 'done',
        result: 'closed',
        detail: DETAIL,
      };
    },
    discardWriteback(id) {
      batch.keptReview(id);
      batch.calls.discard.push(id);
      kept.delete(id);
    },
  };
  return batch;
}

function subscriber() {
  const events = [];
  const listen = event => events.push(event);
  listen.events = events;
  listen.ended = () => events.some(event => /^avit_writeback_(done|error)$/.test(event.type));
  return listen;
}

/** A finished set of `avits`, so the runner has a set whose log a retry's steps may join. Returns its runId. */
async function finishedSet(runs, batch, avits = ID) {
  const runId = runs.start({ avits });
  batch.runGate.release();
  await until(() => !runs.summary(runId).active);
  batch.runGate = gate();
  return runId;
}

describe('Feature: one ServiceNow update retry at a time, beside running sets', () => {
  it('Scenario: Given a set in progress, when a retry is asked for, then it runs beside the set, and a set can start while it runs', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const running = runs.start({ avits: OTHER });
    const listen = subscriber();
    assert.equal(runs.retryWriteback({ id: KEPT }, listen), KEPT);
    assert.equal(runs.retrying, KEPT);
    const another = runs.start({ avits: OTHER });
    assert.notEqual(another, running);
    assert.equal(runs.activeCount, 2);
    batch.retryGate.release();
    await until(listen.ended);
    assert.equal(listen.events.at(-1).type, 'avit_writeback_done');
    assert.equal(runs.summary(running).active, true);
    batch.runGate.release();
    await until(() => !runs.active);
    assert.equal(runs.retrying, null);
  });

  it('Scenario: Given a retry in progress, when another retry is asked for, then it is refused as retry_active', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    runs.retryWriteback({ id: KEPT }, () => {});
    assert.throws(
      () => runs.retryWriteback({ id: SECOND }, () => {}),
      refused(409, 'retry_active'),
    );
    assert.equal(batch.calls.prepare.length, 1);
    batch.retryGate.release();
    await until(() => runs.retrying === null);
  });

  it('Scenario: Given a retry in progress, when its kept review is discarded, then that is refused, while another kept review can be discarded', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    runs.retryWriteback({ id: KEPT }, () => {});
    assert.throws(() => runs.discardWriteback(KEPT, () => {}), refused(409, 'retry_active'));
    const page = subscriber();
    runs.discardWriteback(SECOND, page);
    assert.deepEqual(batch.calls.discard, [SECOND]);
    assert.deepEqual(
      page.events.map(event => [event.type, event.id]),
      [['avit_writeback_discarded', SECOND]],
    );
    batch.retryGate.release();
    await until(() => runs.retrying === null);
  });

  it('Scenario: Given a retry, when it runs and ends, then active and retrying follow it', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    assert.equal(runs.active, false);
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    assert.equal(runs.active, true);
    assert.equal(runs.activeCount, 0, 'a retry is not a review set');
    assert.equal(runs.retrying, KEPT);
    batch.retryGate.release();
    await until(listen.ended);
    assert.equal(runs.active, false);
    assert.equal(runs.retrying, null);
  });

  it('Scenario: Given an id that is not kept, when a retry is asked for, then it is refused as missing before anything starts or reaches other pages', () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const watcher = subscriber();
    runs.watch(watcher);
    for (const id of ['33333333-3333-4333-8333-333333333333', undefined, 7])
      assert.throws(() => runs.retryWriteback({ id }, () => {}), refused(404, 'writeback_missing'));
    assert.equal(runs.retrying, null);
    assert.deepEqual(batch.calls.retry, []);
    assert.deepEqual(watcher.events, []);
  });

  it('Scenario: Given ServiceNow is set to another instance, when a retry is asked for, then it is refused as instance_mismatch before anything starts or reaches other pages', () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const watcher = subscriber();
    runs.watch(watcher);
    assert.throws(
      () => runs.retryWriteback({ id: KEPT, servicenow: { instance: 'other' } }, () => {}),
      refused(409, 'instance_mismatch'),
    );
    assert.equal(runs.retrying, null);
    assert.deepEqual(batch.calls.retry, []);
    assert.deepEqual(watcher.events, []);
  });
});

describe('Feature: a retry belongs to the organization its review was kept for', () => {
  const ACME = { project: 'project-1', githubId: '1', org: 'org_acme' };
  const BETA = { ...ACME, org: 'org_beta' };

  /** A kept review of Acme, with Acme open; at.now is what is open, at.refused what a start is refused with. */
  function kept() {
    const at = { now: ACME, refused: null, ended: false };
    const work = createWorkScope({
      current: () => at.now,
      start: named => {
        if (at.refused) throw at.refused;
        assert.equal(named, 'org_acme');
        return at.now;
      },
      endsWork: () => at.ended,
    });
    const batch = fakeBatch();
    batch.kept.get(KEPT).organization = ACME;
    const runs = createAvitRuns(batch, { work, slots: 2 });
    const retry = listen => runs.retryWriteback({ id: KEPT, organization: 'org_acme' }, listen);
    return { at, work, batch, runs, retry };
  }

  it('Scenario: Given work may not start in Acme, when a retry is asked for, then it is refused before it is prepared', () => {
    const { at, batch, runs, retry } = kept();
    at.refused = new HttpError('Acme is suspended', 409);
    assert.throws(() => retry(() => {}), at.refused);
    assert.deepEqual([batch.calls.prepare, runs.retrying], [[], null]);
  });

  it('Scenario: Given a retry of Acme, when Beta opens while it runs, then no page there hears of it or sees it; back in Acme it is seen', async () => {
    const { at, batch, runs, retry } = kept();
    const [asked, watching] = [subscriber(), subscriber()];
    runs.watch(watching);
    retry(asked);
    assert.equal(runs.retrying, KEPT);
    assert.deepEqual([asked.events.length, watching.events.length], [2, 2]);
    at.now = BETA;
    assert.equal(runs.retrying, null);
    batch.retryGate.release();
    await until(() => !runs.active);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual([asked.events.length, watching.events.length], [2, 2]);
  });

  it('Scenario: Given a retry of Acme that waits, when the role in Acme ends, then it is stopped', async () => {
    const { at, work, batch, retry } = kept();
    retry(() => {});
    const { signal } = batch.calls.retry[0];
    work.stopEnded();
    assert.equal(signal.aborted, false);
    at.ended = true;
    work.stopEnded();
    assert.equal(signal.aborted, true);
    batch.retryGate.release();
  });
});

describe('Feature: a retry reports its steps and its end', () => {
  it('Scenario: Given a retry, when it ends, then the subscriber gets its steps and then avit_writeback_done last', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    batch.retryGate.release();
    await until(listen.ended);
    assert.deepEqual(
      listen.events.map(event => event.type),
      RETRY_TYPES,
    );
    const [started, , , done] = listen.events;
    assert.deepEqual(started, {
      type: 'avit_writeback_started',
      at: started.at,
      id: KEPT,
      avit: ID,
    });
    assert.deepEqual(done, {
      at: done.at,
      type: 'avit_writeback_done',
      id: KEPT,
      avit: ID,
      kept: false,
      updated: true,
      stage: 'done',
      result: 'closed',
      detail: DETAIL,
      outcomeUnknown: false,
    });
  });

  it('Scenario: Given a retry, when avit-runs.retryWriteback returns, then the started event has already reached the subscriber', () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    assert.equal(listen.events[0].type, 'avit_writeback_started');
    batch.retryGate.release();
  });

  it('Scenario: Given a retry that throws, when it ends, then the subscriber gets avit_writeback_error and another retry may start', async () => {
    const batch = fakeBatch();
    batch.retryFailure = Object.assign(new Error('The kept report could not be read'), {
      code: 'EACCES',
    });
    const runs = createAvitRuns(batch);
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    batch.retryGate.release();
    await until(listen.ended);
    const error = listen.events.at(-1);
    assert.deepEqual(error, {
      at: error.at,
      type: 'avit_writeback_error',
      id: KEPT,
      avit: ID,
      code: 'EACCES',
      message: 'The kept report could not be read',
    });
    assert.equal(runs.retrying, null);
    batch.retryFailure = null;
    assert.equal(
      runs.retryWriteback({ id: KEPT }, () => {}),
      KEPT,
    );
  });

  it('Scenario: Given a subscriber that throws, when the retry runs, then the retry still finishes', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    runs.retryWriteback({ id: KEPT }, () => {
      throw new Error('closed page');
    });
    batch.retryGate.release();
    await until(() => runs.retrying === null);
    assert.equal(batch.kept.has(KEPT), false);
  });
});

describe('Feature: a retry joins the log of the set that kept the review', () => {
  it('Scenario: Given the finished set that kept the review, when its retry ends, then the steps join that set’s log with its runId, its counts follow the result, and the retry holds the AVIT under its name', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const runId = await finishedSet(runs, batch);
    assert.deepEqual(runs.summary(runId).results, {
      closed: 0,
      noted: 0,
      blocked: 0,
      error: 1,
      skipped: 0,
    });
    const before = runs.attach(runId);
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    assert.deepEqual(batch.calls.prepare[0].owner, {
      runId,
      name: 'the ServiceNow update retry of Set 1',
    });
    batch.retryGate.release();
    await until(listen.ended);
    const replay = runs.attach(runId);
    assert.equal(replay.active, false);
    assert.deepEqual(replay.events.slice(0, before.events.length), before.events);
    const added = replay.events.slice(before.events.length);
    const timeless = ({ at: _at, ...event }) => event;
    assert.deepEqual(
      added.map(timeless),
      listen.events.filter(event => event.type === 'avit_item').map(timeless),
    );
    assert.equal(added.length, 2);
    assert.ok(added.every(event => event.writebackRetry === KEPT && event.runId === runId));
    assert.equal(
      replay.events.some(event => /^avit_writeback_/.test(event.type)),
      false,
    );
    const summary = runs.summary(runId);
    assert.equal(summary.done, 1);
    assert.deepEqual(summary.results, { closed: 1, noted: 0, blocked: 0, error: 0, skipped: 0 });
  });

  it('Scenario: Given a page watching the sets, when the set that kept the review is updated by its retry, then the page gets each step once, with the set’s runId, and the set’s new counts', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const runId = await finishedSet(runs, batch);
    const page = subscriber();
    runs.watch(page);
    runs.retryWriteback({ id: KEPT }, page);
    batch.retryGate.release();
    await until(page.ended);
    await until(() => page.events.some(event => event.type === 'avit_run_update'));
    assert.deepEqual(
      page.events
        .filter(event => event.type !== 'avit_run_update')
        .map(event => [event.type, event.runId]),
      [
        ['avit_writeback_started', undefined],
        ['avit_item', runId],
        ['avit_item', runId],
        ['avit_writeback_done', undefined],
      ],
    );
    const update = page.events.findLast(event => event.type === 'avit_run_update');
    assert.equal(update.run.runId, runId);
    assert.equal(update.run.results.closed, 1);
  });

  it('Scenario: Given a set that kept the review and is still running, when the review is retried, then the steps join that running set’s log', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const runId = runs.start({ avits: `${ID} ${OTHER}` });
    // The set's first record kept the review; it is still reviewing the next.
    batch.run = async (_message, send, controller) => {
      send({ type: 'avit_batch_start', avits: [ID, OTHER] });
      send({
        type: 'avit_item',
        avit: ID,
        stage: 'error',
        detail: 'Kept',
        done: true,
        result: 'error',
        writeback: { id: KEPT, expiresAt: EXPIRES },
      });
      await new Promise(resolve => controller.signal.addEventListener('abort', resolve));
    };
    const live = runs.start({ avits: `${ID} ${OTHER}` });
    await until(() => runs.attach(live).events.some(event => event.writeback));
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    batch.retryGate.release();
    await until(listen.ended);
    assert.equal(runs.summary(live).active, true);
    assert.equal(runs.attach(live).events.filter(event => event.writebackRetry === KEPT).length, 2);
    assert.equal(
      runs.attach(runId).events.some(event => event.writebackRetry),
      false,
    );
    runs.cancel(live);
    batch.runGate.release();
    await until(() => !runs.active);
  });

  it('Scenario: Given a finished set that did not keep the review, when its retry ends, then the set’s log is untouched and the retry holds the AVIT under no set’s name', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const runId = await finishedSet(runs, batch);
    const before = runs.attach(runId);
    const listen = subscriber();
    runs.retryWriteback({ id: SECOND }, listen);
    assert.deepEqual(batch.calls.prepare[0].owner, { runId: null });
    batch.retryGate.release();
    await until(listen.ended);
    assert.equal(listen.events.length, 4);
    assert.ok(listen.events.every(event => event.runId === undefined));
    assert.deepEqual(runs.attach(runId), before);
  });

  it('Scenario: Given a newer set that reviewed the same AVIT, when the earlier set’s kept review is retried, then only the earlier set’s log takes the steps', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const earlier = await finishedSet(runs, batch);
    batch.keeps = null;
    const newer = await finishedSet(runs, batch);
    const before = runs.attach(newer);
    assert.ok(before.events.some(event => event.avit === ID && event.done && !event.writeback));
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    assert.equal(batch.calls.prepare[0].owner.runId, earlier);
    batch.retryGate.release();
    await until(listen.ended);
    assert.equal(listen.events.at(-1).type, 'avit_writeback_done');
    assert.deepEqual(runs.attach(newer), before);
    assert.equal(
      runs.attach(earlier).events.filter(event => event.writebackRetry === KEPT).length,
      2,
    );
  });

  it('Scenario: Given the set that kept the review is dismissed during its retry, when the retry goes on, then its later steps reach the pages without a runId', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const runId = await finishedSet(runs, batch);
    const page = subscriber();
    runs.watch(page);
    runs.retryWriteback({ id: KEPT }, page);
    assert.equal(runs.dismiss(runId), true);
    batch.retryGate.release();
    await until(page.ended);
    assert.deepEqual(
      page.events
        .filter(event => event.type === 'avit_item')
        .map(event => [event.stage, event.runId]),
      [
        ['resolving', runId],
        ['done', undefined],
      ],
    );
  });

  it('Scenario: Given no set yet, when a retry ends, then its events reach the subscriber and no set is listed', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    batch.retryGate.release();
    await until(listen.ended);
    assert.equal(listen.events.length, 4);
    assert.deepEqual(runs.list(), []);
  });
});

describe('Feature: every page watching the sets follows a retry', () => {
  it('Scenario: Given a watching page that did not ask for the retry, when another page retries, then both get the started event, the steps and the done event', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const watcher = subscriber();
    runs.watch(watcher);
    const requester = subscriber();
    runs.retryWriteback({ id: KEPT }, requester);
    batch.retryGate.release();
    await until(watcher.ended);
    assert.deepEqual(
      watcher.events.map(event => event.type),
      RETRY_TYPES,
    );
    assert.deepEqual(watcher.events, requester.events);
  });

  it('Scenario: Given the requesting page also watches, when it retries a review a set kept, then it gets each event once', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    await finishedSet(runs, batch);
    const page = subscriber();
    runs.watch(page);
    runs.watch(page);
    runs.retryWriteback({ id: KEPT }, page);
    batch.retryGate.release();
    await until(page.ended);
    assert.deepEqual(
      page.events.map(event => event.type).filter(type => type !== 'avit_run_update'),
      RETRY_TYPES,
    );
  });

  it('Scenario: Given a page that detached, when a retry runs, then it gets nothing, and a page that watches mid-retry gets the rest', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const gone = subscriber();
    runs.watch(gone);
    runs.detach(gone);
    runs.retryWriteback({ id: KEPT }, () => {});
    const late = subscriber();
    runs.watch(late);
    batch.retryGate.release();
    await until(late.ended);
    assert.deepEqual(gone.events, []);
    assert.deepEqual(
      late.events.map(event => event.type),
      ['avit_item', 'avit_writeback_done'],
    );
  });

  it('Scenario: Given a watching page that throws, when a retry runs, then the other pages still get every event', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    runs.watch(() => {
      throw new Error('closed page');
    });
    const watcher = subscriber();
    runs.watch(watcher);
    runs.retryWriteback({ id: KEPT }, null);
    batch.retryGate.release();
    await until(watcher.ended);
    assert.equal(watcher.events.length, 4);
  });

  it('Scenario: Given a watching page, when a retry throws, then it gets avit_writeback_error', async () => {
    const batch = fakeBatch();
    batch.retryFailure = Object.assign(new Error('The kept report could not be read'), {
      code: 'EACCES',
    });
    const runs = createAvitRuns(batch);
    const watcher = subscriber();
    runs.watch(watcher);
    runs.retryWriteback({ id: KEPT }, () => {});
    batch.retryGate.release();
    await until(watcher.ended);
    assert.deepEqual(
      watcher.events.map(event => [event.type, event.id, event.code]),
      [
        ['avit_writeback_started', KEPT, undefined],
        ['avit_item', undefined, undefined],
        ['avit_writeback_error', KEPT, 'EACCES'],
      ],
    );
  });

  it('Scenario: Given a page that only attached to one set, when a retry runs, then only the asking page hears it', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const runId = runs.start({ avits: OTHER });
    const attached = subscriber();
    runs.attach(runId, attached);
    const requester = subscriber();
    runs.retryWriteback({ id: KEPT }, requester);
    batch.retryGate.release();
    await until(requester.ended);
    assert.equal(
      attached.events.some(event => /^avit_writeback_/.test(event.type) || event.writebackRetry),
      false,
    );
    batch.runGate.release();
    await until(() => !runs.active);
  });
});

describe('Feature: closing the Workbench ends a retry', () => {
  it('Scenario: Given a retry in progress, when the Workbench closes, then the retry’s signal is aborted, close waits for it and later retries and sets are refused', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    const listen = subscriber();
    runs.retryWriteback({ id: KEPT }, listen);
    const { signal } = batch.calls.retry[0];
    let settled = false;
    const closing = runs.close().then(() => {
      settled = true;
    });
    assert.equal(signal.aborted, true);
    for (let turn = 0; turn < 5; turn++) await new Promise(resolve => setImmediate(resolve));
    assert.equal(settled, false);
    assert.throws(() => runs.retryWriteback({ id: SECOND }, () => {}), refused(503, undefined));
    batch.retryGate.release();
    await closing;
    assert.equal(settled, true);
    assert.equal(listen.events.at(-1).type, 'avit_writeback_done');
    assert.throws(() => runs.start({ avits: ID }), refused(503, undefined));
  });

  it('Scenario: Given no retry, when only the retries are closed, then later retries are refused and nothing waits', async () => {
    const batch = fakeBatch();
    const runs = createAvitRuns(batch);
    await runs.closeRetries();
    assert.throws(() => runs.retryWriteback({ id: KEPT }, () => {}), refused(503, undefined));
    assert.deepEqual(batch.calls.prepare, []);
  });
});

describe('Feature: the real batch retries a kept review through the review sets', () => {
  const firstIncomplete = {
    cli: {
      resolve: [
        { code: WRITE_BACK_INCOMPLETE, stdout: '', stderr: 'ERROR: ServiceNow did not respond\n' },
      ],
    },
  };

  it('Scenario: Given a set whose update did not complete, when its kept review is retried, then the update completes, the kept review is gone, and the set’s log and counts show the retry', async t => {
    const f = fixture(t, firstIncomplete);
    const runs = createAvitRuns(f.batch);
    const page = subscriber();
    const runId = runs.start({ ...f.message, avits: ID }, page);
    await until(() => !runs.active);
    const kept = page.events.find(event => event.type === 'avit_item' && event.done);
    assert.equal(kept.stage, 'error');
    const { id } = kept.writeback;
    assert.deepEqual(
      runs.keptReviews().map(view => [view.id, view.lastError]),
      [[id, 'ServiceNow did not respond']],
    );
    assert.equal(runs.summary(runId).results.error, 1);
    const listen = subscriber();
    assert.equal(runs.retryWriteback({ ...f.message, id }, listen), id);
    assert.equal(runs.retrying, id);
    await until(listen.ended);
    const done = listen.events.at(-1);
    assert.deepEqual(done, {
      at: done.at,
      type: 'avit_writeback_done',
      id,
      avit: ID,
      kept: false,
      updated: true,
      stage: 'done',
      result: 'closed',
      detail: DETAIL,
      outcomeUnknown: false,
    });
    assert.deepEqual(runs.keptReviews(), []);
    assert.equal(f.command('resolve').length, 2);
    assert.equal(f.command('resolve')[1].args.includes('--checkout'), false);
    assert.ok(f.command('resolve')[1].args.includes('--unless-newer-report'));
    const replay = runs.attach(runId);
    const complete = replay.events.findIndex(event => event.type === 'avit_batch_complete');
    const retried = replay.events.slice(complete + 1);
    assert.ok(retried.length > 0);
    assert.ok(retried.every(event => event.type === 'avit_item' && event.writebackRetry === id));
    assert.equal(retried.at(-1).stage, 'done');
    assert.deepEqual(runs.summary(runId).results, {
      closed: 1,
      noted: 0,
      blocked: 0,
      error: 0,
      skipped: 0,
    });
    // A refused retry of the same review now reports it missing.
    assert.throws(
      () => runs.retryWriteback({ ...f.message, id }, () => {}),
      refused(404, 'writeback_missing'),
    );
  });

  it('Scenario: Given a set reviewing the kept review’s AVIT now, when the review is retried, then it is refused naming that set, and nothing is written', async t => {
    const hold = gate();
    const f = fixture(t, {
      ...firstIncomplete,
      onModel: () => (f.models.length > 1 ? hold.promise : undefined),
    });
    const runs = createAvitRuns(f.batch);
    runs.start({ ...f.message, avits: ID });
    await until(() => !runs.active);
    const [{ id }] = runs.keptReviews();
    const rerun = runs.start({ ...f.message, avits: ID });
    await until(() => f.models.length === 2);
    const before = f.command('resolve').length;
    assert.throws(
      () => runs.retryWriteback({ ...f.message, id }, () => {}),
      error => {
        refused(409, 'record_in_review_set')(error);
        assert.equal(
          error.message,
          `${ID} is being reviewed in Set 2. Retry this update once that set has finished with it; a newer review that reaches ServiceNow replaces the kept one.`,
        );
        return true;
      },
    );
    assert.equal(runs.retrying, null);
    assert.equal(f.command('resolve').length, before);
    runs.cancel(rerun);
    hold.release();
    await until(() => !runs.active);
  });

  it('Scenario: Given a retry holding an AVIT, when a running set reaches that AVIT, then it waits and shows the retry’s result without reviewing or updating it again', async t => {
    const resolving = gate();
    const f = fixture(t, {
      cli: {
        resolve: [
          {
            code: WRITE_BACK_INCOMPLETE,
            stdout: '',
            stderr: 'ERROR: ServiceNow did not respond\n',
          },
          async () => {
            await resolving.promise;
          },
        ],
      },
    });
    const runs = createAvitRuns(f.batch);
    const first = runs.start({ ...f.message, avits: ID });
    await until(() => !runs.active);
    const [{ id }] = runs.keptReviews();
    const listen = subscriber();
    runs.retryWriteback({ ...f.message, id }, listen);
    await until(() => f.command('resolve').length === 2);
    const page = subscriber();
    const second = runs.start({ ...f.message, avits: ID }, page);
    await until(() => page.events.some(event => event.avit === ID && event.stage === 'queued'));
    const waiting = page.events.find(event => event.avit === ID && event.waitingOn);
    assert.deepEqual(waiting.waitingOn, {
      runId: first,
      name: 'the ServiceNow update retry of Set 1',
    });
    resolving.release();
    await until(() => listen.ended() && !runs.active);
    const final = page.events.find(event => event.avit === ID && event.done);
    assert.equal(final.stage, 'done');
    assert.equal(final.result, 'closed');
    assert.equal(final.detail, `${DETAIL} · reviewed in the ServiceNow update retry of Set 1`);
    assert.deepEqual(final.sharedFrom, {
      runId: first,
      name: 'the ServiceNow update retry of Set 1',
    });
    assert.equal(f.models.length, 1, 'the set did not review the AVIT again');
    assert.equal(f.command('resolve').length, 2);
    assert.equal(runs.summary(second).shared, 1);
  });
});
