'use strict';

/**
 * Feature: a finished AVIT review whose ServiceNow update did not complete is kept, and only its write-back is
 * retried later, without a new review or a checkout, on the instance it was reviewed for and under the attachment
 * name of its first attempt. A newer review of the AVIT replaces it, and it is removed only once a retry updates
 * ServiceNow.
 *
 * Each scenario drives createAvitBatch with a scripted CLI and a stub model (helpers/avit-review-fixture.cjs).
 * Kept reviews live under the fixture store's directory (pending-writebacks.cjs), which the fixture removes.
 */
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const {
  ID,
  OTHER,
  INSTANCE,
  PROFILE,
  FP_RESOLVED,
  TP_RESOLVED,
  ok,
  option,
  isolateEnvironment,
  avitReviewFixture: fixture,
} = require('./helpers/avit-review-fixture.cjs');

isolateEnvironment(after);

const { KEPT_NOTE, WRITE_BACK_INCOMPLETE } = require('../lib/avit-review.cjs');
const { createAvitBatch } = require('../lib/avit-batch.cjs');
const { createPendingWritebacks, RETENTION_DAYS } = require('../lib/pending-writebacks.cjs');
const { createStore } = require('../lib/store.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');

const CLEAN = { works: true, sessions: 0, reports: 0 };
const DAY = 24 * 60 * 60 * 1000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ATTACHMENT = /^AVIT0000001-threatlint-fp-review-\d{8}T\d{12}Z\.pdf$/;
const DONE = 'Report attached to the AVIT in ServiceNow (not kept locally)';
const TIMEOUT = 'AVIT0000001 was not changed: ServiceNow did not respond within 60 seconds';
const NOT_CONFIRMED =
  'The report is attached to AVIT0000001, but the closure was not confirmed: ServiceNow did not respond';
const FIX_PR_NOT_OPENED =
  'The fix PR was not opened: the reviewed checkout is deleted after each review. Review the AVIT again to propose a fix.';
const incomplete = (message = TIMEOUT, stdout = '') => ({
  code: WRITE_BACK_INCOMPLETE,
  stdout,
  stderr: `ERROR: ${message}\n`,
});
const failed = (stderr, code = 1) => ({ code, stdout: '', stderr });
const stampOf = name => /-(\d{8}T\d{12})Z\.pdf$/.exec(name)[1];
const MAY_BE_APPLIED =
  'ServiceNow may or may not have applied this PATCH; check the record before retrying.';
const TRACEBACK =
  'Traceback (most recent call last):\n  File "avit_resolve.py", line 700, in cmd_resolve\nKeyError: \'sys_id\'\n';
const REPLACES = `This review replaces the earlier kept review of ${ID}; that one will not be retried.`;
const NEWER =
  'A newer Threatlint report (AVIT0000001-threatlint-fp-review-20261211T090000000000Z.pdf) is already on AVIT0000001, so this kept review was not written. Discard it, or review the AVIT again.';
const RETRY_RESOLVING =
  'Retrying the ServiceNow update with the kept review. Attaching the report, closing the AVIT, and tuning Semgrep';

function terminal(f, id = ID) {
  const done = f.final(id);
  assert.ok(done, JSON.stringify(f.items(id)));
  return done;
}

function gate() {
  let release;
  const promise = new Promise(resolve => {
    release = resolve;
  });
  return { promise, release };
}

/** Waits, a turn of the event loop at a time, until the fixture reaches a state; fails instead of hanging. */
async function until(predicate, ms = 5000) {
  const deadline = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error('The fixture did not reach the expected state');
    await new Promise(resolve => setImmediate(resolve));
  }
}

/**
 * One reviewed AVIT whose first resolve answers `first` (by default exit 6), so its review is kept. `retries`
 * answer the next resolve calls in order. `reviewed` is what the first resolve was given.
 */
async function keptReview(t, { first = incomplete(), retries = [], ...options } = {}) {
  const reviewed = {};
  const f = fixture(t, {
    ...options,
    cli: {
      ...options.cli,
      resolve: [
        args => {
          reviewed.args = args;
          reviewed.markdown = fs.readFileSync(option(args, '--report'), 'utf8');
          reviewed.pdf = fs.readFileSync(option(args, '--pdf'), 'utf8');
          return first;
        },
        ...retries,
      ],
    },
  });
  await f.run();
  const done = terminal(f);
  assert.ok(done.writeback, JSON.stringify(done));
  return { f, done, reviewed, id: done.writeback.id };
}

async function retry(f, id, extra = {}) {
  const events = [];
  const prepared = f.batch.prepareRetry({ ...f.message, id, ...extra });
  const result = await f.batch.retryWriteback(prepared, event => events.push(event));
  return { result, events };
}

/**
 * Two reviews side by side: the first write-back holds the only slot until the other review has queued behind
 * it, then the run is cancelled. Returns the fixture, the AVIT that wrote back and the one left waiting.
 */
async function cancelWhileQueued(t, options = {}) {
  const controller = new AbortController();
  let first;
  const f = fixture(t, {
    ...options,
    cli: {
      ...options.cli,
      resolve: [
        async (args, _options, context) => {
          first = args[2];
          const other = first === ID ? OTHER : ID;
          await until(() =>
            context.events.some(event => event.avit === other && event.stage === 'reported'),
          );
          await new Promise(resolve => setImmediate(resolve));
          controller.abort();
        },
      ],
    },
  });
  await f.run([ID, OTHER], { execution: { maxConcurrency: 2 } }, controller);
  return { f, first, waiting: first === ID ? OTHER : ID };
}

const missing = error => {
  assert.equal(error.status, 404);
  assert.equal(error.code, 'writeback_missing');
  assert.equal(
    error.message,
    'This kept review is no longer available: it was already updated, discarded, or expired.',
  );
  return true;
};

describe('Feature: a write-back that ServiceNow did not complete keeps the finished review', () => {
  it('Scenario: Given resolve exits 6 after attaching the report, when the review ends, then the final error carries the kept review and the originals are removed', async t => {
    const { f, done, reviewed, id } = await keptReview(t, {
      first: incomplete(NOT_CONFIRMED, '  ✓ Attached report.pdf\n'),
    });
    assert.equal(done.stage, 'error');
    assert.equal(done.result, 'error');
    assert.equal(done.disposition, 'FALSE POSITIVE');
    assert.equal(done.detail, `${NOT_CONFIRMED}. ${KEPT_NOTE}`);
    assert.ok(done.detail.endsWith(KEPT_NOTE));
    assert.equal(done.outcome.attached, true);
    assert.match(id, UUID);
    assert.deepEqual(Object.keys(done.writeback).sort(), ['expiresAt', 'id']);
    // Each confirmed action is still its own history entry before the final error.
    const items = f.items();
    const attached = items.findIndex(event => event.action === 'attached');
    assert.ok(attached >= 0 && attached < items.indexOf(done), JSON.stringify(items));
    assert.equal(items[attached].detail, 'PDF report attached to the AVIT');
    assert.deepEqual(f.cleaned(), CLEAN);
    const [view] = f.batch.keptReviews();
    assert.deepEqual(view, {
      id,
      avit: ID,
      disposition: 'FALSE POSITIVE',
      url: done.url,
      instance: INSTANCE,
      createdAt: view.createdAt,
      updatedAt: view.createdAt,
      expiresAt: done.writeback.expiresAt,
      attempts: 1,
      lastError: NOT_CONFIRMED,
      outcomeUnknown: false,
      alreadyUpdated: false,
      fixPrNotOpened: false,
    });
    assert.equal(f.batch.keptReviews().length, 1);
    assert.match(view.url, /^https:\/\/fixture\.service-now\.com\//);
    assert.equal(Date.parse(view.expiresAt) - Date.parse(view.createdAt), RETENTION_DAYS * DAY);
    // The kept copy is the report and PDF resolve was given, not the deleted originals, under the same name.
    const kept = f.batch.keptReview(id);
    assert.equal(kept.attachmentName, option(reviewed.args, '--attachment-name'));
    assert.match(kept.attachmentName, ATTACHMENT);
    assert.equal(reviewed.args.includes('--unless-newer-report'), false);
    assert.notEqual(kept.mdPath, option(reviewed.args, '--report'));
    assert.equal(fs.readFileSync(kept.mdPath, 'utf8'), reviewed.markdown);
    assert.equal(fs.readFileSync(kept.pdfPath, 'utf8'), reviewed.pdf);
    assert.deepEqual(fs.readdirSync(path.dirname(kept.mdPath)).sort(), [
      'entry.json',
      'report.md',
      'report.pdf',
    ]);
    assert.equal(
      path.dirname(path.dirname(kept.mdPath)),
      path.join(f.store.directory, 'pending-writebacks'),
    );
  });

  it('Scenario: Given the resolve command itself fails, when the review ends, then the review is kept and the error says the update did not complete', async t => {
    const { f, done, id } = await keptReview(t, { first: new Error('spawn timed out') });
    assert.equal(done.stage, 'error');
    assert.ok(done.detail.startsWith('The ServiceNow update did not complete:'), done.detail);
    // resolve ran, and its output is gone: the work note or closure may already be there, so a retry asks first.
    assert.equal(
      done.detail,
      `The ServiceNow update did not complete: spawn timed out. ${MAY_BE_APPLIED} ${KEPT_NOTE}`,
    );
    assert.equal(done.outcome, undefined);
    assert.deepEqual(f.cleaned(), CLEAN);
    assert.deepEqual(
      f.batch.keptReviews().map(view => [view.id, view.lastError, view.outcomeUnknown]),
      [[id, `The ServiceNow update did not complete: spawn timed out. ${MAY_BE_APPLIED}`, true]],
    );
  });

  it('Scenario: Given the resolve command cannot start (no Python), when the review ends, then the review is kept and nothing says ServiceNow may have been changed', async t => {
    const missing = Object.assign(new Error('Python 3 was not found'), {
      code: 'THREATLINT_PYTHON_NOT_FOUND',
    });
    const { f, done } = await keptReview(t, { first: missing });
    assert.equal(
      done.detail,
      `The ServiceNow update did not complete: Python 3 was not found. ${KEPT_NOTE}`,
    );
    assert.equal(f.batch.keptReviews()[0].outcomeUnknown, false);
  });

  it('Scenario: Given Python could not be spawned for the resolve command, when the review ends, then the review is kept and nothing says ServiceNow may have been changed', async t => {
    const unstarted = Object.assign(
      new Error('Python could not start (/usr/bin/python3). Check THREATLINT_PYTHON.'),
      {
        notStarted: true,
      },
    );
    const { f, done } = await keptReview(t, { first: unstarted });
    assert.equal(
      done.detail,
      `The ServiceNow update did not complete: Python could not start (/usr/bin/python3). Check THREATLINT_PYTHON. ${KEPT_NOTE}`,
    );
    assert.equal(f.batch.keptReviews()[0].outcomeUnknown, false);
  });

  it('Scenario: Given resolve fails with exit 1 and its own ERROR line, when the review ends, then nothing is kept', async t => {
    const f = fixture(t, { cli: { resolve: failed('ERROR: ServiceNow refused the update') } });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'error');
    assert.equal(done.detail, 'ServiceNow refused the update');
    assert.equal(Object.hasOwn(done, 'writeback'), false);
    assert.deepEqual(f.batch.keptReviews(), []);
    assert.deepEqual(f.cleaned(), CLEAN);
  });

  it('Scenario: Given resolve crashes with exit 1 and a traceback but no ERROR line, when the review ends, then the review is kept', async t => {
    const { f, done, id } = await keptReview(t, {
      first: { code: 1, stdout: '  ✓ Attached report.pdf\n', stderr: TRACEBACK },
    });
    assert.equal(done.stage, 'error');
    // The report was attached and the update was not confirmed: it may have reached ServiceNow.
    assert.equal(
      done.detail,
      `The ServiceNow update stopped unexpectedly: KeyError: 'sys_id'. ${MAY_BE_APPLIED} ${KEPT_NOTE}`,
    );
    assert.equal(done.outcome.attached, true);
    assert.deepEqual(
      f.batch.keptReviews().map(view => [view.id, view.lastError, view.outcomeUnknown]),
      [
        [
          id,
          `The ServiceNow update stopped unexpectedly: KeyError: 'sys_id'. ${MAY_BE_APPLIED}`,
          true,
        ],
      ],
    );
    assert.deepEqual(f.cleaned(), CLEAN);
  });

  it('Scenario: Given resolve reports its own exit-1 outcome with a "!" line, when the review ends, then nothing is kept', async t => {
    const kept = '  ✓ Attached report.pdf\n  ! ServiceNow kept state 3 / 4 (pending approval?)\n';
    const f = fixture(t, { cli: { resolve: { code: 1, stdout: kept, stderr: '' } } });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'error');
    assert.equal(done.detail, 'ServiceNow kept state 3 / 4 (pending approval?)');
    assert.equal(Object.hasOwn(done, 'writeback'), false);
    assert.deepEqual(f.batch.keptReviews(), []);
  });

  it('Scenario: Given resolve crashes with a traceback after a "!" line, when the review ends, then the review is kept with the traceback’s last line', async t => {
    const { done } = await keptReview(t, {
      first: {
        code: 1,
        stdout: '  ! Semgrep scope is narrower than the rule\n',
        stderr: TRACEBACK,
      },
    });
    assert.equal(
      done.detail,
      `The ServiceNow update stopped unexpectedly: KeyError: 'sys_id'. ${KEPT_NOTE}`,
    );
  });

  for (const code of [null, undefined])
    it(`Scenario: Given resolve ends without an exit code (${code}, killed by a signal), when the review ends, then the review is kept`, async t => {
      const { f, done, id } = await keptReview(t, {
        first: { code, signal: 'SIGINT', stdout: '', stderr: 'KeyboardInterrupt\n' },
      });
      assert.equal(done.stage, 'error');
      // Killed by a signal: its output may end before what it last sent, so the page asks before a retry.
      assert.equal(
        done.detail,
        `The ServiceNow update was interrupted before it finished: KeyboardInterrupt. ${MAY_BE_APPLIED} ${KEPT_NOTE}`,
      );
      assert.deepEqual(
        f.batch.keptReviews().map(view => [view.id, view.outcomeUnknown]),
        [[id, true]],
      );
    });

  it('Scenario: Given resolve ends without an exit code or output, when the review ends, then the kept review says so', async t => {
    const { done } = await keptReview(t, { first: { code: null, stdout: '', stderr: '' } });
    assert.equal(
      done.detail,
      `The ServiceNow update was interrupted before it finished: Command failed (exit code unknown). ${MAY_BE_APPLIED} ${KEPT_NOTE}`,
    );
  });

  it('Scenario: Given resolve is killed by SIGTERM after its closure line but its output reached the Workbench, when the review ends, then it is not kept', async t => {
    // python-cli.cjs runs Python unbuffered, so the lines it printed before the signal arrive.
    const f = fixture(t, {
      cli: { resolve: { code: null, signal: 'SIGTERM', stdout: FP_RESOLVED, stderr: '' } },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(
      done.detail,
      'The ServiceNow update was interrupted before it finished: Command failed (exit code unknown). The report and the closure are already on the AVIT, so the review is not kept for a retry.',
    );
    assert.deepEqual(f.batch.keptReviews(), []);
  });

  it('Scenario: Given resolve reported its own error and was then interrupted, when the review ends, then the kept error is resolve’s, with no warning added about a PATCH it never sent', async t => {
    const post = `ERROR: The report was not confirmed on ${ID}, and its state was not changed: no reply arrived. ServiceNow may or may not have applied this POST; check the record before retrying.\n`;
    const { f, done } = await keptReview(t, { first: { code: null, stdout: '', stderr: post } });
    assert.equal(
      done.detail,
      `The ServiceNow update was interrupted before it finished: The report was not confirmed on ${ID}, and its state was not changed: no reply arrived. ServiceNow may or may not have applied this POST; check the record before retrying. ${KEPT_NOTE}`,
    );
    assert.equal(f.batch.keptReviews()[0].outcomeUnknown, false);
  });

  it('Scenario: Given resolve’s own error already says the PATCH may have been applied and it is then interrupted, when the review ends, then the kept error says so once', async t => {
    const lost = `ERROR: The report is attached to ${ID}, but the closure was not confirmed: no reply arrived. ${MAY_BE_APPLIED}\n`;
    const { f, done } = await keptReview(t, {
      first: { code: null, stdout: '  ✓ Attached report.pdf\n', stderr: lost },
    });
    assert.equal(
      done.detail.split('may or may not have applied this PATCH').length,
      2,
      done.detail,
    );
    assert.equal(f.batch.keptReviews()[0].outcomeUnknown, true);
  });

  it('Scenario: Given a finding title that mentions ServiceNow kept state, when the closure PATCH fails after the report is attached, then the review is kept (no closure is assumed)', async t => {
    const title = `  ${ID} : FP-001 · FALSE POSITIVE (CONFIRMED) · Session reuse after ServiceNow kept state sync\n`;
    const { f, done } = await keptReview(t, {
      first: {
        code: WRITE_BACK_INCOMPLETE,
        stdout: `${title}  ✓ Attached report.pdf\n`,
        stderr: `ERROR: The report is attached to ${ID}, but the closure was not confirmed: HTTP 403\n`,
      },
    });
    assert.equal(done.outcome.closed, false);
    assert.match(done.detail, /The finished review was kept/);
    assert.equal(f.batch.keptReviews().length, 1);
  });

  it('Scenario: Given resolve exits 2 (a usage error), when the review ends, then nothing is kept', async t => {
    const f = fixture(t, { cli: { resolve: failed('usage: threatlint avit resolve', 2) } });
    await f.run();
    assert.equal(Object.hasOwn(terminal(f), 'writeback'), false);
    assert.deepEqual(f.batch.keptReviews(), []);
  });

  it('Scenario: Given resolve succeeds, when the review ends, then nothing is kept', async t => {
    const f = fixture(t);
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'done');
    assert.equal(Object.hasOwn(done, 'writeback'), false);
    assert.deepEqual(f.batch.keptReviews(), []);
    assert.equal(fs.existsSync(path.join(f.store.directory, 'pending-writebacks')), false);
  });

  for (const code of [3, 4, 5])
    it(`Scenario: Given a false positive that resolve closed with exit ${code}, when the review ends, then nothing is kept`, async t => {
      const f = fixture(t, { cli: { resolve: { code, stdout: FP_RESOLVED, stderr: '' } } });
      await f.run();
      const done = terminal(f);
      assert.notEqual(done.stage, 'error');
      assert.equal(done.result, 'closed');
      assert.equal(Object.hasOwn(done, 'writeback'), false);
      assert.deepEqual(f.batch.keptReviews(), []);
    });

  it('Scenario: Given a true positive with a ready fix whose resolve exits 6, when the review ends, then it is kept noting the fix PR was not opened, and fix-pr never runs', async t => {
    const { f, done, reviewed } = await keptReview(t, {
      createFixPr: true,
      disposition: 'TRUE POSITIVE',
      target: { scm: 'github' },
    });
    assert.ok(reviewed.args.includes('--keep-checkout'));
    assert.equal(done.disposition, 'TRUE POSITIVE');
    assert.equal(done.detail, `${TIMEOUT}. ${KEPT_NOTE}`);
    assert.deepEqual(f.command('fix-pr'), []);
    const [view] = f.batch.keptReviews();
    assert.equal(view.fixPrNotOpened, true);
    assert.equal(view.disposition, 'TRUE POSITIVE');
    assert.deepEqual(f.cleaned(), CLEAN);
  });

  it('Scenario: Given a finished review waiting for the write-back slot, when the run is cancelled, then it is kept, never resolved, and cancelled', async t => {
    const { f, first, waiting } = await cancelWhileQueued(t);
    assert.equal(terminal(f, first).stage, 'done');
    const done = terminal(f, waiting);
    assert.equal(done.stage, 'cancelled');
    assert.equal(done.result, 'skipped');
    assert.equal(done.disposition, 'FALSE POSITIVE');
    assert.equal(done.detail, `Cancelled before the ServiceNow update. ${KEPT_NOTE}`);
    assert.match(done.writeback.id, UUID);
    assert.deepEqual(
      f.command('resolve').map(call => call.args[2]),
      [first],
    );
    // Only the notice that it waits for the update lane every set shares: its update never began.
    assert.deepEqual(
      f
        .items(waiting)
        .filter(event => event.stage === 'resolving')
        .map(event => event.detail),
      [
        'Waiting for another service update to finish (updates run one at a time across the Workbench)',
      ],
    );
    const [view] = f.batch.keptReviews();
    assert.equal(view.id, done.writeback.id);
    assert.equal(view.avit, waiting);
    assert.equal(view.instance, INSTANCE);
    assert.equal(view.lastError, 'Cancelled before the ServiceNow update; nothing was written.');
    // A name issued at the cancel, later than the one the other review wrote back with.
    const name = f.batch.keptReview(view.id).attachmentName;
    assert.match(name, new RegExp(`^${waiting}-threatlint-fp-review-\\d{8}T\\d{12}Z\\.pdf$`));
    const written = option(f.command('resolve')[0].args, '--attachment-name');
    assert.ok(stampOf(name) > stampOf(written), `${name} after ${written}`);
    assert.deepEqual(f.events.at(-1), {
      ...f.events.at(-1),
      type: 'avit_batch_complete',
      cancelled: true,
    });
    assert.deepEqual(f.cleaned(), CLEAN);
  });

  it('Scenario: Given a true positive with a ready fix waiting for the write-back slot, when the run is cancelled, then the kept review notes that its fix PR was not opened', async t => {
    const { f, first, waiting } = await cancelWhileQueued(t, {
      createFixPr: true,
      disposition: 'TRUE POSITIVE',
      target: { scm: 'github' },
    });
    // The review that wrote back planned and opened its fix PR, so the waiting one had the same plan.
    assert.deepEqual(
      f.command('fix-pr').map(call => call.args[2]),
      [first],
    );
    const done = terminal(f, waiting);
    assert.equal(done.stage, 'cancelled');
    assert.ok(done.writeback, JSON.stringify(done));
    const [view] = f.batch.keptReviews();
    assert.equal(view.avit, waiting);
    assert.equal(view.fixPrNotOpened, true);
  });

  it('Scenario: Given the kept-review store cannot be written, when resolve exits 6, then a warning is sent and the final error has no kept review', async t => {
    const f = fixture(t, { cli: { resolve: incomplete() } });
    // A file where the kept-review folder belongs, so creating it fails.
    fs.writeFileSync(path.join(f.store.directory, 'pending-writebacks'), 'not a folder');
    await f.run();
    const done = terminal(f);
    const warning = f.items().find(event => event.stage === 'info' && event.action === 'warning');
    assert.ok(warning, JSON.stringify(f.items()));
    assert.match(warning.detail, /^The finished review could not be kept for a retry: \S/);
    assert.ok(f.items().indexOf(warning) < f.items().indexOf(done));
    assert.equal(done.stage, 'error');
    assert.equal(done.detail, TIMEOUT);
    assert.equal(Object.hasOwn(done, 'writeback'), false);
    assert.deepEqual(f.batch.keptReviews(), []);
    assert.deepEqual(f.cleaned(), CLEAN);
  });
});

describe('Feature: retrying the ServiceNow update of a kept review', () => {
  it('Scenario: Given a kept false positive, when its update is retried, then resolve gets the kept report and PDF, the first attempt’s attachment name, --unless-newer-report and no checkout', async t => {
    const { f, reviewed, id } = await keptReview(t);
    const kept = f.batch.keptReview(id);
    await retry(f, id);
    const calls = f.command('resolve');
    assert.equal(calls.length, 2);
    const { args, options } = calls[1];
    const name = option(reviewed.args, '--attachment-name');
    assert.deepEqual(args, [
      'avit',
      'resolve',
      ID,
      '--report',
      kept.mdPath,
      '--pdf',
      kept.pdfPath,
      '--attachment-name',
      name,
      '--unless-newer-report',
      '--yes',
      '--aws-profile',
      PROFILE,
    ]);
    assert.equal(args.includes('--checkout'), false);
    assert.equal(args.includes('--keep-checkout'), false);
    assert.match(name, ATTACHMENT);
    assert.equal(name, kept.attachmentName);
    assert.equal(options.signal, undefined);
    assert.equal(options.env.THREATLINT_SNOW_INSTANCE, INSTANCE);
    assert.equal(options.env.THREATLINT_SNOW_CLIENT_ID, 'synthetic-client');
    assert.equal(options.env.THREATLINT_SNOW_CLIENT_SECRET, 'synthetic-secret');
    // A retry is only the write-back: no fetch, checkout, model or preparation runs again.
    assert.deepEqual(
      f.calls.slice(f.calls.indexOf(calls[1])).map(call => call.command),
      ['resolve'],
    );
    assert.equal(f.models.length, 1);
  });

  it('Scenario: Given the retry message names its own ServiceNow credentials and AWS profile for the same instance, when the update is retried, then resolve uses them', async t => {
    const { f, id } = await keptReview(t);
    await retry(f, id, {
      awsProfile: 'retry-profile',
      servicenow: {
        instance: `${INSTANCE.toUpperCase()}/`,
        clientId: 'retry-client',
        clientSecret: 'retry-secret',
      },
    });
    const { args, options } = f.command('resolve')[1];
    assert.deepEqual(args.slice(-2), ['--aws-profile', 'retry-profile']);
    assert.equal(options.env.THREATLINT_SNOW_INSTANCE, INSTANCE);
    assert.equal(options.env.THREATLINT_SNOW_CLIENT_ID, 'retry-client');
    assert.equal(options.env.THREATLINT_AWS_PROFILE, 'retry-profile');
  });

  for (const [name, servicenow, now] of [
    [
      'another instance',
      { instance: 'https://retry.service-now.com', clientId: 'c', clientSecret: 's' },
      'retry.service-now.com',
    ],
    ['no instance', { instance: '', clientId: 'c', clientSecret: 's' }, 'no instance'],
  ])
    it(`Scenario: Given ServiceNow is now set to ${name}, when a kept review is retried, then it is refused as instance_mismatch before anything runs`, async t => {
      const { f, id } = await keptReview(t);
      const before = f.calls.length;
      assert.throws(
        () => f.batch.prepareRetry({ ...f.message, id, servicenow }),
        error => {
          assert.equal(error.status, 409);
          assert.equal(error.code, 'instance_mismatch');
          assert.equal(
            error.message,
            `This review was kept for fixture.service-now.com, but ServiceNow is now set to ${now}. Set ServiceNow back to fixture.service-now.com to retry it, or discard it.`,
          );
          return true;
        },
      );
      await assert.rejects(retry(f, id, { servicenow }), { code: 'instance_mismatch' });
      assert.equal(f.calls.length, before);
      const [view] = f.batch.keptReviews();
      assert.equal(view.attempts, 1);
      assert.equal(view.instance, INSTANCE);
    });

  it('Scenario: Given ServiceNow is set only in the Workbench’s environment, when a kept review is retried, then that instance is compared', async t => {
    const { f, id } = await keptReview(t);
    const servicenow = { clientId: 'c', clientSecret: 's' };
    process.env.THREATLINT_SNOW_INSTANCE = 'https://retry.service-now.com';
    try {
      assert.throws(() => f.batch.prepareRetry({ ...f.message, id, servicenow }), {
        code: 'instance_mismatch',
      });
      process.env.THREATLINT_SNOW_INSTANCE = `${INSTANCE}/`;
      const { result } = await retry(f, id, { servicenow });
      assert.equal(result.updated, true);
    } finally {
      delete process.env.THREATLINT_SNOW_INSTANCE;
    }
  });

  it('Scenario: Given ServiceNow completes the retried update, when the retry ends, then the kept review is removed and the final stage is returned', async t => {
    const { f, id, done: first } = await keptReview(t);
    const folder = path.dirname(f.batch.keptReview(id).mdPath);
    const { result, events } = await retry(f, id);
    assert.deepEqual(result, {
      id,
      avit: ID,
      kept: false,
      updated: true,
      stage: 'done',
      result: 'closed',
      detail: DONE,
      outcomeUnknown: false,
    });
    assert.deepEqual(f.batch.keptReviews(), []);
    assert.throws(() => f.batch.keptReview(id), missing);
    assert.equal(fs.existsSync(folder), false);
    assert.equal(events[0].stage, 'resolving');
    assert.equal(events[0].detail, RETRY_RESOLVING);
    assert.equal(events.at(-1).done, true);
    assert.equal(events.at(-1).stage, 'done');
    assert.equal(events.filter(event => event.done).length, 1);
    for (const event of events) {
      assert.equal(event.type, 'avit_item');
      assert.equal(event.avit, ID);
      assert.equal(event.writebackRetry, id);
      assert.equal(event.url, first.url);
      assert.equal(typeof event.at, 'string');
      assert.equal(Object.hasOwn(event, 'writeback'), false);
    }
    assert.deepEqual(
      events.filter(event => event.action).map(event => event.action),
      ['attached', 'closed', 'tuned'],
    );
  });

  it('Scenario: Given ServiceNow again does not complete the update, when the retry ends, then the review stays kept with the new attempt and error', async t => {
    const { f, id, done: first } = await keptReview(t, { retries: [incomplete(NOT_CONFIRMED)] });
    const { result, events } = await retry(f, id);
    assert.deepEqual(result, {
      id,
      avit: ID,
      kept: true,
      updated: false,
      stage: 'error',
      result: 'error',
      detail: `${NOT_CONFIRMED}. ${KEPT_NOTE}`,
      outcomeUnknown: false,
    });
    const final = events.at(-1);
    assert.equal(final.done, true);
    assert.deepEqual(final.writeback, first.writeback);
    assert.ok(events.every(event => event.writebackRetry === id));
    const [view] = f.batch.keptReviews();
    assert.equal(view.id, id);
    assert.equal(view.attempts, 2);
    assert.equal(view.lastError, NOT_CONFIRMED);
    assert.equal(view.expiresAt, first.writeback.expiresAt);
    assert.ok(Date.parse(view.updatedAt) >= Date.parse(view.createdAt));
  });

  it('Scenario: Given the resolve command fails again during a retry, when the retry ends, then the review stays kept', async t => {
    const { f, id } = await keptReview(t, { retries: [new Error('spawn timed out')] });
    const { result } = await retry(f, id);
    assert.equal(result.kept, true);
    assert.equal(result.updated, false);
    assert.equal(
      result.detail,
      `The ServiceNow update did not complete: spawn timed out. ${MAY_BE_APPLIED} ${KEPT_NOTE}`,
    );
    const [view] = f.batch.keptReviews();
    assert.equal(view.attempts, 2);
    assert.equal(
      view.lastError,
      `The ServiceNow update did not complete: spawn timed out. ${MAY_BE_APPLIED}`,
    );
    assert.equal(view.outcomeUnknown, true);
  });

  for (const [name, answer, reason] of [
    [
      'resolve refuses it with its own ERROR line (exit 1)',
      failed('ERROR: AVIT0000001 is not a vulnerable item this account can update'),
      'AVIT0000001 is not a vulnerable item this account can update',
    ],
    ['a newer Threatlint report is already on the AVIT', failed(`ERROR: ${NEWER}\n`), NEWER],
    [
      'resolve crashes with a traceback (exit 1)',
      failed(TRACEBACK),
      "The ServiceNow update stopped unexpectedly: KeyError: 'sys_id'",
    ],
    [
      'resolve is killed (no exit code)',
      { code: null, stdout: '', stderr: '' },
      `The ServiceNow update was interrupted before it finished: Command failed (exit code unknown). ${MAY_BE_APPLIED}`,
    ],
    [
      'resolve exits 0 without confirming the closure',
      ok('  ✓ Attached report.pdf\n'),
      'ServiceNow did not confirm both PDF report attachment and false-positive closure.',
    ],
    [
      'resolve exits 4 without confirming the attachment',
      { code: 4, stdout: '  ✓ Closed as false positive\n', stderr: '' },
      'ServiceNow did not confirm both PDF report attachment and false-positive closure.',
    ],
  ])
    it(`Scenario: Given a retry where ${name}, when it ends, then ServiceNow was not updated and the review stays kept with the attempt recorded`, async t => {
      const { f, id, done: first } = await keptReview(t, { retries: [answer] });
      const { result, events } = await retry(f, id);
      const sentence = /[.!?]$/.test(reason) ? reason : `${reason}.`;
      assert.deepEqual(result, {
        id,
        avit: ID,
        kept: true,
        updated: false,
        stage: 'error',
        result: 'error',
        // A reason that already says to discard it gets no note to retry.
        detail: /\bDiscard it\b/.test(reason) ? reason : `${sentence} ${KEPT_NOTE}`,
        outcomeUnknown: reason.includes('may or may not have applied this PATCH'),
      });
      assert.deepEqual(events.at(-1).writeback, first.writeback);
      assert.equal(events.at(-1).stage, 'error');
      const [view] = f.batch.keptReviews();
      assert.equal(view.id, id);
      assert.equal(view.attempts, 2);
      assert.equal(view.lastError, reason);
      assert.ok(fs.existsSync(f.batch.keptReview(id).pdfPath));
    });

  for (const code of [0, 3, 4, 5])
    it(`Scenario: Given a kept false positive whose retry exits ${code} with the report attached and the AVIT closed, when it ends, then ServiceNow was updated and the kept review is removed`, async t => {
      const { f, id } = await keptReview(t, {
        retries: [{ code, stdout: FP_RESOLVED, stderr: '' }],
      });
      const folder = path.dirname(f.batch.keptReview(id).mdPath);
      const { result } = await retry(f, id);
      assert.equal(result.updated, true);
      assert.equal(result.kept, false);
      assert.equal(result.result, 'closed');
      assert.deepEqual(f.batch.keptReviews(), []);
      assert.equal(fs.existsSync(folder), false);
    });

  for (const [disposition, output, reason] of [
    [
      'FALSE POSITIVE',
      '  ✓ Attached report.pdf\n  ! ServiceNow kept state 3 / 4 (pending approval?)\n',
      'ServiceNow kept state 3 / 4 (pending approval?)',
    ],
    [
      'TRUE POSITIVE',
      '  ✓ Attached report.pdf\n  ! Work note added and report attached, but AVIT open state could not be confirmed (previous 1, stored unknown); verify or reopen it\n',
      'Work note added and report attached, but AVIT open state could not be confirmed',
    ],
  ])
    it(`Scenario: Given a kept ${disposition.toLowerCase()} whose retry writes the update but resolve exits 1 with its own warning, when it ends, then the kept review is removed so another retry cannot add the work note again`, async t => {
      const { f, id } = await keptReview(t, {
        disposition,
        retries: [{ code: 1, stdout: output, stderr: '' }],
      });
      const folder = path.dirname(f.batch.keptReview(id).mdPath);
      const { result } = await retry(f, id);
      assert.equal(result.updated, true);
      assert.equal(result.kept, false);
      assert.equal(result.stage, 'error');
      assert.match(result.detail, new RegExp(reason.replace(/[()?]/g, '\\$&')));
      assert.doesNotMatch(result.detail, /The finished review was kept/);
      assert.deepEqual(f.batch.keptReviews(), []);
      assert.equal(fs.existsSync(folder), false);
    });

  it('Scenario: Given a kept false positive whose retry stops at its rule check before the closure (exit 1 with a "!" line), when it ends, then nothing was written and it stays kept', async t => {
    const { f, id } = await keptReview(t, {
      retries: [
        {
          code: 1,
          stdout:
            '  ! Rule not tuned: the proposed rule does not parse. Semgrep was not changed.\n',
          stderr: '',
        },
      ],
    });
    const { result } = await retry(f, id);
    assert.equal(result.updated, false);
    assert.equal(result.kept, true);
    assert.equal(f.batch.keptReviews()[0].attempts, 2);
  });

  it('Scenario: Given a kept true positive whose retry exits 1, when it ends, then it stays kept', async t => {
    const { f, id } = await keptReview(t, {
      disposition: 'TRUE POSITIVE',
      retries: [failed('ERROR: ServiceNow refused the work note')],
    });
    const { result } = await retry(f, id);
    assert.deepEqual(
      [result.kept, result.updated, result.detail],
      [true, false, `ServiceNow refused the work note. ${KEPT_NOTE}`],
    );
    assert.equal(f.batch.keptReviews()[0].attempts, 2);
  });

  it('Scenario: Given a retry in progress past the kept review’s expiry, when kept reviews are listed and cleaned up meanwhile, then the review being retried is kept and records the failed attempt', async t => {
    const realNow = Date.now;
    t.after(() => {
      Date.now = realNow;
    });
    let during;
    const { f, id } = await keptReview(t, {
      retries: [
        async (_args, _options, context) => {
          Date.now = () => realNow() + (RETENTION_DAYS + 1) * DAY;
          await context.batch.retryCleanup();
          during = context.batch.keptReviews().map(view => view.id);
          return incomplete(NOT_CONFIRMED);
        },
      ],
    });
    const folder = path.dirname(f.batch.keptReview(id).mdPath);
    const { result } = await retry(f, id);
    assert.deepEqual(during, [id]);
    assert.equal(result.kept, true);
    assert.equal(result.updated, false);
    assert.ok(fs.existsSync(folder));
    // Released after the retry: expired, so the next listing removes it.
    assert.deepEqual(f.batch.keptReviews(), []);
    assert.equal(fs.existsSync(folder), false);
  });

  it('Scenario: Given a kept true positive whose first attempt planned a fix PR, when the retry succeeds, then an info step says the fix PR was not opened and fix-pr never runs', async t => {
    const { f, id } = await keptReview(t, {
      createFixPr: true,
      disposition: 'TRUE POSITIVE',
      target: { scm: 'github' },
      retries: [ok(TP_RESOLVED)],
    });
    const { result, events } = await retry(f, id);
    assert.deepEqual(result, {
      id,
      avit: ID,
      kept: false,
      updated: true,
      stage: 'done',
      result: 'noted',
      detail: DONE,
      outcomeUnknown: false,
    });
    const info = events.find(event => event.stage === 'info');
    assert.equal(info.detail, FIX_PR_NOT_OPENED);
    assert.equal(info.disposition, 'TRUE POSITIVE');
    assert.equal(info.writebackRetry, id);
    assert.ok(events.indexOf(info) < events.length - 1);
    assert.deepEqual(f.command('fix-pr'), []);
    const { args } = f.command('resolve')[1];
    assert.equal(args.includes('--keep-checkout'), false);
    assert.equal(args.includes('--checkout'), false);
  });

  it('Scenario: Given a kept true positive whose fix could not be validated, when the retry succeeds, then it ends as an uninterrupted update would, with the fix PR blocked', async t => {
    const refine = ok({
      status: 'refine',
      unverified: true,
      issues: ['The flagged value never reaches the query'],
      prompt: 'Inspect the query builder again.',
    });
    const options = {
      createFixPr: true,
      disposition: 'TRUE POSITIVE',
      target: { scm: 'github' },
      cli: { 'prepare-fix': refine },
    };
    const { f, id, reviewed } = await keptReview(t, { ...options, retries: [ok(TP_RESOLVED)] });
    assert.equal(reviewed.args.includes('--keep-checkout'), false);
    const { result } = await retry(f, id);
    assert.equal(result.updated, true);
    assert.deepEqual(f.batch.keptReviews(), []);
    const g = fixture(t, { ...options, cli: { ...options.cli, resolve: ok(TP_RESOLVED) } });
    await g.run();
    const uninterrupted = terminal(g);
    assert.equal(uninterrupted.stage, 'info');
    assert.match(uninterrupted.detail, /^Report attached\. Fix PR blocked pending evidence\./);
    assert.deepEqual(
      { stage: result.stage, result: result.result, detail: result.detail },
      {
        stage: uninterrupted.stage,
        result: uninterrupted.result,
        detail: uninterrupted.detail,
      },
    );
  });

  it('Scenario: Given a kept true positive whose evidence could not produce a validated fix, when the retry succeeds, then ServiceNow was updated and the review is removed although the result is an error', async t => {
    const refine = ok({
      status: 'refine',
      unverified: false,
      issues: ['The patch did not apply'],
      prompt: 'Try again.',
    });
    const { f, id } = await keptReview(t, {
      createFixPr: true,
      disposition: 'TRUE POSITIVE',
      target: { scm: 'github' },
      cli: { 'prepare-fix': refine },
      retries: [ok(TP_RESOLVED)],
    });
    const { result } = await retry(f, id);
    assert.deepEqual(result, {
      id,
      avit: ID,
      kept: false,
      updated: true,
      stage: 'error',
      result: 'error',
      detail:
        'Report attached, but evidence investigation could not produce a validated fix: The patch did not apply',
      outcomeUnknown: false,
    });
    assert.deepEqual(f.batch.keptReviews(), []);
  });

  it('Scenario: Given a kept true positive without a planned fix PR, when the retry succeeds, then no fix PR note is sent', async t => {
    const { f, id } = await keptReview(t, {
      disposition: 'TRUE POSITIVE',
      retries: [ok(TP_RESOLVED)],
    });
    const { events } = await retry(f, id);
    assert.equal(
      events.some(event => event.detail === FIX_PR_NOT_OPENED),
      false,
    );
  });

  it('Scenario: Given a kept false positive whose tuning was given up, when the retry succeeds, then resolve skips rule tuning with the same reason again', async t => {
    const reason = 'The tuned rule still matched the flagged line.';
    const { f, id, reviewed } = await keptReview(t, {
      cli: { 'prepare-tuning': ok({ status: 'blocked', disposition: 'FALSE POSITIVE', reason }) },
      retries: [ok(FP_RESOLVED)],
    });
    const flags = ['--skip-rule-tuning', '--tuning-reason', reason, '--yes'];
    assert.deepEqual(reviewed.args.slice(11, 15), flags);
    const { result } = await retry(f, id);
    assert.equal(f.command('resolve')[1].args[9], '--unless-newer-report');
    assert.deepEqual(f.command('resolve')[1].args.slice(10, 14), flags);
    assert.equal(result.stage, 'rule-not-tuned');
    assert.equal(result.detail, reason);
  });

  it('Scenario: Given a kept false positive reviewed without a Semgrep token, when the update is retried, then resolve skips Semgrep again and the verdict matches an uninterrupted update', async t => {
    const setup = [{ name: 'Semgrep API token', configured: false, fix: 'add it' }];
    const { f, id, reviewed } = await keptReview(t, { setup, retries: [ok(FP_RESOLVED)] });
    const { result } = await retry(f, id);
    const flags = ['--skip-semgrep', '--yes', '--aws-profile', PROFILE];
    assert.deepEqual(reviewed.args.slice(11), flags);
    assert.deepEqual(f.command('resolve')[1].args.slice(9), ['--unless-newer-report', ...flags]);
    // The same review whose first update succeeds ends the same way.
    const g = fixture(t, { setup, cli: { resolve: ok(FP_RESOLVED) } });
    await g.run();
    const uninterrupted = terminal(g);
    assert.deepEqual(
      { stage: result.stage, result: result.result, detail: result.detail },
      {
        stage: uninterrupted.stage,
        result: uninterrupted.result,
        detail: uninterrupted.detail,
      },
    );
    assert.equal(result.result, 'closed');
  });

  it('Scenario: Given an id that is not kept, when its update is retried, then it is refused as missing before any CLI call', async t => {
    const f = fixture(t);
    for (const id of [randomUUID(), '../pending-writebacks', 'not-a-uuid', undefined, 42]) {
      assert.throws(() => f.batch.keptReview(id), missing);
      assert.throws(() => f.batch.prepareRetry({ ...f.message, id }), missing);
    }
    assert.throws(() => f.batch.prepareRetry(undefined), missing);
    assert.deepEqual(f.calls, []);
  });

  it('Scenario: Given a kept review, when it is discarded, then it is gone without a ServiceNow call and a second discard is missing', async t => {
    const { f, id } = await keptReview(t);
    const folder = path.dirname(f.batch.keptReview(id).mdPath);
    const before = f.calls.length;
    assert.equal(f.batch.discardWriteback(id), undefined);
    assert.equal(fs.existsSync(folder), false);
    assert.deepEqual(f.batch.keptReviews(), []);
    assert.throws(() => f.batch.discardWriteback(id), missing);
    await assert.rejects(retry(f, id), missing);
    assert.equal(f.calls.length, before);
  });

  it('Scenario: Given an unfinished kept review on disk, when cleanup is retried, then it is pruned and complete ones stay', async t => {
    const { f, id } = await keptReview(t);
    const unfinished = path.join(f.store.directory, 'pending-writebacks', randomUUID());
    fs.mkdirSync(unfinished);
    fs.writeFileSync(path.join(unfinished, 'report.md'), '# partial\n');
    await f.batch.retryCleanup();
    assert.equal(fs.existsSync(unfinished), false);
    assert.deepEqual(
      f.batch.keptReviews().map(view => view.id),
      [id],
    );
  });
});

describe('Feature: a newer review of an AVIT replaces its kept review', () => {
  it('Scenario: Given a kept review of an AVIT, when a newer review of it reaches its write-back and succeeds, then the kept one is removed with an info step before resolve runs', async t => {
    const { f, id } = await keptReview(t, { disposition: 'TRUE POSITIVE' });
    const before = f.events.length;
    await f.run();
    const items = f.events.slice(before).filter(event => event.avit === ID);
    const info = items.find(event => event.detail === REPLACES);
    assert.ok(info, JSON.stringify(items));
    assert.equal(info.stage, 'info');
    assert.equal(info.action, 'warning');
    const resolving = items.findIndex(event => event.stage === 'resolving');
    assert.ok(items.indexOf(info) < resolving, JSON.stringify(items));
    assert.equal(items.find(event => event.done).stage, 'done');
    assert.deepEqual(f.batch.keptReviews(), []);
    assert.throws(() => f.batch.prepareRetry({ ...f.message, id }), missing);
  });

  it('Scenario: Given a kept review of an AVIT, when a newer review of it is kept too, then only the newer one is kept', async t => {
    const { f, id } = await keptReview(t, { retries: [incomplete(NOT_CONFIRMED)] });
    const before = f.events.length;
    await f.run();
    const done = f.events.slice(before).find(event => event.avit === ID && event.done);
    assert.ok(done.writeback);
    assert.notEqual(done.writeback.id, id);
    assert.ok(f.events.slice(before).some(event => event.detail === REPLACES));
    assert.deepEqual(
      f.batch.keptReviews().map(view => [view.id, view.lastError]),
      [[done.writeback.id, NOT_CONFIRMED]],
    );
  });

  it('Scenario: Given a kept review of another AVIT, when a review reaches its write-back, then nothing is replaced and no info step is sent', async t => {
    const { f, id } = await keptReview(t);
    const before = f.events.length;
    await f.run([OTHER]);
    assert.equal(
      f.events.slice(before).some(event => event.detail === REPLACES),
      false,
    );
    assert.deepEqual(
      f.batch.keptReviews().map(view => view.id),
      [id],
    );
  });

  it('Scenario: Given kept reviews of two AVITs, when a run writes one back and is cancelled before the other’s write-back, then each AVIT keeps only its newest review', async t => {
    const controller = new AbortController();
    let first;
    const f = fixture(t, {
      cli: {
        resolve: [
          async (args, _options, context) => {
            first = args[2];
            const other = first === ID ? OTHER : ID;
            await until(() =>
              context.events.some(event => event.avit === other && event.stage === 'reported'),
            );
            await new Promise(resolve => setImmediate(resolve));
            controller.abort();
          },
        ],
      },
    });
    const sources = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-kept-sources-'));
    t.after(() => fs.rmSync(sources, { recursive: true, force: true }));
    const mdPath = path.join(sources, 'review.md');
    const pdfPath = path.join(sources, 'review.pdf');
    fs.writeFileSync(mdPath, '# Finding Review\n\n**Disposition**: TRUE POSITIVE\n');
    fs.writeFileSync(pdfPath, 'Synthetic PDF');
    const store = createPendingWritebacks({ directory: f.store.directory });
    const older = {};
    for (const avit of [ID, OTHER])
      older[avit] = store.keep({
        avit,
        mdPath,
        pdfPath,
        disposition: 'TRUE POSITIVE',
        url: '',
        instance: INSTANCE,
        attachmentName: `${avit}-threatlint-fp-review-20261201T090000000000Z.pdf`,
        plan: {},
        error: TIMEOUT,
      }).id;
    await f.run([ID, OTHER], { execution: { maxConcurrency: 2 } }, controller);
    const waiting = first === ID ? OTHER : ID;
    const replaced = `This review replaces the earlier kept review of ${first}; that one will not be retried.`;
    assert.ok(f.items(first).some(event => event.detail === replaced));
    assert.equal(terminal(f, first).stage, 'done');
    // The cancelled review never reached its write-back: its keep replaced the older one instead.
    assert.equal(
      f.items(waiting).some(event => /replaces the earlier kept review/.test(event.detail)),
      false,
    );
    const done = terminal(f, waiting);
    assert.equal(done.stage, 'cancelled');
    assert.notEqual(done.writeback.id, older[waiting]);
    assert.deepEqual(
      f.batch.keptReviews().map(view => [view.avit, view.id, view.disposition]),
      [[waiting, done.writeback.id, 'FALSE POSITIVE']],
    );
  });

  it('Scenario: Given an earlier kept review that cannot be removed, when a newer review of its AVIT reaches its write-back, then a warning is sent and the write-back still runs', async t => {
    const { f, id } = await keptReview(t);
    const folder = path.dirname(f.batch.keptReview(id).mdPath);
    const rmSync = fs.rmSync;
    t.mock.method(fs, 'rmSync', (target, ...rest) => {
      if (target === folder)
        throw Object.assign(new Error('EBUSY: resource busy'), { code: 'EBUSY' });
      return rmSync(target, ...rest);
    });
    const before = f.events.length;
    await f.run();
    const items = f.events.slice(before).filter(event => event.avit === ID);
    const warning = items.find(event => event.action === 'warning');
    assert.equal(
      warning.detail,
      `The earlier kept review of ${ID} could not be removed: EBUSY: resource busy`,
    );
    assert.equal(items.find(event => event.done).stage, 'done');
    assert.equal(f.command('resolve').length, 2);
  });
});

describe('Feature: kept reviews can live outside the Workbench store', () => {
  it('Scenario: Given integrations.pendingWritebacksDirectory, when kept reviews are listed and retried, then that directory is used and the store directory is not', async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-kept-elsewhere-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const storeDirectory = path.join(root, 'store');
    const keptDirectory = path.join(root, 'kept');
    const store = createStore(storeDirectory);
    const reports = createReportWriter(store, {
      convertToPdf: async (_md, pdf) => fs.writeFileSync(pdf, 'Synthetic PDF'),
    });
    const calls = [];
    const batch = createAvitBatch({
      store,
      reports,
      override: async () => {
        throw new Error('A write-back retry runs no model');
      },
      integrations: {
        pendingWritebacksDirectory: keptDirectory,
        threatlintCli: async (args, options) => {
          calls.push({ args, options });
          return ok(FP_RESOLVED);
        },
        keepAwake: () => () => {},
      },
    });
    const md = path.join(root, 'review.md');
    const pdf = path.join(root, 'review.pdf');
    fs.writeFileSync(md, '# Finding Review\n\n**Disposition**: FALSE POSITIVE\n');
    fs.writeFileSync(pdf, 'Synthetic PDF');
    const name = `${ID}-threatlint-fp-review-20261201T090000123456Z.pdf`;
    const kept = createPendingWritebacks({ directory: keptDirectory }).keep({
      avit: ID,
      mdPath: md,
      pdfPath: pdf,
      disposition: 'FALSE POSITIVE',
      url: '',
      instance: INSTANCE,
      attachmentName: name,
      plan: { missingSemgrepToken: true, codeSecurity: false },
      error: TIMEOUT,
    });
    assert.deepEqual(batch.keptReviews(), [kept]);
    assert.equal(
      batch.keptReview(kept.id).mdPath,
      path.join(keptDirectory, 'pending-writebacks', kept.id, 'report.md'),
    );
    assert.equal(fs.existsSync(path.join(storeDirectory, 'pending-writebacks')), false);
    const events = [];
    const prepared = batch.prepareRetry({
      id: kept.id,
      awsProfile: PROFILE,
      servicenow: { instance: INSTANCE, clientId: 'client', clientSecret: 'secret' },
    });
    const result = await batch.retryWriteback(prepared, event => events.push(event));
    assert.deepEqual(result, {
      id: kept.id,
      avit: ID,
      kept: false,
      updated: true,
      stage: 'done',
      result: 'closed',
      detail: DONE,
      outcomeUnknown: false,
    });
    assert.deepEqual(
      calls.map(call => call.args.slice(0, 3)),
      [['avit', 'resolve', ID]],
    );
    const folder = path.join(keptDirectory, 'pending-writebacks', kept.id);
    assert.equal(option(calls[0].args, '--report'), path.join(folder, 'report.md'));
    assert.equal(option(calls[0].args, '--pdf'), path.join(folder, 'report.pdf'));
    assert.equal(option(calls[0].args, '--attachment-name'), name);
    assert.deepEqual(calls[0].args.slice(9), [
      '--unless-newer-report',
      '--skip-semgrep',
      '--yes',
      '--aws-profile',
      PROFILE,
    ]);
    assert.ok(events.every(event => !Object.hasOwn(event, 'url')));
    assert.deepEqual(batch.keptReviews(), []);
  });
});

describe('Feature: an update resolve confirmed is never written again', () => {
  const WRITTEN = [
    ['FALSE POSITIVE', FP_RESOLVED, 'closure'],
    ['TRUE POSITIVE', TP_RESOLVED, 'work note'],
  ];
  for (const [disposition, output, what] of WRITTEN)
    for (const [ending, answer, reason] of [
      [
        'it exits 6 after the update',
        {
          code: WRITE_BACK_INCOMPLETE,
          stdout: output,
          stderr: 'ERROR: Semgrep follow-up not recorded\n',
        },
        'Semgrep follow-up not recorded.',
      ],
      [
        'it crashes after the update',
        { code: 1, stdout: output, stderr: TRACEBACK },
        "The ServiceNow update stopped unexpectedly: KeyError: 'sys_id'.",
      ],
      [
        'it is killed after the update',
        { code: null, stdout: output, stderr: 'KeyboardInterrupt\n' },
        'The ServiceNow update was interrupted before it finished: KeyboardInterrupt.',
      ],
    ]) {
      it(`Scenario: Given a ${disposition.toLowerCase()} whose resolve confirmed the update and ${ending}, when the review ends, then it is not kept, since a retry would add the ${what} again`, async t => {
        const f = fixture(t, { disposition, cli: { resolve: answer } });
        await f.run();
        const done = terminal(f);
        assert.equal(done.stage, 'error');
        assert.equal(
          done.detail,
          `${reason} The report and the ${what} are already on the AVIT, so the review is not kept for a retry.`,
        );
        assert.equal(Object.hasOwn(done, 'writeback'), false);
        assert.deepEqual(f.batch.keptReviews(), []);
        assert.deepEqual(f.cleaned(), CLEAN);
      });

      it(`Scenario: Given a kept ${disposition.toLowerCase()} whose retry confirmed the update and ${ending}, when the retry ends, then the kept review is removed`, async t => {
        const { f, id } = await keptReview(t, { disposition, retries: [answer] });
        const { result } = await retry(f, id);
        assert.equal(result.updated, true);
        assert.equal(result.kept, false);
        assert.match(
          result.detail,
          /are already on the AVIT, so the review is not kept for a retry\.$/,
        );
        assert.deepEqual(f.batch.keptReviews(), []);
      });
    }
});

describe('Feature: a retry that cannot record its outcome still ends', () => {
  /** Makes one fs function throw until the returned restore runs (also registered with t.after). */
  function failing(t, name) {
    const original = fs[name];
    const restore = () => {
      fs[name] = original;
    };
    t.after(restore);
    return {
      start: () => {
        fs[name] = () => {
          throw Object.assign(new Error('synthetic disk failure'), { code: 'EIO' });
        };
      },
      restore,
    };
  }

  it('Scenario: Given the kept review cannot be written while its retry fails again, when the retry ends, then its card gets a final error step and the retry reports the failure', async t => {
    const disk = failing(t, 'renameSync');
    const { f, id } = await keptReview(t, {
      retries: [
        () => {
          // entry.json cannot be replaced, so recording this failed attempt throws.
          disk.start();
          return incomplete();
        },
      ],
    });
    const events = [];
    const prepared = f.batch.prepareRetry({ ...f.message, id });
    await assert.rejects(
      f.batch.retryWriteback(prepared, event => events.push(event)),
      /synthetic disk failure/,
    );
    disk.restore();
    const last = events.at(-1);
    assert.equal(last.type, 'avit_item');
    assert.equal(last.done, true);
    assert.equal(last.stage, 'error');
    assert.equal(last.writebackRetry, id);
    // The reason this attempt failed could not be stored, so the card says it.
    assert.equal(last.detail, `The retry could not finish: synthetic disk failure. ${TIMEOUT}`);
    assert.equal(f.batch.keptReviews()[0].attempts, 1);
  });

  it('Scenario: Given a retry whose error says the PATCH may have been applied cannot record it, when a retry is asked for again, then this Workbench still asks for confirmation', async t => {
    const disk = failing(t, 'renameSync');
    const lost = `The report is attached to ${ID}, but the closure was not confirmed: no reply arrived. ${MAY_BE_APPLIED}`;
    const { f, id } = await keptReview(t, {
      retries: [
        () => {
          disk.start();
          return {
            code: WRITE_BACK_INCOMPLETE,
            stdout: '  ✓ Attached report.pdf\n',
            stderr: `ERROR: ${lost}\n`,
          };
        },
      ],
    });
    assert.equal(f.batch.keptReviews()[0].outcomeUnknown, false);
    const events = [];
    await assert.rejects(
      f.batch.retryWriteback(f.batch.prepareRetry({ ...f.message, id }), event =>
        events.push(event),
      ),
      /synthetic disk failure/,
    );
    disk.restore();
    assert.equal(
      events.at(-1).detail,
      `The retry could not finish: synthetic disk failure. ${lost}`,
    );
    // On disk the earlier error stays; this Workbench still remembers the doubt.
    assert.equal(f.batch.keptReviews()[0].attempts, 1);
    assert.equal(f.batch.keptReviews()[0].outcomeUnknown, true);
    assert.throws(() => f.batch.prepareRetry({ ...f.message, id }), { code: 'outcome_unknown' });
  });

  it('Scenario: Given a retry that updated ServiceNow but whose kept review cannot be removed, when it ends, then the review stays with an error that says not to retry it', async t => {
    const disk = failing(t, 'rmSync');
    const { f, id } = await keptReview(t, {
      retries: [
        () => {
          disk.start();
          return { code: 0, stdout: FP_RESOLVED, stderr: '' };
        },
      ],
    });
    const { result } = await retry(f, id);
    disk.restore();
    assert.equal(result.updated, true);
    assert.equal(result.kept, true);
    const [view] = f.batch.keptReviews();
    assert.equal(view.id, id);
    assert.equal(view.alreadyUpdated, true);
    assert.equal(
      view.lastError,
      'ServiceNow was already updated with this review, but it could not be removed here (synthetic disk failure). Discard it; do not retry it.',
    );
    // A retry would write the work note or closure again: refused, confirmed or not, until it is discarded.
    for (const extra of [{}, { confirmed: true }])
      assert.throws(() => f.batch.prepareRetry({ ...f.message, id, ...extra }), {
        status: 409,
        code: 'already_updated',
        message:
          "ServiceNow already has this review's update for AVIT0000001. Discard it: a retry would add the work note or closure again.",
      });
    f.batch.discardWriteback(id);
    assert.deepEqual(f.batch.keptReviews(), []);
  });

  it('Scenario: Given a retry that updated ServiceNow when neither its removal nor its mark can be written, when a retry is asked for again, then this Workbench still refuses it', async t => {
    const removal = failing(t, 'rmSync');
    const rename = failing(t, 'renameSync');
    const { f, id } = await keptReview(t, {
      retries: [
        () => {
          removal.start();
          rename.start();
          return { code: 0, stdout: FP_RESOLVED, stderr: '' };
        },
      ],
    });
    const { result } = await retry(f, id);
    removal.restore();
    rename.restore();
    assert.equal(result.updated, true);
    assert.equal(result.kept, true, 'still listed');
    assert.throws(() => f.batch.prepareRetry({ ...f.message, id, confirmed: true }), {
      code: 'already_updated',
    });
  });
});

describe('Feature: a retry ServiceNow may already have applied needs the user’s confirmation', () => {
  it('Scenario: Given a kept review whose PATCH may have been applied, when a retry is asked for without confirmation, then it is refused before anything runs; with confirmed true it runs', async t => {
    const { f, id } = await keptReview(t, {
      first: { code: null, stdout: '', stderr: '' },
      retries: [{ code: 0, stdout: FP_RESOLVED, stderr: '' }],
    });
    assert.equal(f.batch.keptReviews()[0].outcomeUnknown, true);
    for (const extra of [{}, { confirmed: 'true' }, { confirmed: 1 }])
      assert.throws(() => f.batch.prepareRetry({ ...f.message, id, ...extra }), {
        status: 409,
        code: 'outcome_unknown',
        message:
          'ServiceNow may already have applied part of this update to AVIT0000001. Check the AVIT, then confirm the retry.',
      });
    const { result } = await retry(f, id, { confirmed: true });
    assert.equal(result.updated, true);
    assert.deepEqual(f.batch.keptReviews(), []);
  });

  it('Scenario: Given a kept review with no doubt about its PATCH, when a retry is asked for without confirmation, then it runs', async t => {
    const { f, id } = await keptReview(t, {
      retries: [{ code: 0, stdout: FP_RESOLVED, stderr: '' }],
    });
    assert.equal(f.batch.keptReviews()[0].outcomeUnknown, false);
    const { result } = await retry(f, id);
    assert.equal(result.updated, true);
  });
});

describe('Feature: a retry shares the record claims and update lane of the review sets', () => {
  const { createClaims, claimKey } = require('../lib/review-claims.cjs');
  const { createUpdateLane } = require('../lib/concurrency.cjs');
  const WAITING_FOR_LANE =
    'Waiting for another service update to finish (updates run one at a time across the Workbench)';

  /** Holds the update lane, as another set's update does, until the returned free() is called. */
  async function busyLane(updateLane) {
    let free;
    const busy = updateLane(
      () =>
        new Promise(resolve => {
          free = resolve;
        }),
    );
    await until(() => typeof free === 'function');
    return () => {
      free();
      return busy;
    };
  }

  it('Scenario: Given a set holding the kept review’s AVIT, when the review is retried, then it is refused naming that set before anything runs, and the retry runs once the set lets go', async t => {
    const claims = createClaims();
    const { f, id } = await keptReview(t, { claims });
    const set = claims.join({ runId: 'run-9', name: 'Set 9' });
    const held = set.claim(claimKey(INSTANCE, ID));
    const before = f.calls.length;
    assert.throws(
      () => f.batch.prepareRetry({ ...f.message, id }),
      error => {
        assert.equal(error.status, 409);
        assert.equal(error.code, 'record_in_review_set');
        assert.equal(
          error.message,
          `${ID} is being reviewed in Set 9. Retry this update once that set has finished with it; a newer review that reaches ServiceNow replaces the kept one.`,
        );
        return true;
      },
    );
    assert.equal(f.calls.length, before);
    assert.equal(f.batch.keptReviews()[0].attempts, 1);
    held.release(null);
    set.leave();
    const { result } = await retry(f, id);
    assert.equal(result.updated, true);
  });

  it('Scenario: Given a prepared retry, when it runs, then the AVIT is held under the retry’s name until it ends, and a set that waited for it sees the retry’s result', async t => {
    const claims = createClaims();
    const resolving = gate();
    const { f, id } = await keptReview(t, {
      claims,
      retries: [
        async () => {
          await resolving.promise;
        },
      ],
    });
    const prepared = f.batch.prepareRetry(
      { ...f.message, id },
      { runId: 'run-1', name: 'the ServiceNow update retry of Set 1' },
    );
    const events = [];
    const running = f.batch.retryWriteback(prepared, event => events.push(event));
    assert.deepEqual(claims.holder(claimKey(INSTANCE, ID)), {
      runId: 'run-1',
      name: 'the ServiceNow update retry of Set 1',
    });
    const set = claims.join({ runId: 'run-2', name: 'Set 2' });
    const offer = set.claim(claimKey(INSTANCE, ID));
    assert.equal(offer.owned, false);
    resolving.release();
    const outcome = await offer.wait;
    const result = await running;
    assert.equal(result.updated, true);
    assert.equal(outcome.stage, 'done');
    assert.equal(outcome.writebackRetry, id);
    assert.equal(outcome, events.at(-1));
    assert.equal(claims.holder(claimKey(INSTANCE, ID)), null);
    set.leave();
  });

  it('Scenario: Given a prepared retry that is given back unused, when it is released, then the AVIT is free again', async t => {
    const claims = createClaims();
    const { f, id } = await keptReview(t, { claims });
    const prepared = f.batch.prepareRetry({ ...f.message, id });
    assert.deepEqual(claims.holder(claimKey(INSTANCE, ID)), {
      runId: null,
      name: 'a ServiceNow update retry',
    });
    f.batch.releaseRetry(prepared);
    assert.equal(claims.holder(claimKey(INSTANCE, ID)), null);
  });

  it('Scenario: Given another update holding the lane, when a kept review is retried, then it says it waits for the lane and resolves once the lane is free', async t => {
    const updateLane = createUpdateLane();
    const { f, id } = await keptReview(t, { updateLane });
    const free = await busyLane(updateLane);
    const events = [];
    const running = f.batch.retryWriteback(f.batch.prepareRetry({ ...f.message, id }), event =>
      events.push(event),
    );
    await until(() => events.length > 0);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(
      events.map(event => [event.stage, event.detail, event.writebackRetry, !!event.done]),
      [['resolving', WAITING_FOR_LANE, id, false]],
    );
    assert.equal(f.command('resolve').length, 1);
    await free();
    const result = await running;
    assert.equal(result.updated, true);
    assert.equal(f.command('resolve').length, 2);
  });

  it('Scenario: Given a retry waiting for the lane, when the Workbench closes, then nothing is written, the review stays kept as it was, and the AVIT is free for a set', async t => {
    const claims = createClaims();
    const updateLane = createUpdateLane();
    const { f, id } = await keptReview(t, { claims, updateLane });
    const free = await busyLane(updateLane);
    const controller = new AbortController();
    const events = [];
    const running = f.batch.retryWriteback(
      f.batch.prepareRetry({ ...f.message, id }),
      event => events.push(event),
      { signal: controller.signal },
    );
    await until(() => events.length > 0);
    controller.abort();
    const result = await running;
    const detail =
      'The Workbench closed before this ServiceNow update was retried; nothing was written. The finished review is still kept.';
    assert.deepEqual(result, {
      id,
      avit: ID,
      kept: true,
      updated: false,
      stage: 'error',
      result: 'error',
      detail,
      outcomeUnknown: false,
    });
    const final = events.at(-1);
    assert.equal(final.done, true);
    assert.equal(final.detail, detail);
    assert.equal(final.writeback.id, id);
    assert.equal(final.writebackRetry, id);
    assert.equal(f.command('resolve').length, 1);
    const [view] = f.batch.keptReviews();
    assert.equal(view.attempts, 1);
    assert.equal(view.lastError, TIMEOUT);
    const set = claims.join({ name: 'Set 2' });
    assert.equal(set.claim(claimKey(INSTANCE, ID)).owned, true);
    set.leave();
    await free();
  });
});
