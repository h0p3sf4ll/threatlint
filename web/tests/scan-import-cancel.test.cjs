'use strict';

/**
 * Feature: a live scan import can be stopped.
 *
 * cancel(id) and POST /api/scan-import/:id/cancel stop a queued or running import, which ends with
 * the terminal status 'cancelled' and can never be posted. Admission is one import at a time here
 * (THREATLINT_BATCH_CONCURRENCY=1), so a second upload waits in the queue. The model is a stand-in
 * that answers only when its signal aborts; no network or Python is used.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-cancel-'));
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');
process.env.THREATLINT_BATCH_CONCURRENCY = '1';

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const scan = require('../lib/scan-import.cjs');
const { createStore } = require('../lib/store.cjs');
const { registerScanImportRoutes } = require('../lib/routes/scan-import.cjs');
const { PERMISSIONS, requiredPermission } = require('../lib/rbac.cjs');

after(() => {
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const INVICTI = fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'));
const STOPPED = 'Stopped before triage finished. Nothing was posted.';
const MODEL = { provider: 'lmstudio', model: 'stub' };

const fakeReports = () => ({
  save: async () => ({ id: 'report-1', pdfPath: null }),
  find: () => null,
  metadata: () => null,
});

/** A model stand-in that holds every call until its signal aborts; `called` settles on the first. */
function heldModel() {
  const calls = [];
  let started;
  const called = new Promise(resolve => {
    started = resolve;
  });
  const override = ({ signal }) =>
    new Promise((_resolve, reject) => {
      calls.push(signal);
      started();
      signal.addEventListener(
        'abort',
        () => reject(Object.assign(new Error('Cancelled'), { name: 'AbortError' })),
        { once: true },
      );
    });
  return { calls, called, override };
}

/** Imports over a private store whose model is `override`; every update event is recorded. */
function imports(t, override) {
  const root = fs.mkdtempSync(path.join(SANDBOX, 'store-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const running = scan.createScanImports({
    store: createStore(root),
    reports: fakeReports(),
    override,
  });
  t.after(() => running.close());
  const events = [];
  running.subscribe(event => events.push(event));
  const persisted = () => JSON.parse(fs.readFileSync(path.join(root, 'scan-imports.json'), 'utf8'));
  const upload = () =>
    running.create({ filename: 'invicti.json', content: INVICTI, fields: { ...MODEL } });
  return { running, events, persisted, upload };
}

/** The status and message of a rejection, so a scenario can compare both at once. */
const refusal = promise =>
  promise.then(
    () => null,
    error => ({ status: error.status, message: error.message }),
  );

describe('Feature: cancel() stops a live import', () => {
  it('Scenario: Given an import waiting on its model, when it is cancelled, then it ends cancelled with nothing saved or posted, and the end is broadcast and persisted', async t => {
    const model = heldModel();
    const { running, events, persisted, upload } = imports(t, model.override);
    const created = await upload();
    await model.called;
    assert.equal(running.get(created.job.id).status, 'triaging');

    assert.deepEqual(running.cancel(created.job.id), { id: created.job.id, accepted: true });
    await created.done;

    const job = running.get(created.job.id);
    assert.equal(job.status, 'cancelled');
    assert.equal(job.error, STOPPED);
    assert.equal(job.detail, '');
    assert.equal(job.reportId, null, 'no report is saved');
    assert.equal(model.calls[0].aborted, true, 'the model call was aborted');
    assert.equal(running.active, false);
    const last = events.at(-1);
    assert.deepEqual(
      [last.type, last.id, last.status, last.detail, last.scanImport.status],
      ['scan_import_update', job.id, 'cancelled', '', 'cancelled'],
    );
    assert.deepEqual(
      persisted().map(row => [row.id, row.status, row.error]),
      [[job.id, 'cancelled', STOPPED]],
    );
  });

  it('Scenario: Given a queued import behind a running one, when the queued one is cancelled, then it leaves the queue without reaching the model and the running one carries on', async t => {
    const model = heldModel();
    const { running, upload } = imports(t, model.override);
    const first = await upload();
    await model.called;
    const second = await upload();
    assert.equal(running.get(second.job.id).status, 'queued');

    assert.deepEqual(running.cancel(second.job.id), { id: second.job.id, accepted: true });
    await second.done;

    assert.equal(running.get(second.job.id).status, 'cancelled');
    assert.equal(running.get(second.job.id).error, STOPPED);
    assert.equal(model.calls.length, 1, 'only the running import reached the model');
    assert.equal(running.get(first.job.id).status, 'triaging');
    assert.equal(running.active, true);
    running.cancel(first.job.id);
    await first.done;
    assert.equal(running.get(first.job.id).status, 'cancelled');
  });

  it('Scenario: Given a cancelled import, when it is cancelled again or posted, then the stop is not accepted and both kinds of post are refused with 409', async t => {
    const model = heldModel();
    const { running, upload } = imports(t, model.override);
    const created = await upload();
    await model.called;
    running.cancel(created.job.id);
    await created.done;
    const id = created.job.id;

    assert.deepEqual(running.cancel(id), { id, accepted: false });
    const refused = { status: 409, message: 'The import is cancelled; post once triage is done' };
    assert.deepEqual(
      await refusal(running.post(id, { avit: 'AVIT0042599', confirm: true })),
      refused,
    );
    assert.deepEqual(
      await refusal(running.postScanner(id, { tool: 'dojo', confirm: true })),
      refused,
    );
    assert.equal(running.get(id).status, 'cancelled');
  });

  it('Scenario: Given a finished import and an unknown id, when each is cancelled, then the finished one is not accepted and the unknown one is a 404', async t => {
    const { running } = imports(t);
    const created = await running.create({ filename: 'invicti.json', content: INVICTI });
    await created.done;
    assert.equal(running.get(created.job.id).status, 'done');

    assert.deepEqual(running.cancel(created.job.id), { id: created.job.id, accepted: false });
    assert.equal(running.get(created.job.id).status, 'done');
    assert.throws(() => running.cancel('missing'), {
      status: 404,
      message: 'Scan import not found',
    });
  });

  it('Scenario: Given an import waiting on its model, when the runner closes, then the import ends as an error, not as stopped', async t => {
    const model = heldModel();
    const { running, upload } = imports(t, model.override);
    const created = await upload();
    await model.called;
    await running.close();
    const job = running.get(created.job.id);
    assert.equal(job.status, 'error');
    assert.notEqual(job.error, STOPPED);
  });
});

describe('Feature: POST /api/scan-import/:id/cancel', () => {
  async function serve(t, running) {
    const app = express();
    app.use(express.json());
    registerScanImportRoutes(app, { scanImports: running });
    const server = await new Promise(resolve => {
      const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
    });
    t.after(() => new Promise(resolve => server.close(resolve)));
    const base = `http://127.0.0.1:${server.address().port}`;
    return async route => {
      const response = await fetch(base + route, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      return { status: response.status, body: await response.json() };
    };
  }

  it('Scenario: Given a running import, when its cancel route is posted twice and an unknown id once, then the first stop is accepted, the second is not, and the unknown id is a 404', async t => {
    const model = heldModel();
    const { running, upload } = imports(t, model.override);
    const created = await upload();
    await model.called;
    const post = await serve(t, running);
    const route = `/api/scan-import/${created.job.id}/cancel`;

    assert.deepEqual(await post(route), {
      status: 200,
      body: { id: created.job.id, accepted: true },
    });
    await created.done;
    assert.deepEqual(await post(route), {
      status: 200,
      body: { id: created.job.id, accepted: false },
    });
    assert.deepEqual(await post('/api/scan-import/missing/cancel'), {
      status: 404,
      body: { error: 'Scan import not found' },
    });
  });

  it('Scenario: Given the hosted gateway, when it classifies the cancel route, then it needs the review permission like the other scan-import posts, which a viewer lacks', () => {
    const id = '1b4e28ba-2fa1-41d2-883f-0016d3cca427';
    const cancel = requiredPermission('POST', `/api/scan-import/${id}/cancel`);
    assert.equal(cancel, 'review');
    for (const route of [
      '/api/scan-import',
      `/api/scan-import/${id}/servicenow`,
      `/api/scan-import/${id}/scanner`,
    ])
      assert.equal(requiredPermission('POST', route), cancel, route);
    // Express matches routes case-insensitively and with a trailing slash; so does the gateway.
    assert.equal(requiredPermission('post', `/API/Scan-Import/${id}/Cancel/`), 'review');
    assert.equal(PERMISSIONS.viewer.review, false);
    assert.equal(PERMISSIONS.analyst.review, true);
  });
});
