'use strict';

/**
 * Feature: an import that names a ServiceNow record attaches its report to that record once triage is
 * done, keeps the outcome in job.upload, and can upload again on request.
 *
 * createScanImports runs on a private store with a fake report store and a stateful fake ServiceNow
 * instance (an injected fetch); the one-page summary renderer is replaced, so no Python runs and
 * nothing reaches the network. The ServiceNow connection is the profile's saved one, set through the
 * THREATLINT_SNOW_* variables.
 */
require('node:v8').setFlagsFromString('--expose-gc');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-record-upload-'));
const ENV_NAMES = [
  'THREATLINT_HOME',
  'THREATLINT_SNOW_INSTANCE',
  'THREATLINT_SNOW_CLIENT_ID',
  'THREATLINT_SNOW_CLIENT_SECRET',
  'THREATLINT_SNOW_ISST_TABLE',
  'THREATLINT_SNOW_ALLOWED_HOSTS',
  'THREATLINT_PROFILE_WORKER',
];
const previousEnv = Object.fromEntries(ENV_NAMES.map(name => [name, process.env[name]]));
for (const name of ENV_NAMES) delete process.env[name];
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');

const { describe, it, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const scan = require('../lib/scan-import.cjs');
const { createStore } = require('../lib/store.cjs');
const onePager = require('../lib/one-pager.cjs');
const { registerScanImportRoutes } = require('../lib/routes/scan-import.cjs');
const { createClaims, claimKey } = require('../lib/review-claims.cjs');
const { createWorkScope, scopeKey } = require('../lib/work-scope.cjs');
const { createUpdateLane } = require('../lib/concurrency.cjs');
const { until, holdLane } = require('./helpers/wait.cjs');
const { createManualWrites } = require('../lib/manual-writes.cjs');

after(() => {
  for (const name of ENV_NAMES) {
    if (previousEnv[name] === undefined) delete process.env[name];
    else process.env[name] = previousEnv[name];
  }
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const INVICTI = fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'));
const INSTANCE = 'https://example.service-now.com';
const SETTINGS = 'Settings → Integrations → ServiceNow AVR';
const SYS_ID = 'c'.repeat(32);
const AVIT = 'AVIT0042599';
const AVIT2 = 'AVIT0042600';
const ISST = 'ISST0012345';
const SCTASK = 'SCTASK0012345';
const ISST_TABLE = 'x_example_information_security_task';
const AVIT_TABLE = 'sn_vul_app_vulnerable_item';
const INTERRUPTED =
  'Interrupted: the Workbench restarted before the upload finished. Retry the upload.';
const POST_INTERRUPTED =
  'Interrupted: the Workbench restarted before the post finished. Post it again with Post to ServiceNow…';

const connect = () =>
  Object.assign(process.env, {
    THREATLINT_SNOW_INSTANCE: INSTANCE,
    THREATLINT_SNOW_CLIENT_ID: 'fixture-client',
    THREATLINT_SNOW_CLIENT_SECRET: 'fixture-secret',
  });
const disconnect = () => {
  for (const name of [
    'THREATLINT_SNOW_INSTANCE',
    'THREATLINT_SNOW_CLIENT_ID',
    'THREATLINT_SNOW_CLIENT_SECRET',
  ])
    delete process.env[name];
};

const reply = (body, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: () => null },
  json: async () => body,
});

/**
 * A stateful ServiceNow instance with one ISST, one SCTASK and readable AVITs. Every request is
 * recorded with the step that sends it; `failing[step]` answers that step instead when it returns a
 * reply (or throws).
 */
function serviceNow() {
  const calls = [];
  const failing = {};
  const stored = [];
  let uploads = 0;
  async function fetchImpl(url, options = {}) {
    const target = new URL(url);
    const params = target.searchParams;
    const method = options.method || 'GET';
    const step =
      target.pathname === '/oauth_token.do'
        ? 'token'
        : target.pathname === '/api/now/attachment/file'
          ? 'upload'
          : target.pathname === '/api/now/attachment'
            ? 'list'
            : method === 'DELETE'
              ? 'delete'
              : method === 'PATCH'
                ? 'update-record'
                : 'lookup';
    calls.push({ step, method, url: target, options });
    const override = failing[step] && (await failing[step](url, options));
    if (override) return override;
    if (step === 'token') return reply({ access_token: 'fixture-token' });
    if (step === 'upload') {
      const sysId = (++uploads).toString(16).padStart(32, 'd');
      stored.push({
        sys_id: sysId,
        file_name: params.get('file_name'),
        table_name: params.get('table_name'),
        table_sys_id: params.get('table_sys_id'),
      });
      return reply({ result: { sys_id: sysId } });
    }
    if (step === 'list') {
      const query = params.get('sysparm_query') || '';
      const table = /table_name=([^^]+)/.exec(query)?.[1];
      return reply({ result: stored.filter(row => row.table_name === table) });
    }
    if (step === 'delete') {
      const id = target.pathname.split('/').pop();
      stored.splice(0, stored.length, ...stored.filter(row => row.sys_id !== id));
      return reply({});
    }
    if (step === 'update-record') {
      const body = JSON.parse(options.body);
      return reply({ result: { state: body.state || '1', substate: body.substate || '' } });
    }
    const number = (params.get('sysparm_query') || '').slice('number='.length);
    if (
      target.pathname === `/api/now/table/${AVIT_TABLE}` &&
      /^AVIT004259\d|^AVIT004260\d/.test(number)
    )
      return reply({
        result: [{ sys_id: { value: SYS_ID }, number: { value: number }, source: { value: '' } }],
      });
    if (target.pathname === '/api/now/table/task' && number === ISST)
      return reply({ result: [{ sys_id: SYS_ID, number, sys_class_name: { value: ISST_TABLE } }] });
    if (target.pathname === `/api/now/table/${ISST_TABLE}` && number === ISST)
      return reply({ result: [{ sys_id: SYS_ID, number }] });
    if (target.pathname === '/api/now/table/sc_task' && number === SCTASK)
      return reply({ result: [{ sys_id: SYS_ID, number }] });
    return reply({ result: [] });
  }
  return { fetchImpl, calls, failing };
}

/** A saved Finding Review with a PDF and its Markdown, as the report store finds it. */
function savedReview(root) {
  const pdfPath = path.join(root, 'review.pdf');
  const mdPath = path.join(root, 'review.md');
  fs.writeFileSync(pdfPath, '%PDF-record-upload');
  fs.writeFileSync(mdPath, '# Finding Review\n');
  return { id: 'report-1', title: 'Finding Review', pdfPath, mdPath };
}

/**
 * The import runner on a private store, a fake ServiceNow, and the events it sends. `report: false`
 * gives a report store that no longer finds the saved report; `manualWrites` is the Workbench's
 * (manual-writes.cjs), its review-set claims and update lane, when a scenario needs them.
 */
function runner(t, { report = true, manualWrites, work } = {}) {
  const root = fs.mkdtempSync(path.join(SANDBOX, 'store-'));
  const review = savedReview(root);
  const reports = {
    save: async () => ({ id: review.id, pdfPath: review.pdfPath }),
    find: id => (report && id === review.id ? { report: review } : null),
    metadata: found => ({ id: found.id, title: found.title }),
  };
  const snow = serviceNow();
  const imports = scan.createScanImports({
    store: createStore(root),
    reports,
    integrations: { fetchImpl: snow.fetchImpl },
    manualWrites,
    work,
  });
  const events = [];
  imports.subscribe(event => events.push(event));
  t.after(() => imports.close());
  t.mock.method(onePager, 'optionalAttachment', async (_mdPath, name) => ({
    name: `${onePager.PREFIX}${name}`,
    content: Buffer.from('%PDF-one-pager'),
    type: 'application/pdf',
  }));
  t.mock.method(onePager, 'attachment', async (_mdPath, name) => ({
    name: `${onePager.PREFIX}${name}`,
    content: Buffer.from('%PDF-one-pager'),
    type: 'application/pdf',
  }));
  const index = () => JSON.parse(fs.readFileSync(path.join(root, 'scan-imports.json'), 'utf8'));
  return { imports, snow, events, index, root, reports };
}

/** A gate a fake step waits at: `reached` settles when the step first arrives, `open()` lets it go on. */
function gate() {
  let open;
  let arrived;
  const opened = new Promise(resolve => {
    open = resolve;
  });
  const reached = new Promise(resolve => {
    arrived = resolve;
  });
  return {
    reached,
    open,
    async wait() {
      arrived();
      await opened;
    },
  };
}

/** Imports the Invicti fixture with `fields` and waits for triage and the upload after it. */
async function imported(imports, fields) {
  const created = await imports.create({ filename: 'invicti.json', content: INVICTI, fields });
  await created.done;
  return imports.get(created.job.id);
}

const attachmentUploads = snow =>
  snow.calls
    .filter(call => call.step === 'upload')
    .map(call => [call.url.searchParams.get('table_name'), call.url.searchParams.get('file_name')]);

beforeEach(connect);

describe('Feature: an import that names a record uploads its report once triage is done', () => {
  for (const [kind, fields, number, table] of [
    ['an ISST', { number: ISST.toLowerCase() }, ISST, ISST_TABLE],
    ['an SCTASK', { number: SCTASK }, SCTASK, 'sc_task'],
    ['an AVIT', { avit: AVIT }, AVIT, AVIT_TABLE],
  ])
    it(`Scenario: Given ${kind} and a saved ServiceNow connection, when the import finishes, then the report and its one-page summary are attached and job.upload records the success`, async t => {
      const { imports, snow, events, index } = runner(t);
      const job = await imported(imports, fields);
      assert.equal(job.status, 'done');
      assert.equal(job.error, undefined);
      const { upload } = job;
      assert.deepEqual(
        [upload.trigger, upload.state, upload.attempts, upload.message],
        ['auto', 'succeeded', 1, `Uploaded to ${number}.`],
      );
      assert.ok(upload.finishedAt >= upload.startedAt);
      assert.equal(upload.records.length, 1);
      const [record] = upload.records;
      assert.deepEqual(Object.keys(record), [
        'number',
        'state',
        'url',
        'attachments',
        'removed',
        'message',
        'finishedAt',
      ]);
      assert.equal(record.number, number);
      assert.equal(record.state, 'succeeded');
      assert.equal(record.url, `${INSTANCE}/nav_to.do?uri=${table}.do?sys_id=${SYS_ID}`);
      assert.equal(record.removed, 0);
      assert.match(record.attachments[0], new RegExp(`^${number}-threatlint-review-.+\\.pdf$`));
      assert.equal(record.attachments[1], `${onePager.PREFIX}${record.attachments[0]}`);
      assert.deepEqual(
        attachmentUploads(snow).map(([name]) => name),
        [table, table],
      );
      assert.equal(
        snow.calls.some(call => call.step === 'update-record'),
        false,
        'an automatic upload never closes or notes a record',
      );
      const { retryable, completable, ...persisted } = upload;
      assert.deepEqual(
        [retryable, completable],
        [false, false],
        'a complete upload has nothing to retry',
      );
      assert.deepEqual(index()[0].upload, persisted, 'scan-imports.json keeps the outcome');
      const states = events
        .filter(event => event.type === 'scan_import_update' && event.scanImport.upload)
        .map(event => event.scanImport.upload.state);
      assert.equal(states[0], 'uploading');
      assert.equal(states.at(-1), 'succeeded');
    });

  it('Scenario: Given a finding-id=AVIT mapping, when the import finishes, then the report is attached to each distinct AVIT in mapping order, and nothing else changes', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { avit: `FR-002=${AVIT2}\nFR-001=${AVIT}` });
    assert.equal(job.upload.state, 'succeeded');
    assert.equal(job.upload.message, `Uploaded to ${AVIT2} and ${AVIT}.`);
    assert.deepEqual(
      job.upload.records.map(record => [record.number, record.state]),
      [
        [AVIT2, 'succeeded'],
        [AVIT, 'succeeded'],
      ],
    );
    assert.equal(attachmentUploads(snow).length, 4);
    assert.equal(
      snow.calls.some(call => call.step === 'update-record'),
      false,
    );
  });

  it('Scenario: Given an import without a record, when it finishes, then upload stays null and ServiceNow is never called', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, {});
    assert.equal(job.status, 'done');
    assert.equal(job.upload, null);
    assert.deepEqual(snow.calls, []);
  });

  // Post to ServiceNow… posts to one record, so it is not where a mapping is posted: the mapping came
  // from the API or an MCP client, which can post it, or the report is attached by hand.
  it('Scenario: Given a mapping to more AVITs than one upload takes, when the import finishes, then the upload failed before any request and says how the mapping can be posted, not with Post to ServiceNow…', async t => {
    const { imports, snow } = runner(t);
    const mapping = Array.from(
      { length: 26 },
      (_, index) => `FP-${String(index + 1).padStart(3, '0')}=AVIT00${42500 + index}`,
    ).join('\n');
    const job = await imported(imports, { avit: mapping });
    assert.equal(job.status, 'done');
    assert.deepEqual(
      [job.upload.state, job.upload.records, job.upload.message],
      [
        'failed',
        [],
        "Not uploaded: This import maps findings to 26 AVITs; an upload attaches the report to at most 25. Post the mapping with POST /api/scan-import/:id/servicenow or the post_import_review MCP tool, which also applies each AVIT's verdict, or download the report from the Report library and attach it in ServiceNow.",
      ],
    );
    assert.doesNotMatch(job.upload.message, /with Post to ServiceNow…/);
    assert.deepEqual(snow.calls, []);
  });
});

describe('Feature: a failed upload is recorded with its step and leaves the import done', () => {
  it('Scenario: Given the OAuth token request is refused with 403, when an ISST import finishes, then the import is done and job.upload names the step, the status and the remedy', async t => {
    const { imports, snow, index } = runner(t);
    snow.failing.token = () => reply({ error: 'access_denied' }, 403);
    const job = await imported(imports, { number: ISST });
    assert.equal(job.status, 'done');
    assert.equal(job.error, undefined);
    const reason = `ServiceNow rejected the OAuth token request (HTTP 403). Check the client ID and secret in ${SETTINGS}, and ask the ServiceNow admin to allow the client-credentials grant for this OAuth application.`;
    assert.deepEqual(job.upload.records, [
      {
        number: ISST,
        state: 'failed',
        step: 'token',
        upstreamStatus: 403,
        message: `Could not upload the report to ${ISST}: ${reason}`,
        finishedAt: job.upload.records[0].finishedAt,
      },
    ]);
    assert.deepEqual(
      [job.upload.trigger, job.upload.state, job.upload.message],
      ['auto', 'failed', `Not uploaded to ${ISST}: ${reason}`],
    );
    assert.equal(index()[0].upload.state, 'failed');
  });

  it('Scenario: Given an SCTASK that does not exist, when the import finishes, then the lookup step says no such record exists or is visible', async t => {
    const { imports } = runner(t);
    const job = await imported(imports, { number: 'SCTASK0099999' });
    const [record] = job.upload.records;
    assert.deepEqual([record.step, record.code], ['lookup', 'review_ticket_unreadable']);
    assert.equal(
      record.message,
      'Could not upload the report to SCTASK0099999: no record SCTASK0099999 exists in the sc_task table, or the integration account cannot see it (the lookup returned no rows). Check the number; if it is right, ask the ServiceNow admin for read access to the record.',
    );
  });

  // retryable is only for an upload that failed (the agreed shape); an upload that succeeded with a
  // warning a retry clears is completable instead, and the UI offers Retry upload for either.
  it('Scenario: Given the one-page summary upload fails after the report was attached, when the import finishes, then the upload succeeded with a warning that names what failed, the record keeps its link, and it is completable, not retryable', async t => {
    const { imports, snow } = runner(t);
    snow.failing.upload = url =>
      new URL(url).searchParams.get('file_name').startsWith(onePager.PREFIX)
        ? reply({}, 413)
        : null;
    const job = await imported(imports, { number: SCTASK });
    const [record] = job.upload.records;
    const warning = `its one-page summary was not: ServiceNow rejected the one-page summary upload (HTTP 413). The file is larger than this instance accepts as an attachment; ask the ServiceNow admin to raise the attachment size limit.`;
    assert.deepEqual(Object.keys(record), [
      'number',
      'state',
      'url',
      'attachments',
      'removed',
      'step',
      'upstreamStatus',
      'message',
      'warning',
      'finishedAt',
    ]);
    assert.deepEqual(
      [record.state, record.step, record.upstreamStatus, record.warning],
      ['succeeded', 'upload-summary', 413, warning],
    );
    assert.equal(record.url, `${INSTANCE}/nav_to.do?uri=sc_task.do?sys_id=${SYS_ID}`);
    assert.match(record.attachments[0], new RegExp(`^${SCTASK}-threatlint-review-.+\\.pdf$`));
    assert.equal(record.attachments.length, 1, 'only the report is on the record');
    assert.equal(record.message, `The report was attached to ${SCTASK}, but ${warning}`);
    assert.deepEqual(
      [job.upload.state, job.upload.message, job.upload.retryable, job.upload.completable],
      ['succeeded', `Uploaded to ${SCTASK}, but ${warning}`, false, true],
    );
  });

  it('Scenario: Given a reason longer than 500 characters after the report was attached, when it is recorded, then the record’s warning keeps at most 500 and the summary line repeats it', () => {
    const { trackUpload } = require('../lib/scan-import/record-upload.cjs');
    const job = { id: 'job-long' };
    const tracker = trackUpload(job, (target, changes) => Object.assign(target, changes), {
      trigger: 'auto',
      numbers: [SCTASK],
    });
    const reason = 'ServiceNow answered with a long explanation of the refusal. '.repeat(12);
    tracker.failed(
      SCTASK,
      Object.assign(new Error(`The report was attached to ${SCTASK}, but ${reason}`), {
        record: SCTASK,
        step: 'upload-summary',
        attached: [{ name: `${SCTASK}-threatlint-review-1.pdf`, sysId: SYS_ID }],
        url: `${INSTANCE}/nav_to.do?uri=sc_task.do?sys_id=${SYS_ID}`,
      }),
    );
    tracker.finish();
    const [record] = job.upload.records;
    assert.equal(record.state, 'succeeded');
    assert.ok(record.warning.length <= 500, `${record.warning.length} characters`);
    assert.ok(record.warning.startsWith('ServiceNow answered with a long explanation'));
    assert.ok(record.message.startsWith(`The report was attached to ${SCTASK}, but `));
    assert.equal(job.upload.message, `Uploaded to ${SCTASK}, but ${record.warning}`);
  });

  it('Scenario: Given a failure reason longer than 500 characters with a token in it, when it is recorded, then the record keeps at most 500 characters ending in an ellipsis, the token redacted, and the summary line ends the same way', () => {
    const { trackUpload } = require('../lib/scan-import/record-upload.cjs');
    const job = { id: 'job-long-failure' };
    const tracker = trackUpload(job, (target, changes) => Object.assign(target, changes), {
      trigger: 'auto',
      numbers: [SCTASK],
    });
    const remedy = 'Connect ServiceNow for your profile in Settings, then retry. '.repeat(10);
    tracker.failed(
      SCTASK,
      Object.assign(
        new Error(
          `Could not upload the report to ${SCTASK}: the token sk-live0123456789abcdef was refused. ${remedy}`,
        ),
        { record: SCTASK, step: 'token', upstreamStatus: 401 },
      ),
    );
    tracker.finish();
    const [record] = job.upload.records;
    assert.equal(record.state, 'failed');
    assert.ok(record.message.length <= 500, `${record.message.length} characters`);
    assert.ok(record.message.endsWith('…'), 'a cut message says it was cut');
    assert.match(record.message, /\[REDACTED\]/);
    assert.doesNotMatch(record.message, /sk-live/);
    assert.ok(job.upload.message.endsWith('…'));
    assert.doesNotMatch(job.upload.message, /sk-live/);
  });

  it('Scenario: Given no saved ServiceNow connection, when an AVIT import finishes, then the credentials step says ServiceNow is not connected for this profile before any request', async t => {
    disconnect();
    const { imports, snow } = runner(t);
    const job = await imported(imports, { avit: AVIT });
    const [record] = job.upload.records;
    assert.equal(record.step, 'credentials');
    assert.match(
      record.message,
      new RegExp(
        `^Could not upload the report to ${AVIT}: ServiceNow is not connected for this profile\\. No client ID and secret are saved\\. `,
      ),
    );
    assert.deepEqual(snow.calls, []);
  });

  it('Scenario: Given the saved report is gone, when the import finishes, then the upload-report step says there is nothing to attach', async t => {
    const { imports, snow } = runner(t, { report: false });
    const job = await imported(imports, { number: ISST });
    assert.deepEqual(
      [job.upload.records[0].step, job.upload.records[0].code],
      ['upload-report', 'report_unavailable'],
    );
    assert.deepEqual(snow.calls, []);
  });

  it('Scenario: Given one of two AVITs fails, when the import finishes, then the other keeps its success and the summary names both', async t => {
    const { imports, snow } = runner(t);
    snow.failing.lookup = url =>
      new URL(url).searchParams.get('sysparm_query') === `number=${AVIT2}` ? reply({}, 403) : null;
    const job = await imported(imports, { avit: `FR-001=${AVIT}\nFR-002=${AVIT2}` });
    assert.deepEqual(
      job.upload.records.map(record => [record.number, record.state, record.step ?? null]),
      [
        [AVIT, 'succeeded', null],
        [AVIT2, 'failed', 'lookup'],
      ],
    );
    assert.equal(
      job.upload.message,
      `Uploaded to ${AVIT}. Not uploaded to ${AVIT2}: ServiceNow refused to read ${AVIT2} from the ${AVIT_TABLE} table (HTTP 403). Give the integration account read access to the ${AVIT_TABLE} table, then retry.`,
    );
    assert.equal(job.upload.state, 'failed');
  });

  it('Scenario: Given the runner closes during an upload, when it has stopped, then the upload failed as interrupted, the import is done, and scan-imports.json keeps that', async t => {
    const { imports, snow, index } = runner(t);
    let reached;
    const uploading = new Promise(resolve => (reached = resolve));
    snow.failing.upload = (_url, options) =>
      new Promise((_resolve, reject) => {
        reached();
        options.signal.addEventListener('abort', () => reject(options.signal.reason));
      });
    const created = await imports.create({
      filename: 'invicti.json',
      content: INVICTI,
      fields: { number: SCTASK },
    });
    await uploading;
    await imports.close();
    const job = imports.get(created.job.id);
    assert.equal(job.status, 'done');
    assert.equal(job.upload.retryable, true, 'an interrupted automatic upload can be retried');
    assert.equal(job.upload.completable, false);
    assert.deepEqual(
      [
        job.upload.state,
        job.upload.message,
        job.upload.records[0].state,
        job.upload.records[0].message,
      ],
      ['failed', INTERRUPTED, 'failed', INTERRUPTED],
    );
    const { retryable, completable, ...persisted } = job.upload;
    assert.deepEqual(index()[0].upload, persisted);
  });
});

describe('Feature: an upload can be started again', () => {
  it('Scenario: Given a failed automatic upload, when it is retried with confirmation, then it answers pending at once and then succeeds as attempt 2', async t => {
    const { imports, snow } = runner(t);
    snow.failing.token = () => reply({}, 401);
    const job = await imported(imports, { number: ISST });
    assert.equal(job.upload.state, 'failed');
    delete snow.failing.token;
    const answered = await imports.upload(job.id, { confirm: true });
    assert.deepEqual(
      [answered.upload.trigger, answered.upload.state, answered.upload.attempts],
      ['retry', 'pending', 2],
    );
    assert.equal(answered.upload.message, `Waiting to upload the report to ${ISST}.`);
    assert.equal(answered.findings.length, job.findings.length, 'the answer is the job summary');
    await imports.idle();
    const retried = imports.get(job.id);
    assert.deepEqual(
      [retried.upload.trigger, retried.upload.state, retried.upload.attempts],
      ['retry', 'succeeded', 2],
    );
    assert.equal(retried.upload.message, `Uploaded to ${ISST}.`);
  });

  it('Scenario: Given an import without a record, when an upload is started with an SCTASK number, then the import keeps that number and the report is attached', async t => {
    const { imports } = runner(t);
    const job = await imported(imports, {});
    const answered = await imports.upload(job.id, { confirm: true, number: SCTASK.toLowerCase() });
    assert.equal(answered.number, SCTASK);
    await imports.idle();
    const uploaded = imports.get(job.id);
    assert.deepEqual(
      [uploaded.upload.state, uploaded.upload.records[0].number, uploaded.upload.attempts],
      ['succeeded', SCTASK, 1],
    );
  });

  it('Scenario: Given an import without a record, when an upload is started with an AVIT number, then it becomes the import’s AVIT', async t => {
    const { imports } = runner(t);
    const job = await imported(imports, {});
    const answered = await imports.upload(job.id, { confirm: true, number: AVIT });
    assert.deepEqual([answered.avit, answered.number], [AVIT, undefined]);
    await imports.idle();
    assert.equal(imports.get(job.id).upload.state, 'succeeded');
  });

  const refusal = promise =>
    promise.then(
      () => assert.fail('the upload is refused'),
      error => [error.status, error.message],
    );

  it('Scenario: Given the refusals of a retry, when each is sent, then each answers its status and sentence and nothing is uploaded', async t => {
    const { imports, snow } = runner(t);
    const withRecord = await imported(imports, { number: ISST });
    const without = await imported(imports, {});
    const calls = snow.calls.length;
    assert.deepEqual(await refusal(imports.upload(withRecord.id, {})), [
      400,
      'Uploading the report to ServiceNow needs confirmation: send {"confirm": true} after the user confirms',
    ]);
    assert.deepEqual(
      await refusal(imports.upload(withRecord.id, { confirm: true, number: 'BAD' })),
      [
        400,
        (() => {
          try {
            require('../lib/servicenow.cjs').parseReviewTicket('BAD');
          } catch (error) {
            return error.message;
          }
          return '';
        })(),
      ],
    );
    assert.deepEqual(
      await refusal(imports.upload(withRecord.id, { confirm: true, number: SCTASK })),
      [
        409,
        `This import uploads to ${ISST}. Retry without a number, or attach the report to ${SCTASK} with Post to ServiceNow…`,
      ],
    );
    assert.deepEqual(await refusal(imports.upload(without.id, { confirm: true })), [
      400,
      'This import names no ServiceNow record. Send {"number": "…"} with an AVIT, ISST, or SCTASK number to upload the report.',
    ]);
    assert.deepEqual(await refusal(imports.upload('missing', { confirm: true })), [
      404,
      'Scan import not found',
    ]);
    assert.equal(snow.calls.length, calls);
  });

  it('Scenario: Given an upload is already running, when another is started or the dialog posts, then both answer 409 and the running one finishes', async t => {
    const { imports } = runner(t);
    const job = await imported(imports, { number: ISST });
    await imports.upload(job.id, { confirm: true });
    assert.deepEqual(await refusal(imports.upload(job.id, { confirm: true })), [
      409,
      `The report is already being uploaded to ${ISST}; wait for that upload to finish`,
    ]);
    assert.deepEqual(await refusal(imports.post(job.id, { confirm: true })), [
      409,
      `The report is still being uploaded to ${ISST}; post once that upload finishes`,
    ]);
    await imports.idle();
    assert.equal(imports.get(job.id).upload.state, 'succeeded');
  });

  it('Scenario: Given an import still running, when an upload is started, then it answers 409', async t => {
    const { imports } = runner(t);
    const created = await imports.create({
      filename: 'invicti.json',
      content: INVICTI,
      fields: { number: ISST },
    });
    const [status, message] = await refusal(imports.upload(created.job.id, { confirm: true }));
    assert.equal(status, 409);
    assert.match(
      message,
      /^The import is (queued|parsing|triaging); upload the report once triage is done$/,
    );
    await created.done;
  });

  it('Scenario: Given the saved report is gone, when an upload is started, then it answers 404 before anything is tracked', async t => {
    const { imports } = runner(t, { report: false });
    disconnect();
    const job = await imported(imports, { number: ISST });
    const attempts = job.upload.attempts;
    assert.deepEqual(await refusal(imports.upload(job.id, { confirm: true })), [
      404,
      'The triage report is no longer available; upload the scan report again',
    ]);
    assert.equal(imports.get(job.id).upload.attempts, attempts);
  });
});

describe('Feature: the confirmed dialog post records its outcome in job.upload', () => {
  it('Scenario: Given a confirmed post to the import’s ISST, when it succeeds, then job.upload is a manual success and job.servicenow is kept', async t => {
    disconnect();
    const { imports } = runner(t);
    const job = await imported(imports, { number: ISST });
    connect();
    const result = await imports.post(job.id, { confirm: true });
    assert.equal(result.ok, true);
    const posted = imports.get(job.id);
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.state, posted.upload.attempts],
      ['manual', 'succeeded', 2],
    );
    assert.equal(posted.upload.records[0].number, ISST);
    assert.equal(posted.servicenow.ok, true);
  });

  it('Scenario: Given a confirmed post whose upload is refused, when it fails, then the error answers and job.upload records the manual failure with its step', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, {});
    snow.failing.upload = () => reply({}, 403);
    const error = await imports.post(job.id, { confirm: true, number: SCTASK }).then(
      () => assert.fail('the post fails'),
      failure => failure,
    );
    assert.deepEqual(
      [error.status, error.step, error.record, error.upstreamStatus],
      [502, 'upload-report', SCTASK, 403],
    );
    const posted = imports.get(job.id);
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.state, posted.upload.records[0].step],
      ['manual', 'failed', 'upload-report'],
    );
    assert.equal(posted.upload.records[0].message, error.message);
  });

  it('Scenario: Given a confirmed AVIT post whose work note is refused, when it fails, then job.upload says the report was uploaded but the note was not applied, links the AVIT, and offers no retry', async t => {
    const { imports, snow } = runner(t);
    disconnect();
    const job = await imported(imports, {});
    connect();
    snow.failing['update-record'] = () => reply({}, 403);
    const error = await imports.post(job.id, { confirm: true, avit: AVIT }).then(
      () => assert.fail('the post fails'),
      failure => failure,
    );
    assert.equal(error.step, 'update-record');
    assert.match(error.message, new RegExp(`^The report was attached to ${AVIT}, but the `));
    const posted = imports.get(job.id);
    const [record] = posted.upload.records;
    assert.deepEqual(
      [
        posted.upload.trigger,
        posted.upload.verdict,
        posted.upload.state,
        record.state,
        record.step,
      ],
      ['manual', true, 'succeeded', 'succeeded', 'update-record'],
    );
    const warning = error.message.replace(`The report was attached to ${AVIT}, but `, '');
    assert.match(warning, /^the work note was not applied: .*then post again\.$/);
    assert.equal(record.warning, warning);
    assert.equal(record.url, `${INSTANCE}/nav_to.do?uri=${AVIT_TABLE}.do?sys_id=${SYS_ID}`);
    assert.equal(posted.upload.message, `Uploaded to ${AVIT}, but ${warning}`);
    assert.equal(posted.upload.retryable, false);
  });

  it('Scenario: Given a confirmed post without a saved connection, when it is refused, then the credentials step names the record and job.upload records it', async t => {
    disconnect();
    const { imports } = runner(t);
    const job = await imported(imports, {});
    const error = await imports.post(job.id, { confirm: true, number: SCTASK }).then(
      () => assert.fail('the post fails'),
      failure => failure,
    );
    assert.deepEqual([error.status, error.step, error.record], [400, 'credentials', SCTASK]);
    assert.equal(imports.get(job.id).upload.records[0].step, 'credentials');
  });
});

describe('Feature: Retry upload is offered only when it redoes what failed (upload.retryable)', () => {
  const refused = promise =>
    promise.then(
      () => assert.fail('the retry is refused'),
      error => [error.status, error.message],
    );
  const failedPost = (imports, id, body) =>
    imports.post(id, { confirm: true, ...body }).then(
      () => assert.fail('the post fails'),
      failure => failure,
    );

  it('Scenario: Given an automatic upload to the import’s ISST that failed, when the job is read, then it is retryable, and once the report is deleted it is not', async t => {
    const { imports, snow } = runner(t);
    snow.failing.token = () => reply({}, 401);
    const job = await imported(imports, { number: ISST });
    assert.deepEqual([job.upload.state, job.upload.retryable], ['failed', true]);
    assert.equal(imports.list()[0].upload.retryable, true, 'list summaries carry it too');
    const gone = runner(t, { report: false });
    gone.snow.failing.token = () => reply({}, 401);
    const orphan = await imported(gone.imports, { number: ISST });
    assert.deepEqual([orphan.upload.state, orphan.upload.retryable], ['failed', false]);
  });

  it('Scenario: Given a mapping to more AVITs than one upload takes, when its failed upload is read, then it is not retryable', async t => {
    const { imports } = runner(t);
    const mapping = Array.from(
      { length: 26 },
      (_, index) => `FP-${String(index + 1).padStart(3, '0')}=AVIT00${42500 + index}`,
    ).join('\n');
    const job = await imported(imports, { avit: mapping });
    assert.deepEqual([job.upload.state, job.upload.retryable], ['failed', false]);
  });

  it('Scenario: Given an import without a record whose Post to ServiceNow… to an ISST is refused, when the job is read, then the failure keeps its manual record and is not retryable, and a retry still names no record', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, {});
    snow.failing.upload = () => reply({}, 403);
    await failedPost(imports, job.id, { number: ISST });
    const posted = imports.get(job.id);
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.state, posted.upload.records[0].number],
      ['manual', 'failed', ISST],
    );
    assert.equal(posted.upload.retryable, false);
    assert.equal(posted.number, undefined, 'a failed post does not become the import’s record');
    assert.equal(posted.upload.verdict, undefined, 'an attachment-only post is no verdict post');
    assert.equal((await refused(imports.upload(job.id, { confirm: true })))[0], 400);
    assert.deepEqual(imports.get(job.id).upload, posted.upload, 'the failure stays shown');
  });

  it('Scenario: Given an import with ISST A whose Post to ServiceNow… to SCTASK B is refused, when the job is read, then the failure names B and is not retryable', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { number: ISST });
    assert.equal(job.upload.state, 'succeeded');
    snow.failing.lookup = url =>
      new URL(url).searchParams.get('sysparm_query') === `number=${SCTASK}` ? reply({}, 500) : null;
    await failedPost(imports, job.id, { number: SCTASK });
    const posted = imports.get(job.id);
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.state, posted.upload.retryable],
      ['manual', 'failed', false],
    );
    assert.deepEqual(
      posted.upload.records.map(record => record.number),
      [SCTASK],
    );
    assert.equal(posted.number, ISST);
  });

  it('Scenario: Given a Post to ServiceNow… to the import’s own ISST that is refused, when Retry upload is pressed, then it is retryable and the retry attaches the report to that ISST', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { number: ISST });
    snow.failing.upload = () => reply({}, 403);
    await failedPost(imports, job.id, {});
    const posted = imports.get(job.id);
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.state, posted.upload.retryable],
      ['manual', 'failed', true],
    );
    delete snow.failing.upload;
    await imports.upload(job.id, { confirm: true });
    await imports.idle();
    const retried = imports.get(job.id);
    assert.deepEqual(
      [retried.upload.trigger, retried.upload.state, retried.upload.message],
      ['retry', 'succeeded', `Uploaded to ${ISST}.`],
    );
  });

  it('Scenario: Given an AVIT import whose confirmed verdict post fails before the AVIT is updated, when the job is read and a retry is sent, then it is not retryable and the retry is refused with 409, so the verdict failure stays shown', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { avit: AVIT });
    assert.equal(job.upload.state, 'succeeded');
    snow.failing.token = () => reply({}, 403);
    await failedPost(imports, job.id, {});
    const posted = imports.get(job.id);
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.verdict, posted.upload.state, posted.upload.retryable],
      ['manual', true, 'failed', false],
    );
    delete snow.failing.token;
    const calls = snow.calls.length;
    assert.deepEqual(await refused(imports.upload(job.id, { confirm: true })), [
      409,
      `The verdict posted to ${AVIT} was not applied, and a retry would only attach the report. Post it again with Post to ServiceNow…`,
    ]);
    assert.equal(snow.calls.length, calls, 'nothing was sent');
    assert.deepEqual(imports.get(job.id).upload, posted.upload);
  });

  it('Scenario: Given an AVIT verdict post refused at the AVIT update, when a retry is sent, then it is refused with 409 and the warning that the verdict was not applied stays', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { avit: AVIT });
    snow.failing['update-record'] = () => reply({}, 403);
    await failedPost(imports, job.id, {});
    const posted = imports.get(job.id);
    assert.deepEqual(
      [
        posted.upload.state,
        posted.upload.records[0].state,
        posted.upload.retryable,
        posted.upload.completable,
      ],
      ['succeeded', 'succeeded', false, false],
      'a retry would attach the report but not apply the verdict',
    );
    assert.match(posted.upload.message, new RegExp(`^Uploaded to ${AVIT}, but the `));
    delete snow.failing['update-record'];
    assert.equal((await refused(imports.upload(job.id, { confirm: true })))[0], 409);
    assert.equal(imports.get(job.id).upload.message, posted.upload.message);
  });

  it('Scenario: Given an AVIT import whose post of a finding-id=AVIT mapping (made through the API) to another AVIT is refused at the AVIT update, when the job is read and a retry is sent, then the upload is marked as a mapping post, is not retryable, and the retry is refused with 409 saying to post the mapping again the way it was posted; a post of one AVIT carries no such mark', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { avit: AVIT });
    const [finding] = job.findings;
    snow.failing['update-record'] = () => reply({}, 403);
    await failedPost(imports, job.id, { avit: `${finding.id}=${AVIT2}` });
    const posted = imports.get(job.id);
    assert.deepEqual(
      [
        posted.upload.trigger,
        posted.upload.verdict,
        posted.upload.mapping,
        posted.upload.records.map(record => record.number),
        posted.upload.retryable,
        posted.avit,
      ],
      ['manual', true, true, [AVIT2], false, AVIT],
      'one record, but a mapping: the dialog posting AVIT2 would regroup every finding under it',
    );
    delete snow.failing['update-record'];
    const calls = snow.calls.length;
    assert.deepEqual(await refused(imports.upload(job.id, { confirm: true })), [
      409,
      `The verdict posted to ${AVIT2} was not applied, and a retry would only attach the report. Post the finding-id=AVIT mapping again through the API or MCP client that posted it.`,
    ]);
    assert.equal(snow.calls.length, calls, 'nothing was sent');
    snow.failing['update-record'] = () => reply({}, 403);
    await failedPost(imports, job.id, { avit: AVIT2 });
    const single = imports.get(job.id).upload;
    assert.deepEqual([single.verdict, single.mapping], [true, undefined]);
  });

  it('Scenario: Given an import with ISST A whose Post to ServiceNow… to SCTASK B is refused, when a retry is sent anyway (not offered), then it is refused with 409 naming B, nothing is sent, and B’s failure stays shown', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { number: ISST });
    snow.failing.lookup = url =>
      new URL(url).searchParams.get('sysparm_query') === `number=${SCTASK}` ? reply({}, 500) : null;
    await failedPost(imports, job.id, { number: SCTASK });
    const posted = imports.get(job.id);
    delete snow.failing.lookup;
    const calls = snow.calls.length;
    assert.deepEqual(await refused(imports.upload(job.id, { confirm: true })), [
      409,
      `The last upload to ${SCTASK} did not finish, and a retry uploads only to ${ISST}. Post it to ${SCTASK} again with Post to ServiceNow…`,
    ]);
    assert.equal(snow.calls.length, calls, 'nothing was sent');
    assert.deepEqual(imports.get(job.id).upload, posted.upload, 'the failure stays shown');
  });

  it('Scenario: Given an import without a record whose Post to ServiceNow… to an ISST is refused, when a retry names another record, then it is refused with 409, and when it names that ISST, then it attaches the report there', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, {});
    snow.failing.upload = () => reply({}, 403);
    await failedPost(imports, job.id, { number: ISST });
    delete snow.failing.upload;
    assert.equal(
      (await refused(imports.upload(job.id, { confirm: true, number: SCTASK })))[0],
      409,
    );
    assert.equal(imports.get(job.id).number, undefined, 'a refused retry sets no record');
    await imports.upload(job.id, { confirm: true, number: ISST });
    await imports.idle();
    const retried = imports.get(job.id);
    assert.deepEqual(
      [retried.number, retried.upload.trigger, retried.upload.state, retried.upload.message],
      [ISST, 'retry', 'succeeded', `Uploaded to ${ISST}.`],
    );
  });

  it('Scenario: Given an automatic upload whose one-page summary was refused after the report was attached, when Retry upload is pressed, then both files are attached again and the upload succeeds without a warning', async t => {
    const { imports, snow } = runner(t);
    const summaryRefused = url =>
      new URL(url).searchParams.get('file_name').startsWith(onePager.PREFIX)
        ? reply({}, 413)
        : null;
    snow.failing.upload = summaryRefused;
    const job = await imported(imports, { number: SCTASK });
    assert.deepEqual(
      [job.upload.state, job.upload.retryable, job.upload.completable],
      ['succeeded', false, true],
    );
    delete snow.failing.upload;
    const before = attachmentUploads(snow).length;
    await imports.upload(job.id, { confirm: true });
    await imports.idle();
    const retried = imports.get(job.id);
    assert.deepEqual(
      [retried.upload.trigger, retried.upload.state, retried.upload.message],
      ['retry', 'succeeded', `Uploaded to ${SCTASK}.`],
    );
    assert.equal(retried.upload.records[0].warning, undefined);
    assert.deepEqual(
      [retried.upload.retryable, retried.upload.completable],
      [false, false],
      'nothing is left to retry',
    );
    const again = attachmentUploads(snow).slice(before);
    assert.equal(again.length, 2, 'the report and its summary');
    assert.ok(again[1][1].startsWith(onePager.PREFIX));
  });

  it('Scenario: Given an AVIT import whose confirmed verdict post has its one-page summary refused (413), when the job is read, then the AVIT is not updated, the upload says the report is on it but the verdict was not applied, links the AVIT, and is not retryable', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { avit: AVIT });
    assert.equal(job.upload.state, 'succeeded');
    snow.failing.upload = url =>
      new URL(url).searchParams.get('file_name').startsWith(onePager.PREFIX)
        ? reply({}, 413)
        : null;
    const error = await failedPost(imports, job.id, {});
    assert.equal(error.step, 'upload-summary');
    assert.equal(
      snow.calls.filter(call => call.step === 'update-record').length,
      0,
      'the AVIT is left as it was',
    );
    const posted = imports.get(job.id);
    const [record] = posted.upload.records;
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.verdict, posted.upload.state, record.state],
      ['manual', true, 'succeeded', 'succeeded'],
    );
    assert.match(
      record.warning,
      /^its one-page summary was not, so the (work note|false-positive closure) was not applied: ServiceNow rejected the one-page summary upload \(HTTP 413\)\./,
    );
    assert.equal(posted.upload.message, `Uploaded to ${AVIT}, but ${record.warning}`);
    assert.equal(record.url, `${INSTANCE}/nav_to.do?uri=${AVIT_TABLE}.do?sys_id=${SYS_ID}`);
    assert.deepEqual([posted.upload.retryable, posted.upload.completable], [false, false]);
    delete snow.failing.upload;
    assert.equal((await refused(imports.upload(job.id, { confirm: true })))[0], 409);
  });

  it('Scenario: Given a confirmed verdict post still running when the import runner closes, when the job is read, then it says to post again from the dialog, not to retry, and is not retryable', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { avit: AVIT });
    let reached;
    const uploading = new Promise(resolve => (reached = resolve));
    snow.failing.upload = () =>
      new Promise(() => {
        reached();
      });
    imports.post(job.id, { confirm: true }).catch(() => {});
    await uploading;
    await imports.close();
    const closed = imports.get(job.id);
    assert.deepEqual(
      [
        closed.upload.verdict,
        closed.upload.state,
        closed.upload.message,
        closed.upload.records[0].message,
        closed.upload.retryable,
      ],
      [true, 'failed', POST_INTERRUPTED, POST_INTERRUPTED, false],
    );
  });
});

describe('Feature: POST /api/scan-import/:id/upload', () => {
  /** The scan-import routes on loopback, with JSON bodies, over `imports`. */
  async function serve(t, imports) {
    const app = express();
    app.use(express.json());
    registerScanImportRoutes(app, { scanImports: imports });
    const server = await new Promise(resolve => {
      const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
    });
    t.after(() => new Promise(resolve => server.close(resolve)));
    const base = `http://127.0.0.1:${server.address().port}`;
    return async (route, body) => {
      const response = await fetch(base + route, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      return { status: response.status, body: await response.json() };
    };
  }

  it('Scenario: Given a finished import, when the route is posted with and without confirmation, then it answers the pending job or a 400, and an unknown id 404', async t => {
    const { imports } = runner(t);
    const job = await imported(imports, { number: ISST });
    const post = await serve(t, imports);
    const refused = await post(`/api/scan-import/${job.id}/upload`, {});
    assert.equal(refused.status, 400);
    assert.match(refused.body.error, /needs confirmation/);
    const started = await post(`/api/scan-import/${job.id}/upload`, { confirm: true });
    assert.equal(started.status, 200);
    assert.deepEqual(
      [started.body.id, started.body.upload.trigger, started.body.upload.state],
      [job.id, 'retry', 'pending'],
    );
    assert.equal((await post('/api/scan-import/nope/upload', { confirm: true })).status, 404);
    await imports.idle();
    assert.equal(imports.get(job.id).upload.state, 'succeeded');
  });

  it('Scenario: Given a dialog post refused at a ServiceNow step, when the route answers, then the body carries the error, step and record', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, {});
    snow.failing.token = () => reply({}, 401);
    const post = await serve(t, imports);
    const answer = await post(`/api/scan-import/${job.id}/servicenow`, {
      confirm: true,
      number: SCTASK,
    });
    assert.equal(answer.status, 502);
    assert.deepEqual(Object.keys(answer.body), ['error', 'step', 'record']);
    assert.deepEqual([answer.body.step, answer.body.record], ['token', SCTASK]);
    assert.match(
      answer.body.error,
      new RegExp(
        `^Could not upload the report to ${SCTASK}: ServiceNow rejected the OAuth token request \\(HTTP 401\\)\\. `,
      ),
    );
  });
});

describe('Feature: a stop never leaves the automatic upload running or stuck', () => {
  it('Scenario: Given a finished import whose automatic upload is running, when it is stopped, then the stop is not accepted and the upload finishes', async t => {
    const { imports, snow } = runner(t);
    const lookup = gate();
    snow.failing.lookup = async () => {
      await lookup.wait();
      return null;
    };
    const created = await imports.create({
      filename: 'invicti.json',
      content: INVICTI,
      fields: { number: ISST },
    });
    const { id } = created.job;
    await lookup.reached;
    assert.deepEqual([imports.get(id).status, imports.get(id).upload.state], ['done', 'uploading']);

    assert.deepEqual(imports.cancel(id), { id, accepted: false });
    lookup.open();
    await created.done;
    const job = imports.get(id);
    assert.equal(job.status, 'done');
    assert.deepEqual([job.upload.state, job.upload.message], ['succeeded', `Uploaded to ${ISST}.`]);
  });

  it('Scenario: Given a stop accepted while the finished report is being saved, when the import ends, then it ends done, nothing is sent to ServiceNow, job.upload says the report was not attached, and a retry uploads it', async t => {
    const { imports, snow, reports } = runner(t);
    const saving = gate();
    const save = reports.save;
    reports.save = async (...args) => {
      await saving.wait();
      return save(...args);
    };
    const created = await imports.create({
      filename: 'invicti.json',
      content: INVICTI,
      fields: { number: ISST },
    });
    const { id } = created.job;
    await saving.reached;

    assert.deepEqual(imports.cancel(id), { id, accepted: true });
    saving.open();
    await created.done;
    const job = imports.get(id);
    assert.equal(job.status, 'done');
    assert.deepEqual(
      [job.upload.trigger, job.upload.state, job.upload.message],
      [
        'auto',
        'failed',
        'Not uploaded: stopped before the report was attached. Nothing was posted.',
      ],
    );
    assert.deepEqual(snow.calls, []);
    assert.equal(job.upload.retryable, true);

    await imports.upload(id, { confirm: true });
    await imports.idle();
    assert.equal(imports.get(id).upload.state, 'succeeded');
  });
});

/** Set 3 (a review set) reviewing and updating `numbers` on the fake instance. */
function holding(claims, numbers, scope = '') {
  const member = claims.join({ runId: 'set-3', name: 'Set 3', scope });
  for (const number of numbers) assert.equal(member.claim(claimKey(INSTANCE, number)).owned, true);
  return member;
}

// An upload is a write outside review sets (manual-writes.cjs): a record a set holds is not written,
// and every write waits for the update lane every set's ServiceNow update takes.
describe('Feature: an upload to a record respects review sets and the update lane', () => {
  it('Scenario: Given Set 3 is updating the import’s ISST, when the import finishes, then nothing is sent, the record fails with the 409 naming Set 3, and a retry once the set finishes uploads it', async t => {
    const claims = createClaims();
    const manualWrites = createManualWrites({ claims, lane: createUpdateLane() });
    const set = holding(claims, [ISST]);
    const { imports, snow } = runner(t, { manualWrites });
    const job = await imported(imports, { number: ISST });
    assert.equal(job.status, 'done', 'a refused upload never fails the import');
    assert.deepEqual(snow.calls, [], 'nothing is sent to a record a set holds');
    const [record] = job.upload.records;
    const held = `Set 3 is updating ${ISST}; try again when it finishes.`;
    assert.deepEqual([job.upload.state, record.state, record.message], ['failed', 'failed', held]);
    assert.equal(job.upload.message, `Not uploaded to ${ISST}: ${held}`);
    assert.equal(job.upload.retryable, true);
    set.leave();
    await imports.upload(job.id, { confirm: true });
    await imports.idle();
    const retried = imports.get(job.id);
    assert.deepEqual([retried.upload.state, retried.upload.attempts], ['succeeded', 2]);
  });

  it('Scenario: Given an import of Acme and Beta opened meanwhile, when a set holds its ISST, then the upload names a set of Acme, and only “another review set” for one of Beta', async t => {
    const acme = { project: 'project-1', githubId: '1', org: 'org_acme' };
    const beta = { ...acme, org: 'org_beta' };
    for (const [holder, name] of [
      [acme, 'Set 3'],
      [beta, 'Another review set'],
    ]) {
      let open = acme;
      const work = createWorkScope({
        current: () => open,
        start: () => open,
        endsWork: () => false,
      });
      const claims = createClaims();
      const manualWrites = createManualWrites({
        claims,
        lane: createUpdateLane(),
        scope: () => scopeKey(work.current()),
      });
      holding(claims, [ISST], scopeKey(holder));
      const { imports } = runner(t, { manualWrites, work });
      const created = await imports.create({
        filename: 'invicti.json',
        content: INVICTI,
        fields: { number: ISST },
        context: work.start(),
      });
      open = beta;
      await created.done;
      open = acme;
      const { message } = imports.get(created.job.id).upload.records[0];
      assert.equal(message, `${name} is updating ${ISST}; try again when it finishes.`);
    }
  });

  it('Scenario: Given a mapping to two AVITs and Set 3 holds one, when the import finishes, then the other is uploaded and the held one fails naming Set 3', async t => {
    const claims = createClaims();
    const manualWrites = createManualWrites({ claims, lane: createUpdateLane() });
    holding(claims, [AVIT2]);
    const { imports, snow } = runner(t, { manualWrites });
    const job = await imported(imports, { avit: `FR-001=${AVIT}\nFR-002=${AVIT2}` });
    assert.deepEqual(
      job.upload.records.map(record => [record.number, record.state]),
      [
        [AVIT, 'succeeded'],
        [AVIT2, 'failed'],
      ],
    );
    assert.equal(
      job.upload.records[1].message,
      `Set 3 is updating ${AVIT2}; try again when it finishes.`,
    );
    assert.ok(
      snow.calls.every(call => !String(call.url).includes(AVIT2)),
      'no request names the held AVIT',
    );
  });

  it('Scenario: Given a set update holds the update lane, when the import finishes, then the upload waits its turn without a request and goes through once the lane frees', async t => {
    const lane = createUpdateLane();
    const manualWrites = createManualWrites({ claims: createClaims(), lane });
    const release = await holdLane(lane);
    const { imports, snow } = runner(t, { manualWrites });
    const created = await imports.create({
      filename: 'invicti.json',
      content: INVICTI,
      fields: { number: ISST },
    });
    await until(() => lane.queued === 1, 'the upload to wait in the update lane');
    assert.deepEqual(snow.calls, [], 'nothing is sent while a set update holds the lane');
    assert.equal(imports.get(created.job.id).upload.state, 'uploading');
    await release();
    await created.done;
    await imports.idle();
    assert.equal(imports.get(created.job.id).upload.state, 'succeeded');
  });

  // The upload runs after the import leaves admission: an upload waiting for the lane holds no import
  // slot, so imports that need no lane are triaged meanwhile. Eight is the most slots an import runner has.
  it('Scenario: Given eight finished imports whose uploads wait in the update lane, when an import that names no record is added, then it is triaged and done while they wait', async t => {
    const lane = createUpdateLane();
    const manualWrites = createManualWrites({ claims: createClaims(), lane });
    const release = await holdLane(lane);
    t.after(release);
    const { imports } = runner(t, { manualWrites });
    for (let index = 0; index < 8; index += 1)
      await imports.create({
        filename: 'invicti.json',
        content: INVICTI,
        fields: { number: ISST },
      });
    await until(() => lane.queued === 8, 'eight uploads to wait in the update lane');
    const plain = await imported(imports, {});
    assert.equal(plain.status, 'done');
    assert.equal(lane.queued, 8, 'the uploads are still waiting');
    await release();
    await imports.idle();
    assert.ok(
      imports.list().every(job => !job.upload || job.upload.state === 'succeeded'),
      'every waiting upload went through once the lane freed',
    );
  });

  // A waiting upload keeps only its job: the parsed upload belongs to triage, which has ended. Each
  // import below carries 4 MB that a retained parse would keep, 80 MB in all.
  it('Scenario: Given twenty large imports whose uploads wait in the update lane, when the heap is measured, then their parsed uploads have been let go', async t => {
    const gc = require('node:vm').runInNewContext('gc');
    const heap = () => {
      gc();
      gc();
      return process.memoryUsage().heapUsed / 1048576;
    };
    const large = (() => {
      const document = JSON.parse(INVICTI);
      document.Padding = 'x'.repeat(4 * 1048576);
      return Buffer.from(JSON.stringify(document));
    })();
    const lane = createUpdateLane();
    const manualWrites = createManualWrites({ claims: createClaims(), lane });
    const release = await holdLane(lane);
    t.after(release);
    const { imports } = runner(t, { manualWrites });
    await imported(imports, {});
    const before = heap();
    for (let index = 0; index < 20; index += 1)
      await imports.create({ filename: 'large.json', content: large, fields: { number: ISST } });
    await until(() => lane.queued === 20, 'twenty uploads to wait in the update lane');
    const grown = heap() - before;
    assert.ok(grown < 30, `the heap grew by ${Math.round(grown)} MB while the uploads waited`);
  });

  it('Scenario: Given an upload waiting in the update lane, when its report is deleted before its turn, then the record fails at the upload-report step with report_unavailable and nothing is sent', async t => {
    const lane = createUpdateLane();
    const manualWrites = createManualWrites({ claims: createClaims(), lane });
    const release = await holdLane(lane);
    const { imports, snow, reports } = runner(t, { manualWrites });
    const created = await imports.create({
      filename: 'invicti.json',
      content: INVICTI,
      fields: { number: ISST },
    });
    await until(() => lane.queued === 1, 'the upload to wait in the update lane');
    reports.find = () => null;
    await release();
    await imports.idle();
    const [record] = imports.get(created.job.id).upload.records;
    assert.deepEqual(
      [record.state, record.step, record.code],
      ['failed', 'upload-report', 'report_unavailable'],
    );
    assert.deepEqual(snow.calls, []);
  });

  it('Scenario: Given an upload waiting in the update lane, when the runner closes, then it leaves the lane, nothing is sent, and the upload is interrupted', async t => {
    const lane = createUpdateLane();
    const manualWrites = createManualWrites({ claims: createClaims(), lane });
    const release = await holdLane(lane);
    t.after(release);
    const { imports, snow } = runner(t, { manualWrites });
    const created = await imports.create({
      filename: 'invicti.json',
      content: INVICTI,
      fields: { number: SCTASK },
    });
    await until(() => lane.queued === 1, 'the upload to wait in the update lane');
    await imports.close();
    assert.equal(lane.queued, 0, 'the stopped upload left the lane');
    const job = imports.get(created.job.id);
    assert.deepEqual(
      [job.status, job.upload.state, job.upload.message, job.upload.retryable],
      ['done', 'failed', INTERRUPTED, true],
    );
    assert.deepEqual(snow.calls, []);
  });

  it('Scenario: Given Set 3 is updating an SCTASK, when the import is posted to it, then the 409 answers, nothing is sent, and job.upload records the refusal on that record', async t => {
    const claims = createClaims();
    const manualWrites = createManualWrites({ claims, lane: createUpdateLane() });
    const { imports, snow } = runner(t, { manualWrites });
    const job = await imported(imports, {});
    holding(claims, [SCTASK]);
    const error = await imports.post(job.id, { confirm: true, number: SCTASK }).then(
      () => assert.fail('the post is refused'),
      failure => failure,
    );
    const held = `Set 3 is updating ${SCTASK}; try again when it finishes.`;
    assert.deepEqual(
      [error.status, error.code, error.message],
      [409, 'record_in_review_set', held],
    );
    assert.deepEqual(snow.calls, []);
    const posted = imports.get(job.id);
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.state, posted.upload.records[0].number],
      ['manual', 'failed', SCTASK],
    );
    assert.equal(posted.upload.records[0].message, held);
  });
});
