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

after(() => {
  for (const name of ENV_NAMES) {
    if (previousEnv[name] === undefined) delete process.env[name];
    else process.env[name] = previousEnv[name];
  }
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const INVICTI = fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'));
const INSTANCE = 'https://example.service-now.com';
const SETTINGS = 'Settings → Scanning & triage → ServiceNow';
const SYS_ID = 'c'.repeat(32);
const AVIT = 'AVIT0042599';
const AVIT2 = 'AVIT0042600';
const ISST = 'ISST0012345';
const SCTASK = 'SCTASK0012345';
const ISST_TABLE = 'x_example_information_security_task';
const AVIT_TABLE = 'sn_vul_app_vulnerable_item';
const INTERRUPTED =
  'Interrupted: the Workbench restarted before the upload finished. Retry the upload.';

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
 * gives a report store that no longer finds the saved report.
 */
function runner(t, { report = true } = {}) {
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
  return { imports, snow, events, index, root };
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
      assert.deepEqual(index()[0].upload, upload, 'scan-imports.json keeps the outcome');
      const states = events
        .filter(event => event.type === 'scan_import_update' && event.scanImport.upload)
        .map(event => event.scanImport.upload.state);
      assert.equal(states[0], 'uploading');
      assert.equal(states.at(-1), 'succeeded');
    });

  it('Scenario: Given a finding-id=AVIT mapping, when the import finishes, then the report is attached to each distinct AVIT in mapping order, and nothing else changes', async t => {
    const { imports, snow } = runner(t);
    const job = await imported(imports, { avit: `FP-002=${AVIT2}\nFP-001=${AVIT}` });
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

  it('Scenario: Given a mapping to more AVITs than one upload takes, when the import finishes, then the upload failed before any request and says how to post them', async t => {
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
        'Not uploaded: This import maps findings to 26 AVITs; an upload attaches the report to at most 25. Post it to them with Post to ServiceNow…',
      ],
    );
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

  it('Scenario: Given the one-page summary upload fails after the report was attached, when the import finishes, then the record says the report is attached but its summary is not', async t => {
    const { imports, snow } = runner(t);
    snow.failing.upload = url =>
      new URL(url).searchParams.get('file_name').startsWith(onePager.PREFIX)
        ? reply({}, 500)
        : null;
    const job = await imported(imports, { number: SCTASK });
    const [record] = job.upload.records;
    assert.deepEqual([record.step, record.upstreamStatus], ['upload-summary', 500]);
    const message = `The report was attached to ${SCTASK}, but its one-page summary was not: the one-page summary upload failed inside ServiceNow (HTTP 500). Retry; if it persists, ask the ServiceNow admin to check the instance logs.`;
    assert.equal(record.message, message);
    assert.equal(job.upload.message, `Not uploaded to ${SCTASK}: ${message}`);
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
    const job = await imported(imports, { avit: `FP-001=${AVIT}\nFP-002=${AVIT2}` });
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
    assert.deepEqual(
      [
        job.upload.state,
        job.upload.message,
        job.upload.records[0].state,
        job.upload.records[0].message,
      ],
      ['failed', INTERRUPTED, 'failed', INTERRUPTED],
    );
    assert.deepEqual(index()[0].upload, job.upload);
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

  it('Scenario: Given a confirmed AVIT post whose work note is refused, when it fails, then job.upload says the report is attached but the note was not applied', async t => {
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
    assert.deepEqual(
      [posted.upload.trigger, posted.upload.state, posted.upload.records[0].step],
      ['manual', 'failed', 'update-record'],
    );
    assert.equal(posted.upload.message, `Not uploaded to ${AVIT}: ${error.message}`);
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
