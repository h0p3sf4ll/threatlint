'use strict';

/**
 * Feature: every step of a ServiceNow report attachment or AVIT post fails with an error that names
 * the record, the step, ServiceNow's HTTP status and a remedy.
 *
 * attachReview and resolveAvit run against a synthetic instance on an injected fetch; one step at a
 * time is made to fail (an HTTP status, a timeout, a network error, a page that is not JSON, or a
 * reply without the expected value). The one-page summary renderer is replaced, so no Python runs,
 * and nothing reaches the network.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-snow-steps-'));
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
const sn = require('../lib/servicenow.cjs');
const onePager = require('../lib/one-pager.cjs');
const { HttpError, sendError } = require('../lib/http.cjs');
const { ServiceNowStepError, STEPS } = require('../lib/servicenow-client.cjs');

after(() => {
  for (const name of ENV_NAMES) {
    if (previousEnv[name] === undefined) delete process.env[name];
    else process.env[name] = previousEnv[name];
  }
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const INSTANCE = 'https://step-fixture.service-now.com';
const CREDS = { instance: INSTANCE, clientId: 'fixture-client', clientSecret: 'fixture-secret' };
const SCTASK = 'SCTASK0012345';
const AVIT = 'AVIT0042599';
const AVIT_TABLE = 'sn_vul_app_vulnerable_item';
const SYS_ID = 'a'.repeat(32);
const SETTINGS = 'Settings → Scanning & triage → ServiceNow';

const review = (() => {
  const directory = fs.mkdtempSync(path.join(SANDBOX, 'review-'));
  const mdPath = path.join(directory, 'review.md');
  const pdfPath = path.join(directory, 'review.pdf');
  fs.writeFileSync(mdPath, '# Finding Review\n');
  fs.writeFileSync(pdfPath, '%PDF-step-fixture');
  return { mdPath, pdfPath };
})();

const reply = (body, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: () => null },
  json: async () => body,
});
const statusOf = status => () => reply({ error: { message: 'upstream-private-detail' } }, status);
const timeout = async () => {
  throw Object.assign(new Error('fixture deadline'), { name: 'TimeoutError' });
};
const network = async () => {
  throw new TypeError('fetch failed', {
    cause: new Error('getaddrinfo ENOTFOUND step-fixture.service-now.com'),
  });
};
const html = () => ({
  ok: true,
  status: 200,
  headers: { get: () => null },
  json: async () => {
    throw new SyntaxError("Unexpected token '<'");
  },
});

/**
 * A ServiceNow instance with one SCTASK, one ISST and readable AVITs. Each request is classified by
 * the step that sends it; an override for that step answers instead when it returns a reply.
 */
function instance(calls, overrides = {}, { attachments = [] } = {}) {
  const stored = attachments.map(row => ({ ...row }));
  let uploads = 0;
  return async (url, options = {}) => {
    const { pathname, searchParams } = new URL(url);
    const method = options.method || 'GET';
    const fileName = searchParams.get('file_name') || '';
    const step =
      pathname === '/oauth_token.do'
        ? 'token'
        : pathname === '/api/now/attachment/file'
          ? fileName.startsWith('[ONE PAGER SUMMARY]')
            ? 'upload-summary'
            : 'upload-report'
          : pathname === '/api/now/attachment'
            ? 'list'
            : method === 'DELETE'
              ? 'delete'
              : method === 'PATCH'
                ? 'update-record'
                : 'lookup';
    calls.push({ step, method, pathname });
    const override = overrides[step] && (await overrides[step](url, options));
    if (override) return override;
    if (step === 'token') return reply({ access_token: 'fixture-token' });
    if (step === 'upload-report' || step === 'upload-summary') {
      const sysId = (++uploads).toString(16).padStart(32, 'd');
      stored.push({
        sys_id: sysId,
        file_name: fileName,
        table_name: searchParams.get('table_name'),
        table_sys_id: searchParams.get('table_sys_id'),
      });
      return reply({ result: { sys_id: sysId } });
    }
    if (step === 'list') return reply({ result: stored.map(row => ({ ...row })) });
    if (step === 'delete') {
      const id = pathname.split('/').pop();
      stored.splice(0, stored.length, ...stored.filter(row => row.sys_id !== id));
      return reply({});
    }
    if (step === 'update-record') {
      const body = JSON.parse(options.body);
      return reply({ result: { state: body.state || '1', substate: body.substate || '' } });
    }
    const number = (searchParams.get('sysparm_query') || '').slice('number='.length);
    if (pathname === '/api/now/table/sc_task' && number === SCTASK)
      return reply({ result: [{ sys_id: SYS_ID, number }] });
    if (pathname === `/api/now/table/${AVIT_TABLE}` && number === AVIT)
      return reply({
        result: [{ sys_id: { value: SYS_ID }, number: { value: number }, source: { value: '' } }],
      });
    return reply({ result: [] });
  };
}

/** An earlier Threatlint report for the SCTASK, which a replacement deletes first. */
const EARLIER = {
  sys_id: 'c'.repeat(32),
  file_name: `${SCTASK}-threatlint-review-${'0'.repeat(20)}.pdf`,
  table_name: 'sc_task',
  table_sys_id: SYS_ID,
};

/** The step error an attachment to `number` fails with, and the steps the instance saw. */
async function attachFailure(t, { number = SCTASK, overrides = {}, attachments, source } = {}) {
  t.mock.method(onePager, 'optionalAttachment', async (_mdPath, name) => ({
    name: `${onePager.PREFIX}${name}`,
    content: Buffer.from('%PDF-one-pager'),
    type: 'application/pdf',
  }));
  const calls = [];
  const fetchImpl = instance(calls, overrides, { attachments });
  let failure = null;
  await sn.attachReview(CREDS, number, review, { fetchImpl, source }).catch(error => {
    failure = error;
  });
  assert.ok(failure, 'the attachment fails');
  return { error: failure, steps: calls.map(call => call.step) };
}

/** The fields an HTTP error body and a persisted upload record carry. */
const fieldsOf = error => ({
  status: error.status,
  step: error.step,
  record: error.record,
  upstreamStatus: error.upstreamStatus,
  code: error.code,
});

describe('Feature: each attachment step names the record, the step, the HTTP status and a remedy', () => {
  for (const [name, overrides, fields, message] of [
    [
      'the token request is refused with 401',
      { token: statusOf(401) },
      { status: 502, step: 'token', upstreamStatus: 401 },
      `Could not upload the report to ${SCTASK}: ServiceNow rejected the OAuth token request (HTTP 401). Check the client ID and secret in ${SETTINGS}; the secret may have been rotated or the OAuth client deactivated.`,
    ],
    [
      'the token reply has no access token',
      { token: () => reply({ token_type: 'Bearer' }) },
      { status: 502, step: 'token' },
      `Could not upload the report to ${SCTASK}: ServiceNow answered the OAuth token request without an access token. Ask the ServiceNow admin to allow the client-credentials grant for this OAuth application, then retry.`,
    ],
    [
      'the token request times out',
      { token: timeout },
      { status: 504, step: 'token' },
      `Could not upload the report to ${SCTASK}: the OAuth token request timed out after 30 seconds. Check that the instance is reachable, then retry.`,
    ],
    [
      'the instance cannot be reached',
      { token: network },
      { status: 502, step: 'token' },
      `Could not upload the report to ${SCTASK}: the OAuth token request could not reach ServiceNow (getaddrinfo ENOTFOUND step-fixture.service-now.com). Check the instance URL in ${SETTINGS} and that this computer can reach it, then retry.`,
    ],
    [
      'the record lookup answers a sign-in page',
      { lookup: html },
      { status: 502, step: 'lookup' },
      `Could not upload the report to ${SCTASK}: ServiceNow answered the record lookup with a page that is not JSON, often a sign-in or maintenance page. Check the instance URL in ${SETTINGS}, then retry.`,
    ],
    [
      'the record lookup fails inside ServiceNow with 500',
      { lookup: statusOf(500) },
      { status: 502, step: 'lookup', upstreamStatus: 500 },
      `Could not upload the report to ${SCTASK}: the record lookup failed inside ServiceNow (HTTP 500). Retry; if it persists, ask the ServiceNow admin to check the instance logs.`,
    ],
    [
      'the record lookup is refused with 403',
      { lookup: statusOf(403) },
      { status: 404, step: 'lookup', upstreamStatus: 403, code: 'review_ticket_unreadable' },
      `Could not upload the report to ${SCTASK}: ServiceNow refused to read ${SCTASK} from the sc_task table (HTTP 403). Give the integration account read access to the sc_task table, then retry.`,
    ],
    [
      'the record lookup is readable but returns no row',
      { lookup: () => reply({ result: [] }) },
      { status: 404, step: 'lookup', code: 'review_ticket_unreadable' },
      `Could not upload the report to ${SCTASK}: no record ${SCTASK} exists in the sc_task table, or the integration account cannot see it (the lookup returned no rows). Check the number; if it is right, ask the ServiceNow admin for read access to the record.`,
    ],
    [
      'the attachment list is refused with 403',
      { list: statusOf(403) },
      { status: 502, step: 'list', upstreamStatus: 403 },
      `Could not upload the report to ${SCTASK}: ServiceNow rejected the attachment list (HTTP 403). Give the integration account read access to attachments on the sc_task table, then retry.`,
    ],
    [
      'the report upload is refused with 403',
      { 'upload-report': statusOf(403) },
      { status: 502, step: 'upload-report', upstreamStatus: 403 },
      `Could not upload the report to ${SCTASK}: ServiceNow rejected the report upload (HTTP 403). Give the integration account create rights on attachments for the sc_task table, then retry.`,
    ],
    [
      'the report upload is too large (413)',
      { 'upload-report': statusOf(413) },
      { status: 502, step: 'upload-report', upstreamStatus: 413 },
      `Could not upload the report to ${SCTASK}: ServiceNow rejected the report upload (HTTP 413). The file is larger than this instance accepts as an attachment; ask the ServiceNow admin to raise the attachment size limit.`,
    ],
    [
      'the report upload times out',
      { 'upload-report': timeout },
      { status: 504, step: 'upload-report' },
      `Could not upload the report to ${SCTASK}: the report upload timed out after 30 seconds. ServiceNow may still have stored the file; check the record's attachments, then retry (a retry replaces it).`,
    ],
    [
      'the one-page summary upload is refused with 403',
      { 'upload-summary': statusOf(403) },
      { status: 502, step: 'upload-summary', upstreamStatus: 403 },
      `The report was attached to ${SCTASK}, but its one-page summary was not: ServiceNow rejected the one-page summary upload (HTTP 403). Give the integration account create rights on attachments for the sc_task table, then retry.`,
    ],
  ])
    it(`Scenario: Given ${name}, when a review is attached to an SCTASK, then the error says so exactly`, async t => {
      const { error } = await attachFailure(t, { overrides });
      assert.ok(error instanceof ServiceNowStepError);
      assert.deepEqual(fieldsOf(error), {
        record: SCTASK,
        upstreamStatus: undefined,
        code: undefined,
        ...fields,
      });
      assert.equal(error.message, message);
      assert.equal(error.message.includes('upstream-private-detail'), false);
      assert.equal(error.message.includes('AVIT filters'), false);
      assert.equal(error.reason, message.slice(message.indexOf(': ') + 2));
    });

  it('Scenario: Given an earlier report whose deletion is refused with 403, when a review is attached, then nothing is uploaded and the error names the record once, the deletion and the remedy', async t => {
    const { error, steps } = await attachFailure(t, {
      overrides: { delete: statusOf(403) },
      attachments: [EARLIER],
    });
    assert.equal(
      error.message,
      `Could not remove the previous Threatlint report from ${SCTASK}, so no new report was uploaded: ServiceNow rejected the deletion (HTTP 403). Give the integration account delete rights on attachments for the sc_task table, or delete the earlier Threatlint report from the record by hand, then retry.`,
    );
    assert.deepEqual(fieldsOf(error), {
      status: 502,
      step: 'delete',
      record: SCTASK,
      upstreamStatus: 403,
      code: undefined,
    });
    assert.doesNotMatch(error.message, new RegExp(`for ${SCTASK} from ${SCTASK}`));
    assert.equal(steps.includes('upload-report'), false);
  });

  it('Scenario: Given an earlier report was removed and the replacement upload is refused, when a review is attached, then the error says the earlier report is gone', async t => {
    const { error } = await attachFailure(t, {
      overrides: { 'upload-report': statusOf(403) },
      attachments: [EARLIER],
    });
    assert.equal(
      error.message,
      `The previous Threatlint report was removed from ${SCTASK}, but its replacement was not uploaded: ServiceNow rejected the report upload (HTTP 403). Give the integration account create rights on attachments for the sc_task table, then retry.`,
    );
    assert.equal(error.step, 'upload-report');
  });

  it('Scenario: Given ServiceNow accepts the report upload without an attachment id, when a review is attached, then the upload is unconfirmed and names the file', async t => {
    const { error } = await attachFailure(t, {
      overrides: { 'upload-report': () => reply({ result: {} }) },
    });
    assert.match(
      error.message,
      new RegExp(
        `^Could not upload the report to ${SCTASK}: ServiceNow accepted ${SCTASK}-threatlint-review-[0-9a-f]{20}\\.pdf but returned no attachment id, so the upload could not be confirmed\\. Check the record's attachments, then retry; a retry replaces the file\\.$`,
      ),
    );
    assert.deepEqual([error.status, error.step], [502, 'upload-report']);
  });

  it('Scenario: Given the one-page summary renderer fails for its own reason, when a review is attached, then nothing reaches ServiceNow and the summary-render step names the cause without a Python hint', async t => {
    t.mock.method(onePager, 'optionalAttachment', async () => {
      throw new HttpError(
        'The one-page summary could not be generated, so nothing was posted: renderer crashed',
        500,
      );
    });
    const calls = [];
    const error = await sn.attachReview(CREDS, SCTASK, review, { fetchImpl: instance(calls) }).then(
      () => assert.fail('the attachment fails'),
      failure => failure,
    );
    assert.equal(
      error.message,
      `Could not upload the report to ${SCTASK}: the one-page summary could not be rendered, so nothing was uploaded (renderer crashed). Check the saved report, then retry.`,
    );
    assert.deepEqual([error.status, error.step, error.record], [500, 'summary-render', SCTASK]);
    assert.deepEqual(calls, []);
  });

  it('Scenario: Given the caller aborts during the report upload, when a review is attached, then its own error is rethrown unchanged', async t => {
    const controller = new AbortController();
    const own = new Error('caller cancelled the upload');
    const { error } = await (async () => {
      t.mock.method(onePager, 'optionalAttachment', async () => null);
      const calls = [];
      const fetchImpl = instance(calls, {
        'upload-report': async () => {
          controller.abort();
          throw own;
        },
      });
      const failure = await sn
        .attachReview(CREDS, SCTASK, review, { fetchImpl, signal: controller.signal })
        .then(
          () => null,
          caught => caught,
        );
      return { error: failure };
    })();
    assert.equal(error, own);
  });

  for (const [source, hint] of [
    [
      'invicti',
      ' Invicti AVITs are often hidden from the OAuth client, so ask for read access to them.',
    ],
    ['mobsf', ''],
  ])
    it(`Scenario: Given an AVIT of a ${source} import that the integration account cannot see, when a review is attached, then the record is missing or hidden${hint ? ' and the Invicti remedy is added' : ' and no Invicti remedy is given'}`, async t => {
      const { error } = await attachFailure(t, { number: 'AVIT0042600', source });
      assert.equal(
        error.message,
        `Could not upload the report to AVIT0042600: no record AVIT0042600 exists in the ${AVIT_TABLE} table, or the integration account cannot see it (the lookup returned no rows). Check the number; if it is right, ask the ServiceNow admin for read access to the record.${hint}`,
      );
      assert.equal(error.code, 'review_ticket_unreadable');
    });

  it('Scenario: Given the step list, when it is read, then it is the contract order', () => {
    assert.deepEqual(STEPS, [
      'credentials',
      'summary-render',
      'token',
      'lookup',
      'table',
      'list',
      'delete',
      'upload-report',
      'upload-summary',
      'update-record',
    ]);
  });
});

describe('Feature: an AVIT post names the AVIT, the step and what was already done', () => {
  const FILES = [
    { name: `${AVIT}-threatlint-fp-review.pdf`, content: Buffer.from('%PDF'), type: 'x' },
  ];
  const resolve = (overrides, { disposition = 'TRUE POSITIVE', source, number = AVIT } = {}) => {
    const calls = [];
    return sn
      .resolveAvit(
        CREDS,
        number,
        { disposition, files: FILES },
        { fetchImpl: instance(calls, overrides), source },
      )
      .then(
        () => assert.fail('the post fails'),
        error => ({ error, steps: calls.map(call => call.step) }),
      );
  };

  for (const [disposition, applied] of [
    ['TRUE POSITIVE', 'work note'],
    ['FALSE POSITIVE', 'false-positive closure'],
  ])
    it(`Scenario: Given the ${disposition} update is refused with 403 after the report was attached, when the AVIT is resolved, then the error says the report is attached but the ${applied} was not applied`, async () => {
      const { error, steps } = await resolve({ 'update-record': statusOf(403) }, { disposition });
      assert.equal(
        error.message,
        `The report was attached to ${AVIT}, but the ${applied} was not applied: ServiceNow rejected the AVIT update (HTTP 403). Give the integration account write access to work notes, state and substate on the ${AVIT_TABLE} table, then post again.`,
      );
      assert.deepEqual(fieldsOf(error), {
        status: 502,
        step: 'update-record',
        record: AVIT,
        upstreamStatus: 403,
        code: undefined,
      });
      assert.ok(steps.indexOf('upload-report') < steps.indexOf('update-record'));
    });

  for (const [disposition, applied] of [
    ['TRUE POSITIVE', 'work note'],
    ['FALSE POSITIVE', 'false-positive closure'],
  ])
    it(`Scenario: Given the one-page summary upload is refused with 413 after the report was attached, when the ${disposition} AVIT is resolved, then the AVIT is not updated, and the error says the ${applied} was not applied, lists the report and links the AVIT`, async () => {
      const calls = [];
      const error = await sn
        .resolveAvit(
          CREDS,
          AVIT,
          {
            disposition,
            files: [
              ...FILES,
              {
                name: `${onePager.PREFIX}${FILES[0].name}`,
                content: Buffer.from('%PDF-one-pager'),
                type: 'application/pdf',
              },
            ],
          },
          { fetchImpl: instance(calls, { 'upload-summary': statusOf(413) }) },
        )
        .then(
          () => assert.fail('the post fails'),
          caught => caught,
        );
      assert.equal(
        error.message,
        `The report was attached to ${AVIT}, but its one-page summary was not, so the ${applied} was not applied: ServiceNow rejected the one-page summary upload (HTTP 413). The file is larger than this instance accepts as an attachment; ask the ServiceNow admin to raise the attachment size limit.`,
      );
      assert.deepEqual(fieldsOf(error), {
        status: 502,
        step: 'upload-summary',
        record: AVIT,
        upstreamStatus: 413,
        code: undefined,
      });
      assert.deepEqual(
        error.attached.map(item => item.name),
        [FILES[0].name],
      );
      assert.equal(error.url, `${INSTANCE}/nav_to.do?uri=${AVIT_TABLE}.do?sys_id=${SYS_ID}`);
      assert.equal(error.removed, 0);
      assert.ok(!calls.some(call => call.step === 'update-record'), 'the AVIT is left as it was');
    });

  it('Scenario: Given the AVIT table is refused with 403, when the AVIT is resolved, then it is avit_unreadable with the status and the table to grant', async () => {
    const { error, steps } = await resolve({ lookup: statusOf(403) });
    assert.equal(
      error.message,
      `AVIT not readable by the integration account: ServiceNow refused to read ${AVIT} from the ${AVIT_TABLE} table (HTTP 403). Give the integration account read access to the ${AVIT_TABLE} table, then retry.`,
    );
    assert.deepEqual(fieldsOf(error), {
      status: 404,
      step: 'lookup',
      record: AVIT,
      upstreamStatus: 403,
      code: 'avit_unreadable',
    });
    assert.deepEqual(steps, ['token', 'lookup']);
  });

  for (const [source, remedy] of [
    [
      'invicti',
      'Check the number, or ask for read access to Invicti AVITs; they are often hidden from the OAuth client.',
    ],
    [
      undefined,
      'Check the number, or ask the ServiceNow admin for read access to this AVIT and its source.',
    ],
    [
      'mobsf',
      'Check the number, or ask the ServiceNow admin for read access to this AVIT and its source.',
    ],
  ])
    it(`Scenario: Given an AVIT that returns no row and the source ${source}, when it is resolved, then the Invicti remedy is given only for an Invicti source`, async () => {
      const { error } = await resolve({}, { source, number: 'AVIT0042600' });
      assert.equal(
        error.message,
        `AVIT not readable by the integration account: no AVIT AVIT0042600 exists, or the integration account cannot see it (ServiceNow returned no readable row). ${remedy}`,
      );
      assert.equal(error.code, 'avit_unreadable');
      assert.equal(error.status, 404);
    });

  it('Scenario: Given the token request times out, when the AVIT is resolved, then the timeout names the step and says nothing about AVIT filters', async () => {
    const { error } = await resolve({ token: timeout });
    assert.equal(
      error.message,
      `Could not upload the report to ${AVIT}: the OAuth token request timed out after 30 seconds. Check that the instance is reachable, then retry.`,
    );
    assert.equal(error.status, 504);
  });
});

describe('Feature: a missing ServiceNow connection names the record and says ServiceNow is not connected', () => {
  beforeEach(() => {
    for (const name of [
      'THREATLINT_SNOW_INSTANCE',
      'THREATLINT_SNOW_CLIENT_ID',
      'THREATLINT_SNOW_CLIENT_SECRET',
      'THREATLINT_PROFILE_WORKER',
    ])
      delete process.env[name];
  });

  const refusal = (...args) => {
    try {
      sn.validateCredentials(...args);
    } catch (error) {
      return error;
    }
    return assert.fail('the credentials are refused');
  };

  it('Scenario: Given no saved client ID and secret on the desktop, when an upload to an ISST checks them, then the credentials step names the ISST and the Parameter Store remedy', () => {
    const error = refusal(undefined, { record: 'ISST0012345' });
    assert.equal(
      error.message,
      'Could not upload the report to ISST0012345: ServiceNow is not connected for this profile. No client ID and secret are saved. Add the ServiceNow client ID and secret in Settings. They are in AWS Parameter Store; sign in through SSO to request access, then retry.',
    );
    assert.deepEqual(fieldsOf(error), {
      status: 400,
      step: 'credentials',
      record: 'ISST0012345',
      upstreamStatus: undefined,
      code: undefined,
    });
  });

  // In a web profile the connection is the member's own, saved for their profile, and saving it needs
  // the administrator role: no one can save it for another member, so a member without that role is
  // told to ask an administrator of their company for the role (never to connect it for them), or to
  // attach the report by hand.
  it('Scenario: Given no saved client ID and secret in a web profile worker, when an upload checks them, then the remedy is to connect ServiceNow for this profile (which needs the administrator role), and without that role to ask for the role or attach the report by hand, and not AWS sign-in or an administrator connecting it for the member', () => {
    process.env.THREATLINT_PROFILE_WORKER = '1';
    const error = refusal(undefined, { record: 'SCTASK0012345' });
    assert.equal(
      error.message,
      `Could not upload the report to SCTASK0012345: ServiceNow is not connected for this profile. No client ID and secret are saved. Connect ServiceNow for your profile in ${SETTINGS}, then retry. Saving it needs the administrator role and connects only your own profile; no one can save it for another member. Without that role, ask an administrator of your company to give it to you, or download the report from the Report library and attach it to the record in ServiceNow by hand.`,
    );
    assert.doesNotMatch(error.message, /AWS|SSO|administrator (?:to )?(?:connect|save)|for you\b/);
    assert.equal(
      refusal({}).message,
      `Connect ServiceNow for your profile in ${SETTINGS}. Saving it needs the administrator role and connects only your own profile; no one can save it for another member. Without that role, ask an administrator of your company to give it to you.`,
      'without a record (no upload) it says where, and who can',
    );
  });

  it('Scenario: Given saved credentials whose instance is not a ServiceNow host in a web profile worker, when an upload checks them, then the remedy is the service-now.com URL, or to ask the server administrator to add the host on the web gateway, which passes it to profile workers', () => {
    process.env.THREATLINT_PROFILE_WORKER = '1';
    process.env.THREATLINT_SNOW_INSTANCE = 'https://snow.example.test';
    process.env.THREATLINT_SNOW_CLIENT_ID = 'id';
    process.env.THREATLINT_SNOW_CLIENT_SECRET = 'secret';
    const error = refusal(undefined, { record: AVIT });
    assert.equal(
      error.message,
      `Could not upload the report to ${AVIT}: ServiceNow is not connected for this profile. snow.example.test is not a ServiceNow host. Use the instance's https://<instance>.service-now.com URL, or ask the administrator of the Threatlint server to add snow.example.test to THREATLINT_SNOW_ALLOWED_HOSTS on the web gateway, which passes it to profile workers. Then retry.`,
    );
  });

  it('Scenario: Given saved credentials whose instance is not a ServiceNow host, when an upload checks them, then the credentials step names the record and the host rule', () => {
    process.env.THREATLINT_SNOW_INSTANCE = 'https://snow.example.test';
    process.env.THREATLINT_SNOW_CLIENT_ID = 'id';
    process.env.THREATLINT_SNOW_CLIENT_SECRET = 'secret';
    const error = refusal(undefined, { record: AVIT });
    assert.equal(
      error.message,
      `Could not upload the report to ${AVIT}: ServiceNow is not connected for this profile. snow.example.test is not a ServiceNow host. Add custom instance domains to THREATLINT_SNOW_ALLOWED_HOSTS. Then retry.`,
    );
    assert.equal(error.step, 'credentials');
  });

  it('Scenario: Given no record, when the credentials are missing, then the original desktop message is unchanged', () => {
    const error = refusal({});
    assert.equal(
      error.message,
      'Add the ServiceNow client ID and secret in Settings. They are in AWS Parameter Store; sign in through SSO to request access.',
    );
    assert.equal(error.step, undefined);
  });
});

describe('Feature: an HTTP error body carries the step and the record of a step error', () => {
  /** What sendError answers for `error`, as [status, parsed body]. */
  const answerFor = error => {
    const res = {
      status(code) {
        this.code = code;
        return this;
      },
      json(body) {
        this.body = body;
      },
    };
    sendError(res, error);
    return [res.code, res.body];
  };

  it('Scenario: Given a step error with a code, when it is sent, then the body is {error, code, step, record}', () => {
    const error = new ServiceNowStepError({
      record: 'ISST0012345',
      step: 'lookup',
      status: 404,
      upstreamStatus: 403,
      code: 'review_ticket_unreadable',
      what: 'ServiceNow refused to read ISST0012345 from the task table',
      remedy: 'Give the integration account read access to the task table, then retry.',
    });
    const [status, body] = answerFor(error);
    assert.equal(status, 404);
    assert.deepEqual(Object.keys(body), ['error', 'code', 'step', 'record']);
    assert.deepEqual(body, {
      error: error.message,
      code: 'review_ticket_unreadable',
      step: 'lookup',
      record: 'ISST0012345',
    });
  });

  it('Scenario: Given an error whose step or record is not short text, when it is sent, then neither field is answered', () => {
    const [, body] = answerFor(
      Object.assign(new HttpError('Refused', 409), {
        step: { name: 'x' },
        record: 'R'.repeat(121),
      }),
    );
    assert.deepEqual(body, { error: 'Refused' });
  });
});

describe('Feature: a response body that is still arriving when the timeout fires is a timeout, one whose connection closes is cut off, and neither is a page that is not JSON', () => {
  const lateBody = () => ({
    ok: true,
    status: 200,
    headers: { get: () => null },
    json: async () => {
      throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
    },
  });

  it('Scenario: Given the attachment list body times out after its headers, when a review is attached, then the list step says it timed out and asks to check the instance', async t => {
    const { error } = await attachFailure(t, { overrides: { list: lateBody } });
    assert.equal(
      error.message,
      `Could not upload the report to ${SCTASK}: the attachment list timed out after 30 seconds. Check that the instance is reachable, then retry.`,
    );
    assert.deepEqual([error.status, error.step], [504, 'list']);
  });

  it('Scenario: Given the report upload body times out after its headers, when a review is attached, then the upload step says ServiceNow may still have stored the file', async t => {
    const { error } = await attachFailure(t, { overrides: { 'upload-report': lateBody } });
    assert.equal(
      error.message,
      `Could not upload the report to ${SCTASK}: the report upload timed out after 30 seconds. ServiceNow may still have stored the file; check the record's attachments, then retry (a retry replaces it).`,
    );
    assert.equal(error.status, 504);
  });

  it('Scenario: Given a loopback server that sends headers and part of the body and then stalls, when requestJson reads it with a short timeout, then it throws the timeout error, not non-json', async t => {
    const http = require('node:http');
    const { requestJson } = require('../lib/servicenow-client.cjs');
    const server = http.createServer((_request, response) => {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.write('{"result":');
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => {
      server.closeAllConnections();
      server.close();
    });
    const url = `http://127.0.0.1:${server.address().port}/api/now/attachment`;
    const error = await requestJson(
      fetch,
      url,
      { headers: {} },
      undefined,
      false,
      Infinity,
      200,
    ).then(
      () => assert.fail('the request times out'),
      failure => failure,
    );
    assert.deepEqual([error.status, error.reason, error.timeoutMs], [504, 'timeout', 200]);
  });

  it('Scenario: Given a body that is not JSON, when it is read, then it is still the non-JSON step error', async t => {
    const { error } = await attachFailure(t, { overrides: { list: html } });
    assert.match(error.message, /answered the attachment list with a page that is not JSON/);
  });

  // A connection that closes while the body is read is neither a timeout nor a page that is not JSON:
  // ServiceNow had answered, so an upload may have been stored.
  const cutOff = () => ({
    ok: true,
    status: 201,
    headers: { get: () => null },
    json: async () => {
      throw new TypeError('terminated', { cause: new Error('other side closed') });
    },
  });

  it('Scenario: Given the report upload connection closes while its answer is read, when a review is attached, then the upload step says the answer was cut off and that ServiceNow may still have stored the file, not that it sent a sign-in page', async t => {
    const { error } = await attachFailure(t, { overrides: { 'upload-report': cutOff } });
    assert.equal(
      error.message,
      `Could not upload the report to ${SCTASK}: ServiceNow's answer to the report upload was cut off (other side closed). ServiceNow may still have stored the file; check the record's attachments, then retry (a retry replaces it).`,
    );
    assert.deepEqual([error.status, error.step], [502, 'upload-report']);
    assert.doesNotMatch(error.message, /not JSON|sign-in/);
  });

  it('Scenario: Given the attachment list connection closes while its answer is read, when a review is attached, then the list step says the answer was cut off and asks to check the instance', async t => {
    const { error } = await attachFailure(t, { overrides: { list: cutOff } });
    assert.equal(
      error.message,
      `Could not upload the report to ${SCTASK}: ServiceNow's answer to the attachment list was cut off (other side closed). Check that the instance is reachable, then retry.`,
    );
  });

  it('Scenario: Given a loopback server that sends headers and part of the body and then drops the connection, when requestJson reads it, then it throws the cut-off error, not non-json', async t => {
    const http = require('node:http');
    const { requestJson } = require('../lib/servicenow-client.cjs');
    const server = http.createServer((_request, response) => {
      response.writeHead(200, { 'content-type': 'application/json', 'content-length': '64' });
      response.write('{"result":', () => response.socket.destroy());
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => {
      server.closeAllConnections();
      server.close();
    });
    const url = `http://127.0.0.1:${server.address().port}/api/now/attachment/file`;
    const error = await requestJson(fetch, url, { headers: {} }).then(
      () => assert.fail('the read fails'),
      failure => failure,
    );
    assert.deepEqual([error.status, error.reason], [502, 'cut-off']);
  });
});

describe('Feature: the summary-render remedy follows why the one-page summary could not be rendered', () => {
  beforeEach(() => delete process.env.THREATLINT_PROFILE_WORKER);
  after(() => delete process.env.THREATLINT_PROFILE_WORKER);

  /** The summary-render error of an attachment whose renderer throws `failure`. */
  async function renderFailure(t, failure) {
    t.mock.method(onePager, 'optionalAttachment', async () => {
      throw failure;
    });
    const calls = [];
    const error = await sn.attachReview(CREDS, SCTASK, review, { fetchImpl: instance(calls) }).then(
      () => assert.fail('the attachment fails'),
      caught => caught,
    );
    assert.deepEqual(calls, [], 'nothing reaches ServiceNow');
    assert.equal(error.step, 'summary-render');
    return error;
  }
  const lead = `Could not upload the report to ${SCTASK}: the one-page summary could not be rendered, so nothing was uploaded`;

  it('Scenario: Given Python could not start, when a review is attached on the desktop, then the remedy is to check Python 3 or THREATLINT_PYTHON', async t => {
    const error = await renderFailure(
      t,
      new Error('Python could not start (/usr/bin/python3). Check THREATLINT_PYTHON.'),
    );
    assert.equal(
      error.message,
      `${lead} (Python could not start (/usr/bin/python3). Check THREATLINT_PYTHON). Check that Python 3 is installed (or set THREATLINT_PYTHON), then retry.`,
    );
    assert.equal(error.status, 500);
  });

  it('Scenario: Given Python was not found in a web profile worker, when a review is attached, then the remedy asks the administrator of the Threatlint server to check its profile workers, without naming a variable a worker never receives', async t => {
    process.env.THREATLINT_PROFILE_WORKER = '1';
    const error = await renderFailure(
      t,
      Object.assign(new Error('Python was not found in an absolute PATH folder.'), {
        code: 'THREATLINT_PYTHON_NOT_FOUND',
      }),
    );
    assert.match(
      error.message,
      / Ask the administrator of the Threatlint server to check that its profile workers can run Python 3 with the threatlint package, then retry\.$/,
    );
    assert.doesNotMatch(error.message.replace(/^.*\)\. /, ''), /THREATLINT_PYTHON/);
  });

  it('Scenario: Given Python could not start, or was not found, in a web profile worker, when a review is attached, then neither the cause nor the remedy names THREATLINT_PYTHON, which its member cannot set, and the desktop still names it', async t => {
    // One mock for the whole scenario, so restoring it leaves the real renderer for the next one.
    let failure;
    t.mock.method(onePager, 'optionalAttachment', async () => {
      throw failure;
    });
    const attach = async thrown => {
      failure = thrown;
      return sn.attachReview(CREDS, SCTASK, review, { fetchImpl: instance([]) }).then(
        () => assert.fail('the attachment fails'),
        caught => caught,
      );
    };
    const start = () =>
      new Error('Python could not start (/usr/bin/python3). Check THREATLINT_PYTHON.');
    process.env.THREATLINT_PROFILE_WORKER = '1';
    assert.equal(
      (await attach(start())).message,
      `${lead} (Python could not start (/usr/bin/python3)). Ask the administrator of the Threatlint server to check that its profile workers can run Python 3 with the threatlint package, then retry.`,
    );
    const missing = await attach(
      Object.assign(
        new Error(
          'Python was not found in an absolute PATH folder. Set THREATLINT_PYTHON to the interpreter.',
        ),
        { code: 'THREATLINT_PYTHON_NOT_FOUND' },
      ),
    );
    assert.doesNotMatch(missing.message, /THREATLINT_PYTHON/);
    assert.match(missing.message, /\(Python was not found in an absolute PATH folder\)\. Ask /);
    delete process.env.THREATLINT_PROFILE_WORKER;
    assert.match(
      (await attach(start())).message,
      /Check THREATLINT_PYTHON\)\. Check that Python 3 is installed/,
    );
  });

  it('Scenario: Given the saved review’s Markdown file is gone, when a review is attached with the real renderer, then the cause is the missing Markdown and the remedy is to save it again, with no Python hint', async () => {
    const directory = fs.mkdtempSync(path.join(SANDBOX, 'no-markdown-'));
    const pdfPath = path.join(directory, 'review.pdf');
    fs.writeFileSync(pdfPath, '%PDF-step-fixture');
    const calls = [];
    const error = await sn
      .attachReview(
        CREDS,
        SCTASK,
        { mdPath: path.join(directory, 'missing.md'), pdfPath },
        { fetchImpl: instance(calls) },
      )
      .then(
        () => assert.fail('the attachment fails'),
        caught => caught,
      );
    assert.equal(
      error.message,
      `${lead} (The Markdown report for the one-page summary is unavailable). The saved report's Markdown file is missing: save the review again (or import the scan report again), then retry.`,
    );
    assert.deepEqual(
      [error.status, error.step, error.code],
      [409, 'summary-render', 'one_pager_markdown_unavailable'],
    );
    assert.doesNotMatch(error.message, /Python/);
    assert.deepEqual(calls, []);
  });

  it('Scenario: Given the report has no structured finding (exit 3), when the remedy is chosen, then it says the report has nothing to summarize', () => {
    const { summaryRenderFailure } = require('../lib/servicenow-client.cjs');
    const failure = Object.assign(
      new HttpError(
        'The one-page summary could not be generated, so nothing was posted: no structured findings',
        409,
      ),
      { code: 'one_pager_no_findings' },
    );
    const error = summaryRenderFailure(failure, AVIT, onePager.failureKind(failure));
    assert.equal(
      error.message,
      `Could not upload the report to ${AVIT}: the one-page summary could not be rendered, so nothing was uploaded (no structured findings). The report has no structured finding to summarize, so a retry fails the same way: review the scan again so the report lists its findings, then post again.`,
    );
    assert.deepEqual([error.status, error.code], [409, 'one_pager_no_findings']);
  });

  it('Scenario: Given each failure, when failureKind reads it, then Python, a missing Markdown, no finding, and any other reason are told apart', () => {
    const kinds = [
      new Error('Python could not start (python3). Check THREATLINT_PYTHON.'),
      Object.assign(new Error('x'), { code: 'THREATLINT_PYTHON_NOT_FOUND' }),
      new Error(
        "The one-page summary could not be generated, so nothing was posted: ModuleNotFoundError: No module named 'threatlint'",
      ),
      Object.assign(new Error('x'), { code: 'one_pager_markdown_unavailable' }),
      Object.assign(new Error('x'), { code: 'one_pager_no_findings' }),
      new Error(
        'The one-page summary could not be generated, so nothing was posted: The report has no finding F-12',
      ),
      new Error('The Python workflow exceeded its time limit'),
    ].map(onePager.failureKind);
    assert.deepEqual(kinds, [
      'python',
      'python',
      'python',
      'markdown',
      'no-findings',
      'cli',
      'cli',
    ]);
  });
});

describe('Feature: in a web profile worker the remedies say what the member can do and what only the server administrator can', () => {
  beforeEach(() => {
    process.env.THREATLINT_PROFILE_WORKER = '1';
  });
  after(() => delete process.env.THREATLINT_PROFILE_WORKER);

  it('Scenario: Given the instance cannot be reached from a web profile worker, when a review is attached, then the remedy says the Threatlint server cannot reach it, not this computer', async t => {
    const { error } = await attachFailure(t, { overrides: { token: network } });
    assert.equal(
      error.message,
      `Could not upload the report to ${SCTASK}: the OAuth token request could not reach ServiceNow (getaddrinfo ENOTFOUND step-fixture.service-now.com). The Threatlint server cannot reach the instance: check the instance URL saved for your profile in ${SETTINGS} (changing it needs the administrator role), or ask the administrator of the Threatlint server to check its network access to ServiceNow, then retry.`,
    );
    assert.doesNotMatch(error.message, /this computer/);
  });

  it('Scenario: Given a web profile worker whose ISST table setting names no concrete table, when a review is attached to an ISST, then the remedy asks the administrator of the Threatlint server to fix it on the web gateway', async t => {
    process.env.THREATLINT_SNOW_ISST_TABLE = 'task';
    t.after(() => delete process.env.THREATLINT_SNOW_ISST_TABLE);
    t.mock.method(onePager, 'optionalAttachment', async () => null);
    const fetchImpl = async url =>
      new URL(url).pathname === '/oauth_token.do'
        ? reply({ access_token: 'fixture-token' })
        : reply({ result: [] });
    const error = await sn.attachReview(CREDS, 'ISST0012345', review, { fetchImpl }).then(
      () => assert.fail('the attachment fails'),
      caught => caught,
    );
    assert.equal(
      error.message,
      'Could not upload the report to ISST0012345: THREATLINT_SNOW_ISST_TABLE does not name a concrete ISST table. Ask the administrator of the Threatlint server to set it to the concrete ISST table name on the web gateway, or remove it there, then retry.',
    );
  });

  // The ISST table is an environment variable of the web gateway, which passes it to its profile
  // workers, so the member asks the server administrator to set it there, and meanwhile attaches the
  // report by hand.
  it('Scenario: Given an ISST whose table is ambiguous in a web profile worker, when a review is attached, then the remedy asks the administrator of the Threatlint server to set the ISST table on the web gateway, and says how to attach the report meanwhile', async t => {
    const ISST = 'ISST0012345';
    const tables = [
      { name: { value: 'sn_si_task' }, label: { value: 'Information Security Task' } },
      { name: { value: 'u_infosec_task' }, label: { value: 'Information Security Task (custom)' } },
    ];
    t.mock.method(onePager, 'optionalAttachment', async () => null);
    const fetchImpl = async url => {
      const { pathname } = new URL(url);
      if (pathname === '/oauth_token.do') return reply({ access_token: 'fixture-token' });
      if (pathname === '/api/now/table/task') return reply({}, 403);
      if (pathname === '/api/now/table/sys_db_object') return reply({ result: tables });
      return reply({ result: [] });
    };
    const error = await sn.attachReview(CREDS, ISST, review, { fetchImpl }).then(
      () => assert.fail('the attachment fails'),
      caught => caught,
    );
    assert.equal(
      error.message,
      `Could not upload the report to ${ISST}: several Information Security task tables are available (sn_si_task, u_infosec_task), so the table that holds the record is ambiguous. Ask the administrator of the Threatlint server to set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table on the web gateway, which passes it to profile workers, then retry. Until then, download the report from the Report library and attach it to the record in ServiceNow by hand.`,
    );
    assert.equal(error.step, 'table');
  });

  it('Scenario: Given the ISST table lookup is refused in a web profile worker, when its remedy is read, then it asks the server administrator to set the table on the web gateway, which passes it to profile workers', () => {
    const { stepFailure } = require('../lib/servicenow-client.cjs');
    const error = stepFailure(
      Object.assign(new HttpError('ServiceNow returned HTTP 403.', 502), {
        reason: 'http',
        upstreamStatus: 403,
      }),
      { record: 'ISST0012345', step: 'table', table: 'sys_db_object' },
    );
    assert.match(
      error.message,
      /Give the integration account read access to sys_db_object, or ask the administrator of the Threatlint server to set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table on the web gateway, which passes it to profile workers, then retry\.$/,
    );
  });

  // The connection is the member's own (saved for their profile), so no company administrator can check
  // it for them; a remedy that sends them to Settings says it is their profile's and that changing it
  // needs the administrator role.
  const ASK = `check the instance URL saved for your profile in ${SETTINGS} (changing it needs the administrator role)`;
  const ASK_SECRET = `Check the client ID and secret saved for your profile in ${SETTINGS} (changing it needs the administrator role)`;
  const remedyOf = (failure, step) => {
    const { stepFailure } = require('../lib/servicenow-client.cjs');
    return stepFailure(failure, { record: SCTASK, step, table: 'sc_task' }).remedy;
  };
  const rejected = status =>
    Object.assign(new HttpError(`ServiceNow returned HTTP ${status}.`, 502), {
      reason: 'http',
      upstreamStatus: status,
    });
  const WEB_REMEDIES = [
    [
      'the token request is refused with 401',
      rejected(401),
      'token',
      `${ASK_SECRET}; the secret may have been rotated or the OAuth client deactivated.`,
      `Check the client ID and secret in ${SETTINGS}; the secret may have been rotated or the OAuth client deactivated.`,
    ],
    [
      'the token request is refused with 403',
      rejected(403),
      'token',
      `${ASK_SECRET}, and ask the ServiceNow admin to allow the client-credentials grant for this OAuth application.`,
      `Check the client ID and secret in ${SETTINGS}, and ask the ServiceNow admin to allow the client-credentials grant for this OAuth application.`,
    ],
    [
      'the report upload answers 404',
      rejected(404),
      'upload-report',
      `ServiceNow did not find the record or the endpoint; check the number, or ${ASK}, then retry.`,
      `ServiceNow did not find the record or the endpoint; check the number and the instance URL in ${SETTINGS}, then retry.`,
    ],
    [
      'the lookup answers with a page that is not JSON',
      Object.assign(new HttpError('ServiceNow returned a non-JSON response', 502), {
        reason: 'non-json',
      }),
      'lookup',
      `${ASK.charAt(0).toUpperCase()}${ASK.slice(1)}, then retry.`,
      `Check the instance URL in ${SETTINGS}, then retry.`,
    ],
  ];
  for (const [name, failure, step, web, desktop] of WEB_REMEDIES)
    it(`Scenario: Given ${name} in a web profile worker, when its remedy is read, then it sends the member to their own profile's Settings and says changing it needs the administrator role, and the desktop keeps its own wording`, () => {
      assert.equal(remedyOf(failure, step), web);
      delete process.env.THREATLINT_PROFILE_WORKER;
      assert.equal(remedyOf(failure, step), desktop);
    });
});

describe('Feature: a step that fails after the report was attached says what ServiceNow already holds', () => {
  it('Scenario: Given the one-page summary upload is refused, when a review is attached, then the error lists the attached report and the record link', async t => {
    const { error } = await attachFailure(t, { overrides: { 'upload-summary': statusOf(413) } });
    assert.equal(error.step, 'upload-summary');
    assert.equal(error.attached.length, 1);
    assert.match(error.attached[0].name, new RegExp(`^${SCTASK}-threatlint-review-`));
    assert.equal(error.url, `${INSTANCE}/nav_to.do?uri=sc_task.do?sys_id=${SYS_ID}`);
    assert.equal(error.removed, 0);
  });

  it('Scenario: Given the report upload itself is refused, when a review is attached, then nothing is listed as attached', async t => {
    const { error } = await attachFailure(t, { overrides: { 'upload-report': statusOf(403) } });
    assert.equal(error.attached, undefined);
    assert.equal(error.url, undefined);
  });

  it('Scenario: Given the AVIT update is refused after the report was attached, when the AVIT is resolved, then the error lists the attachment and links the AVIT', async () => {
    const calls = [];
    const error = await sn
      .resolveAvit(
        CREDS,
        AVIT,
        {
          disposition: 'FALSE POSITIVE',
          files: [
            { name: `${AVIT}-threatlint-fp-review.pdf`, content: Buffer.from('%PDF'), type: 'x' },
          ],
        },
        { fetchImpl: instance(calls, { 'update-record': statusOf(403) }) },
      )
      .then(
        () => assert.fail('the post fails'),
        caught => caught,
      );
    assert.equal(error.step, 'update-record');
    assert.deepEqual(
      error.attached.map(item => item.name),
      [`${AVIT}-threatlint-fp-review.pdf`],
    );
    assert.equal(error.url, `${INSTANCE}/nav_to.do?uri=${AVIT_TABLE}.do?sys_id=${SYS_ID}`);
  });
});
