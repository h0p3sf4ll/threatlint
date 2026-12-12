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

  it('Scenario: Given the one-page summary cannot be rendered, when a review is attached, then nothing reaches ServiceNow and the summary-render step names the cause', async t => {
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
      `Could not upload the report to ${SCTASK}: the one-page summary could not be rendered, so nothing was uploaded (renderer crashed). Check that Python 3 is installed (or set THREATLINT_PYTHON), then retry.`,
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

  it('Scenario: Given no saved client ID and secret in a web profile worker, when an upload checks them, then the remedy is this profile’s ServiceNow settings and not AWS sign-in', () => {
    process.env.THREATLINT_PROFILE_WORKER = '1';
    const error = refusal(undefined, { record: 'SCTASK0012345' });
    assert.equal(
      error.message,
      `Could not upload the report to SCTASK0012345: ServiceNow is not connected for this profile. No client ID and secret are saved. Add the ServiceNow instance URL, client ID and secret for this profile in ${SETTINGS}, then retry.`,
    );
    assert.doesNotMatch(error.message, /AWS|SSO/);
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
