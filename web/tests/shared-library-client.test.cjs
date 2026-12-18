'use strict';

/**
 * Feature: the shared library's Supabase client talks to one project only, and turns every answer
 * into a success or a SupabaseError of a kind its callers act on (web/lib/shared-library/client.cjs).
 *
 * fetch is a recording fake: no scenario reaches the network.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  createSupabaseClient,
  SupabaseError,
  missingFunction,
  BUCKET,
  MAX_ANSWER_BYTES,
} = require('../lib/shared-library/client.cjs');

const URL_VALUE = 'https://abcdefghijklmnopqrst.supabase.co';
const KEY = 'sb_publishable_example';
const TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXRva2Vu';
const UID = '11111111-1111-4111-8111-111111111111';
const NAME = `${UID}/report-1/0123456789abcdef01234567/report.md`;
const ARCHIVED = `archive/42/${NAME}`;
/** The migration's own text of the ownerReports refusal (it starts with 'Not published:'). */
const OWNER_REPORTS_TEXT =
  'Not published: you already keep 2000 reports in the library, the most one member may keep. Delete reports you no longer need from the Report library.';

/** A fetch fake: answer(url, init) returns a Response (or throws); every call is recorded. */
function fakeFetch(answer = () => json(200, {})) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init, headers: { ...init.headers } });
    return answer(url, init);
  };
  return { calls, fetchImpl };
}

function json(status, body, headers = {}) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function client(answer, options = {}) {
  const fake = fakeFetch(answer);
  return {
    ...fake,
    supabase: createSupabaseClient({ url: URL_VALUE, key: KEY, ...fake, ...options }),
  };
}

async function failure(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail('expected a SupabaseError');
}

describe('Feature: every request goes to the project only, with the key and only the given token', () => {
  it('Scenario: Given a sign-in call without a token when it is sent then it carries the apikey and API version, no Authorization, and refuses redirects', async () => {
    const { calls, supabase } = client(() => json(200, {}));
    const answer = await supabase.auth('/otp', {
      json: { email: 'alice@example.com', create_user: false },
    });
    assert.deepEqual(answer, { status: 200, json: {} });
    const [call] = calls;
    assert.equal(call.url, `${URL_VALUE}/auth/v1/otp`);
    assert.equal(call.init.method, 'POST');
    assert.equal(call.init.redirect, 'error');
    assert.equal(call.headers.apikey, KEY);
    assert.equal(call.headers['X-Supabase-Api-Version'], '2024-01-01');
    assert.equal(Object.hasOwn(call.headers, 'Authorization'), false);
    assert.deepEqual(JSON.parse(call.init.body), {
      email: 'alice@example.com',
      create_user: false,
    });
  });

  it('Scenario: Given a database read with a token, a query and a Prefer when sent then the Bearer token, query and Prefer are used and no API version is sent', async () => {
    const { calls, supabase } = client(() => json(200, [{ user_id: UID }]));
    const answer = await supabase.rest('/threatlint_members', {
      token: TOKEN,
      query: { select: 'user_id,display_name,email', user_id: `eq.${UID}` },
      prefer: 'count=none',
    });
    assert.deepEqual(answer.json, [{ user_id: UID }]);
    const [call] = calls;
    assert.equal(
      call.url,
      `${URL_VALUE}/rest/v1/threatlint_members?select=user_id%2Cdisplay_name%2Cemail&user_id=eq.${UID}`,
    );
    assert.equal(call.headers.Authorization, `Bearer ${TOKEN}`);
    assert.equal(call.headers.Prefer, 'count=none');
    assert.equal(Object.hasOwn(call.headers, 'X-Supabase-Api-Version'), false);
  });

  it('Scenario: Given a remote procedure when called then it is a POST of its named arguments and resolves its JSON', async () => {
    const { calls, supabase } = client(() => json(200, { status: 'published', id: 'r1' }));
    const answer = await supabase.rpc(
      'threatlint_publish_report',
      { p_report: { id: 'r1' }, p_findings: [] },
      { token: TOKEN },
    );
    assert.deepEqual(answer, { status: 'published', id: 'r1' });
    assert.equal(calls[0].url, `${URL_VALUE}/rest/v1/rpc/threatlint_publish_report`);
    assert.equal(calls[0].init.method, 'POST');
    assert.deepEqual(JSON.parse(calls[0].init.body), { p_report: { id: 'r1' }, p_findings: [] });
    // A null answer (a function returning null) is null, not an error.
    const empty = client(() => new Response('null', { status: 200 }));
    assert.equal(await empty.supabase.rpc('threatlint_get_report', { p_id: 'x' }), null);
  });

  it('Scenario: Given a path, function or object name that could leave the API when used then it is refused before any request', async () => {
    const { calls, supabase } = client();
    for (const path of ['//evil.example/x', '/../admin', '/a?b', 'relative', '/a/../b'])
      await assert.rejects(supabase.rest(path), TypeError, path);
    await assert.rejects(supabase.auth('https://evil.example/otp'), TypeError);
    await assert.rejects(supabase.rpc('drop table; --'), TypeError);
    for (const name of ['../x/report.md', `${UID}/../other/report.md`, '/abs', 'a//b', ''])
      await assert.rejects(
        supabase.upload(name, Buffer.from('x'), { contentType: 'text/markdown' }),
        TypeError,
      );
    await assert.rejects(supabase.removeObjects(['ok/report.md', '../x']), TypeError);
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given a client without a URL, key or fetch when created then it is refused', () => {
    assert.throws(() => createSupabaseClient({ key: KEY, fetchImpl: fetch }), TypeError);
    assert.throws(() => createSupabaseClient({ url: URL_VALUE, fetchImpl: fetch }), TypeError);
    assert.throws(
      () => createSupabaseClient({ url: URL_VALUE, key: KEY, fetchImpl: 'nope' }),
      TypeError,
    );
  });
});

describe('Feature: Storage objects of the threatlint-reports bucket', () => {
  it('Scenario: Given an upload when sent then it is a POST of the bytes with their content type that never replaces an existing file (x-upsert false), unless upsert is asked', async () => {
    const { calls, supabase } = client(() => json(200, { Key: `${BUCKET}/${NAME}` }));
    await supabase.upload(NAME, Buffer.from('# Report'), {
      token: TOKEN,
      contentType: 'text/markdown',
    });
    const [call] = calls;
    assert.equal(call.url, `${URL_VALUE}/storage/v1/object/threatlint-reports/${NAME}`);
    assert.equal(call.init.method, 'POST');
    assert.equal(call.headers['x-upsert'], 'false');
    assert.equal(call.headers['Content-Type'], 'text/markdown');
    assert.equal(call.headers.Authorization, `Bearer ${TOKEN}`);
    assert.equal(Buffer.from(call.init.body).toString(), '# Report');
    await supabase.upload(NAME, Buffer.from('# Report'), {
      token: TOKEN,
      contentType: 'text/markdown',
      upsert: true,
    });
    assert.equal(calls[1].headers['x-upsert'], 'true');
  });

  it('Scenario: Given an upload of a name Storage already holds, when it is answered Duplicate (409), then the error is unavailable with the code Duplicate', async () => {
    const { supabase } = client(() =>
      json(400, {
        statusCode: '409',
        error: 'Duplicate',
        message: 'The resource already exists',
      }),
    );
    const error = await failure(
      supabase.upload(NAME, Buffer.from('# Report'), {
        token: TOKEN,
        contentType: 'text/markdown',
      }),
    );
    assert.ok(error instanceof SupabaseError);
    assert.deepEqual([error.kind, error.code, error.status], ['unavailable', 'Duplicate', 400]);
  });

  it('Scenario: Given a live name and an archive name, when the object is moved, then Storage’s move is posted with the bucket, both names and the token, refusing redirects', async () => {
    const { calls, supabase } = client(() => json(200, { message: 'Successfully moved' }));
    await supabase.moveObject(NAME, ARCHIVED, { token: TOKEN });
    const [call] = calls;
    assert.equal(call.url, `${URL_VALUE}/storage/v1/object/move`);
    assert.equal(call.init.method, 'POST');
    assert.equal(call.init.redirect, 'error');
    assert.equal(call.headers.Authorization, `Bearer ${TOKEN}`);
    assert.equal(call.headers.apikey, KEY);
    assert.equal(call.headers['Content-Type'], 'application/json');
    assert.deepEqual(JSON.parse(call.init.body), {
      bucketId: 'threatlint-reports',
      sourceKey: NAME,
      destinationKey: ARCHIVED,
    });
  });

  it('Scenario: Given a source that is not a live name or a destination that is not an archive name, when a move is asked, then it is refused before any request', async () => {
    const { calls, supabase } = client();
    for (const [from, to] of [
      [ARCHIVED, `archive/43/${NAME}`],
      ['../x', ARCHIVED],
      [NAME, NAME],
      [NAME, `archive/x/${NAME}`],
      [NAME, `archive/1234567890123456789/${NAME}`],
      [NAME, 'archive/42/'],
      [NAME, `archive/42/../${NAME}`],
      [NAME, `archive/42/archive/43/${NAME}`],
      [null, ARCHIVED],
    ])
      await assert.rejects(
        supabase.moveObject(from, to, { token: TOKEN }),
        TypeError,
        `${from} ${to}`,
      );
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given a move Storage refuses, when it is answered, then AccessDenied is forbidden, NoSuchKey not_found and Duplicate unavailable (Duplicate)', async () => {
    for (const [statusCode, code, kind] of [
      ['403', 'AccessDenied', 'forbidden'],
      ['404', 'NoSuchKey', 'not_found'],
      ['409', 'Duplicate', 'unavailable'],
    ]) {
      const { supabase } = client(() => json(400, { statusCode, error: code, message: 'x' }));
      const error = await failure(supabase.moveObject(NAME, ARCHIVED, { token: TOKEN }));
      assert.deepEqual([error.kind, error.code], [kind, code]);
    }
  });

  it('Scenario: Given a download when sent then it reads the authenticated object path and resolves the bytes', async () => {
    const { calls, supabase } = client(
      () => new Response(Buffer.from('%PDF-1.7'), { status: 200 }),
    );
    const bytes = await supabase.download(NAME, { token: TOKEN });
    assert.ok(Buffer.isBuffer(bytes));
    assert.equal(bytes.toString(), '%PDF-1.7');
    assert.equal(
      calls[0].url,
      `${URL_VALUE}/storage/v1/object/authenticated/threatlint-reports/${NAME}`,
    );
    assert.equal(calls[0].init.method, 'GET');
  });

  it('Scenario: Given 2,500 names to remove when removed then exact names go in DELETE bodies of at most 1,000, duplicates once', async () => {
    const { calls, supabase } = client(() => json(200, []));
    const names = Array.from({ length: 2500 }, (_, index) => `${UID}/r${index}/report.md`);
    await supabase.removeObjects([...names, names[0]], { token: TOKEN });
    assert.deepEqual(
      calls.map(call => [call.url, call.init.method]),
      Array(3).fill([`${URL_VALUE}/storage/v1/object/threatlint-reports`, 'DELETE']),
    );
    const sent = calls.map(call => JSON.parse(call.init.body).prefixes);
    assert.deepEqual(
      sent.map(list => list.length),
      [1000, 1000, 500],
    );
    assert.deepEqual(sent.flat(), names);
    // Nothing to remove sends nothing.
    const none = client();
    await none.supabase.removeObjects([], { token: TOKEN });
    assert.equal(none.calls.length, 0);
  });

  it('Scenario: Given an upload of 1 MiB when Storage does not answer then it waits the base timeout plus 8 s, and never more than 10 minutes', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const hanging = (_url, init) =>
      new Promise((_resolve, reject) =>
        init.signal.addEventListener('abort', () => reject(new Error('aborted'))),
      );
    const { supabase } = client(hanging, { timeoutMs: 30_000 });
    let settled = null;
    const upload = supabase
      .upload(NAME, Buffer.alloc(1024 * 1024), { token: TOKEN, contentType: 'application/pdf' })
      .catch(error => (settled = error));
    await Promise.resolve();
    t.mock.timers.tick(38_000 - 1);
    await Promise.resolve();
    assert.equal(settled, null);
    t.mock.timers.tick(1);
    await upload;
    assert.equal(settled.kind, 'unavailable');
    assert.equal(settled.code, 'timeout');

    const capped = client(hanging, { timeoutMs: 600_000 });
    settled = null;
    const long = capped.supabase
      .upload(NAME, Buffer.alloc(1024 * 1024), { token: TOKEN, contentType: 'application/pdf' })
      .catch(error => (settled = error));
    await Promise.resolve();
    t.mock.timers.tick(600_000);
    await long;
    assert.equal(settled.code, 'timeout');
  });
});

describe('Feature: a remote procedure gets the time to send its body', () => {
  /** A fetch that answers after ms (mocked time), or fails when the request is aborted first. */
  const answerAfter = ms => (_url, init) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => resolve(json(200, { status: 'published' })), ms);
      init.signal.addEventListener('abort', () => {
        clearTimeout(timer);
        reject(new Error('aborted'));
      });
    });

  /** Lets the promise callbacks of a fired (mocked) timer run; setImmediate is not mocked. */
  const settle = () => new Promise(resolve => setImmediate(resolve));

  it('Scenario: Given a publish whose body is 300 KiB, when the database answers after 32 s, then it succeeds, because it waits the base 30 s plus 3 s', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const { supabase } = client(answerAfter(32_000), { timeoutMs: 30_000 });
    const findings = [{ body: 'x'.repeat(300 * 1024) }];
    let settled = null;
    const pending = supabase
      .rpc(
        'threatlint_publish_report',
        { p_report: { id: 'r1' }, p_findings: findings },
        {
          token: TOKEN,
        },
      )
      .then(
        answer => (settled = { answer }),
        error => (settled = { error }),
      );
    await settle();
    t.mock.timers.tick(32_000);
    await settle();
    await settle();
    assert.ok(settled, 'the publish settled');
    assert.equal(settled.error, undefined, String(settled.error));
    assert.deepEqual(settled.answer, { status: 'published' });
    await pending;
  });

  it('Scenario: Given a small body, when the database never answers, then it is unavailable (timeout) after the base 30 s plus 1 s for its first 128 KiB', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const { supabase } = client(answerAfter(10 * 60_000), { timeoutMs: 30_000 });
    let settled = null;
    supabase
      .rpc('threatlint_publish_report', { p_report: { id: 'r1' } }, { token: TOKEN })
      .catch(error => (settled = error));
    await settle();
    t.mock.timers.tick(31_000 - 1);
    await settle();
    assert.equal(settled, null);
    t.mock.timers.tick(1);
    await settle();
    await settle();
    assert.ok(settled, 'the publish timed out');
    assert.equal(settled.kind, 'unavailable');
    assert.equal(settled.code, 'timeout');
  });
});

describe('Feature: every failure is a SupabaseError of the kind its caller acts on', () => {
  /** The error field Storage sends beside each code (its error handler: error.error || code). */
  const STORAGE_ERRORS = {
    InvalidJWT: 'InvalidJWT',
    AccessDenied: 'Unauthorized',
    NoSuchKey: 'not_found',
    EntityTooLarge: 'Payload too large',
    InvalidMimeType: 'invalid_mime_type',
    InvalidKey: 'InvalidKey',
    SlowDown: 'too_many_connections',
  };
  /** A Storage error as Storage sends it: HTTP 400 (429 for SlowDown), the real status in the body. */
  const storage = (statusCode, code, message = 'refused') =>
    json(code === 'SlowDown' ? 429 : 400, {
      statusCode,
      code,
      error: STORAGE_ERRORS[code] ?? code,
      message,
    });
  /** The older Storage body: no code, the name (or a status) in error. */
  const legacyStorage = (statusCode, error, message = 'refused') =>
    json(400, { statusCode, error, message });
  const cases = [
    // [title, call, answer, kind, code]
    [
      'GoTrue bad_jwt',
      'auth',
      () => json(403, { code: 'bad_jwt', message: 'invalid JWT' }),
      'unauthorized',
      'bad_jwt',
    ],
    [
      'PostgREST PGRST301',
      'rest',
      () => json(401, { code: 'PGRST301', message: 'JWT expired' }),
      'unauthorized',
      'PGRST301',
    ],
    [
      'PostgREST PGRST303',
      'rest',
      () => json(401, { code: 'PGRST303', message: 'JWT claims' }),
      'unauthorized',
      'PGRST303',
    ],
    ['PostgREST 401 without a code', 'rest', () => json(401, {}), 'unauthorized', 'http_401'],
    [
      'Storage InvalidJWT as HTTP 400',
      'download',
      () => storage('400', 'InvalidJWT', 'jwt expired'),
      'unauthorized',
      'InvalidJWT',
    ],
    [
      'PostgREST 42501',
      'rpc',
      () => json(403, { code: '42501', message: 'permission denied for table threatlint_reports' }),
      'forbidden',
      '42501',
    ],
    [
      'Storage AccessDenied (row level security)',
      'upload',
      () => storage('403', 'AccessDenied', 'new row violates row-level security policy'),
      'forbidden',
      'AccessDenied',
    ],
    [
      'Storage RLS as a legacy body without a code',
      'upload',
      () => legacyStorage('403', 'Unauthorized', 'new row violates row-level security policy'),
      'forbidden',
      'Unauthorized',
    ],
    [
      'P0001 owner conflict',
      'rpc',
      () =>
        json(400, {
          code: 'P0001',
          message: 'library_owner_conflict: Another member already published a report with this id',
        }),
      'refused',
      'library_owner_conflict',
    ],
    [
      'P0001 quota with its quota name',
      'rpc',
      () =>
        json(400, {
          code: 'P0001',
          message: `library_quota_exceeded:ownerReports: ${OWNER_REPORTS_TEXT}`,
        }),
      'refused',
      'library_quota_exceeded:ownerReports',
    ],
    [
      'P0001 without a code prefix',
      'rpc',
      () => json(400, { code: 'P0001', message: 'Something odd' }),
      'refused',
      'P0001',
    ],
    [
      '23505 unique violation as 409',
      'rpc',
      () => json(409, { code: '23505', message: 'duplicate key' }),
      'refused',
      '23505',
    ],
    [
      '22P02 bad input',
      'rpc',
      () => json(400, { code: '22P02', message: 'invalid input syntax' }),
      'refused',
      '22P02',
    ],
    [
      '57014 statement timeout as 500 (retried, never refused)',
      'rpc',
      () => json(500, { code: '57014', message: 'canceling statement due to statement timeout' }),
      'unavailable',
      '57014',
    ],
    [
      '55P03 lock timeout as 500 (retried, never refused)',
      'rpc',
      () => json(500, { code: '55P03', message: 'canceling statement due to lock timeout' }),
      'unavailable',
      '55P03',
    ],
    [
      '57014 answered as 400 (a proxy that does not map it): still retried, never refused',
      'rpc',
      () => json(400, { code: '57014', message: 'canceling statement due to statement timeout' }),
      'unavailable',
      '57014',
    ],
    [
      '55P03 answered as 409: still retried, never refused',
      'rpc',
      () => json(409, { code: '55P03', message: 'canceling statement due to lock timeout' }),
      'unavailable',
      '55P03',
    ],
    [
      'Storage EntityTooLarge',
      'upload',
      () => storage('413', 'EntityTooLarge'),
      'refused',
      'EntityTooLarge',
    ],
    [
      'Storage InvalidMimeType',
      'upload',
      () => storage('415', 'InvalidMimeType'),
      'refused',
      'InvalidMimeType',
    ],
    ['Storage InvalidKey', 'upload', () => storage('400', 'InvalidKey'), 'refused', 'InvalidKey'],
    [
      'Storage body statusCode 413 without a name',
      'upload',
      () => json(400, { statusCode: '413', message: 'Payload too large' }),
      'refused',
      'EntityTooLarge',
    ],
    [
      'Storage NoSuchKey',
      'download',
      () => storage('404', 'NoSuchKey', 'Object not found'),
      'not_found',
      'NoSuchKey',
    ],
    [
      'Storage legacy body statusCode 404 without a code',
      'download',
      () => legacyStorage('404', 'not_found', 'Object not found'),
      'not_found',
      'not_found',
    ],
    [
      'PostgREST 404 for a missing function',
      'rpc',
      () => json(404, { code: 'PGRST202', message: 'Could not find the function' }),
      'not_found',
      'PGRST202',
    ],
    [
      'HTTP 429',
      'rest',
      () => json(429, { message: 'Too many requests' }),
      'rate_limited',
      'http_429',
    ],
    [
      'GoTrue over_email_send_rate_limit',
      'auth',
      () => json(429, { code: 'over_email_send_rate_limit', message: 'email rate limit exceeded' }),
      'rate_limited',
      'over_email_send_rate_limit',
    ],
    [
      'GoTrue over_request_rate_limit',
      'auth',
      () => json(400, { code: 'over_request_rate_limit' }),
      'rate_limited',
      'over_request_rate_limit',
    ],
    ['Storage SlowDown', 'upload', () => storage('429', 'SlowDown'), 'rate_limited', 'SlowDown'],
    [
      'GoTrue otp_expired',
      'auth',
      () => json(403, { code: 'otp_expired', message: 'Token has expired or is invalid' }),
      'auth',
      'otp_expired',
    ],
    [
      'GoTrue otp_disabled',
      'auth',
      () => json(422, { code: 'otp_disabled', message: 'Signups not allowed for otp' }),
      'auth',
      'otp_disabled',
    ],
    [
      'GoTrue signup_disabled',
      'auth',
      () => json(422, { code: 'signup_disabled' }),
      'auth',
      'signup_disabled',
    ],
    [
      'GoTrue refresh_token_already_used',
      'auth',
      () =>
        json(400, {
          code: 'refresh_token_already_used',
          message: 'Invalid Refresh Token: Already Used',
        }),
      'auth',
      'refresh_token_already_used',
    ],
    [
      'GoTrue legacy error_code field',
      'auth',
      () => json(400, { code: 400, error_code: 'session_not_found', msg: 'Session not found' }),
      'auth',
      'session_not_found',
    ],
    [
      'GoTrue code only in x-sb-error-code',
      'auth',
      () => json(422, { message: 'x' }, { 'x-sb-error-code': 'user_banned' }),
      'auth',
      'user_banned',
    ],
    ['a 5xx', 'rest', () => json(503, { message: 'upstream' }), 'unavailable', 'http_503'],
    [
      'a Storage 5xx',
      'download',
      () => json(500, { statusCode: '500', error: 'internal', message: 'x' }),
      'unavailable',
      'internal',
    ],
    [
      'a redirect',
      'rest',
      () => new Response(null, { status: 302, headers: { location: 'https://evil.example/' } }),
      'unavailable',
      'redirect',
    ],
    [
      'an answer that is not JSON',
      'rest',
      () => new Response('<html>', { status: 200 }),
      'unavailable',
      'bad_json',
    ],
    [
      'a network error',
      'rest',
      () => {
        throw new TypeError('fetch failed', { cause: { code: 'ECONNRESET' } });
      },
      'unavailable',
      'network',
    ],
    [
      'an answer over 64 MiB by its length',
      'download',
      () =>
        new Response('x', {
          status: 200,
          headers: { 'content-length': String(MAX_ANSWER_BYTES + 1) },
        }),
      'unavailable',
      'answer_too_large',
    ],
  ];
  const calls = {
    auth: supabase =>
      supabase.auth('/verify', {
        json: { type: 'email', email: 'alice@example.com', token: '12345678' },
      }),
    rest: supabase => supabase.rest('/threatlint_members', { token: TOKEN }),
    rpc: supabase => supabase.rpc('threatlint_publish_report', {}, { token: TOKEN }),
    upload: supabase =>
      supabase.upload(NAME, Buffer.from('x'), { token: TOKEN, contentType: 'text/markdown' }),
    download: supabase => supabase.download(NAME, { token: TOKEN }),
  };
  for (const [title, call, answer, kind, code] of cases) {
    it(`Scenario: Given ${title} when the answer is read then the error is ${kind} (${code})`, async () => {
      const { supabase } = client(answer);
      const error = await failure(calls[call](supabase));
      assert.ok(error instanceof SupabaseError, String(error));
      assert.equal(error.kind, kind);
      assert.equal(error.code, code);
    });
  }

  it('Scenario: Given a function the project lacks (PGRST202), when it is called, then it is not_found PGRST202, which missingFunction recognizes, and no other error is', async () => {
    const { supabase } = client(() =>
      json(404, { code: 'PGRST202', message: 'Could not find the function public.threatlint_me' }),
    );
    const error = await failure(supabase.rpc('threatlint_me', {}, { token: TOKEN }));
    assert.deepEqual([error.kind, error.code], ['not_found', 'PGRST202']);
    assert.equal(missingFunction(error), true);
    for (const other of [
      new SupabaseError('not_found', 'PGRST205', 'no table'),
      new SupabaseError('forbidden', 'PGRST202', 'x'),
      Object.assign(new Error('x'), { kind: 'not_found', code: 'PGRST202' }),
      null,
    ])
      assert.equal(missingFunction(other), false);
  });

  it('Scenario: Given a refusal the library raised as code: text when read then the message is its text', async () => {
    const { supabase } = client(() =>
      json(400, {
        code: 'P0001',
        message: 'library_delete_forbidden: Only Alice can delete this report',
      }),
    );
    const error = await failure(supabase.rpc('threatlint_delete_report', { p_id: 'r1' }));
    assert.equal(error.code, 'library_delete_forbidden');
    assert.equal(error.message, 'Only Alice can delete this report');
    assert.equal(error.status, 400);
  });

  it('Scenario: Given the migration’s quota refusal when read then it keeps its quota name and the migration’s own sentence as the message', async () => {
    const { supabase } = client(() =>
      json(400, {
        code: 'P0001',
        message: `library_quota_exceeded:ownerReports: ${OWNER_REPORTS_TEXT}`,
      }),
    );
    const error = await failure(supabase.rpc('threatlint_publish_report', {}, { token: TOKEN }));
    assert.equal(error.kind, 'refused');
    assert.equal(error.code, 'library_quota_exceeded:ownerReports');
    assert.equal(error.message, OWNER_REPORTS_TEXT);
  });

  it('Scenario: Given not_member raised with 42501 when read then it is forbidden with the code not_member', async () => {
    const { supabase } = client(() =>
      json(403, { code: '42501', message: 'not_member: You are not a member of this library' }),
    );
    const error = await failure(supabase.rpc('threatlint_publish_report', {}, { token: TOKEN }));
    assert.equal(error.kind, 'forbidden');
    assert.equal(error.code, 'not_member');
  });

  it('Scenario: Given a request that never answers when the timeout passes then it is unavailable (timeout)', async () => {
    const { supabase } = client(
      (_url, init) =>
        new Promise((_resolve, reject) =>
          init.signal.addEventListener('abort', () => reject(new Error('aborted'))),
        ),
      { timeoutMs: 20 },
    );
    const error = await failure(supabase.rest('/threatlint_members', { token: TOKEN }));
    assert.equal(error.kind, 'unavailable');
    assert.equal(error.code, 'timeout');
  });

  it('Scenario: Given a request that never answers, when the client is closed, then it ends at once as unavailable (closed), and a later request fails without being sent', async () => {
    let sent = 0;
    const { supabase } = client(
      (_url, init) => {
        sent++;
        return new Promise((_resolve, reject) =>
          init.signal.addEventListener('abort', () => reject(new Error('aborted'))),
        );
      },
      { timeoutMs: 60_000 },
    );
    const pending = failure(supabase.rest('/threatlint_members', { token: TOKEN }));
    supabase.close();
    const error = await pending;
    assert.equal(error.kind, 'unavailable');
    assert.equal(error.code, 'closed');
    const later = await failure(supabase.rest('/threatlint_members', { token: TOKEN }));
    assert.equal(later.code, 'closed');
    assert.equal(sent, 1, 'the later request is never sent');
  });

  it('Scenario: Given a streamed answer that grows past 64 MiB when read then reading stops and it is unavailable', async () => {
    const chunk = new Uint8Array(8 * 1024 * 1024);
    let sent = 0;
    const stream = new ReadableStream({
      pull(controller) {
        sent++;
        controller.enqueue(chunk);
      },
    });
    const { supabase } = client(() => new Response(stream, { status: 200 }));
    const error = await failure(supabase.download(NAME, { token: TOKEN }));
    assert.equal(error.code, 'answer_too_large');
    assert.ok(sent <= 10, `read ${sent} chunks`);
  });

  it('Scenario: Given an error body that echoes the key, the token, a refresh token and a secret key when the error is read then neither message nor detail holds any of them, and detail is at most 300 characters', async () => {
    const echoed = {
      code: 'refresh_token_not_found',
      message: `bad ${TOKEN} with ${KEY} and sb_secret_abcdefSECRET and "refresh_token":"r3fr3shTOKEN" ${'x'.repeat(500)}`,
    };
    const { supabase } = client(() => json(400, echoed));
    const error = await failure(
      supabase.auth('/token', {
        query: { grant_type: 'refresh_token' },
        json: { refresh_token: 'r3fr3shTOKEN' },
      }),
    );
    for (const text of [error.message, error.detail]) {
      for (const secret of [TOKEN, KEY, 'sb_secret_abcdefSECRET', 'r3fr3shTOKEN', 'c2lnbmF0dXJl'])
        assert.equal(text.includes(secret), false, `${secret} leaked: ${text}`);
    }
    assert.ok(error.detail.length <= 300);
    assert.match(error.detail, /\[REDACTED\]/);
  });

  it('Scenario: Given a raised refusal whose text echoes a token when read then the message is redacted too', async () => {
    const { supabase } = client(() =>
      json(400, { code: 'P0001', message: `library_invalid_report: bad ${TOKEN}` }),
    );
    const error = await failure(supabase.rpc('threatlint_publish_report', {}, { token: TOKEN }));
    assert.equal(error.message.includes(TOKEN), false);
    assert.equal(error.code, 'library_invalid_report');
  });
});

describe('Feature: the shared fake project answers as the real services do', () => {
  const {
    fakeSupabase,
    refusal,
    ALICE,
    BOB,
    CODE,
    PROJECT_URL,
  } = require('./helpers/supabase-fake.cjs');
  const OUTSIDER = Object.freeze({
    id: '33333333-3333-4333-8333-333333333333',
    name: 'Carol',
    email: 'carol@example.com',
  });
  const VERSION = '0123456789abcdef01234567';

  /** The fake, a client over it, raw(path, init) for its bare answers, and a member's token. */
  async function project({ migration } = {}) {
    const fake = fakeSupabase({ users: [OUTSIDER], migration });
    const supabase = createSupabaseClient({
      url: PROJECT_URL,
      key: KEY,
      fetchImpl: fake.fetchImpl,
    });
    const raw = async (path, init = {}) => {
      const answer = await fake.fetchImpl(`${PROJECT_URL}${path}`, { method: 'GET', ...init });
      return { status: answer.status, headers: answer.headers, body: await answer.json() };
    };
    const tokenOf = async email =>
      (await supabase.auth('/verify', { json: { type: 'email', email, token: CODE } })).json
        .access_token;
    return { fake, supabase, raw, tokenOf, alice: await tokenOf(ALICE.email) };
  }

  it('Scenario: Given GoTrue refusals, when they are answered, then each is { code, message } with the x-sb-error-code header (no legacy msg)', async () => {
    const { raw, supabase } = await project();
    for (const [path, json, status, code] of [
      ['/auth/v1/otp', { email: 'nobody@example.com' }, 422, 'otp_disabled'],
      ['/auth/v1/verify', { email: ALICE.email, token: '00000000' }, 403, 'otp_expired'],
      [
        '/auth/v1/token?grant_type=refresh_token',
        { refresh_token: 'x' },
        400,
        'refresh_token_not_found',
      ],
    ]) {
      const answer = await raw(path, { method: 'POST', body: JSON.stringify(json) });
      assert.equal(answer.status, status, code);
      assert.equal(answer.body.code, code);
      assert.equal(typeof answer.body.message, 'string');
      assert.equal(Object.hasOwn(answer.body, 'msg'), false);
      assert.equal(answer.headers.get('x-sb-error-code'), code);
    }
    const error = await failure(supabase.auth('/otp', { json: { email: 'nobody@example.com' } }));
    assert.deepEqual([error.kind, error.code], ['auth', 'otp_disabled']);
  });

  it('Scenario: Given Storage refusals, when they are answered, then each body carries statusCode, code, error and message as Storage sends them', async () => {
    const { raw, alice, supabase } = await project();
    const upload = (name, token, type = 'text/markdown', headers = {}) =>
      raw(`/storage/v1/object/${BUCKET}/${name}`, {
        method: 'POST',
        body: Buffer.from('# report'),
        headers: {
          'Content-Type': type,
          'x-upsert': 'true',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...headers,
        },
      });
    const bobs = `${BOB.id}/report-1/${VERSION}/report.md`;
    const own = `${ALICE.id}/report-1/${VERSION}/report.md`;
    for (const [answer, body] of [
      [
        await upload(bobs, alice),
        { statusCode: '403', code: 'AccessDenied', error: 'Unauthorized' },
      ],
      [await upload(own, null), { statusCode: '400', code: 'InvalidJWT', error: 'InvalidJWT' }],
      [
        await upload(own, alice, 'text/html'),
        { statusCode: '415', code: 'InvalidMimeType', error: 'invalid_mime_type' },
      ],
      [
        await raw(`/storage/v1/object/authenticated/${BUCKET}/${own}`, {
          headers: { Authorization: `Bearer ${alice}` },
        }),
        { statusCode: '404', code: 'NoSuchKey', error: 'not_found' },
      ],
    ]) {
      assert.equal(answer.status, 400, body.code);
      const { message, ...rest } = answer.body;
      assert.deepEqual(rest, body);
      assert.equal(typeof message, 'string');
    }
    assert.equal((await upload(own, alice)).status, 200);
    const duplicate = await upload(own, alice, 'text/markdown', { 'x-upsert': 'false' });
    assert.equal(duplicate.body.code, 'Duplicate');
    const denied = await failure(
      supabase.upload(bobs, Buffer.from('x'), { token: alice, contentType: 'text/markdown' }),
    );
    assert.deepEqual([denied.kind, denied.code], ['forbidden', 'AccessDenied']);
    const missing = await failure(
      supabase.download(`${ALICE.id}/report-2/${VERSION}/report.md`, { token: alice }),
    );
    assert.deepEqual([missing.kind, missing.code], ['not_found', 'NoSuchKey']);
  });

  it('Scenario: Given a signed-in user who is not a member, when the functions are called, then the reads answer empty objects as their SQL does and the writes raise not_member', async () => {
    const { supabase, tokenOf } = await project();
    const token = await tokenOf(OUTSIDER.email);
    const call = (name, args = {}) => supabase.rpc(name, args, { token });
    assert.deepEqual(await call('threatlint_list_reports', { p: {} }), { total: 0, items: [] });
    assert.deepEqual(await call('threatlint_list_findings', { p: {} }), { total: 0, items: [] });
    assert.deepEqual(await call('threatlint_facets'), { reports: [], findings: [] });
    assert.deepEqual(await call('threatlint_my_versions'), {});
    assert.equal(await call('threatlint_get_report', { p_id: 'report-1' }), null);
    assert.equal(await call('threatlint_me'), null);
    assert.equal(await call('threatlint_report_exists', { p_id: 'report-1' }), false);
    assert.equal(await call('threatlint_report_file', { p_id: 'report-1' }), null);
    for (const name of [
      'threatlint_publish_report',
      'threatlint_delete_report',
      'threatlint_stale_objects',
      'threatlint_archive_plan',
    ]) {
      const error = await failure(call(name));
      assert.deepEqual([error.kind, error.code], ['forbidden', 'not_member'], name);
    }
  });

  /** Alice's file of version under report-1, uploaded through the client (x-upsert false). */
  const put = (supabase, token, version, format = 'md') =>
    supabase.upload(`${ALICE.id}/report-1/${version}/report.${format}`, Buffer.from('# report'), {
      token,
      contentType: format === 'md' ? 'text/markdown' : 'application/pdf',
    });
  const publish = (supabase, token, version) =>
    supabase.rpc(
      'threatlint_publish_report',
      {
        p_report: {
          id: 'report-1',
          version,
          title: 'Threat model',
          formats: { md: true, pdf: false, docx: false },
        },
        p_findings: [],
      },
      { token },
    );
  const V2 = 'fedcba9876543210fedcba98';

  it('Scenario: Given a project with migration 0002, when a member reads, then threatlint_me, report_exists and report_file answer, and the tables answer 403 42501', async () => {
    const { supabase, alice, raw } = await project();
    assert.deepEqual(await supabase.rpc('threatlint_me', {}, { token: alice }), {
      user_id: ALICE.id,
      display_name: ALICE.name,
      email: ALICE.email,
    });
    await put(supabase, alice, VERSION);
    await publish(supabase, alice, VERSION);
    const exists = id => supabase.rpc('threatlint_report_exists', { p_id: id }, { token: alice });
    assert.equal(await exists('report-1'), true);
    assert.equal(await exists('report-2'), false);
    assert.deepEqual(
      await supabase.rpc('threatlint_report_file', { p_id: 'report-1' }, { token: alice }),
      {
        id: 'report-1',
        owner_id: ALICE.id,
        version: VERSION,
        title: 'Threat model',
        has_pdf: false,
        has_docx: false,
      },
    );
    assert.equal(
      await supabase.rpc('threatlint_report_file', { p_id: 'report-2' }, { token: alice }),
      null,
    );
    for (const table of ['threatlint_members', 'threatlint_reports']) {
      const answer = await raw(`/rest/v1/${table}?select=*`, {
        headers: { Authorization: `Bearer ${alice}` },
      });
      assert.equal(answer.status, 403, table);
      assert.equal(answer.body.code, '42501');
      const error = await failure(supabase.rest(`/${table}`, { token: alice }));
      assert.deepEqual([error.kind, error.code], ['forbidden', '42501']);
    }
  });

  it('Scenario: Given a project with migration 0002, when a version is replaced and a report deleted, then the plan lists their files, a planned move archives each, and nothing else moves, is overwritten or removed', async () => {
    const { fake, supabase, alice, tokenOf } = await project();
    await put(supabase, alice, VERSION);
    await publish(supabase, alice, VERSION);
    await put(supabase, alice, V2);
    // A version never published is not planned within its first hour.
    await supabase.upload(`${ALICE.id}/report-2/${V2}/report.md`, Buffer.from('# x'), {
      token: alice,
      contentType: 'text/markdown',
    });
    const plan = () => supabase.rpc('threatlint_archive_plan', { p_limit: 1000 }, { token: alice });
    assert.deepEqual(await plan(), []);
    await publish(supabase, alice, V2);
    const first = `${ALICE.id}/report-1/${VERSION}/report.md`;
    assert.deepEqual(await plan(), [{ from: first, to: `archive/1/${first}` }]);
    // A move to another plan's name, or of the current version, is refused; a planned one moves.
    const current = `${ALICE.id}/report-1/${V2}/report.md`;
    const denied = await failure(
      supabase.moveObject(current, `archive/1/${first}`, { token: alice }),
    );
    assert.deepEqual([denied.kind, denied.code], ['forbidden', 'AccessDenied']);
    const bob = await tokenOf(BOB.email);
    const missing = await failure(supabase.moveObject(first, `archive/1/${first}`, { token: bob }));
    assert.deepEqual([missing.kind, missing.code], ['not_found', 'NoSuchKey']);
    await supabase.moveObject(first, `archive/1/${first}`, { token: alice });
    assert.equal(fake.objects.has(first), false);
    assert.equal(fake.objects.has(`archive/1/${first}`), true);
    assert.ok(fake.calls.includes(`move:${first}`));
    // The archived file is read by no member, its owner included.
    const hidden = await failure(supabase.download(`archive/1/${first}`, { token: alice }));
    assert.equal(hidden.kind, 'not_found');
    // An overwrite is refused (x-upsert true: the update policy), and so is a plain re-upload.
    const replaced = await failure(
      supabase.upload(current, Buffer.from('# other'), {
        token: alice,
        contentType: 'text/markdown',
        upsert: true,
      }),
    );
    assert.deepEqual([replaced.kind, replaced.code], ['forbidden', 'AccessDenied']);
    const again = await failure(put(supabase, alice, V2));
    assert.equal(again.code, 'Duplicate');
    // A deleted report's files are planned at once; DELETE removes nothing.
    await supabase.rpc('threatlint_delete_report', { p_id: 'report-1' }, { token: alice });
    assert.deepEqual(await plan(), [{ from: current, to: `archive/2/${current}` }]);
    await supabase.removeObjects([current], { token: alice });
    assert.equal(fake.objects.has(current), true);
  });

  it('Scenario: Given a project with only migration 0001, when the Workbench reads and cleans up, then the 0002 functions answer PGRST202, the tables are read, stale objects are listed after an hour, and DELETE removes', async () => {
    const { fake, supabase, alice, raw } = await project({ migration: '0001' });
    for (const name of [
      'threatlint_me',
      'threatlint_report_exists',
      'threatlint_report_file',
      'threatlint_archive_plan',
    ]) {
      const error = await failure(supabase.rpc(name, {}, { token: alice }));
      assert.equal(missingFunction(error), true, name);
    }
    const members = await raw(`/rest/v1/threatlint_members?user_id=eq.${ALICE.id}`, {
      headers: { Authorization: `Bearer ${alice}` },
    });
    assert.deepEqual(members.body, [
      { user_id: ALICE.id, display_name: ALICE.name, email: ALICE.email },
    ]);
    await put(supabase, alice, VERSION);
    await publish(supabase, alice, VERSION);
    await put(supabase, alice, V2);
    await publish(supabase, alice, V2);
    const stale = () =>
      supabase.rpc('threatlint_stale_objects', { p_limit: 1000 }, { token: alice });
    assert.deepEqual(await stale(), []);
    const first = `${ALICE.id}/report-1/${VERSION}/report.md`;
    fake.objects.get(first).at -= 3_600_001;
    assert.deepEqual(await stale(), [first]);
    await supabase.removeObjects([first], { token: alice });
    assert.equal(fake.objects.has(first), false);
  });

  it('Scenario: Given a refusal injected once with the migration’s own quota text, when the publish is called twice, then the first is refused as the migration refuses it and the second runs', async () => {
    const { fake, supabase, alice } = await project();
    fake.refuse.rpc.threatlint_publish_report = refusal(
      `library_quota_exceeded:ownerReports: ${OWNER_REPORTS_TEXT}`,
    );
    const publish = () =>
      failure(
        supabase.rpc(
          'threatlint_publish_report',
          {
            p_report: {
              id: 'report-1',
              version: VERSION,
              formats: { md: true, pdf: false, docx: false },
            },
            p_findings: [],
          },
          { token: alice },
        ),
      );
    const first = await publish();
    assert.deepEqual([first.kind, first.code], ['refused', 'library_quota_exceeded:ownerReports']);
    assert.equal(first.message, OWNER_REPORTS_TEXT);
    // Used once: the second call reaches the fake's publish (no Markdown was uploaded).
    const second = await publish();
    assert.deepEqual([second.kind, second.code], ['refused', 'library_artifact_missing']);
  });
});
