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
  BUCKET,
  MAX_ANSWER_BYTES,
} = require('../lib/shared-library/client.cjs');

const URL_VALUE = 'https://abcdefghijklmnopqrst.supabase.co';
const KEY = 'sb_publishable_example';
const TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXRva2Vu';
const UID = '11111111-1111-4111-8111-111111111111';
const NAME = `${UID}/report-1/0123456789abcdef01234567/report.md`;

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
  it('Scenario: Given an upload when sent then it is an upserting POST of the bytes with their content type', async () => {
    const { calls, supabase } = client(() => json(200, { Key: `${BUCKET}/${NAME}` }));
    await supabase.upload(NAME, Buffer.from('# Report'), {
      token: TOKEN,
      contentType: 'text/markdown',
    });
    const [call] = calls;
    assert.equal(call.url, `${URL_VALUE}/storage/v1/object/threatlint-reports/${NAME}`);
    assert.equal(call.init.method, 'POST');
    assert.equal(call.headers['x-upsert'], 'true');
    assert.equal(call.headers['Content-Type'], 'text/markdown');
    assert.equal(call.headers.Authorization, `Bearer ${TOKEN}`);
    assert.equal(Buffer.from(call.init.body).toString(), '# Report');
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

describe('Feature: every failure is a SupabaseError of the kind its caller acts on', () => {
  const storage = (statusCode, error, message = 'refused') =>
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
      'Storage AccessDenied',
      'upload',
      () => storage('400', 'AccessDenied'),
      'forbidden',
      'AccessDenied',
    ],
    [
      'Storage RLS as body statusCode 403',
      'upload',
      () => storage('403', 'Unauthorized', 'new row violates row-level security policy'),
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
          message: 'library_quota_exceeded:ownerReports: You have 2000 reports',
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
      '57014 statement timeout as 500',
      'rpc',
      () => json(500, { code: '57014', message: 'canceling statement due to statement timeout' }),
      'refused',
      '57014',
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
      'Storage body statusCode 404',
      'download',
      () => storage('404', 'not_found', 'Object not found'),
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
