'use strict';

/**
 * GitHub sign-ins to the web gateway create a Supabase Auth user in the team library's
 * project (lib/supabase-users.cjs): the settings, the Admin API request, and end to end through
 * createWebApp with the loopback Auth0 fixture and a fake Supabase transport. Nothing leaves the machine.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const {
  supabaseUsersConfig,
  createSupabaseUsers,
  signInProvider,
  SECRET_KEY,
  EMAIL,
} = require('../lib/supabase-users.cjs');
const { createWebApp } = require('../web-server.cjs');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');

const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';
const SECRET = 'sb_secret_fixture-0123456789';
const jwt = claims =>
  [{ alg: 'HS256', typ: 'JWT' }, claims, 'signature']
    .map(part =>
      typeof part === 'string' ? part : Buffer.from(JSON.stringify(part)).toString('base64url'),
    )
    .join('.');

/** A fake Supabase Auth Admin API: answer(request) gives the Response; every request is kept. */
function supabaseFixture(answer = () => Response.json({ id: 'user-1' }, { status: 200 })) {
  const requests = [];
  async function fetch(input, init = {}) {
    const request = {
      url: String(input),
      method: init.method,
      headers: { ...init.headers },
      body: init.body === undefined ? undefined : JSON.parse(init.body),
      redirect: init.redirect,
    };
    requests.push(request);
    return answer(request);
  }
  return { fetch, requests };
}

describe('Feature: the gateway settings for Supabase user creation', () => {
  it('Scenario: Given no secret key, then it is off, even with a project URL', () => {
    assert.equal(supabaseUsersConfig({}), null);
    assert.equal(supabaseUsersConfig({ THREATLINT_SUPABASE_URL: PROJECT }), null);
  });

  it('Scenario: Given a secret key or a legacy service_role key and a project URL, then both are used', () => {
    assert.deepEqual(
      supabaseUsersConfig({
        THREATLINT_SUPABASE_SECRET_KEY: ` ${SECRET} `,
        THREATLINT_SUPABASE_URL: `${PROJECT}/`,
      }),
      { url: PROJECT, key: SECRET },
    );
    const legacy = jwt({ role: 'service_role' });
    assert.equal(
      supabaseUsersConfig({
        THREATLINT_SUPABASE_SECRET_KEY: legacy,
        THREATLINT_SUPABASE_URL: PROJECT,
      }).key,
      legacy,
    );
  });

  it('Scenario: Given a key that cannot create users, a missing URL or a foreign host, then startup fails without naming the key', () => {
    for (const key of ['sb_publishable_fixture', jwt({ role: 'anon' }), 'not-a-key'])
      assert.throws(
        () =>
          supabaseUsersConfig({
            THREATLINT_SUPABASE_SECRET_KEY: key,
            THREATLINT_SUPABASE_URL: PROJECT,
          }),
        error =>
          /THREATLINT_SUPABASE_SECRET_KEY must be the project's secret key/.test(error.message) &&
          !error.message.includes(key),
      );
    assert.throws(
      () => supabaseUsersConfig({ THREATLINT_SUPABASE_SECRET_KEY: SECRET }),
      /Set THREATLINT_SUPABASE_URL/,
    );
    for (const url of [
      'http://abcdefghijklmnopqrst.supabase.co',
      'https://evil.example',
      PROJECT + '/x',
    ])
      assert.throws(
        () =>
          supabaseUsersConfig({
            THREATLINT_SUPABASE_SECRET_KEY: SECRET,
            THREATLINT_SUPABASE_URL: url,
          }),
        error =>
          error.message.includes('THREATLINT_SUPABASE_URL') && !error.message.includes(SECRET),
      );
  });
});

describe('Feature: a Supabase Auth user for a GitHub identity', () => {
  it('Scenario: Given the Supabase directory reuses the key and email patterns, then they are exported unchanged', () => {
    assert.equal(SECRET_KEY.source, '^sb_secret_[A-Za-z0-9_-]{1,200}$');
    assert.equal(SECRET_KEY.flags, '');
    assert.equal(
      EMAIL.source,
      '^[^\\s@\\x00-\\x1f\\x7f]+@[^\\s@\\x00-\\x1f\\x7f]+\\.[^\\s@\\x00-\\x1f\\x7f]+$',
    );
    assert.equal(EMAIL.flags, '');
  });

  it('Scenario: Given GitHub and other subjects, then only GitHub is recognized', () => {
    assert.equal(signInProvider('github|42'), 'github');
    for (const subject of [
      'oauth2|gitlab|42',
      'oauth2|other|42',
      'google-oauth2|42',
      'apple|42',
      'samlp|acme|42',
      'anonymous|42',
      7,
    ])
      assert.equal(signInProvider(subject), null, String(subject));
  });

  it('Scenario: Given a verified email, then one confirmed, password-less user is created with the secret key in apikey only', async () => {
    const supabase = supabaseFixture();
    const users = createSupabaseUsers({
      url: PROJECT,
      key: SECRET,
      fetchImpl: supabase.fetch,
    });
    assert.equal(
      await users.ensure({
        subject: 'github|7',
        email: ' Alice@Example.test ',
        emailVerified: true,
      }),
      'created',
    );
    assert.equal(supabase.requests.length, 1);
    const [request] = supabase.requests;
    assert.equal(request.url, `${PROJECT}/auth/v1/admin/users`);
    assert.equal(request.method, 'POST');
    assert.equal(request.redirect, 'error');
    assert.equal(request.headers.apikey, SECRET);
    assert.equal(request.headers.Authorization, undefined);
    assert.deepEqual(request.body, { email: 'alice@example.test', email_confirm: true });
  });

  it('Scenario: Given a legacy service_role key, then it is sent as apikey and as the bearer token', async () => {
    const legacy = jwt({ role: 'service_role' }),
      supabase = supabaseFixture();
    await createSupabaseUsers({ url: PROJECT, key: legacy, fetchImpl: supabase.fetch }).ensure({
      subject: 'github|7',
      email: 'alice@example.test',
      emailVerified: true,
    });
    assert.equal(supabase.requests[0].headers.apikey, legacy);
    assert.equal(supabase.requests[0].headers.Authorization, `Bearer ${legacy}`);
  });

  it('Scenario: Given an email that already has a user, then the answer is existing', async () => {
    const supabase = supabaseFixture(() =>
      Response.json({ code: 422, error_code: 'email_exists', msg: 'registered' }, { status: 422 }),
    );
    const users = createSupabaseUsers({ url: PROJECT, key: SECRET, fetchImpl: supabase.fetch });
    assert.equal(
      await users.ensure({ subject: 'github|7', email: 'a@example.test', emailVerified: true }),
      'existing',
    );
  });

  it('Scenario: Given another provider, or an email that is missing, malformed or unverified, then nothing is sent', async () => {
    const supabase = supabaseFixture();
    const users = createSupabaseUsers({
      url: PROJECT,
      key: SECRET,
      fetchImpl: supabase.fetch,
    });
    assert.equal(
      await users.ensure({ subject: 'apple|7', email: 'a@example.test', emailVerified: true }),
      'skipped',
    );
    for (const [email, emailVerified] of [
      ['a@example.test', false],
      ['a@example.test', undefined],
      ['a@example.test', 'true'],
      [undefined, true],
      ['not-an-email', true],
      [`${'a'.repeat(250)}@example.test`, true],
    ])
      assert.equal(
        await users.ensure({ subject: 'github|7', email, emailVerified }),
        'unverified',
        String(email),
      );
    assert.equal(supabase.requests.length, 0);
  });

  it('Scenario: Given a refusal, a network error or a timeout, then a supabase_user_failed error names the reason but neither the email nor the key', async () => {
    const cases = [
      [() => Response.json({ msg: 'nope' }, { status: 401 }), 'HTTP 401'],
      [() => Response.json({ error_code: 'validation_failed' }, { status: 422 }), 'HTTP 422'],
      [() => new Response('not json', { status: 500 }), 'HTTP 500'],
      [
        () => {
          throw new TypeError('fetch failed');
        },
        'network',
      ],
      [
        () => {
          throw Object.assign(new Error('timed out'), { name: 'TimeoutError' });
        },
        'timeout',
      ],
    ];
    for (const [answer, reason] of cases) {
      const users = createSupabaseUsers({
        url: PROJECT,
        key: SECRET,
        fetchImpl: supabaseFixture(answer).fetch,
      });
      await assert.rejects(
        users.ensure({
          subject: 'github|7',
          email: 'secret-person@example.test',
          emailVerified: true,
        }),
        error =>
          error.code === 'supabase_user_failed' &&
          error.reason === reason &&
          !error.message.includes('secret-person') &&
          !error.message.includes(SECRET),
        reason,
      );
    }
  });
});

async function boundPort() {
  const holder = net.createServer();
  await new Promise(resolve => holder.listen(0, '127.0.0.1', resolve));
  let handedOver = false;
  return {
    port: holder.address().port,
    serveOn: server =>
      new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(holder, () => {
          server.off('error', reject);
          handedOver = true;
          resolve();
        });
      }),
    close: () =>
      handedOver ? Promise.resolve() : new Promise(resolve => holder.close(() => resolve())),
  };
}

/** A gateway with the Auth0 fixture and a fake Supabase; options.supabaseUsers and answer pass on. */
async function gateway(t, { answer, supabaseUsers = { url: PROJECT, key: SECRET } } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-supabase-users-'));
  const provider = createAuth0Fixture(),
    supabase = supabaseFixture(answer),
    logged = [];
  const bound = await boundPort();
  const origin = `http://127.0.0.1:${bound.port}`;
  let web;
  t.after(async () => {
    await web?.close();
    await bound.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  web = createWebApp({
    directory,
    origin,
    mode: 'process',
    companies: [],
    workers: {
      async acquire() {
        throw Object.assign(new Error('No worker in this test'), { status: 503 });
      },
      async close() {},
    },
    auth0: { ...provider.configuration, enabledProviders: ['github', 'apple', 'sso'] },
    auth0Fetch: provider.fetch,
    auth0Management: { clientId: '', clientSecret: '' },
    supabaseUsers,
    supabaseFetch: supabase.fetch,
    log: line => logged.push(line),
  });
  await bound.serveOn(web.server);
  async function signIn(subject, { email = 'person@example.test', emailVerified = true } = {}) {
    const token = provider.issue({
      subject,
      userInfo: { sub: subject, name: 'Person', email, email_verified: emailVerified },
    });
    const response = await fetch(`${origin}/auth/session`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, Origin: origin, Connection: 'close' },
    });
    return { status: response.status, body: await response.json() };
  }
  return { signIn, supabase, logged };
}

describe('Feature: signing in to the web gateway with GitHub creates the Supabase user', () => {
  it('Scenario: Given verified GitHub sign-ins, then each creates its user; Apple, another social connection and an unverified email do not', async t => {
    const { signIn, supabase } = await gateway(t);
    assert.equal((await signIn('github|alice', { email: 'alice@example.test' })).status, 200);
    assert.equal((await signIn('github|bob', { email: 'Bob@Example.test' })).status, 200);
    assert.equal((await signIn('apple|carol', { email: 'carol@example.test' })).status, 200);
    assert.equal((await signIn('oauth2|example|erin', { email: 'erin@example.test' })).status, 200);
    assert.equal(
      (await signIn('github|dave', { email: 'dave@example.test', emailVerified: false })).status,
      200,
    );
    assert.deepEqual(
      supabase.requests.map(request => request.body.email),
      ['alice@example.test', 'bob@example.test'],
    );
    assert.ok(supabase.requests.every(request => request.headers.apikey === SECRET));
  });

  it('Scenario: Given the user already exists, then sign-in succeeds quietly', async t => {
    const { signIn, supabase, logged } = await gateway(t, {
      answer: () => Response.json({ error_code: 'email_exists' }, { status: 422 }),
    });
    assert.equal((await signIn('github|alice')).status, 200);
    assert.equal(supabase.requests.length, 1);
    assert.deepEqual(logged, []);
  });

  it('Scenario: Given Supabase fails, then sign-in still succeeds, the failure is logged without the email, and the next sign-in tries again', async t => {
    const { signIn, supabase, logged } = await gateway(t, {
      answer: () => new Response('down', { status: 503 }),
    });
    const first = await signIn('github|bob', { email: 'bob@example.test' });
    assert.equal(first.status, 200);
    assert.equal(first.body.user.email, 'bob@example.test');
    assert.equal(logged.length, 1);
    assert.match(logged[0], /Supabase user could not be created \(HTTP 503\)/);
    assert.doesNotMatch(logged[0], /bob@example/);
    assert.equal((await signIn('github|bob', { email: 'bob@example.test' })).status, 200);
    assert.equal(supabase.requests.length, 2);
  });

  it('Scenario: Given the feature is off, then sign-in sends nothing to Supabase', async t => {
    const { signIn, supabase } = await gateway(t, { supabaseUsers: false });
    assert.equal((await signIn('github|alice')).status, 200);
    assert.equal(supabase.requests.length, 0);
  });
});
