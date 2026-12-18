'use strict';

/**
 * Feature: the desktop app signs in to Threatlint on the web with the web app's Auth0 tenant in the
 * default browser, and its Workbench keeps the gateway session safe, fresh and single-use
 * (web/lib/organization-sign-in/session.cjs, with the Workbench's own public-client OAuth transport,
 * PKCE and no SDK, from web/lib/organization-sign-in/oidc-client.cjs).
 *
 * Auth0 is the transport fixture (helpers/auth0.cjs) acting as the authorization server, and the
 * gateway a fake behind fetchImpl (helpers/organization-gateway.cjs). The browser is the test: it
 * takes the authorize URL the Workbench opens, lets the fixture sign the person in, and requests the
 * redirect from the Workbench's one-shot loopback listener. Nothing leaves loopback.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { createAuth0Fixture } = require('./helpers/auth0.cjs');
const {
  fakeGateway,
  ORIGIN,
  DESKTOP_CLIENT_ID,
  ACME,
} = require('./helpers/organization-gateway.cjs');
const { fakeBox } = require('./helpers/secret-box.cjs');
const { untilTurns: until } = require('./helpers/wait.cjs');
const { createOrganizationSignInFor } = require('../lib/routes/organization-sign-in.cjs');
const { FILE, NOTICES, SCOPE } = require('../lib/organization-sign-in/session.cjs');

const HOUR = 3600 * 1000;
const ALICE = 'oauth2|example|alice';
const BOB = 'oauth2|example|bob';

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-organization-sign-in-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

const reply = (status, body) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

/** A promise and the function that resolves it. */
function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

function setup(t, { secretBox = null, storageDir = temporary(t), gatewayOptions = {} } = {}) {
  let time = Date.now();
  const clock = () => time;
  const auth0 = createAuth0Fixture();
  const gateway = fakeGateway({ auth0, clock, ...gatewayOptions });
  const opened = [];
  const logs = [];
  const made = [];
  const make = (options = {}) => {
    const { signIn } = createOrganizationSignInFor({
      storageDir,
      env: { THREATLINT_GATEWAY_URL: options.origin || ORIGIN },
      integrations: {
        organizationSignIn: {
          openUrl: async (url, tenant) => {
            opened.push({ url, tenant });
          },
          secretBox: options.secretBox === undefined ? secretBox : options.secretBox,
          fetchImpl: gateway.fetch,
          now: clock,
        },
      },
      log: message => logs.push(message),
    });
    made.push(signIn);
    return signIn;
  };
  t.after(() => Promise.all(made.map(signIn => signIn.close())));
  const signIn = make();
  /** The browser: the person signs in at the last authorize URL, and the redirect comes back. */
  async function browse(person = {}) {
    const { url } = opened.at(-1);
    const callback = auth0.authorize(url, { subject: ALICE, ...person });
    const response = await fetch(callback);
    return { response, callback, text: await response.text() };
  }
  return {
    auth0,
    gateway,
    opened,
    logs,
    signIn,
    make,
    browse,
    storageDir,
    file: path.join(storageDir, FILE),
    advance: ms => {
      time += ms;
    },
    clock,
  };
}

const saved = file => JSON.parse(fs.readFileSync(file, 'utf8'));

async function signedIn(t, options) {
  const context = setup(t, options);
  await context.signIn.start('github');
  await context.browse();
  await context.signIn.settle();
  assert.equal((await context.signIn.status()).state, 'signed_in');
  return context;
}

async function inOrganization(t, options) {
  const context = await signedIn(t, options);
  await context.signIn.chooseOrganization(ACME.organizationId);
  await context.browse();
  await context.signIn.settle();
  return context;
}

/** Every token value the fake services issued, so an answer can be scanned for any of them. */
function issuedTokens({ auth0, gateway }) {
  return [
    ...gateway.sessions.keys(),
    ...gateway.calls.map(call => call.token).filter(Boolean),
    ...auth0.server.tokenRequests.map(form => form.refresh_token || form.code).filter(Boolean),
  ];
}

/** A raw GET to the listener, with any Host header (fetch cannot set one). */
function rawGet(url, host) {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    const request = http.get(
      {
        host: target.hostname,
        port: target.port,
        path: `${target.pathname}${target.search}`,
        headers: { host },
      },
      response => {
        response.resume();
        response.on('end', () => resolve(response.statusCode));
      },
    );
    request.on('error', reject);
  });
}

describe('Feature: signing in through the default browser', () => {
  it('Scenario: Given a provider when sign-in starts then the tenant authorize URL is opened with PKCE S256, a fresh state and nonce, the scope, audience and connection, and a loopback callback', async t => {
    const { signIn, opened, auth0 } = setup(t);
    const status = await signIn.start('github');
    assert.equal(status.state, 'pending');
    assert.equal(opened.length, 1);
    assert.equal(opened[0].tenant, auth0.configuration.domain);
    const url = new URL(opened[0].url);
    assert.equal(url.origin, 'https://tenant.auth0.test');
    assert.equal(url.pathname, '/authorize');
    const params = Object.fromEntries(url.searchParams);
    assert.equal(params.client_id, DESKTOP_CLIENT_ID);
    assert.equal(params.response_type, 'code');
    assert.equal(params.code_challenge_method, 'S256');
    assert.match(params.code_challenge, /^[A-Za-z0-9_-]{43}$/);
    assert.match(params.state, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(params.scope, SCOPE);
    assert.equal(params.audience, auth0.configuration.audience);
    assert.equal(params.connection, 'github');
    assert.match(params.redirect_uri, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);
    assert.match(params.nonce, /^[A-Za-z0-9_-]{43}$/);
    assert.notEqual(params.nonce, params.state);
    assert.equal(params.organization, undefined);
    // sso lets the tenant choose the connection; another start cancels the first flow's listener.
    await signIn.start('sso');
    assert.equal(new URL(opened[1].url).searchParams.get('connection'), null);
    await assert.rejects(fetch(params.redirect_uri), /fetch failed/);
  });

  it('Scenario: Given the person signs in when the browser returns then the code is exchanged with its verifier, the gateway session is kept, and the status and file show no token', async t => {
    const context = await signedIn(t);
    const { auth0, gateway, signIn, file } = context;
    const [exchange] = auth0.server.tokenRequests;
    assert.equal(exchange.grant_type, 'authorization_code');
    assert.match(exchange.code_verifier, /^[A-Za-z0-9_-]{43,128}$/);
    const [established] = gateway.calls.filter(call => call.name === 'session');
    assert.equal(auth0.claimsOf(established.token).azp, DESKTOP_CLIENT_ID);
    assert.equal(established.headers['x-threatlint-company'], undefined);
    const status = await signIn.status();
    assert.deepEqual(
      { ...status, permissions: undefined },
      {
        configured: true,
        state: 'signed_in',
        user: { displayName: 'Alice', email: 'alice@example.test' },
        company: null,
        role: 'administrator',
        permissions: undefined,
        notice: null,
        protection: 'file',
        providers: ['github', 'apple', 'sso'],
      },
    );
    const record = saved(file);
    assert.equal(record.gateway, ORIGIN);
    assert.equal(record.session.provider, 'github');
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    const text = JSON.stringify(status);
    for (const token of issuedTokens(context)) assert.equal(text.includes(token), false);
  });

  it('Scenario: Given a pending sign-in when the listener is asked for another path, another Host, or with the wrong state then it refuses and keeps waiting; the right answer is taken once', async t => {
    const { signIn, opened, auth0, browse } = setup(t);
    await signIn.start('github');
    const params = new URL(opened[0].url).searchParams;
    const callback = new URL(params.get('redirect_uri'));
    const wrongState = new URL(callback);
    wrongState.searchParams.set('state', 'x'.repeat(43));
    wrongState.searchParams.set('code', 'stolen');
    const port = callback.port;
    for (const [url, host, expected] of [
      [`http://127.0.0.1:${port}/other?state=${params.get('state')}`, `127.0.0.1:${port}`, 404],
      [`${callback.href}?state=${params.get('state')}`, `localhost:${port}`, 404],
      [`${callback.href}?state=${params.get('state')}`, `evil.test`, 404],
      [wrongState.href, `127.0.0.1:${port}`, 400],
      [callback.href, `127.0.0.1:${port}`, 400],
    ])
      assert.equal(await rawGet(url, host), expected, `${url} ${host}`);
    assert.equal((await signIn.status()).state, 'pending');
    assert.equal(auth0.server.tokenRequests.length, 0);
    const { response, text, callback: answered } = await browse();
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('content-security-policy'), "default-src 'none'");
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.match(text, /Return to Threatlint/);
    assert.equal(text.includes(new URL(answered).searchParams.get('code')), false);
    await signIn.settle();
    // A replay finds the listener closed.
    await assert.rejects(fetch(answered), /fetch failed/);
    assert.equal(auth0.server.tokenRequests.length, 1);
  });

  it('Scenario: Given a pending sign-in when five minutes pass then it ends with notice timed-out and its listener is closed', async t => {
    const { signIn, opened } = setup(t);
    t.mock.timers.enable({ apis: ['setTimeout'] });
    await signIn.start('apple');
    t.mock.timers.tick(5 * 60_000 - 1);
    assert.equal(signIn.snapshot().state, 'pending');
    t.mock.timers.tick(1);
    const status = signIn.snapshot();
    assert.equal(status.state, 'signed_out');
    assert.equal(status.notice, NOTICES.timedOut);
    t.mock.timers.reset();
    await assert.rejects(
      fetch(new URL(opened[0].url).searchParams.get('redirect_uri')),
      /fetch failed/,
    );
  });

  it('Scenario: Given the person cancels at the identity provider, the code exchange is refused, or its ID token carries another nonce or client, when the browser returns then nothing is kept and the notice says so', async t => {
    for (const [refusal, notice] of [
      ['cancel', NOTICES.cancelled],
      ['exchange', NOTICES.failed],
      ['nonce', NOTICES.failed],
      ['audience', NOTICES.failed],
    ]) {
      const { signIn, auth0, gateway, file, browse } = setup(t);
      await signIn.start('github');
      if (refusal === 'exchange')
        auth0.server.failures.token = () => reply(400, { error: 'invalid_grant' });
      if (refusal === 'nonce' || refusal === 'audience')
        auth0.server.failures.token = form => {
          const { nonce } = auth0.server.authorizations.at(-1);
          const claims = {
            iss: auth0.issuer,
            sub: ALICE,
            aud: refusal === 'audience' ? 'another-client' : DESKTOP_CLIENT_ID,
            exp: Math.floor(Date.now() / 1000) + 3600,
            nonce: refusal === 'nonce' ? `${nonce.slice(1)}x` : nonce,
          };
          const part = value => Buffer.from(JSON.stringify(value)).toString('base64url');
          return reply(200, {
            access_token: auth0.issue({ claims: { azp: form.client_id } }),
            id_token: `${part({ alg: 'RS256' })}.${part(claims)}.signature`,
            token_type: 'Bearer',
            expires_in: 3600,
          });
        };
      await browse({ deny: refusal === 'cancel' });
      await signIn.settle();
      const status = await signIn.status();
      assert.equal(status.state, 'signed_out', refusal);
      assert.equal(status.notice, notice, refusal);
      assert.equal(fs.existsSync(file), false, refusal);
      assert.equal(gateway.sessions.size, 0, refusal);
    }
  });

  it('Scenario: Given the gateway offers no desktop sign-in when the status is read or a sign-in starts then it is off', async t => {
    const { signIn, opened } = setup(t, { gatewayOptions: { desktopClientId: null } });
    const status = await signIn.status();
    assert.equal(status.configured, false);
    assert.equal(status.state, 'off');
    assert.equal(status.protection, null);
    await assert.rejects(signIn.start('github'), { status: 409, code: 'organization_sign_in_off' });
    await assert.rejects(signIn.start('gitlab'), { status: 400, code: 'invalid_provider' });
    assert.deepEqual(opened, []);
  });
});

describe('Feature: choosing an organization', () => {
  it('Scenario: Given a signed-in person when they choose their organization then it signs in with organization=<org_id>, asks the gateway for that company, and ends the personal session', async t => {
    const context = await signedIn(t);
    const { signIn, opened, gateway, auth0 } = context;
    const personal = [...gateway.sessions.keys()];
    const personalRefresh = auth0.server.tokenRequests.length;
    const listed = await signIn.organizations();
    assert.deepEqual(listed.organizations, [ACME]);
    assert.equal((await signIn.chooseOrganization(ACME.organizationId)).state, 'pending');
    const params = new URL(opened.at(-1).url).searchParams;
    assert.equal(params.get('organization'), ACME.organizationId);
    assert.equal(params.get('connection'), null);
    await context.browse();
    await signIn.settle();
    const status = await signIn.status();
    assert.equal(status.state, 'signed_in');
    assert.deepEqual(status.company, { slug: 'acme', name: 'Acme' });
    assert.equal(signIn.active(), true);
    const established = gateway.calls.filter(call => call.name === 'session').at(-1);
    assert.equal(established.headers['x-threatlint-company'], 'acme');
    assert.equal(auth0.claimsOf(established.token).org_id, ACME.organizationId);
    await until(() => !gateway.sessions.has(personal[0]));
    assert.equal(auth0.server.revoked.length, 1);
    assert.equal(auth0.server.tokenRequests.length, personalRefresh + 1);
  });

  it('Scenario: Given an organization the person is not offered or a malformed id when chosen then it is refused before the browser opens', async t => {
    const { signIn, opened } = await signedIn(t);
    const before = opened.length;
    await assert.rejects(signIn.chooseOrganization('org_Other'), { status: 404 });
    await assert.rejects(signIn.chooseOrganization('acme'), { status: 400 });
    assert.equal(opened.length, before);
  });

  it('Scenario: Given a refused organization (access_denied, "is not part of the organization", or the gateway says not a member) when the browser returns then the session ends, the record is cleared, and the notice is organization-denied', async t => {
    for (const refusal of ['access_denied', 'description', 'gateway']) {
      const context = await signedIn(t);
      const { signIn, gateway, auth0, file, browse } = context;
      const personal = [...gateway.sessions.keys()][0];
      await signIn.chooseOrganization(ACME.organizationId);
      // Removed from the organization after choosing it: the gateway refuses the session.
      if (refusal === 'gateway') gateway.members[ACME.organizationId] = [BOB];
      if (refusal === 'access_denied') await browse({ deny: true });
      else if (refusal === 'description')
        await fetch(
          auth0
            .authorize(context.opened.at(-1).url, { deny: true })
            .replace('error=access_denied', 'error=invalid_request') +
            '&error_description=alice+is+not+part+of+the+org_Acme+organization',
        );
      else await browse();
      await signIn.settle();
      const status = await signIn.status();
      assert.equal(status.state, 'signed_out', refusal);
      assert.equal(status.notice, NOTICES.organizationDenied, refusal);
      assert.equal(saved(file).session, null, refusal);
      await until(() => !gateway.sessions.has(personal));
      await until(() => auth0.server.revoked.length >= 1);
    }
  });
});

describe('Feature: the session stays fresh through one renewal at a time', () => {
  it('Scenario: Given a session about to expire and five concurrent callers when asked then one refresh and one gateway exchange run, all get the new token, and the rotated refresh token was saved first', async t => {
    const { signIn, auth0, gateway, advance, file } = await signedIn(t);
    const old = [...gateway.sessions.keys()][0];
    const before = saved(file).session.refreshToken;
    advance(HOUR);
    let savedAtExchange = null;
    gateway.onRequest = (call, name) => {
      if (name === 'session') savedAtExchange = saved(file).session.refreshToken;
    };
    const tokens = await Promise.all(Array.from({ length: 5 }, () => signIn.bearer()));
    assert.equal(new Set(tokens).size, 1);
    assert.notEqual(tokens[0], old);
    const grants = auth0.server.tokenRequests.filter(form => form.grant_type === 'refresh_token');
    assert.equal(grants.length, 1);
    assert.equal(grants[0].refresh_token, before);
    assert.notEqual(savedAtExchange, before);
    assert.equal(saved(file).session.refreshToken, savedAtExchange);
    assert.equal(saved(file).session.sessionToken, tokens[0]);
    await until(() => !gateway.sessions.has(old));
  });

  it('Scenario: Given the gateway refuses the session token when a request is made then it is renewed once and the request retried', async t => {
    const { signIn, gateway } = await inOrganization(t);
    gateway.sessions.clear();
    const answer = await signIn.request('/api/access');
    assert.equal(answer.role, 'administrator');
    const access = gateway.calls.filter(call => call.name === 'access');
    assert.equal(access.length, 2);
    assert.notEqual(access[0].token, access[1].token);
    assert.equal(
      access[1].headers['x-threatlint-profile'],
      gateway.sessions.get(access[1].token).user.id,
    );
  });

  it('Scenario: Given a refresh token that is refused, or none, when a renewal is needed then the state is expired and the name is kept', async t => {
    const { signIn, auth0, advance } = await signedIn(t);
    auth0.server.failures.token = () => reply(400, { error: 'invalid_grant' });
    advance(HOUR);
    await assert.rejects(signIn.bearer(), { code: 'signed_out' });
    const status = await signIn.status();
    assert.equal(status.state, 'expired');
    assert.equal(status.user.displayName, 'Alice');
    assert.equal(status.role, null);
    await assert.rejects(signIn.bearer(), { code: 'signed_out' });
  });

  it('Scenario: Given Auth0 answers 429 when a renewal is needed then it backs off for a minute without asking again, then tries again', async t => {
    const { signIn, auth0, advance } = await signedIn(t);
    auth0.server.failures.token = () => reply(429, { error: 'too_many_requests' });
    advance(HOUR);
    await assert.rejects(signIn.bearer(), { kind: 'rate_limited' });
    const asked = auth0.server.tokenRequests.length;
    await assert.rejects(signIn.bearer(), { kind: 'rate_limited' });
    assert.equal(auth0.server.tokenRequests.length, asked);
    delete auth0.server.failures.token;
    advance(60_000);
    assert.match(await signIn.bearer(), /^[A-Za-z0-9_-]{43}$/);
    assert.equal((await signIn.status()).state, 'signed_in');
  });
});

describe('Feature: a sign-out is never undone by work still in flight', () => {
  it('Scenario: Given a renewal waiting on the gateway, or a sign-in whose tokens are being sealed, when the person signs out then the sign-out stands in memory and on disk, and the new gateway session is ended', async t => {
    for (const [name, held] of [
      [
        'a renewal waiting on the gateway',
        async () => {
          const context = await signedIn(t);
          context.advance(HOUR);
          const exchange = deferred();
          context.gateway.delays.session = exchange.promise;
          const work = context.signIn.bearer().then(
            value => assert.fail(`no token after the sign-out: ${value}`),
            error => assert.equal(error.code, 'signed_out'),
          );
          await until(
            () => context.gateway.calls.filter(call => call.name === 'session').length === 2,
          );
          return { context, work, release: exchange.resolve };
        },
      ],
      [
        'a sign-in whose tokens are being sealed',
        async () => {
          const box = fakeBox();
          const context = setup(t, { secretBox: box });
          await context.signIn.start('github');
          const sealing = deferred();
          box.gate = sealing.promise;
          const work = context.browse();
          await until(() => box.waiting === 1);
          return { context, work, release: sealing.resolve };
        },
      ],
    ]) {
      const { context, work, release } = await held();
      const { signIn, gateway, auth0, file } = context;
      assert.equal((await signIn.signOut()).state, 'signed_out', name);
      assert.equal(saved(file).session, null, name);
      release();
      await work;
      await signIn.settle();
      await until(() => gateway.sessions.size === 0);
      assert.equal(saved(file).session, null, name);
      assert.equal((await signIn.status()).state, 'signed_out', name);
      assert.ok(auth0.server.revoked.length >= 1, name);
    }
  });

  it('Scenario: Given a signed-in person when they sign out then the record leaves this computer, the gateway session ends and the refresh token is revoked', async t => {
    const { signIn, gateway, auth0, file } = await signedIn(t);
    const refresh = saved(file).session.refreshToken;
    const status = await signIn.signOut();
    assert.equal(status.state, 'signed_out');
    assert.equal(status.notice, null);
    assert.equal(saved(file).session, null);
    assert.equal(gateway.sessions.size, 0);
    assert.deepEqual(auth0.server.revoked, [refresh]);
  });
});

describe('Feature: the saved file across restarts, gateways and protection', () => {
  it('Scenario: Given a secretBox when signed in then the file holds only ciphertext, a restart decrypts it, and without the box it is unreadable and never rewritten', async t => {
    const box = fakeBox();
    const context = await signedIn(t, { secretBox: box });
    const { file, make, signIn } = context;
    const text = fs.readFileSync(file, 'utf8');
    for (const token of issuedTokens(context)) assert.equal(text.includes(token), false);
    assert.equal(saved(file).session.protection, 'safeStorage');
    assert.equal((await signIn.status()).protection, 'safeStorage');
    const again = make();
    assert.equal(await again.bearer(), await signIn.bearer());
    const sealed = saved(file).session;
    const plain = make({ secretBox: null });
    const status = await plain.status();
    assert.equal(status.state, 'unreadable');
    assert.equal(status.user, null);
    await assert.rejects(plain.bearer(), { code: 'signed_out' });
    assert.deepEqual(saved(file).session, sealed);
  });

  it('Scenario: Given a saved sign-in of another gateway when the Workbench starts then it is discarded', async t => {
    const { make, file } = await signedIn(t);
    const other = make({ origin: 'https://other.example.test' });
    assert.equal(saved(file).session, null);
    assert.equal(saved(file).gateway, 'https://other.example.test');
    await assert.rejects(other.bearer(), { code: 'signed_out' });
  });
});
