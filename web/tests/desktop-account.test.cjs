'use strict';

/**
 * Specification of the desktop's Threatlint sign-in (web/desktop/account.cjs): Auth0 with PKCE in the
 * system browser, the gateway's own claim rules, a kept sign-in sealed by the keychain, and sign-out.
 * Auth0, the token verifier and the keychain are fakes; nothing here reaches the network.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const {
  ACCOUNT_FILE,
  CALLBACK,
  accountStore,
  adoptLocalData,
  createDesktopAccount,
  desktopConfiguration,
  findAuthCallback,
  profileId,
} = require('../desktop/account.cjs');

const TENANT = 'https://tenant.example.test';
const CLIENT = 'desktop-client';
const SUBJECT = 'github|4242';
const CLAIMS = Object.freeze({
  iss: `${TENANT}/`,
  sub: SUBJECT,
  azp: CLIENT,
  exp: 2_000_000_000,
  scope: 'openid profile email offline_access',
});
const CONFIGURATION = Object.freeze({
  domain: 'tenant.example.test',
  clientId: CLIENT,
  audience: 'https://api.example.test',
  redirectUri: CALLBACK,
  connections: { github: 'github', apple: 'apple' },
  enabledProviders: ['github', 'sso'],
});

function temporary(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-desktop-account-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

/** The fake keychain: "sealing" reverses and marks the text, so a round trip is checkable. */
const secretBox = {
  encrypt: async text => `sealed:${[...text].reverse().join('')}`,
  decrypt: async sealed => [...sealed.slice('sealed:'.length)].reverse().join(''),
};

/** An account wired to a scripted Auth0; requests and opened URLs are recorded. */
function setup(t, { claims = CLAIMS, userinfo = { sub: SUBJECT }, box = secretBox, token } = {}) {
  const userData = temporary(t);
  const calls = { requests: [], opened: [], verified: [] };
  const fetch = async (url, init = {}) => {
    const body =
      init.headers?.['Content-Type'] === 'application/x-www-form-urlencoded'
        ? Object.fromEntries(new URLSearchParams(init.body))
        : init.body && JSON.parse(init.body);
    calls.requests.push({ url, body, headers: init.headers });
    const answer = url.endsWith('/oauth/token')
      ? (token?.(body) ?? { access_token: 'access', refresh_token: 'refresh-1' })
      : url.endsWith('/userinfo')
        ? { name: 'Dev Person', email: 'Dev@Example.test', ...userinfo }
        : {};
    return new Response(JSON.stringify(answer), { status: answer.status || 200 });
  };
  const account = createDesktopAccount({
    configuration: CONFIGURATION,
    userData,
    secretBox: box,
    fetch,
    openExternal: async url => calls.opened.push(new URL(url)),
    apiClient: {
      verifyAccessToken: async ({ accessToken }) => {
        calls.verified.push(accessToken);
        if (claims instanceof Error) throw claims;
        return claims;
      },
    },
  });
  const file = path.join(userData, ACCOUNT_FILE);
  return { account, calls, file };
}

/** Starts a sign-in and answers it in the browser with these callback parameters (state filled in). */
async function signIn(fixture, provider = 'github', answer = { code: 'the-code' }) {
  const result = fixture.account.signIn(provider);
  await new Promise(resolve => setImmediate(resolve));
  const authorize = fixture.calls.opened.at(-1);
  const callback = new URL(CALLBACK);
  for (const [name, value] of Object.entries({
    state: authorize.searchParams.get('state'),
    ...answer,
  }))
    callback.searchParams.set(name, value);
  assert.equal(fixture.account.receiveCallback(callback.toString()), true);
  return { result, authorize };
}

describe('Feature: desktop sign-in configuration', () => {
  it('Scenario: Given command lines when searched then only the auth callback link is found', () => {
    const link = 'threatlint://auth/callback?code=a&state=b';
    for (const [argv, expected] of [
      [['threatlint', link], link],
      [['threatlint', 'threatlint://setup?c=abcdefgh'], null],
      [['threatlint', 'threatlint://auth/callback'], null],
      [['threatlint', 'https://evil.test/?threatlint://auth/callback?code=a'], null],
      [['threatlint', `${link} --inject`], null],
      [[], null],
    ])
      assert.equal(findAuthCallback(argv), expected, argv.join(' '));
  });

  it('Scenario: Given the web app settings when the desktop reads them then anonymous is never offered', () => {
    for (const [env, providers] of [
      [{}, ['github']],
      [{ AUTH0_ENABLED_PROVIDERS: 'github,anonymous,sso' }, ['github', 'sso']],
      [{ AUTH0_ENABLED_PROVIDERS: 'anonymous' }, ['github']],
    ]) {
      const configuration = desktopConfiguration(env);
      assert.deepEqual(configuration.enabledProviders, providers, JSON.stringify(env));
      assert.equal(configuration.redirectUri, CALLBACK);
    }
  });

  it('Scenario: Given AUTH0_DESKTOP_CLIENT_ID when set then the desktop uses that client, else the web one', () => {
    assert.equal(
      desktopConfiguration({ AUTH0_DESKTOP_CLIENT_ID: 'native123' }).clientId,
      'native123',
    );
    assert.equal(desktopConfiguration({ AUTH0_CLIENT_ID: 'web456' }).clientId, 'web456');
  });
});

describe('Feature: desktop sign-in through the system browser', () => {
  it('Scenario: Given GitHub when signing in then the browser gets a PKCE request and the code is exchanged with its verifier', async t => {
    const fixture = setup(t);
    const { result, authorize } = await signIn(fixture);
    const user = await result;
    const parameters = Object.fromEntries(authorize.searchParams);
    assert.equal(authorize.origin + authorize.pathname, `${TENANT}/authorize`);
    assert.equal(parameters.client_id, CLIENT);
    assert.equal(parameters.redirect_uri, CALLBACK);
    assert.equal(parameters.audience, CONFIGURATION.audience);
    assert.equal(parameters.connection, 'github');
    assert.equal(parameters.code_challenge_method, 'S256');
    assert.equal(parameters.scope, 'openid profile email offline_access');
    const exchange = fixture.calls.requests.find(request => request.url.endsWith('/oauth/token'));
    assert.equal(exchange.body.grant_type, 'authorization_code');
    assert.equal(exchange.body.code, 'the-code');
    assert.equal(
      crypto.createHash('sha256').update(exchange.body.code_verifier).digest('base64url'),
      parameters.code_challenge,
    );
    assert.deepEqual(user, {
      id: profileId(`${TENANT}/`, SUBJECT),
      email: 'dev@example.test',
      displayName: 'Dev Person',
    });
    assert.deepEqual(fixture.account.user, user);
    assert.deepEqual(fixture.calls.verified, ['access']);
  });

  it('Scenario: Given company SSO when signing in then no connection is named', async t => {
    const fixture = setup(t);
    const { result, authorize } = await signIn(fixture, 'sso');
    await result;
    assert.equal(authorize.searchParams.has('connection'), false);
  });

  it('Scenario: Given a provider the deployment does not offer when chosen then nothing opens', async t => {
    const fixture = setup(t);
    for (const provider of ['apple', 'anonymous'])
      await assert.rejects(fixture.account.signIn(provider), /not configured/);
    assert.deepEqual(fixture.calls.opened, []);
  });

  it('Scenario: Given a callback with another state when it arrives then it is ignored and the sign-in still waits', async t => {
    const fixture = setup(t);
    const result = fixture.account.signIn('github');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(fixture.account.receiveCallback(`${CALLBACK}?code=stolen&state=forged`), false);
    const state = fixture.calls.opened[0].searchParams.get('state');
    assert.equal(fixture.account.receiveCallback(`${CALLBACK}?code=ok&state=${state}`), true);
    await result;
    const exchange = fixture.calls.requests.find(request => request.url.endsWith('/oauth/token'));
    assert.equal(exchange.body.code, 'ok');
  });

  it('Scenario: Given the provider refuses when the callback carries an error then the reason is shown', async t => {
    const fixture = setup(t);
    const { result } = await signIn(fixture, 'github', {
      error: 'access_denied',
      error_description: 'Not allowed\nhere',
    });
    await assert.rejects(result, error => error.signIn && error.message === 'Not allowed here');
  });

  it('Scenario: Given the wait is cancelled or the browser cannot open then the sign-in ends', async t => {
    const fixture = setup(t);
    const result = fixture.account.signIn('github');
    await new Promise(resolve => setImmediate(resolve));
    fixture.account.cancel();
    await assert.rejects(result, error => error.cancelled === true);
    const broken = createDesktopAccount({
      configuration: CONFIGURATION,
      userData: temporary(t),
      openExternal: async () => {
        throw new Error('no browser');
      },
      apiClient: { verifyAccessToken: async () => CLAIMS },
      fetch: async () => assert.fail('nothing is requested'),
    });
    await assert.rejects(broken.signIn('github'), /could not open your browser/);
    assert.equal(broken.receiveCallback(`${CALLBACK}?code=a&state=b`), false);
  });

  it('Scenario: Given a token the gateway would refuse when verified then the sign-in is refused and nothing is kept', async t => {
    for (const [name, options] of [
      ['an unverifiable token', { claims: new Error('bad signature') }],
      ['another client', { claims: { ...CLAIMS, azp: 'other-client' } }],
      ['another tenant', { claims: { ...CLAIMS, iss: 'https://evil.test/' } }],
      ['an anonymous subject', { claims: { ...CLAIMS, sub: 'anonymous|x' } }],
      ['a password-database subject', { claims: { ...CLAIMS, sub: 'auth0|1' } }],
      ['no openid scope', { claims: { ...CLAIMS, scope: 'profile' } }],
      ['a different /userinfo subject', { userinfo: { sub: 'github|9999' } }],
      ['no access token', { token: () => ({ error: 'invalid_grant', status: 400 }) }],
    ]) {
      const fixture = setup(t, options);
      const { result } = await signIn(fixture);
      await assert.rejects(result, error => error.signIn === true, name);
      assert.equal(fs.existsSync(fixture.file), false, name);
      assert.equal(fixture.account.user, null, name);
    }
  });
});

describe('Feature: the kept desktop sign-in', () => {
  it('Scenario: Given a keychain when signed in then only the sealed refresh token is kept, and the next launch resumes with it', async t => {
    const fixture = setup(t);
    await (
      await signIn(fixture)
    ).result;
    const kept = fs.readFileSync(fixture.file, 'utf8');
    assert.doesNotMatch(kept, /refresh-1|access/);
    const next = setup(t, {
      token: () => ({ access_token: 'access-2', refresh_token: 'refresh-2' }),
    });
    fs.mkdirSync(path.dirname(next.file), { recursive: true });
    fs.writeFileSync(next.file, kept);
    const user = await next.account.resume();
    assert.equal(user.id, profileId(`${TENANT}/`, SUBJECT));
    const refresh = next.calls.requests.find(request => request.url.endsWith('/oauth/token'));
    assert.deepEqual(
      { grant: refresh.body.grant_type, token: refresh.body.refresh_token },
      { grant: 'refresh_token', token: 'refresh-1' },
    );
    // The rotated refresh token replaces the old one.
    const sealed = JSON.parse(fs.readFileSync(next.file, 'utf8')).sealed;
    assert.equal(JSON.parse(await secretBox.decrypt(sealed)).refreshToken, 'refresh-2');
  });

  it('Scenario: Given a kept sign-in Auth0 no longer accepts when resumed then it is forgotten and sign-in is asked', async t => {
    const first = setup(t);
    await (
      await signIn(first)
    ).result;
    const next = setup(t, { claims: { ...CLAIMS, azp: 'other-client' } });
    fs.mkdirSync(path.dirname(next.file), { recursive: true });
    fs.copyFileSync(first.file, next.file);
    assert.equal(await next.account.resume(), null);
    assert.equal(fs.existsSync(next.file), false);
  });

  it('Scenario: Given no keychain when signed in then nothing is kept and every launch signs in', async t => {
    const fixture = setup(t, { box: null });
    await (
      await signIn(fixture)
    ).result;
    assert.equal(fs.existsSync(fixture.file), false);
    assert.equal(await fixture.account.resume(), null);
  });

  it('Scenario: Given a signed-in account when it signs out then the kept sign-in is gone, its refresh token revoked and the Auth0 session ended', async t => {
    const fixture = setup(t);
    await (
      await signIn(fixture)
    ).result;
    await fixture.account.signOut();
    assert.equal(fs.existsSync(fixture.file), false);
    assert.equal(fixture.account.user, null);
    const revoke = fixture.calls.requests.find(request => request.url.endsWith('/oauth/revoke'));
    assert.deepEqual(revoke.body, { client_id: CLIENT, token: 'refresh-1' });
    const logout = fixture.calls.opened.at(-1);
    assert.equal(logout.origin + logout.pathname, `${TENANT}/v2/logout`);
    assert.equal(logout.searchParams.get('client_id'), CLIENT);
  });
});

describe('Feature: the first account receives the local data from before sign-in', () => {
  const first = 'a'.repeat(32);
  const second = 'b'.repeat(32);
  function legacyData(t) {
    const userData = temporary(t);
    const legacy = path.join(userData, 'workbench');
    fs.mkdirSync(path.join(legacy, 'reports'), { recursive: true });
    fs.writeFileSync(path.join(legacy, 'reports', 'r1.json'), '{"title":"old report"}');
    fs.writeFileSync(path.join(legacy, 'ui-preferences.json'), '{"experience":"advanced"}');
    return { userData, legacy };
  }
  const files = directory =>
    fs
      .readdirSync(directory, { recursive: true })
      .map(file => file.split(path.sep).join('/'))
      .sort();

  it('Scenario: Given local data when the first account signs in then it gets a full copy and the original stays', async t => {
    const { userData, legacy } = legacyData(t);
    assert.equal(await adoptLocalData(userData, first), true);
    const store = accountStore(userData, first);
    assert.deepEqual(files(store), files(legacy));
    assert.equal(
      fs.readFileSync(path.join(store, 'reports', 'r1.json'), 'utf8'),
      '{"title":"old report"}',
    );
    assert.deepEqual(files(legacy), ['reports', 'reports/r1.json', 'ui-preferences.json']);
    const marker = JSON.parse(
      fs.readFileSync(path.join(userData, 'accounts', 'local-data.json'), 'utf8'),
    );
    assert.equal(marker.account, first);
  });

  it('Scenario: Given the copy was made when any account signs in later then nothing is copied again', async t => {
    const { userData } = legacyData(t);
    await adoptLocalData(userData, first);
    for (const id of [first, second]) assert.equal(await adoptLocalData(userData, id), false, id);
    assert.equal(fs.existsSync(accountStore(userData, second)), false);
  });

  it('Scenario: Given no local data, or an account that already has a store, then nothing is copied or overwritten', async t => {
    const empty = temporary(t);
    assert.equal(await adoptLocalData(empty, first), false);
    assert.equal(fs.existsSync(path.join(empty, 'accounts', 'local-data.json')), false);
    const { userData } = legacyData(t);
    const store = accountStore(userData, first);
    fs.mkdirSync(store, { recursive: true });
    fs.writeFileSync(path.join(store, 'mine.json'), 'kept');
    assert.equal(await adoptLocalData(userData, first), false);
    assert.deepEqual(files(store), ['mine.json']);
  });

  it('Scenario: Given the copy fails when it runs then no half-copied store or marker is left', async t => {
    const { userData } = legacyData(t);
    // A file where the accounts folder should be makes the copy fail.
    fs.writeFileSync(path.join(userData, 'accounts'), 'not a folder');
    await assert.rejects(adoptLocalData(userData, first));
    assert.equal(fs.statSync(path.join(userData, 'accounts')).isFile(), true);
    assert.deepEqual(fs.readdirSync(userData).sort(), ['accounts', 'workbench']);
  });
});
