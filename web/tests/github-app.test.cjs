'use strict';
/** GitHub App source: RS256 JWT, installation-token cache, settings routes, and Sources → GitHub. No real IDs, keys, or HTTP. */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.THREATLINT_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));
for (const name of [
  'THREATLINT_GITHUB_APP_ID',
  'THREATLINT_GITHUB_APP_INSTALLATION_ID',
  'THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE',
  'THREATLINT_GITHUB_API_URL',
])
  delete process.env[name];
const {
  createGitHubApp,
  appJwt,
  configPath,
  installationFor,
  clearInstallationTokens,
} = require('../lib/github-app.cjs');
const { createWorkbench } = require('../server.js');

const APP_ID = '1000001',
  INSTALLATION_ID = '2000002';
const TOKEN = `ghs_${'T'.repeat(36)}`;
const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-app-key-'));
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KEY_FILE = path.join(keyDir, 'throwaway-app.pem');
const PEM = privateKey.export({ type: 'pkcs1', format: 'pem' });
fs.writeFileSync(KEY_FILE, PEM, { mode: 0o600 });
const CONFIG = {
  appId: APP_ID,
  installationId: INSTALLATION_ID,
  privateKeyFile: KEY_FILE,
  apiUrl: 'https://api.github.com',
};
const decode = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

function fakeGitHub({ expiresAt = '2099-01-01T00:00:00Z', tokens = [TOKEN] } = {}) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith('/access_tokens'))
      return {
        ok: true,
        status: 201,
        json: async () => ({
          token: tokens.length > 1 ? tokens.shift() : tokens[0],
          expires_at: expiresAt,
        }),
      };
    if (url.includes('/installation/repositories'))
      return {
        ok: true,
        status: 200,
        json: async () => ({ total_count: 3, repositories: [{ owner: { login: 'example-org' } }] }),
      };
    return { ok: false, status: 404, json: async () => ({}) };
  };
  return { fetch, calls };
}

describe('GitHub App JWT and tokens', () => {
  it('signs using a session-only Parameter Store PEM without persisting or returning it', async () => {
    process.env.THREATLINT_GITHUB_APP_PRIVATE_KEY = PEM;
    try {
      const [header, payload, signature] = appJwt({
        ...CONFIG,
        privateKeyFile: '',
        privateKeyEnvironment: true,
      }).split('.');
      assert.ok(
        crypto.verify(
          'RSA-SHA256',
          Buffer.from(`${header}.${payload}`),
          publicKey,
          Buffer.from(signature, 'base64url'),
        ),
      );
      const app = createGitHubApp({ fetch: fakeGitHub().fetch });
      assert.equal(
        (
          await app.installationToken({
            ...CONFIG,
            privateKeyFile: '',
            privateKeyEnvironment: true,
          })
        ).token,
        TOKEN,
      );
      assert.equal(JSON.stringify(app.publicStatus()).includes(PEM), false);
    } finally {
      delete process.env.THREATLINT_GITHUB_APP_PRIVATE_KEY;
    }
  });
  it('signs an RS256 JWT with iat backdated 60 s, exp within 10 minutes, and iss = App ID', () => {
    const now = 1_700_000_000_000;
    const [header, payload, signature] = appJwt(CONFIG, now).split('.');
    assert.deepEqual(decode(header), { alg: 'RS256', typ: 'JWT' });
    const claims = decode(payload);
    assert.equal(claims.iss, APP_ID);
    assert.equal(claims.iat, now / 1000 - 60);
    assert.ok(claims.exp > now / 1000 && claims.exp <= now / 1000 + 600);
    assert.ok(
      crypto.verify(
        'RSA-SHA256',
        Buffer.from(`${header}.${payload}`),
        publicKey,
        Buffer.from(signature, 'base64url'),
      ),
    );
  });

  it('exchanges the JWT for an installation token, caches it, and refreshes five minutes before expiry', async () => {
    const expires = Date.parse('2030-01-01T01:00:00Z');
    const github = fakeGitHub({
      expiresAt: '2030-01-01T01:00:00Z',
      tokens: [`ghs_first${'a'.repeat(30)}`, `ghs_second${'b'.repeat(30)}`],
    });
    let clock = expires - 3_600_000;
    const app = createGitHubApp({ fetch: github.fetch, now: () => clock });
    const first = (await app.installationToken(CONFIG)).token;
    clock = expires - 301_000;
    assert.equal((await app.installationToken(CONFIG)).token, first);
    assert.equal(github.calls.length, 1);
    assert.equal(
      github.calls[0].url,
      `https://api.github.com/app/installations/${INSTALLATION_ID}/access_tokens`,
    );
    assert.equal(github.calls[0].init.method, 'POST');
    assert.equal(github.calls[0].init.redirect, 'error', 'redirects are refused');
    assert.match(github.calls[0].init.headers.Authorization, /^Bearer ey/);
    clock = expires - 299_000;
    assert.notEqual((await app.installationToken(CONFIG)).token, first);
    assert.equal(github.calls.length, 2);
  });

  it('refuses a non-HTTPS API URL and reports rejected credentials without values', async () => {
    const app = createGitHubApp({
      fetch: async () => ({ ok: false, status: 401, json: async () => ({}) }),
    });
    await assert.rejects(
      app.installationToken({ ...CONFIG, apiUrl: 'http://api.github.com' }),
      /HTTPS API URL/,
    );
    await assert.rejects(
      app.installationToken(CONFIG),
      error =>
        /HTTP 401/.test(error.message) &&
        !error.message.includes(APP_ID) &&
        !error.message.includes(KEY_FILE),
    );
  });
});

describe('Feature: GitHub App API URLs follow the GitHub host rule and custom hosts are pinned', () => {
  const ENDPOINTS = JSON.parse(
    fs.readFileSync(
      path.join(__dirname, '..', '..', 'tests', 'fixtures', 'github-endpoints.json'),
      'utf8',
    ),
  );
  const ROW = { appId: APP_ID, installationId: INSTALLATION_ID, baseUrl: '', privateKey: PEM };

  it('Scenario: Given every refused API URL of the shared fixture, when a token is minted, then it is refused before any request', async () => {
    const github = fakeGitHub();
    const app = createGitHubApp({ fetch: github.fetch });
    // Saved values are trimmed and a blank one means github.com, so those cases do not apply here.
    const refused = ENDPOINTS.cases.filter(
      item => item.expected === null && item.input && item.input === item.input.trim(),
    );
    for (const { input } of refused)
      await assert.rejects(
        app.installationToken({ ...CONFIG, apiUrl: input }),
        /Configure a valid GitHub HTTPS API URL/,
        input,
      );
    assert.deepEqual(github.calls, []);
  });

  it('Scenario: Given a saved connection whose PEM is a string, when its token is minted twice and then cleared, then it signs without a key file, caches, and mints again', async () => {
    const github = fakeGitHub({ tokens: [`ghs_one${'a'.repeat(30)}`, `ghs_two${'b'.repeat(30)}`] });
    const first = await installationFor(ROW, { fetchImpl: github.fetch });
    assert.equal(first.token, `ghs_one${'a'.repeat(30)}`);
    assert.equal((await installationFor(ROW, { fetchImpl: github.fetch })).token, first.token);
    assert.equal(github.calls.length, 1);
    const [, payload, signature] = github.calls[0].init.headers.Authorization.slice(7).split('.');
    const [header] = github.calls[0].init.headers.Authorization.slice(7).split('.');
    assert.equal(decode(payload).iss, APP_ID);
    assert.ok(
      crypto.verify(
        'RSA-SHA256',
        Buffer.from(`${header}.${payload}`),
        publicKey,
        Buffer.from(signature, 'base64url'),
      ),
    );
    clearInstallationTokens(ROW);
    assert.equal(
      (await installationFor(ROW, { fetchImpl: github.fetch })).token,
      `ghs_two${'b'.repeat(30)}`,
    );
    await assert.rejects(
      installationFor({ ...ROW, privateKey: '' }, { fetchImpl: github.fetch }),
      /private key/,
    );
  });

  for (const [address, allowPrivate, outcome] of [
    ['140.82.112.4', false, 'allowed'],
    ['10.0.0.5', true, 'allowed'],
    ['10.0.0.5', false, 'private'],
    ['127.0.0.1', true, 'refused'],
    ['169.254.169.254', true, 'refused'],
  ])
    it(`Scenario: Given a GitHub Enterprise Server App resolving to ${address} with private networks ${allowPrivate ? 'allowed' : 'refused'}, when a token is minted, then it is ${outcome}`, async () => {
      const github = fakeGitHub();
      const lookups = [];
      const lookup = async host => {
        lookups.push({ host, fetched: github.calls.length });
        return [{ address, family: 4 }];
      };
      const app = createGitHubApp({ fetch: github.fetch, lookup, allowPrivate });
      const minting = app.installationToken({
        ...CONFIG,
        apiUrl: 'https://github.example.com/api/v3',
      });
      if (outcome === 'allowed') {
        assert.equal((await minting).token, TOKEN);
        assert.equal(
          github.calls[0].url.startsWith('https://github.example.com/api/v3/app/'),
          true,
        );
      } else {
        await assert.rejects(minting, error =>
          outcome === 'private'
            ? error.status === 400 && /private network/.test(error.message)
            : error.status === 502,
        );
        assert.deepEqual(github.calls, []);
      }
      assert.deepEqual(lookups, [{ host: 'github.example.com', fetched: 0 }]);
    });

  it('Scenario: Given a github.com or GHE.com App, when a token is minted, then no name is looked up', async () => {
    for (const apiUrl of ['https://api.github.com', 'https://api.sample.ghe.com']) {
      const github = fakeGitHub();
      const lookup = async () => assert.fail('looked up a fixed GitHub host');
      await createGitHubApp({ fetch: github.fetch, lookup }).installationToken({
        ...CONFIG,
        apiUrl,
      });
      assert.equal(new URL(github.calls[0].url).origin, apiUrl);
    }
  });
});

describe('Workbench GitHub App settings and Sources', () => {
  let checkoutAttempts = 0,
    rejectedCheckouts = 0;
  const checkoutDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-checkout-fixture-'));
  let wb, base;
  const github = fakeGitHub();
  const connected = [];
  before(async () => {
    const threatlintCli = async args => {
      if (args.join(' ') === 'ado status --json')
        return { code: 0, stdout: 'No Azure DevOps PAT configured.\n', stderr: '' };
      throw new Error(`unexpected ${args.join(' ')}`);
    };
    const scm = {
      list: () =>
        connected
          .filter(item => !item.closed)
          .map(({ id }) => ({
            id,
            provider: 'github',
            account: 'example-org',
            label: 'GitHub · example-org',
            host: 'github.com',
          })),
      connect: async input => {
        const item = { ...input, id: `00000000-0000-4000-8000-00000000000${connected.length}` };
        connected.push(item);
        return { id: item.id };
      },
      refreshCredential: async (id, { token }) => {
        const item = connected.find(entry => entry.id === id && !entry.closed);
        assert.ok(item);
        item.token = token;
        return { id };
      },
      checkout: async () => {
        checkoutAttempts++;
        if (rejectedCheckouts-- > 0)
          throw Object.assign(new Error('Synthetic revoked installation token'), {
            code: 'SCM_AUTHORIZATION_FAILED',
          });
        return { repoPath: checkoutDirectory };
      },
      disconnect: id => {
        const item = connected.find(entry => entry.id === id);
        if (item) item.closed = true;
        return !!item;
      },
    };
    wb = createWorkbench({
      storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'tl-')),
      integrations: { threatlintCli, fetchImpl: github.fetch },
      sourceManagers: scm,
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${wb.server.address().port}`;
  });
  after(() => wb.close());
  const call = async (method, route, body) => {
    const response = await fetch(`${base}${route}`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: response.status, text: await response.text() };
  };
  const assertNoSecrets = text => {
    for (const secret of [
      TOKEN,
      KEY_FILE,
      APP_ID,
      INSTALLATION_ID,
      'PRIVATE KEY',
      PEM.split('\n')[1],
    ])
      assert.ok(!text.includes(secret), `response leaks ${secret.slice(0, 12)}`);
    assert.ok(!/eyJ[\w-]+\.[\w-]+\.[\w-]+/.test(text), 'no JWT in a response');
  };

  it('starts unconfigured', async () => {
    const { status, text } = await call('GET', '/api/github/settings');
    assert.equal(status, 200);
    assert.equal(JSON.parse(text).configured, false);
  });

  it('rejects a missing key file and an http API URL', async () => {
    assert.equal(
      (
        await call('POST', '/api/github/settings', {
          appId: APP_ID,
          installationId: INSTALLATION_ID,
          privateKeyFile: path.join(keyDir, 'missing.pem'),
        })
      ).status,
      400,
    );
    assert.equal(
      (await call('POST', '/api/github/settings', { ...CONFIG, apiUrl: 'http://api.github.com' }))
        .status,
      400,
    );
    assert.ok(!fs.existsSync(configPath()));
  });

  it('validates by minting a token, saves only the key path (0600), and never returns the key or token', async () => {
    const saved = await call('POST', '/api/github/settings', CONFIG);
    assert.equal(saved.status, 200, saved.text);
    const body = JSON.parse(saved.text);
    assert.equal(body.configured, true);
    assert.equal(body.repositories, 3);
    assertNoSecrets(saved.text);
    const file = fs.readFileSync(configPath(), 'utf8');
    assert.deepEqual(JSON.parse(file), CONFIG);
    assert.ok(!file.includes('PRIVATE KEY'));
    if (process.platform !== 'win32') assert.equal(fs.statSync(configPath()).mode & 0o777, 0o600);
    assert.ok(
      github.calls.some(
        entry =>
          entry.url.endsWith('/installation/repositories?per_page=1') &&
          entry.init.headers.Authorization === `Bearer ${TOKEN}`,
      ),
    );
    assertNoSecrets((await call('GET', '/api/github/settings')).text);
  });

  it('connects Sources → GitHub with an installation token that never reaches the browser', async () => {
    const first = await call('GET', '/api/scm/connections');
    const second = await call('GET', '/api/scm/connections');
    assert.equal(
      connected.filter(item => !item.closed).length,
      1,
      'connected once while the token is fresh',
    );
    assert.equal(connected[0].provider, 'github');
    assert.equal(connected[0].token, TOKEN);
    const [item] = JSON.parse(second.text);
    assert.equal(item.label, 'GitHub App · example-org');
    assertNoSecrets(first.text + second.text);
  });

  it('blocks an issuer that returns expired App credentials before checkout without losing the selected session', async t => {
    const previous = connected.find(item => !item.closed).id;
    t.mock.method(Date, 'now', () => Date.parse('2099-01-01T00:00:01Z'));
    const result = await call('POST', '/api/scm/checkout', {
      connectionId: previous,
      repositoryId: 'not-fetched',
      branch: 'main',
    });
    // The synthetic token issuer still returns an expired token: it must never reach checkout.
    assert.equal(result.status, 503, result.text);
    assert.equal(JSON.parse(result.text).code, 'SCM_SAVED_CREDENTIAL_UNAVAILABLE');
    assertNoSecrets(result.text);
  });

  it('automatically refreshes a revoked token and retries the same checkout only once without reselection', async () => {
    const previous = connected.find(item => !item.closed).id;
    rejectedCheckouts = 1;
    const result = await call('POST', '/api/scm/checkout', {
      connectionId: previous,
      repositoryId: 'selected-repository',
      branch: 'main',
    });
    assert.equal(result.status, 201, result.text);
    assert.equal(checkoutAttempts, 2);
    assert.equal(connected.find(item => !item.closed).id, previous);
    assertNoSecrets(result.text);
    rejectedCheckouts = 2;
    const denied = await call('POST', '/api/scm/checkout', {
      connectionId: previous,
      repositoryId: 'selected-repository',
      branch: 'main',
    });
    assert.equal(denied.status, 400, denied.text);
    assert.equal(checkoutAttempts, 4, 'a denied retry must not loop');
  });

  it('explicit reconnect mints a new token while retaining the session and saved App configuration', async () => {
    const before = github.calls.filter(item => item.url.endsWith('/access_tokens')).length;
    const previous = connected.find(item => !item.closed).id;
    const result = await call('POST', '/api/scm/reconnect', { provider: 'github' });
    assert.equal(result.status, 200, result.text);
    const app = JSON.parse(result.text).find(item => item.source === 'GitHub App');
    assert.equal(app.connected, true);
    assert.equal(app.id, previous);
    assert.equal(
      github.calls.filter(item => item.url.endsWith('/access_tokens')).length,
      before + 1,
    );
    assert.equal(JSON.parse((await call('GET', '/api/github/settings')).text).configured, true);
    assertNoSecrets(result.text);
    assert.equal(
      (await call('POST', '/api/scm/reconnect', { provider: 'azure-devops' })).status,
      400,
    );
  });

  it('removes the settings and the App connection', async () => {
    const removed = await call('DELETE', '/api/github/settings');
    assert.equal(JSON.parse(removed.text).configured, false);
    assert.ok(!fs.existsSync(configPath()));
    assert.ok(fs.existsSync(KEY_FILE), 'the key file is left in place');
    assert.equal(connected.filter(item => !item.closed).length, 0);
  });
});
