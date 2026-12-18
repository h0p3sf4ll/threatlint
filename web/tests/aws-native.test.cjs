'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createAwsLogin, SETUP_PARAMETER_KEYS } = require('../lib/aws-login.cjs');
const aws = require('../lib/aws-sso.cjs');
const { parseSetupCode } = require('../lib/org-config.cjs');

const ORG = {
  THREATLINT_AWS_START_URL: 'https://acme.awsapps.com/start',
  THREATLINT_AWS_SSO_REGION: 'us-east-1',
  THREATLINT_AWS_ACCOUNT_ID: '123456789012',
  THREATLINT_AWS_ROLE: 'AppSec',
  THREATLINT_AWS_PARAMETER_PREFIX: '/threatlint',
  THREATLINT_AWS_REGION: 'us-west-2',
};

function fixture(t, sso) {
  const saved = {};
  for (const [key, value] of Object.entries(ORG)) {
    saved[key] = process.env[key];
    process.env[key] = value;
  }
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-native-'));
  const home = process.env.THREATLINT_HOME;
  process.env.THREATLINT_HOME = directory;
  const env = {};
  const opened = [];
  const cliReads = [];
  const manager = createAwsLogin({
    env,
    sso,
    openUrl: url => opened.push(url),
    readParameters: async (names, options) => {
      cliReads.push([names, options]);
      return { [names[0]]: 'cli-synthetic' };
    },
  });
  t.after(() => {
    manager.close();
    for (const [key, value] of Object.entries(saved))
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    if (home === undefined) delete process.env.THREATLINT_HOME;
    else process.env.THREATLINT_HOME = home;
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return { env, manager, opened, cliReads, directory };
}

const until = async fn => {
  for (let i = 0; i < 100; i++) {
    const view = await fn();
    if (['ready', 'failed', 'cancelled'].includes(view.state)) return view;
    await new Promise(resolve => setTimeout(resolve, 5));
  }
  throw new Error('timed out');
};

function fakeSso(overrides = {}) {
  const calls = [];
  return {
    calls,
    async signIn(config, { onVerification }) {
      calls.push(['signIn', config.startUrl]);
      onVerification({ url: 'https://device.sso.us-east-1.amazonaws.com/?user_code=ABCD-EFGH' });
      return { accessToken: 'token', expiresAt: Date.now() + 3600_000 };
    },
    async chooseRole(config) {
      return { accountId: config.accountId, role: config.role };
    },
    async roleCredentials() {
      return {
        accessKeyId: 'k',
        secretAccessKey: 's',
        sessionToken: 't',
        expiration: new Date(Date.now() + 3600_000),
      };
    },
    async readParameters(names, { credentials, region }) {
      calls.push(['read', names, region, credentials.accessKeyId]);
      return Object.fromEntries(
        names.filter(n => n === '/threatlint/OPENAI_API_KEY').map(n => [n, 'sk-synthetic']),
      );
    },
    ...overrides,
  };
}

test('one click signs in, opens the browser, and a connect reference reads with that session', async t => {
  const sso = fakeSso();
  const f = fixture(t, sso);
  const status = await f.manager.profiles();
  assert.equal(status.managed, true);
  assert.equal(status.signedIn, false);
  assert.equal(status.cliAvailable, true);
  await f.manager.login({});
  const view = await until(() => f.manager.view());
  assert.equal(view.state, 'ready');
  assert.equal(view.signedIn, true);
  assert.deepEqual(f.opened, ['https://device.sso.us-east-1.amazonaws.com/?user_code=ABCD-EFGH']);
  const values = await f.manager.readParameters(['/threatlint/OPENAI_API_KEY'], {});
  assert.deepEqual(values, { '/threatlint/OPENAI_API_KEY': 'sk-synthetic' });
  assert.deepEqual(sso.calls.at(-1), ['read', ['/threatlint/OPENAI_API_KEY'], 'us-west-2', 'k']);
  // Nothing is loaded into the environment, and no view carries a secret.
  assert.deepEqual(f.env, {});
  assert.equal(JSON.stringify(f.manager.view()).includes('sk-synthetic'), false);
  assert.deepEqual(f.cliReads, []);
});

test('reading without signing in asks for sign-in and never reads', async t => {
  const sso = fakeSso();
  const f = fixture(t, sso);
  await assert.rejects(
    () => f.manager.readParameters(['/threatlint/OPENAI_API_KEY'], {}),
    /Sign in/,
  );
  assert.equal(sso.calls.length, 0);
  assert.deepEqual(f.cliReads, []);
});

test('a reference that names its own AWS profile reads with the AWS CLI', async t => {
  const sso = fakeSso();
  const f = fixture(t, sso);
  const values = await f.manager.readParameters(['/team/token'], { profile: 'fixture' });
  assert.deepEqual(values, { '/team/token': 'cli-synthetic' });
  assert.deepEqual(f.cliReads, [[['/team/token'], { profile: 'fixture' }]]);
  assert.equal(sso.calls.length, 0);
});

test('a sign-in that needs an administrator explains it', async t => {
  const { HttpError } = require('../lib/http.cjs');
  const f = fixture(
    t,
    fakeSso({
      async chooseRole() {
        throw new HttpError('Ask your administrator for the Threatlint setup code.', 412);
      },
    }),
  );
  await f.manager.login({});
  const view = await until(() => f.manager.view());
  assert.equal(view.state, 'failed');
  assert.match(view.message, /administrator/);
});

test('cancelling stops sign-in', async t => {
  const f = fixture(
    t,
    fakeSso({
      signIn: (_c, { signal }) =>
        new Promise((_, reject) => signal.addEventListener('abort', () => reject(new Error('x')))),
    }),
  );
  await f.manager.login({});
  f.manager.cancel();
  const view = await until(() => f.manager.view());
  assert.equal(view.state, 'cancelled');
});

test('setup code saves only validated, secret-free settings', async t => {
  const f = fixture(t, fakeSso());
  const code = Buffer.from(
    JSON.stringify({
      awsStartUrl: 'https://other.awsapps.com/start',
      awsSsoRegion: 'eu-west-1',
      parameters: { OPENAI_API_KEY: '/team/openai' },
    }),
  ).toString('base64url');
  const saved = parseSetupCode('threatlint://setup?c=' + code, SETUP_PARAMETER_KEYS);
  assert.equal(saved.parameters.OPENAI_API_KEY, '/team/openai');
  for (const bad of [
    { awsStartUrl: 'http://x.awsapps.com/start', awsSsoRegion: 'us-east-1' },
    { awsStartUrl: 'https://evil.example/start', awsSsoRegion: 'us-east-1' },
    {
      awsStartUrl: 'https://a.awsapps.com/start',
      awsSsoRegion: 'us-east-1',
      extra: 1,
      parameters: { PATH: '/x' },
    },
    { awsSsoRegion: 'us-east-1' },
  ])
    assert.throws(() =>
      parseSetupCode(Buffer.from(JSON.stringify(bad)).toString('base64url'), ['OPENAI_API_KEY']),
    );
  assert.throws(() => parseSetupCode('not base64 json'));
  const view = f.manager.setup(code);
  assert.ok(view);
  const file = JSON.parse(fs.readFileSync(path.join(f.directory, 'org.json'), 'utf8'));
  assert.equal(file.awsSsoRegion, 'eu-west-1');
});

test('sso module: device flow waits through pending and slow-down, then returns the token', async () => {
  let polls = 0;
  const errors = ['AuthorizationPendingException', 'SlowDownException'];
  class Client {
    async send(command) {
      if (command.kind === 'register') return { clientId: 'c', clientSecret: 's' };
      if (command.kind === 'start')
        return {
          deviceCode: 'd',
          userCode: 'U',
          verificationUriComplete: 'https://x',
          interval: 0.001,
          expiresIn: 60,
        };
      if (polls < 2) {
        const error = new Error('wait');
        error.name = errors[polls++];
        throw error;
      }
      return { accessToken: 'at', expiresIn: 100 };
    }
  }
  const make = kind =>
    class {
      constructor(i) {
        this.input = i;
        this.kind = kind;
      }
    };
  const sdk = {
    oidc: {
      SSOOIDCClient: Client,
      RegisterClientCommand: make('register'),
      StartDeviceAuthorizationCommand: make('start'),
      CreateTokenCommand: make('token'),
    },
  };
  const seen = [];
  const original = global.setTimeout;
  global.setTimeout = (fn, ms, ...a) => original(fn, Math.min(ms, 1), ...a);
  try {
    const token = await aws.signIn(
      { startUrl: 'https://acme.awsapps.com/start', ssoRegion: 'us-east-1' },
      { sdk, onVerification: v => seen.push(v) },
    );
    assert.equal(token.accessToken, 'at');
    assert.equal(seen[0].userCode, 'U');
  } finally {
    global.setTimeout = original;
  }
  await assert.rejects(
    () => aws.signIn({ startUrl: 'https://evil.example/start', ssoRegion: 'us-east-1' }, { sdk }),
    /incomplete or invalid/,
  );
});
