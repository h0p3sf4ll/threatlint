'use strict';
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));
process.env.THREATLINT_HOME = home;
const { createWorkbench } = require('../server.js');
const { validateCredentials } = require('../lib/servicenow.cjs');

describe('Saved ServiceNow settings', () => {
  let instance, base;
  // Each save first asks the instance for a client-credentials token; `answer` is that instance.
  const tokenRequests = [];
  let answer = async () => Response.json({ access_token: 'fixture-access-token' });
  const reads = { '/team/snow/client-secret': 'fixture-parameter-secret' };
  before(async () => {
    instance = createWorkbench({
      storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-store-')),
      integrations: {
        fetchImpl: async (url, options) => {
          tokenRequests.push({ url: String(url), options });
          return answer(String(url), options);
        },
        readParameters: async names =>
          Object.fromEntries(names.filter(n => n in reads).map(n => [n, reads[n]])),
      },
    });
    await new Promise(resolve => instance.server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${instance.server.address().port}`;
  });
  after(async () => {
    await instance.close();
  });
  const call = async (method, body) => {
    const response = await fetch(`${base}/api/servicenow/settings`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: response.status, body: await response.json() };
  };

  it('saves once, never returns the secret, and keeps it when the masked field is left alone', async () => {
    const saved = await call('POST', {
      instance: 'https://example.service-now.com/',
      clientId: 'client-id',
      clientSecret: 'super-secret',
    });
    assert.deepEqual(
      { ...saved.body, path: undefined },
      {
        instance: 'https://example.service-now.com',
        clientId: 'client-id',
        hasSecret: true,
        path: undefined,
      },
    );
    assert.doesNotMatch(JSON.stringify((await call('GET')).body), /super-secret/);
    const file = path.join(home, 'servicenow.json');
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    await call('POST', { instance: 'https://example.service-now.com', clientId: 'client-id-2' });
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).clientSecret, 'super-secret');
    // Runs send blanks; the saved values fill them in.
    assert.deepEqual(validateCredentials({}), {
      instance: 'https://example.service-now.com',
      clientId: 'client-id-2',
      clientSecret: 'super-secret',
    });
  });
  it('Scenario: Given new credentials, when they are saved, then the instance issues a token for exactly them, without redirects, before the file is written', async () => {
    tokenRequests.length = 0;
    const saved = await call('POST', {
      instance: 'https://example.service-now.com',
      clientId: 'client-id-3',
      clientSecret: 'super-secret-3',
    });
    assert.equal(saved.status, 200);
    assert.equal(tokenRequests.length, 1);
    const [{ url, options }] = tokenRequests;
    assert.equal(url, 'https://example.service-now.com/oauth_token.do');
    assert.equal(options.method, 'POST');
    assert.equal(options.redirect, 'error');
    const form = new URLSearchParams(options.body);
    assert.deepEqual(
      [form.get('grant_type'), form.get('client_id'), form.get('client_secret')],
      ['client_credentials', 'client-id-3', 'super-secret-3'],
    );
  });
  it('Scenario: Given the instance refuses the credentials or cannot be reached, when they are saved, then a fixed error is answered without upstream text and the saved file is unchanged', async () => {
    const file = path.join(home, 'servicenow.json');
    const before = fs.readFileSync(file, 'utf8');
    try {
      answer = async () => new Response('fixture-private-upstream-body', { status: 401 });
      const refused = await call('POST', {
        instance: 'https://example.service-now.com',
        clientId: 'client-id-4',
        clientSecret: 'wrong-secret',
      });
      assert.equal(refused.status, 400);
      assert.equal(
        refused.body.error,
        'ServiceNow did not accept the client ID and secret. Check them and that the OAuth client allows the client-credentials grant.',
      );
      answer = async () => {
        throw new Error('fixture-private-network-detail');
      };
      const unreachable = await call('POST', {
        instance: 'https://example.service-now.com',
        clientId: 'client-id-4',
        clientSecret: 'wrong-secret',
      });
      assert.equal(unreachable.status, 502);
      assert.equal(
        unreachable.body.error,
        'ServiceNow could not be reached. Check the instance URL and try again.',
      );
      for (const text of [JSON.stringify(refused.body), JSON.stringify(unreachable.body)])
        assert.doesNotMatch(text, /fixture-private|wrong-secret/);
      assert.equal(fs.readFileSync(file, 'utf8'), before);
    } finally {
      answer = async () => Response.json({ access_token: 'fixture-access-token' });
    }
  });
  it('Scenario: Given clientSecretParameter, when the settings are saved, then the server reads the reference, proves it and saves it without returning it', async () => {
    tokenRequests.length = 0;
    const saved = await call('POST', {
      instance: 'https://example.service-now.com',
      clientId: 'client-id-5',
      clientSecretParameter: { parameter: '/team/snow/client-secret' },
    });
    assert.equal(saved.status, 200);
    assert.equal(
      new URLSearchParams(tokenRequests[0].options.body).get('client_secret'),
      'fixture-parameter-secret',
    );
    assert.doesNotMatch(JSON.stringify(saved.body), /fixture-parameter-secret/);
    assert.doesNotMatch(JSON.stringify((await call('GET')).body), /fixture-parameter-secret/);
    assert.equal(
      JSON.parse(fs.readFileSync(path.join(home, 'servicenow.json'), 'utf8')).clientSecret,
      'fixture-parameter-secret',
    );
  });
  it('Scenario: Given a client secret from the environment and no saved one, when a masked save runs, then it is used for the token but never written to servicenow.json', async () => {
    const file = path.join(home, 'servicenow.json');
    fs.rmSync(file, { force: true });
    process.env.THREATLINT_SNOW_CLIENT_SECRET = 'fixture-environment-secret';
    try {
      tokenRequests.length = 0;
      const saved = await call('POST', {
        instance: 'https://example.service-now.com',
        clientId: 'client-id-6',
      });
      assert.equal(saved.status, 200);
      assert.equal(
        new URLSearchParams(tokenRequests[0].options.body).get('client_secret'),
        'fixture-environment-secret',
      );
      assert.doesNotMatch(fs.readFileSync(file, 'utf8'), /fixture-environment-secret/);
    } finally {
      delete process.env.THREATLINT_SNOW_CLIENT_SECRET;
    }
  });
  it('Scenario: Given an environment client secret pinned to its instance, when a masked save names another instance, then that secret is never sent there and only the file own secret or a typed one is used', async () => {
    const file = path.join(home, 'servicenow.json');
    fs.rmSync(file, { force: true });
    process.env.THREATLINT_SNOW_INSTANCE = 'https://corp-fixture.service-now.com';
    process.env.THREATLINT_SNOW_CLIENT_SECRET = 'fixture-environment-secret';
    const sentSecrets = () =>
      tokenRequests.map(request => [
        new URL(request.url).origin,
        new URLSearchParams(request.options.body).get('client_secret'),
      ]);
    try {
      tokenRequests.length = 0;
      const refused = await call('POST', {
        instance: 'https://other-fixture.service-now.com',
        clientId: 'client-id-7',
      });
      assert.equal(refused.status, 400);
      assert.equal(
        refused.body.error,
        'ServiceNow needs the instance URL, client ID, and client secret together',
      );
      assert.equal(fs.existsSync(file), false);
      // The pinned instance itself may still be tested with the environment secret.
      const pinned = await call('POST', {
        instance: 'https://corp-fixture.service-now.com',
        clientId: 'client-id-7',
      });
      assert.equal(pinned.status, 200);
      assert.doesNotMatch(fs.readFileSync(file, 'utf8'), /fixture-environment-secret/);
      // With a secret of its own in the file, another instance is tested with that one.
      fs.writeFileSync(
        file,
        JSON.stringify({
          instance: 'https://other-fixture.service-now.com',
          clientId: 'client-id-7',
          clientSecret: 'fixture-file-secret',
        }),
      );
      const own = await call('POST', {
        instance: 'https://other-fixture.service-now.com',
        clientId: 'client-id-8',
      });
      assert.equal(own.status, 200);
      assert.deepEqual(sentSecrets(), [
        ['https://corp-fixture.service-now.com', 'fixture-environment-secret'],
        ['https://other-fixture.service-now.com', 'fixture-file-secret'],
      ]);
    } finally {
      delete process.env.THREATLINT_SNOW_INSTANCE;
      delete process.env.THREATLINT_SNOW_CLIENT_SECRET;
    }
  });
  it('Scenario: Given the removed Parameter Store read, when the page asks for it, then the route is gone', async () => {
    const response = await fetch(`${base}/api/servicenow/parameter-store`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.equal(response.status, 404);
  });
  it('rejects incomplete or non-ServiceNow settings', async () => {
    assert.equal(
      (
        await call('POST', {
          instance: 'https://attacker.example',
          clientId: 'x',
          clientSecret: 'y',
        })
      ).status,
      400,
    );
  });
});

describe('Saved Semgrep token', () => {
  it('validates against Semgrep, saves owner-only, and never returns the token', async () => {
    const fsx = require('node:fs'),
      pathx = require('node:path'),
      osx = require('node:os');
    const calls = [];
    const wb = createWorkbench({
      storageDir: fsx.mkdtempSync(pathx.join(osx.tmpdir(), 'tl-')),
      integrations: {
        fetchImpl: async (url, options) => {
          calls.push({ url, auth: options.headers.Authorization });
          return {
            ok: true,
            status: 200,
            json: async () => ({ deployments: [{ id: 1, slug: 'example_org' }] }),
          };
        },
      },
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${wb.server.address().port}/api/semgrep/settings`;
    try {
      const saved = await (
        await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: 'a'.repeat(64) }),
        })
      ).json();
      assert.equal(saved.hasToken, true);
      assert.equal(saved.deployment, 'example_org');
      assert.match(calls[0].url, /^https:\/\/semgrep\.dev\/api\/v1\/deployments$/);
      assert.doesNotMatch(JSON.stringify(await (await fetch(url)).json()), /aaaaaaaaaa/);
      const file = pathx.join(process.env.THREATLINT_HOME, 'semgrep.json');
      if (process.platform !== 'win32') assert.equal(fsx.statSync(file).mode & 0o777, 0o600);
      assert.equal(require('../lib/threatlint-config.cjs').readSemgrep().token, 'a'.repeat(64));
    } finally {
      await wb.close();
    }
  });
});

describe('Feature: a Semgrep token can come from one Parameter Store reference', () => {
  it('Scenario: Given tokenParameter, when the Semgrep token is saved, then the server reads it, validates it with Semgrep and saves it without returning it; an unreachable Semgrep answers a fixed 502', async () => {
    const calls = [],
      TOKEN = 'p'.repeat(64);
    let reachable = true;
    const wb = createWorkbench({
      storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'tl-')),
      integrations: {
        readParameters: async names => ({ [names[0]]: TOKEN }),
        fetchImpl: async (url, options) => {
          calls.push({ url, auth: options.headers.Authorization, redirect: options.redirect });
          if (!reachable) throw new Error('fixture-private-network-detail');
          return Response.json({ deployments: [{ id: 1, slug: 'example_org' }] });
        },
      },
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${wb.server.address().port}/api/semgrep/settings`;
    const post = body =>
      fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
    try {
      const saved = await post({ tokenParameter: { parameter: '/team/semgrep-token' } });
      const text = await saved.text();
      assert.equal(saved.status, 200, text);
      assert.deepEqual(calls, [
        {
          url: 'https://semgrep.dev/api/v1/deployments',
          auth: `Bearer ${TOKEN}`,
          redirect: 'error',
        },
      ]);
      assert.equal(text.includes(TOKEN), false);
      assert.equal(require('../lib/threatlint-config.cjs').readSemgrep().token, TOKEN);
      reachable = false;
      const unreachable = await post({ token: 'q'.repeat(64) });
      assert.equal(unreachable.status, 502);
      assert.deepEqual(await unreachable.json(), {
        error: 'Semgrep could not be reached. Check the network and try again.',
      });
      assert.equal(require('../lib/threatlint-config.cjs').readSemgrep().token, TOKEN);
    } finally {
      await wb.close();
    }
  });
});

describe('Saved Azure DevOps PAT and required setup', () => {
  it('configures the existing service-account parameter with metadata only and refuses a personal override', async () => {
    const calls = [],
      PAT = 'never-return-this-secret-value';
    let configured = false;
    const shared = {
      configured: true,
      parameter: '/team/ado/pat',
      profile: 'appsec',
      region: 'us-west-2',
      organizations: ['Contoso', 'Fabrikam'],
    };
    const threatlintCli = async args => {
      calls.push(args);
      if (args[1] === 'service-account') {
        configured = true;
        return { code: 0, stdout: 'Configured', stderr: '' };
      }
      if (args[1] === 'status')
        return {
          code: 0,
          stdout: JSON.stringify({
            hasPat: configured,
            source: configured ? 'AWS Parameter Store (service account)' : null,
            organizations: configured
              ? shared.organizations.map(name => ({
                  name,
                  source: 'AWS Parameter Store (service account)',
                }))
              : [],
            serviceAccount: configured ? shared : {},
            pat: PAT,
          }),
          stderr: '',
        };
      throw new Error(`unexpected ${args.join(' ')}`);
    };
    const wb = createWorkbench({
      storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'tl-')),
      integrations: { threatlintCli },
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${wb.server.address().port}`;
    const post = (route, body) =>
      fetch(`${base}/api/ado/${route}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
    try {
      assert.equal((await post('service-account', { ...shared, parameter: '--help' })).status, 400);
      assert.equal(
        (
          await post('service-account', {
            ...shared,
            organizations: ['https://dev.azure.com/Contoso'],
          })
        ).status,
        400,
      );
      const response = await post('service-account', shared);
      assert.equal(response.status, 200);
      const body = await response.json();
      assert.deepEqual(body.serviceAccount, shared);
      assert.ok(!JSON.stringify(body).includes(PAT));
      assert.deepEqual(
        calls.find(args => args[1] === 'service-account'),
        [
          'ado',
          'service-account',
          '--parameter',
          '/team/ado/pat',
          '--organization',
          'Contoso',
          '--organization',
          'Fabrikam',
          '--aws-profile',
          'appsec',
          '--region',
          'us-west-2',
        ],
      );
      assert.equal(
        (await post('settings', { organization: 'Contoso', pat: 'z'.repeat(52) })).status,
        400,
      );
      assert.ok(!calls.some(args => args[1] === 'login'));
    } finally {
      await wb.close();
    }
  });

  it('passes the PAT to `threatlint ado login` on stdin only, and never returns it', async () => {
    const PAT = 'z'.repeat(52),
      calls = [];
    let saved = false;
    const threatlintCli = async (args, options = {}) => {
      calls.push({ args, input: options.input });
      if (args[0] === 'ado' && args[1] === 'login') {
        saved = options.input === PAT;
        return {
          code: 0,
          stdout: '✓ PAT validated and saved to the OS credential store\n',
          stderr: '',
        };
      }
      if (args[0] === 'ado')
        return {
          code: 0,
          stdout: saved
            ? 'Azure DevOps PAT: OS credential store\n'
            : 'No Azure DevOps PAT configured.\n',
          stderr: '',
        };
      if (args[0] === 'setup')
        return {
          code: 1,
          stdout: JSON.stringify([
            {
              name: 'Azure DevOps PAT',
              configured: saved,
              source: saved ? 'OS credential store' : null,
              fix: 'threatlint ado login',
            },
          ]),
          stderr: '',
        };
      throw new Error(args.join(' '));
    };
    const wb = createWorkbench({
      storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'tl-')),
      integrations: { threatlintCli },
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${wb.server.address().port}`;
    const post = body =>
      fetch(`${base}/api/ado/settings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
    try {
      assert.equal(
        (await (await fetch(`${base}/api/setup/status`)).json()).items[0].configured,
        false,
      );
      assert.equal((await post({ organization: 'https://dev.azure.com/x', pat: PAT })).status, 400);
      const response = await post({ organization: 'contoso', pat: PAT });
      const text = await response.text();
      assert.equal(response.status, 200);
      assert.doesNotMatch(text, /zzzzzzzz/);
      assert.equal(JSON.parse(text).hasPat, true);
      assert.ok(
        calls.every(call => !call.args.includes(PAT)),
        'the PAT is never in argv',
      );
      assert.equal(
        (await (await fetch(`${base}/api/setup/status`)).json()).items[0].configured,
        true,
      );
    } finally {
      await wb.close();
    }
  });
});

describe('Feature: an Azure DevOps PAT can come from one Parameter Store reference', () => {
  it('Scenario: Given patParameter, when the PAT is saved, then the server reads it and hands it to `threatlint ado login` on stdin only, never in argv or the response', async () => {
    const PAT = 'r'.repeat(52),
      calls = [],
      reads = [];
    const threatlintCli = async (args, options = {}) => {
      calls.push({ args, input: options.input });
      if (args[1] === 'login') return { code: 0, stdout: 'saved\n', stderr: '' };
      if (args[1] === 'status')
        return {
          code: 0,
          stdout: JSON.stringify({ hasPat: calls.some(call => call.args[1] === 'login') }),
          stderr: '',
        };
      throw new Error(args.join(' '));
    };
    const wb = createWorkbench({
      storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'tl-')),
      integrations: {
        threatlintCli,
        readParameters: async (names, options) => {
          reads.push({ names, options });
          return { [names[0]]: PAT };
        },
      },
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    try {
      const response = await fetch(
        `http://127.0.0.1:${wb.server.address().port}/api/ado/settings`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            organization: 'contoso',
            patParameter: { parameter: '/team/ado/pat', profile: 'work-sso' },
          }),
        },
      );
      const text = await response.text();
      assert.equal(response.status, 200, text);
      assert.deepEqual(reads, [{ names: ['/team/ado/pat'], options: { profile: 'work-sso' } }]);
      const login = calls.find(call => call.args[1] === 'login');
      assert.deepEqual(login, {
        args: ['ado', 'login', '--organization', 'contoso', '--pat-stdin'],
        input: PAT,
      });
      assert.ok(calls.every(call => !call.args.includes(PAT)));
      assert.equal(text.includes(PAT), false);
    } finally {
      await wb.close();
    }
  });
});
