'use strict';
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
// Never read the developer's org.json: the organization profile default comes from here.
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-aws-login-home-'));
const previousHome = process.env.THREATLINT_HOME,
  previousProfile = process.env.THREATLINT_AWS_PROFILE;
process.env.THREATLINT_HOME = home;
delete process.env.THREATLINT_AWS_PROFILE;
after(() => {
  if (previousHome === undefined) delete process.env.THREATLINT_HOME;
  else process.env.THREATLINT_HOME = previousHome;
  if (previousProfile !== undefined) process.env.THREATLINT_AWS_PROFILE = previousProfile;
  fs.rmSync(home, { recursive: true, force: true });
});
const { createAwsLogin, verificationUrl } = require('../lib/aws-login.cjs');
const { requiredPermission } = require('../lib/rbac.cjs');

const DISCOVERY = JSON.stringify({
  cliAvailable: true,
  profiles: ['fixture'],
  browsers: [{ id: 'chrome', label: 'Google Chrome' }],
});

function fixture(t, options = {}) {
  const env = { AWS_PROFILE: 'fixture-default', ...options.env };
  let child, command;
  const manager = createAwsLogin({
    env,
    cli: async () => ({ code: 0, stdout: DISCOVERY }),
    python: 'python-fixture',
    pythonPath: '/fixture/python',
    spawnImpl: (file, args, spawnOptions) => {
      command = { file, args, options: spawnOptions };
      child = new EventEmitter();
      child.stdout = new PassThrough();
      child.stderr = new PassThrough();
      child.kill = () => {
        child.emit('close', 1);
        return true;
      };
      return child;
    },
    ...options,
    ...(options.env ? { env } : {}),
  });
  t.after(() => manager.close());
  return { env, manager, child: () => child, command: () => command };
}
async function settled(manager, state) {
  for (let i = 0; i < 20 && manager.view().state !== state; i++)
    await new Promise(resolve => setImmediate(resolve));
}

describe('Feature: AWS sign-in lets a connect form read its Parameter Store reference', () => {
  it('Scenario: Given no saved references, when sign-in starts with a profile and browser, then the CLI runs with them and the child gets only the runner environment', t => {
    const f = fixture(t, { env: { SystemRoot: 'C:\\Windows' } });
    f.manager.login({ profile: 'work-sso', browser: 'edge' });
    const { args, options } = f.command();
    assert.deepEqual(args.slice(args.indexOf('aws')), [
      'aws',
      'login',
      '--profile',
      'work-sso',
      '--browser',
      'edge',
      '--events',
    ]);
    // Nothing was read into the environment: the child gets the runner's own keys and the Python
    // launch settings, no more.
    assert.deepEqual(Object.keys(options.env).sort(), [
      'AWS_PAGER',
      'AWS_PROFILE',
      'PYTHONIOENCODING',
      'PYTHONPATH',
      'SystemRoot',
    ]);
    assert.equal(f.manager.view().state, 'starting');
  });

  it('Scenario: Given no profile, when sign-in starts, then the organization or AWS_PROFILE default is used', t => {
    const f = fixture(t);
    assert.equal(f.manager.view().profile, 'fixture-default');
    f.manager.login({});
    const { args } = f.command();
    assert.equal(args[args.indexOf('--profile') + 1], 'fixture-default');
  });

  it('Scenario: Given a sign-in in progress, when the CLI reports progress and authenticates, then the state is bounded, redacted and ends ready without reading any parameter', async t => {
    const f = fixture(t);
    f.manager.login({ browser: 'edge' });
    assert.throws(
      () => f.manager.login({}),
      e => e.status === 409,
    );
    const child = f.child();
    child.stderr.write('synthetic-aws-secret');
    child.stdout.write(
      JSON.stringify({
        state: 'awaiting_sign_in',
        browser: 'Microsoft Edge',
        verificationUrl: 'https://evil.test',
      }) + '\n',
    );
    assert.equal(f.manager.view().verificationUrl, '');
    assert.equal(f.manager.view().browser, 'Microsoft Edge');
    child.stdout.write('{"state":"authenticated"}\n');
    child.emit('close', 0);
    await settled(f.manager, 'ready');
    assert.equal(f.manager.view().state, 'ready');
    assert.equal(JSON.stringify(f.manager.view()).includes('synthetic-aws'), false);
  });

  it('Scenario: Given a sign-in, when it is cancelled, then it does not report success', async t => {
    const f = fixture(t);
    f.manager.login({});
    f.manager.cancel();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(f.manager.view().state, 'cancelled');
  });

  it('Scenario: Given shell input, invalid profiles or SSO settings, or a hosted worker, when sign-in starts, then it is refused before anything runs', async t => {
    const f = fixture(t);
    for (const input of [
      { profile: '--endpoint-url=evil' },
      { profile: 'a b' },
      { browser: 'firefox' },
      { startUrl: 'https://evil.test/start' },
      { accountId: '123' },
      [],
    ])
      assert.throws(
        () => f.manager.login(input),
        e => e.status === 400,
        JSON.stringify(input),
      );
    assert.equal(f.command(), undefined);
    const hosted = fixture(t, { env: { THREATLINT_PROFILE_WORKER: '1' } });
    assert.deepEqual(hosted.manager.view(), { available: false });
    assert.deepEqual(await hosted.manager.profiles(), { available: false });
    assert.throws(
      () => hosted.manager.login({}),
      e => e.status === 403,
    );
    for (const verb of ['GET', 'POST', 'DELETE'])
      assert.equal(requiredPermission(verb, '/api/aws/login'), 'manageSettings');
    assert.equal(requiredPermission('GET', '/api/aws/profiles'), 'manageSettings');
    assert.equal(requiredPermission('POST', '/api/aws/setup'), 'manageSettings');
  });

  it('Scenario: Given the AWS CLI status, when profiles are asked for, then the profiles and browsers are listed', async t => {
    const f = fixture(t);
    assert.deepEqual(await f.manager.profiles(), {
      available: true,
      profile: 'fixture-default',
      cliAvailable: true,
      profiles: ['fixture'],
      browsers: [{ id: 'chrome', label: 'Google Chrome' }],
    });
  });

  it('Scenario: Given verification URLs, when one is checked, then only AWS device pages pass for the manual private-window handoff', () => {
    assert.ok(verificationUrl('https://example.awsapps.com/start/#/device?user_code=ABCD-EFGH'));
    assert.ok(verificationUrl('https://device.sso.us-east-2.amazonaws.com/?user_code=ABCD-EFGH'));
    for (const value of [
      'https://example.awsapps.com.evil.test/start/#/device',
      'http://example.awsapps.com/start/#/device',
      'https://user:pass@example.awsapps.com/start/#/device',
      'https://example.awsapps.com/redirect',
      'javascript:alert(1)',
    ])
      assert.equal(verificationUrl(value), '');
  });
});

describe('Feature: the standalone Parameter Store page is gone from the local runner', () => {
  it('Scenario: Given the local runner, when the old settings and load routes are called, then they are unknown, and sign-in, profiles and the company setup code still answer', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-aws-login-'));
    const { createWorkbench } = require('../server.js');
    const wb = createWorkbench({
      storageDir: directory,
      integrations: {
        awsLogin: {
          env: {},
          cli: async () => ({
            code: 0,
            stdout:
              '{"cliAvailable":true,"profiles":["fixture"],"browsers":[{"id":"edge","label":"Microsoft Edge"}]}',
          }),
        },
      },
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    t.after(async () => {
      await wb.close();
      fs.rmSync(directory, { recursive: true, force: true });
    });
    const base = `http://127.0.0.1:${wb.server.address().port}`;
    for (const [method, route] of [
      ['GET', '/api/aws/settings'],
      ['PUT', '/api/aws/settings'],
      ['POST', '/api/aws/parameters/load'],
    ]) {
      const response = await fetch(base + route, {
        method,
        headers: { 'Content-Type': 'application/json' },
        ...(method === 'GET' ? {} : { body: '{}' }),
      });
      assert.equal(response.status, 404, `${method} ${route}`);
    }
    const profiles = await fetch(base + '/api/aws/profiles').then(r => r.json());
    assert.equal(profiles.browsers[0].id, 'edge');
    const view = await fetch(base + '/api/aws/login').then(r => r.json());
    assert.equal(view.state, 'idle');
    const setup = await fetch(base + '/api/aws/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: 'not a setup code' }),
    });
    assert.equal(setup.status, 400);
    assert.equal(fs.existsSync(path.join(directory, 'aws-parameters.json')), false);
  });
});
