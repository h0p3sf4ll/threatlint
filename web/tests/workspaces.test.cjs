'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createWorkspaces } = require('../lib/workspaces.cjs');
const { createStore } = require('../lib/store.cjs');
const { withEnvironment } = require('./helpers/fs-env.cjs');
const { gitConfig } = require('./helpers/scm-fixture.cjs');

test('local workspaces normalize folders, reuse existing sessions and reject missing/file targets', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-workspaces-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const workspaces = createWorkspaces({ store: createStore(root) });
  const first = workspaces.open({ repoPath: root });
  assert.deepEqual(workspaces.open({ repoPath: path.join(root, '.') }), first);
  assert.equal(workspaces.get(first.sessionId).repoPath, fs.realpathSync(root));
  assert.equal(workspaces.list().length, 1);
  assert.throws(() => workspaces.open({ repoPath: path.join(root, 'missing') }), /does not exist/);
  assert.throws(
    () => workspaces.open({ repoPath: path.join(root, 'sessions.json') }),
    /not a file/,
  );
});

test('HTTPS clone reuses safe git flags, suppresses interactive credentials and preserves managed checkout metadata', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-workspace-clone-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const store = createStore(root),
    calls = [];
  const workspaces = createWorkspaces({
    store,
    integrations: {
      createRepositoryDirectory: () => fs.mkdtempSync(path.join(root, 'checkout-')),
      execFile: async (...args) => {
        calls.push(args);
        fs.mkdirSync(args[1].at(-1));
      },
    },
  });
  const result = await workspaces.clone({
    url: 'https://example.test/org/repo.git',
    branch: 'feature/security',
  });
  assert.deepEqual(calls[0][1].slice(0, 7), [
    '-c',
    'core.hooksPath=',
    'clone',
    '--depth=20',
    '--branch',
    'feature/security',
    '--',
  ]);
  assert.equal(calls[0][2].env.GIT_TERMINAL_PROMPT, '0');
  assert.equal(calls[0][2].windowsHide, true);
  assert.equal(store.sessions.get(result.sessionId).isTempRepo, true);
  for (const input of [
    { url: 'file:///repo' },
    { url: 'https://user:pass@example.test/repo' },
    { url: 'https://example.test/repo', branch: '--upload-pack=evil' },
  ]) {
    await assert.rejects(workspaces.clone(input));
  }
  assert.equal(calls.length, 1);
});

test('failed clone cleans only its managed temporary folder and creates no workspace', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-workspace-cleanup-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const store = createStore(root),
    owned = path.join(root, 'owned');
  const workspaces = createWorkspaces({
    store,
    integrations: {
      createRepositoryDirectory: () => {
        fs.mkdirSync(owned);
        return owned;
      },
      execFile: async () => {
        throw new Error('provider error with credentials');
      },
    },
  });
  await assert.rejects(workspaces.clone({ url: 'https://example.test/repo' }), /Clone failed/);
  assert.equal(fs.existsSync(owned), false);
  assert.equal(fs.existsSync(root), true);
  assert.equal(store.sessions.size, 0);
});

const WORKER = { THREATLINT_PROFILE_WORKER: '1', THREATLINT_SCM_ALLOW_PRIVATE_HOSTS: undefined };
const ALLOWED = { ...WORKER, THREATLINT_SCM_ALLOW_PRIVATE_HOSTS: '1' };
const DESKTOP = { ...WORKER, THREATLINT_PROFILE_WORKER: undefined };
for (const [where, environment, address, outcome] of [
  ['a hosted worker', WORKER, '140.82.112.4', 'git.example.test:8443:140.82.112.4'],
  ['a hosted worker', WORKER, '10.0.0.5', /private network address/],
  ['a hosted worker', WORKER, '169.254.169.254', /Clone failed/],
  ['a hosted worker', WORKER, null, /Clone failed/],
  ['a worker that allows private hosts', ALLOWED, '10.0.0.5', 'git.example.test:8443:10.0.0.5'],
  ['a worker that allows private hosts', ALLOWED, '127.0.0.1', /Clone failed/],
  ['the desktop app', DESKTOP, '10.0.0.5', undefined],
])
  test(`a clone on ${where} of a server at ${address} ${outcome instanceof RegExp ? 'is refused before git starts' : outcome ? 'reaches only the checked address' : "uses the computer's own git settings"}`, async t => {
    withEnvironment(t, { ...environment, THREATLINT_TEST_INHERITED: 'yes' });
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-workspace-pin-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const runs = [];
    const workspaces = createWorkspaces({
      store: createStore(root),
      integrations: {
        createRepositoryDirectory: () => fs.mkdtempSync(path.join(root, 'checkout-')),
        execFile: async (_program, args, options) => {
          runs.push(options.env);
          fs.mkdirSync(args.at(-1));
        },
        lookup: async () => {
          if (!address) throw new Error('ENOTFOUND');
          return [{ address, family: 4 }];
        },
      },
    });
    const clone = workspaces.clone({ url: 'https://git.example.test:8443/org/repo.git' });
    if (outcome instanceof RegExp) {
      await assert.rejects(clone, outcome);
      assert.equal(runs.length, 0);
      return;
    }
    await clone;
    const settings = gitConfig(runs[0]);
    assert.equal(settings.get('http.curloptResolve'), outcome);
    assert.equal(settings.get('http.followRedirects'), outcome && 'false');
    assert.equal(runs[0].THREATLINT_TEST_INHERITED, outcome ? undefined : 'yes');
  });

for (const [name, address, statuses, outcome] of [
  ['a GitLab address without .git', '/org/repo/', [301], ['/org/repo/', '/org/repo.git']],
  ['a server that redirects both addresses', '/org/repo', [301, 302], /Clone failed/],
  ['a redirected address that ends in .git', '/org/repo.git', [301], /Clone failed/],
  ['a missing repository', '/org/repo', [404], /Clone failed/],
])
  test(`a clone on a hosted worker of ${name} ${outcome instanceof RegExp ? 'fails and leaves nothing behind' : 'is asked for once more, with .git, at the same checked address'}`, async t => {
    withEnvironment(t, WORKER);
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-workspace-redirect-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const runs = [],
      store = createStore(root);
    const workspaces = createWorkspaces({
      store,
      integrations: {
        createRepositoryDirectory: () => fs.mkdtempSync(path.join(root, 'checkout-')),
        execFile: async (_program, args, options) => {
          const status = statuses[runs.push({ url: args.at(-2), env: options.env }) - 1];
          if (status)
            throw Object.assign(new Error('git failed'), {
              stderr: `fatal: unable to access: The requested URL returned error: ${status}`,
            });
          fs.mkdirSync(args.at(-1));
        },
        lookup: async () => [{ address: '140.82.112.4', family: 4 }],
      },
    });
    const clone = workspaces.clone({ url: `https://git.example.test${address}` });
    if (outcome instanceof RegExp) {
      await assert.rejects(clone, outcome);
      assert.equal(runs.length, statuses.length);
      assert.equal(store.sessions.size, 0);
      assert.deepEqual(
        fs.readdirSync(root).filter(entry => entry.startsWith('checkout-')),
        [],
      );
      return;
    }
    await clone;
    assert.deepEqual(
      runs.map(run => run.url),
      outcome.map(item => `https://git.example.test${item}`),
    );
    for (const { env } of runs)
      assert.equal(gitConfig(env).get('http.curloptResolve'), 'git.example.test:443:140.82.112.4');
  });
