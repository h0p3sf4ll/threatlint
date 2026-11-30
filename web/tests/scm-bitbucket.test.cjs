'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { inspect } = require('node:util');
const {
  createSourceManagers,
  SOURCE_MANAGER_CAPABILITIES: CAPABILITIES,
} = require('../lib/scm.cjs');

// All credentials, responses, DNS answers, and Git executions are synthetic.
const TOKEN = 'synthetic-bitbucket-token-never-real';
const EMAIL = 'dev@example.test';
const COMMIT = 'c'.repeat(40);
const PUBLIC = '104.192.141.1';
const PRIVATE = '10.20.30.40';
const UUID = id => `{${String(id).padStart(8, '0')}-0000-4000-8000-000000000000}`;
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
const b64 = value => Buffer.from(value).toString('base64');
const cloudRepo = (n, fields = {}) => ({
  uuid: UUID(n),
  slug: `repo-${n}`,
  name: `Repo ${n}`,
  full_name: `acme/repo-${n}`,
  mainbranch: { name: 'main' },
  links: { html: { href: 'https://evil.test/ignored' } },
  ...fields,
});
const serverRepo = (n, fields = {}) => ({
  id: n,
  slug: `svc-${n}`,
  name: `Service ${n}`,
  project: { key: 'PAY', name: 'Payments' },
  links: { clone: [{ href: 'https://evil.test/ignored.git', name: 'http' }] },
  ...fields,
});

function config(env) {
  const entries = new Map();
  for (let index = 0; index < Number(env.GIT_CONFIG_COUNT); index++)
    entries.set(env[`GIT_CONFIG_KEY_${index}`], env[`GIT_CONFIG_VALUE_${index}`]);
  return entries;
}
function noSecret(value) {
  const text = typeof value === 'string' ? value : inspect(value, { depth: 10, showHidden: true });
  for (const secret of [
    TOKEN,
    b64(`${EMAIL}:${TOKEN}`),
    b64(`x-token-auth:${TOKEN}`),
    b64(`x-bitbucket-api-token-auth:${TOKEN}`),
  ]) {
    assert.equal(text.includes(secret), false, 'secret must not be exposed');
  }
}
async function rejectsCode(action, code) {
  await assert.rejects(action, error => {
    assert.equal(error.code, code);
    noSecret(error);
    return true;
  });
}

function fixture(t, settings = {}) {
  const requests = [],
    executions = [],
    lookups = [],
    directories = new Set();
  const cloud = settings.cloud || [cloudRepo(1)];
  const server = settings.server || [serverRepo(1)];
  const fetch = async (url, init) => {
    requests.push({ url, init: { ...init, headers: { ...init.headers } } });
    const parsed = new URL(url);
    if (settings.handle) {
      const response = await settings.handle(parsed, init);
      if (response !== undefined) return response;
    }
    if (parsed.hostname === 'api.bitbucket.org') {
      const parts = parsed.pathname.split('/').filter(Boolean); // 2.0 repositories ws [slug refs branches name]
      if (parts.length === 3) {
        const page = Number(parsed.searchParams.get('page')),
          size = Number(parsed.searchParams.get('pagelen'));
        const values = cloud.slice((page - 1) * size, page * size);
        return json({
          values,
          page,
          pagelen: size,
          ...(page * size < cloud.length ? { next: 'https://evil.test/next' } : {}),
        });
      }
      if (parts.length === 6)
        return json({
          values: [
            { name: 'main', target: { hash: COMMIT } },
            { name: 'release/1.0', target: { hash: COMMIT } },
          ],
          page: 1,
        });
      if (parts.length >= 7)
        return json({
          name: decodeURIComponent(parts.slice(6).join('/')),
          target: { hash: COMMIT },
        });
    }
    if (parsed.hostname === 'bitbucket.corp.example') {
      if (parsed.pathname === '/bb/rest/api/1.0/repos') {
        const start = Number(parsed.searchParams.get('start')),
          limit = Number(parsed.searchParams.get('limit'));
        const values = server.slice(start, start + limit),
          last = start + limit >= server.length;
        return json({
          values,
          start,
          limit,
          isLastPage: last,
          ...(last ? {} : { nextPageStart: start + limit }),
        });
      }
      if (parsed.pathname.endsWith('/default-branch'))
        return json({ id: 'refs/heads/develop', displayId: 'develop' });
      if (parsed.pathname.endsWith('/branches')) {
        return json({
          values: [
            { id: 'refs/heads/develop', displayId: 'develop', latestCommit: COMMIT },
            { id: 'refs/heads/main', displayId: 'main', latestCommit: COMMIT },
          ],
          isLastPage: true,
        });
      }
    }
    throw new Error(`Unexpected fake API request ${url}`);
  };
  const execFile = async (file, args, options) => {
    executions.push({ args: [...args], env: { ...options.env } });
    if (args.includes('clone')) {
      const repoPath = args.at(-1);
      directories.add(path.dirname(repoPath));
      await fs.mkdir(path.join(repoPath, '.git'), { recursive: true });
      return { stdout: '', stderr: '' };
    }
    if (args.includes('rev-parse')) return { stdout: `${COMMIT}\n`, stderr: '' };
    if (args.includes('symbolic-ref'))
      return { stdout: `${settings.branch || 'main'}\n`, stderr: '' };
    if (args.includes('checkout')) return { stdout: '', stderr: '' };
    throw new Error('Unexpected fake Git command');
  };
  const lookup = async host => {
    lookups.push(host);
    return [{ address: settings.address || PUBLIC, family: 4 }];
  };
  const managers = createSourceManagers({
    fetch,
    execFile,
    lookup,
    allowPrivateHosts: settings.allowPrivateHosts ?? true,
    createRepositoryDirectory: prefix => fs.mkdtemp(path.join(os.tmpdir(), prefix)),
  });
  t.after(async () => {
    for (const connection of managers.list()) managers.disconnect(connection.id);
    for (const directory of directories) await fs.rm(directory, { recursive: true, force: true });
  });
  return { managers, requests, executions, lookups };
}

describe('Bitbucket Cloud source connections', () => {
  it('documents Bitbucket Cloud and Data Center as providers', () => {
    assert.equal(CAPABILITIES.providers.bitbucket.apiOrigin, 'https://api.bitbucket.org');
    assert.equal(CAPABILITIES.providers.bitbucket.organizationRequired, true);
    assert.equal(CAPABILITIES.providers['bitbucket-server'].baseUrlRequired, true);
    assert.deepEqual(CAPABILITIES.customHosts, ['bitbucket-server', 'gitlab']);
  });

  it('connects with an API token and email, pages repositories without following provider URLs, and clones with a scoped header', async t => {
    const f = fixture(t, { cloud: Array.from({ length: 150 }, (_, i) => cloudRepo(i + 1)) });
    const connection = await f.managers.connect({
      provider: 'bitbucket',
      token: TOKEN,
      organization: 'Acme',
      email: EMAIL,
    });
    assert.deepEqual(connection, {
      id: connection.id,
      provider: 'bitbucket',
      label: 'Bitbucket · acme',
      account: 'acme',
      host: 'bitbucket.org',
    });
    assert.equal(f.requests[0].init.headers.Authorization, `Basic ${b64(`${EMAIL}:${TOKEN}`)}`);
    assert.equal(new URL(f.requests[0].url).pathname, '/2.0/repositories/acme');
    const first = await f.managers.repositories(connection.id);
    assert.equal(first.repositories.length, 100);
    assert.equal(first.hasMore, true);
    assert.deepEqual(first.repositories[0], {
      id: UUID(1).toLowerCase(),
      name: 'Repo 1',
      fullName: 'acme/repo-1',
      defaultBranch: 'main',
      webUrl: 'https://bitbucket.org/acme/repo-1',
    });
    const second = await f.managers.repositories(connection.id, { page: 2 });
    assert.equal(second.repositories.length, 50);
    assert.equal(second.hasMore, false);
    assert.ok(f.requests.every(request => !request.url.includes('evil.test')));
    const branches = await f.managers.branches(connection.id, first.repositories[0].id);
    assert.deepEqual(
      branches.branches.map(item => item.name),
      ['main', 'release/1.0'],
    );
    const checkout = await f.managers.checkout(connection.id, {
      repositoryId: first.repositories[0].id,
    });
    assert.equal(checkout.provenance.provider, 'bitbucket');
    assert.equal(checkout.provenance.repository, 'acme/repo-1');
    const clone = f.executions.find(item => item.args.includes('clone'));
    assert.ok(clone.args.includes('https://bitbucket.org/acme/repo-1.git'));
    const settings = config(clone.env);
    assert.equal(
      settings.get('http.https://bitbucket.org/acme/repo-1.git.extraHeader'),
      `Authorization: Basic ${b64(`x-bitbucket-api-token-auth:${TOKEN}`)}`,
    );
    assert.equal(settings.get('http.curloptResolve'), `bitbucket.org:443:${PUBLIC}`);
    const credential = f.managers.credential(connection.id);
    assert.deepEqual(
      { ...credential, token: '[set]' },
      {
        provider: 'bitbucket',
        token: '[set]',
        account: 'acme',
        organization: 'acme',
        email: EMAIL,
      },
    );
    noSecret(f.managers.list());
    noSecret(checkout);
    await fs.rm(checkout.tempDir, { recursive: true, force: true });
  });

  it('uses Bearer for a workspace access token and x-token-auth for Git', async t => {
    const f = fixture(t);
    const connection = await f.managers.connect({
      provider: 'bitbucket',
      token: TOKEN,
      organization: 'acme',
    });
    assert.equal(f.requests[0].init.headers.Authorization, `Bearer ${TOKEN}`);
    const { repositories } = await f.managers.repositories(connection.id);
    const checkout = await f.managers.checkout(connection.id, {
      repositoryId: repositories[0].id,
      branch: 'main',
    });
    const clone = f.executions.find(item => item.args.includes('clone'));
    assert.equal(
      config(clone.env).get('http.https://bitbucket.org/acme/repo-1.git.extraHeader'),
      `Authorization: Basic ${b64(`x-token-auth:${TOKEN}`)}`,
    );
    await fs.rm(checkout.tempDir, { recursive: true, force: true });
  });

  it('rejects forged repository metadata and token echoes', async t => {
    for (const bad of [
      cloudRepo(1, { uuid: 'not-a-uuid' }),
      cloudRepo(1, { slug: '../escape' }),
      cloudRepo(1, { name: TOKEN }),
    ]) {
      const f = fixture(t, { cloud: [bad] });
      await rejectsCode(
        () => f.managers.connect({ provider: 'bitbucket', token: TOKEN, organization: 'acme' }),
        'SCM_INVALID_RESPONSE',
      );
    }
  });
});

describe('Bitbucket Data Center source connections', () => {
  it('connects to a private host with a context path, pages by nextPageStart, and checks out the default branch', async t => {
    const f = fixture(t, {
      address: PRIVATE,
      branch: 'develop',
      server: Array.from({ length: 120 }, (_, i) => serverRepo(i + 1)),
    });
    const connection = await f.managers.connect({
      provider: 'bitbucket-server',
      token: TOKEN,
      baseUrl: 'https://bitbucket.corp.example:8443/bb/',
    });
    assert.deepEqual(connection, {
      id: connection.id,
      provider: 'bitbucket-server',
      label: 'Bitbucket Data Center · bitbucket.corp.example:8443',
      account: 'bitbucket.corp.example:8443',
      host: 'bitbucket.corp.example:8443',
    });
    assert.equal(f.requests[0].init.headers.Authorization, `Bearer ${TOKEN}`);
    assert.equal(f.requests[0].init.allowPrivate, true);
    const first = await f.managers.repositories(connection.id);
    assert.equal(first.repositories.length, 100);
    assert.equal(first.hasMore, true);
    assert.deepEqual(first.repositories[0], {
      id: '1',
      name: 'Service 1',
      fullName: 'PAY/svc-1',
      defaultBranch: '',
      webUrl: 'https://bitbucket.corp.example:8443/bb/projects/PAY/repos/svc-1/browse',
    });
    assert.equal(
      (await f.managers.repositories(connection.id, { page: 2 })).repositories.length,
      20,
    );
    const checkout = await f.managers.checkout(connection.id, { repositoryId: '1' });
    assert.equal(checkout.provenance.branch, 'develop');
    const clone = f.executions.find(item => item.args.includes('clone'));
    assert.ok(clone.args.includes('https://bitbucket.corp.example:8443/bb/scm/pay/svc-1.git'));
    const settings = config(clone.env);
    assert.equal(
      settings.get('http.https://bitbucket.corp.example:8443/bb/scm/pay/svc-1.git.extraHeader'),
      `Authorization: Bearer ${TOKEN}`,
    );
    assert.equal(settings.get('http.curloptResolve'), `bitbucket.corp.example:8443:${PRIVATE}`);
    assert.equal(
      f.managers.credential(connection.id).apiBase,
      'https://bitbucket.corp.example:8443/bb',
    );
    assert.ok(f.requests.every(request => !request.url.includes('evil.test')));
    await fs.rm(checkout.tempDir, { recursive: true, force: true });
  });

  it('keeps a hosted deployment from reaching private networks, and never allows loopback', async t => {
    const blocked = fixture(t, { address: PRIVATE, allowPrivateHosts: false });
    const { createSourceManagers: create } = require('../lib/scm.cjs');
    // The default HTTPS transport enforces the rule through DNS; exercise it with the real fetch path.
    const lookups = [];
    const real = create({
      allowPrivateHosts: false,
      lookup: async host => {
        lookups.push(host);
        return [{ address: PRIVATE, family: 4 }];
      },
    });
    await rejectsCode(
      () =>
        real.connect({
          provider: 'bitbucket-server',
          token: TOKEN,
          baseUrl: 'https://bitbucket.corp.example',
        }),
      'SCM_PRIVATE_HOST',
    );
    const loopback = create({
      allowPrivateHosts: true,
      lookup: async () => [{ address: '127.0.0.1', family: 4 }],
    });
    await rejectsCode(
      () =>
        loopback.connect({
          provider: 'bitbucket-server',
          token: TOKEN,
          baseUrl: 'https://bitbucket.corp.example',
        }),
      'SCM_PROVIDER_FAILED',
    );
    assert.equal(lookups.length, 1);
    assert.equal(blocked.requests.length, 0);
  });

  it('validates workspace, email, and base URL before any request', async t => {
    const f = fixture(t);
    const invalid = [
      [{ provider: 'bitbucket', token: TOKEN }, 'SCM_INVALID_ORGANIZATION'],
      [
        { provider: 'bitbucket', token: TOKEN, organization: 'https://bitbucket.org/acme' },
        'SCM_INVALID_ORGANIZATION',
      ],
      [
        { provider: 'bitbucket', token: TOKEN, organization: 'acme', email: 'not-an-email' },
        'SCM_INVALID_EMAIL',
      ],
      [{ provider: 'github', token: TOKEN, email: EMAIL }, 'SCM_INVALID_EMAIL'],
      [{ provider: 'bitbucket-server', token: TOKEN }, 'SCM_INVALID_HOST'],
      [
        { provider: 'bitbucket-server', token: TOKEN, baseUrl: 'http://bitbucket.corp.example' },
        'SCM_INVALID_HOST',
      ],
      [
        {
          provider: 'bitbucket-server',
          token: TOKEN,
          baseUrl: 'https://user:pass@bitbucket.corp.example',
        },
        'SCM_INVALID_HOST',
      ],
      [
        { provider: 'bitbucket-server', token: TOKEN, baseUrl: 'https://10.0.0.5' },
        'SCM_INVALID_HOST',
      ],
      [
        {
          provider: 'bitbucket-server',
          token: TOKEN,
          baseUrl: 'https://bitbucket.corp.example/?x=1',
        },
        'SCM_INVALID_HOST',
      ],
      [
        {
          provider: 'bitbucket-server',
          token: TOKEN,
          baseUrl: 'https://bitbucket.corp.example',
          organization: 'acme',
        },
        'SCM_INVALID_ORGANIZATION',
      ],
      [
        { provider: 'bitbucket', token: TOKEN, organization: 'acme', baseUrl: 'https://evil.test' },
        'SCM_INVALID_INPUT',
      ],
    ];
    for (const [input, code] of invalid) await rejectsCode(() => f.managers.connect(input), code);
    assert.equal(f.requests.length, 0);
  });
});
