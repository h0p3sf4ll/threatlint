'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const fsSync = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { inspect } = require('node:util');
const { z } = require('zod');
const {
  createSourceManagers,
  SOURCE_MANAGER_CAPABILITIES: CAPABILITIES,
} = require('../lib/scm.cjs');
const { sourceLink, createSourceResolver } = require('../lib/source-context.cjs');
const { registerSourceTools } = require('../lib/mcp-sources.cjs');
const { createTwoShellFleet, normalizeRepositories } = require('../lib/two-shell-fleet.cjs');
const { createStore } = require('../lib/store.cjs');

// All credentials, responses, DNS answers, and Git executions are synthetic.
const TOKEN = 'synthetic-gitlab-token-never-real';
const COMMIT = 'd'.repeat(40);
const PUBLIC = '172.65.251.78';
const PRIVATE = '10.20.30.40';
const SELF = 'https://git.corp.example:8443/gitlab';
const b64 = value => Buffer.from(value).toString('base64');
const json = (data, headers = {}) =>
  new Response(JSON.stringify(data), {
    status: 200,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
const project = (n, fields = {}) => ({
  id: n,
  name: `Service ${n}`,
  path: `svc-${n}`,
  path_with_namespace: `acme/platform/team/svc-${n}`,
  default_branch: 'main',
  archived: false,
  web_url: 'https://evil.test/ignored',
  http_url_to_repo: 'https://evil.test/ignored.git',
  _links: { self: 'https://evil.test/next' },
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
  for (const secret of [TOKEN, b64(`oauth2:${TOKEN}`)])
    assert.equal(text.includes(secret), false, 'secret must not be exposed');
}
async function rejectsCode(action, code) {
  await assert.rejects(action, error => {
    assert.equal(error.code, code);
    noSecret(error);
    return true;
  });
}
function page(items, url, headers) {
  const number = Number(url.searchParams.get('page')),
    size = Number(url.searchParams.get('per_page'));
  const values = items.slice((number - 1) * size, number * size),
    more = number * size < items.length;
  return { values, headers: headers(number, more, Math.max(1, Math.ceil(items.length / size))) };
}

function fixture(t, settings = {}) {
  const requests = [],
    executions = [],
    lookups = [],
    directories = new Set();
  const projects = settings.projects || [project(1)];
  const branchNames = settings.branchNames || ['main', 'release/1.0'];
  const fetch = async (url, init) => {
    requests.push({ url, init: { ...init, headers: { ...init.headers } } });
    const parsed = new URL(url);
    if (settings.handle) {
      const response = await settings.handle(parsed, init);
      if (response !== undefined) return response;
    }
    const at = parsed.pathname.indexOf('/api/v4/');
    const route = at >= 0 ? parsed.pathname.slice(at + 8) : '';
    if (route === 'projects' || /^groups\/[^/]+\/projects$/.test(route)) {
      // Projects carry x-next-page (empty on the last page) and x-total-pages.
      const { values, headers } = page(projects, parsed, (number, more, total) => ({
        'x-next-page': more ? String(number + 1) : '',
        'x-total-pages': String(total),
      }));
      return json(values, headers);
    }
    if (/^projects\/\d+\/repository\/branches$/.test(route)) {
      // Branches exercise x-total-pages alone, as GitLab sends for some proxies and older versions.
      const { values, headers } = page(branchNames, parsed, (_number, _more, total) => ({
        'x-total-pages': String(total),
      }));
      return json(
        values.map(name => ({
          name,
          commit: { id: COMMIT },
          web_url: 'https://evil.test/ignored',
        })),
        headers,
      );
    }
    const branch = /^projects\/\d+\/repository\/branches\/([^/]+)$/.exec(route);
    if (branch) return json({ name: decodeURIComponent(branch[1]), commit: { id: COMMIT } });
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

describe('GitLab source connections', () => {
  it('documents GitLab as one provider with an optional base URL and group', () => {
    assert.equal(CAPABILITIES.providers.gitlab.apiOrigin, 'https://gitlab.com');
    assert.equal(CAPABILITIES.providers.gitlab.baseUrlOptional, true);
    assert.equal(CAPABILITIES.providers.gitlab.organizationOptional, true);
    assert.match(CAPABILITIES.providers.gitlab.tokenPermissions, /read_api and read_repository/);
    assert.ok(CAPABILITIES.customHosts.includes('gitlab'));
    assert.ok(Object.isFrozen(CAPABILITIES.providers.gitlab));
  });

  it('connects to gitlab.com, pages nested projects by header without following response links, and clones with a scoped oauth2 header', async t => {
    const f = fixture(t, {
      branch: 'release/1.0',
      projects: Array.from({ length: 150 }, (_, i) => project(i + 1)),
      branchNames: Array.from(
        { length: 130 },
        (_, i) => `feature/b${String(i).padStart(3, '0')}`,
      ).concat('main', 'release/1.0'),
    });
    const connection = await f.managers.connect({ provider: 'gitlab', token: TOKEN });
    assert.deepEqual(connection, {
      id: connection.id,
      provider: 'gitlab',
      label: 'GitLab · gitlab.com',
      account: 'gitlab.com',
      host: 'gitlab.com',
    });
    const first = new URL(f.requests[0].url);
    assert.equal(`${first.origin}${first.pathname}`, 'https://gitlab.com/api/v4/projects');
    assert.deepEqual(Object.fromEntries(first.searchParams), {
      membership: 'true',
      archived: 'false',
      per_page: '100',
      page: '1',
      order_by: 'path',
      sort: 'asc',
    });
    assert.equal(f.requests[0].init.headers.Authorization, `Bearer ${TOKEN}`);
    assert.equal(f.requests[0].init.method, 'GET');
    assert.equal(f.requests[0].init.allowPrivate, undefined, 'gitlab.com is a fixed public origin');
    assert.equal(f.requests[0].init.customHost, undefined);
    const repos = await f.managers.repositories(connection.id);
    assert.equal(repos.repositories.length, 100);
    assert.equal(repos.hasMore, true);
    assert.deepEqual(repos.repositories[0], {
      id: '1',
      name: 'Service 1',
      fullName: 'acme/platform/team/svc-1',
      defaultBranch: 'main',
      webUrl: 'https://gitlab.com/acme/platform/team/svc-1',
    });
    const second = await f.managers.repositories(connection.id, { page: 2 });
    assert.equal(second.repositories.length, 50);
    assert.equal(second.hasMore, false);
    assert.equal(new URL(f.requests[1].url).searchParams.get('page'), '2');
    assert.ok(f.requests.every(request => !request.url.includes('evil.test')));

    // Branches: page 2 is fetched directly by number; hasMore comes from x-total-pages.
    const branchesPage1 = await f.managers.branches(connection.id, '1');
    assert.equal(branchesPage1.branches.length, 100);
    assert.equal(branchesPage1.hasMore, true);
    const branchesPage2 = await f.managers.branches(connection.id, '1', { page: 2 });
    assert.deepEqual(
      branchesPage2.branches.slice(-2).map(item => item.name),
      ['main', 'release/1.0'],
    );
    assert.equal(branchesPage2.hasMore, false);
    const branchRequest = new URL(f.requests.at(-1).url);
    assert.equal(branchRequest.pathname, '/api/v4/projects/1/repository/branches');
    assert.equal(branchRequest.searchParams.get('page'), '2');

    const checkout = await f.managers.checkout(connection.id, {
      repositoryId: '1',
      branch: 'release/1.0',
    });
    assert.ok(
      f.requests
        .at(-1)
        .url.startsWith('https://gitlab.com/api/v4/projects/1/repository/branches/release%2F1.0'),
    );
    assert.deepEqual(checkout.provenance, {
      provider: 'gitlab',
      repository: 'acme/platform/team/svc-1',
      branch: 'release/1.0',
      commit: COMMIT,
      webUrl: 'https://gitlab.com/acme/platform/team/svc-1',
    });
    const clone = f.executions.find(item => item.args.includes('clone'));
    assert.ok(clone.args.includes('https://gitlab.com/acme/platform/team/svc-1.git'));
    const settings = config(clone.env);
    assert.equal(
      settings.get('http.https://gitlab.com/acme/platform/team/svc-1.git.extraHeader'),
      `Authorization: Basic ${b64(`oauth2:${TOKEN}`)}`,
    );
    assert.equal(
      [...settings.keys()].filter(key => key.endsWith('.extraHeader') && key !== 'http.extraHeader')
        .length,
      1,
      'the header is scoped to the clone URL only',
    );
    assert.equal(settings.get('http.extraHeader'), '');
    assert.equal(settings.get('http.curloptResolve'), `gitlab.com:443:${PUBLIC}`);
    assert.deepEqual(f.lookups, ['gitlab.com']);
    for (const execution of f.executions.filter(item => !item.args.includes('clone'))) {
      assert.equal(
        [...config(execution.env).keys()].some(key => key.startsWith('http.https://')),
        false,
      );
    }
    const credential = f.managers.credential(connection.id);
    assert.deepEqual(
      { ...credential, token: '[set]' },
      { provider: 'gitlab', token: '[set]', account: 'gitlab.com', apiBase: 'https://gitlab.com' },
    );
    noSecret(f.managers.list());
    noSecret(checkout);
    await fs.rm(checkout.tempDir, { recursive: true, force: true });
  });

  it('connects to a self-managed base URL with a port and relative URL root, filters by group, and checks out the default branch', async t => {
    const f = fixture(t, {
      address: PRIVATE,
      branch: 'develop',
      projects: [
        project(7, { path_with_namespace: 'acme/platform/api', default_branch: 'develop' }),
        project(8, { path_with_namespace: 'acme/web' }),
      ],
    });
    const connection = await f.managers.connect({
      provider: 'gitlab',
      token: TOKEN,
      baseUrl: 'https://Git.Corp.Example:8443/gitlab/',
      organization: 'Acme/Platform',
    });
    assert.deepEqual(connection, {
      id: connection.id,
      provider: 'gitlab',
      label: 'GitLab · git.corp.example:8443 · acme/platform',
      account: 'git.corp.example:8443',
      host: 'git.corp.example:8443',
    });
    const first = new URL(f.requests[0].url);
    assert.equal(first.origin, 'https://git.corp.example:8443');
    assert.equal(first.pathname, '/gitlab/api/v4/groups/acme%2Fplatform/projects');
    assert.deepEqual(Object.fromEntries(first.searchParams), {
      include_subgroups: 'true',
      archived: 'false',
      per_page: '100',
      page: '1',
      order_by: 'path',
      sort: 'asc',
    });
    assert.equal(f.requests[0].init.allowPrivate, true);
    assert.equal(f.requests[0].init.customHost, true);
    const { repositories, hasMore } = await f.managers.repositories(connection.id);
    assert.equal(hasMore, false);
    assert.deepEqual(
      repositories.map(repo => [repo.id, repo.fullName, repo.webUrl]),
      [
        ['7', 'acme/platform/api', `${SELF}/acme/platform/api`],
        ['8', 'acme/web', `${SELF}/acme/web`],
      ],
    );
    const checkout = await f.managers.checkout(connection.id, { repositoryId: '7' });
    assert.equal(checkout.provenance.branch, 'develop');
    const clone = f.executions.find(item => item.args.includes('clone'));
    assert.ok(clone.args.includes(`${SELF}/acme/platform/api.git`));
    const settings = config(clone.env);
    assert.equal(
      settings.get(`http.${SELF}/acme/platform/api.git.extraHeader`),
      `Authorization: Basic ${b64(`oauth2:${TOKEN}`)}`,
    );
    assert.equal(settings.get('http.curloptResolve'), `git.corp.example:8443:${PRIVATE}`);
    assert.deepEqual(
      { ...f.managers.credential(connection.id), token: '[set]' },
      {
        provider: 'gitlab',
        token: '[set]',
        account: 'git.corp.example:8443',
        organization: 'acme/platform',
        apiBase: SELF,
      },
    );
    assert.ok(f.requests.every(request => request.url.startsWith(`${SELF}/api/v4/`)));
    await fs.rm(checkout.tempDir, { recursive: true, force: true });
  });

  it('treats an empty base URL and group as gitlab.com with every member project, and a short page without headers as the last', async t => {
    const f = fixture(t, {
      handle: url =>
        url.pathname === '/api/v4/projects'
          ? new Response(JSON.stringify([project(1)]), {
              status: 200,
              headers: { 'Content-Type': 'application/json' },
            })
          : undefined,
    });
    const connection = await f.managers.connect({
      provider: 'gitlab',
      token: TOKEN,
      baseUrl: '',
      organization: '',
    });
    assert.equal(connection.label, 'GitLab · gitlab.com');
    assert.equal((await f.managers.repositories(connection.id)).hasMore, false);
    const explicit = await f.managers.connect({
      provider: 'gitlab',
      token: TOKEN,
      baseUrl: 'https://GITLAB.com/',
    });
    assert.equal(explicit.account, 'gitlab.com');
    assert.equal(f.requests.at(-1).init.customHost, undefined);
  });

  it('keeps a hosted profile worker off private networks, refuses loopback, and never lets gitlab.com resolve privately', async t => {
    const real = createSourceManagers({
      allowPrivateHosts: false,
      lookup: async () => [{ address: PRIVATE, family: 4 }],
    });
    await rejectsCode(
      () => real.connect({ provider: 'gitlab', token: TOKEN, baseUrl: SELF }),
      'SCM_PRIVATE_HOST',
    );
    const loopback = createSourceManagers({
      allowPrivateHosts: true,
      lookup: async () => [{ address: '127.0.0.1', family: 4 }],
    });
    await rejectsCode(
      () => loopback.connect({ provider: 'gitlab', token: TOKEN, baseUrl: SELF }),
      'SCM_PROVIDER_FAILED',
    );
    const linkLocal = createSourceManagers({
      allowPrivateHosts: true,
      lookup: async () => [{ address: '169.254.169.254', family: 4 }],
    });
    await rejectsCode(
      () => linkLocal.connect({ provider: 'gitlab', token: TOKEN, baseUrl: SELF }),
      'SCM_PROVIDER_FAILED',
    );
    const cloud = createSourceManagers({
      allowPrivateHosts: true,
      lookup: async () => [{ address: PRIVATE, family: 4 }],
    });
    await rejectsCode(
      () => cloud.connect({ provider: 'gitlab', token: TOKEN }),
      'SCM_PROVIDER_FAILED',
    );

    // The checkout pins DNS separately from the API transport, and applies the same rule.
    const pinned = fixture(t, { address: PRIVATE, allowPrivateHosts: false });
    const connection = await pinned.managers.connect({
      provider: 'gitlab',
      token: TOKEN,
      baseUrl: SELF,
    });
    assert.equal(pinned.requests[0].init.allowPrivate, undefined);
    assert.equal(pinned.requests[0].init.customHost, true);
    await rejectsCode(
      () => pinned.managers.checkout(connection.id, { repositoryId: '1' }),
      'SCM_PRIVATE_HOST',
    );
    assert.equal(pinned.executions.length, 0);
    assert.deepEqual(pinned.lookups, ['git.corp.example']);

    // Without an explicit option, THREATLINT_PROFILE_WORKER keeps private networks closed unless the operator opts in.
    const previous = {
      worker: process.env.THREATLINT_PROFILE_WORKER,
      allow: process.env.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS,
    };
    t.after(() => {
      for (const [key, name] of [
        ['worker', 'THREATLINT_PROFILE_WORKER'],
        ['allow', 'THREATLINT_SCM_ALLOW_PRIVATE_HOSTS'],
      ]) {
        if (previous[key] === undefined) delete process.env[name];
        else process.env[name] = previous[key];
      }
    });
    const seen = [];
    const fetch = async (url, init) => {
      seen.push(init.allowPrivate);
      return json([project(1)], { 'x-next-page': '' });
    };
    process.env.THREATLINT_PROFILE_WORKER = '1';
    delete process.env.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS;
    await createSourceManagers({ fetch }).connect({
      provider: 'gitlab',
      token: TOKEN,
      baseUrl: SELF,
    });
    process.env.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS = '1';
    await createSourceManagers({ fetch }).connect({
      provider: 'gitlab',
      token: TOKEN,
      baseUrl: SELF,
    });
    assert.deepEqual(seen, [undefined, true]);
  });

  it('validates the group and base URL before any request', async t => {
    const f = fixture(t);
    const invalid = [
      [
        { provider: 'gitlab', token: TOKEN, organization: 'https://gitlab.com/acme' },
        'SCM_INVALID_ORGANIZATION',
      ],
      [
        { provider: 'gitlab', token: TOKEN, organization: 'acme/../root' },
        'SCM_INVALID_ORGANIZATION',
      ],
      [{ provider: 'gitlab', token: TOKEN, organization: '-acme' }, 'SCM_INVALID_ORGANIZATION'],
      [{ provider: 'gitlab', token: TOKEN, organization: 'acme/' }, 'SCM_INVALID_ORGANIZATION'],
      [
        {
          provider: 'gitlab',
          token: TOKEN,
          organization: Array.from({ length: 21 }, (_, i) => `g${i}`).join('/'),
        },
        'SCM_INVALID_ORGANIZATION',
      ],
      [
        { provider: 'gitlab', token: TOKEN, organization: 'a'.repeat(256) },
        'SCM_INVALID_ORGANIZATION',
      ],
      [{ provider: 'gitlab', token: TOKEN, organization: 42 }, 'SCM_INVALID_ORGANIZATION'],
      [
        { provider: 'gitlab', token: TOKEN, baseUrl: 'http://git.corp.example' },
        'SCM_INVALID_HOST',
      ],
      [
        { provider: 'gitlab', token: TOKEN, baseUrl: 'https://user:pass@git.corp.example' },
        'SCM_INVALID_HOST',
      ],
      [{ provider: 'gitlab', token: TOKEN, baseUrl: 'https://10.0.0.5' }, 'SCM_INVALID_HOST'],
      [
        { provider: 'gitlab', token: TOKEN, baseUrl: 'https://git.corp.example/?x=1' },
        'SCM_INVALID_HOST',
      ],
      [
        { provider: 'gitlab', token: TOKEN, baseUrl: 'https://git.corp.example/#top' },
        'SCM_INVALID_HOST',
      ],
      [
        { provider: 'gitlab', token: TOKEN, baseUrl: 'https://gitlab.com:8443' },
        'SCM_INVALID_HOST',
      ],
      [
        { provider: 'gitlab', token: TOKEN, baseUrl: 'https://gitlab.com/gitlab' },
        'SCM_INVALID_HOST',
      ],
      [{ provider: 'gitlab', token: TOKEN, email: 'dev@example.test' }, 'SCM_INVALID_EMAIL'],
      [{ provider: 'gitlab', token: 'short' }, 'SCM_INVALID_TOKEN'],
      [{ provider: 'gitlab', token: TOKEN, host: 'https://evil.test' }, 'SCM_INVALID_INPUT'],
    ];
    for (const [input, code] of invalid) await rejectsCode(() => f.managers.connect(input), code);
    assert.equal(f.requests.length, 0);
  });

  it('rejects forged project metadata, inconsistent paging, and token echoes', async t => {
    for (const bad of [
      project(1, { id: '1' }),
      project(1, { path_with_namespace: '../escape' }),
      project(1, { path_with_namespace: 'solo' }),
      project(1, { path_with_namespace: Array.from({ length: 22 }, (_, i) => `g${i}`).join('/') }),
      project(1, { path_with_namespace: 'acme/x y' }),
      project(1, { name: TOKEN }),
      project(1, { default_branch: 'refs/heads/main' }),
    ]) {
      const f = fixture(t, { projects: [bad] });
      await rejectsCode(
        () => f.managers.connect({ provider: 'gitlab', token: TOKEN }),
        'SCM_INVALID_RESPONSE',
      );
    }
    const skipped = fixture(t, {
      handle: url =>
        url.pathname === '/api/v4/projects'
          ? json([project(1)], { 'x-next-page': '7' })
          : undefined,
    });
    await rejectsCode(
      () => skipped.managers.connect({ provider: 'gitlab', token: TOKEN }),
      'SCM_INVALID_RESPONSE',
    );
    const archived = fixture(t, { projects: [project(1, { archived: true }), project(2)] });
    const connection = await archived.managers.connect({ provider: 'gitlab', token: TOKEN });
    assert.deepEqual(
      (await archived.managers.repositories(connection.id)).repositories.map(repo => repo.id),
      ['2'],
    );
  });
});

describe('GitLab source links', () => {
  it('reads gitlab.com links with nested groups and /-/ paths', () => {
    assert.deepEqual(sourceLink('https://gitlab.com/acme/platform/team/api'), {
      url: 'https://gitlab.com/acme/platform/team/api',
      provider: 'gitlab',
      organization: 'gitlab.com',
      repository: 'acme/platform/team/api',
    });
    assert.deepEqual(sourceLink('https://gitlab.com/acme/api/-/tree/release/1.0'), {
      url: 'https://gitlab.com/acme/api',
      provider: 'gitlab',
      organization: 'gitlab.com',
      repository: 'acme/api',
    });
    assert.equal(sourceLink('https://gitlab.com/acme/api.git').repository, 'acme/api');
    for (const url of [
      'https://gitlab.com/acme',
      'https://gitlab.com:8443/acme/api',
      'https://token@gitlab.com/acme/api',
      'https://gitlab.com/acme/api?ref=main',
      `https://gitlab.com/${Array.from({ length: 22 }, (_, i) => `g${i}`).join('/')}`,
    ])
      assert.throws(() => sourceLink(url), url);
  });

  it('reads self-managed links by /-/ or by a connected GitLab host, and keeps Bitbucket Data Center links', () => {
    assert.deepEqual(sourceLink(`${SELF}/acme/api/-/tree/main`), {
      url: `${SELF}/acme/api`,
      provider: 'gitlab',
      organization: 'git.corp.example:8443',
      repository: 'gitlab/acme/api',
    });
    assert.throws(() => sourceLink('https://git.corp.example/acme/platform/api'));
    const gitlab = [{ provider: 'gitlab', account: 'git.corp.example', host: 'git.corp.example' }];
    assert.deepEqual(sourceLink('https://git.corp.example/acme/platform/api', gitlab), {
      url: 'https://git.corp.example/acme/platform/api',
      provider: 'gitlab',
      organization: 'git.corp.example',
      repository: 'acme/platform/api',
    });
    assert.equal(
      sourceLink('https://bb.corp.example/projects/PAY/repos/svc/browse', gitlab).provider,
      'bitbucket-server',
    );
    const both = [
      ...gitlab,
      { provider: 'bitbucket-server', account: 'git.corp.example', host: 'git.corp.example' },
    ];
    assert.equal(
      sourceLink('https://git.corp.example/bitbucket/scm/pay/svc.git', both).provider,
      'bitbucket-server',
    );
    assert.equal(sourceLink('https://git.corp.example/gitlab/acme/api', both).provider, 'gitlab');
    assert.throws(() => sourceLink('https://evil.test/org/repo'));
  });

  it('resolves a self-managed link with a relative URL root through the matching connection webUrl', async () => {
    const calls = [];
    const scm = {
      list: () => [
        {
          id: 'gl',
          provider: 'gitlab',
          account: 'git.corp.example:8443',
          host: 'git.corp.example:8443',
        },
        { id: 'other', provider: 'gitlab', account: 'gitlab.com', host: 'gitlab.com' },
      ],
      repositories: async id => {
        calls.push(['repositories', id]);
        return {
          repositories: [{ id: '7', fullName: 'acme/api', webUrl: `${SELF}/acme/api` }],
          page: 1,
          hasMore: false,
        };
      },
      checkout: async (id, input) => {
        calls.push(['checkout', id, input]);
        return {
          repoPath: '/managed/repo',
          tempDir: '/managed',
          provenance: { provider: 'gitlab', repository: 'acme/api' },
        };
      },
    };
    const store = createStore(null);
    const result = await createSourceResolver({ scm, store })(
      `${SELF}/acme/api/-/tree/main`,
      'main',
    );
    assert.deepEqual(calls, [
      ['repositories', 'gl'],
      ['checkout', 'gl', { repositoryId: '7', branch: 'main' }],
    ]);
    assert.equal(store.sessions.get(result.id).provenance.provider, 'gitlab');
  });
});

describe('GitLab in MCP and *-Shell fleet reviews', () => {
  it('accepts gitlab in connect_source with a base URL and group path', async () => {
    const tools = new Map();
    const sources = {
      providers: () => CAPABILITIES,
      list: async () => [],
      connect: async input => input,
      reconnect: async () => [],
      disconnect: () => true,
    };
    registerSourceTools({
      tool: (name, description, schema, action) => tools.set(name, { description, schema, action }),
      z,
      id: z.string().min(1).max(200),
      sources,
    });
    const connect = tools.get('connect_source'),
      schema = z.object(connect.schema);
    const input = {
      provider: 'gitlab',
      token: TOKEN,
      organization: 'acme/platform/team',
      baseUrl: SELF,
      confirm: true,
    };
    assert.deepEqual(await connect.action(schema.parse(input)), {
      provider: 'gitlab',
      token: TOKEN,
      organization: 'acme/platform/team',
      baseUrl: SELF,
    });
    assert.deepEqual(schema.shape.provider.options, [
      'github',
      'azure-devops',
      'bitbucket',
      'bitbucket-server',
      'gitlab',
    ]);
    assert.match(schema.shape.baseUrl.description, /GitLab Self-Managed/);
    assert.match(schema.shape.organization.description, /GitLab group/);
    assert.equal(schema.safeParse({ ...input, organization: 'g'.repeat(255) }).success, true);
    assert.equal(schema.safeParse({ ...input, provider: 'gitea' }).success, false);
  });

  it('names nested GitLab repositories by full path', () => {
    const connection = { provider: 'gitlab', account: 'gitlab.com' };
    assert.deepEqual(
      normalizeRepositories(['acme/platform/team/api', 'acme/web', 'acme/web'], connection),
      ['acme/platform/team/api', 'acme/web'],
    );
    for (const bad of [
      ['api'],
      ['acme/../etc'],
      ['acme/x y'],
      [Array.from({ length: 22 }, (_, i) => `g${i}`).join('/')],
    ]) {
      assert.throws(
        () => normalizeRepositories(bad, connection),
        /GitLab repositories by their full path/,
      );
    }
  });

  it('collects a selected nested GitLab repository with the instance base URL and group handed to the collector only', async t => {
    const GITLAB = {
      id: '33333333-3333-4333-8333-333333333333',
      provider: 'gitlab',
      label: 'GitLab · git.corp.example:8443 · acme',
      account: 'git.corp.example:8443',
      connected: true,
    };
    const directory = fsSync.mkdtempSync(path.join(os.tmpdir(), 'gitlab-xshell-test-'));
    const record = path.join(directory, 'record.json');
    const previous = { mode: process.env.FAKE_XSHELL_MODE, record: process.env.FAKE_XSHELL_RECORD };
    process.env.FAKE_XSHELL_MODE = 'ok';
    process.env.FAKE_XSHELL_RECORD = record;
    const facade = { list: async () => [GITLAB] };
    Object.defineProperty(facade, 'credentialFor', {
      enumerable: false,
      value: async () => ({
        provider: 'gitlab',
        token: TOKEN,
        account: GITLAB.account,
        apiBase: SELF,
        organization: 'acme',
      }),
    });
    const store = createStore(null);
    const pipeline = {
      async run(message, send) {
        const report = {
          id: 'report-gl',
          agentId: message.agentIds[0],
          title: '*-Shell fleet review',
          findings: [],
        };
        send({ type: 'agent_complete', ...report, report });
        return 'done';
      },
    };
    const fleet = createTwoShellFleet({
      sources: facade,
      store,
      pipeline,
      integrations: {
        twoShellCommand: [
          process.execPath,
          path.join(__dirname, 'fixtures', 'fake-xshell-cli.cjs'),
        ],
        tmpdir: directory,
      },
    });
    t.after(async () => {
      await fleet.close();
      for (const [key, name] of [
        ['mode', 'FAKE_XSHELL_MODE'],
        ['record', 'FAKE_XSHELL_RECORD'],
      ]) {
        if (previous[key] === undefined) delete process.env[name];
        else process.env[name] = previous[key];
      }
      fsSync.rmSync(directory, { recursive: true, force: true });
    });
    const { id } = await fleet.start({
      provider: 'claude',
      model: 'claude-opus-5-5',
      apiKey: 'sk-ant-synthetic-provider-key-0000000009',
      connections: [
        { connectionId: GITLAB.id, repositories: ['acme/platform/team/api'], branches: ['main'] },
      ],
    });
    const end = Date.now() + 15_000;
    while (fleet.get(id).status === 'running') {
      if (Date.now() > end) throw new Error('review did not finish');
      await new Promise(resolve => setTimeout(resolve, 25));
    }
    const job = fleet.get(id);
    assert.equal(job.status, 'completed', job.error);
    assert.deepEqual(job.selection, [
      {
        connectionId: GITLAB.id,
        provider: 'gitlab',
        label: GITLAB.label,
        repositories: ['acme/platform/team/api'],
        branches: ['main'],
      },
    ]);
    const seen = JSON.parse(fsSync.readFileSync(record, 'utf8'));
    assert.deepEqual(seen.targets.connections, [
      { connection: GITLAB.id, repositories: ['acme/platform/team/api'], branches: ['main'] },
    ]);
    assert.deepEqual(JSON.parse(seen.credentials).connections, [
      { id: GITLAB.id, provider: 'gitlab', token: TOKEN, organization: 'acme', apiBase: SELF },
    ]);
    noSecret(JSON.stringify([fleet.list(), job]));
    await assert.rejects(
      fleet.start({
        provider: 'claude',
        model: 'claude-opus-5-5',
        apiKey: 'sk-ant-synthetic-provider-key-0000000009',
        connections: [{ connectionId: GITLAB.id, repositories: ['api'] }],
      }),
      /GitLab repositories by their full path/,
    );
  });
});
