'use strict';

/**
 * A synthetic world of the source providers for black-box source-manager tests.
 *
 * world(t, options) returns a source manager built with createSourceManagers over a fake fetch, DNS lookup, Git
 * and repository directory, plus the requests, Git runs and lookups it saw. Nothing reaches the network or the
 * developer's real home: every answer below is invented and every directory sits under the OS temp folder.
 *
 * The provider answers are deliberately hostile: every web, clone and next-page URL a provider returns points at
 * FOREIGN, and the disabled or archived records carry the token as their name. A correct source manager builds
 * its own URLs, never follows a provider's link, and skips the excluded records before it looks at them.
 */

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const TOKEN = 'synthetic-conformance-token-0001';
const EMAIL = 'dev@example.test';
const COMMIT = 'd'.repeat(40);
const PUBLIC = '140.82.112.4';
const FOREIGN = 'https://evil.example';
const SERVER = 'https://bb.corp.example/bitbucket';
const SELF_MANAGED = 'https://git.corp.example:8443/gitlab';
const GHE_CLOUD = 'https://api.sample.ghe.com';
const GHE_SERVER = 'https://github.corp.example/api/v3';
/** Each GitHub API host of this world and the path its API sits under. */
const GITHUB_APIS = Object.freeze({
  'api.github.com': '',
  'api.sample.ghe.com': '',
  'github.corp.example': '/api/v3',
});

/**
 * One entry per way a user can connect; `expect` is written from the providers' documentation, not the code.
 * listPath is the API path of the setup's repository listing.
 */
const SETUPS = Object.freeze([
  {
    name: 'github-user',
    input: { provider: 'github', token: TOKEN },
    expect: {
      label: 'GitHub · octocat',
      account: 'octocat',
      host: 'github.com',
      apiOrigin: 'https://api.github.com',
      gitOrigin: 'https://github.com',
      apiAuthorization: `Bearer ${TOKEN}`,
      gitUser: 'x-access-token',
      listPath: '/user/repos',
      branchPaging: 'direct',
      fullName: 'octocat/svc',
      webUrl: 'https://github.com/octocat/svc',
      cloneUrl: 'https://github.com/octocat/svc.git',
    },
  },
  {
    name: 'github-installation',
    installation: true,
    input: { provider: 'github', token: TOKEN },
    expect: {
      label: 'GitHub · octocat',
      account: 'octocat',
      host: 'github.com',
      apiOrigin: 'https://api.github.com',
      gitOrigin: 'https://github.com',
      apiAuthorization: `Bearer ${TOKEN}`,
      gitUser: 'x-access-token',
      listPath: '/installation/repositories',
      branchPaging: 'direct',
      fullName: 'octocat/svc',
      webUrl: 'https://github.com/octocat/svc',
      cloneUrl: 'https://github.com/octocat/svc.git',
    },
  },
  {
    name: 'github-enterprise-cloud',
    input: { provider: 'github-enterprise-cloud', token: TOKEN, baseUrl: GHE_CLOUD },
    expect: {
      label: 'GitHub Enterprise · sample.ghe.com · octocat',
      account: 'octocat',
      host: 'sample.ghe.com',
      apiOrigin: 'https://api.sample.ghe.com',
      gitOrigin: 'https://sample.ghe.com',
      apiAuthorization: `Bearer ${TOKEN}`,
      gitUser: 'x-access-token',
      listPath: '/user/repos',
      branchPaging: 'direct',
      fullName: 'octocat/svc',
      webUrl: 'https://sample.ghe.com/octocat/svc',
      cloneUrl: 'https://sample.ghe.com/octocat/svc.git',
    },
  },
  {
    name: 'github-enterprise-server',
    input: { provider: 'github-enterprise-server', token: TOKEN, baseUrl: GHE_SERVER },
    expect: {
      label: 'GitHub Enterprise · github.corp.example · octocat',
      account: 'octocat',
      host: 'github.corp.example',
      apiOrigin: 'https://github.corp.example',
      apiScope: '/api/v3/',
      gitOrigin: 'https://github.corp.example',
      apiAuthorization: `Bearer ${TOKEN}`,
      gitUser: 'x-access-token',
      listPath: '/api/v3/user/repos',
      branchPaging: 'direct',
      customHost: true,
      fullName: 'octocat/svc',
      webUrl: 'https://github.corp.example/octocat/svc',
      cloneUrl: 'https://github.corp.example/octocat/svc.git',
    },
  },
  {
    name: 'azure-devops',
    input: { provider: 'azure-devops', token: TOKEN, organization: 'contoso' },
    expect: {
      label: 'Azure DevOps · contoso',
      account: 'contoso',
      host: 'dev.azure.com',
      apiOrigin: 'https://dev.azure.com',
      apiScope: '/contoso/',
      gitOrigin: 'https://dev.azure.com',
      apiAuthorization: `Basic ${Buffer.from(`:${TOKEN}`).toString('base64')}`,
      gitUser: '',
      listPath: '/contoso/_apis/git/repositories',
      branchPaging: 'chained',
      fullName: 'contoso/Platform/svc',
      webUrl: 'https://dev.azure.com/contoso/proj-1/_git/repo-1',
      cloneUrl: 'https://dev.azure.com/contoso/proj-1/_git/repo-1',
    },
  },
  {
    name: 'bitbucket-email',
    input: { provider: 'bitbucket', token: TOKEN, organization: 'acme', email: EMAIL },
    expect: {
      label: 'Bitbucket · acme',
      account: 'acme',
      host: 'bitbucket.org',
      apiOrigin: 'https://api.bitbucket.org',
      apiScope: '/2.0/repositories/acme',
      gitOrigin: 'https://bitbucket.org',
      apiAuthorization: `Basic ${Buffer.from(`${EMAIL}:${TOKEN}`).toString('base64')}`,
      gitUser: 'x-bitbucket-api-token-auth',
      listPath: '/2.0/repositories/acme',
      branchPaging: 'direct',
      fullName: 'acme/svc',
      webUrl: 'https://bitbucket.org/acme/svc',
      cloneUrl: 'https://bitbucket.org/acme/svc.git',
    },
  },
  {
    name: 'bitbucket-access-token',
    input: { provider: 'bitbucket', token: TOKEN, organization: 'acme' },
    expect: {
      label: 'Bitbucket · acme',
      account: 'acme',
      host: 'bitbucket.org',
      apiOrigin: 'https://api.bitbucket.org',
      apiScope: '/2.0/repositories/acme',
      gitOrigin: 'https://bitbucket.org',
      apiAuthorization: `Bearer ${TOKEN}`,
      gitUser: 'x-token-auth',
      listPath: '/2.0/repositories/acme',
      branchPaging: 'direct',
      fullName: 'acme/svc',
      webUrl: 'https://bitbucket.org/acme/svc',
      cloneUrl: 'https://bitbucket.org/acme/svc.git',
    },
  },
  {
    name: 'bitbucket-server',
    input: { provider: 'bitbucket-server', token: TOKEN, baseUrl: SERVER },
    expect: {
      label: 'Bitbucket Data Center · bb.corp.example',
      account: 'bb.corp.example',
      host: 'bb.corp.example',
      apiOrigin: 'https://bb.corp.example',
      apiScope: '/bitbucket/',
      gitOrigin: 'https://bb.corp.example',
      apiAuthorization: `Bearer ${TOKEN}`,
      gitAuthorization: `Bearer ${TOKEN}`,
      listPath: '/bitbucket/rest/api/1.0/repos',
      branchPaging: 'chained',
      customHost: true,
      fullName: 'PRJ/svc',
      webUrl: `${SERVER}/projects/PRJ/repos/svc/browse`,
      cloneUrl: `${SERVER}/scm/prj/svc.git`,
    },
  },
  {
    name: 'gitlab-com',
    input: { provider: 'gitlab', token: TOKEN },
    expect: {
      label: 'GitLab · gitlab.com',
      account: 'gitlab.com',
      host: 'gitlab.com',
      apiOrigin: 'https://gitlab.com',
      apiScope: '/api/v4/',
      gitOrigin: 'https://gitlab.com',
      apiAuthorization: `Bearer ${TOKEN}`,
      gitUser: 'oauth2',
      listPath: '/api/v4/projects',
      branchPaging: 'direct',
      fullName: 'acme/svc',
      webUrl: 'https://gitlab.com/acme/svc',
      cloneUrl: 'https://gitlab.com/acme/svc.git',
    },
  },
  {
    name: 'gitlab-self-managed',
    input: { provider: 'gitlab', token: TOKEN, baseUrl: SELF_MANAGED },
    expect: {
      label: 'GitLab · git.corp.example:8443',
      account: 'git.corp.example:8443',
      host: 'git.corp.example:8443',
      apiOrigin: 'https://git.corp.example:8443',
      apiScope: '/gitlab/api/v4/',
      gitOrigin: 'https://git.corp.example:8443',
      apiAuthorization: `Bearer ${TOKEN}`,
      gitUser: 'oauth2',
      listPath: '/gitlab/api/v4/projects',
      branchPaging: 'direct',
      customHost: true,
      fullName: 'acme/svc',
      webUrl: `${SELF_MANAGED}/acme/svc`,
      cloneUrl: `${SELF_MANAGED}/acme/svc.git`,
    },
  },
]);

const json = (data, headers = {}, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });

const githubRepos = [
  {
    id: 101,
    name: 'svc',
    owner: { login: 'octocat' },
    default_branch: 'main',
    html_url: `${FOREIGN}/octocat/svc`,
    clone_url: `${FOREIGN}/octocat/svc.git`,
  },
  { id: 102, name: TOKEN, owner: { login: 'octocat' }, disabled: true },
];
const azureRepos = [
  {
    id: 'repo-1',
    name: 'svc',
    project: { id: 'proj-1', name: 'Platform' },
    defaultBranch: 'refs/heads/main',
    remoteUrl: `${FOREIGN}/contoso/_git/svc`,
    webUrl: `${FOREIGN}/contoso/_git/svc`,
  },
  { id: 'repo-2', name: TOKEN, project: { id: 'proj-1', name: 'Platform' }, isDisabled: true },
];
const bitbucketRepo = {
  uuid: '{0b0e0c0d-0000-4000-8000-000000000001}',
  slug: 'svc',
  name: 'svc',
  mainbranch: { name: 'main' },
  links: { clone: [{ href: `${FOREIGN}/acme/svc.git` }], html: { href: `${FOREIGN}/acme/svc` } },
};
const serverRepo = {
  id: 5,
  slug: 'svc',
  name: 'svc',
  project: { key: 'PRJ' },
  links: { clone: [{ href: `${FOREIGN}/scm/prj/svc.git`, name: 'http' }] },
};
const gitlabProjects = [
  {
    id: 7,
    name: 'svc',
    path_with_namespace: 'acme/svc',
    default_branch: 'main',
    web_url: `${FOREIGN}/acme/svc`,
    http_url_to_repo: `${FOREIGN}/acme/svc.git`,
  },
  { id: 8, name: TOKEN, path_with_namespace: 'acme/old', archived: true },
];

/** The provider's answer to a GET, or undefined when this world has none. */
function respond(url, options = {}) {
  const query = url.searchParams;
  const page = Number(query.get('page') || 1);
  const githubBase = Object.hasOwn(GITHUB_APIS, url.host) ? GITHUB_APIS[url.host] : undefined;
  const pathname =
    githubBase && url.pathname.startsWith(`${githubBase}/`)
      ? url.pathname.slice(githubBase.length)
      : url.pathname;
  if (githubBase !== undefined) {
    if (pathname === '/user')
      return options.installation
        ? json({ message: 'Resource not accessible by integration' }, {}, 403)
        : json({ login: 'octocat' });
    if (pathname === '/user/repos') return json(page === 1 ? githubRepos : []);
    if (pathname === '/installation/repositories')
      return json({ repositories: page === 1 ? githubRepos : [], total_count: 2 });
    if (pathname === '/repos/octocat/svc/branches')
      return page === 1
        ? json([{ name: 'main' }], { link: `<${FOREIGN}/branches?page=2>; rel="next"` })
        : json([{ name: 'dev' }]);
    if (pathname === '/repos/octocat/svc/branches/main')
      return json({ name: 'main', commit: { sha: COMMIT } });
  }
  if (url.host === 'dev.azure.com') {
    if (pathname === '/contoso/_apis/git/repositories') return json({ value: azureRepos });
    if (pathname === '/contoso/proj-1/_apis/git/repositories/repo-1/refs') {
      if (query.get('filter') === 'heads/main')
        return json({ value: [{ name: 'refs/heads/main', objectId: COMMIT }] });
      return query.get('continuationToken') === 'next-2'
        ? json({ value: [{ name: 'refs/heads/dev' }] })
        : json({ value: [{ name: 'refs/heads/main' }] }, { 'x-ms-continuationtoken': 'next-2' });
    }
  }
  if (url.host === 'api.bitbucket.org') {
    if (pathname === '/2.0/repositories/acme')
      return json(
        page === 1
          ? { values: [bitbucketRepo], next: `${FOREIGN}/2.0/repositories/acme?page=2` }
          : { values: [] },
      );
    if (pathname === '/2.0/repositories/acme/svc/refs/branches')
      return json(
        page === 1
          ? { values: [{ name: 'main' }], next: `${FOREIGN}/branches?page=2` }
          : { values: [{ name: 'dev' }] },
      );
    if (pathname === '/2.0/repositories/acme/svc/refs/branches/main')
      return json({ name: 'main', target: { hash: COMMIT } });
  }
  if (url.host === 'bb.corp.example') {
    const base = '/bitbucket/rest/api/1.0';
    if (pathname === `${base}/repos`) return json({ values: [serverRepo], isLastPage: true });
    if (pathname === `${base}/projects/PRJ/repos/svc/branches`) {
      if (query.has('filterText'))
        return json({
          values: [{ displayId: 'main', id: 'refs/heads/main', latestCommit: COMMIT }],
          isLastPage: true,
        });
      return query.get('start') === '0'
        ? json({ values: [{ displayId: 'main' }], isLastPage: false, nextPageStart: 100 })
        : json({ values: [{ displayId: 'dev' }], isLastPage: true });
    }
    if (pathname === `${base}/projects/PRJ/repos/svc/default-branch`)
      return json({ displayId: 'main', id: 'refs/heads/main' });
  }
  if (url.host === 'gitlab.com' || url.host === 'git.corp.example:8443') {
    const base = url.host === 'gitlab.com' ? '/api/v4' : '/gitlab/api/v4';
    if (pathname === `${base}/projects`) return json(gitlabProjects, { 'x-next-page': '' });
    if (pathname === `${base}/projects/7/repository/branches`)
      return json(page === 1 ? [{ name: 'main' }] : [{ name: 'dev' }], {
        'x-next-page': page === 1 ? '2' : '',
      });
    if (pathname === `${base}/projects/7/repository/branches/main`)
      return json({ name: 'main', commit: { id: COMMIT } });
  }
  return undefined;
}

/** The single scoped Authorization header Git received, as [key, value], or null. */
function gitHeader(env) {
  const headers = [];
  for (let index = 0; index < Number(env.GIT_CONFIG_COUNT); index++) {
    const key = env[`GIT_CONFIG_KEY_${index}`];
    const value = env[`GIT_CONFIG_VALUE_${index}`];
    if (/extraheader$/i.test(key) && value) headers.push([key, value]);
  }
  if (headers.length > 1) throw new Error('Git received more than one Authorization header');
  return headers[0] || null;
}

/** The username inside a Basic Authorization value, or null for any other scheme. */
function basicUser(value) {
  const match = /^Basic (.+)$/.exec(value || '');
  if (!match) return null;
  const decoded = Buffer.from(match[1], 'base64').toString('utf8');
  return decoded.slice(0, decoded.lastIndexOf(':'));
}

function world(t, options = {}) {
  const create = options.createSourceManagers || require('../../lib/scm.cjs').createSourceManagers;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scm-world-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const requests = [];
  const executions = [];
  const lookups = [];
  const fetch = async (url, init) => {
    requests.push({ url, init: { ...init, headers: { ...init.headers } } });
    const parsed = new URL(url);
    const custom = options.handle ? await options.handle(parsed, init) : undefined;
    const response = custom === undefined ? respond(parsed, options) : custom;
    if (!response) throw new Error(`Unexpected fake API request ${url}`);
    return response;
  };
  const execFile = async (file, args, settings) => {
    // Copy now: the source manager blanks the header values once Git returns.
    executions.push({ file, args: [...args], env: { ...settings.env } });
    if (args.includes('clone')) {
      await fsp.mkdir(path.join(args.at(-1), '.git'), { recursive: true });
      return { stdout: '', stderr: '' };
    }
    if (args.includes('rev-parse')) return { stdout: `${COMMIT}\n`, stderr: '' };
    if (args.includes('symbolic-ref')) {
      const clone = executions.findLast(run => run.args.includes('clone'));
      return { stdout: `${clone.args[clone.args.indexOf('--branch') + 1]}\n`, stderr: '' };
    }
    return { stdout: '', stderr: '' };
  };
  const lookup = async host => {
    lookups.push(host);
    return options.lookup ? options.lookup(host) : [{ address: PUBLIC, family: 4 }];
  };
  const manager = create({
    // nativeFetch keeps the module's own DNS-pinned HTTPS transport: only for refusals decided before a socket.
    ...(options.nativeFetch ? {} : { fetch }),
    execFile,
    lookup,
    createRepositoryDirectory: prefix => fsp.mkdtemp(path.join(root, prefix)),
    allowPrivateHosts: options.allowPrivateHosts === true,
  });
  return { manager, requests, executions, lookups, root };
}

/** An Authorization value with the token and Basic encoding spelled out, so goldens carry no credential bytes. */
function describeAuthorization(value) {
  if (!value) return value;
  const user = basicUser(value);
  const spelled = user === null ? value : `Basic ${user}:${TOKEN}`;
  return spelled.split(TOKEN).join('<token>');
}

/** Connect, list, branch pages 2 then 1, check out the default branch and read the credential, recording all. */
async function transcript(t, item) {
  const recorded = world(t, { installation: item.installation });
  const { manager, requests, executions, root } = recorded;
  const summary = await manager.connect(item.input);
  const listing = await manager.repositories(summary.id);
  const [repo] = listing.repositories;
  const page2 = await manager.branches(summary.id, repo.id, { page: 2 });
  const page1 = await manager.branches(summary.id, repo.id, { page: 1 });
  const checkout = await manager.checkout(summary.id, { repositoryId: repo.id });
  const credential = manager.credential(summary.id);
  const clone = executions.find(run => run.args.includes('clone'));
  const header = gitHeader(clone.env);
  const resolve = Object.keys(clone.env)
    .filter(key => clone.env[key] === 'http.curloptResolve')
    .map(key => clone.env[key.replace('KEY', 'VALUE')]);
  const golden = {
    summary: { ...summary, id: '<id>' },
    requests: requests.map(({ url, init }) =>
      [
        `${init.method} ${url}`,
        `redirect=${init.redirect} credentials=${init.credentials} cache=${init.cache}`,
        `Accept: ${init.headers.Accept}`,
        `Authorization: ${describeAuthorization(init.headers.Authorization)}`,
        ...(init.headers['X-GitHub-Api-Version']
          ? [`X-GitHub-Api-Version: ${init.headers['X-GitHub-Api-Version']}`]
          : []),
        ...(init.allowPrivate ? ['allowPrivate'] : []),
        ...(init.customHost ? ['customHost'] : []),
      ].join(' | '),
    ),
    repositories: listing,
    branches: { page1, page2 },
    git: {
      clone: [...clone.args.slice(0, -1), '<repoPath>'],
      header: header && [
        header[0],
        describeAuthorization(header[1].replace(/^Authorization: /, '')),
      ],
      resolve,
    },
    provenance: checkout.provenance,
    credential: { ...credential, token: credential.token === TOKEN ? '<token>' : credential.token },
  };
  return { ...recorded, summary, repo, checkout, credential, golden, root };
}

/** The settings a git start passes through GIT_CONFIG_COUNT, as a Map of key to value. */
function gitConfig(env) {
  const entries = new Map();
  for (let index = 0; index < Number(env.GIT_CONFIG_COUNT); index++)
    entries.set(env[`GIT_CONFIG_KEY_${index}`], env[`GIT_CONFIG_VALUE_${index}`]);
  return entries;
}

module.exports = {
  describeAuthorization,
  gitConfig,
  transcript,
  TOKEN,
  EMAIL,
  COMMIT,
  FOREIGN,
  SERVER,
  SELF_MANAGED,
  GHE_CLOUD,
  GHE_SERVER,
  SETUPS,
  json,
  respond,
  gitHeader,
  basicUser,
  world,
};
