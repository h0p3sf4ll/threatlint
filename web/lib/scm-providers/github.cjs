'use strict';

/**
 * GitHub (github.com) for the source manager. The adapter contract, and what the core owns, is written above the
 * ADAPTERS table in ../scm.cjs. A token that /user refuses with 403, or one connected with tokenType
 * 'installation', is a GitHub App installation token: it lists /installation/repositories and is the only kind
 * whose credential can be refreshed in place. Git uses x-access-token; URLs are built from the owner and name on
 * the connection's web origin, never taken from html_url or clone_url. The GitHub Enterprise adapters
 * (github-enterprise-cloud.cjs, github-enterprise-server.cjs) are this adapter with their own endpoint: a
 * connection that has a webBase and apiBase uses them in place of github.com and api.github.com.
 */

const {
  PAGE_SIZE,
  failure,
  segment,
  encode,
  branchName,
  arrayBody,
  header,
  basicAuthorization,
  bearer,
  GITHUB_OWNER,
  fixedEndpoint,
} = require('./shared.cjs');

const GITHUB_WEB = 'https://github.com';
function githubOwner(value) {
  if (typeof value !== 'string' || !GITHUB_OWNER.test(value)) throw failure('SCM_INVALID_RESPONSE');
  return value;
}
/** The optional filter on discovered owners; blank means none. */
function githubOrganization(value) {
  if (value === undefined) return;
  if (typeof value !== 'string' || !GITHUB_OWNER.test(value))
    throw failure('SCM_INVALID_ORGANIZATION');
}
function githubRepository(connection, raw) {
  const id = typeof raw.id === 'number' && Number.isSafeInteger(raw.id) ? String(raw.id) : raw.id;
  if (typeof id !== 'string' || !/^[1-9]\d{0,19}$/.test(id)) throw failure('SCM_INVALID_RESPONSE');
  const owner = githubOwner(raw.owner?.login);
  const name = segment(raw.name);
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(name)) throw failure('SCM_INVALID_RESPONSE');
  const webUrl = `${connection.webBase || GITHUB_WEB}/${encode(owner)}/${encode(name)}`;
  const defaultBranch = raw.default_branch
    ? branchName(raw.default_branch, 'SCM_INVALID_RESPONSE')
    : '';
  const repo = {
    id,
    name,
    fullName: `${owner}/${name}`,
    defaultBranch,
    webUrl,
    cloneUrl: `${webUrl}.git`,
    owner,
  };
  const excluded =
    raw.disabled === true ||
    (connection.organization && owner.toLowerCase() !== connection.organization);
  return excluded ? null : repo;
}
function githubHasMore(response, data, count, page) {
  if (Number.isSafeInteger(data?.total_count) && data.total_count >= 0)
    return page * PAGE_SIZE < data.total_count;
  const link = header(response, 'link');
  // Only the relation is used. Never visit a provider-supplied Link URL.
  return link ? /(?:^|[,;])\s*rel\s*=\s*"?next(?:"|\s|;|,|$)/i.test(link) : count === PAGE_SIZE;
}
const githubAdapter = {
  id: 'github',
  host: 'github.com',
  blankOptional: false,
  acceptsEmail: false,
  organization: githubOrganization,
  endpoint: fixedEndpoint,
  apiScope: () => null,
  accept: 'application/vnd.github+json',
  extraHeaders: Object.freeze({ 'X-GitHub-Api-Version': '2022-11-28' }),
  apiAuthorization: bearer,
  gitAuthorization: connection => basicAuthorization('x-access-token', connection.token),
  normalize: githubRepository,
  async connect(ctx, connection) {
    const installation = async () => {
      connection.kind = 'installation';
      const repositories = await ctx.loadPage(connection);
      connection.account = repositories.find(Boolean)?.owner || 'GitHub App installation';
    };
    if (connection.tokenType === 'installation') await installation();
    else
      try {
        const { data } = await ctx.request(connection, '/user');
        connection.account = githubOwner(data?.login);
        connection.kind = 'user';
      } catch (error) {
        if (error.code !== 'SCM_AUTHORIZATION_FAILED' || error.statusCode !== 403) throw error;
        await installation();
      }
    const product = connection.webBase ? `GitHub Enterprise · ${connection.host}` : 'GitHub';
    connection.label = `${product} · ${connection.organization || connection.account}`;
  },
  repositoryPaging: 'pages',
  async repositoryPage(ctx, connection, page, signal) {
    const installation = connection.kind === 'installation';
    const result = await ctx.request(
      connection,
      installation ? '/installation/repositories' : '/user/repos',
      {
        per_page: PAGE_SIZE,
        page,
        ...(!installation ? { sort: 'full_name', direction: 'asc' } : {}),
      },
      signal,
    );
    const items = arrayBody(result.data, installation ? 'repositories' : null);
    const repositories = items.map(item => ctx.normalize(connection, item));
    const hasMore = githubHasMore(
      result.response,
      installation ? result.data : null,
      items.length,
      page,
    );
    ctx.remember(connection, repositories);
    return { repositories, complete: !hasMore };
  },
  branchPaging: 'direct',
  async branchPage(ctx, connection, repo, _state, current, signal) {
    const result = await ctx.request(
      connection,
      `/repos/${encode(repo.owner)}/${encode(repo.name)}/branches`,
      { per_page: PAGE_SIZE, page: current },
      signal,
    );
    const items = arrayBody(result.data);
    return {
      names: items.map(item => branchName(item?.name, 'SCM_INVALID_RESPONSE')),
      hasMore: githubHasMore(result.response, null, items.length, current),
    };
  },
  async confirmBranch(ctx, connection, repo, branch, signal) {
    const { data } = await ctx.request(
      connection,
      `/repos/${encode(repo.owner)}/${encode(repo.name)}/branches/${encode(branch)}`,
      {},
      signal,
    );
    if (data?.name !== branch) throw failure('SCM_BRANCH_NOT_FOUND');
    return data.commit?.sha;
  },
  collectorFields: connection => ({
    kind: connection.kind || 'user',
    apiBase: connection.apiBase || 'https://api.github.com',
  }),
  tokenTypes: Object.freeze(['installation']),
  refresh: Object.freeze({
    canRefresh: connection => connection.kind === 'installation',
    async probe(ctx, connection) {
      const { data } = await ctx.request(connection, '/installation/repositories', {
        per_page: 1,
        page: 1,
      });
      arrayBody(data, 'repositories');
    },
  }),
  inventoryBudget: false,
};

module.exports = Object.freeze(githubAdapter);
