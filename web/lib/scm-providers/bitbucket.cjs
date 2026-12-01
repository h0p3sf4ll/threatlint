'use strict';

/**
 * Bitbucket Cloud for the source manager. The adapter contract, and what the core owns, is written above the
 * ADAPTERS table in ../scm.cjs. An API token is sent as Basic <email>:<token> (Git: x-bitbucket-api-token-auth); a
 * workspace, project or repository access token as Bearer (Git: x-token-auth). URLs are built from the workspace
 * and slug, never taken from links or next.
 */

const {
  PAGE_SIZE,
  failure,
  text,
  segment,
  encode,
  branchName,
  arrayBody,
  basicAuthorization,
  bearer,
  fixedEndpoint,
  BITBUCKET_SLUG,
} = require('./shared.cjs');

function bitbucketRepository(connection, raw) {
  const uuid = text(raw.uuid, 40);
  if (!/^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$/i.test(uuid))
    throw failure('SCM_INVALID_RESPONSE');
  const slug = segment(raw.slug);
  const name = segment(raw.name);
  if (!BITBUCKET_SLUG.test(slug)) throw failure('SCM_INVALID_RESPONSE');
  const workspace = connection.organization;
  const webUrl = `https://bitbucket.org/${encode(workspace)}/${encode(slug)}`;
  const defaultBranch = raw.mainbranch?.name
    ? branchName(raw.mainbranch.name, 'SCM_INVALID_RESPONSE')
    : '';
  return {
    id: uuid.toLowerCase(),
    name,
    fullName: `${workspace}/${slug}`,
    defaultBranch,
    webUrl,
    cloneUrl: `${webUrl}.git`,
    slug,
  };
}
const bitbucketAdapter = {
  id: 'bitbucket',
  host: 'bitbucket.org',
  blankOptional: false,
  acceptsEmail: true,
  organization(value) {
    if (
      typeof value !== 'string' ||
      !/^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$/.test(value)
    )
      throw failure('SCM_INVALID_ORGANIZATION');
  },
  endpoint: fixedEndpoint,
  apiScope: connection => `/2.0/repositories/${encode(connection.organization)}`,
  accept: 'application/json',
  extraHeaders: Object.freeze({}),
  apiAuthorization: connection =>
    connection.email ? basicAuthorization(connection.email, connection.token) : bearer(connection),
  gitAuthorization: connection =>
    basicAuthorization(
      connection.email ? 'x-bitbucket-api-token-auth' : 'x-token-auth',
      connection.token,
    ),
  normalize: bitbucketRepository,
  async connect(ctx, connection) {
    await ctx.loadPage(connection);
    connection.account = connection.organization;
    connection.label = `Bitbucket · ${connection.organization}`;
  },
  repositoryPaging: 'pages',
  async repositoryPage(ctx, connection, page, signal) {
    const { data } = await ctx.request(
      connection,
      `/2.0/repositories/${encode(connection.organization)}`,
      { pagelen: PAGE_SIZE, page, sort: 'full_name' },
      signal,
    );
    const repositories = arrayBody(data, 'values').map(item => ctx.normalize(connection, item));
    ctx.remember(connection, repositories);
    // Only the presence of a next page is used. Never visit a provider-supplied URL.
    return { repositories, complete: !data?.next };
  },
  branchPaging: 'direct',
  async branchPage(ctx, connection, repo, _state, current, signal) {
    const { data } = await ctx.request(
      connection,
      `/2.0/repositories/${encode(connection.organization)}/${encode(repo.slug)}/refs/branches`,
      { pagelen: PAGE_SIZE, page: current, sort: 'name' },
      signal,
    );
    return {
      names: arrayBody(data, 'values').map(item => branchName(item?.name, 'SCM_INVALID_RESPONSE')),
      hasMore: !!data?.next,
    };
  },
  async confirmBranch(ctx, connection, repo, branch, signal) {
    const { data } = await ctx.request(
      connection,
      `/2.0/repositories/${encode(connection.organization)}/${encode(repo.slug)}/refs/branches/${encode(branch)}`,
      {},
      signal,
    );
    if (data?.name !== branch) throw failure('SCM_BRANCH_NOT_FOUND');
    return data.target?.hash;
  },
  collectorFields: () => ({}),
  inventoryBudget: false,
};

module.exports = Object.freeze(bitbucketAdapter);
