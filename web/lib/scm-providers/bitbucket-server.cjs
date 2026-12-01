'use strict';

/**
 * Bitbucket Data Center (and Bitbucket Server) for the source manager. The adapter contract, and what the core
 * owns, is written above the ADAPTERS table in ../scm.cjs. Its repository start offsets live under
 * connection.paging; web and clone URLs are built from the validated base URL, never from response links.
 */

const {
  PAGE_SIZE,
  failure,
  segment,
  encode,
  branchName,
  arrayBody,
  bearer,
  serverBase,
  BITBUCKET_SLUG,
} = require('./shared.cjs');

function bitbucketServerRepository(connection, raw) {
  const numeric =
    typeof raw.id === 'number' && Number.isSafeInteger(raw.id) && raw.id > 0
      ? String(raw.id)
      : null;
  if (!numeric) throw failure('SCM_INVALID_RESPONSE');
  const slug = segment(raw.slug);
  const name = segment(raw.name);
  const projectKey = segment(raw.project?.key);
  if (!BITBUCKET_SLUG.test(slug) || !/^~?[A-Za-z0-9_.-]{1,128}$/.test(projectKey))
    throw failure('SCM_INVALID_RESPONSE');
  const base = connection.apiBase;
  // Personal repositories live under ~USER; both paths are built here, never taken from response links. The user
  // slug is a path segment of its own, so '.' and '..' (project keys '~.' and '~..') are refused like any other.
  const projectPath = projectKey.startsWith('~')
    ? `users/${encode(segment(projectKey.slice(1)))}`
    : `projects/${encode(projectKey)}`;
  const webUrl = `${base}/${projectPath}/repos/${encode(slug)}/browse`;
  const cloneUrl = `${base}/scm/${encode(projectKey.toLowerCase())}/${encode(slug)}.git`;
  return {
    id: numeric,
    name,
    fullName: `${projectKey}/${slug}`,
    defaultBranch: '',
    webUrl,
    cloneUrl,
    slug,
    projectKey,
  };
}
function serverRepoPath(repo) {
  return repo.projectKey.startsWith('~')
    ? `/rest/api/1.0/users/${encode(repo.projectKey.slice(1))}/repos/${encode(repo.slug)}`
    : `/rest/api/1.0/projects/${encode(repo.projectKey)}/repos/${encode(repo.slug)}`;
}
const bitbucketServerAdapter = {
  id: 'bitbucket-server',
  host: null,
  blankOptional: false,
  acceptsEmail: false,
  organization(value) {
    if (value !== undefined) throw failure('SCM_INVALID_ORGANIZATION');
  },
  endpoint(baseUrl) {
    if (baseUrl === undefined) throw failure('SCM_INVALID_HOST');
    return { apiBase: serverBase(baseUrl), customHost: true };
  },
  apiScope: () => null,
  accept: 'application/json',
  extraHeaders: Object.freeze({}),
  apiAuthorization: bearer,
  gitAuthorization: bearer,
  normalize: bitbucketServerRepository,
  async connect(ctx, connection) {
    await ctx.loadPage(connection);
    connection.account = connection.host;
    connection.label = `Bitbucket Data Center · ${connection.host}`;
  },
  repositoryPaging: 'pages',
  async repositoryPage(ctx, connection, _page, signal) {
    connection.paging ||= { start: 0 };
    const start = connection.paging.start;
    const { data } = await ctx.request(
      connection,
      '/rest/api/1.0/repos',
      { limit: PAGE_SIZE, start },
      signal,
    );
    const repositories = arrayBody(data, 'values').map(item => ctx.normalize(connection, item));
    ctx.remember(connection, repositories);
    const next = data?.nextPageStart;
    if (data?.isLastPage === true || !Number.isSafeInteger(next))
      return { repositories, complete: true };
    if (next <= start) throw failure('SCM_INVALID_RESPONSE');
    connection.paging.start = next;
    return { repositories, complete: false };
  },
  branchPaging: 'chained',
  async branchPage(ctx, connection, repo, state, current, signal) {
    const start = state.cursors.get(current);
    const { data } = await ctx.request(
      connection,
      `${serverRepoPath(repo)}/branches`,
      { limit: PAGE_SIZE, start: start || 0, orderBy: 'ALPHABETICAL' },
      signal,
    );
    const names = arrayBody(data, 'values').map(item =>
      branchName(item?.displayId, 'SCM_INVALID_RESPONSE'),
    );
    const next = data?.nextPageStart;
    const more =
      data?.isLastPage !== true && Number.isSafeInteger(next) && next > Number(start || 0);
    if (more) state.cursors.set(current + 1, String(next));
    return { names, hasMore: more };
  },
  async confirmBranch(ctx, connection, repo, branch, signal) {
    const { data } = await ctx.request(
      connection,
      `${serverRepoPath(repo)}/branches`,
      { filterText: branch, limit: PAGE_SIZE, start: 0 },
      signal,
    );
    return arrayBody(data, 'values').find(
      ref => ref?.displayId === branch && ref?.id === `refs/heads/${branch}`,
    )?.latestCommit;
  },
  /** Data Center's repository list carries no default branch; ask for it only when a checkout needs one. */
  async defaultBranch(ctx, connection, repo, signal) {
    let data;
    try {
      ({ data } = await ctx.request(
        connection,
        `${serverRepoPath(repo)}/default-branch`,
        {},
        signal,
      ));
    } catch (error) {
      if (error.code !== 'SCM_PROVIDER_FAILED') throw error;
      ({ data } = await ctx.request(
        connection,
        `${serverRepoPath(repo)}/branches/default`,
        {},
        signal,
      )); // Bitbucket Server before 7.6
    }
    return branchName(data?.displayId, 'SCM_BRANCH_NOT_FOUND');
  },
  collectorFields: connection => ({ apiBase: connection.apiBase }),
  inventoryBudget: false,
};

module.exports = Object.freeze(bitbucketServerAdapter);
