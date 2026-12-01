'use strict';

/**
 * GitLab (gitlab.com, Self-Managed and Dedicated) for the source manager. The adapter contract, and what the core
 * owns, is written above the ADAPTERS table in ../scm.cjs. Web and clone URLs are built from the validated base URL
 * and project path, never taken from web_url or http_url_to_repo.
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
  serverBase,
} = require('./shared.cjs');

const GITLAB_COM = 'https://gitlab.com';
const GITLAB_SEGMENT = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$/;
/** A GitLab group or project full path, split into validated segments; URLs are built from these, segment by segment. */
function gitlabPath(value, min, max, maxLength, code) {
  const parts = typeof value === 'string' && value.length <= maxLength ? value.split('/') : [];
  if (
    parts.length < min ||
    parts.length > max ||
    value.includes('..') ||
    !parts.every(part => GITLAB_SEGMENT.test(part))
  )
    throw failure(code);
  return parts;
}
function gitlabRepository(connection, raw) {
  const numeric =
    typeof raw.id === 'number' && Number.isSafeInteger(raw.id) && raw.id > 0
      ? String(raw.id)
      : null;
  if (!numeric) throw failure('SCM_INVALID_RESPONSE');
  const parts = gitlabPath(raw.path_with_namespace, 2, 21, 2048, 'SCM_INVALID_RESPONSE');
  const name = segment(raw.name);
  // Web and clone URLs come from the validated base URL and path, never from web_url or http_url_to_repo.
  const webUrl = `${connection.apiBase}/${parts.map(encode).join('/')}`;
  const defaultBranch = raw.default_branch
    ? branchName(raw.default_branch, 'SCM_INVALID_RESPONSE')
    : '';
  const repo = {
    id: numeric,
    name,
    fullName: parts.join('/'),
    defaultBranch,
    webUrl,
    cloneUrl: `${webUrl}.git`,
    projectId: numeric,
  };
  return raw.archived === true ? null : repo;
}
// GitLab offset pagination: x-next-page (empty on the last page), else x-total-pages (omitted for very large
// collections), else a short page. Never follow a response Link URL.
function gitlabHasMore(response, count, page) {
  const next = header(response, 'x-next-page');
  if (typeof next === 'string' && next.trim()) {
    if (next.trim() !== String(page + 1)) throw failure('SCM_INVALID_RESPONSE');
    return true;
  }
  if (typeof next === 'string') return false;
  const total = header(response, 'x-total-pages');
  return typeof total === 'string' && /^\d{1,7}$/.test(total.trim())
    ? page < Number(total)
    : count === PAGE_SIZE;
}
const gitlabAdapter = {
  id: 'gitlab',
  host: null,
  // GitLab's group filter and base URL are optional; an empty value means none (gitlab.com, every member project).
  blankOptional: true,
  acceptsEmail: false,
  organization(value) {
    if (value !== undefined) gitlabPath(value, 1, 20, 255, 'SCM_INVALID_ORGANIZATION');
  },
  endpoint(baseUrl) {
    const apiBase = baseUrl !== undefined ? serverBase(baseUrl) : GITLAB_COM;
    // gitlab.com is a fixed public origin: no port, context path, or private-network exception.
    if (new URL(apiBase).hostname === 'gitlab.com' && apiBase !== GITLAB_COM)
      throw failure('SCM_INVALID_HOST');
    return { apiBase, customHost: apiBase !== GITLAB_COM };
  },
  apiScope: (_connection, basePath) => `${basePath}/api/v4/`,
  accept: 'application/json',
  extraHeaders: Object.freeze({}),
  apiAuthorization: bearer,
  gitAuthorization: connection => basicAuthorization('oauth2', connection.token),
  normalize: gitlabRepository,
  async connect(ctx, connection) {
    await ctx.loadPage(connection);
    connection.account = connection.host;
    connection.label = `GitLab · ${connection.host}${connection.organization ? ` · ${connection.organization}` : ''}`;
  },
  repositoryPaging: 'pages',
  async repositoryPage(ctx, connection, page, signal) {
    // With a group filter: that group and its subgroups. Without: every project the token's user is a member of.
    const pathname = connection.organization
      ? `/api/v4/groups/${encode(connection.organization)}/projects`
      : '/api/v4/projects';
    const result = await ctx.request(
      connection,
      pathname,
      {
        ...(connection.organization ? { include_subgroups: 'true' } : { membership: 'true' }),
        archived: 'false',
        per_page: PAGE_SIZE,
        page,
        order_by: 'path',
        sort: 'asc',
      },
      signal,
    );
    const items = arrayBody(result.data);
    const repositories = items.map(item => ctx.normalize(connection, item));
    const hasMore = gitlabHasMore(result.response, items.length, page);
    ctx.remember(connection, repositories);
    return { repositories, complete: !hasMore };
  },
  branchPaging: 'direct',
  async branchPage(ctx, connection, repo, _state, current, signal) {
    const result = await ctx.request(
      connection,
      `/api/v4/projects/${encode(repo.projectId)}/repository/branches`,
      { per_page: PAGE_SIZE, page: current },
      signal,
    );
    const items = arrayBody(result.data);
    return {
      names: items.map(item => branchName(item?.name, 'SCM_INVALID_RESPONSE')),
      hasMore: gitlabHasMore(result.response, items.length, current),
    };
  },
  async confirmBranch(ctx, connection, repo, branch, signal) {
    const { data } = await ctx.request(
      connection,
      `/api/v4/projects/${encode(repo.projectId)}/repository/branches/${encode(branch)}`,
      {},
      signal,
    );
    if (data?.name !== branch) throw failure('SCM_BRANCH_NOT_FOUND');
    return data.commit?.id;
  },
  collectorFields: connection => ({ apiBase: connection.apiBase }),
  inventoryBudget: false,
};

module.exports = Object.freeze(gitlabAdapter);
