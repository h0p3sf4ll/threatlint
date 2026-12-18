'use strict';

/**
 * Azure DevOps Services (dev.azure.com) for the source manager. The adapter contract, and what the core owns, is
 * written above the ADAPTERS table in ../scm.cjs. The organization-wide repository list has no server paging, so
 * connect takes one bounded snapshot under the 'api' budget; when that is too large or too slow, the adapter walks
 * project pages instead (state under connection.paging, the 'inventory' budget, exempt from the page cap). Git and
 * the API use Basic ':<token>' for a PAT, and Bearer for a Microsoft Entra access token (tokenType 'bearer'), the
 * only kind whose credential can be refreshed in place.
 */
/** Basic ':<PAT>', or Bearer for a Microsoft Entra access token. */
const azureAuthorization = connection =>
  connection.tokenType === 'bearer' ? bearer(connection) : basicAuthorization('', connection.token);

const {
  PAGE_SIZE,
  MAX_REPOSITORIES,
  failure,
  text,
  segment,
  encode,
  branchName,
  arrayBody,
  header,
  basicAuthorization,
  bearer,
  slugOrganization,
  fixedEndpoint,
} = require('./shared.cjs');

function azureRepository(connection, raw) {
  const id = segment(raw.id);
  const projectId = segment(raw.project?.id);
  const name = segment(raw.name);
  const projectName = segment(raw.project?.name);
  if (raw.defaultBranch && !raw.defaultBranch.startsWith('refs/heads/'))
    throw failure('SCM_INVALID_RESPONSE');
  const defaultBranch = raw.defaultBranch
    ? branchName(raw.defaultBranch.slice(11), 'SCM_INVALID_RESPONSE')
    : '';
  const webUrl = `https://dev.azure.com/${encode(connection.organization)}/${encode(projectId)}/_git/${encode(id)}`;
  const repo = {
    id,
    name,
    fullName: `${connection.organization}/${projectName}/${name}`,
    defaultBranch,
    webUrl,
    cloneUrl: webUrl,
    projectId,
  };
  return raw.isDisabled === true ? null : repo;
}
const azureAdapter = {
  id: 'azure-devops',
  host: 'dev.azure.com',
  blankOptional: false,
  acceptsEmail: false,
  organization: value => slugOrganization(value, true, 50),
  endpoint: fixedEndpoint,
  apiScope: connection => `/${encode(connection.organization)}/`,
  accept: 'application/json',
  extraHeaders: Object.freeze({}),
  apiAuthorization: azureAuthorization,
  gitAuthorization: azureAuthorization,
  normalize: azureRepository,
  async connect(ctx, connection) {
    // ADO Repositories - List has no $top/$skip pagination. Bound the entire
    // snapshot by both bytes and count, then serve stable local 100-item pages.
    try {
      const { data } = await ctx.request(
        connection,
        `/${encode(connection.organization)}/_apis/git/repositories`,
        { 'api-version': '7.1', includeLinks: 'false', includeAllUrls: 'false' },
      );
      ctx.remember(
        connection,
        arrayBody(data, 'value', MAX_REPOSITORIES).map(item => ctx.normalize(connection, item)),
      );
      connection.complete = true;
    } catch (error) {
      if (!['SCM_RESPONSE_TOO_LARGE', 'SCM_TIMEOUT'].includes(error.code)) throw error;
      // Large organizations stream an unpaged response. Traverse bounded project pages instead.
      connection.paging = {
        budget: 'inventory',
        projects: [],
        projectsDone: false,
        projectIds: new Set(),
        projectCursors: new Set(),
        projectCursor: '',
      };
      await ctx.loadPage(connection);
    }
    connection.account = connection.organization;
    connection.label = `Azure DevOps · ${connection.organization}`;
  },
  repositoryPaging: 'traversal',
  async repositoryPage(ctx, connection, _page, signal) {
    const paging = connection.paging;
    if (!paging.projects.length && !paging.projectsDone) {
      const { data, response } = await ctx.request(
        connection,
        `/${encode(connection.organization)}/_apis/projects`,
        {
          'api-version': '7.1',
          '$top': PAGE_SIZE,
          ...(paging.projectCursor ? { continuationToken: paging.projectCursor } : {}),
        },
        signal,
      );
      const projects = arrayBody(data, 'value').map(item => segment(item.id));
      if (
        paging.projectIds.size + projects.length > MAX_REPOSITORIES ||
        projects.some(id => paging.projectIds.has(id))
      )
        throw failure('SCM_LIMIT');
      for (const id of projects) paging.projectIds.add(id);
      paging.projects.push(...projects);
      const cursor = header(response, 'x-ms-continuationtoken');
      if (cursor && (!/^\d{1,20}$/.test(cursor) || paging.projectCursors.has(cursor)))
        throw failure('SCM_INVALID_RESPONSE');
      if (cursor) paging.projectCursors.add(cursor);
      paging.projectCursor = cursor || '';
      paging.projectsDone = !cursor;
    }
    const batch = paging.projects.splice(0, 4);
    let repositories;
    try {
      const pages = await Promise.all(
        batch.map(async project => {
          const { data } = await ctx.request(
            connection,
            `/${encode(connection.organization)}/${encode(project)}/_apis/git/repositories`,
            { 'api-version': '7.1', includeLinks: 'false', includeAllUrls: 'false' },
            signal,
            'inventory',
          );
          return arrayBody(data, 'value', MAX_REPOSITORIES).map(item =>
            ctx.normalize(connection, item),
          );
        }),
      );
      repositories = pages.flat();
      ctx.remember(connection, repositories);
    } catch (error) {
      paging.projects.unshift(...batch);
      throw error;
    }
    return { repositories, complete: paging.projectsDone && paging.projects.length === 0 };
  },
  branchPaging: 'chained',
  async branchPage(ctx, connection, repo, state, current, signal) {
    const cursor = state.cursors.get(current);
    const result = await ctx.request(
      connection,
      `/${encode(connection.organization)}/${encode(repo.projectId)}/_apis/git/repositories/${encode(repo.id)}/refs`,
      {
        'api-version': '7.1',
        filter: 'heads/',
        '$top': PAGE_SIZE,
        ...(cursor ? { continuationToken: cursor } : {}),
      },
      signal,
    );
    const names = arrayBody(result.data, 'value')
      .map(item => text(item?.name))
      .filter(name => name.startsWith('refs/heads/'))
      .map(name => branchName(name.slice(11), 'SCM_INVALID_RESPONSE'));
    const next = header(result.response, 'x-ms-continuationtoken');
    if (next) {
      ctx.assertNonsecret(connection, text(next, 2048));
      if ([...state.cursors.values()].includes(next)) throw failure('SCM_INVALID_RESPONSE');
      state.cursors.set(current + 1, next);
    }
    return { names, hasMore: !!next };
  },
  async confirmBranch(ctx, connection, repo, branch, signal) {
    const { data } = await ctx.request(
      connection,
      `/${encode(connection.organization)}/${encode(repo.projectId)}/_apis/git/repositories/${encode(repo.id)}/refs`,
      {
        'api-version': '7.1',
        filter: `heads/${branch}`,
        '$top': PAGE_SIZE,
      },
      signal,
    );
    return arrayBody(data, 'value').find(ref => ref?.name === `refs/heads/${branch}`)?.objectId;
  },
  // An Entra session's token is sent as Bearer, a PAT as Basic: the fleet collector needs to know which.
  collectorFields: connection => (connection.tokenType === 'bearer' ? { tokenType: 'bearer' } : {}),
  tokenTypes: Object.freeze(['bearer']),
  refresh: Object.freeze({
    canRefresh: connection => connection.tokenType === 'bearer',
    async probe(ctx, connection) {
      const { data } = await ctx.request(
        connection,
        `/${encode(connection.organization)}/_apis/projects`,
        { 'api-version': '7.1', '$top': 1 },
      );
      arrayBody(data, 'value');
    },
  }),
  inventoryBudget: true,
};

module.exports = Object.freeze(azureAdapter);
