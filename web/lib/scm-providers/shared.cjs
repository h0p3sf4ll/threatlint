'use strict';

/**
 * What the source-manager core (web/lib/scm.cjs) and more than one provider adapter (web/lib/scm-providers/) share:
 * the error catalog, the page and inventory sizes, and the validators and builders every provider uses the same
 * way. A helper only one provider uses lives in that provider's adapter.
 */

const { isIP } = require('node:net');

const PAGE_SIZE = 100;
const MAX_PAGE = 100;
const MAX_REPOSITORIES = PAGE_SIZE * MAX_PAGE;
const CONTROLS = /[\p{Cc}\p{Cf}]/u;
const ERRORS = Object.freeze({
  SCM_INVALID_INPUT: [400, 'Invalid source manager input.'],
  SCM_INVALID_PROVIDER: [
    400,
    'Choose GitHub, Azure DevOps, Bitbucket Cloud, Bitbucket Data Center, or GitLab.',
  ],
  SCM_INVALID_HOST: [
    400,
    'Use the https:// base URL of your Bitbucket Data Center or GitLab Self-Managed server, without credentials, query or fragment.',
  ],
  SCM_PRIVATE_HOST: [
    400,
    'This server resolves to a private network address, which this deployment does not allow. Use a publicly reachable URL or the desktop app.',
  ],
  SCM_INVALID_EMAIL: [
    400,
    'Enter the Atlassian account email for a Bitbucket API token, or leave it empty for an access token.',
  ],
  SCM_INVALID_TOKEN: [
    400,
    'A nonempty API token without whitespace or control characters is required.',
  ],
  SCM_INVALID_ORGANIZATION: [
    400,
    'Use an organization or workspace slug, or a GitLab group path, not a URL. Azure DevOps requires an organization; Bitbucket Cloud requires a workspace.',
  ],
  SCM_INVALID_PAGE: [400, 'Page must be an integer between 1 and 100.'],
  SCM_INVALID_BRANCH: [400, 'Use a valid short branch name, not a tag or revision expression.'],
  SCM_CONNECTION_NOT_FOUND: [404, 'Source connection not found or disconnected.'],
  SCM_REPOSITORY_NOT_FOUND: [400, 'Select a repository discovered by this connection first.'],
  SCM_BRANCH_NOT_FOUND: [
    400,
    'The selected branch is unavailable. Refresh the repository and branch lists.',
  ],
  SCM_BRANCH_MOVED: [
    409,
    'The selected branch changed during checkout. Refresh it and try again. No workspace was opened.',
  ],
  SCM_AUTHORIZATION_FAILED: [
    403,
    'Source provider authentication or repository access failed. Check the token and read permissions.',
  ],
  SCM_PROVIDER_FAILED: [
    502,
    'Source provider request failed. Check read access and service availability.',
  ],
  SCM_INVALID_RESPONSE: [502, 'Source provider returned an unsupported response.'],
  SCM_RESPONSE_TOO_LARGE: [502, 'Source provider response exceeded the supported size limit.'],
  SCM_LIMIT: [429, 'Source manager resource or inventory limit reached.'],
  SCM_TIMEOUT: [504, 'Source manager operation timed out.'],
  SCM_CHECKOUT_FAILED: [
    400,
    'Repository checkout failed. Check the selected branch, read permissions, and Git availability.',
  ],
  SCM_GIT_NOT_FOUND: [503, 'Git could not be found. Install Git and restart Threatlint.'],
  SCM_GIT_TLS_FAILED: [
    502,
    'Git could not verify the source server certificate. Configure the trusted certificate chain for Git and retry.',
  ],
  SCM_GIT_NETWORK_FAILED: [
    502,
    'Git could not reach the source server. Check network or proxy access and retry.',
  ],
  SCM_STORAGE_UNAVAILABLE: [
    503,
    'Repository storage is unavailable. Check local disk space and folder permissions, then retry.',
  ],
});
class SourceManagerError extends Error {
  constructor(code, statusCode) {
    const [status, message] = ERRORS[code] || ERRORS.SCM_PROVIDER_FAILED;
    super(message);
    this.name = 'SourceManagerError';
    this.code = ERRORS[code] ? code : 'SCM_PROVIDER_FAILED';
    this.status = this.statusCode = statusCode || status;
  }
}
function failure(code, statusCode) {
  return new SourceManagerError(code, statusCode);
}
function text(value, max = 255) {
  if (
    typeof value !== 'string' ||
    !value.length ||
    value.length > max ||
    CONTROLS.test(value) ||
    !value.isWellFormed()
  )
    throw failure('SCM_INVALID_RESPONSE');
  return value;
}
function segment(value) {
  text(value);
  if (value.trim() !== value || ['.', '..'].includes(value) || /[\\/]/.test(value))
    throw failure('SCM_INVALID_RESPONSE');
  return value;
}
function encode(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    char => `%${char.codePointAt(0).toString(16).toUpperCase()}`,
  );
}
function branchName(value, code = 'SCM_INVALID_BRANCH') {
  if (
    typeof value !== 'string' ||
    !value.length ||
    value.length > 255 ||
    !value.isWellFormed() ||
    CONTROLS.test(value) ||
    /[\s~^:?*[\\]/u.test(value) ||
    /^[-/]/.test(value) ||
    /[/.]$/.test(value) ||
    value === '@' ||
    value === 'HEAD' ||
    value.startsWith('refs/') ||
    value.includes('..') ||
    value.includes('@{') ||
    value.includes('//') ||
    value.split('/').some(part => part.startsWith('.') || /\.lock$/i.test(part))
  )
    throw failure(code);
  return value;
}
function arrayBody(data, field, max = PAGE_SIZE) {
  const items = field ? data?.[field] : data;
  if (!Array.isArray(items) || items.length > max) throw failure('SCM_INVALID_RESPONSE');
  return items;
}
function header(response, name) {
  if (typeof response.headers?.get === 'function') return response.headers.get(name);
  const key = Object.keys(response.headers || {}).find(key => key.toLowerCase() === name);
  const value = key === undefined ? null : response.headers[key];
  return Array.isArray(value) ? value.join(',') : value;
}
function basicAuthorization(user, token) {
  const credential = Buffer.from(`${user}:${token}`).toString('base64');
  return `Basic ${credential}`;
}
const bearer = connection => `Bearer ${connection.token}`;
/** Bitbucket Data Center or GitLab Self-Managed base URL: https, optional port and context path, nothing else. */
function serverBase(value) {
  if (typeof value !== 'string' || value.length > 512 || CONTROLS.test(value))
    throw failure('SCM_INVALID_HOST');
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw failure('SCM_INVALID_HOST');
  }
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !url.hostname ||
    isIP(url.hostname.replace(/^\[|\]$/g, '')) ||
    !/^[a-z0-9.-]+$/i.test(url.hostname) ||
    url.hostname.endsWith('.')
  )
    throw failure('SCM_INVALID_HOST');
  const pathname = url.pathname.replace(/\/+$/, '');
  if (pathname && !/^(?:\/[A-Za-z0-9._~-]+){1,4}$/.test(pathname))
    throw failure('SCM_INVALID_HOST');
  return `${url.origin}${pathname}`;
}
const BITBUCKET_SLUG = /^[A-Za-z0-9_.-]{1,128}$/;
/*
 * Per-provider adapters. The core below never names a provider: it asks adapterFor(provider), which refuses any
 * provider without an entry, so no provider ever borrows another one's host, URL or credential form.
 *
 * Contract (every member is required unless marked optional):
 *   id                      the provider id
 *   host                    the host label of a connection without a base URL (null when a base URL is required)
 *   blankOptional           a blank organization or base URL means none
 *   acceptsEmail            an email is accepted with the token
 *   organization(value)     validate the organization; throw SCM_INVALID_ORGANIZATION
 *   endpoint(baseUrl)       -> { apiBase, customHost }; throw SCM_INVALID_INPUT or SCM_INVALID_HOST
 *   apiScope(connection, basePath) -> the path every API request must start with, or null for the base path
 *   accept, extraHeaders    the API Accept value and any further API headers
 *   apiAuthorization(connection), gitAuthorization(connection) -> Authorization values
 *   normalize(connection, raw) -> a repository with cloneUrl, or null when excluded. The core then refuses token
 *                           echoes and URLs outside the connection's own origin, for kept repositories only.
 *   connect(ctx, connection) loads what proves the token, then sets account and label
 *   repositoryPaging        'pages': the core advances connection.nextPage after each page, capped at MAX_PAGE;
 *                           'traversal': the adapter walks its own state and is exempt from the page cap
 *   repositoryPage(ctx, connection, page, signal) -> { repositories, complete }
 *   branchPaging            'direct': page N is fetched alone; 'chained': pages load in order through state.cursors
 *   branchPage(ctx, connection, repo, state, page, signal) -> { names, hasMore }
 *   confirmBranch(ctx, connection, repo, branch, signal) -> the branch head commit as the provider spelled it
 *   defaultBranch           optional (ctx, connection, repo, signal) -> branch, when listings carry none
 *   collectorFields(connection) -> the credential fields beyond provider, token, account, organization and email
 *   refresh                 optional { canRefresh(connection), probe(ctx, connection) }
 *   inventoryBudget         may request the 'inventory' budget
 *
 * Ownership: an adapter keeps its own paging state under connection.paging; the core owns nextPage, complete,
 * the page cap and every limit. ctx.request(connection, pathname, query, signal, budget) builds the URL on the
 * connection's own origin and apiScope, pins DNS and enforces a named budget: 'api' (15 s, 4 MiB) or, for an
 * adapter with inventoryBudget, 'inventory' (120 s, 32 MiB). A connection whose paging.budget is 'inventory'
 * gets the inventory deadline for each serialized listing. ctx also offers normalize, remember, assertNonsecret
 * and loadPage (one repository page through the core, which applies complete and nextPage).
 */
const ORGANIZATION_SLUG = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$/;
function slugOrganization(value, required, maxLength) {
  if (value === undefined && !required) return;
  if (typeof value !== 'string' || !ORGANIZATION_SLUG.test(value) || value.length > maxLength)
    throw failure('SCM_INVALID_ORGANIZATION');
}
/** Providers on a fixed cloud origin take no base URL. */
function fixedEndpoint(baseUrl) {
  if (baseUrl !== undefined) throw failure('SCM_INVALID_INPUT');
  return { apiBase: undefined, customHost: false };
}

module.exports = {
  PAGE_SIZE,
  MAX_PAGE,
  MAX_REPOSITORIES,
  CONTROLS,
  ERRORS,
  SourceManagerError,
  failure,
  text,
  segment,
  encode,
  branchName,
  arrayBody,
  header,
  basicAuthorization,
  bearer,
  serverBase,
  BITBUCKET_SLUG,
  ORGANIZATION_SLUG,
  slugOrganization,
  fixedEndpoint,
};
