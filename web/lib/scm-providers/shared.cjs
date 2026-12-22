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
/** An Atlassian account email (Bitbucket API token) or a Microsoft Entra sign-in name; Issue management reuses it. */
const EMAIL = /^[^\s@:]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,24}$/;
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
const ORGANIZATION_SLUG = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$/;
function slugOrganization(value, required, maxLength) {
  if (value === undefined && !required) return;
  if (typeof value !== 'string' || !ORGANIZATION_SLUG.test(value) || value.length > maxLength)
    throw failure('SCM_INVALID_ORGANIZATION');
}
/**
 * A GitHub account login (a user or an organization): letters, digits and hyphens, at most 39 characters. A
 * company-managed account's (Enterprise Managed Users) ends in an underscore and its company's short code
 * (mona-cat_octo). Every GitHub owner check of the source manager, Issue management and the GitHub App uses it.
 */
const GITHUB_OWNER = /^(?=.{1,39}$)[A-Za-z0-9][A-Za-z0-9-]*(?:_[A-Za-z0-9]+)?$/;
const GITLAB_SEGMENT = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$/;
/**
 * A GitLab group or project full path, split into validated segments; URLs are built from these, segment by
 * segment. The GitLab adapter and the Issue-management group pattern share it.
 */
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
  EMAIL,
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
  slugOrganization,
  GITHUB_OWNER,
  gitlabPath,
  fixedEndpoint,
};
