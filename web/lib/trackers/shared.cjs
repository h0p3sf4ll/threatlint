'use strict';

/**
 * What the Issue-management facade (../issue-trackers.cjs) and more than one tracker adapter share: the
 * page size, the text, input and path-segment helpers, the named field patterns and the host-policy
 * helpers. A helper only one adapter uses lives in that adapter's file.
 */
const { HttpError } = require('../http.cjs');
const { EMAIL, gitlabPath } = require('../scm-providers/shared.cjs');

const PAGE_SIZE = 100;
const ORGANIZATION = /^[A-Za-z0-9][A-Za-z0-9-]{0,49}$/;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN =
  /^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
/**
 * The named rules a descriptor field may declare as `pattern` (checked by the facade on a non-blank value;
 * an organization field without one uses slug). Each is the rule of the code that later uses the value:
 * the source manager's owner, workspace and group checks, Entra's tenant and client ids, and the GitHub App
 * ids of ../github-app.cjs.
 */
const PATTERNS = Object.freeze({
  slug: ORGANIZATION,
  githubOwner: /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/,
  bitbucketWorkspace: /^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$/,
  gitlabGroup: Object.freeze({
    test(value) {
      try {
        gitlabPath(value, 1, 20, 255, 'SCM_INVALID_ORGANIZATION');
        return true;
      } catch {
        return false;
      }
    },
  }),
  guid: GUID,
  tenant: Object.freeze({
    test: value => GUID.test(value) || DOMAIN.test(value) || value === 'organizations',
  }),
  email: EMAIL,
  appId: /^[A-Za-z0-9.]{1,64}$/,
  digits: /^[1-9][0-9]{0,19}$/,
});
const PATTERN_MESSAGES = Object.freeze({
  slug: 'Use an organization slug, not a URL',
  githubOwner: 'Enter a GitHub organization or user name, not a URL',
  bitbucketWorkspace: 'Enter the Bitbucket workspace ID, not a URL',
  gitlabGroup: 'Enter a GitLab group path such as group/subgroup',
  guid: 'Enter the application (client) ID as a GUID',
  tenant: 'Enter the directory (tenant) ID, a verified domain, or organizations',
  email: 'Enter a valid email address',
  appId: "The GitHub App ID is not valid (digits, or the App's client ID)",
  digits: 'The installation ID must be digits',
});

/** Clips provider text and strips control characters: ticket text stays data, never markup or prompts. */
function text(value, max = 300) {
  return String(value ?? '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .slice(0, max);
}
function input(value, label, max = 200, optional = false) {
  if (optional && (value === undefined || value === '')) return '';
  if (
    typeof value !== 'string' ||
    !value.trim() ||
    value.length > max ||
    /[\p{Cc}\p{Cf}]/u.test(value)
  )
    throw new HttpError(`Enter a valid ${label}`);
  return value.trim();
}
function segment(value) {
  return encodeURIComponent(value);
}
/** GitHub issue, Azure work item and the facade's numeric ids: a positive integer of at most 15 digits. */
function numericId(value) {
  const id = String(value ?? '').trim();
  if (!/^[1-9][0-9]{0,14}$/.test(id))
    throw new HttpError('Use positive issue or work item numbers');
  return id;
}
/**
 * The Threatlint severity levels a created ticket is labelled with. The facade passes one of these, or
 * 'UNSPECIFIED', to createRequest; severityLabel builds the adapter's label ('severity:high' for
 * GitHub, 'severity-high' for Jira and Azure Boards) and returns null for UNSPECIFIED, which gets no label.
 */
const SEVERITY_LEVELS = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
function severityLabel(severity, separator) {
  return SEVERITY_LEVELS.includes(severity)
    ? `severity${separator}${severity.toLowerCase()}`
    : null;
}
/** Every ticket adapter refuses a provider answer that is not an object before reading it. */
function ticketRow(row) {
  if (!row || typeof row !== 'object')
    throw new HttpError('Provider returned an invalid ticket', 502);
}
/** An HTTPS URL with no port and no userinfo whose hostname passes accepts(hostname). */
function httpsHost(accepts) {
  return url =>
    url.protocol === 'https:' &&
    !url.port &&
    !url.username &&
    !url.password &&
    accepts(url.hostname);
}
/** An HTTPS URL on exactly this host, with no port and no userinfo. */
function exactHost(hostname) {
  return httpsHost(name => name === hostname);
}
/**
 * An HTTPS URL without userinfo under a row's own validated base URL (origin, port included, and context
 * path) and API scope, such as '/rest/api/1.0/': the host policy of a server a user typed.
 */
function sameBase(url, base, scope) {
  if (typeof base !== 'string' || !base) return false;
  const root = new URL(base);
  return (
    url.protocol === 'https:' &&
    !url.username &&
    !url.password &&
    url.origin === root.origin &&
    url.pathname.startsWith(root.pathname.replace(/\/+$/, '') + scope)
  );
}
/**
 * The static host policies of the two credential families that two adapters each share: GitHub
 * (github-issues and the github probe) and Azure DevOps (azure-boards and the azure-devops probe).
 */
const GITHUB_HOSTS = Object.freeze({ family: 'github', allows: exactHost('api.github.com') });
const AZURE_HOSTS = Object.freeze({ family: 'azure', allows: exactHost('dev.azure.com') });
/** GitHub takes a Bearer token and the pinned REST API version (github-issues and the probe). */
function githubAuthorization(connection) {
  return `Bearer ${connection.token}`;
}
const GITHUB_HEADERS = Object.freeze({ 'X-GitHub-Api-Version': '2022-11-28' });
/**
 * Azure DevOps takes a personal access token as Basic ':<token>' (azure-boards and the probe), or, for an
 * azure-devops row signed in with Microsoft Entra, a Bearer access token that auth.mintEntra derives from the
 * row's password in this process.
 */
async function azureAuthorization(connection, auth) {
  if (connection.signIn === 'entra-password')
    return `Bearer ${(await auth.mintEntra(connection)).token}`;
  return `Basic ${Buffer.from(`:${connection.token}`).toString('base64')}`;
}
/** Freezes an adapter and every plain object and array inside it, so no caller can re-point one. */
function frozen(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const item of Object.values(value)) frozen(item);
  }
  return value;
}

module.exports = {
  PAGE_SIZE,
  ORGANIZATION,
  PATTERNS,
  PATTERN_MESSAGES,
  SEVERITY_LEVELS,
  severityLabel,
  GITHUB_HOSTS,
  GITHUB_HEADERS,
  AZURE_HOSTS,
  githubAuthorization,
  azureAuthorization,
  httpsHost,
  exactHost,
  sameBase,
  text,
  input,
  segment,
  numericId,
  ticketRow,
  frozen,
};
