'use strict';

/**
 * Cloud-only, read-only source managers. No routes, persistence, or token refresh.
 * Export: createSourceManagers({ fetch?, execFile?, lookup? }) and frozen
 * SOURCE_MANAGER_CAPABILITIES. Dependencies are trusted transport/process seams:
 * fetch follows the Fetch/Response contract (including a streaming body);
 * execFile and lookup accept either Node callbacks or promise-returning functions.
 * The default HTTPS transport pins validated public DNS answers without a proxy.
 *
 * connect({ provider, token, organization?, email?, baseUrl? }) -> Promise<connection summary>
 * list() -> connection summaries; disconnect(id) -> boolean (idempotent).
 * repositories(id, { search?, page? }) / branches(id, repositoryId, { page? })
 *   -> Promise<{ repositories|branches, page, hasMore }>, at most 100 items.
 * IDs are opaque strings returned by discovery, scoped to one connection.
 * Search is a case-insensitive literal match across accessible name/fullName.
 * Branches are short names, not tags, revisions, or refs/heads-prefixed strings.
 * checkout(id, { repositoryId, branch? }) -> Promise<{ repoPath, tempDir,
 *   provenance: { provider, repository: fullName, branch, commit, webUrl } }>.
 * Failed/in-flight checkouts are removed on failure/disconnect. Successful
 * checkouts survive disconnect; the caller MUST remove tempDir after session use.
 * Errors expose only static message/code/status/statusCode, never a raw cause.
 *
 * Supply a GitHub fine-grained PAT or installation token with Contents: read and
 * Metadata: read, an Azure DevOps PAT with Code: Read (vso.code), a Bitbucket Cloud API token
 * (read:repository:bitbucket, used with the Atlassian account email) or workspace/project/repository
 * access token (Bearer) for one workspace, a Bitbucket Data Center HTTP access token (Bearer), or a GitLab
 * personal, group or project access token with read_api and read_repository (Bearer; Git uses oauth2). Providers do
 * not expose a universal token-permission introspection API: provisioning a
 * least-privilege token remains the caller's responsibility. All API calls here
 * are GET; no push, submodules, LFS downloads, or credential store.
 * ADO organization and Bitbucket workspace are slugs, NOT URLs; GitHub organization optionally filters
 * discovered owners; a GitLab organization is an optional group full path (acme/platform) that limits discovery
 * to that group and its subgroups. Custom hosts are Bitbucket Data Center and GitLab Self-Managed/Dedicated
 * (gitlab.com when baseUrl is omitted): an https:// base URL whose DNS answers must be public unless the host
 * allows private addresses (desktop and local installs; never a hosted profile worker unless its operator opts
 * in). GitHub Enterprise and Azure DevOps Server are unsupported.
 */

const { randomUUID } = require('node:crypto');
const { execFile: nativeExecFile } = require('node:child_process');
const { lookup: nativeLookup } = require('node:dns');
const fs = require('node:fs/promises');
const https = require('node:https');
const { isIP } = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { createRepositoryDirectory } = require('./repo-store.cjs');

const PAGE_SIZE = 100;
const MAX_PAGE = 100;
const MAX_REPOSITORIES = PAGE_SIZE * MAX_PAGE;
const API_TIMEOUT_MS = 15_000;
const LIST_TIMEOUT_MS = 30_000;
const API_MAX_BYTES = 4 * 1024 * 1024;
// Azure's repository-list endpoint returns the entire organization and has no server-side paging.
const AZURE_INVENTORY_MAX_BYTES = 32 * 1024 * 1024;
const AZURE_INVENTORY_TIMEOUT_MS = 120_000;
const GIT_TIMEOUT_MS = 120_000;
const GIT_MAX_BUFFER = 1024 * 1024;
const MAX_CONNECTIONS = 16;
const MAX_CHECKOUTS = 4;
const CONTROLS = /[\p{Cc}\p{Cf}]/u;

const SOURCE_MANAGER_CAPABILITIES = Object.freeze({
  providers: Object.freeze({
    github: Object.freeze({
      apiOrigin: 'https://api.github.com',
      gitOrigin: 'https://github.com',
      tokenPermissions: 'Contents: read; Metadata: read',
    }),
    'azure-devops': Object.freeze({
      apiOrigin: 'https://dev.azure.com',
      gitOrigin: 'https://dev.azure.com',
      tokenPermissions: 'Code: Read (vso.code)',
      organizationRequired: true,
    }),
    bitbucket: Object.freeze({
      apiOrigin: 'https://api.bitbucket.org',
      gitOrigin: 'https://bitbucket.org',
      tokenPermissions:
        'API token with read:repository:bitbucket (enter your Atlassian account email), or a workspace, project or repository access token with Repositories: Read',
      organizationRequired: true,
      emailOptional: true,
    }),
    'bitbucket-server': Object.freeze({
      apiOrigin: null,
      gitOrigin: null,
      tokenPermissions:
        'HTTP access token with Repository read (project or repository tokens use Bearer authentication)',
      baseUrlRequired: true,
    }),
    gitlab: Object.freeze({
      apiOrigin: 'https://gitlab.com',
      gitOrigin: 'https://gitlab.com',
      tokenPermissions: 'Personal, group or project access token with read_api and read_repository',
      baseUrlOptional: true,
      organizationOptional: true,
    }),
  }),
  pageSize: PAGE_SIZE,
  maxPage: MAX_PAGE,
  maxRepositories: MAX_REPOSITORIES,
  apiTimeoutMs: API_TIMEOUT_MS,
  listTimeoutMs: LIST_TIMEOUT_MS,
  apiMaxBytes: API_MAX_BYTES,
  azureInventoryMaxBytes: AZURE_INVENTORY_MAX_BYTES,
  azureInventoryTimeoutMs: AZURE_INVENTORY_TIMEOUT_MS,
  gitTimeoutMs: GIT_TIMEOUT_MS,
  gitMaxBuffer: GIT_MAX_BUFFER,
  customHosts: Object.freeze(['bitbucket-server', 'gitlab']),
  readOnly: true,
  credentials: 'session-memory-only',
  successfulCheckoutCleanup: 'caller',
});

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
function objectInput(value, keys) {
  if (
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    ![Object.prototype, null].includes(Object.getPrototypeOf(value)) ||
    Object.keys(value).some(key => !keys.includes(key))
  )
    throw failure('SCM_INVALID_INPUT');
  return value;
}
function pageNumber(value = 1) {
  if (typeof value === 'string' && /^[1-9]\d{0,2}$/.test(value)) value = Number(value);
  if (!Number.isInteger(value) || value < 1 || value > MAX_PAGE) throw failure('SCM_INVALID_PAGE');
  return value;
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
function githubOwner(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(value))
    throw failure('SCM_INVALID_RESPONSE');
  return value;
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
function repositoryKey(value) {
  if (Number.isSafeInteger(value) && value > 0) value = String(value);
  if (typeof value !== 'string' || !value.length || value.length > 255 || CONTROLS.test(value))
    throw failure('SCM_REPOSITORY_NOT_FOUND');
  return value;
}
function publicRepository(repo) {
  const { id, name, fullName, defaultBranch, webUrl } = repo;
  return { id, name, fullName, defaultBranch, webUrl };
}
function summary(connection) {
  const { id, provider, label, account, host } = connection;
  return { id, provider, label, account, host };
}
function assertActive(connection) {
  if (connection.closed) throw failure('SCM_CONNECTION_NOT_FOUND');
}
function assertNonsecret(connection, value) {
  const token = connection.token;
  if (
    token &&
    [
      token,
      encode(token),
      Buffer.from(`:${token}`).toString('base64'),
      Buffer.from(`x-access-token:${token}`).toString('base64'),
      Buffer.from(`x-token-auth:${token}`).toString('base64'),
      Buffer.from(`x-bitbucket-api-token-auth:${token}`).toString('base64'),
      Buffer.from(`oauth2:${token}`).toString('base64'),
      ...(connection.email ? [Buffer.from(`${connection.email}:${token}`).toString('base64')] : []),
    ].some(secret => value.includes(secret))
  )
    throw failure('SCM_INVALID_RESPONSE');
  return value;
}
function header(response, name) {
  if (typeof response.headers?.get === 'function') return response.headers.get(name);
  const key = Object.keys(response.headers || {}).find(key => key.toLowerCase() === name);
  const value = key === undefined ? null : response.headers[key];
  return Array.isArray(value) ? value.join(',') : value;
}
function discardBody(response) {
  try {
    if (typeof response?.body?.destroy === 'function') response.body.destroy();
    else response?.body?.cancel?.().catch(() => {});
  } catch {
    /* Do not propagate transport errors or credentials. */
  }
}

async function deadline(connection, timeoutMs, work, parentSignal) {
  assertActive(connection);
  const controller = new AbortController();
  const signal = AbortSignal.any([
    connection.controller.signal,
    controller.signal,
    ...(parentSignal ? [parentSignal] : []),
  ]);
  let onAbort;
  const aborted = new Promise((resolve, reject) => {
    onAbort = () => reject(failure(connection.closed ? 'SCM_CONNECTION_NOT_FOUND' : 'SCM_TIMEOUT'));
    signal.addEventListener('abort', onAbort, { once: true });
    if (signal.aborted) onAbort();
  });
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await Promise.race([
      aborted,
      Promise.resolve().then(() => {
        signal.throwIfAborted();
        return work(signal);
      }),
    ]);
  } finally {
    clearTimeout(timer);
    signal.removeEventListener('abort', onAbort);
  }
}

// Support both standard Node callback functions and async injected test seams.
function invoke(fn, args) {
  return new Promise((resolve, reject) => {
    const done = (error, ...values) => {
      if (error) reject(error);
      else resolve(values.length > 1 ? values : values[0]);
    };
    try {
      // Electron wraps execFile for ASAR support with a zero-arity function.
      // Its return value is a ChildProcess, not completion of the Git command.
      // Always supply the callback; promise-based injected transports ignore it.
      const result = fn(...args, done);
      if (result && typeof result.then === 'function') result.then(resolve, reject);
    } catch (error) {
      reject(error);
    }
  });
}
function publicAddress(address) {
  if (isIP(address) === 4) {
    const [a, b, c] = address.split('.').map(Number);
    return !(
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113)
    );
  }
  if (isIP(address) !== 6) return false;
  const [first, second] = address.split(':').map(part => Number.parseInt(part || '0', 16));
  return (
    first >= 0x2000 &&
    first <= 0x3fff &&
    first !== 0x2002 &&
    first !== 0x3fff &&
    !(first === 0x2001 && (second < 0x200 || second === 0xdb8))
  );
}
// Expand any IPv6 spelling (compressed, expanded, zoned, dotted tail) into its eight 16-bit groups.
function ipv6Groups(address) {
  let text = address.replace(/%.*$/, '');
  const dotted = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(text);
  if (dotted) {
    const [a, b, c, d] = dotted.slice(1).map(Number);
    text = `${text.slice(0, dotted.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = text.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups =
    tail === undefined
      ? left
      : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  return groups.map(group => Number.parseInt(group, 16));
}
// Loopback, link-local and unspecified addresses, including the IPv4 forms embedded in IPv6
// (mapped, translated, compatible, NAT64, 6to4 and Teredo) and every IPv6 spelling.
function reservedAddress(address) {
  if (isIP(address) === 4) return /^(?:127\.|0\.|169\.254\.)/.test(address);
  if (isIP(address) !== 6) return true;
  const g = ipv6Groups(address);
  const v4 = (high, low) => reservedAddress(`${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`);
  const zero = count => g.slice(0, count).every(group => group === 0);
  return (
    (zero(7) && g[7] <= 1) ||
    (g[0] & 0xffc0) === 0xfe80 ||
    (zero(5) && (g[5] === 0 || g[5] === 0xffff) && v4(g[6], g[7])) ||
    (zero(4) && g[4] === 0xffff && g[5] === 0 && v4(g[6], g[7])) ||
    (g[0] === 0x64 && g[1] === 0xff9b && g[2] <= 1 && v4(g[6], g[7])) ||
    (g[0] === 0x2002 && v4(g[1], g[2])) ||
    (g[0] === 0x2001 && g[1] === 0 && v4(g[6] ^ 0xffff, g[7] ^ 0xffff))
  );
}
async function resolveHost(
  lookup,
  host,
  signal,
  { allowPrivate = false, customHost = false } = {},
) {
  signal.throwIfAborted();
  const results = await invoke(lookup, [host, { all: true, verbatim: true }]);
  signal.throwIfAborted();
  if (
    !Array.isArray(results) ||
    !results.length ||
    results.length > 32 ||
    results.some(result => !result || result.family !== isIP(result.address))
  )
    throw failure('SCM_PROVIDER_FAILED');
  // Loopback, link-local and unspecified addresses are never a source server, even where private networks are allowed.
  const reserved = reservedAddress;
  if (
    results.some(
      result => !publicAddress(result.address) && (!allowPrivate || reserved(result.address)),
    )
  ) {
    // Only a user-entered custom host gets the specific explanation; fixed cloud origins keep the generic error.
    throw failure(
      customHost &&
        !allowPrivate &&
        results.every(result => publicAddress(result.address) || !reserved(result.address))
        ? 'SCM_PRIVATE_HOST'
        : 'SCM_PROVIDER_FAILED',
    );
  }
  return [
    ...new Map(
      results.map(result => [result.address, { address: result.address, family: result.family }]),
    ).values(),
  ];
}

// Unlike global fetch, HTTPS request supports a pinned lookup without undici or
// another dependency. No redirect handling, proxy, cookies, or automatic unzip.
async function httpsFetch(lookup, urlString, init) {
  const url = new URL(urlString);
  const addresses = await resolveHost(lookup, url.hostname, init.signal, {
    allowPrivate: init.allowPrivate === true,
    customHost: init.customHost === true,
  });
  return new Promise((resolve, reject) => {
    const request = https.request(
      url,
      {
        method: init.method || 'GET',
        headers: init.headers,
        signal: init.signal,
        agent: false,
        maxHeaderSize: 16 * 1024,
        lookup(host, options, callback) {
          if (host !== url.hostname) return callback(failure('SCM_PROVIDER_FAILED'));
          if (options?.all) callback(null, addresses);
          else callback(null, addresses[0].address, addresses[0].family);
        },
      },
      response =>
        resolve({
          status: response.statusCode,
          headers: response.headers,
          body: response,
          url: urlString,
          redirected: false,
        }),
    );
    request.once('error', reject);
    request.end();
  });
}

function apiUrl(connection, pathname, query = {}) {
  const base =
    connection.apiBase || SOURCE_MANAGER_CAPABILITIES.providers[connection.provider].apiOrigin;
  const origin = new URL(base).origin;
  const basePath = new URL(base).pathname.replace(/\/$/, '');
  const scope = adapterFor(connection.provider).apiScope(connection, basePath);
  const url = new URL(`${base}${pathname}`);
  if (
    url.origin !== origin ||
    url.username ||
    url.password ||
    url.hash ||
    !url.pathname.startsWith(basePath) ||
    (scope !== null && !url.pathname.startsWith(scope))
  )
    throw failure('SCM_INVALID_INPUT');
  for (const [key, value] of Object.entries(query)) url.searchParams.set(key, String(value));
  return url.toString();
}

function githubRepository(connection, raw) {
  const id = typeof raw.id === 'number' && Number.isSafeInteger(raw.id) ? String(raw.id) : raw.id;
  if (typeof id !== 'string' || !/^[1-9]\d{0,19}$/.test(id)) throw failure('SCM_INVALID_RESPONSE');
  const owner = githubOwner(raw.owner?.login);
  const name = segment(raw.name);
  if (!/^[A-Za-z0-9_.-]{1,100}$/.test(name)) throw failure('SCM_INVALID_RESPONSE');
  const webUrl = `https://github.com/${encode(owner)}/${encode(name)}`;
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
const BITBUCKET_SLUG = /^[A-Za-z0-9_.-]{1,128}$/;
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
  // Personal repositories live under ~USER; both paths are built here, never taken from response links.
  const projectPath = projectKey.startsWith('~')
    ? `users/${encode(projectKey.slice(1))}`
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
/**
 * A repository's web and clone URLs must sit under the origin its connection owns: the custom host's base URL, or
 * the provider's fixed Git origin. Git receives the credential only for a clone URL that passed this check.
 */
function assertOwned(connection, value) {
  const owned =
    connection.apiBase || SOURCE_MANAGER_CAPABILITIES.providers[connection.provider]?.gitOrigin;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw failure('SCM_INVALID_RESPONSE');
  }
  if (
    !owned ||
    url.origin !== new URL(owned).origin ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !value.startsWith(`${owned}/`)
  )
    throw failure('SCM_INVALID_RESPONSE');
  return value;
}
/** A provider this module does not implement never borrows another provider's host, URL or credential form. */
function unsupported() {
  throw failure('SCM_PROVIDER_FAILED');
}
// Validation errors are raised before the disabled/filtered check, as in a single combined pass.
function normalizeRepository(connection, raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw failure('SCM_INVALID_RESPONSE');
  const repo = adapterFor(connection.provider).normalize(connection, raw);
  if (!repo) return null;
  for (const value of Object.values(repo)) assertNonsecret(connection, value);
  assertOwned(connection, repo.webUrl);
  assertOwned(connection, repo.cloneUrl);
  return Object.freeze(repo);
}
function remember(connection, repositories) {
  assertActive(connection);
  const fresh = repositories.filter(repo => repo && !connection.repositories.has(repo.id));
  if (connection.repositories.size + fresh.length > MAX_REPOSITORIES) throw failure('SCM_LIMIT');
  for (const repo of repositories.filter(Boolean)) {
    const existing = connection.repositories.get(repo.id);
    if (existing && existing.fullName !== repo.fullName) throw failure('SCM_INVALID_RESPONSE');
  }
  for (const repo of fresh) {
    if (connection.repositories.has(repo.id)) continue;
    connection.repositories.set(repo.id, repo);
    connection.inventory.push(repo);
  }
}
function arrayBody(data, field, max = PAGE_SIZE) {
  const items = field ? data?.[field] : data;
  if (!Array.isArray(items) || items.length > max) throw failure('SCM_INVALID_RESPONSE');
  return items;
}
function githubHasMore(response, data, count, page) {
  if (Number.isSafeInteger(data?.total_count) && data.total_count >= 0)
    return page * PAGE_SIZE < data.total_count;
  const link = header(response, 'link');
  // Only the relation is used. Never visit a provider-supplied Link URL.
  return link ? /(?:^|[,;])\s*rel\s*=\s*"?next(?:"|\s|;|,|$)/i.test(link) : count === PAGE_SIZE;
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
const bearer = connection => `Bearer ${connection.token}`;
function serverRepoPath(repo) {
  return repo.projectKey.startsWith('~')
    ? `/rest/api/1.0/users/${encode(repo.projectKey.slice(1))}/repos/${encode(repo.slug)}`
    : `/rest/api/1.0/projects/${encode(repo.projectKey)}/repos/${encode(repo.slug)}`;
}

const githubAdapter = {
  id: 'github',
  host: 'github.com',
  blankOptional: false,
  acceptsEmail: false,
  organization: value => slugOrganization(value, false, 39),
  endpoint: fixedEndpoint,
  apiScope: () => null,
  accept: 'application/vnd.github+json',
  extraHeaders: Object.freeze({ 'X-GitHub-Api-Version': '2022-11-28' }),
  apiAuthorization: bearer,
  gitAuthorization: connection => basicAuthorization('x-access-token', connection.token),
  normalize: githubRepository,
  async connect(ctx, connection) {
    try {
      const { data } = await ctx.request(connection, '/user');
      connection.account = githubOwner(data?.login);
      connection.kind = 'user';
    } catch (error) {
      if (error.code !== 'SCM_AUTHORIZATION_FAILED' || error.statusCode !== 403) throw error;
      connection.kind = 'installation';
      const repositories = await ctx.loadPage(connection);
      connection.account = repositories.find(Boolean)?.owner || 'GitHub App installation';
    }
    connection.label = `GitHub · ${connection.organization || connection.account}`;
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
    apiBase: 'https://api.github.com',
  }),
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
  apiAuthorization: connection => basicAuthorization('', connection.token),
  gitAuthorization: connection => basicAuthorization('', connection.token),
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
  collectorFields: () => ({}),
  inventoryBudget: true,
};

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
    const gitlabCom = SOURCE_MANAGER_CAPABILITIES.providers.gitlab.apiOrigin;
    const apiBase = baseUrl !== undefined ? serverBase(baseUrl) : gitlabCom;
    // gitlab.com is a fixed public origin: no port, context path, or private-network exception.
    if (new URL(apiBase).hostname === 'gitlab.com' && apiBase !== gitlabCom)
      throw failure('SCM_INVALID_HOST');
    return { apiBase, customHost: apiBase !== gitlabCom };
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

const ADAPTERS = Object.freeze({
  __proto__: null,
  github: Object.freeze(githubAdapter),
  'azure-devops': Object.freeze(azureAdapter),
  bitbucket: Object.freeze(bitbucketAdapter),
  'bitbucket-server': Object.freeze(bitbucketServerAdapter),
  gitlab: Object.freeze(gitlabAdapter),
});
/** The provider's adapter; a provider without one fails closed and never falls through to another. */
function adapterFor(provider) {
  const adapter = typeof provider === 'string' ? ADAPTERS[provider] : undefined;
  if (!adapter) throw failure('SCM_PROVIDER_FAILED');
  return adapter;
}

function windowsGitPath() {
  const systemRoot = process.env.SystemRoot || String.raw`C:\Windows`;
  const programFiles = process.env.ProgramFiles || String.raw`C:\Program Files`;
  return [
    path.win32.join(systemRoot, 'System32'),
    path.win32.join(programFiles, 'Git', 'cmd'),
  ].join(';');
}
function gitEnvironment(tempDir, resolve, cloneUrl, authorization) {
  const env = {
    PATH:
      process.platform === 'win32'
        ? windowsGitPath()
        : '/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin',
    HOME: tempDir,
    USERPROFILE: tempDir,
    XDG_CONFIG_HOME: tempDir,
    LANG: 'C',
    LC_ALL: 'C',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_SYSTEM: os.devNull,
    GIT_CONFIG_GLOBAL: os.devNull,
    GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: '',
    SSH_ASKPASS: '',
    GCM_INTERACTIVE: 'never',
    GIT_ALLOW_PROTOCOL: 'https',
    GIT_PROTOCOL_FROM_USER: '0',
    GIT_LFS_SKIP_SMUDGE: '1',
    GIT_ATTR_NOSYSTEM: '1',
    GIT_NO_REPLACE_OBJECTS: '1',
  };
  if (process.platform === 'win32')
    env.SystemRoot = process.env.SystemRoot || String.raw`C:\Windows`;
  const config = [
    ['core.hooksPath', os.devNull],
    ['core.fsmonitor', 'false'],
    ['core.askPass', ''],
    ['core.attributesFile', os.devNull],
    ['credential.helper', ''],
    ['credential.interactive', 'false'],
    ['credential.useHttpPath', 'true'],
    ['protocol.allow', 'never'],
    ['protocol.https.allow', 'always'],
    ['protocol.file.allow', 'never'],
    ['protocol.ext.allow', 'never'],
    ['http.followRedirects', 'false'],
    ['http.sslVerify', 'true'],
    ['http.proxy', ''],
    ['http.extraHeader', ''],
    ['http.saveCookies', 'false'],
    ['http.cookieFile', ''],
    ['http.lowSpeedLimit', '1024'],
    ['http.lowSpeedTime', '30'],
    ['submodule.recurse', 'false'],
    ['fetch.recurseSubmodules', 'false'],
    ['filter.lfs.process', ''],
    ['filter.lfs.smudge', ''],
    ['filter.lfs.clean', ''],
    ['filter.lfs.required', 'false'],
    ['gc.auto', '0'],
    ['maintenance.auto', 'false'],
    ['transfer.fsckObjects', 'true'],
    ['transfer.bundleURI', 'false'],
    ['fetch.uriprotocols', ''],
    ['promisor.acceptFromServer', 'none'],
    ['init.templateDir', ''],
  ];
  if (resolve) config.push(['http.curloptResolve', resolve]);
  if (process.platform === 'win32') config.push(['core.longpaths', 'true']);
  // Command-scope environment config is never written to .git/config. The scope
  // matches only this HTTPS repository path (and its smart-HTTP subpaths).
  if (authorization)
    config.push([`http.${cloneUrl}.extraHeader`, `Authorization: ${authorization}`]);
  env.GIT_CONFIG_COUNT = String(config.length);
  config.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  return env;
}

function repositoryFor(connection, id) {
  const repo = connection.repositories.get(repositoryKey(id));
  if (!repo) throw failure('SCM_REPOSITORY_NOT_FOUND');
  return repo;
}
function publicAsync(work, code = 'SCM_PROVIDER_FAILED') {
  return async (...args) => {
    try {
      return await work(...args);
    } catch (error) {
      throw error instanceof SourceManagerError ? error : failure(code);
    }
  };
}
function serialized(connection, work) {
  const job = connection.queue.then(() =>
    deadline(
      connection,
      connection.paging?.budget === 'inventory' ? AZURE_INVENTORY_TIMEOUT_MS : LIST_TIMEOUT_MS,
      work,
    ),
  );
  connection.queue = job.catch(() => {});
  return job;
}
function basicAuthorization(user, token) {
  const credential = Buffer.from(`${user}:${token}`).toString('base64');
  return `Basic ${credential}`;
}
function apiHeaders(connection) {
  const adapter = adapterFor(connection.provider);
  return {
    Accept: adapter.accept,
    Authorization: adapter.apiAuthorization(connection),
    'User-Agent': 'threatlint-source-manager',
    'Accept-Encoding': 'identity',
    ...adapter.extraHeaders,
  };
}
function validateApiResponse(response, url, maxBytes = API_MAX_BYTES) {
  if (
    response?.redirected ||
    (response?.url && response.url !== url) ||
    !Number.isInteger(response?.status)
  )
    throw failure('SCM_INVALID_RESPONSE');
  if (response.status === 401 || response.status === 403)
    throw failure('SCM_AUTHORIZATION_FAILED', response.status);
  if (response.status !== 200) throw failure('SCM_PROVIDER_FAILED');
  const length = header(response, 'content-length');
  if (length && (!/^\d+$/.test(length) || Number(length) > maxBytes))
    throw failure('SCM_RESPONSE_TOO_LARGE');
  const encoding = header(response, 'content-encoding');
  if (encoding && encoding !== 'identity') throw failure('SCM_INVALID_RESPONSE');
  const type = header(response, 'content-type');
  if (type && !/^application\/(?:[\w.-]+\+)?json(?:;|$)/i.test(type))
    throw failure('SCM_INVALID_RESPONSE');
  if (!response.body?.[Symbol.asyncIterator]) throw failure('SCM_INVALID_RESPONSE');
}
async function* readerChunks(reader) {
  const { done, value } = await reader.read();
  if (done) {
    return;
  }
  yield value;
  yield* readerChunks(reader);
}
// A stalled body must be cancelled through its reader; a locked stream ignores body.cancel().
async function readBoundedBody(body, signal, maxBytes = API_MAX_BYTES) {
  const reader = typeof body.getReader === 'function' ? body.getReader() : null;
  const cancelRead = () => reader?.cancel().catch(() => {});
  signal.addEventListener('abort', cancelRead, { once: true });
  if (signal.aborted) cancelRead();
  const chunks = [];
  let bytes = 0;
  try {
    for await (const chunk of reader ? readerChunks(reader) : body) {
      signal.throwIfAborted();
      const buffer = Buffer.from(chunk);
      bytes += buffer.length;
      if (bytes > maxBytes) throw failure('SCM_RESPONSE_TOO_LARGE');
      chunks.push(buffer);
    }
  } finally {
    signal.removeEventListener('abort', cancelRead);
  }
  return Buffer.concat(chunks);
}
function pinnedResolve(host, addresses, port = 443) {
  const list = addresses
    .map(({ address, family }) => (family === 6 ? `[${address}]` : address))
    .join(',');
  return `${host}:${port}:${list}`;
}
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

function createSourceManagers(options = {}) {
  objectInput(options, [
    'fetch',
    'execFile',
    'lookup',
    'createRepositoryDirectory',
    'allowPrivateHosts',
  ]);
  for (const [key, value] of Object.entries(options)) {
    if (
      value !== undefined &&
      (key === 'allowPrivateHosts' ? typeof value !== 'boolean' : typeof value !== 'function')
    )
      throw failure('SCM_INVALID_INPUT');
  }
  // Private networks are allowed only for a custom host (Bitbucket Data Center, GitLab Self-Managed). A hosted profile worker
  // keeps the public-only rule unless its operator opts in, so one tenant cannot reach the host's network.
  const allowPrivateHosts =
    options.allowPrivateHosts ??
    (!process.env.THREATLINT_PROFILE_WORKER ||
      process.env.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS === '1');
  const lookup = options.lookup || nativeLookup;
  const fetch = options.fetch || ((url, init) => httpsFetch(lookup, url, init));
  const execFile = options.execFile || nativeExecFile;
  const allocateDirectory = options.createRepositoryDirectory || createRepositoryDirectory;
  const connections = new Map();
  let pendingConnections = 0,
    activeCheckouts = 0;

  function connectionFor(id) {
    if (typeof id !== 'string' || !/^[0-9a-f-]{36}$/.test(id))
      throw failure('SCM_CONNECTION_NOT_FOUND');
    const connection = connections.get(id);
    if (!connection) throw failure('SCM_CONNECTION_NOT_FOUND');
    assertActive(connection);
    return connection;
  }
  // Named request budgets; only an adapter with inventoryBudget may use 'inventory'.
  const BUDGETS = Object.freeze({
    __proto__: null,
    api: Object.freeze({ maxBytes: API_MAX_BYTES, timeoutMs: API_TIMEOUT_MS }),
    inventory: Object.freeze({
      maxBytes: AZURE_INVENTORY_MAX_BYTES,
      timeoutMs: AZURE_INVENTORY_TIMEOUT_MS,
    }),
  });
  async function requestJson(connection, pathname, query, parentSignal, budget = 'api') {
    const limits = BUDGETS[budget];
    if (!limits || (budget !== 'api' && !adapterFor(connection.provider).inventoryBudget))
      throw failure('SCM_INVALID_INPUT');
    const { maxBytes, timeoutMs } = limits;
    return deadline(
      connection,
      timeoutMs,
      async signal => {
        const url = apiUrl(connection, pathname, query);
        let response;
        try {
          response = await fetch(url, {
            method: 'GET',
            redirect: 'manual',
            signal,
            credentials: 'omit',
            cache: 'no-store',
            headers: apiHeaders(connection),
            ...(connection.allowPrivate ? { allowPrivate: true } : {}),
            ...(connection.customHost ? { customHost: true } : {}),
          });
          validateApiResponse(response, url, maxBytes);
          const body = await readBoundedBody(response.body, signal, maxBytes);
          const data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
          assertActive(connection);
          return { data, response };
        } catch (error) {
          discardBody(response);
          throw error instanceof SourceManagerError ? error : failure('SCM_PROVIDER_FAILED');
        }
      },
      parentSignal,
    );
  }
  /** One repository page through the provider; the core applies complete and advances nextPage. */
  async function loadRepositoryPage(connection, signal) {
    const adapter = adapterFor(connection.provider);
    const { repositories, complete } = await adapter.repositoryPage(
      ctx,
      connection,
      connection.nextPage,
      signal,
    );
    connection.complete = complete;
    if (adapter.repositoryPaging === 'pages') connection.nextPage += 1;
    return repositories;
  }
  const ctx = Object.freeze({
    request: requestJson,
    normalize: normalizeRepository,
    remember,
    assertNonsecret,
    loadPage: loadRepositoryPage,
  });
  const connect = publicAsync(async (input = {}) => {
    objectInput(input, ['provider', 'token', 'organization', 'email', 'baseUrl']);
    const { provider, token } = input;
    if (
      typeof provider !== 'string' ||
      !Object.hasOwn(SOURCE_MANAGER_CAPABILITIES.providers, provider)
    )
      throw failure('SCM_INVALID_PROVIDER');
    const adapter = adapterFor(provider);
    const optional = value => (adapter.blankOptional && value === '' ? undefined : value);
    const organization = optional(input.organization),
      baseUrl = optional(input.baseUrl);
    if (
      typeof token !== 'string' ||
      token.length < 8 ||
      token.length > 4096 ||
      /[^\x21-\x7e]/.test(token)
    )
      throw failure('SCM_INVALID_TOKEN');
    adapter.organization(organization);
    const email = input.email === undefined || input.email === '' ? undefined : input.email;
    if (
      email !== undefined &&
      (!adapter.acceptsEmail ||
        typeof email !== 'string' ||
        email.length > 254 ||
        !/^[^\s@:]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,24}$/.test(email))
    )
      throw failure('SCM_INVALID_EMAIL');
    const { apiBase, customHost } = adapter.endpoint(baseUrl);
    const host = apiBase ? new URL(apiBase).host : adapter.host;
    if (!host) unsupported();
    if (connections.size + pendingConnections >= MAX_CONNECTIONS) throw failure('SCM_LIMIT');
    pendingConnections++;
    const connection = {
      id: randomUUID(),
      provider,
      token,
      organization: organization?.toLowerCase(),
      email,
      apiBase,
      customHost,
      allowPrivate: customHost && allowPrivateHosts,
      host,
      repositories: new Map(),
      inventory: [],
      branchPages: new Map(),
      nextPage: 1,
      complete: false,
      queue: Promise.resolve(),
      controller: new AbortController(),
      closed: false,
    };
    try {
      await adapter.connect(ctx, connection);
      assertNonsecret(connection, connection.account);
      assertNonsecret(connection, connection.label);
      connections.set(connection.id, connection);
      return summary(connection);
    } catch (error) {
      connection.token = '';
      connection.controller.abort();
      throw error;
    } finally {
      pendingConnections--;
    }
  });

  const repositories = publicAsync(async (id, input = {}) => {
    objectInput(input, ['search', 'page']);
    const connection = connectionFor(id);
    const page = pageNumber(input.page);
    if (
      input.search !== undefined &&
      (typeof input.search !== 'string' ||
        input.search.length > 200 ||
        CONTROLS.test(input.search) ||
        !input.search.isWellFormed())
    )
      throw failure('SCM_INVALID_INPUT');
    const search = (input.search || '').trim().toLowerCase();
    return serialized(connection, async signal => {
      const matches = () =>
        connection.inventory.filter(
          repo =>
            repo.fullName.toLowerCase().includes(search) ||
            repo.name.toLowerCase().includes(search),
        );
      const end = page * PAGE_SIZE;
      // One-item lookahead makes hasMore truthful, including filtered searches. Pages load strictly in order.
      const fill = async () => {
        const current = matches();
        if (connection.complete || current.length > end) return current;
        if (connection.nextPage > MAX_PAGE) throw failure('SCM_LIMIT');
        await loadRepositoryPage(connection, signal);
        return fill();
      };
      const filtered = await fill();
      assertActive(connection);
      return {
        repositories: filtered.slice(end - PAGE_SIZE, end).map(publicRepository),
        page,
        hasMore: filtered.length > end,
      };
    });
  });

  const refreshCredential = publicAsync(async (id, input = {}) => {
    objectInput(input, ['token']);
    const connection = connectionFor(id),
      token = input.token;
    const refresh = adapterFor(connection.provider).refresh;
    if (!refresh?.canRefresh(connection)) throw failure('SCM_INVALID_INPUT');
    if (
      typeof token !== 'string' ||
      token.length < 8 ||
      token.length > 4096 ||
      /[^\x21-\x7e]/.test(token)
    )
      throw failure('SCM_INVALID_TOKEN');
    // Validate the new installation token before touching the active session. Repositories and the
    // selected branch stay bound to this ID; checkout still verifies current access and commit via API.
    const probe = { ...connection, token, controller: new AbortController() };
    await refresh.probe(ctx, probe);
    assertActive(connection);
    connection.token = token;
    connection.branchPages.clear();
    return summary(connection);
  });

  function branchState(connection, repo) {
    let state = connection.branchPages.get(repo.id);
    if (!state) {
      state = { pages: new Map(), cursors: new Map([[1, '']]) };
      connection.branchPages.set(repo.id, state);
    }
    return state;
  }

  async function fetchBranchPage(connection, repo, state, current, signal) {
    const { names, hasMore } = await adapterFor(connection.provider).branchPage(
      ctx,
      connection,
      repo,
      state,
      current,
      signal,
    );
    names.forEach(name => assertNonsecret(connection, name));
    assertActive(connection);
    state.pages.set(current, {
      branches: [...new Set(names)].map(name => ({ name })),
      page: current,
      hasMore: current < MAX_PAGE && hasMore,
    });
  }
  // Chained pages (continuation tokens, start offsets) load strictly in order; direct pages load alone.
  const directPages = connection => adapterFor(connection.provider).branchPaging === 'direct';
  async function loadBranchPages(
    connection,
    repo,
    state,
    page,
    signal,
    current = directPages(connection) ? page : 1,
  ) {
    if (current > page) return null;
    if (!state.pages.has(current)) {
      if (!directPages(connection) && !state.cursors.has(current))
        return { branches: [], page, hasMore: false };
      await fetchBranchPage(connection, repo, state, current, signal);
    }
    return loadBranchPages(connection, repo, state, page, signal, current + 1);
  }

  const branches = publicAsync(async (id, repositoryId, input = {}) => {
    objectInput(input, ['page']);
    const connection = connectionFor(id),
      repo = repositoryFor(connection, repositoryId),
      page = pageNumber(input.page);
    return serialized(connection, async signal => {
      const state = branchState(connection, repo);
      if (state.pages.has(page)) return structuredClone(state.pages.get(page));
      const missing = await loadBranchPages(connection, repo, state, page, signal);
      return missing || structuredClone(state.pages.get(page));
    });
  });

  async function confirmBranch(connection, repo, branch, signal) {
    const commit = await adapterFor(connection.provider).confirmBranch(
      ctx,
      connection,
      repo,
      branch,
      signal,
    );
    if (typeof commit !== 'string' || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(commit))
      throw failure('SCM_BRANCH_NOT_FOUND');
    return commit.toLowerCase();
  }

  async function runGit(connection, tempDir, cwd, args, env, timeoutMs = 10_000) {
    try {
      return await deadline(connection, timeoutMs, async signal => {
        const result = await invoke(execFile, [
          'git',
          ['--no-pager', '--no-optional-locks', ...args],
          {
            cwd,
            env,
            signal,
            timeout: timeoutMs,
            maxBuffer: GIT_MAX_BUFFER,
            encoding: 'utf8',
            shell: false,
            windowsHide: true,
            killSignal: 'SIGKILL',
          },
        ]);
        const stdout = Array.isArray(result) ? result[0] : result?.stdout;
        return typeof stdout === 'string' ? stdout : '';
      });
    } catch (error) {
      if (
        error instanceof SourceManagerError &&
        ['SCM_CONNECTION_NOT_FOUND', 'SCM_TIMEOUT'].includes(error.code)
      )
        throw error;
      // Classify locally, but never return Git stderr: it may contain an authorization header or URL credential.
      if (error.code === 'ENOENT') throw failure('SCM_GIT_NOT_FOUND');
      const detail = String(error.stderr || '');
      if (/certificate|SSL peer|SSL connect|unable to get.*issuer/i.test(detail))
        throw failure('SCM_GIT_TLS_FAILED');
      if (
        /authentication failed|could not read.*username|HTTP.*(?:401|403)|access denied/i.test(
          detail,
        )
      )
        throw failure('SCM_AUTHORIZATION_FAILED');
      if (
        /could not resolve|failed to connect|couldn't connect|connection.*(?:reset|refused)|network is unreachable/i.test(
          detail,
        )
      )
        throw failure('SCM_GIT_NETWORK_FAILED');
      throw failure('SCM_CHECKOUT_FAILED');
    } finally {
      // Clear secret command-scope values even when an injected executor retains
      // the options object. Never attach executor errors, stderr, or env to errors.
      for (let index = 0; index < Number(env.GIT_CONFIG_COUNT); index++) {
        if (env[`GIT_CONFIG_KEY_${index}`]?.endsWith('.extraHeader'))
          env[`GIT_CONFIG_VALUE_${index}`] = '';
      }
    }
  }

  const checkout = publicAsync(async (id, input = {}) => {
    objectInput(input, ['repositoryId', 'branch']);
    const connection = connectionFor(id),
      repo = repositoryFor(connection, input.repositoryId);
    if (activeCheckouts >= MAX_CHECKOUTS) throw failure('SCM_LIMIT');
    activeCheckouts++;
    let tempDir;
    try {
      const adapter = adapterFor(connection.provider);
      const requested = input.branch === undefined ? repo.defaultBranch : input.branch;
      const branch = branchName(
        requested === '' && adapter.defaultBranch
          ? await deadline(connection, API_TIMEOUT_MS, signal =>
              adapter.defaultBranch(ctx, connection, repo, signal),
            )
          : requested,
      );
      assertNonsecret(connection, branch);
      const expectedCommit = await confirmBranch(connection, repo, branch);
      const cloneUrl = new URL(repo.cloneUrl);
      const host = cloneUrl.hostname;
      const addresses = await deadline(connection, API_TIMEOUT_MS, signal =>
        resolveHost(lookup, host, signal, {
          allowPrivate: connection.allowPrivate,
          customHost: connection.customHost,
        }),
      );
      const resolve = pinnedResolve(host, addresses, Number(cloneUrl.port) || 443);
      assertActive(connection);
      try {
        tempDir = await allocateDirectory('threatlint-scm-');
      } catch {
        throw failure('SCM_STORAGE_UNAVAILABLE');
      }
      const repoPath = path.join(tempDir, 'repository');
      assertOwned(connection, repo.cloneUrl);
      // Git over HTTPS: a header scoped to the clone URL, never a URL credential.
      const authorization = adapter.gitAuthorization(connection);
      const env = gitEnvironment(tempDir, resolve, repo.cloneUrl, authorization);
      await runGit(
        connection,
        tempDir,
        tempDir,
        [
          'clone',
          '--quiet',
          '--no-progress',
          '--depth=1',
          '--single-branch',
          '--no-tags',
          '--no-recurse-submodules',
          '--template=',
          '--branch',
          branch,
          '--',
          repo.cloneUrl,
          repoPath,
        ],
        env,
        GIT_TIMEOUT_MS,
      );
      const cleanEnv = gitEnvironment(tempDir);
      const commit = (
        await runGit(
          connection,
          tempDir,
          repoPath,
          ['rev-parse', '--verify', 'HEAD^{commit}'],
          cleanEnv,
        )
      ).trim();
      const actualBranch = (
        await runGit(
          connection,
          tempDir,
          repoPath,
          ['symbolic-ref', '--quiet', '--short', 'HEAD'],
          cleanEnv,
        )
      ).trim();
      if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(commit) || actualBranch !== branch)
        throw failure('SCM_CHECKOUT_FAILED');
      if (commit.toLowerCase() !== expectedCommit) throw failure('SCM_BRANCH_MOVED');
      // Pin the local review to the verified object, never to a moving branch ref.
      // This host-owned setup does not grant an agent permission to mutate source.
      await runGit(
        connection,
        tempDir,
        repoPath,
        ['checkout', '--quiet', '--detach', expectedCommit, '--'],
        cleanEnv,
      );
      assertNonsecret(connection, commit);
      assertActive(connection);
      return {
        repoPath,
        tempDir,
        provenance: {
          provider: connection.provider,
          repository: repo.fullName,
          branch,
          commit,
          webUrl: repo.webUrl,
        },
      };
    } catch (error) {
      if (tempDir) await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
      throw error;
    } finally {
      activeCheckouts--;
    }
  }, 'SCM_CHECKOUT_FAILED');

  function list() {
    return [...connections.values()].map(summary);
  }
  // Host-internal: hands an active connection's credential to a local child process environment
  // (detect-xshell fleet scans). Never route this value to HTTP, MCP, logs, or stored job state.
  function credential(id) {
    const connection = connectionFor(id);
    if (!connection.token) throw failure('SCM_CONNECTION_NOT_FOUND');
    return Object.freeze({
      provider: connection.provider,
      token: connection.token,
      account: connection.account,
      ...(connection.organization ? { organization: connection.organization } : {}),
      ...(connection.email ? { email: connection.email } : {}),
      ...adapterFor(connection.provider).collectorFields(connection),
    });
  }
  function disconnect(id) {
    const connection = connections.get(id);
    if (!connection) return false;
    connections.delete(id);
    connection.closed = true;
    connection.token = '';
    connection.controller.abort();
    connection.repositories.clear();
    connection.inventory.length = 0;
    connection.branchPages.clear();
    return true;
  }

  return Object.freeze({
    connect,
    list,
    disconnect,
    repositories,
    branches,
    checkout,
    refreshCredential,
    credential,
  });
}

module.exports = { createSourceManagers, SOURCE_MANAGER_CAPABILITIES };
