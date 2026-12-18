'use strict';

/**
 * GitHub App source for the Workbench, shared with `threatlint github login`.
 *
 * Settings live in ~/.threatlint/github-app.json (THREATLINT_HOME relocates it; the THREATLINT_GITHUB_APP_ID,
 * THREATLINT_GITHUB_APP_INSTALLATION_ID, THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE, and THREATLINT_GITHUB_API_URL
 * environment variables override it), readable only by the current user:
 *   { "appId": "...", "installationId": "...", "privateKeyFile": "/path/to/app.pem", "apiUrl": "https://api.github.com" }
 * Only the key's path is stored. The key is read from that file when a token is minted, the App JWT is signed
 * here with node:crypto (RS256), and the installation token is cached in memory until five minutes before it
 * expires. Neither the key, the JWT, nor the token is ever returned to the browser; the settings page only
 * learns which values are set.
 *
 * A saved Integrations connection (provider github-app) mints through installationFor(row, network) instead: its
 * PEM arrives as the privateKey string, never a file. The API URL follows the GitHub host rule
 * (./github-endpoints.cjs): github.com, GHE.com or a GitHub Enterprise Server, whose requests go through the DNS pin
 * of ./pinned-https.cjs with the caller's private-network policy.
 */

const crypto = require('node:crypto');
const { lookup: nativeLookup } = require('node:dns');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { writeFileAtomic } = require('./atomic-file.cjs');
const { githubEndpoints } = require('./github-endpoints.cjs');
const { pinnedFetch, resolveHost, privateHostsAllowed } = require('./pinned-https.cjs');

const DEFAULT_API_URL = 'https://api.github.com';
const REFRESH_MARGIN_MS = 5 * 60_000;
const JWT_BACKDATE_S = 60;
const JWT_LIFETIME_S = 540;
const TIMEOUT_MS = 15_000;
const APP_ID = /^[A-Za-z0-9.]{1,64}$/;
const INSTALLATION_ID = /^[0-9]{1,20}$/;
/** A GitHub account login: what an installation's owner may be called. */
const GITHUB_OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const ENV = {
  appId: 'THREATLINT_GITHUB_APP_ID',
  installationId: 'THREATLINT_GITHUB_APP_INSTALLATION_ID',
  privateKeyFile: 'THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE',
  apiUrl: 'THREATLINT_GITHUB_API_URL',
};
const PERMISSIONS =
  'Metadata: read; Contents: read (Pull requests and Issues: read & write only for PR comments and issues)';

class GitHubAppError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

function configPath() {
  return path.join(
    process.env.THREATLINT_HOME || path.join(os.homedir(), '.threatlint'),
    'github-app.json',
  );
}

function readSaved() {
  try {
    const value = JSON.parse(fs.readFileSync(configPath(), 'utf8'));
    return Object.fromEntries(
      Object.keys(ENV).map(key => [key, String(value?.[key] || '').trim()]),
    );
  } catch {
    return { appId: '', installationId: '', privateKeyFile: '', apiUrl: '' };
  }
}

/** Environment over the saved file; null when no App is configured. */
function readConfig() {
  const saved = readSaved();
  const config = Object.fromEntries(
    Object.entries(ENV).map(([key, name]) => [key, (process.env[name] || '').trim() || saved[key]]),
  );
  config.apiUrl ||= DEFAULT_API_URL;
  config.privateKeyEnvironment = !!process.env.THREATLINT_GITHUB_APP_PRIVATE_KEY;
  return config.appId &&
    config.installationId &&
    (config.privateKeyFile || config.privateKeyEnvironment)
    ? config
    : null;
}

/** The canonical API URL of github.com, a GHE.com subdomain or a GitHub Enterprise Server; any other host is refused. */
function validateApiUrl(value) {
  try {
    return githubEndpoints(String(value || '').trim()).apiUrl;
  } catch (error) {
    throw new GitHubAppError(error.message);
  }
}

function validate(config) {
  if (!APP_ID.test(config.appId || ''))
    throw new GitHubAppError("The GitHub App ID is not valid (digits, or the App's client ID)");
  if (!INSTALLATION_ID.test(config.installationId || ''))
    throw new GitHubAppError('The installation ID must be digits');
  if (typeof config.privateKey === 'string') {
    if (!config.privateKey) throw new GitHubAppError("Upload the App's private key (.pem)");
  } else if (!config.privateKeyEnvironment && !path.isAbsolute(config.privateKeyFile || ''))
    throw new GitHubAppError("Enter the absolute path to the App's private key (.pem)");
  return { ...config, apiUrl: validateApiUrl(config.apiUrl || DEFAULT_API_URL) };
}

function base64url(value) {
  return Buffer.from(value).toString('base64url');
}

/** RS256 App JWT: iat = now - 60 s, exp = now + 9 min, iss = App ID. */
function appJwt(config, nowMs = Date.now()) {
  let key;
  try {
    key =
      typeof config.privateKey === 'string'
        ? config.privateKey
        : config.privateKeyEnvironment
          ? process.env.THREATLINT_GITHUB_APP_PRIVATE_KEY
          : fs.readFileSync(config.privateKeyFile, 'utf8');
  } catch {
    throw new GitHubAppError('The GitHub App private key file is set but cannot be read');
  }
  const issued = Math.floor(nowMs / 1000);
  const input = `${base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${base64url(JSON.stringify({ iat: issued - JWT_BACKDATE_S, exp: issued + JWT_LIFETIME_S, iss: config.appId }))}`;
  try {
    return `${input}.${crypto.createSign('RSA-SHA256').update(input).sign(key, 'base64url')}`;
  } catch {
    throw new GitHubAppError(
      "The GitHub App private key could not sign the JWT; use the App's PEM key",
    );
  }
}

const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');

/**
 * fetch is the transport for github.com and GHE.com; a GitHub Enterprise Server is always resolved through lookup
 * first, under allowPrivate (default: privateHostsAllowed()), and then reached through the DNS pin, or through the
 * injected fetch once its address passed.
 */
function createGitHubApp({
  fetch: fetchImpl,
  lookup,
  allowPrivate = privateHostsAllowed(),
  now = Date.now,
} = {}) {
  const cache = new Map();

  async function send(url, init, apiUrl) {
    if (githubEndpoints(apiUrl).kind !== 'ghes') return (fetchImpl || globalThis.fetch)(url, init);
    const network = { lookup: lookup || nativeLookup, allowPrivate, customHost: true };
    if (!fetchImpl) return pinnedFetch(url, init, network);
    await resolveHost(network.lookup, new URL(url).hostname, init.signal, network);
    return fetchImpl(url, init);
  }

  async function request(method, url, authorization, apiUrl) {
    let response;
    try {
      response = await send(
        url,
        {
          method,
          redirect: 'error',
          signal: AbortSignal.timeout(TIMEOUT_MS),
          headers: {
            Authorization: authorization,
            Accept: 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'threatlint-workbench',
          },
        },
        apiUrl,
      );
    } catch (error) {
      if (error?.code === 'SCM_PRIVATE_HOST') throw new GitHubAppError(error.message, 400);
      throw new GitHubAppError('GitHub could not be reached (redirects are refused)', 502);
    }
    if (!response.ok) {
      const hint =
        {
          401: ' (the App ID or private key was rejected)',
          403: ' (the App lacks permission)',
          404: ' (the installation was not found)',
        }[response.status] || '';
      throw new GitHubAppError(
        `GitHub API request failed: HTTP ${response.status}${hint}`,
        response.status === 401 || response.status === 404 ? 400 : 502,
      );
    }
    try {
      return await response.json();
    } catch {
      throw new GitHubAppError('GitHub returned a response that is not JSON', 502);
    }
  }

  /** { token, expiresAt } for the configured (or given) App; cached until five minutes before expiry. Server-side only. */
  async function installationToken(input = readConfig()) {
    if (!input) throw new GitHubAppError('No GitHub App is configured', 404);
    const config = validate(input);
    const key = `${config.apiUrl}\n${config.appId}\n${config.installationId}\n${config.privateKeyFile || ''}\n${
      typeof config.privateKey === 'string'
        ? sha256(config.privateKey)
        : config.privateKeyEnvironment
          ? sha256(process.env.THREATLINT_GITHUB_APP_PRIVATE_KEY || '')
          : ''
    }`;
    const cached = cache.get(key);
    if (cached && cached.expiresAt - REFRESH_MARGIN_MS > now()) return cached;
    const data = await request(
      'POST',
      `${config.apiUrl}/app/installations/${config.installationId}/access_tokens`,
      `Bearer ${appJwt(config, now())}`,
      config.apiUrl,
    );
    if (typeof data?.token !== 'string' || !data.token)
      throw new GitHubAppError('GitHub did not return an installation token', 502);
    const expiresAt = Date.parse(data.expires_at) || now() + 3_600_000;
    const entry = { token: data.token, expiresAt };
    cache.set(key, entry);
    return entry;
  }

  /**
   * The login of the account (organization or user) the installation is on, or '' when GitHub names none;
   * asked once with the App JWT and cached with the installation's tokens. Server-side only.
   */
  async function installationAccount(input) {
    const config = validate(input || {});
    const key = `${config.apiUrl}\n${config.appId}\n${config.installationId}\naccount\n${
      typeof config.privateKey === 'string' ? sha256(config.privateKey) : ''
    }`;
    const cached = cache.get(key);
    if (cached) return cached.account;
    const data = await request(
      'GET',
      `${config.apiUrl}/app/installations/${config.installationId}`,
      `Bearer ${appJwt(config, now())}`,
      config.apiUrl,
    );
    const login = data?.account?.login;
    const account = typeof login === 'string' && GITHUB_OWNER.test(login) ? login : '';
    cache.set(key, { account });
    return account;
  }

  /** Repositories visible to the installation (count and first owner), to validate settings. */
  async function check(input = readConfig()) {
    const config = validate(input || {});
    const { token } = await installationToken(config);
    const data = await request(
      'GET',
      `${config.apiUrl}/installation/repositories?per_page=1`,
      `Bearer ${token}`,
      config.apiUrl,
    );
    const owner = Array.isArray(data?.repositories)
      ? String(data.repositories[0]?.owner?.login || '')
      : '';
    return { repositories: Number(data?.total_count) || 0, owner };
  }

  /** What the settings page may see: which values are set, never the IDs' use, the key, or a token. */
  function publicStatus() {
    const config = readConfig();
    const saved = readSaved();
    return {
      configured: !!config,
      appIdSet: !!config?.appId,
      installationIdSet: !!config?.installationId,
      privateKeyFileSet: !!config?.privateKeyFile || !!config?.privateKeyEnvironment,
      apiUrl: config?.apiUrl || saved.apiUrl || DEFAULT_API_URL,
      fromEnvironment:
        !!config?.privateKeyEnvironment || Object.values(ENV).some(name => !!process.env[name]),
      path: configPath(),
      permissions: PERMISSIONS,
    };
  }

  /** Validate (by minting a token and listing one repository), then save. Blank fields keep the saved values. */
  async function save(body = {}) {
    const saved = readSaved();
    const field = name =>
      typeof body[name] === 'string' && body[name].trim() ? body[name].trim() : saved[name];
    const config = validate({
      appId: field('appId'),
      installationId: field('installationId'),
      privateKeyFile: (field('privateKeyFile') || '').replace(/^~(?=\/|$)/, os.homedir()),
      apiUrl: field('apiUrl') || DEFAULT_API_URL,
    });
    if (!fs.existsSync(config.privateKeyFile))
      throw new GitHubAppError('The private key file does not exist');
    const result = await check(config);
    const file = configPath();
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    writeFileAtomic(file, `${JSON.stringify(config, null, 2)}\n`);
    return { ...publicStatus(), ...result };
  }

  function clear() {
    cache.clear();
    try {
      fs.unlinkSync(configPath());
      return true;
    } catch {
      return false;
    }
  }

  return {
    installationToken,
    installationAccount,
    check,
    publicStatus,
    save,
    clear,
    /** Forget every cached token, or only those of one App installation ({ apiUrl, appId, installationId }). */
    clearTokens(installation) {
      if (!installation) return cache.clear();
      const prefix = `${installation.apiUrl}\n${installation.appId}\n${installation.installationId}\n`;
      for (const key of cache.keys()) if (key.startsWith(prefix)) cache.delete(key);
    },
    configured: () => !!readConfig(),
  };
}

// One minter per network policy, so a saved connection's token is cached across requests.
const minters = [];
function minterFor({ fetchImpl, lookup, allowPrivate = privateHostsAllowed() } = {}) {
  let entry = minters.find(
    item =>
      item.fetchImpl === fetchImpl && item.lookup === lookup && item.allowPrivate === allowPrivate,
  );
  if (!entry) {
    entry = {
      fetchImpl,
      lookup,
      allowPrivate,
      app: createGitHubApp({ fetch: fetchImpl, lookup, allowPrivate }),
    };
    minters.push(entry);
  }
  return entry.app;
}
const installationOf = row => ({
  apiUrl: validateApiUrl(row.baseUrl || DEFAULT_API_URL),
  appId: row.appId,
  installationId: row.installationId,
});

/**
 * { token, expiresAt } for a saved github-app connection { appId, installationId, baseUrl, privateKey }, minted
 * server-side and cached in memory until five minutes before it expires. network = { fetchImpl?, lookup?,
 * allowPrivate? } (the hosted gateway passes privateHostsAllowed({ hosted: true })).
 */
function installationFor(row, network = {}) {
  return minterFor(network).installationToken({
    ...installationOf(row),
    privateKey: typeof row.privateKey === 'string' ? row.privateKey : '',
  });
}
/** The account login a saved github-app connection's installation is on ('' when unknown); cached in memory. */
function installationAccountFor(row, network = {}) {
  return minterFor(network).installationAccount({
    ...installationOf(row),
    privateKey: typeof row.privateKey === 'string' ? row.privateKey : '',
  });
}
/** Forget the installation tokens minted for one saved connection, or for every one. */
function clearInstallationTokens(row) {
  let installation;
  try {
    installation = row ? installationOf(row) : undefined;
  } catch {
    installation = undefined;
  }
  for (const { app } of minters) app.clearTokens(installation);
}

module.exports = {
  createGitHubApp,
  installationFor,
  installationAccountFor,
  clearInstallationTokens,
  appJwt,
  readConfig,
  configPath,
  validateApiUrl,
  GitHubAppError,
  DEFAULT_API_URL,
};
