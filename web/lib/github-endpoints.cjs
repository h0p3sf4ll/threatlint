'use strict';

/**
 * The GitHub host rule, a line-for-line port of Python `_endpoints` (src/threatlint/github_repository.py):
 * githubEndpoints(url) -> { kind, apiUrl, webUrl, hostname }, where kind is
 * - 'github': https://api.github.com (web https://github.com);
 * - 'ghe':    GitHub Enterprise Cloud with data residency, https://api.SUBDOMAIN.ghe.com (web https://SUBDOMAIN.ghe.com);
 * - 'ghes':   GitHub Enterprise Server, https://HOST/api/v3 (web https://HOST).
 * Only https, no port other than 443, no user information, query or fragment, a lower-case DNS name, and never
 * github.com or a *.ghe.com host with a path. As input sugar (Node only; Python refuses it) the web address is
 * accepted too: https://SUBDOMAIN.ghe.com gives the GHE.com API, and https://HOST gives HOST/api/v3. The caller
 * stores apiUrl, the canonical value, so Python reads what Node saved.
 * tests/fixtures/github-endpoints.json holds the cases both runtimes check.
 */

const INVALID =
  'Configure a valid GitHub HTTPS API URL: api.github.com, api.SUBDOMAIN.ghe.com, or an Enterprise Server host ending in /api/v3';
const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const HOST = new RegExp(`^${LABEL}(?:\\.${LABEL})*$`);
const GHE_API = new RegExp(`^api\\.(${LABEL})\\.ghe\\.com$`);
const GHE_WEB = new RegExp(`^(${LABEL})\\.ghe\\.com$`);
// scheme://netloc path, with nothing after the path: '?' and '#' are refused before this is read.
const PARTS = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/]*)(.*)$/s;

class GitHubEndpointError extends Error {
  constructor() {
    super(INVALID);
    this.name = 'GitHubEndpointError';
    this.status = 400;
  }
}

const endpoint = (kind, apiUrl, webHost) => ({
  kind,
  apiUrl,
  webUrl: `https://${webHost}`,
  hostname: webHost,
});

function githubEndpoints(url) {
  if (typeof url !== 'string' || /[\s\x00-\x1f\x7f]/u.test(url) || /[?#]/.test(url))
    throw new GitHubEndpointError();
  const parts = PARTS.exec(url);
  if (!parts || parts[1].toLowerCase() !== 'https') throw new GitHubEndpointError();
  const netloc = parts[2].toLowerCase();
  const path = parts[3];
  const host = netloc.endsWith(':443') ? netloc.slice(0, -4) : netloc;
  if (!host || host.length > 253 || !HOST.test(host)) throw new GitHubEndpointError();
  const root = path === '' || path === '/';
  if (host === 'api.github.com') {
    if (!root) throw new GitHubEndpointError();
    return endpoint('github', 'https://api.github.com', 'github.com');
  }
  const residency = GHE_API.exec(host);
  if (residency) {
    if (!root) throw new GitHubEndpointError();
    return endpoint('ghe', `https://${host}`, `${residency[1]}.ghe.com`);
  }
  const web = GHE_WEB.exec(host);
  if (web && root) return endpoint('ghe', `https://api.${host}`, host);
  if (host === 'github.com' || host.endsWith('.ghe.com')) throw new GitHubEndpointError();
  if (root || path === '/api/v3' || path === '/api/v3/')
    return endpoint('ghes', `https://${host}/api/v3`, host);
  throw new GitHubEndpointError();
}

module.exports = { githubEndpoints, GitHubEndpointError, GITHUB_ENDPOINT_INVALID: INVALID };
