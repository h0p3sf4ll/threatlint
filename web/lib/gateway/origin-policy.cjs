'use strict';

const { LOOPBACK_HOSTS } = require('../http.cjs');

/**
 * The gateway's origin policy, as pure functions: webOrigin parses the configured public origin, and
 * originAllowed(origin, req, mutation) is the guard that the first middleware and the WebSocket upgrade
 * apply to every request. Neither does I/O.
 */
function webOrigin(value) {
  const url = new URL(value);
  if (
    !['http:', 'https:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== '/'
  )
    throw new Error('Set THREATLINT_WEB_ORIGIN to the externally visible HTTP(S) origin');
  if (url.protocol !== 'https:' && !LOOPBACK_HOSTS.has(url.hostname))
    throw new Error('Public web deployments require an HTTPS origin');
  return url;
}

/**
 * Whether req may reach the gateway at origin; a mutation must also carry exactly that Origin. A request
 * with an Authorization bearer and no Cookie (the desktop app: its sign-in exchange and its bearer
 * session) is exempt from the Origin and Sec-Fetch checks, never from the Host check. Browsers never attach
 * Authorization on their own, and a cross-origin page that sets it needs a CORS preflight the gateway never
 * approves, so the exemption gives a forged cross-site request nothing.
 */
function originAllowed(origin, req, mutation = false) {
  if (req.headers.host?.toLowerCase() !== origin.host) return false;
  if (
    req.headers.cookie === undefined &&
    typeof req.headers.authorization === 'string' &&
    /^Bearer \S/.test(req.headers.authorization)
  )
    return true;
  // Universal Login and logout return by cross-site top-level navigation. The SPA SDK validates callback state.
  // /invite is opened from the invitation email, another site; its token stays in the fragment.
  const entryNavigation =
    !mutation &&
    req.method === 'GET' &&
    (['/', '/login', '/login.html', '/invite'].includes(req.path) ||
      /^\/c\/[^/]+\/?(?:login)?$/.test(req.path)) &&
    req.headers['sec-fetch-mode'] === 'navigate' &&
    req.headers['sec-fetch-dest'] === 'document';
  if (req.headers['sec-fetch-site'] === 'cross-site' && !entryNavigation) return false;
  if (req.headers.origin && req.headers.origin !== origin.origin) return false;
  return !mutation || req.headers.origin === origin.origin;
}

module.exports = { webOrigin, originAllowed };
