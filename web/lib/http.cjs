'use strict';

/**
 * HTTP plumbing shared by every route module: loopback guard, the per-launch secret's refusal
 * (the guard comes from launch-secret.cjs), headers, error mapping, and the first-use module loader
 * (loadOnFirstUse).
 */

const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data:; media-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
let activeHandlers = 0;
let changingHandlers = 0;

/**
 * Same-origin loopback only: the runner is a single-user local service, not a web server. `launch`
 * is the Workbench's launch guard (launch-secret.cjs), checked after these rules; `upgrade` says the
 * request is a WebSocket upgrade, which always needs the secret when one is set.
 */
function localRequest(req, server, { launch, upgrade = false } = {}) {
  // A web worker additionally requires a per-launch gateway secret, including WebSocket upgrades.
  if (process.env.THREATLINT_PROFILE_WORKER === '1') {
    const token = process.env.THREATLINT_WORKER_TOKEN;
    if (!token || req.headers['x-threatlint-worker'] !== token) return false;
  }
  const port = server.address()?.port;
  let host;
  try {
    host = new URL(`http://${req.headers.host}`);
  } catch {
    return false;
  }
  if (!LOOPBACK_HOSTS.has(host.hostname)) return false;
  if (port && host.port !== String(port)) return false;
  if (req.headers['sec-fetch-site'] === 'cross-site') return false;
  if (req.headers.origin) {
    try {
      if (new URL(req.headers.origin).host !== host.host) return false;
    } catch {
      return false;
    }
  }
  if (launch && launch.decide(req, { upgrade }) === 'refuse') return false;
  return true;
}

/**
 * The loopback guard and the headers of every answer. With a launch guard, a request without the
 * per-launch secret is answered 403 launch_secret_required (with these headers), so the page can say
 * how to get the link.
 */
function securityHeaders(server, { launch } = {}) {
  return (req, res, next) => {
    if (!localRequest(req, server))
      return res.status(403).json({ error: 'Only same-origin loopback requests are accepted' });
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', CSP);
    // UI assets revalidate on every load so a rebuilt app never renders yesterday's scripts. Express
    // matches /API/ as /api/, so the choice ignores case too.
    res.setHeader(
      'Cache-Control',
      req.path.toLowerCase().startsWith('/api/') ? 'no-store' : 'no-cache',
    );
    if (launch && launch.decide(req) === 'refuse') {
      res.setHeader('Cache-Control', 'no-store');
      return res.status(403).json(launch.refusal);
    }
    return next();
  };
}

/** What a request answers (500) when a module it needed could not be loaded. */
const MODULE_LOAD_FAILED =
  'A Workbench module could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';
const MODULE_LOAD_CODES = new Set(['MODULE_NOT_FOUND', 'ERR_MODULE_NOT_FOUND']);

/** A short text field of an error (step, record) that may reach a client, or null. */
const errorField = value =>
  typeof value === 'string' && value && value.length <= 120 ? value : null;

/**
 * Answers an error as JSON: { error, code?, step?, record? }. step and record come from an error that
 * names the integration step that failed and the record it was for (ServiceNowStepError).
 */
function sendError(res, error, fallback = 'Request could not be processed') {
  // A failed require names install paths and a require stack, so its own message never reaches a client.
  if (MODULE_LOAD_CODES.has(error?.code) && !Number.isInteger(error.status)) {
    res.status(500).json({ error: MODULE_LOAD_FAILED });
    return;
  }
  const status =
    Number.isInteger(error?.status) && error.status >= 400 && error.status < 600
      ? error.status
      : 400;
  const step = errorField(error?.step);
  const record = errorField(error?.record);
  res.status(status).json({
    error: error?.message || fallback,
    ...(error?.code ? { code: error.code } : {}),
    ...(step ? { step } : {}),
    ...(record ? { record } : {}),
  });
}

/**
 * Wraps a handler so thrown or rejected errors become JSON responses.
 * The handler returns the payload; `status` sets the success code.
 */
function handle(work, { status = 200, fallback } = {}) {
  return async (req, res) => {
    const changes = req.changes === true;
    activeHandlers++;
    if (changes) changingHandlers++;
    try {
      const payload = await work(req, res);
      if (res.headersSent) return;
      if (payload === undefined) res.status(204).end();
      else res.status(status).json(payload);
    } catch (error) {
      sendError(res, error, fallback);
    } finally {
      activeHandlers--;
      if (changes) changingHandlers--;
    }
  };
}

class HttpError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

/**
 * A loader that requires a module on its first call and returns the same exports after that. A failed
 * load carries absolute paths and a require stack, so the loader throws `unavailable()` instead, the
 * caller's fixed error, and the next call tries the load again. Callers pass a string-literal require,
 * so it resolves from the caller's folder and the packaged require closure still sees it.
 */
function loadOnFirstUse(load, unavailable) {
  let loaded;
  return () => {
    if (loaded) return loaded;
    try {
      loaded = load();
    } catch {
      throw unavailable();
    }
    return loaded;
  };
}

module.exports = {
  localRequest,
  securityHeaders,
  sendError,
  handle,
  HttpError,
  loadOnFirstUse,
  LOOPBACK_HOSTS,
  activeRequestCount: () => activeHandlers,
  /** Of those, the ones that start or change something: desktop-access.cjs marks them (req.changes). */
  changingRequestCount: () => changingHandlers,
};
