'use strict';

/**
 * The desktop app's sign-in to Threatlint on the web (lib/organization-sign-in/session.cjs), built
 * with its OAuth client (lib/organization-sign-in/oidc-client.cjs), and its routes, behind the
 * Workbench's same-origin loopback guard like every route. JSON in, JSON out; no answer carries a token, and the page never talks to Auth0 or the gateway itself.
 *
 *   GET  /api/organization-sign-in                  the status (session.cjs)
 *   POST /api/organization-sign-in/start            { provider: github|apple|sso }: opens the browser
 *   GET  /api/organization-sign-in/organizations    the gateway's GET /auth/organizations, as it is
 *   POST /api/organization-sign-in/organization     { organizationId }: signs in to that organization
 *   POST /api/organization-sign-in/cancel           stops the sign-in waiting for the browser
 *   POST /api/organization-sign-in/sign-out         signs out
 *   *    /api/access, /api/access/*                 while an organization session is active: the
 *                                                   gateway's answer (members, invitations, roles);
 *                                                   otherwise the next route (the local answer)
 *
 * Every POST that succeeds answers the status; a refused step answers { error, code } with its HTTP
 * status. Without the desktop sign-in (npm start, a profile worker, no storage folder) only
 * { configured: false, state: 'off' } answers (with configError when THREATLINT_GATEWAY_URL is set
 * but not valid), and every POST is 409 organization_sign_in_off.
 *
 * createOrganizationSignInFor({ storageDir, integrations, env, log }) builds it from
 * integrations.organizationSignIn = { openUrl, secretBox, fetchImpl, now, timings } (desktop/main.cjs
 * passes openUrl and secretBox; tests pass fetchImpl); without openUrl it is not built.
 */
const { handle, HttpError } = require('../http.cjs');
const { createOrganizationSignIn } = require('../organization-sign-in/session.cjs');
const { createOidcClient } = require('../organization-sign-in/oidc-client.cjs');
const {
  createGatewayClient,
  gatewayConfig,
  GatewayError,
} = require('../organization-sign-in/gateway-client.cjs');

const OFF = 'Signing in to Threatlint on the web is not available for this Workbench.';
const UNREACHABLE =
  'Threatlint on the web could not be reached. Check your connection and try again shortly.';
const SIGNED_OUT = 'Sign in to Threatlint first.';
const ACCESS_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

/**
 * { signIn, configError }: the desktop's organization sign-in, or signIn null (and configError when
 * the gateway setting is not valid).
 */
function createOrganizationSignInFor({
  storageDir,
  integrations = {},
  env = process.env,
  log = message => console.error(message),
} = {}) {
  const options = integrations?.organizationSignIn;
  if (!options || typeof options.openUrl !== 'function') return { signIn: null };
  if (!storageDir || env.THREATLINT_PROFILE_WORKER === '1') return { signIn: null };
  const config = gatewayConfig(env);
  if (config.error) {
    log(`Organization sign-in: ${config.error}`);
    return { signIn: null, configError: config.error };
  }
  const fetchImpl = typeof options.fetchImpl === 'function' ? options.fetchImpl : globalThis.fetch;
  const signIn = createOrganizationSignIn({
    storageDir,
    gateway: createGatewayClient({ url: config.url, fetchImpl }),
    oidcFor: ({ domain, clientId }) => createOidcClient({ domain, clientId, fetchImpl }),
    openUrl: options.openUrl,
    secretBox: options.secretBox ?? null,
    ...(typeof options.now === 'function' ? { now: options.now } : {}),
    ...(options.timings ? { timings: options.timings } : {}),
    log,
  });
  return { signIn };
}

/** The answer for a failed step: a Workbench HttpError as it is, a gateway refusal with its text. */
function answerable(error, log) {
  if (
    error instanceof HttpError &&
    Number.isInteger(error.status) &&
    error.status >= 400 &&
    error.status < 600
  )
    return error;
  if (error instanceof GatewayError) {
    if (error.code === 'signed_out') return refusal(SIGNED_OUT, 409, 'not_signed_in');
    if (error.kind === 'rate_limited')
      return refusal('Too many requests; wait a minute and try again.', 429, 'rate_limited');
    if (['forbidden', 'not_found', 'refused', 'unauthorized'].includes(error.kind))
      return refusal(error.message, error.status || 400, error.code || error.kind);
  }
  log(
    `Organization sign-in: a request failed (${[error?.kind, error?.code].filter(Boolean).join(' ') || error?.name || 'error'}).`,
  );
  return refusal(UNREACHABLE, 503, 'gateway_unavailable');
}

function registerOrganizationSignInRoutes(
  app,
  { signIn = null, configError = '', log = message => console.error(message) } = {},
) {
  const off = {
    configured: false,
    state: 'off',
    ...(typeof configError === 'string' && configError ? { configError } : {}),
  };
  app.get(
    '/api/organization-sign-in',
    handle(() => (signIn ? signIn.status() : off)),
  );
  const body = req =>
    req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
  const step = work =>
    handle(async req => {
      if (!signIn) throw refusal(OFF, 409, 'organization_sign_in_off');
      try {
        return await work(body(req));
      } catch (error) {
        throw answerable(error, log);
      }
    });
  app.post(
    '/api/organization-sign-in/start',
    step(({ provider }) => signIn.start(provider)),
  );
  app.get(
    '/api/organization-sign-in/organizations',
    step(() => signIn.organizations()),
  );
  app.post(
    '/api/organization-sign-in/organization',
    step(({ organizationId }) => signIn.chooseOrganization(organizationId)),
  );
  app.post(
    '/api/organization-sign-in/cancel',
    step(() => signIn.cancel()),
  );
  app.post(
    '/api/organization-sign-in/sign-out',
    step(() => signIn.signOut()),
  );
  // Members, invitations and roles of the organization: the gateway decides, as on the web.
  const access = (req, res, next) => {
    if (!signIn?.active() || !ACCESS_METHODS.has(req.method)) return next();
    const url = new URL(req.originalUrl, 'http://workbench.invalid');
    const query = Object.fromEntries(url.searchParams);
    const json = req.method === 'GET' || req.method === 'DELETE' ? undefined : body(req);
    return handle(async () => {
      try {
        return await signIn.request(url.pathname, { method: req.method, query, json });
      } catch (error) {
        throw answerable(error, log);
      }
    })(req, res);
  };
  app.use('/api/access', access);
}

module.exports = {
  registerOrganizationSignInRoutes,
  createOrganizationSignInFor,
};
