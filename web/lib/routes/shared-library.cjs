'use strict';

/**
 * The team's shared report library routes (lib/shared-library/index.cjs), behind the Workbench's
 * same-origin loopback guard like every route. JSON in, JSON out; no answer carries a token or the
 * project's key, and the page never talks to the project itself.
 *
 *   GET  /api/shared-library            the status, from memory (never waits on the project)
 *   POST /api/shared-library/code       { email }: emails a sign-in code
 *   POST /api/shared-library/verify     { email, code }: signs in
 *   POST /api/shared-library/consent    { shareExisting: boolean }: whether reports saved before
 *                                       signing in are shared too; asked again later, it only
 *                                       widens ("Share them too" sends true)
 *   POST /api/shared-library/sign-out   signs out
 *   POST /api/shared-library/sync       starts a publish pass
 *   POST /api/shared-library/dismiss    hides the desktop sign-in banner
 *
 * Every POST that succeeds answers the status; a refused step answers { error, code } with its
 * HTTP status. One refusal changes the state: verify for an account that is not a member of the
 * library answers 403 { error, code: 'not_member' } and keeps the session signed in as not_member,
 * so the page reads the status again (GET) to show the remedy and Sign out.
 *
 * The status JSON (the contract of public/shared-library.js):
 *
 *   { configured, configError?, project, state: off|signed_out|code_sent|signed_in|not_member,
 *     email, user: { id, name, email } | null, consent?: { needed, existing }, active,
 *     bannerDismissed, lastSync?: { at, published, unchanged, refused, failed }, notice?,
 *     unshared?, protection: safeStorage|sealed|file }   (file: a legacy session before its first load)
 *
 * unshared is set while active: how many reports saved on this computer before the member chose
 * "share only new reports" are never published (Settings offers to share them too).
 *
 * Without a configured project only { configured: false, state: 'off' } answers (with configError
 * when a value is set but not valid), and every POST is 409 shared_library_off.
 */
const { handle, HttpError } = require('../http.cjs');

const OFF = 'No team library is configured for this Workbench.';
const UNREACHABLE =
  'The shared library could not be reached. Check your connection and try again shortly.';

function refusal(message, status, code) {
  return Object.assign(new HttpError(message, status), { code });
}

/** The answer for a failed step: a Workbench HttpError as it is, anything else 503 (logged). */
function answerable(error, log) {
  if (
    error instanceof HttpError &&
    Number.isInteger(error.status) &&
    error.status >= 400 &&
    error.status < 600
  )
    return error;
  log(
    `Shared library: a request failed (${[error?.kind, error?.code].filter(Boolean).join(' ') || error?.name || 'error'}).`,
  );
  return refusal(UNREACHABLE, 503, 'library_unavailable');
}

/**
 * shared: the shared library (createSharedLibrary), or null when none is configured; configError:
 * why the configured values are not valid.
 */
function registerSharedLibraryRoutes(
  app,
  { shared = null, configError = '', log = message => console.error(message) } = {},
) {
  const off = {
    configured: false,
    state: 'off',
    ...(typeof configError === 'string' && configError ? { configError } : {}),
  };
  app.get(
    '/api/shared-library',
    handle(() => (shared ? shared.status() : off)),
  );
  const body = req =>
    req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
  const step = work =>
    handle(async req => {
      if (!shared) throw refusal(OFF, 409, 'shared_library_off');
      try {
        return await work(body(req));
      } catch (error) {
        throw answerable(error, log);
      }
    });
  app.post(
    '/api/shared-library/code',
    step(({ email }) => shared.requestCode(email)),
  );
  app.post(
    '/api/shared-library/verify',
    step(({ email, code }) => shared.verifyCode(email, code)),
  );
  app.post(
    '/api/shared-library/consent',
    step(({ shareExisting }) => shared.consent(shareExisting)),
  );
  app.post(
    '/api/shared-library/sign-out',
    step(() => shared.signOut()),
  );
  app.post(
    '/api/shared-library/sync',
    step(() => shared.sync()),
  );
  app.post(
    '/api/shared-library/dismiss',
    step(() => shared.dismiss()),
  );
}

module.exports = { registerSharedLibraryRoutes };
