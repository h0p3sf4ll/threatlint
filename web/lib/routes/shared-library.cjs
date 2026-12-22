'use strict';

/**
 * The team's shared report library routes (lib/shared-library/index.cjs), behind the Workbench's
 * same-origin loopback guard like every route. JSON in, JSON out; no answer carries a token or the
 * project's key, and the page never talks to the project itself.
 *
 *   GET  /api/shared-library            the status, from memory (never waits on the project)
 *   POST /api/shared-library/code       { email }: emails a sign-in code
 *   POST /api/shared-library/verify     { email, code }: signs in
 *   POST /api/shared-library/sign-in    {}: starts a GitHub sign-in (state signing_in, signIn), and
 *                                       opens its one-time start link in the browser where the
 *                                       desktop can; 409 github_off when the project offers no
 *                                       GitHub sign-in
 *   POST /api/shared-library/sign-in/open      {}: opens the GitHub sign-in's start link in the
 *                                       browser again where the desktop can, while it is unused
 *                                       (a browser that launched without it); the status either way
 *   POST /api/shared-library/sign-in/cancel    {}: cancels the GitHub sign-in in progress
 *   POST /api/shared-library/sign-in/confirm   { accept: boolean }: the person's answer to
 *                                       "Continue as @login?"; true stores the sign-in, false ends
 *                                       it at the project (400 invalid_confirmation when accept is
 *                                       not a boolean, 409 nothing_to_confirm when no sign-in waits)
 *   POST /api/shared-library/welcome    {}: the welcome dialog was answered with "Continue without
 *                                       signing in" (welcome is false from then on, for this project)
 *   POST /api/shared-library/consent    { shareExisting: boolean }: whether reports saved before
 *                                       signing in are shared too; it widens only by an explicit
 *                                       answer ("Share them too" sends true) and narrows at each
 *                                       new sign-in. On a store someone else has used (restricted)
 *                                       true answers 409 earlier_reports_not_yours
 *   POST /api/shared-library/sign-out   signs out
 *   POST /api/shared-library/sync       starts a publish pass
 *   POST /api/shared-library/dismiss    hides the desktop sign-in banner
 *
 * The project's sign-in method (supabaseSignIn, lib/shared-library/config.cjs) decides which steps
 * answer: with 'email' (the default) code and verify, with 'github' sign-in, sign-in/open,
 * sign-in/cancel, sign-in/confirm and welcome. A step of the other method answers 409 { error, code: 'wrong_method' }
 * and changes nothing. The browser's own part of a GitHub sign-in, its start link and the callback,
 * is lib/routes/github-sign-in.cjs.
 *
 * Every POST that succeeds answers the status; a refused step answers { error, code } with its
 * HTTP status. One refusal changes the state: verify for an account that is not a member of the
 * library answers 403 { error, code: 'not_member' } and keeps the session signed in as not_member,
 * so the page reads the status again (GET) to show the remedy and Sign out.
 *
 * The status JSON (the contract of public/shared-library.js), with an email code:
 *
 *   { configured, configError?, project, state: off|signed_out|code_sent|signed_in|not_member,
 *     email, user: { id, name, email } | null, consent?: { needed, existing }, restricted, active,
 *     bannerDismissed, lastSync?: { at, published, unchanged, refused, failed }, notice?,
 *     unshared?, protection: safeStorage|sealed|file }   (file: a legacy session before its first load)
 *
 * and with GitHub (method is there only then; a status without one is the email code's):
 *
 *   { configured, project, method: 'github',
 *     state: signed_out|signing_in|confirming|signed_in|not_member, schema: '0001'|'0004'|null,
 *     membership?: 'none' (0004), person: { githubId, login, name } | null, welcome,
 *     signIn?: { expiresAt, opened, link, finishing? }, confirm?: { githubId, login, name, expiresAt },
 *     error?: { code, message }, user, consent?, restricted, active, bannerDismissed, lastSync?,
 *     notice?, unshared?, protection, organizations? }
 *
 * signIn.link is the one-time local start link while it is unused (null once used): the page offers
 * it when no browser was opened (opened false), and offers to open it again while it stays unused. It never carries a token, the PKCE verifier or
 * challenge, the nonce, a code or the project's authorize URL.
 *
 * unshared is set while active: how many reports saved on this computer before the member chose
 * "share only new reports", or before their latest sign-in, are never published and not in the
 * team library already (Settings offers to share them too). restricted is true once someone else
 * has signed in to the library with this store (lib/shared-library/sharing-rule.cjs), or while its
 * record of who has cannot be read: reports saved before a sign-in then stay on this computer,
 * unshared and consent.existing are 0, and the consent question offers only "Share only new
 * reports".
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
        return await work(body(req), req);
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
  // The start link and the redirect name the port this request reached: the Workbench's own.
  app.post(
    '/api/shared-library/sign-in',
    step((_body, req) => shared.startGitHubSignIn(req.socket.localPort)),
  );
  app.post(
    '/api/shared-library/sign-in/open',
    step(() => shared.reopenGitHubSignIn()),
  );
  app.post(
    '/api/shared-library/sign-in/cancel',
    step(() => shared.cancelGitHubSignIn()),
  );
  app.post(
    '/api/shared-library/sign-in/confirm',
    step(({ accept }) => shared.confirmGitHubSignIn(accept)),
  );
  app.post(
    '/api/shared-library/welcome',
    step(() => shared.markWelcomed()),
  );
}

// UNREACHABLE is exported for the test that keeps it equal to the session's own text.
module.exports = { registerSharedLibraryRoutes, UNREACHABLE };
