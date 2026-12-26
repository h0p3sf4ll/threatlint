'use strict';

/**
 * The two routes of a GitHub sign-in to the team library that the system browser reaches; the
 * shared-library session (lib/shared-library/session.cjs) drives the flow:
 *
 *   GET /auth/github/start/:id         the one-time start link: 302 to the project's authorize URL
 *   GET /auth/github/callback/:nonce   Supabase sends the browser back here with ?code= or an error
 *
 * server.js registers them before the loopback guard (http.cjs). The browser arrives from Supabase,
 * a cross-site navigation the guard refuses, and it holds no per-launch secret: only the
 * Workbench's own window and tabs do. So each route makes its own checks, in this order, and keeps
 * the attempt whenever one fails:
 *   1. 404 in a web profile worker, without a team library, or when the library signs in with an
 *      email code: the routes are not there;
 *   2. 405 for any method but GET (HEAD too: nothing about an attempt is answered without a GET);
 *   3. 400 unless Host is exactly 127.0.0.1:<this port>, the only host the redirect ever names, so
 *      a page that points a name of its own at 127.0.0.1 cannot reach them;
 *   4. 404 unless the id or the nonce has the shape of one (22 base64url characters); a value Express
 *      cannot decode (a malformed percent-escape) gets the same checks and answer from the error
 *      handler registered right after the two routes.
 *
 * The start link works once (takeStart). A second GET of the live attempt's own link (most likely a
 * second tab of the same sign-in, after Open it again in the Workbench) is told to finish in the
 * other tab if the person opened one, else to cancel and start again; any other refused link, to
 * start again. Its 302 is the only place the authorize URL, which holds the PKCE challenge and the
 * nonce, is handed out, so the browser's launch (xdg-open on Linux, whose arguments other users can
 * read) holds only a local link that is used up. The callback takes the
 * attempt before anything is awaited (takeAttempt), so a second callback finds nothing; a query that
 * is not exactly one code, or GoTrue's error fields, ends the attempt with 400. A code is exchanged,
 * and the sign-in then waits in the Workbench for the person to confirm it is their account, which
 * the page tells them. When the exchange takes longer than FINISH_MS, the page says the Workbench is
 * finishing the sign-in, and the exchange carries on.
 *
 * Every answer, the 302 included, forbids scripts, frames, forms, referrers and caching, and every
 * style but the page's own (lib/sign-in-page.cjs, which gives the pages their look). The pages
 * hold fixed texts only (below, and the session's failure texts, github-sign-in.cjs TEXTS): nothing
 * GitHub or Supabase sent is shown except the GitHub login, escaped. Logs carry a code at most,
 * never the URL, the query, the start id, the nonce or the code.
 */
const { NONCE, callbackQuery } = require('../shared-library/github-sign-in.cjs');
const { signInPage, STYLE_SOURCE } = require('../sign-in-page.cjs');

/** How long the callback page waits for the exchange before it says the sign-in is finishing. */
const FINISH_MS = 35_000;
const HEADERS = Object.freeze({
  'Content-Security-Policy': `default-src 'none'; style-src ${STYLE_SOURCE}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
});
const PAGES = Object.freeze({
  used: 'This sign-in link was already used or has expired. Start again in Threatlint.',
  // Also where the link of Supabase's confirmation email ends: its sign-in is over by then.
  ended:
    'This sign-in has ended. If Threatlint still asks you to sign in, start again there. If you came here from a confirmation email, choose Try again there.',
  elsewhere:
    'This sign-in link was already opened. If you opened it in another tab or window, finish signing in there. If not, cancel the sign-in in Threatlint and start again.',
  exchanged: who =>
    `Return to Threatlint and choose Continue to finish signing in as ${who}. You can close this tab.`,
  finishing: 'Threatlint is finishing your sign-in. Return to Threatlint.',
  refused: 'This sign-in did not finish. Return to Threatlint to try again.',
  notFound: 'Not found.',
  badRequest: 'Bad request.',
  method: 'Method not allowed.',
});
/** How each page looks: [sign (lib/sign-in-page.cjs SIGNS), heading], by its key in PAGES. */
const LOOKS = Object.freeze({
  used: ['stop', 'This link no longer works'],
  ended: ['stop', 'Return to Threatlint'],
  elsewhere: ['stop', 'Already open in another tab'],
  exchanged: ['done', 'One step left'],
  finishing: ['wait', 'Almost there'],
  refused: ['stop', 'You are not signed in yet'],
  notFound: ['stop', 'Nothing here'],
  badRequest: ['stop', 'Nothing here'],
  method: ['stop', 'Nothing here'],
});
/** What the race answers when the exchange is still running after FINISH_MS. */
const STILL_FINISHING = Symbol('still finishing');

/** Answers the page of a key of PAGES; its paragraphs are that text unless others are given. */
function send(res, status, key, { paragraphs = [PAGES[key]], headers = {} } = {}) {
  const [sign, heading] = LOOKS[key];
  res.status(status);
  for (const [name, value] of Object.entries({
    ...HEADERS,
    'Content-Type': 'text/html; charset=utf-8',
    ...headers,
  }))
    res.setHeader(name, value);
  res.end(signInPage({ sign, heading, paragraphs }));
}

/** How the page names the person: @login, else their GitHub account number. */
const who = result =>
  result.login ? `@${result.login}` : `GitHub account ${String(result.githubId || '')}`;

/** Timers with setTimeout and clearTimeout (a test's fakes), else the process's own. */
function timersOf(timers) {
  return typeof timers?.setTimeout === 'function' && typeof timers.clearTimeout === 'function'
    ? timers
    : { setTimeout, clearTimeout };
}

/**
 * app: the Workbench's Express app; server: its HTTP server (the port the redirect names); shared:
 * the team library (lib/shared-library/index.cjs createSharedLibrary), or null; timers: a test's
 * fake setTimeout and clearTimeout for the FINISH_MS wait.
 */
function registerGitHubSignInRoutes(
  app,
  { server, shared = null, log = message => console.error(message), timers = null } = {},
) {
  const clock = timersOf(timers);

  /** Checks 1 to 3 of the module doc; answers the refusal and false when one fails. */
  function admitted(req, res) {
    if (process.env.THREATLINT_PROFILE_WORKER === '1' || !shared || shared.method !== 'github') {
      send(res, 404, 'notFound');
      return false;
    }
    if (req.method !== 'GET') {
      send(res, 405, 'method', { headers: { Allow: 'GET' } });
      return false;
    }
    const port = server.address()?.port;
    if (!port || req.headers.host !== `127.0.0.1:${port}`) {
      log('GitHub sign-in: a request that did not name this Workbench as its host was refused.');
      send(res, 400, 'badRequest');
      return false;
    }
    return true;
  }

  /** A synchronous step of the session, or null when the library cannot answer (it has closed). */
  function taken(step, value) {
    if (!NONCE.test(value)) return null;
    try {
      return step(value);
    } catch (error) {
      log(
        `GitHub sign-in: the attempt could not be read (${error?.code || error?.name || 'error'}).`,
      );
      return null;
    }
  }

  /**
   * The completion, or STILL_FINISHING after FINISH_MS; the completion runs on either way. The timer
   * is not unref'd: the browser's request awaits it, and it is cleared as soon as either settles.
   */
  function atMostFinishing(completion) {
    let timer;
    const late = new Promise(resolve => {
      timer = clock.setTimeout(() => resolve(STILL_FINISHING), FINISH_MS);
    });
    return Promise.race([completion, late]).finally(() => clock.clearTimeout(timer));
  }

  app.all('/auth/github/start/:id', (req, res) => {
    if (!admitted(req, res)) return;
    const url = taken(id => shared.takeStart(id), req.params.id);
    if (typeof url !== 'string' || !url) {
      if (taken(id => shared.startTaken?.(id) === true, req.params.id) === true)
        return send(res, 409, 'elsewhere');
      return send(res, 404, 'used');
    }
    res.status(302);
    for (const [name, value] of Object.entries(HEADERS)) res.setHeader(name, value);
    // Set as it is, not through res.location(): the URL is the session's own, already encoded.
    res.setHeader('Location', url);
    res.end();
  });

  app.all('/auth/github/callback/:nonce', async (req, res) => {
    if (!admitted(req, res)) return;
    const handed = taken(nonce => shared.takeAttempt(nonce), req.params.nonce);
    if (!handed) return send(res, 404, 'ended');
    let search = '';
    try {
      search = new URL(req.originalUrl, 'http://127.0.0.1').search;
    } catch {
      search = '';
    }
    // null for a query that is not one code or GoTrue's error fields: the attempt is taken, so it
    // ends here (fail closed), and the session records why for the Workbench page.
    const outcome = callbackQuery(search);
    let result;
    try {
      result = await atMostFinishing(shared.completeGitHubSignIn(handed, outcome));
    } catch (error) {
      log(
        `GitHub sign-in: the callback could not be finished (${error?.code || error?.name || 'error'}).`,
      );
      result = { ok: false, message: '' };
    }
    if (result === STILL_FINISHING) return send(res, 202, 'finishing');
    if (result?.ok)
      return send(res, 200, 'exchanged', { paragraphs: [PAGES.exchanged(who(result))] });
    return send(res, outcome ? 200 : 400, 'refused', {
      paragraphs: [PAGES.refused, result?.message],
    });
  });

  // Express decodes :id and :nonce before either route runs, and a malformed percent-escape
  // (%E0%A4%A, %zz) fails there. Its error skips every later middleware, the loopback guard included,
  // and would reach the app's JSON error answer without the headers above, for any Host and any
  // site. So errors on these paths stop here and get the same checks and pages: past checks 1 to 3,
  // such a value cannot be an id or a nonce (check 4), and the attempt is kept.
  app.use('/auth/github', (error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (!admitted(req, res)) return;
    send(res, 404, 'notFound');
  });
}

module.exports = { registerGitHubSignInRoutes, FINISH_MS, PAGES, LOOKS };
