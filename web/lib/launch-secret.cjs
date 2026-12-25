'use strict';

/**
 * The per-launch secret (design §15 and §17): on the desktop and under `npm start`, a request that
 * can read or change Workbench data must carry the secret this launch made. The loopback guard
 * (http.cjs) only proves a request came from this computer; the secret proves it came from this
 * Workbench's own window, tab or a script its user gave the secret to, so another program or page
 * that can reach the port cannot use the Workbench.
 *
 * With a secret set, a request needs it when any of these holds:
 * - it is a WebSocket upgrade, whatever its path;
 * - its method is anything but GET or HEAD, whatever its path;
 * - its path, lower-cased, is /api or /internal, or starts with /api/ or /internal/.
 * Express matches routes without regard to case unless told otherwise (server.js tells it), so the
 * rule never relies on a path's case. It reads the path the ways the router and the URL parser do, raw,
 * normalized, percent-decoded and with repeated slashes folded, and needs the secret when any of
 * them is protected. Everything else, GET and HEAD of static files, /vendor/* and the page shell,
 * needs nothing, so a browser can always load the page that asks for the link.
 *
 * It is presented, and compared in constant time, as:
 * - the header X-Threatlint-Launch (fetches, and scripts that read <store>/launch-secret);
 * - the cookie threatlint_launch (Electron sets it before it loads the window);
 * - the query parameter launch, for GET, HEAD and upgrades only (navigations, downloads and the
 *   WebSocket, which a browser cannot give a header).
 *
 * The one exemption is POST /api/launch (that exact path) carrying X-Threatlint-Launch-Token, while
 * one-time launch tokens are enabled (`npm start`): that route exchanges an unused token for the
 * secret, once and within TOKEN_LIFETIME_MS of its link being made, and answers 403
 * launch_token_used for any other token.
 *
 * And POST /api/launch/link, for a new launch link, takes X-Threatlint-Launch-Proof instead of the
 * secret while those tokens are enabled: "<challenge>.<launchProof()>", which only somebody who holds
 * the secret can make, and which counts only on the port it was made for. The VS Code extension's
 * Open Workbench asks this way, so a program that listens on the port the extension was told to use,
 * perhaps another user's, never gets the secret, nor anything that this Workbench would accept.
 *
 * A stdio MCP server of the same user has a secret of its own, which opens POST /api/mcp and nothing
 * else (mcp-access.cjs, given as `mcp`); this secret is never handed to it.
 *
 * Without a secret everything passes, as before: tests and the web gateway's profile workers, which
 * keep their own worker token (http.cjs).
 *
 * The secret never enters process.env: every tool the Workbench starts inherits that, so scripts read
 * the 0600 file <store>/launch-secret instead, written after listen and removed at close. Beside it,
 * <store>/launch-port names the port that launch listens on, so a program that asks a Workbench for
 * something asks the one that holds the secret, not whatever else listens on the port it was told to use.
 * On Windows both are in a folder of the user's profile when the store is outside it (private-folder.cjs
 * secretFolder), because the mode 0600 does nothing there.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { writeFileAtomic } = require('./atomic-file.cjs');

const LAUNCH_HEADER = 'x-threatlint-launch';
const LAUNCH_TOKEN_HEADER = 'x-threatlint-launch-token';
const LAUNCH_PROOF_HEADER = 'x-threatlint-launch-proof';
const LAUNCH_COOKIE = 'threatlint_launch';
const LAUNCH_QUERY = 'launch';
const LAUNCH_FILE = 'launch-secret';
const LAUNCH_PORT_FILE = 'launch-port';
const FILES = Object.freeze({ secretFile: LAUNCH_FILE, portFile: LAUNCH_PORT_FILE });
/** One-time tokens that may wait unused at once; issuing another drops the oldest. */
const MAX_UNUSED_TOKENS = 10;
/**
 * How long a launch link works if nobody opens it: long enough to open it, short enough that a link
 * left in a log file or scrollback that someone else can read is soon no use. Enter in the terminal,
 * or Copy launch link in an open tab, makes a new one.
 */
const TOKEN_LIFETIME_MS = 10 * 60 * 1000;
/** 32 random bytes in base64url. */
const LAUNCH_VALUE = /^[A-Za-z0-9_-]{43}$/;
/** Longer than any value this module makes; a longer one is refused before it is hashed. */
const MAX_PRESENTED = 256;

const SECRET_REQUIRED = Object.freeze({
  error: 'This Workbench needs its launch link.',
  code: 'launch_secret_required',
});
const TOKEN_USED = Object.freeze({
  error: 'This launch link was already used or has expired.',
  code: 'launch_token_used',
});

/** A new secret or one-time token: 32 random bytes, base64url. */
function newLaunchValue() {
  return crypto.randomBytes(32).toString('base64url');
}

/**
 * Whether `presented` is `expected`, in constant time: both are hashed first, so neither their
 * contents nor their lengths decide how long the compare takes.
 */
function sameValue(presented, expected) {
  if (typeof presented !== 'string' || !presented || presented.length > MAX_PRESENTED) return false;
  if (typeof expected !== 'string' || !expected) return false;
  const digest = value => crypto.createHash('sha256').update(value, 'utf8').digest();
  return crypto.timingSafeEqual(digest(presented), digest(expected));
}

/**
 * Writes a secret and the port it is for into directory, each to its own file, mode 0600 and
 * atomically (replacing what an earlier start left). The port goes first, so a reader that finds this
 * secret then finds this port (or a later start's).
 */
function writeSecretAndPort(directory, { secretFile, portFile }, { secret, port }) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  if (port !== null) writeFileAtomic(path.join(directory, portFile), String(port));
  writeFileAtomic(path.join(directory, secretFile), secret);
}

/**
 * Removes the two files when each still holds what this launch wrote, so a second Workbench on the
 * same store keeps its own. port null: none was written. Synchronous, for process exit; never throws.
 */
function removeSecretAndPort(directory, { secretFile, portFile }, { secret, port }) {
  const removeOwn = (name, value) => {
    const file = path.join(directory, name);
    try {
      if (sameValue(fs.readFileSync(file, 'utf8'), value)) fs.unlinkSync(file);
    } catch {
      /* already gone, or another start's file */
    }
  };
  removeOwn(secretFile, secret);
  if (port !== null) removeOwn(portFile, String(port));
}

/**
 * What proves to the Workbench on `port` that its sender holds the secret, without saying the secret.
 * `challenge` is 32 random bytes in base64url. ide/vscode/extension.js makes the same.
 */
function launchProof({ secret, port }, challenge) {
  return crypto
    .createHmac('sha256', secret)
    .update(`threatlint-launch-link:${port}:${challenge}`)
    .digest('base64url');
}

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Every way the request's path can be read: the WHATWG parse (absolute-form URLs and dot segments),
 * the raw path as the router sees it, and Express's req.path; each also percent-decoded, lower-cased
 * and with repeated slashes folded.
 */
function pathViews(req) {
  const raw = String(req.url || '/');
  const views = new Set([raw.split(/[?#]/)[0]]);
  try {
    views.add(new URL(raw, 'http://127.0.0.1').pathname);
  } catch {
    /* the raw view above stands */
  }
  if (typeof req.path === 'string') views.add(req.path);
  const normalized = new Set();
  for (const view of views) {
    for (const candidate of [view, safeDecode(view)])
      normalized.add(candidate.toLowerCase().replace(/\/{2,}/g, '/'));
  }
  return [...normalized];
}

const protectedPath = view =>
  view === '/api' ||
  view === '/internal' ||
  view.startsWith('/api/') ||
  view.startsWith('/internal/');

/** The values of every threatlint_launch cookie the request sent (a tossed cookie cannot hide one). */
function cookieValues(header) {
  if (typeof header !== 'string' || !header) return [];
  return header
    .split(';')
    .map(part => part.trim())
    .filter(part => part.startsWith(`${LAUNCH_COOKIE}=`))
    .map(part => part.slice(LAUNCH_COOKIE.length + 1).trim());
}

function queryValues(req) {
  try {
    return new URL(String(req.url || '/'), 'http://127.0.0.1').searchParams
      .getAll(LAUNCH_QUERY)
      .slice(0, 4);
  } catch {
    return [];
  }
}

const header = (req, name) => {
  const value = req.headers?.[name];
  return typeof value === 'string' ? value : '';
};

/**
 * The launch guard of one Workbench. `secret` is the desktop's (createWorkbench({ launchSecret }));
 * without one the guard passes everything until enableTokens() makes one for `npm start`. `now` is
 * a monotonic clock in milliseconds (a test seam), so a changed system clock cannot revive a link.
 * `mcp.opens(req)` says whether a request without this secret is one of the stdio MCP server's.
 */
function createLaunchGuard({ secret = null, now = () => performance.now(), mcp = null } = {}) {
  if (secret != null && !(typeof secret === 'string' && LAUNCH_VALUE.test(secret)))
    throw new TypeError('launchSecret must be 32 random bytes in base64url');
  let current = secret ?? null;
  // The unused one-time tokens ({ value, issued }), oldest first, or null while tokens are not enabled.
  let tokens = null;
  // The port writeSecretFile recorded in <store>/launch-port, so close removes only that.
  let recordedPort = null;

  /** Drops the tokens whose links have expired, so they neither work nor count as waiting. */
  function dropExpired() {
    const oldest = now() - TOKEN_LIFETIME_MS;
    tokens = tokens.filter(token => token.issued > oldest);
  }

  /** The values this request presents the secret with. A query counts only where no header can. */
  function presented(req, { upgrade, method }) {
    const values = [header(req, LAUNCH_HEADER), ...cookieValues(header(req, 'cookie'))];
    if (upgrade || method === 'GET' || method === 'HEAD') values.push(...queryValues(req));
    return values.filter(Boolean);
  }

  /** Whether the request proves, for the port it came in on, that its sender holds the secret. */
  function proves(req) {
    const [challenge, proof, ...rest] = header(req, LAUNCH_PROOF_HEADER).split('.');
    if (rest.length || !LAUNCH_VALUE.test(challenge)) return false;
    const access = { secret: current, port: req.socket?.localPort };
    return sameValue(proof, launchProof(access, challenge));
  }

  /**
   * 'pass' (no secret is set, none is needed, or the right one is presented), 'exempt' (POST
   * /api/launch with a one-time token, for that route to redeem, or POST /api/launch/link with a
   * proof) or 'refuse'.
   */
  function decide(req, { upgrade = false } = {}) {
    if (current === null) return 'pass';
    const method = String(req.method || 'GET').toUpperCase();
    const views = pathViews(req);
    const needed = upgrade || (method !== 'GET' && method !== 'HEAD') || views.some(protectedPath);
    if (!needed) return 'pass';
    if (presented(req, { upgrade, method }).some(value => sameValue(value, current))) return 'pass';
    if (!upgrade && mcp?.opens(req)) return 'pass';
    if (tokens === null || upgrade || method !== 'POST') return 'refuse';
    // Exactly the route's own path: the router matches case, so no other spelling reaches it.
    const route = String(req.url || '').split('?')[0];
    if (route === '/api/launch' && header(req, LAUNCH_TOKEN_HEADER)) return 'exempt';
    if (route === '/api/launch/link' && proves(req)) return 'exempt';
    return 'refuse';
  }

  return {
    decide,
    /** The 403 answer to a request decide() refuses. */
    refusal: SECRET_REQUIRED,
    /** Whether requests are checked at all: a secret is set. */
    get active() {
      return current !== null;
    },
    get tokensEnabled() {
      return tokens !== null;
    },
    /** `npm start`: makes the secret (unless the desktop gave one) and allows one-time tokens. */
    enableTokens() {
      current ??= newLaunchValue();
      tokens ??= [];
    },
    /**
     * A new one-time token, valid until it is used, TOKEN_LIFETIME_MS pass, MAX_UNUSED_TOKENS newer
     * ones exist, or the process exits.
     */
    issueToken() {
      if (tokens === null) throw new Error('One-time launch tokens are not enabled');
      dropExpired();
      const token = newLaunchValue();
      tokens.push({ value: token, issued: now() });
      if (tokens.length > MAX_UNUSED_TOKENS) tokens.splice(0, tokens.length - MAX_UNUSED_TOKENS);
      return token;
    },
    /**
     * The secret for an unused token, which is then used up; null for any other value. Every unused
     * token is compared in constant time, so the answer's timing says nothing about which is near.
     */
    redeemToken(value) {
      if (tokens === null) return null;
      dropExpired();
      let found = -1;
      tokens.forEach((token, index) => {
        if (sameValue(value, token.value)) found = index;
      });
      if (found === -1) return null;
      tokens.splice(found, 1);
      return current;
    },
    /**
     * Writes the secret to <directory>/launch-secret and the listening `port` to
     * <directory>/launch-port (writeSecretAndPort). Returns the secret file, or null without a
     * directory or a secret.
     */
    writeSecretFile(directory, { port } = {}) {
      if (!directory || current === null) return null;
      if (Number.isInteger(port) && port > 0 && port < 65536) recordedPort = port;
      writeSecretAndPort(directory, FILES, { secret: current, port: recordedPort });
      return path.join(directory, LAUNCH_FILE);
    },
    /** Removes what writeSecretFile wrote there (removeSecretAndPort). */
    removeSecretFile(directory) {
      if (!directory || current === null) return;
      removeSecretAndPort(directory, FILES, { secret: current, port: recordedPort });
    },
  };
}

/**
 * `npm start`'s terminal: prints the first one-time launch link and, when stdin is a terminal, a new
 * one each time Enter is pressed. `link()` issues a link and `say(line)` prints a line. Returns
 * stop(), which stops listening.
 */
function announceLaunchLinks({ link, input = process.stdin, say = line => console.log(line) }) {
  const announce = () => say(`Threatlint Workbench: ${link()}`);
  announce();
  // Started from an IDE, a service or a pipe, Enter cannot reach the Workbench: say what can.
  if (!input?.isTTY) {
    say(
      'For a new launch link, start Threatlint again, or choose Copy launch link in an open Threatlint tab.',
    );
    return () => {};
  }
  say('Press Enter here for a new launch link.');
  const onData = chunk => {
    if (/[\r\n]/.test(String(chunk))) announce();
  };
  input.setEncoding?.('utf8');
  input.on('data', onData);
  input.resume?.();
  return () => {
    input.off('data', onData);
    input.pause?.();
  };
}

/**
 * Runs stop() on each signal that ends `npm start`: Ctrl-C (SIGINT), a kill (SIGTERM), and a closed
 * terminal window or tab (SIGHUP; on Windows also a closed console window), which Node otherwise
 * answers by exiting at once, without the 'exit' event, so <store>/launch-secret would stay behind.
 * On Windows, Ctrl-Break is SIGBREAK. Each is heard once, so a second Ctrl-C still ends a stop that
 * hangs. Returns the signals.
 */
function stopOnSignals(stop, { target = process, platform = process.platform } = {}) {
  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP', ...(platform === 'win32' ? ['SIGBREAK'] : [])];
  for (const signal of signals) target.once(signal, stop);
  return signals;
}

module.exports = {
  createLaunchGuard,
  announceLaunchLinks,
  stopOnSignals,
  newLaunchValue,
  sameValue,
  writeSecretAndPort,
  removeSecretAndPort,
  launchProof,
  pathViews,
  LAUNCH_HEADER,
  LAUNCH_TOKEN_HEADER,
  LAUNCH_PROOF_HEADER,
  LAUNCH_COOKIE,
  LAUNCH_QUERY,
  LAUNCH_FILE,
  LAUNCH_PORT_FILE,
  LAUNCH_VALUE,
  MAX_UNUSED_TOKENS,
  TOKEN_LIFETIME_MS,
  SECRET_REQUIRED,
  TOKEN_USED,
};
