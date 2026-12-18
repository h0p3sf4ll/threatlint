'use strict';

/**
 * Sign the Codex CLI in from Settings with its own device-code flow (`codex login --device-auth`),
 * in this process's runtime. Codex owns its login: Threatlint shows only an allowlisted address and
 * a format-checked one-time code, and confirms the result with `codex login status`. It never reads
 * auth.json. Starting a device login signs Codex out first (the CLI revokes the previous login).
 * Reachable only from the Settings routes below, never from MCP tools or agents.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { StringDecoder } = require('node:string_decoder');
const { HttpError, handle } = require('./http.cjs');
const { superviseChild, withTreeKill } = require('./child-lifecycle.cjs');
const codex = require('./codex.cjs');

// The one page Codex sends a device sign-in to (its default issuer, auth.openai.com).
const DEVICE_URL = new URL('https://auth.openai.com/codex/device');
// Codex waits 15 minutes for the approval; a minute more lets its own timeout message arrive first.
const FLOW_TIMEOUT_MS = 16 * 60_000;
const PROMPT_TIMEOUT_MS = 60_000;
const MAX_OUTPUT = 16384;
const MAX_STDERR = 4096;
const START_LIMIT = 5;
const START_WINDOW_MS = 15 * 60_000;
const ANSI = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const CONTROL = /[\x00-\x1f\x7f]/g;
const CODE = /^[A-Za-z0-9]{3,12}(?:-[A-Za-z0-9]{3,12}){0,3}$/;

const REPLACE =
  'Codex is already signed in. Signing in again signs out the current Codex login first. Continue?';
const REPLACE_UNKNOWN =
  'Threatlint could not confirm whether Codex is signed in. Signing in again signs out any current Codex login first. Continue?';
const REVIEWING = 'A Codex review is running. Wait for it to finish, then sign in.';
const AWAIT =
  'Open the sign-in page, sign in with your ChatGPT account and enter the code below. Continue only if you started this sign-in here. The code expires in 15 minutes.';
const CANCELLED =
  'Codex sign-in cancelled. Starting a sign-in signs out any earlier Codex login, so sign in again before using Codex.';
const MESSAGES = {
  expired: 'The code expired before it was approved. Press Sign in to Codex for a new code.',
  denied: 'The sign-in was not approved. Press Sign in to Codex to try again.',
  unreadable:
    'Codex did not show a sign-in code Threatlint recognises. Sign-in stopped; try again, or ask your administrator to check the Codex version and network access to auth.openai.com.',
  start: 'Codex could not start. Check the installed CLI.',
  error: 'Codex sign-in did not complete. Try again.',
};
// What the CLI prints on stderr when a sign-in fails, matched against fixed phrases only.
const OUTCOMES = [
  [/timed out/i, 'expired', MESSAGES.expired],
  [/device auth failed with status/i, 'denied', MESSAGES.denied],
  [
    /device code login is not enabled/i,
    'disabled',
    'Device code sign-in is turned off for this ChatGPT account. Turn on device code login in ChatGPT security settings (a workspace admin controls it for workspace accounts), then try again.',
  ],
  [
    /ChatGPT login is disabled/i,
    'disabled',
    'Your Codex configuration does not allow ChatGPT sign-in. Ask your administrator.',
  ],
  [
    /restricted to a specific workspace/i,
    'denied',
    'This Codex login is limited to one ChatGPT workspace. Sign in with an account in that workspace.',
  ],
];
// The internal reasons superviseChild and this module stop a sign-in with.
const STOPPED = { expired: 'expired', prompt: 'unreadable', output: 'unreadable', start: 'start' };

/** The device page Codex links to, or '' for anything else. */
function verificationUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' &&
      !url.username &&
      !url.password &&
      !url.port &&
      url.hostname === DEVICE_URL.hostname &&
      url.pathname === DEVICE_URL.pathname &&
      !url.search &&
      !url.hash
      ? url.href
      : '';
  } catch {
    return '';
  }
}

/** A one-time code as Codex prints it, case kept, or '' when it does not look like one. */
function userCode(value) {
  const code = typeof value === 'string' ? value.trim() : '';
  return code.length >= 6 && code.length <= 32 && CODE.test(code) ? code : '';
}

/**
 * Reads the device prompt from the complete stdout lines so far: { url, code } once both are there,
 * { invalid: true } when the address or the code fails its check, and {} while the prompt is still
 * arriving.
 */
function parsePrompt(lines) {
  const text = lines.map(line => String(line).replace(ANSI, '').replace(CONTROL, '').trim());
  const at = text.findIndex(line => /^https?:\/\/\S+$/.test(line));
  if (at === -1) return {};
  const url = verificationUrl(text[at]);
  if (!url) return { invalid: true };
  const label = text.findIndex(line => /one-time code/i.test(line));
  const candidate =
    label === -1
      ? text.slice(at + 1).find(line => line && !/^\d+\.\s/.test(line))
      : text.slice(label + 1).find(Boolean);
  if (candidate === undefined) return {};
  const code = userCode(candidate);
  return code ? { url, code } : { invalid: true };
}

function createCodexLogin({
  env = process.env,
  spawnImpl = spawn,
  codexPath,
  status,
  now = Date.now,
  timeoutMs = FLOW_TIMEOUT_MS,
  promptTimeoutMs = PROMPT_TIMEOUT_MS,
  reviewsActive = () => false,
} = {}) {
  status ||= options => codex.status({ env, ...options });
  const web = () => env.THREATLINT_PROFILE_WORKER === '1';
  const idle = () => ({ state: 'idle', message: '' });
  const failed = (reason, message) => ({ state: 'failed', reason, message });
  let state = idle(),
    controller = null,
    closed = false;
  const starts = [];
  // A review set or batch runs Codex once per item and does other work between items, so the
  // Workbench's own activity counts as well as a Codex child running now.
  const reviewing = () => reviewsActive() || codex.activity.runs > 0;

  function view() {
    const { state: name, message, reason, source } = state;
    return {
      state: name,
      message,
      ...(reason ? { reason } : {}),
      ...(name === 'awaiting_sign_in'
        ? { verificationUrl: state.verificationUrl, userCode: state.userCode }
        : {}),
      ...(source ? { source } : {}),
    };
  }
  function classify(stderr) {
    for (const [pattern, reason, message] of OUTCOMES)
      if (pattern.test(stderr)) return failed(reason, message);
    return failed('error', MESSAGES.error);
  }
  const unsupported = () =>
    failed(
      'unsupported',
      web()
        ? 'This Codex CLI cannot sign in with a code. Ask your administrator to update Codex in the Threatlint web image.'
        : 'Update the Codex CLI, then try again.',
    );

  async function start(input = {}) {
    if (closed) throw new HttpError('The Workbench is closing.', 503);
    if (controller)
      throw new HttpError(
        state.state === 'cancelled'
          ? 'The cancelled Codex sign-in is still stopping. Try again in a moment.'
          : 'A Codex sign-in is already in progress.',
        409,
      );
    if (reviewing()) throw new HttpError(REVIEWING, 409);
    while (starts.length && now() - starts[0] >= START_WINDOW_MS) starts.shift();
    if (starts.length >= START_LIMIT)
      throw new HttpError(
        'Too many Codex sign-in attempts. Wait a few minutes, then try again.',
        429,
      );
    // Held before the first await, so two starts at once spawn one child.
    controller = new AbortController();
    const { signal } = controller;
    const file = codexPath === undefined ? codex.executable({ env }) : codexPath;
    if (!file) {
      controller = null;
      throw new HttpError(
        web()
          ? 'Codex CLI is not installed in your profile runtime. Ask your administrator to rebuild it from the Threatlint web image.'
          : 'Codex CLI is not installed. Install Codex, then sign in again.',
        412,
      );
    }
    state = { state: 'starting', message: 'Checking your Codex login…' };
    let before;
    try {
      before = await status({ codexPath: file });
    } catch {
      before = { loggedIn: false, unknown: true };
    }
    // Cancelled or closed while the login was checked: nothing has started.
    if (signal.aborted) {
      controller = null;
      return view();
    }
    // A check that could not tell (it timed out or failed) may hide a login, so it is confirmed too.
    if ((before.loggedIn || before.unknown) && input.replace !== true) {
      controller = null;
      state = idle();
      throw Object.assign(new HttpError(before.loggedIn ? REPLACE : REPLACE_UNKNOWN, 409), {
        code: 'codex_signed_in',
      });
    }
    // A review may have started while the login was checked; signing in now would sign it out.
    if (reviewing()) {
      controller = null;
      state = idle();
      throw new HttpError(REVIEWING, 409);
    }
    starts.push(now());
    if (env.CODEX_HOME && path.isAbsolute(env.CODEX_HOME)) {
      try {
        fs.mkdirSync(env.CODEX_HOME, { recursive: true, mode: 0o700 });
      } catch {
        /* Codex reports a home it cannot use; the outcome below says the sign-in did not complete. */
      }
    }
    state = { state: 'starting', message: 'Asking Codex for a sign-in code…' };
    let child;
    try {
      child = spawnImpl(file, ['login', '--device-auth'], {
        cwd: env.HOME || env.USERPROFILE || os.tmpdir(),
        env: codex.childEnv(env),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        detached: process.platform !== 'win32',
      });
    } catch {
      controller = null;
      state = failed('start', MESSAGES.start);
      return view();
    }
    // Only a child the real spawn started has a process tree of its own (see withTreeKill).
    if (spawnImpl === spawn) withTreeKill(child, { env, spawn });
    codex.activity.signIn = true;
    let promptTimer,
      stderr = '';
    const finished = new Promise((resolve, reject) => {
      const lifecycle = superviseChild(child, {
        signal,
        timeoutMs,
        timeoutMessage: 'expired',
        startMessage: 'start',
        resolve,
        reject,
        onClose: (code, finish) => finish(null, code),
      });
      promptTimer = setTimeout(() => lifecycle.stop(new Error('prompt')), promptTimeoutMs);
      promptTimer.unref?.();
      const decoder = new StringDecoder('utf8');
      const lines = [];
      let pending = '',
        bytes = 0,
        prompted = false;
      child.stdout.on('data', chunk => {
        if (lifecycle.settled || lifecycle.stopping) return;
        bytes += chunk.length;
        if (bytes > MAX_OUTPUT) {
          lifecycle.stop(new Error('output'));
          return;
        }
        if (prompted) return;
        pending += decoder.write(chunk);
        const parts = pending.split(/\r?\n/);
        pending = parts.pop();
        lines.push(...parts);
        const prompt = parsePrompt(lines);
        if (prompt.invalid) lifecycle.stop(new Error('prompt'));
        else if (prompt.url) {
          prompted = true;
          clearTimeout(promptTimer);
          state = {
            state: 'awaiting_sign_in',
            message: AWAIT,
            verificationUrl: prompt.url,
            userCode: prompt.code,
          };
        }
      });
      // Raw CLI diagnostics may contain credentials; only fixed phrases are matched and nothing is exposed.
      child.stderr.on('data', chunk => {
        stderr = (stderr + chunk).slice(-MAX_STDERR);
      });
    });
    finished
      .then(async code => {
        if (code === 0) {
          state = { state: 'verifying', message: 'Confirming the Codex sign-in…' };
          let after;
          try {
            after = await status({ codexPath: file });
          } catch {
            after = { loggedIn: false };
          }
          if (closed || state.state !== 'verifying') return;
          state = after.loggedIn
            ? {
                state: 'ready',
                source: after.source,
                message: `Signed in with your ${after.source}. No API key is copied into Threatlint.`,
              }
            : failed('error', MESSAGES.error);
        } else state = code === 2 ? unsupported() : classify(stderr);
      })
      .catch(error => {
        if (closed || ['failed', 'cancelled'].includes(state.state)) return;
        const reason = STOPPED[error.message] || 'error';
        state = failed(reason, MESSAGES[reason]);
      })
      .finally(() => {
        clearTimeout(promptTimer);
        controller = null;
        codex.activity.signIn = false;
      });
    return view();
  }
  function cancel() {
    // Codex has already exited when the login is being confirmed: there is nothing left to stop.
    if (controller && state.state !== 'verifying') {
      controller.abort();
      state = { state: 'cancelled', message: CANCELLED };
    }
    return view();
  }
  function close() {
    closed = true;
    controller?.abort();
    state = idle();
  }
  return {
    view,
    start,
    cancel,
    close,
    get active() {
      return controller !== null;
    },
  };
}

function registerCodexLoginRoutes(app, options = {}) {
  const manager = createCodexLogin(options);
  app.get(
    '/api/codex/login',
    handle(() => manager.view()),
  );
  app.post(
    '/api/codex/login',
    handle(req => manager.start({ replace: req.body?.replace === true })),
  );
  app.delete(
    '/api/codex/login',
    handle(() => manager.cancel()),
  );
  return manager;
}

module.exports = {
  createCodexLogin,
  registerCodexLoginRoutes,
  verificationUrl,
  userCode,
  parsePrompt,
};
