'use strict';

/**
 * Local-only AWS SSO sign-in in a private browser window, so that a connect form can read its
 * Parameter Store reference (secret-source.cjs) after the user's AWS session expired. This module
 * reads no parameter by itself: a secret is read only when a connect form names it, and it never
 * enters this process's environment, so the sign-in child inherits none.
 *
 * When an administrator's company setup names the IAM Identity Center portal (org.json, a setup
 * code or the installer's bundled org.json), sign-in is native (aws-sso.cjs): no AWS CLI, and the
 * access token and role credentials stay in this process's memory. readParameters then reads a
 * connect form's reference with that session; otherwise it reads with the AWS CLI profile. The only
 * thing saved is a setup code's validated, secret-free settings (org-config.cjs).
 */
const path = require('node:path');
const { spawn } = require('node:child_process');
const { HttpError, handle } = require('./http.cjs');
const { orgValue, parseSetupCode, saveOrgSettings } = require('./org-config.cjs');
const { superviseChild } = require('./child-lifecycle.cjs');

// The Parameter Store bindings a company setup code may name (the keys the removed Parameter Store
// page loaded). A setup code naming others is refused; the bindings are saved to org.json as given.
const SETUP_PARAMETER_KEYS = Object.freeze([
  'THREATLINT_SNOW_INSTANCE',
  'THREATLINT_SNOW_CLIENT_ID',
  'THREATLINT_SNOW_CLIENT_SECRET',
  'SEMGREP_APP_TOKEN',
  'THREATLINT_SEMGREP_DEPLOYMENT',
  'THREATLINT_ADO_PAT',
  'THREATLINT_GITHUB_APP_ID',
  'THREATLINT_GITHUB_APP_INSTALLATION_ID',
  'THREATLINT_GITHUB_APP_PRIVATE_KEY',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'GEMINI_API_KEY',
  'AWS_BEARER_TOKEN_BEDROCK',
  'COPILOT_GITHUB_TOKEN',
  'THREATLINT_DOJO_TOKEN',
  'THREATLINT_SONAR_TOKEN',
]);

function verificationUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' &&
      !url.username &&
      !url.password &&
      !url.port &&
      ((/^[a-z0-9-]+\.(?:awsapps\.com|app\.aws)$/i.test(url.hostname) &&
        /^\/start\/?$/.test(url.pathname) &&
        url.hash.startsWith('#/device')) ||
        (/^device\.sso\.[a-z0-9-]+\.amazonaws\.com$/i.test(url.hostname) && url.pathname === '/'))
      ? url.href
      : '';
  } catch {
    return '';
  }
}

function createAwsLogin({
  env = process.env,
  cli,
  spawnImpl = spawn,
  python,
  pythonPath,
  readParameters,
  sso,
  openUrl,
} = {}) {
  sso ||= new Proxy({}, { get: (_, name) => require('./aws-sso.cjs')[name] });
  const workflow = () => require('./python-cli.cjs');
  cli ||= (...args) => workflow().runCli(...args);
  // parameter-store.cjs runs the AWS CLI, so it loads on the first CLI read, not at start-up.
  readParameters ||= (...args) => require('./parameter-store.cjs').readParameters(...args);
  let state = { state: 'idle', message: 'Sign in to AWS to read Parameter Store references.' },
    controller,
    closed = false;
  // Native sign-in session. Held in memory only: the access token, the chosen role and its credentials.
  let session = null;
  /** The company sign-in portal, when an administrator's setup supplies it. Null means use the AWS CLI. */
  function nativeConfig() {
    const startUrl = orgValue('awsStartUrl'),
      ssoRegion = orgValue('awsSsoRegion');
    return startUrl && ssoRegion
      ? {
          startUrl,
          ssoRegion,
          accountId: orgValue('awsAccountId'),
          role: orgValue('awsRole'),
        }
      : null;
  }
  const signedIn = () => Boolean(session && session.expiresAt > Date.now());
  const disabled = () => env.THREATLINT_PROFILE_WORKER === '1';
  function local() {
    if (disabled())
      throw new HttpError(
        'AWS browser sign-in is available in the local desktop runner only.',
        403,
      );
    if (closed) throw new HttpError('The local runner has closed.', 503);
  }
  const defaultProfile = () => orgValue('awsProfile') || env.AWS_PROFILE || 'appsec';
  function view() {
    return disabled()
      ? { available: false }
      : {
          available: true,
          profile: defaultProfile(),
          managed: Boolean(nativeConfig()),
          signedIn: signedIn(),
          ...state,
        };
  }
  /** The AWS profiles and private-window browsers the sign-in can use (`threatlint aws status`). */
  async function profiles() {
    if (disabled()) return { available: false };
    // A company sign-in needs no AWS CLI, profile or installed browser list.
    if (nativeConfig())
      return {
        available: true,
        profile: defaultProfile(),
        managed: true,
        signedIn: signedIn(),
        cliAvailable: true,
        profiles: [],
        browsers: [],
      };
    let discovery = { cliAvailable: false, profiles: [], browsers: [] };
    try {
      const result = await cli(['aws', 'status', '--json']);
      if (result.code === 0) discovery = JSON.parse(result.stdout);
    } catch {
      /* Availability remains false. */
    }
    return {
      available: true,
      profile: defaultProfile(),
      cliAvailable: discovery.cliAvailable === true,
      profiles: Array.isArray(discovery.profiles) ? discovery.profiles : [],
      browsers: Array.isArray(discovery.browsers) ? discovery.browsers : [],
    };
  }
  function loginNative(config) {
    const { signal } = controller;
    const timer = setTimeout(() => controller?.abort(), 10 * 60_000);
    state = { state: 'starting', message: 'Opening your company sign-in…' };
    sso
      .signIn(config, {
        signal,
        onVerification: ({ url }) => {
          const link = verificationUrl(url);
          state = {
            state: 'awaiting_sign_in',
            message: 'Approve the sign-in in your browser, then return here.',
            verificationUrl: link,
          };
          if (link && openUrl)
            Promise.resolve(openUrl(link))
              .then(opened => {
                if (opened === null && state.state === 'awaiting_sign_in')
                  state = {
                    ...state,
                    message:
                      'No private browser window could open. Copy the sign-in link into a private window, then approve it.',
                  };
                else if (opened?.browser && state.state === 'awaiting_sign_in')
                  state = {
                    ...state,
                    browser: opened.browser,
                    message: `Approve the sign-in in the private ${opened.browser} window, then return here.`,
                  };
              })
              .catch(() => {});
        },
      })
      .then(async token => {
        const target = { ...config, ...(await sso.chooseRole(config, token.accessToken)) };
        if (signal.aborted || closed) throw new Error('cancelled');
        session = { ...token, target, credentials: null };
        state = {
          state: 'ready',
          message:
            'Signed in with your company. Connect again to read the Parameter Store reference.',
        };
      })
      .catch(error => {
        if (['failed', 'cancelled'].includes(state.state)) return;
        state = {
          state: 'failed',
          message:
            error instanceof HttpError && error.status === 412
              ? error.message
              : 'Sign-in did not complete. Try again, or ask your administrator to check your Threatlint access.',
        };
      })
      .finally(() => {
        clearTimeout(timer);
        controller = null;
      });
    return view();
  }
  function login(input = {}) {
    local();
    if (controller) throw new HttpError('An AWS operation is already in progress.', 409);
    if (!input || typeof input !== 'object' || Array.isArray(input))
      throw new HttpError('Invalid AWS SSO profile settings.');
    // A company setup signs in natively, unless the person set up a new SSO profile of their own.
    const config = input.startUrl ? null : nativeConfig();
    if (config) {
      controller = new AbortController();
      return loginNative(config);
    }
    // The reference patterns the CLI shares; parameter-store.cjs loads on the first sign-in.
    const { PROFILE_NAME, REGION_NAME } = require('./parameter-store.cjs');
    const profile = input.profile || defaultProfile(),
      browser = input.browser || 'auto';
    if (typeof profile !== 'string' || !PROFILE_NAME.test(profile))
      throw new HttpError('Enter a valid AWS profile name.');
    if (!['auto', 'chrome', 'edge', 'safari'].includes(browser))
      throw new HttpError('Choose an installed Chrome, Edge, or Safari browser.');
    const args = ['aws', 'login', '--profile', profile, '--browser', browser, '--events'];
    const patterns = {
      startUrl: /^https:\/\/[a-z0-9-]+\.(?:awsapps\.com|app\.aws)\/start\/?$/i,
      ssoRegion: REGION_NAME,
      accountId: /^\d{12}$/,
      role: PROFILE_NAME,
    };
    for (const [key, flag] of [
      ['startUrl', '--start-url'],
      ['ssoRegion', '--sso-region'],
      ['accountId', '--account-id'],
      ['role', '--role'],
    ]) {
      const value = input[key];
      if (value) {
        if (typeof value !== 'string' || value.length > 2048 || !patterns[key].test(value))
          throw new HttpError('Invalid AWS SSO profile settings.');
        args.push(flag, value);
      }
    }
    // Asked before the operation starts: python() throws when it finds no interpreter.
    const interpreter = python || workflow().python();
    controller = new AbortController();
    state = { state: 'starting', message: 'Opening AWS sign-in in a private browser window…' };
    const root = pythonPath || workflow().pythonPath();
    const child = spawnImpl(
      interpreter,
      workflow().pythonArgs(['-u', '-c', 'from threatlint.cli import main; main()', ...args]),
      {
        env: {
          ...env,
          PYTHONPATH: workflow().childPythonPath(env.PYTHONPATH, root),
          PYTHONIOENCODING: 'utf-8',
          AWS_PAGER: '',
        },
        windowsHide: true,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    // Stop the AWS CLI too when the user cancels, the deadline expires, or the app closes. Only a
    // child the real spawn started has a process tree of its own. A child from an injected
    // spawnImpl is a stand-in: it is ended through its own kill(), so its made-up process id never
    // reaches process.kill or taskkill.
    if (spawnImpl === spawn) {
      const originalKill = child.kill.bind(child);
      child.kill = signal => {
        try {
          if (child.pid && process.platform !== 'win32') {
            process.kill(-child.pid, signal);
            return true;
          }
          if (child.pid && process.platform === 'win32') {
            spawn(
              path.win32.join(env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe'),
              ['/PID', String(child.pid), '/T', '/F'],
              { windowsHide: true, stdio: 'ignore' },
            ).on('error', () => originalKill(signal));
            return true;
          }
        } catch {
          /* exited */
        }
        return originalKill(signal);
      };
    }
    let pending = '',
      authenticated = false;
    const finished = new Promise((resolve, reject) => {
      const lifecycle = superviseChild(child, {
        signal: controller.signal,
        timeoutMs: 10 * 60_000,
        timeoutMessage: 'AWS sign-in timed out.',
        startMessage: 'AWS sign-in could not start.',
        resolve,
        reject,
        onClose: (code, finish) => finish(null, code),
      });
      child.stdout.on('data', chunk => {
        pending += chunk;
        if (pending.length > 32768) {
          lifecycle.stop(new Error('Invalid AWS sign-in output'));
          return;
        }
        const lines = pending.split(/\r?\n/);
        pending = lines.pop();
        for (const line of lines) {
          let event;
          try {
            event = JSON.parse(line);
          } catch {
            continue;
          }
          if (event.state === 'authenticated') authenticated = true;
          if (event.state === 'awaiting_sign_in')
            state = {
              state: 'awaiting_sign_in',
              message: 'Complete AWS SSO and MFA in the private browser window.',
              browser: ['Google Chrome', 'Microsoft Edge', 'Safari'].includes(event.browser)
                ? event.browser
                : '',
              verificationUrl: verificationUrl(event.verificationUrl),
            };
        }
      });
      child.stderr.on('data', () => {}); // Raw CLI diagnostics may contain credentials; never expose them.
    });
    finished
      .then(code => {
        if (code !== 0 || !authenticated) throw new Error('AWS sign-in incomplete');
        state = {
          state: 'ready',
          message: 'Signed in to AWS. Connect again to read the Parameter Store reference.',
        };
      })
      .catch(() => {
        if (!['failed', 'cancelled'].includes(state.state))
          state = {
            state: 'failed',
            message:
              'AWS sign-in did not complete. Check the SSO profile and retry. Safari may need macOS Automation and Accessibility permission; you can also choose Chrome or Edge.',
          };
      })
      .finally(() => {
        controller = null;
      });
    return view();
  }
  /** Saves an administrator's setup code (validated and secret-free) and ends any company session. */
  function setup(code) {
    local();
    if (controller) throw new HttpError('An AWS operation is already in progress.', 409);
    let settings;
    try {
      settings = parseSetupCode(code, SETUP_PARAMETER_KEYS);
    } catch (error) {
      throw new HttpError(error.message);
    }
    saveOrgSettings(settings);
    session = null;
    state = { state: 'idle', message: 'Company setup saved. Sign in to read your references.' };
    return view();
  }
  /**
   * Decrypted values by name, for secret-source.cjs only: with the company session when the company
   * setup signs in natively and the reference names no profile of its own, else with the AWS CLI.
   */
  async function read(names, options = {}) {
    if (!nativeConfig() || options.profile) return readParameters(names, options);
    if (!signedIn()) throw new HttpError('Sign in with your company account first.', 401);
    if (!session.credentials || session.credentials.expiration - Date.now() < 60_000)
      session.credentials = await sso.roleCredentials(session.target, session.accessToken);
    return sso.readParameters(names, {
      credentials: session.credentials,
      region: options.region || require('./parameter-store.cjs').awsRegion(),
    });
  }
  function cancel() {
    controller?.abort();
    state = { state: 'cancelled', message: 'AWS sign-in cancelled.' };
    return view();
  }
  function close() {
    closed = true;
    controller?.abort();
    session = null;
  }
  return { profiles, view, login, setup, readParameters: read, cancel, close };
}

function registerAwsLoginRoutes(app, options = {}) {
  const manager = createAwsLogin(options);
  app.get(
    '/api/aws/profiles',
    handle(() => manager.profiles()),
  );
  app.get(
    '/api/aws/login',
    handle(() => manager.view()),
  );
  app.post(
    '/api/aws/login',
    handle(req => manager.login(req.body)),
  );
  app.delete(
    '/api/aws/login',
    handle(() => manager.cancel()),
  );
  app.post(
    '/api/aws/setup',
    handle(req => manager.setup(req.body?.code)),
  );
  return manager;
}
module.exports = { createAwsLogin, registerAwsLoginRoutes, verificationUrl, SETUP_PARAMETER_KEYS };
