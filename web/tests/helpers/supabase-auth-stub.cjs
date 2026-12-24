'use strict';

/**
 * A local Supabase Auth and REST stub for the GitHub sign-in tests: a real HTTP server on
 * 127.0.0.1:0, so requests go through real HTTP parsing, and a fetchImpl that sends the project's
 * URL (https://abcdefghijklmnopqrst.supabase.co, which config validation requires to be https) to it.
 * The Workbench reaches it through integrations.sharedLibrary.fetchImpl, as the fake project of
 * helpers/supabase-fake.cjs is reached. No test reaches a real project.
 *
 * It follows GoTrue's 2024-01-01 API and PostgREST as far as the Workbench sees them:
 *
 *   GET  /auth/v1/settings              external.github is stub.github (needs the apikey)
 *   GET  /auth/v1/authorize             records { provider, redirectTo, challenge, method, prompt }
 *                                       and answers 302 to redirect_to?code=<uuid> for the next
 *                                       outcome's GitHub account (the code is bound to the challenge
 *                                       given and to that account), or to redirect_to with the
 *                                       outcome's error query: cancel, unverified (an email was
 *                                       sent), unverified_no_email, signup_disabled or
 *                                       server_error. No apikey, as a browser sends none.
 *   POST /auth/v1/token?grant_type=pkce  { auth_code, code_verifier } (needs the apikey): 404
 *                                       flow_state_not_found for an unknown or used code, 422
 *                                       flow_state_expired after 300 s, 400 bad_code_verifier when
 *                                       base64url(sha256(verifier)) is not the challenge; else a
 *                                       session with user.identities and a provider_token sentinel
 *   POST /auth/v1/token?grant_type=refresh_token   rotation; a used token is 400
 *                                       refresh_token_already_used, an unknown one
 *                                       refresh_token_not_found
 *   POST /auth/v1/logout                records the access token; 204
 *   POST /rest/v1/rpc/threatlint_sync_me  by stub.syncMe: '0004' (the sync answer for the token's
 *                                       account), 'missing' (404 PGRST202), 'two_identities' (403
 *                                       42501 not_signed_in), 'limit' (400 P0001 limit), 'down' (503)
 *   GET  /rest/v1/threatlint_members    the caller's own row when stub.members has their user id
 *
 * GoTrue errors are { code, message } with the x-sb-error-code header; PostgREST errors are
 * { code, message, details, hint }. A request without a known access token where one is needed is
 * 401 (bad_jwt, or PGRST301).
 *
 * stub.calls lists every request ({ name, method, path, query, body, headers }); names are
 * settings, authorize, token:pkce, token:refresh_token, logout, sync_me, members. stub.failures[name]
 * = call => { status, body, headers } | null answers instead (while set); stub.hold(name) keeps the
 * next requests of that name waiting until release(). stub.now is the stub's own clock (code
 * expiry), Date.now unless a test replaces it.
 *
 * stub.extend(handler) adds the parts of a project this stub does not have (helpers/
 * supabase-orgs-fake.cjs adds organizations): handler(call, account) answers { status, body, headers }
 * or null, for a request the stub does not know (account is null without a known access token), and
 * for a signed-in caller's sync_me and members, which the stub answers itself when no handler wants
 * to. Handlers are asked in the order they were added; the first answer is sent. The apikey is
 * checked, and stub.failures and stub.hold apply, before any handler is asked.
 *
 * stub.browse(startLink, outcome) is the browser: it GETs the Workbench's start link (expecting
 * 302), GETs the authorize URL it leads to without following redirects (as outcome's account), then
 * GETs the Location (the Workbench callback) with the real Host header and Sec-Fetch-Site:
 * cross-site, as a browser arriving from Supabase sends it.
 */
const crypto = require('node:crypto');
const http = require('node:http');

const PROJECT_URL = 'https://abcdefghijklmnopqrst.supabase.co';
const HOST = 'abcdefghijklmnopqrst.supabase.co';
const KEY = 'sb_publishable_example';
/** GoTrue forgets a PKCE flow this long after /authorize. */
const FLOW_MS = 300_000;
/** What GitHub's own tokens look like in the token answer: never stored, never logged. */
const PROVIDER_TOKEN = 'provider-token-sentinel-4b1d0a';
const PROVIDER_REFRESH_TOKEN = 'provider-refresh-sentinel-9c2e7f';

/** GitHub accounts the stub can sign in. */
const OCTOCAT = Object.freeze({
  githubId: '583231',
  login: 'octocat',
  name: 'The Octocat',
  email: 'octocat@example.com',
  userId: '33333333-3333-4333-8333-333333333333',
});
/** A 0001 member (alice@example.com) whose GitHub account links to her email user. */
const ALICE_GITHUB = Object.freeze({
  githubId: '1000001',
  login: 'alice-acme',
  name: 'Alice',
  email: 'alice@example.com',
  userId: '11111111-1111-4111-8111-111111111111',
});

const ERROR_QUERIES = Object.freeze({
  cancel: {
    error: 'access_denied',
    error_description: 'The user has denied your application access.',
  },
  unverified: {
    error: 'access_denied',
    error_code: 'provider_email_needs_verification',
    error_description:
      'Unverified email with github. A confirmation email has been sent to your github email',
  },
  unverified_no_email: {
    error: 'access_denied',
    error_code: 'provider_email_needs_verification',
    error_description:
      'Unverified email with github. Verify the email with github in order to sign in',
  },
  signup_disabled: {
    error: 'access_denied',
    error_code: 'signup_disabled',
    error_description: 'Signups not allowed for this instance',
  },
  server_error: {
    error: 'server_error',
    error_code: 'unexpected_failure',
    error_description: 'Unable to exchange external code: <script>alert(1)</script>',
  },
});

const challengeOf = verifier =>
  crypto.createHash('sha256').update(verifier).digest().toString('base64url');

function identityData(user) {
  return {
    avatar_url: `https://avatars.githubusercontent.com/u/${user.githubId}?v=4`,
    email: user.email,
    email_verified: true,
    full_name: user.name,
    iss: 'https://api.github.com',
    name: user.name,
    phone_verified: false,
    preferred_username: user.login,
    provider_id: user.githubId,
    sub: user.githubId,
    user_name: user.login,
  };
}

/** The GitHub identity of user as GoTrue answers it (id is the GitHub account number). */
function githubIdentity(user, overrides = {}) {
  return {
    identity_id: crypto.randomUUID(),
    id: user.githubId,
    user_id: user.userId,
    identity_data: identityData(user),
    provider: 'github',
    last_sign_in_at: '2026-12-20T10:00:00Z',
    created_at: '2026-12-20T10:00:00Z',
    updated_at: '2026-12-20T10:00:00Z',
    email: user.email,
    ...overrides,
  };
}

/** An email identity of user (an account that can also sign in another way). */
function emailIdentity(user) {
  return {
    identity_id: crypto.randomUUID(),
    id: user.userId,
    user_id: user.userId,
    identity_data: { email: user.email, email_verified: true, sub: user.userId },
    provider: 'email',
    created_at: '2026-12-20T10:00:00Z',
    updated_at: '2026-12-20T10:00:00Z',
    email: user.email,
  };
}

/** GoTrue's user JSON. user.identities and user.userMetadata replace or add to the defaults. */
function userJson(user) {
  return {
    id: user.userId,
    aud: 'authenticated',
    role: 'authenticated',
    email: user.email,
    app_metadata: { provider: 'github', providers: ['github'] },
    user_metadata: { ...identityData(user), ...(user.userMetadata || {}) },
    identities: user.identities || [githubIdentity(user)],
    created_at: '2026-12-20T10:00:00Z',
    updated_at: '2026-12-20T10:00:00Z',
    is_anonymous: false,
  };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/** One GET without following redirects: { status, headers, location, body }. */
function get(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request(url, { method: 'GET', headers }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () =>
        resolve({
          status: response.statusCode,
          headers: response.headers,
          location: response.headers.location || null,
          body: Buffer.concat(chunks).toString('utf8'),
        }),
      );
      response.on('error', reject);
    });
    request.on('error', reject);
    request.end();
  });
}

/**
 * Starts the stub; t.after closes it. Options: github (settings), syncMe (mode), members (user ids
 * of 0001 members, default ALICE_GITHUB's), user (the account /authorize signs in by default).
 */
async function startSupabaseAuthStub(
  t,
  {
    github = true,
    syncMe = '0004',
    members = [ALICE_GITHUB],
    user = OCTOCAT,
    expiresIn = 3600,
  } = {},
) {
  const handlers = [];
  const stub = {
    url: PROJECT_URL,
    host: HOST,
    key: KEY,
    config: Object.freeze({ url: PROJECT_URL, key: KEY, host: HOST, signIn: 'github' }),
    env: Object.freeze({
      THREATLINT_SUPABASE_URL: PROJECT_URL,
      THREATLINT_SUPABASE_PUBLISHABLE_KEY: KEY,
      THREATLINT_SUPABASE_SIGN_IN: 'github',
    }),
    origin: null,
    now: () => Date.now(),
    github,
    syncMe,
    members: new Map(members.map(member => [member.userId, member])),
    user,
    expiresIn,
    calls: [],
    authorizations: [],
    codes: new Map(),
    tokens: new Map(),
    refreshTokens: new Map(),
    logouts: [],
    failures: {},
    holds: {},
    /** The person threatlint_sync_me answers for an account (a test may name another). */
    syncPerson: account => ({
      githubId: Number(account.githubId),
      login: account.login,
      name: account.name,
    }),
    next: null,
    issued: 0,
  };

  /** handler(call, account) => { status, body, headers } | null, asked as the header says. */
  stub.extend = handler => {
    if (typeof handler !== 'function') throw new TypeError('stub.extend needs a function');
    handlers.push(handler);
  };

  /** The first answer of the handlers, or null when none wants to answer. */
  async function extended(call, account) {
    for (const handler of handlers) {
      const reply = await handler(call, account);
      if (reply) return reply;
    }
    return null;
  }

  /** A code for user bound to challenge, as /authorize mints one after GitHub answers. */
  stub.mint = ({ challenge, user: account = stub.user }) => {
    const code = crypto.randomUUID();
    stub.codes.set(code, { challenge, user: account, at: stub.now(), used: false });
    return code;
  };

  /** Requests named name wait until the answer's release() is called. */
  stub.hold = name => {
    let open;
    const gate = new Promise(resolve => {
      open = resolve;
    });
    const held = {
      gate,
      release() {
        if (stub.holds[name] === held) delete stub.holds[name];
        open();
      },
    };
    stub.holds[name] = held;
    return held;
  };

  function session(account, { provider = false } = {}) {
    stub.issued++;
    const access = `stub-access-${stub.issued}`;
    const refresh = `stub-refresh-${stub.issued}`;
    stub.tokens.set(access, account);
    stub.refreshTokens.set(refresh, { user: account, state: 'live' });
    return {
      access_token: access,
      token_type: 'bearer',
      expires_in: stub.expiresIn,
      expires_at: Math.floor(stub.now() / 1000) + stub.expiresIn,
      refresh_token: refresh,
      ...(provider
        ? { provider_token: PROVIDER_TOKEN, provider_refresh_token: PROVIDER_REFRESH_TOKEN }
        : {}),
      user: userJson(account),
    };
  }

  const json = (status, body, headers = {}) => ({ status, body, headers });
  const authError = (status, code, message) =>
    json(status, { code, message }, { 'x-sb-error-code': code });
  const restError = (status, code, message) =>
    json(status, { code, message, details: null, hint: null });

  function nameOf(method, url) {
    const grant = url.searchParams.get('grant_type');
    if (url.pathname === '/auth/v1/token') return `token:${grant}`;
    return (
      {
        '/auth/v1/settings': 'settings',
        '/auth/v1/authorize': 'authorize',
        '/auth/v1/logout': 'logout',
        '/rest/v1/rpc/threatlint_sync_me': 'sync_me',
        '/rest/v1/threatlint_members': 'members',
      }[url.pathname] || `${method} ${url.pathname}`
    );
  }

  function authorize(url) {
    const query = url.searchParams;
    const record = {
      provider: query.get('provider'),
      redirectTo: query.get('redirect_to'),
      challenge: query.get('code_challenge'),
      method: query.get('code_challenge_method'),
      prompt: query.get('prompt'),
    };
    stub.authorizations.push(record);
    if (record.provider !== 'github')
      return authError(400, 'validation_failed', 'Unsupported provider');
    if (!record.challenge || String(record.method).toLowerCase() !== 's256')
      return authError(400, 'validation_failed', 'PKCE challenge required');
    const outcome = stub.next || { user: stub.user };
    stub.next = null;
    // GoTrue accepts an IP-literal loopback redirect without an allow-list entry.
    if (!/^http:\/\/127\.0\.0\.1:\d+\//.test(record.redirectTo || ''))
      return { status: 302, headers: { location: 'https://threatlint.example/' }, body: null };
    const back = outcome.error
      ? new URLSearchParams(ERROR_QUERIES[outcome.error])
      : new URLSearchParams({
          code: stub.mint({ challenge: record.challenge, user: outcome.user || stub.user }),
        });
    return { status: 302, headers: { location: `${record.redirectTo}?${back}` }, body: null };
  }

  function exchange(body) {
    const flow = stub.codes.get(body.auth_code);
    if (!body.auth_code || !body.code_verifier)
      return authError(400, 'validation_failed', 'invalid request');
    if (!flow || flow.used)
      return authError(
        404,
        'flow_state_not_found',
        'invalid flow state, no valid flow state found',
      );
    if (stub.now() - flow.at > FLOW_MS)
      return authError(422, 'flow_state_expired', 'invalid flow state, flow state has expired');
    if (challengeOf(body.code_verifier) !== flow.challenge)
      return authError(
        400,
        'bad_code_verifier',
        'code challenge does not match previously saved code verifier',
      );
    flow.used = true;
    return json(200, session(flow.user, { provider: true }));
  }

  function refresh(body) {
    const saved = stub.refreshTokens.get(body.refresh_token);
    if (!saved)
      return authError(
        400,
        'refresh_token_not_found',
        'Invalid Refresh Token: Refresh Token Not Found',
      );
    if (saved.state === 'used')
      return authError(400, 'refresh_token_already_used', 'Invalid Refresh Token: Already Used');
    saved.state = 'used';
    return json(200, session(saved.user));
  }

  function syncAnswer(account) {
    if (stub.syncMe === 'missing')
      return restError(
        404,
        'PGRST202',
        'Could not find the function public.threatlint_sync_me without parameters in the schema cache',
      );
    if (stub.syncMe === 'two_identities')
      return restError(403, '42501', 'not_signed_in: sign in to Threatlint with GitHub');
    if (stub.syncMe === 'limit')
      return restError(
        400,
        'P0001',
        'limit: Threatlint takes no more new people today; try again tomorrow',
      );
    if (stub.syncMe === 'down') return json(503, { message: 'upstream unavailable' });
    return json(200, {
      person: stub.syncPerson(account),
      organizations: [],
      canCreate: true,
      lastOrgId: null,
      retrySoon: false,
    });
  }

  function memberRows(url, account) {
    const id = (url.searchParams.get('user_id') || '').replace(/^eq\./, '');
    const member = stub.members.get(account.userId);
    return json(
      200,
      member && id === account.userId
        ? [{ user_id: account.userId, display_name: member.name, email: member.email }]
        : [],
    );
  }

  async function answer(req, url, call) {
    const apikey = req.headers.apikey === KEY;
    const token = String(req.headers.authorization || '').replace(/^Bearer /, '');
    const account = stub.tokens.get(token) || null;
    if (call.name === 'authorize' && req.method === 'GET') return authorize(url);
    if (!apikey) return json(401, { message: 'No API key found in request' });
    if (call.name === 'settings' && req.method === 'GET')
      return json(200, {
        external: { github: stub.github, email: true, anonymous_users: false },
        disable_signup: false,
        mailer_autoconfirm: false,
        phone_autoconfirm: false,
        sms_provider: '',
        saml_enabled: false,
      });
    if (call.name === 'token:pkce' && req.method === 'POST') return exchange(call.body || {});
    if (call.name === 'token:refresh_token' && req.method === 'POST')
      return refresh(call.body || {});
    if (call.name === 'logout' && req.method === 'POST') {
      if (!account) return authError(401, 'bad_jwt', 'invalid JWT');
      stub.logouts.push(token);
      return { status: 204, headers: {}, body: null };
    }
    if (call.name === 'sync_me' && req.method === 'POST')
      return account
        ? (await extended(call, account)) || syncAnswer(account)
        : restError(401, 'PGRST301', 'JWT expired');
    if (call.name === 'members' && req.method === 'GET')
      return account
        ? (await extended(call, account)) || memberRows(url, account)
        : restError(401, 'PGRST301', 'JWT expired');
    return (await extended(call, account)) || json(404, { message: 'unknown' });
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://stub.invalid');
    const text = await readBody(req);
    let body = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text;
    }
    const name = nameOf(req.method, url);
    const call = {
      name,
      method: req.method,
      path: url.pathname,
      query: Object.fromEntries(url.searchParams),
      body,
      headers: { ...req.headers },
    };
    stub.calls.push(call);
    if (Object.hasOwn(stub.holds, name)) await stub.holds[name].gate;
    const failure = Object.hasOwn(stub.failures, name) && stub.failures[name](call);
    const reply = failure || (await answer(req, url, call));
    const headers = { ...reply.headers };
    if (reply.body !== null && reply.body !== undefined)
      headers['content-type'] = 'application/json';
    res.writeHead(reply.status, headers);
    res.end(
      reply.body === null || reply.body === undefined ? undefined : JSON.stringify(reply.body),
    );
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  stub.origin = `http://127.0.0.1:${server.address().port}`;

  /** The project's URL as the stub really serves it. */
  stub.local = url => {
    const target = new URL(url);
    if (target.origin !== PROJECT_URL) throw new TypeError(`unexpected host ${target.origin}`);
    return `${stub.origin}${target.pathname}${target.search}`;
  };

  /** fetch for the Workbench's Supabase client: the project's URL goes to the stub, nothing else. */
  stub.fetchImpl = async (url, init = {}) => fetch(stub.local(String(url)), init);

  /** GETs a project authorize URL as outcome's account: { status, location }. */
  stub.authorize = async (url, outcome = { user: stub.user }) => {
    stub.next = outcome;
    return get(stub.local(url));
  };

  /** Any GET without following redirects (the Workbench's own routes, for example). */
  stub.get = get;

  /**
   * The browser leg of a sign-in: the start link, the authorize URL as outcome ({ user } or
   * { error }), then the callback with a browser's headers. Answers { start, authorize?, callback? }.
   */
  stub.browse = async (startLink, outcome = { user: stub.user }, { headers = {} } = {}) => {
    const result = { start: await get(startLink) };
    if (result.start.status !== 302) return result;
    result.authorize = await stub.authorize(result.start.location, outcome);
    if (result.authorize.status !== 302) return result;
    result.callback = await get(result.authorize.location, {
      'Sec-Fetch-Site': 'cross-site',
      'Sec-Fetch-Mode': 'navigate',
      'Sec-Fetch-Dest': 'document',
      ...headers,
    });
    return result;
  };

  stub.close = () =>
    new Promise(resolve => {
      for (const held of Object.values(stub.holds)) held.release();
      server.closeAllConnections?.();
      server.close(() => resolve());
    });
  t?.after?.(() => stub.close());
  return stub;
}

module.exports = {
  startSupabaseAuthStub,
  githubIdentity,
  emailIdentity,
  challengeOf,
  OCTOCAT,
  ALICE_GITHUB,
  PROJECT_URL,
  HOST,
  KEY,
  FLOW_MS,
  PROVIDER_TOKEN,
  PROVIDER_REFRESH_TOKEN,
  ERROR_QUERIES,
};
