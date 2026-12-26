'use strict';

/**
 * The GitHub access service of a project (deploy/supabase/functions/threatlint-github), run in Node as
 * Supabase runs it, with a GitHub and a database in memory. Nothing leaves the machine.
 *
 *   APP_ID, PRIVATE_KEY, SECRET_KEY   what the service is set up with; the key is made for this run
 *   githubAccessService(fetchImpl, options)   resolves to its handler: a Request in, a Response out
 *   createClock()                     a clock and timers for it: nothing waits, time jumps
 *   createGithub({ clock })           api.github.com as the App sees it
 *     .organization({ login, ... })   a GitHub organization, with an installation of the App unless
 *                                     installation is null; change its fields at any time
 *     .member(org, person, change)    a membership (state active, role member)
 *     .people                         login by GitHub number; persons are added by .member
 *     .answers                        functions of a call, asked first: { status, body, headers },
 *                                     HANG (no answer before the time limit) or null
 *     .calls                          { method, path, body, by: 'app' or an installation, token, claims }
 *     .budget                         how many of 5000 requests are left; a function of a call says it
 *                                     for each credential
 *     .fetchImpl
 *   createGithubDatabase({ clock })   the database functions that the service calls (0007), as far as it
 *                                     sees them; the SQL tests test the functions themselves
 *     .links                          the links that candidates hands out (linkOf makes one)
 *     .rpc[name] = (args, call) =>    answers instead: a body, or refusal(status, code, message)
 *     .calls                          { name, args, headers }; .argsOf(name) lists the args
 *     .tokens                         GitHub number by access token
 *     .fetchImpl
 */
const crypto = require('node:crypto');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { KEY: PUBLISHABLE, OCTOCAT, PROJECT_URL } = require('./supabase-auth-stub.cjs');

const DIRECTORY = path.join(__dirname, '../../../deploy/supabase/functions/threatlint-github');
const APP_ID = 424242;
const SECRET_KEY = 'sb_secret_example-of-this-test';
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
/** The key as GitHub gives it. */
const PRIVATE_KEY = privateKey.export({ type: 'pkcs1', format: 'pem' });
const PRIVATE_KEY_PKCS8 = privateKey.export({ type: 'pkcs8', format: 'pem' });
const HANG = Symbol('no answer');
const REFUSAL = Symbol('refusal');
const HOUR = 3_600_000;
const START = Date.parse('2026-12-26T09:00:00Z');

async function githubAccessService(fetchImpl, options = {}) {
  const { createGithubService } = await import(
    pathToFileURL(path.join(DIRECTORY, 'service.mjs')).href
  );
  return createGithubService({
    ...{ projectUrl: PROJECT_URL, secretKeys: JSON.stringify({ default: SECRET_KEY }) },
    ...{ appId: String(APP_ID), privateKey: PRIVATE_KEY, fetchImpl, ...options },
  });
}

function createClock(at = START) {
  const limits = new WeakMap();
  const clock = { at, now: () => clock.at, waited: [] };
  clock.timers = {
    signal(ms) {
      const controller = new AbortController();
      limits.set(controller.signal, { controller, end: clock.at + ms });
      return controller.signal;
    },
    async wait(ms) {
      clock.waited.push(ms);
      clock.at += ms;
    },
  };
  /** Lets the request of this signal run into its time limit. */
  clock.runOut = signal => {
    const { controller, end } = limits.get(signal);
    clock.at = Math.max(clock.at, end);
    controller.abort();
    throw new DOMException('timed out', 'TimeoutError');
  };
  return clock;
}

const json = ({ status = 200, body = {}, headers = {} }) =>
  new Response(JSON.stringify(body), { status, headers });
const notFound = () => ({ status: 404, body: { message: 'Not Found' } });

function createGithub({ clock = createClock() } = {}) {
  const github = { organizations: [], people: new Map(), answers: [], calls: [], budget: 5000 };
  const tokens = new Map();
  let last = 100;

  github.organization = ({ login, ...change }) => {
    last += 1;
    const org = {
      ...{ id: 9000 + last, login, type: 'Organization', installation: 500 + last },
      ...{ suspended: false, permissions: { members: 'read' }, members: new Map(), ...change },
    };
    github.organizations.push(org);
    return org;
  };
  github.member = (org, { githubId, login }, { state = 'active', role = 'member' } = {}) => {
    github.people.set(Number(githubId), login);
    org.members.set(Number(githubId), { state, role });
  };
  github.count = (method, pattern) =>
    github.calls.filter(call => call.method === method && pattern.test(call.path)).length;

  const installationOf = org => ({
    ...{ id: org.installation, app_id: APP_ID, permissions: org.permissions },
    account: { id: org.id, login: org.login, type: org.type },
    suspended_at: org.suspended ? '2026-12-01T00:00:00Z' : null,
  });
  const installed = () => github.organizations.filter(({ installation }) => installation);
  const named = login =>
    github.organizations.find(org => org.login.toLowerCase() === login.toLowerCase());

  function claimsOf(token) {
    const [head, body, signature] = token.split('.');
    const valid =
      signature &&
      crypto.verify(
        'sha256',
        Buffer.from(`${head}.${body}`),
        publicKey,
        Buffer.from(signature, 'base64url'),
      );
    const claims = valid ? JSON.parse(Buffer.from(body, 'base64url')) : null;
    const seconds = clock.now() / 1000;
    const usable = claims?.iss === String(APP_ID) && claims.iat <= seconds && claims.exp > seconds;
    return usable && claims.exp - claims.iat <= 600 ? claims : null;
  }

  function asApp(call) {
    const { pathname, searchParams } = new URL(call.path, 'https://api.github.com');
    if (pathname === '/app') return { body: { slug: 'threatlint-acme', name: 'Threatlint Acme' } };
    if (pathname === '/app/installations') {
      const size = Number(searchParams.get('per_page'));
      const page = Number(searchParams.get('page'));
      const all = installed();
      const next =
        page * size < all.length ? { link: '<https://api.github.com/x>; rel="next"' } : {};
      return {
        body: all.slice((page - 1) * size, page * size).map(installationOf),
        headers: next,
      };
    }
    const [, id, access] = /^\/app\/installations\/(\d+)(\/access_tokens)?$/.exec(pathname) ?? [];
    const [, login] = /^\/orgs\/([^/]+)\/installation$/.exec(pathname) ?? [];
    const org = login ? named(login) : installed().find(each => each.installation === Number(id));
    if (!org?.installation) return notFound();
    if (!access) return { body: installationOf(org) };
    if (org.suspended)
      return { status: 403, body: { message: 'This installation has been suspended' } };
    const token = `ghs_${crypto.randomBytes(12).toString('hex')}`;
    const expiresAt = clock.now() + HOUR;
    tokens.set(token, { installation: org.installation, expiresAt });
    return { status: 201, body: { token, expires_at: new Date(expiresAt).toISOString() } };
  }

  function asInstallation(call) {
    const own = github.organizations.find(({ installation }) => installation === call.by);
    if (!own) return { status: 401, body: { message: 'Bad credentials' } };
    if (own.suspended)
      return { status: 403, body: { message: 'This installation has been suspended' } };
    const [, number] = /^\/user\/(\d+)$/.exec(call.path) ?? [];
    if (number) {
      const login = github.people.get(Number(number));
      return login ? { body: { id: Number(number), login } } : notFound();
    }
    const [, name, login] = /^\/orgs\/([^/]+)\/memberships\/([^/]+)$/.exec(call.path) ?? [];
    const [id] = [...github.people].find(([, each]) => each === login) ?? [];
    if (!name || named(name) !== own || !own.members.has(id)) return notFound();
    return {
      body: {
        ...own.members.get(id),
        user: { id, login },
        organization: { id: own.id, login: name },
      },
    };
  }

  github.fetchImpl = async (url, init) => {
    const { origin, pathname, search } = new URL(url);
    if (origin !== 'https://api.github.com' || init.redirect !== 'error')
      throw new Error('not a request to GitHub as the service makes it');
    const headers = new Headers(init.headers);
    const token = headers.get('authorization').replace(/^Bearer /, '');
    const claims = token.startsWith('ghs_') ? null : claimsOf(token);
    const known = tokens.get(token);
    const call = {
      ...{ method: init.method, path: `${pathname}${search}`, token, claims, headers },
      by: claims ? 'app' : known?.expiresAt > clock.now() ? known.installation : null,
      body: init.body ? JSON.parse(init.body) : null,
    };
    github.calls.push(call);
    let said = null;
    for (const each of github.answers) said ??= await each(call);
    if (said === HANG) return clock.runOut(init.signal);
    if (!said && !call.by) said = { status: 401, body: { message: 'Bad credentials' } };
    said ??= call.by === 'app' ? asApp(call) : asInstallation(call);
    const { budget } = github;
    const limits = {
      'x-ratelimit-limit': '5000',
      'x-ratelimit-remaining': String(typeof budget === 'function' ? budget(call) : budget),
      'x-ratelimit-reset': String(Math.ceil((clock.now() + HOUR) / 1000)),
    };
    return json({ ...said, headers: { ...limits, ...said.headers } });
  };
  /** Takes back every token GitHub gave. */
  github.revokeTokens = () => tokens.clear();
  return github;
}

const refusal = (status, code, message) => ({ [REFUSAL]: { status, body: { code, message } } });

function createGithubDatabase({ clock = createClock() } = {}) {
  const database = { links: [], rpc: {}, calls: [], tokens: new Map() };
  const answers = {
    threatlint_github_caller: (_, { headers }) => {
      const token = headers.get('authorization')?.replace(/^Bearer /, '');
      return database.tokens.has(token)
        ? { githubId: database.tokens.get(token) }
        : refusal(403, '42501', 'not_signed_in: sign in to Threatlint with GitHub');
    },
    threatlint_svc_github_candidates: () => ({
      ...{ asOf: new Date(clock.now()).toISOString(), throttled: false, more: false },
      ...{ position: database.links.at(-1)?.id ?? null, links: database.links },
    }),
    threatlint_svc_github_record: ({ p_checks: checks }) => {
      const those = member => checks.filter(each => each.member === member);
      const numbers = member => those(member).map(({ githubId }) => githubId);
      return { joined: numbers(true), ended: numbers(false), refused: [] };
    },
    threatlint_svc_github_scanned: () => null,
    threatlint_svc_github_connect: args => ({
      link: {
        githubOrganization: { id: args.p_github_org, login: args.p_login },
        defaultRole: args.p_role,
      },
      mayChange: true,
    }),
  };
  database.argsOf = name =>
    database.calls.filter(call => call.name === `threatlint_${name}`).map(({ args }) => args);
  database.fetchImpl = async (url, init) => {
    const name = new URL(url).pathname.replace('/rest/v1/rpc/', '');
    const call = { name, args: JSON.parse(init.body), headers: new Headers(init.headers) };
    database.calls.push(call);
    const said = await (database.rpc[name] ?? answers[name])(call.args, call);
    if (said === HANG) return clock.runOut(init.signal);
    if (said?.[REFUSAL]) return json(said[REFUSAL]);
    return said === null ? new Response(null, { status: 204 }) : json({ body: said });
  };
  return database;
}

/** The link of a GitHub organization, with the people to ask about. */
const linkOf = ({ id, installation }, ...people) => ({
  ...{ id: crypto.randomUUID(), appId: APP_ID, installationId: installation, githubOrgId: id },
  people: people.map(({ githubId }) => Number(githubId)),
});

/** A whole project: GitHub, the database and the service between them, for people who are signed in. */
async function startGithubProject(options = {}) {
  const clock = createClock();
  const github = createGithub({ clock });
  const database = createGithubDatabase({ clock });
  const fetchImpl = (url, init) =>
    (String(url).startsWith(PROJECT_URL) ? database : github).fetchImpl(url, init);
  const start = change =>
    githubAccessService(fetchImpl, { now: clock.now, timers: clock.timers, ...change });
  const project = { clock, github, database, handle: await start(options) };
  /** The same project served by an instance that remembers nothing, with other settings if given. */
  project.restart = async change => {
    project.handle = await start({ ...options, ...change });
  };
  project.tokenOf = ({ githubId }) => {
    const token = `caller-token-${githubId}`;
    database.tokens.set(token, Number(githubId));
    return token;
  };
  project.ask = async (body, { person = OCTOCAT, headers = {}, method = 'POST' } = {}) => {
    const response = await project.handle(
      new Request(`${PROJECT_URL}/functions/v1/threatlint-github`, {
        method,
        headers: {
          apikey: PUBLISHABLE,
          ...(person ? { Authorization: `Bearer ${project.tokenOf(person)}` } : {}),
          ...headers,
        },
        ...(method === 'POST'
          ? { body: typeof body === 'string' ? body : JSON.stringify(body) }
          : {}),
      }),
    );
    return { status: response.status, body: await response.json() };
  };
  project.check = (scope = 'mine') => project.ask({ action: 'check', scope });
  return project;
}

module.exports = {
  ...{ APP_ID, HANG, PRIVATE_KEY, PRIVATE_KEY_PKCS8, SECRET_KEY },
  ...{ createClock, createGithub, createGithubDatabase, githubAccessService, linkOf, refusal },
  startGithubProject,
};
