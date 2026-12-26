'use strict';

/**
 * Feature: the browser's part of a GitHub sign-in to the team library, the one-time start link and
 * the callback (web/lib/routes/github-sign-in.cjs), which server.js serves before its loopback guard.
 * Every scenario runs a listening Workbench (helpers/workbench.cjs) against the local Supabase stub
 * (helpers/supabase-auth-stub.cjs), whose browse() plays the browser: the start link, the project's
 * /authorize, then the callback with a real Host header and Sec-Fetch-Site: cross-site.
 *
 * It proves the sign-in's controls at the routes: a sign-in that comes back is only held until the
 * person confirms it (an attempt someone else learned cannot sign anyone in), the start link and the
 * attempt work once, a wrong value keeps the attempt, nothing secret reaches a file, a status or a
 * log, the routes answer only GET on this Workbench's exact host and only an exact query, and their
 * pages cannot run or load anything. The Workbench API steps themselves (sign-in, cancel, confirm,
 * welcome) are shared-library-routes.test.cjs; the session's own rules
 * shared-library-github-session.test.cjs.
 *
 * The sign-in's clock and timers are fakes the scenarios move (integrations.sharedLibrary.now and
 * timers, which the session and the callback route both use). Nothing leaves 127.0.0.1.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { describe, it } = require('node:test');
const { startWorkbench } = require('./helpers/workbench.cjs');
const {
  startSupabaseAuthStub,
  challengeOf,
  OCTOCAT,
  ERROR_QUERIES,
  PROVIDER_TOKEN,
  PROVIDER_REFRESH_TOKEN,
} = require('./helpers/supabase-auth-stub.cjs');
const {
  isAuthorizeUrl,
  ATTEMPT_MS,
  CONFIRM_MS,
  TEXTS,
} = require('../lib/shared-library/github-sign-in.cjs');
const { FINISH_MS, PAGES, LOOKS } = require('../lib/routes/github-sign-in.cjs');
const { signInPage, escapeHtml, STYLE_SOURCE } = require('../lib/sign-in-page.cjs');
const { FILE: PEOPLE_FILE } = require('../lib/shared-library/sharing-rule.cjs');
const { TEXTS: SESSION_TEXTS } = require('../lib/shared-library/session.cjs');

const START = 1_765_700_000_000;
/** Another GitHub account: someone who learned an attempt and signs in as themselves. */
const SOMEONE_ELSE = Object.freeze({
  githubId: '1000002',
  login: 'acme-intruder',
  name: 'Someone Else',
  email: 'someone@example.com',
  userId: '22222222-2222-4222-8222-222222222222',
});
const PAGE_HEADERS = Object.freeze({
  'content-security-policy': `default-src 'none'; style-src ${STYLE_SOURCE}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
});
const SESSION_FILE = 'shared-library.json';

/** Timers the test fires: fire(ms) runs every armed timer of at most ms, in the order armed. */
function fakeTimers() {
  const armed = new Set();
  return {
    armed,
    setTimeout(fire, ms) {
      const timer = { fire, ms, unref: () => timer };
      armed.add(timer);
      return timer;
    },
    clearTimeout(timer) {
      armed.delete(timer);
    },
    fire(ms) {
      for (const timer of [...armed])
        if (timer.ms <= ms) {
          armed.delete(timer);
          timer.fire();
        }
    },
  };
}

async function until(check, what, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

/** One request without following redirects: { status, headers, body }. */
function send(url, { method = 'GET', headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request(url, { method, headers, agent: false }, response => {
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

/** An HTTP/1.0 GET with no Host header at all (HTTP/1.1 requires one): { status, body }. */
function getWithoutHost(port, target) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () =>
      socket.write(`GET ${target} HTTP/1.0\r\nConnection: close\r\n\r\n`),
    );
    const chunks = [];
    socket.on('data', chunk => chunks.push(chunk));
    socket.on('error', reject);
    socket.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      const [head, ...rest] = text.split('\r\n\r\n');
      const headers = Object.fromEntries(
        head
          .split('\r\n')
          .slice(1)
          .map(line => [
            line.slice(0, line.indexOf(':')).toLowerCase(),
            line.slice(line.indexOf(':') + 1).trim(),
          ]),
      );
      resolve({ status: Number(head.split(' ')[1]), headers, body: rest.join('\r\n\r\n') });
    });
  });
}

/** The texts of a page's paragraphs, unescaped. */
function paragraphs(body) {
  const named = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" };
  return [...body.matchAll(/<p>([^<]*)<\/p>/g)].map(match =>
    match[1].replace(/&(amp|lt|gt|quot|#39);/g, (_, name) => named[name]),
  );
}

/** The only markup a page is made of: no script, link, image, frame or form. */
const PAGE_TAGS = new Set(
  '!doctype html head meta title style body header b small div main svg path h1 p footer'.split(
    ' ',
  ),
);

/** A page holds only PAGE_TAGS, no tag of it loads, links to or runs anything, and its one style sheet is the allowed one. */
function assertInert(body, what) {
  const [style, ...others] = [...body.matchAll(/<style>([^<]*)<\/style>/g)].map(match => match[1]);
  const digest = crypto.createHash('sha256').update(style).digest('base64');
  assert.equal(`'sha256-${digest}'`, STYLE_SOURCE, `${what}: the policy allows the style sheet`);
  assert.doesNotMatch(style, /url\(|@import/i, `${what}: the style sheet loads nothing`);
  assert.deepEqual(others, [], what);
  for (const [tag, name] of body.matchAll(/<\/?([a-z0-9!]+)[^>]*>/gi)) {
    assert.ok(PAGE_TAGS.has(name.toLowerCase()), `${what}: <${name}>`);
    assert.doesNotMatch(tag, /\b(?:src|href|action|http-equiv|style)\s*=|\son[a-z]+\s*=/i, what);
  }
}

/** Every answer of the two routes forbids scripts, frames, forms, referrers and caching. */
function assertGuarded(response, what, { isPage = true } = {}) {
  for (const [name, value] of Object.entries(PAGE_HEADERS))
    assert.equal(response.headers[name], value, `${what}: ${name}`);
  if (!isPage) return;
  assert.equal(response.headers['content-type'], 'text/html; charset=utf-8', what);
  assertInert(response.body, what);
}

/**
 * A Workbench whose team library signs in with GitHub through the stub. options: stub (the stub's
 * options), env (more environment), launchSecret, more (more integrations.sharedLibrary options).
 */
async function githubWorkbench(t, { stub: stubOptions = {}, env = {}, launchSecret, more } = {}) {
  const stub = await startSupabaseAuthStub(t, stubOptions);
  let time = START;
  const clock = () => time;
  stub.now = clock;
  const timers = fakeTimers();
  const harness = await startWorkbench(t, {
    env: { ...stub.env, THREATLINT_PROFILE_WORKER: undefined, ...env },
    ...(launchSecret ? { launchSecret } : {}),
    integrations: {
      sharedLibrary: { fetchImpl: stub.fetchImpl, now: clock, timers, ...more },
    },
  });
  const port = harness.workbench.server.address().port;
  return {
    stub,
    harness,
    timers,
    port,
    clock,
    advance: ms => {
      time += ms;
    },
  };
}

/** POST /api/shared-library/sign-in: the status, signing in, with its one-time start link. */
async function startSignIn({ harness, port }, headers) {
  const answer = await harness.api('/api/shared-library/sign-in', {}, headers);
  assert.equal(answer.status, 200, JSON.stringify(answer.body));
  assert.equal(answer.body.state, 'signing_in');
  assert.match(
    answer.body.signIn.link,
    new RegExp(`^http://127\\.0\\.0\\.1:${port}/auth/github/start/[A-Za-z0-9_-]{22}$`),
  );
  return answer.body;
}

/** The attempt's challenge, nonce and callback, as the authorize URL carries them. */
function attemptOf(authorizeUrl) {
  const url = new URL(authorizeUrl);
  const callback = url.searchParams.get('redirect_to');
  return {
    challenge: url.searchParams.get('code_challenge'),
    nonce: new URL(callback).pathname.split('/').at(-1),
    callback,
  };
}

const status = async harness => (await harness.api('/api/shared-library')).body;
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const exists = file => fs.existsSync(file);

/** The text of every file under directory. */
function filesUnder(directory) {
  const found = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) found.push(...filesUnder(file));
    else if (entry.isFile()) found.push({ file, text: fs.readFileSync(file, 'latin1') });
  }
  return found;
}

/** Captures console.error, where the Workbench logs, for the life of the test. */
function capturedLogs(t) {
  const lines = [];
  t.mock.method(console, 'error', (...args) => lines.push(args.map(String).join(' ')));
  return lines;
}

describe('Feature: the start link hands the browser to the project once', () => {
  it('Scenario: Given a GitHub sign-in was started, when the browser opens its start link, then it answers 302 to the project’s own authorize URL, with every guarding header; a second time, while the sign-in goes on, 409 saying to finish it in the other tab; once it is over, 404 saying to start again; and no status ever carries the authorize URL', async t => {
    const context = await githubWorkbench(t);
    const { stub, harness, port } = context;
    const started = await startSignIn(context);
    assert.equal(started.signIn.opened, false, 'no opener: the page offers the link');

    const first = await send(started.signIn.link);
    assert.equal(first.status, 302);
    assertGuarded(first, 'the 302', { isPage: false });
    assert.equal(first.body, '');
    assert.equal(isAuthorizeUrl(stub.config, first.location), true, first.location);
    const authorize = new URL(first.location);
    assert.deepEqual([...authorize.searchParams.keys()].sort(), [
      'code_challenge',
      'code_challenge_method',
      'provider',
      'redirect_to',
    ]);
    assert.equal(authorize.searchParams.get('provider'), 'github');
    assert.equal(authorize.searchParams.get('code_challenge_method'), 's256');
    const { challenge, nonce, callback } = attemptOf(first.location);
    assert.equal(callback, `http://127.0.0.1:${port}/auth/github/callback/${nonce}`);

    const used = await status(harness);
    assert.equal(used.signIn.link, null, 'a used start link is not offered again');
    // A second tab of the same sign-in (Open it again while the browser was slow): finish in the first.
    const again = await send(started.signIn.link);
    assert.equal(again.status, 409);
    assertGuarded(again, 'the second GET');
    assert.deepEqual(paragraphs(again.body), [PAGES.elsewhere]);
    assert.equal(
      PAGES.elsewhere,
      'This sign-in link was already opened. If you opened it in another tab or window, finish signing in there. If not, cancel the sign-in in Threatlint and start again.',
    );
    const wrong = await send(started.signIn.link.replace(/.$/, c => (c === 'A' ? 'B' : 'A')));
    assert.equal(wrong.status, 404, 'another id is only refused');
    assert.deepEqual(paragraphs(wrong.body), [PAGES.used]);
    assert.equal(
      PAGES.used,
      'This sign-in link was already used or has expired. Start again in Threatlint.',
    );

    for (const answer of [started, used, await status(harness)]) {
      const text = JSON.stringify(answer);
      for (const secret of ['/auth/v1/authorize', challenge, nonce])
        assert.equal(text.includes(secret), false, `the status carried ${secret}`);
    }
    await harness.api('/api/shared-library/sign-in/cancel', {});
    const over = await send(started.signIn.link);
    assert.equal(over.status, 404, 'the sign-in is over');
    assertGuarded(over, 'a GET after the sign-in ended');
    assert.deepEqual(paragraphs(over.body), [PAGES.used]);
  });
});

describe('Feature: a sign-in that comes back waits for the person to confirm it is theirs', () => {
  it('Scenario: Given octocat signs in in the browser, when the callback answers, then the page sends them back to choose Continue, the Workbench asks "Continue as @octocat?", nothing is stored or asked of the project until they do, and Continue signs them in', async t => {
    const context = await githubWorkbench(t);
    const { stub, harness } = context;
    const started = await startSignIn(context);
    const { start, authorize, callback } = await stub.browse(started.signIn.link, {
      user: OCTOCAT,
    });
    assert.equal(start.status, 302);
    assert.equal(authorize.status, 302);
    assert.equal(callback.status, 200);
    assertGuarded(callback, 'the callback page');
    assert.deepEqual(paragraphs(callback.body), [
      'Return to Threatlint and choose Continue to finish signing in as @octocat. You can close this tab.',
    ]);

    const asking = await status(harness);
    assert.equal(asking.state, 'confirming');
    assert.deepEqual(asking.confirm, {
      githubId: OCTOCAT.githubId,
      login: OCTOCAT.login,
      name: OCTOCAT.name,
      expiresAt: START + CONFIRM_MS,
    });
    assert.equal(asking.person, null);
    const file = path.join(harness.storage, SESSION_FILE);
    assert.equal(exists(file) ? (readJson(file).githubSession ?? null) : null, null);
    assert.equal(exists(path.join(harness.storage, PEOPLE_FILE)), false);
    assert.equal(stub.calls.filter(call => call.name === 'sync_me').length, 0);

    const confirmed = await harness.api('/api/shared-library/sign-in/confirm', { accept: true });
    assert.equal(confirmed.status, 200, JSON.stringify(confirmed.body));
    assert.equal(confirmed.body.state, 'signed_in');
    assert.equal(confirmed.body.schema, '0004');
    assert.equal(confirmed.body.membership, 'none');
    assert.deepEqual(confirmed.body.person, {
      githubId: OCTOCAT.githubId,
      login: OCTOCAT.login,
      name: OCTOCAT.name,
    });
    assert.equal(readJson(file).githubSession.githubId, OCTOCAT.githubId);
    assert.equal(stub.calls.filter(call => call.name === 'sync_me').length, 1);
  });

  for (const [answer, end] of [
    [
      'chooses Not me',
      async ({ harness }) => {
        const refused = await harness.api('/api/shared-library/sign-in/confirm', {
          accept: false,
        });
        assert.equal(refused.status, 200);
        return refused.body;
      },
    ],
    [
      'lets the two minutes run out',
      async ({ harness, timers, advance }) => {
        advance(CONFIRM_MS);
        timers.fire(CONFIRM_MS);
        return status(harness);
      },
    ],
  ])
    it(`Scenario: Given octocat is signed in and starts a new sign-in, and someone who learned its challenge and nonce signs in as themselves and delivers their code to the callback, when octocat ${answer}, then the Workbench only ever asked "Continue as @acme-intruder?": nothing was stored, the people file and octocat’s sign-in are unchanged, the project was never asked, and that sign-in is ended at the project`, async t => {
      const context = await githubWorkbench(t);
      const { stub, harness } = context;
      const first = await startSignIn(context);
      assert.equal((await stub.browse(first.signIn.link, { user: OCTOCAT })).callback.status, 200);
      await harness.api('/api/shared-library/sign-in/confirm', { accept: true });
      const file = path.join(harness.storage, SESSION_FILE);
      const people = path.join(harness.storage, PEOPLE_FILE);
      const before = { session: fs.readFileSync(file), people: fs.readFileSync(people) };
      const syncs = stub.calls.filter(call => call.name === 'sync_me').length;

      // The attempt leaks: the other person's browser plays it with their own GitHub account.
      const second = await startSignIn(context);
      const delivered = await stub.browse(second.signIn.link, { user: SOMEONE_ELSE });
      assert.equal(delivered.callback.status, 200);
      assert.deepEqual(paragraphs(delivered.callback.body), [
        PAGES.exchanged(`@${SOMEONE_ELSE.login}`),
      ]);
      const asking = await status(harness);
      assert.equal(asking.state, 'confirming');
      assert.equal(asking.confirm.login, SOMEONE_ELSE.login);
      assert.equal(asking.confirm.githubId, SOMEONE_ELSE.githubId);
      assert.equal(asking.person.githubId, OCTOCAT.githubId, 'octocat is still the one stored');
      assert.deepEqual(fs.readFileSync(file), before.session);
      assert.deepEqual(fs.readFileSync(people), before.people);
      assert.equal(stub.calls.filter(call => call.name === 'sync_me').length, syncs);

      const [pendingToken] = [...stub.tokens].find(([, account]) => account === SOMEONE_ELSE);
      const after = await end(context);
      assert.equal(after.state, 'signed_in');
      assert.equal(after.person.githubId, OCTOCAT.githubId);
      assert.equal(after.confirm, undefined);
      assert.equal(after.error.code, answer === 'chooses Not me' ? 'not_me' : 'not_confirmed');
      await until(() => stub.logouts.includes(pendingToken), 'the logout of the pending sign-in');
      assert.deepEqual(fs.readFileSync(file), before.session);
      assert.deepEqual(fs.readFileSync(people), before.people);
      assert.equal(stub.calls.filter(call => call.name === 'sync_me').length, syncs);
    });

  it('Scenario: Given someone who knows the nonce but not the challenge, when they deliver a code minted for a challenge of their own, then the exchange is refused bad_code_verifier and nothing is stored', async t => {
    const context = await githubWorkbench(t);
    const { stub, harness } = context;
    const started = await startSignIn(context);
    const { callback } = attemptOf((await send(started.signIn.link)).location);
    const code = stub.mint({
      challenge: challengeOf('a-verifier-of-their-own-that-is-long-enough-x'),
      user: SOMEONE_ELSE,
    });
    const injected = await send(`${callback}?code=${code}`, {
      headers: { 'Sec-Fetch-Site': 'cross-site' },
    });
    assert.equal(injected.status, 200);
    assertGuarded(injected, 'the refused page');
    assert.deepEqual(paragraphs(injected.body), [
      PAGES.refused,
      'The sign-in did not finish (bad_code_verifier). Try again.',
    ]);
    const after = await status(harness);
    assert.equal(after.state, 'signed_out');
    assert.equal(after.error.code, 'bad_code_verifier');
    assert.equal(after.confirm, undefined);
    const file = path.join(harness.storage, SESSION_FILE);
    assert.equal(exists(file) ? (readJson(file).githubSession ?? null) : null, null);
    assert.equal(exists(path.join(harness.storage, PEOPLE_FILE)), false);
    assert.equal(stub.tokens.size, 0, 'no session was ever issued');
  });
});

describe('Feature: nothing of a sign-in in progress reaches a file, a status or a log', () => {
  it('Scenario: Given a sign-in started, completed and confirmed, when every file the Workbench wrote, every status and every log line are searched, then none holds the verifier, the challenge, the nonce, the start id, the code or GitHub’s own tokens, and the challenge is the S256 of the verifier', async t => {
    const logs = capturedLogs(t);
    const context = await githubWorkbench(t);
    const { stub, harness } = context;
    const statuses = [];
    const started = await startSignIn(context);
    statuses.push(started);
    const startId = started.signIn.link.split('/').at(-1);
    const { start, callback } = await stub.browse(started.signIn.link, { user: OCTOCAT });
    const { challenge, nonce } = attemptOf(start.location);
    statuses.push(await status(harness));
    const confirmed = await harness.api('/api/shared-library/sign-in/confirm', { accept: true });
    assert.equal(callback.status, 200);
    assert.equal(confirmed.body.state, 'signed_in');
    statuses.push(confirmed.body, await status(harness));

    const exchange = stub.calls.find(call => call.name === 'token:pkce');
    const verifier = exchange.body.code_verifier;
    const code = exchange.body.auth_code;
    assert.match(verifier, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(challenge, challengeOf(verifier), 'S256 of the verifier');
    assert.equal(new URL(start.location).searchParams.get('code_challenge_method'), 's256');

    const secrets = {
      verifier,
      challenge,
      nonce,
      startId,
      code,
      PROVIDER_TOKEN,
      PROVIDER_REFRESH_TOKEN,
    };
    for (const [name, value] of Object.entries(secrets)) {
      for (const { file, text } of filesUnder(harness.root))
        assert.equal(
          text.includes(value),
          false,
          `${name} in ${path.relative(harness.root, file)}`,
        );
      for (const line of logs) assert.equal(line.includes(value), false, `${name} logged`);
      if (name === 'startId') continue;
      for (const answer of statuses)
        assert.equal(JSON.stringify(answer).includes(value), false, `${name} in a status`);
    }
    // The start id is in a status only inside the one-time start link, until it is used.
    assert.equal(JSON.stringify(started).split(startId).length - 1, 1);
    for (const answer of statuses.slice(1))
      assert.equal(JSON.stringify(answer).includes(startId), false, 'the start id after use');
  });
});

describe('Feature: a wrong start id or nonce is refused and keeps the attempt', () => {
  it('Scenario: Given a sign-in in progress, when a well-formed but wrong start id and then a wrong nonce arrive, then each answers 404 after a timing-safe comparison, and the right ones still complete the sign-in', async t => {
    const spy = t.mock.method(crypto, 'timingSafeEqual');
    const context = await githubWorkbench(t);
    const { stub, harness, port } = context;
    const started = await startSignIn(context);
    const wrong = 'A'.repeat(22);
    const base = `http://127.0.0.1:${port}`;

    let compared = spy.mock.callCount();
    const wrongStart = await send(`${base}/auth/github/start/${wrong}`);
    assert.equal(wrongStart.status, 404);
    assertGuarded(wrongStart, 'a wrong start id');
    assert.ok(spy.mock.callCount() > compared, 'the start id was compared in constant time');
    const malformed = await send(`${base}/auth/github/start/${wrong.slice(1)}`);
    assert.equal(malformed.status, 404);

    const first = await send(started.signIn.link);
    assert.equal(first.status, 302, 'the attempt was kept');
    const authorize = await stub.authorize(first.location, { user: OCTOCAT });
    const callback = new URL(authorize.location);
    compared = spy.mock.callCount();
    const wrongNonce = await send(`${base}/auth/github/callback/${wrong}${callback.search}`);
    assert.equal(wrongNonce.status, 404);
    assertGuarded(wrongNonce, 'a wrong nonce');
    assert.deepEqual(paragraphs(wrongNonce.body), [PAGES.ended]);
    assert.ok(spy.mock.callCount() > compared, 'the nonce was compared in constant time');
    assert.equal(stub.calls.filter(call => call.name === 'token:pkce').length, 0);

    const right = await send(authorize.location);
    assert.equal(right.status, 200);
    assert.equal((await status(harness)).state, 'confirming');
  });

  it('Scenario: Given a sign-in in progress, when a start id or a nonce arrives with a percent-escape Express cannot decode, cross-site or not, then it answers like any value of the wrong shape (404, 400 for another Host, 405 for another method), with every guarding header, and the attempt is kept', async t => {
    const context = await githubWorkbench(t);
    const { stub, harness, port } = context;
    const started = await startSignIn(context);
    const base = `http://127.0.0.1:${port}`;
    // Each fails decodeURIComponent: a cut-off UTF-8 sequence, a bad hex pair, a lone percent.
    const malformed = ['%E0%A4%A', '%zz', `${'A'.repeat(21)}%`];
    const refuse = async () => {
      for (const value of malformed)
        for (const route of [
          `/auth/github/start/${value}`,
          `/auth/github/callback/${value}?code=x`,
        ]) {
          const url = `${base}${route}`;
          for (const headers of [{}, { 'Sec-Fetch-Site': 'cross-site' }]) {
            const answer = await send(url, { headers });
            assert.equal(answer.status, 404, `${route} ${JSON.stringify(headers)}`);
            assertGuarded(answer, route);
            assert.deepEqual(paragraphs(answer.body), [PAGES.notFound]);
          }
          const foreign = await send(url, {
            headers: { Host: 'evil.example', 'Sec-Fetch-Site': 'cross-site' },
          });
          assert.equal(foreign.status, 400, `${route} from another Host`);
          assertGuarded(foreign, `${route} from another Host`);
          const posted = await send(url, { method: 'POST' });
          assert.equal(posted.status, 405, `${route} by POST`);
          assert.equal(posted.headers.allow, 'GET');
          assertGuarded(posted, `${route} by POST`);
        }
    };

    await refuse();
    const start = await send(started.signIn.link);
    assert.equal(start.status, 302, 'the start link was kept');
    const authorize = await stub.authorize(start.location, { user: OCTOCAT });
    await refuse();
    assert.equal(stub.calls.filter(call => call.name === 'token:pkce').length, 0);
    const callback = await send(authorize.location);
    assert.equal(callback.status, 200, 'the attempt was kept');
    assert.equal((await status(harness)).state, 'confirming');
  });
});

describe('Feature: one attempt at a time, each used once, for five minutes', () => {
  it('Scenario: Given a sign-in whose start link was used, when a second sign-in is started, then the first start link and the first nonce answer 404 and the second sign-in completes', async t => {
    const context = await githubWorkbench(t);
    const { stub } = context;
    const first = await startSignIn(context);
    const firstAuthorize = (await send(first.signIn.link)).location;
    const firstCallback = (await stub.authorize(firstAuthorize, { user: OCTOCAT })).location;

    const second = await startSignIn(context);
    assert.notEqual(second.signIn.link, first.signIn.link);
    assert.equal((await send(first.signIn.link)).status, 404);
    const late = await send(firstCallback);
    assert.equal(late.status, 404);
    assert.deepEqual(paragraphs(late.body), [PAGES.ended]);
    const done = await stub.browse(second.signIn.link, { user: OCTOCAT });
    assert.equal(done.callback.status, 200);
    assert.equal(stub.calls.filter(call => call.name === 'token:pkce').length, 1);
  });

  it('Scenario: Given the project is slow to exchange the code, when two callbacks with the right nonce arrive together, then exactly one exchange is made, and the other answers 404', async t => {
    const context = await githubWorkbench(t);
    const { stub, harness } = context;
    const started = await startSignIn(context);
    const authorize = await stub.authorize((await send(started.signIn.link)).location, {
      user: OCTOCAT,
    });
    const held = stub.hold('token:pkce');
    const both = [send(authorize.location), send(authorize.location)];
    const refused = await Promise.race(both);
    assert.equal(refused.status, 404, 'the second callback found no attempt');
    await until(() => stub.calls.some(call => call.name === 'token:pkce'), 'the exchange');
    held.release();
    const answers = await Promise.all(both);
    assert.deepEqual(answers.map(answer => answer.status).sort(), [200, 404]);
    assert.equal(stub.calls.filter(call => call.name === 'token:pkce').length, 1);
    assert.equal((await status(harness)).state, 'confirming');
  });

  it('Scenario: Given five minutes pass, when the start link or the callback of an attempt arrives, then each answers 404 and the status says the sign-in expired', async t => {
    const context = await githubWorkbench(t);
    const { stub, harness, timers, advance } = context;
    const unused = await startSignIn(context);
    advance(ATTEMPT_MS);
    timers.fire(ATTEMPT_MS);
    assert.equal((await send(unused.signIn.link)).status, 404);
    const expired = await status(harness);
    assert.equal(expired.state, 'signed_out');
    assert.deepEqual(expired.error, { code: 'expired', message: TEXTS.expired });

    const used = await startSignIn(context);
    assert.equal((await status(harness)).error, undefined, 'a new start clears the error');
    const authorize = await stub.authorize((await send(used.signIn.link)).location, {
      user: OCTOCAT,
    });
    advance(ATTEMPT_MS);
    timers.fire(ATTEMPT_MS);
    const late = await send(authorize.location);
    assert.equal(late.status, 404);
    assert.deepEqual(paragraphs(late.body), [PAGES.ended]);
    assert.equal((await status(harness)).error.code, 'expired');
    assert.equal(stub.calls.filter(call => call.name === 'token:pkce').length, 0);
  });
});

describe('Feature: the routes answer only GET, on this Workbench’s exact host', () => {
  it('Scenario: Given a sign-in in progress, when its start link and callback are asked for with another Host, with none, or by POST or HEAD, then each is refused (400 or 405) and the attempt is kept, so the real browser still finishes', async t => {
    const logs = capturedLogs(t);
    const context = await githubWorkbench(t);
    const { stub, harness, port } = context;
    const started = await startSignIn(context);
    const hosts = [
      `localhost:${port}`,
      `[::1]:${port}`,
      `127.0.0.1:${port + 1 === 65536 ? port - 1 : port + 1}`,
      '127.0.0.1',
      `127.0.0.1:${port}.evil.example`,
      `127.0.0.2:${port}`,
      'evil.example',
    ];
    const refuse = async url => {
      for (const host of hosts) {
        const answer = await send(url, { headers: { Host: host } });
        assert.equal(answer.status, 400, host);
        assertGuarded(answer, `Host ${host}`);
      }
      const target = new URL(url);
      const hostless = await getWithoutHost(port, `${target.pathname}${target.search}`);
      assert.equal(hostless.status, 400, 'no Host');
      assertGuarded(hostless, 'no Host');
      for (const method of ['POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS']) {
        const answer = await send(url, { method });
        assert.equal(answer.status, 405, method);
        assert.equal(answer.headers.allow, 'GET', method);
        assertGuarded(answer, method, { isPage: method !== 'HEAD' });
      }
    };
    await refuse(started.signIn.link);
    const start = await send(started.signIn.link);
    assert.equal(start.status, 302, 'the start link was kept');
    const authorize = await stub.authorize(start.location, { user: OCTOCAT });
    await refuse(authorize.location);
    assert.equal(stub.calls.filter(call => call.name === 'token:pkce').length, 0);
    const callback = await send(authorize.location);
    assert.equal(callback.status, 200, 'the attempt was kept');
    assert.equal((await status(harness)).state, 'confirming');
    assert.ok(logs.some(line => /did not name this Workbench as its host/.test(line)));
    const { nonce } = attemptOf(start.location);
    const startId = started.signIn.link.split('/').at(-1);
    for (const line of logs) {
      assert.equal(line.includes(nonce), false, 'the nonce was logged');
      assert.equal(line.includes(startId), false, 'the start id was logged');
    }
  });

  for (const [what, env] of [
    [
      'a web profile worker',
      { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: 'f'.repeat(32) },
    ],
    ['a team library that signs in with an email code', { THREATLINT_SUPABASE_SIGN_IN: 'email' }],
    [
      'no team library',
      {
        THREATLINT_SUPABASE_URL: undefined,
        THREATLINT_SUPABASE_PUBLISHABLE_KEY: undefined,
        THREATLINT_SUPABASE_SIGN_IN: undefined,
      },
    ],
  ])
    it(`Scenario: Given ${what}, when the start link and the callback routes are asked for, even with a percent-escape Express cannot decode, from another site or with another Host, then each answers 404 with the guarding headers and the project is never called`, async t => {
      const { stub, port } = await githubWorkbench(t, { env });
      const id = 'A'.repeat(22);
      const routes = [
        `/auth/github/start/${id}`,
        `/auth/github/callback/${id}?code=x`,
        '/auth/github/start/%E0%A4%A',
        '/auth/github/callback/%zz?code=x',
      ];
      for (const route of routes)
        for (const headers of [
          {},
          { 'Sec-Fetch-Site': 'cross-site' },
          { Host: 'evil.example', 'Sec-Fetch-Site': 'cross-site' },
        ]) {
          const answer = await send(`http://127.0.0.1:${port}${route}`, { headers });
          assert.equal(answer.status, 404, `${route} ${JSON.stringify(headers)}`);
          assertGuarded(answer, route);
          assert.deepEqual(paragraphs(answer.body), [PAGES.notFound]);
        }
      assert.deepEqual(stub.calls, []);
    });
});

describe('Feature: the callback takes only an exact query', () => {
  const CODE = '0f8fad5b-d9cb-469f-a165-70867728950e';
  for (const [what, query] of [
    ['no query', ''],
    ['an empty query', '?'],
    ['an access token', '?access_token=x'],
    ['an access token beside an error', '?error=access_denied&access_token=x'],
    ['two codes', `?code=${CODE}&code=${CODE}`],
    ['a code that is not a UUID', '?code=not-a-code'],
    ['a code and a state', `?code=${CODE}&state=x`],
    ['an error field over 500 characters', `?error=${'x'.repeat(501)}`],
  ])
    it(`Scenario: Given ${what}, when the callback arrives with the right nonce, then it answers 400, the attempt is gone, and nothing is exchanged`, async t => {
      const context = await githubWorkbench(t);
      const { stub, harness } = context;
      const started = await startSignIn(context);
      const authorize = await stub.authorize((await send(started.signIn.link)).location, {
        user: OCTOCAT,
      });
      const target = new URL(authorize.location);
      const refused = await send(`${target.origin}${target.pathname}${query}`);
      assert.equal(refused.status, 400, what);
      assertGuarded(refused, what);
      assert.deepEqual(paragraphs(refused.body), [
        PAGES.refused,
        'The sign-in did not finish (bad_callback). Try again.',
      ]);
      const after = await status(harness);
      assert.equal(after.state, 'signed_out');
      assert.equal(after.error.code, 'bad_callback');
      assert.equal((await send(authorize.location)).status, 404, 'the attempt is gone');
      assert.equal(stub.calls.filter(call => call.name === 'token:pkce').length, 0);
    });

  for (const [outcome, text] of [
    ['cancel', 'Sign-in was cancelled at GitHub.'],
    [
      'unverified',
      'GitHub has not verified your email address, so a confirmation email was sent to it. Open the link in that email, or verify the address on GitHub, then try again.',
    ],
    [
      'unverified_no_email',
      'GitHub has not verified your email address, and no confirmation email was sent: another account of this library may already use that address. Verify the address on GitHub, then try again, or ask the library owner.',
    ],
    ['signup_disabled', 'This team library is not accepting new sign-ins. Ask the library owner.'],
    ['server_error', 'The sign-in did not finish (unexpected_failure). Try again.'],
  ])
    it(`Scenario: Given GitHub or Supabase answers ${outcome}, when the callback arrives with that error, then the page and the status say so in their own words and never echo the error description`, async t => {
      const context = await githubWorkbench(t);
      const { stub, harness } = context;
      const started = await startSignIn(context);
      const { callback } = await stub.browse(started.signIn.link, { error: outcome });
      assert.equal(callback.status, 200);
      assertGuarded(callback, outcome);
      assert.deepEqual(paragraphs(callback.body), [PAGES.refused, text]);
      const after = await status(harness);
      assert.equal(after.state, 'signed_out');
      assert.equal(after.error.message, text);
      const description = ERROR_QUERIES[outcome].error_description;
      for (const said of [callback.body, JSON.stringify(after)]) {
        assert.equal(said.includes(description), false);
        assert.equal(said.includes(escapeHtml(description)), false);
      }
      assert.equal(stub.calls.filter(call => call.name === 'token:pkce').length, 0);
    });
});

describe('Feature: a code the project cannot exchange says why in the words the email code uses', () => {
  for (const [what, failing, code, text] of [
    [
      'answers the exchange with too many requests (429)',
      {
        stub: stub =>
          (stub.failures['token:pkce'] = () => ({
            status: 429,
            body: { code: 'over_request_rate_limit', message: 'Too many requests' },
          })),
      },
      'rate_limited',
      SESSION_TEXTS.rate_limited(),
    ],
    [
      'answers the exchange with 503',
      {
        stub: stub =>
          (stub.failures['token:pkce'] = () => ({ status: 503, body: { message: 'unavailable' } })),
      },
      'library_unavailable',
      SESSION_TEXTS.library_unavailable(),
    ],
    [
      'cannot be reached for the exchange',
      {
        fetchImpl: stub => (url, init) =>
          new URL(String(url)).pathname === '/auth/v1/token' &&
          new URL(String(url)).searchParams.get('grant_type') === 'pkce'
            ? Promise.reject(new TypeError('fetch failed'))
            : stub.fetchImpl(url, init),
      },
      'library_unavailable',
      SESSION_TEXTS.library_unavailable(),
    ],
  ])
    it(`Scenario: Given the project ${what}, when the callback arrives with a code, then the page and the status say so with the email code’s text, offering to try again, and nothing is stored or recorded`, async t => {
      const stub = await startSupabaseAuthStub(t);
      const harness = await startWorkbench(t, {
        env: { ...stub.env, THREATLINT_PROFILE_WORKER: undefined },
        integrations: {
          sharedLibrary: {
            fetchImpl: failing.fetchImpl ? failing.fetchImpl(stub) : stub.fetchImpl,
          },
        },
      });
      failing.stub?.(stub);
      const started = await startSignIn({ harness, port: harness.workbench.server.address().port });
      const { callback } = await stub.browse(started.signIn.link, { user: OCTOCAT });
      assert.equal(callback.status, 200);
      assertGuarded(callback, what);
      assert.deepEqual(paragraphs(callback.body), [PAGES.refused, text]);
      const after = await status(harness);
      assert.equal(after.state, 'signed_out');
      assert.deepEqual(after.error, { code, message: text });
      assert.equal(after.confirm, undefined);
      const stored = path.join(harness.storage, SESSION_FILE);
      assert.equal(exists(stored) ? readJson(stored).githubSession : null, null);
      assert.equal(exists(path.join(harness.storage, PEOPLE_FILE)), false);
      assert.equal(stub.calls.filter(call => call.name === 'sync_me').length, 0);
    });
});

describe('Feature: the pages cannot run or show anything they were not written with', () => {
  it('Scenario: Given a GitHub account whose login and name are markup, when its sign-in comes back, then the page names it by its account number, and no markup of it reaches the page', async t => {
    const context = await githubWorkbench(t);
    const { stub } = context;
    const marked = {
      ...SOMEONE_ELSE,
      login: '<img src=x onerror=alert(1)>',
      name: '<img src=x onerror=alert(1)>',
    };
    const started = await startSignIn(context);
    const { callback } = await stub.browse(started.signIn.link, { user: marked });
    assert.equal(callback.status, 200);
    assertGuarded(callback, 'a markup login');
    assert.equal(callback.body.includes('<img'), false);
    assert.equal(callback.body.includes('onerror'), false);
    assert.deepEqual(paragraphs(callback.body), [
      PAGES.exchanged(`GitHub account ${SOMEONE_ELSE.githubId}`),
    ]);
  });

  it('Scenario: Given text with markup, when a page is made of it, then every character that could open markup is escaped and the page has no script or link', () => {
    const text = '<img src=x> & "quoted" \'single\'';
    const made = signInPage({ sign: 'done', heading: text, paragraphs: [text, '', null] });
    assert.equal(
      made.split(escapeHtml(text)).length,
      4,
      'the title, the heading and the paragraph',
    );
    assert.match(made, /<p>&lt;img src=x&gt; &amp; &quot;quoted&quot; &#39;single&#39;<\/p>/);
    assert.equal((made.match(/<p>/g) || []).length, 1, 'empty paragraphs are left out');
    assertInert(made, 'a page of markup');
    assert.throws(() => assertInert(`${made}<img src=x>`, 'markup'), /<img>/);
    assert.deepEqual(Object.keys(LOOKS).sort(), Object.keys(PAGES).sort(), 'every page has a look');
  });

  it('Scenario: Given the project takes longer than 35 seconds to exchange the code, when the callback waits, then it says the Workbench is finishing the sign-in, and the exchange carries on to the question', async t => {
    const context = await githubWorkbench(t);
    const { stub, harness, timers } = context;
    const started = await startSignIn(context);
    const authorize = await stub.authorize((await send(started.signIn.link)).location, {
      user: OCTOCAT,
    });
    const held = stub.hold('token:pkce');
    const answer = send(authorize.location);
    await until(() => stub.calls.some(call => call.name === 'token:pkce'), 'the exchange');
    await until(
      () => [...timers.armed].some(timer => timer.ms === FINISH_MS),
      'the callback’s wait',
    );
    assert.equal(FINISH_MS, 35_000);
    const finishing = (await status(harness)).signIn;
    assert.equal(finishing.finishing, true);
    timers.fire(FINISH_MS);
    const page202 = await answer;
    assert.equal(page202.status, 202);
    assertGuarded(page202, 'the finishing page');
    assert.deepEqual(paragraphs(page202.body), [
      'Threatlint is finishing your sign-in. Return to Threatlint.',
    ]);
    held.release();
    const asking = await until(async () => {
      const current = await status(harness);
      return current.state === 'confirming' ? current : null;
    }, 'the question');
    assert.equal(asking.confirm.login, OCTOCAT.login);
  });
});

describe('Feature: the routes ask the session nothing until every check has passed', () => {
  /**
   * The two routes alone on an Express app, over a stand-in team library that records what it is
   * asked: a profile worker never has a team library in a real Workbench, and the session checks a
   * nonce's shape itself, so only a stand-in shows the routes' own checks.
   */
  async function bareRoutes(t, { method = 'github' } = {}) {
    const express = require('express');
    const { registerGitHubSignInRoutes } = require('../lib/routes/github-sign-in.cjs');
    const asked = [];
    const authorize = 'https://abcdefghijklmnopqrst.supabase.co/auth/v1/authorize?provider=github';
    const shared = {
      method,
      takeStart: id => {
        asked.push(['takeStart', id]);
        return authorize;
      },
      takeAttempt: nonce => {
        asked.push(['takeAttempt', nonce]);
        return null;
      },
      completeGitHubSignIn: async () => assert.fail('no attempt was handed out'),
    };
    const app = express();
    const server = http.createServer(app);
    registerGitHubSignInRoutes(app, { server, shared, log: () => {} });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise(resolve => server.close(resolve)));
    return { asked, base: `http://127.0.0.1:${server.address().port}`, authorize };
  }

  it('Scenario: Given a web profile worker, even one handed a team library, when the routes are asked for, then they answer 404 and ask it nothing', async t => {
    const before = process.env.THREATLINT_PROFILE_WORKER;
    process.env.THREATLINT_PROFILE_WORKER = '1';
    t.after(() => {
      if (before === undefined) delete process.env.THREATLINT_PROFILE_WORKER;
      else process.env.THREATLINT_PROFILE_WORKER = before;
    });
    const { asked, base } = await bareRoutes(t);
    const id = 'A'.repeat(22);
    for (const route of [`/auth/github/start/${id}`, `/auth/github/callback/${id}`]) {
      const answer = await send(`${base}${route}`);
      assert.equal(answer.status, 404, route);
      assertGuarded(answer, route);
    }
    assert.deepEqual(asked, []);
  });

  it('Scenario: Given ids and nonces that are not 22 base64url characters, when they arrive, then each answers 404 without asking the session; a well-formed one is asked', async t => {
    const before = process.env.THREATLINT_PROFILE_WORKER;
    delete process.env.THREATLINT_PROFILE_WORKER;
    t.after(() => {
      if (before !== undefined) process.env.THREATLINT_PROFILE_WORKER = before;
    });
    const { asked, base, authorize } = await bareRoutes(t);
    const id = 'A'.repeat(22);
    for (const bad of [id.slice(1), `${id}A`, `${id.slice(1)}.`, `${id.slice(1)}%2B`])
      for (const route of ['start', 'callback']) {
        const answer = await send(`${base}/auth/github/${route}/${bad}`);
        assert.equal(answer.status, 404, `${route} ${bad}`);
        assertGuarded(answer, `${route} ${bad}`);
      }
    assert.deepEqual(asked, []);
    const started = await send(`${base}/auth/github/start/${id}`);
    assert.equal(started.status, 302);
    assert.equal(started.location, authorize);
    assert.equal((await send(`${base}/auth/github/callback/${id}?code=x`)).status, 404);
    assert.deepEqual(asked, [
      ['takeStart', id],
      ['takeAttempt', id],
    ]);
  });
});

describe('Feature: the desktop app’s opener and focus hook reach the sign-in through the team library', () => {
  // desktop/main.cjs hands openExternal and focus to the Workbench as integrations.sharedLibrary;
  // the team library (lib/shared-library/index.cjs) must pass both on to the session. Without them
  // every desktop sign-in would fall back to the page's copy-the-link panel, and the window would
  // never come forward for Continue.
  it('Scenario: Given the desktop app’s opener and focus hook, when a GitHub sign-in starts and the browser comes back, then the opener is asked once for exactly the start link, the status says it opened, and the window is brought forward once, when the question waits', async t => {
    const opened = [];
    const focused = [];
    let stub;
    const context = await githubWorkbench(t, {
      more: {
        openExternal: async link => {
          opened.push(link);
          return true;
        },
        focus: () => focused.push(stub.calls.filter(call => call.name === 'token:pkce').length),
      },
    });
    stub = context.stub;
    const started = await startSignIn(context);
    assert.deepEqual(opened, [started.signIn.link]);
    assert.equal(started.signIn.opened, true);
    assert.equal((await status(context.harness)).signIn.opened, true);
    assert.deepEqual(focused, [], 'nothing waits for the person yet');

    const { callback } = await stub.browse(started.signIn.link, { user: OCTOCAT });
    assert.equal(callback.status, 200);
    assert.deepEqual(focused, [1], 'brought forward once, after the code was exchanged');
    const asking = await status(context.harness);
    assert.equal(asking.state, 'confirming');
    assert.equal(asking.confirm.login, OCTOCAT.login);
    assert.deepEqual(opened, [started.signIn.link], 'the opener was asked only once');
  });

  for (const [what, openExternal] of [
    ['answers false', async () => false],
    [
      'fails',
      async () => {
        throw Object.assign(new Error('no browser'), { code: 'ENOENT' });
      },
    ],
  ])
    it(`Scenario: Given an opener that ${what}, when a GitHub sign-in starts, then the status says the browser did not open and still offers the start link, which works; and a sign-in that comes back refused brings no window forward`, async t => {
      const logs = capturedLogs(t);
      let focused = 0;
      const context = await githubWorkbench(t, {
        more: {
          openExternal,
          focus: () => {
            focused++;
          },
        },
      });
      const started = await startSignIn(context);
      assert.equal(started.signIn.opened, false);
      const { start, callback } = await context.stub.browse(started.signIn.link, {
        error: 'cancel',
      });
      assert.equal(start.status, 302, 'the offered link works');
      assert.equal(callback.status, 200);
      assert.equal(focused, 0, 'nothing waits for the person');
      const startId = started.signIn.link.split('/').at(-1);
      for (const line of logs) assert.equal(line.includes(startId), false, 'the link was logged');
    });
});

describe('Feature: the routes work where the Workbench guard and its launch secret would refuse', () => {
  it('Scenario: Given a Workbench with a launch secret, when the browser arrives cross-site and without the secret, then the start link and the callback answer, while every API step and a cross-site API request still need what they always did', async t => {
    const secret = crypto.randomBytes(32).toString('base64url');
    const context = await githubWorkbench(t, { launchSecret: secret });
    const { stub, harness, port } = context;
    const withSecret = { 'X-Threatlint-Launch': secret };

    const refused = await harness.api('/api/shared-library/sign-in', {});
    assert.equal(refused.status, 403);
    assert.equal(refused.body.code, 'launch_secret_required');
    const started = await startSignIn(context, withSecret);
    const crossSite = await send(`http://127.0.0.1:${port}/api/shared-library`, {
      headers: { 'Sec-Fetch-Site': 'cross-site', ...withSecret },
    });
    assert.equal(crossSite.status, 403, 'the guard refuses a cross-site API request');

    const { start, callback } = await stub.browse(started.signIn.link, { user: OCTOCAT });
    assert.equal(start.status, 302);
    assert.equal(callback.status, 200);
    assert.deepEqual(paragraphs(callback.body), [PAGES.exchanged('@octocat')]);

    const unconfirmed = await harness.api('/api/shared-library/sign-in/confirm', { accept: true });
    assert.equal(unconfirmed.status, 403, 'Continue needs the launch secret');
    const confirmed = await harness.api(
      '/api/shared-library/sign-in/confirm',
      { accept: true },
      withSecret,
    );
    assert.equal(confirmed.status, 200);
    assert.equal(confirmed.body.state, 'signed_in');
  });

  it('Scenario: Given a team library that signs in with an email code, when a GitHub sign-in is asked for, then it answers 409 wrong_method and the project is never called', async t => {
    const { stub, harness } = await githubWorkbench(t, {
      env: { THREATLINT_SUPABASE_SIGN_IN: 'email' },
    });
    const refused = await harness.api('/api/shared-library/sign-in', {});
    assert.equal(refused.status, 409);
    assert.deepEqual(refused.body, {
      error: 'This team library signs in with an email code.',
      code: 'wrong_method',
    });
    assert.deepEqual(stub.calls, []);
  });
});
