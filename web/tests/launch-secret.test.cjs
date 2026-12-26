'use strict';

/**
 * The per-launch secret (lib/launch-secret.cjs; plan control C7), through listening Workbenches: the
 * desktop's (createWorkbench({ launchSecret })), `npm start`'s (enableLaunchTokens()), a Workbench
 * without either (every test Workbench, unchanged) and a profile worker (its worker token only).
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const os = require('node:os');
const { startWorkbench } = require('./helpers/workbench.cjs');
const {
  createLaunchGuard,
  announceLaunchLinks,
  stopOnSignals,
  sameValue,
  launchProof,
  MAX_UNUSED_TOKENS,
  TOKEN_LIFETIME_MS,
} = require('../lib/launch-secret.cjs');

const SECRET = crypto.randomBytes(32).toString('base64url');
const REQUIRED = {
  error: 'This Workbench needs its launch link.',
  code: 'launch_secret_required',
};
const USED = {
  error: 'This launch link was already used or has expired.',
  code: 'launch_token_used',
};
const LINK = /^http:\/\/127\.0\.0\.1:(\d+)\/#launch=([A-Za-z0-9_-]{43})$/;

/**
 * One raw request with exactly this path and these headers (fetch would fold //, dot segments and
 * case). Host is the Workbench's own unless headers name another. Answers { status, headers, body }.
 */
function raw(base, method, route, headers = {}, body) {
  const { host, port } = new URL(base);
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: '127.0.0.1', port, method, path: route, headers: { Host: host, ...headers } },
      response => {
        const chunks = [];
        response.on('data', chunk => chunks.push(chunk));
        response.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const json = /\bjson\b/.test(response.headers['content-type'] || '');
          resolve({
            status: response.statusCode,
            headers: response.headers,
            body: json && text ? JSON.parse(text) : text,
          });
        });
      },
    );
    req.once('error', reject);
    if (body !== undefined) {
      req.setHeader('Content-Type', 'application/json');
      req.end(JSON.stringify(body));
    } else req.end();
  });
}

/** A WebSocket upgrade of `route` with these headers: the status the server answers (101 or 403). */
function upgrade(base, route = '/', headers = {}) {
  const { host, port } = new URL(base);
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: route,
      headers: {
        Host: host,
        Origin: base,
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
        'Sec-WebSocket-Version': '13',
        ...headers,
      },
    });
    req.once('upgrade', (response, socket) => {
      socket.destroy();
      resolve(response.statusCode);
    });
    req.once('response', response => {
      response.resume();
      resolve(response.statusCode);
    });
    req.once('error', reject);
    req.end();
  });
}

/** A Workbench of the desktop: created with a launch secret. */
const desktop = t => startWorkbench(t, { launchSecret: SECRET });

/** A Workbench of `npm start`: one-time launch tokens enabled. */
async function npmStart(t) {
  const harness = await startWorkbench(t);
  const tokens = harness.workbench.enableLaunchTokens();
  return { harness, tokens };
}

/** Exchanges a launch link's token for the secret, as the page does. */
async function exchange(base, link) {
  const [, , token] = LINK.exec(link);
  return raw(base, 'POST', '/api/launch', { 'X-Threatlint-Launch-Token': token });
}

describe('Feature: with a launch secret, the Workbench answers only requests that carry it', () => {
  const refused = [
    ['GET', '/api/shared-library'],
    ['GET', '/API/shared-library'],
    ['POST', '/Api/shared-library/consent', { shareExisting: true }],
    ['POST', '/Api/shared-library/sign-in', {}],
    ['POST', '/Api/shared-library/organizations/open', { organization: 'org_acme' }],
    ['GET', '/api/Library/reports'],
    ['GET', '/api'],
    ['GET', '/internal/activity'],
    ['POST', '/', {}],
    ['POST', '/no-such-page', {}],
    ['PUT', '/app.js', {}],
    // The router's and the URL parser's other readings of an API path.
    ['GET', '/%61pi/shared-library'],
    ['GET', '//api/shared-library'],
    ['GET', '/vendor/../api/shared-library'],
    ['GET', '/api/'],
    ['HEAD', '/api/shared-library'],
  ];
  for (const [method, route, body] of refused) {
    it(`Scenario: Given no secret, when ${method} ${route} is requested, then it is refused 403 launch_secret_required`, async t => {
      const { base } = await desktop(t);
      const answer = await raw(base, method, route, {}, body);
      assert.equal(answer.status, 403);
      if (method !== 'HEAD') assert.deepEqual(answer.body, REQUIRED);
      assert.equal(answer.headers['cache-control'], 'no-store');
      assert.equal(answer.headers['x-content-type-options'], 'nosniff');
    });
  }

  it('Scenario: Given an absolute-form request line naming an API path, when it carries no secret, then it is refused', async t => {
    const { base } = await desktop(t);
    const answer = await raw(base, 'GET', `${base}/api/shared-library`);
    assert.equal(answer.status, 403);
    assert.deepEqual(answer.body, REQUIRED);
  });

  it('Scenario: Given the secret as the header, the cookie or ?launch= on a GET, when the status is read, then it answers 200', async t => {
    const { base } = await desktop(t);
    for (const [label, route, headers] of [
      ['header', '/api/shared-library', { 'X-Threatlint-Launch': SECRET }],
      ['cookie', '/api/shared-library', { Cookie: `threatlint_launch=${SECRET}` }],
      [
        'a tossed cookie before it',
        '/api/shared-library',
        { Cookie: `threatlint_launch=forged; threatlint_launch=${SECRET}` },
      ],
      ['query', `/api/shared-library?launch=${SECRET}`, {}],
    ]) {
      const answer = await raw(base, 'GET', route, headers);
      assert.equal(answer.status, 200, label);
      assert.equal(answer.body.state, 'off', label);
      assert.equal(answer.headers['cache-control'], 'no-store', label);
    }
  });

  it('Scenario: Given a wrong, empty, longer or differently cased secret, when it is presented, then the request is refused', async t => {
    const { base } = await desktop(t);
    for (const value of [
      crypto.randomBytes(32).toString('base64url'),
      SECRET.slice(0, -1),
      `${SECRET}x`,
      SECRET.toUpperCase() === SECRET ? SECRET.toLowerCase() : SECRET.toUpperCase(),
      'x'.repeat(10_000),
    ]) {
      for (const headers of [
        { 'X-Threatlint-Launch': value },
        { Cookie: `threatlint_launch=${value}` },
      ]) {
        const answer = await raw(base, 'GET', '/api/shared-library', headers);
        assert.equal(answer.status, 403, JSON.stringify(headers).slice(0, 80));
      }
    }
  });

  it('Scenario: Given a POST with the secret only as ?launch=, when it is sent, then it is refused; with the header it reaches the route', async t => {
    const { base } = await desktop(t);
    const queried = await raw(base, 'POST', `/api/shared-library/dismiss?launch=${SECRET}`, {}, {});
    assert.equal(queried.status, 403);
    assert.deepEqual(queried.body, REQUIRED);
    const headed = await raw(
      base,
      'POST',
      '/api/shared-library/dismiss',
      { 'X-Threatlint-Launch': SECRET },
      {},
    );
    // No team library is configured: the route itself answers.
    assert.equal(headed.status, 409);
    assert.equal(headed.body.code, 'shared_library_off');
  });

  it('Scenario: Given the secret, when a mixed-case API path is requested, then routing is case-sensitive and it answers 404', async t => {
    const { base } = await desktop(t);
    const headers = { 'X-Threatlint-Launch': SECRET };
    assert.equal((await raw(base, 'GET', '/API/shared-library', headers)).status, 404);
    assert.equal((await raw(base, 'GET', '/api/Shared-Library', headers)).status, 404);
    assert.equal((await raw(base, 'GET', '/api/shared-library', headers)).status, 200);
    // /internal/* answers only a profile worker.
    assert.equal((await raw(base, 'GET', '/internal/activity', headers)).status, 404);
  });

  it('Scenario: Given the page shell, its scripts and vendor files, when they are read without the secret, then they are served', async t => {
    const { base } = await desktop(t);
    for (const [method, route] of [
      ['GET', '/'],
      ['HEAD', '/'],
      ['GET', '/app.js'],
      ['GET', '/launch-secret.js'],
      ['GET', '/vendor/marked.js'],
      ['GET', '/api-explorer.html'],
      ['GET', '/settings'],
    ]) {
      const answer = await raw(base, method, route);
      assert.equal(answer.status, 200, `${method} ${route}`);
      assert.equal(answer.headers['cache-control'], 'no-cache', `${method} ${route}`);
    }
  });

  it('Scenario: Given WebSocket upgrades, when they carry no, a wrong or the right secret, then only the right one switches', async t => {
    const { base } = await desktop(t);
    assert.equal(await upgrade(base), 403);
    assert.equal(await upgrade(base, '/', { Cookie: 'threatlint_launch=forged' }), 403);
    assert.equal(await upgrade(base, '/?launch=forged'), 403);
    assert.equal(await upgrade(base, '/', { Cookie: `threatlint_launch=${SECRET}` }), 101);
    assert.equal(await upgrade(base, `/?launch=${SECRET}`), 101);
    assert.equal(await upgrade(base, '/', { 'X-Threatlint-Launch': SECRET }), 101);
    // The loopback guard still comes first.
    const crossSite = { Cookie: `threatlint_launch=${SECRET}`, 'Sec-Fetch-Site': 'cross-site' };
    assert.equal(await upgrade(base, '/', crossSite), 403);
  });

  it('Scenario: Given a cross-site GET of any page with a fragment, when it arrives, then the loopback guard answers 403 JSON and no page is served', async t => {
    const { base } = await desktop(t);
    const answer = await raw(base, 'GET', '/anything', { 'Sec-Fetch-Site': 'cross-site' });
    assert.equal(answer.status, 403);
    assert.deepEqual(answer.body, { error: 'Only same-origin loopback requests are accepted' });
  });

  it('Scenario: Given the desktop secret and no one-time tokens, when POST /api/launch carries a token or /api/launch/link a proof, then it is not exempt', async t => {
    const { base } = await desktop(t);
    const value = crypto.randomBytes(32).toString('base64url');
    const proof = launchProof({ secret: SECRET, port: new URL(base).port }, value);
    for (const [route, headers] of [
      ['/api/launch', { 'X-Threatlint-Launch-Token': value }],
      ['/api/launch/link', { 'X-Threatlint-Launch-Proof': `${value}.${proof}` }],
    ]) {
      const answer = await raw(base, 'POST', route, headers);
      assert.equal(answer.status, 403, route);
      assert.deepEqual(answer.body, REQUIRED, route);
    }
  });
});

describe('Feature: npm start exchanges one-time launch links for the secret', () => {
  it('Scenario: Given a launch link, when its token is exchanged twice, then the first answers the secret and the second 403 launch_token_used', async t => {
    const { harness, tokens } = await npmStart(t);
    const link = tokens.link();
    const [, port] = LINK.exec(link);
    assert.equal(Number(port), harness.workbench.server.address().port);
    const first = await exchange(harness.base, link);
    assert.equal(first.status, 200);
    assert.match(first.body.secret, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(first.headers['cache-control'], 'no-store');
    const second = await exchange(harness.base, link);
    assert.equal(second.status, 403);
    assert.deepEqual(second.body, USED);
    const status = await raw(harness.base, 'GET', '/api/shared-library', {
      'X-Threatlint-Launch': first.body.secret,
    });
    assert.equal(status.status, 200);
  });

  it('Scenario: Given an unknown, empty or missing token, when it is sent, then nothing is exchanged', async t => {
    const { harness } = await npmStart(t);
    const unknown = await raw(harness.base, 'POST', '/api/launch', {
      'X-Threatlint-Launch-Token': crypto.randomBytes(32).toString('base64url'),
    });
    assert.equal(unknown.status, 403);
    assert.deepEqual(unknown.body, USED);
    const missing = await raw(harness.base, 'POST', '/api/launch');
    assert.equal(missing.status, 403);
    assert.deepEqual(missing.body, REQUIRED);
  });

  it('Scenario: Given a token on another spelling of the route, when it is sent, then it is not exempt', async t => {
    const { harness, tokens } = await npmStart(t);
    const [, , token] = LINK.exec(tokens.link());
    for (const route of ['/API/launch', '/api/launch/', '//api/launch', '/api/launch/link']) {
      const answer = await raw(harness.base, 'POST', route, { 'X-Threatlint-Launch-Token': token });
      assert.equal(answer.status, 403, route);
      assert.deepEqual(answer.body, REQUIRED, route);
    }
    // The token was never used: it still works once.
    assert.equal((await exchange(harness.base, `${harness.base}/#launch=${token}`)).status, 200);
  });

  it(`Scenario: Given ${MAX_UNUSED_TOKENS + 1} links issued and none used, when they are exchanged, then the oldest is gone and the others work`, async t => {
    const { harness, tokens } = await npmStart(t);
    const links = Array.from({ length: MAX_UNUSED_TOKENS + 1 }, () => tokens.link());
    assert.equal((await exchange(harness.base, links[0])).status, 403);
    for (const link of links.slice(1))
      assert.equal((await exchange(harness.base, link)).status, 200);
  });

  it('Scenario: Given a tab with the secret, when it asks for a launch link, then it gets a new working one; without the secret it is refused', async t => {
    const { harness, tokens } = await npmStart(t);
    const { secret } = (await exchange(harness.base, tokens.link())).body;
    const refused = await raw(harness.base, 'POST', '/api/launch/link', {}, {});
    assert.equal(refused.status, 403);
    assert.deepEqual(refused.body, REQUIRED);
    const copied = await raw(
      harness.base,
      'POST',
      '/api/launch/link',
      { 'X-Threatlint-Launch': secret },
      {},
    );
    assert.equal(copied.status, 200);
    assert.match(copied.body.link, LINK);
    const second = await exchange(harness.base, copied.body.link);
    assert.equal(second.body.secret, secret);
  });

  it('Scenario: Given a proof of the secret instead of the secret, when it is sent, then it gets a launch link on the port it was made for, and opens nothing else', async t => {
    const { harness, tokens } = await npmStart(t);
    const { secret } = (await exchange(harness.base, tokens.link())).body;
    const { port } = harness.workbench.server.address();
    const challenge = crypto.randomBytes(32).toString('base64url');
    const proof = access => `${challenge}.${launchProof({ secret, port, ...access }, challenge)}`;
    const send = (value, method = 'POST', route = '/api/launch/link') =>
      raw(harness.base, method, route, { 'X-Threatlint-Launch-Proof': value });
    const answer = await send(proof());
    assert.equal(answer.status, 200);
    assert.equal((await exchange(harness.base, answer.body.link)).body.secret, secret);
    for (const [label, ...request] of [
      ['another port', proof({ port: port + 1 })],
      ['another secret', proof({ secret: SECRET })],
      ['another challenge', proof().replace(challenge, SECRET)],
      ['no challenge', proof().replace(challenge, '')],
      ['no proof', challenge],
      ['more after the proof', `${proof()}.x`],
      ['another spelling of the route', proof(), 'POST', '/api/launch/link/'],
      ['another method', proof(), 'GET'],
      ['another route', proof(), 'POST', '/api/shared-library/dismiss'],
    ]) {
      const refused = await send(...request);
      assert.equal(refused.status, 403, label);
      assert.deepEqual(refused.body, REQUIRED, label);
    }
  });

  it('Scenario: Given the secret from a launch link, when the WebSocket connects with ?launch=, then it switches; without it, it is refused', async t => {
    const { harness, tokens } = await npmStart(t);
    const { secret } = (await exchange(harness.base, tokens.link())).body;
    assert.equal(await upgrade(harness.base, '/'), 403);
    assert.equal(await upgrade(harness.base, `/?launch=${secret}`), 101);
  });

  it('Scenario: Given npm start after listen, when the secret and port files are read, then they are mode 0600, name this launch, let a script in, and are gone after close', async t => {
    const { harness, tokens } = await npmStart(t);
    const file = path.join(harness.storage, 'launch-secret');
    const portFile = path.join(harness.storage, 'launch-port');
    const saved = fs.readFileSync(file, 'utf8');
    if (process.platform !== 'win32')
      for (const written of [file, portFile])
        assert.equal(fs.statSync(written).mode & 0o777, 0o600, written);
    assert.equal(
      fs.readFileSync(portFile, 'utf8'),
      String(harness.workbench.server.address().port),
    );
    assert.equal((await exchange(harness.base, tokens.link())).body.secret, saved);
    // As docs/dashboards.md shows: curl -H "X-Threatlint-Launch: $(cat …/launch-secret)".
    const scripted = await raw(harness.base, 'GET', '/api/metrics/sources', {
      'X-Threatlint-Launch': saved,
    });
    assert.equal(scripted.status, 200);
    assert.deepEqual(
      fs.readdirSync(harness.storage).filter(name => name.startsWith('launch-')),
      ['launch-port', 'launch-secret'],
      'no temporary file is left beside them',
    );
    await harness.workbench.close();
    assert.equal(fs.existsSync(file), false);
    assert.equal(fs.existsSync(portFile), false);
  });

  it("Scenario: Given another start's secret and port files in the same store, when this Workbench closes, then those files are kept", async t => {
    const { harness } = await npmStart(t);
    const file = path.join(harness.storage, 'launch-secret');
    const portFile = path.join(harness.storage, 'launch-port');
    const other = crypto.randomBytes(32).toString('base64url');
    const otherPort = String(harness.workbench.server.address().port + 1);
    fs.writeFileSync(file, other);
    fs.writeFileSync(portFile, otherPort);
    await harness.workbench.close();
    assert.equal(fs.readFileSync(file, 'utf8'), other);
    assert.equal(fs.readFileSync(portFile, 'utf8'), otherPort);
  });

  it('Scenario: Given the guard writes the launch files, when it does, then the port is in place before the secret, so a reader that finds the secret finds its port', t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-launch-order-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const guard = createLaunchGuard();
    guard.enableTokens();
    const renamed = [];
    const rename = fs.renameSync;
    t.mock.method(fs, 'renameSync', (from, to) => {
      renamed.push(path.basename(to));
      return rename(from, to);
    });
    guard.writeSecretFile(directory, { port: 3001 });
    assert.deepEqual(renamed, ['launch-port', 'launch-secret']);
    // Without a usable port only the secret is written; each guard then removes only what it wrote.
    renamed.length = 0;
    const other = createLaunchGuard();
    other.enableTokens();
    for (const port of [undefined, 0, 65536, 3.5, '3001'])
      other.writeSecretFile(directory, { port });
    assert.deepEqual([...new Set(renamed)], ['launch-secret']);
    assert.equal(fs.readFileSync(path.join(directory, 'launch-port'), 'utf8'), '3001');
    guard.removeSecretFile(directory);
    assert.deepEqual(
      fs.readdirSync(directory),
      ['launch-secret'],
      "the other guard's secret stays",
    );
    other.removeSecretFile(directory);
    assert.deepEqual(fs.readdirSync(directory), []);
  });

  it('Scenario: Given npm start with a secret and links issued, when a child process starts with the environment, then no launch value reaches it', async t => {
    // The host may already have names like this (macOS runners do), so only new ones count.
    const namesBefore = new Set(Object.keys(process.env));
    const { harness, tokens } = await npmStart(t);
    const link = tokens.link();
    const [, , token] = LINK.exec(link);
    const { secret } = (await exchange(harness.base, tokens.link())).body;
    for (const [name, value] of Object.entries(process.env)) {
      assert.equal(value.includes(secret), false, name);
      assert.equal(value.includes(token), false, name);
    }
    assert.deepEqual(
      Object.keys(process.env).filter(name => !namesBefore.has(name) && /launch/i.test(name)),
      [],
    );
    // Every tool the Workbench starts copies process.env (python-cli.cjs, report-writer.cjs, …).
    const child = spawnSync(
      process.execPath,
      ['-e', 'process.stdout.write(JSON.stringify(process.env))'],
      { env: process.env, encoding: 'utf8' },
    );
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.stdout.includes(secret), false);
    assert.equal(child.stdout.includes(token), false);
  });
});

describe('Feature: without a launch secret nothing changes', () => {
  it('Scenario: Given a Workbench created without one, when API, POST and upgrade requests carry nothing, then they are answered as before and /api/launch is unknown', async t => {
    const harness = await startWorkbench(t);
    assert.equal((await raw(harness.base, 'GET', '/api/shared-library')).status, 200);
    const dismissed = await raw(harness.base, 'POST', '/api/shared-library/dismiss', {}, {});
    assert.equal(dismissed.status, 409);
    assert.equal(await upgrade(harness.base), 101);
    const launch = await raw(harness.base, 'POST', '/api/launch', {
      'X-Threatlint-Launch-Token': crypto.randomBytes(32).toString('base64url'),
    });
    assert.equal(launch.status, 404);
    assert.equal((await raw(harness.base, 'POST', '/api/launch/link', {}, {})).status, 404);
    assert.equal(fs.existsSync(path.join(harness.storage, 'launch-secret')), false);
  });

  it('Scenario: Given a profile worker, when requests carry the worker token and no launch value, then the worker-token rule alone decides', async t => {
    const token = crypto.randomBytes(32).toString('hex');
    const harness = await startWorkbench(t, {
      env: { THREATLINT_PROFILE_WORKER: '1', THREATLINT_WORKER_TOKEN: token },
    });
    const worker = { 'X-Threatlint-Worker': token };
    assert.equal((await raw(harness.base, 'GET', '/internal/activity', worker)).status, 200);
    assert.equal((await raw(harness.base, 'GET', '/api/shared-library', worker)).status, 200);
    assert.equal(await upgrade(harness.base, '/', worker), 101);
    const anonymous = await raw(harness.base, 'GET', '/api/shared-library');
    assert.equal(anonymous.status, 403);
    assert.deepEqual(anonymous.body, { error: 'Only same-origin loopback requests are accepted' });
  });
});

describe('Feature: the launch guard and the terminal links', () => {
  it('Scenario: Given createLaunchGuard, when it is given a secret that is not 32 base64url bytes, then it throws', () => {
    for (const secret of ['', 'short', 42, `${SECRET}=`]) {
      assert.throws(() => createLaunchGuard({ secret }), TypeError, String(secret));
    }
    assert.equal(createLaunchGuard().active, false);
    assert.equal(createLaunchGuard({ secret: SECRET }).active, true);
  });

  it('Scenario: Given a secret compare, when it runs, then crypto.timingSafeEqual decides it', t => {
    const spy = t.mock.method(crypto, 'timingSafeEqual');
    assert.equal(sameValue(SECRET, SECRET), true);
    assert.equal(sameValue('x', SECRET), false);
    assert.equal(spy.mock.callCount(), 2);
    assert.equal(sameValue('', SECRET), false);
    assert.equal(sameValue(undefined, SECRET), false);
  });

  it('Scenario: Given npm start in a terminal, when Enter is pressed, then a new one-time link is printed each time; piped, one link and no prompt', () => {
    const { EventEmitter } = require('node:events');
    let issued = 0;
    const link = () => `http://127.0.0.1:3000/#launch=token-${++issued}`;
    const lines = [];
    const say = line => lines.push(line);
    const terminal = Object.assign(new EventEmitter(), {
      isTTY: true,
      setEncoding() {},
      resume() {},
      pause() {
        this.paused = true;
      },
    });
    const stop = announceLaunchLinks({ link, input: terminal, say });
    assert.deepEqual(lines, [
      'Threatlint Workbench: http://127.0.0.1:3000/#launch=token-1',
      'Press Enter here for a new launch link.',
    ]);
    terminal.emit('data', '\n');
    terminal.emit('data', 'typed text without a line end');
    terminal.emit('data', '\r\n');
    assert.deepEqual(lines.slice(2), [
      'Threatlint Workbench: http://127.0.0.1:3000/#launch=token-2',
      'Threatlint Workbench: http://127.0.0.1:3000/#launch=token-3',
    ]);
    stop();
    assert.equal(terminal.listenerCount('data'), 0);
    assert.equal(terminal.paused, true);
    terminal.emit('data', '\n');
    assert.equal(lines.length, 4);

    const piped = Object.assign(new EventEmitter(), { isTTY: false });
    const pipedLines = [];
    announceLaunchLinks({ link, input: piped, say: line => pipedLines.push(line) });
    // Enter cannot reach it, so it says what can instead of offering Enter.
    assert.deepEqual(pipedLines, [
      'Threatlint Workbench: http://127.0.0.1:3000/#launch=token-4',
      'For a new launch link, start Threatlint again, or choose Copy launch link in an open Threatlint tab.',
    ]);
    assert.equal(piped.listenerCount('data'), 0);
  });

  it(`Scenario: Given one-time launch links, when ${TOKEN_LIFETIME_MS / 60_000} minutes pass unused, then they no longer work and no longer count as waiting; a newer one still works`, () => {
    let clock = 1_000;
    const guard = createLaunchGuard({ now: () => clock });
    guard.enableTokens();
    const early = guard.issueToken();
    const kept = guard.issueToken();
    clock += TOKEN_LIFETIME_MS - 1;
    const late = guard.issueToken();
    assert.ok(guard.redeemToken(kept), 'just inside the time it still works');
    clock += 1;
    assert.equal(guard.redeemToken(early), null, 'expired');
    // The expired one is gone, so MAX_UNUSED_TOKENS - 1 newer links all stay usable beside `late`.
    const newer = Array.from({ length: MAX_UNUSED_TOKENS - 1 }, () => guard.issueToken());
    for (const token of [late, ...newer]) assert.ok(guard.redeemToken(token));
    // An expired link is dropped, so even a clock read that went back would not revive it.
    clock = 0;
    assert.equal(guard.redeemToken(early), null);
  });

  it('Scenario: Given npm start, when Ctrl-C, a kill, or a closed terminal window (SIGHUP) arrives, then stop runs once for each, and on Windows Ctrl-Break too', () => {
    const { EventEmitter } = require('node:events');
    for (const [platform, expected] of [
      ['darwin', ['SIGINT', 'SIGTERM', 'SIGHUP']],
      ['linux', ['SIGINT', 'SIGTERM', 'SIGHUP']],
      ['win32', ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK']],
    ]) {
      const target = new EventEmitter();
      const stopped = [];
      const signals = stopOnSignals(signal => stopped.push(signal ?? 'stop'), {
        target,
        platform,
      });
      assert.deepEqual(signals, expected, platform);
      for (const signal of expected) {
        assert.equal(target.listenerCount(signal), 1, `${platform} ${signal}`);
        target.emit(signal, signal);
        assert.equal(target.listenerCount(signal), 0, `${platform} ${signal} is heard once`);
      }
      assert.deepEqual(stopped, expected, platform);
    }
    // server.js's npm start block stops on exactly these.
    const server = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
    const main = server.slice(server.indexOf('if (require.main === module)'));
    assert.match(main, /\n {2}stopOnSignals\(stop\);\n/);
    assert.doesNotMatch(main, /process\.once\('SIG/);
  });

  it(
    'Scenario: Given a process that wrote the launch secret file, when its terminal window closes (SIGHUP), then the file is removed before it exits',
    {
      skip:
        process.platform === 'win32' &&
        'Windows has no SIGHUP to send: a closed console reaches Node as one, which only a real console can show',
    },
    async t => {
      const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-launch-hup-'));
      t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
      // The npm start block's shape: the guard writes the file, and stop removes it and exits.
      const program = [
        `const { createLaunchGuard, stopOnSignals } = require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'launch-secret.cjs'))});`,
        'const directory = process.argv[1];',
        'const guard = createLaunchGuard();',
        'guard.enableTokens();',
        'guard.writeSecretFile(directory);',
        'stopOnSignals(() => { guard.removeSecretFile(directory); process.exit(0); });',
        "process.stdout.write('ready\\n');",
        'setInterval(() => {}, 1000);',
      ].join('\n');
      const child = spawn(process.execPath, ['-e', program, directory], {
        stdio: ['ignore', 'pipe', 'inherit'],
      });
      t.after(() => child.exitCode === null && child.kill('SIGKILL'));
      await new Promise((resolve, reject) => {
        child.stdout.on('data', chunk => String(chunk).includes('ready') && resolve());
        child.once('exit', code => reject(new Error(`exited early (${code})`)));
      });
      const file = path.join(directory, 'launch-secret');
      assert.equal(fs.existsSync(file), true);
      const exited = new Promise(resolve =>
        child.once('exit', (code, signal) => resolve({ code, signal })),
      );
      child.kill('SIGHUP');
      assert.deepEqual(await exited, { code: 0, signal: null });
      assert.equal(fs.existsSync(file), false);
    },
  );
});
