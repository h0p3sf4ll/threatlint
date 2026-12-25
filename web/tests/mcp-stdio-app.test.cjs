'use strict';

/**
 * Feature: the stdio MCP server passes its calls to the app that runs for the same user
 * (lib/mcp-access.cjs, lib/mcp-app-client.cjs, lib/mcp-stdio.cjs, scripts/mcp.cjs). The app is a whole
 * listening Workbench, with the 0004 project in memory where an organization is open. One scenario runs
 * the real script; the others run its parts here. Everything stays on the loopback interface.
 */
const { describe, it } = require('node:test');
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const {
  StdioClientTransport,
  getDefaultEnvironment,
} = require('@modelcontextprotocol/sdk/client/stdio.js');
const { WebSocket } = require('ws');
const { startWorkbench, offlineIntegrations } = require('./helpers/workbench.cjs');
const { computer, OCTOCAT } = require('./helpers/organizations-computer.cjs');
const { callStdio, stdio, toolOver } = require('./helpers/mcp-call.cjs');
const { until } = require('./helpers/wait.cjs');
const { SCOPE_UNKNOWN } = require('../lib/desktop-access.cjs');
const {
  createMcpAccess,
  proofOf,
  readFolders,
  APP_FILE,
  FOLDERS_FILE,
} = require('../lib/mcp-access.cjs');
const { callApp, findPlace, listedFolder } = require('../lib/mcp-app-client.cjs');
const { localServer: ownServer } = require('../lib/mcp-stdio.cjs');
const { viewerText } = require('../lib/permissions.cjs');
const { secretFolder } = require('../lib/private-folder.cjs');
const { profileEnvironment, withEnvironment } = require('./helpers/fs-env.cjs');

const LAUNCH = crypto.randomBytes(32).toString('base64url');
const SECRET = crypto.randomBytes(32).toString('base64url');
const SENTENCE = 'Open Threatlint to work in Acme, or choose Work without an organization.';
const INITIALIZED = 'notifications/initialized';
const LIST = {
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/call',
  params: { name: 'list_workspaces', arguments: {} },
};
const textOf = answer => answer.result.content[0].text;
const modeOf = file => fs.statSync(file).mode & 0o777;

function folder(t) {
  const made = fs.realpathSync.native(
    fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-mcp-app-')),
  );
  t.after(() => fs.rmSync(made, { recursive: true, force: true }));
  return made;
}

/** An app as the desktop starts it, with its MCP files written. */
async function app(t) {
  const harness = await startWorkbench(t, { launchSecret: LAUNCH });
  const stop = harness.workbench.enableStdioMcp();
  const saved = name => fs.readFileSync(path.join(harness.storage, name), 'utf8');
  return { harness, stop, secret: saved('mcp-secret'), port: Number(saved('mcp-port')) };
}

/** One raw request with exactly this path. Answers { status, body }. */
function raw(port, method, route, headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, method, path: route, headers, agent: false },
      res => {
        let text = '';
        res.on('data', chunk => (text += chunk));
        res.on('end', () => resolve({ status: res.statusCode, body: text }));
      },
    );
    req.once('error', reject);
    req.end(body && JSON.stringify(body));
  });
}
const calling = secret => ({
  'Content-Type': 'application/json',
  Accept: 'application/json, text/event-stream',
  'X-Threatlint-Mcp': secret,
});

/** Another program on a port of its own: { seen, port }. It records all that it is sent. */
async function listener(t, answer) {
  const seen = [];
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    seen.push({ method: req.method, headers: req.headers });
    answer(req, res);
  });
  server.on('connection', socket => sockets.add(socket));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    for (const socket of sockets) socket.destroy();
    return new Promise(resolve => server.close(resolve));
  });
  return { seen, port: server.address().port };
}

/** The two files of an app on port. */
function writeAccess(storage, port, secret = SECRET) {
  fs.mkdirSync(storage, { recursive: true });
  fs.writeFileSync(path.join(storage, 'mcp-secret'), secret, { mode: 0o600 });
  fs.writeFileSync(path.join(storage, 'mcp-port'), String(port), { mode: 0o600 });
}

/** One on the port that a crashed app left in its files. */
async function stranger(t, storage, answer) {
  const { seen, port } = await listener(t, answer);
  writeAccess(storage, port);
  return { seen, port };
}

/** What a program that holds the secret answers to the challenge in req, on the port that req came to. */
function proofFor(req, secret = SECRET) {
  const access = { secret, port: req.socket.localPort };
  return JSON.stringify({ proof: proofOf(access, req.headers['x-threatlint-mcp-challenge']) });
}
/** The answer of a stranger that holds the secret and proves it. */
const proving = (req, res) => res.end(proofFor(req));

/** A sign-in file that says that Acme is open. */
function acmeOpen(storage, change = {}) {
  const org = { id: 'org_acme', name: 'Acme', role: 'analyst', accepted: true };
  fs.mkdirSync(storage, { recursive: true });
  fs.writeFileSync(
    path.join(storage, 'shared-library.json'),
    JSON.stringify({
      project: 'project.example.test',
      githubSession: { githubId: '583231', schema: '0004' },
      organizations: { 'project.example.test|583231': { active: org.id, entries: [org] } },
      ...change,
    }),
    { mode: 0o600 },
  );
}

/** A port on which nobody listens. */
async function freePort() {
  const server = net.createServer().listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  const { port } = server.address();
  await new Promise(resolve => server.close(resolve));
  return port;
}

function localServer() {
  const got = [];
  let made = 0;
  const openLocal = async answer => {
    made++;
    return {
      pass: async message => {
        got.push(message.method);
        if (message.id !== undefined) await answer({ jsonrpc: '2.0', id: message.id, result: {} });
      },
      isCurrent: () => true,
      close: async () => got.push('closed'),
    };
  };
  return { got, openLocal, made: () => made };
}

describe('Feature: the secret of the stdio MCP server opens /api/mcp and nothing else', () => {
  it('Scenario: Given a running app, when a call carries the secret, then POST /api/mcp answers it, and every other path, spelling, method and way to present it is refused', async t => {
    const { harness, port, secret } = await app(t);
    assert.notEqual(secret, LAUNCH);
    const called = await raw(port, 'POST', '/api/mcp', calling(secret), LIST);
    assert.equal(called.status, 200);
    assert.equal(textOf(JSON.parse(called.body)), '[]');
    const others = [
      ['GET', '/api/access'],
      ['GET', '/api/shared-library'],
      ['POST', '/api/launch/link'],
      ['POST', '/api/mcp/'],
      ['POST', '/api/mcp/../access'],
      ['POST', '/API/mcp'],
      ['POST', '//api/mcp'],
      ['POST', '/api/mcp?x=1'],
      ['POST', '/api/%6dcp'],
      ['DELETE', '/api/mcp'],
      ['GET', '/api/mcp'],
      ['GET', `/api/access?launch=${secret}`],
    ];
    for (const [method, route] of others)
      assert.equal(
        (await raw(port, method, route, calling(secret))).status,
        403,
        `${method} ${route}`,
      );
    for (const headers of [
      { ...calling(''), 'X-Threatlint-Launch': secret },
      { ...calling(''), Cookie: `threatlint_launch=${secret}` },
      calling(`${secret}x`),
      calling(SECRET),
      {},
    ])
      assert.equal((await raw(port, 'POST', '/api/mcp', headers, LIST)).status, 403);
    const cross = { ...calling(secret), Origin: 'https://example.test' };
    assert.equal((await raw(port, 'POST', '/api/mcp', cross, LIST)).status, 403);
    const headers = { ...calling(secret), 'X-Threatlint-Mcp-Challenge': SECRET };
    const socket = new WebSocket(`ws://127.0.0.1:${port}/api/mcp`, { headers });
    await new Promise((resolve, reject) => {
      socket.once('error', resolve);
      socket.once('open', () => reject(new Error('the socket opened')));
    });
    // Every route behind the launch secret, as the Workbench registered them.
    const verbs = ['get', 'post', 'put', 'patch', 'delete'];
    const routes = harness.workbench.app.router.stack
      .flatMap(({ route }) => [route?.path].flat().map(named => [named, route?.methods]))
      .filter(([named]) => typeof named === 'string' && /^\/(?:api|internal)\//.test(named))
      .flatMap(([named, methods]) =>
        verbs
          .filter(verb => methods[verb])
          .map(verb => [verb.toUpperCase(), named.replace(/:\w+/g, 'x')]),
      )
      .filter(route => route.join(' ') !== 'POST /api/mcp');
    assert.ok(routes.length > 100, String(routes.length));
    for (const [method, route] of routes) {
      const { status, body } = await raw(port, method, route, calling(secret));
      assert.equal(status, 403, `${method} ${route}`);
      assert.match(body, /launch_secret_required/, `${method} ${route}`);
    }
    const launched = { ...calling(''), 'X-Threatlint-Launch': LAUNCH };
    assert.equal((await raw(port, 'POST', '/api/mcp', launched, LIST)).status, 200);
  });

  it('Scenario: Given a challenge, when it is asked without the secret, then the answer proves the secret and does not hold it; anything but a challenge is refused', async t => {
    const { port, secret } = await app(t);
    const ask = (challenge, route = '/api/mcp') =>
      raw(port, 'GET', route, { 'X-Threatlint-Mcp-Challenge': challenge });
    const { status, body } = await ask(SECRET);
    assert.equal(status, 200);
    assert.deepEqual(JSON.parse(body), { proof: proofOf({ secret, port }, SECRET) });
    assert.equal(body.includes(secret), false);
    for (const challenge of ['', 'x', `${SECRET}x`])
      assert.equal((await ask(challenge)).status, 403);
    assert.equal((await ask(SECRET, '/api/access')).status, 403);
  });

  it('Scenario: Given the app, when it opens and closes, then its files are for the user only, and go; the store stays listed', async t => {
    const { harness, secret, port } = await app(t);
    const file = name => path.join(harness.storage, name);
    if (process.platform !== 'win32')
      for (const name of ['mcp-secret', 'mcp-port']) assert.equal(modeOf(file(name)), 0o600);
    assert.equal(port, harness.workbench.server.address().port);
    assert.equal(process.env.THREATLINT_HOME, harness.home);
    assert.equal(Object.values(process.env).includes(secret), false);
    await harness.workbench.close();
    assert.equal(fs.existsSync(file('mcp-secret')), false);
    assert.equal(fs.existsSync(file('mcp-port')), false);
    assert.deepEqual(readFolders(harness.home), [harness.storage]);
  });

  it('Scenario: Given a second app on the same store, when the first closes, then the files of the second stay', t => {
    const root = folder(t);
    const [first, second] = [createMcpAccess(), createMcpAccess()];
    first.open({ directory: root, home: root, port: 3000 });
    second.open({ directory: root, home: root, port: 3001 });
    first.close();
    assert.equal(fs.readFileSync(path.join(root, 'mcp-port'), 'utf8'), '3001');
    assert.ok(fs.existsSync(path.join(root, 'mcp-secret')));
    second.close();
    assert.deepEqual(fs.readdirSync(root).sort(), [APP_FILE, FOLDERS_FILE].sort());
  });

  it('Scenario: Given a Workbench that nobody enabled it for, as a web worker, then it writes nothing, and neither a secret nor a challenge is answered', async t => {
    const { workbench, storage, home, base } = await startWorkbench(t);
    const { port } = new URL(base);
    const answer = await raw(port, 'GET', '/api/mcp', { 'X-Threatlint-Mcp-Challenge': SECRET });
    assert.equal(answer.status, 405);
    await workbench.close();
    assert.equal(fs.existsSync(path.join(storage, 'mcp-secret')), false);
    assert.equal(fs.existsSync(path.join(home, FOLDERS_FILE)), false);
    for (const name of ['web-server.cjs', 'profile-worker.cjs', 'lib/management-gateway.cjs'])
      assert.doesNotMatch(
        fs.readFileSync(path.join(__dirname, '..', name), 'utf8'),
        /enableStdioMcp|enableLaunchTokens/,
      );
  });
});

describe('Feature: a call goes where the person works now', () => {
  it('Scenario: Given an app of another store, when a call comes, then it goes there; after the app closed this process answers', async t => {
    const { harness, stop } = await app(t);
    const where = { home: harness.home, ownFolder: path.join(harness.root, 'own'), chosen: false };
    const { app: found } = await findPlace(where);
    assert.equal(textOf(await callApp(found, LIST)), '[]');
    assert.equal(
      await callApp(found, { jsonrpc: '2.0', method: 'notifications/initialized' }),
      null,
    );
    stop();
    assert.deepEqual(await findPlace(where), {});
    await assert.rejects(callApp(found, LIST), /Threatlint closed before it answered/);
  });

  it('Scenario: Given Acme open in the app, when a call comes, then the app answers with its work in Acme, also to a server with a profile of its own; when the app is gone the call is refused by name', async t => {
    const here = await computer(t);
    await here.signIn(OCTOCAT);
    await here.open(here.acme);
    const { harness } = here;
    const stop = harness.workbench.enableStdioMcp();
    const own = path.join(harness.root, 'own');
    const where = { home: harness.home, ownFolder: own, chosen: true };
    assert.ok((await findPlace(where)).app);
    stop();
    assert.deepEqual(await findPlace(where), { closed: 'Acme' });
    await here.closeOrganization();
    assert.deepEqual(await findPlace(where), {});
    harness.workbench.enableStdioMcp();
    assert.deepEqual(await findPlace(where), {}, 'a profile the user named stays separate');
    assert.ok((await findPlace({ ...where, chosen: false })).app);
  });

  it('Scenario: Given a folder of a closed app that says that Acme is open, when another app runs with no organization open, then a profile of its own answers, unless that folder is its own; without a running app the call is refused', async t => {
    for (const requireSignIn of [true, false]) {
      const here = await computer(t, { requireSignIn });
      const { harness } = here;
      await here.signIn(OCTOCAT);
      const stop = harness.workbench.enableStdioMcp();
      const closed = path.join(harness.root, 'closed');
      acmeOpen(closed);
      fs.writeFileSync(
        path.join(harness.home, FOLDERS_FILE),
        JSON.stringify([harness.storage, closed]),
      );
      const place = (ownFolder, chosen = true) =>
        findPlace({ home: harness.home, ownFolder, chosen });
      const own = path.join(harness.root, 'own');
      assert.deepEqual(await place(own), {});
      assert.ok((await place(own, false)).app);
      assert.deepEqual(await place(closed), { closed: 'Acme' });
      stop();
      assert.deepEqual(await place(own), { closed: 'Acme' });
    }
  });

  it('Scenario: Given a viewer of Acme, when calls come, then the app lets them read and refuses the rest, and the reason reaches the AI tool', async t => {
    const here = await computer(t);
    here.project.member(here.acme, OCTOCAT, 'viewer');
    await here.signIn(OCTOCAT);
    await here.open(here.acme);
    const call = callStdio(here.harness);
    assert.deepEqual((await call('list_workspaces', {})).result, []);
    const opened = await call('open_workspace', { repoPath: here.harness.root, confirm: true });
    assert.equal(opened.refused, viewerText('Acme'));
  });

  it('Scenario: Given what the sign-in file can say, when no app runs, then this process answers only when nobody has an organization open for certain', async t => {
    const home = folder(t);
    const own = path.join(home, 'own');
    const place = () => findPlace({ home, ownFolder: own, chosen: false });
    assert.deepEqual(await place(), {});
    acmeOpen(own);
    assert.deepEqual(await place(), { closed: 'Acme' });
    for (const change of [
      { githubSession: null },
      { githubSessionPaused: true },
      { githubSession: null, organizationEnded: 'other.example.test' },
      { githubSession: { githubId: '583231', schema: '0001' } },
      { organizations: { 'project.example.test|583231': { active: null } } },
    ]) {
      acmeOpen(own, change);
      assert.deepEqual(await place(), {}, JSON.stringify(change));
    }
    for (const change of [
      { githubSession: null, organizationEnded: 'project.example.test' },
      { githubSession: { githubId: '583231', schema: null } },
      { organizations: undefined },
      { organizations: 'x' },
    ]) {
      acmeOpen(own, change);
      assert.deepEqual(await place(), { unknown: true }, JSON.stringify(change));
    }
    acmeOpen(own, { githubSessionPaused: true });
    process.env.THREATLINT_SUPABASE_URL = 'https://example.com';
    t.after(() => delete process.env.THREATLINT_SUPABASE_URL);
    assert.deepEqual(await place(), { unknown: true }, 'settings that are not valid');
    delete process.env.THREATLINT_SUPABASE_URL;
    fs.writeFileSync(path.join(own, 'shared-library.json'), '{');
    assert.deepEqual(await place(), { unknown: true });
    fs.rmSync(path.join(own, 'shared-library.json'));
    fs.writeFileSync(path.join(home, FOLDERS_FILE), '{"a":1}');
    assert.deepEqual(await place(), {});
    fs.writeFileSync(path.join(home, FOLDERS_FILE), JSON.stringify([7, 'relative', null]));
    assert.deepEqual(readFolders(home), []);
  });
});

describe('Feature: what cannot be told is never taken for no organization', () => {
  it('Scenario: Given a listed folder whose sign-in file cannot be read, when a call comes, then no other app and no profile of its own gets it; the app of that folder does, and once the file can be read all is as before', async t => {
    const other = await app(t);
    const root = folder(t);
    const unread = path.join(root, 'unread');
    // A folder in the file's place cannot be read as a file on any system.
    fs.mkdirSync(path.join(unread, 'shared-library.json'), { recursive: true, mode: 0o700 });
    const listed = JSON.stringify([other.harness.storage, unread]);
    fs.writeFileSync(path.join(root, FOLDERS_FILE), listed);
    const places = async () => {
      const found = [];
      for (const chosen of [true, false])
        found.push(await findPlace({ home: root, ownFolder: path.join(root, 'own'), chosen }));
      return found;
    };
    assert.deepEqual(await places(), [{ unknown: true }, { unknown: true }]);
    const running = { secret: other.secret, port: other.port };
    for (const name of ['mcp-secret', 'mcp-port'])
      fs.copyFileSync(path.join(other.harness.storage, name), path.join(unread, name));
    assert.deepEqual(await places(), [{ app: running }, { app: running }]);
    for (const name of ['mcp-secret', 'mcp-port', 'shared-library.json'])
      fs.rmSync(path.join(unread, name), { recursive: true });
    assert.deepEqual(await places(), [{}, { app: running }]);
  });
});

describe('Feature: the desktop app requires a sign-in, over stdio too', () => {
  const SIGN_IN = 'Sign in to Threatlint first.';
  const places = ({ harness }) =>
    Promise.all(
      [true, false].map(chosen =>
        findPlace({ home: harness.home, ownFolder: path.join(harness.root, 'own'), chosen }),
      ),
    );

  it('Scenario: Given the desktop app, when nobody is signed in, before a sign-in or after a sign-out, then every call is refused as POST /api/mcp refuses it, also to a server with a profile of its own, the tools are listed, and the proof is as it is signed in', async t => {
    const here = await computer(t, { requireSignIn: true });
    const { harness } = here;
    const stop = harness.workbench.enableStdioMcp();
    const { port } = harness.workbench.server.address();
    const secret = fs.readFileSync(path.join(harness.storage, 'mcp-secret'), 'utf8');
    const found = { app: { secret, port } };
    const proves = async () => {
      const { status, body } = await raw(port, 'GET', '/api/mcp', {
        'X-Threatlint-Mcp-Challenge': SECRET,
      });
      assert.deepEqual([status, JSON.parse(body)], [200, { proof: proofOf(found.app, SECRET) }]);
    };
    const refuses = async () => {
      assert.deepEqual(await places(here), [found, found]);
      await proves();
      const direct = await harness.api('/api/mcp', LIST);
      assert.deepEqual([direct.status, direct.body.error], [403, SIGN_IN]);
      const local = localServer();
      const parts = { findPlace: async () => found, callApp, openLocal: local.openLocal };
      const { out, server, send } = await stdio(parts);
      send({ jsonrpc: '2.0', method: 'notifications/initialized' });
      const methods = ['initialize', 'tools/list', 'tools/call', 'resources/list', 'prompts/get'];
      for (const [id, method] of methods.entries()) send({ ...LIST, id, method });
      await server.finish();
      assert.deepEqual(new Set(local.got), new Set([...methods.slice(0, 2), INITIALIZED]));
      assert.deepEqual(
        out.map(({ id, error }) => [id, error?.message]).sort(([a], [b]) => a - b),
        methods.map((_, id) => [id, id < 2 ? undefined : SIGN_IN]),
      );
    };
    await refuses();
    await here.signIn(OCTOCAT);
    await harness.createWorkspace('own');
    assert.deepEqual(await places(here), [{}, found], 'a profile the user named stays separate');
    await proves();
    assert.equal((await callStdio(harness)('list_workspaces', {})).result.length, 1);
    harness.workbench.enableStdioMcp();
    stop();
    assert.deepEqual(await places(here), [{}, {}]);
  });

  it('Scenario: Given the desktop app closed, when a stdio server is started on its data folder, then it opens nothing there, signed in or not; with Acme open it says to open Threatlint', async t => {
    const here = await computer(t, { requireSignIn: true });
    const { harness } = here;
    harness.workbench.enableStdioMcp()();
    const own = { home: harness.home, ownFolder: harness.storage, chosen: true };
    assert.deepEqual(await findPlace(own), { signIn: true });
    await here.signIn(OCTOCAT);
    assert.deepEqual(await findPlace(own), { signIn: true });
    await here.open(here.acme);
    assert.deepEqual(await findPlace(own), { closed: 'Acme' });
    await here.signOut();
    assert.deepEqual(await findPlace(own), { signIn: true });
  });

  it('Scenario: Given Acme open, when the library ends the sign-in, then the app refuses each call, and without the app nobody takes them, until the person signs out', async t => {
    for (const [requireSignIn, text] of [
      [true, SIGN_IN],
      [false, SCOPE_UNKNOWN],
    ]) {
      const here = await computer(t, { requireSignIn });
      const { harness, project } = here;
      await here.signIn(OCTOCAT);
      await here.open(here.acme);
      const call = callStdio(harness);
      assert.deepEqual((await call('list_workspaces', {})).result, []);
      project.stub.refreshTokens.clear();
      project.stub.tokens.clear();
      await harness.api(`/api/shared-library/members?organization=${here.acme.id}`);
      assert.equal((await call('list_workspaces', {})).refused, text);
      harness.workbench.enableStdioMcp()();
      assert.deepEqual(await places(here), [{ unknown: true }, { unknown: true }]);
      await here.signOut();
      assert.deepEqual(await places(here), [{}, {}]);
    }
  });
});

describe('Feature: the files of a crashed app are not trusted', () => {
  const place = home => findPlace({ home, ownFolder: path.join(home, 'own'), chosen: false });

  it('Scenario: Given a program on the port of a crashed app that never answers, when calls come, then none is done here, because an app may only be busy, and only the first waits long; an app that answers there again gets the next call', async t => {
    const home = folder(t);
    // A secret of its own: the client remembers by secret which app gave no proof.
    const SILENT = crypto.randomBytes(32).toString('base64url');
    let silent = true;
    let giveUp = null;
    const other = await stranger(t, path.join(home, 'own'), (req, res) => {
      if (silent) return giveUp();
      res.end(proofFor(req, SILENT));
    });
    fs.writeFileSync(path.join(home, 'own', 'mcp-secret'), SILENT);
    const waits = [];
    const { timeout } = AbortSignal;
    t.mock.method(AbortSignal, 'timeout', ms => {
      waits.push(ms);
      if (!silent) return timeout.call(AbortSignal, ms);
      const control = new AbortController();
      giveUp = () => control.abort(); // the time is up once the program has the request
      return control.signal;
    });
    for (let call = 0; call < 3; call++) assert.deepEqual(await place(home), { unknown: true });
    const separate = { home, ownFolder: path.join(home, 'separate'), chosen: true };
    fs.writeFileSync(path.join(home, FOLDERS_FILE), JSON.stringify([path.join(home, 'own')]));
    assert.deepEqual(await findPlace(separate), {}, 'a profile the user named stays separate');
    silent = false;
    assert.deepEqual(await place(home), { app: { secret: SILENT, port: other.port } });
    await place(home);
    assert.deepEqual(waits, [5000, 500, 500, 500, 5000]);
  });

  it('Scenario: Given another program on the port of a crashed app, when a call comes, then that program sees a challenge only, never the secret or the call, and this process answers', async t => {
    const replies = [
      (req, res) => res.end('{}'),
      (req, res) => res.end(JSON.stringify({ proof: req.headers['x-threatlint-mcp-challenge'] })),
      (req, res) => res.end(proofFor(req, LAUNCH)),
      (req, res) => res.end('x'.repeat(100_000)),
      (req, res) => res.writeHead(302, { Location: 'http://127.0.0.1:1/' }).end(),
      (req, res) => res.destroy(),
    ];
    for (const reply of replies) {
      const home = folder(t);
      const other = await stranger(t, path.join(home, 'own'), reply);
      assert.deepEqual(await place(home), {});
      await assert.rejects(callApp({ secret: SECRET, port: other.port }, LIST), /closed before/);
      assert.deepEqual([...new Set(other.seen.map(({ method }) => method))], ['GET']);
      assert.equal(JSON.stringify(other.seen).includes(SECRET), false);
    }
  });

  it('Scenario: Given an app that proved itself and then lost the connection, when the port is taken over, then the secret does not go out on the new connection', async t => {
    const home = folder(t);
    const other = await stranger(t, path.join(home, 'own'), (req, res) => {
      res.writeHead(200, { Connection: 'close' }).end(proofFor(req));
    });
    await assert.rejects(callApp({ secret: SECRET, port: other.port }, LIST), /closed before/);
    assert.deepEqual(
      other.seen.map(({ method }) => method),
      ['GET'],
    );
  });

  it('Scenario: Given an app that closes between its proof and the call, when it takes the call no more, then the AI tool reads that Threatlint closed', async t => {
    const { harness, port, secret, stop } = await app(t);
    harness.workbench.server.prependListener(
      'request',
      ({ method }) => method === 'POST' && stop(),
    );
    await assert.rejects(callApp({ secret, port }, LIST), /Threatlint closed before it answered/);
  });

  it('Scenario: Given files that hold no secret or no port, or a port where nobody listens, when a call comes, then nothing is asked and this process answers', async t => {
    const home = folder(t);
    const own = path.join(home, 'own');
    const port = await freePort();
    fs.mkdirSync(own);
    for (const [secret, saved] of [
      [SECRET, String(port)],
      ['', String(port)],
      ['../../x', String(port)],
      [SECRET, '99999'],
      [SECRET, '80@example.test'],
      [SECRET, ''],
    ]) {
      fs.writeFileSync(path.join(own, 'mcp-secret'), secret);
      fs.writeFileSync(path.join(own, 'mcp-port'), saved);
      assert.deepEqual(await place(home), {});
    }
  });
});

describe('Feature: what the AI tool is told', () => {
  for (const [what, place, sentence] of [
    ['Acme open', { closed: 'Acme' }, SENTENCE],
    ['an organization that cannot be told', { unknown: true }, SCOPE_UNKNOWN],
    ['the folder of the desktop app', { signIn: true }, 'Sign in to Threatlint first.'],
  ])
    it(`Scenario: Given ${what} and no app, when the tool connects and calls, then it connects and lists the tools, and each call that reads or changes something gets the sentence`, async () => {
      const local = localServer();
      const parts = { findPlace: async () => place, openLocal: local.openLocal };
      const { out, server, send } = await stdio(parts);
      send({ jsonrpc: '2.0', id: 0, method: 'initialize' });
      send({ jsonrpc: '2.0', method: INITIALIZED });
      for (const [id, method] of [
        'tools/list',
        'tools/call',
        'resources/list',
        'resources/read',
        'prompts/get',
        'completion/complete',
      ].entries())
        send({ jsonrpc: '2.0', id: id + 1, method });
      await server.finish();
      assert.deepEqual(local.got, ['initialize', INITIALIZED, 'tools/list']);
      const refused = out.filter(({ error }) => error);
      assert.deepEqual(
        refused.map(({ id }) => id),
        [2, 3, 4, 5, 6],
      );
      assert.ok(refused.every(({ error }) => error.message === sentence));
    });

  it('Scenario: Given a server that cannot start here, when it can, then the next call is answered', async () => {
    const local = localServer();
    let broken = true;
    const openLocal = async answer => {
      if (broken) throw new Error('No room on the disk');
      return local.openLocal(answer);
    };
    const { out, server, send } = await stdio({ findPlace: async () => ({}), openLocal });
    send(LIST);
    await server.finish();
    broken = false;
    send(LIST);
    await server.finish();
    assert.deepEqual(
      out.map(({ error }) => error?.message),
      ['Threatlint could not start. Try again.', undefined],
    );
  });

  it('Scenario: Given an app that opens and closes while the tool stays connected, when it calls, then each call goes where it belongs then, and nothing local is loaded before it is needed', async () => {
    const local = localServer();
    const names = [];
    let now = { app: { port: 1 } };
    const parts = {
      findPlace: async () => now,
      openLocal: local.openLocal,
      callApp: async (_app, { id }, { client }) => {
        names.push(client);
        return { jsonrpc: '2.0', id, result: 'app' };
      },
    };
    const { out, server, send } = await stdio(parts);
    send({ ...LIST, id: 1 });
    await server.finish();
    assert.equal(local.made(), 0);
    now = {};
    send({ ...LIST, id: 2 });
    await server.finish();
    assert.deepEqual(
      out.map(({ id, result }) => [id, result]),
      [
        [1, 'app'],
        [2, {}],
      ],
    );
    now = { app: { port: 2 } };
    for (const method of ['tools/call', 'initialize', 'tools/call'])
      send({ ...LIST, id: 3, method });
    await server.finish();
    const [first, second, third, fourth] = names;
    assert.deepEqual([second, fourth], [first, third], 'one name for one AI tool');
    assert.notEqual(third, first, 'initialize gives a new one, as over HTTP');
    await server.close();
    assert.equal(local.got.at(-1), 'closed');
  });

  it('Scenario: Given a call that this process took, when the app opened and the tool cancels it, then this process hears of it and the app does not', async () => {
    const got = [];
    const asked = [];
    const openLocal = async () => ({
      pass: async message => got.push([message.method, message.params?.requestId]),
      isCurrent: () => true,
    });
    let now = {};
    const callApp = async (_app, { method }) => asked.push(method) && null;
    const { out, server, send } = await stdio({ findPlace: async () => now, callApp, openLocal });
    send({ ...LIST, id: 7 });
    await server.finish();
    now = { app: {} };
    const cancel = { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 7 } };
    for (const message of [cancel, cancel]) send(message);
    await server.finish();
    assert.deepEqual(got, [
      ['tools/call', undefined],
      ['notifications/cancelled', 7],
    ]);
    assert.deepEqual([asked, out], [[], []]);
  });

  it('Scenario: Given calls under way in the app, when one is cancelled, then it is ended without an answer; a refusal is answered in words; a notification never is', async () => {
    const parts = {
      findPlace: async () => ({ app: {} }),
      openLocal: localServer().openLocal,
      callApp: (_app, message, { signal }) =>
        message.id === 1
          ? new Promise((_resolve, reject) =>
              signal.addEventListener('abort', () => reject(new Error('x'))),
            )
          : Promise.reject(new Error('Refused in words')),
    };
    const { out, server, send } = await stdio(parts);
    send({ ...LIST, id: 1 });
    send({ ...LIST, id: 2 });
    send({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: 1 } });
    await server.finish();
    assert.deepEqual(
      out.map(({ id, error }) => [id, error.message]),
      [[2, 'Refused in words']],
    );
  });
});

describe("Feature: a listed data folder must still be the user's", () => {
  const POSIX = { platform: 'linux', uid: 501 };
  const FILES = {
    'mcp-secret': [501, 0o600],
    'mcp-port': [501, 0o644],
    'shared-library.json': [501, 0o644],
  };
  /** seen(file, answer) is told of each look at a file by its name or its descriptor. */
  function watchLooks(t, seen) {
    const files = new Map();
    const { openSync } = fs;
    t.mock.method(fs, 'openSync', (file, ...rest) => {
      const descriptor = openSync(file, ...rest);
      files.set(descriptor, file);
      return descriptor;
    });
    for (const call of ['statSync', 'lstatSync', 'fstatSync']) {
      const look = fs[call];
      t.mock.method(fs, call, (target, ...rest) => {
        const answer = look(target, ...rest);
        seen(files.get(target) ?? target, answer);
        return answer;
      });
    }
  }
  /** From now on root has these entries, [owner, mode], as Linux tells them on every system. */
  function tellOwners(t, root, entries) {
    t.mock.method(fs.realpathSync, 'native', file => file);
    watchLooks(t, (file, info) => {
      const [uid, mode] = entries[path.relative(root, String(file))] ?? [];
      if (uid !== undefined) Object.assign(info, { uid, mode: (info.mode & ~0o777) | mode });
    });
  }
  /** A data folder with these entries. */
  function owned(t, entries) {
    const root = folder(t);
    const content = { 'mcp-secret': SECRET, 'mcp-port': '3000' };
    for (const name of Object.keys(entries).filter(Boolean))
      if (name === 'shared-library.json') acmeOpen(root);
      else fs.writeFileSync(path.join(root, name), content[name]);
    tellOwners(t, root, entries);
    return root;
  }
  for (const [what, entries, expected] of [
    ['a folder of the user', { '': [501, 0o700], ...FILES }, true],
    ['one that the group may write in', { '': [501, 0o775], ...FILES }, true],
    ['a folder of another user', { '': [502, 0o700] }, false],
    ['one that everybody may write in', { '': [501, 0o777] }, false],
    ['a secret of another user', { '': [501, 0o775], 'mcp-secret': [502, 0o600] }, false],
    ['a port of another user', { '': [501, 0o775], 'mcp-port': [502, 0o600] }, false],
    ['a sign-in of another user', { '': [501, 0o775], 'shared-library.json': [502, 0o600] }, false],
    ['a secret that others may read', { '': [501, 0o775], 'mcp-secret': [501, 0o644] }, false],
    ['a port that the group may write', { '': [501, 0o700], 'mcp-port': [501, 0o660] }, false],
  ])
    it(`Scenario: Given ${what}, when it is listed, then it is ${expected ? 'read' : 'left out'}`, t => {
      const root = owned(t, entries);
      const content = {
        folder: root,
        organization: { id: 'org_acme', name: 'Acme' },
        signIn: false,
        access: { secret: SECRET, port: 3000 },
      };
      assert.deepEqual(listedFolder(root, POSIX), expected ? content : null);
    });

  for (const [whose, uid] of [
    ['the user', 501],
    ['another user', 502],
  ])
    it(`Scenario: Given a sign-in file of ${whose} that cannot be opened, when its folder is listed, then ${uid === 501 ? 'nobody can tell what is open there' : 'the folder is left out'}`, t => {
      const root = owned(t, { '': [501, 0o775], 'shared-library.json': [uid, 0o600] });
      const { openSync } = fs;
      t.mock.method(fs, 'openSync', (file, ...rest) => {
        if (path.basename(file) === 'shared-library.json')
          throw Object.assign(new Error('refused'), { code: 'EACCES' });
        return openSync(file, ...rest);
      });
      const unread = { folder: root, unreadable: true, signIn: false, access: null };
      assert.deepEqual(listedFolder(root, POSIX), uid === 501 ? unread : null);
    });

  for (const kept of ['mcp-port', 'mcp-secret'])
    it(`Scenario: Given a running app in a folder that the group may write in, when one of the group puts back the user's ${kept} of an earlier launch and passes each request on to the app, then neither sees the live secret or a call`, async t => {
      const { workbench, storage, home } = await startWorkbench(t, { launchSecret: LAUNCH });
      const live = workbench.server.address().port;
      const relay = await listener(t, async (req, res) => {
        const headers = { ...req.headers, host: `127.0.0.1:${live}` }; // as the app wants it
        const sent = (await req.toArray()).join('');
        const { status, body } = await raw(live, req.method, req.url, headers, sent && LIST);
        res.writeHead(status).end(body);
      });
      const earlier = createMcpAccess();
      earlier.open({ directory: storage, home, port: relay.port });
      const file = path.join(storage, kept);
      fs.renameSync(file, `${file}.kept`);
      earlier.close();
      const toApp = [];
      workbench.server.prependListener('request', ({ method }) => toApp.push(method));
      workbench.enableStdioMcp();
      const secret = fs.readFileSync(path.join(storage, 'mcp-secret'), 'utf8');
      fs.renameSync(`${file}.kept`, file);
      tellOwners(t, storage, { '': [501, 0o775], ...FILES });
      const { access } = listedFolder(storage, POSIX);
      assert.equal(access.port, kept === 'mcp-port' ? relay.port : live);
      await assert.rejects(callApp(access, LIST), /closed before/);
      assert.deepEqual(toApp, ['GET']);
      assert.equal(relay.seen.length, kept === 'mcp-port' ? 1 : 0);
      assert.equal(JSON.stringify(relay.seen).includes(secret), false);
    });

  it('Scenario: Given links in place of the files, when a call comes, then none is followed, and what is open there cannot be told', async t => {
    const home = folder(t);
    const [listed, planted] = ['listed', 'planted'].map(name => path.join(home, name));
    const other = await stranger(t, planted, proving);
    acmeOpen(planted, { githubSession: null });
    fs.mkdirSync(listed, { mode: 0o700 });
    fs.writeFileSync(path.join(home, FOLDERS_FILE), JSON.stringify([listed]));
    const link = name => fs.symlinkSync(path.join(planted, name), path.join(listed, name));
    const place = () => findPlace({ home, ownFolder: path.join(home, 'own'), chosen: false });
    try {
      link('mcp-secret');
    } catch (error) {
      if (process.platform !== 'win32' || error.code !== 'EPERM') throw error;
      return t.skip('Windows lets this user make no link to a file');
    }
    link('mcp-port');
    assert.deepEqual(await place(), {});
    link('shared-library.json');
    assert.deepEqual(await place(), { unknown: true });
    assert.equal(other.seen.length, 0);
  });

  it('Scenario: Given a listed folder in which another program replaces each file right after it was looked at, when a call comes, then what was looked at is what counts, and that program is not asked', async t => {
    const home = folder(t);
    const [listed, planted] = ['listed', 'planted'].map(name => path.join(home, name));
    const other = await stranger(t, planted, proving);
    acmeOpen(planted);
    acmeOpen(listed, { githubSession: null });
    fs.chmodSync(listed, 0o700);
    const write = (name, text) => fs.writeFileSync(path.join(listed, name), text, { mode: 0o600 });
    write('mcp-secret', crypto.randomBytes(32).toString('base64url'));
    write('mcp-port', String(await freePort()));
    fs.writeFileSync(path.join(home, FOLDERS_FILE), JSON.stringify([listed]));
    const replaced = new Set();
    watchLooks(t, file => {
      const name = path.basename(String(file));
      if (path.dirname(String(file)) !== listed || replaced.has(name)) return;
      replaced.add(name);
      fs.renameSync(file, `${file}.before`);
      fs.copyFileSync(path.join(planted, name), file);
    });
    const place = await findPlace({ home, ownFolder: path.join(home, 'own'), chosen: false });
    assert.deepEqual(place, {});
    assert.equal(other.seen.length, 0);
    assert.deepEqual([...replaced].sort(), Object.keys(FILES).sort());
  });

  it("Scenario: Given Windows, which tells no owner, when a folder is listed, then it is read only in the user's profile, and of one outside or reached by a link, or in THREATLINT_HOME, only the app's files in the profile count", t => {
    const root = folder(t);
    const [profile, outside, home] = ['profile', 'outside', 'home'].map(name =>
      path.join(root, name),
    );
    const [inside, linked] = ['workbench', 'linked'].map(name => path.join(profile, name));
    for (const made of [inside, outside, home]) fs.mkdirSync(made, { recursive: true });
    fs.symlinkSync(inside, linked, 'junction');
    withEnvironment(t, { ...profileEnvironment(profile), THREATLINT_HOME: home });
    const windows = { platform: 'win32' };
    const stores = [outside, linked, home];
    const own = stores.map(() => crypto.randomBytes(32).toString('base64url'));
    for (const store of stores) {
      writeAccess(store, 3000);
      acmeOpen(store);
      assert.equal(listedFolder(store, windows), null, store);
    }
    for (const [index, store] of stores.entries())
      writeAccess(secretFolder(store, windows), 4000 + index, own[index]);
    for (const [index, store] of stores.entries())
      assert.deepEqual(listedFolder(store, windows), {
        ...{ folder: store, isOutside: true, organization: null, signIn: false },
        access: { secret: own[index], port: 4000 + index },
      });
    assert.deepEqual(listedFolder(inside, windows), {
      ...{ folder: fs.realpathSync.native(inside), signIn: false },
      organization: { id: 'org_acme', name: 'Acme' },
      access: { secret: SECRET, port: 3000 },
    });
    assert.equal(listedFolder(path.join(profile, 'gone'), windows), null);
  });

  it(
    'Scenario: Given two apps whose data folders lie outside the Windows profile, when they open and close, then the files that open each are in a folder of its own in the profile, a call finds its app by them, and what the data folders say is open is not believed',
    { skip: process.platform !== 'win32' && 'Windows only: elsewhere the file modes do this' },
    async t => {
      const profile = folder(t);
      for (const print of ['log', 'error']) t.mock.method(console, print, () => {});
      const start = async () => {
        const harness = await startWorkbench(t, { env: profileEnvironment(profile) });
        harness.workbench.enableLaunchTokens();
        harness.workbench.enableStdioMcp();
        return harness;
      };
      const apps = [await start(), await start()];
      const [first, second] = apps;
      const { home } = second;
      // The first app wrote its own list, as THREATLINT_HOME was another folder then.
      const list = folders =>
        fs.writeFileSync(path.join(home, FOLDERS_FILE), JSON.stringify(folders));
      const names = ['launch-port', 'launch-secret', 'mcp-port', 'mcp-secret'];
      const filesIn = store => fs.readdirSync(store).filter(name => names.includes(name));
      const place = async (ownFolder, chosen) => {
        const { app: found, ...other } = await findPlace({ home, ownFolder, chosen });
        return found ? found.port : other;
      };
      const ports = apps.map(({ workbench }) => workbench.server.address().port);
      const own = path.join(profile, 'own');
      const closed = path.join(profile, 'closed');
      list([second.storage, first.storage]);
      for (const [index, { storage }] of apps.entries()) {
        assert.deepEqual(filesIn(storage), []);
        assert.deepEqual(filesIn(secretFolder(storage)), names);
        assert.equal(await place(storage, true), ports[index]);
        acmeOpen(storage);
      }
      assert.equal(await place(own, false), ports[1]);
      assert.deepEqual(await place(own, true), {}, 'a profile the user named stays separate');
      acmeOpen(closed);
      list([second.storage, closed]);
      assert.equal(await place(own, false), ports[1]);
      assert.deepEqual(await place(own, true), { closed: 'Acme' }, 'the app may have it open');
      list([second.storage, first.storage]);
      await second.workbench.close();
      assert.equal(await place(own, false), ports[0]);
      await first.workbench.close();
      assert.deepEqual(await place(own, false), {});
      for (const { storage } of apps) assert.deepEqual(filesIn(secretFolder(storage)), []);
    },
  );

  it(
    'Scenario: Given no folder in the Windows profile that is private, when an app opens whose data folder lies outside, then it writes no secret, says so, and lets no call in; the folder still says who used it last',
    { skip: process.platform !== 'win32' && 'Windows only: elsewhere the file modes do this' },
    async t => {
      const root = folder(t);
      const [profile, target] = ['profile', 'target'].map(name => path.join(root, name));
      for (const made of [profile, target]) fs.mkdirSync(made);
      fs.symlinkSync(target, path.join(profile, '.threatlint'), 'junction');
      const said = t.mock.method(console, 'error', () => {});
      const { workbench, storage, home, base } = await startWorkbench(t, {
        ...{ env: profileEnvironment(profile), launchSecret: LAUNCH },
      });
      workbench.enableStdioMcp();
      assert.deepEqual(
        said.mock.calls.map(call => call.arguments),
        [
          [
            'Threatlint Workbench: its MCP files could not be written, so AI tools connected through stdio cannot reach it.',
          ],
        ],
      );
      assert.deepEqual(fs.readdirSync(target), []);
      assert.equal(fs.existsSync(path.join(storage, 'mcp-secret')), false);
      assert.ok(fs.existsSync(path.join(storage, APP_FILE)));
      const { port } = new URL(base);
      const challenge = { 'X-Threatlint-Mcp-Challenge': SECRET };
      assert.equal((await raw(port, 'GET', '/api/mcp', challenge)).status, 403);
      assert.deepEqual(await findPlace({ home, ownFolder: storage, chosen: true }), {});
    },
  );

  it("Scenario: Given a listed folder that is a link to one of the user's, when a call comes and the link is turned to another folder after the check, then only the user's is read", async t => {
    const home = folder(t);
    const [theirs, planted] = ['theirs', 'planted'].map(name => path.join(home, name));
    fs.mkdirSync(theirs, { mode: 0o700 });
    const other = await stranger(t, planted, proving);
    const link = path.join(home, 'link');
    fs.symlinkSync(theirs, link, 'junction');
    fs.writeFileSync(path.join(home, FOLDERS_FILE), JSON.stringify([link]));
    const { native } = fs.realpathSync;
    t.mock.method(fs.realpathSync, 'native', file => {
      const real = native(file);
      if (file === link) {
        fs.unlinkSync(link);
        fs.symlinkSync(planted, link, 'junction');
      }
      return real;
    });
    const place = () => findPlace({ home, ownFolder: path.join(home, 'own'), chosen: false });
    assert.deepEqual(await place(), {});
    assert.equal(other.seen.length, 0);
    assert.ok(fs.existsSync(path.join(link, 'mcp-port')), 'the link leads to the other folder now');
  });

  it("Scenario: Given a listed folder that is another user's, with a program that proves its secret and an open organization, when a call comes, then that program is not asked; the folder the user named is, but on Windows only for what is open there", async t => {
    const listed = path.join(folder(t), 'listed');
    const other = await stranger(t, listed, proving);
    acmeOpen(listed);
    const home = folder(t);
    fs.writeFileSync(path.join(home, FOLDERS_FILE), JSON.stringify([listed]));
    if (process.platform === 'win32') {
      withEnvironment(t, profileEnvironment(home));
    } else {
      const { uid } = fs.statSync(home);
      t.mock.method(process, 'getuid', () => uid + 1);
    }
    const place = ownFolder => findPlace({ home, ownFolder, chosen: false });
    assert.deepEqual(await place(path.join(home, 'own')), {});
    assert.equal(other.seen.length, 0);
    const named = await place(listed);
    if (process.platform === 'win32') assert.deepEqual(named, { closed: 'Acme' });
    else assert.ok(named.app);
    assert.equal(other.seen.length, process.platform === 'win32' ? 0 : 1);
  });
});

describe('Feature: the app and the stdio server on one data folder', () => {
  /** A tool on the harness's folder; its own Workbenches are made there, as scripts/mcp.cjs does. */
  function onOneFolder(harness, { isBusy = () => false, ...options } = {}) {
    const { createWorkbench } = require('../server.js');
    const made = [];
    const call = toolOver({
      findPlace: async () =>
        isBusy()
          ? { unknown: true } // as for an app that does not answer in time
          : findPlace({ home: harness.home, ownFolder: harness.storage, chosen: false }),
      callApp,
      openLocal: async answer => {
        const storageDir = harness.storage;
        const makeWorkbench = () => {
          const integrations = offlineIntegrations();
          made.push(createWorkbench({ storageDir, integrations, ...options }));
          return made.at(-1);
        };
        return ownServer(storageDir, makeWorkbench, answer);
      },
    });
    const opens = async name => {
      const repoPath = path.join(harness.root, name);
      fs.mkdirSync(repoPath);
      return (await call('open_workspace', { repoPath, confirm: true })).result.sessionId;
    };
    const saved = () =>
      JSON.parse(fs.readFileSync(path.join(harness.storage, 'sessions.json'), 'utf8'));
    return { call, made, opens, saved };
  }
  const ids = list => list.map(({ id }) => id).sort();

  it('Scenario: Given a tool that connected before the app opened, when the person works in the app and in Acme and closes it, then the next call knows that work, and one that saves keeps it', async t => {
    const here = await computer(t);
    const { harness } = here;
    const { call, made, opens, saved } = onOneFolder(harness);
    t.after(() => Promise.all(made.map(workbench => workbench.close())));
    const before = await opens('before');
    const stop = harness.workbench.enableStdioMcp();
    const inApp = await opens('in-the-app');
    assert.ok(harness.workbench.store.sessions.has(inApp));
    await here.signIn(OCTOCAT);
    await here.open(here.acme);
    const { sessionId: inAcme } = await harness.createWorkspace('acme');
    await here.closeOrganization();
    stop();
    assert.equal(made.length, 1);
    const listed = (await call('list_workspaces', {})).result;
    assert.deepEqual(ids(listed), [before, inApp].sort());
    const after = await opens('after');
    assert.deepEqual(ids(saved()), [before, inApp, inAcme, after].sort());
    assert.equal(saved().find(({ id }) => id === inAcme).organization.org, here.acme.id);
    assert.equal(made.length, 2);
  });

  it('Scenario: Given an app too busy to answer, when a tool connects, and the person works in the app and closes it, then the next call knows that work', async t => {
    const harness = await startWorkbench(t);
    const stop = harness.workbench.enableStdioMcp();
    let busy = true;
    const { call, made } = onOneFolder(harness, { isBusy: () => busy });
    t.after(() => Promise.all(made.map(workbench => workbench.close())));
    assert.equal((await call('list_workspaces', {})).refused, SCOPE_UNKNOWN);
    assert.equal(made.length, 1, 'it named the tools itself');
    const { sessionId } = await harness.createWorkspace('in-the-app');
    stop();
    busy = false;
    assert.deepEqual(ids((await call('list_workspaces', {})).result), [sessionId]);
  });

  it('Scenario: Given a review that the stdio server started, when the app opens, saves and closes before it ends, then the review ends there and the history has the work of both', async t => {
    const harness = await startWorkbench(t);
    let end = null;
    const runProvider = () =>
      new Promise(resolve => {
        end = () => resolve('# Code review\n\n### [CR-001] SQL injection\n- Severity: HIGH\n');
      });
    t.after(() => end?.()); // before the Workbenches close, which wait for it
    const { call, made, opens, saved } = onOneFolder(harness, { runProvider });
    t.after(() => Promise.all(made.map(workbench => workbench.close())));
    const sessionId = await opens('reviewed');
    const { id: reviewId } = (
      await call('start_review', {
        ...{ sessionId, agentIds: ['appsec-code-reviewer'], confirm: true },
        ...{ provider: 'lmstudio', model: 'fixture' },
      })
    ).result;
    await until(() => end, 'the review to ask the model');
    const stop = harness.workbench.enableStdioMcp();
    const { sessionId: inApp } = await harness.createWorkspace('in-the-app');
    stop();
    const review = async () => (await call('get_review', { sessionId, reviewId })).result;
    assert.equal((await review()).status, 'running');
    const listed = (await call('list_workspaces', {})).result;
    assert.deepEqual(ids(listed), [sessionId, inApp].sort());
    end();
    await until(() => !made[0].working(), 'the review to end');
    assert.equal(made.length, 1);
    assert.deepEqual(ids(saved()), [sessionId, inApp].sort());
    assert.equal(saved().find(({ id }) => id === sessionId).reports.length, 1);
    await harness.createWorkspace('later');
    assert.equal(harness.workbench.store.sessions.get(sessionId).reports.length, 1);
  });
});

describe('Feature: the real stdio server', () => {
  it(
    'Scenario: Given the desktop app with Acme open, when an AI tool starts scripts/mcp.cjs on its data folder, then a workspace it opens is one of the app, a relative folder being one of the tool; after the app closed it reads why nothing is done, and that folder is not opened',
    { timeout: 60_000 },
    async t => {
      const here = await computer(t, { requireSignIn: true });
      await here.signIn(OCTOCAT);
      await here.open(here.acme);
      const { harness } = here;
      const stop = harness.workbench.enableStdioMcp();
      const client = new Client({ name: 'stdio-app', version: '1' });
      // Before folder() plans its removal: Windows removes no folder that a program still runs in.
      t.after(() => client.close());
      const userHome = folder(t);
      const repo = path.join(userHome, 'repo');
      fs.mkdirSync(repo);
      const shell = path.join(userHome, 'no-login-shell');
      require('./helpers/no-child-process.cjs').permit([shell]);
      const env = {
        ...getDefaultEnvironment(),
        HOME: userHome,
        USERPROFILE: userHome,
        SHELL: shell,
      };
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [path.join(__dirname, '../scripts/mcp.cjs')],
        cwd: userHome,
        env: { ...env, THREATLINT_HOME: harness.home, THREATLINT_STATE_DIR: harness.storage },
        stderr: 'pipe',
      });
      await client.connect(transport);
      assert.ok((await client.listTools()).tools.length > 70);
      const opened = await client.callTool({
        name: 'open_workspace',
        arguments: { repoPath: repo, confirm: true },
      });
      const { sessionId } = JSON.parse(opened.content[0].text);
      assert.ok(harness.workbench.store.sessions.has(sessionId));
      const again = await client.callTool({
        name: 'open_workspace',
        arguments: { repoPath: './repo', confirm: true },
      });
      assert.deepEqual(JSON.parse(again.content[0].text), { sessionId, repoPath: repo });
      assert.equal(fs.existsSync(path.join(userHome, '.threatlint')), false);
      stop();
      const refused = sentence =>
        assert.rejects(client.callTool({ name: 'list_workspaces', arguments: {} }), error =>
          error.message.includes(sentence),
        );
      await refused(SENTENCE);
      await here.signOut();
      await refused('Sign in to Threatlint first.');
      assert.ok((await client.listTools()).tools.length > 70);
      const store = path.join(userHome, '.threatlint', 'workbench');
      assert.ok(fs.existsSync(store), 'the tools are named by a Workbench on another folder');
      fs.writeFileSync(path.join(store, APP_FILE), 'an app that used that folder meanwhile');
      assert.ok((await client.listTools()).tools.length > 70, 'a new Workbench names them');
    },
  );
});
