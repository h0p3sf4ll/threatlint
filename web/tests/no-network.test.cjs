'use strict';

/**
 * The Workbench test suite cannot reach the network: web/tests/helpers/no-network.cjs refuses every
 * socket connect to, and every lookup of, a host that is not loopback, so a test whose fake misses the
 * seam the code really uses fails at once instead of sending a real request. It is the twin of the
 * network_guard fixture in tests/conftest.py.
 *
 * This file also requires the helper itself, so its scenarios stay guarded when it is run by hand. Hosts
 * are reserved names (example.com, .example) and documentation addresses (192.0.2.0/24, 2001:db8::/32),
 * and every scenario that would leave the machine through a broken guard first checks that the guard is
 * installed.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { once } = require('node:events');
const dns = require('node:dns');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const guard = require('./helpers/no-network.cjs');

const HELPER = path.join(__dirname, 'helpers', 'no-network.cjs');
const CODE = 'ERR_TEST_NETWORK_BLOCKED';
const ADVICE = 'tests must fake the transport';
const PUBLIC_NAME = 'threatlint-guard.example.com';
const PUBLIC_ADDRESS = '192.0.2.10';
const PUBLIC_V6 = '2001:db8::10';
const PINNED_NAME = 'pinned.example';

function assertGuardInstalled() {
  assert.equal(net.Socket.prototype.connect.name, 'connectLoopbackOnly');
  assert.equal(dns.lookup.name, 'lookupLoopbackOnly');
}

/** The refusals are on record; take them off so that this process exits cleanly. */
function expectRefusals(expected) {
  assert.deepEqual(guard.takeRefusals(), expected);
}

function isRefusal(host) {
  return error => {
    assert.ok(error instanceof guard.NetworkAccessBlocked, `not a refusal: ${error}`);
    assert.equal(error.code, CODE);
    assert.ok(error.message.includes(`'${host}'`), error.message);
    assert.ok(error.message.includes(ADVICE), error.message);
    return true;
  };
}

/** An injected lookup that answers one address for every name, as the code under test's seams do. */
function pinnedLookup(...addresses) {
  return (hostname, options, callback) => {
    const answers = addresses.map(address => ({ address, family: net.isIP(address) }));
    process.nextTick(() => {
      if (options && options.all) callback(null, answers);
      else callback(null, answers[0].address, answers[0].family);
    });
  };
}

async function loopbackServer(t, host = '127.0.0.1') {
  const server = http.createServer((request, response) => response.end('pong'));
  server.listen(0, host);
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  return server.address().port;
}

function get(options) {
  return new Promise((resolve, reject) => {
    const request = http.get(options, response => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', chunk => (body += chunk));
      response.on('end', () => resolve(body));
    });
    request.on('error', reject);
  });
}

/** The error a socket fails with; a socket that connects instead fails the scenario. */
function socketFailure(socket) {
  return new Promise((resolve, reject) => {
    socket.once('error', resolve);
    socket.once('connect', () => {
      socket.destroy();
      reject(new assert.AssertionError({ message: 'the socket connected instead of failing' }));
    });
  });
}

function childEnv(extra = {}) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT; // a nested node --test would otherwise report to this runner
  delete env.NODE_OPTIONS;
  delete env.NODE_USE_ENV_PROXY; // a developer's own setting would change what each scenario starts
  return Object.assign(env, extra);
}

function runNode(args, extraEnv) {
  return spawnSync(process.execPath, args, {
    encoding: 'utf8',
    env: childEnv(extraEnv),
    timeout: 60_000,
    windowsHide: true,
  });
}

describe('Feature: the network guard refuses every host that is not loopback', () => {
  it('Scenario: Given the guard when a socket connects to a public address then it throws an error that names the host', () => {
    assertGuardInstalled();
    assert.throws(
      () => net.connect({ host: PUBLIC_ADDRESS, port: 443 }),
      isRefusal(PUBLIC_ADDRESS),
    );
    assert.throws(() => new net.Socket().connect(443, PUBLIC_V6), isRefusal(PUBLIC_V6));
    assert.throws(
      () => net.connect({ host: `::ffff:${PUBLIC_ADDRESS}`, port: 443 }),
      isRefusal(`::ffff:${PUBLIC_ADDRESS}`),
    );
    expectRefusals([
      { action: 'connect to', host: PUBLIC_ADDRESS },
      { action: 'connect to', host: PUBLIC_V6 },
      { action: 'connect to', host: `::ffff:${PUBLIC_ADDRESS}` },
    ]);
  });

  it('Scenario: Given the guard when a refusal is raised then it is not a connection error that production code would soften', () => {
    assertGuardInstalled();
    let refusal;
    try {
      net.connect({ host: PUBLIC_ADDRESS, port: 443 });
    } catch (error) {
      refusal = error;
    }
    expectRefusals([{ action: 'connect to', host: PUBLIC_ADDRESS }]);
    assert.equal(refusal.name, 'NetworkAccessBlocked');
    assert.notEqual(refusal.code, 'ECONNREFUSED');
    assert.equal('errno' in refusal, false);
    assert.equal('syscall' in refusal, false);
  });

  it('Scenario: Given the guard when a public name is looked up through any dns seam then each lookup is refused naming the host', async () => {
    assertGuardInstalled();
    const never = () => assert.fail('the callback of a refused lookup must not run');
    assert.throws(() => dns.lookup(PUBLIC_NAME, never), isRefusal(PUBLIC_NAME));
    assert.throws(() => dns.resolve4(PUBLIC_NAME, never), isRefusal(PUBLIC_NAME));
    assert.throws(() => new dns.Resolver().resolveTxt(PUBLIC_NAME, never), isRefusal(PUBLIC_NAME));
    assert.throws(() => dns.reverse(PUBLIC_ADDRESS, never), isRefusal(PUBLIC_ADDRESS));
    await assert.rejects(dns.promises.lookup(PUBLIC_NAME), isRefusal(PUBLIC_NAME));
    await assert.rejects(require('node:dns/promises').resolve(PUBLIC_NAME), isRefusal(PUBLIC_NAME));
    await assert.rejects(
      new dns.promises.Resolver().resolveAny(PUBLIC_NAME),
      isRefusal(PUBLIC_NAME),
    );
    await assert.rejects(
      dns.promises.lookupService(PUBLIC_ADDRESS, 443),
      isRefusal(PUBLIC_ADDRESS),
    );
    expectRefusals([
      { action: 'resolve', host: PUBLIC_NAME },
      { action: 'resolve', host: PUBLIC_NAME },
      { action: 'resolve', host: PUBLIC_NAME },
      { action: 'reverse-resolve', host: PUBLIC_ADDRESS },
      { action: 'resolve', host: PUBLIC_NAME },
      { action: 'resolve', host: PUBLIC_NAME },
      { action: 'resolve', host: PUBLIC_NAME },
      { action: 'reverse-resolve', host: PUBLIC_ADDRESS },
    ]);
  });

  it('Scenario: Given the guard when localhost or a spelled-out address is looked up then the lookup answers without a refusal', async () => {
    assertGuardInstalled();
    const local = await dns.promises.lookup('localhost');
    assert.ok(guard.isLoopbackAddress(local.address), local.address);
    assert.deepEqual(await dns.promises.lookup('127.0.0.1'), { address: '127.0.0.1', family: 4 });
    // Spelling an address resolves nothing; connect still checks where it leads.
    assert.deepEqual(await dns.promises.lookup(PUBLIC_ADDRESS), {
      address: PUBLIC_ADDRESS,
      family: 4,
    });
    expectRefusals([]);
  });

  it('Scenario: Given the guard when fetch asks for a public https URL then it is refused before anything is sent', async () => {
    assertGuardInstalled();
    await assert.rejects(fetch(`https://${PUBLIC_NAME}/_apis/projects`), error => {
      assert.equal(error.name, 'TypeError');
      return isRefusal(PUBLIC_NAME)(error.cause);
    });
    await assert.rejects(fetch(`https://${PUBLIC_ADDRESS}/`), error =>
      isRefusal(PUBLIC_ADDRESS)(error.cause),
    );
    expectRefusals([
      { action: 'resolve', host: PUBLIC_NAME },
      { action: 'connect to', host: PUBLIC_ADDRESS },
    ]);
  });

  it('Scenario: Given the guard when https.request names a public host then the tls connect is refused', () => {
    assertGuardInstalled();
    assert.throws(() => https.get(`https://${PUBLIC_NAME}/`), isRefusal(PUBLIC_NAME));
    assert.throws(() => https.get({ host: PUBLIC_ADDRESS, port: 443 }), isRefusal(PUBLIC_ADDRESS));
    expectRefusals([
      { action: 'resolve', host: PUBLIC_NAME },
      { action: 'connect to', host: PUBLIC_ADDRESS },
    ]);
  });

  it('Scenario: Given addresses spelled in every loopback form when they are checked then only loopback counts as loopback', () => {
    for (const address of ['127.0.0.1', '127.255.255.254', '::1', '[::1]', '0:0:0:0:0:0:0:1']) {
      assert.equal(guard.isLoopbackAddress(address), true, address);
    }
    for (const address of ['::ffff:127.0.0.1', '::ffff:7f00:1', '::FFFF:127.1.2.3']) {
      assert.equal(guard.isLoopbackAddress(address), true, address);
    }
    for (const address of [
      PUBLIC_ADDRESS,
      PUBLIC_V6,
      `::ffff:${PUBLIC_ADDRESS}`,
      '0.0.0.0',
      '::',
    ]) {
      assert.equal(guard.isLoopbackAddress(address), false, address);
    }
    assert.equal(guard.isLoopbackAddress('localhost'), false, 'a name is not an address');
  });
});

describe('Feature: the network guard lets loopback, pipes and pinned names through', () => {
  it('Scenario: Given a loopback HTTP server when http.request and fetch reach it then both answer', async t => {
    const port = await loopbackServer(t);
    assert.equal(await get({ host: '127.0.0.1', port, path: '/' }), 'pong');
    assert.equal(await get({ host: 'localhost', port, path: '/' }), 'pong');
    assert.equal(await (await fetch(`http://127.0.0.1:${port}/`)).text(), 'pong');
    assert.equal(await (await fetch(`http://localhost:${port}/`)).text(), 'pong');
    expectRefusals([]);
  });

  it('Scenario: Given an IPv6 loopback HTTP server when fetch reaches it then it answers', async t => {
    let port;
    try {
      port = await loopbackServer(t, '::1');
    } catch (error) {
      t.skip(`::1 cannot be bound here (${error.code})`);
      return;
    }
    assert.equal(await (await fetch(`http://[::1]:${port}/`)).text(), 'pong');
    expectRefusals([]);
  });

  it('Scenario: Given a name pinned to loopback by an injected lookup when http.request and net.connect use it then both connect', async t => {
    const port = await loopbackServer(t);
    const lookup = pinnedLookup('127.0.0.1');
    assert.equal(await get({ host: PINNED_NAME, port, path: '/', lookup }), 'pong');
    const socket = net.connect({ host: PINNED_NAME, port, lookup, autoSelectFamily: true });
    await once(socket, 'connect');
    socket.destroy();
    expectRefusals([]);
  });

  it('Scenario: Given a name pinned to a public address by an injected lookup when a socket connects then the socket fails with the refusal', async () => {
    assertGuardInstalled();
    const single = net.connect({
      host: PINNED_NAME,
      port: 443,
      lookup: pinnedLookup(PUBLIC_ADDRESS),
    });
    const [singleError] = await once(single, 'error');
    isRefusal(PINNED_NAME)(singleError);
    assert.ok(singleError.message.includes(PUBLIC_ADDRESS), singleError.message);
    const mixed = net.connect({
      host: PINNED_NAME,
      port: 443,
      autoSelectFamily: true,
      lookup: pinnedLookup('127.0.0.1', PUBLIC_V6),
    });
    const [mixedError] = await once(mixed, 'error');
    isRefusal(PINNED_NAME)(mixedError);
    expectRefusals([
      { action: 'connect to', host: PINNED_NAME, address: PUBLIC_ADDRESS },
      { action: 'connect to', host: PINNED_NAME, address: PUBLIC_V6 },
    ]);
  });

  it('Scenario: Given an injected lookup that answers a non-loopback address when a socket connects with no host or an empty host then the socket fails with the refusal', async () => {
    assertGuardInstalled();
    // net looks a missing host up as localhost through the injected lookup. 0.0.0.0 goes first: a
    // guard that skipped the hostless connect would reach this machine with it, never the network.
    const expected = [];
    for (const address of ['0.0.0.0', PUBLIC_ADDRESS]) {
      for (const host of [undefined, '']) {
        const socket = net.connect({ host, port: 443, lookup: pinnedLookup(address) });
        const error = await socketFailure(socket);
        isRefusal('localhost')(error);
        assert.ok(error.message.includes(address), error.message);
        expected.push({ action: 'connect to', host: 'localhost', address });
      }
    }
    expectRefusals(expected);
  });

  it('Scenario: Given a lookup option that is not a function when a socket connects then net rejects it with its own error', () => {
    assert.throws(() => net.connect({ host: PINNED_NAME, port: 443, lookup: 'pinned' }), {
      code: 'ERR_INVALID_ARG_TYPE',
    });
    expectRefusals([]);
  });

  it('Scenario: Given a Unix socket or a Windows named pipe when net.connect and http.request use it then both connect', async t => {
    let where;
    if (process.platform === 'win32') {
      where = `\\\\.\\pipe\\threatlint-no-network-${process.pid}-${Date.now()}`;
    } else {
      const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-nn-'));
      t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
      where = path.join(folder, 'guard.sock');
    }
    const server = http.createServer((request, response) => response.end('pong'));
    server.listen(where);
    await once(server, 'listening');
    t.after(() => new Promise(resolve => server.close(resolve)));
    const socket = net.connect({ path: where });
    await once(socket, 'connect');
    socket.destroy();
    assert.equal(await get({ socketPath: where, path: '/' }), 'pong');
    expectRefusals([]);
  });

  it('Scenario: Given socket paths in every Windows form when they are classified then only a pipe on this machine is local there and every path is local on POSIX', () => {
    const local = [
      '\\\\.\\pipe\\threatlint',
      '\\\\?\\pipe\\threatlint',
      '//./pipe/threatlint',
      '\\\\.\\PIPE\\threatlint\\nested',
    ];
    for (const where of local) assert.equal(guard.notLocalPipe(where, 'win32'), null, where);
    const outside = [
      [`\\\\${PUBLIC_ADDRESS}\\pipe\\x`, PUBLIC_ADDRESS],
      [`//${PUBLIC_NAME}/pipe/x`, PUBLIC_NAME],
      [`\\/${PUBLIC_NAME}\\pipe\\x`, PUBLIC_NAME],
      ['\\\\localhost\\pipe\\x', 'localhost'],
      ['\\\\.\\NUL', '\\\\.\\NUL'],
      ['\\\\.\\pipe', '\\\\.\\pipe'],
      ['\\\\.\\pipe\\..\\UNC\\h\\s', '\\\\.\\pipe\\..\\UNC\\h\\s'],
      ['\\\\.\\pipe\\.\\x', '\\\\.\\pipe\\.\\x'],
      ['\\\\?\\UNC\\h\\pipe\\x', '\\\\?\\UNC\\h\\pipe\\x'],
      ['Z:\\pipe\\x', 'Z:\\pipe\\x'],
      ['relative.sock', 'relative.sock'],
    ];
    for (const [where, host] of outside) {
      assert.equal(guard.notLocalPipe(where, 'win32'), host, where);
      assert.equal(guard.notLocalPipe(where, 'linux'), null, where);
      assert.equal(guard.notLocalPipe(where, 'darwin'), null, where);
    }
  });

  it('Scenario: Given a pipe path that is not a local named pipe when net.connect or http.get use it on Windows then it is refused before anything is opened', async () => {
    assertGuardInstalled();
    const remote = `\\\\${PUBLIC_ADDRESS}\\pipe\\threatlint-guard`;
    if (process.platform !== 'win32') {
      // On POSIX any path is a local Unix socket: this one does not exist, and net says so itself.
      const error = await socketFailure(net.connect({ path: remote }));
      assert.equal(error.code, 'ENOENT');
      expectRefusals([]);
      return;
    }
    // \\.\NUL goes first: a guard that let it through would open a device on this machine, never
    // a remote host, and the scenario stops there.
    const device = '\\\\.\\NUL';
    assert.throws(() => net.connect({ path: device }), isRefusal(device));
    assert.throws(() => net.connect({ path: remote }), isRefusal(PUBLIC_ADDRESS));
    assert.throws(() => http.get({ socketPath: remote, path: '/' }), isRefusal(PUBLIC_ADDRESS));
    const named = `//${PUBLIC_NAME}/pipe/threatlint-guard`;
    assert.throws(() => http.get({ socketPath: named, path: '/' }), isRefusal(PUBLIC_NAME));
    const escaped = `\\\\.\\pipe\\..\\UNC\\${PUBLIC_ADDRESS}\\pipe\\threatlint-guard`;
    assert.throws(() => net.connect({ path: escaped }), isRefusal(escaped));
    const unc = `\\\\?\\UNC\\${PUBLIC_ADDRESS}\\pipe\\threatlint-guard`;
    assert.throws(() => net.connect({ path: unc }), isRefusal(unc));
    expectRefusals([
      { action: 'connect to', host: device },
      { action: 'connect to', host: PUBLIC_ADDRESS },
      { action: 'connect to', host: PUBLIC_ADDRESS },
      { action: 'connect to', host: PUBLIC_NAME },
      { action: 'connect to', host: escaped },
      { action: 'connect to', host: unc },
    ]);
  });
});

describe('Feature: a refusal the code swallowed still fails the run', () => {
  const swallow =
    "const net = require('node:net');" +
    `try { net.connect({ host: '${PUBLIC_ADDRESS}', port: 443 }); } catch {}` +
    `require('node:dns').promises.lookup('${PUBLIC_NAME}').catch(() => {});`;

  it('Scenario: Given a guarded child process when it catches and ignores two refusals then it exits non-zero and lists both', () => {
    const run = runNode(['--require', HELPER, '-e', swallow]);
    assert.equal(run.status, 1, run.stderr);
    assert.ok(run.stderr.includes(CODE), run.stderr);
    assert.ok(run.stderr.includes(ADVICE), run.stderr);
    assert.ok(run.stderr.includes(`connect to '${PUBLIC_ADDRESS}'`), run.stderr);
    assert.ok(run.stderr.includes(`resolve '${PUBLIC_NAME}'`), run.stderr);
  });

  it('Scenario: Given a guarded child process when it swallows a refusal and calls process.exit(0) then it still exits non-zero', () => {
    const run = runNode([
      '--require',
      HELPER,
      '-e',
      `${swallow} setImmediate(() => process.exit(0));`,
    ]);
    assert.equal(run.status, 1, run.stderr);
    assert.ok(run.stderr.includes(PUBLIC_ADDRESS), run.stderr);
  });

  it('Scenario: Given a guarded child process when it makes no refusal then it exits zero and writes nothing', () => {
    const run = runNode(['--require', HELPER, '-e', "require('node:net').isIP('127.0.0.1')"]);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stderr, '');
  });

  it('Scenario: Given node --test with the guard preloaded when a passing test swallows a refusal then the run fails naming the host', t => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-nn-'));
    t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
    const fixture = path.join(folder, 'swallows.test.cjs');
    fs.writeFileSync(
      fixture,
      "'use strict';\nconst { it } = require('node:test');\n" +
        `it('passes while it swallows a refusal', () => { ${swallow} });\n`,
    );
    const run = runNode(['--require', HELPER, '--test', '--test-reporter=spec', fixture]);
    const output = `${run.stdout}\n${run.stderr}`;
    assert.equal(run.status, 1, output);
    assert.ok(output.includes(CODE), output);
    assert.ok(output.includes(PUBLIC_ADDRESS), output);
  });
});

describe('Feature: no test inherits a proxy', () => {
  const proxyNames =
    "Object.keys(process.env).filter(name => name.toLowerCase().endsWith('_proxy'))";
  const proxies = {
    HTTP_PROXY: 'http://127.0.0.1:3128',
    https_proxy: 'http://127.0.0.1:3128',
    All_Proxy: 'socks5://127.0.0.1:1080',
    no_proxy: '*',
  };
  // The proxy state Node built: undici's global dispatcher and the proxy values the http and https
  // global agents kept. Only synthetic loopback values are ever set, and no request is made.
  const proxyState =
    "const d = globalThis[Symbol.for('undici.globalDispatcher.1')];" +
    'process.stdout.write(JSON.stringify({ dispatcher: d ? d.constructor.name : null,' +
    " http: require('node:http').globalAgent.options.proxyEnv || {}," +
    " https: require('node:https').globalAgent.options.proxyEnv || {} }))";
  // An unguarded module that removes the variables as the guard does, loaded the same way.
  const removeProxies =
    'data:text/javascript,for (const name of Object.keys(process.env))' +
    ' if (/_proxy$/i.test(name)) delete process.env[name];';

  /** The dispatcher Node builds for this startup when the variables go only at --import time. */
  function dispatcherAfterImportRemoval(flags, env) {
    const run = runNode([...flags, '--import', removeProxies, '-e', proxyState], env);
    assert.equal(run.status, 0, run.stderr);
    return JSON.parse(run.stdout).dispatcher;
  }

  it('Scenario: Given the guard is loaded when this test process reads its environment then no proxy variable remains', () => {
    assert.deepEqual(
      Object.keys(process.env).filter(name => name.toLowerCase().endsWith('_proxy')),
      [],
    );
  });

  it('Scenario: Given proxy variables in any letter case when a child loads the guard then none remains', () => {
    const script = `process.stdout.write(JSON.stringify(${proxyNames}))`;
    const unguarded = runNode(['-e', script], proxies);
    assert.equal(JSON.parse(unguarded.stdout).length, 4, unguarded.stdout);
    const guarded = runNode(['--require', HELPER, '-e', script], proxies);
    assert.deepEqual(JSON.parse(guarded.stdout), [], guarded.stderr);
  });

  for (const [startup, flags, env] of [
    ['NODE_USE_ENV_PROXY', [], { NODE_USE_ENV_PROXY: '1', HTTPS_PROXY: 'http://127.0.0.1:3128' }],
    ['--use-env-proxy', ['--use-env-proxy'], { http_proxy: 'http://127.0.0.1:3128' }],
  ]) {
    it(`Scenario: Given ${startup} and a proxy variable when a child preloads the guard with --require then it runs with no environment proxy`, t => {
      // A --require preload runs before Node sets up its environment proxy, so removing the
      // variables is enough: without the guard the same startup builds an EnvHttpProxyAgent.
      const unguarded = runNode([...flags, '-e', proxyState], env);
      assert.equal(unguarded.status, 0, unguarded.stderr);
      if (JSON.parse(unguarded.stdout).dispatcher !== 'EnvHttpProxyAgent') {
        t.skip(`this Node builds no environment proxy for ${startup}`);
        return;
      }
      const guarded = runNode([...flags, '--require', HELPER, '-e', proxyState], env);
      assert.equal(guarded.status, 0, guarded.stderr);
      assert.deepEqual(JSON.parse(guarded.stdout), { dispatcher: null, http: {}, https: {} });
    });
  }

  it('Scenario: Given --use-env-proxy and a proxy variable when a child loads the guard with --import then Node has built the proxy and the guard refuses naming its host', t => {
    const env = { http_proxy: 'http://127.0.0.1:3128' };
    if (dispatcherAfterImportRemoval(['--use-env-proxy'], env) !== 'EnvHttpProxyAgent') {
      t.skip('this Node builds no environment proxy for --use-env-proxy');
      return;
    }
    const run = runNode(
      [
        '--use-env-proxy',
        '--import',
        pathToFileURL(HELPER).href,
        '-e',
        "process.stdout.write('ran')",
      ],
      env,
    );
    assert.notEqual(run.status, 0, run.stderr);
    assert.equal(run.stdout, '');
    assert.ok(run.stderr.includes(CODE), run.stderr);
    assert.ok(run.stderr.includes("use the environment proxy '127.0.0.1:3128'"), run.stderr);
    // No test caused it, so neither the refusal nor the exit report blames a test or asks for a fake transport.
    assert.ok(run.stderr.includes('unset NODE_USE_ENV_PROXY'), run.stderr);
    assert.equal(run.stderr.includes('a test tried to'), false, run.stderr);
    assert.equal(run.stderr.includes(ADVICE), false, run.stderr);
  });

  it('Scenario: Given the environment proxy refusal when its message is read then it says what Node did and what to unset, not that a test tried to reach the network', () => {
    const error = new guard.NetworkAccessBlocked('use the environment proxy', '127.0.0.1:3128');
    assert.equal(error.code, CODE);
    assert.equal(
      error.message,
      'Node set up an environment proxy before the network guard loaded, so requests would use the ' +
        "environment proxy '127.0.0.1:3128': unset NODE_USE_ENV_PROXY and drop --use-env-proxy (on " +
        'the command line or in NODE_OPTIONS), or preload the guard with --require as the npm test ' +
        'scripts do',
    );
    // Every other refusal keeps its wording.
    const other = new guard.NetworkAccessBlocked('connect to', PUBLIC_NAME);
    assert.ok(other.message.startsWith('a test tried to connect to'), other.message);
    assert.ok(other.message.includes(ADVICE), other.message);
  });

  it('Scenario: Given NODE_USE_ENV_PROXY and a proxy variable with credentials when a child loads the guard with --import then it refuses naming the host and not the credentials', t => {
    const env = {
      NODE_USE_ENV_PROXY: '1',
      HTTPS_PROXY: 'http://synthetic-user:synthetic-pass@127.0.0.1:3128',
    };
    if (dispatcherAfterImportRemoval([], env) !== 'EnvHttpProxyAgent') {
      t.skip('this Node builds no environment proxy for NODE_USE_ENV_PROXY');
      return;
    }
    const run = runNode(
      ['--import', pathToFileURL(HELPER).href, '-e', "process.stdout.write('ran')"],
      env,
    );
    assert.notEqual(run.status, 0, run.stderr);
    assert.equal(run.stdout, '');
    assert.ok(run.stderr.includes("use the environment proxy '127.0.0.1:3128'"), run.stderr);
    assert.equal(run.stderr.includes('synthetic-pass'), false, 'proxy credentials are not printed');
  });

  for (const [spelling, flags, env] of [
    ['--use_env_proxy', ['--use_env_proxy'], {}],
    ['a quoted --use-env-proxy in NODE_OPTIONS', [], { NODE_OPTIONS: '"--use-env-proxy"' }],
  ]) {
    it(`Scenario: Given ${spelling} and a proxy variable when a child loads the guard with --import then it refuses naming the proxy host`, t => {
      const startup = { ...env, HTTPS_PROXY: 'http://127.0.0.1:3128' };
      if (dispatcherAfterImportRemoval(flags, startup) !== 'EnvHttpProxyAgent') {
        t.skip(`this Node builds no environment proxy for ${spelling}`);
        return;
      }
      const run = runNode(
        [...flags, '--import', pathToFileURL(HELPER).href, '-e', "process.stdout.write('ran')"],
        startup,
      );
      assert.notEqual(run.status, 0, run.stderr);
      assert.equal(run.stdout, '');
      assert.ok(run.stderr.includes("use the environment proxy '127.0.0.1:3128'"), run.stderr);
    });
  }

  it('Scenario: Given the proxy state Node built when the guard inspects it then only an EnvHttpProxyAgent or a kept proxy value counts, named without credentials', () => {
    const built = guard.proxyNodeBuilt;
    const secret = 'http://user:secret@proxy.example:8080';
    const clean = [{ options: {} }, { options: { proxyEnv: {} } }];
    class EnvHttpProxyAgent {}
    class Agent {}
    assert.equal(
      built({ saved: { HTTPS_PROXY: secret }, dispatcher: undefined, agents: clean }),
      null,
    );
    assert.equal(
      built({ saved: { HTTPS_PROXY: secret }, dispatcher: new Agent(), agents: clean }),
      null,
    );
    assert.equal(
      built({ saved: { HTTPS_PROXY: secret }, dispatcher: new EnvHttpProxyAgent(), agents: clean }),
      'proxy.example:8080',
    );
    const kept = [{ options: { proxyEnv: { https_proxy: secret } } }];
    assert.equal(built({ saved: {}, dispatcher: undefined, agents: kept }), 'proxy.example:8080');
    for (const proxyEnv of [{ no_proxy: '*' }, { http_proxy: '' }]) {
      assert.equal(
        built({ saved: {}, dispatcher: undefined, agents: [{ options: { proxyEnv } }] }),
        null,
      );
    }
    // A value that is not a URL is named by its variable, so nothing in it is printed.
    assert.equal(
      built({
        saved: { http_proxy: 'not a url' },
        dispatcher: new EnvHttpProxyAgent(),
        agents: clean,
      }),
      'http_proxy',
    );
    assert.equal(
      built({ saved: {}, dispatcher: new EnvHttpProxyAgent(), agents: clean }),
      'EnvHttpProxyAgent',
    );
  });
});

describe('Feature: every npm test script preloads the guard', () => {
  const scripts = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'),
  ).scripts;
  const testScripts = Object.entries(scripts).filter(([, command]) => /--test\b/.test(command));

  it('Scenario: Given web/package.json when a script runs node --test then it preloads the network guard and the child-process guard before --test', () => {
    const names = testScripts.map(([name]) => name);
    assert.ok(names.includes('test') && names.includes('test:coverage'), names.join(', '));
    for (const [name, command] of testScripts) {
      assert.match(
        command,
        /^node --require \.\/tests\/helpers\/no-network\.cjs --require \.\/tests\/helpers\/no-child-process\.cjs --test /,
        name,
      );
    }
  });

  it('Scenario: Given this file runs through an npm test script when the guards are inspected then both were preloaded before the test file', t => {
    const script = scripts[process.env.npm_lifecycle_event];
    if (!script || !/--test\b/.test(script)) {
      t.skip('run through an npm test script (npm --prefix web test) to check the preload');
      return;
    }
    assert.equal(guard.preloaded, true);
    assert.equal(require('./helpers/no-child-process.cjs').preloaded, true);
  });
});
