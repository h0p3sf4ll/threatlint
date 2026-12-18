'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { fork, spawn } = require('node:child_process');
const { profileEnvironment } = require('../lib/profile-workers.cjs');
const { createAuth } = require('../lib/web-auth.cjs');
const { GATEWAY_LOCK_CLASS, schemaLockKey } = require('../lib/data/database.cjs');

const WORKER = path.join(__dirname, '../profile-worker.cjs');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-entrypoints-'));
  const workers = [];
  t.after(async () => {
    for (const worker of workers) await worker.stop();
    fs.rmSync(root, { recursive: true, force: true });
  });
  return { root, workers };
}

async function startWorker(home, token) {
  // Exercise the same stdin secret exchange used by the container entrypoint, retaining IPC for readiness.
  const child = fork(WORKER, [], {
    cwd: home,
    env: {
      ...profileEnvironment(home),
      THREATLINT_WORKER_STDIN: '1',
      // The real entry, but no Python CLI: the sealing pass itself is pinned in secrets-at-rest tests.
      THREATLINT_WORKER_SEAL_CLI: '0',
      TEMP: os.tmpdir(),
      TMP: os.tmpdir(),
      TMPDIR: os.tmpdir(),
    },
    silent: true,
    windowsHide: true,
    execArgv: [],
  });
  let output = '';
  child.stdout.on('data', data => {
    output += data.toString();
  });
  child.stderr.on('data', data => {
    output += data.toString();
  });
  const ready = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      child.kill();
      reject(new Error('Entrypoint startup timed out'));
    }, 15000);
    child.once('message', message => {
      clearTimeout(timeout);
      message.type === 'ready'
        ? resolve(message.port)
        : reject(new Error('Worker rejected configuration'));
    });
    child.once('error', error => {
      clearTimeout(timeout);
      reject(error);
    });
    child.once('exit', () => {
      clearTimeout(timeout);
      reject(new Error('Worker exited before readiness'));
    });
  });
  child.stdin.end(`${JSON.stringify({ token })}\n`);
  const port = await ready,
    base = `http://127.0.0.1:${port}`;
  async function stop() {
    if (child.exitCode !== null || child.signalCode !== null) return;
    await new Promise(resolve => {
      const timeout = setTimeout(() => child.kill(), 3000);
      child.once('exit', () => {
        clearTimeout(timeout);
        resolve();
      });
      child.send({ action: 'close' }, () => {});
    });
  }
  async function call(route, { method = 'GET', secret = token, json } = {}) {
    const response = await fetch(`${base}${route}`, {
      method,
      headers: {
        Origin: base,
        ...(secret === null ? {} : { 'x-threatlint-worker': secret }),
        ...(json === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      ...(json === undefined ? {} : { body: JSON.stringify(json) }),
    });
    return { status: response.status, body: await response.json() };
  }
  return { stop, call, output: () => output };
}

it('boots a profile from stdin, gates its port, and restores durable state with a rotated gateway secret', async t => {
  const { root, workers } = fixture(t),
    firstToken = crypto.randomBytes(32).toString('hex');
  const first = await startWorker(root, firstToken);
  workers.push(first);
  assert.equal((await first.call('/api/agents', { secret: null })).status, 403);
  assert.equal((await first.call('/api/agents', { secret: 'forged' })).status, 403);
  const catalog = await first.call('/api/agents');
  assert.equal(catalog.status, 200);
  assert.ok(catalog.body.length > 0);
  const temporary = path.join(root, 'tmp'),
    checkout = path.join(temporary, 'persistent-checkout');
  assert.ok(fs.statSync(temporary).isDirectory());
  fs.mkdirSync(checkout);
  fs.writeFileSync(path.join(checkout, 'durable.txt'), 'private repository fixture');
  const session = await first.call('/api/session/local', {
    method: 'POST',
    json: { repoPath: checkout },
  });
  assert.equal(session.status, 200);
  const preferences = {
    provider: 'codex',
    models: { codex: 'fixture-model' },
    codexDaybreak: false,
    bedrockRegion: '',
    lmstudioUrl: 'http://localhost:1234/v1',
  };
  assert.equal(
    (await first.call('/api/model-preferences', { method: 'PUT', json: preferences })).status,
    200,
  );
  await first.stop();
  assert.equal(first.output().includes(firstToken), false);
  assert.doesNotMatch(first.output(), /Secrets at rest/);
  const secondToken = crypto.randomBytes(32).toString('hex'),
    second = await startWorker(root, secondToken);
  workers.push(second);
  assert.equal((await second.call('/api/agents', { secret: firstToken })).status, 403);
  assert.equal((await second.call('/api/agents')).status, 200);
  assert.deepEqual((await second.call('/api/model-preferences')).body.preferences, preferences);
  assert.equal(
    (await second.call(`/api/session/${session.body.sessionId}`)).body.repoPath,
    fs.realpathSync(checkout),
  );
  assert.equal(
    fs.readFileSync(path.join(checkout, 'durable.txt'), 'utf8'),
    'private repository fixture',
  );
  await second.stop();
  assert.equal(second.output().includes(secondToken), false);
});

it('ships federated sign-in without local account creation commands or credential forms', t => {
  const { root } = fixture(t);
  assert.equal(fs.existsSync(path.join(__dirname, '../scripts/web-create-user.cjs')), false);
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, '../package.json'), 'utf8'));
  assert.equal(Object.hasOwn(manifest.scripts, 'web:create-user'), false);
  const auth = createAuth({ directory: root });
  assert.equal(typeof auth.establish, 'function');
  assert.equal(Object.hasOwn(auth, 'register'), false);
  assert.equal(Object.hasOwn(auth, 'login'), false);
  const html = fs.readFileSync(path.join(__dirname, '../public/login.html'), 'utf8');
  assert.doesNotMatch(html, /<input[^>]*type=["']password["']/i);
  assert.doesNotMatch(html, /<form[^>]*action=["']\/auth\/(?:login|register)["']/i);
});

/**
 * The gateway entry point (web-server.cjs main()) as the service runs it: its own process, with only
 * the given environment. until(text) resolves when the output first contains text; result() when the
 * process exits.
 */
function startGatewayProcess(t, env) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-gateway-entry-'));
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'web-server.cjs')], {
    cwd: root,
    env: {
      PATH: process.env.PATH || '',
      SystemRoot: process.env.SystemRoot || '',
      HOME: root,
      USERPROFILE: root,
      THREATLINT_WEB_STATE_DIR: path.join(root, 'state'),
      PORT: '0',
      ...env(root),
    },
    windowsHide: true,
  });
  let output = '';
  const waiters = [];
  const seen = data => {
    output += data.toString();
    for (const waiter of [...waiters])
      if (output.includes(waiter.text)) {
        waiters.splice(waiters.indexOf(waiter), 1);
        waiter.resolve();
      }
  };
  child.stdout.on('data', seen);
  child.stderr.on('data', seen);
  const exited = new Promise(resolve =>
    child.once('exit', (code, signal) => resolve({ code, signal, output })),
  );
  const timeout = setTimeout(() => child.kill(), 30_000);
  t.after(async () => {
    clearTimeout(timeout);
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await exited;
    fs.rmSync(root, { recursive: true, force: true });
  });
  return {
    root,
    child,
    output: () => output,
    // Rejects when the gateway exits before printing the text, so a wrong start fails instead of hanging.
    until: text =>
      output.includes(text)
        ? Promise.resolve()
        : Promise.race([
            new Promise(resolve => waiters.push({ text, resolve })),
            exited.then(({ code, signal }) => {
              if (output.includes(text)) return;
              throw new Error(
                `The gateway exited (${signal || code}) before printing ${JSON.stringify(text)}:\n${output}`,
              );
            }),
          ]),
    result: () => exited.finally(() => clearTimeout(timeout)),
  };
}

// A loopback port that refuses connections: bound once to find a free number, then closed.
async function refusedPort() {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  await new Promise(resolve => server.close(resolve));
  return port;
}

describe('Feature: the gateway entry point with a database', () => {
  it('Scenario: Given another gateway holding the state directory when a database gateway starts then it is refused before it connects to the database or imports anything', async t => {
    const port = await refusedPort();
    const gateway = startGatewayProcess(t, root => {
      fs.mkdirSync(path.join(root, 'state'), { recursive: true });
      // This test process is the live owner of the lock.
      fs.writeFileSync(
        path.join(root, 'state', 'gateway.lock'),
        JSON.stringify({ pid: process.pid, token: 'other-gateway' }),
      );
      return {
        THREATLINT_DATABASE_URL: `postgres://threatlint:secret-db-pass@127.0.0.1:${port}/threatlint`,
      };
    });
    const { code, output } = await gateway.result();
    assert.equal(code, 1, output);
    assert.match(output, /Profile state is in use/);
    assert.doesNotMatch(output, /PostgreSQL|ECONNREFUSED/, 'no database step ran');
    assert.equal(output.includes('secret-db-pass'), false);
    assert.equal(
      JSON.parse(fs.readFileSync(path.join(gateway.root, 'state', 'gateway.lock'), 'utf8')).token,
      'other-gateway',
      'the other gateway keeps its lock',
    );
  });

  it('Scenario: Given a database that refuses connections when the gateway starts then it waits with backoff for THREATLINT_DATABASE_WAIT_SECONDS, then exits 1 naming the attempts and leaves no state lock', async t => {
    const port = await refusedPort();
    const gateway = startGatewayProcess(t, () => ({
      THREATLINT_DATABASE_URL: `postgres://threatlint:secret-db-pass@127.0.0.1:${port}/threatlint`,
      THREATLINT_DATABASE_WAIT_SECONDS: '2',
    }));
    const { code, output } = await gateway.result();
    assert.equal(code, 1, output);
    assert.match(
      output,
      /The PostgreSQL database is not ready \(attempt 1\): connect ECONNREFUSED .* Trying again in 1 s; the gateway waits up to 2 s in all\./,
    );
    assert.match(
      output,
      /The PostgreSQL database could not be prepared: connect ECONNREFUSED .* \(still failing after [2-9] attempts in 2 s\)/,
    );
    assert.equal(output.includes('secret-db-pass'), false);
    assert.equal(fs.existsSync(path.join(gateway.root, 'state', 'gateway.lock')), false);
  });

  it(
    'Scenario: Given a gateway waiting for its database when the service is stopped then it stops at once with status 0 and leaves no state lock',
    { skip: process.platform === 'win32' && 'Windows has no SIGTERM to deliver' },
    async t => {
      const port = await refusedPort();
      const gateway = startGatewayProcess(t, () => ({
        THREATLINT_DATABASE_URL: `postgres://threatlint:secret-db-pass@127.0.0.1:${port}/threatlint`,
      }));
      await gateway.until('is not ready (attempt 1)');
      assert.ok(fs.existsSync(path.join(gateway.root, 'state', 'gateway.lock')));
      const stopped = Date.now();
      gateway.child.kill('SIGTERM');
      const { code, output } = await gateway.result();
      assert.equal(code, 0, output);
      assert.match(output, /Stopped before the gateway started\./);
      assert.ok(Date.now() - stopped < 10_000, 'the wait ends at once');
      assert.equal(fs.existsSync(path.join(gateway.root, 'state', 'gateway.lock')), false);
    },
  );

  it('Scenario: Given a malformed THREATLINT_DATABASE_WAIT_SECONDS when the gateway starts then it exits 1 with a specific message and takes no state lock', async t => {
    const gateway = startGatewayProcess(t, () => ({
      THREATLINT_DATABASE_URL: 'postgres://threatlint:secret-db-pass@127.0.0.1:1/threatlint',
      THREATLINT_DATABASE_WAIT_SECONDS: 'forever',
    }));
    const { code, output } = await gateway.result();
    assert.equal(code, 1, output);
    assert.match(
      output,
      /THREATLINT_DATABASE_WAIT_SECONDS must be a whole number of seconds from 0 to 3600/,
    );
    assert.equal(fs.existsSync(path.join(gateway.root, 'state', 'gateway.lock')), false);
  });
});

/**
 * Opt-in: the entry point against a real PostgreSQL server, skipped unless THREATLINT_TEST_DATABASE_URL
 * names a database on this machine. Each scenario uses its own throwaway schema.
 */
function loopbackDatabaseUrl(value) {
  if (!value) return null;
  try {
    const url = new URL(value);
    return ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) ? url : null;
  } catch {
    return null;
  }
}
const DATABASE = loopbackDatabaseUrl(process.env.THREATLINT_TEST_DATABASE_URL);

describe(
  'Feature: the gateway entry point on a real PostgreSQL server',
  {
    skip:
      (!DATABASE &&
        'set THREATLINT_TEST_DATABASE_URL to a PostgreSQL database on localhost to run these tests') ||
      (process.platform === 'win32' && 'Windows has no SIGTERM to deliver'),
  },
  () => {
    /** A throwaway schema and a gateway URL whose search_path is it, through `port` when given. */
    async function schemaUrl(t, port) {
      const { Pool } = require('pg');
      const schema = `threatlint_entry_${crypto.randomBytes(6).toString('hex')}`;
      const admin = new Pool({ connectionString: DATABASE.href, max: 1 });
      // Generated from hex digits only, so it is safe as an identifier.
      await admin.query(`CREATE SCHEMA ${schema}`);
      t.after(async () => {
        await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
        await admin.end();
      });
      const url = new URL(DATABASE.href);
      if (port) url.port = String(port);
      url.searchParams.set('options', `-c search_path=${schema}`);
      const tables = async () =>
        (
          await admin.query(
            'SELECT table_name FROM information_schema.tables WHERE table_schema = $1 ORDER BY 1',
            [schema],
          )
        ).rows.map(row => row.table_name);
      return { url: url.href, tables };
    }
    async function freePort() {
      return refusedPort();
    }
    const gatewayEnv =
      (url, port, extra = {}) =>
      () => ({
        THREATLINT_DATABASE_URL: url,
        THREATLINT_PROFILE_MODE: 'process',
        THREATLINT_WEB_HOST: '127.0.0.1',
        THREATLINT_WEB_ORIGIN: `http://127.0.0.1:${port}`,
        PORT: String(port),
        ...extra,
      });

    it('Scenario: Given a database that only becomes reachable after the gateway started when the gateway waits then it connects, serves a healthy /healthz and stops with status 0', async t => {
      const proxyPort = await refusedPort();
      const { url, tables } = await schemaUrl(t, proxyPort);
      const port = await freePort();
      const gateway = startGatewayProcess(t, gatewayEnv(url, port));
      await gateway.until('is not ready (attempt 1)');
      // The database comes up: a loopback proxy to the real server opens on the URL's port.
      const sockets = new Set();
      const proxy = net.createServer(socket => {
        const upstream = net.connect(Number(DATABASE.port || 5432), DATABASE.hostname);
        sockets.add(socket).add(upstream);
        socket.pipe(upstream).pipe(socket);
        const end = () => {
          socket.destroy();
          upstream.destroy();
        };
        socket.on('error', end).on('close', end);
        upstream.on('error', end).on('close', end);
      });
      await new Promise(resolve => proxy.listen(proxyPort, '127.0.0.1', resolve));
      t.after(async () => {
        for (const socket of sockets) socket.destroy();
        await new Promise(resolve => proxy.close(resolve));
      });
      await gateway.until('Threatlint web app:');
      const health = await fetch(`http://127.0.0.1:${port}/healthz`);
      assert.equal(health.status, 200);
      assert.deepEqual(await health.json(), { status: 'ok', database: 'ok', documents: 'ok' });
      assert.ok((await tables()).includes('documents_imports'));
      gateway.child.kill('SIGTERM');
      const { code, output } = await gateway.result();
      assert.equal(code, 0, output);
      assert.equal(fs.existsSync(path.join(gateway.root, 'state', 'gateway.lock')), false);
    });

    it('Scenario: Given a running gateway on a database when a second gateway with another state directory starts on it then it is refused with the one-gateway message and changes nothing', async t => {
      const { url } = await schemaUrl(t);
      const port = await freePort();
      const first = startGatewayProcess(t, gatewayEnv(url, port));
      await first.until('Threatlint web app:');
      const secondPort = await freePort();
      const second = startGatewayProcess(
        t,
        gatewayEnv(url, secondPort, { THREATLINT_DATABASE_WAIT_SECONDS: '0' }),
      );
      const { code, output } = await second.result();
      assert.equal(code, 1, output);
      assert.match(
        output,
        /The PostgreSQL database could not be prepared: Another Threatlint gateway is using this database \(schema threatlint_entry_[0-9a-f]+\)\. Only one gateway may use a database/,
      );
      assert.equal(fs.existsSync(path.join(second.root, 'state', 'gateway.lock')), false);
      const health = await fetch(`http://127.0.0.1:${port}/healthz`);
      assert.equal(health.status, 200, 'the first gateway keeps serving');
      first.child.kill('SIGTERM');
      assert.equal((await first.result()).code, 0);
    });

    it('Scenario: Given a running gateway whose lock session ends when another gateway takes the lock first then the gateway reports it was superseded and exits 1 so that systemd restarts it', async t => {
      const { url } = await schemaUrl(t);
      const schema = new URL(url).searchParams.get('options').split('=')[1];
      const port = await freePort();
      const gateway = startGatewayProcess(t, gatewayEnv(url, port));
      await gateway.until('Threatlint web app:');
      const { Client } = require('pg');
      const other = new Client({ connectionString: DATABASE.href });
      await other.connect();
      t.after(() => other.end());
      // PostgreSQL ends the gateway's lock session; "another gateway" takes the lock at once.
      const ended = await other.query(
        "SELECT pg_terminate_backend(pid) AS ended FROM pg_locks WHERE locktype = 'advisory' AND classid = $1 AND objsubid = 2 AND objid = $2::bigint & 4294967295 AND granted",
        [GATEWAY_LOCK_CLASS, schemaLockKey(schema)],
      );
      assert.deepEqual(ended.rows, [{ ended: true }]);
      const taken = await other.query('SELECT pg_try_advisory_lock($1, $2) AS locked', [
        GATEWAY_LOCK_CLASS,
        schemaLockKey(schema),
      ]);
      assert.equal(taken.rows[0].locked, true);
      const { code, output } = await gateway.result();
      assert.equal(code, 1, output);
      assert.match(output, /connection holding this gateway's database lock was lost/);
      assert.match(
        output,
        /This gateway lost its database lock and another gateway holds it now\. It refuses every change from now on and stops/,
      );
      assert.equal(fs.existsSync(path.join(gateway.root, 'state', 'gateway.lock')), false);
    });

    it('Scenario: Given another gateway holding the state directory when a database gateway starts then the database gets no table and no document', async t => {
      const { url, tables } = await schemaUrl(t);
      const gateway = startGatewayProcess(t, root => {
        fs.mkdirSync(path.join(root, 'state'), { recursive: true });
        fs.writeFileSync(
          path.join(root, 'state', 'gateway.lock'),
          JSON.stringify({ pid: process.pid, token: 'other-gateway' }),
        );
        fs.writeFileSync(path.join(root, 'state', 'identities.json'), '{"version":3}\n');
        return { THREATLINT_DATABASE_URL: url };
      });
      const { code, output } = await gateway.result();
      assert.equal(code, 1, output);
      assert.match(output, /Profile state is in use/);
      assert.deepEqual(await tables(), [], 'nothing was migrated or imported');
    });
  },
);
