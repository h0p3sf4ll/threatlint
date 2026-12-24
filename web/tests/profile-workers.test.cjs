'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const {
  createProfileWorkers,
  profileEnvironment,
  containerArguments,
  probeWorkerActivity,
  recoverNamespace,
  IDLE_TIMEOUT_MS,
} = require('../lib/profile-workers.cjs');

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-worker-tests-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

it('gives process workers isolated homes and CLI stores without inheriting gateway credentials or runtime injection', t => {
  const root = directory(t),
    home = path.join(root, 'profile-a');
  const parent = {
    PATH: '/trusted/bin',
    SystemRoot: 'C:\\Windows',
    LANG: 'en_US.UTF-8',
    HOME: '/operator',
    USERPROFILE: '/operator',
    APPDATA: '/operator/config',
    THREATLINT_HOME: '/operator/secrets',
    ANTHROPIC_API_KEY: 'private-anthropic',
    OPENAI_API_KEY: 'private-openai',
    AWS_ACCESS_KEY_ID: 'private-aws',
    AWS_SECRET_ACCESS_KEY: 'private-aws-secret',
    AWS_SESSION_TOKEN: 'private-session',
    AWS_PROFILE: 'operator',
    GH_TOKEN: 'private-github',
    GITHUB_TOKEN: 'private-github',
    THREATLINT_SNOW_CLIENT_SECRET: 'private-snow',
    THREATLINT_SUPABASE_SECRET_KEY: 'sb_secret_private',
    THREATLINT_SUPABASE_ENCRYPTION_KEY: 'private-records-key',
    THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS: 'private-previous-key',
    NODE_OPTIONS: '--require /operator/inject.cjs',
    NODE_PATH: '/operator/modules',
    PYTHONPATH: '/operator/python',
    HTTPS_PROXY: 'https://user:password@example.test',
    THREATLINT_WORKER_TOKEN: 'private-worker-token',
  };
  const first = profileEnvironment(home, parent),
    second = profileEnvironment(path.join(root, 'profile-b'), parent);
  assert.equal(first.PATH, parent.PATH);
  assert.equal(first.SystemRoot, parent.SystemRoot);
  assert.equal(first.HOME, home);
  assert.equal(first.USERPROFILE, home);
  assert.equal(first.PYTHON_KEYRING_BACKEND, 'keyring.backends.null.Keyring');
  assert.equal(first.GIT_CONFIG_NOSYSTEM, '1');
  assert.equal(first.PORT, '0');
  for (const key of [
    'ANTHROPIC_API_KEY',
    'OPENAI_API_KEY',
    'AWS_ACCESS_KEY_ID',
    'AWS_SECRET_ACCESS_KEY',
    'AWS_SESSION_TOKEN',
    'AWS_PROFILE',
    'GH_TOKEN',
    'GITHUB_TOKEN',
    'THREATLINT_SNOW_CLIENT_SECRET',
    'THREATLINT_SUPABASE_SECRET_KEY',
    'THREATLINT_SUPABASE_ENCRYPTION_KEY',
    'THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS',
    'NODE_OPTIONS',
    'NODE_PATH',
    'PYTHONPATH',
    'HTTPS_PROXY',
    'THREATLINT_WORKER_TOKEN',
  ])
    assert.equal(Object.hasOwn(first, key), false, key);
  for (const key of [
    'HOME',
    'USERPROFILE',
    'APPDATA',
    'LOCALAPPDATA',
    'XDG_CONFIG_HOME',
    'XDG_DATA_HOME',
    'XDG_CACHE_HOME',
    'THREATLINT_HOME',
    'THREATLINT_STATE_DIR',
    'CODEX_HOME',
    'CLAUDE_CONFIG_DIR',
    'GH_CONFIG_DIR',
    'AWS_CONFIG_FILE',
    'AWS_SHARED_CREDENTIALS_FILE',
    'TEMP',
    'TMP',
    'TMPDIR',
  ]) {
    const relative = path.relative(home, first[key]);
    assert.equal(
      relative.startsWith('..') || path.isAbsolute(relative),
      false,
      `${key} escapes the profile`,
    );
    assert.notEqual(first[key], second[key], `${key} is shared between profiles`);
  }
  assert.equal(parent.HOME, '/operator');
});

it('passes the operator review-set limits to process and container workers, and nothing when they are unset', () => {
  const home = '/profiles/profile-a';
  const parent = {
    PATH: '/trusted/bin',
    THREATLINT_REVIEW_SETS: '3',
    THREATLINT_REVIEW_SLOTS: '6',
    THREATLINT_BATCH_CONCURRENCY: '5',
  };
  const env = profileEnvironment(home, parent);
  assert.equal(env.THREATLINT_REVIEW_SETS, '3');
  assert.equal(env.THREATLINT_REVIEW_SLOTS, '6');
  assert.equal(Object.hasOwn(env, 'THREATLINT_BATCH_CONCURRENCY'), false);
  const unset = profileEnvironment(home, { PATH: '/trusted/bin' });
  assert.equal(Object.hasOwn(unset, 'THREATLINT_REVIEW_SETS'), false);
  assert.equal(Object.hasOwn(unset, 'THREATLINT_REVIEW_SLOTS'), false);

  const names = {
    name: 'p',
    network: 'p-net',
    volume: 'p-home',
    image: 'threatlint-profile:local',
  };
  const args = containerArguments(names, parent);
  const values = args.filter((_, index) => args[index - 1] === '--env');
  assert.ok(values.includes('THREATLINT_REVIEW_SETS=3'));
  assert.ok(values.includes('THREATLINT_REVIEW_SLOTS=6'));
  assert.equal(
    values.some(value => value.startsWith('THREATLINT_BATCH_CONCURRENCY')),
    false,
  );
  assert.equal(args.at(-1), 'threatlint-profile:local');
  assert.doesNotMatch(containerArguments(names, {}).join(' '), /THREATLINT_REVIEW_/);
});

it('passes the permission to reach private networks to a worker only as the value that grants it', () => {
  const key = 'THREATLINT_SCM_ALLOW_PRIVATE_HOSTS';
  for (const [value, expected] of [
    ['1', '1'],
    ['true', undefined],
    [undefined, undefined],
  ]) {
    const parent = { PATH: '/trusted/bin', [key]: value };
    assert.equal(profileEnvironment('/profiles/p', parent)[key], expected);
    assert.equal(
      containerArguments({ image: 'i' }, parent).find(item => String(item).startsWith(key)),
      expected && `${key}=1`,
    );
  }
});

it('accepts exactly the review-set limits a worker accepts, and refuses the others when the gateway starts', async t => {
  const { createReviewSetRegistry } = require('../lib/review-set-registry.cjs');
  const { createReviewSlots } = require('../lib/concurrency.cjs');
  const keys = ['THREATLINT_REVIEW_SETS', 'THREATLINT_REVIEW_SLOTS', 'THREATLINT_PROFILE_WORKER'];
  const saved = Object.fromEntries(keys.map(key => [key, process.env[key]]));
  t.after(() => {
    for (const key of keys)
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
  });
  // What a hosted worker does with the value the gateway hands it, at module load.
  const worker = {
    THREATLINT_REVIEW_SETS: () => createReviewSetRegistry().limits.sets,
    THREATLINT_REVIEW_SLOTS: () => createReviewSlots().limit,
  };
  process.env.THREATLINT_PROFILE_WORKER = '1';
  for (const key of Object.keys(worker))
    for (const value of ['0', '1', '3', ' 3 ', '8', '9', '16', '17', 'abc', '3.5', '-2']) {
      for (const other of Object.keys(worker)) delete process.env[other];
      let accepted;
      try {
        process.env[key] = value;
        accepted = worker[key]();
      } catch {
        accepted = null;
      }
      const parent = { PATH: '/trusted/bin', [key]: value };
      const gateway = () =>
        createProfileWorkers({ directory: '/unused', mode: 'process', sweepIntervalMs: 0 });
      if (accepted === null) {
        const named = { message: new RegExp(`^${key} must be an integer from 1 to (8|16)$`) };
        assert.throws(() => profileEnvironment('/profiles/p', parent), named, `${key}=${value}`);
        assert.throws(() => containerArguments({ image: 'i' }, parent), named);
        // The gateway itself does not start, so no user's Workbench is left failing to.
        assert.throws(gateway, named);
      } else {
        assert.equal(profileEnvironment('/profiles/p', parent)[key], String(accepted));
        assert.ok(containerArguments({ image: 'i' }, parent).includes(`${key}=${accepted}`));
        await gateway().close();
      }
    }
});

it('uses named home volumes, separate networks, loopback ports and restricted container privileges', () => {
  const args = containerArguments({
    name: 'profile-a',
    network: 'profile-a-net',
    volume: 'profile-a-home',
    image: 'threatlint-profile:local',
  });
  const value = option => args[args.indexOf(option) + 1];
  assert.equal(value('--name'), 'profile-a');
  assert.equal(value('--network'), 'profile-a-net');
  assert.equal(value('--mount'), 'type=volume,source=profile-a-home,target=/home/threatlint');
  assert.equal(value('--publish'), '127.0.0.1::3000');
  assert.ok(args.includes('--read-only'));
  assert.ok(args.includes('--cap-drop=ALL'));
  assert.equal(value('--security-opt'), 'no-new-privileges');
  assert.equal(value('--pids-limit'), '256');
  assert.ok(Number(value('--cpus')) > 0);
  assert.match(value('--memory'), /^\d+[mg]$/);
  assert.match(value('--tmpfs'), /^\/tmp:.*nosuid.*nodev/);
  assert.equal(args.includes('--privileged'), false);
  assert.equal(args.includes('--volume'), false);
  assert.equal(args.includes('-v'), false);
  assert.doesNotMatch(args.join(' '), /type=bind|docker\.sock|host\.docker|--network host/);
  assert.ok(args.includes('PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring'));
  assert.ok(args.includes('THREATLINT_WORKER_STDIN=1'));
  assert.equal(args.at(-1), 'threatlint-profile:local');
  const other = containerArguments({
    name: 'profile-b',
    network: 'profile-b-net',
    volume: 'profile-b-home',
    image: 'threatlint-profile:local',
  });
  assert.notEqual(value('--network'), other[other.indexOf('--network') + 1]);
  assert.notEqual(value('--mount'), other[other.indexOf('--mount') + 1]);
});

it('builds the profile image with an unprivileged runtime user and no gateway entry point', () => {
  const dockerfile = fs.readFileSync(path.join(__dirname, '../../Dockerfile.web'), 'utf8');
  const runtimeUser = [...dockerfile.matchAll(/^USER\s+(.+)$/gm)].at(-1)?.[1].trim();
  assert.ok(runtimeUser && !/^(?:root|0)(?::|$)/.test(runtimeUser));
  assert.match(dockerfile, /CMD\s+\["node",\s*"web\/profile-worker\.cjs"\]/);
  assert.match(dockerfile, /chown[^\r\n]*\/home\/threatlint/);
});

it('rejects invalid modes, namespaces, worker limits, and profile IDs before starting a runtime', async t => {
  const root = directory(t);
  for (const options of [
    { mode: 'shared' },
    { namespace: '../escape' },
    { namespace: '' },
    { maxWorkers: 0 },
    { maxWorkers: 101 },
    { maxWorkers: 1.5 },
    { idleTimeoutMs: 0 },
    { sweepIntervalMs: -1 },
    { startWorker: true },
    { activityProbe: null },
  ]) {
    assert.throws(() => createProfileWorkers({ directory: root, ...options }));
  }
  const manager = createProfileWorkers({ directory: root, mode: 'process' });
  try {
    for (const id of ['../escape', 'not-a-uuid', 'a'.repeat(37), ''])
      await assert.rejects(manager.get({ id }), /Invalid profile ID/);
  } finally {
    await manager.close();
  }
  await assert.rejects(manager.get({ id: '00000000-0000-4000-8000-000000000001' }), /closed/);
});

const profile = index => ({ id: `00000000-0000-4000-8000-${String(index).padStart(12, '0')}` });
function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}
function runtimeFixture(t, options = {}) {
  let time = 0;
  const states = new Map(),
    started = [],
    stopped = [];
  const startWorker = async user => {
    started.push(user.id);
    const state = { id: user.id, busy: false, alive: true, stopError: false, activity: null };
    states.set(user.id, state);
    return {
      id: user.id,
      alive: () => state.alive,
      stop: async () => {
        if (state.stopError) throw new Error('Runtime unavailable');
        state.alive = false;
        stopped.push(user.id);
      },
    };
  };
  const manager = createProfileWorkers({
    directory: directory(t),
    maxWorkers: 1,
    sweepIntervalMs: 0,
    now: () => time,
    startWorker,
    activityProbe: async worker => {
      const state = states.get(worker.id);
      return state.activity ? state.activity() : { busy: state.busy };
    },
    ...options,
  });
  t.after(() => manager.close());
  return {
    manager,
    states,
    started,
    stopped,
    time: value => {
      time = value;
    },
    startWorker,
  };
}

it('reuses a slot after an idle profile leaves while retaining leases for every open client', async t => {
  const { manager, stopped } = runtimeFixture(t);
  const first = await manager.acquire(profile(1));
  const secondTab = await manager.acquire(profile(1));
  assert.strictEqual(secondTab.worker, first.worker);
  first.release();
  first.release();
  await assert.rejects(
    manager.acquire(profile(2)),
    error => error.status === 503 && error.retryAfter === 30 && error.code === 'profile_capacity',
  );
  assert.deepEqual(stopped, []);
  secondTab.release();
  const replacement = await manager.acquire(profile(2));
  assert.equal(replacement.worker.id, profile(2).id);
  assert.deepEqual(stopped, [profile(1).id]);
  replacement.release();
});

it('never evicts detached jobs or a worker whose activity cannot be established', async t => {
  const { manager, states, started, stopped } = runtimeFixture(t);
  const first = await manager.acquire(profile(1));
  first.release();
  const state = states.get(profile(1).id);
  for (const activity of [
    () => ({ busy: true }),
    () => ({}),
    () => ({ busy: 'false' }),
    () => null,
    () => {
      throw new Error('Activity unavailable');
    },
  ]) {
    state.activity = activity;
    await assert.rejects(manager.acquire(profile(2)), error => error.status === 503);
    assert.deepEqual(stopped, []);
    assert.deepEqual(started, [profile(1).id]);
  }
  state.activity = () => ({ busy: false });
  const next = await manager.acquire(profile(2));
  next.release();
  assert.deepEqual(stopped, [profile(1).id]);
});

it('evicts the least recently used safe idle worker rather than an older busy worker', async t => {
  const { manager, states, stopped, time } = runtimeFixture(t, { maxWorkers: 3 });
  await manager.get(profile(1));
  time(100);
  await manager.get(profile(2));
  time(200);
  await manager.get(profile(3));
  time(300);
  await manager.get(profile(2));
  states.get(profile(1).id).busy = true;
  const newcomer = await manager.acquire(profile(4));
  newcomer.release();
  assert.deepEqual(stopped, [profile(3).id]);
  assert.equal(states.get(profile(1).id).alive, true);
  assert.equal(states.get(profile(2).id).alive, true);
});

it('sweeps expired idle workers while preserving clients and background jobs', async t => {
  const { manager, states, stopped, time } = runtimeFixture(t, { maxWorkers: 3 });
  const client = await manager.acquire(profile(1));
  await manager.get(profile(2));
  await manager.get(profile(3));
  states.get(profile(3).id).busy = true;
  time(IDLE_TIMEOUT_MS - 1);
  assert.equal(await manager.sweep(), 0);
  time(IDLE_TIMEOUT_MS);
  assert.equal(await manager.sweep(), 1);
  assert.deepEqual(stopped, [profile(2).id]);
  states.get(profile(3).id).busy = false;
  assert.equal(await manager.sweep(), 1);
  client.release();
  assert.equal(await manager.sweep(), 0, 'releasing a client starts a fresh idle interval');
  time(IDLE_TIMEOUT_MS * 2);
  assert.equal(await manager.sweep(), 1);
});

it('stops one profile’s busy worker on request, which eviction never does, and starts it afresh later', async t => {
  const { manager, states, started, stopped } = runtimeFixture(t, { maxWorkers: 2 });
  const member = await manager.acquire(profile(1));
  await manager.get(profile(2));
  // Review sets running in it keep the worker busy, and an open page holds a lease.
  states.get(profile(1).id).busy = true;
  assert.equal(await manager.stopProfile(profile(3).id), false, 'no worker, nothing to stop');
  assert.equal(await manager.stopProfile(profile(1).id), true);
  assert.deepEqual(stopped, [profile(1).id], 'only that profile stops');
  assert.equal(states.get(profile(2).id).alive, true);
  member.release();
  assert.equal(await manager.stopProfile(profile(1).id), false, 'already stopped');
  const again = await manager.acquire(profile(1));
  assert.notStrictEqual(again.worker, member.worker, 'a later request starts a fresh worker');
  assert.deepEqual(started, [profile(1).id, profile(2).id, profile(1).id]);
  again.release();
  states.get(profile(1).id).stopError = true;
  assert.equal(await manager.stopProfile(profile(1).id), false, 'a stop that fails is reported');
  assert.equal(
    (await manager.acquire(profile(1))).worker,
    again.worker,
    'and leaves it in service',
  );
  states.get(profile(1).id).stopError = false;
  await manager.close();
  assert.equal(await manager.stopProfile(profile(2).id), false, 'a closed manager stops nothing');
});

it('reserves capacity and shares readiness while concurrent requests start the same profile', async t => {
  const ready = deferred(),
    entered = deferred();
  let launches = 0;
  const fixture = runtimeFixture(t, {
    startWorker: async user => {
      launches++;
      entered.resolve();
      await ready.promise;
      return fixture.startWorker(user);
    },
  });
  const first = fixture.manager.acquire(profile(1));
  const second = fixture.manager.acquire(profile(1));
  await entered.promise;
  await assert.rejects(fixture.manager.acquire(profile(2)), error => error.status === 503);
  assert.equal(launches, 1);
  ready.resolve();
  const [a, b] = await Promise.all([first, second]);
  assert.strictEqual(a.worker, b.worker);
  a.release();
  await assert.rejects(fixture.manager.acquire(profile(2)), error => error.status === 503);
  b.release();
  const next = await fixture.manager.acquire(profile(2));
  next.release();
  assert.equal(launches, 2);
});

it('serializes new leases behind an eviction decision so callers never receive a stopped worker', async t => {
  const checked = deferred(),
    answer = deferred();
  const { manager, states, stopped } = runtimeFixture(t);
  const first = await manager.acquire(profile(1));
  first.release();
  states.get(profile(1).id).activity = async () => {
    checked.resolve();
    return answer.promise;
  };
  const replacement = manager.acquire(profile(2));
  await checked.promise;
  const returning = manager.acquire(profile(1));
  const rejected = assert.rejects(returning, error => error.status === 503);
  answer.resolve({ busy: false });
  const current = await replacement;
  await rejected;
  assert.equal(current.worker.id, profile(2).id);
  assert.deepEqual(stopped, [profile(1).id]);
  current.release();
});

it('retains a capacity reservation when the runtime cannot confirm successful teardown', async t => {
  const { manager, states, started } = runtimeFixture(t);
  const first = await manager.acquire(profile(1));
  first.release();
  states.get(profile(1).id).stopError = true;
  await assert.rejects(manager.acquire(profile(2)), error => error.status === 503);
  const stillLive = await manager.acquire(profile(1));
  assert.strictEqual(stillLive.worker, first.worker);
  assert.deepEqual(started, [profile(1).id]);
  states.get(profile(1).id).stopError = false;
  stillLive.release();
});

it('frees capacity after failed startup and supports repeated close calls', async t => {
  let attempts = 0;
  const fixture = runtimeFixture(t, {
    startWorker: user => {
      if (++attempts === 1) throw new Error('Startup failed');
      return fixture.startWorker(user);
    },
  });
  await assert.rejects(fixture.manager.acquire(profile(1)), /Startup failed/);
  const next = await fixture.manager.acquire(profile(2));
  assert.equal(next.worker.id, profile(2).id);
  next.release();
  await Promise.all([fixture.manager.close(), fixture.manager.close()]);
  await assert.rejects(fixture.manager.acquire(profile(2)), /closed/);
});

it('waits for a pending startup during close and never returns its worker to an awaiting client', async t => {
  const entered = deferred(),
    ready = deferred();
  const fixture = runtimeFixture(t, {
    startWorker: async user => {
      entered.resolve();
      await ready.promise;
      return fixture.startWorker(user);
    },
  });
  const pending = fixture.manager.acquire(profile(1));
  await entered.promise;
  const rejected = assert.rejects(pending, /closed/);
  const closing = fixture.manager.close();
  ready.resolve();
  await Promise.all([closing, rejected]);
  assert.deepEqual(fixture.stopped, [profile(1).id]);
});

it('retains failed-startup capacity until uncertain cleanup is confirmed, including during close', async t => {
  let mayClean = false,
    cleanupCalls = 0,
    launches = 0;
  const cleanup = async () => {
    cleanupCalls++;
    if (!mayClean) throw new Error('Docker unavailable');
  };
  const fixture = runtimeFixture(t, {
    startWorker: user => {
      if (++launches === 1)
        throw Object.assign(new Error('Unconfirmed startup cleanup'), {
          code: 'profile_cleanup_pending',
          cleanup,
        });
      return fixture.startWorker(user);
    },
  });
  await assert.rejects(fixture.manager.acquire(profile(1)), /Unconfirmed startup cleanup/);
  await assert.rejects(fixture.manager.acquire(profile(2)), error => error.status === 503);
  await assert.rejects(fixture.manager.acquire(profile(1)), error => error.status === 503);
  assert.equal(launches, 1, 'an uncertain container still occupies the only slot');
  assert.equal(cleanupCalls, 2);
  mayClean = true;
  const next = await fixture.manager.acquire(profile(2));
  next.release();
  assert.equal(launches, 2);
  assert.equal(cleanupCalls, 3);

  let closeCleanup = 0;
  const orphan = runtimeFixture(t, {
    startWorker: () => {
      throw Object.assign(new Error('Orphaned startup'), {
        cleanup: async () => {
          closeCleanup++;
        },
      });
    },
  });
  await assert.rejects(orphan.manager.acquire(profile(1)), /Orphaned startup/);
  await orphan.manager.close();
  assert.equal(closeCleanup, 1, 'close retries cleanup despite the rejected readiness promise');
});

it('completes namespace recovery once before concurrent admissions and retries a failed inventory safely', async t => {
  const entered = deferred(),
    ready = deferred();
  let calls = 0;
  const fixture = runtimeFixture(t, {
    maxWorkers: 2,
    recoverRuntime: async () => {
      calls++;
      entered.resolve();
      await ready.promise;
    },
  });
  const first = fixture.manager.acquire(profile(1)),
    second = fixture.manager.acquire(profile(2));
  await entered.promise;
  assert.deepEqual(fixture.started, []);
  ready.resolve();
  const clients = await Promise.all([first, second]);
  clients.forEach(client => client.release());
  assert.equal(calls, 1);
  assert.equal(fixture.started.length, 2);

  let inventories = 0;
  const retry = runtimeFixture(t, {
    recoverRuntime: async () => {
      if (++inventories === 1) throw new Error('Inventory unavailable');
    },
  });
  await assert.rejects(retry.manager.acquire(profile(1)), /Inventory unavailable/);
  assert.deepEqual(retry.started, []);
  const accepted = await retry.manager.acquire(profile(1));
  accepted.release();
  assert.equal(inventories, 2);
});

it('recovers only exact owned stable container/network names and never removes profile volumes or unrelated resources', async () => {
  const own = `threatlint-production-${profile(1).id}`,
    other = `threatlint-other-${profile(2).id}`;
  const unrelated = [
    other,
    `${own}-abcd1234`,
    'threatlint-production-not-a-profile',
    'unrelated-application',
  ];
  const commands = [];
  await recoverNamespace('production', async (command, args, options) => {
    assert.equal(command, 'docker');
    assert.ok(options.timeout > 0 && options.timeout <= 15000);
    commands.push(args);
    if (args[0] === 'container' && args[1] === 'ls')
      return { stdout: [own, ...unrelated].join('\n') };
    if (args[0] === 'network' && args[1] === 'ls')
      return { stdout: [own, ...unrelated].map(value => `${value}-net`).join('\n') };
    return { stdout: '' };
  });
  assert.deepEqual(
    commands.filter(args => args[0] === 'rm'),
    [['rm', '--force', own]],
  );
  assert.deepEqual(
    commands.filter(args => args[0] === 'network' && args[1] === 'rm'),
    [['network', 'rm', `${own}-net`]],
  );
  assert.equal(
    commands.some(
      args => args.includes('volume') || args.includes('--volumes') || args.includes('-v'),
    ),
    false,
  );
  await assert.rejects(
    recoverNamespace('../invalid', async () =>
      assert.fail('invalid namespace must not run Docker'),
    ),
    /namespace/,
  );
});

it('refuses namespace recovery when container removal is uncertain', async () => {
  const own = `threatlint-production-${profile(1).id}`;
  const commands = [];
  await assert.rejects(
    recoverNamespace('production', async (_command, args) => {
      commands.push(args);
      if (args[0] === 'rm') throw new Error('Removal failed');
      if (args[0] === 'container' && args[1] === 'ls') return { stdout: own };
      throw new Error('Must not proceed to network cleanup');
    }),
    /could not be stopped/,
  );
  assert.equal(
    commands.some(args => args[0] === 'network'),
    false,
  );
});

it('uses the internal worker token and internal Host when probing runtime activity', async t => {
  let status = 200,
    body = '{"busy":false}',
    headers;
  const server = http.createServer((request, response) => {
    headers = request.headers;
    assert.equal(request.url, '/internal/activity');
    response.writeHead(status, { 'Content-Type': 'application/json' });
    response.end(body);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const worker = { port: server.address().port, workerPort: 3000, token: 'internal-only-token' };
  assert.deepEqual(await probeWorkerActivity(worker), { busy: false });
  assert.equal(headers.host, '127.0.0.1:3000');
  assert.equal(headers['x-threatlint-worker'], worker.token);
  for (const value of ['not json', '{"busy":"false"}', '{"unrelated":true}', 'x'.repeat(4097)]) {
    body = value;
    assert.equal(await probeWorkerActivity(worker), null);
  }
  status = 403;
  body = '{"busy":false}';
  assert.equal(await probeWorkerActivity(worker), null);
});

it('never gives a worker the gateway database URL or PostgreSQL credentials, in process or Docker mode', t => {
  const home = path.join(directory(t), 'profile-a');
  const database = {
    THREATLINT_DATABASE_URL: 'postgres://threatlint:private-db-pass@127.0.0.1:5432/threatlint',
    DATABASE_URL: 'postgres://threatlint:private-db-pass@127.0.0.1:5432/threatlint',
    PGPASSWORD: 'private-db-pass',
    PGUSER: 'threatlint',
    PGHOST: '127.0.0.1',
    PGDATABASE: 'threatlint',
    PGSERVICEFILE: '/operator/pg_service.conf',
  };
  const environment = profileEnvironment(home, { PATH: '/trusted/bin', ...database });
  for (const key of Object.keys(database))
    assert.equal(Object.hasOwn(environment, key), false, key);
  assert.equal(JSON.stringify(environment).includes('private-db-pass'), false);
  const prior = process.env.THREATLINT_DATABASE_URL;
  process.env.THREATLINT_DATABASE_URL = database.THREATLINT_DATABASE_URL;
  t.after(() => {
    if (prior === undefined) delete process.env.THREATLINT_DATABASE_URL;
    else process.env.THREATLINT_DATABASE_URL = prior;
  });
  assert.equal(Object.hasOwn(profileEnvironment(home), 'THREATLINT_DATABASE_URL'), false);
  const args = containerArguments({
    name: 'profile-a',
    network: 'profile-a-net',
    volume: 'profile-a-home',
    image: 'threatlint-profile:local',
  });
  assert.doesNotMatch(args.join(' '), /DATABASE|PGPASS|PGUSER|PGHOST|postgres:/);
  // Every --env names its value: a bare `--env NAME` would copy NAME from the gateway's environment.
  for (const [index, value] of args.entries())
    if (value === '--env') assert.match(args[index + 1], /^[A-Z][A-Z0-9_]*=/);
});

/** The THREATLINT_SNOW_* variables of a worker environment or of `docker run` --env arguments. */
const snowVariables = entries =>
  Object.fromEntries(entries.filter(([name]) => name.startsWith('THREATLINT_SNOW_')));
const containerEnvironment = args =>
  args.flatMap((value, index) =>
    value === '--env' ? [args[index + 1].split(/=(.*)/s).slice(0, 2)] : [],
  );
const containerOf = parent =>
  containerArguments({
    name: 'profile-a',
    network: 'profile-a-net',
    volume: 'profile-a-home',
    image: 'threatlint-profile:local',
    ...(parent ? { parent } : {}),
  });
// The gateway's ServiceNow settings, with values a worker accepts, among its credentials.
const SNOW_GATEWAY = {
  PATH: '/trusted/bin',
  THREATLINT_SNOW_ISST_TABLE: ' u_example_infosec_task ',
  THREATLINT_SNOW_ALLOWED_HOSTS:
    ' Snow.Contoso.Example ,https://evil.example.test,snow.contoso.example,user@x.example,acme.example:8443,,itsm.acme.example',
  THREATLINT_SNOW_INSTANCE: 'https://snow.contoso.example',
  THREATLINT_SNOW_CLIENT_ID: 'private-client-id',
  THREATLINT_SNOW_CLIENT_SECRET: 'private-snow-secret',
  THREATLINT_SNOW_FP_STATE: '7',
  THREATLINT_SNOW_VIEW: 'Operator',
};
const SNOW_FORWARDED = {
  THREATLINT_SNOW_ISST_TABLE: 'u_example_infosec_task',
  THREATLINT_SNOW_ALLOWED_HOSTS: 'snow.contoso.example,itsm.acme.example',
};

it('Scenario: Given the gateway sets the ISST table and custom ServiceNow hosts among its ServiceNow credentials, when a process worker environment is built, then it receives the table and the valid host names only, and no credential or other ServiceNow variable', t => {
  const environment = profileEnvironment(path.join(directory(t), 'profile-a'), SNOW_GATEWAY);
  assert.deepEqual(snowVariables(Object.entries(environment)), SNOW_FORWARDED);
  assert.equal(JSON.stringify(environment).includes('private-'), false);
});

it('Scenario: Given the same gateway, when a container worker is started, then its docker run arguments pass the table and the valid host names as --env NAME=value, and no credential or other ServiceNow variable', () => {
  const args = containerOf(SNOW_GATEWAY);
  assert.deepEqual(snowVariables(containerEnvironment(args)), SNOW_FORWARDED);
  assert.doesNotMatch(args.join(' '), /private-|CLIENT_|_INSTANCE|FP_STATE|SNOW_VIEW/);
  assert.equal(args.at(-1), 'threatlint-profile:local');
});

it('Scenario: Given the gateway process environment holds the settings, when the worker environments are built without an explicit parent, then both modes read them from the gateway', t => {
  const names = ['THREATLINT_SNOW_ISST_TABLE', 'THREATLINT_SNOW_ALLOWED_HOSTS'];
  const prior = Object.fromEntries(names.map(name => [name, process.env[name]]));
  t.after(() => {
    for (const name of names)
      if (prior[name] === undefined) delete process.env[name];
      else process.env[name] = prior[name];
  });
  Object.assign(process.env, SNOW_FORWARDED);
  const home = path.join(directory(t), 'profile-a');
  assert.deepEqual(snowVariables(Object.entries(profileEnvironment(home))), SNOW_FORWARDED);
  assert.deepEqual(snowVariables(containerEnvironment(containerOf())), SNOW_FORWARDED);
});

it('Scenario: Given ISST table and host values a worker would refuse or could never match, when the worker environments are built, then neither variable is passed on', t => {
  const home = path.join(directory(t), 'profile-a');
  for (const table of ['task', 'Bad Table', 'x', '9table', 'u_table;rm', 'a'.repeat(81), ''])
    for (const hosts of ['https://snow.contoso.example', 'user@snow.contoso.example', ' , ', ''])
      for (const environment of [
        Object.entries(
          profileEnvironment(home, {
            THREATLINT_SNOW_ISST_TABLE: table,
            THREATLINT_SNOW_ALLOWED_HOSTS: hosts,
          }),
        ),
        containerEnvironment(
          containerOf({ THREATLINT_SNOW_ISST_TABLE: table, THREATLINT_SNOW_ALLOWED_HOSTS: hosts }),
        ),
      ])
        assert.deepEqual(snowVariables(environment), {}, `${table} | ${hosts}`);
});

it('Scenario: Given the host names a worker receives, when that worker checks an instance URL on one of them, then it accepts it', t => {
  const { validateInstanceUrl } = require('../lib/servicenow-credentials.cjs');
  const prior = process.env.THREATLINT_SNOW_ALLOWED_HOSTS;
  t.after(() => {
    if (prior === undefined) delete process.env.THREATLINT_SNOW_ALLOWED_HOSTS;
    else process.env.THREATLINT_SNOW_ALLOWED_HOSTS = prior;
  });
  const home = path.join(directory(t), 'profile-a');
  process.env.THREATLINT_SNOW_ALLOWED_HOSTS = profileEnvironment(
    home,
    SNOW_GATEWAY,
  ).THREATLINT_SNOW_ALLOWED_HOSTS;
  for (const host of ['snow.contoso.example', 'itsm.acme.example'])
    assert.equal(validateInstanceUrl(`https://${host}`), `https://${host}`);
});

it('says that work runs in a worker only when that worker says so', async t => {
  const { manager, states } = runtimeFixture(t);
  const { id } = profile(1);
  assert.equal(await manager.isWorking(id), false, 'no worker');
  const client = await manager.acquire(profile(1));
  client.release();
  for (const [answer, working] of [
    [{ busy: true, working: true }, true],
    [{ busy: true, working: false }, false],
    [{ busy: true }, false],
    [null, false],
  ]) {
    states.get(id).activity = () => answer;
    assert.equal(await manager.isWorking(id), working, JSON.stringify(answer));
  }
});

it('leases only a worker that is already running, never starts one, and a sync lease neither counts as use nor lets the worker be retired', async t => {
  const { manager, started, stopped, time } = runtimeFixture(t, { maxWorkers: 2 });
  assert.equal(manager.leaseIfReady(profile(1).id), null);
  assert.deepEqual(manager.runningIds(), []);
  assert.deepEqual(started, []);
  const client = await manager.acquire({
    ...profile(1),
    displayName: 'Alice',
    company: { organizationId: 'org_Acme123' },
  });
  client.release();
  assert.deepEqual(manager.runningIds(), [profile(1).id]);
  time(IDLE_TIMEOUT_MS - 10);
  const lease = manager.leaseIfReady(profile(1).id);
  assert.strictEqual(lease.worker, client.worker);
  assert.deepEqual(lease.user, {
    id: profile(1).id,
    displayName: 'Alice',
    company: { organizationId: 'org_Acme123' },
  });
  assert.ok(Object.isFrozen(lease.user));
  time(IDLE_TIMEOUT_MS * 2);
  assert.equal(await manager.sweep(), 0, 'a leased worker is never retired');
  lease.release();
  lease.release();
  assert.equal(await manager.sweep(), 1, 'the lease did not postpone idle retirement');
  assert.deepEqual(stopped, [profile(1).id]);
  assert.equal(manager.leaseIfReady(profile(1).id), null);
  assert.deepEqual(started, [profile(1).id]);
});

it('refuses a sync lease on a starting, stopped or closed worker', async t => {
  const ready = deferred(),
    entered = deferred();
  const fixture = runtimeFixture(t, {
    startWorker: async user => {
      entered.resolve();
      await ready.promise;
      return fixture.startWorker(user);
    },
  });
  const pending = fixture.manager.acquire(profile(1));
  await entered.promise;
  assert.equal(fixture.manager.leaseIfReady(profile(1).id), null, 'still starting');
  ready.resolve();
  (await pending).release();
  fixture.states.get(profile(1).id).alive = false;
  assert.equal(fixture.manager.leaseIfReady(profile(1).id), null, 'exited');
  assert.deepEqual(fixture.manager.runningIds(), []);
  fixture.states.get(profile(1).id).alive = true;
  await fixture.manager.close();
  assert.equal(fixture.manager.leaseIfReady(profile(1).id), null, 'closed');
  assert.deepEqual(fixture.manager.runningIds(), []);
});

it('runs beforeRetire with each idle worker and its user before stopping it, and keeps a worker its member used again meanwhile', async t => {
  const calls = [];
  let fixture, returned;
  fixture = runtimeFixture(t, {
    maxWorkers: 2,
    beforeRetire: async (user, worker) => {
      calls.push([user.id, user.displayName, worker.id, fixture.stopped.length]);
      // The hook runs outside the manager's lock: the member's own acquire() is answered meanwhile.
      if (user.id === profile(2).id) returned = await fixture.manager.acquire(profile(2));
    },
  });
  (await fixture.manager.acquire({ ...profile(1), displayName: 'Alice' })).release();
  (await fixture.manager.acquire(profile(2))).release();
  fixture.time(IDLE_TIMEOUT_MS);
  assert.equal(await fixture.manager.sweep(), 1);
  assert.deepEqual(calls, [
    [profile(1).id, 'Alice', profile(1).id, 0],
    [profile(2).id, undefined, profile(2).id, 0],
  ]);
  assert.deepEqual(
    fixture.stopped,
    [profile(1).id],
    'profile 2, acquired by its member during its hook, was kept',
  );
  assert.equal(returned.worker.id, profile(2).id);
  assert.deepEqual(fixture.started, [profile(1).id, profile(2).id], 'nothing was restarted');
  assert.deepEqual(fixture.manager.runningIds(), [profile(2).id]);
  returned.release();
});

/** promise's value, or 'blocked' when it is still pending after ms. */
async function within(promise, ms = 2000) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise(resolve => {
        timer = setTimeout(resolve, ms, 'blocked');
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

it('never makes another member wait for a slow beforeRetire: an active member and a sign-in at capacity are admitted while an idle worker is synced', async t => {
  const hold = deferred(),
    entered = deferred(),
    hooked = [];
  t.after(() => hold.resolve());
  const fixture = runtimeFixture(t, {
    maxWorkers: 2,
    beforeRetire: async user => {
      hooked.push(user.id);
      entered.resolve();
      await hold.promise;
    },
  });
  (await fixture.manager.acquire(profile(1))).release();
  fixture.time(IDLE_TIMEOUT_MS);
  (await fixture.manager.acquire(profile(2))).release();
  const sweeping = fixture.manager.sweep();
  await entered.promise;

  const active = await within(fixture.manager.acquire(profile(2)));
  assert.notEqual(active, 'blocked', "the active member's acquire() did not wait for the hook");
  active.release();
  const newcomer = await within(fixture.manager.acquire(profile(3)));
  assert.notEqual(newcomer, 'blocked', 'a sign-in at capacity did not wait for the hook');
  assert.deepEqual(
    fixture.stopped,
    [profile(1).id],
    'the idle worker being synced gave up its slot',
  );
  assert.deepEqual(hooked, [profile(1).id], 'the capacity eviction ran no hook of its own');
  newcomer.release();

  hold.resolve();
  assert.equal(await sweeping, 0, 'the sweep found its claim already retired');
  assert.deepEqual(fixture.stopped, [profile(1).id]);
});

it('evicts for capacity without running beforeRetire', async t => {
  let calls = 0;
  const fixture = runtimeFixture(t, {
    beforeRetire: async () => {
      calls++;
    },
  });
  (await fixture.manager.acquire(profile(1))).release();
  const newcomer = await fixture.manager.acquire(profile(2));
  newcomer.release();
  assert.deepEqual(fixture.stopped, [profile(1).id]);
  assert.equal(calls, 0);
});

it('keeps a worker that became busy during its beforeRetire; while retiring it took no sync lease and was not listed as running', async t => {
  const seen = [];
  let fixture;
  fixture = runtimeFixture(t, {
    beforeRetire: async user => {
      const lease = fixture.manager.leaseIfReady(user.id);
      lease?.release();
      seen.push([lease, fixture.manager.runningIds()]);
      // The first time, a background job started meanwhile.
      if (seen.length === 1) fixture.states.get(user.id).busy = true;
    },
  });
  (await fixture.manager.acquire(profile(1))).release();
  fixture.time(IDLE_TIMEOUT_MS);
  assert.equal(await fixture.manager.sweep(), 0);
  assert.deepEqual(fixture.stopped, [], 'a worker busy again after its hook is not retired');
  assert.deepEqual(seen, [[null, []]]);
  const lease = fixture.manager.leaseIfReady(profile(1).id);
  assert.ok(lease, 'released from retirement, it can be leased again');
  lease.release();
  assert.deepEqual(fixture.manager.runningIds(), [profile(1).id]);
  fixture.states.get(profile(1).id).busy = false;
  assert.equal(await fixture.manager.sweep(), 1, 'a later sweep retires it once it is idle');
  assert.deepEqual(fixture.stopped, [profile(1).id]);
});

it('retires the worker when beforeRetire fails or does not finish in time', async t => {
  let fixture;
  fixture = runtimeFixture(t, {
    maxWorkers: 2,
    beforeRetireTimeoutMs: 20,
    beforeRetire: user =>
      user.id === profile(1).id ? Promise.reject(new Error('sync failed')) : new Promise(() => {}),
  });
  (await fixture.manager.acquire(profile(1))).release();
  (await fixture.manager.acquire(profile(2))).release();
  fixture.time(IDLE_TIMEOUT_MS);
  assert.equal(await fixture.manager.sweep(), 2);
  assert.deepEqual(fixture.stopped.sort(), [profile(1).id, profile(2).id]);
});

it('Scenario: Given a sweep waiting on a beforeRetire hook that never ends, when the manager closes, then the sweep ends at once instead of holding the shutdown for the hook’s time limit', async t => {
  let called;
  const hookStarted = new Promise(resolve => {
    called = resolve;
  });
  const fixture = runtimeFixture(t, {
    beforeRetireTimeoutMs: 600_000,
    beforeRetire: () => {
      called();
      return new Promise(() => {});
    },
  });
  (await fixture.manager.acquire(profile(1))).release();
  fixture.time(IDLE_TIMEOUT_MS);
  const sweeping = fixture.manager.sweep();
  await hookStarted;
  const began = Date.now();
  await fixture.manager.close();
  await sweeping;
  assert.ok(Date.now() - began < 5_000, 'close and the sweep did not wait for the hook');
});

it('does not run beforeRetire for a busy worker and refuses an invalid hook or timeout', async t => {
  let calls = 0;
  const fixture = runtimeFixture(t, {
    beforeRetire: async () => {
      calls++;
    },
  });
  (await fixture.manager.acquire(profile(1))).release();
  fixture.states.get(profile(1).id).busy = true;
  fixture.time(IDLE_TIMEOUT_MS);
  assert.equal(await fixture.manager.sweep(), 0);
  assert.equal(calls, 0);
  for (const options of [{ beforeRetire: 'sync' }, { beforeRetireTimeoutMs: 0 }])
    assert.throws(() => createProfileWorkers({ directory: directory(t), ...options }));
});

/**
 * A fixture whose first start of profile 1 waits for start (a deferred) and enters once it began, while
 * every other start is immediate. launches counts the starts of profile 1.
 */
function slowStartFixture(t, options = {}) {
  const start = deferred(),
    entered = deferred();
  t.after(() => start.resolve());
  let launches = 0;
  const fixture = runtimeFixture(t, {
    ...options,
    startWorker: async user => {
      if (user.id === profile(1).id && ++launches === 1) {
        entered.resolve();
        await start.promise;
      }
      return fixture.startWorker(user);
    },
  });
  return Object.assign(fixture, { start, entered, launches: () => launches });
}

it("Scenario: Given a member whose Workbench is still starting, when an administrator stops that profile, then another member is admitted at once, the worker is stopped as soon as its start ends, and the member's own new request waits for that stop and gets a fresh worker", async t => {
  const answer = deferred(),
    probed = deferred();
  t.after(() => answer.resolve({ busy: false }));
  const fixture = slowStartFixture(t, { maxWorkers: 3 });
  const { manager, states } = fixture;
  const active = await manager.acquire(profile(2));
  (await manager.acquire(profile(3))).release();
  const pending = manager.acquire(profile(1));
  await fixture.entered.promise;

  const stopping = manager.stopProfile(profile(1).id);
  const other = await within(manager.acquire(profile(2)));
  assert.notEqual(other, 'blocked', "another member's acquire() did not wait for the start");
  other.release();
  assert.equal(await within(stopping, 100), 'blocked', 'the stop waits for the start to end');
  const again = manager.acquire(profile(1));
  assert.equal(await within(again, 100), 'blocked', "the member's request waits for the stop");
  assert.equal(fixture.launches(), 1, 'and starts no second worker beside the stopping one');

  // Another member's admission holds the lock (its eviction probes profile 3) as the start ends.
  states.get(profile(3).id).activity = () => {
    probed.resolve();
    return answer.promise;
  };
  const newcomer = manager.acquire(profile(4));
  await probed.promise;
  fixture.start.resolve();
  const first = await pending;
  assert.deepEqual(fixture.stopped, [], 'the teardown waits for the lock like any other');
  assert.equal(manager.leaseIfReady(profile(1).id), null, 'a stopping worker takes no sync lease');
  assert.deepEqual(manager.runningIds().sort(), [profile(2).id, profile(3).id]);
  answer.resolve({ busy: false });
  (await newcomer).release();

  assert.equal(await stopping, true);
  assert.deepEqual(fixture.stopped, [profile(3).id, profile(1).id]);
  assert.equal(first.worker.alive(), false, 'the worker that was starting is stopped');
  first.release();
  const fresh = await again;
  assert.notStrictEqual(fresh.worker, first.worker, 'a fresh worker once the old one is gone');
  assert.equal(fresh.worker.alive(), true);
  assert.equal(fixture.launches(), 2);
  fresh.release();
  active.release();
});

it('Scenario: Given a member whose Workbench is still starting and an administrator stopping that profile, when the start fails, then the stop reports false for a start that left nothing behind, runs the cleanup of one that did, and either way frees the slot and lets the member start afresh, while another member was admitted at once', async t => {
  for (const pendingCleanup of [false, true]) {
    // The launches of profile 1 there had been each time its cleanup ran.
    const cleanups = [];
    const fixture = slowStartFixture(t, { maxWorkers: 2 });
    const { manager } = fixture;
    const pending = manager.acquire(profile(1));
    await fixture.entered.promise;
    const stopping = manager.stopProfile(profile(1).id);
    const other = await within(manager.acquire(profile(2)));
    assert.notEqual(other, 'blocked', "another member's acquire() did not wait for the start");
    const again = manager.acquire(profile(1));
    const failure = pendingCleanup
      ? Object.assign(new Error('Unconfirmed startup cleanup'), {
          code: 'profile_cleanup_pending',
          cleanup: async () => {
            cleanups.push(fixture.launches());
          },
        })
      : new Error('Startup failed');
    fixture.start.reject(failure);
    await assert.rejects(pending, failure);
    assert.equal(await stopping, pendingCleanup, 'true once the cleanup ran');
    assert.deepEqual(cleanups, pendingCleanup ? [1] : []);
    // Profile 2 holds the other slot: the member's fresh start had the stopped one's.
    const fresh = await again;
    assert.equal(fresh.worker.id, profile(1).id);
    assert.equal(fixture.launches(), 2);
    assert.deepEqual(cleanups, pendingCleanup ? [1] : [], 'once, before the fresh start');
    fresh.release();
    other.release();
  }
});

/** Holds worker's stop, and with it the manager's lock, until release settles; resolves once it began. */
function holdStop(worker, release) {
  const entered = deferred(),
    stop = worker.stop;
  worker.stop = async () => {
    entered.resolve();
    await release;
    return stop();
  };
  return entered.promise;
}

it("Scenario: Given every Workbench slot in use, one of them by a member's Workbench still starting that an administrator is stopping, when another member signs in, then that sign-in waits for the stop instead of being refused, without holding up a member who already has a worker, and gets the freed slot, or is refused once a stop that fails leaves the slot taken", async t => {
  for (const stopFails of [false, true]) {
    const fixture = slowStartFixture(t, { maxWorkers: 2 });
    const { manager } = fixture;
    const active = await manager.acquire(profile(3));
    const pending = manager.acquire(profile(1));
    await fixture.entered.promise;
    const stopping = manager.stopProfile(profile(1).id);

    const newcomer = manager.acquire(profile(2));
    assert.equal(await within(newcomer, 100), 'blocked', 'the sign-in waits for the slot');
    const again = await within(manager.acquire(profile(3)));
    assert.notEqual(again, 'blocked', 'a member who has a worker is not held up meanwhile');
    again.release();

    if (stopFails) {
      fixture.start.reject(
        Object.assign(new Error('Unconfirmed startup cleanup'), {
          code: 'profile_cleanup_pending',
          cleanup: async () => {
            throw new Error('Runtime unavailable');
          },
        }),
      );
      await assert.rejects(pending, /Unconfirmed startup cleanup/);
      assert.equal(await stopping, false);
      await assert.rejects(
        newcomer,
        error => error.status === 503 && error.code === 'profile_capacity',
        'refused once no stop is left to wait for',
      );
    } else {
      fixture.start.resolve();
      (await pending).release();
      assert.equal(await stopping, true);
      const admitted = await newcomer;
      assert.equal(admitted.worker.id, profile(2).id, 'the freed slot');
      assert.deepEqual(fixture.stopped, [profile(1).id]);
      admitted.release();
    }
    active.release();
  }
});

it('Scenario: Given every slot in use and an administrator stopping a member whose start failed and left a cleanup while another sign-in held the lock, when a capacity eviction runs before the stop tears it down, then the eviction leaves it to the stop, which runs the cleanup once and reports it, and the freed slot goes to the first member waiting for it', async t => {
  const answer = deferred(),
    probed = deferred(),
    cleanups = [];
  t.after(() => answer.resolve({ busy: true }));
  const fixture = slowStartFixture(t, { maxWorkers: 2 });
  const { manager, states } = fixture;
  (await manager.acquire(profile(3))).release();
  const pending = manager.acquire(profile(1));
  await fixture.entered.promise;
  const stopping = manager.stopProfile(profile(1).id);

  // The first newcomer's capacity eviction holds the lock, probing idle profile 3, as the start fails.
  states.get(profile(3).id).activity = () => {
    probed.resolve();
    return answer.promise;
  };
  const first = manager.acquire(profile(4));
  assert.notEqual(await within(probed.promise), 'blocked', 'the stop left the lock free');
  const second = manager.acquire(profile(5));
  fixture.start.reject(
    Object.assign(new Error('Unconfirmed startup cleanup'), {
      code: 'profile_cleanup_pending',
      cleanup: async () => {
        cleanups.push(profile(1).id);
      },
    }),
  );
  await assert.rejects(pending, /Unconfirmed startup cleanup/);
  // Profile 3 turns out busy: the second newcomer's eviction then finds only the stopping cleanup.
  answer.resolve({ busy: true });

  assert.equal(await stopping, true, 'the stop, not an eviction, tore it down');
  assert.deepEqual(cleanups, [profile(1).id]);
  const admitted = await first;
  assert.equal(admitted.worker.id, profile(4).id);
  await assert.rejects(second, error => error.status === 503 && error.code === 'profile_capacity');
  assert.deepEqual(fixture.started, [profile(3).id, profile(4).id]);
  assert.deepEqual(fixture.stopped, [], 'busy profile 3 kept its slot');
  admitted.release();
});

it('Scenario: Given an administrator stopping a member whose Workbench finished starting while other stops held the lock, when an idle sweep claims expired workers before that stop tears it down, then the sweep leaves it alone, so no library sync runs for the member whose access ended, and the stop tears it down', async t => {
  const releaseFirst = deferred(),
    releaseSecond = deferred(),
    hooked = [];
  t.after(() => {
    releaseFirst.resolve();
    releaseSecond.resolve();
  });
  const fixture = slowStartFixture(t, {
    maxWorkers: 4,
    beforeRetire: async user => {
      hooked.push(user.id);
    },
  });
  const { manager } = fixture;
  const idle = await manager.acquire(profile(2));
  idle.release();
  const pending = manager.get(profile(1));
  await fixture.entered.promise;
  const stopping = manager.stopProfile(profile(1).id);
  fixture.time(IDLE_TIMEOUT_MS);
  const recent = await within(manager.acquire(profile(3)));
  assert.notEqual(recent, 'blocked', 'the stop left the lock free');
  recent.release();

  // Stopping profile 2 holds the lock while profile 1's start ends; stopping profile 3 holds it
  // between the sweep's claim and profile 1's teardown, while the sweep would sync what it claimed.
  const firstHeld = holdStop(idle.worker, releaseFirst.promise);
  const stoppedFirst = manager.stopProfile(profile(2).id);
  await firstHeld;
  const sweeping = manager.sweep();
  const secondHeld = holdStop(recent.worker, releaseSecond.promise);
  const stoppedSecond = manager.stopProfile(profile(3).id);
  fixture.start.resolve();
  const worker = await pending;
  releaseFirst.resolve();
  await secondHeld;
  assert.equal(await within(sweeping, 100), 'blocked', 'the sweep ends behind both stops');
  assert.deepEqual(hooked, [], 'no library sync for the member being stopped');

  releaseSecond.resolve();
  assert.equal(await stopping, true);
  assert.equal(worker.alive(), false);
  assert.deepEqual([await stoppedFirst, await stoppedSecond], [true, true]);
  assert.equal(await sweeping, 0);
  assert.deepEqual(hooked, []);
  assert.deepEqual(fixture.stopped, [profile(2).id, profile(3).id, profile(1).id]);
});
