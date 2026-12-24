'use strict';

// A Workbench has process-global CLI credentials and caches. Never multiplex users inside it.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const http = require('node:http');
const { fork, spawn, execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { withProgramSearch } = require('./program-search.cjs');
const { environmentLimit } = require('./concurrency.cjs');
const exec = promisify(execFile);
const ENTRY = path.join(__dirname, '../profile-worker.cjs');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const IDLE_TIMEOUT_MS = 15 * 60_000;
const BEFORE_RETIRE_TIMEOUT_MS = 30_000;
const PROFILE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// Operator limits a worker reads when it starts, with the largest value it accepts for each: review sets at once
// (ServiceNow, DefectDojo and SonarQube together) and the review slots they share. Plain integers, never credentials.
// A worker refuses to start with a value out of range, so the gateway checks them itself when it starts.
const WORKER_TUNING = Object.freeze({ THREATLINT_REVIEW_SETS: 8, THREATLINT_REVIEW_SLOTS: 16 });

/**
 * The operator limits every worker gets, checked by the rule a worker applies: a value it would refuse throws here,
 * naming the variable, so a typo stops the gateway instead of every user's Workbench. Unset or empty ones are left
 * out, and a worker keeps its hosted defaults. The operator's permission to reach private networks
 * (privateHostsAllowed in pinned-https.cjs) goes with them, and only as the exact value that grants it.
 */
function workerTuning(parent = process.env) {
  const tuning = {};
  for (const [key, maximum] of Object.entries(WORKER_TUNING))
    if (parent[key]) tuning[key] = String(environmentLimit(key, undefined, maximum, parent));
  if (parent.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS === '1')
    tuning.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS = '1';
  return tuning;
}
const pendingCleanup = cleanup =>
  Object.assign(new Error('Profile startup cleanup could not be confirmed'), {
    code: 'profile_cleanup_pending',
    cleanup,
  });

async function removeContainer(name, run = exec) {
  try {
    await run('docker', ['rm', '--force', name], { windowsHide: true, timeout: 15_000 });
  } catch {
    // A failed Docker connection is not proof that the container has stopped.
    const inventory = await run(
      'docker',
      ['container', 'ls', '--all', '--filter', `name=^/${name}$`, '--format', '{{.Names}}'],
      { windowsHide: true, timeout: 15_000 },
    );
    if (inventory.stdout.trim()) throw new Error('Profile container could not be stopped');
  }
}

async function recoverNamespace(namespace, run = exec) {
  if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(namespace)) throw new Error('Invalid profile namespace');
  const deadline = Date.now() + 30_000;
  const boundedRun = (command, args, options = {}) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error('Profile recovery timed out');
    return run(command, args, {
      ...options,
      windowsHide: true,
      timeout: Math.min(15_000, remaining),
      maxBuffer: 1024 * 1024,
    });
  };
  const prefix = `threatlint-${namespace}-`;
  const owned = value => value.startsWith(prefix) && PROFILE_ID.test(value.slice(prefix.length));
  const inventory = await boundedRun('docker', [
    'container',
    'ls',
    '--all',
    '--filter',
    `name=^/${prefix}`,
    '--format',
    '{{.Names}}',
  ]);
  const names = inventory.stdout.trim().split(/\r?\n/).filter(owned);
  if (names.length > 100)
    throw new Error('Too many orphaned profile containers to recover automatically');
  for (const name of names) await removeContainer(name, boundedRun);
  const networkInventory = await boundedRun('docker', [
    'network',
    'ls',
    '--filter',
    `name=^${prefix}`,
    '--format',
    '{{.Name}}',
  ]);
  const networks = networkInventory.stdout
    .trim()
    .split(/\r?\n/)
    .filter(value => value.endsWith('-net') && owned(value.slice(0, -4)));
  if (networks.length > 100)
    throw new Error('Too many orphaned profile networks to recover automatically');
  for (const network of networks) await boundedRun('docker', ['network', 'rm', network]);
  // Home volumes are deliberately never enumerated or removed during crash recovery.
}

function probeWorkerActivity(worker) {
  return new Promise(resolve => {
    let settled = false,
      timer;
    const done = value => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const request = http.get(
      {
        hostname: '127.0.0.1',
        port: worker.port,
        path: '/internal/activity',
        headers: { Host: `127.0.0.1:${worker.workerPort}`, 'x-threatlint-worker': worker.token },
      },
      response => {
        if (response.statusCode !== 200) {
          done(null);
          request.destroy();
          return;
        }
        let body = '';
        response.on('data', chunk => {
          body += chunk;
          if (body.length > 4096) {
            done(null);
            request.destroy();
          }
        });
        response.on('end', () => {
          try {
            const value = JSON.parse(body);
            done(typeof value?.busy === 'boolean' ? value : null);
          } catch {
            done(null);
          }
        });
        response.on('error', () => done(null));
      },
    );
    request.on('error', () => done(null));
    timer = setTimeout(() => {
      done(null);
      request.destroy();
    }, 2000);
  });
}

// What a profile worker accepts in THREATLINT_SNOW_ISST_TABLE (servicenow-attachments.cjs): a
// concrete table name, never the task parent table.
const ISST_TABLE = /^[a-z][a-z0-9_]{1,79}$/;
const MAX_ALLOWED_HOSTS = 100;

/**
 * The host names of a THREATLINT_SNOW_ALLOWED_HOSTS value that a worker could match: it compares each
 * comma-separated entry, trimmed and in lower case, with the host of an instance URL
 * (servicenow-credentials.cjs), so only an entry that is such a host as written is kept, at most
 * MAX_ALLOWED_HOSTS of them. An entry with a scheme, port, path, credentials or another character no
 * host has could never match, and is dropped.
 */
function allowedHosts(value) {
  if (typeof value !== 'string') return [];
  const hosts = new Set();
  for (const item of value.split(',')) {
    const host = item.trim().toLowerCase();
    if (!host || host.length > 253) continue;
    try {
      if (new URL(`https://${host}/`).hostname === host) hosts.add(host);
    } catch {
      // Not a host: dropped.
    }
  }
  return [...hosts].slice(0, MAX_ALLOWED_HOSTS);
}

/**
 * The ServiceNow settings of the gateway's environment that its profile workers receive, so the
 * server administrator sets them once, on the gateway: THREATLINT_SNOW_ISST_TABLE when it names a
 * table the worker accepts, and THREATLINT_SNOW_ALLOWED_HOSTS with its valid host names only. An
 * invalid value is dropped rather than passed on. Nothing else is forwarded: ServiceNow credentials
 * belong to each profile's own settings.
 */
function forwardedServiceNowSettings(parent = process.env) {
  const settings = {};
  const table =
    typeof parent.THREATLINT_SNOW_ISST_TABLE === 'string'
      ? parent.THREATLINT_SNOW_ISST_TABLE.trim()
      : '';
  if (ISST_TABLE.test(table) && table !== 'task') settings.THREATLINT_SNOW_ISST_TABLE = table;
  const hosts = allowedHosts(parent.THREATLINT_SNOW_ALLOWED_HOSTS);
  if (hosts.length) settings.THREATLINT_SNOW_ALLOWED_HOSTS = hosts.join(',');
  return settings;
}

function profileEnvironment(directory, parent = process.env) {
  // Do not copy API tokens, inherited CLI logins, proxy credentials, or NODE_OPTIONS. Of the
  // ServiceNow settings, only the validated table and host names are passed on.
  const env = forwardedServiceNowSettings(parent);
  for (const key of [
    'PATH',
    'Path',
    'SystemRoot',
    'SYSTEMROOT',
    'WINDIR',
    'COMSPEC',
    'PATHEXT',
    'ProgramFiles',
    'ProgramFiles(x86)',
    'LANG',
  ]) {
    if (parent[key]) env[key] = parent[key];
  }
  return withProgramSearch({
    ...env,
    ...workerTuning(parent),
    HOME: directory,
    USERPROFILE: directory,
    APPDATA: path.join(directory, 'AppData/Roaming'),
    LOCALAPPDATA: path.join(directory, 'AppData/Local'),
    XDG_CONFIG_HOME: path.join(directory, '.config'),
    XDG_DATA_HOME: path.join(directory, '.local/share'),
    XDG_CACHE_HOME: path.join(directory, '.cache'),
    THREATLINT_HOME: path.join(directory, '.threatlint'),
    THREATLINT_STATE_DIR: path.join(directory, '.threatlint/workbench'),
    CODEX_HOME: path.join(directory, '.codex'),
    CLAUDE_CONFIG_DIR: path.join(directory, '.claude'),
    GH_CONFIG_DIR: path.join(directory, '.config/gh'),
    AWS_CONFIG_FILE: path.join(directory, '.aws/config'),
    AWS_SHARED_CREDENTIALS_FILE: path.join(directory, '.aws/credentials'),
    TEMP: path.join(directory, 'tmp'),
    TMP: path.join(directory, 'tmp'),
    TMPDIR: path.join(directory, 'tmp'),
    PYTHON_KEYRING_BACKEND: 'keyring.backends.null.Keyring',
    AWS_EC2_METADATA_DISABLED: 'true',
    GIT_CONFIG_NOSYSTEM: '1',
    THREATLINT_PROFILE_WORKER: '1',
    PORT: '0',
  });
}

/**
 * The `docker run` arguments of a profile container. Every --env names its value, so nothing is
 * copied from the gateway's environment unseen; of its ServiceNow settings, only those
 * forwardedServiceNowSettings validates are passed on, and of its operator limits, those workerTuning
 * checks (a value a worker would refuse throws, naming it). The gateway's environment is the second
 * argument, or the parent option, or process.env.
 */
function containerArguments(
  { name, network, volume, image, parent: parentOption = process.env },
  parent = parentOption,
) {
  const forwarded = Object.entries({
    ...forwardedServiceNowSettings(parent),
    ...workerTuning(parent),
  }).flatMap(([variable, value]) => ['--env', `${variable}=${value}`]);
  return [
    'run',
    '--rm',
    '--interactive',
    '--name',
    name,
    '--network',
    network,
    '--publish',
    '127.0.0.1::3000',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt',
    'no-new-privileges',
    '--pids-limit',
    '256',
    '--memory',
    '2g',
    '--cpus',
    '2',
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,size=512m,mode=1777',
    '--mount',
    `type=volume,source=${volume},target=/home/threatlint`,
    '--env',
    'THREATLINT_WORKER_STDIN=1',
    '--env',
    'THREATLINT_PROFILE_WORKER=1',
    '--env',
    'THREATLINT_WORKER_HOST=0.0.0.0',
    '--env',
    'PORT=3000',
    '--env',
    'HOME=/home/threatlint',
    '--env',
    'USERPROFILE=/home/threatlint',
    '--env',
    'THREATLINT_HOME=/home/threatlint/.threatlint',
    '--env',
    'THREATLINT_STATE_DIR=/home/threatlint/.threatlint/workbench',
    '--env',
    'AWS_EC2_METADATA_DISABLED=true',
    '--env',
    'PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring',
    ...forwarded,
    image,
  ];
}

function createProfileWorkers({
  directory,
  mode = 'docker',
  image = 'threatlint-profile:local',
  maxWorkers = 8,
  namespace = crypto
    .createHash('sha256')
    .update(path.resolve(directory))
    .digest('hex')
    .slice(0, 12),
  idleTimeoutMs = IDLE_TIMEOUT_MS,
  sweepIntervalMs = 60_000,
  now = Date.now,
  startWorker,
  activityProbe = probeWorkerActivity,
  recoverRuntime,
  beforeRetire,
  beforeRetireTimeoutMs = BEFORE_RETIRE_TIMEOUT_MS,
  // false: a process-mode worker skips the CLI part of its start's sealing pass (a test's gateway, whose
  // workers must start no Python; profile-worker.cjs reads THREATLINT_WORKER_SEAL_CLI).
  sealCli = true,
}) {
  if (!['docker', 'process'].includes(mode)) throw new Error('Unknown profile worker mode');
  // A limit every worker would refuse stops the gateway now, with its name, not each user's Workbench later.
  workerTuning();
  if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(namespace)) throw new Error('Invalid profile namespace');
  if (!Number.isInteger(maxWorkers) || maxWorkers < 1 || maxWorkers > 100)
    throw new Error('Invalid profile worker limit');
  if (
    !Number.isSafeInteger(idleTimeoutMs) ||
    idleTimeoutMs < 1000 ||
    !Number.isSafeInteger(sweepIntervalMs) ||
    sweepIntervalMs < 0
  )
    throw new Error('Invalid profile idle timeout');
  if (
    typeof now !== 'function' ||
    typeof activityProbe !== 'function' ||
    (startWorker !== undefined && typeof startWorker !== 'function') ||
    (recoverRuntime !== undefined && typeof recoverRuntime !== 'function') ||
    (beforeRetire !== undefined && typeof beforeRetire !== 'function')
  )
    throw new Error('Invalid profile runtime adapter');
  if (!Number.isSafeInteger(beforeRetireTimeoutMs) || beforeRetireTimeoutMs < 1)
    throw new Error('Invalid profile retirement timeout');
  const workers = new Map();
  /** Settles when close() begins, so a beforeRetire hook in flight never holds the shutdown. */
  let markClosed;
  const whenClosed = new Promise(resolve => {
    markClosed = resolve;
  });
  let closed = false,
    recovered = false,
    operations = Promise.resolve(),
    sweeping = null,
    closing = null;

  // Admission, readiness reservations and eviction are serialized. No new lease can arrive
  // between a candidate's activity check and teardown; background jobs report busy in the worker.
  // Nothing slower than an activity probe or a teardown runs under this lock (never beforeRetire,
  // nor a worker's start: stopProfile() waits for one outside it).
  function serialized(work) {
    const result = operations.then(work);
    operations = result.catch(() => {});
    return result;
  }
  function capacityError() {
    return Object.assign(new Error('All Workbench slots are in use. Try again shortly.'), {
      status: 503,
      code: 'profile_capacity',
      retryAfter: 30,
    });
  }

  async function startRuntime(user) {
    if (!PROFILE_ID.test(user.id)) throw new Error('Invalid profile ID');
    const token = crypto.randomBytes(32).toString('hex');
    if (mode === 'process') {
      const home = path.join(directory, 'profiles', user.id);
      for (const sub of ['', 'tmp', 'workspace', '.config', '.threatlint', '.codex'])
        fs.mkdirSync(path.join(home, sub), { recursive: true, mode: 0o700 });
      const child = fork(ENTRY, [], {
        env: {
          ...profileEnvironment(home),
          THREATLINT_WORKER_TOKEN: token,
          ...(sealCli ? {} : { THREATLINT_WORKER_SEAL_CLI: '0' }),
        },
        cwd: home,
        silent: true,
        windowsHide: true,
        execArgv: [],
      });
      // Do not print worker output: it can contain repository or integration details.
      child.stdout.resume();
      child.stderr.resume();
      const stop = async () => {
        const exited = () => child.exitCode !== null || child.signalCode !== null;
        const waitForExit = timeout =>
          new Promise(resolve => {
            if (exited()) {
              resolve(true);
              return;
            }
            const done = () => {
              clearTimeout(timer);
              child.removeListener('exit', done);
              resolve(true);
            };
            const timer = setTimeout(() => {
              child.removeListener('exit', done);
              resolve(exited());
            }, timeout);
            child.once('exit', done);
          });
        if (exited()) return;
        try {
          child.send?.({ action: 'close' }, () => {});
        } catch {
          /* force termination below */
        }
        if (await waitForExit(3000)) return;
        if (!child.kill() && !exited()) throw new Error('Profile process could not be stopped');
        if (!(await waitForExit(2000)))
          throw new Error('Profile process termination could not be confirmed');
      };
      try {
        const port = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('Profile startup timed out')), 30_000);
          const done = (error, value) => {
            clearTimeout(timer);
            error ? reject(error) : resolve(value);
          };
          child.once('error', () => done(new Error('Profile could not start')));
          child.once('exit', () => done(new Error('Profile exited')));
          child.once('message', message =>
            message.type === 'ready'
              ? done(null, message.port)
              : done(new Error('Profile could not start')),
          );
        });
        return {
          port,
          workerPort: port,
          token,
          stop,
          alive: () => child.exitCode === null && child.signalCode === null,
        };
      } catch (error) {
        try {
          await stop();
        } catch {
          throw pendingCleanup(stop);
        }
        throw error;
      }
    }

    // Each profile also gets its own bridge: workers cannot bypass the gateway over a shared network.
    // Stable names allow crash recovery before another writer mounts the same home volume.
    const name = `threatlint-${namespace}-${user.id}`;
    const network = `${name}-net`;
    const volume = `threatlint-${namespace}-${user.id}`;
    let child;
    const stop = async () => {
      await removeContainer(name);
      child?.kill();
      await exec('docker', ['network', 'rm', network], {
        windowsHide: true,
        timeout: 15_000,
      }).catch(() => {});
    };
    try {
      await exec('docker', ['rm', '--force', name], { windowsHide: true, timeout: 15_000 }).catch(
        () => {},
      );
      await exec('docker', ['network', 'rm', network], {
        windowsHide: true,
        timeout: 15_000,
      }).catch(() => {});
      await exec('docker', ['network', 'create', network], { windowsHide: true, timeout: 15_000 });
      child = spawn('docker', containerArguments({ name, network, volume, image }), {
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      });
      let exited = false;
      child.on('error', () => {
        exited = true;
      });
      child.on('exit', () => {
        exited = true;
      });
      child.stdout.resume();
      child.stderr.resume();
      child.stdin.on('error', () => {});
      // The per-launch gateway secret travels through stdin, never a command argument or saved file.
      child.stdin.write(JSON.stringify({ token }) + '\n');
      for (let attempt = 0; attempt < 60; attempt++) {
        if (exited)
          throw new Error('Profile container exited; build the configured profile image first');
        const result = await exec('docker', ['port', name, '3000/tcp'], {
          windowsHide: true,
          timeout: 5000,
        }).catch(() => null);
        const port = Number(/127\.0\.0\.1:(\d+)/.exec(result?.stdout || '')?.[1]);
        if (port) {
          const ready = await new Promise(resolve => {
            // Node's fetch can normalize Host to the mapped host port; the worker validates its internal port.
            const request = http.get(
              {
                hostname: '127.0.0.1',
                port,
                path: '/api/agents',
                headers: { Host: '127.0.0.1:3000', 'x-threatlint-worker': token },
              },
              response => {
                response.resume();
                resolve(response.statusCode === 200);
              },
            );
            request.on('error', () => resolve(false));
            request.setTimeout(1000, () => request.destroy());
          });
          if (ready) return { port, workerPort: 3000, token, stop, alive: () => !exited };
        }
        await delay(500);
      }
      throw new Error('Profile container startup timed out');
    } catch (error) {
      try {
        await stop();
      } catch {
        // Retain a capacity reservation when startup failed but its container may still exist.
        throw pendingCleanup(stop);
      }
      throw error;
    }
  }

  async function retire(entry) {
    const previous = entry.state;
    entry.state = 'draining';
    try {
      await entry.worker.stop();
    } catch {
      entry.state = previous;
      return false;
    }
    if (workers.get(entry.id) === entry) workers.delete(entry.id);
    return true;
  }
  /**
   * Gives beforeRetire (the report library's last sync) the idle worker it is about to retire, for at
   * most beforeRetireTimeoutMs. The hook reports its own failures; retirement never waits longer.
   * Never called under the lock: every member's admission would wait for one member's sync.
   */
  async function runBeforeRetire(entry) {
    let timer;
    try {
      await Promise.race([
        Promise.resolve().then(() => beforeRetire(entry.user || { id: entry.id }, entry.worker)),
        whenClosed,
        new Promise(resolve => {
          // Not unref'd: the sweep awaits this bound (finally clears it), so the process waits for it.
          timer = setTimeout(resolve, beforeRetireTimeoutMs);
        }),
      ]);
    } catch {
      /* the hook logs its own failure; the worker is retired regardless */
    } finally {
      clearTimeout(timer);
    }
  }
  /**
   * Under the lock: retires entry when its runtime confirms it is idle. A failed startup or an exited
   * worker needs no check. No lease can arrive between the check and the teardown.
   */
  async function retireIfIdle(entry) {
    if (entry.state !== 'cleanup' && entry.worker.alive()) {
      let activity;
      try {
        activity = await activityProbe(entry.worker);
      } catch {
        return false;
      }
      // Missing, failed or malformed worker activity information always fails closed.
      if (activity?.busy !== false) return false;
      // leaseIfReady() is not serialized: a sync lease taken while the probe ran keeps the worker,
      // and a later sweep retires it.
      if (entry.leases !== 0) return false;
    }
    return retire(entry);
  }
  /**
   * Under the lock. pressure (a new member at capacity) retires the least recently used idle worker,
   * claimed or not, without beforeRetire: that admission must not wait for anyone's library sync.
   * Otherwise it retires failed startups and expired idle workers; with a beforeRetire hook, a running
   * idle worker is left to sweepIdle(), which gives it its final sync first.
   */
  async function evict({ pressure = false } = {}) {
    let removed = 0;
    const states = pressure ? ['ready', 'cleanup', 'retiring'] : ['ready', 'cleanup'];
    // A worker stopProfile() is stopping is its to tear down.
    const candidates = [...workers.values()]
      .filter(entry => states.includes(entry.state) && entry.leases === 0 && !entry.stopping)
      .sort((a, b) => a.lastUsed - b.lastUsed);
    for (const entry of candidates) {
      if (closed) break;
      if (entry.state !== 'cleanup' && !pressure) {
        if (now() - entry.lastUsed < idleTimeoutMs) continue;
        if (beforeRetire && entry.worker.alive()) continue;
      }
      if (await retireIfIdle(entry)) removed++;
      if (pressure && removed) break;
    }
    return removed;
  }
  /** A claim still stands while its worker stays retiring, unleased and unused since the claim. */
  function holds(claim) {
    const { entry } = claim;
    return (
      entry.state === 'retiring' &&
      workers.get(entry.id) === entry &&
      entry.leases === 0 &&
      entry.lastUsed === claim.lastUsed
    );
  }
  function unclaim(claim) {
    if (claim.entry.state === 'retiring') claim.entry.state = 'ready';
  }
  /**
   * The idle sweep. beforeRetire runs outside the lock, so no member's admission waits for another
   * member's library sync:
   * 1. Under the lock, without I/O, claim each expired idle running worker (state 'retiring'). A
   *    claimed worker takes no sync lease and is not listed as running; its member's next acquire()
   *    or get() cancels the claim, and a pressure eviction may still retire it. A worker stopProfile()
   *    is stopping is never claimed: no beforeRetire sync runs for a member whose access ended.
   * 2. Outside the lock, probe each claimed worker (a busy one is released at once), then run
   *    beforeRetire for each idle one, one after another, each bounded by beforeRetireTimeoutMs.
   * 3. Under the lock, retire each claim that still holds and whose worker is still idle (probed
   *    again), release the others, and retire failed startups and exited workers.
   */
  async function sweepIdle() {
    const claims = await serialized(() => {
      if (closed || !beforeRetire) return [];
      return [...workers.values()]
        .filter(
          entry =>
            entry.state === 'ready' &&
            !entry.stopping &&
            entry.leases === 0 &&
            now() - entry.lastUsed >= idleTimeoutMs &&
            entry.worker.alive(),
        )
        .map(entry => {
          entry.state = 'retiring';
          return { entry, lastUsed: entry.lastUsed };
        });
    });
    const idle = [];
    for (const claim of claims) {
      let activity = null;
      try {
        activity = closed || !holds(claim) ? null : await activityProbe(claim.entry.worker);
      } catch {
        /* fails closed below */
      }
      if (activity?.busy === false && holds(claim)) idle.push(claim);
      else unclaim(claim);
    }
    for (const claim of idle) if (!closed && holds(claim)) await runBeforeRetire(claim.entry);
    return serialized(async () => {
      let removed = 0;
      for (const claim of idle) {
        if (!closed && holds(claim) && (await retireIfIdle(claim.entry))) removed++;
        else unclaim(claim);
      }
      return removed + (await evict());
    });
  }
  async function reserve(user, leased) {
    const admitted = await serialized(async () => {
      if (closed) throw new Error('Profile manager is closed');
      if (!PROFILE_ID.test(user?.id || '')) throw new Error('Invalid profile ID');
      if (!recovered) {
        if (recoverRuntime) await recoverRuntime();
        else if (!startWorker && mode === 'docker') await recoverNamespace(namespace);
        recovered = true;
      }
      if (closed) throw new Error('Profile manager is closed');
      let entry = workers.get(user.id);
      // stopProfile() is stopping it: neither reused nor started a second time (see below).
      if (entry?.stopping) return { stopping: entry.stopping };
      // The member is back: an idle sweep's claim on their worker is cancelled (sweepIdle()).
      if (entry?.state === 'retiring') entry.state = 'ready';
      if (entry?.state === 'cleanup' || (entry?.state === 'ready' && !entry.worker.alive())) {
        if (!(await retire(entry))) throw capacityError();
        entry = null;
      }
      if (!entry) {
        if (workers.size >= maxWorkers) await evict({ pressure: true });
        if (closed) throw new Error('Profile manager is closed');
        if (workers.size >= maxWorkers) {
          // A slot stopProfile() is freeing (a worker still starting, which eviction leaves to it):
          // waited for like the member's own stop below, then asked for again.
          const stops = [...workers.values()].filter(other => other.stopping);
          if (stops.length) return { stopping: Promise.race(stops.map(other => other.stopping)) };
          throw capacityError();
        }
        entry = {
          id: user.id,
          state: 'starting',
          leases: 0,
          lastUsed: now(),
          worker: null,
          ready: null,
          user: null,
          stopping: null,
        };
        workers.set(user.id, entry);
        entry.ready = Promise.resolve()
          .then(() => (startWorker || startRuntime)(user))
          .then(
            worker => {
              entry.worker = worker;
              entry.state = 'ready';
              return worker;
            },
            error => {
              if (typeof error?.cleanup === 'function') {
                entry.state = 'cleanup';
                entry.worker = { stop: error.cleanup };
              } else if (workers.get(user.id) === entry) workers.delete(user.id);
              throw error;
            },
          );
        entry.ready.catch(() => {});
      }
      if (leased) entry.leases++;
      entry.lastUsed = now();
      entry.user = profileSnapshot(user);
      return { entry };
    });
    if (admitted.stopping) {
      // The request waits for that stop outside the lock, then asks again: the member whose worker
      // it was gets a fresh one once the old one is gone (or the old one, kept in service, when it
      // could not be stopped); a member at capacity gets the freed slot, or is refused when the stop
      // failed. A stop never rejects and has cleared its mark by then, so every retry follows a
      // stop that ended.
      await admitted.stopping;
      return reserve(user, leased);
    }
    const { entry } = admitted;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      if (leased) entry.leases--;
      entry.lastUsed = now();
    };
    try {
      const worker = await entry.ready;
      if (closed) throw new Error('Profile manager is closed');
      return { worker, release };
    } catch (error) {
      release();
      throw error;
    }
  }
  async function acquire(user) {
    return reserve(user, true);
  }
  // Compatibility for callers that only inspect a worker. Proxied requests must use acquire().
  async function get(user) {
    return (await reserve(user, false)).worker;
  }
  /**
   * A lease on userId's worker only when it is already running and ready: never starts, waits for or
   * recovers one, and returns null otherwise, also while an idle sweep retires it (its beforeRetire
   * sync is the last one) or stopProfile() stops it. The lease keeps the worker from being retired,
   * but neither it nor its release counts as use, so a background sync never postpones idle
   * retirement.
   * user is the profile the worker was last acquired for (the gateway's session user).
   * @returns {{ worker: object, user: object, release(): void } | null}
   */
  function leaseIfReady(userId) {
    if (closed) return null;
    const entry = workers.get(userId);
    if (!entry || entry.state !== 'ready' || entry.stopping || !entry.worker?.alive()) return null;
    entry.leases++;
    let released = false;
    return {
      worker: entry.worker,
      user: entry.user || { id: entry.id },
      release: () => {
        if (released) return;
        released = true;
        entry.leases--;
      },
    };
  }
  /** The profile ids whose workers are running and ready now. */
  function runningIds() {
    if (closed) return [];
    return [...workers.values()]
      .filter(entry => entry.state === 'ready' && !entry.stopping && entry.worker?.alive())
      .map(entry => entry.id);
  }
  /**
   * Whether work runs in one profile's worker that a member who may only view could not have started
   * (/internal/activity). A worker that does not say is taken for one without.
   */
  async function isWorking(id) {
    const entry = workers.get(id);
    if (!entry?.worker) return false;
    return (await activityProbe(entry.worker))?.working === true;
  }
  /**
   * Stops one profile's worker now, busy or not, and with it every review set, import and job running there: for a
   * company member whose access was removed or no longer includes review, whose work must not run on with the
   * company's saved connections. Eviction never stops a busy worker, so nothing else would. True when it stopped;
   * a later request of a profile that can still sign in starts a fresh worker.
   *
   * A worker still starting is only marked stopping under the lock: no request reuses it or starts a second
   * one beside it, no eviction or idle sweep takes it over, and the member's next request waits for the stop,
   * as does another member's sign-in that needs its slot. Its start is awaited outside the lock,
   * since every other member's admission would otherwise wait up to the start timeout, and the lock is
   * taken again for the teardown alone.
   */
  function stopProfile(id) {
    if (closed) return Promise.resolve(false);
    return serialized(async () => {
      const entry = workers.get(id);
      if (!entry) return { stopped: false };
      // Already being stopped: that stop answers.
      if (entry.stopping) return { stopping: entry.stopping };
      // Leased (a library sync) or claimed by an idle sweep (its beforeRetire sync) alike, it stops now:
      // the sweep's claim no longer holds once the entry is gone, and a lease's release is harmless.
      if (entry.state !== 'starting') return { stopped: await retire(entry) };
      entry.stopping = entry.ready
        .catch(() => {
          /* a start that failed can still need its cleanup */
        })
        .then(() =>
          serialized(async () => {
            try {
              // A start that failed with nothing to clean up has already left; close() may
              // have stopped it too.
              return workers.get(id) === entry && entry.worker ? await retire(entry) : false;
            } finally {
              entry.stopping = null;
            }
          }),
        )
        .catch(() => false);
      // Not returned itself: the lock would be held until the stop ends.
      return { stopping: entry.stopping };
    }).then(result => result.stopping ?? result.stopped);
  }
  function sweep() {
    if (closed) return Promise.resolve(0);
    if (!sweeping)
      sweeping = sweepIdle().finally(() => {
        sweeping = null;
      });
    return sweeping;
  }
  const timer = sweepIntervalMs
    ? setInterval(() => {
        sweep().catch(() => {});
      }, sweepIntervalMs)
    : null;
  timer?.unref();
  function close() {
    if (closing) return closing;
    closed = true;
    markClosed();
    if (timer) clearInterval(timer);
    closing = serialized(async () => {
      await Promise.allSettled(
        [...workers.values()].map(async entry => {
          try {
            await entry.ready;
          } catch {
            /* a rejected startup can still require cleanup */
          }
          if (entry.worker) await entry.worker.stop();
        }),
      );
      workers.clear();
    });
    return closing;
  }
  return { get, acquire, leaseIfReady, runningIds, isWorking, sweep, stopProfile, close };
}

/** A frozen copy of the gateway's session user for a worker entry: id, name and company only. */
function profileSnapshot(user) {
  return Object.freeze({
    id: user.id,
    ...(typeof user.displayName === 'string' ? { displayName: user.displayName } : {}),
    ...(user.company ? { company: Object.freeze({ ...user.company }) } : {}),
  });
}

module.exports = {
  createProfileWorkers,
  profileEnvironment,
  containerArguments,
  forwardedServiceNowSettings,
  workerTuning,
  probeWorkerActivity,
  recoverNamespace,
  IDLE_TIMEOUT_MS,
  BEFORE_RETIRE_TIMEOUT_MS,
};
