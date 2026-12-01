'use strict';

/**
 * No Workbench test reaches the network: the twin of the network_guard fixture in tests/conftest.py.
 *
 * Every test script in web/package.json preloads this module (node --require
 * ./tests/helpers/no-network.cjs --test ...), and node --test hands that flag to the process it starts
 * for each test file, so `npm --prefix web test`, `npm --prefix web run test:coverage` and the
 * single-file test:* scripts all run guarded. Once loaded it:
 *
 * - refuses a socket connect to any address that is not loopback. The check is on the address the
 *   socket really connects to: net.Socket.prototype.connect is what http, https, tls, ws and the fetch
 *   Node builds on undici all end in, a literal address is checked at once, and for a name the lookup
 *   that net will use (an injected lookup option, or dns.lookup) is wrapped so that every address it
 *   answers is checked before net connects. That includes a missing or empty host, which net looks up
 *   as localhost through the same lookup. A name an injected lookup pins to 127.0.0.1 therefore
 *   still connects, and one pinned to a public address is refused;
 * - refuses a lookup of a name that is not localhost: dns.lookup, dns.lookupService, the dns.resolve*
 *   family and dns.reverse, their dns.promises twins and both Resolver classes. Spelling an IP address
 *   to dns.lookup resolves nothing and is allowed (connect still checks where it leads);
 * - allows loopback (127.0.0.0/8, ::1, IPv4-mapped loopback, the name localhost), Unix sockets and
 *   Windows named pipes on this machine (\\.\pipe\ or \\?\pipe\: child-process IPC and node:test
 *   itself use pipes). On Windows any other socket path is refused, naming its server: a remote pipe
 *   (\\server\pipe\name) would open SMB to that server, outside dns.lookup, with the developer's
 *   credentials;
 * - removes every *_proxy variable (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY, in any letter case)
 *   from process.env when it loads, so no test inherits a proxy. A test that needs one sets it again.
 *   Loaded by --require, as the npm scripts do, the guard runs before Node sets up the proxy that
 *   NODE_USE_ENV_PROXY or --use-env-proxy asks for, so none is built. As defence in depth for a
 *   startup where Node builds it first (the guard loaded by --import, or another Node startup order),
 *   the guard then inspects what Node built, and a process with an environment proxy in place is
 *   refused as the guard loads ('use the environment proxy', naming the proxy host).
 *
 * A refusal throws a NetworkAccessBlocked error with code ERR_TEST_NETWORK_BLOCKED (synchronously from
 * a callback API, as a rejection from a promise API, as the socket's error when an injected lookup
 * answered a public address). It is not a connection error such as ECONNREFUSED, so code that turns
 * those into a friendly message does not disguise it. Every refusal is also recorded, and when the
 * process exits with refusals on record it writes them to stderr and exits non-zero, so one the code
 * under test caught and ignored still fails the run. The 'exit' event is used because it fires
 * synchronously in every process on Windows, macOS and Linux, needs no hook in each test file, and
 * node --test reports a test file whose process exits non-zero as failed even when every test in it
 * passed. A test that provokes a refusal on purpose takes it off the record with takeRefusals().
 *
 * Not covered:
 * - a test file run by hand without the flag (node --test web/tests/x.test.cjs): add
 *   --require ./web/tests/helpers/no-network.cjs, or run it through an npm script;
 * - child processes the tests spawn with spawn, execFile or exec: they inherit only the proxy-free
 *   environment, not the guard. A child started with child_process.fork inherits the flag through
 *   process.execArgv and is guarded, but the flag is the cwd-relative ./tests/helpers/no-network.cjs,
 *   so a fork with another cwd fails with Cannot find module, and a fork given execArgv: [] (as
 *   web-entrypoints.test.cjs does) runs unguarded. Worker threads load the preload as well, but a
 *   refusal a worker swallows sets only that worker's exit code;
 * - UDP (dgram), raw handles reached without net.Socket, and a test that replaces
 *   net.Socket.prototype.connect or a dns function itself (its own fake then answers);
 * - the browser smoke scripts (test:browser, test:sources-browser, test:bedrock-browser, test:videos)
 *   and the desktop smoke (test:desktop), which are separate scripts and out of scope.
 */

const dns = require('node:dns');
const fs = require('node:fs');
const net = require('node:net');

const GUARD = Symbol.for('threatlint.tests.no-network');
const CODE = 'ERR_TEST_NETWORK_BLOCKED';
const ADVICE =
  'tests must fake the transport (the fetch, lookup, client or socket the code really uses), ' +
  'never reach the network';
// The one refusal no test caused: Node built an environment proxy before the guard loaded.
const PROXY_ACTION = 'use the environment proxy';
const PROXY_ADVICE =
  'unset NODE_USE_ENV_PROXY and drop --use-env-proxy (on the command line or in NODE_OPTIONS), ' +
  'or preload the guard with --require as the npm test scripts do';

const RESOLVER_METHODS = [
  'resolve',
  'resolve4',
  'resolve6',
  'resolveAny',
  'resolveCaa',
  'resolveCname',
  'resolveMx',
  'resolveNaptr',
  'resolveNs',
  'resolvePtr',
  'resolveSoa',
  'resolveSrv',
  'resolveTlsa',
  'resolveTxt',
];

class NetworkAccessBlocked extends Error {
  constructor(action, host, address, reason = 'which is not loopback') {
    const where = address === undefined ? `'${host}'` : `'${host}' (${address})`;
    super(
      action === PROXY_ACTION
        ? `Node set up an environment proxy before the network guard loaded, so requests would ${action} ${where}: ${PROXY_ADVICE}`
        : `a test tried to ${action} ${where}, ${reason}: ${ADVICE}`,
    );
    this.name = 'NetworkAccessBlocked';
    this.code = CODE;
    this.action = action;
    this.host = host;
    if (address !== undefined) this.address = address;
  }
}

function hostText(host) {
  return Buffer.isBuffer(host) ? host.toString('latin1') : String(host);
}

function bare(host) {
  return hostText(host)
    .replace(/^\[(.*)\]$/, '$1')
    .split('%', 1)[0]
    .toLowerCase();
}

/** True for an address in 127.0.0.0/8, ::1 or IPv4-mapped loopback; false for a name. */
function isLoopbackAddress(host) {
  const text = bare(host);
  const family = net.isIP(text);
  if (family === 4) return text.startsWith('127.');
  if (family !== 6) return false;
  // The URL parser writes every IPv6 spelling the same way: ::1, and ::ffff:7fXX:XXXX for ::ffff:127.x.y.z.
  const canonical = new URL(`http://[${text}]/`).hostname;
  return canonical === '[::1]' || /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\]$/.test(canonical);
}

const LOCAL_PIPE = /^[\\/]{2}[.?][\\/]pipe[\\/]/i;

/**
 * Null for a path a socket may connect to; otherwise the host it would reach. On POSIX every path is
 * a local Unix socket. On Windows only a pipe on this machine (\\.\pipe\name or \\?\pipe\name, with no
 * . or .. segment to climb out of it) is allowed: \\server\pipe\name opens SMB to that server with the
 * operating system's own resolver and the developer's credentials, and any other path (another
 * device, \\?\UNC\..., a drive letter that may be a mapped share) is not a pipe here.
 */
function notLocalPipe(path, platform = process.platform) {
  if (platform !== 'win32') return null;
  const local =
    LOCAL_PIPE.test(path) &&
    !path
      .slice('\\\\.\\pipe\\'.length)
      .split(/[\\/]/)
      .some(segment => segment === '.' || segment === '..');
  if (local) return null;
  const server = /^[\\/]{2}([^\\/.?][^\\/]*)/.exec(path);
  return server ? server[1] : path;
}

/** A missing host means localhost to net and to dns.lookup. */
function isLoopbackName(host) {
  if (host === undefined || host === null || host === '') return true;
  return bare(host).replace(/\.$/, '') === 'localhost' || isLoopbackAddress(host);
}

const UNDICI_DISPATCHER = Symbol.for('undici.globalDispatcher.1');

/**
 * The host of the first http_proxy or https_proxy value (never its credentials), its variable when
 * the value is not a URL, or null.
 */
function proxyHost(variables) {
  const name = Object.keys(variables).find(
    key => ['http_proxy', 'https_proxy'].includes(key.toLowerCase()) && variables[key],
  );
  if (name === undefined) return null;
  try {
    return new URL(variables[name]).host || name;
  } catch {
    return name;
  }
}

/**
 * The proxy Node built from the environment that removing the variables no longer stops, or null:
 * undici's global dispatcher (what fetch uses) is an EnvHttpProxyAgent, or an http or https global
 * agent kept an http(s)_proxy value. Node builds these only for NODE_USE_ENV_PROXY or --use-env-proxy
 * with a proxy variable set, in whatever spelling it accepts, so the state is read rather than the
 * settings. Named by the value an agent kept or the variable saved before removal, else the dispatcher.
 */
function proxyNodeBuilt({ saved, dispatcher, agents }) {
  const kept = agents.map(agent => proxyHost(agent?.options?.proxyEnv ?? {})).find(Boolean);
  if (kept) return kept;
  if (dispatcher?.constructor?.name !== 'EnvHttpProxyAgent') return null;
  return proxyHost(saved) ?? 'EnvHttpProxyAgent';
}

/** True when dns.lookup would ask a resolver: not localhost and not a spelled-out address. */
function needsResolving(hostname) {
  return !isLoopbackName(hostname) && !net.isIP(hostText(hostname));
}

function install() {
  const refusals = [];

  function refuse(action, host, address, reason) {
    const error = new NetworkAccessBlocked(action, hostText(host), address, reason);
    refusals.push({ action, host: error.host, ...(address === undefined ? {} : { address }) });
    return error;
  }

  // No test inherits a proxy: one on loopback would carry a request past the address check.
  const saved = {};
  for (const name of Object.keys(process.env)) {
    if (!name.toLowerCase().endsWith('_proxy')) continue;
    saved[name] = process.env[name];
    delete process.env[name];
  }
  // Read once the variables are gone, and http and https are required only now: an agent built from
  // here on keeps no proxy. The refusal for one Node built earlier is raised once the exit report is
  // in place.
  const builtProxy = proxyNodeBuilt({
    saved,
    dispatcher: globalThis[UNDICI_DISPATCHER],
    agents: [require('node:http').globalAgent, require('node:https').globalAgent],
  });

  /** Wrap the lookup net will use so that every address it answers is checked before net connects. */
  function checkedLookup(lookup) {
    return function lookupLoopbackOnly(hostname, options, callback) {
      const done = typeof options === 'function' ? options : callback;
      const settings = typeof options === 'function' ? {} : options;
      return lookup.call(this, hostname, settings, (error, address, family) => {
        if (error) return done(error, address, family);
        const answers = Array.isArray(address) ? address.map(entry => entry.address) : [address];
        const outside = answers.find(answer => !isLoopbackAddress(answer));
        if (outside !== undefined) return done(refuse('connect to', hostname, outside));
        return done(null, address, family);
      });
    };
  }

  const connect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function connectLoopbackOnly(...args) {
    // net.connect passes the [options, callback] array net normalized itself; every other caller
    // (tls.connect calls socket.connect(options, callback)) is normalized here.
    const normalized = Array.isArray(args[0]) ? args[0] : net._normalizeArgs(args);
    const options = normalized[0];
    if (options.path) {
      // A Unix socket, or a named pipe on this machine; net rejects a path that is not a string.
      const remote = typeof options.path === 'string' ? notLocalPipe(options.path) : null;
      if (remote !== null) throw refuse('connect to', remote);
      return connect.call(this, normalized);
    }
    const host = options.host;
    if (net.isIP(bare(host ?? ''))) {
      if (!isLoopbackAddress(host)) throw refuse('connect to', host);
    } else {
      // A missing or empty host is looked up as localhost, through an injected lookup too, so its
      // answer is checked like any other name's.
      const { lookup } = options;
      // A lookup that is not a function is left to net, which rejects it with its own error.
      if (lookup === undefined || lookup === null || typeof lookup === 'function') {
        normalized[0] = { ...options, lookup: checkedLookup(lookup || dns.lookup) };
      }
    }
    return connect.call(this, normalized);
  };

  const lookup = dns.lookup;
  dns.lookup = function lookupLoopbackOnly(hostname, ...rest) {
    if (needsResolving(hostname)) throw refuse('resolve', hostname);
    return lookup.call(this, hostname, ...rest);
  };
  const promisesLookup = dns.promises.lookup;
  dns.promises.lookup = function lookupLoopbackOnly(hostname, ...rest) {
    if (needsResolving(hostname)) return Promise.reject(refuse('resolve', hostname));
    return promisesLookup.call(this, hostname, ...rest);
  };

  // The resolvers let localhost through, and reverse and lookupService only loopback addresses,
  // because the guard allows loopback by name. That is not free of traffic: dns.resolve4('localhost')
  // or dns.reverse('127.0.0.1') still sends its query to the configured DNS server.
  function guardResolvers(target, promises) {
    for (const name of [...RESOLVER_METHODS, 'reverse', 'lookupService']) {
      const original = target[name];
      if (typeof original !== 'function') continue;
      const reverse = name === 'reverse' || name === 'lookupService';
      const allowed = reverse ? isLoopbackAddress : isLoopbackName;
      const action = reverse ? 'reverse-resolve' : 'resolve';
      target[name] = function resolveLoopbackOnly(hostname, ...rest) {
        if (!allowed(hostname)) {
          const error = refuse(action, hostname);
          if (promises) return Promise.reject(error);
          throw error;
        }
        return original.call(this, hostname, ...rest);
      };
    }
  }
  guardResolvers(dns, false);
  guardResolvers(dns.Resolver.prototype, false);
  guardResolvers(dns.promises, true);
  guardResolvers(dns.promises.Resolver.prototype, true);

  process.on('exit', () => {
    if (refusals.length === 0) return;
    const lines = refusals.map(({ action, host, address }) =>
      address === undefined ? `  ${action} '${host}'` : `  ${action} '${host}' (${address})`,
    );
    const message = refusals.every(({ action }) => action === PROXY_ACTION)
      ? `\n${CODE}: Node set up an environment proxy before the guard loaded; ${PROXY_ADVICE}:\n${lines.join('\n')}\n`
      : `\n${CODE}: this test process tried to reach the network ${refusals.length} time(s); ` +
        `${ADVICE}:\n${lines.join('\n')}\n`;
    try {
      fs.writeSync(2, message);
    } catch {
      // stderr is gone; the exit code still reports the refusals.
    }
    if (!process.exitCode) process.exitCode = 1;
  });

  if (builtProxy !== null) {
    throw refuse(PROXY_ACTION, builtProxy);
  }

  return Object.freeze({
    code: CODE,
    NetworkAccessBlocked,
    isLoopbackAddress,
    notLocalPipe,
    proxyNodeBuilt,
    // Loaded by --require before any main module: the npm test scripts preload it.
    preloaded: require.main === undefined,
    get refusals() {
      return refusals.map(entry => ({ ...entry }));
    },
    /** Take the recorded refusals off the record (a test that provokes one on purpose). */
    takeRefusals() {
      return refusals.splice(0, refusals.length);
    },
  });
}

// One guard per process, even when a test file also requires this module by another spelling of its path.
if (!globalThis[GUARD]) {
  Object.defineProperty(globalThis, GUARD, { value: install() });
}
module.exports = globalThis[GUARD];
