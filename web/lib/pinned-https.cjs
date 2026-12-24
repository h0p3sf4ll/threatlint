'use strict';

/**
 * The one outbound HTTPS path for a host a user typed: GitHub Enterprise Server, GitLab Self-Managed, Bitbucket
 * Data Center, the API URL of a GitHub App, DefectDojo and SonarQube. The name is resolved once, every answer must
 * be a public address (private networks only where privateHostsAllowed() says so), and the socket connects to
 * exactly those answers.
 * There is no redirect handling (a 3xx reaches the caller as a response that is not ok), no proxy, no keep-alive
 * agent, no cookies and no automatic unzip.
 *
 * - resolveHost(lookup, host, signal, { allowPrivate?, customHost? }) -> [{ address, family }], or a
 *   SourceManagerError: SCM_PRIVATE_HOST for a custom host on a private network the policy refuses, else
 *   SCM_PROVIDER_FAILED. Loopback, link-local (169.254.169.254) and unspecified addresses are always refused.
 * - httpsFetch(lookup, url, init) -> { status, headers, body (a Node stream), url, redirected: false }: the source
 *   manager's transport.
 * - pinnedFetch(url, init?, { lookup?, allowPrivate?, customHost? }) -> a WHATWG Response, for callers written
 *   against fetch (the tracker transport, GitHub App minting, the DefectDojo and SonarQube connections).
 * - privateHostsAllowed({ hosted?, env? }): private networks are allowed on desktop and local installs, and refused
 *   on the hosted gateway and profile workers unless THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1.
 * lookup and the other injected seams accept either a Node callback or a promise-returning function (invoke).
 */

const { lookup: nativeLookup } = require('node:dns');
const https = require('node:https');
const { isIP } = require('node:net');
const { Readable } = require('node:stream');
const { failure } = require('./scm-providers/shared.cjs');

// Support both standard Node callback functions and async injected test seams.
function invoke(fn, args) {
  return new Promise((resolve, reject) => {
    const done = (error, ...values) => {
      if (error) reject(error);
      else resolve(values.length > 1 ? values : values[0]);
    };
    try {
      // Electron wraps execFile for ASAR support with a zero-arity function.
      // Its return value is a ChildProcess, not completion of the Git command.
      // Always supply the callback; promise-based injected transports ignore it.
      const result = fn(...args, done);
      if (result && typeof result.then === 'function') result.then(resolve, reject);
    } catch (error) {
      reject(error);
    }
  });
}
function publicAddress(address) {
  if (isIP(address) === 4) {
    const [a, b, c] = address.split('.').map(Number);
    return !(
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113)
    );
  }
  if (isIP(address) !== 6) return false;
  const [first, second] = address.split(':').map(part => Number.parseInt(part || '0', 16));
  return (
    first >= 0x2000 &&
    first <= 0x3fff &&
    first !== 0x2002 &&
    first !== 0x3fff &&
    !(first === 0x2001 && (second < 0x200 || second === 0xdb8))
  );
}
// Expand any IPv6 spelling (compressed, expanded, zoned, dotted tail) into its eight 16-bit groups.
function ipv6Groups(address) {
  let [text] = address.split('%', 1);
  const dotted = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (dotted) {
    const [a, b, c, d] = dotted.slice(1).map(Number);
    text = `${text.slice(0, dotted.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = text.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups =
    tail === undefined
      ? left
      : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  return groups.map(group => Number.parseInt(group, 16));
}
// Loopback, link-local and unspecified addresses, including the IPv4 forms embedded in IPv6
// (mapped, translated, compatible, NAT64, 6to4 and Teredo) and every IPv6 spelling.
function reservedAddress(address) {
  if (isIP(address) === 4) return /^(?:127\.|0\.|169\.254\.)/.test(address);
  if (isIP(address) !== 6) return true;
  const g = ipv6Groups(address);
  const v4 = (high, low) => reservedAddress(`${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`);
  const zero = count => g.slice(0, count).every(group => group === 0);
  return (
    (zero(7) && g[7] <= 1) ||
    (g[0] & 0xffc0) === 0xfe80 ||
    (zero(5) && (g[5] === 0 || g[5] === 0xffff) && v4(g[6], g[7])) ||
    (zero(4) && g[4] === 0xffff && g[5] === 0 && v4(g[6], g[7])) ||
    (g[0] === 0x64 && g[1] === 0xff9b && g[2] <= 1 && v4(g[6], g[7])) ||
    (g[0] === 0x2002 && v4(g[1], g[2])) ||
    (g[0] === 0x2001 && g[1] === 0 && v4(g[6] ^ 0xffff, g[7] ^ 0xffff))
  );
}
async function resolveHost(
  lookup,
  host,
  signal,
  { allowPrivate = false, customHost = false } = {},
) {
  signal.throwIfAborted();
  const results = await invoke(lookup, [host, { all: true, verbatim: true }]);
  signal.throwIfAborted();
  if (
    !Array.isArray(results) ||
    !results.length ||
    results.length > 32 ||
    results.some(result => !result || result.family !== isIP(result.address))
  )
    throw failure('SCM_PROVIDER_FAILED');
  // Loopback, link-local and unspecified addresses are never a source server, even where private networks are allowed.
  const reserved = reservedAddress;
  if (
    results.some(
      result => !publicAddress(result.address) && (!allowPrivate || reserved(result.address)),
    )
  ) {
    // Only a user-entered custom host gets the specific explanation; fixed cloud origins keep the generic error.
    throw failure(
      customHost &&
        !allowPrivate &&
        results.every(result => publicAddress(result.address) || !reserved(result.address))
        ? 'SCM_PRIVATE_HOST'
        : 'SCM_PROVIDER_FAILED',
    );
  }
  return [
    ...new Map(
      results.map(result => [result.address, { address: result.address, family: result.family }]),
    ).values(),
  ];
}

// Unlike global fetch, HTTPS request supports a pinned lookup without undici or
// another dependency. No redirect handling, proxy, cookies, or automatic unzip.
async function httpsFetch(lookup, urlString, init) {
  const url = new URL(urlString);
  // An IPv6 literal keeps its brackets in url.hostname; the resolver and Node's lookup take the bare address.
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const addresses = await resolveHost(lookup, host, init.signal, {
    allowPrivate: init.allowPrivate === true,
    customHost: init.customHost === true,
  });
  return new Promise((resolve, reject) => {
    const request = https.request(
      url,
      {
        method: init.method || 'GET',
        headers: init.headers,
        signal: init.signal,
        agent: false,
        maxHeaderSize: 16 * 1024,
        lookup(name, options, callback) {
          if (name !== host) return callback(failure('SCM_PROVIDER_FAILED'));
          if (options?.all) callback(null, addresses);
          else callback(null, addresses[0].address, addresses[0].family);
        },
      },
      response =>
        resolve({
          status: response.statusCode,
          headers: response.headers,
          body: response,
          url: urlString,
          redirected: false,
        }),
    );
    request.once('error', reject);
    if (init.body === undefined) request.end();
    else request.end(init.body);
  });
}

const NULL_BODY = new Set([204, 205, 304]);
/** Node's incoming headers as a WHATWG header list; a repeated header is joined as fetch joins it. */
function webHeaders(headers) {
  const list = new Headers();
  for (const [name, value] of Object.entries(headers || {}))
    for (const item of [value].flat()) if (item !== undefined) list.append(name, String(item));
  return list;
}
/**
 * fetch(url, init) through the DNS pin: init.method, init.headers (an object or a Headers), init.body and
 * init.signal are honoured; redirect and the other fetch options do not apply, since nothing is followed. A body
 * that is not a string or a Buffer (FormData, URLSearchParams, a Blob) is encoded as fetch encodes it, and its
 * Content-Type (a multipart boundary included) is sent unless the caller set one. customHost defaults to true
 * because every caller here names a host a user typed.
 */
async function pinnedFetch(
  urlString,
  init = {},
  { lookup = nativeLookup, allowPrivate = false, customHost = true } = {},
) {
  const url = new URL(urlString);
  if (url.protocol !== 'https:' || url.username || url.password)
    throw failure('SCM_PROVIDER_FAILED');
  const headers =
    typeof init.headers?.entries === 'function'
      ? Object.fromEntries(init.headers.entries())
      : { ...init.headers };
  let { body } = init;
  if (body != null && typeof body !== 'string' && !Buffer.isBuffer(body)) {
    const encoded = new Response(body);
    const type = encoded.headers.get('content-type');
    if (type && !Object.keys(headers).some(name => name.toLowerCase() === 'content-type'))
      headers['content-type'] = type;
    body = Buffer.from(await encoded.arrayBuffer());
  }
  const raw = await httpsFetch(lookup, url.href, {
    method: init.method || 'GET',
    headers,
    body: body ?? undefined,
    signal: init.signal || new AbortController().signal,
    allowPrivate: allowPrivate === true,
    customHost: customHost === true,
  });
  const empty = NULL_BODY.has(raw.status) || (init.method || 'GET').toUpperCase() === 'HEAD';
  if (empty) raw.body.destroy();
  return new Response(empty ? null : Readable.toWeb(raw.body), {
    status: raw.status,
    headers: webHeaders(raw.headers),
  });
}

/**
 * Whether a custom host may resolve to a private network address: always on desktop and local installs; on the
 * hosted gateway (hosted) and a profile worker (THREATLINT_PROFILE_WORKER) only when the operator sets
 * THREATLINT_SCM_ALLOW_PRIVATE_HOSTS=1. Loopback, link-local and unspecified addresses stay refused either way.
 */
function privateHostsAllowed({ hosted = false, env = process.env } = {}) {
  return hosted || env.THREATLINT_PROFILE_WORKER
    ? env.THREATLINT_SCM_ALLOW_PRIVATE_HOSTS === '1'
    : true;
}

module.exports = {
  invoke,
  publicAddress,
  ipv6Groups,
  reservedAddress,
  resolveHost,
  httpsFetch,
  pinnedFetch,
  privateHostsAllowed,
};
