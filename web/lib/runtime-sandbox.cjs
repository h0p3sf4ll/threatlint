'use strict';

/** Source-backed scans reuse the Python sandbox, while live URL scans keep their existing transport. */
const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { python, pythonArgs, childPythonPath } = require('./python-cli.cjs');
const { validateConfig, analyzeResponse, markdownExport, htmlExport } = require('./runtime.cjs');
const { redactText } = require('./scan-import/redaction.cjs');
const { HttpError } = require('./http.cjs');
const { requireRepository } = require('./working-copies.cjs');

const AUTH = new Set(['none', 'basic', 'bearer', 'cookie', 'api-key', 'headers']);
const REDACTED = '<redacted credential>';

// Fatal, so invalid UTF-8 throws instead of becoming U+FFFD; ignoreBOM keeps a leading BOM as part of the text, as
// the Python bridge's utf-8 decode does.
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * The decoded credentials of a headers profile's own Basic pair: 'user:password' and the password, the nonempty
 * ones, or none. Every pair follows the rule src/threatlint/runtime_workbench.py's decoded_pairs states in the same
 * words: the text after the scheme is a pair when, with its trailing '=' removed, it uses only the standard Base64
 * alphabet and its length is not one more than a multiple of four; padding is optional and extra padding is
 * ignored. It is decoded as UTF-8, and as ISO-8859-1 when the bytes are not valid UTF-8. The decoded
 * 'user:password' and the password (everything after the first ':') are secrets when the decoded text holds a ':'
 * and the user and the password are not both empty. Buffer.from(text, 'base64') never throws and drops characters
 * outside the alphabet, so the alphabet and the length are checked first. Nonzero bits after the last byte are
 * ignored, as common server decoders ignore them.
 *
 * Accepted gaps, the same on both sides: only one reading of the bytes is listed. A server that decodes UTF-8 with
 * replacement characters, or that reads valid UTF-8 bytes as ISO-8859-1, may echo a reading that is not listed; so
 * may a server that accepts a pair written in the URL-safe alphabet.
 */
function decodedPair(pair) {
  const unpadded = pair.replace(/=+$/, '');
  if (!/^[A-Za-z0-9+/]*$/.test(unpadded) || unpadded.length % 4 === 1) return [];
  const bytes = Buffer.from(unpadded, 'base64');
  let text;
  try {
    text = strictUtf8.decode(bytes);
  } catch {
    // Servers such as Tomcat decode Basic credentials as ISO-8859-1, which reads every byte.
    text = bytes.toString('latin1');
  }
  const colon = text.indexOf(':');
  // ':' alone (empty user and password) would match every colon in every response string.
  return colon === -1 || text === ':' ? [] : [text, text.slice(colon + 1)].filter(Boolean);
}

/**
 * The Base64 pairs a profile's Basic Authorization carries, in every form an application may echo. A basic profile's
 * pair is built from username:password. A 'headers' profile's pair is its own Authorization value, trimmed, after a
 * scheme that is 'basic' in any letter case and the first run of whitespace. Each pair is listed as given, without
 * its '=' padding and in base64url ('+/' as '-_'); the padded form is the longest, so it is still replaced whole.
 * For a headers profile the decoded pair and its password are secrets too, when the pair decodes as decodedPair
 * says; a basic profile's password is already a secret of its own.
 */
function basicPairs(auth) {
  const pairs = [];
  const decoded = [];
  if (typeof auth.username === 'string' && typeof auth.password === 'string')
    pairs.push(Buffer.from(`${auth.username}:${auth.password}`).toString('base64'));
  for (const [name, value] of Object.entries(auth.type === 'headers' ? auth.headers : {})) {
    if (name.toLowerCase() !== 'authorization' || typeof value !== 'string') continue;
    const match = /^(\S+)\s+(.*)$/s.exec(value.trim());
    if (match && match[1].toLowerCase() === 'basic') {
      const pair = match[2].trim();
      pairs.push(pair);
      decoded.push(...decodedPair(pair));
    }
  }
  return pairs
    .flatMap(pair => {
      const unpadded = pair.replace(/=+$/, '');
      return [pair, unpadded, unpadded.replace(/\+/g, '-').replace(/\//g, '_')];
    })
    .concat(decoded);
}

/**
 * The scope's own credential values, once each, in scope order. They are not sorted: withoutSecrets finds every
 * occurrence of every secret in one scan and merges overlapping runs, so its output does not depend on the order.
 */
function scopeSecrets(scope) {
  const auths = [scope.auth, ...scope.roles.map(role => role.auth)];
  return auths
    .flatMap(auth =>
      Object.entries(auth).flatMap(([key, value]) =>
        key === 'headers'
          ? Object.values(value)
          : ['token', 'password', 'cookie', 'value'].includes(key)
            ? [value]
            : [],
      ),
    )
    .concat(auths.flatMap(basicPairs))
    .filter(
      (value, index, all) => typeof value === 'string' && value && all.indexOf(value) === index,
    );
}

const secretNeedles = new WeakMap();
/**
 * text with every secret replaced in one pass over the original text, so a marker already written is never rewritten.
 * Every occurrence of every secret is found, overlapping ones included, and each run of overlapping occurrences
 * becomes one marker: no credential keeps a visible head or tail when another one overlaps it. Occurrences that only
 * touch stay separate markers, as two separate echoes do. The secrets may come in any order: the result is the
 * same for every order, so neither this function nor scopeSecrets sorts them.
 */
function withoutSecrets(text, secrets) {
  const value = String(text ?? '');
  // An empty secret would match everywhere and never advance, so only nonempty strings are searched for.
  let needles = secretNeedles.get(secrets);
  if (!needles) {
    needles = secrets.filter(secret => typeof secret === 'string' && secret);
    secretNeedles.set(secrets, needles);
  }
  // Each secret's next occurrence; the earliest one is taken each time, so the occurrences arrive in order.
  const next = needles.map(secret => value.indexOf(secret));
  let output = '',
    written = 0,
    start = -1,
    end = -1;
  for (;;) {
    let pick = -1;
    for (let index = 0; index < needles.length; index++)
      if (next[index] !== -1 && (pick === -1 || next[index] < next[pick])) pick = index;
    if (pick === -1) break;
    const at = next[pick];
    const stop = at + needles[pick].length;
    if (at < end) end = Math.max(end, stop);
    else {
      if (end !== -1) output += value.slice(written, start) + REDACTED;
      written = end === -1 ? written : end;
      start = at;
      end = stop;
    }
    next[pick] = value.indexOf(needles[pick], at + 1);
  }
  if (end !== -1) output += value.slice(written, start) + REDACTED;
  return output + value.slice(end === -1 ? written : end);
}

/** value with the secrets replaced inside its string values; keys, numbers and booleans are kept as they are. */
function redactValues(value, secrets) {
  if (typeof value === 'string') return withoutSecrets(value, secrets);
  if (Array.isArray(value)) return value.map(item => redactValues(item, secrets));
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, redactValues(item, secrets)]),
    );
  return value;
}

function createSandboxRuntime({ live, store, resolveSource, spawnImpl = spawn }) {
  const scans = new Map(),
    children = new Map();
  let starting = 0;
  const publicScan = scan => structuredClone(scan);
  const event = (scan, message) => scan.events.push({ at: Date.now(), message });
  function finish(scan, result, scope) {
    // Each credential value is replaced in one pass, in any order, inside string values only. Keys, numbers and
    // booleans are never touched, and neither is a request id: ids are the bridge's own request indexes.
    const secrets = scopeSecrets(scope);
    const redact = value => redactValues(value, secrets);
    // A response is joined to its identity by its raw id only, so the redacted copy keeps every response's raw id.
    // The observed map is keyed by the raw identity's scope label and path, which the lookups below read; a
    // credential that also appears in a path or label would otherwise make every lookup miss.
    const { identities, responses: rawResponses } = result;
    result = redact(result);
    if (Array.isArray(result.responses))
      result.responses = result.responses.map((response, index) =>
        response && typeof response === 'object'
          ? { ...response, id: rawResponses[index].id }
          : response,
      );
    scan.coverage.cleanup = result.cleanup;
    scan.coverage.isolation = result.isolation;
    scan.coverage.tests = result.tests;
    const observed = new Map();
    const findingFor = finding =>
      scan.findings.push({
        ...finding,
        id: `RT-${String(scan.findings.length + 1).padStart(3, '0')}`,
      });
    let unmatched = 0;
    for (const [index, response] of (result.responses || []).entries()) {
      // A response whose id finds no identity is attributed to no one: no identity, no path, no comparison.
      const raw = Object.hasOwn(identities, String(response.id))
        ? identities[response.id] || null
        : null;
      if (!raw) unmatched++;
      const identity = raw ? redact(raw) : {};
      const headers = Object.fromEntries(
        (response.headers || []).map(([key, value]) => [key.toLowerCase(), redactText(value)]),
      );
      const record = {
        id: `request-${index}`,
        ...identity,
        method: 'GET',
        statusCode: response.status || null,
        elapsedMs: response.elapsed_ms,
        error: response.error ? 'Sandbox request failed' : null,
      };
      // Bodies and auth headers never enter the public snapshot. Findings contain bounded, redacted observations.
      scan.requests.push(record);
      // Keyed by the raw scope label and path, never published; the body stored here is redacted.
      if (raw)
        observed.set(`${raw.identity}|${raw.path}`, {
          status: response.status,
          body: response.body || '',
        });
      scan.nodes.push({
        id: record.id,
        kind: 'response',
        label: `${identity.path} · ${response.status || 'failed'}`,
        status: response.status ? 'observed' : 'failed',
        evidence: record,
      });
      if (response.status)
        for (const finding of analyzeResponse(
          record,
          { headers, body: redactText(response.body || '') },
          scope,
        )) {
          findingFor(finding);
        }
    }
    // One bounded line, so a gap in the comparisons is visible instead of silent.
    if (unmatched)
      event(
        scan,
        `${unmatched} of ${result.responses.length} sandbox responses could not be matched to a request; ` +
          'their comparisons were skipped',
      );
    for (const item of scope.assertions) {
      const anon = observed.get(`anonymous|${item.path}`);
      if (anon && !item.expected.includes(anon.status))
        findingFor({
          rule: 'RT-AUTHZ-ASSERT',
          severity: anon.status < 300 ? 'HIGH' : 'MEDIUM',
          title: `Access-control assertion failed for ${item.path}`,
          cwe: 'CWE-862',
          path: item.path,
          identity: 'anonymous',
          description: `Anonymous response ${anon.status}; expected ${item.expected.join(' or ')}.`,
          fix: 'Check the intended access policy and enforce it server-side.',
          evidence: { expected: item.expected, observed: anon.status },
        });
    }
    for (const requestPath of scope.paths) {
      const main = observed.get(`primary|${requestPath}`),
        anon = observed.get(`anonymous|${requestPath}`);
      if (!main || main.status >= 300 || !main.body) continue;
      const sensitive =
        /api|admin|account|user|private|profile|order|billing|settings/i.test(requestPath) &&
        !/health|status|ping|version|public/i.test(requestPath);
      if (
        anon &&
        anon.status < 300 &&
        anon.body === main.body &&
        sensitive &&
        !scope.assertions.some(item => item.path === requestPath)
      ) {
        findingFor({
          rule: 'RT-AUTHZ-ANON-EQUAL',
          severity: 'MEDIUM',
          title: `${requestPath} returns identical content with and without credentials`,
          path: requestPath,
          identity: 'anonymous',
          cwe: 'CWE-306',
          description:
            'The sandbox returned the same nonempty body to both identities. Confirm whether this route is intended to be public.',
          fix: 'Verify the route access policy and enforce authentication on protected routes.',
          evidence: { authenticated: main.status, anonymous: anon.status },
        });
      }
      for (const role of scope.roles) {
        const other = observed.get(`${role.label}|${requestPath}`);
        if (
          (!anon || [401, 403].includes(anon.status)) &&
          other?.status < 300 &&
          other.body === main.body
        )
          findingFor({
            rule: 'RT-AUTHZ-ROLE-EQUAL',
            severity: /admin/i.test(requestPath) ? 'HIGH' : 'MEDIUM',
            title: `${role.label} receives the primary identity's ${requestPath} content`,
            path: requestPath,
            identity: role.label,
            cwe: 'CWE-639',
            description:
              'Both identities received identical content. Validate the intended role boundary before declaring an authorization bypass.',
            fix: 'Enforce the intended role and object permissions on the server.',
            evidence: { primary: main.status, role: other.status },
          });
      }
    }
    if (scan.status !== 'cancelling') scan.status = 'complete';
  }
  return {
    get active() {
      return starting > 0 || children.size > 0 || live.active === true;
    },
    /** organization: whose workspace a checkout made for this scan is (work-scope.cjs). */
    async start(config, organization = null) {
      if (!config?.source?.workspaceId && !config?.source?.url) return live.start(config);
      if (config.source.confirmBuild !== true)
        throw new HttpError('Authorize building the supplied source in an ephemeral environment');
      if (scans.size >= 25) {
        const old = [...scans].find(([, scan]) => scan.status !== 'running');
        if (old) scans.delete(old[0]);
        else throw new HttpError('Sandbox history is full of active scans', 429);
      }
      if (children.size + starting >= 2)
        throw new HttpError('Two source-backed runtime scans are already running', 429);
      const scope = validateConfig({
        ...config,
        target: 'http://127.0.0.1',
        authorization: { ...config.authorization, allowPrivate: true },
      });
      if (scope.limits.maxRequests > 40)
        throw new HttpError('The isolated environment supports at most 40 requests');
      if ([scope.auth, ...scope.roles.map(role => role.auth)].some(auth => !AUTH.has(auth.type)))
        throw new HttpError(
          'For isolated scans, use sandbox test credentials: bearer, basic, cookie, API key, or custom headers',
        );
      if (
        [scope.auth, ...scope.roles.map(role => role.auth)].some(
          auth => auth.type === 'api-key' && auth.location !== 'header',
        )
      )
        throw new HttpError(
          'Isolated scans support API keys in headers; query placement is unavailable',
        );
      if (
        scope.roles.some(role => /^(primary|anonymous)$/i.test(role.label)) ||
        new Set(scope.roles.map(role => role.label)).size !== scope.roles.length
      )
        throw new HttpError('Use distinct role names other than primary or anonymous');
      if (scope.assertions.length && scope.auth.type !== 'none' && !scope.compareAnonymous)
        throw new HttpError(
          'Enable anonymous comparison to evaluate the access-control assertions',
        );
      if (scope.auth.type === 'none' && config.source.anonymousConfirmed !== true)
        throw new HttpError(
          'Provide sandbox test credentials, or explicitly choose an anonymous-only scan',
        );
      const identities = 1 + scope.roles.length + Number(scope.compareAnonymous);
      if (scope.paths.length * identities > scope.limits.maxRequests)
        throw new HttpError('Paths and roles exceed the shared sandbox request budget');
      if (config.source.workspaceId && config.source.url)
        throw new HttpError('Choose a workspace or a source URL');
      starting++;
      try {
        let workspace;
        if (config.source.workspaceId) {
          const session = store.sessions.get(config.source.workspaceId);
          if (!session || !fs.existsSync(session.repoPath))
            throw new HttpError('Source workspace not found', 404);
          requireRepository(session, 'start it in the sandbox');
          workspace = { id: session.id, repoPath: session.repoPath };
        } else
          workspace = await resolveSource(
            config.source.url,
            config.source.branch || '',
            organization,
          );
        const scan = {
          id: crypto.randomUUID(),
          status: 'running',
          target: 'http://sandbox.internal',
          startedAt: Date.now(),
          finishedAt: null,
          requests: [],
          findings: [],
          nodes: [],
          edges: [],
          events: [],
          coverage: {
            authorization: scope.reason,
            authType: scope.auth.type,
            maxRequests: scope.limits.maxRequests,
            sourceWorkspaceId: workspace.id,
            environment: 'ephemeral Docker sandbox',
          },
        };
        const child = spawnImpl(python(), pythonArgs(['-m', 'threatlint.runtime_workbench']), {
          windowsHide: true,
          env: {
            ...process.env,
            PYTHONPATH: childPythonPath(process.env.PYTHONPATH),
            PYTHONIOENCODING: 'utf-8',
          },
        });
        scans.set(scan.id, scan);
        children.set(scan.id, child);
        const secrets = scopeSecrets(scope);
        let pending = '',
          failure = false,
          received = false;
        const timer = setTimeout(() => child.kill('SIGTERM'), 30 * 60000);
        child.stdout.on('data', chunk => {
          pending += chunk;
          if (pending.length > 20 * 1024 * 1024) {
            failure = true;
            child.kill('SIGTERM');
            return;
          }
          const lines = pending.split('\n');
          pending = lines.pop();
          for (const line of lines) {
            try {
              const data = JSON.parse(line);
              if (data.stage)
                event(scan, redactText(withoutSecrets(data.stage, secrets)).slice(0, 200));
              if (data.error) {
                failure = true;
                event(scan, redactText(withoutSecrets(data.error, secrets)).slice(0, 200));
              }
              if (data.result) {
                finish(scan, data.result, scope);
                received = true;
              }
            } catch {
              failure = true;
            }
          }
        });
        // Build stderr can contain credentials or repository scripts; never return it as evidence.
        child.stderr.on('data', () => {});
        child.on('error', () => {
          failure = true;
          scan.status = 'failed';
          event(scan, 'Python runtime bridge could not start');
        });
        child.on('close', code => {
          clearTimeout(timer);
          children.delete(scan.id);
          scan.finishedAt = Date.now();
          scan.status =
            scan.status === 'cancelling'
              ? 'cancelled'
              : code !== 0 || failure || !received
                ? 'failed'
                : 'complete';
          if (!received) {
            scan.coverage.cleanup = 'unverified';
            event(
              scan,
              'Scan incomplete. Verify Docker build/start configuration and labelled resource cleanup.',
            );
          }
        });
        child.stdin.end(
          JSON.stringify({
            repoPath: workspace.repoPath,
            paths: scope.paths,
            auth: scope.auth,
            roles: scope.roles,
            checks: { compareAnonymous: scope.compareAnonymous },
            limits: scope.limits,
          }),
        );
        return { id: scan.id };
      } finally {
        starting--;
      }
    },
    get(id) {
      return scans.has(id) ? publicScan(scans.get(id)) : live.get(id);
    },
    cancel(id) {
      const child = children.get(id);
      if (!scans.has(id)) return live.cancel(id);
      if (child) {
        scans.get(id).status = 'cancelling';
        child.kill('SIGTERM');
      }
      return true;
    },
    exportScan(id, format) {
      if (!scans.has(id)) return live.exportScan(id, format);
      const scan = publicScan(scans.get(id));
      return format === 'json'
        ? { contentType: 'application/json', body: JSON.stringify(scan, null, 2) }
        : format === 'md'
          ? { contentType: 'text/markdown', body: markdownExport(scan) }
          : { contentType: 'text/html', body: htmlExport(scan) };
    },
    startBrowser: config => live.startBrowser(config),
    finishBrowser: id => live.finishBrowser(id),
    async close() {
      const stopped = [...children.values()].map(
        child =>
          new Promise(resolve => {
            child.once('close', resolve);
            child.kill('SIGTERM');
          }),
      );
      await Promise.all([live.close?.(), ...stopped]);
    },
  };
}
module.exports = { createSandboxRuntime };
