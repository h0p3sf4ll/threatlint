'use strict';

/**
 * DefectDojo (findings management) and SonarQube (scanning tool) connections for the Workbench, mirroring
 * src/threatlint/integrations/. The Workbench reviews
 * findings through the Python CLI (`threatlint dojo|sonar fetch/checkout/resolve`) so it behaves exactly like the CLI;
 * this module holds what Node needs itself: the saved connection (~/.threatlint/defectdojo.json and sonarqube.json,
 * mode 0600, shared with `threatlint dojo|sonar login`), URL validation, reference parsing, the token check, and the
 * write-back used when an imported scan report is posted (attach/note/status for DefectDojo, comment/transition for
 * SonarQube), and the DefectDojo findings a Workbench review triages as issue tracker tickets. Tokens are never
 * returned to the page and every request refuses redirects.
 *
 * Both servers are self-hosted, so every request (the token check when settings are saved included) goes through
 * hostFetch: the host is resolved first and refused on a loopback, link-local or unspecified address, and on a
 * private one unless privateHostsAllowed() (./pinned-https.cjs) allows it, and the connection is pinned to the
 * addresses checked. network = { fetchImpl?, lookup?, allowPrivate? } is the test seam of every request below;
 * the global fetch counts as no fetchImpl.
 *
 * Secrets at rest (secret-box.cjs): the token is saved sealed as encryptedToken, bound to the URL, under
 * the secrets.key the CLI shares; a file an older build saved in plaintext is read, and sealSaved (run at
 * Workbench start) seals it once. readConfig(id, { secret: false }) and publicConfig never decrypt.
 */

const { lookup: nativeLookup } = require('node:dns');
const fs = require('node:fs');
const { isIP } = require('node:net');
const path = require('node:path');
const { writeFileAtomic } = require('./atomic-file.cjs');
const { HttpError } = require('./http.cjs');
const secrets = require('./secret-box.cjs');
const { sealPlaintext } = require('./threatlint-config.cjs');
const { CLOSING_COMMENT, TRUE_POSITIVE_COMMENT } = require('./servicenow.cjs');

const { dispositionState, CONSERVATIVE_NOTE } = require('./finding-disposition.cjs');
const { redactText } = require('./scan-import/redaction.cjs');
const { pinnedFetch, resolveHost, privateHostsAllowed } = require('./pinned-https.cjs');

/** The fetch Node provides, taken before any test can replace it: passed as fetchImpl, it is not an injected one. */
const NATIVE_FETCH = globalThis.fetch;

const HTTP_TIMEOUT_MS = 30_000;
const DOCX_TYPE = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
const LEGACY_DISPOSITIONS = ['TRUE POSITIVE', 'FALSE POSITIVE', 'AMBIGUOUS'];

const TOOLS = {
  dojo: {
    id: 'dojo',
    name: 'defectdojo',
    kind: 'findings-management',
    label: 'DefectDojo',
    file: 'defectdojo.json',
    urlEnv: 'THREATLINT_DOJO_URL',
    tokenEnv: 'THREATLINT_DOJO_TOKEN',
    example: 'DOJO-123',
    attachments: true,
  },
  sonar: {
    id: 'sonar',
    name: 'sonarqube',
    kind: 'scanning',
    label: 'SonarQube',
    file: 'sonarqube.json',
    urlEnv: 'THREATLINT_SONAR_URL',
    tokenEnv: 'THREATLINT_SONAR_TOKEN',
    example: 'SONAR-AYxExampleKey01',
    attachments: false,
  },
};
const SONAR_SUMMARY = {
  'FALSE POSITIVE': 'Closed by Threatlint as a false positive.',
  'TRUE POSITIVE': 'True positive per Threatlint review; left open.',
  AMBIGUOUS: 'Ambiguous per Threatlint review; left open pending the evidence the report names.',
};

function tool(id) {
  const found = Object.hasOwn(TOOLS, id)
    ? TOOLS[id]
    : Object.values(TOOLS).find(item => item.name === id);
  if (!found) throw new HttpError('tool must be "dojo" (DefectDojo) or "sonar" (SonarQube)');
  return found;
}

// ── Connection ──────────────────────────────────────────────────────────────

function configPath(id) {
  return path.join(secrets.threatlintHome(), tool(id).file);
}

/** The saved file as an object ({} when missing or not one); no decryption. */
function savedRecord(id) {
  try {
    const value = JSON.parse(fs.readFileSync(configPath(id), 'utf8'));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}

/** How a token is sealed: the store is the file's name (defectdojo, sonarqube), bound to its URL. */
function tokenSecret(id, record) {
  return {
    box: secrets.homeSecretBox(),
    store: tool(id).name,
    context: [['url', typeof record.url === 'string' ? record.url : undefined]],
  };
}

/** The saved URL and token; with { secret: false } the token is '' (never decrypted). */
function readConfig(id, { secret = true } = {}) {
  const value = savedRecord(id);
  return {
    url: String(value.url || ''),
    token: secret ? secrets.readSecret(value, 'token', tokenSecret(id, value)) : '',
  };
}
/** Saves { url, token } owner-only with the token sealed. */
function writeConfig(id, values) {
  const file = configPath(id);
  const { token, ...rest } = values;
  require('./private-folder.cjs').makePrivateFolder(path.dirname(file));
  writeFileAtomic(
    file,
    `${JSON.stringify(token ? secrets.sealInto(rest, 'token', token, tokenSecret(id, rest)) : rest, null, 2)}\n`,
  );
}
function clearConfig(id) {
  try {
    fs.unlinkSync(configPath(id));
    return true;
  } catch {
    return false;
  }
}
/** Seals a file an older build saved with the token in plaintext; true when it was rewritten. */
function sealSaved(id) {
  return sealPlaintext(configPath(id), 'token', values => writeConfig(id, values));
}
/** What the settings page may see: never the token itself, and no decryption. */
function publicConfig(id) {
  const saved = savedRecord(id);
  const { url } = readConfig(id, { secret: false });
  const spec = tool(id);
  const hasSaved = [saved.token, saved[secrets.sealedField('token')]].some(
    value => typeof value === 'string' && value,
  );
  return {
    tool: spec.id,
    kind: spec.kind,
    label: spec.label,
    url: url || process.env[spec.urlEnv] || '',
    hasToken: hasSaved || !!process.env[spec.tokenEnv],
    tokenSource: hasSaved ? 'saved' : process.env[spec.tokenEnv] ? 'environment' : null,
    path: configPath(id),
  };
}

/** HTTPS base URL (origin plus an optional context path); a pasted API URL is trimmed back to its base. */
function validateBaseUrl(value, id) {
  const { label } = tool(id);
  let url;
  try {
    url = new URL(String(value || '').trim());
  } catch {
    throw new HttpError(`Enter the HTTPS ${label} URL`);
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash)
    throw new HttpError(`Use the HTTPS ${label} URL, e.g. https://${tool(id).name}.example.test`);
  const pathname = url.pathname.replace(/\/api(?:\/v2)?(?:\/.*)?$/, '').replace(/\/+$/, '');
  if (pathname && !/^(?:\/[A-Za-z0-9._~-]+){1,4}$/.test(pathname))
    throw new HttpError(`The ${label} URL path is not a plain context path`);
  return `${url.origin}${pathname}`;
}

/** Connection for a request: saved settings, then the environment. */
function connection(id) {
  const spec = tool(id);
  const saved = readConfig(id);
  const url = saved.url || process.env[spec.urlEnv] || '';
  const token = saved.token || process.env[spec.tokenEnv] || '';
  if (!url || !token)
    throw new HttpError(
      `Add the ${spec.label} URL and API token in Settings → ${spec.label} (or run \`threatlint ${spec.id} login\`).`,
      412,
    );
  return { tool: spec.id, url: validateBaseUrl(url, id), token };
}

function authHeaders(id, token) {
  return tool(id).id === 'dojo'
    ? { Authorization: `Token ${token}` }
    : { Authorization: `Basic ${Buffer.from(`${token}:`).toString('base64')}` };
}

/**
 * fetch(url, init) for a saved DefectDojo or SonarQube host. Without an injected fetchImpl (or with the global
 * fetch) it is pinnedFetch: resolved, checked and pinned. An injected fetchImpl, a test seam, is still refused an
 * IP-literal host, and every host when a lookup is injected too. A refusal is a SourceManagerError: code
 * SCM_PRIVATE_HOST for a private address this deployment refuses, else SCM_PROVIDER_FAILED.
 */
async function hostFetch(
  url,
  init,
  { fetchImpl, lookup, allowPrivate = privateHostsAllowed() } = {},
) {
  const network = { lookup: lookup || nativeLookup, allowPrivate, customHost: true };
  if (!fetchImpl || fetchImpl === NATIVE_FETCH) return pinnedFetch(url, init, network);
  // An IPv6 literal is checked as the address itself, without its URL brackets.
  const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
  if (lookup || isIP(host))
    await resolveHost(network.lookup, host, init.signal || new AbortController().signal, network);
  return fetchImpl(url, init);
}

async function requestJson(network, id, url, options = {}) {
  const { label } = tool(id);
  let response;
  try {
    // redirect: 'error' keeps the token on the validated host.
    response = await hostFetch(
      url,
      {
        ...options,
        headers: { Accept: 'application/json', ...options.headers },
        redirect: 'error',
        signal: options.signal || AbortSignal.timeout(HTTP_TIMEOUT_MS),
      },
      network,
    );
  } catch (error) {
    if (error?.code === 'SCM_PRIVATE_HOST') throw new HttpError(error.message, 400);
    const reason =
      error?.code === 'SCM_PROVIDER_FAILED'
        ? 'its address was refused or could not be resolved'
        : error.cause?.message || error.message;
    throw new HttpError(`${label} request failed: ${reason}`, 502);
  }
  if (!response.ok) {
    const hint =
      {
        401: ' Check the API token.',
        403: ' The token lacks permission for this operation.',
        404: ' Not found; check the reference and the base URL.',
      }[response.status] || '';
    throw Object.assign(new HttpError(`${label} returned HTTP ${response.status}.${hint}`, 502), {
      upstreamStatus: response.status,
    });
  }
  const text =
    typeof response.text === 'function'
      ? await response.text()
      : JSON.stringify(await response.json());
  if (!text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(`${label} returned a non-JSON response (check the URL)`, 502);
  }
}

/** Checks a token against the server, and its address, before it is saved. */
async function validateToken(id, url, token, network = {}) {
  if (typeof token !== 'string' || !/^[\x21-\x7e]{8,400}$/.test(token))
    throw new HttpError(`That does not look like a ${tool(id).label} API token`);
  if (tool(id).id === 'dojo') {
    await requestJson(network, id, `${url}/api/v2/findings/?limit=1`, {
      headers: authHeaders(id, token),
    });
    return;
  }
  const result = await requestJson(network, id, `${url}/api/authentication/validate`, {
    headers: authHeaders(id, token),
  });
  if (result?.valid !== true) throw new HttpError('SonarQube did not accept the token', 400);
}

// ── References ──────────────────────────────────────────────────────────────

const DOJO_REF = /^(?:DOJO-|DOJO:|DEFECTDOJO-)?(\d{1,12})$/i;
const SONAR_REF = /^(?:(SONAR-HOTSPOT-|HOTSPOT-)|(?:SONAR-)?)([A-Za-z0-9_-]{6,64})$/i;

/** Canonical references (DOJO-123, SONAR-<key>, SONAR-HOTSPOT-<key>) from free text; bounded and de-duplicated. */
function parseReferences(id, value) {
  const spec = tool(id);
  const text = Array.isArray(value) ? value.join(' ') : String(value ?? '');
  // No count limit; the WebSocket/JSON payload limit (7 MB) is the only size bound.
  const tokens = text.split(/[\s,;]+/).filter(Boolean);
  const pattern = spec.id === 'dojo' ? DOJO_REF : SONAR_REF;
  const invalid = tokens.filter(token => !pattern.test(token));
  if (invalid.length)
    throw new HttpError(
      `Not a ${spec.label} ${spec.id === 'dojo' ? 'finding id' : 'issue or hotspot key'}: ${invalid.slice(0, 5).join(', ')} (e.g. ${spec.example})`,
    );
  const references = [
    ...new Set(
      tokens.map(token => {
        const match = pattern.exec(token);
        return spec.id === 'dojo'
          ? `DOJO-${Number(match[1])}`
          : match[1]
            ? `SONAR-HOTSPOT-${match[2]}`
            : `SONAR-${match[2]}`;
      }),
    ),
  ];
  if (!references.length) throw new HttpError(`Enter at least one ${spec.label} reference`);
  return references;
}

/** True when the text names the reference as a whole token (DOJO-12 does not match DOJO-123). */
function mentions(text, reference) {
  return new RegExp(
    `(?<![\\w-])${reference.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w-])`,
    'i',
  ).test(String(text || ''));
}

// ── Findings for a Workbench review ─────────────────────────────────────────

const DOJO_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const dojoText = value =>
  typeof value === 'string' || typeof value === 'number' ? String(value).trim() : '';

/**
 * An engagement's repository URI without userinfo, query or fragment, where a clone credential often sits;
 * the rest is redacted like the finding text. A value that is not a URL (git@host:path) is redacted only.
 */
function dojoRepository(value) {
  const raw = dojoText(value);
  try {
    const url = new URL(raw);
    url.username = url.password = url.search = url.hash = '';
    return redactText(url.href);
  } catch {
    return redactText(raw);
  }
}

/** A DefectDojo finding as a review item: the shape ticket-ingestion.cjs gives issue tracker tickets. */
function dojoItem(row, test, engagement) {
  const id = `DOJO-${row.id}`;
  const severity = dojoText(row.severity).toUpperCase().replace('INFORMATIONAL', 'INFO');
  const line = Number(row.line || row.sast_source_line);
  const filePath = dojoText(row.file_path) || dojoText(row.sast_source_file_path);
  const cwe = Number.isSafeInteger(row.cwe) && row.cwe > 0 ? `CWE-${row.cwe}` : '';
  const vulnerabilityIds = (Array.isArray(row.vulnerability_ids) ? row.vulnerability_ids : [])
    .map(entry => dojoText(entry?.vulnerability_id))
    .filter(Boolean);
  const context = {
    test: dojoText(test.title) || dojoText(test.name),
    testType: dojoText(test.test_type_name),
    engagement: dojoText(engagement.name),
    repository: dojoRepository(engagement.source_code_management_uri),
    branch: dojoText(test.branch_tag) || dojoText(engagement.branch_tag),
    commit: dojoText(test.commit_hash) || dojoText(engagement.commit_hash),
  };
  return {
    id,
    title: redactText(dojoText(row.title) || id).slice(0, 300),
    description: redactText(dojoText(row.description)).slice(0, 12000),
    timestamp: dojoText(row.date) || dojoText(row.created),
    severity: DOJO_SEVERITIES.has(severity) ? severity : 'UNSPECIFIED',
    disposition:
      row.false_p === true
        ? 'FALSE POSITIVE'
        : row.active === false || row.is_mitigated === true
          ? 'REMEDIATED'
          : 'OPEN',
    workspace: context.repository || context.engagement || 'DefectDojo',
    labels: (Array.isArray(row.tags) ? row.tags : []).map(dojoText).filter(Boolean).join(' '),
    scanner: context.testType || 'unknown',
    rule: dojoText(row.vuln_id_from_tool) || vulnerabilityIds.join(', ') || cwe || 'n/a',
    hasEvidence: !!(filePath && Number.isInteger(line) && line > 0),
    ...(filePath ? { file_path: filePath } : {}),
    ...(Number.isInteger(line) && line > 0 ? { line } : {}),
    ...(cwe ? { cwe } : {}),
    ...Object.fromEntries(Object.entries(context).filter(([, value]) => value)),
  };
}

/**
 * DefectDojo findings by id from the saved connection, for a Workbench review ("Find signal in the noise"), with
 * the test and engagement context (names, branch, commit, repository) the token can read, as `threatlint dojo
 * fetch` adds it. A test or engagement that cannot be read is left out; a finding that cannot be read stops the
 * fetch. Titles, descriptions and the repository URI are redacted, and the token is only ever sent to the saved host.
 */
async function fetchDojoFindings(references, { signal, ...network } = {}) {
  const conn = connection('dojo');
  const headers = authHeaders('dojo', conn.token);
  const get = route =>
    requestJson(network, 'dojo', `${conn.url}/api/v2/${route}/`, {
      headers,
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(HTTP_TIMEOUT_MS)])
        : AbortSignal.timeout(HTTP_TIMEOUT_MS),
    });
  // Findings of one test share it and its engagement: each is read once.
  const related = new Map();
  const read = (kind, value) => {
    if (value && typeof value === 'object') return value;
    if (!Number.isSafeInteger(value) || value < 1) return {};
    const key = `${kind}/${value}`;
    if (!related.has(key))
      related.set(
        key,
        get(key).then(
          found => found || {},
          () => ({}),
        ),
      );
    return related.get(key);
  };
  const items = [];
  for (const reference of parseReferences('dojo', references)) {
    let row;
    try {
      row = await get(`findings/${Number(reference.slice(5))}`);
    } catch (error) {
      if ([403, 404].includes(error.upstreamStatus))
        throw new HttpError(`${reference} was not found or is not readable with this token`, 404);
      throw error;
    }
    if (!row || !Number.isSafeInteger(row.id) || row.id < 1)
      throw new HttpError('DefectDojo returned a finding without a valid id', 502);
    const test = await read('tests', row.test);
    items.push(dojoItem(row, test, await read('engagements', test.engagement)));
  }
  return items;
}

// ── Write-back (scan-import posts) ──────────────────────────────────────────

/**
 * DefectDojo: attach the PDF report (skipping one already attached), add the Threatlint note, then
 * FALSE POSITIVE -> false_p / inactive; verified TRUE POSITIVE -> verified; unverified TRUE POSITIVE -> note only.
 */
async function resolveDojo(
  conn,
  reference,
  { disposition, unverified = false, files = [] },
  network = {},
) {
  const [ref] = parseReferences('dojo', reference);
  if (!LEGACY_DISPOSITIONS.includes(disposition))
    throw new HttpError(`${ref} has no TRUE POSITIVE / FALSE POSITIVE disposition`);
  ({ disposition, unverified } = dispositionState(disposition, unverified));
  const findingId = Number(ref.slice(5));
  const base = `${conn.url}/api/v2/findings/${findingId}`;
  const headers = authHeaders('dojo', conn.token);
  let finding;
  try {
    finding = await requestJson(network, 'dojo', `${base}/`, { headers });
  } catch (error) {
    if ([403, 404].includes(error.upstreamStatus))
      throw Object.assign(
        new HttpError(`${ref} was not found or is not readable with this token`, 404),
        { code: 'finding_unreadable' },
      );
    throw error;
  }
  let existing = new Set();
  try {
    const listed = await requestJson(network, 'dojo', `${base}/files/`, { headers });
    existing = new Set(
      (listed?.files || listed?.results || []).map(row => String(row?.title || '')),
    );
  } catch {
    /* upload anyway */
  }
  const attachments = [];
  // Attach first so a finding is never closed without its evidence.
  for (const file of files) {
    if (existing.has(file.name)) {
      attachments.push({ name: file.name, alreadyAttached: true });
      continue;
    }
    const form = new FormData();
    form.append('title', file.name);
    form.append('file', new Blob([file.content], { type: file.type }), file.name);
    await requestJson(network, 'dojo', `${base}/files/`, { method: 'POST', headers, body: form });
    attachments.push({ name: file.name });
  }
  const falsePositive = disposition === 'FALSE POSITIVE';
  const note = falsePositive
    ? CLOSING_COMMENT
    : unverified
      ? CONSERVATIVE_NOTE
      : TRUE_POSITIVE_COMMENT;
  await requestJson(network, 'dojo', `${base}/notes/`, {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ entry: note, private: false }),
  });
  const patch = falsePositive
    ? { false_p: true, active: false, verified: false }
    : !unverified
      ? { verified: true, ...(finding?.false_p ? { false_p: false, active: true } : {}) }
      : null;
  const stored = patch
    ? (await requestJson(network, 'dojo', `${base}/`, {
        method: 'PATCH',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      })) || {}
    : {};
  const closed = falsePositive && stored.false_p === true && !stored.active;
  return {
    reference: ref,
    disposition,
    unverified,
    note,
    attachments,
    closed,
    leftOpen: !falsePositive,
    url: `${conn.url}/finding/${findingId}`,
    action: falsePositive
      ? closed
        ? 'closed'
        : 'close not applied'
      : !unverified
        ? stored.verified
          ? 'verified'
          : 'verify not applied'
        : 'noted',
  };
}

function sonarComment(disposition, summary, where, unverified = false) {
  return `${unverified ? CONSERVATIVE_NOTE : SONAR_SUMMARY[disposition]} Summary: ${String(
    summary || '',
  )
    .replace(/\s+/g, ' ')
    .trim()
    .slice(
      0,
      300,
    )}. Full report: ${String(where || 'the Threatlint report kept by the reviewer').slice(0, 500)}.`.slice(
    0,
    4000,
  );
}

/**
 * SonarQube: no attachments, so a comment carries a summary and names where the full report lives.
 * Issues: comment, then FALSE POSITIVE -> falsepositive; TRUE POSITIVE -> confirm when offered. Hotspots: FALSE POSITIVE -> REVIEWED/SAFE; else comment.
 */
async function resolveSonar(
  conn,
  reference,
  { disposition, unverified = false, summary = '', where = '' },
  network = {},
) {
  const [ref] = parseReferences('sonar', reference);
  if (!LEGACY_DISPOSITIONS.includes(disposition))
    throw new HttpError(`${ref} has no TRUE POSITIVE / FALSE POSITIVE disposition`);
  ({ disposition, unverified } = dispositionState(disposition, unverified));
  const hotspot = ref.startsWith('SONAR-HOTSPOT-');
  const key = ref.slice(hotspot ? 14 : 6);
  const headers = {
    ...authHeaders('sonar', conn.token),
    'Content-Type': 'application/x-www-form-urlencoded',
  };
  const post = (route, params) =>
    requestJson(network, 'sonar', `${conn.url}${route}`, {
      method: 'POST',
      headers,
      body: new URLSearchParams(params).toString(),
    });
  const comment = sonarComment(disposition, summary, where, unverified);
  const result = {
    reference: ref,
    disposition,
    unverified,
    note: comment,
    attachments: [],
    closed: false,
    leftOpen: disposition !== 'FALSE POSITIVE',
  };
  try {
    if (hotspot) {
      if (disposition === 'FALSE POSITIVE') {
        await post('/api/hotspots/change_status', {
          hotspot: key,
          status: 'REVIEWED',
          resolution: 'SAFE',
          comment,
        });
        return { ...result, closed: true, action: 'closed' };
      }
      await post('/api/hotspots/add_comment', { hotspot: key, comment });
      return { ...result, action: 'noted' };
    }
    await post('/api/issues/add_comment', { issue: key, text: comment });
  } catch (error) {
    if (error.upstreamStatus === 404)
      throw Object.assign(
        new HttpError(`${ref} was not found or is not readable with this token`, 404),
        { code: 'finding_unreadable' },
      );
    throw error;
  }
  const transition = unverified
    ? null
    : { 'FALSE POSITIVE': 'falsepositive', 'TRUE POSITIVE': 'confirm' }[disposition];
  if (!transition) return { ...result, action: 'noted' };
  try {
    const stored = await post('/api/issues/do_transition', { issue: key, transition });
    if (disposition === 'FALSE POSITIVE') {
      const closed = (stored?.issue?.resolution ?? 'FALSE-POSITIVE') === 'FALSE-POSITIVE';
      return { ...result, closed, action: closed ? 'closed' : 'close not applied' };
    }
    return { ...result, action: 'confirmed' };
  } catch (error) {
    if (disposition === 'TRUE POSITIVE' && error.upstreamStatus === 400)
      return {
        ...result,
        action: 'noted',
        detail: 'Confirm is not available for this issue; the comment records the verdict',
      };
    throw error;
  }
}

module.exports = {
  TOOLS,
  tool,
  configPath,
  readConfig,
  writeConfig,
  clearConfig,
  sealSaved,
  publicConfig,
  validateBaseUrl,
  connection,
  hostFetch,
  validateToken,
  parseReferences,
  mentions,
  fetchDojoFindings,
  resolveDojo,
  resolveSonar,
  sonarComment,
  DOCX_TYPE,
};
