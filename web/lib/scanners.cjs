'use strict';

/**
 * DefectDojo (findings management) and SonarQube (scanning tool) connections for the Workbench, mirroring
 * src/threatlint/integrations/. The Workbench reviews
 * findings through the Python CLI (`threatlint dojo|sonar fetch/checkout/resolve`) so it behaves exactly like the CLI;
 * this module holds what Node needs itself: the saved connection, URL validation, reference parsing, the token check,
 * and the write-back used when an imported scan report is posted (attach/note/status for DefectDojo,
 * comment/transition for SonarQube), and the DefectDojo findings a Workbench review triages as issue tracker
 * tickets. Tokens are never returned to the page and every request refuses redirects.
 *
 * SonarQube's connection is ~/.threatlint/sonarqube.json (mode 0600, shared with `threatlint sonar login`).
 * DefectDojo's is the encrypted Settings row of the Issue-management registry (DEFECTDOJO_SETTINGS_ID in
 * ./integration-management.cjs), the only store of a DefectDojo token: a plaintext ~/.threatlint/defectdojo.json
 * (from `threatlint dojo login` or an older Workbench) is moved into it once and then kept only as a
 * soft-deleted record without its token (migrateLegacyDojo). The CLI the Workbench runs gets the url and token
 * in its environment (cliEnvironment). DefectDojo is self-hosted, so its URL passes the tracker adapter's save
 * rule and every request the address rule and pinned connection of ./trackers/transport.cjs.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { writeFileAtomic } = require('./atomic-file.cjs');
const { HttpError } = require('./http.cjs');
const { CLOSING_COMMENT, TRUE_POSITIVE_COMMENT } = require('./servicenow.cjs');

const { dispositionState, CONSERVATIVE_NOTE } = require('./finding-disposition.cjs');
const { redactText } = require('./scan-import/redaction.cjs');
const {
  createManagementStore,
  sharedManagementStore,
  DEFECTDOJO_SETTINGS_ID,
} = require('./integration-management.cjs');
const { adapterById } = require('./trackers/registry.cjs');
const { selfHostedFetch, privateHostsAllowed } = require('./trackers/transport.cjs');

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

function home() {
  return process.env.THREATLINT_HOME || path.join(os.homedir(), '.threatlint');
}
function configPath(id) {
  return path.join(home(), tool(id).file);
}

let registryDirectory = null;
/**
 * Called by the Issue-management routes of the local Workbench (./routes/management.cjs) with the directory
 * their registry is kept in (server.js store.directory), so Settings → DefectDojo saves into that same store.
 */
function useRegistryDirectory(directory) {
  registryDirectory = directory || null;
}
/**
 * The Workbench state directory integration-management.json is kept in: the one the Issue-management routes
 * registered, else server.js's default (THREATLINT_STATE_DIR, which the desktop app and every profile worker
 * set, else ~/.threatlint/workbench). Under node --test without either it is null, a store in memory:
 * nothing of the developer's own is read or migrated.
 */
function storeDirectory() {
  if (registryDirectory) return registryDirectory;
  if (process.env.THREATLINT_STATE_DIR) return process.env.THREATLINT_STATE_DIR;
  return process.env.NODE_TEST_CONTEXT ? null : path.join(os.homedir(), '.threatlint', 'workbench');
}
let memoryStore = null;
/** The registry holding Settings → DefectDojo, after the one-time move of a plaintext defectdojo.json. */
function dojoStore() {
  const directory = storeDirectory();
  if (!directory) return (memoryStore ||= createManagementStore(null));
  const store = sharedManagementStore(directory);
  migrateLegacyDojo(store);
  return store;
}
/**
 * Moves a plaintext ~/.threatlint/defectdojo.json into the encrypted Settings row, then rewrites the file as a
 * soft-deleted record (deletedAt, deletedBy, the url kept, the token cleared). Strictly once: once the registry
 * holds a Settings row, live or removed, the file is never read or changed again, so a later `threatlint dojo
 * login` keeps its token for the command line. A record already soft-deleted, without a token, or whose url
 * the Settings rule or the request-time address rule refuses (a loopback name such as localhost) is left as
 * it is. The registry is saved first; if the file cannot be rewritten after it, the file keeps its token as
 * the CLI's own and the move is not repeated.
 */
function migrateLegacyDojo(store) {
  if (store.defectDojoSettings({ removed: true })) return;
  const file = configPath('dojo');
  let legacy;
  try {
    legacy = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return;
  }
  if (!legacy || typeof legacy !== 'object' || legacy.deletedAt || !legacy.token) return;
  const token = String(legacy.token);
  let baseUrl;
  try {
    baseUrl = validateBaseUrl(legacy.url, 'dojo');
    if (!/^[\x21-\x7e]{8,400}$/.test(token) || LOOPBACK_NAME.test(new URL(baseUrl).hostname))
      return;
    store.transaction(() => {
      store.saveDefectDojoSettings({ baseUrl, token });
      store.audit('workbench-migration', 'connection.migrated', DEFECTDOJO_SETTINGS_ID);
    });
  } catch {
    return;
  }
  try {
    writeFileAtomic(
      file,
      `${JSON.stringify(
        {
          url: baseUrl,
          token: '',
          deletedAt: new Date().toISOString(),
          deletedBy: 'workbench-migration',
          migratedTo: 'integration-management.json',
        },
        null,
        2,
      )}\n`,
    );
  } catch {
    /* The file stays the CLI's own; the Settings row is already saved. */
  }
}
/** Names that resolve to this machine, which every DefectDojo request refuses (./trackers/transport.cjs). */
const LOOPBACK_NAME = /^(?:localhost|.+\.localhost)\.?$/i;
/** The live Settings row, enabled; null when DefectDojo is not saved in Settings. */
function dojoSettings() {
  const row = dojoStore().defectDojoSettings();
  return row && row.enabled !== false ? row : null;
}

function readConfig(id) {
  if (tool(id).id === 'dojo') {
    const row = dojoSettings();
    return { url: row?.baseUrl || '', token: row?.token || '' };
  }
  try {
    const value = JSON.parse(fs.readFileSync(configPath(id), 'utf8'));
    return { url: String(value.url || ''), token: String(value.token || '') };
  } catch {
    return { url: '', token: '' };
  }
}
function writeConfig(id, values) {
  if (tool(id).id === 'dojo') {
    const store = dojoStore();
    store.transaction(() => {
      store.saveDefectDojoSettings({ baseUrl: values.url, token: values.token });
      store.audit('local', 'connection.saved', DEFECTDOJO_SETTINGS_ID);
    });
    return;
  }
  const file = configPath(id);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  writeFileAtomic(file, `${JSON.stringify(values, null, 2)}\n`);
}
/** Removes the saved connection: DefectDojo's Settings row is soft-deleted (the registry keeps no token). */
function clearConfig(id) {
  if (tool(id).id === 'dojo') {
    const store = dojoStore();
    if (!store.defectDojoSettings()) return false;
    if (store.hasHistory(DEFECTDOJO_SETTINGS_ID))
      throw new HttpError(
        'This DefectDojo connection has ticket history in Issue management. Disable it there instead of clearing it here.',
        409,
      );
    store.transaction(() => {
      store.remove(DEFECTDOJO_SETTINGS_ID, 'local');
      store.audit('local', 'connection.removed', DEFECTDOJO_SETTINGS_ID);
    });
    return true;
  }
  try {
    fs.unlinkSync(configPath(id));
    return true;
  } catch {
    return false;
  }
}
/** What the settings page may see: never the token itself. */
function publicConfig(id) {
  const { url, token } = readConfig(id);
  const spec = tool(id);
  const dojo = spec.id === 'dojo',
    directory = dojo && storeDirectory();
  return {
    tool: spec.id,
    kind: spec.kind,
    label: spec.label,
    url: url || process.env[spec.urlEnv] || '',
    hasToken: !!token || !!process.env[spec.tokenEnv],
    tokenSource: token ? 'saved' : process.env[spec.tokenEnv] ? 'environment' : null,
    path: dojo
      ? directory
        ? path.join(directory, 'integration-management.json')
        : ''
      : configPath(id),
    ...(dojo ? { encrypted: true } : {}),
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
  if (tool(id).id !== 'dojo') return `${url.origin}${pathname}`;
  // The DefectDojo tracker adapter's save rule as well (no loopback, link-local or unspecified literal,
  // no other tracker family's host). Its test ID is not a Settings field, so a placeholder stands in.
  const checked = { baseUrl: `${url.origin}${pathname}`, test: '1' };
  adapterById('defectdojo').validate(checked);
  return checked.baseUrl;
}

/** Connection for a request: saved settings, then the environment. */
function connection(id) {
  const spec = tool(id);
  const saved = readConfig(id);
  const url = saved.url || process.env[spec.urlEnv] || '';
  const token = saved.token || process.env[spec.tokenEnv] || '';
  if (!url || !token)
    throw new HttpError(
      spec.id === 'dojo'
        ? `Add the ${spec.label} URL and API token in Settings → ${spec.label}.`
        : `Add the ${spec.label} URL and API token in Settings → ${spec.label} (or run \`threatlint ${spec.id} login\`).`,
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
 * fetch for a DefectDojo URL: every address its host resolves to passes the self-hosted address rule of
 * ./trackers/transport.cjs (private networks as the deployment allows them), and the request goes to those
 * addresses only, so a name cannot rebind between the check and the connect. The global fetch is not a test
 * seam, so a caller passing it still gets the pinned connection.
 */
function dojoFetch(url, init, { fetchImpl } = {}) {
  return selfHostedFetch(url, init, {
    fetchImpl: fetchImpl === globalThis.fetch ? undefined : fetchImpl,
    allowPrivate: privateHostsAllowed(),
  });
}

async function requestJson(fetchImpl, id, url, options = {}) {
  const { label } = tool(id);
  let response;
  try {
    const init = {
      ...options,
      headers: { Accept: 'application/json', ...options.headers },
      // redirect: 'error' keeps the token on the validated host.
      redirect: 'error',
      signal: options.signal || AbortSignal.timeout(HTTP_TIMEOUT_MS),
    };
    response =
      tool(id).id === 'dojo'
        ? await dojoFetch(url, init, { fetchImpl })
        : await fetchImpl(url, init);
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(`${label} request failed: ${error.cause?.message || error.message}`, 502);
  }
  if (!response.ok) {
    // An unread pinned answer would hold its socket until the time budget ends.
    Promise.resolve(response.body?.cancel?.()).catch(() => {});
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

/** Checks a token against the server before it is saved. */
async function validateToken(id, url, token, { fetchImpl = fetch } = {}) {
  if (typeof token !== 'string' || !/^[\x21-\x7e]{8,400}$/.test(token))
    throw new HttpError(`That does not look like a ${tool(id).label} API token`);
  if (tool(id).id === 'dojo') {
    await requestJson(fetchImpl, id, `${url}/api/v2/findings/?limit=1`, {
      headers: authHeaders(id, token),
    });
    return;
  }
  const result = await requestJson(fetchImpl, id, `${url}/api/authentication/validate`, {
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
async function fetchDojoFindings(references, { fetchImpl, signal } = {}) {
  const conn = connection('dojo');
  const headers = authHeaders('dojo', conn.token);
  const get = route =>
    requestJson(fetchImpl, 'dojo', `${conn.url}/api/v2/${route}/`, {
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
  { fetchImpl } = {},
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
    finding = await requestJson(fetchImpl, 'dojo', `${base}/`, { headers });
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
    const listed = await requestJson(fetchImpl, 'dojo', `${base}/files/`, { headers });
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
    await requestJson(fetchImpl, 'dojo', `${base}/files/`, { method: 'POST', headers, body: form });
    attachments.push({ name: file.name });
  }
  const falsePositive = disposition === 'FALSE POSITIVE';
  const note = falsePositive
    ? CLOSING_COMMENT
    : unverified
      ? CONSERVATIVE_NOTE
      : TRUE_POSITIVE_COMMENT;
  await requestJson(fetchImpl, 'dojo', `${base}/notes/`, {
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
    ? (await requestJson(fetchImpl, 'dojo', `${base}/`, {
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
  { fetchImpl = fetch } = {},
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
    requestJson(fetchImpl, 'sonar', `${conn.url}${route}`, {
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

/**
 * The environment of a `threatlint dojo …` run: the Settings url and token, which the CLI reads before
 * ~/.threatlint/defectdojo.json. Empty for every other command, and when DefectDojo is not saved in Settings
 * (the CLI then uses its own environment, as before).
 */
function cliEnvironment(args) {
  if (args?.[0] !== 'dojo') return {};
  const row = dojoSettings();
  return row ? { [TOOLS.dojo.urlEnv]: row.baseUrl, [TOOLS.dojo.tokenEnv]: row.token } : {};
}

module.exports = {
  TOOLS,
  tool,
  configPath,
  readConfig,
  writeConfig,
  clearConfig,
  publicConfig,
  validateBaseUrl,
  connection,
  validateToken,
  dojoFetch,
  cliEnvironment,
  useRegistryDirectory,
  parseReferences,
  mentions,
  fetchDojoFindings,
  resolveDojo,
  resolveSonar,
  sonarComment,
  DOCX_TYPE,
};
