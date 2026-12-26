'use strict';

/**
 * The report library's rules, in one place for every implementation: the local library of the desktop
 * Workbench and of each profile worker (lib/report-library.cjs) and the gateway's shared library
 * repositories (report-library-file.cjs and report-library-pg.cjs, whose SQL applies the same filters
 * and order). Whatever answers /api/library/*, the answers are the same:
 *
 * - scope and owner come only from the gateway's verified session user: `org:<organizationId>` for a
 *   company profile, `personal:<userId>` otherwise, and the owner is that user's id and display name;
 * - shapePublishedReport bounds, types and strips local paths from a PublishedReport;
 *   normalizePublishedReport is the gateway's validation of what a profile worker sends (a worker runs
 *   untrusted repositories): it refuses a report that lacks a required field or is an AVIT batch
 *   report, then shapes it;
 * - libraryRecord is the record every answer is made from. A local report has no owner and is always
 *   the viewer's own; a shared report is the viewer's own when its owner is the viewer;
 * - the quotas both gateway repositories enforce (reports, stored bytes and findings per owner and per
 *   scope) and the refusal of a report that would exceed one;
 * - which findings of different reports are the same known finding (knownFindingKeys), and in how many
 *   reports of a library each one was found;
 * - the browser query filters, matching, order, paging, facets, download names and the
 *   LibraryReport / LibraryFinding / reader answers.
 */
const crypto = require('node:crypto');
const { HttpError } = require('../http.cjs');
const { canonicalAgentId } = require('../agents.cjs');

const SEVERITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED']);
const CONFIDENCES = Object.freeze(['CONFIRMED', 'PLAUSIBLE', 'THEORETICAL', 'UNSPECIFIED']);
const SOURCE_KINDS = Object.freeze([
  'agent-review',
  'scan-import',
  'scanner-review',
  'mcp-client-review',
  'runtime-scan',
  'security-scan',
  'other',
]);
/** The kinds that only migration 0004 knows: facets name one once a report has it. */
const SCAN_KINDS = Object.freeze(['runtime-scan', 'security-scan']);
const FORMATS = Object.freeze(['md', 'pdf', 'docx']);
/** The Content-Type each download format is served with: the library's own, never a worker's. */
const CONTENT_TYPES = Object.freeze({
  md: 'text/markdown; charset=utf-8',
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
});
const FORMAT_NAMES = Object.freeze({ md: 'Markdown', pdf: 'PDF', docx: 'Word' });
const UPLOAD_STATES = Object.freeze(['pending', 'uploading', 'succeeded', 'failed']);
const LIMITS = Object.freeze({
  findings: 5000,
  evidence: 50,
  issues: 200,
  records: 50,
  /** The links, messages and warnings of one upload's records together. */
  uploadText: 8000,
  body: 200_000,
  summary: 8000,
  text: 500,
  note: 2000,
  query: 200,
  offset: 1_000_000,
  defaultPage: 50,
  maxPage: 200,
});
/**
 * How much one member (owner) and one library (scope) may keep: live reports, the bytes they take
 * (their files, Markdown, PDF and Word, plus the text the library stores for them: findings with
 * their bodies and evidence, summary, quality notes and upload; see reportTextBytes) and their
 * findings. Both repositories enforce them inside the same serialized or transactional upsert; a
 * report that would pass one is refused with library_quota_exceeded (a new version of a report the
 * library holds as quotaRefusal says: see UPDATE_ALLOWANCE). Deleted reports count for nothing.
 * createFileReportLibrary and createPgReportLibrary take { quotas } to change any of them.
 */
const QUOTAS = Object.freeze({
  ownerReports: 2000,
  ownerBytes: 2 * 1024 ** 3,
  ownerFindings: 100_000,
  scopeReports: 20_000,
  scopeBytes: 20 * 1024 ** 3,
  scopeFindings: 500_000,
});
/**
 * A new version of a report the library already holds that adds no findings and grows it by at most
 * growth bytes (more than any change of its ServiceNow upload can add: LIMITS.uploadText characters
 * of links, messages and warnings, LIMITS.records record numbers and a 1,000-character line) is a
 * minor update. It may take its owner and its library past a byte quota (QUOTAS ownerBytes and
 * scopeBytes) or a memory bound (report-library-file.cjs) by up to a headroom of that bound, so the
 * outcome of an upload still reaches the library of a member at their bound: their new reports stop
 * at the bound, and what minor updates add past it stays within the headroom. A version that does
 * not grow the report (in bytes, findings or reports) is never refused.
 */
const UPDATE_ALLOWANCE = Object.freeze({ growth: 64 * 1024, headroom: 1 / 16 });
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ORGANIZATION_ID = /^org_[A-Za-z0-9]{1,128}$/;
/** A report id as a worker issues it (a UUID today): no dot, slash or other path character. */
const REPORT_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const AGENT_ID = /^[a-z0-9][a-z0-9-]{0,79}$/;
/** A disposition filter value: a disposition such as TRUE POSITIVE, or UNVERIFIED or NONE. */
const DISPOSITION_FILTER = /^[A-Z][A-Z ]{0,39}$/;
const SCOPE = new RegExp(
  `^(?:org:org_[A-Za-z0-9]{1,128}|personal:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$`,
  'i',
);
const SEVERITY_RANK = Object.freeze(
  Object.fromEntries(SEVERITIES.map((severity, index) => [severity, index])),
);
const NOT_FOUND = 'Report not found in the library';

/** A refusal of something a worker sent: never retried for the same report version. */
class LibraryRejection extends Error {
  constructor(message, code = 'library_report_invalid') {
    super(message);
    this.code = code;
    this.rejected = true;
  }
}

/** The library scope of a verified session user: org:<organizationId> or personal:<userId>. */
function libraryScope(user) {
  if (!UUID.test(user?.id || ''))
    throw new HttpError('A verified profile is required to use the report library', 401);
  if (user.company) {
    if (!ORGANIZATION_ID.test(user.company.organizationId || ''))
      throw new HttpError('A verified company is required to use the report library', 401);
    return `org:${user.company.organizationId}`;
  }
  return `personal:${user.id}`;
}

/** The owner stamped on a published report: the session user's id and a display-name snapshot. */
function libraryOwner(user) {
  if (!UUID.test(user?.id || ''))
    throw new HttpError('A verified profile is required to use the report library', 401);
  return { id: user.id, name: line(user.displayName, 80) || 'Company member' };
}

/** Throws unless scope is one libraryScope can return; repositories never run a query without it. */
function assertScope(scope) {
  if (typeof scope !== 'string' || !SCOPE.test(scope))
    throw new TypeError('A report library scope is required');
  return scope;
}

// ── Text ─────────────────────────────────────────────────────────────────────

/**
 * A string of its own with the characters of value, which must be well-formed (the UTF-8 round trip
 * is then exact). V8 may keep a cut, trimmed or matched part of a string as a view into the whole
 * original, so the few hundred characters the gateway keeps of a worker's field (in a cached record,
 * or a remembered refusal or failure) would keep the whole field, up to the 16 MiB answer, in memory.
 * A string under 13 characters is always a copy already. Only the gateway's ingestion pays for it
 * (normalizePublishedReport, ownLine): the local library shapes its own reports, whose strings it
 * holds anyway, with plain line() and text().
 */
function ownCopy(value) {
  return value.length < 13 ? value : Buffer.from(value, 'utf8').toString('utf8');
}

/**
 * value with every string a string of its own (ownCopy) and every array and object copied: what
 * the gateway keeps of a shaped report from a worker. Keys are the shape's own names.
 */
function ownStrings(value) {
  if (typeof value === 'string') return ownCopy(value);
  if (Array.isArray(value)) return value.map(ownStrings);
  if (!value || typeof value !== 'object') return value;
  const copy = {};
  for (const [key, item] of Object.entries(value)) copy[key] = ownStrings(item);
  return copy;
}

/**
 * One line of display text: control characters become spaces, whitespace collapses, max chars. The
 * result is well-formed UTF-16: an unpaired surrogate (from a JSON \ud800 escape, or a pair cut by
 * the length limit) becomes U+FFFD, so every repository can store it (PostgreSQL refuses it in jsonb).
 * It may be a view into value: text the gateway keeps from a worker goes through ownLine instead.
 */
function line(value, max = LIMITS.text) {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  return String(value)
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max)
    .toWellFormed();
}

/** line() as a string of its own (ownCopy), never a view into value: for text the gateway keeps. */
const ownLine = (value, max) => ownCopy(line(value, max));

/** line() of a string only: a number or anything else is no text. */
const stringLine = (value, max) => (typeof value === 'string' ? line(value, max) : '');

/**
 * Multi-line text (Markdown): NUL and other control characters except tab and newline removed, and
 * well-formed like line() (and like it, possibly a view into value).
 */
function text(value, max) {
  if (typeof value !== 'string') return '';
  return value
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '')
    .slice(0, max)
    .toWellFormed();
}

function safeInteger(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

const LOCAL_PATH = /^(?:[\\/]|[A-Za-z]:|~)|\\/;

/**
 * A workspace display name. A repository label such as contoso/payments is kept; anything that looks
 * like a local path (absolute, home-relative, a drive, backslashes or dot segments) is reduced to its
 * last folder name, so no member's file system layout reaches the shared library.
 */
function displayWorkspace(value) {
  const name = line(value, 200);
  const parts = name.split(/[\\/]+/).filter(Boolean);
  if (!LOCAL_PATH.test(name) && !parts.some(part => part === '.' || part === '..'))
    return parts.join('/');
  const last = parts.filter(part => part !== '.' && part !== '..').at(-1) || '';
  return line(last.replace(/^(?:[A-Za-z]:|~+)/, ''), 120);
}

/** An absolute https URL for a link the browser will open, or null. */
function httpsUrl(value) {
  if (typeof value !== 'string' || value.length > 2000) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

/**
 * Where a parsed finding points: its first path:line evidence entry, else the `- Location:` line that
 * scan-import and scanner findings carry (a URL, manifest or file the scanner named), else null.
 */
function findingLocation(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
  const first = evidence.find(item => typeof item === 'string' && item);
  if (first) return first.slice(0, LIMITS.text);
  const body = typeof finding?.body === 'string' ? finding.body : '';
  const located = /^- Location: `([^`\n]+)`/m.exec(body)?.[1];
  return located ? located.slice(0, LIMITS.text) : null;
}

// ── A published report, shaped ───────────────────────────────────────────────

/**
 * The ServiceNow upload of a report as the library shows it: only https record links without
 * credentials, valid record numbers and known states, and a record's optional warning (at most 500
 * characters); null when there is no valid upload. The links, messages and warnings of all records
 * together keep at most LIMITS.uploadText characters, so every library record stays small enough to
 * list from memory. Warnings come first (they are what tells a partial upload from a full one, also
 * in an upload to many records); links and messages share what is left, in record order, and records
 * past that keep their number, state and warning only.
 */
function normalizeUpload(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (value.target !== undefined && value.target !== 'servicenow') return null;
  if (!UPLOAD_STATES.includes(value.state)) return null;
  let budget = LIMITS.uploadText;
  const valid = (Array.isArray(value.records) ? value.records : [])
    .slice(0, LIMITS.records)
    .map(record => {
      const number = line(record?.number, 40);
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(number)) return null;
      const state = UPLOAD_STATES.includes(record.state) ? record.state : 'failed';
      // An upload whose report was attached but a later step failed stays succeeded, with a warning.
      let warning = stringLine(record.warning, 500);
      if (warning.length > budget) warning = '';
      budget -= warning.length;
      return { record, number, state, warning };
    })
    .filter(Boolean);
  let full = false;
  const records = valid.map(({ record, number, state, warning }) => {
    const url = (!full && httpsUrl(record.url)) || '';
    const message = full ? '' : stringLine(record.message, 1000);
    const size = url.length + message.length;
    const kept = !full && size <= budget;
    if (kept) budget -= size;
    else full = true;
    return {
      number,
      state,
      ...(kept && url ? { url } : {}),
      ...(kept && message ? { message } : {}),
      ...(warning ? { warning } : {}),
    };
  });
  return {
    target: 'servicenow',
    state: value.state,
    records,
    message: stringLine(value.message, 1000),
    finishedAt: safeInteger(value.finishedAt),
  };
}

function normalizeLocal(value) {
  if (!value || typeof value !== 'object') return null;
  const { sessionId, agentId, timestamp } = value;
  if (
    typeof sessionId !== 'string' ||
    !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(sessionId) ||
    typeof agentId !== 'string' ||
    !AGENT_ID.test(agentId) ||
    safeInteger(timestamp) === null
  )
    return null;
  return { sessionId, agentId, timestamp };
}

function normalizeQuality(value) {
  const issues = (Array.isArray(value?.issues) ? value.issues : [])
    .slice(0, LIMITS.issues)
    .map(issue => line(issue, 1000))
    .filter(Boolean);
  const note = line(value?.note, LIMITS.note);
  return {
    status: line(value?.status, 40) || 'unknown',
    issues,
    ...(note ? { note } : {}),
  };
}

function normalizeFinding(value, position) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const id = line(value.id, 64);
  if (!id) return null;
  const evidence = (Array.isArray(value.evidence) ? value.evidence : [])
    .slice(0, LIMITS.evidence)
    .map(entry => line(entry, LIMITS.text))
    .filter(Boolean);
  const severity = String(value.severity || '').toUpperCase();
  const confidence = String(value.confidence || '').toUpperCase();
  const location =
    line(value.location, LIMITS.text) ||
    line(findingLocation({ evidence, body: value.body }), LIMITS.text) ||
    null;
  return {
    position,
    id,
    title: line(value.title, LIMITS.text) || id,
    severity: SEVERITIES.includes(severity) ? severity : 'UNSPECIFIED',
    confidence: CONFIDENCES.includes(confidence) ? confidence : 'UNSPECIFIED',
    disposition: line(value.disposition, 40).toUpperCase(),
    unverified: value.unverified === true,
    rule: line(value.rule, 300),
    cwe: line(value.cwe, 300),
    scanner: line(value.scanner, 300),
    location,
    fingerprint: line(value.fingerprint, 64),
    body: text(value.body, LIMITS.body),
    evidence,
    located: value.located === true || evidence.length > 0,
  };
}

const AVIT_KINDS = new Set(['avit', 'avit-review']);

/**
 * Whether a worker marked the report as an AVIT batch review (the session provenance, or the report
 * source kind lib/report-library.cjs uses); those are never published.
 */
function avitReport(value) {
  return Boolean(
    value.avit ||
    value.provenance?.avit ||
    value.source?.avit ||
    AVIT_KINDS.has(value.sourceKind) ||
    AVIT_KINDS.has(value.source?.kind),
  );
}

/**
 * The bounded, typed copy of a PublishedReport: every text field is one clean line of limited length
 * (Markdown keeps its lines), the workspace is a display name, findings keep their report order as
 * position, and an invalid local reference or upload becomes null. Never throws for an object; the
 * local library shapes its own reports with it, and normalizePublishedReport checks first.
 */
function shapePublishedReport(value) {
  // A row stored under a retired agent id reads as the current agent; the row is never rewritten.
  const agentId =
    typeof value.agentId === 'string' && AGENT_ID.test(value.agentId)
      ? canonicalAgentId(value.agentId)
      : '';
  const findings = (Array.isArray(value.findings) ? value.findings : [])
    .map((finding, index) => normalizeFinding(finding, index))
    .filter(Boolean)
    .map((finding, position) => ({ ...finding, position }));
  return {
    id: value.id,
    agentId,
    label: line(value.label, 200) || agentId,
    title: line(value.title, LIMITS.text) || line(value.label, LIMITS.text) || agentId,
    sourceKind: SOURCE_KINDS.includes(value.sourceKind) ? value.sourceKind : 'other',
    sourceLabel: line(value.sourceLabel, 200),
    workspace: displayWorkspace(value.workspace),
    createdAt: safeInteger(value.createdAt) ?? 0,
    summary: text(value.summary, LIMITS.summary),
    quality: normalizeQuality(value.quality),
    conversionNote: line(value.conversionNote, LIMITS.note),
    findings,
    local: normalizeLocal(value.local),
    upload: normalizeUpload(value.upload),
    version: line(value.version, 128),
  };
}

/**
 * Validates a PublishedReport a worker sent for report expectedId and returns the gateway's copy, with
 * every field bounded and typed, and every string one of its own (ownStrings): nothing the gateway
 * keeps of it holds the worker's answer in memory. Throws LibraryRejection naming what is wrong.
 */
function normalizePublishedReport(value, expectedId) {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new LibraryRejection('The profile sent no report');
  if (typeof value.id !== 'string' || !REPORT_ID.test(value.id))
    throw new LibraryRejection('The report id is missing or malformed');
  if (expectedId !== undefined && value.id !== expectedId)
    throw new LibraryRejection(`The profile answered with report ${value.id} for ${expectedId}`);
  if (avitReport(value))
    throw new LibraryRejection(
      'AVIT batch reports are kept only in ServiceNow and are never published',
      'library_report_avit',
    );
  if (typeof value.agentId !== 'string' || !AGENT_ID.test(value.agentId))
    throw new LibraryRejection('The report has no valid agent id');
  if (!line(value.title, LIMITS.text)) throw new LibraryRejection('The report has no title');
  if (!safeInteger(value.createdAt)) throw new LibraryRejection('The report has no creation time');
  if (!Array.isArray(value.findings)) throw new LibraryRejection('The report has no findings list');
  if (value.findings.length > LIMITS.findings)
    throw new LibraryRejection(
      `Not published: the report has ${value.findings.length} findings; the library accepts at most ${LIMITS.findings}. It stays in your own Workbench; import the scan in smaller parts to share it.`,
      'library_report_too_large',
    );
  if (!line(value.version, 128)) throw new LibraryRejection('The report has no version');
  return ownStrings(shapePublishedReport(value));
}

/** Validates artifact bytes: md is required, every format is a Buffer of at most maxBytes. */
function normalizeArtifacts(artifacts, maxBytes) {
  const result = {};
  for (const format of FORMATS) {
    const content = artifacts?.[format];
    if (content === undefined || content === null) continue;
    if (!Buffer.isBuffer(content))
      throw new LibraryRejection(`The ${FORMAT_NAMES[format]} file is not binary content`);
    if (content.length > maxBytes)
      throw new LibraryRejection(
        `The ${FORMAT_NAMES[format]} file is ${content.length} bytes; the library accepts at most ${maxBytes}`,
        'library_artifact_too_large',
      );
    result[format] = content;
  }
  if (!result.md) throw new LibraryRejection('The report has no Markdown file');
  return result;
}

// ── Quotas and storage refusals ──────────────────────────────────────────────

/** QUOTAS with the given overrides; each override must be a known quota and a positive whole number. */
function libraryQuotas(overrides = {}) {
  const quotas = { ...QUOTAS };
  for (const [name, value] of Object.entries(overrides || {})) {
    if (!Object.hasOwn(QUOTAS, name)) throw new TypeError(`Unknown report library quota '${name}'`);
    if (!Number.isSafeInteger(value) || value < 1)
      throw new TypeError(`The report library quota ${name} must be a positive whole number`);
    quotas[name] = value;
  }
  return Object.freeze(quotas);
}

/** A byte count for a message: 2 GiB, 1.5 MiB, 300 bytes. */
function sizeText(bytes) {
  for (const [unit, size] of [
    ['GiB', 1024 ** 3],
    ['MiB', 1024 ** 2],
    ['KiB', 1024],
  ])
    if (bytes >= size) return `${Number((bytes / size).toFixed(1))} ${unit}`;
  return `${bytes} bytes`;
}

/** "1 report", "3 reports". */
const counted = (count, noun) => `${count} ${noun}${count === 1 ? '' : 's'}`;
const OWN_REMEDY = 'Delete reports you no longer need from the Report library.';
const SCOPE_REMEDY = 'Ask an administrator or analyst to delete reports that are no longer needed.';

/**
 * Whether next replacing held (each { bytes, findings }, in one measure) is a minor update
 * (UPDATE_ALLOWANCE): held is a version the library holds, and next adds no findings and grows it by
 * at most UPDATE_ALLOWANCE.growth bytes.
 */
function minorUpdate(held, next) {
  return (
    Boolean(held) &&
    next.findings <= held.findings &&
    next.bytes - held.bytes <= UPDATE_ALLOWANCE.growth
  );
}

/** How far a minor update may take its owner or library: bound plus its UPDATE_ALLOWANCE headroom. */
function updateBound(bound) {
  return bound + Math.floor(bound * UPDATE_ALLOWANCE.headroom);
}

/**
 * The refusal (code library_quota_exceeded) of a report version that would take its owner or its
 * library past a quota, or null. usage is { owner, scope }, each { reports, bytes, findings } of the
 * other live reports (the version being replaced is not counted); cost is { bytes, findings } of the
 * new version; held is { bytes, findings } of the owner's live version it replaces, or null for a
 * report the library does not hold. An update takes no new report, is refused for bytes or findings
 * only when it grows them, and a minor one (minorUpdate) may use the headroom of the byte quotas
 * (UPDATE_ALLOWANCE). The refusal names the quota in error.quota.
 */
function quotaRefusal(usage, cost, quotas, held = null) {
  const refuse = (quota, message) =>
    Object.assign(new LibraryRejection(`Not published: ${message}`, 'library_quota_exceeded'), {
      quota,
    });
  const { owner, scope } = usage;
  const added = !held;
  const byteBound = minorUpdate(held, cost) ? updateBound : bound => bound;
  const growsBytes = added || cost.bytes > held.bytes;
  const addsFindings = added || cost.findings > held.findings;
  if (added && owner.reports + 1 > quotas.ownerReports)
    return refuse(
      'ownerReports',
      `you already keep ${counted(owner.reports, 'report')} in the library, the most one member may keep. ${OWN_REMEDY}`,
    );
  if (added && scope.reports + 1 > quotas.scopeReports)
    return refuse(
      'scopeReports',
      `the library already holds ${counted(scope.reports, 'report')}, the most it keeps. ${SCOPE_REMEDY}`,
    );
  if (growsBytes && owner.bytes + cost.bytes > byteBound(quotas.ownerBytes))
    return refuse(
      'ownerBytes',
      `its files and findings (${sizeText(cost.bytes)}) would take your reports past the ${sizeText(quotas.ownerBytes)} one member may keep. ${OWN_REMEDY}`,
    );
  if (growsBytes && scope.bytes + cost.bytes > byteBound(quotas.scopeBytes))
    return refuse(
      'scopeBytes',
      `its files and findings (${sizeText(cost.bytes)}) would take the library past the ${sizeText(quotas.scopeBytes)} it keeps. ${SCOPE_REMEDY}`,
    );
  if (addsFindings && owner.findings + cost.findings > quotas.ownerFindings)
    return refuse(
      'ownerFindings',
      `its ${counted(cost.findings, 'finding')} would take your reports past the ${counted(quotas.ownerFindings, 'finding')} one member may keep. ${OWN_REMEDY}`,
    );
  if (addsFindings && scope.findings + cost.findings > quotas.scopeFindings)
    return refuse(
      'scopeFindings',
      `its ${counted(cost.findings, 'finding')} would take the library past the ${counted(quotas.scopeFindings, 'finding')} it keeps. ${SCOPE_REMEDY}`,
    );
  return null;
}

/** UTF-8 bytes of a string; 0 for anything else (a missing location, for example). */
const utf8Bytes = value => (typeof value === 'string' ? Buffer.byteLength(value) : 0);

/**
 * The UTF-8 bytes of value printed as PostgreSQL prints jsonb (", " between items, ": " after each
 * key), so both repositories count a report's JSON columns alike.
 */
function jsonbBytes(value) {
  if (Array.isArray(value))
    return value.reduce(
      (total, item) => total + jsonbBytes(item),
      2 + 2 * Math.max(0, value.length - 1),
    );
  if (value && typeof value === 'object') {
    const entries = Object.entries(value).filter(([, item]) => item !== undefined);
    return entries.reduce(
      (total, [key, item]) => total + utf8Bytes(JSON.stringify(key)) + 2 + jsonbBytes(item),
      2 + 2 * Math.max(0, entries.length - 1),
    );
  }
  return utf8Bytes(JSON.stringify(value) ?? 'null');
}

/**
 * The bytes of text the library stores for a shaped report (or a stored record) besides its files,
 * in UTF-8 as PostgreSQL measures them (octet_length; jsonb as text): title, label, source label,
 * workspace, summary, conversion note, quality and upload, and for each finding its id, title,
 * disposition, rule, CWE, scanner, location, fingerprint, body and evidence. report-library-pg.cjs
 * USAGE_QUERY sums the same columns.
 */
function reportTextBytes(report) {
  let bytes =
    utf8Bytes(report.title) +
    utf8Bytes(report.label) +
    utf8Bytes(report.sourceLabel) +
    utf8Bytes(report.workspace) +
    utf8Bytes(report.summary) +
    utf8Bytes(report.conversionNote) +
    jsonbBytes(report.quality ?? {}) +
    (report.upload ? jsonbBytes(report.upload) : 0);
  for (const finding of report.findings || [])
    bytes +=
      utf8Bytes(finding.id) +
      utf8Bytes(finding.title) +
      utf8Bytes(finding.disposition) +
      utf8Bytes(finding.rule) +
      utf8Bytes(finding.cwe) +
      utf8Bytes(finding.scanner) +
      utf8Bytes(finding.location) +
      utf8Bytes(finding.fingerprint) +
      utf8Bytes(finding.body) +
      jsonbBytes(finding.evidence || []);
  return bytes;
}

/**
 * The refusal of a report that would take a library kept in files (report-library-file.cjs) past the
 * memory the gateway keeps for it (about maxBytes): quota scopeMemory for the whole library, or
 * ownerMemory for the share one member's reports may take of it.
 */
function memoryRefusal(maxBytes, quota = 'scopeMemory') {
  const message =
    quota === 'ownerMemory'
      ? `Not published: it would take your reports past the ${sizeText(maxBytes)} of report details one member may keep in memory on this server (the library is kept in files). ${OWN_REMEDY} The administrator can also move the library to PostgreSQL.`
      : `Not published: this library is full on this server (kept in files, it holds about ${sizeText(maxBytes)} of report details in memory). ${SCOPE_REMEDY} The administrator can also move the library to PostgreSQL.`;
  return Object.assign(new LibraryRejection(message, 'library_quota_exceeded'), { quota });
}

/**
 * The quota cost of a shaped report and its validated files: { bytes, findings }, where bytes are
 * those of its files plus reportTextBytes.
 */
function reportCost(published, files) {
  return {
    bytes:
      Object.values(files).reduce((total, content) => total + content.length, 0) +
      reportTextBytes(published),
    findings: published.findings.length,
  };
}

/** Whether a database error is a data error (SQLSTATE class 22): this report's data, not an outage. */
function isDataError(error) {
  return /^22[0-9A-Z]{3}$/.test(String(error?.code || ''));
}

/** The refusal of a report version whose data the library database refused (SQLSTATE class 22). */
function dataRejection(error) {
  return new LibraryRejection(
    `Not published: the library could not store this report's data (database error ${error.code}). Run the review again; if it keeps failing, ask the administrator to check the gateway log.`,
    'library_report_invalid',
  );
}

/** { CRITICAL, HIGH, MEDIUM, LOW, INFO, UNSPECIFIED } counts; an unknown severity is UNSPECIFIED. */
function severityCounts(findings) {
  const counts = Object.fromEntries(SEVERITIES.map(severity => [severity, 0]));
  for (const finding of findings)
    counts[Object.hasOwn(SEVERITY_RANK, finding.severity) ? finding.severity : 'UNSPECIFIED']++;
  return counts;
}

/** Severity counts read back from storage, with every severity present. */
function countsOf(value) {
  return Object.fromEntries(
    SEVERITIES.map(severity => [severity, Math.max(0, Number(value?.[severity]) || 0)]),
  );
}

/**
 * The library record of a shaped report, the one shape every answer is made from: the report's fields,
 * its owner (none for a local report), finding count and severity counts, the formats it has, and its
 * findings. The gateway's file repository stores it; PostgreSQL stores its columns.
 */
function libraryRecord(published, { ownerId = null, ownerName = '', formats = {} } = {}) {
  return {
    id: published.id,
    ownerId,
    ownerName,
    agentId: published.agentId,
    label: published.label,
    title: published.title,
    sourceKind: published.sourceKind,
    sourceLabel: published.sourceLabel,
    workspace: published.workspace,
    createdAt: published.createdAt,
    summary: published.summary,
    quality: published.quality,
    conversionNote: published.conversionNote,
    findingCount: published.findings.length,
    severityCounts: severityCounts(published.findings),
    upload: published.upload,
    local: published.local,
    version: published.version,
    formats: { md: true, pdf: Boolean(formats.pdf), docx: Boolean(formats.docx) },
    findings: published.findings,
  };
}

// ── Known findings ───────────────────────────────────────────────────────────

/** The line, line range and column at the end of a location such as src/a.js:10-12. */
const PLACE_IN_FILE = /(?::[0-9]+(?:-[0-9]+)?){1,2}$/;

/**
 * What tells one known finding from another across the reports of a library, for each finding of a
 * shaped report in order: the workspace, the rule (the title of a finding without one), the file
 * without its line, and which one of these it is in its report. So the same finding is known again in a
 * later report also when its line moved, and a second match of a rule in one file is a finding of its
 * own. Letter case counts. Migration 0006 of migrations.cjs and Supabase migration 0007 work out the
 * same in SQL: change all three together.
 */
function knownFindingsOf({ workspace, findings }) {
  const seen = new Map();
  return findings.map(({ rule, title, location }) => {
    const place = location || '';
    const file = place.includes('://') ? place : place.replace(PLACE_IN_FILE, '');
    const known = [workspace, rule || title, file].join('\n');
    const nth = (seen.get(known) || 0) + 1;
    seen.set(known, nth);
    return `${known}\n${nth}`;
  });
}

/** knownFindingsOf as the sha256 keys the database keeps (library_findings.known_key). */
const knownFindingKeys = report =>
  knownFindingsOf(report).map(known => crypto.createHash('sha256').update(known).digest('hex'));

/**
 * (finding, record) => in how many of these live records the finding was found, 1 the first time: the
 * found_count of the libraries that keep it in a database.
 */
function foundCounts(records) {
  const counts = new Map();
  for (const record of records)
    for (const known of knownFindingsOf(record)) counts.set(known, (counts.get(known) || 0) + 1);
  const asked = new Map();
  return (finding, record) => {
    if (!asked.has(record)) asked.set(record, knownFindingsOf(record));
    return counts.get(asked.get(record)[record.findings.indexOf(finding)]) ?? null;
  };
}

/** A local report (no owner) is always the viewer's own; a shared one is when the viewer owns it. */
function isMine(record, viewerId) {
  return !record.ownerId || record.ownerId === viewerId;
}

function ownerOf(record) {
  return record.ownerId ? { id: record.ownerId, name: record.ownerName } : null;
}

// ── Query filters ────────────────────────────────────────────────────────────

/** One query parameter, trimmed: '' when absent, a 400 when it was given more than once. */
function queryValue(query, name) {
  const value = query?.[name];
  if (value === undefined) return '';
  if (typeof value !== 'string')
    throw new HttpError(`Give the ${name} filter once, as plain text`, 400);
  return value.trim();
}

function wholeNumber(query, name, fallback, minimum, maximum) {
  const value = queryValue(query, name);
  if (!value) return fallback;
  const number = /^\d{1,16}$/.test(value) ? Number(value) : NaN;
  if (!Number.isSafeInteger(number) || number < minimum || number > maximum)
    throw new HttpError(`${name} must be a whole number from ${minimum} to ${maximum}`, 400);
  return number;
}

function pageOf(query) {
  return {
    offset: wholeNumber(query, 'offset', 0, 0, LIMITS.offset),
    limit: wholeNumber(query, 'limit', LIMITS.defaultPage, 1, LIMITS.maxPage),
  };
}

function searchOf(query) {
  const q = queryValue(query, 'q');
  if (q.length > LIMITS.query)
    throw new HttpError(`The search text is longer than ${LIMITS.query} characters`, 400);
  return line(q, LIMITS.query).toLowerCase();
}

function sourceOf(query) {
  const source = queryValue(query, 'source');
  if (source && !SOURCE_KINDS.includes(source))
    throw new HttpError(
      `Unknown source '${line(source, 40)}'. Use ${SOURCE_KINDS.join(', ')}`,
      400,
    );
  return source;
}

function mineOf(query) {
  const mine = queryValue(query, 'mine').toLowerCase();
  if (mine === '' || mine === '0' || mine === 'false') return false;
  if (mine === '1' || mine === 'true') return true;
  throw new HttpError('mine must be 1 or 0', 400);
}

/** The report list filters of GET /api/library/reports. Unknown parameters (such as _profile) are ignored. */
function parseReportFilters(query = {}) {
  const requested = queryValue(query, 'agent');
  if (requested && !AGENT_ID.test(requested))
    throw new HttpError(`Unknown agent '${line(requested, 40)}'`, 400);
  // A saved link may filter on a retired agent id.
  const agent = requested && canonicalAgentId(requested);
  return {
    q: searchOf(query),
    source: sourceOf(query),
    agent,
    mine: mineOf(query),
    ...pageOf(query),
  };
}

/** The findings filters of GET /api/library/findings. */
function parseFindingFilters(query = {}) {
  const severity = queryValue(query, 'severity').toUpperCase();
  if (severity && !SEVERITIES.includes(severity))
    throw new HttpError(
      `Unknown severity '${line(severity, 40)}'. Use ${SEVERITIES.join(', ')}`,
      400,
    );
  const disposition = queryValue(query, 'disposition').toUpperCase().replace(/\s+/g, ' ');
  if (disposition && !DISPOSITION_FILTER.test(disposition))
    throw new HttpError(
      'disposition must be a disposition such as TRUE POSITIVE, or UNVERIFIED or NONE',
      400,
    );
  const report = queryValue(query, 'report');
  if (report && !REPORT_ID.test(report)) throw new HttpError('Unknown report id', 400);
  return {
    q: searchOf(query),
    severity,
    disposition,
    source: sourceOf(query),
    report,
    mine: mineOf(query),
    ...pageOf(query),
  };
}

/** A route's report id, or a 404 before any lookup runs. */
function reportIdOf(value) {
  if (typeof value !== 'string' || !REPORT_ID.test(value)) throw new HttpError(NOT_FOUND, 404);
  return value;
}

/** A route's download format, or a 404 that names the formats there are. */
function formatOf(value) {
  if (!FORMATS.includes(value))
    throw new HttpError(`Unknown report format '${line(value, 20)}'. Use md, pdf or docx`, 404);
  return value;
}

// ── Matching, order, paging and facets ───────────────────────────────────────

/** Whether a disposition filter value matches a finding (UNVERIFIED and NONE included). */
function dispositionMatches(filter, finding) {
  if (!filter) return true;
  if (filter === 'UNVERIFIED') return finding.unverified && finding.disposition === 'TRUE POSITIVE';
  if (filter === 'NONE') return !finding.disposition;
  return finding.disposition === filter;
}

function contains(value, q) {
  return String(value || '')
    .toLowerCase()
    .includes(q);
}

/** Whether a library record passes the parsed report filters, as viewerId sees it. */
function reportMatches(record, filters, viewerId) {
  if (filters.mine && !isMine(record, viewerId)) return false;
  if (filters.source && record.sourceKind !== filters.source) return false;
  if (filters.agent && canonicalAgentId(record.agentId) !== canonicalAgentId(filters.agent))
    return false;
  if (!filters.q) return true;
  return [record.title, record.label, record.workspace, record.sourceLabel].some(value =>
    contains(value, filters.q),
  );
}

/** Whether one finding of a library record passes the parsed finding filters. */
function findingMatches(finding, record, filters, viewerId) {
  if (filters.mine && !isMine(record, viewerId)) return false;
  if (filters.source && record.sourceKind !== filters.source) return false;
  if (filters.report && record.id !== filters.report) return false;
  if (filters.severity && finding.severity !== filters.severity) return false;
  if (!dispositionMatches(filters.disposition, finding)) return false;
  if (!filters.q) return true;
  return [finding.id, finding.title, finding.rule, finding.location, record.title].some(value =>
    contains(value, filters.q),
  );
}

function byText(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * The sort key of a finding id in natural order: each run of digits becomes its length (two digits)
 * and its value without leading zeros, so FP-2 sorts before FP-10. Compared as plain text (byte order,
 * COLLATE "C" in PostgreSQL, which stores it as library_findings.id_key).
 */
function findingIdKey(id) {
  return String(id || '').replace(/\d+/g, digits => {
    const value = digits.replace(/^0+(?=\d)/, '');
    return `${String(value.length).padStart(2, '0')}${value}`;
  });
}

/** Newest first, then by id: the order of GET /api/library/reports. */
function compareReports(a, b) {
  return b.createdAt - a.createdAt || byText(a.id, b.id);
}

const rankOf = severity => SEVERITY_RANK[severity] ?? SEVERITIES.length;

/**
 * The order of GET /api/library/findings over { finding, record } pairs: CRITICAL first, then the
 * newest report, then natural finding-id order (FP-2 before FP-10), then the id as text, the report id
 * and the finding's position in its report.
 */
function compareFindings(a, b) {
  return (
    rankOf(a.finding.severity) - rankOf(b.finding.severity) ||
    b.record.createdAt - a.record.createdAt ||
    byText(findingIdKey(a.finding.id), findingIdKey(b.finding.id)) ||
    byText(a.finding.id, b.finding.id) ||
    byText(a.record.id, b.record.id) ||
    a.finding.position - b.finding.position
  );
}

/** One page of sorted items: { items, total, offset, limit }. */
function page(items, { offset, limit }) {
  return { items: items.slice(offset, offset + limit), total: items.length, offset, limit };
}

/**
 * Empty facet counts: every severity and source (but SCAN_KINDS) present, NONE and UNVERIFIED
 * dispositions present.
 */
function emptyFacets() {
  return {
    reports: 0,
    findings: 0,
    mine: { reports: 0, findings: 0 },
    severity: Object.fromEntries(SEVERITIES.map(severity => [severity, 0])),
    disposition: { NONE: 0, UNVERIFIED: 0 },
    source: Object.fromEntries(
      SOURCE_KINDS.filter(kind => !SCAN_KINDS.includes(kind)).map(kind => [kind, 0]),
    ),
  };
}

/** Adds count findings with these fields to facets (the accumulation every library shares). */
function addFindingFacet(facets, { severity, disposition, unverified, mine }, count = 1) {
  facets.findings += count;
  if (mine) facets.mine.findings += count;
  const key = Object.hasOwn(SEVERITY_RANK, severity) ? severity : 'UNSPECIFIED';
  facets.severity[key] += count;
  const kind = disposition || 'NONE';
  facets.disposition[kind] = (facets.disposition[kind] || 0) + count;
  if (unverified && disposition === 'TRUE POSITIVE') facets.disposition.UNVERIFIED += count;
}

/** Adds count reports of a source kind to facets. */
function addReportFacet(facets, { sourceKind, mine }, count = 1) {
  facets.reports += count;
  if (mine) facets.mine.reports += count;
  const kind = SOURCE_KINDS.includes(sourceKind) ? sourceKind : 'other';
  facets.source[kind] = (facets.source[kind] || 0) + count;
}

/**
 * GET /api/library/facets over library records as viewerId sees them: report and finding totals, the
 * viewer's own totals, finding counts per severity and disposition (NONE and UNVERIFIED, the filter
 * values, included) and report counts per source kind.
 */
function facetsOf(records, viewerId) {
  const facets = emptyFacets();
  for (const record of records) {
    const mine = isMine(record, viewerId);
    addReportFacet(facets, { sourceKind: record.sourceKind, mine });
    for (const finding of record.findings || []) addFindingFacet(facets, { ...finding, mine });
  }
  return facets;
}

// ── Answers ──────────────────────────────────────────────────────────────────

/**
 * The reader JSON URL: the viewer's own report opens from their Workbench's saved copy (the existing
 * /api/report reader, with every action), anyone else's from the library copy.
 */
function previewUrlOf(record, viewerId) {
  if (isMine(record, viewerId) && record.local)
    return `/api/report/${encodeURIComponent(record.local.sessionId)}/${encodeURIComponent(canonicalAgentId(record.local.agentId))}/${record.local.timestamp}/json`;
  return `/api/library/reports/${encodeURIComponent(record.id)}`;
}

/** The LibraryReport answer for a library record, as seen by viewerId. */
function reportDto(record, viewerId) {
  const mine = isMine(record, viewerId);
  const base = `/api/library/reports/${encodeURIComponent(record.id)}`;
  const formats = {
    md: true,
    pdf: Boolean(record.formats?.pdf),
    docx: Boolean(record.formats?.docx),
  };
  return {
    id: record.id,
    title: record.title,
    label: record.label,
    agentId: canonicalAgentId(record.agentId),
    sourceKind: record.sourceKind,
    sourceLabel: record.sourceLabel,
    workspace: record.workspace,
    createdAt: record.createdAt,
    findingCount: record.findingCount,
    severityCounts: countsOf(record.severityCounts),
    owner: ownerOf(record),
    mine,
    formats,
    mdUrl: `${base}/md`,
    pdfUrl: formats.pdf ? `${base}/pdf` : null,
    docxUrl: formats.docx ? `${base}/docx` : null,
    previewUrl: previewUrlOf(record, viewerId),
    sessionId: mine && record.local ? record.local.sessionId : null,
    upload: record.upload || null,
    quality: {
      status: record.quality?.status || 'unknown',
      issueCount: record.qualityIssueCount ?? (record.quality?.issues?.length || 0),
    },
  };
}

/**
 * The LibraryFinding answer for one finding of a library record, as seen by viewerId. foundCount is in
 * how many reports of the library it was found, null when the library does not know.
 */
function findingDto(finding, record, viewerId, foundCount = null) {
  return {
    reportId: record.id,
    id: finding.id,
    title: finding.title,
    severity: finding.severity,
    confidence: finding.confidence,
    disposition: finding.disposition,
    unverified: finding.unverified,
    rule: finding.rule,
    cwe: finding.cwe,
    scanner: finding.scanner,
    location: finding.location || null,
    fingerprint: finding.fingerprint,
    foundCount,
    report: {
      id: record.id,
      title: record.title,
      sourceKind: record.sourceKind,
      sourceLabel: record.sourceLabel,
      createdAt: record.createdAt,
      owner: ownerOf(record),
      mine: isMine(record, viewerId),
      previewUrl: previewUrlOf(record, viewerId),
    },
  };
}

/** The reader payload of GET /api/library/reports/:id for a record, its findings and its Markdown. */
function readerDto(record, findings, markdown, viewerId) {
  const quality = record.quality || { status: 'unknown', issues: [] };
  return {
    ...reportDto(record, viewerId),
    markdown,
    summary: record.summary || '',
    conversionNote: record.conversionNote || null,
    findings: findings.map(finding => ({
      id: finding.id,
      title: finding.title,
      severity: finding.severity,
      confidence: finding.confidence,
      disposition: finding.disposition,
      unverified: finding.unverified,
      evidence: finding.evidence || [],
      located: Boolean(finding.located),
      body: finding.body || '',
      rule: finding.rule,
      cwe: finding.cwe,
      scanner: finding.scanner,
      location: finding.location || null,
      fingerprint: finding.fingerprint,
    })),
    quality: { ...quality, issueCount: quality.issues?.length || 0 },
  };
}

/**
 * A Content-Disposition file name from the report title: ASCII word characters, dots and dashes only
 * (no leading or trailing dot or dash), else threatlint-report-<id prefix>, with the format.
 */
function downloadName(title, id, format) {
  const name = String(title || '')
    .normalize('NFKD')
    .replace(/[^\w.-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .replace(/-+/g, '-')
    .replace(/^[-.]+|[-.]+$/g, '')
    .slice(0, 120);
  return `${name || `threatlint-report-${String(id).slice(0, 8)}`}.${format}`;
}

module.exports = {
  SEVERITIES,
  SEVERITY_RANK,
  SOURCE_KINDS,
  FORMATS,
  FORMAT_NAMES,
  CONTENT_TYPES,
  UPLOAD_STATES,
  LIMITS,
  QUOTAS,
  UPDATE_ALLOWANCE,
  REPORT_ID,
  NOT_FOUND,
  LibraryRejection,
  libraryScope,
  libraryOwner,
  assertScope,
  libraryQuotas,
  minorUpdate,
  updateBound,
  quotaRefusal,
  memoryRefusal,
  reportCost,
  reportTextBytes,
  sizeText,
  isDataError,
  dataRejection,
  line,
  ownLine,
  ownCopy,
  displayWorkspace,
  findingLocation,
  normalizeUpload,
  shapePublishedReport,
  normalizePublishedReport,
  normalizeArtifacts,
  severityCounts,
  countsOf,
  libraryRecord,
  normalizeFinding,
  knownFindingsOf,
  knownFindingKeys,
  foundCounts,
  isMine,
  parseReportFilters,
  parseFindingFilters,
  reportIdOf,
  formatOf,
  reportMatches,
  findingMatches,
  findingIdKey,
  compareReports,
  compareFindings,
  page,
  emptyFacets,
  addFindingFacet,
  addReportFacet,
  facetsOf,
  reportDto,
  findingDto,
  readerDto,
  downloadName,
};
