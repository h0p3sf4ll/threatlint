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
 * - the browser query filters, matching, order, paging, facets, download names and the
 *   LibraryReport / LibraryFinding / reader answers.
 */
const { HttpError } = require('../http.cjs');

const SEVERITIES = Object.freeze(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED']);
const CONFIDENCES = Object.freeze(['CONFIRMED', 'PLAUSIBLE', 'THEORETICAL', 'UNSPECIFIED']);
const SOURCE_KINDS = Object.freeze([
  'agent-review',
  'scan-import',
  'scanner-review',
  'mcp-client-review',
  'other',
]);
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
  body: 200_000,
  summary: 8000,
  text: 500,
  note: 2000,
  query: 200,
  offset: 1_000_000,
  defaultPage: 50,
  maxPage: 200,
});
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

/** One line of display text: control characters become spaces, whitespace collapses, max chars. */
function line(value, max = LIMITS.text) {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  return String(value)
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

/** line() of a string only: a number or anything else is no text. */
const stringLine = (value, max) => (typeof value === 'string' ? line(value, max) : '');

/** Multi-line text (Markdown): NUL and other control characters except tab and newline removed. */
function text(value, max) {
  if (typeof value !== 'string') return '';
  return value
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '')
    .slice(0, max);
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
 * credentials, valid record numbers and known states; null when there is no valid upload.
 */
function normalizeUpload(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  if (value.target !== undefined && value.target !== 'servicenow') return null;
  if (!UPLOAD_STATES.includes(value.state)) return null;
  const records = (Array.isArray(value.records) ? value.records : [])
    .slice(0, LIMITS.records)
    .map(record => {
      const number = line(record?.number, 40);
      if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(number)) return null;
      const url = httpsUrl(record.url);
      const message = stringLine(record.message, 1000);
      return {
        number,
        state: UPLOAD_STATES.includes(record.state) ? record.state : 'failed',
        ...(url ? { url } : {}),
        ...(message ? { message } : {}),
      };
    })
    .filter(Boolean);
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
  const agentId =
    typeof value.agentId === 'string' && AGENT_ID.test(value.agentId) ? value.agentId : '';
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
 * every field bounded and typed. Throws LibraryRejection naming what is wrong.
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
      `The report has ${value.findings.length} findings; the library accepts at most ${LIMITS.findings}`,
      'library_report_too_large',
    );
  if (!line(value.version, 128)) throw new LibraryRejection('The report has no version');
  return shapePublishedReport(value);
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
  const agent = queryValue(query, 'agent');
  if (agent && !AGENT_ID.test(agent))
    throw new HttpError(`Unknown agent '${line(agent, 40)}'`, 400);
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
  if (filters.agent && record.agentId !== filters.agent) return false;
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

/** Empty facet counts: every severity and source present, NONE and UNVERIFIED dispositions present. */
function emptyFacets() {
  return {
    reports: 0,
    findings: 0,
    mine: { reports: 0, findings: 0 },
    severity: Object.fromEntries(SEVERITIES.map(severity => [severity, 0])),
    disposition: { NONE: 0, UNVERIFIED: 0 },
    source: Object.fromEntries(SOURCE_KINDS.map(kind => [kind, 0])),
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
  facets.source[SOURCE_KINDS.includes(sourceKind) ? sourceKind : 'other'] += count;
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
    return `/api/report/${encodeURIComponent(record.local.sessionId)}/${encodeURIComponent(record.local.agentId)}/${record.local.timestamp}/json`;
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
    agentId: record.agentId,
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

/** The LibraryFinding answer for one finding of a library record, as seen by viewerId. */
function findingDto(finding, record, viewerId) {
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
  REPORT_ID,
  NOT_FOUND,
  LibraryRejection,
  libraryScope,
  libraryOwner,
  assertScope,
  line,
  displayWorkspace,
  findingLocation,
  normalizeUpload,
  shapePublishedReport,
  normalizePublishedReport,
  normalizeArtifacts,
  severityCounts,
  countsOf,
  libraryRecord,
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
