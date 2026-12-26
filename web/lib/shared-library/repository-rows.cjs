'use strict';

/**
 * What the two Supabase report libraries share: the 0001 library (repository.cjs) and an
 * organization's library (organization-repository.cjs). Everything here is pure: no request, no
 * session, no scope. The only difference between the two is who owns a row, so recordFrom takes that
 * as an argument.
 *
 * - Rows into answers: recordFrom, findingFrom, findingRecord, facetsFrom, pageOf. Another member may
 *   have written a row, so every field goes through the library-model normalizers first.
 * - A report into the database's p_report: reportArgument.
 * - Failures: perReport (is this one report's own failure?) and definite (was nothing recorded for
 *   sure?). Both read a SupabaseError (client.cjs); their rules are in the header of repository.cjs.
 */
const model = require('../data/library-model.cjs');
const { recordOf, findingOf, foundCountOf } = require('../data/report-library-pg.cjs');
const { SupabaseError } = require('./client.cjs');

const VERSION = /^[0-9a-f]{24}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** What each file is uploaded as: the types the bucket allows. */
const UPLOAD_TYPES = Object.freeze({
  md: 'text/markdown',
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
});
/** SQLSTATEs of a call the database cancelled (statement or lock timeout): nothing was recorded. */
const CANCELLED = new Set(['57014', '55P03']);

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const wholeNumber = (value, max) => {
  const number = Number(value);
  return Number.isFinite(number) ? Math.min(max, Math.max(0, Math.trunc(number))) : 0;
};

/**
 * error, marked perReport when it is this report's own failure (see repository.cjs): a timeout or 5xx
 * of its upload or publish call, or the statement timeout of its publish (given a plain reason).
 * 55P03 (the member's publish lock) and network errors stay library failures.
 */
function perReport(error) {
  if (!(error instanceof SupabaseError) || error.kind !== 'unavailable') return error;
  if (error.code === '55P03' || error.code === 'network') return error;
  if (error.code === '57014')
    return Object.assign(
      new SupabaseError(
        'unavailable',
        '57014',
        'The shared library did not finish storing the report within its time limit',
        { status: error.status, detail: error.detail },
      ),
      { perReport: true },
    );
  // Storage may send a 5xx as HTTP 400 with the status in its body (code http_5xx then).
  if (error.code === 'timeout' || error.status >= 500 || /^http_5[0-9]{2}$/.test(error.code))
    error.perReport = true;
  return error;
}

/**
 * Whether an error is a definite answer that nothing was recorded (so uploads may go). A call the
 * database cancelled (57014, 55P03) rolled its transaction back.
 */
function definite(error) {
  if (error?.rejected) return true;
  return (
    error instanceof SupabaseError &&
    (['refused', 'forbidden', 'not_found', 'unauthorized', 'rate_limited'].includes(error.kind) ||
      CANCELLED.has(error.code))
  );
}

/**
 * The p_report of threatlint_publish_report: recordOf's column names plus version, origin (this
 * installation) and formats.
 */
function reportArgument(published, files, origin) {
  return {
    id: published.id,
    version: published.version,
    origin,
    formats: { md: true, pdf: Boolean(files.pdf), docx: Boolean(files.docx) },
    agent_id: published.agentId,
    label: published.label,
    title: published.title,
    source_kind: published.sourceKind,
    source_label: published.sourceLabel,
    workspace: published.workspace,
    created_at: published.createdAt,
    summary: published.summary,
    quality: published.quality,
    conversion_note: published.conversionNote,
    finding_count: published.findings.length,
    severity_counts: model.severityCounts(published.findings),
    upload: published.upload,
    local: published.local,
  };
}

/**
 * The model record of a row another member may have written, shaped as the gateway shapes a
 * worker's report: bounded text, https upload links, typed quality, the local reference only for
 * the viewer's own installation. null for a row without a valid id. ownerIdOf(row) names the owner
 * as viewer.id names the viewer ('unknown' for a row without a valid owner).
 */
function recordFrom(row, viewer, ownerIdOf) {
  if (!row || typeof row.id !== 'string' || !model.REPORT_ID.test(row.id)) return null;
  const raw = recordOf(row);
  const shaped = model.shapePublishedReport({
    id: raw.id,
    agentId: raw.agentId,
    label: raw.label,
    title: raw.title,
    sourceKind: raw.sourceKind,
    sourceLabel: raw.sourceLabel,
    workspace: raw.workspace,
    createdAt: raw.createdAt,
    summary: raw.summary,
    quality: raw.quality,
    conversionNote: raw.conversionNote,
    findings: [],
    local: raw.local,
    upload: raw.upload,
    version: row.version,
  });
  const ownerId = ownerIdOf(row);
  const own = ownerId === viewer.id;
  return {
    id: raw.id,
    ownerId,
    ownerName: model.line(raw.ownerName, 80) || 'Member',
    agentId: shaped.agentId,
    label: shaped.label,
    title: shaped.title,
    sourceKind: shaped.sourceKind,
    sourceLabel: shaped.sourceLabel,
    workspace: shaped.workspace,
    createdAt: shaped.createdAt,
    summary: shaped.summary,
    quality: shaped.quality,
    qualityIssueCount:
      raw.qualityIssueCount === undefined
        ? undefined
        : wholeNumber(raw.qualityIssueCount, model.LIMITS.issues),
    conversionNote: shaped.conversionNote,
    findingCount: wholeNumber(raw.findingCount, model.LIMITS.findings),
    severityCounts: model.countsOf(
      Object.fromEntries(
        model.SEVERITIES.map(severity => [
          severity,
          wholeNumber(raw.severityCounts?.[severity], model.LIMITS.findings),
        ]),
      ),
    ),
    upload: shaped.upload,
    local: own && viewer.origin && row.origin === viewer.origin ? shaped.local : null,
    version: shaped.version,
    formats: { md: true, pdf: row.has_pdf === true, docx: row.has_docx === true },
  };
}

/** The record of the report that a row of threatlint_list_findings belongs to, or null. */
function findingRecord(row, viewer, ownerIdOf) {
  return recordFrom(
    {
      ...row,
      id: row?.report_id,
      title: row?.report_title,
      quality: { status: 'unknown', issues: [] },
    },
    viewer,
    ownerIdOf,
  );
}

/** A finding row (findingOf's columns) shaped like a worker's finding, or null. */
function findingFrom(row) {
  const raw = findingOf(row);
  const [shaped] = model.shapePublishedReport({ id: 'finding', findings: [raw] }).findings;
  return shaped ? { ...shaped, position: wholeNumber(raw.position, model.LIMITS.findings) } : null;
}

/** { items, total } of a page answer, whatever the project sent. */
function pageOf(answer) {
  const body = objectOf(answer);
  return {
    items: Array.isArray(body.items) ? body.items : [],
    total: wholeNumber(body.total, Number.MAX_SAFE_INTEGER),
  };
}

/** The facets answer, folded from threatlint_facets' grouped counts. */
function facetsFrom(value) {
  const answer = objectOf(value);
  const result = model.emptyFacets();
  for (const row of Array.isArray(answer.reports) ? answer.reports : [])
    model.addReportFacet(
      result,
      { sourceKind: String(row?.source_kind || ''), mine: row?.mine === true },
      wholeNumber(row?.count, Number.MAX_SAFE_INTEGER),
    );
  for (const row of Array.isArray(answer.findings) ? answer.findings : [])
    model.addFindingFacet(
      result,
      {
        severity: String(row?.severity || ''),
        disposition: model.line(row?.disposition, 40).toUpperCase(),
        unverified: row?.unverified === true,
        mine: row?.mine === true,
      },
      wholeNumber(row?.count, Number.MAX_SAFE_INTEGER),
    );
  return result;
}

module.exports = {
  VERSION,
  UUID,
  UPLOAD_TYPES,
  objectOf,
  wholeNumber,
  perReport,
  definite,
  reportArgument,
  recordFrom,
  findingRecord,
  findingFrom,
  foundCountOf,
  pageOf,
  facetsFrom,
};
