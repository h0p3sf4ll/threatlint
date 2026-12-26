'use strict';

/**
 * The report library on PostgreSQL (the gateway's database.cjs). Every statement takes its values as
 * parameters and every query is filtered by scope; the answers are those of report-library-file.cjs.
 *
 * An upsert and a delete hold a transaction-level advisory lock on their scope, so the counts of known
 * findings (library_known_findings) are right, and the quota check (library-model.cjs
 * QUOTAS: live reports; stored bytes, from library_artifacts.size plus the octet_length of the report
 * and finding text; and findings from finding_count, per owner and per scope; a new version of a held
 * report as quotaRefusal says for one) and the write happen one at a time per scope. A data error
 * (SQLSTATE class 22, for example text PostgreSQL cannot store) refuses that report as a
 * LibraryRejection instead of failing like an outage.
 */
const crypto = require('node:crypto');
const { HttpError } = require('../http.cjs');
const model = require('./library-model.cjs');
const { agentIdsMatching, canonicalAgentId } = require('../agents.cjs');

/** Rows per multi-row INSERT of findings: 18 parameters each (plus 4 shared) stays far below PostgreSQL's 65535. */
const FINDING_BATCH = 500;
const DEFAULT_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024;
/**
 * Counts again in how many live reports of the scope ($1) each of these known findings ($2) is. A
 * deleted report has no findings, and a report has a known finding once, so the rows are the reports.
 */
const COUNT_FOUND = `INSERT INTO library_known_findings (scope, finding_key, found_count)
  SELECT $1, k.finding_key, (SELECT count(*) FROM library_findings f
    WHERE f.scope = $1 AND f.known_key = k.finding_key)
  FROM unnest($2::text[]) AS k (finding_key)
  ON CONFLICT (scope, finding_key) DO UPDATE SET found_count = EXCLUDED.found_count`;
/** The first key of the per-scope write lock (pg_advisory_xact_lock(int, int), its own key space). */
const UPSERT_LOCK_CLASS = 724_301_912;

/**
 * The live reports, stored bytes and findings of the owner ($2) and the scope ($1), report $3 left
 * out, and those of report $3 when it is the owner's live report (held_*: the version an update
 * replaces). Stored bytes are the files' sizes plus the text the library keeps for each report, in
 * the columns and the measure of library-model.cjs reportTextBytes: octet_length of each text column
 * and of each jsonb column as text. octet_length reads a long (TOASTed) body's stored length without
 * reading the body. The upsert runs it before it writes the new version's row.
 */
const USAGE_QUERY = `WITH files AS (
    SELECT a.report_id, sum(a.size) AS bytes FROM library_artifacts a WHERE a.scope = $1
    GROUP BY a.report_id
  ), texts AS (
    SELECT f.report_id, sum(octet_length(f.finding_id) + octet_length(f.title)
      + octet_length(f.disposition) + octet_length(f.rule) + octet_length(f.cwe)
      + octet_length(f.scanner) + coalesce(octet_length(f.location), 0)
      + octet_length(f.fingerprint) + octet_length(f.body) + octet_length(f.evidence::text)) AS bytes
    FROM library_findings f WHERE f.scope = $1 GROUP BY f.report_id
  ), stored AS (
    SELECT r.owner_id, r.finding_count, r.id = $3 AS replaced, coalesce(fl.bytes, 0)
      + coalesce(t.bytes, 0) + octet_length(r.title) + octet_length(r.label)
      + octet_length(r.source_label) + octet_length(r.workspace) + octet_length(r.summary)
      + octet_length(r.conversion_note) + octet_length(r.quality::text)
      + coalesce(octet_length(r.upload::text), 0) AS bytes
    FROM library_reports r LEFT JOIN files fl ON fl.report_id = r.id
      LEFT JOIN texts t ON t.report_id = r.id
    WHERE r.scope = $1 AND r.deleted_at IS NULL
  )
  SELECT count(*) FILTER (WHERE owner_id = $2 AND NOT replaced) AS owner_reports,
    coalesce(sum(bytes) FILTER (WHERE owner_id = $2 AND NOT replaced), 0) AS owner_bytes,
    coalesce(sum(finding_count) FILTER (WHERE owner_id = $2 AND NOT replaced), 0) AS owner_findings,
    count(*) FILTER (WHERE NOT replaced) AS scope_reports,
    coalesce(sum(bytes) FILTER (WHERE NOT replaced), 0) AS scope_bytes,
    coalesce(sum(finding_count) FILTER (WHERE NOT replaced), 0) AS scope_findings,
    count(*) FILTER (WHERE replaced AND owner_id = $2) AS held_reports,
    coalesce(sum(bytes) FILTER (WHERE replaced AND owner_id = $2), 0) AS held_bytes,
    coalesce(sum(finding_count) FILTER (WHERE replaced AND owner_id = $2), 0) AS held_findings
  FROM stored`;

const REPORT_COLUMNS = `r.id, r.owner_id, r.owner_name, r.agent_id, r.label, r.title, r.source_kind,
  r.source_label, r.workspace, r.created_at, r.finding_count, r.severity_counts, r.upload, r.local,
  r.quality->>'status' AS quality_status,
  jsonb_array_length(CASE WHEN jsonb_typeof(r.quality->'issues') = 'array' THEN r.quality->'issues' ELSE '[]'::jsonb END) AS quality_issue_count,
  EXISTS (SELECT 1 FROM library_artifacts a WHERE a.scope = r.scope AND a.report_id = r.id AND a.format = 'pdf') AS has_pdf,
  EXISTS (SELECT 1 FROM library_artifacts a WHERE a.scope = r.scope AND a.report_id = r.id AND a.format = 'docx') AS has_docx`;

/** A parameter list that hands out $1, $2, ... placeholders: values never enter the SQL text. */
function parameters(...initial) {
  const values = [...initial];
  return {
    values,
    add(value) {
      values.push(value);
      return `$${values.length}`;
    },
  };
}

function number(value) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

/** A library_reports row (REPORT_COLUMNS) as the model's stored record. */
function recordOf(row) {
  return {
    id: row.id,
    ownerId: row.owner_id,
    ownerName: row.owner_name,
    // A row stored under a retired agent id reads as the current agent; the row is not rewritten.
    agentId: canonicalAgentId(row.agent_id),
    label: row.label,
    title: row.title,
    sourceKind: row.source_kind,
    sourceLabel: row.source_label,
    workspace: row.workspace,
    createdAt: number(row.created_at),
    findingCount: number(row.finding_count),
    severityCounts: row.severity_counts,
    upload: row.upload || null,
    local: row.local || null,
    quality: row.quality || { status: row.quality_status || 'unknown', issues: [] },
    qualityIssueCount:
      row.quality_issue_count === undefined ? undefined : number(row.quality_issue_count),
    summary: row.summary,
    conversionNote: row.conversion_note,
    formats: { md: true, pdf: Boolean(row.has_pdf), docx: Boolean(row.has_docx) },
  };
}

function findingOf(row) {
  return {
    position: number(row.position),
    id: row.finding_id,
    title: row.title,
    severity: row.severity,
    confidence: row.confidence,
    disposition: row.disposition,
    unverified: row.unverified === true,
    rule: row.rule,
    cwe: row.cwe,
    scanner: row.scanner,
    location: row.location,
    fingerprint: row.fingerprint,
    body: row.body,
    evidence: Array.isArray(row.evidence) ? row.evidence : [],
    located: row.located === true,
  };
}

/** The found_count of a finding row, or null when the library has none for it. */
const foundCountOf = row =>
  Number.isSafeInteger(row.found_count) && row.found_count > 0 ? row.found_count : null;

/** The finding filter's WHERE clauses for findings f joined to reports r. */
function findingConditions(params, filters, viewerId) {
  const where = ['f.scope = $1', 'r.deleted_at IS NULL'];
  if (filters.mine) where.push(`r.owner_id = ${params.add(viewerId)}`);
  if (filters.source) where.push(`r.source_kind = ${params.add(filters.source)}`);
  if (filters.report) where.push(`f.report_id = ${params.add(filters.report)}`);
  if (filters.severity) where.push(`f.severity = ${params.add(filters.severity)}`);
  if (filters.disposition === 'UNVERIFIED')
    where.push(`f.unverified AND f.disposition = 'TRUE POSITIVE'`);
  else if (filters.disposition === 'NONE') where.push(`f.disposition = ''`);
  else if (filters.disposition) where.push(`f.disposition = ${params.add(filters.disposition)}`);
  if (filters.q) {
    const q = params.add(filters.q);
    where.push(
      `(strpos(lower(f.finding_id), ${q}) > 0 OR strpos(lower(f.title), ${q}) > 0 OR strpos(lower(f.rule), ${q}) > 0 OR strpos(lower(coalesce(f.location, '')), ${q}) > 0 OR strpos(lower(r.title), ${q}) > 0)`,
    );
  }
  return where.join(' AND ');
}

function reportConditions(params, filters, viewerId) {
  const where = ['r.scope = $1', 'r.deleted_at IS NULL'];
  if (filters.mine) where.push(`r.owner_id = ${params.add(viewerId)}`);
  if (filters.source) where.push(`r.source_kind = ${params.add(filters.source)}`);
  // Rows stored under a retired id of the agent match too.
  if (filters.agent) where.push(`r.agent_id = ANY(${params.add(agentIdsMatching(filters.agent))})`);
  if (filters.q) {
    const q = params.add(filters.q);
    where.push(
      `(strpos(lower(r.title), ${q}) > 0 OR strpos(lower(r.label), ${q}) > 0 OR strpos(lower(r.workspace), ${q}) > 0 OR strpos(lower(r.source_label), ${q}) > 0)`,
    );
  }
  return where.join(' AND ');
}

/** The usage of USAGE_QUERY's row for library-model.cjs quotaRefusal. */
function usageOf(row = {}) {
  return {
    owner: {
      reports: number(row.owner_reports),
      bytes: number(row.owner_bytes),
      findings: number(row.owner_findings),
    },
    scope: {
      reports: number(row.scope_reports),
      bytes: number(row.scope_bytes),
      findings: number(row.scope_findings),
    },
  };
}

/** { bytes, findings } of the owner's live version of the report (USAGE_QUERY held_*), or null. */
function heldOf(row = {}) {
  return number(row.held_reports) > 0
    ? { bytes: number(row.held_bytes), findings: number(row.held_findings) }
    : null;
}

function ownerConflict(id) {
  return new model.LibraryRejection(
    `Report ${id} belongs to another member of this library; it was not replaced`,
    'library_owner_conflict',
  );
}

/**
 * The PostgreSQL report library. db is database.cjs createDatabase() (or a fake with query and
 * transaction for tests); quotas overrides library-model.cjs QUOTAS.
 */
function createPgReportLibrary({
  db,
  now = Date.now,
  maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES,
  quotas,
} = {}) {
  if (typeof db?.query !== 'function' || typeof db.transaction !== 'function')
    throw new TypeError(
      'The PostgreSQL report library needs a database with query and transaction',
    );
  const limits = model.libraryQuotas(quotas);

  async function upsert(scope, owner, report, artifacts) {
    model.assertScope(scope);
    if (typeof owner?.id !== 'string' || !owner.id)
      throw new TypeError('A report owner is required');
    const published = model.normalizePublishedReport(report);
    const files = model.normalizeArtifacts(artifacts, maxArtifactBytes);
    const at = now();
    try {
      return await db.transaction(client => write(client, scope, owner, published, files, at));
    } catch (error) {
      // This report's data, not the database: refused for this version, the next report goes on.
      if (model.isDataError(error)) throw model.dataRejection(error);
      throw error;
    }
  }

  /** Writes of one scope run one at a time; the lock ends with the transaction. */
  const lockScope = (client, scope) =>
    client.query(`SELECT pg_advisory_xact_lock(${UPSERT_LOCK_CLASS}, hashtext($1))`, [scope]);

  /** Deletes the findings of a report; answers the keys they were known by. */
  async function dropFindings(client, scope, id) {
    const dropped = await client.query(
      'DELETE FROM library_findings WHERE scope = $1 AND report_id = $2 RETURNING known_key',
      [scope, id],
    );
    return dropped.rows.map(row => row.known_key);
  }

  /** Updates found_count of the known findings that a write added to a report or took from it. */
  async function countFound(client, scope, keys) {
    const changed = [...new Set(keys)].filter(Boolean);
    if (changed.length) await client.query(COUNT_FOUND, [scope, changed]);
  }

  /**
   * One upsert inside its transaction: lock the scope, measure the usage (with the version it
   * replaces), write the row, check quotas, replace the rest.
   */
  async function write(client, scope, owner, published, files, at) {
    await lockScope(client, scope);
    // Measured before the row is written, so the version being replaced is still the stored one.
    const usage = (await client.query(USAGE_QUERY, [scope, owner.id, published.id])).rows[0];
    const saved = await client.query(
      `INSERT INTO library_reports (scope, id, owner_id, owner_name, agent_id, label, title, source_kind,
         source_label, workspace, created_at, summary, quality, conversion_note, finding_count,
         severity_counts, upload, local, version, published_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $20)
       ON CONFLICT (scope, id) DO UPDATE SET owner_name = EXCLUDED.owner_name,
         agent_id = EXCLUDED.agent_id, label = EXCLUDED.label, title = EXCLUDED.title,
         source_kind = EXCLUDED.source_kind, source_label = EXCLUDED.source_label,
         workspace = EXCLUDED.workspace, created_at = EXCLUDED.created_at, summary = EXCLUDED.summary,
         quality = EXCLUDED.quality, conversion_note = EXCLUDED.conversion_note,
         finding_count = EXCLUDED.finding_count, severity_counts = EXCLUDED.severity_counts,
         upload = EXCLUDED.upload, local = EXCLUDED.local, version = EXCLUDED.version,
         updated_at = EXCLUDED.updated_at
       WHERE library_reports.owner_id = EXCLUDED.owner_id AND library_reports.deleted_at IS NULL
       RETURNING id`,
      [
        scope,
        published.id,
        owner.id,
        String(owner.name || ''),
        published.agentId,
        published.label,
        published.title,
        published.sourceKind,
        published.sourceLabel,
        published.workspace,
        published.createdAt,
        published.summary,
        JSON.stringify(published.quality),
        published.conversionNote,
        published.findings.length,
        JSON.stringify(model.severityCounts(published.findings)),
        published.upload ? JSON.stringify(published.upload) : null,
        published.local ? JSON.stringify(published.local) : null,
        published.version,
        at,
      ],
    );
    if (!saved.rows.length) {
      const existing = await client.query(
        'SELECT owner_id, deleted_at FROM library_reports WHERE scope = $1 AND id = $2',
        [scope, published.id],
      );
      const row = existing.rows[0];
      if (row && row.deleted_at !== null && row.owner_id === owner.id)
        return { status: 'deleted', id: published.id };
      throw ownerConflict(published.id);
    }
    // Throwing rolls back the row written above: an over-quota version leaves the old one in place.
    const refusal = model.quotaRefusal(
      usageOf(usage),
      model.reportCost(published, files),
      limits,
      heldOf(usage),
    );
    if (refusal) throw refusal;
    const before = await dropFindings(client, scope, published.id);
    const known = model.knownFindingKeys(published);
    await client.query('DELETE FROM library_artifacts WHERE scope = $1 AND report_id = $2', [
      scope,
      published.id,
    ]);
    for (let start = 0; start < published.findings.length; start += FINDING_BATCH) {
      const params = parameters(scope, published.id, published.createdAt, owner.id);
      const rows = published.findings
        .slice(start, start + FINDING_BATCH)
        .map(
          finding =>
            `($1, $2, ${[
              finding.position,
              finding.id,
              finding.title,
              finding.severity,
              model.SEVERITY_RANK[finding.severity],
              finding.confidence,
              finding.disposition,
              finding.unverified,
              finding.rule,
              finding.cwe,
              finding.scanner,
              finding.location,
              finding.fingerprint,
              finding.body,
              JSON.stringify(finding.evidence),
              finding.located,
              model.findingIdKey(finding.id),
              known[finding.position],
            ]
              .map(value => params.add(value))
              .join(', ')}, $3, $4)`,
        );
      await client.query(
        `INSERT INTO library_findings (scope, report_id, position, finding_id, title, severity,
           severity_rank, confidence, disposition, unverified, rule, cwe, scanner, location, fingerprint,
           body, evidence, located, id_key, known_key, created_at, owner_id)
         VALUES ${rows.join(', ')}`,
        params.values,
      );
    }
    await countFound(client, scope, [...before, ...known]);
    for (const [format, content] of Object.entries(files))
      await client.query(
        `INSERT INTO library_artifacts (scope, report_id, format, content, sha256, size, content_type)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [
          scope,
          published.id,
          format,
          content,
          crypto.createHash('sha256').update(content).digest('hex'),
          content.length,
          model.CONTENT_TYPES[format],
        ],
      );
    return { status: 'published', id: published.id };
  }

  async function versions(scope, ownerId) {
    model.assertScope(scope);
    const result = await db.query(
      'SELECT id, version, deleted_at FROM library_reports WHERE scope = $1 AND owner_id = $2',
      [scope, ownerId],
    );
    return new Map(
      result.rows.map(row => [row.id, row.deleted_at === null ? row.version : 'deleted']),
    );
  }

  async function list(scope, viewerId, filters) {
    model.assertScope(scope);
    const params = parameters(scope);
    const where = reportConditions(params, filters, viewerId);
    const total = await db.query(
      `SELECT count(*) AS total FROM library_reports r WHERE ${where}`,
      params.values,
    );
    const limit = params.add(filters.limit),
      offset = params.add(filters.offset);
    const rows = await db.query(
      `SELECT ${REPORT_COLUMNS} FROM library_reports r WHERE ${where}
       ORDER BY r.created_at DESC, r.id COLLATE "C" ASC LIMIT ${limit} OFFSET ${offset}`,
      params.values,
    );
    return {
      reports: rows.rows.map(row => model.reportDto(recordOf(row), viewerId)),
      total: number(total.rows[0]?.total),
      offset: filters.offset,
      limit: filters.limit,
    };
  }

  async function findings(scope, viewerId, filters) {
    model.assertScope(scope);
    const params = parameters(scope);
    const where = findingConditions(params, filters, viewerId);
    const from =
      'library_findings f JOIN library_reports r ON r.scope = f.scope AND r.id = f.report_id';
    const total = await db.query(
      `SELECT count(*) AS total FROM ${from} WHERE ${where}`,
      params.values,
    );
    const limit = params.add(filters.limit),
      offset = params.add(filters.offset);
    // The count is one row by its key for each finding of the page, not a join of every finding.
    const rows = await db.query(
      `SELECT f.report_id, f.position, f.finding_id, f.title, f.severity, f.confidence, f.disposition,
         f.unverified, f.rule, f.cwe, f.scanner, f.location, f.fingerprint,
         (SELECT k.found_count FROM library_known_findings k
          WHERE k.scope = f.scope AND k.finding_key = f.known_key) AS found_count,
         r.id, r.title AS report_title, r.source_kind, r.source_label, r.created_at, r.owner_id,
         r.owner_name, r.local
       FROM ${from} WHERE ${where}
       ORDER BY f.severity_rank ASC, f.created_at DESC, f.id_key COLLATE "C" ASC,
         f.finding_id COLLATE "C" ASC, f.report_id COLLATE "C" ASC, f.position ASC
       LIMIT ${limit} OFFSET ${offset}`,
      params.values,
    );
    return {
      findings: rows.rows.map(row =>
        model.findingDto(
          findingOf(row),
          {
            id: row.report_id,
            title: row.report_title,
            sourceKind: row.source_kind,
            sourceLabel: row.source_label,
            createdAt: number(row.created_at),
            ownerId: row.owner_id,
            ownerName: row.owner_name,
            local: row.local || null,
          },
          viewerId,
          foundCountOf(row),
        ),
      ),
      total: number(total.rows[0]?.total),
      offset: filters.offset,
      limit: filters.limit,
    };
  }

  async function facets(scope, viewerId) {
    model.assertScope(scope);
    const result = model.emptyFacets();
    const reports = await db.query(
      `SELECT source_kind, owner_id = $2 AS mine, count(*) AS count FROM library_reports
       WHERE scope = $1 AND deleted_at IS NULL GROUP BY source_kind, owner_id = $2`,
      [scope, viewerId],
    );
    for (const row of reports.rows)
      model.addReportFacet(
        result,
        { sourceKind: row.source_kind, mine: row.mine === true },
        number(row.count),
      );
    const findingRows = await db.query(
      `SELECT f.severity, f.disposition, f.unverified, r.owner_id = $2 AS mine, count(*) AS count
       FROM library_findings f JOIN library_reports r ON r.scope = f.scope AND r.id = f.report_id
       WHERE f.scope = $1 AND r.deleted_at IS NULL
       GROUP BY f.severity, f.disposition, f.unverified, r.owner_id = $2`,
      [scope, viewerId],
    );
    for (const row of findingRows.rows)
      model.addFindingFacet(
        result,
        {
          severity: row.severity,
          disposition: row.disposition,
          unverified: row.unverified === true,
          mine: row.mine === true,
        },
        number(row.count),
      );
    return result;
  }

  async function get(scope, id, viewerId) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id))) return null;
    const report = await db.query(
      `SELECT ${REPORT_COLUMNS}, r.summary, r.quality, r.conversion_note
       FROM library_reports r WHERE r.scope = $1 AND r.id = $2 AND r.deleted_at IS NULL`,
      [scope, id],
    );
    if (!report.rows.length) return null;
    const rows = await db.query(
      `SELECT position, finding_id, title, severity, confidence, disposition, unverified, rule, cwe,
         scanner, location, fingerprint, body, evidence, located
       FROM library_findings WHERE scope = $1 AND report_id = $2 ORDER BY position ASC`,
      [scope, id],
    );
    const markdown = await db.query(
      `SELECT content FROM library_artifacts WHERE scope = $1 AND report_id = $2 AND format = 'md'`,
      [scope, id],
    );
    return model.readerDto(
      recordOf(report.rows[0]),
      rows.rows.map(findingOf),
      markdown.rows[0]?.content ? Buffer.from(markdown.rows[0].content).toString('utf8') : '',
      viewerId,
    );
  }

  async function artifact(scope, id, format) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id)) || !model.FORMATS.includes(format)) return null;
    const result = await db.query(
      `SELECT a.content, r.title FROM library_artifacts a
       JOIN library_reports r ON r.scope = a.scope AND r.id = a.report_id
       WHERE a.scope = $1 AND a.report_id = $2 AND a.format = $3 AND r.deleted_at IS NULL`,
      [scope, id, format],
    );
    const row = result.rows[0];
    if (!row) return null;
    return {
      content: Buffer.from(row.content),
      contentType: model.CONTENT_TYPES[format],
      filename: model.downloadName(row.title, id, format),
    };
  }

  /** Whether a report exists (not deleted) in scope; lets the routes tell 404 from a missing format. */
  async function exists(scope, id) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id))) return false;
    const result = await db.query(
      'SELECT 1 FROM library_reports WHERE scope = $1 AND id = $2 AND deleted_at IS NULL',
      [scope, id],
    );
    return result.rows.length > 0;
  }

  /**
   * Tombstones a report (its findings, files, summary, quality notes and upload are deleted; the row
   * stays so the owner's worker never publishes it again). actor is { id, manageFindings }: the owner
   * or a manageFindings holder.
   */
  async function remove(scope, id, actor) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id))) return null;
    if (typeof actor?.id !== 'string' || !actor.id)
      throw new TypeError('A deleting member is required');
    return db.transaction(async client => {
      await lockScope(client, scope);
      const found = await client.query(
        'SELECT owner_id FROM library_reports WHERE scope = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE',
        [scope, id],
      );
      const row = found.rows[0];
      if (!row) return null;
      if (row.owner_id !== actor.id && actor.manageFindings !== true)
        throw Object.assign(
          new HttpError(
            "Only the report's owner or a member who can manage findings can delete it",
            403,
          ),
          { code: 'library_delete_forbidden' },
        );
      const at = now();
      await countFound(client, scope, await dropFindings(client, scope, id));
      await client.query('DELETE FROM library_artifacts WHERE scope = $1 AND report_id = $2', [
        scope,
        id,
      ]);
      await client.query(
        `UPDATE library_reports SET deleted_at = $3, deleted_by = $4, updated_at = $3, summary = '',
           finding_count = 0, severity_counts = '{}'::jsonb, upload = NULL, quality = '{}'::jsonb,
           conversion_note = '', local = NULL
         WHERE scope = $1 AND id = $2`,
        [scope, id, at, actor.id],
      );
      return { id, ownerId: row.owner_id, deletedAt: at, deletedBy: actor.id };
    });
  }

  return {
    kind: 'postgres',
    upsert,
    versions,
    list,
    findings,
    facets,
    get,
    artifact,
    exists,
    remove,
  };
}

module.exports = {
  createPgReportLibrary,
  DEFAULT_MAX_ARTIFACT_BYTES,
  USAGE_QUERY,
  // The row mappers, shared with the Supabase repository (shared-library/repository.cjs), whose
  // rows carry the same column names.
  recordOf,
  findingOf,
  foundCountOf,
};
