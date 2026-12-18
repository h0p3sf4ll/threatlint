'use strict';

/**
 * The shared report library in a Supabase project, as a report library repository: the contract
 * gateway/library-sync.cjs publishes through (upsert, versions, exists, with the LibraryRejection
 * conventions it relies on) plus the reads of /api/library/* (list, findings, facets, get, artifact,
 * remove) and the object sweep.
 *
 * - The only scope is org:org_shared: one library per project. Ownership is the signed-in member's
 *   user id; the project's security definer functions check it (deploy/supabase/migrations).
 * - A report's files are Storage objects <owner uid>/<report id>/<version>/report.<md|pdf|docx>. A
 *   publish uploads them first (never over an existing file), then threatlint_publish_report records
 *   the version (and checks the files are there and the quotas). On a project with migration 0002,
 *   files are never deleted: those no live version uses are moved into the bucket's archive
 *   (threatlint_archive_plan, then Storage's move), where no member reaches them. A file a
 *   publication counted that is no longer current (a deleted report's, a replaced version's: 'hidden')
 *   is archived at once; a file of a live report's version that is not current, written after the
 *   current publication, is 'waiting' (another computer may be about to publish it) and stays; any
 *   other file no publication counted (a refused or in-flight upload, an upload under a deleted
 *   report, an earlier version's file uploaded again: 'unpublished') is archived an hour after its
 *   upload, while the member's archive of such files is under its cap. A project with only 0001
 *   removes them as it always did (threatlint_stale_objects for the sweep).
 * - The reads that 0001 made through the tables (exists, artifact) are threatlint_report_exists and
 *   threatlint_report_file; a project with only 0001 answers PGRST202, and the table is read instead.
 * - Every row another member wrote is shaped by the library-model normalizers before it is answered:
 *   text is bounded, upload links are https only, quality and evidence are typed. A report keeps its
 *   local reference only for the installation (origin) and member that published it.
 * - The answers are built with the model's reportDto, findingDto and readerDto, so the JSON is the
 *   gateway's.
 *
 * Errors: a refusal of the data (library_quota_exceeded with .quota, library_owner_conflict, …) is a
 * LibraryRejection whose message starts with "Not published:" once; a 403 re-reads membership (not
 * a member: the pass ends as unavailable). An upload a member is refused (Storage AccessDenied) is
 * library_owner_conflict only when another member's report holds the id; otherwise it is the
 * owner's storage cap (library_quota_exceeded, quota 'storage'), retried after the quota wait. A
 * token refusal is refreshed once and retried (session.withToken); anything else, unavailable or
 * rate_limited included, is thrown as it is.
 *
 * A failure that belongs to one report and not to the library is thrown with perReport = true, so
 * library-sync counts it against that report (with back-off) and goes on with the next one: a
 * timeout or 5xx of this report's own upload or publish call, a statement timeout of its publish
 * (57014: the database did not finish storing it in time) and an unexpected publish answer. Never
 * per report: a network error, a token refresh, a lost membership, and 55P03 (a lock wait outlasted
 * lock_timeout: another publish of the same member, or of the same id, held the lock), which ends
 * the pass so the next pass tries every report again.
 */
const { HttpError } = require('../http.cjs');
const model = require('../data/library-model.cjs');
const { recordOf, findingOf } = require('../data/report-library-pg.cjs');
const { SupabaseError, missingFunction } = require('./client.cjs');

const SCOPE = 'org:org_shared';
const DEFAULT_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024;
const QUOTA_CODE = 'library_quota_exceeded';
const VERSION = /^[0-9a-f]{24}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** What each file is uploaded as: the types the bucket allows. */
const UPLOAD_TYPES = Object.freeze({
  md: 'text/markdown',
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
});
const STALE_BATCH = 1000;
const ARCHIVE_BATCH = 1000;
/**
 * How long after its plan an archive batch still moves files: the project refuses a move whose plan
 * is older than 15 minutes, so the rest is left to the next plan.
 */
const ARCHIVE_PLAN_MS = 14 * 60 * 1000;
/** What since0002's fallback answers when a caller only needs to know the function is missing. */
const MISSING = Symbol('missing function');
/** A live object name of a member's folder, as threatlint_stale_objects and the plan list them. */
const LIVE_NAME =
  /^[0-9a-f-]{36}\/[A-Za-z0-9][A-Za-z0-9_-]{0,127}\/[0-9a-f]{24}\/report\.(?:md|pdf|docx)$/;
/** SQLSTATEs of a call the database cancelled (statement or lock timeout): nothing was recorded. */
const CANCELLED = new Set(['57014', '55P03']);

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const wholeNumber = (value, max) => {
  const number = Number(value);
  return Number.isFinite(number) ? Math.min(max, Math.max(0, Math.trunc(number))) : 0;
};

/** The object name of one file of a report version. */
function objectName(ownerId, id, version, format) {
  return `${ownerId}/${id}/${version}/report.${format}`;
}

/** The three object names of a report version (Storage ignores names that do not exist). */
function versionNames(ownerId, id, version) {
  return model.FORMATS.map(format => objectName(ownerId, id, version, format));
}

/** The LibraryRejection of a refusal of this report's data, or null for any other error. */
function rejectionOf(error) {
  if (!(error instanceof SupabaseError) || error.kind !== 'refused') return null;
  const [code, quota = ''] = String(error.code || '').split(':');
  // The migration's quota texts already start with "Not published:"; it is said once.
  const said = `Not published: ${String(error.message || '').replace(/^Not published:\s*/i, '')}`;
  if (code === QUOTA_CODE)
    return Object.assign(new model.LibraryRejection(said, QUOTA_CODE), { quota });
  if (code === 'EntityTooLarge')
    return new model.LibraryRejection(
      'Not published: a file of the report is larger than the shared library accepts. It stays in your own Workbench.',
      'library_artifact_too_large',
    );
  if (code === 'InvalidMimeType' || code === 'InvalidKey')
    return new model.LibraryRejection(
      `Not published: the shared library refused a file of the report (${code}).`,
      'library_artifact_refused',
    );
  if (/^2[23][0-9A-Z]{3}$/.test(code)) return model.dataRejection({ code });
  if (/^library_[a-z_]{1,60}$/.test(code)) return new model.LibraryRejection(said, code);
  return new model.LibraryRejection(
    `Not published: the shared library refused the report (${code || 'refused'}).`,
    'library_report_invalid',
  );
}

/**
 * error, marked perReport when it is this report's own failure (see the header): a timeout or 5xx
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
 * The Supabase report library. client is createSupabaseClient's, session createSharedSession's (the
 * token, the member, this installation's origin); maxArtifactBytes bounds each file, as the gateway's.
 */
function createSupabaseRepository({
  client,
  session,
  maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES,
  log = message => console.error(message),
} = {}) {
  if (typeof client?.rpc !== 'function' || typeof client.upload !== 'function')
    throw new TypeError('The Supabase report library needs a Supabase client');
  if (typeof session?.withToken !== 'function' || typeof session.member !== 'function')
    throw new TypeError('The Supabase report library needs the member session');

  function checkScope(scope) {
    model.assertScope(scope);
    if (scope !== SCOPE) throw new TypeError(`The Supabase report library holds only ${SCOPE}`);
  }

  /** The signed-in member's user id, or the pass ends (signed out meanwhile). */
  function memberId() {
    const id = session.member()?.id;
    if (typeof id !== 'string' || !UUID.test(id))
      throw new SupabaseError('unavailable', 'signed_out', 'Not signed in to the shared library');
    return id.toLowerCase();
  }

  const rpc = (name, args) => session.withToken(token => client.rpc(name, args, { token }));
  const rest = (path, options) =>
    session.withToken(token => client.rest(path, { ...options, token }));

  /**
   * Whether the project has applied only migration 0001: null until a 0002 function answers, true
   * after its first PGRST202, false after its first answer. Logged once when it is true.
   */
  let legacy = null,
    toldLegacy = false;

  function legacyProject() {
    legacy = true;
    if (toldLegacy) return;
    toldLegacy = true;
    log(
      'Shared library: this library has not applied migration 0002, so its files are removed as before.',
    );
  }

  /** A 0002 function's answer, or fallback()'s on a project with only 0001 (PGRST202). */
  async function since0002(name, args, fallback) {
    let answer;
    try {
      answer = await rpc(name, args);
    } catch (error) {
      if (!missingFunction(error)) throw error;
      legacyProject();
      return fallback();
    }
    legacy = false;
    return answer;
  }

  /**
   * Removes object names on a project with only migration 0001, best effort (logged); tries once more
   * after a failure. Nothing else in this file deletes a file.
   */
  async function legacyRemove(names, why) {
    if (!names.length) return true;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await session.withToken(token => client.removeObjects(names, { token }));
        return true;
      } catch (error) {
        if (attempt === 1)
          log(
            `Shared library: ${names.length} file(s) of ${why} could not be removed yet (${error?.code || error?.kind || 'error'}); a later sweep removes them.`,
          );
      }
    }
    return false;
  }

  /**
   * Moves the member's files no live version uses into the archive (threatlint_archive_plan, then one
   * Storage move each, in sequence). A file already moved (NoSuchKey), an archive name already taken
   * (Duplicate) or a move the project refuses (AccessDenied: the file became current after the plan,
   * or the unpublished archive is full) is skipped; any other failure stops it, as it would fail every
   * move. Moves stop ARCHIVE_PLAN_MS after the plan, before the project refuses them as too old.
   * Resolves how many were moved, or null on a project with only migration 0001.
   */
  async function archive() {
    const uid = memberId();
    const planned = Date.now();
    const plan = await since0002(
      'threatlint_archive_plan',
      { p_limit: ARCHIVE_BATCH },
      () => MISSING,
    );
    if (plan === MISSING) return null;
    const moves = (Array.isArray(plan) ? plan : []).filter(move => {
      const from = move?.from;
      const to = move?.to;
      return (
        typeof from === 'string' &&
        typeof to === 'string' &&
        from.startsWith(`${uid}/`) &&
        LIVE_NAME.test(from) &&
        /^archive\/[0-9]{1,18}\//.test(to) &&
        to.slice(to.indexOf('/', 'archive/'.length) + 1) === from
      );
    });
    let moved = 0;
    for (const { from, to } of moves) {
      if (Date.now() - planned >= ARCHIVE_PLAN_MS) break;
      try {
        await session.withToken(token => client.moveObject(from, to, { token }));
        moved++;
      } catch (error) {
        const skipped =
          error instanceof SupabaseError &&
          (error.code === 'NoSuchKey' || error.code === 'Duplicate' || error.kind === 'forbidden');
        if (!skipped) throw error;
      }
    }
    return moved;
  }

  /**
   * Files of why that no live version uses any more: the archive takes every such file of the member
   * on a project with migration 0002, and names are removed on a project with only 0001. Best effort:
   * a failure is logged, and a later sweep finishes the job.
   */
  async function tidy(names, why) {
    try {
      if (legacy !== true && (await archive()) !== null) return;
      await legacyRemove(names, why);
    } catch (error) {
      log(
        `Shared library: the files of ${why} are not archived yet (${error?.code || error?.kind || 'error'}); a later sweep archives them.`,
      );
    }
  }

  /**
   * A 403 from the project: either the member was removed from the library (the pass ends, as
   * unavailable) or the report belongs to someone else. An upload's 403 (Storage's may_upload) is
   * also the member's storage cap: the owner of the id is read (members see every live report) and
   * only another member's row makes it library_owner_conflict.
   */
  async function forbidden(uid, id, upload) {
    const member = await session.checkMembership();
    if (!member)
      throw new SupabaseError(
        'unavailable',
        'not_member',
        'You are no longer a member of the shared library',
      );
    const conflict = () =>
      new model.LibraryRejection(
        'Not published: another member already published a report with this id',
        'library_owner_conflict',
      );
    if (!upload) return conflict();
    // Another member's deleted report is hidden from reads, yet Storage refuses its id too.
    if ((await rpc('threatlint_id_taken', { p_id: id })) === true) return conflict();
    return Object.assign(
      new model.LibraryRejection(
        'Not published: the shared library’s storage refused its files. Your files there are probably at its limit (6,100 files or about 2.1 GiB, counting older files a later sync moves away). Delete reports you no longer need; the library tries again later.',
        QUOTA_CODE,
      ),
      { quota: 'storage' },
    );
  }

  /** The library's error for a failed publish step: a LibraryRejection, or the error itself. */
  async function publishFailure(error, uid, id, upload) {
    if (error?.rejected) return error;
    const rejection = rejectionOf(error);
    if (rejection) return rejection;
    if (error instanceof SupabaseError && error.kind === 'forbidden')
      return forbidden(uid, id, upload);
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

  /** The p_report of threatlint_publish_report: recordOf's column names plus version, origin, formats. */
  function reportArgument(published, files) {
    return {
      id: published.id,
      version: published.version,
      origin: session.origin(),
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

  async function upsert(scope, owner, report, artifacts) {
    checkScope(scope);
    const uid = memberId();
    if (typeof owner?.id !== 'string' || owner.id.toLowerCase() !== uid)
      throw new TypeError('A report is published only by the signed-in member');
    const published = model.normalizePublishedReport(report);
    const files = model.normalizeArtifacts(artifacts, maxArtifactBytes);
    if (!VERSION.test(published.version))
      throw new model.LibraryRejection(
        'Not published: the report version is not one the shared library accepts',
        'library_report_invalid',
      );
    const uploaded = [];
    let answer,
      called = false,
      duplicate = false;
    // Only this report's own calls are marked perReport, inside withToken: a failed token refresh
    // is the session's, not the report's.
    const own = error => {
      throw perReport(error);
    };
    async function send() {
      called = false;
      for (const format of model.FORMATS) {
        if (!files[format]) continue;
        const name = objectName(uid, published.id, published.version, format);
        // A Duplicate is this version's file already there (an earlier attempt, another computer):
        // a version name always holds the same content.
        await session.withToken(token =>
          client
            .upload(name, files[format], { token, contentType: UPLOAD_TYPES[format] })
            .catch(error => {
              if (!(error instanceof SupabaseError && error.code === 'Duplicate')) own(error);
              duplicate = true;
            }),
        );
        if (!uploaded.includes(name)) uploaded.push(name);
      }
      called = true;
      answer = objectOf(
        await session.withToken(token =>
          client
            .rpc(
              'threatlint_publish_report',
              { p_report: reportArgument(published, files), p_findings: published.findings },
              { token },
            )
            .catch(own),
        ),
      );
    }
    try {
      try {
        await send();
      } catch (error) {
        // A file answered Duplicate keeps its old write time, so an archive move (another
        // computer's sweep, or a deletion's tidy here) may take it before the publish reads it.
        // Uploaded again it is a new file, so the version is sent once more.
        if (
          !duplicate ||
          !(error instanceof SupabaseError) ||
          error.kind !== 'refused' ||
          String(error.code || '').split(':')[0] !== 'library_artifact_missing'
        )
          throw error;
        duplicate = false;
        await send();
      }
    } catch (error) {
      const failure = await publishFailure(error, uid, published.id, !called);
      // Before the call, or after a definite refusal, nothing was recorded: a 0001 project removes
      // the uploads, and a 0002 project keeps them until the plan archives them an hour later (a
      // project not known yet is asked by tidy). After an unclear failure (a timeout once the call
      // was sent) they may be the published version's files, so the sweep decides.
      if (legacy !== false && (!called || definite(error) || definite(failure)))
        await tidy(uploaded, `report ${published.id}`);
      throw failure;
    }
    const status = ['published', 'unchanged', 'deleted'].includes(answer.status)
      ? answer.status
      : null;
    if (!status)
      throw Object.assign(
        new SupabaseError(
          'unavailable',
          'bad_answer',
          'The shared library answered a publish with something unexpected',
        ),
        { perReport: true },
      );
    if (status === 'deleted') await tidy(uploaded, `deleted report ${published.id}`);
    const previous = typeof answer.previous_version === 'string' ? answer.previous_version : '';
    if (status === 'published' && VERSION.test(previous) && previous !== published.version)
      await tidy(
        versionNames(uid, published.id, previous),
        `the replaced version of report ${published.id}`,
      );
    return { status, id: published.id };
  }

  async function versions(scope, ownerId) {
    checkScope(scope);
    const uid = memberId();
    if (typeof ownerId !== 'string' || ownerId.toLowerCase() !== uid)
      throw new TypeError('Only the versions of the signed-in member are held here');
    const answer = objectOf(await rpc('threatlint_my_versions', {}));
    const held = new Map();
    for (const [id, version] of Object.entries(answer))
      if (model.REPORT_ID.test(id) && typeof version === 'string') held.set(id, version);
    return held;
  }

  async function exists(scope, id) {
    checkScope(scope);
    if (!model.REPORT_ID.test(String(id))) return false;
    const answer = await since0002('threatlint_report_exists', { p_id: id }, async () => {
      const { json } = await rest('/threatlint_reports', {
        query: { select: 'id', id: `eq.${id}`, deleted_at: 'is.null', limit: 1 },
      });
      return Array.isArray(json) && json.some(row => row?.id === id);
    });
    return answer === true;
  }

  /**
   * The model record of a row another member may have written, shaped as the gateway shapes a
   * worker's report: bounded text, https upload links, typed quality, the local reference only for
   * the viewer's own installation. null for a row without a valid id.
   */
  function recordFrom(row, viewer) {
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
    const ownerId =
      typeof row.owner_id === 'string' && UUID.test(row.owner_id)
        ? row.owner_id.toLowerCase()
        : 'unknown';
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

  /** A finding row (findingOf's columns) shaped like a worker's finding, or null. */
  function findingFrom(row) {
    const raw = findingOf(row);
    const [shaped] = model.shapePublishedReport({ id: 'finding', findings: [raw] }).findings;
    return shaped
      ? { ...shaped, position: wholeNumber(raw.position, model.LIMITS.findings) }
      : null;
  }

  function viewerOf(viewer) {
    if (typeof viewer?.id !== 'string' || !viewer.id)
      throw new TypeError('A shared library viewer is required');
    return {
      id: viewer.id.toLowerCase(),
      origin: typeof viewer.origin === 'string' ? viewer.origin.toLowerCase() : '',
    };
  }

  function pageOf(answer) {
    const body = objectOf(answer);
    return {
      items: Array.isArray(body.items) ? body.items : [],
      total: wholeNumber(body.total, Number.MAX_SAFE_INTEGER),
    };
  }

  /** { reports: LibraryReport[], total, offset, limit }: the PG library's list answer. */
  async function list(viewer, filters) {
    const who = viewerOf(viewer);
    const { items, total } = pageOf(
      await rpc('threatlint_list_reports', {
        p: {
          q: filters.q,
          source: filters.source,
          agent: filters.agent,
          mine: filters.mine,
          limit: filters.limit,
          offset: filters.offset,
        },
      }),
    );
    return {
      reports: items
        .map(row => recordFrom(row, who))
        .filter(Boolean)
        .map(record => model.reportDto(record, who.id)),
      total,
      offset: filters.offset,
      limit: filters.limit,
    };
  }

  /** { findings: LibraryFinding[], total, offset, limit }: the PG library's findings answer. */
  async function findings(viewer, filters) {
    const who = viewerOf(viewer);
    const { items, total } = pageOf(
      await rpc('threatlint_list_findings', {
        p: {
          q: filters.q,
          severity: filters.severity,
          disposition: filters.disposition,
          source: filters.source,
          report: filters.report,
          mine: filters.mine,
          limit: filters.limit,
          offset: filters.offset,
        },
      }),
    );
    const answers = [];
    for (const row of items) {
      const record = recordFrom(
        {
          ...row,
          id: row?.report_id,
          title: row?.report_title,
          quality: { status: 'unknown', issues: [] },
        },
        who,
      );
      const finding = record && findingFrom(row);
      if (finding) answers.push(model.findingDto(finding, record, who.id));
    }
    return { findings: answers, total, offset: filters.offset, limit: filters.limit };
  }

  /** The facets answer, folded from threatlint_facets' grouped counts. */
  async function facets(viewer) {
    viewerOf(viewer);
    const answer = objectOf(await rpc('threatlint_facets', {}));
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

  /** The bytes of one file of a live report row, or null when Storage no longer has it. */
  async function file(row, format) {
    const ownerId = String(row.owner_id || '');
    if (!UUID.test(ownerId) || !VERSION.test(String(row.version || ''))) return null;
    try {
      return await session.withToken(token =>
        client.download(objectName(ownerId.toLowerCase(), row.id, row.version, format), {
          token,
        }),
      );
    } catch (error) {
      if (error instanceof SupabaseError && error.kind === 'not_found') return null;
      throw error;
    }
  }

  /** The reader payload of report id (its Markdown downloaded from Storage), or null. */
  async function get(viewer, id) {
    const who = viewerOf(viewer);
    if (!model.REPORT_ID.test(String(id))) return null;
    const answer = await rpc('threatlint_get_report', { p_id: id });
    const row = objectOf(objectOf(answer).report);
    if (row.id !== id) return null;
    const record = recordFrom(row, who);
    if (!record) return null;
    const rows = Array.isArray(answer.findings) ? answer.findings : [];
    const shaped = rows
      .slice(0, model.LIMITS.findings)
      .map(findingFrom)
      .filter(Boolean)
      .sort((a, b) => a.position - b.position);
    const markdown = await file(row, 'md');
    if (!markdown) log(`Shared library: the Markdown file of report ${id} is missing.`);
    return model.readerDto(record, shaped, markdown ? markdown.toString('utf8') : '', who.id);
  }

  /** { content, contentType, filename } of a download, or null when the report has no such file. */
  async function artifact(viewer, id, format) {
    viewerOf(viewer);
    if (!model.REPORT_ID.test(String(id)) || !model.FORMATS.includes(format)) return null;
    const row = objectOf(
      await since0002('threatlint_report_file', { p_id: id }, async () => {
        const { json } = await rest('/threatlint_reports', {
          query: {
            select: 'id,owner_id,version,title,has_pdf,has_docx',
            id: `eq.${id}`,
            deleted_at: 'is.null',
            limit: 1,
          },
        });
        return Array.isArray(json) ? json[0] : null;
      }),
    );
    if (row.id !== id) return null;
    if ((format === 'pdf' && row.has_pdf !== true) || (format === 'docx' && row.has_docx !== true))
      return null;
    const content = await file(row, format);
    if (!content)
      throw Object.assign(
        new HttpError('The report file is no longer available in the shared library', 404),
        { code: 'library_file_missing' },
      );
    return {
      content,
      contentType: model.CONTENT_TYPES[format],
      filename: model.downloadName(model.line(row.title, model.LIMITS.text), id, format),
    };
  }

  /**
   * Tombstones the viewer's own report and moves its files into the archive (removes them on a 0001
   * project; best effort, the sweep finishes the job). null when the library holds no such live
   * report; another member's: 403 library_delete_forbidden.
   */
  async function remove(viewer, id) {
    const who = viewerOf(viewer);
    if (!model.REPORT_ID.test(String(id))) return null;
    let answer;
    try {
      answer = await rpc('threatlint_delete_report', { p_id: id });
    } catch (error) {
      if (
        error instanceof SupabaseError &&
        error.kind === 'refused' &&
        error.code === 'library_delete_forbidden'
      )
        throw Object.assign(new HttpError(error.message, 403), {
          code: 'library_delete_forbidden',
        });
      throw error;
    }
    const removed = objectOf(answer);
    if (removed.id !== id) return null;
    if (VERSION.test(String(removed.version || '')))
      await tidy(versionNames(who.id, id, removed.version), `deleted report ${id}`);
    return { id, ownerId: who.id };
  }

  /**
   * Moves the member's files no live version uses into the archive; resolves how many were moved. On
   * a project with only migration 0001 it removes the stale objects (threatlint_stale_objects)
   * instead, and resolves how many were removed. legacy() tells which it did.
   */
  async function sweep() {
    const uid = memberId();
    const moved = await archive();
    if (moved !== null) return moved;
    const answer = await rpc('threatlint_stale_objects', { p_limit: STALE_BATCH });
    const names = (Array.isArray(answer) ? answer : []).filter(
      name => typeof name === 'string' && name.startsWith(`${uid}/`) && LIVE_NAME.test(name),
    );
    if (!names.length) return 0;
    return (await legacyRemove(names, 'the stale files')) ? names.length : 0;
  }

  return {
    kind: 'supabase',
    upsert,
    versions,
    exists,
    list,
    findings,
    facets,
    get,
    artifact,
    remove,
    sweep,
    /** Whether the project is known to have applied only migration 0001 (its files are removed). */
    legacy: () => legacy === true,
  };
}

module.exports = { createSupabaseRepository, SCOPE, objectName };
