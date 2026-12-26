'use strict';

/**
 * The local report library: every report saved in this Workbench's store, across all workspaces, as
 * the Findings page and the Report library list them, and what the web gateway pulls from a profile
 * worker to publish a report to the company library (manifest, published report, artifact bytes).
 *
 * AVIT batch reviews (sessions whose provenance names an AVIT) are never listed or published: their
 * reports are deliberately kept only in ServiceNow. Neither are working copies of other members'
 * reports (working-copies.cjs). No answer carries a local path (repoPath, mdPath,
 * pdfPath, docxPath); a workspace is a display name only.
 *
 * The rules this library shares with the gateway's shared library (query filters, matching, order,
 * paging, facets, download names and the LibraryReport / LibraryFinding answers) all come from
 * lib/data/library-model.cjs: each saved report becomes the same library record the gateway stores
 * (shapePublishedReport, then libraryRecord with no owner: the local user's own), so the desktop
 * Workbench and the web portal answer alike.
 *
 * Organizations (report-writer.cjs says what a stamp is; a store without stamps, and every web
 * profile worker, answers as if there were none):
 * - A stamp is never part of an answer, a published report or its version.
 * - Every answer leaves stamped reports out, unless it is asked for one stamp: { stamp: { project,
 *   githubId, org } } keeps only the reports with exactly that one, and with waiting true only those
 *   not delivered yet. A stamp to ask for that is not valid is an error, never "every report", and a
 *   report whose own stamp this build cannot read is in no answer.
 * - report.delivered is the version of a stamped report that its organization's library holds, or
 *   'deleted' when it was deleted there (markDelivered()). Without it the report waits here.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const { HttpError } = require('./http.cjs');
const { UNAVAILABLE: PDF_UNAVAILABLE } = require('./report-document.cjs');
const { TOOLS: SCANNER_TOOLS } = require('./scanners.cjs');
const model = require('./data/library-model.cjs');
const { canonicalAgentId, fingerprintAgentId } = require('./agents.cjs');
const { stampFrom } = require('./report-writer.cjs');

/** Bump to make every worker publish its reports again (for example after a DTO change). */
const VERSION_SCHEMA = 1;
/** Manifest titles are short: 10,000 entries must stay well inside the gateway's manifest limit. */
const MANIFEST_TITLE = 120;
const NO_MARKDOWN =
  'The saved Markdown for this report is no longer on disk. Delete the report and run the review again.';
const NO_DOCX =
  'Word files exist only for reports saved before PDF export; download the PDF or Markdown instead.';
const NOT_DELETED =
  'The saved report could not be deleted. Check that the local report storage is writable.';

const text = value => (typeof value === 'string' ? value.trim() : '');
const clip = (value, length) => text(value).slice(0, length);

// ── From a saved report to its library record ────────────────────────────────

function sourceKindOf(report) {
  const kind = report.source?.kind;
  return model.SOURCE_KINDS.includes(kind) ? kind : 'other';
}

function sourceLabelOf(report, kind) {
  const source = report.source || {};
  if (kind === 'scan-import') return `${clip(source.scanner, 80) || 'Scan report'} import`;
  if (kind === 'scanner-review') {
    const tool = Object.hasOwn(SCANNER_TOOLS, source.tool) ? SCANNER_TOOLS[source.tool].label : '';
    return `${tool || 'Scanner'} review`;
  }
  const label = kind === 'mcp-client-review' ? `${report.label} (MCP client)` : report.label;
  return source.basedOn ? `${label} of ${reportNameOf(source.basedOn)}` : label;
}

/** The report another one was made from (working-copies.cjs), as a label names it. */
const reportNameOf = ({ owner, title }) =>
  `${owner ? `${clip(owner, 60)}'s report` : 'the report'} "${clip(title, 90) || 'Untitled'}"`;

const ABSOLUTE_PATH = /^(?:[\\/]|[A-Za-z]:[\\/]|~[\\/])/;

/** A display name for the session's workspace; never a local path. */
function workspaceName(session) {
  const lastSegment = value =>
    String(value || '')
      .split(/[\\/]+/)
      .filter(Boolean)
      .at(-1) || '';
  const repository = text(session?.provenance?.repository);
  if (repository)
    return (ABSOLUTE_PATH.test(repository) ? lastSegment(repository) : repository).slice(0, 200);
  const last = lastSegment(session?.repoPath);
  if (session?.isTempRepo && last === 'repo') return 'Cloned repository';
  return last.slice(0, 200) || 'Workspace';
}

/**
 * The scan-import job's ServiceNow upload as the library shows it (model.normalizeUpload), or null
 * when none ran. An upload in a state this Workbench does not know is shown as failed.
 */
function uploadOf(job) {
  const upload = job?.upload;
  if (upload && typeof upload === 'object')
    return model.normalizeUpload({
      ...upload,
      target: 'servicenow',
      state: model.UPLOAD_STATES.includes(upload.state) ? upload.state : 'failed',
    });
  // Jobs posted before uploads were tracked keep only the confirmed post's outcome.
  const posted = job?.servicenow;
  const actions = Array.isArray(posted?.actions)
    ? posted.actions.filter(action => text(action?.number))
    : [];
  if (!actions.length) return null;
  const records = actions.map(action => ({
    number: clip(action.number, 40),
    state: action.error ? 'failed' : 'succeeded',
    url: action.url,
    message: text(action.detail),
  }));
  const failed = records.filter(record => record.state === 'failed');
  const state = posted.ok && !failed.length ? 'succeeded' : 'failed';
  return model.normalizeUpload({
    state,
    records,
    message:
      state === 'succeeded'
        ? `Uploaded to ${records.map(record => record.number).join(', ')}.`
        : `Not uploaded to ${(failed.length ? failed : records).map(record => record.number).join(', ')}${failed[0]?.message ? `: ${failed[0].message}` : '.'}`,
    finishedAt: posted.postedAt,
  });
}

/** The display fields of the source object the reader uses (Tune source scanner); no paths. */
function publicSource(source) {
  if (!source || typeof source !== 'object') return null;
  const kept = { kind: sourceKindOf({ source }) };
  for (const key of ['tool', 'scanner', 'reference', 'importId'])
    if (text(source[key])) kept[key] = clip(source[key], 200);
  return kept;
}

/** Whether a session or report belongs to an AVIT batch review, whose reports stay in ServiceNow. */
function isAvit(session, report) {
  return Boolean(session?.provenance?.avit) || report?.source?.kind === 'avit-review';
}

/** A saved report's parsed findings, each with the location the library lists it at. */
function locatedFindings(report) {
  return (Array.isArray(report.findings) ? report.findings : []).map(finding => ({
    ...finding,
    location: model.findingLocation(finding),
  }));
}

/**
 * The PublishedReport fields of a saved report (without version): what the gateway receives, and what
 * the local record is shaped from. findings are the parsed findings with their location.
 */
function publishedFields(session, report, upload, findings) {
  const sourceKind = sourceKindOf(report);
  // A report saved under a retired agent id is published under the current one.
  const agentId = canonicalAgentId(report.agentId);
  return {
    id: report.id,
    agentId,
    label: report.label,
    title: text(report.title) || report.label,
    sourceKind,
    sourceLabel: sourceLabelOf(report, sourceKind),
    workspace: workspaceName(session),
    createdAt: report.timestamp,
    summary: typeof report.summary === 'string' ? report.summary : '',
    quality: report.quality,
    conversionNote: report.conversionNote || '',
    findings,
    local: { sessionId: report.sessionId, agentId, timestamp: report.timestamp },
    upload,
  };
}

/** The library record of a saved report: the gateway's record shape, with no owner. */
function recordOf(session, report, upload) {
  // Finding bodies are left out: no list, findings or facets answer carries them.
  const findings = locatedFindings(report).map(({ body: _body, ...finding }) => finding);
  return model.libraryRecord(
    model.shapePublishedReport(publishedFields(session, report, upload, findings)),
    { formats: { pdf: Boolean(report.pdfPath), docx: Boolean(report.docxPath) } },
  );
}

/**
 * The manifest version of a record: it changes when anything the library shows changes. The agent
 * id is hashed as its first retired id (fingerprintAgentId), so a report saved before an agent was
 * renamed keeps its version and the gateway does not publish it again over its stored row.
 */
function versionOf(record) {
  const { version: _version, ...shown } = record;
  shown.agentId = fingerprintAgentId(shown.agentId);
  if (shown.local)
    shown.local = { ...shown.local, agentId: fingerprintAgentId(shown.local.agentId) };
  return crypto
    .createHash('sha256')
    .update(JSON.stringify([VERSION_SCHEMA, shown]))
    .digest('hex')
    .slice(0, 24);
}

function fileInfo(file) {
  if (typeof file !== 'string' || !fs.existsSync(file)) return null;
  const content = fs.readFileSync(file);
  return {
    size: content.length,
    sha256: crypto.createHash('sha256').update(content).digest('hex'),
  };
}

const notFound = () => new HttpError(model.NOT_FOUND, 404);

// ── Organization stamps ──────────────────────────────────────────────────────

const hasStamp = report => report.organization !== undefined && report.organization !== null;

/** The { project, githubId, org } a caller asks for. A wrong one is the caller's mistake: it throws. */
function wantedStamp(value) {
  const wanted = stampFrom(value && { ...value, at: 0 });
  if (!wanted)
    throw new TypeError('The stamp must name a project, a GitHub number and an organization');
  return wanted;
}

const sameStamp = (stamp, other) =>
  stamp.githubId === other.githubId && stamp.project === other.project && stamp.org === other.org;

/** Which reports an answer is about (see the header). */
function keeps({ stamp, waiting = false } = {}) {
  if (stamp === undefined) return report => !hasStamp(report);
  const wanted = wantedStamp(stamp);
  return report => {
    const own = stampFrom(report.organization);
    return own !== null && sameStamp(own, wanted) && !(waiting && report.delivered);
  };
}

/** A report whose Markdown is gone cannot be published. */
const hasMarkdown = report => typeof report.mdPath === 'string' && fs.existsSync(report.mdPath);

/**
 * The library over this Workbench's store. store and reports are the Workbench's session store and
 * report writer; scanImports (optional) supplies each scan-import report's ServiceNow upload through
 * list(). Every report is the local user's own: owner null, mine true.
 */
function createLocalReportLibrary({ store, reports, scanImports = null }) {
  if (!store?.sessions || typeof reports?.find !== 'function')
    throw new TypeError('createLocalReportLibrary needs the Workbench store and report writer');

  /** reportId → upload, from the scan-import jobs (newest job first). */
  function uploads() {
    const byReport = new Map();
    for (const job of scanImports?.list() || []) {
      if (typeof job?.reportId === 'string' && !byReport.has(job.reportId))
        byReport.set(job.reportId, uploadOf(job));
    }
    return byReport;
  }

  /** Every listed report as { session, report }: no AVIT batch review, and no working copy. */
  function saved() {
    const listed = [];
    for (const session of store.sessions.values()) {
      if (isAvit(session)) continue;
      for (const report of session.reports || [])
        if (report?.id && !report.copyOf && !isAvit(session, report))
          listed.push({ session, report });
    }
    return listed;
  }

  /** The listed reports that keep answers true for, as { session, report, record }. */
  function entries(keep = () => true) {
    const uploadByReport = uploads();
    return saved()
      .filter(({ report }) => keep(report))
      .map(({ session, report }) => ({
        session,
        report,
        record: recordOf(session, report, uploadByReport.get(report.id) || null),
      }));
  }

  /** The saved report id, when keep answers true for it, else 404. */
  function locate(id, keep = () => true) {
    if (typeof id !== 'string' || !model.REPORT_ID.test(id)) throw notFound();
    const found = reports.find(id);
    if (!found || isAvit(found.session, found.report) || !keep(found.report)) throw notFound();
    return found;
  }

  function located(id, keep) {
    const { session, report } = locate(id, keep);
    return { session, report, record: recordOf(session, report, uploads().get(report.id) || null) };
  }

  /** The file behind one download format, or an HttpError that says why it is unavailable. */
  function artifact(id, format, keep) {
    model.formatOf(format);
    const { report, record } = located(id, keep);
    const file = { md: report.mdPath, pdf: report.pdfPath, docx: report.docxPath }[format];
    if (format === 'md' && (typeof file !== 'string' || !fs.existsSync(file)))
      throw new HttpError(NO_MARKDOWN, 404);
    if (typeof file !== 'string')
      throw new HttpError(
        format === 'pdf' ? report.conversionNote || PDF_UNAVAILABLE : NO_DOCX,
        404,
      );
    if (!fs.existsSync(file))
      throw new HttpError(
        `The saved ${format === 'pdf' ? 'PDF' : 'Word file'} for this report is no longer on disk. Download the Markdown instead, or delete the report and run the review again.`,
        404,
      );
    return {
      path: file,
      contentType: model.CONTENT_TYPES[format],
      filename: model.downloadName(record.title, record.id, format),
    };
  }

  return {
    /**
     * GET /api/library/reports: { reports: LibraryReport[], total, offset, limit, unpublished }.
     * unpublished is always empty here: every saved report is in the local library.
     * which, here and below, is { stamp, waiting } as the header says.
     */
    list(query, which) {
      const filters = model.parseReportFilters(query);
      const matching = entries(keeps(which))
        .map(entry => entry.record)
        .filter(record => model.reportMatches(record, filters, null))
        .sort(model.compareReports);
      const { items, ...rest } = model.page(matching, filters);
      return {
        reports: items.map(record => model.reportDto(record, null)),
        ...rest,
        unpublished: [],
      };
    },

    /** GET /api/library/findings: { findings: LibraryFinding[], total, offset, limit }. */
    findings(query, which) {
      const filters = model.parseFindingFilters(query);
      const matching = [];
      const records = entries(keeps(which)).map(entry => entry.record);
      const foundCount = model.foundCounts(records);
      for (const record of records)
        for (const finding of record.findings)
          if (model.findingMatches(finding, record, filters, null))
            matching.push({ finding, record });
      matching.sort(model.compareFindings);
      const { items, ...rest } = model.page(matching, filters);
      return {
        findings: items.map(({ finding, record }) =>
          model.findingDto(finding, record, null, foundCount(finding, record)),
        ),
        ...rest,
      };
    },

    /** GET /api/library/facets. It takes no filters. */
    facets(which) {
      return model.facetsOf(
        entries(keeps(which)).map(entry => entry.record),
        null,
      );
    },

    /**
     * GET /api/library/reports/:id: the reader payload. It carries the fields the report reader reads
     * from GET /api/report/:sid/:agent/:ts/json (markdown, summary, findings with bodies, noMaterial,
     * quality issues, source, timestamp, hasPdf, hasDocx, conversionNote) plus the LibraryReport fields.
     */
    get(id, which) {
      const { report, record } = located(id, keeps(which));
      let parsed;
      try {
        parsed = reports.read(report);
      } catch {
        throw new HttpError(NO_MARKDOWN, 404);
      }
      const dto = model.reportDto(record, null);
      const quality = report.quality || parsed.quality;
      return {
        markdown: parsed.markdown,
        source: publicSource(report.source),
        timestamp: report.timestamp,
        hasPdf: dto.formats.pdf,
        hasDocx: dto.formats.docx,
        conversionNote: report.conversionNote || null,
        ...dto,
        summary: report.summary ?? parsed.summary,
        findings: Array.isArray(report.findings)
          ? locatedFindings(report)
          : locatedFindings({ findings: parsed.findings }),
        // As the reader JSON has it (report-writer.cjs): null for a report saved before the flag.
        noMaterial: typeof report.noMaterial === 'boolean' ? report.noMaterial : null,
        quality: { ...quality, issueCount: dto.quality.issueCount },
      };
    },

    /** The file for GET /api/library/reports/:id/:format: { path, contentType, filename }. */
    file: (id, format, which) => artifact(id, format, keeps(which)),

    /** DELETE /api/library/reports/:id: removes the report and its files from this Workbench. */
    remove(id, which) {
      const { report } = locate(id, keeps(which));
      let removed;
      try {
        removed = reports.remove(report);
      } catch {
        throw new HttpError(NOT_DELETED, 500);
      }
      if (!removed) throw notFound();
      return { ok: true };
    },

    /**
     * GET /internal/library/manifest: { reports: [{ id, version, title }] } for every report the
     * gateway can publish (title, at most 120 characters, names a report the gateway cannot publish
     * to its owner). A report whose Markdown is gone is left out: it cannot be published.
     * since (epoch ms, for the team's shared library: lib/shared-library/publisher.cjs) keeps only
     * reports created at or after it; without it every report is listed. also (a Set of ids) keeps
     * those reports too, whenever they were created: the ones created earlier that the team library
     * already holds for the member, so that their later versions are published as well.
     * stamp lists that organization's reports only, whatever also says; without it no stamped report
     * is listed.
     */
    manifest({ since = null, also = null, stamp } = {}) {
      const from = Number.isFinite(since) ? since : null;
      const kept = keeps({ stamp });
      return {
        reports: entries(report => kept(report) && hasMarkdown(report))
          .filter(
            ({ record }) =>
              from === null || record.createdAt >= from || Boolean(also?.has(record.id)),
          )
          .map(({ record }) => ({
            id: record.id,
            version: versionOf(record),
            title: model.line(record.title, MANIFEST_TITLE),
          })),
      };
    },

    /**
     * How many reports manifest() lists that were created before until (epoch ms), counted without
     * their versions: the reports a team library member saved before choosing to share only new ones.
     * except (a Set of ids) leaves out the reports the team library already holds for the member.
     * Reports made for an organization are never counted, as manifest() without a stamp never lists
     * them.
     */
    countBefore(until, { except = null } = {}) {
      if (!Number.isFinite(until)) return 0;
      return entries(report => !hasStamp(report) && hasMarkdown(report)).filter(
        ({ record }) => record.createdAt < until && !except?.has(record.id),
      ).length;
    },

    /**
     * The stamp { project, githubId, org, at } of report id, or null: no such report here, an AVIT
     * batch review, no stamp, or one this build cannot read.
     */
    stampOf(id) {
      try {
        return stampFrom(locate(id).report.organization);
      } catch {
        return null;
      }
    },

    /**
     * A person's reports that wait here, by organization: Map<org, [id]>, those with a stamp of this
     * project and GitHub number that no library is known to hold.
     */
    waiting({ project, githubId }) {
      const found = new Map();
      for (const { report } of saved()) {
        const stamp = stampFrom(report.organization);
        if (!stamp || stamp.project !== project || stamp.githubId !== githubId) continue;
        if (report.delivered || !hasMarkdown(report)) continue;
        if (!found.has(stamp.org)) found.set(stamp.org, []);
        found.get(stamp.org).push(report.id);
      }
      return found;
    },

    /** Whether a report for stamp waits here, or has changed since it was delivered. */
    hasUndelivered(stamp) {
      const kept = keeps({ stamp });
      return entries(
        report => kept(report) && report.delivered !== 'deleted' && hasMarkdown(report),
      ).some(({ report, record }) => !report.delivered || report.delivered !== versionOf(record));
    },

    /**
     * Keeps what the library of stamp's organization holds: known maps a report's id to its version
     * there, or to 'deleted'. The store is saved when that is news, which is not kept when the history has
     * no room for it.
     */
    markDelivered(stamp, known) {
      const kept = keeps({ stamp });
      const news = [];
      for (const { report } of saved()) {
        const version = kept(report) ? known.get(report.id) : undefined;
        if (!version || report.delivered === version) continue;
        news.push([report, report.delivered]);
        report.delivered = version;
      }
      if (news.length)
        store.save(() => {
          for (const [report, before] of news) report.delivered = before;
        });
    },

    /**
     * GET /internal/library/report/:id: { report: PublishedReport, artifacts: { md, pdf, docx } }, each
     * artifact { size, sha256 } or null. The gateway fetches the bytes through bytes().
     */
    published(id) {
      const { session, report, record } = located(id);
      const md = fileInfo(report.mdPath);
      if (!md) throw new HttpError(NO_MARKDOWN, 404);
      const fields = publishedFields(session, report, record.upload, locatedFindings(report));
      // A report saved before summaries were stored still shows the summary its Markdown has.
      if (typeof report.summary !== 'string') {
        try {
          fields.summary = reports.read(report).summary;
        } catch {
          throw new HttpError(NO_MARKDOWN, 404);
        }
      }
      return {
        report: {
          ...fields,
          title: record.title,
          quality: record.quality,
          version: versionOf(record),
        },
        artifacts: {
          md,
          pdf: record.formats.pdf ? fileInfo(report.pdfPath) : null,
          docx: record.formats.docx ? fileInfo(report.docxPath) : null,
        },
      };
    },

    /** The file behind GET /internal/library/report/:id/:format: as file(), whatever the stamp. */
    bytes: (id, format) => artifact(id, format),

    /**
     * Whether this Workbench still holds report id (an AVIT batch review is not held), without
     * reading its Markdown: the team library's switch asks before it links a report to this computer.
     */
    holds(id, which) {
      try {
        locate(id, keeps(which));
        return true;
      } catch {
        return false;
      }
    },
  };
}

module.exports = {
  isAvit,
  createLocalReportLibrary,
  workspaceName,
  uploadOf,
  versionOf,
};
