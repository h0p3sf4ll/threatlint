'use strict';

/**
 * Persists agent output as Markdown and a readable PDF inside the workbench store.
 *
 * Organizations (lib/shared-library, a 0004 project only). Work belongs to the organization that is
 * open when it starts, and so does its report. Whoever starts work (a review run, a scanner batch, an
 * import, an MCP save) calls startWork() before it waits for anything, keeps the answer, and passes it
 * to save() as context. save() writes it into the report as its stamp, report.organization =
 * { project, githubId, org, at }: the project's host, the person's GitHub number, the organization and
 * when it was written. A switch, a sign-out or another person signing in meanwhile changes nothing.
 * Work that a page starts names the organization the page shows, and is refused (409
 * organization_changed) when another one is open: the page told the person where the results go.
 *
 * A report without a stamp is the person's own work and is never delivered to an organization. That
 * is also what a save without a context makes: it never falls back to the organization open at that
 * moment. Nothing here changes or removes a stamp, and metadata() leaves it out, so no page sees it.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { AGENTS, DATA_DIR, canonicalAgentId, isKnownAgentId } = require('./agents.cjs');
const { parseReport } = require('./reports.cjs');
const { normalizeReviewMarkdown } = require('./finding-disposition.cjs');
const { sameScope } = require('./work-scope.cjs');

const execFileAsync = promisify(execFile);
const CONVERSION_TIMEOUT_MS = 60_000;
const { UNAVAILABLE: PDF_UNAVAILABLE } = require('./report-document.cjs');

/**
 * The bundled converter needs only the Python standard library. It inherits the Workbench's
 * working folder, which an empty or relative PYTHONPATH entry would put ahead of the standard
 * library, so only the absolute entries are passed on.
 */
async function convertMarkdownToPdf(mdPath, pdfPath) {
  const launcher = require('./python-cli.cjs');
  await execFileAsync(
    launcher.python(),
    [path.join(DATA_DIR, 'scripts/md_to_pdf.py'), mdPath, pdfPath],
    {
      timeout: CONVERSION_TIMEOUT_MS,
      windowsHide: true,
      env: { ...process.env, PYTHONPATH: launcher.absolutePythonPath(process.env.PYTHONPATH) },
    },
  );
}

/** A project's host, a GitHub number and an organization id, as lib/shared-library checks them. */
const PROJECT = /^[a-z0-9._:[\]-]{1,260}$/;
const GITHUB_ID = /^[1-9][0-9]{0,18}$/;
const ORG_ID = /^org_[A-Za-z0-9]{1,128}$/;
const matches = (pattern, value) => typeof value === 'string' && pattern.test(value);

/** value as a stamp of its own four fields, or null when any of them is not valid. */
function stampFrom(value) {
  if (!value || typeof value !== 'object') return null;
  const { project, githubId, org, at } = value;
  if (!matches(PROJECT, project) || !matches(GITHUB_ID, githubId) || !matches(ORG_ID, org))
    return null;
  return Number.isSafeInteger(at) && at >= 0 ? { project, githubId, org, at } : null;
}

/**
 * workContext(named) -> { project, githubId, org } or null: the organization that is open now, with
 * the person (lib/shared-library/organizations.cjs). It throws for a viewer, who starts no work, and
 * for a page that names another organization.
 */
function createReportWriter(
  store,
  { convertToPdf = convertMarkdownToPdf, workContext = () => null } = {},
) {
  const reservedTimestamps = new Map();

  /**
   * What the work that starts now is for: pass it to save(). Null for the person's own work. named is
   * the organization the page shows that starts it: its id, 'none', or null when it did not say.
   * Work that no page starts (MCP) leaves it out.
   */
  const startWork = named => workContext(named) ?? null;

  function directoryFor(sessionId) {
    return store.directory
      ? path.join(store.directory, 'reports', sessionId)
      : path.join(os.tmpdir(), `threatlint-reports-${sessionId}`);
  }

  async function writePdf(mdPath, pdfPath) {
    try {
      await convertToPdf(mdPath, pdfPath);
      if (!fs.existsSync(pdfPath)) return false;
      fs.chmodSync(pdfPath, 0o600);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * options.title: a descriptive report title (e.g. for an imported scan); options.source: where the
   * findings came from; options.context: what startWork() answered when the work started.
   * options.copyOf and label are of a working copy (working-copies.cjs): it is saved word for word, under
   * the id of the report it is a copy of. Any other report saved in its workspace was made from it, and
   * its source says so in basedOn.
   */
  async function save(
    requestedAgentId,
    markdown,
    sessionId,
    { title = null, source = null, context: started = null, copyOf = null, label = null } = {},
  ) {
    const organization = started ? stampFrom({ ...started, at: Date.now() }) : null;
    if (started && !organization) throw new TypeError('The context of this work is not valid');
    if (!markdown.trim()) throw new Error('The model returned no final report');
    // New reports are saved under the current id, never a retired one.
    const agentId = canonicalAgentId(requestedAgentId);
    if (agentId === 'appsec-findings-reviewer' && !copyOf)
      markdown = normalizeReviewMarkdown(markdown);
    const session = store.sessions.get(sessionId);
    const basedOn = copyOf ? null : session.reports.find(item => item.copyOf)?.copyOf;
    const directory = directoryFor(sessionId);
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    // Reserve before PDF conversion yields: parallel imports can save the same agent/session in one millisecond.
    const previous = session.reports.reduce(
      (maximum, report) => Math.max(maximum, report.timestamp),
      reservedTimestamps.get(sessionId) || 0,
    );
    const timestamp = Math.max(Date.now(), previous + 1);
    reservedTimestamps.set(sessionId, timestamp);
    const mdPath = path.join(directory, `${agentId}-${timestamp}.md`);
    const pdfPath = path.join(directory, `${agentId}-${timestamp}.pdf`);
    fs.writeFileSync(mdPath, markdown, { mode: 0o600 });
    const hasPdf = await writePdf(mdPath, pdfPath);
    const parsed = parseReport(markdown, agentId);
    const report = {
      id: copyOf ? copyOf.report : crypto.randomUUID(),
      agentId,
      label:
        label ||
        (agentId === 'appsec-findings-reviewer' ? 'Finding Review' : AGENTS[agentId].label),
      timestamp,
      mdPath,
      pdfPath: hasPdf ? pdfPath : null,
      sessionId,
      summary: parsed.summary,
      findings: parsed.findings,
      noMaterial: parsed.noMaterial,
      quality: parsed.quality,
      conversionNote: hasPdf ? null : PDF_UNAVAILABLE,
      ...(title ? { title: String(title).slice(0, 300) } : {}),
      ...(source || basedOn ? { source: { ...source, ...(basedOn ? { basedOn } : {}) } } : {}),
      ...(organization ? { organization } : {}),
      ...(copyOf ? { copyOf } : {}),
    };
    session.reports.push(report);
    session.reports.sort((a, b) => a.timestamp - b.timestamp);
    session.updatedAt = Date.now();
    try {
      // Too long for one JSON text: with this report in it, no later save of any session could work either.
      store.save(() => {
        session.reports = session.reports.filter(item => item !== report);
      });
    } catch (error) {
      // After any other failure the report stays, and the next save writes it.
      if (!(error instanceof RangeError)) throw error;
      for (const file of [mdPath, pdfPath]) fs.rmSync(file, { force: true });
      throw new Error(
        'The saved history has no room for this report. Delete reports you no longer need, then try again.',
        { cause: error },
      );
    }
    return report;
  }

  function metadata(report) {
    // A stored report may name a retired agent id: the client only sees the current one, and the
    // report routes accept either (the files on disk keep their stored names).
    const agentId = canonicalAgentId(report.agentId);
    const base = `/api/report/${report.sessionId}/${agentId}/${report.timestamp}`;
    return {
      id: report.id,
      agentId,
      label: report.label,
      title: report.title || null,
      source: report.source || null,
      // Another member's report, kept here to work on: superseded once a newer version is.
      ...(report.copyOf ? { copyOf: { ...report.copyOf, superseded: !isNewest(report) } } : {}),
      sessionId: report.sessionId,
      timestamp: report.timestamp,
      hasPdf: !!report.pdfPath,
      hasDocx: !!report.docxPath,
      mdUrl: `${base}/md`,
      pdfUrl: report.pdfPath ? `${base}/pdf` : null,
      docxUrl: report.docxPath ? `${base}/docx` : null,
      previewUrl: `${base}/json`,
      summary: report.summary,
      findings: report.findings,
      // Saved before this flag existed: null, and the reader checks the summary instead.
      noMaterial: typeof report.noMaterial === 'boolean' ? report.noMaterial : null,
      quality: report.quality,
      conversionNote: report.conversionNote || null,
    };
  }

  /**
   * Finds a report by its stable id across all sessions, among those accepts(session, report) is true
   * for. A working copy has the id of the report it is a copy of, so it is found only when it is
   * accepted, as the scope open now does (work-scope.cjs), and then the newest copy.
   */
  function find(reportId, accepts = (_session, report) => !report.copyOf) {
    let found = null;
    for (const session of store.sessions.values())
      for (const report of session.reports)
        if (report.id === reportId && accepts(session, report))
          if (!found || report.timestamp > found.report.timestamp) found = { session, report };
    return found;
  }
  /** Whether no newer copy of the same report was made for the same person and organization. */
  const isNewest = copy =>
    find(
      copy.id,
      (_session, report) => report.copyOf && sameScope(report.organization, copy.organization),
    )?.report.timestamp === copy.timestamp;

  function read(report) {
    return parseReport(fs.readFileSync(report.mdPath, 'utf8'), report.agentId);
  }

  /** Deletes one saved report. A failed history write restores its files and entry. */
  function remove(report) {
    const session = store.sessions.get(report.sessionId);
    const saved = session?.reports.find(item => item.id === report.id);
    if (!saved) return false;
    const previous = session.reports;
    const updatedAt = session.updatedAt;
    const remaining = previous.filter(item => item.id !== saved.id);
    const artifacts = item => [
      [item.mdPath, 'md'],
      [item.pdfPath, 'pdf'],
      [item.docxPath, 'docx'],
    ];
    const referenced = new Set(
      remaining.flatMap(artifacts).map(([file]) => typeof file === 'string' && path.resolve(file)),
    );
    const directory = directoryFor(session.id);
    const moved = [];
    try {
      // Never delete a path supplied by stored metadata outside its managed report directory.
      if (
        // A retired id is still known; the file name below keeps the stored id it was saved under.
        isKnownAgentId(saved.agentId) &&
        Number.isSafeInteger(saved.timestamp) &&
        /^[\w-]+$/.test(session.id) &&
        fs.existsSync(directory)
      ) {
        const expectedParent = store.directory
          ? path.join(fs.realpathSync(store.directory), 'reports', session.id)
          : path.join(fs.realpathSync(os.tmpdir()), `threatlint-reports-${session.id}`);
        if (fs.realpathSync(directory) === expectedParent) {
          for (const [file, format] of artifacts(saved)) {
            const artifact = path.resolve(
              directory,
              `${saved.agentId}-${saved.timestamp}.${format}`,
            );
            if (
              typeof file !== 'string' ||
              path.resolve(file) !== artifact ||
              referenced.has(artifact)
            )
              continue;
            const stat = fs.lstatSync(artifact, { throwIfNoEntry: false });
            if (!stat || (!stat.isFile() && !stat.isSymbolicLink())) continue;
            const staged = path.join(directory, `.deleted-${crypto.randomUUID()}`);
            try {
              fs.renameSync(artifact, staged);
            } catch (error) {
              if (error.code === 'ENOENT') continue;
              throw error;
            }
            moved.push({ artifact, staged });
          }
        }
      }
      session.reports = remaining;
      session.updatedAt = Date.now();
      store.save();
    } catch (error) {
      // Not `previous`: saving may have taken over a report of another process, or this one again (store.cjs).
      if (
        !session.reports.some(
          ({ id, timestamp }) => id === saved.id && timestamp === saved.timestamp,
        )
      )
        session.reports = [...session.reports, saved].sort((a, b) => a.timestamp - b.timestamp);
      session.updatedAt = updatedAt;
      for (const { artifact, staged } of moved.reverse()) fs.renameSync(staged, artifact);
      throw error;
    }
    for (const { staged } of moved) fs.rmSync(staged, { force: true });
    return true;
  }

  return { startWork, save, metadata, find, read, remove };
}

module.exports = { createReportWriter, stampFrom };
