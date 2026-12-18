'use strict';

/** Persists agent output as Markdown and a readable PDF inside the workbench store. */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { AGENTS, DATA_DIR, canonicalAgentId, isKnownAgentId } = require('./agents.cjs');
const { parseReport } = require('./reports.cjs');
const { normalizeReviewMarkdown } = require('./finding-disposition.cjs');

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

function createReportWriter(store, { convertToPdf = convertMarkdownToPdf } = {}) {
  const reservedTimestamps = new Map();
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

  /** options.title: a descriptive report title (e.g. for an imported scan); options.source: where the findings came from. */
  async function save(requestedAgentId, markdown, sessionId, { title = null, source = null } = {}) {
    if (!markdown.trim()) throw new Error('The model returned no final report');
    // New reports are saved under the current id, never a retired one.
    const agentId = canonicalAgentId(requestedAgentId);
    if (agentId === 'appsec-findings-reviewer') markdown = normalizeReviewMarkdown(markdown);
    const session = store.sessions.get(sessionId);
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
      id: crypto.randomUUID(),
      agentId,
      label: agentId === 'appsec-findings-reviewer' ? 'Finding Review' : AGENTS[agentId].label,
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
      ...(source ? { source } : {}),
    };
    session.reports.push(report);
    session.reports.sort((a, b) => a.timestamp - b.timestamp);
    session.updatedAt = Date.now();
    store.save();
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

  /** Finds a report by its stable id across all sessions. */
  function find(reportId) {
    for (const session of store.sessions.values()) {
      const report = session.reports.find(item => item.id === reportId);
      if (report) return { session, report };
    }
    return null;
  }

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
      session.reports = previous;
      session.updatedAt = updatedAt;
      for (const { artifact, staged } of moved.reverse()) fs.renameSync(staged, artifact);
      throw error;
    }
    for (const { staged } of moved) fs.rmSync(staged, { force: true });
    return true;
  }

  return { save, metadata, find, read, remove };
}

module.exports = { createReportWriter };
