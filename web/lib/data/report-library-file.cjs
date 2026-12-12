'use strict';

/**
 * The report library on files under the gateway's state directory, for a web gateway run without
 * THREATLINT_DATABASE_URL. It answers exactly as report-library-pg.cjs does.
 *
 * Layout: <directory>/<sha256(scope)>/reports/<sha256(id)>.json holds one report with its findings
 * (bodies included); <directory>/<sha256(scope)>/artifacts/<sha256(id)>.<format> holds its files.
 * Names are hashes, so no scope or report id ever becomes part of a path. Each file is replaced
 * atomically (0600, folders 0700). A scope's records are read once into memory without finding bodies
 * or summaries, which get() reads from the report's file. Writes to a scope are serialized.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { writeFileAtomic } = require('../atomic-file.cjs');
const { HttpError } = require('../http.cjs');
const model = require('./library-model.cjs');

const DEFAULT_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024;
const STORE_VERSION = 1;

const hash = value => crypto.createHash('sha256').update(String(value)).digest('hex');

/** The in-memory copy of a stored report: no summary, no finding bodies or evidence. */
function summaryOf(stored) {
  const { summary: _summary, findings, ...record } = stored;
  return {
    ...record,
    findings: (findings || []).map(({ body: _body, evidence: _evidence, ...finding }) => finding),
  };
}

/** The file report library. directory is created on first write, never before. */
function createFileReportLibrary({
  directory,
  now = Date.now,
  maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES,
} = {}) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory))
    throw new TypeError('The file report library needs an absolute directory');
  const scopes = new Map();
  const chains = new Map();

  const scopeRoot = scope => path.join(directory, hash(scope));
  const reportFile = (scope, id) => path.join(scopeRoot(scope), 'reports', `${hash(id)}.json`);
  const artifactFile = (scope, id, format) =>
    path.join(scopeRoot(scope), 'artifacts', `${hash(id)}.${format}`);

  /** Runs work after every earlier write to scope, whatever their outcome. */
  function serialized(scope, work) {
    const result = (chains.get(scope) || Promise.resolve()).then(work);
    const tail = result.catch(() => {});
    chains.set(scope, tail);
    tail.then(() => {
      if (chains.get(scope) === tail) chains.delete(scope);
    });
    return result;
  }

  async function readStored(file) {
    let raw;
    try {
      raw = await fs.promises.readFile(file, 'utf8');
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
    let stored;
    try {
      stored = JSON.parse(raw);
    } catch {
      throw new Error(
        `A report library file could not be read (${path.basename(file)}); the original was preserved`,
      );
    }
    if (stored?.storeVersion !== STORE_VERSION || typeof stored.id !== 'string')
      throw new Error(
        `A report library file has an unknown format (${path.basename(file)}); the original was preserved`,
      );
    return stored;
  }

  /** The scope's records, read once. A failed read is not cached, so the next call tries again. */
  function load(scope) {
    model.assertScope(scope);
    if (scopes.has(scope)) return scopes.get(scope);
    const loading = (async () => {
      const records = new Map();
      const folder = path.join(scopeRoot(scope), 'reports');
      let names = [];
      try {
        names = await fs.promises.readdir(folder);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
      for (const name of names) {
        if (!/^[0-9a-f]{64}\.json$/.test(name)) continue;
        const stored = await readStored(path.join(folder, name));
        if (stored) records.set(stored.id, summaryOf(stored));
      }
      return records;
    })();
    scopes.set(scope, loading);
    loading.catch(() => {
      if (scopes.get(scope) === loading) scopes.delete(scope);
    });
    return loading;
  }

  function ensureFolders(scope) {
    for (const folder of [directory, scopeRoot(scope)])
      fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
    for (const sub of ['reports', 'artifacts'])
      fs.mkdirSync(path.join(scopeRoot(scope), sub), { recursive: true, mode: 0o700 });
  }

  function writeStored(scope, stored) {
    writeFileAtomic(reportFile(scope, stored.id), `${JSON.stringify(stored)}\n`);
  }

  function removeArtifacts(scope, id, keep = []) {
    for (const format of model.FORMATS) {
      if (keep.includes(format)) continue;
      try {
        fs.unlinkSync(artifactFile(scope, id, format));
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
  }

  async function upsert(scope, owner, report, artifacts) {
    model.assertScope(scope);
    if (typeof owner?.id !== 'string' || !owner.id)
      throw new TypeError('A report owner is required');
    const published = model.normalizePublishedReport(report);
    const files = model.normalizeArtifacts(artifacts, maxArtifactBytes);
    return serialized(scope, async () => {
      const records = await load(scope);
      const existing = records.get(published.id);
      if (existing && existing.ownerId !== owner.id)
        throw new model.LibraryRejection(
          `Report ${published.id} belongs to another member of this library; it was not replaced`,
          'library_owner_conflict',
        );
      if (existing?.deletedAt) return { status: 'deleted', id: published.id };
      const at = now();
      const stored = {
        storeVersion: STORE_VERSION,
        ...model.libraryRecord(published, {
          ownerId: owner.id,
          ownerName: String(owner.name || ''),
          formats: files,
        }),
        publishedAt: existing?.publishedAt || at,
        updatedAt: at,
        deletedAt: null,
        deletedBy: null,
        artifacts: Object.fromEntries(
          Object.entries(files).map(([format, content]) => [
            format,
            { size: content.length, sha256: hash(content) },
          ]),
        ),
      };
      ensureFolders(scope);
      // Files first, the report last: a crash in between leaves the old version listed, and its
      // worker's next sync publishes this version again.
      for (const [format, content] of Object.entries(files))
        writeFileAtomic(artifactFile(scope, published.id, format), content);
      removeArtifacts(scope, published.id, Object.keys(files));
      writeStored(scope, stored);
      records.set(published.id, summaryOf(stored));
      return { status: 'published', id: published.id };
    });
  }

  async function versions(scope, ownerId) {
    const records = await load(scope);
    const result = new Map();
    for (const record of records.values())
      if (record.ownerId === ownerId)
        result.set(record.id, record.deletedAt ? 'deleted' : record.version);
    return result;
  }

  async function live(scope) {
    return [...(await load(scope)).values()].filter(record => !record.deletedAt);
  }

  async function list(scope, viewerId, filters) {
    const matched = (await live(scope))
      .filter(record => model.reportMatches(record, filters, viewerId))
      .sort(model.compareReports);
    const { items, ...rest } = model.page(matched, filters);
    return { reports: items.map(record => model.reportDto(record, viewerId)), ...rest };
  }

  async function findings(scope, viewerId, filters) {
    const matched = [];
    for (const record of await live(scope))
      for (const finding of record.findings)
        if (model.findingMatches(finding, record, filters, viewerId))
          matched.push({ finding, record });
    matched.sort(model.compareFindings);
    const { items, ...rest } = model.page(matched, filters);
    return {
      findings: items.map(({ finding, record }) => model.findingDto(finding, record, viewerId)),
      ...rest,
    };
  }

  async function facets(scope, viewerId) {
    return model.facetsOf(await live(scope), viewerId);
  }

  async function get(scope, id, viewerId) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id))) return null;
    const record = (await load(scope)).get(id);
    if (!record || record.deletedAt) return null;
    const stored = await readStored(reportFile(scope, id));
    if (!stored || stored.deletedAt) return null;
    let markdown = '';
    try {
      markdown = await fs.promises.readFile(artifactFile(scope, id, 'md'), 'utf8');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    return model.readerDto(stored, stored.findings || [], markdown, viewerId);
  }

  async function artifact(scope, id, format) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id)) || !model.FORMATS.includes(format)) return null;
    const record = (await load(scope)).get(id);
    if (!record || record.deletedAt || !record.formats?.[format]) return null;
    let content;
    try {
      content = await fs.promises.readFile(artifactFile(scope, id, format));
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
    return {
      content,
      contentType: model.CONTENT_TYPES[format],
      filename: model.downloadName(record.title, id, format),
    };
  }

  async function exists(scope, id) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id))) return false;
    const record = (await load(scope)).get(id);
    return Boolean(record && !record.deletedAt);
  }

  async function remove(scope, id, actor) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id))) return null;
    if (typeof actor?.id !== 'string' || !actor.id)
      throw new TypeError('A deleting member is required');
    return serialized(scope, async () => {
      const records = await load(scope);
      const record = records.get(id);
      if (!record || record.deletedAt) return null;
      if (record.ownerId !== actor.id && actor.manageFindings !== true)
        throw Object.assign(
          new HttpError(
            "Only the report's owner or a member who can manage findings can delete it",
            403,
          ),
          { code: 'library_delete_forbidden' },
        );
      const at = now();
      const tombstone = {
        ...record,
        storeVersion: STORE_VERSION,
        summary: '',
        findingCount: 0,
        severityCounts: {},
        upload: null,
        formats: { md: false, pdf: false, docx: false },
        artifacts: {},
        findings: [],
        updatedAt: at,
        deletedAt: at,
        deletedBy: actor.id,
      };
      // The tombstone first: once it is written the report is gone even if a file stays behind.
      writeStored(scope, tombstone);
      records.set(id, summaryOf(tombstone));
      removeArtifacts(scope, id);
      return { id, ownerId: record.ownerId, deletedAt: at, deletedBy: actor.id };
    });
  }

  return { kind: 'file', upsert, versions, list, findings, facets, get, artifact, exists, remove };
}

module.exports = { createFileReportLibrary, DEFAULT_MAX_ARTIFACT_BYTES };
