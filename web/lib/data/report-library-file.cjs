'use strict';

/**
 * The report library on files under the gateway's state directory, for a web gateway run without
 * THREATLINT_DATABASE_URL. It answers exactly as report-library-pg.cjs does.
 *
 * Layout: <directory>/<sha256(scope)>/reports/<sha256(id)>.json holds one report with its findings
 * (bodies included); <directory>/<sha256(scope)>/artifacts/<sha256(id)>.<format> holds its files;
 * <directory>/<sha256(scope)>/deleted/<sha256(ownerId)>.jsonl lists the ids of that owner's deleted
 * reports (appendDeleted). Names are hashes, so no scope, owner or report id ever becomes part of a
 * path. Each report and artifact file is replaced atomically and a list of deleted ids is only
 * appended to (0600, folders 0700). A scope's live records are read into memory with only what
 * list, findings and facets answer from (see summaryOf): no summary, conversion note, quality
 * issues or note, and no finding bodies or evidence, which get() reads from the report's file.
 *
 * A deleted report keeps nothing in memory. Its file becomes a tombstone with only its id and
 * owner, which upsert reads to refuse the id (its owner is told it was deleted, anyone else that it
 * is not theirs), and its id is appended to its owner's list, which versions reads, so that owner's
 * worker does not offer it again. However many reports are deleted, they take no memory between
 * calls: versions holds one owner's list only while it answers, as report-library-pg.cjs holds
 * that owner's rows, and reads it a piece at a time. A list that misses an id (a crash between the
 * tombstone and the list) is repaired by the first upsert the tombstone refuses, and the
 * tombstones of a scope with no list yet (written before the lists were) are listed when it is
 * first read.
 *
 * Memory is bounded three ways (weightOf estimates it): a report that would take its scope's live
 * records past about maxScopeBytes (quota scopeMemory) or, in a company library, its owner's live
 * records past about maxOwnerBytes (half of maxScopeBytes; quota ownerMemory) is refused with
 * library_quota_exceeded; and once the cached scopes take more than about maxCachedBytes the least
 * recently used ones (never the one in use or one being written) are dropped and read again from
 * disk when next needed. Deleted reports count toward none of them, as they count toward no library
 * quota: deleting a report always makes room. A company library is shared by many members, and its
 * owner share is what keeps one of them from filling it: whoever publishes most (often the one
 * analyst who imports every scan) may keep about half of it, and the others always keep about the
 * other half. A personal library has one member, who may use all of it. A minor update of a report
 * the library holds (library-model.cjs UPDATE_ALLOWANCE, such as a new ServiceNow upload outcome) may
 * go a sixteenth past either bound, so a member at their bound still sees their uploads finish.
 * maxScopeBytes is by default a quarter of maxCachedBytes, so a company at its bound does not push
 * every other company out (nor is it pushed out, and read again from disk, by each request of another
 * company). Writes to a scope are serialized, and each upsert enforces the library quotas
 * (library-model.cjs QUOTAS, stored bytes counted with reportTextBytes) on the scope's records
 * before anything is written.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { writeFileAtomic } = require('../atomic-file.cjs');
const { HttpError } = require('../http.cjs');
const model = require('./library-model.cjs');

const DEFAULT_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024;
/** About how much memory the records of all cached scopes may take before least recently used go. */
const DEFAULT_MAX_CACHED_BYTES = 512 * 1024 * 1024;
/**
 * About how much memory one scope's records may take: a report past it is refused. A quarter of the
 * cache, so a few companies at their bound stay cached together.
 */
const DEFAULT_MAX_SCOPE_BYTES = DEFAULT_MAX_CACHED_BYTES / 4;
/**
 * One owner's records in a company library may take about this share of its bound (maxOwnerBytes):
 * enough for the member who publishes most, while the others always keep the rest.
 */
const OWNER_SHARE = 1 / 2;
const STORE_VERSION = 1;

const hash = value => crypto.createHash('sha256').update(String(value)).digest('hex');
/** A personal library (personal:<userId>) has one member: no owner share applies there. */
const personal = scope => /^personal:/i.test(scope);

/**
 * The in-memory copy of a stored live report: what list, findings and facets answer from. It has no
 * summary, conversion note, quality issues or note, and no finding bodies or evidence (get() reads
 * those from the report's file): quality keeps its status, qualityIssueCount the number of issues,
 * and textBytes the report's stored text (library-model.cjs reportTextBytes) for the quotas. A
 * deleted report has none.
 */
function summaryOf(stored) {
  const {
    storeVersion: _storeVersion,
    summary: _summary,
    conversionNote: _conversionNote,
    quality,
    findings,
    ...record
  } = stored;
  return {
    ...record,
    quality: { status: quality?.status || 'unknown' },
    qualityIssueCount: Array.isArray(quality?.issues) ? quality.issues.length : 0,
    textBytes: model.reportTextBytes(stored),
    findings: (findings || []).map(({ body: _body, evidence: _evidence, ...finding }) => finding),
  };
}

/**
 * About how many bytes a cached record takes in memory: two per character of its JSON (strings may
 * be stored two bytes a character) and 256 for each object holding a finding or the record.
 */
const weightOf = record => 2 * JSON.stringify(record).length + 256 * (record.findings.length + 1);

/**
 * How a list of deleted ids is opened: to append, created 0600 if missing, and never through a link
 * at its name (O_NOFOLLOW, where the platform has it).
 */
const APPEND_FLAGS =
  fs.constants.O_WRONLY |
  fs.constants.O_APPEND |
  fs.constants.O_CREAT |
  (fs.constants.O_NOFOLLOW || 0);

/**
 * The id on one line of a list of deleted ids (a JSON string), or null. Each id is appended on a
 * line of its own, a newline first (appendDeleted), so a line a crash cut short never runs into
 * the next one, and it holds either its whole id or no JSON string: it is never read as another
 * id. An id lost that way is still refused by its tombstone, and the upsert that refuses it appends
 * it again.
 */
function deletedIdOn(line) {
  let id;
  try {
    id = JSON.parse(line);
  } catch {
    return null;
  }
  return typeof id === 'string' && model.REPORT_ID.test(id) ? id : null;
}

/** Adds (sign 1) or takes away (sign -1) a cached record from the size of its scope (sizeIn). */
function tally(size, record, sign) {
  const weight = sign * weightOf(record);
  size.bytes = Math.max(0, size.bytes + weight);
  size.findings = Math.max(0, size.findings + sign * record.findings.length);
  const owned = Math.max(0, (size.owners.get(record.ownerId) || 0) + weight);
  if (owned) size.owners.set(record.ownerId, owned);
  else size.owners.delete(record.ownerId);
}

/**
 * { bytes, findings, owners } of a scope's cached (live) records: about their memory (weightOf),
 * their findings, and owner id → about the memory of that owner's records.
 */
const sizeIn = records => {
  const size = { bytes: 0, findings: 0, owners: new Map() };
  for (const record of records.values()) tally(size, record, 1);
  return size;
};

const filesOf = record =>
  Object.values(record.artifacts || {}).reduce(
    (total, file) => total + (Number(file?.size) || 0),
    0,
  );

/** The stored bytes (files and text) of a cached record, as the library quotas count them. */
const storedBytes = record => filesOf(record) + (Number(record.textBytes) || 0);

/**
 * The live reports, stored bytes (files and text) and findings of ownerId and of the whole scope,
 * replacedId left out.
 */
function usageOf(records, ownerId, replacedId) {
  const usage = {
    owner: { reports: 0, bytes: 0, findings: 0 },
    scope: { reports: 0, bytes: 0, findings: 0 },
  };
  for (const record of records.values()) {
    if (record.id === replacedId) continue;
    const bytes = storedBytes(record);
    for (const total of record.ownerId === ownerId ? [usage.owner, usage.scope] : [usage.scope]) {
      total.reports++;
      total.bytes += bytes;
      total.findings += Number(record.findingCount) || 0;
    }
  }
  return usage;
}

/**
 * The file report library. directory is created on first write, never before. quotas overrides
 * library-model.cjs QUOTAS; maxCachedBytes bounds (about) the memory the cached scopes' records take,
 * maxScopeBytes the memory one scope's records may take and maxOwnerBytes (by default half of
 * maxScopeBytes) the memory one owner's records in a company scope may take.
 */
function createFileReportLibrary({
  directory,
  now = Date.now,
  maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES,
  quotas,
  maxCachedBytes = DEFAULT_MAX_CACHED_BYTES,
  maxScopeBytes = DEFAULT_MAX_SCOPE_BYTES,
  maxOwnerBytes = Math.floor(maxScopeBytes * OWNER_SHARE),
} = {}) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory))
    throw new TypeError('The file report library needs an absolute directory');
  for (const [name, value] of Object.entries({ maxCachedBytes, maxScopeBytes, maxOwnerBytes }))
    if (!Number.isSafeInteger(value) || value < 0)
      throw new TypeError(`${name} must be a whole number`);
  const limits = model.libraryQuotas(quotas);
  /** scope → Promise<Map<id, live record (summaryOf)>>, least recently used first. */
  const scopes = new Map();
  /** scope → { bytes, findings, owners } of its loaded records (sizeIn). */
  const sizes = new Map();
  const chains = new Map();

  const scopeRoot = scope => path.join(directory, hash(scope));
  const reportFile = (scope, id) => path.join(scopeRoot(scope), 'reports', `${hash(id)}.json`);
  const artifactFile = (scope, id, format) =>
    path.join(scopeRoot(scope), 'artifacts', `${hash(id)}.${format}`);
  const deletedFile = (scope, ownerId) =>
    path.join(scopeRoot(scope), 'deleted', `${hash(ownerId)}.jsonl`);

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

  /**
   * Drops the least recently used scopes until the cache takes at most about maxCachedBytes. keep
   * (the scope in use), a scope being written and a scope still loading are never dropped.
   */
  function trim(keep) {
    let total = 0;
    for (const size of sizes.values()) total += size.bytes;
    for (const scope of scopes.keys()) {
      if (total <= maxCachedBytes) break;
      if (scope === keep || chains.has(scope) || !sizes.has(scope)) continue;
      total -= sizes.get(scope).bytes;
      scopes.delete(scope);
      sizes.delete(scope);
    }
  }

  /** Puts record into the cached records of scope in place of before (if any), then bounds the cache. */
  function cache(scope, records, record, before) {
    records.set(record.id, record);
    const size = sizes.get(scope);
    if (size) {
      tally(size, record, 1);
      if (before) tally(size, before, -1);
    }
    trim(scope);
  }

  /** Takes a deleted record out of the cached records of scope: nothing of it stays in memory. */
  function uncache(scope, records, record) {
    records.delete(record.id);
    const size = sizes.get(scope);
    if (size) tally(size, record, -1);
  }

  /**
   * The scope's live records, read once while the scope stays cached (a tombstone is read and left
   * on disk). A failed read is not cached, so the next call tries again.
   */
  function load(scope) {
    model.assertScope(scope);
    const cached = scopes.get(scope);
    if (cached) {
      scopes.delete(scope);
      scopes.set(scope, cached);
      return cached;
    }
    const loading = (async () => {
      const records = new Map();
      const folder = path.join(scopeRoot(scope), 'reports');
      let names = [];
      try {
        names = await fs.promises.readdir(folder);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
      // A scope with no list of deleted ids yet may hold tombstones written before the lists were
      // (or before a crash let the first list be written): owner id → ids, to be listed once.
      const unlisted = fs.existsSync(path.join(scopeRoot(scope), 'deleted')) ? null : new Map();
      for (const name of names) {
        if (!/^[0-9a-f]{64}\.json$/.test(name)) continue;
        const stored = await readStored(path.join(folder, name));
        if (!stored) continue;
        if (!stored.deletedAt) records.set(stored.id, summaryOf(stored));
        else if (unlisted && typeof stored.ownerId === 'string' && stored.ownerId) {
          if (!unlisted.has(stored.ownerId)) unlisted.set(stored.ownerId, []);
          unlisted.get(stored.ownerId).push(stored.id);
        }
      }
      try {
        for (const [ownerId, ids] of unlisted || []) appendDeleted(scope, ownerId, ids);
      } catch {
        /* Their tombstones still refuse them; the upsert that does appends each to its list. */
      }
      return records;
    })();
    scopes.set(scope, loading);
    loading.then(
      records => {
        if (scopes.get(scope) !== loading) return;
        sizes.set(scope, sizeIn(records));
        trim(scope);
      },
      () => {
        if (scopes.get(scope) === loading) scopes.delete(scope);
      },
    );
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

  /** The tombstone of report id in scope, or null if the report was never deleted. */
  async function tombstoneOf(scope, id) {
    const stored = await readStored(reportFile(scope, id));
    return stored?.deletedAt ? stored : null;
  }

  /**
   * Appends ids, each a newline and then the id as a JSON string, to the list of ownerId's deleted
   * reports in scope that versions reads (see deletedIdOn). The list is never rewritten; a
   * tombstone, written first, is what refuses an id.
   */
  function appendDeleted(scope, ownerId, ids) {
    const file = deletedFile(scope, ownerId);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const descriptor = fs.openSync(file, APPEND_FLAGS, 0o600);
    try {
      fs.writeFileSync(descriptor, ids.map(id => `\n${JSON.stringify(id)}`).join(''));
    } finally {
      fs.closeSync(descriptor);
    }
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
      // A report the library does not list may have been deleted: its tombstone says whose it was.
      const tombstone = existing ? null : await tombstoneOf(scope, published.id);
      const holder = existing ? existing.ownerId : tombstone && String(tombstone.ownerId || '');
      if (holder !== null && holder !== owner.id)
        throw new model.LibraryRejection(
          `Report ${published.id} belongs to another member of this library; it was not replaced`,
          'library_owner_conflict',
        );
      if (tombstone) {
        // Its owner's worker offered it, so their list may miss it (versions did not say deleted).
        try {
          appendDeleted(scope, owner.id, [published.id]);
        } catch {
          /* The tombstone still refuses it; the list is repaired at the next offer. */
        }
        return { status: 'deleted', id: published.id };
      }
      const refusal = model.quotaRefusal(
        usageOf(records, owner.id, published.id),
        model.reportCost(published, files),
        limits,
        existing ? { bytes: storedBytes(existing), findings: existing.findings.length } : null,
      );
      if (refusal) throw refusal;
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
      const summary = summaryOf(stored);
      // A version that takes more memory than the one it replaces must fit the scope's bound and,
      // in a company, its owner's share; a minor update of a held report may use their headroom.
      const weight = weightOf(summary);
      const heldWeight = existing ? weightOf(existing) : 0;
      const growth = weight - heldWeight;
      if (growth > 0) {
        const size = sizes.get(scope) || sizeIn(records);
        const minor = model.minorUpdate(
          existing && { bytes: heldWeight, findings: existing.findings.length },
          { bytes: weight, findings: summary.findings.length },
        );
        const allowed = bound => (minor ? model.updateBound(bound) : bound);
        if (!personal(scope) && (size.owners.get(owner.id) || 0) + growth > allowed(maxOwnerBytes))
          throw model.memoryRefusal(maxOwnerBytes, 'ownerMemory');
        if (size.bytes + growth > allowed(maxScopeBytes)) throw model.memoryRefusal(maxScopeBytes);
      }
      ensureFolders(scope);
      // Files first, the report last: a crash in between leaves the old version listed, and its
      // worker's next sync publishes this version again.
      for (const [format, content] of Object.entries(files))
        writeFileAtomic(artifactFile(scope, published.id, format), content);
      removeArtifacts(scope, published.id, Object.keys(files));
      writeStored(scope, stored);
      cache(scope, records, summary, existing);
      return { status: 'published', id: published.id };
    });
  }

  /** id → version of ownerId's live reports in scope, and id → 'deleted' of the deleted ones. */
  async function versions(scope, ownerId) {
    const records = await load(scope);
    const result = new Map();
    for (const record of records.values())
      if (record.ownerId === ownerId) result.set(record.id, record.version);
    // Read a piece at a time: the answer holds the ids, never the whole list as one string.
    const add = line => {
      const id = deletedIdOn(line);
      if (id && !result.has(id)) result.set(id, 'deleted');
    };
    let rest = '';
    try {
      const stream = fs.createReadStream(deletedFile(scope, ownerId), { encoding: 'utf8' });
      for await (const piece of stream) {
        const lines = (rest + piece).split('\n');
        rest = lines.pop();
        lines.forEach(add);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    add(rest);
    return result;
  }

  async function live(scope) {
    return [...(await load(scope)).values()];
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
    const records = await live(scope);
    const foundCount = model.foundCounts(records);
    for (const record of records)
      for (const finding of record.findings)
        if (model.findingMatches(finding, record, filters, viewerId))
          matched.push({ finding, record });
    matched.sort(model.compareFindings);
    const { items, ...rest } = model.page(matched, filters);
    return {
      findings: items.map(({ finding, record }) =>
        model.findingDto(finding, record, viewerId, foundCount(finding, record)),
      ),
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
    if (!record) return null;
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
    if (!record || !record.formats?.[format]) return null;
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
    return (await load(scope)).has(id);
  }

  async function remove(scope, id, actor) {
    model.assertScope(scope);
    if (!model.REPORT_ID.test(String(id))) return null;
    if (typeof actor?.id !== 'string' || !actor.id)
      throw new TypeError('A deleting member is required');
    return serialized(scope, async () => {
      const records = await load(scope);
      const record = records.get(id);
      if (!record) return null;
      if (record.ownerId !== actor.id && actor.manageFindings !== true)
        throw Object.assign(
          new HttpError(
            "Only the report's owner or a member who can manage findings can delete it",
            403,
          ),
          { code: 'library_delete_forbidden' },
        );
      const at = now();
      // Only what keeps the owner's worker from publishing it again: no titles, notes or findings.
      // Memory keeps nothing of it; the owner's list of deleted ids keeps its id.
      const tombstone = {
        storeVersion: STORE_VERSION,
        id,
        ownerId: record.ownerId,
        ownerName: record.ownerName,
        version: record.version,
        publishedAt: record.publishedAt,
        updatedAt: at,
        deletedAt: at,
        deletedBy: actor.id,
        findings: [],
      };
      // The tombstone first: once it is written the report is gone even if a file stays behind.
      writeStored(scope, tombstone);
      uncache(scope, records, record);
      removeArtifacts(scope, id);
      try {
        appendDeleted(scope, record.ownerId, [id]);
      } catch {
        /* The report is deleted: its tombstone refuses it, and the list is repaired at the next offer. */
      }
      return { id, ownerId: record.ownerId, deletedAt: at, deletedBy: actor.id };
    });
  }

  /** For tests and diagnostics: the scopes held in memory now, their findings and about their bytes. */
  function cacheStats() {
    const stats = { scopes: sizes.size, findings: 0, bytes: 0 };
    for (const size of sizes.values()) {
      stats.findings += size.findings;
      stats.bytes += size.bytes;
    }
    return stats;
  }

  return {
    kind: 'file',
    upsert,
    versions,
    list,
    findings,
    facets,
    get,
    artifact,
    exists,
    remove,
    cacheStats,
  };
}

module.exports = {
  createFileReportLibrary,
  DEFAULT_MAX_ARTIFACT_BYTES,
  DEFAULT_MAX_CACHED_BYTES,
  DEFAULT_MAX_SCOPE_BYTES,
};
