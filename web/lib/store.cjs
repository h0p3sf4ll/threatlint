'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { createRecordFile, mergeRecords } = require('./shared-records.cjs');

/** Explicit allowlist: API keys, attachments, prompts, and tool traces are never persisted. */
const savedForm = session => ({
  id: session.id,
  repoPath: session.repoPath,
  isTempRepo: session.isTempRepo,
  tempDir: session.tempDir || null,
  provenance: session.provenance || null,
  createdAt: session.createdAt,
  updatedAt: session.updatedAt,
  reports: session.reports,
  // Whose workspace it is (work-scope.cjs); left out for the person's own.
  ...(session.organization ? { organization: session.organization } : {}),
});

/** A workspace that this process and another one both changed (shared-records.cjs): the reports of both. */
function togetherIn(ours, theirs, base) {
  const reports = mergeRecords(base?.reports ?? [], ours.reports, theirs.reports, {
    // A working copy has the id of the report it is a copy of.
    keyOf: report => `${report.id} ${report.timestamp}`,
  });
  reports.sort((a, b) => a.timestamp - b.timestamp);
  return { ...ours, updatedAt: Math.max(ours.updatedAt, theirs.updatedAt), reports };
}

function createStore(directory, { indexLimit } = {}) {
  const sessions = new Map();
  const index = directory ? path.join(directory, 'sessions.json') : null;
  const file = createRecordFile(index, {
    isValid: record => record?.id && record.repoPath && Array.isArray(record.reports),
    savedForm,
    together: togetherIn,
    limit: indexLimit,
  });
  if (index) {
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (fs.existsSync(index)) {
      try {
        for (const record of file.read()) sessions.set(record.id, record);
      } catch (error) {
        throw new Error(
          `Session history could not be read; original data was preserved: ${error.message}`,
        );
      }
    }
  }
  const records = () => [...sessions.values()].map(savedForm);
  /** Takes over what another process saved in this folder meanwhile. */
  const refresh = () => file.refresh(sessions, records);
  /**
   * Saves the workspaces; throws when they cannot be saved. While the file cannot be written, all of it stays
   * here, and the next save writes it. A list that is too long (a RangeError) would make every later save fail:
   * undo() takes the caller's change out, and what waited is saved without it. Without an undo, or when that is
   * too long as well, the store goes back to what the file has.
   */
  function save(undo) {
    if (!index) return;
    refresh();
    try {
      file.save(records());
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      undo?.();
      try {
        file.save(records());
      } catch (still) {
        if (still instanceof RangeError) file.reset(sessions, records);
      }
      throw error;
    }
  }
  function create(
    repoPath,
    isTempRepo = false,
    tempDir = null,
    organization = null,
    provenance = null,
  ) {
    const id = crypto.randomUUID();
    sessions.set(id, {
      id,
      repoPath,
      isTempRepo,
      tempDir,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      reports: [],
      ...(provenance ? { provenance } : {}),
      ...(organization ? { organization } : {}),
    });
    save(() => sessions.delete(id)); // refused, so nobody knows its id
    return id;
  }
  /** Whose work the callers of this store start: the person's own (work-scope.cjs store() says otherwise). */
  const scope = () => null;
  return { sessions, save, refresh, create, directory, scope };
}

module.exports = { createStore };
