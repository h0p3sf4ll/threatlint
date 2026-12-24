'use strict';

const { constants } = require('node:buffer');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { writeFileAtomic } = require('./atomic-file.cjs');
const { makePrivateFolder } = require('./private-folder.cjs');

function createStore(directory, { indexLimit = constants.MAX_STRING_LENGTH } = {}) {
  const sessions = new Map();
  const index = directory ? path.join(directory, 'sessions.json') : null;
  if (index) {
    makePrivateFolder(directory);
    if (fs.existsSync(index)) {
      try {
        for (const record of JSON.parse(fs.readFileSync(index, 'utf8'))) {
          if (record.id && record.repoPath && Array.isArray(record.reports))
            sessions.set(record.id, record);
        }
      } catch (error) {
        throw new Error(
          `Session history could not be read; original data was preserved: ${error.message}`,
        );
      }
    }
  }
  function save() {
    if (!index) return;
    // Explicit allowlist: API keys, attachments, prompts, and tool traces are never persisted.
    const records = [...sessions.values()].map(session => ({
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
    }));
    const text = JSON.stringify(records, null, 2); // a RangeError when it is too long for one text
    // Neither could a file with more bytes be read again, and the Workbench does not start without its history.
    if (Buffer.byteLength(text) > indexLimit) throw new RangeError('Invalid string length');
    writeFileAtomic(index, text, { ifModeRefused: 'continue' });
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
    try {
      save();
    } catch (error) {
      sessions.delete(id); // refused, so nobody knows its id
      throw error;
    }
    return id;
  }
  /** Whose work the callers of this store start: the person's own (work-scope.cjs store() says otherwise). */
  const scope = () => null;
  return { sessions, save, create, directory, scope };
}

module.exports = { createStore };
