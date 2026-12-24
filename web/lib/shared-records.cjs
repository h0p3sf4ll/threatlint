'use strict';

/**
 * A JSON file with a list of records ({ id, ... }) that a Workbench keeps in memory and writes whole,
 * while another process may write it too: a stdio MCP server that began a job before the app opened
 * (mcp-stdio.cjs), or a second `npm start`. Before each write the file is read again when it is not
 * the one this process last read or wrote, and what the other process added, changed or deleted is
 * taken over. A record that both changed is this process's, unless together() makes one of the two.
 *
 * Reading and writing are one synchronous step, without a lock: two processes that write within the
 * same moment can still miss each other.
 */
const fs = require('node:fs');
const { writeFileAtomic } = require('./atomic-file.cjs');

/** What tells one version of a file from the next, as each write makes a new file; null without one. */
function versionOf(file) {
  try {
    const info = fs.statSync(file, { bigint: true });
    return info.isFile() ? `${info.ino}-${info.size}-${info.mtimeNs}` : null;
  } catch {
    return null;
  }
}

const same = (one, other) => JSON.stringify(one) === JSON.stringify(other);
const keyed = (records, keyOf) => new Map(records.map(record => [keyOf(record), record]));

/** ours and theirs, which both began as base, as one list: ours first, in their order. */
function mergeRecords(base, ours, theirs, { keyOf = ({ id }) => id, together = one => one } = {}) {
  const [before, mine, other] = [base, ours, theirs].map(records => keyed(records, keyOf));
  const merged = [];
  for (const [key, record] of mine) {
    const [was, their] = [before.get(key), other.get(key)];
    const unchanged = was !== undefined && same(record, was);
    if (their === undefined) {
      if (!unchanged) merged.push(record); // else the other process deleted it
    } else if (unchanged) merged.push(same(their, was) ? record : their);
    else merged.push(was !== undefined && same(their, was) ? record : together(record, their, was));
  }
  // One that is not here but was before is one that this process deleted.
  for (const [key, record] of other) if (!mine.has(key) && !before.has(key)) merged.push(record);
  return merged;
}

/**
 * The file, or null for a Workbench that keeps nothing on disk. isValid(record): what is no record of
 * this file is left out. savedForm(record): how it is written now, so that one from an earlier version
 * does not count as changed. together(ours, theirs, base) as above.
 */
function createRecordFile(
  file,
  { isValid = record => record?.id, savedForm = record => record, together } = {},
) {
  const recordsIn = found => JSON.parse(found).filter(isValid).map(savedForm);
  let text = '[]';
  let version = null;

  function read() {
    version = versionOf(file); // first, so that a write in between counts as a new version
    const found = fs.readFileSync(file, 'utf8');
    const records = recordsIn(found);
    text = found;
    return records;
  }

  /** listed() with what another process wrote since, or null when none did. */
  function changed(listed) {
    const now = versionOf(file);
    if (now === null || now === version) return null;
    const base = recordsIn(text);
    let theirs;
    try {
      theirs = read();
    } catch {
      return null; // damaged: the next write replaces it, as it always did
    }
    return mergeRecords(base, listed(), theirs, { together });
  }

  return {
    /** The records of the file; throws when it cannot be read. */
    read,
    /** Takes over into records (id -> record) what another process wrote; listed() is what is saved. */
    refresh(records, listed = () => [...records.values()]) {
      const merged = file && changed(listed);
      if (!merged) return;
      const kept = keyed(merged, ({ id }) => id);
      for (const id of [...records.keys()]) if (!kept.has(id)) records.delete(id);
      // Into the same object: work that runs holds it.
      for (const [id, record] of kept) {
        if (records.has(id)) Object.assign(records.get(id), record);
        else records.set(id, record);
      }
    },
    save(records) {
      const next = JSON.stringify(records, null, 2);
      writeFileAtomic(file, next, { ifModeRefused: 'continue' });
      [text, version] = [next, versionOf(file)];
    },
  };
}

module.exports = { createRecordFile, mergeRecords, versionOf };
