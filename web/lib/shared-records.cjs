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
 *
 * A record that a process works on for some time names it as its owner (createOwner()). Only that one
 * changes the record until the work ends, or until it is gone (isGone()): after a crash.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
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

/** The ids of the owners of this process that have not ended. */
const owners = new Set();

/** One Workbench as the owner of what it works on: name is what its records say, in `owner`. */
function createOwner() {
  const name = Object.freeze({ id: crypto.randomUUID(), pid: process.pid, since: Date.now() });
  owners.add(name.id);
  return {
    name,
    owns: record => record.owner?.id === name.id,
    release: () => owners.delete(name.id),
  };
}

/**
 * Whether nobody works any more on a record that names this owner: its process ended, or there is no
 * name, as in a record of an earlier version. An unrelated program that got the process id of one that
 * crashed since the computer started counts as that one until it ends too.
 */
function isGone(owner) {
  if (!Number.isInteger(owner?.pid) || owner.pid <= 0) return true;
  if (owner.pid === process.pid) return !owners.has(owner.id);
  if (owner.since < Date.now() - os.uptime() * 1000) return true;
  try {
    process.kill(owner.pid, 0); // ends nothing: it only asks
    return false;
  } catch (error) {
    return error.code === 'ESRCH';
  }
}

/**
 * ours and theirs, which both began as base, as one list: ours first, in their order. One that isOwn()
 * stays as it is here, whatever the other process did to it.
 */
function mergeRecords(
  base,
  ours,
  theirs,
  { keyOf = ({ id }) => id, together = one => one, isOwn = () => false } = {},
) {
  const [before, mine, other] = [base, ours, theirs].map(records => keyed(records, keyOf));
  const merged = [];
  for (const [key, record] of mine) {
    const [was, their] = [before.get(key), other.get(key)];
    const unchanged = was !== undefined && same(record, was);
    if (isOwn(record)) merged.push(record);
    else if (their === undefined) {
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
 * does not count as changed. together(ours, theirs, base) and isOwn(record) as above.
 */
function createRecordFile(
  file,
  { isValid = record => record?.id, savedForm = record => record, together, isOwn } = {},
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
    return mergeRecords(base, listed(), theirs, { together, isOwn });
  }

  return {
    /** The records of the file; throws when it cannot be read. */
    read,
    /**
     * Takes over into records (id -> record) what another process wrote; listed() is what is saved.
     * Answers whether there was anything.
     */
    refresh(records, listed = () => [...records.values()]) {
      const merged = file && changed(listed);
      if (!merged) return false;
      const kept = keyed(merged, ({ id }) => id);
      for (const id of [...records.keys()]) if (!kept.has(id)) records.delete(id);
      // Into the same object: work that runs holds it.
      for (const [id, record] of kept) {
        const held = records.get(id);
        if (!held) records.set(id, record);
        else if (held !== record) {
          for (const key of Object.keys(savedForm(held))) if (!(key in record)) delete held[key];
          Object.assign(held, record);
        }
      }
      return true;
    },
    save(records) {
      const next = JSON.stringify(records, null, 2);
      writeFileAtomic(file, next, { ifModeRefused: 'continue' });
      [text, version] = [next, versionOf(file)];
    },
  };
}

module.exports = { createOwner, createRecordFile, isGone, mergeRecords, versionOf };
