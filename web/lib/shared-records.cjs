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
const { constants } = require('node:buffer');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const { whenReleased, writeFileAtomic } = require('./atomic-file.cjs');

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
  const name = Object.freeze({ id: crypto.randomUUID(), pid: process.pid, uptime: os.uptime() });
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
 * crashed counts as that one until it ends too, unless the computer has been up for less time than when
 * the owner began (not told from the clock, which may be set while the owner works).
 */
function isGone(owner) {
  if (!Number.isInteger(owner?.pid) || owner.pid <= 0) return true;
  if (owner.pid === process.pid) return !owners.has(owner.id);
  if (os.uptime() < owner.uptime - 1) return true; // macOS counts whole seconds
  try {
    process.kill(owner.pid, 0); // ends nothing: it only asks
    return false;
  } catch (error) {
    return error.code === 'ESRCH';
  }
}

/** One record that both changed since base, as an object with the fields that each changed; ours first. */
function mergeFields(ours, theirs, base = {}) {
  const merged = { ...theirs };
  for (const key of new Set([...Object.keys(base), ...Object.keys(ours)])) {
    if (same(ours[key], base[key])) continue;
    if (key in ours) merged[key] = ours[key];
    else delete merged[key];
  }
  return merged;
}

/**
 * ours and theirs, which both began as base, as one list: ours first, in their order. One that isOwn()
 * counts as changed here, so another process neither deletes nor replaces it.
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
    const unchanged = was !== undefined && same(record, was) && !isOwn(record);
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
 * does not count as changed. together(ours, theirs, base) and isOwn(record) as above. limit: the bytes the
 * file may have, which are those of the longest text that can be read again.
 */
function createRecordFile(
  file,
  {
    isValid = record => record?.id,
    savedForm = record => record,
    together,
    isOwn,
    limit = constants.MAX_STRING_LENGTH,
  } = {},
) {
  const recordsIn = found => JSON.parse(found).filter(isValid).map(savedForm);
  let text = '[]';
  let version = null;
  /** Why the last changed() could not read the file, or null. */
  let unread = null;

  function read() {
    const now = versionOf(file); // first, so that a write in between counts as a new version
    const found = whenReleased(() => fs.readFileSync(file, 'utf8'));
    version = now; // not before: one that could not be read is still unknown
    const records = recordsIn(found);
    text = found;
    return records;
  }

  /** listed() with what another process wrote since, or null when none did. */
  function changed(listed) {
    unread = null;
    const now = versionOf(file);
    if (now === null || now === version) return null;
    const base = recordsIn(text);
    let theirs;
    try {
      theirs = read();
    } catch (error) {
      // A damaged one is replaced by the next write. One that cannot be read now may be whole: save()
      // leaves it alone, and the next call reads it again.
      if (error.code && error.code !== 'ENOENT') unread = error;
      return null;
    }
    return mergeRecords(base, listed(), theirs, { together, isOwn });
  }

  /** Makes records (id -> record) the merged ones. Answers those that are new or not as they were. */
  function take(records, merged) {
    const taken = [];
    const kept = keyed(merged, ({ id }) => id);
    for (const id of [...records.keys()]) if (!kept.has(id)) records.delete(id);
    // Into the same object: work that runs holds it.
    for (const [id, record] of kept) {
      const held = records.get(id);
      if (held === record) continue;
      if (!held) records.set(id, record);
      else {
        for (const key of Object.keys(savedForm(held))) if (!(key in record)) delete held[key];
        Object.assign(held, record);
      }
      taken.push(records.get(id));
    }
    return taken;
  }

  return {
    /** The records of the file; throws when it cannot be read. */
    read,
    /** The records of the file as it was last read or written here. */
    last: () => recordsIn(text),
    /**
     * Takes over into records (id -> record) what another process wrote; listed() is what is saved.
     * Answers the records that are new or not as they were, or null when nobody wrote.
     */
    refresh(records, listed = () => [...records.values()]) {
      const merged = file && changed(listed);
      return merged ? take(records, merged) : null;
    },
    /** Gives up what this process changed in records since it last read or wrote the file. */
    reset(records, listed = () => [...records.values()]) {
      take(records, mergeRecords(listed(), listed(), recordsIn(text)));
    },
    /**
     * Writes the file whole; throws when it cannot be written, or refresh() could not read it. A RangeError
     * says that the list is too long, which it stays until the caller takes something out of it.
     */
    save(records) {
      const next = JSON.stringify(records, null, 2); // a RangeError when it is too long for one text
      // Neither could a file with more bytes be read again.
      if (Buffer.byteLength(next) > limit) throw new RangeError('Invalid string length');
      if (unread) throw unread;
      writeFileAtomic(file, next, { ifModeRefused: 'continue' });
      [text, version] = [next, versionOf(file)];
    },
  };
}

module.exports = { createOwner, createRecordFile, isGone, mergeFields, mergeRecords, versionOf };
