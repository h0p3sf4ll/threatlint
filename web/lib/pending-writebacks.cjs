'use strict';

/**
 * Finished AVIT reviews kept so their ServiceNow write-back can be retried without reviewing again.
 *
 * When `threatlint avit resolve` exits 6 (ServiceNow did not complete the write-back), cannot run at all, or stops
 * without reporting an error of its own, the batch keeps a copy of the review's report: the redacted Markdown and
 * its PDF, the same files that would be attached to the AVIT. A retry runs `avit resolve` again with them. Nothing
 * else is kept: never the checkout (a copy of another team's source), credentials, prompts or tool traces; only the
 * report, the AVIT number, its disposition, the record link, the ServiceNow instance it was reviewed on, the
 * attachment name of its first attempt and the flags the write-back needs.
 *
 * At most one review is kept per AVIT on each ServiceNow instance: keep() replaces an older one, and supersede()
 * removes them when a newer review of that AVIT on that instance starts its write-back. The same AVIT number on
 * another instance is another record and is left alone. hold(id) protects the review being retried from both and
 * from expiry until release(id). Once an error says ServiceNow may or may not have applied a PATCH, the entry stays
 * outcomeUnknown through later failures, so the page keeps asking before each retry.
 *
 * Layout: <directory>/pending-writebacks/<uuid>/{report.md, report.pdf, entry.json}; folders 0700, files 0600.
 * entry.json is written last, so a folder without one is an unfinished keep. Each folder reads as ok, invalid
 * (damaged or unfinished), expired, or unreadable (an I/O error, or an entry from a newer build); prune() removes
 * only invalid and expired folders, so a review that cannot be read right now is never lost. Paths are always
 * derived from the validated id, never read from disk.
 */

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { writeFileAtomic } = require('./atomic-file.cjs');
const { AVIT_PATTERN } = require('./servicenow.cjs');
const { sameScope } = require('./work-scope.cjs');

const RETENTION_DAYS = 14;
const MAX_ENTRIES = 200;
const MAX_ERROR_CHARS = 2000;
const VERSION = 1;
const DAY_MS = 24 * 60 * 60 * 1000;
const ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DISPOSITIONS = new Set(['TRUE POSITIVE', 'FALSE POSITIVE']);
const FILES = { md: 'report.md', pdf: 'report.pdf', entry: 'entry.json' };
// Part of a ServiceNow error that `avit resolve` reports when a PATCH reply was lost (src/threatlint/servicenow.py):
// the record may already carry part of the update, so the page asks before retrying it.
const OUTCOME_UNKNOWN = 'may or may not have applied this PATCH';

const text = (value, max) => (typeof value === 'string' ? value.slice(0, max) : '');

/**
 * The stamped name avit-review.cjs reviewAttachmentName gives a review's PDF:
 * <AVIT>-threatlint-fp-review-<YYYYMMDDTHHMMSSffffffZ>.pdf. `avit resolve --unless-newer-report` compares its stamp
 * with the reports already on the AVIT, so a kept review keeps the name of its first attempt.
 */
function stampedReviewName(avit, name) {
  return (
    typeof avit === 'string' &&
    AVIT_PATTERN.test(avit) &&
    typeof name === 'string' &&
    new RegExp(`^${avit}-threatlint-fp-review-\\d{8}T\\d{12}Z\\.pdf$`).test(name)
  );
}

/** The https origin of a ServiceNow instance URL, or '' when it is not one (a path, query or credentials). */
function httpsOrigin(value) {
  let url;
  try {
    url = new URL(String(value || '').trim());
  } catch {
    return '';
  }
  const bare =
    url.protocol === 'https:' &&
    !url.username &&
    !url.password &&
    !url.search &&
    !url.hash &&
    ['', '/'].includes(url.pathname);
  return bare ? url.origin : '';
}

/** The write-back flags a retry repeats; anything else in `plan` is dropped. */
function sanitizePlan(value) {
  const plan = value && typeof value === 'object' ? value : {};
  const tuning = plan.tuning && typeof plan.tuning === 'object' ? plan.tuning : null;
  return {
    tuning: tuning
      ? { status: text(tuning.status, 40), disposition: text(tuning.disposition, 40) }
      : null,
    tuningReason: text(plan.tuningReason, 1500),
    missingSemgrepToken: plan.missingSemgrepToken === true,
    codeSecurity: typeof plan.codeSecurity === 'boolean' ? plan.codeSecurity : null,
    fixPr: plan.fixPr === true,
    preparation: sanitizePreparation(plan.preparation),
  };
}

/**
 * A true positive's fix that was blocked ('refine') or skipped: what truePositivePullRequest needs to report it
 * after a retried update. A ready fix is not kept: a retry never opens the fix PR (fixPr says it was planned).
 */
function sanitizePreparation(preparation) {
  if (!preparation || !['refine', 'skipped'].includes(preparation.status)) return null;
  const issues = Array.isArray(preparation.issues) ? preparation.issues : [];
  return {
    status: preparation.status,
    unverified: preparation.unverified === true,
    issues: issues
      .filter(issue => typeof issue === 'string')
      .slice(0, 10)
      .map(issue => text(issue, 500)),
    reason: text(preparation.reason, 1500),
  };
}

function regularFile(file) {
  try {
    return fs.lstatSync(file).isFile();
  } catch {
    return false;
  }
}

/** 'missing' (ENOENT), 'file' (a regular file), 'other' (a folder, link or device), or 'unreadable' (any I/O error). */
function fileKind(file) {
  try {
    return fs.lstatSync(file).isFile() ? 'file' : 'other';
  } catch (error) {
    return error?.code === 'ENOENT' ? 'missing' : 'unreadable';
  }
}

function createPendingWritebacks({
  directory,
  now = () => Date.now(),
  retentionDays = RETENTION_DAYS,
  maxEntries = MAX_ENTRIES,
} = {}) {
  const root = directory ? path.join(directory, 'pending-writebacks') : null;
  const retentionMs = retentionDays * DAY_MS;
  // Reviews whose update is being retried: never removed by prune, supersede or keep, and never expired.
  const held = new Set();
  // Reviews whose update is already on the AVIT but whose folder could not be removed (markUpdated): never retried,
  // even when the mark could not be written to disk.
  const updated = new Set();
  // Reviews an error said a PATCH may have reached (outcomeUnknown), kept here too: a retry still asks first when that
  // error could not be recorded on disk.
  const unknown = new Set();
  const folder = id => {
    if (!root || typeof id !== 'string' || !ID_PATTERN.test(id)) return null;
    return path.join(root, id);
  };

  function view(entry) {
    return {
      id: entry.id,
      avit: entry.avit,
      disposition: entry.disposition,
      url: entry.url,
      instance: entry.instance,
      createdAt: new Date(entry.createdAt).toISOString(),
      updatedAt: new Date(entry.updatedAt).toISOString(),
      expiresAt: new Date(entry.createdAt + retentionMs).toISOString(),
      attempts: entry.attempts,
      lastError: entry.lastError,
      outcomeUnknown:
        entry.outcomeUnknown === true ||
        entry.lastError.includes(OUTCOME_UNKNOWN) ||
        unknown.has(entry.id),
      alreadyUpdated: entry.alreadyUpdated === true || updated.has(entry.id),
      fixPrNotOpened: entry.plan.fixPr,
    };
  }

  // A time Date can show (toISOString throws beyond ±8.64e15 ms).
  const validTime = value => Number.isFinite(value) && Math.abs(value) <= 8.64e15;

  // Whose review it is must be plain, or it would show as somebody's own work.
  const validOrganization = value =>
    !!value &&
    ['project', 'githubId', 'org'].every(key => typeof value[key] === 'string' && value[key]);

  function validEntry(entry, id) {
    return (
      entry.id === id &&
      typeof entry.avit === 'string' &&
      AVIT_PATTERN.test(entry.avit) &&
      DISPOSITIONS.has(entry.disposition) &&
      validTime(entry.createdAt) &&
      validTime(entry.updatedAt) &&
      validTime(entry.createdAt + retentionMs) &&
      Number.isInteger(entry.attempts) &&
      (entry.outcomeUnknown === undefined || typeof entry.outcomeUnknown === 'boolean') &&
      (entry.alreadyUpdated === undefined || typeof entry.alreadyUpdated === 'boolean') &&
      (entry.organization === undefined || validOrganization(entry.organization)) &&
      (entry.plan === undefined ||
        (!!entry.plan && typeof entry.plan === 'object' && !Array.isArray(entry.plan))) &&
      typeof entry.instance === 'string' &&
      httpsOrigin(entry.instance) === entry.instance &&
      stampedReviewName(entry.avit, entry.attachmentName)
    );
  }

  /**
   * How one folder reads: { status: 'ok', entry } with its file paths; 'expired' (with the entry, unless held);
   * 'invalid' (damaged, unfinished, or not a folder); 'unreadable' (an I/O error, or a version a newer build
   * wrote); or 'missing'.
   */
  function read(id) {
    const dir = folder(id);
    if (!dir) return { status: 'missing' };
    let stat;
    try {
      stat = fs.lstatSync(dir);
    } catch (error) {
      return { status: error?.code === 'ENOENT' ? 'missing' : 'unreadable' };
    }
    if (!stat.isDirectory()) return { status: 'invalid' };
    const entryPath = path.join(dir, FILES.entry);
    const entryKind = fileKind(entryPath);
    if (entryKind !== 'file')
      return { status: entryKind === 'unreadable' ? 'unreadable' : 'invalid' };
    let raw;
    try {
      raw = fs.readFileSync(entryPath, 'utf8');
    } catch (error) {
      return { status: error?.code === 'ENOENT' ? 'invalid' : 'unreadable' };
    }
    let entry;
    try {
      entry = JSON.parse(raw);
    } catch {
      return { status: 'invalid' };
    }
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return { status: 'invalid' };
    // Written by a newer build (after a downgrade): left alone until that build reads it again.
    if (Number.isInteger(entry.version) && entry.version > VERSION) return { status: 'unreadable' };
    let valid = false;
    try {
      valid = entry.version === VERSION && validEntry(entry, id);
    } catch {
      /* A field of the wrong type (an object whose toString throws, say) is damage, not an error. */
    }
    if (!valid) return { status: 'invalid' };
    const mdPath = path.join(dir, FILES.md);
    const pdfPath = path.join(dir, FILES.pdf);
    const kinds = [fileKind(mdPath), fileKind(pdfPath)];
    if (kinds.includes('unreadable')) return { status: 'unreadable' };
    if (kinds.some(kind => kind !== 'file')) return { status: 'invalid' };
    let kept;
    try {
      kept = {
        ...entry,
        url: text(entry.url, 2000),
        lastError: text(entry.lastError, MAX_ERROR_CHARS),
        plan: sanitizePlan(entry.plan),
        mdPath,
        pdfPath,
      };
      view(kept); // A damaged field reads as invalid here, never as a throw from list(), prune() or keep().
    } catch {
      return { status: 'invalid' };
    }
    if (entry.createdAt + retentionMs <= now() && !held.has(id))
      return { status: 'expired', entry: kept };
    return { status: 'ok', entry: kept };
  }

  /** The kept review with its file paths, or null unless it reads as ok. */
  function get(id) {
    const { status, entry } = read(id);
    return status === 'ok' ? entry : null;
  }

  function ids() {
    if (!root) return [];
    try {
      return fs.readdirSync(root).filter(name => ID_PATTERN.test(name));
    } catch {
      return [];
    }
  }

  function write(entry) {
    const { mdPath: _md, pdfPath: _pdf, ...stored } = entry;
    writeFileAtomic(path.join(folder(entry.id), FILES.entry), JSON.stringify(stored), {
      ifModeRefused: 'continue',
    });
  }

  /** Removes a kept review's folder; false when there is none. Throws when it exists but cannot be checked or removed. */
  function remove(id) {
    const dir = folder(id);
    if (!dir) return false;
    try {
      fs.lstatSync(dir);
    } catch (error) {
      if (error?.code === 'ENOENT') return false;
      throw error;
    }
    fs.rmSync(dir, { recursive: true, force: true });
    updated.delete(id);
    unknown.delete(id);
    return true;
  }

  /**
   * The ids of organization's kept reviews (ok) of one AVIT on one ServiceNow instance that are not held, other than
   * `except`. The same AVIT number on another instance is another record, and a review of another scope is somebody
   * else's, so neither is ever replaced from here.
   */
  function keptFor(avit, instance, organization, except = null) {
    const origin = httpsOrigin(instance);
    if (!origin || typeof avit !== 'string') return [];
    return ids().filter(id => {
      if (id === except || held.has(id)) return false;
      const entry = get(id);
      return (
        !!entry &&
        entry.avit === avit &&
        entry.instance === origin &&
        sameScope(entry.organization, organization)
      );
    });
  }

  /** Whether a readable kept review belongs to another scope than organization's. */
  function elsewhere(id, organization) {
    const entry = get(id);
    return !!entry && !sameScope(entry.organization, organization);
  }

  /**
   * Removes invalid (damaged or unfinished) and expired entries; returns how many were removed. Unreadable and
   * held entries, and names that are not ids, are left alone.
   */
  function prune() {
    let removed = 0;
    for (const id of ids()) {
      try {
        if (held.has(id) || !['invalid', 'expired'].includes(read(id).status)) continue;
        if (remove(id)) removed += 1;
      } catch {
        /* Tried again on the next prune. */
      }
    }
    return removed;
  }

  /**
   * Removes every kept review of organization of an AVIT on one instance that is not held, when a newer review of it starts its
   * write-back. Returns how many were removed; throws when one could not be removed.
   */
  function supersede(avit, instance, organization = null) {
    let removed = 0;
    for (const id of keptFor(avit, instance, organization)) if (remove(id)) removed += 1;
    return removed;
  }

  /**
   * Keeps a copy of the report and its PDF, replacing any older kept review of the same AVIT that is not held.
   * `instance` is the https origin of the ServiceNow instance the review was written for and `attachmentName` the
   * stamped name of its first attempt. Returns the entry as list() shows it, or null when kept reviews are off (no
   * directory). Throws when the review cannot be kept (invalid input, too many kept, or the disk).
   */
  function keep({
    avit,
    mdPath,
    pdfPath,
    disposition,
    url,
    plan,
    error,
    instance,
    attachmentName,
    organization = null,
  }) {
    if (!root) return null;
    if (typeof avit !== 'string' || !AVIT_PATTERN.test(avit)) throw new Error('Not an AVIT number');
    if (!DISPOSITIONS.has(disposition))
      throw new Error('Only TRUE POSITIVE and FALSE POSITIVE reviews can be kept');
    const origin = httpsOrigin(instance);
    if (!origin) throw new Error('The ServiceNow instance is not an https:// address');
    if (!stampedReviewName(avit, attachmentName))
      throw new Error(`Not a stamped Threatlint report name for ${avit}`);
    if (!regularFile(mdPath) || !regularFile(pdfPath))
      throw new Error('The report or its PDF is missing');
    prune();
    const replaced = keptFor(avit, origin, organization);
    // The limit counts one scope at a time, as its list shows it.
    if (ids().filter(id => !elsewhere(id, organization)).length - replaced.length >= maxEntries)
      throw new Error(
        `${maxEntries} reviews are already waiting for a ServiceNow update; retry or discard some first`,
      );
    const id = randomUUID();
    const dir = folder(id);
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    fs.mkdirSync(dir, { mode: 0o700 });
    let entry;
    try {
      for (const [from, name] of [
        [mdPath, FILES.md],
        [pdfPath, FILES.pdf],
      ]) {
        const to = path.join(dir, name);
        fs.copyFileSync(from, to, fs.constants.COPYFILE_EXCL);
        fs.chmodSync(to, 0o600);
      }
      const at = now();
      entry = {
        version: VERSION,
        id,
        avit,
        disposition,
        url: /^https:\/\//.test(url || '') ? text(url, 2000) : '',
        instance: origin,
        attachmentName,
        createdAt: at,
        updatedAt: at,
        attempts: 1,
        lastError: text(error, MAX_ERROR_CHARS),
        // Once an error says a PATCH may have been applied, every later retry asks first, whatever it failed with.
        // Read from the whole error: the phrase ends it, so cutting it to MAX_ERROR_CHARS could drop it.
        outcomeUnknown: text(error, Infinity).includes(OUTCOME_UNKNOWN),
        plan: sanitizePlan(plan),
        ...(organization ? { organization } : {}),
      };
      write(entry);
    } catch (failure) {
      fs.rmSync(dir, { recursive: true, force: true });
      throw failure;
    }
    // Only after the new review is complete: a failed keep leaves the older one in place.
    for (const older of keptFor(avit, origin, organization, id)) {
      try {
        remove(older);
      } catch {
        /* Removed by the next keep or supersede of this AVIT. */
      }
    }
    return view(entry);
  }

  /** Records another failed attempt; returns the updated entry as list() shows it, or null when it is gone. */
  function recordFailure(id, error) {
    // Before any read or write, so the doubt survives a failure to record it (a full disk, an I/O error).
    if (folder(id) && text(error, Infinity).includes(OUTCOME_UNKNOWN)) unknown.add(id);
    const entry = get(id);
    if (!entry) return null;
    // view(entry) before the new error replaces lastError: an entry from before outcomeUnknown was stored derives it
    // from its old lastError, and that must not be lost either.
    const wasUnknown = view(entry).outcomeUnknown;
    entry.attempts += 1;
    entry.updatedAt = now();
    entry.lastError = text(error, MAX_ERROR_CHARS);
    entry.outcomeUnknown = wasUnknown || text(error, Infinity).includes(OUTCOME_UNKNOWN);
    write(entry);
    return view(entry);
  }

  /**
   * Marks a kept review whose update is already on the AVIT but whose folder could not be removed, so it is never
   * retried (a retry would write the work note or closure again): only discarded. The mark holds for this process
   * even when it cannot be written to disk. Returns the entry as list() shows it, or null when it is gone or the
   * mark could not be written. Never throws.
   */
  function markUpdated(id, error) {
    if (!folder(id)) return null;
    updated.add(id);
    try {
      const entry = get(id);
      if (!entry) return null;
      entry.updatedAt = now();
      entry.lastError = text(error, MAX_ERROR_CHARS);
      entry.alreadyUpdated = true;
      write(entry);
      return view(entry);
    } catch {
      return null;
    }
  }

  /** Every kept review `shown(entry)` accepts, newest first. Invalid and expired entries are removed first. */
  function list(shown = () => true) {
    prune();
    return ids()
      .map(get)
      .filter(entry => entry && shown(entry))
      .sort((a, b) => b.createdAt - a.createdAt)
      .map(view);
  }

  return {
    keep,
    get,
    status: id => read(id).status,
    /**
     * The kept review as list() shows it, or null when it is not kept (ok). Takes an id, or an entry get() returned
     * (so a caller's checks describe the entry it acts on, not a second read).
     */
    describe: target => {
      const entry = typeof target === 'string' ? get(target) : target;
      return entry ? view(entry) : null;
    },
    recordFailure,
    markUpdated,
    remove,
    prune,
    supersede,
    list,
    hold: id => {
      if (folder(id)) held.add(id);
    },
    release: id => {
      held.delete(id);
    },
    get enabled() {
      return !!root;
    },
  };
}

module.exports = {
  createPendingWritebacks,
  RETENTION_DAYS,
  MAX_ENTRIES,
  OUTCOME_UNKNOWN,
};
