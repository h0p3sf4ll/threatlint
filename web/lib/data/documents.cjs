'use strict';

/**
 * The documents repository: where the web gateway keeps its JSON document stores (identities.json,
 * organizations.json, organization-operations.json and, per company scope, access.json and
 * integration-management.json). Each store serializes its whole state to text and hands it to an adapter:
 *
 * - The file adapter (the default, and the only one the desktop Workbench uses) is exactly the behavior
 *   the stores had before: existsSync and readFileSync to read, a private 0700 parent directory and
 *   writeFileAtomic to replace the file.
 * - The Postgres adapter serves reads from a snapshot loaded at startup and saves writes behind the
 *   request to the documents table, so every store keeps its synchronous API.
 *
 * Documents are named by their root-relative POSIX path ('identities.json',
 * 'management/organizations/<sha256>/access.json'). A path outside the root is refused. Encryption key
 * files (integration-management.key) and the gateway lock are never documents: they stay on disk.
 */
const fs = require('node:fs');
const path = require('node:path');
const { writeFileAtomic } = require('../atomic-file.cjs');

/**
 * The gateway's document files, root-relative. A '*' segment matches one directory name; these are the
 * files the stores read, so a snapshot import finds every one that already exists.
 */
const GATEWAY_DOCUMENTS = Object.freeze([
  'identities.json',
  'organizations.json',
  'organization-operations.json',
  'management/organizations/*/access.json',
  'management/organizations/*/integration-management.json',
  'management/personal/*/access.json',
  'management/personal/*/integration-management.json',
]);

/** A '*' segment matches a plain directory name: no dot files, separators or control characters. */
const SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Saves a batch of documents in one statement: every row of the batch lands, or none does. */
const UPSERT = `INSERT INTO documents (name, version, body, updated_at)
SELECT batch.name, 1, batch.body, now()
FROM unnest($1::text[], $2::text[]) AS batch (name, body)
ON CONFLICT (name) DO UPDATE
SET version = documents.version + 1, body = EXCLUDED.body, updated_at = EXCLUDED.updated_at`;
const IMPORT = `INSERT INTO documents (name, version, body, updated_at)
VALUES ($1, 1, $2, now())
ON CONFLICT (name) DO NOTHING
RETURNING name`;

function sizeError(file, maxBytes) {
  return new Error(`${file} is not a regular document of at most ${maxBytes} bytes`);
}

/** Whether file lies strictly inside directory (lexically, after resolving both). */
function within(directory, file) {
  const relative = path.relative(path.resolve(directory), path.resolve(file));
  return (
    !!relative &&
    relative !== '..' &&
    !relative.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(relative)
  );
}

/**
 * The root-relative POSIX name of a document file. Throws when the file is the root itself or lies
 * outside it, so a store can never read or write a row that belongs to no file under the state directory.
 */
function documentKey(root, file) {
  if (typeof root !== 'string' || !path.isAbsolute(root))
    throw new TypeError('The documents root must be an absolute directory');
  if (typeof file !== 'string' || !file) throw new TypeError('A document file path is required');
  if (!within(root, file))
    throw new Error(`Refusing document ${file}: it is outside the document root ${root}`);
  return path.relative(path.resolve(root), path.resolve(file)).split(path.sep).join('/');
}

/** Text a document row can hold: Postgres text refuses NUL, and JSON never needs it unescaped. */
function documentText(file, text) {
  if (typeof text !== 'string') throw new TypeError(`Document ${file} must be serialized text`);
  if (text.includes('\u0000'))
    throw new Error(`Document ${file} contains a NUL character, which the database cannot store`);
  return text;
}

/**
 * Reads and writes documents as files, exactly as the gateway stores always have: read() returns null
 * for a missing file, and with maxBytes first requires a regular file of at most that size; write()
 * creates the parent directory (0700) and replaces the file atomically at 0600. `ifModeRefused` is
 * passed to writeFileAtomic. fs is reached through the shared node:fs object at call time, so test spies
 * see every step.
 */
function createFileDocuments() {
  return Object.freeze({
    kind: 'file',
    read(file, { maxBytes } = {}) {
      if (!fs.existsSync(file)) return null;
      if (maxBytes !== undefined) {
        const stat = fs.statSync(file);
        if (!stat.isFile() || stat.size > maxBytes) throw sizeError(file, maxBytes);
      }
      return fs.readFileSync(file, 'utf8');
    },
    write(file, text, { ifModeRefused } = {}) {
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      writeFileAtomic(file, text, { ifModeRefused });
    },
  });
}

/** The given adapter, or the file adapter when none is given. A store calls this with its option. */
function documentsOption(documents) {
  if (documents === undefined) return createFileDocuments();
  if (typeof documents?.read !== 'function' || typeof documents.write !== 'function')
    throw new TypeError(
      'documents must be a documents adapter with read(file) and write(file, text)',
    );
  return documents;
}

/** Lists the existing files under root that match the root-relative patterns, sorted by name. */
function matchingFiles(root, patterns) {
  const found = new Set();
  const walk = (directory, segments) => {
    const [segment, ...rest] = segments;
    let names;
    if (segment === '*') {
      try {
        names = fs.readdirSync(directory).filter(name => SEGMENT.test(name));
      } catch (error) {
        if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return;
        throw error;
      }
    } else names = [segment];
    for (const name of names) {
      const candidate = path.join(directory, name);
      let stat;
      try {
        stat = fs.statSync(candidate);
      } catch (error) {
        if (error.code === 'ENOENT' || error.code === 'ENOTDIR') continue;
        throw error;
      }
      if (rest.length) {
        if (stat.isDirectory()) walk(candidate, rest);
      } else if (stat.isFile()) found.add(candidate);
    }
  };
  for (const pattern of patterns) {
    if (
      typeof pattern !== 'string' ||
      !pattern ||
      pattern.split('/').some(segment => segment !== '*' && !SEGMENT.test(segment))
    )
      throw new TypeError(`Invalid document pattern: ${JSON.stringify(pattern)}`);
    walk(root, pattern.split('/'));
  }
  return [...found].sort();
}

/**
 * Loads every row of the documents table and, the first time a document is used with the database,
 * imports it from its file under root: a file whose name has no row yet is inserted as it is, and a row
 * that exists is never overwritten (not even by a newer file). All imports of one start commit together
 * in one transaction, so a failed start imports nothing. The files themselves are left in place, and
 * once imported they are no longer read. A file that resolves outside root (through a symbolic link) is
 * refused, which stops the import. Resolves to Map<name, text>, the snapshot createPgDocuments serves.
 */
async function loadDocumentSnapshot(db, { root, files = GATEWAY_DOCUMENTS } = {}) {
  if (typeof db?.query !== 'function' || typeof db.transaction !== 'function')
    throw new TypeError('A database with query() and transaction() is required');
  if (typeof root !== 'string' || !path.isAbsolute(root))
    throw new TypeError('The documents root must be an absolute directory');
  if (!Array.isArray(files)) throw new TypeError('files must be an array of document patterns');
  const snapshot = new Map();
  const { rows } = await db.query('SELECT name, body FROM documents', []);
  for (const row of rows) snapshot.set(row.name, row.body);
  const missing = matchingFiles(root, files)
    .map(file => ({ file, name: documentKey(root, file) }))
    .filter(({ name }) => !snapshot.has(name));
  if (!missing.length) return snapshot;
  // Every file is checked and read before the transaction begins, which never waits on the disk.
  const realRoot = fs.realpathSync(root);
  const imports = missing.map(({ file, name }) => {
    const real = fs.realpathSync(file);
    if (!within(realRoot, real))
      throw new Error(
        `Refusing to import ${name} into the database: it resolves outside ${root}. Replace the link with the file itself.`,
      );
    return { name, text: documentText(name, fs.readFileSync(real, 'utf8')) };
  });
  const imported = await db.transaction(async client => {
    const result = new Map();
    for (const { name, text } of imports) {
      const inserted = await client.query(IMPORT, [name, text]);
      if (inserted.rows.length) {
        result.set(name, text);
        continue;
      }
      // Another gateway imported it first: its row wins, as any existing row does.
      const current = await client.query('SELECT body FROM documents WHERE name = $1', [name]);
      if (!current.rows.length)
        throw new Error(`Document ${name} could not be imported or read back from the database`);
      result.set(name, current.rows[0].body);
    }
    return result;
  });
  for (const [name, text] of imported) snapshot.set(name, text);
  return snapshot;
}

/**
 * Serves documents from the database. Reads are synchronous, from the snapshot plus every write made
 * since (read-your-writes). Writes are saved behind the caller, in order: all writes waiting when a save
 * starts go to the database together in one statement, the newest text of each document winning, so the
 * table only ever moves from one state the gateway was in to a later one. Only one save runs at a time.
 * A failed save is retried with exponential backoff (initialDelayMs doubling up to maxDelayMs) and never
 * drops a write; every failure, and the recovery after one, is logged through log. status() reports what
 * is waiting and the last error. flush() resolves once every write made before it settles is saved, and
 * rejects, naming the cause, when a save it starts fails (the background retries continue). File options
 * such as ifModeRefused do not apply to rows.
 */
function createPgDocuments({
  db,
  root,
  snapshot,
  initialDelayMs = 250,
  maxDelayMs = 30_000,
  timers = { setTimeout, clearTimeout },
  now = Date.now,
  log = message => console.error(message),
} = {}) {
  if (typeof db?.query !== 'function') throw new TypeError('A database with query() is required');
  if (typeof root !== 'string' || !path.isAbsolute(root))
    throw new TypeError('The documents root must be an absolute directory');
  if (!(snapshot instanceof Map))
    throw new TypeError('A document snapshot from loadDocumentSnapshot is required');
  if (
    !Number.isSafeInteger(initialDelayMs) ||
    initialDelayMs < 1 ||
    !Number.isSafeInteger(maxDelayMs) ||
    maxDelayMs < initialDelayMs
  )
    throw new TypeError('Retry delays must be whole milliseconds, the maximum at least the first');
  const documents = new Map(snapshot);
  // Writes not yet sent, in first-write order, newest text per document; and the batch being saved.
  let queued = new Map(),
    sending = null,
    inFlight = null,
    scheduled = false,
    retryTimer = null,
    failures = 0,
    lastError = null,
    lastErrorAt = null,
    lastSavedAt = null;

  const pending = () => {
    if (!sending) return queued.size;
    let count = sending.size;
    for (const name of queued.keys()) if (!sending.has(name)) count++;
    return count;
  };

  function save() {
    const batch = queued;
    queued = new Map();
    sending = batch;
    // The query starts on a later tick, so inFlight is set before any outcome is handled.
    const run = Promise.resolve()
      .then(() => db.query(UPSERT, [[...batch.keys()], [...batch.values()]]))
      .then(
        () => {
          sending = null;
          inFlight = null;
        },
        error => {
          sending = null;
          inFlight = null;
          // Put the batch back under any newer writes: nothing is lost and the newest text still wins.
          const merged = new Map(batch);
          for (const [name, text] of queued) merged.set(name, text);
          queued = merged;
          throw error;
        },
      );
    inFlight = run;
    run.then(saved, failed);
    return run;
  }
  function saved() {
    if (failures)
      log(`Gateway documents are saved to the database again after ${failures} failed attempt(s)`);
    failures = 0;
    lastError = null;
    lastErrorAt = null;
    lastSavedAt = now();
    kick();
  }
  function failed(error) {
    failures++;
    lastError = error?.message ? String(error.message) : String(error);
    lastErrorAt = now();
    const delay = Math.min(maxDelayMs, initialDelayMs * 2 ** Math.min(failures - 1, 30));
    // The retry is armed before anything else can fail, so a write is never left without one.
    if (retryTimer) timers.clearTimeout(retryTimer);
    retryTimer = timers.setTimeout(() => {
      retryTimer = null;
      kick();
    }, delay);
    retryTimer?.unref?.();
    log(
      `Gateway documents could not be saved to the database (attempt ${failures}; ${pending()} document(s) waiting; retrying in ${delay} ms): ${lastError}`,
    );
  }
  /** Starts a save on the next microtask, so writes made in the same turn share one statement. */
  function kick() {
    if (scheduled || inFlight || retryTimer || !queued.size) return;
    scheduled = true;
    queueMicrotask(() => {
      scheduled = false;
      if (!inFlight && !retryTimer && queued.size) save();
    });
  }

  return Object.freeze({
    kind: 'postgres',
    read(file, { maxBytes } = {}) {
      const name = documentKey(root, file);
      if (!documents.has(name)) return null;
      const text = documents.get(name);
      if (maxBytes !== undefined && Buffer.byteLength(text, 'utf8') > maxBytes)
        throw sizeError(file, maxBytes);
      return text;
    },
    write(file, text) {
      const name = documentKey(root, file);
      documentText(file, text);
      documents.set(name, text);
      queued.set(name, text);
      kick();
    },
    async flush() {
      while (inFlight || queued.size) {
        if (retryTimer) {
          timers.clearTimeout(retryTimer);
          retryTimer = null;
        }
        if (inFlight) {
          // A save already under way: its failure is retried right here, without the backoff wait.
          await inFlight.catch(() => {});
          continue;
        }
        try {
          await save();
        } catch (error) {
          throw new Error(
            `${pending()} gateway document(s) could not be saved to the database: ${lastError || error?.message || error}`,
            { cause: error },
          );
        }
      }
    },
    status() {
      return {
        kind: 'postgres',
        documents: documents.size,
        pending: pending(),
        saving: !!sending,
        failures,
        lastError,
        lastErrorAt,
        lastSavedAt,
      };
    },
  });
}

module.exports = {
  GATEWAY_DOCUMENTS,
  createFileDocuments,
  createPgDocuments,
  documentKey,
  documentsOption,
  loadDocumentSnapshot,
};
