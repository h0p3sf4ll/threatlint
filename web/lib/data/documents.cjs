'use strict';

/**
 * The documents repository: where the web gateway keeps its JSON document stores (identities.json,
 * organizations.json, organization-operations.json, management/invitations.json and its daily
 * archives (management/invitations-archive/<YYYY-MM-DD>/invitations.json) and, per company
 * scope, access.json and integration-management.json). Each store serializes its whole state to text
 * and hands it to an adapter:
 *
 * - The file adapter (the default, and the only one the desktop Workbench uses) is exactly the behavior
 *   the stores had before: existsSync and readFileSync to read, a private 0700 parent directory and
 *   writeFileAtomic to replace the file.
 * - The Postgres adapter serves reads from a snapshot loaded at startup and saves writes behind the
 *   request to the documents table, so every store keeps its synchronous API. Saves run on the gateway
 *   lock's own connection (database.cjs lockedQuery), so they stop the moment this gateway loses the
 *   lock. While saves are failing, or the lock is not held, it refuses new writes (HTTP 503), so a change
 *   the database cannot store is never reported as done.
 *
 * Documents are named by their root-relative POSIX path ('identities.json',
 * 'management/organizations/<sha256>/access.json'). A path outside the root is refused. Encryption key
 * files (integration-management.key) and the gateway lock are never documents: they stay on disk.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { writeFileAtomic } = require('../atomic-file.cjs');
const { HttpError } = require('../http.cjs');

/**
 * The gateway's document files, root-relative. A '*' segment matches one directory name; these are the
 * files the stores read, so a snapshot import finds every one that already exists.
 */
const GATEWAY_DOCUMENTS = Object.freeze([
  'identities.json',
  'organizations.json',
  'organization-operations.json',
  'management/invitations.json',
  'management/invitations-archive/*/invitations.json',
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
SET version = documents.version + 1, body = EXCLUDED.body, updated_at = EXCLUDED.updated_at
RETURNING name, version`;
const ROWS = 'SELECT name, body, version, updated_at FROM documents';
const IMPORT = `INSERT INTO documents (name, version, body, updated_at)
VALUES ($1, 1, $2, now())
ON CONFLICT (name) DO NOTHING
RETURNING version`;
/** Replaces a row with its changed file, only while the row is still at the version that was read. */
const REIMPORT = `UPDATE documents SET version = version + 1, body = $2, updated_at = now()
WHERE name = $1 AND version = $3
RETURNING version`;
/**
 * Records where a row came from (migrations 0004_documents_imports and 0005): the sha256 of the file
 * text it was imported from, the row version that import left and the file's modification time.
 * version is null when the row already differed from the file when this was recorded, so no later
 * change of that file can be taken as its successor.
 */
const RECORD_IMPORT = `INSERT INTO documents_imports (name, sha256, version, imported_at, file_mtime_ns)
VALUES ($1, $2, $3, now(), $4)
ON CONFLICT (name) DO UPDATE
SET sha256 = EXCLUDED.sha256, version = EXCLUDED.version, imported_at = EXCLUDED.imported_at,
file_mtime_ns = EXCLUDED.file_mtime_ns`;
const IMPORT_RECORDS =
  'SELECT name, sha256, version, imported_at, file_mtime_ns FROM documents_imports';

/** The row versions a snapshot was loaded with (name -> version text), for createPgDocuments. */
const SNAPSHOT_VERSIONS = new WeakMap();
/** Lock states in which the database refuses this gateway's saves (database.cjs lockState). */
const LOCK_REFUSED = new Set(['lost', 'superseded', 'closed']);

/** At most this many document names are spelled out in one operator message. */
const NAMES_SHOWN = 10;
/**
 * The file, directly in the documents root (the state directory), in which an operator confirms that
 * record files changed since their import are imported again: it holds the code the refused start gave.
 */
const REIMPORT_CONFIRMATION = 'documents-reimport';
/** A confirmation file is a few bytes; anything larger is not one. */
const CONFIRMATION_MAX_BYTES = 256;
/** How far the gateway host's and the database server's clocks may differ (file times vs rows). */
const CLOCK_TOLERANCE_MS = 60_000;

function sizeError(file, maxBytes) {
  return new Error(`${file} is not a regular document of at most ${maxBytes} bytes`);
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

/** 'a, b and 3 more': names for a log line or an error, never unbounded. */
function nameList(names) {
  const shown = names.slice(0, NAMES_SHOWN).join(', ');
  return names.length > NAMES_SHOWN ? `${shown} and ${names.length - NAMES_SHOWN} more` : shown;
}

/**
 * The refusal of a write the database cannot store right now. Routes answer it as 503; the store that
 * called write() has changed nothing, because every store writes before it updates its own state.
 */
function unavailable() {
  return Object.assign(
    new HttpError('The database is unavailable; nothing was changed. Try again shortly.', 503),
    { code: 'database_unavailable', retryAfter: 5 },
  );
}

/**
 * The refusal to start when a record's file and its database copy both changed since the import
 * (reason 'both'); or its file changed but is not newer than the file imported (reason 'older': a file
 * restored from an older backup must never roll a record back); or its file changed and is newer, while
 * its database copy did not (reason 'changed'): the gateway may have run from that file in between, or
 * it may be an older copy restored without its file time, and only an operator can tell. `conflicts`
 * is [{ name, reason }]; `confirmation` is { code, file, found } for the 'changed' records: the code
 * that confirms importing them again, the file to write it into, and the code that file holds now.
 */
function conflictError(root, conflicts, confirmation) {
  const named = reason => conflicts.filter(item => item.reason === reason).map(item => item.name);
  const both = named('both'),
    older = named('older'),
    changed = named('changed');
  const stale =
    confirmation?.found !== null && confirmation?.found !== undefined
      ? ` ${confirmation.file} holds another code, so it confirms nothing now: it was written for an earlier state of the database, or is not a confirmation.`
      : '';
  const found = [
    ...(both.length
      ? [
          `Gateway records changed both in the database and in their files under ${root} since the files were imported: ${nameList(both)}. ` +
            'The gateway probably ran from files (without THREATLINT_DATABASE_URL, or an earlier release) while the database copy was also changed.',
        ]
      : []),
    ...(older.length
      ? [
          `Gateway record files under ${root} differ from the files imported into the database but are not newer than them: ${nameList(older)}. ` +
            'They were probably restored from an older backup; importing them would undo later changes.',
        ]
      : []),
    ...(changed.length
      ? [
          `Gateway record files under ${root} changed after they were imported into the database, while their database copies did not: ${nameList(changed)}. ` +
            'Either the gateway ran from these files in between (an earlier release after a rollback, or a start without THREATLINT_DATABASE_URL) and they hold its later changes, ' +
            'or they were copied back from a backup, and importing them would undo later changes (a removed member would be back). ' +
            `Only if the gateway ran from them, import them again: write ${confirmation.code} into ${confirmation.file} and start the gateway again. ` +
            `The code confirms the files for the database as it is now, and nothing after the next change to it.${stale}`,
        ]
      : []),
  ];
  return Object.assign(
    new Error(
      `${found.join(' ')} ` +
        'Nothing was imported. Choose one copy of each record, then start the gateway again: to keep the database copy, rename the file ' +
        "(for example to identities.json.superseded); to keep the file, delete the database copy (DELETE FROM documents WHERE name = 'identities.json'). " +
        'See "Files changed after the import" in deploy/postgres/README.md.',
    ),
    {
      code: 'documents_conflict',
      documents: conflicts.map(item => item.name),
      ...(changed.length ? { reimportCode: confirmation.code } : {}),
    },
  );
}

/**
 * The end of a gateway that took its database lock back and found records changed meanwhile: another
 * gateway used the database, so this one's snapshot is stale (database.cjs then stops the gateway).
 */
function supersededError(names) {
  return Object.assign(
    new Error(
      `This gateway lost its database lock and its records changed in the database meanwhile (${nameList(names)}), so another gateway used the database. ` +
        'It refuses every change from now on and stops, so that it never serves or saves records another gateway changed; a restart loads them again. ' +
        'See "One gateway per database" in deploy/postgres/README.md.',
    ),
    { code: 'gateway_superseded', documents: [...names] },
  );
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
 * Whether a file is newer than the one its import record was taken from: by the file times when the
 * record has one (both by the gateway host's clock), else (a record kept before file times were) newer
 * than the import by more than the allowed clock difference.
 */
function newerThanImport(record, mtimeMs, mtimeNs) {
  if (record.file_mtime_ns !== null && record.file_mtime_ns !== undefined) {
    try {
      return mtimeNs > BigInt(record.file_mtime_ns);
    } catch {
      return false;
    }
  }
  const importedAt = new Date(record.imported_at).getTime();
  return Number.isFinite(importedAt) && mtimeMs > importedAt + CLOCK_TOLERANCE_MS;
}

/**
 * Decides, for one document file that has a row, what a start does with it. `record` is its
 * documents_imports row (or undefined), `row` its documents row, `text`, `mtimeMs` and `mtimeNs` (a
 * bigint) the file now, `confirmed` whether an operator confirmed importing changed files again:
 * - 'keep': the row wins. The file is unchanged since it was imported.
 * - 'reimport': the file changed after its import, is newer than the imported file, the row was not
 *   written since, and the operator confirmed that the gateway ran from the file in between.
 * - 'conflict': both changed since the import, or a row with no import record is older than its file
 *   (reason 'both'); or the file changed but is not newer than the imported one, as a file restored
 *   from an older backup is (reason 'older'); or, unconfirmed, the file changed and is newer while the
 *   row did not (reason 'changed'). A file time proves nothing on its own: an older copy restored
 *   without its time (cp without -p) is as new as a change the gateway made while it ran from files.
 * - 'record': the row is kept and its provenance recorded, as `version` (null when they differ).
 */
function importDecision({ record, row, text, hash, mtimeMs, mtimeNs, confirmed }) {
  if (record && record.sha256 === hash) return { action: 'keep' };
  if (row.body === text) return { action: 'record', version: row.version };
  if (record) {
    if (String(record.version) !== String(row.version))
      return { action: 'conflict', reason: 'both' };
    if (!newerThanImport(record, mtimeMs, mtimeNs)) return { action: 'conflict', reason: 'older' };
    return confirmed ? { action: 'reimport' } : { action: 'conflict', reason: 'changed' };
  }
  // No import record: a row from before records were kept, or one the gateway created with no file.
  // A file written after the row's last save holds changes the row never saw. The row's time is the
  // database server's clock and the file's the gateway host's, so a minute of difference is allowed.
  const updatedAt = new Date(row.updated_at).getTime();
  return Number.isFinite(updatedAt) && mtimeMs <= updatedAt + CLOCK_TOLERANCE_MS
    ? { action: 'record', version: null }
    : { action: 'conflict', reason: 'both' };
}

/**
 * The code that confirms importing changed files again, derived from the database as a start found
 * it: every row's version and every import record. It therefore confirms that state only: any save by
 * the gateway, and any import, changes it, so a confirmation that outlived its start (one copied back
 * with a backup of the state directory) never applies to a later state.
 */
function reimportCode(rows, records) {
  const hash = crypto.createHash('sha256');
  for (const name of [...rows.keys()].sort())
    hash.update(`row\u0000${name}\u0000${String(rows.get(name).version)}\n`, 'utf8');
  for (const name of [...records.keys()].sort()) {
    const record = records.get(name);
    hash.update(
      `import\u0000${name}\u0000${record.sha256}\u0000${String(record.version)}\u0000${String(record.file_mtime_ns ?? null)}\n`,
      'utf8',
    );
  }
  return hash.digest('hex').slice(0, 20);
}

/**
 * The confirmation an operator left in root: { file, code }, code being its trimmed text, or null when
 * it is not a small regular file (a link is never followed). Null when there is no such file.
 */
function confirmationIn(root) {
  const file = path.join(root, REIMPORT_CONFIRMATION);
  let stat;
  try {
    stat = fs.lstatSync(file);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return null;
    throw error;
  }
  if (!stat.isFile() || stat.size > CONFIRMATION_MAX_BYTES) return { file, code: null };
  return { file, code: fs.readFileSync(file, 'utf8').trim() };
}

/**
 * Loads every row of the documents table and brings it up to date with the document files under root:
 * - a file whose name has no row yet is imported as it is (the first start with a database);
 * - a file that changed since it was imported (sha256 recorded in documents_imports) and is newer than
 *   the imported file, while its row was not written since that import, is a conflict (the start is
 *   refused) until an operator confirms that the gateway ran from files in between (a rollback, or
 *   THREATLINT_DATABASE_URL unset): the refusal gives a code, valid for the database as it is, and the
 *   operator writes it into root/documents-reimport. The next start then imports those files again,
 *   logs it and deletes the confirmation. Nothing else can tell such a file from an older copy restored
 *   without its file time, which must never roll a record back;
 * - a file that changed while its row changed too, or that changed but is not newer than the imported
 *   file (restored from an older backup), is a conflict that no confirmation resolves;
 * - otherwise the row wins and the file is left alone.
 * A refused start imports nothing, and its error (code 'documents_conflict') names the documents and
 * how to resolve them. All imports of one start commit together in one transaction, so a failed start
 * imports nothing. The record files are never changed. A file that resolves outside root (through a
 * symbolic link) is refused when it would be imported. Resolves to Map<name, text>, the snapshot
 * createPgDocuments serves.
 */
async function loadDocumentSnapshot(
  db,
  { root, files = GATEWAY_DOCUMENTS, log = message => console.error(message) } = {},
) {
  if (typeof db?.query !== 'function' || typeof db.transaction !== 'function')
    throw new TypeError('A database with query() and transaction() is required');
  if (typeof root !== 'string' || !path.isAbsolute(root))
    throw new TypeError('The documents root must be an absolute directory');
  if (!Array.isArray(files)) throw new TypeError('files must be an array of document patterns');
  const snapshot = new Map();
  const rows = new Map();
  // Each row's version as loaded, then as this start leaves it: the adapter checks them after a lost
  // database lock is taken back.
  const versions = new Map();
  SNAPSHOT_VERSIONS.set(snapshot, versions);
  const version = value => (value === null || value === undefined ? null : String(value));
  for (const row of (await db.query(ROWS, [])).rows) {
    snapshot.set(row.name, row.body);
    rows.set(row.name, row);
    versions.set(row.name, version(row.version));
  }
  const found = matchingFiles(root, files).map(file => ({ file, name: documentKey(root, file) }));
  if (!found.length) return snapshot;
  const records = new Map(
    (await db.query(IMPORT_RECORDS, [])).rows.map(record => [record.name, record]),
  );
  const code = reimportCode(rows, records);
  const confirmation = confirmationIn(root);
  const confirmed = confirmation?.code === code;
  // Every file is checked and read before the transaction begins, which never waits on the disk.
  const realRoot = fs.realpathSync(root);
  const imports = [],
    reimports = [],
    recorded = [],
    conflicts = [];
  for (const { file, name } of found) {
    const row = rows.get(name);
    const real = fs.realpathSync(file);
    if (!within(realRoot, real)) {
      // A row is served as it is; only a file that would be imported must be inside the root.
      if (row) continue;
      throw new Error(
        `Refusing to import ${name} into the database: it resolves outside ${root}. Replace the link with the file itself.`,
      );
    }
    const text = fs.readFileSync(real, 'utf8');
    const hash = sha256(text);
    const stat = fs.statSync(real, { bigint: true });
    const mtimeNs = stat.mtimeNs;
    const fileTime = mtimeNs.toString();
    if (!row) {
      imports.push({ name, text: documentText(name, text), hash, fileTime });
      continue;
    }
    const decision = importDecision({
      record: records.get(name),
      row,
      text,
      hash,
      mtimeMs: Number(stat.mtimeMs),
      mtimeNs,
      confirmed,
    });
    if (decision.action === 'reimport')
      reimports.push({ name, text: documentText(name, text), hash, fileTime, read: row.version });
    else if (decision.action === 'record')
      recorded.push({ name, hash, fileTime, version: decision.version });
    else if (decision.action === 'conflict') conflicts.push({ name, reason: decision.reason });
  }
  if (conflicts.length)
    throw conflictError(root, conflicts, {
      code,
      file: path.join(root, REIMPORT_CONFIRMATION),
      // A link or an oversized file found there is named too: it is not a confirmation.
      found: confirmation && !confirmed ? (confirmation.code ?? '') : null,
    });
  // A confirmation is spent by the start it applied to (its code no longer matches once anything
  // changed); one that matches nothing now is left for the operator, and said so.
  const spend = () => {
    if (!confirmation) return;
    if (!confirmed) {
      log(
        `Ignored ${confirmation.file}: it does not hold the code for the database as it is now, so it confirms nothing. Delete it.`,
      );
      return;
    }
    try {
      fs.rmSync(confirmation.file, { force: true });
    } catch (error) {
      log(`Could not delete ${confirmation.file} after it was used: ${error.message}. Delete it.`);
    }
  };
  if (!imports.length && !reimports.length && !recorded.length) {
    spend();
    return snapshot;
  }
  const imported = await db.transaction(async client => {
    const result = new Map();
    for (const { name, text, hash, fileTime } of imports) {
      const inserted = await client.query(IMPORT, [name, text]);
      if (inserted.rows.length) {
        result.set(name, { text, version: version(inserted.rows[0].version) });
        await client.query(RECORD_IMPORT, [
          name,
          hash,
          version(inserted.rows[0].version),
          fileTime,
        ]);
        continue;
      }
      // Another gateway imported it first: its row wins, as any existing row does.
      const current = await client.query('SELECT body, version FROM documents WHERE name = $1', [
        name,
      ]);
      if (!current.rows.length)
        throw new Error(`Document ${name} could not be imported or read back from the database`);
      result.set(name, { text: current.rows[0].body, version: version(current.rows[0].version) });
    }
    for (const { name, text, hash, fileTime, read } of reimports) {
      const updated = await client.query(REIMPORT, [name, text, version(read)]);
      if (!updated.rows.length)
        throw new Error(
          `Document ${name} changed in the database while it was being imported again; start the gateway again`,
        );
      result.set(name, { text, version: version(updated.rows[0].version) });
      await client.query(RECORD_IMPORT, [name, hash, version(updated.rows[0].version), fileTime]);
    }
    for (const { name, hash, fileTime, version: kept } of recorded)
      await client.query(RECORD_IMPORT, [name, hash, version(kept), fileTime]);
    return result;
  });
  for (const [name, { text, version: saved }] of imported) {
    snapshot.set(name, text);
    versions.set(name, saved);
  }
  if (reimports.length)
    log(
      `Imported again from their files, as confirmed in ${confirmation.file}; they changed after their import while the database copy did not: ${nameList(reimports.map(({ name }) => name))}`,
    );
  spend();
  return snapshot;
}

/**
 * Serves documents from the database. Reads are synchronous, from the snapshot plus every write made
 * since (read-your-writes). Writes are saved behind the caller, in order: all writes waiting when a save
 * starts go to the database together in one statement, the newest text of each document winning, so the
 * table only ever moves from one state the gateway was in to a later one. Only one save runs at a time,
 * on the gateway lock's own connection when the database has one (db.lockedQuery), so no save lands
 * once another gateway could have taken over. A failed save is retried with exponential backoff
 * (initialDelayMs doubling up to maxDelayMs) and never drops a write; every failure, and the recovery
 * after one, is logged through log. status() reports what is waiting and the last error, unsaved()
 * names the documents waiting.
 *
 * flush() resolves once every write made before it settles is saved, and rejects, naming the cause,
 * when a save it starts fails (the background retries continue). flush({ retryForMs }) keeps retrying
 * with backoff instead, and settles within retryForMs whatever the database does: a save still without
 * an answer then is given up on (it may still land), so a stopping gateway can report what is unsaved
 * before it is killed. File options such as ifModeRefused do not apply to rows.
 *
 * A write is refused (HttpError 503, code 'database_unavailable') while the last save failed, while a
 * write has waited maxUnsavedMs without being saved, or while the database reports its gateway lock
 * lost or taken by another gateway: the change is then not made at all, so no caller reports a change
 * that the database cannot store. The remaining window is a write accepted before the failure shows
 * (a database that stops answering without closing the lock connection is noticed by the lock check
 * within about 7 s): it is kept in memory and saved when the database answers again, and lost only if
 * the gateway stops or crashes first (a stop retries the save first and reports what it could not save).
 * The gateway answers a sign-out, a role change or a member removal only after a bounded flush, so
 * such a change in that window is reported as not saved yet (web-server.cjs saved()).
 *
 * After a lost lock is taken back, the rows are compared with the versions this adapter last loaded or
 * saved; a row that another gateway changed meanwhile supersedes this gateway (db.onRelock).
 */
function createPgDocuments({
  db,
  root,
  snapshot,
  initialDelayMs = 250,
  maxDelayMs = 30_000,
  maxUnsavedMs = 15_000,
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
  if (!Number.isSafeInteger(maxUnsavedMs) || maxUnsavedMs < 1)
    throw new TypeError('maxUnsavedMs must be whole milliseconds');
  const documents = new Map(snapshot);
  // The version of each row as this adapter last loaded or saved it (versions come back as text), and
  // per document the texts of saves that failed since: the database may have stored one before it
  // failed. While saves fail new writes are refused, so few distinct texts collect.
  const versions = new Map(SNAPSHOT_VERSIONS.get(snapshot) || []);
  const unconfirmed = new Map();
  const saveQuery =
    typeof db.lockedQuery === 'function'
      ? (text, params) => db.lockedQuery(text, params)
      : (text, params) => db.query(text, params);
  // Writes not yet sent, in first-write order, newest text per document; and the batch being saved.
  // Each set's oldest write time: how long the gateway has held a change the database does not have.
  let queued = new Map(),
    queuedSince = null,
    sending = null,
    sendingSince = null,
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
  const unsaved = () => [...new Set([...(sending?.keys() || []), ...queued.keys()])].sort();
  /** Whether a new write must be refused: no lock, the database is failing, or a save is stuck. */
  function refusing() {
    if (LOCK_REFUSED.has(db.lockState?.())) return true;
    if (failures > 0) return true;
    const oldest = [sendingSince, queuedSince].filter(time => time !== null);
    return oldest.length > 0 && now() - Math.min(...oldest) >= maxUnsavedMs;
  }

  function save() {
    const batch = queued;
    queued = new Map();
    sending = batch;
    sendingSince = queuedSince;
    queuedSince = null;
    // The query starts on a later tick, so inFlight is set before any outcome is handled.
    const run = Promise.resolve()
      .then(() => saveQuery(UPSERT, [[...batch.keys()], [...batch.values()]]))
      .then(
        result => {
          for (const row of result?.rows || []) versions.set(row.name, String(row.version));
          for (const name of batch.keys()) unconfirmed.delete(name);
          sending = null;
          sendingSince = null;
          inFlight = null;
        },
        error => {
          for (const [name, text] of batch)
            unconfirmed.set(name, (unconfirmed.get(name) || new Set()).add(text));
          // Put the batch back under any newer writes: nothing is lost and the newest text still wins.
          const merged = new Map(batch);
          for (const [name, text] of queued) merged.set(name, text);
          queued = merged;
          queuedSince = sendingSince ?? queuedSince;
          sending = null;
          sendingSince = null;
          inFlight = null;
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
    // A superseded gateway never saves again; it is stopping.
    if (error?.code === 'gateway_superseded') return;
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

  /**
   * Run on the lock's session when a lost lock was taken back, before anything is saved again: every
   * row must still be at the version this adapter knows, or hold exactly the text of one of this
   * adapter's failed saves of it, or its current text (a save whose answer the lost connection never
   * delivered). Anything else was written by another gateway, which supersedes this one.
   */
  async function unchangedSinceLock(query) {
    const changed = [];
    const seen = new Set();
    for (const row of (await query(ROWS, [])).rows) {
      seen.add(row.name);
      if (versions.get(row.name) === String(row.version)) continue;
      if (documents.get(row.name) === row.body || unconfirmed.get(row.name)?.has(row.body)) {
        versions.set(row.name, String(row.version));
        continue;
      }
      changed.push(row.name);
    }
    for (const name of versions.keys()) if (!seen.has(name)) changed.push(name);
    if (changed.length) throw supersededError(changed.sort());
  }
  db.onRelock?.(unchangedSinceLock, () => {
    // Held again: save what waited now instead of after the backoff.
    if (retryTimer) timers.clearTimeout(retryTimer);
    retryTimer = null;
    kick();
  });

  /** The rejection of a flush: what is unsaved, and why. */
  function notSaved(cause, reason = lastError || cause?.message || String(cause)) {
    return Object.assign(
      new Error(`${pending()} gateway document(s) could not be saved to the database: ${reason}`, {
        cause,
      }),
      { documents: unsaved() },
    );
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
      if (refusing()) throw unavailable();
      documents.set(name, text);
      if (!queued.size) queuedSince = now();
      queued.set(name, text);
      kick();
    },
    async flush({ retryForMs } = {}) {
      const bounded = retryForMs !== undefined;
      if (bounded && (!Number.isSafeInteger(retryForMs) || retryForMs < 0))
        throw new TypeError('retryForMs must be whole milliseconds');
      const deadline = now() + (retryForMs || 0);
      /** Waits for a save to settle: {} or { error }, or { late } once a bounded flush's time is up. */
      async function outcome(run) {
        const settled = run.then(
          () => ({}),
          error => ({ error }),
        );
        if (!bounded) return settled;
        let timer;
        const late = new Promise(resolve => {
          // Not unref'd: the flush awaits this bound (finally clears it), so the process waits for it.
          timer = timers.setTimeout(() => resolve({ late: true }), Math.max(0, deadline - now()));
        });
        try {
          return await Promise.race([settled, late]);
        } finally {
          timers.clearTimeout(timer);
        }
      }
      let attempt = 0;
      while (inFlight || queued.size) {
        if (retryTimer) {
          timers.clearTimeout(retryTimer);
          retryTimer = null;
        }
        // A save already under way is waited for; its failure is retried right here, without backoff.
        const joined = !!inFlight;
        const result = await outcome(inFlight || save());
        if (result.late)
          throw notSaved(
            new Error(`the database did not answer within ${retryForMs} ms`),
            `the database did not answer within ${Math.ceil(retryForMs / 1000)} s${lastError ? ` (last error: ${lastError})` : ''}`,
          );
        if (!result.error || joined) continue;
        const remaining = deadline - now();
        if (!bounded || remaining <= 0 || result.error.code === 'gateway_superseded')
          throw notSaved(result.error);
        // Waiting here instead of the background timer, which would outlive a stopping gateway.
        if (retryTimer) {
          timers.clearTimeout(retryTimer);
          retryTimer = null;
        }
        const delay = Math.min(
          remaining,
          maxDelayMs,
          initialDelayMs * 2 ** Math.min(attempt++, 30),
        );
        log(
          `Gateway documents: saving again in ${delay} ms; ${Math.ceil(remaining / 1000)} s left before giving up`,
        );
        await new Promise(resolve => timers.setTimeout(resolve, delay));
      }
    },
    unsaved,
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

/**
 * The operator message for a gateway that stops while documents are still unsaved, naming them (at
 * most ten) and the last database error; null when nothing is unsaved (or the adapter is the file one).
 */
function unsavedReport(documents, error) {
  const unsaved = documents?.unsaved?.() || [];
  if (!unsaved.length) return null;
  const cause = documents.status?.().lastError || error?.message || String(error);
  return (
    `NOT SAVED: ${unsaved.length} gateway record(s) could not be saved to the database before the gateway stopped: ${nameList(unsaved)}. ` +
    `The database did not confirm the changes made to them since it stopped answering, so they are probably lost (last error: ${cause}). ` +
    'Check PostgreSQL, then repeat any recent member, role, sign-out or integration change that is missing.'
  );
}

module.exports = {
  GATEWAY_DOCUMENTS,
  unsavedReport,
  createFileDocuments,
  createPgDocuments,
  documentKey,
  documentsOption,
  loadDocumentSnapshot,
};
