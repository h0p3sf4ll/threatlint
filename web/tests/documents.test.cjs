'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const {
  GATEWAY_DOCUMENTS,
  createFileDocuments,
  createPgDocuments,
  documentKey,
  documentsOption,
  loadDocumentSnapshot,
  unsavedReport,
} = require('../lib/data/documents.cjs');
const { createDocumentsTable } = require('./helpers/documents-table.cjs');

// A store's temporary file is "<store file>.<random UUID>.tmp".
const TEMPORARY_SUFFIX = /^\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/;

function temporaryDirectory(t, prefix = 'threatlint-documents-') {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  return root;
}

/** Replaces fs methods for the length of `action`, then restores them. */
function withFs(replacements, action) {
  const originals = Object.fromEntries(Object.keys(replacements).map(name => [name, fs[name]]));
  Object.assign(fs, replacements);
  try {
    return action();
  } finally {
    Object.assign(fs, originals);
  }
}

/** Runs action with process.platform reading as `platform`, then restores it. */
function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

/** Lets every queued microtask and promise callback run. */
const settle = () => new Promise(resolve => setImmediate(resolve));

/** Timers a test fires by hand: each entry records its delay. */
function manualTimers() {
  const pending = [];
  return {
    pending,
    setTimeout(callback, delay) {
      const timer = { callback, delay, unref() {} };
      pending.push(timer);
      return timer;
    },
    clearTimeout(timer) {
      const index = pending.indexOf(timer);
      if (index >= 0) pending.splice(index, 1);
    },
    fire() {
      const timer = pending.shift();
      assert.ok(timer, 'a retry timer is scheduled');
      timer.callback();
      return timer.delay;
    },
  };
}

/** A Postgres adapter over the table fake, with hand-fired timers and a recorded log. */
function pgDocuments(t, { rows = {}, ...options } = {}) {
  const root = temporaryDirectory(t);
  const table = createDocumentsTable(rows);
  const timers = manualTimers();
  const logs = [];
  const snapshot = new Map(Object.entries(rows));
  const documents = createPgDocuments({
    db: table,
    root,
    snapshot,
    timers,
    log: message => logs.push(message),
    ...options,
  });
  const file = name => path.join(root, ...name.split('/'));
  return { root, table, timers, logs, snapshot, documents, file };
}

describe('Feature: the file adapter keeps the gateway stores exactly as they were', () => {
  it('Scenario: Given a missing and an existing file, when they are read, then the first is null and the second is its exact UTF-8 text', t => {
    const root = temporaryDirectory(t);
    const documents = createFileDocuments();
    assert.equal(documents.kind, 'file');
    assert.equal(documents.read(path.join(root, 'missing.json')), null);
    const file = path.join(root, 'identities.json');
    fs.writeFileSync(file, '{\n  "name": "Zoë"\n}\n');
    assert.equal(documents.read(file), '{\n  "name": "Zoë"\n}\n');
  });

  it('Scenario: Given a size limit, when a larger file or a directory is read, then the read is refused, and a file at the limit is read', t => {
    const root = temporaryDirectory(t);
    const documents = createFileDocuments();
    const file = path.join(root, 'organizations.json');
    fs.writeFileSync(file, '12345');
    assert.equal(documents.read(file, { maxBytes: 5 }), '12345');
    assert.throws(
      () => documents.read(file, { maxBytes: 4 }),
      /organizations\.json is not a regular document of at most 4 bytes/,
    );
    fs.mkdirSync(path.join(root, 'folder.json'));
    assert.throws(() => documents.read(path.join(root, 'folder.json'), { maxBytes: 5 }), /regular/);
  });

  it('Scenario: Given a document in a new scope folder, when it is written, then the folder is created private and the text replaces the file through an exclusive 0600 temporary file', t => {
    const root = temporaryDirectory(t);
    const documents = createFileDocuments();
    const file = path.join(root, 'management', 'organizations', 'a'.repeat(64), 'access.json');
    const calls = [];
    const { mkdirSync, writeFileSync, renameSync } = fs;
    withFs(
      {
        mkdirSync(target, options) {
          calls.push({ op: 'mkdir', target: String(target), options });
          return mkdirSync.call(fs, target, options);
        },
        writeFileSync(target, data, options) {
          calls.push({ op: 'write', target: String(target), options });
          return writeFileSync.call(fs, target, data, options);
        },
        renameSync(from, to) {
          calls.push({ op: 'rename', from: String(from), to: String(to) });
          return renameSync.call(fs, from, to);
        },
      },
      () => documents.write(file, '{"version":2}\n'),
    );
    assert.deepEqual(calls[0], {
      op: 'mkdir',
      target: path.dirname(file),
      options: { recursive: true, mode: 0o700 },
    });
    assert.equal(calls[1].op, 'write');
    assert.match(calls[1].target.slice(file.length), TEMPORARY_SUFFIX);
    assert.deepEqual(calls[1].options, { mode: 0o600, flag: 'wx' });
    assert.deepEqual(calls[2], { op: 'rename', from: calls[1].target, to: file });
    assert.equal(calls.length, 3);
    assert.equal(fs.readFileSync(file, 'utf8'), '{"version":2}\n');
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      assert.equal(fs.statSync(path.dirname(file)).mode & 0o777, 0o700);
    }
  });

  it('Scenario: Given a volume that refuses chmod, when a document is written with and without ifModeRefused continue, then only the continuing write replaces the file', t => {
    const root = temporaryDirectory(t);
    const documents = createFileDocuments();
    const file = path.join(root, 'integration-management.json');
    fs.writeFileSync(file, 'before');
    const refuse = () => {
      throw Object.assign(new Error('injected chmod refusal'), { code: 'EPERM' });
    };
    onPlatform('linux', () =>
      withFs({ chmodSync: refuse }, () => {
        assert.throws(() => documents.write(file, 'failed'), /injected chmod refusal/);
        assert.equal(fs.readFileSync(file, 'utf8'), 'before');
        documents.write(file, 'after', { ifModeRefused: 'continue' });
      }),
    );
    assert.equal(fs.readFileSync(file, 'utf8'), 'after');
    assert.deepEqual(
      fs.readdirSync(root).filter(name => name.endsWith('.tmp')),
      [],
    );
  });

  it('Scenario: Given no adapter, an adapter and a malformed one, when a store resolves its option, then it gets the file adapter, the same adapter, or a specific error', () => {
    assert.equal(documentsOption(undefined).kind, 'file');
    const custom = { read: () => null, write: () => {} };
    assert.equal(documentsOption(custom), custom);
    for (const value of [null, {}, { read() {} }, 'file'])
      assert.throws(() => documentsOption(value), /documents adapter with read\(file\) and write/);
  });
});

describe('Feature: a document is named by its root-relative POSIX path', () => {
  it('Scenario: Given files under the root, when they are named, then each name is the forward-slash path below the root', t => {
    const root = temporaryDirectory(t);
    assert.equal(documentKey(root, path.join(root, 'identities.json')), 'identities.json');
    assert.equal(
      documentKey(root, path.join(root, 'management', 'personal', 'abc', 'access.json')),
      'management/personal/abc/access.json',
    );
    assert.equal(documentKey(root, path.join(root, 'x', '..', 'y.json')), 'y.json');
    assert.equal(documentKey(root, path.join(root, '..file.json')), '..file.json');
  });

  it('Scenario: Given the root itself, its parent, a sibling sharing its prefix and an unrelated path, when they are named, then each is refused', t => {
    const root = temporaryDirectory(t);
    for (const file of [
      root,
      path.dirname(root),
      `${root}-other${path.sep}identities.json`,
      path.join(root, '..', 'identities.json'),
      path.join(os.tmpdir(), 'elsewhere.json'),
    ])
      assert.throws(() => documentKey(root, file), /outside the document root/, file);
    assert.throws(() => documentKey('relative/root', 'relative/root/a.json'), /absolute directory/);
  });
});

describe('Feature: the Postgres adapter reads synchronously and writes behind, in order', () => {
  it('Scenario: Given a snapshot, when documents are read and one is written, then reads come from the snapshot, the write is read back at once, and the given snapshot is untouched', async t => {
    const { documents, file, snapshot, table } = pgDocuments(t, {
      rows: { 'identities.json': '{"version":3}\n' },
    });
    assert.equal(documents.kind, 'postgres');
    assert.equal(documents.read(file('identities.json')), '{"version":3}\n');
    assert.equal(documents.read(file('organizations.json')), null);
    documents.write(file('organizations.json'), '{"version":1}\n');
    assert.equal(documents.read(file('organizations.json')), '{"version":1}\n');
    assert.equal(snapshot.has('organizations.json'), false);
    assert.equal(table.upserts().length, 0, 'the write is saved behind the caller');
    await documents.flush();
    assert.equal(table.bodies()['organizations.json'], '{"version":1}\n');
  });

  it('Scenario: Given several writes in one turn, when they are saved, then one parameterized statement carries each document once with its newest text', async t => {
    const { documents, file, table } = pgDocuments(t);
    documents.write(file('identities.json'), 'one');
    documents.write(file('organizations.json'), 'two');
    documents.write(file('identities.json'), 'three');
    await settle();
    assert.deepEqual(table.upserts(), [
      { names: ['identities.json', 'organizations.json'], bodies: ['three', 'two'] },
    ]);
    const [statement] = table.calls;
    assert.ok(!statement.text.includes('three') && !statement.text.includes('identities'));
    assert.deepEqual(table.bodies(), { 'identities.json': 'three', 'organizations.json': 'two' });
    assert.equal(table.rows.get('identities.json').version, 1);
  });

  it('Scenario: Given a save in flight, when more writes arrive, then they wait for it and go together in the next statement, newest text winning', async t => {
    const { documents, file, table } = pgDocuments(t);
    const held = deferred();
    table.beforeUpsert = () => held.promise;
    documents.write(file('identities.json'), 'first');
    await settle();
    assert.equal(table.upserts().length, 1);
    documents.write(file('identities.json'), 'second');
    documents.write(file('organization-operations.json'), 'journal');
    documents.write(file('identities.json'), 'third');
    await settle();
    assert.equal(table.upserts().length, 1, 'one statement at a time');
    assert.equal(documents.status().pending, 2);
    assert.equal(documents.status().saving, true);
    table.beforeUpsert = null;
    held.resolve();
    await documents.flush();
    assert.deepEqual(table.upserts(), [
      { names: ['identities.json'], bodies: ['first'] },
      { names: ['identities.json', 'organization-operations.json'], bodies: ['third', 'journal'] },
    ]);
    assert.equal(table.rows.get('identities.json').version, 2);
    assert.deepEqual(documents.status().pending, 0);
  });

  it('Scenario: Given the database fails, when the save is retried with backoff, then nothing is lost, newer text wins, the failure is reported and logged, and recovery clears it', async t => {
    const { documents, file, table, timers, logs } = pgDocuments(t, {
      now: () => 1234,
    });
    let failures = 2;
    table.beforeUpsert = () => {
      if (failures-- > 0) throw new Error('connection terminated unexpectedly');
    };
    documents.write(file('identities.json'), 'one');
    documents.write(file('organizations.json'), 'two');
    await settle();
    assert.deepEqual(documents.status(), {
      kind: 'postgres',
      documents: 2,
      pending: 2,
      saving: false,
      failures: 1,
      lastError: 'connection terminated unexpectedly',
      lastErrorAt: 1234,
      lastSavedAt: null,
    });
    assert.deepEqual(logs, [
      'Gateway documents could not be saved to the database (attempt 1; 2 document(s) waiting; retrying in 250 ms): connection terminated unexpectedly',
    ]);
    // A write during the backoff is refused, not kept: the database cannot store it right now.
    assert.throws(
      () => documents.write(file('identities.json'), 'newer'),
      error =>
        error.status === 503 &&
        error.code === 'database_unavailable' &&
        error.message === 'The database is unavailable; nothing was changed. Try again shortly.',
    );
    assert.equal(documents.read(file('identities.json')), 'one');
    await settle();
    assert.equal(table.upserts().length, 1);
    assert.equal(timers.fire(), 250);
    await settle();
    assert.equal(documents.status().failures, 2);
    assert.equal(timers.pending[0].delay, 500, 'the delay doubles');
    timers.fire();
    await settle();
    assert.deepEqual(table.upserts().at(-1), {
      names: ['identities.json', 'organizations.json'],
      bodies: ['one', 'two'],
    });
    assert.deepEqual(table.bodies(), { 'identities.json': 'one', 'organizations.json': 'two' });
    // Saved again: writes are accepted once more.
    documents.write(file('identities.json'), 'newer');
    await settle();
    assert.equal(table.bodies()['identities.json'], 'newer');
    const status = documents.status();
    assert.equal(status.pending, 0);
    assert.equal(status.failures, 0);
    assert.equal(status.lastError, null);
    assert.equal(status.lastSavedAt, 1234);
    assert.equal(
      logs.at(-1),
      'Gateway documents are saved to the database again after 2 failed attempt(s)',
    );
    assert.equal(timers.pending.length, 0);
  });

  it('Scenario: Given a database that keeps failing, when retries continue, then the delay doubles up to the maximum', async t => {
    const { documents, file, table, timers } = pgDocuments(t, {
      initialDelayMs: 100,
      maxDelayMs: 300,
    });
    table.beforeUpsert = () => {
      throw new Error('database is starting up');
    };
    documents.write(file('identities.json'), 'one');
    await settle();
    const delays = [];
    for (let attempt = 0; attempt < 4; attempt++) {
      delays.push(timers.fire());
      await settle();
    }
    assert.deepEqual(delays, [100, 200, 300, 300]);
    assert.equal(documents.status().failures, 5);
    assert.equal(documents.status().pending, 1);
  });

  it('Scenario: Given nothing waiting, when flush is called, then it resolves without a statement', async t => {
    const { documents, table } = pgDocuments(t);
    await documents.flush();
    assert.equal(table.calls.length, 0);
  });

  it('Scenario: Given a failed save waiting for its retry, when flush is called, then it saves at once and resolves when everything is saved', async t => {
    const { documents, file, table, timers } = pgDocuments(t);
    let failures = 1;
    table.beforeUpsert = () => {
      if (failures-- > 0) throw new Error('temporary failure');
    };
    documents.write(file('identities.json'), 'one');
    await settle();
    assert.equal(timers.pending.length, 1);
    await documents.flush();
    assert.equal(timers.pending.length, 0, 'the backoff timer is cancelled');
    assert.deepEqual(table.bodies(), { 'identities.json': 'one' });
  });

  it('Scenario: Given an unreachable database, when flush is called, then it rejects naming what is unsaved and why, and the background retry stays armed', async t => {
    const { documents, file, table, timers } = pgDocuments(t);
    table.beforeUpsert = () => {
      throw new Error('ECONNREFUSED 127.0.0.1:5432');
    };
    documents.write(file('identities.json'), 'one');
    documents.write(file('organizations.json'), 'two');
    await assert.rejects(documents.flush(), error => {
      assert.equal(
        error.message,
        '2 gateway document(s) could not be saved to the database: ECONNREFUSED 127.0.0.1:5432',
      );
      assert.equal(error.cause.message, 'ECONNREFUSED 127.0.0.1:5432');
      return true;
    });
    assert.equal(timers.pending.length, 1);
    assert.equal(documents.status().pending, 2);
    table.beforeUpsert = null;
    timers.fire();
    await settle();
    assert.deepEqual(table.bodies(), { 'identities.json': 'one', 'organizations.json': 'two' });
  });

  it('Scenario: Given a save in flight, when flush is called and more writes arrive, then flush resolves only after the later writes are saved too', async t => {
    const { documents, file, table } = pgDocuments(t);
    const held = deferred();
    table.beforeUpsert = () => held.promise;
    documents.write(file('identities.json'), 'one');
    await settle();
    let flushed = false;
    const flushing = documents.flush().then(() => {
      flushed = true;
    });
    documents.write(file('organizations.json'), 'two');
    await settle();
    assert.equal(flushed, false);
    table.beforeUpsert = null;
    held.resolve();
    await flushing;
    assert.deepEqual(table.bodies(), { 'identities.json': 'one', 'organizations.json': 'two' });
  });

  it('Scenario: Given a path outside the root, text that is not a string, or text with a NUL character, when it is written, then the write is refused and nothing is kept or queued', async t => {
    const { documents, file, root, table } = pgDocuments(t);
    assert.throws(
      () => documents.write(path.join(path.dirname(root), 'identities.json'), 'x'),
      /outside the document root/,
    );
    assert.throws(() => documents.read(path.join(root, '..', 'x.json')), /outside/);
    assert.throws(() => documents.write(file('identities.json'), { version: 3 }), TypeError);
    assert.throws(
      () => documents.write(file('identities.json'), 'a\u0000b'),
      /contains a NUL character/,
    );
    assert.equal(documents.read(file('identities.json')), null);
    await settle();
    assert.equal(table.calls.length, 0);
    assert.equal(documents.status().pending, 0);
  });

  it('Scenario: Given a size limit, when a larger document is read, then the read is refused', t => {
    const { documents, file } = pgDocuments(t, { rows: { 'organizations.json': 'ééé' } });
    assert.equal(documents.read(file('organizations.json'), { maxBytes: 6 }), 'ééé');
    assert.throws(() => documents.read(file('organizations.json'), { maxBytes: 5 }), /at most 5/);
  });

  it('Scenario: Given missing or malformed options, when the adapter is created, then each is refused with a specific error', t => {
    const root = temporaryDirectory(t);
    const db = createDocumentsTable();
    assert.throws(() => createPgDocuments({ root, snapshot: new Map() }), /query\(\)/);
    assert.throws(
      () => createPgDocuments({ db, root: 'relative', snapshot: new Map() }),
      /absolute/,
    );
    assert.throws(() => createPgDocuments({ db, root, snapshot: {} }), /snapshot/);
    assert.throws(
      () => createPgDocuments({ db, root, snapshot: new Map(), initialDelayMs: 0 }),
      /Retry delays/,
    );
  });
});

describe('Feature: the first database start imports the existing document files', () => {
  /** A gateway state directory with every kind of file the gateway keeps. */
  function stateDirectory(t) {
    const root = temporaryDirectory(t, 'threatlint-documents-state-');
    const organization = crypto.createHash('sha256').update('org_Acme123').digest('hex');
    const personal = crypto.randomUUID();
    const files = {
      'identities.json': '{"version":3,"users":[],"sessions":[]}\n',
      'organizations.json': '{"version":1,"companies":[]}\n',
      'organization-operations.json': '{"version":1,"operations":[]}\n',
      [`management/organizations/${organization}/access.json`]: '{"version":2,"members":[]}\n',
      [`management/organizations/${organization}/integration-management.json`]: '{"version":2}',
      [`management/personal/${personal}/access.json`]: '{"version":2,"members":[]}\n',
      // Never documents: the key, the lock, temporary files and anything else.
      [`management/organizations/${organization}/integration-management.key`]: 'k'.repeat(32),
      [`management/organizations/${organization}/integration-management.key.retired`]: 'k'.repeat(
        32,
      ),
      [`management/organizations/${organization}/secrets.key`]: 's'.repeat(32),
      'gateway.lock': '{"pid":1}',
      'identities.json.0b5d1f3c-2f5e-4a6b-9c1d-123456789abc.tmp': 'partial',
      'profiles/x/identities.json': 'not a gateway document',
      [`management/organizations/.hidden/access.json`]: 'hidden',
    };
    for (const [name, text] of Object.entries(files)) {
      const file = path.join(root, ...name.split('/'));
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, text);
    }
    return { root, organization, personal, files };
  }

  it('Scenario: Given an empty table and existing gateway files, when the snapshot loads, then exactly the document files are imported under their POSIX names and the files stay in place', async t => {
    const { root, organization, personal, files } = stateDirectory(t);
    const table = createDocumentsTable();
    const snapshot = await loadDocumentSnapshot(table, { root });
    const expected = [
      'identities.json',
      `management/organizations/${organization}/access.json`,
      `management/organizations/${organization}/integration-management.json`,
      `management/personal/${personal}/access.json`,
      'organization-operations.json',
      'organizations.json',
    ];
    assert.deepEqual([...snapshot.keys()].sort(), expected.sort());
    for (const name of expected) {
      assert.equal(snapshot.get(name), files[name], name);
      assert.equal(table.bodies()[name], files[name], name);
    }
    assert.equal(
      fs.readFileSync(path.join(root, 'identities.json'), 'utf8'),
      files['identities.json'],
    );
    assert.equal(table.transactions, 1, 'one transaction imports every file');
    // Each import records the file's sha256, the row version it left and the file's time.
    for (const name of expected) {
      const { sha256, version, fileMtimeNs } = table.imports.get(name);
      assert.deepEqual(
        { sha256, version, fileMtimeNs },
        {
          sha256: crypto.createHash('sha256').update(files[name]).digest('hex'),
          version: '1',
          fileMtimeNs: fs
            .statSync(path.join(root, ...name.split('/')), { bigint: true })
            .mtimeNs.toString(),
        },
      );
    }
    // A second start finds every row, and every file unchanged since its import: it writes nothing.
    const before = table.calls.length;
    const again = await loadDocumentSnapshot(table, { root });
    assert.deepEqual(again, snapshot);
    assert.deepEqual(
      table.calls.slice(before).map(call => call.text),
      [
        'SELECT name, body, version, updated_at FROM documents',
        'SELECT name, sha256, version, imported_at, file_mtime_ns FROM documents_imports',
      ],
    );
    assert.equal(table.transactions, 1);
  });

  it('Scenario: Given rows that already exist, when the snapshot loads, then those rows are kept even when the files differ, and only missing names are imported', async t => {
    const { root, files } = stateDirectory(t);
    const table = createDocumentsTable({
      'identities.json': '{"saved":"in the database"}\n',
      'management/personal/elsewhere/access.json': '{"version":2,"members":[]}\n',
    });
    const snapshot = await loadDocumentSnapshot(table, { root });
    assert.equal(snapshot.get('identities.json'), '{"saved":"in the database"}\n');
    assert.equal(table.bodies()['identities.json'], '{"saved":"in the database"}\n');
    assert.equal(
      snapshot.get('management/personal/elsewhere/access.json'),
      '{"version":2,"members":[]}\n',
      'a row without a file is still served',
    );
    assert.equal(snapshot.get('organizations.json'), files['organizations.json']);
    assert.ok(
      table.calls.every(
        call => !(call.text.includes('DO NOTHING') && call.params[0] === 'identities.json'),
      ),
      'an existing row is never written',
    );
  });

  it('Scenario: Given an import that fails part way, when the snapshot loads, then it rejects and no file is imported', async t => {
    const { root } = stateDirectory(t);
    const table = createDocumentsTable();
    const query = table.query;
    let inserts = 0;
    table.query = async (text, params) => {
      if (/DO NOTHING/.test(text) && ++inserts === 3) throw new Error('disk full');
      return query(text, params);
    };
    await assert.rejects(loadDocumentSnapshot(table, { root }), /disk full/);
    assert.deepEqual(table.bodies(), {});
  });

  it('Scenario: Given another gateway imports the same file first, when the insert finds its row, then the snapshot holds that row', async t => {
    const root = temporaryDirectory(t);
    fs.writeFileSync(path.join(root, 'organizations.json'), 'from this gateway');
    const table = createDocumentsTable();
    const query = table.query;
    table.query = async (text, params) => {
      if (/DO NOTHING/.test(text))
        table.rows.set(params[0], { version: 1, body: 'from the other gateway' });
      return query(text, params);
    };
    const snapshot = await loadDocumentSnapshot(table, { root });
    assert.equal(snapshot.get('organizations.json'), 'from the other gateway');
  });

  it(
    'Scenario: Given a document file that links outside the state directory, when the snapshot loads, then the import is refused, naming the document',
    { skip: process.platform === 'win32' && 'symbolic links need privileges on Windows' },
    async t => {
      const root = temporaryDirectory(t);
      const outside = temporaryDirectory(t, 'threatlint-documents-outside-');
      fs.writeFileSync(path.join(outside, 'identities.json'), '{}');
      fs.symlinkSync(path.join(outside, 'identities.json'), path.join(root, 'identities.json'));
      const table = createDocumentsTable();
      await assert.rejects(
        loadDocumentSnapshot(table, { root }),
        /Refusing to import identities\.json into the database: it resolves outside/,
      );
      assert.deepEqual(table.bodies(), {});
    },
  );

  it('Scenario: Given no state directory yet, when the snapshot loads, then it holds the rows of the table', async t => {
    const root = path.join(temporaryDirectory(t), 'not-created');
    const table = createDocumentsTable({ 'identities.json': 'saved' });
    const snapshot = await loadDocumentSnapshot(table, { root });
    assert.deepEqual([...snapshot], [['identities.json', 'saved']]);
    assert.equal(fs.existsSync(root), false);
  });

  it('Scenario: Given malformed arguments or patterns, when the snapshot loads, then each is refused with a specific error', async t => {
    const root = temporaryDirectory(t);
    const table = createDocumentsTable();
    await assert.rejects(loadDocumentSnapshot({}, { root }), /query\(\) and transaction\(\)/);
    await assert.rejects(
      loadDocumentSnapshot({ query: table.query }, { root }),
      /query\(\) and transaction\(\)/,
    );
    await assert.rejects(loadDocumentSnapshot(table, { root: 'relative' }), /absolute/);
    for (const pattern of ['../identities.json', 'a//b.json', '.hidden', '', 7])
      await assert.rejects(
        loadDocumentSnapshot(table, { root, files: [pattern] }),
        /Invalid document pattern/,
        String(pattern),
      );
  });

  it('Scenario: Given the gateway document list, when it is read, then it names the five stores and never a key file', () => {
    assert.ok(Object.isFrozen(GATEWAY_DOCUMENTS));
    assert.ok(GATEWAY_DOCUMENTS.every(pattern => pattern.endsWith('.json')));
    for (const store of [
      'identities.json',
      'organizations.json',
      'organization-operations.json',
      'access.json',
      'integration-management.json',
    ])
      assert.ok(
        GATEWAY_DOCUMENTS.some(pattern => pattern.split('/').at(-1) === store),
        store,
      );
  });

  it('Scenario: Given documents saved through the adapter, when the next start loads its snapshot, then it reads back exactly what was written', async t => {
    const root = temporaryDirectory(t);
    const table = createDocumentsTable();
    const first = createPgDocuments({
      db: table,
      root,
      snapshot: await loadDocumentSnapshot(table, { root }),
    });
    first.write(path.join(root, 'identities.json'), '{"version":3}\n');
    first.write(path.join(root, 'management', 'personal', 'p1', 'access.json'), 'members');
    await first.flush();
    const second = createPgDocuments({
      db: table,
      root,
      snapshot: await loadDocumentSnapshot(table, { root }),
    });
    assert.equal(second.read(path.join(root, 'identities.json')), '{"version":3}\n');
    assert.equal(
      second.read(path.join(root, 'management', 'personal', 'p1', 'access.json')),
      'members',
    );
    assert.equal(fs.readdirSync(root).length, 0, 'nothing is written to disk');
  });
});

describe('Feature: a write the database cannot store is refused, never acknowledged', () => {
  /** A clock the test moves by hand. */
  function clock(start = 1_000_000) {
    let time = start;
    return { now: () => time, advance: ms => (time += ms) };
  }

  it('Scenario: Given an access document and a database that refuses connections, when the first save fails, then a later role change is refused with 503, the old role is still served, and after recovery the change is accepted', async t => {
    const name = 'management/organizations/abc/access.json';
    const administrator = '{"version":2,"members":[{"role":"administrator"}]}\n';
    const { documents, file, table, timers, logs } = pgDocuments(t, {
      rows: { [name]: administrator },
    });
    table.beforeUpsert = () => {
      throw Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:5432'), {
        code: 'ECONNREFUSED',
      });
    };
    // Before the outage shows, a write is accepted and held: the documented write-behind window.
    documents.write(file('identities.json'), '{"sessions":[]}\n');
    await settle();
    assert.equal(documents.status().failures, 1);
    assert.match(logs[0], /could not be saved to the database \(attempt 1/);
    const refusal = (() => {
      try {
        documents.write(file(name), '{"version":2,"members":[{"role":"viewer"}]}\n');
      } catch (error) {
        return error;
      }
    })();
    assert.equal(refusal?.status, 503);
    assert.equal(refusal.code, 'database_unavailable');
    assert.equal(
      refusal.message,
      'The database is unavailable; nothing was changed. Try again shortly.',
    );
    assert.equal(documents.read(file(name)), administrator, 'the refused change is not served');
    assert.deepEqual(documents.unsaved(), ['identities.json'], 'the refused change is not queued');
    table.beforeUpsert = null;
    timers.fire();
    await settle();
    assert.equal(documents.status().failures, 0);
    documents.write(file(name), '{"version":2,"members":[{"role":"viewer"}]}\n');
    await documents.flush();
    assert.match(table.bodies()[name], /viewer/);
  });

  it('Scenario: Given a save that hangs, when a write has waited longer than maxUnsavedMs, then new writes are refused until the save completes', async t => {
    const time = clock();
    const { documents, file, table } = pgDocuments(t, { now: time.now, maxUnsavedMs: 15_000 });
    const held = deferred();
    table.beforeUpsert = () => held.promise;
    documents.write(file('identities.json'), 'one');
    await settle();
    time.advance(14_999);
    documents.write(file('organizations.json'), 'two');
    time.advance(1);
    assert.throws(
      () => documents.write(file('organizations.json'), 'three'),
      error => error.status === 503 && error.code === 'database_unavailable',
    );
    assert.equal(documents.read(file('organizations.json')), 'two');
    table.beforeUpsert = null;
    held.resolve();
    await documents.flush();
    documents.write(file('organizations.json'), 'three');
    await documents.flush();
    assert.deepEqual(table.bodies(), { 'identities.json': 'one', 'organizations.json': 'three' });
  });

  it('Scenario: Given a database that stays down, when a stopping gateway flushes with a retry window, then it retries with backoff until the window ends and rejects naming every unsaved document', async t => {
    const time = clock();
    const { documents, file, table, timers, logs } = pgDocuments(t, {
      now: time.now,
      initialDelayMs: 1000,
      maxDelayMs: 4000,
    });
    let attempts = 0;
    table.beforeUpsert = () => {
      attempts++;
      throw new Error('connect ECONNREFUSED 127.0.0.1:5432');
    };
    documents.write(file('identities.json'), 'signed out');
    documents.write(file('management/organizations/abc/access.json'), 'member removed');
    // Settled as it happens, so the rejection is never unhandled while the timers are fired.
    let settled = false;
    const flushing = documents.flush({ retryForMs: 10_000 }).then(
      () => assert.fail('flush resolved'),
      error => {
        settled = true;
        return error;
      },
    );
    const delays = [];
    // Each wait of flush is the one timer pending; the test fires it after moving the clock.
    for (let round = 0; round < 20; round++) {
      await settle();
      if (settled) break;
      assert.equal(timers.pending.length, 1);
      const delay = timers.fire();
      delays.push(delay);
      time.advance(delay);
    }
    const error = await flushing;
    // Given up, the background retry stays armed for a gateway that keeps running.
    assert.equal(timers.pending.length, 1);
    assert.match(
      error.message,
      /^2 gateway document\(s\) could not be saved to the database: connect ECONNREFUSED/,
    );
    assert.deepEqual(error.documents, [
      'identities.json',
      'management/organizations/abc/access.json',
    ]);
    assert.deepEqual(
      delays,
      [1000, 2000, 4000, 3000],
      'doubling, capped, and never past the window',
    );
    assert.equal(attempts, 5);
    assert.ok(logs.some(line => /saving again in 1000 ms; 10 s left before giving up/.test(line)));
    const report = unsavedReport(documents, new Error('close failed'));
    assert.match(
      report,
      /^NOT SAVED: 2 gateway record\(s\) could not be saved to the database before the gateway stopped: identities\.json, management\/organizations\/abc\/access\.json\. .*last error: connect ECONNREFUSED/,
    );
  });

  it('Scenario: Given a database that comes back inside the retry window, when a stopping gateway flushes, then everything is saved and flush resolves', async t => {
    const time = clock();
    const { documents, file, table, timers } = pgDocuments(t, { now: time.now });
    let failures = 2;
    table.beforeUpsert = () => {
      if (failures-- > 0) throw new Error('the database system is starting up');
    };
    documents.write(file('identities.json'), 'one');
    const flushing = documents.flush({ retryForMs: 60_000 });
    for (let round = 0; round < 2; round++) {
      await settle();
      const timer = timers.pending.find(entry => entry.delay > 0);
      timers.pending.splice(timers.pending.indexOf(timer), 1);
      time.advance(timer.delay);
      timer.callback();
    }
    await flushing;
    assert.deepEqual(table.bodies(), { 'identities.json': 'one' });
    assert.deepEqual(documents.unsaved(), []);
    assert.equal(unsavedReport(documents, new Error('x')), null);
    assert.equal(unsavedReport(createFileDocuments(), new Error('x')), null);
  });

  it('Scenario: Given a database that hangs instead of refusing, when a stopping gateway flushes with a retry window, then flush gives up when the window ends although the save never answered, naming every unsaved document', async t => {
    const time = clock();
    const { documents, file, table, timers } = pgDocuments(t, { now: time.now });
    // A stopped server, a stalled disk or a row lock held elsewhere: the statement never answers.
    table.beforeUpsert = () => new Promise(() => {});
    documents.write(file('management/organizations/abc/access.json'), 'member removed');
    let outcome = null;
    const flushing = documents.flush({ retryForMs: 75_000 }).then(
      () => (outcome = 'resolved'),
      error => (outcome = error),
    );
    await settle();
    assert.equal(outcome, null, 'still waiting inside the window');
    assert.deepEqual(
      timers.pending.map(timer => timer.delay),
      [75_000],
      'the only wait is the end of the window',
    );
    time.advance(75_000);
    timers.fire();
    await flushing;
    assert.ok(outcome instanceof Error, 'flush rejected at the end of the window');
    assert.match(
      outcome.message,
      /^1 gateway document\(s\) could not be saved to the database: the database did not answer within 75 s$/,
    );
    assert.deepEqual(outcome.documents, ['management/organizations/abc/access.json']);
    assert.match(
      unsavedReport(documents, outcome),
      /^NOT SAVED: 1 gateway record\(s\) .*management\/organizations\/abc\/access\.json\. .*probably lost/,
    );
    // Without a window, flush waits for the save however long it takes, as before.
    let unbounded = false;
    documents.flush().then(
      () => (unbounded = true),
      () => (unbounded = true),
    );
    await settle();
    assert.equal(unbounded, false);
    assert.equal(timers.pending.length, 0, 'an unbounded flush sets no deadline');
  });
});

describe('Feature: the gateway saves its records only while it holds its database lock', () => {
  /**
   * The table fake behind a database with a gateway lock: saves must come through lockedQuery, which
   * refuses unless the lock is 'held'; onRelock registers the checks a test runs as a relock would.
   */
  function lockedDatabase(table) {
    const lock = { state: 'held', relock: [], locked: [] };
    const db = {
      query: (text, params) => table.query(text, params),
      transaction: work => table.transaction(work),
      lockedQuery(text, params) {
        lock.locked.push(text);
        if (lock.state !== 'held')
          return Promise.reject(
            Object.assign(new Error('This gateway does not hold its database lock right now'), {
              code: lock.state === 'superseded' ? 'gateway_superseded' : 'gateway_lock_lost',
            }),
          );
        return table.query(text, params);
      },
      lockState: () => lock.state,
      onRelock: (check, resumed) => lock.relock.push({ check, resumed }),
    };
    return { db, lock };
  }

  it('Scenario: Given a gateway holding its lock, when a record is written, then it is saved through the lock session; when the lock is lost or another gateway took over, then a write is refused with 503 and nothing changes', async t => {
    const name = 'management/organizations/abc/access.json';
    const table = createDocumentsTable({ [name]: 'admin and mallory' });
    const { db, lock } = lockedDatabase(table);
    const { documents, file } = pgDocuments(t, { db, rows: { [name]: 'admin and mallory' } });
    documents.write(file(name), 'admin only');
    await documents.flush();
    assert.equal(table.bodies()[name], 'admin only');
    assert.equal(lock.locked.length, 1);
    assert.match(lock.locked[0], /^INSERT INTO documents/);
    for (const state of ['lost', 'superseded', 'closed']) {
      lock.state = state;
      assert.throws(
        () => documents.write(file(name), `written while ${state}`),
        error => error.status === 503 && error.code === 'database_unavailable',
        state,
      );
      assert.equal(documents.read(file(name)), 'admin only');
      assert.deepEqual(documents.unsaved(), []);
    }
    lock.state = 'held';
    documents.write(file(name), 'admin and auditor');
    await documents.flush();
    assert.equal(table.bodies()[name], 'admin and auditor');
  });

  it('Scenario: Given a lost lock taken back, when the rows are checked, then rows at the versions this gateway saved pass, a save whose answer was lost passes by its text, and a row another gateway changed supersedes this gateway', async t => {
    const table = createDocumentsTable({ 'identities.json': 'one', 'organizations.json': 'orgs' });
    const { db, lock } = lockedDatabase(table);
    const root = temporaryDirectory(t);
    const documents = createPgDocuments({
      db,
      root,
      snapshot: await loadDocumentSnapshot(table, { root }),
      log: () => {},
    });
    const file = name => path.join(root, ...name.split('/'));
    documents.write(file('identities.json'), 'two');
    await documents.flush();
    assert.equal(lock.relock.length, 1);
    const [{ check, resumed }] = lock.relock;
    const query = (text, params) => table.query(text, params);
    await check(query);
    // The connection died after the database saved the next write but before its answer arrived,
    // and a newer write was accepted while that save was under way.
    const held = deferred();
    table.beforeUpsert = () => held.promise;
    documents.write(file('identities.json'), 'three');
    await settle();
    documents.write(file('identities.json'), 'four');
    table.rows.set('identities.json', { version: 3, body: 'three', updatedAt: new Date() });
    held.reject(new Error('Connection terminated unexpectedly'));
    await assert.rejects(documents.flush());
    table.beforeUpsert = null;
    await check(query);
    // Held again: what waited is saved at once, not after the backoff.
    resumed();
    await settle();
    assert.deepEqual(documents.unsaved(), []);
    assert.deepEqual(table.rows.get('identities.json'), {
      version: 4,
      body: 'four',
      updatedAt: table.rows.get('identities.json').updatedAt,
    });
    // Another gateway changed organizations.json while this one had no lock.
    table.rows.set('organizations.json', { version: 7, body: 'theirs', updatedAt: new Date() });
    table.rows.set('organization-operations.json', {
      version: 1,
      body: 'new',
      updatedAt: new Date(),
    });
    await assert.rejects(check(query), error => {
      assert.equal(error.code, 'gateway_superseded');
      assert.deepEqual(error.documents, ['organization-operations.json', 'organizations.json']);
      assert.match(
        error.message,
        /^This gateway lost its database lock and its records changed in the database meanwhile \(organization-operations\.json, organizations\.json\), so another gateway used the database\./,
      );
      return true;
    });
  });

  it('Scenario: Given a superseded gateway with a change waiting, when it flushes on its way out, then flush gives up at once instead of retrying for the whole window', async t => {
    const table = createDocumentsTable();
    const { db, lock } = lockedDatabase(table);
    const { documents, file, timers } = pgDocuments(t, { db });
    documents.write(file('identities.json'), 'signed out');
    lock.state = 'superseded';
    await assert.rejects(documents.flush({ retryForMs: 75_000 }), error =>
      /^1 gateway document\(s\) could not be saved to the database: This gateway does not hold its database lock/.test(
        error.message,
      ),
    );
    assert.equal(timers.pending.length, 0, 'no retry is armed for a superseded gateway');
  });
});

describe('Feature: a file changed after its import is imported again, or the start is refused', () => {
  const ACCESS = 'management/organizations/abc/access.json';

  function state(t, files) {
    const root = temporaryDirectory(t, 'threatlint-documents-provenance-');
    const write = (name, text, mtime) => {
      const target = path.join(root, ...name.split('/'));
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, text);
      if (mtime) fs.utimesSync(target, mtime, mtime);
    };
    for (const [name, text] of Object.entries(files)) write(name, text);
    return { root, write };
  }

  /** The operator's confirmation, written into the state directory as the refusal asks. */
  const confirm = (root, code) =>
    fs.writeFileSync(path.join(root, 'documents-reimport'), `${code}\n`);

  it('Scenario: Given a file imported and then changed while the gateway ran from files, when the database start loads again and the row was not written since, then it is refused with a code; once the operator writes the code, the file is imported again, logged, and the confirmation is spent', async t => {
    const { root, write } = state(t, { [ACCESS]: '{"members":["admin","mallory"]}\n' });
    const table = createDocumentsTable();
    const logs = [];
    const log = line => logs.push(line);
    assert.equal(
      (await loadDocumentSnapshot(table, { root, log })).get(ACCESS),
      '{"members":["admin","mallory"]}\n',
    );
    // A rollback to the file release: an administrator removes mallory there, a minute later.
    write(ACCESS, '{"members":["admin"]}\n', new Date(Date.now() + 60_000));
    const transactions = table.transactions;
    let code;
    await assert.rejects(loadDocumentSnapshot(table, { root, log }), error => {
      assert.equal(error.code, 'documents_conflict');
      assert.deepEqual(error.documents, [ACCESS]);
      assert.match(error.reimportCode, /^[0-9a-f]{20}$/);
      code = error.reimportCode;
      assert.match(
        error.message,
        /^Gateway record files under .* changed after they were imported into the database, while their database copies did not: management\/organizations\/abc\/access\.json\. Either the gateway ran from these files in between .* or they were copied back from a backup, and importing them would undo later changes \(a removed member would be back\)\. /,
      );
      assert.ok(
        error.message.includes(
          `Only if the gateway ran from them, import them again: write ${code} into ${path.join(root, 'documents-reimport')} and start the gateway again.`,
        ),
      );
      assert.match(error.message, /Nothing was imported\./);
      return true;
    });
    assert.equal(table.transactions, transactions, 'a refused start writes nothing');
    assert.equal(table.bodies()[ACCESS], '{"members":["admin","mallory"]}\n');
    // The same state gives the same code; a wrong code confirms nothing and is named.
    confirm(root, 'not-the-code');
    await assert.rejects(loadDocumentSnapshot(table, { root, log }), error => {
      assert.equal(error.reimportCode, code);
      assert.match(
        error.message,
        /documents-reimport holds another code, so it confirms nothing now/,
      );
      return true;
    });
    assert.deepEqual(logs, []);
    confirm(root, code);
    const snapshot = await loadDocumentSnapshot(table, { root, log });
    assert.equal(snapshot.get(ACCESS), '{"members":["admin"]}\n');
    assert.equal(table.bodies()[ACCESS], '{"members":["admin"]}\n');
    assert.equal(table.rows.get(ACCESS).version, 2);
    const { sha256, version, fileMtimeNs } = table.imports.get(ACCESS);
    assert.deepEqual(
      { sha256, version, fileMtimeNs },
      {
        sha256: crypto.createHash('sha256').update('{"members":["admin"]}\n').digest('hex'),
        version: '2',
        fileMtimeNs: fs
          .statSync(path.join(root, ...ACCESS.split('/')), { bigint: true })
          .mtimeNs.toString(),
      },
    );
    assert.deepEqual(logs, [
      `Imported again from their files, as confirmed in ${path.join(root, 'documents-reimport')}; they changed after their import while the database copy did not: ${ACCESS}`,
    ]);
    assert.equal(fs.existsSync(path.join(root, 'documents-reimport')), false, 'spent');
    // Nothing changed since: the next start writes nothing.
    const after = table.transactions;
    await loadDocumentSnapshot(table, { root, log });
    assert.equal(table.transactions, after);
  });

  it('Scenario: Given an imported file replaced by an older copy restored without its file time (cp without -p), when the database start loads, then it is refused and the removed member is not back', async t => {
    // Last week's backup still lists mallory, who was removed before the import.
    const backup = temporaryDirectory(t, 'threatlint-documents-backup-');
    const old = path.join(backup, 'access.json');
    fs.writeFileSync(old, '{"members":["admin","mallory"]}\n');
    const weekAgo = new Date(Date.now() - 7 * 24 * 3_600_000);
    fs.utimesSync(old, weekAgo, weekAgo);
    const { root } = state(t, { [ACCESS]: '{"members":["admin"]}\n' });
    const table = createDocumentsTable();
    await loadDocumentSnapshot(table, { root, log: assert.fail });
    await new Promise(resolve => setTimeout(resolve, 20));
    // The copy gets the time of the copy, so it looks newer than the imported file. Written out, not
    // fs.copyFileSync: on Windows that keeps the source's time, which is a different scenario.
    const restored = path.join(root, ...ACCESS.split('/'));
    fs.writeFileSync(restored, fs.readFileSync(old));
    const copiedAt = new Date(Date.now() + 2000);
    fs.utimesSync(restored, copiedAt, copiedAt);
    const transactions = table.transactions;
    await assert.rejects(
      loadDocumentSnapshot(table, { root, log: assert.fail }),
      error =>
        error.code === 'documents_conflict' &&
        JSON.stringify(error.documents) === JSON.stringify([ACCESS]) &&
        /a removed member would be back/.test(error.message),
    );
    assert.equal(table.bodies()[ACCESS], '{"members":["admin"]}\n', 'mallory is not back');
    assert.equal(table.rows.get(ACCESS).version, 1);
    assert.equal(table.transactions, transactions);
  });

  it('Scenario: Given a confirmation written for an earlier state of the database (the gateway saved since, or it came back with a backup), when the database start loads, then it confirms nothing; nor does a link or an oversized file', async t => {
    const { root, write } = state(t, {
      [ACCESS]: '{"members":["admin","mallory"]}\n',
      'identities.json': '{"users":["alice"]}\n',
    });
    const table = createDocumentsTable();
    const documents = createPgDocuments({
      db: table,
      root,
      snapshot: await loadDocumentSnapshot(table, { root, log: assert.fail }),
    });
    write(ACCESS, '{"members":["admin"]}\n', new Date(Date.now() + 60_000));
    const codeNow = async () => {
      try {
        await loadDocumentSnapshot(table, { root, log: assert.fail });
      } catch (error) {
        return error.reimportCode;
      }
      return assert.fail('the start is refused');
    };
    const earlier = await codeNow();
    // The gateway saves a sign-in meanwhile: the database moved on, and the earlier code with it.
    documents.write(path.join(root, 'identities.json'), '{"users":["alice","bob"]}\n');
    await documents.flush();
    const later = await codeNow();
    assert.notEqual(later, earlier);
    confirm(root, earlier);
    await assert.rejects(
      loadDocumentSnapshot(table, { root, log: assert.fail }),
      error => error.reimportCode === later && /holds another code/.test(error.message),
    );
    // A link to a file holding the right code is not a confirmation, and neither is a large file.
    const elsewhere = temporaryDirectory(t, 'threatlint-documents-link-');
    fs.writeFileSync(path.join(elsewhere, 'code'), `${later}\n`);
    fs.rmSync(path.join(root, 'documents-reimport'));
    fs.symlinkSync(path.join(elsewhere, 'code'), path.join(root, 'documents-reimport'));
    await assert.rejects(
      loadDocumentSnapshot(table, { root, log: assert.fail }),
      error =>
        error.code === 'documents_conflict' &&
        /holds another code, so it confirms nothing now: .* or is not a confirmation\./.test(
          error.message,
        ),
    );
    fs.rmSync(path.join(root, 'documents-reimport'));
    fs.writeFileSync(path.join(root, 'documents-reimport'), `${later}\n${' '.repeat(300)}`);
    await assert.rejects(
      loadDocumentSnapshot(table, { root, log: assert.fail }),
      error => error.code === 'documents_conflict',
    );
    assert.equal(table.bodies()[ACCESS], '{"members":["admin","mallory"]}\n');
    // A confirmation left when nothing needs one is ignored and said so; the start goes on.
    fs.rmSync(path.join(root, ...ACCESS.split('/')));
    const logs = [];
    await loadDocumentSnapshot(table, { root, log: line => logs.push(line) });
    assert.deepEqual(logs, [
      `Ignored ${path.join(root, 'documents-reimport')}: it does not hold the code for the database as it is now, so it confirms nothing. Delete it.`,
    ]);
  });

  it('Scenario: Given an imported file whose row the gateway changed since, when the file is unchanged, then the row wins and the file is left alone', async t => {
    const { root } = state(t, { 'identities.json': '{"from":"file"}\n' });
    const table = createDocumentsTable();
    const first = createPgDocuments({
      db: table,
      root,
      snapshot: await loadDocumentSnapshot(table, { root, log: assert.fail }),
    });
    first.write(path.join(root, 'identities.json'), '{"from":"gateway"}\n');
    await first.flush();
    const snapshot = await loadDocumentSnapshot(table, { root, log: assert.fail });
    assert.equal(snapshot.get('identities.json'), '{"from":"gateway"}\n');
    assert.equal(fs.readFileSync(path.join(root, 'identities.json'), 'utf8'), '{"from":"file"}\n');
  });

  it('Scenario: Given a file and its row that both changed since the import, when the database start loads, then it is refused naming the documents and how to resolve them, and nothing is imported', async t => {
    const { root, write } = state(t, {
      'identities.json': '{"users":["alice"]}\n',
      'organizations.json': '{"companies":[]}\n',
    });
    const table = createDocumentsTable();
    const documents = createPgDocuments({
      db: table,
      root,
      snapshot: await loadDocumentSnapshot(table, { root, log: assert.fail }),
    });
    documents.write(path.join(root, 'identities.json'), '{"users":["alice","bob"]}\n');
    await documents.flush();
    write('identities.json', '{"users":["alice","carol"]}\n');
    write(ACCESS, '{"members":["admin"]}\n');
    const before = table.bodies();
    const transactions = table.transactions;
    await assert.rejects(loadDocumentSnapshot(table, { root, log: assert.fail }), error => {
      assert.equal(error.code, 'documents_conflict');
      assert.deepEqual(error.documents, ['identities.json']);
      assert.match(
        error.message,
        /^Gateway records changed both in the database and in their files under .* since the files were imported: identities\.json\. /,
      );
      assert.match(error.message, /rename the file/);
      assert.match(error.message, /DELETE FROM documents WHERE name = /);
      assert.match(error.message, /deploy\/postgres\/README\.md/);
      return true;
    });
    assert.deepEqual(table.bodies(), before, 'not even the new access.json is imported');
    assert.equal(table.transactions, transactions);
    // Keeping the database copy: the file is renamed, and the start goes on.
    fs.renameSync(
      path.join(root, 'identities.json'),
      path.join(root, 'identities.json.superseded'),
    );
    const snapshot = await loadDocumentSnapshot(table, { root, log: assert.fail });
    assert.equal(snapshot.get('identities.json'), '{"users":["alice","bob"]}\n');
    assert.equal(snapshot.get(ACCESS), '{"members":["admin"]}\n');
  });

  it('Scenario: Given an imported file replaced by an older copy of itself (a restored backup), when the database start loads, then it is refused as not newer than the import, nothing is imported, and keeping the file means deleting the row', async t => {
    // A week-old backup still lists mallory, who was removed before the import.
    const weekAgo = new Date(Date.now() - 7 * 24 * 3_600_000);
    const { root, write } = state(t, { [ACCESS]: '{"members":["admin"]}\n' });
    const table = createDocumentsTable();
    await loadDocumentSnapshot(table, { root, log: assert.fail });
    write(ACCESS, '{"members":["admin","mallory"]}\n', weekAgo);
    const transactions = table.transactions;
    await assert.rejects(loadDocumentSnapshot(table, { root, log: assert.fail }), error => {
      assert.equal(error.code, 'documents_conflict');
      assert.deepEqual(error.documents, [ACCESS]);
      assert.match(
        error.message,
        /^Gateway record files under .* differ from the files imported into the database but are not newer than them: management\/organizations\/abc\/access\.json\. They were probably restored from an older backup; importing them would undo later changes\. Nothing was imported\./,
      );
      assert.match(error.message, /rename the file/);
      return true;
    });
    assert.equal(table.bodies()[ACCESS], '{"members":["admin"]}\n', 'mallory is not back');
    assert.equal(table.transactions, transactions);
    // A changed file exactly as old as the imported one is refused too: equal is not newer.
    write(ACCESS, '{"members":["admin","mallory"]}\n', new Date());
    table.imports.get(ACCESS).fileMtimeNs = fs
      .statSync(path.join(root, ...ACCESS.split('/')), { bigint: true })
      .mtimeNs.toString();
    await assert.rejects(
      loadDocumentSnapshot(table, { root, log: assert.fail }),
      error => error.code === 'documents_conflict',
    );
    // An operator who means to restore the file deletes the database copy: the next start imports it.
    table.rows.delete(ACCESS);
    assert.equal(
      (await loadDocumentSnapshot(table, { root, log: assert.fail })).get(ACCESS),
      '{"members":["admin","mallory"]}\n',
    );
  });

  it('Scenario: Given an import record kept before file times were recorded, when its file changed, then only a file newer than the import by more than the clock tolerance can be confirmed and imported again', async t => {
    const { root, write } = state(t, { [ACCESS]: '{"members":["admin","mallory"]}\n' });
    const table = createDocumentsTable();
    await loadDocumentSnapshot(table, { root, log: assert.fail });
    const record = table.imports.get(ACCESS);
    record.fileMtimeNs = null;
    record.importedAt = new Date(Date.now() - 3_600_000);
    // Written ten minutes before the import was recorded: older, so refused.
    write(ACCESS, '{"members":["admin","mallory","eve"]}\n', new Date(Date.now() - 4_200_000));
    await assert.rejects(
      loadDocumentSnapshot(table, { root, log: assert.fail }),
      error => error.code === 'documents_conflict' && /not newer than them/.test(error.message),
    );
    // Written after it: newer, so it can be confirmed and imported again.
    write(ACCESS, '{"members":["admin"]}\n', new Date(Date.now() - 60_000));
    let code;
    await assert.rejects(loadDocumentSnapshot(table, { root, log: assert.fail }), error => {
      code = error.reimportCode;
      return (
        error.code === 'documents_conflict' &&
        /changed after they were imported/.test(error.message)
      );
    });
    confirm(root, code);
    const logs = [];
    assert.equal(
      (await loadDocumentSnapshot(table, { root, log: line => logs.push(line) })).get(ACCESS),
      '{"members":["admin"]}\n',
    );
    assert.equal(logs.length, 1);
  });

  it('Scenario: Given rows without an import record, when the files are older, newer or the same as the rows, then an older file is recorded as superseded, a newer one is refused and an equal one is recorded', async t => {
    const past = new Date(Date.now() - 2 * 3_600_000);
    const { root, write } = state(t, {});
    write('identities.json', '{"from":"an old file"}\n', past);
    write('organizations.json', '{"from":"a file written later"}\n');
    write('organization-operations.json', '{"same":true}\n');
    const table = createDocumentsTable({
      'identities.json': '{"from":"the database"}\n',
      'organizations.json': '{"from":"the database"}\n',
      'organization-operations.json': '{"same":true}\n',
    });
    // A file written more than a minute (the clock tolerance) after its row's last save.
    table.rows.get('organizations.json').updatedAt = new Date(Date.now() - 3_600_000);
    table.rows.get('identities.json').updatedAt = new Date(Date.now() - 3_600_000);
    await assert.rejects(
      loadDocumentSnapshot(table, { root, log: assert.fail }),
      error =>
        error.code === 'documents_conflict' &&
        JSON.stringify(error.documents) === '["organizations.json"]',
    );
    fs.rmSync(path.join(root, 'organizations.json'));
    const snapshot = await loadDocumentSnapshot(table, { root, log: assert.fail });
    assert.equal(snapshot.get('identities.json'), '{"from":"the database"}\n');
    assert.deepEqual(table.imports.get('identities.json').version, null);
    assert.deepEqual(table.imports.get('organization-operations.json').version, '1');
    // The old file is not where the row came from: once it changes, the start is refused.
    write('identities.json', '{"from":"the old file, edited"}\n');
    await assert.rejects(
      loadDocumentSnapshot(table, { root, log: assert.fail }),
      error => error.code === 'documents_conflict',
    );
  });
});
