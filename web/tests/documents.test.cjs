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
    // A write during the backoff waits for the retry instead of hammering the database.
    documents.write(file('identities.json'), 'newer');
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
      bodies: ['newer', 'two'],
    });
    assert.deepEqual(table.bodies(), { 'identities.json': 'newer', 'organizations.json': 'two' });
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
    // A second start finds every row and imports nothing.
    const before = table.calls.length;
    const again = await loadDocumentSnapshot(table, { root });
    assert.deepEqual(again, snapshot);
    assert.deepEqual(
      table.calls.slice(before).map(call => call.text),
      ['SELECT name, body FROM documents'],
    );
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
