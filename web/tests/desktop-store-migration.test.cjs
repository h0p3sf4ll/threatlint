'use strict';

/**
 * Feature: the desktop folds the 18 December build's per-account stores back into one local store.
 *
 * desktop/store-migration.cjs runs on fresh temporary userData folders here, never on a real one.
 * Names: L is <userData>/workbench, S workbench.adopting, A accounts/<32 hex>/workbench, M
 * accounts/local-data.json (the copy marker), J account.json (the Auth0 sign-in), R
 * store-migration.json (the record).
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');
const { migrateDesktopStores, markNoticeShown, stamp } = require('../desktop/store-migration.cjs');
const { startWorkbench, offlineIntegrations } = require('./helpers/workbench.cjs');

const A_ID = 'a'.repeat(32);
const B_ID = 'b'.repeat(32);
const NOW = Date.parse('2026-12-20T22:49:00.123Z');
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const POSIX = process.platform !== 'win32';
const LINKS = POSIX ? false : 'Windows needs a privilege to make symbolic links';
// Folder permissions that refuse this process: not on Windows, and not as root, who reads anyway.
const ROOT_OR_WINDOWS =
  !POSIX || process.getuid?.() === 0 ? 'needs POSIX permissions that apply to this user' : false;

function userDataFolder(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-store-migration-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));
  return root;
}

const L = userData => path.join(userData, 'workbench');
const S = userData => path.join(userData, 'workbench.adopting');
const A = (userData, id = A_ID) => path.join(userData, 'accounts', id, 'workbench');
const M = userData => path.join(userData, 'accounts', 'local-data.json');
const J = userData => path.join(userData, 'account.json');
const R = userData => path.join(userData, 'store-migration.json');
const KEPT = `workbench-before-sign-in-${stamp(NOW)}`;

/** Every entry under folder, links not followed: relative path -> sha256, 'folder' or 'link'. */
function tree(folder) {
  const found = {};
  const walk = (current, relative) => {
    for (const name of fs.readdirSync(current).sort()) {
      const file = path.join(current, name);
      const key = relative ? `${relative}/${name}` : name;
      const stats = fs.lstatSync(file);
      if (stats.isSymbolicLink()) found[key] = 'link';
      else if (stats.isDirectory()) {
        found[key] = 'folder';
        walk(file, key);
      } else found[key] = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    }
  };
  if (fs.existsSync(folder)) walk(folder, '');
  return found;
}

/** The contents of every file under folder, as a sorted list: what no step may lose. */
function contents(folder, except = []) {
  return Object.entries(tree(folder))
    .filter(([key, value]) => !['folder', 'link'].includes(value) && !except.includes(key))
    .map(([, value]) => value)
    .sort();
}

/** Sets the modification time of folder and everything under it (links not followed). */
function age(folder, ms) {
  const seconds = ms / 1000;
  for (const key of Object.keys(tree(folder)).reverse()) {
    const file = path.join(folder, ...key.split('/'));
    if (!fs.lstatSync(file).isSymbolicLink()) fs.utimesSync(file, seconds, seconds);
  }
  fs.utimesSync(folder, seconds, seconds);
}

/** A small store: sessions.json, one report and the team library's sign-in file. */
function writeStore(folder, label, { at = NOW - 3 * DAY, sessions } = {}) {
  fs.mkdirSync(path.join(folder, 'reports', 's1'), { recursive: true });
  fs.writeFileSync(
    path.join(folder, 'sessions.json'),
    JSON.stringify(sessions ?? [{ id: 's1', label }], null, 2),
  );
  fs.writeFileSync(path.join(folder, 'reports', 's1', 'appsec-code-reviewer-1.md'), `# ${label}\n`);
  fs.writeFileSync(
    path.join(folder, 'shared-library.json'),
    `${JSON.stringify(
      {
        version: 1,
        origin: '22222222-2222-4222-8222-222222222222',
        project: 'abcdefghijklmnopqrst.supabase.co',
        bannerDismissed: true,
        consent: { 'abcdefghijklmnopqrst.supabase.co:alice': 0 },
        session: { protection: 'plain', refreshToken: `fixture-refresh-${label}` },
        future: { kept: true },
      },
      null,
      2,
    )}\n`,
  );
  age(folder, at);
}

function writeMarker(userData, account, copiedAt) {
  fs.mkdirSync(path.dirname(M(userData)), { recursive: true });
  fs.writeFileSync(
    M(userData),
    JSON.stringify({ version: 1, account, copiedAt: new Date(copiedAt).toISOString() }),
  );
}

const record = userData => JSON.parse(fs.readFileSync(R(userData), 'utf8'));
const signIn = folder =>
  JSON.parse(fs.readFileSync(path.join(folder, 'shared-library.json'), 'utf8'));

/** node:fs/promises, recording every call by name and path, with failures chosen by the test. */
function recordingFs({ fail = () => null } = {}) {
  const calls = [];
  const wrapped = {};
  for (const name of ['lstat', 'readdir', 'readFile', 'writeFile', 'rename', 'rm', 'open']) {
    wrapped[name] = async (...args) => {
      calls.push([name, ...args.slice(0, 2).map(arg => (typeof arg === 'string' ? arg : null))]);
      const code = fail(name, ...args);
      if (code) throw Object.assign(new Error(`${name} refused`), { code });
      return fs.promises[name](...args);
    };
  }
  return { fs: wrapped, calls };
}

/**
 * One launch's migration, logging and pausing into arrays. It runs as on Windows unless the test
 * names another platform, so the refusals a test injects are the momentary ones there.
 */
async function migrate(userData, options = {}) {
  const logs = [];
  const waits = [];
  const answer = await migrateDesktopStores(userData, {
    log: line => logs.push(line),
    now: () => NOW,
    wait: async ms => waits.push(ms),
    platform: 'win32',
    ...options,
  });
  return { answer, logs, waits };
}

/** A store-migration.json file, or a temporary one it was written through. */
const isRecordFile = key => key.startsWith('store-migration.json');

/**
 * node:fs/promises that stops for good right after its n-th change (a write, a rename or a
 * removal) has happened, like a process that ends there: every later call fails.
 */
function crashingFs(after) {
  let changes = 0;
  let crashed = false;
  const stopped = () => Object.assign(new Error('stopped'), { code: 'ECRASH' });
  const wrapped = {};
  for (const name of ['lstat', 'readdir', 'readFile', 'writeFile', 'rename', 'rm']) {
    wrapped[name] = async (...args) => {
      if (crashed) throw stopped();
      const result = await fs.promises[name](...args);
      if (['writeFile', 'rename', 'rm'].includes(name) && (changes += 1) === after) {
        crashed = true;
        throw stopped();
      }
      return result;
    };
  }
  return { fs: wrapped, crashed: () => crashed };
}

/** A real Workbench on storageDir, offline and with no model, and a caller for its routes. */
async function openWorkbench(t, storageDir) {
  const { createWorkbench } = require('../server.js');
  const workbench = createWorkbench({
    storageDir,
    integrations: offlineIntegrations(),
    runProvider: async () => assert.fail('no model is called'),
  });
  await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${workbench.server.address().port}`;
  const call = async (route, body) => {
    const response = await fetch(base + route, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { 'Content-Type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    return { status: response.status, text, json: () => JSON.parse(text) };
  };
  return { workbench, call };
}

const reportMarkdown = title => `# ${title}\n\n## Summary\n\nNo findings in this fixture.\n`;

/**
 * The first line of each report the session lists, sorted, after checking that every saved path
 * lies in store and that the report downloads.
 */
async function reportTexts({ workbench, call }, sessionId, store) {
  const texts = [];
  for (const report of workbench.store.sessions.get(sessionId).reports) {
    assert.ok(report.mdPath.startsWith(store + path.sep), report.mdPath);
    const download = await call(
      `/api/report/${sessionId}/${report.agentId}/${report.timestamp}/md`,
    );
    assert.equal(download.status, 200, download.text);
    texts.push(download.text.split('\n')[0]);
  }
  return texts.sort();
}

describe('Feature: the first launch decides once: none, adopted or parked', () => {
  it('Scenario: Given no accounts folder, with or without a workbench folder, then nothing moves and the record says none', async t => {
    for (const local of [false, true]) {
      const userData = userDataFolder(t);
      if (local) writeStore(L(userData), 'local');
      const before = tree(userData);
      const { answer } = await migrate(userData);
      assert.deepEqual(answer, {
        result: 'none',
        store: L(userData),
        adoptedFrom: null,
        notice: null,
      });
      const after = tree(userData);
      delete after['store-migration.json'];
      assert.deepEqual(after, before);
      assert.deepEqual(record(userData), {
        version: 1,
        result: 'none',
        at: new Date(NOW).toISOString(),
        stores: [],
        notified: {},
        signedOut: false,
      });
      if (POSIX) assert.equal(fs.statSync(R(userData)).mode & 0o777, 0o600);
    }
  });

  it('Scenario: Given one account store that got the copy and a workbench unchanged since, then the account store becomes workbench and the old one is kept beside it', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'before sign-in', { at: NOW - 3 * DAY });
    writeStore(A(userData), 'signed in', { at: NOW - HOUR });
    writeMarker(userData, A_ID, NOW - 2 * DAY);
    const local = tree(L(userData));
    const account = tree(A(userData));
    const everything = contents(userData);
    const { answer } = await migrate(userData);
    assert.deepEqual(answer, {
      result: 'adopted',
      store: L(userData),
      adoptedFrom: A_ID,
      notice: null,
    });
    assert.deepEqual(tree(L(userData)), account);
    assert.deepEqual(tree(path.join(userData, KEPT)), local);
    // The emptied account folder and the copy marker stay: nothing here deletes.
    assert.deepEqual(fs.readdirSync(path.join(userData, 'accounts', A_ID)), []);
    assert.ok(fs.existsSync(M(userData)));
    assert.equal(fs.existsSync(S(userData)), false);
    assert.deepEqual(contents(userData, ['store-migration.json']), everything);
    // The adopted store keeps its own sign-in: it is the one that refreshed it last.
    assert.equal(signIn(L(userData)).session.refreshToken, 'fixture-refresh-signed in');
    assert.deepEqual(record(userData), {
      version: 1,
      result: 'adopted',
      from: A_ID,
      keptAs: KEPT,
      at: new Date(NOW).toISOString(),
      stores: [],
      notified: {},
      signedOut: false,
    });
  });

  it('Scenario: Given one account store and no workbench folder, or an empty one, with the copy marker or with nothing else, then it is adopted', async t => {
    for (const marker of [true, false]) {
      for (const empty of [false, true]) {
        const label = `marker=${marker} empty workbench=${empty}`;
        const userData = userDataFolder(t);
        writeStore(A(userData), 'signed in');
        if (marker) writeMarker(userData, A_ID, NOW - 2 * DAY);
        // An empty workbench holds no data: a Workbench started on a fresh folder leaves it so.
        if (empty) fs.mkdirSync(L(userData));
        const account = tree(A(userData));
        const { answer } = await migrate(userData);
        assert.equal(answer.result, 'adopted', label);
        assert.equal(answer.adoptedFrom, A_ID, label);
        assert.deepEqual(tree(L(userData)), account, label);
        // The empty folder is kept aside like any other: nothing here deletes.
        assert.equal(record(userData).keptAs, empty ? KEPT : null, label);
        if (empty) assert.deepEqual(fs.readdirSync(path.join(userData, KEPT)), [], label);
        else
          assert.equal(
            fs.readdirSync(userData).some(name => name.startsWith('workbench-before-sign-in-')),
            false,
            label,
          );
      }
    }
  });

  it('Scenario: Given a first launch that failed before deciding and a Workbench that made an empty workbench folder, then the next launch still adopts the only account store', async t => {
    const userData = userDataFolder(t);
    writeStore(A(userData), 'signed in');
    const account = tree(A(userData));
    const flaky = recordingFs({ fail: name => (name === 'readdir' ? 'EIO' : null) });
    const first = await migrate(userData, { fs: flaky.fs });
    assert.deepEqual(first.answer, {
      result: 'error',
      store: L(userData),
      adoptedFrom: null,
      notice: null,
    });
    // What createStore does with the folder it is given (store.cjs).
    fs.mkdirSync(L(userData), { mode: 0o700 });
    const { answer } = await migrate(userData);
    assert.equal(answer.result, 'adopted');
    assert.deepEqual(tree(L(userData)), account);
  });

  it('Scenario: Given two account stores, then both are parked where they are and the person is told', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local');
    writeStore(A(userData, A_ID), 'first');
    writeStore(A(userData, B_ID), 'second');
    const before = tree(userData);
    const { answer } = await migrate(userData);
    assert.deepEqual(answer, {
      result: 'parked',
      store: L(userData),
      adoptedFrom: null,
      notice: { folders: [A(userData, A_ID), A(userData, B_ID)], signedOut: false },
    });
    const after = tree(userData);
    delete after['store-migration.json'];
    assert.deepEqual(after, before, 'nothing moved and no sign-in was cleared: there was no copy');
    assert.deepEqual(record(userData).stores, [
      `accounts/${A_ID}/workbench`,
      `accounts/${B_ID}/workbench`,
    ]);
  });

  it('Scenario: Given one account store without proof (no copy marker, a workbench beside it, or a marker naming another account), then it is parked', async t => {
    const cases = [
      { name: 'no marker next to a workbench', local: true, marker: null },
      { name: 'a marker naming another account', local: true, marker: B_ID },
      { name: 'a marker naming another account and no workbench', local: false, marker: B_ID },
    ];
    for (const { name, local, marker } of cases) {
      const userData = userDataFolder(t);
      if (local) writeStore(L(userData), 'local');
      writeStore(A(userData), 'signed in');
      if (marker) writeMarker(userData, marker, NOW - 2 * DAY);
      const account = tree(A(userData));
      const { answer } = await migrate(userData);
      assert.equal(answer.result, 'parked', name);
      assert.deepEqual(answer.notice.folders, [A(userData)], name);
      assert.deepEqual(tree(A(userData)), account, name);
    }
  });

  it('Scenario: Given the copy marker and a workbench changed after the copy, then the account store is parked and the copied sign-in in workbench is cleared, keeping everything else', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local', { at: NOW - 3 * DAY });
    writeStore(A(userData), 'signed in');
    writeMarker(userData, A_ID, NOW - 2 * DAY);
    // An older build was used after the copy: one report changed.
    const changed = path.join(L(userData), 'reports', 's1', 'appsec-code-reviewer-1.md');
    fs.utimesSync(changed, (NOW - DAY) / 1000, (NOW - DAY) / 1000);
    const before = signIn(L(userData));
    const { answer } = await migrate(userData);
    assert.equal(answer.result, 'parked');
    assert.deepEqual(answer.notice, { folders: [A(userData)], signedOut: true });
    assert.deepEqual(signIn(L(userData)), { ...before, session: null });
    if (POSIX)
      assert.equal(fs.statSync(path.join(L(userData), 'shared-library.json')).mode & 0o777, 0o600);
    // The account store keeps its own sign-in.
    assert.equal(signIn(A(userData)).session.refreshToken, 'fixture-refresh-signed in');
    assert.equal(record(userData).signedOut, true);
  });

  it(
    'Scenario: Given a folder in workbench that cannot be read, then workbench counts as changed and the account store is parked',
    { skip: ROOT_OR_WINDOWS },
    async t => {
      const userData = userDataFolder(t);
      writeStore(L(userData), 'local', { at: NOW - 3 * DAY });
      writeStore(A(userData), 'signed in');
      writeMarker(userData, A_ID, NOW - 2 * DAY);
      const locked = path.join(L(userData), 'locked');
      fs.mkdirSync(locked);
      age(L(userData), NOW - 3 * DAY);
      fs.chmodSync(locked, 0o000);
      let answer, logs;
      try {
        ({ answer, logs } = await migrate(userData));
      } finally {
        // Before the folder is removed (the removal runs first among the cleanups).
        fs.chmodSync(locked, 0o700);
      }
      assert.deepEqual(answer, {
        result: 'parked',
        store: L(userData),
        adoptedFrom: null,
        notice: { folders: [A(userData)], signedOut: true },
      });
      assert.deepEqual(logs, ['Store migration: walk failed (EACCES), so it counts as changed.']);
      assert.ok(fs.existsSync(A(userData)), 'nothing was moved');
    },
  );

  it(
    'Scenario: Given the copied sign-in cannot be cleared (a read-only workbench), then it is tried 10 times, the stores are still parked and the person told, without the sign-in line',
    { skip: ROOT_OR_WINDOWS },
    async t => {
      const userData = userDataFolder(t);
      writeStore(L(userData), 'local', { at: NOW - 3 * DAY });
      writeStore(A(userData, A_ID), 'first');
      writeStore(A(userData, B_ID), 'second');
      writeMarker(userData, A_ID, NOW - 2 * DAY);
      fs.chmodSync(L(userData), 0o500);
      let answer, logs, waits;
      try {
        ({ answer, logs, waits } = await migrate(userData));
      } finally {
        fs.chmodSync(L(userData), 0o700);
      }
      assert.deepEqual(answer, {
        result: 'parked',
        store: L(userData),
        adoptedFrom: null,
        notice: { folders: [A(userData, A_ID), A(userData, B_ID)], signedOut: false },
      });
      assert.deepEqual(waits, Array(9).fill(200));
      assert.deepEqual(logs, ['Store migration: sign-out failed (EACCES).']);
      assert.equal(record(userData).signedOut, false);
      assert.ok(signIn(L(userData)).session, 'the sign-in is still there, and not claimed cleared');
    },
  );

  it('Scenario: Given a launch that stops after clearing the copied sign-in and before writing the outcome, then the next launch still says to sign in again', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local', { at: NOW - 3 * DAY });
    writeStore(A(userData), 'signed in');
    writeMarker(userData, A_ID, NOW - 2 * DAY);
    fs.utimesSync(L(userData), (NOW - DAY) / 1000, (NOW - DAY) / 1000);
    // The record is written twice: 'parking' (a write and a rename), then the sign-in is cleared,
    // then the outcome, whose write is where this launch stops.
    const first = await migrate(userData, { fs: crashingFs(3).fs });
    assert.equal(first.answer.result, 'error');
    assert.equal(signIn(L(userData)).session, null);
    assert.equal(record(userData).result, 'parking');
    const { answer } = await migrate(userData);
    assert.deepEqual(answer.notice, { folders: [A(userData)], signedOut: true });
    assert.equal(record(userData).result, 'parked');
    assert.equal(record(userData).signedOut, true);
  });

  it(
    'Scenario: Given a symbolic link for an account folder, its workbench or the accounts folder, then it is parked and never followed',
    { skip: LINKS },
    async t => {
      for (const where of ['account', 'workbench', 'accounts']) {
        const userData = userDataFolder(t);
        const outside = userDataFolder(t);
        writeStore(path.join(outside, 'workbench'), 'elsewhere');
        const target = tree(outside);
        if (where === 'accounts') {
          fs.mkdirSync(path.join(outside, A_ID));
          fs.renameSync(path.join(outside, 'workbench'), path.join(outside, A_ID, 'workbench'));
          fs.symlinkSync(outside, path.join(userData, 'accounts'));
        } else if (where === 'account') {
          fs.mkdirSync(path.join(userData, 'accounts'));
          fs.symlinkSync(outside, path.join(userData, 'accounts', A_ID));
        } else {
          fs.mkdirSync(path.join(userData, 'accounts', A_ID), { recursive: true });
          fs.symlinkSync(path.join(outside, 'workbench'), A(userData));
        }
        const after = tree(outside);
        const { answer } = await migrate(userData);
        assert.equal(answer.result, 'parked', where);
        assert.equal(answer.store, L(userData), where);
        assert.equal(answer.notice.folders.length, 1, where);
        assert.equal(fs.existsSync(L(userData)), false, `${where}: nothing was adopted`);
        assert.deepEqual(tree(outside), after, `${where}: the link's target is untouched`);
        if (where !== 'accounts') assert.deepEqual(after, target);
      }
    },
  );
});

describe('Feature: the fold-back survives a crash and runs once', () => {
  /** One account store with the copy, and a workbench: the adoptable layout. */
  function adoptable(t) {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'before sign-in', { at: NOW - 3 * DAY });
    writeStore(A(userData), 'signed in', { at: NOW - HOUR });
    writeMarker(userData, A_ID, NOW - 2 * DAY);
    return { userData, local: tree(L(userData)), account: tree(A(userData)) };
  }

  /** The account store alone, with no copy marker and no workbench folder: also adoptable. */
  function accountOnly(t) {
    const userData = userDataFolder(t);
    writeStore(A(userData), 'signed in', { at: NOW - HOUR });
    return { userData, local: null, account: tree(A(userData)) };
  }

  it('Scenario: Given a launch that stops for good after any step (a record write or a rename), when the next launch runs, then the adoption finishes with the same account and kept name, and no file is lost', async t => {
    for (const [layout, prepare] of [
      ['with a workbench and the copy marker', adoptable],
      ['with the account store alone', accountOnly],
    ]) {
      let points = 0;
      for (let after = 1; after < 20; after += 1) {
        const { userData, local, account } = prepare(t);
        const everything = contents(userData);
        const crash = crashingFs(after);
        await migrate(userData, { fs: crash.fs });
        if (!crash.crashed()) break;
        points += 1;
        const label = `${layout}, stopped after change ${after}`;
        const { answer } = await migrate(userData);
        assert.deepEqual(
          answer,
          { result: 'adopted', store: L(userData), adoptedFrom: A_ID, notice: null },
          label,
        );
        assert.deepEqual(tree(L(userData)), account, label);
        assert.equal(fs.existsSync(S(userData)), false, label);
        assert.equal(record(userData).from, A_ID, label);
        assert.equal(record(userData).keptAs, local ? KEPT : null, label);
        if (local) assert.deepEqual(tree(path.join(userData, KEPT)), local, label);
        const left = contents(userData, Object.keys(tree(userData)).filter(isRecordFile));
        assert.deepEqual(left, everything, label);
      }
      // The intent (2 changes), each rename, and the outcome (2 changes).
      assert.equal(points, prepare === adoptable ? 7 : 6, layout);
    }
  });

  it('Scenario: Given the second rename refused on every try, when the Workbench runs on workbench meanwhile and saves a report there, then the next launch parks the account store and the report stays in workbench', async t => {
    // Refused: only renames from workbench (the account store then goes back home at once), or
    // every rename from workbench and workbench.adopting (it cannot, and waits as workbench.adopting).
    for (const refused of [[L], [L, S]]) {
      const { userData, account } = adoptable(t);
      const sources = refused.map(name => name(userData));
      const busy = recordingFs({
        fail: (name, from) => (name === 'rename' && sources.includes(from) ? 'EPERM' : null),
      });
      const first = await migrate(userData, { fs: busy.fs });
      const waiting = refused.length === 2 ? S(userData) : A(userData);
      const label = `refused from ${refused.length === 2 ? 'both' : 'workbench'}`;
      assert.deepEqual(
        first.answer,
        {
          result: 'error',
          store: L(userData),
          adoptedFrom: null,
          notice: { folders: [waiting], signedOut: false, unfinished: true },
        },
        label,
      );
      // The error launch: the Workbench saves a new report in workbench.
      const saved = path.join(L(userData), 'reports', 's2', 'appsec-code-reviewer-2.md');
      fs.mkdirSync(path.dirname(saved), { recursive: true });
      fs.writeFileSync(saved, '# Saved during the error launch\n');
      fs.writeFileSync(
        path.join(L(userData), 'sessions.json'),
        JSON.stringify([{ id: 's1' }, { id: 's2' }]),
      );
      for (const file of [saved, path.join(L(userData), 'sessions.json')])
        fs.utimesSync(file, (NOW - HOUR) / 1000, (NOW - HOUR) / 1000);
      const second = await migrate(userData);
      assert.deepEqual(
        second.answer,
        {
          result: 'parked',
          store: L(userData),
          adoptedFrom: null,
          notice: { folders: [A(userData)], signedOut: true },
        },
        label,
      );
      assert.ok(fs.existsSync(saved), `${label}: the report is still in workbench`);
      assert.deepEqual(tree(A(userData)), account, `${label}: the account store is back, whole`);
      assert.equal(fs.existsSync(S(userData)), false, label);
      assert.equal(fs.existsSync(path.join(userData, KEPT)), false, label);
      assert.equal(signIn(L(userData)).session, null, `${label}: the copied sign-in is cleared`);
    }
  });

  it('Scenario: Given the last rename refused with no workbench folder, when the Workbench runs on workbench.adopting and saves a report, then after the next launch every report and workspace opens from workbench', async t => {
    // The harness gives this process a private THREATLINT_HOME and no team library or network.
    await startWorkbench(t);
    const userData = userDataFolder(t);
    const repository = path.join(userData, 'repository');
    fs.mkdirSync(repository);
    fs.writeFileSync(path.join(repository, 'README.md'), '# Acme app\n');
    // The 18 December build: the only data is the account's store.
    const signedIn = await openWorkbench(t, A(userData));
    const { sessionId } = (
      await signedIn.call('/api/session/local', { repoPath: repository })
    ).json();
    await signedIn.workbench.generateReport(
      'appsec-code-reviewer',
      reportMarkdown('While signed in'),
      sessionId,
    );
    await signedIn.workbench.close();

    const busy = recordingFs({
      fail: (name, from) => (name === 'rename' && from === S(userData) ? 'EBUSY' : null),
    });
    const first = await migrate(userData, { fs: busy.fs });
    // The Workbench runs on the account's store: the team library's sharing rule must know whose.
    assert.deepEqual(first.answer, {
      result: 'error',
      store: S(userData),
      adoptedFrom: A_ID,
      notice: null,
    });
    assert.equal(fs.existsSync(L(userData)), false, 'no empty workbench is made');
    // The error launch runs on workbench.adopting: the signed-in report opens, and a new one is saved.
    const during = await openWorkbench(t, S(userData));
    assert.deepEqual(await reportTexts(during, sessionId, S(userData)), ['# While signed in']);
    await during.workbench.generateReport(
      'appsec-code-reviewer',
      reportMarkdown('During the error launch'),
      sessionId,
    );
    await during.workbench.close();

    const second = await migrate(userData);
    assert.equal(second.answer.result, 'adopted');
    assert.equal(second.answer.adoptedFrom, A_ID);
    const after = await openWorkbench(t, L(userData));
    t.after(() => after.workbench.close());
    assert.deepEqual(await reportTexts(after, sessionId, L(userData)), [
      '# During the error launch',
      '# While signed in',
    ]);
  });

  it('Scenario: Given an empty workbench beside the only account store and the last rename refused on every try, then the Workbench runs on workbench.adopting with the reports, and the next launch adopts it with everything saved meanwhile', async t => {
    for (const marker of [false, true]) {
      const userData = userDataFolder(t);
      writeStore(A(userData), 'signed in', { at: NOW - HOUR });
      fs.mkdirSync(L(userData));
      if (marker) writeMarker(userData, A_ID, NOW - 2 * DAY);
      const account = tree(A(userData));
      const label = marker ? 'with the copy marker' : 'without one';
      const busy = recordingFs({
        fail: (name, from, to) =>
          name === 'rename' && from === S(userData) && to === L(userData) ? 'EPERM' : null,
      });
      const first = await migrate(userData, { fs: busy.fs });
      assert.deepEqual(
        first.answer,
        { result: 'error', store: S(userData), adoptedFrom: A_ID, notice: null },
        label,
      );
      assert.equal(fs.existsSync(L(userData)), false, `${label}: the empty workbench stays aside`);
      assert.deepEqual(fs.readdirSync(path.join(userData, KEPT)), [], label);
      assert.deepEqual(tree(S(userData)), account, label);
      // The error launch saves a report in workbench.adopting.
      const saved = path.join('reports', 's2', 'appsec-code-reviewer-2.md');
      fs.mkdirSync(path.dirname(path.join(S(userData), saved)), { recursive: true });
      fs.writeFileSync(path.join(S(userData), saved), '# Saved during the error launch\n');
      const second = await migrate(userData);
      assert.deepEqual(
        second.answer,
        { result: 'adopted', store: L(userData), adoptedFrom: A_ID, notice: null },
        label,
      );
      // Everything the account store held, and the report saved meanwhile.
      const after = tree(L(userData));
      for (const [key, value] of Object.entries(account))
        assert.equal(after[key], value, `${label}: ${key}`);
      assert.ok(fs.existsSync(path.join(L(userData), saved)), label);
      assert.equal(fs.existsSync(S(userData)), false, label);
      assert.equal(record(userData).keptAs, KEPT, label);
    }
  });

  it('Scenario: Given workbench.adopting and no record (it was lost), then the one account folder left without a store is the account, and the copy marker decides whether workbench may be kept aside', async t => {
    for (const changed of [false, true]) {
      const { userData, local, account } = adoptable(t);
      fs.renameSync(A(userData), S(userData));
      if (changed) {
        const report = path.join(L(userData), 'reports', 's1', 'appsec-code-reviewer-1.md');
        fs.utimesSync(report, (NOW - DAY) / 1000, (NOW - DAY) / 1000);
      }
      const { answer } = await migrate(userData);
      if (!changed) {
        assert.deepEqual(answer, {
          result: 'adopted',
          store: L(userData),
          adoptedFrom: A_ID,
          notice: null,
        });
        assert.deepEqual(tree(L(userData)), account);
        assert.deepEqual(tree(path.join(userData, KEPT)), local);
      } else {
        // workbench was used after the copy: the account store goes home and is parked.
        assert.equal(answer.result, 'parked');
        assert.deepEqual(answer.notice, { folders: [A(userData)], signedOut: true });
        assert.deepEqual(tree(A(userData)), account);
        assert.equal(fs.existsSync(S(userData)), false);
      }
    }
  });

  it('Scenario: Given workbench.adopting that cannot go back (an older build made a new store for its account) and a workbench used since, then it is parked where it is and the notice names it', async t => {
    const { userData, account } = adoptable(t);
    // A launch recorded its intent and moved the account store, then stopped.
    fs.writeFileSync(
      R(userData),
      JSON.stringify({
        version: 1,
        result: 'adopting',
        from: A_ID,
        copiedAt: new Date(NOW - 2 * DAY).toISOString(),
        keptAs: KEPT,
        at: new Date(NOW).toISOString(),
        stores: [],
        notified: {},
        signedOut: false,
      }),
    );
    fs.renameSync(A(userData), S(userData));
    // An older build then made a new store for that account, and workbench was used.
    writeStore(A(userData), 'made again', { at: NOW - HOUR });
    const report = path.join(L(userData), 'reports', 's1', 'appsec-code-reviewer-1.md');
    fs.utimesSync(report, (NOW - DAY) / 1000, (NOW - DAY) / 1000);
    const { answer } = await migrate(userData);
    assert.deepEqual(answer, {
      result: 'parked',
      store: L(userData),
      adoptedFrom: null,
      notice: { folders: [A(userData), S(userData)], signedOut: true },
    });
    assert.deepEqual(tree(S(userData)), account);
    assert.deepEqual(record(userData).stores, [`accounts/${A_ID}/workbench`, 'workbench.adopting']);
    await markNoticeShown(userData, answer.notice.folders, { now: () => NOW + HOUR });
    const { answer: again } = await migrate(userData, { now: () => NOW + 2 * HOUR });
    assert.equal(again.notice, null, 'it is not adopted or moved later');
    assert.deepEqual(tree(S(userData)), account);
  });

  it('Scenario: Given a finished fold-back, when the app starts again, then nothing is renamed, written or changed', async t => {
    const { userData } = adoptable(t);
    const { answer: first } = await migrate(userData);
    const before = tree(userData);
    const recorder = recordingFs();
    const { answer: second } = await migrate(userData, { fs: recorder.fs });
    assert.deepEqual(second, first);
    assert.deepEqual(tree(userData), before);
    const writes = recorder.calls.filter(([name]) => ['rename', 'writeFile', 'rm'].includes(name));
    assert.deepEqual(writes, []);
  });

  it('Scenario: Given Windows holding a file (EPERM, EBUSY or EACCES on every try), then the rename is tried 10 times, 200 ms apart, and the launch still answers a store', async t => {
    for (const code of ['EPERM', 'EBUSY', 'EACCES']) {
      const { userData } = adoptable(t);
      const before = tree(userData);
      const busy = recordingFs({
        fail: (name, from) => (name === 'rename' && from === A(userData) ? code : null),
      });
      const { answer, waits, logs } = await migrate(userData, { fs: busy.fs });
      // The person is told where the signed-in reports are, as they are not opened this time, and
      // that the next launch tries again.
      assert.deepEqual(answer, {
        result: 'error',
        store: L(userData),
        adoptedFrom: null,
        notice: { folders: [A(userData)], signedOut: false, unfinished: true },
      });
      const tries = busy.calls.filter(([name, from]) => name === 'rename' && from === A(userData));
      assert.equal(tries.length, 10, code);
      assert.deepEqual(waits, Array(9).fill(200), code);
      assert.deepEqual(logs, [`Store migration: rename failed (${code}).`]);
      const after = tree(userData);
      delete after['store-migration.json'];
      assert.deepEqual(after, before, 'nothing moved');
      // Only the intent is recorded, so the next launch decides again.
      assert.equal(record(userData).result, 'adopting');
    }
  });

  it('Scenario: Given macOS or Linux refusing a rename with EPERM or EACCES (a permission), then it is not tried again and the launch answers at once; EBUSY is still tried 10 times', async t => {
    for (const platform of ['darwin', 'linux']) {
      for (const code of ['EPERM', 'EACCES', 'EBUSY']) {
        const { userData } = adoptable(t);
        const refused = recordingFs({
          fail: (name, from) => (name === 'rename' && from === A(userData) ? code : null),
        });
        const { answer, waits, logs } = await migrate(userData, { fs: refused.fs, platform });
        assert.equal(answer.result, 'error', `${platform} ${code}`);
        assert.equal(answer.store, L(userData));
        const tries = refused.calls.filter(
          ([name, from]) => name === 'rename' && from === A(userData),
        );
        const momentary = code === 'EBUSY';
        assert.equal(tries.length, momentary ? 10 : 1, `${platform} ${code}`);
        assert.deepEqual(waits, momentary ? Array(9).fill(200) : [], `${platform} ${code}`);
        assert.deepEqual(logs, [`Store migration: rename failed (${code}).`]);
      }
    }
  });

  it('Scenario: Given a rename refused twice and then allowed, then the fold-back completes', async t => {
    const { userData, account } = adoptable(t);
    let refusals = 0;
    const flaky = recordingFs({
      fail: name => (name === 'rename' && refusals < 2 ? (refusals++, 'EBUSY') : null),
    });
    const { answer, waits } = await migrate(userData, { fs: flaky.fs });
    assert.equal(answer.result, 'adopted');
    assert.deepEqual(waits, [200, 200]);
    assert.deepEqual(tree(L(userData)), account);
  });

  it('Scenario: Given any step that throws, or a record that is not valid, then the launch never rejects and names the folder that holds the data', async t => {
    const broken = {
      lstat: async () => Promise.reject(Object.assign(new Error('x'), { code: 'EIO' })),
    };
    const userData = userDataFolder(t);
    const { answer } = await migrate(userData, { fs: broken });
    assert.deepEqual(answer, {
      result: 'error',
      store: L(userData),
      adoptedFrom: null,
      notice: null,
    });
    // A record that does not parse, or names a store outside userData, is not acted on.
    for (const text of [
      '{',
      JSON.stringify({ version: 1, result: 'parked', at: 'x', stores: [] }),
      JSON.stringify({
        version: 1,
        result: 'parked',
        at: new Date(NOW).toISOString(),
        stores: ['../elsewhere'],
      }),
    ]) {
      const folder = userDataFolder(t);
      writeStore(A(folder), 'signed in');
      fs.writeFileSync(R(folder), text);
      const before = tree(folder);
      const { answer: invalid, logs } = await migrate(folder);
      assert.equal(invalid.result, 'error', text);
      assert.equal(invalid.store, L(folder));
      // Nothing could be recorded, so the account store is named at every such launch, as unfinished.
      assert.deepEqual(invalid.notice, {
        folders: [A(folder)],
        signedOut: false,
        unfinished: true,
      });
      assert.deepEqual(tree(folder), before);
      assert.deepEqual(logs, ['Store migration: record failed (EINVALID).']);
    }
  });

  it("Scenario: Given workbench.adopting is a symbolic link or a file and there is no workbench, then the Workbench starts on workbench, never through it, and the link's target is untouched", async t => {
    for (const kind of POSIX ? ['link', 'file'] : ['file']) {
      const userData = userDataFolder(t);
      const outside = userDataFolder(t);
      writeStore(path.join(outside, 'workbench'), 'elsewhere');
      const target = tree(outside);
      writeStore(A(userData), 'signed in');
      if (kind === 'link') fs.symlinkSync(path.join(outside, 'workbench'), S(userData));
      else fs.writeFileSync(S(userData), 'not a folder');
      const { answer, logs } = await migrate(userData);
      assert.deepEqual(
        answer,
        {
          result: 'error',
          store: L(userData),
          adoptedFrom: null,
          notice: { folders: [A(userData)], signedOut: false, unfinished: true },
        },
        kind,
      );
      assert.deepEqual(logs, ['Store migration: adopting failed (ENOTDIR).'], kind);
      assert.deepEqual(tree(outside), target, kind);
      assert.ok(fs.existsSync(A(userData)), kind);
    }
  });

  it('Scenario: Given the time a folder is kept under, then its name has no character Windows refuses', () => {
    assert.equal(stamp(NOW), '20261220T224900Z');
    for (const ms of [0, NOW, Date.parse('2099-01-02T03:04:05.999Z')])
      assert.doesNotMatch(`workbench-before-sign-in-${stamp(ms)}`, /[<>:"/\\|?*]/);
  });

  it('Scenario: Given the kept name is taken, then the next free one is used and nothing is overwritten', async t => {
    const { userData, local } = adoptable(t);
    fs.mkdirSync(path.join(userData, KEPT));
    fs.writeFileSync(path.join(userData, KEPT, 'mine.txt'), 'kept by hand\n');
    const { answer } = await migrate(userData);
    assert.equal(answer.result, 'adopted');
    assert.deepEqual(fs.readdirSync(path.join(userData, KEPT)), ['mine.txt']);
    assert.deepEqual(tree(path.join(userData, `${KEPT}-2`)), local);
    assert.equal(record(userData).keptAs, `${KEPT}-2`);
  });
});

describe('Feature: a file Windows holds for a moment never decides the fold-back', () => {
  /** One account store with the copy, and a workbench unchanged since: adopted. */
  function adoptable(t) {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'before sign-in', { at: NOW - 3 * DAY });
    writeStore(A(userData), 'signed in', { at: NOW - HOUR });
    writeMarker(userData, A_ID, NOW - 2 * DAY);
    return userData;
  }

  /** One account store, no copy marker and an empty workbench: adopted. */
  function emptyWorkbench(t) {
    const userData = userDataFolder(t);
    writeStore(A(userData), 'signed in', { at: NOW - HOUR });
    fs.mkdirSync(L(userData));
    return userData;
  }

  /** recordingFs that answers code the first time each call picked by refuse is made. */
  function refusedOnce(code, refuse) {
    const refused = new Set();
    return recordingFs({
      fail: (name, file) => {
        const key = `${name} ${file}`;
        if (!refuse(name, file) || refused.has(key)) return null;
        refused.add(key);
        return code;
      },
    });
  }

  it('Scenario: Given a folder or an entry in workbench, the copy marker or an empty workbench refused once (EPERM, EBUSY or EACCES) while they are checked, then the read is tried again and the only account store is still adopted', async t => {
    const cases = [
      ['a folder in workbench', adoptable, u => ['readdir', path.join(L(u), 'reports')]],
      ['an entry in workbench', adoptable, u => ['lstat', path.join(L(u), 'reports', 's1')]],
      ['the copy marker', adoptable, u => ['readFile', M(u)]],
      ['an empty workbench', emptyWorkbench, u => ['readdir', L(u)]],
    ];
    for (const code of ['EPERM', 'EBUSY', 'EACCES']) {
      for (const [where, prepare, call] of cases) {
        const userData = prepare(t);
        const account = tree(A(userData));
        const [refusedName, refusedFile] = call(userData);
        const busy = refusedOnce(
          code,
          (name, file) => name === refusedName && file === refusedFile,
        );
        const { answer, waits, logs } = await migrate(userData, { fs: busy.fs });
        const label = `${where}, ${code}`;
        assert.equal(answer.result, 'adopted', label);
        assert.deepEqual(waits, [200], label);
        assert.deepEqual(logs, [], label);
        assert.deepEqual(tree(L(userData)), account, label);
        assert.equal(record(userData).result, 'adopted', label);
      }
    }
  });

  it('Scenario: Given a folder in workbench refused on every try, then it is tried 10 times, 200 ms apart, and workbench counts as changed: the account store is parked', async t => {
    const userData = adoptable(t);
    const reports = path.join(L(userData), 'reports');
    const busy = recordingFs({
      fail: (name, file) => (name === 'readdir' && file === reports ? 'EBUSY' : null),
    });
    const { answer, waits, logs } = await migrate(userData, { fs: busy.fs });
    assert.equal(answer.result, 'parked');
    assert.deepEqual(answer.notice, { folders: [A(userData)], signedOut: true });
    assert.equal(
      busy.calls.filter(([name, file]) => name === 'readdir' && file === reports).length,
      10,
    );
    assert.deepEqual(waits, Array(9).fill(200));
    assert.deepEqual(logs, ['Store migration: walk failed (EBUSY), so it counts as changed.']);
  });

  it('Scenario: Given the copied sign-in file refused once when the stores are parked, then it is still cleared and the first notice says so', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local', { at: NOW - 3 * DAY });
    writeStore(A(userData, A_ID), 'first');
    writeStore(A(userData, B_ID), 'second');
    writeMarker(userData, A_ID, NOW - 2 * DAY);
    const file = path.join(L(userData), 'shared-library.json');
    const { readFileSync } = fs;
    const refused = [];
    // session-file.cjs reads the sign-in synchronously: once for the check, once to clear it.
    t.mock.method(fs, 'readFileSync', (target, ...rest) => {
      if (target === file && refused.length < 2) {
        refused.push(target);
        throw Object.assign(new Error('busy'), { code: 'EBUSY' });
      }
      return readFileSync.call(fs, target, ...rest);
    });
    const { answer, waits, logs } = await migrate(userData);
    t.mock.restoreAll();
    assert.equal(refused.length, 2);
    assert.deepEqual(answer.notice, {
      folders: [A(userData, A_ID), A(userData, B_ID)],
      signedOut: true,
    });
    assert.deepEqual(waits, [200, 200]);
    assert.deepEqual(logs, []);
    assert.equal(signIn(L(userData)).session, null);
    assert.equal(signIn(A(userData, A_ID)).session.refreshToken, 'fixture-refresh-first');
  });

  it('Scenario: Given the record refused once at a later launch, then the launch reads it again and the answered notice stays answered', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local');
    writeStore(A(userData, A_ID), 'first');
    writeStore(A(userData, B_ID), 'second');
    const { answer } = await migrate(userData);
    await markNoticeShown(userData, answer.notice.folders, { now: () => NOW + HOUR });
    for (const call of ['lstat', 'readFile']) {
      const busy = refusedOnce('EBUSY', (name, file) => name === call && file === R(userData));
      const { answer: again, waits } = await migrate(userData, {
        fs: busy.fs,
        now: () => NOW + 2 * HOUR,
      });
      assert.deepEqual(
        again,
        { result: 'parked', store: L(userData), adoptedFrom: null, notice: null },
        call,
      );
      assert.deepEqual(waits, [200], call);
    }
  });
});

describe('Feature: a launch that fails says only what is true and new', () => {
  function parkedTwice(t) {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local');
    writeStore(A(userData, A_ID), 'first');
    writeStore(A(userData, B_ID), 'second');
    return userData;
  }

  /** A launch whose first listing of the accounts folder fails with EIO (never tried again). */
  async function failingOnce(userData, now) {
    const accounts = path.join(userData, 'accounts');
    let failed = false;
    const broken = recordingFs({
      fail: (name, file) =>
        name === 'readdir' && file === accounts && !failed ? ((failed = true), 'EIO') : null,
    });
    return migrate(userData, { fs: broken.fs, now: () => now });
  }

  it('Scenario: Given parked stores whose notice was answered, when a later launch fails, then the notice is not shown again', async t => {
    const userData = parkedTwice(t);
    const { answer } = await migrate(userData);
    await markNoticeShown(userData, answer.notice.folders, { now: () => NOW + HOUR });
    const { answer: failed, logs } = await failingOnce(userData, NOW + 2 * HOUR);
    assert.deepEqual(failed, {
      result: 'error',
      store: L(userData),
      adoptedFrom: null,
      notice: null,
    });
    assert.deepEqual(logs, ['Store migration: list failed (EIO).']);
  });

  it('Scenario: Given parked stores whose notice was not answered yet, when a later launch fails, then the same notice is shown, to be recorded as usual', async t => {
    const userData = parkedTwice(t);
    await migrate(userData);
    const { answer } = await failingOnce(userData, NOW + HOUR);
    assert.deepEqual(answer, {
      result: 'error',
      store: L(userData),
      adoptedFrom: null,
      notice: { folders: [A(userData, A_ID), A(userData, B_ID)], signedOut: false },
    });
    assert.equal(
      await markNoticeShown(userData, answer.notice.folders, { now: () => NOW + HOUR }),
      true,
    );
    const { answer: later } = await migrate(userData, { now: () => NOW + 2 * HOUR });
    assert.equal(later.notice, null);
  });

  it('Scenario: Given a record that cannot be read at all, then every store it does not open is named as unfinished, since nothing tells whether it was shown', async t => {
    const userData = parkedTwice(t);
    const { answer } = await migrate(userData);
    await markNoticeShown(userData, answer.notice.folders, { now: () => NOW + HOUR });
    const broken = recordingFs({
      fail: (name, file) => (name === 'lstat' && file === R(userData) ? 'EIO' : null),
    });
    const { answer: failed } = await migrate(userData, {
      fs: broken.fs,
      now: () => NOW + 2 * HOUR,
    });
    assert.deepEqual(failed.notice, {
      folders: [A(userData, A_ID), A(userData, B_ID)],
      signedOut: false,
      unfinished: true,
    });
    // The next launch that reads the record shows nothing: the notice was answered.
    assert.equal((await migrate(userData, { now: () => NOW + 3 * HOUR })).answer.notice, null);
  });
});

describe('Feature: a launch that fails still says whose account store it runs on', () => {
  /** One account store and an empty workbench: adopted. */
  function oneAccountStore(t) {
    const userData = userDataFolder(t);
    writeStore(A(userData), 'signed in', { at: NOW - HOUR });
    fs.mkdirSync(L(userData));
    return userData;
  }

  it('Scenario: Given workbench.adopting with no record to name its account, when its last rename is refused, then the answer runs on it as an account store whose id is not known', async t => {
    const userData = oneAccountStore(t);
    fs.renameSync(A(userData), S(userData));
    fs.rmdirSync(L(userData));
    const busy = recordingFs({
      fail: (name, from, to) =>
        name === 'rename' && from === S(userData) && to === L(userData) ? 'EPERM' : null,
    });
    const { answer } = await migrate(userData, { fs: busy.fs });
    assert.equal(answer.result, 'error');
    assert.equal(answer.store, S(userData));
    assert.equal(answer.adoptedFrom, 'unknown');
  });

  it('Scenario: Given an adoption whose renames all happened but whose outcome could not be written, then the error answer names the account, and the next launch records it', async t => {
    const userData = oneAccountStore(t);
    const busy = recordingFs({
      fail: (name, file, text) =>
        name === 'writeFile' && String(file).startsWith(R(userData)) && /"adopted"/.test(text)
          ? 'EIO'
          : null,
    });
    const { answer } = await migrate(userData, { fs: busy.fs });
    assert.deepEqual(answer, {
      result: 'error',
      store: L(userData),
      adoptedFrom: A_ID,
      notice: null,
    });
    assert.equal(fs.existsSync(A(userData)), false, 'the account store is workbench now');
    const next = await migrate(userData);
    assert.deepEqual(next.answer, {
      result: 'adopted',
      store: L(userData),
      adoptedFrom: A_ID,
      notice: null,
    });
  });

  it('Scenario: Given a finished adoption, when a later launch fails after reading the record, then it names the account; when the record itself cannot be read, it cannot tell (the team library kept it at an earlier launch)', async t => {
    const userData = oneAccountStore(t);
    assert.equal((await migrate(userData)).answer.adoptedFrom, A_ID);
    const accounts = path.join(userData, 'accounts');
    const listing = recordingFs({
      fail: (name, file) => (name === 'readdir' && file === accounts ? 'EIO' : null),
    });
    const later = await migrate(userData, { fs: listing.fs });
    assert.deepEqual(later.answer, {
      result: 'error',
      store: L(userData),
      adoptedFrom: A_ID,
      notice: null,
    });
    const unreadable = recordingFs({
      fail: (name, file) => (name === 'readFile' && file === R(userData) ? 'EBUSY' : null),
    });
    const blind = await migrate(userData, { fs: unreadable.fs });
    assert.equal(blind.answer.result, 'error');
    assert.equal(blind.answer.store, L(userData));
    assert.equal(blind.answer.adoptedFrom, null);
  });

  it('Scenario: Given workbench.adopting with no record and no one account it could have come from, when it is adopted, then the answer says it came from an account whose id is not known, at every launch', async t => {
    const userData = userDataFolder(t);
    writeStore(S(userData), 'signed in', { at: NOW - HOUR });
    for (const id of [A_ID, B_ID])
      fs.mkdirSync(path.join(userData, 'accounts', id), { recursive: true });
    const { answer } = await migrate(userData);
    assert.deepEqual(answer, {
      result: 'adopted',
      store: L(userData),
      adoptedFrom: 'unknown',
      notice: null,
    });
    assert.equal(record(userData).from, null);
    assert.equal((await migrate(userData)).answer.adoptedFrom, 'unknown');
  });
});

describe('Feature: the Auth0 sign-in file is removed unread', () => {
  it('Scenario: Given account.json, on the first launch or a later one, then it is removed and never opened', async t => {
    for (const later of [false, true]) {
      const userData = userDataFolder(t);
      writeStore(L(userData), 'local');
      if (later) await migrate(userData);
      fs.writeFileSync(J(userData), '{"sealed":"fixture-not-a-token"}');
      const recorder = recordingFs();
      const { answer } = await migrate(userData, { fs: recorder.fs });
      assert.equal(answer.result, 'none');
      assert.equal(fs.existsSync(J(userData)), false);
      const touched = recorder.calls
        .filter(([, file]) => file === J(userData))
        .map(([name]) => name);
      assert.deepEqual(touched, ['lstat', 'rm'], `later=${later}`);
    }
  });

  it('Scenario: Given account.json is a folder, then it is left alone', async t => {
    const userData = userDataFolder(t);
    fs.mkdirSync(J(userData));
    fs.writeFileSync(path.join(J(userData), 'keep.txt'), 'x');
    await migrate(userData);
    assert.deepEqual(fs.readdirSync(J(userData)), ['keep.txt']);
  });
});

describe('Feature: the parked-stores notice is shown once, and again when a store is used again', () => {
  function parkedTwice(t) {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local');
    writeStore(A(userData, A_ID), 'first');
    writeStore(A(userData, B_ID), 'second');
    return userData;
  }

  it('Scenario: Given the notice was shown, when the app starts again, then it is not shown again', async t => {
    const userData = parkedTwice(t);
    const { answer } = await migrate(userData);
    assert.equal(
      await markNoticeShown(userData, answer.notice.folders, { now: () => NOW + HOUR }),
      true,
    );
    assert.deepEqual(record(userData).notified, {
      [`accounts/${A_ID}/workbench`]: new Date(NOW + HOUR).toISOString(),
      [`accounts/${B_ID}/workbench`]: new Date(NOW + HOUR).toISOString(),
    });
    const { answer: again } = await migrate(userData, { now: () => NOW + 2 * HOUR });
    assert.equal(again.result, 'parked');
    assert.equal(again.notice, null);
  });

  it('Scenario: Given the notice was not answered (the app quit first), when the app starts again, then it is shown again', async t => {
    const userData = parkedTwice(t);
    await migrate(userData);
    const { answer } = await migrate(userData, { now: () => NOW + HOUR });
    assert.equal(answer.notice.folders.length, 2);
    assert.equal(answer.notice.signedOut, false);
  });

  it('Scenario: Given a parked store an older build used after the notice, then the notice names it again, and only it', async t => {
    const userData = parkedTwice(t);
    const { answer } = await migrate(userData);
    await markNoticeShown(userData, answer.notice.folders, { now: () => NOW + HOUR });
    const sessions = path.join(A(userData, B_ID), 'sessions.json');
    fs.utimesSync(sessions, (NOW + 2 * HOUR) / 1000, (NOW + 2 * HOUR) / 1000);
    const { answer: again } = await migrate(userData, { now: () => NOW + 3 * HOUR });
    assert.deepEqual(again.notice, { folders: [A(userData, B_ID)], signedOut: false });
  });

  it('Scenario: Given an account store an older build made after the record, then it is added and named; one older than the record is not', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local');
    await migrate(userData);
    assert.equal(record(userData).result, 'none');
    writeStore(A(userData, A_ID), 'made later', { at: NOW + HOUR });
    writeStore(A(userData, B_ID), 'restored from a backup', { at: NOW - DAY });
    const { answer } = await migrate(userData, { now: () => NOW + 2 * HOUR });
    assert.equal(answer.result, 'none');
    assert.equal(answer.store, L(userData));
    assert.deepEqual(answer.notice, { folders: [A(userData, A_ID)], signedOut: false });
    assert.deepEqual(record(userData).stores, [`accounts/${A_ID}/workbench`]);
    assert.ok(fs.existsSync(A(userData, A_ID)), 'it is never moved after the first launch');
  });

  it('Scenario: Given the sign-in was cleared when the stores were parked, then only the first notice says so', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local', { at: NOW - 3 * DAY });
    writeStore(A(userData, A_ID), 'first');
    writeStore(A(userData, B_ID), 'second');
    writeMarker(userData, A_ID, NOW - 2 * DAY);
    const { answer } = await migrate(userData);
    assert.equal(answer.notice.signedOut, true);
    assert.equal(signIn(L(userData)).session, null);
    await markNoticeShown(userData, [A(userData, A_ID)], { now: () => NOW + HOUR });
    const { answer: again } = await migrate(userData, { now: () => NOW + 2 * HOUR });
    assert.deepEqual(again.notice, { folders: [A(userData, B_ID)], signedOut: false });
  });

  it('Scenario: Given a parked store saved while the clock ran ahead, when the notice was shown, then it is not shown again at every launch', async t => {
    const userData = userDataFolder(t);
    writeStore(L(userData), 'local');
    writeStore(A(userData, A_ID), 'ahead', { at: NOW + DAY + 0.5 });
    writeStore(A(userData, B_ID), 'second');
    const { answer } = await migrate(userData);
    await markNoticeShown(userData, answer.notice.folders, { now: () => NOW });
    for (const later of [HOUR, 2 * HOUR]) {
      const { answer: again } = await migrate(userData, { now: () => NOW + later });
      assert.equal(again.notice, null, `${later / HOUR} h later`);
    }
    // A change after that time is still news.
    const sessions = path.join(A(userData, A_ID), 'sessions.json');
    fs.utimesSync(sessions, (NOW + 2 * DAY) / 1000, (NOW + 2 * DAY) / 1000);
    const { answer: changed } = await migrate(userData, { now: () => NOW + 3 * HOUR });
    assert.deepEqual(changed.notice, { folders: [A(userData, A_ID)], signedOut: false });
  });

  it('Scenario: Given folders that are not parked stores or no record, then markNoticeShown records nothing for them and never rejects', async t => {
    const userData = parkedTwice(t);
    assert.equal(await markNoticeShown(userData, [A(userData)]), false, 'no record yet');
    await migrate(userData);
    await markNoticeShown(
      userData,
      [L(userData), path.join(userData, '..', 'elsewhere'), A(userData)],
      {
        now: () => NOW,
      },
    );
    assert.deepEqual(Object.keys(record(userData).notified), [`accounts/${A_ID}/workbench`]);
    const broken = {
      lstat: async () => Promise.reject(Object.assign(new Error('x'), { code: 'EIO' })),
    };
    const logs = [];
    assert.equal(
      await markNoticeShown(userData, [A(userData)], { fs: broken, log: line => logs.push(line) }),
      false,
    );
    assert.deepEqual(logs, ['Store migration: notice failed (EIO).']);
  });
});

describe('Feature: saved report paths follow a store into workbench', () => {
  it('Scenario: Given a parked store renamed to workbench by hand, when the app starts, then the paths under its old folder name the same files under workbench, once; other paths are kept', async t => {
    const userData = userDataFolder(t);
    const account = A(userData, A_ID);
    const other = A(userData, B_ID);
    const inAccount = file => path.join(account, ...file.split('/'));
    const sessions = [
      {
        id: 's1',
        repoPath: path.join(account, 'scan-imports'),
        reports: [
          {
            mdPath: inAccount('reports/s1/appsec-code-reviewer-1.md'),
            pdfPath: inAccount('reports/s1/appsec-code-reviewer-1.pdf'),
            title: `Notes on ${account}`,
          },
        ],
      },
      { id: 's2', repoPath: path.join(other, 'scan-imports'), reports: [] },
      { id: 's3', repoPath: `${account}-not-a-store`, reports: [] },
      { id: 's4', repoPath: path.join(userData, 'accounts', 'short', 'workbench'), reports: [] },
      { id: 's5', repoPath: account, reports: [] },
    ];
    writeStore(L(userData), 'local');
    writeStore(account, 'signed in', { sessions });
    writeStore(other, 'other');
    assert.equal((await migrate(userData)).answer.result, 'parked');
    // The recovery docs/profiles.md describes: keep workbench under another name, then rename the
    // parked store to workbench.
    fs.renameSync(L(userData), path.join(userData, 'workbench-mine'));
    fs.renameSync(account, L(userData));
    const { answer, logs } = await migrate(userData, { now: () => NOW + HOUR });
    assert.equal(answer.store, L(userData));
    assert.deepEqual(logs, ['Store migration: 4 saved paths now point at the local store.']);
    const saved = JSON.parse(fs.readFileSync(path.join(L(userData), 'sessions.json'), 'utf8'));
    const inLocal = file => path.join(L(userData), ...file.split('/'));
    assert.equal(saved[0].repoPath, inLocal('scan-imports'));
    assert.equal(saved[0].reports[0].mdPath, inLocal('reports/s1/appsec-code-reviewer-1.md'));
    assert.equal(saved[0].reports[0].pdfPath, inLocal('reports/s1/appsec-code-reviewer-1.pdf'));
    assert.equal(saved[4].repoPath, L(userData));
    // Only whole path prefixes move: text that merely mentions the folder is kept.
    assert.equal(saved[0].reports[0].title, `Notes on ${account}`);
    assert.equal(saved[1].repoPath, path.join(other, 'scan-imports'), 'that store still exists');
    assert.equal(saved[2].repoPath, `${account}-not-a-store`);
    assert.equal(saved[3].repoPath, sessions[3].repoPath);
    // The Workbench's own format, so its next save changes nothing else.
    const text = fs.readFileSync(path.join(L(userData), 'sessions.json'), 'utf8');
    assert.equal(text, JSON.stringify(saved, null, 2));
    const again = await migrate(userData, { now: () => NOW + 2 * HOUR });
    assert.deepEqual(again.logs, []);
    assert.equal(fs.readFileSync(path.join(L(userData), 'sessions.json'), 'utf8'), text);
  });
});

describe('Feature: saved report paths follow a store whose old folder is gone', () => {
  it('Scenario: Given a parked store moved to workbench by hand and the accounts folder then removed, when the app starts, then its paths name the same files under workbench', async t => {
    const userData = userDataFolder(t);
    const account = A(userData);
    const report = 'reports/s1/appsec-code-reviewer-1.md';
    writeStore(L(userData), 'local');
    writeStore(account, 'signed in', {
      sessions: [
        {
          id: 's1',
          repoPath: path.join(account, 'scan-imports'),
          reports: [{ mdPath: path.join(account, ...report.split('/')) }],
        },
      ],
    });
    assert.equal((await migrate(userData)).answer.result, 'parked');
    fs.renameSync(L(userData), path.join(userData, 'workbench-mine'));
    fs.renameSync(account, L(userData));
    fs.rmSync(path.join(userData, 'accounts'), { recursive: true });
    const { logs } = await migrate(userData, { now: () => NOW + HOUR });
    assert.deepEqual(logs, ['Store migration: 2 saved paths now point at the local store.']);
    const [saved] = JSON.parse(fs.readFileSync(path.join(L(userData), 'sessions.json'), 'utf8'));
    assert.equal(saved.repoPath, path.join(L(userData), 'scan-imports'));
    assert.equal(saved.reports[0].mdPath, path.join(L(userData), ...report.split('/')));
    assert.ok(fs.existsSync(saved.reports[0].mdPath));
  });

  it('Scenario: Given paths saved under workbench.adopting, when that folder is gone, then they name workbench; while it is still there they are kept', async t => {
    const userData = userDataFolder(t);
    const report = path.join('reports', 's2', 'appsec-code-reviewer-2.md');
    const lookAlike = path.join(userData, 'workbench.adopting-not-it', 'notes.md');
    const saved = () =>
      JSON.parse(fs.readFileSync(path.join(L(userData), 'sessions.json'), 'utf8'))[0];
    writeStore(L(userData), 'local', {
      sessions: [
        {
          id: 's2',
          repoPath: S(userData),
          reports: [{ mdPath: path.join(S(userData), report), notesPath: lookAlike }],
        },
      ],
    });
    fs.mkdirSync(path.dirname(lookAlike));
    // workbench.adopting is a real folder, parked where it is by an earlier launch.
    fs.mkdirSync(path.join(S(userData), 'reports', 's2'), { recursive: true });
    fs.writeFileSync(
      R(userData),
      JSON.stringify({
        version: 1,
        result: 'parked',
        at: new Date(NOW).toISOString(),
        stores: ['workbench.adopting'],
        notified: { 'workbench.adopting': new Date(NOW).toISOString() },
        signedOut: false,
      }),
    );
    const { logs: whileThere } = await migrate(userData, { now: () => NOW + HOUR });
    assert.deepEqual(whileThere, []);
    assert.deepEqual(saved(), {
      id: 's2',
      repoPath: S(userData),
      reports: [{ mdPath: path.join(S(userData), report), notesPath: lookAlike }],
    });
    fs.rmSync(S(userData), { recursive: true });
    const { logs: gone } = await migrate(userData, { now: () => NOW + 2 * HOUR });
    assert.deepEqual(gone, ['Store migration: 2 saved paths now point at the local store.']);
    // A folder named like it, not under it, is never rewritten.
    assert.deepEqual(saved(), {
      id: 's2',
      repoPath: L(userData),
      reports: [{ mdPath: path.join(L(userData), report), notesPath: lookAlike }],
    });
  });
});

describe('Feature: an adopted store opens in the Workbench with everything in it', () => {
  it('Scenario: Given reports from before and after the sign-in, a workspace and a tracker connection, when the adopted store starts a Workbench, then all of them are there', async t => {
    // The harness gives this process a private THREATLINT_HOME and no team library or network.
    await startWorkbench(t);
    const userData = userDataFolder(t);
    const repository = path.join(userData, 'repository');
    fs.mkdirSync(repository);
    fs.writeFileSync(path.join(repository, 'README.md'), '# Acme app\n');

    // The store from before the sign-in: one workspace and one report.
    const before = await openWorkbench(t, L(userData));
    const { sessionId } = (
      await before.call('/api/session/local', { repoPath: repository })
    ).json();
    await before.workbench.generateReport(
      'appsec-code-reviewer',
      reportMarkdown('Before sign-in'),
      sessionId,
    );
    await before.workbench.close();
    // The 18 December build copied it to the first account, marked the copy, and the person went on
    // working there: a second report and a tracker connection.
    fs.cpSync(L(userData), A(userData), { recursive: true });
    writeMarker(userData, A_ID, Date.now());
    const signedIn = await openWorkbench(t, A(userData));
    await signedIn.workbench.generateReport(
      'appsec-code-reviewer',
      reportMarkdown('While signed in'),
      sessionId,
    );
    const connection = await signedIn.call('/api/management/connections', {
      name: 'Acme issues',
      kind: 'tracker',
      provider: 'github-issues',
      repository: 'acme/app',
      token: 'fixture-token-only',
    });
    assert.equal(connection.status, 200, connection.text);
    await signedIn.workbench.close();
    // The workbench folder was not touched after the copy.
    age(L(userData), Date.now() - DAY);

    const migration = await migrateDesktopStores(userData, { log: () => {} });
    assert.equal(migration.result, 'adopted');
    assert.equal(migration.store, L(userData));
    const after = await openWorkbench(t, migration.store);
    t.after(() => after.workbench.close());
    const [workspace] = (await after.call('/api/sessions')).json();
    assert.equal(workspace.id ?? workspace.sessionId, sessionId);
    assert.equal(workspace.reportCount, 2);
    // Every saved path now lies in the one local store.
    assert.deepEqual(await reportTexts(after, sessionId, L(userData)), [
      '# Before sign-in',
      '# While signed in',
    ]);
    const { connections } = (await after.call('/api/management/connections')).json();
    assert.deepEqual(
      connections.map(({ name, provider, hasToken }) => ({ name, provider, hasToken })),
      [{ name: 'Acme issues', provider: 'github-issues', hasToken: true }],
    );
  });
});

describe('Feature: the sharing rule knows whose folder an adopted store was', () => {
  /** profileId exactly as the 18 December build (85be01ff, desktop/account.cjs) computed it. */
  function profileId(issuer, subject) {
    return crypto.createHash('sha256').update(`${issuer}\n${subject}`).digest('hex').slice(0, 32);
  }

  it('Scenario: Given a GitHub account number, when its legacy folder id is made, then it is the id that build gave that account at the default tenant', () => {
    const { legacyProfileId } = require('../lib/shared-library/legacy-profile.cjs');
    const { DEFAULTS } = require('../lib/auth0-config.cjs');
    // That build's issuer: `${tenant}/` with tenant `https://${domain}`; its subject github|<id>.
    const issuer = `https://${DEFAULTS.domain}/`;
    for (const githubId of ['583231', '1', '1000001', '9'.repeat(19)])
      assert.equal(legacyProfileId(githubId), profileId(issuer, `github|${githubId}`), githubId);
    assert.match(legacyProfileId('583231'), /^[0-9a-f]{32}$/);
    for (const other of [583231, '', '0583231', 'octocat', '1'.repeat(20), null, undefined])
      assert.equal(legacyProfileId(other), null, String(other));
  });
});
