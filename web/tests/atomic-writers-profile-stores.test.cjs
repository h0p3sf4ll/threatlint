'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createStore } = require('../lib/store.cjs');
const { createConversations } = require('../lib/chat.cjs');
const { createDashboardStore } = require('../lib/metrics.cjs');
const { createScanImports } = require('../lib/scan-import.cjs');

// A profile store's temporary file is "<store file>.<random UUID>.tmp".
const TEMPORARY_SUFFIX = /^\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/;
const SCAN_FIXTURE = path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json');

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-profile-pins-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  return root;
}

const leftovers = root => fs.readdirSync(root).filter(name => name.endsWith('.tmp'));

/** Runs action with process.platform reading as `platform` until it settles, then restores it. */
async function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return await action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

/**
 * Each profile store as { name, file, write(n) }: write(n) performs the nth write through the
 * store's public API and resolves once the store file has been written.
 */
function profileStores(root) {
  const sessions = path.join(root, 'sessions');
  const store = createStore(sessions);

  const chatDirectory = path.join(root, 'chat');
  fs.mkdirSync(chatDirectory);
  fs.writeFileSync(
    path.join(chatDirectory, 'conversations.json'),
    JSON.stringify(
      [1, 2, 3, 4].map(n => ({ id: `c${n}`, sessionId: 's1', title: `T${n}`, messages: [] })),
    ),
  );
  const conversations = createConversations({ store: { directory: chatDirectory } });

  const dashboards = createDashboardStore(path.join(root, 'metrics'));

  const importStore = createStore(path.join(root, 'imports'));
  const scanImports = createScanImports({ store: importStore, reports: {} });
  const background = [];

  return {
    background,
    stores: [
      {
        name: 'store',
        file: path.join(sessions, 'sessions.json'),
        write: async n => store.create(path.join(root, `repo-${n}`)),
      },
      {
        name: 'chat',
        file: path.join(chatDirectory, 'conversations.json'),
        write: async n => conversations.remove(`c${n}`),
      },
      {
        name: 'metrics',
        file: path.join(root, 'metrics', 'dashboards.json'),
        write: async n =>
          dashboards.save({ name: `Board ${n}`, widgets: [{ chart: 'kpi', metric: 'findings' }] }),
      },
      {
        name: 'scan-import',
        file: path.join(root, 'imports', 'scan-imports.json'),
        write: async () => {
          const created = await scanImports.create({
            filename: 'invicti.json',
            content: fs.readFileSync(SCAN_FIXTURE),
          });
          background.push(created.done);
          return created;
        },
      },
    ],
  };
}

describe('Feature: profile stores are replaced through a temporary file', () => {
  it('Scenario: Given each profile store when it is written then the bytes are two-space JSON with no trailing newline and no temporary file remains', async t => {
    const root = directory(t);
    const { stores, background } = profileStores(root);
    for (const store of stores) {
      await store.write(1);
      const raw = fs.readFileSync(store.file, 'utf8');
      assert.equal(raw, JSON.stringify(JSON.parse(raw), null, 2), store.name);
      assert.deepEqual(leftovers(path.dirname(store.file)), [], store.name);
    }
    await Promise.allSettled(background);
  });

  it('Scenario: Given a session with fields outside the allowlist when the session index is saved then only the allowlisted fields are written', t => {
    const root = directory(t);
    const store = createStore(root);
    const id = store.create(path.join(root, 'repo'));
    Object.assign(store.sessions.get(id), { apiKey: 'sk-fixture-secret', prompt: 'hidden' });
    store.save();
    const [record] = JSON.parse(fs.readFileSync(path.join(root, 'sessions.json'), 'utf8'));
    assert.deepEqual(Object.keys(record), [
      'id',
      'repoPath',
      'isTempRepo',
      'tempDir',
      'provenance',
      'createdAt',
      'updatedAt',
      'reports',
    ]);
  });

  it('Scenario: Given each profile store when it is written then one exclusive write goes to a UUID sibling with mode 0600, then one rename onto the store file', async t => {
    const root = directory(t);
    const { stores, background } = profileStores(root);
    for (const store of stores) {
      const calls = [];
      const { writeFileSync, renameSync } = fs;
      const write = t.mock.method(fs, 'writeFileSync', (file, data, options) => {
        calls.push({ op: 'write', file: String(file), options });
        return writeFileSync.call(fs, file, data, options);
      });
      const rename = t.mock.method(fs, 'renameSync', (from, to) => {
        calls.push({ op: 'rename', from: String(from), to: String(to) });
        return renameSync.call(fs, from, to);
      });
      await store.write(1);
      write.mock.restore();
      rename.mock.restore();
      // The scan-import job may already be running in the background and persist again, so
      // every save is checked: each is one write followed by its own rename.
      const mine = calls.filter(call => (call.file ?? call.to).startsWith(store.file));
      assert.ok(mine.length >= 2 && mine.length % 2 === 0, store.name);
      for (let index = 0; index < mine.length; index += 2) {
        const [first, second] = mine.slice(index, index + 2);
        assert.equal(first.op, 'write', store.name);
        assert.match(first.file.slice(store.file.length), TEMPORARY_SUFFIX, store.name);
        assert.deepEqual(first.options, { mode: 0o600, flag: 'wx' }, store.name);
        assert.deepEqual(second, { op: 'rename', from: first.file, to: store.file }, store.name);
      }
    }
    await Promise.allSettled(background);
  });

  it('Scenario: Given each profile store already written when a later rename fails then the same error surfaces, the store file is unchanged and no temporary file remains', async t => {
    const root = directory(t);
    const { stores, background } = profileStores(root);
    for (const store of stores) {
      await store.write(1);
      // Let a background scan-import job finish its own saves before the rename starts failing.
      await Promise.allSettled(background);
      const before = fs.readFileSync(store.file);
      const failure = Object.assign(new Error('injected rename failure'), { code: 'EIO' });
      const { renameSync } = fs;
      const rename = t.mock.method(fs, 'renameSync', (from, to) => {
        if (String(to) !== store.file) return renameSync.call(fs, from, to);
        throw failure;
      });
      await assert.rejects(
        async () => store.write(2),
        error => error === failure,
        store.name,
      );
      rename.mock.restore();
      assert.deepEqual(fs.readFileSync(store.file), before, store.name);
      assert.deepEqual(leftovers(path.dirname(store.file)), [], store.name);
    }
    await Promise.allSettled(background);
  });

  it('Scenario: Given each profile store on a POSIX platform when it is written then each UUID temporary file is set to 0600 and never the store file', async t => {
    const root = directory(t);
    const { stores, background } = profileStores(root);
    for (const store of stores) {
      const chmod = t.mock.method(fs, 'chmodSync', () => {});
      await onPlatform('linux', async () => {
        await store.write(1);
        await Promise.allSettled(background);
      });
      const calls = chmod.mock.calls
        .map(call => call.arguments)
        .filter(([file]) => String(file).startsWith(store.file));
      chmod.mock.restore();
      assert.ok(calls.length >= 1, store.name);
      for (const [file, mode] of calls) {
        assert.match(String(file).slice(store.file.length), TEMPORARY_SUFFIX, store.name);
        assert.equal(mode, 0o600, store.name);
      }
    }
  });

  it('Scenario: Given each profile store when process.platform reads win32 at write time then chmodSync is never called', async t => {
    const root = directory(t);
    const { stores, background } = profileStores(root);
    for (const store of stores) {
      const chmod = t.mock.method(fs, 'chmodSync', () => {});
      await onPlatform('win32', async () => {
        await store.write(1);
        await Promise.allSettled(background);
      });
      const count = chmod.mock.callCount();
      chmod.mock.restore();
      assert.equal(count, 0, store.name);
    }
  });

  it('Scenario: Given each profile store already written on a POSIX platform when the volume refuses chmod with EPERM then the write succeeds, the store file holds the new bytes and no temporary file remains', async t => {
    const root = directory(t);
    const { stores, background } = profileStores(root);
    for (const store of stores) {
      await store.write(1);
      await Promise.allSettled(background);
      const before = fs.readFileSync(store.file);
      const chmod = t.mock.method(fs, 'chmodSync', () => {
        throw Object.assign(new Error('injected chmod refusal'), { code: 'EPERM' });
      });
      await onPlatform('linux', async () => {
        await store.write(2);
        await Promise.allSettled(background);
      });
      const calls = chmod.mock.calls.filter(call =>
        String(call.arguments[0]).startsWith(store.file),
      ).length;
      chmod.mock.restore();
      assert.ok(calls >= 1, store.name);
      assert.notDeepEqual(fs.readFileSync(store.file), before, store.name);
      assert.deepEqual(leftovers(path.dirname(store.file)), [], store.name);
    }
  });

  it('Scenario: Given each profile store already written when chmod fails with EIO then the error surfaces, the store file keeps its old bytes and no temporary file remains', async t => {
    const root = directory(t);
    const { stores, background } = profileStores(root);
    for (const store of stores) {
      await store.write(1);
      await Promise.allSettled(background);
      const before = fs.readFileSync(store.file);
      const chmod = t.mock.method(fs, 'chmodSync', () => {
        throw Object.assign(new Error('injected chmod failure'), { code: 'EIO' });
      });
      await assert.rejects(
        onPlatform('linux', () => store.write(2)),
        /injected chmod failure/,
        store.name,
      );
      chmod.mock.restore();
      assert.deepEqual(fs.readFileSync(store.file), before, store.name);
      assert.deepEqual(leftovers(path.dirname(store.file)), [], store.name);
    }
  });

  it(
    'Scenario: Given each profile store written on POSIX when modes are read then the file is owner read-write only and the dashboard directory is owner-only',
    { skip: process.platform === 'win32' && 'POSIX file modes are not enforced on Windows' },
    async t => {
      const root = directory(t);
      const { stores, background } = profileStores(root);
      for (const store of stores) {
        await store.write(1);
        assert.equal(fs.statSync(store.file).mode & 0o777, 0o600, store.name);
      }
      assert.equal(fs.statSync(path.join(root, 'metrics')).mode & 0o777, 0o700);
      await Promise.allSettled(background);
    },
  );
});
