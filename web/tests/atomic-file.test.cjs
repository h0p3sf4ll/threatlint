'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { writeFileAtomic } = require('../lib/atomic-file.cjs');
const { onPlatformSync: onPlatform } = require('./helpers/atomic-write.cjs');

// The temporary file is "<target>.<random UUID v4>.tmp".
const TEMPORARY_SUFFIX =
  /^\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.tmp$/;

function directory(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-atomic-file-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  return root;
}

function leftovers(root) {
  return fs.readdirSync(root).filter(name => name.endsWith('.tmp'));
}

describe('Feature: writeFileAtomic replaces a file through a private temporary file', () => {
  it('Scenario: Given an empty directory and a string when it is written then the file holds exactly those bytes and no temporary file remains', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    writeFileAtomic(file, '{"a":1}\n');
    assert.equal(fs.readFileSync(file, 'utf8'), '{"a":1}\n');
    assert.deepEqual(leftovers(root), []);
  });

  it('Scenario: Given Buffer data when it is written then the file bytes equal the Buffer', t => {
    const root = directory(t);
    const file = path.join(root, 'store.bin');
    const data = Buffer.from([0, 1, 2, 0xff, 0xce, 0x80]);
    writeFileAtomic(file, data);
    assert.deepEqual(fs.readFileSync(file), data);
  });

  it('Scenario: Given spies on fs installed after the kernel was loaded when it writes then one exclusive 0600 write to a UUID sibling is followed by one rename onto the target', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    const calls = [];
    const { writeFileSync, renameSync } = fs;
    t.mock.method(fs, 'writeFileSync', (target, data, options) => {
      calls.push(['write', String(target), options]);
      return writeFileSync.call(fs, target, data, options);
    });
    t.mock.method(fs, 'renameSync', (from, to) => {
      calls.push(['rename', String(from), String(to)]);
      return renameSync.call(fs, from, to);
    });
    writeFileAtomic(file, 'x');
    assert.equal(calls.length, 2);
    const [[op, temporary, options], rename] = calls;
    assert.equal(op, 'write');
    assert.equal(path.dirname(temporary), root);
    assert.match(temporary.slice(file.length), TEMPORARY_SUFFIX);
    assert.ok(temporary.startsWith(file));
    assert.deepEqual(options, { mode: 0o600, flag: 'wx' });
    assert.deepEqual(rename, ['rename', temporary, file]);
  });

  it(
    'Scenario: Given POSIX and a process umask of 0277 when it writes then the file mode is exactly 0600',
    { skip: process.platform === 'win32' && 'POSIX file modes are not enforced on Windows' },
    t => {
      const root = directory(t);
      const file = path.join(root, 'store.json');
      const previous = process.umask(0o277);
      t.after(() => process.umask(previous));
      writeFileAtomic(file, 'x');
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    },
  );

  it(
    'Scenario: Given POSIX and a process umask of 0022 when it writes over a file with mode 0644 then the file mode is exactly 0600',
    { skip: process.platform === 'win32' && 'POSIX file modes are not enforced on Windows' },
    t => {
      const root = directory(t);
      const file = path.join(root, 'store.json');
      fs.writeFileSync(file, 'old', { mode: 0o644 });
      fs.chmodSync(file, 0o644);
      const previous = process.umask(0o022);
      t.after(() => process.umask(previous));
      writeFileAtomic(file, 'new');
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      assert.equal(fs.readFileSync(file, 'utf8'), 'new');
    },
  );

  it('Scenario: Given a POSIX platform when it writes then chmodSync sets 0600 on the temporary file before the rename and never on the target', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    const order = [];
    const { renameSync } = fs;
    t.mock.method(fs, 'renameSync', (from, to) => {
      order.push(['rename', String(from), String(to)]);
      return renameSync.call(fs, from, to);
    });
    t.mock.method(fs, 'chmodSync', (target, mode) => order.push(['chmod', String(target), mode]));
    onPlatform('linux', () => writeFileAtomic(file, 'x'));
    assert.equal(order.length, 2);
    const [[op, temporary, mode], rename] = order;
    assert.equal(op, 'chmod');
    assert.equal(mode, 0o600);
    assert.match(temporary.slice(file.length), TEMPORARY_SUFFIX);
    assert.ok(temporary.startsWith(file));
    assert.deepEqual(rename, ['rename', temporary, file]);
  });

  it('Scenario: Given process.platform reads win32 at call time when it writes then chmodSync is not called', t => {
    const root = directory(t);
    const chmod = t.mock.method(fs, 'chmodSync', () => {});
    onPlatform('win32', () => writeFileAtomic(path.join(root, 'store.json'), 'x'));
    assert.equal(chmod.mock.callCount(), 0);
  });

  it('Scenario: Given an existing file and a rename that fails with EIO when it writes then the same error is thrown, the old bytes stay and no temporary file remains', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    fs.writeFileSync(file, 'old');
    const failure = Object.assign(new Error('injected rename failure'), { code: 'EIO' });
    t.mock.method(fs, 'renameSync', () => {
      throw failure;
    });
    assert.throws(
      () => writeFileAtomic(file, 'new'),
      error => error === failure,
    );
    assert.equal(fs.readFileSync(file, 'utf8'), 'old');
    assert.deepEqual(leftovers(root), []);
  });

  for (const [platform, code, refusals, tries] of [
    ['win32', 'EPERM', 2, 3],
    ['win32', 'EACCES', 1, 2],
    ['win32', 'EBUSY', 1, 2],
    ['win32', 'EPERM', Infinity, 6],
    ['linux', 'EPERM', 1, 1],
  ])
    it(`Scenario: Given ${platform} and a rename that is refused with ${code} (times: ${refusals}) when it writes then it is tried ${tries} times, with short pauses only, and no temporary file remains`, t => {
      const root = directory(t);
      const file = path.join(root, 'store.json');
      fs.writeFileSync(file, 'old');
      const { renameSync } = fs;
      let left = refusals;
      const rename = t.mock.method(fs, 'renameSync', (from, to) => {
        if (left-- > 0) throw Object.assign(new Error('injected refusal'), { code });
        renameSync.call(fs, from, to);
      });
      const pause = t.mock.method(Atomics, 'wait', () => 'timed-out');
      const write = () => onPlatform(platform, () => writeFileAtomic(file, 'new'));
      if (tries > refusals) write();
      else assert.throws(write, { code });
      assert.equal(rename.mock.callCount(), tries);
      const paused = pause.mock.calls.map(call => call.arguments[3]);
      assert.equal(paused.length, tries - 1);
      assert.ok(paused.reduce((sum, ms) => sum + ms, 0) < 200);
      assert.equal(fs.readFileSync(file, 'utf8'), tries > refusals ? 'new' : 'old');
      assert.deepEqual(leftovers(root), []);
    });

  it('Scenario: Given a parent directory that does not exist when it writes then ENOENT surfaces and nothing is created', t => {
    const root = directory(t);
    const file = path.join(root, 'missing', 'store.json');
    assert.throws(() => writeFileAtomic(file, 'x'), { code: 'ENOENT' });
    assert.equal(fs.existsSync(path.dirname(file)), false);
    assert.deepEqual(fs.readdirSync(root), []);
  });

  it('Scenario: Given an existing file and a chmodSync that throws when it writes then the error surfaces before any rename, the old bytes stay and no temporary file remains', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    fs.writeFileSync(file, 'old');
    t.mock.method(fs, 'chmodSync', () => {
      throw Object.assign(new Error('injected chmod failure'), { code: 'EPERM' });
    });
    const rename = t.mock.method(fs, 'renameSync');
    assert.throws(
      () => onPlatform('linux', () => writeFileAtomic(file, 'new')),
      /injected chmod failure/,
    );
    assert.equal(rename.mock.callCount(), 0);
    assert.equal(fs.readFileSync(file, 'utf8'), 'old');
    assert.deepEqual(leftovers(root), []);
  });

  for (const code of ['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EIO']) {
    it(`Scenario: Given no options and a chmodSync that throws ${code} when it writes then the error surfaces before any rename, the old bytes stay and no temporary file remains`, t => {
      const root = directory(t);
      const file = path.join(root, 'store.json');
      fs.writeFileSync(file, 'old');
      const failure = Object.assign(new Error(`injected ${code}`), { code });
      t.mock.method(fs, 'chmodSync', () => {
        throw failure;
      });
      const rename = t.mock.method(fs, 'renameSync');
      assert.throws(
        () => onPlatform('linux', () => writeFileAtomic(file, 'new')),
        error => error === failure,
      );
      assert.equal(rename.mock.callCount(), 0);
      assert.equal(fs.readFileSync(file, 'utf8'), 'old');
      assert.deepEqual(leftovers(root), []);
    });
  }

  it("Scenario: Given ifModeRefused 'fail' and a chmodSync that throws EPERM when it writes then it fails before any rename exactly as with no options", t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    fs.writeFileSync(file, 'old');
    t.mock.method(fs, 'chmodSync', () => {
      throw Object.assign(new Error('injected EPERM'), { code: 'EPERM' });
    });
    assert.throws(
      () => onPlatform('linux', () => writeFileAtomic(file, 'new', { ifModeRefused: 'fail' })),
      { code: 'EPERM' },
    );
    assert.equal(fs.readFileSync(file, 'utf8'), 'old');
    assert.deepEqual(leftovers(root), []);
  });

  it('Scenario: Given an empty options object when it writes then the bytes are written', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    writeFileAtomic(file, 'x', {});
    assert.equal(fs.readFileSync(file, 'utf8'), 'x');
  });

  for (const value of ['ignore', 'Continue', true, null, 0]) {
    it(`Scenario: Given ifModeRefused ${JSON.stringify(value)} when it writes then a TypeError is thrown and nothing is created`, t => {
      const root = directory(t);
      const file = path.join(root, 'store.json');
      const write = t.mock.method(fs, 'writeFileSync');
      assert.throws(() => writeFileAtomic(file, 'x', { ifModeRefused: value }), TypeError);
      assert.equal(write.mock.callCount(), 0);
      assert.deepEqual(fs.readdirSync(root), []);
    });
  }

  it('Scenario: Given a failed rename and an unlink that also throws when it writes then the rename error is the one thrown', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    t.mock.method(fs, 'renameSync', () => {
      throw new Error('injected rename failure');
    });
    t.mock.method(fs, 'unlinkSync', () => {
      throw new Error('injected unlink failure');
    });
    assert.throws(() => writeFileAtomic(file, 'x'), /injected rename failure/);
  });

  it(
    'Scenario: Given a destination that is a symlink to a file outside the directory when it writes then the destination becomes a regular file and the outside file is unchanged',
    { skip: process.platform === 'win32' && 'Creating symlinks needs extra rights on Windows' },
    t => {
      const root = directory(t);
      const outside = path.join(directory(t), 'outside.json');
      fs.writeFileSync(outside, 'outside');
      const file = path.join(root, 'store.json');
      fs.symlinkSync(outside, file);
      writeFileAtomic(file, 'inside');
      assert.equal(fs.lstatSync(file).isSymbolicLink(), false);
      assert.equal(fs.readFileSync(file, 'utf8'), 'inside');
      assert.equal(fs.readFileSync(outside, 'utf8'), 'outside');
    },
  );
});

describe("Feature: writeFileAtomic with ifModeRefused 'continue' saves on a volume that refuses file modes", () => {
  for (const code of ['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS']) {
    it(`Scenario: Given an existing file and a chmodSync that throws ${code} when it writes then the rename goes ahead, the new bytes are on disk and no temporary file remains`, t => {
      const root = directory(t);
      const file = path.join(root, 'store.json');
      fs.writeFileSync(file, 'old');
      const chmod = t.mock.method(fs, 'chmodSync', () => {
        throw Object.assign(new Error(`injected ${code}`), { code });
      });
      const rename = t.mock.method(fs, 'renameSync');
      onPlatform('linux', () => writeFileAtomic(file, 'new', { ifModeRefused: 'continue' }));
      assert.equal(chmod.mock.callCount(), 1);
      assert.equal(rename.mock.callCount(), 1);
      assert.equal(fs.readFileSync(file, 'utf8'), 'new');
      assert.deepEqual(leftovers(root), []);
    });
  }

  it('Scenario: Given an existing file and a chmodSync that throws EIO when it writes then the error surfaces before any rename, the old bytes stay and no temporary file remains', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    fs.writeFileSync(file, 'old');
    const failure = Object.assign(new Error('injected EIO'), { code: 'EIO' });
    t.mock.method(fs, 'chmodSync', () => {
      throw failure;
    });
    const rename = t.mock.method(fs, 'renameSync');
    assert.throws(
      () => onPlatform('linux', () => writeFileAtomic(file, 'new', { ifModeRefused: 'continue' })),
      error => error === failure,
    );
    assert.equal(rename.mock.callCount(), 0);
    assert.equal(fs.readFileSync(file, 'utf8'), 'old');
    assert.deepEqual(leftovers(root), []);
  });

  it('Scenario: Given a POSIX platform and a chmodSync that succeeds when it writes then the temporary file is still set to 0600 before the rename', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    const order = [];
    const { renameSync } = fs;
    t.mock.method(fs, 'renameSync', (from, to) => {
      order.push('rename');
      return renameSync.call(fs, from, to);
    });
    t.mock.method(fs, 'chmodSync', (target, mode) => order.push(['chmod', mode]));
    onPlatform('linux', () => writeFileAtomic(file, 'x', { ifModeRefused: 'continue' }));
    assert.deepEqual(order, [['chmod', 0o600], 'rename']);
  });

  it(
    'Scenario: Given POSIX and a process umask of 0277 when it writes then the file mode is exactly 0600',
    { skip: process.platform === 'win32' && 'POSIX file modes are not enforced on Windows' },
    t => {
      const root = directory(t);
      const file = path.join(root, 'store.json');
      const previous = process.umask(0o277);
      t.after(() => process.umask(previous));
      writeFileAtomic(file, 'x', { ifModeRefused: 'continue' });
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    },
  );
});

describe('Feature: writeFileAtomic removes only a temporary file it created', () => {
  const UUID = '00000000-0000-4000-8000-000000000000';

  it('Scenario: Given a file already at the temporary name when it writes then EEXIST is rethrown, that file keeps its bytes and the target is untouched', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    fs.writeFileSync(file, 'old');
    const squatter = `${file}.${UUID}.tmp`;
    fs.writeFileSync(squatter, 'not ours');
    t.mock.method(crypto, 'randomUUID', () => UUID);
    const unlink = t.mock.method(fs, 'unlinkSync');
    assert.throws(() => writeFileAtomic(file, 'new'), { code: 'EEXIST' });
    assert.equal(unlink.mock.callCount(), 0);
    assert.equal(fs.readFileSync(squatter, 'utf8'), 'not ours');
    assert.equal(fs.readFileSync(file, 'utf8'), 'old');
  });

  it(
    'Scenario: Given a symlink already at the temporary name when it writes then EEXIST is rethrown and the link and its target survive',
    { skip: process.platform === 'win32' && 'Creating symlinks needs extra rights on Windows' },
    t => {
      const root = directory(t);
      const file = path.join(root, 'store.json');
      const outside = path.join(directory(t), 'outside.json');
      fs.writeFileSync(outside, 'outside');
      const link = `${file}.${UUID}.tmp`;
      fs.symlinkSync(outside, link);
      t.mock.method(crypto, 'randomUUID', () => UUID);
      assert.throws(() => writeFileAtomic(file, 'new'), { code: 'EEXIST' });
      assert.equal(fs.lstatSync(link).isSymbolicLink(), true);
      assert.equal(fs.readFileSync(outside, 'utf8'), 'outside');
    },
  );

  it('Scenario: Given a write that fails after the temporary file was created when it writes then the error is rethrown and the partial temporary file is removed', t => {
    const root = directory(t);
    const file = path.join(root, 'store.json');
    const failure = Object.assign(new Error('injected disk full'), { code: 'ENOSPC' });
    const { writeFileSync } = fs;
    t.mock.method(fs, 'writeFileSync', (target, data, options) => {
      writeFileSync.call(fs, target, 'partial', options);
      throw failure;
    });
    assert.throws(
      () => writeFileAtomic(file, 'new'),
      error => error === failure,
    );
    assert.deepEqual(fs.readdirSync(root), []);
  });
});
