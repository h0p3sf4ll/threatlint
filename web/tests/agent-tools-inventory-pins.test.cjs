'use strict';

const { describe, it } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startedArguments } = require('./helpers/windows-command-line.cjs');

/**
 * A private copy of tools.cjs whose execFile records each call and answers with `stdout`, so no git
 * process runs. tools.cjs binds execFile when it loads, so the fake is in place for that require only.
 */
function loadTools(stdout = 'fake-output\n') {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args: startedArguments(args, options), options });
    setImmediate(() => callback(null, { stdout, stderr: '' }));
  };
  try {
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

function repository(t, files = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-inventory-pins-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), content);
  }
  return fs.realpathSync(root);
}

/** The relative paths a git call was asked to search: everything after the `--` separator. */
const searched = call => call.args.slice(call.args.indexOf('--') + 1);

function trySymlink(target, link, type) {
  try {
    fs.symlinkSync(target, link, type);
    return true;
  } catch {
    return false; // Windows without symlink rights: the rest of the scenario still runs.
  }
}

describe('Feature: the Glob inventory', () => {
  it('Scenario: Given dotfiles, skipped directories and symlinks, when Glob lists everything, then dotfiles are listed and symlinks and skipped directories are not', async t => {
    const root = repository(t, {
      '.env.example': 'X=1\n',
      'src/app.js': 'app\n',
      'src/.hidden/inner.js': 'inner\n',
      'node_modules/pkg/index.js': 'pkg\n',
      '.git/config': '[core]\n',
      '.venv/lib.py': 'lib\n',
      '__pycache__/a.pyc': 'pyc\n',
      'release/build.js': 'build\n',
      'docs/release/notes.md': 'notes\n',
    });
    const outside = repository(t, { 'secret.txt': 'secret\n' });
    const fileLink = trySymlink(
      path.join(outside, 'secret.txt'),
      path.join(root, 'link.txt'),
      'file',
    );
    const directoryLink = trySymlink(outside, path.join(root, 'linked'), 'dir');
    const { tools } = loadTools();
    const listed = (await tools.executeTool('Glob', { pattern: '**/*' }, root)).split('\n');
    assert.deepEqual(listed, ['.env.example', 'src/.hidden/inner.js', 'src/app.js']);
    t.diagnostic(`symlinks created: file ${fileLink}, directory ${directoryLink}`);
  });

  it('Scenario: Given 1,001 matches, none, or an oversized pattern, when Glob runs, then it returns 1,000 sorted lines, the no-match reply, or the bounded-pattern error', async t => {
    const files = {};
    for (let index = 0; index < 1001; index++)
      files[`m/f${String(index).padStart(4, '0')}.js`] = '';
    const root = repository(t, files);
    const { tools } = loadTools();
    const lines = (await tools.executeTool('Glob', { pattern: '**/*.js' }, root)).split('\n');
    assert.equal(lines.length, 1000);
    assert.equal(lines[0], 'm/f0000.js');
    assert.equal(lines[999], 'm/f0999.js');
    assert.equal(
      await tools.executeTool('Glob', { pattern: '**/*.py' }, root),
      '(no matches within the 20,000-file inventory limit)',
    );
    assert.equal(
      await tools.executeTool('Glob', { pattern: 'a'.repeat(501) }, root),
      'Error: a bounded glob pattern is required',
    );
    assert.equal(
      await tools.executeTool('Glob', { pattern: 7 }, root),
      'Error: a bounded glob pattern is required',
    );
    assert.equal(
      await tools.executeTool('Glob', { pattern: 'a'.repeat(500) }, root),
      '(no matches within the 20,000-file inventory limit)',
    );
  });

  it('Scenario: Given nested directories, when walkFiles stops at 5 files, then it returns the recorded prefix of the last-in-first-out walk, sorted', t => {
    const root = repository(t, {
      'a/a1.txt': '',
      'a/a2.txt': '',
      'b/b1.txt': '',
      'b/b2.txt': '',
      'b/b3.txt': '',
      'r1.txt': '',
      'r2.txt': '',
    });
    const { tools } = loadTools();
    assert.deepEqual(tools.walkFiles(root, 5), [
      'b/b1.txt',
      'b/b2.txt',
      'b/b3.txt',
      'r1.txt',
      'r2.txt',
    ]);
    assert.deepEqual(tools.walkFiles(root), [
      'a/a1.txt',
      'a/a2.txt',
      'b/b1.txt',
      'b/b2.txt',
      'b/b3.txt',
      'r1.txt',
      'r2.txt',
    ]);
  });

  it('Scenario: Given two repositories, when two Glob calls run at the same time, then each lists only its own files', async t => {
    const first = repository(t, { 'one/a.js': '', 'one/b.js': '' });
    const second = repository(t, { 'two/c.js': '', 'two/d.js': '', 'two/e.txt': '' });
    const { tools } = loadTools();
    const [a, b] = await Promise.all([
      tools.executeTool('Glob', { pattern: '**/*.js' }, first),
      tools.executeTool('Glob', { pattern: '**/*.js' }, second),
    ]);
    assert.equal(a, 'one/a.js\none/b.js');
    assert.equal(b, 'two/c.js\ntwo/d.js');
  });
});

describe('Feature: the Grep file selection', () => {
  it('Scenario: Given a file of exactly 1 MB and one a byte larger, when Grep runs, then only the first is passed to git', async t => {
    const root = repository(t, {
      'big/exact.txt': Buffer.alloc(1024 * 1024, 97),
      'big/over.txt': Buffer.alloc(1024 * 1024 + 1, 97),
    });
    const { tools, calls } = loadTools();
    assert.equal(await tools.executeTool('Grep', { pattern: 'a' }, root), 'fake-output\n');
    assert.equal(calls.length, 1);
    assert.deepEqual(searched(calls[0]), ['big/exact.txt']);
  });

  it('Scenario: Given 3,001 small files, when Grep runs, then 30 ordered git calls carry the first 3,000 sorted paths', async t => {
    const files = {};
    for (let index = 0; index < 3001; index++)
      files[`d${index % 7}/f${String(index).padStart(4, '0')}.txt`] = 'x\n';
    const root = repository(t, files);
    const expected = Object.keys(files)
      .sort((a, b) => (a < b ? -1 : Number(a > b)))
      .slice(0, 3000);
    const { tools, calls } = loadTools();
    const result = await tools.executeTool('Grep', { pattern: 'x' }, root);
    assert.equal(result, 'fake-output\n'.repeat(30));
    assert.equal(calls.length, 30);
    assert.deepEqual(calls.map(searched).flat(), expected);
    assert.ok(calls.every(call => searched(call).length === 100));
  });

  it('Scenario: Given git output of 50,000 characters, when Grep runs over two batches, then only one batch runs; given a file path, then exactly that file is searched', async t => {
    const files = { 'src/a.js': 'needle\n' };
    for (let index = 0; index < 150; index++) files[`more/f${index}.txt`] = 'x\n';
    const root = repository(t, files);
    const loud = loadTools('y'.repeat(50_000));
    assert.equal((await loud.tools.executeTool('Grep', { pattern: 'x' }, root)).length, 50_000);
    assert.equal(loud.calls.length, 1);
    const single = loadTools();
    await single.tools.executeTool('Grep', { pattern: 'needle', path: 'src/a.js' }, root);
    assert.equal(single.calls.length, 1);
    assert.deepEqual(searched(single.calls[0]), ['src/a.js']);
  });

  it('Scenario: Given a file whose stat fails before the 3,000th eligible file, when Grep runs, then the reply is the stat error', async t => {
    const root = repository(t, { 'a/one.txt': 'x\n', 'a/two.txt': 'x\n', 'b/three.txt': 'x\n' });
    const failing = path.join(root, 'a', 'two.txt');
    const error = () =>
      Object.assign(new Error(`ENOENT: no such file or directory, stat '${failing}'`), {
        code: 'ENOENT',
      });
    const { statSync } = fs,
      { stat } = fs.promises;
    fs.statSync = (file, ...rest) => {
      if (path.resolve(String(file)) === failing) throw error();
      return statSync(file, ...rest);
    };
    fs.promises.stat = async (file, ...rest) => {
      if (path.resolve(String(file)) === failing) throw error();
      return stat(file, ...rest);
    };
    t.after(() => {
      fs.statSync = statSync;
      fs.promises.stat = stat;
    });
    const { tools, calls } = loadTools();
    const result = await tools.executeTool('Grep', { pattern: 'x' }, root);
    assert.ok(
      result.startsWith('Tool error: ENOENT: no such file or directory, stat '),
      result.slice(0, 200),
    );
    assert.equal(calls.length, 0);
  });
});
