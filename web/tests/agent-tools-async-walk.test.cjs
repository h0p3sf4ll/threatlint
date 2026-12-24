'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tools = require('../lib/tools.cjs');

function repository(t, files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-async-walk-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  for (const name of files) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), '');
  }
  return fs.realpathSync(root);
}

const NESTED = [
  'B.js',
  'a-b.js',
  'a.js',
  'a/z.js',
  'a/deep/er/x.txt',
  'b/one.js',
  'b/two.js',
  '.dot/hidden.js',
  'node_modules/pkg/index.js',
  '.git/HEAD',
  'docs/release/notes.md',
  'zeta/omega.md',
];

const NO_MATCHES = '(no matches within the 20,000-file inventory limit)';
const TOO_LONG = 'Error: the glob pattern takes too long to match; use a simpler one';
// From seven braces (128 rows) on, too many extglobs for minimatch to merge the rows into one.
const unmergedRows = braces => `*!(*!(${'?'.repeat(16)}))[^a]${'{a,?}'.repeat(braces)}`;

describe('Feature: the asynchronous inventory walk', () => {
  it('Scenario: Given nested directories, when walkFilesAsync runs with limits 3, 5 and 20,000, then it equals walkFiles', async t => {
    const root = repository(t, NESTED);
    for (const limit of [3, 5, 20_000])
      assert.deepEqual(
        await tools.walkFilesAsync(root, limit),
        tools.walkFiles(root, limit),
        `${limit}`,
      );
    assert.deepEqual(await tools.walkFilesAsync(root), tools.walkFiles(root));
    assert.deepEqual(await tools.walkFilesAsync(root), [
      '.dot/hidden.js',
      'B.js',
      'a-b.js',
      'a.js',
      'a/deep/er/x.txt',
      'a/z.js',
      'b/one.js',
      'b/two.js',
      'zeta/omega.md',
    ]);
  });

  it('Scenario: Given a subdirectory that cannot be read, when walking, then it is skipped without an error by both walks', async t => {
    const root = repository(t, ['ok/a.js', 'locked/b.js', 'c.js']);
    const locked = path.join(root, 'locked');
    const { readdirSync } = fs,
      { readdir } = fs.promises;
    const denied = () => Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' });
    fs.readdirSync = (directory, ...rest) => {
      if (path.resolve(String(directory)) === locked) throw denied();
      return readdirSync(directory, ...rest);
    };
    fs.promises.readdir = async (directory, ...rest) => {
      if (path.resolve(String(directory)) === locked) throw denied();
      return readdir(directory, ...rest);
    };
    t.after(() => {
      fs.readdirSync = readdirSync;
      fs.promises.readdir = readdir;
    });
    assert.deepEqual(await tools.walkFilesAsync(root), ['c.js', 'ok/a.js']);
    assert.deepEqual(tools.walkFiles(root), ['c.js', 'ok/a.js']);
  });

  it('Scenario: Given a repository, when Glob is started and an immediate is scheduled, then the immediate runs before Glob resolves and the output is unchanged', async t => {
    const files = [];
    for (let index = 0; index < 200; index++) files.push(`d${index % 10}/f${index}.js`);
    const root = repository(t, files);
    const order = [];
    const glob = tools.executeTool('Glob', { pattern: '**/*.js' }, root).then(output => {
      order.push('glob');
      return output;
    });
    setImmediate(() => order.push('immediate'));
    const output = await glob;
    assert.equal(order[0], 'immediate');
    assert.equal(output, tools.walkFiles(root).join('\n'));
  });

  // Each took over 10 seconds, or ended the process out of memory, before the pattern was compiled
  // once, a pattern of many rows was matched a row at a time and minimatch bounded one test.
  for (const { shape, pattern, files, answers } of [
    {
      shape: 'nested negations and long file names',
      pattern: `**/*!(*!(*!(${'?'.repeat(128)})))`,
      files: ['a', 'b'].map(letter => letter.repeat(203)),
      answers: ['Tool error: pattern is too complex to match'],
    },
    {
      shape: 'braces that expand to many patterns and 60 files',
      pattern: `${'{a,b}'.repeat(98)}c`,
      files: Array.from({ length: 60 }, (_, index) => `f${index}.js`),
      answers: [NO_MATCHES],
    },
    {
      shape: 'braces that repeat a nested negation 8,192 times and one file',
      pattern: unmergedRows(13),
      files: ['b'.repeat(60)],
      // About two seconds of matching; a slow computer reaches the time limit first.
      answers: [NO_MATCHES, TOO_LONG],
    },
  ])
    it(`Scenario: Given ${shape}, when Glob runs, then it answers within 10 seconds`, async t => {
      const root = repository(t, files);
      const started = performance.now();
      const answer = await tools.executeTool('Glob', { pattern }, root);
      assert.ok(answers.includes(answer), answer);
      assert.ok(performance.now() - started < 10_000);
    });

  for (const { shape, pattern, count } of [
    { shape: 'ten files and one row', pattern: '*.js', count: 10 },
    { shape: 'one file and 128 rows', pattern: unmergedRows(7), count: 1 },
  ])
    it(`Scenario: Given ${shape} that take one second a match, when Glob runs, then it lets the event loop run after each match and stops after five seconds`, async t => {
      const root = repository(
        t,
        Array.from({ length: count }, (_, index) => `f${index}.js`),
      );
      let clock = 0;
      t.mock.method(performance, 'now', () => (clock += 1000));
      const immediate = t.mock.method(globalThis, 'setImmediate');
      assert.equal(await tools.executeTool('Glob', { pattern }, root), TOO_LONG);
      assert.equal(immediate.mock.callCount(), 5);
    });

  // 15 of the rows are plain names, which minimatch never merges, so each row is matched alone.
  const many = '{a,b,bc,!a,#a,x*}{.js,.ts,/z.js}';
  for (const { shape, pattern, expected } of [
    { shape: 'many rows', pattern: many, expected: ['!a.js', '#a.js', 'a.js', 'b/z.js', 'bc.ts'] },
    { shape: 'many negated rows', pattern: `!${many}`, expected: ['c.js', 'c/z.js'] },
    {
      shape: 'many rows negated twice',
      pattern: `!!${many}`,
      expected: ['!a.js', '#a.js', 'a.js', 'b/z.js', 'bc.ts'],
    },
    { shape: 'many rows in a comment', pattern: `#${many}`, expected: [NO_MATCHES] },
  ])
    it(`Scenario: Given ${shape}, when Glob runs, then it lists the matching files once, in order`, async t => {
      const root = repository(t, ['!a.js', '#a.js', 'a.js', 'b/z.js', 'bc.ts', 'c.js', 'c/z.js']);
      assert.deepEqual((await tools.executeTool('Glob', { pattern }, root)).split('\n'), expected);
    });
});
