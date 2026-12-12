'use strict';

/**
 * Feature: the budget of the Workbench Bash tool's path checks.
 *
 * The path checks of one command (verifyCommandPaths and what it calls: the git colon parts, the
 * link walks, the existence checks and realpath) count their file-system lookups, and the text
 * they read, against a budget of the command's own (PATH_LOOKUP_LIMIT in web/lib/tools.cjs). A
 * command that would pass the bound is refused with the outside refusal before the lookup that
 * would pass it, and one that stays within it gets the verdict it had before. The rows start no
 * program (execFile is a recorder, and no git directory is built) and work in a scratch folder in
 * the test's own temporary folder. Each row counts the validator's file-system calls; a call on a
 * share or device path is recorded and answered "missing" without being made, and after CALL_CAP
 * calls every call is answered "missing" without being made, so a row stays quick on code that has
 * no budget.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const OUTSIDE = 'Tool error: Command path is outside the repository';
// The bound and the characters a lookup counts for, as docs/development.md gives them.
const LIMIT = 4096;
const TEXT_PER_LOOKUP = 1024;
const CALL_CAP = 4 * LIMIT;
// The longest command the Bash tool takes is 8,000 characters (tokenize).
const LONGEST = 7990;

/**
 * A private copy of tools.cjs whose execFile is a recorder, so no command really runs, and whose
 * git directory lookup answers that the folder has none, so none is built.
 */
function loadToolsWithFakeExecFile() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args });
    process.nextTick(() => callback(null, { stdout: 'fake-output\n', stderr: '' }));
  };
  try {
    const tools = require(modulePath);
    tools.gitShadowFor = async () => null;
    return { tools, calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

/**
 * A folder (repo) with the folders a, src and sub, and a chain xx/a/a/.../a as deep as fits under
 * Windows' 260-character path limit, in the test's own temporary folder.
 */
function fixture(t) {
  const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-path-budget-')));
  t.after(() => fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const repo = path.join(top, 'repo');
  for (const [folder, file] of [
    ['a', 'a.txt'],
    ['src', 'a.txt'],
    ['sub', 's.txt'],
  ]) {
    fs.mkdirSync(path.join(repo, folder), { recursive: true });
    fs.writeFileSync(path.join(repo, folder, file), `${folder}\n`);
  }
  const depth = Math.floor((259 - path.join(repo, 'xx').length) / 2);
  fs.mkdirSync(path.join(repo, 'xx', ...Array(depth).fill('a')), { recursive: true });
  return { repo, depth };
}

/**
 * Runs fn with the file-system calls the validator makes counted. A call on a share or device
 * path (two leading separators) is recorded and answered "missing" without being made, as is every
 * call after CALL_CAP.
 */
async function withCountedFileSystem(fn) {
  const names = ['existsSync', 'realpathSync', 'statSync', 'lstatSync', 'readlinkSync'];
  const originals = Object.fromEntries(names.map(name => [name, fs[name]]));
  const counted = { calls: 0, shares: [] };
  const counter =
    (name, original) =>
    (p, ...rest) => {
      const share = /^[\\/]{2}/.test(String(p));
      if (share) counted.shares.push(String(p));
      else counted.calls += 1;
      if (share || counted.calls > CALL_CAP) {
        if (name === 'existsSync') return false;
        throw Object.assign(new Error(`ENOENT: not made: ${p}`), { code: 'ENOENT' });
      }
      return original(p, ...rest);
    };
  for (const name of names) fs[name] = counter(name, originals[name]);
  fs.realpathSync.native = counter('realpathSync', originals.realpathSync.native);
  const started = process.hrtime.bigint();
  try {
    const result = await fn();
    return { result, ...counted, seconds: Number(process.hrtime.bigint() - started) / 1e9 };
  } finally {
    Object.assign(fs, originals);
  }
}

/** A fresh budget for a row to read (one that counts nothing on code that has no budget). */
const readBudget = tools => (tools.pathBudget ? tools.pathBudget() : { used: 0 });

const VERDICTS = new Map([
  ['fake-output\n', 'runs'],
  [OUTSIDE, 'outside'],
  ['Tool error: Command path escapes through a symlink', 'escapes'],
]);

/**
 * The verdict on command in repo (runs: its program started once; or the refusal's name), the
 * validator's file-system calls and seconds, and whether the command reached its bound: the checks
 * are run again on a budget the row reads (verifyCommandPaths with a fresh pathBudget).
 */
async function judged(repo, command) {
  const { tools, calls } = loadToolsWithFakeExecFile();
  const counted = await withCountedFileSystem(() => tools.executeTool('Bash', { command }, repo));
  assert.ok(VERDICTS.has(counted.result), `${command.slice(0, 80)}: ${counted.result}`);
  const verdict = VERDICTS.get(counted.result);
  assert.equal(calls.length, verdict === 'runs' ? 1 : 0, command.slice(0, 80));
  const parsed = tools.parseReadCommand(command);
  const budget = readBudget(tools);
  try {
    tools.verifyCommandPaths?.(fs.realpathSync(repo), parsed.program, parsed.args, budget);
  } catch {
    // The verdict above says what the refusal was.
  }
  return {
    verdict,
    calls: counted.calls,
    shares: counted.shares,
    seconds: counted.seconds,
    used: budget.used,
    reached: budget.used > LIMIT,
  };
}

/**
 * The cat option word -n<n x's> that is the longest within the bound (low) and the shortest past
 * it (high), found on budgets the search reads. Every tail of the word is read, so the count grows
 * with each character added.
 */
function boundary(tools, root) {
  const used = n => {
    const budget = readBudget(tools);
    try {
      tools.verifyCommandPaths?.(root, 'cat', [`-n${'x'.repeat(n)}`], budget);
    } catch (error) {
      assert.equal(error.message, OUTSIDE.replace('Tool error: ', ''));
      assert.ok(budget.used > LIMIT, `refused at ${n} below the bound`);
    }
    return budget.used;
  };
  let low = 1;
  let high = LONGEST - 'cat -n'.length;
  assert.ok(used(low) <= LIMIT);
  assert.ok(used(high) > LIMIT, 'the longest word reaches the bound');
  while (high - low > 1) {
    const middle = Math.floor((low + high) / 2);
    if (used(middle) > LIMIT) high = middle;
    else low = middle;
  }
  return { low, high, used: used(low) };
}

/** n folders a/../ then a, the folder the walk ends in. */
const climbs = (name, n) => `${`${name}/../`.repeat(n)}${name}`;
/** k copies of one part after a revision, joined by colons, filling about 7,800 characters. */
const colonWord = (name, k) =>
  `HEAD:${Array(k)
    .fill(climbs(name, Math.floor((7790 / k - name.length) / (name.length + 4))))
    .join(':')}`;

/**
 * The commands the review measured as slow (seconds each before the budget), with the verdict each
 * got before it: the folder a after 64, 16 and 1 colons, the src/../ form after 64, a short-option
 * cluster that chains src/../ (cat's, and git log's after -n1), and the chain xx/a/.../a after 64
 * colons and after one.
 */
function shapes(depth) {
  const chain = ['xx', ...Array(depth).fill('a')].join('/');
  const cluster = climbs('src', 1110);
  return [
    ['a after 64 colons', `git log ${colonWord('a', 64)}`, 'runs'],
    ['a after 16 colons', `git log ${colonWord('a', 16)}`, 'runs'],
    ['a after 1 colon', `git log ${colonWord('a', 1)}`, 'runs'],
    ['src/../ after 64 colons', `git log ${colonWord('src', 64)}`, 'runs'],
    // A tail of the cluster is /../src/..., an absolute path outside the folder.
    ['cat -n<src/../ chain>', `cat -n${cluster}`, 'outside'],
    ['git log -n1<src/../ chain>', `git log -n1${cluster}`, 'outside'],
    ['the chain after 64 colons', `git log ${'xx:'.repeat(64)}${chain}`, 'runs'],
    ['the chain after 1 colon', `git log xx:${chain.slice(3)}`, 'runs'],
  ];
}

describe('Feature: the budget of the Bash tool path checks', () => {
  it(
    "Scenario: Given the tools module then one command's path checks may make 4,096 lookups, " +
      'and every 1,024 characters they read count as one more',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      assert.equal(tools.PATH_LOOKUP_LIMIT, LIMIT);
      assert.equal(tools.TEXT_PER_LOOKUP, TEXT_PER_LOOKUP);
    },
  );

  it(
    'Scenario: Given the commands the review measured as slow when Bash checks each then its ' +
      'checks make at most 4,096 file-system calls and decide in seconds, and it gets its ' +
      'earlier verdict unless it reached the bound, which refuses it with the outside refusal',
    async t => {
      const { repo, depth } = fixture(t);
      for (const [name, command, before] of shapes(depth)) {
        assert.ok(command.length <= LONGEST, name);
        const seen = await judged(repo, command);
        // One more call is the tool's own realpath of the folder, before any check.
        assert.ok(seen.calls <= LIMIT + 1, `${name}: ${seen.calls} calls`);
        assert.deepEqual(seen.shares, [], name);
        assert.ok(seen.seconds < 15, `${name}: ${seen.seconds} s`);
        assert.equal(seen.verdict, seen.reached ? 'outside' : before, name);
      }
    },
  );

  it(
    'Scenario: Given an option word with an attached value one character short of the bound ' +
      'and one that reaches it when Bash checks each then the first runs and the second is ' +
      'refused with the outside refusal',
    async t => {
      const { repo } = fixture(t);
      const { low, high, used } = boundary(
        loadToolsWithFakeExecFile().tools,
        fs.realpathSync(repo),
      );
      assert.equal(high, low + 1);
      assert.ok(used > LIMIT * 0.99, `${used} is not just under ${LIMIT}`);
      const under = await judged(repo, `cat -n${'x'.repeat(low)}`);
      assert.equal(under.verdict, 'runs');
      assert.ok(!under.reached && under.calls <= LIMIT + 1, `${under.calls} calls`);
      const over = await judged(repo, `cat -n${'x'.repeat(high)}`);
      assert.equal(over.verdict, 'outside');
      assert.ok(over.reached && over.calls <= LIMIT + 1, `${over.calls} calls`);
    },
  );

  it(
    'Scenario: Given a command just under the bound when Bash checks it twice then it runs both ' +
      'times: each command counts against a budget of its own',
    async t => {
      const { repo } = fixture(t);
      const { low } = boundary(loadToolsWithFakeExecFile().tools, fs.realpathSync(repo));
      const { tools, calls } = loadToolsWithFakeExecFile();
      const command = `cat -n${'x'.repeat(low)}`;
      for (const time of [1, 2])
        assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n', time);
      assert.equal(calls.length, 2);
    },
  );
});
