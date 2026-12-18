'use strict';

/**
 * Feature: the Workbench Bash tool's path checks and links in the folder.
 *
 * realpath, stat and existsSync follow a link to its target, so every name of the target is a name
 * looked up. The path checks of one command count each against the command's budget
 * (PATH_LOOKUP_LIMIT in web/lib/tools.cjs) before the call that follows it: on Linux and macOS the
 * counted walks (followLinks, countRealpath), on Windows the share walk (linkReachesShare). A walk
 * that follows more links than its limit (40 on Linux and macOS, 32 on Windows) refuses the
 * command. The rows plant links in a scratch folder in the test's own temporary folder (a junction
 * on Windows, where a symbolic link needs a privilege), start no program (execFile is a recorder,
 * and no git directory is built), and judge the work of the file-system calls the checks make from
 * what they planted, never from the budget's own count.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const VERDICTS = new Map([
  ['fake-output\n', 'runs'],
  ['Tool error: Command path is outside the repository', 'outside'],
  ['Tool error: Command path escapes through a symlink', 'escapes'],
]);
// The bound, as docs/development.md gives it.
const LIMIT = 4096;
const WINDOWS = process.platform === 'win32';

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

/** A folder (repo) with src/a.txt in the test's own temporary folder, as realpath writes it. */
function fixture(t) {
  const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-link-walk-')));
  t.after(() => fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const repo = path.join(top, 'repo');
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'src', 'a.txt'), 'a\n');
  return { repo };
}

/**
 * The link repo/at to repo/target: a junction on Windows, which takes the target's absolute path;
 * elsewhere a symbolic link that names the target relative to the folder, so the system follows
 * exactly the target's own names.
 */
function plant(repo, target, at) {
  fs.symlinkSync(WINDOWS ? path.join(repo, target) : target, path.join(repo, at), 'junction');
}

/** The names of a path, its root's excepted. */
const names = p => path.resolve(String(p)).split(path.sep).filter(Boolean).length;

/**
 * Runs the Bash tool on command in repo with every file-system call it makes recorded, and returns
 * its verdict, the calls and their work in names looked up, as the test computes it from what it
 * planted: one for each lstat and readlink; for each stat and existsSync one, and, for a path
 * through the link `link`, the `followed` names the system follows in its target; for each
 * realpathSync every name of its path and, for a path through the link, the `walked` names realpath
 * walks in the target and the `followed` names of the stat it asks there.
 */
async function judged(repo, command, { link = '', walked = 0, followed = 0 } = {}) {
  const { tools, calls } = loadToolsWithFakeExecFile();
  const through = p => {
    const full = path.resolve(String(p));
    return !!link && (full === link || full.startsWith(link + path.sep));
  };
  const costs = {
    lstatSync: () => 1,
    readlinkSync: () => 1,
    statSync: p => 1 + (through(p) ? followed : 0),
    existsSync: p => 1 + (through(p) ? followed : 0),
    realpathSync: p => names(p) + (through(p) ? walked + followed : 0),
  };
  const originals = Object.fromEntries(Object.keys(costs).map(name => [name, fs[name]]));
  const seen = { calls: 0, work: 0 };
  const recorder =
    (name, original) =>
    (p, ...rest) => {
      seen.calls += 1;
      seen.work += costs[name](p);
      return original(p, ...rest);
    };
  for (const name of Object.keys(costs)) fs[name] = recorder(name, originals[name]);
  fs.realpathSync.native = recorder('realpathSync', originals.realpathSync.native);
  const started = process.hrtime.bigint();
  let reply;
  try {
    reply = await tools.executeTool('Bash', { command }, repo);
  } finally {
    Object.assign(fs, originals);
  }
  seen.seconds = Number(process.hrtime.bigint() - started) / 1e9;
  assert.ok(VERDICTS.has(reply), `${command.slice(0, 80)}: ${reply}`);
  seen.verdict = VERDICTS.get(reply);
  assert.equal(calls.length, seen.verdict === 'runs' ? 1 : 0, command.slice(0, 80));
  return seen;
}

/**
 * The most work the checks of one command may do: twice the bound (each counted walk looks a name
 * up once, and the call it counts for at most once more), and the tool's own realpath of the
 * folder, before any check.
 */
const bound = repo => 2 * LIMIT + names(repo);

/** count words that each name a different file through the link at. */
const wordsThrough = (at, count) =>
  Array.from({ length: count }, (_, i) => `${at}/x${i}`).join(' ');

describe('Feature: the Bash tool path checks and links in the folder', () => {
  it(
    'Scenario: Given a link in the folder to a folder 200 names deep, as deep as Windows allows ' +
      'there, when Bash checks one word through it and then 60 then the first runs and the ' +
      'second is refused with the outside refusal, and its checks look up at most twice the ' +
      'bound, the names realpath and the system follow through the link included',
    async t => {
      const { repo } = fixture(t);
      const depth = WINDOWS ? Math.floor((259 - path.join(repo, 'deep').length) / 2) : 200;
      const target = path.join('deep', ...Array(depth).fill('a'));
      fs.mkdirSync(path.join(repo, target), { recursive: true });
      plant(repo, target, 'lnk');
      const link = { link: path.join(repo, 'lnk'), walked: depth + 1, followed: depth + 1 };
      const one = await judged(repo, `cat ${wordsThrough('lnk', 1)}`, link);
      assert.equal(one.verdict, 'runs');
      // Off Windows 60 words name 60 times the names the target holds through the link: more than
      // twice the bound. On Windows the share walk counts them.
      if (!WINDOWS) assert.ok(60 * (depth + 1) > 2 * LIMIT);
      const many = await judged(repo, `cat ${wordsThrough('lnk', 60)}`, link);
      assert.equal(many.verdict, 'outside');
      assert.ok(many.work <= bound(repo), `${many.work} names looked up`);
      assert.ok(many.seconds < 15, `${many.seconds} s`);
    },
  );

  it(
    'Scenario: Given a link in the folder whose target climbs 200 times (a/../a/...) when Bash ' +
      'checks 30 words through it on Linux or macOS then the outside refusal answers and its ' +
      'checks look up at most twice the bound, the names the system follows through the link ' +
      'included',
    async t => {
      // Windows applies a '..' in a link's target on its text, as the share walk reads it, so
      // there the target is one name.
      if (WINDOWS) return t.skip("on Windows a link's '..' applies on its text");
      const { repo } = fixture(t);
      fs.mkdirSync(path.join(repo, 'a'));
      // 1,001 characters: macOS takes a link's target of at most 1,023.
      fs.symlinkSync([...Array(200).fill('a/..'), 'a'].join('/'), path.join(repo, 'clb'));
      // realpath reads the target on its text, one name; the system follows its 201 folders.
      const link = { link: path.join(repo, 'clb'), walked: 1, followed: 201 };
      const one = await judged(repo, `cat ${wordsThrough('clb', 1)}`, link);
      assert.equal(one.verdict, 'runs');
      const many = await judged(repo, `cat ${wordsThrough('clb', 30)}`, link);
      assert.equal(many.verdict, 'outside');
      assert.ok(many.work <= bound(repo), `${many.work} names looked up`);
      assert.ok(many.seconds < 15, `${many.seconds} s`);
    },
  );

  it(
    'Scenario: Given a chain of 41 links in the folder, or a link to itself, when Bash checks a ' +
      'word through it then the command is refused before its bound: with the outside refusal ' +
      'on Linux and macOS, past their limit of 40 links, and on Windows, past its 32, with the ' +
      'refusal of a link that escapes, as before',
    async t => {
      const { repo } = fixture(t);
      for (let i = 0; i < 40; i += 1) plant(repo, `c${i + 1}`, `c${i}`);
      plant(repo, 'src', 'c40');
      plant(repo, 'lp', 'lp');
      for (const command of ['cat c0/a.txt', 'cat lp/a.txt']) {
        const seen = await judged(repo, command);
        assert.equal(seen.verdict, WINDOWS ? 'escapes' : 'outside', command);
        assert.ok(seen.work < LIMIT / 4, `${command}: ${seen.work} names looked up`);
      }
    },
  );

  it(
    'Scenario: Given a link in the folder to a folder in it when Bash checks a word through it ' +
      'then it runs as before',
    async t => {
      const { repo } = fixture(t);
      plant(repo, 'src', 'docs');
      const seen = await judged(repo, 'cat docs/a.txt', {
        link: path.join(repo, 'docs'),
        walked: 1,
        followed: 1,
      });
      assert.equal(seen.verdict, 'runs');
      assert.ok(seen.work < LIMIT / 4, `${seen.work} names looked up`);
    },
  );
});
