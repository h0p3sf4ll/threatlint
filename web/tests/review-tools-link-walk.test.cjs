'use strict';

/**
 * Feature: the Workbench Bash tool's path checks and links in the folder.
 *
 * realpath, stat and existsSync follow a link to its target, so every name of the target is a name
 * looked up. The rows plant links in a scratch folder in the test's own temporary folder (a
 * junction on Windows, where a symbolic link needs a privilege), start no program (execFile is a
 * recorder, and no git directory is built), and judge the work of the file-system calls the checks
 * make from what they planted, never from the budget's own count.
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

describe('Feature: the Bash tool path checks and links in the folder', () => {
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
