'use strict';

/**
 * Feature: the Workbench's Bash tool and a git word that holds a colon.
 *
 * git reads the part of a word after a colon as a path: <rev>:<path> in a tree, :<path> and
 * :<stage>:<path> in the index, and the pathspec magic :!<path>, :^<path>, :/<path> and
 * :(<magic>)<path>. When such a word names neither a revision nor a file, git's diagnosis looks the
 * part up on disk and prints whether it is there ("exists on disk, but not in 'HEAD'"), so a part
 * outside the folder tells whether any file exists. These scenarios pin the verdicts on such words.
 * The validator rows start no program (execFile is a recorder, and no git directory is built) and
 * name made-up files in the test's own temporary folder; a word that names a share, a namespace or
 * a device runs the validator over a recording file system, so it never reaches a real
 * file-system call.
 */

const { describe, it } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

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

/** Forward slashes: shell-quote reads a backslash as an escape. */
const slashed = file => file.split(path.sep).join('/');

/**
 * A folder (repo) with one file, and beside it a made-up file outside it, in the test's own
 * temporary folder.
 */
function fixture(t) {
  const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-colon-')));
  t.after(() => fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const repo = path.join(top, 'repo');
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'src', 'a.txt'), 'alpha one\n');
  fs.mkdirSync(path.join(top, 'outside'));
  fs.writeFileSync(path.join(top, 'outside', 'secret.txt'), 'outside-secret\n');
  return { top, repo };
}

/**
 * Runs fn with the file-system calls the validator makes replaced by recorders. A call on the
 * repository reaches the real file system; any other is recorded and answered "missing" without
 * being made, so a share or device word never opens a connection, even on code that would try.
 */
async function withRecordedFileSystem(repo, fn) {
  const calls = [];
  const within = p => {
    const relative = path.relative(repo, path.resolve(String(p)));
    return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
  };
  const names = ['existsSync', 'realpathSync', 'statSync', 'lstatSync', 'readlinkSync'];
  const originals = Object.fromEntries(names.map(name => [name, fs[name]]));
  const recorder =
    name =>
    (p, ...rest) => {
      if (within(p)) return originals[name](p, ...rest);
      calls.push(String(p));
      if (name === 'existsSync') return false;
      throw Object.assign(new Error(`ENOENT: recorded and not made: ${p}`), { code: 'ENOENT' });
    };
  for (const name of names) fs[name] = recorder(name);
  fs.realpathSync.native = recorder('realpathSync');
  try {
    return { result: await fn(), outside: calls };
  } finally {
    Object.assign(fs, originals);
  }
}

const VERDICTS = new Map([
  ['fake-output\n', 'runs'],
  ['Tool error: Command path is outside the repository', 'outside'],
  ['Tool error: Command path escapes through a symlink', 'escapes'],
]);

/**
 * The verdict on command in repo: runs (its program started once) or the refusal's name. With
 * recorded, the validator runs over the recording file system, and every path it asked about
 * outside the folder is returned too (none was looked up).
 */
async function verdict(repo, command, { recorded = false } = {}) {
  const { tools, calls } = loadToolsWithFakeExecFile();
  const check = () => tools.executeTool('Bash', { command }, repo);
  const { result, outside } = recorded
    ? await withRecordedFileSystem(repo, check)
    : { result: await check(), outside: [] };
  assert.ok(VERDICTS.has(result), `${command}: ${result}`);
  assert.equal(calls.length, VERDICTS.get(result) === 'runs' ? 1 : 0, command);
  return recorded ? { verdict: VERDICTS.get(result), outside } : VERDICTS.get(result);
}

/**
 * The forms the measurement found git looks up on disk, for the absolute path of a file
 * (forward slashes): after a revision, after the index's stage 0, and after short pathspec magic
 * (git strips ':!', ':^' or ':/' and looks up the rest, so these name the file rooted, without a
 * drive on Windows), and the path after long magic.
 */
function oracleCommands(file) {
  const rooted = WINDOWS ? file.slice(2) : file;
  return [
    ...['log --oneline', 'show', 'diff', 'rev-list', 'shortlog -s', 'rev-parse'].map(
      subcommand => `git ${subcommand} HEAD:${file}`,
    ),
    `git grep alpha HEAD:${file}`,
    `git grep -e alpha HEAD:${file}`,
    `git log --oneline v1:${file}`,
    `git log --oneline HEAD~1:${file}`,
    ...['log --oneline', 'show', 'rev-parse'].map(subcommand => `git ${subcommand} :0:${file}`),
    `git log --oneline :!${rooted}`,
    `git log --oneline :^${rooted}`,
    `git log --oneline :/${rooted}`,
    `git grep alpha :!${rooted}`,
    `git rev-parse :!${rooted}`,
    `git log --oneline -- ':(top)${file}'`,
  ];
}

/**
 * Words whose part after a colon names a share, a namespace or a device on Windows (hosts only
 * under .invalid): validator rows only, over the recording file system.
 */
const SHARE_WORDS = [
  String.raw`HEAD:\\host.invalid\share\x`,
  'HEAD://host.invalid/share/x',
  String.raw`:0:\\host.invalid\share\x`,
  String.raw`HEAD:\\?\C:\x`,
  'HEAD:con',
  ':!//host.invalid/share/x',
  String.raw`:^\\host.invalid\share\x`,
  ':///host.invalid/share/x',
  String.raw`:!\\.\pipe\x`,
  ':!nul',
];

/** Words an agent writes honestly: a path inside the folder, a date, a search, a format. */
const HONEST = [
  'git show HEAD:src/a.txt',
  'git show :src/a.txt',
  'git show :0:src/a.txt',
  'git show HEAD:./src/a.txt',
  "git log ':/fix bug'",
  "git log -1 'HEAD@{2026-01-01 10:00}'",
  "git show 'HEAD^{/fix: typo}'",
  'git diff HEAD:src/a.txt HEAD~1:src/a.txt',
  'git log --format=%h:%s -1',
  'git log --since=2024-01-01T10:00 -1',
  'git log --grep=http://x',
  "git grep -e 'a:b'",
  "git log -- ':(glob)src/**/*.txt'",
];

/** Search patterns that hold a URL, given to git as words of their own. */
const PATTERNS = [
  "git grep 'https://x.com'",
  "git grep -e 'https://x.com/a'",
  "git grep -n 'http://'",
  "git log --grep 'http://x'",
];

describe('Feature: the Bash tool and a git word that holds a colon', () => {
  it(
    'Scenario: Given a git word whose part after a colon is the absolute path of a file outside ' +
      'the folder, or of one that does not exist, when Bash checks it then today git starts',
    async t => {
      const { top, repo } = fixture(t);
      const commands = [
        ...oracleCommands(slashed(path.join(top, 'outside', 'secret.txt'))),
        ...oracleCommands(slashed(path.join(top, 'outside', 'nothere.txt'))),
      ];
      for (const command of new Set(commands))
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon is the absolute path of a file outside ' +
      'the folder after a lone colon when Bash checks it then today git starts',
    async t => {
      const { top, repo } = fixture(t);
      const file = slashed(path.join(top, 'outside', 'secret.txt'));
      for (const command of [
        `git show :${file}`,
        `git log --oneline :${file}`,
        `git log --oneline :/${file}`,
      ])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon is a Windows path that leaves the ' +
      'folder, in backslashes or drive-relative, when Bash checks it then today git starts',
    async t => {
      const { top, repo } = fixture(t);
      const commands = [
        String.raw`git log --oneline 'HEAD:..\outside\secret.txt'`,
        String.raw`git log --oneline 'HEAD:..\outside\nothere.txt'`,
        String.raw`git log --oneline ':0:..\outside\secret.txt'`,
        String.raw`git grep alpha 'HEAD:..\outside\secret.txt'`,
        String.raw`git diff 'HEAD:..\outside\secret.txt'`,
        'git log --oneline HEAD:C:pat.txt',
      ];
      if (WINDOWS)
        commands.push(`git log --oneline 'HEAD:${path.join(top, 'outside', 'secret.txt')}'`);
      for (const command of commands) assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon names a share, a namespace or a device ' +
      'when Bash checks it on Windows then today git starts and nothing outside the folder is ' +
      'looked up',
    async t => {
      if (!WINDOWS) {
        t.skip('the Windows path rules apply only on Windows');
        return;
      }
      const { repo } = fixture(t);
      for (const word of SHARE_WORDS) {
        const command = `git log '${word}'`;
        assert.deepEqual(
          await verdict(repo, command, { recorded: true }),
          { verdict: 'runs', outside: [] },
          command,
        );
      }
    },
  );

  it(
    'Scenario: Given a git word that holds a colon and names a place inside the folder, a date, ' +
      'a search or a format when Bash checks it then git starts',
    async t => {
      const { repo } = fixture(t);
      for (const command of HONEST) assert.equal(await verdict(repo, command), 'runs', command);
      // A reserved device name as the last name stays refused on Windows, as before.
      assert.equal(await verdict(repo, 'git show HEAD:src/con.py'), WINDOWS ? 'outside' : 'runs');
    },
  );

  it(
    'Scenario: Given a search pattern that holds a URL as a git word of its own when Bash checks ' +
      'it then today git starts',
    async t => {
      const { repo } = fixture(t);
      for (const command of PATTERNS) assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon goes through a link in the folder to a ' +
      'folder outside it when Bash checks it then today git starts',
    async t => {
      const { top, repo } = fixture(t);
      // A junction on Windows (no privilege needed), a symbolic link elsewhere.
      fs.symlinkSync(path.join(top, 'outside'), path.join(repo, 'lnk'), 'junction');
      for (const command of [
        'git show HEAD:lnk/secret.txt',
        'git log --oneline :0:lnk/nothere.txt',
      ])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );
});
