'use strict';

/**
 * Feature: the Workbench's Bash tool and a git word that holds a colon.
 *
 * git reads the part of a word after a colon as a path: <rev>:<path> in a tree, :<path> and
 * :<stage>:<path> in the index, and the pathspec magic :!<path>, :^<path>, :/<path> and
 * :(<magic>)<path>. When such a word names neither a revision nor a file, git's diagnosis looks the
 * part up on disk and prints whether it is there ("exists on disk, but not in 'HEAD'"), so a part
 * outside the folder told whether any file exists. Each such part is now judged as the path word of
 * a program other than git (gitColonPathParts and verifyGitColonParts in web/lib/tools.cjs). The
 * validator rows start no program (execFile is a recorder, and no git directory is built) and name
 * made-up files in the test's own temporary folder; a word that names a share, a namespace or a
 * device runs the validator over a recording file system, so it never reaches a real file-system
 * call. One row starts real git, only in a scratch repository in the test's own temporary folder,
 * under the process guard, with a positive control that plain git looks the part up.
 */

const { describe, it } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { gitEnvironment } = require('./helpers/test-git.cjs');
const { windowsDriveRelative } = require('../lib/windows-paths.cjs');

const WINDOWS = process.platform === 'win32';
const OUTSIDE = 'Tool error: Command path is outside the repository';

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

/**
 * Runs fn with fs.realpathSync.native, which the validator asks for the root's final path, answering
 * as final does with the real one at hand: a stand-in for a root on a drive that subst maps to a
 * folder elsewhere, so no drive is ever mapped. Returns fn's result and every path it was asked.
 */
async function withFinalPath(final, fn) {
  const native = fs.realpathSync.native;
  const asked = [];
  fs.realpathSync.native = (folder, ...rest) => {
    asked.push(String(folder));
    return final(folder, native, ...rest);
  };
  try {
    return { result: await fn(), asked };
  } finally {
    fs.realpathSync.native = native;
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

/**
 * git's empty short magic and git log -L, for the absolute path of a file (forward slashes). git's
 * parse_short_magic reads ':', a run of '/', '!' and '^' that may be empty, and one optional ':',
 * so '::<path>' is the pathspec <path>; git log -L ':<funcname>:<path>' names the path after the
 * second colon. git looks up each folder of such a path and answers otherwise when one is missing
 * ("Invalid path ... No such file or directory" against "is outside repository").
 */
function emptyMagicCommands(file) {
  return [
    `git ls-files ::${file}`,
    `git log --oneline -- ::${file}`,
    `git grep x -- ::${file}`,
    `git status ::${file}`,
    `git ls-tree HEAD ::${file}`,
    `git diff -- ::${file}`,
    `git check-ignore ::${file}`,
    `git log -L :func:${file}`,
    `git log -L ':/xy:${file}'`,
    `git log -L ':!xy:${file}'`,
    String.raw`git log -L ':f\:x:${file}'`,
  ];
}

/** git's empty short magic before a share, a namespace or a device (hosts only under .invalid). */
const EMPTY_MAGIC_SHARE_WORDS = [
  '::' + '//host.invalid/share/x',
  String.raw`::\\host.invalid\share\x`,
  String.raw`::\\?\C:\x`,
];

/** Words with git's short magic, a later colon or git log -L that an agent writes honestly. */
const STILL_RUN = [
  'git ls-files ::src/a.txt',
  'git ls-files :src/a.txt',
  'git show :0:src/a.txt',
  "git log ':/fix bug'",
  "git log ':/fix: typo'",
  'git log -L :main:src/a.txt',
  "git grep -n 'std::string'",
  "git grep 'localhost:8080'",
  "git grep 'fe80::1'",
];

/**
 * Search patterns whose part after a colon reads on Windows as a drive-relative path (x:0:0) or a
 * device name (con, aux.x), given to git as words of their own (the value of -e and of --grep
 * included). git can read any such word as <revision>:<path>, and a branch may be named root.
 */
const WINDOWS_COSTS = [
  "git grep 'root:x:0:0'",
  "git grep -n 'nobody:x:'",
  "git grep 'a:b:c'",
  "git grep 'li:a:hover'",
  "git grep -n 'ns::a::b'",
  "git grep -n 'std::a::b'",
  "git log --grep 'fix:a:b'",
  "git grep 'id:con'",
  "git grep 'type:aux.x'",
  "git grep -e 'root:x:0:0'",
];

/** One search pattern of up to 8,000 characters that holds thousands of colons. */
const LONG_COLON_RUNS = [
  `git grep 'x${':y/'.repeat(2600)}'`,
  `git grep 'x${':'.repeat(7900)}'`,
  `git grep 'x${':ab'.repeat(2600)}'`,
  `git grep 'x${':src/'.repeat(1500)}'`,
  `git grep 'x${':../'.repeat(1900)}'`,
];

/**
 * git -L words that name a file in the folder, with the Workbench's verdict on d7c5f464: git log's
 * and git show's -L reads <range>:<path>, git grep's -L is a flag (the files without a match) and
 * git blame's -L takes lines only. A tail of a short-option cluster that starts with '/'
 * (-L1,2:src/a.txt gives /a.txt) and a word that starts with '/' are refused, as before.
 */
const LINE_RANGES_IN_THE_FOLDER = [
  ['git log -L1,2:src/a.txt', 'outside'],
  ['git log -L 1,2:src/a.txt', 'runs'],
  [String.raw`git log '-L1,2:src\a.txt'`, 'runs'],
  ['git log -L :main:src/a.txt', 'runs'],
  [String.raw`git log '-L:main:src\a.txt'`, 'runs'],
  ["git log -L '/re/,+1:src/a.txt'", 'outside'],
  ["git log -L '^:main:src/a.txt'", 'runs'],
  ['git grep -L pattern', 'runs'],
  ['git grep -L -e pattern', 'runs'],
  ["git grep -L -e'root:x:0:0'", 'runs'],
  ["git grep -L -e 'root:x:0:0'", WINDOWS ? 'outside' : 'runs'],
  ['git blame -L 1,2 src/a.txt', 'runs'],
  ['git blame -L :main src/a.txt', 'runs'],
];

/**
 * git log's and git show's -L whose path is outside the folder: attached, separate and starting
 * with '-', after a function name, its rooted spelling (no drive on Windows), a range that starts
 * with '-', and after -q in one short-option cluster (-qL).
 */
function lineRangeCommands(file) {
  const rooted = WINDOWS ? file.slice(2) : file;
  return [
    `git log '-L1,2:${file}'`,
    `git log -L '-1,2:${file}'`,
    `git log '-L:func:${file}'`,
    `git log '-L:func:${rooted}'`,
    `git log '-L-1,2:${file}'`,
    `git show '-L1,2:${file}'`,
    `git log '-qL1,2:${file}'`,
    `git log -qL '-1,2:${file}'`,
  ];
}

/**
 * git log's and git show's -L after an option that takes the next word (--decorate-refs and
 * --decorate-refs-exclude): git gives the first -L to that option as its value, and the second -L
 * takes '-1,2:<file>', also after -q in one short-option cluster (-qL).
 */
function swallowedLineRangeCommands(file) {
  return [
    `git log --oneline --decorate-refs -L -L '-1,2:${file}'`,
    `git log --decorate-refs-exclude -L -L '-1,2:${file}'`,
    `git show --decorate-refs -L -L '-1,2:${file}'`,
    `git log --decorate-refs -qL -L '-1,2:${file}'`,
  ];
}

/**
 * On Windows, git words that name a file by its drive-absolute path (forward slashes): after '--',
 * to git blame and after a revision, in forward slashes and in backslashes, and with the drive
 * letter in lower case.
 */
function drivePathCommands(file) {
  const back = file.split('/').join('\\');
  const lower = file[0].toLowerCase() + file.slice(1);
  return [
    `git log -- ${file}`,
    `git log -- '${back}'`,
    `git blame ${file}`,
    `git blame '${back}'`,
    `git show HEAD:${file}`,
    `git show 'HEAD:${back}'`,
    `git log -- ${lower}`,
    `git show HEAD:${lower}`,
  ];
}

/**
 * On Windows, git words whose part after a colon is a rooted path, or a drive path on another
 * drive than the root's: git reads a rooted path on the root's drive.
 */
const ROOTED_AND_OTHER_DRIVE_WORDS = [
  'git show HEAD:/x/y',
  'git log HEAD:/x/y',
  String.raw`git show 'HEAD:\x\y'`,
  'git show HEAD:Z:/x/y',
];

/**
 * On Windows, git words whose part after a colon that follows a letter is a share (two separators,
 * in either spelling), climbs above the drive's root, or names another drive's root folder, and a
 * rooted part after a digit: each is refused by the rule for its part, whatever the letter.
 */
const LETTER_COLON_EDGE_WORDS = [
  'git show HEAD://host.invalid/share/x',
  String.raw`git show 'HEAD:\\host.invalid\share\x'`,
  String.raw`git show 'HEAD:/\host.invalid\share\x'`,
  'git show HEAD:/../x',
  'git show main:/x',
  'git show v1:/x',
];

/**
 * A scratch repository with one commit in the test's own temporary folder, and git there with no
 * system configuration, an empty global one of its own and a private HOME.
 */
function scratchRepository(t) {
  const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-colon-')));
  t.after(() => fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const root = path.join(top, 'repo');
  fs.mkdirSync(root);
  const global = path.join(top, 'empty-global');
  fs.writeFileSync(global, '');
  const env = {
    ...gitEnvironment(),
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: global,
    HOME: path.join(top, 'home'),
  };
  delete env.XDG_CONFIG_HOME;
  const git = args =>
    childProcess.spawnSync('git', args, { cwd: root, env, encoding: 'utf8', windowsHide: true });
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['config', 'core.autocrlf', 'false'],
  ])
    assert.equal(git(args).status, 0, args.join(' '));
  fs.writeFileSync(path.join(root, 'a.txt'), 'alpha one\n');
  assert.equal(git(['add', '-A']).status, 0);
  assert.equal(git(['commit', '-q', '--no-verify', '-m', 'base']).status, 0);
  return { top, root, git };
}

describe('Feature: the Bash tool judges the part of a git word after a colon as a path', () => {
  it(
    'Scenario: Given git words when their path parts are read then each word that does not start ' +
      "with '-', and each after a standalone '--', gives the part after each colon, after the " +
      'stage, after short magic (as git looks it up and as the pathspec reads it) or after long ' +
      'magic, on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const rows = [
        [['HEAD:src/a.txt'], ['src/a.txt']],
        [
          ['v1:/x', 'HEAD~1:../x'],
          ['/x', '../x'],
        ],
        [['HEAD:a:b'], ['a:b', 'b']],
        [[':src/a.txt'], ['src/a.txt']],
        [[':C:/x'], ['C:/x', '/x']],
        [[':0:src/a.txt'], ['src/a.txt', '0:src/a.txt']],
        [[':3:/x'], ['/x', '3:/x']],
        [[':!/x'], ['/x', 'x']],
        [[':^/x'], ['/x', 'x']],
        [['://x'], ['/x', 'x']],
        [[':/C:/x'], ['C:/x', '/x']],
        [[':!:/x'], [':/x', '/x']],
        [[':/fix bug'], ['fix bug']],
        [[':(top)/x'], ['/x']],
        [[':(glob)src/**/*.txt'], ['src/**/*.txt']],
        [[':(top'], []],
        [['HEAD@{2026-01-01 10:00}'], ['00}']],
        [['HEAD^{/fix: typo}'], [' typo}']],
        [['HEAD', 'HEAD:', ':', ':0:', ':!'], ['0:']],
        [['--format=%h:%s', '-e', 'a:b'], ['b']],
        [
          ['-x:/y', '--', '-z:/w', '--', 'v:/u'],
          ['/w', '/u'],
        ],
      ];
      for (const [words, parts] of rows)
        assert.deepEqual(tools.gitColonPathParts(words), parts, words.join(' '));
    },
  );

  it(
    "Scenario: Given a git word that starts with ':' when its path parts are read then it also " +
      "gives what git's short magic leaves after a run of magic characters that may be empty and " +
      "one optional ':', and the part after each later colon, each part once, on every system",
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const rows = [
        ['::/x', [':/x', '/x']],
        ['::src/a.txt', [':src/a.txt', 'src/a.txt']],
        [':!::/x', ['::/x', ':/x', '/x']],
        [':func:/x', ['func:/x', '/x']],
        [':/xy:/x', ['xy:/x', '/x']],
        [String.raw`:f\:x:/y`, [String.raw`f\:x:/y`, 'x:/y', '/y']],
        [':(top):/x', [':/x', '/x']],
        [':(attr:a)x', ['x', 'a)x']],
        [':/fix: typo', ['fix: typo', ' typo']],
      ];
      for (const [word, parts] of rows)
        assert.deepEqual(tools.gitColonPathParts([word]), parts, word);
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon is the absolute path of a file outside ' +
      'the folder, or of one that does not exist, when Bash checks it then the outside refusal ' +
      'answers and git does not start',
    async t => {
      const { top, repo } = fixture(t);
      const commands = [
        ...oracleCommands(slashed(path.join(top, 'outside', 'secret.txt'))),
        ...oracleCommands(slashed(path.join(top, 'outside', 'nothere.txt'))),
      ];
      for (const command of new Set(commands))
        assert.equal(await verdict(repo, command), 'outside', command);
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon is the absolute path of a file outside ' +
      'the folder after a lone colon when Bash checks it then the outside refusal answers on ' +
      'Windows, and on Linux and macOS where git reads the rest as a path in the folder git starts',
    async t => {
      const { top, repo } = fixture(t);
      const file = slashed(path.join(top, 'outside', 'secret.txt'));
      // On Linux and macOS :/<path> is git's top-of-the-folder magic: it looks up <path> there.
      for (const [command, expected] of [
        [`git show :${file}`, WINDOWS ? 'outside' : 'runs'],
        [`git log --oneline :${file}`, WINDOWS ? 'outside' : 'runs'],
        [`git log --oneline :/${file}`, 'outside'],
      ])
        assert.equal(await verdict(repo, command), expected, command);
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon is a Windows path that leaves the ' +
      'folder, in backslashes or drive-relative, when Bash checks it then the outside refusal ' +
      'answers on Windows, and on Linux and macOS, where a backslash is part of a name, git starts',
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
      for (const command of commands)
        assert.equal(await verdict(repo, command), WINDOWS ? 'outside' : 'runs', command);
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon names a share, a namespace or a device ' +
      'when its path parts are read then one is refused on its text by the Windows reading, on ' +
      'every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const root = 'C:\\tl-fake\\repo';
      for (const word of [...SHARE_WORDS, 'HEAD:C:pat.txt']) {
        const parts = tools.gitColonPathParts([word]);
        assert.ok(
          parts.some(
            part => tools.windowsReading(root, part) === null || windowsDriveRelative(part),
          ),
          word,
        );
        // The whole word names a place inside the folder on its text: it runs today.
        assert.notEqual(tools.windowsReading(root, word), null, word);
      }
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon names a share, a namespace or a device ' +
      'when Bash checks it on Windows then the outside refusal answers, git does not start and ' +
      'nothing outside the folder is looked up',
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
          { verdict: 'outside', outside: [] },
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
      'it then the outside refusal answers (the interim cost), and as the value of --grep= it runs',
    async t => {
      const { repo } = fixture(t);
      for (const command of PATTERNS)
        assert.equal(await verdict(repo, command), 'outside', command);
      assert.equal(await verdict(repo, 'git log --grep=http://x'), 'runs');
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon goes through a link in the folder to a ' +
      'folder outside it when Bash checks it then the link refusal answers',
    async t => {
      const { top, repo } = fixture(t);
      // A junction on Windows (no privilege needed), a symbolic link elsewhere.
      fs.symlinkSync(path.join(top, 'outside'), path.join(repo, 'lnk'), 'junction');
      for (const command of [
        'git show HEAD:lnk/secret.txt',
        'git log --oneline :0:lnk/nothere.txt',
      ])
        assert.equal(await verdict(repo, command), 'escapes', command);
    },
  );

  it(
    'Scenario: Given a scratch repository and a file outside it when the Bash tool runs git show ' +
      "HEAD:<the file's absolute path> then the outside refusal answers before git starts",
    async t => {
      const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-colon-')));
      t.after(() =>
        fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
      );
      const root = path.join(top, 'repo');
      fs.mkdirSync(root);
      const global = path.join(top, 'empty-global');
      fs.writeFileSync(global, '');
      // No system configuration, an empty global one of its own, a private HOME.
      const env = {
        ...gitEnvironment(),
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: global,
        HOME: path.join(top, 'home'),
      };
      delete env.XDG_CONFIG_HOME;
      const git = args =>
        childProcess.spawnSync('git', args, {
          cwd: root,
          env,
          encoding: 'utf8',
          windowsHide: true,
        });
      for (const args of [
        ['init', '-q', '-b', 'main'],
        ['config', 'core.autocrlf', 'false'],
      ])
        assert.equal(git(args).status, 0, args.join(' '));
      fs.writeFileSync(path.join(root, 'a.txt'), 'alpha one\n');
      assert.equal(git(['add', '-A']).status, 0);
      assert.equal(git(['commit', '-q', '--no-verify', '-m', 'base']).status, 0);
      fs.mkdirSync(path.join(top, 'outside'));
      fs.writeFileSync(path.join(top, 'outside', 'secret.txt'), 'outside-secret\n');
      const word = `HEAD:${slashed(path.join(top, 'outside', 'secret.txt'))}`;
      // The positive control: plain git looks the part up and says the file is there. git on
      // Windows first takes the whole word as a file name in the folder, and with core.longpaths
      // off answers "Filename too long" when the two are 260 characters or more (a deep TEMP). The
      // setting is given to this git alone through its environment: the test guard refuses -c.
      const count = Number(env.GIT_CONFIG_COUNT ?? 0);
      const control = childProcess.spawnSync('git', ['show', word], {
        cwd: root,
        env: {
          ...env,
          GIT_CONFIG_COUNT: String(count + 1),
          [`GIT_CONFIG_KEY_${count}`]: 'core.longpaths',
          [`GIT_CONFIG_VALUE_${count}`]: 'true',
        },
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.match(`${control.stdout}${control.stderr}`, /exists on disk/);
      const modulePath = require.resolve('../lib/tools.cjs');
      delete require.cache[modulePath];
      const tools = require(modulePath);
      delete require.cache[modulePath];
      const reply = await tools.executeTool('Bash', { command: `git show ${word}` }, root);
      assert.equal(reply, OUTSIDE);
    },
  );

  it(
    "Scenario: Given a git word in git's empty short magic (::<path>), or a git log -L word whose " +
      'path follows the function name, that names the absolute path of a file outside the folder ' +
      'or of one that does not exist when Bash checks it then the outside refusal answers and ' +
      'git does not start',
    async t => {
      const { top, repo } = fixture(t);
      const commands = [
        ...emptyMagicCommands(slashed(path.join(top, 'outside', 'secret.txt'))),
        ...emptyMagicCommands(slashed(path.join(top, 'outside', 'nothere.txt'))),
      ];
      for (const command of commands)
        assert.equal(await verdict(repo, command), 'outside', command);
    },
  );

  it(
    "Scenario: Given git's empty short magic before a share, a namespace or a device when its " +
      'path parts are read then one is refused on its text by the Windows reading, on every ' +
      'system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const root = 'C:\\tl-fake\\repo';
      for (const word of EMPTY_MAGIC_SHARE_WORDS)
        assert.ok(
          tools
            .gitColonPathParts([word])
            .some(part => tools.windowsReading(root, part) === null || windowsDriveRelative(part)),
          word,
        );
    },
  );

  it(
    "Scenario: Given git's empty short magic before a share, a namespace or a device when Bash " +
      'checks it on Windows then the outside refusal answers, git does not start and nothing ' +
      'outside the folder is looked up',
    async t => {
      if (!WINDOWS) {
        t.skip('the Windows path rules apply only on Windows');
        return;
      }
      const { repo } = fixture(t);
      for (const word of EMPTY_MAGIC_SHARE_WORDS) {
        const command = `git ls-files '${word}'`;
        assert.deepEqual(
          await verdict(repo, command, { recorded: true }),
          { verdict: 'outside', outside: [] },
          command,
        );
      }
    },
  );

  it(
    "Scenario: Given a git word with git's short magic, a later colon or git log -L that names a " +
      'place inside the folder, a search or an address when Bash checks it then git starts',
    async t => {
      const { repo } = fixture(t);
      for (const command of STILL_RUN) assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given a search pattern whose part after a colon reads as a drive-relative path or ' +
      'a device name on Windows when its path parts are read then one is refused on its text by ' +
      'the Windows reading, on every system (a cost of the colon rule)',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const root = 'C:\\tl-fake\\repo';
      for (const command of WINDOWS_COSTS) {
        const words = tools.parseReadCommand(command).args.slice(1);
        assert.ok(
          tools
            .gitColonPathParts(words)
            .some(part => tools.windowsReading(root, part) === null || windowsDriveRelative(part)),
          command,
        );
      }
    },
  );

  it(
    'Scenario: Given a search pattern whose part after a colon reads as a drive-relative path or ' +
      'a device name on Windows when Bash checks it then the outside refusal answers on Windows ' +
      'and git starts on Linux and macOS (a cost of the colon rule), and the pattern attached to ' +
      '-e runs everywhere',
    async t => {
      const { repo } = fixture(t);
      for (const command of WINDOWS_COSTS)
        assert.equal(await verdict(repo, command), WINDOWS ? 'outside' : 'runs', command);
      assert.equal(await verdict(repo, "git grep -e'root:x:0:0'"), 'runs');
    },
  );

  it(
    'Scenario: Given a scratch repository, a folder outside it and a folder that does not exist ' +
      "when plain git lists git's empty short magic ::<folder>/z for each then the answers " +
      'differ, and the Bash tool refuses both before git starts',
    async t => {
      const { top, root, git } = scratchRepository(t);
      fs.mkdirSync(path.join(top, 'outside'));
      const there = `::${slashed(path.join(top, 'outside', 'z'))}`;
      const missing = `::${slashed(path.join(top, 'missing', 'z'))}`;
      // The positive control: plain git looks each folder up and says when one is missing.
      const answer = word => {
        const result = git(['ls-files', word]);
        return `${result.stdout}${result.stderr}`;
      };
      assert.match(answer(there), /outside repository/);
      assert.doesNotMatch(answer(missing), /outside repository/);
      for (const word of [there, missing])
        assert.equal(await verdict(root, `git ls-files ${word}`), 'outside', word);
    },
  );

  it(
    'Scenario: Given git words that give the same part after a colon when their path parts are ' +
      'read then the part is given once, on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      assert.deepEqual(
        tools.gitColonPathParts(['HEAD:src/a.txt', 'v1:src/a.txt', 'HEAD~1:src/a.txt']),
        ['src/a.txt'],
      );
    },
  );

  it(
    'Scenario: Given git words that hold 65 colons in all when Bash checks them then the outside ' +
      'refusal answers, and honest words inside the folder that hold 64 colons in all run',
    async t => {
      const { repo } = fixture(t);
      const words = count => Array.from({ length: count }, () => 'HEAD:src/a.txt').join(' ');
      assert.equal(await verdict(repo, `git show ${words(64)}`), 'runs');
      assert.deepEqual(await verdict(repo, `git show ${words(65)}`, { recorded: true }), {
        verdict: 'outside',
        outside: [],
      });
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon names a drive path outside the folder ' +
      'when Bash checks it then the outside refusal answers before anything outside the folder ' +
      'is looked up, on every system',
    async t => {
      const { repo } = fixture(t);
      for (const command of ['git show HEAD:Z:/x/y', "git ls-files ':!Z:/x/y'"])
        assert.deepEqual(
          await verdict(repo, command, { recorded: true }),
          { verdict: 'outside', outside: [] },
          command,
        );
    },
  );

  it(
    'Scenario: Given a git command with a part after a colon through a link in the folder to a ' +
      'folder outside it, and a later part outside the folder on its text, when Bash checks it ' +
      'then the outside refusal answers: every part is read on its text before any link is walked',
    async t => {
      const { top, repo } = fixture(t);
      fs.symlinkSync(path.join(top, 'outside'), path.join(repo, 'lnk'), 'junction');
      assert.equal(await verdict(repo, 'git show HEAD:lnk/secret.txt HEAD:/x/y'), 'outside');
      assert.equal(await verdict(repo, 'git show HEAD:lnk/secret.txt HEAD:src/a.txt'), 'escapes');
    },
  );

  it(
    'Scenario: Given a git option whose value holds more than 64 colons when Bash checks it then ' +
      'git starts: the colons of words the colon rule does not judge are not counted',
    async t => {
      const { repo } = fixture(t);
      for (const command of [
        `git log -1 --format=${'%h:'.repeat(70)}%s`,
        `git grep -e${'a:'.repeat(70)}b`,
      ])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given a git word of up to 8,000 characters that holds thousands of colons when ' +
      'Bash checks it then the outside refusal answers within a second',
    async t => {
      const { repo } = fixture(t);
      const { tools } = loadToolsWithFakeExecFile();
      for (const command of LONG_COLON_RUNS) {
        const started = process.hrtime.bigint();
        const reply = await tools.executeTool('Bash', { command }, repo);
        const seconds = Number(process.hrtime.bigint() - started) / 1e9;
        assert.equal(reply, OUTSIDE, command.slice(0, 40));
        assert.ok(seconds < 1, `${command.slice(0, 40)}: ${seconds} s`);
      }
    },
  );

  it(
    'Scenario: Given git log or git show -L with a range of a file in the folder, git grep -L or ' +
      'git blame -L when Bash checks it then the verdict is the one it had before',
    async t => {
      const { repo } = fixture(t);
      for (const [command, expected] of LINE_RANGES_IN_THE_FOLDER)
        assert.equal(await verdict(repo, command), expected, command);
    },
  );

  it(
    'Scenario: Given a git word that names a file outside the folder, existing or not, by its ' +
      'drive-absolute path, or a rooted path or another drive after a colon, when Bash checks ' +
      'it on Windows then the outside refusal answers before anything outside the folder is ' +
      'looked up',
    async t => {
      if (!WINDOWS) {
        t.skip('drive letters are read only on Windows');
        return;
      }
      const { top, repo } = fixture(t);
      for (const name of ['secret.txt', 'nothere.txt'])
        for (const command of drivePathCommands(slashed(path.join(top, 'outside', name))))
          assert.deepEqual(
            await verdict(repo, command, { recorded: true }),
            { verdict: 'outside', outside: [] },
            command,
          );
      for (const command of [
        'git log -- Z:/x/y',
        'git blame Z:/x/y',
        ...ROOTED_AND_OTHER_DRIVE_WORDS,
      ])
        assert.deepEqual(
          await verdict(repo, command, { recorded: true }),
          { verdict: 'outside', outside: [] },
          command,
        );
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon that follows a letter is a share, climbs ' +
      "above the drive's root or names another drive, or whose rooted part follows a digit, when " +
      'Bash checks it on Windows then the outside refusal answers before anything outside the ' +
      'folder is looked up',
    async t => {
      if (!WINDOWS) {
        t.skip('drive letters are read only on Windows');
        return;
      }
      const { repo } = fixture(t);
      for (const command of [...LETTER_COLON_EDGE_WORDS, 'git log -- C:/../x'])
        assert.deepEqual(
          await verdict(repo, command, { recorded: true }),
          { verdict: 'outside', outside: [] },
          command,
        );
    },
  );

  it(
    'Scenario: Given a git word that names a file in the folder, existing or not, by its ' +
      'drive-absolute path, in forward slashes or backslashes and with a lower-case drive ' +
      'letter, when Bash checks it on Windows then it runs, and nothing outside the folder is ' +
      'looked up',
    async t => {
      if (!WINDOWS) {
        t.skip('drive letters are read only on Windows');
        return;
      }
      const { repo } = fixture(t);
      for (const name of ['a.txt', 'nothere.txt'])
        for (const command of drivePathCommands(slashed(path.join(repo, 'src', name))))
          assert.deepEqual(
            await verdict(repo, command, { recorded: true }),
            { verdict: 'runs', outside: [] },
            command,
          );
    },
  );

  it(
    'Scenario: Given a git word that names a file in the folder by its drive-absolute path when ' +
      "Bash checks it on Windows with the root's final path on the root's own drive then it runs",
    async t => {
      if (!WINDOWS) {
        t.skip('drive letters are read only on Windows');
        return;
      }
      const { repo } = fixture(t);
      const ownDrive = (folder, native, ...rest) => native(folder, ...rest);
      for (const command of drivePathCommands(slashed(path.join(repo, 'src', 'a.txt')))) {
        const { result } = await withFinalPath(ownDrive, () => verdict(repo, command));
        assert.equal(result, 'runs', command);
      }
    },
  );

  it(
    'Scenario: Given a git word that names a file in the folder by its drive-absolute path when ' +
      "Bash checks it on Windows with the root's final path on another drive (a drive subst maps " +
      'to a folder elsewhere) or not to be had then the outside refusal answers, as a rooted part ' +
      'got before it was read on the drive, and the final path is asked once; a command without ' +
      'such a part does not ask it',
    async t => {
      if (!WINDOWS) {
        t.skip('drive letters are read only on Windows');
        return;
      }
      const { repo } = fixture(t);
      const other = repo[0].toUpperCase() === 'Q' ? 'R' : 'Q';
      const finals = [
        folder => `${other}${String(folder).slice(1)}`,
        () => {
          throw Object.assign(new Error('EPERM: a stand-in'), { code: 'EPERM' });
        },
      ];
      for (const final of finals) {
        for (const command of drivePathCommands(slashed(path.join(repo, 'src', 'a.txt')))) {
          const { result, asked } = await withFinalPath(final, () => verdict(repo, command));
          assert.deepEqual(
            { result, asked: asked.length },
            { result: 'outside', asked: 1 },
            command,
          );
        }
        assert.deepEqual(
          await withFinalPath(final, () => verdict(repo, 'git show HEAD:src/a.txt')),
          { result: 'runs', asked: [] },
        );
      }
    },
  );

  it(
    'Scenario: Given a git word that names a file in the folder by its drive-absolute path when ' +
      "Bash checks it on Windows then the root's final path is counted as one lookup of the " +
      "command's budget, just before it is asked",
    async t => {
      if (!WINDOWS) {
        t.skip('drive letters are read only on Windows');
        return;
      }
      const { repo } = fixture(t);
      const { tools } = loadToolsWithFakeExecFile();
      const events = [];
      const budget = tools.pathBudget();
      let used = budget.used;
      Object.defineProperty(budget, 'used', {
        get: () => used,
        set: value => {
          events.push(`count ${value - used}`);
          used = value;
        },
      });
      const ownDrive = (folder, native, ...rest) => {
        events.push('final path');
        return native(folder, ...rest);
      };
      const word = `HEAD:${slashed(path.join(repo, 'src', 'a.txt'))}`;
      await withFinalPath(ownDrive, () =>
        tools.verifyCommandPaths(repo, 'git', ['show', word], budget),
      );
      const asked = events.indexOf('final path');
      assert.deepEqual(
        [events.filter(event => event === 'final path').length, events[asked - 1]],
        [1, 'count 1'],
      );
    },
  );

  it(
    'Scenario: Given a git word whose part after a colon that follows a letter is a rooted path ' +
      'when its path parts are read for Windows then the part is the drive path the letter, the ' +
      'colon and the part spell, and any other part is read as before',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const rows = [
        [['C:/etc/x'], ['C:/etc/x']],
        [['HEAD:C:/etc/x'], ['C:/etc/x']],
        [['c:/etc/x'], ['c:/etc/x']],
        [[String.raw`HEAD:C:\etc\x`], [String.raw`C:\etc\x`]],
        [['HEAD:/x/y'], ['D:/x/y']],
        [[String.raw`HEAD:\x`], [String.raw`D:\x`]],
        [['HEAD:Z:/x/y'], ['Z:/x/y']],
        [['main:/x'], ['n:/x']],
        [[':C:/x'], ['C:/x']],
        [[':/C:/x'], ['C:/x']],
        [['v1:/x'], ['/x']],
        [[':!/x'], ['/x', 'x']],
        [[':0:/x'], ['/x', '0:/x']],
        [['::/x'], [':/x', '/x']],
        [[':(top)/x'], ['/x']],
        [['HEAD://host.invalid/share'], ['//host.invalid/share']],
        [[String.raw`HEAD:/\host.invalid\share`], [String.raw`/\host.invalid\share`]],
        [['HEAD:a:b'], ['a:b', 'b']],
        [['HEAD:src/a.txt'], ['src/a.txt']],
      ];
      for (const [words, parts] of rows)
        assert.deepEqual(tools.gitColonPathParts(words, '', true), parts, words[0]);
    },
  );

  it(
    'Scenario: Given a git word that starts with a drive letter and a colon (C:/etc/x) when its ' +
      'path parts are read then the part after the colon is the rooted path, on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      assert.deepEqual(tools.gitColonPathParts(['C:/etc/x']), ['/etc/x']);
      assert.deepEqual(tools.gitColonPathParts(['HEAD:C:/etc/x']), ['C:/etc/x', '/etc/x']);
    },
  );

  it(
    'Scenario: Given git show C:/etc/x, a name in the folder whose part after the colon is the ' +
      'absolute path /etc/x, when Bash checks it on Linux or macOS then the outside refusal ' +
      'answers before anything outside the folder is looked up',
    async t => {
      if (WINDOWS) {
        t.skip('on Windows C:/etc/x is a drive path');
        return;
      }
      const { repo } = fixture(t);
      assert.deepEqual(await verdict(repo, 'git show C:/etc/x', { recorded: true }), {
        verdict: 'outside',
        outside: [],
      });
    },
  );

  it(
    "Scenario: Given git log's or git show's -L with a value when its path parts are read then " +
      'the value, attached or the next word whatever its first character, also after -q in one ' +
      "cluster, is judged as a word; git grep's -L takes none, and other clusters are not -L, " +
      'on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const rows = [
        [['-L1,2:x/y'], 'log', ['x/y']],
        [['-L', '-1,2:/x'], 'log', ['/x']],
        [['-L', '1,2:x', 'HEAD:y'], 'show', ['x', 'y']],
        [['-L:f:/x'], 'log', ['f:/x', '/x']],
        [['-qL1,2:/x'], 'log', ['/x']],
        [['-qqL', '-1,2:/x'], 'show', ['/x']],
        [['-L', '--', '-x:/u'], 'log', ['/u']],
        [['-L'], 'log', []],
        [['-sL1,2:/x', '-pL1,2:/y', '-n1L1,2:/z'], 'log', []],
        [['-L1,2:/x'], 'blame', []],
        [['-L', '-e', 'a:b'], 'grep', ['b']],
        [['-L', '-eroot:x:0:0'], 'grep', []],
        [['-L1,2:/x'], '', []],
      ];
      for (const [words, subcommand, parts] of rows)
        assert.deepEqual(
          tools.gitColonPathParts(words, subcommand),
          parts,
          `${subcommand} ${words.join(' ')}`,
        );
    },
  );

  it(
    "Scenario: Given git log's or git show's -L whose path is outside the folder, existing or " +
      'not, when Bash checks it then the outside refusal answers before anything outside the ' +
      'folder is looked up, and git does not start',
    async t => {
      const { top, repo } = fixture(t);
      const outside = path.join(top, 'outside');
      // Windows paths in backslashes, which the cluster's tails left to run; elsewhere absolute.
      const spell = file => (WINDOWS ? file : slashed(file));
      const commands = [
        ...lineRangeCommands(spell(path.join(outside, 'secret.txt', 'z'))),
        ...lineRangeCommands(spell(path.join(outside, 'nothere', 'z'))),
        ...lineRangeCommands(spell(path.join(outside, 'secret.txt'))),
        `git log '-L-1,2:${spell(path.join(outside, 'secret.txt'))}${path.sep}..'`,
      ];
      if (WINDOWS) commands.push(String.raw`git log '-L1,2:\\host.invalid\share\x'`);
      for (const command of commands)
        assert.deepEqual(
          await verdict(repo, command, { recorded: true }),
          { verdict: 'outside', outside: [] },
          command,
        );
    },
  );

  it(
    "Scenario: Given git log's or git show's bare -L whose next word starts with '-' when its " +
      "path parts are read then that word is judged as -L's value and is still read as a word of " +
      'its own, so an -L or -qL there judges its own next word, also after an option that takes ' +
      'the next word, in both readings on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const rows = [
        [['--oneline', '--decorate-refs', '-L', '-L', '-1,2:/x'], 'log', ['/x']],
        [['--decorate-refs-exclude', '-L', '-L', '-1,2:/x'], 'log', ['/x']],
        [['--decorate-refs', '-L', '-L', '-1,2:/x'], 'show', ['/x']],
        [['--decorate-refs', '-qL', '-L', '-1,2:/x'], 'log', ['/x']],
        [['--decorate-refs', '-L', '-qL', '-1,2:/x'], 'log', ['/x']],
        [['--decorate-refs', '-L', '-L', '1,2:x'], 'log', ['x']],
        [['-L', '-L', '-L', '-1,2:/x'], 'show', ['/x']],
      ];
      for (const windows of [false, true])
        for (const [words, subcommand, parts] of rows)
          assert.deepEqual(
            tools.gitColonPathParts(words, subcommand, windows),
            parts,
            `${windows} ${subcommand} ${words.join(' ')}`,
          );
      const rooted = String.raw`-1,2:\Users\nothere\z`;
      assert.deepEqual(
        tools.gitColonPathParts(['--decorate-refs', '-L', '-L', rooted], 'log', true),
        [String.raw`\Users\nothere\z`],
      );
    },
  );

  it(
    "Scenario: Given git log's or git show's -L after an option that takes the next word, whose " +
      'path is outside the folder, existing or not, when Bash checks it then the outside refusal ' +
      'answers before anything outside the folder is looked up, and git does not start',
    async t => {
      const { top, repo } = fixture(t);
      const outside = path.join(top, 'outside');
      // On Windows in backslashes, which the cluster's tails left to run, and in forward slashes,
      // which the tails refused after looking up the folders on the way; elsewhere absolute.
      const spellings = WINDOWS ? [file => file, slashed] : [slashed];
      const commands = spellings.flatMap(spell => [
        ...swallowedLineRangeCommands(spell(path.join(outside, 'secret.txt', 'z'))),
        ...swallowedLineRangeCommands(spell(path.join(outside, 'nothere', 'z'))),
      ]);
      // A rooted part names a place on the root's drive on Windows; elsewhere it is one name.
      if (WINDOWS) commands.push(String.raw`git log --decorate-refs -L -L '-1,2:\Users\nothere\z'`);
      for (const command of commands)
        assert.deepEqual(
          await verdict(repo, command, { recorded: true }),
          { verdict: 'outside', outside: [] },
          command,
        );
    },
  );

  it(
    "Scenario: Given git log's or git show's -L after an option that takes the next word, whose " +
      'path is outside the folder in forward slashes, existing or not, when Bash checks it then ' +
      'the outside refusal answers and git does not start, and with a range of a file in the ' +
      'folder git starts, on every system',
    async t => {
      const { top, repo } = fixture(t);
      for (const name of [
        ['secret.txt', 'z'],
        ['nothere', 'z'],
      ])
        for (const command of swallowedLineRangeCommands(
          slashed(path.join(top, 'outside', ...name)),
        ))
          assert.equal(await verdict(repo, command), 'outside', command);
      for (const command of [
        'git log -L 1,2:src/a.txt',
        'git log --decorate-refs -L -L 1,2:src/a.txt',
      ])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    "Scenario: Given git words inside the folder that hold 64 colons in all and git log's -L " +
      'attached to a range in the folder when Bash checks them then the outside refusal ' +
      "answers: the colons of -L's value count",
    async t => {
      const { repo } = fixture(t);
      const words = count => Array.from({ length: count }, () => 'HEAD:src/a.txt').join(' ');
      const range = String.raw`'-L1,2:src\a.txt'`;
      assert.equal(await verdict(repo, `git log ${words(63)} ${range}`), 'runs');
      assert.equal(await verdict(repo, `git log ${words(64)} ${range}`), 'outside');
    },
  );
});
