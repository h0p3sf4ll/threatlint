'use strict';

/**
 * The Workbench's Bash tool and a word that starts with one slash or backslash. On Windows the
 * checks read such a word as a Win32 program does: rooted on a drive, the reviewed root's for the
 * containment check and the Workbench process's own for the walk that follows links (openedPath).
 * A program built on the MSYS2 runtime (Git for Windows' cat, grep, sort and the rest of its
 * usr/bin) reads a slash-leading word through its own mount table instead: /c/x is C:\x, /tmp the
 * user's temporary folder, / the Git installation (measured in tests/test_agent_tools_rooted_words.py).
 * Every corpus command goes through executeTool with the root given as text: every file-system call
 * is answered by a stand-in on the text alone, so nothing is looked up at a drive root, and execFile
 * is a recorder, so no program starts.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const WINDOWS = process.platform === 'win32';

/** A private copy of tools.cjs whose execFile is a recorder, so no command really runs. */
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
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

/**
 * Runs fn with every file-system call the tools make answered on the text alone and never made:
 * existsSync is true only for a path in `present` (compared resolved and in lower case), stat and
 * lstat find nothing, realpath gives the resolved text and readlink fails the test.
 */
async function withTextFileSystem(present, fn) {
  const names = ['existsSync', 'realpathSync', 'statSync', 'lstatSync', 'readlinkSync'];
  const originals = Object.fromEntries(names.map(name => [name, fs[name]]));
  const key = p => path.resolve(String(p)).toLowerCase();
  const missing = p => {
    throw Object.assign(new Error(`ENOENT: answered on text: ${p}`), { code: 'ENOENT' });
  };
  fs.existsSync = p => present.has(key(p));
  fs.realpathSync = p => path.resolve(String(p));
  fs.realpathSync.native = fs.realpathSync;
  fs.statSync = missing;
  fs.lstatSync = missing;
  fs.readlinkSync = p => assert.fail(`readlink ${p}`);
  try {
    return await fn();
  } finally {
    Object.assign(fs, originals);
  }
}

const VERDICTS = new Map([
  ['fake-output\n', 'runs'],
  ['Tool error: Command path is outside the repository', 'outside'],
  ['Tool error: Command path escapes through a symlink', 'escapes'],
  ['Error: command not permitted; use one read-only command without shell operators', 'denied'],
]);

// The drive of the Workbench process's own folder, and another one: the walk reads a rooted word on
// the first, so a drive root there and one elsewhere get different verdicts today.
const DRIVE = WINDOWS ? path.parse(process.cwd()).root.slice(0, 2).toUpperCase() : 'C:';
const OTHER = DRIVE === 'Q:' ? 'R:' : 'Q:';
const ROOTS = {
  ordinary: `${DRIVE}\\tl-fake\\repo`,
  drive: `${DRIVE}\\`,
  other: `${OTHER}\\`,
};

/**
 * The corpus: [command, verdict at an ordinary folder on the process's drive, at that drive's root,
 * at another drive's root]. {drive} and {other} stand for the two drive letters.
 */
const CORPUS = [
  // Defect, pinned as it is today: at the root of the process's drive a slash-leading word is read
  // as a path inside it, while an MSYS2 program opens it through its mount table (/c is drive C,
  // /tmp the user's temporary folder, / the Git installation, /dev and /proc virtual trees). At
  // another drive's root the walk reads it on the process's drive and refuses it as a link escape.
  ['cat /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['head -n 1 /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['cat /tmp/x', 'outside', 'runs', 'escapes'],
  ['cat /dev/clipboard', 'outside', 'runs', 'escapes'],
  ['cat /proc/version', 'outside', 'runs', 'escapes'],
  ['ls /', 'outside', 'runs', 'escapes'],
  ['ls /c', 'outside', 'runs', 'escapes'],
  ['ls -la /tmp', 'outside', 'runs', 'escapes'],
  ['ls /usr/bin', 'outside', 'runs', 'escapes'],
  ['cat /etc/passwd', 'outside', 'runs', 'escapes'],
  ['cat /mingw64/etc/gitconfig', 'outside', 'runs', 'escapes'],
  ['tail -n 5 /c/Users/me/notes.txt', 'outside', 'runs', 'escapes'],
  ['wc -c /dev/null', 'outside', 'runs', 'escapes'],
  ['cut -c1-5 /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['head -c 100 /usr/bin/cat', 'outside', 'runs', 'escapes'],
  ['grep -n x /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['grep -rn TODO /', 'outside', 'runs', 'escapes'],
  ['rg x /c/Windows', 'outside', 'runs', 'escapes'],
  ['file /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['stat /c', 'outside', 'runs', 'escapes'],
  ['basename /c/x', 'outside', 'runs', 'escapes'],
  ['dirname /c/x', 'outside', 'runs', 'escapes'],
  ['sort /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['uniq /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['find / -name win.ini', 'outside', 'runs', 'escapes'],
  ['find /c -maxdepth 1', 'outside', 'runs', 'escapes'],
  ['find src -newer /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['cat src/a.js /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  ['cat -- /c/Windows/win.ini', 'outside', 'runs', 'escapes'],
  // Quoted forms, a doubled slash inside the word, a lone slash and a slash-dot.
  ["cat '/c/Windows/win.ini'", 'outside', 'runs', 'escapes'],
  ['cat "/c/Windows/win.ini"', 'outside', 'runs', 'escapes'],
  ['cat /c//Windows/win.ini', 'outside', 'runs', 'escapes'],
  ["cat '/'", 'outside', 'runs', 'escapes'],
  ['cat /.', 'outside', 'runs', 'escapes'],
  // A slash first and backslashes after it: an MSYS2 program reads /c\Windows as /c/Windows.
  [String.raw`cat '/c\Windows\win.ini'`, 'outside', 'runs', 'escapes'],
  // A backslash first: read as a path when it holds a slash or names something that exists.
  [String.raw`cat '\c/Windows/win.ini'`, 'outside', 'runs', 'escapes'],
  [String.raw`cat '\Windows\win.ini'`, 'outside', 'runs', 'escapes'],
  [String.raw`ls '\'`, 'outside', 'runs', 'escapes'],
  // The rooted spelling of a path inside the ordinary folder (on its drive).
  ['cat /tl-fake/repo/src/a.js', 'runs', 'runs', 'escapes'],
  ['head -n 1 /tl-fake/repo/src/a.js', 'runs', 'runs', 'escapes'],
  [String.raw`cat '\tl-fake\repo\src\a.js'`, 'runs', 'runs', 'escapes'],
  // Values: separate and attached ones are judged as paths when they hold a slash, search patterns
  // and globs included.
  ["grep -rn '/api/v1' src", 'outside', 'runs', 'escapes'],
  ['grep -e /api src', 'outside', 'runs', 'escapes'],
  ['grep -e/api src', 'outside', 'runs', 'escapes'],
  ['grep --regexp=/api src', 'outside', 'runs', 'escapes'],
  ['grep -- /api src', 'outside', 'runs', 'escapes'],
  ["rg -g '/x' x .", 'outside', 'runs', 'escapes'],
  ['rg --glob=/x x .', 'outside', 'runs', 'escapes'],
  ['sort --random-source=/c/Windows/win.ini src/a.js', 'outside', 'runs', 'escapes'],
  ['cut -d/ -f2 src/a.js', 'outside', 'runs', 'escapes'],
  ['cut -d / -f2 src/a.js', 'outside', 'runs', 'escapes'],
  ["find . -path '/x'", 'outside', 'runs', 'escapes'],
  // Words that are not paths, or name no rooted place.
  [String.raw`cat '\c\Windows\win.ini'`, 'runs', 'runs', 'runs'],
  [String.raw`grep '\d+' src/a.js`, 'runs', 'runs', 'runs'],
  [String.raw`grep '\bfoo' src`, 'runs', 'runs', 'runs'],
  ["find . -name '*.py'", 'runs', 'runs', 'runs'],
  ['cat src/a.js', 'runs', 'runs', 'runs'],
  ['cat ./src/a.js', 'runs', 'runs', 'runs'],
  ['cat {other}/Windows/win.ini', 'outside', 'outside', 'runs'],
  ['cat {drive}/src/a.js', 'outside', 'runs', 'outside'],
  ['cat //host.invalid/share/x', 'outside', 'outside', 'outside'],
  [String.raw`cat '\\host.invalid\share\x'`, 'outside', 'outside', 'outside'],
  // git reads a rooted word the Win32 way, as the containment check does (the measurement).
  ['git log -- /src/a.js', 'outside', 'runs', 'escapes'],
  ['git show HEAD:/x', 'runs', 'runs', 'runs'],
  ['git ls-files /c/x', 'outside', 'runs', 'escapes'],
  ['git status /', 'outside', 'runs', 'escapes'],
  ['git diff -- /tl-fake/repo/src/a.js', 'runs', 'runs', 'escapes'],
  ['git blame /src/a.js', 'outside', 'runs', 'escapes'],
  ['git rev-parse --show-toplevel', 'runs', 'runs', 'runs'],
  ['git ls-tree HEAD /x', 'outside', 'runs', 'escapes'],
  ['git describe', 'runs', 'runs', 'runs'],
  ['git shortlog -- /x', 'outside', 'runs', 'escapes'],
  ['git grep -n /api', 'outside', 'runs', 'escapes'],
  ['git rev-list HEAD -- /x', 'outside', 'runs', 'escapes'],
  ['git check-ignore /x', 'outside', 'runs', 'escapes'],
];

// Words whose Win32 reading the stand-in answers as present: a backslash-leading word without a
// slash is taken as a path only when it names something that exists.
const PRESENT = {
  [String.raw`cat '\Windows\win.ini'`]: [String.raw`\Windows\win.ini`],
  [String.raw`ls '\'`]: ['\\'],
  [String.raw`cat '\tl-fake\repo\src\a.js'`]: [String.raw`\tl-fake\repo\src\a.js`],
};

const spelled = command => command.replace('{drive}', DRIVE).replace('{other}', OTHER);

async function verdict(root, command) {
  const { tools, calls } = loadToolsWithFakeExecFile();
  const present = new Set(
    (PRESENT[command] || []).map(word =>
      path.resolve(tools.windowsReading(root, word).form).toLowerCase(),
    ),
  );
  const result = await withTextFileSystem(present, () =>
    tools.executeTool('Bash', { command: spelled(command) }, root),
  );
  assert.ok(VERDICTS.has(result), `${command}: ${result}`);
  assert.equal(calls.length, VERDICTS.get(result) === 'runs' ? 1 : 0, command);
  return VERDICTS.get(result);
}

describe('Feature: on Windows the Bash tool reads a rooted word at any reviewed root', () => {
  it('Scenario: Given the corpus when it is counted then it holds sixty commands and every program the parser allows', () => {
    const { tools } = loadToolsWithFakeExecFile();
    assert.ok(CORPUS.length >= 60);
    assert.equal(new Set(CORPUS.map(([command]) => command)).size, CORPUS.length);
    const programs = new Set(
      CORPUS.map(([command]) => tools.parseReadCommand(spelled(command))?.program),
    );
    for (const program of [
      'find',
      'grep',
      'rg',
      'cat',
      'head',
      'tail',
      'wc',
      'ls',
      'file',
      'stat',
      'basename',
      'dirname',
      'sort',
      'uniq',
      'cut',
      'git',
    ])
      assert.ok(programs.has(program), program);
  });

  it(
    'Scenario: Given each corpus command when Bash checks it at an ordinary folder, at the root ' +
      "of the process's drive and at another drive's root, each given as text, then the verdicts " +
      'are as recorded',
    async t => {
      if (!WINDOWS) {
        t.skip('the Windows path rules apply only on Windows');
        return;
      }
      for (const [command, ordinary, drive, other] of CORPUS) {
        assert.deepEqual(
          [
            await verdict(ROOTS.ordinary, command),
            await verdict(ROOTS.drive, command),
            await verdict(ROOTS.other, command),
          ],
          [ordinary, drive, other],
          command,
        );
      }
    },
  );

  it(
    'Scenario: Given a rooted word and a share root given as text when the deciding functions ' +
      'read it then the word lands inside the share',
    t => {
      if (!WINDOWS) {
        t.skip('inside() compares Windows paths only on Windows');
        return;
      }
      // verifyCommandPaths takes the root only through calls that look up the file system, so the
      // share root is given to the two functions that decide on text: windowsReading and inside.
      const { tools } = loadToolsWithFakeExecFile();
      // A share's root as realpath writes it and as git rev-parse --show-toplevel prints it.
      for (const root of ['\\\\host.invalid\\share\\', '//host.invalid/share/']) {
        for (const word of [
          '/c/Windows/win.ini',
          '/tmp/x',
          '/dev/clipboard',
          '/proc/version',
          '/usr/bin',
          '/c',
          '/c//Windows/win.ini',
          String.raw`/c\Windows\win.ini`,
          String.raw`\c/Windows/win.ini`,
        ]) {
          const { form } = tools.windowsReading(root, word);
          // Defect, pinned as it is today: on a share root the word is read as a path inside it.
          assert.ok(tools.inside(path.resolve(root), path.resolve(root, form)), `${root} ${word}`);
        }
      }
    },
  );
});
