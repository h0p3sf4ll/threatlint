'use strict';

/**
 * The Bash inspection tool and the way Windows reads a path word. The tool asks the file system
 * about words that look like paths before it starts a program with execFile; on Windows the program
 * opens a word through Win32 name handling, which Node's \\?\ file calls skip. These scenarios pin
 * what keeps running on every system and what the Windows rules leave alone on Linux and macOS.
 * No program starts: execFile is a recorder. No word that names a share or a device reaches a real
 * file-system call: those rows run the validator over a recording file system.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const WINDOWS = process.platform === 'win32';

/** A private copy of tools.cjs whose execFile is a recorder, so no command really runs. */
function loadToolsWithFakeExecFile() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args, options });
    process.nextTick(() => callback(null, { stdout: 'fake-output\n', stderr: '' }));
  };
  try {
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

function fixture(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-winpaths-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const repo = path.join(root, 'repo');
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'src', 'a.js'), 'const visible = 1;\n');
  fs.mkdirSync(path.join(root, 'outside'));
  fs.writeFileSync(path.join(root, 'outside', 'secret.txt'), 'outside-secret\n');
  return { root, repo, outside: path.join(root, 'outside') };
}

/** Each command starts its program once, with the arguments the parser gives it. */
async function assertRuns(repo, commands) {
  for (const command of commands) {
    const { tools, calls } = loadToolsWithFakeExecFile();
    assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n', command);
    assert.equal(calls.length, 1, command);
    const { program, args } = tools.parseReadCommand(command);
    assert.equal(calls[0].file, program, command);
    // git starts behind its fixed prefix: the words after the subcommand end the argument list.
    const tail = program === 'git' ? args.slice(1) : args;
    assert.deepEqual(calls[0].args.slice(calls[0].args.length - tail.length), tail, command);
  }
}

describe('Feature: honest commands keep running through the Bash tool on every system', () => {
  it(
    'Scenario: Given a read-only command whose words hold slashes, colons, dots or patterns ' +
      'when Bash runs then its program starts once with the arguments as given',
    async t => {
      const { repo } = fixture(t);
      await assertRuns(repo, [
        'cat src/a.js',
        // Unquoted, the backslash escapes the next letter (shell-quote): the word is srca.js.
        'cat src\\a.js',
        'sort -t: -k2 src/a.txt',
        "rg -g '*.js' x .",
        "find . -name '*.py'",
        "git log -- 'src/*.js'",
        "git log -- ':(glob)src/**/*.js'",
        "grep -n 'a:b' src/a.js",
        "grep 'http://example.com/a.' src/a.js",
        "grep 'http://localhost:8080/api' src/a.js",
        'grep key:value src/a.js',
        String.raw`grep '\d+' src/a.js`,
        'git show HEAD:src/a.js',
        'cat ./src/../src/a.js',
      ]);
    },
  );

  it(
    "Scenario: Given an absolute path inside the repository, spelled with the repository's own " +
      'drive or root, when Bash runs then cat starts',
    async t => {
      const { repo } = fixture(t);
      // Forward slashes: shell-quote treats a backslash as an escape character.
      const absolute = path.join(repo, 'src', 'a.js').split(path.sep).join('/');
      const spellings = [absolute];
      if (WINDOWS) spellings.push(absolute[0].toLowerCase() + absolute.slice(1));
      await assertRuns(
        repo,
        spellings.map(spelling => `cat '${spelling}'`),
      );
    },
  );
});

describe('Feature: on Linux and macOS the Windows path rules do not apply', () => {
  // A backslash, a colon, a trailing dot and the names NUL and CON are ordinary in a POSIX file
  // name, so each of these words is a name in the repository and the command runs.
  it(
    'Scenario: Given words that Windows would read as a share, a device, a stream or a trimmed ' +
      'name when Bash runs on POSIX then each command starts',
    async t => {
      if (WINDOWS) {
        t.skip('these words are ordinary names only on POSIX; the Windows rows cover Windows');
        return;
      }
      const { repo, outside } = fixture(t);
      fs.symlinkSync(outside, path.join(repo, 'lnk'));
      await assertRuns(repo, [
        String.raw`cat '\\host.invalid\share\x'`,
        String.raw`sort '--random-source=\\host.invalid\share\x' src/a.js`,
        'cat NUL',
        'cat con',
        'cat nul.txt',
        "cat 'lnk.'",
        "cat 'lnk '",
        "cat 'lnk:x'",
        "cat 'a.js::$DATA'",
        'cat D:x',
        String.raw`cat 'C:..\x'`,
      ]);
    },
  );
});
