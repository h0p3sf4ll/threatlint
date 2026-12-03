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
const {
  readWindowsArgument,
  readWindowsCommandLine,
  startedArguments,
} = require('./helpers/windows-command-line.cjs');

const WINDOWS = process.platform === 'win32';
const NOT_PERMITTED =
  'Error: command not permitted; use one read-only command without shell operators';

/** Runs action with process.platform reading as `platform`, then restores it. */
function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

/** A private copy of tools.cjs whose execFile is a recorder, so no command really runs. */
function loadToolsWithFakeExecFile() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args: startedArguments(args, options), raw: args, options });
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
        // A reserved device name that is not the last name opens nothing special.
        "grep 'http://con.example.com/x' src/a.js",
        "grep 'https://example.com/aux/x' src/a.js",
        'cat src/con/x',
        // A file named by a value attached to an option.
        "sort '--random-source=src/a.js' src/a.js",
        // Listings and searches that never look at what a link points at.
        'ls -l src',
        'ls -p src',
        'find . -type l',
        "find . -printf '%p %y'",
        'rg x .',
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
  const originals = {
    existsSync: fs.existsSync,
    realpathSync: fs.realpathSync,
    statSync: fs.statSync,
    lstatSync: fs.lstatSync,
  };
  const recorder =
    name =>
    (p, ...rest) => {
      calls.push(String(p));
      if (within(p)) return originals[name](p, ...rest);
      if (name === 'existsSync') return false;
      throw Object.assign(new Error(`ENOENT: recorded and not made: ${p}`), { code: 'ENOENT' });
    };
  for (const name of Object.keys(originals)) fs[name] = recorder(name);
  fs.realpathSync.native = recorder('realpathSync');
  try {
    return { result: await fn(), calls };
  } finally {
    Object.assign(fs, originals);
  }
}

describe('Feature: a started program reads each argument as the checks read it', () => {
  // An MSYS2 or Cygwin build (Git for Windows' cat, grep, head, sort) reads its own command line:
  // in a word left without quotes it strips single quotes ('..'/x reads ../x), expands braces,
  // wildcards and a leading ~ (~/.ssh/id_rsa reads the home folder), and reads more arguments from
  // the file that a word starting with @ names. Inside double quotes it reads each character.
  const REWRITTEN = [
    `cat "'..'/x"`,
    `cat "src/'..'/'..'/x"`,
    `cat "'//host.invalid/share/x'"`,
    "cat '{..,q}/../x'",
    "head -n 5 '{..,q}/{..,q}/../../x'",
    "cat '~/.ssh/id_rsa'",
    "cat '@//host.invalid/share/x'",
    "cat '@src/a.js'",
    "cat 'src/*.js'",
    // Quotes, backslashes, spaces and an empty word read back exactly.
    String.raw`grep '"name": "a\\b"' src/a.js`,
    String.raw`grep 'a\"b' src/a.js`,
    String.raw`grep 'trailing\' src/a.js`,
    String.raw`grep -e '' -e 'src\a.js' src/a.js`,
  ];

  it(
    'Scenario: Given words an MSYS2 program would rewrite when Bash runs on Windows then every ' +
      'argument reaches the program in double quotes on a verbatim command line',
    async t => {
      if (!WINDOWS) {
        t.skip('only a Windows program reads its own command line; the POSIX row is below');
        return;
      }
      const { repo } = fixture(t);
      for (const command of REWRITTEN) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        const { result } = await withRecordedFileSystem(repo, () =>
          tools.executeTool('Bash', { command }, repo),
        );
        assert.equal(result, 'fake-output\n', command);
        const [call] = calls;
        assert.equal(call.options.windowsVerbatimArguments, true, command);
        assert.ok(
          call.raw.every(arg => arg.startsWith('"') && arg.endsWith('"')),
          command,
        );
        assert.deepEqual(call.raw.map(readWindowsArgument), tools.parseReadCommand(command).args);
        // libuv joins the words with spaces; the program reads the same words from that line.
        assert.deepEqual(
          readWindowsCommandLine(call.raw.join(' ')),
          tools.parseReadCommand(command).args,
        );
      }
    },
  );

  it(
    'Scenario: Given a Windows command line when it is read by the C runtime rules then quotes ' +
      'group, \\" is a quote and backslashes are literal elsewhere, on every system',
    () => {
      assert.deepEqual(readWindowsCommandLine(String.raw`"a b" "" "\"x\"" "t\\" s\a "q""r"`), [
        'a b',
        '',
        '"x"',
        't\\',
        String.raw`s\a`,
        'q"r',
      ]);
      assert.deepEqual(readWindowsCommandLine('plain "two words"\ttab'), [
        'plain',
        'two words',
        'tab',
      ]);
    },
  );

  it(
    'Scenario: Given a Grep pattern an MSYS2 program would rewrite when the Grep tool runs on ' +
      'Windows then git receives every argument in double quotes on a verbatim command line',
    async t => {
      if (!WINDOWS) {
        t.skip('only a Windows program reads its own command line; the POSIX row is below');
        return;
      }
      const { repo } = fixture(t);
      const { tools, calls } = loadToolsWithFakeExecFile();
      await tools.executeTool('Grep', { pattern: "{..,q}'*'", path: 'src' }, repo);
      const [call] = calls;
      assert.equal(call.file, 'git');
      assert.equal(call.options.windowsVerbatimArguments, true);
      assert.ok(call.raw.every(arg => arg.startsWith('"') && arg.endsWith('"')));
      assert.deepEqual(call.args.slice(-4), ['-e', "{..,q}'*'", '--', 'src/a.js']);
    },
  );

  it(
    'Scenario: Given the same words when Bash runs on Linux or macOS then the arguments are ' +
      'passed as they are, with no Windows command-line option',
    async t => {
      if (WINDOWS) {
        t.skip('POSIX programs receive an argument vector; the Windows rows are above');
        return;
      }
      const { repo } = fixture(t);
      for (const command of REWRITTEN) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n');
        assert.equal(calls[0].options.windowsVerbatimArguments, undefined, command);
        assert.deepEqual(calls[0].raw, tools.parseReadCommand(command).args, command);
      }
    },
  );
});

const OUTSIDE_REPOSITORY = 'Tool error: Command path is outside the repository';
// The pure reading takes the root as text only; this made-up root is never looked up.
const ROOT = String.raw`C:\tl-fake\repo`;
const SHARE_NAMESPACE_DEVICE = [
  String.raw`\\host.invalid\share\x`,
  '//host.invalid/share/x',
  String.raw`\/host.invalid/share/x`,
  String.raw`/\host.invalid\share\x`,
  String.raw`\\?\C:\x`,
  String.raw`\\?\UNC\host.invalid\share\x`,
  String.raw`\\.\pipe\x`,
  String.raw`\\.\C:\x`,
  String.raw`\??\C:\x`,
  '/??/C:/x',
  '//?/C:/x',
  '//./pipe/x',
  'NUL',
  'nul',
  'CON',
  'PRN',
  'AUX',
  'COM1',
  'COM0',
  'LPT9',
  `COM${String.fromCharCode(0xb9)}`,
  'CONIN$',
  'CONOUT$',
  'nul.txt',
  'NUL.tar.gz',
  'NUL:',
  'nul ',
  'nul.',
  String.raw`src\NUL`,
  'src/nul.txt',
  'C:NUL',
  // The last name the word leaves once '.' and '..' are applied.
  String.raw`NUL\.`,
  'x/NUL/.',
  'x/../con',
];

describe('Feature: on Windows a share, namespace or device word is refused on its text', () => {
  it(
    'Scenario: Given a word that names a share, a namespace or a device when it is read for ' +
      'Windows then it is refused on its text, on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      for (const word of SHARE_NAMESPACE_DEVICE) {
        assert.equal(tools.windowsReading(ROOT, word), null, word);
      }
    },
  );

  it(
    'Scenario: Given a word that names an ordinary file or folder when it is read for Windows ' +
      'then it is not refused',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      for (const word of [
        'src/a.js',
        String.raw`src\a.js`,
        String.raw`C:\Windows\win.ini`,
        String.raw`\Windows\win.ini`,
        'D:x',
        'a:b',
        'console.log',
        'CLOCK$',
        'con-fig',
        'http://example.com/a.',
        'lnk.',
        // Win32 opens a device name only as the last name of a path.
        'src/con/x',
        'con/x',
        String.raw`src\aux\x`,
        'lpt1.txt/x',
        'x/nul/..',
        'http://con.example.com/x',
        'https://example.com/aux/x',
      ]) {
        assert.notEqual(tools.windowsReading(ROOT, word), null, word);
      }
    },
  );

  it(
    'Scenario: Given a share, namespace or device word, alone or as a value attached to an ' +
      'option, when Bash runs on Windows then it is refused and no file-system call names it',
    async t => {
      if (!WINDOWS) {
        t.skip(
          'Windows reads these words as shares and devices; the text rows above run everywhere',
        );
        return;
      }
      const { repo } = fixture(t);
      for (const word of SHARE_NAMESPACE_DEVICE) {
        for (const command of [`cat '${word}'`, `sort '--random-source=${word}' src/a.js`]) {
          const { tools, calls } = loadToolsWithFakeExecFile();
          const { result, calls: touched } = await withRecordedFileSystem(repo, () =>
            tools.executeTool('Bash', { command }, repo),
          );
          assert.equal(result, OUTSIDE_REPOSITORY, command);
          assert.equal(calls.length, 0, command);
          // The only call is executeTool's own realpath of the repository root.
          assert.deepEqual(
            touched.filter(p => path.resolve(p) !== repo),
            [],
            command,
          );
        }
      }
    },
  );

  it(
    'Scenario: Given an ordinary path before a share word when Bash runs on Windows then the ' +
      'command is refused before any file-system call, the ordinary path included',
    async t => {
      if (!WINDOWS) {
        t.skip('Windows reads the word as a share; the text rows above run everywhere');
        return;
      }
      const { repo } = fixture(t);
      const { tools, calls } = loadToolsWithFakeExecFile();
      const command = String.raw`cat src/a.js '\\host.invalid\share\x'`;
      const { result, calls: touched } = await withRecordedFileSystem(repo, () =>
        tools.executeTool('Bash', { command }, repo),
      );
      assert.equal(result, OUTSIDE_REPOSITORY);
      assert.equal(calls.length, 0);
      assert.deepEqual(touched, [repo]);
    },
  );
});

const WORD_TABLE = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '..', '..', 'tests', 'fixtures', 'windows-path-words.json'),
    'utf8',
  ),
);
const ESCAPES = 'Tool error: Command path escapes through a symlink';

/** The fixture with repo/lnk, a junction to the outside folder, or null where none can be made. */
function junctionFixture(t) {
  const made = fixture(t);
  try {
    fs.symlinkSync(made.outside, path.join(made.repo, 'lnk'), 'junction');
  } catch {
    return null;
  }
  return made;
}

describe('Feature: on Windows a word is checked in the form a Win32 program opens', () => {
  it(
    'Scenario: Given every row of the shared word table when it is read for Windows then the ' +
      'form and the walk are as recorded, on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      assert.ok(WORD_TABLE.rows.length > 100);
      for (const row of WORD_TABLE.rows) {
        const expected = row.refused ? null : { form: row.form, walk: row.walk };
        assert.deepEqual(tools.windowsReading(WORD_TABLE.root, row.word), expected, row.word);
      }
    },
  );

  it(
    'Scenario: Given a drive-relative word when it is read for Windows then it is read from the ' +
      "root on the root's drive and from that drive's own root on another",
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const read = (root, word) => tools.windowsReading(root, word).form;
      assert.equal(read(String.raw`D:\work\repo`, 'D:x'), String.raw`D:\work\repo\x`);
      assert.equal(read(String.raw`D:\work\repo`, 'c:x'), String.raw`c:\x`);
      assert.equal(read(String.raw`D:\work\repo`, String.raw`d:..\x`), String.raw`D:\work\x`);
      assert.equal(
        read(String.raw`\\server.invalid\share\repo`, 'C:x'),
        String.raw`C:\x`,
        'a repository on a share has no drive letter of its own',
      );
      assert.equal(
        read(String.raw`\\server.invalid\share\repo`, String.raw`\x`),
        String.raw`\\server.invalid\share\x`,
      );
    },
  );

  it(
    'Scenario: Given a junction out spelled with trailing dots or spaces, or with a stream, when ' +
      'Bash runs on Windows then it is refused before any process starts',
    async t => {
      if (!WINDOWS) {
        t.skip('junctions exist only on Windows; the table rows above run everywhere');
        return;
      }
      const made = junctionFixture(t);
      if (!made) {
        t.skip('a junction cannot be created on this host');
        return;
      }
      for (const command of [
        'sort lnk.',
        'sort lnk..',
        "cat 'lnk '",
        "cat 'lnk. '",
        "cat 'lnk. .'",
        'rg x lnk./secret.txt',
        String.raw`cat 'lnk.\secret.txt'`,
        "sort '--random-source=lnk.' src/a.js",
        "cat 'lnk:x'",
        "cat 'lnk::$DATA'",
        "cat 'lnk::$INDEX_ALLOCATION/secret.txt'",
        "cat 'lnk. /.'",
      ]) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(await tools.executeTool('Bash', { command }, made.repo), ESCAPES, command);
        assert.equal(calls.length, 0, command);
      }
    },
  );

  it(
    'Scenario: Given words that Win32 does not trim, or that name nothing through the junction, ' +
      'when Bash runs on Windows then the program starts',
    async t => {
      if (!WINDOWS) {
        t.skip('junctions exist only on Windows; the honest rows above run everywhere');
        return;
      }
      const made = junctionFixture(t);
      if (!made) {
        t.skip('a junction cannot be created on this host');
        return;
      }
      // Win32 keeps two trailing dots or a trailing space on a part that is not the last, so the
      // program looks for a name that is not there, as the check does.
      await assertRuns(made.repo, [
        'cat lnk../secret.txt',
        "cat 'lnk /secret.txt'",
        'cat src/a.js.',
        "cat 'src/a.js '",
        "grep 'http://example.com/a.' src/a.js",
        'git show HEAD:src/a.js',
      ]);
    },
  );
});

describe('Feature: on Windows Read, Grep and evidence checks refuse a share path before any file-system call', () => {
  const SHARES = [
    String.raw`\\host.invalid\share\x`,
    '//host.invalid/share/x',
    String.raw`\\?\UNC\host.invalid\share\x`,
    String.raw`\\.\pipe\x`,
    // A device path inside the root is refused on its text too (agent_tools.py does the same).
    'NUL',
    String.raw`src\con`,
    'COM1.txt',
    'src/nul.txt',
  ];

  it(
    'Scenario: Given a share path given to Read, to Grep or as evidence when the Workbench ' +
      'checks it on Windows then it gets the usual refusal and no file-system call names it',
    async t => {
      if (!WINDOWS) {
        t.skip('Windows reads these paths as shares; the text rows above run everywhere');
        return;
      }
      const { repo } = fixture(t);
      const { tools } = loadToolsWithFakeExecFile();
      const { verifyEvidence } = require('../lib/review-evidence.cjs');
      for (const share of SHARES) {
        const { result, calls } = await withRecordedFileSystem(repo, async () => [
          await tools.executeTool('Read', { file_path: share }, repo),
          await tools.executeTool('Grep', { pattern: 'x', path: share }, repo),
          verifyEvidence([{ path: share, line: 1, quote: 'x' }], repo)[0].verified,
          tools.safeResolvePath(repo, share),
        ]);
        assert.deepEqual(
          result,
          [
            'Error: file not found or access outside the repository denied',
            'Error: search path is outside the repository',
            false,
            null,
          ],
          share,
        );
        assert.deepEqual(
          calls.filter(p => path.resolve(p) !== repo),
          [],
          share,
        );
      }
    },
  );

  it(
    'Scenario: Given a repository kept on a share when a path inside it is resolved then it ' +
      'is not refused for naming that share',
    t => {
      if (!WINDOWS) {
        t.skip('a share path exists only on Windows');
        return;
      }
      const { tools } = loadToolsWithFakeExecFile();
      const original = fs.realpathSync;
      const seen = [];
      fs.realpathSync = p => {
        seen.push(String(p));
        return String(p);
      };
      try {
        const root = String.raw`\\server.invalid\share\repo`;
        assert.equal(
          tools.safeResolvePath(root, String.raw`\\server.invalid\share\repo\src\a.js`),
          String.raw`\\server.invalid\share\repo\src\a.js`,
        );
        assert.equal(tools.safeResolvePath(root, 'src/a.js'), path.resolve(root, 'src/a.js'));
        // The rest of a share path inside the root still may not name a device.
        assert.equal(
          tools.safeResolvePath(root, String.raw`\\server.invalid\share\repo\src\NUL`),
          null,
        );
      } finally {
        fs.realpathSync = original;
      }
      // The made-up share is answered by the stub above: nothing is looked up.
      assert.ok(
        seen.every(p => p.toLowerCase().startsWith(String.raw`\\server.invalid\share\repo`)),
      );
    },
  );
});

/**
 * Runs fn as if repo/<name> (lnk unless named) were a link a cloned repository planted, pointing at
 * `target`: lstat says it is a link, readlink answers the target and a listing of repo shows it,
 * while nothing is created. Any other call that names the link, a stream of it or a path through
 * it (existsSync, realpath, stat) would follow the link to the share, so it is recorded in
 * `followed` and answered "missing" without being made. Other calls on the repository reach the
 * real file system.
 */
async function withPlantedShareLink(repo, target, fn, name = 'lnk') {
  const link = path.join(repo, name);
  const through = p => {
    const full = path.resolve(String(p)).toLowerCase();
    return (
      full === link.toLowerCase() ||
      full.startsWith(link.toLowerCase() + path.sep) ||
      full.startsWith(link.toLowerCase() + ':')
    );
  };
  const followed = [];
  const originals = {
    existsSync: fs.existsSync,
    realpathSync: fs.realpathSync,
    statSync: fs.statSync,
    lstatSync: fs.lstatSync,
    readlinkSync: fs.readlinkSync,
    readdirSync: fs.readdirSync,
  };
  const missing = p =>
    Object.assign(new Error(`ENOENT: followed and not made: ${p}`), { code: 'ENOENT' });
  const following =
    name =>
    (p, ...rest) => {
      if (!through(p)) return originals[name](p, ...rest);
      followed.push(`${name} ${p}`);
      if (name === 'existsSync') return false;
      throw missing(p);
    };
  for (const name of ['existsSync', 'realpathSync', 'statSync']) fs[name] = following(name);
  fs.realpathSync.native = following('realpathSync');
  const isLink = p => path.resolve(String(p)).toLowerCase() === link.toLowerCase();
  fs.lstatSync = (p, ...rest) => {
    if (isLink(p)) return { isSymbolicLink: () => true, isDirectory: () => false };
    return following('lstatSync')(p, ...rest);
  };
  fs.readlinkSync = (p, ...rest) => (isLink(p) ? target : following('readlinkSync')(p, ...rest));
  fs.readdirSync = (p, ...rest) => {
    const entries = originals.readdirSync(p, ...rest);
    if (path.resolve(String(p)).toLowerCase() !== repo.toLowerCase() || !rest[0]?.withFileTypes)
      return entries;
    const entry = { name, isSymbolicLink: () => true, isDirectory: () => false };
    return [...entries, Object.assign(entry, { isFile: () => false })];
  };
  const statPromise = fs.promises.stat;
  fs.promises.stat = async (p, ...rest) => {
    if (!through(p)) return statPromise(p, ...rest);
    followed.push(`promises.stat ${p}`);
    throw missing(p);
  };
  try {
    return { result: await fn(), followed };
  } finally {
    Object.assign(fs, originals);
    fs.promises.stat = statPromise;
  }
}

describe('Feature: on Windows a link that leads to a share is refused before anything follows it', () => {
  const TARGETS = [
    String.raw`\\host.invalid\share`,
    String.raw`\\?\UNC\host.invalid\share`,
    '//host.invalid/share',
    String.raw`\\.\pipe\x`,
  ];

  it(
    'Scenario: Given a planted link to a share when Bash names it, through it or as a value on ' +
      'Windows then the command is refused and nothing follows the link',
    async t => {
      if (!WINDOWS) {
        t.skip('Windows follows a link to a share over SMB; POSIX has no such target');
        return;
      }
      const { repo } = fixture(t);
      for (const target of TARGETS) {
        for (const command of [
          'cat lnk',
          'sort lnk',
          'cat lnk/x',
          "cat 'lnk/../src/a.js'",
          'wc src/a.js lnk',
          "sort '--random-source=lnk' src/a.js",
          'grep -r x lnk',
        ]) {
          const { tools, calls } = loadToolsWithFakeExecFile();
          const { result, followed } = await withPlantedShareLink(repo, target, () =>
            tools.executeTool('Bash', { command }, repo),
          );
          assert.equal(result, ESCAPES, `${target} ${command}`);
          assert.equal(calls.length, 0, `${target} ${command}`);
          assert.deepEqual(followed, [], `${target} ${command}`);
        }
      }
    },
  );

  it(
    'Scenario: Given a planted link to a share when Read, Grep or an evidence item names it on ' +
      'Windows then each gets its usual refusal and nothing follows the link',
    async t => {
      if (!WINDOWS) {
        t.skip('Windows follows a link to a share over SMB; POSIX has no such target');
        return;
      }
      const { repo } = fixture(t);
      const { tools } = loadToolsWithFakeExecFile();
      const { verifyEvidence } = require('../lib/review-evidence.cjs');
      for (const target of TARGETS) {
        // A stream of the link ('lnk:x') is a stream of what it points at: Win32 follows lnk.
        for (const name of ['lnk', 'lnk/x', String.raw`lnk\x`, 'lnk:x', 'lnk::$DATA', 'lnk:x/y']) {
          const { result, followed } = await withPlantedShareLink(repo, target, async () => [
            await tools.executeTool('Read', { file_path: name }, repo),
            await tools.executeTool('Grep', { pattern: 'x', path: name }, repo),
            verifyEvidence([{ path: name, line: 1, quote: 'x' }], repo)[0].verified,
            tools.safeResolvePath(repo, name),
          ]);
          assert.deepEqual(
            result,
            [
              'Error: file not found or access outside the repository denied',
              'Error: search path is outside the repository',
              false,
              null,
            ],
            `${target} ${name}`,
          );
          assert.deepEqual(followed, [], `${target} ${name}`);
        }
      }
    },
  );

  it(
    'Scenario: Given a path written inside the repository, relative or absolute, when Bash ' +
      'checks it on Windows then the link walk looks at nothing above the root',
    async t => {
      if (!WINDOWS) {
        t.skip('the link walk runs only on Windows');
        return;
      }
      const { repo } = fixture(t);
      const absolute = path.join(repo, 'src', 'a.js').split(path.sep).join('/');
      for (const command of ['cat src/a.js', `cat '${absolute}'`, 'sort -t: -k2 src/a.js']) {
        const { tools } = loadToolsWithFakeExecFile();
        const looked = [];
        const lstat = fs.lstatSync;
        fs.lstatSync = (p, ...rest) => {
          looked.push(path.resolve(String(p)));
          return lstat(p, ...rest);
        };
        try {
          assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n');
        } finally {
          fs.lstatSync = lstat;
        }
        assert.ok(looked.length > 0, command);
        assert.deepEqual(
          looked.filter(p => !tools.inside(repo, p) || p === repo),
          [],
          command,
        );
      }
    },
  );

  it(
    'Scenario: Given a junction inside the repository to a folder inside it when Bash reads ' +
      'through it on Windows then the program starts',
    async t => {
      if (!WINDOWS) {
        t.skip('junctions exist only on Windows; POSIX links are covered by tools.test.cjs');
        return;
      }
      const made = fixture(t);
      try {
        fs.symlinkSync(path.join(made.repo, 'src'), path.join(made.repo, 'alias'), 'junction');
      } catch {
        t.skip('a junction cannot be created on this host');
        return;
      }
      await assertRuns(made.repo, ['cat alias/a.js', 'sort alias', "cat 'alias/../src/a.js'"]);
    },
  );

  // ls with a type indicator or colours stats what each link it lists points at, and find's
  // -xtype, %Y and access tests (-readable, -writable) follow each link it finds: no word names
  // the link, so the walk above never sees it. (-executable is refused on every system.)
  const LINK_TARGET_COMMANDS = [
    'ls -lF .',
    'ls -F',
    'ls -laF src',
    'ls --classify',
    'ls -l --file-type',
    'ls --fi',
    'ls --indicator-style=classify',
    'ls --color=always',
    'ls --colour',
    'find . -xtype l',
    "find . -printf '%Y %p'",
    "find . -printf '%-3Y'",
    'find . -readable',
    'find . -writable',
  ];

  it(
    'Scenario: Given a listing option that looks at what each link points at when parsed for ' +
      'Windows then it is refused, and on Linux and macOS it is not, on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      for (const command of LINK_TARGET_COMMANDS) {
        assert.equal(
          onPlatform('win32', () => tools.parseReadCommand(command)),
          null,
          command,
        );
        assert.notEqual(
          onPlatform('linux', () => tools.parseReadCommand(command)),
          null,
          command,
        );
      }
    },
  );

  it(
    'Scenario: Given a planted link to a share when ls or find would look at what it points at ' +
      'on Windows then the command is refused and no program starts',
    async t => {
      if (!WINDOWS) {
        t.skip('Windows follows a link to a share over SMB; POSIX has no such target');
        return;
      }
      const { repo } = fixture(t);
      for (const command of LINK_TARGET_COMMANDS) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        const { result, followed } = await withPlantedShareLink(
          repo,
          String.raw`\\host.invalid\share`,
          () => tools.executeTool('Bash', { command }, repo),
        );
        assert.equal(result, NOT_PERMITTED, command);
        assert.equal(calls.length, 0, command);
        assert.deepEqual(followed, [], command);
      }
    },
  );

  it(
    'Scenario: Given a planted ignore-file link to a share when rg searches on Windows then the ' +
      'command is refused and no program starts',
    async t => {
      if (!WINDOWS) {
        t.skip('Windows follows a link to a share over SMB; POSIX has no such target');
        return;
      }
      // rg opens the .gitignore, .ignore and .rgignore of each folder it walks, and of the
      // folders above a searched path, with an ordinary open that follows a link.
      const { repo } = fixture(t);
      for (const name of ['.gitignore', '.ignore', '.rgignore', '.GitIgnore']) {
        for (const command of ['rg x .', 'rg x', 'rg x src', 'rg --files']) {
          const { tools, calls } = loadToolsWithFakeExecFile();
          const { result, followed } = await withPlantedShareLink(
            repo,
            String.raw`\\host.invalid\share`,
            () => tools.executeTool('Bash', { command }, repo),
            name,
          );
          assert.equal(result, ESCAPES, `${name} ${command}`);
          assert.equal(calls.length, 0, `${name} ${command}`);
          assert.deepEqual(followed, [], `${name} ${command}`);
        }
      }
      // A link by another name is not opened by rg, which does not follow links: rg runs.
      const { tools, calls } = loadToolsWithFakeExecFile();
      const { result } = await withPlantedShareLink(repo, String.raw`\\host.invalid\share`, () =>
        tools.executeTool('Bash', { command: 'rg x .' }, repo),
      );
      assert.equal(result, 'fake-output\n');
      assert.equal(calls.length, 1);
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
