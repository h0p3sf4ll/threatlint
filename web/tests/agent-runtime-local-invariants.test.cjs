'use strict';

const { describe, it } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startedArguments } = require('./helpers/windows-command-line.cjs');
const claudeCode = require('../lib/claude-code.cjs');
const codex = require('../lib/codex.cjs');

const OS_NULL = process.platform === 'win32' ? 'NUL' : '/dev/null';
// On Windows every environment written for a child keeps the variable that stops a program
// being started from its working folder (lib/program-search.cjs).
const PROGRAM_SEARCH = process.platform === 'win32' ? ['NoDefaultCurrentDirectoryInExePath'] : [];
// The two network variables every git the tools start gets, and the two configuration pairs left of
// the interim table of settings given through GIT_CONFIG_COUNT (no ignore or attributes file of the
// user's own).
const GIT_BUILDER_NAMES = [
  'GIT_ALLOW_PROTOCOL',
  'GIT_NO_LAZY_FETCH',
  'GIT_CONFIG_COUNT',
  'GIT_CONFIG_KEY_0',
  'GIT_CONFIG_VALUE_0',
  'GIT_CONFIG_KEY_1',
  'GIT_CONFIG_VALUE_1',
];
const OUTSIDE_REPOSITORY = 'Tool error: Command path is outside the repository';
const NOT_PERMITTED =
  'Error: command not permitted; use one read-only command without shell operators';

/**
 * A private copy of tools.cjs whose execFile is a recorder, so no command really runs.
 * tools.cjs binds execFile when it loads, so the fake must be in place for that require only.
 */
function loadToolsWithFakeExecFile() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args: startedArguments(args, options), options });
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
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-pin-runtime-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const repo = path.join(root, 'repo');
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'src', 'a.js'), 'const visible = 1;\n');
  fs.mkdirSync(path.join(root, 'outside'));
  const secret = path.join(root, 'outside', 'secret.txt');
  fs.writeFileSync(secret, 'outside-secret\n');
  // Forward slashes: shell-quote treats a backslash as an escape character.
  return { repo, secret: secret.split(path.sep).join('/') };
}

describe('Feature: the Bash inspection tool path boundary', () => {
  it(
    'Scenario: Given a bare operand outside the repository when Bash runs then it is refused ' +
      'before any process starts',
    async t => {
      const { repo, secret } = fixture(t);
      const { tools, calls } = loadToolsWithFakeExecFile();
      assert.equal(
        await tools.executeTool('Bash', { command: `cat "${secret}"` }, repo),
        OUTSIDE_REPOSITORY,
      );
      assert.equal(calls.length, 0);
    },
  );

  it(
    'Scenario: Given an outside path attached to a flag when Bash runs then it is refused ' +
      'before any process starts',
    async t => {
      const { repo, secret } = fixture(t);
      const commands = [
        `sort --random-source="${secret}" src/a.js`,
        'sort --random-source=../outside/secret.txt src/a.js',
        `grep --file="${secret}" src/a.js`,
        'grep -f../outside/secret.txt src/a.js',
        'grep -nf../outside/secret.txt src/a.js',
        `git diff -O"${secret}"`,
      ];
      for (const command of commands) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(
          await tools.executeTool('Bash', { command }, repo),
          OUTSIDE_REPOSITORY,
          command,
        );
        assert.equal(calls.length, 0, command);
      }
      // An absolute path attached to a short grep flag is read as part of the flag cluster, and
      // grep's own rule refuses a cluster holding an R. The temp folder's name decides whether it
      // does (a CI runner's is RUNNER~1), so either refusal may come first: nothing runs.
      for (const command of [`grep -f"${secret}" src/a.js`, `grep -nf"${secret}" src/a.js`]) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        const refusal = await tools.executeTool('Bash', { command }, repo);
        assert.ok([OUTSIDE_REPOSITORY, NOT_PERMITTED].includes(refusal), `${command}: ${refusal}`);
        assert.equal(calls.length, 0, command);
      }
    },
  );

  it(
    'Scenario: Given an outside path spelled as a dash operand after an end-of-options marker ' +
      'when Bash runs then it is refused before any process starts',
    async t => {
      const { repo } = fixture(t);
      // An analysed repository can ship a directory named '--x', so this path really resolves.
      fs.mkdirSync(path.join(repo, '--x'));
      const commands = [
        'cat -- --x/../../outside/secret.txt',
        'cat -- --x/../../../outside/secret.txt',
        'head -- --x/../../outside/secret.txt',
        'cat -- --x=../outside/secret.txt',
      ];
      for (const command of commands) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(
          await tools.executeTool('Bash', { command }, repo),
          OUTSIDE_REPOSITORY,
          command,
        );
        assert.equal(calls.length, 0, command);
      }
    },
  );

  it(
    'Scenario: Given a flag value that is an in-repository symlink to an outside file when Bash ' +
      'runs then it is refused before any process starts',
    async t => {
      const { repo, secret } = fixture(t);
      try {
        fs.symlinkSync(secret, path.join(repo, 'link'));
      } catch {
        t.skip('symlinks cannot be created on this host');
        return;
      }
      for (const command of ['sort --random-source=link src/a.js', 'grep -flink src/a.js']) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(
          await tools.executeTool('Bash', { command }, repo),
          'Tool error: Command path escapes through a symlink',
          command,
        );
        assert.equal(calls.length, 0, command);
      }
    },
  );

  it('Scenario: Given an inside path attached to a flag when Bash runs then the command starts', async t => {
    const { repo } = fixture(t);
    const { tools, calls } = loadToolsWithFakeExecFile();
    const result = await tools.executeTool(
      'Bash',
      { command: 'sort --random-source=src/a.js src/a.js' },
      repo,
    );
    assert.equal(result, 'fake-output\n');
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0].args, ['--random-source=src/a.js', 'src/a.js']);
  });

  it(
    'Scenario: Given git grep with any spelling of the open-in-pager flag when Bash runs then ' +
      'it is refused before any process starts',
    async t => {
      const { repo } = fixture(t);
      const commands = [
        'git grep -O needle',
        'git grep -Oless needle',
        'git grep -nOless needle',
        'git grep --open-files-in-pager needle',
        'git grep --open-files-in-pager=less needle',
        'git grep --op=less needle',
      ];
      for (const command of commands) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(tools.isCommandSafe(command), false, command);
        assert.match(await tools.executeTool('Bash', { command }, repo), /not permitted/, command);
        assert.equal(calls.length, 0, command);
      }
    },
  );

  it('Scenario: Given git grep without a pager flag when Bash runs then git starts', async t => {
    const { repo } = fixture(t);
    const { tools, calls } = loadToolsWithFakeExecFile();
    await tools.executeTool('Bash', { command: 'git grep -n needle' }, repo);
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0].args.slice(-3), ['grep', '-n', 'needle']);
  });

  it(
    'Scenario: Given a slash-prefixed operand such as sort /O when Bash runs then it is treated ' +
      'as an absolute path and refused',
    async t => {
      const { repo } = fixture(t);
      const { tools, calls } = loadToolsWithFakeExecFile();
      const command = 'sort /O written.txt src/a.js';
      const result = await tools.executeTool('Bash', { command }, repo);
      assert.equal(result, OUTSIDE_REPOSITORY);
      assert.equal(calls.length, 0);
    },
  );
});

describe('Feature: honest inspection commands keep running through the Bash tool', () => {
  // Each row starts its program once with the arguments as given (git behind its fixed prefix).
  const HONEST = [
    'sort -u src/a.js',
    'sort -t, -k 2 src/a.js',
    'sort -t , -k 2 src/a.js',
    'sort -n src/a.js',
    'sort -c src/a.js',
    'sort --check src/a.js',
    // In a short cluster the letter after -t is the separator and the letters after -S a size.
    'sort -to -k 2 src/a.js',
    'sort -uS1T src/a.js',
    'sort --random-source=src/a.js src/a.js',
    'cat src/a.js',
    'wc -l src/a.js',
    'file src/a.js',
    'file -b src/a.js',
    'uniq src/a.js',
    'uniq -c src/a.js',
    // On Windows find.exe expands a wildcard itself, so no find word may hold one there.
    ...(process.platform === 'win32'
      ? []
      : ['find . -name "*.py"', "find src -name '*.js' -type f"]),
    "rg -g '*.js' visible",
    "rg --glob 'src/**/*.js' visible src",
    "rg '--glob=src/**/*.js' visible",
    'grep -rn visible src',
    'git log -p',
    'git rev-list --all',
    "git log -- '*.js'",
    "git ls-files 'src/*.js'",
    "git log -- ':(glob)src/**/*.js'",
  ];

  it(
    'Scenario: Given an honest read-only command when Bash runs then its program starts once ' +
      'with the arguments as given',
    async t => {
      const { repo } = fixture(t);
      for (const command of HONEST) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(tools.isCommandSafe(command), true, command);
        assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n', command);
        assert.equal(calls.length, 1, command);
        const { program, args } = tools.parseReadCommand(command);
        assert.equal(calls[0].file, program, command);
        if (program !== 'git') {
          assert.deepEqual(calls[0].args, args, command);
          continue;
        }
        // git: the subcommand, then (log, show and diff) the driver switches, then the rest.
        const [subcommand, ...rest] = args;
        const at = calls[0].args.indexOf(subcommand);
        assert.ok(at > 0, command);
        assert.deepEqual(calls[0].args.slice(calls[0].args.length - rest.length), rest, command);
      }
    },
  );
});

/** Each command is refused with the given reply, by the validator, and no program starts. */
async function assertRefusedUnstarted(repo, commands, reply) {
  for (const command of commands) {
    const { tools, calls } = loadToolsWithFakeExecFile();
    assert.equal(await tools.executeTool('Bash', { command }, repo), reply, command);
    assert.equal(calls.length, 0, command);
  }
}

describe('Feature: Bash sort never starts a program the command names', () => {
  // GNU getopt takes any unique abbreviation of a long option, with its value after '=' or as the
  // next word. With a tiny buffer sort writes temporaries and pipes the sorted data into the program.
  it(
    'Scenario: Given any spelling of sort --compress-program when Bash runs then it is refused ' +
      'before any process starts',
    async t => {
      const { repo } = fixture(t);
      const commands = [
        'sort -S 1 --compress-program=sh src/a.js',
        'sort -S 1 --compress-program sh src/a.js',
        'sort -S 1 --compress-prog=sh src/a.js',
        'sort -S1 --comp=sh src/a.js',
        'sort --buffer-size=1 --compress-pro sh src/a.js',
        'sort -S 1 --co=sh src/a.js',
        'sort -S 1 --compr sh src/a.js',
        'sort src/a.js -S 1 --compress=sh',
      ];
      for (const command of commands) {
        const { tools } = loadToolsWithFakeExecFile();
        assert.equal(tools.isCommandSafe(command), false, command);
      }
      await assertRefusedUnstarted(repo, commands, NOT_PERMITTED);
    },
  );
});

describe('Feature: Bash sort never writes a file', () => {
  it(
    'Scenario: Given any spelling of sort --output or --temporary-directory, or -o or -T inside ' +
      'a short cluster, when Bash runs then it is refused before any process starts',
    async t => {
      const { repo } = fixture(t);
      const commands = [
        'sort --outp=new.txt src/a.js',
        'sort --o=new.txt src/a.js',
        'sort --ou=new.txt src/a.js',
        'sort --outp new.txt src/a.js',
        'sort src/a.js --o .git/config',
        'sort -uo.git/config src/a.js',
        'sort -uo .git/config src/a.js',
        'sort -uonew.txt src/a.js',
        'sort -so new.txt src/a.js',
        'sort -nro new.txt src/a.js',
        'sort -uT src src/a.js',
        'sort -uTsrc src/a.js',
        'sort -S 1 --t=src src/a.js',
        'sort -S 1 --temp=src src/a.js',
        'sort -S 1 --temporary-dir src src/a.js',
        // The short forms alone (a cluster of one letter) and the full long names.
        'sort -T src src/a.js',
        'sort -Tsrc src/a.js',
        'sort -o new.txt src/a.js',
        'sort -onew.txt src/a.js',
        'sort --temporary-directory=src src/a.js',
        'sort --temporary-directory src src/a.js',
        'sort --output=new.txt src/a.js',
        'sort --output new.txt src/a.js',
      ];
      await assertRefusedUnstarted(repo, commands, NOT_PERMITTED);
    },
  );
});

describe('Feature: Bash file never writes a file', () => {
  // file -C / --compile writes <magic file name>.mgc into the working folder, the repository.
  it(
    'Scenario: Given any spelling of file --compile when Bash runs then it is refused before ' +
      'any process starts',
    async t => {
      const { repo } = fixture(t);
      const commands = [
        'file -C',
        'file -C -m src/a.js',
        'file -Cm src/a.js',
        'file -bC -m src/a.js',
        'file --compile -m src/a.js',
        'file --comp -m src/a.js',
        'file --co=x -m src/a.js',
      ];
      await assertRefusedUnstarted(repo, commands, NOT_PERMITTED);
    },
  );

  // file -mC src/a.js is refused for its -m (web/tests/review-tools-risky-spellings.test.cjs).
  it('Scenario: Given a C that is the value of -e, -F or -P when Bash runs then file starts', async t => {
    const { repo } = fixture(t);
    fs.writeFileSync(path.join(repo, 'C'), '0 string x X\n');
    for (const command of ['file -FC src/a.js', 'file -b -F C src/a.js']) {
      const { tools, calls } = loadToolsWithFakeExecFile();
      assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n', command);
      assert.equal(calls.length, 1, command);
    }
  });
});

describe('Feature: Bash uniq never writes a file', () => {
  // uniq INPUT OUTPUT opens OUTPUT for writing before it reads a line; '-' as INPUT is standard
  // input, and every word after '--' is an operand, whatever it starts with.
  it(
    'Scenario: Given uniq with an output operand after "-", after "--" or after an input when ' +
      'Bash runs then it is refused before any process starts',
    async t => {
      const { repo } = fixture(t);
      fs.writeFileSync(path.join(repo, '-x'), 'dash-named input\n');
      const commands = [
        'uniq - .git/config',
        'uniq - new.txt',
        'uniq -c - new.txt',
        'uniq -- -x new.txt',
        'uniq -- -x -y',
        'uniq -u -- - new.txt',
        // Apple's uniq stops at its input, so a word after it is OUTPUT there.
        'uniq src/a.js -',
      ];
      await assertRefusedUnstarted(repo, commands, NOT_PERMITTED);
    },
  );

  it(
    'Scenario: Given uniq with one input operand and no word after it when Bash runs then ' +
      'uniq starts',
    async t => {
      const { repo } = fixture(t);
      for (const command of ['uniq src/a.js', 'uniq -c src/a.js']) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n', command);
        assert.equal(calls.length, 1, command);
      }
    },
  );
});

describe('Feature: Bash never reads a list of file names from a file', () => {
  // A list committed to the repository can name files outside it; the path check sees only the
  // list's own name.
  it(
    'Scenario: Given any spelling of sort or wc --files0-from, or of file -f / --files-from, ' +
      'when Bash runs then it is refused before any process starts',
    async t => {
      const { repo } = fixture(t);
      fs.writeFileSync(path.join(repo, 'src', 'list'), '../outside/secret.txt\n');
      const commands = [
        'sort --files0-from=src/list',
        'sort --files0-from src/list',
        'sort --fil=src/list',
        'sort --files0=src/list',
        'sort --files0-fr src/list',
        'wc --files0-from=src/list',
        'wc --files0-from src/list',
        'wc --f=src/list',
        'wc --fil src/list',
        'wc -l --files0-f=src/list',
        'file -f src/list',
        'file -fsrc/list',
        'file -bf src/list',
        'file -bfsrc/list',
        'file --files-from=src/list',
        'file --files-from src/list',
        'file --files-fr=src/list',
        'file --f src/list',
        'file --fil=src/list',
      ];
      await assertRefusedUnstarted(repo, commands, NOT_PERMITTED);
    },
  );

  it(
    'Scenario: Given find -files0-from when Bash runs then it is refused before any process ' +
      'starts',
    async t => {
      const { repo } = fixture(t);
      fs.writeFileSync(path.join(repo, 'src', 'list'), '../outside\0');
      const commands = [
        'find -files0-from src/list',
        'find -files0-from src/list -ls',
        'find -files0-from src/list -name secret.txt',
        'find -maxdepth 1 -files0-from src/list',
      ];
      await assertRefusedUnstarted(repo, commands, NOT_PERMITTED);
    },
  );

  it(
    'Scenario: Given an f that is the value of file -F, -m, -e or -P when Bash runs then file ' +
      'starts',
    async t => {
      const { repo } = fixture(t);
      for (const command of ['file -Ff src/a.js', 'file -F f src/a.js', 'file -bF: src/a.js']) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n', command);
        assert.equal(calls.length, 1, command);
      }
    },
  );
});

describe('Feature: Bash git never runs the alternate-refs command of the repository', () => {
  // --alternate-refs makes git run core.alternateRefsCommand from the repository's own
  // configuration, through the shell, for each alternate object store.
  const ALTERNATE_REFS = [
    'git log --alternate-refs -p',
    'git log --alternate-refs',
    'git rev-list --alternate-refs',
    'git rev-list --all --alternate-refs --count',
    'git show --alternate-refs HEAD',
    'git shortlog --alternate-refs',
    'git blame --alternate-refs src/a.js',
    'git rev-list --alternate=x',
  ];

  it(
    'Scenario: Given git with --alternate-refs, or any option starting --alternate, when Bash ' +
      'runs then it is refused before any process starts',
    async t => {
      const { repo } = fixture(t);
      await assertRefusedUnstarted(repo, ALTERNATE_REFS, NOT_PERMITTED);
    },
  );

  it(
    'Scenario: Given an allowed git command when Bash starts git then core.alternateRefsCommand ' +
      'is set empty before the subcommand',
    async t => {
      const { repo } = fixture(t);
      for (const command of ['git log -p', 'git rev-list --all', 'git status']) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        await tools.executeTool('Bash', { command }, repo);
        assert.equal(calls.length, 1, command);
        const args = calls[0].args;
        const subcommand = args.indexOf(command.split(' ')[1]);
        const override = args.indexOf('core.alternateRefsCommand=');
        assert.ok(override > 0 && override < subcommand, `${command}: ${args.join(' ')}`);
        assert.equal(args[override - 1], '-c', command);
        assert.deepEqual(args.slice(0, 6), [
          '--no-pager',
          '--no-optional-locks',
          '-c',
          'core.fsmonitor=false',
          '-c',
          'core.pager=cat',
        ]);
      }
    },
  );
});

describe('Feature: a wildcard in a Bash operand is a literal name, checked like any path', () => {
  // execFile expands nothing, so 'x*' reaches the program as that name, which a POSIX repository
  // can give to a folder or a link.
  it(
    'Scenario: Given a wildcard operand that leaves the repository on its text when Bash runs ' +
      'then it is refused before any process starts',
    async t => {
      const { repo, secret } = fixture(t);
      const commands = [
        "cat 'x*/../../outside/secret.txt'",
        "head '*/../../outside/secret.txt'",
        `cat "${secret.replace(/secret/, 'secr*')}"`,
        "sort '--random-source=../outside/*' src/a.js",
        "cat '../outside/*'",
      ];
      await assertRefusedUnstarted(repo, commands, OUTSIDE_REPOSITORY);
    },
  );

  it(
    'Scenario: Given a link named k* to an outside file when Bash cats it then it is refused ' +
      'before any process starts',
    async t => {
      if (process.platform === 'win32') {
        t.skip('Windows allows no * in a file name; the text rows above cover the check there');
        return;
      }
      const { repo, secret } = fixture(t);
      fs.symlinkSync(secret, path.join(repo, 'k*'));
      fs.mkdirSync(path.join(repo, 'x*'));
      await assertRefusedUnstarted(
        repo,
        ["cat 'k*'", "head -n 1 'k*'"],
        'Tool error: Command path escapes through a symlink',
      );
      await assertRefusedUnstarted(repo, ["cat 'x*/../../outside/secret.txt'"], OUTSIDE_REPOSITORY);
    },
  );

  it(
    'Scenario: Given a wildcard pattern anchored at the root of the disk when Bash runs then it ' +
      'is refused, as the same pattern without a wildcard already was',
    async t => {
      const { repo } = fixture(t);
      await assertRefusedUnstarted(
        repo,
        ["rg -g '/src/a.js' visible", "rg -g '/src/*.js' visible"],
        OUTSIDE_REPOSITORY,
      );
    },
  );
});

describe('Feature: Bash never follows links while it walks a folder', () => {
  // A walk that follows links reads or lists what a link inside the repository points at outside
  // it; the path check sees only the starting folder. The command line refuses the same options.
  it(
    'Scenario: Given any spelling of a link-following option for grep, find or ls when Bash ' +
      'runs then it is refused before any process starts',
    async t => {
      const { repo } = fixture(t);
      const commands = [
        'grep --deref -n secret .',
        'grep --dere secret .',
        'grep --dereference-rec secret .',
        'grep -rS secret .',
        'grep -Sr secret .',
        'grep -nrS secret src',
        'find src -follow -name x',
        'find . -name x -follow',
        'ls -RL .',
        'ls -LR src',
        'ls -lL src',
        'ls --dereference -R .',
        'ls --deref src',
        // BSD ls (macOS): -T, -w and -I take no value, so an L after them still follows links.
        'ls -lTL src',
        'ls -RwL .',
        'ls -IL src',
        'ls -TL src',
      ];
      await assertRefusedUnstarted(repo, commands, NOT_PERMITTED);
    },
  );

  it(
    'Scenario: Given rg -L inside a short cluster when Bash runs then it is refused before any ' +
      'process starts',
    async t => {
      const { repo } = fixture(t);
      await assertRefusedUnstarted(
        repo,
        [
          'rg -L secret .',
          'rg -nL secret .',
          'rg -iL secret .',
          'rg -Li secret .',
          'rg -uL secret .',
          'rg -nwL secret src',
          'rg --follow secret .',
        ],
        NOT_PERMITTED,
      );
    },
  );

  it('Scenario: Given an L that is the value of an rg option when Bash runs then rg starts', async t => {
    const { repo } = fixture(t);
    for (const command of [
      'rg -eL src',
      'rg -e L src',
      "rg -g 'L*' visible .",
      "rg -n '-gL*' visible .",
      'rg -tjs -n visible src',
      'rg -n visible src',
    ]) {
      const { tools, calls } = loadToolsWithFakeExecFile();
      assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n', command);
      assert.equal(calls.length, 1, command);
    }
  });

  it(
    'Scenario: Given a link inside the repository to an outside folder when Bash runs ls with an ' +
      'L in a short cluster then it is refused before any process starts',
    async t => {
      if (process.platform === 'win32') {
        t.skip('ls is a POSIX program and BSD ls is macOS only; the rows above run everywhere');
        return;
      }
      const { repo } = fixture(t);
      fs.symlinkSync(path.join(path.dirname(repo), 'outside'), path.join(repo, 'src', 'out'));
      await assertRefusedUnstarted(
        repo,
        ['ls -lTL src', 'ls -RwL .', 'ls -IL src', 'ls -lL src/out'],
        NOT_PERMITTED,
      );
    },
  );

  it(
    'Scenario: Given a walk that does not follow links, or an S that is a grep pattern, when ' +
      'Bash runs then the program starts',
    async t => {
      const { repo } = fixture(t);
      const commands = [
        'grep -rn visible src',
        'grep -eSELECT -rn src',
        'grep -rn -e SELECT src',
        'ls -la src',
        'ls -R src',
        'find src -name x',
      ];
      for (const command of commands) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(await tools.executeTool('Bash', { command }, repo), 'fake-output\n', command);
        assert.equal(calls.length, 1, command);
      }
    },
  );
});

describe('Feature: a link followed by ".." in a Bash operand is followed before the ".."', () => {
  // A POSIX kernel follows deep -> outside/sub before it applies the '..', so 'deep/../secret.txt'
  // opens outside/secret.txt, while the text alone reads as repo/secret.txt.
  function linkedFixture(t) {
    const made = fixture(t);
    const sub = path.join(path.dirname(made.repo), 'outside', 'sub');
    fs.mkdirSync(sub);
    try {
      fs.symlinkSync(sub, path.join(made.repo, 'deep'), 'dir');
      fs.symlinkSync(sub, path.join(made.repo, 'k['), 'dir');
      fs.symlinkSync(path.join(made.repo, 'src'), path.join(made.repo, 'inlink'), 'dir');
    } catch {
      return null;
    }
    return made;
  }

  it(
    'Scenario: Given a link to an outside folder followed by ".." when Bash runs then it is ' +
      'refused before any process starts',
    async t => {
      const made = linkedFixture(t);
      if (!made) {
        t.skip('symbolic links cannot be created on this host');
        return;
      }
      await assertRefusedUnstarted(
        made.repo,
        [
          'cat deep/../secret.txt',
          'head -n 1 deep/../secret.txt',
          'sort --random-source=deep/../secret.txt src/a.js',
          'cat "k[/../secret.txt"',
          'cat deep/./../secret.txt',
        ],
        'Tool error: Command path escapes through a symlink',
      );
    },
  );

  it(
    'Scenario: Given a link to an outside folder spelled with "://" when Bash runs then it is ' +
      'refused before any process starts',
    async t => {
      if (process.platform === 'win32') {
        t.skip('Windows allows no : in a file name; the rows above cover the walk there');
        return;
      }
      const made = linkedFixture(t);
      fs.symlinkSync(
        path.join(path.dirname(made.repo), 'outside', 'sub'),
        path.join(made.repo, 'x:'),
      );
      await assertRefusedUnstarted(
        made.repo,
        ['cat x://../secret.txt'],
        'Tool error: Command path escapes through a symlink',
      );
    },
  );

  it(
    'Scenario: Given a link inside the repository followed by ".." that stays inside when Bash ' +
      'runs then the program starts',
    async t => {
      const made = linkedFixture(t);
      if (!made) {
        t.skip('symbolic links cannot be created on this host');
        return;
      }
      for (const command of [
        'cat inlink/../src/a.js',
        'cat inlink/a.js',
        'grep -rn https://x src',
      ]) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(
          await tools.executeTool('Bash', { command }, made.repo),
          'fake-output\n',
          command,
        );
        assert.equal(calls.length, 1, command);
      }
    },
  );
});

describe('Feature: tool child processes get a minimal environment', () => {
  const PARENT_HOME = path.join(os.tmpdir(), 'threatlint-pin-parent-home');

  function setParentVariable(t, name, value) {
    const previous = process.env[name];
    process.env[name] = value;
    t.after(() => {
      if (previous === undefined) delete process.env[name];
      else process.env[name] = previous;
    });
  }

  // HOME gets a sentinel so the child's HOME is shown to come from process.env.HOME.
  function withParentSecret(t) {
    setParentVariable(t, 'THREATLINT_PIN_PARENT_SECRET', 'parent-secret-value');
    setParentVariable(t, 'HOME', PARENT_HOME);
  }

  it(
    'Scenario: Given a parent secret when the Bash tool starts git then only PATH, HOME, LANG, ' +
      'Git and ripgrep settings (and on Windows the program-search variable) are passed',
    async t => {
      withParentSecret(t);
      const { repo } = fixture(t);
      const { tools, calls } = loadToolsWithFakeExecFile();
      await tools.executeTool('Bash', { command: 'git status' }, repo);
      const { env } = calls[0].options;
      assert.deepEqual(
        Object.keys(env).sort(),
        [
          'GIT_CONFIG_GLOBAL',
          'GIT_CONFIG_NOSYSTEM',
          'GIT_DIR',
          'GIT_TERMINAL_PROMPT',
          'HOME',
          'LANG',
          'PATH',
          'RG_CONFIG_PATH',
          ...PROGRAM_SEARCH,
          ...GIT_BUILDER_NAMES,
        ].sort(),
      );
      // The folder holds no .git: git searches no parent (the full isolation, step 6).
      assert.equal(env.GIT_DIR, '.git');
      assert.equal(env.GIT_CONFIG_GLOBAL, OS_NULL);
      assert.equal(env.GIT_CONFIG_NOSYSTEM, '1');
      assert.equal(env.GIT_TERMINAL_PROMPT, '0');
      assert.equal(env.LANG, 'en_US.UTF-8');
      assert.equal(env.RG_CONFIG_PATH, '');
      assert.equal(env.PATH, process.env.PATH);
      assert.equal(env.HOME, PARENT_HOME);
      assert.doesNotMatch(JSON.stringify(env), /parent-secret-value/);
      assert.equal(calls[0].options.cwd, fs.realpathSync(repo));
    },
  );

  it(
    'Scenario: Given a parent secret when the Grep tool starts git then only PATH, HOME, LANG ' +
      'and Git settings (and on Windows the program-search variable) are passed',
    async t => {
      withParentSecret(t);
      const { repo } = fixture(t);
      const { tools, calls } = loadToolsWithFakeExecFile();
      await tools.executeTool('Grep', { pattern: 'visible' }, repo);
      assert.equal(calls.length, 1);
      assert.equal(calls[0].file, 'git');
      const { env } = calls[0].options;
      assert.deepEqual(
        Object.keys(env).sort(),
        [
          'GIT_CONFIG_GLOBAL',
          'GIT_CONFIG_NOSYSTEM',
          'GIT_DIR',
          'GIT_TERMINAL_PROMPT',
          'GIT_WORK_TREE',
          'HOME',
          'LANG',
          'PATH',
          ...PROGRAM_SEARCH,
          ...GIT_BUILDER_NAMES,
        ].sort(),
      );
      // An empty git directory of the tool's own and the folder (plan step 12).
      assert.deepEqual(fs.readdirSync(env.GIT_DIR), []);
      assert.equal(env.GIT_WORK_TREE, fs.realpathSync(repo));
      assert.equal(env.GIT_CONFIG_GLOBAL, OS_NULL);
      assert.equal(env.GIT_CONFIG_NOSYSTEM, '1');
      assert.equal(env.GIT_TERMINAL_PROMPT, '0');
      assert.equal(env.LANG, 'en_US.UTF-8');
      assert.equal(env.PATH, process.env.PATH);
      assert.equal(env.HOME, PARENT_HOME);
      assert.doesNotMatch(JSON.stringify(env), /parent-secret-value/);
    },
  );
});

describe('Feature: the two CLI children use different environment policies', () => {
  const parent = {
    PATH: '/usr/bin',
    HOME: '/home/reviewer',
    CODEX_HOME: '/home/reviewer/.codex',
    HTTPS_PROXY: 'http://proxy.test:8080',
    SSL_CERT_FILE: '/etc/ca.pem',
    NODE_EXTRA_CA_CERTS: '/company/ca.pem',
    CLAUDE_CODE_OAUTH_TOKEN: 'oauth-fixture',
    ANTHROPIC_API_KEY: 'sk-ant-fixture',
    AWS_BEARER_TOKEN_BEDROCK: 'bedrock-fixture',
    OPENAI_API_KEY: 'sk-openai-fixture',
    CUSTOM_PARENT_SETTING: 'custom',
  };
  // Both keep only the absolute PATH entries on this system (lib/program-search.cjs): on Windows
  // /usr/bin is not one, so PATH is the System32 folder there.
  const { absolutePath } = require('../lib/program-search.cjs');

  it(
    'Scenario: Given one parent environment when Claude Code builds its child environment then ' +
      'only the provider denylist is removed (and PATH and on Windows the program-search variable ' +
      'follow lib/program-search.cjs)',
    () => {
      const expected = { ...parent, PATH: absolutePath(parent.PATH) };
      delete expected.ANTHROPIC_API_KEY;
      delete expected.AWS_BEARER_TOKEN_BEDROCK;
      for (const name of PROGRAM_SEARCH) expected[name] = '1';
      assert.deepEqual(claudeCode.childEnv(parent), expected);
    },
  );

  it(
    'Scenario: Given the same parent environment when Codex builds its child environment then ' +
      'only allowlisted string values (and on Windows the program-search variable) remain',
    () => {
      assert.deepEqual(codex.childEnv({ ...parent, TMPDIR: undefined }), {
        PATH: absolutePath('/usr/bin'),
        HOME: '/home/reviewer',
        CODEX_HOME: '/home/reviewer/.codex',
        HTTPS_PROXY: 'http://proxy.test:8080',
        SSL_CERT_FILE: '/etc/ca.pem',
        ...Object.fromEntries(PROGRAM_SEARCH.map(name => [name, '1'])),
      });
    },
  );
});

describe('Feature: the CLI child environments match variable names as the platform does', () => {
  // A Windows process started from Explorer or cmd spells these names so; Git Bash upper-cases
  // them, which is why this was not seen in a terminal. The platform is passed explicitly, so
  // every system runs these rows.
  const explorer = {
    Path: 'C:\\Windows\\System32',
    SystemRoot: 'C:\\Windows',
    windir: 'C:\\Windows',
    ComSpec: 'C:\\Windows\\System32\\cmd.exe',
    HOME: 'C:\\Users\\reviewer',
  };
  const WINDOWS_NAMES = ['Path', 'SystemRoot', 'windir', 'ComSpec'];

  it('Scenario: Given a parent environment with the Explorer spellings when Codex builds its child environment for win32 then PATH, SYSTEMROOT, WINDIR and COMSPEC are all kept as spelled', () => {
    const env = codex.childEnv(explorer, 'win32');
    for (const name of WINDOWS_NAMES) assert.equal(env[name], explorer[name], name);
    assert.equal(env.HOME, 'C:\\Users\\reviewer');
    assert.equal(env.NoDefaultCurrentDirectoryInExePath, '1');
  });

  it('Scenario: Given a lower-case path beside PATH when Codex builds its child environment for linux then only the exact name PATH is kept', () => {
    const env = codex.childEnv({ path: '/opt/other', PATH: '/usr/bin' }, 'linux');
    assert.equal('path' in env, false);
    assert.equal(env.PATH, '/usr/bin');
  });

  it('Scenario: Given a provider key spelled in another case when Claude Code builds its child environment for win32 then the key is removed and the rest is kept as spelled, beside the program-search variable', () => {
    const env = claudeCode.childEnv(
      { ...explorer, Anthropic_Api_Key: 'sk-ant-fixture', aws_bearer_token_bedrock: 'b-fixture' },
      'win32',
    );
    assert.deepEqual(env, { ...explorer, NoDefaultCurrentDirectoryInExePath: '1' });
  });

  it('Scenario: Given a provider key spelled in another case when Claude Code builds its child environment for linux then it is a different variable and is kept', () => {
    const env = claudeCode.childEnv(
      { anthropic_api_key: 'not-the-key', ANTHROPIC_API_KEY: 'sk-ant-fixture' },
      'linux',
    );
    assert.deepEqual(env, { anthropic_api_key: 'not-the-key' });
  });
});

/** spawn() stand-in for Claude Code that writes the given stdout chunks, then closes. */
function claudeSpawn(chunks, code = 0) {
  return () => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kill = signal => {
      child.killed = signal;
    };
    child.stdin = {
      end: () =>
        setImmediate(() => {
          for (const chunk of chunks) child.stdout.emit('data', chunk);
          child.emit('close', code);
        }),
    };
    return child;
  };
}

/** spawn() stand-in for Codex that writes the given stdout text, then closes. */
function codexSpawn(text, code = 0) {
  return () => {
    const child = new EventEmitter();
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = () => {
      child.killed = true;
      return true;
    };
    process.nextTick(() => {
      child.stdout.write(text);
      child.emit('close', code);
    });
    return child;
  };
}

const claudeRun = spawnImpl =>
  claudeCode.runClaudeCode({
    systemPrompt: 's',
    userMessage: 'u',
    repoPath: os.tmpdir(),
    claudePath: path.join(os.tmpdir(), 'claude-fake'),
    env: {},
    spawnImpl,
  });
const result = text =>
  JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: text });

describe('Feature: CLI event stream readers', () => {
  it(
    'Scenario: Given Claude Code output with unparsable lines when the result follows then the ' +
      'bad lines are skipped and the report is returned',
    async () => {
      const report = await claudeRun(
        claudeSpawn([`not json\n{"broken":\n${result('# Report')}\n`]),
      );
      assert.equal(report, '# Report');
    },
  );

  it(
    'Scenario: Given a Claude Code result line without a final newline when the child closes ' +
      'then the line is not read and the run fails',
    async () => {
      await assert.rejects(claudeRun(claudeSpawn([result('# Report')])), {
        message: 'Claude Code run failed: exit code 0.',
      });
    },
  );

  it(
    'Scenario: Given a Claude Code result whose character is split across chunks when it is ' +
      'read then the character arrives intact',
    async () => {
      const bytes = Buffer.from(`${result('Report π')}\n`);
      const split = bytes.indexOf(Buffer.from('π')) + 1;
      const report = await claudeRun(
        claudeSpawn([bytes.subarray(0, split), bytes.subarray(split)]),
      );
      assert.equal(report, 'Report π');
    },
  );

  it(
    'Scenario: Given Claude Code assistant text whose character is split across chunks when it ' +
      'is read then the text_chunk event carries the character intact',
    async () => {
      const assistant = JSON.stringify({
        type: 'assistant',
        message: { content: [{ type: 'text', text: 'Working π' }] },
      });
      const bytes = Buffer.from(`${assistant}\n${result('# Report')}\n`);
      const split = bytes.indexOf(Buffer.from('π')) + 1;
      const events = [];
      const report = await claudeCode.runClaudeCode({
        systemPrompt: 's',
        userMessage: 'u',
        repoPath: os.tmpdir(),
        claudePath: path.join(os.tmpdir(), 'claude-fake'),
        env: {},
        onEvent: event => events.push(event),
        spawnImpl: claudeSpawn([bytes.subarray(0, split), bytes.subarray(split)]),
      });
      assert.equal(report, '# Report');
      assert.deepEqual(events, [{ type: 'text_chunk', text: 'Working π' }]);
    },
  );

  it(
    'Scenario: Given Codex output with one invalid line when a valid completion follows then ' +
      'the run still stops as invalid',
    async () => {
      const valid = [
        { type: 'item.completed', item: { id: 'm1', type: 'agent_message', text: '# Report' } },
        { type: 'turn.completed', turn: { status: 'completed' } },
      ].map(event => JSON.stringify(event));
      await assert.rejects(
        codex.runCodex({
          systemPrompt: 's',
          userMessage: 'u',
          repoPath: os.tmpdir(),
          codexPath: path.join(os.tmpdir(), 'codex-fake'),
          env: {},
          spawnImpl: codexSpawn(['not json', ...valid].join('\n') + '\n'),
        }),
        { message: 'Codex returned an invalid event stream' },
      );
    },
  );
});

/**
 * spawn() stand-in whose stdout and close the scenario drives by hand, so data can arrive at an
 * exact point: before or after the run stops, in one chunk or several. kill() never closes it.
 */
function manualSpawn() {
  const handle = { child: null, kills: [] };
  handle.spawn = () => {
    const child = new EventEmitter();
    child.pid = 4242;
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    child.stdin = new PassThrough();
    child.kill = signal => {
      handle.kills.push(signal);
      return true;
    };
    handle.child = child;
    return child;
  };
  return handle;
}

const CODEX_MAX_EVENT_LINE = 8 * 1024 * 1024;
const codexAgentMessage = text =>
  JSON.stringify({ type: 'item.completed', item: { id: 'm1', type: 'agent_message', text } });
const codexCompleted = JSON.stringify({ type: 'turn.completed', turn: { status: 'completed' } });
const claudeAssistant = text =>
  JSON.stringify({ type: 'assistant', message: { content: [{ type: 'text', text }] } });

function codexManualRun(handle, events = []) {
  return codex.runCodex({
    systemPrompt: 's',
    userMessage: 'u',
    repoPath: os.tmpdir(),
    codexPath: path.join(os.tmpdir(), 'codex-fake'),
    env: {},
    onEvent: event => events.push(event),
    spawnImpl: handle.spawn,
  });
}

describe('Feature: Codex event stream edges', () => {
  it(
    'Scenario: Given Codex output of more than 8 MB with no newline when it arrives then the ' +
      'run stops as an oversized event',
    async () => {
      const handle = manualSpawn();
      const run = codexManualRun(handle);
      handle.child.stdout.emit('data', Buffer.from('x'.repeat(CODEX_MAX_EVENT_LINE + 1)));
      assert.deepEqual(handle.kills, ['SIGTERM']);
      handle.child.emit('close', 0);
      await assert.rejects(run, { message: 'Codex returned an oversized event' });
    },
  );

  it(
    'Scenario: Given one complete Codex line longer than 8 MB when it arrives then the run ' +
      'stops as an oversized event',
    async () => {
      const handle = manualSpawn();
      const run = codexManualRun(handle);
      handle.child.stdout.emit('data', Buffer.from(`${'x'.repeat(CODEX_MAX_EVENT_LINE + 1)}\n`));
      handle.child.emit('close', 0);
      await assert.rejects(run, { message: 'Codex returned an oversized event' });
    },
  );

  it(
    'Scenario: Given a final turn.completed line with no newline when Codex closes then the ' +
      'line is still read and the run resolves',
    async () => {
      const handle = manualSpawn();
      const run = codexManualRun(handle);
      handle.child.stdout.emit('data', Buffer.from(`${codexAgentMessage('# Report')}\n`));
      handle.child.stdout.emit('data', Buffer.from(codexCompleted));
      handle.child.emit('close', 0);
      assert.equal(await run, '# Report');
    },
  );

  it(
    'Scenario: Given Codex stdout that arrives after the run began stopping when the child ' +
      'closes then that output is neither buffered nor read',
    async () => {
      const handle = manualSpawn();
      const events = [];
      const run = codexManualRun(handle, events);
      handle.child.stdout.emit('data', Buffer.from('not json\n'));
      handle.child.stdout.emit(
        'data',
        Buffer.from(`${codexAgentMessage('# Late')}\n${codexCompleted}`),
      );
      handle.child.emit('close', 0);
      await assert.rejects(run, { message: 'Codex returned an invalid event stream' });
      assert.deepEqual(events, []);
    },
  );

  it(
    'Scenario: Given an invalid Codex line followed by unfinished text in the same chunk when ' +
      'the child closes then the unfinished text is not read and no event is emitted',
    async () => {
      const handle = manualSpawn();
      const events = [];
      const run = codexManualRun(handle, events);
      handle.child.stdout.emit('data', Buffer.from(`not json\n${codexAgentMessage('# Late')}`));
      handle.child.emit('close', 0);
      await assert.rejects(run, { message: 'Codex returned an invalid event stream' });
      assert.deepEqual(events, []);
    },
  );
});

describe('Feature: Claude Code event stream edges', () => {
  it(
    'Scenario: Given Claude Code stream-json lines that end in CRLF when they are read then the ' +
      'report is returned',
    async () => {
      const report = await claudeRun(
        claudeSpawn([`${claudeAssistant('working')}\r\n${result('# Report')}\r\n`]),
      );
      assert.equal(report, '# Report');
    },
  );

  it(
    'Scenario: Given Claude Code stdout that arrives after the run began stopping when it is ' +
      'received then no event is read but the clock is still read for the idle watchdog',
    async () => {
      const handle = manualSpawn();
      const controller = new AbortController();
      const events = [];
      const run = claudeCode.runClaudeCode({
        systemPrompt: 's',
        userMessage: 'u',
        repoPath: os.tmpdir(),
        claudePath: path.join(os.tmpdir(), 'claude-fake'),
        env: {},
        signal: controller.signal,
        onEvent: event => events.push(event),
        spawnImpl: handle.spawn,
      });
      controller.abort();
      assert.deepEqual(handle.kills, ['SIGTERM']);
      const realNow = Date.now;
      let clockReads = 0;
      Date.now = () => {
        clockReads += 1;
        return realNow();
      };
      try {
        handle.child.stdout.emit(
          'data',
          Buffer.from(`${claudeAssistant('late')}\n${result('# Late')}\n`),
        );
      } finally {
        Date.now = realNow;
      }
      assert.equal(clockReads, 1);
      handle.child.emit('close', 0);
      await assert.rejects(run, { name: 'AbortError', message: 'Run cancelled' });
      assert.deepEqual(events, []);
    },
  );

  it(
    'Scenario: Given an event handler that throws on a Claude Code line when the chunk is read ' +
      'then the error leaves the data handler and later lines in that chunk are not read',
    async () => {
      const handle = manualSpawn();
      const seen = [];
      const run = claudeCode.runClaudeCode({
        systemPrompt: 's',
        userMessage: 'u',
        repoPath: os.tmpdir(),
        claudePath: path.join(os.tmpdir(), 'claude-fake'),
        env: {},
        onEvent: event => {
          seen.push(event.text);
          throw new Error('injected handler failure');
        },
        spawnImpl: handle.spawn,
      });
      assert.throws(
        () =>
          handle.child.stdout.emit(
            'data',
            Buffer.from(`${claudeAssistant('first')}\n${claudeAssistant('second')}\n`),
          ),
        /injected handler failure/,
      );
      assert.deepEqual(seen, ['first']);
      handle.child.emit('close', 0);
      await assert.rejects(run, { message: 'Claude Code run failed: exit code 0.' });
    },
  );
});
