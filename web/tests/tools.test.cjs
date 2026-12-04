'use strict';
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isCommandSafe, safeResolvePath, executeTool } = require('../lib/tools.cjs');
const { startedArguments } = require('./helpers/windows-command-line.cjs');

// linkless is directory without the link to an outside folder: on Windows git status, git ls-files
// and git grep are refused in a folder that holds one (decision 7 of the git isolation).
let directory, outside, linkless;
before(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tool-tests-'));
  outside = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-outside-'));
  linkless = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tool-tests-linkless-'));
  for (const folder of [directory, linkless]) {
    fs.mkdirSync(path.join(folder, 'src'));
    fs.writeFileSync(
      path.join(folder, 'src/example.js'),
      'const name = "visible";\nmodule.exports = name;\n',
    );
  }
  fs.writeFileSync(path.join(directory, 'src/example[1].js'), 'literal-path-target\n');
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'outside-secret');
  fs.symlinkSync(outside, path.join(directory, 'escape'));
});
after(() => {
  fs.rmSync(directory, { recursive: true, force: true });
  fs.rmSync(outside, { recursive: true, force: true });
  fs.rmSync(linkless, { recursive: true, force: true });
});

describe('Actual read-only command parser', () => {
  for (const command of [
    'git log --oneline',
    'git show HEAD',
    'git diff HEAD~1',
    'git status',
    'git ls-files',
    'find . -name "*.js"',
    'grep -rn "name" src/',
    'ls -la',
    'cat src/example.js',
    'sort -u src/example.js',
  ]) {
    it(`permits inspection: ${command}`, () => assert.equal(isCommandSafe(command), true));
  }
  for (const command of [
    'git log; touch owned',
    'git status && node -e "1"',
    'git remote add attacker https://example.com',
    'git branch attacker',
    'git tag attacker',
    'git archive HEAD -o owned.zip',
    'git show HEAD --output=owned',
    'find . -delete',
    'find . -exec touch owned \\;',
    'cat file > owned',
    'ls | cat',
    'cat $(whoami)',
    'python3 -c "print(1)"',
    'node -e "console.log(1)"',
    'env',
    'printenv',
    'awk "BEGIN{system(\"touch owned\")}"',
    'sort -oowned src/example.js',
    'uniq input output',
    'curl https://example.com',
    'git -c core.pager=evil log',
  ]) {
    it(`blocks mutation or escape: ${command}`, () => assert.equal(isCommandSafe(command), false));
  }
  it('never executes a shell operator hidden after a safe prefix', async () => {
    const result = await executeTool('Bash', { command: 'git status; touch owned' }, directory);
    assert.match(result, /not permitted/);
    assert.equal(fs.existsSync(path.join(directory, 'owned')), false);
  });
});

describe('Actual repository tool boundary', () => {
  it('reads numbered source lines', async () => {
    const result = await executeTool(
      'Read',
      { file_path: 'src/example.js', offset: 1, limit: 1 },
      directory,
    );
    assert.match(result, /^2\tmodule.exports/);
    assert.doesNotMatch(result, /visible/);
  });
  it('denies sibling-prefix traversal, arbitrary tmp access, and symlink escapes', async () => {
    assert.equal(safeResolvePath(directory, `${directory}-other/file`), null);
    assert.equal(safeResolvePath(directory, path.join(outside, 'secret.txt')), null);
    assert.equal(safeResolvePath(directory, 'escape/secret.txt'), null);
    const result = await executeTool('Bash', { command: 'cat escape/secret.txt' }, directory);
    assert.match(result, /symlink|outside/);
    assert.doesNotMatch(result, /outside-secret/);
  });
  it('finds a root-level or nested file with a real glob implementation', async () => {
    assert.match(await executeTool('Glob', { pattern: '**/*.js' }, directory), /src\/example.js/);
    assert.doesNotMatch(await executeTool('Glob', { pattern: '**/*' }, directory), /escape/);
  });
  it('searches actual source with Git grep rather than executing interpolated commands', async () => {
    const result = await executeTool('Grep', { pattern: 'visible', path: 'src' }, directory);
    assert.match(result, /example.js:1:/);
    assert.match(result, /visible/);
  });
  it('searches case-insensitively and passes patterns as data without a shell', async () => {
    assert.match(
      await executeTool('Grep', { pattern: 'VISIBLE', flags: 'i', path: 'src' }, directory),
      /example.js:1:/,
    );
    assert.equal(
      await executeTool('Grep', { pattern: 'VISIBLE', path: 'src' }, directory),
      '(no matches within inspection limits)',
    );
    assert.equal(
      await executeTool('Grep', { pattern: 'visible; touch owned', path: 'src' }, directory),
      '(no matches within inspection limits)',
    );
    assert.equal(fs.existsSync(path.join(directory, 'owned')), false);
  });
  it('searches a literal file name without interpreting Git pathspec syntax', async () => {
    const result = await executeTool(
      'Grep',
      { pattern: 'literal-path-target', path: 'src/example[1].js' },
      directory,
    );
    assert.match(result, /example\[1\]\.js:1:literal-path-target/);
  });
  it('does not read outside the selected repository when given a grep path', async () => {
    const result = await executeTool('Grep', { pattern: 'secret', path: outside }, directory);
    assert.match(result, /outside/);
    assert.doesNotMatch(result, /outside-secret/);
  });
});

/**
 * A private copy of tools.cjs whose execFile is a recorder, so no program starts. tools.cjs binds
 * execFile when it loads, so the fake is in place for that require only.
 */
function loadToolsWithRecorder() {
  const childProcess = require('node:child_process');
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args: startedArguments(args, options), options });
    process.nextTick(() => callback(null, { stdout: 'ok\n', stderr: '' }));
  };
  try {
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

// Every git subcommand the Bash validator allows, with arguments, and the words the tool puts
// before them: the argument list git starts with, which a failing command echoes to the model.
const GIT_PREFIX = [
  '--no-pager',
  '--no-optional-locks',
  '-c',
  'core.fsmonitor=false',
  '-c',
  'core.pager=cat',
  '-c',
  'core.alternateRefsCommand=',
];
const GIT_STARTS = [
  ['git log --oneline -3', ['log', '--no-ext-diff', '--no-textconv', '--oneline', '-3']],
  ['git show HEAD --stat', ['show', '--no-ext-diff', '--no-textconv', 'HEAD', '--stat']],
  ['git diff HEAD -- src', ['diff', '--no-ext-diff', '--no-textconv', 'HEAD', '--', 'src']],
  ['git ls-files -s', ['ls-files', '-s']],
  ['git status --porcelain', ['status', '--porcelain']],
  ['git blame src/example.js', ['blame', 'src/example.js']],
  ['git rev-parse HEAD', ['rev-parse', 'HEAD']],
  ['git ls-tree -r HEAD', ['ls-tree', '-r', 'HEAD']],
  ['git describe --always', ['describe', '--always']],
  ['git shortlog -s HEAD', ['shortlog', '-s', 'HEAD']],
  ['git grep -n visible', ['grep', '-n', 'visible']],
  ['git rev-list --count HEAD', ['rev-list', '--count', 'HEAD']],
  ['git check-ignore -v src/example.js', ['check-ignore', '-v', 'src/example.js']],
];
const OS_NULL = process.platform === 'win32' ? 'NUL' : '/dev/null';
const PROGRAM_SEARCH =
  process.platform === 'win32' ? { NoDefaultCurrentDirectoryInExePath: '1' } : {};

/** Known values for the variables the tools pass on, and one they must not, for one test. */
function withParentEnvironment(t) {
  const values = { HOME: path.join(os.tmpdir(), 'threatlint-pin-home'), SECRET: 'parent-secret' };
  const previous = { HOME: process.env.HOME, SECRET: process.env.THREATLINT_PIN_PARENT_SECRET };
  process.env.HOME = values.HOME;
  process.env.THREATLINT_PIN_PARENT_SECRET = values.SECRET;
  t.after(() => {
    if (previous.HOME === undefined) delete process.env.HOME;
    else process.env.HOME = previous.HOME;
    if (previous.SECRET === undefined) delete process.env.THREATLINT_PIN_PARENT_SECRET;
    else process.env.THREATLINT_PIN_PARENT_SECRET = previous.SECRET;
  });
  return values;
}

/** The environment the Bash tool started every program with before the git table. */
const bashEnvironment = home => ({
  PATH: process.env.PATH,
  HOME: home,
  LANG: 'en_US.UTF-8',
  GIT_TERMINAL_PROMPT: '0',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: OS_NULL,
  RG_CONFIG_PATH: '',
  ...PROGRAM_SEARCH,
});

/** The environment the Grep tool started its git with before the git table. */
const grepEnvironment = home => ({
  PATH: process.env.PATH,
  HOME: home,
  LANG: 'en_US.UTF-8',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: OS_NULL,
  GIT_TERMINAL_PROMPT: '0',
  ...PROGRAM_SEARCH,
});

// The interim git table both runtimes give every git they start (agent_tools.py reads it too).
const GIT_TABLE = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '..', '..', 'tests', 'fixtures', 'git-env-table.json'),
    'utf8',
  ),
);

/** What the git table adds to a git's environment. */
function tableEnvironment() {
  const env = { GIT_CONFIG_COUNT: String(GIT_TABLE.config.length) };
  GIT_TABLE.config.forEach(([key, value], index) => {
    env[`GIT_CONFIG_KEY_${index}`] = key;
    env[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  return { ...env, ...GIT_TABLE.environment };
}

describe('Feature: every git the tools start keeps its argument list and its environment', () => {
  it('Scenario: Given the Bash validator when its git subcommands are listed then every one is pinned below', () => {
    const { tools } = loadToolsWithRecorder();
    for (const [command, words] of GIT_STARTS)
      assert.deepEqual(
        tools.parseReadCommand(command),
        { program: 'git', args: command.split(' ').slice(1) },
        words[0],
      );
    assert.equal(tools.parseReadCommand('git cat-file -p HEAD'), null);
    assert.equal(new Set(GIT_STARTS.map(([, words]) => words[0])).size, 13);
  });

  for (const [command, words] of GIT_STARTS) {
    it(`Scenario: Given "${command}" when the Bash tool starts git then the argument list and the environment are pinned`, async t => {
      const { HOME } = withParentEnvironment(t);
      const { tools, calls } = loadToolsWithRecorder();
      assert.equal(await tools.executeTool('Bash', { command }, linkless), 'ok\n');
      assert.equal(calls.length, 1);
      assert.equal(calls[0].file, 'git');
      assert.deepEqual(calls[0].args, [...GIT_PREFIX, ...words]);
      // The folder holds no .git: GIT_DIR=.git, so git searches no parent (the full isolation).
      assert.deepEqual(calls[0].options.env, {
        ...bashEnvironment(HOME),
        GIT_DIR: '.git',
        ...tableEnvironment(),
      });
    });
  }

  it('Scenario: Given a Grep call when the Grep tool starts git then the argument list and the environment are pinned', async t => {
    const { HOME } = withParentEnvironment(t);
    const { tools, calls } = loadToolsWithRecorder();
    await tools.executeTool(
      'Grep',
      { pattern: 'visible', flags: 'i', path: 'src/example.js' },
      directory,
    );
    assert.equal(calls.length, 1);
    assert.equal(calls[0].file, 'git');
    assert.deepEqual(calls[0].args, [
      '--no-pager',
      '--no-optional-locks',
      '--literal-pathspecs',
      '-c',
      'core.fsmonitor=false',
      '-c',
      'core.pager=cat',
      'grep',
      '--no-index',
      '-n',
      '-H',
      '-I',
      '-E',
      '-i',
      '-e',
      'visible',
      '--',
      'src/example.js',
    ]);
    // GIT_DIR names an empty folder of the tool's own (plan step 12), GIT_WORK_TREE the folder.
    const { GIT_DIR } = calls[0].options.env;
    assert.deepEqual(fs.readdirSync(GIT_DIR), []);
    assert.deepEqual(calls[0].options.env, {
      ...grepEnvironment(HOME),
      GIT_DIR,
      GIT_WORK_TREE: fs.realpathSync(directory),
      ...tableEnvironment(),
    });
  });

  for (const command of ['cat src/example.js', 'rg visible src', 'ls src']) {
    it(`Scenario: Given "${command}" when the Bash tool starts a program that is not git then its environment is unchanged`, async t => {
      const { HOME } = withParentEnvironment(t);
      const { tools, calls } = loadToolsWithRecorder();
      await tools.executeTool('Bash', { command }, directory);
      assert.equal(calls.length, 1);
      assert.deepEqual(calls[0].options.env, bashEnvironment(HOME));
    });
  }

  it(
    'Scenario: Given the git table when a hook row is read then it is in the environment of every ' +
      'git, which is how the command line suite proves it: this suite cannot, because the ' +
      'process guard gives every git core.hooksPath=/dev/null after the entries of the call',
    async t => {
      withParentEnvironment(t);
      const { tools, calls } = loadToolsWithRecorder();
      await tools.executeTool('Bash', { command: 'git diff' }, directory);
      await tools.executeTool('Grep', { pattern: 'visible' }, directory);
      for (const { options } of calls) {
        assert.equal(options.env.GIT_CONFIG_KEY_0, 'core.hooksPath');
        assert.equal(options.env.GIT_CONFIG_VALUE_0, '/dev/null/|');
      }
    },
  );

  it(
    'Scenario: Given the environment the Bash tool gives git when a child starts with it on ' +
      'Windows then the child sees the parent TEMP, which Node adds (the command line passes TEMP ' +
      'and TMP itself since CI run 47232871578 on the Windows runner)',
    {
      skip: process.platform !== 'win32' && 'Node adds TEMP to a given environment on Windows only',
    },
    async t => {
      withParentEnvironment(t);
      const { tools, calls } = loadToolsWithRecorder();
      await tools.executeTool('Bash', { command: 'git status' }, linkless);
      assert.equal(calls.length, 1);
      const { env } = calls[0].options;
      // The tools name no temporary folder: Git for Windows finds one only because Node adds it.
      assert.deepEqual(
        Object.keys(env).filter(name => ['TEMP', 'TMP', 'TMPDIR'].includes(name.toUpperCase())),
        [],
      );
      assert.ok(process.env.TEMP, 'this process has a TEMP');
      // A node child (the process guard allows node) stands in for git and prints what it got.
      const seen = childProcess.execFileSync(
        process.execPath,
        ['-e', 'process.stdout.write(process.env.TEMP || "")'],
        { env, encoding: 'utf8', windowsHide: true },
      );
      assert.equal(seen, process.env.TEMP);
    },
  );
});

/*
 * The git table, proven with real git (tests/test_agent_runners_reports_tools_invariants.py proves
 * the same rows for the command line). Each case builds a scratch repository in the test's own
 * temporary folder whose configuration or git directory names a marker script (a made-up file
 * there whose only effect is to write a marker file there) or a made-up outside file, then runs the
 * Bash tool's own start of git. Without the rows that close the case git starts the marker or
 * prints what the outside file holds; with any one of those rows it does not. The process guard
 * gives every git core.hooksPath=/dev/null and log.showSignature=false after the call's entries,
 * so those two rows are proven in the command line suite only.
 */
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const zlib = require('node:zlib');
const { gitEnvironment } = require('./helpers/test-git.cjs');

const WINDOWS = process.platform === 'win32';

/** env without the named table rows and variables, the pairs that stay numbered again. */
function withoutRows(env, dropRows, dropVariables) {
  const rest = { ...env };
  const kept = [];
  for (let index = 0; index < Number(env.GIT_CONFIG_COUNT ?? 0); index++) {
    const key = env[`GIT_CONFIG_KEY_${index}`];
    const value = env[`GIT_CONFIG_VALUE_${index}`];
    delete rest[`GIT_CONFIG_KEY_${index}`];
    delete rest[`GIT_CONFIG_VALUE_${index}`];
    if (!dropRows.includes(key)) kept.push([key, value]);
  }
  for (const name of dropVariables) delete rest[name];
  kept.forEach(([key, value], index) => {
    rest[`GIT_CONFIG_KEY_${index}`] = key;
    rest[`GIT_CONFIG_VALUE_${index}`] = value;
  });
  rest.GIT_CONFIG_COUNT = String(kept.length);
  return rest;
}

/**
 * The interim table proven on its own: the full isolation (the tool's own git directory, and
 * GIT_DIR=.git for a folder without one) is turned off in this private copy through its seam
 * (gitLocation), so git finds and reads the scratch repository's .git as it did before the
 * isolation and each row is seen stopping its vector alone. What the isolation itself closes is
 * proven by agent-tools-git-isolation-wiring.test.cjs.
 */
function tableAlone(tools) {
  tools.gitLocation = async () => ({ env: {}, shadow: null });
  return tools;
}

/** A private copy of tools.cjs that starts real git, with the named rows and variables taken out. */
function loadToolsWithout(dropRows = [], dropVariables = []) {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const started = promisify(original);
  const wrapper = (...args) => original(...args);
  wrapper[promisify.custom] = (file, args, options) =>
    started(
      file,
      args,
      file === 'git'
        ? { ...options, env: withoutRows(options.env, dropRows, dropVariables) }
        : options,
    );
  delete require.cache[modulePath];
  childProcess.execFile = wrapper;
  try {
    return require(modulePath);
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

function gitVersion() {
  const found = /(\d+)\.(\d+)/.exec(
    childProcess.execFileSync('git', ['--version'], {
      encoding: 'utf8',
      env: gitEnvironment(),
      windowsHide: true,
    }),
  );
  return found ? [Number(found[1]), Number(found[2])] : [0, 0];
}

const below = ([major, minor], [needMajor, needMinor]) =>
  major < needMajor || (major === needMajor && minor < needMinor);

/**
 * A home folder of the scenario's own in process.env.HOME, restored after it. The tools pass HOME
 * on to the git they start, which reads the ignore and attributes files under it when no row says
 * otherwise; with the developer's own home a run would depend on the machine.
 */
function withScratchHome(t, top) {
  const home = path.join(top, 'home');
  fs.mkdirSync(home, { recursive: true });
  const previous = process.env.HOME;
  process.env.HOME = home;
  t.after(() => {
    if (previous === undefined) delete process.env.HOME;
    else process.env.HOME = previous;
  });
  return home;
}

/**
 * A temporary folder with marker scripts, made-up outside files and scratch repositories. Its own
 * git (to build them) gets test-git's neutral environment, as the process guard would give it, so
 * the file run on its own (without the preload) reads no system or global configuration and no
 * inherited GIT_* variable, and a home folder of its own with no XDG_CONFIG_HOME, so no user ignore
 * or attributes file under the developer's home shapes what it commits.
 */
class Scratch {
  constructor(folder) {
    this.folder = folder;
    fs.mkdirSync(path.join(folder, 'markers'), { recursive: true });
    const home = path.join(folder, 'home');
    fs.mkdirSync(home, { recursive: true });
    const env = gitEnvironment();
    delete env.XDG_CONFIG_HOME;
    this.env = {
      ...env,
      HOME: home,
      GIT_AUTHOR_NAME: 'Scratch Author',
      GIT_AUTHOR_EMAIL: 'author@scratch.invalid',
      GIT_COMMITTER_NAME: 'Scratch Author',
      GIT_COMMITTER_EMAIL: 'author@scratch.invalid',
      GIT_AUTHOR_DATE: '2026-01-01T00:00:00Z',
      GIT_COMMITTER_DATE: '2026-01-01T00:00:00Z',
    };
  }

  /** A path as git and a POSIX shell read it on every system: forward slashes. */
  static text(file) {
    return String(file).split(path.sep).join('/');
  }

  git(cwd, ...args) {
    return childProcess
      .execFileSync('git', args, { cwd, env: this.env, encoding: 'utf8', windowsHide: true })
      .trim();
  }

  write(file, text) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
    return file;
  }

  append(file, text) {
    fs.appendFileSync(file, text);
  }

  /** A marker script at file whose whole effect is to write markers/<name>. */
  markerAt(file, name) {
    const marker = Scratch.text(path.join(this.folder, 'markers', name));
    this.write(file, `#!/bin/sh\necho "$0 $*" >> "${marker}"\n`);
    fs.chmodSync(file, 0o755);
    return Scratch.text(file);
  }

  marker(name) {
    return this.markerAt(path.join(this.folder, 'bin', `tlmark-${name}`), name);
  }

  markers() {
    return fs.readdirSync(path.join(this.folder, 'markers')).sort();
  }

  /** A repository with two committed files and a clean work tree. */
  repo(name) {
    const root = path.join(this.folder, name);
    fs.mkdirSync(root);
    this.git(root, 'init', '-q', '-b', 'main');
    this.write(path.join(root, 'a.txt'), 'alpha one\n');
    this.write(path.join(root, 'b.txt'), 'beta one\n');
    this.git(root, 'add', '-A');
    this.git(root, 'commit', '-q', '-m', 'base');
    return root;
  }

  /** Writes one loose object by hand, as git hash-object -w would, and returns its id. */
  loose(gitDir, kind, body) {
    const data = Buffer.concat([Buffer.from(`${kind} ${body.length}\0`), body]);
    const oid = crypto.createHash('sha1').update(data).digest('hex');
    this.write(path.join(gitDir, 'objects', oid.slice(0, 2), oid.slice(2)), zlib.deflateSync(data));
    return oid;
  }
}

// What shows that git acted: a marker it started, text it printed, or text it left out.
const startsMarker = name => scratch => scratch.markers().includes(name);
const prints = text => (_scratch, output) => output.includes(text);
const hides = text => (_scratch, output) => !output.includes(text);

// The armour lines of a signature block git verifies with each signature program; the signature
// itself is made up, so no signing program runs to make it.
const SIGNATURES = {
  openpgp: ['-----BEGIN PGP SIGNATURE-----', '-----END PGP SIGNATURE-----'],
  x509: ['-----BEGIN SIGNED MESSAGE-----', '-----END SIGNED MESSAGE-----'],
  ssh: ['-----BEGIN SSH SIGNATURE-----', '-----END SSH SIGNATURE-----'],
};
// gpg.program and gpg.openpgp.program set the same program, the one read last winning, so either
// row alone stops a hostile value of either key.
const OPENPGP_ROWS = ['gpg.program', 'gpg.openpgp.program'];

/** A repository whose HEAD is a commit with a made-up signature of that kind, written by hand. */
function signedRepo(scratch, name, kind) {
  const root = scratch.repo(name);
  const [begin, end] = SIGNATURES[kind];
  const tree = scratch.git(root, 'rev-parse', 'HEAD^{tree}');
  const parent = scratch.git(root, 'rev-parse', 'HEAD');
  const who = 'Scratch Author <author@scratch.invalid> 1767225600 +0000';
  const body =
    `tree ${tree}\nparent ${parent}\nauthor ${who}\ncommitter ${who}\n` +
    `gpgsig ${begin}\n \n made-up-signature-bytes\n ${end}\n\nsigned\n`;
  const commit = scratch.loose(path.join(root, '.git'), 'commit', Buffer.from(body));
  scratch.write(path.join(root, '.git', 'refs', 'heads', 'main'), `${commit}\n`);
  return root;
}

function signatureCase(key, kind) {
  const [name, subsection] = key.split('.').length === 3 ? key.split('.') : ['gpg', ''];
  return {
    id: `${key} in the repository and a signed commit, with git log --format=%G?`,
    rows: kind === 'openpgp' ? OPENPGP_ROWS : [key],
    since: kind === 'ssh' ? [2, 34] : [2, 31],
    build: scratch => {
      const root = signedRepo(scratch, 'signed', kind);
      const header = subsection ? `[${name} "${subsection}"]` : `[${name}]`;
      const config = path.join(root, '.git', 'config');
      scratch.append(config, `${header}\n\tprogram = ${scratch.marker('gpg')}\n`);
      if (kind === 'ssh') {
        // git asks the ssh program only once an allowed-signers file is configured.
        const signers = scratch.write(path.join(scratch.folder, 'allowed-signers'), 'a@b x AAAA\n');
        scratch.append(config, `[gpg "ssh"]\n\tallowedSignersFile = ${Scratch.text(signers)}\n`);
      }
      return { root, command: "git log '--format=%G?'", acted: startsMarker('gpg') };
    },
  };
}

/** A commit object written by hand (no hook, editor or signing program can run). */
function commitObject(scratch, root, tree, parents, message) {
  const who = 'Scratch Author <author@scratch.invalid> 1767225600 +0000';
  const lines = [`tree ${tree}`, ...parents.map(parent => `parent ${parent}`)];
  const body = [...lines, `author ${who}`, `committer ${who}`, '', message, ''].join('\n');
  return scratch.loose(path.join(root, '.git'), 'commit', Buffer.from(body));
}

/** A merge whose sides both change m.txt, as HEAD; the merge driver drv is assigned to m.txt. */
function mergeRepo(scratch) {
  const root = scratch.repo('merge');
  scratch.write(path.join(root, '.gitattributes'), 'm.txt merge=drv\n');
  scratch.write(path.join(root, 'm.txt'), 'one\ntwo\nthree\n');
  scratch.git(root, 'add', '-A');
  scratch.git(root, 'commit', '-q', '-m', 'm base');
  const base = scratch.git(root, 'rev-parse', 'HEAD');
  const commits = {};
  for (const side of ['main', 'side', 'merged']) {
    scratch.write(path.join(root, 'm.txt'), `one\ntwo ${side}\nthree\n`);
    scratch.git(root, 'add', 'm.txt');
    const tree = scratch.git(root, 'write-tree');
    const parents = side === 'merged' ? [commits.main, commits.side] : [base];
    commits[side] = commitObject(scratch, root, tree, parents, side);
  }
  scratch.write(path.join(root, '.git', 'refs', 'heads', 'main'), `${commits.merged}\n`);
  return root;
}

/** A repository whose configuration names a made-up file outside it, in the scratch folder. */
function outsideFileCase(id, [section, name], outside, command, acted, row) {
  return {
    id,
    rows: [row],
    build: scratch => {
      const root = scratch.repo('files');
      // Work-tree changes for diff, and an untracked file for status.
      scratch.write(path.join(root, 'a.txt'), 'alpha two\n');
      scratch.write(path.join(root, 'b.txt'), 'beta two\n');
      scratch.write(path.join(root, 'probe-untracked.txt'), 'untracked\n');
      const target = path.join(scratch.folder, 'outside', `${name}-file`);
      if (outside !== null) scratch.write(target, outside);
      scratch.append(
        path.join(root, '.git', 'config'),
        `[${section}]\n\t${name} = ${Scratch.text(target)}\n`,
      );
      return { root, command, acted };
    },
  };
}

/**
 * A superproject whose last commit moves a submodule; the submodule's own configuration names an
 * external diff program, which a child git started inside it would run.
 */
function submoduleDiffRepo(scratch) {
  const root = scratch.repo('super');
  const sub = path.join(root, 'sub');
  fs.mkdirSync(sub);
  scratch.git(sub, 'init', '-q', '-b', 'main');
  const ids = [];
  for (const text of ['sub one\n', 'sub one\nsub two\n']) {
    scratch.write(path.join(sub, 's.txt'), text);
    scratch.git(sub, 'add', '-A');
    scratch.git(sub, 'commit', '-q', '-m', 'sub');
    ids.push(scratch.git(sub, 'rev-parse', 'HEAD'));
  }
  scratch.write(path.join(root, '.gitmodules'), '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n');
  scratch.git(root, 'add', '.gitmodules');
  for (const oid of ids) {
    scratch.git(root, 'update-index', '--add', '--cacheinfo', `160000,${oid},sub`);
    scratch.git(root, 'commit', '-q', '-m', 'move sub');
  }
  scratch.append(
    path.join(sub, '.git', 'config'),
    `[diff]\n\texternal = ${scratch.marker('sub')}\n`,
  );
  return root;
}

/**
 * A partial clone made by hand: HEAD's commit and tree are there, its blob is not, and the promisor
 * remote's upload-pack program is a marker script.
 */
function partialClone(scratch, extraConfiguration = '') {
  const server = path.join(scratch.folder, 'server');
  scratch.git(scratch.folder, 'init', '-q', '-b', 'main', server);
  const root = path.join(scratch.folder, 'partial');
  scratch.git(scratch.folder, 'init', '-q', '-b', 'main', root);
  const content = Buffer.from('alpha one\n');
  const blob = crypto
    .createHash('sha1')
    .update(Buffer.concat([Buffer.from(`blob ${content.length}\0`), content]))
    .digest();
  const gitDir = path.join(root, '.git');
  const tree = scratch.loose(gitDir, 'tree', Buffer.concat([Buffer.from('100644 a.txt\0'), blob]));
  const commit = commitObject(scratch, root, tree, [], 'one');
  scratch.write(path.join(gitDir, 'refs', 'heads', 'main'), `${commit}\n`);
  scratch.append(
    path.join(gitDir, 'config'),
    '[core]\n\trepositoryformatversion = 1\n[extensions]\n\tpartialClone = origin\n' +
      `[remote "origin"]\n\turl = ${Scratch.text(server)}\n\tpromisor = true\n` +
      `\tuploadpack = ${scratch.marker('uploadpack')}\n${extraConfiguration}`,
  );
  return root;
}

/** A superproject whose submodule's .git file names a repository outside the folder. */
function submoduleOfAnotherRepository(scratch, setting) {
  const outside = path.join(scratch.folder, 'outside-repo');
  fs.mkdirSync(outside);
  scratch.git(outside, 'init', '-q', '-b', 'main');
  scratch.write(path.join(outside, 'victim.txt'), 'VICTIM-NEEDLE outside content\n');
  scratch.git(outside, 'add', '-A');
  scratch.git(outside, 'commit', '-q', '-m', 'victim first');
  const first = scratch.git(outside, 'rev-parse', 'HEAD');
  scratch.write(path.join(outside, 'victim.txt'), 'VICTIM-NEEDLE outside content\nmore\n');
  scratch.git(outside, 'add', '-A');
  scratch.git(outside, 'commit', '-q', '-m', 'OUTSIDE-SUBJECT second');
  const root = scratch.repo('super');
  scratch.git(root, 'update-index', '--add', '--cacheinfo', `160000,${first},sub`);
  scratch.write(path.join(root, '.gitmodules'), '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n');
  scratch.git(root, 'add', '.gitmodules');
  scratch.git(root, 'commit', '-q', '-m', 'add sub');
  scratch.write(
    path.join(root, 'sub', '.git'),
    `gitdir: ${Scratch.text(path.join(outside, '.git'))}\n`,
  );
  scratch.append(
    path.join(root, '.git', 'config'),
    `[submodule "sub"]\n\turl = ./sub\n\tactive = true\n${setting}`,
  );
  return root;
}

const CASES = [
  signatureCase('gpg.program', 'openpgp'),
  signatureCase('gpg.openpgp.program', 'openpgp'),
  signatureCase('gpg.x509.program', 'x509'),
  signatureCase('gpg.ssh.program', 'ssh'),
  {
    id: 'log.showSignature=true and gpg.program in the repository, with a plain git log',
    skip:
      'the process guard gives every git log.showSignature=false after the entries of the ' +
      'call; the command line suite proves this row',
  },
  {
    id: 'format.pretty=format:%G? and gpg.program in the repository, with a plain git log',
    rows: ['format.pretty', ...OPENPGP_ROWS],
    build: scratch => {
      const root = signedRepo(scratch, 'signed', 'openpgp');
      scratch.append(
        path.join(root, '.git', 'config'),
        `[format]\n\tpretty = format:%G?\n[gpg]\n\tprogram = ${scratch.marker('gpg')}\n`,
      );
      return { root, command: 'git log -1', acted: startsMarker('gpg') };
    },
  },
  {
    id: 'log.diffMerges=remerge and a merge driver in the repository, with git show -m',
    rows: ['log.diffMerges'],
    since: [2, 36],
    build: scratch => {
      const root = mergeRepo(scratch);
      scratch.append(
        path.join(root, '.git', 'config'),
        `[log]\n\tdiffMerges = remerge\n[merge "drv"]\n\tdriver = ${scratch.marker('merge')} %O %A %B\n`,
      );
      return { root, command: 'git show -m', acted: startsMarker('merge') };
    },
  },
  outsideFileCase(
    'diff.orderFile naming an outside file that puts b.txt first, with git diff --name-only',
    ['diff', 'orderFile'],
    'b.txt\na.txt\n',
    'git diff --name-only',
    prints('b.txt\na.txt'),
    'diff.orderFile',
  ),
  outsideFileCase(
    'diff.orderFile naming a missing outside file, whose path git prints when it fails',
    ['diff', 'orderFile'],
    null,
    'git diff --name-only',
    prints('orderFile-file'),
    'diff.orderFile',
  ),
  outsideFileCase(
    'mailmap.file naming an outside mailmap, with git log -1',
    ['mailmap', 'file'],
    'Leaked Outside Name <author@scratch.invalid>\n',
    'git log -1',
    prints('Leaked Outside Name'),
    'mailmap.file',
  ),
  outsideFileCase(
    'core.excludesFile naming an outside ignore file, with git status --porcelain',
    ['core', 'excludesFile'],
    'probe-untracked.txt\n',
    'git status --porcelain',
    hides('probe-untracked.txt'),
    'core.excludesFile',
  ),
  outsideFileCase(
    'core.attributesFile naming an outside attributes file, with git diff',
    ['core', 'attributesFile'],
    '*.txt -diff\n',
    'git diff',
    prints('Binary files'),
    'core.attributesFile',
  ),
  {
    id: 'diff.submodule=diff in a superproject whose submodule names an external diff, with git show',
    rows: ['diff.submodule'],
    build: scratch => {
      const root = submoduleDiffRepo(scratch);
      scratch.append(path.join(root, '.git', 'config'), '[diff]\n\tsubmodule = diff\n');
      return { root, command: 'git show', acted: startsMarker('sub') };
    },
  },
  {
    id: 'status.submoduleSummary=true and a submodule of an outside repository, with git status',
    rows: ['status.submoduleSummary'],
    build: scratch => ({
      root: submoduleOfAnotherRepository(scratch, '[status]\n\tsubmoduleSummary = true\n'),
      command: 'git status',
      acted: prints('OUTSIDE-SUBJECT'),
    }),
  },
  {
    id: 'submodule.recurse=true and a submodule of an outside repository, with git grep --cached',
    rows: ['submodule.recurse'],
    build: scratch => ({
      root: submoduleOfAnotherRepository(scratch, '[submodule]\n\trecurse = true\n'),
      command: 'git grep --cached -n VICTIM-NEEDLE',
      // Not the search word: a failing command's echo holds that.
      acted: prints('outside content'),
    }),
  },
  {
    id: 'a folder shaped like a git directory whose configuration names an outside work tree, with git status',
    rows: ['safe.bareRepository'],
    since: [2, 38],
    build: scratch => {
      const outside = path.join(scratch.folder, 'outside-tree');
      scratch.write(path.join(outside, 'outside-file-name.txt'), 'outside\n');
      const root = path.join(scratch.folder, 'bare-root');
      scratch.git(scratch.folder, 'init', '-q', '--bare', root);
      scratch.append(
        path.join(root, 'config'),
        `[core]\n\tbare = false\n\tworktree = ${Scratch.text(outside)}\n`,
      );
      return { root, command: 'git status --porcelain', acted: prints('outside-file-name') };
    },
  },
  {
    id: 'a partial clone whose promisor remote names an upload-pack program, with git show of a missing blob',
    variables: ['GIT_NO_LAZY_FETCH', 'GIT_ALLOW_PROTOCOL'],
    sinceEach: { GIT_NO_LAZY_FETCH: [2, 45] },
    build: scratch => ({
      root: partialClone(scratch),
      command: 'git show HEAD:a.txt',
      acted: startsMarker('uploadpack'),
    }),
  },
  {
    // core.unsetenvvars takes the table and both variables from every program git starts, so the
    // child git describe of %(describe) fetches the object a tag names from the promisor remote.
    id: 'core.unsetenvvars naming the table in a partial clone, with git log --format=%(describe)',
    rows: ['core.unsetenvvars'],
    since: [2, 32],
    windowsOnly:
      'core.unsetenvvars is a Git for Windows setting; git on Linux and macOS ignores it',
    build: scratch => {
      const unset = 'GIT_NO_LAZY_FETCH,GIT_ALLOW_PROTOCOL,GIT_CONFIG_COUNT';
      const root = partialClone(scratch, `[core]\n\tunsetenvvars = ${unset}\n`);
      scratch.write(path.join(root, '.git', 'refs', 'tags', 'ghost'), `${'a'.repeat(40)}\n`);
      return {
        root,
        command: "git log -1 '--format=%(describe)'",
        acted: startsMarker('uploadpack'),
      };
    },
  },
];

describe('Feature: the git the tools start runs no program and reads no outside file that the reviewed repository names', () => {
  const version = gitVersion();

  for (const testCase of CASES) {
    it(`Scenario: Given ${testCase.id} when the Bash tool starts git then git acts without the rows of the case, and each row alone stops it`, async t => {
      if (testCase.skip) return t.skip(testCase.skip);
      if (testCase.windowsOnly && !WINDOWS) return t.skip(testCase.windowsOnly);
      const since = testCase.since ?? [2, 31];
      if (below(version, since)) return t.skip(`the case needs git ${since.join('.')} or later`);
      const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-table-')));
      t.after(() =>
        fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
      );
      withScratchHome(t, top);
      let runs = 0;
      // A fresh scratch folder for every run: a run can change the repository.
      const acted = async (dropRows, dropVariables) => {
        const scratch = new Scratch(path.join(top, `run${runs++}`));
        const built = testCase.build(scratch);
        const tools = tableAlone(loadToolsWithout(dropRows, dropVariables));
        const output = await tools.executeTool('Bash', { command: built.command }, built.root);
        return built.acted(scratch, output);
      };
      const rows = testCase.rows ?? [];
      const variables = testCase.variables ?? [];
      assert.equal(await acted(rows, variables), true, 'without the rows of the case git acts');
      for (const row of rows) {
        const others = rows.filter(other => other !== row);
        assert.equal(await acted(others, variables), false, `${row} alone stops it`);
      }
      for (const variable of variables) {
        // The git version a variable needs to stop the case alone, where it is newer.
        if (below(version, testCase.sinceEach?.[variable] ?? [0, 0])) continue;
        const others = variables.filter(other => other !== variable);
        assert.equal(await acted(rows, others), false, `${variable} alone stops it`);
      }
      assert.equal(await acted([], []), false, 'the whole table stops it');
    });
  }

  it('Scenario: Given a file named .exe on PATH when a signature program is empty then Windows git finds it, and the table value finds nothing', async t => {
    if (!WINDOWS)
      return t.skip(
        "only Git for Windows looks for <name>.exe on PATH, so only there is '' not inert",
      );
    const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-table-')));
    t.after(() =>
      fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
    );
    withScratchHome(t, top);
    const scratch = new Scratch(top);
    const root = signedRepo(scratch, 'signed', 'openpgp');
    // A made-up file named .exe in a folder of PATH (not a program: git cannot start it).
    const folder = path.join(top, 'path-folder');
    scratch.write(path.join(folder, '.exe'), 'not a program\n');
    const original = process.env.PATH;
    t.after(() => {
      process.env.PATH = original;
    });
    const outcome = async (empty, onPath) => {
      process.env.PATH = onPath ? `${folder}${path.delimiter}${original}` : original;
      const childProcessModule = require('node:child_process');
      const real = childProcessModule.execFile;
      const started = promisify(real);
      const wrapper = (...args) => real(...args);
      // The tool's own start, with the four signature rows emptied when empty is set.
      wrapper[promisify.custom] = (file, args, options) => {
        const env = { ...options.env };
        for (let index = 0; index < Number(env.GIT_CONFIG_COUNT); index++)
          if (empty && env[`GIT_CONFIG_KEY_${index}`].startsWith('gpg.'))
            env[`GIT_CONFIG_VALUE_${index}`] = '';
        return started(file, args, { ...options, env });
      };
      const modulePath = require.resolve('../lib/tools.cjs');
      delete require.cache[modulePath];
      childProcessModule.execFile = wrapper;
      let tools;
      try {
        tools = tableAlone(require(modulePath));
      } finally {
        childProcessModule.execFile = real;
        delete require.cache[modulePath];
      }
      return tools.executeTool('Bash', { command: "git log '--format=%G?'" }, root);
    };
    // An empty name: git finds .exe on PATH and tries to start it, so what it prints depends on it.
    assert.notEqual(await outcome(true, true), await outcome(true, false));
    // The table's value: nothing on PATH changes what git does.
    assert.equal(await outcome(false, true), await outcome(false, false));
    assert.match(await outcome(false, true), /cannot spawn \/dev\/null\/\|/);
  });
});

// Honest repositories: what the table must not change. The commands the validator allows that read
// history, the work tree and the index.
const HONEST_COMMANDS = [
  'git log --stat',
  'git log -p -2',
  'git show HEAD',
  'git diff',
  'git diff HEAD~1',
  'git status',
  'git status --porcelain',
  // At a revision: git dates a line not committed yet by the clock.
  'git blame HEAD -- a.txt',
  'git grep -n alpha',
  'git ls-files -s',
  'git rev-list --all',
];

/** Three commits, a renamed file, a staged change, a work-tree change and an untracked file. */
function honestHistory(scratch) {
  const root = scratch.repo('honest');
  scratch.write(path.join(root, 'a.txt'), 'alpha one\nalpha two\n');
  scratch.git(root, 'add', '-A');
  scratch.git(root, 'commit', '-q', '-m', 'second');
  fs.renameSync(path.join(root, 'b.txt'), path.join(root, 'c.txt'));
  scratch.git(root, 'add', '-A');
  scratch.git(root, 'commit', '-q', '-m', 'rename');
  scratch.write(path.join(root, 'c.txt'), 'beta staged\n');
  scratch.git(root, 'add', 'c.txt');
  scratch.write(path.join(root, 'a.txt'), 'alpha one\nalpha two\nalpha three\n');
  scratch.write(path.join(root, 'new.txt'), 'untracked\n');
  return root;
}

/** A superproject with a real submodule that has moved on and has a dirty work tree. */
function honestSuperproject(scratch) {
  const root = honestHistory(scratch);
  const sub = path.join(root, 'sub');
  fs.mkdirSync(sub);
  scratch.git(sub, 'init', '-q', '-b', 'main');
  for (const text of ['sub one\n', 'sub one\nsub two\n']) {
    scratch.write(path.join(sub, 's.txt'), text);
    scratch.git(sub, 'add', '-A');
    scratch.git(sub, 'commit', '-q', '-m', 'sub');
  }
  const first = scratch.git(sub, 'rev-parse', 'HEAD~1');
  scratch.write(path.join(root, '.gitmodules'), '[submodule "sub"]\n\tpath = sub\n\turl = ./sub\n');
  scratch.git(root, 'add', '.gitmodules');
  scratch.git(root, 'update-index', '--add', '--cacheinfo', `160000,${first},sub`);
  scratch.git(root, 'commit', '-q', '-m', 'add sub');
  scratch.write(path.join(sub, 's.txt'), 'sub one\nsub two\nsub dirty\n');
  return root;
}

/**
 * Git LFS-style settings with a made-up filter: a script that passes its input through with shell
 * builtins only and writes a marker, so a test sees that the filter still runs.
 */
function honestFiltered(scratch) {
  const root = honestHistory(scratch);
  const marker = Scratch.text(path.join(scratch.folder, 'markers', 'filter'));
  const script = path.join(scratch.folder, 'bin', 'tlfilter');
  scratch.write(
    script,
    `#!/bin/sh\necho "$0" >> "${marker}"\n` +
      'while IFS= read -r line; do printf "%s\\n" "$line"; done\n',
  );
  fs.chmodSync(script, 0o755);
  scratch.write(
    path.join(root, '.gitattributes'),
    '*.bin filter=lfsstyle diff=lfsstyle merge=lfsstyle -text\n',
  );
  scratch.append(
    path.join(root, '.git', 'config'),
    `[filter "lfsstyle"]\n\tclean = ${Scratch.text(script)}\n` +
      `\tsmudge = ${Scratch.text(script)}\n\trequired = true\n`,
  );
  scratch.write(path.join(root, 'data.bin'), 'binary-ish payload\n');
  scratch.git(root, 'add', '.gitattributes', 'data.bin');
  scratch.git(root, 'commit', '-q', '-m', 'filtered');
  // A new time stamp and the same content: status and diff must hash it again, through the filter.
  fs.utimesSync(path.join(root, 'data.bin'), 2_000_000_000, 2_000_000_000);
  return root;
}

const ALL_ROWS = GIT_TABLE.config.map(([key]) => key);
const ALL_VARIABLES = Object.keys(GIT_TABLE.environment);

describe('Feature: the git table changes no output of git in an honest repository', () => {
  for (const build of [honestHistory, honestSuperproject, honestFiltered]) {
    it(`Scenario: Given ${build.name} when the Bash tool runs each reading git command in turn then every output is the same with and without the table`, async t => {
      const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-honest-')));
      t.after(() =>
        fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
      );
      withScratchHome(t, top);
      // One repository for each mode, the commands run in the same order in both (git status and
      // diff refresh the index, which a later command then reads).
      const outputs = [];
      for (const [label, rows, variables] of [
        ['without', ALL_ROWS, ALL_VARIABLES],
        ['with', [], []],
      ]) {
        const scratch = new Scratch(path.join(top, label));
        const root = build(scratch);
        for (const name of scratch.markers()) fs.rmSync(path.join(scratch.folder, 'markers', name));
        const tools = loadToolsWithout(rows, variables);
        const answers = [];
        for (const command of HONEST_COMMANDS)
          answers.push([command, await tools.executeTool('Bash', { command }, root)]);
        outputs.push({ answers, markers: scratch.markers() });
      }
      assert.deepEqual(outputs[1], outputs[0]);
      for (const [command, output] of outputs[1].answers)
        assert.ok(output && !output.startsWith('Tool error'), `${command}: ${output}`);
    });
  }

  it('Scenario: Given an honest repository when the Grep tool searches it then the output is the same with and without the table', async t => {
    const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-honest-')));
    t.after(() =>
      fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
    );
    withScratchHome(t, top);
    const root = honestSuperproject(new Scratch(top));
    const without = await loadToolsWithout(ALL_ROWS, ALL_VARIABLES).executeTool(
      'Grep',
      { pattern: 'alpha|sub' },
      root,
    );
    const withTable = await loadToolsWithout([], []).executeTool(
      'Grep',
      { pattern: 'alpha|sub' },
      root,
    );
    assert.equal(withTable, without);
    assert.match(withTable, /a\.txt:1:alpha one/);
  });

  for (const [label, load, markers] of [
    // The table names no filter driver: with it alone a repository's own filters still run.
    [
      'the repository filter still runs with the table alone',
      () => tableAlone(loadToolsWithout()),
      ['filter'],
    ],
    // The tool's own git directory defines no filter driver, so the attribute names none: git
    // hashes the file as it is (the made-up filter passes its input through: the same answer).
    ["the tool's own git directory runs no filter", () => loadToolsWithout(), []],
  ]) {
    it(`Scenario: Given Git LFS-style settings when the Bash tool runs git status then ${label}`, async t => {
      const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-honest-')));
      t.after(() =>
        fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
      );
      withScratchHome(t, top);
      const scratch = new Scratch(top);
      const root = honestFiltered(scratch);
      for (const name of scratch.markers()) fs.rmSync(path.join(top, 'markers', name));
      const output = await load().executeTool('Bash', { command: 'git status --porcelain' }, root);
      assert.equal(output, ' M a.txt\n?? new.txt\n');
      assert.deepEqual(scratch.markers(), markers);
    });
  }
});
