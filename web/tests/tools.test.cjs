'use strict';
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isCommandSafe, safeResolvePath, executeTool } = require('../lib/tools.cjs');
const { startedArguments } = require('./helpers/windows-command-line.cjs');

let directory, outside;
before(() => {
  directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tool-tests-'));
  outside = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-outside-'));
  fs.mkdirSync(path.join(directory, 'src'));
  fs.writeFileSync(
    path.join(directory, 'src/example.js'),
    'const name = "visible";\nmodule.exports = name;\n',
  );
  fs.writeFileSync(path.join(directory, 'src/example[1].js'), 'literal-path-target\n');
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'outside-secret');
  fs.symlinkSync(outside, path.join(directory, 'escape'));
});
after(() => {
  fs.rmSync(directory, { recursive: true, force: true });
  fs.rmSync(outside, { recursive: true, force: true });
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
      assert.equal(await tools.executeTool('Bash', { command }, directory), 'ok\n');
      assert.equal(calls.length, 1);
      assert.equal(calls[0].file, 'git');
      assert.deepEqual(calls[0].args, [...GIT_PREFIX, ...words]);
      assert.deepEqual(calls[0].options.env, { ...bashEnvironment(HOME), ...tableEnvironment() });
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
    assert.deepEqual(calls[0].options.env, { ...grepEnvironment(HOME), ...tableEnvironment() });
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
});
