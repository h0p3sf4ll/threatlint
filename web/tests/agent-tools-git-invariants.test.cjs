'use strict';

/**
 * Feature: every git the Workbench's review tools start reads a git directory the tool set.
 *
 * The full git isolation holds three invariants (plan step 14): every git the Bash and Grep tools
 * start carries a GIT_DIR the tool set (the tool's own generation for a folder with a .git, '.git'
 * for a folder without one, an empty folder of the tool's own for the Grep tool) with the
 * environment of the one builder (tools.cjs gitEnvironment: the two network variables and only the
 * two configuration pairs that leave the user's own ignore and attributes files unread); the
 * builder's own git names the generation; and no other place in the tools'
 * sources starts a program. Mutation rows show that each check fails when the code it guards is
 * broken: GIT_DIR taken away, or a second place that starts git. A private copy of tools.cjs whose
 * execFile is a recorder stands in for every process, so no program starts.
 */
const { describe, it, beforeEach, afterEach } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const { loadRecordedTools } = require('./helpers/tools-recorder.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const acorn = require('acorn');

const LIB = path.join(__dirname, '..', 'lib');
// Every place in the tools' sources that starts a program, and why: a closed list. A new place that
// starts git (or anything else) fails the first scenario below, and must either go through
// startProgram with an environment from gitEnvironment or be added here with its reason.
const PROCESS_STARTS = {
  'tools.cjs startProgram': 'every program the Bash and Grep tools start',
  'git-shadow.cjs runGit': "the builder's own git; GIT_DIR names the generation",
  'git-shadow.cjs runIcacls':
    "icacls by its bare name on Windows, at each builder's first use: the base folder's explicit entries removed (icacls /reset), its owner-only access list, then its read-back (icacls /save); the private folder's read-back, and its grant when it is made or was left with another list; the access lists of the folders above the private folder and of the temporary folder and the folders above it, read into the private folder (icacls /save); and for private-folder.cjs, the list of a data folder outside the profile, given when the Workbench makes the folder and PowerShell cannot, and removed again when it does not let the Workbench in",
  'git-shadow.cjs systemProgramOutput':
    "a program of Windows by its absolute path under SystemRoot: whoami, once at each builder's first use, for the user's SID, which the private parent's rule compares with each access list, and private-folder.cjs with a data folder's; and for private-folder.cjs alone, never the builder, two fixed PowerShell commands: one makes a data folder outside the profile with its access list, and one reads who owns such a folder and the folders above it, and their access lists, when the Workbench makes the folder and when it starts",
};
const STARTERS = new Set([
  'execFile',
  'execFileAsync',
  'execFileSync',
  'spawn',
  'spawnSync',
  'exec',
  'execSync',
  'fork',
]);

/** Every node of an acorn tree, each with the name of the innermost named function around it. */
function* nodesWithFunction(node, name = '<module>') {
  if (!node || typeof node.type !== 'string') return;
  let inner = name;
  if ((node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression') && node.id)
    inner = node.id.name;
  yield [node, inner];
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) for (const child of value) yield* nodesWithFunction(child, inner);
    else if (value && typeof value.type === 'string') yield* nodesWithFunction(value, inner);
  }
}

const parse = source => acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script' });

/** '<file> <function>' of every call that starts a program, in the given sources. */
function processStarts(sources) {
  const found = new Set();
  for (const [file, source] of Object.entries(sources))
    for (const [node, name] of nodesWithFunction(parse(source))) {
      if (node.type !== 'CallExpression') continue;
      const callee = node.callee;
      // A member call counts on the child_process module only (a regular expression's .exec does
      // not start a program): require('node:child_process').x(...) or childProcess.x(...).
      const ofChildProcess =
        callee.type === 'MemberExpression' &&
        !callee.computed &&
        ((callee.object.type === 'Identifier' &&
          ['childProcess', 'child_process', 'cp'].includes(callee.object.name)) ||
          (callee.object.type === 'CallExpression' &&
            callee.object.callee.name === 'require' &&
            /child_process$/.test(callee.object.arguments[0]?.value ?? '')));
      const called =
        callee.type === 'Identifier' ? callee.name : ofChildProcess ? callee.property.name : '';
      if (STARTERS.has(called)) found.add(`${file} ${name}`);
    }
  return found;
}

const realSources = () =>
  Object.fromEntries(
    ['tools.cjs', 'git-shadow.cjs'].map(file => [
      file,
      fs.readFileSync(path.join(LIB, file), 'utf8'),
    ]),
  );

/** A private copy of tools.cjs whose execFile records each start and answers "ok". */
const loadTools = () => loadRecordedTools({ raw: true });

/** Every git start carries a GIT_DIR the tool set and the environment of the one builder. */
function checkGitStarts(calls, gitDirs) {
  const starts = calls.filter(call => call.file === 'git');
  assert.ok(starts.length, 'no git started');
  for (const { options } of starts) {
    const { env } = options;
    assert.ok(gitDirs(env.GIT_DIR), `GIT_DIR ${env.GIT_DIR} is not the tool's`);
    assert.equal(env.GIT_NO_LAZY_FETCH, '1');
    assert.equal(env.GIT_ALLOW_PROTOCOL, 'none');
    const pairs = Object.entries(env).filter(([name]) =>
      /^GIT_CONFIG_(COUNT|KEY_|VALUE_)/.test(name),
    );
    assert.deepEqual(Object.fromEntries(pairs), {
      GIT_CONFIG_COUNT: '2',
      GIT_CONFIG_KEY_0: 'core.excludesFile',
      GIT_CONFIG_VALUE_0: '',
      GIT_CONFIG_KEY_1: 'core.attributesFile',
      GIT_CONFIG_VALUE_1: '',
    });
  }
}

function write(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

/** A repository written by hand: HEAD, one ref, an empty object store, no index (no git starts). */
function handMadeRepository(base) {
  const root = path.join(base, 'repo');
  write(path.join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  write(path.join(root, '.git', 'refs', 'heads', 'main'), `${'a'.repeat(40)}\n`);
  fs.mkdirSync(path.join(root, '.git', 'objects'), { recursive: true });
  write(path.join(root, 'a.txt'), 'alpha\n');
  return fs.realpathSync(root);
}

const COMMANDS = ["git log -1 '--format=%s'", 'git status --porcelain', 'git diff HEAD'];

let folder;
beforeEach(() => {
  folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-invariants-')));
});
afterEach(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 20 }));

describe('Feature: the places in the tools that start a program', () => {
  it('Scenario: Given the tools sources when every process start is found then they are the closed list', () => {
    assert.deepEqual([...processStarts(realSources())].sort(), Object.keys(PROCESS_STARTS).sort());
  });

  it('Scenario: Given a second place that starts git when the sources are read then it is found', () => {
    const sources = realSources();
    sources['tools.cjs'] +=
      "\nfunction anotherGit(root) {\n  return require('node:child_process').execFileSync('git', ['log'], { cwd: root });\n}\n";
    const extra = [...processStarts(sources)].filter(start => !(start in PROCESS_STARTS));
    assert.deepEqual(extra, ['tools.cjs anotherGit']);
  });

  it('Scenario: Given the calls of startProgram when they are read then only the Grep and Bash tools start programs, git with the builder environment', () => {
    const source = realSources()['tools.cjs'];
    const calls = [...nodesWithFunction(parse(source))].filter(
      ([node]) =>
        node.type === 'CallExpression' &&
        node.callee.type === 'Identifier' &&
        node.callee.name === 'startProgram',
    );
    assert.deepEqual(calls.map(([, name]) => name).sort(), ['bashTool', 'grepBatches']);
    for (const [node] of calls) {
      const env = node.arguments[2].properties.find(property => property.key.name === 'env');
      assert.match(source.slice(env.value.start, env.value.end), /gitEnvironment\(/);
    }
  });
});

describe('Feature: every git the tools start reads a git directory the tool set', () => {
  for (const command of COMMANDS) {
    it(`Scenario: Given a repository when the Bash tool runs ${command} then GIT_DIR is the tool own generation`, async () => {
      const root = handMadeRepository(folder);
      const { tools, calls } = loadTools();
      await tools.executeTool('Bash', { command }, root);
      const shadow = await tools.gitShadowFor(root);
      checkGitStarts(calls, gitDir => gitDir === shadow.gitDir);
      assert.equal(calls[0].options.env.GIT_WORK_TREE, root);
    });

    it(`Scenario: Given a folder without .git when the Bash tool runs ${command} then GIT_DIR is .git`, async () => {
      write(path.join(folder, 'plain', 'a.txt'), 'alpha\n');
      const { tools, calls } = loadTools();
      await tools.executeTool('Bash', { command }, path.join(folder, 'plain'));
      checkGitStarts(calls, gitDir => gitDir === '.git');
    });
  }

  for (const shape of ['a repository', 'a folder without .git']) {
    it(`Scenario: Given ${shape} when the Grep tool searches then GIT_DIR is an empty folder of the tool own`, async () => {
      const root =
        shape === 'a repository'
          ? handMadeRepository(folder)
          : (write(path.join(folder, 'plain', 'a.txt'), 'alpha\n'), path.join(folder, 'plain'));
      const { tools, calls } = loadTools();
      await tools.executeTool('Grep', { pattern: 'alpha' }, root);
      checkGitStarts(
        calls,
        gitDir =>
          typeof gitDir === 'string' &&
          fs.readdirSync(gitDir).length === 0 &&
          path
            .relative(fs.realpathSync.native(root), fs.realpathSync.native(gitDir))
            .startsWith('..'),
      );
    });
  }

  it('Scenario: Given GIT_DIR taken from the environment when the Bash tool starts git then the check fails', async () => {
    write(path.join(folder, 'plain', 'a.txt'), 'alpha\n');
    const { tools, calls } = loadTools();
    tools.gitLocation = async () => ({ env: {}, shadow: null });
    await tools.executeTool('Bash', { command: 'git log -1' }, path.join(folder, 'plain'));
    assert.throws(
      () => checkGitStarts(calls, gitDir => gitDir === '.git'),
      /GIT_DIR undefined is not the tool's/,
    );
  });
});
