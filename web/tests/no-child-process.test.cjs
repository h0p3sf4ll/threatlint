'use strict';

// Every scenario that starts or refuses a program runs in its own node process with the guard
// preloaded, so a refusal provoked here never lands on this test process's record. Refused
// programs never start: the guard throws before Node spawns anything.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const GUARD = path.join(__dirname, 'helpers', 'no-child-process.cjs');
const CODE = 'ERR_TEST_PROCESS_BLOCKED';

function childEnv(extra = {}) {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT; // a nested node --test would otherwise report to this runner
  delete env.NODE_OPTIONS;
  delete env.THREATLINT_TEST_PROCESS_LOG;
  return Object.assign(env, extra);
}

/**
 * Runs lines of JavaScript in a child with the guard preloaded; the program prints JSON last. The
 * program goes in a file, not on the command line: some endpoint protection refuses to start a
 * process whose command line spells several CLI invocations.
 */
function runGuarded(lines, extraEnv) {
  const program = [
    "const cp = require('node:child_process');",
    "const util = require('node:util');",
    `const guard = require(${JSON.stringify(GUARD)});`,
    'const out = {};',
    'function attempt(fn) { try { fn(); return null; } catch (error) { return { code: error.code, message: error.message, programs: error.programs }; } }',
    ...lines,
  ].join('\n');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-'));
  const file = path.join(dir, 'scenario.cjs');
  fs.writeFileSync(file, program);
  let child;
  try {
    child = spawnSync(process.execPath, ['--require', GUARD, file], {
      encoding: 'utf8',
      env: childEnv(extraEnv),
      timeout: 60_000,
      windowsHide: true,
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  if (child.error) throw child.error;
  const last = child.stdout.trim().split('\n').pop() || '{}';
  let result = {};
  try {
    result = JSON.parse(last);
  } catch {
    // The assertions below report stdout and stderr.
  }
  return { status: child.status, stdout: child.stdout, stderr: child.stderr, result };
}

describe('Feature: the child-process guard refuses programs that are not on the allow-list', () => {
  it('Scenario: Given the guard when execFile starts semgrep and the error is caught then it names semgrep and the process still exits non-zero', () => {
    const run = runGuarded([
      "out.error = attempt(() => cp.execFile('semgrep', ['--version'], () => {}));",
      'out.refusals = guard.refusals;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.result.error?.code, CODE, run.stderr);
    assert.match(run.result.error.message, /'semgrep'/);
    assert.match(run.result.error.message, /semgrep --version/);
    assert.deepEqual(run.result.refusals, [
      { api: 'spawn', command: 'semgrep --version', programs: ['semgrep'] },
    ]);
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, new RegExp(`${CODE}: .*1 program`));
    assert.match(run.stderr, /semgrep \(spawn: semgrep --version\)/);
  });

  it('Scenario: Given the guard when spawnSync starts docker, semgrep, gh, py, python, aws, claude or codex in any spelling then each is refused by name', () => {
    const files = [
      'docker',
      '/usr/local/bin/semgrep',
      'GH.EXE',
      'py',
      'C:\\Python312\\python.exe',
      'python3',
      'aws.cmd',
      'claude.cmd',
      'Codex.exe',
    ];
    const run = runGuarded([
      `out.errors = ${JSON.stringify(files)}.map(file => attempt(() => cp.spawnSync(file, ['--version'])));`,
      'guard.takeRefusals();',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    const named = ['docker', 'semgrep', 'gh', 'py', 'python', 'python3', 'aws', 'claude', 'codex'];
    assert.deepEqual(
      run.result.errors.map(error => error?.programs),
      named.map(name => [name]),
    );
    for (const [index, name] of named.entries()) {
      assert.equal(run.result.errors[index].code, CODE);
      assert.match(run.result.errors[index].message, new RegExp(`'${name}'`));
    }
  });

  it('Scenario: Given the guard when each child_process function starts a refused program then every one of the seven is refused', () => {
    const run = runGuarded([
      "guard.restrict(['git']);",
      'out.errors = {',
      "  spawn: attempt(() => cp.spawn('aws', ['s3', 'ls'])),",
      "  spawnSync: attempt(() => cp.spawnSync('aws', ['s3', 'ls'])),",
      "  exec: attempt(() => cp.exec('aws s3 ls', () => {})),",
      "  execSync: attempt(() => cp.execSync('aws s3 ls')),",
      "  execFile: attempt(() => cp.execFile('aws', ['s3', 'ls'], () => {})),",
      "  execFileSync: attempt(() => cp.execFileSync('aws', ['s3', 'ls'])),",
      "  fork: attempt(() => cp.fork('missing-module.cjs')),",
      '};',
      'guard.takeRefusals();',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    for (const [api, error] of Object.entries(run.result.errors)) {
      assert.equal(error?.code, CODE, `${api} was not refused`);
      assert.deepEqual(error.programs, [api === 'fork' ? 'node' : 'aws'], api);
    }
  });

  it('Scenario: Given the guard when a shell string runs gh, codex, docker, semgrep or aws then the first word of each command is refused, not the shell', () => {
    const run = runGuarded([
      'out.errors = [',
      "  attempt(() => cp.exec('gh auth token', () => {})),",
      "  attempt(() => cp.spawn('codex', ['login', 'status'], { shell: true })),",
      "  attempt(() => cp.execSync('git status && DEBUG=1 docker ps')),",
      "  attempt(() => cp.spawnSync('sh', ['-c', 'semgrep scan --config auto'])),",
      "  attempt(() => cp.spawnSync('cmd.exe', ['/d', '/s', '/c', '\"aws sts get-caller-identity\"'])),",
      '];',
      'guard.takeRefusals();',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(
      run.result.errors.map(error => error?.programs),
      [['gh'], ['codex'], ['docker'], ['semgrep'], ['aws']],
    );
    // exec, execFile, spawn and fork are all reported as spawn, with the command Node built.
    assert.match(run.result.errors[0].message, /[(]spawn: .*gh auth token/);
  });

  it('Scenario: Given the default allow-list when git and node start then they run and are recorded, not refused', () => {
    const run = runGuarded([
      "const git = cp.spawnSync('git', ['--version'], { encoding: 'utf8' });",
      "const node = cp.spawnSync(process.execPath, ['-e', 'process.stdout.write(String(1 + 1))'], { encoding: 'utf8' });",
      'out.git = git.status; out.node = node.stdout;',
      'out.calls = guard.calls.map(call => ({ programs: call.programs, refused: call.refused }));',
      'out.allow = guard.DEFAULT_ALLOW;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.result.git, 0);
    assert.equal(run.result.node, '2');
    assert.deepEqual(run.result.allow, ['node', 'git']);
    assert.deepEqual(run.result.calls, [
      { programs: ['git'], refused: false },
      { programs: ['node'], refused: false },
    ]);
  });

  it('Scenario: Given restrict with one absolute path when that file starts then it runs, and the same program by name or any other program is refused', () => {
    const run = runGuarded([
      'guard.restrict([process.execPath]);',
      "out.byPath = cp.spawnSync(process.execPath, ['-e', '0']).status;",
      "out.byName = attempt(() => cp.spawnSync('node', ['-e', '0']));",
      "out.git = attempt(() => cp.spawnSync('git', ['--version']));",
      'out.allow = guard.allow;',
      'guard.takeRefusals();',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.result.byPath, 0);
    assert.deepEqual(run.result.byName?.programs, ['node']);
    assert.deepEqual(run.result.git?.programs, ['git']);
    assert.equal(run.result.allow.length, 1);
  });

  it('Scenario: Given util.promisify(execFile) and promisify(exec) captured after the preload when they run a refused program then the promises reject with the guard error', () => {
    const run = runGuarded([
      'const execFile = util.promisify(cp.execFile);',
      'const exec = util.promisify(cp.exec);',
      '(async () => {',
      '  const results = [];',
      "  for (const start of [() => execFile('semgrep', ['--version']), () => exec('py -m semgrep --version')]) {",
      '    let promise;',
      '    try { promise = start(); } catch (error) { results.push({ threw: error.code }); continue; }',
      '    await promise.then(() => results.push({ ran: true }), error => results.push({ rejected: error.code, programs: error.programs }));',
      '  }',
      '  guard.takeRefusals();',
      '  console.log(JSON.stringify({ results }));',
      '})();',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.results, [
      { rejected: CODE, programs: ['semgrep'] },
      { rejected: CODE, programs: ['py'] },
    ]);
  });

  it('Scenario: Given a refusal taken off the record with takeRefusals when the process exits then the exit code is 0', () => {
    const run = runGuarded([
      "attempt(() => cp.spawnSync('gh', ['auth', 'token']));",
      'out.taken = guard.takeRefusals().length;',
      'out.left = guard.refusals.length;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, { taken: 1, left: 0 });
    assert.doesNotMatch(run.stderr, new RegExp(CODE));
  });

  it('Scenario: Given THREATLINT_TEST_PROCESS_LOG names a file when programs start or are refused then each call is appended as one JSON line', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const log = path.join(dir, 'calls.jsonl');
    const run = runGuarded(
      [
        "cp.spawnSync('git', ['--version']);",
        "attempt(() => cp.spawnSync('docker', ['ps']));",
        'guard.takeRefusals();',
        'console.log(JSON.stringify(out));',
      ],
      { THREATLINT_TEST_PROCESS_LOG: log },
    );
    assert.equal(run.status, 0, run.stderr);
    const lines = fs
      .readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(line => JSON.parse(line));
    assert.deepEqual(
      lines.map(({ api, command, programs, refused }) => ({ api, command, programs, refused })),
      [
        { api: 'spawnSync', command: 'git --version', programs: ['git'], refused: false },
        { api: 'spawnSync', command: 'docker ps', programs: ['docker'], refused: true },
      ],
    );
    assert.ok(lines.every(line => Number.isInteger(line.pid)));
  });

  it('Scenario: Given restrict is passed something other than names or paths when it is called then it throws and the list is unchanged', () => {
    const run = runGuarded([
      "out.error = attempt(() => guard.restrict('git'));",
      "out.empty = attempt(() => guard.restrict(['']));",
      'out.allow = guard.allow.slice(0, 2);',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.result.error?.message ?? '', /restrict\(allow\) needs an array/);
    assert.match(run.result.empty?.message ?? '', /restrict\(allow\) needs an array/);
    assert.deepEqual(run.result.allow, ['node', 'git']);
  });
});

describe('Feature: the guard names the programs a call would run', () => {
  // Pure functions: read from a child so this test process does not install the guard itself.
  function names(cases) {
    const run = runGuarded([
      `out.names = ${JSON.stringify(cases)}.map(([file, args, shell]) => guard.programsOf(file, args, shell));`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    return run.result.names;
  }

  it('Scenario: Given paths, letter case and Windows extensions when the program is named then only the lower-case base name is left', () => {
    assert.deepEqual(
      names([
        ['C:\\Program Files\\GitHub CLI\\GH.EXE', [], false],
        ['/opt/homebrew/bin/semgrep', [], false],
        ['"C:\\Tools\\docker.cmd"', [], false],
        ['Claude.bat', [], false],
      ]),
      [['gh'], ['semgrep'], ['docker'], ['claude']],
    );
  });

  it('Scenario: Given shell strings with chains, pipes and variable prefixes when they are read then the first word of every command is named', () => {
    assert.deepEqual(
      names([
        ['git status && gh auth token', [], true],
        ['FOO=1 BAR=2 aws sts get-caller-identity | python3 -m json.tool', [], true],
        ['bash', ['-lc', 'docker ps; semgrep --version'], false],
        ['pwsh', ['-NoProfile', '-Command', 'codex login status'], false],
        ['bash', ['script.sh'], false],
      ]),
      [['git', 'gh'], ['aws', 'python3'], ['docker', 'semgrep'], ['codex'], ['bash']],
    );
  });
});
