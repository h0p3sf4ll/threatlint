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
  delete env.THREATLINT_TEST_PROCESS_ALLOW;
  // A run of its own: a guard preloaded around this test does not follow the scenario's child.
  env.THREATLINT_TEST_PROCESS_REFUSALS = 'own-run';
  return Object.assign(env, extra);
}

/**
 * Runs lines of JavaScript in a child with the guard preloaded; the program prints JSON last. The
 * program goes in a file, not on the command line: some endpoint protection refuses to start a
 * process whose command line spells several CLI invocations.
 */
function runGuarded(lines, extraEnv, { preload = 'absolute', before = [], setup = null } = {}) {
  const program = [
    ...before,
    "const cp = require('node:child_process');",
    "const util = require('node:util');",
    `const guard = require(${JSON.stringify(GUARD)});`,
    'const out = {};',
    'function attempt(fn) { try { fn(); return null; } catch (error) { return { code: error.code, message: error.message, programs: error.programs }; } }',
    // A call that would start a real tool if the guard let it through is made only after the
    // guard's own verdict refuses it, so a regression fails the assertion instead of starting it.
    'function ifRefused(verdict, fn) { return verdict.refused.length ? attempt(fn) : { notRefused: verdict }; }',
    ...lines,
  ].join('\n');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-'));
  const file = path.join(dir, 'scenario.cjs');
  fs.writeFileSync(file, program);
  // preload: 'absolute' (--require <absolute path>), 'relative' (--require ./no-child-process.cjs
  // from the helpers folder, as package.json spells it from web/) or false (the program requires it).
  const flags = {
    absolute: ['--require', GUARD],
    relative: ['--require', './no-child-process.cjs'],
  };
  // setup: lines preloaded before the guard, so the environment it installs with is theirs (a
  // value a call's env carries would be the test's own guard speaking, which follows the child).
  const setupFlags = [];
  if (setup) {
    const setupFile = path.join(dir, 'setup.cjs');
    fs.writeFileSync(setupFile, setup.join('\n'));
    setupFlags.push('--require', setupFile);
  }
  let child;
  try {
    child = spawnSync(process.execPath, [...setupFlags, ...(flags[preload] || []), file], {
      cwd: preload === 'relative' ? path.dirname(GUARD) : undefined,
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
      {
        api: 'spawn',
        command: 'semgrep --version',
        programs: ['semgrep'],
        reasons: ['semgrep, which no Workbench test may start'],
      },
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
      "guard.restrict(['git']);",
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

  it('Scenario: Given the default allow-list when node and git start then both run and are recorded, and git is refused once restrict leaves it out', () => {
    const run = runGuarded([
      "const node = cp.spawnSync(process.execPath, ['-e', 'process.stdout.write(String(1 + 1))'], { encoding: 'utf8' });",
      "const git = cp.spawnSync('git', ['--version'], { encoding: 'utf8' });",
      'guard.restrict([process.execPath]);',
      "out.gitAfterRestrict = attempt(() => cp.spawnSync('git', ['--version']));",
      'guard.takeRefusals();',
      'out.git = git.status; out.node = node.stdout;',
      'out.calls = guard.calls.map(call => ({ programs: call.programs, refused: call.refused }));',
      'out.allow = guard.DEFAULT_ALLOW;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.result.node, '2');
    assert.deepEqual(run.result.allow, ['node', 'git']);
    assert.equal(run.result.git, 0);
    assert.equal(run.result.gitAfterRestrict?.code, CODE);
    assert.deepEqual(run.result.gitAfterRestrict.programs, ['git']);
    assert.deepEqual(run.result.calls, [
      { programs: ['node'], refused: false },
      { programs: ['git'], refused: false },
      { programs: ['git'], refused: true },
    ]);
  });

  it('Scenario: Given a verbatim Windows command line that quotes every argument when git starts then the guard judges the words git reads, as for the same words unquoted', t => {
    if (process.platform !== 'win32') {
      t.skip('windowsVerbatimArguments is ignored outside Windows');
      return;
    }
    // web/lib/tools.cjs starts every Windows program this way; quoted, '--version' is still the
    // option git reads, and a shell started verbatim keeps its own reading.
    const run = runGuarded([
      "const sync = cp.spawnSync('git', ['\"--version\"'], { encoding: 'utf8', windowsVerbatimArguments: true });",
      "const file = cp.execFileSync('git', ['\"--version\"'], { encoding: 'utf8', windowsVerbatimArguments: true });",
      "cp.execFile('git', ['\"--version\"'], { windowsVerbatimArguments: true }, (error, stdout) => {",
      '  out.sync = sync.status; out.file = /^git version/.test(file); out.async = error ? error.code : /^git version/.test(stdout);',
      '  out.calls = guard.calls.map(call => ({ command: call.command, refused: call.refused }));',
      '  console.log(JSON.stringify(out));',
      '});',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.result.sync, 0);
    assert.equal(run.result.file, true);
    assert.equal(run.result.async, true);
    assert.deepEqual(run.result.calls, [
      { command: 'git --version', refused: false },
      { command: 'git --version', refused: false },
      { command: 'git --version', refused: false },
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
        "guard.restrict(['git']);",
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
      'out.allow = guard.allow;',
      'out.execPath = process.execPath;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.result.error?.message ?? '', /restrict\(allow\) needs an array/);
    assert.match(run.result.empty?.message ?? '', /restrict\(allow\) needs an array/);
    assert.deepEqual(run.result.allow, ['node', 'git', run.result.execPath]);
  });
});

describe('Feature: a preloaded guard follows the node processes the run starts', () => {
  // The child tries a program that exists nowhere, so even a guard that failed to follow it would
  // start nothing.
  const ABSENT = 'threatlint-guard-test-absent-tool';
  const writeChild = [
    "const childFile = require('node:path').join(__dirname, 'child.cjs');",
    `require('node:fs').writeFileSync(childFile, "try { require('node:child_process').execSync('${ABSENT} --version', { stdio: 'ignore' }); } catch {}\\n");`,
  ];

  it('Scenario: Given a node child started with spawnSync when it starts a refused program and catches the error then the child and the whole run exit non-zero naming it', () => {
    const run = runGuarded([
      ...writeChild,
      'out.child = cp.spawnSync(process.execPath, [childFile], { encoding: "utf8" }).status;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.notEqual(run.result.child, 0);
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, new RegExp(`${CODE}: .*a child process`));
    assert.match(run.stderr, new RegExp(ABSENT));
  });

  it('Scenario: Given a node child started with its own env that has no NODE_OPTIONS when it starts a refused program then the run still fails naming it', () => {
    const run = runGuarded([
      ...writeChild,
      'const env = { PATH: process.env.PATH };',
      'if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;',
      'out.child = cp.spawnSync(process.execPath, [childFile], { env, encoding: "utf8" }).status;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.notEqual(run.result.child, 0);
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, new RegExp(ABSENT));
  });

  it('Scenario: Given the guard preloaded by a relative path when a fork runs with another cwd then the fork loads the guard and its refusal fails the run', () => {
    const run = runGuarded(
      [
        ...writeChild,
        'out.execArgv = process.execArgv;',
        "const fork = cp.fork(childFile, [], { cwd: require('node:os').tmpdir(), stdio: 'pipe' });",
        "fork.on('exit', code => { out.child = code; console.log(JSON.stringify(out)); });",
      ],
      {},
      { preload: 'relative' },
    );
    assert.deepEqual(run.result.execArgv, ['--require', GUARD]);
    assert.notEqual(run.result.child, 0);
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, new RegExp(ABSENT));
  });

  it('Scenario: Given a child refusal when the root takes the refusals off the record then they include the child one and the run exits 0', () => {
    const run = runGuarded([
      ...writeChild,
      'cp.spawnSync(process.execPath, [childFile]);',
      'out.taken = guard.takeRefusals().map(refusal => refusal.programs);',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.taken, [[ABSENT]]);
  });

  it('Scenario: Given the guard in a folder whose path has spaces (and backslashes on Windows) when it is preloaded and starts a node child then the NODE_OPTIONS it builds loads the guard in that child', t => {
    // Under the real path of the temporary folder: Node loads a preloaded module by its real path,
    // which the guard puts in NODE_OPTIONS, and on macOS /var (os.tmpdir()) links to /private/var.
    const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'no child process '));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const helpers = path.join(dir, 'guard copy');
    fs.mkdirSync(helpers);
    for (const name of [
      'no-child-process.cjs',
      'program-name.cjs',
      'shell-words.cjs',
      'git-policy.cjs',
      'windows-command-line.cjs',
    ]) {
      fs.copyFileSync(path.join(path.dirname(GUARD), name), path.join(helpers, name));
    }
    const copy = path.join(helpers, 'no-child-process.cjs');
    const parent = path.join(dir, 'parent.cjs');
    const report =
      "process.stdout.write(String(Boolean(globalThis[Symbol.for('threatlint.tests.no-child-process')])) + '|' + process.env.NODE_OPTIONS)";
    fs.writeFileSync(
      parent,
      [
        "const cp = require('node:child_process');",
        `const out = cp.spawnSync(process.execPath, ['-e', ${JSON.stringify(report)}], { encoding: 'utf8' });`,
        'process.stdout.write(JSON.stringify({ status: out.status, stdout: out.stdout, stderr: out.stderr }));',
      ].join('\n'),
    );
    const run = spawnSync(process.execPath, ['--require', copy, parent], {
      encoding: 'utf8',
      env: childEnv(),
      timeout: 60_000,
      windowsHide: true,
    });
    assert.equal(run.status, 0, run.stderr);
    const child = JSON.parse(run.stdout);
    assert.equal(child.status, 0, child.stderr);
    const [installed, nodeOptions] = child.stdout.split('|');
    assert.equal(installed, 'true');
    assert.ok(nodeOptions.includes(`--require ${JSON.stringify(copy)}`), nodeOptions);
  });

  /** Setup lines that leave exactly these guard variables in the environment the guard installs with. */
  const staleExport = values => [
    ...[
      'THREATLINT_TEST_PROCESS_REFUSALS',
      'THREATLINT_TEST_PROCESS_TEMP',
      'THREATLINT_TEST_PROCESS_GIT_START',
      'THREATLINT_TEST_PROCESS_ALLOW',
    ].map(name => `delete process.env.${name};`),
    `Object.assign(process.env, ${JSON.stringify(values)});`,
  ];

  it('Scenario: Given only THREATLINT_TEST_PROCESS_REFUSALS exported, stale, with an inherited permit, when the root of a run installs the guard then it stays a root: it owns a refusals file of its own, refuses what the permit names, reports its own refusal at exit and writes nothing to the stale file', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-stale-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const stale = path.join(dir, 'stale-refusals.jsonl');
    const run = runGuarded(
      [
        'out.refusalsFile = process.env.THREATLINT_TEST_PROCESS_REFUSALS;',
        'out.permit = process.env.THREATLINT_TEST_PROCESS_ALLOW ?? null;',
        "out.python = guard.verdict('python3', ['-c', 'from threatlint.cli import main; main()', 'one-pager'], false).refused;",
        "out.semgrep = ifRefused(guard.verdict('semgrep', ['--version'], false), () => cp.spawnSync('semgrep', ['--version']));",
        'console.log(JSON.stringify(out));',
      ],
      {},
      {
        setup: staleExport({
          THREATLINT_TEST_PROCESS_REFUSALS: stale,
          THREATLINT_TEST_PROCESS_ALLOW: JSON.stringify(['python']),
        }),
      },
    );
    assert.notEqual(run.status, 0, 'the refusal left on record fails the run');
    assert.match(run.stderr, /ERR_TEST_PROCESS_BLOCKED: this test process tried to start/);
    assert.match(run.stderr, /semgrep/);
    assert.equal(run.result.semgrep.code, CODE);
    assert.notEqual(run.result.refusalsFile, stale);
    assert.match(path.basename(run.result.refusalsFile), /^threatlint-process-refusals-/);
    assert.equal(run.result.permit, null);
    assert.deepEqual(run.result.python, ['python3']);
    assert.equal(fs.existsSync(stale), false);
  });

  it('Scenario: Given the refusals file handed down with the temporary folder but no git start values, or with git start values but no temporary folder, when the root of a run installs the guard then it ignores what it was given and judges by its own temporary folder and start environment', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-partial-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const stale = path.join(dir, 'stale-refusals.jsonl');
    const stub = path.join(dir, 'made-up-tool.exe');
    fs.writeFileSync(stub, '');
    // A temporary folder that is not an absolute path: a follower would find nothing inside it.
    const withTemp = runGuarded(
      [
        `out.permit = attempt(() => guard.permit([${JSON.stringify(stub)}]));`,
        'console.log(JSON.stringify(out));',
      ],
      {},
      {
        setup: staleExport({
          THREATLINT_TEST_PROCESS_REFUSALS: stale,
          THREATLINT_TEST_PROCESS_TEMP: 'not-an-absolute-folder',
        }),
      },
    );
    assert.equal(withTemp.status, 0, withTemp.stderr);
    assert.equal(withTemp.result.permit, null);
    // Start values that claim nothing was inherited: a follower would judge GIT_ASKPASS as the
    // test's own and refuse it; a root sees it inherited and removes it from git instead.
    const withGitStart = runGuarded(
      [
        "out.askpass = guard.verdict('git', ['status'], false, process.env).refused;",
        'console.log(JSON.stringify(out));',
      ],
      {},
      {
        setup: staleExport({
          THREATLINT_TEST_PROCESS_REFUSALS: stale,
          THREATLINT_TEST_PROCESS_GIT_START: JSON.stringify({}),
          GIT_ASKPASS: 'inherited-askpass',
        }),
      },
    );
    assert.equal(withGitStart.status, 0, withGitStart.stderr);
    assert.deepEqual(withGitStart.result.askpass, []);
    assert.equal(fs.existsSync(stale), false);
  });

  it('Scenario: Given a test file that requires the guard instead of preloading it when it loads then NODE_OPTIONS and execArgv are left alone', () => {
    const run = runGuarded(
      [
        'out.nodeOptions = process.env.NODE_OPTIONS ?? null;',
        'out.refusalsFile = process.env.THREATLINT_TEST_PROCESS_REFUSALS ?? null;',
        'out.execArgv = process.execArgv;',
        'out.preloaded = guard.preloaded;',
        'console.log(JSON.stringify(out));',
      ],
      {},
      { preload: false },
    );
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, {
      nodeOptions: null,
      refusalsFile: null,
      execArgv: [],
      preloaded: false,
    });
  });
});

describe('Feature: the guard never allows a tree kill, and hands out the processes it let start', () => {
  it('Scenario: Given a running child the guard let start and taskkill on the allow-list when taskkill /pid <its pid> /T /F or any other taskkill is judged then each is refused naming taskkill and why', () => {
    // Only verdict() is asked: nothing here starts taskkill, even if the guard were wrong.
    const run = runGuarded([
      "guard.restrict([process.execPath, 'taskkill', 'cmd']);",
      "const child = cp.spawn(process.execPath, ['-e', 'process.stdin.resume(); process.stdin.on(\"end\", () => process.exit(0))'], { stdio: ['pipe', 'ignore', 'ignore'] });",
      'const pid = child.pid;',
      "const exact = 'taskkill /pid ' + pid + ' /T /F';",
      'const judge = command => guard.verdict(command, [], true);',
      'out.verdicts = [',
      '  judge(exact),',
      "  guard.verdict('taskkill', ['/pid', String(pid), '/T', '/F'], false),",
      "  guard.verdict('C:\\\\Windows\\\\System32\\\\taskkill.exe', ['/PID', String(pid), '/T', '/F'], false),",
      "  guard.verdict('cmd.exe', ['/d', '/s', '/c', '\"' + exact + '\"'], false),",
      "  judge('taskkill /im chrome-headless-shell.exe /T /F'),",
      '];',
      'out.treeKillOption = attempt(() => guard.restrict([process.execPath], { treeKill: true }));',
      'out.allowAfterBadOption = guard.allow;',
      "child.on('close', () => console.log(JSON.stringify(out)));",
      'child.stdin.end();',
    ]);
    assert.equal(run.status, 0, run.stderr);
    for (const verdict of run.result.verdicts) {
      assert.deepEqual(verdict.refused, ['taskkill'], JSON.stringify(verdict));
      assert.match(verdict.reasons.join(' '), /taskkill, which ends processes by id/);
    }
    assert.match(run.result.treeKillOption?.message ?? '', /never allows a tree kill/);
    assert.equal(run.result.allowAfterBadOption.includes('taskkill'), true);
  });

  it('Scenario: Given a child the guard let start when open is read before and after it closes then it lists that exact ChildProcess while it runs, read-only, and not after close', () => {
    const run = runGuarded([
      "const child = cp.spawn(process.execPath, ['-e', 'process.stdin.resume(); process.stdin.on(\"end\", () => process.exit(0))'], { stdio: ['pipe', 'ignore', 'ignore'] });",
      'const open = guard.open;',
      'out.whileRunning = open.length;',
      'out.same = open[0] === child;',
      'out.frozen = Object.isFrozen(open);',
      "out.push = attempt(() => open.push('x')) !== null;",
      'out.stillOne = guard.open.length;',
      "child.on('close', () => { out.afterClose = guard.open.length; console.log(JSON.stringify(out)); });",
      'child.stdin.end();',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, {
      whileRunning: 1,
      same: true,
      frozen: true,
      push: true,
      stillOne: 1,
      afterClose: 0,
    });
  });

  it('Scenario: Given an exit listener added after the guard when it starts a refused program then the refusal is still reported and the process exits non-zero', () => {
    const run = runGuarded([
      "process.on('exit', () => { try { cp.spawnSync('threatlint-guard-test-absent-tool', ['--version']); } catch {} });",
      'console.log(JSON.stringify(out));',
    ]);
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, new RegExp(`${CODE}: .*while the process was exiting`));
    assert.match(run.stderr, /threatlint-guard-test-absent-tool/);
  });
});

describe("Feature: icacls only as the git builder's owner-only grant on a folder in the run's temporary folder", () => {
  it('Scenario: Given the exact grant or its reset, each closed by /L, its read-back with or without /L, or the explicit-copies form on a temporary folder when judged then it is allowed, and every other icacls call is refused', () => {
    // The builder's grant, closed by /L (icacls then acts on the folder's own entry, never through
    // a symbolic link).
    const grant = [
      '/inheritance:r',
      '/grant:r',
      '*S-1-5-18:(OI)(CI)F',
      '*S-1-5-32-544:(OI)(CI)F',
      '*S-1-3-4:(OI)(CI)F',
    ];
    const run = runGuarded([
      "const fs = require('node:fs');",
      "const os = require('node:os');",
      "const path = require('node:path');",
      "const made = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-shadow-'));",
      `const grant = ${JSON.stringify(grant)};`,
      "const closed = [...grant, '/L'];",
      'const judge = (file, args, shell = false) => guard.verdict(file, args, shell).refused;',
      "out.exact = judge('icacls', [made, ...closed]);",
      "out.upper = judge('ICACLS', [made, ...closed]);",
      // The data folder's grant names a user; the test-only one lets every local account read.
      "const naming = sid => [made, ...grant.slice(0, -1), `*${sid}:(OI)(CI)F`, '/L'];",
      "out.user = judge('icacls', naming('S-1-5-21-1-2-3-1001'));",
      "out.group = judge('icacls', naming('S-1-5-32-545'));",
      "const readable = '*S-1-5-32-545:(OI)(CI)RX';",
      "out.readable = judge('icacls', [made, '/grant', readable]);",
      "out.readableTree = judge('icacls', [made, '/grant', readable, '/T']);",
      "out.readableOutside = judge('icacls', [path.resolve(__dirname, '..', '..'), '/grant', readable]);",
      "out.unclosed = judge('icacls', [made, ...grant]);",
      "out.everyone = judge('icacls', [made, '/grant', 'Everyone:F']);",
      "out.recursive = judge('icacls', [made, ...grant, '/T', '/L']);",
      "out.short = judge('icacls', [made, ...grant.slice(0, 4), '/L']);",
      "out.outside = judge('icacls', [path.resolve(__dirname, '..', '..'), ...closed]);",
      "out.relative = judge('icacls', ['made', ...closed]);",
      "out.absoluteFile = judge(path.join(made, 'icacls.exe'), [made, ...closed]);",
      "out.shell = judge(['icacls', made, ...closed].join(' '), [], true);",
      // The read-back: the folder's own access list saved into folder/access-list, nothing else.
      "const saved = path.join(made, 'access-list');",
      "out.readBack = judge('icacls', [made, '/save', saved]);",
      "out.saveElsewhere = judge('icacls', [made, '/save', path.join(os.tmpdir(), 'access-list')]);",
      "out.saveOtherName = judge('icacls', [made, '/save', path.join(made, 'other')]);",
      "out.saveRelative = judge('icacls', [made, '/save', 'access-list']);",
      "out.saveTree = judge('icacls', [made, '/save', saved, '/T']);",
      "out.restore = judge('icacls', [made, '/restore', saved]);",
      "out.saveOutside = judge('icacls', [path.resolve(__dirname, '..', '..'), '/save', path.join(path.resolve(__dirname, '..', '..'), 'access-list')]);",
      // The test-only form: one folder's inherited entries turned into explicit copies, nothing else.
      "out.explicitCopies = judge('icacls', [made, '/inheritance:d']);",
      "out.explicitTree = judge('icacls', [made, '/inheritance:d', '/T']);",
      "out.explicitOutside = judge('icacls', [path.resolve(__dirname, '..', '..'), '/inheritance:d']);",
      "out.explicitRelative = judge('icacls', ['made', '/inheritance:d']);",
      "out.inheritanceEnabled = judge('icacls', [made, '/inheritance:e']);",
      // The grant's first call, closed by /L: every explicit entry of that one folder removed.
      "out.reset = judge('icacls', [made, '/reset', '/L']);",
      "out.resetUnclosed = judge('icacls', [made, '/reset']);",
      "out.resetTree = judge('icacls', [made, '/reset', '/T', '/L']);",
      "out.resetOutside = judge('icacls', [path.resolve(__dirname, '..', '..'), '/reset', '/L']);",
      "out.resetRelative = judge('icacls', ['made', '/reset', '/L']);",
      "out.resetShell = judge(['icacls', made, '/reset', '/L'].join(' '), [], true);",
      // /L closes a call once, and nothing comes after it; the read-back may end with it too.
      "out.readBackOnEntry = judge('icacls', [made, '/save', saved, '/L']);",
      "out.onEntryTwice = judge('icacls', [made, '/reset', '/L', '/L']);",
      "out.onEntryThenTree = judge('icacls', [made, '/reset', '/L', '/T']);",
      "out.onEntryAlone = judge('icacls', [made, '/L']);",
      "out.explicitOnEntry = judge('icacls', [made, '/inheritance:d', '/L']);",
      "out.everyoneOnEntry = judge('icacls', [made, '/grant', 'Everyone:F', '/L']);",
      'fs.rmSync(made, { recursive: true, force: true });',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    const { shell, ...judged } = run.result;
    const { exact, upper, user, readable, ...rest } = judged;
    const { readBack, readBackOnEntry, explicitCopies, reset, ...others } = rest;
    for (const allowed of [exact, upper, user, readable, readBack, readBackOnEntry])
      assert.deepEqual(allowed, []);
    for (const allowed of [explicitCopies, reset]) assert.deepEqual(allowed, []);
    for (const [name, refused] of Object.entries(others))
      assert.deepEqual(refused, ['icacls'], name);
    // A shell reads the parentheses as subshells, so it names more programs; icacls is refused.
    assert.ok(shell.includes('icacls'), JSON.stringify(shell));
  });

  it("Scenario: Given the builder's read of any folder's access list into a file named access-list-<16 hex> in the run's temporary folder, closed by /L, when judged then it is allowed, and every other form of it is refused", () => {
    const run = runGuarded([
      "const fs = require('node:fs');",
      "const os = require('node:os');",
      "const path = require('node:path');",
      "const made = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-shadow-'));",
      "const outside = path.resolve(__dirname, '..', '..');",
      "const into = path.join(made, 'access-list-0123456789abcdef');",
      'const judge = (file, args, shell = false) => guard.verdict(file, args, shell).refused;',
      // Any absolute folder may be read: the call writes only the file.
      "out.temporary = judge('icacls', [made, '/save', into, '/L']);",
      "out.outsideFolder = judge('icacls', [outside, '/save', into, '/L']);",
      "out.root = judge('icacls', [path.parse(outside).root, '/save', into, '/L']);",
      // The file must be inside the run's temporary folder, of that name, and the call closed by /L.
      "out.fileOutside = judge('icacls', [made, '/save', path.join(outside, 'access-list-0123456789abcdef'), '/L']);",
      "out.fileShortName = judge('icacls', [made, '/save', path.join(made, 'access-list-0123'), '/L']);",
      "out.fileUpperHex = judge('icacls', [made, '/save', path.join(made, 'access-list-0123456789ABCDEF'), '/L']);",
      "out.fileOtherName = judge('icacls', [made, '/save', path.join(made, 'list-0123456789abcdef'), '/L']);",
      "out.fileRelative = judge('icacls', [made, '/save', 'access-list-0123456789abcdef', '/L']);",
      "out.folderRelative = judge('icacls', ['made', '/save', into, '/L']);",
      "out.unclosed = judge('icacls', [outside, '/save', into]);",
      "out.tree = judge('icacls', [outside, '/save', into, '/T', '/L']);",
      "out.restore = judge('icacls', [outside, '/restore', into, '/L']);",
      "out.shell = judge(['icacls', made, '/save', into, '/L'].join(' '), [], true);",
      'fs.rmSync(made, { recursive: true, force: true });',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    const { temporary, outsideFolder, root, ...others } = run.result;
    assert.deepEqual(temporary, []);
    assert.deepEqual(outsideFolder, []);
    assert.deepEqual(root, []);
    for (const [name, refused] of Object.entries(others))
      assert.ok(refused.includes('icacls'), `${name}: ${JSON.stringify(refused)}`);
  });
});

describe("Feature: whoami only as the git builder's read of the user's SID", () => {
  it('Scenario: Given whoami by its absolute path under SystemRoot with exactly /user /fo csv /nh when judged then it is allowed, and every other whoami call is refused', () => {
    const run = runGuarded([
      "const path = require('node:path');",
      "const root = process.env.SystemRoot ?? process.env.SYSTEMROOT ?? 'C:\\\\Windows';",
      "const whoami = path.join(root, 'System32', 'whoami.exe');",
      "const words = ['/user', '/fo', 'csv', '/nh'];",
      'const judge = (file, args, shell = false) => guard.verdict(file, args, shell).refused;',
      'out.exact = judge(whoami, words);',
      'out.upper = judge(whoami.toUpperCase(), words);',
      "out.bareName = judge('whoami', words);",
      "out.otherFolder = judge(path.join(root, 'whoami.exe'), words);",
      "out.otherWords = judge(whoami, ['/all']);",
      "out.fewerWords = judge(whoami, ['/user']);",
      "out.moreWords = judge(whoami, [...words, '/priv']);",
      "out.shell = judge([JSON.stringify(whoami), ...words].join(' '), [], true);",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    const { exact, upper, ...others } = run.result;
    if (process.platform === 'win32') {
      assert.deepEqual(exact, []);
      assert.deepEqual(upper, []);
    } else {
      // No SystemRoot on Linux or macOS: the builder never reads a SID there, so nothing is allowed.
      assert.deepEqual(exact, ['whoami']);
      assert.deepEqual(upper, ['whoami']);
    }
    for (const [name, refused] of Object.entries(others))
      assert.ok(refused.includes('whoami'), `${name}: ${JSON.stringify(refused)}`);
  });
});

describe('Feature: an allowed git cannot start other programs or reach the network', () => {
  const REFUSED = [
    ['-c', 'alias.x=!semgrep', 'x'],
    ['-c', 'core.sshCommand=docker run x', 'status'],
    ['--config-env=core.pager=PAGER', 'log'],
    ['-p', 'log'],
    ['--exec-path=/tmp/tools', 'status'],
    ['fetch', 'origin'],
    ['clone', 'https://example.invalid/repo.git'],
    ['pull'],
    ['push', 'origin', 'main'],
    ['ls-remote', 'https://example.invalid/repo.git'],
    ['submodule', 'update', '--init'],
    ['remote', 'update'],
    ['archive', '--remote=https://example.invalid/repo.git', 'HEAD'],
    ['grep', '-O', 'needle'],
    ['rebase', '-x', 'semgrep', 'main'],
    ['an-alias-from-config'],
  ];
  const ALLOWED = [
    ['--version'],
    // git starts nothing for these: log refuses --upload-pack as an unknown option, and status
    // reads ext:: as a path. Only fetch could use either, and the fetch rule refuses both.
    ['log', '--upload-pack=semgrep'],
    ['status', 'ext::sh -c semgrep'],
    ['-C', 'repo', 'rev-parse', '--verify', '--quiet', 'HEAD^{commit}'],
    ['-C', 'repo', 'ls-tree', '-r', '-z', '--full-tree', 'HEAD', '--', 'web/public'],
    ['-C', 'repo', 'cat-file', '--batch'],
    ['init', '-q'],
    ['commit', '-q', '-m', 'first'],
    ['status', '--porcelain'],
    ['--no-pager', 'log', '--oneline', '-1'],
  ];

  it('Scenario: Given git on the allow-list when it is given -c, --config-env, a pager, a remote subcommand, ext:: or an unknown subcommand then the call is refused naming git and the reason', () => {
    const run = runGuarded([
      "guard.restrict(['git']);",
      `out.verdicts = ${JSON.stringify(REFUSED)}.map(args => guard.verdict('git', args, false));`,
      "const first = guard.verdict('git', ['-c', 'alias.x=!semgrep', 'x'], false);",
      "out.error = ifRefused(first, () => cp.spawnSync('git', ['-c', 'alias.x=!semgrep', 'x']));",
      "out.shell = guard.verdict('git -c alias.x=!semgrep x', [], true);",
      'guard.takeRefusals();',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    for (const [index, verdict] of run.result.verdicts.entries()) {
      assert.deepEqual(verdict.refused, ['git'], JSON.stringify(REFUSED[index]));
      assert.match(verdict.reasons.join(' '), /git/, JSON.stringify(REFUSED[index]));
    }
    assert.equal(run.result.error?.code, CODE);
    assert.match(run.result.error.message, /'git'.*-c/);
    assert.deepEqual(run.result.shell.refused, ['git']);
  });

  it('Scenario: Given git on the allow-list when it reads or writes the local repository then the call is allowed', () => {
    const run = runGuarded([
      "guard.restrict(['git']);",
      // In the temporary folder, where an allowed git may write.
      "const tmp = require('node:os').tmpdir();",
      `out.refused = ${JSON.stringify(ALLOWED)}.map(args => guard.verdict('git', args, false, process.env, tmp).refused);`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(
      run.result.refused,
      ALLOWED.map(() => []),
    );
  });

  it('Scenario: Given each git subcommand the suite uses when it is judged with plain arguments then it is allowed, and a subcommand off the list is refused saying where the list lives and how to add one', () => {
    // verdict() only: nothing here starts git.
    const listed = [
      ['add', '--all'],
      ['blame', 'a.txt'],
      ['cat-file', '--batch'],
      ['check-ignore', '-v', 'x.log'],
      ['commit', '--no-verify', '-q', '-m', 'x'],
      ['config', 'core.autocrlf', 'false'],
      ['diff', '--raw', '--no-renames', '-z'],
      ['fetch', '--no-tags', '--depth=1', '<local>', 'HEAD'],
      ['grep', '--no-index', '-n', '-e', 'x', '--', '.'],
      ['init', '-q'],
      ['log', '--no-ext-diff', '--no-textconv'],
      ['ls-files', '-s'],
      ['ls-tree', '-r', '-z', '--full-tree', 'HEAD'],
      ['reset', '--hard', 'FETCH_HEAD'],
      ['rev-list', '--all'],
      ['rev-parse', '--show-toplevel'],
      ['show', 'HEAD:web/index.html'],
      ['status', '--short'],
      ['update-index', '--chmod=+x', 'a.sh'],
      ['var', 'GIT_EDITOR'],
      ['write-tree'],
    ];
    const unlisted = [
      ['rebase', 'main'],
      ['tag', 'v1'],
      ['branch'],
      ['checkout', 'main'],
      ['stash'],
      ['merge', 'topic'],
      ['cherry-pick', 'HEAD'],
      ['apply', 'x.patch'],
      ['worktree', 'add', 'x'],
      ['clone', '<local>'],
    ];
    const run = runGuarded([
      "const local = require('node:os').tmpdir();",
      // Judged in the temporary folder, where an allowed git may write.
      "const judge = list => list.map(args => guard.verdict('git', args.map(arg => (arg === '<local>' ? local : arg)), false, process.env, local));",
      `out.listed = judge(${JSON.stringify(listed)}).map(verdict => verdict.refused);`,
      `out.unlisted = judge(${JSON.stringify(unlisted)});`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(
      run.result.listed,
      listed.map(() => []),
    );
    for (const [index, verdict] of run.result.unlisted.entries()) {
      assert.deepEqual(verdict.refused, ['git'], JSON.stringify(unlisted[index]));
      assert.match(
        verdict.reasons.join(' '),
        /not a git subcommand the suite uses: the list is GIT_SUBCOMMANDS in web\/tests\/helpers\/git-policy\.cjs, and a test that needs another subcommand adds it there in the same commit, with the rule for any option of it that starts a program/,
        JSON.stringify(unlisted[index]),
      );
    }
  });
});

describe("Feature: an allowed git writes only inside the run's temporary folder", () => {
  // verdict() only: nothing here starts git, so no write ever reaches a repository.
  const REPOSITORY = path.resolve(__dirname, '..', '..');
  const WEB = path.join(REPOSITORY, 'web');

  /** A stand-in repository in this test's temporary folder: a folder holding an empty .git. */
  function temporaryRepository(t) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-writes-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    fs.mkdirSync(path.join(dir, 'repo', '.git'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'repo', 'sub'));
    return { dir, repo: path.join(dir, 'repo') };
  }

  /**
   * Judges each [args, cwd, env?] in a guarded child, with <REPO>, <WEB>, <repo> and <tmp> in any
   * word replaced by the folder places names. args is git's arguments, a string (a shell string
   * judged as exec judges it), or { file, args }: a program such as sh -c started directly.
   */
  function judged(cases, places, extraEnv) {
    const run = runGuarded(
      [
        `const places = ${JSON.stringify(places)};`,
        'const fill = value => (typeof value === "string" ? value.replace(/<(REPO|WEB|repo|tmp)>/g, name => places[name]) : value);',
        `const cases = ${JSON.stringify(cases)};`,
        'const envOf = env => (env ? { ...process.env, ...Object.fromEntries(Object.entries(env).map(([k, v]) => [k, fill(v)])) } : process.env);',
        'const judge = (args, env, cwd) => (typeof args === "string" ? guard.verdict(fill(args), [], true, env, cwd) : Array.isArray(args) ? guard.verdict("git", args.map(fill), false, env, cwd) : guard.verdict(args.file, args.args.map(fill), false, env, cwd));',
        'out.verdicts = cases.map(([args, cwd, env]) => judge(args, envOf(env), fill(cwd)));',
        'console.log(JSON.stringify(out));',
      ],
      extraEnv,
    );
    assert.equal(run.status, 0, run.stderr);
    return run.result.verdicts;
  }

  it('Scenario: Given read-only git subcommands run in the repository, by its folder or by -C, and writing ones run in a repository in the temporary folder, when each is judged then all are allowed', t => {
    const { dir, repo } = temporaryRepository(t);
    const places = { '<REPO>': REPOSITORY, '<WEB>': WEB, '<repo>': repo, '<tmp>': dir };
    const reads = [
      [['rev-parse', '--show-toplevel'], '<REPO>'],
      [['-C', '<REPO>', 'rev-parse', '--verify', '--quiet', 'HEAD^{commit}'], '<tmp>'],
      [['-C', '<REPO>', 'ls-tree', '-r', '-z', '--full-tree', 'HEAD', '--', 'web/public'], '<WEB>'],
      [['-C', '<REPO>', 'cat-file', '--batch'], '<WEB>'],
      [['show', 'HEAD:web/package.json'], '<WEB>'],
      [['diff', '--raw', '--no-renames', '-z'], '<REPO>'],
      [['log', '--oneline', '-1'], '<REPO>'],
      [['status', '--short'], '<REPO>'],
      [['grep', '-n', '-e', 'x', '--', '.'], '<REPO>'],
      [['var', 'GIT_EDITOR'], '<REPO>'],
      [['config', '--get', 'core.autocrlf'], '<REPO>'],
      [['config', '--list'], '<REPO>'],
      [['config', 'core.autocrlf'], '<REPO>'],
    ];
    const writes = [
      [['add', '--all'], '<repo>'],
      [['commit', '--no-verify', '-qm', 'x'], '<repo>'],
      [['config', 'user.email', 'fixture@example.invalid'], '<repo>'],
      [['fetch', '--no-tags', '--depth=1', '<tmp>', 'HEAD'], '<repo>'],
      [['init', '-q'], '<repo>'],
      [['reset', '--hard', 'FETCH_HEAD'], '<repo>'],
      [['update-index', '--chmod=+x', 'a.sh'], '<repo>'],
      [['write-tree'], '<repo>'],
      [['-C', '<repo>', 'commit', '-qm', 'x'], '<WEB>'],
      [['commit', '-qm', 'x'], '<repo>/sub'],
      [['init', '--quiet', '<repo>'], '<WEB>'],
    ];
    const verdicts = judged([...reads, ...writes], places);
    for (const [index, verdict] of verdicts.entries()) {
      assert.deepEqual(verdict.refused, [], JSON.stringify([...reads, ...writes][index]));
    }
  });

  it('Scenario: Given a write whose git directory is named by --git-dir, a GIT_DIR the call sets or a GIT_DIR in front of git in a shell string, with the working folder and every -C also in the temporary folder, when it is judged then it is allowed', t => {
    const { repo } = temporaryRepository(t);
    const places = { '<repo>': repo };
    const writes = [
      [['reset', '--hard'], '<repo>', { GIT_DIR: '<repo>/.git' }],
      [['commit', '--no-verify', '-qm', 'x'], '<repo>/sub', { GIT_DIR: '<repo>/.git' }],
      [['--git-dir', '<repo>/.git', 'reset', '--hard'], '<repo>/sub'],
      [['--git-dir=.git', 'reset', '--hard'], '<repo>'],
      [['-C', '<repo>', '--git-dir=.git', '--work-tree=sub', 'reset', '--hard'], '<repo>/sub'],
      [['reset', '--hard'], '<repo>', { GIT_DIR: '<repo>/.git', GIT_WORK_TREE: '<repo>/sub' }],
      ['GIT_DIR="<repo>/.git" git commit -qm x', '<repo>'],
      ['GIT_WORK_TREE="<repo>/sub" git reset --hard', '<repo>'],
    ];
    const verdicts = judged(writes, places);
    for (const [index, verdict] of verdicts.entries()) {
      assert.deepEqual(verdict.refused, [], JSON.stringify(writes[index]));
    }
  });

  it('Scenario: Given shell strings whose expansions stand only outside where git writes, reads whose folder the shell expands, and a git started directly with $, % or ~ in where it writes, when each is judged then all are allowed', t => {
    const { repo } = temporaryRepository(t);
    const places = { '<REPO>': REPOSITORY, '<repo>': repo };
    const sh = script => ({ file: 'sh', args: ['-c', script] });
    const cmd = script => ({ file: 'cmd', args: ['/d', '/s', '/c', script] });
    const cases = [
      // An expansion in a word that is not a place: the message, a path to add.
      [sh('git commit --no-verify -qm "$MESSAGE"'), '<repo>', { MESSAGE: 'x' }],
      [sh('git add -- *.txt'), '<repo>'],
      [cmd('git commit --no-verify -qm %MESSAGE%'), '<repo>', { MESSAGE: 'x' }],
      // A read may read any repository, wherever the shell takes it.
      [sh('git -C "$CHECKOUT" rev-parse HEAD'), '<repo>', { CHECKOUT: '<REPO>' }],
      [sh('GIT_DIR="$GDIR" git log --oneline -1'), '<repo>', { GDIR: '<REPO>/.git' }],
      [cmd('git -C %CHECKOUT% status --short'), '<repo>', { CHECKOUT: '<REPO>' }],
      // Started directly, git takes these words as they are: folders inside the repository.
      [['-C', '<repo>/$sub', 'commit', '--no-verify', '-qm', 'x'], '<repo>'],
      [['-C', '<repo>/%sub%', 'commit', '--no-verify', '-qm', 'x'], '<repo>'],
      [['-C', '~sub', 'commit', '--no-verify', '-qm', 'x'], '<repo>'],
      // A short (8.3) Windows name holds a ~ that no shell expands.
      [sh('git -C "<repo>/SUBFOL~1" commit --no-verify -qm x'), '<repo>'],
    ];
    const verdicts = judged(cases, places);
    for (const [index, verdict] of verdicts.entries()) {
      assert.deepEqual(verdict.refused, [], JSON.stringify(cases[index]));
    }
  });

  it("Scenario: Given each kind of write git aims at a repository outside the temporary folder, through its working folder, -C, --git-dir, --work-tree, a GIT_DIR or GIT_WORK_TREE the call sets, init's directory or config --file, when it is judged then it is refused saying so", t => {
    const { dir, repo } = temporaryRepository(t);
    const places = { '<REPO>': REPOSITORY, '<WEB>': WEB, '<repo>': repo, '<tmp>': dir };
    const refused = [
      [['reset', '--hard', 'FETCH_HEAD'], '<REPO>'],
      [['reset', '--hard', 'FETCH_HEAD'], '<WEB>'],
      [['fetch', '--no-tags', '--depth=1', '<tmp>', 'HEAD'], '<WEB>'],
      [['init', '--quiet'], '<WEB>'],
      [['init', '--quiet', '<REPO>/new-repository'], '<tmp>'],
      [['init', '--separate-git-dir', '<REPO>/separate', '<tmp>/new'], '<tmp>'],
      [['add', '.'], '<WEB>'],
      [['commit', '--no-verify', '-qm', 'x'], '<WEB>'],
      [['config', 'user.email', 'x@example.invalid'], '<REPO>'],
      [['config', 'core.hooksPath', 'dir'], '<REPO>'],
      [['config', '--unset', 'user.email'], '<REPO>'],
      [['config', 'set', 'user.email', 'x@example.invalid'], '<REPO>'],
      [['config', '--file', '<REPO>/x.cfg', 'a.b', 'c'], '<tmp>'],
      [['config', '--global', 'a.b', 'c'], '<repo>'],
      [['update-index', '--chmod=+x', 'a'], '<REPO>'],
      [['write-tree'], '<REPO>'],
      [['-C', '<REPO>', 'commit', '-qm', 'x'], '<tmp>'],
      [['-C', '<WEB>', '-C', '..', 'commit', '-qm', 'x'], '<tmp>'],
      [['--git-dir=<REPO>/.git', 'commit', '-qm', 'x'], '<repo>'],
      [['--git-dir', '<REPO>/.git', 'reset', '--hard'], '<repo>'],
      [['--work-tree', '<REPO>', 'reset', '--hard'], '<repo>'],
      [['commit', '-qm', 'x'], '<repo>', { GIT_DIR: '<REPO>/.git' }],
      [['reset', '--hard'], '<repo>', { GIT_WORK_TREE: '<REPO>' }],
      // A git directory in the temporary folder and no work tree: git's working folder, after
      // every -C, is the work tree.
      [['reset', '--hard'], '<WEB>', { GIT_DIR: '<repo>/.git' }],
      [['--git-dir', '<repo>/.git', 'reset', '--hard'], '<WEB>'],
      [['--git-dir', '<repo>/.git', '-C', '<WEB>', 'reset', '--hard'], '<repo>'],
      // A relative --git-dir or --work-tree is resolved after every -C, as git resolves it.
      [['--git-dir=.git', '-C', '<REPO>', 'reset', '--hard'], '<repo>'],
      [['--git-dir=<repo>/.git', '--work-tree=.', '-C', '<WEB>', 'reset', '--hard'], '<repo>'],
      // GIT_WORK_TREE or GIT_DIR in front of git in a shell string: set by the call.
      ['GIT_WORK_TREE="<REPO>" git reset --hard', '<repo>'],
      ['GIT_DIR="<REPO>/.git" git commit -qm x', '<repo>'],
      ['GIT_DIR="<repo>/.git" git reset --hard', '<WEB>'],
    ];
    const verdicts = judged(refused, places);
    for (const [index, verdict] of verdicts.entries()) {
      const label = JSON.stringify(refused[index]);
      assert.deepEqual(verdict.refused, ['git'], label);
      assert.match(
        verdict.reasons.join(' '),
        /^git \S+ changes (a repository outside the run's temporary folder|this checkout) \(.+\): it would act on .+; a git that writes may run only on a repository the test made in the temporary folder$/,
        label,
      );
    }
    assert.match(verdicts[0].reasons[0], /^git reset /);
    assert.ok(verdicts[0].reasons[0].includes(REPOSITORY), verdicts[0].reasons[0]);
  });

  it('Scenario: Given a write in a shell string whose place the shell expands ($NAME, ${NAME}, a leading ~, a glob, %NAME% in cmd, $env:NAME in PowerShell) or sets apart from git, run from a repository in the temporary folder, when it is judged then it is refused naming the word, whatever the variable holds', t => {
    const { repo } = temporaryRepository(t);
    const places = { '<REPO>': REPOSITORY, '<repo>': repo };
    const sh = script => ({ file: 'sh', args: ['-c', script] });
    const bash = script => ({ file: 'bash', args: ['-c', script] });
    const cmd = script => ({ file: 'cmd', args: ['/d', '/s', '/c', script] });
    const pwsh = script => ({ file: 'pwsh', args: ['-NoProfile', '-Command', script] });
    const checkout = { WTREE: '<REPO>', GDIR: '<REPO>/.git' };
    const cases = [
      [sh('GIT_WORK_TREE="$WTREE" git reset --hard'), '<repo>', checkout, '"$WTREE"'],
      [bash('GIT_DIR="$GDIR" git commit -qm x'), '<repo>', checkout, '"$GDIR"'],
      [sh('GIT_WORK_TREE=~/x git reset --hard'), '<repo>', undefined, '"~/x"'],
      [cmd('git -C %WTREE% reset --hard'), '<repo>', checkout, '"%WTREE%"'],
      [sh('git -C "$WTREE" reset --hard'), '<repo>', checkout, '"$WTREE"'],
      [sh('git --git-dir=${GDIR} commit -qm x'), '<repo>', checkout, '"${GDIR}"'],
      [sh('git --work-tree "$WTREE" reset --hard'), '<repo>', checkout, '"$WTREE"'],
      [sh('git init -q "$WTREE/new"'), '<repo>', checkout, '"$WTREE/new"'],
      [sh('git config --file "$WTREE/x.cfg" a.b c'), '<repo>', checkout, '"$WTREE/x.cfg"'],
      [sh('git -C /*/x reset --hard'), '<repo>', undefined, '"/*/x"'],
      [pwsh('git -C $env:WTREE reset --hard'), '<repo>', checkout, '"$env:WTREE"'],
      // A variable that holds a folder inside the temporary folder is refused too: the guard
      // does not expand it, so it cannot tell.
      [sh('git -C "$INSIDE" commit -qm x'), '<repo>', { INSIDE: '<repo>' }, '"$INSIDE"'],
      // GIT_DIR set by a command of its own: the shell hands it to git when the call's env
      // exports GIT_DIR, which the guard does not follow.
      [
        sh('GIT_DIR="<REPO>/.git"; git commit -qm x'),
        '<repo>',
        { GIT_DIR: '<repo>/.git' },
        'GIT_DIR',
      ],
    ];
    const verdicts = judged(
      cases.map(([args, cwd, env]) => [args, cwd, env]),
      places,
    );
    for (const [index, verdict] of verdicts.entries()) {
      const label = JSON.stringify(cases[index]);
      assert.deepEqual(verdict.refused, ['git'], label);
      const reason = verdict.reasons.join(' ');
      assert.match(
        reason,
        /^git \S+ writes to a place the shell sets or expands before git runs .+, which the guard cannot resolve; a git that writes may run only on a repository the test made in the temporary folder, named by a literal path$/,
        label,
      );
      assert.ok(reason.includes(cases[index][3]), `${label}: ${reason}`);
    }
  });

  it('Scenario: Given GIT_DIR and GIT_WORK_TREE inherited from the environment the run started in, naming the repository, when a write is judged in a repository in the temporary folder then it is allowed, because the guard removes the inherited values before git starts', t => {
    const { repo } = temporaryRepository(t);
    const verdicts = judged(
      [
        [['commit', '--no-verify', '-qm', 'x'], '<repo>'],
        [['reset', '--hard'], '<repo>'],
      ],
      { '<repo>': repo },
      { GIT_DIR: path.join(REPOSITORY, '.git'), GIT_WORK_TREE: REPOSITORY },
    );
    assert.deepEqual(
      verdicts.map(verdict => verdict.refused),
      [[], []],
    );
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
      // A login shell is named too: it runs the developer's start-up files before the script.
      [['git', 'gh'], ['aws', 'python3'], ['bash', 'docker', 'semgrep'], ['codex'], ['bash']],
    );
  });

  it('Scenario: Given separators inside quotes and ampersands inside redirections when a shell string is read then only the real commands are named', () => {
    assert.deepEqual(
      names([
        ['node -e "a();b()"', [], true],
        ['git status 2>&1', [], true],
        ['git commit -m "x & y"', [], true],
        ['git status >&2 && node x.cjs', [], true],
        ['sh', ['-c', "node -e 'a; b | c' | git status 2>&1"], false],
        ['bash', ['-c', 'node x.cjs &> out.txt; git status'], false],
        ['cmd', ['/c', 'echo a ^& b & node x.cjs'], false],
      ]),
      [
        ['node'],
        ['git'],
        ['git'],
        ['git', 'node'],
        ['node', 'git'],
        ['node', 'git'],
        // cmd /c without /d is named too: it runs the AutoRun commands before the script.
        ['cmd', 'echo', 'node'],
      ],
    );
  });

  it("Scenario: Given single quotes in a cmd string when it is read then cmd's separator is honoured, because cmd does not quote with them", () => {
    assert.deepEqual(names([['cmd.exe', ['/d', '/s', '/c', '"echo \'a & semgrep\'"'], false]]), [
      ['echo', 'semgrep'],
    ]);
  });

  it('Scenario: Given a command substitution, backticks or a process substitution when the string is read then the program inside is named too', () => {
    assert.deepEqual(
      names([
        ['git log $(semgrep --version)', [], true],
        ['git log --format=`gh auth token`', [], true],
        ['node <(docker ps)', [], true],
        ['pwsh', ['-Command', 'node (semgrep)'], false],
      ]),
      [
        ['git', 'semgrep'],
        ['git', 'gh'],
        ['node', 'docker'],
        ['node', 'semgrep'],
      ],
    );
  });
});

describe('Feature: the guard refuses a shell string it cannot vouch for', () => {
  it("Scenario: Given a shell started directly as a login or interactive shell, zsh without -f, cmd /c without /d, or bash with BASH_ENV set, whose script names only node, when it is judged then it is refused naming the shell and the developer's start-up files, and the same script in a plain shell is allowed", () => {
    // verdict() only: no shell starts.
    const script = 'node -v';
    const refused = [
      ['bash', ['-lc', script]],
      ['zsh', ['-ilc', script]],
      ['sh', ['-i', '-c', script]],
      ['bash', ['--login', '-c', script]],
      ['dash', ['-l', '-c', script]],
      ['zsh', ['-c', script]],
      ['cmd', ['/c', script]],
      ['cmd.exe', ['/s', '/c', `"${script}"`]],
      ['cmd', ['/k', script]],
    ];
    const allowed = [
      ['sh', ['-c', script]],
      ['bash', ['-c', script]],
      ['zsh', ['-f', '-c', script]],
      ['zsh', ['-fc', script]],
      ['cmd.exe', ['/d', '/s', '/c', `"${script}"`]],
    ];
    const run = runGuarded([
      "guard.restrict(['node', process.execPath]);",
      `out.refused = ${JSON.stringify(refused)}.map(([file, args]) => guard.verdict(file, args, false));`,
      `out.allowed = ${JSON.stringify(allowed)}.map(([file, args]) => guard.verdict(file, args, false).refused);`,
      "const bashEnv = { ...process.env, BASH_ENV: '/home/someone/.bash_env' };",
      `out.bashEnv = guard.verdict('bash', ['-c', ${JSON.stringify(script)}], false, bashEnv);`,
      `out.bashOption = guard.verdict(${JSON.stringify(script)}, [], '/bin/bash', bashEnv);`,
      `out.emptyBashEnv = guard.verdict('bash', ['-c', ${JSON.stringify(script)}], false, { ...process.env, BASH_ENV: '' }).refused;`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    for (const [index, verdict] of run.result.refused.entries()) {
      const label = JSON.stringify(refused[index]);
      const shell = refused[index][0].replace(/\.exe$/, '');
      assert.ok(verdict.refused.includes(shell), `${label} ${JSON.stringify(verdict)}`);
      assert.ok(verdict.programs.includes(shell), label);
      assert.match(
        verdict.reasons.join(' '),
        /login or interactive shell|reads the developer's \.zshenv|AutoRun commands in the developer's registry/,
        label,
      );
    }
    assert.deepEqual(
      run.result.allowed,
      allowed.map(() => []),
    );
    for (const verdict of [run.result.bashEnv, run.result.bashOption]) {
      assert.ok(verdict.refused.includes('bash'), JSON.stringify(verdict));
      assert.match(verdict.reasons.join(' '), /BASH_ENV/);
    }
    assert.deepEqual(run.result.emptyBashEnv, []);
  });

  it('Scenario: Given exec, execSync, shell: true or a shell started directly with a substitution inside an allowed command when it runs then it is refused and names semgrep, gh or docker', () => {
    const run = runGuarded([
      "guard.restrict(['node', 'git', process.execPath]);",
      'const cases = [',
      "  ['exec', 'git log $(semgrep --version)', [], true, () => cp.exec('git log $(semgrep --version)', () => {})],",
      "  ['execSync', 'git log --format=`gh auth token`', [], true, () => cp.execSync('git log --format=`gh auth token`')],",
      "  ['spawn', 'node <(docker ps)', [], true, () => cp.spawn('node <(docker ps)', { shell: true })],",
      "  ['spawnSync', 'pwsh', ['-Command', 'node (semgrep)'], false, () => cp.spawnSync('pwsh', ['-Command', 'node (semgrep)'])],",
      '];',
      'out.results = cases.map(([api, file, args, shell, start]) => {',
      '  const verdict = guard.verdict(file, args, shell);',
      '  return { api, verdict, error: ifRefused(verdict, start) };',
      '});',
      'guard.takeRefusals();',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    const expected = { exec: 'semgrep', execSync: 'gh', spawn: 'docker', spawnSync: 'semgrep' };
    for (const { api, verdict, error } of run.result.results) {
      assert.equal(error?.code, CODE, `${api}: ${JSON.stringify(error)}`);
      assert.ok(error.programs.includes(expected[api]), `${api} names ${expected[api]}`);
      assert.match(error.message, new RegExp(`'${expected[api]}'`));
      assert.ok(verdict.reasons.length > 0, `${api} gives a reason`);
    }
    assert.match(run.result.results[0].error.message, /command substitution/);
    assert.match(run.result.results[1].error.message, /backtick/);
    assert.match(run.result.results[2].error.message, /process substitution/);
    assert.match(run.result.results[3].error.message, /PowerShell/);
  });

  it('Scenario: Given a substitution that names only allowed programs, an unclosed quote or a PowerShell call operator when the call is judged then it is still refused', () => {
    const run = runGuarded([
      "guard.restrict(['node', 'git', 'pwsh', process.execPath]);",
      'out.verdicts = [',
      "  guard.verdict('node $(node -v)', [], true),",
      "  guard.verdict('node -e \"x', [], true),",
      "  guard.verdict('pwsh', ['-Command', '& node x.cjs'], false),",
      "  guard.verdict('pwsh', ['-Command', 'iex node'], false),",
      "  guard.verdict('powershell', ['-c', 'Invoke-Expression node'], false),",
      '];',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    const [substitution, unclosed, call, iex, invoke] = run.result.verdicts;
    assert.deepEqual(substitution.refused, ['node']);
    assert.match(substitution.reasons.join(' '), /command substitution/);
    assert.ok(unclosed.refused.length > 0);
    assert.match(unclosed.reasons.join(' '), /never closed/);
    for (const verdict of [call, iex, invoke]) {
      assert.ok(verdict.refused.length > 0, JSON.stringify(verdict));
      assert.match(verdict.reasons.join(' '), /PowerShell/);
    }
  });

  it('Scenario: Given allowed commands with quoted separators and redirections when they are judged then they are allowed', () => {
    const run = runGuarded([
      "guard.restrict(['node', 'git', process.execPath]);",
      'out.refused = [',
      '  [\'node -e "a();b()"\', [], true],',
      "  ['git status 2>&1', [], true],",
      '  [\'git commit -m "x & y"\', [], true],',
      // In the temporary folder, where an allowed git may write.
      "].map(([file, args, shell]) => guard.verdict(file, args, shell, process.env, require('node:os').tmpdir()).refused);",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.refused, [[], [], []]);
  });
});

describe('Feature: the guard lets a test signal only its own children, itself, or probe with signal 0', () => {
  // process.kill is a recording stand-in installed before the guard loads, so the guard wraps the
  // stand-in: no scenario here can signal a real process, even if the guard let a signal through.
  const STAND_IN_KILL = [
    'const sent = [];',
    'process.kill = (pid, signal) => { sent.push([pid, signal === undefined ? null : signal]); return true; };',
  ];

  it('Scenario: Given a foreign id, 0, -1 or minus this process id when a test sends SIGKILL or the default signal then each is refused naming the id and the signal, and nothing is sent', () => {
    const run = runGuarded(
      [
        'out.self = process.pid;',
        "out.refused = [4242, -4242, 0, -1, -process.pid].map(pid => attempt(() => process.kill(pid, 'SIGKILL')));",
        'out.defaultSignal = attempt(() => process.kill(4242));',
        'out.sent = sent;',
        'out.refusals = guard.takeRefusals().map(refusal => refusal.command);',
        'console.log(JSON.stringify(out));',
      ],
      {},
      { preload: false, before: STAND_IN_KILL },
    );
    assert.equal(run.status, 0, run.stderr);
    const ids = [4242, -4242, 0, -1, -run.result.self];
    for (const [index, error] of run.result.refused.entries()) {
      assert.equal(error?.code, CODE, String(ids[index]));
      assert.deepEqual(error.programs, [`process ${ids[index]}`]);
      assert.match(error.message, new RegExp(`send SIGKILL to process ${ids[index]}`));
    }
    assert.match(run.result.defaultSignal?.message ?? '', /send SIGTERM to process 4242/);
    assert.deepEqual(run.result.sent, []);
    assert.deepEqual(run.result.refusals, [
      ...ids.map(id => `process.kill(${id}, 'SIGKILL')`),
      "process.kill(4242, 'SIGTERM')",
    ]);
  });

  it('Scenario: Given signal 0, this process and a child the guard let start when a test signals them then each reaches process.kill, and the child is refused once it has closed', () => {
    const run = runGuarded(
      [
        "const child = cp.spawn(process.execPath, ['-e', 'process.stdin.resume(); process.stdin.on(\"end\", () => process.exit(0))'], { stdio: ['pipe', 'ignore', 'ignore'] });",
        'out.child = child.pid; out.self = process.pid;',
        'process.kill(4242, 0);',
        "process.kill(process.pid, 'SIGTERM');",
        "process.kill(child.pid, 'SIGTERM');",
        "process.kill(-child.pid, 'SIGKILL');",
        "out.verdicts = [guard.signalVerdict(4242, 0).refused, guard.signalVerdict(child.pid, 'SIGKILL').refused, guard.signalVerdict(4242, 'SIGKILL').refused];",
        "child.on('close', () => {",
        "  out.afterClose = attempt(() => process.kill(child.pid, 'SIGTERM'));",
        '  out.sent = sent;',
        '  guard.takeRefusals();',
        '  console.log(JSON.stringify(out));',
        '});',
        'child.stdin.end();',
      ],
      {},
      { preload: false, before: STAND_IN_KILL },
    );
    assert.equal(run.status, 0, run.stderr);
    const { child, self } = run.result;
    assert.deepEqual(run.result.sent, [
      [4242, 0],
      [self, 'SIGTERM'],
      [child, 'SIGTERM'],
      [-child, 'SIGKILL'],
    ]);
    assert.deepEqual(run.result.verdicts, [false, false, true]);
    assert.equal(run.result.afterClose?.code, CODE);
    assert.match(run.result.afterClose.message, new RegExp(`send SIGTERM to process ${child}`));
  });

  it('Scenario: Given a child the guard let start that has exited but not yet closed when a test signals its id or its group then each is refused, because the id may already belong to another program', () => {
    const run = runGuarded(
      [
        // stdout is a pipe, so the child emits exit before close: its id is freed while the guard
        // still holds the ChildProcess.
        "const child = cp.spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: ['ignore', 'pipe', 'ignore'] });",
        'out.child = child.pid;',
        "out.whileRunning = guard.signalVerdict(child.pid, 'SIGTERM').refused;",
        "child.once('exit', () => {",
        '  out.stillOpen = guard.open.includes(child);',
        "  out.verdicts = [guard.signalVerdict(child.pid, 'SIGTERM').refused, guard.signalVerdict(-child.pid, 'SIGKILL').refused];",
        "  out.attempt = attempt(() => process.kill(child.pid, 'SIGKILL'));",
        '  out.sent = sent;',
        '  out.refusals = guard.takeRefusals().map(refusal => refusal.command);',
        '  console.log(JSON.stringify(out));',
        '});',
        'child.stdout.resume();',
      ],
      {},
      { preload: false, before: STAND_IN_KILL },
    );
    assert.equal(run.status, 0, run.stderr);
    const { child } = run.result;
    assert.equal(run.result.whileRunning, false);
    assert.equal(run.result.stillOpen, true, 'the guard still holds it for kill() by handle');
    assert.deepEqual(run.result.verdicts, [true, true]);
    assert.equal(run.result.attempt?.code, CODE);
    assert.deepEqual(run.result.sent, []);
    assert.deepEqual(run.result.refusals, [`process.kill(${child}, 'SIGKILL')`]);
  });

  it('Scenario: Given a refused signal left on the record when the process exits then it exits non-zero and the report names the id and the signal', () => {
    const run = runGuarded(
      [
        "try { process.kill(4242, 'SIGTERM'); } catch {}",
        'out.sent = sent;',
        'console.log(JSON.stringify(out));',
      ],
      {},
      { preload: false, before: STAND_IN_KILL },
    );
    assert.notEqual(run.status, 0);
    assert.deepEqual(run.result.sent, []);
    assert.match(run.stderr, new RegExp(`${CODE}: .*1 program`));
    assert.match(run.stderr, /process 4242 \(process\.kill: process\.kill\(4242, 'SIGTERM'\)\)/);
  });
});

describe('Feature: the suite policy names what a test may start and how it declares the rest', () => {
  const NEVER = [
    'semgrep',
    'docker',
    'gh',
    'aws',
    'az',
    'claude',
    'codex',
    'copilot',
    'trivy',
    'taskkill',
    'wmic',
    'kill',
    'pkill',
    'killall',
    'powershell',
    'pwsh',
  ];

  it('Scenario: Given every never-allowed program on the allow-list when each is judged then each is refused by name, and permit refuses it and every shell', () => {
    const run = runGuarded([
      `const never = ${JSON.stringify(NEVER)};`,
      "guard.restrict([process.execPath, ...never, 'C:\\\\Tools\\\\Semgrep.EXE']);",
      "out.verdicts = never.map(name => guard.verdict(name, ['--version'], false));",
      "out.byPath = guard.verdict('C:\\\\Tools\\\\Semgrep.EXE', ['--version'], false).refused;",
      "out.permits = [...never, 'cmd', 'sh', 'bash', '/usr/bin/semgrep'].map(name => attempt(() => guard.permit([name])));",
      'out.allow = guard.allow.length;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    for (const [index, verdict] of run.result.verdicts.entries()) {
      assert.deepEqual(verdict.refused, [NEVER[index]], NEVER[index]);
      assert.ok(
        verdict.reasons.some(reason => reason.startsWith(NEVER[index])),
        NEVER[index],
      );
    }
    assert.deepEqual(run.result.byPath, ['semgrep']);
    for (const error of run.result.permits) assert.match(error?.message ?? '', /never allowed/);
    assert.equal(run.result.allow, NEVER.length + 2);
  });

  it('Scenario: Given permit with a name and an absolute path when the test and a node child it starts judge them then both allow them, and a call without permit is refused', () => {
    const run = runGuarded([
      "const made = require('node:path').join(require('node:os').tmpdir(), 'made-up-tool.exe');",
      'out.before = guard.verdict(made, [], false).refused;',
      "guard.permit(['python', made]);",
      'out.after = guard.verdict(made, [], false).refused;',
      'out.inherited = process.env.THREATLINT_TEST_PROCESS_ALLOW;',
      "const childFile = require('node:path').join(__dirname, 'child.cjs');",
      `require('node:fs').writeFileSync(childFile, ${JSON.stringify(
        `const g = require(${JSON.stringify(GUARD)}); ` +
          'process.stdout.write(JSON.stringify(g.verdict(process.argv[2], [], false).refused));',
      )});`,
      "out.child = JSON.parse(cp.spawnSync(process.execPath, [childFile, made], { encoding: 'utf8', env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot || '' } }).stdout);",
      'out.other = guard.verdict(made + "x", [], false).refused;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.before, ['made-up-tool']);
    assert.deepEqual(run.result.after, []);
    assert.equal(run.result.child.length, 0, 'the followed node child inherits the permit');
    assert.match(run.result.inherited, /made-up-tool/);
    assert.deepEqual(run.result.other, ['made-up-tool.exex']);
  });

  it("Scenario: Given a permit for a file in the run's temporary folder when a followed node child started with another TMPDIR, TEMP and TMP judges it then the child honours it, and still refuses a path outside that folder", () => {
    // The child's own temporary folder is beside node, outside the run's; its env also names that
    // folder as the run's, which the guard must not take from a call.
    const run = runGuarded([
      "const p = require('node:path');",
      "const made = p.join(require('node:os').tmpdir(), 'made-up-tool.exe');",
      'guard.permit([made]);',
      'const other = p.dirname(process.execPath);',
      "const outside = p.join(other, 'made-up-tool.exe');",
      "const childFile = p.join(__dirname, 'child.cjs');",
      `require('node:fs').writeFileSync(childFile, ${JSON.stringify(
        `const g = require(${JSON.stringify(GUARD)}); ` +
          'const [made, outside] = process.argv.slice(2); ' +
          'let permitOutside = null; ' +
          'try { g.permit([outside]); } catch (error) { permitOutside = error.message; } ' +
          "process.stdout.write(JSON.stringify({ tmp: require('node:os').tmpdir(), made: g.verdict(made, [], false).refused, outside: g.verdict(outside, [], false).refused, permitOutside }));",
      )});`,
      "const env = { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot || '', TMPDIR: other, TEMP: other, TMP: other, THREATLINT_TEST_PROCESS_TEMP: other };",
      "const child = cp.spawnSync(process.execPath, [childFile, made, outside], { encoding: 'utf8', env });",
      'out.other = other;',
      'out.child = child.stdout ? JSON.parse(child.stdout) : child.stderr;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    const { child, other } = run.result;
    assert.equal(child.tmp, other, 'the child has a temporary folder of its own');
    assert.deepEqual(child.made, [], "the child honours the permit for the run's folder");
    assert.deepEqual(child.outside, ['made-up-tool']);
    assert.match(child.permitOutside ?? '', /not in this test's temporary folder/);
  });

  it('Scenario: Given THREATLINT_TEST_PROCESS_ALLOW exported in the shell that starts a run when the root of the run installs the guard, preloaded or required, then it refuses the programs the variable names and hands none of them to its children', t => {
    // A value exported in a developer's shell or a CI job, naming python and a made-up file in
    // the temporary folder: both are entries permit() would accept. verdict() only.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-allow-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const made = path.join(dir, 'made-up-tool.exe');
    fs.writeFileSync(made, '');
    const exported = { THREATLINT_TEST_PROCESS_ALLOW: JSON.stringify(['python', made]) };
    const lines = [
      `const made = ${JSON.stringify(made)};`,
      "out.python = guard.verdict('python3', ['-c', 'from threatlint.cli import main; main()', 'one-pager'], false).refused;",
      'out.made = guard.verdict(made, [], false).refused;',
      'out.allow = guard.allow.filter(entry => entry === made || entry === "python");',
      'out.variable = process.env.THREATLINT_TEST_PROCESS_ALLOW ?? null;',
      'console.log(JSON.stringify(out));',
    ];
    for (const preload of ['absolute', false]) {
      const run = runGuarded(lines, exported, { preload });
      assert.equal(run.status, 0, run.stderr);
      assert.deepEqual(
        run.result,
        { python: ['python3'], made: ['made-up-tool'], allow: [], variable: null },
        `preload: ${preload}`,
      );
    }
  });

  it('Scenario: Given permit with a program name other than python or an absolute path outside the temporary folder when it is called then it throws, and the interpreter it named still runs only the two Python scripts', () => {
    const run = runGuarded([
      "const p = require('node:path');",
      // An interpreter beside node: outside the temporary folder whether or not the file exists.
      "const interpreter = p.join(p.dirname(process.execPath), process.platform === 'win32' ? 'python.exe' : 'python3');",
      "out.permits = [[interpreter], ['/usr/bin/curl'], ['curl'], [p.join('relative', 'tool')]].map(entries => attempt(() => guard.permit(entries)));",
      "out.allowed = guard.allow.some(entry => entry === interpreter || entry === 'curl');",
      "guard.permit(['python']);",
      "out.cli = guard.verdict(interpreter, ['-m', 'threatlint', 'scan', '.'], false);",
      "out.inline = guard.verdict(interpreter, ['-c', 'import subprocess'], false).refused;",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    for (const error of run.result.permits) {
      assert.match(error?.message ?? '', /^permit\(entries\): /);
    }
    assert.match(run.result.permits[0].message, /not in this test's temporary folder/);
    assert.match(run.result.permits[2].message, /only 'python' by name/);
    assert.equal(run.result.allowed, false);
    assert.equal(run.result.cli.refused.length, 1);
    assert.match(run.result.cli.reasons.join(' '), /md_to_pdf\.py or the threatlint one-pager/);
    assert.equal(run.result.inline.length, 1);
  });

  it("Scenario: Given a made-up executable permitted by path when a call spells only its name then it is allowed when the call's PATH finds that file first, and refused when PATH finds another file first or none", t => {
    const windows = process.platform === 'win32';
    const make = () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-path-'));
      t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
      // Never started: verdict() only. Windows finds name.exe; elsewhere the file must be executable.
      const file = path.join(dir, windows ? 'made-up-tool.exe' : 'made-up-tool');
      fs.writeFileSync(file, '');
      fs.chmodSync(file, 0o755);
      return { dir, file };
    };
    const own = make();
    const other = make();
    const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-path-'));
    t.after(() => fs.rmSync(empty, { recursive: true, force: true }));
    const run = runGuarded([
      `const own = ${JSON.stringify(own)};`,
      `const other = ${JSON.stringify(other)};`,
      `const empty = ${JSON.stringify(empty)};`,
      "const p = require('node:path');",
      "const judge = (dirs, cwd) => guard.verdict('made-up-tool', [], false, { PATH: dirs.join(p.delimiter) }, cwd ?? empty).refused;",
      'out.before = judge([own.dir]);',
      'guard.permit([own.file]);',
      'out.found = judge([empty, own.dir]);',
      'out.otherFirst = judge([other.dir, own.dir]);',
      'out.none = judge([empty]);',
      'const before = process.env.NoDefaultCurrentDirectoryInExePath;',
      'delete process.env.NoDefaultCurrentDirectoryInExePath;',
      'out.otherInWorkingFolder = judge([own.dir], other.dir);',
      'if (before !== undefined) process.env.NoDefaultCurrentDirectoryInExePath = before;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.before, ['made-up-tool']);
    assert.deepEqual(run.result.found, []);
    assert.deepEqual(run.result.otherFirst, ['made-up-tool']);
    assert.deepEqual(run.result.none, ['made-up-tool']);
    // Windows searches the working folder first while this process lacks
    // NoDefaultCurrentDirectoryInExePath (cleared above); macOS and Linux search only PATH.
    assert.deepEqual(run.result.otherInWorkingFolder, windows ? ['made-up-tool'] : []);
  });

  it('Scenario: Given a permitted stub and a stand-in real program of the same name when a call spells only the name then the guard finds the file Node would start: the real one earlier on PATH, the stub when it comes first, a relative folder from the working folder, the extension Windows tries first, and a stub grown after permit stays allowed', t => {
    // verdict() only: neither file ever starts. 'real' plays a real program of the same name.
    const windows = process.platform === 'win32';
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-lookup-'));
    t.after(() => fs.rmSync(base, { recursive: true, force: true }));
    const folder = name => {
      fs.mkdirSync(path.join(base, name));
      return path.join(base, name);
    };
    const write = file => {
      fs.writeFileSync(file, '');
      fs.chmodSync(file, 0o755);
      return file;
    };
    const tool = windows ? 'made-up-tool.exe' : 'made-up-tool';
    const own = folder('own');
    const real = folder('real');
    const both = folder('both');
    const stub = write(path.join(own, tool));
    write(path.join(real, tool));
    // Windows tries name.com before name.exe in each folder; elsewhere neither name is the call's.
    write(path.join(both, 'made-up-tool.com'));
    const bothStub = write(path.join(both, 'made-up-tool.exe'));
    const run = runGuarded([
      `const base = ${JSON.stringify(base)};`,
      `const own = ${JSON.stringify(own)};`,
      `const real = ${JSON.stringify(real)};`,
      `const both = ${JSON.stringify(both)};`,
      `guard.permit(${JSON.stringify([stub, bothStub])});`,
      "const p = require('node:path');",
      'const judge = (name, dirs, cwd) => guard.verdict(name, [], false, { PATH: dirs.join(p.delimiter) }, cwd).refused;',
      "out.realEarlier = judge('made-up-tool', [real, own], base);",
      "out.realLater = judge('made-up-tool', [own, real], base);",
      "out.relative = judge('made-up-tool', ['own'], base);",
      "out.relativeToReal = judge('made-up-tool', ['real', own], base);",
      "out.comFirst = judge('made-up-tool', [both], base);",
      "out.exeSpelled = judge('made-up-tool.exe', [both], base);",
      `require('node:fs').writeFileSync(${JSON.stringify(stub)}, Buffer.alloc(5000));`,
      "out.grown = judge('made-up-tool', [own], base);",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, {
      realEarlier: ['made-up-tool'],
      realLater: [],
      relative: [],
      relativeToReal: ['made-up-tool'],
      comFirst: ['made-up-tool'],
      exeSpelled: [],
      // Only Python-named stubs are judged by size: a test that copies a real program over its
      // own stub does so on purpose.
      grown: [],
    });
  });

  it('Scenario: Given a permitted stub when a call spells only its name with an env that has no PATH, or on Windows with the folder of a stand-in real program quoted earlier on PATH, then it is refused where Node would look elsewhere first, and allowed where Node finds the stub first', t => {
    // verdict() only. Without PATH, Node (libuv) searches its default folders on macOS and Linux
    // (/usr/bin and /bin), so the guard finds no stub there; on Windows it searches the working
    // folder first while this process lacks NoDefaultCurrentDirectoryInExePath (cleared for that
    // call), where the stub is. On Windows libuv also reads a quoted PATH folder without its
    // quotes, so the stand-in real program in it comes first; elsewhere the quotes are part of the
    // folder's name, which does not exist, and the stub comes first.
    const windows = process.platform === 'win32';
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-lookup-'));
    t.after(() => fs.rmSync(base, { recursive: true, force: true }));
    const tool = windows ? 'made-up-tool.exe' : 'made-up-tool';
    for (const name of ['own', 'real']) {
      fs.mkdirSync(path.join(base, name));
      fs.writeFileSync(path.join(base, name, tool), '');
      fs.chmodSync(path.join(base, name, tool), 0o755);
    }
    const stub = path.join(base, 'own', tool);
    const run = runGuarded([
      `const base = ${JSON.stringify(base)};`,
      `guard.permit([${JSON.stringify(stub)}]);`,
      "const p = require('node:path');",
      'const before = process.env.NoDefaultCurrentDirectoryInExePath;',
      'delete process.env.NoDefaultCurrentDirectoryInExePath;',
      "out.noPath = guard.verdict('made-up-tool', [], false, {}, p.join(base, 'own')).refused;",
      'if (before !== undefined) process.env.NoDefaultCurrentDirectoryInExePath = before;',
      "const quoted = '\"' + p.join(base, 'real') + '\"' + p.delimiter + p.join(base, 'own');",
      "out.quoted = guard.verdict('made-up-tool', [], false, { PATH: quoted }, base).refused;",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, {
      noPath: windows ? [] : ['made-up-tool'],
      quoted: windows ? ['made-up-tool'] : [],
    });
  });

  it("Scenario: Given a permitted stub in a folder of this process's PATH when a call spells only its name with an env that has no PATH, then it is allowed on Windows, where libuv searches this process's PATH then, and refused elsewhere", t => {
    // verdict() only. A child env without PATH makes libuv on Windows look the name up in its own
    // process's PATH (and hand that PATH to the child); on macOS and Linux libuv searches its
    // default folders (/usr/bin and /bin), where no stub is.
    const windows = process.platform === 'win32';
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-lookup-'));
    t.after(() => fs.rmSync(base, { recursive: true, force: true }));
    const stub = path.join(base, 'own', windows ? 'made-up-tool.exe' : 'made-up-tool');
    fs.mkdirSync(path.dirname(stub));
    fs.writeFileSync(stub, '');
    fs.chmodSync(stub, 0o755);
    const run = runGuarded([
      `guard.permit([${JSON.stringify(stub)}]);`,
      `process.env.PATH = ${JSON.stringify(path.dirname(stub))};`,
      `out.noPath = guard.verdict('made-up-tool', [], false, {}, ${JSON.stringify(base)}).refused;`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, { noPath: windows ? [] : ['made-up-tool'] });
  });

  it("Scenario: Given a permitted stub find in the call's working folder and the System32 folder as the call's PATH when a call spells only find, then on Windows it is refused while this process carries NoDefaultCurrentDirectoryInExePath and allowed while it does not, and refused elsewhere", t => {
    // verdict() only: nothing starts. libuv on Windows searches the working folder only while this
    // process's own environment lacks the variable, whatever its value (the call's env plays no
    // part), so with it set Node would start System32's find.exe, not the stub (CR-204).
    const windows = process.platform === 'win32';
    const base = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-lookup-'));
    t.after(() => fs.rmSync(base, { recursive: true, force: true }));
    const stub = path.join(base, windows ? 'find.exe' : 'find');
    fs.writeFileSync(stub, '');
    fs.chmodSync(stub, 0o755);
    const system32 = windows
      ? path.win32.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32')
      : '/usr/bin';
    const run = runGuarded([
      `guard.permit([${JSON.stringify(stub)}]);`,
      "const NAME = 'NoDefaultCurrentDirectoryInExePath';",
      `const judge = () => guard.verdict('find', ['x'], false, { PATH: ${JSON.stringify(system32)} }, ${JSON.stringify(base)}).refused;`,
      'const before = process.env[NAME];',
      'try {',
      "  process.env[NAME] = '1';",
      '  out.set = judge();',
      '  delete process.env[NAME];',
      '  out.unset = judge();',
      '} finally {',
      '  if (before === undefined) delete process.env[NAME];',
      '  else process.env[NAME] = before;',
      '}',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(
      run.result,
      windows ? { set: ['find'], unset: [] } : { set: ['find'], unset: ['find'] },
    );
  });

  it('Scenario: Given a Python-named file in the temporary folder when it is a stub it is permitted by path, and when it is or becomes larger than a stub then the Python rule judges it', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-python-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const run = runGuarded([
      "const fs = require('node:fs');",
      "const p = require('node:path');",
      `const dir = ${JSON.stringify(dir)};`,
      "const stub = p.join(dir, 'python3');",
      "const big = p.join(dir, 'python.exe');",
      "const later = p.join(dir, 'py');",
      "fs.writeFileSync(stub, '');",
      'fs.writeFileSync(big, Buffer.alloc(5000));',
      'out.big = attempt(() => guard.permit([big]));',
      'guard.permit([stub, later]);',
      "const probe = ['-c', 'import importlib.util as u;print(1)'];",
      'out.stub = guard.verdict(stub, probe, false).refused;',
      'out.missing = guard.verdict(later, probe, false).refused;',
      'fs.writeFileSync(later, Buffer.alloc(5000));',
      'out.grown = guard.verdict(later, probe, false).refused;',
      // With python also permitted by name, the stub's own path entry still decides for it.
      "guard.permit(['python']);",
      'out.stubWithName = guard.verdict(stub, probe, false).refused;',
      'out.grownWithName = guard.verdict(later, probe, false).refused;',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.result.big?.message ?? '', /larger than a stub/);
    assert.deepEqual(run.result.stub, []);
    assert.deepEqual(run.result.missing, []);
    assert.deepEqual(run.result.grown, ['py']);
    assert.deepEqual(run.result.stubWithName, []);
    assert.deepEqual(run.result.grownWithName, ['py']);
  });

  it('Scenario: Given python permitted when an interpreter runs md_to_pdf.py, the one-pager command, the CLI otherwise, an inline probe or another script then only the first two are allowed', () => {
    const repo = path.resolve(__dirname, '..', '..');
    const md = path.join(repo, 'src', 'threatlint', 'data', 'scripts', 'md_to_pdf.py');
    const code = 'from threatlint.cli import main; main()';
    const cases = [
      ['py', [md, 'in.md', 'out.pdf']],
      ['C:\\Python312\\python.exe', ['-c', code, 'one-pager', 'r.md', 'o.pdf', '--avit', 'AVIT1']],
      ['python3', ['-c', code, 'aws', 'login']],
      ['python', ['-m', 'threatlint', 'one-pager']],
      ['py', ['-c', 'import importlib.util as u;print(1)']],
      ['python3', [path.join(repo, 'src', 'threatlint', 'data', 'scripts', 'gate_report.py')]],
    ];
    const run = runGuarded([
      `out.unpermitted = guard.verdict('python3', ${JSON.stringify([md])}, false).refused;`,
      "guard.permit(['python']);",
      `out.refused = ${JSON.stringify(cases)}.map(([file, args]) => guard.verdict(file, args, false));`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.unpermitted, ['python3']);
    assert.deepEqual(
      run.result.refused.map(verdict => verdict.refused),
      [[], [], ['python3'], ['python'], ['py'], ['python3']],
    );
    assert.match(
      run.result.refused[2].reasons.join(' '),
      /md_to_pdf\.py or the threatlint one-pager/,
    );
  });

  it('Scenario: Given python permitted when an interpreter runs the module-path probe or the one-pager after the options -P or -u, or another import, extra code or another option then only the probe and the one-pager are allowed', () => {
    const code = 'from threatlint.cli import main; main()';
    const probe = 'import tl_probe_0123456789ab; print(tl_probe_0123456789ab.__file__)';
    const cases = [
      ['python3', ['-c', probe]],
      ['py', ['-P', '-c', probe]],
      ['python', ['-P', '-u', '-c', 'import threatlint; print(threatlint.__file__)']],
      ['python3', ['-P', '-c', code, 'one-pager', 'r.md', 'o.pdf']],
      ['python3', ['-c', 'import json; print(json.__file__)']],
      ['python3', ['-c', 'import tl_probe_0123456789ab; print(threatlint.__file__)']],
      ['python3', ['-c', probe, 'extra']],
      ['python3', ['-I', '-c', probe]],
      ['python3', ['-P', '-c', code, 'aws', 'login']],
    ];
    const run = runGuarded([
      "guard.permit(['python']);",
      `out.refused = ${JSON.stringify(cases)}.map(([file, args]) => guard.verdict(file, args, false).refused);`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.refused, [
      [],
      [],
      [],
      [],
      ['python3'],
      ['python3'],
      ['python3'],
      ['python3'],
      ['python3'],
    ]);
  });

  it('Scenario: Given git fetch from the absolute path of a local directory, a missing one, a remote name, a URL or a transport when each is judged then only the local directory is allowed', () => {
    const run = runGuarded([
      "const local = require('node:os').tmpdir();",
      "const missing = require('node:path').join(local, 'no-such-repository-' + process.pid);",
      'out.refused = [',
      "  ['fetch', '--no-tags', '--depth=1', local, 'HEAD'],",
      "  ['fetch', missing, 'HEAD'],",
      "  ['fetch', 'origin'],",
      "  ['fetch', 'https://example.invalid/repo.git'],",
      "  ['fetch', 'ext::sh -c semgrep'],",
      "  ['fetch', '--upload-pack=semgrep', local],",
      // Into a repository in the temporary folder: a fetch writes there.
      "].map(args => guard.verdict('git', args, false, process.env, local).refused);",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.refused, [[], ['git'], ['git'], ['git'], ['git'], ['git']]);
  });

  it('Scenario: Given git with an abbreviated long option, a bundled short option or a fetch option that reaches another repository when each is judged then each is refused, and the plain local spellings are still allowed', () => {
    // verdict() only: nothing here starts git, so calc and origin are never run or reached.
    const refused = [
      ['fetch', '--upload-pac=calc', '<local>'],
      ['fetch', '--multiple', '<local>', 'origin'],
      ['fetch', '--mult', '<local>', 'origin'],
      ['fetch', '--all'],
      ['fetch', '--recurse-submodules=yes', '<local>'],
      ['fetch', '--recurse-submodules', '<local>'],
      ['fetch', '--negotiation-tip', '<local>', 'origin'],
      ['fetch', '-o', '<local>', 'origin'],
      ['rebase', '-xcalc', 'HEAD~1'],
      ['rebase', '-qx', 'calc', 'HEAD~1'],
      ['rebase', '--exe=calc', 'HEAD~1'],
      ['grep', '--open-files=calc', 'x'],
      ['grep', '-nOcalc', 'x'],
      ['commit', '--gpg=KEY', '-m', 'x'],
      ['log', '--show-sig'],
      ['archive', '--rem=https://example.invalid/repo.git', 'HEAD'],
    ];
    const allowed = [
      ['fetch', '<local>'],
      ['fetch', '--no-tags', '--depth=1', '<local>', 'HEAD'],
      ['fetch', '-q', '--recurse-submodules=no', '--', '<local>', 'main:refs/heads/copy'],
      ['grep', '-n', '-e', 'Oops'],
      ['grep', '-ne', 'O'],
      ['rev-parse', '--verify', 'HEAD'],
      ['log', '--reverse'],
      ['commit', '--no-verify', '-qm', 'fixture'],
    ];
    const run = runGuarded([
      "const local = require('node:os').tmpdir();",
      // Judged in the temporary folder, where an allowed git may write.
      "const judge = list => list.map(args => guard.verdict('git', args.map(arg => (arg === '<local>' ? local : arg)), false, process.env, local));",
      `out.refused = judge(${JSON.stringify(refused)});`,
      `out.allowed = judge(${JSON.stringify(allowed)}).map(verdict => verdict.refused);`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    for (const [index, verdict] of run.result.refused.entries()) {
      assert.deepEqual(verdict.refused, ['git'], JSON.stringify(refused[index]));
      assert.match(verdict.reasons.join(' '), /git/, JSON.stringify(refused[index]));
    }
    assert.deepEqual(
      run.result.allowed,
      allowed.map(() => []),
    );
  });

  it('Scenario: Given an allowed git started with an abbreviated long option when it runs then git itself refuses the abbreviation', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-abbreviated-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const run = runGuarded([
      `const target = require('node:path').join(${JSON.stringify(dir)}, 'repository');`,
      "const result = cp.spawnSync('git', ['init', '--quie', target], { encoding: 'utf8' });",
      'out.status = result.status;',
      'out.stderr = result.stderr;',
      "out.created = require('node:fs').existsSync(target);",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.notEqual(run.result.status, 0);
    assert.match(run.result.stderr, /disallowed abbreviated or ambiguous option 'quie'/);
    assert.equal(run.result.created, false);
  });

  it('Scenario: Given git arguments that start a browser, man, gpg or a configured program when each is judged then each is refused, and the same subcommands without them are allowed', () => {
    // verdict() only: nothing here starts git.
    const refused = [
      ['help', '--web', 'log'],
      ['help', 'log'],
      ['--help'],
      ['log', '--help'],
      ['-C', 'repo', 'commit', '--help'],
      ['verify-commit', 'HEAD'],
      ['verify-tag', 'v1'],
      ['commit', '-S', '-m', 'x'],
      ['commit', '-qSm', 'x'],
      ['commit', '--gpg-sign=KEY', '-m', 'x'],
      ['log', '--show-signature'],
      ['merge', '--verify-signatures', 'topic'],
      ['tag', '-s', '-m', 'x', 'v1'],
      ['tag', '-u', 'KEY', 'v1'],
      ['tag', '-v', 'v1'],
      ['tag', '--sign', 'v1'],
      ['rebase', '-S', 'main'],
      ['cherry-pick', '-S', 'HEAD'],
      ['config', 'core.fsmonitor', 'calc'],
      ['config', 'alias.x', '!calc'],
      ['config', 'set', 'filter.x.clean', 'calc'],
      ['config', 'core.pager', 'less'],
    ];
    const allowed = [
      ['commit', '--no-gpg-sign', '-qm', 'x'],
      ['commit', '-qmSigned', '--allow-empty'],
      ['grep', '-e', '--help'],
      ['log', '--show-notes'],
      ['config', 'user.email', 'fixture@example.invalid'],
      ['config', 'core.fsmonitor', 'false'],
      ['config', '--get', 'core.pager'],
      ['config', 'credential.helper', ''],
    ];
    const run = runGuarded([
      `out.refused = ${JSON.stringify(refused)}.map(args => guard.verdict('git', args, false));`,
      // In the temporary folder, where an allowed git may write.
      `out.allowed = ${JSON.stringify(allowed)}.map(args => guard.verdict('git', args, false, process.env, require('node:os').tmpdir()).refused);`,
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    for (const [index, verdict] of run.result.refused.entries()) {
      assert.deepEqual(verdict.refused, ['git'], JSON.stringify(refused[index]));
    }
    assert.deepEqual(
      run.result.allowed,
      allowed.map(() => []),
    );
  });

  it('Scenario: Given a git call whose env or shell prefix names a program for git to run when it is judged then it is refused, an empty value is allowed, and the same variable inherited unchanged is removed from git instead', () => {
    const inherited = "'user.name'='inherited-name'";
    const run = runGuarded(
      [
        "const judge = env => guard.verdict('git', ['status'], false, env).refused;",
        'out.refused = [',
        `  { GIT_CONFIG_PARAMETERS: ${JSON.stringify("'core.fsmonitor'='calc'")} },`,
        "  { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.sshCommand', GIT_CONFIG_VALUE_0: 'calc' },",
        "  { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'alias.st', GIT_CONFIG_VALUE_0: '!calc' },",
        "  { GIT_EXEC_PATH: '/tmp/tools' },",
        "  { GIT_SSH: 'calc' },",
        "  { GIT_SSH_COMMAND: 'calc' },",
        "  { GIT_EXTERNAL_DIFF: 'calc' },",
        "  { GIT_ASKPASS: 'calc' },",
        '].map(judge);',
        'out.allowed = [',
        "  { GIT_ASKPASS: '', GIT_TERMINAL_PROMPT: '0' },",
        "  { GIT_CONFIG_COUNT: '2', GIT_CONFIG_KEY_0: 'credential.helper', GIT_CONFIG_VALUE_0: '', GIT_CONFIG_KEY_1: 'core.hooksPath', GIT_CONFIG_VALUE_1: '/dev/null' },",
        '  process.env,',
        '].map(judge);',
        'out.shell = [',
        "  'GIT_EXTERNAL_DIFF=calc git diff',",
        "  'GIT_PAGER=less git log',",
        "  'GIT_TERMINAL_PROMPT=0 git status',",
        '].map(script => guard.verdict(script, [], true).refused);',
        `out.changed = judge({ ...process.env, GIT_CONFIG_PARAMETERS: ${JSON.stringify("'user.name'='other'")} });`,
        // The inherited value is removed from the git that starts: its user.name is not set.
        "const config = cp.spawnSync('git', ['config', '--get', 'user.name'], { encoding: 'utf8', cwd: require('node:os').tmpdir() });",
        'out.userName = config.stdout.trim();',
        'console.log(JSON.stringify(out));',
      ],
      { GIT_CONFIG_PARAMETERS: inherited },
    );
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(
      run.result.refused,
      run.result.refused.map(() => ['git']),
    );
    assert.equal(run.result.refused.length, 8);
    assert.deepEqual(run.result.allowed, [[], [], []]);
    assert.deepEqual(run.result.shell, [['git'], ['git'], []]);
    assert.deepEqual(run.result.changed, ['git']);
    assert.equal(run.result.userName, '');
  });

  it('Scenario: Given a signature program in a git env when it is judged then it is refused, the null-device path the review tools once gave included', () => {
    const pairs = rows =>
      Object.assign(
        { GIT_CONFIG_COUNT: String(rows.length) },
        ...rows.map(([key, value], index) => ({
          [`GIT_CONFIG_KEY_${index}`]: key,
          [`GIT_CONFIG_VALUE_${index}`]: value,
        })),
      );
    const keys = ['gpg.program', 'gpg.openpgp.program', 'gpg.x509.program', 'gpg.ssh.program'];
    // The value the interim table gave, a program, and another path below the null device.
    const envs = ['/dev/null/|', 'calc', '/dev/null/x'].flatMap(value =>
      keys.map(key => pairs([[key, value]])),
    );
    const run = runGuarded([
      "const judge = env => guard.verdict('git', ['status'], false, env).refused;",
      `const envs = ${JSON.stringify(envs)};`,
      'out.verdicts = envs.map(judge);',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(
      run.result.verdicts,
      envs.map(() => ['git']),
    );
  });

  it('Scenario: Given a repository that turns on signing, signature display and fsmonitor when an allowed git starts there then its editor is the no-op, its pager is cat, and signing, signature display and fsmonitor are off', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-neutral-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const run = runGuarded([
      "const read = args => cp.execFileSync('git', args, { encoding: 'utf8', cwd: " +
        `${JSON.stringify(dir)} }).trim();`,
      "read(['init', '-q']);",
      "read(['config', 'commit.gpgSign', 'true']);",
      "read(['config', 'tag.gpgSign', 'true']);",
      // git log would run gpg to show each signature.
      "read(['config', 'log.showSignature', 'true']);",
      // Written as a file, because the guard refuses git config core.fsmonitor true. Only
      // git config --get runs below, which never starts an fsmonitor.
      "require('node:fs').appendFileSync(require('node:path').join(" +
        `${JSON.stringify(dir)}, '.git', 'config'), '[core]\\n\\tfsmonitor = true\\n');`,
      "out.editor = read(['var', 'GIT_EDITOR']);",
      "out.sequenceEditor = read(['var', 'GIT_SEQUENCE_EDITOR']);",
      "out.pager = read(['var', 'GIT_PAGER']);",
      "out.commitSign = read(['config', '--get', 'commit.gpgSign']);",
      "out.tagSign = read(['config', '--get', 'tag.gpgSign']);",
      "out.showSignature = read(['config', '--get', 'log.showSignature']);",
      "out.fsmonitor = read(['config', '--get', 'core.fsmonitor']);",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, {
      editor: ':',
      sequenceEditor: ':',
      pager: 'cat',
      commitSign: 'false',
      tagSign: 'false',
      showSignature: 'false',
      fsmonitor: 'false',
    });
  });

  it('Scenario: Given git with -c core.fsmonitor=false, core.pager=cat or an empty core.alternateRefsCommand when it is judged then it is allowed, and any other -c is still refused', () => {
    const run = runGuarded([
      'out.refused = [',
      "  ['--no-pager', '-c', 'core.fsmonitor=false', '-c', 'core.pager=cat', 'grep', '-n', 'x'],",
      "  ['-c', 'core.fsmonitor=false', 'status'],",
      "  ['-c', 'core.fsmonitor=true', 'status'],",
      "  ['-c', 'core.pager=less', 'log'],",
      "  ['-c', 'core.fsmonitor=false', '-c', 'alias.x=!semgrep', 'x'],",
      "  ['-c', 'core.pager=cat', '-c', 'core.alternateRefsCommand=', 'log'],",
      "  ['-c', 'core.alternateRefsCommand=semgrep', 'log'],",
      "  ['-c', 'core.alternateRefsCommand', 'log'],",
      "].map(args => guard.verdict('git', args, false).refused);",
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.refused, [[], [], ['git'], ['git'], ['git'], [], ['git'], ['git']]);
  });

  it('Scenario: Given process.env names a global git configuration and a hooks path when an allowed git starts with or without its own env then it reads no global configuration and its hooks path is the null device', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-git-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const config = path.join(dir, 'global.gitconfig');
    fs.writeFileSync(
      config,
      '[user]\n\tname = developer-global\n[core]\n\thooksPath = /somewhere\n',
    );
    const run = runGuarded(
      [
        "const read = (args, options) => cp.execFileSync('git', args, { encoding: 'utf8', cwd: require('node:os').tmpdir(), ...options }).trim();",
        "out.global = read(['config', '--global', '--list']);",
        "out.hooks = read(['config', '--get', 'core.hooksPath']);",
        "out.ownEnv = read(['config', '--global', '--list'], { env: { ...process.env } });",
        "out.async = await new Promise(resolve => cp.execFile('git', ['config', '--get', 'core.hooksPath'], (error, stdout) => resolve(String(stdout).trim())));",
        'console.log(JSON.stringify(out));',
      ].map((line, index, lines) =>
        index === 0
          ? `(async () => {\n${line}`
          : index === lines.length - 1
            ? `${line}\n})();`
            : line,
      ),
      { GIT_CONFIG_GLOBAL: config },
    );
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, {
      global: '',
      hooks: '/dev/null',
      ownEnv: '',
      async: '/dev/null',
    });
  });
});

describe('Feature: the environment an allowed git starts with', () => {
  // spawnSync and ChildProcess.prototype.spawn are recording stand-ins installed before the guard
  // loads, so the guard wraps the stand-ins: no git starts in these scenarios. The stand-ins record
  // the GIT_* variables of the env the guard hands on, by name. Every inherited GIT_* variable is
  // dropped first, except the names a scenario keeps, so the developer's own cannot leak in.
  function standInSpawn(keep = []) {
    return [
      `const keep = new Set(${JSON.stringify(keep)});`,
      'for (const name of Object.keys(process.env)) if (/^GIT_/i.test(name) && !keep.has(name)) delete process.env[name];',
      "const standIn = require('node:child_process');",
      'const gitVariables = env => Object.fromEntries(Object.entries(env).filter(([name]) => /^GIT_/i.test(name)).sort(([a], [b]) => (a < b ? -1 : 1)));',
      'const recorded = [];',
      "standIn.spawnSync = (file, args, options) => { recorded.push(gitVariables((options && options.env) || {})); return { status: 0, stdout: '', stderr: '' }; };",
      "standIn.ChildProcess.prototype.spawn = function (options) { recorded.push(gitVariables(Object.fromEntries(options.envPairs.map(pair => [pair.slice(0, pair.indexOf('=')), pair.slice(pair.indexOf('=') + 1)])))); throw Object.assign(new Error('stand-in'), { code: 'STAND_IN' }); };",
      // Each call is made through spawnSync (the synchronous path) and spawn (Node's envPairs).
      "const both = options => { recorded.length = 0; cp.spawnSync('git', ['status'], options); attempt(() => cp.spawn('git', ['status'], options)); return [...recorded]; };",
    ];
  }
  const NEUTRAL = {
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_EDITOR: ':',
    GIT_PAGER: 'cat',
    GIT_SEQUENCE_EDITOR: ':',
    GIT_TEST_DISALLOW_ABBREVIATED_OPTIONS: '1',
  };
  /** The neutral configuration pairs, numbered from first. */
  const neutralConfig = first =>
    Object.fromEntries(
      [
        ['core.hooksPath', '/dev/null'],
        ['core.fsmonitor', 'false'],
        ['commit.gpgSign', 'false'],
        ['tag.gpgSign', 'false'],
        ['log.showSignature', 'false'],
      ].flatMap(([key, value], index) => [
        [`GIT_CONFIG_KEY_${first + index}`, key],
        [`GIT_CONFIG_VALUE_${first + index}`, value],
      ]),
    );
  const sorted = table =>
    Object.fromEntries(Object.entries(table).sort(([a], [b]) => (a < b ? -1 : 1)));

  it('Scenario: Given a git call with no env, with its own env, or with its own GIT_CONFIG_COUNT entries when the guard lets it start then git starts with exactly these GIT_* variables', () => {
    const run = runGuarded(
      [
        'out.noEnv = both(undefined);',
        "out.ownEnv = both({ env: { PATH: process.env.PATH || '', GIT_TERMINAL_PROMPT: '0' } });",
        "out.counted = both({ env: { PATH: process.env.PATH || '', GIT_CONFIG_COUNT: '2', GIT_CONFIG_KEY_0: 'user.name', GIT_CONFIG_VALUE_0: 'fixture', GIT_CONFIG_KEY_1: 'core.autocrlf', GIT_CONFIG_VALUE_1: 'false' } });",
        'out.refusals = guard.takeRefusals().length;',
        'console.log(JSON.stringify(out));',
      ],
      {},
      { preload: false, before: standInSpawn() },
    );
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.result.refusals, 0);
    const noEnv = sorted({ ...NEUTRAL, GIT_CONFIG_COUNT: '5', ...neutralConfig(0) });
    const ownEnv = sorted({ ...noEnv, GIT_TERMINAL_PROMPT: '0' });
    const counted = sorted({
      ...NEUTRAL,
      GIT_CONFIG_COUNT: '7',
      GIT_CONFIG_KEY_0: 'user.name',
      GIT_CONFIG_VALUE_0: 'fixture',
      GIT_CONFIG_KEY_1: 'core.autocrlf',
      GIT_CONFIG_VALUE_1: 'false',
      ...neutralConfig(2),
    });
    assert.deepEqual(run.result.noEnv, [noEnv, noEnv]);
    assert.deepEqual(run.result.ownEnv, [ownEnv, ownEnv]);
    assert.deepEqual(run.result.counted, [counted, counted]);
  });

  it('Scenario: Given repository-location variables inherited from the environment the run started in when an allowed git starts with no env or a copy of process.env then none reaches git, and a value the call or the test sets itself reaches git', () => {
    const location = {
      GIT_DIR: '/stand-in/inherited/.git',
      GIT_WORK_TREE: '/stand-in/inherited',
      GIT_INDEX_FILE: '/stand-in/inherited/.git/index',
      GIT_OBJECT_DIRECTORY: '/stand-in/inherited/.git/objects',
      GIT_ALTERNATE_OBJECT_DIRECTORIES: '/stand-in/inherited/alternates',
      GIT_COMMON_DIR: '/stand-in/inherited/.git',
      GIT_NAMESPACE: 'inherited',
      GIT_PREFIX: 'inherited/',
    };
    const run = runGuarded(
      [
        `const location = ${JSON.stringify(location)};`,
        'const pick = tables => tables.map(table => Object.fromEntries(Object.keys(location).filter(name => name in table).map(name => [name, table[name]])));',
        'out.noEnv = pick(both(undefined));',
        'out.copy = pick(both({ env: { ...process.env } }));',
        "out.own = pick(both({ env: { ...process.env, GIT_DIR: '/stand-in/own/.git' } }));",
        // The test changes process.env after the guard started: that value is the test's own.
        "process.env.GIT_WORK_TREE = '/stand-in/test';",
        'out.test = pick(both(undefined));',
        'console.log(JSON.stringify(out));',
      ],
      location,
      { preload: false, before: standInSpawn(Object.keys(location)) },
    );
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.noEnv, [{}, {}]);
    assert.deepEqual(run.result.copy, [{}, {}]);
    const own = { GIT_DIR: '/stand-in/own/.git' };
    assert.deepEqual(run.result.own, [own, own]);
    const test = { GIT_WORK_TREE: '/stand-in/test' };
    assert.deepEqual(run.result.test, [test, test]);
  });

  it("Scenario: Given GIT_DIR and GIT_WORK_TREE inherited from a hook that points at another repository when the code under test runs git in the test's own repository then git works on the test's repository, or on the one the call names itself", t => {
    // Stand-in repositories in this test's own temporary folder: 'inherited' plays the
    // developer's real repository, 'chosen' the one the test works in and 'named' one a call
    // points GIT_DIR at itself. Only git config --get runs against them, and each answers with
    // its own marker.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-location-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const { git } = require('./helpers/test-git.cjs');
    const repositories = {};
    for (const name of ['inherited', 'chosen', 'named']) {
      const repository = path.join(dir, name);
      fs.mkdirSync(repository);
      git(repository, ['init', '-q']);
      git(repository, ['config', 'threatlint.marker', name]);
      repositories[name] = repository;
    }
    const run = runGuarded(
      [
        `const repositories = ${JSON.stringify(repositories)};`,
        "const marker = options => cp.execFileSync('git', ['config', '--get', 'threatlint.marker'], { encoding: 'utf8', ...options }).trim();",
        'out.noEnv = marker({ cwd: repositories.chosen });',
        'out.copy = marker({ cwd: repositories.chosen, env: { ...process.env } });',
        "out.async = await new Promise(resolve => cp.execFile('git', ['config', '--get', 'threatlint.marker'], { cwd: repositories.chosen }, (error, stdout) => resolve(String(stdout).trim())));",
        "out.named = marker({ cwd: repositories.chosen, env: { ...process.env, GIT_DIR: require('node:path').join(repositories.named, '.git') } });",
        'console.log(JSON.stringify(out));',
      ].map((line, index, lines) =>
        index === 0
          ? `(async () => {\n${line}`
          : index === lines.length - 1
            ? `${line}\n})();`
            : line,
      ),
      {
        GIT_DIR: path.join(repositories.inherited, '.git'),
        GIT_WORK_TREE: repositories.inherited,
      },
    );
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, {
      noEnv: 'chosen',
      copy: 'chosen',
      async: 'chosen',
      named: 'named',
    });
  });

  it("Scenario: Given GIT_DIR, GIT_WORK_TREE and GIT_ASKPASS inherited by the root of a run when a followed node child started in another repository runs git then git works on the repository the test gave the child, the root's inherited values are still removed, and a GIT_ASKPASS the test gave the child is refused", t => {
    // Stand-in repositories in this test's own temporary folder: 'inherited' plays the
    // developer's real repository, 'chosen' the one the test points the child's GIT_DIR at, and
    // 'cwd' the child's working folder (in the suite, web/ inside the real checkout). Only git
    // config --get runs against them, and only when the child's guard does not refuse it.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'no-child-process-followed-location-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const { git } = require('./helpers/test-git.cjs');
    const repositories = {};
    for (const name of ['inherited', 'chosen', 'cwd']) {
      const repository = path.join(dir, name);
      fs.mkdirSync(repository);
      git(repository, ['init', '-q']);
      git(repository, ['config', 'threatlint.marker', name]);
      repositories[name] = repository;
    }
    const child =
      `const guard = require(${JSON.stringify(GUARD)}); ` +
      "const args = ['config', '--get', 'threatlint.marker']; " +
      "const refused = guard.verdict('git', args, false, process.env).refused; " +
      "const marker = refused.length ? null : require('node:child_process').execFileSync('git', args, { encoding: 'utf8' }).trim(); " +
      'process.stdout.write(JSON.stringify({ refused, marker }));';
    const run = runGuarded(
      [
        "const p = require('node:path');",
        `const repositories = ${JSON.stringify(repositories)};`,
        "const childFile = p.join(__dirname, 'child.cjs');",
        `require('node:fs').writeFileSync(childFile, ${JSON.stringify(child)});`,
        "const start = env => { const result = cp.spawnSync(process.execPath, [childFile], { cwd: repositories.cwd, encoding: 'utf8', env }); return result.stdout ? JSON.parse(result.stdout) : result.stderr; };",
        "const chosen = p.join(repositories.chosen, '.git');",
        'out.chosen = start({ ...process.env, GIT_DIR: chosen });',
        'out.copy = start({ ...process.env });',
        "out.askpass = start({ ...process.env, GIT_ASKPASS: 'chosen-askpass' });",
        // A call cannot name the root's values itself: the guard's own value replaces it.
        'out.named = start({ ...process.env, GIT_DIR: chosen, THREATLINT_TEST_PROCESS_GIT_START: JSON.stringify({ GIT_DIR: chosen }) });',
        'out.refusals = guard.takeRefusals().length;',
        'console.log(JSON.stringify(out));',
      ],
      {
        GIT_DIR: path.join(repositories.inherited, '.git'),
        GIT_WORK_TREE: repositories.inherited,
        GIT_ASKPASS: 'inherited-askpass',
      },
    );
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result, {
      chosen: { refused: [], marker: 'chosen' },
      copy: { refused: [], marker: 'cwd' },
      askpass: { refused: ['git'], marker: null },
      named: { refused: [], marker: 'chosen' },
      refusals: 0,
    });
  });

  // The values the root inherits, one of them a credential in GIT_CONFIG_PARAMETERS.
  const SECRET = 'proof-secret-7f3a';
  const INHERITED = {
    GIT_CONFIG_PARAMETERS: `'http.extraheader'='Authorization: Bearer ${SECRET}'`,
    GIT_ASKPASS: `/home/someone/askpass-${SECRET}.sh`,
  };
  const sha256 = value => require('node:crypto').createHash('sha256').update(value).digest('hex');
  // A followed child that reports what it was handed and how it judges the inherited values.
  const REPORTER =
    `const guard = require(${JSON.stringify(GUARD)}); ` +
    "process.stdout.write(JSON.stringify({ start: process.env.THREATLINT_TEST_PROCESS_GIT_START, refused: guard.verdict('git', ['status'], false, process.env).refused }));";

  it('Scenario: Given GIT_CONFIG_PARAMETERS holding a credential and GIT_ASKPASS inherited by the root of a run when it starts a followed node child then THREATLINT_TEST_PROCESS_GIT_START holds the SHA-256 of each value and never the value, and the child still treats both as inherited', () => {
    const run = runGuarded(
      [
        "const childFile = require('node:path').join(__dirname, 'reporter.cjs');",
        `require('node:fs').writeFileSync(childFile, ${JSON.stringify(REPORTER)});`,
        'out.root = process.env.THREATLINT_TEST_PROCESS_GIT_START;',
        "out.child = JSON.parse(cp.spawnSync(process.execPath, [childFile], { encoding: 'utf8' }).stdout);",
        'console.log(JSON.stringify(out));',
      ],
      INHERITED,
    );
    assert.equal(run.status, 0, run.stderr);
    const expected = {
      GIT_CONFIG_PARAMETERS: sha256(INHERITED.GIT_CONFIG_PARAMETERS),
      GIT_ASKPASS: sha256(INHERITED.GIT_ASKPASS),
    };
    for (const text of [run.result.root, run.result.child.start]) {
      assert.equal(text.includes(SECRET), false, text);
      assert.deepEqual(JSON.parse(text), expected);
    }
    assert.deepEqual(run.result.child.refused, []);
  });

  it('Scenario: Given a followed node child started through spawn, which builds its env as envPairs, when it reads THREATLINT_TEST_PROCESS_GIT_START then it holds the same digests as one started through spawnSync, with its own env or none', () => {
    const run = runGuarded(
      [
        '(async () => {',
        "const childFile = require('node:path').join(__dirname, 'reporter.cjs');",
        `require('node:fs').writeFileSync(childFile, ${JSON.stringify(REPORTER)});`,
        "const read = options => new Promise(resolve => { const child = cp.spawn(process.execPath, [childFile], options); let text = ''; child.stdout.on('data', data => (text += data)); child.on('close', () => resolve(JSON.parse(text))); });",
        'out.spawn = await read({});',
        'out.spawnOwnEnv = await read({ env: { ...process.env } });',
        "out.spawnSync = JSON.parse(cp.spawnSync(process.execPath, [childFile], { encoding: 'utf8' }).stdout);",
        'console.log(JSON.stringify(out));',
        '})();',
      ],
      INHERITED,
    );
    assert.equal(run.status, 0, run.stderr);
    const expected = {
      GIT_CONFIG_PARAMETERS: sha256(INHERITED.GIT_CONFIG_PARAMETERS),
      GIT_ASKPASS: sha256(INHERITED.GIT_ASKPASS),
    };
    for (const name of ['spawn', 'spawnOwnEnv', 'spawnSync']) {
      assert.deepEqual(JSON.parse(run.result[name].start), expected, name);
      assert.deepEqual(run.result[name].refused, [], name);
    }
  });

  it('Scenario: Given a root of its own run started with THREATLINT_TEST_PROCESS_GIT_START naming values it did not start with when it installs the guard then it hands down the digests of its own start environment and judges by them', () => {
    const run = runGuarded(
      [
        'out.start = process.env.THREATLINT_TEST_PROCESS_GIT_START;',
        "out.askpass = guard.verdict('git', ['status'], false, process.env).refused;",
        'console.log(JSON.stringify(out));',
      ],
      {
        GIT_ASKPASS: INHERITED.GIT_ASKPASS,
        // Claims nothing was inherited; honoured, it would make GIT_ASKPASS the test's own.
        THREATLINT_TEST_PROCESS_GIT_START: JSON.stringify({}),
      },
    );
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(JSON.parse(run.result.start), { GIT_ASKPASS: sha256(INHERITED.GIT_ASKPASS) });
    assert.deepEqual(run.result.askpass, []);
  });
});

describe('Feature: the guard module exports the names a test may use', () => {
  it('Scenario: Given the guard when a test requires it then it exports exactly these names', () => {
    const run = runGuarded([
      'out.names = Object.keys(guard);',
      'out.frozen = Object.isFrozen(guard);',
      'console.log(JSON.stringify(out));',
    ]);
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.result.names, [
      'code',
      'DEFAULT_ALLOW',
      'ProcessStartBlocked',
      'ProcessSignalBlocked',
      'programName',
      'programsOf',
      'verdict',
      'signalVerdict',
      'preloaded',
      'allow',
      'restrict',
      'permit',
      'open',
      'calls',
      'refusals',
      'takeRefusals',
    ]);
    assert.equal(run.result.frozen, true);
  });
});
