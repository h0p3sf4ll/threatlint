'use strict';

/**
 * Feature: a program that a reviewed repository brings with it is never started by its bare name.
 *
 * On Windows, Node (libuv) looks for a program named without a folder ('git') in the child's
 * working folder before PATH, so a repository that holds its own git.exe would have that file run
 * with the user's rights as soon as a tool starts git with the repository as working folder.
 * macOS and Linux search the working folder only when PATH names it. web/lib/program-search.cjs
 * sets NoDefaultCurrentDirectoryInExePath, which makes Windows search PATH only; every Node entry
 * point loads it first (the closed list below) and every environment written from nothing for a
 * child keeps it. On every system, loading it also keeps only the absolute entries of PYTHONPATH
 * (web/tests/inherited-pythonpath.test.cjs has the scenarios for the children that inherit it).
 *
 * The observable is which file a bare name starts, among copies under a made-up name
 * (tl-probe-<random>.exe) in the test's own temporary folders: of hostname.exe, which exits 0, and,
 * in the working folder of the first scenario, of find.exe, which exits 2 without arguments. There
 * the copy of hostname.exe sits in another folder, the call's whole PATH, and the child-process
 * guard allows only that copy, so a guard that looked in the working folder where libuv does not
 * would refuse the start. A real program's name is never planted. Each scenario starts its own node
 * child with the variable that switches the search off (NoDefaultCurrentDirectoryInExePath)
 * removed, because a shell such as Git Bash exports it.
 */
const { describe, it } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const VARIABLE = 'NoDefaultCurrentDirectoryInExePath';
const ROOT = path.resolve(__dirname, '..', '..');
const MODULE = path.join(ROOT, 'web', 'lib', 'program-search.cjs');
const WINDOWS_ONLY =
  process.platform !== 'win32' &&
  'Windows only: macOS and Linux never search the working folder for a bare program name';

/** A copy of hostname.exe named tl-probe-<random>.exe in a temporary folder the test removes. */
function plantedProgram(t) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-program-search-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10 }));
  const name = `tl-probe-${crypto.randomBytes(4).toString('hex')}`;
  const file = path.join(folder, `${name}.exe`);
  fs.copyFileSync(path.join(process.env.SystemRoot, 'System32', 'hostname.exe'), file);
  // The child-process guard allows exactly this made-up file, and only while it stays in the temporary folder.
  require('./helpers/no-child-process.cjs').permit([file]);
  return { folder, name };
}

/**
 * The same made-up name twice, in temporary folders the test removes: a copy of hostname.exe
 * (plantedProgram, the only one the guard allows) whose folder is to be the call's PATH, and a copy
 * of find.exe, which exits 2 when started without arguments, in the working folder.
 */
function plantedTwice(t) {
  const { folder: pathFolder, name } = plantedProgram(t);
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-program-search-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10 }));
  const find = path.join(process.env.SystemRoot, 'System32', 'find.exe');
  fs.copyFileSync(find, path.join(folder, `${name}.exe`));
  return { folder, name, pathFolder };
}

/** This process's environment without the variable, in whatever case a shell spelled it. */
function withoutVariable() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === VARIABLE.toLowerCase()) delete env[key];
  }
  return env;
}

/**
 * Starts a node child elsewhere (the temporary root), which runs `preamble` and then starts the
 * made-up program by its bare name with the planted folder as working folder and, given
 * `pathFolder`, an env of its own whose PATH is only that folder. Returns what it saw.
 */
function startByBareName({ folder, name, pathFolder }, preamble = '') {
  const code = `${preamble}
    const { spawnSync } = require('node:child_process');
    const options = { cwd: ${JSON.stringify(folder)}, encoding: 'utf8', windowsHide: true };
    const pathFolder = ${JSON.stringify(pathFolder ?? null)};
    if (pathFolder !== null) {
      // This process's env with PATH, in whatever case it is spelled, only that folder.
      options.env = Object.fromEntries(
        Object.entries(process.env).filter(([key]) => key.toUpperCase() !== 'PATH'),
      );
      options.env.PATH = pathFolder;
    }
    const started = spawnSync(${JSON.stringify(name)}, [], options);
    console.log(started.error ? 'not found: ' + started.error.code : 'started: ' + started.status);
  `;
  const child = spawnSync(process.execPath, ['-e', code], {
    cwd: os.tmpdir(),
    env: withoutVariable(),
    encoding: 'utf8',
    timeout: 60_000,
  });
  assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
  return child.stdout.trim().split('\n').at(-1);
}

describe('Feature: Node starts a bare program name from PATH only on Windows', () => {
  it(
    'Scenario: Given program-search.cjs loaded first when a node child starts by its bare name a ' +
      "program planted in the working folder and, as another program, in a folder of the call's " +
      'PATH then the one on PATH starts',
    { skip: WINDOWS_ONLY },
    t => {
      // Started, the working folder's copy (find.exe) exits 2 and the PATH copy (hostname.exe) 0.
      // The guard allows only the PATH copy: a guard that looked in the working folder first while
      // the variable is set, which libuv does not, would refuse this start.
      const preamble = `require(${JSON.stringify(MODULE)});`;
      assert.equal(startByBareName(plantedTwice(t), preamble), 'started: 0');
    },
  );

  it(
    'Scenario: Given a child without the variable that does not load program-search.cjs when it ' +
      'starts a program that exists only in the working folder by its bare name then it starts, ' +
      'so the variable is the cause',
    { skip: WINDOWS_ONLY },
    t => {
      assert.equal(startByBareName(plantedProgram(t)), 'started: 0');
    },
  );
});

describe('Feature: loading program-search.cjs sets the variable on Windows only', () => {
  /** What a fresh node child without the variable (or with `start`) sees after requiring the module. */
  function afterLoading(start) {
    const env = withoutVariable();
    if (start !== undefined) env[VARIABLE] = start;
    const code = `require(${JSON.stringify(MODULE)}); console.log(JSON.stringify(process.env[${JSON.stringify(VARIABLE)}] ?? null));`;
    const child = spawnSync(process.execPath, ['-e', code], {
      cwd: os.tmpdir(),
      env,
      encoding: 'utf8',
      timeout: 60_000,
    });
    assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
    return JSON.parse(child.stdout.trim().split('\n').at(-1));
  }

  it('Scenario: Given a process without the variable when the module loads then it is 1 on Windows and absent elsewhere', () => {
    assert.equal(afterLoading(), process.platform === 'win32' ? '1' : null);
  });

  it('Scenario: Given a value the user already set when the module loads then that value is kept', () => {
    assert.equal(afterLoading('0'), '0');
  });
});

describe('Feature: loading program-search.cjs keeps only absolute PYTHONPATH entries on every system', () => {
  it('Scenario: Given a PYTHONPATH with an empty, a relative and an absolute entry when the module loads in a fresh node child then only the absolute entry is left', () => {
    const absolute = path.join(os.tmpdir(), 'made-up-threatlint-python-folder');
    const env = { ...process.env, PYTHONPATH: ['', '.', absolute].join(path.delimiter) };
    const code = `require(${JSON.stringify(MODULE)}); console.log(JSON.stringify(process.env.PYTHONPATH ?? null));`;
    const child = spawnSync(process.execPath, ['-e', code], {
      cwd: os.tmpdir(),
      env,
      encoding: 'utf8',
      timeout: 60_000,
    });
    assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
    assert.equal(JSON.parse(child.stdout.trim().split('\n').at(-1)), absolute);
  });
});

describe('Feature: withProgramSearch keeps the rule in an environment written from nothing', () => {
  const { withProgramSearch } = require(MODULE);

  it('Scenario: Given Windows and an env without the variable when it is applied then a copy holds the variable set to 1', () => {
    const env = { PATH: 'C:\\Windows\\System32' };
    const result = withProgramSearch(env, 'win32');
    assert.deepEqual(result, { PATH: 'C:\\Windows\\System32', [VARIABLE]: '1' });
    assert.deepEqual(env, { PATH: 'C:\\Windows\\System32' });
  });

  it('Scenario: Given Windows and the variable in another case when it is applied then the env is unchanged', () => {
    const env = { PATH: 'C:\\bin', NODEFAULTCURRENTDIRECTORYINEXEPATH: '0' };
    assert.deepEqual(withProgramSearch(env, 'win32'), env);
  });

  it('Scenario: Given macOS or Linux when it is applied then the env is unchanged', () => {
    for (const platform of ['darwin', 'linux']) {
      assert.deepEqual(withProgramSearch({ PATH: '/usr/bin' }, platform), { PATH: '/usr/bin' });
    }
  });
});

/** The variable a child gets on this platform: '1' on Windows, none elsewhere. */
const EXPECTED = process.platform === 'win32' ? '1' : undefined;

describe('Feature: every reduced child environment keeps the variable on Windows', () => {
  /** Loads tools.cjs with child_process.execFile replaced by a recorder that never starts anything. */
  function toolsWithRecorder() {
    const modulePath = require.resolve('../lib/tools.cjs');
    const childProcess = require('node:child_process');
    const original = childProcess.execFile;
    const calls = [];
    delete require.cache[modulePath];
    childProcess.execFile = (file, args, options, callback) => {
      calls.push({ file, options });
      process.nextTick(() => callback(null, { stdout: '', stderr: '' }));
    };
    try {
      return { tools: require(modulePath), calls };
    } finally {
      childProcess.execFile = original;
      delete require.cache[modulePath];
    }
  }

  function repository(t) {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-program-search-repo-'));
    t.after(() => fs.rmSync(repo, { recursive: true, force: true, maxRetries: 10 }));
    fs.writeFileSync(path.join(repo, 'a.js'), 'const visible = 1;\n');
    return repo;
  }

  it('Scenario: Given the Bash inspection tool when it starts git in a repository then its built env holds the variable on Windows', async t => {
    const { tools, calls } = toolsWithRecorder();
    await tools.executeTool('Bash', { command: 'git status' }, repository(t));
    assert.equal(calls[0].options.env[VARIABLE], EXPECTED);
  });

  it('Scenario: Given the Grep inspection tool when it starts git in a repository then its built env holds the variable on Windows', async t => {
    const { tools, calls } = toolsWithRecorder();
    await tools.executeTool('Grep', { pattern: 'visible' }, repository(t));
    assert.equal(calls[0].file, 'git');
    assert.equal(calls[0].options.env[VARIABLE], EXPECTED);
  });

  it('Scenario: Given a parent env without the variable when Codex builds its allow-list env then it holds the variable on Windows', () => {
    const codex = require('../lib/codex.cjs');
    assert.equal(codex.childEnv({ PATH: '/usr/bin', HOME: '/home/reviewer' })[VARIABLE], EXPECTED);
  });

  it('Scenario: Given a parent env without the variable when a profile worker env is built then it holds the variable on Windows', t => {
    const { profileEnvironment } = require('../lib/profile-workers.cjs');
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-program-search-home-'));
    t.after(() => fs.rmSync(home, { recursive: true, force: true, maxRetries: 10 }));
    assert.equal(profileEnvironment(home, { PATH: '/usr/bin' })[VARIABLE], EXPECTED);
  });
});

/**
 * The closed list of Node entry points: each loads program-search.cjs before anything else. A new
 * entry point (a file run with node, a bot, a script) is added here; NOT_ENTRY_POINTS names the
 * files in the scanned folders that are modules or renderer preloads, each with its reason.
 */
const ENTRY_POINTS = Object.freeze([
  'web/server.js',
  'web/web-server.cjs',
  'web/profile-worker.cjs',
  'web/desktop/main.cjs',
  'web/desktop/build-icon.cjs',
  'web/examples/build-runtime-example.cjs',
  'web/examples/demo-app.cjs',
  'web/examples/mcp-client.cjs',
  'web/scripts/bench-hot-paths.cjs',
  'web/scripts/bench.cjs',
  'web/scripts/build-videos.cjs',
  'web/scripts/check-bundled-org.cjs',
  'web/scripts/credential-bindings.cjs',
  'web/scripts/desktop-sync.cjs',
  'web/scripts/format-proof.cjs',
  'web/scripts/http-api-reference.cjs',
  'web/scripts/live-review-smoke.cjs',
  'web/scripts/mcp-reference.cjs',
  'web/scripts/mcp.cjs',
  'web/scripts/profile-image-smoke.cjs',
  'web/scripts/prompt-surfaces.cjs',
  'web/scripts/video-narration.cjs',
  'web/scripts/write-bundled-org.cjs',
  'teams-app/bot.js',
  '.github/scripts/main-release-notes.cjs',
]);
const NOT_ENTRY_POINTS = Object.freeze({
  'web/desktop/preload.cjs': 'a sandboxed renderer preload, which has no process API',
  'web/desktop/splash-preload.cjs': 'a sandboxed renderer preload, which has no process API',
  'web/desktop/release-update.cjs': 'a module of desktop/main.cjs',
  'web/desktop/security-policy.cjs': 'a module of desktop/main.cjs',
  'web/desktop/setup-link.cjs': 'a module of desktop/main.cjs',
  'web/desktop/store-migration.cjs': 'a module of desktop/main.cjs',
  'web/desktop/update-source.cjs': 'a module of desktop/main.cjs',
  'web/desktop/updater.cjs': 'a module of desktop/main.cjs',
  'web/desktop/user-path.cjs': 'a module of desktop/main.cjs',
});
/** Folders whose JavaScript files are entry points unless NOT_ENTRY_POINTS says otherwise. */
const SCANNED = [
  'web',
  'web/desktop',
  'web/examples',
  'web/scripts',
  'teams-app',
  '.github/scripts',
];

describe('Feature: every Node entry point loads program-search.cjs first', () => {
  const acorn = require('acorn');

  /** The module the first statement after the directives requires, as a repository path, or null. */
  function firstRequire(entry) {
    const file = path.join(ROOT, entry);
    const program = acorn.parse(fs.readFileSync(file, 'utf8'), {
      ecmaVersion: 'latest',
      sourceType: 'script',
      allowHashBang: true,
      allowReturnOutsideFunction: true,
    });
    const first = program.body.find(node => !node.directive);
    const call = first?.type === 'ExpressionStatement' ? first.expression : null;
    if (
      call?.type !== 'CallExpression' ||
      call.callee.type !== 'Identifier' ||
      call.callee.name !== 'require' ||
      call.arguments[0]?.type !== 'Literal'
    )
      return null;
    const target = path.resolve(path.dirname(file), call.arguments[0].value);
    return path.relative(ROOT, target).split(path.sep).join('/');
  }

  it('Scenario: Given each listed entry point when its first statement is read then it requires web/lib/program-search.cjs', () => {
    const wrong = ENTRY_POINTS.filter(
      entry => firstRequire(entry) !== 'web/lib/program-search.cjs',
    );
    assert.deepEqual(
      wrong,
      [],
      'these entry points must start with require(".../lib/program-search.cjs")',
    );
  });

  it('Scenario: Given the scanned folders when their JavaScript files are listed then each is a listed entry point or a named module', () => {
    const found = SCANNED.flatMap(folder =>
      fs
        .readdirSync(path.join(ROOT, folder), { withFileTypes: true })
        .filter(item => item.isFile() && /\.(?:c?js)$/.test(item.name))
        .map(item => `${folder}/${item.name}`),
    );
    const unlisted = found.filter(
      file => !ENTRY_POINTS.includes(file) && !Object.hasOwn(NOT_ENTRY_POINTS, file),
    );
    assert.deepEqual(
      unlisted,
      [],
      'add each to ENTRY_POINTS (and require program-search.cjs first) or to NOT_ENTRY_POINTS with its reason',
    );
    assert.deepEqual(
      [...ENTRY_POINTS, ...Object.keys(NOT_ENTRY_POINTS)].filter(file => !found.includes(file)),
      [],
      'a listed file no longer exists',
    );
  });

  it('Scenario: Given web/package.json when its node commands and main are read then each product script is a listed entry point', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'web', 'package.json'), 'utf8'));
    const targets = Object.values(manifest.scripts)
      .flatMap(command =>
        [...command.matchAll(/\bnode(?:\s+--\S+)*\s+([\w./-]+\.c?js)\b/g)].map(match => match[1]),
      )
      .concat(manifest.main)
      .map(target => `web/${path.posix.normalize(target)}`)
      .filter(
        target => !target.startsWith('web/tests/') && !target.startsWith('web/node_modules/'),
      );
    assert.ok(targets.includes('web/server.js'));
    assert.deepEqual([...new Set(targets.filter(target => !ENTRY_POINTS.includes(target)))], []);
  });
});

/*
 * A relative PATH entry ('.', 'rel/bin', an empty one) names a folder below whatever folder its
 * reader works in: libuv joins it to the child's working folder, the reviewed root for the review
 * tools. These scenarios plant the program the tools start (grep, git) under its own name in such a
 * folder of the test's own temporary folder: on Windows a copy of System32's find.exe (a read-only
 * text search, whose header line of dashes shows in the reply), elsewhere a shell script whose whole
 * effect is to write a marker file there. The child-process guard allows the planted grep only
 * while the call's PATH finds it first (permit) and git by its name; a refusal of the real grep
 * after it is taken off the record.
 */
const WINDOWS = process.platform === 'win32';
const RELATIVE_FOLDER = path.join('rel', 'bin');
// What PATH is on Windows when none of its entries is kept: System32 below the Windows folder this
// process's environment names, SystemRoot or else windir when written with a drive letter and a
// separator and holding no ';' or quote, else C:\Windows.
const SYSTEM_FOLDER = path.win32.join(
  [process.env.SystemRoot, process.env.windir].find(value =>
    /^[A-Za-z]:[\\/][^;"']*$/.test(value ?? ''),
  ) ?? 'C:\\Windows',
  'System32',
);
// How tests/fixtures/path-entries.json writes that folder.
const SYSTEM_FOLDER_PLACEHOLDER = '<system folder>';

/** Sets this process's PATH, in whatever case Windows spells it, until the test ends. */
function withPath(t, value) {
  const previous = process.env.PATH;
  process.env.PATH = value;
  t.after(() => {
    if (previous === undefined) delete process.env.PATH;
    else process.env.PATH = previous;
  });
}

/** A temporary folder the test removes, and a scratch root in it that holds a.txt. */
function scratchRoot(t) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-relative-path-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10 }));
  const root = path.join(folder, 'root');
  fs.mkdirSync(root);
  // find.exe takes its first argument as the search string: "token" for grep, "--no-pager" for git.
  fs.writeFileSync(path.join(root, 'a.txt'), 'alpha token\n--no-pager line\n');
  return { folder, root: fs.realpathSync(root) };
}

/**
 * A scratch root that holds rel/bin/grep and rel/bin/git, with rel/bin as the first entry of this
 * process's PATH until the test ends (followed by the entries of rest, this process's PATH unless
 * the row names others). ran(reply) says whether a planted program ran.
 */
function relativePathRoot(t, rest = [process.env.PATH]) {
  const { folder, root } = scratchRoot(t);
  const marker = path.join(folder, 'planted-program-ran');
  for (const name of ['grep', 'git']) {
    const file = path.join(root, RELATIVE_FOLDER, WINDOWS ? `${name}.exe` : name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    if (WINDOWS) fs.copyFileSync(path.join(process.env.SystemRoot, 'System32', 'find.exe'), file);
    else fs.writeFileSync(file, `#!/bin/sh\necho ran >> '${marker}'\n`, { mode: 0o755 });
    if (name === 'grep') require('./helpers/no-child-process.cjs').permit([file]);
  }
  withPath(t, [RELATIVE_FOLDER, ...rest].join(path.delimiter));
  return {
    root,
    ran: reply => (WINDOWS ? reply.includes('----------') : fs.existsSync(marker)),
  };
}

describe('Feature: the review tools and a relative PATH entry', () => {
  const tools = require('../lib/tools.cjs');
  // Each start of a program by its bare name in the Workbench's review tools, by its reply.
  const STARTS = {
    'the Bash tool runs grep': root =>
      tools.executeTool('Bash', { command: 'grep token a.txt' }, root),
    'the Bash tool runs git': root =>
      tools.executeTool('Bash', { command: 'git log -- a.txt' }, root),
    'the Grep tool runs git': root =>
      tools.executeTool('Grep', { pattern: 'token', path: 'a.txt' }, root),
  };

  for (const [start, run] of Object.entries(STARTS)) {
    it(`Scenario: Given a first PATH entry relative to the root that holds the program when ${start} then the planted program does not start`, async t => {
      const { root, ran } = relativePathRoot(t);
      const reply = await run(root);
      require('./helpers/no-child-process.cjs').takeRefusals();
      assert.ok(!ran(reply), reply);
    });
  }

  // libuv on Windows looks a program up in this process's PATH when the child's env has none, joins
  // a relative entry to the child's working folder, and hands that PATH to the child. On macOS and
  // Linux it searches its default folders (/usr/bin, /bin) then.
  it(
    "Scenario: Given this process's PATH is only a folder relative to the root that holds grep when the Bash tool runs grep then the planted program does not start",
    {
      skip:
        !WINDOWS &&
        "Windows only: libuv on macOS and Linux never searches this process's PATH for a child",
    },
    async t => {
      const { root, ran } = relativePathRoot(t, []);
      const reply = await STARTS['the Bash tool runs grep'](root);
      require('./helpers/no-child-process.cjs').takeRefusals();
      assert.ok(!ran(reply), reply);
    },
  );

  it("Scenario: Given PATH with one absolute folder that holds no git when the Bash and Grep tools start git then each reply is libuv's own through the tool's error text", async t => {
    const { folder, root } = scratchRoot(t);
    // The tools' git builder, made at the first git call of this process, starts icacls by its
    // name on Windows: it is made before PATH loses every program.
    await tools.executeTool('Grep', { pattern: 'token', path: 'a.txt' }, root);
    const empty = path.join(folder, 'no-programs');
    fs.mkdirSync(empty);
    withPath(t, empty);
    assert.equal(
      await tools.executeTool('Bash', { command: 'git log -- a.txt' }, root),
      'Tool error: spawn git ENOENT',
    );
    assert.equal(
      await tools.executeTool('Grep', { pattern: 'token', path: 'a.txt' }, root),
      'Error: spawn git ENOENT',
    );
  });

  it('Scenario: Given a relative first PATH entry when the Bash and Grep tools start programs then the env each builds holds only the absolute entries', async t => {
    const { root } = scratchRoot(t);
    const absolute = process.env.PATH;
    withPath(t, ['rel', absolute].join(path.delimiter));
    const modulePath = require.resolve('../lib/tools.cjs');
    const childProcess = require('node:child_process');
    const original = childProcess.execFile;
    const calls = [];
    delete require.cache[modulePath];
    childProcess.execFile = (file, args, options, callback) => {
      calls.push(options.env);
      process.nextTick(() => callback(null, { stdout: '', stderr: '' }));
    };
    let recorded;
    try {
      recorded = require(modulePath);
    } finally {
      childProcess.execFile = original;
      delete require.cache[modulePath];
    }
    await recorded.executeTool('Bash', { command: 'cat a.txt' }, root);
    await recorded.executeTool('Bash', { command: 'git status' }, root);
    await recorded.executeTool('Grep', { pattern: 'token' }, root);
    assert.deepEqual(
      calls.map(env => env.PATH),
      [absolute, absolute, absolute],
    );
  });

  it('Scenario: Given a relative first PATH entry when the git builder starts git and icacls then the env each gets holds only the absolute entries in every case', async t => {
    const { root } = scratchRoot(t);
    const absolute = process.env.PATH;
    withPath(t, ['rel', absolute].join(path.delimiter));
    const childProcess = require('node:child_process');
    const seen = [];
    t.mock.method(childProcess, 'execFile', (file, args, options, callback) => {
      seen.push(options.env);
      process.nextTick(() => callback(new Error('recorded, not started'), Buffer.alloc(0)));
      return { stdin: { on() {}, destroy() {}, end() {} } };
    });
    t.mock.method(childProcess, 'execFileSync', (file, args, options) => {
      seen.push(options.env);
      return Buffer.alloc(0);
    });
    const gitShadow = require('../lib/git-shadow.cjs');
    assert.equal(await gitShadow.listIndex(root), null);
    gitShadow.protectFolder(root);
    assert.equal(seen.length, 3);
    for (const env of seen) {
      const names = Object.keys(env).filter(name => name.toUpperCase() === 'PATH');
      assert.ok(names.includes('PATH'));
      for (const name of names) assert.equal(env[name], absolute, name);
    }
  });
});

describe('Feature: loading program-search.cjs and PATH', () => {
  /** PATH (or null) in a fresh node child started with PATH=value once it has loaded the module. */
  function pathAfterLoading(value) {
    const env = {};
    for (const [key, item] of Object.entries(process.env))
      if (key.toUpperCase() !== 'PATH') env[key] = item;
    env.PATH = value;
    const code = `require(${JSON.stringify(MODULE)}); console.log(JSON.stringify(process.env.PATH ?? null));`;
    const child = spawnSync(process.execPath, ['-e', code], {
      cwd: os.tmpdir(),
      env,
      encoding: 'utf8',
      timeout: 60_000,
    });
    assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
    return JSON.parse(child.stdout.trim().split('\n').at(-1));
  }

  it('Scenario: Given PATH with relative and empty entries when the module loads in a fresh node child then only the absolute entry is left', () => {
    const absolute = path.join(os.tmpdir(), 'made-up-threatlint-program-folder');
    const value = ['rel', '', absolute, '.'].join(path.delimiter);
    assert.equal(pathAfterLoading(value), absolute);
  });

  it('Scenario: Given PATH with relative entries only when the module loads in a fresh node child then PATH is the System32 folder on Windows and removed elsewhere', () => {
    const value = ['.', RELATIVE_FOLDER, ''].join(path.delimiter);
    assert.equal(pathAfterLoading(value), WINDOWS ? SYSTEM_FOLDER : null);
  });
});

describe('Feature: PATH keeps only its absolute entries, on either system reading', () => {
  const { absolutePath, keepAbsolutePath, windowsSystemFolder } = require(MODULE);
  // The misspelt entry a user PATH can hold: %USERPOFILE% is no variable, so it never expands and
  // is read as a folder below the working folder.
  const MISSPELT = '%USERPOFILE%\\AppData\\Local\\Programs\\Python\\Python313\\';
  // The rows of tests/fixtures/path-entries.json (its "about" says how they are read): on Windows
  // a double quote at either end of an entry is not part of the folder (libuv reads the entry
  // without it), so the entry counts by the text inside, and an entry that opens a double quote
  // without closing it is never kept. libuv reads a single quote at either end as a quote too; an
  // entry that starts with one is never kept, a working absolute one ('C:\quoted') included, so no
  // kept entry starts with one. The value is split at every ';', inside quotes too.
  const { rows } = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'tests', 'fixtures', 'path-entries.json'), 'utf8'),
  );

  for (const { system, path: value, kept } of rows) {
    it(`Scenario: Given the ${system} PATH ${JSON.stringify(value)} when its absolute entries are kept then ${JSON.stringify(kept)} is left`, () => {
      assert.equal(
        absolutePath(value, system),
        kept === SYSTEM_FOLDER_PLACEHOLDER ? SYSTEM_FOLDER : kept,
      );
    });
  }

  it('Scenario: Given Windows and PATH in another case when the env is cleaned then that name is cleaned in place and is the System32 folder when nothing is left', () => {
    const env = { Path: `${MISSPELT};C:\\bin`, Other: 'rel' };
    assert.equal(keepAbsolutePath(env, 'win32'), env);
    assert.deepEqual(env, { Path: 'C:\\bin', Other: 'rel' });
    const relative = { PATH: '.;rel' };
    assert.deepEqual(keepAbsolutePath(relative, 'win32'), { PATH: SYSTEM_FOLDER });
    const empty = { path: '' };
    assert.deepEqual(keepAbsolutePath(empty, 'win32'), { path: SYSTEM_FOLDER });
  });

  it('Scenario: Given Windows and an env without PATH when the env is cleaned then PATH is the System32 folder', () => {
    assert.deepEqual(keepAbsolutePath({ Other: 'rel' }, 'win32'), {
      Other: 'rel',
      PATH: SYSTEM_FOLDER,
    });
  });

  it('Scenario: Given the Windows folder named by SystemRoot, windir or neither when the System32 folder is chosen then it is below the first one written with a drive letter and a separator, else below C:\\Windows', () => {
    assert.equal(
      windowsSystemFolder({ SystemRoot: 'D:\\Win', windir: 'E:\\W' }),
      'D:\\Win\\System32',
    );
    assert.equal(windowsSystemFolder({ SystemRoot: 'Win', windir: 'E:/W' }), 'E:\\W\\System32');
    assert.equal(
      windowsSystemFolder({ SystemRoot: '\\\\host.invalid\\share', windir: '\\Windows' }),
      'C:\\Windows\\System32',
    );
    assert.equal(windowsSystemFolder({}), 'C:\\Windows\\System32');
    assert.equal(windowsSystemFolder(), SYSTEM_FOLDER);
  });

  // libuv splits a PATH value at every ';' and reads a quote at either end of an entry as a quote:
  // 'C:\Windows;rel\System32' is C:\Windows and a relative rel\System32 for it (CR-205).
  const SEPARATOR_OR_QUOTE = ['C:\\Windows;rel', 'C:\\Win;dows', 'C:\\Windows"', "C:\\Win'dows"];

  it("Scenario: Given a SystemRoot or windir that holds a ';', '\"' or \"'\" after its drive letter when the System32 folder is chosen then it is passed over for windir, else C:\\Windows, so the folder stays one absolute entry for libuv", () => {
    for (const value of SEPARATOR_OR_QUOTE) {
      assert.equal(windowsSystemFolder({ SystemRoot: value, windir: 'E:\\W' }), 'E:\\W\\System32');
      assert.equal(windowsSystemFolder({ SystemRoot: value }), 'C:\\Windows\\System32', value);
      assert.equal(windowsSystemFolder({ windir: value }), 'C:\\Windows\\System32', value);
    }
  });

  it('Scenario: Given a SystemRoot or windir in quotes when the System32 folder is chosen then it is passed over for windir, else C:\\Windows', () => {
    for (const value of ['"C:\\Windows"', "'C:\\Windows'"]) {
      assert.equal(windowsSystemFolder({ SystemRoot: value, windir: 'E:\\W' }), 'E:\\W\\System32');
      assert.equal(windowsSystemFolder({ SystemRoot: value }), 'C:\\Windows\\System32', value);
      assert.equal(windowsSystemFolder({ windir: value }), 'C:\\Windows\\System32', value);
    }
  });

  it("Scenario: Given SystemRoot 'C:\\Windows' or 'D:/Win' when the System32 folder is chosen then it is below that folder", () => {
    assert.equal(
      windowsSystemFolder({ SystemRoot: 'C:\\Windows', windir: 'E:\\W' }),
      'C:\\Windows\\System32',
    );
    assert.equal(windowsSystemFolder({ SystemRoot: 'D:/Win' }), 'D:\\Win\\System32');
    assert.equal(windowsSystemFolder({ windir: 'D:/Win' }), 'D:\\Win\\System32');
  });

  it('Scenario: Given macOS or Linux when the env is cleaned then only PATH in its own case is cleaned', () => {
    for (const platform of ['darwin', 'linux']) {
      const env = { PATH: '/usr/bin:rel:', Path: 'rel', OTHER: '.' };
      keepAbsolutePath(env, platform);
      assert.deepEqual(env, { PATH: '/usr/bin', Path: 'rel', OTHER: '.' });
      assert.deepEqual(keepAbsolutePath({ PATH: '' }, platform), {});
      const absolute = { PATH: '/usr/bin:/bin' };
      assert.deepEqual(keepAbsolutePath(absolute, platform), { PATH: '/usr/bin:/bin' });
    }
  });
});
