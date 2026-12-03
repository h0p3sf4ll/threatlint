'use strict';

/**
 * Feature: a program the Workbench starts by name gets no PYTHONPATH entry that names its working
 * folder.
 *
 * Python makes every PYTHONPATH entry absolute against the working folder of the process that
 * reads it, so an empty entry (a leading, doubled or trailing separator, as setx leaves them) or a
 * relative one such as "." names that folder. The Workbench's own Python children get a filtered
 * value (python-module-path.test.cjs), but a program it starts by name inherits the variable, and
 * semgrep and aws are Python console scripts where pip, pipx or brew installed them: started with
 * the Workbench's working folder, such a program would import a sitecustomize.py or a package of
 * its own name from there.
 *
 * Each scenario starts a fresh node child, standing in for a Workbench entry point: it loads
 * web/lib/program-search.cjs first, as every entry point does, then replaces
 * child_process.execFile with a recorder (nothing real starts: the guard also refuses semgrep and
 * aws by name), loads the module under test and reports the PYTHONPATH each recorded start would
 * give its child (its own env, or the inherited process.env when it passes none).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const LIB = path.join(ROOT, 'web', 'lib');
const PROGRAM_SEARCH = path.join(LIB, 'program-search.cjs');
const ABSOLUTE = path.join(os.tmpdir(), 'made-up-threatlint-python-folder');

/** The whole PYTHONPATH value from entries. */
const joined = entries => entries.join(path.delimiter);

/**
 * Runs `body` (the statements of an async function) in a fresh node child that loads
 * program-search.cjs first, with PYTHONPATH set to `value` (removed when undefined) and a private
 * Threatlint home. Returns { loaded, starts }: PYTHONPATH after the load (null when unset), and
 * for each recorded execFile start its program and the PYTHONPATH its child gets.
 */
function workbenchChild(t, value, body, { cwd = os.tmpdir() } = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-inherited-pythonpath-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true, maxRetries: 10 }));
  const env = { ...process.env, THREATLINT_HOME: home, THREATLINT_STATE_DIR: home };
  for (const key of Object.keys(env)) {
    if (key.toUpperCase() === 'PYTHONPATH') delete env[key];
  }
  if (value !== undefined) env.PYTHONPATH = value;
  const code = `
    require(${JSON.stringify(PROGRAM_SEARCH)});
    const pythonPathOf = env => {
      const key = Object.keys(env).find(name =>
        process.platform === 'win32' ? name.toUpperCase() === 'PYTHONPATH' : name === 'PYTHONPATH');
      return key === undefined ? null : env[key];
    };
    const loaded = pythonPathOf(process.env);
    const childProcess = require('node:child_process');
    const starts = [];
    childProcess.execFile = (file, args, options, callback) => {
      const done = typeof options === 'function' ? options : callback;
      const own = options && typeof options === 'object' && options.env;
      starts.push({ file, pythonPath: pythonPathOf(own || process.env) });
      setImmediate(() => done(null, { stdout: '{"Parameters":[]}', stderr: '' }));
      return { on() {} };
    };
    (async () => {
      ${body}
      console.log(JSON.stringify({ loaded, starts }));
    })().catch(error => {
      console.error(error);
      process.exit(3);
    });
  `;
  const child = spawnSync(process.execPath, ['-e', code], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: 60_000,
    windowsHide: true,
  });
  assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
  return JSON.parse(child.stdout.trim().split('\n').at(-1));
}

const SEMGREP = `await require(${JSON.stringify(path.join(LIB, 'semgrep-preflight.cjs'))}).semgrepVersion();`;
const AWS = `await require(${JSON.stringify(path.join(LIB, 'parameter-store.cjs'))})
  .readParameters(['/made/up/name'], { region: 'us-east-1', profile: null });`;

const CHILDREN = [
  ['the Semgrep preflight starts semgrep --version', SEMGREP, 'semgrep'],
  ['a Parameter Store read starts aws', AWS, 'aws'],
];

describe('Feature: a program the Workbench starts by name and its inherited PYTHONPATH', () => {
  for (const [label, body, program] of CHILDREN) {
    it(`Scenario: Given a PYTHONPATH with an empty entry, an absolute folder and ".", when ${label}, then the child gets the absolute folder only`, t => {
      const { loaded, starts } = workbenchChild(t, joined(['', ABSOLUTE, '.']), body);
      assert.equal(loaded, ABSOLUTE);
      assert.deepEqual(starts, [{ file: program, pythonPath: ABSOLUTE }]);
    });

    it(`Scenario: Given a PYTHONPATH with only an empty and a relative entry, when ${label}, then the child gets no PYTHONPATH`, t => {
      const { loaded, starts } = workbenchChild(t, joined(['', 'lib', '']), body);
      assert.equal(loaded, null);
      assert.deepEqual(starts, [{ file: program, pythonPath: null }]);
    });

    it(`Scenario: Given a PYTHONPATH of absolute folders only, when ${label}, then the child gets it unchanged`, t => {
      const value = joined([ABSOLUTE, path.join(ABSOLUTE, 'second')]);
      const { loaded, starts } = workbenchChild(t, value, body);
      assert.equal(loaded, value);
      assert.deepEqual(starts, [{ file: program, pythonPath: value }]);
    });

    it(`Scenario: Given no PYTHONPATH, when ${label}, then the child gets none`, t => {
      const { loaded, starts } = workbenchChild(t, undefined, body);
      assert.equal(loaded, null);
      assert.deepEqual(starts, [{ file: program, pythonPath: null }]);
    });
  }
});

describe('Feature: a development checkout finds the package whatever PYTHONPATH the Workbench was given', () => {
  it('Scenario: Given the Workbench started in the checkout with the relative PYTHONPATH src, when runCli starts the CLI, then its child gets the absolute src folder of the checkout first and no relative entry', t => {
    const body = `
      const { EventEmitter } = require('node:events');
      const { PassThrough } = require('node:stream');
      process.env.THREATLINT_PYTHON = ${JSON.stringify(path.join(ABSOLUTE, 'python'))};
      const launcher = require(${JSON.stringify(path.join(LIB, 'python-cli.cjs'))});
      const spawnImpl = (file, args, options) => {
        starts.push({ file: 'python', pythonPath: options.env.PYTHONPATH, root: launcher.pythonPath() });
        const child = new EventEmitter();
        child.stdin = new PassThrough();
        child.stdout = new PassThrough();
        child.stderr = new PassThrough();
        child.kill = () => true;
        setImmediate(() => child.emit('close', 0));
        return child;
      };
      await launcher.runCli(['--version'], { spawnImpl });
    `;
    const { starts } = workbenchChild(t, 'src', body, { cwd: ROOT });
    assert.equal(starts.length, 1);
    const [{ pythonPath, root }] = starts;
    assert.equal(pythonPath, root);
    assert.ok(path.isAbsolute(root), root);
    assert.ok(fs.existsSync(path.join(root, 'threatlint', 'cli.py')), root);
  });
});

describe('Feature: keepAbsolutePythonPath is the Workbench rule for PYTHONPATH on every system', () => {
  const { absolutePythonPath, keepAbsolutePythonPath } = require(PROGRAM_SEARCH);

  it('Scenario: Given Windows entries with empty, relative and drive-letter entries, when the rule is applied, then only the absolute ones stay, in order', () => {
    assert.equal(
      absolutePythonPath(';C:\\tools\\py;.;src;;D:\\lib;', 'win32'),
      'C:\\tools\\py;D:\\lib',
    );
  });

  it('Scenario: Given macOS or Linux entries separated by colons, when the rule is applied, then only the absolute ones stay', () => {
    for (const platform of ['darwin', 'linux']) {
      assert.equal(
        absolutePythonPath(':/opt/py:.:src::/usr/lib/py:', platform),
        '/opt/py:/usr/lib/py',
      );
    }
  });

  it('Scenario: Given Windows and PYTHONPATH spelled PythonPath, when env is cleaned, then that variable keeps only its absolute entries and no second spelling appears', () => {
    const env = { Path: 'C:\\Windows', PythonPath: ';C:\\tools' };
    assert.equal(keepAbsolutePythonPath(env, 'win32'), env);
    assert.deepEqual(env, { Path: 'C:\\Windows', PythonPath: 'C:\\tools' });
  });

  it('Scenario: Given Linux and a lower-case pythonpath, when env is cleaned, then it is left alone because Linux names are case-sensitive', () => {
    const env = { pythonpath: ':.', PYTHONPATH: '.:/opt/py' };
    keepAbsolutePythonPath(env, 'linux');
    assert.deepEqual(env, { pythonpath: ':.', PYTHONPATH: '/opt/py' });
  });

  it('Scenario: Given only relative or empty entries, when env is cleaned, then PYTHONPATH is removed', () => {
    const env = { PYTHONPATH: '.:src:' };
    keepAbsolutePythonPath(env, 'linux');
    assert.deepEqual(env, {});
  });

  it('Scenario: Given an absolute value or no PYTHONPATH, when env is cleaned, then env is unchanged', () => {
    assert.deepEqual(keepAbsolutePythonPath({ PYTHONPATH: '/opt/py' }, 'linux'), {
      PYTHONPATH: '/opt/py',
    });
    assert.deepEqual(keepAbsolutePythonPath({ PATH: '/usr/bin' }, 'darwin'), { PATH: '/usr/bin' });
  });
});

/**
 * One table for both copies of the Workbench rule (web/lib/program-search.cjs and the extension's
 * ide/vscode/program.js): a platform, one PYTHONPATH entry, and whether the rule keeps it.
 */
const ENTRY_ROWS = Object.freeze([
  // Windows: a drive letter, a colon and a separator, in either separator style, or a share.
  ['win32', 'C:\\py', true],
  ['win32', 'C:/py', true],
  ['win32', 'c:\\py', true],
  ['win32', '\\\\srv\\py', true],
  ['win32', '//srv/py', true],
  ['win32', '\\\\?\\C:\\py', true],
  ['win32', '', false],
  ['win32', '.', false],
  ['win32', 'src', false],
  ['win32', '..\\lib', false],
  ['win32', 'lib/py', false],
  // Drive-relative: Python reads it against that drive's own working folder.
  ['win32', 'C:py', false],
  ['win32', 'C:', false],
  // Rooted without a drive: Python reads it against the drive of the reading process's working
  // folder, so with a repository at the root of a mapped, removable or subst drive it names the
  // repository. path.win32.isAbsolute calls these absolute; the rule does not.
  ['win32', '\\py', false],
  ['win32', '/py', false],
  ['win32', '\\', false],
  ['win32', '/', false],
  // Three separators: no host name, so no share.
  ['win32', '\\\\\\srv', false],
  // macOS and Linux: an entry that starts with a slash, nothing else; a backslash is a name.
  ...['darwin', 'linux'].flatMap(platform => [
    [platform, '/opt/py', true],
    [platform, '//srv/py', true],
    [platform, '/', true],
    [platform, '', false],
    [platform, '.', false],
    [platform, 'src', false],
    [platform, '../lib', false],
    [platform, '\\py', false],
    [platform, '\\\\srv\\py', false],
  ]),
]);

describe('Feature: the VS Code extension applies the same PYTHONPATH rule as the Workbench', () => {
  // The extension is packaged on its own and cannot load web/lib, so program.js keeps a copy.
  const workbench = require(PROGRAM_SEARCH).absolutePythonPath;
  const extension = require(path.join(ROOT, 'ide', 'vscode', 'program.js')).absolutePythonPath;

  for (const [label, rule] of [
    ['the Workbench rule', workbench],
    ["the extension's rule", extension],
  ]) {
    it(`Scenario: Given each entry of the shared table when ${label} is applied then it keeps exactly the entries the table marks`, () => {
      for (const [platform, entry, kept] of ENTRY_ROWS)
        assert.equal(
          rule(entry, platform),
          kept ? entry : '',
          `${platform} ${JSON.stringify(entry)}`,
        );
    });
  }

  it('Scenario: Given the same PYTHONPATH values on Windows, macOS and Linux, when both rules are applied, then they keep the same entries', () => {
    const entries = [
      '',
      '.',
      'src',
      '..',
      'C:\\py',
      'C:py',
      '\\py',
      '\\',
      '/opt/py',
      '\\\\srv\\py',
      '\\\\\\srv',
      '"C:\\q"',
    ];
    for (const platform of ['win32', 'darwin', 'linux']) {
      const delimiter = platform === 'win32' ? ';' : ':';
      for (const a of entries)
        for (const b of entries) {
          const value = [a, b, '/usr/lib'].join(delimiter);
          assert.equal(
            extension(value, platform),
            workbench(value, platform),
            `${platform} ${value}`,
          );
        }
      assert.equal(extension(undefined, platform), workbench(undefined, platform));
    }
  });
});

/**
 * The closed list of product sources that name PYTHONPATH, each with its reason. The rule stands
 * in program-search.cjs, which every entry point loads first, so a start site needs nothing of
 * its own; what could undo it is code that sets PYTHONPATH after load or gives a child a value of
 * its own. A source that names the variable and is not listed fails here until it is reviewed.
 *
 * What this static read cannot see: an env object assembled at run time from saved settings or
 * from a caller's argument that carries a PYTHONPATH key (runCli and the *-Shell fleet spread a
 * caller's env after their own PYTHONPATH; no caller passes one today), a computed property name,
 * and a process that a package under node_modules starts with an environment of its own.
 */
const NAMES_PYTHONPATH = Object.freeze({
  'web/lib/program-search.cjs': 'the rule: keeps only absolute entries in process.env at load',
  'web/lib/python-cli.cjs':
    "the Workbench's Python children: the package folder, then absolute entries",
  'web/lib/aws-parameters.cjs': 'AWS sign-in child: childPythonPath',
  'web/lib/report-writer.cjs': 'PDF converter: absolutePythonPath',
  'web/lib/routes/sidekick.cjs': 'Sidekick CLI child: childPythonPath',
  'web/lib/runtime-sandbox.cjs': 'runtime sandbox bridge child: childPythonPath',
  'web/lib/semgrep-engine.cjs': 'Semgrep engine status children: childPythonPath',
  'web/lib/two-shell-fleet.cjs': '*-Shell fleet collector child: childPythonPath',
  'ide/vscode/program.js': "the extension's copy of the rule for each child's own environment",
});
/** Folders read recursively for product JavaScript (tests and node_modules left out). */
const PRODUCT_FOLDERS = ['web/lib', 'web/desktop', 'web/scripts', 'teams-app', 'ide/vscode'];
const PRODUCT_FILES = [
  'web/server.js',
  'web/web-server.cjs',
  'web/profile-worker.cjs',
  '.github/scripts/main-release-notes.cjs',
];

function productSources() {
  const found = [...PRODUCT_FILES];
  const walk = folder => {
    for (const item of fs.readdirSync(path.join(ROOT, folder), { withFileTypes: true })) {
      const relative = `${folder}/${item.name}`;
      if (item.isDirectory()) {
        if (item.name !== 'node_modules' && item.name !== 'test') walk(relative);
      } else if (/\.(?:c?js)$/.test(item.name)) found.push(relative);
    }
  };
  PRODUCT_FOLDERS.forEach(walk);
  return found;
}

/** Every node of an acorn tree. */
function* nodes(node) {
  if (!node || typeof node.type !== 'string') return;
  yield node;
  for (const value of Object.values(node)) {
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') yield* nodes(child);
    }
  }
}

const isName = (node, name) =>
  (node?.type === 'Identifier' && node.name === name) ||
  (node?.type === 'Literal' && node.value === name);

function parseText(text, sourceType = 'script') {
  return require('acorn').parse(text, {
    ecmaVersion: 'latest',
    sourceType,
    allowHashBang: true,
    allowReturnOutsideFunction: sourceType === 'script',
  });
}

function parse(file) {
  return parseText(fs.readFileSync(path.join(ROOT, file), 'utf8'));
}

/**
 * The VS Code extension cannot clean process.env (its host is shared with other extensions), so
 * every child it starts must get its own environment from childOptions (ide/vscode/program.js).
 * This read covers every .js, .cjs and .mjs file under ide/vscode (test/ and node_modules/ left
 * out; .mjs is read as a module): how each loads child_process (the closed list below: require,
 * import or import()), and each start, which must pass a childOptions(...) call as an argument:
 * a call named execFile, execFileSync, spawn, spawnSync, fork, exec or execSync, as a bare name
 * or a member (cp.spawn, cp['spawn']); a RegExp's exec() counts as a start too. A terminal or a
 * task the VS Code API starts (vscode.window.createTerminal, new vscode.ProcessExecution or
 * ShellExecution) counts as a start as well, and never as covered, even with childOptions among
 * its arguments: VS Code merges the env it is given into its own environment (TerminalOptions.env
 * unless strictEnv is set, ProcessExecutionOptions.env, ShellExecutionOptions.env), so a key that
 * childEnv leaves out stays inherited, and on macOS and Linux childOptions often gives no env at
 * all. Such a child takes the user's PYTHONPATH as it is, empty and relative entries included, and
 * runs in the workspace folder by default. Every start that is not covered must be named, with its
 * reason, in VSCODE_START_EXCEPTIONS.
 *
 * What it cannot see: a start function held under another name (const run = cp.execFile, or
 * passed as a value), a member with a computed non-literal name, and require or import() with a
 * computed module name.
 */
const CHILD_PROCESS = new Set(['child_process', 'node:child_process']);
const STARTS = new Set([
  'execFile',
  'execFileSync',
  'spawn',
  'spawnSync',
  'fork',
  'exec',
  'execSync',
  'createTerminal',
  'ProcessExecution',
  'ShellExecution',
]);
/** Starts through the VS Code API: childOptions cannot cover them, so each needs an exception. */
const VSCODE_API_STARTS = new Set(['createTerminal', 'ProcessExecution', 'ShellExecution']);
const VSCODE_CHILD_PROCESS = Object.freeze({
  'ide/vscode/extension.js': { childProcess: ['execFile'], starts: 2, withChildOptions: 2 },
  'ide/vscode/models.js': { childProcess: ['execFile'], starts: 1, withChildOptions: 1 },
});
/** Starts that do not pass childOptions, per file: { starts, reason }. None today. */
const VSCODE_START_EXCEPTIONS = Object.freeze({});

function vscodeSources(root = ROOT) {
  const found = {};
  const walk = folder => {
    for (const item of fs.readdirSync(path.join(root, folder), { withFileTypes: true })) {
      const relative = `${folder}/${item.name}`;
      if (item.isDirectory()) {
        if (item.name !== 'node_modules' && item.name !== 'test') walk(relative);
      } else if (/\.(?:c?js|mjs)$/.test(item.name))
        found[relative] = fs.readFileSync(path.join(root, relative), 'utf8');
    }
  };
  walk('ide/vscode');
  return found;
}

/** The module name a literal or a template literal without substitutions holds, else null. */
const staticString = node =>
  node?.type === 'Literal'
    ? node.value
    : node?.type === 'TemplateLiteral' && node.expressions.length === 0
      ? node.quasis[0].value.cooked
      : null;

const requiresChildProcess = node =>
  (node?.type === 'CallExpression' &&
    node.callee.type === 'Identifier' &&
    node.callee.name === 'require' &&
    CHILD_PROCESS.has(staticString(node.arguments[0]))) ||
  (node?.type === 'ImportExpression' && CHILD_PROCESS.has(staticString(node.source)));

/** How a tree loads child_process: 'execFile', 'execFile as run', '* as cp' or 'inline'. */
function childProcessBindings(tree) {
  const bindings = [];
  const declared = new Set();
  for (const node of tree) {
    if (node.type === 'ImportDeclaration' && CHILD_PROCESS.has(node.source.value)) {
      for (const specifier of node.specifiers) {
        if (specifier.type === 'ImportNamespaceSpecifier')
          bindings.push(`* as ${specifier.local.name}`);
        else if (specifier.type === 'ImportDefaultSpecifier')
          bindings.push(`default as ${specifier.local.name}`);
        else {
          const key = specifier.imported.name ?? specifier.imported.value;
          bindings.push(specifier.local.name === key ? key : `${key} as ${specifier.local.name}`);
        }
      }
      if (!node.specifiers.length) bindings.push('inline');
      continue;
    }
    if (node.type !== 'VariableDeclarator' || !requiresChildProcess(node.init)) continue;
    declared.add(node.init);
    if (node.id.type === 'Identifier') bindings.push(`* as ${node.id.name}`);
    else
      for (const property of node.id.properties) {
        if (property.type === 'RestElement') {
          bindings.push(`...${property.argument.name}`);
          continue;
        }
        const key = property.key.name ?? property.key.value;
        const local =
          property.value.type === 'AssignmentPattern' ? property.value.left : property.value;
        bindings.push(local.name === key ? key : `${key} as ${local.name}`);
      }
  }
  for (const node of tree)
    if (requiresChildProcess(node) && !declared.has(node)) bindings.push('inline');
  return bindings;
}

/** The name a call is made by: a bare name, or a member's literal property. */
function calledName(callee) {
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type !== 'MemberExpression') return null;
  if (!callee.computed) return callee.property.name;
  return callee.property.type === 'Literal' ? callee.property.value : null;
}

/** For each source that loads child_process or makes a start call: its bindings and counts. */
function vscodeStartSummary(sources) {
  const summary = {};
  for (const [file, text] of Object.entries(sources)) {
    const tree = [...nodes(parseText(text, file.endsWith('.mjs') ? 'module' : 'script'))];
    const childProcess = childProcessBindings(tree);
    let starts = 0;
    let withChildOptions = 0;
    for (const node of tree) {
      if (node.type !== 'CallExpression' && node.type !== 'NewExpression') continue;
      const name = calledName(node.callee);
      if (!STARTS.has(name)) continue;
      starts += 1;
      const passes =
        !VSCODE_API_STARTS.has(name) &&
        node.arguments.some(
          argument =>
            argument.type === 'CallExpression' && calledName(argument.callee) === 'childOptions',
        );
      if (passes) withChildOptions += 1;
    }
    if (childProcess.length || starts) summary[file] = { childProcess, starts, withChildOptions };
  }
  return summary;
}

/**
 * Each file whose starts are not all covered by childOptions, unless exceptions names exactly that
 * many with a reason; and each exception without a reason.
 */
function uncoveredStarts(summary, exceptions) {
  const wrong = [];
  for (const [file, { starts, withChildOptions }] of Object.entries(summary)) {
    const allowed = exceptions[file]?.starts ?? 0;
    if (starts - withChildOptions !== allowed)
      wrong.push(`${file}: ${starts - withChildOptions} without childOptions, ${allowed} allowed`);
  }
  for (const [file, { reason }] of Object.entries(exceptions))
    if (!String(reason ?? '').trim()) wrong.push(`${file}: an exception without a reason`);
  return wrong;
}

describe('Feature: no Workbench source undoes the PYTHONPATH rule', () => {
  const sources = productSources();

  it('Scenario: Given every product source when its syntax tree is read then only the listed ones name PYTHONPATH', () => {
    const naming = sources.filter(file =>
      [...nodes(parse(file))].some(
        node =>
          isName(node, 'PYTHONPATH') || (node.type === 'Literal' && node.value === 'PYTHONPATH'),
      ),
    );
    assert.deepEqual(naming.sort(), Object.keys(NAMES_PYTHONPATH).sort());
  });

  it('Scenario: Given every product source when its syntax tree is read then none assigns or deletes a PYTHONPATH property', () => {
    const writes = [];
    for (const file of sources) {
      for (const node of nodes(parse(file))) {
        const target =
          node.type === 'AssignmentExpression'
            ? node.left
            : node.type === 'UnaryExpression' && node.operator === 'delete'
              ? node.argument
              : null;
        if (target?.type === 'MemberExpression' && isName(target.property, 'PYTHONPATH'))
          writes.push(`${file}:${node.start}`);
      }
    }
    assert.deepEqual(writes, []);
  });

  it('Scenario: Given a child env that sets PYTHONPATH when its value is read then it is the package folder plus absolute entries or the absolute entries alone', () => {
    const RULES = new Set(['childPythonPath', 'absolutePythonPath']);
    const called = value => {
      const callee = value?.type === 'CallExpression' ? value.callee : null;
      return callee?.type === 'MemberExpression' ? callee.property.name : callee?.name;
    };
    const wrong = [];
    for (const file of sources) {
      const tree = [...nodes(parse(file))];
      // A value held in a const first (const pythonpath = childPythonPath(...)) counts as that call.
      const held = new Map(
        tree
          .filter(node => node.type === 'VariableDeclarator' && node.id.type === 'Identifier')
          .map(node => [node.id.name, called(node.init)]),
      );
      for (const node of tree) {
        if (node.type !== 'Property' || !isName(node.key, 'PYTHONPATH')) continue;
        const name =
          node.value.type === 'Identifier' ? held.get(node.value.name) : called(node.value);
        if (!RULES.has(name)) wrong.push(`${file}:${node.start}`);
      }
    }
    assert.deepEqual(wrong, []);
  });

  it('Scenario: Given the VS Code extension when its process starts are read then each passes childOptions', () => {
    assert.deepEqual(vscodeStartSummary(vscodeSources()), VSCODE_CHILD_PROCESS);
  });

  it('Scenario: Given each VS Code source when its starts are counted then every start passes childOptions or is a named exception with a reason', () => {
    assert.deepEqual(
      uncoveredStarts(vscodeStartSummary(vscodeSources()), VSCODE_START_EXCEPTIONS),
      [],
    );
  });
});

describe('Feature: the VS Code start check fails on a start that skips childOptions', () => {
  const real = vscodeSources();
  const extension = 'ide/vscode/extension.js';

  it('Scenario: Given a member call to execFile without childOptions in extension.js when the starts are read then the check fails', () => {
    const changed = {
      ...real,
      [extension]: `${real[extension]}\nchildProcess.execFile('threatlint', ['guard'], { cwd: folder });\n`,
    };
    const summary = vscodeStartSummary(changed);
    assert.deepEqual(summary[extension], {
      childProcess: ['execFile'],
      starts: 3,
      withChildOptions: 2,
    });
    assert.notDeepEqual(summary, VSCODE_CHILD_PROCESS);
  });

  it('Scenario: Given a new source that requires child_process and spawns without childOptions when the starts are read then the check fails', () => {
    const changed = {
      ...real,
      'ide/vscode/scan.js':
        "'use strict';\nrequire('node:child_process').spawn('threatlint', ['guard'], { cwd: workspaceFolder });\n",
    };
    const summary = vscodeStartSummary(changed);
    assert.deepEqual(summary['ide/vscode/scan.js'], {
      childProcess: ['inline'],
      starts: 1,
      withChildOptions: 0,
    });
    assert.notDeepEqual(summary, VSCODE_CHILD_PROCESS);
  });

  it('Scenario: Given a namespace or renamed child_process binding when the starts are read then the closed list fails', () => {
    for (const [line, binding] of [
      ["const cp = require('child_process');", '* as cp'],
      ["const { spawn: run } = require('node:child_process');", 'spawn as run'],
    ]) {
      const summary = vscodeStartSummary({ ...real, [extension]: `${line}\n${real[extension]}` });
      assert.deepEqual(summary[extension].childProcess, [binding, 'execFile'], line);
      assert.notDeepEqual(summary, VSCODE_CHILD_PROCESS, line);
    }
  });

  it('Scenario: Given an .mjs source beside the extension when the sources are walked then it is read, and test/ and node_modules/ are not', t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-vscode-walk-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    for (const relative of ['scan.mjs', 'test/probe.mjs', 'node_modules/made-up/index.mjs']) {
      fs.mkdirSync(path.dirname(path.join(root, 'ide', 'vscode', relative)), { recursive: true });
      fs.writeFileSync(path.join(root, 'ide', 'vscode', relative), 'export {};\n');
    }
    assert.deepEqual(Object.keys(vscodeSources(root)), ['ide/vscode/scan.mjs']);
  });

  it('Scenario: Given an .mjs source that imports child_process and spawns without childOptions when the starts are read then it is read as a module and the check fails', () => {
    const changed = {
      ...real,
      'ide/vscode/scan.mjs':
        "import { spawn } from 'node:child_process';\nspawn('threatlint', ['guard'], { cwd: folder });\n",
    };
    const summary = vscodeStartSummary(changed);
    assert.deepEqual(summary['ide/vscode/scan.mjs'], {
      childProcess: ['spawn'],
      starts: 1,
      withChildOptions: 0,
    });
    assert.notDeepEqual(summary, VSCODE_CHILD_PROCESS);
    assert.deepEqual(uncoveredStarts(summary, VSCODE_START_EXCEPTIONS), [
      'ide/vscode/scan.mjs: 1 without childOptions, 0 allowed',
    ]);
  });

  it('Scenario: Given a terminal or a task started through the VS Code API in extension.js when the starts are read then each counts as a start without childOptions', () => {
    for (const line of [
      "vscode.window.createTerminal({ cwd: folder }).sendText('threatlint guard');",
      "new vscode.Task(definition, folder, 'guard', 'threatlint', new vscode.ProcessExecution('threatlint', ['guard']));",
      "new vscode.Task(definition, folder, 'guard', 'threatlint', new vscode.ShellExecution('threatlint guard'));",
    ]) {
      const summary = vscodeStartSummary({ ...real, [extension]: `${real[extension]}\n${line}\n` });
      assert.deepEqual(
        summary[extension],
        { childProcess: ['execFile'], starts: 3, withChildOptions: 2 },
        line,
      );
      assert.notDeepEqual(summary, VSCODE_CHILD_PROCESS, line);
      assert.equal(uncoveredStarts(summary, VSCODE_START_EXCEPTIONS).length, 1, line);
    }
  });

  it('Scenario: Given a terminal or a task started through the VS Code API with childOptions among its arguments when the starts are read then it still counts as a start without childOptions', () => {
    for (const line of [
      "new vscode.ProcessExecution('threatlint', ['guard'], childOptions({ cwd: folder }));",
      'vscode.window.createTerminal(childOptions({ cwd: folder }));',
      "new vscode.ShellExecution('threatlint guard', childOptions({ cwd: folder }));",
    ]) {
      const summary = vscodeStartSummary({ ...real, [extension]: `${real[extension]}\n${line}\n` });
      assert.deepEqual(
        summary[extension],
        { childProcess: ['execFile'], starts: 3, withChildOptions: 2 },
        line,
      );
      assert.deepEqual(
        uncoveredStarts(summary, VSCODE_START_EXCEPTIONS),
        [`${extension}: 1 without childOptions, 0 allowed`],
        line,
      );
    }
  });

  it('Scenario: Given a template literal without substitutions in require and a renamed binding when the starts are read then the binding is seen and the closed list fails', () => {
    const changed = {
      ...real,
      'ide/vscode/scan.js':
        "'use strict';\nconst { spawn: go } = require(`child_process`);\ngo('threatlint');\n",
    };
    const summary = vscodeStartSummary(changed);
    assert.deepEqual(summary['ide/vscode/scan.js'], {
      childProcess: ['spawn as go'],
      starts: 0,
      withChildOptions: 0,
    });
    assert.notDeepEqual(summary, VSCODE_CHILD_PROCESS);
  });

  it('Scenario: Given a start without childOptions when the counts are compared then it fails unless an exception names it with a reason', () => {
    const summary = { 'ide/vscode/text.js': { childProcess: [], starts: 1, withChildOptions: 0 } };
    assert.deepEqual(uncoveredStarts(summary, {}), [
      'ide/vscode/text.js: 1 without childOptions, 0 allowed',
    ]);
    assert.deepEqual(
      uncoveredStarts(summary, { 'ide/vscode/text.js': { starts: 1, reason: 'a RegExp exec()' } }),
      [],
    );
    assert.deepEqual(
      uncoveredStarts(summary, { 'ide/vscode/text.js': { starts: 1, reason: ' ' } }),
      ['ide/vscode/text.js: an exception without a reason'],
    );
  });

  it('Scenario: Given a computed literal member start that passes childOptions when the starts are read then it counts as covered', () => {
    const changed = {
      ...real,
      [extension]: `${real[extension]}\ncp['spawn']('threatlint', [], childOptions({}));\n`,
    };
    assert.deepEqual(vscodeStartSummary(changed)[extension], {
      childProcess: ['execFile'],
      starts: 3,
      withChildOptions: 3,
    });
  });
});
