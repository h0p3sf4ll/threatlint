'use strict';

// The architecture rule for the Workbench shell modules (web/public/workbench-*.js and
// model-settings.js), which app.js creates its slices from. A module is one IIFE that registers one frozen window namespace,
// ThreatlintWorkbench<Name> (ThreatlintModelSettings for model-settings.js), holding only its factory create<Name>(env, shell), which is handed
// to the IIFE as its argument (app.js's own shape, so code moved out of app.js keeps the
// indentation it had there) and the IIFE holds nothing but the registration. The factory takes
// every page capability from env and every shell name from shell: the only global a module names
// is window, once, for the registration, plus the DOM constructors CustomEvent, URL and Blob. A
// module never exports itself to Node and never declares a name outside its IIFE (in a page that
// would be a window global). index.html lists every module before /app.js, directly before it.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const acorn = require('acorn');
const { ESLint, Linter } = require('eslint');
const globals = require('globals');
const { publicSource } = require('./helpers/dom.cjs');
const { scriptsBeforeApp } = require('./helpers/shell-loader.cjs');

const ROOT = path.join(__dirname, '..', '..');
const PUBLIC = path.join(__dirname, '..', 'public');
const MODULE = /^(?:workbench-([a-z]+(?:-[a-z]+)*)|(model-settings))\.js$/;
/** The globals a module body may name besides window (which only the registration names). */
const DOM_GLOBALS = ['Blob', 'CustomEvent', 'URL'];

/** { namespace, factory } a module file must define. */
const namesFor = file => {
  const [, slice, settings] = MODULE.exec(file);
  const name = (slice || settings)
    .split('-')
    .map(part => part[0].toUpperCase() + part.slice(1))
    .join('');
  return {
    namespace: `Threatlint${slice ? 'Workbench' : ''}${name}`,
    factory: `create${name}`,
  };
};
const modulesOnDisk = () =>
  fs
    .readdirSync(PUBLIC)
    .filter(name => MODULE.test(name))
    .sort();
const modulesListed = () => scriptsBeforeApp().filter(name => MODULE.test(name));

/**
 * The [namespace, file] pairs of app.js's MODULES, the list boot() checks before it creates
 * anything: the first and the last string of each entry, read from the source with acorn.
 */
function shellModules(source = publicSource('app.js')) {
  return shellModuleEntries(source).map(strings => [strings[0], strings.at(-1)]);
}

/** Every entry of app.js's MODULES as the list of its strings. */
function shellModuleEntries(source) {
  const lists = [];
  const visit = node => {
    if (node.type === 'VariableDeclarator' && node.id.name === 'MODULES') lists.push(node.init);
    for (const [key, value] of Object.entries(node)) {
      if (key === 'loc') continue;
      for (const child of [value].flat()) {
        if (child && typeof child.type === 'string') visit(child);
      }
    }
  };
  visit(acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script' }));
  assert.equal(lists.length, 1, 'app.js declares MODULES once');
  assert.equal(lists[0]?.type, 'ArrayExpression', 'MODULES is an array literal');
  return lists[0].elements.map(entry => entry.elements.map(item => item.value));
}

/** Free names of a script as ESLint's no-undef sees them with no globals: [{ name, line, column }]. */
function freeNames(source) {
  const linter = new Linter({ configType: 'flat' });
  const messages = linter.verify(source, [
    {
      languageOptions: { ecmaVersion: 'latest', sourceType: 'script', globals: {} },
      rules: { 'no-undef': 'error' },
    },
  ]);
  return messages.map(message => ({
    name: /'([^']+)' is not defined/.exec(message.message)?.[1] ?? message.message,
    line: message.line,
    column: message.column - 1,
  }));
}

/** The problems of one module's source against the rule. */
function moduleRules(file, source) {
  const problems = [];
  const { namespace, factory } = namesFor(file);
  let tree;
  try {
    tree = acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script', locations: true });
  } catch (error) {
    return [`${file} does not parse: ${error.message}`];
  }
  const statements = tree.body.filter(statement => !statement.directive);
  const strict = tree.body[0]?.directive === 'use strict';
  const call = statements[0]?.expression;
  const iife =
    statements.length === 1 &&
    call?.type === 'CallExpression' &&
    ['ArrowFunctionExpression', 'FunctionExpression'].includes(call.callee.type) &&
    call.callee.body.type === 'BlockStatement';
  if (!strict) problems.push(`${file} must start with 'use strict'`);
  if (!iife) {
    problems.push(`${file} must be one IIFE with nothing declared outside it`);
    return problems;
  }
  // As app.js: the factory is the IIFE's argument, so its body keeps the indentation it had there.
  const [argument, ...extra] = call.arguments;
  const handed =
    !extra.length &&
    call.callee.params.length === 1 &&
    call.callee.params[0].type === 'Identifier' &&
    call.callee.params[0].name === factory &&
    argument?.type === 'FunctionExpression' &&
    argument.id?.name === factory;
  if (!handed) {
    problems.push(`${file} must pass function ${factory}(env, shell) to its IIFE as ${factory}`);
  } else if (argument.params[0]?.type !== 'Identifier' || argument.params[0].name !== 'env') {
    problems.push(`${file}: ${factory} must take env as its first parameter`);
  }
  if (call.callee.body.body.length !== 1)
    problems.push(`${file}: the IIFE must hold its registration and nothing else`);
  const registrations = [];
  const walk = node => {
    if (!node || typeof node.type !== 'string') return;
    if (
      node.type === 'AssignmentExpression' &&
      node.left.type === 'MemberExpression' &&
      node.left.object.type === 'Identifier' &&
      node.left.object.name === 'window'
    )
      registrations.push(node);
    if (node.type === 'Identifier' && (node.name === 'module' || node.name === 'exports'))
      problems.push(
        `${file}:${node.loc.start.line} names ${node.name}: modules never export to Node`,
      );
    for (const key of Object.keys(node)) {
      if (key === 'loc') continue;
      const value = node[key];
      for (const child of Array.isArray(value) ? value : [value]) walk(child);
    }
  };
  walk(call);
  const registration = registrations[0];
  if (registrations.length !== 1) {
    problems.push(`${file} must assign exactly one window property, not ${registrations.length}`);
  } else {
    const name = registration.left.property.name;
    if (name !== namespace) problems.push(`${file} must register window.${namespace}, not ${name}`);
    const value = registration.right;
    const frozen =
      value.type === 'CallExpression' &&
      source.slice(value.callee.start, value.callee.end) === 'Object.freeze' &&
      value.arguments.length === 1 &&
      value.arguments[0].type === 'ObjectExpression';
    const properties = frozen ? value.arguments[0].properties : [];
    const onlyFactory =
      properties.length === 1 &&
      properties[0].type === 'Property' &&
      properties[0].key.name === factory &&
      properties[0].value.type === 'Identifier' &&
      properties[0].value.name === factory;
    if (!frozen || !onlyFactory)
      problems.push(`${file} must register Object.freeze({ ${factory} }) and nothing else`);
  }
  const windowAt = registration?.left.object.loc.start;
  for (const free of freeNames(source)) {
    if (free.name === 'window') {
      if (!windowAt || free.line !== windowAt.line || free.column !== windowAt.column)
        problems.push(
          `${file}:${free.line} names the global window outside its registration: take it from env`,
        );
    } else if (!DOM_GLOBALS.includes(free.name)) {
      problems.push(
        `${file}:${free.line} names the global ${free.name}: take it from env or shell`,
      );
    }
  }
  return problems;
}

const GOOD = [
  "'use strict';",
  '',
  '(createExample => {',
  '  window.ThreatlintWorkbenchExample = Object.freeze({ createExample });',
  '})(function createExample(env, shell) {',
  '  const { el } = env.window.ThreatlintKernel;',
  '  const { document, confirm } = env;',
  '  const { $, state } = shell;',
  '  const announce = () =>',
  "    document.dispatchEvent(new CustomEvent('x', { detail: new URL('/a', 'http://h/') }));",
  "  return { announce, wire: () => $(state.id).append(el('p'), String(confirm)) };",
  '});',
  '',
].join('\n');

describe('Feature: a Workbench shell module registers one frozen factory and names no page global', () => {
  it('Scenario: Given a module that follows the rule, when checked, then there is no problem', () => {
    assert.deepEqual(moduleRules('workbench-example.js', GOOD), []);
  });

  it(
    'Scenario: Given modules that break the rule one way each, when checked, then each ' +
      'problem is named',
    () => {
      const swap = (find, replace) => GOOD.replace(find, replace);
      const cases = [
        [GOOD.replace("'use strict';\n", ''), /must start with 'use strict'/],
        [`${GOOD}function leaked() {}\n`, /one IIFE with nothing declared outside it/],
        [`${GOOD}var leaked = 1;\n`, /one IIFE with nothing declared outside it/],
        [
          swap(
            '  window.ThreatlintWorkbenchExample',
            '  window.Other = 1;\n  window.ThreatlintWorkbenchExample',
          ),
          /exactly one window property, not 2/,
        ],
        [
          swap('ThreatlintWorkbenchExample =', 'ThreatlintWorkbenchSample ='),
          /must register window\.ThreatlintWorkbenchExample/,
        ],
        [
          swap('Object.freeze({ createExample })', '{ createExample }'),
          /Object\.freeze\(\{ createExample \}\) and nothing else/,
        ],
        [
          swap('Object.freeze({ createExample })', 'Object.freeze({ createExample, extra: 1 })'),
          /and nothing else/,
        ],
        [
          swap('function createExample(env, shell)', 'function createExample(page, shell)'),
          /env as its first parameter/,
        ],
        [
          swap('})(function createExample(env', '})(function createOther(env'),
          /must pass function createExample\(env, shell\) to its IIFE as createExample/,
        ],
        [
          swap('(createExample => {', '(create => {'),
          /must pass function createExample\(env, shell\) to its IIFE/,
        ],
        [
          swap(
            '  window.ThreatlintWorkbenchExample',
            '  const kept = 1;\n  window.ThreatlintWorkbenchExample',
          ),
          /the IIFE must hold its registration and nothing else/,
        ],
        [
          swap('const { document, confirm } = env;', 'const { confirm } = env;'),
          /names the global document: take it from env or shell/,
        ],
        [swap('const { $, state } = shell;', 'const { $ } = shell;'), /names the global state/],
        [
          swap('String(confirm)', 'String(window.confirm)'),
          /names the global window outside its registration/,
        ],
        [
          swap(
            '  window.ThreatlintWorkbenchExample',
            '  module.exports = {};\n  window.ThreatlintWorkbenchExample',
          ),
          /names module: modules never export to Node/,
        ],
        [swap('new CustomEvent', 'new Event'), /names the global Event/],
      ];
      for (const [source, expected] of cases) {
        assert.match(moduleRules('workbench-example.js', source).join('\n'), expected, source);
      }
    },
  );

  it('Scenario: Given every workbench-*.js in web/public, when checked, then none breaks the rule', () => {
    const problems = modulesOnDisk().flatMap(file =>
      moduleRules(file, fs.readFileSync(path.join(PUBLIC, file), 'utf8')),
    );
    assert.deepEqual(problems, []);
  });

  it(
    'Scenario: Given every workbench-*.js loaded into a page, when it runs, then the window ' +
      'gains exactly its namespace, a frozen object holding only its factory, and the global ' +
      'object gains nothing',
    () => {
      for (const file of modulesOnDisk()) {
        const window = {};
        const context = vm.createContext({ window });
        const before = Object.keys(context).sort();
        vm.runInContext(fs.readFileSync(path.join(PUBLIC, file), 'utf8'), context);
        const { namespace, factory } = namesFor(file);
        assert.deepEqual(Object.keys(window), [namespace], file);
        assert.equal(Object.isFrozen(window[namespace]), true, file);
        assert.deepEqual(Object.keys(window[namespace]), [factory], file);
        assert.equal(typeof window[namespace][factory], 'function', file);
        assert.deepEqual(Object.keys(context).sort(), before, file);
      }
    },
  );

  it(
    'Scenario: Given the lint configuration, when it is resolved for a workbench module, then ' +
      'every browser global is off except window, CustomEvent, URL and Blob',
    async () => {
      const eslint = new ESLint({ cwd: ROOT });
      const config = await eslint.calculateConfigForFile(path.join(PUBLIC, 'workbench-example.js'));
      const on = Object.entries(config.languageOptions.globals)
        .filter(([, value]) => value !== 'off' && value !== false)
        .map(([name]) => name)
        .filter(name => Object.hasOwn(globals.browser, name))
        .sort();
      assert.deepEqual(on, [...DOM_GLOBALS, 'window'].sort());
    },
  );
});

describe('Feature: index.html loads every shell module directly before app.js', () => {
  it(
    'Scenario: Given index.html and web/public, when compared, then every module on disk is ' +
      'listed, every listed module exists, and together they come directly before /app.js',
    () => {
      const listed = modulesListed();
      assert.deepEqual([...listed].sort(), modulesOnDisk());
      const before = scriptsBeforeApp();
      assert.deepEqual(before.slice(before.length - listed.length), listed);
    },
  );

  it(
    'Scenario: Given app.js, when the workbench namespaces it reads are listed, then each is ' +
      'the namespace of a listed module',
    () => {
      const read = [
        ...new Set(
          [...publicSource('app.js').matchAll(/\bThreatlintWorkbench[A-Z]\w*/g)].map(
            match => match[0],
          ),
        ),
      ].sort();
      const defined = modulesListed()
        .map(file => namesFor(file).namespace)
        .sort();
      for (const name of read) assert.ok(defined.includes(name), `${name} has no module`);
    },
  );

  it(
    "Scenario: Given app.js's MODULES and index.html, when compared, then every module index.html " +
      'lists is in MODULES with its namespace, and MODULES names no module index.html does not list',
    () => {
      const byFile = (a, b) => a[1].localeCompare(b[1]);
      const checked = shellModules().sort(byFile);
      const listed = modulesListed()
        .map(file => [namesFor(file).namespace, file])
        .sort(byFile);
      for (const [namespace, file] of listed) {
        assert.ok(
          checked.some(entry => entry[1] === file),
          `index.html lists /${file}, but app.js's MODULES does not check it: add ` +
            `['${namespace}', ..., '${file}'] there, or boot() cannot say that it did not load`,
        );
      }
      assert.deepEqual(checked, listed);
    },
  );

  it(
    "Scenario: Given app.js's MODULES, when each entry is read, then it names its module's " +
      'namespace, the factory boot() requires that namespace to hold, and its file',
    () => {
      for (const entry of shellModuleEntries(publicSource('app.js'))) {
        const file = entry.at(-1);
        const { namespace, factory } = namesFor(file);
        assert.deepEqual(entry, [namespace, factory, file]);
      }
    },
  );

  it(
    'Scenario: Given MODULES entries written with or without a factory name, when read, then ' +
      'each gives its namespace and its file',
    () => {
      const source = [
        'const MODULES = [',
        "  ['ThreatlintWorkbenchA', 'createA', 'workbench-a.js'],",
        "  ['ThreatlintWorkbenchB', 'workbench-b.js'],",
        '];',
      ].join('\n');
      assert.deepEqual(shellModules(source), [
        ['ThreatlintWorkbenchA', 'workbench-a.js'],
        ['ThreatlintWorkbenchB', 'workbench-b.js'],
      ]);
    },
  );
});
