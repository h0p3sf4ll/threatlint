'use strict';

// Static rules for the scripts the Sources and Runtime pages are split into, parsed with acorn the
// way index.html loads them. Each namespace has one owner that assigns it once, frozen. Every
// script names a Threatlint namespace only as window.<Name>, reads an Operations namespace at most
// once, and reads exactly the namespaces READS lists for it: sources-page.js nothing of the
// Runtime page, runtime-request.js only the kernel and the shared helpers, runtime-scan.js never
// the request builder it receives through create. Every reader loads after the owners it reads.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const acorn = require('acorn');

const PUBLIC = path.join(__dirname, '..', 'public');

/** Each namespace an Operations script assigns, by its owner. */
const OWNERS = {
  ThreatlintOperationsShared: 'operations-shared.js',
  ThreatlintSources: 'sources-page.js',
  ThreatlintSourcesPage: 'sources-page.js',
  ThreatlintRuntimeRequest: 'runtime-request.js',
  ThreatlintRuntimeScan: 'runtime-scan.js',
};

/**
 * The window.Threatlint* namespaces each Operations script reads, exactly. ThreatlintProfile is
 * the identity profile, read at each call (see ui-kernel-architecture.test.cjs).
 */
const READS = {
  'operations-shared.js': ['ThreatlintProfile'],
  'sources-page.js': ['ThreatlintKernel', 'ThreatlintOperationsShared', 'ThreatlintPollerPager'],
  'runtime-request.js': ['ThreatlintKernel', 'ThreatlintOperationsShared', 'ThreatlintProfile'],
  'runtime-scan.js': [
    'ThreatlintKernel',
    'ThreatlintOperationsShared',
    'ThreatlintPollerPager',
    'ThreatlintProfile',
  ],
  'operations.js': [
    'ThreatlintOperationsShared',
    'ThreatlintPollerPager',
    'ThreatlintProfile',
    'ThreatlintRuntimeRequest',
    'ThreatlintRuntimeScan',
    'ThreatlintSourcesPage',
  ],
};

/** The namespaces outside the Operations scripts that they read, by the script that owns each. */
const EARLIER = {
  ThreatlintKernel: 'ui-kernel.js',
  ThreatlintPollerPager: 'poller-pager.js',
  ThreatlintProfile: 'web-profile.js',
};

/** Only these scripts outside the Operations group read one of its namespaces, and only these. */
const OUTSIDE_READERS = {
  ThreatlintSources: ['review-source.js', 'two-shell.js'],
};

function walk(root, visit) {
  const ancestors = [];
  const step = node => {
    visit(node, ancestors);
    ancestors.push(node);
    for (const key of Object.keys(node)) {
      if (key === 'loc') continue;
      const value = node[key];
      for (const child of Array.isArray(value) ? value : [value]) {
        if (child && typeof child.type === 'string') step(child);
      }
    }
    ancestors.pop();
  };
  step(root);
}

/**
 * The Threatlint namespaces a script names: { reads: name -> count, assigns: [{ name, frozen }],
 * problems } where a problem is a name used other than as window.<Name> (bare, or computed).
 */
function namespaces(file, source) {
  const tree = acorn.parse(source, {
    ecmaVersion: 'latest',
    sourceType: 'script',
    locations: true,
  });
  const reads = {};
  const assigns = [];
  const problems = [];
  walk(tree, (node, ancestors) => {
    const parent = ancestors.at(-1);
    if (
      node.type === 'Literal' &&
      typeof node.value === 'string' &&
      /^Threatlint[A-Z]/.test(node.value)
    ) {
      if (parent?.type === 'MemberExpression' && parent.computed && parent.property === node)
        problems.push(`${file}:${node.loc.start.line} reads ${node.value} by a computed key`);
      return;
    }
    if (node.type !== 'Identifier' || !/^Threatlint[A-Z]/.test(node.name)) return;
    const onWindow =
      parent?.type === 'MemberExpression' &&
      !parent.computed &&
      parent.property === node &&
      parent.object.type === 'Identifier' &&
      parent.object.name === 'window';
    if (!onWindow) {
      const key = parent?.type === 'Property' && parent.key === node && !parent.shorthand;
      const member = parent?.type === 'MemberExpression' && parent.property === node;
      if (!key && !member)
        problems.push(
          `${file}:${node.loc.start.line} names ${node.name} other than as window.${node.name}`,
        );
      return;
    }
    const grand = ancestors.at(-2);
    if (grand?.type === 'AssignmentExpression' && grand.left === parent) {
      const value = grand.right;
      const frozen =
        value.type === 'CallExpression' &&
        source.slice(value.callee.start, value.callee.end) === 'Object.freeze' &&
        value.arguments[0]?.type === 'ObjectExpression';
      assigns.push({ name: node.name, frozen, line: node.loc.start.line });
    } else {
      reads[node.name] = (reads[node.name] || 0) + 1;
    }
  });
  return { reads, assigns, problems };
}

/** The same-origin scripts a page loads, in order. */
const pageScripts = html => [...html.matchAll(/<script src="\/([^"]+)"/g)].map(match => match[1]);

/** The problems of a set of scripts ({ file: source }) and a load order against the tables. */
function boundaryProblems(sources, order, tables = { OWNERS, READS, EARLIER, OUTSIDE_READERS }) {
  const problems = [];
  const assigned = {};
  for (const [file, source] of Object.entries(sources)) {
    const found = namespaces(file, source);
    problems.push(...found.problems);
    for (const { name, frozen, line } of found.assigns) {
      if (!Object.hasOwn(tables.OWNERS, name)) continue;
      assigned[name] = (assigned[name] || 0) + 1;
      if (tables.OWNERS[name] !== file)
        problems.push(`${file}:${line} assigns window.${name}, which ${tables.OWNERS[name]} owns`);
      else if (!frozen)
        problems.push(`${file}:${line} must assign Object.freeze({ ... }) to window.${name}`);
    }
    const reads = Object.keys(found.reads).sort();
    if (Object.hasOwn(tables.READS, file)) {
      const expected = [...tables.READS[file]].sort();
      if (JSON.stringify(reads) !== JSON.stringify(expected))
        problems.push(
          `${file} reads ${JSON.stringify(reads)}, but READS lists ${JSON.stringify(expected)}`,
        );
      for (const name of reads) {
        if (Object.hasOwn(tables.OWNERS, name) && found.reads[name] > 1)
          problems.push(`${file} reads window.${name} ${found.reads[name]} times: bind it once`);
        const owner = tables.OWNERS[name] || tables.EARLIER[name];
        const at = order.indexOf(file);
        if (owner && at !== -1 && !(order.indexOf(owner) >= 0 && order.indexOf(owner) < at))
          problems.push(`${file} reads window.${name} but loads before ${owner}`);
      }
    } else {
      for (const name of reads) {
        if (!Object.hasOwn(tables.OWNERS, name)) continue;
        if (!(tables.OUTSIDE_READERS[name] || []).includes(file))
          problems.push(`${file} reads window.${name}, which only the Operations scripts may read`);
        else if (
          order.indexOf(file) !== -1 &&
          order.indexOf(file) < order.indexOf(tables.OWNERS[name])
        )
          problems.push(`${file} reads window.${name} but loads before ${tables.OWNERS[name]}`);
      }
    }
  }
  for (const name of Object.keys(tables.OWNERS)) {
    if (assigned[name] !== 1)
      problems.push(
        `window.${name} is assigned ${assigned[name] || 0} times: ${tables.OWNERS[name]} assigns it once`,
      );
  }
  return problems;
}

const read = file => fs.readFileSync(path.join(PUBLIC, file), 'utf8');
const allScripts = () =>
  Object.fromEntries(
    fs
      .readdirSync(PUBLIC)
      .filter(file => file.endsWith('.js'))
      .sort()
      .map(file => [file, read(file)]),
  );

describe('Feature: the Operations scripts keep their boundaries', () => {
  it('Scenario: Given every script in web/public and the order of index.html, when their Threatlint namespaces are read, then each Operations namespace is assigned once, frozen, by its owner, each script reads exactly what READS lists, once, as window.<Name>, and after the scripts that own it', () => {
    assert.deepEqual(boundaryProblems(allScripts(), pageScripts(read('index.html'))), []);
  });

  it('Scenario: Given the boundary tables, when compared with the module list, then every Operations script has a READS entry and owns what it assigns', () => {
    const { OPERATIONS_SCRIPTS } = require('./helpers/operations-scripts.cjs');
    assert.deepEqual(Object.keys(READS).sort(), [...OPERATIONS_SCRIPTS].sort());
    for (const owner of Object.values(OWNERS)) assert.ok(OPERATIONS_SCRIPTS.includes(owner));
  });

  it('Scenario: Given synthetic scripts that read a runtime namespace from Sources, read the request builder from the Runtime page, name a namespace bare or by a computed key, assign one twice or unfrozen, read one twice, or load before its owner, when checked, then each is reported', () => {
    const iife = body => `'use strict';\n(() => {\n${body}\n})();`;
    const base = {
      'operations-shared.js': iife(
        '  window.ThreatlintProfile?.fetch;\n  window.ThreatlintOperationsShared = Object.freeze({});',
      ),
      'sources-page.js': iife(
        '  const { el } = window.ThreatlintKernel;\n  const s = window.ThreatlintOperationsShared;\n  window.ThreatlintPollerPager.createPager();\n  window.ThreatlintSources = Object.freeze({});\n  window.ThreatlintSourcesPage = Object.freeze({});',
      ),
      'runtime-request.js': iife(
        '  const { el } = window.ThreatlintKernel;\n  const s = window.ThreatlintOperationsShared;\n  window.ThreatlintProfile?.web;\n  window.ThreatlintRuntimeRequest = Object.freeze({});',
      ),
      'runtime-scan.js': iife(
        '  const { el } = window.ThreatlintKernel;\n  const s = window.ThreatlintOperationsShared;\n  window.ThreatlintPollerPager.createPoller();\n  window.ThreatlintProfile?.url;\n  window.ThreatlintRuntimeScan = Object.freeze({});',
      ),
      'operations.js': iife(
        '  const a = [window.ThreatlintOperationsShared, window.ThreatlintSourcesPage, window.ThreatlintRuntimeRequest, window.ThreatlintRuntimeScan, window.ThreatlintProfile, window.ThreatlintPollerPager];',
      ),
    };
    const order = [
      'web-profile.js',
      'ui-kernel.js',
      'poller-pager.js',
      'operations-shared.js',
      'sources-page.js',
      'runtime-request.js',
      'runtime-scan.js',
      'operations.js',
      'two-shell.js',
    ];
    assert.deepEqual(boundaryProblems(base, order), []);
    const cases = [
      [
        { 'sources-page.js': `${base['sources-page.js']}\nwindow.ThreatlintRuntimeScan;` },
        /sources-page\.js reads .*ThreatlintRuntimeScan.*but READS lists/,
      ],
      [
        { 'runtime-scan.js': `${base['runtime-scan.js']}\nwindow.ThreatlintRuntimeRequest;` },
        /runtime-scan\.js reads .*ThreatlintRuntimeRequest/,
      ],
      [
        { 'operations.js': `${base['operations.js']}\nThreatlintSourcesPage.wire();` },
        /names ThreatlintSourcesPage other than as window\.ThreatlintSourcesPage/,
      ],
      [
        { 'operations.js': `${base['operations.js']}\nwindow['ThreatlintRuntimeScan'];` },
        /by a computed key/,
      ],
      [
        {
          'runtime-scan.js': `${base['runtime-scan.js']}\nwindow.ThreatlintRuntimeScan = Object.freeze({});`,
        },
        /assigned 2 times/,
      ],
      [
        { 'operations-shared.js': iife('  window.ThreatlintOperationsShared = {};') },
        /must assign Object\.freeze/,
      ],
      [
        { 'operations.js': `${base['operations.js']}\nwindow.ThreatlintSourcesPage.wire();` },
        /reads window\.ThreatlintSourcesPage 2 times/,
      ],
      [
        { 'two-shell.js': 'window.ThreatlintRuntimeScan.create();' },
        /only the Operations scripts may read/,
      ],
      [
        { 'management.js': 'window.ThreatlintSources.activateSaved();' },
        /only the Operations scripts may read/,
      ],
    ];
    for (const [edit, expected] of cases) {
      assert.match(
        boundaryProblems({ ...base, ...edit }, order).join('\n'),
        expected,
        JSON.stringify(edit),
      );
    }
    const late = order
      .filter(file => file !== 'operations-shared.js')
      .concat('operations-shared.js');
    assert.match(boundaryProblems(base, late).join('\n'), /loads before operations-shared\.js/);
  });
});

/**
 * The modules operations.js checks before it starts, as [file, namespace] pairs: the entries of
 * the object literal its initialize binds to `loaded`, read from the source with acorn.
 */
function startupModules(source = read('operations.js')) {
  const tables = [];
  walk(acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script' }), node => {
    if (node.type === 'VariableDeclarator' && node.id.name === 'loaded') tables.push(node.init);
  });
  assert.equal(tables.length, 1, 'operations.js binds `loaded` once');
  assert.equal(tables[0]?.type, 'ObjectExpression', '`loaded` is an object literal');
  return tables[0].properties.map(property => [property.key.value, property.value.property?.name]);
}

describe('Feature: operations.js checks exactly the Operations modules index.html loads', () => {
  it('Scenario: Given index.html and operations.js, when the scripts listed between /app.js and /operations.js are compared with what operations.js checks before it starts, then each is checked by the namespace it owns, and nothing else is checked', () => {
    const order = pageScripts(read('index.html'));
    const listed = order.slice(order.indexOf('app.js') + 1, order.indexOf('operations.js'));
    const checked = startupModules();
    for (const file of listed) {
      assert.ok(
        checked.some(([name]) => name === file),
        `index.html lists /${file} with the Operations modules, but operations.js does not ` +
          'check it before it starts: add it to `loaded`, or load it after /operations.js',
      );
    }
    assert.deepEqual(checked.map(([file]) => file).sort(), [...listed].sort());
    for (const [file, namespace] of checked) assert.equal(OWNERS[namespace], file, file);
  });
});
