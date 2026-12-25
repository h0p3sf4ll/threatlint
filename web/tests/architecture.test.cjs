'use strict';

/**
 * Feature: the Workbench import graph keeps its layers.
 *
 * The graph is read statically: each file is parsed with acorn and every require() and import()
 * becomes an edge. An edge is eager when it runs while the module loads, and lazy when it sits
 * inside a function (a default parameter included). A JSON require is data, not an edge.
 * "Lazy" is lexical: a require inside a function expression that runs while the module loads (an
 * IIFE, say) still counts as lazy.
 *
 * Layers: entry is every scanned file outside lib/; transport is lib/routes/**, lib/gateway/**,
 * lib/mcp.cjs and lib/mcp-*.cjs, http, socket and management-gateway; everything else in lib/
 * is domain. Kernel leaves are the shared building blocks that may require only Node built-ins.
 * No lib/ module requires a module outside lib/ (an entry file or desktop/*.cjs). JSON data such as
 * ../package.json is not an edge, so lib/mcp.cjs reading it does not count.
 *
 * The functions below are pure and specified over synthetic sources; the rules that apply them to
 * the real tree read files with fs, never git, so they pass on Windows, macOS and Linux and in an
 * export without .git.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { builtinModules } = require('node:module');
const acorn = require('acorn');

const PARSE_OPTIONS = Object.freeze({
  ecmaVersion: 'latest',
  sourceType: 'script',
  allowReturnOutsideFunction: true,
  allowHashBang: true,
  locations: true,
});
const FUNCTION_TYPES = new Set([
  'FunctionDeclaration',
  'FunctionExpression',
  'ArrowFunctionExpression',
]);

/** Shared building blocks that require nothing but Node built-ins. */
const KERNEL_LEAVES = Object.freeze([
  'lib/atomic-file.cjs',
  'lib/child-lifecycle.cjs',
  'lib/concurrency.cjs',
  'lib/http.cjs',
  'lib/program-search.cjs',
  'lib/prompt-cache.cjs',
  'lib/regular-file.cjs',
]);
/** Packages that tie code to HTTP, WebSocket, MCP or Auth0: entry and transport modules only. */
const TRANSPORT_PACKAGES = Object.freeze(['express', 'ws', 'zod']);
const TRANSPORT_SCOPES = Object.freeze(['@modelcontextprotocol/', '@auth0/']);
/** The composition root, besides the entry files, that mounts route modules. */
const ROUTE_MOUNTERS = Object.freeze(['lib/management-gateway.cjs']);
const BUILTINS = new Set(builtinModules);
const REASON_PLACEHOLDER = 'TODO: say why this cycle is acceptable and which change removes it';

/** Forward slashes on every platform. */
function toPosix(file) {
  return String(file).replace(/\\/g, '/');
}

/** entry, transport or domain for a path relative to web/. */
function layerOf(file) {
  const posix = toPosix(file);
  if (!posix.startsWith('lib/')) return 'entry';
  if (/^lib\/(?:routes|gateway)\//.test(posix)) return 'transport';
  if (/^lib\/mcp(?:-[^/]+)?\.cjs$/.test(posix)) return 'transport';
  if (['lib/http.cjs', 'lib/socket.cjs', 'lib/management-gateway.cjs'].includes(posix))
    return 'transport';
  return 'domain';
}

function packageName(specifier) {
  const parts = specifier.split('/');
  return specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
}

function isBuiltin(specifier) {
  return specifier.startsWith('node:') || BUILTINS.has(specifier);
}

function isTransportPackage(specifier) {
  const name = packageName(specifier);
  return (
    TRANSPORT_PACKAGES.includes(name) || TRANSPORT_SCOPES.some(scope => name.startsWith(scope))
  );
}

/** Calls the visitor with each node, whether it runs only inside a function, and its parent. */
function visit(node, lazy, parent, visitor) {
  visitor(node, lazy, parent);
  const nested =
    lazy || FUNCTION_TYPES.has(node.type) || (node.type === 'PropertyDefinition' && !node.static);
  for (const value of Object.values(node)) {
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child.type === 'string') visit(child, nested, node, visitor);
    }
  }
}

/** The names taken from a require: const { a, b } = require(x) or require(x).a; null for all. */
function importedNames(call, parent) {
  if (parent?.type === 'VariableDeclarator' && parent.init === call) {
    if (parent.id.type !== 'ObjectPattern') return null;
    if (parent.id.properties.some(property => property.type !== 'Property')) return null;
    return parent.id.properties.map(property => property.key.name ?? String(property.key.value));
  }
  if (parent?.type === 'MemberExpression' && parent.object === call && !parent.computed)
    return [parent.property.name];
  return null;
}

/** The literal text of a module specifier, or null when it is computed. */
function literalSpecifier(node) {
  if (node?.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node?.type === 'TemplateLiteral' && node.expressions.length === 0)
    return node.quasis[0].value.cooked;
  return null;
}

/**
 * The require() and import() edges of one file. `file` is relative to web/; `known` is the set
 * of scanned files. Returns { edges, computed }: computed lists the calls whose specifier is not
 * a literal.
 */
function requiresOf(source, file, known = new Set()) {
  const from = toPosix(file);
  const edges = [];
  const computed = [];
  let ast;
  try {
    ast = acorn.parse(source, PARSE_OPTIONS);
  } catch (error) {
    throw new Error(`${from}: ${error.message}`);
  }
  visit(ast, false, null, (node, lazy, parent) => {
    let argument;
    let kind;
    if (
      node.type === 'CallExpression' &&
      node.callee.type === 'Identifier' &&
      node.callee.name === 'require'
    ) {
      argument = node.arguments[0];
      kind = 'require';
    } else if (node.type === 'ImportExpression') {
      argument = node.source;
      kind = 'import';
    } else {
      return;
    }
    const line = node.loc.start.line;
    const specifier = literalSpecifier(argument);
    if (specifier === null) {
      computed.push({ from, line, kind });
      return;
    }
    if (/\.json$/i.test(specifier)) return;
    const relative = specifier.startsWith('./') || specifier.startsWith('../');
    const target = relative
      ? path.posix.normalize(path.posix.join(path.posix.dirname(from), specifier))
      : specifier;
    edges.push({
      from,
      target,
      line,
      eager: !lazy,
      kind,
      names: kind === 'require' ? importedNames(node, parent) : null,
      relative,
      internal: relative && known.has(target),
    });
  });
  return { edges, computed };
}

/** The graph of a set of sources: { file: text } with paths relative to web/. */
function buildGraph(sources) {
  const files = Object.keys(sources).map(toPosix).sort();
  const known = new Set(files);
  const edges = [];
  const computed = [];
  for (const [file, source] of Object.entries(sources)) {
    const found = requiresOf(source, file, known);
    edges.push(...found.edges);
    computed.push(...found.computed);
  }
  return { files, edges, computed };
}

/** Strongly connected components with more than one module, each sorted (Tarjan). */
function stronglyConnected(graph, { eagerOnly = false } = {}) {
  const next = new Map(graph.files.map(file => [file, []]));
  for (const edge of graph.edges) {
    if (edge.internal && (edge.eager || !eagerOnly)) next.get(edge.from)?.push(edge.target);
  }
  const index = new Map();
  const low = new Map();
  const stack = [];
  const onStack = new Set();
  const components = [];
  const connect = file => {
    index.set(file, index.size);
    low.set(file, index.get(file));
    stack.push(file);
    onStack.add(file);
    for (const target of next.get(file) ?? []) {
      if (!index.has(target)) {
        connect(target);
        low.set(file, Math.min(low.get(file), low.get(target)));
      } else if (onStack.has(target)) {
        low.set(file, Math.min(low.get(file), index.get(target)));
      }
    }
    if (low.get(file) !== index.get(file)) return;
    const component = [];
    let member;
    do {
      member = stack.pop();
      onStack.delete(member);
      component.push(member);
    } while (member !== file);
    if (component.length > 1) components.push(component.sort());
  };
  for (const file of graph.files) if (!index.has(file)) connect(file);
  return components.sort((a, b) => a[0].localeCompare(b[0]));
}

function describeEdge(edge) {
  return `${edge.from}:${edge.line} -> ${edge.target} (${edge.eager ? 'eager' : 'lazy'} ${edge.kind})`;
}

function quoted(text) {
  return `'${String(text).replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

/** The ALLOWED_CYCLES declaration for these entries, one module per line, ready to paste. */
function formatCyclesBlock(entries) {
  if (!entries.length) return '// prettier-ignore\nconst ALLOWED_CYCLES = [];';
  const items = entries.map(entry =>
    [
      '  {',
      `    reason: ${quoted(entry.reason)},`,
      '    modules: [',
      ...[...entry.modules].sort().map(module => `      ${quoted(module)},`),
      '    ],',
      '  },',
    ].join('\n'),
  );
  return ['// prettier-ignore', 'const ALLOWED_CYCLES = [', ...items, '];'].join('\n');
}

/**
 * Compares the cycles found (lazy edges included) with the allowed entries ({ reason, modules }).
 * A cycle must equal an allowed entry: a new or grown cycle fails, and so does an entry whose
 * cycle shrank or went away (stale), so every gain is locked in.
 */
function cycleDrift(found, allowed, edges = []) {
  const key = modules => [...modules].sort().join('\n');
  const allowedKeys = new Set(allowed.map(entry => key(entry.modules)));
  const foundKeys = new Set(found.map(key));
  const fresh = [];
  const grown = [];
  for (const cycle of found) {
    if (allowedKeys.has(key(cycle))) continue;
    const overlapping = allowed.filter(entry => entry.modules.some(m => cycle.includes(m)));
    if (!overlapping.length) {
      fresh.push(cycle);
      continue;
    }
    const groupOf = module => overlapping.findIndex(entry => entry.modules.includes(module));
    const extra = cycle.filter(module => groupOf(module) === -1);
    if (!extra.length && overlapping.length === 1) continue;
    const joining = edges.filter(
      edge =>
        edge.internal &&
        cycle.includes(edge.from) &&
        cycle.includes(edge.target) &&
        (groupOf(edge.from) !== groupOf(edge.target) || groupOf(edge.from) === -1),
    );
    grown.push({ modules: cycle, extra, edges: joining });
  }
  const grownMembers = new Set(grown.flatMap(cycle => cycle.modules));
  const stale = allowed.filter(
    entry => !foundKeys.has(key(entry.modules)) && !entry.modules.some(m => grownMembers.has(m)),
  );
  const replacement = found.map(cycle => ({
    reason: allowed.find(entry => entry.modules.some(m => cycle.includes(m)))?.reason,
    modules: cycle,
  }));
  for (const entry of replacement) entry.reason ??= REASON_PLACEHOLDER;
  const ok = !fresh.length && !grown.length && !stale.length;
  const message = () => {
    if (ok) return '';
    const lines = ['The require graph (lazy edges included) no longer matches ALLOWED_CYCLES.'];
    for (const cycle of fresh) lines.push(`New cycle: ${cycle.join(', ')}`);
    for (const cycle of grown) {
      const joined = cycle.extra.length ? `${cycle.extra.join(', ')} joined` : 'cycles merged';
      lines.push(
        `Grown cycle (${joined}) through:`,
        ...cycle.edges.map(e => `  ${describeEdge(e)}`),
      );
    }
    for (const entry of stale)
      lines.push(`Stale entry (its cycle shrank or is gone): ${entry.modules.join(', ')}`);
    lines.push(
      'Break the new edge, or replace ALLOWED_CYCLES with this block (keep it shrinking, and give',
      'every entry its reason):',
      formatCyclesBlock(replacement),
    );
    return lines.join('\n');
  };
  return { fresh, grown, stale, replacement, ok, message };
}

/**
 * Compares edges found with allowed ones ({ from, target, reason }). New edges fail; an allowed
 * edge that is no longer found is stale and fails too.
 */
function edgeDrift(found, allowed) {
  const key = edge => `${edge.from} -> ${edge.target}`;
  const allowedKeys = new Set(allowed.map(key));
  const foundKeys = new Set(found.map(key));
  const fresh = found.filter(edge => !allowedKeys.has(key(edge)));
  const stale = allowed.filter(edge => !foundKeys.has(key(edge)));
  const ok = !fresh.length && !stale.length;
  const message = () =>
    ok
      ? ''
      : [
          ...fresh.map(edge => `Not allowed: ${describeEdge(edge)}`),
          ...stale.map(edge => `Stale allowlist entry (edge is gone, remove it): ${key(edge)}`),
        ].join('\n');
  return { fresh, stale, ok, message };
}

/**
 * Allowlist entries without a real reason: missing or blank, or still the TODO placeholder that a
 * printed replacement block carries (pasted as is, or only partly edited).
 */
function unexplainedEntries(entries) {
  return entries.filter(entry => {
    const reason = String(entry.reason ?? '').trim();
    return !reason || reason === REASON_PLACEHOLDER || /^todo\b/i.test(reason);
  });
}

/** Kernel leaves that require anything but a Node built-in. */
function kernelViolations(graph) {
  return graph.edges.filter(
    edge => KERNEL_LEAVES.includes(edge.from) && (edge.relative || !isBuiltin(edge.target)),
  );
}

/** Domain modules that require a transport package (express, ws, zod, MCP SDK, Auth0). */
function transportPackageViolations(graph) {
  return graph.edges.filter(
    edge => !edge.relative && layerOf(edge.from) === 'domain' && isTransportPackage(edge.target),
  );
}

/** Requires of a route module from anything but an entry file or a route mounter. */
function routeEdges(graph) {
  return graph.edges.filter(
    edge =>
      edge.internal &&
      edge.target.startsWith('lib/routes/') &&
      layerOf(edge.from) !== 'entry' &&
      !ROUTE_MOUNTERS.includes(edge.from),
  );
}

/** Relative requires that name no scanned file. */
function unresolvedEdges(graph) {
  return graph.edges.filter(edge => edge.relative && !edge.internal);
}

/** Relative requires from a lib/ file of a file outside lib/ (an entry file, desktop/*.cjs or beyond). */
function libEscapes(graph) {
  return graph.edges.filter(
    edge => edge.relative && edge.from.startsWith('lib/') && !edge.target.startsWith('lib/'),
  );
}

function only(source, file = 'lib/sample.cjs', known) {
  return requiresOf(source, file, known);
}

describe('Feature: reading the require and import() edges of one file', () => {
  it('Scenario: Given a require in a default parameter (the one-pager shape) when edges are read then the edge is lazy', () => {
    const { edges } = only(
      'async function render(p, { runCli = require("./avit-batch.cjs").runCli } = {}) {}',
      'lib/one-pager.cjs',
      new Set(['lib/avit-batch.cjs']),
    );
    assert.equal(edges.length, 1);
    assert.equal(edges[0].target, 'lib/avit-batch.cjs');
    assert.equal(edges[0].eager, false);
    assert.equal(edges[0].internal, true);
    assert.deepEqual(edges[0].names, ['runCli']);
  });

  it('Scenario: Given a top-level destructured require when edges are read then the edge is eager with its names and line', () => {
    const { edges } = only(
      "'use strict';\n\nconst { HttpError } = require('./http.cjs');",
      'lib/sample.cjs',
      new Set(['lib/http.cjs']),
    );
    assert.deepEqual(edges, [
      {
        from: 'lib/sample.cjs',
        target: 'lib/http.cjs',
        line: 3,
        eager: true,
        kind: 'require',
        names: ['HttpError'],
        relative: true,
        internal: true,
      },
    ]);
  });

  it('Scenario: Given requires in a top-level if, try and block when edges are read then they are eager', () => {
    const { edges } = only(
      "if (x) require('a');\ntry { require('b'); } catch {}\n{ require('c'); }",
    );
    assert.deepEqual(
      edges.map(edge => [edge.target, edge.eager]),
      [
        ['a', true],
        ['b', true],
        ['c', true],
      ],
    );
  });

  it('Scenario: Given requires in an arrow, a class method and an instance field when edges are read then they are lazy, and a static field is eager', () => {
    const { edges } = only(
      [
        "const load = () => require('a');",
        "class A { run() { return require('b'); } c = require('c'); static d = require('d'); }",
      ].join('\n'),
    );
    assert.deepEqual(
      edges.map(edge => [edge.target, edge.eager]),
      [
        ['a', false],
        ['b', false],
        ['c', false],
        ['d', true],
      ],
    );
  });

  it('Scenario: Given a require inside a function expression that is called at once while the module loads when edges are read then the edge is lazy, because lazy means lexically inside a function', () => {
    const { edges } = only(
      "const value = (() => require('./a.cjs'))();\n(function () { require('b'); })();",
      'lib/sample.cjs',
      new Set(['lib/a.cjs']),
    );
    assert.deepEqual(
      edges.map(edge => [edge.target, edge.eager]),
      [
        ['lib/a.cjs', false],
        ['b', false],
      ],
    );
  });

  it('Scenario: Given a JSON require when edges are read then no edge is recorded, because it is data', () => {
    const { edges, computed } = only("const pkg = require('../package.json');");
    assert.deepEqual(edges, []);
    assert.deepEqual(computed, []);
  });

  it('Scenario: Given require(name) and a template with an expression when edges are read then each is reported as computed with its line', () => {
    const { edges, computed } = only(
      'const name = "x";\nrequire(name);\nrequire(`./${name}.cjs`);\nrequire(`./plain.cjs`);',
      'lib/sample.cjs',
      new Set(['lib/plain.cjs']),
    );
    assert.deepEqual(computed, [
      { from: 'lib/sample.cjs', line: 2, kind: 'require' },
      { from: 'lib/sample.cjs', line: 3, kind: 'require' },
    ]);
    assert.deepEqual(
      edges.map(edge => edge.target),
      ['lib/plain.cjs'],
    );
  });

  it('Scenario: Given import() of a package inside an async function (the pdf-text shape) when edges are read then it is a lazy import edge', () => {
    const { edges } = only(
      "async function load() { return await import('pdfjs-dist/legacy/build/pdf.mjs'); }",
    );
    assert.equal(edges.length, 1);
    assert.equal(edges[0].kind, 'import');
    assert.equal(edges[0].target, 'pdfjs-dist/legacy/build/pdf.mjs');
    assert.equal(edges[0].eager, false);
    assert.equal(edges[0].relative, false);
  });

  it('Scenario: Given import() at top level and import(name) when edges are read then the first is eager and the second is computed', () => {
    const { edges, computed } = only(
      "import('./a.cjs').then(() => {});\nconst f = name => import(name);",
      'lib/sample.cjs',
      new Set(['lib/a.cjs']),
    );
    assert.deepEqual(
      edges.map(edge => [edge.target, edge.eager, edge.kind]),
      [['lib/a.cjs', true, 'import']],
    );
    assert.deepEqual(computed, [{ from: 'lib/sample.cjs', line: 2, kind: 'import' }]);
  });

  it('Scenario: Given a member call named require when edges are read then it is not an edge', () => {
    assert.deepEqual(only("loader.require('./a.cjs');").edges, []);
  });

  it('Scenario: Given a Windows file name and a parent-relative require when edges are read then paths use forward slashes and resolve against web/', () => {
    const { edges } = only(
      "const { handle } = require('../http.cjs');\nrequire('./missing.cjs');",
      'lib\\routes\\x.cjs',
      new Set(['lib/http.cjs']),
    );
    assert.deepEqual(
      edges.map(edge => [edge.from, edge.target, edge.internal]),
      [
        ['lib/routes/x.cjs', 'lib/http.cjs', true],
        ['lib/routes/x.cjs', 'lib/routes/missing.cjs', false],
      ],
    );
    assert.deepEqual(edges[0].names, ['handle']);
  });

  it('Scenario: Given a file that does not parse when edges are read then the error names the file', () => {
    assert.throws(() => only('const = ;', 'lib/broken.cjs'), /^Error: lib\/broken\.cjs: /);
  });
});

describe('Feature: the layer of a Workbench file', () => {
  it('Scenario: Given route, gateway, MCP, http, socket and management-gateway files when classified then each is transport', () => {
    for (const file of [
      'lib/routes/x.cjs',
      'lib/gateway/auth.cjs',
      'lib/gateway/nested/profiles.cjs',
      'lib/mcp.cjs',
      'lib/mcp-sources.cjs',
      'lib/http.cjs',
      'lib/socket.cjs',
      'lib/management-gateway.cjs',
      'lib\\routes\\windows.cjs',
    ])
      assert.equal(layerOf(file), 'transport', file);
  });

  it('Scenario: Given server.js, web-server.cjs, profile-worker.cjs and desktop/main.cjs when classified then each is entry', () => {
    for (const file of ['server.js', 'web-server.cjs', 'profile-worker.cjs', 'desktop/main.cjs'])
      assert.equal(layerOf(file), 'entry', file);
  });

  it('Scenario: Given a new lib file, a file in a lib subfolder and an mcp-like name when classified then each is domain', () => {
    for (const file of [
      'lib/new-thing.cjs',
      'lib/scan-import/intake.cjs',
      'lib/scm-providers/github.cjs',
      'lib/mcpish.cjs',
      'lib/http-extra.cjs',
    ])
      assert.equal(layerOf(file), 'domain', file);
  });
});

describe('Feature: cycles in the require graph', () => {
  const graph = buildGraph({
    'lib/a.cjs': "require('./b.cjs');",
    'lib/b.cjs': "function later() { return require('./a.cjs'); }",
    'lib/c.cjs': "require('./c.cjs');",
  });

  it('Scenario: Given a imports b at top level and b imports a inside a function when cycles are computed then all edges give [a, b] and eager edges give none', () => {
    assert.deepEqual(stronglyConnected(graph), [['lib/a.cjs', 'lib/b.cjs']]);
    assert.deepEqual(stronglyConnected(graph, { eagerOnly: true }), []);
  });

  it('Scenario: Given a ring a to b to c to a with a lazy closing edge when cycles are computed then all edges give one cycle of three modules', () => {
    const ring = buildGraph({
      'lib/a.cjs': "require('./b.cjs');",
      'lib/b.cjs': "require('./c.cjs');",
      'lib/c.cjs': "const later = () => require('./a.cjs');",
      'lib/d.cjs': "require('./a.cjs');",
    });
    assert.deepEqual(stronglyConnected(ring), [['lib/a.cjs', 'lib/b.cjs', 'lib/c.cjs']]);
    assert.deepEqual(stronglyConnected(ring, { eagerOnly: true }), []);
  });

  it('Scenario: Given two separate cycles when cycles are computed then each is reported sorted, ordered by first member', () => {
    const two = buildGraph({
      'lib/z.cjs': "require('./y.cjs');",
      'lib/y.cjs': "require('./z.cjs');",
      'lib/b.cjs': "require('./a.cjs');",
      'lib/a.cjs': "require('./b.cjs');",
    });
    assert.deepEqual(stronglyConnected(two, { eagerOnly: true }), [
      ['lib/a.cjs', 'lib/b.cjs'],
      ['lib/y.cjs', 'lib/z.cjs'],
    ]);
  });
});

describe('Feature: the shrink-only cycle allowlist', () => {
  const reason = 'synthetic reason';

  it('Scenario: Given the found cycles equal the allowed ones when compared then there is no drift', () => {
    const drift = cycleDrift([['a', 'b']], [{ reason, modules: ['b', 'a'] }]);
    assert.equal(drift.ok, true);
    assert.equal(drift.message(), '');
  });

  it('Scenario: Given allowed [a, b, c] and found [a, b] when compared then the entry is stale and the message prints the replacement block with the reason kept', () => {
    const drift = cycleDrift([['a', 'b']], [{ reason, modules: ['a', 'b', 'c'] }]);
    assert.equal(drift.ok, false);
    assert.deepEqual(drift.stale, [{ reason, modules: ['a', 'b', 'c'] }]);
    assert.ok(
      drift
        .message()
        .includes(
          [
            '// prettier-ignore',
            'const ALLOWED_CYCLES = [',
            '  {',
            "    reason: 'synthetic reason',",
            '    modules: [',
            "      'a',",
            "      'b',",
            '    ],',
            '  },',
            '];',
          ].join('\n'),
        ),
      drift.message(),
    );
  });

  it('Scenario: Given allowed [a, b] and found [a, b, d] when compared then the cycle has grown, naming d and the edges that bring it in with file:line', () => {
    const edges = [
      { from: 'a', target: 'b', line: 1, eager: true, kind: 'require', internal: true },
      { from: 'b', target: 'd', line: 7, eager: false, kind: 'require', internal: true },
      { from: 'd', target: 'a', line: 9, eager: true, kind: 'require', internal: true },
    ];
    const drift = cycleDrift([['a', 'b', 'd']], [{ reason, modules: ['a', 'b'] }], edges);
    assert.equal(drift.ok, false);
    assert.deepEqual(drift.grown[0].extra, ['d']);
    assert.deepEqual(drift.stale, []);
    const message = drift.message();
    assert.match(message, /Grown cycle \(d joined\)/);
    assert.match(message, /b:7 -> d \(lazy require\)/);
    assert.match(message, /d:9 -> a \(eager require\)/);
    assert.doesNotMatch(message, /a:1 -> b/);
  });

  it('Scenario: Given two allowed cycles that merged when compared then the drift is a growth through the joining edges', () => {
    const edges = [
      { from: 'a', target: 'x', line: 3, eager: false, kind: 'require', internal: true },
      { from: 'a', target: 'b', line: 1, eager: true, kind: 'require', internal: true },
    ];
    const drift = cycleDrift(
      [['a', 'b', 'x', 'y']],
      [
        { reason, modules: ['a', 'b'] },
        { reason: 'other', modules: ['x', 'y'] },
      ],
      edges,
    );
    assert.equal(drift.grown.length, 1);
    assert.deepEqual(drift.grown[0].extra, []);
    assert.match(drift.message(), /cycles merged[\s\S]*a:3 -> x/);
  });

  it('Scenario: Given no allowed cycles and found [x, y] when compared then a new cycle is reported and the block carries a placeholder reason', () => {
    const drift = cycleDrift([['x', 'y']], []);
    assert.deepEqual(drift.fresh, [['x', 'y']]);
    assert.match(drift.message(), /New cycle: x, y/);
    assert.ok(drift.message().includes(`reason: '${REASON_PLACEHOLDER}'`));
  });

  it('Scenario: Given an allowed cycle that is gone when compared then the message prints an empty block', () => {
    const drift = cycleDrift([], [{ reason, modules: ['a', 'b'] }]);
    assert.equal(drift.stale.length, 1);
    assert.match(drift.message(), /const ALLOWED_CYCLES = \[\];/);
  });

  it('Scenario: Given a reason with a quote and a backslash when the block is formatted then it stays a valid string literal', () => {
    const block = formatCyclesBlock([{ reason: "it's a\\b", modules: ['b', 'a'] }]);
    const literal = block.match(/reason: (.*),/)[1];
    assert.equal(acorn.parseExpressionAt(literal, 0, { ecmaVersion: 'latest' }).value, "it's a\\b");
    assert.ok(block.indexOf("'a'") < block.indexOf("'b'"));
  });
});

describe('Feature: the shrink-only edge allowlist', () => {
  it('Scenario: Given allowed (a, b) and found (a, b) and (c, d) when compared then (c, d) is new', () => {
    const drift = edgeDrift(
      [
        { from: 'a', target: 'b', line: 1, eager: true, kind: 'require' },
        { from: 'c', target: 'd', line: 2, eager: false, kind: 'require' },
      ],
      [{ from: 'a', target: 'b', reason: 'r' }],
    );
    assert.deepEqual(
      drift.fresh.map(edge => edge.from),
      ['c'],
    );
    assert.match(drift.message(), /Not allowed: c:2 -> d \(lazy require\)/);
  });

  it('Scenario: Given allowed (a, b) and nothing found when compared then (a, b) is stale', () => {
    const drift = edgeDrift([], [{ from: 'a', target: 'b', reason: 'r' }]);
    assert.equal(drift.ok, false);
    assert.match(drift.message(), /Stale allowlist entry \(edge is gone, remove it\): a -> b/);
  });
});

describe('Feature: every allowlist entry explains itself', () => {
  it('Scenario: Given entries with a real reason when checked then none is unexplained', () => {
    assert.deepEqual(
      unexplainedEntries([
        { reason: 'a real reason', modules: ['a', 'b'] },
        { from: 'a', target: 'b', reason: 'r' },
      ]),
      [],
    );
  });

  it('Scenario: Given a missing, blank or whitespace reason when checked then each entry is unexplained', () => {
    const entries = [
      { modules: ['a', 'b'] },
      { reason: '', modules: ['c', 'd'] },
      { reason: '  \n', from: 'e', target: 'f' },
    ];
    assert.deepEqual(unexplainedEntries(entries), entries);
  });

  it('Scenario: Given the printed block pasted with its placeholder reason when checked then the entry is unexplained', () => {
    const pasted = cycleDrift([['x', 'y']], []).replacement;
    assert.equal(pasted[0].reason, REASON_PLACEHOLDER);
    assert.deepEqual(unexplainedEntries(pasted), pasted);
  });

  it('Scenario: Given a placeholder with padding or a half-edited TODO when checked then the entry is unexplained', () => {
    const entries = [
      { reason: `  ${REASON_PLACEHOLDER} `, modules: ['a', 'b'] },
      { reason: 'TODO: explain later', modules: ['c', 'd'] },
      { reason: 'todo', from: 'e', target: 'f' },
    ];
    assert.deepEqual(unexplainedEntries(entries), entries);
  });

  it('Scenario: Given a real reason that mentions a TODO later on when checked then it is explained', () => {
    assert.deepEqual(
      unexplainedEntries([
        { reason: 'facade reads constants back; see TODO in issue', modules: ['a'] },
      ]),
      [],
    );
  });
});

describe('Feature: the layer rules over a synthetic graph', () => {
  const graph = buildGraph({
    'server.js': "require('express'); require('./lib/routes/x.cjs');",
    'lib/routes/x.cjs': "require('express'); require('node:child_process');",
    'lib/management-gateway.cjs': "require('./routes/x.cjs');",
    'lib/mcp.cjs': "function load() { return require('zod'); }",
    'lib/xml.cjs': [
      "function a() { return require('zod'); }",
      "async function b() { return import('@modelcontextprotocol/sdk/server/mcp.js'); }",
      "function c() { return require('./routes/x.cjs'); }",
      "require('node:fs'); require('./missing.cjs');",
    ].join('\n'),
    'lib/http.cjs': "require('node:http'); require('fs');",
    'lib/concurrency.cjs': "function f() { return require('./xml.cjs'); }",
    'lib/atomic-file.cjs': "require('shell-quote');",
  });

  it('Scenario: Given a domain module requiring zod lazily and importing the MCP SDK when checked then both are transport-package violations, and transport and entry modules are not', () => {
    assert.deepEqual(transportPackageViolations(graph).map(describeEdge), [
      'lib/xml.cjs:1 -> zod (lazy require)',
      'lib/xml.cjs:2 -> @modelcontextprotocol/sdk/server/mcp.js (lazy import)',
    ]);
  });

  it('Scenario: Given kernel leaves requiring a built-in, a sibling and a package when checked then the sibling and the package are violations', () => {
    assert.deepEqual(
      kernelViolations(graph)
        .map(edge => `${edge.from} -> ${edge.target}`)
        .sort(),
      ['lib/concurrency.cjs -> lib/xml.cjs', 'lib/atomic-file.cjs -> shell-quote'].sort(),
    );
  });

  it('Scenario: Given a domain module requiring a route module when checked then it is reported, and server.js and management-gateway are not', () => {
    assert.deepEqual(routeEdges(graph).map(describeEdge), [
      'lib/xml.cjs:3 -> lib/routes/x.cjs (lazy require)',
    ]);
  });

  it('Scenario: Given a relative require of a file that is not scanned when checked then it is unresolved', () => {
    assert.deepEqual(
      unresolvedEdges(graph).map(edge => edge.target),
      ['lib/missing.cjs'],
    );
  });
});

describe('Feature: lib never requires a file outside lib', () => {
  const graph = buildGraph({
    'server.js': "require('./lib/system-env.cjs'); require('./desktop/user-path.cjs');",
    'desktop/main.cjs': "require('../lib/system-env.cjs'); require('./user-path.cjs');",
    'desktop/user-path.cjs': "require('node:os');",
    'lib/system-env.cjs': [
      "require('./http.cjs'); require('../package.json');",
      "module.exports.d = () => require('../desktop/user-path.cjs');",
      "require('../server.js');",
    ].join('\n'),
    'lib/routes/x.cjs': "require('../http.cjs'); require('../../web-server.cjs');",
    'lib/http.cjs': "require('node:http');",
  });

  it('Scenario: Given lib files that require a desktop file, an entry file lazily or eagerly, a sibling and a JSON file when checked then only the requires outside lib are reported, each with its file and line', () => {
    assert.deepEqual(libEscapes(graph).map(describeEdge), [
      'lib/system-env.cjs:2 -> desktop/user-path.cjs (lazy require)',
      'lib/system-env.cjs:3 -> server.js (eager require)',
      'lib/routes/x.cjs:1 -> web-server.cjs (eager require)',
    ]);
  });

  it('Scenario: Given entry and desktop files that require lib and each other when checked then none is reported', () => {
    assert.deepEqual(
      libEscapes(graph).filter(edge => !edge.from.startsWith('lib/')),
      [],
    );
  });
});

// ---------------------------------------------------------------------------------------------
// The rules applied to the real tree, and today's allowlists. Entries only shrink: a stale entry
// fails until it is removed. A module produced by a verbatim split or rename of a member replaces
// it in the same commit. See docs/development.md, "Layers and the architecture tests".
// ---------------------------------------------------------------------------------------------

const WEB = path.resolve(__dirname, '..');
const ENTRY_FILES = Object.freeze(['server.js', 'web-server.cjs', 'profile-worker.cjs']);

// Each allowed cycle (lazy requires included): the modules sorted, one per line, and its reason.
// prettier-ignore
const ALLOWED_CYCLES = [
  {
    reason: 'servicenow.cjs forwards lazily to its family, which reads the exported constants back from the facade',
    modules: [
      'lib/servicenow-attachments.cjs',
      'lib/servicenow-avit-import.cjs',
      'lib/servicenow-metrics.cjs',
      'lib/servicenow-queries.cjs',
      'lib/servicenow-records.cjs',
      'lib/servicenow-resolve.cjs',
      'lib/servicenow.cjs',
    ],
  },
];

/** Requires of a route module from outside an entry file or a route mounter. */
const ALLOWED_ROUTE_EDGES = Object.freeze([
  {
    from: 'lib/mcp-workflows.cjs',
    target: 'lib/routes/design-inputs.cjs',
    reason:
      'upload_design_inputs reuses the HTTP parser parseFiles (lazy); moving it was judged of marginal value',
  },
  {
    from: 'lib/mcp-workflows.cjs',
    target: 'lib/routes/scan-import.cjs',
    reason:
      'import_scan_report reuses the HTTP parser parseJsonUpload (lazy); owned by scan-import',
  },
]);

/** lib/** plus the entry files and desktop/*.cjs, keyed by forward-slash paths relative to web/. */
function readWorkbench(web = WEB) {
  const sources = {};
  const add = relative => {
    sources[toPosix(relative)] = fs.readFileSync(path.join(web, relative), 'utf8');
  };
  for (const entry of fs.readdirSync(path.join(web, 'lib'), { recursive: true })) {
    const relative = path.join('lib', String(entry));
    if (/\.(?:c?js|mjs)$/.test(relative) && fs.statSync(path.join(web, relative)).isFile())
      add(relative);
  }
  for (const file of ENTRY_FILES) add(file);
  for (const name of fs.readdirSync(path.join(web, 'desktop')))
    if (name.endsWith('.cjs')) add(path.join('desktop', name));
  return sources;
}

function listed(edges) {
  return edges.map(edge => `  ${describeEdge(edge)}`).join('\n');
}

describe('Feature: the Workbench layer rules over web/', () => {
  let cached;
  const workbench = () => (cached ??= buildGraph(readWorkbench()));

  it('Scenario: Given the scanned tree when only eager edges are followed then there is no cycle', () => {
    const graph = workbench();
    const cycles = stronglyConnected(graph, { eagerOnly: true });
    const edges = cycles.map(cycle =>
      graph.edges.filter(
        edge => edge.eager && cycle.includes(edge.from) && cycle.includes(edge.target),
      ),
    );
    assert.deepEqual(
      cycles,
      [],
      `A module that loads must not need itself while loading. Make one of these lazy or move the shared part:\n${edges.map(listed).join('\n\n')}`,
    );
  });

  it('Scenario: Given the kernel leaves when their requires are read then each requires only Node built-ins', () => {
    const violations = kernelViolations(workbench());
    assert.deepEqual(
      violations,
      [],
      `Kernel leaves (${KERNEL_LEAVES.join(', ')}) require only Node built-ins:\n${listed(violations)}`,
    );
  });

  it('Scenario: Given every scanned file when require() and import() are read then each names a literal module', () => {
    const { computed } = workbench();
    assert.deepEqual(
      computed,
      [],
      `Computed module names hide edges from review and from this test:\n${computed.map(c => `  ${c.from}:${c.line} (${c.kind})`).join('\n')}`,
    );
  });

  it('Scenario: Given every relative require when it is resolved then it names a scanned file', () => {
    const unresolved = unresolvedEdges(workbench());
    assert.deepEqual(
      unresolved,
      [],
      `Each relative require names a file, extension included, under the scanned roots:\n${listed(unresolved)}`,
    );
  });

  it('Scenario: Given the domain modules when their requires are read then none requires express, ws, zod, the MCP SDK or Auth0', () => {
    const violations = transportPackageViolations(workbench());
    assert.deepEqual(
      violations,
      [],
      `Transport packages belong in entry or transport modules (see layerOf); take the value through a parameter instead:\n${listed(violations)}`,
    );
  });

  it('Scenario: Given the lib files when their relative requires are read then none names a file outside lib', () => {
    const escapes = libEscapes(workbench());
    assert.deepEqual(
      escapes,
      [],
      `lib/ never requires an entry file or desktop/*.cjs; pass what it needs in as a parameter instead:\n${listed(escapes)}`,
    );
  });

  it('Scenario: Given the whole graph, lazy edges included, when cycles are computed then they match ALLOWED_CYCLES exactly', () => {
    const graph = workbench();
    const drift = cycleDrift(stronglyConnected(graph), ALLOWED_CYCLES, graph.edges);
    assert.ok(drift.ok, drift.message());
  });

  it('Scenario: Given the requires of route modules when checked then only entry files, management-gateway and ALLOWED_ROUTE_EDGES require them', () => {
    const drift = edgeDrift(routeEdges(workbench()), ALLOWED_ROUTE_EDGES);
    assert.ok(
      drift.ok,
      `Route modules are mounted by entry files and ${ROUTE_MOUNTERS.join(', ')}; domain code takes what it needs from a domain module:\n${drift.message()}`,
    );
  });

  it('Scenario: Given the scanned tree when edges are read then the known lazy import() and default-parameter require are seen', () => {
    const { edges } = workbench();
    const find = (from, target) => edges.find(edge => edge.from === from && edge.target === target);
    const pdfjs = find('lib/pdf-text.cjs', 'pdfjs-dist/legacy/build/pdf.mjs');
    assert.equal(pdfjs?.kind, 'import');
    assert.equal(pdfjs?.eager, false);
    const runCli = find('lib/one-pager.cjs', 'lib/python-cli.cjs');
    assert.equal(runCli?.eager, false);
    assert.equal(runCli?.internal, true);
  });

  it('Scenario: Given ALLOWED_CYCLES when it is formatted as a replacement block then the block is the declaration in this file, so a printed block pastes cleanly', () => {
    const block = formatCyclesBlock(ALLOWED_CYCLES);
    assert.ok(
      fs.readFileSync(__filename, 'utf8').includes(block),
      `The ALLOWED_CYCLES declaration is not in its printed form. Paste this block in place of the declaration:\n${block}`,
    );
  });

  it('Scenario: Given the named exemptions when the tree is scanned then every file they name exists and every allowlist entry states a real reason', () => {
    const { files } = workbench();
    const named = [
      ...KERNEL_LEAVES,
      ...ROUTE_MOUNTERS,
      ...ENTRY_FILES,
      ...ALLOWED_CYCLES.flatMap(entry => entry.modules),
      ...ALLOWED_ROUTE_EDGES.flatMap(edge => [edge.from, edge.target]),
    ];
    assert.deepEqual(
      named.filter(file => !files.includes(file)),
      [],
    );
    const unexplained = unexplainedEntries([...ALLOWED_CYCLES, ...ALLOWED_ROUTE_EDGES]);
    assert.deepEqual(
      unexplained,
      [],
      `Every allowlist entry states its real reason. Replace the TODO placeholder (or the blank) with why the entry is acceptable and which change removes it:\n${unexplained.map(entry => `  ${JSON.stringify(entry)}`).join('\n')}`,
    );
  });
});
