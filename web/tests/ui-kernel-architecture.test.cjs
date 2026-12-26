'use strict';

// Static rules over the classic scripts in web/public, parsed with acorn the way index.html loads
// them. Markup sinks: only the files in MARKUP may hand the browser markup to parse (innerHTML,
// outerHTML, insertAdjacentHTML and the others SINKS lists, as a property, a string key or an
// Object.assign key, and document.write), or name DOMPurify, marked or DOMParser, and each entry
// says why. Transport: every
// request resolves the profile's transport when it is made, and nothing captures the profile at
// load except the sites CAPTURES lists by name. Kernel: ui-kernel.js assigns one frozen
// window.ThreatlintKernel without fetch, and every script that uses it binds it first, once, by
// that name, and loads after it; the name is written as a string only in app.js's KERNEL entry,
// which boot() uses to test that the kernel loaded before createWorkbench binds it. URL sinks:
// every place a script sets href, src, poster, srcset, formAction or ping, sets one with
// setAttribute or Object.assign, opens a window or moves location is listed in URL_SINKS for its
// file with why its URL is safe, so a problem names the file and line of a new sink. A step that
// moves a sink or a request edits the table in the same commit.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const acorn = require('acorn');
const { pageScripts, walk } = require('./helpers/acorn-walk.cjs');

const PUBLIC = path.join(__dirname, '..', 'public');

/** The files allowed to hold a markup sink or the Markdown libraries, and why. */
const MARKUP = {
  'ui-kernel.js': 'renderMarkdown, behind renderReportMarkdown and renderChatMarkdown',
};

const KERNEL = 'ui-kernel.js';
/** Scripts that must never read the kernel: login.html loads them, and it has no kernel. */
const NO_KERNEL = [
  'auth0-client.js',
  'desktop-start.js',
  'launch-secret.js',
  'login.js',
  'web-profile.js',
];

/** Identity scripts: they are the transport, or run before sign-in, so they call fetch itself. */
const IDENTITY = {
  'auth0-client.js': 'the Auth0 sign-in helper, loaded by login.html before any profile exists',
  'launch-secret.js':
    'wraps the global fetch with the per-launch secret under npm start, before any profile exists',
  'login.js': 'the sign-in page, before any profile exists',
  'web-profile.js': 'defines ThreatlintProfile.fetch on top of the global fetch',
};

// The one form every other request uses: the profile's transport, resolved at the call.
const PROFILE_BOUND = 'window.ThreatlintProfile?.fetch || fetch';

/** Requests made through a profile captured at load, by file: the callee text and why. */
const CAPTURED_TRANSPORTS = {
  'management.js': {
    callee: 'profile?.fetch || fetch',
    why: 'management.js reads the profile once after profile.ready; web-profile.js assigns it once',
  },
  'platform-controls.js': {
    callee: 'profile?.fetch || root.fetch',
    why: 'checks before each request that the captured profile is still the current one',
  },
};

/** const <name> = <window|root>.ThreatlintProfile at load, by file. */
const CAPTURES = {
  'app.js': ['profile'],
  'management.js': ['profile'],
  'platform-controls.js': ['profile'],
};

// Every property or method through which a script can hand the browser markup to parse: the three
// HTML properties and insertAdjacentHTML, the HTML setters and parsers (setHTML, setHTMLUnsafe,
// Document.parseHTMLUnsafe, Range's createContextualFragment, DOMParser's parseFromString) and an
// iframe's srcdoc; document.write and writeln, and the DOMParser constructor, are matched by name
// below. Each is seen as a property (node.innerHTML, node['innerHTML']), as a key of an object
// that Object.assign copies onto something, and srcdoc also as a setAttribute name.
const SINKS = new Set([
  'innerHTML',
  'outerHTML',
  'insertAdjacentHTML',
  'setHTML',
  'setHTMLUnsafe',
  'parseHTMLUnsafe',
  'createContextualFragment',
  'parseFromString',
  'srcdoc',
]);
const DOCUMENT_WRITES = new Set(['write', 'writeln']);
const LIBRARIES = new Set(['DOMPurify', 'marked', 'DOMParser']);

function parse(source) {
  return acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script', locations: true });
}

const memberName = node =>
  node.type === 'MemberExpression' && !node.computed ? node.property.name : null;

/** The property a member expression names, written plainly (a.b) or as a string (a['b']). */
const staticName = node =>
  node?.type !== 'MemberExpression'
    ? null
    : node.computed
      ? typeof node.property.value === 'string' && node.property.type === 'Literal'
        ? node.property.value
        : null
      : node.property.name;

/** The keys, with their nodes, of every object literal Object.assign copies onto its target. */
function assignedKeys(node) {
  const callee = node.type === 'CallExpression' ? node.callee : null;
  const isAssign =
    memberName(callee ?? {}) === 'assign' &&
    callee.object.type === 'Identifier' &&
    callee.object.name === 'Object';
  if (!isAssign) return [];
  return node.arguments
    .slice(1)
    .filter(argument => argument.type === 'ObjectExpression')
    .flatMap(argument => argument.properties)
    .map(property => ({ property, key: property.key?.name ?? property.key?.value }))
    .filter(({ key }) => typeof key === 'string');
}

/** An Identifier that is a variable reference, not a property name or an object key. */
function isReference(node, parent) {
  if (node.type !== 'Identifier') return false;
  if (parent?.type === 'MemberExpression' && parent.property === node && !parent.computed) {
    return false;
  }
  if (parent?.type === 'Property' && parent.key === node && !parent.computed && !parent.shorthand) {
    return false;
  }
  return true;
}

/**
 * Reads one script: markup (sink or library uses, as 'file:line name'), requests ({ line,
 * callee } for every call of a fetch, or { line, callee: null, text } for a fetch that is not
 * called where it is named) and captures (names bound to X.ThreatlintProfile).
 */
function scan(source) {
  const markup = [];
  const requests = [];
  const captures = [];
  walk(parse(source), (node, ancestors) => {
    const parent = ancestors.at(-1);
    const line = node.loc.start.line;
    const name = memberName(node);
    const property = staticName(node);
    if (property && (SINKS.has(property) || LIBRARIES.has(property))) {
      markup.push(`${line} ${property}`);
    }
    const onDocument =
      (node.object?.type === 'Identifier' && node.object.name === 'document') ||
      memberName(node.object ?? {}) === 'document';
    if (DOCUMENT_WRITES.has(property) && onDocument) markup.push(`${line} document.${property}`);
    if (isReference(node, parent) && LIBRARIES.has(node.name)) markup.push(`${line} ${node.name}`);
    for (const { property: item, key } of assignedKeys(node)) {
      if (SINKS.has(key)) markup.push(`${item.loc.start.line} ${key}`);
    }
    if (
      memberName(node.callee ?? {}) === 'setAttribute' &&
      node.arguments[0]?.type === 'Literal' &&
      SINKS.has(node.arguments[0].value)
    ) {
      markup.push(`${line} ${node.arguments[0].value}`);
    }
    const isFetch = name === 'fetch' || (isReference(node, parent) && node.name === 'fetch');
    if (isFetch) {
      // Climb the chain and the || that pick a transport to the call that uses it, if any.
      let top = node;
      let index = ancestors.length - 1;
      while (
        index >= 0 &&
        (ancestors[index].type === 'ChainExpression' ||
          (ancestors[index].type === 'LogicalExpression' && ancestors[index].operator === '||'))
      ) {
        top = ancestors[index];
        index--;
      }
      const call = ancestors[index];
      const called = call?.type === 'CallExpression' && call.callee === top;
      const text = source.slice(top.start, top.end);
      if (called) requests.push({ line, callee: text });
      else if (parent?.type !== 'MemberExpression' || parent.object !== node) {
        requests.push({ line, callee: null, text });
      }
    }
    if (
      node.type === 'VariableDeclarator' &&
      node.id.type === 'Identifier' &&
      memberName(node.init ?? {}) === 'ThreatlintProfile'
    ) {
      captures.push(node.id.name);
    }
  });
  // A fetch inside a picked transport is counted once, by the call that uses it.
  const seen = new Set();
  const unique = requests.filter(request => {
    const key = `${request.line} ${request.callee ?? request.text}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return { markup, requests: unique, captures };
}

/** The problems of one file against the tables. */
function check(file, source, tables = { MARKUP, IDENTITY, CAPTURED_TRANSPORTS, CAPTURES }) {
  const problems = [];
  const found = scan(source);
  if (found.markup.length && !Object.hasOwn(tables.MARKUP, file)) {
    for (const use of found.markup) {
      problems.push(`${file}:${use} is a markup sink or library outside the MARKUP table`);
    }
  }
  if (!found.markup.length && Object.hasOwn(tables.MARKUP, file)) {
    problems.push(`${file} is in the MARKUP table but holds no sink: remove its entry`);
  }
  if (!Object.hasOwn(tables.IDENTITY, file)) {
    const allowed = [PROFILE_BOUND, tables.CAPTURED_TRANSPORTS[file]?.callee].filter(Boolean);
    for (const request of found.requests) {
      if (request.callee === null) {
        problems.push(`${file}:${request.line} names ${request.text} without calling it there`);
      } else if (!allowed.includes(request.callee)) {
        problems.push(
          `${file}:${request.line} requests through ${request.callee}: use ` +
            `(${PROFILE_BOUND}) at the call, or list the site in CAPTURED_TRANSPORTS`,
        );
      }
    }
  }
  const captures = tables.CAPTURES[file] || [];
  if (JSON.stringify(found.captures) !== JSON.stringify(captures)) {
    problems.push(
      `${file} binds ${JSON.stringify(found.captures)} to ThreatlintProfile at load, but ` +
        `CAPTURES lists ${JSON.stringify(captures)}`,
    );
  }
  return problems;
}

const scripts = () =>
  fs
    .readdirSync(PUBLIC)
    .filter(file => file.endsWith('.js'))
    .sort();
const read = file => fs.readFileSync(path.join(PUBLIC, file), 'utf8');

describe('Feature: markup sinks and the Markdown libraries stay in the files the table names', () => {
  it('Scenario: Given every script in web/public, when parsed, then only the MARKUP files hold a sink, DOMPurify or marked, and each of them holds one', () => {
    const problems = scripts().flatMap(file => check(file, read(file)));
    assert.deepEqual(problems, []);
    const holders = scripts().filter(file => scan(read(file)).markup.length);
    assert.deepEqual(holders, Object.keys(MARKUP).sort());
  });

  it('Scenario: Given a synthetic script that writes innerHTML, insertAdjacentHTML or outerHTML, or names DOMPurify or marked, when checked outside the table, then each use is reported', () => {
    const source = [
      'node.innerHTML = x;',
      "node.insertAdjacentHTML('beforeend', x);",
      'node.outerHTML = x;',
      'DOMPurify.sanitize(x);',
      'window.marked.parse(x);',
      '// innerHTML in a comment is not a use',
      "const text = 'innerHTML';",
    ].join('\n');
    assert.deepEqual(check('page.js', source), [
      'page.js:1 innerHTML is a markup sink or library outside the MARKUP table',
      'page.js:2 insertAdjacentHTML is a markup sink or library outside the MARKUP table',
      'page.js:3 outerHTML is a markup sink or library outside the MARKUP table',
      'page.js:4 DOMPurify is a markup sink or library outside the MARKUP table',
      'page.js:5 marked is a markup sink or library outside the MARKUP table',
    ]);
  });

  it('Scenario: Given a synthetic script that hands markup to the browser through Object.assign, a property written as a string, an HTML setter or parser, document.write, srcdoc or DOMParser, when checked outside the table, then each use is reported with its own line', () => {
    const source = [
      'Object.assign(node, { title: x, innerHTML: x });',
      "node['outerHTML'] = x;",
      'node.setHTMLUnsafe(x);',
      'node.setHTML(x);',
      'Document.parseHTMLUnsafe(x);',
      'document.createRange().createContextualFragment(x);',
      "new DOMParser().parseFromString(x, 'text/html');",
      'document.write(x);',
      'window.document.writeln(x);',
      'frame.srcdoc = x;',
      "frame.setAttribute('srcdoc', x);",
      'Object.assign(',
      '  frame,',
      '  { srcdoc: x },',
      ');',
      'stream.write(x);',
      "node['title'] = 'innerHTML';",
      "Object.assign(settings, { mode: 'outerHTML' });",
    ].join('\n');
    const outside = 'is a markup sink or library outside the MARKUP table';
    assert.deepEqual(check('page.js', source), [
      `page.js:1 innerHTML ${outside}`,
      `page.js:2 outerHTML ${outside}`,
      `page.js:3 setHTMLUnsafe ${outside}`,
      `page.js:4 setHTML ${outside}`,
      `page.js:5 parseHTMLUnsafe ${outside}`,
      `page.js:6 createContextualFragment ${outside}`,
      `page.js:7 parseFromString ${outside}`,
      `page.js:7 DOMParser ${outside}`,
      `page.js:8 document.write ${outside}`,
      `page.js:9 document.writeln ${outside}`,
      `page.js:10 srcdoc ${outside}`,
      `page.js:11 srcdoc ${outside}`,
      `page.js:14 srcdoc ${outside}`,
    ]);
  });

  it('Scenario: Given a table entry whose file holds no sink any more, when checked, then the stale entry is reported', () => {
    const tables = { MARKUP: { 'page.js': 'gone' }, IDENTITY, CAPTURED_TRANSPORTS, CAPTURES };
    assert.deepEqual(check('page.js', 'el.textContent = x;', tables), [
      'page.js is in the MARKUP table but holds no sink: remove its entry',
    ]);
  });
});

describe('Feature: every request resolves the profile transport when it is made', () => {
  it('Scenario: Given every script in web/public outside the identity scripts, when parsed, then each request uses the profile-bound form or a listed captured site, and nothing else captures the profile at load', () => {
    const problems = scripts().flatMap(file => check(file, read(file)));
    assert.deepEqual(problems, []);
    const requesting = scripts().filter(
      file => !Object.hasOwn(IDENTITY, file) && scan(read(file)).requests.length,
    );
    assert.ok(requesting.length >= 16, `requesting scripts: ${requesting}`);
    for (const file of Object.keys(CAPTURED_TRANSPORTS)) {
      assert.ok(
        scan(read(file)).requests.some(r => r.callee === CAPTURED_TRANSPORTS[file].callee),
        `${file} still requests through its captured profile`,
      );
    }
  });

  it('Scenario: Given synthetic requests through the bare fetch, a fetch captured at load, a captured profile or a fetch passed on, when checked, then each is reported', () => {
    const source = [
      "fetch('/api/x');",
      'const send = window.ThreatlintProfile.fetch;',
      'const profile = window.ThreatlintProfile;',
      "(profile?.fetch || fetch)('/api/y');",
      "(window.ThreatlintProfile?.fetch || fetch)('/api/z');",
      'later(fetch);',
    ].join('\n');
    assert.deepEqual(check('page.js', source), [
      'page.js:1 requests through fetch: use (window.ThreatlintProfile?.fetch || fetch) at the ' +
        'call, or list the site in CAPTURED_TRANSPORTS',
      'page.js:2 names window.ThreatlintProfile.fetch without calling it there',
      'page.js:4 requests through profile?.fetch || fetch: use (window.ThreatlintProfile?.fetch ' +
        '|| fetch) at the call, or list the site in CAPTURED_TRANSPORTS',
      'page.js:6 names fetch without calling it there',
      'page.js binds ["profile"] to ThreatlintProfile at load, but CAPTURES lists []',
    ]);
  });

  it('Scenario: Given an identity script, when it calls the global fetch, then the transport rule does not apply to it', () => {
    assert.deepEqual(check('login.js', "fetch('/auth/session');"), []);
  });
});

/** env.window, as a factory that takes its page as env names the window. */
const isEnvWindow = node =>
  node.type === 'MemberExpression' &&
  !node.computed &&
  node.object.type === 'Identifier' &&
  node.object.name === 'env' &&
  node.property.type === 'Identifier' &&
  node.property.name === 'window';

/**
 * The kernel rules for one script. ui-kernel.js assigns window.ThreatlintKernel once, to
 * Object.freeze({ ... }) without a fetch. Any other script names it only as
 * window.ThreatlintKernel, reads it once, as const { ... } = window.ThreatlintKernel, the first
 * statement of its own top-level function, and binds no local named fetch. A factory that takes
 * its page as a first parameter named env and is the argument of the file's IIFE (app.js's
 * createWorkbench, the workbench-*.js modules) reads it instead as
 * const { ... } = env.window.ThreatlintKernel, the first statement of that factory. Returns
 * { problems, reads } (reads: whether the script uses the kernel).
 */
function kernelRules(file, source) {
  const problems = [];
  const tree = parse(source);
  const reads = [];
  const assignments = [];
  walk(tree, (node, ancestors) => {
    const parent = ancestors.at(-1);
    if (node.type === 'Identifier' && node.name === 'ThreatlintKernel') {
      const named = parent?.type === 'MemberExpression' && parent.property === node;
      const onWindow =
        named &&
        ((parent.object.type === 'Identifier' && parent.object.name === 'window') ||
          isEnvWindow(parent.object));
      if (!onWindow) {
        problems.push(
          `${file}:${node.loc.start.line} names ThreatlintKernel other than as window.ThreatlintKernel`,
        );
        return;
      }
      const grand = ancestors.at(-2);
      if (grand?.type === 'AssignmentExpression' && grand.left === parent)
        assignments.push({ node: grand, ancestors: [...ancestors] });
      else reads.push({ member: parent, ancestors: [...ancestors] });
    }
  });
  if (file === KERNEL) {
    if (assignments.length !== 1 || reads.length) {
      problems.push(`${file} must assign window.ThreatlintKernel exactly once and never read it`);
    } else {
      const value = assignments[0].node.right;
      const frozen =
        value.type === 'CallExpression' &&
        source.slice(value.callee.start, value.callee.end) === 'Object.freeze' &&
        value.arguments[0]?.type === 'ObjectExpression';
      if (!frozen)
        problems.push(`${file} must assign Object.freeze({ ... }) to window.ThreatlintKernel`);
      else if (value.arguments[0].properties.some(item => item.key?.name === 'fetch')) {
        problems.push(`${file}: the kernel must not hold a function named fetch`);
      }
    }
    return { problems, reads: false };
  }
  for (const { node } of assignments) {
    problems.push(
      `${file}:${node.loc.start.line} assigns window.ThreatlintKernel outside ${KERNEL}`,
    );
  }
  if (reads.length > 1) {
    problems.push(`${file} reads window.ThreatlintKernel ${reads.length} times: bind it once`);
  }
  if (reads.length === 1) {
    const { member, ancestors } = reads[0];
    const declarator = ancestors.at(-2);
    const declaration = ancestors.at(-3);
    const body = ancestors.at(-4);
    const fn = ancestors.at(-5);
    const call = ancestors.at(-6);
    const statement = ancestors.at(-7);
    const bound =
      declarator?.type === 'VariableDeclarator' &&
      declarator.init === member &&
      declarator.id.type === 'ObjectPattern' &&
      declaration?.type === 'VariableDeclaration' &&
      declaration.kind === 'const' &&
      body?.type === 'BlockStatement' &&
      body.body.find(statement => !statement.directive) === declaration;
    const topLevel =
      member.object.type === 'Identifier' &&
      ['ArrowFunctionExpression', 'FunctionExpression'].includes(fn?.type) &&
      call?.type === 'CallExpression' &&
      call.callee === fn &&
      statement?.type === 'ExpressionStatement' &&
      tree.body.includes(statement);
    // The factory is the argument of the file's own IIFE, (create => ...)(function create(env)),
    // as app.js and the workbench-*.js modules are written; no other function may bind env.window.
    const factory =
      isEnvWindow(member.object) &&
      ['ArrowFunctionExpression', 'FunctionExpression'].includes(fn?.type) &&
      fn.params[0]?.type === 'Identifier' &&
      fn.params[0].name === 'env' &&
      call?.type === 'CallExpression' &&
      call.arguments.includes(fn) &&
      ['ArrowFunctionExpression', 'FunctionExpression'].includes(call.callee.type) &&
      statement?.type === 'ExpressionStatement' &&
      tree.body.includes(statement);
    if (!bound || !(topLevel || factory)) {
      problems.push(
        `${file}:${member.loc.start.line} must bind the kernel as const { ... } = ` +
          'window.ThreatlintKernel, the first statement of its own top-level function, or as ' +
          'const { ... } = env.window.ThreatlintKernel, the first statement of the factory the ' +
          'file hands its IIFE, whose first parameter is env',
      );
    } else {
      for (const property of declarator.id.properties) {
        if (property.value?.name === 'fetch' || property.key?.name === 'fetch') {
          problems.push(`${file}:${property.loc.start.line} binds a kernel function named fetch`);
        }
      }
    }
  }
  return { problems, reads: reads.length > 0 };
}

describe('Feature: the kernel is one frozen namespace that scripts bind first and load after', () => {
  it('Scenario: Given every script in web/public, when parsed, then ui-kernel.js assigns a frozen namespace without fetch once, and every user binds it first, once, as window.ThreatlintKernel, and loads after /ui-kernel.js in index.html', () => {
    const order = pageScripts(read('index.html'));
    const kernelAt = order.indexOf(KERNEL);
    assert.ok(kernelAt > order.indexOf('vendor/purify.js'), 'the kernel loads after purify.js');
    const problems = [];
    for (const file of scripts()) {
      const result = kernelRules(file, read(file));
      problems.push(...result.problems);
      if (!result.reads) continue;
      if (NO_KERNEL.includes(file)) problems.push(`${file} must not read the kernel`);
      const at = order.indexOf(file);
      if (at !== -1 && at < kernelAt) problems.push(`${file} loads before /${KERNEL}`);
    }
    assert.deepEqual(problems, []);
    assert.equal(
      pageScripts(read('login.html')).some(file => file === KERNEL),
      false,
      'login.html does not load the kernel',
    );
  });

  it('Scenario: Given synthetic scripts that read the kernel late, twice, by its bare name, bind fetch from it or assign it, when checked, then each is reported', () => {
    const iife = body => `'use strict';\n(() => {\n${body}\n})();`;
    const cases = [
      [iife('  const x = 1;\n  const { el } = window.ThreatlintKernel;'), /first statement/],
      [
        iife('  const { el } = window.ThreatlintKernel;\n  const k = window.ThreatlintKernel;'),
        /reads window.ThreatlintKernel 2 times/,
      ],
      [iife('  const { el } = ThreatlintKernel;'), /other than as window.ThreatlintKernel/],
      [iife('  const { el: fetch } = window.ThreatlintKernel;'), /named fetch/],
      [iife('  window.ThreatlintKernel = {};'), /assigns window.ThreatlintKernel outside/],
      [iife('  const kernel = window.ThreatlintKernel;'), /first statement/],
    ];
    for (const [source, expected] of cases) {
      assert.match(kernelRules('page.js', source).problems.join('\n'), expected, source);
    }
    assert.deepEqual(
      kernelRules('page.js', iife('  const { el, button } = window.ThreatlintKernel;')),
      { problems: [], reads: true },
    );
    const strictInside =
      "(() => {\n  'use strict';\n  const { el } = window.ThreatlintKernel;\n})();";
    assert.deepEqual(kernelRules('page.js', strictInside), { problems: [], reads: true });
    // A factory as app.js and the workbench-*.js modules write it: the argument of the file's IIFE.
    const factory = (params, body) =>
      `'use strict';\n(create => {\n  window.X = create;\n})(function create(${params}) {\n${body}\n});`;
    assert.deepEqual(
      kernelRules(
        'page.js',
        factory('env, shell', '    const { el } = env.window.ThreatlintKernel;'),
      ),
      { problems: [], reads: true },
    );
    const wrapped =
      '(create => create)(function create(env) {\n  const { el } = env.window.ThreatlintKernel;\n});';
    assert.deepEqual(kernelRules('page.js', wrapped), { problems: [], reads: true });
    for (const [source, expected] of [
      [
        factory('env', '    const x = 1;\n    const { el } = env.window.ThreatlintKernel;'),
        /first statement/,
      ],
      [factory('page', '    const { el } = env.window.ThreatlintKernel;'), /first statement/],
      [factory('env', '    const { el } = page.window.ThreatlintKernel;'), /other than as/],
      [factory('env', '    const { el } = window.ThreatlintKernel;'), /first statement/],
      [iife('  const { el } = env.window.ThreatlintKernel;'), /first statement/],
      // A function with an env parameter that is not the argument of the file's IIFE.
      [
        iife('  function create(env) {\n    const { el } = env.window.ThreatlintKernel;\n  }'),
        /first statement/,
      ],
      [
        iife(
          '  (make => make)(function create(env) {\n' +
            '    const { el } = env.window.ThreatlintKernel;\n  });',
        ),
        /first statement/,
      ],
      [
        "'use strict';\nrun(function create(env) {\n  const { el } = env.window.ThreatlintKernel;\n});",
        /first statement/,
      ],
    ]) {
      assert.match(kernelRules('page.js', source).problems.join('\n'), expected, source);
    }
    const kernel = body => `'use strict';\n(() => {\n  window.ThreatlintKernel = ${body};\n})();`;
    assert.match(kernelRules(KERNEL, kernel('{ el }')).problems.join('\n'), /Object\.freeze/);
    assert.match(
      kernelRules(KERNEL, kernel('Object.freeze({ fetch })')).problems.join('\n'),
      /must not hold a function named fetch/,
    );
  });

  it("Scenario: Given every script in web/public, when its string literals are read, then 'ThreatlintKernel' is written only once, as the namespace of app.js's KERNEL entry, the presence test boot() makes before createWorkbench binds the kernel", () => {
    const sites = [];
    for (const file of scripts()) {
      walk(parse(read(file)), (node, ancestors) => {
        if (node.type !== 'Literal' || node.value !== 'ThreatlintKernel') return;
        const list = ancestors.at(-1);
        const declarator = ancestors.at(-2);
        const entry =
          list?.type === 'ArrayExpression' &&
          list.elements[0] === node &&
          declarator?.type === 'VariableDeclarator' &&
          declarator.id.name === 'KERNEL';
        sites.push(`${file}:${node.loc.start.line}${entry ? ' KERNEL' : ''}`);
      });
    }
    assert.equal(sites.length, 1, sites.join(', '));
    assert.match(sites[0], /^app\.js:\d+ KERNEL$/);
  });
});

// The DOM properties that load, play or navigate to a URL (poster loads at once, ping on click),
// and the attribute names that do the same through setAttribute.
const URL_PROPERTIES = new Set(['href', 'src', 'poster', 'srcset', 'formAction', 'ping']);
const URL_ATTRIBUTE_NAMES = new Set([
  ...['href', 'src', 'poster', 'srcset', 'formaction', 'ping', 'action', 'background', 'data'],
  'xlink:href',
]);

const SERVER_PATH = 'a same-origin path the server builds or the page builds from an id';
const BLOB = 'a blob: URL from URL.createObjectURL, for a download';
const SIGN_IN = "the profile's sign-in path: root-relative, its company slug checked by pattern";
/**
 * Every URL sink in web/public, by the file that holds it and its source text with the layout
 * folded (see folded), and why its URL is safe. An entry appears once per sink, and counts only
 * for its own file: two places in fpreview-run.js write `link.href = url.href`, each checked by its
 * own rule, so it is listed twice for that file. Moving a sink to another file moves its entry. A
 * new link to a value from outside takes its target from the kernel's checkedHttpsUrl or
 * checkedPlainHttpsUrl.
 */
const URL_SINKS = [
  ['app.js', "location.replace(profile?.loginPath?.() || '/login')", SIGN_IN],
  [
    'app.js',
    'Object.assign {href: checked}',
    "organisation help links: the kernel's checkedHttpsUrl",
  ],
  ['app.js', "link.href = '#'", 'a fixed in-page fragment'],
  ['auth0-client.js', "script.src = '/vendor/auth0-spa-js.js'", 'a fixed same-origin script'],
  [
    'codex-login.js',
    "$('codex-verification-url').href = url",
    "the kernel's checkedHttpsUrl, after the server's auth.openai.com allowlist",
  ],
  ['finding-intelligence.js', 'link.href = url', BLOB],
  [
    'fpreview-run.js',
    'link.href = url.href',
    'the AVIT record link: https, no credentials, path /nav_to.do, checked there',
  ],
  [
    'fpreview-run.js',
    'link.href = url.href',
    'the fix pull request link: https, the ADO or GitHub pull path, checked there',
  ],
  [
    'insights.js',
    'player.src = `/media/${video.file}`',
    'a /media/ file named by the bundled catalogue',
  ],
  [
    'insights.js',
    'player.poster = `/media/${video.poster}`',
    'a /media/ file named by the bundled catalogue',
  ],
  [
    'insights.js',
    'image.src = `/media/${video.poster}`',
    'a /media/ file named by the bundled catalogue',
  ],
  [
    'insights.js',
    "$('metrics-export').href = window.ThreatlintProfile?.url?.(url) || url",
    SERVER_PATH,
  ],
  [
    'launch-secret.js',
    "anchor.setAttribute('href', next)",
    'the link the page already holds, with launch= added only to a same-origin /api/ or /internal/ path',
  ],
  [
    'login.js',
    "location.replace(slug ? `/c/${window.ThreatlintAuth.normalizeCompanySlug(slug)}/` : '/')",
    'a company path from a normalized slug, or /',
  ],
  [
    'login.js',
    "location.replace(`${pendingInvitation() ? '/invite' : '/login'}?choose=1&notice=organization-denied`)",
    'one of two fixed same-origin paths with a fixed query',
  ],
  ['login.js', "location.replace('/')", 'a fixed same-origin path'],
  ['login.js', "location.assign('/login?workspace=personal')", 'a fixed same-origin path'],
  [
    'management-github-access.js',
    'link.href = checkedHttpsUrl(app.installUrl)',
    "the install page of the Threatlint app on GitHub: the kernel's checkedHttpsUrl",
  ],
  ['management-members.js', "location.replace('/login')", 'a fixed same-origin path'],
  ['management.js', "location.replace(profile.loginPath?.() || '/login')", SIGN_IN],
  ['management.js', 'a.href = href', "ticket links: the kernel's checkedHttpsUrl"],
  ['runtime-scan.js', 'link.href = window.ThreatlintProfile?.url?.(url) || url', SERVER_PATH],
  [
    'scan-import.js',
    'link.href = href',
    "the ServiceNow record link the server recorded for an upload: the kernel's checkedHttpsUrl",
  ],
  ['scanners.js', "link.href = '#'", 'a fixed in-page fragment'],
  [
    'sidekick.js',
    'window.location.href = window.ThreatlintProfile?.url?.(url) || url',
    SERVER_PATH,
  ],
  ['sidekick.js', 'a.href = URL.createObjectURL(new Blob([content], {type}))', BLOB],
  [
    'sidekick.js',
    'window.location.href = window.ThreatlintProfile?.url?.(url) || url',
    SERVER_PATH,
  ],
  [
    'shared-library.js',
    "$('github-sign-in-open').setAttribute('href', link)",
    "the GitHub sign-in's one-time local start link, only when it matches START_LINK: http://127.0.0.1:<port>/auth/github/start/<22 characters>",
  ],
  ['sources-page.js', 'link.href = href', "repository links: the kernel's checkedPlainHttpsUrl"],
  ['two-shell.js', 'link.href = url', BLOB],
  ['web-profile.js', 'location.replace(loginPath())', SIGN_IN],
  [
    'web-profile.js',
    "location.replace(`${canonical}${location.hash || ''}`)",
    '/c/<slug>/ only for a slug of the company pattern, otherwise /',
  ],
  [
    'web-profile.js',
    'metricsExport.href = profile.url(metricsExport.href)',
    'the static export link, scoped',
  ],
  ['web-profile.js', 'location.replace(`${loginPath()}?notice=provider-logout`)', SIGN_IN],
  ['workbench-false-positives.js', 'link.href = url', BLOB],
  [
    'workbench-reports.js',
    'link.href = profile?.url?.(url) || url',
    'every library download and one pager: an /api/ path the server builds (apiPath checks it) or the page builds from the reader URL',
  ],
  ['workbench-reports.js', '$(id).href = profile?.url?.(url) || url', SERVER_PATH],
  // A run's downloads (detailed report, one page, Markdown): the report's own server paths.
  ['workbench-reports.js', 'link.href = profile?.url?.(url) || url', SERVER_PATH],
];

/** Source text with its layout folded, so a sink keeps its key when Prettier rewraps it. */
const folded = text =>
  text
    .replace(/\s+/g, ' ')
    .replace(/([([{]) /g, '$1')
    .replace(/ ([)\]}])/g, '$1')
    .replace(/,([)\]}])/g, '$1');

/**
 * The URL sinks of one script as { line, key }: an assignment to .href, .src or location, a
 * setAttribute('href' | 'src', ...), an href or src key in an Object.assign source, a call of open
 * or window.open, and location.assign or location.replace.
 */
function urlSinks(source) {
  const sinks = [];
  const text = node => folded(source.slice(node.start, node.end));
  const isLocation = node =>
    (node?.type === 'Identifier' && node.name === 'location') || memberName(node) === 'location';
  const add = (node, key) => sinks.push({ line: node.loc.start.line, key });
  walk(parse(source), node => {
    if (node.type === 'AssignmentExpression') {
      if (URL_PROPERTIES.has(staticName(node.left)) || isLocation(node.left)) add(node, text(node));
    }
    if (node.type !== 'CallExpression') return;
    const callee = node.callee;
    const method = memberName(callee);
    const first = node.arguments[0];
    const attribute = first?.type === 'Literal' && String(first.value).toLowerCase();
    if (method === 'setAttribute' && URL_ATTRIBUTE_NAMES.has(attribute)) {
      add(node, text(node));
    }
    if ((method === 'assign' || method === 'replace') && isLocation(callee.object)) {
      add(node, text(node));
    }
    const named = (item, name) => item?.type === 'Identifier' && item.name === name;
    if (named(callee, 'open') || (method === 'open' && named(callee.object, 'window'))) {
      add(node, text(node));
    }
    for (const { property, key } of assignedKeys(node)) {
      if (URL_PROPERTIES.has(key)) add(property, `Object.assign {${text(property)}}`);
    }
  });
  return sinks;
}

const TAKE_TARGET =
  "(take the target from the kernel's checkedHttpsUrl or checkedPlainHttpsUrl, or list it with why)";

/**
 * The problems of a set of scripts ({ file: source }) against an inventory of [file, key, why]. A
 * sink counts only against the entries of its own file, so a copy of a listed sink in another
 * file is reported at its own file and line. When a file holds a key more often than it is
 * listed there, every line of that key in the file is named, the new one among them.
 */
function urlSinkProblems(sources, inventory = URL_SINKS) {
  const listed = new Map();
  for (const [file, key] of inventory) {
    const entry = `${file} ${key}`;
    listed.set(entry, { file, key, count: (listed.get(entry)?.count || 0) + 1 });
  }
  const problems = [];
  for (const [file, source] of Object.entries(sources)) {
    const found = new Map();
    for (const sink of urlSinks(source))
      found.set(sink.key, [...(found.get(sink.key) || []), sink.line]);
    for (const [key, lines] of found) {
      const count = listed.get(`${file} ${key}`)?.count || 0;
      listed.delete(`${file} ${key}`);
      if (!count) {
        for (const line of lines) {
          problems.push(
            `${file}:${line} sets a URL that URL_SINKS does not list: ${key} ${TAKE_TARGET}`,
          );
        }
      } else if (lines.length > count) {
        problems.push(
          `${lines.map(line => `${file}:${line}`).join(', ')} set ${key}, which URL_SINKS lists ` +
            `${count} time(s) for ${file}: one is new ${TAKE_TARGET}`,
        );
      } else if (lines.length < count) {
        listed.set(`${file} ${key}`, { file, key, count: count - lines.length });
      }
    }
  }
  for (const { file, key, count } of listed.values()) {
    for (let index = 0; index < count; index++) {
      problems.push(`URL_SINKS lists ${file}: ${key} once more than ${file} holds it: remove it`);
    }
  }
  return problems;
}

describe('Feature: every URL a script sets is listed with why it is safe', () => {
  it('Scenario: Given every script in web/public, when its URL sinks are collected, then each file holds exactly the entries URL_SINKS lists for it, each with a reason', () => {
    const sources = Object.fromEntries(scripts().map(file => [file, read(file)]));
    assert.deepEqual(urlSinkProblems(sources), []);
    for (const [file, key, why] of URL_SINKS) assert.ok(why, `${file}: ${key} says why`);
  });

  it('Scenario: Given a synthetic script that sets href from data, src through setAttribute, href through Object.assign, a poster, a srcset, a formAction, a ping or a property written as a string, opens a window or moves location, when checked against an empty inventory, then each is reported with its line', () => {
    const source = [
      'link.href = data.url;',
      "frame.setAttribute('src', data.url);",
      "Object.assign(document.createElement('a'), { href: data.url, title: 'x' });",
      'window.open(data.url);',
      'location.assign(data.url);',
      'window.location = data.url;',
      "link.title = 'href';",
      "node.setAttribute('title', data.url);",
      'player.poster = data.url;',
      'image.srcset = data.url;',
      'submit.formAction = data.url;',
      "link['href'] = data.url;",
      "video.setAttribute('POSTER', data.url);",
      'Object.assign(link, { ping: data.url });',
      "form.setAttribute('action', data.url);",
    ].join('\n');
    const problems = urlSinkProblems({ 'page.js': source }, []);
    const missing = 'sets a URL that URL_SINKS does not list';
    assert.deepEqual(
      problems.map(problem => problem.split(' (take')[0]),
      [
        `page.js:1 ${missing}: link.href = data.url`,
        `page.js:2 ${missing}: frame.setAttribute('src', data.url)`,
        `page.js:3 ${missing}: Object.assign {href: data.url}`,
        `page.js:4 ${missing}: window.open(data.url)`,
        `page.js:5 ${missing}: location.assign(data.url)`,
        `page.js:6 ${missing}: window.location = data.url`,
        `page.js:9 ${missing}: player.poster = data.url`,
        `page.js:10 ${missing}: image.srcset = data.url`,
        `page.js:11 ${missing}: submit.formAction = data.url`,
        `page.js:12 ${missing}: link['href'] = data.url`,
        `page.js:13 ${missing}: video.setAttribute('POSTER', data.url)`,
        `page.js:14 ${missing}: Object.assign {ping: data.url}`,
        `page.js:15 ${missing}: form.setAttribute('action', data.url)`,
      ],
    );
    assert.match(problems[0], /checkedHttpsUrl or checkedPlainHttpsUrl/);
  });

  it('Scenario: Given a listed sink rewrapped over lines, then nothing is reported; given it moved to another file or copied there, then the problem names the new file and line, not the listed one; given a second copy in its own file, then every line of it there is named', () => {
    const inventory = [['a.js', 'link.href = checkedHttpsUrl(value)', 'checked']];
    const sink = 'link.href = checkedHttpsUrl(value);';
    const missing = 'sets a URL that URL_SINKS does not list';
    const firstPart = problems => problems.map(problem => problem.split(' (take')[0]);
    assert.deepEqual(urlSinkProblems({ 'a.js': sink, 'b.js': '' }, inventory), []);
    const wrapped = 'link.href = checkedHttpsUrl(\n  value,\n);';
    assert.deepEqual(urlSinkProblems({ 'a.js': wrapped }, inventory), []);
    assert.deepEqual(
      firstPart(urlSinkProblems({ 'a.js': sink, 'b.js': `\n\n${sink}` }, inventory)),
      [`b.js:3 ${missing}: link.href = checkedHttpsUrl(value)`],
    );
    assert.deepEqual(firstPart(urlSinkProblems({ 'a.js': '', 'b.js': sink }, inventory)), [
      `b.js:1 ${missing}: link.href = checkedHttpsUrl(value)`,
      'URL_SINKS lists a.js: link.href = checkedHttpsUrl(value) once more than a.js holds it: ' +
        'remove it',
    ]);
    assert.deepEqual(firstPart(urlSinkProblems({ 'a.js': `${sink}\nx;\n${sink}` }, inventory)), [
      'a.js:1, a.js:3 set link.href = checkedHttpsUrl(value), which URL_SINKS lists 1 time(s) ' +
        'for a.js: one is new',
    ]);
    assert.deepEqual(urlSinkProblems({ 'a.js': '' }, inventory), [
      'URL_SINKS lists a.js: link.href = checkedHttpsUrl(value) once more than a.js holds it: ' +
        'remove it',
    ]);
  });
});
