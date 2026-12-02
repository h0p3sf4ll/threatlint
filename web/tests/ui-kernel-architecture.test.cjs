'use strict';

// Static rules over the classic scripts in web/public, parsed with acorn the way index.html loads
// them. Markup sinks: only the files in MARKUP may write innerHTML, outerHTML or
// insertAdjacentHTML, or name DOMPurify or marked, and each entry says why. Transport: every
// request resolves the profile's transport when it is made, and nothing captures the profile at
// load except the sites CAPTURES lists by name. Kernel: ui-kernel.js assigns one frozen
// window.ThreatlintKernel without fetch, and every script that uses it binds it first, once, by
// that name, and loads after it. URL sinks: every place a script sets href or src, sets one with
// setAttribute or Object.assign, opens a window or moves location is listed in URL_SINKS with
// why its URL is safe, counted over all scripts together, so moving code between files changes
// nothing. A step that moves a sink or a request edits the table in the same commit.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const acorn = require('acorn');

const PUBLIC = path.join(__dirname, '..', 'public');

/** The files allowed to hold a markup sink or the Markdown libraries, and why. */
const MARKUP = {
  'ui-kernel.js': 'renderMarkdown, behind renderReportMarkdown and renderChatMarkdown',
};

const KERNEL = 'ui-kernel.js';
/** Scripts that must never read the kernel: login.html loads them, and it has no kernel. */
const NO_KERNEL = ['auth0-client.js', 'login.js', 'web-profile.js'];

/** Identity scripts: they are the transport, or run before sign-in, so they call fetch itself. */
const IDENTITY = {
  'auth0-client.js': 'the Auth0 sign-in helper, loaded by login.html before any profile exists',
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

const SINKS = new Set(['innerHTML', 'outerHTML', 'insertAdjacentHTML']);
const LIBRARIES = new Set(['DOMPurify', 'marked']);

function parse(source) {
  return acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script', locations: true });
}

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

const memberName = node =>
  node.type === 'MemberExpression' && !node.computed ? node.property.name : null;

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
    if (name && (SINKS.has(name) || LIBRARIES.has(name))) markup.push(`${line} ${name}`);
    if (isReference(node, parent) && LIBRARIES.has(node.name)) markup.push(`${line} ${node.name}`);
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
    assert.ok(requesting.length >= 17, `requesting scripts: ${requesting}`);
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
 * its page as a first parameter named env (app.js's createWorkbench, the workbench-*.js modules)
 * reads it instead as const { ... } = env.window.ThreatlintKernel, the first statement of that
 * factory. Returns { problems, reads } (reads: whether the script uses the kernel).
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
    const factory =
      isEnvWindow(member.object) &&
      ['ArrowFunctionExpression', 'FunctionExpression', 'FunctionDeclaration'].includes(fn?.type) &&
      fn.params[0]?.type === 'Identifier' &&
      fn.params[0].name === 'env';
    if (!bound || !(topLevel || factory)) {
      problems.push(
        `${file}:${member.loc.start.line} must bind the kernel as const { ... } = ` +
          'window.ThreatlintKernel, the first statement of its own top-level function, or as ' +
          'const { ... } = env.window.ThreatlintKernel, the first statement of a factory whose ' +
          'first parameter is env',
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

/** The same-origin scripts a page loads, in order. */
const pageScripts = html => [...html.matchAll(/<script src="\/([^"]+)"/g)].map(match => match[1]);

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
    const factory = (params, body) => iife(`  function create(${params}) {\n${body}\n  }`);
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
});

const URL_PROPERTIES = new Set(['href', 'src']);

const SERVER_PATH = 'a same-origin path the server builds or the page builds from an id';
const BLOB = 'a blob: URL from URL.createObjectURL, for a download';
const SIGN_IN = "the profile's sign-in path: root-relative, its company slug checked by pattern";
/**
 * Every URL sink in web/public, by its source text with the layout folded (see folded), and why
 * its URL is safe. A key appears once per sink: three scripts write `link.href = url`, so it is
 * listed three times. A new link to a value from outside takes its target from the kernel's
 * checkedHttpsUrl or checkedPlainHttpsUrl.
 */
const URL_SINKS = [
  ["location.replace(profile?.loginPath?.() || '/login')", SIGN_IN],
  ['download.href = profile?.url?.(report.mdUrl) || report.mdUrl', SERVER_PATH],
  ['file.href = profile?.url?.(documentUrl) || documentUrl', SERVER_PATH],
  ['$(id).href = profile?.url?.(url) || url', SERVER_PATH],
  ['summary.href = profile?.url?.(summaryUrl) || summaryUrl', SERVER_PATH],
  ['link.href = url', BLOB],
  ['link.href = url', BLOB],
  ['link.href = url', BLOB],
  ['Object.assign {href: checked}', "organisation help links: the kernel's checkedHttpsUrl"],
  ["link.href = '#'", 'a fixed in-page fragment'],
  ["link.href = '#'", 'a fixed in-page fragment'],
  ["script.src = '/vendor/auth0-spa-js.js'", 'a fixed same-origin script'],
  ["$('aws-verification-url').href = verificationUrl", "the kernel's checkedHttpsUrl"],
  [
    'link.href = url.href',
    'fpreview-run.js AVIT record link: https, no credentials, path /nav_to.do, checked there',
  ],
  [
    'link.href = url.href',
    'fpreview-run.js fix pull request link: https, the ADO or GitHub pull path, checked there',
  ],
  ['player.src = `/media/${video.file}`', 'a /media/ file named by the bundled catalogue'],
  ['image.src = `/media/${video.poster}`', 'a /media/ file named by the bundled catalogue'],
  ["$('metrics-export').href = window.ThreatlintProfile?.url?.(url) || url", SERVER_PATH],
  [
    "location.replace(slug ? `/c/${window.ThreatlintAuth.normalizeCompanySlug(slug)}/` : '/')",
    'login.js: a company path from a normalized slug, or /',
  ],
  ["location.replace('/')", 'a fixed same-origin path'],
  ["location.assign('/login?workspace=personal')", 'a fixed same-origin path'],
  ["location.replace(profile.loginPath?.() || '/login')", SIGN_IN],
  ["location.replace('/login')", 'a fixed same-origin path'],
  ['a.href = href', "management.js ticket links: the kernel's checkedHttpsUrl"],
  ['link.href = href', "sources-page.js repository links: the kernel's checkedPlainHttpsUrl"],
  ['link.href = window.ThreatlintProfile?.url?.(url) || url', SERVER_PATH],
  ['link.href = window.ThreatlintProfile?.url?.(url) || url', SERVER_PATH],
  ['file.href = window.ThreatlintProfile?.url?.(documentUrl) || documentUrl', SERVER_PATH],
  ['window.location.href = window.ThreatlintProfile?.url?.(url) || url', SERVER_PATH],
  ['window.location.href = window.ThreatlintProfile?.url?.(url) || url', SERVER_PATH],
  ['a.href = URL.createObjectURL(new Blob([content], {type}))', BLOB],
  ['link.href = `#settings-tracker-${id}`', 'an in-page fragment'],
  ['location.replace(loginPath())', SIGN_IN],
  [
    "location.replace(`${canonical}${location.hash || ''}`)",
    'web-profile.js: /c/<slug>/ only for a slug of the company pattern, otherwise /',
  ],
  ['metricsExport.href = profile.url(metricsExport.href)', 'the static export link, scoped'],
  ['location.replace(`${loginPath()}?notice=provider-logout`)', SIGN_IN],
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
      if (URL_PROPERTIES.has(memberName(node.left)) || isLocation(node.left)) add(node, text(node));
    }
    if (node.type !== 'CallExpression') return;
    const callee = node.callee;
    const method = memberName(callee);
    const first = node.arguments[0];
    if (method === 'setAttribute' && first?.type === 'Literal' && URL_PROPERTIES.has(first.value)) {
      add(node, text(node));
    }
    if ((method === 'assign' || method === 'replace') && isLocation(callee.object)) {
      add(node, text(node));
    }
    const named = (item, name) => item?.type === 'Identifier' && item.name === name;
    if (named(callee, 'open') || (method === 'open' && named(callee.object, 'window'))) {
      add(node, text(node));
    }
    if (method === 'assign' && named(callee.object, 'Object')) {
      for (const argument of node.arguments.slice(1)) {
        if (argument.type !== 'ObjectExpression') continue;
        for (const property of argument.properties) {
          const key = property.key?.name ?? property.key?.value;
          if (URL_PROPERTIES.has(key)) add(property, `Object.assign {${text(property)}}`);
        }
      }
    }
  });
  return sinks;
}

/** The problems of a set of scripts ({ file: source }) against an inventory of [key, why]. */
function urlSinkProblems(sources, inventory = URL_SINKS) {
  const left = new Map();
  for (const [key] of inventory) left.set(key, (left.get(key) || 0) + 1);
  const problems = [];
  for (const [file, source] of Object.entries(sources)) {
    for (const sink of urlSinks(source)) {
      if (left.get(sink.key) > 0) {
        left.set(sink.key, left.get(sink.key) - 1);
        continue;
      }
      problems.push(
        `${file}:${sink.line} sets a URL that URL_SINKS does not list: ${sink.key} (take the ` +
          "target from the kernel's checkedHttpsUrl or checkedPlainHttpsUrl, or list it with why)",
      );
    }
  }
  for (const [key, count] of left) {
    for (let index = 0; index < count; index++) {
      problems.push(`URL_SINKS lists ${key} once more than any script holds it: remove it`);
    }
  }
  return problems;
}

describe('Feature: every URL a script sets is listed with why it is safe', () => {
  it('Scenario: Given every script in web/public, when its URL sinks are collected, then together they are exactly URL_SINKS, each entry with a reason', () => {
    const sources = Object.fromEntries(scripts().map(file => [file, read(file)]));
    assert.deepEqual(urlSinkProblems(sources), []);
    for (const [key, why] of URL_SINKS) assert.ok(why, `${key} says why`);
  });

  it('Scenario: Given a synthetic script that sets href from data, src through setAttribute, href through Object.assign, opens a window or moves location, when checked against an empty inventory, then each is reported with its line', () => {
    const source = [
      'link.href = data.url;',
      "frame.setAttribute('src', data.url);",
      "Object.assign(document.createElement('a'), { href: data.url, title: 'x' });",
      'window.open(data.url);',
      'location.assign(data.url);',
      'window.location = data.url;',
      "link.title = 'href';",
      "node.setAttribute('title', data.url);",
    ].join('\n');
    const problems = urlSinkProblems({ 'page.js': source }, []);
    assert.deepEqual(
      problems.map(problem => problem.split(' (take')[0]),
      [
        'page.js:1 sets a URL that URL_SINKS does not list: link.href = data.url',
        "page.js:2 sets a URL that URL_SINKS does not list: frame.setAttribute('src', data.url)",
        'page.js:3 sets a URL that URL_SINKS does not list: Object.assign {href: data.url}',
        'page.js:4 sets a URL that URL_SINKS does not list: window.open(data.url)',
        'page.js:5 sets a URL that URL_SINKS does not list: location.assign(data.url)',
        'page.js:6 sets a URL that URL_SINKS does not list: window.location = data.url',
      ],
    );
    assert.match(problems[0], /checkedHttpsUrl or checkedPlainHttpsUrl/);
  });

  it('Scenario: Given a listed sink moved verbatim to another script, or rewrapped over lines, when checked, then nothing is reported; given a second copy of it, then the extra one is', () => {
    const inventory = [['link.href = checkedHttpsUrl(value)', 'checked']];
    const sink = 'link.href = checkedHttpsUrl(value);';
    assert.deepEqual(urlSinkProblems({ 'a.js': sink, 'b.js': '' }, inventory), []);
    assert.deepEqual(urlSinkProblems({ 'a.js': '', 'b.js': sink }, inventory), []);
    const wrapped = 'link.href = checkedHttpsUrl(\n  value,\n);';
    assert.deepEqual(urlSinkProblems({ 'a.js': wrapped }, inventory), []);
    assert.equal(urlSinkProblems({ 'a.js': sink, 'b.js': sink }, inventory).length, 1);
    assert.deepEqual(urlSinkProblems({ 'a.js': '' }, inventory), [
      'URL_SINKS lists link.href = checkedHttpsUrl(value) once more than any script holds it: ' +
        'remove it',
    ]);
  });
});
