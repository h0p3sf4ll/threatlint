'use strict';

// Static rules over the classic scripts in web/public, parsed with acorn the way index.html loads
// them. Markup sinks: only the files in MARKUP may write innerHTML, outerHTML or
// insertAdjacentHTML, or name DOMPurify or marked, and each entry says why. Transport: every
// request resolves the profile's transport when it is made, and nothing captures the profile at
// load except the sites CAPTURES lists by name. A step that moves a sink or a request edits the
// table in the same commit.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const acorn = require('acorn');

const PUBLIC = path.join(__dirname, '..', 'public');

/** The files allowed to hold a markup sink or the Markdown libraries, and why. */
const MARKUP = {
  'app.js': 'safeMarkdown renders report Markdown through DOMPurify (keeps # links)',
  'chat.js': 'markdown renders model answers through DOMPurify (https links only)',
};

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
