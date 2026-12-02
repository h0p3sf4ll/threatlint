'use strict';

// Specifications for the scripts the Sources and Runtime pages are split into: where index.html
// loads them, and what each one exposes.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  createDocument,
  idsFromIndexHtml,
  loadPublicScript,
  publicSource,
  response,
} = require('./helpers/dom.cjs');
const { OPERATIONS_SCRIPTS } = require('./helpers/operations-scripts.cjs');

/** A page with index.html's ids and only `files` loaded; `fetch` answers every request. */
function pageWith(files, fetch = async () => response({})) {
  const document = createDocument({ ids: idsFromIndexHtml() });
  const window = {};
  const context = { document, window, fetch, URL };
  for (const file of files) loadPublicScript(file, context);
  return { document, window, context };
}

/** The same-origin scripts of index.html as [src, attributes], in document order. */
function indexScripts() {
  return [...publicSource('index.html').matchAll(/<script\b([^>]*)><\/script>/g)].map(match => [
    /src="([^"]+)"/.exec(match[1])?.[1],
    match[1],
  ]);
}

describe('Feature: index.html loads the Operations scripts in one group', () => {
  it('Scenario: Given index.html, when its scripts are read, then the Operations scripts appear once each, deferred, in OPERATIONS_SCRIPTS order, right after one another and ending with /operations.js', () => {
    const scripts = indexScripts();
    const order = scripts.map(([src]) => src);
    const first = order.indexOf(`/${OPERATIONS_SCRIPTS[0]}`);
    assert.ok(first >= 0, `/${OPERATIONS_SCRIPTS[0]} is loaded`);
    assert.deepEqual(
      order.slice(first, first + OPERATIONS_SCRIPTS.length),
      OPERATIONS_SCRIPTS.map(name => `/${name}`),
    );
    assert.equal(OPERATIONS_SCRIPTS.at(-1), 'operations.js');
    for (const name of OPERATIONS_SCRIPTS) {
      assert.equal(order.filter(src => src === `/${name}`).length, 1, name);
      assert.match(scripts[order.indexOf(`/${name}`)][1], /\sdefer\b/, name);
    }
  });

  it('Scenario: Given index.html, when its scripts are read, then every Operations script loads after the kernel, poller-pager.js and app.js, and before review-source.js and two-shell.js, which read window.ThreatlintSources', () => {
    const order = indexScripts().map(([src]) => src);
    for (const name of OPERATIONS_SCRIPTS) {
      const at = order.indexOf(`/${name}`);
      for (const before of ['/ui-kernel.js', '/poller-pager.js', '/app.js'])
        assert.ok(order.indexOf(before) < at, `${before} loads before /${name}`);
      for (const after of ['/review-source.js', '/two-shell.js'])
        assert.ok(order.indexOf(after) > at, `${after} loads after /${name}`);
    }
  });
});

describe('Feature: operations-shared.js is the one home of what both pages share', () => {
  it('Scenario: Given operations-shared.js loaded alone, when window.ThreatlintOperationsShared is read, then it is frozen with exactly the shared helpers', () => {
    const { window } = pageWith(['operations-shared.js']);
    const shared = window.ThreatlintOperationsShared;
    assert.equal(Object.isFrozen(shared), true);
    assert.deepEqual(Object.keys(shared), [
      'SOURCE_ERRORS',
      'InputError',
      'status',
      'localError',
      'api',
      'idOf',
      'text',
      'redactText',
    ]);
  });

  it('Scenario: Given redactText, when credential labels, schemes and URLs pass through it, then each is redacted as the evidence scenarios pin', () => {
    const { redactText } = pageWith(['operations-shared.js']).window.ThreatlintOperationsShared;
    assert.deepEqual(
      [
        'Authorization: Bearer synthetic.jwt.value',
        'sent Basic dXNlcjpwYXNz to the target',
        'password=hunter2, next',
        'see https://u:p@h.example/x?q=1#f done',
        'https://[',
        'x'.repeat(40000),
      ].map(value => redactText(value).slice(0, 60)),
      [
        'Authorization: [redacted]',
        'sent Basic [redacted] to the target',
        'password: [redacted], next',
        'see https://h.example/x done',
        '[redacted URL]',
        'x'.repeat(60),
      ],
    );
    assert.equal(redactText('x'.repeat(40000)).length, 32000);
  });

  it('Scenario: Given an InputError for a field, when localError shows it, then the status line holds its message with the error class and the field has focus; any other error shows the fallback', () => {
    const { document, window } = pageWith(['operations-shared.js']);
    const { InputError, localError } = window.ThreatlintOperationsShared;
    localError(new InputError('Fix this.', 'runtime-target'), 'runtime-status', 'Fallback.');
    assert.equal(document.getElementById('runtime-status').textContent, 'Fix this.');
    assert.equal(document.getElementById('runtime-status').classList.contains('error'), true);
    assert.equal(document.activeElement, document.getElementById('runtime-target'));
    localError(new Error('raw detail'), 'runtime-status', 'Fallback.');
    assert.equal(document.getElementById('runtime-status').textContent, 'Fallback.');
  });
});
