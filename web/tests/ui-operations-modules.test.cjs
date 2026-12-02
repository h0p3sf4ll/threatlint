'use strict';

// Specifications for the scripts the Sources and Runtime pages are split into: where index.html
// loads them, and what each one exposes.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { publicSource } = require('./helpers/dom.cjs');
const { OPERATIONS_SCRIPTS } = require('./helpers/operations-scripts.cjs');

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
