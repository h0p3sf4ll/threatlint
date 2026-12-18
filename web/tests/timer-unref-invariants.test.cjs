'use strict';

/**
 * A timer that ends an awaited wait (it resolves, rejects or aborts what a caller awaits) must keep
 * the process alive until it fires or is cleared. Unref'd, it lets the event loop empty while the wait
 * is still pending: Node 22's test runner then cancels the test ("Promise resolution is still pending
 * but the event loop has already resolved"), and a short-lived process exits without the answer.
 * Node 26 hides this, so the developer's own runs pass while CI on Node 22 fails. Background timers
 * (intervals, debounces, retry schedulers) may stay unref'd: nothing awaits them.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const WEB = path.join(__dirname, '..');
/** A setTimeout whose callback settles or aborts something awaited, on the line it starts. */
const SETTLES = /setTimeout\(\s*(?:resolve|reject|\(\)\s*=>\s*(?:resolve|reject|[\w.]*abort)\b)/;
const UNREF = /\.unref\s*(?:\?\.)?\(/;

function sources() {
  const files = ['server.js', 'web-server.cjs'].map(name => path.join(WEB, name));
  const walk = directory => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.c?js$/.test(entry.name)) files.push(full);
    }
  };
  walk(path.join(WEB, 'lib'));
  walk(path.join(WEB, 'desktop'));
  return files.filter(file => fs.existsSync(file));
}

/** The places where such a timer is unref'd on its own line or the two after it. */
function unrefdSettlingTimers(text) {
  const lines = text.split('\n');
  const found = [];
  lines.forEach((line, index) => {
    if (!SETTLES.test(line)) return;
    if (UNREF.test(lines.slice(index, index + 3).join('\n'))) found.push(index + 1);
  });
  return found;
}

describe('Feature: a timer that ends an awaited wait keeps the process alive', () => {
  it('Scenario: Given the Workbench and gateway sources, when every timer that resolves, rejects or aborts is read, then none of them is unref’d', () => {
    const offending = [];
    for (const file of sources())
      for (const line of unrefdSettlingTimers(fs.readFileSync(file, 'utf8')))
        offending.push(`${path.relative(WEB, file)}:${line}`);
    assert.deepEqual(offending, []);
  });

  it('Scenario: Given the shapes this check knows, when each is read, then the unref’d ones are found and the others are not', () => {
    assert.deepEqual(
      unrefdSettlingTimers('timer = setTimeout(resolve, ms);\ntimer.unref?.();'),
      [1],
    );
    assert.deepEqual(
      unrefdSettlingTimers(
        'const timer = setTimeout(() => controller.abort(), timeout);\ntimer.unref();',
      ),
      [1],
    );
    assert.deepEqual(
      unrefdSettlingTimers(
        'x = timers.setTimeout(() => resolve({ late: true }), 5);\nx?.unref?.();',
      ),
      [1],
    );
    // A background timer may be unref'd; a settling one that is not unref'd is fine.
    assert.deepEqual(unrefdSettlingTimers('t = setInterval(sweep, 1000);\nt.unref();'), []);
    assert.deepEqual(unrefdSettlingTimers('t = setTimeout(() => kick(), 10);\nt.unref();'), []);
    assert.deepEqual(unrefdSettlingTimers('t = setTimeout(resolve, ms);\nreturn t;'), []);
  });
});
