'use strict';

const { EventEmitter } = require('node:events');
const path = require('node:path');
const { PassThrough } = require('node:stream');

/**
 * A fresh copy of a module (its own cached state), leaving the shared copy in place. A relative
 * specifier is read from web/tests, as a test file writes it ('../lib/python-cli.cjs').
 */
function fresh(specifier) {
  const resolved = require.resolve(
    specifier.startsWith('.') ? path.resolve(__dirname, '..', specifier) : specifier,
  );
  const cached = require.cache[resolved];
  delete require.cache[resolved];
  try {
    return require(resolved);
  } finally {
    if (cached) require.cache[resolved] = cached;
    else delete require.cache[resolved];
  }
}

/** A stand-in spawned child: pid 4242, three pipes, and kill() closes it with code 1. */
function fakeChild() {
  const child = new EventEmitter();
  child.pid = 4242;
  child.stdin = new PassThrough();
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.kill = () => {
    setImmediate(() => child.emit('close', 1));
    return true;
  };
  return child;
}

module.exports = { fakeChild, fresh };
