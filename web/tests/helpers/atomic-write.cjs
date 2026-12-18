'use strict';

/**
 * Helpers for the atomic writer pins: a writer's temporary file is "<target file>.<random UUID>.tmp".
 * Shared by atomic-file and the atomic-writers-* tests.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');

const TEMPORARY_SUFFIX = /^\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/;

/** Runs action with process.platform reading as `platform`, then restores it. */
function onPlatformSync(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

/** Runs action with process.platform reading as `platform` until it settles, then restores it. */
async function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return await action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

/**
 * Replaces chmodSync with `fake` while action runs and returns the calls aimed at target or at a
 * file whose name starts with it (its temporary siblings).
 */
async function withChmod(t, target, fake, action) {
  const chmod = t.mock.method(fs, 'chmodSync', fake);
  try {
    await action();
  } finally {
    chmod.mock.restore();
  }
  return chmod.mock.calls
    .map(call => call.arguments)
    .filter(([file]) => String(file).startsWith(target));
}

/** Exactly one chmod 0600, aimed at a UUID temporary sibling of target and never at target. */
function assertTemporaryChmod(calls, target, label) {
  assert.equal(calls.length, 1, label);
  const [[file, mode]] = calls;
  assert.match(String(file).slice(target.length), TEMPORARY_SUFFIX, label);
  assert.equal(mode, 0o600, label);
}

module.exports = {
  TEMPORARY_SUFFIX,
  onPlatformSync,
  onPlatform,
  withChmod,
  assertTemporaryChmod,
};
