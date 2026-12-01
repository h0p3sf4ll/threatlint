'use strict';

/**
 * Feature: the HTTP plumbing's error helpers in web/lib/http.cjs.
 *
 * loadOnFirstUse is the loader every first-use module load in the Workbench goes through. A failed
 * load carries absolute paths and a require stack, so the loader throws the caller's own fixed error.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { loadOnFirstUse, HttpError } = require('../lib/http.cjs');

const UNAVAILABLE = 'Fixture support could not be loaded.';
const MODULE_ERROR = () =>
  Object.assign(
    new Error("Cannot find module '/opt/threatlint/web/lib/x.cjs'\nRequire stack:\n- /opt/a.cjs"),
    { code: 'MODULE_NOT_FOUND' },
  );

describe('Feature: a module loaded on first use', () => {
  it('Scenario: Given a loader that has not been called, when it is built, then nothing is loaded yet', () => {
    let attempts = 0;
    loadOnFirstUse(
      () => attempts++,
      () => new HttpError(UNAVAILABLE, 500),
    );
    assert.equal(attempts, 0);
  });

  it('Scenario: Given a load that succeeds, when the loader is called twice, then it loads once and returns the same exports', () => {
    let attempts = 0;
    const exports = { ready: true };
    const load = loadOnFirstUse(
      () => {
        attempts++;
        return exports;
      },
      () => new HttpError(UNAVAILABLE, 500),
    );
    assert.equal(load(), exports);
    assert.equal(load(), exports);
    assert.equal(attempts, 1);
  });

  it('Scenario: Given a load that fails with a path and a require stack, when the loader is called twice, then each call throws the error the caller builds and tries the load again', () => {
    class FixtureError extends HttpError {}
    let attempts = 0;
    const load = loadOnFirstUse(
      () => {
        attempts++;
        throw MODULE_ERROR();
      },
      () => new FixtureError(UNAVAILABLE, 500),
    );
    for (let index = 0; index < 2; index++)
      assert.throws(load, error => {
        assert.ok(error instanceof FixtureError);
        assert.equal(error.status, 500);
        assert.equal(error.message, UNAVAILABLE);
        assert.equal(error.code, undefined);
        return true;
      });
    assert.equal(attempts, 2);
  });

  it('Scenario: Given a load that fails once, when the file is back and the loader is called again, then it returns the exports and keeps them', () => {
    let attempts = 0;
    const exports = { ready: true };
    const load = loadOnFirstUse(
      () => {
        attempts++;
        if (attempts === 1) throw MODULE_ERROR();
        return exports;
      },
      () => new HttpError(UNAVAILABLE, 500),
    );
    assert.throws(load, { message: UNAVAILABLE });
    assert.equal(load(), exports);
    assert.equal(load(), exports);
    assert.equal(attempts, 2);
  });
});
