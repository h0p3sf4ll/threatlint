'use strict';

/**
 * Feature: the HTTP plumbing's error helpers in web/lib/http.cjs.
 *
 * loadOnFirstUse is the first-use loader of the scan-import stages, the ServiceNow facade,
 * semgrep-cloud's Parameter Store forwarder and the report attachment path (other first-use requires
 * do not go through it; sendError is their net). A failed load carries absolute paths and a require
 * stack, so the loader throws the caller's own fixed error.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { loadOnFirstUse, HttpError, sendError, handle } = require('../lib/http.cjs');

const MODULE_LOAD_FAILED =
  'A Workbench module could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';

/** A response that records the status and the exact JSON text sendError writes. */
function recorder() {
  return {
    headersSent: false,
    statusCode: 0,
    text: undefined,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.text = JSON.stringify(body);
      this.headersSent = true;
      return this;
    },
    end() {
      this.headersSent = true;
      return this;
    },
  };
}

/** What sendError answers for `error`, as [status, JSON text]. */
function answerFor(error, fallback) {
  const res = recorder();
  sendError(res, error, fallback);
  return [res.statusCode, res.text];
}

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

describe('Feature: how a thrown error becomes a JSON answer (pinned as it is today)', () => {
  it('Scenario: Given an ordinary Error, when it is sent, then it answers 400 with its own message and no code', () => {
    assert.deepEqual(answerFor(new Error('Unsupported AVIT filter: bad')), [
      400,
      '{"error":"Unsupported AVIT filter: bad"}',
    ]);
  });

  it('Scenario: Given an ordinary Error with a code, when it is sent, then it answers 400 with its message and that code', () => {
    const error = Object.assign(new Error('no such file'), { code: 'ENOENT' });
    assert.deepEqual(answerFor(error), [400, '{"error":"no such file","code":"ENOENT"}']);
  });

  it('Scenario: Given an HttpError, when it is sent, then it answers its status with its message and no code', () => {
    assert.deepEqual(answerFor(new HttpError('Composite not found in this workspace', 404)), [
      404,
      '{"error":"Composite not found in this workspace"}',
    ]);
  });

  it('Scenario: Given a plain object with a status, a message and a code, when it is sent, then it answers that status with both', () => {
    assert.deepEqual(answerFor({ status: 503, message: 'Busy', code: 'BUSY' }), [
      503,
      '{"error":"Busy","code":"BUSY"}',
    ]);
  });

  it('Scenario: Given a status outside 400 to 599 or not an integer, when it is sent, then it answers 400', () => {
    for (const status of [302, 600, 404.5, '404'])
      assert.deepEqual(answerFor({ status, message: 'x' }), [400, '{"error":"x"}']);
  });

  it('Scenario: Given an error with no message, or no error at all, when it is sent, then it answers 400 with the fallback, the default one or the caller’s', () => {
    assert.deepEqual(answerFor(new Error('')), [400, '{"error":"Request could not be processed"}']);
    assert.deepEqual(answerFor(undefined, 'Report not saved'), [
      400,
      '{"error":"Report not saved"}',
    ]);
  });

  it('Scenario: Given a module-load error that carries a status, when it is sent, then it answers that status with its message and code', () => {
    const error = Object.assign(new Error("Cannot find module './x.cjs'"), {
      code: 'MODULE_NOT_FOUND',
      status: 404,
    });
    assert.deepEqual(answerFor(error), [
      404,
      '{"error":"Cannot find module \'./x.cjs\'","code":"MODULE_NOT_FOUND"}',
    ]);
  });

  it('Scenario: Given a handler that throws an HttpError, when it runs through handle(), then the answer is the same as sendError gives', async () => {
    const res = recorder();
    await handle(() => {
      throw new HttpError('Only same-origin loopback requests are accepted', 403);
    })({}, res);
    assert.deepEqual(
      [res.statusCode, res.text],
      [403, '{"error":"Only same-origin loopback requests are accepted"}'],
    );
  });
});

describe('Feature: a module that failed to load answers a fixed 500 that names no path', () => {
  const failedLoad = code =>
    Object.assign(
      new Error(
        "Cannot find module 'C:\\Threatlint\\web\\lib\\semgrep-engine.cjs'\nRequire stack:\n- /opt/threatlint/web/lib/routes/workspace.cjs\n- /opt/threatlint/web/node_modules/express/lib/router/index.js",
      ),
      { code },
    );

  for (const code of ['MODULE_NOT_FOUND', 'ERR_MODULE_NOT_FOUND'])
    it(`Scenario: Given a ${code} error with no status (a function-level require that failed), when it is sent, then it answers 500 with the fixed sentence, no code and nothing of the original message`, () => {
      const [status, text] = answerFor(failedLoad(code), 'Report not saved');
      assert.equal(status, 500);
      assert.equal(text, JSON.stringify({ error: MODULE_LOAD_FAILED }));
      assert.doesNotMatch(text, /Require stack|[A-Za-z]:[\\/]|\/web\/lib\/|node_modules/);
    });

  it('Scenario: Given a handler whose function-level require fails, when it runs through handle(), then it answers the same fixed 500', async () => {
    const res = recorder();
    await handle(async () => {
      throw failedLoad('MODULE_NOT_FOUND');
    })({}, res);
    assert.deepEqual(
      [res.statusCode, res.text],
      [500, JSON.stringify({ error: MODULE_LOAD_FAILED })],
    );
  });
});
