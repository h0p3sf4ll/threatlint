'use strict';

/**
 * Feature: replacing the Python launcher's interpreter reaches every caller that reads it at call time.
 *
 * Tests and the browser smoke run replace python() on the launcher module. These pins prove each
 * caller still reads it when it runs, not when it loads, so a stub is never bypassed and no real
 * interpreter starts. (runCli and the Sidekick routes are pinned in
 * servicenow-trackers-avit-invariants.test.cjs.)
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');

const launcher = require('../lib/python-cli.cjs');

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

describe('Feature: avit-batch re-exports the launcher it no longer owns', () => {
  it('Scenario: Given avit-batch and python-cli are loaded, when their exports are compared, then the launcher functions are the same objects', () => {
    const avitBatch = require('../lib/avit-batch.cjs');
    const pythonCli = require('../lib/python-cli.cjs');
    for (const name of ['python', 'pythonPath', 'runCli', 'setupStatus', 'errorOf'])
      assert.equal(avitBatch[name], pythonCli[name], name);
    assert.deepEqual(Object.keys(pythonCli), [
      'pythonPath',
      'python',
      'runCli',
      'lastLine',
      'errorOf',
      'setupStatus',
      'pythonArgs',
      'childPythonPath',
      'absolutePythonPath',
    ]);
  });
});

describe('Feature: the interpreter stub reaches each call-time reader', () => {
  it('Scenario: Given python() is replaced, when the report writer exports a PDF with its default converter, then the replacement is asked for the interpreter', async t => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-seam-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    // A made-up interpreter in this test's own folder: the real execFile fails to start it, which
    // is the failure under test. The child-process guard allows that one path and nothing else.
    const missing = path.join(directory, 'missing-python');
    require('./helpers/no-child-process.cjs').permit([missing]);
    let asked = 0;
    t.mock.method(launcher, 'python', () => {
      asked++;
      return missing;
    });
    const { createStore } = require('../lib/store.cjs');
    const { createReportWriter } = require('../lib/report-writer.cjs');
    const store = createStore(directory);
    const sessionId = store.create(directory);
    const saved = await createReportWriter(store).save(
      'appsec-fp-reviewer',
      '# Finding Review\n\nSynthetic.\n',
      sessionId,
    );
    assert.equal(asked, 1);
    assert.equal(saved.pdfPath, null);
  });

  it('Scenario: Given python() is replaced, when the fleet collector starts with no command, then the replacement is the executable', async t => {
    t.mock.method(launcher, 'python', () => 'stub-python');
    const { spawnCli } = require('../lib/two-shell-fleet.cjs');
    let spawned;
    const result = spawnCli(['detect-xshell', 'fleet'], {
      env: {},
      spawnImpl: (executable, args) => {
        spawned = { executable, args };
        const child = fakeChild();
        setImmediate(() => child.emit('close', 0));
        return child;
      },
    });
    await result;
    assert.equal(spawned.executable, 'stub-python');
    assert.deepEqual(spawned.args.slice(0, 3), [
      '-P',
      '-c',
      'from threatlint.cli import main; main()',
    ]);
  });

  it('Scenario: Given python() is replaced and no interpreter is configured, when AWS sign-in starts, then the replacement is the executable', async t => {
    t.mock.method(launcher, 'python', () => 'stub-python');
    const { createAwsParameters, FIELDS } = require('../lib/aws-parameters.cjs');
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-seam-aws-'));
    let spawned;
    const manager = createAwsParameters({
      directory,
      env: {},
      cli: async () => ({ code: 0, stdout: '{}' }),
      spawnImpl: (executable, args) => {
        spawned = { executable, args };
        return fakeChild();
      },
      readParameters: async () => ({}),
    });
    t.after(() => {
      manager.close();
      fs.rmSync(directory, { recursive: true, force: true });
    });
    manager.save({
      profile: 'fixture',
      region: 'us-east-2',
      autoLoad: false,
      parameters: {
        ...Object.fromEntries(FIELDS.map(field => [field.key, ''])),
        OPENAI_API_KEY: '/fixture/key',
      },
    });
    manager.login();
    assert.equal(spawned.executable, 'stub-python');
    assert.deepEqual(spawned.args.slice(0, 4), [
      '-P',
      '-u',
      '-c',
      'from threatlint.cli import main; main()',
    ]);
  });
});
