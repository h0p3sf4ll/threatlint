'use strict';

const { describe, it } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startedArguments } = require('./helpers/windows-command-line.cjs');

/** A private copy of tools.cjs whose execFile records each call and answers at once. */
function loadTools() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args: startedArguments(args, options), options });
    setImmediate(() => callback(null, { stdout: 'match\n', stderr: '' }));
  };
  try {
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

describe('Feature: Grep stops checking file sizes once it has 3,000 files', () => {
  it('Scenario: Given 3,000 eligible files and then a file whose stat fails, when Grep runs, then it searches the 3,000 and returns results instead of a tool error', async t => {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-grep-cutoff-')));
    t.after(() =>
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
    );
    fs.mkdirSync(path.join(root, 'src'));
    for (let index = 0; index < 3000; index++)
      fs.writeFileSync(path.join(root, 'src', `f${String(index).padStart(4, '0')}.txt`), 'x\n');
    fs.writeFileSync(path.join(root, 'src', 'z-vanishing.txt'), 'x\n');
    const vanishing = path.join(root, 'src', 'z-vanishing.txt');
    const error = () =>
      Object.assign(new Error(`ENOENT: no such file or directory, stat '${vanishing}'`), {
        code: 'ENOENT',
      });
    const { statSync } = fs,
      { stat } = fs.promises;
    fs.statSync = (file, ...rest) => {
      if (path.resolve(String(file)) === vanishing) throw error();
      return statSync(file, ...rest);
    };
    fs.promises.stat = async (file, ...rest) => {
      if (path.resolve(String(file)) === vanishing) throw error();
      return stat(file, ...rest);
    };
    t.after(() => {
      fs.statSync = statSync;
      fs.promises.stat = stat;
    });
    const { tools, calls } = loadTools();
    const result = await tools.executeTool('Grep', { pattern: 'x' }, root);
    assert.equal(result, 'match\n'.repeat(30));
    assert.equal(calls.length, 30);
    const searched = calls.flatMap(call => call.args.slice(call.args.indexOf('--') + 1));
    assert.equal(searched.length, 3000);
    assert.equal(searched[0], 'src/f0000.txt');
    assert.equal(searched.at(-1), 'src/f2999.txt');
  });
});
