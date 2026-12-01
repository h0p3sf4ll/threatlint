'use strict';

/**
 * Replaces child_process.execFile with a recorder for the rest of the test file, so no test can run
 * the real aws or semgrep CLI.
 *
 * The ServiceNow modules promisify execFile when they load, and some of them load on first use.
 * The fake therefore stays in place until the file ends, and it must be installed before any
 * web/lib module loads: a module that loaded earlier would already hold the real execFile.
 */
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const path = require('node:path');
const { after } = require('node:test');
const { promisify } = require('node:util');

const LIB = path.join(__dirname, '..', '..', 'lib') + path.sep;

/**
 * Installs `answer(file, args, options)` as the promisified execFile and returns it. Throws when a
 * web/lib module is already loaded, because that module may hold the real execFile.
 */
function installExecFileFake(answer) {
  const early = Object.keys(require.cache).filter(file => file.startsWith(LIB));
  assert.deepEqual(early, [], 'install the execFile fake before any web/lib module loads');
  const fake = () => assert.fail('the callback form of execFile is not used');
  fake[promisify.custom] = answer;
  const real = childProcess.execFile;
  childProcess.execFile = fake;
  after(() => {
    childProcess.execFile = real;
  });
  return answer;
}

module.exports = { installExecFileFake };
