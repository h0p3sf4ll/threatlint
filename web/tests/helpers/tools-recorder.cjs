'use strict';

const childProcess = require('node:child_process');
const { startedArguments } = require('./windows-command-line.cjs');

/**
 * A private copy of tools.cjs whose execFile records each start and answers at once, so no program
 * starts. tools.cjs binds execFile when it loads, so the fake is in place for that require only.
 *
 * Each call is recorded as { file, args, raw, options }: args are the words the program starts
 * with (startedArguments), or the list as passed when `raw` is set; raw is always the list as
 * passed. answer(file, args, options) gives the callback's arguments, by default
 * [null, { stdout, stderr: '' }], delivered through `schedule`.
 */
function loadRecordedTools({
  stdout = 'ok\n',
  answer = () => [null, { stdout, stderr: '' }],
  raw = false,
  schedule = process.nextTick,
} = {}) {
  const modulePath = require.resolve('../../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args: raw ? args : startedArguments(args, options), raw: args, options });
    schedule(() => callback(...answer(file, args, options)));
  };
  try {
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

module.exports = { loadRecordedTools };
