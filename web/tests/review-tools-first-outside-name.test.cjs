'use strict';

/**
 * Feature: the Workbench Bash tool's path checks and a word that leaves the folder on its own text.
 *
 * A word such as src\..\..\outside\x, or a search pattern that starts with a backslash (\bfoo\b),
 * leaves the folder on its own text: no link takes it out. The rows here pin what such words get.
 * They plant names in a scratch folder in the test's own temporary folder, answer every call on a
 * name outside that folder (a drive's own top folders, a share, a namespace path) from a recorder,
 * so nothing is looked up at a drive's root, and start no program.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const RUNS = 'fake-output\n';
const VERDICTS = new Map([
  [RUNS, 'runs'],
  ['Tool error: Command path is outside the repository', 'outside'],
  ['Tool error: Command path escapes through a symlink', 'escapes'],
]);

/**
 * A private copy of tools.cjs whose execFile is a recorder, so no command really runs, and whose
 * git directory lookup answers that the folder has none, so none is built.
 */
function loadToolsWithFakeExecFile() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args });
    process.nextTick(() => callback(null, { stdout: RUNS, stderr: '' }));
  };
  try {
    const loaded = require(modulePath);
    loaded.gitShadowFor = async () => null;
    return { tools: loaded, calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

/** Whether `file` is `folder` or a path in it, compared as the system compares names. */
function within(folder, file) {
  const relative = path.relative(folder, file);
  return (
    relative === '' ||
    (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative))
  );
}

/** The file-system calls the path checks make. */
const LOOKUPS = [
  'existsSync',
  'statSync',
  'accessSync',
  'lstatSync',
  'readlinkSync',
  'realpathSync',
  'readdirSync',
  'openSync',
];
const FOLLOWING = new Set(['existsSync', 'statSync', 'accessSync', 'realpathSync', 'openSync']);

/**
 * Runs action (which may return a promise) with the file-system calls of the checks recorded
 * ({ name, file }, the file resolved) and returns { result, calls }. A call on a name outside `top`
 * (neither in it nor a folder above it), or on a share or namespace path, is never made: `standIn`
 * answers it (a resolved path, in lower case on Windows, mapped to 'folder' or to a link's target
 * as text) or it is answered "missing". A stand-in link is answered inside `top` too: lstat finds a
 * symbolic link and readlink reads its text, and a call that would follow it is answered "missing".
 */
async function recorded(top, action, standIn = new Map()) {
  const originals = Object.fromEntries(LOOKUPS.map(name => [name, fs[name]]));
  const nativeRealpath = fs.realpathSync.native;
  const calls = [];
  const key = file => (process.platform === 'win32' ? file.toLowerCase() : file);
  const recorder =
    (name, original) =>
    (file, ...rest) => {
      const text = String(file);
      const share = /^[\\/]{2}/.test(text);
      const full = share ? text : path.resolve(text);
      calls.push({ name, file: full });
      const answer = standIn.get(key(full));
      const missing = () => {
        if (name === 'existsSync') return false;
        throw Object.assign(new Error(`ENOENT: not made: ${text}`), { code: 'ENOENT' });
      };
      if (answer === 'folder') {
        const no = () => false;
        const stats = { isSymbolicLink: no, isFile: no, isDirectory: () => true, ino: 0, dev: 0 };
        if (name === 'lstatSync' || name === 'statSync') return stats;
        if (name === 'existsSync') return true;
        if (name === 'realpathSync') return full;
        return missing();
      }
      if (answer !== undefined) {
        const no = () => false;
        if (name === 'lstatSync')
          return { isSymbolicLink: () => true, isFile: no, isDirectory: no, ino: 0, dev: 0 };
        if (name === 'readlinkSync') return answer;
        return missing();
      }
      if (share || (!within(top, full) && !within(full, top))) return missing();
      const links = [...standIn].filter(([, target]) => target !== 'folder');
      if (FOLLOWING.has(name) && links.some(([link]) => within(link, key(full)))) return missing();
      return original(file, ...rest);
    };
  for (const name of LOOKUPS) fs[name] = recorder(name, originals[name]);
  fs.realpathSync.native = recorder('realpathSync', nativeRealpath);
  try {
    return { result: await action(), calls };
  } finally {
    Object.assign(fs, originals);
    fs.realpathSync.native = nativeRealpath;
  }
}

/**
 * The verdict Bash gives `command` in `repo` ('runs': the program started once; or the refusal's
 * name), with every call outside `top` answered by the recorder (recorded).
 */
async function verdict(top, repo, command, standIn) {
  const loaded = loadToolsWithFakeExecFile();
  const { result } = await recorded(
    top,
    () => loaded.tools.executeTool('Bash', { command }, repo),
    standIn,
  );
  assert.ok(VERDICTS.has(result), `${command}: ${result}`);
  assert.equal(loaded.calls.length, result === RUNS ? 1 : 0, command);
  return VERDICTS.get(result);
}

/**
 * A scratch folder in the test's own temporary folder, as realpath writes it (top): repo, the folder
 * the tool reviews, with src/a.txt.
 */
function fixture(t) {
  const top = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-first-outside-name-')),
  );
  t.after(() => fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const repo = path.join(top, 'repo');
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'src', 'a.txt'), 'alpha\n');
  return { top, repo };
}

describe('Feature: a search pattern that starts with a backslash is no path', () => {
  it(
    String.raw`Scenario: Given grep '\bfoo\b' src, grep '\d+' src and sort -t '\0' src/a.txt, ` +
      'when Bash runs each with every name outside the scratch folder answered missing, then ' +
      'each runs: on Windows the pattern names nothing that exists on the drive, and elsewhere it ' +
      'is one name in the folder',
    async t => {
      const { top, repo } = fixture(t);
      for (const command of [
        String.raw`grep '\bfoo\b' src`,
        String.raw`grep '\d+' src`,
        String.raw`sort -t '\0' src/a.txt`,
      ])
        assert.equal(await verdict(top, repo, command), 'runs', command);
    },
  );
});
