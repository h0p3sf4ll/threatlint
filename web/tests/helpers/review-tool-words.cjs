'use strict';

/**
 * Shared by the suites that judge words of the Workbench's Bash tool against links planted in a
 * scratch folder (review-tools-msys-names, review-tools-dotted-targets, review-tools-device-names):
 * a private copy of tools.cjs that starts no program, the scratch folder, the verdict of a command
 * or of a program's words, and a recorder of the file-system calls the checks make.
 */

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const WINDOWS = process.platform === 'win32';
const RUNS = 'fake-output\n';
const VERDICTS = new Map([
  [RUNS, 'runs'],
  ['Tool error: Command path is outside the repository', 'outside'],
  ['Tool error: Command path escapes through a symlink', 'escapes'],
  ['Error: command not permitted; use one read-only command without shell operators', 'refused'],
]);

/**
 * A private copy of tools.cjs whose execFile is a recorder, so no command really runs, and whose
 * git directory lookup answers that the folder has none, so none is built.
 */
function loadToolsWithFakeExecFile() {
  const modulePath = require.resolve('../../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args });
    process.nextTick(() => callback(null, { stdout: RUNS, stderr: '' }));
  };
  try {
    const tools = require(modulePath);
    tools.gitShadowFor = async () => null;
    return { tools, calls };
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

/**
 * A scratch folder in the test's own temporary folder, as realpath writes it (top), removed after
 * the test: repo, the folder the tool reviews, with src/a.txt and marker.txt; marker.txt beside
 * repo; and out, a folder beside repo, with marker.txt and one name of each kind a word can reach
 * beyond a link (KINDS: fil a file, dir a folder, lnk a junction; mis is missing).
 */
function scratch(t, name) {
  const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `threatlint-${name}-`)));
  t.after(() => fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const repo = path.join(top, 'repo');
  const out = path.join(top, 'out');
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  fs.mkdirSync(path.join(out, 'dir'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'src', 'a.txt'), 'alpha\n');
  for (const folder of [top, repo, out]) fs.writeFileSync(path.join(folder, 'marker.txt'), 'm\n');
  fs.writeFileSync(path.join(out, 'fil'), 'x\n');
  fs.symlinkSync(path.join(out, 'dir'), path.join(out, 'lnk'), 'junction');
  return { top, repo, out };
}

/** The names X a word reaches beyond a link out of the folder: missing, a file, a folder, a link. */
const KINDS = ['mis', 'fil', 'dir', 'lnk'];

/**
 * Plants the link `at` (its folders made first) to `target`, a junction or a symbolic link ('file'
 * or 'dir') whose target is kept as written, and answers whether it was made: a symbolic link needs
 * a privilege on Windows, a junction none.
 */
function plant(target, at, type = 'junction') {
  fs.mkdirSync(path.dirname(at), { recursive: true });
  try {
    fs.symlinkSync(target, at, type);
    return true;
  } catch (error) {
    if (error.code === 'EPERM') return false;
    throw error;
  }
}

/** The verdict Bash gives `command` in `repo`: 'runs' (the program started once) or a refusal's name. */
async function verdict(repo, command) {
  const { tools, calls } = loadToolsWithFakeExecFile();
  const result = await tools.executeTool('Bash', { command }, repo);
  assert.ok(VERDICTS.has(result), `${command}: ${result}`);
  assert.equal(calls.length, result === RUNS ? 1 : 0, command);
  return VERDICTS.get(result);
}

/** The verdict the path checks give `program` with `words` in `repo`, and their budget's count. */
function judged(repo, words, program = 'cat') {
  const { tools } = loadToolsWithFakeExecFile();
  const budget = tools.pathBudget();
  try {
    tools.verifyCommandPaths(repo, program, words, budget);
  } catch (error) {
    const seen = VERDICTS.get(`Tool error: ${error.message}`);
    if (!seen) throw error;
    return { verdict: seen, used: budget.used };
  }
  return { verdict: 'runs', used: budget.used };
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

/** The calls of fs.promises with which Glob and Grep list a folder and ask a file's size. */
const INVENTORY_LOOKUPS = ['readdir', 'stat'];

/**
 * Runs action (which may return a promise) with the file-system calls of the checks, and of the
 * inventory of Glob and Grep (INVENTORY_LOOKUPS), recorded ({ name, file }, the file resolved) and
 * returns { result, calls }. A call that `answer(name, file)` answers (anything but undefined: a
 * value to return, or an Error to throw) is never made.
 */
async function recorded(action, answer = () => undefined) {
  const originals = Object.fromEntries(LOOKUPS.map(name => [name, fs[name]]));
  const promised = Object.fromEntries(INVENTORY_LOOKUPS.map(name => [name, fs.promises[name]]));
  const nativeRealpath = fs.realpathSync.native;
  const calls = [];
  const recorder =
    (name, original) =>
    (file, ...rest) => {
      const full = path.resolve(String(file));
      calls.push({ name, file: full });
      const answered = answer(name, full);
      if (answered instanceof Error) throw answered;
      return answered === undefined ? original(file, ...rest) : answered;
    };
  for (const name of LOOKUPS) fs[name] = recorder(name, originals[name]);
  // An async function, so an Error the recorder throws is the call's rejection.
  for (const name of INVENTORY_LOOKUPS)
    fs.promises[name] = async (...given) => recorder(name, promised[name])(...given);
  fs.realpathSync.native = recorder('realpathSync', nativeRealpath);
  try {
    return { result: await action(), calls };
  } finally {
    Object.assign(fs, originals);
    Object.assign(fs.promises, promised);
    fs.realpathSync.native = nativeRealpath;
  }
}

/** The answer of a call on a name that is not there (recorded). */
const missing = name =>
  name === 'existsSync' ? false : Object.assign(new Error('ENOENT: not made'), { code: 'ENOENT' });

module.exports = {
  KINDS,
  RUNS,
  VERDICTS,
  WINDOWS,
  judged,
  loadToolsWithFakeExecFile,
  missing,
  plant,
  recorded,
  scratch,
  verdict,
  within,
};
