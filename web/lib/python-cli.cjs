'use strict';

/**
 * The Python launcher every Workbench caller of the Threatlint CLI shares: where the package lives, which
 * interpreter runs it, how one CLI command runs, and how its output is read. Tests and the browser smoke run
 * replace python() on this module; runCli reads it at call time through module.exports.
 * This file must stay directly in web/lib: pythonPath resolves ../../src from here.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { superviseChild } = require('./child-lifecycle.cjs');
const programSearch = require('./program-search.cjs');

const CLI_TIMEOUT_MS = 20 * 60_000;

/** The Python package: bundled in the desktop app's resources, or the repository's src/ in development. */
function pythonPath() {
  const bundled = process.resourcesPath && path.join(process.resourcesPath, 'python');
  if (bundled && fs.existsSync(path.join(bundled, 'threatlint', 'cli.py'))) return bundled;
  return path.resolve(__dirname, '../../src');
}

/**
 * The arguments of a Workbench Python child: -P, then args. A Python started with -c or -m puts
 * its working folder first on its module path, and these children inherit the Workbench's own
 * folder, which may be a repository: a threatlint/ folder or a json.py there would be imported in
 * place of the real one. -P (Python 3.11+; the project requires 3.12) leaves that folder out.
 * PYTHONPATH still applies, so the package is found as before. Every -c or -m child starts so.
 */
function pythonArgs(args) {
  return ['-P', ...args];
}

/**
 * The absolute entries of a PYTHONPATH value. Python makes every entry absolute against the
 * child's working folder, so an empty entry (a leading, doubled or trailing separator) or a
 * relative one such as "." names that folder again, which -P cannot leave out. The rule is the
 * one program-search.cjs applies to the whole process at load, kept in that one place.
 */
function absoluteEntries(value) {
  const kept = programSearch.absolutePythonPath(value);
  return kept ? kept.split(path.delimiter) : [];
}

/** The PYTHONPATH of a Workbench Python child: the package, then the absolute entries of extra. */
function childPythonPath(extra, root = pythonPath()) {
  return [root, ...absoluteEntries(extra)].join(path.delimiter);
}

/**
 * The PYTHONPATH of a Python child that does not import the package (the keyring probe, the PDF
 * converter): the absolute entries of value only, or an empty value, which Python reads as unset.
 */
function absolutePythonPath(value) {
  return absoluteEntries(value).join(path.delimiter);
}

// Saved secrets are sealed (src/threatlint/kernel/secret_box.py), which needs cryptography, and the OS keychain
// needs keyring: prefer an interpreter on PATH that has cryptography, then one that also has keyring (PDF export
// needs only the standard library).
let chosenPython;
function python() {
  if (process.env.THREATLINT_PYTHON) return process.env.THREATLINT_PYTHON;
  if (chosenPython) return chosenPython;
  const { spawnSync } = require('node:child_process');
  const names = process.platform === 'win32' ? ['python', 'py'] : ['python3', 'python'];
  // Absolute folders only: an empty or relative PATH entry names the working folder, and on
  // Windows a rooted one without a drive (\tools) names a folder on the drive of the child's
  // working folder, where libuv would start what was found on this process's drive. On Windows
  // one pair of surrounding double quotes is taken off first, as libuv's own search and cmd do
  // ("C:\Program Files\Python312"); what is inside must still be absolute.
  const files = String(process.env.PATH || '')
    .split(path.delimiter)
    .map(dir => (process.platform === 'win32' ? dir.replace(/^"(.*)"$/, '$1') : dir))
    .filter(dir => programSearch.isAbsoluteEntry(dir, process.platform))
    .flatMap(dir =>
      names.map(name => path.join(dir, process.platform === 'win32' ? `${name}.exe` : name)),
    );
  const candidates = files.filter(file => fs.existsSync(file));
  const score = file => {
    const probe = spawnSync(
      file,
      pythonArgs([
        '-c',
        'import importlib.util as u;print(2*bool(u.find_spec("cryptography"))+bool(u.find_spec("keyring")))',
      ]),
      {
        encoding: 'utf8',
        timeout: 10_000,
        windowsHide: true,
        env: { ...process.env, PYTHONPATH: absolutePythonPath(process.env.PYTHONPATH) },
      },
    );
    return Number(probe.stdout?.trim()) || 0;
  };
  // Never a bare name: the spawn would search PATH for it, "." and empty entries included. A
  // Windows app execution alias is a link that fs.existsSync cannot follow; it is started by path.
  chosenPython =
    candidates.map(file => [file, score(file)]).sort((a, b) => b[1] - a[1])[0]?.[0] ||
    files.find(linkEntry);
  if (!chosenPython)
    throw Object.assign(
      new Error(
        'Python was not found in an absolute PATH folder. Set THREATLINT_PYTHON to the interpreter.',
      ),
      { code: 'THREATLINT_PYTHON_NOT_FOUND' },
    );
  return chosenPython;
}

/** A directory entry that exists although stat cannot follow it (a link). */
function linkEntry(file) {
  try {
    return Boolean(fs.lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink());
  } catch {
    return false;
  }
}

function runCli(args, { env = {}, signal, input, spawnImpl = spawn } = {}) {
  if (signal?.aborted)
    return Promise.reject(Object.assign(new Error('Run cancelled'), { name: 'AbortError' }));
  let python;
  try {
    python = module.exports.python();
  } catch (error) {
    // No interpreter was found, so the command never ran (see child-lifecycle.cjs).
    if (error && typeof error === 'object') error.notStarted = true;
    return Promise.reject(error);
  }
  const pythonpath = childPythonPath(process.env.PYTHONPATH);
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawnImpl(
        python,
        pythonArgs(['-c', 'from threatlint.cli import main; main()', ...args]),
        {
          // Unbuffered, so each line the command printed arrives even when it is killed: the Workbench reads them to
          // tell what an `avit resolve` already wrote to ServiceNow (avit-review.cjs writtenToServiceNow).
          env: {
            ...process.env,
            PYTHONPATH: pythonpath,
            PYTHONIOENCODING: 'utf-8',
            PYTHONUNBUFFERED: '1',
            ...env,
          },
          windowsHide: true,
        },
      );
    } catch (error) {
      // spawn refused before creating a process (an invalid argument, E2BIG): the command never ran.
      if (error && typeof error === 'object') error.notStarted = true;
      reject(error);
      return;
    }
    let stdout = '',
      stderr = '';
    const lifecycle = superviseChild(child, {
      signal,
      timeoutMs: CLI_TIMEOUT_MS,
      timeoutMessage: 'The Python workflow exceeded its time limit',
      startMessage: `Python could not start (${python}). Check THREATLINT_PYTHON.`,
      resolve,
      reject,
      onClose: (code, finish) => finish(null, { code, stdout, stderr }),
    });
    // A spawn that failed before creating its pipes (EMFILE) has none: its 'error' event, which superviseChild
    // reports as never started, ends it.
    if (!child.stdout || !child.stderr || !child.stdin) return;
    child.stdout.on('data', chunk => {
      stdout += chunk;
    });
    child.stderr.on('data', chunk => {
      stderr += chunk;
    });
    child.stdin.on?.('error', () =>
      lifecycle.stop(new Error('The Python workflow could not receive its input')),
    );
    // A secret such as a PAT goes to the CLI on stdin, never in argv.
    if (input !== undefined) child.stdin.end(`${input}\n`);
  });
}

const lastLine = text => String(text).trim().split(/\r?\n/).filter(Boolean).pop() || '';

function errorOf(result) {
  const lines = value =>
    String(value || '')
      .split(/\r?\n/)
      .map(line => line.trim())
      .filter(Boolean);
  const stderr = lines(result.stderr);
  // The Python CLI cleans up its temporary checkout in finally, even after a failed resolve.
  // That successful cleanup line must not replace the failure reason in the Workbench.
  const stdout = lines(result.stdout).filter(line => !/^✓ Deleted the local checkout\b/.test(line));
  const all = [...stdout, ...stderr];
  const diagnostic =
    all.filter(line => /^ERROR:\s*|^!\s+/.test(line)).at(-1) ||
    stderr.at(-1) ||
    stdout.filter(line => !/^✓\s+/.test(line)).at(-1) ||
    `Command failed (exit code ${result.code ?? 'unknown'})`;
  return diagnostic.replace(/^(?:ERROR:|!)\s*/, '');
}

/** Required credentials that `threatlint setup --check` reports as missing (ServiceNow, Azure DevOps PAT, Semgrep token). */
async function setupStatus(cli = runCli, env = {}) {
  const result = await cli(['setup', '--check', '--json'], { env });
  try {
    return JSON.parse(lastLine(result.stdout));
  } catch {
    return [];
  }
}

module.exports = {
  pythonPath,
  python,
  runCli,
  lastLine,
  errorOf,
  setupStatus,
  pythonArgs,
  childPythonPath,
  absolutePythonPath,
};
