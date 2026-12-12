'use strict';

/**
 * Feature: the Workbench Bash tool's path checks count nothing beyond the folder.
 *
 * The path checks of one command count every lookup against the command's own budget
 * (PATH_LOOKUP_LIMIT in web/lib/tools.cjs), and a command past the bound is refused with the
 * outside refusal, while a word through a link that leads out of the folder gets the refusal of a
 * link that escapes. Were the count to depend on what lies beyond such a link, padding could be
 * tuned so that one refusal answered where the other would have, and tell whether a name out there
 * exists. The rows plant links in a scratch folder in the test's own temporary folder (junctions on
 * Windows, where a symbolic link needs a privilege), give verifyCommandPaths a budget of their own
 * and read its count, and start no program. Each row runs natively and in the Linux code, which
 * reads process.platform as linux while the checks run and plants symbolic links, so it runs on
 * Windows too where those can be made. Rows with a recorder answer the checks' file-system calls in
 * its place and show that none is made beyond the folder.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tools = require('../lib/tools.cjs');

const WINDOWS = process.platform === 'win32';
const OUTSIDE = 'Command path is outside the repository';
const ESCAPES = 'Command path escapes through a symlink';

/** The readings each row runs in: the system's own, and the Linux code with symbolic links. */
const MODES = [
  { name: 'natively', platform: undefined, symbolic: !WINDOWS },
  { name: 'in the Linux code', platform: 'linux', symbolic: true },
];

/** Runs action with process.platform reading as `platform` (as it is, when none), then restores it. */
function onPlatform(platform, action) {
  if (!platform) return action();
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

/**
 * The verdict the path checks give cat with `words` in repo ('runs', 'outside' or 'escapes'), and
 * the count of the budget they were given.
 */
function judged(repo, words, platform) {
  const budget = tools.pathBudget();
  let verdict = 'runs';
  try {
    onPlatform(platform, () => tools.verifyCommandPaths(repo, 'cat', words, budget));
  } catch (error) {
    if (error.message === OUTSIDE) verdict = 'outside';
    else if (error.message === ESCAPES) verdict = 'escapes';
    else throw error;
  }
  return { verdict, used: budget.used };
}

/** Whether `file` is `folder` or a path in it. */
function within(folder, file) {
  const relative = path.relative(folder, file);
  return (
    relative === '' ||
    (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative))
  );
}

/**
 * Whether a call on `file` reaches `link` on its way, as the system walks the path's text: through
 * it to a name under it, or (`last`) to the link itself with a call that follows links.
 */
function reaches(file, link, last) {
  const text = String(file);
  const anchor = path.isAbsolute(text) ? path.parse(text).root : '';
  let at = anchor ? path.resolve(anchor) : process.cwd();
  const parts = text
    .slice(anchor.length)
    .split(WINDOWS ? /[\\/]/ : '/')
    .filter(part => part !== '' && part !== '.');
  for (const [index, part] of parts.entries()) {
    at = part === '..' ? path.dirname(at) : path.join(at, part);
    if (path.relative(at, link) === '' && (last || index < parts.length - 1)) return true;
  }
  return false;
}

/** The file-system calls the path checks make, and those of them that follow links. */
const LOOKUPS = [
  'existsSync',
  'statSync',
  'accessSync',
  'lstatSync',
  'readlinkSync',
  'realpathSync',
];
const FOLLOWING = new Set(['existsSync', 'statSync', 'accessSync', 'realpathSync']);

/**
 * Runs action with the file-system calls of the path checks recorded, and returns those that
 * reached beyond `repo`: a call on a name outside it (neither in it nor a folder above it), on a
 * share or namespace path, or on its way through one of `links` (links in it that lead out of it),
 * or on one of them with a call that follows links. None of those is made: each is answered
 * "missing". `fake` maps a path to the target of a link that is only text there: lstat finds a
 * symbolic link and readlink reads the target, and nothing is made on the disk.
 */
function beyondCalls(repo, links, action, fake = new Map()) {
  const originals = Object.fromEntries(LOOKUPS.map(name => [name, fs[name]]));
  const nativeRealpath = fs.realpathSync.native;
  const calls = [];
  const recorder =
    (name, original) =>
    (file, ...rest) => {
      const full = path.resolve(String(file));
      if (
        /^[\\/]{2}/.test(String(file)) ||
        (!within(repo, full) && !within(full, repo)) ||
        links.some(link => reaches(file, link, FOLLOWING.has(name)))
      ) {
        calls.push(`${name} ${file}`);
        if (name === 'existsSync') return false;
        throw Object.assign(new Error(`ENOENT: not made: ${file}`), { code: 'ENOENT' });
      }
      if (fake.has(full) && name === 'lstatSync') {
        const no = () => false;
        return { isSymbolicLink: () => true, isFile: no, isDirectory: no, ino: 0n, dev: 0n };
      }
      if (fake.has(full) && name === 'readlinkSync') return fake.get(full);
      return original(file, ...rest);
    };
  for (const name of LOOKUPS) fs[name] = recorder(name, originals[name]);
  fs.realpathSync.native = recorder('realpathSync', nativeRealpath);
  try {
    action();
  } finally {
    Object.assign(fs, originals);
    fs.realpathSync.native = nativeRealpath;
  }
  return calls;
}

/**
 * A scratch folder in the test's own temporary folder, as realpath writes it: repo, the folder the
 * tool reviews, with src/a.txt, and beside it outside and elsewhere, two folders out of it. repo/L
 * leads to outside. In a mode with symbolic links each link names its target from the link's own
 * folder, as on Linux and macOS; otherwise each is a junction (Windows). The row is skipped where
 * a symbolic link cannot be made.
 */
function fixture(t, mode) {
  const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-budget-beyond-')));
  t.after(() => fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const made = {
    repo: path.join(top, 'repo'),
    outside: path.join(top, 'outside'),
    elsewhere: path.join(top, 'elsewhere'),
  };
  fs.mkdirSync(path.join(made.repo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(made.repo, 'src', 'a.txt'), 'a\n');
  fs.mkdirSync(made.outside);
  fs.mkdirSync(made.elsewhere);
  made.link = (target, at) =>
    mode.symbolic
      ? fs.symlinkSync(path.relative(path.dirname(at), target), at, 'dir')
      : fs.symlinkSync(target, at, 'junction');
  try {
    made.link(made.outside, path.join(made.repo, 'L'));
  } catch (error) {
    if (!(mode.symbolic && WINDOWS && error.code === 'EPERM')) throw error;
    t.skip('symbolic links cannot be made here without the privilege to make them');
    return null;
  }
  return made;
}

/**
 * Names outside, each as long as the others so that their own text counts alike: mis is missing,
 * fil a file, dir a folder and lnk a link to the folder elsewhere.
 */
function plantKinds(made) {
  fs.writeFileSync(path.join(made.outside, 'fil'), 'x\n');
  fs.mkdirSync(path.join(made.outside, 'dir'));
  made.link(made.elsewhere, path.join(made.outside, 'lnk'));
  return ['mis', 'fil', 'dir', 'lnk'];
}

describe('Feature: the Bash tool path checks count nothing beyond the folder', () => {
  for (const mode of MODES) {
    it(
      'Scenario: Given a link in the folder to a folder outside and names beyond it that are ' +
        'missing, a file, a folder and a link elsewhere outside, when Bash checks cat through the ' +
        `link to each ${mode.name} then each is refused with the refusal of a link that escapes`,
      async t => {
        const made = fixture(t, mode);
        if (!made) return;
        for (const name of plantKinds(made)) {
          const word = `L/${name}/zz`;
          assert.equal(judged(made.repo, [word], mode.platform).verdict, 'escapes', word);
        }
      },
    );

    it(
      "Scenario: Given ../<the folder's own name>/src/a.txt and a link in the folder whose target " +
        "climbs to the folder's own name and down to src, when Bash checks cat through each " +
        `${mode.name} then it runs, as the walks pass the folder's own folders`,
      async t => {
        const made = fixture(t, mode);
        if (!made) return;
        const own = path.basename(made.repo);
        const words = [`../${own}/src/a.txt`];
        // A junction names its target's full path, so none climbs.
        if (mode.symbolic) {
          fs.symlinkSync(path.join('..', own, 'src'), path.join(made.repo, 'home'), 'dir');
          words.push('home/a.txt', 'home');
        }
        for (const word of words)
          assert.equal(judged(made.repo, [word], mode.platform).verdict, 'runs', word);
      },
    );

    it(
      'Scenario: Given a link in the folder into a loop of links outside it, when Bash checks a ' +
        `word through it ${mode.name} then it is refused as before: with the outside refusal ` +
        'on Linux and macOS, past their limit of links, and on Windows with the refusal of a link ' +
        'that escapes, past its 32',
      async t => {
        const made = fixture(t, mode);
        if (!made) return;
        const loop = path.join(made.outside, 'loop');
        if (mode.symbolic) fs.symlinkSync('loop', loop, 'dir');
        else fs.symlinkSync(loop, loop, 'junction');
        made.link(loop, path.join(made.repo, 'L2'));
        const expected = (mode.platform ?? process.platform) === 'win32' ? 'escapes' : 'outside';
        for (const word of ['L2/x', 'L2'])
          assert.equal(judged(made.repo, [word], mode.platform).verdict, expected, word);
      },
    );
  }

  it(
    'Scenario: Given a link in the folder whose target is a share in namespace form ' +
      '(\\\\?\\UNC\\host.invalid\\share), as text a recorder reads in place of the file system, ' +
      'when Bash checks cat with the link and with names through it on Windows, then each is ' +
      'refused with the refusal of a link that escapes and no call is made on the share or ' +
      'through the link',
    async t => {
      if (!WINDOWS) return t.skip('a namespace path is read on Windows only');
      const made = fixture(t, MODES[0]);
      if (!made) return;
      const link = path.join(made.repo, 'N');
      const fake = new Map([[link, '\\\\?\\UNC\\host.invalid\\share']]);
      for (const word of ['N', 'N/x', 'N\\x']) {
        let verdict;
        const calls = beyondCalls(
          made.repo,
          [link],
          () => {
            verdict = judged(made.repo, [word]).verdict;
          },
          fake,
        );
        assert.deepEqual(calls, [], word);
        assert.equal(verdict, 'escapes', word);
      }
    },
  );
});
