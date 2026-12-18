'use strict';

/**
 * Feature: the Workbench Bash tool's path checks and a folder opened by another spelling.
 *
 * The folder a tool call receives may be spelled through a link above it (on macOS the temporary
 * folder is under /var, a link to /private/var; a repository opened through a junction), while
 * every check compares with its realpath. The rows here pin what such a call refuses: a link in the
 * folder whose target only looks like the folder by that spelling, a link out of the folder, and,
 * on Linux and macOS, a link spelled through the folder as received when that spelling holds a
 * '..'. The rows make links in a scratch folder in the test's own temporary folder (junctions on
 * Windows, which need no privilege, and symbolic links where they can be made), answer the targets
 * no link made here can hold from a recorder as text, and start no program.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tools = require('../lib/tools.cjs');

const WINDOWS = process.platform === 'win32';
const RUNS = 'fake-output\n';
const VERDICTS = new Map([
  [RUNS, 'runs'],
  ['Tool error: Command path is outside the repository', 'outside'],
  ['Tool error: Command path escapes through a symlink', 'escapes'],
]);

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

/**
 * The verdict Bash gives `command` when the tool receives the folder as `given`, the checks read as
 * `platform` ('runs': the program started once; or the refusal's name).
 */
async function verdict(given, command, platform) {
  const loaded = loadToolsWithFakeExecFile();
  const reply = await onPlatform(platform, () =>
    loaded.tools.executeTool('Bash', { command }, given),
  );
  assert.ok(VERDICTS.has(reply), `${command}: ${reply}`);
  assert.equal(loaded.calls.length, reply === RUNS ? 1 : 0, command);
  return VERDICTS.get(reply);
}

/**
 * The verdict the path checks give cat with `words` when the tool receives the folder as `given`,
 * and the count of a budget that holds the root's spellings as a tool call takes them (where the
 * tools take them).
 */
function judged(given, words, platform) {
  return onPlatform(platform, () => {
    const root = fs.realpathSync(given);
    const budget = tools.pathBudget(tools.rootSpellings?.(given, root));
    let seen = 'runs';
    try {
      tools.verifyCommandPaths(root, 'cat', words, budget);
    } catch (error) {
      seen = VERDICTS.get(`Tool error: ${error.message}`);
      if (!seen) throw error;
    }
    return { verdict: seen, used: budget.used };
  });
}

/** The file-system calls the checks make, and those of them that follow links. */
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
 * Runs action (which may return a promise) with the links in `fake` (a full path mapped to its
 * target as text) answered by a recorder: lstat finds a symbolic link there and readlink reads the
 * text, and a call that would follow such a link, or one on a share or namespace path, is answered
 * "missing" and never made. Nothing is made on the disk. Returns what action returns.
 */
async function withTextLinks(fake, action) {
  const originals = Object.fromEntries(LOOKUPS.map(name => [name, fs[name]]));
  const nativeRealpath = fs.realpathSync.native;
  const key = file => path.resolve(String(file));
  const through = file =>
    [...fake.keys()].some(link => key(file) === link || key(file).startsWith(link + path.sep));
  const recorder =
    (name, original) =>
    (file, ...rest) => {
      const text = String(file);
      if (name === 'lstatSync' && fake.has(key(file))) {
        const no = () => false;
        return { isSymbolicLink: () => true, isFile: no, isDirectory: no, ino: 0n, dev: 0n };
      }
      if (name === 'readlinkSync' && fake.has(key(file))) return fake.get(key(file));
      if (/^[\\/]{2}/.test(text) || through(file) || (FOLLOWING.has(name) && fake.has(key(file)))) {
        if (name === 'existsSync') return false;
        throw Object.assign(new Error(`ENOENT: not made: ${text}`), { code: 'ENOENT' });
      }
      return original(file, ...rest);
    };
  for (const name of LOOKUPS) fs[name] = recorder(name, originals[name]);
  fs.realpathSync.native = recorder('realpathSync', nativeRealpath);
  try {
    return await action();
  } finally {
    Object.assign(fs, originals);
    fs.realpathSync.native = nativeRealpath;
  }
}

/**
 * A scratch folder in the test's own temporary folder, as realpath writes it (top): real/repo, the
 * folder the tool reviews, with src/a.txt; beside it real/repox and real/other, each with src/a.txt,
 * and real/outside, with fil, a file, dir, a folder, and lnk, a link to the folder elsewhere; and
 * alias, a link to real, so that alias/repo is the folder by another spelling. made.link(target, at)
 * makes a link with the absolute target given, as npm and pnpm write one: a symbolic link in a mode
 * that has them, a junction otherwise (Windows). The row is skipped where a symbolic link cannot be
 * made.
 */
function fixture(t, mode) {
  const top = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-root-spellings-')));
  t.after(() => fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const made = { top, real: path.join(top, 'real'), alias: path.join(top, 'alias') };
  made.repo = path.join(made.real, 'repo');
  made.given = path.join(made.alias, 'repo');
  for (const folder of ['repo', 'repox', 'other']) {
    fs.mkdirSync(path.join(made.real, folder, 'src'), { recursive: true });
    fs.writeFileSync(path.join(made.real, folder, 'src', 'a.txt'), 'alpha\n');
  }
  made.outside = path.join(made.real, 'outside');
  fs.mkdirSync(path.join(made.outside, 'dir'), { recursive: true });
  fs.writeFileSync(path.join(made.outside, 'fil'), 'x\n');
  fs.mkdirSync(path.join(top, 'elsewhere'));
  made.link = (target, at) => fs.symlinkSync(target, at, mode.symbolic ? 'dir' : 'junction');
  try {
    made.link(made.real, made.alias);
  } catch (error) {
    if (!(mode.symbolic && WINDOWS && error.code === 'EPERM')) throw error;
    t.skip('symbolic links cannot be made here without the privilege to make them');
    return null;
  }
  made.link(path.join(top, 'elsewhere'), path.join(made.outside, 'lnk'));
  return made;
}

/** A path's names joined with the system's separator as written: '..' is kept, never applied. */
const spelled = (...names) => names.join(path.sep);

/**
 * The padding words: `count` names the folder does not hold (p0000, p0001, ...) and, when `extra` is
 * given, one word of that many v's, whose length moves the count by a fraction of a lookup.
 */
const padding = (count, extra = 0) => [
  ...Array.from({ length: count }, (_, i) => `p${String(i).padStart(4, '0')}`),
  ...(extra ? ['v'.repeat(extra)] : []),
];

/**
 * The most padding with which cat <padding> `word` is not yet refused with the outside refusal,
 * found at run time, as close under the bound as one character allows; the padding comes first.
 */
function closestUnderBound(given, word, platform) {
  const refused = words => judged(given, [...words, word], platform).verdict === 'outside';
  assert.ok(!refused([]), `${word} alone is refused with the outside refusal`);
  let low = 0;
  let high = 1;
  while (!refused(padding(high))) [low, high] = [high, high * 2];
  while (high - low > 1) {
    const middle = (low + high) >> 1;
    if (refused(padding(middle))) high = middle;
    else low = middle;
  }
  assert.ok(low > 0, `${word} leaves no room for one padding name`);
  let short = 1;
  let long = 4096;
  assert.ok(refused(padding(low - 1, long)), 'the longest padding word does not reach the bound');
  while (long - short > 1) {
    const middle = (short + long) >> 1;
    if (refused(padding(low - 1, middle))) long = middle;
    else short = middle;
  }
  return padding(low - 1, short);
}

describe('Feature: a link target that only looks like the folder by another spelling is refused', () => {
  for (const mode of MODES) {
    it(
      'Scenario: Given the folder opened through a link above it (alias/repo) and links in it ' +
        "whose absolute targets are alias/repo's spelling followed by more letters " +
        '(alias/repox/src), another folder through the same link (alias/other/src), the ' +
        "spelling followed by '..' and the folder's name (alias/repo/../repo/src) and the " +
        "spelling written with a '..' in it (x/../alias/repo/src), when Bash runs cat through " +
        `each ${mode.name} then each is refused with the refusal of a link that escapes`,
      async t => {
        const made = fixture(t, mode);
        if (!made) return;
        made.link(path.join(made.alias, 'repox', 'src'), path.join(made.repo, 'lx'));
        made.link(path.join(made.alias, 'other', 'src'), path.join(made.repo, 'lo'));
        // Targets no link made here holds (Node writes a link's absolute target resolved).
        const fake = new Map([
          [path.join(made.repo, 'ld'), spelled(made.alias, 'repo', '..', 'repo', 'src')],
          [path.join(made.repo, 'lh'), spelled(made.top, 'x', '..', 'alias', 'repo', 'src')],
        ]);
        for (const command of ['cat lx/a.txt', 'cat lo/a.txt', 'cat ld/a.txt', 'cat lh/a.txt'])
          assert.equal(
            await withTextLinks(fake, () => verdict(made.given, command, mode.platform)),
            'escapes',
            command,
          );
      },
    );
  }
});

describe('Feature: a link out of a folder opened by another spelling is refused at the edge', () => {
  for (const mode of MODES) {
    it(
      'Scenario: Given the folder opened through a link above it, a link L in it to a folder ' +
        'outside and names beyond it as long as one another, missing, a file, a folder and a ' +
        `link elsewhere, when Bash checks cat through L to each ${mode.name}, alone and with the ` +
        'padding found at run time that puts the one that counts least as close under the bound ' +
        'as one character allows, then each is refused with the refusal of a link that escapes ' +
        'and all count alike',
      async t => {
        const made = fixture(t, mode);
        if (!made) return;
        made.link(made.outside, path.join(made.repo, 'L'));
        const words = ['mis', 'fil', 'dir', 'lnk'].map(name => `L/${name}/zz`);
        for (const word of words)
          assert.equal(await verdict(made.given, `cat ${word}`, mode.platform), 'escapes', word);
        const alone = words.map(word => judged(made.given, [word], mode.platform));
        const cheapest =
          words[alone.findIndex(row => row.used === Math.min(...alone.map(r => r.used)))];
        const pad = closestUnderBound(made.given, cheapest, mode.platform);
        for (const rows of [
          alone,
          words.map(word => judged(made.given, [...pad, word], mode.platform)),
        ])
          for (const [index, row] of rows.entries()) {
            assert.equal(row.verdict, 'escapes', `${words[index]}: ${row.verdict}`);
            assert.equal(row.used, rows[0].used, `${words[index]}: ${row.used} lookups`);
          }
      },
    );
  }
});

describe("Feature: on Linux and macOS the folder as received counts as a spelling only without '.' or '..'", () => {
  for (const mode of MODES) {
    it(
      "Scenario: Given the folder received as alias/../alias/repo, which holds '..', or as " +
        "alias/./repo, which holds '.', and a link in it whose absolute target is alias/repo/src, " +
        `when Bash runs cat through it ${mode.name} on Linux or macOS then it is refused with the ` +
        "refusal of a link that escapes: there the system applies a '..' after following links, " +
        "so the folder as received names no folder the checks can trust when it holds '.' or '..'",
      async t => {
        if (!mode.symbolic)
          return t.skip("Windows applies a '..' on the text, where the folder as received counts");
        const made = fixture(t, mode);
        if (!made) return;
        made.link(path.join(made.given, 'src'), path.join(made.repo, 'in'));
        for (const given of [
          spelled(made.alias, '..', 'alias', 'repo'),
          spelled(made.alias, '.', 'repo'),
        ])
          assert.equal(await verdict(given, 'cat in/a.txt', mode.platform), 'escapes', given);
      },
    );
  }
});

/** The commands of security4's q4 shape: through a link in the folder spelled through its alias. */
const THROUGH_THE_ALIAS = ['cat in/a.txt', 'git show HEAD:in/a.txt', 'grep alpha in/a.txt'];

describe('Feature: a link target spelled through another spelling of the folder is read as the folder', () => {
  for (const mode of MODES) {
    it(
      "Scenario: Given security4's q4 shape, the folder opened as alias/repo, where alias is a " +
        'link to real, and a link in in it whose absolute target is alias/repo/src, when Bash runs ' +
        `cat in/a.txt, git show HEAD:in/a.txt and grep alpha in/a.txt ${mode.name} then each runs`,
      async t => {
        const made = fixture(t, mode);
        if (!made) return;
        made.link(path.join(made.given, 'src'), path.join(made.repo, 'in'));
        for (const command of THROUGH_THE_ALIAS)
          assert.equal(await verdict(made.given, command, mode.platform), 'runs', command);
      },
    );
  }

  it(
    "Scenario: Given on Windows the folder received as alias\\..\\alias\\repo, which holds '..', " +
      'and a junction in it whose target is alias\\repo\\src, when Bash runs cat in/a.txt, git ' +
      'show HEAD:in/a.txt and grep alpha in/a.txt, then each runs: Windows applies a .. on the ' +
      'text, so the folder as received made normal is a spelling of it',
    async t => {
      if (!WINDOWS) return t.skip("Linux and macOS apply a '..' after following links");
      const made = fixture(t, MODES[0]);
      if (!made) return;
      made.link(path.join(made.given, 'src'), path.join(made.repo, 'in'));
      const given = spelled(made.alias, '..', 'alias', 'repo');
      for (const command of THROUGH_THE_ALIAS)
        assert.equal(await verdict(given, command, undefined), 'runs', command);
    },
  );

  it(
    'Scenario: Given on Windows the folder received by an 8.3 short name (LONGNA~1\\repo, as a ' +
      'recorder answers it for longname\\repo, keeping the short name where realpath keeps it) ' +
      'and a junction in it whose target is spelled with the long name, its final path, when ' +
      'Bash runs cat in/a.txt, git show HEAD:in/a.txt and grep alpha in/a.txt, then each runs',
    async t => {
      if (!WINDOWS) return t.skip('8.3 short names are a Windows spelling');
      const top = fs.realpathSync(
        fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-root-spellings-')),
      );
      t.after(() =>
        fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
      );
      const long = path.join(top, 'longname');
      const short = path.join(top, 'LONGNA~1');
      const repo = path.join(long, 'repo');
      fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
      fs.writeFileSync(path.join(repo, 'src', 'a.txt'), 'alpha\n');
      // The target as the file system spells it, every name long: the temporary folder itself may
      // be spelled through a short name (GitHub's Windows runner: C:\Users\RUNNER~1), which
      // realpath keeps, and a target that mixes the two is none of the root's spellings.
      const target = fs.realpathSync.native(path.join(repo, 'src'));
      fs.symlinkSync(target, path.join(repo, 'in'), 'junction');
      const given = path.join(short, 'repo');
      for (const command of THROUGH_THE_ALIAS)
        assert.equal(
          await withShortName(short, long, () => verdict(given, command, undefined)),
          'runs',
          command,
        );
    },
  );
});

/**
 * Runs action (which may return a promise) with `short`, a folder's 8.3 short name, answered as
 * `long`, its long name: every file-system call on a path through it is made on the long name, as
 * the system resolves a short name; realpath keeps the short name where no link on the way changes
 * the path, as Node's realpath keeps a name that is no link as written, and the final path
 * (realpathSync.native) gives the long name.
 */
async function withShortName(short, long, action) {
  const names = [...LOOKUPS, 'openSync', 'readdirSync'];
  const originals = Object.fromEntries(names.map(name => [name, fs[name]]));
  const nativeRealpath = fs.realpathSync.native;
  const fold = text => text.toLowerCase();
  const through = file => {
    const full = path.resolve(String(file));
    const head = fold(full).startsWith(fold(short) + path.sep) || fold(full) === fold(short);
    return head ? long + full.slice(short.length) : null;
  };
  const answer =
    (name, original) =>
    (file, ...rest) => {
      const mapped = through(file);
      if (mapped === null) return original(file, ...rest);
      if (name !== 'realpathSync') return original(mapped, ...rest);
      const real = original(mapped, ...rest);
      return fold(real) === fold(mapped) ? path.resolve(String(file)) : real;
    };
  for (const name of names) fs[name] = answer(name, originals[name]);
  fs.realpathSync.native = answer('native', nativeRealpath);
  try {
    return await action();
  } finally {
    Object.assign(fs, originals);
    fs.realpathSync.native = nativeRealpath;
  }
}
