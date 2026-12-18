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

const WINDOWS = process.platform === 'win32';
const ONLY_WINDOWS = 'a word leaves the folder on its own text without a slash only on Windows';

/** The key under which the recorder's stand-ins are kept: the full path, in lower case on Windows. */
const standInKey = file => (WINDOWS ? path.resolve(file).toLowerCase() : path.resolve(file));

/** Targets no link made here may hold: a share, a share in namespace form and a device. */
const STAND_IN_TARGETS = [
  ['shu', '\\\\host.invalid\\share'],
  ['shn', '\\\\?\\UNC\\host.invalid\\share'],
  ['dvc', '\\\\.\\NUL'],
];

/** The names X a word reaches beyond its first outside name: missing, a file, a folder, links. */
const KINDS = ['mis', 'fil', 'dir', 'lks', 'lkl', 'lop'];

/**
 * The scratch folder (fixture) with names outside the folder, all three letters long, both beside
 * repo and in outside, a folder beside it that holds secret.txt: mis (missing), fil (a file), dir (a
 * folder), lks and lkl (junctions to e/s and to e/ and a name of 40 letters), lop (a junction to
 * itself), s in outside (a junction to outside, so that s/s/... loops), back in outside (a junction
 * to repo), and shu, shn and dvc, links the recorder answers in place of the file system
 * (STAND_IN_TARGETS).
 */
function outsideFixture(t) {
  const made = fixture(t);
  made.outside = path.join(made.top, 'outside');
  fs.mkdirSync(made.outside);
  fs.writeFileSync(path.join(made.outside, 'secret.txt'), 'secret\n');
  const short = path.join(made.top, 'e', 's');
  const long = path.join(made.top, 'e', 'g'.repeat(40));
  fs.mkdirSync(short, { recursive: true });
  fs.mkdirSync(long);
  made.standIn = new Map();
  for (const folder of [made.top, made.outside]) {
    fs.writeFileSync(path.join(folder, 'fil'), 'x\n');
    fs.mkdirSync(path.join(folder, 'dir'));
    fs.symlinkSync(short, path.join(folder, 'lks'), 'junction');
    fs.symlinkSync(long, path.join(folder, 'lkl'), 'junction');
    fs.symlinkSync(path.join(folder, 'lop'), path.join(folder, 'lop'), 'junction');
    for (const [name, target] of STAND_IN_TARGETS)
      made.standIn.set(standInKey(path.join(folder, name)), target);
  }
  fs.symlinkSync(made.outside, path.join(made.outside, 's'), 'junction');
  fs.symlinkSync(made.repo, path.join(made.outside, 'back'), 'junction');
  return made;
}

/**
 * The verdict the path checks give cat (or `program`) with `words` in made.repo, and the count of
 * the budget they were given, with every call outside the scratch folder answered by the recorder.
 */
async function judged(made, words, program = 'cat') {
  const loaded = loadToolsWithFakeExecFile();
  const budget = loaded.tools.pathBudget();
  let seen = 'runs';
  await recorded(
    made.top,
    () => {
      try {
        loaded.tools.verifyCommandPaths(made.repo, program, words, budget);
      } catch (error) {
        seen = VERDICTS.get(`Tool error: ${error.message}`);
        if (!seen) throw error;
      }
    },
    made.standIn,
  );
  return { verdict: seen, used: budget.used };
}

/** Whether `file` lies beyond `name`: in it, not the name itself. */
const beyond = (name, file) => file !== name && within(name, file);

describe('Feature: on Windows a word that leaves the folder on its own text is looked up no further than its first outside name', () => {
  it(
    'Scenario: Given words that leave the folder on their text to a name outside it, missing, a ' +
      'file, a folder, a link with a short or a long target, a link to itself, or a link whose ' +
      'target a recorder gives as a share, a share in namespace form or a device, and the same ' +
      'words with names after it (src\\..\\..\\X\\zz, src\\..\\..\\outside\\X\\zz, ' +
      '..\\outside\\X\\zz and ../outside/X/zz), when Bash checks cat with each on Windows, then ' +
      'no call touches a name beyond the first outside name, that name is looked up at most once ' +
      'and by lstat, no call is made on a share or namespace path, and a word without a slash is ' +
      'refused with the outside refusal exactly when its first outside name exists',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = outsideFixture(t);
      const names = [...KINDS, ...STAND_IN_TARGETS.map(([name]) => name)];
      const words = names.flatMap(name => [
        { word: `src\\..\\..\\${name}\\zz`, first: path.join(made.top, name) },
        { word: `src\\..\\..\\outside\\${name}\\zz`, first: made.outside },
        { word: `..\\outside\\${name}\\zz`, first: made.outside },
        { word: `../outside/${name}/zz`, first: made.outside },
      ]);
      for (const { word, first } of words) {
        const loaded = loadToolsWithFakeExecFile();
        const { result, calls } = await recorded(
          made.top,
          () => loaded.tools.executeTool('Bash', { command: `cat '${word}'` }, made.repo),
          made.standIn,
        );
        const key = standInKey(first);
        assert.deepEqual(
          calls.filter(call => beyond(key, standInKey(call.file))).map(call => call.name),
          [],
          `${word}: calls beyond ${first}`,
        );
        const onIt = calls.filter(call => standInKey(call.file) === key).map(call => call.name);
        assert.ok(onIt.length <= 1 && onIt.every(name => name === 'lstatSync'), `${word}: ${onIt}`);
        assert.ok(
          calls.every(call => !/^[\\/]{2}/.test(call.file)),
          `${word}: a call on a share`,
        );
        const missing = first === path.join(made.top, 'mis');
        assert.equal(VERDICTS.get(result), missing ? 'runs' : 'outside', `${word}: ${result}`);
      }
    },
  );

  it(
    'Scenario: Given words that leave the folder on their text without a slash, to a name X ' +
      'outside it (src\\..\\..\\X\\zz) or to a name X in a folder outside it ' +
      '(src\\..\\..\\outside\\X\\zz), with X missing, a file, a folder, a link with a short or a ' +
      'long target, or a link to itself, when Bash checks cat with each on Windows, alone and ' +
      'with the padding in the folder found at run time that puts the missing X as close under ' +
      'the bound as one character allows, then each word of a kind counts the same for every X, ' +
      'and the verdicts differ only by whether the first outside name exists',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = outsideFixture(t);
      const near = KINDS.map(name => `src\\..\\..\\${name}\\zz`);
      const far = KINDS.map(name => `src\\..\\..\\outside\\${name}\\zz`);
      const pad = await closestUnderBound(made, near[0]);
      for (const padding of [[], pad]) {
        for (const kind of [near, far]) {
          const rows = [];
          for (const word of kind) rows.push(await judged(made, [...padding, word]));
          for (const [index, row] of rows.entries()) {
            assert.equal(row.used, rows[0].used, `${kind[index]}: ${row.used} lookups`);
            const missing = kind === near && index === 0;
            if (!missing) assert.equal(row.verdict, 'outside', `${kind[index]}: ${row.verdict}`);
          }
        }
        assert.equal((await judged(made, [...padding, near[0]])).verdict, 'runs');
      }
    },
  );
});

/**
 * The padding words: `count` names the folder does not hold (p0000, p0001, ...) and, when `extra` is
 * given, one word of that many v's, whose length moves the count by a fraction of a lookup.
 */
const padding = (count, extra = 0) => [
  ...Array.from({ length: count }, (_, i) => `p${String(i).padStart(4, '0')}`),
  ...(extra ? ['v'.repeat(extra)] : []),
];

/**
 * The most padding with which cat <padding> `word` still runs, found at run time, as close under
 * the bound as one character allows; the padding comes first.
 */
async function closestUnderBound(made, word) {
  const runs = async words => (await judged(made, [...words, word])).verdict === 'runs';
  assert.ok(await runs([]), `${word} alone does not run`);
  let low = 0;
  let high = 1;
  while (await runs(padding(high))) [low, high] = [high, high * 2];
  while (high - low > 1) {
    const middle = (low + high) >> 1;
    if (await runs(padding(middle))) low = middle;
    else high = middle;
  }
  assert.ok(low > 0, `${word} leaves no room for one padding name`);
  let short = 1;
  let long = 4096;
  assert.ok(!(await runs(padding(low - 1, long))), 'the longest padding word fits under the bound');
  while (long - short > 1) {
    const middle = (short + long) >> 1;
    if (await runs(padding(low - 1, middle))) short = middle;
    else long = middle;
  }
  return padding(low - 1, short);
}

/**
 * The most padding with which `runs` holds, built from `makers` in order, coarse to fine: as many
 * words of each as fit (a maker gives its i-th word), then, when `lengthen` is given, the last word
 * made longer one character at a time (lengthen(word, n)) as far as fits. None when `runs` fails
 * with no padding at all.
 */
async function mostPadding(runs, makers, lengthen) {
  if (!(await runs([]))) return [];
  let words = [];
  for (const make of makers) {
    const fits = async count =>
      runs([...words, ...Array.from({ length: count }, (_, i) => make(i))]);
    let low = 0;
    let high = 1;
    while (high <= 4096 && (await fits(high))) [low, high] = [high, high * 2];
    while (high - low > 1) {
      const middle = (low + high) >> 1;
      if (await fits(middle)) low = middle;
      else high = middle;
    }
    words = [...words, ...Array.from({ length: low }, (_, i) => make(i))];
  }
  if (!lengthen || !words.length) return words;
  const last = words.pop();
  let short = 0;
  let long = 4096;
  while (long - short > 1) {
    const middle = (short + long) >> 1;
    if (await runs([...words, lengthen(last, middle)])) short = middle;
    else long = middle;
  }
  return [...words, lengthen(last, short)];
}

describe("Feature: padding against what lies beyond a word's first outside name tells nothing", () => {
  it(
    "Scenario: Given security4's q3b shape on Windows (a folder o outside the folder, with s, a " +
      'junction to o, A, a junction to e/short, and B, a junction to e/ and a name of 40 letters) ' +
      'and the padding of words through o/s/s/... found at run time as close under the bound as ' +
      'the word for A allows, when Bash checks cat with src\\..\\..\\o\\A\\zz and with ' +
      'src\\..\\..\\o\\B\\zz, alone and after that padding, then both get the outside refusal ' +
      'and count alike',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = fixture(t);
      made.standIn = new Map();
      const o = path.join(made.top, 'o');
      const short = path.join(made.top, 'e', 'short');
      const long = path.join(made.top, 'e', 'long'.padEnd(40, 'g'));
      fs.mkdirSync(short, { recursive: true });
      fs.mkdirSync(long);
      fs.mkdirSync(o);
      fs.symlinkSync(o, path.join(o, 's'), 'junction');
      fs.symlinkSync(short, path.join(o, 'A'), 'junction');
      fs.symlinkSync(long, path.join(o, 'B'), 'junction');
      const word = names => ['src', '..', '..', 'o', ...names].join('\\');
      const probe = name => word([name, 'zz']);
      const pad = await mostPadding(
        async words => (await judged(made, [...words, probe('A')])).verdict === 'runs',
        [i => word([...Array(32).fill('s'), `p${i}`]), i => `src\\..\\..\\q${i}`],
        (last, extra) => last + 'f'.repeat(extra),
      );
      const seen = [];
      for (const padding of [pad, []]) {
        const a = await judged(made, [...padding, probe('A')]);
        seen.push([padding.length, a, await judged(made, [...padding, probe('B')])]);
      }
      for (const [count, a, b] of seen) assert.deepEqual(b, a, `after ${count} padding words`);
      for (const [, a] of seen) assert.equal(a.verdict, 'outside');
    },
  );

  it(
    "Scenario: Given security4's q3c shape on Windows (a model of a profile's loop: " +
      'Users\\u\\AppData\\Local\\Application Data, a junction to Local, beside the folder ' +
      'src\\repo, with dir, a folder, fil, a file, and lnk, a junction elsewhere, in Local) and ' +
      'the padding of words through Application Data 32 times found at run time as close under ' +
      'the bound as the word for a missing name allows, when Bash checks cat with ' +
      'src\\..\\..\\..\\Users\\u\\AppData\\Local\\X\\zz for X missing, dir, fil and lnk, alone ' +
      'and after that padding, then all get the outside refusal and count alike',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const top = fs.realpathSync(
        fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-first-outside-name-')),
      );
      t.after(() =>
        fs.rmSync(top, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
      );
      const local = path.join(top, 'Users', 'u', 'AppData', 'Local');
      fs.mkdirSync(local, { recursive: true });
      fs.symlinkSync(local, path.join(local, 'Application Data'), 'junction');
      fs.mkdirSync(path.join(local, 'dir'));
      fs.writeFileSync(path.join(local, 'fil'), 'x\n');
      fs.mkdirSync(path.join(top, 'e'));
      fs.symlinkSync(path.join(top, 'e'), path.join(local, 'lnk'), 'junction');
      const repo = path.join(top, 'src', 'repo');
      fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
      const made = { top, repo, standIn: new Map() };
      const climb = ['src', '..', '..', '..', 'Users', 'u', 'AppData', 'Local'];
      // A trailing x\.. makes the walk differ from the form, so both readings take the links.
      const loop = (links, name) =>
        [...climb, ...Array(links).fill('Application Data'), name, 'x', '..'].join('\\');
      const probe = name => [...climb, name, 'zz'].join('\\');
      const pad = await mostPadding(
        async words => (await judged(made, [...words, probe('mis')])).verdict === 'runs',
        [
          i => loop(32, `p${i}`),
          i => loop(16, `h${i}`),
          i => loop(4, `k${i}`),
          i => ['src', '..', '..', '..', `t${i}`].join('\\'),
        ],
        (last, extra) => last.replace(/(?=\\x\\\.\.$)|$/, 'f'.repeat(extra)),
      );
      const seen = [];
      for (const padding of [pad, []]) {
        const rows = [];
        for (const name of ['mis', 'dir', 'fil', 'lnk'])
          rows.push(await judged(made, [...padding, probe(name)]));
        seen.push([padding.length, rows]);
      }
      for (const [count, rows] of seen)
        for (const row of rows) assert.deepEqual(row, rows[0], `after ${count} padding words`);
      for (const [, rows] of seen) assert.equal(rows[0].verdict, 'outside');
    },
  );
});

describe('Feature: on Windows a word that leaves the folder on its own text is judged on that text', () => {
  /** The verdict Bash gives each command in made.repo, the recorder answering outside calls. */
  const verdicts = async (made, commands) => {
    const seen = {};
    for (const command of commands)
      seen[command] = await verdict(made.top, made.repo, command, made.standIn);
    return seen;
  };
  const all = (commands, value) => Object.fromEntries(commands.map(command => [command, value]));

  it(
    'Scenario: Given a folder outside the folder that holds secret.txt, when Bash runs the ' +
      "CR-203 probes cat 'src\\..\\..\\outside\\*', grep secret 'src\\..\\..\\outside\\*', find " +
      "secret 'src\\..\\..\\outside\\secr<.txt' and find secret " +
      "'src\\..\\..\\outside\\secr>t.txt' on Windows, then each is refused with the outside " +
      'refusal: the first outside name, outside, exists, so each word is a path',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = outsideFixture(t);
      const commands = [
        "cat 'src\\..\\..\\outside\\*'",
        "grep secret 'src\\..\\..\\outside\\*'",
        "find secret 'src\\..\\..\\outside\\secr<.txt'",
        "find secret 'src\\..\\..\\outside\\secr>t.txt'",
      ];
      assert.deepEqual(await verdicts(made, commands), all(commands, 'outside'));
    },
  );

  it(
    'Scenario: Given words that leave the folder on their text and then reach a link whose ' +
      'target a recorder gives as a share, a share in namespace form or a device, or pass more ' +
      'than 32 links (outside\\s\\s\\...), or come back into the folder by a link outside it ' +
      '(outside\\back, a junction to the folder), with and without a slash, when Bash runs cat ' +
      'with each on Windows, then each is refused with the outside refusal on its text',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = outsideFixture(t);
      const tails = [
        ['shu', 'x'],
        ['shn', 'x'],
        ['dvc', 'x'],
        [...Array(33).fill('s'), 'x'],
        ['back', 'src', 'a.txt'],
      ];
      const commands = tails.flatMap(tail => [
        `cat '${['src', '..', '..', 'outside', ...tail].join('\\')}'`,
        `cat '${['..', 'outside', ...tail].join('\\')}'`,
        `cat ${['..', 'outside', ...tail].join('/')}`,
      ]);
      assert.deepEqual(await verdicts(made, commands), all(commands, 'outside'));
    },
  );

  it(
    "Scenario: Given grep '\\Program Files\\Foo' src, whose first name after the leading " +
      "backslash names a folder at the top of the folder's drive (a recorder answers lstat of " +
      'it as a folder and everything below it as missing), when Bash runs it on Windows, then ' +
      'it is refused with the outside refusal: a word that starts with one backslash is no path ' +
      'inside the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = fixture(t);
      made.standIn = new Map([[standInKey(`${path.parse(made.top).root}Program Files`), 'folder']]);
      const command = "grep '\\Program Files\\Foo' src";
      assert.deepEqual(await verdicts(made, [command]), { [command]: 'outside' });
    },
  );
});
