'use strict';

/**
 * The Workbench's Bash tool and option spellings that get round its refusals: file's magic lists
 * and decompressors, the Windows find.exe's own wildcards, BSD find's leading option clusters, rg's
 * decompressors, debug output and attached values with more than one '=', tail's follow forms,
 * uniq's output operand, a --libxo word, and the ls and find forms that tell what a link points at
 * though no word names the link. Each row asserts the reply executeTool gives, the exact
 * sentence a model reads. execFile is a recorder, so no program starts, and every path a row names
 * lies in the test's own temporary folder. tests/test_review_tools_risky_spellings.py holds the
 * command line's rows.
 */

const { describe, it, before, after } = require('node:test');
// On Windows the tools' git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startedArguments } = require('./helpers/windows-command-line.cjs');

const WINDOWS = process.platform === 'win32';
const RUNS = 'fake-output\n';
const NOT_PERMITTED =
  'Error: command not permitted; use one read-only command without shell operators';
const OUTSIDE_REPOSITORY = 'Tool error: Command path is outside the repository';
const FOLLOWING = 'Tool error: Following symlinks is not allowed';

/** A private copy of tools.cjs whose execFile is a recorder, so no command really runs. */
function loadToolsWithFakeExecFile() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args: startedArguments(args, options) });
    process.nextTick(() => callback(null, { stdout: RUNS, stderr: '' }));
  };
  try {
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

/**
 * The reviewed root and an outside folder beside it, made once for a feature in the run's
 * temporary folder: repo/src holds a.js, a.txt, a.magic and f.txt, repo/pat.txt a pattern, and
 * outside/secret.txt the file no command may reach. On Windows `links` names the links made:
 * repo/jx, a junction to the outside folder (no privilege needed), and where file links can be
 * made, repo/links/lnk.txt and repo/zlink.txt, links to the outside file.
 */
function useFixture({ windowsLinks = false } = {}) {
  const made = { links: new Set() };
  before(() => {
    made.root = fs.realpathSync(
      fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-risky-spellings-')),
    );
    made.repo = path.join(made.root, 'repo');
    made.outside = path.join(made.root, 'outside');
    fs.mkdirSync(path.join(made.repo, 'src'), { recursive: true });
    fs.writeFileSync(path.join(made.repo, 'src', 'a.js'), 'const visible = 1;\n');
    fs.writeFileSync(path.join(made.repo, 'src', 'a.txt'), 'visible text\n');
    fs.writeFileSync(path.join(made.repo, 'src', 'a.magic'), '0 string x X\n');
    fs.writeFileSync(path.join(made.repo, 'src', 'f.txt'), 'line\n');
    fs.writeFileSync(path.join(made.repo, 'pat.txt'), 'visible\n');
    fs.mkdirSync(made.outside);
    const secret = path.join(made.outside, 'secret.txt');
    fs.writeFileSync(secret, 'outside-secret\n');
    if (!(windowsLinks && WINDOWS)) return;
    fs.symlinkSync(made.outside, path.join(made.repo, 'jx'), 'junction');
    made.links.add('junction');
    try {
      fs.mkdirSync(path.join(made.repo, 'links'));
      fs.symlinkSync(secret, path.join(made.repo, 'links', 'lnk.txt'), 'file');
      fs.symlinkSync(secret, path.join(made.repo, 'zlink.txt'), 'file');
      made.links.add('file');
    } catch {
      // Without the privilege to make file links the rows that need them are skipped.
    }
  });
  after(() =>
    fs.rmSync(made.root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
  );
  return made;
}

/**
 * One scenario per command: Bash replies `reply`, and the program starts once with the words as
 * given exactly when the reply is the program's output. {outside} in a command stands for the
 * outside folder's full path. `needs` skips a scenario where its Given cannot hold: 'windows' (or
 * 'junction' and 'file', the Windows links the fixture makes) and 'posix'.
 */
function scenarios(fixture, commands, reply, outcome, needs) {
  for (const written of commands) {
    it(`Scenario: Given ${written} when Bash runs then ${outcome}`, async t => {
      if (['windows', 'junction', 'file'].includes(needs) && !WINDOWS) {
        t.skip('find.exe and the Windows reading of a word exist only on Windows');
        return;
      }
      if (needs === 'posix' && WINDOWS) {
        t.skip('the rows for Linux and macOS, where find is GNU or BSD find');
        return;
      }
      if (['junction', 'file'].includes(needs) && !fixture.links.has(needs)) {
        t.skip(`a ${needs} link cannot be made here`);
        return;
      }
      const command = written.replace('{outside}', fixture.outside);
      const { tools, calls } = loadToolsWithFakeExecFile();
      assert.equal(await tools.executeTool('Bash', { command }, fixture.repo), reply, command);
      assert.equal(calls.length, reply === RUNS ? 1 : 0, command);
      if (reply === RUNS) assert.deepEqual(calls[0].args, tools.parseReadCommand(command).args);
    });
  }
}

/** Runs action with process.platform reading as `platform`, then restores it. */
function onPlatform(platform, action) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  try {
    return action();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
  }
}

const REFUSED = 'it is refused with the option sentence before any process starts';
const REFUSED_OUTSIDE = 'it is refused with the outside sentence before any process starts';
const REFUSED_FOLLOWING =
  'it is refused with the link-following sentence before any process starts';

describe('Feature: Bash file reads no magic list and starts no decompressor', () => {
  // file -m / --magic-file (and Apple's -M) read a colon-separated list of magic files and
  // folders, which can name any file, and a folder loads every file in it through links; -z, -Z
  // and --uncompress start decompressor programs found through PATH.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'file -m src/a.magic:../outside/secret.txt src/a.js',
      'file -m . src/a.js',
      'file -m src src/a.js',
      'file --magic-file src src/a.js',
      'file --magic-file=x:y src/a.js',
      'file --magic-file=src/a.magic:../outside/secret.txt src/a.js',
      'file -c -m src/a.magic:../outside/secret.txt',
      'file -v -m src/a.magic',
      'file -M src/a.magic:../outside/secret.txt src/a.js',
      'file -mC src/a.js',
      'file -z src/a.js',
      'file -Z src/a.js',
      'file -bz src/a.js',
      'file -kZ src/a.js',
      'file --uncompress src/a.js',
      'file --unc src/a.js',
      'file --uncompress-noreport src/a.js',
      'file --uncompress-no src/a.js',
      // Before any path check: on Windows x:y (a drive-relative word) and the outside tail of
      // -m=... got the outside sentence, and elsewhere file started for x:y.
      'file -bm x:y src/a.js',
      'file -km x:y src/a.js',
      'file -e ascii -m x:y src/a.js',
      'file --magic-file x:y src/a.js',
      'file --magic x:y src/a.js',
      'file --ma x:y src/a.js',
      'file -c -m x:y',
      'file -l -m x:y',
      'file -M x:y src/a.js',
      'file -bM x:y src/a.js',
      'file -m x:.. src/a.js',
      'file -m ..:x src/a.js',
      'file -m x:.. src/a.txt',
      'file -m=src/a.magic:../outside/secret.txt src/a.txt',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  // An over-refusal: the option rule reads every word, so after '--', where -m is a file name, too.
  scenarios(fixture, ['file -- -m src/a.txt'], NOT_PERMITTED, REFUSED);
  // An m, z or C that is the value of -e, -F or -P is no option.
  scenarios(
    fixture,
    [
      'file -FC src/a.js',
      'file -b -F C src/a.js',
      'file -Fm src/a.js',
      'file -Fz src/a.js',
      'file -P bytes=100 src/a.js',
      'file -e apptype src/a.js',
      'file --mime src/a.js',
      'file --mime-type src/a.js',
      'file -b src/a.js',
      'file src/a.js',
    ],
    RUNS,
    'file starts',
  );
  scenarios(
    fixture,
    ['file -C', 'file -f src/list', 'file --compile -m src/a.js'],
    NOT_PERMITTED,
    REFUSED,
  );
});

describe('Feature: on Windows find gets no wildcard it would expand itself', () => {
  // The Windows find.exe opens every word after its search string as a file and expands * and ?
  // in its last part itself, through links and junctions too, while the checks judge such a word
  // as a name that does not exist: so on Windows no find word may hold one, as none may hold a
  // double quote, and the parser refuses it before any path check.
  const fixture = useFixture({ windowsLinks: true });
  const WILDCARDS = [
    String.raw`find secret 'src\..\..\outside\*'`,
    String.raw`find secret '{outside}\*'`,
    String.raw`find . -name 'src\..\..\outside\*'`,
    String.raw`find . -newer 'src\..\..\outside\*'`,
    String.raw`find secret 'jx\*'`,
    "find . -name '*.py'",
    "find src -name '*.js' -type f",
    "find . -name 'a?.txt'",
    'find . -name "*.py"',
  ];
  const THROUGH_FILE_LINKS = [
    String.raw`find secret 'links\*'`,
    String.raw`find secret 'links\lnk.tx?'`,
    "find secret-line '*'",
    "find secret-line 'z*'",
  ];
  const CLIMBING = [
    String.raw`find secret '..\outside\*'`,
    String.raw`find secret '..\outside\secre?.txt'`,
    String.raw`find secret '..\*'`,
    String.raw`find '..\outside\*'`,
    "find secret '../outside/*'",
  ];
  scenarios(fixture, WILDCARDS, NOT_PERMITTED, `${REFUSED} on Windows`, 'junction');
  scenarios(fixture, THROUGH_FILE_LINKS, NOT_PERMITTED, `${REFUSED} on Windows`, 'file');
  // Before any path check: these got the outside sentence until the wildcard rule.
  scenarios(fixture, CLIMBING, NOT_PERMITTED, `${REFUSED} on Windows`, 'windows');
  scenarios(fixture, ['find src -type f', 'find . -name a.txt'], RUNS, 'find starts', 'windows');

  // The parser decides on the words alone, so the Windows reading is stood in for on every system.
  for (const command of [...WILDCARDS, ...THROUGH_FILE_LINKS, ...CLIMBING]) {
    it(`Scenario: Given ${command} when the parser reads it with the Windows reading then it refuses it`, () => {
      const { tools } = loadToolsWithFakeExecFile();
      assert.equal(
        onPlatform('win32', () => tools.isCommandSafe(command)),
        false,
      );
    });
  }

  // Linux and macOS: GNU and BSD find expand nothing, so the same words keep their verdicts.
  for (const command of ["find . -name '*.py'", "find . -name 'a?.txt'", "find secret-line '*'"]) {
    it(`Scenario: Given ${command} when the parser reads it with the Linux reading then it passes`, () => {
      const { tools } = loadToolsWithFakeExecFile();
      assert.equal(
        onPlatform('linux', () => tools.isCommandSafe(command)),
        true,
      );
    });
  }
  scenarios(
    fixture,
    ["find . -name '*.py'", "find src -name '*.js' -type f", "find . -name 'a?.txt'"],
    RUNS,
    'find starts on Linux and macOS',
    'posix',
  );
  scenarios(
    fixture,
    ["find secret '../outside/*'"],
    OUTSIDE_REPOSITORY,
    `${REFUSED_OUTSIDE} on Linux and macOS`,
    'posix',
  );
});

describe('Feature: Bash find refuses the leading option clusters BSD find reads', () => {
  // BSD find (macOS) reads its leading options with getopt("EHLPXdf:sx"): an L in such a cluster
  // follows every link as -L does, and -f takes the rest of the word as a start point. A leading
  // word that matches ^-[EHLPXdsx]*[Lf] is refused: one that ends in L as -L is, after the path
  // checks; one that ends in f with the option sentence, before them.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'find -sL .',
      'find -xL src',
      'find -HL .',
      'find -dL .',
      'find -EL src',
      'find -XL .',
      'find -PL .',
      'find -sHL .',
      'find -Ls .',
      'find -s -xL .',
    ],
    FOLLOWING,
    REFUSED_FOLLOWING,
  );
  // GNU find reads -false and -fstype written without a start point as tests of '.'; refused too.
  scenarios(
    fixture,
    [
      'find -false',
      'find -fstype nfs',
      'find -sf../outside',
      'find -Hf../outside',
      'find -f../outside',
      'find -flags ../outside',
      'find -Lf../outside',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  // The path checks come first, as for -L ../outside.
  scenarios(fixture, ['find -sL ../outside'], OUTSIDE_REPOSITORY, REFUSED_OUTSIDE);
  // Clusters with no L or f, words after the first one that does not start with '-', and words
  // after '--' are not leading options.
  scenarios(
    fixture,
    [
      'find -s .',
      'find -x src',
      'find -H .',
      'find -P .',
      'find -E . -regex x',
      'find -d .',
      'find . -name L',
      "find src -name '-sL'",
      'find . -false',
      'find src -fstype nfs',
      'find -- -sL',
      'find -name x',
      'find -type f',
      'find -depth',
    ],
    RUNS,
    'find starts',
  );
  scenarios(fixture, ['find -L .', 'find -s -L .'], FOLLOWING, REFUSED_FOLLOWING);
  scenarios(fixture, ['find -L ../outside'], OUTSIDE_REPOSITORY, REFUSED_OUTSIDE);
  scenarios(fixture, ['find . -follow', 'find -follow'], NOT_PERMITTED, REFUSED);
});

describe('Feature: Bash ls and find forms that ask for nothing a link points at', () => {
  // ls -l prints a link's own text and no more; an indicator style without the long format marks
  // the link itself (@), and --indicator-style=slash and -p mark folders only. find's -lname and
  // %l read a link's text, %y its own kind, -samefile and -newer look at the file a word names,
  // which the path checks judge; %TY is the year of a time and %%Y a literal.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'ls -l src',
      'ls -F src',
      'ls --file-type src',
      'ls --classify src',
      'ls -1F src',
      'ls -lp src',
      'ls -l --indicator-style=slash src',
      'ls -l --indicator-style none src',
      'ls -l --color src',
      'ls -lH src',
      'ls -H src',
      'find . -lname x',
      'find . -samefile src/a.txt',
      'find . -newer src/a.txt',
      'find . -printf %y',
      "find . -printf '%p %l'",
      "find . -printf '%TY %AY %CY'",
      'find . -printf %%Y',
      'find . -printf %5%Y',
      'find . -name -xtypes',
    ],
    RUNS,
    'the program starts',
  );
  // -executable was refused already: every word that starts with -exec is.
  scenarios(fixture, ['find . -executable', 'find . -type f -executable'], NOT_PERMITTED, REFUSED);
});

describe('Feature: Bash find prints and tests no kind of what a link points at', () => {
  // GNU find's -xtype tests the kind of what a link points at, and %Y in a -printf format prints
  // it (d, f, or N for a name that is not there), with any flag, width or precision between the
  // percent sign and the letter.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'find . -xtype d',
      'find . -xtype l',
      'find -P . -maxdepth 1 -xtype f',
      'find . -printf %Y',
      "find . -printf '%Y %p'",
      "find . -maxdepth 1 -type l -printf '%p -> %l (%Y)'",
      'find . -printf %-3Y',
      'find . -printf %5Y',
      'find . -printf %+Y',
      "find . -printf '% Y'",
      'find . -printf %.3Y',
      "find . -printf '%#Y'",
      'find . -printf %y%Y',
      'find . -printf %TY%Y',
      'find . -printf %%%Y',
      'find . -printf %p -printf %Y',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
});

describe('Feature: Bash find tests no access to what a link points at', () => {
  // GNU find's -readable and -writable ask the system whether the name can be opened, which
  // follows a link: true for a link whose target is there, false for one whose target is not.
  // -executable does the same and was refused already.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'find . -readable',
      'find . -maxdepth 1 -type l -readable',
      'find . -writable',
      'find src -type l -writable -name x',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  scenarios(fixture, ['find . -name readable', 'find . -name -readables'], RUNS, 'find starts');
});

describe('Feature: Bash ls prints no kind of what a link points at', () => {
  // In the long format (-l, -g, -n, -o, --numeric-uid-gid, --full-time, --format=long) GNU ls
  // with the indicator style file-type or classify (-F, --file-type, --classify,
  // --indicator-style=) asks the system what each link points at and marks a folder there with a
  // slash: for a link out of the folder that tells whether a chosen name outside it is a folder.
  // getopt takes any unique abbreviation, and a value as the next word.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'ls -lF src',
      'ls -Fl src',
      'ls -laF',
      'ls -l -F src',
      'ls -F src -l',
      'ls -gF src',
      'ls -oF src',
      'ls -nF src',
      'ls -lRF src',
      'ls -l --file-type src',
      'ls -l --classify src',
      'ls -l --cl src',
      'ls -l --indicator-style=file-type src',
      'ls -l --indicator-style=classify src',
      'ls -l --ind=c src',
      'ls -l --indicator-style classify src',
      'ls --full-time -F src',
      'ls --numeric-uid-gid -F src',
      'ls --format=long -F src',
      'ls --format long --classify src',
      'ls --form=verbose --file-type src',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  // --hyperlink writes each name as a file:// address: the machine's host name and the full
  // path the system resolves the name to, every link on the way followed.
  scenarios(
    fixture,
    ['ls --hyperlink src', 'ls --hyperlink=always src', 'ls -l --hyper src', 'ls --hy'],
    NOT_PERMITTED,
    REFUSED,
  );
  // --group-directories-first lists the folders first, and with them every link that leads to a
  // folder now, whatever the link's own type: the order tells the kind of what each link leads
  // to. getopt takes it down to --g.
  scenarios(
    fixture,
    [
      'ls --group-directories-first src',
      'ls --group-dir src',
      'ls --group src',
      'ls --g',
      'ls -l --group-directories-first src',
      'ls -x src --group-directories-first',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  scenarios(
    fixture,
    [
      'ls --hyperlink=never src',
      'ls --hyperlink=auto src',
      'ls --hide=x src',
      'ls -h src',
      'ls --human-readable -l src',
      'ls --no-group -l src',
      'ls -G src',
    ],
    RUNS,
    'ls starts',
  );
});

describe('Feature: Bash rg starts no decompressor, prints no debug paths and reads no outside list', () => {
  // rg -z / --search-zip starts a decompressor for each compressed file, found through PATH;
  // --debug and --trace print the paths of ignore files above the root. rg 13 (clap 2) drops every
  // leading '=' of an attached value, rg 14 and later one of a short value and none of a long one.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'rg -z x',
      'rg -nz x',
      'rg -zn x',
      'rg --search-zip x',
      'rg --search-zip=yes x',
      'rg --debug x',
      'rg --debug=1 x',
      'rg --trace x',
      'rg --trace=1 x',
      // An over-refusal: the rule reads every word, so -z as the value of -e (a pattern) too.
      'rg -e -z src',
      'rg --debug --file==../outside/secret.txt x',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  scenarios(
    fixture,
    [
      // Until rg's long values were judged with one and with every leading '=' removed, these ran.
      'rg --file==../outside/secret.txt x',
      'rg --file===../outside/secret.txt x',
      'rg --ignore-file==../outside/secret.txt x',
      'rg --ignore-file===../outside/secret.txt x',
      'rg -f==../outside/secret.txt x',
      'rg -nf==../outside/secret.txt x',
      'rg -f=../outside/secret.txt x',
      'rg --file=../outside/secret.txt x',
      'rg --ignore-file=../outside/secret.txt x',
    ],
    OUTSIDE_REPOSITORY,
    REFUSED_OUTSIDE,
  );
  // A z that is the value of -e or -g is no option.
  scenarios(
    fixture,
    [
      'rg -ez x',
      'rg -e z x',
      'rg -gz visible',
      'rg --no-search-zip x',
      'rg -f=pat.txt src',
      'rg --file=pat.txt src',
      'rg --file==pat.txt src',
      'rg --file===pat.txt src',
      'rg --ignore-file==pat.txt src',
      'rg x src',
    ],
    RUNS,
    'rg starts',
  );
  scenarios(fixture, ['rg -f pat.txt src'], NOT_PERMITTED, REFUSED);
});

describe('Feature: Bash tail never waits for a file to grow', () => {
  // tail -f, -F and --follow wait for the file to grow until the tool's time limit. Before '--',
  // a word that starts with one '-' or with '+' and holds an f or F, and every abbreviation of
  // --follow, are refused as -f is.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'tail -F src/f.txt',
      'tail --follow src/f.txt',
      'tail src/f.txt --follow',
      'tail -2f src/f.txt',
      'tail +2f src/f.txt',
      'tail +f src/f.txt',
      'tail -cf src/f.txt',
      'tail -lf src/f.txt',
      'tail -bf src/f.txt',
      'tail -3F src/f.txt',
      'tail -q +2f src/f.txt',
      'tail -nf src/f.txt',
      'tail -fn 2 src/f.txt',
      'tail --f src/f.txt',
      'tail --fo src/f.txt',
      'tail --follow=name src/f.txt',
      'tail --fol=descriptor src/f.txt',
      'tail -n 2 -3f src/f.txt',
      'tail -r -3f src/f.txt',
      'tail -n 1 +3f src/f.txt',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  // After '--' every word is a file name; -f alone is refused in every program, there too.
  scenarios(
    fixture,
    [
      'tail -n 5 src/f.txt',
      'tail -c +5 x',
      'tail -c +5 src/f.txt',
      'tail -n +5 src/f.txt',
      'tail -- -F',
      'tail -- +2f',
      'tail src/f.txt',
      'tail -5 src/f.txt',
      'tail -q src/f.txt',
    ],
    RUNS,
    'tail starts',
  );
  scenarios(fixture, ['tail -f src/f.txt', 'tail -- -f'], NOT_PERMITTED, REFUSED);
});

describe('Feature: Bash uniq never gets an output operand', () => {
  // uniq INPUT OUTPUT opens OUTPUT for writing before it reads a line. GNU uniq takes options after
  // its operands; Apple's uniq stops at INPUT, so the word after it is OUTPUT there, and any word
  // after the first operand is refused.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'uniq src/a.js -c',
      'uniq src/a.js -',
      'uniq src/a.js --',
      'uniq -c src/a.js -u',
      'uniq -c src/a.js -- -',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  scenarios(fixture, ['uniq -c src/a.js', 'uniq -- -x', 'uniq src/a.js'], RUNS, 'uniq starts');
  scenarios(fixture, ['uniq - new.txt', 'uniq -f 1 src/a.js'], NOT_PERMITTED, REFUSED);
});

describe('Feature: Bash wc never gets a libxo option', () => {
  // Apple's wc hands its words to libxo, which takes --libxo from any word, after '--' too, and
  // loads encoder plug-ins by name; a wc word that starts with --libxo is refused.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'wc --libxo=json src/a.js',
      'wc -- --libxo=json',
      'wc -l src/a.js --libxo json',
      'wc --libxo=encoder=../../x src/a.js',
      'wc --libxo:W src/a.js',
      'wc --libxo json src/a.js',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
  scenarios(fixture, ['wc -l src/a.js'], RUNS, 'the program starts');
  scenarios(fixture, ['wc --files0-from=src/list'], NOT_PERMITTED, REFUSED);
});

describe('Feature: Bash gives no program a libxo word', () => {
  // libxo takes a word that starts with --libxo from any word a program linked to it hands it,
  // after '--' too, and loads encoder plug-ins by name; Apple's ls and other base programs link it.
  // Such a word is refused for every program, as the command line refuses it.
  const fixture = useFixture();
  scenarios(
    fixture,
    [
      'ls --libxo=json src',
      'cat --libxo src/a.js',
      'grep --libxo x src',
      'head -- --libxo src/a.js',
      'git grep -e --libxo',
    ],
    NOT_PERMITTED,
    REFUSED,
  );
});
