'use strict';

/**
 * The Workbench's Bash tool and a word that starts with one slash or backslash. On Windows the
 * checks read such a word as a Win32 program does: rooted on a drive, the reviewed root's for the
 * containment check and the Workbench process's own for the walk that follows links (openedPath).
 * A program built on the MSYS2 runtime (Git for Windows' cat, grep, sort and the rest of its
 * usr/bin) reads a slash-leading word through its own mount table instead: /c/x is C:\x, /tmp the
 * user's temporary folder, / the Git installation (measured in tests/test_agent_tools_rooted_words.py).
 * Every corpus command goes through executeTool with the root given as text: every file-system call
 * is answered by a stand-in on the text alone, so nothing is looked up at a drive root, and execFile
 * is a recorder, so no program starts.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { loadRecordedTools } = require('./helpers/tools-recorder.cjs');
const fs = require('node:fs');
const path = require('node:path');

const WINDOWS = process.platform === 'win32';

/** A private copy of tools.cjs whose execFile is a recorder, so no command really runs. */
const loadToolsWithFakeExecFile = () => loadRecordedTools({ stdout: 'fake-output\n', raw: true });

/**
 * Runs fn with every file-system call the tools make answered on the text alone and never made:
 * existsSync is true only for a path in `present` (compared resolved and in lower case) once the
 * stand-in links in `links` (such a key mapped to an absolute target) are followed, lstat finds
 * such a link, a path in `present` and every folder that holds one (as no link), and nothing else,
 * stat finds nothing, realpath gives the resolved text with the links followed, readlink gives a
 * link's target and fails the test for anything else, and a folder lists (fs.promises.readdir, the
 * walk for a link out of the folder that git status, git ls-files and git grep wait for) the names
 * in it that lead to a path in `present` or are such a link, so no row lists a real drive.
 */
async function withTextFileSystem(present, fn, links = new Map()) {
  const names = ['existsSync', 'realpathSync', 'statSync', 'lstatSync', 'readlinkSync'];
  const originals = Object.fromEntries(names.map(name => [name, fs[name]]));
  const key = p => path.resolve(String(p)).toLowerCase();
  const missing = p => {
    throw Object.assign(new Error(`ENOENT: answered on text: ${p}`), { code: 'ENOENT' });
  };
  const realpath = p => {
    let current = path.resolve(String(p));
    for (let hops = 0; hops <= 32; hops += 1) {
      const folded = current.toLowerCase();
      const link = [...links.keys()].find(
        name => folded === name || folded.startsWith(`${name}${path.sep}`),
      );
      if (link === undefined) return current;
      current = path.resolve(links.get(link) + current.slice(link.length));
    }
    return assert.fail('the stand-in links loop');
  };
  fs.existsSync = p => present.has(key(realpath(p)));
  fs.realpathSync = realpath;
  fs.realpathSync.native = fs.realpathSync;
  fs.statSync = missing;
  const holds = folded =>
    [...present].some(
      file =>
        file === folded || file.startsWith(folded.endsWith(path.sep) ? folded : folded + path.sep),
    );
  fs.lstatSync = p => {
    if (links.has(key(p))) return { isSymbolicLink: () => true };
    return holds(key(p)) ? { isSymbolicLink: () => false } : missing(p);
  };
  fs.readlinkSync = p => (links.has(key(p)) ? links.get(key(p)) : assert.fail(`readlink ${p}`));
  const readdir = fs.promises.readdir;
  fs.promises.readdir = async folder => {
    const start = key(folder).replace(/[\\/]$/, '') + path.sep;
    const listed = [...present, ...links.keys()].filter(file => file.startsWith(start));
    return [...new Set(listed.map(file => file.slice(start.length).split(path.sep)[0]))].map(
      name => ({
        name,
        isSymbolicLink: () => links.has(start + name),
        isDirectory: () => !links.has(start + name) && holds(start + name + path.sep),
      }),
    );
  };
  try {
    return await fn();
  } finally {
    Object.assign(fs, originals);
    fs.promises.readdir = readdir;
  }
}

const VERDICTS = new Map([
  ['fake-output\n', 'runs'],
  ['Tool error: Command path is outside the repository', 'outside'],
  ['Tool error: Command path escapes through a symlink', 'escapes'],
  ['Error: command not permitted; use one read-only command without shell operators', 'denied'],
]);

// The drive of the Workbench process's own folder, and another one: the walk reads a rooted word on
// the first, so a drive root there and one elsewhere get different verdicts today.
const DRIVE = WINDOWS ? path.parse(process.cwd()).root.slice(0, 2).toUpperCase() : 'C:';
const OTHER = DRIVE === 'Q:' ? 'R:' : 'Q:';
const ROOTS = {
  ordinary: `${DRIVE}\\tl-fake\\repo`,
  drive: `${DRIVE}\\`,
  other: `${OTHER}\\`,
};

/**
 * The corpus: [command, verdict at an ordinary folder on the process's drive, at that drive's root,
 * at another drive's root]. {drive} and {other} stand for the two drive letters.
 */
const CORPUS = [
  // A word judged as a path that starts with one slash or backslash is refused at every root: an
  // MSYS2 program opens a slash-leading word through its mount table (/c is drive C, /tmp the
  // user's temporary folder, / the Git installation, /dev and /proc virtual trees), not where the
  // check reads it. Before the rule the root of the process's drive took each of these as a path
  // inside it, and another drive's root refused it as a link escape.
  ['cat /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['head -n 1 /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['cat /tmp/x', 'outside', 'outside', 'outside'],
  ['cat /dev/clipboard', 'outside', 'outside', 'outside'],
  ['cat /proc/version', 'outside', 'outside', 'outside'],
  ['ls /', 'outside', 'outside', 'outside'],
  ['ls /c', 'outside', 'outside', 'outside'],
  ['ls -la /tmp', 'outside', 'outside', 'outside'],
  ['ls /usr/bin', 'outside', 'outside', 'outside'],
  ['cat /etc/passwd', 'outside', 'outside', 'outside'],
  ['cat /mingw64/etc/gitconfig', 'outside', 'outside', 'outside'],
  ['tail -n 5 /c/Users/me/notes.txt', 'outside', 'outside', 'outside'],
  ['wc -c /dev/null', 'outside', 'outside', 'outside'],
  ['cut -c1-5 /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['head -c 100 /usr/bin/cat', 'outside', 'outside', 'outside'],
  ['grep -n x /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['grep -rn TODO /', 'outside', 'outside', 'outside'],
  ['rg x /c/Windows', 'outside', 'outside', 'outside'],
  ['file /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['stat /c', 'outside', 'outside', 'outside'],
  ['basename /c/x', 'outside', 'outside', 'outside'],
  ['dirname /c/x', 'outside', 'outside', 'outside'],
  ['sort /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['uniq /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['find / -name win.ini', 'outside', 'outside', 'outside'],
  ['find /c -maxdepth 1', 'outside', 'outside', 'outside'],
  ['find src -newer /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['cat src/a.js /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['cat -- /c/Windows/win.ini', 'outside', 'outside', 'outside'],
  // Quoted forms, a doubled slash inside the word, a lone slash and a slash-dot.
  ["cat '/c/Windows/win.ini'", 'outside', 'outside', 'outside'],
  ['cat "/c/Windows/win.ini"', 'outside', 'outside', 'outside'],
  ['cat /c//Windows/win.ini', 'outside', 'outside', 'outside'],
  ["cat '/'", 'outside', 'outside', 'outside'],
  ['cat /.', 'outside', 'outside', 'outside'],
  // A slash first and backslashes after it: an MSYS2 program reads /c\Windows as /c/Windows.
  [String.raw`cat '/c\Windows\win.ini'`, 'outside', 'outside', 'outside'],
  // A backslash first: read as a path when it holds a slash or names something that exists.
  [String.raw`cat '\c/Windows/win.ini'`, 'outside', 'outside', 'outside'],
  [String.raw`cat '\Windows\win.ini'`, 'outside', 'outside', 'outside'],
  [String.raw`ls '\'`, 'outside', 'outside', 'outside'],
  // The rooted spelling of a path inside the ordinary folder (on its drive): an agent writes the
  // relative path (src/a.js) or the path with its drive letter ({drive}/tl-fake/repo/src/a.js).
  ['cat /tl-fake/repo/src/a.js', 'outside', 'outside', 'outside'],
  ['head -n 1 /tl-fake/repo/src/a.js', 'outside', 'outside', 'outside'],
  [String.raw`cat '\tl-fake\repo\src\a.js'`, 'outside', 'outside', 'outside'],
  // Values: separate and attached ones are judged as paths when they hold a slash, search patterns
  // and globs included.
  ["grep -rn '/api/v1' src", 'outside', 'outside', 'outside'],
  ['grep -e /api src', 'outside', 'outside', 'outside'],
  ['grep -e/api src', 'outside', 'outside', 'outside'],
  ['grep --regexp=/api src', 'outside', 'outside', 'outside'],
  ['grep -- /api src', 'outside', 'outside', 'outside'],
  ["rg -g '/x' x .", 'outside', 'outside', 'outside'],
  ['rg --glob=/x x .', 'outside', 'outside', 'outside'],
  ['sort --random-source=/c/Windows/win.ini src/a.js', 'outside', 'outside', 'outside'],
  ['cut -d/ -f2 src/a.js', 'outside', 'outside', 'outside'],
  ['cut -d / -f2 src/a.js', 'outside', 'outside', 'outside'],
  ["find . -path '/x'", 'outside', 'outside', 'outside'],
  // Words that are not paths, or name no rooted place.
  [String.raw`cat '\c\Windows\win.ini'`, 'runs', 'runs', 'runs'],
  [String.raw`grep '\d+' src/a.js`, 'runs', 'runs', 'runs'],
  [String.raw`grep '\bfoo' src`, 'runs', 'runs', 'runs'],
  // find.exe expands the wildcard itself, so no find word may hold one on Windows.
  ["find . -name '*.py'", 'denied', 'denied', 'denied'],
  ['cat src/a.js', 'runs', 'runs', 'runs'],
  ['cat ./src/a.js', 'runs', 'runs', 'runs'],
  ['cat {other}/Windows/win.ini', 'outside', 'outside', 'runs'],
  ['cat {drive}/src/a.js', 'outside', 'runs', 'outside'],
  ['cat {drive}/tl-fake/repo/src/a.js', 'runs', 'runs', 'outside'],
  ['cat //host.invalid/share/x', 'outside', 'outside', 'outside'],
  [String.raw`cat '\\host.invalid\share\x'`, 'outside', 'outside', 'outside'],
  // git reads a rooted word the Win32 way, as the containment check does (the measurement).
  ['git log -- /src/a.js', 'outside', 'runs', 'escapes'],
  // A rooted part right after a letter and its colon is judged as that drive's path, where git
  // reads it (colonPathParts): HEAD:/x as D:/x, inside the root only at the root of drive D:, so
  // the verdict there follows the drive of the process's folder (C: on most machines, D: on
  // GitHub's Windows runner). After any other character the part is rooted and refused everywhere.
  ['git show HEAD:/x', 'outside', DRIVE === 'D:' ? 'runs' : 'outside', 'outside'],
  ['git show HEAD~0:/x', 'outside', 'outside', 'outside'],
  ['git show x{drive}/x', 'outside', 'runs', 'outside'],
  ['git show x{other}/x', 'outside', 'outside', 'runs'],
  ['git ls-files /c/x', 'outside', 'runs', 'escapes'],
  ['git status /', 'outside', 'runs', 'escapes'],
  ['git diff -- /tl-fake/repo/src/a.js', 'runs', 'runs', 'escapes'],
  ['git blame /src/a.js', 'outside', 'runs', 'escapes'],
  ['git rev-parse --show-toplevel', 'runs', 'runs', 'runs'],
  ['git ls-tree HEAD /x', 'outside', 'runs', 'escapes'],
  ['git describe', 'runs', 'runs', 'runs'],
  ['git shortlog -- /x', 'outside', 'runs', 'escapes'],
  ['git grep -n /api', 'outside', 'runs', 'escapes'],
  ['git rev-list HEAD -- /x', 'outside', 'runs', 'escapes'],
  ['git check-ignore /x', 'outside', 'runs', 'escapes'],
  // A relative word whose '..' goes above the drive root: the checks stop each '..' there, as Win32
  // does (path.resolve, and openedPath through path.dirname of a drive root), while an MSYS2
  // program climbs to / (its installation) and goes on from there (../c/x is C:\x, ../tmp the
  // user's temporary folder).
  // So a non-git program's path word may not climb above the drive or share root, at any root.
  ['cat ../c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['cat src/../../c/Users/me/.ssh/id_rsa', 'outside', 'outside', 'outside'],
  ['ls ..', 'outside', 'outside', 'outside'],
  ['find .. -name x', 'outside', 'outside', 'outside'],
  ['cat ../tmp/x', 'outside', 'outside', 'outside'],
  ['cat ../dev/clipboard', 'outside', 'outside', 'outside'],
  ['head -n 1 ../../../c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['grep -rn x ../c/Users', 'outside', 'outside', 'outside'],
  ['cat ..//c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ["cat '../c/Windows/win.ini'", 'outside', 'outside', 'outside'],
  ['wc -l ./../c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['grep --file=../c/Windows/win.ini x src', 'outside', 'outside', 'outside'],
  ['grep --file=/c/Windows/win.ini x src', 'outside', 'outside', 'outside'],
  [String.raw`cat '..\c\Windows\win.ini'`, 'outside', 'outside', 'outside'],
  // A tail of this cluster is the rooted word /c/x, refused already by the rule above.
  ['grep -e../c/x src', 'outside', 'outside', 'outside'],
  // Climbing above the drive and coming back down to the folder (inside it on Win32's reading) is
  // refused at an ordinary folder too: an agent writes the relative path, src/a.js.
  ['cat ../../../../tl-fake/repo/src/a.js', 'outside', 'outside', 'outside'],
  [String.raw`cat '..\..\..\..\tl-fake\repo\src\a.js'`, 'outside', 'outside', 'outside'],
  // A drive-relative word (a drive letter and a colon with no separator after it) is read from a
  // per-drive working folder, and the checks, a Win32 program and an MSYS2 program do not read it
  // alike; nobody writes one honestly, so for a program other than git it is refused at every
  // root, a search pattern spelled so included. An agent writes the path relative to the folder
  // (src/a.js) or with a separator after the colon ({drive}/src/a.js), and a pattern in brackets.
  ['cat {drive}../c/x', 'outside', 'outside', 'outside'],
  ['cat {drive}src/../../c/x', 'outside', 'outside', 'outside'],
  ['cat {drive}..', 'outside', 'outside', 'outside'],
  ['cat {other}../c/x', 'outside', 'outside', 'outside'],
  ['cat {drive}../../../tl-fake/repo/src/a.js', 'outside', 'outside', 'outside'],
  ['cat {drive}x', 'outside', 'outside', 'outside'],
  ['cat {other}x', 'outside', 'outside', 'outside'],
  ['cat {drive}src/a.js', 'outside', 'outside', 'outside'],
  ['cat {other}src/a.js', 'outside', 'outside', 'outside'],
  [String.raw`cat '{drive}..\c\x'`, 'outside', 'outside', 'outside'],
  ['ls {drive}', 'outside', 'outside', 'outside'],
  ["grep -rn 'a:hover' src", 'outside', 'outside', 'outside'],
  ["find . -name 'x:y'", 'outside', 'outside', 'outside'],
  ["grep -rn '[a]:hover' src", 'runs', 'runs', 'runs'],
  // git reads a drive-relative word the Win32 way, as the checks do (the measurement).
  ['git log -- {drive}../c/x', 'outside', 'outside', 'outside'],
  // A value attached to an option is judged as a path too, the climbing rule included: at the
  // drive's root this one's walk is ..\c\x (the root's own drive dropped).
  ['grep --file={drive}../c/x x src', 'outside', 'outside', 'outside'],
  ['grep --file={other}x x src', 'runs', 'runs', 'runs'],
  // After '--' a word that starts with '-' is an operand the program opens: pathOperands judges the
  // whole argument too, so one that climbs out of the folder is refused at every root.
  ['cat -- -x/../../c/Windows/win.ini', 'outside', 'outside', 'outside'],
  ['cat -- -x/../../../Windows/win.ini', 'outside', 'outside', 'outside'],
  ['grep -rn x -- -x/../../c/Users', 'outside', 'outside', 'outside'],
  ['head -n 1 -- -n/../../c/x', 'outside', 'outside', 'outside'],
  // A tail of this cluster is the rooted word /a.js, refused by the rule above.
  ['cat -- -x/a.js', 'outside', 'outside', 'outside'],
  // git's options are judged too, every tail of a cluster included (/../../c/x is read the Win32
  // way, as the other rooted words given to git).
  ['git log -- -x/../../c/x', 'outside', 'runs', 'escapes'],
  // The same with backslashes, naming nothing that exists (its tail ..\..\nothere climbs, read the
  // Win32 way, as the command line reads the whole word); and a git word that does not start with
  // '-', with backslashes and no slash, naming nothing that exists: not judged (no tail, no shape).
  [String.raw`git log -- '-x\..\..\nothere'`, 'outside', 'runs', 'runs'],
  [String.raw`git log -- 'src\..\..\nothere'`, 'runs', 'runs', 'runs'],
  // A dash-leading word that climbs with backslashes: a tail of its cluster (..\..\outside.txt)
  // climbs, after '--' or before it, whether or not the file it names exists.
  [String.raw`cat -- '-x\..\..\outside.txt'`, 'outside', 'outside', 'outside'],
  [String.raw`head -n 1 -- '-nope\..\..\outside.txt'`, 'outside', 'outside', 'outside'],
  [String.raw`grep -rn x -- '-x\..\..\..\Windows\win.ini'`, 'outside', 'outside', 'outside'],
  [String.raw`cat '-x\..\..\outside.txt'`, 'outside', 'outside', 'outside'],
  [String.raw`cat -- '-x\..\..\..\Windows\nothing.ini'`, 'outside', 'outside', 'outside'],
  [String.raw`grep -rnF '-e..\..\..\x' src`, 'outside', 'outside', 'outside'],
  // A dash-leading word without a separator that is a link out of the folder exists, so it is
  // judged, and the walk that follows links finds where it leads, as for the word without the dash.
  ['cat -- -lnk', 'escapes', 'escapes', 'escapes'],
  ['ls -- -lnk', 'escapes', 'escapes', 'escapes'],
  ['find . -newer -lnk', 'escapes', 'escapes', 'escapes'],
  ['wc -l -- -lnk', 'escapes', 'escapes', 'escapes'],
  ['grep -rn x -- -lnk', 'escapes', 'escapes', 'escapes'],
  ['ls -- -up', 'escapes', 'escapes', 'escapes'],
  ['cat lnk', 'escapes', 'escapes', 'escapes'],
  ['git log -- -lnk', 'escapes', 'escapes', 'escapes'],
  // An option word spelled like such a link is judged too; one spelled like a file inside the
  // folder (a file named -n) runs.
  ['ls -lnk', 'escapes', 'escapes', 'escapes'],
  ['grep -n x src', 'runs', 'runs', 'runs'],
  // Dash-leading words inside the folder, and options. The tails of '-x\a.js' name nothing that
  // exists and hold no slash, so none is judged; one of '-x\..\src\a.js' (..\src\a.js) leaves the
  // folder, as do the tails /../src/a.js (rooted) of -x/../src/a.js and ../../x of -e../../x.
  [String.raw`cat -- '-x\a.js'`, 'runs', 'runs', 'runs'],
  [String.raw`cat -- '-x\..\src\a.js'`, 'outside', 'outside', 'outside'],
  ['cat -- -notes', 'runs', 'runs', 'runs'],
  ['cat -- -x/../src/a.js', 'outside', 'outside', 'outside'],
  ['grep -e../../x src', 'outside', 'outside', 'outside'],
  ['ls -la src', 'runs', 'runs', 'runs'],
  ['grep -rn -i -e TODO -- src', 'runs', 'runs', 'runs'],
  ['grep -rn --regexp=../../../etc/passwd tests', 'outside', 'outside', 'outside'],
  ['grep -rnF -e/../../ src', 'outside', 'outside', 'outside'],
  // git reads '..' the Win32 way, as the checks do (the measurement).
  ['git log -- ../c/x', 'outside', 'runs', 'runs'],
  ['git ls-files ..', 'outside', 'runs', 'runs'],
];

// Words whose Win32 reading the stand-in answers as present: a backslash-leading word without a
// slash is taken as a path only when it names something that exists.
const PRESENT = {
  [String.raw`cat '\Windows\win.ini'`]: [String.raw`\Windows\win.ini`],
  [String.raw`ls '\'`]: ['\\'],
  [String.raw`cat '\tl-fake\repo\src\a.js'`]: [String.raw`\tl-fake\repo\src\a.js`],
  // A drive's root exists.
  'cat {drive}..': [`${DRIVE}..`],
  'ls {drive}': [DRIVE],
  // The file a dash-leading word climbs to with backslashes exists (outside the folder), and so do
  // the files inside it; the others name nothing.
  [String.raw`cat -- '-x\..\..\outside.txt'`]: [String.raw`-x\..\..\outside.txt`],
  [String.raw`head -n 1 -- '-nope\..\..\outside.txt'`]: [String.raw`-nope\..\..\outside.txt`],
  [String.raw`grep -rn x -- '-x\..\..\..\Windows\win.ini'`]: [
    String.raw`-x\..\..\..\Windows\win.ini`,
  ],
  [String.raw`cat '-x\..\..\outside.txt'`]: [String.raw`-x\..\..\outside.txt`],
  [String.raw`cat -- '-x\a.js'`]: [String.raw`-x\a.js`],
  [String.raw`cat -- '-x\..\src\a.js'`]: [String.raw`-x\..\src\a.js`],
  'cat -- -notes': ['-notes'],
  // A file named -n inside the folder.
  'grep -n x src': ['-n'],
};

// A file outside every root of the corpus, on a third drive.
const THIRD = ['T:', 'U:', 'V:'].find(drive => drive !== DRIVE && drive !== OTHER);
const OUTSIDE_FILE = `${THIRD}\\tl-fake\\outside.txt`;
// Words the stand-in answers as links to OUTSIDE_FILE, which exists.
const LINKS = {
  'cat -- -lnk': ['-lnk'],
  'ls -- -lnk': ['-lnk'],
  'find . -newer -lnk': ['-lnk'],
  'wc -l -- -lnk': ['-lnk'],
  'grep -rn x -- -lnk': ['-lnk'],
  'cat lnk': ['lnk'],
  'git log -- -lnk': ['-lnk'],
  'ls -lnk': ['-lnk'],
};
// The folder that holds OUTSIDE_FILE, and the words the stand-in answers as links to it.
const OUTSIDE_FOLDER = `${THIRD}\\tl-fake`;
const FOLDER_LINKS = { 'ls -- -up': ['-up'] };

// Words that climb above a share root, handed to the functions that decide on text.
const SHARE_CLIMBING_WORDS = [
  '../c/Windows/win.ini',
  'src/../../c/x',
  '..',
  '../tmp/x',
  '../dev/clipboard',
  String.raw`..\c\x`,
];

const spelled = command => command.replace('{drive}', DRIVE).replace('{other}', OTHER);

async function verdict(root, command) {
  const { tools, calls } = loadToolsWithFakeExecFile();
  const key = word => path.resolve(tools.windowsReading(root, word).form).toLowerCase();
  const present = new Set((PRESENT[command] || []).map(key));
  const links = new Map();
  for (const [table, target] of [
    [LINKS, OUTSIDE_FILE],
    [FOLDER_LINKS, OUTSIDE_FOLDER],
  ]) {
    for (const word of table[command] || []) {
      links.set(key(word), target);
      present.add(target.toLowerCase());
    }
  }
  const result = await withTextFileSystem(
    present,
    () => tools.executeTool('Bash', { command: spelled(command) }, root),
    links,
  );
  assert.ok(VERDICTS.has(result), `${command}: ${result}`);
  assert.equal(calls.length, VERDICTS.get(result) === 'runs' ? 1 : 0, command);
  return VERDICTS.get(result);
}

// The one table of the rows where the two runtimes still differ on purpose, each with its reason;
// tests/test_agent_tools_rooted_words.py reads it too.
const DIFFERENCES = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '..', '..', 'tests', 'fixtures', 'bash-word-runtime-differences.json'),
    'ascii',
  ),
);

describe('Feature: on Windows the Bash tool reads a rooted word at any reviewed root', () => {
  it(
    'Scenario: Given the table of runtime differences when it is read then each row is a ' +
      'Workbench corpus row with its verdicts and the runtimes differ there',
    () => {
      const corpus = new Map(CORPUS.map(([command, ...verdicts]) => [command, verdicts]));
      assert.ok(DIFFERENCES.rows.length > 0);
      for (const row of DIFFERENCES.rows) {
        assert.deepEqual(corpus.get(row.workbench), row.workbenchVerdicts, row.workbench);
        const [ordinary, drive] = row.commandLineVerdicts;
        const [wbOrdinary, wbDrive, wbOther] = row.workbenchVerdicts;
        const pairs = [
          [ordinary, wbOrdinary],
          [drive, wbDrive],
          [drive, wbOther],
        ];
        assert.ok(
          pairs.some(([mine, theirs]) => (mine === 'runs') !== (theirs === 'runs')),
          row.workbench,
        );
        assert.ok(row.reason.trim(), row.workbench);
      }
    },
  );

  it('Scenario: Given the corpus when it is counted then it holds sixty commands and every program the parser allows', () => {
    const { tools } = loadToolsWithFakeExecFile();
    assert.ok(CORPUS.length >= 60);
    assert.equal(new Set(CORPUS.map(([command]) => command)).size, CORPUS.length);
    const programs = new Set(
      CORPUS.map(([command]) => tools.parseReadCommand(spelled(command))?.program),
    );
    for (const program of [
      'find',
      'grep',
      'rg',
      'cat',
      'head',
      'tail',
      'wc',
      'ls',
      'file',
      'stat',
      'basename',
      'dirname',
      'sort',
      'uniq',
      'cut',
      'git',
    ])
      assert.ok(programs.has(program), program);
  });

  it(
    'Scenario: Given each corpus command when Bash checks it at an ordinary folder, at the root ' +
      "of the process's drive and at another drive's root, each given as text, then the verdicts " +
      'are as recorded',
    async t => {
      if (!WINDOWS) {
        t.skip('the Windows path rules apply only on Windows');
        return;
      }
      for (const [command, ordinary, drive, other] of CORPUS) {
        assert.deepEqual(
          [
            await verdict(ROOTS.ordinary, command),
            await verdict(ROOTS.drive, command),
            await verdict(ROOTS.other, command),
          ],
          [ordinary, drive, other],
          command,
        );
      }
    },
  );

  it(
    'Scenario: Given a rooted word and a share root given as text when the deciding functions ' +
      'read it then the word lands inside the share on its text and the rule refuses it there',
    t => {
      if (!WINDOWS) {
        t.skip('inside() compares Windows paths only on Windows');
        return;
      }
      // verifyCommandPaths takes the root only through calls that look up the file system, so the
      // share root is given to the two functions that decide on text: windowsReading and inside.
      const { tools } = loadToolsWithFakeExecFile();
      // A share's root as realpath writes it and as git rev-parse --show-toplevel prints it.
      for (const root of ['\\\\host.invalid\\share\\', '//host.invalid/share/']) {
        for (const word of [
          '/c/Windows/win.ini',
          '/tmp/x',
          '/dev/clipboard',
          '/proc/version',
          '/usr/bin',
          '/c',
          '/c//Windows/win.ini',
          String.raw`/c\Windows\win.ini`,
          String.raw`\c/Windows/win.ini`,
        ]) {
          const { form } = tools.windowsReading(root, word);
          // The containment check alone would take the word as a path inside the share (as it did
          // before the rule); the rule, which verifyCommandPaths asks first, refuses it.
          assert.ok(tools.inside(path.resolve(root), path.resolve(root, form)), `${root} ${word}`);
          assert.equal(tools.windowsRootedWithoutDrive(word), true, `${root} ${word}`);
        }
      }
    },
  );

  it(
    'Scenario: Given a word that climbs above a share root given as text when the deciding ' +
      'functions read it then the word lands inside the share on its text',
    t => {
      if (!WINDOWS) {
        t.skip('inside() compares Windows paths only on Windows');
        return;
      }
      // As above, the share root goes only to the functions that decide on text: windowsReading,
      // path.resolve from an absolute root, and inside.
      const { tools } = loadToolsWithFakeExecFile();
      for (const root of ['\\\\host.invalid\\share\\', '//host.invalid/share/']) {
        for (const word of SHARE_CLIMBING_WORDS) {
          const { form, walk } = tools.windowsReading(root, word);
          const base = path.resolve(root);
          // '..' stops at the share's root, so the form and the walk land inside it, where an MSYS2
          // program climbs above the share (to another share of the same host, believed, not run);
          // the rule, which verifyCommandPaths asks first, refuses it.
          assert.ok(tools.inside(base, path.resolve(base, form)), `${root} ${word}`);
          assert.ok(tools.inside(base, path.resolve(base, walk)), `${root} ${word}`);
          assert.equal(tools.windowsClimbsAboveVolume(root, word), true, `${root} ${word}`);
        }
      }
    },
  );

  it(
    'Scenario: Given a root and a word given as text when it is asked whether the word climbs ' +
      'above the volume then only a dot-dot past the drive or share root counts, on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      const share = '\\\\host.invalid\\share\\';
      const rows = [
        ['Q:\\', '..', true],
        ['Q:/', '../c/x', true],
        ['Q:\\', 'src/../../c/x', true],
        ['Q:\\', String.raw`..\c\x`, true],
        ['Q:\\', './../x', true],
        ['Q:\\', 'src/..', false],
        ['Q:\\', './src/../x', false],
        ['Q:\\', 'src/a.js', false],
        ['Q:\\', '..x', false],
        ['Q:\\', '...', false],
        ['Q:\\', '/..', false],
        ['Q:\\', String.raw`\..`, false],
        ['Q:\\', 'C:/../x', false],
        ['Q:\\', 'Q:..', false],
        ['C:\\tl-fake\\repo', '../../x', false],
        ['C:\\tl-fake\\repo', '../../../x', true],
        ['C:\\tl-fake\\repo', String.raw`..\..\..\x`, true],
        ['C:\\tl-fake\\repo', 'src/../../../../x', true],
        [share, '..', true],
        ['//host.invalid/share/', '../c/x', true],
        [`${share}repo`, '../x', false],
        ['//host.invalid/share/repo', '../../x', true],
      ];
      for (const [root, word, climbs] of rows)
        assert.equal(tools.windowsClimbsAboveVolume(root, word), climbs, `${root} ${word}`);
    },
  );

  it(
    'Scenario: Given a word when it is asked whether it is rooted without a drive then only one ' +
      'leading slash or backslash counts, on every system',
    () => {
      const { tools } = loadToolsWithFakeExecFile();
      for (const word of ['/', '/c', '/tmp/x', String.raw`\x`, String.raw`/c\x`, String.raw`\c/x`])
        assert.equal(tools.windowsRootedWithoutDrive(word), true, word);
      for (const word of [
        'C:/Windows/win.ini',
        String.raw`c:\x`,
        'Q:',
        'Q:x',
        'src/a.js',
        './src',
        '-e/api',
        '--glob=/x',
        '//host.invalid/share/x',
        String.raw`\\host.invalid\share\x`,
        '',
      ])
        assert.equal(tools.windowsRootedWithoutDrive(word), false, word);
    },
  );
});
