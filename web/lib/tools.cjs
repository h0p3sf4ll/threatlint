'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { parse } = require('shell-quote');
const { Minimatch, braceExpand } = require('minimatch');
const { keepAbsolutePath, withProgramSearch } = require('./program-search.cjs');
const {
  WINDOWS_DRIVE,
  isWindowsDevice,
  msysName,
  windowsReading,
  windowsReadings,
  windowsDriveRelative,
} = require('./windows-paths.cjs');
const execFileAsync = promisify(execFile);

const GIT_COMMANDS = new Set([
  'log',
  'show',
  'ls-files',
  'status',
  'diff',
  'blame',
  'rev-parse',
  'ls-tree',
  'describe',
  'shortlog',
  'grep',
  'rev-list',
  'check-ignore',
]);
const READ_COMMANDS = new Set([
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
]);
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', '__pycache__', 'release']);

/**
 * A text with the letters A to Z in lower case and every other character as it is: the one
 * folding of names every Windows volume is sure to make. A volume compares names with a table of
 * its own, written when it was formatted, and JavaScript's toLowerCase folds more than any of
 * them: it reads U+212A (KELVIN SIGN) as k, U+212B as U+00E5 and U+2126 as U+03C9, which a volume
 * keeps apart, so two names it calls equal can be two folders.
 */
const lettersFolded = text => text.replace(/[A-Z]+/g, letters => letters.toLowerCase());

/**
 * Whether `candidate` is `root` or a path in it, on their text. On Windows path.relative compares
 * the two with toLowerCase, so it takes a folder beside the root whose name differs from the
 * root's by such a character for the root itself (C:\work\to<U+212A> for C:\work\tok), and every
 * check then judged a path into that folder as inside the root. So there the candidate must also
 * spell the root's own path, with only the letters A to Z in either case (lettersFolded). A root
 * spelled with another letter in another case is therefore outside, which refuses a word that
 * the system would open in the root; no check can know the volume's own table.
 */
function inside(root, candidate) {
  const relative = path.relative(root, candidate);
  if (
    relative !== '' &&
    (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative))
  )
    return false;
  if (process.platform !== 'win32') return true;
  const base = path.resolve(root);
  return lettersFolded(path.resolve(candidate).slice(0, base.length)) === lettersFolded(base);
}

/**
 * The most lookups the path checks may make for one command (verifyCommandPaths). A lookup is one
 * name looked up on the file system: lstat, stat, an existence check and readlink each look up one,
 * and realpath every name it walks, as Node looks up each; a call that follows a link also looks up
 * every name of the link's target, counted before it by a walk of its own on Linux and macOS
 * (followLinks, countRealpath) and by the share walk on Windows (linkReachesShare). Each walk makes
 * the lookups it counts and the call it counts for at most as many again, so one command's checks
 * make at most twice the bound's lookups; the names of a call's own path count by its text. The
 * root's own realpath, which the checks keep for the command, counts one each time it is asked
 * again. Text counts too: every 1,024 characters of a word, an attached value or a part after a
 * colon that a check reads, and of a path it looks up, count one more, since reading every tail of
 * a long short-option cluster took seconds before any lookup. The honest commands of the review
 * corpus make at most 150, and at most 260 on Windows, where a walk that ends at a missing name
 * asks that name with .lnk too, and a last name with .exe before it (triedNames). A command that
 * needs more is refused with the outside refusal before the lookup that would pass the bound, so
 * no check is cut short and no command runs unchecked. agent_tools.py _PATH_LOOKUP_LIMIT is the same.
 *
 * The count depends only on the command's text and on what lies in the root: no counted walk looks
 * up a name outside the root (onRootPath). Outside it the checks look up one name only, on Windows:
 * the first name outside the root of a word without '/' that leaves the root on its own text, with
 * one lstat, counted whatever it answers (looksLikePath), and nothing beyond it; where the word has
 * two readings (windowsReadings), that name in each; and where that name is missing, the names an
 * MSYS2 program tries for it (triedNames): the same name with .lnk, and before that with .exe
 * where it is the word's last.
 */
const PATH_LOOKUP_LIMIT = 4096;
const TEXT_PER_LOOKUP = 1024;

/**
 * A command's own count of lookups (PATH_LOOKUP_LIMIT), never shared with another command, with the
 * root's spellings for the tool call (rootSpellings), through which its walks read a link target
 * (throughRootSpelling); a test's own budget has none unless it passes them.
 */
function pathBudget(spellings = () => []) {
  return { used: 0, realRoots: new Map(), spellings };
}

/** The separators of a path's text: '/' on Linux and macOS, either one on Windows. */
const separators = () => (path.sep === '\\' ? /[\\/]/ : /\//);

/**
 * The root's spellings for one tool call, from the root alone and never from a word: the folder as
 * the tool received it, made absolute and normal but not resolved; the realpath the checks use; and
 * on Windows its final path (fs.realpathSync.native), which spells every name as the file system
 * keeps it (no 8.3 short name). On Linux and macOS the folder as received counts only when it holds
 * no '.' or '..' name: there the system applies a '..' after following the links before it, so
 * /x/link/../repo made normal (/x/repo) can name another folder. Given as a function that builds
 * them the first time a walk reads an absolute target outside the root on its text
 * (throughRootSpelling) and keeps them for the call, so a command whose links stay in the root asks
 * nothing more of the file system. They look up the root only and do not depend on the command, so
 * they stay out of its count.
 */
function rootSpellings(given, root) {
  let spellings = null;
  return () => {
    if (spellings) return spellings;
    const found = new Set([root]);
    const names = String(given).split(separators());
    if (process.platform === 'win32' || !names.some(name => name === '.' || name === '..'))
      found.add(path.resolve(String(given)));
    if (process.platform === 'win32') {
      try {
        found.add(fs.realpathSync.native(root));
      } catch {
        // A root whose final path cannot be had keeps its other spellings.
      }
    }
    spellings = [...found].sort((left, right) => right.length - left.length);
    return spellings;
  };
}

/**
 * A link target a counted walk reads, read through the root's spellings on the command's budget: a
 * target that is, by its text, one of them, or starts with one followed by a separator, is the root
 * the checks use followed by the rest of the target, and the walk goes on from there as for any
 * target, counting as before. The text is compared as inside() compares a path with the root (in
 * either case of the letters A to Z on Windows, where either separator counts), as readlink gives it (a \\?\ before a drive
 * path dropped), and never made normal first, since a '..' on a path above the root can land
 * elsewhere than the system lands: a rest that holds '..' is not read so either. Every other target
 * is as read, and so is every target without a budget or with no spelling on it. A target written
 * relative, or inside the root on its text, is as read without asking for the spellings, so a
 * command whose links and realpaths all stay in the root never has them computed.
 */
function throughRootSpelling(budget, root, target) {
  if (!budget?.spellings || !path.isAbsolute(target) || inside(root, target)) return target;
  const fold =
    process.platform === 'win32' ? text => lettersFolded(text.replace(/\//g, '\\')) : text => text;
  const split = separators();
  for (const spelling of budget.spellings()) {
    if (fold(target.slice(0, spelling.length)) !== fold(spelling)) continue;
    const rest = target.slice(spelling.length);
    const joined = split.test(spelling.slice(-1)) || rest === '' || split.test(rest[0]);
    if (!joined || rest.split(split).includes('..')) continue;
    return rest === '' ? root : root + (split.test(rest[0]) ? '' : path.sep) + rest;
  }
  return target;
}

/**
 * Counts `count` lookups and the text they read against a command's budget, before they are made,
 * and refuses the command when they would pass PATH_LOOKUP_LIMIT. Called outside any try block, so
 * the refusal is never read as a missing file. Without a budget (a path given to Read, Grep or
 * Glob) nothing is counted.
 */
function lookUp(budget, count, text = '') {
  if (!budget) return;
  budget.used += count + text.length / TEXT_PER_LOOKUP;
  if (budget.used > PATH_LOOKUP_LIMIT) throw new Error('Command path is outside the repository');
}

/** The names realpath looks up for a path: each of its folders and itself, the drive included. */
const realpathNames = file => path.resolve(file).split(/[\\/]/).filter(Boolean).length;

/**
 * Whether `file` is the root or a folder above it. The root is the realpath the tool was given, so
 * none of these is a link: a counted walk counts each as before and passes it without a lookup.
 *
 * Nothing else outside the root is looked up by a counted walk (followLinks, countRealpath,
 * openedPath, linkReachesShare), so the command's count depends on nothing there, and no padding
 * can be tuned against it to tell from the refusal that answers whether a name out there exists. A
 * walk that would step out of the root after following a link in it (the link's target, or a '..'
 * after it, leads out) refuses the word right there with the refusal of a link that escapes, before
 * any call could follow the link, whatever lies beyond: a word that would come back into the root
 * that way included. A walk that steps out on the word's own text (a '..' above the root, another
 * drive, a path written elsewhere) counts that step, as before, and stops there, and the checks on
 * the text decide the word. No check looks up a name beyond that first name outside the root; on
 * Windows a word without '/' that steps out so is a path only when that name exists (looksLikePath).
 */
const onRootPath = (root, file) => inside(file, root);

/**
 * The most links one counted walk follows on Linux and macOS (followLinks, countRealpath) before the
 * command is refused with the outside refusal: Linux's own limit for one path (macOS stops at 32).
 * On Windows the share walk (linkReachesShare) counts the links instead, up to WINDOWS_LINK_HOPS.
 */
const LINK_HOPS = 40;

/**
 * On Linux and macOS, counts against the command's budget every name the system looks up when it
 * follows `names` from `folder`, a folder with no link on its way, as stat and existsSync follow a
 * path: each name is looked at with lstat, which follows no link, and a link's target is read with
 * readlink and followed in its place, from its root when it is absolute; a '..' goes to the parent
 * of the folder the walk has reached. Each lstat and readlink counts one lookup and the path it
 * reads (lookUp). A walk that follows more than LINK_HOPS links refuses the command with the
 * outside refusal; a name that cannot be looked at ends it, as it ends the system's own walk. It
 * looks up nothing outside `root` (onRootPath), and reads a target spelled through another
 * spelling of the root as the root (throughRootSpelling).
 */
function followLinks(budget, root, folder, names) {
  let current = folder;
  // The names still to follow, the next one last.
  const rest = names.slice().reverse();
  for (let hops = 0; rest.length;) {
    const name = rest.pop();
    if (name === '' || name === '.') continue;
    if (name === '..') {
      current = path.dirname(current);
      continue;
    }
    const next = path.join(current, name);
    lookUp(budget, 1, next);
    if (onRootPath(root, next)) {
      current = next;
      continue;
    }
    if (!inside(root, next)) {
      if (hops) throw new Error('Command path escapes through a symlink');
      return;
    }
    let link;
    try {
      link = fs.lstatSync(next).isSymbolicLink();
    } catch {
      return;
    }
    if (!link) {
      current = next;
      continue;
    }
    lookUp(budget, 1, next);
    let target;
    try {
      // False positive: this walk is the check. It reads links inside the root and refuses to leave it.
      // nosemgrep: javascript.express.file.fs-express.fs-express
      target = fs.readlinkSync(next);
    } catch {
      return;
    }
    hops += 1;
    if (hops > LINK_HOPS) throw new Error('Command path is outside the repository');
    target = throughRootSpelling(budget, root, target);
    const anchor = path.isAbsolute(target) ? path.parse(target).root : '';
    if (anchor) current = anchor;
    const parts = target.slice(anchor.length).split(path.sep);
    for (let index = parts.length - 1; index >= 0; index -= 1) rest.push(parts[index]);
  }
}

/**
 * Counts against the command's budget every name fs.realpathSync looks up for `file`, before it
 * runs. On Linux and macOS realpath walks the path from its root with lstat, each name once, and at
 * a link asks stat, which follows the link in the system (followLinks counts what that follows),
 * reads the target with readlink, resolves it on its text from the link's folder and walks the
 * result from the root again, a name it found to be no link excepted. Each lstat and readlink
 * counts one lookup and the path it reads, and a walk that passes more than LINK_HOPS links refuses
 * the command with the outside refusal; a name that cannot be looked at ends the walk, as it ends
 * realpath; it looks up nothing outside `root` (onRootPath), so realpath never follows a link out
 * of it, and reads a target spelled through another spelling of the root as the root
 * (throughRootSpelling). On Windows the share walk (linkReachesShare) has walked and counted every
 * link on the way, and refused every one that leads out of the root, and each name of the path
 * counts one. Without a budget nothing is counted.
 */
function countRealpath(budget, file, root) {
  if (!budget) return;
  if (process.platform === 'win32') {
    lookUp(budget, realpathNames(file), file);
    return;
  }
  const known = new Set();
  let folder = path.parse(path.resolve(file)).root;
  let names = path.resolve(file).slice(folder.length).split(path.sep);
  for (let hops = 0, index = 0; index < names.length;) {
    const name = names[index];
    index += 1;
    if (name === '') continue;
    const next = path.join(folder, name);
    if (known.has(next)) {
      folder = next;
      continue;
    }
    lookUp(budget, 1, next);
    if (onRootPath(root, next)) {
      known.add(next);
      folder = next;
      continue;
    }
    if (!inside(root, next)) {
      if (hops) throw new Error('Command path escapes through a symlink');
      return;
    }
    let link;
    try {
      link = fs.lstatSync(next).isSymbolicLink();
    } catch {
      return;
    }
    if (!link) {
      known.add(next);
      folder = next;
      continue;
    }
    followLinks(budget, root, folder, [name]);
    lookUp(budget, 1, next);
    let target;
    try {
      // False positive: this walk is the check, as in followLinks.
      // nosemgrep: javascript.express.file.fs-express.fs-express
      target = fs.readlinkSync(next);
    } catch {
      return;
    }
    hops += 1;
    if (hops > LINK_HOPS) throw new Error('Command path is outside the repository');
    const resolved = path.resolve(
      folder,
      throughRootSpelling(budget, root, target),
      names.slice(index).join(path.sep),
    );
    folder = path.parse(resolved).root;
    names = resolved.slice(folder.length).split(path.sep);
    index = 0;
  }
}

/**
 * fs.existsSync, counted against the command's budget (lookUp) before it is asked; on Linux and
 * macOS with every name the system follows on the way from the root (followLinks), which refuses a
 * path that leads out of the root through a link before the system could follow it.
 */
function exists(budget, file, root = undefined) {
  if (budget && root && process.platform !== 'win32')
    followLinks(budget, root, root, path.relative(root, file).split(path.sep));
  lookUp(budget, 1, file);
  return fs.existsSync(file);
}

function safeResolvePath(repoPath, filePath, budget = undefined) {
  if (typeof filePath !== 'string' || !filePath || filePath.includes('\0')) return null;
  // On Windows a share, namespace or device path is refused on its text, before realpath could
  // open it. A share path that names a place inside the root is the repository's own (one kept on
  // a share), refused only when the rest of it names a device, as agent_tools.py
  // _windows_refused_path reads it.
  const reading = process.platform === 'win32' ? windowsReading(repoPath, filePath) : undefined;
  if (reading === null) {
    const base = path.resolve(repoPath);
    const full = path.resolve(base, filePath);
    if (!inside(base, full) || windowsReading(base, path.relative(base, full)) === null)
      return null;
  }
  // So is a path with a reserved device name before its last name: realpath looks up each name in
  // turn, and that name would be the last of its lookup's path (holdsDeviceName).
  if (reading !== undefined) {
    const names = path.relative(repoPath, path.resolve(repoPath, filePath)).split(path.sep);
    if (names.some(isWindowsDevice)) return null;
  }
  // So is a path through a link that leads to a share, before realpath could follow it: walked in
  // the form Win32 reads ('lnk:x' is a stream of what lnk points at, and realpath follows lnk where
  // lstat of 'lnk:x' finds nothing), and as written, which is what realpath looks up.
  const written = path.resolve(repoPath, filePath);
  if (
    reading !== undefined &&
    ((reading && linkReachesShare(repoPath, reading.form, budget)) ||
      ((!reading || reading.form !== written) && linkReachesShare(repoPath, written, budget)))
  )
    return null;
  // The root's realpath is kept for the command: asked again, it counts one lookup.
  let root = budget?.realRoots.get(repoPath);
  if (root) lookUp(budget, 1);
  else {
    countRealpath(budget, repoPath, repoPath);
    try {
      root = fs.realpathSync(repoPath);
    } catch {
      return null;
    }
    budget?.realRoots.set(repoPath, root);
  }
  const full = path.resolve(root, filePath);
  countRealpath(budget, full, root);
  try {
    const resolved = throughRootSpelling(budget, root, fs.realpathSync(full));
    return inside(root, resolved) ? resolved : null;
  } catch {
    return null;
  }
}

const OUTPUT_OR_HOOK_FLAG =
  /^(-{1,2}(?:output|exec|ext-diff|textconv|config|files-from|pre|include|file-list|out)(?:=|$)|--(?:open|sort-files)|-[of]$)/;
// --alternate-refs runs core.alternateRefsCommand from the repository's own configuration. Refused
// by their exact name anywhere after the subcommand (the per-program option tables will take these
// over by name): --help makes git start git help, which opens a browser or man; rev-parse
// --show-superproject-working-tree starts a git in the parent folder without the tool's git
// directory and prints an enclosing repository's path; rev-parse --absolute-git-dir prints the
// tool's own git directory. agent_tools.py _GIT_REFUSED_WORDS refuses the same words. --submodule in
// every value (git log, show and diff) starts a child git inside a submodule, which runs that
// submodule's own diff drivers whatever the tool's configuration says; git's diff option parser
// takes no abbreviation of it (tests/test_inspection_git_isolation.py pins that). --recurse-submodules
// is refused in PROGRAM_DENY by every abbreviation (agent_tools.py _git_option_refused).
const GIT_UNSAFE_FLAG =
  /^(?:--(?:git-dir|work-tree|upload-pack|receive-pack|exec-path|output|no-index|ext-diff|textconv|alternate|submodule)|-[cC]$|--(?:help|show-superproject-working-tree|absolute-git-dir)$)/;

// Whether arg spells the long option, whole or as an abbreviation GNU getopt accepts (down to the
// first letter), with or without an attached '=value'.
function abbreviates(arg, option) {
  const name = arg.split('=', 1)[0];
  return name.length > 2 && name.startsWith('--') && option.startsWith(name);
}

/**
 * Whether a short-option cluster holds one of the letters in `refused`, read the way getopt reads
 * it: left to right, and a letter in `valued` takes the rest of the cluster as its value, so the
 * letters after it are not options. A value letter missing from `valued` can only refuse more.
 */
function clusterHas(arg, refused, valued) {
  if (!/^-[^-]/.test(arg)) return false;
  for (const letter of arg.slice(1)) {
    if (refused.includes(letter)) return true;
    if (valued.includes(letter)) return false;
  }
  return false;
}

/**
 * The leading words of a find command, where BSD find (macOS) reads its options with
 * getopt("EHLPXdf:sx"): from the first word while each starts with '-', up to a '--' or the
 * first word that does not.
 */
function leadingOptions(args) {
  const end = args.findIndex(arg => arg === '--' || !arg.startsWith('-'));
  return end < 0 ? args : args.slice(0, end);
}

/**
 * Whether ls is given both the long format and an indicator style that marks kinds. GNU ls then
 * asks the system what each link it lists points at and writes a slash after a target that is a
 * folder ('Q -> ../out/'; with classify also a star after a file it may run), so a link in the
 * root that points out of it tells the kind of a chosen name outside, though no word names the
 * link. Measured with GNU ls 8.32 (Git for Windows): the long format is -l, -g, -n, -o,
 * --numeric-uid-gid, --full-time and --format=long or verbose; the style is -F, --classify,
 * --file-type and --indicator-style=file-type or classify. ls -l alone, -F and --file-type
 * without the long format (the link itself is marked with @), -p and --indicator-style=slash or
 * none, and -l --color with no LS_COLORS (the tools pass none) ask for no target. BSD ls (macOS)
 * marks the link itself in the long format too, by its manual; it was not run. Read wider than ls
 * reads them, since a refusal costs a form nobody needs: a letter anywhere in a short cluster (as
 * for -L), any --format, either option anywhere among the words, whichever comes last, and any
 * abbreviation getopt takes, with a value attached or as the next word.
 */
function lsMarksLinkTargets(rest) {
  const long = rest.some(
    arg =>
      /^-[^-]*[lgno]/.test(arg) ||
      abbreviates(arg, '--numeric-uid-gid') ||
      abbreviates(arg, '--full-time') ||
      abbreviates(arg, '--format'),
  );
  const marked = rest.some((arg, at) => {
    if (/^-[^-]*F/.test(arg) || abbreviates(arg, '--classify') || abbreviates(arg, '--file-type'))
      return true;
    if (!abbreviates(arg, '--indicator-style')) return false;
    const style = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : (rest[at + 1] ?? '');
    return !/^[ns]/.test(style);
  });
  return long && marked;
}

/**
 * Whether a find -printf format holds the directive %Y, the kind of what a link points at: a
 * percent sign, any flags, width and precision (%-3Y, %5Y, %+Y, %.3Y, %#Y), then Y. %% is a
 * literal percent sign, and %A, %B, %C and %T take the next character as a time format (%TY is a
 * year). Measured with GNU find 4.10.
 */
function printsLinkTargetKind(format) {
  for (let at = format.indexOf('%'); at >= 0; at = format.indexOf('%', at)) {
    at += 1;
    while (/[-+ #0-9.]/.test(format[at] ?? '')) at += 1;
    if (format[at] === 'Y') return true;
    at += 'ABCT'.includes(format[at] ?? '%') ? 2 : 1;
  }
  return false;
}

/**
 * Whether find is asked for what a link points at, though no word names the link: -xtype tests
 * the kind of a link's target, and %Y in a -printf format prints it (d for a folder, f for a
 * file, N for a name that is not there); -readable and -writable ask the system whether the name
 * can be opened, which follows a link, so they hold for a link whose target is there and not for
 * one whose target is missing (-executable, which holds for a link to a folder, is refused with
 * every word that starts with -exec). With a link in the root that points out of it, each tells
 * the existence or kind of a chosen name outside. Measured with GNU find 4.10 (Git for Windows);
 * GNU find on Linux has the same tests, and BSD find (macOS) has none of the four by its manual
 * (it was not run), so the refusal costs nothing there. -lname and %l read the link's own text,
 * %y its own kind, and -samefile and -newer the file a word names, which the path checks judge.
 * The words are refused wherever they stand, as the value of another test too (find . -name
 * -xtype).
 */
function findAsksLinkTargets(rest) {
  return rest.some(
    (arg, at) =>
      ['-xtype', '-readable', '-writable'].includes(arg) ||
      (arg === '-printf' && printsLinkTargetKind(rest[at + 1] ?? '')),
  );
}

// Per-program argument checks; each returns true when an argument set must be rejected.
const PROGRAM_DENY = {
  // git grep -O / --open-files-in-pager runs a pager program; refuse it in a short cluster or an abbreviated long form.
  // --recurse-submodules (git grep, git ls-files) searches a submodule; git's option parser takes any
  // unique abbreviation of it, so every prefix down to --rec counts.
  // Signature requests are refused (decision 2 of the git isolation, the owner, 2026-12-03):
  // --show-signature (any word that starts --show-sig) and a format (--pretty= or --format=) with a
  // %G placeholder, an optional +, - or space modifier included (agent_tools.py
  // _git_option_refused). git log, show, shortlog and rev-list also take a format elsewhere
  // (shortlog --group=format:..., or that value as the next word), so for them a %G placeholder in
  // any word is refused (agent_tools.py _check_git_options).
  git: rest =>
    !GIT_COMMANDS.has(rest[0]) ||
    rest.some(arg => GIT_UNSAFE_FLAG.test(arg)) ||
    rest.some(
      arg => abbreviates(arg, '--recurse-submodules') && arg.split('=', 1)[0].length >= 5,
    ) ||
    rest.some(
      arg =>
        arg.startsWith('--show-sig') || (/^--(?:pretty|format)=/.test(arg) && /%[-+ ]?G/.test(arg)),
    ) ||
    (['log', 'show', 'shortlog', 'rev-list'].includes(rest[0]) &&
      rest.slice(1).some(arg => /%[-+ ]?G/.test(arg))) ||
    // rev-parse --path-format prints the tool's own git directory in git's canonical spelling
    // (absolute) or relative to the folder; rev-parse takes no abbreviation of it (agent_tools.py
    // _check_git_options refuses the same).
    (rest[0] === 'rev-parse' && rest.slice(1).some(arg => /^--path-format(?:=|$)/.test(arg))) ||
    (rest[0] === 'grep' && rest.some(arg => /^(?:-[^-]*O|--op)/.test(arg))),
  // find -files0-from (findutils 4.9+) reads its starting points from a list file; -follow walks
  // through links (agent_tools.py _SYMLINK_FOLLOWING_OPTIONS refuses it too). On Windows the
  // find.exe of System32 splits a quoted word at an embedded double quote and takes no backslash as
  // an escape, so one such word could hand it a switch and a file outside the root (agent_tools.py
  // refuses it too); Windows forbids a double quote in a file name. find.exe also expands * and ?
  // in the last part of a word itself, through links and junctions too, while verifyCommandPaths
  // judges such a word as a name that does not exist, so on Windows no find word holds one either.
  // BSD find's -f takes the rest of a leading cluster as a start point (find -sf../outside); an L
  // there follows every link, and verifyCommandPaths refuses it as it refuses -L.
  // -xtype, -readable, -writable and a %Y in a -printf format ask what a link points at
  // (findAsksLinkTargets).
  find: rest =>
    rest.some(
      arg =>
        /^-(?:exec|execdir|ok|okdir|delete|fprint|fprintf|fls|files0-from|follow)/.test(arg) ||
        (process.platform === 'win32' && /["*?]/.test(arg)),
    ) ||
    leadingOptions(rest).some(arg => /^-[EHLPXdsx]*f/.test(arg)) ||
    findAsksLinkTargets(rest),
  // ls -L / --dereference reports what links point at; an L anywhere in a short cluster counts, as
  // in agent_tools.py _SYMLINK_FOLLOWING_FLAGS, because BSD ls (macOS) -I, -T and -w take no value.
  // So does the long format together with an indicator style that marks kinds
  // (lsMarksLinkTargets). --hyperlink (GNU ls 8.28 and later; any abbreviation) writes every name
  // as a file:// address that holds the machine's host name and the full path the system
  // resolves the name to, each link on the way followed: for a link out of the root, where a
  // name outside it leads (measured with GNU ls 8.32). Its values never and auto (no terminal
  // reads the output) write none, and are told by their first letters, as ls tells them.
  // --group-directories-first (any abbreviation, down to --g) lists the folders first and with
  // them each link that leads to a folder now, whatever the link's own type (a file-typed link to
  // a folder is among them, a folder-typed link to a missing name or to a file is not): the order
  // tells the kind of a name outside the root (measured with GNU ls 8.32). agent_tools.py refuses
  // it too.
  ls: rest =>
    rest.some(
      arg =>
        /^-[^-]*L/.test(arg) ||
        arg.startsWith('--der') ||
        (abbreviates(arg, '--hyperlink') && !/=(?:n|au|t|i)/.test(arg)) ||
        abbreviates(arg, '--group-directories-first'),
    ) || lsMarksLinkTargets(rest),
  // sort pipes the data it sorts into --compress-program and writes --output and temporaries;
  // getopt takes any unique abbreviation, and -o or -T anywhere in a cluster (-k, -S and -t take
  // the rest of the cluster as their value, so "-to" sets the separator to o).
  sort: rest =>
    rest.some(
      arg =>
        clusterHas(arg, 'oT', 'kSt') ||
        abbreviates(arg, '--compress-program') ||
        abbreviates(arg, '--output') ||
        abbreviates(arg, '--temporary-directory') ||
        abbreviates(arg, '--files0-from'),
    ),
  // --files0-from (sort, wc) and file -f / --files-from read the names to open from a list file,
  // which can name files outside the repository. A --libxo word is refused for every program
  // (parseReadCommand).
  wc: rest => rest.some(arg => abbreviates(arg, '--files0-from')),
  // tail -f, -F and --follow wait for the file to grow until the tool's time limit, and so does a
  // cluster or an obsolete form (-2f, -nf, +2f) that holds an f or F, before a '--'; getopt takes
  // any unique abbreviation of --follow.
  tail: rest => {
    const ended = rest.indexOf('--');
    return (ended < 0 ? rest : rest.slice(0, ended)).some(
      arg => (/^(?:\+|-(?!-))/.test(arg) && /[fF]/.test(arg)) || abbreviates(arg, '--follow'),
    );
  },
  // file -C / --compile writes a compiled magic file into the working folder; -f / --files-from
  // reads the names to open from a list file; -m / --magic-file (and Apple's -M) read a
  // colon-separated list of magic files and folders, which can name any file; -z / -Z start the
  // decompressor programs found through PATH. -e, -F and -P take the rest of a cluster as their
  // value.
  file: rest =>
    rest.some(
      arg =>
        clusterHas(arg, 'CfmMzZ', 'eFP') ||
        abbreviates(arg, '--compile') ||
        abbreviates(arg, '--files-from') ||
        abbreviates(arg, '--magic-file') ||
        abbreviates(arg, '--uncompress-noreport'),
    ),
  // uniq INPUT OUTPUT opens OUTPUT for writing before it reads a line, and Apple's uniq stops at
  // INPUT, so any word after it (-c, -, --) is OUTPUT there; '-' as INPUT is standard input, and
  // every word after a leading '--' is an operand.
  uniq: rest => {
    const ended = rest.indexOf('--');
    const first = rest.findIndex(
      (arg, at) => !arg.startsWith('-') || arg === '-' || (ended >= 0 && at > ended),
    );
    return first >= 0 && first < rest.length - 1;
  },
  // rg -L follows links in a short cluster too; -A, -B, -C, -E, -M, -T, -d, -e, -f, -g, -j, -m, -r
  // and -t take the rest of a cluster as their value ("rg -eL" searches for L). -z and
  // --search-zip start a decompressor for each compressed file, found through PATH; --debug and
  // --trace print the paths of ignore files above the root (rg takes no abbreviation).
  rg: rest =>
    rest.some(
      arg =>
        /^(?:--(?:pre|hostname-bin)|--no-ignore|--follow|-L$)/.test(arg) ||
        /^--(?:search-zip|debug|trace)(?:=|$)/.test(arg) ||
        clusterHas(arg, 'Lz', 'ABCEMTdefgjmrt'),
    ),
  // grep -R and every abbreviation of --dereference-recursive follow links, and so does BSD grep's
  // -S (macOS); -e, -f, -m, -A, -B, -C, -d and -D take the rest of a cluster as their value.
  grep: rest =>
    rest.some(
      arg =>
        /^-[^-]*R/.test(arg) ||
        clusterHas(arg, 'S', 'efmABCdD') ||
        abbreviates(arg, '--dereference-recursive'),
    ),
};

function tokenize(command) {
  if (typeof command !== 'string' || command.length > 8000 || /[\r\n\0]/.test(command)) return null;
  try {
    const args = parse(command, () => {
      throw new Error('Variable expansion is not allowed');
    });
    return args.length && args.every(token => typeof token === 'string') ? args : null;
  } catch {
    return null;
  }
}

function parseReadCommand(command) {
  const args = tokenize(command);
  if (!args) return null;
  const [program, ...rest] = args;
  // No shell, interpreters, repository scripts, env inspection, output flags, or command hooks.
  if (rest.some(arg => OUTPUT_OR_HOOK_FLAG.test(arg))) return null;
  // Apple's wc hands its words to libxo, which takes a word that starts with --libxo from any word,
  // after '--' too, and loads encoder plug-ins by name; whether another program allowed here links
  // libxo (ls, for one) has not been measured. So such a word is refused here, where every
  // program's words pass, as the command line refuses it.
  if (rest.some(arg => arg.startsWith('--libxo'))) return null;
  if (program !== 'git' && !READ_COMMANDS.has(program)) return null;
  if (PROGRAM_DENY[program]?.(rest)) return null;
  return { program, args: rest };
}

function isCommandSafe(command) {
  return !!parseReadCommand(command);
}

/**
 * The names a program built on the MSYS2 runtime tries when a name of a path does not exist, in
 * the order it tries them: for the last name of the path, the name with .exe (not for a name that
 * ends in .exe or .lnk in any case); for every name, the last or one before it, the name with
 * .lnk. Measured with Git for Windows 2.50.1 (cat, head, tail, wc, cut, grep and its --file= and
 * --exclude-from=, ls, sort, uniq, stat, file, find): the name is kept as the program writes it,
 * a dot or a space at its end included (Fx.txt opens Fx.txt.exe, Fd. opens Fd..exe, Fv. opens
 * Fv..lnk, 'Fw ' opens 'Fw .lnk', a mapped name its mapped name with either), and found in any
 * case; a name that ends in .exe or .lnk is tried with .lnk alone (Z.exe opens Z.exe.lnk, W.lnk
 * opens W.lnk.lnk, never X.exe.lnk for X); the same for the names of a link's target after the
 * link is followed (K -> Fe opens Fe.exe, T -> Fl opens Fl.lnk). name.exe is opened when it is a
 * file or a link to one, never a folder. name.lnk is opened only when it is a symbolic link made
 * as a link to a file, whatever it leads to: a file, or a folder, which ls then lists and through
 * which a longer path goes on (with Xfl.lnk such a link to a folder outside the root, cat
 * Xfl/marker.txt prints a file there and ls Xfl/.. lists the folder above it). A plain file named
 * so is not opened, nor is a folder, a junction or a symbolic link made as a link to a folder. (A
 * shortcut file with the read-only attribute is opened as a link too: no checkout sets that
 * attribute, and the checks do not read it.) .com, .bat and .cmd are not tried.
 */
function triedNames(file, last = true) {
  const lnk = `${file}.lnk`;
  return !last || /\.(?:exe|lnk)$/i.test(file) ? [lnk] : [`${file}.exe`, lnk];
}

// A word holding '/' is checked whatever else it holds ('[' and '://' included): a pattern or a URL
// passes the checks below whenever it stays inside the root. Its existence is not asked: it is a
// path whatever exists, and the checks below walk it. On Windows the shape is also read from the
// walk ('C:..\x' walks '..\x') and existence is asked of the form a program opens. With a budget on
// Windows, a form that leaves the root on its own text ('src\..\..\x', '\bfoo') is a path when its
// first name outside the root exists (firstOutsideName), asked with one lstat, which follows no
// link and counts one lookup and that name's text whatever it answers; any error but a missing name
// counts as there. Nothing beyond that name is looked up, and the text checks refuse such a path.
// On Windows the question is asked of each reading of the word (windowsReadings), so a word
// without '/' that names nothing as Win32 reads it ('UU:x', a stream of a file UU) is a path when
// the name an MSYS2 program opens for it exists. Where the first name outside the root is
// missing, the program tries other names for it (triedNames): with .lnk wherever the name stands
// in the word ('src\..\..\Xo\marker.txt' goes through a link Xo.lnk), and before that with
// .exe where it is the word's last name ('src\..\..\om' opens om.exe). So each tried name is
// asked too, with one more lstat, only when the names before it are missing, and counts one more
// lookup whether or not it is asked: the count stays the same whatever lies outside. Anything
// under a tried name counts as there, a plain file named name.lnk too, which no program opens.
function looksLikePath(repoPath, arg, form = arg, walk = arg, budget = undefined) {
  const shape = /^(?:\/|\.\.?$|\.\.?[\\/]|~[\\/])/;
  if (shape.test(arg) || shape.test(walk) || arg.includes('/')) return true;
  const file = path.resolve(repoPath, form);
  const outside =
    budget && process.platform === 'win32' ? firstOutsideName(repoPath, file) : undefined;
  if (outside === undefined) return exists(budget, file, repoPath);
  // The names an MSYS2 program tries when that name is missing (triedNames): each counts too,
  // whatever is there, and is asked only then.
  const names = [outside, ...triedNames(outside, outside === file)];
  for (const name of names) lookUp(budget, 1, name);
  // A reserved device name is never the last name of a lookup: it counts as there, unasked.
  if (isWindowsDevice(path.basename(outside))) return true;
  return names.some(name => {
    try {
      fs.lstatSync(name);
      return true;
    } catch (error) {
      return error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR';
    }
  });
}

/**
 * The first name outside `root` on the text of `file`, a full path made normal, walked from its
 * drive or share root: the first that is neither the root, nor a folder above it on its own path
 * (onRootPath), nor a name inside it. None for a path inside the root, or a drive's root alone.
 */
function firstOutsideName(root, file) {
  const anchor = path.parse(file).root;
  let current = anchor;
  for (const name of file.slice(anchor.length).split(/[\\/]/)) {
    if (!name) continue;
    current = path.join(current, name);
    if (!onRootPath(root, current) && !inside(root, current)) return current;
  }
  return undefined;
}

/**
 * Where a program really opens a path: each existing part is resolved, links included, before a
 * following '..' applies, as a POSIX kernel reads it (path.resolve drops 'link/..' on the text).
 * A part that cannot be resolved ends the walk and the rest is read on its text. Each part is
 * looked up with lstat from the folder already resolved, which holds no link, and only a link is
 * resolved with realpath: what realpath of the whole prefix gives, as Node's realpath keeps a name
 * that is no link as written (its case and an 8.3 name included), with one lookup a part instead
 * of one a folder of the prefix. A path written from the drive through the root starts at the
 * root, the realpath the tool was given, whose own folders hold no link. With a budget it looks up
 * nothing outside the root (onRootPath): a part outside it ends the walk there, so the word gets
 * the refusal of a link that escapes, and a link that leads out of the root is refused before
 * realpath could follow it (countRealpath; on Windows the share walk refused it already). Where a
 * link's realpath is spelled through another spelling of the root (on Windows its final path, when
 * the root came by an 8.3 short name), it is read as the root (throughRootSpelling).
 */
function openedPath(root, arg, budget = undefined) {
  const anchor = path.isAbsolute(arg) ? path.parse(arg).root : '';
  const parts = arg.slice(anchor.length).split(process.platform === 'win32' ? /[\\/]/ : '/');
  let current = anchor ? path.resolve(anchor) : root;
  // The root's names as written, as realpath keeps them.
  const through = anchor ? throughRoot(root, current, parts) : 0;
  if (through) current = path.resolve(current, ...parts.slice(0, through));
  for (const [index, part] of parts.entries()) {
    if (index < through || part === '' || part === '.') continue;
    if (part === '..') {
      current = path.dirname(current);
      continue;
    }
    const next = path.join(current, part);
    const rest = () => path.resolve(next, ...parts.slice(index + 1));
    lookUp(budget, 1, next);
    if (budget && onRootPath(root, next)) {
      current = next;
      continue;
    }
    if (budget && !inside(root, next)) return next;
    // On Windows a reserved device name is not looked up: the share walk listed its folder and
    // found none there (holdsDeviceName), so the walk ends as at a missing name.
    if (process.platform === 'win32' && isWindowsDevice(part)) return rest();
    let link;
    try {
      link = fs.lstatSync(next).isSymbolicLink();
    } catch {
      return rest();
    }
    if (!link) {
      current = next;
      continue;
    }
    countRealpath(budget, next, root);
    try {
      current = throughRootSpelling(budget, root, fs.realpathSync(next));
    } catch {
      return rest();
    }
  }
  return current;
}

/**
 * How many of `parts`, read from the drive or share root `anchor`, spell the names of `root` (in
 * either case of the letters A to Z on Windows, as inside() compares them, with '' and '.' between
 * them), or 0 when they do not.
 */
function throughRoot(root, anchor, parts) {
  const same =
    process.platform === 'win32'
      ? (a, b) => lettersFolded(a) === lettersFolded(b)
      : (a, b) => a === b;
  const rootAnchor = path.parse(root).root;
  if (!same(path.resolve(rootAnchor), anchor)) return 0;
  const names = root.slice(rootAnchor.length).split(path.sep).filter(Boolean);
  let matched = 0;
  for (const [index, part] of parts.entries()) {
    if (matched === names.length) return index;
    if (part === '' || part === '.') continue;
    if (!same(part, names[matched])) return 0;
    matched += 1;
  }
  return matched === names.length ? parts.length : 0;
}

const WINDOWS_LINK_HOPS = 32;

/**
 * Whether `folder` holds a name that is a reserved device name (isWindowsDevice), asked by listing
 * the folder, which counts one lookup and the folder's text. Win32 opens a device name only as the
 * last name of a path, and a walk looks up each name of a word or of a link's target in turn, so a
 * name before the last ('cat src/COM1/../a.txt', 'grep x http://con.example.com/x') would be the
 * last name of that lookup's path: no walk makes that lookup. No Win32 program can make such a
 * name, so an honest folder holds none and the walk goes on as at a missing name; one that is
 * there (made through the NT interface, and so possibly a link) refuses the path unread. Asked
 * only of a folder in the root (shareWalk): a walk that stands outside it refuses the path instead.
 */
function holdsDeviceName(budget, folder) {
  lookUp(budget, 1, folder);
  try {
    // False positive: part of the check. It is asked only of a folder in the root (above).
    // nosemgrep: javascript.express.file.fs-express.fs-express
    return fs.readdirSync(folder).some(isWindowsDevice);
  } catch {
    return false;
  }
}

/**
 * On Windows, whether the links on the way to `arg`, read from `root` the way openedPath reads it
 * (a '..' after a link applies where the link leads), lead to a share, a namespace or a device. A
 * repository can hold a link to \\host\share, and existsSync or realpathSync through it would open
 * an SMB connection to that host before any check decided. So each part is looked at with lstat,
 * which never follows a link, and a link's target is read with readlink and decided on its text
 * (windowsReading) before anything opens it; a target in the namespace form of a drive path
 * (\\?\C:\x) names that drive path. More than WINDOWS_LINK_HOPS links count as such a target. A part
 * that is missing ends the walk, as it ends every later check; one the system opens for no Win32
 * program counts as such a target (notOpenedBySystem).
 *
 * With a budget the walk counts what lies in the root and looks up nothing outside it (onRootPath):
 * a link in the root that leads out of it counts as such a target, so the word is refused before
 * anything follows the link, whatever lies beyond. A path that steps out of the root on its own
 * text is counted to its first name outside the root and walked no further: the checks on its text
 * decide it, and no later check looks up a name beyond that one (looksLikePath). A target spelled
 * through another spelling of the root is read as the root (throughRootSpelling). A target that an
 * MSYS2 program reads as another path than the system is walked in both readings (shareWalk).
 */
function linkReachesShare(root, arg, budget = undefined) {
  const anchor = path.isAbsolute(arg) ? path.parse(arg).root : '';
  let current = anchor ? path.resolve(anchor) : root;
  let parts = arg.slice(anchor.length).split(/[\\/]/);
  // The root's own folders were resolved when the tool started: a path written inside the root is
  // walked from it.
  if (anchor && !parts.includes('..') && inside(root, path.resolve(arg))) {
    current = root;
    parts = path.relative(root, path.resolve(arg)).split(path.sep);
  }
  return shareWalk(root, current, parts, 0, budget, false);
}

/**
 * Whether a lookup failed because the system opens the name for no Win32 program: EACCES or EPERM.
 * A reparse point no driver of the system reads answers Node's lstat, stat, realpath and open so
 * (EACCES, measured with Node 24 for a symbolic link made from the Linux subsystem, tag
 * 0xA000001D, for the tags 0x80000023 to 0x80000026 and 0x80000014, and for a tag of another
 * vendor), while Git for Windows' MSYS2 programs read the subsystem's link themselves and follow
 * it out of the root (cat Wlx, ls Wld, cat Wld/marker.txt). Node cannot read where such a name
 * leads, so the share walk takes it for a link that leaves the root. A cloud placeholder, a
 * junction, a symbolic link and an app execution alias answer lstat as before; a missing name and a
 * file another program holds (EBUSY) end the walk as before.
 */
const notOpenedBySystem = error => error?.code === 'EACCES' || error?.code === 'EPERM';

/**
 * linkReachesShare's walk of `names` from the folder `from`, after `passed` links.
 *
 * The system applies the '..' names of a link's target on the target's text, and so does this walk.
 * A program built on the MSYS2 runtime reads the target name by name instead, each link in it
 * followed before the '..' after it applies, and writes the characters it maps in a name as it does
 * in a word (msysName): S -> a\b\c\shallow\..\marker.txt with shallow a link to the root is a file
 * in the root to the system and the file above the root to cat, and a target written CC:x\up is
 * followed through the folder a repository can hold under that mapped name. So with a budget a
 * target that holds a '..' name or a mapped character is walked in that reading too, before the
 * system's (`asTheNamesLead`): its names as written and mapped, from the link's folder or the
 * target's own drive root, then the rest of the word, with the same edge. In such a walk every step
 * counts one, a '..' and a name that is not looked up included, so the budget bounds it, and one
 * that ends above the root is refused as one that meets a name outside it. A drive-relative target
 * is refused there unwalked.
 *
 * With a budget, where a name of the walk does not exist, the walk looks at the names an MSYS2
 * program tries for it (triedNames: for the last name the name with .exe, and for every name the
 * name with .lnk): one more lookup each, of a name in the root, and a link there is walked as the
 * name's own, the rest of the walk after it, so Fe.exe -> ..\marker.txt refuses cat Fe and cat K
 * with K -> Fe, Fl.lnk -> ..\marker.txt refuses cat Fl, and Xfl.lnk -> ..\out refuses cat
 * Xfl/marker.txt. A file or a folder there is no link and is passed by. The walk cannot tell a link the
 * program opens from one it does not (name.exe a link to a folder, name.lnk a junction or made as
 * a link to a folder) without following it, nor whether the program gets as far as name.lnk, so
 * it walks every link under a tried name. They are asked in every reading of a word the walk is
 * given, also the one Win32 gives.
 *
 * A name the walk cannot look at because the system opens it for no Win32 program
 * (notOpenedBySystem) counts as a link that leaves the root, with or without a budget.
 *
 * Without a budget (the path given to Read or Grep) the walk follows a path that is written
 * outside the root, since that may be the root under another spelling (through a junction to it),
 * and looks at each name on it before realpath could follow a link there to a share. A link that
 * lies in the root is another matter: once the walk has followed one, the first name outside the
 * root refuses the path, unasked, as with a budget. Before, the walk and realpath went on beyond
 * it, and Read printed a file exactly when the name out there was a link back into the root: an
 * answer that told what lies outside.
 */
function shareWalk(root, from, names, passed, budget, asTheNamesLead) {
  let current = from;
  let parts = names;
  // Whether the walk followed a link that lies in the root.
  let leftByLink = false;
  for (let hops = passed; parts.length;) {
    const part = parts.shift();
    if (part === '' || part === '.') continue;
    if (part === '..') {
      if (asTheNamesLead) lookUp(budget, 1);
      current = path.dirname(current);
      continue;
    }
    const next = path.join(current, part);
    lookUp(budget, 1, next);
    if (budget && onRootPath(root, next)) {
      current = next;
      continue;
    }
    // The first name outside the root: reached through a link, the word is refused; on the word's
    // own text, the walk ends there.
    if (budget && !inside(root, next)) return hops > 0;
    // Without a budget (Read, Grep) the walk goes on along a path written outside the root, which
    // may be another spelling of it, but not beyond a link of the root's own: its first name
    // outside the root refuses the path there, unasked.
    if (leftByLink && !inside(root, next) && !onRootPath(root, next)) return true;
    // A reserved device name is never the last name of a lookup: the folder is listed instead, and
    // the path is refused when a device name is there, and ends here, as at a missing name, when
    // none is (holdsDeviceName). A folder that is not in the root is never listed: without a
    // budget the walk can stand in one (Read and Grep), and the path is refused there unlisted.
    if (isWindowsDevice(part)) return !inside(root, current) || holdsDeviceName(budget, current);
    let stats;
    try {
      stats = fs.lstatSync(next);
    } catch (error) {
      if (notOpenedBySystem(error)) return true;
      // A missing name: the names a program tries for it (triedNames), each walked as the name's
      // own where it is a link, with the rest of the walk after it.
      if (!budget) return false;
      const rest = [...parts];
      return triedNames(part, !rest.length).some(tried => {
        const twin = path.join(current, tried);
        lookUp(budget, 1, twin);
        try {
          if (!fs.lstatSync(twin).isSymbolicLink()) return false;
        } catch (twinError) {
          return notOpenedBySystem(twinError);
        }
        return shareWalk(root, current, [tried, ...rest], hops, budget, asTheNamesLead);
      });
    }
    if (!stats.isSymbolicLink()) {
      current = next;
      continue;
    }
    lookUp(budget, 1, next);
    let target;
    try {
      // False positive: this walk is the check. It reads where a link leads so that a share is refused.
      // nosemgrep: javascript.express.file.fs-express.fs-express
      target = fs.readlinkSync(next).replace(/^\\\\\?\\(?=[A-Za-z]:\\)/, '');
    } catch {
      return false;
    }
    hops += 1;
    leftByLink ||= inside(root, next);
    if (hops > WINDOWS_LINK_HOPS || windowsReading(current, target) === null) return true;
    const read = throughRootSpelling(budget, root, target);
    const drive = WINDOWS_DRIVE.test(read) ? read.slice(0, 2) : '';
    const written = read.slice(drive.length).split(/[\\/]/);
    if (budget && (written.includes('..') || written.some(name => msysName(name) !== name))) {
      if (drive && written[0] !== '') return true;
      const start = path.isAbsolute(read) ? path.parse(path.resolve(current, read)).root : current;
      if (shareWalk(root, start, [...written.map(msysName), ...parts], hops, budget, true))
        return true;
    }
    const resolved = path.resolve(current, read);
    current = path.parse(resolved).root;
    parts = [...resolved.slice(current.length).split(/[\\/]/), ...parts];
  }
  return Boolean(asTheNamesLead && budget && !inside(root, current));
}

/**
 * Whether a word starts with one slash or backslash, so names no drive and no share. The checks
 * (windowsReading) and a Win32 program read it on a drive; a program built on the MSYS2 runtime (Git
 * for Windows' cat, grep, sort and the rest) reads a slash-leading word through its mount table
 * (/c/x is C:\x, /tmp the user's temporary folder, / the Git installation). git reads it the Win32
 * way. agent_tools.py _windows_rooted_without_drive is the same.
 */
const windowsRootedWithoutDrive = word => /^[\\/](?![\\/])/.test(word);

/**
 * Whether a relative word (no drive, not rooted) has a '..' that goes above the drive or share root
 * of the root's full path, walked part by part from there. The checks (windowsReading, path.resolve,
 * openedPath) and a Win32 program stop such a '..' at that root; a program built on the MSYS2
 * runtime applies it to its own path of the folder, climbs to / (the Git installation) and goes on
 * from there (../c/x is C:\x, another drive). agent_tools.py _windows_climbs_above_volume is the
 * same.
 */
function windowsClimbsAboveVolume(root, word) {
  if (WINDOWS_DRIVE.test(word) || /^[\\/]/.test(word)) return false;
  const full = path.win32.normalize(root);
  let depth = full.slice(path.win32.parse(full).root.length).split(/[\\/]/).filter(Boolean).length;
  for (const part of word.split(/[\\/]/)) {
    if (part === '..') {
      if (depth === 0) return true;
      depth -= 1;
    } else if (part !== '' && part !== '.') depth += 1;
  }
  return false;
}

// A value attached to a flag is a possible path: --flag=value, or any tail of a short cluster (-fFILE, -nfFILE).
// The whole argument is one too: after a '--' marker, '--x/../file' is a bare operand.
// rg 13 (clap 2) drops every leading '=' of an attached value, rg 14 and later one '=' of a short
// value and none of a long one, so the value of rg's --file= and --ignore-file= is judged as
// written, with one leading '=' removed and with every one removed; the tails of a short cluster
// (rg -f==../x) hold those forms already.
function pathOperands(arg, program) {
  if (!arg.startsWith('-')) return [arg];
  if (arg.startsWith('--')) {
    if (!arg.includes('=')) return [arg];
    const value = arg.slice(arg.indexOf('=') + 1);
    return program === 'rg' && /^--(?:file|ignore-file)=/.test(arg)
      ? [arg, value, value.replace(/^=/, ''), value.replace(/^=+/, '')]
      : [arg, value];
  }
  return [arg, ...Array.from({ length: Math.max(0, arg.length - 2) }, (_, i) => arg.slice(i + 2))];
}

/**
 * Refuses a command whose path words, attached values or git colon parts are not paths inside the
 * root, or that would pass its budget (PATH_LOOKUP_LIMIT). budget is the command's own; a test may
 * pass a fresh one (pathBudget) to read its count.
 */
function verifyCommandPaths(repoPath, program, args, budget = pathBudget()) {
  // Nobody writes a drive-relative word honestly, and the checks and the programs do not read it
  // alike, so on Windows one given to a program other than git is refused whole at every root,
  // before anything looks it up; one with a separator after the colon (Q:/x) is judged below.
  if (process.platform === 'win32' && program !== 'git' && args.some(windowsDriveRelative))
    throw new Error('Command path is outside the repository');
  // Check explicit path-shaped arguments, including non-existent destinations, against symlinks.
  // A wildcard is checked too: execFile expands nothing, so a quoted 'k*' is that literal name to
  // every program but the Windows find.exe, which expands it itself and gets none (PROGRAM_DENY).
  // Every lookup below, and the text it reads, counts against this command's own budget
  // (PATH_LOOKUP_LIMIT).
  // A word given twice is checked once: its checks would answer the same again.
  const operands = [...new Set(args.flatMap(arg => pathOperands(arg, program)).filter(Boolean))];
  // On Windows every word and attached value is read first, on its text alone: a share, namespace
  // or device word is refused before any file-system call could open it, and every check below
  // runs on the path a Win32 program opens (form) and on the parts as written (walk), so the check
  // and the program read the same path. Elsewhere both are the word itself. A word that a program
  // built on the MSYS2 runtime reads as another path (a name with a character it maps, or one
  // Win32 trims) is judged in that reading too, as a word of its own (windowsReadings): it must
  // stay in the root in every reading.
  const readings = operands.flatMap(arg => {
    lookUp(budget, 0, arg);
    const read =
      process.platform === 'win32' ? windowsReadings(repoPath, arg) : [{ form: arg, walk: arg }];
    return read.map(reading => reading && { ...reading, operand: arg });
  });
  if (readings.includes(null)) throw new Error('Command path is outside the repository');
  // The part of a git word git reads as a path after a colon is a path word too (gitColonPathParts).
  // Every part is judged on its text before any word's links are walked, so a part outside the
  // root (a drive path given after '--' included) is refused before anything outside is looked up.
  if (program === 'git') verifyGitColonParts(repoPath, args.slice(1), args[0], budget);
  // A link on the way to any of them that leads to a share is refused before existsSync or
  // realpath below could follow it, and before the program could open it (linkReachesShare).
  if (
    process.platform === 'win32' &&
    readings.some(
      ({ form, walk }) =>
        linkReachesShare(repoPath, form, budget) ||
        // The walk is another path only where it holds '..' or Win32's trimming changed a name.
        ((walk.split(/[\\/]/).includes('..') || path.resolve(repoPath, walk) !== form) &&
          linkReachesShare(repoPath, walk, budget)),
    )
  )
    throw new Error('Command path escapes through a symlink');
  // A word without '/' is a path in the reading in which it names something that exists.
  const candidates = readings.filter(({ form, walk, operand }) =>
    looksLikePath(repoPath, operand, form, walk, budget),
  );
  for (const { form, walk, operand } of candidates) {
    // The check and the program must read a word the same way, and for a rooted word without a
    // drive they do not on Windows, so it is never a path inside the root (git excepted).
    if (process.platform === 'win32' && program !== 'git' && windowsRootedWithoutDrive(operand))
      throw new Error('Command path is outside the repository');
    // Nor do they for a '..' above the drive or share root, which Win32 stops there and an MSYS2
    // program climbs past to its installation and the other drives (git excepted). It is asked of
    // the walk too, which drops the root's own drive from a drive-relative value attached to an
    // option (--file=Q:../x at Q:\ walks ..\x); a whole drive-relative word was refused above.
    if (
      process.platform === 'win32' &&
      program !== 'git' &&
      (windowsClimbsAboveVolume(repoPath, operand) || windowsClimbsAboveVolume(repoPath, walk))
    )
      throw new Error('Command path is outside the repository');
    const resolved = path.resolve(repoPath, form);
    const walked = path.resolve(repoPath, walk);
    if (!inside(repoPath, resolved) || !inside(repoPath, walked))
      throw new Error('Command path is outside the repository');
    // The form is walked too where Win32's trimming makes it another place than the walk
    // ('lnk. /.' opens lnk); never on Linux and macOS, where both are the word.
    if (
      !inside(repoPath, openedPath(repoPath, walk, budget)) ||
      (walked !== resolved &&
        !inside(repoPath, openedPath(repoPath, path.relative(repoPath, resolved), budget))) ||
      (exists(budget, resolved, repoPath) && !safeResolvePath(repoPath, form, budget))
    )
      throw new Error('Command path escapes through a symlink');
  }
  if (
    program === 'find' &&
    (args.includes('-L') || leadingOptions(args).some(arg => /^-[EHLPXdsx]*L/.test(arg)))
  )
    throw new Error('Following symlinks is not allowed');
}

function readDirectory(directory) {
  try {
    return fs.readdirSync(directory, { withFileTypes: true });
  } catch {
    return [];
  }
}

async function readDirectoryAsync(directory) {
  try {
    return await fs.promises.readdir(directory, { withFileTypes: true });
  } catch {
    return [];
  }
}

/**
 * The one set of inventory rules: depth first from a last-in-first-out stack, symlinks and SKIP_DIRS never
 * followed, at most `limit` files, sorted by code unit. It yields each directory to read and is resumed with
 * that directory's entries, so the synchronous and asynchronous walks cannot drift apart. On Windows
 * an entry whose name is a reserved device name (isWindowsDevice) is passed by as a link is: a
 * folder named so would be listed by a path that ends in that name, and a file named so would be
 * asked for its size and handed to the Grep tool's git, which opens names the Win32 way. No Win32
 * program and no checkout can make such a name, so an honest folder holds none.
 */
function* inventory(root, limit) {
  const files = [];
  const stack = [''];
  while (stack.length && files.length < limit) {
    const relative = stack.pop();
    for (const entry of yield path.join(root, relative)) {
      if (files.length >= limit) break;
      if (entry.isSymbolicLink()) continue;
      if (process.platform === 'win32' && isWindowsDevice(entry.name)) continue;
      const candidate = path.join(relative, entry.name);
      if (entry.isDirectory() && !SKIP_DIRS.has(entry.name)) stack.push(candidate);
      else if (entry.isFile()) files.push(candidate.split(path.sep).join('/'));
    }
  }
  return files.sort((a, b) => (a < b ? -1 : Number(a > b)));
}

function walkFiles(root, limit = 20_000) {
  const walk = inventory(root, limit);
  let step = walk.next();
  while (!step.done) step = walk.next(readDirectory(step.value));
  return step.value;
}

/** walkFiles without blocking the event loop: the same rules, reading each directory asynchronously. */
async function walkFilesAsync(root, limit = 20_000) {
  const walk = inventory(root, limit);
  let step = walk.next();
  while (!step.done) step = walk.next(await readDirectoryAsync(step.value));
  return step.value;
}

const READ_MAX_BYTES = 2 * 1024 * 1024;
const GREP_FILE_MAX_BYTES = 1024 * 1024;
const GREP_MAX_FILES = 3000;
const GREP_BATCH = 100;
const GREP_STAT_GROUP = 64;
const OUTPUT_LIMIT = 50_000;
const GLOB_MAX_MATCHES = 1000;
const GLOB_SLICE_MS = 25;
const GLOB_TIME_LIMIT_MS = 5000;
const GLOB_COMPILED_ROWS = 1000;
const GLOB_ROWS_AT_ONCE = 8;
const NUMBER_RANGE = /\{-?\d+\.\.-?\d+\}/g;
const integerOr = (value, fallback) => (Number.isInteger(value) ? value : fallback);

function readTool(root, input) {
  const resolved = safeResolvePath(root, input.file_path || input.path || input.filePath);
  if (!resolved) return 'Error: file not found or access outside the repository denied';
  const stats = fs.statSync(resolved);
  if (!stats.isFile()) return 'Error: path is not a file';
  if (stats.size > READ_MAX_BYTES) return 'Error: file exceeds the 2 MB inspection limit';
  const start = Math.max(0, integerOr(input.offset, 0));
  const count = Math.min(2000, Math.max(1, integerOr(input.limit, 500)));
  return fs
    .readFileSync(resolved, 'utf8')
    .split('\n')
    .slice(start, start + count)
    .map((line, i) => `${start + i + 1}\t${line}`)
    .join('\n');
}

/**
 * The matchers whose matches together are the pattern's, and whether the answer is the files none
 * of them matches (a leading '!'). minimatch bounds the work and the memory of one path against one
 * row, a pattern without braces, but not of a call: braces make up to 100,000 rows, and one call
 * tries them all and keeps what each of them cached. So a pattern of more than a few rows is matched
 * a row at a time, each compiled when its turn comes and then dropped. The rows are counted without
 * compiling them, and a number range counts as one, since minimatch compiles it as one.
 */
function globMatchers(pattern) {
  if (braceExpand(pattern.replace(NUMBER_RANGE, '0')).length <= GLOB_COMPILED_ROWS) {
    const matcher = new Minimatch(pattern, { dot: true });
    if (matcher.set.length <= GLOB_ROWS_AT_ONCE) return { matchers: [matcher], negated: false };
  }
  // As minimatch reads a whole pattern: a comment matches nothing, and each leading '!' negates.
  if (pattern.startsWith('#')) return { matchers: [], negated: false };
  const [marks] = /^!*/.exec(pattern);
  const options = { dot: true, nobrace: true, nocomment: true, nonegate: true };
  const rows = braceExpand(pattern.slice(marks.length));
  return {
    matchers: rows.values().map(row => new Minimatch(row, options)),
    negated: marks.length % 2 === 1,
  };
}

/**
 * The pattern comes from a model that has read the repository, so matching it is bounded: the event
 * loop runs between short slices, and the whole match stops at a time limit. Both are checked after
 * every path a matcher tests (globMatchers keeps one test short).
 */
async function globTool(root, input) {
  if (typeof input.pattern !== 'string' || input.pattern.length > 500)
    return 'Error: a bounded glob pattern is required';
  const files = await walkFilesAsync(root);
  const { matchers, negated } = globMatchers(input.pattern);
  const matched = new Set();
  let spent = 0;
  let started = performance.now();
  for (const matcher of matchers) {
    let inOrder = 0;
    for (const file of files) {
      if (matched.has(file) || matcher.match(file)) {
        matched.add(file);
        // No later file can be among the first matches, whatever the other matchers add.
        if (++inOrder === GLOB_MAX_MATCHES && !negated) break;
      }
      const elapsed = performance.now() - started;
      if (elapsed < GLOB_SLICE_MS) continue;
      spent += elapsed;
      if (spent > GLOB_TIME_LIMIT_MS)
        return 'Error: the glob pattern takes too long to match; use a simpler one';
      await new Promise(resolve => setImmediate(resolve));
      started = performance.now();
    }
  }
  const matches = files.filter(file => matched.has(file) !== negated).slice(0, GLOB_MAX_MATCHES);
  return matches.join('\n') || '(no matches within the 20,000-file inventory limit)';
}

/**
 * One argument of a Windows command line, always in double quotes: a backslash stays literal except
 * before a double quote, so those are doubled, and a double quote is written \" (the rules of
 * CommandLineToArgvW and the C runtime).
 */
const quoteWindowsArgument = arg =>
  `"${arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;

/**
 * The environment the tools write for a child: the program-search variable on Windows
 * (withProgramSearch) and only the absolute PATH entries (keepAbsolutePath). Loading
 * program-search.cjs cleaned this process's PATH; it is cleaned again here in case something changed
 * it since, because libuv joins a relative entry to the child's working folder, the reviewed root.
 */
function childEnvironment(env) {
  return keepAbsolutePath(withProgramSearch(env));
}

/**
 * Every program the tools start, started the same way. On Windows a program reads its own command
 * line, and an MSYS2 or Cygwin build (Git for Windows' cat, grep, sort and the rest) strips single
 * quotes, expands braces, wildcards and a leading ~, and reads more arguments from the file a word
 * starting with @ names, in every word libuv leaves without quotes ('..'/x reads ../x). Inside
 * double quotes it reads every character as written, as a native program does, so every argument
 * is quoted here and execFile passes the line verbatim: the program reads the word the checks read.
 * Elsewhere the arguments are passed as they are. On every system the child's input pipe is closed
 * at once (execFile takes no stdio option): no program the tools start reads standard input, and
 * one that reads it when given no file (cat, sort, the Windows find.exe that takes "find ." as a
 * search string) sees the end of input instead of waiting for the timeout. agent_tools.py
 * _run_program gives its child the null device.
 */
function startProgram(program, args, options) {
  const started =
    process.platform === 'win32'
      ? execFileAsync(program, args.map(quoteWindowsArgument), {
          ...options,
          windowsVerbatimArguments: true,
        })
      : execFileAsync(program, args, options);
  started.child?.stdin?.destroy();
  return started;
}

/*
 * The environment of every git the tools start (docs/development.md, "The git environment of the
 * review tools"). No transport: git never fetches a missing object from a promisor remote (whose
 * upload-pack program the repository names), and no protocol is allowed if anything else tries.
 * Each stops a lazy fetch alone; git older than 2.45 knows only GIT_ALLOW_PROTOCOL. The tool's own
 * git directory names no remote, so these are a constant second layer under it. agent_tools.py
 * _git_environment gives the same two.
 */
const GIT_NETWORK_VARIABLES = Object.freeze({ GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: 'none' });

/*
 * The two rows of the interim table of settings given through GIT_CONFIG_COUNT that stay: an empty
 * ignore and attributes file (none). The tool's own git directory replaced every other row, since
 * git reads no configuration and no hook of the repository's own .git; it does not replace these.
 * With both keys unset git reads the user's own HOME/.config/git/ignore and attributes (or
 * $XDG_CONFIG_HOME/git/...) for every repository and for the Grep tool's search outside one: an
 * ignore file hides untracked files and git check-ignore -v prints its path and lines, an attributes
 * file makes text files binary (the Grep tool's -I then skips them). An environment pair wins over
 * every configuration file, the tool's own included. Git older than 2.31 ignores the pairs.
 * agent_tools.py _git_environment gives the same.
 */
const GIT_USER_FILE_SETTINGS = Object.freeze([
  ['core.excludesFile', ''],
  ['core.attributesFile', ''],
]);
const GIT_USER_FILE_PAIRS = Object.freeze({
  GIT_CONFIG_COUNT: String(GIT_USER_FILE_SETTINGS.length),
  ...Object.fromEntries(
    GIT_USER_FILE_SETTINGS.flatMap(([key, value], index) => [
      [`GIT_CONFIG_KEY_${index}`, key],
      [`GIT_CONFIG_VALUE_${index}`, value],
    ]),
  ),
});

/**
 * The environment every git the tools start gets: env, the two configuration pairs that leave the
 * user's own ignore and attributes files unread, and the two network variables.
 */
function gitEnvironment(env) {
  return { ...env, ...GIT_USER_FILE_PAIRS, ...GIT_NETWORK_VARIABLES };
}

/**
 * The git directory the Grep tool's git starts with (plan step 12): an empty folder in the base of
 * the process's builder of the tool's own git directories (git-shadow.cjs), made once per process,
 * named with forward slashes. git takes an empty folder named by GIT_DIR as no repository, and git
 * grep --no-index needs none, so it reads no configuration of the reviewed repository or of one
 * that encloses the folder (before, it searched upwards for one) and answers in every folder shape,
 * served or not. The builder removes its base at exit. The folder is checked at every use (a plain
 * folder, not a link, and empty) and made again when it is not.
 */
let emptyGitDirectory = null;
function isEmptyFolder(folder) {
  try {
    const info = fs.lstatSync(folder);
    return !info.isSymbolicLink() && info.isDirectory() && fs.readdirSync(folder).length === 0;
  } catch {
    return false;
  }
}
function emptyGitDir() {
  if (emptyGitDirectory !== null && isEmptyFolder(emptyGitDirectory)) return emptyGitDirectory;
  emptyGitDirectory = null;
  const made = path.join(shadowBuilderOfProcess().base, 'empty-git-dir');
  fs.rmSync(made, { recursive: true, force: true });
  fs.mkdirSync(made, { recursive: true });
  if (!isEmptyFolder(made)) throw new Error('the empty git directory is not empty');
  emptyGitDirectory = made.split(path.sep).join('/');
  return emptyGitDirectory;
}

// Git ships the same bounded native regex search on Windows and POSIX; no standalone grep is required.
// Run fixed-size batches one after another so output stays bounded and ordered. gitDir is the
// Grep tool's empty folder (emptyGitDir), made before the first batch.
async function grepBatches(root, flags, pattern, files, gitDir, index = 0, result = '') {
  if (index >= files.length || result.length >= OUTPUT_LIMIT) return result;
  let stdout = '';
  try {
    const args = [
      '--no-pager',
      '--no-optional-locks',
      '--literal-pathspecs',
      '-c',
      'core.fsmonitor=false',
      '-c',
      'core.pager=cat',
      'grep',
      '--no-index',
      '-n',
      '-H',
      '-I',
      '-E',
      ...(flags.includes('i') ? ['-i'] : []),
      '-e',
      pattern,
      '--',
      ...files
        .slice(index, index + GREP_BATCH)
        .map(file => path.relative(root, file).split(path.sep).join('/')),
    ];
    ({ stdout } = await startProgram('git', args, {
      cwd: root,
      timeout: 10_000,
      maxBuffer: 1024 * 1024,
      windowsHide: true,
      env: gitEnvironment({
        ...childEnvironment({
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          LANG: 'en_US.UTF-8',
          GIT_CONFIG_NOSYSTEM: '1',
          GIT_CONFIG_GLOBAL: osNull(),
          GIT_TERMINAL_PROMPT: '0',
        }),
        GIT_DIR: gitDir,
        GIT_WORK_TREE: root,
      }),
    }));
  } catch (error) {
    if (error.code !== 1) throw new Error(error.message.slice(0, 300));
  }
  return grepBatches(root, flags, pattern, files, gitDir, index + GREP_BATCH, result + stdout);
}

async function grepTool(root, input) {
  if (typeof input.pattern !== 'string' || input.pattern.length > 1000)
    return 'Error: a bounded pattern is required';
  const target = safeResolvePath(root, input.path || '.');
  if (!target) return 'Error: search path is outside the repository';
  const files = (await fs.promises.stat(target)).isFile()
    ? [target]
    : (await walkFilesAsync(target)).map(file => path.join(target, file));
  // Use Git's native regex engine rather than an unbounded model-controlled JavaScript regex.
  // Files are checked in order and selection stops at the cap. Sizes are read a small group at a time,
  // and only a failure before the cap counts, so the outcome matches checking one file after another.
  const selected = [];
  for (let start = 0; start < files.length && selected.length < GREP_MAX_FILES;) {
    const group = files.slice(start, start + GREP_STAT_GROUP);
    start += group.length;
    const sizes = await Promise.allSettled(group.map(file => fs.promises.stat(file)));
    for (const [index, result] of sizes.entries()) {
      if (selected.length >= GREP_MAX_FILES) break;
      if (result.status === 'rejected') throw result.reason;
      if (result.value.size <= GREP_FILE_MAX_BYTES) selected.push(group[index]);
    }
  }
  const flags = String(input.flags || '').includes('i') ? '-nHiE' : '-nHE';
  // A folder the builder cannot make (no temporary folder, one that cannot be written) gets the
  // outside refusal the Bash tool gives for it, never the error's own text (an error number and
  // the temporary path). A folder with no file to search needs none.
  let gitDir = null;
  if (selected.length)
    try {
      gitDir = emptyGitDir();
    } catch {
      throw new Error('Command path is outside the repository');
    }
  try {
    const result = await grepBatches(root, flags, input.pattern, selected, gitDir);
    return result.slice(0, OUTPUT_LIMIT) || '(no matches within inspection limits)';
  } catch (error) {
    return `Error: ${error.message}`;
  }
}

function gitArguments(args) {
  const [subcommand, ...rest] = args;
  const noExternalDiff = ['log', 'show', 'diff'].includes(subcommand)
    ? ['--no-ext-diff', '--no-textconv']
    : [];
  return [
    '--no-pager',
    '--no-optional-locks',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'core.pager=cat',
    // Empty: git never runs the repository's own alternate-refs command (see GIT_UNSAFE_FLAG).
    '-c',
    'core.alternateRefsCommand=',
    subcommand,
    ...noExternalDiff,
    ...rest,
  ];
}

/*
 * The full git isolation (docs/development.md, "The tool's own git directory"): git started for a
 * folder that holds a .git gets GIT_DIR naming a small git directory the tool builds for it
 * (git-shadow.cjs: the repository's objects through one alternates line, checked copies of its
 * refs, index and a few plain files, a configuration of the tool's own) and GIT_WORK_TREE naming
 * the folder, so git reads no configuration, hook, attribute driver or link of the repository's own
 * .git. A folder the builder cannot serve gets the outside refusal and no git starts. The interim
 * table of settings it replaced is gone but for the two rows about the user's own ignore and
 * attributes files, which it does not replace (gitEnvironment).
 */
let shadowBuilder = null;

/**
 * The process's builder, made at the first git call (git-shadow.cjs loads on first use). Its base
 * is a folder of its own in os.tmpdir(), which in the hosted Workbench is the profile's own
 * temporary folder (profile-worker.cjs sets TMPDIR, TEMP and TMP before anything starts); on
 * Windows only in a private parent (the temporary folder when nobody but the user, SYSTEM and
 * Administrators may write it, otherwise <profile>\.threatlint\git-shadow); the builder checks
 * that it is writable, and each call that the root and the base lie outside each other.
 */
function shadowBuilderOfProcess() {
  if (shadowBuilder === null) shadowBuilder = require('./git-shadow.cjs').createShadowBuilder();
  return shadowBuilder;
}

/**
 * The tool's own git directory for root ({ gitDir, workTree, generation, env }), or null when the
 * folder holds no .git; throws the outside refusal when the builder cannot serve it (or cannot
 * write its git directory).
 */
async function gitShadowFor(root) {
  try {
    return await shadowBuilderOfProcess().shadowFor(root);
  } catch {
    throw new Error('Command path is outside the repository');
  }
}

/**
 * What git's environment gains for root, and the tool's own git directory (or null): GIT_DIR and
 * GIT_WORK_TREE for a folder that holds a .git; GIT_DIR=.git for one that does not (the working
 * folder is the root), so git searches neither the parents nor the folder itself as a bare
 * repository and finds none. Throws the outside refusal otherwise.
 */
async function gitLocation(root) {
  const shadow = await module.exports.gitShadowFor(root);
  return { env: shadow ? shadow.env : { GIT_DIR: '.git' }, shadow };
}

/*
 * Decision 7 of the git isolation (the owner, 2026-12-03): git on Windows walks through a junction
 * when it lists or searches untracked files, so in a folder that holds a link to a folder outside it
 * (git-shadow.cjs outsideFolderLink, walked once per folder in this process) git status, git
 * ls-files and git grep get the outside refusal; every other subcommand runs. git on Linux and macOS
 * takes a symbolic link to a folder as one entry and does not walk it. agent_tools.py refuses the
 * same.
 */
const UNTRACKED_WALKERS = new Set(['status', 'ls-files', 'grep']);
const REFUSES_LINKED_FOLDERS = process.platform === 'win32';

/** Whether git's subcommand would walk a folder link of root that leads outside it. */
async function walksALinkOutside(root, subcommand) {
  return (
    REFUSES_LINKED_FOLDERS &&
    UNTRACKED_WALKERS.has(subcommand) &&
    shadowBuilderOfProcess().linksOutside(root)
  );
}

/**
 * The parts of git's words (those after the subcommand) that git reads as a path after a colon:
 * <revision>:<path> names a file in a tree, :<path> and :<stage>:<path> one in the index, and
 * :/<path>, :!<path>, :^<path> and :(<magic>)<path> are pathspecs with magic. When such a word names
 * neither a revision nor a file, git's diagnosis looks the part up on disk and prints whether it is
 * there, so each part is a path word whatever git makes of the word. The words are those that do not
 * start with '-', every word after a standalone '--', and the value of git log's and git show's -L
 * (gitColonWords); the values of other options wait for the git option table. Judging the part
 * after every colon is as safe as git's own split, and refuses no honest revision. With windows, a
 * rooted part right after a letter and its colon is read as the drive's path they spell
 * (colonPathParts). A part two words give is given once. agent_tools.py _git_colon_path_parts is
 * the same.
 */
function gitColonPathParts(words, subcommand = '', windows = false) {
  return [
    ...new Set(
      gitColonWords(words, subcommand)
        .flatMap(word => colonPathParts(word, windows))
        .filter(Boolean),
    ),
  ];
}

/**
 * The most colons the words the colon rule judges may hold in all (verifyGitColonParts). Each colon
 * gives a part and each part a walk of the file system, so a word of thousands of colons took
 * seconds; the honest git commands of the review corpus hold at most 4.
 */
const GIT_COLON_LIMIT = 64;

/**
 * The git subcommands that read the value of -L as <range>:<path>, as the next word or attached to
 * -L, also after -q in one short-option cluster (-qL); their own options hold no other short one
 * and no long spelling of -L. git grep's -L takes no value, and git blame's names no path.
 */
const LINE_RANGE_SUBCOMMANDS = new Set(['log', 'show']);

/**
 * The words of git's words the colon rule judges: those that do not start with '-', every word
 * after a standalone '--', and, for git log and git show (LINE_RANGE_SUBCOMMANDS), the value of -L
 * before that '--', whatever its first character. The value of a bare -L, the next word, is still
 * read as a word of its own: an option that takes the next word takes a bare -L as its value too
 * (git log --decorate-refs -L -L '-1,2:<path>' gives the first -L to --decorate-refs), so an -L
 * there is read as -L and its own next word is judged, and a '--' there ends the options. A next
 * word that does not start with '-' is judged where it is read, once. agent_tools.py
 * _git_colon_words is the same.
 */
function gitColonWords(words, subcommand = '') {
  const judged = [];
  let ended = false;
  for (let index = 0; index < words.length; index++) {
    const word = words[index];
    if (word === '--' && !ended) ended = true;
    else if (ended || !word.startsWith('-')) judged.push(word);
    else if (LINE_RANGE_SUBCOMMANDS.has(subcommand) && /^-q*L/.test(word)) {
      const value = word.slice(word.indexOf('L') + 1);
      if (value) judged.push(value);
      else if (index + 1 < words.length && words[index + 1].startsWith('-'))
        judged.push(words[index + 1]);
    }
  }
  return judged;
}

/**
 * The parts of one git word git reads as a path after a colon (gitColonPathParts), each once. A
 * word that starts with ':' also gives what git's parse_short_magic leaves: the word after ':', a
 * run of '/', '!' and '^' that may be empty, and one optional ':' ('::<path>' is the pathspec
 * <path>); and, as every other word, the part after each colon after its first character (git log
 * -L ':<funcname>:<path>' names the path after the second one). With windows, a rooted part (one
 * slash or backslash first, windowsRootedWithoutDrive) right after a colon that follows a letter is
 * given as the path the letter, the colon and the part spell (C:\x for C:\x, D:/x for HEAD:/x):
 * git reads a rooted part on the drive of its working folder, the root's, so that path names the
 * same file when the letter is the root's drive, and lies outside the root when it is another. A
 * part after another character, and a share after a letter (HEAD://host/share), is given as it is.
 * Never off Windows, where C:/x is a relative path and git reads the absolute /x.
 */
function colonPathParts(word, windows = false) {
  const parts = [];
  // Long pathspec magic: the path after the magic's closing parenthesis.
  if (word.startsWith(':(')) {
    if (word.includes(')')) parts.push(word.slice(word.indexOf(')') + 1));
  }
  // Short magic: git's check of a file name strips exactly ':/', ':!' or ':^' and looks the rest
  // up; the pathspec is what follows the run of magic characters and one optional colon.
  else if (/^:[/!^]/.test(word)) parts.push(word.slice(2), word.slice(1).replace(/^[/!^]+:?/, ''));
  // A stage of the index (:0:<path>), or the index itself (:<path>).
  else if (/^:[0-9]:/.test(word)) parts.push(word.slice(3));
  else if (word.startsWith(':')) parts.push(word.slice(1));
  // git's parse_short_magic, whose run of magic characters may be empty (::<path>).
  if (word.startsWith(':') && !word.startsWith(':('))
    parts.push(word.slice(1).replace(/^[/!^]*:?/, ''));
  // <revision>:<path>, judged after every colon; a leading colon was read above.
  for (let index = word.indexOf(':', 1); index !== -1; index = word.indexOf(':', index + 1)) {
    const part = word.slice(index + 1);
    const drive = windows && /[A-Za-z]/.test(word[index - 1]) && windowsRootedWithoutDrive(part);
    parts.push(drive ? word.slice(index - 1) : part);
  }
  return [...new Set(parts)];
}

/**
 * The parts of git's words verifyGitColonParts judges (gitColonPathParts). On Windows a rooted part
 * right after a letter and its colon is read as that drive's path (colonPathParts) only where the
 * root the checks use is on the drive of its final path (fs.realpathSync.native): git's
 * setup_work_tree() changes to the work tree's final path, so with the root S:\repo on a drive that
 * subst maps to C:\long, git reads the /repo/x of S:/repo/x (the revision S and the path /repo/x)
 * on C:, as C:\repo\x, not S:\repo\x. Elsewhere, and where the final path cannot be had, such a
 * part is judged as written, rooted, and so refused. The final path is asked once a command, only
 * where a part would be read so, and counts one lookup.
 */
function gitColonPartsAsRead(repoPath, words, subcommand, budget) {
  const written = gitColonPathParts(words, subcommand);
  if (process.platform !== 'win32') return written;
  const read = gitColonPathParts(words, subcommand, true);
  if (read.length === written.length && read.every((part, index) => part === written[index]))
    return written;
  lookUp(budget, 1);
  return onTheDriveOfItsFinalPath(repoPath) ? read : written;
}

/** Whether a Windows folder is on the drive of its final path (fs.realpathSync.native). */
function onTheDriveOfItsFinalPath(folder) {
  const drive = spelled => /^([A-Za-z]):/.exec(spelled)?.[1].toUpperCase();
  try {
    return drive(folder) !== undefined && drive(folder) === drive(fs.realpathSync.native(folder));
  } catch {
    return false;
  }
}

/**
 * Refuses a git command when a part of its words after a colon (gitColonPathParts), judged as the
 * path word of a program other than git in verifyCommandPaths, is not a path inside the root,
 * whatever it looks like and whether or not it exists. Words that hold more than GIT_COLON_LIMIT
 * colons in all are refused before any part is built. Every part is then judged on its text alone,
 * and the first refused ends the check before anything looks any part up: on Windows a share,
 * namespace, device or drive-relative part, a rooted part and one that climbs above the drive or
 * share root, a rooted part right after a letter and its colon having been read as that drive's
 * path where the root is on the drive of its final path (gitColonPartsAsRead); on every system one
 * outside the root. Only then are the parts' links walked, each reading (form and walk) once: on
 * Windows one that leads to a share first, then on every system one that leads outside the root.
 * On Windows a part is judged in every reading it has (windowsReadings), as a word is.
 * The whole word is judged as before. agent_tools.py _check_git_colon_parts refuses the same (the
 * command line's root is its final path).
 */
function verifyGitColonParts(repoPath, words, subcommand = '', budget = undefined) {
  const windows = process.platform === 'win32';
  const colons = gitColonWords(words, subcommand).reduce(
    (sum, word) => sum + word.split(':').length - 1,
    0,
  );
  if (colons > GIT_COLON_LIMIT) throw new Error('Command path is outside the repository');
  const readings = gitColonPartsAsRead(repoPath, words, subcommand, budget).flatMap(part => {
    lookUp(budget, 0, part);
    // Each part in every reading it has on Windows (windowsReadings).
    let read = [{ form: part, walk: part }];
    if (windows) read = windowsDriveRelative(part) ? [null] : windowsReadings(repoPath, part);
    for (const reading of read)
      if (
        !reading ||
        (windows &&
          (windowsRootedWithoutDrive(part) ||
            windowsClimbsAboveVolume(repoPath, part) ||
            windowsClimbsAboveVolume(repoPath, reading.walk))) ||
        !inside(repoPath, path.resolve(repoPath, reading.form)) ||
        !inside(repoPath, path.resolve(repoPath, reading.walk))
      )
        throw new Error('Command path is outside the repository');
    return read;
  });
  // Two parts read alike are looked up once: their checks would answer the same again.
  const distinct = [
    ...new Map(readings.map(reading => [`${reading.form}\0${reading.walk}`, reading])).values(),
  ];
  if (
    windows &&
    distinct.some(
      ({ form, walk }) =>
        linkReachesShare(repoPath, form, budget) ||
        ((walk.split(/[\\/]/).includes('..') || path.resolve(repoPath, walk) !== form) &&
          linkReachesShare(repoPath, walk, budget)),
    )
  )
    throw new Error('Command path escapes through a symlink');
  for (const { form, walk } of distinct) {
    const resolved = path.resolve(repoPath, form);
    const walked = path.resolve(repoPath, walk);
    if (
      !inside(repoPath, openedPath(repoPath, walk, budget)) ||
      (walked !== resolved &&
        !inside(repoPath, openedPath(repoPath, path.relative(repoPath, resolved), budget))) ||
      (exists(budget, resolved, repoPath) && !safeResolvePath(repoPath, form, budget))
    )
      throw new Error('Command path escapes through a symlink');
  }
}

/**
 * git's answer with the tool's own git directory written as .git, as git writes a repository's own:
 * a reply, a failure's 'Command failed' text included, never holds the tool's temporary folder.
 */
function withoutGeneration(text, shadow) {
  const flags = process.platform === 'win32' ? 'gi' : 'g';
  return [...generationSpellings(shadow)]
    .sort((left, right) => right.length - left.length)
    .reduce(
      (result, spelling) =>
        result.replace(new RegExp(spelling.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&'), flags), '.git'),
      text,
    );
}

const C_QUOTED = new Map([
  [7, 'a'],
  [8, 'b'],
  [9, 't'],
  [10, 'n'],
  [11, 'v'],
  [12, 'f'],
  [13, 'r'],
  [34, '"'],
  [92, '\\'],
]);

/**
 * text as git's quote_c_style writes it between double quotes with core.quotePath on (git
 * check-ignore -v, a path with a byte outside printable ASCII): a double quote and a backslash
 * escaped, a control character by its letter or in octal, every byte of UTF-8 from 0x7f in octal.
 * agent_tools.py _c_quoted is the same.
 */
function cQuoted(text) {
  return [...Buffer.from(text, 'utf8')]
    .map(byte => {
      if (C_QUOTED.has(byte)) return `\\${C_QUOTED.get(byte)}`;
      if (byte < 0x20 || byte >= 0x7f) return `\\${byte.toString(8).padStart(3, '0')}`;
      return String.fromCharCode(byte);
    })
    .join('');
}

/**
 * Every spelling of the tool's own git directory git may print: as GIT_DIR names it, with either
 * separator, relative to the folder (git rev-parse --shared-index-path) and C-quoted (git
 * check-ignore -v under a temporary folder with a non-ASCII name). agent_tools.py
 * _generation_spellings is the same (it also adds the locale's reading of git's bytes).
 * git spells the folder relative to its working folder's final path (long names, links followed),
 * while the folder reaches the tools from fs.realpathSync, which keeps an 8.3 short name (GitHub's
 * Windows runner: C:\Users\RUNNER~1): so relative to the folder's native real path too, the
 * spelling agent_tools.py takes from os.path.realpath.
 */
function generationSpellings(shadow) {
  const spellings = new Set([shadow.gitDir, shadow.generation]);
  for (const folder of new Set([shadow.workTree, nativeRealPath(shadow.workTree)])) {
    const relative = path.relative(folder, shadow.generation);
    if (!path.isAbsolute(relative)) spellings.add(relative);
  }
  for (const spelling of [...spellings]) {
    spellings.add(spelling.split('\\').join('/'));
    spellings.add(spelling.split('/').join('\\'));
  }
  for (const spelling of [...spellings]) spellings.add(cQuoted(spelling));
  return spellings;
}

/** folder's native real path, or folder itself when it cannot be read (gone since git ran). */
function nativeRealPath(folder) {
  try {
    return fs.realpathSync.native(folder);
  } catch {
    return folder;
  }
}

async function bashTool(root, input, spellings = undefined) {
  const parsed = parseReadCommand(input.command || input.cmd);
  if (!parsed)
    return 'Error: command not permitted; use one read-only command without shell operators';
  verifyCommandPaths(root, parsed.program, parsed.args, pathBudget(spellings));
  const args = parsed.program === 'git' ? gitArguments(parsed.args) : parsed.args;
  const env = childEnvironment({
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    LANG: 'en_US.UTF-8',
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: osNull(),
    RG_CONFIG_PATH: '',
  });
  const { env: located, shadow } =
    parsed.program === 'git' ? await module.exports.gitLocation(root) : { env: {}, shadow: null };
  if (parsed.program === 'git' && (await walksALinkOutside(root, parsed.args[0])))
    throw new Error('Command path is outside the repository');
  const hide = text => (shadow ? withoutGeneration(text, shadow) : text);
  let output;
  try {
    output = await startProgram(parsed.program, args, {
      cwd: root,
      env: parsed.program === 'git' ? gitEnvironment({ ...env, ...located }) : env,
      timeout: 30_000,
      maxBuffer: 2 * 1024 * 1024,
      windowsHide: true,
    });
  } catch (error) {
    if (shadow && typeof error?.message === 'string') error.message = hide(error.message);
    throw error;
  }
  return hide(output.stdout + output.stderr).slice(0, OUTPUT_LIMIT);
}

const TOOLS = { Read: readTool, Glob: globTool, Grep: grepTool, Bash: bashTool };

async function executeTool(name, input, repoPath) {
  try {
    const tool = Object.hasOwn(TOOLS, name) ? TOOLS[name] : null;
    if (!tool) return `Error: unknown tool ${name}`;
    const root = fs.realpathSync(repoPath);
    // The root's spellings, once a call, for the Bash checks' walks (rootSpellings).
    return await tool(root, input || {}, rootSpellings(repoPath, root));
  } catch (error) {
    return `Tool error: ${String(error.message).slice(0, 500)}`;
  }
}

function osNull() {
  return process.platform === 'win32' ? 'NUL' : '/dev/null';
}

module.exports = {
  PATH_LOOKUP_LIMIT,
  TEXT_PER_LOOKUP,
  executeTool,
  gitColonPathParts,
  gitLocation,
  gitShadowFor,
  isCommandSafe,
  parseReadCommand,
  pathBudget,
  rootSpellings,
  safeResolvePath,
  verifyCommandPaths,
  walkFiles,
  walkFilesAsync,
  inside,
  windowsReading,
  windowsRootedWithoutDrive,
  windowsClimbsAboveVolume,
};
