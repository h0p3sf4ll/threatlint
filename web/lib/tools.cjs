'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { parse } = require('shell-quote');
const { minimatch } = require('minimatch');
const { withProgramSearch } = require('./program-search.cjs');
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

function inside(root, candidate) {
  const relative = path.relative(root, candidate);
  return (
    relative === '' ||
    (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative))
  );
}

// Reserved DOS device names (any case, with any extension, trailing spaces or a stream): which of
// them Win32 opens as the device, and in which folder, differs between Windows versions.
const WINDOWS_DEVICES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  'CONIN$',
  'CONOUT$',
  ...['COM', 'LPT'].flatMap(port =>
    [...'0123456789', ...String.fromCharCode(0xb9, 0xb2, 0xb3)].map(digit => port + digit),
  ),
]);
// Two leading separators of either kind (a share, \\?\ or \\.\), or \??\: Windows reaches the
// network or a device as soon as anything opens such a word.
const WINDOWS_REFUSED_START = /^(?:[\\/]{2}|[\\/]\?\?(?:[\\/]|$))/;
const WINDOWS_DRIVE = /^[A-Za-z]:/;

const isWindowsDevice = part =>
  WINDOWS_DEVICES.has(
    part
      .replace(/[. ]+$/, '')
      .split(/[.:]/, 1)[0]
      .replace(/ +$/, '')
      .toUpperCase(),
  );

/**
 * Win32 opens a reserved device name only as the last name of a path ('src\con\x' is an ordinary
 * path): the last part as written, or the last name the word itself leaves once '.' and '..' are
 * applied ('NUL\.' opens <root>\NUL). A name removed by '..', and the root's own names, never count.
 */
function namesWindowsDevice(parts) {
  const names = [];
  for (const part of parts) {
    if (part === '..') names.pop();
    else if (part !== '' && part !== '.') names.push(part);
  }
  return isWindowsDevice(parts[parts.length - 1]) || isWindowsDevice(names.at(-1) ?? '');
}

/**
 * Win32's trimming of names (GetFullPathNameW): the last one loses every trailing dot and space,
 * any other one a single trailing dot; '.' and '..' stay.
 */
function trimmedWindowsNames(names, lastIsName) {
  return names.map((name, index) => {
    if (name === '.' || name === '..') return name;
    if (index === names.length - 1 && lastIsName) return name.replace(/[. ]+$/, '');
    return name.endsWith('.') && !name.endsWith('..') ? name.slice(0, -1) : name;
  });
}

// A colon and what follows it select a stream of the object named before it: that object is the
// one every check looks at.
const locatedWindowsNames = names => names.map(name => name.split(':', 1)[0]).filter(Boolean);

/**
 * How a Win32 program started in `root` reads a path word, decided on its text alone and before
 * any file-system call, or null when the word is refused on its text: a share or a namespace word
 * reaches the network or a device when it is opened, and a reserved device name opens the device.
 * `form` is the absolute path GetFullPathNameW makes of the word: '.' and '..' applied, then the
 * names trimmed and cut at a colon; a drive-relative word is read from the root on the root's
 * drive, and from that drive's own root on another, as the started program has no folder of its
 * own there. `walk` keeps '.' and '..' as written, each part trimmed the same way, for the link
 * walk that follows links before a '..' (openedPath). Node's file calls skip Win32's trimming, so
 * the checks look up these texts, never the word itself. Tested against every row of
 * tests/fixtures/windows-path-words.json, which agent_tools.py _windows_reading also follows. With
 * `devices` false a device name is read as a name (a word searched for, see deviceTested).
 */
function windowsReading(root, word, devices = true) {
  if (WINDOWS_REFUSED_START.test(word)) return null;
  const drive = WINDOWS_DRIVE.test(word) ? word.slice(0, 2) : '';
  let parts = word.slice(drive.length).split(/[\\/]/);
  const anchored = parts.length > 1 && parts[0] === '';
  if (anchored) parts = parts.slice(1);
  if (devices && namesWindowsDevice(parts)) return null;
  const rootDrive = WINDOWS_DRIVE.test(root) ? root.slice(0, 2) : '';
  const onDrive = drive && (anchored || drive.toUpperCase() !== rootDrive.toUpperCase());
  const endsInName = !(parts.length > 1 && parts[parts.length - 1] === '');
  let walk = locatedWindowsNames(trimmedWindowsNames(parts, endsInName).filter(Boolean)).join('\\');
  if (onDrive) walk = `${drive}\\${walk}`;
  else if (anchored) walk = `\\${walk}`;
  let base = root;
  if (onDrive) base = `${drive}\\`;
  else if (anchored) base = path.win32.parse(root).root;
  const prefix = path.win32.parse(base).root;
  const names = base.slice(prefix.length).split('\\').filter(Boolean);
  for (const part of parts) {
    if (part === '..') names.pop();
    else if (part !== '' && part !== '.') names.push(part);
  }
  const form = prefix + locatedWindowsNames(trimmedWindowsNames(names, endsInName)).join('\\');
  return { form, walk };
}

function safeResolvePath(repoPath, filePath) {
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
  // So is a path through a link that leads to a share, before realpath could follow it: walked in
  // the form Win32 reads ('lnk:x' is a stream of what lnk points at, and realpath follows lnk where
  // lstat of 'lnk:x' finds nothing), and as written, which is what realpath looks up.
  const written = path.resolve(repoPath, filePath);
  if (
    reading !== undefined &&
    ((reading && linkReachesShare(repoPath, reading.form)) ||
      ((!reading || reading.form !== written) && linkReachesShare(repoPath, written)))
  )
    return null;
  try {
    const root = fs.realpathSync(repoPath);
    const resolved = fs.realpathSync(path.resolve(root, filePath));
    return inside(root, resolved) ? resolved : null;
  } catch {
    return null;
  }
}

const OUTPUT_OR_HOOK_FLAG =
  /^(-{1,2}(?:output|exec|ext-diff|textconv|config|files-from|pre|include|file-list|out)(?:=|$)|--(?:open|sort-files)|-[of]$)/;
// --alternate-refs runs core.alternateRefsCommand from the repository's own configuration.
const GIT_UNSAFE_FLAG =
  /^(?:--(?:git-dir|work-tree|upload-pack|receive-pack|exec-path|output|no-index|ext-diff|textconv|alternate)|-[cC]$)/;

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

// The short options of grep and rg that take the rest of a cluster or the next word as their value.
const VALUE_LETTERS = { grep: 'efmABCdD', rg: 'ABCEMTdefgjmrt' };

// Per-program argument checks; each returns true when an argument set must be rejected.
const PROGRAM_DENY = {
  // git grep -O / --open-files-in-pager runs a pager program; refuse it in a short cluster or an abbreviated long form.
  git: rest =>
    !GIT_COMMANDS.has(rest[0]) ||
    rest.some(arg => GIT_UNSAFE_FLAG.test(arg)) ||
    (rest[0] === 'grep' && rest.some(arg => /^(?:-[^-]*O|--op)/.test(arg))),
  // find -files0-from (findutils 4.9+) reads its starting points from a list file; -follow walks
  // through links (agent_tools.py _SYMLINK_FOLLOWING_OPTIONS refuses it too). On Windows the
  // find.exe of System32 splits a quoted word at an embedded double quote and takes no backslash as
  // an escape, so one such word could hand it a switch and a file outside the root (agent_tools.py
  // refuses it too); Windows forbids a double quote in a file name.
  find: rest =>
    rest.some(
      arg =>
        /^-(?:exec|execdir|ok|okdir|delete|fprint|fprintf|fls|files0-from|follow)/.test(arg) ||
        (process.platform === 'win32' && arg.includes('"')),
    ),
  // ls -L / --dereference reports what links point at; an L anywhere in a short cluster counts, as
  // in agent_tools.py _SYMLINK_FOLLOWING_FLAGS, because BSD ls (macOS) -I, -T and -w take no value.
  ls: rest => rest.some(arg => /^-[^-]*L/.test(arg) || arg.startsWith('--der')),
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
  // which can name files outside the repository.
  wc: rest => rest.some(arg => abbreviates(arg, '--files0-from')),
  // file -C / --compile writes a compiled magic file into the working folder; -m, -e, -F and -P
  // take the rest of a cluster as their value.
  file: rest =>
    rest.some(
      arg =>
        clusterHas(arg, 'Cf', 'meFP') ||
        abbreviates(arg, '--compile') ||
        abbreviates(arg, '--files-from'),
    ),
  // uniq INPUT OUTPUT truncates OUTPUT before it reads; '-' names standard input or output, and
  // every word after '--' is an operand. Words that do not start with '-' count, as before.
  uniq: rest => {
    const ended = rest.indexOf('--');
    const operands = rest.filter(
      (arg, at) => !arg.startsWith('-') || arg === '-' || (ended >= 0 && at > ended),
    );
    return (
      rest.filter(arg => !arg.startsWith('-')).length > 1 ||
      operands.slice(1).some(arg => arg !== '-')
    );
  },
  // rg -L follows links in a short cluster too; -A, -B, -C, -E, -M, -T, -d, -e, -f, -g, -j, -m, -r
  // and -t take the rest of a cluster as their value ("rg -eL" searches for L).
  rg: rest =>
    rest.some(
      arg =>
        /^(?:--(?:pre|hostname-bin)|--no-ignore|--follow|-L$)/.test(arg) ||
        clusterHas(arg, 'L', VALUE_LETTERS.rg),
    ),
  // grep -R and every abbreviation of --dereference-recursive follow links, and so does BSD grep's
  // -S (macOS); -e, -f, -m, -A, -B, -C, -d and -D take the rest of a cluster as their value.
  grep: rest =>
    rest.some(
      arg =>
        /^-[^-]*R/.test(arg) ||
        clusterHas(arg, 'S', VALUE_LETTERS.grep) ||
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
  if (program !== 'git' && !READ_COMMANDS.has(program)) return null;
  if (PROGRAM_DENY[program]?.(rest)) return null;
  return { program, args: rest };
}

function isCommandSafe(command) {
  return !!parseReadCommand(command);
}

// A word holding '/' is checked whatever else it holds ('[' and '://' included): a pattern or a
// URL passes the checks below whenever it stays inside the root. On Windows the shape is also read
// from the walk ('C:..\x' walks '..\x') and existence is asked of the form a program opens.
function looksLikePath(repoPath, arg, form = arg, walk = arg) {
  const shape = /^(?:\/|\.\.?$|\.\.?[\\/]|~[\\/])/;
  if (shape.test(arg) || shape.test(walk)) return true;
  if (fs.existsSync(path.resolve(repoPath, form))) return true;
  return arg.includes('/');
}

/**
 * Where a program really opens a path: each existing part is resolved, links included, before a
 * following '..' applies, as a POSIX kernel reads it (path.resolve drops 'link/..' on the text).
 * A part that cannot be resolved ends the walk and the rest is read on its text.
 */
function openedPath(root, arg) {
  const anchor = path.isAbsolute(arg) ? path.parse(arg).root : '';
  const parts = arg.slice(anchor.length).split(process.platform === 'win32' ? /[\\/]/ : '/');
  let current = anchor ? path.resolve(anchor) : root;
  for (const [index, part] of parts.entries()) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      current = path.dirname(current);
      continue;
    }
    const next = path.join(current, part);
    try {
      current = fs.realpathSync(next);
    } catch {
      return path.resolve(next, ...parts.slice(index + 1));
    }
  }
  return current;
}

const WINDOWS_LINK_HOPS = 32;

/**
 * On Windows, whether the links on the way to `arg`, read from `root` the way openedPath reads it
 * (a '..' after a link applies where the link leads), lead to a share, a namespace or a device. A
 * repository can hold a link to \\host\share, and existsSync or realpathSync through it would open
 * an SMB connection to that host before any check decided. So each part is looked at with lstat,
 * which never follows a link, and a link's target is read with readlink and decided on its text
 * (windowsReading) before anything opens it; a target in the namespace form of a drive path
 * (\\?\C:\x) names that drive path. More than WINDOWS_LINK_HOPS links count as such a target. A part
 * that cannot be looked at ends the walk, as it ends every later check.
 */
function linkReachesShare(root, arg) {
  const anchor = path.isAbsolute(arg) ? path.parse(arg).root : '';
  let current = anchor ? path.resolve(anchor) : root;
  let parts = arg.slice(anchor.length).split(/[\\/]/);
  // The root's own folders were resolved when the tool started: a path written inside the root is
  // walked from it.
  if (anchor && !parts.includes('..') && inside(root, path.resolve(arg))) {
    current = root;
    parts = path.relative(root, path.resolve(arg)).split(path.sep);
  }
  for (let hops = 0; parts.length;) {
    const part = parts.shift();
    if (part === '' || part === '.') continue;
    if (part === '..') {
      current = path.dirname(current);
      continue;
    }
    const next = path.join(current, part);
    let target;
    try {
      if (!fs.lstatSync(next).isSymbolicLink()) {
        current = next;
        continue;
      }
      target = fs.readlinkSync(next).replace(/^\\\\\?\\(?=[A-Za-z]:\\)/, '');
    } catch {
      return false;
    }
    hops += 1;
    if (hops > WINDOWS_LINK_HOPS || windowsReading(current, target) === null) return true;
    const resolved = path.resolve(current, target);
    current = path.parse(resolved).root;
    parts = [...resolved.slice(current.length).split(/[\\/]/), ...parts];
  }
  return false;
}

// The programs whose words are something to search for (a pattern, a revision, a name to match): a
// device name among them is never refused. Every other program opens each operand as a file (cat,
// head, tail, wc, ls, file, stat, sort, uniq, cut) or reads it as a name (basename, dirname), so a
// device name there stays refused (agent_tools.py _SEARCH_PROGRAMS).
const SEARCH_PROGRAMS = new Set(['grep', 'rg', 'git', 'find']);
// \\?\, \\.\ or \??\ in either separator: a namespace, which names a device or a volume.
const WINDOWS_NAMESPACE_START = /^(?:[\\/]{2}[?.](?:[\\/]|$)|[\\/]\?\?(?:[\\/]|$))/;

/**
 * Whether a device name in `word`, one of the words of `arg` (pathOperands), is refused: in a
 * program that opens every operand, as the argument itself or as the value of a long option
 * (--name=value), never as letters of an option cluster (ls -laux).
 */
function deviceTested(program, arg, word) {
  if (SEARCH_PROGRAMS.has(program)) return false;
  if (word === arg) return !arg.startsWith('-');
  return arg.startsWith('--');
}

/**
 * The index in `args` of the word grep or rg reads as its pattern, which it never opens: the first
 * word that is not an option or an option's value, when no -e, --regexp, -f or --file names the
 * patterns and, for rg, no --files or --type-list (anywhere before '--') says there is no pattern;
 * -1 when there is none or when it cannot be told from the value letters PROGRAM_DENY
 * reads clusters with (a long option written without '=' before it may take the next word).
 * agent_tools.py _grep_pattern_index reads grep the same way.
 */
function patternIndex(program, args) {
  const valued = VALUE_LETTERS[program];
  if (!valued) return -1;
  let candidate = -1;
  let ended = false;
  let valueNext = false;
  for (const [index, arg] of args.entries()) {
    if (valueNext) valueNext = false;
    else if (ended || arg === '-' || !arg.startsWith('-')) {
      if (candidate < 0) candidate = index;
    } else if (arg === '--') ended = true;
    else if (arg.startsWith('--')) {
      if (abbreviates(arg, '--regexp') || abbreviates(arg, '--file')) return -1;
      // rg --files lists every operand as a path, and --type-list reads none: no pattern then.
      if (program === 'rg' && (abbreviates(arg, '--files') || abbreviates(arg, '--type-list')))
        return -1;
      if (!arg.includes('=') && candidate < 0) return -1;
    } else {
      for (let at = 1; at < arg.length; at += 1) {
        if ('ef'.includes(arg[at])) return -1;
        if (valued.includes(arg[at])) {
          valueNext = at === arg.length - 1;
          break;
        }
      }
    }
  }
  return candidate;
}

/**
 * A pattern is never opened, so the shape of a share (grep -rnE '\\d+') is not refused; a namespace
 * word, or a share word whose last name is a device, still is.
 */
const windowsRefusedPattern = word =>
  WINDOWS_NAMESPACE_START.test(word) ||
  (WINDOWS_REFUSED_START.test(word) && namesWindowsDevice(word.split(/[\\/]/)));

/**
 * A listed name compared as a word's last name: Cygwin's private-use spelling of a character Win32
 * forbids (U+F000 plus the character, a colon among them) read back, cut at a colon, trimmed of
 * trailing dots and spaces, in lower case (agent_tools.py _listed_windows_name).
 */
const listedWindowsName = name =>
  [...name]
    .map(ch => {
      const code = ch.charCodeAt(0);
      return code >= 0xf000 && code <= 0xf07f ? String.fromCharCode(code - 0xf000) : ch;
    })
    .join('')
    .split(':', 1)[0]
    .replace(/[. ]+$/, '')
    .toLowerCase();

/**
 * Whether the folder of `form`, a word searched for whose last name is a device name, holds a link,
 * a junction or another reparse point under that name. An MSYS2 program opens such a name as an
 * ordinary name (through NT paths), so it would follow that entry. The folder is listed: the
 * listing reports each entry's reparse attribute (libuv calls every reparse point a link) and opens
 * no entry, so the device is never opened. A folder that cannot be listed for another reason than
 * its absence is refused (agent_tools.py _windows_device_link).
 */
function windowsDeviceLink(form) {
  const wanted = path.win32
    .basename(form)
    .replace(/[. ]+$/, '')
    .toLowerCase();
  let entries;
  try {
    entries = fs.readdirSync(path.win32.dirname(form), { withFileTypes: true });
  } catch (error) {
    return !['ENOENT', 'ENOTDIR'].includes(error.code);
  }
  return entries.some(entry => listedWindowsName(entry.name) === wanted && entry.isSymbolicLink());
}

/**
 * The absolute path an MSYS2 program started in `root` opens for a word windowsReading did not
 * refuse: '.' and '..' applied as Win32 applies them, but no name trimmed or cut at a colon, and
 * each of :*?<>|" (but a drive's colon) spelled as Git for Windows' MSYS2 runtime stores it, U+F000
 * plus the character, as Cygwin's table lists them (measured with a renamed copy of its touch.exe
 * for all but the double quote). It keeps a trailing dot or space as written, an NT name Win32
 * cannot reach (agent_tools.py _msys2_reading).
 */
function msys2Reading(root, word) {
  const drive = WINDOWS_DRIVE.test(word) ? word.slice(0, 2) : '';
  let parts = word.slice(drive.length).split(/[\\/]/);
  const anchored = parts.length > 1 && parts[0] === '';
  if (anchored) parts = parts.slice(1);
  const rootDrive = WINDOWS_DRIVE.test(root) ? root.slice(0, 2) : '';
  const onDrive = drive && (anchored || drive.toUpperCase() !== rootDrive.toUpperCase());
  let base = root;
  if (onDrive) base = `${drive}\\`;
  else if (anchored) base = path.win32.parse(root).root;
  const prefix = path.win32.parse(base).root;
  const names = base.slice(prefix.length).split('\\').filter(Boolean);
  for (const part of parts) {
    if (part === '..') names.pop();
    else if (part !== '' && part !== '.') names.push(part);
  }
  const spell = name =>
    name.replace(/[:*?<>|"]/g, ch => String.fromCharCode(0xf000 + ch.charCodeAt(0)));
  return { prefix, names: names.map(spell) };
}

/**
 * Whether `folder` lists an entry spelled exactly `name` (in any case), which Win32 cannot open by
 * that name: a link (libuv calls every reparse point one) or, when `name` is not the last one, any
 * entry, as nothing below it can be walked. A folder that cannot be listed for another reason than
 * its absence counts as holding one (agent_tools.py _listed_nt_entry).
 */
function listedNtEntry(folder, name, last) {
  let entries;
  try {
    entries = fs.readdirSync(folder, { withFileTypes: true });
  } catch (error) {
    return !['ENOENT', 'ENOTDIR'].includes(error.code);
  }
  return entries.some(
    entry => entry.name.toLowerCase() === name.toLowerCase() && (!last || entry.isSymbolicLink()),
  );
}

/**
 * On Windows, whether the path an MSYS2 program opens for `word` (msys2Reading) escapes, where it is
 * another place than `form`, the Win32 form every other check looked at: 'src:x' is the stream of
 * src to Win32 and the entry src<U+F03A>x to grep, 'lnk.' is lnk to Win32 and the NT entry 'lnk.'
 * to grep. Such a path inside the root is walked for a link to a share before anything lists or
 * follows it; a name Win32 cannot reach (a trailing dot or space) is looked for in its folder's
 * listing (listedNtEntry); a device name is never looked up (its folder is walked and listed as
 * for a device word searched for); any other path that exists must resolve inside the root. A path
 * outside the root is left to the checks of the form (agent_tools.py _check_msys2_reading).
 */
function msys2Escapes(root, word, form) {
  const { prefix, names } = msys2Reading(root, word);
  const spelled = prefix + names.join('\\');
  if (spelled === form || !names.length || !inside(root, spelled) || spelled === root) return false;
  let folder = prefix;
  for (const [index, name] of names.entries()) {
    if (/[. ]$/.test(name))
      return (
        linkReachesShare(root, folder) || listedNtEntry(folder, name, index === names.length - 1)
      );
    folder = path.win32.join(folder, name);
  }
  if (namesWindowsDevice([names[names.length - 1]])) {
    const parent = path.win32.dirname(spelled);
    return (
      linkReachesShare(root, parent) ||
      !inside(root, openedPath(root, path.relative(root, parent))) ||
      windowsDeviceLink(spelled)
    );
  }
  return (
    linkReachesShare(root, spelled) || (fs.existsSync(spelled) && !safeResolvePath(root, spelled))
  );
}

// A value attached to a flag is a possible path: --flag=value, or any tail of a short cluster (-fFILE, -nfFILE).
// The whole argument is one too: after a '--' marker, '--x/../file' is a bare operand.
function pathOperands(arg) {
  if (!arg.startsWith('-')) return [arg];
  if (arg.startsWith('--'))
    return arg.includes('=') ? [arg, arg.slice(arg.indexOf('=') + 1)] : [arg];
  return [arg, ...Array.from({ length: Math.max(0, arg.length - 2) }, (_, i) => arg.slice(i + 2))];
}

function verifyCommandPaths(repoPath, program, args) {
  const windows = process.platform === 'win32';
  // On Windows the pattern of grep or rg (patternIndex) is never opened, so a pattern shaped like
  // a share, which a lookup would take to the network, is not checked as a path; only a namespace
  // word, or a share word naming a device, is refused there. Any other pattern is checked as
  // every other word is.
  let pattern = windows ? patternIndex(program, args) : -1;
  if (pattern >= 0 && !WINDOWS_REFUSED_START.test(args[pattern])) pattern = -1;
  if (pattern >= 0 && windowsRefusedPattern(args[pattern]))
    throw new Error('Command path is outside the repository');
  // Check explicit path-shaped arguments, including non-existent destinations, against symlinks.
  // A wildcard is checked too: execFile expands nothing, so a quoted 'k*' is that literal name.
  const words = args.flatMap((arg, index) =>
    index === pattern ? [] : pathOperands(arg).map(word => ({ arg, word })),
  );
  const operands = words.map(({ word }) => word).filter(Boolean);
  const devicesTested = words
    .filter(({ word }) => word)
    .map(({ arg, word }) => deviceTested(program, arg, word));
  // On Windows every word and attached value is read first, on its text alone: a share or
  // namespace word, and a device word where the program opens it (deviceTested), is refused before
  // any file-system call could open it, and every check below runs on the path a Win32 program
  // opens (form) and on the parts as written (walk), so the check and the program read the same
  // path. Elsewhere both are the word itself.
  const readings = operands.map((arg, index) =>
    windows ? windowsReading(repoPath, arg, devicesTested[index]) : { form: arg, walk: arg },
  );
  if (readings.includes(null)) throw new Error('Command path is outside the repository');
  // A device name searched for is never looked up, as agent_tools.py never looks it up: it must
  // name a place inside the root on its text, and only the folder it names is walked.
  const searched = operands.map(arg => windows && windowsReading(repoPath, arg) === null);
  const walks = readings.map(({ form, walk }, index) =>
    searched[index]
      ? { form: path.win32.dirname(form), walk: path.win32.dirname(walk) }
      : { form, walk },
  );
  // A link on the way to any of them that leads to a share is refused before existsSync or
  // realpath below could follow it (linkReachesShare): no check here follows such a link. A
  // program can still follow a link that no word names (ls -F or --color, find -xtype, rg through
  // a linked ignore file).
  if (
    windows &&
    walks.some(
      ({ form, walk }) =>
        linkReachesShare(repoPath, form) ||
        // The walk is another path only where it holds '..' or Win32's trimming changed a name.
        ((walk.split(/[\\/]/).includes('..') || path.resolve(repoPath, walk) !== form) &&
          linkReachesShare(repoPath, walk)),
    )
  )
    throw new Error('Command path escapes through a symlink');
  const candidates = readings
    .map((reading, index) => ({ ...reading, index }))
    .filter(
      ({ form, walk, index }) =>
        searched[index] || looksLikePath(repoPath, operands[index], form, walk),
    );
  for (const { form, walk, index } of candidates) {
    const resolved = path.resolve(repoPath, form);
    const walked = path.resolve(repoPath, walk);
    if (!inside(repoPath, resolved) || !inside(repoPath, walked))
      throw new Error('Command path is outside the repository');
    const folders = walks[index];
    // The form is walked too where Win32's trimming makes it another place than the walk
    // ('lnk. /.' opens lnk); never on Linux and macOS, where both are the word.
    if (
      !inside(repoPath, openedPath(repoPath, folders.walk)) ||
      (walked !== resolved &&
        !inside(
          repoPath,
          openedPath(repoPath, path.relative(repoPath, path.resolve(repoPath, folders.form))),
        )) ||
      (!searched[index] && fs.existsSync(resolved) && !safeResolvePath(repoPath, form)) ||
      (searched[index] && windowsDeviceLink(form))
    )
      throw new Error('Command path escapes through a symlink');
  }
  // An MSYS2 program may open another path than the form ('src:x', 'lnk.'): it is checked too.
  if (windows && operands.some((word, index) => msys2Escapes(repoPath, word, readings[index].form)))
    throw new Error('Command path escapes through a symlink');
  if (program === 'find' && args.includes('-L'))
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
 * that directory's entries, so the synchronous and asynchronous walks cannot drift apart.
 */
function* inventory(root, limit) {
  const files = [];
  const stack = [''];
  while (stack.length && files.length < limit) {
    const relative = stack.pop();
    for (const entry of yield path.join(root, relative)) {
      if (files.length >= limit) break;
      if (entry.isSymbolicLink()) continue;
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

async function globTool(root, input) {
  if (typeof input.pattern !== 'string' || input.pattern.length > 500)
    return 'Error: a bounded glob pattern is required';
  const matches = (await walkFilesAsync(root)).filter(file =>
    minimatch(file, input.pattern, { dot: true }),
  );
  return matches.slice(0, 1000).join('\n') || '(no matches within the 20,000-file inventory limit)';
}

/**
 * One argument of a Windows command line, always in double quotes: a backslash stays literal except
 * before a double quote, so those are doubled, and a double quote is written \" (the rules of
 * CommandLineToArgvW and the C runtime).
 */
const quoteWindowsArgument = arg =>
  `"${arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;

/**
 * Every program the tools start, started the same way. On Windows a program reads its own command
 * line, and an MSYS2 or Cygwin build (Git for Windows' cat, grep, sort and the rest) strips single
 * quotes, expands braces, wildcards and a leading ~, and reads more arguments from the file a word
 * starting with @ names, in every word libuv leaves without quotes ('..'/x reads ../x). Inside
 * double quotes it reads every character as written, as a native program does, so every argument
 * is quoted here and execFile passes the line verbatim: the program reads the word the checks read,
 * except that an MSYS2 program reads a run of backslashes that is not before a quote halved
 * ('a\\b' arrives as 'a\b') and receives only the first 8,186 characters of a word (tokenize
 * refuses a command over 8,000), and that the Windows find.exe splits a word at a double quote
 * (PROGRAM_DENY.find refuses one). Elsewhere the arguments are passed as they are. On every system
 * the child's input pipe is closed at once (execFile takes no stdio option): no program the tools
 * start reads standard input, and one that reads it when given no file (cat, sort, the Windows
 * find.exe that takes "find ." as a search string) sees the end of input instead of waiting for
 * the timeout. agent_tools.py _run_program gives its child the null device.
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

// Git ships the same bounded native regex search on Windows and POSIX; no standalone grep is required.
// Run fixed-size batches one after another so output stays bounded and ordered.
async function grepBatches(root, flags, pattern, files, index = 0, result = '') {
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
      env: withProgramSearch({
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        LANG: 'en_US.UTF-8',
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: osNull(),
        GIT_TERMINAL_PROMPT: '0',
      }),
    }));
  } catch (error) {
    if (error.code !== 1) throw new Error(error.message.slice(0, 300));
  }
  return grepBatches(root, flags, pattern, files, index + GREP_BATCH, result + stdout);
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
  try {
    const result = await grepBatches(root, flags, input.pattern, selected);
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

async function bashTool(root, input) {
  const parsed = parseReadCommand(input.command || input.cmd);
  if (!parsed)
    return 'Error: command not permitted; use one read-only command without shell operators';
  verifyCommandPaths(root, parsed.program, parsed.args);
  const args = parsed.program === 'git' ? gitArguments(parsed.args) : parsed.args;
  const env = withProgramSearch({
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    LANG: 'en_US.UTF-8',
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: osNull(),
    RG_CONFIG_PATH: '',
  });
  const { stdout, stderr } = await startProgram(parsed.program, args, {
    cwd: root,
    env,
    timeout: 30_000,
    maxBuffer: 2 * 1024 * 1024,
    windowsHide: true,
  });
  return (stdout + stderr).slice(0, OUTPUT_LIMIT);
}

const TOOLS = { Read: readTool, Glob: globTool, Grep: grepTool, Bash: bashTool };

async function executeTool(name, input, repoPath) {
  try {
    const tool = Object.hasOwn(TOOLS, name) ? TOOLS[name] : null;
    if (!tool) return `Error: unknown tool ${name}`;
    return await tool(fs.realpathSync(repoPath), input || {});
  } catch (error) {
    return `Tool error: ${String(error.message).slice(0, 500)}`;
  }
}

function osNull() {
  return process.platform === 'win32' ? 'NUL' : '/dev/null';
}

module.exports = {
  executeTool,
  isCommandSafe,
  parseReadCommand,
  safeResolvePath,
  walkFiles,
  walkFilesAsync,
  inside,
  windowsReading,
};
