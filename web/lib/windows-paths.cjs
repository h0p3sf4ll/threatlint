'use strict';

/**
 * The Windows text rules both review-tool modules share: how a Win32 program reads a path word
 * (windowsReading: a share, namespace or device word refused on its text), how a program built on
 * the MSYS2 runtime reads it where that is another path (msysReading, windowsReadings), and a
 * drive-relative word, decided on the text alone and before any file-system call. web/lib/tools.cjs (the Bash,
 * Read, Grep and Glob tools) and web/lib/git-shadow.cjs (the builder of the tool's own git
 * directory) both require them from here, so neither requires the other. The command line's
 * src/threatlint/kernel/windows_paths.py holds the same rules.
 */

const path = require('node:path');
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
 * tests/fixtures/windows-path-words.json, which agent_tools.py _windows_reading also follows.
 */
function windowsReading(root, word) {
  if (WINDOWS_REFUSED_START.test(word)) return null;
  const drive = WINDOWS_DRIVE.test(word) ? word.slice(0, 2) : '';
  const { parts, anchored } = wordParts(word, drive);
  if (namesWindowsDevice(parts)) return null;
  return spelledReading(root, drive, parts, anchored, (names, endsInName) =>
    locatedWindowsNames(trimmedWindowsNames(names, endsInName)),
  );
}

/** The parts of a word after its drive, and whether it is rooted (the empty first part dropped). */
function wordParts(word, drive) {
  const parts = word.slice(drive.length).split(/[\\/]/);
  const anchored = parts.length > 1 && parts[0] === '';
  return { parts: anchored ? parts.slice(1) : parts, anchored };
}

/**
 * The form and the walk of a word (windowsReading) whose names a reader spells with `spell`, which
 * is given the names and whether the last of them is a name (no separator ends the word) and
 * leaves out the ones the reader drops.
 */
function spelledReading(root, drive, parts, anchored, spell) {
  const rootDrive = WINDOWS_DRIVE.test(root) ? root.slice(0, 2) : '';
  const onDrive = drive && (anchored || drive.toUpperCase() !== rootDrive.toUpperCase());
  const endsInName = !(parts.length > 1 && parts[parts.length - 1] === '');
  let walk = spell(parts, endsInName).join('\\');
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
  const form = prefix + spell(names, endsInName).join('\\');
  return { form, walk };
}

// The characters a program built on the MSYS2 runtime (Git for Windows' cat, head, tail, wc, cut,
// grep, ls, sort, uniq, stat, file and its find) cannot write in a name through the NT interface
// it opens files with, so it writes each as the private-use character U+F000 plus its code:
// " * : < > ? | and U+0001 to U+001F. Measured with Git for Windows 2.50.1: in every name of a
// word (the first, a middle and the last one), after a drive too, with either separator, and in
// the names of a link's target; a backslash is a separator in every form.
const MSYS_MAPPED = /["*:<>?|\u0001-\u001f]/g;

/** One name as an MSYS2 program writes it (MSYS_MAPPED); '.' and '..' and every other name as it is. */
const msysName = name =>
  name.replace(MSYS_MAPPED, mapped => String.fromCharCode(0xf000 + mapped.charCodeAt(0)));

/**
 * How a program built on the MSYS2 runtime reads a path word that windowsReading does not refuse:
 * the form and the walk of windowsReading with the names as that program opens them. It opens a
 * name through the NT interface, so no colon selects a stream and nothing is trimmed: a name keeps
 * its trailing dots and spaces ('td.' and 'td' are two folders, as are 'Fs ' and 'Fs'; '.. ' and
 * '...' are plain names), and each character Win32 forbids in a name is written as another, real
 * one (msysName: 'CC:x' is the folder named CC, U+F03A, x, an ordinary NTFS name a repository can
 * hold). The mapped characters are ordinary ones for Node's file calls, and Node's calls look up a
 * name as written, a trailing dot or space kept (they skip Win32's trimming), so the checks walk
 * this reading with the walks they have. A drive counts only with a separator after its colon; a
 * drive-relative word is one name here. Only on Windows, in Bash's checks.
 */
function msysReading(root, word) {
  const drive = /^[A-Za-z]:[\\/]/.test(word) ? word.slice(0, 2) : '';
  const { parts, anchored } = wordParts(word, drive);
  return spelledReading(root, drive, parts, anchored, names => names.filter(Boolean).map(msysName));
}

/**
 * The readings a word must stay in the root in, on Windows: how a Win32 program reads it
 * (windowsReading), and how a program built on the MSYS2 runtime does (msysReading) where that is
 * another path, since the build of a program on a machine is not knowable; [null] for a word
 * windowsReading refuses on its text. A word without a mapped character and without a name that
 * Win32 trims or cuts has the one reading, so its checks cost what they did.
 */
function windowsReadings(root, word) {
  const reading = windowsReading(root, word);
  if (reading === null) return [null];
  const msys = msysReading(root, word);
  return msys.form === reading.form && msys.walk === reading.walk ? [reading] : [reading, msys];
}

/**
 * Whether a word names a drive with no separator after the colon (Q:x, Q:.., Q:): a Win32 program
 * reads it from its working folder on that drive, which the checks can only assume, and an MSYS2
 * program reads it another way again (as one name in its working folder, the colon mapped:
 * msysReading). agent_tools.py _windows_drive_relative is the same.
 */
const windowsDriveRelative = word => /^[A-Za-z]:(?![\\/])/.test(word);

module.exports = {
  WINDOWS_DRIVE,
  isWindowsDevice,
  msysName,
  windowsReading,
  windowsReadings,
  windowsDriveRelative,
};
