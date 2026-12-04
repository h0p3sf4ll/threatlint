'use strict';

/**
 * The Windows text rules both review-tool modules share: how a Win32 program reads a path word
 * (windowsReading: a share, namespace or device word refused on its text), and a drive-relative
 * word, decided on the text alone and before any file-system call. web/lib/tools.cjs (the Bash,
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
  let parts = word.slice(drive.length).split(/[\\/]/);
  const anchored = parts.length > 1 && parts[0] === '';
  if (anchored) parts = parts.slice(1);
  if (namesWindowsDevice(parts)) return null;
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

/**
 * Whether a word names a drive with no separator after the colon (Q:x, Q:.., Q:): a Win32 program
 * reads it from its working folder on that drive, which the checks can only assume, and an MSYS2
 * program reads it another way again (it finds nothing where Win32 finds a file). agent_tools.py
 * _windows_drive_relative is the same.
 */
const windowsDriveRelative = word => /^[A-Za-z]:(?![\\/])/.test(word);

module.exports = {
  WINDOWS_DRIVE,
  isWindowsDevice,
  windowsReading,
  windowsDriveRelative,
};
