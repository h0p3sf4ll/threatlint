'use strict';

/**
 * The git directory the review tools build for a reviewed folder (the full git isolation, step 3).
 *
 * A reviewed folder can bring its own .git, and git runs programs and reads files that its
 * configuration, hooks and other files name. The builder makes a small git directory of the tool's
 * own (a generation) for such a folder: git started with GIT_DIR naming it and GIT_WORK_TREE naming
 * the folder reads the repository's objects (through one alternates line) and checked copies of its
 * refs, index and a few plain files, and nothing else of the repository's .git: no configuration,
 * hook, attribute driver or link. The Workbench's Bash tool starts git with it (tools.cjs
 * gitLocation). The builder itself starts git twice at most, for the generation alone: git
 * ls-files to check the names of its copy of the index, and git update-index to mark submodule
 * entries skip-worktree in that copy.
 *
 * The same pieces as src/threatlint/git_shadow.py, both held to tests/fixtures/
 * git-shadow-corpus.json: classify (by lstat alone), parseAllowed and readSettings (the strict
 * reader, never git's parser), configText (the one configuration text), packedRefs (one packed-refs
 * file and the symbolic refs), buildGeneration (bounded copies into an empty folder), fingerprint,
 * outsideFolderLink (whether the work tree holds a link to a folder outside it: on Windows git
 * status, git ls-files and git grep walk through a junction), and createShadowBuilder (one
 * generation per fingerprint under a temporary base outside the folder, the builds of a root one
 * after another behind one promise, removal at exit).
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isWindowsDevice, windowsReading, windowsDriveRelative } = require('./windows-paths.cjs');

const WINDOWS = process.platform === 'win32';
const METADATA_CAP = 4096;
const REF_CAP = 1024;
const CONFIG_CAP = 1024 * 1024;
const CONFIG_LINES = 200_000;
const TRACKING_CAP = 2000;
const INDEX_CAP = 1024 * 1024 * 1024;
const PACKED_REFS_CAP = 512 * 1024 * 1024;
const PSEUDO_REF_CAP = 1024 * 1024;
const SHALLOW_CAP = 16 * 1024 * 1024;
const EXCLUDE_CAP = 1024 * 1024;
const LOG_TAIL = 256 * 1024;
const REFTABLE_CAP = 512 * 1024 * 1024;
const LINK_HOPS = 40;
const KEPT_GENERATIONS = 3;
const GIT_TIMEOUT_MS = 30_000;
const LISTING_CAP = 256 * 1024 * 1024;
const SUBMODULE_MODE = '160000';
const PSEUDO_REFS = ['ORIG_HEAD', 'FETCH_HEAD', 'MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD'];
// Refs git keeps per worktree: a linked worktree's own, in its admin folder.
const PER_WORKTREE = ['refs/bisect/', 'refs/worktree/', 'refs/rewritten/'];
const KNOWN_EXTENSIONS = [
  'objectformat',
  'refstorage',
  'worktreeconfig',
  'partialclone',
  'preciousobjects',
];
const OBJECT_FORMATS = { sha1: 40, sha256: 64 };
const REF_STORAGES = ['files', 'reftable'];
const REFTABLE_HEAD = 'ref: refs/heads/.invalid\n';
const REFTABLE_STUB = 'this repository uses the reftable format\n';
const NO_SIGNATURE_PROGRAM = 'no-signature-program';

// The strict reader: one key per line, a value that is one bare word or one quoted string without
// escapes, an optional comment after it; anything else is not taken.
const SECTION =
  /^\s*\[\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:"((?:[^"\\]|\\["\\])*)"\s*)?\]\s*(?:[#;].*)?$/;
const ENTRY = /^\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:(=)\s*("[^"\\]*"|[^\s"#;\\]+)?)?\s*(?:[#;].*)?$/;
const TRUE_WORDS = ['true', 'yes', 'on', '1'];
const FALSE_WORDS = ['false', 'no', 'off', '0', ''];
const CORE_BOOLEANS = [
  'filemode',
  'symlinks',
  'ignorecase',
  'precomposeunicode',
  'sparsecheckout',
  'sparsecheckoutcone',
  // Git for Windows: without it a path of 260 characters or more is 'Filename too long' and git
  // status calls a modified tree clean.
  'longpaths',
];
const CORE_WORDS = { autocrlf: ['true', 'false', 'input'], eol: ['lf', 'crlf', 'native'] };
const CORE_ORDER = [...CORE_BOOLEANS, 'autocrlf', 'eol'];
const SAFE_NAME = /^[A-Za-z0-9._/-]+$/;
const REF = /^refs\/[A-Za-z0-9._/-]+$/;
const REFSPEC = /^\+?refs\/[A-Za-z0-9._/*-]+:refs\/[A-Za-z0-9._/*-]+$/;
const HEX = /^[0-9a-f]+$/;
const REFNAME_FORBIDDEN = /[\x00-\x20\x7f~^:?*[\\]/;
const CONTROL = /[\x00-\x1f\x7f]/;
// Index names, refs, HEAD and packed-refs lines keep a leading U+FEFF, as Python's
// bytes.decode('utf-8') keeps it: the default decoder drops it, and the folder indexProblem walks
// would then not be the one git opens, nor the ref the one git reads.
const STRICT_UTF8_NAME = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
/**
 * The one text rule of refs, HEAD, packed-refs and gitfiles in both builders (git_shadow.py
 * GIT_SPACE): a byte-order mark kept and only git's own whitespace trimmed (trim() would also take
 * U+FEFF, and Python's strip() U+001C to U+001F and U+0085); one trailing carriage return is
 * removed from a packed-refs line.
 */
const gitTrim = text => text.replace(/^[ \t\n\r]+|[ \t\n\r]+$/g, '');

/** The builder cannot serve this folder; the tool answers with an existing refusal. */
class NotServed extends Error {
  constructor(reason) {
    super(reason);
    this.name = 'NotServed';
    this.reason = reason;
  }
}

// --- reading the file system without following anything ----------------------------------------

function lstatOrNull(file) {
  try {
    return fs.lstatSync(file);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return null;
    throw error;
  }
}

/** Node reports a Windows junction as a symbolic link too. */
const isLink = info => info.isSymbolicLink();

function plainDir(file) {
  const info = lstatOrNull(file);
  return info !== null && !isLink(info) && info.isDirectory();
}

// Linux and macOS: an open fails on a link at the last name instead of following it.
const READ_FLAGS =
  fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOFOLLOW ?? 0);

/** lstat with file numbers as bigints (a Windows file index does not fit a double), or null. */
function lstatExact(file) {
  try {
    return fs.lstatSync(file, { bigint: true });
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return null;
    throw error;
  }
}

/**
 * Whether an opened file is the one lstat saw: a link or another file swapped in between the two
 * calls has another device or file number.
 */
const sameFile = (info, opened) => info.dev === opened.dev && info.ino === opened.ino;

/** A descriptor for reading (O_NOFOLLOW where the platform has it), or null when the open fails. */
function openPlain(file) {
  try {
    return fs.openSync(file, READ_FLAGS);
  } catch {
    return null;
  }
}

/**
 * A regular file's bytes, opened once without blocking, or null when it is missing, is not a
 * regular file (a link included), holds more than cap bytes, or is not the file lstat saw.
 */
function readPlain(file, cap) {
  const info = lstatExact(file);
  if (info === null || isLink(info) || !info.isFile() || info.size > BigInt(cap)) return null;
  const descriptor = openPlain(file);
  if (descriptor === null) return null;
  try {
    const opened = fs.fstatSync(descriptor, { bigint: true });
    if (!opened.isFile() || !sameFile(info, opened)) return null;
    const chunks = [];
    let total = 0;
    for (;;) {
      const buffer = Buffer.alloc(Math.min(cap + 1 - total, 1024 * 1024) || 1);
      const length = fs.readSync(descriptor, buffer, 0, buffer.length, null);
      if (!length) break;
      chunks.push(buffer.subarray(0, length));
      total += length;
      if (total > cap) return null;
    }
    return Buffer.concat(chunks);
  } finally {
    fs.closeSync(descriptor);
  }
}

/** A small git metadata file (a gitfile, gitdir or commondir) as text; throws NotServed. */
function readGitMetadata(file) {
  const data = readPlain(file, METADATA_CAP);
  if (data === null) throw new NotServed('gitfile-not-linked-worktree');
  return gitTrim(data.toString('utf8'));
}

/**
 * A path a metadata file or a link holds, refused on its text before any lookup: a control
 * character anywhere; on Windows a share, namespace or device word or a drive-relative word
 * (windows-paths.cjs, the rules tools.cjs applies to every word of the Bash tool).
 */
function textRefused(text) {
  if (!text || CONTROL.test(text)) return true;
  if (!WINDOWS) return false;
  return windowsReading('C:\\', text) === null || windowsDriveRelative(text);
}

/**
 * Where a path really leads, read from base: its parts one at a time, each link resolved before a
 * following '..', a link's target refused on its text before it is followed. found says whether
 * every part was found; throws NotServed for a refused target or too many links.
 */
function walkLinks(base, text) {
  const separators = WINDOWS ? /[\\/]/ : /\//;
  const anchor = path.parse(text).root;
  let current = path.isAbsolute(text) ? path.parse(path.resolve(base, text)).root : base;
  const pending = text
    .slice(path.isAbsolute(text) ? anchor.length : 0)
    .split(separators)
    .reverse();
  let hops = 0;
  while (pending.length) {
    const part = pending.pop();
    if (part === '' || part === '.') continue;
    if (part === '..') {
      current = path.dirname(current);
      continue;
    }
    const candidate = current.replace(/[\\/]+$/, '') + path.sep + part;
    const info = lstatOrNull(candidate);
    if (info === null)
      return {
        path: path.normalize([candidate, ...pending.reverse()].join(path.sep)),
        found: false,
      };
    if (!isLink(info)) {
      current = candidate;
      continue;
    }
    hops += 1;
    const target = fs.readlinkSync(candidate).replace(/^\\\\\?\\(?=[A-Za-z]:\\)/, '');
    if (hops > LINK_HOPS || textRefused(target)) throw new NotServed('gitfile-not-linked-worktree');
    if (path.isAbsolute(target)) current = path.parse(path.resolve(current, target)).root;
    const targetAnchor = path.isAbsolute(target) ? path.parse(target).root.length : 0;
    pending.push(...target.slice(targetAnchor).split(separators).reverse());
  }
  return { path: path.normalize(current), found: true };
}

function walkedMetadataPath(base, text) {
  if (textRefused(text)) throw new NotServed('gitfile-not-linked-worktree');
  const walked = walkLinks(base, text);
  if (!walked.found) throw new NotServed('gitfile-not-linked-worktree');
  return walked.path;
}

const normcase = file => (WINDOWS ? path.normalize(file).toLowerCase() : path.normalize(file));
const samePath = (left, right) => normcase(left) === normcase(right);

function inside(file, folder) {
  const [child, parent] = [normcase(file), normcase(folder)];
  return child === parent || child.startsWith(parent.replace(/[\\/]+$/, '') + path.sep);
}

// --- the strict reader -------------------------------------------------------------------------

const safeName = name =>
  SAFE_NAME.test(name) &&
  !name.includes('..') &&
  !/^[/.-]/.test(name) &&
  !name.endsWith('/') &&
  !name.endsWith('.lock');

const unquote = value =>
  value.length >= 2 && value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value;

const oddBackslashes = line => (line.length - line.replace(/\\+$/, '').length) % 2 === 1;

/**
 * The allow-listed settings of a configuration text, read strictly (never git's parser):
 * { core, remote: { name: [refspec] }, branch: { name: { remote, merge } }, format: { version,
 * extensions } }. A line not in the strict form is not taken, nor is a line continued from it;
 * include lines are ordinary unknown keys.
 */
function parseAllowed(text) {
  const core = {};
  const remote = new Map();
  const branch = new Map();
  const extensions = new Map();
  let section = null;
  let sub = null;
  let taken = 0;
  let continued = false;
  for (const raw of text.split('\n').slice(0, CONFIG_LINES)) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (continued) {
      continued = oddBackslashes(line);
      continue;
    }
    if (oddBackslashes(line)) {
      continued = true;
      continue;
    }
    const stripped = line.trim();
    if (!stripped || '#;'.includes(stripped[0])) continue;
    if (stripped.startsWith('[')) {
      const header = SECTION.exec(line);
      section = header ? header[1].toLowerCase() : null;
      sub = header && header[2] !== undefined ? header[2].replace(/\\(.)/g, '$1') : null;
      continue;
    }
    const entry = ENTRY.exec(line);
    if (section === null || entry === null) continue;
    const key = entry[1].toLowerCase();
    const value = entry[2] === undefined ? null : unquote(entry[3] ?? '');
    const tracking = section === 'remote' || section === 'branch';
    if (section === 'core' && sub === null) takeCore(core, key, value);
    else if (section === 'extensions' && sub === null)
      extensions.set(key, value === null ? null : value.toLowerCase());
    else if (tracking && sub && safeName(sub) && taken < TRACKING_CAP)
      taken += takeTracking({ remote, branch }, section, sub, key, value);
  }
  return {
    core,
    remote: Object.fromEntries(remote),
    branch: Object.fromEntries(branch),
    format: { version: 0, extensions: Object.fromEntries(extensions) },
  };
}

function takeCore(core, key, value) {
  if (CORE_BOOLEANS.includes(key)) {
    const word = value === null ? 'true' : value.toLowerCase();
    if (TRUE_WORDS.includes(word)) core[key] = 'true';
    else if (FALSE_WORDS.includes(word)) core[key] = 'false';
    else delete core[key];
  } else if (Object.hasOwn(CORE_WORDS, key)) {
    let word = value === null ? 'true' : value.toLowerCase();
    if (key === 'autocrlf' && TRUE_WORDS.includes(word)) word = 'true';
    else if (key === 'autocrlf' && FALSE_WORDS.includes(word)) word = 'false';
    if (CORE_WORDS[key].includes(word)) core[key] = word;
    else delete core[key];
  }
}

function takeTracking(found, section, sub, key, value) {
  if (value === null) return 0;
  if (section === 'remote' && key === 'fetch' && REFSPEC.test(value) && !value.includes('..')) {
    if (!found.remote.has(sub)) found.remote.set(sub, []);
    found.remote.get(sub).push(value);
    return 1;
  }
  const keys = () => {
    if (!found.branch.has(sub)) found.branch.set(sub, {});
    return found.branch.get(sub);
  };
  if (section === 'branch' && key === 'remote' && (value === '.' || safeName(value))) {
    keys().remote = value;
    return 1;
  }
  if (section === 'branch' && key === 'merge' && REF.test(value) && !value.includes('..')) {
    keys().merge = value;
    return 1;
  }
  return 0;
}

/** core.repositoryformatversion as the strict reader sees it (0 when absent or not a number). */
function formatVersion(text) {
  let section = null;
  let version = 0;
  for (const raw of text.split('\n').slice(0, CONFIG_LINES)) {
    const line = raw.replace(/\r$/, '');
    if (line.trim().startsWith('[')) {
      const header = SECTION.exec(line);
      section = header && header[2] === undefined ? header[1].toLowerCase() : null;
      continue;
    }
    const entry = ENTRY.exec(line);
    if (section === 'core' && entry && entry[1].toLowerCase() === 'repositoryformatversion') {
      const word = unquote(entry[3] ?? '');
      if (/^[0-9]+$/.test(word)) version = Number(word);
    }
  }
  return version;
}

/** The allow-listed settings of config, with config.worktree's core values over them. */
function readSettings(text, worktreeText = null) {
  const found = parseAllowed(text);
  found.format.version = formatVersion(text);
  if (worktreeText !== null) Object.assign(found.core, parseAllowed(worktreeText).core);
  return found;
}

/** Why the configuration's format is not served, or ''. */
function formatProblem(settings) {
  const { version, extensions } = settings.format;
  if (version > 1) return 'format-version';
  if (Object.keys(extensions).some(name => !KNOWN_EXTENSIONS.includes(name))) return 'extension';
  if (!Object.hasOwn(OBJECT_FORMATS, extensions.objectformat ?? 'sha1')) return 'extension';
  if (!REF_STORAGES.includes(extensions.refstorage ?? 'files')) return 'extension';
  return '';
}

// --- the configuration text --------------------------------------------------------------------

const quoted = value => `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

/** The one configuration text both runtimes write into a generation. */
function configText(settings, generation, user = []) {
  const { extensions } = settings.format;
  const objectFormat = extensions.objectformat ?? 'sha1';
  const refStorage = extensions.refstorage ?? 'files';
  const version = objectFormat !== 'sha1' || refStorage !== 'files' ? 1 : 0;
  const program = quoted(`${generation.split(path.sep).join('/')}/${NO_SIGNATURE_PROGRAM}`);
  const lines = [
    '[core]',
    `\trepositoryformatversion = ${version}`,
    '\tbare = false',
    '\tlogallrefupdates = false',
    // git reads no multi-pack-index (nor its incremental chain or its bitmap): its pack names are
    // joined to <store>/pack/ with any '..' kept, so one could name another store's pack.
    '\tmultipackindex = false',
    // Nor a commit-graph: a chain line is joined to graph-<line>.graph with any '..' kept, so
    // one could name another store's graph (git 2.50.1 opens it).
    '\tcommitgraph = false',
    '[gpg]',
    `\tprogram = ${program}`,
    '[gpg "ssh"]',
    `\tprogram = ${program}`,
    '[gpg "x509"]',
    `\tprogram = ${program}`,
  ];
  if (user.length) {
    lines.push('[core]');
    for (const [key, value] of user)
      lines.push(`\t${key.split('.').slice(1).join('.')} = ${value}`);
  }
  const { core } = settings;
  if (CORE_ORDER.some(key => Object.hasOwn(core, key))) {
    lines.push('[core]');
    for (const key of CORE_ORDER)
      if (Object.hasOwn(core, key)) lines.push(`\t${key} = ${core[key]}`);
  }
  if (version) {
    lines.push('[extensions]');
    if (objectFormat !== 'sha1') lines.push(`\tobjectformat = ${objectFormat}`);
    if (refStorage !== 'files') lines.push(`\trefstorage = ${refStorage}`);
  }
  for (const [name, specs] of Object.entries(settings.remote)) {
    lines.push(`[remote "${name}"]`);
    for (const spec of specs) lines.push(`\tfetch = ${spec}`);
  }
  for (const [name, keys] of Object.entries(settings.branch))
    if (keys.remote !== undefined && keys.merge !== undefined)
      lines.push(`[branch "${name}"]`, `\tremote = ${keys.remote}`, `\tmerge = ${keys.merge}`);
  return `${lines.join('\n')}\n`;
}

// --- refs --------------------------------------------------------------------------------------

/** git's ref-name rules (check-ref-format) for a name under refs/. */
function refnameOk(name) {
  if (!name.startsWith('refs/') || name.endsWith('/') || name.endsWith('.') || name === '@')
    return false;
  if (name.includes('..') || name.includes('@{') || REFNAME_FORBIDDEN.test(name)) return false;
  if (name.includes('\ufffd') || !name.isWellFormed()) return false;
  // On Windows a part that is a device word would open the device where git or the builder writes
  // or reads the ref as a file (refs/heads/COM1, refs/heads/aux.x/y).
  if (WINDOWS && name.split('/').some(isWindowsDevice)) return false;
  return name.split('/').every(part => part && !part.startsWith('.') && !part.endsWith('.lock'));
}

const objectIdOk = (text, objectFormat) =>
  text.length === OBJECT_FORMATS[objectFormat] && HEX.test(text);

function decodeStrict(data, decoder = STRICT_UTF8_NAME) {
  try {
    return decoder.decode(data);
  } catch {
    return null;
  }
}

/** ['oid', id] or ['symbolic', target] for a loose ref file's bytes, or null. */
function refValue(data, objectFormat) {
  const decoded = decodeStrict(data);
  if (decoded === null) return null;
  const text = gitTrim(decoded);
  if (text.startsWith('ref: ')) {
    const target = gitTrim(text.slice(5));
    return refnameOk(target) ? ['symbolic', target] : null;
  }
  return objectIdOk(text, objectFormat) ? ['oid', text] : null;
}

const byBytes = (left, right) => Buffer.compare(Buffer.from(left), Buffer.from(right));

/**
 * One packed-refs file (the packed refs overlaid by the loose ones, names sorted by bytes, peeled
 * lines kept where the value is the packed one) and the symbolic refs, as loose files.
 */
function packedRefs(packed, loose, objectFormat) {
  const values = new Map();
  const peeled = new Map();
  let last = null;
  const text = packed ?? Buffer.alloc(0);
  let start = 0;
  while (start <= text.length) {
    let end = text.indexOf(0x0a, start);
    if (end === -1) end = text.length;
    let line = text.subarray(start, end);
    start = end + 1;
    if (line.length && line[line.length - 1] === 0x0d) line = line.subarray(0, -1);
    if (!line.length || line[0] === 0x23) continue;
    const decoded = decodeStrict(line);
    if (decoded === null) {
      last = null;
      continue;
    }
    if (decoded.startsWith('^')) {
      if (last !== null && objectIdOk(decoded.slice(1), objectFormat))
        peeled.set(last, decoded.slice(1));
      continue;
    }
    const space = decoded.indexOf(' ');
    const oid = space === -1 ? decoded : decoded.slice(0, space);
    const name = space === -1 ? '' : decoded.slice(space + 1);
    last = null;
    if (objectIdOk(oid, objectFormat) && refnameOk(name)) {
      values.set(name, oid);
      last = name;
    }
  }
  const symbolic = new Map();
  for (const [name, data] of Object.entries(loose)) {
    const found = refnameOk(name) ? refValue(data, objectFormat) : null;
    if (found === null) continue;
    const [kind, value] = found;
    if (kind === 'symbolic') {
      symbolic.set(name, Buffer.from(`ref: ${value}\n`));
      values.delete(name);
      peeled.delete(name);
      continue;
    }
    if (values.get(name) !== value) peeled.delete(name);
    values.set(name, value);
  }
  const lines = ['# pack-refs with: sorted '];
  const sorted = [...values.keys()]
    .map(name => [Buffer.from(name), name])
    .sort(([left], [right]) => Buffer.compare(left, right))
    .map(([, name]) => name);
  for (const name of sorted) {
    lines.push(`${values.get(name)} ${name}`);
    if (peeled.has(name)) lines.push(`^${peeled.get(name)}`);
  }
  return {
    text: Buffer.from(`${lines.join('\n')}\n`),
    symbolic: Object.fromEntries([...symbolic].sort(([a], [b]) => byBytes(a, b))),
  };
}

/**
 * Every regular file under a refs folder, by ref name; a link or a special file anywhere in it means
 * the folder is not served. Names are checked later (packedRefs). One folder at a time from a
 * stack, never by recursion, as git_shadow.py reads it: a refs folder can be nested very deep.
 */
function readLooseRefs(refsDir, prefix = 'refs') {
  const found = {};
  if (lstatOrNull(refsDir) === null) return found;
  if (!plainDir(refsDir)) throw new NotServed('refs');
  const pending = [[refsDir, prefix]];
  while (pending.length) {
    const [folder, folderName] = pending.pop();
    const below = [];
    // The entry types come with the listing (a junction is a link there too), so each ref file
    // costs one open, fstat, read and close: Node's file calls are slow on Windows.
    const entries = fs
      .readdirSync(folder, { withFileTypes: true })
      .sort((left, right) => (left.name < right.name ? -1 : Number(left.name > right.name)));
    for (const entry of entries) {
      const file = path.join(folder, entry.name);
      const refname = `${folderName}/${entry.name}`;
      if (entry.isSymbolicLink()) throw new NotServed('refs');
      if (entry.isDirectory()) below.push([file, refname]);
      else if (entry.isFile()) {
        const data = readSmall(file, REF_CAP);
        if (data !== null) found[refname] = data;
      } else throw new NotServed('refs');
    }
    // One push per folder: a spread of a very long list would pass too many arguments.
    for (let at = below.length - 1; at >= 0; at -= 1) pending.push(below[at]);
  }
  return found;
}

/**
 * A small file read once (lstat, open, fstat, read, close), or null when it is not a regular file,
 * holds more than cap bytes, or the opened file is not the one lstat saw.
 */
function readSmall(file, cap) {
  const seen = lstatExact(file);
  if (seen === null || isLink(seen) || !seen.isFile()) return null;
  const descriptor = openPlain(file);
  if (descriptor === null) return null;
  try {
    const info = fs.fstatSync(descriptor, { bigint: true });
    if (!info.isFile() || info.size > BigInt(cap) || !sameFile(seen, info)) return null;
    const buffer = Buffer.allocUnsafe(cap + 1);
    const length = fs.readSync(descriptor, buffer, 0, cap + 1, 0);
    return length > cap ? null : Buffer.from(buffer.subarray(0, length));
  } finally {
    fs.closeSync(descriptor);
  }
}

/**
 * HEAD names a ref under refs/ or holds an object id (a reftable repository's HEAD is git's fixed
 * placeholder).
 */
function headOk(data, objectFormat, reftable) {
  if (data === null) return false;
  if (reftable) return data.toString('latin1') === REFTABLE_HEAD;
  return refValue(data, objectFormat) !== null;
}

// --- classification ----------------------------------------------------------------------------

/**
 * 'alternates' when objects/info/alternates names a store, judged as git judges each line: git
 * trims nothing, so a line that is not exactly empty and does not start with '#' names a store (a
 * line of a space, a tab, a carriage return, U+00A0, U+3000 or U+FEFF names the store
 * objects/<those bytes>, whose own alternates git reads in turn). Read byte for byte (latin1).
 */
function alternatesProblem(objects) {
  const file = path.join(objects, 'info', 'alternates');
  if (lstatOrNull(file) === null) return '';
  const data = readPlain(file, METADATA_CAP);
  if (data === null) return 'alternates';
  return data
    .toString('latin1')
    .split('\n')
    .some(line => line !== '' && !line.startsWith('#'))
    ? 'alternates'
    : '';
}

/** True when the path is missing or a regular file (not a link). */
function optionalRegular(file) {
  const info = lstatOrNull(file);
  return info === null || (!isLink(info) && info.isFile());
}

const verdict = (kind, reason = '', more = {}) => ({
  kind,
  reason,
  gitDir: '',
  commonDir: '',
  linked: false,
  settings: null,
  ...more,
});

/** What a folder is for the builder, by lstat alone; root is its real path. */
function classify(root) {
  try {
    return classifyFolder(root);
  } catch (error) {
    if (error instanceof NotServed) return verdict('not-served', error.reason);
    return verdict('not-served', 'unreadable');
  }
}

function classifyFolder(root) {
  if (CONTROL.test(root)) return verdict('not-served', 'control-character');
  const dotGit = path.join(root, '.git');
  const info = lstatOrNull(dotGit);
  if (info === null) return verdict('no-git-data');
  if (isLink(info)) return verdict('not-served', 'dot-git-link');
  let gitDir;
  let common;
  let linked = false;
  if (info.isDirectory()) {
    gitDir = common = dotGit;
    if (lstatOrNull(path.join(dotGit, 'commondir')) !== null)
      return verdict('not-served', 'commondir-in-dot-git');
  } else if (info.isFile()) {
    [gitDir, common] = linkedWorktree(root, dotGit);
    linked = true;
  } else return verdict('not-served', 'dot-git-other');
  if (CONTROL.test(gitDir) || CONTROL.test(common))
    return verdict('not-served', 'control-character');
  if (readPlain(path.join(gitDir, 'HEAD'), REF_CAP) === null) return verdict('not-served', 'head');
  if (!optionalRegular(path.join(gitDir, 'index'))) return verdict('not-served', 'index');
  if (!optionalRegular(path.join(common, 'packed-refs')))
    return verdict('not-served', 'packed-refs');
  const refs = lstatOrNull(path.join(common, 'refs'));
  if (refs === null || isLink(refs) || !refs.isDirectory()) return verdict('not-served', 'refs');
  if (
    lstatOrNull(path.join(common, 'reftable')) !== null &&
    !plainDir(path.join(common, 'reftable'))
  )
    return verdict('not-served', 'reftable');
  const objects = path.join(common, 'objects');
  if (!plainDir(objects)) return verdict('not-served', 'objects');
  for (const entry of ['info', 'pack'])
    if (lstatOrNull(path.join(objects, entry)) !== null && !plainDir(path.join(objects, entry)))
      return verdict('not-served', 'objects');
  const alternates = alternatesProblem(objects);
  if (alternates) return verdict('not-served', alternates);
  const settings = settingsOf(gitDir, common);
  const problem = formatProblem(settings);
  if (problem) return verdict('not-served', problem);
  if (linked && settings.format.extensions.refstorage === 'reftable')
    return verdict('not-served', 'reftable-worktree');
  return verdict('served', '', { gitDir, commonDir: common, linked, settings });
}

/**
 * The admin folder and the common folder of an honest linked worktree: the .git file names an admin
 * folder whose gitdir file names this .git back and whose commondir names the common folder, the
 * admin folder is <common>/worktrees/<name> as git worktree add writes it, and an admin folder
 * inside the root keeps its common folder inside the root. Throws NotServed for any other gitfile
 * (a submodule or --separate-git-dir checkout, or a chain the folder forged itself to reach another
 * repository's objects and refs).
 */
function linkedWorktree(root, dotGit) {
  const text = readGitMetadata(dotGit);
  if (!text.startsWith('gitdir:')) throw new NotServed('gitfile-not-linked-worktree');
  const admin = walkedMetadataPath(root, gitTrim(text.slice('gitdir:'.length)));
  const back = walkedMetadataPath(admin, readGitMetadata(path.join(admin, 'gitdir')));
  if (!samePath(back, dotGit)) throw new NotServed('gitfile-not-linked-worktree');
  const common = walkedMetadataPath(admin, readGitMetadata(path.join(admin, 'commondir')));
  if (!plainDir(admin) || !plainDir(common)) throw new NotServed('gitfile-not-linked-worktree');
  // Both paths are walked (every link resolved), so the comparison is of real places.
  if (!samePath(path.dirname(admin), path.join(common, 'worktrees')))
    throw new NotServed('gitfile-not-linked-worktree');
  if (insidePlace(admin, root) && !inside(common, root))
    throw new NotServed('gitfile-not-linked-worktree');
  return [admin, common];
}

/**
 * Whether file lies in folder, by its text or by the file numbers of file and its parents: Windows
 * reads one folder under several spellings (a trailing dot or space trimmed, a short name), and the
 * walked text keeps the one the metadata wrote.
 */
function insidePlace(file, folder) {
  if (inside(file, folder)) return true;
  const wanted = lstatExact(folder);
  if (wanted === null || !wanted.ino) return false;
  for (let current = file; ; current = path.dirname(current)) {
    const info = lstatExact(current);
    if (info !== null && info.dev === wanted.dev && info.ino === wanted.ino) return true;
    if (path.dirname(current) === current) return false;
  }
}

function settingsOf(gitDir, common) {
  const configPath = path.join(common, 'config');
  if (!optionalRegular(configPath)) throw new NotServed('config');
  const data = readPlain(configPath, CONFIG_CAP);
  if (data === null && lstatOrNull(configPath) !== null) throw new NotServed('config');
  const settings = readSettings((data ?? Buffer.alloc(0)).toString('utf8'));
  const { extensions } = settings.format;
  // git reads config.worktree only with the worktreeConfig extension set to true.
  if (
    Object.hasOwn(extensions, 'worktreeconfig') &&
    TRUE_WORDS.includes(extensions.worktreeconfig || 'true')
  ) {
    const worktreePath = path.join(gitDir, 'config.worktree');
    if (!optionalRegular(worktreePath)) throw new NotServed('config');
    const worktree = readPlain(worktreePath, CONFIG_CAP);
    if (worktree !== null)
      Object.assign(settings.core, parseAllowed(worktree.toString('utf8')).core);
  }
  return settings;
}

// --- the generation ----------------------------------------------------------------------------

// What the builder writes into the generation it is building: { generation, files: { name: [size,
// SHA-256] } }, recorded from the bytes it writes, never read back (createShadowBuilder's build).
let recording = null;

function write(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, data);
  if (recording !== null) {
    const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const name = path.relative(recording.generation, file).split(path.sep).join('/');
    recording.files[name] = [bytes.length, crypto.createHash('sha256').update(bytes).digest('hex')];
  }
}

/**
 * Copy a regular file of at most cap bytes; a link, a special file or a larger file is absent. With
 * keepTimes the copy gets the source's times, never later than the source's (floored to the
 * millisecond Node can set).
 */
function copyBounded(source, target, cap, keepTimes = false) {
  const info = lstatOrNull(source);
  if (info === null || isLink(info) || !info.isFile() || info.size > cap) return false;
  const data = readPlain(source, cap);
  if (data === null) return false;
  write(target, data);
  if (keepTimes)
    fs.utimesSync(target, new Date(Math.floor(info.atimeMs)), new Date(Math.floor(info.mtimeMs)));
  return true;
}

function logTail(source, target) {
  const info = lstatExact(source);
  if (info === null || isLink(info) || !info.isFile()) return;
  const size = Number(info.size);
  const start = Math.max(0, size - LOG_TAIL);
  const descriptor = openPlain(source);
  if (descriptor === null) return;
  let data;
  try {
    if (!sameFile(info, fs.fstatSync(descriptor, { bigint: true }))) return;
    const buffer = Buffer.alloc(Math.min(LOG_TAIL, size));
    data = buffer.subarray(0, fs.readSync(descriptor, buffer, 0, buffer.length, start));
  } finally {
    fs.closeSync(descriptor);
  }
  if (start) {
    const newline = data.indexOf(0x0a);
    data = newline === -1 ? Buffer.alloc(0) : data.subarray(newline + 1);
  }
  write(target, data);
}

/** The one alternates line: the absolute path of the repository's object store. */
function alternatesLine(common) {
  const file = path.resolve(common, 'objects').split(path.sep).join('/');
  if (CONTROL.test(file) || file.startsWith('"')) throw new NotServed('control-character');
  return Buffer.from(`${file}\n`, 'utf8');
}

function copyReftable(source, target) {
  if (!plainDir(source)) throw new NotServed('reftable');
  fs.mkdirSync(target, { recursive: true });
  let total = 0;
  for (const name of fs.readdirSync(source).sort()) {
    const info = fs.lstatSync(path.join(source, name));
    if (isLink(info) || !info.isFile()) throw new NotServed('reftable');
    total += info.size;
    if (
      total > REFTABLE_CAP ||
      !copyBounded(path.join(source, name), path.join(target, name), REFTABLE_CAP)
    )
      throw new NotServed('reftable');
  }
}

/** Write the tool's git directory for a served folder into the empty folder generation. */
function buildGeneration(root, classification, generation, user = []) {
  const { gitDir, commonDir: common, settings, linked } = classification;
  const { extensions } = settings.format;
  const objectFormat = extensions.objectformat ?? 'sha1';
  const reftable = (extensions.refstorage ?? 'files') === 'reftable';
  const head = readPlain(path.join(gitDir, 'HEAD'), REF_CAP);
  if (!headOk(head, objectFormat, reftable)) throw new NotServed('head');
  for (const folder of ['objects/info', 'objects/pack', 'info', 'refs'])
    fs.mkdirSync(path.join(generation, folder), { recursive: true });
  write(path.join(generation, 'config'), configText(settings, generation, user));
  write(path.join(generation, 'HEAD'), head);
  write(path.join(generation, 'objects', 'info', 'alternates'), alternatesLine(common));
  if (reftable) {
    copyReftable(path.join(common, 'reftable'), path.join(generation, 'reftable'));
    write(path.join(generation, 'refs', 'heads'), REFTABLE_STUB);
  } else {
    const packedPath = path.join(common, 'packed-refs');
    const packed = readPlain(packedPath, PACKED_REFS_CAP);
    if (packed === null && lstatOrNull(packedPath) !== null) throw new NotServed('packed-refs');
    let loose = readLooseRefs(path.join(common, 'refs'));
    if (linked) {
      loose = Object.fromEntries(
        Object.entries(loose).filter(([name]) => !PER_WORKTREE.some(p => name.startsWith(p))),
      );
      Object.assign(loose, readLooseRefs(path.join(gitDir, 'refs')));
    }
    const { text, symbolic } = packedRefs(packed, loose, objectFormat);
    write(path.join(generation, 'packed-refs'), text);
    for (const [name, data] of Object.entries(symbolic))
      write(path.join(generation, ...name.split('/')), data);
  }
  const index = path.join(gitDir, 'index');
  if (
    lstatOrNull(index) !== null &&
    !copyBounded(index, path.join(generation, 'index'), INDEX_CAP, true)
  )
    throw new NotServed('index');
  for (const name of fs
    .readdirSync(gitDir)
    .filter(n => n.startsWith('sharedindex.'))
    .sort())
    copyBounded(path.join(gitDir, name), path.join(generation, name), INDEX_CAP, true);
  for (const name of PSEUDO_REFS)
    copyBounded(path.join(gitDir, name), path.join(generation, name), PSEUDO_REF_CAP);
  copyBounded(path.join(common, 'shallow'), path.join(generation, 'shallow'), SHALLOW_CAP);
  // A file in a folder that is a link (a junction included) is absent, as a link at the file is.
  if (plainDir(path.join(common, 'info')))
    copyBounded(
      path.join(common, 'info', 'exclude'),
      path.join(generation, 'info', 'exclude'),
      EXCLUDE_CAP,
    );
  if (plainDir(path.join(gitDir, 'logs')))
    logTail(path.join(gitDir, 'logs', 'HEAD'), path.join(generation, 'logs', 'HEAD'));
}

// --- the fingerprint ---------------------------------------------------------------------------

function statKey(file) {
  let info;
  try {
    info = fs.lstatSync(file, { bigint: true });
  } catch {
    return null;
  }
  return [info.size, info.mtimeNs, info.ino, info.mode].map(String);
}

/**
 * [folder, its time] for folder and every folder under it, parents first and siblings in name order
 * (a link or a missing folder gives null and is not listed). One folder at a time from a stack,
 * never by recursion, as git_shadow.py _folder_times walks it.
 */
function folderTimes(folder, into) {
  const pending = [folder];
  while (pending.length) {
    const current = pending.pop();
    const info = lstatOrNull(current);
    if (info === null || isLink(info) || !info.isDirectory()) {
      into.push([current, null]);
      continue;
    }
    into.push([current, String(fs.lstatSync(current, { bigint: true }).mtimeNs)]);
    const below = fs
      .readdirSync(current, { withFileTypes: true })
      .sort((a, b) => (a.name < b.name ? -1 : Number(a.name > b.name)))
      .filter(entry => entry.isDirectory())
      .map(entry => path.join(current, entry.name));
    // One push per folder: a spread of a very long list would pass too many arguments.
    for (let at = below.length - 1; at >= 0; at -= 1) pending.push(below[at]);
  }
}

/**
 * A cheap fingerprint of everything a generation copies: HEAD's text, the times of every refs
 * folder (git writes a ref by renaming a lock file into its folder) and the stat data of the files
 * copied. A ref file overwritten in place by hand is missed.
 */
function fingerprint(classification, user = []) {
  const { gitDir, commonDir: common, kind, linked } = classification;
  const head = readPlain(path.join(gitDir, 'HEAD'), REF_CAP) ?? Buffer.alloc(0);
  const parts = [kind, gitDir, common, head.toString('utf8'), user];
  const files = [
    ...['index', 'config.worktree', ...PSEUDO_REFS].map(name => path.join(gitDir, name)),
    ...['packed-refs', 'config', 'shallow'].map(name => path.join(common, name)),
    path.join(common, 'info', 'exclude'),
    path.join(gitDir, 'logs', 'HEAD'),
    path.join(common, 'objects', 'info', 'alternates'),
    ...fs
      .readdirSync(gitDir)
      .filter(name => name.startsWith('sharedindex.'))
      .sort()
      .map(name => path.join(gitDir, name)),
  ];
  parts.push(files.map(file => [file, statKey(file)]));
  const folders = [];
  folderTimes(path.join(common, 'refs'), folders);
  if (linked) folderTimes(path.join(gitDir, 'refs'), folders);
  const reftable = path.join(common, 'reftable');
  if (plainDir(reftable)) {
    folderTimes(reftable, folders);
    parts.push(
      fs
        .readdirSync(reftable)
        .sort()
        .map(name => [name, statKey(path.join(reftable, name))]),
    );
  }
  parts.push(folders);
  return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}

// --- the object store --------------------------------------------------------------------------

/**
 * 'objects' when anything in the repository's object store is a link (a junction included) or
 * neither a plain folder nor a regular file, else '': git follows a link there to another store's
 * objects. One walk that follows nothing, each entry's type taken from its folder's listing.
 */
function objectsProblem(common) {
  const pending = [path.join(common, 'objects')];
  while (pending.length) {
    const folder = pending.pop();
    for (const entry of fs.readdirSync(folder, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) return 'objects';
      if (entry.isDirectory()) pending.push(path.join(folder, entry.name));
      else if (!entry.isFile()) return 'objects';
    }
  }
  return '';
}

// --- the index listing -------------------------------------------------------------------------

/**
 * The environment of the builder's own git: the generation alone, no system or global
 * configuration, no transport (git's whole configuration is the generation's own).
 */
function gitEnv(generation) {
  const { withProgramSearch } = require('./program-search.cjs');
  const env = {};
  for (const key of ['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'WINDIR'])
    if (process.env[key] !== undefined) env[key] = process.env[key];
  return withProgramSearch({
    ...env,
    GIT_DIR: generation,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: WINDOWS ? 'NUL' : '/dev/null',
    GIT_NO_LAZY_FETCH: '1',
    GIT_ALLOW_PROTOCOL: 'none',
    GIT_TERMINAL_PROMPT: '0',
    LANG: 'C',
  });
}

/**
 * git started for the generation alone (its working folder is the generation, so git can reach
 * nothing else), with the given input or a closed one, a timeout and an output cap; resolves to
 * its output, or null when it cannot start, times out, fails or answers more than the cap.
 */
function runGit(generation, args, input = null) {
  return new Promise(resolve => {
    let child;
    try {
      child = require('node:child_process').execFile(
        'git',
        ['--no-optional-locks', ...args],
        {
          cwd: generation,
          env: gitEnv(generation),
          encoding: 'buffer',
          maxBuffer: LISTING_CAP,
          timeout: GIT_TIMEOUT_MS,
          windowsHide: true,
        },
        (error, stdout) => resolve(error ? null : stdout),
      );
    } catch {
      resolve(null);
      return;
    }
    // execFile always gives the child an input pipe.
    child.stdin.on('error', () => {});
    if (input === null) child.stdin.destroy();
    else child.stdin.end(input);
  });
}

/** git ls-files -s -z of the generation's copy of the index, or null when git cannot list it. */
const listIndex = generation => runGit(generation, ['ls-files', '-s', '-z']);

/**
 * git update-index --skip-worktree for names in the generation's copy of the index (git sees the
 * generation alone: its working folder is the generation and no work tree is named, so the write
 * reaches only the copy); resolves to whether git did it, read from the copy listed again (git
 * ls-files -t -s -z), because git prints 'Ignoring path' for a name its verify_path rejects, leaves
 * the entry unmarked and still exits 0.
 */
async function markSkipWorktree(generation, names) {
  const given = Buffer.from(names.map(name => `${name}${String.fromCharCode(0)}`).join(''));
  const args = ['update-index', '--skip-worktree', '-z', '--stdin'];
  if ((await runGit(generation, args, given)) === null) return false;
  const listing = await runGit(generation, ['ls-files', '-t', '-s', '-z']);
  return listing !== null && submodulesSkipped(listing, names.length);
}

/**
 * Whether git ls-files -t -s -z output (records 'tag mode object stage<TAB>name') shows every
 * submodule entry (mode 160000) with the skip-worktree tag 'S', and count of them; false when a
 * record is not in that form.
 */
function submodulesSkipped(listing, count) {
  let seen = 0;
  let start = 0;
  while (start < listing.length) {
    let end = listing.indexOf(0, start);
    if (end === -1) end = listing.length;
    const record = listing.subarray(start, end);
    start = end + 1;
    if (!record.length) continue;
    const tab = record.indexOf(0x09);
    const fields = tab === -1 ? [] : record.subarray(0, tab).toString('latin1').split(' ');
    if (fields.length !== 4) return false;
    if (fields[1] === SUBMODULE_MODE) {
      if (fields[0] !== 'S') return false;
      seen += 1;
    }
  }
  return seen === count;
}

/**
 * Submodule entries (mode 160000) of the copy marked skip-worktree, so git opens no submodule to
 * compare its work tree whatever .gitmodules or an option says; the copy keeps the source index's
 * times (the rule of buildGeneration's copy). Throws NotServed when git cannot mark them.
 */
async function skipSubmodules(generation, source, entries, mark) {
  const names = entries.filter(([mode]) => mode === SUBMODULE_MODE).map(([, name]) => name);
  if (!names.length) return false;
  if (!(await mark(generation, names))) throw new NotServed('index-submodules');
  const info = fs.lstatSync(source);
  fs.utimesSync(
    path.join(generation, 'index'),
    new Date(Math.floor(info.atimeMs)),
    new Date(Math.floor(info.mtimeMs)),
  );
  return true;
}

const writtenByGit = name => name === 'index' || name.startsWith('sharedindex.');

/**
 * Whether a generation's record now (generationManifest's text) is the one taken before git started
 * (built): the same folders and files, except that where git marked the submodule entries (marked)
 * it rewrote the index, and with a split index its shared index files. git_shadow.py
 * unchanged_by_git is the same.
 */
function unchangedByGit(built, now, marked) {
  if (now === null) return false;
  if (!marked) return now === built;
  const before = JSON.parse(built);
  const after = JSON.parse(now);
  const kept = files =>
    JSON.stringify(Object.entries(files).filter(([name]) => !writtenByGit(name)));
  return (
    JSON.stringify(after.folders) === JSON.stringify(before.folders) &&
    kept(after.files) === kept(before.files) &&
    Object.hasOwn(after.files, 'index')
  );
}

/**
 * [mode, name] of every entry of git ls-files -s -z output, or null when a record is not in git's
 * form (mode, object id and stage, a tab, the name) or a name is not UTF-8.
 */
function parseListing(data) {
  const entries = [];
  let start = 0;
  while (start < data.length) {
    let end = data.indexOf(0, start);
    if (end === -1) end = data.length;
    const record = data.subarray(start, end);
    start = end + 1;
    if (!record.length) continue;
    const tab = record.indexOf(0x09);
    const fields = tab === -1 ? [] : record.subarray(0, tab).toString('latin1').split(' ');
    if (fields.length !== 3 || !/^[0-9]+$/.test(fields[0])) return null;
    const name = decodeStrict(record.subarray(tab + 1), STRICT_UTF8_NAME);
    if (name === null) return null;
    entries.push([fields[0], name]);
  }
  return entries;
}

// The characters git's core.protectHFS skips when it compares a name with .git (git's
// next_hfs_char), built from their code points so this file stays printable ASCII.
const HFS_IGNORED = new Set(
  [
    [0x200c, 0x200f],
    [0x202a, 0x202e],
    [0x206a, 0x206f],
    [0xfeff, 0xfeff],
  ].flatMap(([first, last]) =>
    Array.from({ length: last - first + 1 }, (_, offset) => String.fromCharCode(first + offset)),
  ),
);
const GIT_FOLDER_PART = /^(?:\.git|git~1)[. ]*(?::[\s\S]*)?$/;

/**
 * A part git's verify_path rejects as a name of .git, on every system (core.protectNTFS is on by
 * default everywhere, core.protectHFS on macOS): '.git' in any ASCII letter case, the NTFS forms
 * 'git~1' and '.git' followed by dots or spaces or a stream name, and the HFS forms with an ignored
 * character inside. git update-index --skip-worktree ignores such a name and exits 0.
 */
function namesGitFolder(part) {
  const folded = [...part]
    .filter(letter => !HFS_IGNORED.has(letter))
    .map(letter => (letter >= 'A' && letter <= 'Z' ? letter.toLowerCase() : letter))
    .join('');
  return GIT_FOLDER_PART.test(folded);
}

/**
 * An index name git could open outside the folder or read differently: empty, absolute, an empty,
 * '.' or '..' part, a part git reads as a name of .git (namesGitFolder); on Windows a backslash, a
 * colon or a part that is a device word.
 */
function indexNameRefused(name) {
  const parts = name.split('/');
  if (!name || name.startsWith('/') || parts.some(part => ['', '.', '..'].includes(part)))
    return true;
  if (parts.some(namesGitFolder)) return true;
  return WINDOWS && (/[\\:]/.test(name) || parts.some(isWindowsDevice));
}

/**
 * Why the index's names are not served, or '': a refused name ('index-name'), or a folder on the
 * way to a name that is a link leading outside the root ('index-link'). Every folder is looked at
 * once, parents first, each link resolved by walkLinks.
 */
function indexProblem(root, names) {
  if (names.some(indexNameRefused)) return 'index-name';
  const folders = new Set();
  for (const name of names) {
    const parts = name.split('/');
    for (let depth = 1; depth < parts.length; depth++) folders.add(parts.slice(0, depth).join('/'));
  }
  const depthOf = folder => folder.split('/').length;
  const ordered = [...folders].sort((left, right) =>
    depthOf(left) !== depthOf(right)
      ? depthOf(left) - depthOf(right)
      : Buffer.compare(Buffer.from(left), Buffer.from(right)),
  );
  const real = new Map([['', root]]);
  for (const folder of ordered) {
    const cut = folder.lastIndexOf('/');
    const base = real.get(cut === -1 ? '' : folder.slice(0, cut));
    if (base === null || base === undefined) {
      real.set(folder, null);
      continue;
    }
    let walked;
    try {
      walked = walkLinks(base, folder.slice(cut + 1));
    } catch (error) {
      if (error instanceof NotServed) return 'index-link';
      throw error;
    }
    if (!walked.found) real.set(folder, null);
    else if (!inside(walked.path, root)) return 'index-link';
    else real.set(folder, walked.path);
  }
  return '';
}

/**
 * The entries of the generation's copy of the index, every name checked (indexProblem); throws
 * NotServed when git cannot list it or a name is refused. No index: no entries.
 */
async function checkIndex(root, generation, list) {
  if (!fs.existsSync(path.join(generation, 'index'))) return [];
  const data = await list(generation);
  const entries = data === null ? null : parseListing(data);
  if (entries === null) throw new NotServed('index-listing');
  const problem = indexProblem(
    root,
    entries.map(([, name]) => name),
  );
  if (problem) throw new NotServed(problem);
  return entries;
}

// --- folder links in the work tree -------------------------------------------------------------

/**
 * Whether the folder (its real path) holds a link to a folder outside it: a junction or a symbolic
 * link anywhere in the work tree, every .git skipped. One walk that follows nothing, one listing per
 * folder, each entry's type taken from its folder's listing; a folder that cannot be listed is
 * passed over. git on Windows walks through a junction when it lists or searches untracked files
 * (decision 7 of the git isolation). git_shadow.py outside_folder_link is the same.
 */
async function outsideFolderLink(root) {
  const pending = [root];
  while (pending.length) {
    const folder = pending.pop();
    let entries;
    try {
      entries = await fs.promises.readdir(folder, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.name === '.git') continue;
      if (entry.isSymbolicLink()) {
        if (linkLeadsOutside(root, folder, entry.name)) return true;
      } else if (entry.isDirectory()) pending.push(path.join(folder, entry.name));
    }
  }
  return false;
}

/**
 * Whether the link folder/name leads to a folder outside root, every link on the way resolved by
 * walkLinks; a target refused on its text, too many links or a link that cannot be read counts as
 * leading outside, a link that leads nowhere or to a file does not.
 */
function linkLeadsOutside(root, folder, name) {
  let walked;
  let info;
  try {
    walked = walkLinks(folder, name);
    if (!walked.found) return false;
    info = lstatOrNull(walked.path);
  } catch {
    return true;
  }
  return info !== null && info.isDirectory() && !inside(walked.path, root);
}

// --- generations -------------------------------------------------------------------------------

const DIGEST_CHUNK = 1024 * 1024;

/**
 * A file's size and SHA-256, read in chunks of 1 MiB (as git_shadow.py reads it), so a generation's
 * copy of a large index is never held whole in memory; throws when the file cannot be read.
 */
function fileDigest(file) {
  const digest = crypto.createHash('sha256');
  const chunk = Buffer.allocUnsafe(DIGEST_CHUNK);
  const descriptor = fs.openSync(file, 'r');
  let size = 0;
  try {
    for (;;) {
      const read = fs.readSync(descriptor, chunk, 0, DIGEST_CHUNK, null);
      if (read === 0) break;
      digest.update(chunk.subarray(0, read));
      size += read;
    }
  } finally {
    fs.closeSync(descriptor);
  }
  return [size, digest.digest('hex')];
}

/**
 * Every folder and file of a generation, each file with its size and SHA-256, or null when anything
 * there is a link or neither a folder nor a regular file (or cannot be read). The builder records
 * it after a build and compares it before it hands the generation out again (before each git
 * start), so a file another local principal wrote, changed or removed there (a configuration,
 * info/attributes, a hooks folder) makes a new build instead of reaching git. One walk that follows
 * nothing; git_shadow.py generation_manifest is the same.
 */
function generationManifest(generation) {
  const folders = [];
  const files = {};
  const pending = [''];
  try {
    while (pending.length) {
      const relative = pending.pop();
      for (const entry of fs.readdirSync(path.join(generation, relative), {
        withFileTypes: true,
      })) {
        const name = relative ? `${relative}/${entry.name}` : entry.name;
        if (entry.isSymbolicLink()) return null;
        if (entry.isDirectory()) {
          folders.push(name);
          pending.push(name);
        } else if (entry.isFile()) {
          files[name] = fileDigest(path.join(generation, name));
        } else return null;
      }
    }
  } catch {
    return null;
  }
  const sortedFiles = Object.fromEntries(
    Object.entries(files).sort(([left], [right]) => byBytes(left, right)),
  );
  return JSON.stringify({ folders: folders.sort(byBytes), files: sortedFiles });
}

/**
 * One generation per fingerprint of each root under a base folder of the builder's own, made on
 * first use outside every reviewed folder and removed at exit (or at close). The builds of one
 * root run one after another behind one promise, so calls made at once build a generation once.
 * shadowFor resolves to { gitDir, workTree, generation, env } for a served folder, null for one
 * without git data, and rejects with NotServed otherwise.
 */
/*
 * The owner-only access list the base gets on Windows, the one Python's tempfile.mkdtemp gives a
 * folder since 3.12.4 (git_shadow.py OWNER_ONLY_GRANT): no inherited entry, full control for SYSTEM,
 * the Administrators group and the folder's owner (OWNER RIGHTS), so no other local account (one
 * TEMP grants Modify, as a sandbox group does on some machines) can write the tool's own git
 * directory. The test guard allows exactly this icacls call and the /reset before it
 * (web/tests/helpers/no-child-process.cjs).
 */
const OWNER_ONLY_GRANT = [
  '/inheritance:r',
  '/grant:r',
  '*S-1-5-18:(OI)(CI)F',
  '*S-1-5-32-544:(OI)(CI)F',
  '*S-1-3-4:(OI)(CI)F',
];

/**
 * Gives folder the owner-only access list with icacls, started by its bare name through the
 * program-search rule (never from a working folder), closed input, a time limit; throws when icacls
 * cannot start or fails. Windows only (on Linux and macOS mkdtemp makes the folder 0700). First
 * /reset removes every explicit entry (the folder then inherits its parent's): /inheritance:r
 * removes only inherited entries and /grant:r replaces only the SIDs it names, and GitHub's Windows
 * runner gives a new folder explicit copies of its parent's entries (CI run 47473613699), one of
 * which (the runner's own account) would stay. The read-back (ownerOnlyFolder) stays the proof.
 * Each call ends with ON_THE_ENTRY, so neither ever acts on the folder a link leads to.
 */
function protectFolder(folder) {
  runIcacls(folder, [folder, '/reset', ON_THE_ENTRY]);
  runIcacls(folder, [folder, ...OWNER_ONLY_GRANT, ON_THE_ENTRY]);
}

// The closing word of every icacls call on the base: act on the entry the path names itself.
// icacls follows a symbolic link to a folder without it (measured on Windows 11; it never follows a
// junction), and another account that may rename entries of TEMP could swap the folder mkdtemp made
// for a link to a protected folder of this user's while icacls starts: /reset there would open that
// folder to its parent's entries. git_shadow.py ON_THE_ENTRY is the same.
const ON_THE_ENTRY = '/L';

/** icacls by its bare name through the program-search rule, in folder, closed input, a time limit. */
function runIcacls(folder, args) {
  const { withProgramSearch } = require('./program-search.cjs');
  const env = {};
  for (const key of ['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'WINDIR'])
    if (process.env[key] !== undefined) env[key] = process.env[key];
  require('node:child_process').execFileSync('icacls', args, {
    cwd: folder,
    env: withProgramSearch(env),
    stdio: 'ignore',
    timeout: GIT_TIMEOUT_MS,
    windowsHide: true,
  });
}

// The entries of the owner-only access list, as SDDL, in sorted order; git_shadow.py's
// file_owner.OWNER_ONLY_ACES is the same.
const OWNER_ONLY_ACES = ['(A;OICI;FA;;;BA)', '(A;OICI;FA;;;OW)', '(A;OICI;FA;;;SY)'];
// The file readAccessList has icacls save the list into, directly in the folder, then removes.
const ACCESS_LIST_FILE = 'access-list';

/**
 * Whether an access list written as SDDL (D:P(...)...) is protected (no inherited entry) and holds
 * exactly the owner-only entries, in any order (git_shadow.py's file_owner.owner_only_dacl).
 */
function ownerOnlyDacl(sddl) {
  const match = /^D:([A-Z]*)((?:\([^()]*\))+)$/.exec(String(sddl).trim());
  if (!match || !match[1].includes('P')) return false;
  const entries = match[2].match(/\([^()]*\)/g).sort();
  return JSON.stringify(entries) === JSON.stringify(OWNER_ONLY_ACES);
}

// The access list of a folder written as SDDL by icacls /save: D:, its flags, its entries, and
// perhaps a system list (S:...) after them. git_shadow.py's file_owner._PRIVATE_DACL is the same.
const PRIVATE_DACL = /^D:((?:P|AI|AR|NO_ACCESS_CONTROL)*)((?:\([^()]*\))*)(?:S:[\s\S]*)?$/;
// The rights a folder's access list may give nobody but the user, SYSTEM and Administrators: add a
// file (0x2) or a folder (0x4), write extended attributes (0x10), delete an entry (0x40), write
// attributes (0x100, which also turns an empty folder into a junction), delete (0x10000), change
// the list (0x40000) or the owner (0x80000), and the generic all (0x10000000) and write
// (0x40000000) rights (file_owner.WRITE_RIGHTS).
const WRITE_RIGHTS =
  0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000;
// Each right SDDL writes as two letters (file_owner.SDDL_RIGHTS).
const SDDL_RIGHTS = {
  GA: 0x10000000,
  GR: 0x80000000,
  GW: 0x40000000,
  GX: 0x20000000,
  RC: 0x20000,
  SD: 0x10000,
  WD: 0x40000,
  WO: 0x80000,
  CC: 0x1,
  DC: 0x2,
  LC: 0x4,
  SW: 0x8,
  RP: 0x10,
  WP: 0x20,
  DT: 0x40,
  LO: 0x80,
  CR: 0x100,
  FA: 0x1f01ff,
  FR: 0x120089,
  FW: 0x120116,
  FX: 0x1200a0,
  KA: 0xf003f,
  KR: 0x20019,
  KW: 0x20006,
  KX: 0x20019,
};
// SYSTEM, Administrators, OWNER RIGHTS and CREATOR OWNER, by their SDDL names and as numbers.
const ALLOWED_SIDS = ['SY', 'BA', 'OW', 'CO', 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-4', 'S-1-3-0'];
const ALLOW_TYPES = ['A', 'OA', 'XA', 'ZA'];
const DENY_TYPES = ['D', 'OD', 'XD'];

/** The access mask an SDDL entry's rights field names, null when it cannot be read. */
function sddlMask(rights) {
  if (/^0[xX][0-9A-Fa-f]{1,8}$/.test(rights)) return Number.parseInt(rights, 16);
  if (!rights || rights.length % 2) return null;
  let mask = 0;
  for (let start = 0; start < rights.length; start += 2) {
    const bits = Object.hasOwn(SDDL_RIGHTS, rights.slice(start, start + 2))
      ? SDDL_RIGHTS[rights.slice(start, start + 2)]
      : undefined;
    if (bits === undefined) return null;
    mask = (mask | bits) >>> 0;
  }
  return mask;
}

/**
 * Whether a folder's access list, written as SDDL, gives a right of WRITE_RIGHTS to nobody but
 * user (the process's own SID), SYSTEM, Administrators, OWNER RIGHTS and CREATOR OWNER (and LA,
 * the built-in Administrator account, when that account is the user). Every allow entry counts,
 * the ones only children inherit too; deny entries are ignored. A list that cannot be read, no
 * list at all (everyone may do everything), an entry of another type or a right that cannot be
 * read is not private. The owner is not read: the list alone decides (file_owner.private_dacl).
 */
function privateDacl(sddl, user) {
  const match = PRIVATE_DACL.exec(String(sddl).trim());
  if (!match || match[1].includes('NO_ACCESS_CONTROL') || !user) return false;
  const allowed = new Set([...ALLOWED_SIDS, String(user).toUpperCase()]);
  if (String(user).endsWith('-500')) allowed.add('LA');
  for (const entry of match[2].match(/\([^()]*\)/g) ?? []) {
    const fields = entry.slice(1, -1).split(';');
    if (fields.length !== 6 && fields.length !== 7) return false;
    const [kind, , rights, , , sid] = fields;
    if (DENY_TYPES.includes(kind)) continue;
    if (!ALLOW_TYPES.includes(kind)) return false;
    if (allowed.has(sid.toUpperCase())) continue;
    const mask = sddlMask(rights);
    if (mask === null || (mask & WRITE_RIGHTS) !== 0) return false;
  }
  return true;
}

/**
 * A folder's own access list as SDDL, read back with icacls /save (Node has no call that reads an
 * access list): icacls writes the folder's name and its list, UTF-16, into ACCESS_LIST_FILE in the
 * folder, which is removed again. Throws when icacls cannot start or fails. Windows only. The call
 * ends with ON_THE_ENTRY: the list of the entry the path names, never of a link's target.
 */
function readAccessList(folder) {
  const saved = path.join(folder, ACCESS_LIST_FILE);
  try {
    runIcacls(folder, [folder, '/save', saved, ON_THE_ENTRY]);
    const lines = fs
      .readFileSync(saved)
      .toString('utf16le')
      .split(String.fromCharCode(0xfeff))
      .join('')
      .split(/\r?\n/)
      .filter(Boolean);
    return lines.length === 2 ? lines[1] : '';
  } finally {
    fs.rmSync(saved, { force: true });
  }
}

/**
 * Whether the folder is nobody else's: on Windows its access list, read back, is exactly the
 * owner-only one (not trusted from the grant's exit codes: what icacls leaves is read, whatever it
 * reported); on Linux and macOS its owner is the
 * effective user and neither group nor other has a right. The owner SID itself is not read on
 * Windows (Node has no call for it; the command line reads it): a folder another account made is
 * owned by it, which OWNER RIGHTS then grants, and this process can then write it only as an
 * elevated Administrators member.
 */
function ownerOnlyFolder(folder, windows) {
  if (windows) return ownerOnlyDacl(readAccessList(folder));
  const info = fs.lstatSync(folder);
  return info.isDirectory() && info.uid === process.geteuid() && (info.mode & 0o077) === 0;
}

// The folder of the user's own that holds the base on Windows (and, in the Workbench, the access
// lists it reads), under the profile folder: <profile>\.threatlint\git-shadow. git_shadow.py's
// PRIVATE_FOLDER is the same.
const PRIVATE_FOLDER = ['.threatlint', 'git-shadow'];

/** The two places the base may be made on Windows: the temporary folder and the profile folder. */
const defaultPlaces = () => ({ temp: os.tmpdir(), home: os.homedir() });

// whoami's words for the user's name and SID, and what it prints with them, each quoted.
const WHOAMI_ARGS = ['/user', '/fo', 'csv', '/nh'];
const WHOAMI_USER = /^"[^"\r\n]*","(S-1-[0-9]+(?:-[0-9]+)+)"\s*$/;

/**
 * On Windows the process's own user SID, read with whoami (Node has no call for it) started by its
 * absolute path under SystemRoot (a bare name could find another whoami on PATH, Git's for one),
 * closed input, a time limit; null when it cannot be read. The test guard allows exactly this call
 * (web/tests/helpers/no-child-process.cjs).
 */
function currentUserSid() {
  const root = process.env.SystemRoot ?? process.env.SYSTEMROOT;
  if (!root || !/^[A-Za-z]:[\\/]/.test(root)) return null;
  try {
    const { withProgramSearch } = require('./program-search.cjs');
    const env = {};
    for (const key of ['SystemRoot', 'SYSTEMROOT', 'WINDIR'])
      if (process.env[key] !== undefined) env[key] = process.env[key];
    const printed = require('node:child_process').execFileSync(
      path.join(root, 'System32', 'whoami.exe'),
      WHOAMI_ARGS,
      {
        env: withProgramSearch(env),
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: GIT_TIMEOUT_MS,
        windowsHide: true,
        encoding: 'latin1',
      },
    );
    const match = WHOAMI_USER.exec(printed.trim());
    return match ? match[1] : null;
  } catch {
    return null;
  }
}

/**
 * A folder's own access list as SDDL, read with icacls /save into a file of a random name in into
 * (a private folder: a file another account could write would let it answer for the list), which is
 * removed again; '' when icacls wrote something else. Throws when icacls cannot start or fails.
 * Windows only. The call ends with ON_THE_ENTRY: the list of the entry the path names, never of a
 * link's target.
 */
function readAccessListInto(folder, into) {
  const saved = path.join(into, `${ACCESS_LIST_FILE}-${crypto.randomBytes(8).toString('hex')}`);
  try {
    runIcacls(into, [folder, '/save', saved, ON_THE_ENTRY]);
    const lines = fs
      .readFileSync(saved)
      .toString('utf16le')
      .split(String.fromCharCode(0xfeff))
      .join('')
      .split(/\r?\n/);
    // The folder's name (empty for a drive's root), its list, and the end of the last line.
    return lines.length === 3 && lines[2] === '' ? lines[1] : '';
  } finally {
    fs.rmSync(saved, { force: true });
  }
}

/**
 * Whether folder and each folder above it, up to the profile folder home or the drive root,
 * whichever comes first, is a plain folder (not a link) whose access list, read without following a
 * link (readList), lets nobody but the user, SYSTEM and Administrators write it (privateDacl). The
 * profile folder is found by its identity, so another spelling of it (an 8.3 short name) stops the
 * walk too. Any error answers false (git_shadow.py private_chain).
 */
function privateChain(folder, home, user, readList) {
  const quietly = file => {
    try {
      return fs.lstatSync(file, { bigint: true });
    } catch {
      return null;
    }
  };
  const homeInfo = quietly(home);
  let current = path.resolve(folder);
  for (;;) {
    const info = quietly(current);
    if (info === null || info.isSymbolicLink() || !info.isDirectory()) return false;
    let sddl;
    try {
      sddl = readList(current);
    } catch {
      return false;
    }
    if (!privateDacl(sddl, user)) return false;
    if (homeInfo !== null && sameFile(info, homeInfo)) return true;
    const above = path.dirname(current);
    if (above === current) return true;
    current = above;
  }
}

// The file each builder holds open in its base for its life (no generation has this name).
const HELD_NAME = 'held';

// libuv's UV_FS_O_EXLOCK on Windows (include/uv/win.h; Node does not export it): the handle shares
// nothing, so while it is open no other handle can open the folder for reading, writing or
// deletion, and nobody can rename or remove it (measured on Windows 11: rename and readdir fail
// with EBUSY; icacls, lstat, the native real path and the making of entries in it still work).
const SHARE_NOTHING = 0x10000000;

/**
 * On Windows a handle to folder that shares nothing (SHARE_NOTHING), or null elsewhere (no such
 * flag; on Linux and macOS mkdtemp makes the folder 0700, so nobody else can rename it). The open
 * follows a link, so the caller compares the handle's identity (fstat) with the folder it expects.
 */
function pinFolder(folder) {
  return WINDOWS ? fs.openSync(folder, fs.constants.O_RDONLY | SHARE_NOTHING) : null;
}

/**
 * Whether the builder's held file (the open descriptor held) lies in the folder the path names,
 * asked while the caller's pin keeps that folder from being renamed. A pinned folder that is still
 * empty can be turned into a junction by another account that opened it for its attributes before
 * the grant (no share mode guards that access), and the held file opened through it would lie in
 * that account's folder. The native real path of the folder's entry held names the folder the
 * entry is really in (libuv opens it with no access, which no share mode refuses, and asks
 * GetFinalPathNameByHandleW, as git_shadow.py asks of the held file's own handle): it must be the
 * folder itself, under its parent's native real path, so the folder is no junction at that moment
 * and holds an entry held; that entry must be the open file (the same file number). From then on
 * the folder holds a file, so it can never become a junction (a reparse point is refused on a
 * folder that is not empty), and no folder that holds an open file can be renamed. Any failure is
 * no proof.
 */
function heldLiesIn(folder, held) {
  try {
    const entry = path.join(folder, HELD_NAME);
    const real = fs.realpathSync.native(entry);
    const above = fs.realpathSync.native(path.dirname(folder));
    if (normcase(real) !== normcase(path.join(above, path.basename(folder), HELD_NAME)))
      return false;
    return sameFile(fs.fstatSync(held, { bigint: true }), fs.lstatSync(entry, { bigint: true }));
  } catch {
    return false;
  }
}

function createShadowBuilder({
  base: parent = null,
  user = [],
  listIndex: list = listIndex,
  markSkipWorktree: mark = markSkipWorktree,
  protectFolder: protect = protectFolder,
  ownerOnly = folder => ownerOnlyFolder(folder, windows),
  windows = WINDOWS,
  places = defaultPlaces,
  userSid = currentUserSid,
  readList = readAccessListInto,
} = {}) {
  let base = null;
  const queues = new Map();
  const generations = new Map();
  const folderLinks = new Map();
  // The file the builder holds open in its base for its life (HELD_NAME): on Windows no folder
  // that holds an open file can be renamed, so neither the base nor TEMP above it can be moved away
  // and replaced while the builder lives. Closed before the base is removed.
  let held = null;
  const removeBase = () => {
    if (held !== null) fs.closeSync(held);
    held = null;
    if (base !== null) fs.rmSync(base, { recursive: true, force: true });
    LIVE_BASES.delete(removeBase);
  };

  // The base is made in parent (the tests and the benchmark name one), or at the first build in the
  // private parent (privateParent: os.tmpdir() on Linux and macOS, in the hosted Workbench the
  // profile's own temporary folder), and must be writable: a build writes every generation there.
  // Its identity is taken from the path mkdtemp returned, before anything follows a link, so a
  // folder swapped for a link (a junction) after mkdtemp is refused, not followed. On Windows it is
  // pinned (pinFolder) from before its grant until the builder holds its file in it (proved by
  // heldLiesIn while pinned), gets the
  // owner-only access list before anything is written in it, and is used only when it is
  // still the folder mkdtemp made (the same file number, not a link) and still empty: another
  // account that TEMP lets write could swap or fill it before the grant. Before every build and
  // every hand-out it must still be that folder (checkBase), or NotServed is thrown.
  let identity = null;
  const sameBase = now => !now.isSymbolicLink() && now.isDirectory() && sameFile(identity, now);
  function checkBase() {
    let now = null;
    try {
      now = fs.lstatSync(base, { bigint: true });
    } catch {
      now = null;
    }
    // Another account that may rename entries of the base's parent (TEMP on Windows grants some
    // that right) could put a folder of its own in its place: refused, never built into.
    if (now === null || !sameBase(now)) throw new NotServed('base');
  }

  /**
   * <home>\.threatlint\git-shadow (PRIVATE_FOLDER), made once and checked at every builder's first
   * use: a plain folder (not a link) whose access list, read back (ownerOnly), is the owner-only
   * one the base gets (protect gives it when it is not: at its making, or when it was left with
   * another list), under .threatlint (made plain when it is missing, so it takes the profile
   * folder's entries) and the profile folder, which must both be private. The folder is checked
   * first because the lists of the folders above it are read into it (icacls /save writes a file).
   * Throws NotServed('base') otherwise.
   */
  function privateFolder(home, user) {
    const top = path.join(home, PRIVATE_FOLDER[0]);
    const folder = path.join(top, PRIVATE_FOLDER[1]);
    const plainFolder = file => {
      const info = fs.lstatSync(file, { bigint: true });
      if (info.isSymbolicLink() || !info.isDirectory()) throw new NotServed('base');
      return info;
    };
    try {
      plainFolder(home);
      if (!fs.existsSync(top)) fs.mkdirSync(top);
      plainFolder(top);
      if (!fs.existsSync(folder)) fs.mkdirSync(folder);
      const made = plainFolder(folder);
      if (!ownerOnly(folder)) {
        protect(folder);
        if (!ownerOnly(folder)) throw new NotServed('base');
      }
      if (!sameFile(made, plainFolder(folder))) throw new NotServed('base');
      if (!privateChain(top, home, user, each => readList(each, folder)))
        throw new NotServed('base');
    } catch (error) {
      if (error instanceof NotServed) throw error;
      throw new NotServed('base');
    }
    return folder;
  }

  /**
   * The folder the base is made in when no parent is named: os.tmpdir() on Linux and macOS, where
   * mkdtemp makes the base 0700 and the sticky bit of /tmp keeps other users from renaming it (the
   * hosted Workbench's is the profile's own). On Windows a parent no account but the user, SYSTEM
   * and Administrators can write or delete entries in (privateChain): the temporary folder if it is
   * private, otherwise the private folder of the user's (privateFolder), which the Workbench makes
   * in either case, because it reads the temporary folder's list into it. Throws NotServed('base')
   * when neither is private or the user's SID cannot be read.
   */
  function privateParent() {
    if (!windows) return os.tmpdir();
    const { temp, home } = places();
    const user = userSid();
    if (!user) throw new NotServed('base');
    const folder = privateFolder(home, user);
    return privateChain(temp, home, user, each => readList(each, folder)) ? temp : folder;
  }

  function baseFolder() {
    if (base === null) {
      const made = fs.mkdtempSync(path.join(parent ?? privateParent(), 'threatlint-git-shadow-'));
      let real;
      let pin = null;
      try {
        identity = fs.lstatSync(made, { bigint: true });
        if (identity.isSymbolicLink() || !identity.isDirectory()) throw new NotServed('base');
        fs.accessSync(made, fs.constants.W_OK);
        // Pinned before the grant (pinFolder): from here until the builder holds its file, nobody
        // can rename the folder mkdtemp made, so it stays at this path. The handle must be that
        // folder (the open follows a link), and the path must still name it, not a link to it.
        if (windows) pin = pinFolder(made);
        if (pin !== null && !sameBase(fs.fstatSync(pin, { bigint: true })))
          throw new NotServed('base');
        if (!sameBase(fs.lstatSync(made, { bigint: true }))) throw new NotServed('base');
        if (windows) protect(made);
        try {
          held = fs.openSync(path.join(made, HELD_NAME), 'wx');
        } catch (error) {
          // Planted before the grant by another account.
          if (error.code === 'EEXIST') throw new NotServed('base');
          throw error;
        }
        // Opened in the same folder: one swapped in before the open would have another number.
        if (!sameBase(fs.lstatSync(made, { bigint: true }))) throw new NotServed('base');
        // The held file lies in this folder (heldLiesIn), proved while the pin still keeps it from
        // being renamed, so the held file pins the folder from now on (Windows renames no folder
        // that holds an open file, and a folder that holds a file cannot become a junction).
        if (windows && !heldLiesIn(made, held)) throw new NotServed('base');
        if (!sameBase(fs.lstatSync(made, { bigint: true }))) throw new NotServed('base');
        // The pin also keeps every other program, the listing below included, from opening the
        // folder: closed now.
        if (pin !== null) fs.closeSync(pin);
        pin = null;
        // Still empty but for the held file: another account that TEMP lets write could fill it
        // before the grant.
        const names = fs.readdirSync(made);
        if (names.length !== 1 || names[0] !== HELD_NAME) throw new NotServed('base');
        // Read back, not trusted from mkdtemp or the grant's exit code (ownerOnlyFolder), and only
        // now that the builder holds its file in the folder it pinned: what is read is the folder
        // mkdtemp made, not a link or another folder put in its place for the read alone. After the
        // emptiness check: the read-back's own file, removed again, may stay listed for a moment
        // while another program (a virus scanner) still holds it.
        if (!ownerOnly(made)) throw new NotServed('base');
        // The native real path is the spelling git prints of a folder (its canonical letter case
        // and long names), so the tools' replacement of the generation in git's answer finds it.
        real = fs.realpathSync.native(made);
        if (!sameBase(fs.lstatSync(real, { bigint: true }))) throw new NotServed('base');
      } catch (error) {
        identity = null;
        if (pin !== null) fs.closeSync(pin);
        if (held !== null) fs.closeSync(held);
        held = null;
        fs.rmSync(made, { recursive: true, force: true });
        throw error;
      }
      base = real;
      removeAtExit(removeBase);
    }
    checkBase();
    return base;
  }

  const shadow = (generation, root) => {
    const gitDir = generation.split(path.sep).join('/');
    return { gitDir, workTree: root, generation, env: { GIT_DIR: gitDir, GIT_WORK_TREE: root } };
  };

  async function build(root) {
    const classification = classify(root);
    if (classification.kind === 'no-git-data') return null;
    if (classification.kind !== 'served') throw new NotServed(classification.reason);
    // A generation inside the work tree would be one of its files; a root inside the base is ours.
    // Compared by native real paths, as the base is spelled: fs.realpathSync keeps an 8.3 short
    // name (C:\Users\RUNNER~1) that the native real path writes long, so the texts of one folder
    // would differ.
    const folder = baseFolder();
    const real = fs.realpathSync.native(root);
    if (inside(folder, real) || inside(real, folder)) throw new NotServed('shadow-inside-root');
    const print = fingerprint(classification, user);
    const key = normcase(root);
    if (!generations.has(key)) generations.set(key, []);
    const known = generations.get(key);
    for (const [seen, made, manifest] of [...known]) {
      if (seen !== print) continue;
      if (generationManifest(made) === manifest) return shadow(made, root);
      // Changed (or gone) since its build: never handed out again, built anew below.
      known.splice(
        known.findIndex(([, each]) => each === made),
        1,
      );
      fs.rmSync(made, { recursive: true, force: true });
    }
    const problem = objectsProblem(classification.commonDir);
    if (problem) throw new NotServed(problem);
    const label = crypto.createHash('sha256').update(key).digest('hex').slice(0, 12);
    const generation = path.join(folder, `${label}-${print.slice(0, 16)}`);
    // A folder left by a build that failed is never reused: only a finished build is known.
    fs.rmSync(generation, { recursive: true, force: true });
    fs.mkdirSync(generation);
    let manifest;
    try {
      const written = {};
      recording = { generation, files: written };
      try {
        module.exports.buildGeneration(root, classification, generation, user);
      } finally {
        recording = null;
      }
      // Before any git starts, the files on disk are exactly the bytes the builder wrote.
      const built = generationManifest(generation);
      const sorted = Object.fromEntries(
        Object.entries(written).sort(([left], [right]) => byBytes(left, right)),
      );
      if (built === null || JSON.stringify(JSON.parse(built).files) !== JSON.stringify(sorted))
        throw new NotServed('generation');
      const entries = await checkIndex(root, generation, list);
      const source = path.join(classification.gitDir, 'index');
      const marked = await skipSubmodules(generation, source, entries, mark);
      // git read the generation's configuration while it listed (and marked) the index: a file
      // changed meanwhile is never handed out.
      manifest = generationManifest(generation);
      if (!unchangedByGit(built, manifest, marked)) throw new NotServed('generation');
    } catch (error) {
      fs.rmSync(generation, { recursive: true, force: true });
      throw error;
    }
    known.push([print, generation, manifest]);
    for (const [, old] of known.slice(0, -KEPT_GENERATIONS))
      fs.rmSync(old, { recursive: true, force: true });
    known.splice(0, Math.max(0, known.length - KEPT_GENERATIONS));
    return shadow(generation, root);
  }

  return {
    get base() {
      return baseFolder();
    },
    shadowFor(root) {
      const key = normcase(root);
      const previous = queues.get(key) ?? Promise.resolve();
      const next = previous.then(() => build(root));
      queues.set(
        key,
        next.catch(() => {}),
      );
      return next;
    },
    /**
     * Whether root (its real path) holds a link to a folder outside it (outsideFolderLink), walked
     * once per root in this process: a link made after that walk is not seen.
     */
    linksOutside(root) {
      const key = normcase(root);
      if (!folderLinks.has(key)) folderLinks.set(key, outsideFolderLink(root));
      return folderLinks.get(key);
    },
    close() {
      removeBase();
      base = null;
      identity = null;
      generations.clear();
      folderLinks.clear();
    },
  };
}

// The removal of every live builder's base, run by one exit listener of the module (a process that
// loads several copies of the tools, as the tests do, adds no listener per builder).
const LIVE_BASES = new Set();
let exitHooked = false;
function removeAtExit(remove) {
  if (!exitHooked) {
    exitHooked = true;
    process.once('exit', () => {
      for (const each of [...LIVE_BASES]) each();
    });
  }
  LIVE_BASES.add(remove);
}

module.exports = {
  NotServed,
  KEPT_GENERATIONS,
  LOG_TAIL,
  classify,
  parseAllowed,
  readSettings,
  formatProblem,
  configText,
  refnameOk,
  headOk,
  packedRefs,
  readLooseRefs,
  buildGeneration,
  fingerprint,
  outsideFolderLink,
  createShadowBuilder,
  protectFolder,
  privateDacl,
  PRIVATE_FOLDER,
  currentUserSid,
  readAccessListInto,
  inside,
  indexNameRefused,
  parseListing,
  indexProblem,
  listIndex,
  markSkipWorktree,
  submodulesSkipped,
};
