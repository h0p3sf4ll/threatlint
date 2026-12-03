'use strict';
// Proves that a formatting change leaves every JavaScript file the same program.
//
// Usage: node web/scripts/format-proof.cjs --base <git revision> [path ...]
//
// For each JavaScript file (.js, .cjs, .mjs) that differs between <git revision> and the
// working tree, or for each given path, the old text comes from "git show" and both texts are
// parsed with acorn. They are the same program when:
// - the syntax trees are equal once positions are removed and literals are compared by value
//   (numbers, strings, bigints), regular expressions by pattern and flags, and template
//   literals by cooked and raw text;
// - the directives are equal (a directive is compared by its spelling, as the language does);
// - the comments are the same sequence once the leading indentation of each continuation line
//   and the trailing spaces of every line are ignored. Comments carry suppressions and pragmas
//   (eslint-disable, threatlint-ignore, istanbul, c8, @ts-check), so a lost comment is a failure;
// - no comment moved past a word, operator or brace (only "(", ")", ";" and "," may cross one);
// - a pragma comment (see PRAGMA) has the same code on its own line(s) and on the line(s) it
//   applies to, compared token by token without the layout punctuation above;
// - the text outside the syntax tree is the same: a leading byte-order mark and a hash-bang line.
// A file that no longer parses fails. A formatting change touches nothing but the layout of
// existing JavaScript files, so any other changed path fails too: a deleted, added or retyped
// file, a changed file mode, and every changed path that is not .js, .cjs or .mjs.
// The command exits 1 when any path fails and 2 on a usage error.

// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const acorn = require('acorn');

const JS_FILE = /\.(?:js|cjs|mjs)$/;
const POSITION_KEYS = new Set(['start', 'end', 'loc', 'range']);
// Formatters add or remove these tokens without changing the program.
const LAYOUT_TOKENS = new Set(['(', ')', ';', ',']);
// Classic browser scripts: parsed as scripts without CommonJS allowances.
const CLASSIC_SCRIPT_DIRS = ['web/public/'];
// Comments that a tool reads, some of them by line (eslint-disable-line, -next-line, c8 next).
const PRAGMA = new RegExp(
  [
    'eslint-(?:disable|enable)',
    '^\\s*(?:eslint|eslint-env|globals?|exported)\\s',
    '\\b(?:c8|istanbul|v8)\\s+ignore',
    'prettier-ignore',
    'threatlint-ignore',
    '@ts-',
    '\\bnoqa\\b',
    '\\bnosemgrep\\b',
    '\\bnosec\\b',
    '\\btype:\\s*ignore',
    '[@#]__(?:PURE|NO_SIDE_EFFECTS)__',
    '@vite-ignore',
    'webpack[A-Z]',
    '[@#]\\s*sourceMappingURL',
  ].join('|'),
);
const BYTE_ORDER_MARK = '\uFEFF';
const LINE_BREAK = /\r\n|\r|\n|\u2028|\u2029/;

function toPosix(file) {
  return file.split(path.sep).join('/');
}

function nearestPackageType(file) {
  let dir = path.dirname(path.resolve(file));
  for (;;) {
    const manifest = path.join(dir, 'package.json');
    if (fs.existsSync(manifest)) {
      try {
        return JSON.parse(fs.readFileSync(manifest, 'utf8')).type || 'commonjs';
      } catch {
        return 'commonjs';
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) return 'commonjs';
    dir = parent;
  }
}

// Acorn options for a repository-relative path.
function parseOptionsFor(file, options = {}) {
  const posix = toPosix(file);
  const classic = CLASSIC_SCRIPT_DIRS.some(
    dir => posix.startsWith(dir) || posix.includes(`/${dir}`),
  );
  let sourceType = 'script';
  if (posix.endsWith('.mjs')) sourceType = 'module';
  if (posix.endsWith('.js') && !classic && options.root) {
    if (nearestPackageType(path.join(options.root, posix)) === 'module') sourceType = 'module';
  }
  return {
    ecmaVersion: 'latest',
    sourceType,
    allowHashBang: true,
    allowReturnOutsideFunction: sourceType === 'script' && !classic,
    locations: true,
  };
}

// Parses text and returns { ast, comments, tokens }. Throws a SyntaxError that names the line.
function parseSource(text, parseOptions) {
  const comments = [];
  const tokens = [];
  const ast = acorn.parse(text, { ...parseOptions, onComment: comments, onToken: tokens });
  return { ast, comments, tokens };
}

function lineOf(node) {
  return node && node.loc ? node.loc.start.line : undefined;
}

function describeValue(value) {
  if (typeof value === 'bigint') return `${value}n`;
  if (value instanceof RegExp) return String(value);
  if (value && typeof value === 'object') return value.type || 'object';
  return JSON.stringify(value);
}

function literalKey(node) {
  if (node.regex) return `regex /${node.regex.pattern}/${node.regex.flags}`;
  if (typeof node.value === 'bigint') return `bigint ${node.value}`;
  if (node.bigint !== undefined) return `bigint ${BigInt(node.bigint)}`;
  if (typeof node.value === 'number')
    return `number ${Object.is(node.value, -0) ? '-0' : node.value}`;
  return `${typeof node.value} ${JSON.stringify(node.value)}`;
}

// Returns null when equal, otherwise { where, oldLine, newLine, detail }.
function compareNodes(a, b, where, lines) {
  if (a === b) return null;
  const nodeA = a && typeof a === 'object' && typeof a.type === 'string';
  const here = nodeA ? { old: lineOf(a) ?? lines.old, new: lineOf(b) ?? lines.new } : lines;
  const differ = detail => ({ where, oldLine: here.old, newLine: here.new, detail });
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') {
    return Object.is(a, b) ? null : differ(`${describeValue(a)} became ${describeValue(b)}`);
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b)) return differ('a list became a single value');
    const shared = Math.min(a.length, b.length);
    for (let i = 0; i < shared; i += 1) {
      const found = compareNodes(a[i], b[i], `${where}[${i}]`, here);
      if (found) return found;
    }
    if (a.length !== b.length) {
      return differ(`${a.length} item(s) became ${b.length}`);
    }
    return null;
  }
  if (a.type === 'Literal' && b.type === 'Literal') {
    const oldKey = literalKey(a);
    const newKey = literalKey(b);
    return oldKey === newKey ? null : differ(`literal ${oldKey} became ${newKey}`);
  }
  if (a.type !== b.type) return differ(`${a.type} became ${b.type}`);
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const key of keys) {
    if (POSITION_KEYS.has(key)) continue;
    const found = compareNodes(a[key], b[key], `${where}.${key}`, here);
    if (found) return found;
  }
  return null;
}

function normalizeComment(comment) {
  const lines = comment.value.split(LINE_BREAK);
  const kept = lines.map((line, index) => (index === 0 ? line : line.replace(/^\s+/, '')));
  return `${comment.type}:${kept.map(line => line.replace(/\s+$/, '')).join('\n')}`;
}

function compareComments(oldComments, newComments) {
  const shared = Math.min(oldComments.length, newComments.length);
  for (let i = 0; i < shared; i += 1) {
    const before = normalizeComment(oldComments[i]);
    const after = normalizeComment(newComments[i]);
    if (before !== after) {
      return {
        where: `comment ${i + 1}`,
        oldLine: lineOf(oldComments[i]),
        newLine: lineOf(newComments[i]),
        detail: `${JSON.stringify(before)} became ${JSON.stringify(after)}`,
      };
    }
  }
  if (oldComments.length !== newComments.length) {
    const extra = oldComments[shared] || newComments[shared];
    const removed = oldComments.length > newComments.length;
    return {
      where: `comment ${shared + 1}`,
      oldLine: removed ? lineOf(extra) : undefined,
      newLine: removed ? undefined : lineOf(extra),
      detail: `${removed ? 'removed' : 'added'} ${JSON.stringify(normalizeComment(extra))}`,
    };
  }
  return null;
}

function significantTokens(parsed) {
  return parsed.tokens.filter(token => {
    const { label } = token.type;
    return label !== 'eof' && !LAYOUT_TOKENS.has(label);
  });
}

// A token as text that does not depend on its spelling (quotes, numeric form).
function tokenText(token) {
  const { label } = token.type;
  const { value } = token;
  if (label === 'string') return JSON.stringify(value);
  if (label === 'template') return `\`${value ?? '?'}\``;
  if (label === 'regexp') return `/${value.pattern}/${value.flags}`;
  if (label === 'privateId') return `#${value}`;
  if (value === undefined || value === null) return label;
  return String(value);
}

// For each comment, the number of significant tokens before it.
function commentAnchors(comments, significant) {
  let index = 0;
  return comments.map(comment => {
    while (index < significant.length && significant[index].end <= comment.start) index += 1;
    return index;
  });
}

function tokensByLine(significant) {
  const lines = new Map();
  for (const token of significant) {
    const line = token.loc.start.line;
    if (!lines.has(line)) lines.set(line, []);
    lines.get(line).push(tokenText(token));
  }
  return lines;
}

// How many lines after its end a pragma applies to ("c8 ignore next 3" covers three).
function linesCovered(comment) {
  const count = /\b(?:c8|v8)\s+ignore\s+next\s+(\d+)/.exec(comment.value);
  return count ? Math.min(Number(count[1]), 10000) : 1;
}

function codeOnLines(byLine, first, last) {
  const lines = [];
  for (let line = first; line <= last; line += 1) lines.push((byLine.get(line) || []).join(' '));
  return lines.join(' | ');
}

// The code a pragma sits on and the code it applies to, as text.
function pragmaContext(comment, byLine) {
  const { start, end } = comment.loc;
  return {
    own: codeOnLines(byLine, start.line, end.line),
    next: codeOnLines(byLine, end.line + 1, end.line + linesCovered(comment)),
  };
}

function shorten(text) {
  const shown = text.length > 80 ? `${text.slice(0, 77)}...` : text;
  return JSON.stringify(shown);
}

// Fails when a comment moved past code, or a pragma sits on or applies to other code.
function compareCommentPlaces(oldParsed, newParsed) {
  const oldTokens = significantTokens(oldParsed);
  const newTokens = significantTokens(newParsed);
  const before = commentAnchors(oldParsed.comments, oldTokens);
  const after = commentAnchors(newParsed.comments, newTokens);
  const oldLines = tokensByLine(oldTokens);
  const newLines = tokensByLine(newTokens);
  for (let i = 0; i < oldParsed.comments.length; i += 1) {
    const oldComment = oldParsed.comments[i];
    const newComment = newParsed.comments[i];
    const text = shorten(normalizeComment(oldComment));
    const place = { where: `comment ${i + 1}`, oldLine: lineOf(oldComment) };
    place.newLine = lineOf(newComment);
    if (before[i] !== after[i]) {
      const crossed = Math.abs(before[i] - after[i]);
      return { ...place, detail: `${text} moved past code (${crossed} token(s))` };
    }
    if (!PRAGMA.test(oldComment.value)) continue;
    const was = pragmaContext(oldComment, oldLines);
    const now = pragmaContext(newComment, newLines);
    if (was.own !== now.own) {
      const change = `${shorten(was.own)} became ${shorten(now.own)}`;
      return { ...place, detail: `the code on the line of pragma ${text} changed: ${change}` };
    }
    if (was.next !== now.next) {
      const change = `${shorten(was.next)} became ${shorten(now.next)}`;
      return { ...place, detail: `the code after pragma ${text} changed: ${change}` };
    }
  }
  return null;
}

// The text before the syntax tree: a byte-order mark and a hash-bang line.
function preambleOf(text) {
  const bom = text.startsWith(BYTE_ORDER_MARK);
  const body = bom ? text.slice(1) : text;
  const hashBang = body.startsWith('#!') ? body.split(LINE_BREAK, 1)[0] : null;
  return { bom, hashBang };
}

function comparePreamble(oldText, newText) {
  const before = preambleOf(oldText);
  const after = preambleOf(newText);
  const place = { where: 'the start of the file', oldLine: 1, newLine: 1 };
  if (before.bom !== after.bom) {
    const detail = before.bom ? 'the byte-order mark was removed' : 'a byte-order mark was added';
    return { ...place, detail };
  }
  if (before.hashBang !== after.hashBang) {
    const [was, now] = [before.hashBang, after.hashBang].map(line => JSON.stringify(line));
    return { ...place, detail: `hash-bang ${was} became ${now}` };
  }
  return null;
}

function formatDifference(difference) {
  const at = [];
  if (difference.oldLine !== undefined) at.push(`old line ${difference.oldLine}`);
  if (difference.newLine !== undefined) at.push(`new line ${difference.newLine}`);
  const place = at.length ? ` (${at.join(', ')})` : '';
  return `${difference.where}${place}: ${difference.detail}`;
}

// Compares two texts of one file. Returns { same, reason? }.
function compareSources(oldText, newText, parseOptions = parseOptionsFor('file.cjs')) {
  const differs = (what, difference) => ({
    same: false,
    reason: `${what} at ${formatDifference(difference)}`,
  });
  let oldParsed;
  let newParsed;
  try {
    oldParsed = parseSource(oldText, parseOptions);
  } catch (error) {
    return { same: false, reason: `the old text does not parse: ${error.message}` };
  }
  try {
    newParsed = parseSource(newText, parseOptions);
  } catch (error) {
    return { same: false, reason: `the new text does not parse: ${error.message}` };
  }
  const preamble = comparePreamble(oldText, newText);
  if (preamble) return differs('text outside the syntax tree differs', preamble);
  const tree = compareNodes(oldParsed.ast, newParsed.ast, 'Program', {});
  if (tree) return differs('syntax tree differs', tree);
  const comments = compareComments(oldParsed.comments, newParsed.comments);
  if (comments) return differs('comments differ', comments);
  const places = compareCommentPlaces(oldParsed, newParsed);
  if (places) return differs('comments moved', places);
  return { same: true };
}

// The rendering proof (web/tests/helpers/render-proof/site.cjs) has its own git(): not shared on
// purpose. That one returns bytes and pipes stdin for cat-file --batch; this one reads text with
// stdin closed, and this CI tool loads nothing from the test helpers.
function git(root, args) {
  return execFileSync('git', ['-C', root, ...args], {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

// A folder by its real name: no links, and no Windows short names. git reports the repository
// root that way, so a path the caller gives is resolved the same way before the two are compared.
function physical(directory) {
  return fs.realpathSync.native(directory);
}

function repositoryRoot(cwd) {
  return physical(path.resolve(git(cwd, ['rev-parse', '--show-toplevel']).trim()));
}

// Every tracked path that differs between base and the working tree:
// [{ file, status, oldMode, newMode }], status being git's letter (M, A, D, T, U).
function changedFiles(root, base) {
  const output = git(root, ['diff', '--raw', '--no-renames', '-z', base, '--']);
  const fields = output.split('\0').filter(Boolean);
  const changes = [];
  for (let i = 0; i + 1 < fields.length; i += 2) {
    // ":100644 100755 <old id> <new id> M"
    const [oldMode, newMode, , , status] = fields[i].replace(/^:/, '').split(' ');
    changes.push({ file: fields[i + 1], status: status[0], oldMode, newMode });
  }
  return changes;
}

// Why a changed path cannot be part of a formatting-only change, or null when it can.
function scopeProblem(change, base) {
  if (change.status === 'D') return 'the file was deleted from the working tree';
  if (change.status === 'A') return `the file is new: it is not in ${base}`;
  if (change.status === 'T') return 'the file changed type (for example to a symbolic link)';
  if (change.status !== 'M') return `unexpected change of status ${change.status}`;
  if (!JS_FILE.test(change.file)) {
    return 'not a JavaScript file: a formatting change touches only .js, .cjs and .mjs files';
  }
  if (change.oldMode && change.newMode && change.oldMode !== change.newMode) {
    return `the file mode changed from ${change.oldMode} to ${change.newMode}`;
  }
  return null;
}

function oldTextOf(root, base, file) {
  try {
    return git(root, ['show', `${base}:${file}`]);
  } catch {
    return null;
  }
}

// Proves each path. paths are relative to cwd; a directory stands for every changed path in it.
// With no paths, every changed path in the repository. base may be any tree-ish: a commit, a
// branch, a tag or a tree id. Returns [{ file, same, reason? }].
function proveFiles({ base, paths = [], cwd = process.cwd() }) {
  const root = repositoryRoot(cwd);
  git(root, ['rev-parse', '--verify', '--quiet', `${base}^{tree}`]);
  const changes = changedFiles(root, base);
  let targets = changes;
  if (paths.length) {
    const here = physical(cwd);
    const wanted = paths.map(p => toPosix(path.relative(root, path.resolve(here, p))));
    targets = [];
    for (const want of wanted) {
      const full = path.join(root, want);
      if (fs.existsSync(full) && fs.statSync(full).isDirectory()) {
        const prefix = want === '' ? '' : `${want.replace(/\/$/, '')}/`;
        targets.push(...changes.filter(change => change.file.startsWith(prefix)));
      } else {
        const change = changes.find(entry => entry.file === want);
        targets.push(change || { file: want, status: fs.existsSync(full) ? 'M' : 'D' });
      }
    }
  }
  const unique = new Map(targets.map(target => [target.file, target]));
  const results = [];
  for (const target of unique.values()) {
    const { file } = target;
    const problem = scopeProblem(target, base);
    if (problem) {
      results.push({ file, same: false, reason: problem });
      continue;
    }
    const oldText = oldTextOf(root, base, file);
    if (oldText === null) {
      results.push({ file, same: false, reason: `the file is not in ${base}` });
      continue;
    }
    const newText = fs.readFileSync(path.join(root, file), 'utf8');
    const outcome = compareSources(oldText, newText, parseOptionsFor(file, { root }));
    results.push({ file, ...outcome });
  }
  return results;
}

function parseArguments(argv) {
  const parsed = { base: null, paths: [], help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') parsed.help = true;
    else if (arg === '--base') parsed.base = argv[++i] || null;
    else if (arg.startsWith('--base=')) parsed.base = arg.slice('--base='.length) || null;
    else if (arg === '--') {
      parsed.paths.push(...argv.slice(i + 1));
      break;
    } else if (arg.startsWith('-')) throw new Error(`unknown option ${arg}`);
    else parsed.paths.push(arg);
  }
  return parsed;
}

const USAGE = 'Usage: node web/scripts/format-proof.cjs --base <git revision> [path ...]';

const CONSOLE = { out: console.log, err: console.error };

// Runs the command line. Returns the exit code: 0 same, 1 differs, 2 usage or git error.
function main(argv = process.argv.slice(2), io = CONSOLE, cwd = process.cwd()) {
  let args;
  try {
    args = parseArguments(argv);
  } catch (error) {
    io.err(`format-proof: ${error.message}\n${USAGE}`);
    return 2;
  }
  if (args.help) {
    io.out(USAGE);
    return 0;
  }
  if (!args.base) {
    io.err(`format-proof: --base is required\n${USAGE}`);
    return 2;
  }
  let results;
  try {
    results = proveFiles({ base: args.base, paths: args.paths, cwd });
  } catch (error) {
    const detail = String(error.stderr || error.message).trim();
    io.err(`format-proof: cannot read ${args.base}: ${detail}`);
    return 2;
  }
  const failures = results.filter(result => !result.same);
  for (const result of failures) io.out(`FAIL ${result.file}: ${result.reason}`);
  const summary = `${results.length} file(s) compared with ${args.base}, ${failures.length} differ`;
  io.out(`format-proof: ${summary}`);
  return failures.length ? 1 : 0;
}

module.exports = {
  parseOptionsFor,
  parseSource,
  compareSources,
  changedFiles,
  scopeProblem,
  proveFiles,
  main,
};

if (require.main === module) process.exitCode = main();
