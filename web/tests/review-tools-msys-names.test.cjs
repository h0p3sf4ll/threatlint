'use strict';

/**
 * Feature: the Workbench Bash tool's path checks and a name that an MSYS2 program opens as another.
 *
 * Git for Windows' cat, head, tail, wc, cut, grep, ls, sort, uniq, stat, file and its find open a
 * name through the NT interface: each of " * : < > ? | and U+0001 to U+001F in a name is written
 * as the character U+F000 plus its code (cat CC:x/up/marker.txt opens the folder named CC, U+F03A,
 * x, an ordinary NTFS name a repository can hold), and a trailing dot or space is kept (td. and td
 * are two folders), where Win32 reads a stream of CC and trims the name. The checks judge a word in
 * both readings (web/lib/windows-paths.cjs windowsReadings). The rows plant the names and links in
 * a scratch folder in the test's own temporary folder and start no program. The mapped names are
 * made with the mapped character itself, which every file call takes as an ordinary one; the names
 * with a trailing dot or space are made with Node's own file calls, which keep a name as written
 * (the row that makes them checks that the folder lists them so, and skips where it does not).
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  WINDOWS,
  loadToolsWithFakeExecFile,
  plant,
  scratch,
  verdict,
} = require('./helpers/review-tool-words.cjs');

const ONLY_WINDOWS = 'only Windows has programs that open a name the MSYS2 way';

/** A name as an MSYS2 program writes it: each character Win32 forbids as U+F000 plus its code. */
const mapped = name =>
  name.replace(/["*:<>?|\u0001-\u001f]/g, ch => String.fromCharCode(0xf000 + ch.charCodeAt(0)));

/**
 * The scratch folder with, in repo: a junction `up` to the folder above repo in each of the folders
 * FOLDERS names as an MSYS2 program writes them, and in the plain folder named by what Win32 reads
 * of each (the name cut at its colon), a file marker.txt, so that reading names a harmless twin; a
 * junction src/in:ner to out; and, where a symbolic link can be made, the file link UU:x to the
 * marker.txt above repo and the relative folder link CR:x/up to the folder above repo. `links` says
 * whether those two were made.
 */
const FOLDERS = ['CC:x', 'DQ"x', 'A\u0001x', 'T\tx', 'q?', 'st*', 'lt<', 'pi|'];
function mappedFixture(t) {
  const made = scratch(t, 'msys-names');
  for (const name of FOLDERS) plant(made.top, path.join(made.repo, mapped(name), 'up'));
  fs.mkdirSync(path.join(made.repo, 'CC'));
  fs.writeFileSync(path.join(made.repo, 'CC', 'marker.txt'), 'twin\n');
  plant(made.out, path.join(made.repo, 'src', mapped('in:ner')));
  made.links =
    plant('..\\marker.txt', path.join(made.repo, mapped('UU:x')), 'file') &&
    plant('..\\..', path.join(made.repo, mapped('CR:x'), 'up'), 'dir');
  return made;
}

/** A word in single quotes for the Bash tool's command, which then reads every character as written. */
const quoted = word => `'${word}'`;

/**
 * Adds to a scratch folder's repo the names with a trailing dot or space, made with Node's own file
 * calls: td. with a junction L to out, beside a plain td with L a folder; the junction Ld. to out
 * beside a plain folder Ld; and, where made.links, the file link 'Gs ' to the marker.txt above repo
 * beside a plain file Gs. Answers whether the folder lists the names as written.
 */
function keptFixture(made) {
  const { repo, top, out } = made;
  plant(out, path.join(repo, 'td.', 'L'));
  plant(out, path.join(repo, 'Ld.'));
  for (const folder of [path.join(repo, 'td', 'L'), path.join(repo, 'Ld')]) {
    fs.mkdirSync(folder, { recursive: true });
    fs.writeFileSync(path.join(folder, 'marker.txt'), 'twin\n');
  }
  if (made.links) {
    plant(path.join(top, 'marker.txt'), path.join(repo, 'Gs '), 'file');
    fs.writeFileSync(path.join(repo, 'Gs'), 'twin\n');
  }
  const listed = fs.readdirSync(repo);
  return ['td.', 'td', 'Ld.', 'Ld'].every(name => listed.includes(name));
}

describe('Feature: words the MSYS2 reading leaves alone', () => {
  it(
    "Scenario: Given the search words grep -n 'x*' src/a.txt, grep 'foo/.*bar' src, git show " +
      "HEAD:src/a.js and git log -- ':(top)src/a.js', and words whose mapped or untrimmed name " +
      "does not exist (cat nope:x/f.txt, cat 'nope?/x', cat nope./f.txt, cat 'nope /f.txt'), when " +
      'Bash runs each, then each runs: a name that is not there stops an MSYS2 program too',
    async t => {
      const { repo } = scratch(t, 'msys-names');
      for (const command of [
        "grep -n 'x*' src/a.txt",
        "grep 'foo/.*bar' src",
        'git show HEAD:src/a.js',
        "git log -- ':(top)src/a.js'",
        'cat nope:x/f.txt',
        "cat 'nope?/x'",
        'cat nope./f.txt',
        "cat 'nope /f.txt'",
      ])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    "Scenario: Given grep 'a:hover' src/a.txt and grep con.execute src, when Bash runs each, " +
      'then on Windows each gets the outside refusal as before (a drive-relative word and a ' +
      'device name, refused on their text), and elsewhere each runs',
    async t => {
      const { repo } = scratch(t, 'msys-names');
      for (const command of ["grep 'a:hover' src/a.txt", 'grep con.execute src'])
        assert.equal(await verdict(repo, command), WINDOWS ? 'outside' : 'runs', command);
    },
  );

  it(
    'Scenario: Given a folder and a file whose names hold a mapped character (mm:z/f.txt, ' +
      'src/a:z), and a folder and a file named with a trailing dot or space beside plain twins ' +
      "(td./f.txt and td/f.txt, 'Fs ' and Fs), with no link among them, when Bash runs cat with " +
      'each on Windows, then each runs: the name the program opens is in the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'msys-names');
      for (const name of [mapped('mm:z'), 'td.', 'td']) {
        fs.mkdirSync(path.join(repo, name));
        fs.writeFileSync(path.join(repo, name, 'f.txt'), 'f\n');
      }
      for (const name of [path.join('src', mapped('a:z')), 'Fs ', 'Fs'])
        fs.writeFileSync(path.join(repo, name), 'f\n');
      if (!fs.readdirSync(repo).includes('td.')) return t.skip('this folder keeps no trailing dot');
      for (const word of ['mm:z/f.txt', 'src/a:z', 'td./f.txt', 'td/f.txt', 'Fs ', 'Fs'])
        assert.equal(await verdict(repo, `cat ${quoted(word)}`), 'runs', word);
    },
  );

  it(
    'Scenario: Given the links of the mapped names and of the names with a trailing dot or ' +
      'space, when the Read and Grep tools are given the same words on Windows, then each ' +
      'refuses with its own sentence as before: they open what realpath resolved, with Win32 ' +
      'calls, and never start an MSYS2 program on the word',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = mappedFixture(t);
      const kept = keptFixture(made);
      if (!kept) return t.skip('this folder keeps no trailing dot');
      const words = ['CC:x/up/marker.txt', 'src/in:ner/marker.txt', 'td./L/marker.txt', 'Ld.'];
      if (made.links) words.push('UU:x', 'Gs ');
      for (const word of words) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(
          await tools.executeTool('Read', { file_path: word }, made.repo),
          'Error: file not found or access outside the repository denied',
          word,
        );
        assert.equal(
          await tools.executeTool('Grep', { pattern: 'm', path: word }, made.repo),
          'Error: search path is outside the repository',
          word,
        );
        assert.equal(calls.length, 0, word);
      }
    },
  );
});
