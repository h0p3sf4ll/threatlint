'use strict';

/**
 * Feature: the Workbench Bash tool's path checks and the name.exe an MSYS2 program opens for name.
 *
 * Git for Windows' cat, head, tail, wc, cut, grep, sort, uniq, stat, file and its find open the
 * file name.exe when the last name of a word does not exist: in any case, with the name kept as
 * the program writes it (Fx.txt opens Fx.txt.exe, Fd. opens Fd..exe, Ue:x the mapped name with
 * .exe), after following a link whose target ends in such a name too, but never for a name that
 * ends in .exe or .lnk, never for a folder and never for a name before the last. Measured with Git
 * for Windows 2.50.1. A repository can hold Fe.exe as a link out of the folder, so the checks
 * judge the last name of a walk also with .exe (web/lib/tools.cjs shareWalk). The rows plant the
 * names and links in a scratch folder in the test's own temporary folder and start no program; the
 * links are symbolic links with the target kept as written, so their rows skip where none can be
 * made.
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

const ONLY_WINDOWS = 'only Windows has programs that open name.exe for a missing name';
const NO_LINKS = 'symbolic links cannot be made here without the privilege to make them';
const COLON = String.fromCharCode(0xf03a);

/**
 * The scratch folder with, in repo: the files plain.exe and a.txt.exe, the folder D.exe with
 * f.txt, the junction E.exe to out, the file link In.exe to src\a.txt (it stays in repo), and the
 * links out of repo: Fe.exe, Fx.txt.exe, Fd..exe, 'Fs .exe' and the mapped name of Ue:x with .exe
 * (file links to the marker.txt above repo), src/Ge.exe (the same from src), X.exe.exe and
 * q.lnk.exe (the same, under names no program opens for X.exe and q.lnk), K8.exe (the same) and
 * K8l.exe (a link to K8); the links whose target ends in a name that is only there with .exe: K1
 * (Fe), K4 (src\Ge), K5 (.\Fe), K6 (K1), K9 (src\..\Fe) and Kin (In); and om.exe, a file beside
 * repo. `links` says whether the symbolic links were made.
 */
function exeFixture(t) {
  const made = scratch(t, 'exe-names');
  const { repo, top, out } = made;
  const at = (...names) => path.join(repo, ...names);
  fs.writeFileSync(at('plain.exe'), 'plain\n');
  fs.writeFileSync(at('a.txt.exe'), 'a\n');
  fs.mkdirSync(at('D.exe'));
  fs.writeFileSync(at('D.exe', 'f.txt'), 'f\n');
  fs.writeFileSync(path.join(top, 'om.exe'), 'om\n');
  plant(out, at('E.exe'));
  const up = '..\\marker.txt';
  made.links = [
    ['src\\a.txt', 'In.exe'],
    [up, 'Fe.exe'],
    [up, 'Fx.txt.exe'],
    [up, 'Fd..exe'],
    [up, 'Fs .exe'],
    [up, `Ue${COLON}x.exe`],
    ['..\\..\\marker.txt', path.join('src', 'Ge.exe')],
    [up, 'X.exe.exe'],
    [up, 'q.lnk.exe'],
    [up, 'K8.exe'],
    ['K8', 'K8l.exe'],
    ['Fe', 'K1'],
    ['src\\Ge', 'K4'],
    ['.\\Fe', 'K5'],
    ['K1', 'K6'],
    ['src\\..\\Fe', 'K9'],
    ['In', 'Kin'],
  ].every(([target, link]) => plant(target, at(link), 'file'));
  return made;
}

describe('Feature: words the .exe reading leaves alone', () => {
  it(
    'Scenario: Given a folder with the files plain.exe and a.txt.exe, the folder D.exe and the ' +
      'junction E.exe out of the folder, when Bash runs cat missing.txt, grep word src, cat ' +
      'plain, cat a.txt, ls D, cat D/f.txt and cat E/marker.txt, then each runs: a name that is ' +
      'not there stops the program, a file in the folder is the folder\u2019s own, and only the ' +
      'last name of a word is opened with .exe',
    async t => {
      const { repo } = exeFixture(t);
      for (const command of [
        'cat missing.txt',
        'grep word src',
        'cat plain',
        'cat a.txt',
        'ls D',
        'cat D/f.txt',
        'cat E/marker.txt',
      ])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given the links X.exe.exe and q.lnk.exe out of the folder, the link In.exe to a ' +
      'file in the folder and Kin, a link to In, when Bash runs cat X.exe, cat q.lnk, cat In and ' +
      'cat Kin on Windows, then each runs: a name that ends in .exe or .lnk is opened as it is, and a ' +
      'name.exe that stays in the folder is the folder\u2019s own; and cat Fe.exe, the link out ' +
      'of the folder under its own name, gets the refusal of a link that escapes as before',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = exeFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const command of ['cat X.exe', 'cat q.lnk', 'cat In', 'cat Kin'])
        assert.equal(await verdict(made.repo, command), 'runs', command);
      assert.equal(await verdict(made.repo, 'cat Fe.exe'), 'escapes');
    },
  );

  it(
    'Scenario: Given the links Fe.exe and src/Ge.exe out of the folder and K1, a link to Fe, ' +
      'when the Read and Grep tools are given Fe, src/Ge and K1 on Windows, then each refuses with its own ' +
      'sentence as before: they open what realpath resolved with Node\u2019s own calls, which ' +
      'add no .exe, and start no MSYS2 program on the word',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = exeFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const word of ['Fe', 'src/Ge', 'K1']) {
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
