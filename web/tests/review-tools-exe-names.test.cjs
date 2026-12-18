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
 *
 * The same programs open name.lnk when it is a symbolic link made as a file link: for a missing
 * last name after name.exe (also for one that ends in .exe or .lnk: Z.exe opens Z.exe.lnk), and
 * for a missing name in any other place of the word when the link leads to a folder (Xfl/marker.txt
 * opens the folder Xfl.lnk leads to). A plain file or a folder named name.lnk, a junction and a
 * link made as a folder link are not opened. So the checks judge every missing name of a walk also
 * with .lnk (triedNames), and a word that leaves the folder on its own text is asked for its first
 * outside name with both.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  KINDS,
  WINDOWS,
  judged,
  loadToolsWithFakeExecFile,
  plant,
  recorded,
  scratch,
  verdict,
  within,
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

/**
 * The scratch folder with, in repo: the plain file notes.lnk and the folder Dd.lnk, and, where
 * symbolic links can be made (`links`), the file links that stay in repo: Ll.lnk (to src\a.txt),
 * Sin.lnk (to the folder src) and Tin (to Ll); and the file links out of repo: Fl.lnk, Z.exe.lnk,
 * W.lnk.lnk, Fz.exe.lnk, Fv..lnk, 'Fw .lnk' and the mapped name of Um:x with .lnk (to the
 * marker.txt above repo), src/Gl.lnk (the same from src), Xfl.lnk and Xm..lnk (to the folder out),
 * Tl (to Fl), Tzl (to Z.exe), Tv (to Fv.) and Txf (to Xfl\marker.txt); and beside repo Fol.lnk (to
 * marker.txt) and Xo.lnk (to out).
 */
function lnkFixture(t) {
  const made = scratch(t, 'lnk-names');
  const { repo, top } = made;
  const at = (...names) => path.join(repo, ...names);
  fs.writeFileSync(at('notes.lnk'), 'notes\n');
  fs.mkdirSync(at('Dd.lnk'));
  const up = '..\\marker.txt';
  made.links = [
    ['src\\a.txt', at('Ll.lnk')],
    ['src', at('Sin.lnk')],
    ['Ll', at('Tin')],
    [up, at('Fl.lnk')],
    [up, at('Z.exe.lnk')],
    [up, at('W.lnk.lnk')],
    [up, at('Fz.exe.lnk')],
    [up, at('Fv..lnk')],
    [up, at('Fw .lnk')],
    [up, at(`Um${COLON}x.lnk`)],
    ['..\\..\\marker.txt', at('src', 'Gl.lnk')],
    ['..\\out', at('Xfl.lnk')],
    ['..\\out', at('Xm..lnk')],
    ['Fl', at('Tl')],
    ['Z.exe', at('Tzl')],
    ['Fv.', at('Tv')],
    ['Xfl\\marker.txt', at('Txf')],
    ['marker.txt', path.join(top, 'Fol.lnk')],
    ['out', path.join(top, 'Xo.lnk')],
  ].every(([target, link]) => plant(target, link, 'file'));
  return made;
}

describe('Feature: words the .lnk reading leaves alone', () => {
  it(
    'Scenario: Given a folder with the plain file notes.lnk and the folder Dd.lnk, when Bash ' +
      'runs cat notes, cat notes/x, cat Dd, ls Dd and cat Hn. (no name Hn is there under any ' +
      'spelling), then each runs: a program opens name.lnk for name only when it is a symbolic ' +
      'link',
    async t => {
      const { repo } = lnkFixture(t);
      for (const command of ['cat notes', 'cat notes/x', 'cat Dd', 'ls Dd', 'cat Hn.'])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given the links Ll.lnk to a file in the folder, Sin.lnk to the folder src, Tin ' +
      'to Ll, and Fz.exe.lnk and Fl.lnk out of the folder, when Bash runs cat Ll, cat Tin, cat ' +
      'Sin/a.txt, ls Sin and cat Fz on Windows, then each runs: a name.lnk that stays in the ' +
      'folder is the folder\u2019s own, and no program opens Fz.exe.lnk for Fz; and cat Fl.lnk, ' +
      'the link out of the folder under its own name, gets the refusal of a link that escapes ' +
      'as before',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const command of ['cat Ll', 'cat Tin', 'cat Sin/a.txt', 'ls Sin', 'cat Fz'])
        assert.equal(await verdict(made.repo, command), 'runs', command);
      assert.equal(await verdict(made.repo, 'cat Fl.lnk'), 'escapes');
    },
  );

  it(
    'Scenario: Given the links Fl.lnk and src/Gl.lnk out of the folder and Tl, a link to Fl, ' +
      'when the Read and Grep tools are given Fl, src/Gl, Tl and Xfl/marker.txt on Windows, ' +
      'then each refuses with its own sentence as before: Node\u2019s own calls add no .lnk',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const word of ['Fl', 'src/Gl', 'Tl', 'Xfl/marker.txt']) {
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

/** The commands of each program that opens `word`, as a word, an attached value or a git part. */
const programsWith = word => [
  `cat ${word}`,
  `head -n 1 ${word}`,
  `tail -n 1 ${word}`,
  `wc -c ${word}`,
  `cut -c 1-7 ${word}`,
  `grep -n m ${word}`,
  `grep -n --file=${word} src/a.txt`,
  `grep -nf${word} src/a.txt`,
  `sort ${word}`,
  `uniq ${word}`,
  `stat ${word}`,
  `file ${word}`,
  `find ${word} -type f`,
  `git log -- ${word}`,
  `git show HEAD:${word}`,
  `git blame --contents ${word} -- src/a.txt`,
];

describe('Feature: on Windows the last name of a word is judged also with .exe', () => {
  it(
    'Scenario: Given Fe.exe, a file link out of the folder, and no name Fe, when Bash runs each ' +
      'program that opens a word with Fe (as a word, as the value of grep --file= and -f, after ' +
      "git log --, as the part after a colon of git show and as git blame's --contents file), " +
      'then each gets the refusal of a link that escapes',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = exeFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const command of programsWith('Fe'))
        assert.equal(await verdict(made.repo, command), 'escapes', command);
    },
  );

  it(
    'Scenario: Given the links out of the folder Fe.exe, src/Ge.exe, Fx.txt.exe, Fd..exe, ' +
      "'Fs .exe' and the mapped name of Ue:x with .exe, when Bash runs cat with ./Fe, FE, " +
      "src/../Fe, the folder's full path and Fe, src/Ge, 'src\\Ge', Fx.txt, Fd., 'Fs ' and Ue:x, " +
      'then each gets the refusal of a link that escapes: the program adds .exe to the last ' +
      'name as it writes it, in any case, whatever the name ends in but .exe and .lnk',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = exeFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      const words = ['./Fe', 'FE', 'src/../Fe', `${made.repo}\\Fe`, 'src/Ge', 'src\\Ge'];
      for (const word of [...words, 'Fx.txt', 'Fd.', 'Fs ', 'Ue:x'])
        assert.equal(await verdict(made.repo, `cat '${word}'`), 'escapes', word);
    },
  );

  it(
    'Scenario: Given links whose target ends in a name that is only there with .exe, a link out ' +
      'of the folder (K1 to Fe, K4 to src\\Ge, K5 to .\\Fe, K6 to K1, K9 to src\\..\\Fe, and ' +
      'K8l.exe to K8 where K8.exe leads out), when Bash runs cat with K1, K4, K5, K6, K9 and ' +
      'K8l, then each gets the refusal of a link that escapes: the program adds .exe to the ' +
      "last name of a link's target too",
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = exeFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const word of ['K1', 'K4', 'K5', 'K6', 'K9', 'K8l'])
        assert.equal(await verdict(made.repo, `cat ${word}`), 'escapes', word);
    },
  );

  it(
    'Scenario: Given the junction E.exe and the file link Fe.exe out of the folder, when Bash ' +
      'runs ls E, cat Fe/ and cat Fe/., then each gets the refusal of a link that escapes, ' +
      'though the program opens none of them: the walk cannot tell a link to a folder from a ' +
      'link to a file without following it, and the path Win32 makes of Fe/ and Fe/. is Fe; and ' +
      "cat Fe/x runs, since only a word's last name is opened with .exe",
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = exeFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const command of ['ls E', 'cat Fe/', 'cat Fe/.'])
        assert.equal(await verdict(made.repo, command), 'escapes', command);
      assert.equal(await verdict(made.repo, 'cat Fe/x'), 'runs');
    },
  );

  it(
    'Scenario: Given cat with a word whose last name is missing (missing.txt, src/none, and ' +
      'Fe, where Fe.exe leads out of the folder), when Bash checks each with every file-system ' +
      'call recorded, then name.exe is looked up with lstat, which follows no link, every call ' +
      'is on a path in the folder or on the folder\u2019s own path, and nothing follows Fe.exe',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = exeFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const word of ['missing.txt', 'src/none', 'Fe']) {
        const { tools } = loadToolsWithFakeExecFile();
        const { calls } = await recorded(() =>
          tools.executeTool('Bash', { command: `cat ${word}` }, made.repo),
        );
        const twin = path.join(made.repo, `${word}.exe`).toLowerCase();
        const onTwin = calls.filter(call => call.file.toLowerCase() === twin);
        assert.ok(onTwin.length >= 1, `${word}: name.exe is not looked up`);
        if (word === 'Fe')
          assert.deepEqual([...new Set(onTwin.map(call => call.name))].sort(), [
            'lstatSync',
            'readlinkSync',
          ]);
        assert.deepEqual(
          calls.filter(call => !within(made.repo, call.file) && !within(call.file, made.repo)),
          [],
          word,
        );
      }
    },
  );

  it(
    'Scenario: Given FX.exe, a link out of the folder to a name X that is missing, a file, a ' +
      'folder or a link, when Bash checks cat FX, then the verdict is the refusal of a link ' +
      'that escapes and the count is the same whatever X is',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = exeFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      const seen = KINDS.map(kind => {
        plant(`..\\out\\${kind}`, path.join(made.repo, `F${kind}.exe`), 'file');
        const { verdict: refusal, used } = judged(made.repo, [`F${kind}`]);
        return { refusal, used };
      });
      assert.deepEqual([...new Set(seen.map(row => row.refusal))], ['escapes']);
      assert.equal(new Set(seen.map(row => row.used.toFixed(6))).size, 1, JSON.stringify(seen));
    },
  );
});

describe('Feature: on Windows the last name of a word is judged also with .lnk', () => {
  it(
    'Scenario: Given Fl.lnk, a symbolic link out of the folder, and no name Fl, when Bash runs ' +
      'each program that opens a word with Fl (as a word, as the value of grep --file= and -f, ' +
      "after git log --, as the part after a colon of git show and as git blame's --contents " +
      'file), then each gets the refusal of a link that escapes: an MSYS2 program opens ' +
      'name.lnk for a missing name when it is a symbolic link',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const command of programsWith('Fl'))
        assert.equal(await verdict(made.repo, command), 'escapes', command);
    },
  );

  it(
    'Scenario: Given the links out of the folder Fl.lnk, src/Gl.lnk, Z.exe.lnk, W.lnk.lnk, ' +
      "Fv..lnk, 'Fw .lnk', the mapped name of Um:x with .lnk and Xfl.lnk (to a folder), and the " +
      'links Tl to Fl, Tzl to Z.exe and Tv to Fv., when Bash runs cat with ./Fl, FL, fl, ' +
      "src/../Fl, the folder's full path and Fl, src/Gl, 'src\\Gl', Z.exe, W.lnk, Fv., 'Fw ', " +
      'Um:x, Tl, Tzl and Tv, and ls with Xfl and XFL, then each gets the refusal of a link that ' +
      'escapes: the program adds .lnk to the last name as it writes it, in any case, a dot or ' +
      "a space at its end kept, also to a name that ends in .exe or .lnk and to a link's target",
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      const words = ['./Fl', 'FL', 'fl', 'src/../Fl', `${made.repo}\\Fl`, 'src/Gl', 'src\\Gl'];
      for (const word of [...words, 'Z.exe', 'W.lnk', 'Fv.', 'Fw ', 'Um:x', 'Tl', 'Tzl', 'Tv'])
        assert.equal(await verdict(made.repo, `cat '${word}'`), 'escapes', word);
      for (const word of ['Xfl', 'XFL'])
        assert.equal(await verdict(made.repo, `ls ${word}`), 'escapes', word);
    },
  );

  it(
    'Scenario: Given cat with a word whose last name is missing (missing.txt, src/none, and ' +
      'Fl, where Fl.lnk leads out of the folder), when Bash checks each with every file-system ' +
      'call recorded, then name.lnk is looked up with lstat, which follows no link, every call ' +
      'is on a path in the folder or on the folder\u2019s own path, and nothing follows Fl.lnk',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const word of ['missing.txt', 'src/none', 'Fl']) {
        const { tools } = loadToolsWithFakeExecFile();
        const { calls } = await recorded(() =>
          tools.executeTool('Bash', { command: `cat ${word}` }, made.repo),
        );
        const twin = path.join(made.repo, `${word}.lnk`).toLowerCase();
        const onTwin = calls.filter(call => call.file.toLowerCase() === twin);
        assert.ok(onTwin.length >= 1, `${word}: name.lnk is not looked up`);
        if (word === 'Fl')
          assert.deepEqual([...new Set(onTwin.map(call => call.name))].sort(), [
            'lstatSync',
            'readlinkSync',
          ]);
        assert.deepEqual(
          calls.filter(call => !within(made.repo, call.file) && !within(call.file, made.repo)),
          [],
          word,
        );
      }
    },
  );

  it(
    'Scenario: Given FX.lnk, a link out of the folder to a name X that is missing, a file, a ' +
      'folder or a link, when Bash checks cat FX, then the verdict is the refusal of a link ' +
      'that escapes and the count is the same whatever X is',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      const seen = KINDS.map(kind => {
        plant(`..\\out\\${kind}`, path.join(made.repo, `F${kind}.lnk`), 'file');
        const { verdict: refusal, used } = judged(made.repo, [`F${kind}`]);
        return { refusal, used };
      });
      assert.deepEqual([...new Set(seen.map(row => row.refusal))], ['escapes']);
      assert.equal(new Set(seen.map(row => row.used.toFixed(6))).size, 1, JSON.stringify(seen));
    },
  );
});

describe('Feature: on Windows a name before the last is judged also with .lnk', () => {
  it(
    'Scenario: Given Xfl.lnk and Xm..lnk, symbolic links made as file links that lead to a ' +
      'folder outside the folder, and Txf, a link to Xfl\\marker.txt, when Bash runs cat with ' +
      "Xfl/marker.txt, 'Xfl\\marker.txt', src/../Xfl/marker.txt, ./Xfl/../out/marker.txt, " +
      'Xm./marker.txt and Txf, ls Xfl/.. and grep -rn m Xfl/marker.txt, then each gets the ' +
      'refusal of a link that escapes: an MSYS2 program follows name.lnk for a missing name in ' +
      'every place of a path, not only the last',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const command of [
        'cat Xfl/marker.txt',
        "cat 'Xfl\\marker.txt'",
        'cat src/../Xfl/marker.txt',
        'cat ./Xfl/../out/marker.txt',
        'cat Xm./marker.txt',
        'cat Txf',
        'ls Xfl/..',
        'grep -rn m Xfl/marker.txt',
      ])
        assert.equal(await verdict(made.repo, command), 'escapes', command);
    },
  );

  it(
    'Scenario: Given Up.lnk in src, a link made as a file link to the folder itself (..), when ' +
      'Bash runs cat src/Up/src/a.txt and cat src/Up/../marker.txt on Windows, then the first ' +
      'runs and the second gets the refusal of a link that escapes: the walk follows the link ' +
      "as the program does, so the '..' after it applies where the link leads, above the folder",
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!plant('..', path.join(made.repo, 'src', 'Up.lnk'), 'file')) return t.skip(NO_LINKS);
      assert.equal(await verdict(made.repo, 'cat src/Up/src/a.txt'), 'runs');
      assert.equal(await verdict(made.repo, 'cat src/Up/../marker.txt'), 'escapes');
    },
  );
});

describe('Feature: on Windows a word that leaves the folder to a name that is only there with .exe', () => {
  it(
    'Scenario: Given om.exe, a file beside the repository, and no name om there, when Bash runs ' +
      "cat 'src\\..\\..\\om', cat 'src\\..\\..\\OM', head -n 1 'src\\..\\..\\om' and grep -n " +
      "--file='src\\..\\..\\om' src/a.txt, then each gets the outside refusal: the first name " +
      'outside the folder is the last name of the word, which the program opens with .exe; and ' +
      "cat 'src\\..\\..\\nope' and cat 'src\\..\\..\\om\\x' run, since neither name is there",
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = exeFixture(t);
      for (const command of [
        "cat 'src\\..\\..\\om'",
        "cat 'src\\..\\..\\OM'",
        "head -n 1 'src\\..\\..\\om'",
        "grep -n --file='src\\..\\..\\om' src/a.txt",
      ])
        assert.equal(await verdict(repo, command), 'outside', command);
      for (const command of ["cat 'src\\..\\..\\nope'", "cat 'src\\..\\..\\om\\x'"])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );

  it(
    "Scenario: Given the words 'src\\..\\..\\om' (om.exe is there), 'src\\..\\..\\no' (nothing " +
      "is) and 'src\\..\\..\\o1' (a file o1 is), when Bash checks cat with each with every " +
      'file-system call recorded, then the count is the same for all three, and the only calls ' +
      'outside the folder and off its own path are one lstat of the name and at most one lstat ' +
      'each of the name with .exe and with .lnk',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, top } = exeFixture(t);
      fs.writeFileSync(path.join(top, 'o1'), 'o\n');
      const counts = [];
      for (const name of ['om', 'no', 'o1']) {
        const word = `src\\..\\..\\${name}`;
        counts.push(judged(repo, [word]).used);
        const { tools } = loadToolsWithFakeExecFile();
        const { calls } = await recorded(() =>
          tools.executeTool('Bash', { command: `cat '${word}'` }, repo),
        );
        const outside = calls
          .filter(call => !within(repo, call.file) && !within(call.file, repo))
          .map(call => `${call.name} ${path.relative(top, call.file)}`);
        const expected = [`lstatSync ${name}`];
        if (name !== 'o1') expected.push(`lstatSync ${name}.exe`);
        if (name === 'no') expected.push(`lstatSync ${name}.lnk`);
        assert.deepEqual(outside, expected, word);
      }
      assert.equal(new Set(counts.map(count => count.toFixed(6))).size, 1, String(counts));
    },
  );
});

describe('Feature: on Windows a word that leaves the folder to a name that is only there with .lnk', () => {
  it(
    'Scenario: Given beside the repository Fol.lnk, a link to a file, and Xo.lnk, a link made ' +
      'as a file link to a folder, and no name Fol or Xo there, when Bash runs head -n 1 ' +
      "'src\\..\\..\\Fol', cat 'src\\..\\..\\FOL', grep -n --file='src\\..\\..\\Fol' " +
      "src/a.txt, ls 'src\\..\\..\\Xo' and cat 'src\\..\\..\\Xo\\marker.txt', then each " +
      'gets the outside refusal: the program opens the first name outside the folder with ' +
      ".lnk, wherever it stands in the word; and cat 'src\\..\\..\\nope\\x' runs, since " +
      'no such name is there',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      for (const command of [
        "head -n 1 'src\\..\\..\\Fol'",
        "cat 'src\\..\\..\\FOL'",
        "grep -n --file='src\\..\\..\\Fol' src/a.txt",
        "ls 'src\\..\\..\\Xo'",
        "cat 'src\\..\\..\\Xo\\marker.txt'",
      ])
        assert.equal(await verdict(made.repo, command), 'outside', command);
      assert.equal(await verdict(made.repo, "cat 'src\\..\\..\\nope\\x'"), 'runs');
    },
  );

  it(
    "Scenario: Given the words 'src\\..\\..\\X\\zz' for X one of Xo (Xo.lnk is there), no " +
      '(nothing is) and od (a folder), when Bash checks cat with each with every file-system ' +
      'call recorded, then the count is the same for all three, and the only calls outside the ' +
      'folder and off its own path are one lstat of the name and, where it is missing, one of ' +
      'the name with .lnk: a name before the last is never asked with .exe',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = lnkFixture(t);
      if (!made.links) return t.skip(NO_LINKS);
      const { repo, top } = made;
      fs.mkdirSync(path.join(top, 'od'));
      const counts = [];
      for (const name of ['Xo', 'no', 'od']) {
        const word = `src\\..\\..\\${name}\\zz`;
        counts.push(judged(repo, [word]).used);
        const { tools } = loadToolsWithFakeExecFile();
        const { calls } = await recorded(() =>
          tools.executeTool('Bash', { command: `cat '${word}'` }, repo),
        );
        const outside = calls
          .filter(call => !within(repo, call.file) && !within(call.file, repo))
          .map(call => `${call.name} ${path.relative(top, call.file)}`);
        const expected = [`lstatSync ${name}`];
        if (name !== 'od') expected.push(`lstatSync ${name}.lnk`);
        assert.deepEqual(outside, expected, word);
      }
      assert.equal(new Set(counts.map(count => count.toFixed(6))).size, 1, String(counts));
    },
  );
});
