'use strict';

/**
 * Feature: the Workbench Bash tool's path checks and a link whose own target is read two ways.
 *
 * The system applies the '..' names of a link's target on the target's text. Git for Windows'
 * MSYS2 programs (cat, head, grep, ls and the rest) read the target name by name, each link in it
 * followed before the '..' after it applies, and write the characters they map in a name as they do
 * in a word. So S -> a\b\c\shallow\..\marker.txt, with shallow a link to the folder itself, is a
 * file in the folder to the system and the file above the folder to cat, and a target written
 * CC:x\up leads through the folder a repository can hold under that mapped name. The share walk
 * (web/lib/tools.cjs shareWalk) walks such a target in both readings. The rows plant the links in a
 * scratch folder in the test's own temporary folder and start no program; the links are symbolic
 * links with the target kept as written, so the rows skip where none can be made.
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

const ONLY_WINDOWS =
  'only Windows has programs that read a link target another way than the system';
const NO_LINKS = 'symbolic links cannot be made here without the privilege to make them';
const COLON = String.fromCharCode(0xf03a);

/**
 * The scratch folder with, in repo: a/b/c/shallow, a junction to repo, and a/b/c/shrel, the
 * relative folder link ..\..\.. to it; the file links S and Sf (a\b\c\shallow\..\marker.txt, with
 * backslashes and with slashes), S2 (to S) and Sr (the same through shrel) and the folder link Sd
 * (a\b\c\shallow\..), which the system reads as a\b\c and an MSYS2 program as the folder above
 * repo; the links that stay in repo in both readings: sub/rel (..\src), in (a junction to src), Sin
 * (in\..\marker.txt) and back (..\repo\src, out of repo on its text and back in); and the links
 * whose target holds a mapped name: T1 (CC:x\up\marker.txt) and T7 (CC:x\up), where the folder
 * named as an MSYS2 program writes CC:x holds a junction up to the folder above repo, and T2
 * (mm:z\f.txt), a file in repo under its mapped name. Null where a symbolic link cannot be made.
 */
function linkFixture(t) {
  const made = scratch(t, 'dotted-targets');
  const { repo, top } = made;
  const at = (...names) => path.join(repo, ...names);
  plant(repo, at('a', 'b', 'c', 'shallow'));
  plant(at('src'), at('in'));
  plant(top, at(`CC${COLON}x`, 'up'));
  fs.mkdirSync(at(`mm${COLON}z`));
  fs.writeFileSync(at(`mm${COLON}z`, 'f.txt'), 'f\n');
  const links = [
    ['..\\..\\..', at('a', 'b', 'c', 'shrel'), 'dir'],
    ['a\\b\\c\\shallow\\..\\marker.txt', at('S'), 'file'],
    ['a/b/c/shallow/../marker.txt', at('Sf'), 'file'],
    ['S', at('S2'), 'file'],
    ['a\\b\\c\\shrel\\..\\marker.txt', at('Sr'), 'file'],
    ['a\\b\\c\\shallow\\..', at('Sd'), 'dir'],
    ['..\\src', at('sub', 'rel'), 'dir'],
    ['in\\..\\marker.txt', at('Sin'), 'file'],
    ['..\\repo\\src', at('back'), 'dir'],
    ['CC:x\\up\\marker.txt', at('T1'), 'file'],
    ['CC:x\\up', at('T7'), 'dir'],
    ['mm:z\\f.txt', at('T2'), 'file'],
  ];
  return links.every(([target, link, type]) => plant(target, link, type)) ? made : null;
}

describe('Feature: link targets that stay in the folder in both readings', () => {
  it(
    "Scenario: Given links whose target holds a '..' and stays in the folder in both readings " +
      '(sub/rel -> ..\\src, Sin -> in\\..\\marker.txt with in a link to src, back -> ' +
      '..\\repo\\src), when Bash runs cat sub/rel/a.txt, ls sub/rel, cat Sin, cat ' +
      'in/../marker.txt and cat back/a.txt, then each runs',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = linkFixture(t);
      if (!made) return t.skip(NO_LINKS);
      for (const command of [
        'cat sub/rel/a.txt',
        'ls sub/rel',
        'cat Sin',
        'cat in/../marker.txt',
        'cat back/a.txt',
      ])
        assert.equal(await verdict(made.repo, command), 'runs', command);
    },
  );

  it(
    'Scenario: Given T2 -> mm:z\\f.txt, where the folder named as an MSYS2 program writes mm:z ' +
      'is in the folder, when Bash runs cat T2, then it runs',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = linkFixture(t);
      if (!made) return t.skip(NO_LINKS);
      assert.equal(await verdict(made.repo, 'cat T2'), 'runs');
    },
  );
});

describe("Feature: on Windows a link target that holds a '..' is walked name by name too", () => {
  it(
    'Scenario: Given S -> a\\b\\c\\shallow\\..\\marker.txt with shallow a junction to the ' +
      'folder itself, Sf (the same target with slashes), S2 (a link to S), Sr (the same through ' +
      'a relative folder link to the folder) and Sd -> a\\b\\c\\shallow\\.., when Bash runs cat ' +
      'S, cat Sf, cat S2, cat Sr, head -n 1 S, grep m S, grep --file=S, git log -- S, git show ' +
      'HEAD:S, ls Sd, cat Sd/marker.txt and the same with a backslash, then each gets the ' +
      'refusal of a link that escapes: an MSYS2 program opens the file above the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = linkFixture(t);
      if (!made) return t.skip(NO_LINKS);
      for (const command of [
        'cat S',
        'cat Sf',
        'cat S2',
        'cat Sr',
        'head -n 1 S',
        'grep m S',
        'grep -n --file=S src/a.txt',
        'git log -- S',
        'git show HEAD:S',
        'ls Sd',
        'cat Sd/marker.txt',
        "cat 'Sd\\marker.txt'",
      ])
        assert.equal(await verdict(made.repo, command), 'escapes', command);
    },
  );

  it(
    'Scenario: Given the word Sd/out/X/zz, which leaves the folder where Sd leads name by name, ' +
      'with X beyond it missing, a file, a folder or a link, when Bash checks cat with each, ' +
      'then every X gets the refusal of a link that escapes with the same count, and no call ' +
      'looks up a name outside the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = linkFixture(t);
      if (!made) return t.skip(NO_LINKS);
      const rows = [];
      for (const kind of KINDS) {
        const word = `Sd/out/${kind}/zz`;
        const { result, calls } = await recorded(() => judged(made.repo, [word]));
        rows.push(result);
        assert.equal(result.verdict, 'escapes', word);
        assert.deepEqual(
          calls.filter(call => within(made.top, call.file) && !within(made.repo, call.file)),
          [],
          word,
        );
      }
      assert.deepEqual(
        rows.map(row => row.used),
        rows.map(() => rows[0].used),
      );
    },
  );

  it(
    'Scenario: Given D1, a file link whose target is 300 steps of src\\..\\ and then ' +
      'src\\a.txt, and E1 to E5, a chain of five links of 500 such steps each, when Bash checks ' +
      'cat D1 and cat E1, then cat D1 runs with at least 600 counted (every step of the walk ' +
      "name by name counts one, a '..' included), and cat E1 passes the bound and gets the " +
      'outside refusal',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = linkFixture(t);
      if (!made) return t.skip(NO_LINKS);
      const steps = count => 'src\\..\\'.repeat(count);
      const at = name => path.join(made.repo, name);
      plant(`${steps(300)}src\\a.txt`, at('D1'), 'file');
      for (const index of [1, 2, 3, 4, 5])
        plant(
          `${steps(500)}${index < 5 ? `E${index + 1}` : 'src\\a.txt'}`,
          at(`E${index}`),
          'file',
        );
      const one = judged(made.repo, ['D1']);
      assert.equal(one.verdict, 'runs');
      assert.ok(one.used >= 600, `${one.used} counted`);
      assert.equal(judged(made.repo, ['E1']).verdict, 'outside');
    },
  );
});

describe('Feature: on Windows a link target is walked also as an MSYS2 program writes its names', () => {
  it(
    'Scenario: Given T1 -> CC:x\\up\\marker.txt and T7 -> CC:x\\up, where the folder named as ' +
      'an MSYS2 program writes CC:x holds a junction up out of the folder, when Bash runs cat ' +
      'T1, grep m T1, git log -- T1, ls T7 and cat T7/marker.txt, then each gets the refusal of ' +
      'a link that escapes: the system finds no such target, an MSYS2 program follows it',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const made = linkFixture(t);
      if (!made) return t.skip(NO_LINKS);
      for (const command of ['cat T1', 'grep m T1', 'git log -- T1', 'ls T7', 'cat T7/marker.txt'])
        assert.equal(await verdict(made.repo, command), 'escapes', command);
    },
  );
});

describe('Feature: Read and Grep refuse a link whose target the system cannot follow', () => {
  it(
    'Scenario: Given L, a junction out of the folder, Q, a folder link to ..\\out, and file ' +
      'links whose target passes them under a name the system trims or cannot find (G1 to ' +
      "Q.\\marker.txt, G4 to L\\marker.txt., G8 to 'L\\marker.txt ', G9 to " +
      'src\\..\\Q.\\marker.txt, G11 to L\\.\\marker.txt.), when the Read and Grep tools are ' +
      'given each on Windows, then each refuses with its own sentence and no program starts',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, out } = scratch(t, 'dotted-targets');
      plant(out, path.join(repo, 'L'));
      const links = [
        ['..\\out', 'Q', 'dir'],
        ['Q.\\marker.txt', 'G1', 'file'],
        ['L\\marker.txt.', 'G4', 'file'],
        ['L\\marker.txt ', 'G8', 'file'],
        ['src\\..\\Q.\\marker.txt', 'G9', 'file'],
        ['L\\.\\marker.txt.', 'G11', 'file'],
      ];
      if (!links.every(([target, link, type]) => plant(target, path.join(repo, link), type)))
        return t.skip(NO_LINKS);
      for (const word of ['G1', 'G4', 'G8', 'G9', 'G11']) {
        const { tools, calls } = loadToolsWithFakeExecFile();
        assert.equal(
          await tools.executeTool('Read', { file_path: word }, repo),
          'Error: file not found or access outside the repository denied',
          word,
        );
        assert.equal(
          await tools.executeTool('Grep', { pattern: 'm', path: word }, repo),
          'Error: search path is outside the repository',
          word,
        );
        assert.equal(calls.length, 0, word);
      }
    },
  );
});

describe('Feature: on Windows Read and Grep look up nothing beyond a link that leaves the folder', () => {
  it(
    'Scenario: Given in the folder L, a junction to a folder outside it, Lf and Lm, file links ' +
      'to a file and to a missing name there, and Lb, a junction to a junction outside the ' +
      'folder that leads back into it, when the Read and Grep tools are given L/marker.txt, Lf, ' +
      'Lm and Lb/a.txt on Windows, then each refuses with its own sentence, the same whatever ' +
      'lies outside, and no call is made on a name outside the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, out } = scratch(t, 'dotted-targets');
      plant(out, path.join(repo, 'L'));
      plant(path.join(repo, 'src'), path.join(out, 'back'));
      plant(path.join(out, 'back'), path.join(repo, 'Lb'));
      const files =
        plant('..\\out\\fil', path.join(repo, 'Lf'), 'file') &&
        plant('..\\out\\mis', path.join(repo, 'Lm'), 'file');
      for (const word of ['L/marker.txt', 'Lb/a.txt', ...(files ? ['Lf', 'Lm'] : [])]) {
        const rows = [
          [
            'Read',
            { file_path: word },
            'Error: file not found or access outside the repository denied',
          ],
          ['Grep', { pattern: 'a', path: word }, 'Error: search path is outside the repository'],
        ];
        for (const [tool, input, sentence] of rows) {
          const { tools } = loadToolsWithFakeExecFile();
          const { result, calls } = await recorded(() => tools.executeTool(tool, input, repo));
          assert.equal(result, sentence, `${tool} ${word}`);
          assert.deepEqual(
            calls
              .filter(call => !within(repo, call.file) && !within(call.file, repo))
              .map(call => `${call.name} ${path.relative(repo, call.file)}`),
            [],
            `${tool} ${word}`,
          );
        }
      }
    },
  );

  it(
    'Scenario: Given in the folder the junction in to its src, and beside the folder alias, a ' +
      'junction to it, when the Read tool is given in/a.txt and the full path of src/a.txt ' +
      'written through alias, then it prints the file both times as before: a link that stays ' +
      'in the folder is followed, and a path written through another spelling of the folder is ' +
      'still resolved',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, top } = scratch(t, 'dotted-targets');
      plant(path.join(repo, 'src'), path.join(repo, 'in'));
      plant(repo, path.join(top, 'alias'));
      for (const word of ['in/a.txt', path.join(top, 'alias', 'src', 'a.txt')]) {
        const { tools } = loadToolsWithFakeExecFile();
        assert.equal(
          await tools.executeTool('Read', { file_path: word }, repo),
          '1\talpha\n2\t',
          word,
        );
      }
    },
  );

  it(
    'Scenario: Given back, a junction beside the folder that leads into its src, when the Read ' +
      'tool is given ../out/back/a.txt, a path written outside the folder that leads back into ' +
      'it, and Read and Grep are given ../out/marker.txt, ../out/mis and ../out/dir, then the ' +
      'first is read as before and the others are refused: a path written outside the folder ' +
      'is still resolved, since it may be the folder under another spelling, so the answer ' +
      'still tells whether a name out there leads back into the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, out } = scratch(t, 'dotted-targets');
      plant(path.join(repo, 'src'), path.join(out, 'back'));
      const { tools, calls } = loadToolsWithFakeExecFile();
      const read = word => tools.executeTool('Read', { file_path: word }, repo);
      const grep = word => tools.executeTool('Grep', { pattern: 'alpha', path: word }, repo);
      assert.equal(await read('../out/back/a.txt'), '1\talpha\n2\t');
      for (const word of ['../out/marker.txt', '../out/mis', '../out/dir']) {
        assert.equal(
          await read(word),
          'Error: file not found or access outside the repository denied',
          word,
        );
        assert.equal(await grep(word), 'Error: search path is outside the repository', word);
      }
      assert.equal(calls.length, 0);
    },
  );

  it(
    'Scenario: Given in the folder L, a junction to a folder outside it, Lb, a junction to a ' +
      'junction outside the folder that leads back into it, and in, a junction to its src, ' +
      'when the Glob tool is given **/*.txt, L/*, Lb/* and in/* with every call recorded, then ' +
      'it prints the folder\u2019s own files alone, none through a link, and looks up the ' +
      'folder itself and lists it and its src, nothing outside the folder and nothing through ' +
      'a link: the inventory passes by every link',
    async t => {
      const { repo, out } = scratch(t, 'dotted-targets');
      plant(out, path.join(repo, 'L'));
      plant(path.join(repo, 'src'), path.join(out, 'back'));
      plant(path.join(out, 'back'), path.join(repo, 'Lb'));
      plant(path.join(repo, 'src'), path.join(repo, 'in'));
      const none = '(no matches within the 20,000-file inventory limit)';
      for (const [pattern, printed] of [
        ['**/*.txt', 'marker.txt\nsrc/a.txt'],
        ['L/*', none],
        ['Lb/*', none],
        ['in/*', none],
      ]) {
        const { tools } = loadToolsWithFakeExecFile();
        const { result, calls } = await recorded(() =>
          tools.executeTool('Glob', { pattern }, repo),
        );
        assert.equal(result, printed, pattern);
        assert.deepEqual(
          calls.map(call => `${call.name} ${path.relative(repo, call.file)}`).sort(),
          ['readdir ', 'readdir src', 'realpathSync '],
          pattern,
        );
      }
    },
  );
});
