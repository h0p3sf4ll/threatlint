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
const { WINDOWS, plant, scratch, verdict } = require('./helpers/review-tool-words.cjs');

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
