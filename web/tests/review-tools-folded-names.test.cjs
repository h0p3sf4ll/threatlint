'use strict';

/**
 * Feature: the Workbench tools and a folder whose name JavaScript folds into the reviewed folder's.
 *
 * Windows compares names without regard to case, with the volume's own table. JavaScript's
 * toLowerCase folds more: the KELVIN SIGN (U+212A) becomes k, though the file system keeps a name
 * written with it apart from the same name written with k. The rows make a folder named tok, the
 * folder the tool reviews, and beside it a folder whose name is to followed by U+212A, in the
 * test's own temporary folder, and start no program.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { WINDOWS, scratch, verdict } = require('./helpers/review-tool-words.cjs');

const ONLY_WINDOWS = 'only Windows compares names without regard to case';
const KELVIN = '\u212a';

/**
 * In a scratch folder: tok, the folder the tool reviews, with src/a.txt, and beside it the folder
 * named to and U+212A with marker.txt. `twin` is that folder's name; `kept` says whether the file
 * system keeps the two names apart.
 */
function foldedFixture(t) {
  const { top } = scratch(t, 'folded-names');
  const repo = path.join(top, 'tok');
  const twin = `to${KELVIN}`;
  fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'src', 'a.txt'), 'alpha\n');
  fs.mkdirSync(path.join(top, twin), { recursive: true });
  fs.writeFileSync(path.join(top, twin, 'marker.txt'), 'm\n');
  const listed = fs.readdirSync(top);
  return { top, repo, twin, kept: listed.includes('tok') && listed.includes(twin) };
}

describe('Feature: the reviewed folder spelled in another case is the folder', () => {
  it(
    'Scenario: Given the folder tok, when Bash runs cat with ../TOK/src/a.txt, ../Tok/src/a.txt ' +
      "and the folder's full path in upper case on Windows, then each runs: the system reads " +
      'the letters A to Z in either case as the same name',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { top, repo } = foldedFixture(t);
      const upper = path.join(top, 'TOK', 'src', 'a.txt');
      for (const word of ['../TOK/src/a.txt', '../Tok/src/a.txt', upper])
        assert.equal(await verdict(repo, `cat '${word}'`), 'runs', word);
    },
  );
});
