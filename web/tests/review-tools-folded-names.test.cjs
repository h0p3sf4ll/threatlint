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
const {
  WINDOWS,
  loadToolsWithFakeExecFile,
  plant,
  scratch,
  verdict,
} = require('./helpers/review-tool-words.cjs');

const ONLY_WINDOWS = 'only Windows compares names without regard to case';
const KELVIN = '\u212a';
const NOT_KEPT = 'this file system does not keep the two names apart';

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

describe('Feature: on Windows a folder whose name only JavaScript folds into the folder\u2019s is outside it', () => {
  it(
    'Scenario: Given beside the folder tok a folder named to and U+212A (KELVIN SIGN), which ' +
      'the file system keeps apart from tok, when Bash runs cat with marker.txt in it, written ' +
      'with slashes, with backslashes and by its full path, ls with the folder and grep -rn m ' +
      'with it, then each gets the outside refusal: the checks compare names without regard to ' +
      'case for the letters A to Z alone, as every Windows volume does, where toLowerCase ' +
      'reads U+212A as k',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { top, repo, twin, kept } = foldedFixture(t);
      if (!kept) return t.skip(NOT_KEPT);
      for (const command of [
        `cat ../${twin}/marker.txt`,
        `cat '..\\${twin}\\marker.txt'`,
        `cat '${path.join(top, twin, 'marker.txt')}'`,
        `ls ../${twin}`,
        `grep -rn m ../${twin}`,
      ])
        assert.equal(await verdict(repo, command), 'outside', command);
    },
  );

  it(
    'Scenario: Given the same folder beside tok, and in tok a junction J to it, when the Read ' +
      'and Grep tools are given ../(that name)/marker.txt and J/marker.txt, and Bash runs cat ' +
      'J/marker.txt, then Read and Grep refuse with their own sentences and Bash gives the ' +
      'refusal of a link that escapes: a link whose target is spelled with U+212A does not ' +
      'lead into the folder',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { top, repo, twin, kept } = foldedFixture(t);
      if (!kept) return t.skip(NOT_KEPT);
      plant(path.join(top, twin), path.join(repo, 'J'));
      for (const word of [`../${twin}/marker.txt`, 'J/marker.txt']) {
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
      assert.equal(await verdict(repo, 'cat J/marker.txt'), 'escapes');
    },
  );
});
