'use strict';

/**
 * Feature: the Workbench tools' walks, reserved device names and long paths.
 *
 * Win32 opens a reserved device name (CON, NUL, COM1 and the rest) only as the last name of a path,
 * and a walk of a word looks up each of its names in turn, so a name before the last would be the
 * last name of that lookup's path. The rows record every file-system call the checks make and
 * answer one whose path ends in a device name themselves ("missing"), so no such call is ever made
 * here; a link whose target holds a device name is a stand-in the recorder answers, never a link on
 * disk. The long-path rows plant a real folder chain in the test's own temporary folder. No program
 * starts.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { WINDOWS, plant, scratch, verdict } = require('./helpers/review-tool-words.cjs');

const ONLY_WINDOWS = 'only Windows reserves device names and limits a path to 260 characters';

describe('Feature: names that only resemble a reserved device name', () => {
  it(
    'Scenario: Given words whose names only resemble a device name (src/console/x, src/com/x, ' +
      "src/nulls/.., grep 'console' src), when Bash runs each, then each runs",
    async t => {
      const { repo } = scratch(t, 'device-names');
      for (const command of [
        'cat src/console/x',
        'cat src/com/x',
        'ls src/nulls/..',
        "grep 'console' src",
      ])
        assert.equal(await verdict(repo, command), 'runs', command);
    },
  );
});

describe('Feature: on Windows the walks look up a path of more than 260 characters', () => {
  it(
    'Scenario: Given a chain of folders in the folder whose path is longer than 260 characters, ' +
      'with a file and a junction out of the folder at its end, when Bash runs cat with the file ' +
      'and with a word through the junction, then the file runs and the word through the ' +
      'junction gets the refusal of a link that escapes: Node opens a long path itself, so the ' +
      'walk sees the link whatever the system allows a Win32 program',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo, out } = scratch(t, 'device-names');
      const names = Array.from({ length: 6 }, (_, index) => `${index}`.repeat(50));
      const deep = path.join(repo, ...names);
      fs.mkdirSync(deep, { recursive: true });
      fs.writeFileSync(path.join(deep, 'a.txt'), 'a\n');
      plant(out, path.join(deep, 'L'));
      assert.ok(deep.length > 260);
      assert.equal(await verdict(repo, `cat ${names.join('/')}/a.txt`), 'runs');
      assert.equal(await verdict(repo, `cat ${names.join('/')}/L/marker.txt`), 'escapes');
      assert.equal(await verdict(repo, `cat ${names.join('/')}/L/../marker.txt`), 'escapes');
    },
  );
});
