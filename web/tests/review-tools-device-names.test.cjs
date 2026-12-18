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
// On Windows the Grep tool's git builder reads the profile folder: a made-up one (private-home.cjs).
require('./helpers/private-home.cjs').usePrivateHome();
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { isWindowsDevice } = require('../lib/windows-paths.cjs');
const {
  RUNS,
  VERDICTS,
  WINDOWS,
  loadToolsWithFakeExecFile,
  missing,
  plant,
  recorded,
  scratch,
  verdict,
  within,
} = require('./helpers/review-tool-words.cjs');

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

/**
 * What `tool` answers `input` in `repo`, and the calls whose path ends in a device name, none of
 * which is made (the recorder answers "missing"). `links` maps a path to the target text of a
 * stand-in link there: lstat finds a link, readlink reads the text and nothing follows it.
 * `listings` maps a folder to the names the recorder lists there in place of the file system, and
 * `entries` a folder to the entries the inventory of Glob and Grep is given for it.
 */
async function withDevicesRecorded(
  repo,
  tool,
  input,
  { links = new Map(), listings = new Map(), entries = new Map() },
) {
  const { tools } = loadToolsWithFakeExecFile();
  const { result, calls } = await recorded(
    () => tools.executeTool(tool, input, repo),
    (name, file) => {
      if (isWindowsDevice(path.basename(file))) return missing(name);
      if (name === 'readdirSync' && listings.has(file)) return listings.get(file);
      if (name === 'readdir' && entries.has(file)) return entries.get(file);
      if (!links.has(file)) return undefined;
      const no = () => false;
      if (name === 'lstatSync') return { isSymbolicLink: () => true, isFile: no, isDirectory: no };
      return name === 'readlinkSync' ? links.get(file) : missing(name);
    },
  );
  const onDevices = calls
    .filter(call => isWindowsDevice(path.basename(call.file)))
    .map(call => `${call.name} ${path.relative(repo, call.file)}`);
  return { result, onDevices, calls };
}

/** Commands whose words hold a reserved device name before their last name, in src or in repo. */
const DEVICE_WORDS = [
  'cat src/COM1/../a.txt',
  'cat src/CON/../a.txt',
  'ls src/NUL/..',
  'cat src/AUX/x/../../a.txt',
  'cat src/LPT1.txt/../a.txt',
  'cat src/nul/x',
  "cat 'src\\nul\\x'",
  'cat ../repo/src/COM1/../a.txt',
  'cat src/con:x/../a.txt',
  "cat 'src/prn /../a.txt'",
  "grep 'src/con/x' src",
  'grep -n a --file=src/COM1/../a.txt src/a.txt',
  'git log -- src/CON/../a.txt',
  'git show HEAD:src/COM1/../a.txt',
];

describe('Feature: on Windows no walk looks up a path that ends in a reserved device name', () => {
  it(
    'Scenario: Given words that hold a reserved device name before their last name ' +
      '(src/COM1/../a.txt, src/CON/../a.txt, src/NUL/.., src/AUX/x/../../a.txt, ' +
      'src/LPT1.txt/../a.txt, src/nul/x, a name cut at a colon or ending in a space, as a word, ' +
      'a value of grep --file=, a git word and a part after a colon) in a folder that holds no ' +
      'such name, when Bash runs each on Windows with every call on a device name recorded, ' +
      'then each runs as before, and no call is made on a path that ends in a device name: the ' +
      'walk lists the folder instead and ends there as at a missing name',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'device-names');
      for (const command of DEVICE_WORDS) {
        const { result, onDevices } = await withDevicesRecorded(repo, 'Bash', { command }, {});
        assert.equal(VERDICTS.get(result), 'runs', `${command}: ${result}`);
        assert.deepEqual(onDevices, [], command);
      }
    },
  );

  it(
    'Scenario: Given the same words in a folder a recorder lists as holding a device name ' +
      '(COM1 in src), when Bash runs each on Windows, then each gets the refusal of a link that ' +
      'escapes, unread: only the NT interface can make such a name, and it may be a link',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'device-names');
      const listings = new Map([[path.join(repo, 'src'), ['a.txt', 'COM1']]]);
      for (const command of DEVICE_WORDS) {
        const seen = await withDevicesRecorded(repo, 'Bash', { command }, { listings });
        assert.equal(VERDICTS.get(seen.result), 'escapes', `${command}: ${seen.result}`);
        assert.deepEqual(seen.onDevices, [], command);
      }
    },
  );

  it(
    'Scenario: Given DL, a link whose target a recorder gives as a\\NUL\\..\\marker.txt, where ' +
      'a is a folder, when Bash runs cat DL on Windows, then no call is made on a path that ends ' +
      'in a device name, and the word is refused as a link that escapes exactly when the ' +
      'recorder lists a device name in a',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'device-names');
      fs.mkdirSync(path.join(repo, 'a'));
      const links = new Map([[path.join(repo, 'DL'), 'a\\NUL\\..\\marker.txt']]);
      const input = { command: 'cat DL' };
      const none = await withDevicesRecorded(repo, 'Bash', input, { links });
      const listings = new Map([[path.join(repo, 'a'), ['NUL']]]);
      const there = await withDevicesRecorded(repo, 'Bash', input, { links, listings });
      assert.equal(VERDICTS.get(none.result), 'runs', none.result);
      assert.equal(VERDICTS.get(there.result), 'escapes', there.result);
      assert.deepEqual([...none.onDevices, ...there.onDevices], []);
    },
  );

  it(
    'Scenario: Given src\\..\\..\\nul.x\\zz, a word without a slash whose first name outside ' +
      'the folder is a device name, when Bash runs cat with it on Windows, then it gets the ' +
      'outside refusal, the name counted as there, and no call is made on a path that ends in a ' +
      'device name',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'device-names');
      const input = { command: "cat 'src\\..\\..\\nul.x\\zz'" };
      const seen = await withDevicesRecorded(repo, 'Bash', input, {});
      assert.equal(VERDICTS.get(seen.result), 'outside', seen.result);
      assert.deepEqual(seen.onDevices, []);
    },
  );

  it(
    'Scenario: Given the path src/COM1/a.txt, when the Read and Grep tools are given it on ' +
      'Windows, then each refuses with its own sentence as before, and no call is made on a path ' +
      'that ends in a device name',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'device-names');
      const read = await withDevicesRecorded(repo, 'Read', { file_path: 'src/COM1/a.txt' }, {});
      assert.equal(read.result, 'Error: file not found or access outside the repository denied');
      const input = { pattern: 'a', path: 'src/COM1/a.txt' };
      const grep = await withDevicesRecorded(repo, 'Grep', input, {});
      assert.equal(grep.result, 'Error: search path is outside the repository');
      assert.deepEqual([...read.onDevices, ...grep.onDevices], []);
    },
  );
});

describe('Feature: on Windows Glob and Grep and a reserved device name', () => {
  it(
    'Scenario: Given the patterns con/*, src/con/*, NUL/*, src/com1/**/x and **/nul in a ' +
      'folder that holds no such name, when the Glob tool is given each on Windows with every ' +
      'call recorded, then it answers that nothing matches and makes no call on a path that ' +
      'ends in a device name: Glob matches a pattern against its inventory of the folder and ' +
      'looks up no name of the pattern',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'device-names');
      for (const pattern of ['con/*', 'src/con/*', 'NUL/*', 'src/com1/**/x', '**/nul']) {
        const seen = await withDevicesRecorded(repo, 'Glob', { pattern }, {});
        assert.equal(seen.result, '(no matches within the 20,000-file inventory limit)', pattern);
        assert.deepEqual(seen.onDevices, [], pattern);
        assert.deepEqual(
          seen.calls.filter(call => call.name !== 'realpathSync').map(call => call.name),
          ['readdir', 'readdir'],
          pattern,
        );
      }
    },
  );

  it(
    'Scenario: Given src, which a recorder lists as holding a folder con, a file NUL and a ' +
      'file com1.txt beside a.txt (only the NT interface can make such names), when the Glob ' +
      'tool is given **/* and src/con/*, and the Grep tool src, on Windows, then Glob prints ' +
      'src/a.txt and none of them, and neither tool makes a call on a path that ends in a ' +
      'device name or lies below one: the inventory passes by a reserved device name as it ' +
      'passes by a link',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'device-names');
      const entry = (name, folder) => ({
        name,
        isSymbolicLink: () => false,
        isDirectory: () => folder,
        isFile: () => !folder,
      });
      const listed = ['a.txt', 'NUL', 'com1.txt'].map(name => entry(name, false));
      const entries = new Map([[path.join(repo, 'src'), [...listed, entry('con', true)]]]);
      const below = seen =>
        seen.calls
          .filter(call => path.relative(repo, call.file).split(path.sep).some(isWindowsDevice))
          .map(call => `${call.name} ${path.relative(repo, call.file)}`);
      for (const [pattern, printed] of [
        ['**/*', 'marker.txt\nsrc/a.txt'],
        ['src/con/*', '(no matches within the 20,000-file inventory limit)'],
      ]) {
        const seen = await withDevicesRecorded(repo, 'Glob', { pattern }, { entries });
        assert.equal(seen.result, printed, pattern);
        assert.deepEqual(below(seen), [], pattern);
      }
      const input = { pattern: 'alpha', path: 'src' };
      const grep = await withDevicesRecorded(repo, 'Grep', input, { entries });
      assert.equal(grep.result, RUNS);
      assert.deepEqual(below(grep), []);
    },
  );
});

describe('Feature: on Windows Read and Grep list no folder outside the repository', () => {
  it(
    'Scenario: Given DL2, a link whose target a recorder gives as ..\\out\\NUL\\z, and DL3, one ' +
      'given as ..\\NUL\\z, when the Read and Grep tools are given each on Windows, then each ' +
      'refuses with its own sentence, no folder that is not in the repository is listed, and no ' +
      'call is made on a path that ends in a device name',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'device-names');
      const links = new Map([
        [path.join(repo, 'DL2'), '..\\out\\NUL\\z'],
        [path.join(repo, 'DL3'), '..\\NUL\\z'],
      ]);
      for (const word of ['DL2', 'DL3']) {
        const read = await withDevicesRecorded(repo, 'Read', { file_path: word }, { links });
        assert.equal(read.result, 'Error: file not found or access outside the repository denied');
        const input = { pattern: 'a', path: word };
        const grep = await withDevicesRecorded(repo, 'Grep', input, { links });
        assert.equal(grep.result, 'Error: search path is outside the repository');
        for (const seen of [read, grep]) {
          const listed = seen.calls
            .filter(call => call.name === 'readdirSync' && !within(repo, call.file))
            .map(call => path.relative(repo, call.file));
          assert.deepEqual(listed, [], word);
          assert.deepEqual(seen.onDevices, [], word);
        }
      }
    },
  );
});
