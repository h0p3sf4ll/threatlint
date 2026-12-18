'use strict';

/**
 * Feature: the Workbench tools and a name that is a link only some programs can read.
 *
 * A symbolic link made from the Linux subsystem is a reparse point with the tag 0xA000001D. The
 * system opens it for no Win32 program: Node's lstat, stat, realpath and open of it all fail with
 * EACCES, readlink with EINVAL, and a folder lists it as a link. Git for Windows' MSYS2 programs
 * read its target themselves and follow it (cat Wlx, ls Wld, cat Wld/marker.txt read outside the
 * folder). Measured with Node 24 and Git for Windows 2.50.1 on links made with DeviceIoControl in
 * a probe folder; the reparse points of the tags 0x80000023 to 0x80000026, 0x80000014 and one of
 * another vendor answer Node the same way. Node cannot make such a name without starting a
 * program, which the suite's process guard forbids, so the rows use a stand-in: a recorder answers
 * every call on the name as Node was measured to answer, and nothing on disk is the link. No
 * program starts.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {
  VERDICTS,
  WINDOWS,
  loadToolsWithFakeExecFile,
  plant,
  recorded,
  scratch,
} = require('./helpers/review-tool-words.cjs');

const ONLY_WINDOWS = 'only Windows has links that the system opens for no Win32 program';

/** The error Node's calls give for a name the system cannot open, by its code. */
const refusedBySystem = code => Object.assign(new Error(`${code}: stand-in`), { code });

/**
 * What `tool` answers `input` in `repo` with the names of `unread` (paths in repo) standing in for
 * links the system cannot open: every call on one, or on a path through one, fails with `code`
 * (readlink with EINVAL, existsSync answers false), and none is made. Also the calls recorded.
 */
async function withUnreadLinks(repo, tool, input, unread, code = 'EACCES') {
  const { tools, calls: started } = loadToolsWithFakeExecFile();
  const names = unread.map(name => path.join(repo, name).toLowerCase());
  const { result, calls } = await recorded(
    () => tools.executeTool(tool, input, repo),
    (name, file) => {
      const key = file.toLowerCase();
      if (!names.some(link => key === link || key.startsWith(`${link}${path.sep}`)))
        return undefined;
      if (name === 'existsSync') return false;
      return refusedBySystem(name === 'readlinkSync' ? 'EINVAL' : code);
    },
  );
  return { result, calls, started };
}

describe('Feature: Read and Grep refuse a name the system cannot open', () => {
  it(
    'Scenario: Given Wlx and Wld, names a recorder answers as Node answers a link made from the ' +
      'Linux subsystem (lstat, stat and realpath fail with EACCES), when the Read tool is given ' +
      'Wlx and Wld/marker.txt and the Grep tool Wlx and Wld on Windows, then each refuses with ' +
      'its own sentence, nothing is opened or listed and no program starts',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'unread-links');
      const rows = [
        [
          'Read',
          { file_path: 'Wlx' },
          'Error: file not found or access outside the repository denied',
        ],
        [
          'Read',
          { file_path: 'Wld/marker.txt' },
          'Error: file not found or access outside the repository denied',
        ],
        ['Grep', { pattern: 'm', path: 'Wlx' }, 'Error: search path is outside the repository'],
        ['Grep', { pattern: 'm', path: 'Wld' }, 'Error: search path is outside the repository'],
      ];
      for (const [tool, input, sentence] of rows) {
        const seen = await withUnreadLinks(repo, tool, input, ['Wlx', 'Wld']);
        assert.equal(seen.result, sentence, JSON.stringify(input));
        assert.equal(seen.started.length, 0, JSON.stringify(input));
        assert.deepEqual(
          seen.calls.filter(call => ['openSync', 'readdirSync'].includes(call.name)),
          [],
          JSON.stringify(input),
        );
      }
    },
  );
});

/** Commands whose word, attached value or git part names Wlx, or passes Wld, the stand-in links. */
const UNREAD_WORDS = [
  'cat Wlx',
  'cat ./Wlx',
  'cat src/../Wlx',
  'head -n 1 Wlx',
  'tail -n 1 Wlx',
  'wc -c Wlx',
  'cut -c 1-7 Wlx',
  'grep -n m Wlx',
  'grep -n --file=Wlx src/a.txt',
  'grep -nfWlx src/a.txt',
  'sort Wlx',
  'stat Wlx',
  'file Wlx',
  'ls Wld',
  'cat Wld/marker.txt',
  "cat 'Wld\\marker.txt'",
  'grep -rn m Wld',
  'find Wld -name marker.txt',
  'git log -- Wlx',
  'git show HEAD:Wld/marker.txt',
];

describe('Feature: on Windows a name the walk cannot look at is a link that leaves the folder', () => {
  it(
    'Scenario: Given Wlx and Wld, names a recorder answers as Node answers a link made from the ' +
      'Linux subsystem (lstat fails with EACCES), when Bash runs each program with Wlx, with a ' +
      'word through Wld, as a word, an attached value and a git part, then each gets the refusal ' +
      'of a link that escapes and no program starts; and the same when lstat fails with EPERM',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'unread-links');
      for (const code of ['EACCES', 'EPERM'])
        for (const command of UNREAD_WORDS) {
          const seen = await withUnreadLinks(repo, 'Bash', { command }, ['Wlx', 'Wld'], code);
          assert.equal(VERDICTS.get(seen.result), 'escapes', `${code} ${command}: ${seen.result}`);
          assert.equal(seen.started.length, 0, command);
        }
    },
  );

  it(
    'Scenario: Given the same stand-ins, T1, a link to Wlx, T2, a link to Wld\\marker.txt, and ' +
      'Wx.exe, a stand-in the same way, when Bash runs cat T1, cat T2 and cat Wx, then each gets ' +
      "the refusal of a link that escapes: a link's target that passes such a name, and the " +
      'name.exe a program opens for a missing name, are judged the same',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'unread-links');
      const made =
        plant('Wlx', path.join(repo, 'T1'), 'file') &&
        plant('Wld\\marker.txt', path.join(repo, 'T2'), 'file');
      if (!made) return t.skip('symbolic links cannot be made here without the privilege');
      for (const command of ['cat T1', 'cat T2', 'cat Wx']) {
        const seen = await withUnreadLinks(repo, 'Bash', { command }, ['Wlx', 'Wld', 'Wx.exe']);
        assert.equal(VERDICTS.get(seen.result), 'escapes', `${command}: ${seen.result}`);
      }
    },
  );

  it(
    'Scenario: Given names whose lookup fails another way (nope is missing; busy answers ' +
      'EBUSY, as a file another program holds), when Bash runs cat nope, cat src/nope and cat ' +
      'busy on Windows, then each runs as before: only a name the system opens for no Win32 ' +
      'program is taken for a link',
    async t => {
      if (!WINDOWS) return t.skip(ONLY_WINDOWS);
      const { repo } = scratch(t, 'unread-links');
      for (const command of ['cat nope', 'cat src/nope']) {
        const seen = await withUnreadLinks(repo, 'Bash', { command }, ['Wlx']);
        assert.equal(VERDICTS.get(seen.result), 'runs', `${command}: ${seen.result}`);
      }
      const seen = await withUnreadLinks(repo, 'Bash', { command: 'cat busy' }, ['busy'], 'EBUSY');
      assert.equal(VERDICTS.get(seen.result), 'runs', seen.result);
    },
  );
});
