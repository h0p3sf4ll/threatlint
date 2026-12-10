'use strict';

/**
 * What the Workbench's Bash validator does today with the git commands the full git isolation
 * names (tests/fixtures/git-isolation-validator-rows.json, which the command line suite reads
 * too). A private copy of tools.cjs whose execFile is a recorder stands in for every process, so
 * no program starts.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROWS = JSON.parse(
  fs.readFileSync(
    path.join(__dirname, '..', '..', 'tests', 'fixtures', 'git-isolation-validator-rows.json'),
    'utf8',
  ),
).rows;

/** A private copy of tools.cjs whose execFile records each start and answers "ok". */
function loadToolsWithRecorder() {
  const modulePath = require.resolve('../lib/tools.cjs');
  const original = childProcess.execFile;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFile = (file, args, options, callback) => {
    calls.push({ file, args });
    process.nextTick(() => callback(null, { stdout: 'ok\n', stderr: '' }));
  };
  try {
    return { tools: require(modulePath), calls };
  } finally {
    childProcess.execFile = original;
    delete require.cache[modulePath];
  }
}

let folder;
before(() => {
  folder = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-git-pins-')));
  fs.mkdirSync(path.join(folder, 'repo'));
  fs.writeFileSync(path.join(folder, 'repo', 'a.txt'), 'alpha\n');
  fs.writeFileSync(path.join(folder, 'outside.txt'), 'outside\n');
});
after(() => fs.rmSync(folder, { recursive: true, force: true }));

describe('Feature: the git commands the full git isolation names, as the Workbench validator treats them today', () => {
  it('Scenario: Given the shared validator rows when they are read then each names both runtimes and a reason', () => {
    assert.equal(new Set(ROWS.map(row => row.id)).size, ROWS.length);
    for (const row of ROWS) {
      assert.ok(['accepted', 'refused'].includes(row.python), row.id);
      assert.ok(['accepted', 'refused'].includes(row.workbench), row.id);
      if (row.python === 'accepted' || row.workbench === 'accepted')
        assert.match(row.reason, /^(?:Defect(, pinned| in the)|Honest work:)/, row.id);
    }
  });

  for (const row of ROWS) {
    it(`Scenario: Given "${row.command}" when the Bash tool validates it then it is ${row.workbench}, as pinned`, async () => {
      const { tools, calls } = loadToolsWithRecorder();
      const outside = path.join(folder, 'outside.txt').split(path.sep).join('/');
      const command = row.command.replace('{outside}', outside);
      const reply = await tools.executeTool('Bash', { command }, path.join(folder, 'repo'));
      const verdict = calls.length ? 'accepted' : 'refused';
      assert.equal(verdict, row.workbench, `${row.id}: ${reply}`);
      if (verdict === 'refused') assert.match(reply, /^(?:Error|Tool error)/);
    });
  }
});
