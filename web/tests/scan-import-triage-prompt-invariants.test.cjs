'use strict';

/**
 * Feature: the read-only rules a scan-import triage run gives the model, pinned byte for byte.
 *
 * The system prompt is the Finding Review agent's prompt plus the Workbench scan-import addendum,
 * which forbids contacting the target or running a reproduction. When a workspace is open, the
 * user message tells the model the repository is open with read-only tools. Both are captured
 * through the model override seam; no model or network is used.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.THREATLINT_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const scan = require('../lib/scan-import.cjs');
const { AGENTS } = require('../lib/agents.cjs');

const INVICTI = fs.readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'));

const ADDENDUM =
  '\n\n## Workbench scan import\n\n' +
  'For this run return only the JSON verdicts the user message describes, not the Markdown report: ' +
  'Threatlint renders the Finding Review report from your verdicts. ' +
  'Validate from read-only source inspection, existing configuration, and recorded evidence only. ' +
  'Do not contact the target, run a reproduction, or claim a test was executed.';

/** Every model request one triage run makes, captured by the override. */
async function capture(options = {}) {
  const parsed = await scan.parseScanReport(INVICTI);
  const seen = [];
  await scan.triage(parsed, {
    settings: { provider: 'lmstudio', model: 'stub' },
    emptyRepo: os.tmpdir(),
    filename: 'invicti.json',
    override: async args => {
      seen.push(args);
      return '{"verdicts":[]}';
    },
    ...options,
  });
  return seen;
}

describe('Feature: the scan-import triage system prompt', () => {
  it('Scenario: Given a configured model, when an import is triaged, then the system prompt is the Finding Review prompt followed by the scan-import addendum, byte for byte', async () => {
    const [request] = await capture();
    assert.equal(request.systemPrompt, AGENTS['appsec-findings-reviewer'].systemPrompt + ADDENDUM);
    assert.equal(request.agentId, 'appsec-findings-reviewer');
    assert.equal(request.purpose, 'review');
  });
});

describe('Feature: the scan-import triage user message names its source context', () => {
  it('Scenario: Given an open workspace, when an import is triaged, then the second line says the repository is open with read-only tools, byte for byte', async () => {
    const repoPath = path.join(os.tmpdir(), 'threatlint-reviewed-repo');
    const [request] = await capture({ workspace: { id: 'session-1', repoPath } });
    assert.equal(
      request.userMessage.split('\n')[1],
      `Source context: the repository ${JSON.stringify(repoPath)} is open with read-only tools. ` +
        'Inspect the supplied file and line when available. Otherwise search for the affected route, ' +
        'component, or control. Read the surrounding code and applicable configuration before deciding. ' +
        'State whether you can tie it to the scanned revision or deployment.',
    );
    assert.equal(request.repoPath, repoPath);
  });

  it('Scenario: Given no workspace, when an import is triaged, then the second line says no source repository was supplied, byte for byte', async () => {
    const [request] = await capture();
    assert.equal(
      request.userMessage.split('\n')[1],
      'No source repository was supplied. Use the recorded observations and any supporting evidence below. ' +
        'Name the precise file, configuration, or capture needed if the evidence is insufficient.',
    );
    assert.equal(request.repoPath, os.tmpdir());
  });
});
