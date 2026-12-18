'use strict';
/**
 * Feature: which agents the Workbench may split into parallel source scopes.
 *
 * web/lib/review-scopes.cjs splits a review by source-file ownership only for a source-evidence
 * agent other than the runtime reviewer and the vulnerability scanner, which chains findings across
 * the whole repository; src/threatlint/agent_batch.py writes the same rule for
 * the CLI (pinned in tests/test_mode_routing_agreement.py). This pins the Workbench side for
 * every agent against a reviewed list, so a new agent needs a decision. Only the file system of
 * a temporary repository is used.
 */
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// The contracts describe the packaged definitions, never a developer's override directory.
delete process.env.THREATLINT_DATA_DIR;

const { AGENTS } = require('../lib/agents.cjs');
const { prepareScopes } = require('../lib/review-scopes.cjs');

/** Source-evidence agents, except the runtime reviewer and the vulnerability scanner: reviewed. */
const PARTITIONABLE = [
  'appsec-threat-modeler',
  'appsec-code-reviewer',
  'appsec-dependency-auditor',
  'appsec-secrets-scanner',
  'appsec-iac-reviewer',
  'appsec-cicd-auditor',
  'appsec-api-security-reviewer',
  'appsec-auth-reviewer',
  'appsec-business-logic-reviewer',
  'appsec-client-security-reviewer',
  'appsec-crypto-reviewer',
  'appsec-ai-security-reviewer',
  'appsec-secure-codegen-reviewer',
  'appsec-privacy-reviewer',
  'appsec-xshell-detector',
  'appsec-architecture-reviewer',
];

const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-partition-'));
after(() => fs.rmSync(repo, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
fs.mkdirSync(path.join(repo, 'src'));
for (const name of ['a.js', 'b.js', 'c.js', 'd.js']) {
  fs.writeFileSync(path.join(repo, 'src', name), '// synthetic\n');
}

/** One agent at a time, so the run budget never decides the outcome. */
function scopesFor(id) {
  const plan = { nodes: [{ id }], roleWorkers: 2, roleWorkerCounts: {}, maxModelRuns: 64 };
  return prepareScopes(plan, repo).byAgent.get(id);
}

describe('Feature: the Workbench splits only source-review agents into scopes', () => {
  for (const id of Object.keys(AGENTS)) {
    const expected = PARTITIONABLE.includes(id);
    it(
      `Scenario: Given ${id} with two workers over four files, when the review is planned, ` +
        `then it is ${expected ? 'split into two scopes' : 'kept in one scope with the reason'}`,
      () => {
        const planned = scopesFor(id);
        assert.equal(planned.scopes.length, expected ? 2 : 1);
        assert.equal(
          planned.reason,
          expected
            ? null
            : 'This role consumes shared evidence; source-file partitioning would duplicate or fragment its review.',
        );
      },
    );
  }

  it(
    'Scenario: Given the reviewed list, when compared with the registry, then it names only ' +
      'registered agents',
    () => {
      for (const id of PARTITIONABLE) assert.ok(Object.hasOwn(AGENTS, id), id);
      assert.equal(new Set(PARTITIONABLE).size, PARTITIONABLE.length);
    },
  );
});
