'use strict';
/**
 * Feature: what the Workbench says about each agent stays byte for byte.
 *
 * Each agent's label, category, initials, description, deliverable, colour and monogram reach
 * three readers: the browser (GET /api/agents), MCP clients and their models (list_agents,
 * get_agent and the threatlint://agents resource) and the saved report (its label). All of them
 * serialize publicAgent(), so one byte golden of that payload pins every surface.
 *
 * When the payload is changed on purpose (an owner sign-off item: MCP clients' models read it),
 * regenerate the golden deliberately and review its diff:
 *
 *   THREATLINT_UPDATE_GOLDEN=1 node --test web/tests/agent-roles.test.cjs
 *
 * The same flag also rewrites the agent ledger (web/tests/agent-contract.test.cjs and
 * tests/test_agent_contract.py) when those tests run with it: review both diffs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Read before the environment is cleaned, as agent-contract.test.cjs does.
const UPDATE = process.env.THREATLINT_UPDATE_GOLDEN === '1';
// The golden describes the packaged definitions, never a developer's override directory.
delete process.env.THREATLINT_DATA_DIR;

const { AGENTS, SKILL_MAP, publicAgent } = require('../lib/agents.cjs');
const { createStore } = require('../lib/store.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');

const GOLDEN = path.join(__dirname, 'fixtures', 'agent-public.golden.json');
const REGENERATE =
  'If this change is intended, regenerate the golden deliberately and review its diff:\n' +
  '  THREATLINT_UPDATE_GOLDEN=1 node --test web/tests/agent-roles.test.cjs\n' +
  'The same flag also rewrites tests/fixtures/agent-ledger.json when the agent-contract tests ' +
  'run with it; review both diffs.';

/** The payload GET /api/agents returns and MCP list_agents serializes, as golden bytes. */
const payloadBytes = () => `${JSON.stringify(Object.values(AGENTS).map(publicAgent), null, 2)}\n`;

/**
 * Agents whose prompts cite findings as `[<initials>-NNN]`, and the reviewed exclusions whose
 * reports use another ID scheme (`[Finding ID or CC-NNN]`, `Leaf [ID]`, `Scenario [N]`,
 * `DELTA-NNN`, one verdict per run). Together they are every agent: a new agent needs a decision.
 */
const PREFIXED = [
  'appsec-threat-modeler',
  'appsec-code-reviewer',
  'appsec-dependency-auditor',
  'appsec-secrets-scanner',
  'appsec-iac-reviewer',
  'appsec-cicd-auditor',
  'appsec-api-security-reviewer',
  'appsec-auth-reviewer',
  'appsec-findings-reviewer',
  'appsec-runtime-reviewer',
  'appsec-business-logic-reviewer',
  'appsec-client-security-reviewer',
  'appsec-crypto-reviewer',
  'appsec-ai-security-reviewer',
  'appsec-security-test-planner',
  'appsec-secure-codegen-reviewer',
  'appsec-privacy-reviewer',
  'appsec-xshell-detector',
  'appsec-chain-analyst',
  'appsec-architecture-reviewer',
  'appsec-vulnerability-scanner',
];
const UNPREFIXED = [
  'appsec-compliance-checker',
  'appsec-attack-tree',
  'appsec-red-team',
  'appsec-threat-delta',
  'appsec-verify-fix',
];

describe('Feature: the public agent payload is pinned byte for byte', () => {
  it(
    'Scenario: Given the shipped data, when agents load, then the public payload equals the ' +
      'golden bytes',
    () => {
      const actual = payloadBytes();
      if (UPDATE) fs.writeFileSync(GOLDEN, actual);
      const expected = fs.readFileSync(GOLDEN, 'utf8');
      assert.ok(actual === expected, `The public agent payload changed.\n${REGENERATE}`);
    },
  );

  it(
    'Scenario: Given the golden, when it is compacted as the MCP agents resource is, then it ' +
      'equals the compact payload',
    () => {
      const golden = JSON.parse(fs.readFileSync(GOLDEN, 'utf8'));
      assert.equal(
        JSON.stringify(golden),
        JSON.stringify(Object.values(AGENTS).map(publicAgent)),
        REGENERATE,
      );
    },
  );

  it('Scenario: Given the canonical registry, when agents load, then they keep its key order', () => {
    assert.deepEqual(Object.keys(AGENTS), Object.keys(SKILL_MAP));
  });
});

describe('Feature: an agent monogram is the finding-ID prefix its prompt asks for', () => {
  it(
    'Scenario: Given the reviewed lists, when compared with the registry, then every agent is ' +
      'listed exactly once',
    () => {
      const listed = [...PREFIXED, ...UNPREFIXED];
      assert.equal(new Set(listed).size, listed.length, 'an agent is listed twice');
      assert.deepEqual([...listed].sort(), Object.keys(AGENTS).sort());
    },
  );

  for (const id of PREFIXED) {
    it(
      `Scenario: Given ${id}, when its prompt is read, then it cites findings as ` + '[<initials>-',
      () => {
        assert.ok(AGENTS[id].systemPrompt.includes(`[${AGENTS[id].initials}-`));
      },
    );
  }

  for (const id of UNPREFIXED) {
    it(
      `Scenario: Given ${id}, when its prompt is read, then it uses another ID scheme and ` +
        'stays a reviewed exclusion',
      () => {
        assert.equal(
          AGENTS[id].systemPrompt.includes(`[${AGENTS[id].initials}-`),
          false,
          `${id} now cites [${AGENTS[id].initials}-: move it to PREFIXED`,
        );
      },
    );
  }
});

describe('Feature: a saved report carries the agent label', () => {
  it(
    'Scenario: Given every agent, when its report is saved, then the label is the agent label, ' +
      'except Finding Review for the findings reviewer',
    async t => {
      const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-roles-'));
      t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
      const store = createStore(directory);
      const writer = createReportWriter(store, {
        convertToPdf: async () => {
          throw new Error('no PDF in this scenario');
        },
      });
      const sessionId = store.create(directory);
      for (const id of Object.keys(AGENTS)) {
        const report = await writer.save(id, '# Report\nNo material findings.\n', sessionId);
        const expected = id === 'appsec-findings-reviewer' ? 'Finding Review' : AGENTS[id].label;
        assert.equal(report.label, expected, id);
      }
    },
  );
});
