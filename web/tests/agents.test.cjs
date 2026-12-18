'use strict';
/**
 * Agent registry tests — verifies every .md file loads correctly and is
 * registered in the canonical registry with the required product metadata.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { AGENTS: AGENT_META, SKILL_MAP } = require('../lib/agents.cjs');

const AGENTS_DIR = path.resolve(__dirname, '../../.claude/agents');

function loadAgents() {
  const agents = {};
  for (const file of fs.readdirSync(AGENTS_DIR).filter(f => f.endsWith('.md'))) {
    const raw = fs.readFileSync(path.join(AGENTS_DIR, file), 'utf8');
    const fm = raw.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
    if (!fm) continue;
    const meta = {};
    fm[1].split('\n').forEach(line => {
      const c = line.indexOf(':');
      if (c > 0) meta[line.slice(0, c).trim()] = line.slice(c + 1).trim();
    });
    const id = path.basename(file, '.md');
    agents[id] = {
      id,
      name: meta.name || id,
      description: (meta.description || '').replace(/^"|"$/g, ''),
      tools: meta.tools || '',
      disallowedTools: meta.disallowedTools || '',
      systemPrompt: fm[2].trim(),
    };
  }
  return agents;
}

const EXPECTED = Object.keys(SKILL_MAP);
const agents = loadAgents();

describe('Agent file loading', () => {
  it('loads exactly the registered agents', () => {
    assert.deepEqual(Object.keys(agents).sort(), [...EXPECTED].sort());
  });

  it('no agent is missing frontmatter delimiters', () => {
    for (const file of fs.readdirSync(AGENTS_DIR).filter(f => f.endsWith('.md'))) {
      const raw = fs.readFileSync(path.join(AGENTS_DIR, file), 'utf8');
      assert.ok(raw.startsWith('---\n'), `${file}: missing opening ---`);
      assert.ok(raw.includes('\n---\n'), `${file}: missing closing ---`);
    }
  });
});

// Label, colour, emoji and category are pinned byte for byte by agent-roles.test.cjs's golden.
describe('Agent field validation', () => {
  for (const id of EXPECTED) {
    it(`${id}: loads with required fields, disallows Write and Edit, declares only inspection tools`, () => {
      const a = agents[id];
      assert.ok(a, `Not loaded: ${id}`);
      assert.ok(a.name, `${id}: missing name`);
      assert.ok(a.description.length > 20, `${id}: description too short`);
      assert.ok(a.systemPrompt.length > 100, `${id}: system prompt too short`);
      const disallowed = a.disallowedTools.split(',').map(s => s.trim());
      assert.ok(disallowed.includes('Write'), `${id}: Write not disallowed`);
      assert.ok(disallowed.includes('Edit'), `${id}: Edit not disallowed`);
      const allowed = new Set(['Read', 'Grep', 'Glob', 'Bash']);
      const tools = a.tools.split(',').map(tool => tool.trim());
      assert.ok(tools.length > 0);
      assert.ok(
        tools.every(tool => allowed.has(tool)),
        `${id}: unexpected tool`,
      );
    });
  }
});

describe('Agent content integrity', () => {
  it('specialists expose their distinct finding prefixes and advisory deliverables', () => {
    const prefixes = {
      'appsec-runtime-reviewer': 'DX',
      'appsec-business-logic-reviewer': 'BL',
      'appsec-client-security-reviewer': 'CL',
      'appsec-crypto-reviewer': 'CY',
      'appsec-ai-security-reviewer': 'AI',
      'appsec-security-test-planner': 'ST',
      'appsec-secure-codegen-reviewer': 'SG',
      'appsec-privacy-reviewer': 'PD',
      'appsec-xshell-detector': 'TS',
      'appsec-chain-analyst': 'FC',
      'appsec-vulnerability-scanner': 'VS',
    };
    for (const [id, prefix] of Object.entries(prefixes)) {
      assert.equal(AGENT_META[id].initials, prefix);
      assert.ok(AGENT_META[id].deliverable.length > 30);
      assert.ok(agents[id].systemPrompt.includes(`[${prefix}-NNN]`));
      assert.match(agents[id].systemPrompt, /persistence is host-owned/);
      assert.match(agents[id].systemPrompt, /NOT RUN/);
    }
  });

  it('compliance-checker references all 7 frameworks', () => {
    const sp = agents['appsec-compliance-checker']?.systemPrompt || '';
    for (const fw of ['ASVS', 'PCI-DSS', 'HIPAA', 'SOC 2', 'ISO 27001', 'NIST CSF', 'CIS']) {
      assert.ok(sp.includes(fw), `compliance-checker missing: ${fw}`);
    }
  });

  it('attack-tree has AND, OR, LEAF node instructions', () => {
    const sp = agents['appsec-attack-tree']?.systemPrompt || '';
    assert.ok(sp.includes('AND'));
    assert.ok(sp.includes('OR'));
    assert.ok(sp.includes('LEAF'));
  });

  it('red-team requires 5 scenarios and kill chains', () => {
    const sp = agents['appsec-red-team']?.systemPrompt || '';
    assert.ok(sp.includes('5'));
    assert.ok(sp.toLowerCase().includes('kill chain'));
  });

  it('threat-delta defines all 5 verdict types', () => {
    const sp = agents['appsec-threat-delta']?.systemPrompt || '';
    for (const v of ['RESOLVED', 'PARTIALLY FIXED', 'STILL PRESENT', 'REGRESSED', 'NEW']) {
      assert.ok(sp.includes(v), `threat-delta missing verdict: ${v}`);
    }
  });

  it('verify-fix defines all 4 verdict types', () => {
    const sp = agents['appsec-verify-fix']?.systemPrompt || '';
    for (const v of ['REMEDIATED', 'PARTIALLY FIXED', 'STILL PRESENT', 'REGRESSED']) {
      assert.ok(sp.includes(v), `verify-fix missing verdict: ${v}`);
    }
  });

  it('no agent instructs file mutations', () => {
    for (const id of EXPECTED) {
      const sp = agents[id]?.systemPrompt || '';
      assert.ok(!sp.includes('fs.writeFile'), `${id}: contains writeFile`);
      assert.ok(!sp.includes('git commit'), `${id}: contains git commit`);
    }
  });
});

// A renamed agent keeps working under its retired id wherever that id can still arrive: a request,
// a saved workflow or link, or a stored report, library row or dashboard filter. Each entry point
// below answers the retired id exactly as it answers the current one, and never sends it back.
describe('Feature: a retired agent id is read as the current agent at every entry point', () => {
  const crypto = require('node:crypto');
  const {
    AGENT_ALIASES,
    canonicalAgentId,
    isKnownAgentId,
    agentIdsMatching,
    fingerprintAgentId,
  } = require('../lib/agents.cjs');
  const { canonicalRequest, buildPlan } = require('../lib/workflow-plan.cjs');
  const { parseReport } = require('../lib/reports.cjs');
  const { createReportWriter } = require('../lib/report-writer.cjs');
  const metrics = require('../lib/metrics.cjs');
  const model = require('../lib/data/library-model.cjs');
  const { recordOf } = require('../lib/data/report-library-pg.cjs');
  const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
  const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
  const { createMcpServer } = require('../lib/mcp.cjs');
  const {
    createFindingIntelligenceStore,
    ingestionFromReport,
    hash,
  } = require('../lib/finding-intelligence.cjs');

  const REVIEW = [
    '# Finding Review: Example',
    '',
    '#### [FR-001] — Debug mode is enabled',
    '',
    '**Severity**: HIGH',
    '**Disposition**: TRUE POSITIVE',
    '**Confidence**: CONFIRMED',
    '**Evidence**: `server/settings.py:12`.',
    '**Proposed fix**: Disable debug mode. **Acceptance criteria**: a regression test.',
    '',
  ].join('\n');
  const stored = agentId => ({
    id: 'r1',
    agentId,
    label: 'Finding Review',
    sessionId: 's1',
    timestamp: 7,
    mdPath: `/reports/${agentId}-7.md`,
    pdfPath: null,
    summary: '',
    findings: parseReport(REVIEW, agentId).findings,
    quality: null,
  });
  /** One MCP call per agent id, through a server whose services record what they were given. */
  async function mcp(agentId) {
    const given = [];
    const server = createMcpServer({
      store: { sessions: new Map([['one', { id: 'one', repoPath: '/repo/one', reports: [] }]]) },
      intelligence: { overview: () => ({ findings: [] }) },
      reports: {
        metadata: value => value,
        read: () => ({ findings: [] }),
        save: async (id, _markdown, sessionId) => (
          given.push(['save', id]),
          { id: 'r', agentId: id, sessionId }
        ),
      },
      reviews: { start: message => (given.push(['start', message.agentIds]), { id: 'job' }) },
    });
    const client = new Client({ name: 'aliases', version: '1' });
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const tool = async (name, args) => {
        const response = await client.callTool({ name, arguments: args });
        assert.notEqual(response.isError, true, `${name}: ${response.content?.[0]?.text}`);
        return JSON.parse(response.content[0].text);
      };
      const agent = await tool('get_agent', { agentId });
      await tool('start_review', { sessionId: 'one', agentIds: [agentId], confirm: true });
      await tool('save_report', { sessionId: 'one', agentId, markdown: REVIEW, confirm: true });
      const resource = await client.readResource({ uri: `threatlint://agents/${agentId}` });
      const prompt = await client.getPrompt({
        name: 'security_review',
        arguments: { agentId, sessionId: 'one' },
      });
      return {
        agent: [agent.id, agent.systemPrompt],
        given,
        resource: resource.contents[0].text,
        prompt: prompt.messages[0].content.text,
      };
    } finally {
      await client.close();
      await server.close();
    }
  }

  const ENTRY_POINTS = [
    [
      'run_pipeline request: agentIds, execution.dependencies and roleWorkerCounts',
      agentId => {
        const request = canonicalRequest({
          agentIds: [agentId, 'appsec-code-reviewer'],
          execution: {
            dependencies: { 'appsec-code-reviewer': [agentId] },
            roleWorkerCounts: { [agentId]: 2 },
          },
        });
        return { request, plan: buildPlan(request.agentIds, request.execution) };
      },
    ],
    ['MCP get_agent, start_review, save_report, agent resource and prompt', mcp],
    [
      'finding-intelligence sync of a stored report, synced again under the other id',
      agentId => {
        const other =
          agentId === canonicalAgentId(agentId)
            ? fingerprintAgentId(agentId)
            : canonicalAgentId(agentId);
        const store = createFindingIntelligenceStore();
        const sync = id =>
          store.ingest(ingestionFromReport(stored(id), { id: 's1', repoPath: '/repo' }));
        const first = sync(agentId);
        return [first, sync(other).duplicate, store.snapshot(), store.overview({})];
      },
    ],
    [
      'stored report parsed (findings, fingerprints, checks)',
      agentId => parseReport(REVIEW, agentId),
    ],
    [
      'stored report metadata and its download links',
      agentId => createReportWriter({ sessions: new Map() }).metadata(stored(agentId)),
    ],
    [
      'Insights facts and a saved dashboard filter',
      agentId => {
        const sessions = new Map([
          ['s1', { id: 's1', repoPath: '/repo', reports: [stored(agentId)] }],
        ]);
        const facts = metrics.collectFacts({ sessions, agents: AGENT_META });
        return [
          facts,
          metrics.aggregate(facts, { groupBy: 'agent', filters: { agent: agentId } }),
          metrics.aggregate(facts, { groupBy: 'agent', filters: { agent: [agentId] } }),
        ];
      },
    ],
    [
      'report library: a stored row, the agent filter, and its preview link',
      agentId => {
        const row = model.shapePublishedReport({ id: 'r1', agentId, findings: [] });
        const filters = model.parseReportFilters({ agent: agentId });
        const local = { sessionId: 's1', agentId, timestamp: 7 };
        return [
          row.agentId,
          filters.agent,
          model.reportMatches({ agentId }, filters, 'u'),
          model.reportDto({ id: 'r1', agentId, local }, 'u'),
          recordOf({ id: 'r1', agent_id: agentId }).agentId,
        ];
      },
    ],
  ];

  for (const [retired, current] of Object.entries(AGENT_ALIASES))
    for (const [entry, read] of ENTRY_POINTS)
      it(`Scenario: Given ${retired} at the ${entry}, then it is answered as ${current} and never echoed`, async () => {
        const answer = await read(retired);
        assert.deepEqual(answer, await read(current));
        assert.equal(JSON.stringify(answer).includes(retired), false);
      });

  it('Scenario: Given the alias table, then each retired id maps to a registered agent, is not one itself, and the Python twin is equal', () => {
    for (const [retired, current] of Object.entries(AGENT_ALIASES)) {
      assert.equal(Object.hasOwn(SKILL_MAP, retired), false, retired);
      assert.equal(Object.hasOwn(SKILL_MAP, current), true, current);
      assert.equal(isKnownAgentId(retired), true);
      assert.equal(canonicalAgentId(retired), current);
    }
    for (const value of ['appsec-code-reviewer', 'constructor', '__proto__', '', undefined])
      assert.equal(canonicalAgentId(value), value);
    assert.equal(isKnownAgentId('constructor'), false);
    // A stored-row query matches both ids (report-library-pg.cjs uses it for agent_id = ANY).
    for (const [retired, current] of Object.entries(AGENT_ALIASES))
      for (const id of [retired, current])
        assert.deepEqual(agentIdsMatching(id), [current, retired]);
    const python = fs.readFileSync(
      path.resolve(__dirname, '../../src/threatlint/skills.py'),
      'utf8',
    );
    const table = /^AGENT_ALIASES = MappingProxyType\(\{([^}]*)\}\)/m.exec(python);
    assert.ok(table, 'skills.py defines AGENT_ALIASES');
    assert.deepEqual(
      Object.fromEntries(
        [...table[1].matchAll(/"([\w-]+)":\s*"([\w-]+)"/g)].map(m => [m[1], m[2]]),
      ),
      { ...AGENT_ALIASES },
    );
  });

  it('Scenario: Given a ledger written before the rename, when its report is synced again, then it is a duplicate with the same finding ids and is shown under the current id', () => {
    const os = require('node:os');
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-alias-ledger-'));
    try {
      for (const [retired, current] of Object.entries(AGENT_ALIASES)) {
        const session = { id: 's1', repoPath: '/repo' };
        const before = createFindingIntelligenceStore();
        before.ingest(ingestionFromReport(stored(current), session));
        // Hashed as an earlier release hashed them, with the retired id as the source.
        const [ingestion] = before.snapshot().ingestions;
        const { repo, branch, commit, contentDigest, sourceId } = ingestion.provenance;
        assert.equal(
          ingestion.id,
          `in_${hash([repo.id, branch, commit, contentDigest, retired, sourceId])}`,
        );
        const [finding] = stored(current).findings;
        assert.equal(
          before.snapshot().findings[0].lineageId,
          `fl_${hash([repo.id, retired, finding.id, finding.fingerprint])}`,
        );
        // The file an earlier release wrote: the same hashed ids, with the retired id as the source.
        const file = path.join(directory, 'finding-intelligence.json');
        fs.writeFileSync(
          file,
          JSON.stringify(before.snapshot()).replaceAll(`"${current}"`, `"${retired}"`),
        );
        const written = fs.readFileSync(file, 'utf8');
        const after = createFindingIntelligenceStore({ directory });
        const result = after.ingest(ingestionFromReport(stored(retired), session));
        assert.equal(result.duplicate, true);
        assert.deepEqual(
          after.snapshot().findings.map(item => [item.id, item.lineageId, item.source]),
          before.snapshot().findings.map(item => [item.id, item.lineageId, current]),
        );
        assert.equal(JSON.stringify(after.snapshot()).includes(retired), false);
        assert.equal(fs.readFileSync(file, 'utf8'), written, 'the stored ledger is not rewritten');
      }
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it('Scenario: Given a renamed agent, then its finding fingerprints are hashed with its retired id, so a finding keeps one fingerprint across the rename', () => {
    for (const [retired, current] of Object.entries(AGENT_ALIASES)) {
      assert.equal(fingerprintAgentId(current), retired);
      const [finding] = parseReport(REVIEW, current).findings;
      const expected = crypto
        .createHash('sha256')
        .update(`${retired}|${finding.id}|${finding.title}|${finding.evidence.join('|')}`)
        .digest('hex')
        .slice(0, 20);
      assert.equal(finding.fingerprint, expected);
    }
    assert.equal(fingerprintAgentId('appsec-code-reviewer'), 'appsec-code-reviewer');
  });
});
