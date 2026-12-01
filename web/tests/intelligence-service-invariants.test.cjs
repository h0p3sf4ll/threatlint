'use strict';

/*
 * Feature: the intelligence service keeps each ledger record inside its own workspace.
 *
 * These scenarios pin today's HTTP and MCP behaviour, messages and error order before the
 * finding-intelligence modules are decomposed. A scenario whose title starts "Divergence, pinned as it
 * is today:" records a difference between the transports that is the owner's to converge; one that starts
 * "Defect, pinned as it is today:" records a known gap that a later [behaviour] commit may close.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const express = require('express');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const {
  createFindingIntelligenceStore,
  normalizeIngestion,
} = require('../lib/finding-intelligence.cjs');
const { registerFindingIntelligenceRoutes } = require('../lib/routes/finding-intelligence.cjs');
const { createMcpServer } = require('../lib/mcp.cjs');

const SHOP = '/repos/shop';
const OTHER = '/repos/other';

function ingestion(overrides = {}) {
  return {
    repo: { id: SHOP, name: 'shop' },
    branch: 'main',
    commit: 'abc123',
    contentDigest: 'clean-digest',
    source: 'guard',
    sourceId: 'scan-1',
    observedAt: 1000,
    coverage: { status: 'partial', scope: 'SAST baseline' },
    findings: [
      {
        id: 'a',
        ruleId: 'missing-auth',
        fingerprint: 'stable-a',
        title: 'Missing authorization',
        severity: 'MEDIUM',
        path: 'api.js',
        line: 10,
        snippet: 'readObject(id)',
      },
    ],
    ...overrides,
  };
}
function verified(quote, extra = {}) {
  return {
    path: 'api.js',
    line: 10,
    quote,
    verification: 'verified',
    verificationMethod: 'Manual source and caller review in the bound revision',
    ...extra,
  };
}
const reviewInput = (extra = {}) => ({
  disposition: 'TRUE POSITIVE',
  reason: 'Source and caller demonstrate the missing control.',
  newEvidence: [verified('No ownership check precedes this read.')],
  basis: [{ claim: 'The route is reachable without ownership verification.', evidenceIds: [0] }],
  at: 2000,
  ...extra,
});

/** Three reviewed findings in the shop workspace, one saved chain, and the correlate input that made it. */
function chainStore(store = createFindingIntelligenceStore()) {
  const raw = ingestion().findings[0];
  store.ingest(
    ingestion({
      findings: [
        raw,
        { ...raw, id: 'b', fingerprint: 'stable-b', ruleId: 'leaked-id', title: 'Id', line: 20 },
        { ...raw, id: 'c', fingerprint: 'stable-c', ruleId: 'read', title: 'Read', line: 30 },
      ],
    }),
  );
  const findings = store.snapshot().findings.map((finding, index) =>
    store.review(
      finding.id,
      reviewInput({
        newEvidence: [
          verified(`Verified component ${index}.`, { line: (index + 1) * 10 }),
          verified(`Observed impact ${index}.`, { line: (index + 1) * 10, kind: 'impact' }),
        ],
      }),
    ),
  );
  const evidence = index =>
    findings[index].evidence.find(
      item => item.verification === 'verified' && item.kind === 'source',
    ).id;
  const input = {
    title: 'Reach and read another object',
    contributors: findings.map(finding => ({
      findingId: finding.id,
      role: 'vulnerability',
      rationale: 'Enables the next step.',
    })),
    links: [
      {
        prerequisite: findings[0].id,
        effect: findings[1].id,
        rationale: 'The route exposes the identifier.',
        evidenceIds: [evidence(0)],
      },
      {
        prerequisite: findings[1].id,
        effect: findings[2].id,
        rationale: 'The identifier reaches the object read.',
        evidenceIds: [evidence(1)],
      },
    ],
    impact: {
      severity: 'MEDIUM',
      description: 'Read one sensitive object with the disclosed identifier.',
      evidenceIds: [findings[2].evidence.find(item => item.kind === 'impact').id],
    },
    complexity: { level: 'moderate', rationale: 'Two requests.' },
    riskRationale: 'The terminal impact is a scoped disclosure.',
    coverage: 'Route, identifier response, and object read reviewed.',
    uncertainty: [],
    at: 3000,
  };
  const composite = store.correlate(input);
  return { store, findings, input, composite };
}

function temporaryDirectory(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'intelligence-service-'));
  t.after(() =>
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }),
  );
  return directory;
}
/** A store loaded from a ledger written by hand, as an edited or older file would be. */
function handEdited(t, state) {
  const directory = temporaryDirectory(t);
  fs.writeFileSync(path.join(directory, 'finding-intelligence.json'), JSON.stringify(state));
  return createFindingIntelligenceStore({ directory });
}
/** The chain's composite stays in shop, but its last contributor is moved to the other workspace. */
function foreignContributor(t) {
  const { store, findings, composite } = chainStore();
  const state = store.snapshot();
  state.findings.find(item => item.id === findings[2].id).provenance.repo.id = OTHER;
  return { intelligence: handEdited(t, state), findings, composite };
}
/** The chain's composite stays in shop, but its last contributor names a finding the ledger lacks. */
function missingContributor(t) {
  const { store, composite } = chainStore();
  const state = store.snapshot();
  state.composites.find(item => item.id === composite.id).contributors[2].findingId =
    'finding-not-in-ledger';
  return { intelligence: handEdited(t, state), composite };
}

function sessions(reports = {}) {
  return new Map([
    ['shop', { id: 'shop', repoPath: SHOP, reports: reports.shop || [] }],
    ['other', { id: 'other', repoPath: OTHER, reports: reports.other || [] }],
  ]);
}
async function http(t, intelligence, sessionMap = sessions()) {
  const app = express();
  app.use(express.json());
  registerFindingIntelligenceRoutes(app, { intelligence, store: { sessions: sessionMap } });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const reply = async response => ({ status: response.status, body: await response.json() });
  return {
    get: async url => reply(await fetch(`${base}${url}`)),
    post: async (url, body, raw) =>
      reply(
        await fetch(`${base}${url}`, {
          method: 'POST',
          ...(body === undefined && raw === undefined
            ? {}
            : {
                headers: { 'content-type': 'application/json' },
                body: raw === undefined ? JSON.stringify(body) : raw,
              }),
        }),
      ),
  };
}
async function mcp(t, intelligence, sessionMap = sessions()) {
  const server = createMcpServer({
    store: { sessions: sessionMap },
    intelligence,
    reports: { metadata: value => value, read: () => ({ findings: [] }) },
  });
  const client = new Client({ name: 'intelligence-service', version: '1' });
  const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
  t.after(async () => {
    await client.close();
    await server.close();
  });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  return async (name, args) => {
    const response = await client.callTool({ name, arguments: args });
    return response.isError
      ? { error: response.content[0].text }
      : { result: response.structuredContent.result };
  };
}
const notFound = { error: 'Finding not found in this workspace' };
const compositeNotFound = { error: 'Composite not found in this workspace' };

describe('Feature: composites are read only through their own workspace', () => {
  it('Scenario: Given a composite in shop when another workspace reads or previews it over HTTP then 404 names the composite', async t => {
    const { store, composite } = chainStore();
    const api = await http(t, store);
    assert.deepEqual(
      await api.get(`/api/intelligence/composites/${composite.id}?sessionId=other`),
      {
        status: 404,
        body: compositeNotFound,
      },
    );
    assert.deepEqual(
      await api.post(`/api/intelligence/composites/${composite.id}/servicenow-preview`, {
        sessionId: 'other',
      }),
      { status: 404, body: compositeNotFound },
    );
    const own = await api.get(`/api/intelligence/composites/${composite.id}?sessionId=shop`);
    assert.equal(own.status, 200);
    assert.equal(own.body.id, composite.id);
  });

  it('Scenario: Given a composite in shop when another workspace reads or previews it over MCP then the composite is not found', async t => {
    const { store, composite } = chainStore();
    const call = await mcp(t, store);
    const args = { sessionId: 'other', compositeId: composite.id };
    assert.deepEqual(await call('get_composite', args), compositeNotFound);
    assert.deepEqual(await call('preview_composite_servicenow', args), compositeNotFound);
  });

  it('Scenario: Given a hand-edited composite whose contributor belongs to another repo when MCP reads or previews it then the finding is not found', async t => {
    const { intelligence, composite } = foreignContributor(t);
    const call = await mcp(t, intelligence);
    const args = { sessionId: 'shop', compositeId: composite.id };
    assert.deepEqual(await call('get_composite', args), notFound);
    assert.deepEqual(await call('preview_composite_servicenow', args), notFound);
  });

  it('Scenario: Given a hand-edited composite whose contributor belongs to another repo when HTTP reads it then 404 names the finding and the composite is not returned', async t => {
    const { intelligence, composite } = foreignContributor(t);
    const api = await http(t, intelligence);
    const read = await api.get(`/api/intelligence/composites/${composite.id}?sessionId=shop`);
    assert.deepEqual(read, { status: 404, body: notFound });
  });

  it('Scenario: Given a hand-edited composite whose contributor belongs to another repo when HTTP previews it for ServiceNow then 404 names the finding and nothing is exported', async t => {
    const { intelligence, composite } = foreignContributor(t);
    const api = await http(t, intelligence);
    const preview = await api.post(
      `/api/intelligence/composites/${composite.id}/servicenow-preview`,
      { sessionId: 'shop' },
    );
    assert.deepEqual(preview, { status: 404, body: notFound });
  });

  it('Scenario: Given a hand-edited composite whose contributor is missing from the ledger when HTTP previews it for ServiceNow then 404 names the finding, not incomplete evidence', async t => {
    const { intelligence, composite } = missingContributor(t);
    const api = await http(t, intelligence);
    const preview = await api.post(
      `/api/intelligence/composites/${composite.id}/servicenow-preview`,
      { sessionId: 'shop' },
    );
    assert.deepEqual(preview, { status: 404, body: notFound });
  });

  it('Scenario: Given a hand-edited composite whose contributor is missing from the ledger when HTTP reads it then 404 names the finding and the composite is not returned', async t => {
    const { intelligence, composite } = missingContributor(t);
    const api = await http(t, intelligence);
    const read = await api.get(`/api/intelligence/composites/${composite.id}?sessionId=shop`);
    assert.deepEqual(read, { status: 404, body: notFound });
  });

  it('Scenario: Given a hand-edited composite whose contributor is missing from the ledger when MCP reads or previews it then the finding is not found', async t => {
    const { intelligence, composite } = missingContributor(t);
    const call = await mcp(t, intelligence);
    const args = { sessionId: 'shop', compositeId: composite.id };
    assert.deepEqual(await call('get_composite', args), notFound);
    assert.deepEqual(await call('preview_composite_servicenow', args), notFound);
  });

  it('Scenario: Given a composite whose contributors are all in shop when HTTP previews it for ServiceNow then every contributor is exported', async t => {
    const { store, composite } = chainStore();
    const api = await http(t, store);
    const preview = await api.post(
      `/api/intelligence/composites/${composite.id}/servicenow-preview`,
      { sessionId: 'shop' },
    );
    assert.equal(preview.status, 200);
    assert.equal(preview.body.related.length, 3);
    assert.deepEqual(
      preview.body.related.map(item => item.findingId),
      composite.contributors.map(node => node.findingId),
    );
  });
});

describe('Feature: the overview shows a chain only through its own workspace', () => {
  /** The saved chain's own repository is edited to the other workspace; its contributors stay in shop. */
  function foreignChain(t) {
    const { store, composite } = chainStore();
    const state = store.snapshot();
    state.composites.find(item => item.id === composite.id).provenance.repo.id = OTHER;
    return { intelligence: handEdited(t, state), composite };
  }

  it('Scenario: Given a saved chain hand-edited to record another workspace when shop reads its overview over HTTP, or syncs, then the chain is neither listed nor counted, and its findings still are', async t => {
    const { intelligence } = foreignChain(t);
    const api = await http(t, intelligence);
    const overview = await api.get('/api/intelligence/overview?sessionId=shop');
    assert.equal(overview.status, 200);
    assert.deepEqual(overview.body.composites, []);
    assert.equal(overview.body.chainSummary.current, 0);
    assert.equal(overview.body.findings.length, 3);
    const sync = await api.post('/api/intelligence/sync', { sessionId: 'shop' });
    assert.deepEqual(sync.body.overview.composites, []);
  });

  it('Scenario: Given a saved chain hand-edited to record another workspace when shop lists its findings over MCP then the chain is neither listed nor counted', async t => {
    const { intelligence } = foreignChain(t);
    const call = await mcp(t, intelligence);
    const { result } = await call('list_findings', { sessionId: 'shop' });
    assert.deepEqual(result.composites, []);
    assert.equal(result.chainSummary.current, 0);
    const section = await call('list_findings', { sessionId: 'shop', section: 'composites' });
    assert.deepEqual(section.result.items, []);
  });

  it('Scenario: Given a saved chain hand-edited to drop its recorded repository when shop reads its overview over HTTP then it answers exactly as for a finding hand-edited the same way', async t => {
    const { store, composite } = chainStore();
    const chainEdited = store.snapshot();
    delete chainEdited.composites.find(item => item.id === composite.id).provenance.repo;
    const findingEdited = store.snapshot();
    delete findingEdited.findings[0].provenance.repo;
    const read = async state =>
      (await http(t, handEdited(t, state))).get('/api/intelligence/overview?sessionId=shop');
    const forFinding = await read(findingEdited);
    assert.notEqual(forFinding.status, 200);
    assert.deepEqual(await read(chainEdited), forFinding);
  });

  it('Scenario: Given an unedited saved chain when shop reads its overview over HTTP and MCP then the chain is listed and counted', async t => {
    const { store, composite } = chainStore();
    const api = await http(t, store);
    const overview = await api.get('/api/intelligence/overview?sessionId=shop');
    assert.deepEqual(
      overview.body.composites.map(item => item.id),
      [composite.id],
    );
    assert.equal(overview.body.chainSummary.current, 1);
    const call = await mcp(t, store);
    const { result } = await call('list_findings', { sessionId: 'shop' });
    assert.deepEqual(
      result.composites.map(item => item.id),
      [composite.id],
    );
  });
});

describe('Feature: correlation and developer-risk previews take findings from one workspace', () => {
  function withForeignFinding() {
    const fixture = chainStore();
    fixture.store.ingest(ingestion({ repo: { id: OTHER }, sourceId: 'other-scan' }));
    fixture.foreignId = fixture.store
      .snapshot()
      .findings.find(item => item.provenance.repo.id === OTHER).id;
    return fixture;
  }

  it('Scenario: Divergence, pinned as it is today: Given a foreign contributor when HTTP correlates then 404 says the contributing finding is missing, and MCP says the finding is missing', async t => {
    const { store, input, foreignId } = withForeignFinding();
    const chain = {
      ...input,
      title: 'Cross-workspace chain',
      contributors: [input.contributors[0], { ...input.contributors[1], findingId: foreignId }],
    };
    const api = await http(t, store);
    assert.deepEqual(
      await api.post('/api/intelligence/composites', { ...chain, sessionId: 'shop' }),
      {
        status: 404,
        body: { error: 'Contributing finding not found in this workspace' },
      },
    );
    const call = await mcp(t, store);
    assert.deepEqual(
      await call('correlate_findings', { ...chain, sessionId: 'shop', confirm: true }),
      notFound,
    );
    assert.equal(store.snapshot().composites.length, 1);
  });

  /** The saved chain's last contributor is edited to name a finding of the other workspace; the input is unchanged. */
  function storedForeignChain(t) {
    const { store, input, composite, foreignId } = withForeignFinding();
    const state = store.snapshot();
    state.composites.find(item => item.id === composite.id).contributors[2].findingId = foreignId;
    return { intelligence: handEdited(t, state), input, composite, foreignId };
  }

  it('Scenario: Given a saved chain hand-edited to name a contributor from another workspace when HTTP correlates the same chain then 404 names the finding and the chain is not returned', async t => {
    const { intelligence, input } = storedForeignChain(t);
    const api = await http(t, intelligence);
    assert.deepEqual(
      await api.post('/api/intelligence/composites', { ...input, sessionId: 'shop' }),
      { status: 404, body: notFound },
    );
    assert.equal(intelligence.snapshot().composites.length, 1);
  });

  it('Scenario: Given a saved chain hand-edited to name a contributor from another workspace when MCP correlate_findings is called with the same chain then the finding is not found', async t => {
    const { intelligence, input } = storedForeignChain(t);
    const call = await mcp(t, intelligence);
    assert.deepEqual(
      await call('correlate_findings', { ...input, sessionId: 'shop', confirm: true }),
      notFound,
    );
    assert.equal(intelligence.snapshot().composites.length, 1);
  });

  it('Scenario: Given a saved chain hand-edited to record another workspace, its contributors still in shop, when HTTP and MCP correlate the same chain then each answers 404 naming the composite, as a read of it does, and nothing is written', async t => {
    const { store, input, composite } = chainStore();
    const state = store.snapshot();
    state.composites.find(item => item.id === composite.id).provenance.repo.id = OTHER;
    const intelligence = handEdited(t, state);
    const api = await http(t, intelligence);
    assert.deepEqual(
      await api.post('/api/intelligence/composites', { ...input, sessionId: 'shop' }),
      { status: 404, body: compositeNotFound },
    );
    assert.deepEqual(await api.get(`/api/intelligence/composites/${composite.id}?sessionId=shop`), {
      status: 404,
      body: compositeNotFound,
    });
    const call = await mcp(t, intelligence);
    assert.deepEqual(
      await call('correlate_findings', { ...input, sessionId: 'shop', confirm: true }),
      compositeNotFound,
    );
    assert.deepEqual(intelligence.snapshot(), handEdited(t, state).snapshot());
  });

  it('Scenario: Given a saved chain hand-edited to drop its recorded repository when HTTP and MCP correlate the same chain then each answers exactly as a read of it answers', async t => {
    const { store, input, composite } = chainStore();
    const state = store.snapshot();
    delete state.composites.find(item => item.id === composite.id).provenance.repo;
    const intelligence = handEdited(t, state);
    const api = await http(t, intelligence);
    const read = await api.get(`/api/intelligence/composites/${composite.id}?sessionId=shop`);
    assert.notEqual(read.status, 200);
    assert.deepEqual(
      await api.post('/api/intelligence/composites', { ...input, sessionId: 'shop' }),
      read,
    );
    const call = await mcp(t, intelligence);
    const mcpRead = await call('get_composite', { sessionId: 'shop', compositeId: composite.id });
    assert.ok(mcpRead.error);
    assert.deepEqual(
      await call('correlate_findings', { ...input, sessionId: 'shop', confirm: true }),
      mcpRead,
    );
  });

  it('Scenario: Given a chain whose contributors are all in shop when HTTP and MCP correlate it then the chain is returned', async t => {
    const { store, input, composite } = chainStore();
    const api = await http(t, store);
    const response = await api.post('/api/intelligence/composites', {
      ...input,
      sessionId: 'shop',
    });
    assert.equal(response.status, 201);
    assert.equal(response.body.id, composite.id);
    const call = await mcp(t, store);
    const { result } = await call('correlate_findings', {
      ...input,
      sessionId: 'shop',
      confirm: true,
    });
    assert.equal(result.id, composite.id);
  });

  it('Scenario: Given malformed contributors when HTTP correlates then the loop reports today’s status and text', async t => {
    const { store } = chainStore();
    const api = await http(t, store);
    const correlate = contributors =>
      api.post('/api/intelligence/composites', { sessionId: 'shop', contributors });
    assert.deepEqual(await correlate({}), {
      status: 400,
      body: { error: 'object is not iterable (cannot read property Symbol(Symbol.iterator))' },
    });
    assert.deepEqual(await correlate([null]), {
      status: 400,
      body: { error: "Cannot read properties of null (reading 'findingId')" },
    });
    assert.deepEqual(await correlate('ab'), {
      status: 404,
      body: { error: 'Contributing finding not found in this workspace' },
    });
  });

  it('Scenario: Divergence, pinned as it is today: Given a foreign finding id when HTTP previews developer risk then it is excluded as unknown, and MCP refuses it', async t => {
    const { store, foreignId } = withForeignFinding();
    const input = {
      optIn: true,
      subject: 'Private subject',
      observedChangeCount: 10,
      observations: [
        {
          findingId: foreignId,
          introduced: true,
          introductionEvidenceIds: [],
          exposure: 'unknown',
        },
      ],
    };
    const api = await http(t, store);
    const preview = await api.post('/api/intelligence/developer-risk-preview', {
      ...input,
      sessionId: 'shop',
    });
    assert.equal(preview.status, 200);
    assert.deepEqual(preview.body.excluded, [{ findingId: foreignId, reason: 'Unknown finding' }]);
    const call = await mcp(t, store);
    assert.deepEqual(
      await call('preview_developer_risk', { ...input, sessionId: 'shop' }),
      notFound,
    );
  });
});

describe('Feature: a record is looked up before the workspace session is resolved', () => {
  it('Scenario: Given an unknown id and an unknown session when HTTP reads then the record error wins; given a known id then the session error is reported', async t => {
    const { store, findings, composite } = chainStore();
    const api = await http(t, store);
    assert.deepEqual(await api.get('/api/intelligence/findings/fi_unknown?sessionId=missing'), {
      status: 404,
      body: notFound,
    });
    assert.deepEqual(await api.get('/api/intelligence/composites/cc_unknown?sessionId=missing'), {
      status: 404,
      body: compositeNotFound,
    });
    const session = { status: 404, body: { error: 'Select an existing workspace session' } };
    assert.deepEqual(
      await api.get(`/api/intelligence/findings/${findings[0].id}?sessionId=missing`),
      session,
    );
    assert.deepEqual(
      await api.get(`/api/intelligence/composites/${composite.id}?sessionId=missing`),
      session,
    );
  });

  it('Scenario: Given an unknown id and an unknown session when MCP reads or reviews then the record error wins; given a known id then the workspace error is reported', async t => {
    const { store, findings, composite } = chainStore();
    const call = await mcp(t, store);
    const missing = { sessionId: 'missing' };
    assert.deepEqual(await call('get_finding', { ...missing, findingId: 'fi_unknown' }), notFound);
    assert.deepEqual(
      await call('review_finding', {
        ...missing,
        findingId: 'fi_unknown',
        confirm: true,
        review: reviewInput(),
      }),
      notFound,
    );
    assert.deepEqual(
      await call('get_composite', { ...missing, compositeId: 'cc_unknown' }),
      compositeNotFound,
    );
    const workspace = { error: 'Workspace not found in this profile' };
    assert.deepEqual(
      await call('get_finding', { ...missing, findingId: findings[0].id }),
      workspace,
    );
    assert.deepEqual(
      await call('review_finding', {
        ...missing,
        findingId: findings[0].id,
        confirm: true,
        review: reviewInput(),
      }),
      workspace,
    );
    assert.deepEqual(
      await call('get_composite', { ...missing, compositeId: composite.id }),
      workspace,
    );
  });

  it('Scenario: Given a finding in shop when another workspace reads, reviews or resolves it then the response text names the finding', async t => {
    const { store, findings } = chainStore();
    const id = findings[0].id;
    const api = await http(t, store);
    assert.deepEqual(await api.get(`/api/intelligence/findings/${id}?sessionId=other`), {
      status: 404,
      body: notFound,
    });
    assert.deepEqual(
      await api.post(`/api/intelligence/findings/${id}/reviews`, { sessionId: 'other' }),
      { status: 404, body: notFound },
    );
    const call = await mcp(t, store);
    assert.deepEqual(
      await call('review_finding', {
        sessionId: 'other',
        findingId: id,
        confirm: true,
        review: reviewInput(),
      }),
      notFound,
    );
    const { disposition, ...resolution } = reviewInput();
    assert.deepEqual(
      await call('resolve_findings', {
        sessionId: 'other',
        findingIds: [id],
        confirm: true,
        review: resolution,
      }),
      notFound,
    );
    assert.deepEqual(await call('get_finding', { sessionId: 'other', findingId: id }), notFound);
  });
});

describe('Feature: HTTP resolve checks the session, the confirmation, the count and then the scope', () => {
  it('Scenario: Given each malformed resolve request when posted then the first failing check answers', async t => {
    const { store, findings } = chainStore();
    const api = await http(t, store);
    const resolve = body => api.post('/api/intelligence/findings/resolve', body);
    const many = Array.from({ length: 101 }, (_, index) => `fi_foreign_${index}`);
    assert.deepEqual(await resolve({ sessionId: 'missing', findingIds: many }), {
      status: 404,
      body: { error: 'Select an existing workspace session' },
    });
    assert.deepEqual(await resolve({ sessionId: 'shop', findingIds: many }), {
      status: 400,
      body: { error: 'Confirm resolution of the selected findings' },
    });
    assert.deepEqual(await resolve({ sessionId: 'shop', confirm: true, findingIds: many }), {
      status: 400,
      body: { error: 'Select between 1 and 100 findings' },
    });
    assert.deepEqual(
      await resolve({
        sessionId: 'shop',
        confirm: true,
        findingIds: [findings[0].id, findings[0].id],
      }),
      { status: 400, body: { error: 'Select between 1 and 100 unique findings' } },
    );
    assert.deepEqual(await resolve({ sessionId: 'shop', confirm: true, findingIds: [5] }), {
      status: 404,
      body: notFound,
    });
  });
});

describe('Feature: HTTP imports bind the body to the selected workspace', () => {
  it('Scenario: Given no body or an array body when an ingestion is posted then today’s status and text are returned', async t => {
    const store = createFindingIntelligenceStore();
    const api = await http(t, store);
    assert.deepEqual(await api.post('/api/intelligence/ingestions?sessionId=shop'), {
      status: 400,
      body: { error: 'source is required' },
    });
    assert.deepEqual(await api.post('/api/intelligence/ingestions?sessionId=shop', [1, 2]), {
      status: 400,
      body: { error: 'source is required' },
    });
    assert.equal(store.snapshot().ingestions.length, 0);
  });
});

describe('Feature: syncing saved reports reports failures per transport', () => {
  const long = 'x'.repeat(600);
  const failing = id => ({
    id,
    get findings() {
      throw new Error(long);
    },
  });
  const good = { id: 'good', agentId: 'guard', timestamp: 1000, findings: [] };

  it('Scenario: Divergence, pinned as it is today: Given failing reports when HTTP syncs then every error is returned in full with the overview', async t => {
    const store = createFindingIntelligenceStore();
    const reports = [good, failing('bad-1'), { id: 'bad-2', timestamp: 1000, findings: [{}] }];
    const api = await http(t, store, sessions({ shop: reports }));
    const response = await api.post('/api/intelligence/sync', { sessionId: 'shop' });
    assert.equal(response.status, 200);
    assert.deepEqual(Object.keys(response.body), ['imported', 'duplicates', 'errors', 'overview']);
    assert.equal(response.body.imported, 1);
    assert.deepEqual(response.body.errors, [
      { reportId: 'bad-1', error: long },
      { reportId: 'bad-2', error: 'finding title is required' },
    ]);
    assert.equal(response.body.overview.observations.length, 1);
  });

  it('Scenario: Divergence, pinned as it is today: Given 101 failing reports when MCP syncs then 100 errors of 500 characters, the count and the truncation flag are returned', async t => {
    const store = createFindingIntelligenceStore();
    const reports = Array.from({ length: 101 }, (_, index) => failing(`bad-${index}`));
    const call = await mcp(t, store, sessions({ shop: [good, ...reports] }));
    const { result } = await call('sync_reports', { sessionId: 'shop', confirm: true });
    assert.equal(result.imported, 1);
    assert.equal(result.errors.length, 100);
    assert.deepEqual(result.errors[0], { reportId: 'bad-0', error: long.slice(0, 500) });
    assert.equal(result.errorCount, 101);
    assert.equal(result.errorsTruncated, true);
    assert.deepEqual(
      await call('sync_reports', { sessionId: 'shop', confirm: true, reportIds: ['nope'] }),
      { error: 'Report not found in this workspace' },
    );
    const one = await call('sync_reports', {
      sessionId: 'shop',
      confirm: true,
      reportIds: ['bad-0'],
    });
    assert.deepEqual(Object.keys(one.result), ['imported', 'duplicates', 'errors']);
  });
});

describe('Feature: an ingestion reports its first invalid field in a fixed order', () => {
  it('Scenario: Given two invalid fields when normalised then provenance, time, the findings array and coverage are checked in that order', () => {
    assert.throws(() => normalizeIngestion(ingestion({ findings: {}, coverage: { scope: 7 } })), {
      message: 'An ingestion accepts at most 10000 findings',
    });
    assert.throws(() => normalizeIngestion(ingestion({ observedAt: 'never', findings: {} })), {
      message: 'Invalid observation timestamp',
    });
    assert.throws(() => normalizeIngestion(ingestion({ branch: 7, source: undefined })), {
      message: 'Invalid branch',
    });
    assert.throws(() => normalizeIngestion(ingestion({ coverage: { scope: 7 }, findings: [{}] })), {
      message: 'Invalid coverage scope',
    });
  });
});

describe('Feature: re-observing a finding merges into the stored record', () => {
  it('Scenario: Given a stored legacy finding without observations when it is observed again then a first observation is synthesised before the new one', t => {
    const seed = createFindingIntelligenceStore();
    seed.ingest(ingestion());
    const state = seed.snapshot();
    delete state.findings[0].observations;
    const store = handEdited(t, state);
    store.ingest(ingestion({ sourceId: 'scan-2', observedAt: 2000 }));
    const [finding] = store.snapshot().findings;
    assert.deepEqual(finding.observations, [
      {
        ingestionId: state.ingestions[0].id,
        at: 1000,
        severity: 'MEDIUM',
        confidence: 'UNSPECIFIED',
        reportedDisposition: 'OPEN',
      },
      {
        ingestionId: store.snapshot().ingestions[1].id,
        at: 2000,
        severity: 'MEDIUM',
        confidence: 'UNSPECIFIED',
        reportedDisposition: 'OPEN',
      },
    ]);
  });

  it('Scenario: Given the same finding twice in one ingestion when stored then one finding has one observation id and two observations', () => {
    const store = createFindingIntelligenceStore();
    const raw = ingestion().findings[0];
    store.ingest(ingestion({ findings: [raw, { ...raw }] }));
    const { findings, ingestions } = store.snapshot();
    assert.equal(findings.length, 1);
    assert.deepEqual(findings[0].observationIds, [ingestions[0].id]);
    assert.equal(findings[0].observations.length, 2);
    assert.deepEqual(ingestions[0].findingIds, [findings[0].id]);
  });

  it('Scenario: Given stored evidence edited by hand when the same evidence id is observed again then it keeps its position and takes the newer value', t => {
    const seed = createFindingIntelligenceStore();
    const raw = ingestion().findings[0];
    const twoItems = {
      ...raw,
      evidence: [
        { path: 'api.js', line: 10, quote: 'first' },
        { path: 'api.js', line: 11, quote: 'second' },
      ],
    };
    seed.ingest(ingestion({ findings: [twoItems] }));
    const state = seed.snapshot();
    const [first, second] = state.findings[0].evidence;
    first.quote = 'edited by hand';
    state.findings[0].evidence = [
      first,
      { ...second, id: 'ev_hand_added', quote: 'hand added' },
      second,
    ];
    // Evidence ids include the ingestion's provenance, so only the same source revision can repeat
    // them: drop its ingestion record so that the identical import is not refused as a duplicate.
    state.ingestions = [];
    const store = handEdited(t, state);
    store.ingest(ingestion({ findings: [twoItems] }));
    const evidence = store.snapshot().findings[0].evidence;
    assert.deepEqual(
      evidence.map(item => item.id),
      [first.id, 'ev_hand_added', second.id],
    );
    assert.equal(evidence[0].quote, 'first');
  });
});
