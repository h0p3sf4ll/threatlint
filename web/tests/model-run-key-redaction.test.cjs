'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createPipeline } = require('../lib/pipeline.cjs');
const { createConversations } = require('../lib/chat.cjs');
const { createTwoShellFleet, COLLECTION_SCHEMA } = require('../lib/two-shell-fleet.cjs');
const { createStore } = require('../lib/store.cjs');

// A synthetic Gemini-shaped key: it matches none of the sk-, ghp_ or github_pat_ patterns, and it reaches the run
// from the server environment (GEMINI_API_KEY), never from the session, so no session-value redaction knows it.
const ENV_KEY = ['AIzaSyntheticGeminiKey', 'env', '0000000000000001'].join('-');
const REQUEST = { provider: 'gemini', model: 'gemini-synthetic-model' };
const saved = {};
let root;

before(() => {
  for (const name of ['GEMINI_API_KEY', 'GOOGLE_API_KEY']) saved[name] = process.env[name];
  process.env.GEMINI_API_KEY = ENV_KEY;
  delete process.env.GOOGLE_API_KEY;
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-key-redaction-'));
});
after(() => {
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

/** A recording fake adapter that rejects the way a provider or gateway does: its error body echoes the key. */
function echoingAdapter(calls) {
  return async args => {
    calls.push({ provider: args.provider, key: args.key });
    throw new Error(`400 API key not valid: ${args.key}`);
  };
}

function repository(name) {
  const repoPath = path.join(root, name);
  fs.mkdirSync(repoPath, { recursive: true });
  fs.writeFileSync(path.join(repoPath, 'app.js'), 'module.exports = 1;\n');
  return repoPath;
}

const reports = {
  save: async () => {
    throw new Error('a failed run saves no report');
  },
  metadata: report => report,
};

describe('Feature: a failed model run never shows the key it was given', () => {
  it('Scenario: Given an environment key the pattern does not match when the review run is rejected with it then the agent_error event carries it', async () => {
    const calls = [];
    const session = { id: 'session', repoPath: repository('pipeline') };
    const pipeline = createPipeline({
      sessions: { get: id => (id === session.id ? session : null) },
      reports,
      override: echoingAdapter(calls),
      integrations: { semgrepVersion: async () => 'fixture-semgrep' },
    });
    const events = [];
    const status = await pipeline.run(
      { ...REQUEST, sessionId: session.id, agentIds: ['appsec-threat-modeler'] },
      event => events.push(event),
      new AbortController(),
    );
    assert.equal(status, 'error');
    assert.deepEqual(calls[0], { provider: 'gemini', key: ENV_KEY });
    const failure = events.find(event => event.type === 'agent_error');
    // Defect, pinned as it is today: redact() replaces only sk-, ghp_ and github_pat_ shapes, so the
    // environment key the provider echoed reaches the event unredacted.
    assert.equal(failure.message, `400 API key not valid: ${ENV_KEY}`);
  });

  it('Scenario: Given an environment key the pattern does not match when the chat run is rejected with it then the chat_error event carries it', async () => {
    const calls = [];
    const session = { id: 'session', repoPath: repository('chat') };
    const chat = createConversations({
      store: { sessions: new Map([[session.id, session]]), directory: null },
      reports: {},
      runtime: {},
      override: echoingAdapter(calls),
    });
    const events = [];
    await chat.ask(
      { ...REQUEST, sessionId: session.id, question: 'Why is this risky?' },
      event => events.push(event),
      new AbortController().signal,
    );
    assert.deepEqual(calls[0], { provider: 'gemini', key: ENV_KEY });
    const failure = events.at(-1);
    assert.equal(failure.type, 'chat_error');
    // Defect, pinned as it is today: the chat error goes through the same pattern-only redact().
    assert.equal(failure.message, `400 API key not valid: ${ENV_KEY}`);
  });

  it('Scenario: Given an environment key the pattern does not match when the fleet review run is rejected with it then job.analysis.error carries it', async t => {
    const calls = [];
    const store = createStore(null);
    const pipeline = createPipeline({
      sessions: store.sessions,
      reports,
      override: echoingAdapter(calls),
      integrations: { semgrepVersion: async () => 'fixture-semgrep' },
    });
    const sources = { list: async () => [{ id: 'github-1', provider: 'github', account: 'acme' }] };
    Object.defineProperty(sources, 'credentialFor', {
      enumerable: false,
      value: async () => ({ provider: 'github', token: 'ghs_syntheticKeyRedactionToken0000001' }),
    });
    const collected = {
      provider: 'github',
      repository: 'acme/web',
      branch: 'main',
      commit: '',
      status: 'collected',
      files: ['package.json'],
    };
    const runner = async args => {
      const summary = { targets: 1, collected: 1, notApplicable: 0, errors: 0, files: 1, bytes: 2 };
      const index = { schema: COLLECTION_SCHEMA, summary, results: [collected], notes: [] };
      fs.writeFileSync(args[args.indexOf('--output') + 1], JSON.stringify(index));
      return { code: 0, stdout: '', stderr: '' };
    };
    const tmpdir = fs.mkdtempSync(path.join(root, 'fleet-'));
    const fleet = createTwoShellFleet({
      sources,
      store,
      pipeline,
      integrations: { twoShellCli: runner, tmpdir },
    });
    t.after(() => fleet.close());
    const { id } = await fleet.start({ ...REQUEST, connections: [{ connectionId: 'github-1' }] });
    let job = fleet.get(id);
    for (let round = 0; round < 2000 && job.status === 'running'; round++) {
      await new Promise(resolve => setImmediate(resolve));
      job = fleet.get(id);
    }
    assert.equal(job.status, 'failed');
    assert.deepEqual(calls[0], { provider: 'gemini', key: ENV_KEY });
    // Defect, pinned as it is today: the fleet strips keys typed into the session by value, but this key
    // came from the environment, so job.analysis.error and job.error both show it.
    assert.equal(job.analysis.error, `400 API key not valid: ${ENV_KEY}`);
    assert.equal(job.error, `400 API key not valid: ${ENV_KEY}`);
  });
});
