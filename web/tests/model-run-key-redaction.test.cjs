'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { inspect } = require('node:util');
const { createPipeline, runModel } = require('../lib/pipeline.cjs');
const { createConversations } = require('../lib/chat.cjs');
const { createTwoShellFleet, COLLECTION_SCHEMA } = require('../lib/two-shell-fleet.cjs');
const { createStore } = require('../lib/store.cjs');
const { loadPatched } = require('./helpers/patched-module.cjs');

const LIB = path.join(__dirname, '..', 'lib');

// A synthetic Gemini-shaped key: it matches none of the sk-, ghp_ or github_pat_ patterns, and it reaches the run
// from the server environment (GEMINI_API_KEY), never from the session, so no session-value redaction knows it.
const ENV_KEY = ['AIzaSyntheticGeminiKey', 'env', '0000000000000001'].join('-');
const REQUEST = { provider: 'gemini', model: 'gemini-synthetic-model' };
const REDACTED = '400 API key not valid: [REDACTED]';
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
  it('Scenario: Given an environment key the pattern does not match when the review run is rejected with it then the agent_error event shows it redacted', async () => {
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
    assert.equal(failure.message, REDACTED);
  });

  it('Scenario: Given an environment key the pattern does not match when the chat run is rejected with it then the chat_error event shows it redacted', async () => {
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
    assert.equal(failure.message, REDACTED);
  });

  it('Scenario: Given an environment key the pattern does not match when the fleet review run is rejected with it then job.analysis.error shows it redacted', async t => {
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
    assert.equal(job.analysis.error, REDACTED);
    assert.equal(job.error, REDACTED);
    assert.equal(JSON.stringify(job).includes(ENV_KEY), false);
  });
});

/** A provider-shaped failure: a named error with a status and a code whose body echoes the key. */
function providerError(key) {
  return Object.assign(new Error(`401 from gateway: ${key} rejected`), {
    name: 'ProviderError',
    status: 401,
    code: 'invalid_api_key',
  });
}

/** The real runModel with the HTTP adapters replaced, so the adapter path runs with no network. */
function adapterRunModel(rejection) {
  const fake = async () => {
    throw rejection;
  };
  const providers = require('../lib/providers.cjs');
  return loadPatched(path.join(LIB, 'pipeline.cjs'), [], {
    requires: {
      [path.join(LIB, 'providers.cjs')]: {
        ...providers,
        runClaude: fake,
        runOpenAi: fake,
        runResponses: fake,
      },
    },
  }).runModel;
}

const settings = key => ({
  provider: 'gemini',
  key,
  bearer: false,
  model: 'gemini-synthetic-model',
  baseUrl: 'https://gateway.example.test/v1',
});

describe('Feature: runModel replaces the resolved credential in a rejected run message', () => {
  for (const [route, run] of [
    [
      'the adapter path',
      (rejection, key) => adapterRunModel(rejection)({ settings: settings(key) }),
    ],
    [
      'the override path',
      (rejection, key) =>
        runModel({
          settings: settings(key),
          override: async () => {
            throw rejection;
          },
        }),
    ],
  ]) {
    it(`Scenario: Given ${route} when the run rejects with the key in its message then the same error keeps name, status and code and the message has [REDACTED]`, async () => {
      const rejection = providerError(ENV_KEY);
      const error = await run(rejection, ENV_KEY).then(
        () => assert.fail('the run should reject'),
        value => value,
      );
      assert.equal(error, rejection);
      assert.deepEqual(
        { name: error.name, status: error.status, code: error.code, message: error.message },
        {
          name: 'ProviderError',
          status: 401,
          code: 'invalid_api_key',
          message: '401 from gateway: [REDACTED] rejected',
        },
      );
    });
  }

  for (const [route, run] of [
    [
      'the adapter path',
      (rejection, key) => adapterRunModel(rejection)({ settings: settings(key) }),
    ],
    [
      'the override path',
      (rejection, key) =>
        runModel({
          settings: settings(key),
          override: async () => {
            throw rejection;
          },
        }),
    ],
  ]) {
    it(`Scenario: Given ${route} and an error whose stack was captured with the key in its message when the run rejects then the stack has [REDACTED] and no key`, async () => {
      const rejection = providerError(ENV_KEY);
      assert.equal(rejection.stack.includes(ENV_KEY), true);
      const error = await run(rejection, ENV_KEY).then(
        () => assert.fail('the run should reject'),
        value => value,
      );
      assert.equal(error, rejection);
      assert.equal(typeof error.stack, 'string');
      assert.equal(error.stack.includes(ENV_KEY), false);
      assert.equal(error.stack.includes('401 from gateway: [REDACTED] rejected'), true);
    });
  }

  it('Scenario: Given a resolved key shorter than 8 characters when the run rejects with it in its stack then the stack is unchanged', async () => {
    const rejection = providerError('k3y-abc');
    const stack = rejection.stack;
    await assert.rejects(
      runModel({
        settings: settings('k3y-abc'),
        override: async () => {
          throw rejection;
        },
      }),
      error => error === rejection && error.stack === stack,
    );
  });

  it('Scenario: Given an error whose stack is not a string when the run rejects with the key then the stack is left as it is', async () => {
    const rejection = providerError(ENV_KEY);
    Object.defineProperty(rejection, 'stack', { value: 42, writable: true, configurable: true });
    await assert.rejects(
      runModel({
        settings: settings(ENV_KEY),
        override: async () => {
          throw rejection;
        },
      }),
      error =>
        error === rejection &&
        error.stack === 42 &&
        error.message === '401 from gateway: [REDACTED] rejected',
    );
  });

  it('Scenario: Given a resolved key shorter than 8 characters when the run rejects with it then the message is unchanged', async () => {
    const rejection = providerError('k3y-abc');
    await assert.rejects(
      runModel({
        settings: settings('k3y-abc'),
        override: async () => {
          throw rejection;
        },
      }),
      error => error === rejection && error.message === '401 from gateway: k3y-abc rejected',
    );
  });

  it('Scenario: Given an error whose message is an inherited getter when the run rejects with the key then it is redacted', async () => {
    const rejection = new DOMException(`aborted with ${ENV_KEY}`, 'AbortError');
    await assert.rejects(
      runModel({
        settings: settings(ENV_KEY),
        override: async () => {
          throw rejection;
        },
      }),
      error =>
        error === rejection &&
        error.name === 'AbortError' &&
        error.message === 'aborted with [REDACTED]',
    );
  });
});

/** runModel through the override seam, rejecting with this error; resolves to the error it rejected with. */
const rejectedWith = (rejection, key = ENV_KEY) =>
  runModel({
    settings: settings(key),
    override: async () => {
      throw rejection;
    },
  }).then(
    () => assert.fail('the run should reject'),
    value => value,
  );

describe('Feature: runModel also cleans the errors a rejected run carries one level down', () => {
  it('Scenario: Given a rejection whose cause echoes the key in its message and stack when the run rejects then the same cause has both redacted and util.inspect shows no key', async () => {
    const cause = providerError(ENV_KEY);
    const rejection = new Error('request failed', { cause });
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.equal(error.cause, cause);
    assert.equal(cause.message, '401 from gateway: [REDACTED] rejected');
    assert.equal(cause.stack.includes(ENV_KEY), false);
    assert.equal(cause.stack.includes('401 from gateway: [REDACTED] rejected'), true);
    assert.equal(inspect(error).includes(ENV_KEY), false);
  });

  it('Scenario: Given an AggregateError whose errors each echo the key when the run rejects then each of them has its message and stack redacted', async () => {
    const errors = [providerError(ENV_KEY), new TypeError(`bad header ${ENV_KEY}`)];
    const rejection = new AggregateError(errors, 'every gateway failed');
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.deepEqual(
      error.errors.map(item => item.message),
      ['401 from gateway: [REDACTED] rejected', 'bad header [REDACTED]'],
    );
    for (const item of error.errors) assert.equal(item.stack.includes(ENV_KEY), false);
    assert.equal(inspect(error).includes(ENV_KEY), false);
  });

  it('Scenario: Given a resolved key shorter than 8 characters when the run rejects with it in a cause then the cause is unchanged', async () => {
    const cause = providerError('k3y-abc');
    const stack = cause.stack;
    await rejectedWith(new Error('request failed', { cause }), 'k3y-abc');
    assert.equal(cause.message, '401 from gateway: k3y-abc rejected');
    assert.equal(cause.stack, stack);
  });

  it('Scenario: Given a frozen cause that echoes the key when the run rejects then the cause is left as it is and the run still rejects with its own error, message redacted', async () => {
    const cause = Object.freeze(providerError(ENV_KEY));
    const rejection = new Error(`request failed for ${ENV_KEY}`, { cause });
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.equal(error.message, 'request failed for [REDACTED]');
    assert.equal(cause.message, `401 from gateway: ${ENV_KEY} rejected`);
  });
});

/** An error whose cause chain is depth errors long: the outermost wraps the next, the innermost echoes the key. */
function chain(depth) {
  let error = providerError(ENV_KEY);
  for (let level = depth - 1; level >= 0; level--)
    error = new Error(`wrapper at level ${level}`, { cause: error });
  return error;
}
const causeAt = (error, depth) => {
  for (let level = 0; level < depth; level++) error = error.cause;
  return error;
};

describe('Feature: runModel cleans what util.inspect prints of a rejected run where it can be changed', () => {
  it('Scenario: Given a frozen rejection that echoes the key and whose cause echoes it too when the run rejects then it rejects with that same error, left as it is, and the cause is cleaned', async () => {
    const cause = providerError(ENV_KEY);
    const rejection = Object.freeze(new Error(`request failed for ${ENV_KEY}`, { cause }));
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.equal(error.message, `request failed for ${ENV_KEY}`);
    assert.equal(cause.message, '401 from gateway: [REDACTED] rejected');
    assert.equal(inspect(cause).includes(ENV_KEY), false);
  });

  it('Scenario: Given a rejection whose cause is a string that echoes the key when the run rejects then the cause reads [REDACTED], stays non-enumerable, and util.inspect shows no key', async () => {
    const rejection = new Error('request failed', { cause: `gateway said ${ENV_KEY}` });
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.equal(error.cause, 'gateway said [REDACTED]');
    assert.equal(Object.getOwnPropertyDescriptor(error, 'cause').enumerable, false);
    assert.equal(inspect(error).includes(ENV_KEY), false);
  });

  it('Scenario: Given a rejection whose cause two levels down echoes the key when the run rejects then that cause has message and stack redacted and util.inspect shows no key', async () => {
    const rejection = chain(2);
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    const deep = causeAt(error, 2);
    assert.equal(deep.message, '401 from gateway: [REDACTED] rejected');
    assert.equal(deep.stack.includes(ENV_KEY), false);
    assert.equal(inspect(error).includes(ENV_KEY), false);
  });

  it('Scenario: Given a rejection whose cause is an AggregateError one of whose errors echoes the key when the run rejects then that error is cleaned and util.inspect of the rejection shows no key', async () => {
    const echoing = new TypeError(`bad header ${ENV_KEY}`);
    const aggregate = new AggregateError(
      [new Error('gateway timed out'), echoing],
      'every gateway failed',
    );
    const rejection = new Error('request failed', { cause: aggregate });
    assert.equal(inspect(rejection).includes(ENV_KEY), true);
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.equal(error.cause, aggregate);
    assert.equal(echoing.message, 'bad header [REDACTED]');
    assert.equal(echoing.stack.includes(ENV_KEY), false);
    assert.equal(inspect(error).includes(ENV_KEY), false);
  });

  it('Scenario: Given an AggregateError whose first error is frozen and whose second echoes the key when the run rejects then the first is left as it is and the second is cleaned', async () => {
    const frozen = Object.freeze(providerError(ENV_KEY));
    const second = new TypeError(`bad header ${ENV_KEY}`);
    const rejection = new AggregateError([frozen, second], 'every gateway failed');
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.equal(frozen.message, `401 from gateway: ${ENV_KEY} rejected`);
    assert.equal(second.message, 'bad header [REDACTED]');
    assert.equal(second.stack.includes(ENV_KEY), false);
    assert.equal(inspect(second).includes(ENV_KEY), false);
  });

  it('Scenario: Given a cause four levels down and another five levels down that echo the key when the run rejects then the fourth is cleaned and the fifth is left as it is', async () => {
    const four = await rejectedWith(chain(4));
    assert.equal(causeAt(four, 4).message, '401 from gateway: [REDACTED] rejected');
    assert.equal(inspect(four).includes(ENV_KEY), false);
    const five = await rejectedWith(chain(5));
    assert.equal(causeAt(five, 5).message, `401 from gateway: ${ENV_KEY} rejected`);
  });

  it('Scenario: Given a cause chain that loops back to the rejection when the run rejects then the run rejects with its own error and both are cleaned', async () => {
    const rejection = new Error(`outer ${ENV_KEY}`);
    const inner = new Error(`inner ${ENV_KEY}`, { cause: rejection });
    rejection.cause = inner;
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.deepEqual([error.message, inner.message], ['outer [REDACTED]', 'inner [REDACTED]']);
  });
});

// Scenarios named 'Defect, pinned as it is today:' record what runModel's comment says it leaves in place: a
// string entry of an AggregateError's errors is not cleaned, and a plain-object cause has its message, stack and
// cause strings cleaned but any other property (a response body) left as it is, so util.inspect still prints the
// key. They pin today's behaviour and are expected to change when it is fixed.
describe('Feature: what runModel leaves in a rejected run that util.inspect still prints', () => {
  it('Scenario: Defect, pinned as it is today: Given an AggregateError rejection whose errors hold a string that echoes the key when the run rejects then its message is clean but util.inspect still shows the key', async () => {
    const rejection = new AggregateError([`upstream said ${ENV_KEY}`], 'x');
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.equal(error.message, 'x');
    assert.deepEqual(error.errors, [`upstream said ${ENV_KEY}`]);
    assert.equal(inspect(error).includes(ENV_KEY), true);
  });

  it('Scenario: Defect, pinned as it is today: Given a rejection whose cause is a plain object with a body that echoes the key when the run rejects then its message is clean but util.inspect still shows the key', async () => {
    const rejection = new Error('x', { cause: { body: `bad key ${ENV_KEY}` } });
    const error = await rejectedWith(rejection);
    assert.equal(error, rejection);
    assert.equal(error.message, 'x');
    assert.equal(error.cause.body, `bad key ${ENV_KEY}`);
    assert.equal(inspect(error).includes(ENV_KEY), true);
  });
});
