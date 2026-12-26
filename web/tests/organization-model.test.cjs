'use strict';

/**
 * Feature: reviews and conversations with the model of the open organization, through the whole Workbench
 * (web/lib/organization-model.cjs, and every runner that takes provider 'organization'). The key goes to
 * the model it is for and nowhere else: helpers/organization-workbench.cjs searches every answer, log line
 * and database request for it, and `run` here the events and the files of this computer. This computer has
 * keys of its own in its environment, and none of them may ever stand in for the organization's.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const { convertToPdf } = require('./helpers/pdf.cjs');
const { fixture } = require('./helpers/avit-batch-fixture.cjs');
const { scanners } = require('./helpers/scanner-batch-fixture.cjs');
const { OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { callName } = require('./helpers/supabase-orgs-fake.cjs');
const { credentialService, noService } = require('./helpers/credential-service.cjs');
const { MARKER, CLAUDE, inAcme } = require('./helpers/organization-workbench.cjs');
const { reviewSemgrepAvit } = require('../lib/scan-import.cjs');

const PERSONAL = 'personal-key-of-this-computer';
const ENVIRONMENT = {
  ...{ ANTHROPIC_API_KEY: PERSONAL, ANTHROPIC_BASE_URL: 'https://personal.example' },
  ...{ OPENAI_API_KEY: PERSONAL, THREATLINT_DOJO_URL: 'https://dojo.example.test' },
  THREATLINT_DOJO_TOKEN: 'synthetic',
};
const ANTHROPIC = 'https://api.anthropic.com';
const AGENT = 'appsec-code-reviewer';
const REPORT =
  '# Code review\n\n### [CR-001] SQL injection\n- Severity: HIGH\nEvidence: api.js:1\n';
const STATUS = '/api/organization-model';
// What a page may still send with it: none of it is used.
const ORGANIZATION = { provider: 'organization', apiKey: PERSONAL, model: 'own', effort: 'low' };

/**
 * Acme with a chosen model and a Workbench of an analyst; calls is what the models were asked.
 * `answer` is what a model does. run(message) answers the events of one socket action.
 */
async function analystIn(
  t,
  {
    role = 'analyst',
    answer = () => REPORT,
    model = { useForOrganization: true },
    ...options
  } = {},
) {
  const calls = [];
  const servicenow = fixture(t);
  const dojo = scanners(servicenow);
  const here = await inAcme(t, 'administrator', {
    env: ENVIRONMENT,
    runProvider: async args => {
      calls.push(args);
      if (/(servicenow-AVIT|defectdojo-DOJO)/.test(args.userMessage)) return dojo.model(args);
      return answer(args);
    },
    integrations: { convertToPdf, semgrepVersion: async () => '1.99.0', threatlintCli: dojo.cli },
    ...options,
  });
  const saved = model && (await here.saveModel(model)).body;
  const as = async to => {
    here.project.member(here.acme, OCTOCAT, to);
    await here.harness.api('/api/shared-library/organizations/refresh', { now: true });
  };
  if (role !== 'administrator') await as(role);
  // A viewer opens none.
  const { sessionId } =
    role === 'viewer' ? {} : await here.harness.createWorkspace('api', { 'api.js': 'run(text)\n' });
  const socket = await here.harness.connect();
  const run = async message => {
    const events = await here.harness.run(socket, { organization: here.acme.id, ...message });
    assert.equal(JSON.stringify(events).includes(MARKER), false, 'the key is in no event');
    return events;
  };
  here.served.length = 0;
  return {
    ...{ ...here, calls, saved, as, run, sessionId, servicenow: servicenow.message.servicenow },
    connection: saved?.connections?.find(({ kind }) => kind === 'model'),
    review: message => run({ action: 'run_pipeline', sessionId, agentIds: [AGENT], ...message }),
    status: async () => (await here.api(STATUS)).body,
  };
}
const used = ({ calls }) =>
  calls.map(({ provider, key, baseUrl, model, effort }) => [provider, key, baseUrl, model, effort]);
const THEIRS = ['claude', MARKER, ANTHROPIC, CLAUDE.model, ''];
const opened = ({ served }) =>
  served.filter(({ action }) => action === 'open').map(({ purpose }) => purpose);
const filesUnder = directory =>
  fs
    .readdirSync(directory, { withFileTypes: true, recursive: true })
    .filter(entry => entry.isFile())
    .map(entry => path.join(entry.parentPath, entry.name));
const importOf = ({ api, acme }, change) =>
  api('/api/scan-import', {
    filename: 'invicti.json',
    content: fs
      .readFileSync(path.join(__dirname, 'fixtures', 'scan-import', 'invicti.json'))
      .toString('base64'),
    organization: acme.id,
    ...change,
  });

/** Each way to use a model: what it sends, and the purpose the key is opened for. */
const SURFACES = [
  ['a review', here => here.review(ORGANIZATION), 'review'],
  [
    'a conversation',
    here =>
      here.run({ action: 'chat', question: 'Why?', sessionId: here.sessionId, ...ORGANIZATION }),
    'chat',
  ],
  [
    'a scanner review set',
    here =>
      here.run({
        action: 'run_scanner_batch',
        tool: 'dojo',
        references: 'DOJO-1',
        ...ORGANIZATION,
      }),
    'review',
  ],
  [
    'an AVIT review set',
    here =>
      here.run({
        ...{ action: 'run_avit_batch', avits: 'AVIT1000001', servicenow: here.servicenow },
        ...ORGANIZATION,
      }),
    'review',
  ],
];

describe('Feature: a member uses the organization model', () => {
  for (const [what, start, purpose] of SURFACES)
    it(`Scenario: Given a chosen model, when an analyst starts ${what} with it, then it runs with the key, address and model of Acme alone, and nothing on this computer keeps the key`, async t => {
      const here = await analystIn(t);
      const events = await start(here);
      assert.ok(here.calls.length > 0, JSON.stringify(events.at(-1)));
      for (const call of used(here)) assert.deepEqual(call, THEIRS);
      assert.deepEqual([...new Set(opened(here))], [purpose]);
      for (const file of filesUnder(here.harness.root))
        assert.equal(fs.readFileSync(file).includes(MARKER), false, file);
    });

  it('Scenario: Given a scan report, when an analyst imports it with the organization model, then the saved job says whose model it was and not the key', async t => {
    const here = await analystIn(t);
    const created = await importOf(here, ORGANIZATION);
    assert.equal(created.status, 201, JSON.stringify(created.body));
    await here.harness.workbench.scanImports.idle();
    const { body } = await here.api(`/api/scan-import/${created.body.id}`);
    assert.deepEqual(
      [body.model.provider, body.model.model, body.model.organization],
      ['claude', CLAUDE.model, true],
    );
    assert.ok(here.calls.length > 0);
    for (const call of used(here)) assert.deepEqual(call, THEIRS);
    for (const file of filesUnder(here.harness.root))
      assert.equal(fs.readFileSync(file).includes(MARKER), false, file);
  });

  it('Scenario: Given an own choice, when each kind of work is started, then it runs with what the person sent, and the organization’s key is not opened', async t => {
    const here = await analystIn(t);
    const own = { ...ORGANIZATION, provider: 'claude', apiKey: 'typed-session-key' };
    for (const [, start] of SURFACES) await start({ ...here, ...wrap(here, own) });
    await importOf(here, own);
    await here.harness.workbench.scanImports.idle();
    assert.ok(here.calls.length >= SURFACES.length);
    for (const [provider, key, , model] of used(here))
      assert.deepEqual([provider, key, model], ['claude', 'typed-session-key', 'own']);
    assert.deepEqual(opened(here), []);
  });
  const wrap = (here, own) => ({
    review: () => here.review(own),
    run: message => here.run({ ...message, ...own }),
  });
});

describe('Feature: the organization model fails closed', () => {
  const fails = name => here => {
    here.stub.failures[callName(`threatlint_${name}`)] = () => ({ status: 503, body: {} });
  };
  let service;
  for (const [what, options, prepare, text] of [
    ['no model chosen', { model: {} }, null, /Acme has no model yet\. An administrator of Acme/],
    [
      'the choice cleared since',
      {},
      here =>
        here.alice('threatlint_set_organization_model', {
          ...{ p_integration: null, p_from: here.saved.organizationModel.id },
        }),
      /Acme has no model yet/,
    ],
    [
      'its connection removed',
      { role: 'administrator' },
      here => here.remove(here.connection.id),
      /no model yet/,
    ],
    [
      'a library without migration 0009',
      {},
      here => {
        here.project.organizationModels = null;
      },
      /This library cannot choose an organization model yet/,
    ],
    [
      'a key that does not open',
      {},
      here =>
        here.aliceSaves(
          { provider: 'claude', name: 'Anthropic key', fields: { model: CLAUDE.model } },
          { apiKey: here.sealed },
          { id: here.connection.id, from: 1 },
        ),
      /An administrator has to enter it again/,
    ],
    [
      'a credential service that is gone',
      {
        service: async fetchImpl => {
          service = await credentialService(fetchImpl);
          return request => service(request);
        },
      },
      async () => {
        service = await noService();
      },
      /credential service is not set up/,
    ],
    ['a library that cannot list', {}, fails('integrations'), /library/i],
    ['a library that cannot tell the choice', {}, fails('organization_model'), /library/i],
    [
      'a role that may not start work',
      {},
      here => here.as('viewer'),
      /viewer in Acme|does not allow this/,
    ],
    [
      'a demotion this computer has not heard of',
      {},
      here => here.project.member(here.acme, OCTOCAT, 'viewer'),
      /Your role in Acme does not allow this/,
    ],
  ])
    it(`Scenario: Given ${what}, when each kind of work is started with the organization model, then it is refused and no model is asked, with this computer’s keys or any other`, async t => {
      const here = await analystIn(t, options);
      await prepare?.(here);
      for (const [surface, start] of SURFACES) {
        const said = JSON.stringify(await start(here));
        assert.match(said, text, surface);
        assert.equal(said.includes(PERSONAL), false);
      }
      const { status, body } = await importOf(here, ORGANIZATION);
      if (status === 201) {
        await here.harness.workbench.scanImports.idle();
        const job = (await here.api(`/api/scan-import/${body.id}`)).body;
        assert.equal(job.model, null);
        assert.match(JSON.stringify(job), /not triaged: /);
      } else assert.ok(status >= 400, String(status));
      assert.deepEqual(here.calls, []);
    });

  it('Scenario: Given nobody signed in, when the organization model is asked for, then every kind of work says that no organization is open', async t => {
    const here = await analystIn(t);
    await here.signOut();
    const { sessionId } = await here.harness.createWorkspace('own', { 'api.js': 'run(text)\n' });
    const run = message => here.run({ ...message, organization: undefined });
    const alone = {
      ...{ ...here, run, sessionId },
      review: message => run({ action: 'run_pipeline', sessionId, agentIds: [AGENT], ...message }),
    };
    for (const [surface, start] of SURFACES)
      assert.match(JSON.stringify(await start(alone)), /No organization is open/, surface);
    assert.deepEqual([here.calls, opened(here)], [[], []]);
    assert.deepEqual(await here.status(), {
      ...{ organization: null, model: null, problem: null, supported: false },
    });
  });

  it('Scenario: Given an independent review, when the organization model is its first participant, then it runs beside the person’s own, and as another one it is refused', async t => {
    const here = await analystIn(t);
    const consent = { consent: true };
    const own = { provider: 'openai', model: 'own' };
    const theirs = { provider: 'organization' };
    const together = (...settings) =>
      here.review({
        ensemble: {
          ...{ enabled: true, ...consent },
          participants: settings.map((each, n) => ({ id: `p${n}`, ...consent, settings: each })),
        },
      });
    assert.match(JSON.stringify(await together(own, theirs)), /can only be the main model/);
    const same = await together(theirs, { ...own, provider: 'claude' });
    assert.match(JSON.stringify(same), /distinct provider/);
    assert.deepEqual(here.calls, []);
    await together(theirs, own);
    const keys = new Set(used(here).map(([provider, key]) => `${provider} ${key}`));
    assert.deepEqual(keys, new Set([`claude ${MARKER}`, `openai ${PERSONAL}`]));
  });
});

describe('Feature: what every member is told about the organization model', () => {
  const refusedWith = status =>
    Object.assign(new Error(`refused ${MARKER}`), { status: 502, upstreamStatus: status });

  for (const role of ['viewer', 'analyst', 'administrator'])
    it(`Scenario: Given a chosen model, when a member who is ${role} reads about it, then they learn what it is and where the code goes, and no key is opened`, async t => {
      const here = await analystIn(t, {
        role,
        model: { useForOrganization: true, baseUrl: 'https://models.example/v1', effort: 'high' },
      });
      assert.deepEqual(await here.status(), {
        organization: { id: here.acme.id, name: 'Acme', canChange: role === 'administrator' },
        model: {
          ...{ integration: here.connection.id, name: 'Anthropic key', provider: 'claude' },
          ...{ service: 'Anthropic', model: CLAUDE.model, effort: 'high' },
          destination: 'models.example',
        },
        ...{ problem: null, supported: true },
      });
      assert.deepEqual(opened(here), []);
    });

  for (const [upstream, code, text] of [
    [401, 'key', 'Anthropic did not accept the key of Acme.'],
    [404, 'model', `Anthropic did not find the model ${CLAUDE.model} for the key of Acme.`],
    [429, null],
    [500, null],
  ])
    it(`Scenario: Given a service that answers ${upstream}, when a review fails, then members are told ${code ? `that the ${code} is the problem, until a run succeeds` : 'nothing of the connection'}`, async t => {
      let failing = true;
      const here = await analystIn(t, {
        answer: () => {
          if (failing) throw refusedWith(upstream);
          return REPORT;
        },
      });
      await here.review(ORGANIZATION);
      const { problem } = await here.status();
      assert.deepEqual(problem && [problem.code, problem.text], code && [code, text]);
      failing = false;
      await here.review(ORGANIZATION);
      assert.equal((await here.status()).problem, null);
    });

  it('Scenario: Given a refused key, when an administrator enters another, or somebody signs in again, then the old refusal is forgotten', async t => {
    const here = await analystIn(t, {
      role: 'administrator',
      answer: () => {
        throw refusedWith(401);
      },
    });
    const problem = async () => (await here.status()).problem?.code ?? null;
    await here.review(ORGANIZATION);
    assert.equal(await problem(), 'key');
    await here.saveModel({ id: here.connection.id, revision: 1 });
    assert.equal(await problem(), null);
    await here.review(ORGANIZATION);
    assert.equal(await problem(), 'key');
    await here.signOut();
    await here.signIn();
    await here.open(here.acme);
    assert.equal(await problem(), null);
  });

  it('Scenario: Given a key sealed for another place, when a review needs it, then members are told that it cannot be opened', async t => {
    const here = await analystIn(t);
    await here.aliceSaves(
      { provider: 'claude', name: 'Anthropic key', fields: { model: CLAUDE.model } },
      { apiKey: here.sealed },
      { id: here.connection.id, from: 1 },
    );
    await here.review(ORGANIZATION);
    assert.equal((await here.status()).problem?.code, 'unreadable');
  });
});

describe('Feature: the organization model in Semgrep write-back', () => {
  const AVIT = 'AVIT0042599';
  const ACME = { project: 'p', githubId: '1', org: 'org_acme' };
  const JOB = {
    model: { provider: 'claude', model: 'm', organization: true },
    organization: ACME,
  };
  const CREDENTIALS = {
    ...{ instance: 'https://fixture.service-now.com', clientId: 'c', clientSecret: 's' },
  };
  /** An organization model that runs `settings`; asked is what it was asked for. */
  const modelOf = settings => {
    const asked = [];
    const answer =
      name =>
      async ({ work }) => {
        asked.push([name, work]);
        return { key: MARKER, effort: '', bearer: false, model: 'm', ...settings };
      };
    return { asked, chosen: answer('chosen'), settings: answer('settings') };
  };
  const bridge = async (organizationModel, options) => {
    const ran = [];
    const threatlintCli = async (args, { env }) => {
      ran.push({ args, env });
      return { code: 1, stdout: '', stderr: `ERROR: refused ${MARKER}` };
    };
    const error = await reviewSemgrepAvit(AVIT, {
      ...{ job: JOB, credentials: CREDENTIALS, integrations: { threatlintCli }, organizationModel },
      ...options,
    }).then(
      () => null,
      caught => caught,
    );
    return { ran, error };
  };

  it('Scenario: Given a job that ran with the organization model, when its false positive is tuned, then the model is asked for again for the job’s organization, and the CLI gets the key in its environment alone', async () => {
    const model = modelOf({ provider: 'claude', baseUrl: ANTHROPIC });
    const { ran, error } = await bridge(model);
    assert.deepEqual(model.asked, [
      ['chosen', ACME],
      ['settings', ACME],
    ]);
    assert.equal(ran[0].env.ANTHROPIC_API_KEY, MARKER);
    assert.equal(JSON.stringify(ran[0].args).includes(MARKER), false);
    assert.equal(`${error.message}${error.stack}`.includes(MARKER), false);
  });

  it('Scenario: Given a gateway or another service, when a false positive is tuned with the organization model, then it is refused, and another service’s key is not opened', async () => {
    for (const [settings, asked] of [
      [{ provider: 'openai', baseUrl: 'https://api.openai.com/v1' }, ['chosen']],
      [{ provider: 'claude', baseUrl: 'https://models.example' }, ['chosen', 'settings']],
    ]) {
      const model = modelOf(settings);
      const { ran, error } = await bridge(model);
      assert.equal(error.status, 412);
      assert.deepEqual([ran, model.asked.map(([name]) => name)], [[], asked]);
    }
  });

  it('Scenario: Given an own choice for a job of the organization model, when it is tuned, then the organization is not asked, and the CLI gets the person’s key', async () => {
    const model = modelOf({});
    const { ran } = await bridge(model, { body: { provider: 'claude', apiKey: PERSONAL } });
    assert.deepEqual([model.asked, ran[0].env.ANTHROPIC_API_KEY], [[], PERSONAL]);
  });
});
