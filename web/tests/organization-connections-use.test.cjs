'use strict';

/**
 * Feature: Threatlint uses the open organization's saved tokens for everyone who may start work there:
 * ticket triage, reviews with tickets, source control and a connection test, through the whole
 * Workbench (shared-library/organization-connections.cjs). The token goes to the service it is for and
 * nowhere else: helpers/organization-workbench.cjs searches every answer, log line and database request.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { describe, it } = require('node:test');
const { createSourceManagers } = require('../lib/scm.cjs');
const { SCM_CREDENTIALS_ENV } = require('../lib/scm-handoff.cjs');
const { OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { BASE, MARKER, inAcme } = require('./helpers/organization-workbench.cjs');

const MODEL = { provider: 'openai', model: 'synthetic', apiKey: 'synthetic', acceptedRisk: true };
const GITHUB = {
  ...{ provider: 'github', kind: 'scm', name: 'GitHub', enabled: true, isDefault: true },
  ...{ organization: 'acme', token: MARKER },
};

/** Acme, whose administrator Octocat saved its Jira and GitHub; `asked` is what the services were asked. */
async function connected(t, { integrations, ...options } = {}) {
  const asked = [];
  const outside = async (url, init = {}) => {
    const { host, pathname } = new URL(url);
    asked.push({ host, pathname, authorization: new Headers(init.headers).get('authorization') });
    if (host === 'api.github.com')
      return Response.json(pathname === '/user' ? { login: 'acme-bot' } : []);
    return Response.json({ key: 'SEC-7', fields: { summary: 'Injection' } });
  };
  const here = await inAcme(t, 'administrator', {
    integrations: { fetchImpl: outside, semgrepVersion: async () => '1.99.0', ...integrations },
    sourceManagers: createSourceManagers({ fetch: outside }),
    ...options,
  });
  const [jira] = (await here.save({ token: MARKER })).body.connections;
  const { body } = await here.api(`${BASE}/connect?organization=${here.acme.id}`, GITHUB);
  const github = body.connections.find(row => row.provider === 'github');
  here.asked();
  return {
    ...{ ...here, services: asked, jira, github },
    triage: (query = '') =>
      here.api(`/api/issue-trackers/jira/triage${query}`, {
        ...{ ...MODEL, references: 'SEC-7', organization: here.acme.id },
      }),
    as: async role => {
      here.project.member(here.acme, OCTOCAT, role);
      await here.harness.api('/api/shared-library/organizations/refresh', { now: true });
    },
    receivers: ({ id }) => [...here.project.integrations.get(id).secrets.at(-1).received_by.keys()],
  };
}
const basic = `Basic ${Buffer.from(`bot@example.com:${MARKER}`).toString('base64')}`;
const actions = served => served.map(({ action, purpose }) => [action, purpose]);

describe('Feature: ticket triage with the organization’s tracker', () => {
  it('Scenario: Given Jira saved by an administrator, when an analyst triages a ticket, then Jira gets the saved token, and only that connection’s receipt is written', async t => {
    const here = await connected(t);
    await here.as('analyst');
    here.served.length = 0;
    const settings = await here.api('/api/issue-trackers/jira/settings');
    assert.deepEqual([settings.body.hasToken, settings.body.connections.length], [true, 1]);
    assert.deepEqual(here.served, [], 'saying that there is a token does not ask for it');
    const answer = await here.triage();
    assert.equal(answer.status, 201, JSON.stringify(answer.body));
    assert.deepEqual(here.services, [
      { host: 'acme.atlassian.net', pathname: '/rest/api/3/issue/SEC-7', authorization: basic },
    ]);
    assert.deepEqual(actions(here.served), [['open', 'tickets']]);
    assert.deepEqual(here.receivers(here.jira), [String(OCTOCAT.githubId)]);
    assert.deepEqual(here.receivers(here.github), []);
  });

  it('Scenario: Given a connection that is off, removed or no longer the person’s to use, when a ticket is triaged, then the project decides anew, and Jira is not asked', async t => {
    const here = await connected(t);
    const { id } = here.jira;
    assert.equal((await here.triage(`?connection=${here.github.id}`)).status, 404);
    await here.save({ id, revision: 1, enabled: false, isDefault: false });
    assert.equal((await here.triage()).status, 412);
    await here.save({ id, revision: 2 });
    // Demoted a moment ago: this computer still says administrator.
    here.project.member(here.acme, OCTOCAT, 'viewer');
    const refused = await here.triage();
    assert.deepEqual([refused.status, refused.body.code], [403, 'forbidden']);
    here.project.member(here.acme, OCTOCAT, 'administrator');
    await here.harness.api('/api/shared-library/organizations/refresh', { now: true });
    await here.remove(id);
    assert.equal((await here.triage()).status, 412);
    assert.deepEqual(here.services, []);
  });
});

describe('Feature: source control with the organization’s connection', () => {
  const activate = ({ api, github }) => api(`${BASE}/${github.id}/activate`, {});
  const listed = async ({ api }) => (await api('/api/scm/connections')).body.map(item => item.id);

  it('Scenario: Given a saved GitHub token, when an analyst connects it, then GitHub gets it, the page only a summary, and the session ends with the organization', async t => {
    const here = await connected(t);
    await here.as('analyst');
    const { status, body } = await activate(here);
    assert.equal(status, 200, JSON.stringify(body));
    assert.ok(here.services.length > 0);
    assert.ok(here.services.every(call => call.authorization === `Bearer ${MARKER}`));
    assert.deepEqual(await listed(here), [body.connection.id]);
    await here.harness.api('/api/shared-library/sign-out', {});
    assert.deepEqual(await listed(here), []);
  });

  it('Scenario: Given a connected source, when an administrator changes it, then the next use of the session finds it gone', async t => {
    const here = await connected(t);
    const { id } = (await activate(here)).body.connection;
    const repositories = () => here.api(`/api/scm/connections/${id}/repositories`);
    const { github } = here;
    await here.alice('threatlint_save_integration', {
      ...{ p_integration: github.id, p_revision: 1, p_secrets: { token: here.sealed } },
      p_connection: {
        ...{ provider: 'github', name: 'GitHub', enabled: true, isDefault: true },
        fields: { organization: 'acme' },
      },
    });
    const refused = await repositories();
    assert.equal(refused.status, 409, JSON.stringify(refused.body));
    assert.deepEqual(await listed(here), []);
  });
});

describe('Feature: a review set with the organization’s source connection', () => {
  it('Scenario: Given a DefectDojo review set, when its checkout runs, then the CLI gets the organization’s GitHub token and not the person’s own', async t => {
    const handed = [];
    const threatlintCli = async ([, command, ...args], { env } = {}) => {
      if (command === 'fetch') {
        fs.writeFileSync(args[args.indexOf('-o') + 1], '## DOJO-1 — finding\n');
        return { code: 0, stdout: '', stderr: '' };
      }
      assert.equal(command, 'checkout');
      handed.push(...JSON.parse(env[SCM_CREDENTIALS_ENV]).connections);
      return { code: 1, stdout: '', stderr: `ERROR: refused ${MARKER}` };
    };
    const env = {
      THREATLINT_DOJO_URL: 'https://dojo.example.test',
      THREATLINT_DOJO_TOKEN: 'synthetic',
    };
    const here = await connected(t, { integrations: { threatlintCli }, env });
    here.served.length = 0;
    const events = await here.harness.run(await here.harness.connect(), {
      ...{ action: 'run_scanner_batch', tool: 'dojo', provider: 'lmstudio', model: 'fixture' },
      ...{ references: 'DOJO-1', organization: here.acme.id },
    });
    assert.deepEqual(
      handed.map(({ id, token }) => [id, token]),
      [[here.github.id, MARKER]],
    );
    assert.deepEqual(actions(here.served), [['open', 'checkout']]);
    assert.equal(JSON.stringify(events).includes(MARKER), false, 'the CLI’s error is redacted');
  });
});

describe('Feature: a connection test with the saved secret', () => {
  it('Scenario: Given an administrator, when they test Jira, then it is asked with the saved token, also while it is off; an analyst may not', async t => {
    const here = await connected(t);
    const { id } = here.jira;
    await here.save({ id, revision: 1, enabled: false, isDefault: false });
    const test = () => here.api(`${BASE}/${id}/test`, {});
    assert.deepEqual((await test()).body, { ok: true });
    assert.deepEqual(
      here.services.map(({ authorization }) => authorization),
      [basic],
    );
    await here.as('analyst');
    assert.deepEqual((await test()).body.code, 'role_forbidden');
  });
});

describe('Feature: a secret that cannot be opened', () => {
  it('Scenario: Given a token that was sealed for another place, when it is used, then the person is told to have it entered again', async t => {
    const here = await connected(t);
    await here.aliceSaves({}, { token: here.sealed }, { id: here.jira.id, from: 1 });
    const refused = await here.triage();
    assert.deepEqual([refused.status, refused.body.code], [409, 'unreadable']);
    assert.match(refused.body.error, /An administrator has to enter it again\.$/);
    assert.deepEqual(here.services, []);
  });
});
