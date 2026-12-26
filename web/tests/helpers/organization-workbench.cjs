'use strict';

/**
 * A whole Workbench whose person is signed in with GitHub and has the organization Acme open, for
 * the tests of its connections and model. The project is the one in memory of
 * supabase-orgs-fake.cjs (0004 to 0009) with the real credential service in front of it
 * (credential-service.cjs), and the real GitHub access service when Acme is linked to a GitHub
 * organization; nothing reaches the network. Every answer, log line and request to the
 * database is searched for MARKER, the secret these tests type.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { codec, credentialService } = require('./credential-service.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./supabase-auth-stub.cjs');
const { startOrganizationsProject } = require('./supabase-orgs-fake.cjs');
const { startGithubAccess } = require('./supabase-orgs-github-fake.cjs');
const { startWorkbench } = require('./workbench.cjs');

const BASE = '/api/management/connections';
const MARKER = 'marker-secret-1f9c';
const SERVICE_PATH = '/functions/v1/threatlint-credentials';
const QUIET = Object.freeze({ debounceMs: 3_600_000, intervalMs: 3_600_000 });

const JIRA = Object.freeze({
  ...{ provider: 'jira', kind: 'tracker', name: 'Jira', enabled: true, isDefault: true },
  ...{ baseUrl: 'https://acme.atlassian.net', username: 'bot@example.com' },
  ...{ project: 'SEC', issueType: 'Task' },
});
const ROW = Object.freeze({
  ...{ provider: 'jira', name: 'Jira', enabled: true, isDefault: true },
  fields: { baseUrl: JIRA.baseUrl, username: JIRA.username, project: 'SEC', issueType: 'Task' },
});

/** A model service with a key, and the model it runs. */
const CLAUDE = Object.freeze({
  ...{ provider: 'claude', kind: 'model', name: 'Anthropic key', enabled: true },
  ...{ model: 'claude-opus-5-6', apiKey: MARKER },
});

/**
 * The octocat's Workbench, with Acme open, where Alice administers and the octocat has role. service
 * makes the project's credential service (credential-service.cjs); integrations and options
 * are more of the Workbench's test seams.
 *
 * linked: Acme is linked to the GitHub organization acme-corp, which Alice owns, and who joins gets
 * role; automatic: linked, and the octocat is a member through it. Then here.access is
 * startGithubAccess's (supabase-orgs-github-fake.cjs) and here.corp the GitHub organization. Without
 * them the project has 0008, but no such Edge Function.
 */
async function inAcme(
  t,
  role = 'administrator',
  {
    service = credentialService,
    env = {},
    integrations = {},
    automatic = false,
    linked = automatic,
    ...options
  } = {},
) {
  const project = await startOrganizationsProject(t);
  const { stub } = project;
  const acme = project.organization({ name: 'Acme' });
  project.member(acme, ALICE_GITHUB, 'administrator');
  const access = linked ? await startGithubAccess(project) : null;
  const joined = automatic ? [OCTOCAT] : [];
  const corp = access?.link(acme, { role, joined }) ?? null;
  if (!automatic) project.member(acme, OCTOCAT, role);
  const logged = [];
  t.mock.method(console, 'error', (...parts) => logged.push(parts.join(' ')));
  /** What the credential service was asked. */
  const served = [];
  const handle = await service(stub.fetchImpl);
  const fetchImpl = async (url, init) => {
    if (new URL(url).pathname !== SERVICE_PATH) return (access ?? stub).fetchImpl(url, init);
    served.push(JSON.parse(init.body));
    return handle(new Request(url, init));
  };
  const harness = await startWorkbench(t, {
    ...options,
    env: { ...stub.env, THREATLINT_PROFILE_WORKER: undefined, ...env },
    integrations: { ...integrations, sharedLibrary: { fetchImpl, timings: QUIET } },
  });
  const answers = [];
  /** Every answer and log line, and every request to the project, is searched for what was typed. */
  const api = async (url, body, method = body === undefined ? 'GET' : 'POST') => {
    const { status, body: answered } = await harness.request(method, url, body);
    answers.push(answered);
    const said = JSON.stringify([answers, logged, stub.calls]);
    assert.equal(said.includes(MARKER), false, 'a typed secret was answered, logged or sent');
    assert.equal(JSON.stringify([answers, logged]).includes('v1:'), false, 'a sealed secret');
    return { status, body: answered };
  };
  // sealed: a secret as the database takes it from another computer.
  const here = { project, stub, acme, harness, api, served, sealed: codec.seal('x', 'y') };
  Object.assign(here, { access, corp });
  here.signIn = async (user = OCTOCAT) => {
    const started = await harness.api('/api/shared-library/sign-in', {});
    await stub.browse(started.body.signIn.link, { user });
    const { status } = await harness.api('/api/shared-library/sign-in/confirm', { accept: true });
    assert.equal(status, 200);
  };
  here.signOut = () => harness.api('/api/shared-library/sign-out', {});
  here.open = async org => {
    const answer = await harness.api('/api/shared-library/organizations/open', {
      organization: org.id,
    });
    assert.equal(answer.status, 200, JSON.stringify(answer.body));
  };
  /** What Alice's own computer asks of the project. */
  here.alice = async (name, args) => {
    const answer = await project.call(ALICE_GITHUB, name, { p_org: acme.id, ...args });
    return answer.body ?? answer;
  };
  here.aliceSaves = (change = {}, secrets = {}, { id = crypto.randomUUID(), from = 0 } = {}) =>
    here.alice('threatlint_save_integration', {
      ...{ p_integration: id, p_revision: from },
      ...{ p_connection: { ...ROW, ...change }, p_secrets: secrets },
    });
  /** person joins as an analyst, and their own computer uses the connection. */
  here.uses = async (person, id) => {
    project.member(acme, person, 'analyst');
    const args = { p_org: acme.id, p_integration: id, p_purpose: 'review' };
    const used = await project.call(person, 'threatlint_use_integration', args);
    assert.equal(used.status, 200, JSON.stringify(used.body));
  };
  /** The octocat is removed, added again and accepts: from now on they joined just now. */
  here.joinsAgain = async as => {
    project.end(acme, OCTOCAT, 'removed');
    project.member(acme, OCTOCAT, as);
    await harness.api('/api/shared-library/organizations/refresh', {});
    await here.open(acme);
  };
  here.save = (form, org = acme.id) =>
    api(`${BASE}/connect?organization=${org}`, { ...JIRA, ...form });
  here.saveModel = form => api(`${BASE}/connect?organization=${acme.id}`, { ...CLAUDE, ...form });
  here.choose = (integration, from = null) =>
    api(`${BASE}/organization-model?organization=${acme.id}`, { integration, from });
  here.models = form => api(`${BASE}/models?organization=${acme.id}`, form);
  here.setDefault = id => api(`${BASE}/${id}/default?organization=${acme.id}`, {});
  here.remove = id => api(`${BASE}/${id}?organization=${acme.id}`, undefined, 'DELETE');
  /** The functions the project was asked for since the last call of this. */
  let seen = 0;
  here.asked = () => {
    const names = stub.calls.slice(seen).map(call => call.name);
    seen = stub.calls.length;
    return names.filter(name => name.startsWith('POST /rest/'));
  };
  await here.signIn();
  await here.open(acme);
  here.asked();
  return here;
}

module.exports = { BASE, MARKER, JIRA, ROW, CLAUDE, inAcme };
