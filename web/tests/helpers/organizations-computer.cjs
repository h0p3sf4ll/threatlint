'use strict';

/**
 * One computer, two organizations: a whole Workbench whose people belong to Acme and Beta, over the 0004
 * project in memory (supabase-orgs-fake.cjs). computer(t, { runProvider, integrations, env,
 * sourceManagers, requireSignIn, linked }) answers it with the steps a person takes: signIn(user),
 * signOut(), open(org), closeOrganization() and refresh(). OCTOCAT is an analyst of both and
 * ALICE_GITHUB the administrator of both; project.member(), end() and suspend() change that, and
 * refresh() lets the computer know. With linked, Acme is linked to the GitHub organization corp,
 * through which the octocat is a member there, and access is startGithubAccess's
 * (supabase-orgs-github-fake.cjs). No network, scanner or model.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { startWorkbench } = require('./workbench.cjs');
const { convertToPdf } = require('./pdf.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./supabase-auth-stub.cjs');
const { startOrganizationsLibrary } = require('./supabase-orgs-library-fake.cjs');
const { startGithubAccess } = require('./supabase-orgs-github-fake.cjs');

const REVIEW = '# Code review\n\n### [CR-001] SQL injection\n- Severity: HIGH\n';
const MODEL = { provider: 'lmstudio', model: 'fixture' };
const QUIET = Object.freeze({ debounceMs: 3_600_000, intervalMs: 3_600_000 });
const INVICTI = fs
  .readFileSync(path.join(__dirname, '..', 'fixtures', 'scan-import', 'invicti.json'))
  .toString('base64');
const SCAN = Object.freeze({
  status: 'complete',
  findings: [],
  coverage: { status: 'complete' },
  engines: [],
  binding: { branch: 'main', commit: 'a'.repeat(40), contentDigest: 'b'.repeat(64) },
});
const RUNTIME_SCOPE = { url: 'https://app.example.test', authorized: true };

async function until(check, what) {
  const deadline = Date.now() + 8000;
  while (!(await check())) {
    assert.ok(Date.now() < deadline, `timed out: ${what}`);
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

/** A runtime scanner whose scans run until they are cancelled. */
function runtimeScanner() {
  const scans = new Map();
  return {
    scans,
    get active() {
      return [...scans.values()].some(scan => scan.status === 'running');
    },
    start() {
      const id = `scan-${scans.size + 1}`;
      scans.set(id, { id, status: 'running', target: 'app', startedAt: 1, findings: [] });
      return { id };
    },
    get(id) {
      if (!scans.has(id)) throw new Error('Scan not found');
      return scans.get(id);
    },
    cancel(id) {
      scans.get(id).status = 'cancelled';
      return true;
    },
    exportScan: id => ({ contentType: 'application/json', body: JSON.stringify(scans.get(id)) }),
    startBrowser() {},
    finishBrowser() {},
    close: async () => {},
  };
}

/** A model or CLI call that ends only when its run is stopped, and counts that. */
function endless() {
  const calls = { started: 0, stopped: 0 };
  const provider = (...args) => {
    const signal = args
      .flatMap(value => [value, value?.signal])
      .find(value => value instanceof AbortSignal);
    if (!signal) return Promise.resolve({ code: 0, stdout: '[]', stderr: '' }); // the setup check
    calls.started += 1;
    return new Promise((_resolve, reject) => {
      const stop = () => {
        calls.stopped += 1;
        reject(new DOMException('Stopped', 'AbortError'));
      };
      if (signal.aborted) stop();
      else signal.addEventListener('abort', stop, { once: true });
    });
  };
  return { calls, provider };
}

/** One computer whose people belong to Acme and Beta. */
async function computer(
  t,
  {
    runProvider = async () => REVIEW,
    integrations = {},
    env = {},
    sourceManagers,
    requireSignIn = false,
    linked = false,
  } = {},
) {
  t.mock.method(console, 'error', () => {});
  const project = await startOrganizationsLibrary(t);
  const acme = project.organization({ name: 'Acme' });
  const beta = project.organization({ name: 'Beta' });
  // Alice is the administrator of both.
  const access = linked ? await startGithubAccess(project) : null;
  const corp = access?.link(acme, { role: 'analyst', joined: [OCTOCAT] }) ?? null;
  for (const org of linked ? [beta] : [acme, beta]) project.member(org, OCTOCAT, 'analyst');
  const runtime = runtimeScanner();
  const harness = await startWorkbench(t, {
    env: {
      ...project.stub.env,
      THREATLINT_PROFILE_WORKER: undefined,
      THREATLINT_DOJO_URL: 'https://dojo.example.test',
      THREATLINT_DOJO_TOKEN: 'synthetic-token',
      THREATLINT_SNOW_INSTANCE: 'https://acme.service-now.com',
      ...env,
    },
    sourceManagers,
    requireSignIn,
    runProvider,
    runtimeScanner: runtime,
    integrations: {
      convertToPdf,
      threatlintCli: async () => ({ code: 1, stdout: '', stderr: 'synthetic: nothing there' }),
      securityScannerCli: async () => ({ code: 0, stdout: JSON.stringify(SCAN), stderr: '' }),
      sharedLibrary: { fetchImpl: (access ?? project.stub).fetchImpl, timings: QUIET },
      ...integrations,
    },
  });
  const step = async (route, body = {}) => {
    const answer = await harness.api(`/api/shared-library/${route}`, body);
    assert.equal(answer.status, 200, `${route}: ${JSON.stringify(answer.body)}`);
    return answer.body;
  };
  const signIn = async user => {
    const started = await step('sign-in');
    await project.stub.browse(started.signIn.link, { user });
    return step('sign-in/confirm', { accept: true });
  };
  return {
    harness,
    project,
    acme,
    beta,
    access,
    corp,
    runtime,
    signIn,
    signOut: () => step('sign-out'),
    open: org => step('organizations/open', { organization: org.id }),
    closeOrganization: () => step('organizations/not-now'),
    refresh: () => step('organizations/refresh', { now: true }),
  };
}

module.exports = {
  computer,
  until,
  endless,
  REVIEW,
  MODEL,
  INVICTI,
  RUNTIME_SCOPE,
  OCTOCAT,
  ALICE_GITHUB,
};
