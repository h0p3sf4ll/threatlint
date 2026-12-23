'use strict';

/**
 * This computer's side of an organization's library, for the publisher, switch and people tests: a
 * real report store, report writer and local library, and the shared library as server.js wires them
 * (lib/shared-library/index.cjs), over the 0004 project in memory of supabase-orgs-library-fake.cjs.
 * No HTTP server of the Workbench, and no request leaves the process.
 *
 *   const here = await startOrganizationLibrary(t, { timings });
 *   await here.signIn(OCTOCAT); await here.open(here.acme);
 *   const report = await here.save('A title');           the work starts and ends now
 *   const work = here.work(); ...; await here.save('A title', { context: work });
 *
 * The octocat is an analyst of Acme and of Beta, which Alice (another computer) administers. The clock
 * stands still until advance(ms). Passes run at once (debounceMs 1) and no interval does, unless
 * timings say otherwise: with intervalMs small, move the clock and wait with until(). offline cuts the
 * network, fullDisk() keeps the sign-in file (with the roles) from being saved until
 * the function it answers is called. restart() ends this start of the Workbench and makes another one
 * on the same storage.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { createStore } = require('../../lib/store.cjs');
const { FILE } = require('../../lib/shared-library/session-file.cjs');
const { createReportWriter } = require('../../lib/report-writer.cjs');
const { createLocalReportLibrary } = require('../../lib/report-library.cjs');
const { createSharedLibrary } = require('../../lib/shared-library/index.cjs');
const { callbackQuery } = require('../../lib/shared-library/github-sign-in.cjs');
const { convertToPdf } = require('./pdf.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./supabase-auth-stub.cjs');
const { BOB_GITHUB, callName } = require('./supabase-orgs-fake.cjs');
const { startOrganizationsLibrary } = require('./supabase-orgs-library-fake.cjs');

const PORT = 41234;
const MARKDOWN = `# Threat model

## EXECUTIVE SUMMARY
One finding.

### [TM-001] SQL injection in order search
- Severity: HIGH
- Confidence: CONFIRMED
Evidence: app/orders.py:42
Proposed fix: parameterize the query.
`;

async function until(check, what, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

/** Long enough for a pass that must not happen to have happened. */
const quiet = (ms = 60) => new Promise(resolve => setTimeout(resolve, ms));

async function startOrganizationLibrary(t, { timings = {}, project: options } = {}) {
  const project = await startOrganizationsLibrary(t, options);
  const { stub } = project;
  let time = Date.now();
  const clock = () => time;
  stub.now = clock;
  const acme = project.organization({ name: 'Acme' });
  const beta = project.organization({ name: 'Beta' });
  for (const org of [acme, beta]) project.member(org, OCTOCAT, 'analyst');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-org-library-'));
  const logs = [];
  const here = { project, stub, acme, beta, directory, clock, logs, offline: false };
  const starts = [];

  here.advance = ms => {
    time += ms;
  };

  /** The clock at the real time, which the report writer dates reports with, and a moment later. */
  here.atRealTime = async () => {
    await quiet(5);
    time = Date.now();
    await quiet(5);
  };

  here.fullDisk = () => {
    const rename = fs.renameSync;
    const mock = t.mock.method(fs, 'renameSync', (from, to) => {
      if (String(to) === path.join(directory, FILE))
        throw Object.assign(new Error('full'), { code: 'ENOSPC' });
      return rename(from, to);
    });
    return () => mock.mock.restore();
  };

  /** config, another project for the same storage: { config, fetchImpl }. */
  here.start = async ({ config = stub.config, fetchImpl = stub.fetchImpl } = {}) => {
    const store = createStore(directory);
    const reports = createReportWriter(store, {
      convertToPdf: (...args) => (here.convertToPdf || convertToPdf)(...args),
      workContext: named => shared?.workContext(named) ?? null,
    });
    const local = createLocalReportLibrary({ store, reports });
    const shared = createSharedLibrary({
      storageDir: directory,
      localLibrary: local,
      config,
      env: {},
      integrations: {
        sharedLibrary: {
          now: clock,
          fetchImpl: async (url, init) => {
            if (here.offline) throw new TypeError('fetch failed');
            return fetchImpl(url, init);
          },
          timers: { setTimeout: () => ({ unref() {} }), clearTimeout() {} },
          timings: { debounceMs: 1, intervalMs: 3_600_000, sweepMs: 10 * 60_000, ...timings },
        },
      },
      log: line => logs.push(line),
    });
    const { save } = store;
    store.save = (...args) => {
      const result = save(...args);
      shared.changed();
      return result;
    };
    starts.push(shared);
    Object.assign(here, { store, reports, local, shared, library: shared.library });
    await shared.start();
    return here;
  };
  here.restart = async next => {
    await here.shared.close();
    return here.start(next);
  };
  t.after(async () => {
    for (const shared of starts) await shared.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });

  here.signIn = async (user = OCTOCAT) => {
    const { shared } = here;
    const started = await shared.startGitHubSignIn(PORT);
    const url = shared.takeStart(new URL(started.signIn.link).pathname.split('/').pop());
    const { location } = await stub.authorize(url, { user });
    const back = new URL(location);
    const handed = shared.takeAttempt(back.pathname.split('/').pop());
    const done = await shared.completeGitHubSignIn(handed, callbackQuery(back.search));
    assert.equal(done.ok, true, JSON.stringify(done));
    return shared.confirmGitHubSignIn(true);
  };
  here.open = org => here.shared.organizations.open(org.id);
  /** What the page is told about the organizations: waiting too. */
  here.block = () => here.shared.status().organization;

  /** What work that starts now is for (report-writer.cjs startWork()). */
  here.work = () => here.reports.startWork();
  /** Saves a report; its work starts now unless context says what it started with. */
  here.save = (title, { context = here.work(), markdown = MARKDOWN } = {}) => {
    here.sessionId ??= here.store.create(path.join(directory, 'workspace'), false);
    return here.reports.save('appsec-threat-modeler', markdown, here.sessionId, {
      title,
      source: { kind: 'agent-review' },
      context,
    });
  };
  here.stampOf = report => here.local.stampOf(report.id);
  /** The report as the store keeps it, to change it. */
  here.saved = report =>
    [...here.store.sessions.values()]
      .flatMap(session => session.reports)
      .find(item => item.id === report.id);

  /** The ids of an organization's live reports at the project. */
  here.publishedIn = org =>
    [...project.reports.values()]
      .filter(row => row.org_id === org.id && !row.deleted_at)
      .map(row => row.id)
      .sort();
  here.published = (org, ...reports) =>
    until(
      () => reports.every(report => project.report(org, report.id)),
      `${reports.length} report(s) in ${org.name}`,
    );
  here.filesOf = report => [...project.objects.keys()].filter(name => name.includes(report.id));
  here.callsOf = name =>
    stub.calls.filter(
      call => call.name === (name.startsWith('threatlint_') ? callName(name) : name),
    );

  await here.start();
  return here;
}

/** The octocat with Acme open. */
async function workingInAcme(t, options) {
  const here = await startOrganizationLibrary(t, options);
  await here.signIn();
  await here.open(here.acme);
  return here;
}

module.exports = {
  startOrganizationLibrary,
  workingInAcme,
  until,
  quiet,
  OCTOCAT,
  ALICE_GITHUB,
  BOB_GITHUB,
  MARKDOWN,
};
