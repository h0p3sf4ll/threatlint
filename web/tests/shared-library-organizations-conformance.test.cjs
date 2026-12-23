'use strict';

/**
 * The 0004 project as the desktop's clients use it: helpers/organizations-conformance.cjs, one list of
 * cases, against the project in memory and, when THREATLINT_TEST_DATABASE_URL names a disposable
 * PostgreSQL server, against the real migrations. Then the main flow of an organization with the real
 * modules (createSharedLibrary, with its session, organizations, publisher, repository and switch) on
 * two computers, against each of the two.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createStore } = require('../lib/store.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');
const { createLocalReportLibrary } = require('../lib/report-library.cjs');
const { createSharedLibrary } = require('../lib/shared-library/index.cjs');
const { callbackQuery } = require('../lib/shared-library/github-sign-in.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');
const { MARKDOWN, until, quiet, BOB_GITHUB } = require('./helpers/organization-library.cjs');
const {
  runOrganizationsConformance,
  MEMORY,
  POSTGRES,
  OCTOCAT,
  ALICE_GITHUB,
} = require('./helpers/organizations-conformance.cjs');

describe('Feature: the project in memory and PostgreSQL answer the same', () => {
  runOrganizationsConformance({ describe, it });
});

const PORT = 41234;
const PEOPLE = Object.freeze([OCTOCAT, ALICE_GITHUB, BOB_GITHUB]);
const MINUTE = 60_000;
/** A server that others use too can take long for one step. */
const eventually = (check, what) => until(check, what, 30_000);

/** One computer: its own store, report writer and shared library, wired as server.js wires them. */
async function computer(t, side) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-org-flow-'));
  const log = () => {};
  const store = createStore(directory);
  const reports = createReportWriter(store, {
    convertToPdf,
    workContext: named => shared?.workContext(named) ?? null,
  });
  const localLibrary = createLocalReportLibrary({ store, reports });
  const shared = createSharedLibrary({
    storageDir: directory,
    localLibrary,
    config: side.config,
    env: {},
    integrations: {
      sharedLibrary: {
        now: side.now,
        fetchImpl: side.fetchImpl,
        timers: { setTimeout: () => ({ unref() {} }), clearTimeout() {} },
        timings: { debounceMs: 1, intervalMs: 20 },
      },
      githubLookup: {
        fetchImpl: async url => {
          const { login, githubId, name } = PEOPLE.find(person => url.endsWith(`/${person.login}`));
          return Response.json({ login, id: Number(githubId), name, type: 'User' });
        },
      },
    },
    log,
  });
  const { save } = store;
  store.save = (...args) => {
    const result = save(...args);
    shared.changed();
    return result;
  };
  t.after(async () => {
    await shared.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  await shared.start();
  let sessionId = null;
  const work = () => reports.startWork();
  return {
    shared,
    library: shared.library,
    organizations: shared.organizations,
    members: shared.members,
    block: () => shared.status().organization,
    async signIn(user) {
      const started = await shared.startGitHubSignIn(PORT);
      const url = shared.takeStart(new URL(started.signIn.link).pathname.split('/').pop());
      const back = new URL((await side.authorize(url, { user })).location);
      const handed = shared.takeAttempt(back.pathname.split('/').pop());
      const done = await shared.completeGitHubSignIn(handed, callbackQuery(back.search));
      assert.equal(done.ok, true, JSON.stringify(done));
      await shared.confirmGitHubSignIn(true);
    },
    work,
    save(title, context = work()) {
      sessionId ??= store.create(path.join(directory, 'workspace'), false);
      return reports.save('appsec-threat-modeler', MARKDOWN, sessionId, {
        title,
        source: { kind: 'agent-review' },
        context,
      });
    },
  };
}

describe('Feature: an organization from its first day to a removal, with the real modules', () => {
  for (const { name, skip, start } of [MEMORY, POSTGRES])
    it(
      `Scenario: Given Alice creates Acme and Beta, adds the octocat and invites Bob to look, when the octocat works, switches, is suspended with Acme, views it for a while and is removed, then each report is in the organization its work was started for, without a question, and nowhere else (${name})`,
      { skip },
      async t => {
        const side = await start(t);
        const alice = await computer(t, side);
        await alice.signIn(ALICE_GITHUB);
        for (const title of ['Beta', 'Acme'])
          await alice.organizations.create({ name: title, request: crypto.randomUUID() });
        assert.equal(alice.block().active.name, 'Acme');

        const herself = await side.as(ALICE_GITHUB);
        const [acme, beta] = alice.block().list;
        const him = { member: { githubId: OCTOCAT.githubId } };
        const setRole = role => alice.members.setRole({ organization: acme.id, ...him, role });
        for (const { id: organization } of [beta, acme]) {
          await alice.organizations.open(organization);
          const { account } = await alice.members.find({ organization, login: OCTOCAT.login });
          await alice.members.add({ organization, ...account, role: 'analyst' });
        }
        await alice.members.invite({
          organization: acme.id,
          login: BOB_GITHUB.login,
          role: 'viewer',
        });
        /** The ids each organization holds, as its administrator reads them at the project. */
        const holds = async org =>
          (await herself.ask('list_reports', { p_org: org.id })).items.map(item => item.id).sort();
        const reaches = (org, ...reports) =>
          eventually(
            async () =>
              (await holds(org)).join() ===
              reports
                .map(({ id }) => id)
                .sort()
                .join(),
            `exactly ${reports.length} report(s) in ${org.name}`,
          );

        const octocat = await computer(t, side);
        await octocat.signIn(OCTOCAT);
        const own = await octocat.save('Before any organization');
        await octocat.organizations.accept(acme.id);
        assert.equal(octocat.block().active.id, acme.id);
        const first = await octocat.save('Order service');
        // What he did before he joined is his own, and stays here.
        await reaches(acme, first);
        await quiet(200);
        assert.deepEqual([await holds(acme), await holds(beta)], [[first.id], []]);

        // Read as another person, on another computer.
        const seen = (await alice.library.list({})).reports.find(({ id }) => id === first.id);
        assert.equal(seen.title, 'Order service');
        const { findings } = await alice.library.findings({ report: first.id });
        assert.deepEqual(
          findings.map(finding => finding.id),
          ['TM-001'],
        );
        assert.equal((await alice.library.get(first.id)).title, 'Order service');
        const file = await alice.library.file(first.id, 'md');
        assert.match(file.content.toString('utf8'), /SQL injection/);

        // A viewer, whom the invitation found by his username, reads the same and changes nothing.
        const bob = await computer(t, side);
        await bob.signIn(BOB_GITHUB);
        assert.equal(bob.block().screen, 'invitation');
        await bob.organizations.accept(acme.id);
        assert.equal(bob.block().active.role, 'viewer');
        assert.equal((await bob.library.get(first.id)).title, 'Order service');
        assert.throws(() => bob.work(), { status: 403, code: 'viewer' });
        await assert.rejects(bob.library.remove(first.id, { organization: acme.id }), {
          status: 403,
          code: 'library_delete_forbidden',
        });
        await assert.rejects(
          bob.members.setRole({ organization: acme.id, ...him, role: 'viewer' }),
          {
            status: 403,
            code: 'forbidden',
          },
        );

        // To Beta and back. Work started for Acme that ends while Beta is open is Acme's.
        const started = octocat.work();
        await octocat.organizations.accept(beta.id);
        assert.equal(octocat.block().active.id, beta.id);
        const late = await octocat.save('Started for Acme', started);
        const forBeta = await octocat.save('For Beta');
        await reaches(beta, forBeta);
        await reaches(acme, first, late);
        await octocat.organizations.open(acme.id);
        const back = await octocat.save('Back in Acme');
        await reaches(acme, first, late, back);
        await quiet(200);
        assert.deepEqual(await holds(beta), [forBeta.id]);
        const listed = (await octocat.library.list({})).reports.map(({ id }) => id);
        assert.deepEqual(listed.sort(), [first.id, late.id, back.id].sort());

        // Suspended: nothing goes out, reading goes on. A later sync finds its end.
        await side.suspend(acme);
        const held = await octocat.save('While suspended');
        const waiting = () =>
          octocat.block().waiting.map(({ id, count, reason }) => [id, count, reason]);
        const suspended = [[acme.id, 1, 'suspended']];
        await eventually(() => waiting().join() === suspended.join(), 'the suspension');
        // The library's part of the trail: each computer's re-read of its memberships is on it too.
        const ofReports = async () =>
          (await side.events()).filter(event => event.kind !== 'person_synced');
        const trail = await ofReports();
        side.advance(11 * MINUTE);
        await quiet(300);
        assert.deepEqual(waiting(), suspended);
        assert.deepEqual(await ofReports(), trail, 'no publish was tried');
        await reaches(acme, first, late, back);
        await side.suspend(acme, false);
        side.advance(11 * MINUTE);
        await reaches(acme, first, late, back, held);
        await eventually(() => waiting().length === 0, 'the end of the suspension');

        // A viewer for a while: what he finished then waits, and goes once he may write again.
        const begun = octocat.work();
        await setRole('viewer');
        side.advance(MINUTE);
        await octocat.organizations.refresh({ check: true });
        assert.throws(() => octocat.work(), { status: 403, code: 'viewer' });
        const between = await octocat.save('Ended as a viewer', begun);
        await assert.rejects(octocat.library.remove(first.id, { organization: acme.id }), {
          status: 403,
          code: 'library_delete_forbidden',
        });
        await quiet(200);
        assert.deepEqual(waiting(), [[acme.id, 1, 'viewer']]);
        await reaches(acme, first, late, back, held);
        await setRole('analyst');
        side.advance(MINUTE);
        await octocat.organizations.refresh({ check: true });
        await reaches(acme, first, late, back, held, between);
        // An administrator or analyst deletes any report, whoever made it.
        await alice.library.remove(between.id, { organization: acme.id });
        await reaches(acme, first, late, back, held);

        // Removed: his computer says so and lists only his own work; Acme keeps what it was given.
        await alice.members.remove({ organization: acme.id, ...him });
        const list = await octocat.library.list({});
        assert.match(list.notice, /no longer have access to Acme/);
        assert.equal(list.organization, null);
        assert.deepEqual(
          list.reports.map(({ id }) => id),
          [own.id],
        );
        const after = await octocat.save('After the removal');
        await quiet(200);
        await reaches(acme, first, late, back, held);
        await octocat.organizations.open(beta.id);
        await quiet(200);
        assert.deepEqual(await holds(beta), [forBeta.id], `${after.id} was not made for Beta`);
        assert.equal(
          (await alice.library.list({})).reports.some(({ id }) => id === held.id),
          true,
        );
      },
    );
});
