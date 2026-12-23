'use strict';

/**
 * Publishing to an organization of a 0004 project (lib/shared-library/publisher.cjs over
 * publish-target.cjs): which reports go where, what a role or a suspension does to a pass that runs,
 * when a pass starts, what waits here and why, and which organizations the sweep still cleans.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  startOrganizationLibrary,
  workingInAcme,
  until,
  quiet,
  OCTOCAT,
  ALICE_GITHUB,
  BOB_GITHUB,
} = require('./helpers/organization-library.cjs');

const { FILE } = require('../lib/shared-library/session-file.cjs');
const { organizationObjectName } = require('../lib/shared-library/organization-repository.cjs');

const PUBLISH = 'threatlint_publish_report';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

describe('Feature: which organization a report is published to', () => {
  it('Scenario: Given work for Acme and then for Beta, when the person goes back to Acme, then each organization has only what was made for it', async t => {
    const here = await workingInAcme(t);
    const forAcme = await here.save('For Acme');
    await here.published(here.acme, forAcme);
    await here.open(here.beta);
    const forBeta = await here.save('For Beta');
    await here.published(here.beta, forBeta);
    await here.open(here.acme);
    const again = await here.save('For Acme again');
    await here.published(here.acme, again);
    await quiet();
    assert.deepEqual(here.publishedIn(here.acme), [forAcme.id, again.id].sort());
    assert.deepEqual(here.publishedIn(here.beta), [forBeta.id]);
  });

  for (const [how, away, afterwards] of [
    ['Beta is opened', here => here.open(here.beta), () => {}],
    [
      '"Work without an organization" is chosen',
      here => here.shared.organizations.notNow(),
      () => {},
    ],
    [
      'the person signs out',
      here => here.shared.signOut(),
      async here => {
        await quiet();
        assert.deepEqual(here.publishedIn(here.acme), [], 'nobody is signed in');
        await here.signIn();
      },
    ],
  ])
    it(`Scenario: Given work that started with Acme open, when ${how} before it ends, then its report is delivered to Acme and nowhere else`, async t => {
      const here = await workingInAcme(t);
      const work = here.work();
      await away(here);
      const report = await here.save('Started for Acme', { context: work });
      assert.equal(here.stampOf(report).org, here.acme.id);
      await afterwards(here);
      await here.published(here.acme, report);
      await quiet();
      assert.deepEqual(here.publishedIn(here.beta), []);
      assert.deepEqual(here.block().waiting, []);
    });

  it('Scenario: Given work that started with no organization open, or before the sign-in, when Acme is opened before it ends or after, then it is never uploaded, also not after another start', async t => {
    const here = await startOrganizationLibrary(t);
    const before = await here.save('Before the sign-in');
    await here.signIn();
    const work = here.work();
    assert.equal(work, null);
    await here.open(here.acme);
    const report = await here.save('Started with none open', { context: work });
    const forAcme = await here.save('For Acme');
    await here.published(here.acme, forAcme);
    await here.restart();
    here.shared.changed();
    await quiet();
    assert.deepEqual(here.publishedIn(here.acme), [forAcme.id]);
    for (const own of [before, report]) assert.equal(here.stampOf(own), null);
    assert.deepEqual(here.block().waiting, []);
    assert.deepEqual(
      here.local
        .list({})
        .reports.map(({ id }) => id)
        .sort(),
      [before.id, report.id].sort(),
    );
  });

  it('Scenario: Given a report for Acme that waits, when another person who is in Acme too uses this computer, then they neither see nor deliver it, and it goes when the first one signs in again', async t => {
    const here = await workingInAcme(t);
    here.project.member(here.acme, BOB_GITHUB, 'administrator');
    const work = here.work();
    await here.shared.signOut();
    const report = await here.save('The octocat’s', { context: work });
    await here.signIn(BOB_GITHUB);
    await here.open(here.acme);
    const own = await here.save('Bob’s');
    await here.published(here.acme, own);
    await quiet();
    assert.deepEqual(here.publishedIn(here.acme), [own.id]);
    assert.deepEqual(here.block().waiting, []);
    const listed = async () => (await here.library.list({})).reports.map(({ id }) => id);
    assert.deepEqual(await listed(), [own.id]);
    await assert.rejects(here.library.get(report.id), { status: 404 });
    here.offline = true;
    assert.deepEqual(await listed(), []);
    await assert.rejects(here.library.get(report.id), { status: 503 });
    here.offline = false;
    await here.shared.signOut();
    assert.deepEqual(await listed(), [], 'nor does anyone who is signed out');
    await here.signIn();
    await here.published(here.acme, report);
    assert.equal(
      here.project.report(here.acme, report.id).owner_github_id,
      String(OCTOCAT.githubId),
    );
  });

  it('Scenario: Given an upload to Acme is on its way, when Beta is opened and work ends there, then both organizations get their own report', async t => {
    const here = await workingInAcme(t);
    const held = here.stub.hold('storage:upload');
    const forAcme = await here.save('For Acme');
    await until(() => here.callsOf('storage:upload').length > 0, 'the upload to Acme');
    await here.open(here.beta);
    const forBeta = await here.save('For Beta');
    // Its debounced pass joins the one that is held.
    await quiet(30);
    held.release();
    await here.published(here.acme, forAcme);
    await here.published(here.beta, forBeta);
    assert.deepEqual(here.publishedIn(here.acme), [forAcme.id]);
    assert.deepEqual(here.publishedIn(here.beta), [forBeta.id]);
  });

  it('Scenario: Given the project fails for Acme only, when work ends in Beta, then Beta still gets its report, and Acme its own at a later pass', async t => {
    const here = await workingInAcme(t);
    const versions = 'POST /rest/v1/rpc/threatlint_my_versions';
    here.stub.failures[versions] = call =>
      call.body.p_org === here.acme.id ? { status: 503, body: {}, headers: {} } : null;
    const forAcme = await here.save('For Acme');
    await here.open(here.beta);
    const forBeta = await here.save('For Beta');
    await here.published(here.beta, forBeta);
    // The project has it a moment before its answer arrives.
    await until(() => here.block().waiting.length === 1, 'the answer to its publish');
    assert.deepEqual(here.publishedIn(here.acme), []);
    assert.deepEqual(here.block().waiting, [
      { id: here.acme.id, name: 'Acme', count: 1, reason: 'sending' },
    ]);
    delete here.stub.failures[versions];
    await here.shared.sync();
    await here.published(here.acme, forAcme);
  });

  it('Scenario: Given everything is delivered, when something else is saved, then no organization is asked for its versions', async t => {
    const here = await workingInAcme(t);
    const report = await here.save('For Acme');
    await here.published(here.acme, report);
    await quiet();
    const asked = () => here.callsOf('threatlint_my_versions').length;
    const before = asked();
    await here.save('The person’s own', { context: null });
    await quiet();
    assert.equal(asked(), before);
    here.saved(report).title = 'Another title';
    here.store.save();
    await until(() => here.callsOf(PUBLISH).length === 2, 'its publish');
  });

  for (const [whose, change] of [
    ['for Beta', () => ({})],
    [
      'by another person for Acme',
      here => ({ org: here.acme.id, githubId: ALICE_GITHUB.githubId }),
    ],
    [
      'for Acme’s id in another project',
      here => ({ org: here.acme.id, project: 'zyxwvutsrqponmlkjihg.supabase.co' }),
    ],
  ])
    it(`Scenario: Given a manifest that lists a report stamped ${whose}, when a pass for Acme reads it, then the report is stopped before the upload`, async t => {
      const here = await workingInAcme(t);
      await here.open(here.beta);
      here.stub.failures['storage:upload'] = () => ({ status: 503, body: {}, headers: {} });
      const report = await here.save('Not for this pass');
      await until(() => here.callsOf('storage:upload').length > 0, 'the failed upload');
      assert.equal(here.stampOf(report).org, here.beta.id);
      await here.open(here.acme);
      await quiet();
      delete here.stub.failures['storage:upload'];
      const saved = here.saved(report);
      saved.organization = { ...saved.organization, ...change(here) };
      const uploads = here.callsOf('storage:upload').length;
      let listed = 0;
      // The stand-in lists it for Acme whatever its stamp says, as a wrong manifest would.
      here.local.hasUndelivered = ({ org }) => org === here.acme.id;
      here.local.manifest = () => {
        listed++;
        return { reports: [{ id: report.id, version: 'a'.repeat(24), title: 'x' }] };
      };
      here.shared.changed();
      await until(() => listed > 0, 'the pass');
      await quiet();
      assert.equal(here.callsOf('storage:upload').length, uploads);
      assert.deepEqual(here.publishedIn(here.acme), []);
      assert.deepEqual(here.filesOf(report), []);
    });
});

/** What the page is told to wait for org. */
const waitingFor = (here, org) => here.block().waiting.find(({ id }) => id === org.id) ?? null;

describe('Feature: a person who may not write', () => {
  it('Scenario: Given a viewer, when work starts, then it is refused and nothing is made or uploaded', async t => {
    const here = await workingInAcme(t);
    here.project.member(here.acme, OCTOCAT, 'viewer');
    await here.shared.syncMe();
    assert.throws(() => here.work(), { status: 403, code: 'viewer', message: /viewer in Acme/ });
    assert.equal(here.callsOf('storage:upload').length, 0);
    await here.shared.organizations.notNow();
    assert.equal(here.work(), null, 'without an organization they work for themselves');
  });

  it('Scenario: Given the first of three uploads is held, when an administrator makes the person a viewer, then the refusal alone makes this computer read the role, none is published, no file is left, and all three wait until they may write again', async t => {
    const here = await workingInAcme(t);
    const held = here.stub.hold('storage:upload');
    const reports = [];
    for (const title of ['One', 'Two', 'Three']) reports.push(await here.save(title));
    await until(() => here.callsOf('storage:upload').length > 0, 'the first upload');
    here.project.member(here.acme, OCTOCAT, 'viewer');
    held.release();
    // No interval runs here, so nothing else reads the role.
    await until(() => here.block().active.role === 'viewer', 'the new role');
    await quiet();
    assert.equal(here.project.reports.size, 0);
    assert.equal(here.project.objects.size, 0);
    assert.deepEqual(waitingFor(here, here.acme), {
      id: here.acme.id,
      name: 'Acme',
      count: 3,
      reason: 'viewer',
    });
    assert.deepEqual((await here.library.list({})).unpublished, []);
    assert.deepEqual(here.local.list({}).reports, [], 'nor are they the person’s own work');
    here.project.member(here.acme, OCTOCAT, 'analyst');
    await here.shared.syncMe();
    await here.published(here.acme, ...reports);
  });

  it('Scenario: Given the new role cannot be saved here, when the library is read again and again, then the project is asked for a sync and a publish once, not at each read; once it can be saved, the role counts again', async t => {
    const here = await workingInAcme(t);
    const repair = here.fullDisk();
    here.project.member(here.acme, OCTOCAT, 'viewer');
    const asked = () =>
      ['sync_me', 'storage:upload', PUBLISH].map(name => here.callsOf(name).length);
    const before = asked();
    await here.save('Refused');
    await until(() => here.block().active.role === 'viewer', 'the refused role');
    const after = asked();
    assert.equal(after[0], before[0] + 1);
    for (let read = 0; read < 10; read++) {
      here.advance(4000);
      await here.library.list({});
      await quiet(5);
    }
    assert.deepEqual(asked(), after);
    assert.throws(() => here.work(), { code: 'viewer' });
    repair();
    here.project.member(here.acme, OCTOCAT, 'analyst');
    await here.shared.syncMe();
    assert.equal(here.block().active.role, 'analyst');
    await until(() => here.publishedIn(here.acme).length === 1, 'the report after that');
  });

  it('Scenario: Given a sync that could not be saved a moment ago, when a publish is refused for the role, then no further sync is asked, and nothing more is published', async t => {
    const here = await workingInAcme(t);
    here.fullDisk();
    await here.shared.syncMe();
    const syncs = here.callsOf('sync_me').length;
    here.project.member(here.acme, OCTOCAT, 'viewer');
    await here.save('Refused');
    await until(() => here.block().active.role === 'viewer', 'the refused role');
    await quiet();
    assert.equal(here.callsOf('sync_me').length, syncs);
  });

  for (const [how, end] of [
    ['leaves Acme', here => here.shared.organizations.leave(here.acme.id)],
    [
      'is removed from Acme',
      async here => {
        here.project.end(here.acme, OCTOCAT);
        await here.shared.syncMe();
      },
    ],
  ])
    it(`Scenario: Given a report for Acme that was not sent, when the person ${how}, then it waits and is not listed as their own; added again and accepted, it goes to Acme`, async t => {
      const here = await workingInAcme(t);
      here.stub.failures['storage:upload'] = () => ({ status: 503, body: {}, headers: {} });
      const report = await here.save('Not sent');
      await until(() => here.callsOf('storage:upload').length > 0, 'the failed upload');
      await end(here);
      delete here.stub.failures['storage:upload'];
      await quiet();
      assert.deepEqual(here.publishedIn(here.acme), []);
      assert.equal(waitingFor(here, here.acme).reason, 'not_member');
      const listed = await here.library.list({});
      assert.equal(listed.organization, null);
      assert.deepEqual(listed.reports, []);
      here.project.member(here.acme, OCTOCAT, 'analyst', { accepted: false });
      await here.shared.syncMe();
      assert.equal(waitingFor(here, here.acme).reason, 'not_member', 'invited is not a member yet');
      await here.shared.organizations.accept(here.acme.id);
      await here.published(here.acme, report);
      // The project has it a moment before the pass here ends.
      await until(() => waitingFor(here, here.acme) === null, 'nothing waits');
    });
});

describe('Feature: when a pass starts, and what waits', () => {
  it('Scenario: Given a report saved without a connection, when the Workbench starts again, then what waits is known before the project answers, and it is published once it does', async t => {
    const here = await workingInAcme(t);
    const sent = await here.save('Sent');
    await here.published(here.acme, sent);
    here.offline = true;
    const report = await here.save('Offline');
    await quiet();
    await here.restart();
    assert.deepEqual(here.block().waiting, [
      { id: here.acme.id, name: 'Acme', count: 1, reason: 'offline' },
    ]);
    here.offline = false;
    await here.shared.syncMe();
    await here.published(here.acme, report);
    await until(() => !here.block().waiting.length, 'nothing waits');
  });

  it('Scenario: Given an organization is suspended and later released, when a publish is refused and a sync says so, then the report waits with that reason, no further upload is tried, and it goes after the release', async t => {
    const here = await workingInAcme(t, { timings: { intervalMs: 10 } });
    here.project.suspend(here.acme);
    const report = await here.save('Refused');
    await until(() => waitingFor(here, here.acme)?.reason === 'suspended', 'the suspension');
    const uploads = here.callsOf('storage:upload').length;
    await quiet();
    assert.equal(here.callsOf('storage:upload').length, uploads);
    here.project.suspend(here.acme, false);
    await here.shared.syncMe();
    await here.published(here.acme, report);
  });

  for (const [what, limit, lift] of [
    [
      'the organization is full',
      here => here.project.quotas(here.acme, { reports: 0, bytes: null }),
      here => here.project.quotas(here.acme, { reports: null, bytes: null }),
    ],
    [
      'the person’s history is full (ownerRows)',
      here => (here.project.settings.person_history_rows = 0),
      (here, before) => (here.project.settings.person_history_rows = before),
    ],
  ])
    it(`Scenario: Given ${what}, when the limit is raised, then the refused report waits with that reason and is published after quotaRetryMs`, async t => {
      const here = await workingInAcme(t, { timings: { intervalMs: 10 } });
      const before = here.project.settings.person_history_rows;
      limit(here);
      const report = await here.save('Over the limit');
      await until(() => here.callsOf(PUBLISH).length > 0, 'the refusal');
      await quiet();
      assert.equal(here.callsOf(PUBLISH).length, 1, 'it is not tried again at every interval');
      assert.equal(waitingFor(here, here.acme).reason, 'full');
      lift(here, before);
      here.advance(2 * HOUR);
      await here.published(here.acme, report);
      await until(() => !here.block().waiting.length, 'nothing waits');
    });

  it('Scenario: Given what was delivered cannot be saved here, when the Workbench starts again, then the next pass finds it in the library and sends nothing twice', async t => {
    const here = await workingInAcme(t);
    const report = await here.save('For Acme');
    await here.published(here.acme, report);
    await until(() => here.saved(report).delivered, 'the note');
    delete here.saved(report).delivered;
    here.store.save();
    await until(() => here.saved(report).delivered, 'the note again');
    assert.equal(here.callsOf(PUBLISH).length, 1);
  });
});

describe('Feature: files left behind in organizations', () => {
  /** A file of the octocat's in org that no report has, written ms ago. */
  function strayFile(here, org, ms) {
    const name = organizationObjectName(
      org.id,
      '4d0c7c1e-6f4b-4c57-9a55-5f1f3a9f7d10',
      'b'.repeat(24),
      'md',
    );
    const at = (here.clock() - ms) * 1000;
    here.project.objects.set(name, {
      bytes: Buffer.from('# x'),
      owner: OCTOCAT.userId,
      contentType: 'text/markdown',
      created_at: at,
      updated_at: at,
    });
    return name;
  }
  /** The organizations this computer still remembers to clean up after the octocat. */
  const leftOf = here => {
    const text = fs.readFileSync(path.join(here.directory, FILE), 'utf8');
    return [...text.matchAll(/"left":\s*(\[[^\]]*\])/g)].flatMap(([, list]) =>
      JSON.parse(list).map(item => item.id),
    );
  };

  it('Scenario: Given a file under an hour old in an organization the person left, when the sweep runs, then the organization stays listed until the file is gone', async t => {
    const here = await workingInAcme(t, { timings: { intervalMs: 10 } });
    const name = strayFile(here, here.acme, 10 * MINUTE);
    await here.shared.organizations.leave(here.acme.id);
    here.advance(11 * MINUTE);
    await quiet();
    assert.ok(here.project.objects.has(name), 'it is not an hour old');
    here.advance(HOUR);
    await until(() => !here.project.objects.has(name), 'the file removed');
    assert.deepEqual(leftOf(here), [here.acme.id]);
    here.advance(11 * MINUTE);
    await until(() => !leftOf(here).length, 'the organization forgotten');
  });

  it('Scenario: Given a live report in an organization the person left, when the last clean-up is done, then the organization is forgotten and the report stays there', async t => {
    const here = await workingInAcme(t, { timings: { intervalMs: 10 } });
    const report = await here.save('Stays in Acme');
    await here.published(here.acme, report);
    await here.shared.organizations.leave(here.acme.id);
    here.advance(2 * HOUR);
    await until(() => !leftOf(here).length, 'the organization forgotten');
    assert.deepEqual(here.publishedIn(here.acme), [report.id]);
    assert.ok(here.filesOf(report).length > 0);
  });

  it('Scenario: Given "Not now" and a viewer, when the sweep runs, then old files are removed all the same', async t => {
    const here = await workingInAcme(t, { timings: { intervalMs: 10 } });
    const name = strayFile(here, here.acme, 2 * HOUR);
    await here.shared.organizations.notNow();
    here.project.member(here.acme, OCTOCAT, 'viewer');
    here.advance(11 * MINUTE);
    await until(() => !here.project.objects.has(name), 'the file removed');
  });

  it('Scenario: Given Acme is open for a viewer, when the sweep runs, then their old files there are removed', async t => {
    const here = await workingInAcme(t, { timings: { intervalMs: 10 } });
    here.project.member(here.acme, OCTOCAT, 'viewer');
    await here.shared.syncMe();
    const name = strayFile(here, here.acme, 2 * HOUR);
    here.advance(11 * MINUTE);
    await until(() => !here.project.objects.has(name), 'the file removed');
    assert.equal(here.block().active.id, here.acme.id);
  });

  it('Scenario: Given an upload is on its way, when a sweep is due, then it waits for the end of that pass', async t => {
    const here = await workingInAcme(t, { timings: { intervalMs: 10 } });
    const swept = () => here.callsOf('threatlint_stale_objects').length;
    await until(() => swept() > 0, 'the first sweep');
    await quiet();
    const uploads = here.callsOf('storage:upload').length;
    const held = here.stub.hold('storage:upload');
    const report = await here.save('Held');
    await until(() => here.callsOf('storage:upload').length > uploads, 'the upload');
    // A viewer now, the pass still ends its upload, and the interval no longer waits for it to sweep.
    here.project.member(here.acme, OCTOCAT, 'viewer');
    await here.shared.syncMe();
    const before = swept();
    here.advance(11 * MINUTE);
    await quiet();
    assert.equal(swept(), before, 'not beside the pass');
    held.release();
    await until(() => swept() > before, 'the sweep after it');
    assert.deepEqual(here.filesOf(report), []);
  });
});
