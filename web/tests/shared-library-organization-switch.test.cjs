'use strict';

/**
 * What the library routes answer with an organization open (lib/shared-library/switch.cjs): its
 * library, the person's reports that wait here to be delivered, lost access, a switch during a read,
 * and deleting.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  startOrganizationLibrary,
  workingInAcme,
  until,
  quiet,
  OCTOCAT,
  ALICE_GITHUB,
  BOB_GITHUB,
  MARKDOWN,
} = require('./helpers/organization-library.cjs');

const LIST = 'threatlint_list_reports';
const PUBLISH = 'threatlint_publish_report';
const ids = answer => answer.reports.map(report => report.id).sort();
const rejects = (promise, status, code, text) =>
  assert.rejects(promise, error => {
    assert.equal(error.status, status, error.message);
    if (code) assert.equal(error.code, code);
    if (text) assert.match(error.message, text);
    return true;
  });
const named = org => ({ id: org.id, name: org.name });
/** A refusal as the project's functions raise it: "<code>: <text>". */
const refuse = message => () => ({
  status: 403,
  body: { code: '42501', message, details: null, hint: null },
  headers: {},
});
const NOT_MEMBER = 'not_member: you are not a member of this organization';
const DOWN = () => ({ status: 503, body: {}, headers: {} });

/** Alice publishes a report to org from her own computer. */
const fromAlice = (here, org, title = 'From Alice') =>
  here.project.publish(ALICE_GITHUB, org, { title }, { md: Buffer.from(MARKDOWN) });

/** Deletes a report as the page does with Acme open: the request names Acme. */
const removeFromAcme = (here, id) => here.library.remove(id, { organization: here.acme.id });

/** A report for org that could not be sent, with Acme open again. */
async function unsent(here, org, title = `For ${org.name}`) {
  await here.open(org);
  const before = here.callsOf('storage:upload').length;
  here.stub.failures['storage:upload'] = DOWN;
  const report = await here.save(title);
  await until(() => here.callsOf('storage:upload').length > before, 'the failed upload');
  await quiet();
  if (org.id !== here.acme.id) await here.open(here.acme);
  return report;
}

describe('Feature: the open organization’s library', () => {
  it('Scenario: Given reports of Acme and of Beta, when Acme is open, then only its reports are answered, and each answer names it', async t => {
    const here = await workingInAcme(t);
    const mine = await here.save('Mine');
    await here.published(here.acme, mine);
    const hers = fromAlice(here, here.acme);
    fromAlice(here, here.beta, 'Elsewhere');
    const list = await here.library.list({});
    assert.deepEqual(ids(list), [mine.id, hers.id].sort());
    assert.deepEqual(list.organization, named(here.acme));
    assert.equal(list.notice, undefined);
    const own = list.reports.find(report => report.id === mine.id);
    assert.equal(own.mine, true);
    assert.equal(list.reports.find(report => report.id === hers.id).mine, false);
    for (const answer of [await here.library.findings({}), await here.library.facets({})]) {
      assert.deepEqual(answer.organization, named(here.acme));
      assert.equal('waiting' in answer, false);
    }
    assert.equal((await here.library.get(hers.id)).title, 'From Alice');
    assert.ok((await here.library.file(hers.id, 'md')).content.length > 0);
  });

  it('Scenario: Given no organization is open, when the library is read, then this computer answers with organization null and no notice', async t => {
    const here = await startOrganizationLibrary(t);
    const report = await here.save('Local');
    assert.equal('organization' in (await here.library.list({})), false, 'signed out: as before');
    await here.signIn();
    const list = await here.library.list({});
    assert.deepEqual(ids(list), [report.id]);
    assert.equal(list.organization, null);
    assert.equal(list.notice, undefined);
    assert.equal(here.callsOf(LIST).length, 0);
  });
});

describe('Feature: reports that wait here to be delivered', () => {
  const OFFLINE =
    'Acme cannot be reached. Showing only your reports that wait on this computer to be delivered to it.';

  /** What get, findings and file answer for id: { waiting } or { status }. */
  async function readings(here, id) {
    const reading = async read => {
      try {
        return { waiting: await read() };
      } catch (error) {
        return { status: error.status };
      }
    };
    return [
      await reading(async () => (await here.library.get(id)).waiting === true),
      await reading(async () =>
        (await here.library.findings({ report: id })).findings.every(
          finding => finding.report.waiting === true,
        ),
      ),
      await reading(async () => Boolean((await here.library.file(id, 'md')).path)),
    ];
  }
  const all = outcome => [outcome, outcome, outcome];

  /** One report of each kind this computer can hold while Acme is open. */
  async function everyKind(t) {
    const here = await startOrganizationLibrary(t);
    const own = await here.save('The person’s own');
    await here.signIn();
    await here.open(here.acme);
    const delivered = await here.save('Delivered');
    await here.published(here.acme, delivered);
    await until(() => here.saved(delivered).delivered, 'the note');
    const elsewhere = await unsent(here, here.beta);
    const forAcme = await unsent(here, here.acme);
    const another = await here.save('Another person’s');
    const report = here.saved(another);
    report.organization = { ...report.organization, githubId: '1000001' };
    return { here, own, delivered, elsewhere, forAcme, another };
  }

  it('Scenario: Given the project answers, when a report that its library does not have is read, then only the person’s own one for Acme is, marked as waiting, and the list holds the library alone', async t => {
    const { here, own, delivered, elsewhere, forAcme, another } = await everyKind(t);
    assert.deepEqual(ids(await here.library.list({})), [delivered.id]);
    assert.deepEqual(await readings(here, forAcme.id), all({ waiting: true }));
    for (const { id } of [own, elsewhere, another])
      assert.deepEqual(await readings(here, id), all({ status: 404 }));
    assert.equal((await here.library.get(forAcme.id)).mine, true);
    assert.equal((await here.library.get(delivered.id)).waiting, undefined);
  });

  it('Scenario: Given the project cannot be reached, when the library is read, then it says so and lists only what waits for Acme, and any other report is 503', async t => {
    const { here, own, delivered, elsewhere, forAcme, another } = await everyKind(t);
    here.offline = true;
    const list = await here.library.list({});
    assert.deepEqual(ids(list), [forAcme.id]);
    assert.equal(list.notice, OFFLINE);
    assert.deepEqual(list.organization, named(here.acme));
    assert.equal(list.reports[0].waiting, true);
    assert.equal(list.reports[0].mine, true);
    const findings = await here.library.findings({});
    assert.equal(findings.notice, OFFLINE);
    assert.deepEqual([list.waiting, findings.waiting], [true, true]);
    assert.deepEqual([...new Set(findings.findings.map(item => item.report.id))], [forAcme.id]);
    const facets = await here.library.facets({});
    assert.equal(facets.notice, OFFLINE);
    assert.equal(facets.reports, 1);
    assert.equal(facets.waiting, true, 'it counts only what waits, not what Acme has');
    assert.deepEqual(await readings(here, forAcme.id), all({ waiting: true }));
    for (const { id } of [own, delivered, elsewhere, another])
      assert.deepEqual(await readings(here, id), all({ status: 503 }));
  });

  it('Scenario: Given a proxy answers the project’s address with a 403 of its own, when the library is read, then it is an outage; a refusal of the project is 403', async t => {
    const here = await workingInAcme(t);
    here.stub.failures[`POST /rest/v1/rpc/${LIST}`] = () => ({
      status: 403,
      body: {},
      headers: {},
    });
    assert.equal((await here.library.list({})).notice, OFFLINE);
    here.stub.failures[`POST /rest/v1/rpc/${LIST}`] = refuse('forbidden: not for this role');
    await rejects(here.library.list({}), 403, 'forbidden');
  });

  it('Scenario: Given a report that Acme’s library does not take now, when the library is read, then the lists say how many wait and why; none does after the delivery', async t => {
    const here = await workingInAcme(t);
    const report = await unsent(here, here.acme);
    assert.equal((await here.library.list({})).notice, undefined, 'the next pass sends it');
    delete here.stub.failures['storage:upload'];
    const said = async why => {
      const notice = `1 report waits on this computer to be delivered to Acme: ${why}.`;
      assert.equal((await here.library.list({})).notice, notice);
      assert.equal((await here.library.findings({})).notice, notice);
      assert.equal('notice' in (await here.library.facets({})), false);
    };
    here.project.suspend(here.acme);
    await here.shared.syncMe();
    await said('Acme is suspended');
    here.project.suspend(here.acme, false);
    here.project.member(here.acme, OCTOCAT, 'viewer');
    await here.shared.syncMe();
    await said('you are a viewer there now');
    here.project.member(here.acme, OCTOCAT, 'analyst');
    await here.shared.syncMe();
    await here.published(here.acme, report);
    await until(() => !here.block().waiting.length, 'nothing waits');
    assert.equal((await here.library.list({})).notice, undefined);
  });

  it('Scenario: Given an administrator deleted the person’s report, when its author opens it, then it is 404, also from the copy here, and it is not delivered again', async t => {
    const here = await workingInAcme(t);
    const report = await here.save('Mine');
    await here.published(here.acme, report);
    here.project.call(ALICE_GITHUB, 'threatlint_delete_report', {
      p_org: here.acme.id,
      p_id: report.id,
    });
    assert.deepEqual(await readings(here, report.id), all({ status: 404 }));
    here.saved(report).title = 'Changed here';
    here.store.save();
    await until(() => here.saved(report).delivered === 'deleted', 'the deletion');
    assert.deepEqual(here.publishedIn(here.acme), []);
    assert.deepEqual(here.block().waiting, []);
    assert.deepEqual(await readings(here, report.id), all({ status: 404 }));
  });

  it('Scenario: Given a report just saved, when it is opened at once, then it is published first and answered from the library', async t => {
    const here = await workingInAcme(t, { timings: { debounceMs: 60_000 } });
    const report = await here.save('Just saved');
    const got = await here.library.get(report.id);
    assert.equal(got.waiting, undefined);
    assert.equal(got.mine, true);
  });
});

describe('Feature: access that is over, or cannot be confirmed', () => {
  const GONE = 'You no longer have access to Acme. What you made for it stays there.';

  it('Scenario: Given an administrator removed the person, when the library is read, then this computer answers with a notice that says so, and nothing of Acme', async t => {
    const here = await workingInAcme(t);
    const report = await here.save('Mine');
    await here.published(here.acme, report);
    const hers = fromAlice(here, here.acme);
    here.project.end(here.acme, OCTOCAT);
    const list = await here.library.list({});
    assert.deepEqual(ids(list), [], 'what was made for Acme is not the person’s own work');
    assert.equal(list.notice, GONE);
    assert.equal(list.organization, null);
    assert.equal(here.block().active, null);
    await rejects(here.library.get(hers.id), 404);
  });

  it('Scenario: Given the removal is first seen by opening one report, when this computer does not hold it, then it is 403 not_member', async t => {
    const here = await workingInAcme(t);
    const hers = fromAlice(here, here.acme);
    here.project.end(here.acme, OCTOCAT);
    await rejects(here.library.get(hers.id), 403, 'not_member', /no longer have access to Acme/);
  });

  for (const [what, syncMe, said] of [
    ['the sync is down', DOWN, /unavailable right now/],
    ['the sync still lists the person', null, /^Your access was confirmed again just now\./],
  ])
    for (const [name, call, step] of [
      ['read', LIST, here => here.library.list({})],
      ['asked to delete', 'threatlint_delete_report', removeFromAcme],
    ])
      it(`Scenario: Given not_member while ${what}, when the library is ${name}, then one sync is asked, it is 503 with what that found, and the organization and the copy here stay`, async t => {
        const here = await workingInAcme(t);
        const report = await here.save('Mine');
        await here.published(here.acme, report);
        await quiet();
        here.stub.failures[`POST /rest/v1/rpc/${call}`] = refuse(NOT_MEMBER);
        if (syncMe) here.stub.failures.sync_me = syncMe;
        const syncs = here.callsOf('sync_me').length;
        await rejects(step(here, report.id), 503, 'library_unavailable', said);
        assert.equal(here.callsOf('sync_me').length, syncs + 1);
        assert.equal(here.block().active.id, here.acme.id);
        assert.equal(here.local.holds(report.id, { stamp: here.stampOf(report) }), true);
      });

  it('Scenario: Given a read of Acme is on its way, when Beta is opened, then it is 409, never the data of Acme', async t => {
    const here = await workingInAcme(t);
    fromAlice(here, here.acme, 'Only for Acme');
    const held = here.stub.hold(`POST /rest/v1/rpc/${LIST}`);
    const reading = here.library.list({});
    reading.catch(() => {});
    await until(() => here.callsOf(LIST).length > 0, 'the read');
    await here.open(here.beta);
    held.release();
    await rejects(reading, 409, 'organization_changed');
  });

  it('Scenario: Given a read of Acme is on its way, when someone else signs in who has Acme open too, then it is 409, never what the first person read', async t => {
    const here = await startOrganizationLibrary(t);
    here.project.member(here.acme, BOB_GITHUB, 'analyst');
    await here.signIn(BOB_GITHUB);
    await here.open(here.acme);
    await here.shared.signOut();
    await here.signIn();
    await here.open(here.acme);
    fromAlice(here, here.acme);
    const reads = here.callsOf(LIST).length;
    const held = here.stub.hold(`POST /rest/v1/rpc/${LIST}`);
    const reading = here.library.list({});
    reading.catch(() => {});
    await until(() => here.callsOf(LIST).length > reads, 'the read');
    await here.shared.signOut();
    await here.signIn(BOB_GITHUB);
    assert.equal(here.block().active.id, here.acme.id);
    held.release();
    await rejects(reading, 409, 'organization_changed');
  });

  it('Scenario: Given a read of Acme is on its way, when the person signs out, then this computer answers', async t => {
    const here = await workingInAcme(t);
    fromAlice(here, here.acme, 'Only for Acme');
    const held = here.stub.hold(`POST /rest/v1/rpc/${LIST}`);
    const reading = here.library.list({});
    await until(() => here.callsOf(LIST).length > 0, 'the read');
    await here.shared.signOut();
    held.release();
    const list = await reading;
    assert.deepEqual(ids(list), []);
    assert.equal(list.organization, null);
  });
});

describe('Feature: deleting', () => {
  it('Scenario: Given an administrator deletes a report, when this computer holds it, then only a copy stamped for that person and organization goes with it', async t => {
    const here = await startOrganizationLibrary(t);
    here.project.member(here.acme, OCTOCAT, 'administrator');
    await here.signIn();
    await here.open(here.acme);
    const mine = await here.save('Mine');
    const alices = await here.save("Alice's, on the same computer");
    await here.published(here.acme, mine, alices);
    const record = here.saved(alices);
    record.organization = { ...record.organization, githubId: ALICE_GITHUB.githubId };
    assert.deepEqual(await removeFromAcme(here, mine.id), {
      ok: true,
      organization: named(here.acme),
    });
    await removeFromAcme(here, alices.id);
    assert.deepEqual(here.publishedIn(here.acme), []);
    assert.equal(here.saved(mine), undefined);
    assert.ok(here.saved(alices), 'not this person’s to remove');
    await rejects(removeFromAcme(here, mine.id), 404);
  });

  it('Scenario: Given a page that was loaded with no organization open, or with another one, when it deletes a report after Acme was opened, then it is 409 and nothing is deleted', async t => {
    const here = await workingInAcme(t);
    const report = await here.save('Mine');
    await here.published(here.acme, report);
    await here.shared.organizations.notNow();
    // The other way round: a page of Acme, and nothing is open any more.
    await rejects(
      here.library.remove(report.id, { organization: here.acme.id }),
      409,
      'organization_changed',
    );
    await here.open(here.acme);
    for (const organization of ['none', here.beta.id, '', ['none', here.acme.id], undefined])
      await rejects(
        here.library.remove(report.id, { organization }),
        409,
        'organization_changed',
        /Nothing was deleted/,
      );
    assert.equal(here.callsOf('threatlint_delete_report').length, 0);
    assert.ok(here.saved(report));
    await here.library.remove(report.id, { organization: here.acme.id });
    assert.deepEqual(here.publishedIn(here.acme), []);
    assert.equal(here.saved(report), undefined);
    await here.shared.organizations.notNow();
    const local = await here.save('Only here');
    assert.deepEqual(await here.library.remove(local.id, { organization: 'none' }), {
      ok: true,
      organization: null,
    });
  });

  it('Scenario: Given a request that names no organization, when it asks to delete on a 0004 project, then it is 409 with one open and with none; signed out, it deletes the person’s own as before, and never what was made for Acme', async t => {
    const here = await startOrganizationLibrary(t);
    const own = await here.save('The person’s own');
    await here.signIn();
    await here.open(here.acme);
    const forAcme = await here.save('For Acme');
    await here.published(here.acme, forAcme);
    const refused = query =>
      rejects(here.library.remove(own.id, query), 409, 'organization_changed', /Nothing was/);
    for (const query of [undefined, {}]) await refused(query);
    await here.shared.organizations.notNow();
    for (const query of [undefined, {}, { organization: here.acme.id }]) await refused(query);
    await rejects(here.library.remove(forAcme.id, { organization: 'none' }), 404);
    await here.shared.signOut();
    await refused({ organization: here.acme.id });
    await rejects(here.library.remove(forAcme.id), 404);
    assert.deepEqual(await here.library.remove(own.id), { ok: true });
    assert.ok(here.saved(forAcme));
    assert.deepEqual(here.publishedIn(here.acme), [forAcme.id]);
  });

  it('Scenario: Given the project deleted the report and its answer was lost, when the person deletes it again, then it succeeds and the copy here goes too', async t => {
    const here = await workingInAcme(t);
    const report = await here.save('Mine');
    await here.published(here.acme, report);
    const remove = 'POST /rest/v1/rpc/threatlint_delete_report';
    here.project.call(OCTOCAT, 'threatlint_delete_report', {
      p_org: here.acme.id,
      p_id: report.id,
    });
    here.stub.failures[remove] = DOWN;
    await rejects(removeFromAcme(here, report.id), 503, 'library_unavailable');
    assert.ok(here.saved(report));
    delete here.stub.failures[remove];
    assert.deepEqual(await removeFromAcme(here, report.id), {
      ok: true,
      organization: named(here.acme),
    });
    assert.equal(here.saved(report), undefined);
  });

  it('Scenario: Given a report that waits, when the person deletes it, then it goes from this computer once the project says that it has none, and nothing is deleted while that is unknown', async t => {
    const here = await workingInAcme(t);
    const report = await unsent(here, here.acme);
    here.offline = true;
    await rejects(removeFromAcme(here, report.id), 503, 'library_unavailable');
    assert.ok(here.saved(report));
    here.offline = false;
    assert.deepEqual(await removeFromAcme(here, report.id), {
      ok: true,
      organization: named(here.acme),
    });
    assert.equal(here.saved(report), undefined);
    assert.deepEqual(here.block().waiting, []);
  });

  for (const [what, held, call] of [
    ['its upload', 'storage:upload', 'storage:upload'],
    ['its publish', PUBLISH, `POST /rest/v1/rpc/${PUBLISH}`],
  ])
    it(`Scenario: Given a report that is being delivered (${what} is on its way), when the person deletes it, then the delete waits for the delivery and the report is gone from both, for good`, async t => {
      const here = await workingInAcme(t);
      const hold = here.stub.hold(call);
      const report = await here.save('On its way');
      await until(() => here.callsOf(held).length > 0, 'the delivery');
      const removing = removeFromAcme(here, report.id);
      await quiet();
      assert.deepEqual(here.callsOf('threatlint_delete_report'), []);
      hold.release();
      assert.deepEqual(await removing, { ok: true, organization: named(here.acme) });
      assert.equal(here.saved(report), undefined);
      await quiet();
      assert.deepEqual(here.publishedIn(here.acme), []);
      assert.deepEqual(here.block().waiting, []);
    });

  it('Scenario: Given many reports are being delivered, when a colleague’s report is deleted, or one that still waits for its turn, then neither waits for the others, and the second is never delivered', async t => {
    const here = await workingInAcme(t);
    const hers = fromAlice(here, here.acme);
    here.offline = true;
    const reports = [];
    for (const title of ['One', 'Two', 'Three']) reports.push(await here.save(title));
    await quiet();
    here.offline = false;
    const hold = here.stub.hold('storage:upload');
    here.shared.changed();
    await until(() => here.callsOf('storage:upload').length > 0, 'the first delivery');
    const [{ path: first }] = here.callsOf('storage:upload');
    const [onItsWay] = reports.filter(report => first.includes(report.id));
    const [deleted, delivered] = reports.filter(report => report !== onItsWay);
    for (const { id } of [hers, deleted]) {
      let answer = null;
      const removing = removeFromAcme(here, id).then(value => (answer = value));
      await until(() => answer, 'a delete that waits for no other report', 3000);
      assert.deepEqual(await removing, { ok: true, organization: named(here.acme) });
    }
    assert.equal(here.saved(deleted), undefined);
    assert.deepEqual(here.publishedIn(here.acme), [], 'the first upload still runs');
    hold.release();
    await here.published(here.acme, onItsWay, delivered);
    await quiet();
    assert.deepEqual(here.publishedIn(here.acme), [onItsWay.id, delivered.id].sort());
    assert.deepEqual(here.block().waiting, []);
  });

  it('Scenario: Given a viewer, or someone who was removed, when they delete, then it is 403 and nothing is deleted', async t => {
    const here = await workingInAcme(t);
    const hers = fromAlice(here, here.acme);
    here.project.member(here.acme, OCTOCAT, 'viewer');
    await rejects(removeFromAcme(here, hers.id), 403);
    here.project.end(here.acme, OCTOCAT);
    await rejects(removeFromAcme(here, hers.id), 403, 'not_member');
    assert.deepEqual(here.publishedIn(here.acme), [hers.id]);
  });
});
