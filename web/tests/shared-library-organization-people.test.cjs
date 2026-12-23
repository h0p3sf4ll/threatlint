'use strict';

/**
 * Several people, and several projects, on one computer's report store: whoever is signed in never
 * publishes, sees or is shown as theirs what another person's work made for an organization
 * (the stamps of lib/report-writer.cjs, read by publish-target.cjs and report-library.cjs).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { sharedLibraryConfig } = require('../lib/shared-library/config.cjs');
const { fakeSupabase, ALICE, CODE, PROJECT_ENV } = require('./helpers/supabase-fake.cjs');
const {
  startOrganizationLibrary,
  until,
  quiet,
  ALICE_GITHUB,
  BOB_GITHUB,
} = require('./helpers/organization-library.cjs');

const signOut = here => here.shared.signOut();

/** Alice, an administrator of Acme, has it open on this computer. */
async function aliceInAcme(t, options) {
  const here = await startOrganizationLibrary(t, options);
  here.project.member(here.acme, BOB_GITHUB, 'analyst');
  await here.signIn(ALICE_GITHUB);
  await here.open(here.acme);
  return here;
}

describe('Feature: two people on one computer', () => {
  it('Scenario: Given Alice saved a report offline, when Bob signs in and opens the same organization, then it is not published as his, he does not see it, and Alice’s next sign-in publishes it as hers', async t => {
    const here = await aliceInAcme(t);
    here.stub.failures['storage:upload'] = () => ({ status: 503, body: {}, headers: {} });
    const hers = await here.save('Hers');
    await until(() => here.callsOf('storage:upload').length > 0, 'the failed upload');
    await signOut(here);
    delete here.stub.failures['storage:upload'];
    await here.signIn(BOB_GITHUB);
    await here.open(here.acme);
    assert.deepEqual(here.block().waiting, []);
    const his = await here.save('His');
    await here.published(here.acme, his);
    assert.deepEqual(here.publishedIn(here.acme), [his.id]);
    assert.equal(here.project.report(here.acme, his.id).owner_github_id, BOB_GITHUB.githubId);
    await assert.rejects(here.library.get(hers.id), { status: 404 });
    await signOut(here);
    await here.signIn(ALICE_GITHUB);
    await here.published(here.acme, hers);
    assert.equal(here.project.report(here.acme, hers.id).owner_github_id, ALICE_GITHUB.githubId);
  });

  it('Scenario: Given Alice’s import runs, when it ends after Bob signed in, then the report is hers for Acme: Bob neither sees nor delivers it, and it goes when she signs in again', async t => {
    const here = await aliceInAcme(t);
    const work = here.work();
    assert.equal(work.githubId, ALICE_GITHUB.githubId);
    await signOut(here);
    await here.signIn(BOB_GITHUB);
    await here.open(here.acme);
    const report = await here.save('Alice’s import', { context: work });
    await quiet();
    assert.equal(here.stampOf(report).githubId, ALICE_GITHUB.githubId);
    assert.deepEqual(here.publishedIn(here.acme), []);
    assert.deepEqual(here.block().waiting, []);
    await assert.rejects(here.library.get(report.id), { status: 404 });
    await here.shared.organizations.notNow();
    assert.deepEqual((await here.library.list({})).reports, []);
    await signOut(here);
    assert.deepEqual((await here.library.list({})).reports, []);
    await here.signIn(ALICE_GITHUB);
    await here.published(here.acme, report);
    assert.equal(here.project.report(here.acme, report.id).owner_github_id, ALICE_GITHUB.githubId);
  });
});

describe('Feature: the same store with a 0001 project', () => {
  const uploads = team => team.calls.filter(call => call.startsWith('upload:'));
  const uploaded = (team, report) => uploads(team).some(call => call.includes(report.id));

  /** Alice signed in to a 0001 project with an email code, on the storage of here. */
  async function memberOf0001(here) {
    const team = fakeSupabase();
    await here.restart({ config: sharedLibraryConfig(PROJECT_ENV), fetchImpl: team.fetchImpl });
    await here.shared.requestCode(ALICE.email);
    await here.shared.verifyCode(ALICE.email, CODE);
    return team;
  }

  it('Scenario: Given a report stamped for Acme by a sign-in here, when a member of a 0001 project signs in, then no earlier report is offered, "share them too" is refused, and only new reports are published', async t => {
    const here = await aliceInAcme(t);
    here.stub.failures['storage:upload'] = () => ({ status: 503, body: {}, headers: {} });
    const stamped = await here.save('For Acme');
    await until(() => here.callsOf('storage:upload').length > 0, 'the failed upload');
    await signOut(here);
    const plain = await here.save('Without a stamp');
    const team = await memberOf0001(here);
    assert.deepEqual(here.shared.status().consent, { needed: true, existing: 0 });
    await assert.rejects(here.shared.consent(true), { code: 'earlier_reports_not_yours' });
    await here.atRealTime();
    await here.shared.consent(false);
    await here.atRealTime();
    const fresh = await here.save('New');
    await until(() => uploaded(team, fresh), 'the new report');
    await quiet();
    assert.equal(uploaded(team, stamped), false);
    assert.equal(uploaded(team, plain), false);
  });

  it('Scenario: Given a store that only this member has used, with a report stamped for Acme in it, when they share the existing reports too, then that one is neither counted nor published', async t => {
    const here = await startOrganizationLibrary(t);
    const stamped = await here.save('For Acme');
    const plain = await here.save('Without a stamp');
    const record = [...here.store.sessions.values()]
      .flatMap(session => session.reports)
      .find(report => report.id === stamped.id);
    record.organization = {
      project: 'abcdefghijklmnopqrst.supabase.co',
      githubId: ALICE_GITHUB.githubId,
      org: here.acme.id,
      at: here.clock(),
    };
    here.store.save();
    const team = await memberOf0001(here);
    assert.deepEqual(here.shared.status().consent, { needed: true, existing: 1 });
    await here.shared.consent(true);
    await until(() => uploaded(team, plain), 'the report without a stamp');
    await quiet();
    assert.equal(uploaded(team, stamped), false);
    const list = await here.library.list({});
    assert.equal('organization' in list, false);
    assert.equal(list.reports[0].mine, true);
  });
});
