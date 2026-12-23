'use strict';

/**
 * Feature: a ServiceNow review that is kept for a later update belongs to the organization its set was
 * started for (lib/avit-batch.cjs, lib/avit-review.cjs): a newer review replaces only the one kept for the
 * same organization, and only a set of that organization is told of a retry it waits for.
 */
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  ID,
  isolateEnvironment,
  avitReviewFixture: fixture,
} = require('./helpers/avit-review-fixture.cjs');

isolateEnvironment(after);

const { WRITE_BACK_INCOMPLETE } = require('../lib/avit-review.cjs');
const { createWorkScope } = require('../lib/work-scope.cjs');

const ACME = { project: 'project-1', githubId: '1', org: 'org_acme' };
// An update that may not be complete: the finished review is kept.
const INCOMPLETE = {
  code: WRITE_BACK_INCOMPLETE,
  stdout: '',
  stderr: 'ERROR: synthetic interruption',
};

/** Sets of one AVIT; run(organization) answers its events, kept(organization) what is kept for it. */
function sets(t, options) {
  const at = { now: null };
  const work = createWorkScope({ current: () => at.now });
  const f = fixture(t, { ...options, work });
  const run = async (organization, name = 'Set') => {
    const events = [];
    await f.batch.run(
      { ...f.message, avits: ID },
      event => events.push(event),
      new AbortController(),
      { runId: name, name, organization },
    );
    return events;
  };
  const kept = organization => {
    at.now = organization;
    return f.batch.keptReviews().length;
  };
  return { ...f, at, run, kept };
}

describe('Feature: a kept ServiceNow review belongs to one organization', () => {
  it('Scenario: Given the same AVIT kept for Acme and as own work, when a newer review of Acme reaches ServiceNow, then only Acme’s is replaced', async t => {
    const f = sets(t, { cli: { resolve: [INCOMPLETE, INCOMPLETE] } });
    await f.run(ACME);
    assert.deepEqual([f.kept(ACME), f.kept(null)], [1, 0]);
    await f.run(null);
    assert.deepEqual([f.kept(ACME), f.kept(null)], [1, 1]);
    await f.run(ACME);
    assert.deepEqual([f.kept(ACME), f.kept(null)], [0, 1]);
  });

  it('Scenario: Given a retry of Acme’s kept review that runs, when a set of Acme and an own one reach the AVIT, then Acme’s shows the retry’s result and only the own one reviews it again', async t => {
    const updating = Promise.withResolvers();
    const gate = Promise.withResolvers();
    const f = sets(t, {
      cli: {
        resolve: [
          INCOMPLETE,
          async () => {
            updating.resolve();
            await gate.promise;
          },
        ],
      },
    });
    await f.run(ACME);
    f.at.now = ACME;
    const [{ id }] = f.batch.keptReviews();
    const prepared = f.batch.prepareRetry({ ...f.message, id }, { name: 'the retry of Set 1' });
    const retry = f.batch.retryWriteback(prepared, () => {});
    await updating.promise;
    assert.equal(f.models.length, 1);
    const [theirs, own] = [f.run(ACME, 'Set 2'), f.run(null, 'Set 3')];
    await new Promise(resolve => setTimeout(resolve, 50));
    gate.resolve();
    await retry;
    assert.match(JSON.stringify(await theirs), /the retry of Set 1/);
    assert.doesNotMatch(JSON.stringify(await own), /the retry of Set 1/);
    assert.equal(f.models.length, 2);
  });
});
