'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createClaims, claimKey, scannerClaimKey } = require('../lib/review-claims.cjs');

const KEY = claimKey('https://contoso.service-now.com', 'AVIT0000001');
const settledWith = async promise => {
  let value = 'pending';
  promise.then(result => {
    value = result;
  });
  await new Promise(resolve => setImmediate(resolve));
  return value;
};

describe('Feature: review-set claims on ServiceNow records', () => {
  it('Scenario: Given an instance and a number, when keyed, then case and a trailing slash do not matter', () => {
    assert.equal(KEY, 'https://contoso.service-now.com|AVIT0000001');
    assert.equal(claimKey(' HTTPS://Contoso.Service-Now.com/ ', 'avit0000001'), KEY);
    assert.notEqual(claimKey('https://other.service-now.com', 'AVIT0000001'), KEY);
    assert.equal(claimKey(undefined, 'sctask1000001'), '|SCTASK1000001');
  });

  it('Scenario: Given a DefectDojo or SonarQube finding, when keyed, then its tool and connection count, its reference keeps its case, and no key equals a ServiceNow key', () => {
    const key = scannerClaimKey('sonar', 'https://sonar.example.test', 'SONAR-AYxExampleKey01');
    assert.equal(key, 'sonar|https://sonar.example.test|SONAR-AYxExampleKey01');
    assert.notEqual(
      scannerClaimKey('sonar', 'https://sonar.example.test', 'SONAR-AYXEXAMPLEKEY01'),
      key,
      'SonarQube keys are case-sensitive',
    );
    assert.notEqual(
      scannerClaimKey('sonar', 'https://other.example.test', 'SONAR-AYxExampleKey01'),
      key,
    );
    assert.notEqual(
      scannerClaimKey('dojo', 'https://sonar.example.test', 'SONAR-AYxExampleKey01'),
      key,
    );
    assert.equal(claimKey('https://dojo.example.test', 'DOJO-1').startsWith('dojo|'), false);
  });

  it('Scenario: Given a set that names nothing, when it holds a record, then other sets are told another review set holds it', () => {
    const claims = createClaims();
    const unnamed = claims.join(),
      other = claims.join({ runId: 'two', name: 'Set 2' });
    unnamed.claim(KEY);
    assert.deepEqual(other.holder(KEY), { runId: null, name: 'another review set' });
    const named = claims.join({ runId: 'three', name: 'Set 3', label: 'Nightly', seq: 3 });
    named.claim(claimKey('https://contoso.service-now.com', 'AVIT0000002'));
    assert.deepEqual(
      other.holder(claimKey('https://contoso.service-now.com', 'AVIT0000002')),
      { runId: 'three', name: 'Set 3' },
      'only the id and name are told',
    );
  });

  it('Scenario: Given one set holds a record, when another claims it, then it waits for the owner’s final event', async () => {
    const claims = createClaims();
    const one = claims.join({ runId: 'one', name: 'Set 1' }),
      two = claims.join({ runId: 'two', name: 'Set 2' });
    const owned = one.claim(KEY);
    assert.equal(owned.owned, true);
    assert.deepEqual(two.holder(KEY), { runId: 'one', name: 'Set 1' });
    assert.equal(two.holder(claimKey('https://contoso.service-now.com', 'AVIT0000002')), null);
    const waiting = two.claim(KEY);
    assert.equal(waiting.owned, false);
    assert.equal(waiting.settled, false);
    assert.deepEqual(waiting.owner, { runId: 'one', name: 'Set 1' });
    assert.equal(await settledWith(waiting.wait), 'pending');
    const outcome = { stage: 'done', result: 'noted' };
    owned.release(outcome);
    owned.release(null);
    assert.equal(await settledWith(waiting.wait), outcome, 'a second release is a no-op');
  });

  it('Scenario: Given the owner stops before deciding, when it releases nothing, then the waiting set takes the record over', async () => {
    const claims = createClaims();
    const one = claims.join({ runId: 'one', name: 'Set 1' }),
      two = claims.join({ runId: 'two', name: 'Set 2' });
    const owned = one.claim(KEY),
      waiting = two.claim(KEY);
    owned.release(null);
    assert.equal(await settledWith(waiting.wait), null);
    assert.equal(two.holder(KEY), null);
    assert.equal(two.claim(KEY).owned, true);
    assert.equal(one.claim(KEY).owned, false, 'the record now belongs to the set that took over');
  });

  it('Scenario: Given a decided record, when a set that was running at the decision reaches it later, then it reuses the outcome; a set started afterwards reviews it afresh', async () => {
    const claims = createClaims();
    const one = claims.join({ runId: 'one', name: 'Set 1' }),
      two = claims.join({ runId: 'two', name: 'Set 2' });
    const outcome = { stage: 'done', result: 'closed' };
    one.claim(KEY).release(outcome);
    one.leave();
    assert.deepEqual(two.holder(KEY), { runId: 'one', name: 'Set 1' });
    const later = two.claim(KEY);
    assert.equal(later.owned, false);
    assert.equal(later.settled, true);
    assert.equal(await later.wait, outcome);
    const three = claims.join({ runId: 'three', name: 'Set 3' });
    assert.equal(three.holder(KEY), null);
    assert.equal(three.claim(KEY).owned, true, 'a new set reruns a record decided before it began');
  });

  it('Scenario: Given a record decided while a set was running, when a set started afterwards reruns it, then the earlier set still uses that decision whether the rerun stops, fails or decides', async () => {
    const claims = createClaims();
    const busy = claims.join({ runId: 'one', name: 'Set 1' }),
      deciding = claims.join({ runId: 'two', name: 'Set 2' });
    const closed = { stage: 'done', result: 'closed' };
    deciding.claim(KEY).release(closed);
    deciding.leave();
    const rerun = claims.join({ runId: 'three', name: 'Set 3' });
    const rerunning = rerun.claim(KEY);
    assert.equal(rerunning.owned, true, 'a set started after the decision reruns the record');
    assert.deepEqual(busy.holder(KEY), { runId: 'two', name: 'Set 2' }, 'not the rerun');
    const reached = busy.claim(KEY);
    assert.deepEqual([reached.owned, reached.settled], [false, true]);
    assert.equal(await reached.wait, closed);
    const later = claims.join({ runId: 'four', name: 'Set 4' });
    const waiting = later.claim(KEY);
    assert.deepEqual(
      [waiting.owned, waiting.settled],
      [false, false],
      'a later set waits on the rerun',
    );
    // The rerun stops (or fails before updating anything): its claim settles undecided.
    rerunning.release(null);
    assert.equal(await settledWith(waiting.wait), null);
    assert.deepEqual(
      busy.holder(KEY),
      { runId: 'two', name: 'Set 2' },
      'the decision outlives the rerun',
    );
    assert.equal(busy.claim(KEY).owned, false, 'so the earlier set never reviews it again');
    // The set that takes over decides: the latest decision is what every set running before it uses.
    const again = later.claim(KEY);
    assert.equal(again.owned, true);
    const noted = { stage: 'done', result: 'noted' };
    again.release(noted);
    assert.equal(await busy.claim(KEY).wait, noted);
    assert.equal(await rerun.claim(KEY).wait, noted);
    for (const member of [busy, rerun, later]) member.leave();
    assert.equal(claims.join().claim(KEY).owned, true, 'with no set running, nothing is kept');
  });

  it('Scenario: Given a set ends holding claims, when it leaves, then waiters take over and outcomes no running set can use are forgotten', async () => {
    const claims = createClaims();
    const one = claims.join({ runId: 'one', name: 'Set 1' }),
      two = claims.join({ runId: 'two', name: 'Set 2' });
    one.claim(KEY);
    const waiting = two.claim(KEY);
    const decidedKey = claimKey('https://contoso.service-now.com', 'SCTASK1000001');
    one.claim(decidedKey).release({ stage: 'done', result: 'closed' });
    one.leave();
    assert.equal(await settledWith(waiting.wait), null);
    assert.equal(two.claim(KEY).owned, true);
    assert.equal(two.claim(decidedKey).owned, false, 'still running when it was decided');
    two.leave();
    const next = claims.join({ runId: 'next', name: 'Set 3' });
    assert.equal(next.holder(KEY), null, 'leaving released the record');
    assert.equal(next.claim(decidedKey).owned, true);
  });
});
