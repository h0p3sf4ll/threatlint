'use strict';

/**
 * Specification of the gateway rate limiter (web/lib/gateway/rate-limits.cjs) over fake requests and
 * responses: the per-IP sign-in budget, per-actor operation budgets, the key cap and the admission of at
 * most four concurrent sign-ins.
 */
const { describe, it, mock } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { createRateLimiter } = require('../lib/gateway/rate-limits.cjs');

function request(address = '203.0.113.1', realIp) {
  return { socket: { remoteAddress: address }, headers: { 'x-real-ip': realIp } };
}

/** A response that records status, headers and body, and can emit finish and close. */
function response() {
  const res = new EventEmitter();
  res.headers = {};
  res.set = (name, value) => {
    res.headers[name] = value;
    return res;
  };
  res.status = code => {
    res.statusCode = code;
    return res;
  };
  res.json = body => {
    res.body = body;
    return res;
  };
  return res;
}

/** Runs admitSignIn and says whether it called next. */
function admit(limiter, req = request(), res = response()) {
  let admitted = false;
  limiter.admitSignIn(req, res, () => {
    admitted = true;
  });
  return { admitted, res };
}

describe('Feature: the gateway rate limiter', () => {
  it('Scenario: Given one socket IP when it signs in 100 times then the 101st is refused and a profile actor operation is still allowed', () => {
    const limiter = createRateLimiter();
    for (let index = 0; index < 100; index++) assert.equal(limiter.limit(request()), true);
    assert.equal(limiter.limit(request()), false);
    assert.equal(limiter.limit(request('203.0.113.2')), true, 'another IP has its own budget');
    assert.equal(limiter.limit(request(), 'member-search', 'profile-1'), true);
  });

  const VISITOR = '198.51.100.7',
    OTHER = '198.51.100.8';
  for (const [name, trustProxy, first, second, separate] of [
    [
      'two visitors behind a trusted proxy',
      true,
      ['127.0.0.1', VISITOR],
      ['127.0.0.1', OTHER],
      true,
    ],
    ['one behind the proxy on ::1', true, ['::1', VISITOR], ['::ffff:127.0.0.1', VISITOR], false],
    ['two when no proxy is trusted', false, ['127.0.0.1', VISITOR], ['127.0.0.1', OTHER], false],
    ['one that is not the proxy', true, ['203.0.113.1', VISITOR], ['203.0.113.1', OTHER], false],
    ['two unreadable addresses', true, ['127.0.0.1', 'a, b'], ['127.0.0.1', undefined], false],
    ['two IPv4 visitors in IPv6 form', true, ['::1', `::ffff:${VISITOR}`], ['::1', OTHER], true],
    ['one IPv6 network', true, ['::1', '2001:db8:1:2::1'], ['::1', '2001:DB8:1:2:ffff::9'], false],
    ['two IPv6 networks', true, ['::1', '2001:db8:1:2::1'], ['::1', '2001:db8:1:3::1'], true],
  ])
    it(`Scenario: Given ${name} when the first address uses up its sign-ins then the second ${separate ? 'keeps its own' : 'has none left'}`, () => {
      const limiter = createRateLimiter({ trustProxy });
      for (let index = 0; index < 100; index++) limiter.limit(request(...first));
      assert.equal(limiter.limit(request(...first)), false);
      assert.equal(limiter.limit(request(...second)), separate);
    });

  it('Scenario: Given an actor operation when it is used 100 times then only that actor and operation is refused', () => {
    const limiter = createRateLimiter();
    for (let index = 0; index < 100; index++)
      assert.equal(limiter.limit(request(), 'member-search', 'profile-1'), true);
    assert.equal(limiter.limit(request(), 'member-search', 'profile-1'), false);
    assert.equal(limiter.limit(request(), 'member-search', 'profile-2'), true);
    assert.equal(limiter.limit(request(), 'organization-create', 'profile-1'), true);
    assert.equal(limiter.limit(request()), true, 'the sign-in budget is separate');
  });

  it('Scenario: Given 10000 live keys when a new key arrives then it is refused and an existing key is still allowed', () => {
    const limiter = createRateLimiter();
    for (let index = 0; index < 10000; index++)
      assert.equal(limiter.limit(request(), 'member-search', `profile-${index}`), true);
    assert.equal(limiter.limit(request(), 'member-search', 'profile-new'), false);
    assert.equal(limiter.limit(request(), 'member-search', 'profile-0'), true);
  });

  it('Scenario: Given sign-ins from 10000 IPv6 networks of one visitor when others arrive then a new visitor and a profile operation are allowed and only the oldest budget is forgotten', () => {
    const limiter = createRateLimiter({ trustProxy: true });
    const visitor = index => request('::1', `2001:db8:1:${index.toString(16)}::1`);
    for (const index of [0, 1])
      for (let count = 0; count < 100; count++) limiter.limit(visitor(index));
    for (let index = 2; index < 10000; index++) limiter.limit(visitor(index));
    assert.equal(limiter.limit(request('::1', '198.51.100.7')), true);
    assert.equal(limiter.limit(request(), 'member-search', 'profile-1'), true);
    assert.equal(limiter.limit(visitor(1)), false, 'the second oldest is still counted');
    assert.equal(limiter.limit(visitor(0)), true);
  });

  it('Scenario: Given four admitted sign-ins when a fifth arrives then it gets 429 with Retry-After 900 until one response finishes or closes', () => {
    const limiter = createRateLimiter();
    const pending = [0, 1, 2, 3].map(() => admit(limiter));
    assert.ok(pending.every(attempt => attempt.admitted));
    const refused = admit(limiter);
    assert.equal(refused.admitted, false);
    assert.equal(refused.res.statusCode, 429);
    assert.equal(refused.res.headers['Retry-After'], '900');
    assert.deepEqual(refused.res.body, { error: 'Too many sign-in attempts. Try again later.' });
    pending[0].res.emit('finish');
    assert.equal(admit(limiter).admitted, true);
    assert.equal(admit(limiter).admitted, false);
    pending[1].res.emit('close');
    assert.equal(admit(limiter).admitted, true);
  });

  it('Scenario: Given an admitted sign-in whose response both finishes and closes when the slot is released then it is released once', () => {
    const limiter = createRateLimiter();
    const first = admit(limiter);
    [1, 2, 3].forEach(() => admit(limiter));
    first.res.emit('finish');
    first.res.emit('close');
    assert.equal(admit(limiter).admitted, true);
    assert.equal(admit(limiter).admitted, false, 'finish and close freed only one slot');
  });

  it('Scenario: Given an injected clock when 15 minutes pass after a budget is exhausted then its bucket expires and the budget resets', () => {
    let time = 1_000_000;
    const limiter = createRateLimiter({ now: () => time });
    for (let index = 0; index < 100; index++) limiter.limit(request());
    assert.equal(limiter.limit(request()), false);
    time += 15 * 60_000 - 1;
    assert.equal(limiter.limit(request()), false, 'one millisecond early it is still refused');
    time += 1;
    assert.equal(limiter.limit(request()), true);
  });

  it('Scenario: Given an injected clock when 10000 keys have expired then a new key is allowed again', () => {
    let time = 0;
    const limiter = createRateLimiter({ now: () => time });
    for (let index = 0; index < 10000; index++)
      limiter.limit(request(), 'member-search', `profile-${index}`);
    assert.equal(limiter.limit(request(), 'member-search', 'profile-new'), false);
    time += 15 * 60_000;
    assert.equal(limiter.limit(request(), 'member-search', 'profile-new'), true);
  });

  it('Scenario: Given no injected clock when Date is mocked after the limiter was created then the limiter reads the mocked Date at call time, as the gateway always did', t => {
    const limiter = createRateLimiter();
    mock.timers.enable({ apis: ['Date'], now: Date.now() });
    t.after(() => mock.timers.reset());
    for (let index = 0; index < 100; index++) limiter.limit(request());
    assert.equal(limiter.limit(request()), false);
    mock.timers.tick(15 * 60_000);
    assert.equal(limiter.limit(request()), true);
  });

  it('Scenario: Given two limiters when one is exhausted then the other keeps its own budget and pending count', () => {
    const first = createRateLimiter(),
      second = createRateLimiter();
    for (let index = 0; index < 100; index++) first.limit(request());
    assert.equal(first.limit(request()), false);
    assert.equal(second.limit(request()), true);
    const busy = createRateLimiter(),
      idle = createRateLimiter();
    [0, 1, 2, 3].forEach(() => admit(busy));
    assert.equal(admit(busy).admitted, false);
    assert.equal(admit(idle).admitted, true);
  });
});
