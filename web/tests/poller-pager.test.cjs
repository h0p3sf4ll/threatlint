'use strict';

// Specifies web/public/poller-pager.js: createPoller sends one request at a time and schedules the
// next only after an answer; createPager lets the latest load win and moves the page only on commit.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { loadPublicScript, publicSource, settle } = require('./helpers/dom.cjs');
const { createPoller, createPager } = require('../public/poller-pager.js');

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((done, fail) => {
    resolve = done;
    reject = fail;
  });
  return { promise, resolve, reject };
}

/** Timers the scenario runs by hand. */
function clock() {
  const pending = new Map();
  let next = 1;
  return {
    setTimeout: (callback, ms) => {
      const id = next++;
      pending.set(id, { callback, ms });
      return id;
    },
    clearTimeout: id => {
      pending.delete(id);
    },
    delays: () => [...pending.values()].map(timer => timer.ms),
    fire() {
      for (const [id, timer] of [...pending]) {
        pending.delete(id);
        timer.callback();
      }
    },
  };
}

/**
 * A poller over held requests. `onResult` and `onError` default to returning `result` and
 * `retry`; every call is logged with what active and inFlight read at that moment.
 */
function harness({ result = null, retry = null, ...handlers } = {}) {
  const timers = clock();
  const requests = [];
  const log = [];
  const poller = createPoller({
    request(signal) {
      const held = deferred();
      requests.push({ signal, held });
      return held.promise;
    },
    onResult(value) {
      log.push(['result', value, poller.active, poller.inFlight]);
      return handlers.onResult ? handlers.onResult(value, poller) : result;
    },
    onError(error) {
      log.push(['error', error.message, poller.active, poller.inFlight]);
      return handlers.onError ? handlers.onError(error, poller) : retry;
    },
    onSettle() {
      log.push(['settle', poller.active, poller.inFlight, timers.delays().length]);
    },
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    AbortController,
  });
  return { poller, timers, requests, log };
}

describe('Feature: createPoller sends one request at a time', () => {
  it('Scenario: Given start(0), when it is called, then the request runs once within that call with an AbortSignal, and active and inFlight are true', () => {
    const { poller, requests } = harness();
    poller.start(0);
    assert.equal(requests.length, 1);
    assert.ok(requests[0].signal instanceof AbortSignal);
    assert.equal(poller.active, true);
    assert.equal(poller.inFlight, true);
  });

  it('Scenario: Given start(1500), when it is called, then no request is sent until the 1500 ms timer fires', () => {
    const { poller, timers, requests } = harness();
    poller.start(1500);
    assert.equal(requests.length, 0);
    assert.deepEqual(timers.delays(), [1500]);
    assert.equal(poller.active, true);
    assert.equal(poller.inFlight, false);
    timers.fire();
    assert.equal(requests.length, 1);
  });

  it('Scenario: Given onResult returns 1200, when the answer arrives, then inFlight is false, one 1200 ms timer is pending and the next request starts only when it fires', async () => {
    const { poller, timers, requests } = harness({ result: 1200 });
    poller.start(0);
    assert.deepEqual(timers.delays(), [], 'nothing is scheduled while the request is in flight');
    requests[0].held.resolve('running');
    await settle();
    assert.equal(poller.inFlight, false);
    assert.equal(poller.active, true);
    assert.deepEqual(timers.delays(), [1200]);
    assert.equal(requests.length, 1);
    timers.fire();
    assert.equal(requests.length, 2);
  });

  it('Scenario: Given an answer slower than the delay, when time passes, then no second request is ever in flight', async () => {
    const { poller, timers, requests } = harness({ result: 100 });
    poller.start(0);
    timers.fire();
    timers.fire();
    await settle();
    assert.equal(requests.length, 1);
    requests[0].held.resolve('running');
    await settle();
    timers.fire();
    assert.equal(requests.length, 2);
    timers.fire();
    assert.equal(requests.length, 2);
  });

  it('Scenario: Given onResult returns null, when the answer arrives, then no timer is pending and active is false', async () => {
    const { poller, timers, requests } = harness({ result: null });
    poller.start(0);
    requests[0].held.resolve('done');
    await settle();
    assert.deepEqual(timers.delays(), []);
    assert.equal(poller.active, false);
    assert.equal(poller.inFlight, false);
  });

  it('Scenario: Given onResult and onError run, when they are called, then inFlight is still true', async () => {
    const { poller, requests, log } = harness({ result: 50, retry: null });
    poller.start(0);
    requests[0].held.resolve('first');
    await settle();
    poller.now();
    requests[1].held.reject(new Error('refused'));
    await settle();
    assert.deepEqual(
      log.filter(entry => entry[0] !== 'settle'),
      [
        ['result', 'first', true, true],
        ['error', 'refused', true, true],
      ],
    );
  });

  it('Scenario: Given the request rejects, when onError returns 3000, then a 3000 ms timer is pending; when it returns null, then polling stops', async () => {
    const retrying = harness({ retry: 3000 });
    retrying.poller.start(0);
    retrying.requests[0].held.reject(new Error('busy'));
    await settle();
    assert.deepEqual(retrying.timers.delays(), [3000]);
    assert.equal(retrying.poller.active, true);
    const stopping = harness({ retry: null });
    stopping.poller.start(0);
    stopping.requests[0].held.reject(new Error('gone'));
    await settle();
    assert.deepEqual(stopping.timers.delays(), []);
    assert.equal(stopping.poller.active, false);
    assert.deepEqual(stopping.log[0], ['error', 'gone', true, true]);
  });

  it('Scenario: Given request throws before it returns a promise, when start(0) is called, then onError receives the error', async () => {
    const timers = clock();
    const seen = [];
    const poller = createPoller({
      request() {
        throw new Error('no profile');
      },
      onResult: () => assert.fail('no result'),
      onError: error => {
        seen.push(error.message);
        return null;
      },
      setTimeout: timers.setTimeout,
      clearTimeout: timers.clearTimeout,
    });
    poller.start(0);
    await settle();
    assert.deepEqual(seen, ['no profile']);
    assert.equal(poller.active, false);
  });

  it('Scenario: Given onResult throws, when the answer arrives, then onError receives the thrown error and decides what follows', async () => {
    const { poller, timers, requests, log } = harness({
      onResult: () => {
        throw new Error('render failed');
      },
      retry: 3000,
    });
    poller.start(0);
    requests[0].held.resolve('odd');
    await settle();
    assert.deepEqual(log.slice(0, 2), [
      ['result', 'odd', true, true],
      ['error', 'render failed', true, true],
    ]);
    assert.deepEqual(timers.delays(), [3000]);
  });

  it('Scenario: Given stop() while a request is in flight, when its answer or rejection arrives late, then the signal was aborted and none of onResult, onError or onSettle runs', async () => {
    for (const settleLate of [
      held => held.resolve('late'),
      held => held.reject(new Error('late')),
    ]) {
      const { poller, timers, requests, log } = harness({ result: 1000, retry: 1000 });
      poller.start(0);
      poller.stop();
      assert.equal(requests[0].signal.aborted, true);
      assert.equal(poller.active, false);
      assert.equal(poller.inFlight, false);
      settleLate(requests[0].held);
      await settle();
      assert.deepEqual(log, []);
      assert.deepEqual(timers.delays(), []);
    }
  });

  it('Scenario: Given start() while a request is in flight, when the old answer arrives, then it is ignored and the new request stands', async () => {
    const { poller, requests, log } = harness({ result: null });
    poller.start(0);
    poller.start(0);
    assert.equal(requests.length, 2);
    assert.equal(requests[0].signal.aborted, true);
    requests[0].held.resolve('old');
    await settle();
    assert.deepEqual(log, []);
    assert.equal(poller.inFlight, true);
    requests[1].held.resolve('new');
    await settle();
    assert.deepEqual(log[0], ['result', 'new', true, true]);
  });

  it('Scenario: Given now(), when a request is in flight then nothing happens; when a timer is pending it is cleared and a request starts at once; after stop() polling resumes', async () => {
    const { poller, timers, requests } = harness({ result: 1200 });
    poller.start(0);
    poller.now();
    assert.equal(requests.length, 1);
    requests[0].held.resolve('running');
    await settle();
    assert.deepEqual(timers.delays(), [1200]);
    poller.now();
    assert.equal(requests.length, 2);
    assert.deepEqual(timers.delays(), []);
    poller.stop();
    poller.now();
    assert.equal(requests.length, 3);
    assert.equal(poller.active, true);
  });

  it('Scenario: Given onSettle, when an answer is handled, then it runs after active and inFlight reflect the outcome and before the next timer is set', async () => {
    const live = harness({ result: 1200 });
    live.poller.start(0);
    live.requests[0].held.resolve('running');
    await settle();
    assert.deepEqual(live.log.at(-1), ['settle', true, false, 0]);
    const done = harness({ result: null });
    done.poller.start(0);
    done.requests[0].held.resolve('done');
    await settle();
    assert.deepEqual(done.log.at(-1), ['settle', false, false, 0]);
  });

  it('Scenario: Given start() or stop() is called inside onResult, when onResult returns a delay, then that delay is ignored and the newer schedule stands', async () => {
    const restarted = harness({
      onResult: (_value, poller) => {
        poller.start(5000);
        return 1200;
      },
    });
    restarted.poller.start(0);
    restarted.requests[0].held.resolve('x');
    await settle();
    assert.deepEqual(restarted.timers.delays(), [5000]);
    assert.equal(
      restarted.log.some(entry => entry[0] === 'settle'),
      false,
    );
    const stopped = harness({
      onResult: (_value, poller) => {
        poller.stop();
        return 1200;
      },
    });
    stopped.poller.start(0);
    stopped.requests[0].held.resolve('x');
    await settle();
    assert.deepEqual(stopped.timers.delays(), []);
    assert.equal(stopped.poller.active, false);
  });
});

describe('Feature: createPager lets the latest load win', () => {
  function pages() {
    const calls = [];
    const fetchPage = (page, signal) => {
      const held = deferred();
      calls.push({ page, signal, held });
      return held.promise;
    };
    return { calls, fetchPage };
  }

  it('Scenario: Given load(false), when it is called, then fetchPage(1, signal) runs within that call and busy is true; given commit(3, true), then load(true) asks for page 4', async () => {
    const pager = createPager({ AbortController });
    const { calls, fetchPage } = pages();
    const first = pager.load(false, fetchPage);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].page, 1);
    assert.ok(calls[0].signal instanceof AbortSignal);
    assert.equal(pager.busy, true);
    calls[0].held.resolve({ items: ['a'] });
    assert.deepEqual(await first, { page: 1, payload: { items: ['a'] } });
    assert.equal(pager.busy, false);
    assert.equal(pager.page, 0, 'the page moves only on commit');
    pager.commit(3, true);
    assert.equal(pager.page, 3);
    assert.equal(pager.hasMore, true);
    void pager.load(true, fetchPage);
    assert.equal(calls[1].page, 4);
  });

  it('Scenario: Given two loads, when the first answers last, then the first resolves stale, a rejection of it is swallowed, and only the second resolves with its page', async () => {
    for (const late of [held => held.resolve('old'), held => held.reject(new Error('old'))]) {
      const pager = createPager({ AbortController });
      const { calls, fetchPage } = pages();
      const first = pager.load(false, fetchPage);
      const second = pager.load(false, fetchPage);
      assert.equal(calls[0].signal.aborted, true);
      calls[1].held.resolve('new');
      assert.deepEqual(await second, { page: 1, payload: 'new' });
      late(calls[0].held);
      assert.deepEqual(await first, { stale: true });
      assert.equal(pager.busy, false);
    }
  });

  it('Scenario: Given invalidate() during a load, then its signal is aborted, busy is false and it resolves stale; given reset(), then page is 0 and hasMore false as well', async () => {
    const pager = createPager({ AbortController });
    const { calls, fetchPage } = pages();
    pager.commit(2, true);
    const loading = pager.load(true, fetchPage);
    pager.invalidate();
    assert.equal(calls[0].signal.aborted, true);
    assert.equal(pager.busy, false);
    calls[0].held.resolve('late');
    assert.deepEqual(await loading, { stale: true });
    assert.equal(pager.page, 2);
    assert.equal(pager.hasMore, true);
    const again = pager.load(true, fetchPage);
    pager.reset();
    calls[1].held.reject(new Error('late'));
    assert.deepEqual(await again, { stale: true });
    assert.equal(pager.page, 0);
    assert.equal(pager.hasMore, false);
    assert.equal(pager.busy, false);
  });

  it('Scenario: Given the current load rejects, then it rejects with that error, busy is false and the page is unchanged, so the next load(true) asks for the same page', async () => {
    const pager = createPager({ AbortController });
    const { calls, fetchPage } = pages();
    pager.commit(1, true);
    const failing = pager.load(true, fetchPage);
    calls[0].held.reject(new Error('rate limited'));
    await assert.rejects(failing, /rate limited/);
    assert.equal(pager.busy, false);
    assert.equal(pager.page, 1);
    void pager.load(true, fetchPage);
    assert.equal(calls[1].page, 2);
  });

  it('Scenario: Given abort() during a load, then its signal is aborted but the load stays current: an AbortError reaches the caller and an answer that arrives anyway resolves', async () => {
    const pager = createPager({ AbortController });
    const { calls, fetchPage } = pages();
    const rejected = pager.load(false, fetchPage);
    pager.abort();
    assert.equal(calls[0].signal.aborted, true);
    assert.equal(pager.busy, true, 'busy until the load settles');
    calls[0].held.reject(new DOMException('aborted', 'AbortError'));
    await assert.rejects(rejected, { name: 'AbortError' });
    assert.equal(pager.busy, false);
    const answered = pager.load(false, fetchPage);
    pager.abort();
    calls[1].held.resolve('kept');
    assert.deepEqual(await answered, { page: 1, payload: 'kept' });
  });

  it('Scenario: Given fetchPage throws before it returns a promise, then the load rejects with that error and busy is false', async () => {
    const pager = createPager({ AbortController });
    const failing = pager.load(false, () => {
      throw new Error('bad query');
    });
    await assert.rejects(failing, /bad query/);
    assert.equal(pager.busy, false);
  });
});

describe('Feature: poller-pager.js runs as a classic browser script', () => {
  it('Scenario: Given index.html, when its scripts are read, then /poller-pager.js loads once, deferred, before every page script that polls or pages', () => {
    const tags = [...publicSource('index.html').matchAll(/<script\b([^>]*)><\/script>/g)].map(
      match => match[1],
    );
    const order = tags.map(attributes => /src="([^"]+)"/.exec(attributes)?.[1]);
    const own = order.indexOf('/poller-pager.js');
    assert.ok(own >= 0);
    assert.equal(order.filter(src => src === '/poller-pager.js').length, 1);
    assert.match(tags[own], /\sdefer\b/);
    for (const consumer of [
      '/sources-page.js',
      '/runtime-scan.js',
      '/scan-import.js',
      '/two-shell.js',
    ]) {
      assert.ok(order.indexOf(consumer) > own, `${consumer} loads after /poller-pager.js`);
    }
  });

  it('Scenario: Given a context with no document, fetch, timers or AbortController, when the file is loaded, then window.ThreatlintPollerPager is frozen and exposes exactly createPoller and createPager', () => {
    const window = {};
    loadPublicScript('poller-pager.js', { window });
    const api = window.ThreatlintPollerPager;
    assert.equal(Object.isFrozen(api), true);
    assert.deepEqual(Object.keys(api).sort(), ['createPager', 'createPoller']);
  });

  it('Scenario: Given that bare context, when start(0) runs, then the request is still sent within the call with no signal, and stop() drops its late answer', async () => {
    const window = {};
    loadPublicScript('poller-pager.js', { window });
    const held = deferred();
    const signals = [];
    const handled = [];
    const poller = window.ThreatlintPollerPager.createPoller({
      request: signal => {
        signals.push(signal);
        return held.promise;
      },
      onResult: value => handled.push(value),
      onError: error => handled.push(error),
    });
    poller.start(0);
    assert.deepEqual(signals, [undefined]);
    poller.stop();
    held.resolve('late');
    await settle();
    assert.deepEqual(handled, []);
    const pager = window.ThreatlintPollerPager.createPager();
    const asked = [];
    void pager.load(false, (page, signal) => {
      asked.push([page, signal]);
      return new Promise(() => {});
    });
    assert.deepEqual(asked, [[1, undefined]]);
  });

  it('Scenario: Given the timers of a context that never fire, when a live answer arrives, then the poller waits and now() still polls at once', async () => {
    const window = {};
    const answers = [];
    loadPublicScript('poller-pager.js', {
      window,
      setTimeout: () => 0,
      clearTimeout() {},
    });
    const poller = window.ThreatlintPollerPager.createPoller({
      request: () => {
        const held = deferred();
        answers.push(held);
        return held.promise;
      },
      onResult: () => 1500,
      onError: () => null,
    });
    poller.start(0);
    answers[0].resolve('running');
    await settle();
    assert.equal(poller.active, true);
    assert.equal(poller.inFlight, false);
    poller.now();
    assert.equal(answers.length, 2);
  });
});
