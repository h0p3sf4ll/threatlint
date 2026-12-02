'use strict';

/**
 * Request ordering for pages that follow a job or load a list page by page. createPoller sends one
 * request at a time and schedules the next only after an answer; createPager lets the latest load
 * win and moves the page only when the caller commits one. Neither touches the DOM, fetch, events
 * or storage: each caller keeps its requests, rendering, intervals and messages.
 */
(() => {
  /** The page's timers and AbortController, or stand-ins where a context has none. */
  function seams(options) {
    return {
      setTimeout:
        options.setTimeout ??
        (typeof setTimeout === 'function' ? (callback, ms) => setTimeout(callback, ms) : () => 0),
      clearTimeout:
        options.clearTimeout ??
        (typeof clearTimeout === 'function' ? id => clearTimeout(id) : () => {}),
      AbortController:
        options.AbortController ??
        (typeof AbortController === 'function' ? AbortController : undefined),
    };
  }

  /**
   * request(signal) asks once. onResult(value) and onError(error) return the delay in ms before the
   * next request, or null to stop; an error thrown by onResult goes to onError. onSettle() runs
   * after active and inFlight show the outcome and before the next timer is set. start(0) and now()
   * call request within the same call; inFlight stays true until onResult or onError returns. An
   * answer that arrives after stop() or another start() reaches none of the callbacks.
   */
  function createPoller({ request, onResult, onError, onSettle = () => {}, ...options }) {
    const {
      setTimeout: schedule,
      clearTimeout: cancel,
      AbortController: Controller,
    } = seams(options);
    let generation = 0;
    let timer;
    let waiting = false;
    let controller = null;
    let active = false;
    let inFlight = false;

    function clearTimer() {
      if (waiting) cancel(timer);
      waiting = false;
    }
    function halt() {
      generation += 1;
      clearTimer();
      controller?.abort();
      controller = null;
      inFlight = false;
    }
    function wait(delay) {
      waiting = true;
      timer = schedule(() => {
        waiting = false;
        run();
      }, delay);
    }
    function finish(current, delay) {
      if (current !== generation) return;
      inFlight = false;
      controller = null;
      active = delay !== null && delay !== undefined;
      onSettle();
      if (current === generation && active) wait(delay);
    }
    function handle(current, outcome) {
      let delay = null;
      try {
        delay = outcome();
      } finally {
        finish(current, delay);
      }
    }
    function run() {
      clearTimer();
      const current = ++generation;
      controller = Controller ? new Controller() : null;
      active = true;
      inFlight = true;
      let answer;
      try {
        answer = Promise.resolve(request(controller?.signal));
      } catch (error) {
        answer = Promise.reject(error);
      }
      answer.then(
        value => {
          if (current !== generation) return;
          handle(current, () => {
            try {
              return onResult(value);
            } catch (error) {
              return current === generation ? onError(error) : null;
            }
          });
        },
        error => {
          if (current === generation) handle(current, () => onError(error));
        },
      );
    }

    return Object.freeze({
      start(delay = 0) {
        halt();
        active = true;
        if (delay > 0) wait(delay);
        else run();
      },
      now() {
        if (!inFlight) run();
      },
      stop() {
        halt();
        active = false;
      },
      get active() {
        return active;
      },
      get inFlight() {
        return inFlight;
      },
    });
  }

  /**
   * load(append, fetchPage) calls fetchPage(page, signal) within the same call, for page 1 or the
   * committed page plus one, and resolves { page, payload }, or { stale: true } once a later load,
   * invalidate() or reset() has superseded it (a stale rejection is swallowed). A current rejection
   * rejects. busy is true until the current load settles. commit(page, hasMore) records what the
   * caller kept. abort() ends the current load's request without making it stale.
   */
  function createPager(options = {}) {
    const { AbortController: Controller } = seams(options);
    let generation = 0;
    let controller = null;
    let page = 0;
    let hasMore = false;
    let busy = false;

    function invalidate() {
      generation += 1;
      controller?.abort();
      controller = null;
      busy = false;
    }
    async function load(append, fetchPage) {
      invalidate();
      const current = generation;
      const own = Controller ? new Controller() : null;
      controller = own;
      busy = true;
      const requested = append ? page + 1 : 1;
      const settled = () => {
        if (current !== generation) return false;
        busy = false;
        controller = null;
        return true;
      };
      let payload;
      try {
        payload = await fetchPage(requested, own?.signal);
      } catch (error) {
        if (settled()) throw error;
        return { stale: true };
      }
      return settled() ? { page: requested, payload } : { stale: true };
    }

    return Object.freeze({
      load,
      invalidate,
      abort() {
        controller?.abort();
      },
      reset() {
        invalidate();
        page = 0;
        hasMore = false;
      },
      commit(next, more) {
        page = next;
        hasMore = more;
      },
      get page() {
        return page;
      },
      get hasMore() {
        return hasMore;
      },
      get busy() {
        return busy;
      },
    });
  }

  if (typeof module !== 'undefined' && module.exports)
    module.exports = { createPoller, createPager };
  else window.ThreatlintPollerPager = Object.freeze({ createPoller, createPager });
})();
