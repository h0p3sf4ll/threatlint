'use strict';

/** Small structured-concurrency primitives. Never leave work running after the caller settles. */
function checkAbort(signal) {
  if (signal?.aborted) throw Object.assign(new Error('Cancelled'), { name: 'AbortError' });
}

function positiveLimit(value, fallback, maximum = 16) {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < 1 || value > maximum)
    throw new Error(`Concurrency must be an integer from 1 to ${maximum}`);
  return value;
}

/** A limit from the environment (`env`, normally process.env): unset is `fallback`; a value out of range throws, naming it. */
function environmentLimit(name, fallback, maximum = 16, env = process.env) {
  const value = env[name];
  if (value === undefined) return fallback;
  const limit = Number(value);
  if (!Number.isInteger(limit) || limit < 1 || limit > maximum)
    throw new Error(`${name} must be an integer from 1 to ${maximum}`);
  return limit;
}

/** The same per-run controls for independent scanner/import work, before model dispatch. */
function batchExecution(value, plannedModelRuns = null) {
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch {
      throw new Error('Batch execution must be a JSON object');
    }
  }
  const settings = value ?? {};
  if (!settings || typeof settings !== 'object' || Array.isArray(settings))
    throw new Error('Batch execution must be an object');
  if (
    Object.keys(settings).some(
      key => !['mode', 'maxConcurrency', 'maxModelRuns', 'plannedModelRuns'].includes(key),
    )
  )
    throw new Error('Batch execution accepts mode, maxConcurrency, and maxModelRuns only');
  const mode = settings.mode ?? 'auto';
  if (!['auto', 'sequential'].includes(mode))
    throw new Error('Batch execution mode must be auto or sequential');
  const requested = positiveLimit(
    settings.maxConcurrency,
    environmentLimit('THREATLINT_BATCH_CONCURRENCY', 3, 8),
    8,
  );
  const maxModelRuns = positiveLimit(settings.maxModelRuns, 64, 64);
  if (plannedModelRuns !== null && (!Number.isInteger(plannedModelRuns) || plannedModelRuns < 0))
    throw new Error('Invalid planned model-run count');
  if (plannedModelRuns > maxModelRuns)
    throw new Error(
      `This batch needs ${plannedModelRuns} model runs; the limit is ${maxModelRuns}. Narrow the input or increase maxModelRuns (maximum 64).`,
    );
  return {
    mode,
    maxConcurrency: mode === 'sequential' ? 1 : requested,
    maxModelRuns,
    ...(plannedModelRuns === null ? {} : { plannedModelRuns }),
  };
}

/** Stable output order, bounded admission, stop-on-error and cancellation with in-flight draining. */
async function mapBounded(items, mapper, { concurrency = 4, signal } = {}) {
  positiveLimit(concurrency, 4, 64);
  checkAbort(signal);
  const results = new Array(items.length);
  let cursor = 0,
    failure = null;
  async function worker() {
    while (cursor < items.length && !failure) {
      try {
        checkAbort(signal);
        const index = cursor++;
        results[index] = await mapper(items[index], index);
      } catch (error) {
        failure ||= error;
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker));
  checkAbort(signal);
  if (failure) throw failure;
  return results;
}

/**
 * FIFO, process-local admission for whole model runs across sockets and workflow types. The returned function also
 * reports `active` (admitted work still running) and `queued` (work waiting for admission), so a caller can tell
 * the user why something is waiting before it queues.
 */
function createLimiter(
  limit,
  maxQueue = 128,
  { fullMessage = 'Model request queue is full; retry after active reviews finish' } = {},
) {
  positiveLimit(limit, 4, 64);
  const queue = [];
  let active = 0;
  function drain() {
    while (active < limit && queue.length) {
      const entry = queue.shift();
      entry.signal?.removeEventListener('abort', entry.abort);
      if (entry.signal?.aborted) {
        entry.reject(Object.assign(new Error('Cancelled'), { name: 'AbortError' }));
        continue;
      }
      active++;
      Promise.resolve()
        .then(() => {
          checkAbort(entry.signal);
          return entry.work();
        })
        .then(entry.resolve, entry.reject)
        .finally(() => {
          active--;
          drain();
        });
    }
  }
  const admit = (work, { signal } = {}) =>
    new Promise((resolve, reject) => {
      try {
        checkAbort(signal);
      } catch (error) {
        reject(error);
        return;
      }
      if (queue.length >= maxQueue) {
        reject(new Error(fullMessage));
        return;
      }
      const entry = { work, signal, resolve, reject, abort: null };
      entry.abort = () => {
        const index = queue.indexOf(entry);
        if (index >= 0) queue.splice(index, 1);
        signal.removeEventListener('abort', entry.abort);
        reject(Object.assign(new Error('Cancelled'), { name: 'AbortError' }));
      };
      signal?.addEventListener('abort', entry.abort, { once: true });
      queue.push(entry);
      drain();
    });
  return Object.defineProperties(admit, {
    active: { get: () => active },
    queued: { get: () => queue.length },
  });
}

/**
 * The review slots every review set shares, FIFO: a limiter that also says its `limit`. `slots` defaults to
 * THREATLINT_REVIEW_SLOTS (8, or 4 in a hosted per-user worker). A Workbench creates one and hands it to each batch
 * runner, so ServiceNow, DefectDojo and SonarQube reviews (MCP scanner jobs included) are bounded together.
 */
function createReviewSlots(slots) {
  const limit = positiveLimit(
    slots,
    environmentLimit(
      'THREATLINT_REVIEW_SLOTS',
      process.env.THREATLINT_PROFILE_WORKER === '1' ? 4 : 8,
      16,
    ),
    16,
  );
  const admit = createLimiter(limit, 4096, {
    fullMessage: 'Too many reviews are waiting; retry after active review sets finish',
  });
  return Object.defineProperty(admit, 'limit', { value: limit });
}

/**
 * The Workbench's one lane for external updates: ServiceNow, Semgrep and fix-PR writes from every review set
 * (avit-batch.cjs), and the writes a person makes outside the sets (manual-writes.cjs), run one at a time, FIFO.
 * Up to 512 wait; one more is refused.
 */
function createUpdateLane() {
  return createLimiter(1, 512, {
    fullMessage: 'Too many service updates are waiting; retry after the updates in progress finish',
  });
}

module.exports = {
  checkAbort,
  positiveLimit,
  environmentLimit,
  batchExecution,
  mapBounded,
  createLimiter,
  createReviewSlots,
  createUpdateLane,
};
