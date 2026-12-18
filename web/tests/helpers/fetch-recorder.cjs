'use strict';

/**
 * A fetch stand-in that records each request. Shared by tracker-adapter-conformance and
 * tracker-adapters-characterization.
 */

/**
 * Returns { fetchImpl, calls }: each call records { url, options, body } (body parsed from JSON when
 * present) and is answered by answer(url, options, callNumber), by default a 404.
 */
function recorder(answer = () => new Response('not found', { status: 404 })) {
  const calls = [];
  async function fetchImpl(url, options = {}) {
    calls.push({ url, options, body: options.body ? JSON.parse(options.body) : undefined });
    return answer(url, options, calls.length);
  }
  return { fetchImpl, calls };
}

module.exports = { recorder };
