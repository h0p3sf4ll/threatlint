'use strict';

const { response } = require('./dom.cjs');

/**
 * A fetch route for the fake page: answers a request from the first [pattern, reply] whose string
 * or RegExp matches its URL, and any other URL with a 404 naming it.
 */
function router(table) {
  return request => {
    for (const [pattern, reply] of table) {
      const hit = typeof pattern === 'string' ? request.url === pattern : pattern.test(request.url);
      if (hit) return typeof reply === 'function' ? reply(request) : reply;
    }
    return response({ error: `unexpected ${request.url}` }, { status: 404 });
  };
}

module.exports = { router };
