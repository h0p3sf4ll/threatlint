'use strict';

/**
 * A desktop Settings section's front-end module on the fake DOM (helpers/dom.cjs), answered by the
 * local server from a table. Shared by shared-library-ui (shared-library.js) and
 * organization-sign-in-ui (organization-sign-in.js); each keeps its own status fixtures and its
 * own steps (enter, tick) on top of what this answers.
 *
 *   settingsPage({ script, profile, table, turns })
 *
 * - profile: the ThreatlintProfile fields the script reads (web-profile.js set them at start);
 *   ready and fetch are added unless given.
 * - table: answers requests by "METHOD url": a reply, a function of the request, or an array
 *   answered in turn (its last item answers every later request). Anything else is a 404.
 * - turns: how many settle turns a click waits for the script's requests to answer.
 *
 * The global fetch fails the test (the script must use the profile's bound fetch), location.reload
 * is counted, and setTimeout only records { callback, ms } in timers, which the test runs itself.
 */
const assert = require('node:assert/strict');
const {
  DetailEvent,
  createDocument,
  idsFromIndexHtml,
  loadPublicScript,
  response,
  settle,
} = require('./dom.cjs');

const IDS = idsFromIndexHtml();

async function settingsPage({ script, profile: fields = {}, table = {}, turns = 5 }) {
  const document = createDocument({ ids: IDS, focusRules: true });
  const requests = [];
  const timers = [];
  let reloads = 0;
  const fetch = async (url, init = {}) => {
    const request = {
      url,
      method: init.method || 'GET',
      body: init.body === undefined ? undefined : JSON.parse(init.body),
      init,
    };
    requests.push(request);
    let reply = table[`${request.method} ${url}`];
    if (Array.isArray(reply)) reply = reply.length > 1 ? reply.shift() : reply[0];
    if (reply === undefined)
      return response({ error: `unexpected ${request.method} ${url}` }, { status: 404 });
    return typeof reply === 'function' ? reply(request) : reply;
  };
  const profile = { ready: Promise.resolve(), fetch, ...fields };
  loadPublicScript(script, {
    document,
    window: { ThreatlintProfile: profile },
    fetch: () => assert.fail('the unbound global fetch was used'),
    CustomEvent: DetailEvent,
    location: {
      reload: () => {
        reloads += 1;
      },
    },
    setTimeout: (callback, ms) => timers.push({ callback, ms }),
    clearTimeout() {},
  });
  await settle(5);
  const node = id => document.getElementById(id);
  return {
    document,
    node,
    requests,
    timers,
    get reloads() {
      return reloads;
    },
    asked: () => requests.map(request => `${request.method} ${request.url}`),
    posted: url => requests.find(request => request.method === 'POST' && request.url === url),
    shown: id => node(id).hidden === false,
    click: async id => {
      node(id).click();
      await settle(turns);
    },
    // A keyboard user: the control takes the focus, then Enter or Space activates it.
    press: async id => {
      node(id).focus();
      node(id).click();
      await settle(turns);
    },
    events: name => {
      const seen = [];
      document.addEventListener(name, event => seen.push(event.detail));
      return seen;
    },
  };
}

module.exports = { settingsPage };
