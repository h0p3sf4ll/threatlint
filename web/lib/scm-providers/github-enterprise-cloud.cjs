'use strict';

/**
 * GitHub Enterprise Cloud with data residency (SUBDOMAIN.ghe.com) for the source manager. The adapter contract, and
 * what the core owns, is written above the ADAPTERS table in ../scm.cjs. It is the GitHub adapter (./github.cjs)
 * with this endpoint. baseUrl is the HTTPS API URL on api.SUBDOMAIN.ghe.com (the web address on
 * SUBDOMAIN.ghe.com is accepted too), parsed by ../github-endpoints.cjs; repositories live under the web address. GHE.com is a public service, so it is not a custom host and gets no private-network
 * exception. GitHub Enterprise Cloud without data residency is github.com: use the github provider.
 */

const { failure } = require('./shared.cjs');
const github = require('./github.cjs');
const { githubEndpoints } = require('../github-endpoints.cjs');

function endpoint(baseUrl) {
  let parsed;
  try {
    parsed = githubEndpoints(baseUrl);
  } catch {
    throw failure('SCM_INVALID_INPUT');
  }
  if (parsed.kind !== 'ghe') throw failure('SCM_INVALID_INPUT');
  return { apiBase: parsed.apiUrl, webBase: parsed.webUrl, customHost: false };
}

module.exports = Object.freeze({
  ...github,
  id: 'github-enterprise-cloud',
  host: null,
  endpoint,
  apiScope: () => null,
});
