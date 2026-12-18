'use strict';

/**
 * GitHub Enterprise Server for the source manager. The adapter contract, and what the core owns, is written above
 * the ADAPTERS table in ../scm.cjs. It is the GitHub adapter (./github.cjs) with this endpoint. baseUrl is
 * the HTTPS API URL HOST/api/v3 (the bare host is accepted too), parsed by ../github-endpoints.cjs: https, no port
 * other than 443, never github.com or a GHE.com host. Every API request stays under /api/v3/ and repositories live
 * under the host's web origin. It is a custom host: its DNS answers are pinned and must be public unless the deployment
 * allows private networks.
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
  if (parsed.kind !== 'ghes') throw failure('SCM_INVALID_INPUT');
  return { apiBase: parsed.apiUrl, webBase: parsed.webUrl, customHost: true };
}

module.exports = Object.freeze({
  ...github,
  id: 'github-enterprise-server',
  host: null,
  endpoint,
  apiScope: () => '/api/v3/',
});
