'use strict';

/**
 * The folder name the 18 December desktop build (85be01ff) gave a GitHub account's own Workbench
 * store: <userData>/accounts/<id>/workbench, where id was the first 32 hex characters of
 * sha256(issuer + "\n" + subject), the issuer the Auth0 tenant's https://<domain>/ and the subject
 * github|<GitHub account number>.
 *
 * That build is gone, but its folders are not: the desktop's store fold-back can adopt one of them as
 * the one local store (desktop/store-migration.cjs answers its id as adoptedFrom). The team library's
 * sharing rule then asks whether the person signing in is the one whose folder it was: only that
 * person may share the reports it holds. A wrong guess here (an Auth0 account that was not GitHub, or
 * another tenant) can only make the answer "someone else", which keeps the reports local.
 *
 * UNKNOWN_PROFILE is the adoptedFrom of a store that certainly came from such a folder whose id is not
 * known (a fold-back that could not finish, or a record that lost it): no GitHub account matches it,
 * so it too keeps the reports local.
 */
const crypto = require('node:crypto');
const { DEFAULTS } = require('../auth0-config.cjs');

const GITHUB_ID = /^[1-9][0-9]{0,18}$/;
const PROFILE_ID = /^[0-9a-f]{32}$/;
const UNKNOWN_PROFILE = 'unknown';

/** The 85be01ff folder id of GitHub account githubId (a decimal string), or null for anything else. */
function legacyProfileId(githubId) {
  if (typeof githubId !== 'string' || !GITHUB_ID.test(githubId)) return null;
  return crypto
    .createHash('sha256')
    .update(`https://${DEFAULTS.domain}/\ngithub|${githubId}`)
    .digest('hex')
    .slice(0, 32);
}

/** value as an adoptedFrom: a folder id (32 lowercase hex), UNKNOWN_PROFILE, or null for anything else. */
function adoptedProfile(value) {
  if (value === UNKNOWN_PROFILE) return UNKNOWN_PROFILE;
  return typeof value === 'string' && PROFILE_ID.test(value) ? value : null;
}

module.exports = { legacyProfileId, adoptedProfile, UNKNOWN_PROFILE };
