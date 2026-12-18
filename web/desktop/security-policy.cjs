'use strict';

// Pure rules for the desktop main process. It requires nothing (no electron, no node:*), so
// web/tests/desktop-security-policy.test.cjs checks it without Electron. main.cjs stays the
// only caller and owns every Electron call, refusal message and handler return value.

/**
 * True when url lies inside origin (scheme, host and port, with no path). The check is the
 * prefix `${origin}/` on purpose: the trailing slash refuses the bare origin, another port
 * that starts with the same digits (`${origin}0/`) and userinfo naming another host
 * (`${origin}@evil.test/`). Do not replace it with a URL parse and an origin comparison: URL.origin
 * drops userinfo, so `http://user@127.0.0.1:PORT/` would pass although the pins refuse it, and the
 * bare origin would pass too.
 */
function withinOrigin(url, origin) {
  return url.startsWith(`${origin}/`);
}

/** Extensions the findings picker offers and accepts. */
const FINDINGS_EXTENSIONS = Object.freeze(['sarif', 'json', 'md', 'txt']);

/** Largest findings file the picker reads: 5 MB, as its refusal message says. */
const FINDINGS_MAX_BYTES = 5 * 1024 * 1024;

/**
 * A findings file name: one of FINDINGS_EXTENSIONS at the end, any case. Built from the list
 * (plain lowercase words, nothing to escape) so the filter and the check cannot drift apart.
 * Only the i flag: a g flag would make test() remember lastIndex between calls.
 */
const FINDINGS_NAME = Object.freeze(new RegExp(`\\.(${FINDINGS_EXTENSIONS.join('|')})$`, 'i'));

/**
 * True when url is the authorize endpoint of the Auth0 tenant tenantHost, the only page the
 * Workbench's sign-in to Threatlint on the web may open in the default browser: https on the default
 * port, no user name or password, the tenant's host exactly, the path /authorize, a query and no
 * fragment. The URL must already be in the parser's normal form (url === its href), so a value that
 * a parser would read differently from how it is written (spaces, tabs, backslashes, case) is
 * refused rather than repaired.
 */
function signInUrl(url, tenantHost) {
  if (typeof url !== 'string' || typeof tenantHost !== 'string' || !tenantHost) return false;
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  return (
    parsed.href === url &&
    parsed.protocol === 'https:' &&
    !parsed.username &&
    !parsed.password &&
    !parsed.port &&
    parsed.hostname === tenantHost.toLowerCase() &&
    parsed.pathname === '/authorize' &&
    !parsed.hash
  );
}

module.exports = {
  withinOrigin,
  signInUrl,
  FINDINGS_EXTENSIONS,
  FINDINGS_MAX_BYTES,
  FINDINGS_NAME,
};
