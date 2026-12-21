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

/** How many GitHub sign-in pages may lead to one another (return_to) before the link is refused. */
const SIGN_IN_HOPS = 3;

/** GitHub's sign-in and sign-up pages, which continue to their return_to once the person is in. */
const GITHUB_RETURNING = /^\/(?:login|session|join|signup)$|^\/sessions\//;

/**
 * True when url would start a sign-in: any host's /auth/v1/authorize (a Supabase project's sign-in)
 * or GitHub's OAuth authorize page, also when it is reached through GitHub's own sign-in or sign-up
 * pages (/login, /session, /sessions/…, /join or /signup), which continue to their return_to once the
 * person is signed in. Report content can link anywhere, and a crafted sign-in link can hand the
 * session it creates to another program listening on this computer, so the desktop does not open one
 * from the page. The path is compared decoded, in lower case, without path parameters (;…) and with
 * repeated and trailing slashes removed, so an encoded or padded spelling of the same route is refused
 * too. A return_to is read both as a browser would and as a path on github.com, so //login/… (another
 * host to a browser) is refused as well. A URL that cannot be parsed or decoded counts as a sign-in
 * URL.
 *
 * This narrows the risk and cannot remove it: only the URL the page asks for is seen, never where
 * it leads, so a link that redirects to a sign-in (a link shortener, any open redirect) still opens.
 */
function isSignInUrl(url, hops = 0) {
  let parsed;
  let pathname;
  try {
    parsed = new URL(url);
    pathname = decodeURIComponent(parsed.pathname);
  } catch {
    return true;
  }
  pathname = pathname
    .toLowerCase()
    .replace(/;[^/]*/g, '')
    .replace(/\/{2,}/g, '/')
    .replace(/\/+$/, '');
  const host = parsed.hostname.replace(/\.$/, '').replace(/^www\./, '');
  if (pathname === '/auth/v1/authorize') return true;
  if (host !== 'github.com') return false;
  if (pathname.startsWith('/login/oauth/authorize')) return true;
  if (!GITHUB_RETURNING.test(pathname)) return false;
  const next = parsed.searchParams.getAll('return_to');
  if (next.length && hops >= SIGN_IN_HOPS) return true;
  return next.some(target => {
    try {
      return (
        isSignInUrl(new URL(target, 'https://github.com').href, hops + 1) ||
        isSignInUrl(`https://github.com/${target.replace(/^[\\/]+/, '')}`, hops + 1)
      );
    } catch {
      return true;
    }
  });
}

/** A GitHub sign-in's start id: 16 random bytes, base64url (lib/shared-library/github-sign-in.cjs NONCE). */
const START_ID = /^[A-Za-z0-9_-]{22}$/;

/**
 * True when url is exactly this Workbench's one-time GitHub sign-in start link,
 * `${origin}/auth/github/start/<start id>`, with nothing before or after it: no userinfo, no other
 * host or port, no query and no fragment. It is the only link the desktop opens in the browser for a
 * sign-in. The start link answers 302 to the project's authorize URL once, so the browser's launch
 * (whose arguments other users can read on Linux) never carries that URL, which holds the PKCE
 * challenge and the nonce. A plain prefix check, as withinOrigin explains.
 */
function isStartLink(url, origin) {
  if (typeof url !== 'string' || typeof origin !== 'string' || !origin) return false;
  const prefix = `${origin}/auth/github/start/`;
  return url.startsWith(prefix) && START_ID.test(url.slice(prefix.length));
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

module.exports = {
  withinOrigin,
  isSignInUrl,
  isStartLink,
  FINDINGS_EXTENSIONS,
  FINDINGS_MAX_BYTES,
  FINDINGS_NAME,
};
