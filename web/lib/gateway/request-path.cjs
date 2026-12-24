'use strict';

/**
 * The one reading of a request's address. The gateway decides on a path (role, /internal, a route) and
 * hands the same path to the worker, so a path that two readers could understand differently is refused,
 * never repaired. Pure: no I/O.
 */

/** The one parameter that may hold any character: an identity provider's user ID, such as ad|x|DOMAIN\name.
 * The gateway answers every such DELETE itself (member-routes.cjs); no worker sees it. */
const MEMBER = /^\/api\/access\/members\/[^/]+\/?$/i;

/** What no client needs to encode: a letter, a digit, . _ ~ - and never sends: a control character. */
const NEEDLESS = /[\w.~\-\x00-\x1f\x7f]/;
const SEPARATOR = /[/\\]/;

/**
 * { pathname, search } of a request target exactly as it was sent, or null when it is not one plain path
 * from the root: an absolute URL, a fragment, a raw character no address may hold, a backslash, a repeated
 * slash, a . or .. segment, a broken escape, or an escape that hides a slash, a backslash, a dot, a letter,
 * a digit or a control character. search is '' or starts with '?'. Letter case and one trailing slash are
 * left to the readers, which all ignore both.
 */
function requestPath(method, target) {
  const url = String(target ?? '');
  if (/[^\x21-\x7e]|#/.test(url)) return null;
  const at = url.indexOf('?');
  const pathname = at < 0 ? url : url.slice(0, at);
  if (!pathname.startsWith('/') || pathname.includes('//') || pathname.includes('\\')) return null;
  if (pathname.split('/').some(segment => segment === '.' || segment === '..')) return null;
  try {
    decodeURIComponent(pathname);
  } catch {
    return null;
  }
  const member = method === 'DELETE' && MEMBER.test(pathname);
  for (const [, code] of pathname.matchAll(/%([0-9a-f]{2})/gi)) {
    const character = String.fromCharCode(parseInt(code, 16));
    if (NEEDLESS.test(character) || (!member && SEPARATOR.test(character))) return null;
  }
  return { pathname, search: at < 0 ? '' : url.slice(at) };
}

/** search without every value of one parameter: '' or a query that starts with '?'. */
function withoutParameter(search, name) {
  const query = new URLSearchParams(search);
  query.delete(name);
  const rest = query.toString();
  return rest ? `?${rest}` : '';
}

module.exports = { requestPath, withoutParameter };
