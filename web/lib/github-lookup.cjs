'use strict';

/**
 * Which GitHub account a username belongs to, asked of GitHub's public API without credentials, so
 * an administrator can confirm a person before adding them to an organization
 * (shared-library/organization-members.cjs). It keeps nothing, logs nothing and decides nothing about
 * who may ask: the caller asks only when an administrator pressed Find, or to confirm the account
 * behind a person they are changing. It needs nothing of the desktop app.
 *
 *   createGitHubLookup({ fetchImpl, timeoutMs }) -> {
 *     find(login) -> { result: 'found', account: { githubId, login, name } }
 *                  | { result: 'unknown' }       GitHub shows no such account (404). One that a
 *                                                company manages may exist all the same
 *                  | { result: 'not_a_person' }  an organization, a bot or another kind of account
 *                  | { result: 'limited' }       GitHub refuses to answer for now (403, 429)
 *                  | { result: 'unreachable' }   no answer, or one that is not to be trusted
 *   }
 *
 * githubId is the account number as a string, login lower-case, and name the account's profile name
 * on one line without control and invisible characters (at most 80), or null.
 *
 * The one request is GET https://api.github.com/users/<login>, a fixed host. The login is checked
 * and encoded before it is put there; find() rejects with a TypeError for one that GitHub gives
 * nobody, and asks nothing. It sends no token, cookie or anything about the person who asks, follows
 * no redirect, ends after timeoutMs (body included), and reads at most 64 KiB of plain JSON. An
 * account counts as found only for type "User", a positive whole number that JSON carries exactly,
 * and the very login that was asked for: an answer about another one names someone else.
 *
 * fetchImpl is the only way out to the network. The default is Node's fetch, so TLS trusts what the
 * process trusts (system-env.cjs adds the operating system's certificates) and a proxy is whatever
 * Node was told to use, as for the shared library's own project.
 */
const { line } = require('./data/library-model.cjs');
const { GITHUB_OWNER, encode, header } = require('./scm-providers/shared.cjs');

const USERS = 'https://api.github.com/users/';
const TIMEOUT_MS = 5000;
const MAX_BYTES = 64 * 1024;
const NAME_CHARS = 80;
const JSON_TYPE = /^application\/(?:[\w.-]+\+)?json(?:;|$)/i;
const HEADERS = Object.freeze({
  Accept: 'application/vnd.github+json',
  'Accept-Encoding': 'identity',
  'User-Agent': 'Threatlint',
  'X-GitHub-Api-Version': '2022-11-28',
});

/** A profile name on one line without what cannot be seen, or null when nothing is left of it. */
const nameOf = value =>
  (typeof value === 'string' && line(value.replace(/\p{Cf}/gu, ''), NAME_CHARS)) || null;

/** The body as text; throws when it is larger than MAX_BYTES, not UTF-8, or cut off by signal. */
async function readText(response, signal) {
  if (!response.body) return '';
  // A stalled body is cancelled through its reader: a locked stream ignores body.cancel().
  const reader = response.body.getReader();
  const cancel = () => void reader.cancel().catch(() => {});
  signal.addEventListener('abort', cancel, { once: true });
  const chunks = [];
  let size = 0;
  try {
    signal.throwIfAborted();
    for (;;) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      size += value.length;
      if (size > MAX_BYTES) throw new RangeError('The answer is too large');
      chunks.push(value);
    }
  } catch (error) {
    cancel();
    throw error;
  } finally {
    signal.removeEventListener('abort', cancel);
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size));
}

/** Whether the headers promise what readText takes: plain JSON of a size that is read. */
function isReadable(response) {
  const length = header(response, 'content-length');
  if (length && (!/^\d+$/.test(length) || Number(length) > MAX_BYTES)) return false;
  const encoding = header(response, 'content-encoding');
  if (encoding && encoding !== 'identity') return false;
  return JSON_TYPE.test(header(response, 'content-type') || '');
}

/** What the JSON of a 200 answer says about login. */
function resultOf(data, login) {
  if (typeof data?.type !== 'string') return { result: 'unreachable' };
  if (data.type !== 'User') return { result: 'not_a_person' };
  const answered = typeof data.login === 'string' ? data.login.toLowerCase() : '';
  if (answered !== login || !Number.isSafeInteger(data.id) || data.id <= 0)
    return { result: 'unreachable' };
  return {
    result: 'found',
    account: { githubId: String(data.id), login, name: nameOf(data.name) },
  };
}

function createGitHubLookup({ fetchImpl = globalThis.fetch, timeoutMs = TIMEOUT_MS } = {}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('The GitHub lookup needs fetch');

  async function ask(login, signal) {
    const response = await fetchImpl(`${USERS}${encode(login)}`, {
      method: 'GET',
      headers: { ...HEADERS },
      redirect: 'error',
      credentials: 'omit',
      cache: 'no-store',
      signal,
    });
    const { status } = response;
    if (status === 200 && !response.redirected && isReadable(response))
      return resultOf(JSON.parse(await readText(response, signal)), login);
    // Nothing else is read, so the connection is given back.
    await response.body?.cancel?.().catch(() => {});
    if (status === 404) return { result: 'unknown' };
    return { result: status === 403 || status === 429 ? 'limited' : 'unreachable' };
  }

  async function find(value) {
    if (typeof value !== 'string' || !GITHUB_OWNER.test(value))
      throw new TypeError('A GitHub username is required');
    const controller = new AbortController();
    // Not unref'd: the request is awaited, and finally clears it.
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await ask(value.toLowerCase(), controller.signal);
    } catch {
      return { result: 'unreachable' };
    } finally {
      clearTimeout(timer);
    }
  }

  return { find };
}

module.exports = { createGitHubLookup };
