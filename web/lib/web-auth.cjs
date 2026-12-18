'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { companyMetadata } = require('./companies.cjs');
const { documentsOption } = require('./data/documents.cjs');
const COOKIE_NAME = 'threatlint_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const HEX_32 = /^[0-9a-f]{64}$/;
const HUMAN_SUBJECT = /^(?:apple|github|waad|ad|adfs|samlp|oidc|oauth2)\|[^\x00-\x1f\x7f]+$/;
// Google sign-in was removed. Saved Google users still load and can be revoked, but never hold a session.
const RETIRED_SUBJECT = /^google-oauth2\|[^\x00-\x1f\x7f]+$/;
// Anonymous workspaces: the gateway itself vouches for them, under an issuer no Auth0 tenant can have,
// so an Auth0 token can never name one. They are personal only and end with their session.
const ANONYMOUS_ISSUER = 'https://anonymous.threatlint.invalid/';
const ANONYMOUS_SUBJECT =
  /^anonymous\|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ANONYMOUS_TTL_MS = 24 * 60 * 60 * 1000;
const ANONYMOUS_LIMIT = 100;

function anonymousIdentity(user) {
  return (
    user?.issuer === ANONYMOUS_ISSUER &&
    typeof user.subject === 'string' &&
    ANONYMOUS_SUBJECT.test(user.subject)
  );
}
function failure() {
  return Object.assign(new Error('A verified federated identity is required'), { status: 401 });
}
function validIssuer(value) {
  if (typeof value !== 'string' || value.length > 2048 || /[\s\x00-\x1f\x7f]/.test(value))
    return false;
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      !!url.hostname &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash
    );
  } catch {
    return false;
  }
}
function validSubject(value, { recorded = false } = {}) {
  return (
    typeof value === 'string' &&
    value.length <= 1024 &&
    (HUMAN_SUBJECT.test(value) || (recorded && RETIRED_SUBJECT.test(value))) &&
    !value.toLowerCase().endsWith('@clients')
  );
}
function emailValue(value) {
  if (value === undefined || value === '') return '';
  if (typeof value !== 'string') throw failure();
  const email = value.trim().toLowerCase();
  if (
    email.length > 254 ||
    !/^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/.test(email)
  )
    throw failure();
  return email;
}
function displayValue(value) {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') throw failure();
  return value
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .trim()
    .replace(/\s+/g, ' ')
    .slice(0, 80);
}
function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    ...(user.company ? { company: { ...user.company } } : {}),
    ...(anonymousIdentity(user) ? { anonymous: true } : {}),
  };
}
function tokenHash(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

// A desktop app session (POST /auth/desktop/session) is a bearer token only, and a browser session is a
// cookie only: neither ever authenticates as the other, and a request that carries both is refused.
const DESKTOP = 'desktop';
const BEARER = /^Bearer ([A-Za-z0-9_-]{43})$/;
/** The request's session token and how it came ({ token, kind: 'cookie' | 'bearer' }), or null. */
function requestToken(req) {
  const cookie = req?.headers?.cookie;
  const authorization = req?.headers?.authorization;
  // An Auth0 access token in Authorization (a sign-in exchange) is not a session token and is ignored.
  const bearer = typeof authorization === 'string' ? BEARER.exec(authorization)?.[1] : undefined;
  if (bearer) return cookie === undefined ? { token: bearer, kind: 'bearer' } : null;
  if (typeof cookie !== 'string' || cookie.length > 16384) return null;
  const values = cookie
    .split(';')
    .map(part => part.trim())
    .filter(part => part.startsWith(`${COOKIE_NAME}=`));
  if (values.length !== 1) return null;
  const token = values[0].slice(COOKIE_NAME.length + 1);
  return TOKEN.test(token) ? { token, kind: 'cookie' } : null;
}
/** Whether a stored session may be used with a token that came as kind (a desktop one only as a bearer). */
function kindMatches(session, kind) {
  return (session.kind === DESKTOP) === (kind === 'bearer');
}

function cookieAttributes(secure) {
  return `Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
}
function sessionCookie(result, { secure = true } = {}) {
  if (!TOKEN.test(result?.token) || !Number.isFinite(result?.expiresAt))
    throw new TypeError('A valid session is required');
  return `${COOKIE_NAME}=${result.token}; ${cookieAttributes(secure)}; Expires=${new Date(result.expiresAt).toUTCString()}`;
}
function clearCookie({ secure = true } = {}) {
  return `${COOKIE_NAME}=; ${cookieAttributes(secure)}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`;
}

function validateState(value) {
  if (
    !value ||
    ![2, 3].includes(value.version) ||
    !Array.isArray(value.users) ||
    !Array.isArray(value.sessions)
  )
    throw new Error('Invalid identity store');
  const ids = new Set(),
    identities = new Set(),
    hashes = new Set();
  for (const user of value.users) {
    const company = user?.company === undefined ? undefined : companyMetadata(user.company);
    const identity = JSON.stringify([user?.issuer, user?.subject, company?.organizationId || null]);
    if (
      !user ||
      !UUID.test(user.id) ||
      !(
        (anonymousIdentity(user) && !company) ||
        (validIssuer(user.issuer) &&
          user.issuer !== ANONYMOUS_ISSUER &&
          validSubject(user.subject, { recorded: true }))
      ) ||
      emailValue(user.email) !== user.email ||
      typeof user.displayName !== 'string' ||
      !user.displayName ||
      user.displayName.length > 80 ||
      /[\x00-\x1f\x7f]/.test(user.displayName) ||
      (value.version === 2 && company) ||
      (company && company.name !== user.company.name) ||
      Object.keys(user).some(
        key => !['id', 'issuer', 'subject', 'email', 'displayName', 'company'].includes(key),
      ) ||
      ids.has(user.id) ||
      identities.has(identity)
    )
      throw new Error('Invalid identity store');
    ids.add(user.id);
    identities.add(identity);
  }
  for (const session of value.sessions) {
    if (
      !session ||
      !HEX_32.test(session.tokenHash) ||
      !ids.has(session.userId) ||
      !Number.isSafeInteger(session.expiresAt) ||
      (session.kind !== undefined && session.kind !== DESKTOP) ||
      hashes.has(session.tokenHash)
    )
      throw new Error('Invalid identity store');
    hashes.add(session.tokenHash);
  }
  // Version 2 users and sessions remain personal; upgrading never changes a profile UUID or directory.
  return { ...value, version: 3 };
}

/**
 * One gateway owns this identity store. establish() accepts only identity metadata already verified by
 * the gateway's OIDC SDK; it does not verify a JWT and must never be exposed as a client-facing API.
 * Identities are keyed by the exact issuer, subject and organization ID, never by email or company slug.
 * The gateway validates company membership from a verified JWT before passing registry metadata here.
 * A company slug or org_id received directly from a client grants no access. Legacy accounts.json is ignored.
 * identities.json is read and written through `documents` (the file adapter unless one is given).
 */
function createAuth({
  directory,
  sessionTtlMs = SESSION_TTL_MS,
  now = Date.now,
  documents: documentsAdapter,
} = {}) {
  if (typeof directory !== 'string' || !directory)
    throw new TypeError('An identity storage directory is required');
  if (
    !Number.isSafeInteger(sessionTtlMs) ||
    sessionTtlMs < 1000 ||
    sessionTtlMs > 30 * 24 * 60 * 60 * 1000
  )
    throw new TypeError('Invalid session lifetime');
  const documents = documentsOption(documentsAdapter);
  const file = path.join(directory, 'identities.json');
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  let state = { version: 3, users: [], sessions: [] };
  try {
    const saved = documents.read(file);
    if (saved !== null) state = validateState(JSON.parse(saved));
  } catch {
    throw new Error('The identity store could not be read; original data was preserved');
  }

  function persist(next) {
    documents.write(file, `${JSON.stringify(next, null, 2)}\n`);
    state = next;
  }
  function issue(user, identityExpiry, nextUsers, kind) {
    const current = now();
    const token = crypto.randomBytes(32).toString('base64url');
    const expiresAt = Math.min(identityExpiry, current + sessionTtlMs);
    const sessions = state.sessions.filter(item => item.expiresAt > current);
    // Bound active sessions per profile. Establishing a session retires the oldest excess sessions.
    const own = sessions.filter(item => item.userId === user.id);
    const retired = new Set(own.slice(0, Math.max(0, own.length - 19)).map(item => item.tokenHash));
    persist({
      version: 3,
      users: nextUsers,
      sessions: [
        ...sessions.filter(item => !retired.has(item.tokenHash)),
        {
          tokenHash: tokenHash(token),
          userId: user.id,
          expiresAt,
          ...(kind === DESKTOP ? { kind } : {}),
        },
      ],
    });
    return { user: publicUser(user), token, expiresAt };
  }
  /**
   * A session for a verified identity. { kind: 'desktop' } makes it a desktop app session, which only an
   * Authorization bearer header can use; otherwise it is a browser cookie session.
   */
  function establish(input, { kind } = {}) {
    if (
      (kind !== undefined && kind !== DESKTOP) ||
      !input ||
      typeof input !== 'object' ||
      Array.isArray(input) ||
      !validIssuer(input.issuer) ||
      input.issuer === ANONYMOUS_ISSUER ||
      !validSubject(input.subject) ||
      !Number.isSafeInteger(input.expiresAt) ||
      input.expiresAt <= now()
    )
      throw failure();
    let company;
    try {
      company = input.company === undefined ? undefined : companyMetadata(input.company);
    } catch {
      throw failure();
    }
    const existing = state.users.find(
      user =>
        user.issuer === input.issuer &&
        user.subject === input.subject &&
        (user.company?.organizationId || null) === (company?.organizationId || null),
    );
    const email = input.email === undefined ? existing?.email || '' : emailValue(input.email);
    const displayName =
      displayValue(input.displayName) || existing?.displayName || email || 'Threatlint user';
    const user = {
      id: existing?.id || crypto.randomUUID(),
      issuer: input.issuer,
      subject: input.subject,
      displayName: displayName.slice(0, 80),
      email,
      ...(company ? { company } : {}),
    };
    const users = existing
      ? state.users.map(item => (item.id === existing.id ? user : item))
      : [...state.users, user];
    return issue(user, input.expiresAt, users, kind);
  }
  /**
   * A new anonymous personal workspace and its session, for at most ttlMs. An anonymous workspace
   * whose sessions have all ended can never be reached again, so its record is dropped here (its
   * profile data stays on disk). At most limit anonymous workspaces are live at once.
   */
  function establishAnonymous({ ttlMs = ANONYMOUS_TTL_MS, limit = ANONYMOUS_LIMIT } = {}) {
    const current = now();
    const live = new Set(
      state.sessions.filter(item => item.expiresAt > current).map(item => item.userId),
    );
    const users = state.users.filter(user => !anonymousIdentity(user) || live.has(user.id));
    if (users.filter(anonymousIdentity).length >= limit)
      throw Object.assign(
        new Error('Anonymous access is at capacity. Sign in with an account, or try again later.'),
        { status: 503, code: 'anonymous_capacity' },
      );
    const user = {
      id: crypto.randomUUID(),
      issuer: ANONYMOUS_ISSUER,
      subject: `anonymous|${crypto.randomUUID()}`,
      displayName: 'Anonymous user',
      email: '',
    };
    return issue(user, current + ttlMs, [...users, user]);
  }
  function authenticate(req) {
    const presented = requestToken(req);
    if (!presented) return null;
    const hash = tokenHash(presented.token);
    const session = state.sessions.find(item => item.tokenHash === hash);
    if (!session || session.expiresAt <= now() || !kindMatches(session, presented.kind))
      return null;
    const user = state.users.find(item => item.id === session.userId);
    // A session saved before its sign-in provider was removed ends here.
    if (!user || !(validSubject(user.subject) || anonymousIdentity(user))) return null;
    return {
      user: publicUser(user),
      tokenHash: hash,
      expiresAt: session.expiresAt,
      ...(session.kind === DESKTOP ? { kind: DESKTOP } : {}),
    };
  }
  function logout(req) {
    const presented = requestToken(req);
    if (!presented) return;
    const hash = tokenHash(presented.token);
    const sessions = state.sessions.filter(
      item =>
        !(item.tokenHash === hash && kindMatches(item, presented.kind)) && item.expiresAt > now(),
    );
    if (sessions.length !== state.sessions.length) persist({ ...state, sessions });
  }
  function identity(userId) {
    const user = state.users.find(item => item.id === userId);
    return user ? { issuer: user.issuer, subject: user.subject } : null;
  }
  function profile({ issuer, subject, organizationId }) {
    const user = state.users.find(
      item =>
        item.issuer === issuer &&
        item.subject === subject &&
        (item.company?.organizationId || null) === (organizationId || null),
    );
    return user ? publicUser(user) : null;
  }
  function revoke({ issuer, subject, organizationId }) {
    if (
      !validIssuer(issuer) ||
      !validSubject(subject, { recorded: true }) ||
      !/^org_[A-Za-z0-9]{1,128}$/.test(organizationId || '')
    )
      throw failure();
    const ids = new Set(
      state.users
        .filter(
          user =>
            user.issuer === issuer &&
            user.subject === subject &&
            user.company?.organizationId === organizationId,
        )
        .map(user => user.id),
    );
    const sessions = state.sessions.filter(session => !ids.has(session.userId));
    if (sessions.length !== state.sessions.length) persist({ ...state, sessions });
  }
  return { establish, establishAnonymous, authenticate, logout, identity, profile, revoke };
}

module.exports = { createAuth, sessionCookie, clearCookie, COOKIE_NAME, ANONYMOUS_ISSUER };
