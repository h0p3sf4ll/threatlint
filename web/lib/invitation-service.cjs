'use strict';

/**
 * Email invitations to a company organization. One global store, management/invitations.json, read
 * and written through `documents` (the file adapter unless one is given), so the token in a link finds
 * its invitation without knowing the organization. Only the SHA-256 hash of each 32-byte token is
 * kept; a resend rotates it. An invitation lasts 7 days, and expired items are pruned on every write.
 * An organization has at most 200 open invitations and sends at most 20 invitation emails (new or
 * resent) in a rolling 24 hours.
 *
 * Accepting needs a signed-in federated identity. When the account's email is verified and is the
 * invited address, the role is saved first, then Auth0 adds the membership, then the invitation is
 * accepted; a retry by the same identity repeats nothing harmful. Any other account, and every
 * administrator invitation, is held as awaiting_approval for that exact issuer and subject until an
 * administrator approves or declines it. A later claim replaces the held one, and approve and decline
 * name the subject they were shown, so a replaced claim is never approved by mistake. An identity an
 * administrator removed is always held for approval, shown as previously removed, and only an
 * administrator's approval restores it. Callers serialize these operations
 * (organizations.serialize), as they do every membership change.
 *
 * A new or resent invitation is saved, and saved(notSaved) confirms it, before its email is sent, so a
 * restart never breaks a link already delivered. Each send carries an idempotency key for that
 * invitation and token. A send that times out after the provider accepted it is still reported as
 * failed and the invitation is undone, so that one email's link no longer works; the administrator
 * sends it again.
 */
const path = require('node:path');
const crypto = require('node:crypto');
const { documentsOption } = require('./data/documents.cjs');
const { permittedSubject, recordedSubject } = require('./auth0-config.cjs');
const { unavailable: managementUnavailable } = require('./auth0-management.cjs');
const { invitationMessage, unavailable: emailUnavailable } = require('./mailer.cjs');
const { ROLES } = require('./rbac.cjs');

const DAY_MS = 24 * 60 * 60 * 1000;
const TTL_MS = 7 * DAY_MS;
const MAX_OPEN_PER_ORGANIZATION = 200;
const MAX_EMAILS_PER_DAY = 20;
const MAX_ITEMS = 100_000;
const MAX_HISTORY = 20;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ORGANIZATION = /^org_[A-Za-z0-9]{1,128}$/;
const EMAIL = /^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const HASH = /^[a-f0-9]{64}$/;
const STATUSES = Object.freeze(['pending', 'awaiting_approval', 'accepted', 'revoked', 'declined']);
const OPEN = new Set(['pending', 'awaiting_approval']);
const EVENTS = new Set([
  'created',
  'resent',
  'claimed',
  'approved',
  'declined',
  'accepted',
  'revoked',
]);
const ITEM_KEYS = new Set([
  'id',
  'organizationId',
  'tokenHash',
  'email',
  'role',
  'invitedBy',
  'createdAt',
  'expiresAt',
  'status',
  'claimedBy',
  'acceptedBy',
  'history',
]);
const UNREADABLE = 'The invitation store could not be read; original data was preserved';
const INVALID = 'This invitation is no longer valid. Ask your administrator to send a new one.';
const NOT_SENT =
  'The invitation was not sent: the database did not confirm it in time. Try again in a few seconds.';

function fail(message, status = 400) {
  return Object.assign(new Error(message), { status });
}
function digest(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
function emailValue(value) {
  if (typeof value !== 'string') return '';
  const email = value.trim().toLowerCase();
  return email.length <= 254 && EMAIL.test(email) ? email : '';
}
function text(value, max) {
  return typeof value === 'string'
    ? value
        .replace(/[\x00-\x1f\x7f]/g, ' ')
        .trim()
        .slice(0, max)
    : '';
}
function plain(value, keys) {
  return (
    !!value &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).every(name => keys.includes(name))
  );
}
function safeText(value, max) {
  return typeof value === 'string' && value.length <= max && !/[\x00-\x1f\x7f]/.test(value);
}

function createInvitationService({
  directory,
  issuer,
  origin,
  companies,
  management,
  mailer,
  access,
  saved = async () => {},
  documents: documentsAdapter,
  now = Date.now,
  randomBytes = crypto.randomBytes,
} = {}) {
  if (!path.isAbsolute(directory || ''))
    throw new Error('Invitation storage requires an absolute gateway directory');
  let base;
  try {
    base = new URL(origin);
  } catch {
    throw new Error('Invitations require the configured web origin');
  }
  if (
    !(
      base.protocol === 'https:' ||
      (base.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname))
    ) ||
    base.origin !== String(origin).replace(/\/$/, '')
  )
    throw new Error('Invitations require the configured web origin');
  if (
    typeof companies?.forOrganization !== 'function' ||
    typeof access?.acceptInvitation !== 'function'
  )
    throw new TypeError('Invitations require the company directory and access control');
  const documents = documentsOption(documentsAdapter);
  const file = path.join(directory, 'management', 'invitations.json');

  const identityValid = (value, permitted = recordedSubject) =>
    plain(value, ['issuer', 'subject']) && value.issuer === issuer && permitted(value.subject);
  const timeValid = value => Number.isSafeInteger(value) && value >= 0;
  function validItem(item) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return false;
    if (Object.keys(item).some(name => !ITEM_KEYS.has(name))) return false;
    const inviter = item.invitedBy,
      claim = item.claimedBy;
    return (
      UUID.test(item.id || '') &&
      ORGANIZATION.test(item.organizationId || '') &&
      HASH.test(item.tokenHash || '') &&
      typeof item.email === 'string' &&
      emailValue(item.email) === item.email &&
      ROLES.includes(item.role) &&
      plain(inviter, ['issuer', 'subject', 'displayName']) &&
      inviter.issuer === issuer &&
      recordedSubject(inviter.subject) &&
      safeText(inviter.displayName, 80) &&
      timeValid(item.createdAt) &&
      timeValid(item.expiresAt) &&
      item.expiresAt > item.createdAt &&
      STATUSES.includes(item.status) &&
      (item.status === 'awaiting_approval' ? claim !== undefined : true) &&
      (claim === undefined ||
        (plain(claim, ['issuer', 'subject', 'provider', 'displayName', 'email', 'emailVerified']) &&
          claim.issuer === issuer &&
          recordedSubject(claim.subject) &&
          safeText(claim.provider, 64) &&
          safeText(claim.displayName, 80) &&
          typeof claim.email === 'string' &&
          (claim.email === '' || emailValue(claim.email) === claim.email) &&
          typeof claim.emailVerified === 'boolean')) &&
      (item.status === 'accepted'
        ? identityValid(item.acceptedBy)
        : item.acceptedBy === undefined) &&
      Array.isArray(item.history) &&
      item.history.length >= 1 &&
      item.history.length <= MAX_HISTORY &&
      item.history.every(
        entry =>
          plain(entry, ['event', 'at', 'by']) &&
          EVENTS.has(entry.event) &&
          timeValid(entry.at) &&
          (entry.by === undefined || identityValid(entry.by)),
      )
    );
  }

  let items = [];
  let stored;
  try {
    stored = documents.read(file, { maxBytes: 64 * 1024 * 1024 });
  } catch {
    throw new Error(UNREADABLE);
  }
  // A missing store holds no invitations yet.
  if (stored !== null) {
    try {
      const data = JSON.parse(stored);
      if (
        !plain(data, ['version', 'items']) ||
        data.version !== 1 ||
        !Array.isArray(data.items) ||
        data.items.length > MAX_ITEMS
      )
        throw new Error();
      const ids = new Set(),
        hashes = new Set();
      for (const item of data.items) {
        if (!validItem(item) || ids.has(item.id) || hashes.has(item.tokenHash)) throw new Error();
        ids.add(item.id);
        hashes.add(item.tokenHash);
      }
      items = data.items;
    } catch {
      throw new Error(UNREADABLE);
    }
  }

  /** Saves the store without expired items; an item replaced meanwhile is never resurrected. */
  function save(next) {
    const current = now();
    const kept = next.filter(item => item.expiresAt > current);
    documents.write(file, `${JSON.stringify({ version: 1, items: kept }, null, 2)}\n`);
    items = kept;
  }
  function replace(item) {
    save(items.map(value => (value.id === item.id ? item : value)));
    return item;
  }
  function withEvent(item, event, by) {
    return [...item.history, { event, at: now(), ...(by ? { by } : {}) }].slice(-MAX_HISTORY);
  }
  function newToken() {
    const bytes = randomBytes(32);
    if (!Buffer.isBuffer(bytes) || bytes.length !== 32) throw new Error('32 random bytes required');
    const token = bytes.toString('base64url');
    return { token, tokenHash: digest(token) };
  }
  function link(token) {
    return `${base.origin}/invite#t=${token}`;
  }
  function open(item) {
    return OPEN.has(item.status) && item.expiresAt > now();
  }
  /** The browser's view of an invitation; with company, a held claim says whether its identity was removed. */
  function publicInvitation(item, company) {
    const removed =
      item.status === 'awaiting_approval' &&
      !!company &&
      access.wasRemoved(
        { issuer: item.claimedBy.issuer, subject: item.claimedBy.subject },
        company,
      );
    return {
      id: item.id,
      email: item.email,
      role: item.role,
      status: item.status,
      createdAt: new Date(item.createdAt).toISOString(),
      expiresAt: new Date(item.expiresAt).toISOString(),
      invitedBy: { displayName: item.invitedBy.displayName },
      ...(item.status === 'awaiting_approval'
        ? {
            claimedBy: {
              subject: item.claimedBy.subject,
              provider: item.claimedBy.provider,
              displayName: item.claimedBy.displayName,
              email: item.claimedBy.email,
              emailVerified: item.claimedBy.emailVerified,
              ...(removed ? { previouslyRemoved: true } : {}),
            },
          }
        : {}),
    };
  }
  /** The verified administrator identity of a company profile: {issuer, subject} plus its profile. */
  function administrator(actor) {
    if (
      !actor?.company ||
      !identityValid({ issuer: actor.issuer, subject: actor.subject }, permittedSubject)
    )
      throw fail('Sign in to continue', 401);
    if (!access.permissionsFor(actor).permissions.manageMembers)
      throw fail('Only company administrators can manage members', 403);
    return { issuer: actor.issuer, subject: actor.subject };
  }
  function organizationItem(actor, id) {
    const item =
      typeof id === 'string' && UUID.test(id)
        ? items.find(
            value => value.id === id && value.organizationId === actor.company.organizationId,
          )
        : null;
    if (!item || !open(item)) throw fail('Invitation not found', 404);
    return item;
  }
  /** Throws 429 when the organization already sent its daily invitation emails. */
  function requireEmailBudget(organizationId) {
    const since = now() - DAY_MS;
    const sent = items
      .filter(item => item.organizationId === organizationId)
      .flatMap(item => item.history)
      .filter(entry => (entry.event === 'created' || entry.event === 'resent') && entry.at > since)
      .map(entry => entry.at)
      .sort((left, right) => left - right);
    if (sent.length >= MAX_EMAILS_PER_DAY)
      throw Object.assign(
        fail(
          `This organization sent ${MAX_EMAILS_PER_DAY} invitations in the last 24 hours. Try again later.`,
          429,
        ),
        {
          retryAfter: Math.min(
            3600,
            Math.max(
              1,
              Math.ceil((sent[sent.length - MAX_EMAILS_PER_DAY] + DAY_MS - now()) / 1000),
            ),
          ),
        },
      );
  }
  /** The inviter's email address only when Auth0 says it is verified; otherwise none is shown. */
  async function inviterEmail(actor) {
    try {
      const user = await management.getUser(actor.subject);
      return user?.user_id === actor.subject && user.email_verified === true
        ? emailValue(user.email)
        : '';
    } catch {
      return '';
    }
  }
  async function message(actor, item, token) {
    return invitationMessage({
      organization: actor.company.name,
      inviter: { name: actor.displayName, email: await inviterEmail(actor) },
      role: item.role,
      url: link(token),
      email: item.email,
      expiresAt: item.expiresAt,
    });
  }
  async function deliver(item, content) {
    const { subject, text: body, html } = content;
    await mailer.send({
      to: item.email,
      subject,
      text: body,
      html,
      idempotencyKey: `invitation-${item.id}-${item.tokenHash.slice(0, 16)}`,
    });
  }

  async function create(actor, input) {
    const by = administrator(actor);
    if (
      !plain(input, ['email', 'role']) ||
      typeof input.email !== 'string' ||
      input.email.length > 254 ||
      !emailValue(input.email) ||
      (input.role !== undefined && !ROLES.includes(input.role))
    )
      throw fail('Enter an exact email address and a valid role');
    if (!mailer) throw emailUnavailable();
    if (!management) throw managementUnavailable();
    const organizationId = actor.company.organizationId,
      email = emailValue(input.email),
      role = input.role ?? 'viewer';
    const live = items.filter(item => item.organizationId === organizationId && open(item));
    if (live.some(item => item.email === email))
      throw fail('An invitation to this email address is already pending. Resend it instead.', 409);
    if (live.length >= MAX_OPEN_PER_ORGANIZATION)
      throw fail(
        `This organization has ${MAX_OPEN_PER_ORGANIZATION} pending invitations. Revoke some before sending more.`,
        409,
      );
    requireEmailBudget(organizationId);
    if (items.length >= MAX_ITEMS)
      throw Object.assign(
        fail('Threatlint cannot hold more invitations right now. Try again later.', 503),
        {
          code: 'invitation_capacity',
        },
      );
    const { token, tokenHash } = newToken(),
      createdAt = now();
    const item = {
      id: crypto.randomUUID(),
      organizationId,
      tokenHash,
      email,
      role,
      invitedBy: { ...by, displayName: text(actor.displayName, 80) || 'Threatlint user' },
      createdAt,
      expiresAt: createdAt + TTL_MS,
      status: 'pending',
      history: [{ event: 'created', at: createdAt, by }],
    };
    // Built before saving: an organization name the email cannot carry refuses the invitation.
    const content = await message(actor, item, token);
    save([...items, item]);
    try {
      await saved(NOT_SENT);
      await deliver(item, content);
    } catch (error) {
      // An invitation nobody received is removed, so it neither works nor counts against the caps.
      save(items.filter(value => value.id !== item.id));
      throw error;
    }
    return publicInvitation(item);
  }

  function list(actor) {
    administrator(actor);
    return {
      invitations: items
        .filter(item => item.organizationId === actor.company.organizationId && open(item))
        .sort((left, right) => right.createdAt - left.createdAt)
        .map(item => publicInvitation(item, actor.company)),
    };
  }

  async function resend(actor, id) {
    const by = administrator(actor);
    if (!mailer) throw emailUnavailable();
    if (!management) throw managementUnavailable();
    const before = organizationItem(actor, id);
    if (before.status !== 'pending')
      throw fail('Only a pending invitation can be resent. Approve or decline this one.', 409);
    requireEmailBudget(before.organizationId);
    const { token, tokenHash } = newToken();
    const item = {
      ...before,
      tokenHash,
      expiresAt: now() + TTL_MS,
      history: withEvent(before, 'resent', by),
    };
    const content = await message(actor, item, token);
    replace(item);
    try {
      await saved(NOT_SENT);
      await deliver(item, content);
    } catch (error) {
      // The earlier email's link keeps working when the new one could not be sent.
      if (items.find(value => value.id === item.id) === item) replace(before);
      throw error;
    }
    return publicInvitation(item);
  }

  function revoke(actor, id) {
    const by = administrator(actor);
    const item = organizationItem(actor, id);
    return publicInvitation(
      replace({ ...item, status: 'revoked', history: withEvent(item, 'revoked', by) }),
    );
  }

  /**
   * Saves the role, then makes the identity a member, then records the invitation as accepted. Only an
   * administrator's approval passes restore, which brings back an identity that was removed.
   */
  async function admit(item, member, company, events, { restore = false } = {}) {
    if (!management) throw managementUnavailable();
    access.acceptInvitation(member, company, item.role, { restore });
    await saved();
    await management.addMember(item.organizationId, member.subject);
    const current = items.find(value => value.id === item.id) || item;
    let history = current.history;
    for (const [event, by] of events) history = withEvent({ history }, event, by);
    return replace({
      ...current,
      status: 'accepted',
      acceptedBy: { issuer: member.issuer, subject: member.subject },
      history,
    });
  }

  async function accept(identity, token, details = {}) {
    if (!identityValid(identity, permittedSubject)) throw fail('Sign in to continue', 401);
    const member = { issuer: identity.issuer, subject: identity.subject };
    if (typeof token !== 'string' || !TOKEN.test(token)) throw fail(INVALID, 410);
    const hash = Buffer.from(digest(token), 'hex');
    let item = null;
    for (const value of items)
      if (crypto.timingSafeEqual(hash, Buffer.from(value.tokenHash, 'hex'))) item = value;
    const company = item && companies.forOrganization(item.organizationId);
    if (!item || item.expiresAt <= now() || !company) throw fail(INVALID, 410);
    if (item.status === 'accepted') {
      // A retry by the identity that accepted; anyone else holds a used link.
      if (item.acceptedBy.issuer === member.issuer && item.acceptedBy.subject === member.subject)
        return { status: 'accepted', company };
      throw fail(INVALID, 410);
    }
    if (!OPEN.has(item.status)) throw fail(INVALID, 410);
    const email = emailValue(details.email),
      verified = details.emailVerified === true;
    // A removed identity is never admitted by its own email: an administrator decides.
    if (
      verified &&
      email === item.email &&
      item.role !== 'administrator' &&
      !access.wasRemoved(member, company)
    ) {
      await admit(item, member, company, [['accepted', member]]);
      return { status: 'accepted', company };
    }
    const claimedBy = {
      ...member,
      provider: text(details.provider, 64) || member.subject.split('|')[0],
      displayName: text(details.displayName, 80),
      email,
      emailVerified: verified,
    };
    const unchanged =
      item.status === 'awaiting_approval' &&
      JSON.stringify(item.claimedBy) === JSON.stringify(claimedBy);
    if (!unchanged)
      replace({
        ...item,
        status: 'awaiting_approval',
        claimedBy,
        history: withEvent(item, 'claimed', member),
      });
    return { status: 'awaiting_approval' };
  }

  function claimed(actor, id, input) {
    const item = organizationItem(actor, id);
    if (item.status !== 'awaiting_approval')
      throw fail('This invitation is not waiting for approval', 409);
    if (!plain(input, ['subject']) || typeof input.subject !== 'string')
      throw fail('Choose the account waiting for approval');
    if (item.claimedBy.subject !== input.subject)
      throw fail('The account waiting for approval changed. Reload and check it again.', 409);
    return item;
  }

  async function approve(actor, id, input) {
    const by = administrator(actor);
    const item = claimed(actor, id, input);
    const member = { issuer: item.claimedBy.issuer, subject: item.claimedBy.subject };
    if (!permittedSubject(member.subject))
      throw fail('This account can no longer sign in. Decline it instead.', 409);
    // Approving an identity that was removed restores it; the list showed it as previously removed.
    const restore = access.wasRemoved(member, actor.company);
    return publicInvitation(
      await admit(
        item,
        member,
        actor.company,
        [
          ['approved', by],
          ['accepted', member],
        ],
        { restore },
      ),
    );
  }

  function decline(actor, id, input) {
    const by = administrator(actor);
    const item = claimed(actor, id, input);
    return publicInvitation(
      replace({ ...item, status: 'declined', history: withEvent(item, 'declined', by) }),
    );
  }

  return Object.freeze({
    create,
    list,
    resend,
    revoke,
    accept,
    approve,
    decline,
  });
}

module.exports = { createInvitationService, TTL_MS };
