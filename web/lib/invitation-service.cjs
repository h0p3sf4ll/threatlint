'use strict';

/**
 * Email invitations to a company organization. One global store, management/invitations.json, read
 * and written through `documents` (the file adapter unless one is given), so the token in a link finds
 * its invitation without knowing the organization. Only the SHA-256 hash of each 32-byte token is
 * kept; a resend rotates it. An invitation lasts 7 days. Nothing is ever deleted: on every write an
 * open invitation past its expiry becomes expired, and an invitation past its expiry that is no longer
 * open moves to the archive document of that day (management/invitations-archive/<YYYY-MM-DD>/
 * invitations.json), where nothing reads it. An organization has at most 200 open invitations and
 * sends at most 20 invitation emails (new or resent) in a rolling 24 hours.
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
 * failed and the invitation is kept as send_failed, so that one email's link no longer works; the
 * administrator sends it again.
 *
 * With supabaseDirectory (supabase-directory.cjs), every invitation and each change of its status is
 * recorded in the team library's Supabase project. A new or resent invitation is recorded before its
 * email is sent, and a failure answers 503 directory_unavailable. Other changes are recorded behind the
 * answer, and a failure is only logged; an administrator's next list of invitations records what is
 * missing.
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
// The largest archive part written; a bigger one is continued in the next part of the same day.
const ARCHIVE_PART_BYTES = 8 * 1024 * 1024;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ORGANIZATION = /^org_[A-Za-z0-9]{1,128}$/;
const EMAIL = /^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const HASH = /^[a-f0-9]{64}$/;
const STATUSES = Object.freeze([
  'pending',
  'awaiting_approval',
  'accepted',
  'revoked',
  'declined',
  'expired',
  'send_failed',
]);
const OPEN = new Set(['pending', 'awaiting_approval']);
const EVENTS = new Set([
  'created',
  'resent',
  'claimed',
  'approved',
  'declined',
  'accepted',
  'revoked',
  'expired',
  'send_failed',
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
const NOT_RECORDED =
  'The invitation was not sent: the team library did not record it. Try again in a few seconds.';
const NOT_MIGRATED =
  'The invitation was not sent: the team library’s Supabase project needs migration 0002. Ask the gateway operator to apply it.';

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
  supabaseDirectory = null,
  log = message => console.error(message),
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

  /** Part `part` (1 and up) of the archive of the UTC day of time: <day>, then <day>-2, <day>-3... */
  function archiveFile(time, part) {
    const day = new Date(time).toISOString().slice(0, 10);
    const folder = part === 1 ? day : `${day}-${part}`;
    return path.join(directory, 'management', 'invitations-archive', folder, 'invitations.json');
  }
  /** The items of an archive part, or null when it does not exist or cannot be read as one. */
  function archivedItems(target) {
    const stored = documents.read(target);
    if (stored === null) return null;
    try {
      const data = JSON.parse(stored);
      return plain(data, ['version', 'items']) && data.version === 1 && Array.isArray(data.items)
        ? data.items
        : null;
    } catch {
      return null;
    }
  }
  /**
   * Adds retired items to today's last archive part, once each; nothing in an archive is ever removed.
   * A part past ARCHIVE_PART_BYTES, or one that cannot be read, is left as it is and the next part is
   * started, so the archive never stops the store from being saved.
   */
  function archive(retired, current) {
    let part = 1;
    while (part < 10_000 && documents.read(archiveFile(current, part + 1)) !== null) part++;
    const archived = archivedItems(archiveFile(current, part));
    const ids = new Set((archived || []).map(item => item?.id));
    const added = retired.filter(item => !ids.has(item.id));
    if (!added.length) return;
    const text = `${JSON.stringify({ version: 1, items: [...(archived || []), ...added] }, null, 2)}\n`;
    const exists = documents.read(archiveFile(current, part)) !== null;
    // An unreadable part, or one that would grow too big, is continued in the next part.
    if (exists && (archived === null || Buffer.byteLength(text, 'utf8') > ARCHIVE_PART_BYTES))
      documents.write(
        archiveFile(current, part + 1),
        `${JSON.stringify({ version: 1, items: added }, null, 2)}\n`,
      );
    else documents.write(archiveFile(current, part), text);
  }
  /**
   * Saves the store. An open item past its expiry becomes expired. An item past its expiry that is no
   * longer open, and an item whose email was not sent, moves to the archive first, so no invitation is
   * ever lost and failed sends never fill the store; an item replaced meanwhile is never resurrected.
   * Returns the items as saved, archived ones included.
   */
  function save(next) {
    const current = now();
    const expired = [];
    const closed = next.map(item => {
      if (!OPEN.has(item.status) || item.expiresAt > current) return item;
      const value = { ...item, status: 'expired', history: withEvent(item, 'expired') };
      expired.push(value);
      return value;
    });
    const retires = item => item.expiresAt <= current || item.status === 'send_failed';
    const retired = closed.filter(retires);
    if (retired.length) archive(retired, current);
    const kept = closed.filter(item => !retires(item));
    documents.write(file, `${JSON.stringify({ version: 1, items: kept }, null, 2)}\n`);
    items = kept;
    for (const item of expired) later(item);
    return closed;
  }
  /** Saves item in place of its earlier version; returns it as saved (expired, if it was due). */
  function replace(item) {
    return save(items.map(value => (value.id === item.id ? item : value))).find(
      value => value.id === item.id,
    );
  }
  function withEvent(item, event, by) {
    return [...item.history, { event, at: now(), ...(by ? { by } : {}) }].slice(-MAX_HISTORY);
  }
  // invitation id -> the status and expiry the directory last recorded for it.
  const recorded = new Map();
  // invitation id -> its latest state whose background record failed, until a repair records it.
  const unrecorded = new Map();
  const signature = item => `${item.status}:${item.expiresAt}`;
  /** Records item's current status in the directory; by is whoever changed it, when known. */
  async function record(item, by = item.history.at(-1)?.by) {
    if (!supabaseDirectory) return;
    const company = companies.forOrganization(item.organizationId);
    if (!company) return;
    await supabaseDirectory.recordInvitation({
      id: item.id,
      organization: company,
      email: item.email,
      role: item.role,
      invitedBy: item.invitedBy,
      status: item.status,
      expiresAt: item.expiresAt,
      actor: by,
    });
    recorded.set(item.id, signature(item));
  }
  /** Records item behind the answer; a failure is logged, never answered. */
  function later(item, by) {
    if (!supabaseDirectory || !item) return;
    unrecorded.delete(item.id);
    record(item, by).catch(error => {
      // Kept for the next repair: an archived item is no longer in the store to be found there.
      if (recorded.get(item.id) !== signature(item)) unrecorded.set(item.id, item);
      log(
        `The team library did not record an invitation (${error?.reason || 'error'}); the next list of invitations records it.`,
      );
    });
  }
  /** Records item before its email is sent; a failure answers 503 and nothing is sent. */
  async function recordBeforeSending(item, by) {
    try {
      await record(item, by);
    } catch (error) {
      throw Object.assign(
        new Error(error?.reason === 'not_migrated' ? NOT_MIGRATED : NOT_RECORDED, { cause: error }),
        { status: 503, code: 'directory_unavailable', retryAfter: 5 },
      );
    }
  }
  // organizationId -> the repair of that organization's records in progress.
  const repairing = new Map();
  /** Records, one at a time, every invitation of organizationId the directory is missing. */
  function repair(organizationId) {
    if (!supabaseDirectory || repairing.has(organizationId)) return;
    const latest = id => items.find(item => item.id === id) || unrecorded.get(id);
    const ids = [...new Set([...items.map(item => item.id), ...unrecorded.keys()])].filter(id => {
      const item = latest(id);
      return item.organizationId === organizationId && recorded.get(id) !== signature(item);
    });
    if (!ids.length) return;
    const run = (async () => {
      for (const id of ids) {
        // Read again before each record: the item may have changed while earlier ones were sent.
        const item = latest(id);
        if (!item || recorded.get(id) === signature(item)) continue;
        await record(item);
        if (unrecorded.get(id) === item) unrecorded.delete(id);
      }
    })()
      .catch(error =>
        log(
          `The team library did not record the invitations of an organization (${error?.reason || 'error'}); the next list of invitations tries again.`,
        ),
      )
      .finally(() => repairing.delete(organizationId));
    repairing.set(organizationId, run);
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
      // An invitation whose email was not sent counts against no cap.
      .filter(item => item.organizationId === organizationId && item.status !== 'send_failed')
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
      await recordBeforeSending(item, by);
      await deliver(item, content);
    } catch (error) {
      // An invitation nobody received is kept as send_failed: it neither works nor counts against
      // the caps.
      // Only the invitation this request saved: one accepted or claimed meanwhile stays as it is.
      const current = items.find(value => value.id === item.id);
      if (current?.status === 'pending' && current.tokenHash === item.tokenHash)
        later(
          replace({
            ...current,
            status: 'send_failed',
            history: withEvent(current, 'send_failed', by),
          }),
          by,
        );
      throw error;
    }
    return publicInvitation(item);
  }

  function list(actor) {
    administrator(actor);
    repair(actor.company.organizationId);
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
      await recordBeforeSending(item, by);
      await deliver(item, content);
    } catch (error) {
      // The earlier email's link keeps working when the new one could not be sent.
      if (items.find(value => value.id === item.id) === item) later(replace(before), by);
      throw error;
    }
    return publicInvitation(item);
  }

  function revoke(actor, id) {
    const by = administrator(actor);
    const item = organizationItem(actor, id);
    const revoked = replace({
      ...item,
      status: 'revoked',
      history: withEvent(item, 'revoked', by),
    });
    later(revoked, by);
    return publicInvitation(revoked);
  }

  /**
   * Saves the role, then makes the identity a member, then records the invitation as accepted. Only an
   * administrator's approval passes restore, which brings back an identity that was removed.
   */
  async function admit(item, member, company, events, { restore = false, contact = {} } = {}) {
    if (!management) throw managementUnavailable();
    access.acceptInvitation(member, company, item.role, { restore });
    await saved();
    await management.addMember(item.organizationId, member.subject);
    const current = items.find(value => value.id === item.id) || item;
    let history = current.history;
    for (const [event, by] of events) history = withEvent({ history }, event, by);
    const accepted = replace({
      ...current,
      status: 'accepted',
      acceptedBy: { issuer: member.issuer, subject: member.subject },
      history,
    });
    later(accepted, events[0][1]);
    // The new member is recorded at once, not only at an administrator's next view of Members.
    if (supabaseDirectory)
      supabaseDirectory
        .recordMember({
          organization: company,
          member: { ...member, email: contact.email, displayName: contact.displayName },
          role: item.role,
          by: events[0][1],
        })
        .catch(error =>
          log(
            `The team library did not record a new member (${error?.reason || 'error'}); the next Members page view records it.`,
          ),
        );
    return accepted;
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
      await admit(item, member, company, [['accepted', member]], {
        contact: { email, displayName: text(details.displayName, 80) },
      });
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
      later(
        replace({
          ...item,
          status: 'awaiting_approval',
          claimedBy,
          history: withEvent(item, 'claimed', member),
        }),
        member,
      );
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
        {
          restore,
          contact: { email: item.claimedBy.email, displayName: item.claimedBy.displayName },
        },
      ),
    );
  }

  function decline(actor, id, input) {
    const by = administrator(actor);
    const item = claimed(actor, id, input);
    const declined = replace({
      ...item,
      status: 'declined',
      history: withEvent(item, 'declined', by),
    });
    later(declined, by);
    return publicInvitation(declined);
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
