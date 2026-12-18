'use strict';

/**
 * Email invitations to a company organization. They are kept by the organization records
 * (organization-records/index.cjs): the team library's Supabase project in production, the gateway
 * document management/invitations.json on a loopback development gateway. A link's token is 32
 * random bytes, of which only the SHA-256 hash is stored, so the token finds its invitation without
 * knowing the organization; a resend sends a new link and supersedes the old one. A link lasts 7
 * days; an invitation whose link expired is recorded as expired, never removed. An organization has
 * at most 200 open invitations and sends at most 20 invitation emails (new or resent) in a rolling
 * 24 hours. Email addresses and names are encrypted before they are stored (organization-records/codec.cjs).
 *
 * Accepting needs a signed-in federated identity. An identity Auth0 already lists as a member of the
 * organization (for example the administrator who sent the invitation, still signed in) only opens
 * it, as status member: no claim is held, no role changes and the invitation stays open for its
 * invitee; an approval of a claim by a member is refused as well, so no member's role is replaced.
 * When the account's email is verified and is the invited address, or a sub-address of its mailbox
 * (name+tag@ for name@, see sameMailbox), the role is saved first, then Auth0 adds the membership,
 * then the invitation is accepted; a retry by the same identity repeats nothing harmful (after a
 * failure that left it a member, it opens the organization). Any other account, and every administrator invitation, is
 * held as awaiting_approval for that exact issuer and subject until an administrator approves or
 * declines it. A later claim replaces the held one, and approve and decline name the subject they
 * were shown, so a replaced claim is never approved by mistake. An identity an administrator
 * removed is always held for approval, shown as previously removed, and only an administrator's
 * approval restores it. Callers serialize these operations (organizations.serialize), as they do
 * every membership change.
 *
 * A new or resent invitation is stored, and confirmed, before its email is sent, so a restart never
 * breaks a link already delivered. Each send carries an idempotency key for that invitation and
 * token. A send that fails (also one that times out after the provider accepted it) withdraws the new
 * invitation, or gives back the link a resend replaced, so that one email's link no longer works; the
 * withdrawn invitation stays stored, counts against no limit, and the administrator sends it again.
 */
const crypto = require('node:crypto');
const { permittedSubject } = require('./auth0-config.cjs');
const { unavailable: managementUnavailable } = require('./auth0-management.cjs');
const { invitationMessage, unavailable: emailUnavailable } = require('./mailer.cjs');
const { ROLES } = require('./rbac.cjs');
const {
  storeUnavailable,
  keysOnly,
  validEmail,
  sameMailbox,
} = require('./organization-records/shape.cjs');

const DAY_MS = 24 * 60 * 60 * 1000;
const TTL_MS = 7 * DAY_MS;
const MAX_OPEN_PER_ORGANIZATION = 200;
const MAX_EMAILS_PER_DAY = 20;
const LIMITS = Object.freeze({
  maxOpen: MAX_OPEN_PER_ORGANIZATION,
  maxEmailsPerDay: MAX_EMAILS_PER_DAY,
});
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const OPEN = new Set(['pending', 'awaiting_approval']);
const INVALID = 'This invitation is no longer valid. Ask your administrator to send a new one.';
const NOT_SENT =
  'The invitation was not sent: the database did not confirm it in time. Try again in a few seconds.';
/** The answer to each refusal of the organization records. */
const REFUSED = Object.freeze({
  invitation_exists: [
    'An invitation to this email address is already pending. Resend it instead.',
    409,
  ],
  invitation_limit: [
    `This organization has ${MAX_OPEN_PER_ORGANIZATION} pending invitations. Revoke some before sending more.`,
    409,
  ],
  invitation_email_budget: [
    `This organization sent ${MAX_EMAILS_PER_DAY} invitations in the last 24 hours. Try again later.`,
    429,
  ],
  invitation_not_found: ['Invitation not found', 404],
  invitation_not_pending: [
    'Only a pending invitation can be resent. Approve or decline this one.',
    409,
  ],
  claim_not_held: ['This invitation is not waiting for approval', 409],
  claim_changed: ['The account waiting for approval changed. Reload and check it again.', 409],
  invitation_invalid: [INVALID, 410],
});

function fail(message, status = 400) {
  return Object.assign(new Error(message), { status });
}
/** The service's answer to a refusal of the organization records; any other error is rethrown. */
function answer(error) {
  const refused = error?.refusal && REFUSED[error.refusal];
  if (!refused) return error;
  return Object.assign(
    fail(...refused),
    error.refusal === 'invitation_email_budget'
      ? { retryAfter: Math.min(3600, Math.max(1, error.retryAfter || 3600)) }
      : {},
  );
}
async function answered(work) {
  try {
    return await work;
  } catch (error) {
    throw answer(error);
  }
}
function digest(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
function emailValue(value) {
  if (typeof value !== 'string') return '';
  const email = value.trim().toLowerCase();
  return validEmail(email) ? email : '';
}
function text(value, max) {
  return typeof value === 'string'
    ? value
        .replace(/[\x00-\x1f\x7f]/g, ' ')
        .trim()
        .slice(0, max)
    : '';
}

function createInvitationService({
  issuer,
  origin,
  companies,
  management,
  mailer,
  access,
  records,
  saved = async () => {},
  now = Date.now,
  randomBytes = crypto.randomBytes,
  log = message => console.error(message),
} = {}) {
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
  if (typeof records?.createInvitation !== 'function')
    throw new TypeError('Invitations require the organization records');

  const identityValid = (value, permitted) =>
    keysOnly(value, ['issuer', 'subject']) && value.issuer === issuer && permitted(value.subject);
  function requireRecords() {
    if (!records.available) throw storeUnavailable(null, records.reason);
  }
  function newToken(createdAt) {
    const bytes = randomBytes(32);
    if (!Buffer.isBuffer(bytes) || bytes.length !== 32) throw new Error('32 random bytes required');
    const token = bytes.toString('base64url');
    return {
      token,
      row: {
        id: crypto.randomUUID(),
        hash: digest(token),
        createdAt,
        expiresAt: createdAt + TTL_MS,
      },
    };
  }
  function link(token) {
    return `${base.origin}/invite#t=${token}`;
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
  /** The open invitation id of the actor's organization, or 404. */
  async function organizationItem(actor, id) {
    requireRecords();
    const item =
      typeof id === 'string' && UUID.test(id)
        ? await records.getOpen({ organizationId: actor.company.organizationId, id, at: now() })
        : null;
    if (!item || !OPEN.has(item.status)) throw fail('Invitation not found', 404);
    return item;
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
  /** Whether Auth0 lists member in company's organization; an identity an administrator removed never is. */
  async function isMember(member, company) {
    if (access.wasRemoved(member, company)) return false;
    if (!management) throw managementUnavailable();
    const values = await management.listUserOrganizations(member.subject);
    if (!Array.isArray(values)) throw managementUnavailable();
    return values.some(value => value?.id === company.organizationId);
  }
  async function message(actor, { email, role, expiresAt }, token) {
    return invitationMessage({
      organization: actor.company.name,
      inviter: { name: actor.displayName, email: await inviterEmail(actor) },
      role,
      url: link(token),
      email,
      expiresAt,
    });
  }
  async function deliver(item, token, content) {
    const { subject, text: body, html } = content;
    await mailer.send({
      to: item.email,
      subject,
      text: body,
      html,
      idempotencyKey: `invitation-${item.id}-${token.hash.slice(0, 16)}`,
    });
  }
  /** Runs undo, best effort: a failure is logged without the email address, and error is kept. */
  async function undo(what, work) {
    try {
      await work();
    } catch (error) {
      log(
        `An invitation's ${what} could not be undone (${error?.code || error?.name || 'error'}).`,
      );
    }
  }

  async function create(actor, input) {
    const by = administrator(actor);
    if (
      !keysOnly(input, ['email', 'role']) ||
      typeof input.email !== 'string' ||
      input.email.length > 254 ||
      !emailValue(input.email) ||
      (input.role !== undefined && !ROLES.includes(input.role))
    )
      throw fail('Enter an exact email address and a valid role');
    if (!mailer) throw emailUnavailable();
    if (!management) throw managementUnavailable();
    requireRecords();
    const createdAt = now();
    const { token, row } = newToken(createdAt);
    const invitation = {
      id: crypto.randomUUID(),
      email: emailValue(input.email),
      role: input.role ?? 'viewer',
      invitedBy: {
        subject: by.subject,
        displayName: text(actor.displayName, 80) || 'Threatlint user',
      },
    };
    // Built before storing: an organization name the email cannot carry refuses the invitation.
    const content = await message(actor, { ...invitation, expiresAt: row.expiresAt }, token);
    const withdraw = () =>
      undo('creation', () =>
        records.withdrawInvitation({ id: invitation.id, tokenId: row.id, at: now() }),
      );
    let item;
    try {
      item = await records.createInvitation({
        organization: actor.company,
        invitation,
        token: row,
        limits: LIMITS,
        at: createdAt,
      });
    } catch (error) {
      // The store may have committed what it could not confirm: that invitation is withdrawn.
      if (error?.status === 503 && error.code !== 'invitation_capacity') await withdraw();
      throw answer(error);
    }
    try {
      await deliver(item, row, content);
    } catch (error) {
      // An invitation nobody received is withdrawn: kept, but it neither works nor counts.
      await withdraw();
      throw error;
    }
    return publicInvitation(item);
  }

  async function list(actor) {
    administrator(actor);
    requireRecords();
    const items = await records.listOpen({
      organizationId: actor.company.organizationId,
      at: now(),
    });
    return {
      invitations: items
        .filter(item => OPEN.has(item.status))
        .map(item => publicInvitation(item, actor.company)),
    };
  }

  async function resend(actor, id) {
    const by = administrator(actor);
    if (!mailer) throw emailUnavailable();
    if (!management) throw managementUnavailable();
    const before = await organizationItem(actor, id);
    if (before.status !== 'pending')
      throw fail('Only a pending invitation can be resent. Approve or decline this one.', 409);
    const createdAt = now();
    const { token, row } = newToken(createdAt);
    const content = await message(actor, { ...before, expiresAt: row.expiresAt }, token);
    // The earlier email's link keeps working when the new one could not be stored or sent.
    const restore = () =>
      undo('resend', () => records.restoreToken({ id: before.id, tokenId: row.id, at: now() }));
    let item;
    try {
      item = await records.resendInvitation({
        organizationId: actor.company.organizationId,
        id: before.id,
        actor: by.subject,
        token: row,
        limits: LIMITS,
        at: createdAt,
      });
    } catch (error) {
      if (error?.status === 503) await restore();
      throw answer(error);
    }
    try {
      await deliver(item, row, content);
    } catch (error) {
      await restore();
      throw error;
    }
    return publicInvitation(item);
  }

  async function revoke(actor, id) {
    const by = administrator(actor);
    const item = await organizationItem(actor, id);
    return publicInvitation(
      await answered(
        records.revoke({
          organizationId: actor.company.organizationId,
          id: item.id,
          actor: by.subject,
          at: now(),
        }),
      ),
    );
  }

  /**
   * Saves the role, then makes the identity a member, then records the invitation as accepted. Only an
   * administrator's approval passes restore, which brings back an identity that was removed.
   */
  async function admit(item, member, company, { approvedBy, restore = false } = {}) {
    if (!management) throw managementUnavailable();
    access.acceptInvitation(member, company, item.role, { restore });
    await saved();
    await management.addMember(item.organizationId, member.subject);
    return answered(records.accept({ id: item.id, member: member.subject, approvedBy, at: now() }));
  }

  async function accept(identity, token, details = {}) {
    if (!identityValid(identity, permittedSubject)) throw fail('Sign in to continue', 401);
    const member = { issuer: identity.issuer, subject: identity.subject };
    if (typeof token !== 'string' || !TOKEN.test(token)) throw fail(INVALID, 410);
    requireRecords();
    const tokenHash = digest(token);
    const found = await records.findByToken({ tokenHash, at: now() });
    const item = found?.invitation;
    const company = item && companies.forOrganization(item.organizationId);
    if (!item || found.expired || !company) throw fail(INVALID, 410);
    if (item.status === 'accepted') {
      // A retry by the identity that accepted with this link; anyone else holds a used link.
      if (found.tokenStatus === 'used' && item.acceptedBy?.subject === member.subject)
        return { status: 'accepted', company };
      throw fail(INVALID, 410);
    }
    if (found.tokenStatus !== 'active' || !OPEN.has(item.status)) throw fail(INVALID, 410);
    // A member opening a link meant for someone else changes nothing and opens the organization.
    if (await isMember(member, company)) return { status: 'member', company };
    const email = emailValue(details.email),
      verified = details.emailVerified === true;
    // A removed identity is never admitted by its own email: an administrator decides.
    if (
      verified &&
      sameMailbox(email, item.email) &&
      item.role !== 'administrator' &&
      !access.wasRemoved(member, company)
    ) {
      await admit(item, member, company);
      return { status: 'accepted', company };
    }
    const claim = {
      subject: member.subject,
      displayName: text(details.displayName, 80),
      email,
      emailVerified: verified,
    };
    const held = item.claimedBy;
    const unchanged =
      item.status === 'awaiting_approval' &&
      !!held &&
      held.subject === claim.subject &&
      held.displayName === claim.displayName &&
      held.email === claim.email &&
      held.emailVerified === claim.emailVerified;
    if (!unchanged)
      await answered(
        records.holdClaim({
          id: item.id,
          tokenHash,
          claim: { id: crypto.randomUUID(), ...claim },
          at: now(),
        }),
      );
    return { status: 'awaiting_approval' };
  }

  /** The invitation id waiting for approval of input.subject, as the administrator was shown it. */
  async function claimed(actor, id, input) {
    const item = await organizationItem(actor, id);
    if (item.status !== 'awaiting_approval')
      throw fail('This invitation is not waiting for approval', 409);
    if (!keysOnly(input, ['subject']) || typeof input.subject !== 'string')
      throw fail('Choose the account waiting for approval');
    if (item.claimedBy.subject !== input.subject)
      throw fail('The account waiting for approval changed. Reload and check it again.', 409);
    return item;
  }

  async function approve(actor, id, input) {
    const by = administrator(actor);
    const item = await claimed(actor, id, input);
    const member = { issuer: item.claimedBy.issuer, subject: item.claimedBy.subject };
    if (!permittedSubject(member.subject))
      throw fail('This account can no longer sign in. Decline it instead.', 409);
    // Admitting a member would replace its role with the invited one, perhaps an administrator's.
    if (await isMember(member, actor.company))
      throw fail('This account is already a member of this organization. Decline it instead.', 409);
    // Approving an identity that was removed restores it; the list showed it as previously removed.
    const restore = access.wasRemoved(member, actor.company);
    return publicInvitation(
      await admit(item, member, actor.company, { approvedBy: by.subject, restore }),
    );
  }

  async function decline(actor, id, input) {
    const by = administrator(actor);
    const item = await claimed(actor, id, input);
    return publicInvitation(
      await answered(
        records.decline({
          organizationId: actor.company.organizationId,
          id: item.id,
          subject: item.claimedBy.subject,
          actor: by.subject,
          at: now(),
        }),
      ),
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

module.exports = { createInvitationService, TTL_MS, NOT_SENT, LIMITS };
