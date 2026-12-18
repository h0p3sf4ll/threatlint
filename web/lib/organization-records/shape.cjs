'use strict';

/**
 * What both stores of the organization records share (supabase.cjs, the production store, and
 * document.cjs, the loopback development store): how a value is sealed for its column, how an
 * invitation row (the JSON threatlint_private.gateway_invitation_json answers, ciphertexts included)
 * becomes the invitation the service reads, and the two kinds of failure.
 *
 * An invitation as the service reads it:
 *   { id, organizationId, email, role, invitedBy: { issuer, subject, displayName }, createdAt,
 *     expiresAt, status, tokenId, claimedBy?: { issuer, subject, provider, displayName, email,
 *     emailVerified }, acceptedBy?: { issuer, subject } }
 * status is 'expired' for an open invitation whose current link expired, whether or not a write
 * recorded that yet. claimedBy is the claim waiting for approval; provider is the subject's prefix.
 */
const { binding } = require('./codec.cjs');
const { EMAIL } = require('../supabase-users.cjs');

const OPEN = new Set(['pending', 'awaiting_approval']);
/** The refusals a store answers with a code; the service words them. */
const REFUSALS = new Set([
  'invitation_exists',
  'invitation_limit',
  'invitation_email_budget',
  'invitation_not_found',
  'invitation_not_pending',
  'invitation_invalid',
  'claim_not_held',
  'claim_changed',
]);
const UNAVAILABLE = "Threatlint's database did not answer. Try again in a few seconds.";

/** Whether value is a plain object (not null, not an array). */
function plainObject(value) {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

/** Whether value is a plain object with no key outside keys. */
function keysOnly(value, keys) {
  return plainObject(value) && Object.keys(value).every(name => keys.includes(name));
}

/** Whether value is an email address as an invitation keeps it (at most 254 characters). */
function validEmail(value) {
  return typeof value === 'string' && value.length <= 254 && EMAIL.test(value);
}

/**
 * Whether the signed-in email signedIn reaches the same mailbox as the invited email: equal ignoring
 * case, or equal once each local part is cut at its first '+', so name+tag@example.com and
 * name+@example.com are name@example.com. The domains must be equal; no provider's own rule (such as
 * ignoring dots) applies. Only an exact match counts when either is not a valid email, a local part is
 * quoted, or a local part is empty before its '+'.
 */
function sameMailbox(signedIn, invited) {
  if (!validEmail(signedIn) || !validEmail(invited)) return false;
  if (signedIn.toLowerCase() === invited.toLowerCase()) return true;
  const [one, other] = [signedIn, invited].map(email => {
    const at = email.lastIndexOf('@');
    return [email.slice(0, at).split('+')[0], email.slice(at + 1)].map(part => part.toLowerCase());
  });
  return !!one[0] && !one[0].startsWith('"') && one[0] === other[0] && one[1] === other[1];
}

/** A refusal the service turns into its answer: error.refusal is the code. */
function refusal(code, extra = {}) {
  return Object.assign(new Error(`Invitation refused (${code})`), { refusal: code, ...extra });
}

/** 503 invitation_store_unavailable; message and fields never carry an email, a name or a key. */
function storeUnavailable(cause, message = UNAVAILABLE) {
  return Object.assign(new Error(message, cause ? { cause } : undefined), {
    status: 503,
    code: 'invitation_store_unavailable',
    retryAfter: 5,
  });
}

const sealName = (codec, organizationId, name) =>
  codec.seal(name, binding('organizations', 'name_ciphertext', organizationId));

/** { organizationId, slug, nameCiphertext } of a company. */
function sealedOrganization(codec, company) {
  return {
    organizationId: company.organizationId,
    slug: company.slug,
    nameCiphertext: sealName(codec, company.organizationId, company.name),
  };
}

/** The sealed columns of a new invitation { id, email, invitedBy: { displayName } }. */
function sealedInvitation(codec, { id, email, invitedBy }) {
  return {
    emailCiphertext: codec.seal(email, binding('invitations', 'email_ciphertext', id)),
    emailIndex: codec.emailIndex(email),
    emailIndexes: codec.emailIndexes(email),
    invitedByNameCiphertext: codec.seal(
      invitedBy.displayName,
      binding('invitations', 'invited_by_name_ciphertext', id),
    ),
  };
}

/** The sealed columns of a claim { id, subject, email, emailVerified, displayName }. */
function sealedClaim(codec, claim) {
  return {
    id: claim.id,
    subject: claim.subject,
    emailCiphertext: claim.email
      ? codec.seal(claim.email, binding('invitation_claims', 'claimant_email_ciphertext', claim.id))
      : null,
    emailVerified: claim.emailVerified === true,
    nameCiphertext: codec.seal(
      claim.displayName,
      binding('invitation_claims', 'claimant_name_ciphertext', claim.id),
    ),
  };
}

/** The invitation the service reads, from an invitation row; null stays null. */
function invitationOf(row, { codec, issuer, at }) {
  if (!row) return null;
  const item = {
    id: row.id,
    organizationId: row.organizationId,
    email: codec.open(row.emailCiphertext, binding('invitations', 'email_ciphertext', row.id)),
    role: row.role,
    invitedBy: {
      issuer,
      subject: row.invitedBySubject,
      displayName: codec.open(
        row.invitedByNameCiphertext,
        binding('invitations', 'invited_by_name_ciphertext', row.id),
      ),
    },
    createdAt: Number(row.createdAt),
    expiresAt: row.expiresAt === null ? null : Number(row.expiresAt),
    status:
      OPEN.has(row.status) && row.expiresAt !== null && Number(row.expiresAt) <= at
        ? 'expired'
        : row.status,
    tokenId: row.tokenId,
  };
  if (row.claim) {
    const claim = row.claim;
    item.claimedBy = {
      issuer,
      subject: claim.subject,
      provider: claim.subject.split('|')[0],
      displayName: codec.open(
        claim.nameCiphertext,
        binding('invitation_claims', 'claimant_name_ciphertext', claim.id),
      ),
      email: claim.emailCiphertext
        ? codec.open(
            claim.emailCiphertext,
            binding('invitation_claims', 'claimant_email_ciphertext', claim.id),
          )
        : '',
      emailVerified: claim.emailVerified === true,
    };
  }
  if (row.acceptedBySubject) item.acceptedBy = { issuer, subject: row.acceptedBySubject };
  return item;
}

module.exports = {
  OPEN,
  REFUSALS,
  plainObject,
  keysOnly,
  validEmail,
  sameMailbox,
  refusal,
  storeUnavailable,
  sealedOrganization,
  sealedInvitation,
  sealedClaim,
  invitationOf,
};
