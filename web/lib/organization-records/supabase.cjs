'use strict';

/**
 * The gateway's organizations and invitations in the team library's Supabase project
 * (deploy/supabase/migrations/0002_threatlint_gateway_directory.sql). Every call is one
 * public.threatlint_gateway_* RPC with the project's secret key (service_role), through the shared
 * library's client (shared-library/client.cjs): one transaction each, serialized per organization by
 * the database, so every gateway replica sees the same invitations. Email addresses and names are
 * sealed here (codec.cjs) before they are sent, and opened here after they come back.
 *
 * A refusal the RPC raises with a known code ('invitation_exists: …') becomes refusal(code); an
 * email budget refusal carries retryAfter. Anything else (no answer, a timeout, a 5xx, a missing
 * migration or grant, a refused key) is 503 invitation_store_unavailable: the request can be tried
 * again, and the message carries nothing from the request. client.cjs already redacts the details.
 */
const { createSupabaseClient } = require('../shared-library/client.cjs');
const { isSecretKey } = require('../supabase-users.cjs');
const { binding } = require('./codec.cjs');
const {
  REFUSALS,
  refusal,
  storeUnavailable,
  sealedOrganization,
  sealedInvitation,
  sealedClaim,
  invitationOf,
} = require('./shape.cjs');

const ORGANIZATION_PAGE = 1000;
const IMPORT_PAGE = 200;
const REKEY_PAGE = 500;
/** At most this many rekey pages a start, so a rotation never holds a start-up for long. */
const REKEY_PAGES = 200;

function createSupabaseOrganizationRecords({
  url,
  key,
  codec,
  issuer,
  fetchImpl = globalThis.fetch,
  timeoutMs = 10_000,
  now = Date.now,
}) {
  if (!codec || typeof issuer !== 'string')
    throw new TypeError('Organization records need a codec and the sign-in issuer');
  const client = createSupabaseClient({ url, key, fetchImpl, timeoutMs });
  // A legacy service_role JWT also goes in Authorization; a secret key travels in apikey alone
  // (supabase-users.cjs).
  const auth = isSecretKey(key) ? {} : { token: key };

  async function call(name, p) {
    try {
      return await client.rpc(`threatlint_gateway_${name}`, { p }, auth);
    } catch (error) {
      if (error?.kind === 'refused') {
        const [code, detail] = String(error.code).split(':');
        if (REFUSALS.has(code))
          throw refusal(
            code,
            code === 'invitation_email_budget' && /^[0-9]{1,4}$/.test(detail || '')
              ? { retryAfter: Number(detail) }
              : {},
          );
      }
      throw storeUnavailable(error);
    }
  }
  const read = (row, at) => invitationOf(row, { codec, issuer, at });

  async function saveOrganizations(companies, at = now()) {
    const list = [...companies];
    for (let start = 0; start < list.length; start += ORGANIZATION_PAGE)
      await call('save_organizations', {
        issuer,
        at,
        organizations: list
          .slice(start, start + ORGANIZATION_PAGE)
          .map(company => sealedOrganization(codec, company)),
      });
  }

  async function createInvitation({ organization, invitation, token, limits, at }) {
    const row = await call('create_invitation', {
      issuer,
      at,
      organization: sealedOrganization(codec, organization),
      id: invitation.id,
      ...sealedInvitation(codec, invitation),
      role: invitation.role,
      invitedBySubject: invitation.invitedBy.subject,
      token,
      limits,
    });
    return read(row, at);
  }

  async function withdrawInvitation({ id, tokenId, at }) {
    await call('withdraw_invitation', { id, tokenId, at });
  }

  async function resendInvitation({ organizationId, id, actor, token, limits, at }) {
    return read(
      await call('resend_invitation', {
        issuer,
        organizationId,
        id,
        actorSubject: actor,
        token,
        limits,
        at,
      }),
      at,
    );
  }

  async function restoreToken({ id, tokenId, at }) {
    await call('restore_token', { id, tokenId, at });
  }

  async function listOpen({ organizationId, at }) {
    const rows = await call('list_invitations', { issuer, organizationId, at });
    if (!Array.isArray(rows)) throw storeUnavailable();
    return rows.map(row => read(row, at));
  }

  async function getOpen({ organizationId, id, at }) {
    return read(await call('get_invitation', { issuer, organizationId, id, at }), at);
  }

  async function findByToken({ tokenHash, at }) {
    const found = await call('find_token', { issuer, tokenHash, at });
    if (!found) return null;
    return {
      invitation: read(found.invitation, at),
      tokenStatus: found.tokenStatus,
      expired: found.expired === true,
    };
  }

  async function revoke({ organizationId, id, actor, at }) {
    return read(
      await call('revoke_invitation', { issuer, organizationId, id, actorSubject: actor, at }),
      at,
    );
  }

  async function holdClaim({ id, tokenHash, claim, at }) {
    return read(
      await call('hold_claim', { issuer, id, tokenHash, claim: sealedClaim(codec, claim), at }),
      at,
    );
  }

  async function decline({ organizationId, id, subject, actor, at }) {
    return read(
      await call('decline_claim', {
        issuer,
        organizationId,
        id,
        subject,
        actorSubject: actor,
        at,
      }),
      at,
    );
  }

  async function accept({ id, member, approvedBy, at }) {
    return read(
      await call('accept_invitation', {
        issuer,
        id,
        memberSubject: member,
        ...(approvedBy ? { approvedBySubject: approvedBy } : {}),
        at,
      }),
      at,
    );
  }

  /**
   * Imports what the development store kept (document.cjs exportAll: plaintext bundles), sealed
   * here: its organizations, then its invitations with their links, claims and history, in pages.
   * Invitations already in the project are left as they are. Answers the number imported.
   */
  async function importInvitations({ organizations, invitations }, at = now()) {
    await saveOrganizations(organizations, at);
    let imported = 0;
    for (let start = 0; start < invitations.length; start += IMPORT_PAGE) {
      const page = invitations.slice(start, start + IMPORT_PAGE).map(item => ({
        id: item.id,
        organizationId: item.organizationId,
        ...sealedInvitation(codec, {
          id: item.id,
          email: item.email,
          invitedBy: { displayName: item.invitedByName },
        }),
        role: item.role,
        invitedBySubject: item.invitedBySubject,
        status: item.status,
        acceptedBySubject: item.acceptedBySubject,
        createdAt: item.createdAt,
        statusAt: item.statusAt,
        deletedAt: item.deletedAt,
        tokens: item.tokens,
        claims: item.claims.map(claim => {
          const sealed = sealedClaim(codec, {
            id: claim.id,
            subject: claim.claimantSubject,
            email: claim.claimantEmail,
            emailVerified: claim.claimantEmailVerified,
            displayName: claim.claimantName,
          });
          return {
            id: claim.id,
            claimantSubject: claim.claimantSubject,
            claimantEmailCiphertext: sealed.emailCiphertext,
            claimantEmailVerified: sealed.emailVerified,
            claimantNameCiphertext: sealed.nameCiphertext,
            status: claim.status,
            claimedAt: claim.claimedAt,
            decidedAt: claim.decidedAt,
            decidedBySubject: claim.decidedBySubject,
          };
        }),
        events: item.events,
      }));
      imported +=
        Number((await call('import_invitations', { issuer, at, invitations: page }))?.imported) ||
        0;
    }
    return imported;
  }

  /**
   * Seals again, under the current key, every value a previous key sealed (after a rotation,
   * deploy/supabase/README.md), a page at a time. Answers the number of rows updated.
   */
  async function rekey() {
    let updated = 0;
    for (let page = 0; page < REKEY_PAGES; page++) {
      const rows = await call('rekey_page', { keyId: codec.keyId, limit: REKEY_PAGE });
      const organizations = (rows?.organizations || []).map(row => ({
        id: row.id,
        nameCiphertext: codec.seal(
          codec.open(
            row.nameCiphertext,
            binding('organizations', 'name_ciphertext', row.organizationId),
          ),
          binding('organizations', 'name_ciphertext', row.organizationId),
        ),
      }));
      const invitations = (rows?.invitations || []).map(row => {
        const email = codec.open(
          row.emailCiphertext,
          binding('invitations', 'email_ciphertext', row.id),
        );
        const name = binding('invitations', 'invited_by_name_ciphertext', row.id);
        return {
          id: row.id,
          emailCiphertext: codec.seal(email, binding('invitations', 'email_ciphertext', row.id)),
          emailIndex: codec.emailIndex(email),
          invitedByNameCiphertext: codec.seal(codec.open(row.invitedByNameCiphertext, name), name),
        };
      });
      const claims = (rows?.claims || []).map(row => {
        const email = binding('invitation_claims', 'claimant_email_ciphertext', row.id);
        const name = binding('invitation_claims', 'claimant_name_ciphertext', row.id);
        return {
          id: row.id,
          emailCiphertext: row.emailCiphertext
            ? codec.seal(codec.open(row.emailCiphertext, email), email)
            : null,
          nameCiphertext: codec.seal(codec.open(row.nameCiphertext, name), name),
        };
      });
      if (!organizations.length && !invitations.length && !claims.length) break;
      updated +=
        Number((await call('rekey_save', { organizations, invitations, claims }))?.updated) || 0;
    }
    return updated;
  }

  return Object.freeze({
    available: true,
    store: 'supabase',
    saveOrganizations,
    createInvitation,
    withdrawInvitation,
    resendInvitation,
    restoreToken,
    listOpen,
    getOpen,
    findByToken,
    revoke,
    holdClaim,
    decline,
    accept,
    importInvitations,
    rekey,
    close: () => client.close(),
  });
}

module.exports = { createSupabaseOrganizationRecords };
