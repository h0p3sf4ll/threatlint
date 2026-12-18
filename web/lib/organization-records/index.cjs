'use strict';

/**
 * The web gateway's organizations and member invitations (organization-service.cjs,
 * invitation-service.cjs): which store keeps them.
 *
 *   createOrganizationRecords({ env, origin, directory, documents, issuer, saved, notSaved,
 *     organizationOf, fetchImpl, now, records }) -> records
 *
 * 1. options.records, when given (tests);
 * 2. the team library's Supabase project (supabase.cjs) when organizationRecordsConfig(env) is
 *    complete: production keeps every organization and invitation there;
 * 3. the gateway document management/invitations.json (document.cjs) only on a loopback development
 *    origin (http://127.0.0.1, localhost or [::1]);
 * 4. otherwise a store that is not available: invitations and organization creation answer 503
 *    invitation_store_unavailable with what to configure, and nothing falls back to the documents.
 *
 * With Supabase, importLegacy() moves what an earlier gateway kept in management/invitations.json
 * (either version) into the project once, then marks that document exported (read-only).
 */
const path = require('node:path');
const { documentsOption } = require('../data/documents.cjs');
const { LOOPBACK_HOSTS } = require('../http.cjs');
const { organizationRecordsConfig, encryptionKeys } = require('./config.cjs');
const { createRecordCodec } = require('./codec.cjs');
const { createSupabaseOrganizationRecords } = require('./supabase.cjs');
const { createDocumentOrganizationRecords } = require('./document.cjs');
const { storeUnavailable } = require('./shape.cjs');

const NOT_CONFIGURED =
  "Invitations and organization creation need Threatlint's Supabase database (THREATLINT_SUPABASE_URL, THREATLINT_SUPABASE_SECRET_KEY and THREATLINT_SUPABASE_ENCRYPTION_KEY). Ask the administrator to configure it.";

function loopback(origin) {
  try {
    return LOOPBACK_HOSTS.has(new URL(origin).hostname);
  } catch {
    return false;
  }
}

/** A store whose every call answers 503 invitation_store_unavailable. */
function unavailableRecords(reason = NOT_CONFIGURED) {
  const refuse = async () => {
    throw storeUnavailable(null, reason);
  };
  return Object.freeze({
    available: false,
    store: 'unavailable',
    reason,
    saveOrganizations: refuse,
    createInvitation: refuse,
    withdrawInvitation: refuse,
    resendInvitation: refuse,
    restoreToken: refuse,
    listOpen: refuse,
    getOpen: refuse,
    findByToken: refuse,
    revoke: refuse,
    holdClaim: refuse,
    decline: refuse,
    accept: refuse,
    async importLegacy() {
      return 0;
    },
    async rekey() {
      return 0;
    },
    close() {},
  });
}

/** The development store of directory (document.cjs), sealed with the environment's keys if set. */
function documentRecords({
  env,
  directory,
  documents,
  issuer,
  saved,
  notSaved,
  organizationOf,
  now,
}) {
  return createDocumentOrganizationRecords({
    directory,
    documents,
    keys: encryptionKeys(env),
    issuer,
    saved,
    notSaved,
    organizationOf,
    now,
  });
}

function createOrganizationRecords({
  env = process.env,
  origin,
  directory,
  documents,
  issuer,
  saved,
  notSaved,
  organizationOf = () => null,
  fetchImpl = globalThis.fetch,
  now = Date.now,
  records,
} = {}) {
  if (records) return records;
  const config = organizationRecordsConfig(env);
  if (config && !config.disabled) {
    const codec = createRecordCodec({
      key: config.encryptionKey,
      previousKeys: config.previousKeys,
    });
    const supabase = createSupabaseOrganizationRecords({
      url: config.url,
      key: config.key,
      codec,
      issuer,
      fetchImpl,
      now,
    });
    /** Moves an earlier gateway's management/invitations.json into the project, once. */
    async function importLegacy() {
      if (
        documentsOption(documents).read(path.join(directory, 'management', 'invitations.json')) ===
        null
      )
        return 0;
      const legacy = documentRecords({ env, directory, documents, issuer, organizationOf, now });
      const exported = legacy.exportAll();
      if (!exported) return 0;
      const imported = await supabase.importInvitations(exported, now());
      legacy.markExported(now());
      return imported;
    }
    return Object.freeze({ ...supabase, importLegacy });
  }
  if (loopback(origin))
    return Object.freeze({
      ...documentRecords({
        env,
        directory,
        documents,
        issuer,
        saved,
        notSaved,
        organizationOf,
        now,
      }),
      async importLegacy() {
        return 0;
      },
    });
  return unavailableRecords(
    config?.disabled
      ? `Invitations and organization creation need Threatlint's Supabase database: ${config.disabled}. Ask the administrator to configure it.`
      : NOT_CONFIGURED,
  );
}

module.exports = { createOrganizationRecords, unavailableRecords, NOT_CONFIGURED };
