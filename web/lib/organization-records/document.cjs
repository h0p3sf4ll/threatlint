'use strict';

/**
 * The organization records of a loopback development gateway, and of the unit tests: the same
 * normalized collections as the Supabase tables (0002_threatlint_gateway_directory.sql) and the same
 * rules as its RPCs, kept in the gateway document management/invitations.json through `documents`:
 *
 *   { version: 2, organizations: [], invitations: [], tokens: [], claims: [], events: [],
 *     exported?: { to: 'supabase', at } }
 *
 * Every row has the camelCase name of its column. Email addresses and names are sealed (codec.cjs),
 * only the SHA-256 hash of a link's token is kept, and nothing is ever removed: an invitation ends
 * with a status (withdrawn with deletedAt), a link with a status. Past 50,000 invitations or 400,000
 * events, a new invitation is refused (503 invitation_capacity) rather than anything pruned.
 *
 * The key is THREATLINT_SUPABASE_ENCRYPTION_KEY when set, else management/invitations.key, made once
 * (32 random bytes, mode 0600) as integration-management.cjs makes its key; a key file is never a
 * document (data/documents.cjs). A version 1 store (the earlier plaintext items with embedded history)
 * is converted on the first start: nothing is dropped, an expired item gets the status expired and
 * its history becomes events. Each write of a new or resent invitation is confirmed by saved(notSaved)
 * before the service sends its email.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { documentsOption } = require('../data/documents.cjs');
const { recordedSubject } = require('../auth0-config.cjs');
const { ROLES } = require('../rbac.cjs');
const { createRecordCodec, binding, SEALED } = require('./codec.cjs');
const {
  OPEN,
  plainObject: plain,
  keysOnly,
  validEmail,
  refusal,
  sealedOrganization,
  sealedInvitation,
  sealedClaim,
  invitationOf,
} = require('./shape.cjs');

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_INVITATIONS = 50_000;
const MAX_EVENTS = 400_000;
const MAX_BYTES = 128 * 1024 * 1024;
const UNREADABLE = 'The invitation store could not be read; original data was preserved';
const KEY_UNAVAILABLE = 'The invitation encryption key is unavailable; existing data was preserved';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const ORGANIZATION = /^org_[A-Za-z0-9]{1,128}$/;
const SLUG = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const INVITATION_STATUSES = new Set([
  'pending',
  'awaiting_approval',
  'accepted',
  'revoked',
  'declined',
  'expired',
  'withdrawn',
]);
const TOKEN_STATUSES = new Set(['active', 'superseded', 'withdrawn', 'used']);
const CLAIM_STATUSES = new Set(['held', 'superseded', 'approved', 'declined']);
const EVENTS = new Set([
  'created',
  'resent',
  'claimed',
  'approved',
  'declined',
  'accepted',
  'revoked',
  'expired',
  'withdrawn',
]);

const time = value => Number.isSafeInteger(value) && value >= 0 && value <= 253402300799999;
const subject = value =>
  typeof value === 'string' &&
  value.length >= 3 &&
  value.length <= 256 &&
  value.indexOf('|') > 0 &&
  !/[\x00-\x1f\x7f]/.test(value);
const sealed = value => typeof value === 'string' && value.length <= 2048 && SEALED.test(value);
const nullable = check => value => value === null || check(value);
const oneOf = set => value => set.has(value);
const matches = pattern => value => typeof value === 'string' && pattern.test(value);

/** Each collection's columns and their checks, as the table checks them. */
const COLUMNS = {
  organizations: {
    id: matches(UUID),
    issuer: matches(/^https:\/\/[A-Za-z0-9.-]{1,253}\/$/),
    auth0OrganizationId: matches(ORGANIZATION),
    slug: matches(SLUG),
    nameCiphertext: sealed,
    createdAt: time,
    updatedAt: time,
    deletedAt: nullable(time),
  },
  invitations: {
    id: matches(UUID),
    organizationId: matches(UUID),
    emailCiphertext: sealed,
    emailIndex: matches(HEX64),
    role: value => ROLES.includes(value),
    invitedBySubject: subject,
    invitedByNameCiphertext: sealed,
    status: oneOf(INVITATION_STATUSES),
    acceptedBySubject: nullable(subject),
    createdAt: time,
    statusAt: time,
    deletedAt: nullable(time),
  },
  tokens: {
    id: matches(UUID),
    invitationId: matches(UUID),
    tokenHash: matches(HEX64),
    status: oneOf(TOKEN_STATUSES),
    replaces: nullable(matches(UUID)),
    createdAt: time,
    expiresAt: time,
    statusAt: time,
    deletedAt: nullable(time),
  },
  claims: {
    id: matches(UUID),
    invitationId: matches(UUID),
    claimantSubject: subject,
    claimantEmailCiphertext: nullable(sealed),
    claimantEmailVerified: value => typeof value === 'boolean',
    claimantNameCiphertext: sealed,
    status: oneOf(CLAIM_STATUSES),
    claimedAt: time,
    decidedAt: nullable(time),
    decidedBySubject: nullable(subject),
  },
  events: {
    id: value => Number.isSafeInteger(value) && value > 0,
    invitationId: matches(UUID),
    event: oneOf(EVENTS),
    actorSubject: nullable(subject),
    tokenId: nullable(matches(UUID)),
    claimId: nullable(matches(UUID)),
    at: time,
  },
};
const COLLECTIONS = Object.keys(COLUMNS);

/** Throws unless every row of every collection has exactly its columns, each valid, and the keys hold. */
function validate(data) {
  for (const name of COLLECTIONS) {
    const columns = COLUMNS[name],
      keys = Object.keys(columns);
    if (!Array.isArray(data[name])) throw new Error(name);
    for (const row of data[name])
      if (
        !plain(row) ||
        Object.keys(row).length !== keys.length ||
        !keys.every(key => Object.hasOwn(row, key) && columns[key](row[key]))
      )
        throw new Error(name);
  }
  const ids = name => new Set(data[name].map(row => row.id));
  const unique = (rows, key) => new Set(rows.map(key)).size === rows.length;
  const organizations = ids('organizations'),
    invitations = ids('invitations'),
    tokens = ids('tokens'),
    claims = ids('claims');
  const open = data.invitations.filter(row => OPEN.has(row.status));
  if (
    !COLLECTIONS.every(name => unique(data[name], row => row.id)) ||
    !unique(data.organizations, row => `${row.issuer} ${row.auth0OrganizationId}`) ||
    !unique(data.tokens, row => row.tokenHash) ||
    !unique(
      data.tokens.filter(row => row.status === 'active'),
      row => row.invitationId,
    ) ||
    !unique(
      data.claims.filter(row => row.status === 'held'),
      row => row.invitationId,
    ) ||
    !unique(open, row => `${row.organizationId} ${row.emailIndex}`) ||
    !data.invitations.every(
      row =>
        organizations.has(row.organizationId) &&
        (row.status === 'accepted') === (row.acceptedBySubject !== null) &&
        (row.status === 'withdrawn') === (row.deletedAt !== null),
    ) ||
    !data.tokens.every(
      row =>
        invitations.has(row.invitationId) &&
        row.expiresAt > row.createdAt &&
        (row.replaces === null || tokens.has(row.replaces)) &&
        (row.status === 'withdrawn') === (row.deletedAt !== null),
    ) ||
    !data.claims.every(
      row =>
        invitations.has(row.invitationId) &&
        ['approved', 'declined'].includes(row.status) === (row.decidedBySubject !== null) &&
        (row.decidedBySubject === null) === (row.decidedAt === null),
    ) ||
    !data.events.every(
      row =>
        invitations.has(row.invitationId) &&
        (row.tokenId === null || tokens.has(row.tokenId)) &&
        (row.claimId === null || claims.has(row.claimId)),
    )
  )
    throw new Error('keys');
}

// ── Version 1 ────────────────────────────────────────────────────────────────

const V1_KEYS = [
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
];
const V1_STATUSES = new Set(['pending', 'awaiting_approval', 'accepted', 'revoked', 'declined']);
const V1_EVENTS = new Set([
  'created',
  'resent',
  'claimed',
  'approved',
  'declined',
  'accepted',
  'revoked',
]);

function safeText(value, max) {
  return typeof value === 'string' && value.length <= max && !/[\x00-\x1f\x7f]/.test(value);
}
function emailValue(value) {
  return validEmail(value) ? value : '';
}

/** Whether item is a valid version 1 invitation of issuer (the earlier invitation-service.cjs check). */
function validItem(item, issuer) {
  const identity = value =>
    keysOnly(value, ['issuer', 'subject']) &&
    value.issuer === issuer &&
    recordedSubject(value.subject);
  const inviter = item?.invitedBy,
    claim = item?.claimedBy;
  return (
    keysOnly(item, V1_KEYS) &&
    matches(UUID)(item.id) &&
    ORGANIZATION.test(item.organizationId || '') &&
    HEX64.test(item.tokenHash || '') &&
    emailValue(item.email) === item.email &&
    item.email === item.email.toLowerCase() &&
    ROLES.includes(item.role) &&
    keysOnly(inviter, ['issuer', 'subject', 'displayName']) &&
    inviter.issuer === issuer &&
    recordedSubject(inviter.subject) &&
    safeText(inviter.displayName, 80) &&
    time(item.createdAt) &&
    time(item.expiresAt) &&
    item.expiresAt > item.createdAt &&
    V1_STATUSES.has(item.status) &&
    (item.status === 'awaiting_approval' ? claim !== undefined : true) &&
    (claim === undefined ||
      (keysOnly(claim, [
        'issuer',
        'subject',
        'provider',
        'displayName',
        'email',
        'emailVerified',
      ]) &&
        claim.issuer === issuer &&
        recordedSubject(claim.subject) &&
        safeText(claim.provider, 64) &&
        safeText(claim.displayName, 80) &&
        typeof claim.email === 'string' &&
        (claim.email === '' || emailValue(claim.email) === claim.email) &&
        typeof claim.emailVerified === 'boolean')) &&
    (item.status === 'accepted' ? identity(item.acceptedBy) : item.acceptedBy === undefined) &&
    Array.isArray(item.history) &&
    item.history.length >= 1 &&
    item.history.length <= 20 &&
    item.history.every(
      entry =>
        keysOnly(entry, ['event', 'at', 'by']) &&
        V1_EVENTS.has(entry.event) &&
        time(entry.at) &&
        (entry.by === undefined || identity(entry.by)),
    )
  );
}

/**
 * The version 2 collections of version 1 items, sealed with codec. Nothing is dropped: an open item
 * whose link expired gets the status expired (with an expired event), its one link a token row, a
 * claim a claim row, and its history events. organizationOf(id) names an organization the gateway
 * knows; any other gets a placeholder slug and its ID as name until the next backfill.
 */
function fromVersion1(items, { codec, issuer, at, organizationOf }) {
  const data = {
    version: 2,
    organizations: [],
    invitations: [],
    tokens: [],
    claims: [],
    events: [],
  };
  const organizations = new Map();
  for (const item of items) {
    if (!organizations.has(item.organizationId)) {
      const known = organizationOf(item.organizationId);
      const company = known || {
        organizationId: item.organizationId,
        slug: `organization-${crypto.createHash('sha256').update(item.organizationId).digest('hex').slice(0, 16)}`,
        name: item.organizationId,
      };
      const row = {
        id: crypto.randomUUID(),
        issuer,
        auth0OrganizationId: item.organizationId,
        slug: company.slug,
        nameCiphertext: sealedOrganization(codec, company).nameCiphertext,
        createdAt: item.createdAt,
        updatedAt: at,
        deletedAt: null,
      };
      organizations.set(item.organizationId, row);
      data.organizations.push(row);
    }
    const expired = OPEN.has(item.status) && item.expiresAt <= at;
    const last = (event, fallback = null) =>
      item.history.findLast(entry => entry.event === event) || fallback;
    const sent = item.history.findLast(entry => ['created', 'resent'].includes(entry.event));
    const token = {
      id: crypto.randomUUID(),
      invitationId: item.id,
      tokenHash: item.tokenHash,
      status: OPEN.has(item.status) ? 'active' : item.status === 'accepted' ? 'used' : 'superseded',
      replaces: null,
      createdAt: Math.min(sent?.at ?? item.createdAt, item.expiresAt - 1),
      expiresAt: item.expiresAt,
      statusAt: at,
      deletedAt: null,
    };
    const status = expired ? 'expired' : item.status;
    const sealedValues = sealedInvitation(codec, item);
    data.invitations.push({
      id: item.id,
      organizationId: organizations.get(item.organizationId).id,
      emailCiphertext: sealedValues.emailCiphertext,
      emailIndex: sealedValues.emailIndex,
      role: item.role,
      invitedBySubject: item.invitedBy.subject,
      invitedByNameCiphertext: sealedValues.invitedByNameCiphertext,
      status,
      acceptedBySubject: item.status === 'accepted' ? item.acceptedBy.subject : null,
      createdAt: item.createdAt,
      statusAt: expired ? at : (item.history.at(-1)?.at ?? item.createdAt),
      deletedAt: null,
    });
    data.tokens.push(token);
    let claimId = null;
    if (item.claimedBy) {
      const decision =
        item.status === 'declined'
          ? last('declined')
          : item.status === 'accepted' && item.acceptedBy.subject === item.claimedBy.subject
            ? last('approved')
            : null;
      const claimStatus =
        item.status === 'awaiting_approval'
          ? 'held'
          : decision?.by
            ? item.status === 'declined'
              ? 'declined'
              : 'approved'
            : 'superseded';
      const claim = sealedClaim(codec, {
        id: crypto.randomUUID(),
        subject: item.claimedBy.subject,
        email: item.claimedBy.email,
        emailVerified: item.claimedBy.emailVerified,
        displayName: item.claimedBy.displayName,
      });
      claimId = claim.id;
      const claimedAt = last('claimed')?.at ?? item.createdAt;
      const decided = ['approved', 'declined'].includes(claimStatus);
      data.claims.push({
        id: claim.id,
        invitationId: item.id,
        claimantSubject: claim.subject,
        claimantEmailCiphertext: claim.emailCiphertext,
        claimantEmailVerified: claim.emailVerified,
        claimantNameCiphertext: claim.nameCiphertext,
        status: claimStatus,
        claimedAt,
        decidedAt: decided ? Math.max(decision.at, claimedAt) : null,
        decidedBySubject: decided ? decision.by.subject : null,
      });
    }
    for (const entry of item.history)
      data.events.push({
        id: data.events.length + 1,
        invitationId: item.id,
        event: entry.event,
        actorSubject: entry.by?.subject ?? null,
        tokenId: entry === sent ? token.id : null,
        claimId: entry.event === 'claimed' && entry === last('claimed') ? claimId : null,
        at: entry.at,
      });
    if (expired)
      data.events.push({
        id: data.events.length + 1,
        invitationId: item.id,
        event: 'expired',
        actorSubject: null,
        tokenId: null,
        claimId: null,
        at,
      });
  }
  return data;
}

// ── The key ──────────────────────────────────────────────────────────────────

/**
 * The 32-byte key file management/invitations.key, made when missing and nothing is stored yet;
 * null when it is missing and stored data exists (that data is never re-keyed by accident).
 */
function documentKey(directory, { create }) {
  const file = path.join(directory, 'management', 'invitations.key');
  if (!fs.existsSync(file)) {
    if (!create) return null;
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    try {
      fs.writeFileSync(file, crypto.randomBytes(32), { mode: 0o600, flag: 'wx' });
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
  }
  const key = fs.readFileSync(file);
  if (key.length !== 32) throw new Error('The invitation encryption key is invalid');
  return key;
}

/** The text of management/invitations.json, or null; throws UNREADABLE when it cannot be read. */
function readStore(documents, file) {
  try {
    return documents.read(file, { maxBytes: MAX_BYTES });
  } catch {
    throw new Error(UNREADABLE);
  }
}

/**
 * The stored collections (version 2, converted from version 1 when needed) of text, every sealed
 * value opened once to prove the key, or throws UNREADABLE. { data, converted }.
 */
function parseStore(text, { codec, issuer, at, organizationOf }) {
  let data,
    converted = false;
  try {
    const parsed = JSON.parse(text);
    if (!plain(parsed)) throw new Error();
    if (parsed.version === 1) {
      if (
        Object.keys(parsed).some(key => !['version', 'items'].includes(key)) ||
        !Array.isArray(parsed.items) ||
        parsed.items.length > MAX_INVITATIONS
      )
        throw new Error();
      const ids = new Set(),
        hashes = new Set();
      for (const item of parsed.items) {
        if (!validItem(item, issuer) || ids.has(item.id) || hashes.has(item.tokenHash))
          throw new Error();
        ids.add(item.id);
        hashes.add(item.tokenHash);
      }
      data = fromVersion1(parsed.items, { codec, issuer, at, organizationOf });
      converted = true;
    } else if (parsed.version === 2) {
      if (
        Object.keys(parsed).some(key => !['version', 'exported', ...COLLECTIONS].includes(key)) ||
        (parsed.exported !== undefined &&
          !(
            keysOnly(parsed.exported, ['to', 'at']) &&
            parsed.exported.to === 'supabase' &&
            time(parsed.exported.at)
          ))
      )
        throw new Error();
      data = parsed;
    } else throw new Error();
    validate(data);
    for (const row of data.organizations)
      codec.open(
        row.nameCiphertext,
        binding('organizations', 'name_ciphertext', row.auth0OrganizationId),
      );
    for (const row of data.invitations) invitationOf(rowJson(data, row.id), { codec, issuer, at });
    for (const row of data.claims) {
      codec.open(
        row.claimantNameCiphertext,
        binding('invitation_claims', 'claimant_name_ciphertext', row.id),
      );
      if (row.claimantEmailCiphertext)
        codec.open(
          row.claimantEmailCiphertext,
          binding('invitation_claims', 'claimant_email_ciphertext', row.id),
        );
    }
  } catch {
    throw new Error(UNREADABLE);
  }
  return { data, converted };
}

/** The invitation row JSON of id, as threatlint_private.gateway_invitation_json answers it. */
function rowJson(data, id) {
  const row = data.invitations.find(value => value.id === id);
  if (!row) return null;
  const organization = data.organizations.find(value => value.id === row.organizationId);
  const token = data.tokens
    .filter(value => value.invitationId === id && value.status !== 'withdrawn')
    .sort(
      (left, right) =>
        (right.status === 'active') - (left.status === 'active') ||
        right.createdAt - left.createdAt ||
        (left.id < right.id ? -1 : 1),
    )[0];
  const claim = data.claims.find(value => value.invitationId === id && value.status === 'held');
  return {
    id: row.id,
    organizationId: organization.auth0OrganizationId,
    emailCiphertext: row.emailCiphertext,
    role: row.role,
    invitedBySubject: row.invitedBySubject,
    invitedByNameCiphertext: row.invitedByNameCiphertext,
    status: row.status,
    acceptedBySubject: row.acceptedBySubject,
    createdAt: row.createdAt,
    statusAt: row.statusAt,
    tokenId: token?.id ?? null,
    tokenStatus: token?.status ?? null,
    expiresAt: token?.expiresAt ?? null,
    claim: claim
      ? {
          id: claim.id,
          subject: claim.claimantSubject,
          emailCiphertext: claim.claimantEmailCiphertext,
          emailVerified: claim.claimantEmailVerified,
          nameCiphertext: claim.claimantNameCiphertext,
          claimedAt: claim.claimedAt,
        }
      : null,
  };
}

// ── The store ────────────────────────────────────────────────────────────────

/**
 * The codec of a store whose text is text (null when there is none yet): keys.key
 * (THREATLINT_SUPABASE_ENCRYPTION_KEY) when set, with keys.previousKeys and the key file as earlier
 * keys, else the key file, made only while nothing sealed is stored.
 */
function documentCodec(directory, text, keys = { key: null, previousKeys: [] }) {
  let version = null;
  try {
    version = JSON.parse(text)?.version ?? null;
  } catch {}
  const fileKey = documentKey(directory, {
    create: !keys.key && (text === null || version === 1),
  });
  const key = keys.key || fileKey;
  if (!key) throw new Error(KEY_UNAVAILABLE);
  return createRecordCodec({
    key,
    previousKeys: [...keys.previousKeys, ...(keys.key && fileKey ? [fileKey] : [])],
  });
}

/** A codec made by make() when first used. */
function lazyCodec(make) {
  let real = null;
  const codec = () => (real ||= make());
  return Object.freeze({
    get keyId() {
      return codec().keyId;
    },
    seal: (...args) => codec().seal(...args),
    open: (...args) => codec().open(...args),
    emailIndex: email => codec().emailIndex(email),
    emailIndexes: email => codec().emailIndexes(email),
    sealedWith: value => codec().sealedWith(value),
  });
}

/**
 * codec seals the values (tests); without it, keys ({ key, previousKeys } of
 * THREATLINT_SUPABASE_ENCRYPTION_KEY) and the key file decide (documentCodec).
 */
function createDocumentOrganizationRecords({
  directory,
  documents: documentsAdapter,
  codec: givenCodec,
  keys,
  issuer,
  saved = async () => {},
  notSaved = '',
  organizationOf = () => null,
  now = Date.now,
}) {
  if (!path.isAbsolute(directory || ''))
    throw new Error('Invitation storage requires an absolute gateway directory');
  if (typeof issuer !== 'string')
    throw new TypeError('Organization records need the sign-in issuer');
  const documents = documentsOption(documentsAdapter);
  const file = path.join(directory, 'management', 'invitations.json');
  let state = {
    version: 2,
    organizations: [],
    invitations: [],
    tokens: [],
    claims: [],
    events: [],
  };
  const text = readStore(documents, file);
  // An empty store makes its key file only when it first seals something.
  const codec =
    givenCodec ||
    (text === null
      ? lazyCodec(() => documentCodec(directory, null, keys))
      : documentCodec(directory, text, keys));
  // A missing store holds no invitations yet.
  if (text !== null) {
    const parsed = parseStore(text, { codec, issuer, at: now(), organizationOf });
    state = parsed.data;
    // Values a previous key sealed are sealed again with the current one.
    const rekeyed = rekeyState(state);
    if (parsed.converted || rekeyed) persist(state);
  }

  function persist(next) {
    documents.write(file, `${JSON.stringify(next, null, 2)}\n`);
  }
  /** Runs change on a copy of the state, saves the copy, and only then makes it the state. */
  function transact(change) {
    if (state.exported)
      throw Object.assign(new Error('The invitation store moved to Supabase'), {
        status: 503,
        code: 'invitation_store_unavailable',
        retryAfter: 5,
      });
    const draft = structuredClone(state);
    const result = change(draft);
    persist(draft);
    state = draft;
    return result;
  }
  function rekeyState(data) {
    let changed = false;
    const again = (value, where) => {
      if (value === null || codec.sealedWith(value)) return value;
      changed = true;
      return codec.seal(codec.open(value, where), where);
    };
    for (const row of data.organizations) {
      row.nameCiphertext = again(
        row.nameCiphertext,
        binding('organizations', 'name_ciphertext', row.auth0OrganizationId),
      );
    }
    for (const row of data.invitations) {
      const where = binding('invitations', 'email_ciphertext', row.id);
      if (!codec.sealedWith(row.emailCiphertext))
        row.emailIndex = codec.emailIndex(codec.open(row.emailCiphertext, where));
      row.emailCiphertext = again(row.emailCiphertext, where);
      row.invitedByNameCiphertext = again(
        row.invitedByNameCiphertext,
        binding('invitations', 'invited_by_name_ciphertext', row.id),
      );
    }
    for (const row of data.claims) {
      row.claimantEmailCiphertext = again(
        row.claimantEmailCiphertext,
        binding('invitation_claims', 'claimant_email_ciphertext', row.id),
      );
      row.claimantNameCiphertext = again(
        row.claimantNameCiphertext,
        binding('invitation_claims', 'claimant_name_ciphertext', row.id),
      );
    }
    return changed;
  }

  const read = (data, id, at) => invitationOf(rowJson(data, id), { codec, issuer, at });
  const organizationRow = (data, organizationId) =>
    data.organizations.find(
      row =>
        row.issuer === issuer &&
        row.auth0OrganizationId === organizationId &&
        row.deletedAt === null,
    ) || null;
  const activeToken = (data, id) =>
    data.tokens.find(row => row.invitationId === id && row.status === 'active') || null;
  const event = (
    data,
    invitationId,
    name,
    at,
    { actor = null, tokenId = null, claimId = null } = {},
  ) =>
    data.events.push({
      id: (data.events.at(-1)?.id ?? 0) + 1,
      invitationId,
      event: name,
      actorSubject: actor,
      tokenId,
      claimId,
      at,
    });

  function upsertOrganization(data, company, at) {
    const sealedValue = sealedOrganization(codec, company);
    const existing = data.organizations.find(
      row => row.issuer === issuer && row.auth0OrganizationId === company.organizationId,
    );
    if (existing) {
      existing.slug = sealedValue.slug;
      existing.nameCiphertext = sealedValue.nameCiphertext;
      existing.updatedAt = Math.max(existing.updatedAt, at);
      return existing;
    }
    const row = {
      id: crypto.randomUUID(),
      issuer,
      auth0OrganizationId: company.organizationId,
      slug: sealedValue.slug,
      nameCiphertext: sealedValue.nameCiphertext,
      createdAt: at,
      updatedAt: at,
      deletedAt: null,
    };
    data.organizations.push(row);
    return row;
  }
  /** Records as expired every open invitation of the organization whose active link expired. */
  function expire(data, organizationRowId, at) {
    for (const row of data.invitations)
      if (
        row.organizationId === organizationRowId &&
        OPEN.has(row.status) &&
        (activeToken(data, row.id)?.expiresAt ?? Infinity) <= at
      ) {
        row.status = 'expired';
        row.statusAt = at;
        event(data, row.id, 'expired', at);
      }
  }
  /** The open invitation id of the organization whose link has not expired, or null. */
  function openRow(data, organizationRowId, id, at) {
    const row = data.invitations.find(
      value =>
        value.id === id && value.organizationId === organizationRowId && OPEN.has(value.status),
    );
    return row && (activeToken(data, id)?.expiresAt ?? 0) > at ? row : null;
  }
  function emailBudget(data, organizationRowId, at, max) {
    const invitations = new Set(
      data.invitations.filter(row => row.organizationId === organizationRowId).map(row => row.id),
    );
    const sent = data.tokens
      .filter(
        row =>
          invitations.has(row.invitationId) &&
          row.status !== 'withdrawn' &&
          row.createdAt > at - DAY_MS,
      )
      .map(row => row.createdAt)
      .sort((left, right) => left - right);
    if (sent.length >= max)
      throw refusal('invitation_email_budget', {
        retryAfter: Math.min(
          3600,
          Math.max(1, Math.ceil((sent[sent.length - max] + DAY_MS - at) / 1000)),
        ),
      });
  }
  function requireOrganization(data, organizationId) {
    const row = organizationRow(data, organizationId);
    if (!row) throw refusal('invitation_not_found');
    return row;
  }

  async function saveOrganizations(companies, at = now()) {
    transact(data => {
      for (const company of companies) upsertOrganization(data, company, at);
    });
  }

  async function createInvitation({ organization, invitation, token, limits, at }) {
    if (state.invitations.length >= MAX_INVITATIONS || state.events.length >= MAX_EVENTS)
      throw Object.assign(
        new Error('Threatlint cannot hold more invitations right now. Try again later.'),
        { status: 503, code: 'invitation_capacity' },
      );
    const result = transact(data => {
      const org = upsertOrganization(data, organization, at);
      expire(data, org.id, at);
      const indexes = new Set(codec.emailIndexes(invitation.email));
      const open = data.invitations.filter(
        row => row.organizationId === org.id && OPEN.has(row.status),
      );
      if (open.some(row => indexes.has(row.emailIndex))) throw refusal('invitation_exists');
      if (open.length >= limits.maxOpen) throw refusal('invitation_limit');
      emailBudget(data, org.id, at, limits.maxEmailsPerDay);
      const sealedValues = sealedInvitation(codec, invitation);
      data.invitations.push({
        id: invitation.id,
        organizationId: org.id,
        emailCiphertext: sealedValues.emailCiphertext,
        emailIndex: sealedValues.emailIndex,
        role: invitation.role,
        invitedBySubject: invitation.invitedBy.subject,
        invitedByNameCiphertext: sealedValues.invitedByNameCiphertext,
        status: 'pending',
        acceptedBySubject: null,
        createdAt: at,
        statusAt: at,
        deletedAt: null,
      });
      data.tokens.push({
        id: token.id,
        invitationId: invitation.id,
        tokenHash: token.hash,
        status: 'active',
        replaces: null,
        createdAt: token.createdAt,
        expiresAt: token.expiresAt,
        statusAt: at,
        deletedAt: null,
      });
      event(data, invitation.id, 'created', at, {
        actor: invitation.invitedBy.subject,
        tokenId: token.id,
      });
      return read(data, invitation.id, at);
    });
    await saved(notSaved);
    return result;
  }

  async function withdrawInvitation({ id, tokenId, at }) {
    const row = state.invitations.find(value => value.id === id && value.status === 'pending');
    if (!row || activeToken(state, id)?.id !== tokenId) return;
    transact(data => {
      const invitation = data.invitations.find(value => value.id === id);
      const token = data.tokens.find(value => value.id === tokenId);
      Object.assign(token, { status: 'withdrawn', statusAt: at, deletedAt: at });
      Object.assign(invitation, { status: 'withdrawn', statusAt: at, deletedAt: at });
      event(data, id, 'withdrawn', at, { tokenId });
    });
  }

  async function resendInvitation({ organizationId, id, actor, token, limits, at }) {
    const result = transact(data => {
      const org = requireOrganization(data, organizationId);
      expire(data, org.id, at);
      const row = openRow(data, org.id, id, at);
      if (!row) throw refusal('invitation_not_found');
      if (row.status !== 'pending') throw refusal('invitation_not_pending');
      emailBudget(data, org.id, at, limits.maxEmailsPerDay);
      const previous = activeToken(data, id);
      Object.assign(previous, { status: 'superseded', statusAt: at });
      data.tokens.push({
        id: token.id,
        invitationId: id,
        tokenHash: token.hash,
        status: 'active',
        replaces: previous.id,
        createdAt: token.createdAt,
        expiresAt: token.expiresAt,
        statusAt: at,
        deletedAt: null,
      });
      event(data, id, 'resent', at, { actor, tokenId: token.id });
      return read(data, id, at);
    });
    await saved(notSaved);
    return result;
  }

  async function restoreToken({ id, tokenId, at }) {
    const row = state.invitations.find(value => value.id === id && value.status === 'pending');
    const token = activeToken(state, id);
    if (!row || token?.id !== tokenId || !token.replaces) return;
    transact(data => {
      const current = data.tokens.find(value => value.id === tokenId);
      Object.assign(current, { status: 'withdrawn', statusAt: at, deletedAt: at });
      const previous = data.tokens.find(value => value.id === current.replaces);
      if (previous.status === 'superseded')
        Object.assign(previous, { status: 'active', statusAt: at });
      event(data, id, 'withdrawn', at, { tokenId });
    });
  }

  async function listOpen({ organizationId, at }) {
    const org = organizationRow(state, organizationId);
    if (!org) return [];
    return state.invitations
      .filter(row => openRow(state, org.id, row.id, at))
      .sort((left, right) => right.createdAt - left.createdAt || (left.id < right.id ? -1 : 1))
      .map(row => read(state, row.id, at));
  }

  async function getOpen({ organizationId, id, at }) {
    const org = organizationRow(state, organizationId);
    return org && openRow(state, org.id, id, at) ? read(state, id, at) : null;
  }

  async function findByToken({ tokenHash, at }) {
    const token = state.tokens.find(row => row.tokenHash === tokenHash);
    const invitation = token && state.invitations.find(row => row.id === token.invitationId);
    const org = invitation && state.organizations.find(row => row.id === invitation.organizationId);
    if (!org || org.issuer !== issuer || org.deletedAt !== null) return null;
    return {
      invitation: read(state, invitation.id, at),
      tokenStatus: token.status,
      expired: token.expiresAt <= at,
    };
  }

  async function revoke({ organizationId, id, actor, at }) {
    return transact(data => {
      const org = requireOrganization(data, organizationId);
      expire(data, org.id, at);
      const row = openRow(data, org.id, id, at);
      if (!row) throw refusal('invitation_not_found');
      Object.assign(activeToken(data, id), { status: 'superseded', statusAt: at });
      for (const claim of data.claims)
        if (claim.invitationId === id && claim.status === 'held') claim.status = 'superseded';
      Object.assign(row, { status: 'revoked', statusAt: at });
      event(data, id, 'revoked', at, { actor });
      return read(data, id, at);
    });
  }

  async function holdClaim({ id, tokenHash, claim, at }) {
    return transact(data => {
      const row = data.invitations.find(value => value.id === id && OPEN.has(value.status));
      const org = row && data.organizations.find(value => value.id === row.organizationId);
      const token = activeToken(data, id);
      if (!org || org.issuer !== issuer || token?.tokenHash !== tokenHash || token.expiresAt <= at)
        throw refusal('invitation_invalid');
      for (const value of data.claims)
        if (value.invitationId === id && value.status === 'held') value.status = 'superseded';
      const sealedValues = sealedClaim(codec, claim);
      data.claims.push({
        id: claim.id,
        invitationId: id,
        claimantSubject: claim.subject,
        claimantEmailCiphertext: sealedValues.emailCiphertext,
        claimantEmailVerified: sealedValues.emailVerified,
        claimantNameCiphertext: sealedValues.nameCiphertext,
        status: 'held',
        claimedAt: at,
        decidedAt: null,
        decidedBySubject: null,
      });
      Object.assign(row, { status: 'awaiting_approval', statusAt: at });
      event(data, id, 'claimed', at, { actor: claim.subject, claimId: claim.id });
      return read(data, id, at);
    });
  }

  async function decline({ organizationId, id, subject: claimant, actor, at }) {
    return transact(data => {
      const org = requireOrganization(data, organizationId);
      expire(data, org.id, at);
      const row = openRow(data, org.id, id, at);
      if (!row) throw refusal('invitation_not_found');
      const claim = data.claims.find(value => value.invitationId === id && value.status === 'held');
      if (row.status !== 'awaiting_approval' || !claim) throw refusal('claim_not_held');
      if (claim.claimantSubject !== claimant) throw refusal('claim_changed');
      Object.assign(claim, { status: 'declined', decidedAt: at, decidedBySubject: actor });
      Object.assign(activeToken(data, id), { status: 'superseded', statusAt: at });
      Object.assign(row, { status: 'declined', statusAt: at });
      event(data, id, 'declined', at, { actor, claimId: claim.id });
      return read(data, id, at);
    });
  }

  async function accept({ id, member, approvedBy, at }) {
    const current = state.invitations.find(value => value.id === id);
    if (current?.status === 'accepted' && current.acceptedBySubject === member)
      return read(state, id, at);
    return transact(data => {
      const row = data.invitations.find(value => value.id === id);
      const org = row && data.organizations.find(value => value.id === row.organizationId);
      if (
        !org ||
        org.issuer !== issuer ||
        !['pending', 'awaiting_approval', 'expired'].includes(row.status)
      )
        throw refusal('invitation_invalid');
      const claim = data.claims.find(value => value.invitationId === id && value.status === 'held');
      if (approvedBy) {
        if (!claim) throw refusal('claim_not_held');
        if (claim.claimantSubject !== member) throw refusal('claim_changed');
        Object.assign(claim, { status: 'approved', decidedAt: at, decidedBySubject: approvedBy });
        event(data, id, 'approved', at, { actor: approvedBy, claimId: claim.id });
      } else if (claim) claim.status = 'superseded';
      const token = activeToken(data, id);
      if (token) Object.assign(token, { status: 'used', statusAt: at });
      Object.assign(row, { status: 'accepted', acceptedBySubject: member, statusAt: at });
      event(data, id, 'accepted', at, { actor: member, tokenId: token?.id ?? null });
      return read(data, id, at);
    });
  }

  /**
   * Everything kept, opened, for an import into Supabase (supabase.cjs importInvitations):
   * { organizations: [{ organizationId, slug, name }], invitations: [bundles] }; null once exported.
   */
  function exportAll() {
    if (state.exported) return null;
    const byId = new Map(state.organizations.map(row => [row.id, row]));
    return {
      organizations: state.organizations
        .filter(row => row.issuer === issuer)
        .map(row => ({
          organizationId: row.auth0OrganizationId,
          slug: row.slug,
          name: codec.open(
            row.nameCiphertext,
            binding('organizations', 'name_ciphertext', row.auth0OrganizationId),
          ),
        })),
      invitations: state.invitations
        .filter(row => byId.get(row.organizationId).issuer === issuer)
        .map(row => ({
          id: row.id,
          organizationId: byId.get(row.organizationId).auth0OrganizationId,
          email: codec.open(
            row.emailCiphertext,
            binding('invitations', 'email_ciphertext', row.id),
          ),
          role: row.role,
          invitedBySubject: row.invitedBySubject,
          invitedByName: codec.open(
            row.invitedByNameCiphertext,
            binding('invitations', 'invited_by_name_ciphertext', row.id),
          ),
          status: row.status,
          acceptedBySubject: row.acceptedBySubject,
          createdAt: row.createdAt,
          statusAt: row.statusAt,
          deletedAt: row.deletedAt,
          tokens: state.tokens
            .filter(token => token.invitationId === row.id)
            .map(({ invitationId: _ignored, ...token }) => token),
          claims: state.claims
            .filter(claim => claim.invitationId === row.id)
            .map(claim => ({
              id: claim.id,
              claimantSubject: claim.claimantSubject,
              claimantEmail: claim.claimantEmailCiphertext
                ? codec.open(
                    claim.claimantEmailCiphertext,
                    binding('invitation_claims', 'claimant_email_ciphertext', claim.id),
                  )
                : '',
              claimantEmailVerified: claim.claimantEmailVerified,
              claimantName: codec.open(
                claim.claimantNameCiphertext,
                binding('invitation_claims', 'claimant_name_ciphertext', claim.id),
              ),
              status: claim.status,
              claimedAt: claim.claimedAt,
              decidedAt: claim.decidedAt,
              decidedBySubject: claim.decidedBySubject,
            })),
          events: state.events
            .filter(value => value.invitationId === row.id)
            .map(value => ({
              event: value.event,
              actorSubject: value.actorSubject,
              tokenId: value.tokenId,
              claimId: value.claimId,
              at: value.at,
            })),
        })),
    };
  }

  /** Records that Supabase now holds everything: the store is read-only from then on. */
  function markExported(at = now()) {
    const next = { ...state, exported: { to: 'supabase', at } };
    persist(next);
    state = next;
  }

  return Object.freeze({
    available: true,
    store: 'document',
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
    exportAll,
    markExported,
    async rekey() {
      return 0;
    },
    close() {},
  });
}

module.exports = {
  createDocumentOrganizationRecords,
  documentKey,
  fromVersion1,
  UNREADABLE,
  KEY_UNAVAILABLE,
};
