'use strict';

/**
 * The Issue-management tracker facade. Each operation first asks registry.adapterFor for the adapter of
 * the saved connection, which refuses an unknown, misspelled, prototype-named or kind-mismatched
 * provider and re-runs the stored row's save-time scope and host rules, before any URL, header or token
 * is touched; nothing falls through to another provider's host. The adapters live in ./trackers/ and
 * their contract is documented in ./trackers/registry.cjs. What stays here is shared by every provider:
 * the connection save rules, the ticket identity re-check, create retry safety and the closure readback.
 */
const crypto = require('node:crypto');
const { HttpError } = require('./http.cjs');
const { contextFor } = require('./trackers/transport.cjs');
const {
  PATTERNS,
  PATTERN_MESSAGES,
  SEVERITY_LEVELS,
  text,
  input,
} = require('./trackers/shared.cjs');
const registry = require('./trackers/registry.cjs');

const { PROVIDERS, adapterById, adapterFor, isPullOnly, descriptorFor } = registry;

const HIDDEN_SECRET = 'Remove fields this sign-in type does not use';
/** Holds an unread Parameter Store secret's place in Connect's first check. */
const PENDING_REFERENCE = 'parameter-store-reference';
const PEM =
  /^-----BEGIN (?:RSA )?PRIVATE KEY-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END (?:RSA )?PRIVATE KEY-----\n?$/;
const blank = value => value === undefined || value === null || value === '';
/** Whether a field or secret with this showWhen is shown for the values chosen so far. */
function shown(item, value) {
  return !item.showWhen || value[item.showWhen.field] === item.showWhen.equals;
}
/** A secret in its format's rule, or the format's fixed 400; the value is never echoed. */
function secretValue(format, secret) {
  if (format === 'password') {
    if (
      typeof secret !== 'string' ||
      !secret ||
      secret.length > 1024 ||
      /[\p{Cc}\p{Cf}]/u.test(secret)
    )
      throw new HttpError('Enter the password');
    return secret;
  }
  if (format === 'pem') {
    const pem = typeof secret === 'string' ? secret.replace(/\r\n/g, '\n') : '';
    let rsa = false;
    try {
      rsa =
        pem.length <= 16384 &&
        PEM.test(pem) &&
        crypto.createPrivateKey(pem).asymmetricKeyType === 'rsa';
    } catch {
      rsa = false;
    }
    if (!rsa) throw new HttpError('Upload the GitHub App private key (.pem)');
    return pem;
  }
  if (
    typeof secret !== 'string' ||
    !secret ||
    secret.length > 8192 ||
    /\s|[\p{Cc}\p{Cf}]/u.test(secret)
  )
    throw new HttpError('Enter an API token without whitespace');
  return secret;
}
/**
 * The save rules every provider shares, then the adapter's own. A field hidden by its showWhen is saved as
 * ''; a select takes its default when blank; a non-blank field with a pattern (an organization without one
 * uses slug) must match it. Every shown secret is required, typed or kept from `previous`; a hidden one
 * is dropped, and one sent anyway is refused, so a stale secret is never kept silently. A secret named in
 * `pending` (a Parameter Store reference Connect has not read yet) holds its place unchecked; Connect
 * validates the read value again.
 */
function validateConnection(raw, previous = null, options = {}) {
  return validateWith(adapterById(raw?.provider), raw, previous, options);
}
/** validateConnection for a given adapter: only its descriptor and validate() are read. */
function validateWith(adapter, raw, previous, { pending = [] } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    throw new HttpError('Enter connection settings');
  const provider = adapter?.descriptor;
  if (!provider || raw.kind !== provider.kind)
    throw new HttpError('Choose a supported connection type and provider');
  if (provider.credentialSource)
    throw new HttpError('ServiceNow issues use the current profile’s ServiceNow Settings');
  if (previous && (raw.provider !== previous.provider || raw.kind !== previous.kind))
    throw new HttpError('Create a new connection to change its provider');
  const value = {
    provider: provider.id,
    kind: provider.kind,
    name: input(raw.name, 'connection name', 100),
    enabled: raw.enabled !== false,
    isDefault: raw.isDefault === true,
  };
  for (const field of provider.fields) {
    if (!shown(field, value)) {
      value[field.name] = '';
      continue;
    }
    if (field.type === 'select') {
      const choice = blank(raw[field.name]) ? (field.default ?? '') : raw[field.name];
      if (!field.options.some(option => option.value === choice))
        throw new HttpError(`Choose a ${field.label.toLowerCase()}`);
      value[field.name] = choice;
      continue;
    }
    value[field.name] = input(
      raw[field.name],
      field.label,
      field.name === 'baseUrl' ? 300 : field.maxLength || 200,
      !field.required,
    );
    const pattern = field.pattern || (field.name === 'organization' ? 'slug' : undefined);
    if (value[field.name] && pattern && !PATTERNS[pattern].test(value[field.name]))
      throw new HttpError(PATTERN_MESSAGES[pattern]);
  }
  for (const secret of provider.secrets) {
    if (!shown(secret, value)) {
      if (!blank(raw[secret.name])) throw new HttpError(HIDDEN_SECRET);
      continue;
    }
    value[secret.name] = pending.includes(secret.name)
      ? PENDING_REFERENCE
      : secretValue(
          secret.format,
          blank(raw[secret.name]) ? previous?.[secret.name] : raw[secret.name],
        );
  }
  adapter.validate(value);
  return value;
}
function externalId(connection, value) {
  return adapterFor(connection, 'externalId').externalId(connection, value);
}
/*
 * Every operation takes network options { fetchImpl?, lookup?, allowPrivate? } (contextFor in
 * ./trackers/transport.cjs); production passes no fetchImpl, so a server a user typed is always pinned.
 */
async function getIssue(connection, id, network = {}) {
  const adapter = adapterFor(connection, 'getIssue');
  const expected = adapter.externalId(connection, id),
    issue = adapter.normalize(
      connection,
      await contextFor(adapter, connection, network).request(
        adapter.issueSuffix(connection, expected),
      ),
    );
  if (issue.externalId !== expected)
    throw new HttpError('Provider returned an unexpected ticket identity', 502);
  return issue;
}
async function testConnection(connection, network = {}) {
  const adapter = adapterFor(connection, 'testConnection');
  await contextFor(adapter, connection, network).request(adapter.probeSuffix(connection));
  return { ok: true };
}
/** The finding's Threatlint severity as one of SEVERITY_LEVELS, or 'UNSPECIFIED'. */
function findingSeverity(value) {
  const level = typeof value === 'string' ? value.trim().toUpperCase() : '';
  return SEVERITY_LEVELS.includes(level) ? level : 'UNSPECIFIED';
}
async function createIssue(connection, finding, { onCreated, ...network } = {}) {
  const adapter = adapterFor(connection, 'createIssue');
  const ctx = contextFor(adapter, connection, network);
  const title = text(`[ThreatLint] ${finding.title}`, 250),
    body = finding.body;
  let prepared, response;
  try {
    if (adapter.prepareCreate) prepared = await adapter.prepareCreate(ctx, connection);
  } catch (error) {
    // Nothing was posted yet, so a failed read before the create is always safe to retry.
    error.safeToRetry = true;
    throw error;
  }
  try {
    const { suffix, options } = adapter.createRequest(
      connection,
      title,
      body,
      findingSeverity(finding.severity),
      prepared,
    );
    response = await ctx.request(suffix, options);
  } catch (error) {
    // An explicit client rejection of the POST did not create a ticket. Readback errors below remain uncertain.
    if ([400, 401, 403, 404, 405, 409, 422, 429].includes(error.upstreamStatus))
      error.safeToRetry = true;
    throw error;
  }
  const id = adapter.externalId(connection, adapter.createdId(response));
  if (onCreated) await onCreated(id);
  return getIssue(connection, id, network);
}
async function closeIssue(connection, id, note, { onClosed, ...network } = {}) {
  const adapter = adapterFor(connection, 'closeIssue');
  const before = await getIssue(connection, id, network);
  if (before.closed) return { ...before, alreadyClosed: true };
  await adapter.close(contextFor(adapter, connection, network), connection, id, note, before);
  // Record only an acknowledged closing mutation. A failed or merely attempted request cannot
  // justify reclassifying a ticket that a later read finds closed by somebody else.
  if (onClosed) await onClosed();
  const after = await getIssue(connection, id, network);
  if (!after.closed)
    throw new HttpError(
      'The provider did not confirm closure. Check its workflow or approval rules.',
      409,
    );
  return after;
}

function pullFilters(connection, raw = {}) {
  const adapter = adapterFor(connection, 'pullFilters');
  if (
    !raw ||
    typeof raw !== 'object' ||
    Array.isArray(raw) ||
    Object.keys(raw).some(key => !['state', 'issueType'].includes(key))
  )
    throw new HttpError('Use the supported issue state and type filters');
  const state = raw.state === undefined ? 'all' : raw.state;
  if (!['all', 'open', 'closed'].includes(state))
    throw new HttpError('Choose all, open or closed issues');
  return { state, ...adapter.pullScope(connection, raw) };
}
/** One read-only page. All URLs are constructed from the saved scope, never a provider-supplied URL. */
async function pullIssues(
  connection,
  { filters, position = null, signal, serviceNowPage, ...network } = {},
) {
  const adapter = adapterFor(connection, 'pullIssues');
  return adapter.pullPage(contextFor(adapter, connection, network), connection, {
    filters,
    selected: adapter.ownFilters ? undefined : pullFilters(connection, filters),
    position,
    signal,
    serviceNowPage,
  });
}

/** The closure proof a tracked row stores; only a provider with its own scoped reference has one. */
function reviewReference(connection, externalId) {
  if (connection.kind !== 'tracker')
    throw new HttpError('Choose a supported connection type and provider');
  return registry
    .adapterWithoutStoredCheck(connection, 'reviewReference')
    .reviewReference(connection, externalId);
}

module.exports = {
  PROVIDERS,
  HIDDEN_SECRET,
  isPullOnly,
  descriptorFor,
  validateConnection,
  validateWith,
  externalId,
  testConnection,
  getIssue,
  createIssue,
  closeIssue,
  text,
  pullFilters,
  pullIssues,
  reviewReference,
};
