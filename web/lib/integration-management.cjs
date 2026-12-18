'use strict';

/**
 * Organization-scoped connection and ticket registry. Secrets never enter public records. Each token
 * saved by this build is encrypted with the store key and bound to its row (tokenBinding), so it decrypts
 * only for the row it was saved with. A ciphertext saved before tokens were bound has no binding and
 * still decrypts for any row (decrypt's unbound fallback), so a copy of an older file can be pasted back
 * under an edited row. The live file is exposed the same way: loading never saves, so after an upgrade
 * integration-management.json keeps its unbound ciphertexts until its first change is saved, and until
 * then a row can be edited on disk, with its own current ciphertext left alone, and still load through
 * the fallback. Both stay so until the owner decides on a one-way key migration.
 *
 * Removing a connection is a soft delete: the row stays as a tombstone with deletedAt (ISO time) and
 * deletedBy, disabled and without its token or ciphertext, and every lookup, list and limit skips it, so a
 * connection of the same name (or, for a fixed id such as DEFECTDOJO_SETTINGS_ID, the same id) can be added
 * again. Settings → DefectDojo keeps its url and token here too, as the row DEFECTDOJO_SETTINGS_ID
 * (./scanners.cjs), so the registry is the only store of a DefectDojo token.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { HttpError } = require('./http.cjs');
const { documentsOption } = require('./data/documents.cjs');
const {
  validateConnection,
  descriptorFor,
  text,
  reviewReference,
} = require('./issue-trackers.cjs');

const MAX_CONNECTIONS = 100,
  MAX_REMOVED_CONNECTIONS = 1000,
  MAX_FINDINGS = 10000;
/** The DefectDojo connection Settings → DefectDojo saves: a url and token, and no test until one is added. */
const DEFECTDOJO_SETTINGS_ID = 'defectdojo-settings';
/** A row that has not been removed (soft-deleted). */
const live = connection => !connection.deletedAt;
/**
 * Settings → DefectDojo's row before a test ID is added to it in Issue management: a url and token only, so
 * not a ticket destination or issue source.
 */
function requireTicketTarget(connection) {
  if (connection.provider === 'defectdojo' && !connection.test)
    throw new HttpError(
      'Add a DefectDojo test ID to this connection in Issue management before using it for tickets',
      409,
    );
  return connection;
}
/**
 * The saved fields that name a connection's ticket destination: a connection with ticket history may not
 * change them. Literal on purpose; every tracker adapter's scopeFields must be listed here.
 */
const DESTINATION_FIELDS = Object.freeze([
  'baseUrl',
  'project',
  'repository',
  'organization',
  'test',
]);
/**
 * The saved fields bound into a pull cursor's scope hash, in this order. Literal on purpose: changing it
 * invalidates every outstanding cursor. Every tracker adapter's scopeFields must be listed here.
 */
const CURSOR_SCOPE_FIELDS = Object.freeze([
  'instance',
  'baseUrl',
  'organization',
  'project',
  'repository',
  'issueType',
  'closeState',
  'test',
]);
/**
 * The saved fields bound into each saved token with its row's id, provider and kind (tokenBinding).
 * Literal on purpose and separate from DESTINATION_FIELDS: a field is bound only when the row carries
 * it, so appending a field no saved row carries yet is safe, but appending one that saved rows already
 * carry, removing one or reordering them makes those rows' tokens unreadable and the whole file is
 * refused. Every token-holding adapter's scopeFields must be listed here (tracker-registry.test.cjs).
 * The binding holds only for tokens saved by this build: a ciphertext saved before binding still decrypts
 * for any row (see decrypt).
 */
const TOKEN_BINDING_FIELDS = Object.freeze([
  'baseUrl',
  'project',
  'repository',
  'organization',
  'test',
]);
/**
 * The associated data a saved token is encrypted with. For a token saved by this build, editing the row's
 * id, provider, kind or a bound field in integration-management.json, adding or deleting a bound field, or
 * pasting one row's encryptedToken into another row makes the token fail authentication, so the whole file
 * is refused before any connection is used. A ciphertext saved before binding is not covered: it still
 * decrypts for any row until the owner decides on a one-way key migration (see decrypt). That holds for a copy
 * of an older file pasted back and for the live file itself, which loading never re-saves: until its first
 * saved change after an upgrade, its rows keep their unbound ciphertexts, so a row edited on disk with its own
 * ciphertext left alone still loads.
 */
function tokenBinding(connection) {
  return Buffer.from(
    JSON.stringify([
      'threatlint-integration-token-v1',
      connection.id ?? '',
      connection.provider ?? '',
      connection.kind ?? '',
      ...TOKEN_BINDING_FIELDS.filter(field => connection[field] !== undefined).map(field => [
        field,
        connection[field],
      ]),
    ]),
    'utf8',
  );
}
/**
 * The integration key file: 32 random bytes, mode 0600, made on first use. When saved data already exists
 * (saved) a missing key is refused, never replaced, so the data is not re-keyed out of reach.
 * ./ticket-ingestion.cjs keeps its tracker tokens under its own key file with the same rules: a save that
 * would make it while another tracker's file holds a sealed token passes saved and is refused.
 */
function loadKey(keyFile, { saved = false } = {}) {
  if (!fs.existsSync(keyFile)) {
    if (saved)
      throw new Error('The integration encryption key is unavailable; existing data was preserved');
    try {
      fs.writeFileSync(keyFile, crypto.randomBytes(32), { mode: 0o600, flag: 'wx' });
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
  }
  const key = fs.readFileSync(keyFile);
  if (key.length !== 32) throw new Error('The integration encryption key is invalid');
  return key;
}
/** AES-256-GCM: base64 of a random 12-byte IV, the 16-byte tag and the ciphertext; binding is the AAD. */
function sealSecret(key, value, binding) {
  const iv = crypto.randomBytes(12),
    cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (binding) cipher.setAAD(binding);
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
}
function openSecret(key, value, binding) {
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length < 29) throw new Error('Invalid encrypted token');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12));
  if (binding) decipher.setAAD(binding);
  decipher.setAuthTag(bytes.subarray(12, 28));
  return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8');
}
function publicConnection(connection) {
  // descriptorFor never throws, so an unknown saved row is still listed (without field keys).
  const provider = descriptorFor(connection.provider);
  return {
    id: connection.id,
    name: connection.name,
    kind: connection.kind,
    provider: connection.provider,
    enabled: connection.enabled !== false,
    isDefault: connection.isDefault === true,
    hasToken: !!connection.token,
    updatedAt: connection.updatedAt,
    ...(provider?.credentialSource
      ? {
          credentialSource: provider.credentialSource,
          pullOnly: true,
          instance: connection.instance,
        }
      : {}),
    ...Object.fromEntries(
      (provider?.fields || []).map(field => [field.name, connection[field.name] || '']),
    ),
  };
}
function publicFinding(finding) {
  const { body, revision, closed, closureAcknowledgement, ...safe } = finding;
  return { ...safe };
}
/**
 * The registry for one scope. With a directory, integration-management.json is read and written through
 * `documents` (the file adapter unless one is given), and its encryption key, integration-management.key,
 * is always a private file in that directory: the key never goes where the documents go. Without a
 * directory the registry lives in memory only.
 */
function createManagementStore(directory = null, { documents: documentsAdapter } = {}) {
  const documents = documentsOption(documentsAdapter);
  const file = directory ? path.join(directory, 'integration-management.json') : null;
  let key = null;
  let state = { version: 1, connections: [], findings: [], operations: [], audit: [] };
  if (file) {
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    // Read before the key is checked: a saved registry without its key must be refused, not re-keyed.
    // A registry that exists but cannot be read counts as saved, as existsSync counted it.
    let text = null,
      unreadable = false;
    try {
      text = documents.read(file);
    } catch {
      unreadable = true;
    }
    key = loadKey(path.join(directory, 'integration-management.key'), {
      saved: text !== null || unreadable,
    });
    if (text !== null || unreadable) {
      try {
        if (unreadable) throw new Error('Unreadable registry');
        const saved = JSON.parse(text);
        if (
          ![1, 2].includes(saved.version) ||
          !Array.isArray(saved.connections) ||
          !Array.isArray(saved.findings) ||
          !Array.isArray(saved.operations) ||
          !Array.isArray(saved.audit) ||
          saved.connections.length > MAX_CONNECTIONS + MAX_REMOVED_CONNECTIONS ||
          saved.connections.filter(live).length > MAX_CONNECTIONS ||
          saved.findings.length > MAX_FINDINGS ||
          saved.operations.length > MAX_FINDINGS ||
          saved.audit.length > 2000
        )
          throw new Error('Invalid registry');
        state = {
          ...state,
          ...saved,
          connections: saved.connections.map(connection => {
            // A removed row keeps no token: one that still holds a token or ciphertext is refused.
            if (connection.deletedAt !== undefined) {
              if (
                typeof connection.deletedAt !== 'string' ||
                Number.isNaN(Date.parse(connection.deletedAt)) ||
                Object.hasOwn(connection, 'encryptedToken') ||
                Object.hasOwn(connection, 'token')
              )
                throw new Error('Invalid removed connection');
              return { ...connection };
            }
            if (connection.provider === 'servicenow-avit') {
              if (
                saved.version !== 2 ||
                connection.credentialSource !== 'servicenow-settings' ||
                Object.hasOwn(connection, 'encryptedToken') ||
                Object.hasOwn(connection, 'token') ||
                require('./servicenow.cjs').validateInstanceUrl(connection.instance) !==
                  connection.instance ||
                connection.id !== serviceNowId(connection.instance)
              )
                throw new Error('Invalid ServiceNow descriptor');
              return { ...connection };
            }
            return { ...connection, token: decrypt(connection.encryptedToken, connection) };
          }),
        };
      } catch {
        throw new Error('Integration settings could not be read; existing data was preserved');
      }
    }
  }
  function encrypt(token, connection) {
    return sealSecret(key, token, tokenBinding(connection));
  }
  function open(value, binding) {
    return openSecret(key, value, binding);
  }
  function decrypt(value, connection) {
    try {
      return open(value, tokenBinding(connection));
    } catch {
      // A token saved before tokens were bound to their row; save() re-encrypts it bound. Nothing ends this
      // fallback, so any unbound ciphertext under this key (from an older copy of the file) still decrypts
      // for any row, also after that save: pinned as a defect in tracker-token-binding.test.cjs.
      return open(value, null);
    }
  }
  function save() {
    if (!file) return;
    const connections = state.connections.map(connection => {
      const { token, encryptedToken, ...safe } = connection;
      return connection.provider === 'servicenow-avit' || !live(connection)
        ? safe
        : { ...safe, encryptedToken: encrypt(token, connection) };
    });
    documents.write(file, JSON.stringify({ ...state, connections }, null, 2), {
      ifModeRefused: 'continue',
    });
  }
  function liveCount() {
    return state.connections.filter(live).length;
  }
  function hasHistory(id) {
    return (
      state.findings.some(item => item.connectionId === id) ||
      state.operations.some(item => item.connectionId === id)
    );
  }
  function connection(id, { enabled = true, kind } = {}) {
    const value =
      typeof id === 'string' && state.connections.find(item => live(item) && item.id === id);
    if (!value) throw new HttpError('Connection not found', 404);
    if (kind && value.kind !== kind) throw new HttpError(`Choose a ${kind} connection`);
    if (enabled && value.enabled === false)
      throw new HttpError('Enable this connection in Settings before using it', 409);
    return kind === 'tracker' ? requireTicketTarget(value) : value;
  }
  function upsert(raw) {
    const previous = raw?.id ? connection(raw.id, { enabled: false }) : null;
    if (!previous && liveCount() >= MAX_CONNECTIONS)
      throw new HttpError('At most 100 saved connections are supported', 409);
    const candidate = validateConnection(raw, previous);
    if (previous && hasHistory(previous.id)) {
      for (const field of DESTINATION_FIELDS) {
        if ((candidate[field] || '') !== (previous[field] || ''))
          throw new HttpError(
            'This connection has ticket history. Add a new named connection to change its destination.',
            409,
          );
      }
    }
    const value = { ...candidate, id: previous?.id || crypto.randomUUID(), updatedAt: Date.now() };
    if (!value.enabled) value.isDefault = false;
    if (value.isDefault)
      for (const item of state.connections) if (item.kind === value.kind) item.isDefault = false;
    if (previous) state.connections[state.connections.indexOf(previous)] = value;
    else state.connections.push(value);
    return value;
  }
  function serviceNowId(instance) {
    return 'servicenow-avit-' + crypto.createHash('sha256').update(instance).digest('hex');
  }
  function serviceNowConnection(instance, { create = true } = {}) {
    const normalized = require('./servicenow.cjs').validateInstanceUrl(instance),
      id = serviceNowId(normalized);
    const previous = state.connections.find(item => live(item) && item.id === id);
    if (previous) {
      if (previous.enabled === false)
        throw new HttpError('This ServiceNow issue source is disabled', 409);
      return previous;
    }
    if (create && liveCount() >= MAX_CONNECTIONS)
      throw new HttpError('At most 100 saved connections are supported', 409);
    const value = {
      id,
      name: 'ServiceNow AVIT — ' + new URL(normalized).hostname,
      provider: 'servicenow-avit',
      kind: 'tracker',
      credentialSource: 'servicenow-settings',
      instance: normalized,
      enabled: true,
      isDefault: false,
      updatedAt: Date.now(),
    };
    if (create) {
      state.version = 2;
      state.connections.push(value);
    }
    return value;
  }
  /**
   * A soft delete: the row stays, disabled, with deletedAt and deletedBy, and its token is dropped (a
   * removed row is saved without a ciphertext). Every lookup and list skips it from then on.
   */
  function remove(id, actor = 'local') {
    const value = connection(id, { enabled: false });
    if (hasHistory(id))
      throw new HttpError(
        'This connection has tracked findings or ticket operations. Disable it to preserve ticket history.',
        409,
      );
    if (state.connections.length - liveCount() >= MAX_REMOVED_CONNECTIONS)
      throw new HttpError(
        'At most 1,000 removed connections are kept. Disable this connection instead.',
        409,
      );
    const { token, ...kept } = value;
    state.connections[state.connections.indexOf(value)] = {
      ...kept,
      enabled: false,
      isDefault: false,
      updatedAt: Date.now(),
      deletedAt: new Date().toISOString(),
      deletedBy: text(actor || 'local', 200),
    };
  }
  /** The live Settings → DefectDojo row, or null; with removed, a soft-deleted row counts too. */
  function defectDojoSettings({ removed = false } = {}) {
    return (
      state.connections.find(
        item => (removed || live(item)) && item.id === DEFECTDOJO_SETTINGS_ID,
      ) || null
    );
  }
  /**
   * Saves Settings → DefectDojo's url and token into its row, made on first save. The caller has checked
   * both (scanners.validateBaseUrl and validateToken); a row with ticket history keeps its url.
   */
  function saveDefectDojoSettings({ baseUrl, token }) {
    if (typeof baseUrl !== 'string' || !baseUrl || typeof token !== 'string' || !token)
      throw new HttpError('Enter the DefectDojo URL and API token');
    const previous = defectDojoSettings();
    if (!previous && liveCount() >= MAX_CONNECTIONS)
      throw new HttpError('At most 100 saved connections are supported', 409);
    if (previous && previous.baseUrl !== baseUrl && hasHistory(previous.id))
      throw new HttpError(
        'This connection has ticket history. Add a new named connection to change its destination.',
        409,
      );
    const value = {
      name: 'DefectDojo (Settings)',
      isDefault: false,
      ...previous,
      id: DEFECTDOJO_SETTINGS_ID,
      provider: 'defectdojo',
      kind: 'tracker',
      baseUrl,
      token,
      enabled: true,
      updatedAt: Date.now(),
    };
    if (previous) state.connections[state.connections.indexOf(previous)] = value;
    else state.connections.push(value);
    return value;
  }
  function audit(actor, action, target, outcome = 'success') {
    state.audit.push({
      id: crypto.randomUUID(),
      timestamp: Date.now(),
      actor: text(actor || 'local', 200),
      action,
      target: text(target, 300),
      outcome,
    });
    state.audit = state.audit.slice(-2000);
  }
  function putFinding(connection, issue, extra = {}) {
    const previous = state.findings.find(
      item => item.connectionId === connection.id && item.externalId === issue.externalId,
    );
    if (!previous && state.findings.length >= MAX_FINDINGS)
      throw new HttpError('The finding registry supports at most 10,000 tickets', 409);
    const disposition = issue.closed
      ? previous?.disposition === 'FALSE POSITIVE'
        ? 'FALSE POSITIVE'
        : 'RESOLVED'
      : 'OPEN';
    const value = {
      ...previous,
      id: previous?.id || crypto.randomUUID(),
      connectionId: connection.id,
      provider: connection.provider,
      externalId: issue.externalId,
      title: issue.title,
      state: issue.state,
      url: issue.url,
      severity: issue.severity || 'UNSPECIFIED',
      disposition,
      generated: previous?.generated === true,
      reviewReference: reviewReference(connection, issue.externalId),
      issueType: issue.issueType || previous?.issueType || '',
      closureAcknowledgement: issue.closed ? previous?.closureAcknowledgement : undefined,
      updatedAt: Date.now(),
      ...extra,
    };
    if (previous) state.findings[state.findings.indexOf(previous)] = value;
    else state.findings.push(value);
    return value;
  }
  let pending = Promise.resolve();
  function mutate(work) {
    const operation = pending.then(work);
    pending = operation.catch(() => {});
    return operation;
  }
  function transaction(work) {
    const previous = structuredClone(state);
    try {
      const result = work();
      save();
      return result;
    } catch (error) {
      state = previous;
      throw error;
    }
  }
  const cursorKey = key || crypto.randomBytes(32);
  function cursorScope(connection, filters) {
    return crypto
      .createHash('sha256')
      .update(
        JSON.stringify([
          connection.id,
          connection.provider,
          ...CURSOR_SCOPE_FIELDS.map(field => connection[field]),
          filters,
        ]),
      )
      .digest('hex');
  }
  function pullCursor(connection, filters, position) {
    if (position === null || position === undefined) return null;
    const payload = Buffer.from(
      JSON.stringify({ version: 1, scope: cursorScope(connection, filters), position }),
    ).toString('base64url');
    const signature = crypto
      .createHmac('sha256', cursorKey)
      .update('issue-pull-v1:' + payload)
      .digest('base64url');
    return payload + '.' + signature;
  }
  function readPullCursor(connection, filters, cursor) {
    if (cursor === undefined || cursor === null) return null;
    if (
      typeof cursor !== 'string' ||
      cursor.length > 4096 ||
      !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(cursor)
    )
      throw new HttpError('Invalid issue pull cursor; start this source again');
    const [payload, signature] = cursor.split('.'),
      expected = crypto
        .createHmac('sha256', cursorKey)
        .update('issue-pull-v1:' + payload)
        .digest('base64url');
    if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected)))
      throw new HttpError('Invalid issue pull cursor; start this source again');
    let value;
    try {
      value = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    } catch {
      throw new HttpError('Invalid issue pull cursor');
    }
    if (value.version !== 1 || value.scope !== cursorScope(connection, filters))
      throw new HttpError('Issue pull filters or source changed; start this source again');
    return value.position;
  }
  return {
    get state() {
      return state;
    },
    save,
    transaction,
    mutate,
    connection,
    upsert,
    remove,
    hasHistory,
    defectDojoSettings,
    saveDefectDojoSettings,
    audit,
    putFinding,
    serviceNowConnection,
    pullCursor,
    readPullCursor,
    listConnections: () => state.connections.filter(live).map(publicConnection),
    listFindings: () => state.findings.map(publicFinding),
  };
}

const sharedStores = new Map();
/**
 * The one store of a saved directory in this process. The management routes and Settings → DefectDojo
 * (./scanners.cjs) open integration-management.json through it, so they share its state, its mutate()
 * queue and its saves: two stores of one file would each save over the other's changes. Each documents
 * adapter keeps its own stores.
 */
function sharedManagementStore(directory, { documents } = {}) {
  if (!sharedStores.has(documents || null)) sharedStores.set(documents || null, new Map());
  const stores = sharedStores.get(documents || null),
    key = path.resolve(directory);
  if (!stores.has(key)) stores.set(key, createManagementStore(directory, { documents }));
  return stores.get(key);
}

module.exports = {
  createManagementStore,
  sharedManagementStore,
  loadKey,
  sealSecret,
  openSecret,
  DEFECTDOJO_SETTINGS_ID,
  requireTicketTarget,
  publicConnection,
  publicFinding,
  reviewReference,
  DESTINATION_FIELDS,
  CURSOR_SCOPE_FIELDS,
  TOKEN_BINDING_FIELDS,
  MAX_CONNECTIONS,
  MAX_REMOVED_CONNECTIONS,
  MAX_FINDINGS,
};
