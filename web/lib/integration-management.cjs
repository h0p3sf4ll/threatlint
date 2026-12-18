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
  MAX_FINDINGS = 10000;
/**
 * The saved fields that name a connection's ticket destination: a connection with ticket history may not
 * change them. Literal on purpose; every tracker adapter's scopeFields must be listed here.
 */
const DESTINATION_FIELDS = Object.freeze(['baseUrl', 'project', 'repository', 'organization']);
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
const TOKEN_BINDING_FIELDS = Object.freeze(['baseUrl', 'project', 'repository', 'organization']);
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
    const keyFile = path.join(directory, 'integration-management.key');
    if (!fs.existsSync(keyFile)) {
      if (text !== null || unreadable)
        throw new Error(
          'The integration encryption key is unavailable; existing data was preserved',
        );
      try {
        fs.writeFileSync(keyFile, crypto.randomBytes(32), { mode: 0o600, flag: 'wx' });
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
      }
    }
    key = fs.readFileSync(keyFile);
    if (key.length !== 32) throw new Error('The integration encryption key is invalid');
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
          saved.connections.length > MAX_CONNECTIONS ||
          saved.findings.length > MAX_FINDINGS ||
          saved.operations.length > MAX_FINDINGS ||
          saved.audit.length > 2000
        )
          throw new Error('Invalid registry');
        state = {
          ...state,
          ...saved,
          connections: saved.connections.map(connection => {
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
    const iv = crypto.randomBytes(12),
      cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(tokenBinding(connection));
    const encrypted = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString('base64');
  }
  function open(value, binding) {
    const bytes = Buffer.from(value, 'base64');
    if (bytes.length < 29) throw new Error('Invalid encrypted token');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12));
    if (binding) decipher.setAAD(binding);
    decipher.setAuthTag(bytes.subarray(12, 28));
    return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8');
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
      return connection.provider === 'servicenow-avit'
        ? safe
        : { ...safe, encryptedToken: encrypt(token, connection) };
    });
    documents.write(file, JSON.stringify({ ...state, connections }, null, 2), {
      ifModeRefused: 'continue',
    });
  }
  function connection(id, { enabled = true, kind } = {}) {
    const value = typeof id === 'string' && state.connections.find(item => item.id === id);
    if (!value) throw new HttpError('Connection not found', 404);
    if (kind && value.kind !== kind) throw new HttpError(`Choose a ${kind} connection`);
    if (enabled && value.enabled === false)
      throw new HttpError('Enable this connection in Settings before using it', 409);
    return value;
  }
  /**
   * upsert's refusals without changing anything: the connection limit, a provider or kind change, and the
   * ticket-history destination lock. Returns the validated candidate and the row it edits, so a caller
   * that must ask the provider first (Connect) refuses before any request.
   */
  function checkUpsert(raw) {
    const previous = raw?.id ? connection(raw.id, { enabled: false }) : null;
    if (!previous && state.connections.length >= MAX_CONNECTIONS)
      throw new HttpError('At most 100 saved connections are supported', 409);
    const candidate = validateConnection(raw, previous);
    if (
      previous &&
      (state.findings.some(item => item.connectionId === previous.id) ||
        state.operations.some(item => item.connectionId === previous.id))
    ) {
      for (const field of DESTINATION_FIELDS) {
        if ((candidate[field] || '') !== (previous[field] || ''))
          throw new HttpError(
            'This connection has ticket history. Add a new named connection to change its destination.',
            409,
          );
      }
    }
    return { previous, candidate };
  }
  function upsert(raw) {
    const { previous, candidate } = checkUpsert(raw);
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
    const previous = state.connections.find(item => item.id === id);
    if (previous) {
      if (previous.enabled === false)
        throw new HttpError('This ServiceNow issue source is disabled', 409);
      return previous;
    }
    if (create && state.connections.length >= MAX_CONNECTIONS)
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
  function remove(id) {
    const value = connection(id, { enabled: false });
    if (
      state.findings.some(item => item.connectionId === id) ||
      state.operations.some(item => item.connectionId === id)
    )
      throw new HttpError(
        'This connection has tracked findings or ticket operations. Disable it to preserve ticket history.',
        409,
      );
    state.connections = state.connections.filter(item => item !== value);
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
    checkUpsert,
    upsert,
    remove,
    audit,
    putFinding,
    serviceNowConnection,
    pullCursor,
    readPullCursor,
    listConnections: () => state.connections.map(publicConnection),
    listFindings: () => state.findings.map(publicFinding),
  };
}

module.exports = {
  createManagementStore,
  publicConnection,
  publicFinding,
  reviewReference,
  DESTINATION_FIELDS,
  CURSOR_SCOPE_FIELDS,
  TOKEN_BINDING_FIELDS,
  MAX_CONNECTIONS,
  MAX_FINDINGS,
};
