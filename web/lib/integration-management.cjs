'use strict';

/**
 * Organization-scoped connection and ticket registry. Secrets never enter public records.
 *
 * Each saved secret (a token, an Azure DevOps Entra password, a GitHub App private key) is sealed in its own
 * column (SECRET_COLUMNS) with the directory's secrets.key (./secret-box.cjs, envelope "tlsec1:") and bound to
 * its row's id, provider and kind, its own name and its SECRET_BINDING fields, so it opens only for the row,
 * column and destination it was saved for. The key is a private file in the store's directory and never goes
 * where the documents go.
 *
 * A registry saved by an older build holds unprefixed tokens under integration-management.key. While that key
 * exists they are read as before (bound to tokenBinding, else unbound), and the first load re-seals every row
 * under secrets.key and then renames the old key integration-management.key.retired: with the file adapter
 * once the registry, secrets.key and their directory are fsynced, after documents.flush() with the database one, so the old key is retired only once
 * the sealed registry is durable. A crash in between is finished by the next load. Once it is retired an
 * unprefixed value, from a backup or an older copy, makes the whole file refused: there is no unbound read.
 *
 * Deleting a connection is soft: the row keeps its id and history with deletedAt set, is disabled, loses
 * its default flag and every secret column (the secrets are shredded), and no lookup, list, hand-off or
 * duplicate check sees it again. At most MAX_CONNECTIONS live rows and MAX_ROWS rows in all are loaded.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { HttpError } = require('./http.cjs');
const { documentsOption } = require('./data/documents.cjs');
const { binding, createSecretBox, isSealed, MESSAGES, PREFIX } = require('./secret-box.cjs');
const {
  validateConnection,
  descriptorFor,
  text,
  reviewReference,
} = require('./issue-trackers.cjs');
const { adapterById, SECRET_COLUMNS } = require('./trackers/registry.cjs');
const { frozen } = require('./trackers/shared.cjs');

const MAX_CONNECTIONS = 100,
  MAX_ROWS = 1000,
  MAX_FINDINGS = 10000;
const STORE = 'integration-management';
const LEGACY_KEY = 'integration-management.key';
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
 * The saved fields bound, with the row's id, provider and kind, into each secret it holds, per secret name.
 * Literal and frozen: a field is bound only when the row carries it, so a field is appended only while no
 * saved row carries it yet. username stays out of token's list on purpose: Jira rows carry their account
 * email in it, and editing it must keep the token readable. Every adapter's scopeFields must be in the list
 * of each secret its rows hold (tracker-registry.test.cjs). Rebinding on edit (routes/management.cjs) uses
 * the same lists.
 */
const SECRET_BINDING = Object.freeze({
  token: Object.freeze([
    'baseUrl',
    'project',
    'repository',
    'organization',
    'signIn',
    'email',
    'test',
  ]),
  password: Object.freeze([
    'baseUrl',
    'organization',
    'signIn',
    'username',
    'tenantId',
    'clientId',
  ]),
  privateKey: Object.freeze(['baseUrl', 'appId']),
});
/**
 * What an organization's connections are bound to beyond that (organization-data/integration-providers.cjs):
 * the providers that have no saved connection on a computer, and DefectDojo, whose one connection also
 * serves the reviews, so its token goes with the server and not with a test. The other providers use
 * SECRET_BINDING. An address field belongs in the row of each secret of its provider.
 */
const ORGANIZATION_SECRET_BINDING = frozen({
  defectdojo: { token: ['baseUrl'] },
  servicenow: { clientSecret: ['instance', 'clientId'] },
  semgrep: { token: ['baseUrl', 'deployment'] },
  sonarqube: { token: ['baseUrl', 'repositoryUrl'] },
  claude: { apiKey: ['baseUrl'] },
  bedrock: { apiKey: ['region'] },
  foundry: { apiKey: ['resource'] },
  openai: { apiKey: [] },
  gemini: { apiKey: [] },
  grok: { apiKey: [] },
});
/**
 * Per secret, the fields whose change sends a connection somewhere new or signs in as someone else, so an
 * edit may not keep the saved secret: the ticket destination and the secret's own binding. checkUpsert
 * applies it, so every writer (save, Connect, import) refuses the same edit.
 */
const REBIND = Object.freeze(
  Object.fromEntries(
    Object.keys(SECRET_COLUMNS).map(name => [
      name,
      Object.freeze([...new Set([...DESTINATION_FIELDS, ...SECRET_BINDING[name]])]),
    ]),
  ),
);
const NEW_DESTINATION = Object.freeze({
  token:
    'Enter the token again, or choose its Parameter Store reference, to connect to a new destination.',
  password:
    'Enter the password again, or choose its Parameter Store reference, to sign in to a new destination or as another user.',
  privateKey:
    'Upload the private key again, or choose its Parameter Store reference, to connect to a new destination.',
});
/**
 * The fields an older build bound into its tokens; read only while integration-management.key exists. test
 * is bound only on the DefectDojo rows of the build that added them; an older row never carries it.
 */
const TOKEN_BINDING_FIELDS = Object.freeze([
  'baseUrl',
  'project',
  'repository',
  'organization',
  'test',
]);
const SECRETS = Object.freeze(Object.keys(SECRET_COLUMNS));

/** The associated data a secret of this row is sealed with (the row as saved, before upgradeStored). */
function secretBinding(name, connection) {
  return binding(STORE, connection.id, name, [
    ['provider', connection.provider],
    ['kind', connection.kind],
    ...SECRET_BINDING[name].map(field => [field, connection[field]]),
  ]);
}
/** An older build's associated data for a token; only the legacy read uses it. */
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
const live = connection => connection.deletedAt === undefined;
/** An Azure DevOps organization has one connection: others are those it is saved beside. */
function refuseConnectedTwice({ provider, organization = '' }, others) {
  const same = item =>
    item.provider === provider &&
    String(item.organization || '').toLowerCase() === organization.toLowerCase();
  if (provider === 'azure-devops' && others.some(same))
    throw new HttpError(
      `Azure DevOps organization ${organization} is already connected. Edit that connection to change its sign-in.`,
      409,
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
    hasPassword: !!connection.password,
    hasPrivateKey: !!connection.privateKey,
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
/** The fixed load errors that name secrets.key; anything else is the generic unreadable-registry error. */
const KEY_ERRORS = new Set([MESSAGES.missingKey, MESSAGES.invalidKey]);
/** Whether a file in the directory holds a sealed value (a substring scan, as secret-box does). */
function sealedFile(file) {
  try {
    return fs.readFileSync(file, 'utf8').includes(`"${PREFIX}`);
  } catch {
    return false;
  }
}
/** An older build's token: bound to tokenBinding, else unbound (only while its key exists). */
function legacyToken(key, value, connection) {
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length < 29) throw new Error('Invalid encrypted token');
  const open = aad => {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12));
    if (aad) decipher.setAAD(aad);
    decipher.setAuthTag(bytes.subarray(12, 28));
    return Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]).toString('utf8');
  };
  try {
    return open(tokenBinding(connection));
  } catch {
    return open(null);
  }
}
/** Flushes one file or directory to disk; a platform that cannot open a directory (Windows) is skipped. */
function fsyncPath(target) {
  let descriptor;
  try {
    descriptor = fs.openSync(target, 'r');
    fs.fsyncSync(descriptor);
  } catch {
    /* Best effort: NTFS commits the directory entries in order. */
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}
/**
 * The registry for one scope. With a directory, integration-management.json is read and written through
 * `documents` (the file adapter unless one is given), and its key, secrets.key, is always a private file in
 * that directory: the key never goes where the documents go. Without a directory the registry lives in
 * memory only.
 */
function createManagementStore(directory = null, { documents: documentsAdapter } = {}) {
  const documents = documentsOption(documentsAdapter);
  const file = directory ? path.join(directory, 'integration-management.json') : null;
  let box = null;
  let state = { version: 3, connections: [], findings: [], operations: [], audit: [] };
  if (file) {
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    // Read before any key is touched: a saved registry without its key must be refused, not re-keyed.
    // A registry that exists but cannot be read counts as saved.
    let text = null,
      unreadable = false;
    try {
      text = documents.read(file);
    } catch {
      unreadable = true;
    }
    box = createSecretBox(directory, {
      hasSealedData: () =>
        unreadable ||
        (text ?? '').includes(`"${PREFIX}`) ||
        sealedFile(path.join(directory, 'shared-library.json')),
    });
    const legacyFile = path.join(directory, LEGACY_KEY);
    let legacyKey = null;
    if (fs.existsSync(legacyFile)) {
      legacyKey = fs.readFileSync(legacyFile);
      if (legacyKey.length !== 32) throw new Error('The integration encryption key is invalid');
    }
    let legacyValues = false;
    /** One saved row in memory: its secrets opened, then the adapter's defaults for older rows. */
    function openRow(connection, version) {
      if (!connection || typeof connection !== 'object' || Array.isArray(connection))
        throw new Error('Invalid connection');
      if (connection.deletedAt !== undefined && !Number.isFinite(connection.deletedAt))
        throw new Error('Invalid deletion');
      if (connection.provider === 'servicenow-avit') {
        if (
          ![2, 3].includes(version) ||
          connection.credentialSource !== 'servicenow-settings' ||
          SECRETS.some(name => Object.hasOwn(connection, name)) ||
          Object.values(SECRET_COLUMNS).some(column => Object.hasOwn(connection, column)) ||
          require('./servicenow.cjs').validateInstanceUrl(connection.instance) !==
            connection.instance ||
          connection.id !== serviceNowId(connection.instance)
        )
          throw new Error('Invalid ServiceNow descriptor');
        // The integration was renamed; the name is not bound into anything.
        const name =
          typeof connection.name === 'string'
            ? connection.name.replace(/^ServiceNow AVIT — /, 'ServiceNow AVR — ')
            : connection.name;
        return { ...connection, name };
      }
      if (SECRETS.some(name => Object.hasOwn(connection, name)))
        throw new Error('A plaintext secret');
      const row = { ...connection };
      for (const [name, column] of Object.entries(SECRET_COLUMNS)) {
        if (!Object.hasOwn(connection, column)) continue;
        delete row[column];
        const value = connection[column];
        if (isSealed(value)) row[name] = box.open(value, secretBinding(name, connection));
        else if (name !== 'token' || typeof value !== 'string') throw new Error('Invalid secret');
        else if (!legacyKey) throw new Error('An unsealed secret without its older key');
        else {
          row[name] = legacyToken(legacyKey, value, connection);
          legacyValues = true;
        }
      }
      if (live(row) ? !SECRETS.some(name => row[name]) : SECRETS.some(name => row[name]))
        throw new Error('A live connection holds a secret, a deleted one none');
      adapterById(row.provider)?.upgradeStored?.(row);
      return row;
    }
    if (text !== null || unreadable) {
      try {
        if (unreadable) throw new Error('Unreadable registry');
        const saved = JSON.parse(text);
        if (
          ![1, 2, 3].includes(saved.version) ||
          !Array.isArray(saved.connections) ||
          !Array.isArray(saved.findings) ||
          !Array.isArray(saved.operations) ||
          !Array.isArray(saved.audit) ||
          saved.connections.length > MAX_ROWS ||
          saved.connections.filter(live).length > MAX_CONNECTIONS ||
          saved.findings.length > MAX_FINDINGS ||
          saved.operations.length > MAX_FINDINGS ||
          saved.audit.length > 2000
        )
          throw new Error('Invalid registry');
        state = {
          ...state,
          ...saved,
          connections: saved.connections.map(connection => openRow(connection, saved.version)),
        };
      } catch (error) {
        if (KEY_ERRORS.has(error?.message)) throw new Error(error.message);
        throw new Error('Integration settings could not be read; existing data was preserved');
      }
    }
    // The one-way migration: re-seal under secrets.key, then retire the older key once that is durable. A
    // write the documents adapter refuses (a database without the gateway lock) leaves both as they are, and
    // the next load tries again.
    let resealed = true;
    if (legacyValues)
      try {
        save();
      } catch {
        resealed = false;
      }
    if (legacyKey && resealed) {
      const retire = () => {
        try {
          fs.renameSync(legacyFile, `${legacyFile}.retired`);
        } catch {
          /* The next load retires it. */
        }
      };
      if (typeof documents.flush === 'function') documents.flush().then(retire, () => {});
      else {
        // The file adapter renames without an fsync: make the sealed registry, secrets.key and their
        // directory entries durable first, so a crash cannot keep the retire but lose either.
        for (const target of [file, path.join(directory, 'secrets.key'), directory])
          fsyncPath(target);
        retire();
      }
    }
  }
  function save() {
    if (!file) return;
    const connections = state.connections.map(connection => {
      const safe = { ...connection };
      for (const [name, column] of Object.entries(SECRET_COLUMNS)) {
        delete safe[name];
        delete safe[column];
        if (typeof connection[name] === 'string' && connection[name])
          safe[column] = box.seal(connection[name], secretBinding(name, connection));
      }
      return safe;
    });
    state.version = 3;
    documents.write(file, JSON.stringify({ ...state, connections }, null, 2), {
      ifModeRefused: 'continue',
    });
  }
  /** The rows that are not deleted, decrypted: every lookup, list and hand-off starts here. */
  const liveConnections = () => state.connections.filter(live);
  function connection(id, { enabled = true, kind } = {}) {
    const value = typeof id === 'string' && liveConnections().find(item => item.id === id);
    if (!value) throw new HttpError('Connection not found', 404);
    if (kind && value.kind !== kind) throw new HttpError(`Choose a ${kind} connection`);
    if (enabled && value.enabled === false)
      throw new HttpError('Enable this connection in Settings before using it', 409);
    return value;
  }
  function roomFor(rows) {
    if (liveConnections().length >= MAX_CONNECTIONS)
      throw new HttpError('At most 100 saved connections are supported', 409);
    if (state.connections.length + rows > MAX_ROWS)
      throw new HttpError('At most 1,000 saved and deleted connections are supported', 409);
  }
  /**
   * upsert's refusals without changing anything: the connection limit, a provider or kind change, a second
   * Azure DevOps connection for one organization, the ticket-history destination lock, and the rebind
   * rule: a secret kept from the saved row (blank and not a pending reference) stays with the destination
   * and sign-in it was saved for. Returns the validated candidate and the row it edits, so a caller that
   * must ask the provider first (Connect) refuses before any request.
   */
  function checkUpsert(raw, { pending = [] } = {}) {
    const previous = raw?.id ? connection(raw.id, { enabled: false }) : null;
    if (!previous) roomFor(1);
    const candidate = validateConnection(raw, previous, { pending });
    refuseConnectedTwice(
      candidate,
      liveConnections().filter(item => item !== previous),
    );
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
    if (previous)
      for (const name of SECRETS) {
        const value = raw[name];
        const kept =
          candidate[name] !== undefined &&
          !pending.includes(name) &&
          (value === undefined || value === null || value === '');
        if (
          kept &&
          REBIND[name].some(field => (candidate[field] || '') !== (previous[field] || ''))
        )
          throw new HttpError(NEW_DESTINATION[name]);
      }
    return { previous, candidate };
  }
  function upsert(raw) {
    const { previous, candidate } = checkUpsert(raw);
    const value = { ...candidate, id: previous?.id || crypto.randomUUID(), updatedAt: Date.now() };
    if (!value.enabled) value.isDefault = false;
    // The default is per provider: one GitHub, one Azure DevOps organization, one Jira, and so on.
    if (value.isDefault)
      for (const item of state.connections)
        if (item.provider === value.provider) item.isDefault = false;
    if (previous) state.connections[state.connections.indexOf(previous)] = value;
    else state.connections.push(value);
    return value;
  }
  /** Makes an enabled connection its provider's default and clears the provider's other one. */
  function setDefault(id) {
    const value = connection(id);
    if (descriptorFor(value.provider)?.credentialSource)
      throw new HttpError(
        'ServiceNow AVR uses the current profile’s settings and has no default',
        409,
      );
    for (const item of liveConnections())
      if (item.provider === value.provider) item.isDefault = item === value;
    value.updatedAt = Date.now();
    return value;
  }
  function serviceNowId(instance) {
    return 'servicenow-avit-' + crypto.createHash('sha256').update(instance).digest('hex');
  }
  function serviceNowConnection(instance, { create = true } = {}) {
    const normalized = require('./servicenow.cjs').validateInstanceUrl(instance),
      id = serviceNowId(normalized);
    const previous = state.connections.find(item => item.id === id);
    if (previous && live(previous)) {
      if (previous.enabled === false)
        throw new HttpError('This ServiceNow issue source is disabled', 409);
      return previous;
    }
    // A deleted descriptor revived in place adds a live row but no row.
    if (create) roomFor(previous ? 0 : 1);
    const value = {
      id,
      name: 'ServiceNow AVR — ' + new URL(normalized).hostname,
      provider: 'servicenow-avit',
      kind: 'tracker',
      credentialSource: 'servicenow-settings',
      instance: normalized,
      enabled: true,
      isDefault: false,
      updatedAt: Date.now(),
    };
    if (create) {
      // A deleted descriptor of this instance comes back in its place, so its id stays unique.
      if (previous) state.connections[state.connections.indexOf(previous)] = value;
      else state.connections.push(value);
    }
    return value;
  }
  /** Soft delete: the row stays, disabled and without its secrets, and nothing reads it again. */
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
    for (const name of SECRETS) delete value[name];
    Object.assign(value, {
      enabled: false,
      isDefault: false,
      deletedAt: Date.now(),
      updatedAt: Date.now(),
    });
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
  // The pull-cursor HMAC key is derived from secrets.key (its own HKDF purpose), or random in memory.
  let cursorSecret = null;
  const cursorKey = () => (cursorSecret ||= box ? box.cursorKey() : crypto.randomBytes(32));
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
      .createHmac('sha256', cursorKey())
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
        .createHmac('sha256', cursorKey())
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
    setDefault,
    remove,
    audit,
    putFinding,
    serviceNowConnection,
    pullCursor,
    readPullCursor,
    liveConnections,
    listConnections: () => liveConnections().map(publicConnection),
    listFindings: () => state.findings.map(publicFinding),
  };
}

module.exports = {
  createManagementStore,
  publicConnection,
  publicFinding,
  refuseConnectedTwice,
  reviewReference,
  DESTINATION_FIELDS,
  REBIND,
  NEW_DESTINATION,
  CURSOR_SCOPE_FIELDS,
  TOKEN_BINDING_FIELDS,
  SECRET_COLUMNS,
  SECRET_BINDING,
  ORGANIZATION_SECRET_BINDING,
  MAX_CONNECTIONS,
  MAX_ROWS,
  MAX_FINDINGS,
};
