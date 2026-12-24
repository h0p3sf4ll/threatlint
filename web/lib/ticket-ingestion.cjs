'use strict';

/**
 * Ticket ingestion shared by Finding triage and Metrics. Its connection is an Integrations connection
 * of the matching provider in the encrypted management store (routes/management.cjs), passed in as
 * `connections`: the one triage names with ?connection=<id>, else the provider's default, else its first.
 * While an organization is open these are its connections, without a token until open() is called
 * (shared-library/organization-connections.cjs).
 * A tracker-<id>.json that an older build saved is still read; sealLegacyTrackers() seals its token once
 * at start, and nothing else writes one. Secrets never leave settings responses.
 */
const fs = require('node:fs');
const path = require('node:path');
const { HttpError, handle } = require('./http.cjs');
const { redactText } = require('./scan-import/redaction.cjs');
const { writeFileAtomic } = require('./atomic-file.cjs');
const { homeSecretBox, readSecret, sealInto, threatlintHome } = require('./secret-box.cjs');

const LABELS = { github: 'GitHub Issues', jira: 'Jira', 'azure-devops': 'Azure DevOps Boards' };
/** The Integrations provider whose connections each tracker uses. */
const MANAGED_PROVIDERS = { github: 'github-issues', jira: 'jira', 'azure-devops': 'azure-boards' };
/** The file an older build saved each tracker's connection in. */
const LEGACY_FILES = {
  github: 'tracker-github.json',
  jira: 'tracker-jira.json',
  'azure-devops': 'tracker-azure-devops.json',
};
const MAX_ITEMS = 10000;
const CONNECTION_ID = /^[0-9a-f-]{36}$/;
const E = encodeURIComponent;
function spec(id) {
  if (!Object.hasOwn(LABELS, id)) throw new HttpError('Unknown issue tracker');
  return LABELS[id];
}
function configFile(id) {
  spec(id);
  return path.join(threatlintHome(), LEGACY_FILES[id]);
}
/** The token's sealing scope in tracker-<id>.json: its file and destination. */
function legacyScope(id, config, box) {
  return {
    box,
    store: `tracker-${id}`,
    recordKey: '',
    context: ['repository', 'baseUrl', 'organization', 'project'].map(field => [
      field,
      config[field],
    ]),
  };
}
function parsedConfig(id) {
  try {
    const value = JSON.parse(fs.readFileSync(configFile(id), 'utf8'));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  } catch {
    return {};
  }
}
/** A legacy tracker-<id>.json with its token opened; {} when there is none or it cannot be read. */
function readConfig(id) {
  const { encryptedToken, ...config } = parsedConfig(id);
  if (encryptedToken === undefined) return config;
  try {
    const token = readSecret({ encryptedToken }, 'token', legacyScope(id, config, homeSecretBox()));
    return { ...config, token };
  } catch {
    return {};
  }
}
function publicConfig(id) {
  const { token, encryptedToken, ...config } = parsedConfig(id);
  return { id, label: spec(id), ...config, hasToken: !!(token || encryptedToken) };
}
/**
 * Seals the plaintext token of every legacy tracker-<id>.json, once, at Workbench start. It rewrites a file
 * only when it still holds a plaintext token, and returns the ids it sealed.
 */
function sealLegacyTrackers() {
  const sealed = [];
  for (const id of Object.keys(LABELS)) {
    const config = parsedConfig(id);
    if (typeof config.token !== 'string' || !config.token) continue;
    const next = sealInto(config, 'token', config.token, legacyScope(id, config, homeSecretBox()));
    writeFileAtomic(configFile(id), `${JSON.stringify(next, null, 2)}\n`);
    sealed.push(id);
  }
  return sealed;
}
function validate(id, body, saved = {}) {
  spec(id);
  const token = body.token || saved.token;
  // An Azure DevOps token a gateway minted from a Microsoft Entra sign-in is a bearer JWT, up to 8192.
  const bearer = id === 'azure-devops' && body.tokenType === 'bearer';
  if (
    typeof token !== 'string' ||
    !(bearer ? /^[\x21-\x7e]{8,8192}$/ : /^[\x21-\x7e]{8,4096}$/).test(token)
  )
    throw new HttpError('Enter an API token without whitespace');
  if (id === 'github') {
    if (
      !/^[\w.-]+\/[\w.-]+$/.test(body.repository || '') ||
      body.repository.split('/').some(part => ['.', '..'].includes(part))
    )
      throw new HttpError('Enter a GitHub repository as owner/repository');
    return { token, repository: body.repository };
  }
  if (id === 'azure-devops') {
    if (
      !/^[a-z0-9][a-z0-9-]{0,99}$/i.test(body.organization || '') ||
      !/^[\w .-]{1,100}$/.test(body.project || '') ||
      ['.', '..'].includes(body.project)
    )
      throw new HttpError('Enter an ADO organization slug and project');
    return {
      token,
      organization: body.organization,
      project: body.project,
      ...(bearer ? { tokenType: 'bearer' } : {}),
    };
  }
  let url;
  try {
    url = new URL(body.url);
  } catch {
    throw new HttpError('Enter your Jira Cloud HTTPS URL');
  }
  if (
    url.protocol !== 'https:' ||
    !/^[a-z0-9-]+\.atlassian\.net$/i.test(url.hostname) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== '/'
  )
    throw new HttpError('Use a Jira Cloud origin such as https://team.atlassian.net');
  if (typeof body.email !== 'string' || !/^[^\s@:]+@[^\s@]+$/.test(body.email))
    throw new HttpError('Enter the Jira account email');
  if (typeof body.query !== 'string' || !body.query.trim() || body.query.length > 2000)
    throw new HttpError('Enter a bounded JQL query for the security issues to sync');
  return { token, url: url.origin, email: body.email, query: body.query.trim() };
}
/**
 * A management connection in this module's shape. Jira syncs its row's Security findings JQL
 * (triageQuery); without one, the query a legacy tracker-jira.json kept (`legacyQuery`), else every
 * issue of the row's project.
 */
function fromManaged(id, row, legacyQuery = '') {
  if (id === 'github') return { token: row.token, repository: row.repository };
  if (id === 'azure-devops')
    return {
      token: row.token,
      organization: row.organization,
      project: row.project,
      tokenType: row.tokenType,
    };
  const own = typeof row.triageQuery === 'string' ? row.triageQuery.trim() : '';
  return {
    token: row.token,
    url: row.baseUrl,
    email: row.username,
    query: own || legacyQuery || `project = "${row.project}" ORDER BY created ASC`,
  };
}
const eligible = (row, provider) =>
  row?.provider === provider &&
  row.kind === 'tracker' &&
  row.enabled !== false &&
  row.deletedAt === undefined &&
  !!(row.token || row.open);
/**
 * The connection triage and Metrics use for each tracker among management rows: the enabled, live tracker
 * connection with a token that `connectionId` names, else its provider's default, else its first.
 * { [provider]: row }.
 */
function managedRows(rows, { connectionId } = {}) {
  const chosen = {};
  const list = Array.isArray(rows) ? rows : [];
  for (const provider of Object.values(MANAGED_PROVIDERS)) {
    const matching = list.filter(row => eligible(row, provider));
    const row =
      (connectionId && matching.find(item => item.id === connectionId)) ||
      matching.find(item => item.isDefault === true) ||
      matching[0];
    if (row) chosen[provider] = row;
  }
  return chosen;
}
/** The fields of a managedRows() row that ticket ingestion reads, each a string when present. */
const HANDOFF_FIELDS = Object.freeze([
  'id',
  'provider',
  'token',
  'tokenType',
  'baseUrl',
  'username',
  'project',
  'repository',
  'organization',
  'triageQuery',
]);
/**
 * Rows reduced to HANDOFF_FIELDS, as a worker keeps what the gateway handed it (POST
 * /internal/management/trackers): only eligible tracker rows and nothing a browser could send. Each row
 * keeps its id and whether it is its provider's default, so ?connection= still finds it there.
 */
function handoffRows(rows) {
  return (Array.isArray(rows) ? rows : [])
    .filter(row => Object.values(MANAGED_PROVIDERS).some(provider => eligible(row, provider)))
    .map(row => ({
      ...Object.fromEntries(
        HANDOFF_FIELDS.filter(field => typeof row[field] === 'string').map(field => [
          field,
          row[field],
        ]),
      ),
      kind: 'tracker',
      enabled: true,
      isDefault: row.isDefault === true,
    }));
}
/** Every eligible tracker row as a choice triage may name: { id, provider, name, isDefault }, never a token. */
function trackerChoices(rows) {
  return (Array.isArray(rows) ? rows : [])
    .filter(row => Object.values(MANAGED_PROVIDERS).some(provider => eligible(row, provider)))
    .map(row => ({
      id: row.id,
      provider: row.provider,
      name: row.name,
      isDefault: row.isDefault === true,
    }));
}
/** The trackerChoices() a worker keeps from the gateway's hand-off: well-formed entries only, at most 100. */
function acceptChoices(rows) {
  return (Array.isArray(rows) ? rows : [])
    .filter(
      row =>
        row &&
        typeof row.id === 'string' &&
        Object.values(MANAGED_PROVIDERS).includes(row.provider) &&
        typeof row.name === 'string' &&
        row.name.length <= 100,
    )
    .slice(0, 100)
    .map(row => ({
      id: row.id,
      provider: row.provider,
      name: row.name,
      isDefault: row.isDefault === true,
    }));
}
/** The managedRows() row of each provider, reduced by handoffRows. */
function trackerHandoff(rows, options) {
  return handoffRows(Object.values(managedRows(rows, options)));
}
/**
 * What the gateway hands a worker for one request: each provider's default (or first) row, plus the row
 * `connectionId` names, reduced by trackerHandoff. A password, private key or Entra setting is never among
 * HANDOFF_FIELDS. Async so a provider that mints a short-lived token at hand-off can be added without
 * changing callers.
 */
async function prepareHandoff(rows, { connectionId } = {}) {
  const defaults = trackerHandoff(rows);
  if (!connectionId) return defaults;
  const selected = trackerHandoff(rows, { connectionId }).filter(
    row => row.id === connectionId && !defaults.some(item => item.id === row.id),
  );
  return [...defaults, ...selected];
}
/**
 * The connection triage and Metrics use for a tracker, validated again before any token is sent: the
 * managedRows() row of its provider among `connections({ provider, work })` (the management store's rows,
 * tokens decrypted), else a legacy tracker-<id>.json. null when there is neither. A `connectionId` that
 * names no eligible row of the tracker's provider is a 404, never a silent fallback to another connection.
 * A connection of an organization is answered without its connection when `use` is false, so its token
 * is not asked for only to say that there is one; `connections` throws when the organization has none.
 */
async function savedConnection(id, connections, { connectionId, work, use = true } = {}) {
  spec(id);
  const provider = MANAGED_PROVIDERS[id];
  const rows = (connections && (await connections({ provider, work }))) || [];
  const row = managedRows(rows, { connectionId })[provider];
  if (connectionId && row?.id !== connectionId) throw new HttpError('Connection not found', 404);
  if (row?.open)
    return {
      source: 'integrations',
      connection: use ? validate(id, fromManaged(id, await row.open())) : null,
    };
  if (row) {
    const legacy = id === 'jira' ? readConfig(id) : {};
    const legacyQuery = typeof legacy.query === 'string' ? legacy.query.trim() : '';
    return { source: 'integrations', connection: validate(id, fromManaged(id, row, legacyQuery)) };
  }
  const legacy = readConfig(id);
  if (legacy.token) return { source: 'legacy', connection: validate(id, legacy) };
  return null;
}
/** Whether a usable connection is saved; an invalid one counts as none. */
async function isConnected(id, connections) {
  try {
    return (await savedConnection(id, connections, { use: false })) !== null;
  } catch {
    return false;
  }
}
function richText(value) {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.map(richText).join('\n');
  return value && typeof value === 'object'
    ? [value.text, richText(value.content)].filter(Boolean).join(' ')
    : '';
}
function severity(text) {
  const match = /\b(critical|high|medium|moderate|low|info(?:rmational)?)\b/i.exec(text);
  return match
    ? match[1].toUpperCase().replace('MODERATE', 'MEDIUM').replace('INFORMATIONAL', 'INFO')
    : 'UNSPECIFIED';
}
function normalize(id, row, conn) {
  let item;
  if (id === 'github') {
    const labels = (row.labels || [])
      .map(label => (typeof label === 'string' ? label : label.name))
      .join(' ');
    item = {
      id: `${conn.repository}#${row.number}`,
      title: row.title,
      description: row.body,
      timestamp: row.created_at,
      severity: severity(labels),
      disposition: row.state === 'closed' ? 'RESOLVED' : 'OPEN',
      workspace: conn.repository,
      labels,
    };
  } else if (id === 'jira') {
    const f = row.fields || {};
    const labels = (f.labels || []).join(' ');
    item = {
      id: row.key,
      title: f.summary,
      description: richText(f.description),
      timestamp: f.created,
      severity: severity(`${f.priority?.name || ''} ${labels}`),
      disposition: f.status?.statusCategory?.key === 'done' ? 'RESOLVED' : 'OPEN',
      workspace: f.project?.key || row.key?.split('-')[0],
      labels,
    };
  } else {
    const f = row.fields || {};
    item = {
      id: `ADO-${row.id}`,
      title: f['System.Title'],
      description: f['System.Description'] || f['Microsoft.VSTS.TCM.ReproSteps'],
      timestamp: f['System.CreatedDate'],
      severity: severity(f['Microsoft.VSTS.Common.Severity'] || ''),
      disposition: /^(closed|done|resolved|removed)$/i.test(f['System.State'])
        ? 'RESOLVED'
        : 'OPEN',
      workspace: `${conn.organization}/${conn.project}`,
      labels: f['System.Tags'] || '',
    };
  }
  const evidence = `${item.title || ''}\n${item.description || ''}\n${item.labels || ''}`;
  const scanner = /\b(semgrep|trivy|sonarqube)\b/i.exec(evidence)?.[1]?.toLowerCase() || 'unknown';
  return {
    ...item,
    title: redactText(item.title || item.id).slice(0, 300),
    description: redactText(item.description || '').slice(0, 12000),
    scanner,
    rule: /\bCWE-\d+\b|\bCVE-\d{4}-\d+\b/i.exec(evidence)?.[0] || 'n/a',
    hasEvidence: /\.[\w]+:\d+\b/.test(evidence),
  };
}
async function request(id, conn, route, { fetchImpl = fetch, signal, method = 'GET', body } = {}) {
  const base =
    id === 'github'
      ? 'https://api.github.com'
      : id === 'jira'
        ? conn.url
        : `https://dev.azure.com/${E(conn.organization)}/${E(conn.project)}`;
  const Authorization =
    id === 'github'
      ? `Bearer ${conn.token}`
      : conn.tokenType === 'bearer'
        ? `Bearer ${conn.token}`
        : `Basic ${Buffer.from(`${id === 'jira' ? conn.email : ''}:${conn.token}`).toString('base64')}`;
  let response;
  try {
    response = await fetchImpl(`${base}${route}`, {
      method,
      redirect: 'error',
      signal: signal
        ? AbortSignal.any([signal, AbortSignal.timeout(30000)])
        : AbortSignal.timeout(30000),
      headers: {
        Authorization,
        Accept: 'application/json',
        'Content-Type': 'application/json',
        ...(id === 'github' ? { 'X-GitHub-Api-Version': '2022-11-28' } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
  } catch {
    throw new HttpError(`${spec(id)} request failed; check the connection and retry`, 502);
  }
  if (!response.ok)
    throw new HttpError(
      `${spec(id)} returned HTTP ${response.status}; check access and token permissions`,
      502,
    );
  try {
    if (response.body?.[Symbol.asyncIterator]) {
      const chunks = [];
      let length = 0;
      for await (const chunk of response.body) {
        length += chunk.length;
        if (length > 8 * 1024 * 1024) throw new Error('response limit');
        chunks.push(Buffer.from(chunk));
      }
      return JSON.parse(Buffer.concat(chunks).toString('utf8'));
    }
    return await response.json();
  } catch {
    throw new HttpError(
      `${spec(id)} returned invalid or oversized JSON; previous snapshot preserved`,
      502,
    );
  }
}
function references(id, value) {
  const refs = [
    ...new Set(
      String(value || '')
        .split(/[\s,;]+/)
        .filter(Boolean),
    ),
  ];
  if (refs.length > 200) throw new HttpError('Review at most 200 explicit tickets per batch');
  const pattern =
    id === 'jira'
      ? /^[A-Z][A-Z0-9_]*-\d{1,12}$/
      : id === 'github'
        ? /^#?[1-9]\d{0,11}$/
        : /^(?:ADO-)?[1-9]\d{0,11}$/i;
  if (refs.some(ref => !pattern.test(ref)))
    throw new HttpError(
      id === 'jira'
        ? 'Use Jira keys such as SEC-123'
        : id === 'github'
          ? 'Use issue numbers from the configured repository, such as #123'
          : 'Use ADO work item IDs such as 123 or ADO-123',
    );
  return refs;
}
async function fetchItems(
  id,
  { refs = '', connection, connections, connectionId, work, ...options } = {},
) {
  // An unknown id never reaches request(), whose last arm is Azure. `connection` is a test-only seam:
  // no production caller injects one, so it is used as given without validate().
  spec(id);
  let conn = connection;
  if (!conn) {
    // A saved connection may have been edited since it was checked: savedConnection validates it again.
    const saved = await savedConnection(id, connections, { connectionId, work });
    if (!saved) throw new HttpError(`Connect ${spec(id)} in Settings → Integrations first`, 412);
    conn = saved.connection;
  }
  const selected = references(id, refs);
  const rows = [];
  if (id === 'github') {
    const base = `/repos/${conn.repository.split('/').map(E).join('/')}/issues`;
    if (selected.length) {
      for (const ref of selected) {
        const row = await request(id, conn, `${base}/${ref.replace('#', '')}`, options);
        if (row.pull_request)
          throw new HttpError(`${ref} is a pull request; choose a GitHub issue`);
        rows.push(row);
      }
    } else {
      for (let page = 1; ; page++) {
        const result = await request(
          id,
          conn,
          `${base}?state=all&per_page=100&page=${page}`,
          options,
        );
        if (!Array.isArray(result))
          throw new HttpError('GitHub returned an unsupported issue list', 502);
        rows.push(...result.filter(row => !row.pull_request));
        if (result.length < 100) break;
        if (page >= 100)
          throw new HttpError(
            'GitHub sync exceeded 10,000 records; narrow the repository scope',
            413,
          );
      }
    }
  } else if (id === 'jira') {
    if (selected.length)
      for (const ref of selected)
        rows.push(await request(id, conn, `/rest/api/3/issue/${E(ref)}`, options));
    else {
      let nextPageToken;
      const seen = new Set();
      for (;;) {
        const result = await request(id, conn, '/rest/api/3/search/jql', {
          ...options,
          method: 'POST',
          body: {
            jql: conn.query,
            maxResults: 100,
            fields: [
              'summary',
              'description',
              'priority',
              'status',
              'created',
              'labels',
              'project',
            ],
            ...(nextPageToken ? { nextPageToken } : {}),
          },
        });
        if (!Array.isArray(result.issues))
          throw new HttpError('Jira returned an unsupported issue list', 502);
        rows.push(...result.issues);
        if (result.isLast === true) break;
        nextPageToken = result.nextPageToken;
        if (!nextPageToken || seen.has(nextPageToken) || rows.length >= MAX_ITEMS)
          throw new HttpError('Jira pagination incomplete; previous snapshot preserved', 502);
        seen.add(nextPageToken);
      }
    }
  } else {
    let ids = selected.map(ref => Number(ref.replace(/^ADO-/i, '')));
    if (!ids.length) {
      const result = await request(id, conn, '/_apis/wit/wiql?api-version=7.1&$top=10001', {
        ...options,
        method: 'POST',
        body: {
          query:
            'SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project ORDER BY [System.Id]',
        },
      });
      if (!Array.isArray(result.workItems))
        throw new HttpError('ADO returned an unsupported work item list', 502);
      ids = result.workItems.map(row => row.id);
      if (ids.length > MAX_ITEMS)
        throw new HttpError('ADO project exceeds 10,000 items; use explicit IDs for triage', 413);
    }
    for (let offset = 0; offset < ids.length; offset += 200) {
      const batch = ids.slice(offset, offset + 200);
      const result = await request(id, conn, '/_apis/wit/workitemsbatch?api-version=7.1', {
        ...options,
        method: 'POST',
        body: { ids: batch, errorPolicy: 'fail' },
      });
      if (!Array.isArray(result.value) || result.value.length !== batch.length)
        throw new HttpError('ADO returned an incomplete batch; previous snapshot preserved', 502);
      rows.push(...result.value);
    }
  }
  return rows.map(row => normalize(id, row, conn));
}
/**
 * choices(), when given (a hosted worker: the gateway's trackerChoices), lists the connections triage may
 * name; otherwise they are read from connections().
 */
function registerIssueTrackerRoutes(app, { scanImports, integrations = {}, connections, choices }) {
  // Connections are saved in Settings → Integrations. A tracker-<id>.json from an older build is read
  // as a fallback and can be removed here; nothing writes one any more.
  app.get(
    '/api/issue-trackers/:id/settings',
    handle(async req => {
      const id = req.params.id;
      const legacy = publicConfig(id);
      let source = null;
      try {
        source = (await savedConnection(id, connections, { use: false }))?.source || null;
      } catch {
        /* An invalid saved connection is reported as none. */
      }
      // The connections triage may choose among, by name only: never a token.
      let listed = [];
      try {
        listed = choices
          ? await choices()
          : trackerChoices((connections && (await connections())) || []);
      } catch {
        listed = [];
      }
      const named = listed
        .filter(row => row.provider === MANAGED_PROVIDERS[id])
        .map(row => ({ id: row.id, name: row.name, isDefault: row.isDefault }));
      return { ...legacy, hasToken: source !== null, source, connections: named };
    }),
  );
  app.delete(
    '/api/issue-trackers/:id/settings',
    handle(req => {
      fs.rmSync(configFile(req.params.id), { force: true });
      return publicConfig(req.params.id);
    }),
  );
  app.post(
    '/api/issue-trackers/:id/triage',
    handle(
      async req => {
        const id = req.params.id;
        spec(id);
        const connectionId = req.query?.connection;
        if (
          connectionId !== undefined &&
          (typeof connectionId !== 'string' || !CONNECTION_ID.test(connectionId))
        )
          throw new HttpError('Choose a saved connection');
        if (!String(req.body?.references || '').trim())
          throw new HttpError('Enter the ticket IDs to triage');
        // Before the fetch: the report is for the organization open now, which is the one the page
        // names (report-writer.cjs startWork()).
        const context = scanImports.startWork?.(req.body.organization ?? null);
        const items = await fetchItems(id, {
          refs: req.body.references,
          connections,
          connectionId,
          work: context,
          fetchImpl: integrations.fetchImpl || fetch,
        });
        const { accepted } = await scanImports.create({
          filename: `${id}-tickets.json`,
          content: Buffer.from(
            JSON.stringify({ threatlintFindings: items, target: LABELS[id], tracker: id }),
          ),
          fields: { ...(req.body || {}), source: 'tickets' },
          context,
        });
        return accepted;
      },
      { status: 201 },
    ),
  );
}
module.exports = {
  LABELS,
  MANAGED_PROVIDERS,
  readConfig,
  publicConfig,
  savedConnection,
  managedRows,
  trackerHandoff,
  handoffRows,
  trackerChoices,
  acceptChoices,
  prepareHandoff,
  sealLegacyTrackers,
  HANDOFF_FIELDS,
  isConnected,
  validate,
  normalize,
  fetchItems,
  references,
  registerIssueTrackerRoutes,
};
