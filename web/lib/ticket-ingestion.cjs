'use strict';

/**
 * Ticket ingestion shared by Finding triage and Metrics. Secrets never leave settings responses.
 *
 * Each tracker's settings are ~/.threatlint/tracker-<id>.json. Its token is sealed as encryptedToken with the
 * Issue-management registry's AES-256-GCM envelope (./integration-management.cjs), under its own key file
 * tracker-settings.key (32 bytes, mode 0600) and bound to the tracker id and its saved scope, so a token
 * pasted under another tracker or scope does not decrypt. A file saved by an older build with a plaintext
 * token is re-saved sealed the first time it is read. Removing a tracker is a soft delete: the record keeps
 * its scope and deletedAt (ISO time), loses its token, and reads as not configured until it is saved again.
 * Triage also takes DefectDojo findings (TRIAGE_LABELS), with the Settings → DefectDojo connection of
 * ./scanners.cjs.
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { writeFileAtomic } = require('./atomic-file.cjs');
const { HttpError, handle } = require('./http.cjs');
const { redactText } = require('./scan-import/redaction.cjs');
const { loadKey, sealSecret, openSecret } = require('./integration-management.cjs');
const scanners = require('./scanners.cjs');

const LABELS = { github: 'GitHub Issues', jira: 'Jira', 'azure-devops': 'Azure DevOps Boards' };
/** Every tracker a triage takes tickets from, in the Workbench's order: DefectDojo, then LABELS. */
const TRIAGE_LABELS = Object.freeze({
  defectdojo: scanners.TOOLS.dojo.label,
  jira: LABELS.jira,
  'azure-devops': LABELS['azure-devops'],
  github: LABELS.github,
});
/** The saved fields each tracker's token is bound to, besides the tracker id. */
const SCOPE = {
  github: ['repository'],
  'azure-devops': ['organization', 'project'],
  jira: ['url', 'email', 'query'],
};
const MAX_ITEMS = 10000;
const MAX_TRIAGE = 200;
const E = encodeURIComponent;
function spec(id) {
  if (!Object.hasOwn(LABELS, id)) throw new HttpError('Unknown issue tracker');
  return LABELS[id];
}
function home() {
  return process.env.THREATLINT_HOME || path.join(os.homedir(), '.threatlint');
}
function configFile(id) {
  spec(id);
  return path.join(home(), `tracker-${id}.json`);
}
/**
 * The tracker settings key; made on the first save, never for a read (a missing key leaves a token sealed).
 * A save that would make it while another tracker's file still holds a sealed token is refused, as the
 * registry refuses it, so that token is not left under a key that no longer exists.
 */
function trackerKey({ create = false, saving = null } = {}) {
  if (create) fs.mkdirSync(home(), { recursive: true, mode: 0o700 });
  const sealed = Object.keys(LABELS).some(
    id => id !== saving && typeof readStored(id)?.encryptedToken === 'string',
  );
  return loadKey(path.join(home(), 'tracker-settings.key'), { saved: !create || sealed });
}
function tokenBinding(id, config) {
  return Buffer.from(
    JSON.stringify([
      'threatlint-tracker-settings-token-v1',
      id,
      ...SCOPE[id].map(field => [field, config[field] ?? null]),
    ]),
    'utf8',
  );
}
/** Saves a live record with its token sealed; any deletedAt is dropped, so a removed tracker is saved again. */
function writeConfig(id, conn) {
  const { token, encryptedToken, deletedAt, ...config } = conn;
  const file = configFile(id);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  writeFileAtomic(
    file,
    JSON.stringify({
      ...config,
      encryptedToken: sealSecret(
        trackerKey({ create: true, saving: id }),
        token,
        tokenBinding(id, config),
      ),
    }),
    { ifModeRefused: 'continue' },
  );
}
function readStored(id) {
  try {
    const saved = JSON.parse(fs.readFileSync(configFile(id), 'utf8'));
    return saved && typeof saved === 'object' && !Array.isArray(saved) ? saved : null;
  } catch {
    return null;
  }
}
/**
 * The saved settings with the token opened; {} when none are saved, the record is soft-deleted, or its token
 * cannot be opened. A plaintext token from an older build is sealed in place first (best effort: if that
 * write fails the settings still read).
 */
function readConfig(id) {
  const saved = readStored(id);
  if (!saved || saved.deletedAt) return {};
  if (typeof saved.encryptedToken === 'string') {
    const { encryptedToken, ...config } = saved;
    try {
      return {
        ...config,
        token: openSecret(trackerKey(), encryptedToken, tokenBinding(id, config)),
      };
    } catch {
      return {};
    }
  }
  if (typeof saved.token === 'string' && saved.token) {
    try {
      writeConfig(id, saved);
    } catch {
      /* Sealed on a later read or save. */
    }
  }
  return saved;
}
/** Soft delete: the record keeps its scope with deletedAt, and its token (sealed or plaintext) is dropped. */
function removeConfig(id) {
  const saved = readStored(id);
  if (!saved || saved.deletedAt) return;
  const { token, encryptedToken, ...config } = saved;
  writeFileAtomic(
    configFile(id),
    JSON.stringify({ ...config, deletedAt: new Date().toISOString() }),
    { ifModeRefused: 'continue' },
  );
}
function publicConfig(id) {
  const { token, ...config } = readConfig(id);
  return { id, label: spec(id), ...config, hasToken: !!token };
}
function validate(id, body, saved = {}) {
  spec(id);
  const token = body.token || saved.token;
  if (typeof token !== 'string' || !/^[\x21-\x7e]{8,4096}$/.test(token))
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
    return { token, organization: body.organization, project: body.project };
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
/** Explicit triage references for one of TRIAGE_LABELS, at most 200; DefectDojo's are parsed by scanners.cjs. */
function triageReferences(id, value) {
  if (id !== 'defectdojo') return references(id, value);
  const refs = scanners.parseReferences('dojo', value);
  if (refs.length > MAX_TRIAGE)
    throw new HttpError(`Review at most ${MAX_TRIAGE} explicit tickets per batch`);
  return refs;
}
/** Whether one of TRIAGE_LABELS has its connection saved in Settings (DefectDojo needs its URL as well). */
function triageConfigured(id) {
  if (id !== 'defectdojo') return publicConfig(id).hasToken;
  const config = scanners.publicConfig('dojo');
  return config.hasToken && !!config.url;
}
/** One tracker's tickets as review items: DefectDojo findings by id, or fetchItems. */
function triageItems(id, refs, options = {}) {
  return id === 'defectdojo'
    ? scanners.fetchDojoFindings(refs, options)
    : fetchItems(id, { refs: Array.isArray(refs) ? refs.join(' ') : refs, ...options });
}
/**
 * The scan-import upload of one triage: the tickets of one of TRIAGE_LABELS, as the HTTP triage route and the
 * triage_tickets MCP tool send them.
 */
async function triageUpload(id, refs, { fetchImpl, signal } = {}) {
  if (!Object.hasOwn(TRIAGE_LABELS, id)) throw new HttpError('Unknown issue tracker');
  // fetchItems checks the saved connection, then the references; DefectDojo's are bounded here first.
  const selected = id === 'defectdojo' ? triageReferences(id, refs) : refs;
  const items = await triageItems(id, selected, { fetchImpl, signal });
  return {
    filename: `${id}-tickets.json`,
    content: Buffer.from(
      JSON.stringify({ threatlintFindings: items, target: TRIAGE_LABELS[id], tracker: id }),
    ),
  };
}
function references(id, value) {
  const refs = [
    ...new Set(
      String(value || '')
        .split(/[\s,;]+/)
        .filter(Boolean),
    ),
  ];
  if (refs.length > MAX_TRIAGE)
    throw new HttpError(`Review at most ${MAX_TRIAGE} explicit tickets per batch`);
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
async function fetchItems(id, { refs = '', connection, ...options } = {}) {
  // An unknown id never reaches request(), whose last arm is Azure. `connection` is a test-only seam:
  // no production caller injects one, so it is used as given without validate().
  spec(id);
  let conn = connection || readConfig(id);
  if (!conn.token) throw new HttpError(`Configure ${spec(id)} in Settings first`, 412);
  // A saved file may have been edited since it was checked: validate it again before the token is sent.
  if (!connection) conn = validate(id, conn);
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
function registerIssueTrackerRoutes(app, { scanImports, integrations = {} }) {
  app.get(
    '/api/issue-trackers/:id/settings',
    handle(req => publicConfig(req.params.id)),
  );
  app.post(
    '/api/issue-trackers/:id/settings',
    handle(async req => {
      const id = req.params.id;
      const conn = validate(id, req.body || {}, readConfig(id));
      // A bounded read validates credentials before saving; no defect is changed.
      const route =
        id === 'github'
          ? `/repos/${conn.repository.split('/').map(E).join('/')}`
          : id === 'jira'
            ? '/rest/api/3/myself'
            : '/_apis/wit/workitemtypes?api-version=7.1';
      await request(id, conn, route, { fetchImpl: integrations.fetchImpl || fetch });
      writeConfig(id, conn);
      return publicConfig(id);
    }),
  );
  app.delete(
    '/api/issue-trackers/:id/settings',
    handle(req => {
      removeConfig(req.params.id);
      return publicConfig(req.params.id);
    }),
  );
  app.post(
    '/api/issue-trackers/:id/triage',
    handle(
      async req => {
        const id = req.params.id;
        if (!Object.hasOwn(TRIAGE_LABELS, id)) throw new HttpError('Unknown issue tracker');
        if (!String(req.body?.references || '').trim())
          throw new HttpError('Enter the ticket IDs to triage');
        const upload = await triageUpload(id, req.body.references, {
          fetchImpl: integrations.fetchImpl,
        });
        const { accepted } = await scanImports.create({
          ...upload,
          fields: { ...(req.body || {}), source: 'tickets' },
        });
        return accepted;
      },
      { status: 201 },
    ),
  );
}
module.exports = {
  LABELS,
  TRIAGE_LABELS,
  readConfig,
  writeConfig,
  removeConfig,
  publicConfig,
  validate,
  normalize,
  fetchItems,
  references,
  triageReferences,
  triageConfigured,
  triageItems,
  triageUpload,
  registerIssueTrackerRoutes,
};
