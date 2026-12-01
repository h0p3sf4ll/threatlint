'use strict';

/**
 * AVIT counts, pages and type-ahead values for Insights and Issue Management: validated filters,
 * context columns resolved by form label, and the stats API so individual AVITs are not downloaded
 * for a summary. servicenow.cjs loads this file on first use.
 */

const { HttpError } = require('./http.cjs');
const { AVIT_TABLE, AVIT_PATTERN, METRICS_PAGE_SIZE } = require('./servicenow.cjs');
const { requestJson, accessToken } = require('./servicenow-client.cjs');
const { METRICS_PAGE_MAX_BYTES, SYS_ID_PATTERN, fieldValue } = require('./servicenow-records.cjs');

// AVIT source-control context, resolved by ServiceNow form label (sys_documentation) because the underlying
// column names are instance-specific. Mirrors src/threatlint/servicenow_records.py CONTEXT_FIELDS. The candidate
// names and defaults let scm_tool/repository/finding_source work even when the label table is unreadable.
const CONTEXT_LABELS = {
  scm_tool: { label: 'SCM Tool', fallback: 'u_scm_tool' },
  organization: { label: 'Organization Name', fallback: '' },
  project: { label: 'Project Name', fallback: '' },
  repository: { label: 'Repository', fallback: 'u_repository' },
  branch: { label: 'Project Branch', fallback: '' },
  finding_source: { label: 'Security Finding Source', fallback: 'u_security_finding_source' },
};
const LABEL_TABLES = ['sn_vul_app_vulnerable_item', 'sn_vul_app_vul_entry', 'sn_vul_entry', 'task'];
// A LIKE token that matches the SCM Tool values Threatlint recognises (see servicenow_checkout.py).
const SCM_TOOL_TOKEN = { github: 'github', ado: 'azure' };
// Finding type -> a LIKE token matched against the resolved CodeSecurity finding_source column.
const FINDING_TYPE_TOKEN = { sast: 'sast', sca: 'sca', secrets: 'secret' };
const FINDING_TYPES = new Set([...Object.keys(FINDING_TYPE_TOKEN), 'dast']);
/** Dynamic (DAST) AVITs come from Invicti and carry source=Invicti on the standard source column; they have no
 *  CodeSecurity finding source, so they never need that instance column resolved. */
function findingTypeClause(type, columns = {}) {
  if (type === 'dast') return 'sourceLIKEinvicti';
  return columns.finding_source ? `${columns.finding_source}LIKE${FINDING_TYPE_TOKEN[type]}` : '';
}

/** Map each context label to its instance column via sys_documentation; falls back to known standard columns. */
async function aggregateColumns(credentials, fetchImpl, signal, token) {
  const columns = {};
  for (const [key, meta] of Object.entries(CONTEXT_LABELS))
    if (meta.fallback) columns[key] = meta.fallback;
  const labels = Object.values(CONTEXT_LABELS).map(meta => meta.label);
  const query = new URLSearchParams({
    sysparm_query: `nameIN${LABEL_TABLES.join(',')}^language=en^labelIN${labels.join(',')}`,
    sysparm_fields: 'name,element,label',
    sysparm_limit: '200',
  });
  const headers = {
    Authorization: `Bearer ${token || (await accessToken(credentials, fetchImpl, signal))}`,
  };
  let rows;
  try {
    rows = (
      await requestJson(
        fetchImpl,
        `${credentials.instance}/api/now/table/sys_documentation?${query}`,
        { headers },
        signal,
      )
    ).result;
  } catch {
    return columns;
  }
  const byLabel = {};
  for (const row of (Array.isArray(rows) ? rows : [])
    .filter(row => row && typeof row === 'object')
    .sort(
      (a, b) => (LABEL_TABLES.indexOf(a.name) + 1 || 99) - (LABEL_TABLES.indexOf(b.name) + 1 || 99),
    )) {
    const label = String(row.label || '')
      .trim()
      .toLowerCase();
    if (label && !(label in byLabel) && row.element) byLabel[label] = String(row.element);
  }
  for (const [key, meta] of Object.entries(CONTEXT_LABELS)) {
    const resolved = byLabel[meta.label.toLowerCase()];
    if (resolved) columns[key] = resolved;
  }
  return columns;
}

/** Count the complete credential-visible AVIT population without downloading individual records. */
function validateAggregateFilters(input = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new HttpError('AVIT filters must be an object');
  const allowed = new Set([
    'riskRating',
    'state',
    'substate',
    'assignmentGroup',
    'source',
    'createdFrom',
    'createdTo',
    'scm',
    'organization',
    'project',
    'repository',
    'branch',
    'findingType',
  ]);
  for (const key of Object.keys(input))
    if (!allowed.has(key)) throw new HttpError(`Unsupported AVIT filter: ${key}`);
  const filters = {};
  for (const key of ['riskRating', 'state', 'substate']) {
    const value = String(input[key] ?? '').trim();
    if (value && !/^\d{1,3}$/.test(value))
      throw new HttpError(`${key} must be a ServiceNow numeric choice value`);
    if (value) filters[key] = value;
  }
  const group = String(input.assignmentGroup ?? '').trim();
  if (group && !/^[0-9a-f]{32}$/i.test(group))
    throw new HttpError('Assignment group must be a 32-character ServiceNow sys_id');
  if (group) filters.assignmentGroup = group.toLowerCase();
  const source = String(input.source ?? '').trim();
  if (source && (source.length > 100 || !/^[\w .()/+-]+$/.test(source)))
    throw new HttpError('Finding source contains unsupported characters');
  if (source) filters.source = source;
  const scm = String(input.scm ?? '')
    .trim()
    .toLowerCase();
  if (scm && !Object.hasOwn(SCM_TOOL_TOKEN, scm))
    throw new HttpError('Source code manager must be github or ado');
  if (scm) filters.scm = scm;
  for (const key of ['organization', 'project', 'repository', 'branch']) {
    const value = String(input[key] ?? '').trim();
    if (value && (value.length > 200 || !/^[\w .@/+-]+$/.test(value)))
      throw new HttpError(`${key} contains unsupported characters`);
    if (value) filters[key] = value;
  }
  if (filters.project && filters.scm !== 'ado')
    throw new HttpError('Project applies only to Azure DevOps');
  const findingType = String(input.findingType ?? '')
    .trim()
    .toLowerCase();
  if (findingType && !FINDING_TYPES.has(findingType))
    throw new HttpError('Finding type must be sast, sca, secrets, or dast');
  if (findingType) filters.findingType = findingType;
  for (const key of ['createdFrom', 'createdTo']) {
    const value = String(input[key] ?? '').trim();
    const parsed = Date.parse(`${value}T00:00:00Z`);
    if (
      value &&
      (!/^\d{4}-\d\d-\d\d$/.test(value) ||
        !Number.isFinite(parsed) ||
        new Date(parsed).toISOString().slice(0, 10) !== value)
    ) {
      throw new HttpError(`${key} must be a valid YYYY-MM-DD date`);
    }
    if (value) filters[key] = value;
  }
  if (filters.createdFrom && filters.createdTo && filters.createdFrom > filters.createdTo) {
    throw new HttpError('Created from must be on or before Created to');
  }
  return filters;
}

function aggregateQuery(filters, columns = {}) {
  const terms = [];
  for (const [key, field] of [
    ['riskRating', 'risk_rating'],
    ['state', 'state'],
    ['substate', 'substate'],
    ['assignmentGroup', 'assignment_group'],
    ['source', 'source'],
  ]) {
    if (filters[key]) terms.push(`${field}=${filters[key]}`);
  }
  // Source-control context: resolved instance columns (aggregateColumns). A requested filter whose column could
  // not be resolved is a hard error, surfaced by fetchAvitAggregate, rather than a silently ignored clause.
  if (filters.scm && columns.scm_tool)
    terms.push(`${columns.scm_tool}LIKE${SCM_TOOL_TOKEN[filters.scm]}`);
  for (const [key, column] of [
    ['organization', columns.organization],
    ['project', columns.project],
    ['repository', columns.repository],
    ['branch', columns.branch],
  ]) {
    if (filters[key]) terms.push(`${column}=${filters[key]}`);
  }
  const findingType = filters.findingType && findingTypeClause(filters.findingType, columns);
  if (findingType) terms.push(findingType);
  if (filters.createdFrom)
    terms.push(`sys_created_on>=javascript:gs.dateGenerate('${filters.createdFrom}','00:00:00')`);
  if (filters.createdTo)
    terms.push(`sys_created_on<=javascript:gs.dateGenerate('${filters.createdTo}','23:59:59')`);
  return terms.join('^');
}

/** Context filter keys that need an instance column resolved before they can be queried. */
const CONTEXT_FILTER_COLUMN = {
  scm: 'scm_tool',
  organization: 'organization',
  project: 'project',
  repository: 'repository',
  branch: 'branch',
  findingType: 'finding_source',
};

function statsCount(result) {
  const count = Number(result?.stats?.count);
  if (!Number.isSafeInteger(count) || count < 0)
    throw new HttpError('ServiceNow returned an invalid AVIT count', 502);
  return count;
}

function statsGroups(result, field) {
  if (!Array.isArray(result))
    throw new HttpError(`ServiceNow returned invalid AVIT ${field} groups`, 502);
  return result.map(row => {
    const group =
      row?.groupby_fields?.find(item => item?.field === field) || row?.groupby_fields?.[0];
    if (!group) throw new HttpError(`ServiceNow omitted an AVIT ${field} group value`, 502);
    const value = String(group.value ?? '').slice(0, 100);
    return {
      key: String(group.display_value || value || '(blank)').slice(0, 100),
      value,
      count: statsCount(row),
    };
  });
}

/** One bounded page for Issue Management, using exactly the summary's validated filters and column mapping. */
async function fetchAvitPage(
  credentials,
  { filters = {}, offset = 0, fetchImpl = fetch, signal } = {},
) {
  const selected = validateAggregateFilters(filters);
  if (!Number.isSafeInteger(offset) || offset < 0) throw new HttpError('Invalid AVIT page offset');
  const token = await accessToken(credentials, fetchImpl, signal);
  const columns = await aggregateColumns(credentials, fetchImpl, signal, token);
  for (const [key, column] of Object.entries(CONTEXT_FILTER_COLUMN)) {
    if (key === 'findingType' && selected.findingType === 'dast') continue;
    if (selected[key] && !columns[column])
      throw new HttpError(
        `This ServiceNow instance did not expose a column for "${CONTEXT_LABELS[column].label}"; that filter is unavailable here`,
        422,
      );
  }
  const fields = [
    ...new Set([
      'sys_id',
      'number',
      'short_description',
      'risk_rating',
      'severity',
      'state',
      'substate',
      'source',
      'sys_updated_on',
      ...Object.values(columns),
    ]),
  ];
  const query = new URLSearchParams({
    sysparm_query: [aggregateQuery(selected, columns), 'ORDERBYsys_id'].filter(Boolean).join('^'),
    sysparm_fields: fields.join(','),
    sysparm_display_value: 'all',
    sysparm_exclude_reference_link: 'true',
    sysparm_suppress_pagination_header: 'false',
    sysparm_limit: String(METRICS_PAGE_SIZE),
    sysparm_offset: String(offset),
  });
  const { data, headers } = await requestJson(
    fetchImpl,
    `${credentials.instance}/api/now/table/${AVIT_TABLE}?${query}`,
    { headers: { Authorization: `Bearer ${token}` } },
    signal,
    true,
    METRICS_PAGE_MAX_BYTES,
    180_000,
  );
  if (!Array.isArray(data?.result) || data.result.length > METRICS_PAGE_SIZE)
    throw new HttpError('ServiceNow returned an invalid AVIT page', 502);
  const items = data.result.map(row => {
    const number = fieldValue(row?.number).toUpperCase(),
      sysId = String(row?.sys_id?.value ?? row?.sys_id ?? '');
    if (!AVIT_PATTERN.test(number) || !SYS_ID_PATTERN.test(sysId))
      throw new HttpError('ServiceNow did not return readable AVIT identifiers', 502);
    return {
      id: sysId,
      number,
      title: fieldValue(row.short_description) || number,
      url: `${credentials.instance}/nav_to.do?uri=${AVIT_TABLE}.do%3Fsys_id%3D${sysId}`,
      riskRating: fieldValue(row.risk_rating),
      state: fieldValue(row.state),
      substate: fieldValue(row.substate),
      source: fieldValue(row.source),
      updatedAt: fieldValue(row.sys_updated_on),
      ...Object.fromEntries(
        ['organization', 'project', 'repository', 'branch'].map(key => [
          key,
          fieldValue(row[columns[key]]),
        ]),
      ),
    };
  });
  const totalHeader = headers?.get?.('x-total-count') || '',
    link = headers?.get?.('link') || '';
  const total = /^\d+$/.test(totalHeader) ? Number(totalHeader) : null;
  if (total === null && !link)
    throw new HttpError(
      'ServiceNow did not return AVIT pagination headers; retry after checking table access.',
      502,
    );
  const hasMore =
    /<[^>]+>\s*;\s*rel="?next"?/i.test(link) ||
    (total !== null && offset + METRICS_PAGE_SIZE < total);
  return {
    items,
    filters: selected,
    nextOffset: hasMore ? offset + METRICS_PAGE_SIZE : null,
    asOf: new Date().toISOString(),
  };
}

async function fetchAvitAggregate(credentials, { filters = {}, fetchImpl = fetch, signal } = {}) {
  const selected = validateAggregateFilters(filters);
  const { instance } = credentials;
  const headers = { Authorization: `Bearer ${await accessToken(credentials, fetchImpl, signal)}` };
  const needsContext = Object.keys(CONTEXT_FILTER_COLUMN).some(key => selected[key]);
  const columns = needsContext ? await aggregateColumns(credentials, fetchImpl, signal) : {};
  for (const [key, contextKey] of Object.entries(CONTEXT_FILTER_COLUMN)) {
    if (key === 'findingType' && selected.findingType === 'dast') continue; // matched on the standard source column
    if (selected[key] && !columns[contextKey]) {
      throw new HttpError(
        `This ServiceNow instance did not expose a column for "${CONTEXT_LABELS[contextKey].label}"; that filter is unavailable here`,
        422,
      );
    }
  }
  const baseQuery = aggregateQuery(selected, columns);
  async function stats(groupBy = '', extra = '') {
    const query = new URLSearchParams({ sysparm_count: 'true', sysparm_display_value: 'all' });
    const encoded = [baseQuery, extra].filter(Boolean).join('^');
    if (encoded) query.set('sysparm_query', encoded);
    if (groupBy) query.set('sysparm_group_by', groupBy);
    const data = await requestJson(
      fetchImpl,
      `${instance}/api/now/stats/${AVIT_TABLE}?${query}`,
      { headers },
      signal,
      false,
      METRICS_PAGE_MAX_BYTES,
      180_000,
    );
    return data?.result;
  }
  const total = statsCount(await stats());
  const unavailable = [];
  async function groups(field, label) {
    try {
      return statsGroups(await stats(field), field);
    } catch (error) {
      if (!signal?.aborted && (error.upstreamStatus === 403 || error.status === 504)) {
        unavailable.push(label);
        return null;
      }
      throw error;
    }
  }
  async function falsePositiveCount() {
    const fpState = process.env.THREATLINT_SNOW_FP_STATE || '3',
      fpSubstate = process.env.THREATLINT_SNOW_FP_SUBSTATE || '3';
    if (
      (selected.state && selected.state !== fpState) ||
      (selected.substate && selected.substate !== fpSubstate)
    )
      return 0;
    try {
      return statsCount(await stats('', `state=${fpState}^substate=${fpSubstate}`));
    } catch (error) {
      if (!signal?.aborted && (error.upstreamStatus === 403 || error.status === 504)) {
        unavailable.push('False positive');
        return null;
      }
      throw error;
    }
  }
  // Independent breakdowns share the overall deadline instead of adding four sequential full-table waits.
  const [riskRating, state, substate, falsePositive] =
    total === 0
      ? [[], [], [], 0]
      : await Promise.all([
          groups('risk_rating', 'Risk rating'),
          groups('state', 'State'),
          groups('substate', 'Substate'),
          falsePositiveCount(),
        ]);
  return {
    source: 'servicenow-avit',
    mode: 'aggregate',
    scope: 'all-readable-avits',
    filters: selected,
    asOf: new Date().toISOString(),
    total,
    falsePositive,
    riskRating,
    state,
    substate,
    limitations: [
      unavailable.length
        ? `${unavailable.join(', ')} unavailable because of field permissions or a request timeout.`
        : '',
      selected.findingType === 'dast'
        ? 'Dynamic (DAST) counts only the Invicti AVITs this ServiceNow account can read; Invicti records are often hidden from OAuth clients.'
        : '',
      'The stored false-positive count uses the configured Closed / False Positive state and substate codes; ServiceNow business rules may clear the substate.',
    ]
      .filter(Boolean)
      .join(' '),
  };
}

const CONTEXT_VALUE_FIELDS = ['organization', 'project', 'repository', 'branch'];
const SUGGESTION_CACHE_MS = 5 * 60_000;
// Type-ahead fires per keystroke: reuse one OAuth token and one label->column map per instance/client for a few
// minutes instead of paying two extra ServiceNow round trips on every suggestion.
const suggestionSessions = new Map();
async function suggestionSession(credentials, fetchImpl, signal, now = Date.now()) {
  const key = `${credentials.instance}\u0000${credentials.clientId}`;
  const cached = suggestionSessions.get(key);
  if (cached && cached.expires > now) return cached;
  const token = await accessToken(credentials, fetchImpl, signal);
  const session = {
    token,
    columns: await aggregateColumns(credentials, fetchImpl, signal, token),
    expires: now + SUGGESTION_CACHE_MS,
  };
  suggestionSessions.set(key, session);
  return session;
}

/** Distinct values of one source-control context column, for type-ahead suggestions. Uses the ServiceNow stats
 *  (group-by) API so individual AVITs are never downloaded, matching the aggregate summary's data promise. The
 *  other filters already chosen (SCM, organization, project, repository) narrow the values, so branch
 *  suggestions are that repository's branches rather than every branch name in the instance. */
async function fetchAvitContextValues(
  credentials,
  { field, q = '', context = {}, fetchImpl = fetch, signal } = {},
) {
  const key = String(field || '').trim();
  if (!CONTEXT_VALUE_FIELDS.includes(key))
    throw new HttpError('Unsupported context field for suggestions');
  const prefix = String(q || '').trim();
  if (prefix && (prefix.length > 200 || !/^[\w .@/+-]+$/.test(prefix)))
    throw new HttpError('Suggestion query contains unsupported characters');
  const narrowing = validateAggregateFilters(
    Object.fromEntries(
      Object.entries(context || {}).filter(
        ([name, value]) => ['scm', ...CONTEXT_VALUE_FIELDS].includes(name) && name !== key && value,
      ),
    ),
  );
  const { token, columns } = await suggestionSession(credentials, fetchImpl, signal);
  const column = columns[key];
  if (!column)
    throw new HttpError(
      `This ServiceNow instance did not expose a column for "${CONTEXT_LABELS[key].label}"; suggestions are unavailable here`,
      422,
    );
  // A narrowing filter whose own column is unresolved is dropped rather than failing the whole suggestion.
  const usable = Object.fromEntries(
    Object.entries(narrowing).filter(([name]) => columns[CONTEXT_FILTER_COLUMN[name]]),
  );
  const clauses = [
    aggregateQuery(usable, columns),
    `${column}ISNOTEMPTY`,
    prefix ? `${column}STARTSWITH${prefix}` : '',
  ];
  const query = new URLSearchParams({
    sysparm_count: 'true',
    sysparm_display_value: 'all',
    sysparm_group_by: column,
    sysparm_query: clauses.filter(Boolean).join('^'),
  });
  let data;
  try {
    data = await requestJson(
      fetchImpl,
      `${credentials.instance}/api/now/stats/${AVIT_TABLE}?${query}`,
      { headers: { Authorization: `Bearer ${token}` } },
      signal,
      false,
      METRICS_PAGE_MAX_BYTES,
    );
  } catch (error) {
    if (error.upstreamStatus === 401)
      suggestionSessions.delete(`${credentials.instance}\u0000${credentials.clientId}`); // expired token: next keystroke re-authenticates
    throw error;
  }
  const seen = new Set();
  const values = [];
  // Most common values first, so the 25 offered are the ones the user most likely means.
  for (const row of statsGroups(data?.result, column).sort((a, b) => b.count - a.count)) {
    const value = row.key;
    if (!value || value === '(blank)' || seen.has(value.toLowerCase())) continue;
    seen.add(value.toLowerCase());
    values.push(value);
    if (values.length >= 25) break;
  }
  return { field: key, values };
}

module.exports = {
  aggregateColumns,
  validateAggregateFilters,
  aggregateQuery,
  fetchAvitPage,
  fetchAvitAggregate,
  fetchAvitContextValues,
};
