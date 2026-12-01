'use strict';

/**
 * Scoped, read-only AVIT metrics sync: validates the scope, pages every numberIN chunk or filter
 * query up to a creation cutoff, and fails rather than keep a partial snapshot. servicenow.cjs
 * loads this file on first use.
 */

const { HttpError } = require('./http.cjs');
const {
  AVIT_TABLE,
  AVIT_PATTERN,
  METRICS_PAGE_SIZE,
  METRICS_CREATION_LAG_MS,
} = require('./servicenow.cjs');
const { requestJson, accessToken } = require('./servicenow-client.cjs');
const { METRICS_PAGE_MAX_BYTES, chunked, fieldValue } = require('./servicenow-records.cjs');

const METRICS_QUERY_FIELDS = new Set([
  'number',
  'u_repository',
  'repository',
  'u_scm_tool',
  'scanner',
  'source',
  'u_security_finding_source',
  'assignment_group',
  'cmdb_ci',
  'application_release',
  'state',
  'severity',
]);
const METRICS_NARROW_FIELDS = new Set([
  'number',
  'u_repository',
  'repository',
  'u_scm_tool',
  'scanner',
  'source',
  'u_security_finding_source',
  'assignment_group',
  'cmdb_ci',
  'application_release',
]);

/** A deliberately small, literal subset of encoded queries; arbitrary ServiceNow script expressions are excluded. */
function validateMetricsScope(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new HttpError('Choose AVIT numbers or a scoped ServiceNow filter before syncing metrics');
  }
  if (input.type === 'avits') {
    // No count limit: a long list is synced in several numberIN queries.
    const value = Array.isArray(input.avits) ? input.avits.join(' ') : String(input.avits || '');
    const tokens = [
      ...new Set(
        value
          .toUpperCase()
          .split(/[\s,;]+/)
          .filter(Boolean),
      ),
    ];
    if (!tokens.length) throw new HttpError('Enter at least one AVIT number for metrics sync');
    if (tokens.some(number => !AVIT_PATTERN.test(number)))
      throw new HttpError('Every metrics scope number must be AVIT followed by 7 to 15 digits');
    return { type: 'avits', avits: tokens };
  }
  if (input.type === 'query') {
    const query = typeof input.query === 'string' ? input.query.trim() : '';
    if (!query || query.length > 2000)
      throw new HttpError('Enter a scoped ServiceNow filter of at most 2000 characters');
    const clauses = query.split('^');
    if (clauses.length > 8)
      throw new HttpError('Use at most eight AND clauses in the ServiceNow filter');
    let narrow = false;
    const normalized = [];
    for (const clause of clauses) {
      if (/^sys_created_on>=\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(clause)) {
        const date = clause.slice('sys_created_on>='.length);
        if (!Number.isFinite(Date.parse(`${date.replace(' ', 'T')}Z`)))
          throw new HttpError('Use a valid UTC date and time in the ServiceNow filter');
        normalized.push(clause);
        continue;
      }
      const match = /^([a-z][a-z0-9_]*)(=|IN)([A-Za-z0-9._/ ,@+-]{1,300})$/i.exec(clause);
      if (!match || !METRICS_QUERY_FIELDS.has(match[1].toLowerCase()))
        throw new HttpError(
          'Use literal AND filters on supported AVIT fields; scripts, OR, and functions are not allowed',
        );
      const field = match[1].toLowerCase(),
        operator = match[2].toUpperCase(),
        value = match[3];
      if (
        operator === 'IN' &&
        (value.split(',').length > 30 || value.split(',').some(item => !item.trim()))
      ) {
        throw new HttpError('A ServiceNow IN filter may contain at most 30 nonempty values');
      }
      normalized.push(`${field}${operator}${value}`);
      if (METRICS_NARROW_FIELDS.has(field)) narrow = true;
    }
    if (!narrow)
      throw new HttpError(
        'Add a repository, scanner, source, group, application, or AVIT number clause to narrow this filter',
      );
    return { type: 'query', query: normalized.join('^') };
  }
  throw new HttpError('Choose AVIT numbers or a scoped ServiceNow filter before syncing metrics');
}

/** Scoped read-only snapshot for metrics. A failed or oversized sync never replaces the previous snapshot. */
async function fetchAvitMetrics(
  credentials,
  { scope, fetchImpl = fetch, signal, now = Date.now() } = {},
) {
  const validScope = validateMetricsScope(scope);
  const { instance } = credentials;
  const headers = { Authorization: `Bearer ${await accessToken(credentials, fetchImpl, signal)}` };
  // Exclude records created while pagination runs. The one-minute lag also absorbs clock skew.
  const cutoff = new Date(now - METRICS_CREATION_LAG_MS);
  cutoff.setUTCMilliseconds(0);
  const cutoffDate = cutoff.toISOString().slice(0, 10);
  const cutoffTime = cutoff.toISOString().slice(11, 19);
  // A number-list scope is split into numberIN queries of AVIT_QUERY_CHUNK; a filter scope is one query.
  const scopeQueries =
    validScope.type === 'avits'
      ? chunked(validScope.avits).map(chunk => `numberIN${chunk.join(',')}`)
      : [validScope.query];
  const fields = [
    'sys_id',
    'number',
    'short_description',
    'severity',
    'risk_rating',
    'priority',
    'state',
    'substate',
    'source',
    'scanner',
    'rule',
    'sys_created_on',
    'sys_updated_on',
    'first_found',
    'last_found',
    'location',
    'source_file',
    'line_number',
    'application_release',
    'cmdb_ci',
    'u_repository',
    'repository',
    'u_security_finding_source',
  ];
  const items = new Map();
  const numbers = new Set();
  // No row limit: page until ServiceNow reports no next page. The sync timeout bounds a misbehaving instance.
  /** Every page of one scope query, into `items`. */
  async function syncScope(scopeQuery) {
    const cutoffQuery = `${scopeQuery}^sys_created_on<=javascript:gs.dateGenerate('${cutoffDate}','${cutoffTime}')^ORDERBYsys_id`;
    let firstTotal = null;
    for (let offset = 0; ; offset += METRICS_PAGE_SIZE) {
      const query = new URLSearchParams({
        sysparm_query: cutoffQuery,
        sysparm_fields: fields.join(','),
        sysparm_display_value: 'all',
        sysparm_exclude_reference_link: 'true',
        sysparm_suppress_pagination_header: 'false',
        sysparm_limit: String(METRICS_PAGE_SIZE),
        sysparm_offset: String(offset),
      });
      const { data, headers: responseHeaders } = await requestJson(
        fetchImpl,
        `${instance}/api/now/table/${AVIT_TABLE}?${query}`,
        { headers },
        signal,
        true,
        METRICS_PAGE_MAX_BYTES,
      );
      if (!Array.isArray(data?.result))
        throw new HttpError('ServiceNow returned an invalid AVIT list', 502);
      const rows = data.result;
      for (const row of rows) {
        const number = fieldValue(row?.number).toUpperCase();
        const sysId = fieldValue(row?.sys_id?.value ?? row?.sys_id);
        if (!AVIT_PATTERN.test(number) || !/^[0-9a-f]{32}$/i.test(sysId)) {
          throw new HttpError(
            'ServiceNow did not return a readable AVIT number and sys_id for every row. Check table field access.',
            502,
          );
        }
        const created = fieldValue(row?.sys_created_on?.value ?? row?.sys_created_on);
        const createdAt = Date.parse(
          /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(created)
            ? `${created.replace(' ', 'T')}Z`
            : created,
        );
        if (!Number.isFinite(createdAt) || createdAt > cutoff.getTime()) {
          throw new HttpError(
            'ServiceNow did not apply the AVIT creation cutoff or hid sys_created_on; metrics were not updated.',
            502,
          );
        }
        if (items.has(sysId) || numbers.has(number))
          throw new HttpError('ServiceNow AVIT pages changed during metrics sync; retry', 409);
        numbers.add(number);
        items.set(sysId, {
          id: number,
          sysId,
          fields: Object.fromEntries(
            fields.filter(name => row?.[name] !== undefined).map(name => [name, row[name]]),
          ),
        });
      }
      // The Table API applies page limits before ACL filtering. A short visible page is not the end.
      const link = responseHeaders?.get?.('link') || '';
      const totalHeader = responseHeaders?.get?.('x-total-count') || '';
      const total = /^\d+$/.test(totalHeader) ? Number(totalHeader) : null;
      if (!link && total === null)
        throw new HttpError(
          'ServiceNow did not return AVIT pagination headers; metrics were not updated.',
          502,
        );
      if (total !== null && firstTotal !== null && total !== firstTotal)
        throw new HttpError('ServiceNow AVIT count changed during metrics sync; retry', 409);
      if (total !== null) firstTotal = total;
      const hasNext =
        /<[^>]+>\s*;\s*rel="?next"?/i.test(link) ||
        (total !== null && offset + METRICS_PAGE_SIZE < total);
      if (!hasNext) break;
    }
  }
  for (const scopeQuery of scopeQueries) await syncScope(scopeQuery);
  if (validScope.type === 'avits' && !items.size)
    throw new HttpError(
      'No scoped AVITs were readable. Check the numbers and ServiceNow table access.',
      404,
    );
  return { items: [...items.values()], createdThrough: cutoff.toISOString(), scope: validScope };
}

module.exports = { validateMetricsScope, fetchAvitMetrics };
