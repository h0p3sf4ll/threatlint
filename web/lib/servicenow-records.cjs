'use strict';

/**
 * ServiceNow record vocabulary: pure helpers that read AVIT numbers, field values, reference links
 * and report file names. No request is sent from here. servicenow.cjs owns the exported constants
 * (it loads at start-up) and loads this file on first use.
 */

const { HttpError } = require('./http.cjs');
const { AVIT_PATTERN, AVIT_QUERY_CHUNK, METRICS_PAGE_SIZE } = require('./servicenow.cjs');

const chunked = (values, size = AVIT_QUERY_CHUNK) =>
  Array.from({ length: Math.ceil(values.length / size) }, (_, index) =>
    values.slice(index * size, (index + 1) * size),
  );
const METRICS_PAGE_MAX_BYTES = 8 * 1024 * 1024;
const SYS_ID_PATTERN = /^[0-9a-f]{32}$/;
const MAX_FIELD_CHARS = 4000;
const KEPT_SYSTEM_FIELDS = new Set(['sys_id', 'sys_created_on', 'sys_updated_on']);
const SCM_FIELDS = { tool: ['u_scm_tool', 'scm_tool'], repository: ['u_repository', 'repository'] };

// AVR Closed state / substate for a false positive. The OAuth client cannot read sys_choice, so the values are
// fixed; THREATLINT_SNOW_FP_STATE / _SUBSTATE override them. Read on every call, never cached.
function falsePositiveCodes(env = process.env) {
  return {
    state: env.THREATLINT_SNOW_FP_STATE || '3',
    substate: env.THREATLINT_SNOW_FP_SUBSTATE || '3',
  };
}

/**
 * What a Table API page's headers say about the next one: the link header, the x-total-count total
 * (null unless a whole number), and whether another page follows. The Table API applies page limits
 * before ACL filtering, so a short visible page is not the end.
 */
function paginationState(headers, offset, pageSize = METRICS_PAGE_SIZE) {
  const link = headers?.get?.('link') || '';
  const totalHeader = headers?.get?.('x-total-count') || '';
  const total = /^\d+$/.test(totalHeader) ? Number(totalHeader) : null;
  const hasNext =
    /<[^>]+>\s*;\s*rel="?next"?/i.test(link) || (total !== null && offset + pageSize < total);
  return { link, total, hasNext };
}

function parseAvitNumbers(value) {
  const text = Array.isArray(value) ? value.join(' ') : String(value ?? '');
  // No count limit; the request body limit is the only size bound.
  const tokens = text
    .toUpperCase()
    .split(/[\s,;]+/)
    .filter(Boolean);
  const invalid = tokens.filter(token => !AVIT_PATTERN.test(token));
  if (invalid.length)
    throw new HttpError(
      `Not an AVIT number: ${invalid.slice(0, 5).join(', ')} (expected AVIT followed by 7 to 15 digits, e.g. AVIT000000095938462 or AVIT0042599)`,
    );
  const numbers = [...new Set(tokens)];
  if (!numbers.length) throw new HttpError('Enter at least one AVIT number');
  return numbers;
}

function fieldValue(raw) {
  const value = raw && typeof raw === 'object' ? raw.display_value || raw.value || '' : (raw ?? '');
  return String(value).trim().slice(0, MAX_FIELD_CHARS);
}

function flatten(record) {
  const fields = {};
  for (const [name, raw] of Object.entries(record || {})) {
    if (name.startsWith('sys_') && !KEPT_SYSTEM_FIELDS.has(name)) continue;
    const value = fieldValue(raw);
    if (value) fields[name] = value;
  }
  return fields;
}

function referenceUrl(instance, raw) {
  if (!raw || typeof raw !== 'object' || typeof raw.link !== 'string') return null;
  let url;
  try {
    url = new URL(raw.link);
  } catch {
    return null;
  }
  if (url.origin !== instance || !url.pathname.startsWith('/api/now/table/')) return null;
  return `${instance}${url.pathname}?sysparm_display_value=true&sysparm_exclude_reference_link=true`;
}

/** True when the AVIT is in the AVR CodeSecurity view (SAST, SCA, and Secrets sources all qualify). */
function isCodeSecurity(item) {
  if (item.inView != null) return item.inView;
  const has = names => names.some(name => item.fields?.[name]);
  return has(SCM_FIELDS.tool) && has(SCM_FIELDS.repository);
}

const ONE_PAGER_PREFIX = '[ONE PAGER SUMMARY] ';
const escapeRegExp = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Every Threatlint report file for one AVIT or ticket number: AVIT reports ({AVIT}-threatlint-fp-review[-<timestamp>].pdf|.docx),
 * Workbench reviews ({number}-threatlint-review-<fingerprint>.pdf|.docx|.md), and the one-page summary of either.
 * Matches report_family in src/threatlint/servicenow_report_names.py.
 */
function reportFamily(number) {
  const stem = `${escapeRegExp(number)}-threatlint-(?:fp-review(?:-\\d{8}T\\d{12}Z)?|review-[0-9a-f]{20})`;
  return new RegExp(
    `^(?:${stem}\\.(?:pdf|docx|md)|${escapeRegExp(ONE_PAGER_PREFIX)}${stem}\\.pdf)$`,
  );
}

module.exports = {
  paginationState,
  falsePositiveCodes,
  METRICS_PAGE_MAX_BYTES,
  SYS_ID_PATTERN,
  chunked,
  fieldValue,
  flatten,
  referenceUrl,
  parseAvitNumbers,
  isCodeSecurity,
  reportFamily,
};
