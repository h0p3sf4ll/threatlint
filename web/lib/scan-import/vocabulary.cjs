'use strict';

/**
 * The names more than one part of the scan-report import uses: its error type and refusal, the catalog
 * lookup that refuses an unknown source, text clipping and normalising, the severity scale, and the
 * shared limits. It requires only the HTTP error type and the scan-source catalog, so the start-up
 * modules that need a limit or a refusal load nothing else.
 */

const { HttpError } = require('../http.cjs');
const { sourceEntry } = require('../scan-sources.cjs');

const AGENT_ID = 'appsec-fp-reviewer';
const MAX_UPLOAD = 25 * 1024 * 1024;
const BATCH_SIZE = 20;
const TEXT_LIMIT = 4000;
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const NOT_TRIAGED = 'not triaged: no model configured';

class ScanImportError extends HttpError {}
const fail = (message, status = 400) => {
  throw new ScanImportError(message, status);
};
/** The catalog entry for a parsed report's source; a source the catalog does not list is refused, never defaulted. */
const entryFor = source => sourceEntry(source) || fail(`${source} reports are not supported`);
const clip = (value, limit = TEXT_LIMIT) => {
  const text = String(value ?? '').trim();
  return text.length > limit
    ? `${text.slice(0, limit)}\n… [${text.length - limit} characters truncated]`
    : text;
};
const norm = name =>
  String(name)
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');

const stripTags = value =>
  String(value ?? '')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n\s*/g, '\n')
    .trim();
const cweOf = value => {
  const match = /(?:CWE-?)?(\d{1,5})/i.exec(String(value ?? ''));
  return match ? `CWE-${match[1]}` : '';
};
function dateOf(value) {
  const text = String(value ?? '').trim();
  const us = /^(\d{1,2})\/(\d{1,2})\/(\d{4})/.exec(text);
  if (us) return `${us[3]}-${us[1].padStart(2, '0')}-${us[2].padStart(2, '0')}`;
  const iso = /^(\d{4})-(\d{2})-(\d{2})/.exec(text);
  if (iso) return iso[0];
  const date = text ? new Date(text) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toISOString().slice(0, 10) : '';
}

const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((severity, index) => [severity, index]));

module.exports = {
  AGENT_ID,
  MAX_UPLOAD,
  BATCH_SIZE,
  SEVERITIES,
  NOT_TRIAGED,
  ScanImportError,
  fail,
  entryFor,
  clip,
  norm,
  stripTags,
  cweOf,
  dateOf,
  SEVERITY_RANK,
};
