'use strict';

/**
 * The names more than one part of the scan-report import uses: its error type and refusal, the catalog
 * lookup that refuses an unknown source, text clipping and normalising, the severity scale, the shared
 * limits, and the loader that brings a stage in on first use. It requires only the HTTP error type and
 * the scan-source catalog, so the start-up modules that need a limit or a refusal load nothing else.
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

/** What a request, a job and scan-imports.json say when a scan-import module cannot be loaded. */
const STAGE_UNAVAILABLE =
  'The scan import could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';

/**
 * A loader that requires a scan-import module on its first call and returns the same exports after
 * that, so the stages load with the first upload, job or post, not with the Workbench. A failed load
 * carries absolute paths and a require stack, so it maps to STAGE_UNAVAILABLE (500), and the next call
 * tries again. Callers pass a string-literal require, so it resolves from web/lib and the packaged
 * require closure still sees it.
 */
function onFirstUse(load) {
  let loaded;
  return () => {
    if (loaded) return loaded;
    try {
      loaded = load();
    } catch {
      fail(STAGE_UNAVAILABLE, 500);
    }
    return loaded;
  };
}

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
  onFirstUse,
};
