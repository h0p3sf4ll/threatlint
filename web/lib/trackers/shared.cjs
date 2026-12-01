'use strict';

/**
 * What the Issue-management facade (../issue-trackers.cjs) and more than one tracker adapter share: the
 * page size and the text, input and path-segment helpers. A helper only one adapter uses lives in that
 * adapter's file.
 */
const { HttpError } = require('../http.cjs');

const PAGE_SIZE = 100;
const ORGANIZATION = /^[A-Za-z0-9][A-Za-z0-9-]{0,49}$/;

/** Clips provider text and strips control characters: ticket text stays data, never markup or prompts. */
function text(value, max = 300) {
  return String(value ?? '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .slice(0, max);
}
function input(value, label, max = 200, optional = false) {
  if (optional && (value === undefined || value === '')) return '';
  if (
    typeof value !== 'string' ||
    !value.trim() ||
    value.length > max ||
    /[\p{Cc}\p{Cf}]/u.test(value)
  )
    throw new HttpError(`Enter a valid ${label}`);
  return value.trim();
}
function segment(value) {
  return encodeURIComponent(value);
}

module.exports = { PAGE_SIZE, ORGANIZATION, text, input, segment };
