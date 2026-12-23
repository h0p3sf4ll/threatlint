'use strict';

/**
 * The settings of an organization that are not a connection: their names, the words of their form and
 * what each accepts. The database (0005) holds the same names and checks only size and type.
 *
 *   ORGANIZATION_SETTINGS   [{ name, label, note?, placeholder?, type: 'text'|'list'|'select', options? }]
 *   checkedSetting(name, value)  the value to save: a text, for a list its texts, or null to clear it
 */
const { HttpError } = require('../http.cjs');
const { SETTINGS: PATTERNS } = require('../org-config.cjs');
const { frozen } = require('../trackers/shared.cjs');

const MODEL = /^[A-Za-z0-9][\w.:/@-]{0,199}$/;
const DOMAIN = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const MAX_MODELS = 100;
const MAX_FOOTER = 500;

const matches = pattern => text => pattern.test(text);
function isHttps(text) {
  try {
    const url = new URL(text);
    return url.protocol === 'https:' && !url.username && !url.password;
  } catch {
    return false;
  }
}
const isFooter = text => text.length <= MAX_FOOTER && !/\p{Cc}/u.test(text);

const ENTRIES = frozen([
  {
    accepts: matches(MODEL),
    shown: { name: 'scan_model', label: 'Model for security scans', type: 'text' },
  },
  {
    accepts: matches(MODEL),
    shown: { name: 'general_model', label: 'Model for everything else', type: 'text' },
  },
  {
    accepts: matches(MODEL),
    shown: {
      name: 'allowed_models',
      label: 'Allowed models',
      note: 'One model on each line. Leave it empty to allow every model.',
      type: 'list',
    },
  },
  {
    accepts: matches(PATTERNS.awsStartUrl),
    shown: {
      name: 'aws_start_url',
      label: 'AWS access portal',
      placeholder: 'https://example.awsapps.com/start',
      type: 'text',
    },
  },
  {
    accepts: matches(PATTERNS.awsSsoRegion),
    shown: {
      name: 'aws_sso_region',
      label: 'Region of the access portal',
      placeholder: 'us-east-1',
      type: 'text',
    },
  },
  {
    accepts: matches(PATTERNS.awsRegion),
    shown: { name: 'aws_region', label: 'AWS region', placeholder: 'us-east-1', type: 'text' },
  },
  {
    accepts: matches(PATTERNS.awsAccountId),
    shown: {
      name: 'aws_account_id',
      label: 'AWS account',
      placeholder: '123456789012',
      type: 'text',
    },
  },
  {
    accepts: matches(PATTERNS.awsRole),
    shown: { name: 'aws_role', label: 'AWS role', type: 'text' },
  },
  {
    accepts: isHttps,
    shown: {
      name: 'sso_url',
      label: 'Company sign-in page',
      placeholder: 'https://sso.example.com',
      type: 'text',
    },
  },
  {
    accepts: isFooter,
    shown: { name: 'report_footer', label: 'Footer of reports', type: 'text' },
  },
  {
    accepts: matches(DOMAIN),
    shown: {
      name: 'email_domain',
      label: 'Email domain',
      placeholder: 'example.com',
      type: 'text',
    },
  },
  {
    accepts: matches(/^(?:on|off)$/),
    shown: {
      name: 'secret_validation',
      label: 'Check found secrets with their service',
      type: 'select',
      options: [
        { value: 'on', label: 'Yes' },
        { value: 'off', label: 'No' },
      ],
    },
  },
]);
const ORGANIZATION_SETTINGS = Object.freeze(ENTRIES.map(entry => entry.shown));

function checkedSetting(name, value) {
  const entry = ENTRIES.find(({ shown }) => shown.name === name);
  if (!entry) throw new HttpError('Choose a setting from the list.');
  const { label, type } = entry.shown;
  const isList = type === 'list';
  if (value !== null && (isList ? !Array.isArray(value) : typeof value !== 'string'))
    throw new HttpError(`Enter a valid value for “${label}”.`);
  const texts = [value ?? []].flat();
  if (texts.some(text => typeof text !== 'string'))
    throw new HttpError(`Enter a valid value for “${label}”.`);
  const typed = [...new Set(texts.map(text => text.trim()).filter(Boolean))];
  if (typed.length > MAX_MODELS)
    throw new HttpError(`“${label}” can have at most ${MAX_MODELS} entries.`);
  if (!typed.every(entry.accepts)) throw new HttpError(`Enter a valid value for “${label}”.`);
  if (!typed.length) return null;
  return isList ? typed : typed[0];
}

module.exports = { ORGANIZATION_SETTINGS, checkedSetting };
