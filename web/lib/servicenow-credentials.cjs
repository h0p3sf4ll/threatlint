'use strict';

/**
 * ServiceNow credentials: the instance URL the client secret may be sent to, the client ID and
 * secret from the request or saved settings, and the Parameter Store references that hold them.
 * servicenow.cjs re-exports these functions and loads this file on first use.
 */

const { HttpError } = require('./http.cjs');
const { readServiceNow } = require('./threatlint-config.cjs');
const { ENV: ORG_ENV, orgValue } = require('./org-config.cjs');
const { awsRegion, readParameters } = require('./parameter-store.cjs');

const SERVICENOW_DOMAINS = ['.service-now.com', '.servicenowservices.com'];

// Organization-specific values come from the environment or ~/.threatlint/org.json (see org-config.cjs); none are built in.
function access() {
  const region = awsRegion();
  return {
    ssoUrl: orgValue('ssoUrl'),
    parameterStoreUrl: `https://${region}.console.aws.amazon.com/systems-manager/parameters/?region=${region}&tab=Table`,
    region,
    clientIdParameter: orgValue('snowClientIdParameter'),
    clientSecretParameter: orgValue('snowClientSecretParameter'),
    semgrepTokenParameter: orgValue('semgrepTokenParameter'),
  };
}

/** HTTPS origin of a ServiceNow-hosted (or explicitly allowed) instance; the client secret is sent there. */
function validateInstanceUrl(value) {
  let url;
  try {
    url = new URL(String(value || '').trim());
  } catch {
    throw new HttpError('Enter the HTTPS ServiceNow instance URL in Settings');
  }
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !['', '/'].includes(url.pathname)
  ) {
    throw new HttpError(
      'Use the HTTPS ServiceNow instance URL, e.g. https://<instance>.service-now.com',
    );
  }
  const host = url.hostname.toLowerCase();
  const extra = new Set(
    (process.env.THREATLINT_SNOW_ALLOWED_HOSTS || '')
      .split(',')
      .map(item => item.trim().toLowerCase())
      .filter(Boolean),
  );
  if (!extra.has(host) && !SERVICENOW_DOMAINS.some(domain => host.endsWith(domain))) {
    throw new HttpError(
      `${host} is not a ServiceNow host. Add custom instance domains to THREATLINT_SNOW_ALLOWED_HOSTS.`,
    );
  }
  return url.origin;
}

/** Credentials from the request, with any field left empty taken from the saved Threatlint config. */
function validateCredentials(value) {
  const sent = value && typeof value === 'object' ? value : {};
  const saved = readServiceNow();
  const pick = name => (typeof sent[name] === 'string' && sent[name].trim()) || saved[name];
  const credentials = {
    instance: pick('instance') || orgValue('snowInstance'),
    clientId: pick('clientId'),
    clientSecret: pick('clientSecret'),
  };
  const { clientId, clientSecret } = credentials;
  if (
    typeof clientId !== 'string' ||
    !clientId.trim() ||
    typeof clientSecret !== 'string' ||
    !clientSecret.trim() ||
    clientId.length > 500 ||
    clientSecret.length > 2000
  ) {
    throw new HttpError(
      'Add the ServiceNow client ID and secret in Settings. They are in AWS Parameter Store; sign in through SSO to request access.',
    );
  }
  return {
    instance: validateInstanceUrl(credentials.instance),
    clientId: clientId.trim(),
    clientSecret: clientSecret.trim(),
  };
}

/** Client ID and secret via the local AWS CLI and the user's own SSO-derived credentials. */
async function readParameterStore({ profile } = {}) {
  const { clientIdParameter: idName, clientSecretParameter: secretName } = access();
  if (!idName || !secretName)
    throw new HttpError(
      `No ServiceNow Parameter Store names are configured. Set ${ORG_ENV.snowClientIdParameter} and ${ORG_ENV.snowClientSecretParameter} (or ~/.threatlint/org.json), or enter the client ID and secret here.`,
      412,
    );
  const values = await readParameters([idName, secretName], { profile });
  if (!values[idName] || !values[secretName])
    throw new HttpError(
      'Your AWS identity cannot read both ServiceNow parameters. Request access through SSO.',
      403,
    );
  return { clientId: values[idName], clientSecret: values[secretName] };
}

module.exports = { access, validateInstanceUrl, validateCredentials, readParameterStore };
