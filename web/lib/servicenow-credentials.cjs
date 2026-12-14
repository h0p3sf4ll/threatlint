'use strict';

/**
 * ServiceNow credentials: the instance URL the client secret may be sent to, the client ID and
 * secret from the request or saved settings, and the Parameter Store references that hold them.
 * servicenow.cjs re-exports these functions and loads this file on first use.
 */

const { HttpError } = require('./http.cjs');
const {
  ServiceNowStepError,
  SETTINGS,
  webWorker,
  serverSetting,
  ATTACH_BY_HAND,
} = require('./servicenow-client.cjs');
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
      webWorker()
        ? `${host} is not a ServiceNow host. Use the instance's https://<instance>.service-now.com URL, or ${serverSetting('THREATLINT_SNOW_ALLOWED_HOSTS', host, { add: true })}.`
        : `${host} is not a ServiceNow host. Add custom instance domains to THREATLINT_SNOW_ALLOWED_HOSTS.`,
    );
  }
  return url.origin;
}

/**
 * Where to add the client ID and secret, ending with its full stop; with `upload` (an upload to a
 * record), also when to retry. A web profile worker cannot sign in to AWS (aws-parameters.cjs refuses
 * it there), so it is not sent to Parameter Store. There the connection belongs to the member's own
 * profile and saving it needs the administrator role: no one can save it for another member, so a
 * member without that role (an analyst, the role that imports scans) is told to ask an administrator
 * of their company for the role, and for an upload also how to attach the report by hand meanwhile.
 */
function missingCredentialsRemedy({ upload = false } = {}) {
  const role =
    'Saving it needs the administrator role and connects only your own profile; no one can save it for another member';
  if (webWorker())
    return upload
      ? `Connect ServiceNow for your profile in ${SETTINGS}, then retry. ${role}. Without that role, ask an administrator of your company to give it to you, or ${ATTACH_BY_HAND}.`
      : `Connect ServiceNow for your profile in ${SETTINGS}. ${role}. Without that role, ask an administrator of your company to give it to you.`;
  const remedy =
    'Add the ServiceNow client ID and secret in Settings. They are in AWS Parameter Store; sign in through SSO to request access.';
  return upload ? remedy.replace(/\.$/, ', then retry.') : remedy;
}

/** The credentials step of an upload to `record`: ServiceNow is not connected for this profile. */
function notConnected(record, remedy) {
  return new ServiceNowStepError({
    record,
    step: 'credentials',
    status: 400,
    what: 'ServiceNow is not connected for this profile',
    remedy,
  });
}

/**
 * Credentials from the request, with any field left empty taken from the saved Threatlint config.
 * With options.record (the AVIT, ISST or SCTASK an upload is for), a missing or unusable connection is
 * a ServiceNowStepError of the credentials step that names that record.
 */
function validateCredentials(value, { record } = {}) {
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
    if (record)
      throw notConnected(
        record,
        `No client ID and secret are saved. ${missingCredentialsRemedy({ upload: true })}`,
      );
    throw new HttpError(missingCredentialsRemedy());
  }
  let instance;
  try {
    instance = validateInstanceUrl(credentials.instance);
  } catch (error) {
    if (record) throw notConnected(record, `${error.message.replace(/\.?$/, '.')} Then retry.`);
    throw error;
  }
  return { instance, clientId: clientId.trim(), clientSecret: clientSecret.trim() };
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
