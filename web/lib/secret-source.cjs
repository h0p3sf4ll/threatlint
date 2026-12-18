'use strict';

/**
 * Where a connect form's secret comes from: the value the user typed, or one AWS Parameter Store
 * reference that the server reads with the user's own AWS session. A body sends either `<field>` or
 * `<field>Parameter: { parameter, profile?, region? }`, never both. The decrypted value goes back to
 * the caller only: it is never returned to the browser, saved here or logged, and an AWS failure
 * answers a fixed sentence without AWS output. Parameter Store is local only: a hosted profile worker
 * and the gateway have no AWS session, so they refuse a reference with a fixed 400.
 */

const { HttpError, loadOnFirstUse } = require('./http.cjs');

// parameter-store.cjs runs the AWS CLI, so it loads on the first reference, not at start-up. Its
// patterns are the ones the CLI shares (src/threatlint/parameter_store.py); they are not copied here.
const PARAMETER_STORE_UNAVAILABLE =
  'Parameter Store support could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';
const parameterStore = loadOnFirstUse(
  () => require('./parameter-store.cjs'),
  () => new HttpError(PARAMETER_STORE_UNAVAILABLE, 500),
);
const HOSTED_REFUSAL =
  'AWS Parameter Store is available in the desktop app. Enter the secret instead.';
const MAX_SECRET = 32768;

/** `{ parameter, profile, region }` with each value checked; an empty profile or region is left out. */
function reference(raw, patterns) {
  if (
    !raw ||
    typeof raw !== 'object' ||
    Array.isArray(raw) ||
    Object.keys(raw).some(key => !['parameter', 'profile', 'region'].includes(key))
  )
    throw new HttpError('Enter the Parameter Store name or SSM parameter ARN.');
  const { parameter, profile = '', region = '' } = raw;
  if (
    typeof parameter !== 'string' ||
    parameter.length > 2048 ||
    !patterns.PARAMETER_NAME.test(parameter)
  )
    throw new HttpError('Enter the Parameter Store name or SSM parameter ARN.');
  if (typeof profile !== 'string' || (profile && !patterns.PROFILE_NAME.test(profile)))
    throw new HttpError('Enter a valid AWS profile name.');
  if (typeof region !== 'string' || (region && !patterns.REGION_NAME.test(region)))
    throw new HttpError('Enter a valid AWS region.');
  return { parameter, ...(profile ? { profile } : {}), ...(region ? { region } : {}) };
}

/**
 * The secret string for exactly one of a typed `value` or a Parameter Store `parameter`. `hosted`
 * (the gateway) and THREATLINT_PROFILE_WORKER=1 (a hosted profile worker) refuse a reference.
 * `readParameters` is a test seam; the real reader is parameter-store.cjs.
 */
async function resolveSecret(
  { value, parameter } = {},
  { hosted = false, env = process.env, readParameters } = {},
) {
  if (value !== undefined && parameter !== undefined)
    throw new HttpError('Enter the secret or choose its Parameter Store reference, not both.');
  if (value === undefined && parameter === undefined)
    throw new HttpError('Enter the secret or choose its Parameter Store reference.');
  if (value !== undefined) {
    if (typeof value !== 'string' || !value) throw new HttpError('Enter the secret.');
    return value;
  }
  if (hosted === true || env.THREATLINT_PROFILE_WORKER === '1')
    throw new HttpError(HOSTED_REFUSAL, 400);
  const store = parameterStore();
  const { parameter: name, ...options } = reference(parameter, store);
  let secret;
  try {
    secret = (await (readParameters || store.readParameters)([name], options))[name];
  } catch (error) {
    if (error instanceof HttpError && error.status === 500) throw error;
    secret = undefined;
  }
  if (typeof secret !== 'string' || !secret.trim() || secret.length > MAX_SECRET)
    throw new HttpError(
      `AWS Parameter Store could not read ${name}. Sign in with your AWS profile and try again.`,
      502,
    );
  return secret.trim();
}

/**
 * The secret a request body sends for `field`: its typed value or its `<field>Parameter` reference,
 * resolved. null when it sends neither (an empty or blank value counts as none), so the caller keeps
 * the saved secret, as the masked field promises.
 */
async function secretFromBody(body, field, options) {
  const value = body?.[field],
    parameter = body?.[`${field}Parameter`];
  const typed = typeof value === 'string' && value.trim() !== '';
  if (!typed && (parameter === undefined || parameter === null)) return null;
  return resolveSecret(
    {
      ...(typed ? { value } : {}),
      ...(parameter === undefined || parameter === null ? {} : { parameter }),
    },
    options,
  );
}

module.exports = { resolveSecret, secretFromBody, HOSTED_REFUSAL };
