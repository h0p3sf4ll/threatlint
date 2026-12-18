'use strict';

/**
 * AWS Systems Manager Parameter Store reads through the local AWS CLI and the user's own
 * SSO-derived credentials. Mirrors src/threatlint/parameter_store.py. servicenow.cjs re-exports
 * readParameters and loads this file on first use.
 */

const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { HttpError } = require('./http.cjs');
const { ENV: ORG_ENV, orgValue } = require('./org-config.cjs');

const execFileAsync = promisify(execFile);
const DEFAULT_AWS_REGION = 'us-west-2';
// Keep accepted references, profiles and regions in step with src/threatlint/parameter_store.py
// (tests/test_parameter_store_invariants.py). secret-source.cjs and aws-login.cjs use these too.
const PARAMETER_NAME =
  /^(?:[A-Za-z0-9_./][A-Za-z0-9_./-]*|arn:aws(?:-[a-z]+)*:ssm:[a-z0-9-]+:\d{12}:parameter\/[A-Za-z0-9_./-]+)$/;
const PROFILE_NAME = /^[\w.@+][\w.@+-]{0,127}$/;
const REGION_NAME = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)+-\d+$/;
const AWS_TIMEOUT_MS = 60_000;

function awsRegion() {
  const region = orgValue('awsRegion') || DEFAULT_AWS_REGION;
  if (!REGION_NAME.test(region))
    throw new HttpError(`Invalid AWS region. Set ${ORG_ENV.awsRegion} to a valid region.`, 412);
  return region;
}

/** Decrypted Parameter Store values by name, via the local AWS CLI and the user's own SSO-derived credentials. */
async function readParameters(
  names,
  { profile = orgValue('awsProfile') || undefined, region = awsRegion() } = {},
) {
  if (typeof region !== 'string' || !REGION_NAME.test(region))
    throw new HttpError('Invalid AWS region');
  if (
    !Array.isArray(names) ||
    !names.length ||
    names.some(
      name =>
        typeof name !== 'string' ||
        name.length > 2048 ||
        name !== name.trim() ||
        !PARAMETER_NAME.test(name),
    )
  ) {
    throw new HttpError(
      'Invalid Parameter Store name. Supply a parameter name, path, or SSM parameter ARN.',
    );
  }
  if (profile != null && (typeof profile !== 'string' || !PROFILE_NAME.test(profile)))
    throw new HttpError('Invalid AWS profile name');
  const args = [
    'ssm',
    'get-parameters',
    '--names',
    ...names,
    '--with-decryption',
    '--region',
    region,
    '--output',
    'json',
    ...(profile ? ['--profile', profile] : []),
  ];
  let stdout;
  try {
    ({ stdout } = await execFileAsync('aws', args, {
      timeout: AWS_TIMEOUT_MS,
      maxBuffer: 1024 * 1024,
      windowsHide: true,
    }));
  } catch (error) {
    if (error.code === 'ENOENT')
      throw new HttpError(
        'The AWS CLI is not installed. Sign in through SSO and copy the values from the Parameter Store console instead.',
        503,
      );
    throw new HttpError(
      'Parameter Store access failed. Sign in through AWS SSO, check the profile and region, and request SSM/KMS read access if needed.',
      403,
    );
  }
  try {
    const items = JSON.parse(stdout).Parameters || [];
    return Object.fromEntries(
      names.flatMap(name => {
        const item = items.find(value => value.Name === name || value.ARN === name);
        return item ? [[name, item.Value]] : [];
      }),
    );
  } catch {
    throw new HttpError('Unexpected AWS CLI response from Parameter Store', 502);
  }
}

module.exports = { awsRegion, readParameters, PARAMETER_NAME, PROFILE_NAME, REGION_NAME };
