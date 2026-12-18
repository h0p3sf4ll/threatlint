'use strict';

/**
 * Native AWS IAM Identity Center sign-in and Parameter Store reads for the desktop runner.
 *
 * This replaces the AWS CLI and Python round trip for the common case: one browser approval
 * (OIDC device authorization), short-lived role credentials, then SSM GetParameters. Nothing is
 * written to ~/.aws and nothing is persisted: the access token and role credentials live in this
 * process only. The AWS CLI path in parameter-store.cjs stays available for existing profiles.
 */

const { HttpError } = require('./http.cjs');

const GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const REGION = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)+-\d+$/;
const START_URL = /^https:\/\/[a-z0-9-]+\.(?:awsapps\.com|app\.aws)\/start\/?$/i;
const PARAMETER =
  /^(?:[A-Za-z0-9_./][A-Za-z0-9_./-]*|arn:aws(?:-[a-z]+)*:ssm:[a-z0-9-]+:\d{12}:parameter\/[A-Za-z0-9_./-]+)$/;

const sleep = (ms, signal) =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('cancelled'));
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('cancelled'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });

function loadSdk() {
  return {
    oidc: require('@aws-sdk/client-sso-oidc'),
    sso: require('@aws-sdk/client-sso'),
    ssm: require('@aws-sdk/client-ssm'),
  };
}

function validPortal({ startUrl, ssoRegion }) {
  if (!START_URL.test(startUrl || '') || !REGION.test(ssoRegion || ''))
    throw new HttpError('The company AWS sign-in settings are incomplete or invalid.', 412);
}

/**
 * Device authorization. Calls onVerification({ url, userCode }) once the browser step is ready,
 * then resolves with { accessToken, expiresAt } after the user approves, or rejects on cancel/expiry.
 */
async function signIn({ startUrl, ssoRegion }, { onVerification, signal, sdk = loadSdk() } = {}) {
  validPortal({ startUrl, ssoRegion });
  const client = new sdk.oidc.SSOOIDCClient({ region: ssoRegion });
  const registered = await client.send(
    new sdk.oidc.RegisterClientCommand({ clientName: 'threatlint-desktop', clientType: 'public' }),
    { abortSignal: signal },
  );
  const device = await client.send(
    new sdk.oidc.StartDeviceAuthorizationCommand({
      clientId: registered.clientId,
      clientSecret: registered.clientSecret,
      startUrl,
    }),
    { abortSignal: signal },
  );
  onVerification?.({
    url: device.verificationUriComplete || device.verificationUri,
    userCode: device.userCode,
  });
  let interval = Math.max(1, device.interval || 5);
  const deadline = Date.now() + Math.min(device.expiresIn || 600, 600) * 1000;
  while (Date.now() < deadline) {
    await sleep(interval * 1000, signal);
    try {
      const token = await client.send(
        new sdk.oidc.CreateTokenCommand({
          clientId: registered.clientId,
          clientSecret: registered.clientSecret,
          grantType: GRANT,
          deviceCode: device.deviceCode,
        }),
        { abortSignal: signal },
      );
      return {
        accessToken: token.accessToken,
        expiresAt: Date.now() + (token.expiresIn || 3600) * 1000,
      };
    } catch (error) {
      if (error?.name === 'AuthorizationPendingException') continue;
      if (error?.name === 'SlowDownException') {
        interval += 5;
        continue;
      }
      throw error;
    }
  }
  throw new Error('sign-in expired');
}

/**
 * The account and role to use. An administrator normally supplies both; otherwise a person with exactly
 * one account and one role needs nothing more. Anything ambiguous asks for the administrator's setup.
 */
async function chooseRole({ ssoRegion, accountId, role }, accessToken, { sdk = loadSdk() } = {}) {
  if (accountId && role) return { accountId, role };
  const client = new sdk.sso.SSOClient({ region: ssoRegion });
  let account = accountId;
  if (!account) {
    const { accountList = [] } = await client.send(
      new sdk.sso.ListAccountsCommand({ accessToken }),
    );
    if (accountList.length !== 1)
      throw new HttpError(
        'Your sign-in has access to more than one AWS account. Ask your administrator for the Threatlint setup code.',
        412,
      );
    account = accountList[0].accountId;
  }
  const { roleList = [] } = await client.send(
    new sdk.sso.ListAccountRolesCommand({ accessToken, accountId: account }),
  );
  const chosen = role || (roleList.length === 1 ? roleList[0].roleName : '');
  if (!chosen)
    throw new HttpError(
      'Your sign-in has more than one AWS role. Ask your administrator for the Threatlint setup code.',
      412,
    );
  return { accountId: account, role: chosen };
}

async function roleCredentials(
  { ssoRegion, accountId, role },
  accessToken,
  { sdk = loadSdk() } = {},
) {
  const client = new sdk.sso.SSOClient({ region: ssoRegion });
  const { roleCredentials: c } = await client.send(
    new sdk.sso.GetRoleCredentialsCommand({ accessToken, accountId, roleName: role }),
  );
  if (!c?.accessKeyId || !c.secretAccessKey || !c.sessionToken)
    throw new Error('no role credentials');
  return {
    accessKeyId: c.accessKeyId,
    secretAccessKey: c.secretAccessKey,
    sessionToken: c.sessionToken,
    expiration: new Date(c.expiration),
  };
}

/** Decrypted values by the name or ARN the caller asked for. Missing names are simply absent. */
async function readParameters(names, { credentials, region }, { sdk = loadSdk() } = {}) {
  if (!REGION.test(region || '')) throw new HttpError('Invalid AWS region');
  if (!names.length || names.some(name => typeof name !== 'string' || !PARAMETER.test(name)))
    throw new HttpError('Invalid Parameter Store name.');
  const client = new sdk.ssm.SSMClient({ region, credentials });
  const found = {};
  for (let i = 0; i < names.length; i += 10) {
    const { Parameters = [] } = await client.send(
      new sdk.ssm.GetParametersCommand({ Names: names.slice(i, i + 10), WithDecryption: true }),
    );
    for (const item of Parameters)
      for (const name of names.slice(i, i + 10))
        if (item.Name === name || item.ARN === name) found[name] = item.Value;
  }
  return found;
}

module.exports = { signIn, chooseRole, roleCredentials, readParameters, START_URL, REGION };
