'use strict';

/**
 * From a saved Integrations source-control connection to the source manager's connect input.
 *
 * activationInput(row, auth) -> Promise<ActivationInput> ({ connectionId, provider, token, tokenType?, expiresAt?,
 * organization?, email?, baseUrl? }, the ACTIVATION_FIELDS of ./saved-sources.cjs). auth = { mintEntra(row),
 * mintInstallation(row) } returns { token, expiresAt } (and, for an installation, the account it is on when
 * GitHub names it, which becomes the input's organization: two Apps on one host stay apart in the CLI
 * hand-off); activationAuth(network) builds the default pair. A long-lived
 * secret (an Entra password, a GitHub App private key) never leaves this process: the input holds only the derived
 * short-lived token, or the row's own token for a PAT row. A mint failure rejects with the minter's fixed error.
 *
 * | row provider                          | source-manager provider                                     |
 * | github                                | github, token, organization?                                |
 * | github-enterprise-cloud               | github-enterprise-cloud with baseUrl (github when it is blank) |
 * | github-enterprise-server              | github-enterprise-server, token, baseUrl, organization?     |
 * | github-app                            | by the API URL's kind (github / -enterprise-cloud / -server), installation token, organization = its account |
 * | azure-devops (signIn pat)             | azure-devops, token, organization                           |
 * | azure-devops (signIn entra-password)  | azure-devops, Entra access token, tokenType bearer          |
 * | gitlab                                | gitlab, token, baseUrl? (blank is gitlab.com), organization? (group) |
 * | bitbucket                             | bitbucket, token, organization (workspace), email?          |
 * | bitbucket-server                      | bitbucket-server, token, baseUrl                            |
 */

const { HttpError } = require('./http.cjs');
const { entraAccessToken } = require('./entra-signin.cjs');
const { installationFor, installationAccountFor, DEFAULT_API_URL } = require('./github-app.cjs');
const { githubEndpoints } = require('./github-endpoints.cjs');
const { pickActivation } = require('./saved-sources.cjs');

const SOURCE_BY_KIND = Object.freeze({
  github: 'github',
  ghe: 'github-enterprise-cloud',
  ghes: 'github-enterprise-server',
});

/** The default minters: Entra through its exact-host policy, GitHub App tokens under the caller's network policy. */
function activationAuth({ fetchImpl, lookup, allowPrivate } = {}) {
  return Object.freeze({
    mintEntra: row => entraAccessToken(row, fetchImpl ? { fetchImpl } : {}),
    async mintInstallation(row) {
      const network = { fetchImpl, lookup, allowPrivate };
      const minted = await installationFor(row, network);
      // Without the account the row is handed unscoped, as before; the token itself is still good.
      const account = await installationAccountFor(row, network).catch(() => '');
      return { ...minted, account };
    },
  });
}

function githubKind(baseUrl) {
  try {
    return githubEndpoints(baseUrl || DEFAULT_API_URL);
  } catch {
    throw new HttpError(
      'This GitHub connection has an invalid API URL; edit it and connect again',
      400,
    );
  }
}

const ADAPTERS = Object.freeze({
  __proto__: null,
  github: row => ({ provider: 'github', token: row.token, organization: row.organization }),
  'github-enterprise-cloud': row =>
    row.baseUrl
      ? {
          provider: 'github-enterprise-cloud',
          token: row.token,
          baseUrl: row.baseUrl,
          organization: row.organization,
        }
      : { provider: 'github', token: row.token, organization: row.organization },
  'github-enterprise-server': row => ({
    provider: 'github-enterprise-server',
    token: row.token,
    baseUrl: row.baseUrl,
    organization: row.organization,
  }),
  async 'github-app'(row, auth) {
    const endpoints = githubKind(row.baseUrl);
    const { token, expiresAt, account } = await auth.mintInstallation(row);
    return {
      provider: SOURCE_BY_KIND[endpoints.kind],
      token,
      tokenType: 'installation',
      expiresAt,
      organization: account,
      ...(endpoints.kind === 'github' ? {} : { baseUrl: endpoints.apiUrl }),
    };
  },
  async 'azure-devops'(row, auth) {
    if (row.signIn !== 'entra-password')
      return { provider: 'azure-devops', token: row.token, organization: row.organization };
    const { token, expiresAt } = await auth.mintEntra(row);
    return {
      provider: 'azure-devops',
      token,
      tokenType: 'bearer',
      expiresAt,
      organization: row.organization,
    };
  },
  gitlab: row => ({
    provider: 'gitlab',
    token: row.token,
    baseUrl: row.baseUrl,
    organization: row.organization,
  }),
  bitbucket: row => ({
    provider: 'bitbucket',
    token: row.token,
    organization: row.organization,
    email: row.email,
  }),
  'bitbucket-server': row => ({
    provider: 'bitbucket-server',
    token: row.token,
    baseUrl: row.baseUrl,
  }),
});

/** The activation input of a saved source-control row; blank optional fields are left out. */
async function activationInput(row, auth = activationAuth()) {
  const build = typeof row?.provider === 'string' ? ADAPTERS[row.provider] : undefined;
  if (!build || row.kind !== 'scm')
    throw new HttpError('Only a source-control connection can be used in Connect source', 400);
  return pickActivation({ ...(await build(row, auth)), connectionId: row.id });
}

module.exports = { activationInput, activationAuth };
