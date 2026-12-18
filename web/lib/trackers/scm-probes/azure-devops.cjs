'use strict';

/**
 * The Azure DevOps source-control entry of the Issue-management connection list: one organization per row,
 * signed in with a personal access token (Basic ':<token>') or with a Microsoft Entra username and password
 * (signIn 'entra-password'), which ../../entra-signin.cjs turns into a short-lived Bearer token in this
 * process. It only tests the credential; Settings hands it to source activation. Rows saved before the
 * sign-in type existed are read as 'pat' (upgradeStored, after their secrets are opened).
 */
const { HttpError } = require('../../http.cjs');
const { ORGANIZATION, AZURE_HOSTS, azureAuthorization, segment } = require('../shared.cjs');

const ENTRA = Object.freeze({ field: 'signIn', equals: 'entra-password' });
const SIGN_IN = Object.freeze(['pat', 'entra-password']);

const azureDevopsProbe = {
  id: 'azure-devops',
  kind: 'scm',
  descriptor: {
    id: 'azure-devops',
    label: 'Azure DevOps',
    kind: 'scm',
    fields: [
      {
        name: 'organization',
        label: 'Organization',
        required: true,
        pattern: 'slug',
        placeholder: 'your-organization',
      },
      {
        name: 'signIn',
        label: 'Sign-in type',
        type: 'select',
        required: true,
        default: 'pat',
        options: [
          { value: 'pat', label: 'Personal access token' },
          { value: 'entra-password', label: 'Username and password (Microsoft Entra ID)' },
        ],
      },
      {
        name: 'username',
        label: 'Username',
        type: 'email',
        required: true,
        pattern: 'email',
        placeholder: 'name@example.com',
        showWhen: ENTRA,
      },
      {
        name: 'tenantId',
        label: 'Directory (tenant) ID',
        required: true,
        pattern: 'tenant',
        placeholder: '00000000-0000-0000-0000-000000000000',
        showWhen: ENTRA,
      },
      {
        name: 'clientId',
        label: 'Application (client) ID',
        required: true,
        pattern: 'guid',
        placeholder: '00000000-0000-0000-0000-000000000000',
        showWhen: ENTRA,
        note: 'A public client app registration in your tenant with Azure DevOps delegated access and public client flows allowed.',
      },
    ],
    secrets: [
      {
        name: 'token',
        label: 'Personal access token',
        format: 'token',
        showWhen: { field: 'signIn', equals: 'pat' },
      },
      {
        name: 'password',
        label: 'Password',
        format: 'password',
        showWhen: ENTRA,
        warning:
          'Password sign-in does not work for accounts that require multi-factor authentication or a federated sign-in, and Conditional Access can block it. Use a personal access token for those accounts.',
      },
    ],
    authNote:
      'Add one connection per organization. Use an identity with Code read; pull requests need Code read & write.',
  },
  scopeFields: ['organization'],
  hosts: AZURE_HOSTS,
  operations: ['testConnection'],
  checkStored(connection) {
    if (typeof connection.organization !== 'string' || !ORGANIZATION.test(connection.organization))
      throw new HttpError('Use an organization slug, not a URL');
    if (!SIGN_IN.includes(connection.signIn)) throw new HttpError('Choose a sign-in type');
  },
  // The organization and the Entra fields are checked by the facade from their patterns.
  validate() {},
  /** A row saved before the sign-in type existed holds a personal access token. */
  upgradeStored(row) {
    if (row.signIn === undefined) row.signIn = 'pat';
  },
  url: (connection, suffix) => 'https://dev.azure.com/' + segment(connection.organization) + suffix,
  authorization: azureAuthorization,
  extraHeaders: {},
  probeSuffix: () => '/_apis/projects?$top=1&api-version=7.1',
};

module.exports = { 'azure-devops': azureDevopsProbe };
