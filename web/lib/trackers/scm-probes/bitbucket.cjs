'use strict';

/**
 * The Bitbucket source-control entries of the Issue-management connection list: Bitbucket Cloud (one workspace
 * per row; an API token with the Atlassian account email as Basic, or a workspace, project or repository access
 * token as Bearer) and Bitbucket Data Center (one server per row, reached only through the DNS pin, with an
 * HTTP access token). They only test the token; Settings hands it to source activation.
 */
const { HttpError } = require('../../http.cjs');
const { serverBase } = require('../../scm-providers/shared.cjs');
const { PATTERNS, exactHost, sameBase, segment } = require('../shared.cjs');

const SERVER_ADDRESS = 'Enter the https:// address of your Bitbucket Data Center server';

const bitbucketProbe = {
  id: 'bitbucket',
  kind: 'scm',
  descriptor: {
    id: 'bitbucket',
    label: 'Bitbucket Cloud',
    kind: 'scm',
    fields: [
      {
        name: 'organization',
        label: 'Workspace',
        required: true,
        pattern: 'bitbucketWorkspace',
        placeholder: 'your-workspace',
        maxLength: 63,
      },
      {
        name: 'email',
        label: 'Atlassian account email (optional)',
        type: 'email',
        pattern: 'email',
        note: 'Enter it for an API token; leave it empty for a workspace, project or repository access token.',
      },
    ],
    secrets: [{ name: 'token', label: 'API token or access token', format: 'token' }],
  },
  scopeFields: ['organization'],
  hosts: { family: 'bitbucket', allows: exactHost('api.bitbucket.org') },
  operations: ['testConnection'],
  checkStored(connection) {
    if (!PATTERNS.bitbucketWorkspace.test(connection.organization || ''))
      throw new HttpError('Enter the Bitbucket workspace ID, not a URL');
  },
  validate() {},
  url: (_connection, suffix) => 'https://api.bitbucket.org' + suffix,
  authorization: connection =>
    connection.email
      ? `Basic ${Buffer.from(`${connection.email}:${connection.token}`).toString('base64')}`
      : `Bearer ${connection.token}`,
  extraHeaders: {},
  // /2.0/user refuses workspace access tokens; the workspace's repositories answer every token type.
  probeSuffix: connection => `/2.0/repositories/${segment(connection.organization)}?pagelen=1`,
};

function serverAddress(value) {
  try {
    return serverBase(value);
  } catch {
    throw new HttpError(SERVER_ADDRESS);
  }
}
const bitbucketServerProbe = {
  id: 'bitbucket-server',
  kind: 'scm',
  descriptor: {
    id: 'bitbucket-server',
    label: 'Bitbucket Data Center',
    kind: 'scm',
    fields: [
      {
        name: 'baseUrl',
        label: 'Server URL',
        type: 'url',
        required: true,
        placeholder: 'https://bitbucket.example.com',
      },
    ],
    secrets: [{ name: 'token', label: 'HTTP access token', format: 'token' }],
  },
  scopeFields: ['baseUrl'],
  hosts: {
    family: 'custom',
    allows: (url, connection) => sameBase(url, connection?.baseUrl, '/rest/api/1.0/'),
    custom: () => true,
  },
  operations: ['testConnection'],
  checkStored(connection) {
    if (serverAddress(connection.baseUrl) !== connection.baseUrl)
      throw new HttpError(SERVER_ADDRESS);
  },
  validate(value) {
    value.baseUrl = serverAddress(value.baseUrl);
  },
  url: (connection, suffix) => connection.baseUrl + suffix,
  authorization: connection => `Bearer ${connection.token}`,
  extraHeaders: {},
  probeSuffix: () => '/rest/api/1.0/repos?limit=1',
};

module.exports = { bitbucket: bitbucketProbe, 'bitbucket-server': bitbucketServerProbe };
