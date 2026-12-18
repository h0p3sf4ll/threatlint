'use strict';

/**
 * The GitHub-family source-control entries of the Issue-management connection list: github.com, GitHub
 * Enterprise Cloud (github.com or a GHE.com data-residency subdomain), GitHub Enterprise Server and a GitHub
 * App installation. They only test a saved credential (Settings hands it to source activation through
 * ../../connection-activation.cjs); they have no ticket operations. A base URL is stored as the canonical API
 * URL of ../../github-endpoints.cjs, and each row's host policy accepts only that row's own API origin.
 */
const { HttpError } = require('../../http.cjs');
const { githubEndpoints } = require('../../github-endpoints.cjs');
const { DEFAULT_API_URL } = require('../../github-app.cjs');
const {
  PATTERNS,
  GITHUB_HOSTS,
  GITHUB_HEADERS,
  githubAuthorization,
  frozen,
} = require('../shared.cjs');

const GHE_ADDRESS = 'Enter your GHE.com address, such as https://your-subdomain.ghe.com';
const GHES_ADDRESS = 'Enter your GitHub Enterprise Server address (https, no port)';
const APP_ADDRESS =
  'Enter the GitHub API URL: blank for github.com, https://api.your-subdomain.ghe.com, or https://github.example.com/api/v3';
const TOKEN = frozen([{ name: 'token', label: 'Personal access token', format: 'token' }]);
const OWNER = Object.freeze({
  name: 'organization',
  label: 'Organization filter (optional)',
  pattern: 'githubOwner',
});

/** The endpoints of a stored or typed GitHub API URL, or a fixed 400. */
function endpointsOf(value, message) {
  try {
    return githubEndpoints(value);
  } catch {
    throw new HttpError(message);
  }
}
/** A base URL of this kind stored as its canonical API URL; anything else is the fixed message. */
function canonicalBase(kind, message) {
  return {
    validate(value) {
      if (!value.baseUrl) return;
      const endpoints = endpointsOf(value.baseUrl, message);
      if (endpoints.kind !== kind) throw new HttpError(message);
      value.baseUrl = endpoints.apiUrl;
    },
    checkStored(connection) {
      if (!connection.baseUrl) return;
      const endpoints = endpointsOf(connection.baseUrl, message);
      if (endpoints.kind !== kind || endpoints.apiUrl !== connection.baseUrl)
        throw new HttpError(message);
    },
  };
}
/** An HTTPS request on exactly the origin of an API URL, under /api/v3/ for a GitHub Enterprise Server. */
function onApi(url, apiUrl) {
  const endpoints = githubEndpoints(apiUrl);
  return (
    url.protocol === 'https:' &&
    !url.username &&
    !url.password &&
    url.origin === new URL(endpoints.apiUrl).origin &&
    (endpoints.kind !== 'ghes' || url.pathname.startsWith('/api/v3/'))
  );
}
const common = {
  kind: 'scm',
  operations: ['testConnection'],
  extraHeaders: GITHUB_HEADERS,
  probeSuffix: () => '/user',
};

const githubProbe = {
  ...common,
  id: 'github',
  descriptor: {
    id: 'github',
    label: 'GitHub',
    kind: 'scm',
    fields: [{ name: 'organization', label: 'Organization filter (optional)', pattern: 'slug' }],
    secrets: TOKEN,
  },
  scopeFields: ['organization'],
  hosts: GITHUB_HOSTS,
  // The optional organization filter is never part of a request URL; the facade checks its pattern.
  checkStored() {},
  validate() {},
  url: (_connection, suffix) => DEFAULT_API_URL + suffix,
  authorization: githubAuthorization,
};

const cloudBase = canonicalBase('ghe', GHE_ADDRESS);
const enterpriseCloudProbe = {
  ...common,
  id: 'github-enterprise-cloud',
  descriptor: {
    id: 'github-enterprise-cloud',
    label: 'GitHub Enterprise Cloud',
    kind: 'scm',
    fields: [
      {
        name: 'baseUrl',
        label: 'Data residency URL (optional)',
        type: 'url',
        placeholder: 'https://your-subdomain.ghe.com',
        note: 'Leave it empty for GitHub Enterprise Cloud on github.com.',
      },
      OWNER,
    ],
    secrets: TOKEN,
  },
  scopeFields: ['baseUrl', 'organization'],
  // Blank is GitHub Enterprise Cloud on github.com; otherwise only that row's api.SUB.ghe.com origin, a
  // public SaaS host with no private-network exception.
  hosts: {
    family: 'github',
    allows: (url, connection) => onApi(url, connection?.baseUrl || DEFAULT_API_URL),
    custom: () => false,
  },
  checkStored: cloudBase.checkStored,
  validate: cloudBase.validate,
  url: (connection, suffix) => (connection.baseUrl || DEFAULT_API_URL) + suffix,
  authorization: githubAuthorization,
};

const serverBase = canonicalBase('ghes', GHES_ADDRESS);
const enterpriseServerProbe = {
  ...common,
  id: 'github-enterprise-server',
  descriptor: {
    id: 'github-enterprise-server',
    label: 'GitHub Enterprise Server',
    kind: 'scm',
    fields: [
      {
        name: 'baseUrl',
        label: 'Server URL',
        type: 'url',
        required: true,
        placeholder: 'https://github.example.com',
        note: 'The https:// address of your server; its API is at /api/v3.',
      },
      OWNER,
    ],
    secrets: TOKEN,
  },
  scopeFields: ['baseUrl', 'organization'],
  // A server a user typed: only that row's origin under /api/v3/, through the DNS pin.
  hosts: {
    family: 'custom',
    allows: (url, connection) => !!connection?.baseUrl && onApi(url, connection.baseUrl),
    custom: () => true,
  },
  checkStored(connection) {
    if (!connection.baseUrl) throw new HttpError(GHES_ADDRESS);
    serverBase.checkStored(connection);
  },
  validate: serverBase.validate,
  url: (connection, suffix) => connection.baseUrl + suffix,
  authorization: githubAuthorization,
};

/** A GitHub App's API URL: blank is github.com, otherwise any GitHub host kind, stored canonical. */
const appBase = {
  validate(value) {
    if (!value.baseUrl) return;
    const endpoints = endpointsOf(value.baseUrl, APP_ADDRESS);
    value.baseUrl = endpoints.kind === 'github' ? '' : endpoints.apiUrl;
  },
  checkStored(connection) {
    if (!connection.baseUrl) return;
    const endpoints = endpointsOf(connection.baseUrl, APP_ADDRESS);
    if (endpoints.kind === 'github' || endpoints.apiUrl !== connection.baseUrl)
      throw new HttpError(APP_ADDRESS);
  },
};
const appProbe = {
  ...common,
  id: 'github-app',
  descriptor: {
    id: 'github-app',
    label: 'GitHub App',
    kind: 'scm',
    fields: [
      { name: 'appId', label: 'App ID', required: true, pattern: 'appId', maxLength: 64 },
      {
        name: 'installationId',
        label: 'Installation ID',
        required: true,
        pattern: 'digits',
        maxLength: 20,
      },
      {
        name: 'baseUrl',
        label: 'GitHub API URL (optional)',
        type: 'url',
        placeholder: 'https://api.github.com',
        note: 'Leave it empty for github.com. For GitHub Enterprise use https://api.your-subdomain.ghe.com or https://github.example.com/api/v3.',
      },
    ],
    secrets: [{ name: 'privateKey', label: 'Private key (.pem)', format: 'pem' }],
    authNote:
      'Install the App with Metadata and Contents read; add Pull requests and Issues write only for PR comments and issues.',
  },
  scopeFields: ['baseUrl'],
  // The row's own API origin, api.github.com when blank, as for GitHub Enterprise Cloud. An installation
  // token is a GitHub credential, so the App shares the github family. A GitHub Enterprise Server goes
  // through the DNS pin, the GitHub clouds do not.
  hosts: {
    family: 'github',
    allows: (url, connection) => onApi(url, connection?.baseUrl || DEFAULT_API_URL),
    custom: connection =>
      !!connection?.baseUrl && githubEndpoints(connection.baseUrl).kind === 'ghes',
  },
  checkStored(connection) {
    if (
      !PATTERNS.appId.test(connection.appId || '') ||
      !PATTERNS.digits.test(connection.installationId || '')
    )
      throw new HttpError('Enter the GitHub App ID and installation ID');
    appBase.checkStored(connection);
  },
  validate: appBase.validate,
  url: (connection, suffix) => (connection.baseUrl || DEFAULT_API_URL) + suffix,
  // An installation token minted in this process from the row's private key; the key itself is never sent.
  authorization: async (connection, auth) =>
    `Bearer ${(await auth.mintInstallation(connection)).token}`,
  // /user refuses installation tokens.
  probeSuffix: () => '/installation/repositories?per_page=1',
};

module.exports = {
  github: githubProbe,
  'github-enterprise-cloud': enterpriseCloudProbe,
  'github-enterprise-server': enterpriseServerProbe,
  'github-app': appProbe,
};
