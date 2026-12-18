'use strict';

/**
 * The GitLab source-control entry of the Issue-management connection list: gitlab.com when the base URL is
 * blank, otherwise a GitLab Self-Managed or Dedicated server (the source manager's serverBase rule), which the
 * transport reaches only through the DNS pin. The optional group names where repositories are listed. It only
 * tests the token; Settings hands it to source activation.
 */
const { HttpError } = require('../../http.cjs');
const { serverBase } = require('../../scm-providers/shared.cjs');
const { PATTERNS, PATTERN_MESSAGES, exactHost, sameBase } = require('../shared.cjs');

const GITLAB_COM = 'https://gitlab.com';
const ADDRESS =
  'Enter the https:// address of your GitLab server, or leave it empty for gitlab.com';
const onGitLabCom = exactHost('gitlab.com');

/** A typed base URL as stored: '' for gitlab.com, else the canonical self-managed base. */
function canonical(value) {
  let base;
  try {
    base = serverBase(value);
  } catch {
    throw new HttpError(ADDRESS);
  }
  if (base === GITLAB_COM) return '';
  // gitlab.com is a fixed public origin: no port or context path.
  if (new URL(base).hostname === 'gitlab.com') throw new HttpError(ADDRESS);
  return base;
}

const gitlabProbe = {
  id: 'gitlab',
  kind: 'scm',
  descriptor: {
    id: 'gitlab',
    label: 'GitLab',
    kind: 'scm',
    fields: [
      {
        name: 'baseUrl',
        label: 'GitLab URL (optional)',
        type: 'url',
        placeholder: 'https://gitlab.com',
        note: 'Leave it empty for gitlab.com. For GitLab Self-Managed or Dedicated, the https:// address you open GitLab at.',
      },
      {
        name: 'organization',
        label: 'Group (optional)',
        pattern: 'gitlabGroup',
        placeholder: 'group/subgroup',
        maxLength: 255,
      },
    ],
    secrets: [
      {
        name: 'token',
        label: 'Personal, group or project access token',
        format: 'token',
        note: 'It needs read_api and read_repository.',
      },
    ],
  },
  scopeFields: ['baseUrl', 'organization'],
  hosts: {
    family: 'gitlab',
    allows: (url, connection) =>
      connection?.baseUrl
        ? sameBase(url, connection.baseUrl, '/api/v4/')
        : onGitLabCom(url) && url.pathname.startsWith('/api/v4/'),
    custom: connection => !!connection?.baseUrl,
  },
  operations: ['testConnection'],
  checkStored(connection) {
    if (connection.baseUrl && canonical(connection.baseUrl) !== connection.baseUrl)
      throw new HttpError(ADDRESS);
    // The group is part of the probe's path (encoded), so it keeps its save-time pattern.
    if (connection.organization && !PATTERNS.gitlabGroup.test(connection.organization))
      throw new HttpError(PATTERN_MESSAGES.gitlabGroup);
  },
  validate(value) {
    if (value.baseUrl) value.baseUrl = canonical(value.baseUrl);
  },
  url: (connection, suffix) => (connection.baseUrl || GITLAB_COM) + suffix,
  authorization: connection => `Bearer ${connection.token}`,
  extraHeaders: {},
  // Group and project bot tokens answer both requests.
  probeSuffix: connection =>
    connection.organization
      ? `/api/v4/groups/${encodeURIComponent(connection.organization)}`
      : '/api/v4/user',
};

module.exports = { gitlab: gitlabProbe };
