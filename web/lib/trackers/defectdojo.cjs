'use strict';

/**
 * DefectDojo as an Issue-management tracker adapter. Its contract is documented above the ADAPTERS table
 * in ./registry.cjs. DefectDojo is self-hosted, so its host policy is bound to the connection: a request
 * may go only under the saved HTTPS base URL's /api/v2/ (its origin, port included, and an optional plain
 * context path), with no userinfo, and nothing is allowed without a saved connection. A base URL on
 * another tracker family's cloud host (or that host with a trailing dot) is refused, so families never
 * overlap. Its host is one a user typed (hosts.custom), so the transport also checks the addresses it
 * resolves to and pins the request to them (../pinned-https.cjs); a loopback, link-local or unspecified
 * IP-literal host is refused here already. New findings are filed into
 * the saved test with the API v2 token ('Authorization: Token <t>'); every finding read back must belong
 * to that test. Finding ids are published as DOJO-<n>, the reference form scanners.cjs parses.
 */
const { isIP } = require('node:net');
const { HttpError } = require('../http.cjs');
const { reservedAddress } = require('../pinned-https.cjs');
const { PAGE_SIZE, text, ticketRow, frozen } = require('./shared.cjs');

const FINDING_ID = /^(?:DOJO-)?([1-9][0-9]{0,11})$/i;
const TEST_ID = /^[1-9][0-9]{0,11}$/;
const CONTEXT_PATH = /^(?:\/[A-Za-z0-9._~-]+){1,4}$/;
/** Hosts of the other credential families (atlassian, github, azure, servicenow). */
const OTHER_FAMILY =
  /(?:^|\.)(?:atlassian\.net|github\.com|azure\.com|visualstudio\.com|service-now\.com|servicenowservices\.com)$/i;
const URL_MESSAGE = 'Use the HTTPS DefectDojo URL, e.g. https://defectdojo.example.test';
const RESERVED_MESSAGE =
  'Use a DefectDojo URL that is not a loopback, link-local or unspecified address';
/** Threatlint severity to DefectDojo severity and numerical_severity; UNSPECIFIED is filed as Info. */
const SEVERITY = Object.freeze({
  CRITICAL: ['Critical', 'S0'],
  HIGH: ['High', 'S1'],
  MEDIUM: ['Medium', 'S2'],
  LOW: ['Low', 'S3'],
  INFO: ['Info', 'S4'],
});

/**
 * An IP-literal host that is never a DefectDojo server: loopback, link-local or unspecified. Private
 * addresses, and every address a name resolves to, are checked by the transport (./transport.cjs), where
 * privateHostsAllowed decides whether private networks are allowed.
 */
function reservedLiteral(hostname) {
  const address = hostname.replace(/^\[|\]$/g, '');
  return !!isIP(address) && reservedAddress(address);
}
/** The canonical base URL (origin plus an optional context path, no trailing slash), or null. */
function baseUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    // A trailing dot names the same host, so it would slip past the family check below.
    url.hostname.endsWith('.') ||
    OTHER_FAMILY.test(url.hostname) ||
    reservedLiteral(url.hostname)
  )
    return null;
  const pathname = url.pathname.replace(/\/+$/, '');
  if (pathname && !CONTEXT_PATH.test(pathname)) return null;
  return url.origin + pathname;
}
/** The connection-bound policy: only under the saved base URL's /api/v2/, never without a connection. */
function allows(url, connection) {
  const root = typeof connection?.baseUrl === 'string' ? baseUrl(connection.baseUrl) : null;
  return (
    !!root &&
    root === connection.baseUrl &&
    url.protocol === 'https:' &&
    !url.username &&
    !url.password &&
    url.href.startsWith(root + '/api/v2/')
  );
}
function externalId(_connection, value) {
  const match = FINDING_ID.exec(String(value ?? '').trim());
  if (!match) throw new HttpError('Use DefectDojo finding IDs such as DOJO-123');
  return `DOJO-${match[1]}`;
}
const number = id => id.slice('DOJO-'.length);
/** A related id DefectDojo returns either as a number or, when prefetched, as an object with an id. */
const relatedId = value => String(value && typeof value === 'object' ? value.id : value);

const defectDojoAdapter = {
  id: 'defectdojo',
  kind: 'tracker',
  descriptor: {
    id: 'defectdojo',
    label: 'DefectDojo',
    kind: 'tracker',
    fields: [
      {
        name: 'baseUrl',
        label: 'DefectDojo URL',
        type: 'url',
        required: true,
        placeholder: 'https://defectdojo.example.test',
      },
      { name: 'test', label: 'Test ID', required: true, placeholder: 'Test new findings go into' },
    ],
  },
  scopeFields: ['baseUrl', 'test'],
  hosts: { family: 'defectdojo', allows, custom: () => true },
  operations: [
    'testConnection',
    'getIssue',
    'createIssue',
    'closeIssue',
    'pullIssues',
    'pullFilters',
    'externalId',
    'reviewReference',
  ],
  checkStored(connection) {
    if (
      typeof connection.baseUrl !== 'string' ||
      baseUrl(connection.baseUrl) !== connection.baseUrl
    )
      throw new HttpError(URL_MESSAGE);
    if (typeof connection.test !== 'string' || !TEST_ID.test(connection.test))
      throw new HttpError('Use the numeric DefectDojo test ID');
  },
  validate(value) {
    let url;
    try {
      url = new URL(value.baseUrl);
    } catch {
      throw new HttpError('Enter the HTTPS DefectDojo URL');
    }
    // A pasted API URL is trimmed back to its base, as Settings → DefectDojo does.
    url.pathname = url.pathname.replace(/\/api(?:\/v2)?(?:\/.*)?$/, '');
    const root = baseUrl(url.href);
    if (!root && url.protocol === 'https:' && reservedLiteral(url.hostname))
      throw new HttpError(RESERVED_MESSAGE);
    if (!root) throw new HttpError(URL_MESSAGE);
    value.baseUrl = root;
    if (!TEST_ID.test(value.test)) throw new HttpError('Use the numeric DefectDojo test ID');
  },
  url: (connection, suffix) => connection.baseUrl + '/api/v2' + suffix,
  authorization: connection => `Token ${connection.token}`,
  extraHeaders: {},
  probeSuffix: connection => `/tests/${connection.test}/`,
  externalId,
  issueSuffix(connection, id) {
    return `/findings/${number(externalId(connection, id))}/`;
  },
  normalize(connection, row) {
    ticketRow(row);
    const id = externalId(connection, row.id);
    if (relatedId(row.test) !== connection.test)
      throw new HttpError('DefectDojo returned a finding outside this test', 502);
    const closed = row.active === false || row.is_mitigated === true || row.false_p === true;
    return {
      externalId: id,
      title: text(row.title),
      state:
        row.false_p === true
          ? 'False positive'
          : row.is_mitigated === true
            ? 'Mitigated'
            : closed
              ? 'Inactive'
              : 'Active',
      closed,
      url: `${connection.baseUrl}/finding/${number(id)}`,
      body: text(row.description, 100_000),
      severity: text(row.severity, 50) || 'UNSPECIFIED',
    };
  },
  /** found_by is required on create: it is the test's own test type, read before each create. */
  async prepareCreate(ctx, connection) {
    const test = await ctx.request(`/tests/${connection.test}/`);
    const testType = Number(relatedId(test?.test_type));
    if (
      !test ||
      typeof test !== 'object' ||
      (test.id !== undefined && relatedId(test.id) !== connection.test) ||
      !Number.isSafeInteger(testType) ||
      testType < 1
    )
      throw new HttpError('DefectDojo did not return the type of this test', 502);
    return { foundBy: testType };
  },
  createRequest(connection, title, body, severity, prepared) {
    const [level, numerical] = SEVERITY[severity] || SEVERITY.INFO;
    return {
      suffix: '/findings/',
      options: {
        method: 'POST',
        body: {
          test: Number(connection.test),
          title,
          description: text(body, 100_000) || 'ThreatLint finding',
          severity: level,
          numerical_severity: numerical,
          active: true,
          verified: false,
          found_by: prepared ? [prepared.foundBy] : [],
        },
      },
    };
  },
  createdId: response => response.id,
  // Closing is a false-positive closure, so it sets the same fields Finding triage sets on a DefectDojo
  // false positive (resolveDojo in ../scanners.cjs), after a note with the review evidence.
  async close(ctx, _connection, id, note) {
    await ctx.request(`/findings/${number(id)}/notes/`, {
      method: 'POST',
      body: { entry: note, private: false },
    });
    await ctx.request(`/findings/${number(id)}/`, {
      method: 'PATCH',
      body: { false_p: true, active: false, verified: false },
    });
  },
  pullScope(_connection, raw) {
    if (raw.issueType !== undefined)
      throw new HttpError('DefectDojo does not use a work item type filter');
    return {};
  },
  async pullPage(ctx, connection, { selected, position, signal }) {
    const offset = position === null ? 0 : position;
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > 10_000_000)
      throw new HttpError('Invalid DefectDojo finding cursor');
    // Page URLs are built here from the saved test; a provider-supplied next URL is never followed.
    const query = new URLSearchParams({
      test: connection.test,
      limit: String(PAGE_SIZE),
      offset: String(offset),
      ordering: 'id',
      ...(selected.state === 'all' ? {} : { active: String(selected.state === 'open') }),
    });
    const page = await ctx.request('/findings/?' + query, { signal });
    if (!Array.isArray(page.results) || page.results.length > PAGE_SIZE)
      throw new HttpError('DefectDojo returned an invalid finding page', 502);
    return {
      issues: page.results.map(row => defectDojoAdapter.normalize(connection, row)),
      nextPosition: page.next && page.results.length ? offset + page.results.length : null,
      filters: selected,
    };
  },
  reviewReference: (connection, id) =>
    `${connection.baseUrl}/finding/${number(externalId(connection, id))}`,
};

module.exports = frozen(defectDojoAdapter);
