'use strict';

/**
 * ServiceNow AVR (AVIT records) as a pull-only Issue-management source. Its contract is documented above the ADAPTERS
 * table in ./registry.cjs. Its credential lives in the current profile's ServiceNow Settings and its
 * pages come from the injected serviceNowPage (servicenow.cjs, required lazily), never through the
 * tracker transport, so its host policy allows nothing there and it never calls ctx.request. Reads,
 * probes, creates and closes are refused with 409 before anything is sent.
 */
const { HttpError } = require('../http.cjs');
const { PAGE_SIZE, text, numericId, frozen } = require('./shared.cjs');

function serviceNowIssue(connection, row) {
  if (!row || !/^AVIT\d{7,15}$/.test(row.number || '') || !/^[a-f0-9]{32}$/i.test(row.id || ''))
    throw new HttpError('ServiceNow returned an invalid AVIT identity', 502);
  const expected =
    connection.instance + '/nav_to.do?uri=sn_vul_app_vulnerable_item.do%3Fsys_id%3D' + row.id;
  if (row.url !== expected)
    throw new HttpError('ServiceNow returned an unexpected AVIT destination', 502);
  const state = text(row.state, 100);
  return {
    externalId: row.number,
    title: text(row.title),
    state,
    closed: /^(?:closed|resolved)$/i.test(state),
    url: expected,
    severity: text(row.riskRating, 50) || 'UNSPECIFIED',
    body: '',
    issueType: 'AVIT',
  };
}

const serviceNowAvitAdapter = {
  id: 'servicenow-avit',
  kind: 'tracker',
  descriptor: {
    id: 'servicenow-avit',
    label: 'ServiceNow AVR',
    kind: 'tracker',
    credentialSource: 'servicenow-settings',
    pullOnly: true,
    fields: [],
  },
  scopeFields: ['instance'],
  hosts: { family: 'servicenow', allows: () => false },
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
  refusals: {
    getIssue: 'Use Pull issues to refresh ServiceNow AVIT records',
    testConnection: 'Check the current profile’s ServiceNow connection in Settings',
    createIssue: 'ServiceNow AVR is a read-only issue source; use the dedicated AVIT workflow',
    closeIssue: 'Use the dedicated AVIT review workflow to update ServiceNow',
  },
  // The instance is validated when the store loads a saved descriptor and when serviceNowConnection
  // makes one (integration-management.cjs); the id is a hash of it, so it cannot be re-pointed.
  checkStored() {},
  /** Pull filters are ServiceNow's aggregate filters, validated by servicenow.cjs inside pullPage. */
  ownFilters: true,
  externalId: (_connection, value) => numericId(value),
  pullScope: () => ({}),
  normalize: serviceNowIssue,
  async pullPage(_ctx, connection, { filters, position, serviceNowPage }) {
    if (typeof serviceNowPage !== 'function')
      throw new HttpError('ServiceNow issue pull is unavailable in this runtime', 503);
    const selected = require('../servicenow.cjs').validateAggregateFilters(filters || {});
    if (
      position !== null &&
      (!Number.isSafeInteger(position) || position < 0 || position > 10000000)
    )
      throw new HttpError('Invalid ServiceNow issue cursor');
    const page = await serviceNowPage(connection, { filters: selected, offset: position || 0 });
    if (
      !page ||
      !Array.isArray(page.items) ||
      page.items.length > PAGE_SIZE ||
      (page.nextOffset !== null &&
        (!Number.isSafeInteger(page.nextOffset) ||
          page.nextOffset <= (position || 0) ||
          page.nextOffset > 10000000))
    )
      throw new HttpError('ServiceNow returned an invalid issue page', 502);
    return {
      issues: page.items.map(row => serviceNowIssue(connection, row)),
      nextPosition: page.nextOffset,
      filters: selected,
    };
  },
  reviewReference: (connection, id) => `${connection.instance}#${id}`,
};

module.exports = frozen(serviceNowAvitAdapter);
