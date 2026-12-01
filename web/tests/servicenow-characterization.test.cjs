'use strict';

/**
 * Feature: ServiceNow behaviour that the split of servicenow.cjs must keep exactly.
 *
 * Characterization scenarios for branches no other test reached: what resolveAvit and
 * closeAvitAsFalsePositive report from the state ServiceNow stored, how a review ticket's table is
 * found, and when the attachment list stops a replacement. Every request goes to a synthetic
 * instance through an injected fetch, and no CLI can run.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const { installExecFileFake } = require('./helpers/exec-file-fake.cjs');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-snow-characterization-'));
const ENV_NAMES = [
  'THREATLINT_HOME',
  'THREATLINT_SNOW_FP_STATE',
  'THREATLINT_SNOW_FP_SUBSTATE',
  'THREATLINT_SNOW_VIEW',
  'THREATLINT_SNOW_ALLOWED_HOSTS',
  'THREATLINT_SNOW_ISST_TABLE',
];
const previousEnv = Object.fromEntries(ENV_NAMES.map(name => [name, process.env[name]]));
for (const name of ENV_NAMES) delete process.env[name];
process.env.THREATLINT_HOME = home;
after(() => {
  for (const name of ENV_NAMES) {
    if (previousEnv[name] === undefined) delete process.env[name];
    else process.env[name] = previousEnv[name];
  }
  fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

installExecFileFake(async file => assert.fail(`no CLI runs in this file (${file})`));
const sn = require('../lib/servicenow.cjs');
const { CONSERVATIVE_NOTE } = require('../lib/finding-disposition.cjs');

const INSTANCE = 'https://characterization-fixture.service-now.com';
const CREDS = { instance: INSTANCE, clientId: 'fixture-client', clientSecret: 'fixture-secret' };
const SYS_ID = 'c'.repeat(32);
const UPLOADED = 'd'.repeat(32);
const AVIT = 'AVIT0000042';
const TABLE = 'sn_vul_app_vulnerable_item';
const FILE = { name: `${AVIT}-threatlint-fp-review.pdf`, content: Buffer.from('%PDF'), type: 'x' };

function reply(body, { status = 200, headers = {} } = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: name => headers[name.toLowerCase()] ?? null },
    json: async () => body,
  };
}

/** One readable AVIT from another tool (no Semgrep gate); PATCH stores `stored`. */
function avitInstance(calls, { stored = { state: '3', substate: '3' } } = {}) {
  return async (url, options = {}) => {
    calls.push({ url, method: options.method || 'GET', body: options.body });
    if (url.endsWith('/oauth_token.do')) return reply({ access_token: 'fixture-token' });
    if (url.includes('/sysrule_view')) return reply({ result: [] });
    if (url.includes('/api/now/attachment/file')) return reply({ result: { sys_id: UPLOADED } });
    if (url.includes('/api/now/attachment?')) return reply({ result: [] });
    if (options.method === 'PATCH') return reply({ result: { number: AVIT, ...stored } });
    if (url.includes(`/api/now/table/${TABLE}?`))
      return reply({
        result: [
          {
            sys_id: { value: SYS_ID },
            number: { value: AVIT, display_value: AVIT },
            source: { value: 'Invicti', display_value: 'Invicti' },
          },
        ],
      });
    throw new Error(`unexpected ${options.method || 'GET'} ${url}`);
  };
}

const patchBody = calls => JSON.parse(calls.find(call => call.method === 'PATCH').body);

describe('Feature: resolve and close report what ServiceNow stored', () => {
  it('Scenario: Given ServiceNow keeps another state, when a false positive is resolved, then the result is close not applied and the AVIT is not reported open', async () => {
    const calls = [];
    const result = await sn.resolveAvit(
      CREDS,
      AVIT,
      { disposition: 'FALSE POSITIVE', files: [FILE] },
      { fetchImpl: avitInstance(calls, { stored: { state: '2', substate: '' } }) },
    );
    assert.deepEqual(Object.keys(patchBody(calls)), [
      'work_notes',
      'state',
      'substate',
      'close_notes',
    ]);
    assert.equal(result.action, 'close not applied');
    assert.equal(result.closed, false);
    assert.equal(result.leftOpen, false);
    assert.equal(result.state, '2');
    assert.equal('substateNote' in result, false);
  });

  it('Scenario: Given ServiceNow stores the closed state but clears the substate, when a false positive is resolved, then it is closed with a substate note', async () => {
    const calls = [];
    const result = await sn.resolveAvit(
      CREDS,
      AVIT,
      { disposition: 'FALSE POSITIVE', files: [] },
      { fetchImpl: avitInstance(calls, { stored: { state: '3', substate: '' } }) },
    );
    assert.equal(result.action, 'closed');
    assert.equal(result.closed, true);
    assert.equal(result.substateNote, 'ServiceNow stored substate blank, not 3');
    assert.deepEqual(result.attachments, []);
    assert.equal(result.removed, 0);
  });

  it('Scenario: Given configured false-positive codes, when a false positive is resolved, then they are sent and compared', async () => {
    process.env.THREATLINT_SNOW_FP_STATE = '7';
    process.env.THREATLINT_SNOW_FP_SUBSTATE = '9';
    try {
      const calls = [];
      const result = await sn.resolveAvit(
        CREDS,
        AVIT,
        { disposition: 'FALSE POSITIVE', files: [] },
        { fetchImpl: avitInstance(calls, { stored: { state: '7', substate: '4' } }) },
      );
      assert.equal(patchBody(calls).state, '7');
      assert.equal(patchBody(calls).substate, '9');
      assert.equal(result.closed, true);
      assert.equal(result.substateNote, 'ServiceNow stored substate 4, not 9');
    } finally {
      delete process.env.THREATLINT_SNOW_FP_STATE;
      delete process.env.THREATLINT_SNOW_FP_SUBSTATE;
    }
  });

  it('Scenario: Given an unverified false positive, when it is resolved, then it is noted as a conservative true positive and left open', async () => {
    const calls = [];
    const result = await sn.resolveAvit(
      CREDS,
      AVIT,
      { disposition: 'FALSE POSITIVE', unverified: true, files: [] },
      { fetchImpl: avitInstance(calls) },
    );
    assert.deepEqual(patchBody(calls), { work_notes: CONSERVATIVE_NOTE });
    assert.equal(result.disposition, 'TRUE POSITIVE');
    assert.equal(result.unverified, true);
    assert.equal(result.action, 'noted');
    assert.equal(result.closed, false);
    assert.equal(result.leftOpen, true);
    assert.equal(result.url, `${INSTANCE}/nav_to.do?uri=${TABLE}.do?sys_id=${SYS_ID}`);
  });

  it('Scenario: Given ServiceNow stores the closed state but clears the substate, when closeAvitAsFalsePositive runs, then it reports not closed', async () => {
    const calls = [];
    const result = await sn.closeAvitAsFalsePositive(
      CREDS,
      AVIT,
      { note: 'fixture note', files: [] },
      { fetchImpl: avitInstance(calls, { stored: { state: '3', substate: '' } }) },
    );
    assert.deepEqual(patchBody(calls), {
      state: '3',
      substate: '3',
      work_notes: 'fixture note',
      close_notes: 'fixture note',
    });
    assert.equal(result.closed, false);
    assert.equal(result.state, '3');
    assert.equal(result.substate, '');
  });
});
