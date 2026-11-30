'use strict';
// Never read the developer's saved ~/.threatlint config.
process.env.THREATLINT_HOME = require('node:fs').mkdtempSync(
  require('node:path').join(require('node:os').tmpdir(), 'threatlint-home-'),
);
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  parseAvitNumbers,
  validateInstanceUrl,
  validateCredentials,
  fetchAvits,
  avitsMarkdown,
  loadAvitAttachment,
} = require('../lib/servicenow.cjs');

const INSTANCE = 'https://example.service-now.com';
const json = body => ({ ok: true, status: 200, json: async () => body });

describe('AVIT numbers and instance URLs', () => {
  it('normalizes, de-duplicates, and bounds AVIT lists', () => {
    assert.deepEqual(
      parseAvitNumbers('avit000000000001234, AVIT000000000001235\nAVIT000000000001234'),
      ['AVIT000000000001234', 'AVIT000000000001235'],
    );
    assert.throws(() => parseAvitNumbers('AVIT12'), /Not an AVIT/);
    assert.deepEqual(
      parseAvitNumbers('AVIT0042599'),
      ['AVIT0042599'],
      'other tools use shorter AVIT numbers',
    );
    assert.throws(() => parseAvitNumbers('AVIT123456'), /7 to 15 digits/);
    assert.deepEqual(
      parseAvitNumbers('AVIT000000095938462'),
      ['AVIT000000095938462'],
      'production AVITs have 15 digits',
    );
    assert.throws(() => parseAvitNumbers('AVIT0000000959384621'), /Not an AVIT/);
    assert.throws(() => parseAvitNumbers(''), /at least one/);
    assert.equal(
      parseAvitNumbers(Array.from({ length: 1000 }, (_, i) => `AVIT${String(i).padStart(15, '0')}`))
        .length,
      1000,
      'no count limit',
    );
  });
  it('accepts only HTTPS ServiceNow origins because the client secret is sent there', () => {
    assert.equal(validateInstanceUrl('https://Example.service-now.com/'), INSTANCE);
    for (const bad of [
      'http://example.service-now.com',
      'https://user:pw@example.service-now.com',
      'https://example.service-now.com/login',
      'https://service-now.com.attacker.example',
      'https://attacker.example',
    ]) {
      assert.throws(() => validateInstanceUrl(bad), /ServiceNow/);
    }
  });
  it('requires both client credentials and explains where to find them', () => {
    assert.throws(
      () => validateCredentials({ instance: INSTANCE, clientId: 'id' }),
      /Parameter Store/,
    );
  });
});

describe('AVIT retrieval', () => {
  it('uses client credentials, follows same-instance references only, and keeps request order', async () => {
    const calls = [];
    const fetchImpl = async (url, options) => {
      calls.push({ url, options });
      if (url.endsWith('/oauth_token.do')) return json({ access_token: 'token' });
      if (url.includes('/sysrule_view'))
        return json({ result: [{ condition: 'u_scm_toolISNOTEMPTY' }] });
      if (url.includes('u_scm_toolISNOTEMPTY'))
        return json({
          result: ['AVIT000000000000001', 'AVIT000000000000002', 'AVIT000000000000003'].map(
            number => ({ number }),
          ),
        });
      if (url.includes('/api/now/table/sn_vul_app_vulnerable_item'))
        return json({
          result: [
            {
              number: { display_value: 'AVIT000000000000002' },
              u_security_finding_source: { display_value: 'SCA' },
              sys_mod_count: { value: '4' },
              description: { display_value: 'line one\nline two' },
            },
            {
              number: { display_value: 'AVIT000000000000005' },
              u_security_finding_source: { display_value: 'SAST' },
            },
            {
              number: { display_value: 'AVIT000000000000001' },
              vulnerability: {
                display_value: 'SSRF rule',
                link: `${INSTANCE}/api/now/table/sn_vul_app_vulnerability_entry/abc`,
              },
            },
            {
              number: { display_value: 'AVIT000000000000003' },
              scanner: { display_value: 'Semgrep' },
              vulnerability: {
                display_value: 'x',
                link: 'https://attacker.example/api/now/table/x/1',
              },
            },
          ],
        });
      if (url.includes('sn_vul_app_vulnerability_entry/abc'))
        return json({ result: { id: 'semgrep:tainted-ssrf', cwe: 'CWE-918', category: 'SAST' } });
      throw new Error(`unexpected ${url}`);
    };
    const { items, missing, excluded } = await fetchAvits(
      { instance: INSTANCE, clientId: 'id', clientSecret: 's' },
      [
        'AVIT000000000000001',
        'AVIT000000000000002',
        'AVIT000000000000003',
        'AVIT000000000000004',
        'AVIT000000000000005',
      ],
      { fetchImpl },
    );
    assert.deepEqual(
      items.map(item => item.fields.number),
      ['AVIT000000000000001', 'AVIT000000000000002', 'AVIT000000000000003', 'AVIT000000000000005'],
    );
    assert.deepEqual(missing, ['AVIT000000000000004']);
    assert.deepEqual(excluded, []);
    assert.deepEqual(
      items.map(item => item.view),
      ['CodeSecurity', 'CodeSecurity', 'CodeSecurity', 'Other'],
    );
    assert.equal(items[0].references.vulnerability.cwe, 'CWE-918');
    assert.deepEqual(items[2].references, {});
    assert.equal(items[1].fields.sys_mod_count, undefined);
    assert.equal(calls.length, 5, 'token, AVITs, reference, view rule, view membership');
    assert.match(calls[0].options.body, /grant_type=client_credentials/);
    assert.equal(calls[1].options.headers.Authorization, 'Bearer token');
    assert.ok(calls.every(call => call.options.redirect === 'error'));
    const markdown = avitsMarkdown(
      INSTANCE,
      items,
      ['AVIT000000000000001', 'AVIT000000000000002', 'AVIT000000000000003', 'AVIT000000000000004'],
      missing,
      new Date('2026-10-20T12:00:00Z'),
    );
    assert.match(markdown, /## AVIT000000000000001/);
    assert.match(markdown, /### Referenced vulnerability/);
    assert.match(markdown, /Not found or not readable: AVIT000000000000004/);
    assert.match(markdown, /~~~text\nline one\nline two\n~~~/);
    assert.match(markdown, /untrusted evidence/);
  });
  it('reports authentication failures and empty results without leaking credentials', async () => {
    const denied = async () => ({ ok: false, status: 401, json: async () => ({}) });
    await assert.rejects(
      fetchAvits(
        { instance: INSTANCE, clientId: 'id', clientSecret: 'very-secret' },
        ['AVIT000000000000001'],
        { fetchImpl: denied },
      ),
      error => /HTTP 401/.test(error.message) && !/very-secret/.test(error.message),
    );
    const empty = async url =>
      json(url.endsWith('/oauth_token.do') ? { access_token: 't' } : { result: [] });
    await assert.rejects(
      loadAvitAttachment(
        { instance: INSTANCE, clientId: 'id', clientSecret: 's' },
        ['AVIT000000000000001'],
        { fetchImpl: empty },
      ),
      /No AVITs were returned/,
    );
  });
  it('reviews AVITs outside the CodeSecurity view too, marked as another tool', async () => {
    const other = async url =>
      json(
        url.endsWith('/oauth_token.do')
          ? { access_token: 't' }
          : url.includes('/sysrule_view')
            ? { result: [] }
            : {
                result: [
                  {
                    number: { display_value: 'AVIT0042599' },
                    u_scan_source: { display_value: 'DAST' },
                  },
                ],
              },
      );
    const loaded = await loadAvitAttachment(
      { instance: INSTANCE, clientId: 'id', clientSecret: 's' },
      ['AVIT0042599'],
      { fetchImpl: other },
    );
    assert.equal(loaded.retrieved, 1);
  });
});

describe('AVIT aggregate filters (metrics page)', () => {
  const { validateAggregateFilters, aggregateQuery } = require('../lib/servicenow.cjs');

  it('accepts the source-control, finding-type, risk, and state filters', () => {
    const f = validateAggregateFilters({
      scm: 'ado',
      organization: 'acme',
      project: 'web',
      repository: 'shop',
      branch: 'main',
      findingType: 'sast',
      riskRating: '2',
      state: '1',
    });
    assert.deepEqual(f, {
      scm: 'ado',
      organization: 'acme',
      project: 'web',
      repository: 'shop',
      branch: 'main',
      findingType: 'sast',
      riskRating: '2',
      state: '1',
    });
  });

  it('rejects a project without Azure DevOps, and unknown enum values', () => {
    assert.throws(
      () => validateAggregateFilters({ scm: 'github', project: 'web' }),
      /only to Azure DevOps/,
    );
    assert.throws(() => validateAggregateFilters({ scm: 'bitbucket' }), /github or ado/);
    assert.throws(
      () => validateAggregateFilters({ findingType: 'iac' }),
      /sast, sca, secrets, or dast/,
    );
    assert.throws(() => validateAggregateFilters({ repository: 'a;b' }), /repository contains/);
  });

  it('builds a ServiceNow query from resolved instance columns', () => {
    const columns = {
      scm_tool: 'u_scm_tool',
      organization: 'u_org',
      project: 'u_proj',
      repository: 'u_repo',
      branch: 'u_branch',
      finding_source: 'u_sfs',
    };
    const query = aggregateQuery(
      {
        scm: 'ado',
        organization: 'acme',
        project: 'web',
        repository: 'shop',
        branch: 'main',
        findingType: 'secrets',
        riskRating: '2',
        state: '1',
      },
      columns,
    );
    assert.ok(query.includes('risk_rating=2') && query.includes('state=1'));
    assert.ok(query.includes('u_scm_toolLIKEazure'));
    assert.ok(
      query.includes('u_org=acme') &&
        query.includes('u_proj=web') &&
        query.includes('u_repo=shop') &&
        query.includes('u_branch=main'),
    );
    assert.ok(query.includes('u_sfsLIKEsecret')); // 'secrets' queries the 'secret' stem
  });

  it('maps Dynamic (DAST) to the Invicti source column, not the finding source', () => {
    const f = validateAggregateFilters({ findingType: 'dast' });
    assert.deepEqual(f, { findingType: 'dast' });
    assert.equal(
      aggregateQuery({ findingType: 'dast' }, { finding_source: 'u_sfs' }),
      'sourceLIKEinvicti',
    );
  });

  it('maps GitHub Enterprise to a github SCM-tool match', () => {
    const query = aggregateQuery({ scm: 'github' }, { scm_tool: 'u_scm_tool' });
    assert.equal(query, 'u_scm_toolLIKEgithub');
  });
});
