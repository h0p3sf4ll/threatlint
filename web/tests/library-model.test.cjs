'use strict';

/**
 * The shared library model (web/lib/data/library-model.cjs): scope and owner from the session user, the
 * gateway's validation of what a worker publishes, query filters and download names.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const model = require('../lib/data/library-model.cjs');
const { publishedReport, files } = require('./helpers/library-conformance.cjs');
const { heapKeptBy, parsedText, MiB } = require('./helpers/library-heap.cjs');

const USER = '11111111-1111-4111-8111-111111111111';

describe('Feature: scope and owner come from the verified session user only', () => {
  it('Scenario: Given a company user and a personal user when the scope is derived then it is org:<organizationId> or personal:<userId>', () => {
    assert.equal(
      model.libraryScope({ id: USER, company: { slug: 'acme', organizationId: 'org_Acme123' } }),
      'org:org_Acme123',
    );
    assert.equal(model.libraryScope({ id: USER }), `personal:${USER}`);
  });

  it('Scenario: Given users without a valid id or company organization when the scope is derived then it is a 401', () => {
    for (const user of [
      null,
      { id: 'not-a-uuid' },
      { id: USER, company: { organizationId: 'acme' } },
      { id: USER, company: { organizationId: "org_x' OR 1=1" } },
    ])
      assert.throws(
        () => model.libraryScope(user),
        error => error.status === 401,
      );
  });

  it('Scenario: Given a display name with control characters when the owner is derived then it is one clean line of at most 80 characters, with a fallback', () => {
    assert.deepEqual(model.libraryOwner({ id: USER, displayName: 'Alice\u0000\n Analyst' }), {
      id: USER,
      name: 'Alice Analyst',
    });
    assert.equal(model.libraryOwner({ id: USER, displayName: 'x'.repeat(200) }).name.length, 80);
    assert.equal(model.libraryOwner({ id: USER }).name, 'Company member');
  });
});

describe('Feature: what a worker publishes is validated by the gateway', () => {
  it('Scenario: Given a valid PublishedReport when it is normalized then fields are bounded, the workspace path is reduced to a name and severity counts follow', () => {
    const value = model.normalizePublishedReport(
      publishedReport({
        id: 'aaaaaaaa-0000-4000-8000-000000000001',
        workspace: '/Users/someone/private/checkout-service',
        title: '  Review\u0007 of\tcheckout  ',
        sourceKind: 'unknown-kind',
        owner: { id: 'forged', name: 'Mallory' },
        scope: 'org:org_Other',
      }),
      'aaaaaaaa-0000-4000-8000-000000000001',
    );
    assert.equal(value.workspace, 'checkout-service');
    assert.equal(value.title, 'Review of checkout');
    assert.equal(value.sourceKind, 'other');
    assert.equal(Object.hasOwn(value, 'owner'), false);
    assert.equal(Object.hasOwn(value, 'scope'), false);
    assert.deepEqual(model.severityCounts(value.findings), {
      CRITICAL: 0,
      HIGH: 1,
      MEDIUM: 0,
      LOW: 1,
      INFO: 0,
      UNSPECIFIED: 0,
    });
    for (const workspace of [
      'C:\\Users\\someone\\repo',
      'C:repo',
      '~/repo',
      '~repo',
      'repo/',
      '\\\\server\\share\\repo',
      'src\\repo',
      '../../repo',
      'a/./../repo',
    ])
      assert.equal(
        model.normalizePublishedReport(publishedReport({ workspace })).workspace,
        'repo',
        workspace,
      );
    for (const workspace of ['contoso/payments', 'group/subgroup/api', 'payments'])
      assert.equal(
        model.normalizePublishedReport(publishedReport({ workspace })).workspace,
        workspace,
      );
  });

  it('Scenario: Given reports missing a required field, with another id, or for an AVIT batch when normalized then each is refused with a specific reason', () => {
    const cases = [
      [{ id: '../escape' }, /id is missing or malformed/],
      [{ agentId: 'Bad Agent' }, /no valid agent id/],
      [{ title: '   ' }, /no title/],
      [{ createdAt: -1 }, /no creation time/],
      [{ findings: 'none' }, /no findings list/],
      [{ version: '' }, /no version/],
      [{ avit: { number: 'AVIT0001' } }, /AVIT batch reports .* never published/],
      [{ provenance: { avit: true } }, /AVIT/],
      [{ source: { kind: 'avit' } }, /AVIT/],
      [{ source: { kind: 'avit-review' } }, /AVIT/],
      [{ sourceKind: 'avit-review' }, /AVIT/],
      [{ findings: Array.from({ length: 5001 }, () => ({ id: 'A-1' })) }, /at most 5000/],
    ];
    for (const [overrides, message] of cases)
      assert.throws(
        () => model.normalizePublishedReport(publishedReport(overrides)),
        error => error.rejected === true && message.test(error.message),
        JSON.stringify(Object.keys(overrides)),
      );
    assert.throws(
      () =>
        model.normalizePublishedReport(
          publishedReport({ id: 'aaaaaaaa-0000-4000-8000-000000000002' }),
          'aaaaaaaa-0000-4000-8000-000000000003',
        ),
      /answered with report/,
    );
    assert.throws(() => model.normalizePublishedReport(null), /no report/);
  });

  it('Scenario: Given an upload with an http or credentialed record URL and a malformed record number when normalized then only safe https links and valid numbers remain', () => {
    const value = model.normalizePublishedReport(
      publishedReport({
        upload: {
          target: 'servicenow',
          state: 'succeeded',
          message: 'Uploaded to ISST0035859.',
          finishedAt: 10,
          records: [
            { number: 'ISST0035859', state: 'succeeded', url: 'https://example.service-now.com/x' },
            {
              number: 'ISST0035860',
              state: 'failed',
              url: 'javascript:alert(1)',
              message: 'HTTP 403',
            },
            { number: 'ISST1', state: 'succeeded', url: 'https://user:pw@example.test/' },
            { number: '<script>', state: 'succeeded' },
          ],
        },
      }),
    );
    assert.deepEqual(value.upload, {
      target: 'servicenow',
      state: 'succeeded',
      records: [
        { number: 'ISST0035859', state: 'succeeded', url: 'https://example.service-now.com/x' },
        { number: 'ISST0035860', state: 'failed', message: 'HTTP 403' },
        { number: 'ISST1', state: 'succeeded' },
      ],
      message: 'Uploaded to ISST0035859.',
      finishedAt: 10,
    });
    assert.equal(
      model.normalizePublishedReport(publishedReport({ upload: { state: 'odd' } })).upload,
      null,
    );
    assert.equal(
      model.normalizePublishedReport(
        publishedReport({ upload: { target: 'other', state: 'pending' } }),
      ).upload,
      null,
    );
  });

  it('Scenario: Given an upload whose report was attached but a later step failed when normalized then the succeeded record keeps its bounded warning and URL', () => {
    const value = model.normalizePublishedReport(
      publishedReport({
        upload: {
          target: 'servicenow',
          state: 'succeeded',
          message: 'Uploaded to ISST0035859, but the summary could not be attached.',
          finishedAt: 10,
          records: [
            {
              number: 'ISST0035859',
              state: 'succeeded',
              url: 'https://example.service-now.com/x',
              warning: `The summary could not be attached (HTTP 403).\n${'x'.repeat(900)}`,
            },
            { number: 'ISST0035860', state: 'succeeded', warning: 42 },
          ],
        },
      }),
    );
    const [first, second] = value.upload.records;
    assert.equal(first.state, 'succeeded');
    assert.equal(first.url, 'https://example.service-now.com/x');
    assert.equal(first.warning.length, 500);
    assert.match(first.warning, /^The summary could not be attached \(HTTP 403\)\. x+$/);
    assert.equal(Object.hasOwn(second, 'warning'), false);
    assert.equal(
      value.upload.message,
      'Uploaded to ISST0035859, but the summary could not be attached.',
    );
  });

  const uploadText = records =>
    records.reduce(
      (total, record) =>
        total +
        (record.url || '').length +
        (record.message || '').length +
        (record.warning || '').length,
      0,
    );

  it('Scenario: Given an upload with fifty records each carrying the longest link, message and warning when normalized then the warnings keep their text first, in order, until the upload text budget is spent, and the rest keep number and state', () => {
    const records = Array.from({ length: 50 }, (_, index) => ({
      number: `ISST${index}`,
      state: index ? 'succeeded' : 'failed',
      url: `https://contoso.example/${'u'.repeat(1970)}${index}`,
      message: 'm'.repeat(1000),
      warning: 'w'.repeat(500),
    }));
    const { upload } = model.normalizePublishedReport(
      publishedReport({ upload: { state: 'succeeded', records } }),
    );
    assert.equal(upload.records.length, 50);
    const warned = model.LIMITS.uploadText / 500;
    assert.deepEqual(
      upload.records.map(record => record.warning === 'w'.repeat(500)),
      Array.from({ length: 50 }, (_, index) => index < warned),
    );
    assert.ok(uploadText(upload.records) <= model.LIMITS.uploadText);
    assert.deepEqual(upload.records.at(-1), { number: 'ISST49', state: 'succeeded' });
  });

  it('Scenario: Given an upload to fifty records with realistic links and messages whose last record warns when normalized then the links and messages fill the budget in order and the last record still keeps its warning', () => {
    const records = Array.from({ length: 50 }, (_, index) => {
      const number = `ISST${String(index + 1).padStart(7, '0')}`;
      return {
        number,
        state: 'succeeded',
        url: `https://contoso.service-now.com/nav_to.do?uri=x_isst_record.do?sys_id=${'a'.repeat(32)}`,
        message:
          'Replaced 1 earlier Threatlint report file. Attached threatlint-report.pdf and threatlint-summary.pdf. No ticket fields were changed.',
        ...(index === 49
          ? { warning: 'ServiceNow refused the summary attachment (HTTP 403).' }
          : {}),
      };
    });
    const { upload } = model.normalizePublishedReport(
      publishedReport({ upload: { state: 'succeeded', records } }),
    );
    const linked = upload.records.findIndex(record => !record.url);
    assert.ok(linked > 10, `the first ${linked} records keep their link and message`);
    assert.ok(
      upload.records.slice(linked).every(record => !record.url && !record.message),
      'records past the budget keep no link or message',
    );
    assert.deepEqual(upload.records.at(-1), {
      number: 'ISST0000050',
      state: 'succeeded',
      warning: 'ServiceNow refused the summary attachment (HTTP 403).',
    });
    assert.ok(uploadText(upload.records) <= model.LIMITS.uploadText);
  });

  it('Scenario: Given a shaped report when its stored text is measured then every stored text column counts in UTF-8, jsonb columns as PostgreSQL prints them, and its files add to the quota cost', () => {
    const report = model.normalizePublishedReport(
      publishedReport({
        title: 'Té',
        label: 'L',
        sourceLabel: '',
        workspace: '',
        summary: 'ab',
        conversionNote: 'c',
        quality: { status: 'ok', issues: ['x', 'y'] },
        upload: null,
        findings: [
          {
            id: 'F-1',
            title: 't',
            evidence: ['a:1', 'é:2'],
            body: 'body',
            rule: '',
            cwe: '',
            scanner: '',
            fingerprint: '',
          },
        ],
      }),
    );
    // Té (3) + L (1) + ab (2) + c (1) + {"issues": ["x", "y"], "status": "ok"} (38) + F-1 (3) +
    // t (1) + a:1 (3, location) + body (4) + ["a:1", "é:2"] (15).
    assert.equal(model.reportTextBytes(report), 3 + 1 + 2 + 1 + 38 + 3 + 1 + 3 + 4 + 15);
    assert.deepEqual(model.reportCost(report, { md: Buffer.alloc(10) }), {
      bytes: 10 + model.reportTextBytes(report),
      findings: 1,
    });
  });

  it('Scenario: Given lone UTF-16 surrogates from JSON escapes, and a pair cut by a length limit, when a report is normalized then every text is well-formed with U+FFFD in their place', () => {
    const sent = JSON.parse(
      JSON.stringify(
        publishedReport({
          title: `Review \ud800 of checkout`,
          summary: 'Summary \udc00 text',
          quality: { status: 'needs-review', issues: ['bad \udc00 issue'], note: 'n \ud83d' },
          findings: [
            {
              id: 'AR-001',
              title: `${'x'.repeat(499)}😀`,
              evidence: ['src/a.js:1 \ud800'],
              body: 'Body \ud800 text',
              rule: 'rule \udfff',
            },
          ],
          upload: {
            state: 'failed',
            message: 'Not uploaded \ud800',
            records: [
              { number: 'ISST1', state: 'failed', message: 'm \udc00', warning: 'w \ud800' },
            ],
          },
        }),
      ),
    );
    const value = model.normalizePublishedReport(sent);
    const texts = JSON.stringify(value);
    assert.equal(/\\ud[89a-f][0-9a-f]{2}/i.test(texts), false, texts);
    assert.equal(value.title, 'Review � of checkout');
    assert.equal(value.summary, 'Summary � text');
    assert.deepEqual(value.quality.issues, ['bad � issue']);
    assert.equal(value.findings[0].title, `${'x'.repeat(499)}�`);
    assert.deepEqual(value.findings[0].evidence, ['src/a.js:1 �']);
    assert.equal(value.findings[0].body, 'Body � text');
    assert.equal(value.upload.records[0].warning, 'w �');
  });

  it('Scenario: Given worker text far longer than the library keeps, as JSON.parse makes it, when the gateway normalizes it (normalizePublishedReport, ownLine) then what is kept holds none of the original in memory', async () => {
    const field = 2_000_000;
    const { kept, retained } = await heapKeptBy(async () => {
      const shaped = [];
      for (let index = 0; index < 12; index++) {
        const sent = JSON.parse(
          JSON.stringify(
            publishedReport({
              title: `${'T'.repeat(field)}${index}`,
              summary: `${'s'.repeat(field)}${index}`,
              findings: [
                {
                  id: 'AR-001',
                  title: `${'t'.repeat(field)}${index}`,
                  rule: `${'r'.repeat(field)}${index}`,
                  // No evidence: the location is the body's `- Location:` line, a part of the body.
                  body: `- Location: \`src/checkout/payment-${index}.js:12\`\n${'b'.repeat(field)}`,
                },
              ],
            }),
          ),
        );
        shaped.push(
          model.normalizePublishedReport(sent),
          model.ownLine(parsedText(field, 'l', String(index)), 200),
        );
      }
      return shaped;
    });
    const [first] = kept;
    assert.equal(first.title.length, 500);
    assert.equal(first.findings[0].rule.length, 300);
    assert.equal(first.findings[0].location, 'src/checkout/payment-0.js:12');
    assert.equal(first.findings[0].body.length, 200_000);
    // Each report sends about 10 MB; it keeps its 8,000-character summary, 200,000-character body
    // and a few hundred characters of each line, about 0.2 MB.
    assert.ok(retained < 12 * MiB, `the shaped reports keep ${Math.round(retained / MiB)} MiB`);
  });

  it('Scenario: Given a report the local library shapes when it is shaped then no text is copied, while the gateway copies every text it keeps of a worker, so the local list, findings and facets pay nothing for the gateway’s memory guarantee', () => {
    const report = JSON.parse(
      JSON.stringify(
        publishedReport({
          findings: Array.from({ length: 50 }, (_, index) => ({
            id: `AR-${index}`,
            title: `Use of eval with user-controlled input ${index}`,
            rule: 'javascript.lang.security.audit.eval-detected',
            body: 'Body of the finding. '.repeat(5),
            evidence: [`src/app/routes/users-${index}.js:142`],
          })),
        }),
      ),
    );
    const original = Buffer.from;
    let copies = 0;
    Buffer.from = function (...args) {
      if (typeof args[0] === 'string') copies++;
      return original.apply(this, args);
    };
    try {
      model.libraryRecord(model.shapePublishedReport(report));
      model.line('One line of display text, longer than a copy');
      assert.equal(copies, 0, 'the local library copies no text');
      model.normalizePublishedReport(report);
      assert.ok(copies >= 50 * 4, `the gateway copies each finding's texts (${copies} copies)`);
      copies = 0;
      model.ownLine('One line of display text, longer than a copy');
      assert.equal(copies, 1);
    } finally {
      Buffer.from = original;
    }
  });

  it('Scenario: Given a local reference with path characters when normalized then it is dropped, so the reader URL falls back to the library', () => {
    const report = model.normalizePublishedReport(
      publishedReport({
        local: { sessionId: '../x', agentId: 'appsec-code-reviewer', timestamp: 1 },
      }),
    );
    assert.equal(report.local, null);
    const record = { ...report, ownerId: USER, ownerName: 'A', formats: { md: true } };
    assert.equal(
      model.reportDto(record, USER).previewUrl,
      `/api/library/reports/${encodeURIComponent(report.id)}`,
    );
  });

  it('Scenario: Given artifacts when validated then Markdown is required, each must be bytes and within the size limit', () => {
    assert.deepEqual(Object.keys(model.normalizeArtifacts(files({ docx: true }), 1000)), [
      'md',
      'pdf',
      'docx',
    ]);
    assert.throws(() => model.normalizeArtifacts({ pdf: Buffer.from('x') }, 1000), /no Markdown/);
    assert.throws(() => model.normalizeArtifacts({ md: 'text' }, 1000), /not binary/);
    assert.throws(
      () => model.normalizeArtifacts({ md: Buffer.alloc(11) }, 10),
      error => error.code === 'library_artifact_too_large',
    );
  });
});

describe('Feature: library quotas and storage refusals', () => {
  const empty = () => ({
    owner: { reports: 0, bytes: 0, findings: 0 },
    scope: { reports: 0, bytes: 0, findings: 0 },
  });

  it('Scenario: Given the defaults and overrides when the quotas are read then the generous defaults apply and only known positive whole numbers are accepted', () => {
    assert.deepEqual(model.libraryQuotas(), {
      ownerReports: 2000,
      ownerBytes: 2 * 1024 ** 3,
      ownerFindings: 100_000,
      scopeReports: 20_000,
      scopeBytes: 20 * 1024 ** 3,
      scopeFindings: 500_000,
    });
    assert.equal(model.libraryQuotas({ ownerReports: 5 }).ownerReports, 5);
    assert.throws(() => model.libraryQuotas({ reports: 5 }), /Unknown report library quota/);
    for (const value of [0, -1, 1.5, '5', Infinity])
      assert.throws(() => model.libraryQuotas({ scopeBytes: value }), /positive whole number/);
  });

  it('Scenario: Given usage at each quota when one more report would pass it then it is refused with library_quota_exceeded naming the quota, and a report that fits is not', () => {
    const quotas = model.libraryQuotas({
      ownerReports: 2,
      scopeReports: 3,
      ownerBytes: 100,
      scopeBytes: 150,
      ownerFindings: 10,
      scopeFindings: 15,
    });
    const cost = { bytes: 10, findings: 1 };
    const cases = [
      ['ownerReports', { owner: { reports: 2 } }, /you already keep 2 reports/],
      ['scopeReports', { scope: { reports: 3 } }, /the library already holds 3 reports/],
      [
        'ownerBytes',
        { owner: { bytes: 91 } },
        /its files and findings \(10 bytes\) would take your reports past the 100 bytes one member may keep/,
      ],
      [
        'scopeBytes',
        { scope: { bytes: 141 } },
        /its files and findings \(10 bytes\) would take the library past the 150 bytes it keeps/,
      ],
      ['ownerFindings', { owner: { findings: 10 } }, /past the 10 findings one member may keep/],
      ['scopeFindings', { scope: { findings: 15 } }, /past the 15 findings it keeps/],
    ];
    for (const [quota, used, message] of cases) {
      const usage = empty();
      Object.assign(usage.owner, used.owner);
      Object.assign(usage.scope, used.scope);
      const refusal = model.quotaRefusal(usage, cost, quotas);
      assert.equal(refusal.code, 'library_quota_exceeded', quota);
      assert.equal(refusal.rejected, true);
      assert.equal(refusal.quota, quota);
      assert.match(refusal.message, /^Not published: /);
      assert.match(refusal.message, message);
      assert.ok(refusal.message.length <= 300, refusal.message);
    }
    const fits = empty();
    Object.assign(fits.owner, { reports: 1, bytes: 90, findings: 9 });
    Object.assign(fits.scope, { reports: 2, bytes: 140, findings: 14 });
    assert.equal(model.quotaRefusal(fits, cost, quotas), null);
    assert.equal(model.sizeText(2 * 1024 ** 3), '2 GiB');
    assert.equal(model.sizeText(1536 * 1024), '1.5 MiB');
  });

  it('Scenario: Given a member at their byte quota when a new version of a report the library holds comes then a minor one (no new finding, at most UPDATE_ALLOWANCE.growth bytes more, such as an upload outcome) uses the headroom, one that does not grow is never refused, and a new report or a larger update is refused as before', () => {
    const quotas = model.libraryQuotas({
      ownerReports: 2,
      scopeReports: 10,
      ownerBytes: 16 * MiB,
      scopeBytes: 64 * MiB,
      ownerFindings: 100,
      scopeFindings: 1000,
    });
    assert.deepEqual(model.UPDATE_ALLOWANCE, { growth: 64 * 1024, headroom: 1 / 16 });
    assert.equal(model.updateBound(16 * MiB), 17 * MiB);
    // The other reports of the member take 15 MiB; the held one 1 MiB and 40 findings: 16 MiB in all.
    const held = { bytes: MiB, findings: 40 };
    const usage = (owner = {}) => ({
      owner: { reports: 1, bytes: 15 * MiB, findings: 60, ...owner },
      scope: { reports: 5, bytes: 30 * MiB, findings: 300 },
    });
    const quota = (...args) => model.quotaRefusal(...args)?.quota ?? null;
    const outcome = { bytes: MiB + 2048, findings: 40 };
    assert.equal(quota(usage(), outcome, quotas, held), null, 'the upload outcome is published');
    assert.equal(quota(usage(), outcome, quotas), 'ownerBytes', 'a new report of that cost is not');
    assert.equal(
      quota(usage(), { bytes: MiB + 64 * 1024 + 1, findings: 40 }, quotas, held),
      'ownerBytes',
      'an update that grows more than the allowance is not',
    );
    assert.equal(
      quota(usage({ bytes: 16 * MiB }), outcome, quotas, held),
      'ownerBytes',
      'nor one past the headroom',
    );
    assert.equal(
      quota(usage(), { bytes: MiB, findings: 41 }, quotas, held),
      'ownerFindings',
      'an update with one more finding counts its findings',
    );
    // Usage over every quota (lowered since): an update that does not grow, or takes no new report,
    // is still published; a new report is refused.
    const over = usage({ reports: 2, bytes: 20 * MiB, findings: 200 });
    assert.equal(quota(over, { bytes: MiB - 10, findings: 40 }, quotas, held), null);
    assert.equal(quota(over, { bytes: 10, findings: 0 }, quotas), 'ownerReports');
  });

  it('Scenario: Given a library kept in files when a report would take it or one member past the memory kept for it then each refusal names its quota and remedy in one bounded reason', () => {
    const scope = model.memoryRefusal(128 * 1024 ** 2);
    assert.equal(scope.quota, 'scopeMemory');
    assert.match(scope.message, /^Not published: this library is full on this server .*128 MiB/);
    const owner = model.memoryRefusal(32 * 1024 ** 2, 'ownerMemory');
    assert.equal(owner.quota, 'ownerMemory');
    assert.equal(owner.code, 'library_quota_exceeded');
    assert.equal(owner.rejected, true);
    assert.match(
      owner.message,
      /^Not published: it would take your reports past the 32 MiB of report details one member may keep in memory on this server .*Delete reports you no longer need/,
    );
    for (const refusal of [scope, owner]) assert.ok(refusal.message.length <= 300);
  });

  it('Scenario: Given database errors when classified then SQLSTATE class 22 is this report data and becomes a refusal, anything else is not', () => {
    assert.equal(model.isDataError({ code: '22P02' }), true);
    assert.equal(model.isDataError({ code: '22021' }), true);
    for (const code of ['08006', '23505', 'library_report_invalid', undefined, '220'])
      assert.equal(model.isDataError({ code }), false, String(code));
    const refusal = model.dataRejection({ code: '22P02' });
    assert.equal(refusal.rejected, true);
    assert.equal(refusal.code, 'library_report_invalid');
    assert.match(refusal.message, /could not store this report's data \(database error 22P02\)/);
  });
});

describe('Feature: browser query filters', () => {
  it('Scenario: Given no query when filters are parsed then the defaults apply, and _profile and unknown keys are ignored', () => {
    assert.deepEqual(model.parseReportFilters({ _profile: USER, other: 'x' }), {
      q: '',
      source: '',
      agent: '',
      mine: false,
      offset: 0,
      limit: 50,
    });
    assert.deepEqual(
      model.parseFindingFilters({
        q: '  SQL   Injection ',
        severity: 'high',
        disposition: 'true positive',
        source: 'scan-import',
        report: 'aaaaaaaa-0000-4000-8000-000000000001',
        mine: '1',
        offset: '50',
        limit: '200',
      }),
      {
        q: 'sql injection',
        severity: 'HIGH',
        disposition: 'TRUE POSITIVE',
        source: 'scan-import',
        report: 'aaaaaaaa-0000-4000-8000-000000000001',
        mine: true,
        offset: 50,
        limit: 200,
      },
    );
  });

  it('Scenario: Given invalid filters when parsed then each is a 400 naming the filter and the allowed values', () => {
    const cases = [
      [
        () => model.parseFindingFilters({ severity: 'URGENT' }),
        /Unknown severity 'URGENT'. Use CRITICAL/,
      ],
      [() => model.parseFindingFilters({ source: 'ftp' }), /Unknown source 'ftp'/],
      [() => model.parseFindingFilters({ report: '../x' }), /Unknown report id/],
      [
        () => model.parseFindingFilters({ limit: '201' }),
        /limit must be a whole number from 1 to 200/,
      ],
      [() => model.parseFindingFilters({ limit: '0' }), /limit/],
      [() => model.parseReportFilters({ offset: '-1' }), /offset must be a whole number/],
      [() => model.parseReportFilters({ offset: '1.5' }), /offset/],
      [() => model.parseReportFilters({ mine: 'yes' }), /mine must be 1 or 0/],
      [() => model.parseReportFilters({ q: 'x'.repeat(201) }), /longer than 200/],
      [() => model.parseReportFilters({ q: ['a', 'b'] }), /Give the q filter once/],
      [() => model.parseReportFilters({ agent: 'Bad Agent' }), /Unknown agent/],
    ];
    for (const [parse, message] of cases)
      assert.throws(parse, error => error.status === 400 && message.test(error.message));
  });

  it('Scenario: Given route parameters when the report id and format are checked then a malformed id or unknown format is a 404', () => {
    assert.equal(
      model.reportIdOf('aaaaaaaa-0000-4000-8000-000000000001'),
      'aaaaaaaa-0000-4000-8000-000000000001',
    );
    assert.throws(
      () => model.reportIdOf('..'),
      error => error.status === 404,
    );
    assert.equal(model.formatOf('docx'), 'docx');
    assert.throws(
      () => model.formatOf('html'),
      error => error.status === 404 && /Use md, pdf or docx/.test(error.message),
    );
  });
});

describe('Feature: download names', () => {
  it('Scenario: Given titles with quotes, separators, newlines and non-ASCII letters when a download name is made then it is ASCII word characters, dots and dashes only', () => {
    assert.equal(
      model.downloadName('Löwe "quoted"\r\n/../evil; name', 'id', 'pdf'),
      'Lo-we-quoted-.-evil-name.pdf',
    );
    assert.equal(model.downloadName('', 'aaaaaaaa-0000', 'md'), 'threatlint-report-aaaaaaaa.md');
    assert.equal(model.downloadName('...', 'bbbbbbbb', 'docx'), 'threatlint-report-bbbbbbbb.docx');
  });
});
