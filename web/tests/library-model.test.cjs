'use strict';

/**
 * The shared library model (web/lib/data/library-model.cjs): scope and owner from the session user, the
 * gateway's validation of what a worker publishes, query filters and download names.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const model = require('../lib/data/library-model.cjs');
const { publishedReport, files } = require('./helpers/library-conformance.cjs');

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
