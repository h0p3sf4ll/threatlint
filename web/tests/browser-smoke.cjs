'use strict';
/** Deterministic end-to-end UI validation. No external services or paid model calls. */
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { makePdf, page: pdfPage } = require('./helpers/pdf-fixture.cjs');
// Never read the developer's real ~/.threatlint (saved GitHub App, PATs) during tests.
process.env.THREATLINT_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));
// The default Workbench built when server.js loads must not open the developer's real state directory.
process.env.THREATLINT_STATE_DIR = path.join(process.env.THREATLINT_HOME, 'default-state');
for (const name of [
  'THREATLINT_GITHUB_APP_ID',
  'THREATLINT_GITHUB_APP_INSTALLATION_ID',
  'THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE',
])
  delete process.env[name];
const { createWorkbench } = require('../server.js');
const { SKILL_MAP } = require('../lib/agents.cjs');

async function trackerMetrics(page) {
  const counts = { 'servicenow-avit': 0, defectdojo: 0 };
  const stamp = '2026-11-04T12:00:00.000Z';
  let refreshFails = false;
  let serviceNowConfigured = true;
  let savedScope = null;
  const scopeRequests = [];
  const aggregateRequests = [];
  let aggregateSummary = null;
  let aggregateFails = false;
  const sources = [
    { id: 'all', label: 'All sources', available: true },
    { id: 'report', label: 'Threatlint reports', available: true },
    { id: 'runtime', label: 'Runtime scans', available: true },
    { id: 'servicenow-avit', label: 'ServiceNow AVIT', available: true },
    { id: 'defectdojo', label: 'DefectDojo', available: true },
  ];
  const json = (route, body, status = 200) =>
    route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  await page.route(/\/api\/metrics\/sources$/, route =>
    refreshFails
      ? json(route, { error: 'Temporary failure' }, 503)
      : json(route, { sources, selected: 'all' }),
  );
  await page.route(/\/api\/trackers$/, route =>
    refreshFails
      ? json(route, { error: 'Temporary failure' }, 503)
      : json(route, {
          trackers: [
            {
              id: 'servicenow-avit',
              label: 'ServiceNow AVIT',
              available: true,
              connected: serviceNowConfigured,
              count: counts['servicenow-avit'],
              lastSyncedAt: counts['servicenow-avit'] ? stamp : null,
              scope: savedScope,
              createdThrough: counts['servicenow-avit'] ? stamp : null,
            },
            {
              id: 'defectdojo',
              label: 'DefectDojo',
              available: true,
              connected: true,
              count: counts.defectdojo,
              lastSyncedAt: counts.defectdojo ? stamp : null,
            },
            {
              id: 'jira',
              label: 'Jira',
              available: false,
              connected: false,
              description: 'Metrics connection not available yet.',
            },
          ],
        }),
  );
  await page.route(/\/api\/trackers\/(servicenow-avit|defectdojo)\/sync$/, route => {
    const id = /\/api\/trackers\/([^/]+)\/sync$/.exec(new URL(route.request().url()).pathname)[1];
    assert.equal(route.request().method(), 'POST');
    if (id === 'servicenow-avit') {
      const { scope } = route.request().postDataJSON();
      scopeRequests.push(scope);
      savedScope =
        scope.type === 'avits'
          ? { type: 'avits', avits: scope.avits.split(/[\s,]+/).filter(Boolean) }
          : scope;
    }
    counts[id] = id === 'servicenow-avit' ? 3 : 5;
    return json(route, { source: id, count: counts[id], lastSyncedAt: stamp });
  });
  await page.route(/\/api\/trackers\/servicenow-avit\/aggregate$/, route => {
    if (route.request().method() === 'GET') return json(route, { summary: aggregateSummary });
    const { filters } = route.request().postDataJSON();
    aggregateRequests.push(filters);
    if (aggregateFails) return json(route, { error: 'ServiceNow summary unavailable' }, 502);
    aggregateSummary = {
      source: 'servicenow-avit',
      mode: 'aggregate',
      scope: 'all-readable-avits',
      asOf: stamp,
      filters,
      total: 67513188,
      falsePositive: 0,
      riskRating: [{ key: '2 - High', value: '2', count: 5792762 }],
      state: [{ key: 'Open', value: '1', count: 9979485 }],
      substate: [{ key: '(blank)', value: '', count: 67459057 }],
      limitations: 'The stored false-positive count uses configured state and substate codes.',
    };
    return json(route, aggregateSummary);
  });
  await page.locator('[data-view="metrics"]').click();
  await page.locator('#metrics-tracker-cards .metrics-tracker-card').first().waitFor();
  await page.locator('#avit-aggregate-form [name="state"]').selectOption('1');
  await page.locator('#avit-aggregate-submit').click();
  await page.locator('#avit-aggregate-result', { hasText: '67,513,188' }).waitFor();
  assert.deepEqual(aggregateRequests[0], { state: '1' });
  assert.match(
    await page.locator('#avit-aggregate-result').innerText(),
    /Risk rating.*State.*Substate/s,
  );
  // Type-ahead: repository suggestions are narrowed by the chosen organization and offered as a datalist.
  const suggestionRequests = [];
  await page.route(/\/api\/trackers\/servicenow-avit\/context-values/, route => {
    const params = Object.fromEntries(new URL(route.request().url()).searchParams);
    suggestionRequests.push(params);
    return json(route, {
      field: params.field,
      values: params.field === 'repository' ? ['shop-api', 'shop-web'] : ['acme'],
    });
  });
  assert.deepEqual(
    await page.locator('#avit-aggregate-form [name="findingType"] option').allTextContents(),
    ['Any', 'Static (SAST)', 'Dynamic (DAST)', 'SCA (dependencies)', 'Secret'],
  );
  await page.locator('#avit-aggregate-form [name="organization"]').fill('acme');
  await page.locator('#avit-aggregate-form [name="repository"]').fill('sh');
  for (
    let tries = 0;
    !suggestionRequests.some(request => request.field === 'repository' && request.q === 'sh') &&
    tries < 50;
    tries++
  )
    await page.waitForTimeout(50);
  await page.waitForFunction(
    () => document.querySelectorAll('#avit-sg-repository option').length === 2,
  );
  const repositoryRequests = suggestionRequests.filter(request => request.field === 'repository');
  assert.deepEqual(
    repositoryRequests[0],
    { field: 'repository', organization: 'acme' },
    'focus with an organization chosen lists its repositories',
  );
  assert.deepEqual(
    repositoryRequests.at(-1),
    { field: 'repository', q: 'sh', organization: 'acme' },
    'typing narrows within the organization',
  );
  await page.locator('#avit-aggregate-form [name="organization"]').fill('');
  await page.locator('#avit-aggregate-form [name="repository"]').fill('');
  aggregateFails = true;
  await page.locator('#avit-aggregate-form [name="riskRating"]').selectOption('2');
  await page.locator('#avit-aggregate-submit').click();
  await page
    .locator('#avit-aggregate-error', { hasText: 'previous summary remains visible' })
    .waitFor();
  assert.match(
    await page.locator('#avit-aggregate-result').innerText(),
    /67,513,188/,
    'a failed aggregate refresh preserves the prior count',
  );
  assert.equal(await page.locator('#metrics-tracker-cards .metrics-tracker-card').count(), 2);
  assert.match(await page.locator('#metrics-tracker-cards').innerText(), /ServiceNow AVIT/);
  assert.match(await page.locator('#metrics-tracker-cards').innerText(), /DefectDojo/);
  await page.locator('.metrics-other-trackers summary').click();
  assert.match(
    await page.locator('#metrics-other-tracker-list').innerText(),
    /Jira\s+Metrics connection not available/i,
  );
  assert.equal(
    await page
      .locator('#metrics-tracker-cards .metrics-tracker-card')
      .first()
      .getByRole('button', { name: 'Sync now' })
      .isDisabled(),
    true,
    'AVIT sync requires a scope',
  );
  await page.locator('#metrics-avit-scope-input').fill('AVIT0000001, AVIT0000002');
  await page
    .locator('#metrics-tracker-cards .metrics-tracker-card')
    .first()
    .getByRole('button', { name: 'Sync now' })
    .click();
  await page
    .locator('#metrics-tracker-cards .metrics-tracker-card')
    .first()
    .getByText('3 saved findings')
    .waitFor();
  assert.match(
    await page.locator('#metrics-tracker-cards .metrics-tracker-card').first().innerText(),
    /Last synced/,
  );
  assert.deepEqual(scopeRequests[0], { type: 'avits', avits: 'AVIT0000001, AVIT0000002' });
  assert.match(
    await page.locator('#metrics-tracker-cards .metrics-tracker-card').first().innerText(),
    /Includes AVITs created through/,
  );
  await page.locator('#metrics-avit-scope-type').selectOption('query');
  await page.locator('#metrics-avit-scope-input').fill('u_repository=team/repo^state=1');
  await page
    .locator('#metrics-tracker-cards .metrics-tracker-card')
    .first()
    .getByRole('button', { name: 'Sync now' })
    .click();
  await page
    .locator('#metrics-tracker-cards .metrics-tracker-card')
    .first()
    .getByText(/Last successful scope/)
    .waitFor();
  assert.deepEqual(scopeRequests[1], { type: 'query', query: 'u_repository=team/repo^state=1' });
  await page
    .locator('#metrics-tracker-cards .metrics-tracker-card')
    .nth(1)
    .getByRole('button', { name: 'Sync now' })
    .click();
  await page
    .locator('#metrics-tracker-cards .metrics-tracker-card')
    .nth(1)
    .getByText('5 saved findings')
    .waitFor();
  const filtered = new Promise(resolve =>
    page.route(/\/api\/metrics\/query$/, route => {
      const body = route.request().postDataJSON();
      if (body.filters?.source?.includes('defectdojo')) resolve(body);
      route.continue();
    }),
  );
  await page.locator('#metrics-source').selectOption('defectdojo');
  assert.deepEqual((await filtered).filters.source, ['defectdojo']);
  assert.equal(
    await page.locator('#metrics-export').getAttribute('href'),
    '/api/metrics/export?source=defectdojo',
  );
  serviceNowConfigured = false;
  await page.locator('#metrics-refresh-connections').click();
  await page
    .locator('#metrics-tracker-cards .metrics-tracker-card')
    .first()
    .getByText('Configure in Settings to refresh this snapshot.')
    .waitFor();
  assert.match(
    await page.locator('#metrics-tracker-cards .metrics-tracker-card').first().innerText(),
    /3 saved findings.*Last synced/s,
  );
  assert.equal(
    await page
      .locator('#metrics-tracker-cards .metrics-tracker-card')
      .first()
      .getByRole('button', { name: 'Sync now' })
      .isDisabled(),
    true,
  );
  refreshFails = true;
  await page.locator('#metrics-refresh-connections').click();
  await page
    .locator('#metrics-tracker-error', { hasText: 'Showing the last loaded status' })
    .waitFor();
  assert.match(
    await page.locator('#metrics-tracker-cards').innerText(),
    /5 saved findings/,
    'a failed refresh preserves the last snapshot',
  );
  await page.unroute(/\/api\/metrics\/query$/);
  await page.unroute(/\/api\/metrics\/sources$/);
  await page.unroute(/\/api\/trackers$/);
  await page.unroute(/\/api\/trackers\/(servicenow-avit|defectdojo)\/sync$/);
  await page.unroute(/\/api\/trackers\/servicenow-avit\/aggregate$/);
}

/**
 * Triage a scan report against stubbed /api/scan-import endpoints. The finished import points at the report the
 * smoke run already saved, so View findings and the report reader use the real Findings routes.
 */
async function scanImport(page) {
  const [session] = await page.evaluate(() =>
    fetch('/api/sessions').then(response => response.json()),
  );
  // Reports are listed newest first; these flows import findings into a finding-triage report.
  const saved = (
    await page.evaluate(
      id => fetch(`/api/session/${id}/reports`).then(response => response.json()),
      session.id,
    )
  ).find(item => item.agentId === 'appsec-fp-reviewer');
  const hostile = '<img src=x onerror="window.__scanImportXss=1">Reflected XSS in search';
  const recordUrl = 'https://snow.example.test/nav_to.do?uri=x_avit.do%3Fsys_id%3D0123456789';
  const done = {
    id: 'imp-1',
    status: 'done',
    avit: 'AVIT0042599',
    upload: {
      trigger: 'auto',
      state: 'succeeded',
      records: [{ number: 'AVIT0042599', state: 'succeeded', url: recordUrl }],
      message: 'Uploaded to AVIT0042599.',
      attempts: 1,
      startedAt: 1,
      finishedAt: 2,
    },
    source: 'generic',
    format: 'pdf',
    title: 'PDF scan · staging.example.test · 3 findings',
    target: 'https://staging.example.test',
    reportId: saved.id,
    reviewedCount: 2,
    warning: 'One finding has no completed model review.',
    counts: { total: 3, tp: 2, fp: 1, unverified: 1 },
    findings: [
      {
        id: 'IN-001',
        title: hostile,
        severity: 'HIGH',
        disposition: 'TRUE POSITIVE',
        confidence: 'CONFIRMED',
        location: 'https://staging.example.test/search?q=',
      },
      {
        id: 'IN-002',
        title: 'Missing X-Frame-Options header',
        severity: 'LOW',
        disposition: 'FALSE POSITIVE',
        confidence: 'CONFIRMED',
        location: 'https://staging.example.test/',
      },
      {
        id: 'IN-003',
        title: 'Possible SQL injection',
        severity: 'CRITICAL',
        disposition: 'TRUE POSITIVE',
        unverified: true,
        confidence: 'UNSPECIFIED',
        location: 'https://staging.example.test/api/items',
      },
    ],
  };
  const progress = ['queued', 'parsing', 'triaging'];
  const calls = { upload: null, unreadable: null, snow: [], reportAttachments: [] };
  await page.route(/\/api\/servicenow\/attach-review$/, async route => {
    const request = route.request().postDataJSON();
    calls.reportAttachments.push(request);
    return route.fulfill({
      json: {
        ok: true,
        actions: [{ action: 'attached', number: request.number, detail: 'Attached the review.' }],
      },
    });
  });
  let polls = 0;
  await page.route(/\/api\/scan-import(\/.*)?$/, async route => {
    const request = route.request(),
      url = new URL(request.url()),
      json = (status, body) =>
        route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    if (url.pathname === '/api/scan-import' && request.method() === 'POST') {
      const upload = request.postDataJSON();
      if (upload.filename === 'unreadable.pdf') {
        calls.unreadable = upload;
        return json(400, { error: 'The PDF could not be read. Export the report again.' });
      }
      calls.upload = upload;
      return json(201, { id: 'imp-1', status: 'queued' });
    }
    if (url.pathname === '/api/scan-import')
      return json(
        200,
        calls.upload
          ? [
              { ...done, findings: undefined, createdAt: Date.now() },
              {
                id: 'imp-0',
                status: 'error',
                source: 'mobsf',
                title: 'app-release.apk',
                error: 'Not a MobSF report',
                counts: { total: 0, tp: 0, fp: 0, ambiguous: 0 },
              },
            ]
          : [],
      );
    if (url.pathname === '/api/scan-import/imp-1') {
      const status = progress[polls++];
      return json(
        200,
        status
          ? {
              ...done,
              status,
              counts: { total: 0, tp: 0, fp: 0, ambiguous: 0 },
              reportId: undefined,
              upload: null,
              findings: [],
            }
          : done,
      );
    }
    if (url.pathname === '/api/scan-import/imp-1/servicenow') {
      const destination = request.postDataJSON();
      calls.snow.push(destination);
      if (destination.number)
        return json(200, {
          ok: true,
          actions: [
            { action: 'attached', number: destination.number, detail: 'Attached the review.' },
          ],
        });
      return calls.snow.length === 1
        ? json(403, { error: 'AVIT not readable by the integration account' })
        : json(200, {
            ok: true,
            actions: [
              'Attached threatlint-scan.docx to AVIT0042599',
              'IN-002 closed as Closed / False Positive',
              'IN-001 work note added',
              'IN-003 work note added',
            ],
          });
    }
    return json(404, { error: 'Not found' });
  });
  await page.locator('[data-view="fpreview"]').click();
  await page.locator('#triage-source').selectOption('report');
  await page.getByRole('button', { name: 'Upload a scan report →', exact: true }).click();
  await page.locator('#view-scanimport:not([hidden])').waitFor();
  assert.equal(await page.locator('#scanimport-start').isDisabled(), true, 'Import needs a file');
  await page.locator('#scanimport-history', { hasText: 'No imports yet' }).waitFor();
  await page
    .locator(`#scanimport-workspace option[value="${session.id}"]`)
    .waitFor({ state: 'attached' });
  assert.equal(
    await page.locator('#scanimport-workspace option').count(),
    2,
    'Workspace picker lists the open workspace',
  );

  await page.locator('#scanimport-file').setInputFiles({
    name: 'example-app.apk',
    mimeType: 'application/vnd.android.package-archive',
    buffer: Buffer.from('PK'),
  });
  assert.match(
    await page.locator('#scanimport-error').innerText(),
    /Unsupported file: example-app\.apk/,
  );
  await page.locator('#scanimport-file').setInputFiles({
    name: 'big.xml',
    mimeType: 'text/xml',
    buffer: Buffer.alloc(25 * 1024 * 1024 + 1, 60),
  });
  assert.match(await page.locator('#scanimport-error').innerText(), /limit is 25 MB/);
  const report = makePdf([
    pdfPage([
      [40, 16, 'Security Scan Report'],
      [40, 12, 'Finding: Missing X-Frame-Options header'],
    ]),
  ]);
  const pdfName = 'example-app.apkk.PDF';
  await page
    .locator('#scanimport-file')
    .setInputFiles({ name: pdfName, mimeType: 'application/pdf', buffer: report });
  assert.equal(await page.locator('#scanimport-error').innerText(), '');
  assert.match(await page.locator('#scanimport-file-name').innerText(), /example-app\.apkk\.PDF/);
  const viewport = page.viewportSize();
  await page.setViewportSize({ width: 950, height: 600 });
  await page.locator('#scanimport-file').setInputFiles({
    name: 'replacement.bin',
    mimeType: 'application/octet-stream',
    buffer: Buffer.from('file'),
  });
  assert.equal(
    await page.locator('#scanimport-start').isDisabled(),
    true,
    'Rejecting a replacement clears the earlier selection',
  );
  assert.equal(await page.locator('#scanimport-file-name').innerText(), 'No file selected');
  const alert = page.getByRole('alert').filter({ hasText: 'Unsupported file: replacement.bin' });
  await alert.waitFor();
  const choose = await page.locator('#scanimport-choose').boundingBox();
  const error = await alert.boundingBox();
  assert.ok(
    error.y - (choose.y + choose.height) < 55,
    'The upload error appears directly below the file controls',
  );
  await page.locator('#scanimport-file').setInputFiles({
    name: 'unreadable.pdf',
    mimeType: 'application/pdf',
    buffer: Buffer.from('not a PDF'),
  });
  assert.equal(await page.locator('#scanimport-start').innerText(), 'Triage findings');
  await page.locator('#scanimport-start').click();
  await page.getByRole('alert').filter({ hasText: 'The PDF could not be read.' }).waitFor();
  assert.equal(
    calls.unreadable.provider,
    'openai',
    'A configured remote provider is available without a sharing checkbox',
  );
  assert.equal(
    calls.unreadable.openaiApiKey,
    'synthetic-key-not-a-secret',
    'The configured session key is sent only for model review',
  );
  await page.waitForFunction(() => {
    const alert = document.getElementById('scanimport-error').getBoundingClientRect();
    const header = document.querySelector('.topbar').getBoundingClientRect();
    return alert.top >= header.bottom && alert.bottom <= innerHeight;
  });
  await page.setViewportSize(viewport);
  await page.locator('#settings-button').click();
  await page.locator('.settings-nav [data-settings-category=general]').click();
  await page.locator('#settings-form button[type=submit]').click();
  await page.locator('[data-view="fpreview"]').click();
  await page.locator('#triage-source').selectOption('report');
  await page.getByRole('button', { name: 'Upload a scan report →', exact: true }).click();
  await page.getByRole('button', { name: 'Triage findings', exact: true }).waitFor();
  const dataTransfer = await page.evaluateHandle(
    ({ name, bytes }) => {
      const transfer = new DataTransfer();
      transfer.items.add(new File([Uint8Array.from(bytes)], name, { type: 'application/pdf' }));
      return transfer;
    },
    { name: pdfName, bytes: Array.from(report) },
  );
  await page.locator('#scanimport-drop').dispatchEvent('drop', { dataTransfer });
  await dataTransfer.dispose();
  assert.equal(await page.locator('#scanimport-error').innerText(), '');
  assert.match(await page.locator('#scanimport-file-name').innerText(), /example-app\.apkk\.PDF/);
  await page.locator('#scanimport-workspace').selectOption(session.id);
  const evidence =
    'IN-002, https://staging.example.test/, 2026-11-04. Recorded: X-Frame-Options: DENY.';
  await page.locator('summary').filter({ hasText: 'Supporting evidence' }).click();
  await page.locator('#scanimport-evidence').fill(evidence);
  await page.locator('#scanimport-avit').fill('AVIT12');
  await page.locator('#scanimport-start').click();
  assert.match(
    await page.locator('#scanimport-avit-error').innerText(),
    /Invalid ServiceNow ticket number: AVIT12/,
  );
  assert.equal(calls.upload, null, 'An invalid ticket blocks the upload');
  await page.locator('#scanimport-avit').fill('avit0042599');
  await page.locator('#scanimport-start').click();

  await page.locator('#scanimport-job-status', { hasText: 'DONE' }).waitFor();
  const { filename, content, source, workspaceId, avit, provider, supportingEvidence } =
    calls.upload;
  assert.deepEqual(
    { filename, source, workspaceId, avit },
    { filename: pdfName, source: 'auto', workspaceId: session.id, avit: 'AVIT0042599' },
  );
  assert.deepEqual(Buffer.from(content, 'base64'), report);
  assert.ok(
    provider,
    'The upload carries the model settings, so the import is triaged with the chosen model',
  );
  assert.equal(supportingEvidence, evidence);
  assert.equal(
    await page.locator('#scanimport-evidence').inputValue(),
    '',
    'Submitted notes do not carry over to the next report',
  );
  assert.ok(polls >= 4, 'Progress polled through queued, parsing, and triaging');
  assert.equal(await page.locator('#scanimport-steps li.complete').count(), 4);
  assert.equal(await page.locator('#scanimport-job-title').innerText(), done.title);
  assert.match(
    await page.locator('#scanimport-status').innerText(),
    /One finding has no completed model review/,
  );
  assert.equal(await page.locator('#scanimport-job-eyebrow').innerText(), 'SCANNER PDF IMPORT');
  assert.deepEqual(await page.locator('.scanimport-stats .stat-value').allInnerTexts(), [
    '3',
    '2',
    '1',
    '1',
  ]);
  assert.equal(
    await page.locator('#scanimport-count-unverified-label').innerText(),
    'Unverified true positives',
  );
  assert.equal(
    await page.locator('#scanimport-findings').count(),
    0,
    'The findings are listed on the Findings page, not on the triage page',
  );
  assert.equal(await page.evaluate(() => window.__scanImportXss), undefined);
  assert.equal(
    await page.locator('#scanimport-upload-message').innerText(),
    'Uploaded to AVIT0042599.',
  );
  assert.equal(await page.locator('#scanimport-upload-records a').getAttribute('href'), recordUrl);
  assert.equal((await page.request.get(base(page) + saved.mdUrl)).status(), 200);
  await page.locator('#scanimport-history .report-card').first().waitFor();
  assert.equal(await page.locator('#scanimport-history .report-card').count(), 2);
  assert.match(await page.locator('#scanimport-history').innerText(), /Not a MobSF report/);

  await page.locator('#scanimport-view-findings').click();
  await page.locator('#view-reports:not([hidden])').waitFor();
  assert.equal(
    await page.locator('#view-reports').isVisible(),
    true,
    'View findings shows the import in Findings',
  );
  // The reader opens the saved report from the Findings page, as its Report library does.
  await page.evaluate(
    report =>
      document.dispatchEvent(
        new CustomEvent('threatlint:open-report', {
          detail: { sessionId: report.sessionId, previewUrl: report.previewUrl },
        }),
      ),
    saved,
  );
  await page.locator('#report-dialog[open]').waitFor();
  assert.equal(await page.locator('#download-md').getAttribute('href'), saved.mdUrl);
  await page.locator('#report-attach-review').click();
  await page.locator('#scanimport-snow-avit').fill('isst0012345');
  assert.match(await page.locator('#scanimport-snow-steps').innerText(), /Attachment only/);
  assert.equal(calls.reportAttachments.length, 0, 'Opening the dialog does not attach anything');
  await page.locator('#scanimport-snow-confirm').click();
  await page.locator('#scanimport-snow-result', { hasText: 'Posted to ISST0012345' }).waitFor();
  assert.deepEqual(calls.reportAttachments, [
    { number: 'ISST0012345', reportId: saved.id, confirm: true },
  ]);
  await page.locator('#scanimport-snow-cancel').click();
  await page.locator('#report-dialog .close-dialog').click();

  await page.locator('[data-view="fpreview"]').click();
  await page.locator('#triage-source').selectOption('report');
  await page.getByRole('button', { name: 'Upload a scan report →', exact: true }).click();
  await page.locator('#scanimport-post').click();
  await page.locator('#scanimport-snow-dialog[open]').waitFor();
  const steps = await page.locator('#scanimport-snow-steps').innerText();
  assert.match(steps, /Attach the PDF report/);
  assert.match(steps, /Add a work note on this AVIT \(1 unverified finding\)/);
  assert.equal(await page.locator('#scanimport-snow-avit').inputValue(), 'AVIT0042599');
  await page.locator('#scanimport-snow-avit').fill('');
  await page.locator('#scanimport-snow-confirm').click();
  assert.match(
    await page.locator('#scanimport-snow-error').innerText(),
    /Enter an AVIT, ISST, or SCTASK number/,
  );
  assert.equal(calls.snow.length, 0, 'Posting requires a ticket');
  await page.locator('#scanimport-snow-avit').fill('AVIT0042599');
  await page.locator('#scanimport-snow-confirm').click();
  await page
    .locator('#scanimport-snow-error', { hasText: 'AVIT not readable by the integration account' })
    .waitFor();
  await page.locator('#scanimport-snow-confirm').click();
  await page.locator('#scanimport-snow-result', { hasText: 'Posted to AVIT0042599' }).waitFor();
  assert.deepEqual(calls.snow, [
    { avit: 'AVIT0042599', confirm: true },
    { avit: 'AVIT0042599', confirm: true },
  ]);
  assert.equal(await page.locator('#scanimport-snow-result li').count(), 4);
  await page.locator('#scanimport-snow-cancel').click();
  await page.locator('#scanimport-post').click();
  await page.locator('#scanimport-snow-avit').fill('SCTASK14120565');
  assert.match(await page.locator('#scanimport-snow-steps').innerText(), /Attachment only/);
  await page.locator('#scanimport-snow-confirm').click();
  await page.locator('#scanimport-snow-result', { hasText: 'Posted to SCTASK14120565' }).waitFor();
  assert.deepEqual(calls.snow.at(-1), { number: 'SCTASK14120565', confirm: true });
  await page.locator('#scanimport-snow-cancel').click();
  await page.unroute(/\/api\/servicenow\/attach-review$/);
  await page.unroute(/\/api\/scan-import(\/.*)?$/);
}
/** DefectDojo / SonarQube: settings, a review set against a stubbed Workbench, and the confirmed post from the set's view. */
async function scannerFlows(page) {
  const [session] = await page.evaluate(() =>
    fetch('/api/sessions').then(response => response.json()),
  );
  // Reports are listed newest first; these flows import findings into a finding-triage report.
  const saved = (
    await page.evaluate(
      id => fetch(`/api/session/${id}/reports`).then(response => response.json()),
      session.id,
    )
  ).find(item => item.agentId === 'appsec-fp-reviewer');
  const calls = { settings: [], resolve: [], importPost: [] };
  await page.route(/\/api\/scanners\/(dojo|sonar)\/(settings|resolve)$/, async route => {
    const request = route.request(),
      [, tool, action] = /\/api\/scanners\/(dojo|sonar)\/(settings|resolve)$/.exec(
        new URL(request.url()).pathname,
      );
    const json = (status, body) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
    if (action === 'settings' && request.method() === 'POST') {
      calls.settings.push({ tool, ...request.postDataJSON() });
    }
    if (action === 'settings')
      return json(200, {
        tool,
        url: calls.settings.some(item => item.tool === tool) ? 'https://dojo.example.test' : '',
        hasToken: calls.settings.some(item => item.tool === tool),
        tokenSource: 'saved',
        path: '/tmp/defectdojo.json',
      });
    calls.resolve.push({ tool, ...request.postDataJSON() });
    return json(200, {
      ok: true,
      reference: 'DOJO-1201',
      lines: [
        '✓ Attached DOJO-1201-threatlint-fp-review.docx',
        '✓ Note added',
        '✓ Marked false positive (inactive)',
      ],
    });
  });
  await page.locator('#settings-button').click();
  await page.locator('.settings-nav [data-settings-category=general]').click();
  await page.locator('#settings-form button[type=submit]').click();
  await page.locator('#settings-button').click();
  await page.locator('.settings-nav [data-settings-category=general]').click();
  await page.locator('.settings-nav [data-settings-category=integrations]').click();
  await page.locator('[data-integration=defectdojo] .integration-row-actions button').click();
  await page.locator('#dojo-url').fill('https://dojo.example.test');
  await page.locator('#dojo-token').fill('synthetic-dojo-token-0000');
  await page.locator('#dojo-form button[type=submit]').click();
  // A connected integration closes its sub-card and its row says so.
  await page.locator('#integration-connect-dialog').waitFor({ state: 'hidden' });
  await page
    .locator('[data-integration=defectdojo] .integration-status', { hasText: 'Connected' })
    .waitFor();
  assert.match(await page.locator('#dojo-status').textContent(), /Configured/);
  assert.deepEqual(calls.settings[0], {
    tool: 'dojo',
    url: 'https://dojo.example.test',
    token: 'synthetic-dojo-token-0000',
  });
  // Closing the sub-card clears its secret inputs, so the masked state is read with it open again:
  // Manage shows an empty token field whose placeholder is the mask, never the saved token.
  await page
    .locator('[data-integration=defectdojo] .integration-row-actions button', { hasText: 'Manage' })
    .click();
  await page.locator('#dojo-form').waitFor({ state: 'visible' });
  await page.waitForFunction(
    () => document.getElementById('dojo-token').placeholder === '••••••••••••',
  );
  assert.equal(
    await page.locator('#dojo-token').inputValue(),
    '',
    'the token is masked after saving',
  );
  await page.locator('#integration-connect-dialog .close-dialog').click();
  await page.locator('#integration-connect-dialog').waitFor({ state: 'hidden' });
  await page.locator('[data-integration=sonarqube] .integration-row-actions button').click();
  assert.equal(
    await page.locator('#sonar-form').isVisible(),
    true,
    'SonarQube has its own connect sub-card',
  );
  assert.equal(await page.locator('#dojo-form').isVisible(), false);
  await page.locator('#integration-connect-dialog .close-dialog').click();

  // The runner socket is stubbed in the page: the Workbench's answer creates a review set, whose
  // events report a finding; the set's view then posts it through the confirmed dialog.
  await page.locator('[data-view="fpreview"]').click();
  await page.locator('#triage-source').selectOption('dojo');
  await page.locator('#dojoreview-start').click();
  assert.match(await page.locator('#dojoreview-error').innerText(), /Enter finding ids/);
  await page.locator('#dojoreview-references').fill('DOJO-1201');
  const sent = await page.evaluate(
    () =>
      new Promise(resolve => {
        const original = WebSocket.prototype.send;
        WebSocket.prototype.send = function send(data) {
          const message = JSON.parse(data);
          if (message.action === 'run_scanner_batch') {
            WebSocket.prototype.send = original;
            window.__scannerSocket = this;
            resolve(message);
            return undefined;
          }
          return original.call(this, data);
        };
        document.getElementById('dojoreview-start').click();
        setTimeout(
          () => resolve({ error: document.getElementById('dojoreview-error').textContent }),
          5000,
        );
      }),
  );
  assert.equal(sent.error, undefined, `the review did not start: ${sent.error}`);
  assert.deepEqual(
    [sent.tool, sent.references, !!sent.model, !!sent.modelLabel, typeof sent.requestId],
    ['dojo', 'DOJO-1201', true, true, 'string'],
  );
  // The runner is not asked to review; the page receives what the Workbench would send: the new
  // set for this page's request, then that set's events, each stamped with its runId.
  await page.evaluate(
    ({ report, requestId }) => {
      const runId = 'smoke-dojo-set';
      const finding = { type: 'scanner_item', runId, tool: 'dojo', reference: 'DOJO-1201' };
      for (const event of [
        { type: 'scanner_run_created', requestId, runId, tool: 'dojo' },
        {
          type: 'scanner_run_start',
          runId,
          seq: 1,
          label: '',
          origin: 'page',
          tool: 'dojo',
          references: ['DOJO-1201'],
          filter: false,
          model: 'smoke-model',
          execution: { maxConcurrency: 1 },
        },
        { type: 'scanner_batch_start', runId, tool: 'dojo', references: ['DOJO-1201'] },
        { ...finding, stage: 'triage', detail: 'web · main · src/app/search.py' },
        { ...finding, stage: 'triage', agentTool: 'read_file' },
        {
          ...finding,
          stage: 'reported',
          detail: 'Report saved to Findings. Nothing was posted to DefectDojo.',
          disposition: 'FALSE POSITIVE',
          report,
          done: true,
        },
        { type: 'scanner_batch_complete', runId, tool: 'dojo', cancelled: false },
      ])
        window.__scannerSocket.dispatchEvent(
          new MessageEvent('message', { data: JSON.stringify(event) }),
        );
    },
    { report: saved, requestId: sent.requestId },
  );
  // The new set is selected: its view replaces the form, and the form is free for another set.
  await page.locator('#scanner-dojo-DOJO-1201 .avit-stage', { hasText: 'Report saved' }).waitFor();
  assert.equal(await page.locator('#review-set-new').isVisible(), false);
  assert.equal(
    await page
      .locator('#review-sets-finished .review-set-row[data-kind="dojo"] .review-set-counts')
      .innerText(),
    '1 / 1 · 1 false positive · 0 true positive',
  );
  assert.equal(await page.locator('#dojoreview-start').isDisabled(), false);
  assert.equal(await page.locator('#dojoreview-references').inputValue(), '');
  assert.equal(calls.resolve.length, 0, 'nothing is posted during the review');
  await page.locator('#scanner-dojo-DOJO-1201 [data-post]').click();
  await page.locator('#scanner-post-dialog[open]').waitFor();
  assert.match(
    await page.locator('#scanner-post-steps').innerText(),
    /Attach the PDF report[\s\S]*Closed by Threatlint as a false positive[\s\S]*false_p = true/,
  );
  await page.locator('#scanner-post-cancel').click();
  assert.equal(calls.resolve.length, 0, 'cancel posts nothing');
  await page.locator('#scanner-dojo-DOJO-1201 [data-post]').click();
  await page.locator('#scanner-post-confirm').click();
  await page.locator('#scanner-post-result', { hasText: 'Posted to DefectDojo' }).waitFor();
  // The post names its set, so the Workbench records it in that set's log.
  assert.deepEqual(calls.resolve, [
    {
      tool: 'dojo',
      reportId: saved.id,
      reference: 'DOJO-1201',
      confirm: true,
      runId: 'smoke-dojo-set',
    },
  ]);
  await page.locator('#scanner-post-cancel').click();
  // The set's view records the post: the finding shows what was done and offers Post no more.
  await page.locator('#scanner-dojo-DOJO-1201 .avit-outcome', { hasText: 'Note added' }).waitFor();
  assert.equal(await page.locator('#scanner-dojo-DOJO-1201 [data-post]').count(), 0);
  await page.unroute(/\/api\/scanners\/(dojo|sonar)\/(settings|resolve)$/);
}
/** Settings → GitHub against a stubbed /api/github/settings: only "set" flags come back, the typed values are cleared. */
async function githubSettings(page) {
  const posted = [];
  const status = configured => ({
    configured,
    appIdSet: configured,
    installationIdSet: configured,
    privateKeyFileSet: configured,
    apiUrl: 'https://api.github.com',
    fromEnvironment: false,
    path: '/tmp/github-app.json',
  });
  await page.route(/\/api\/github\/settings$/, async route => {
    const request = route.request();
    if (request.method() === 'POST') {
      posted.push(request.postDataJSON());
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ...status(true), repositories: 2, owner: 'example-org' }),
      });
    }
    return route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(status(posted.length > 0)),
    });
  });
  await page.locator('#settings-button').click();
  await page.locator('.settings-nav [data-settings-category=general]').click();
  await page.locator('.settings-nav [data-settings-category=integrations]').click();
  await page.locator('[data-integration=github-app] .integration-row-actions button').click();
  assert.equal(
    await page.locator('#github-app-fields').isVisible(),
    false,
    'App fields stay hidden until "Use GitHub App" is checked',
  );
  await page.locator('#github-use-app').check();
  await page.locator('#github-app-id').fill('1000001');
  await page.locator('#github-installation-id').fill('2000002');
  await page.locator('#github-private-key-file').fill('/tmp/synthetic-app.pem');
  await page.locator('#github-form button[type=submit]').click();
  await page.locator('#integration-connect-dialog').waitFor({ state: 'hidden' });
  assert.match(await page.locator('#github-status').textContent(), /GitHub App in use/);
  assert.deepEqual(posted[0], {
    appId: '1000001',
    installationId: '2000002',
    privateKeyFile: '/tmp/synthetic-app.pem',
    apiUrl: 'https://api.github.com',
  });
  for (const id of ['#github-app-id', '#github-installation-id', '#github-private-key-file'])
    assert.equal(await page.locator(id).inputValue(), '', `${id} is cleared after saving`);
  await page.unroute(/\/api\/github\/settings$/);
}
function base(page) {
  return new URL(page.url()).origin;
}

// Claude with no model picked: Settings shows the policy, the default option saves, and review runs use the scanning model.
async function claudeDefaults(page) {
  await page.route(/\/api\/models$/, route =>
    route.fulfill({
      json: { models: [{ id: 'claude-haiku-5-5', name: 'Claude Haiku 5.5' }], source: 'session' },
    }),
  );
  await page.locator('#settings-button').click();
  await page.locator('.settings-nav [data-settings-category=general]').click();
  await page.locator('input[name=provider][value=claude]').check();
  await page.waitForFunction(() =>
    document.getElementById('model-source').textContent.includes('1 model'),
  );
  assert.match(
    await page.locator('#model-policy-note').innerText(),
    /Scanning: claude-opus-5-5 · Chat: claude-opus-5-5/,
  );
  assert.equal(
    await page.locator('#model-select').inputValue(),
    '',
    'Threatlint default is preselected',
  );
  assert.match(
    await page.locator('#model-select option[value=""]').innerText(),
    /Threatlint default/,
  );
  await page.locator('#settings-form button[type=submit]').click();
  assert.equal(await page.locator('#settings-error').innerText(), '');
  await page.locator('[data-view="workbench"]').click();
  assert.match(await page.locator('#run-summary').innerText(), /claude-opus-5-5/);
  await page.unroute(/\/api\/models$/);
}

/**
 * False positive review end to end through the real runner: three SCTASKs (one unreadable) plus a direct AVIT, a
 * stubbed `threatlint` CLI and a stubbed provider. One review waits on a gate so the page can be checked mid-run.
 */
const FPR = {
  A1: 'AVIT0000000000001',
  A2: 'AVIT0000000000002',
  A3: 'AVIT0000000000003',
  A4: 'AVIT0000000000004',
  T1: 'SCTASK3000001',
  T2: 'SCTASK3000002',
  BAD: 'SCTASK3000009',
};
const fprGate = { waiting: null, release: null };
function fprArmGate() {
  fprGate.waiting = new Promise(resolve => {
    fprGate.release = resolve;
  });
}
fprArmGate();
const fprCalls = [];
async function fprCli(args, options) {
  fprCalls.push(args.slice(0, 3).join(' '));
  const json = value => ({ code: 0, stdout: `✓\n${JSON.stringify(value)}\n`, stderr: '' });
  if (args[0] === 'setup')
    return {
      code: 0,
      stdout: JSON.stringify([
        { name: 'ServiceNow OAuth client', configured: true, source: 'test' },
        { name: 'Azure DevOps PAT', configured: true, source: 'test' },
        { name: 'Semgrep API token', configured: true, source: 'test' },
      ]),
      stderr: '',
    };
  if (args[0] === 'sctask' && args[1] === 'avits') {
    if (args[2] === FPR.BAD)
      return { code: 1, stdout: '', stderr: `ERROR: ${FPR.BAD} was not found` };
    return json({
      sctask: args[2],
      avits: args[2] === FPR.T1 ? [FPR.A1, FPR.A2] : [FPR.A2, FPR.A3],
    });
  }
  if (args[0] === 'sctask' && args[1] === 'close')
    return {
      code: 0,
      stdout:
        args[2] === FPR.T1
          ? `  ✓ Attached x\n  ✓ Closed ${args[2]}\n`
          : `  ✓ Attached x\n  ✓ Comment added; ${args[2]} left open until the remaining AVITs are decided\n`,
      stderr: '',
    };
  if (args[0] === 'avit') {
    const [, command, avit] = args;
    if (command === 'fetch') {
      fs.writeFileSync(
        args[args.indexOf('-o') + 1],
        `## ${avit}\n\n### AVIT fields\n\n| Field | Value |\n|---|---|\n| sys_id | ${avit.at(-1).repeat(32)} |\n\n### Referenced vulnerability\n\n| sys_id | ${'f'.repeat(32)} |\n`,
      );
      return { code: 0, stdout: '✓', stderr: '' };
    }
    if (command === 'checkout') {
      if (avit === FPR.A4)
        return { code: 1, stdout: '', stderr: 'ERROR: git clone failed: authentication required' };
      fs.mkdirSync(args[args.indexOf('--dir') + 1], { recursive: true });
      return json({
        kind: 'sca',
        name: 'svc',
        branch: 'main',
        file_path: 'package.json',
        ...(avit === FPR.A3
          ? { scm: 'azure-devops', organization: 'contoso', project: 'project' }
          : {}),
      });
    }
    if (command === 'prepare-fix') return json({ status: 'ready', issues: [] });
    if (command === 'fix-pr')
      return json({
        status: 'created',
        url: 'https://dev.azure.com/contoso/project/_git/svc/pullrequest/42',
      });
    if (command === 'resolve')
      return {
        code: 0,
        stdout:
          avit === FPR.A1
            ? '  ✓ Attached x.docx\n  ✓ Closed as false positive\n  ✓ Semgrep ignored 1 finding(s)\n'
            : avit === FPR.A3
              ? '  ✓ Attached x.docx\n  INFO: AVIT is already closed in ServiceNow; work note added and report attached.\n'
              : '  ✓ Attached x.docx\n  ✓ Work note added; AVIT left open\n',
        stderr: '',
      };
  }
  return require('../lib/avit-batch.cjs').runCli(args, options);
}
async function fprProvider(args) {
  const avit = /servicenow-(AVIT\d+)/.exec(args.userMessage)?.[1];
  if (!avit) return null;
  args.onEvent({ type: 'tool_executing', tool: 'read_file', input: {} });
  args.onEvent({ type: 'tool_executing', tool: 'grep', input: {} });
  if (avit === FPR.A3)
    await Promise.race([
      fprGate.waiting,
      new Promise((_, reject) =>
        args.signal.addEventListener('abort', () => reject(new Error('Cancelled')), { once: true }),
      ),
    ]);
  const disposition = {
    [FPR.A1]: 'FALSE POSITIVE',
    [FPR.A2]: 'TRUE POSITIVE',
    [FPR.A3]: 'TRUE POSITIVE',
  }[avit];
  return `# FP Review\n\n#### [FR-001] — finding\n**Original finding**: ${avit}; rule.x; Semgrep Supply Chain; package.json:2\n**Disposition**: ${disposition}\n**Severity**: INFO\n**Confidence**: CONFIRMED\n**Evidence**: package.json:2\nProposed fix: y. Acceptance criteria: x.\n`;
}
async function fpReviewRun(page) {
  const shots = process.env.THREATLINT_SCREENSHOT_DIR;
  const shot = async name => {
    if (shots) {
      await page.evaluate(() => {
        document.activeElement?.blur();
        scrollTo(0, 0);
      });
      await page.waitForTimeout(400);
      fs.mkdirSync(shots, { recursive: true });
      await page.screenshot({ path: path.join(shots, `${name}.png`), fullPage: true });
    }
  };
  await page.route(/\/api\/servicenow\/settings$/, route =>
    route.request().method() === 'GET'
      ? route.fulfill({
          json: {
            instance: 'https://example.service-now.com',
            clientId: 'synthetic-client',
            hasSecret: true,
            path: '/tmp/servicenow.json',
          },
        })
      : route.continue(),
  );
  await page.evaluate(async () => {
    const preferences = {
      provider: 'lmstudio',
      models: { lmstudio: 'fixture-local-model' },
      codexDaybreak: false,
      bedrockRegion: '',
      lmstudioUrl: 'http://localhost:1234/v1',
    };
    const response = await fetch('/api/model-preferences', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(preferences),
    });
    if (!response.ok)
      throw new Error('Could not initialize model preferences for the browser fixture');
    localStorage.setItem(
      'threatlint.preferences.v2',
      JSON.stringify({ ...preferences, snowInstance: 'https://example.service-now.com' }),
    );
  });
  await page.goto(`${base(page)}/#fpreview`);
  await page.reload();
  await page.locator('#connection-status.online').waitFor();
  await page.locator('#view-fpreview:not([hidden])').waitFor();
  // A set selected earlier in this browser session stays selected after a reload: start a new one.
  await page.locator('#review-sets-new').click();
  await page.locator('#review-set-new:not([hidden])').waitFor();
  // The mid-run snapshot below expects A4 to stay queued while A3 waits.
  await page.locator('#fpreview-concurrency').fill('1');
  assert.match(
    await page.locator('#fpreview-avits').getAttribute('placeholder'),
    /SCTASK\d+, SCTASK\d+/,
  );
  await page.locator('#fpreview-avits').fill('SCTASK3000001, INC0012345');
  await page.locator('#fpreview-start').click();
  assert.match(
    await page.locator('#fpreview-error').innerText(),
    /Not an AVIT, SCTASK, ISST, or RITM number: INC0012345/,
  );
  await page
    .locator('#fpreview-avits')
    .fill(`${FPR.T1}, ${FPR.T2}; ${FPR.BAD}\n${FPR.A4}  ${FPR.A1}`);
  await page.locator('#fpreview-start').click();

  // Mid-run: A1 and A2 are finished, A3 waits on the gate, T1 is already closed (its own AVITs are done).
  await page.locator(`#avit-${FPR.A3}.active`).waitFor();
  await page.locator(`#sctask-${FPR.T1}[data-result=closed]`).waitFor();
  const bar = page.locator('#fpreview-progress');
  assert.equal(await bar.getAttribute('role'), 'progressbar');
  assert.equal(await bar.getAttribute('aria-valuemax'), '4');
  assert.equal(await bar.getAttribute('aria-valuenow'), '2');
  assert.equal(
    await page.locator('#fpreview-counts').innerText(),
    '2 / 4 · 1 active · 1 queued · 1 closed · 1 noted · 0 errors',
  );
  assert.equal(
    await page.locator('#fpreview-run .fp-run-header .fp-spinner').isVisible(),
    true,
    'the run header spins while the run is active',
  );
  assert.equal(
    await page.locator(`#avit-${FPR.A3} .fp-spinner`).isVisible(),
    true,
    'the active card spins',
  );
  assert.equal(
    await page.locator(`#avit-${FPR.A1} .fp-spinner`).isVisible(),
    false,
    'a finished card does not',
  );
  assert.equal(
    await page.locator(`#sctask-${FPR.BAD} .avit-stage`).innerText(),
    'ERROR',
    'an unreadable task is reported',
  );
  assert.match(
    await page.locator(`#sctask-${FPR.T2} .fp-task-progress`).innerText(),
    /1 \/ 2 AVITs reviewed · 1 shared with an earlier entry/,
  );
  assert.equal(
    fprCalls.filter(call => call === `avit fetch ${FPR.A2}`).length,
    1,
    'an AVIT in two tasks is reviewed once',
  );
  await shot('fp-review-midrun-desktop');
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(
    await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
    false,
    'no horizontal scroll at phone width mid-run',
  );
  await shot('fp-review-midrun-phone');
  await page.setViewportSize({ width: 1440, height: 1000 });

  fprGate.release();
  await page.locator('#fpreview-run-status', { hasText: 'Complete' }).waitFor();
  assert.equal(await bar.getAttribute('aria-valuenow'), '4');
  assert.equal(
    await page.locator('#fpreview-counts').innerText(),
    '4 / 4 · 1 closed · 2 noted · 1 error',
  );
  const infoCard = page.locator(`#avit-${FPR.A3}`);
  assert.equal(await infoCard.getAttribute('data-result'), 'noted');
  assert.equal(await infoCard.locator('.avit-stage').innerText(), 'INFO');
  assert.match(
    await infoCard.locator('.avit-detail').innerText(),
    /already closed in ServiceNow; work note added and report attached/,
  );
  assert.equal(await infoCard.locator('.fp-history-entry.error').count(), 0);
  const avitLink = infoCard.locator('a.avit-id');
  const recordUrl = new URL(await avitLink.getAttribute('href'));
  assert.equal(recordUrl.origin, 'https://example.service-now.com');
  assert.equal(
    recordUrl.searchParams.get('uri'),
    `sn_vul_app_vulnerable_item.do?sys_id=${'3'.repeat(32)}`,
  );
  assert.equal(await avitLink.textContent(), FPR.A3);
  assert.equal(await avitLink.getAttribute('target'), '_blank');
  assert.equal(await avitLink.getAttribute('rel'), 'noopener noreferrer');
  assert.equal(
    await infoCard.getByRole('link', { name: 'Open fix PR' }).getAttribute('href'),
    'https://dev.azure.com/contoso/project/_git/svc/pullrequest/42',
  );
  assert.match(
    await page.locator('#fpreview-task-counts').innerText(),
    /3 SCTASKs · 1 closed · 1 left open · 1 error/,
  );
  assert.equal(
    await page.locator('#fpreview-results .fp-spinner:visible').count(),
    0,
    'every spinner stops at the end',
  );
  assert.equal(await page.locator('#fpreview-run').getAttribute('aria-busy'), 'false');
  const history = id =>
    page
      .locator(`#${id} .fp-history-list .fp-history-stage`)
      .evaluateAll(nodes => nodes.map(node => node.textContent));
  assert.deepEqual(
    await history(`avit-${FPR.A1}`),
    [
      'Queued',
      'Fetching',
      'Cloning',
      'Reviewing',
      'Reviewing',
      'Report saved',
      'Updating ServiceNow',
      'Attached',
      'Closed',
      'Semgrep ignored',
      'Done',
    ],
    'each AVIT keeps its whole history, in order',
  );
  assert.match(
    await page.locator(`#avit-${FPR.A1} .fp-history-entry.tool .fp-history-detail`).textContent(),
    /2 tool calls/,
  );
  assert.deepEqual(await history(`avit-${FPR.A4}`), ['Queued', 'Fetching', 'Cloning', 'Error']);
  assert.deepEqual(await history(`sctask-${FPR.T1}`), [
    'Queued',
    'Reading task',
    'Reviewing its AVITs',
    'Reviewing its AVITs',
    'Reviewing its AVITs',
    'Updating the task',
    'Done',
  ]);
  const times = await page
    .locator(`#avit-${FPR.A1} .fp-history-time`)
    .evaluateAll(nodes => nodes.map(node => node.dateTime));
  assert.ok(
    times.every(Boolean) && times.every((time, index) => !index || time >= times[index - 1]),
    'entries are timestamped in order',
  );
  const runLog = await page.locator('#fpreview-run-log .fp-history-entry').count();
  assert.ok(runLog >= 40, `the run log lists every event (${runLog})`);
  assert.deepEqual(
    await page
      .locator('#fpreview-run-log .fp-history-stage')
      .evaluateAll(nodes => [nodes[0].textContent, nodes.at(-1).textContent]),
    ['Started', 'Complete'],
  );
  assert.equal(
    await page.locator(`#avit-${FPR.A1} .fp-history`).getAttribute('open'),
    null,
    'finished cards collapse',
  );
  assert.notEqual(
    await page.locator(`#avit-${FPR.A4} .fp-history`).getAttribute('open'),
    null,
    'a card with an error stays open',
  );
  await page.locator(`#avit-${FPR.A1} .fp-history summary`).click();
  assert.equal(
    await page.locator(`#avit-${FPR.A1} .fp-history-list`).isVisible(),
    true,
    'a card history can be expanded again',
  );
  await shot('fp-review-complete-desktop');
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(
    await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
    false,
    'no horizontal scroll at phone width when complete',
  );
  await shot('fp-review-complete-phone');
  await page.setViewportSize({ width: 1440, height: 1000 });

  // The history survives a reload for this browser session.
  // Persistence is debounced; the completed DOM can precede the sessionStorage write.
  await page.waitForFunction(() => {
    // Each review set keeps its own log, listed in this session's index of sets.
    const [set] = JSON.parse(sessionStorage.getItem('threatlint.fpreview.runs.v2') || '[]');
    const events = JSON.parse(
      sessionStorage.getItem(`threatlint.fpreview.run.v2.${set?.runId}`) || '[]',
    );
    return (
      events.at(-1)?.type === 'avit_batch_complete' &&
      new Set(
        events.filter(event => event.type === 'avit_item' && event.done).map(event => event.avit),
      ).size === 4
    );
  });
  await page.reload();
  await page.locator('#connection-status.online').waitFor();
  await page.locator('#view-fpreview:not([hidden])').waitFor();
  assert.equal(
    await page.locator('#fpreview-counts').innerText(),
    '4 / 4 · 1 closed · 2 noted · 1 error',
  );
  assert.equal(await infoCard.locator('.avit-stage').innerText(), 'INFO');
  assert.equal(
    await avitLink.getAttribute('href'),
    recordUrl.href,
    'the record link survives replay',
  );
  assert.equal(
    await infoCard.getByRole('link', { name: 'Open fix PR' }).getAttribute('href'),
    'https://dev.azure.com/contoso/project/_git/svc/pullrequest/42',
    'the fix PR link survives replay',
  );
  assert.equal(await page.locator('#fpreview-run-log .fp-history-entry').count(), runLog);
  assert.deepEqual((await history(`avit-${FPR.A1}`)).length, 11);

  // A reload mid-run: the set belongs to the Workbench, so it keeps going and the reloaded page
  // follows it. The finished set stays selected after the reload; + New review set shows the form.
  assert.equal(await page.locator('#review-set-new').isVisible(), false);
  await page.locator('#review-sets-new').click();
  fprArmGate();
  await page.locator('#fpreview-avits').fill(FPR.A3);
  await page.locator('#fpreview-start').click();
  await page.locator(`#avit-${FPR.A3}.active`).waitFor();
  await page.waitForTimeout(300);
  await page.reload();
  await page.locator('#connection-status.online').waitFor();
  await page.locator(`#avit-${FPR.A3}.active`).waitFor();
  assert.equal(
    await page.locator('#fpreview-run-status').textContent(),
    '0 of 1 reviewed · 1 active',
    'the reloaded page shows the run still in progress',
  );
  assert.equal(await page.locator('#fpreview-run .fp-run-header .fp-spinner').isVisible(), true);
  assert.equal(
    await page.locator('#fpreview-run .fp-run-stop').isVisible(),
    true,
    'the reloaded page knows the set is running, and offers its Stop',
  );
  // ServiceNow sets only: the full run's earlier DefectDojo set is still listed in this tab.
  const finishedServiceNow = '#review-sets-finished .review-set-row[data-kind="servicenow"]';
  assert.equal(await page.locator('#review-sets-running .review-set-row').count(), 1);
  assert.equal(await page.locator(finishedServiceNow).count(), 1);
  assert.equal(await page.locator('#fpreview-nav-count').innerText(), '1');
  // Navigating to another page and back keeps it as well.
  await page.locator('[data-view="metrics"]').click();
  await page.locator('#view-metrics:not([hidden])').waitFor();
  await page.locator('[data-view="fpreview"]').click();
  await page.locator(`#avit-${FPR.A3}.active`).waitFor();
  fprGate.release();
  await page.locator('#fpreview-run-status', { hasText: 'Complete' }).waitFor();
  assert.equal(await page.locator('#fpreview-results .fp-spinner:visible').count(), 0);
  assert.equal(await page.locator('#fpreview-run .fp-run-stop').isVisible(), false);
  assert.equal(await page.locator(finishedServiceNow).count(), 2);
  assert.equal(await page.locator('#fpreview-nav-count').isVisible(), false);
  await page.locator('#review-sets-new').click();
  assert.equal(
    await page.locator('#fpreview-start').isDisabled(),
    false,
    'the form never waits for running sets',
  );
  await page.unroute(/\/api\/servicenow\/settings$/);
}

(async () => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-browser-'));
  const repo = path.join(temporary, 'repo');
  fs.mkdirSync(repo);
  const reportFixture = fs.readFileSync(path.join(__dirname, '../examples/fp-review.md'), 'utf8');
  // Word export for the false positive review flow is deterministic; every other python call is unchanged.
  const pythonCli = require('../lib/python-cli.cjs');
  const realPython = pythonCli.python();
  const wrapper = path.join(temporary, 'python-wrapper.sh');
  fs.writeFileSync(
    wrapper,
    `#!/bin/sh\ncase "$1" in *md_to_pdf.py) printf %PDF-test > "$3"; exit 0;; esac\nexec "${realPython}" "$@"\n`,
    { mode: 0o755 },
  );
  if (process.platform !== 'win32') pythonCli.python = () => wrapper;
  const workbench = createWorkbench({
    storageDir: path.join(temporary, 'history'),
    integrations: {
      semgrepEngineStatus: async () => ({ engine: null, descriptor: 'Synthetic engine status' }),
      semgrepVersion: async () => 'synthetic-browser-fixture',
      threatlintCli: fprCli,
    },
    runProvider: async args => {
      const fpr = await fprProvider(args);
      if (fpr) return fpr;
      if (args.userMessage.includes('WAIT_FOR_CANCELLATION'))
        await new Promise((resolve, reject) =>
          args.signal.addEventListener('abort', () => reject(new Error('Cancelled')), {
            once: true,
          }),
        );
      args.onEvent({ type: 'text_chunk', text: 'Synthetic integration fixture, not a scan.' });
      return reportFixture;
    },
  });
  await new Promise(resolve => workbench.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${workbench.server.address().port}`;
  const launchOptions = { headless: true };
  if (process.env.THREATLINT_BROWSER_EXECUTABLE)
    launchOptions.executablePath = process.env.THREATLINT_BROWSER_EXECUTABLE;
  let browser;
  try {
    browser = await chromium.launch(launchOptions);
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(base);
    await page.locator('#connection-status.online').waitFor();
    if (process.env.THREATLINT_BROWSER_SCENARIO === 'fp-review') {
      await fpReviewRun(page);
      assert.deepEqual(errors, []);
      console.log(
        'PASS: AVIT review progress, informational closed status, ServiceNow record links, errors, and replay.',
      );
      return;
    }
    assert.equal(await page.locator('.agent-card').count(), Object.keys(SKILL_MAP).length);
    assert.equal(
      await page.locator('.skill-card').count(),
      new Set(Object.values(SKILL_MAP).flat()).size,
    );
    await page.locator('#choose-repo').click();
    await page.locator('#repo-path').fill(repo);
    await page.locator('#open-repository').click();
    await page.locator('#repository-dialog').waitFor({ state: 'hidden' });
    await page.locator('#settings-button').click();
    await page.locator('.settings-nav [data-settings-category=general]').click();
    await page.locator('summary', { hasText: 'Enter a model ID manually' }).click();
    await page.locator('#model-id').fill('fixture-local-model');
    await page.locator('#settings-form button[type=submit]').click();
    await page.locator('[data-view="workbench"]').click();
    await page.getByRole('button', { name: /Find signal in the noise/ }).click();
    await page.locator('#findings-file').setInputFiles({
      name: 'scan.sarif',
      mimeType: 'application/json',
      buffer: Buffer.from('{"runs":[]}'),
    });
    await page.locator('#start-run').click();
    await page.waitForFunction(() =>
      document.getElementById('activity-badge').textContent.includes('Review complete'),
    );
    // Completion arrives on the socket before the asynchronous report-history refresh finishes.
    await page.waitForFunction(() => document.getElementById('stat-reports').textContent === '1');
    assert.equal(await page.locator('#stat-reports').innerText(), '1');
    // The badge counts library findings, fetched after the report list, so wait for it too.
    await page.waitForFunction(
      () => document.getElementById('report-nav-count').textContent === '2',
    );
    assert.equal(
      await page.locator('#report-nav-count').innerText(),
      '2',
      'Findings badge counts the two individual findings, not one report',
    );
    await page.locator('[data-view="reports"]').click();
    // A library card's Read report is named after its report ("Read report: <title>").
    await page
      .locator('#report-list .report-card')
      .first()
      .getByRole('button', { name: /^Read report/ })
      .click();
    await page.locator('#report-tab-findings').click();
    assert.equal(await page.locator('.finding-card').count(), 2);
    await page.locator('#disposition-filter').selectOption('TRUE POSITIVE');
    assert.equal(await page.locator('.finding-card').count(), 1);
    assert.match(await page.locator('.finding-card').innerText(), /Proposed Fix/);
    await page.locator('#report-dialog .close-dialog').click();
    await page.reload();
    await page.locator('#connection-status.online').waitFor();
    await page.waitForFunction(() => document.getElementById('stat-reports').textContent === '1');
    await page.locator('[data-view="workbench"]').click();
    await page.locator('#target').fill('WAIT_FOR_CANCELLATION');
    await page.locator('#start-run').click();
    await page.locator('.pipeline-item.running').first().waitFor();
    await page.locator('#cancel-run').click();
    await page.waitForFunction(() =>
      document.getElementById('activity-badge').textContent.includes('Review stopped'),
    );
    assert.equal(await page.locator('#stat-reports').innerText(), '1');
    await page.locator('#settings-button').click();
    await page.locator('.settings-nav [data-settings-category=general]').click();
    await page.locator('input[name=provider][value=openai]').check();
    if (!(await page.locator('#model-id').isVisible()))
      await page.locator('summary', { hasText: 'Enter a model ID manually' }).click();
    await page.locator('#model-id').fill('fixture-remote-model');
    await page.locator('#api-key').fill('synthetic-key-not-a-secret');
    await page.locator('#settings-form button[type=submit]').click();
    const saved = await page.evaluate(() =>
      JSON.stringify(Object.fromEntries(Object.entries(localStorage))),
    );
    assert.equal(saved.includes('synthetic-key-not-a-secret'), false);
    // The scope still holds the cancellation marker from the stopped run; this run should complete.
    await page.locator('[data-view="workbench"]').click();
    await page.locator('#target').fill('');
    await page.locator('#start-run').click();
    await page.waitForFunction(() =>
      document.getElementById('activity-badge').textContent.includes('Review complete'),
    );
    assert.equal(await page.locator('#cloud-consent').count(), 0);
    await page.locator('#settings-button').click();
    await page.locator('.settings-nav [data-settings-category="integrations"]').click();
    await page.locator('[data-integration=servicenow] .integration-row-actions button').click();
    assert.equal(
      await page.locator('#servicenow-form').isVisible(),
      true,
      'ServiceNow has its own connect sub-card',
    );
    await page.locator('#integration-connect-dialog .close-dialog').click();
    await page.locator('.settings-nav [data-settings-category="general"]').click();
    await scanImport(page);
    if (process.env.THREATLINT_BROWSER_SCENARIO === 'scan-import') {
      assert.deepEqual(errors, []);
      console.log(
        'PASS: PDF import, upload errors, model readiness, supporting evidence, review status, report downloads, and confirmed posting.',
      );
      return;
    }
    await scannerFlows(page);
    await githubSettings(page);
    await claudeDefaults(page);
    console.log('Checking AVIT review browser flow…');
    await fpReviewRun(page);
    console.log('Checking tracker metrics browser flow…');
    await trackerMetrics(page);
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth > innerWidth),
      false,
    );
    assert.deepEqual(errors, []);
    console.log(
      'PASS: repository/model setup, scanner attachment, streamed review, history, findings/proposed fixes, cancellation, credential privacy, remote consent, scan import (upload, progress, findings, report, ServiceNow), DefectDojo/SonarQube settings, review and confirmed post, GitHub App settings, Claude model defaults, false positive review of several SCTASKs (progress, history, spinners, reload), and mobile layout.',
    );
  } catch (error) {
    console.error(error);
    throw error;
  } finally {
    if (browser) await browser.close();
    await workbench.close();
    fs.rmSync(temporary, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
