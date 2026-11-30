'use strict';

/** Actual browser and server workflow; only synthetic evidence, no provider or tracker calls. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');
const { browserLaunchOptions } = require('./helpers/browser.cjs');
const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-intelligence-browser-'));
process.env.THREATLINT_HOME = path.join(temporary, 'home');
process.env.THREATLINT_STATE_DIR = path.join(temporary, 'default-state');
const { createWorkbench } = require('../server.js');

(async () => {
  const repo = path.join(temporary, 'synthetic-evidence-fixture');
  fs.mkdirSync(repo);
  fs.writeFileSync(
    path.join(repo, 'fixture.js'),
    '// Synthetic review fixture only. No real application or personal data.\n',
  );
  const wb = createWorkbench({
    storageDir: path.join(temporary, 'ledger'),
    integrations: {
      semgrepEngineStatus: async () => ({ engine: null, descriptor: 'Synthetic engine status' }),
      threatlintCli: async () => ({ code: 0, stdout: JSON.stringify({ organizations: [] }) }),
      credentialSources: async () => ({}),
      semgrepVersion: async () => null,
    },
  });
  await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${wb.server.address().port}`;
  let browser;
  try {
    browser = await chromium.launch(browserLaunchOptions());
    const page = await browser.newPage({
      viewport: { width: 1500, height: 1100 },
      acceptDownloads: true,
    });
    const errors = [],
      external = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', route => {
      if (new URL(route.request().url()).origin === base) return route.continue();
      external.push(route.request().url());
      return route.abort();
    });
    await page.goto(base);
    await page.locator('#connection-status.online').waitFor();
    await page.locator('#choose-repo').click();
    await page.locator('#repo-path').fill(repo);
    await page.locator('#open-repository').click();
    await page.locator('#repository-dialog').waitFor({ state: 'hidden' });
    const session = [...wb.store.sessions.values()].find(
      item => item.repoPath === fs.realpathSync(repo),
    );
    assert.ok(session);
    wb.intelligence.ingest({
      repo: { id: session.repoPath, name: 'Synthetic evidence fixture' },
      sessionId: session.id,
      source: 'synthetic-browser-fixture',
      sourceId: 'fixture-observation',
      branch: 'synthetic/demo',
      commit: 'a'.repeat(40),
      contentDigest: 'b'.repeat(64),
      observedAt: Date.now() - 60000,
      coverage: {
        status: 'partial',
        scope: 'Synthetic UI evidence only',
        limitations: ['Not an assessment of a real application.'],
      },
      findings: [
        'Synthetic reachable route',
        'Synthetic terminal object read',
        'Synthetic FP reevaluation',
      ].map((title, index) => ({
        id: `fixture-${index}`,
        ruleId: `synthetic-${index}`,
        title,
        severity: 'MEDIUM',
        path: 'fixture.js',
        line: index + 1,
        snippet: '// Synthetic evidence fixture, not a live vulnerability.',
        confidence: 'PATTERN_MATCH',
      })),
    });
    await page.locator('[data-view="reports"]').click();
    await page.locator('#view-reports [data-go-view="intelligence"]').click();
    await page.waitForFunction(
      () => document.querySelectorAll('#intelligence-findings article').length === 3,
    );
    assert.equal(
      await page.locator('#chain-builder').isVisible(),
      false,
      'guided mode keeps chain construction out of the primary path',
    );
    assert.equal(
      await page
        .getByText('Review evidence and record a decision', { exact: true })
        .first()
        .isVisible(),
      true,
    );
    await page.locator('#experience-mode').selectOption('advanced');
    assert.equal(await page.locator('#chain-builder').isVisible(), true);
    const card = title =>
      page
        .locator('#intelligence-findings article')
        .filter({ has: page.getByRole('heading', { name: title, exact: true }) });
    async function recordReview(
      title,
      {
        decision = 'TRUE POSITIVE',
        kind = 'source',
        quote,
        basis = 'Synthetic evidence establishes the scoped issue.',
        safe = '',
        refutes = '',
      } = {},
    ) {
      const selected = card(title);
      await selected.getByText('Review evidence and record a decision', { exact: true }).click();
      const form = selected.locator('form');
      await form.getByLabel('Decision', { exact: true }).selectOption(decision);
      await form.getByLabel('Evidence purpose', { exact: true }).selectOption(kind);
      await form.getByLabel('New evidence quote / observed result', { exact: true }).fill(quote);
      await form
        .getByLabel('How you verified this evidence', { exact: true })
        .fill(
          'Synthetic browser acceptance fixture: an explicit reviewer attestation, not a real exploit or test result.',
        );
      await form.getByLabel('Decision basis', { exact: true }).fill(basis);
      await form
        .getByLabel('Decision rationale and limits', { exact: true })
        .fill('Synthetic workflow validation only; no actual application was assessed.');
      if (safe)
        await form
          .getByLabel('Verified safe behavior (required for false positive)', { exact: true })
          .fill(safe);
      if (refutes)
        await form
          .getByLabel('Original decision basis refuted by this new evidence', { exact: true })
          .selectOption(refutes);
      await form.getByRole('checkbox', { name: /I independently reviewed/ }).check();
      const completed = page.waitForResponse(
        response => response.url().includes('/reviews') && response.request().method() === 'POST',
      );
      await form.getByRole('button', { name: 'Record reviewed decision', exact: true }).click();
      const response = await completed;
      if (response.ok())
        await page.waitForFunction(
          () => !document.querySelector('#intelligence-status').textContent.startsWith('Loading'),
        );
      return { response, form };
    }
    assert.equal(
      (
        await recordReview('Synthetic reachable route', {
          quote: 'Synthetic caller enables the next object access.',
        })
      ).response.status(),
      200,
    );
    assert.equal(
      (
        await recordReview('Synthetic terminal object read', {
          kind: 'impact',
          quote: 'Synthetic terminal impact: one scoped object disclosure.',
        })
      ).response.status(),
      200,
    );
    assert.equal(
      (
        await recordReview('Synthetic FP reevaluation', {
          decision: 'FALSE POSITIVE',
          quote: 'Synthetic original caller applies a correct guard.',
          basis: 'Synthetic assumption: every caller enforces the guard.',
          safe: 'The inspected synthetic caller validates ownership.',
        })
      ).response.status(),
      200,
    );
    const fp = wb.intelligence
      .snapshot()
      .findings.find(item => item.title === 'Synthetic FP reevaluation');
    const originalEvent = structuredClone(fp.reviewHistory[0]);
    const rejected = await recordReview('Synthetic FP reevaluation', {
      quote: 'Synthetic new alternate caller bypasses the guard.',
    });
    assert.equal(rejected.response.status(), 400);
    // The form writes the refusal after it has read the 400 response: wait for the text to arrive.
    const refusal = rejected.form.locator('output');
    await refusal.filter({ hasText: /\S/ }).waitFor();
    assert.match(await refusal.textContent(), /refuting its original decision basis/);
    await rejected.form
      .getByLabel('Original decision basis refuted by this new evidence', { exact: true })
      .selectOption(originalEvent.basis[0].id);
    const reopened = page.waitForResponse(
      response => response.url().includes('/reviews') && response.request().method() === 'POST',
    );
    await rejected.form
      .getByRole('button', { name: 'Record reviewed decision', exact: true })
      .click();
    assert.equal((await reopened).status(), 200);
    await page.waitForFunction(
      () => !document.querySelector('#intelligence-status').textContent.startsWith('Loading'),
    );
    const updated = wb.intelligence.getFinding(fp.id);
    assert.equal(updated.reviewHistory.length, 2);
    assert.deepEqual(updated.reviewHistory[0], originalEvent);

    await card('Synthetic reachable route')
      .getByRole('checkbox', { name: 'Include in reviewed chain', exact: true })
      .check();
    await card('Synthetic terminal object read')
      .getByRole('checkbox', { name: 'Include in reviewed chain', exact: true })
      .check();
    await page.locator('#chain-builder > summary').click();
    await page.locator('#chain-title').fill('Synthetic route-to-object chain');
    const contributors = page.locator('#chain-members fieldset');
    for (let index = 0; index < (await contributors.count()); index++)
      await contributors
        .nth(index)
        .getByLabel('Why this finding matters to the path', { exact: true })
        .fill('Synthetic evidence connects this component to the described terminal effect.');
    await page
      .locator('#chain-links')
      .getByLabel('How does the first effect enable the next step?', { exact: true })
      .fill('The synthetic route provides the prerequisite for the synthetic object access.');
    const findings = wb.intelligence.snapshot().findings;
    const initial = findings.find(item => item.title === 'Synthetic reachable route');
    const terminal = findings.find(item => item.title === 'Synthetic terminal object read');
    await page
      .locator('#chain-links')
      .getByLabel('Verified supporting evidence', { exact: true })
      .selectOption(initial.evidence.find(item => item.verification === 'verified').id);
    await page
      .locator('#chain-impact')
      .fill('Synthetic scoped object disclosure; no live application or real data is involved.');
    await page
      .locator('#chain-impact-evidence')
      .selectOption(terminal.evidence.find(item => item.kind === 'impact').id);
    await page
      .locator('#chain-risk-rationale')
      .fill(
        'A medium terminal impact is independently assessed; component severities are never added.',
      );
    await page.locator('#chain-complexity').selectOption('moderate');
    await page
      .locator('#chain-complexity-rationale')
      .fill('The synthetic path requires two reviewed transitions.');
    await page
      .locator('#chain-coverage')
      .fill('Synthetic route and object read, solely for browser workflow validation.');
    await page.locator('#chain-uncertainty').fill('No real application runtime was evaluated.');
    await page.locator('#chain-submit').click();
    await page
      .getByRole('heading', { name: 'Synthetic route-to-object chain', exact: true })
      .waitFor();
    assert.equal(wb.intelligence.snapshot().composites[0].severity, 'MEDIUM');
    const downloaded = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download ServiceNow preview', exact: true }).click();
    const download = await downloaded;
    const payload = JSON.parse(fs.readFileSync(await download.path(), 'utf8'));
    assert.equal(payload.liveWritesEnabled, false);
    assert.equal(payload.related.length, 2);
    assert.ok(payload.parent.idempotencyKey.startsWith('threatlint:chain:'));
    assert.equal(payload.parent.attackPath.length, 1);
    assert.ok(payload.parent.work_notes.includes(initial.id));
    assert.ok(payload.parent.work_notes.includes(terminal.id));
    assert.match(
      await page.locator('#intelligence-composites').textContent(),
      /Synthetic reachable route → Synthetic terminal object read/,
    );
    if (process.env.THREATLINT_SCREENSHOTS) {
      fs.mkdirSync(process.env.THREATLINT_SCREENSHOTS, { recursive: true });
      await page.locator('#intelligence-composites').screenshot({
        path: path.join(process.env.THREATLINT_SCREENSHOTS, 'synthetic-composite-evidence.png'),
      });
    }
    wb.intelligence.ingest({
      repo: { id: session.repoPath, name: 'Synthetic evidence fixture' },
      sessionId: session.id,
      source: 'synthetic-browser-fixture',
      sourceId: 'empty-release-observation',
      branch: 'synthetic/release',
      commit: 'c'.repeat(40),
      contentDigest: 'd'.repeat(64),
      observedAt: Date.now(),
      coverage: {
        status: 'partial',
        scope: 'Synthetic empty branch UI fixture',
        limitations: ['No real application was evaluated.'],
      },
      findings: [],
    });
    await page.locator('#intelligence-refresh').click();
    await page.waitForFunction(() =>
      [...document.querySelector('#intelligence-branch').options].some(
        item => item.value === 'synthetic/release',
      ),
    );
    await page.locator('#intelligence-branch').selectOption('synthetic/release');
    await page.waitForFunction(() =>
      document
        .querySelector('#intelligence-status')
        .textContent.startsWith('0 logical findings in synthetic/release'),
    );
    assert.equal(await page.locator('#intelligence-findings article').count(), 0);
    assert.equal(await page.locator('#intelligence-composites article').count(), 0);
    assert.match(await page.locator('#intelligence-summary').textContent(), /0Open findings/);
    await page
      .locator('#intelligence-revision')
      .selectOption(JSON.stringify(['c'.repeat(40), 'd'.repeat(64)]));
    await page.waitForFunction(() =>
      document
        .querySelector('#intelligence-status')
        .textContent.includes('at the selected revision'),
    );
    await page.locator('#intelligence-branch').selectOption('synthetic/demo');
    await page.waitForFunction(
      () => document.querySelectorAll('#intelligence-findings article').length === 3,
    );
    assert.equal(
      await page.locator('#intelligence-revision').inputValue(),
      '',
      'a revision from another branch is cleared',
    );
    await page.locator('#intelligence-disposition').selectOption('REMEDIATED');
    assert.equal(await page.locator('#intelligence-findings article').count(), 0);
    await page.locator('#intelligence-disposition').selectOption('');
    assert.equal(
      (
        await recordReview('Synthetic reachable route', {
          kind: 'introduction',
          quote:
            'Synthetic introducing change independently observed; no real person or application is assessed.',
        })
      ).response.status(),
      200,
    );
    assert.equal(
      await page
        .getByRole('button', { name: 'Download ServiceNow preview', exact: true })
        .isDisabled(),
      true,
    );
    await page.locator('[data-view="metrics"]').click();
    await page.waitForFunction(
      () =>
        !/^(Loading|Importing)/.test(document.querySelector('#intelligence-status').textContent),
    );
    await page.locator('#developer-coaching > summary').click();
    await page.locator('#coaching-opt-in').check();
    await page.locator('#coaching-sample').fill('5');
    await page
      .locator('#coaching-form')
      .getByRole('button', { name: 'Preview improvement priorities', exact: true })
      .click();
    await page.waitForFunction(() =>
      document
        .querySelector('#coaching-status')
        .textContent.includes('Insufficient verified observations'),
    );
    assert.match(await page.locator('#coaching-result').textContent(), /0 verified issues/);
    await page
      .locator('#coaching-findings')
      .getByRole('checkbox', { name: /Include my verified introduced issue/ })
      .check();
    await page
      .locator('#coaching-form')
      .getByRole('button', { name: 'Preview improvement priorities', exact: true })
      .click();
    await page.waitForFunction(() =>
      document
        .querySelector('#coaching-status')
        .textContent.includes('Private coaching priority: 6/100'),
    );
    assert.match(
      await page.locator('#coaching-result').textContent(),
      /MEDIUM weight 3 × unknown exposure 1 × recurrence 1/,
    );
    assert.match(
      await page.locator('#repository-progress').textContent(),
      /all observed workspace branches/,
    );
    await page.locator('#coaching-opt-in').uncheck();
    assert.equal(await page.locator('#coaching-result').textContent(), '');
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    wb.intelligence.ingest({
      repo: { id: session.repoPath, name: 'Bulk resolution fixture' },
      sessionId: session.id,
      source: 'synthetic-browser-fixture',
      sourceId: 'bulk-observation',
      branch: 'bulk/demo',
      commit: 'c'.repeat(40),
      contentDigest: 'd'.repeat(64),
      observedAt: Date.now() - 1000,
      findings: [1, 2].map(index => ({
        id: `bulk-${index}`,
        ruleId: `bulk-${index}`,
        title: `Bulk fixture ${index}`,
        severity: 'MEDIUM',
        path: 'fixture.js',
        line: index,
        snippet: '// synthetic bulk finding',
      })),
    });
    await page.evaluate(() =>
      document.dispatchEvent(
        new CustomEvent('threatlint:navigate', { detail: { view: 'intelligence' } }),
      ),
    );
    await page.locator('#intelligence-refresh').click();
    await page
      .locator('#intelligence-branch option[value="bulk/demo"]')
      .waitFor({ state: 'attached' });
    await page.locator('#intelligence-disposition').selectOption('');
    await page.locator('#intelligence-branch').selectOption('bulk/demo');
    await page.waitForFunction(
      () => document.querySelectorAll('#intelligence-findings article').length === 2,
    );
    await page
      .locator('#intelligence-findings')
      .getByRole('button', { name: 'Triage finding' })
      .first()
      .click();
    assert.equal(
      await page
        .locator('#intelligence-findings .platform-advanced')
        .first()
        .evaluate(element => element.open),
      true,
    );
    await page.locator('#intelligence-select-all').check();
    await page.locator('#intelligence-resolve-selected').click();
    const bulk = page.locator('#intelligence-bulk-review form');
    await bulk
      .getByLabel('Fix or test reference')
      .fill('https://example.invalid/synthetic-regression');
    await bulk
      .getByLabel('Verification result for the selected findings')
      .fill('Synthetic assertions cover both corrected routes.');
    await bulk
      .getByLabel('How you verified the fixes')
      .fill('Synthetic fixture verification only, no production assessment.');
    await bulk
      .getByLabel('Resolution rationale')
      .fill('Both synthetic paths now enforce the intended guard.');
    await bulk.getByRole('checkbox').check();
    await bulk.getByRole('button', { name: 'Confirm resolution' }).click();
    await page.waitForFunction(
      () => document.querySelector('#intelligence-bulk-review').children.length === 0,
    );
    const resolved = wb.intelligence
      .snapshot()
      .findings.filter(item => item.provenance.branch === 'bulk/demo');
    assert.equal(resolved.length, 2);
    assert.ok(resolved.every(item => item.reviewHistory.at(-1).disposition === 'REMEDIATED'));
    const report = await wb.generateReport(
      'appsec-code-reviewer',
      '# Security Code Review: Synthetic\n\n' +
        [1, 2]
          .map(
            index =>
              `### [CR-00${index}] Synthetic report finding ${index}\n**Severity**: MEDIUM\n**Evidence**: fixture.js:${index} — synthetic evidence only.\n`,
          )
          .join('\n'),
      session.id,
    );
    const preview = `/api/report/${session.id}/${report.agentId}/${report.timestamp}/json`;
    const openReport = async () => {
      await page.evaluate(
        ({ sessionId, previewUrl }) =>
          document.dispatchEvent(
            new CustomEvent('threatlint:open-report', { detail: { sessionId, previewUrl } }),
          ),
        { sessionId: session.id, previewUrl: preview },
      );
      await page.locator('#report-dialog[open]').waitFor();
      await page.locator('#report-tab-findings').click();
    };
    await openReport();
    await page
      .locator('#report-findings')
      .getByRole('button', { name: 'Triage finding', exact: true })
      .first()
      .click();
    await page.locator('#report-dialog').waitFor({ state: 'hidden' });
    assert.match(await page.locator('#pipeline-list').innerText(), /Findings triage/i);
    assert.equal(await page.locator('#attachment-name').innerText(), 'CR-001-finding.md');
    await openReport();
    for (const id of ['CR-001', 'CR-002'])
      await page
        .getByRole('checkbox', { name: `Select ${id} for resolution`, exact: true })
        .check();
    await page.locator('#report-resolve-selected').click();
    const reportBulk = page.locator('#intelligence-bulk-review form');
    await reportBulk.getByLabel('Fix or test reference').fill('https://example.invalid/report-fix');
    await reportBulk
      .getByLabel('Verification result for the selected findings')
      .fill('Synthetic validation covers both report findings.');
    await reportBulk
      .getByLabel('How you verified the fixes')
      .fill('Synthetic test result, not a real application validation.');
    await reportBulk
      .getByLabel('Resolution rationale')
      .fill('Both synthetic report issues are remediated in this fixture.');
    await reportBulk.getByRole('checkbox').check();
    await reportBulk.getByRole('button', { name: 'Confirm resolution' }).click();
    await page.waitForFunction(
      () => !document.querySelector('#intelligence-bulk-review').children.length,
    );
    await openReport();
    await page
      .locator('#report-findings .disposition-badge', { hasText: 'Reviewed: REMEDIATED' })
      .first()
      .waitFor();
    assert.equal(
      await page
        .locator('#report-findings .disposition-badge', { hasText: 'Reviewed: REMEDIATED' })
        .count(),
      2,
    );
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log(
      'PASS: guided/advanced review paths, per-finding triage, evidence-backed bulk resolution, chain exports, revision scoping, and coaching. Synthetic fixtures only; no external calls.',
    );
  } finally {
    if (browser) await browser.close();
    await wb.close();
    fs.rmSync(temporary, { recursive: true, force: true });
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
