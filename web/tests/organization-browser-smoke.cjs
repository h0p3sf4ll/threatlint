'use strict';
/**
 * An organization in a real Chromium, on the real page: a whole Workbench over the project in memory
 * (helpers/organizations-computer.cjs: 0004 and 0005), where the octocat belongs to Acme and Beta and
 * Alice works on another computer. Nothing leaves 127.0.0.1: the page's every other request is aborted,
 * and the Workbench reaches the project only through the stub's fetch. No model is called.
 *
 *   1. No organization open: the chooser, Not now, this computer's own workspace, and the menu.
 *   2. Administrator of Acme: the notice of what Alice moved; everyone's findings and reports, and no
 *      workspace of this computer; Integrations: a connection saved without a token, refused, looked
 *      up and removed, and a setting, each leaving the keyboard where it was; Metrics: the numbers, the
 *      file; then Beta, with its own numbers only.
 *   3. Analyst: Integrations to read only; the pages that would use a connection of Acme say why they
 *      cannot, and tickets are triaged with its own; signing out; a review whose results go to Acme,
 *      arrive there and are counted.
 *   4. Viewer: one line that says why, no control, card or form that starts, changes or deletes, nothing
 *      that loads for ever, and the server refuses a start.
 *   5. The project cannot be reached, or has no migration 0005: Metrics keeps its last numbers with
 *      their time, and Integrations and Findings show nothing of this computer instead and do not say
 *      that Acme has no reports.
 *
 * Every view is laid out 1360 and 400 pixels wide: nothing pushes the page wider than the window, and
 * no two controls of the header overlap. A request that fails, unless the step says so, fails the test.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');
const { browserLaunchOptions } = require('./helpers/browser.cjs');
const {
  computer,
  until,
  MODEL,
  OCTOCAT,
  ALICE_GITHUB,
} = require('./helpers/organizations-computer.cjs');
const { codec } = require('./helpers/credential-service.cjs');
const { ROW } = require('./helpers/organization-workbench.cjs');
const { callName } = require('./helpers/supabase-orgs-fake.cjs');

const DAY = 86_400_000;
const FILES = { md: Buffer.from('# Report\n'), pdf: Buffer.from('%PDF-1.7 fixture') };
const OWN = 'own-private-repo';
const VIEWER =
  'You are a viewer in Acme: you can look at everything, but not start or change anything. Ask an administrator of Acme if you need to.';
const NOTE =
  'These are the connections and settings of Acme. Every member sees the same. Threatlint uses the ones for source control, Jira, Azure Boards and GitHub Issues for everyone who can start work here. It does not use the others, or the settings, yet.';
const NO_TICKETS =
  'Threatlint cannot use the connections of Acme for this yet, and does not use your own while it is open.';
const NO_SOURCES =
  'No source of Acme is connected. An administrator can add one or check its token in Settings → Integrations. To connect for this session, enter a token.';
/** What starts, changes or deletes something, on the pages this test opens. */
const CHANGES = [
  ...['#start-run', '#choose-repo', '#security-scan-start', '#scm-add-connection', '#scm-connect'],
  ...['#onboarding', '.guided-path', '#workflow-presets', '.workbench-grid', '#configure-provider'],
  ...['#dashboard-new', '#management-connections button:text-matches("^(Connect|Manage|Edit)")'],
  ...['#report-list button:text("Delete…")', '#organization-settings button'],
  ...['#view-agents button:text-matches("pipeline")', '#detail-footer button'],
  '#report-dialog button:text-matches("^(Work on|Triage finding|Resolve|Push|Create tracker)")',
].join(', ');

/** What computer() takes of a test's context: end() runs its after() hooks and puts its mocks back. */
function owner() {
  const ends = [];
  return {
    after: end => ends.push(end),
    mock: {
      method(object, name, replacement) {
        const original = object[name];
        object[name] = replacement;
        ends.push(() => {
          object[name] = original;
        });
      },
    },
    async end() {
      for (const each of ends.splice(0).reverse()) await each();
    },
  };
}

let findingNumber = 0;
const finding = (severity, title) => {
  const id = `AR-${String(++findingNumber).padStart(3, '0')}`;
  return {
    ...{ id, title, severity, confidence: 'CONFIRMED', disposition: '', unverified: false },
    ...{ evidence: ['src/app.js:10'], located: true, body: `- Severity: ${severity}` },
    ...{ rule: '', cwe: 'CWE-89', scanner: '' },
    fingerprint: crypto.createHash('sha256').update(id).digest('hex').slice(0, 20),
  };
};

/**
 * Three reports in Acme, one of them the octocat's, one in Beta, and three connections of Acme: its
 * source has no token, and the project has no credential service, so nothing of Acme connects here.
 */
async function fill({ project, acme, beta }) {
  const now = Date.now();
  const publish = (person, org, title, workspace, findings) =>
    project.publish(person, org, { title, workspace, findings, createdAt: now - 2 * DAY }, FILES);
  publish(ALICE_GITHUB, acme, 'Checkout service review', 'checkout-service', [
    finding('CRITICAL', 'SQL injection in order search'),
    finding('LOW', 'Verbose errors'),
  ]);
  publish(ALICE_GITHUB, acme, 'Payments review', 'payments', [
    finding('HIGH', 'Webhook signature is not checked'),
  ]);
  publish(OCTOCAT, acme, 'Search review', 'search-api', [
    finding('HIGH', 'Missing authorization on export'),
  ]);
  publish(ALICE_GITHUB, beta, 'Mobile review', 'beta-mobile', [finding('LOW', 'Debug logging')]);
  const token = codec.seal('x', 'y');
  const save = async (row, { id = crypto.randomUUID(), from = 0, secrets = { token } } = {}) => {
    const { status, body } = await project.call(ALICE_GITHUB, 'threatlint_save_integration', {
      ...{ p_org: acme.id, p_integration: id, p_revision: from, p_connection: row },
      p_secrets: secrets,
    });
    assert.equal(status, 200, JSON.stringify(body));
    return id;
  };
  const each = { enabled: true, isDefault: true };
  const jira = await save(ROW);
  await save({
    ...each,
    provider: 'sonarqube',
    name: 'Sonar',
    fields: { baseUrl: 'https://sonar.example.test' },
  });
  const azure = { provider: 'azure-devops', name: 'Azure' };
  await save(
    { ...each, ...azure, fields: { organization: 'acme', signIn: 'pat' } },
    { secrets: {} },
  );
  const moved = { ...ROW.fields, baseUrl: 'https://acme-tickets.atlassian.net' };
  await save({ ...ROW, fields: moved }, { id: jira, from: 1 });
}

/** A page of this Workbench in a browser of its own, with what a person would see go wrong in it. */
async function open(browser, origin) {
  const context = await browser.newContext({ viewport: { width: 1360, height: 900 } });
  const wrong = [];
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    wrong.push(`a request to ${url.origin}`);
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  page.on('pageerror', error => wrong.push(error.message));
  page.on('response', response => {
    if (response.status() < 400) return;
    wrong.push(`${response.status()} ${new URL(response.url()).pathname}`);
  });
  const text = async selector =>
    (await page.locator(selector).first().innerText()).replace(/\s+/g, ' ').trim();
  /** Waits until the visible text of selector matches. */
  const says = async (selector, pattern) => {
    try {
      await page.locator(selector).filter({ hasText: pattern, visible: true }).first().waitFor();
    } catch {
      const found = await text(selector).catch(() => 'nothing visible');
      assert.fail(`${selector} never said ${pattern}: ${found.slice(0, 400)}`);
    }
  };
  /** Nothing is wider than the window, and no two controls of the header overlap, at both widths. */
  const laidOut = async what => {
    for (const width of [400, 1360]) {
      await page.setViewportSize({ width, height: 900 });
      const found = await page.evaluate(() => {
        const wide = document.documentElement.scrollWidth - innerWidth;
        const controls = [...document.querySelectorAll('.topbar-actions button')].filter(
          item => item.getClientRects().length,
        );
        const boxes = controls.map(item => [item.id, item.getBoundingClientRect()]);
        const over = boxes.flatMap(([one, a], at) =>
          boxes
            .slice(at + 1)
            .filter(
              ([, b]) =>
                Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 &&
                Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1,
            )
            .map(([two]) => `${one} over ${two}`),
        );
        return [...(wide > 0 ? [`${wide} pixels too wide`] : []), ...over];
      });
      assert.deepEqual(found, [], `${what} at ${width}`);
    }
  };
  /** The space in pixels between the bottom of one element and the top of the next. */
  const space = async (above, below) => {
    const box = selector => page.locator(selector).last().boundingBox();
    const [one, two] = [await box(above), await box(below)];
    return two.y - (one.y + one.height);
  };
  /** The keyboard is on this control, not lost to the page. */
  const focused = async (locator, what) => {
    await locator.waitFor();
    await until(() => locator.evaluate(item => item === document.activeElement), `focus: ${what}`);
  };
  const go = async view => {
    await page.locator(`.nav-item[data-view="${view}"]`).click();
    await page.locator(`#view-${view}`).waitFor({ state: 'visible' });
  };
  const settings = async category => {
    await go('settings');
    await page.locator(`[data-settings-category="${category}"]`).click();
  };
  /** Loads the page and waits until it shows who is signed in and where. */
  const load = async (where, how = () => page.goto(origin)) => {
    await how();
    await says('#organization-menu-button', where);
    await says('#connection-status', /^(Connected|Viewer access)$/);
  };
  /** Chooses an entry of the organization menu that loads the page again. */
  const choose = async (entry, where) => {
    await page.locator('#organization-menu-button').click();
    await load(where, () =>
      Promise.all([
        page.waitForEvent('load'),
        page.locator('#organization-menu button', { hasText: entry }).click(),
      ]),
    );
  };
  const numbers = async expected => {
    const [risk, findings, , reports] = expected;
    for (const [title, value] of [
      ['Open risk score', risk],
      ['Findings', findings],
      ['Reports & scans', reports],
    ])
      await says('#view-metrics', new RegExp(`${title}\\s*${value}(?!\\d)`, 'i'));
  };
  /** Nothing went wrong but what is named; the next step starts clean. */
  const clean = (what, expected = []) =>
    assert.deepEqual([...new Set(wrong.splice(0))].sort(), expected, what);
  return {
    ...{ context, page, text, says, laidOut, space, focused },
    ...{ go, settings, load, choose, numbers, clean },
  };
}

/** Waits until the Report library lists this many reports: the numbers above it arrive earlier. */
const reportsListed = (page, count) =>
  until(
    async () => (await page.locator('#report-list .report-card').count()) === count,
    `${count} reports in the list`,
  );

/** Recent workspaces holds this text. By its content: a narrow window has no such list. */
const listed = (page, text) =>
  page.locator('#session-list').filter({ hasText: text }).waitFor({ state: 'attached' });

async function noOrganization(browser, { harness }) {
  const at = await open(browser, harness.base);
  const { page, says } = at;
  await at.load(/^No organization/);
  await says('#organization-dialog', /Choose your organization.*Acme.*Beta/s);
  await page.locator('#organization-dialog button', { hasText: 'Not now' }).click();
  await page.locator('#organization-dialog').waitFor({ state: 'hidden' });
  await listed(page, OWN);
  const recent = await page.locator('#session-list').boundingBox();
  assert.ok(recent.height >= 30, `Recent workspaces is ${recent.height} pixels high`);
  await at.go('reports');
  await says('#view-reports', /saved on this computer/);
  await at.laidOut('Findings without an organization');
  await at.choose('Acme', /^Acme/);
  await listed(page, 'No workspaces yet.');
  at.clean('without an organization');
  await at.context.close();
}

async function administrator(browser, { harness }) {
  const at = await open(browser, harness.base);
  const { page, says } = at;
  await at.load(/^Acme/);
  // What Alice did since this person joined: shown until OK, and not again after it.
  const notice = page.locator('#organization-moved');
  await says('#organization-moved', /“Azure” was added by @alice-acme/);
  await says(
    '#organization-moved',
    /“Jira” changed to acme-tickets\.atlassian\.net \/ SEC by @alice-acme/,
  );
  await at.laidOut('Review code');
  await page.locator('#organization-moved-close').click();
  await notice.waitFor({ state: 'hidden' });
  assert.equal(await page.locator('#role-line').count(), 0);
  await listed(page, 'No workspaces yet.');

  await at.go('reports');
  await says('#view-reports', '4 findings in 3 reports that everyone in Acme sees');
  await reportsListed(page, 3);
  assert.equal(await page.locator('#report-list button', { hasText: 'Delete…' }).count(), 3);
  await at.laidOut('Findings');
  await page.setViewportSize({ width: 400, height: 900 });
  const summary = page.locator('#reports-workspace');
  assert.equal(
    await summary.evaluate(item => item.scrollWidth > item.clientWidth),
    false,
    'whose reports these are is not cut off',
  );
  await page.setViewportSize({ width: 1360, height: 900 });

  await at.settings('integrations');
  await says('#organization-note', NOTE);
  const row = provider => page.locator(`.integration-row[data-integration="${provider}"]`);
  await row('github').getByRole('button', { name: 'Connect GitHub' }).click();
  await says('#management-connection-dialog', 'A token cannot be saved for an organization yet.');
  assert.equal(await page.locator('#management-connection-token').isDisabled(), true);
  await page.locator('#management-connection-name').fill('Our GitHub');
  await page.locator('#management-save-connection').click();
  await page.locator('#management-connection-dialog').waitFor({ state: 'hidden' });
  // The row stays open after saving: who saved it, and when.
  await row('github').getByText('by @octocat on').waitFor();
  assert.equal(await row('github').locator('.integration-status').innerText(), 'No token');
  assert.equal(await row('jira').locator('.integration-status').innerText(), 'Saved');
  await row('jira').getByRole('button', { name: 'Manage Jira' }).click();
  await row('jira').getByText('https://acme-tickets.atlassian.net').waitFor();
  const history = row('jira').getByRole('button', { name: 'History' });
  await history.click();
  await says(
    '#management-history-dialog',
    'https://acme.atlassian.net → https://acme-tickets.atlassian.net',
  );
  await page.setViewportSize({ width: 400, height: 900 });
  const dialog = await page.locator('#management-history-dialog').boundingBox();
  assert.ok(dialog.x >= 0 && dialog.x + dialog.width <= 400, 'a dialog fits a narrow window');
  await page.setViewportSize({ width: 1360, height: 900 });
  await page.keyboard.press('Escape');
  await page.locator('#management-history-dialog').waitFor({ state: 'hidden' });
  await at.focused(history, 'the button that opened the history');
  await page.getByRole('textbox', { name: 'AWS region', exact: true }).fill('eu-central-1');
  await page.getByRole('button', { name: 'Save AWS region' }).click();
  await says('[data-setting="aws_region"]', /Changed by @octocat on/);
  await at.focused(page.getByRole('button', { name: 'Save AWS region' }), 'a saved setting');
  at.clean('before what is refused');
  await page.getByRole('textbox', { name: 'AWS account' }).fill('not an account');
  await page.getByRole('button', { name: 'Save AWS account' }).click();
  await says('[data-setting="aws_account_id"] .form-error', /./);
  await at.focused(page.getByRole('button', { name: 'Save AWS account' }), 'a refused setting');
  await row('gitlab').getByRole('button', { name: 'Connect GitLab' }).click();
  await page.locator('#management-field-baseUrl').fill('http://gitlab.example.test');
  await page.locator('#management-save-connection').click();
  await says('#management-connection-error', /./);
  await at.focused(page.locator('#management-save-connection'), 'a refused connection');
  await page.keyboard.press('Escape');
  at.clean('what is refused', [
    '400 /api/management/connections/connect',
    '400 /api/management/connections/settings',
  ]);
  page.once('dialog', question => question.accept());
  await row('github').getByRole('button', { name: 'Remove' }).click();
  await at.focused(row('github').getByRole('button', { name: 'Connect GitHub' }), 'a removal');
  const width = async name =>
    (await page.locator(`#organization-setting-${name}`).boundingBox()).width;
  assert.equal(await width('allowed_models'), await width('aws_region'));
  assert.ok((await at.space('.integration-group', '#organization-settings-title')) >= 16);
  await says('#aws-company-title', 'On this computer');
  await at.laidOut('Integrations');
  await at.settings('access');
  await says('#settings-access', 'You are an administrator in Acme.');
  await says('#management-members', 'Organization members');
  await page.locator('#management-members').getByRole('button', { name: 'Find' }).waitFor();
  await at.laidOut('Roles & access');

  await at.go('metrics');
  await says('#view-metrics', 'These are the numbers of Acme');
  await says('#view-metrics', 'Not yet available in Acme: findings synced from defect trackers');
  await at.numbers([23, 4, 100, 3]);
  assert.ok((await at.space('#metrics-organization', '.metrics-toolbar')) >= 10);
  await at.laidOut('Metrics');
  const [file] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('link', { name: 'Export CSV' }).click(),
  ]);
  assert.equal(file.suggestedFilename(), 'threatlint-findings-acme.csv');
  const lines = fs
    .readFileSync(await file.path(), 'utf8')
    .trim()
    .split('\n');
  assert.equal(lines.length, 5, 'a heading and the four findings');

  await at.choose('Beta', /^Beta/);
  assert.equal(await notice.isVisible(), false, 'nothing of Acme is told in Beta');
  await at.go('metrics');
  await says('#view-metrics', 'These are the numbers of Beta');
  await at.numbers([1, 1, 100, 1]);
  assert.doesNotMatch(await at.text('#view-metrics'), /Acme|checkout-service/);
  await at.choose('Acme', /^Acme/);
  assert.equal(await notice.isVisible(), false, 'OK is remembered');
  at.clean('as an administrator');
  await at.context.close();
}

async function analyst(browser, { harness, project, acme }) {
  const at = await open(browser, harness.base);
  const { page, says } = at;
  await at.load(/^Acme/);
  assert.equal(await page.locator('#role-line').count(), 0);
  await at.settings('integrations');
  await says('#organization-note', `${NOTE} Only an administrator of Acme can change them.`);
  await page.getByRole('button', { name: 'Show Jira' }).click();
  await says('.integration-row[data-integration="jira"]', /API token\s*Saved by @alice-acme on/);
  for (const name of ['Edit', 'Remove', 'Set default', 'Add connection'])
    assert.equal(
      await page.locator('#management-connections button:visible', { hasText: name }).count(),
      0,
      name,
    );
  assert.equal(await page.locator('#organization-settings button:visible').count(), 0);
  await at.laidOut('Integrations, read only');

  await at.go('workbench');
  await page.locator('#view-workbench [data-go-view="sources"]:visible').last().click();
  await says('#scm-connections', 'No connected accounts yet.');
  await says('#scm-status', NO_SOURCES);
  await at.laidOut('Connect source');
  await at.go('twoshell');
  await says('#twoshell-status', NO_SOURCES);
  await at.go('management');
  await says('#management-pull-sources', NO_TICKETS);
  assert.equal(await page.locator('#management-sync').isDisabled(), true);
  await at.go('fpreview');
  await page.locator('#triage-source').selectOption('jira');
  // Triage reads the tickets of Acme's own Jira.
  await says('#unified-triage form:has(#triage-ticket-refs)', 'Results go to Acme.');
  assert.equal(await page.getByRole('button', { name: 'Triage tickets' }).isDisabled(), false);
  await at.settings('general');
  await page.locator('#shared-library-sign-out').click({ trial: true });
  await at.go('workbench');

  // A review of a folder, started in the page.
  const repo = path.join(harness.root, 'workspaces', 'acme-shop');
  fs.mkdirSync(repo, { recursive: true });
  fs.writeFileSync(path.join(repo, 'app.py'), 'print(1)\n');
  await page.locator('#choose-repo').click();
  await says('#repository-history-note', 'Reports are saved for Acme');
  await page.locator('#repo-path').fill(repo);
  await page.locator('#open-repository').click();
  await page.locator('#repository-dialog').waitFor({ state: 'hidden' });
  await at.settings('general');
  await page.locator('summary', { hasText: 'Enter a model ID manually' }).click();
  await page.locator('#model-id').fill(MODEL.model);
  await page.locator('#settings-form button[type=submit]').click();
  await at.go('workbench');
  await says('.pipeline-panel', 'Results go to Acme. Everyone in Acme sees them.');
  await page.locator('#start-run').click();
  await says('#activity-badge', 'Review complete');
  await says('#activity-log', 'report saved for Acme');
  await says('#stat-reports-note', 'Saved for Acme');
  const arrived = () => [...project.reports.values()].filter(row => row.org_id === acme.id).length;
  await until(() => arrived() === 6, 'the three reports in Acme');
  await at.go('reports');
  await page.locator('#refresh-reports').click();
  await says('#view-reports', '7 findings in 6 reports that everyone in Acme sees');
  await at.go('metrics');
  await says('#view-metrics', 'acme-shop');
  await at.numbers([41, 7, 100, 6]);
  at.clean('as an analyst');
  await at.context.close();
}

async function viewer(browser, { harness, acme }) {
  const at = await open(browser, harness.base);
  const { page, says } = at;
  await at.load(/^Acme/);
  assert.equal(await at.text('#role-line'), VIEWER);
  const nothingToChange = async what =>
    assert.deepEqual(
      await page
        .locator(CHANGES)
        .evaluateAll(items =>
          items.filter(item => item.offsetParent).map(item => item.id || item.textContent.trim()),
        ),
      [],
      what,
    );
  await nothingToChange('Review code');
  // What the viewer sees of a view, without the line at the top.
  const seen = view => page.locator(`#view-${view}`).innerText();
  const show = async view => {
    await page.evaluate(name => {
      document.dispatchEvent(new CustomEvent('threatlint:navigate', { detail: { view: name } }));
    }, view);
    await page.locator(`#view-${view}`).waitFor({ state: 'visible' });
  };
  await at.laidOut('Review code of a viewer');
  await at.go('reports');
  await says('#view-reports', '7 findings in 6 reports that everyone in Acme sees');
  await reportsListed(page, 6);
  await nothingToChange('Findings');
  await page
    .locator('#report-list .report-card button', { hasText: 'Read report' })
    .first()
    .click();
  await says('#report-dialog', 'SQL injection');
  await nothingToChange('The report reader');
  await page.keyboard.press('Escape');
  await at.go('metrics');
  await at.numbers([41, 7, 100, 6]);
  await nothingToChange('Metrics');
  for (const view of ['sources', 'twoshell']) {
    await show(view);
    assert.doesNotMatch(await seen(view), /Loading|Viewer access/, view);
  }
  await show('agents');
  await page.getByRole('button', { name: 'View expertise' }).first().click();
  await says('#detail-dialog', 'Your deliverable');
  await nothingToChange('Agents');
  await page.keyboard.press('Escape');
  await at.go('sidekick');
  assert.deepEqual(await page.locator('#view-sidekick .workflow-card:visible h3').allInnerTexts(), [
    'View vReports',
    'Trends',
    'Loadouts',
    'Actions history',
  ]);
  for (const view of ['sk-vreports', 'sk-loadouts', 'sk-avit', 'sk-triage']) {
    await show(view);
    const body = page.locator(`#${view}-body`);
    await body.locator('.sk-card').first().waitFor({ state: 'attached' });
    assert.equal(
      await body.locator(':is(input, select, textarea, button):visible').count(),
      0,
      view,
    );
  }
  await at.settings('general');
  await says('#shared-library-identity', /^Signed in as @octocat\. Acme is open\.$/);
  await page.locator('#shared-library-sign-out').click({ trial: true });
  await at.settings('integrations');
  await says('#organization-note', 'Only an administrator of Acme can change them.');
  await page.getByRole('button', { name: 'Show Jira' }).click();
  await nothingToChange('Integrations');
  await at.laidOut('Integrations of a viewer');
  await at.settings('access');
  await says('#settings-access', 'You are a viewer in Acme.');
  await says('#management-members', 'Organization members');
  assert.equal(await page.locator('#management-members :is(button, select, input)').count(), 0);
  at.clean('as a viewer');
  const refused = await page.evaluate(async organization => {
    const response = await window.ThreatlintProfile.fetch('/api/sidekick/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'find', names: 'app', organization }),
    });
    return response.status;
  }, acme.id);
  assert.equal(refused, 403, 'the server refuses it too');
  at.clean('the refusal', ['403 /api/sidekick/jobs']);
  await at.context.close();
}

async function withoutProject(browser, { harness, project }) {
  const at = await open(browser, harness.base);
  const { says } = at;
  const { failures } = project.stub;
  const answer = (names, reply) => {
    for (const name of names) failures[callName(`threatlint_${name}`)] = reply;
  };
  const library = ['list_reports', 'list_findings', 'facets', 'metric_reports', 'metric_facts'];
  const configuration = ['integrations', 'organization_settings'];
  const all = [...library, ...configuration, 'organization_state', 'sync_me'];
  answer(all, () => ({ status: 503, body: {} }));
  await at.load(/^Acme/);
  await at.settings('integrations');
  await says(
    '#organization-note',
    'Acme is open, but its connections could not be read. Your own are not shown or used meanwhile.',
  );
  assert.equal(await at.page.locator('.integration-row').count(), 0);
  await at.go('metrics');
  await says(
    '#view-metrics',
    /These numbers of Acme were complete .* the page tries again every minute/,
  );
  await at.numbers([41, 7, 100, 6]);
  // Findings asks once, when it is opened, whether anything was decided since.
  const changes = '/api/organization/changes';
  const asked = at.page.waitForResponse(answered => new URL(answered.url()).pathname === changes);
  await at.go('reports');
  assert.equal((await asked).status(), 503);
  await says('#view-reports', 'Acme cannot be reached.');
  await says('#report-list', 'The reports of Acme are shown when it can be reached again.');
  assert.doesNotMatch(await at.text('#view-reports'), /There are no reports/);
  assert.equal(await at.page.locator('#report-list .report-card').count(), 0);
  await at.laidOut('Findings while Acme cannot be reached');
  at.clean('while Acme cannot be reached', ['503 /api/management/connections', `503 ${changes}`]);
  for (const name of all) delete failures[callName(`threatlint_${name}`)];

  answer(configuration, () => ({
    status: 404,
    body: { code: 'PGRST202', message: 'Could not find the function' },
  }));
  await at.load(/^Acme/, () => at.page.reload());
  await at.settings('integrations');
  await says('#management-connections-error', 'This library cannot keep connections yet.');
  assert.equal(await at.page.locator('.integration-row').count(), 0);
  at.clean('without migration 0005', ['409 /api/management/connections']);
  await at.context.close();
}

(async () => {
  const test = owner();
  let browser = null;
  try {
    const here = await computer(test, {
      integrations: {
        semgrepEngineStatus: async () => ({ available: true, version: '1.0.0' }),
        sidekickCli: async () => ({ code: 0, json: {} }),
      },
    });
    // Before anyone signs in: this computer's own, which no page of an organization may show.
    await here.harness.createWorkspace(OWN);
    await here.signIn(OCTOCAT);
    await fill(here);
    const as = async role => {
      here.project.member(here.acme, OCTOCAT, role);
      await here.open(here.acme); // reads the role again; refresh() does so every 15 seconds at most
    };
    browser = await chromium.launch(browserLaunchOptions());
    await noOrganization(browser, here);
    await as('administrator');
    await administrator(browser, here);
    await as('analyst');
    await analyst(browser, here);
    await as('viewer');
    await viewer(browser, here);
    await withoutProject(browser, here);
  } finally {
    await browser?.close();
    await test.end();
  }
  console.log(
    'PASS: an organization in a real browser: the chooser and this computer’s own work without one; an administrator’s notice, connections, history, settings, Metrics, export and switch to Beta; an analyst’s read-only connections and a review that arrives in Acme; a viewer without a control that changes anything; and a project that cannot be reached or has no migration 0005.',
  );
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
