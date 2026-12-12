'use strict';

// Characterisation pins for the Workbench shell code the app.js split moved into modules
// (workbench-*.js): the integration settings forms (ServiceNow, Semgrep, Azure DevOps, GitHub
// App), the false-positive action dialog, and the report library and reader; plus the two
// neighbours that stayed in app.js beside them (the Finding triage setup check and startRun's
// AVIT-list refusal). Every scenario boots the real app.js with its modules and drives it only
// through the page, so the pins held across the move and still name no module.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { descendants, plain } = require('./helpers/dom.cjs');
const { bootShell, buttonIn, posts, reply } = require('./helpers/shell-fixture.cjs');

const MASK = '•'.repeat(12);
const SESSION = { id: 's1', repoPath: '/repos/payments-api', reportCount: 0 };
const OTHER = { id: 's2', repoPath: '/repos/beta', reportCount: 0 };
const FP = 'appsec-fp-reviewer';

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

/** Answers GET/other requests from a table keyed by "METHOD url" or by url. */
const routeFrom = answers => request => {
  const key = `${request.method} ${request.url}`;
  if (Object.hasOwn(answers, key)) return answers[key];
  if (Object.hasOwn(answers, request.url)) return reply(answers[request.url]);
  return undefined;
};
const json = body => reply(body);
const texts = node => node.children.map(child => child.textContent);
const buttonsIn = (container, text) =>
  descendants(container, item => item.localName === 'button' && item.textContent === text);

async function openSettings(options = {}) {
  const f = await bootShell(options);
  f.emit('threatlint:navigate', { view: 'settings' });
  await f.flush();
  return f;
}

describe('Feature: the Azure DevOps form sends the mode the user chose and nothing else', () => {
  it(
    'Scenario: Given the auth-mode select, when it toggles, then the fields, the save label ' +
      'and the note follow, and the service-account mode clears a typed PAT',
    async () => {
      const f = await openSettings();
      f.node('ado-auth-mode').value = 'personal';
      f.node('ado-auth-mode').dispatchEvent(new Event('change'));
      assert.equal(f.node('ado-service-account-fields').hidden, true);
      assert.equal(f.node('ado-personal-fields').hidden, false);
      assert.equal(f.node('ado-save').textContent, 'Save Azure DevOps PAT');
      assert.equal(
        f.node('ado-save-note').textContent,
        'The PAT is checked against Azure DevOps before it is saved.',
      );
      f.node('ado-pat').value = 'typed-pat';
      f.node('ado-auth-mode').value = 'service-account';
      f.node('ado-auth-mode').dispatchEvent(new Event('change'));
      assert.equal(f.node('ado-service-account-fields').hidden, false);
      assert.equal(f.node('ado-personal-fields').hidden, true);
      assert.equal(f.node('ado-save').textContent, 'Save service-account settings');
      assert.equal(f.node('ado-pat').value, '');
    },
  );

  it(
    'Scenario: Given the service-account mode, when it is saved without and then with its ' +
      'fields, then only the complete form is posted, with the organizations split',
    async () => {
      const f = await openSettings();
      f.node('ado-auth-mode').value = 'service-account';
      f.submit('ado-form');
      await f.flush();
      assert.equal(
        f.node('ado-error').textContent,
        'Enter the service-account parameter and its allowed Azure DevOps organizations.',
      );
      assert.deepEqual(posts(f, '/api/ado/service-account'), []);
      f.node('ado-pat-parameter').value = ' /threatlint/ado-pat ';
      f.node('ado-service-organizations').value = 'contoso, fabrikam;  adventure';
      f.node('ado-aws-profile').value = ' sso ';
      f.node('ado-aws-region').value = 'us-west-2';
      const since = f.requests.length;
      f.submit('ado-form');
      await f.flush();
      assert.deepEqual(
        f.after(since).map(item => [item.method, item.url, item.body]),
        [
          [
            'POST',
            '/api/ado/service-account',
            {
              parameter: '/threatlint/ado-pat',
              organizations: ['contoso', 'fabrikam', 'adventure'],
              profile: 'sso',
              region: 'us-west-2',
            },
          ],
          ['GET', '/api/ado/settings', undefined],
        ],
      );
      assert.equal(
        f.toast(),
        'Service account validated. Threatlint will read its PAT from AWS Parameter Store.',
      );
    },
  );

  it(
    'Scenario: Given saved legacy PATs, when a PAT is saved without an organization, without ' +
      'a PAT and then with both, then only the last is posted and the organization field clears',
    async () => {
      const route = routeFrom({
        'GET /api/ado/settings': json({
          organizations: [{ name: 'con toso', source: 'config' }],
          hasPat: true,
        }),
      });
      const f = await openSettings({ route, confirm: true });
      assert.equal(f.node('ado-auth-mode').value, 'personal');
      assert.deepEqual(texts(f.node('ado-organizations')), [
        'con toso · config · PAT ••••••••Remove',
      ]);
      assert.equal(
        f.node('ado-status').textContent,
        '1 organization configured with legacy PATs. Select AWS Parameter Store to use the service account.',
      );
      f.submit('ado-form');
      await f.flush();
      assert.equal(f.node('ado-error').textContent, 'Enter the organization this PAT is for.');
      f.node('ado-organization').value = ' fabrikam ';
      f.submit('ado-form');
      await f.flush();
      assert.equal(f.node('ado-error').textContent, 'Enter the PAT for this organization.');
      f.node('ado-pat').value = 'pat-value';
      f.submit('ado-form');
      await f.flush();
      assert.deepEqual(plain(posts(f, '/api/ado/settings').map(item => item.body)), [
        { organization: 'fabrikam', pat: 'pat-value' },
      ]);
      assert.equal(f.node('ado-organization').value, '');
      assert.equal(f.toast(), 'PAT for fabrikam validated and saved. It is never shown again.');
      buttonIn(f.node('ado-organizations'), 'Remove').click();
      await f.flush();
      assert.equal(f.confirmations.at(-1), 'Remove the saved PAT for con toso?');
      assert.deepEqual(
        f.requests.filter(item => item.method === 'DELETE').map(item => item.url),
        ['/api/ado/settings/con%20toso'],
      );
    },
  );

  it(
    'Scenario: Given a saved service account, when Settings opens, then no organization row ' +
      'offers removal, personal mode is unavailable and the status names the parameter',
    async () => {
      const route = routeFrom({
        'GET /api/ado/settings': json({
          organizations: [{ name: 'contoso', source: 'service-account' }],
          serviceAccount: { parameter: '/tl/ado', organizations: ['contoso'], profile: 'sso' },
        }),
      });
      const f = await openSettings({ route });
      assert.equal(f.node('ado-auth-mode').value, 'service-account');
      assert.equal(f.node('ado-auth-mode').querySelector('option[value=personal]').disabled, true);
      assert.equal(f.node('ado-pat-parameter').value, '/tl/ado');
      assert.equal(f.node('ado-service-organizations').value, 'contoso');
      assert.equal(f.node('ado-aws-profile').value, 'sso');
      assert.deepEqual(buttonsIn(f.node('ado-organizations'), 'Remove'), []);
      assert.match(
        f.node('ado-status').textContent,
        /^AWS Parameter Store service account: \/tl\/ado\./,
      );
    },
  );
});

describe('Feature: the GitHub App form posts only when the app is enabled', () => {
  it(
    'Scenario: Given saved GitHub App settings, when Settings opens, then the fields are ' +
      'blank with keep placeholders, the form shows and the status names the file',
    async () => {
      const route = routeFrom({
        'GET /api/github/settings': json({
          configured: true,
          appIdSet: true,
          installationIdSet: true,
          privateKeyFileSet: true,
          apiUrl: 'https://ghe.example.test/api/v3',
          path: '/home/u/.threatlint/github-app.json',
        }),
      });
      const f = await openSettings({ route });
      for (const id of ['github-app-id', 'github-installation-id', 'github-private-key-file']) {
        assert.equal(f.node(id).value, '');
        assert.equal(f.node(id).placeholder, 'Set (leave blank to keep)');
      }
      assert.equal(f.node('github-api-url').value, 'https://ghe.example.test/api/v3');
      assert.equal(f.node('github-use-app').checked, true);
      assert.equal(f.node('github-app-fields').hidden, false);
      assert.equal(f.node('github-remove').hidden, false);
      assert.match(
        f.node('github-status').textContent,
        /set in \/home\/u\/\.threatlint\/github-app\.json\./,
      );
      f.node('github-use-app').checked = false;
      f.node('github-use-app').dispatchEvent(new Event('change'));
      assert.equal(f.node('github-app-fields').hidden, true);
    },
  );

  it(
    'Scenario: Given the GitHub App form, when it is saved disabled and then enabled, then only ' +
      'the enabled save posts the four trimmed fields and the toast counts the repositories',
    async () => {
      const route = routeFrom({ 'POST /api/github/settings': json({ repositories: 1 }) });
      const f = await openSettings({ route });
      f.submit('github-form');
      await f.flush();
      assert.equal(f.toast(), 'GitHub App is not enabled.');
      assert.deepEqual(posts(f, '/api/github/settings'), []);
      f.node('github-use-app').checked = true;
      f.node('github-app-id').value = ' 123 ';
      f.node('github-installation-id').value = '456';
      f.node('github-private-key-file').value = '/keys/app.pem';
      f.node('github-api-url').value = '';
      f.submit('github-form');
      await f.flush();
      assert.deepEqual(plain(posts(f, '/api/github/settings').map(item => item.body)), [
        { appId: '123', installationId: '456', privateKeyFile: '/keys/app.pem', apiUrl: '' },
      ]);
      assert.equal(
        f.toast(),
        'GitHub App validated: 1 repository visible. Saved; the key is never copied.',
      );
    },
  );
});

describe('Feature: Settings fills the ServiceNow and Semgrep forms from what is saved', () => {
  it(
    'Scenario: Given saved ServiceNow and Semgrep settings, when Settings opens, then the forms ' +
      'show the instance, the client id and masks, the statuses name the files, and the ' +
      'integration settings are read in order',
    async () => {
      const route = routeFrom({
        'GET /api/semgrep/settings': json({
          hasToken: true,
          path: '/home/u/.threatlint/semgrep.json',
          deployment: 'acme',
        }),
      });
      const snowSaved = {
        instance: 'https://acme.service-now.com',
        clientId: 'client-1',
        hasSecret: true,
        path: '/home/u/.threatlint/config.json',
      };
      const f = await bootShell({ route, snowSaved });
      const since = f.requests.length;
      f.emit('threatlint:navigate', { view: 'settings' });
      await f.flush();
      assert.deepEqual(
        f.after(since).map(item => item.url),
        ['/api/semgrep/settings', '/api/ado/settings', '/api/github/settings'],
      );
      assert.equal(f.node('snow-instance').value, 'https://acme.service-now.com');
      assert.equal(f.node('snow-client-id').value, 'client-1');
      assert.equal(f.node('snow-client-secret').value, MASK);
      assert.equal(
        f.node('snow-status').textContent,
        'Saved in /home/u/.threatlint/config.json. The secret is never shown and is sent only to your ServiceNow instance.',
      );
      assert.equal(f.node('semgrep-token').value, MASK);
      assert.equal(
        f.node('semgrep-status').textContent,
        'Saved in /home/u/.threatlint/semgrep.json · deployment acme. The token is never shown.',
      );
    },
  );

  it(
    'Scenario: Given a typed Semgrep token, when it is saved and then refused, then the token ' +
      'is posted, the settings reload and the refusal shows under the form',
    async () => {
      let refuse = false;
      const route = request =>
        request.url === '/api/semgrep/settings' && request.method === 'POST'
          ? refuse
            ? reply({ error: 'Token rejected' }, { status: 400 })
            : reply({ hasToken: true, path: '/p' })
          : undefined;
      const f = await openSettings({ route });
      f.node('semgrep-token').value = ' sg-token ';
      const since = f.requests.length;
      f.submit('semgrep-form');
      await f.flush();
      assert.deepEqual(
        f.after(since).map(item => [item.method, item.url, item.body]),
        [
          ['POST', '/api/semgrep/settings', { token: 'sg-token' }],
          ['GET', '/api/semgrep/settings', undefined],
        ],
      );
      assert.equal(f.toast(), 'Semgrep token validated and saved. It is never shown again.');
      refuse = true;
      f.node('semgrep-token').value = 'bad';
      f.submit('semgrep-form');
      await f.flush();
      assert.equal(f.node('semgrep-error').textContent, 'Token rejected');
    },
  );

  it(
    'Scenario: Given Parameter Store names in the config, when the ServiceNow values are read, ' +
      'then the button locks while the profile is posted, the fields fill and the status says ' +
      'so; a failure shows its message and unlocks the button',
    async () => {
      const pending = deferred();
      let fail = false;
      const route = request =>
        request.url === '/api/servicenow/parameter-store'
          ? fail
            ? reply({ error: 'AWS session expired' }, { status: 403 })
            : pending.promise
          : undefined;
      const config = {
        servicenow: { clientIdParameter: '/tl/id', clientSecretParameter: '/tl/secret' },
      };
      const f = await openSettings({ route, config });
      assert.equal(f.node('snow-read-parameters').disabled, false);
      f.node('snow-aws-profile').value = ' sso ';
      f.node('snow-read-parameters').click();
      await f.flush();
      assert.equal(f.node('snow-read-parameters').disabled, true);
      assert.equal(
        f.node('snow-status').textContent,
        'Reading Parameter Store with your AWS CLI session…',
      );
      assert.deepEqual(plain(posts(f, '/api/servicenow/parameter-store').map(item => item.body)), [
        { profile: 'sso' },
      ]);
      pending.resolve(reply({ clientId: 'id-from-store', clientSecret: 'secret-from-store' }));
      await f.flush();
      assert.equal(f.node('snow-client-id').value, 'id-from-store');
      assert.equal(f.node('snow-client-secret').value, 'secret-from-store');
      assert.equal(
        f.node('snow-status').textContent,
        'Loaded from Parameter Store. Click Save ServiceNow settings to keep them.',
      );
      assert.equal(f.node('snow-read-parameters').disabled, false);
      fail = true;
      f.node('snow-read-parameters').click();
      await f.flush();
      assert.equal(f.node('snow-status').textContent, 'AWS session expired');
      assert.equal(f.node('snow-read-parameters').disabled, false);
    },
  );
});

/** An fp-reviewer report whose findings each carry the given body. */
function fpReport(findings) {
  return {
    id: 'r2',
    sessionId: 's1',
    agentId: FP,
    label: 'FP review',
    markdown: '# FP',
    findings: findings.map(([id, body, extra = {}]) => ({
      id,
      title: `${id} noise`,
      severity: 'LOW',
      disposition: 'FALSE POSITIVE',
      confidence: 'HIGH',
      body,
      ...extra,
    })),
  };
}

async function openFpReport(report, options = {}) {
  const answers = { '/api/report/r2/json': report, ...options.answers };
  const route = routeFrom(answers);
  const f = await bootShell({ sessions: [SESSION], lastSession: 's1', route, ...options });
  f.emit('threatlint:open-report', { previewUrl: '/api/report/r2/json' });
  await f.flush();
  return f;
}

const SEMGREP_BODY =
  '**Scanner origin**: semgrep\nOriginal finding: AVIT0000001; js.lang.rule-id; src/app.js:12';
const SNOW = { instance: 'https://acme.service-now.com', clientId: 'client-1', hasSecret: true };

describe('Feature: the false-positive dialog pre-fills, searches and reports in its own tones', () => {
  it(
    'Scenario: Given a Semgrep false positive naming one AVIT, when its dialog opens without ' +
      'ServiceNow, then the target is pre-filled, the AVIT section shows and the status warns',
    async () => {
      const report = fpReport([['FP-2', SEMGREP_BODY, { evidence: ['src/app.js:12'] }]]);
      const f = await openFpReport(report);
      buttonIn(f.node('report-findings'), 'Close FP & tune Semgrep…').click();
      assert.equal(f.node('fp-action-dialog').open, true);
      assert.equal(f.node('fp-action-title').textContent, 'FP-2 · FP-2 noise');
      assert.equal(
        f.node('fp-action-summary').textContent,
        'ServiceNow AVIT0000001 · FALSE POSITIVE · confidence HIGH',
      );
      assert.equal(f.node('fp-semgrep-rule').value, 'js.lang.rule-id');
      assert.equal(f.node('fp-semgrep-path').value, 'src/app.js');
      assert.equal(f.node('fp-semgrep-line').value, '12');
      assert.equal(f.node('fp-semgrep-repo').value, 'payments-api');
      assert.equal(f.node('fp-attachment-name').textContent, 'AVIT0000001-threatlint-fp-review.md');
      assert.equal(f.node('fp-snow-section').hidden, false);
      assert.equal(f.node('fp-close-avit').hidden, false);
      assert.equal(f.node('fp-ignore-semgrep').disabled, true);
      assert.equal(
        f.node('fp-snow-status').textContent,
        'ServiceNow is not configured. Add the instance, client ID, and secret in Settings first.',
      );
      assert.equal(f.node('fp-snow-status').className, 'field-note small fp-status-warn');
    },
  );

  it(
    'Scenario: Given a false positive naming two AVITs and a configured ServiceNow, when its ' +
      'dialog opens, then no AVIT is chosen, the AVIT section hides and the status is plain',
    async () => {
      const body = '**Scanner origin**: semgrep\nOriginal finding: AVIT0000001 AVIT0000002; a.b.c';
      const f = await openFpReport(fpReport([['FP-3', body]]), { snowSaved: SNOW });
      buttonIn(f.node('report-findings'), 'Close FP & tune Semgrep…').click();
      assert.equal(
        f.node('fp-action-summary').textContent,
        'FALSE POSITIVE · confidence HIGH · no AVIT number found in this finding',
      );
      assert.equal(f.node('fp-snow-section').hidden, true);
      assert.equal(f.node('fp-close-avit').hidden, true);
      assert.equal(f.node('fp-semgrep-rule').value, 'a.b.c');
      assert.equal(f.node('fp-snow-status').textContent, '');
      assert.equal(f.node('fp-snow-status').className, 'field-note small ');
    },
  );

  it(
    'Scenario: Given the dialog, when matches are searched and found and then the target is ' +
      'edited, then the target is posted, the matches listed, and an edit locks ignoring again',
    async () => {
      const match = { id: 7, rule: 'js.lang.rule-id', path: 'src/app.js', line: 12 };
      const answers = {
        '/api/semgrep/false-positive/matches': {
          matches: [match],
          deployment: { slug: 'acme', name: 'Acme' },
        },
      };
      const report = fpReport([['FP-2', SEMGREP_BODY, { evidence: ['src/app.js:12'] }]]);
      const f = await openFpReport(report, { answers });
      buttonIn(f.node('report-findings'), 'Close FP & tune Semgrep…').click();
      f.node('fp-semgrep-deployment').value = ' acme-dep ';
      f.node('snow-aws-profile').value = 'sso';
      f.node('fp-semgrep-find').click();
      await f.flush();
      assert.deepEqual(plain(posts(f, '/api/semgrep/false-positive/matches').map(i => i.body)), [
        {
          reportId: 'r2',
          findingId: 'FP-2',
          target: {
            rule: 'js.lang.rule-id',
            repo: 'payments-api',
            path: 'src/app.js',
            line: '12',
            deployment: 'acme-dep',
          },
          profile: 'sso',
        },
      ]);
      assert.deepEqual(texts(f.node('fp-semgrep-matches')), [
        '#7 · js.lang.rule-id · src/app.js:12',
      ]);
      assert.equal(
        f.node('fp-semgrep-status').textContent,
        '1 open finding in Acme match this rule and file.',
      );
      assert.equal(f.node('fp-semgrep-status').className, 'field-note small ');
      assert.equal(f.node('fp-ignore-semgrep').disabled, false);
      f.node('fp-semgrep-rule').dispatchEvent(new Event('input'));
      assert.equal(f.node('fp-ignore-semgrep').disabled, true);
    },
  );

  it(
    'Scenario: Given matches found, when ignoring is confirmed, then the checked ids and the ' +
      'deployment slug are posted and the status reports the triage in the ok tone',
    async () => {
      const match = { id: 7, rule: 'js.lang.rule-id', path: 'src/app.js', line: 12 };
      const answers = {
        '/api/semgrep/false-positive/matches': {
          matches: [match],
          deployment: { slug: 'acme', name: 'Acme' },
        },
        '/api/semgrep/false-positive/ignore': { triaged: 1 },
      };
      const report = fpReport([['FP-2', SEMGREP_BODY, { evidence: ['src/app.js:12'] }]]);
      const f = await openFpReport(report, { answers, confirm: true });
      buttonIn(f.node('report-findings'), 'Close FP & tune Semgrep…').click();
      f.node('fp-semgrep-find').click();
      await f.flush();
      f.node('fp-ignore-semgrep').click();
      await f.flush();
      assert.equal(f.confirmations.at(-1), 'Ignore 1 Semgrep finding as false positive?');
      const [ignored] = plain(posts(f, '/api/semgrep/false-positive/ignore').map(i => i.body));
      assert.deepEqual(ignored.issueIds, [7]);
      assert.equal(ignored.target.deployment, 'acme');
      assert.equal(
        f.node('fp-semgrep-status').textContent,
        'Semgrep ignored 1 finding as false positive (including the same fingerprint on other branches).',
      );
      assert.equal(f.node('fp-semgrep-status').className, 'field-note small fp-status-ok');
    },
  );

  it(
    'Scenario: Given a configured ServiceNow, when closing the AVIT is confirmed and ServiceNow ' +
      'keeps it open, then the saved-session credentials are posted, the status warns and the ' +
      'button unlocks',
    async () => {
      const answers = {
        '/api/servicenow/close-false-positive': {
          avit: 'AVIT0000001',
          attachments: [{ name: 'a.md' }],
          closed: false,
          state: 'Open',
          substate: 'Pending',
        },
      };
      const report = fpReport([['FP-2', SEMGREP_BODY]]);
      const f = await openFpReport(report, { answers, confirm: true, snowSaved: SNOW });
      buttonIn(f.node('report-findings'), 'Close FP & tune Semgrep…').click();
      f.node('fp-close-avit').click();
      await f.flush();
      assert.equal(
        f.confirmations.at(-1),
        'Close AVIT0000001 in ServiceNow as Closed / False Positive and attach this report?',
      );
      assert.deepEqual(plain(posts(f, '/api/servicenow/close-false-positive').map(i => i.body)), [
        {
          reportId: 'r2',
          findingId: 'FP-2',
          servicenow: { instance: 'https://acme.service-now.com', clientId: '', clientSecret: '' },
        },
      ]);
      assert.equal(
        f.node('fp-snow-status').textContent,
        'AVIT0000001: report attached (a.md) and work note added, but ServiceNow kept state Open / Pending (likely pending approval).',
      );
      assert.equal(f.node('fp-snow-status').className, 'field-note small fp-status-warn');
      assert.equal(f.node('fp-close-avit').disabled, false);
    },
  );

  it(
    'Scenario: Given source-scanner false positives, when tuning is declined, then each origin ' +
      'asks its own question and nothing is posted',
    async () => {
      const target = '**Scanner target**: {"rule":"R-1","path":"src/a.js"}';
      const report = fpReport([
        ['FP-S', '**Scanner origin**: SonarQube'],
        ['FP-C', `**Scanner origin**: codesonar\n${target}`],
        ['FP-M', `**Scanner origin**: mobsf\n${target}`],
      ]);
      const f = await openFpReport(report);
      for (const button of buttonsIn(f.node('report-findings'), 'Tune source scanner…')) {
        button.click();
        await f.flush();
      }
      assert.deepEqual(f.confirmations, [
        'Mark the exact SonarQube issue referenced by FP-S as a false positive?',
        'Prepare a 90-day CodeSonar false-positive exception for R-1 in src/a.js? Nothing changes in CodeSonar until you apply it there.',
        'Save a 90-day MobSF exception for R-1 in src/a.js? Future Workbench scans skip it while that file stays exactly as reviewed.',
      ]);
      assert.deepEqual(posts(f, '/api/triage/scanner-tuning'), []);
    },
  );

  it(
    'Scenario: Given a Trivy false positive, when tuning is confirmed and the server returns ' +
      'a file, then the ids are posted, the file downloads under its name and its URL is ' +
      'revoked a second later',
    async () => {
      const body =
        '**Scanner origin**: trivy\n**Scanner target**: {"rule":"CVE-1","path":"package-lock.json"}';
      const answers = {
        '/api/triage/scanner-tuning': {
          content: 'ignore: []\n',
          filename: 'trivy-exception.yaml',
          type: 'application/yaml',
          detail: 'Trivy exception prepared.',
        },
      };
      const f = await openFpReport(fpReport([['FP-T', body]]), { answers, confirm: true });
      const anchors = [];
      const make = f.document.createElement.bind(f.document);
      f.document.createElement = tag => {
        const element = make(tag);
        if (tag === 'a') anchors.push(element);
        return element;
      };
      buttonIn(f.node('report-findings'), 'Tune source scanner…').click();
      await f.flush();
      assert.deepEqual(plain(posts(f, '/api/triage/scanner-tuning').map(i => i.body)), [
        { reportId: 'r2', findingId: 'FP-T', confirm: true },
      ]);
      assert.equal(anchors.length, 1);
      assert.equal(anchors[0].download, 'trivy-exception.yaml');
      assert.match(anchors[0].href, /^blob:/);
      assert.deepEqual(f.timers.filter(timer => timer.delay === 1000).length, 1);
      assert.equal(f.toast(), 'Trivy exception prepared.');
    },
  );
});

const REPORT = {
  id: 'r1',
  sessionId: 's1',
  agentId: 'appsec-code-reviewer',
  label: 'Code review',
  title: 'Code review',
  timestamp: '2026-01-01T00:00:00.000Z',
  markdown: '# CR',
  previewUrl: '/api/report/r1/json',
  mdUrl: '/api/report/r1/md',
  pdfUrl: '/api/report/r1/pdf',
};

async function openReader(report, options = {}) {
  const route = routeFrom({ [report.previewUrl]: report, ...options.answers });
  const f = await bootShell({ sessions: [SESSION, OTHER], lastSession: 's1', route, ...options });
  f.emit('threatlint:open-report', { previewUrl: report.previewUrl });
  await f.flush();
  return f;
}

/** A report of the library (GET /api/library/reports) as the desktop lists it: the viewer's own. */
const LIBRARY_REPORT = {
  id: 'r1',
  title: 'Code review',
  label: 'Code review',
  agentId: 'appsec-code-reviewer',
  sourceKind: 'agent-review',
  sourceLabel: 'Code review',
  workspace: 'payments-api',
  createdAt: Date.parse('2026-01-01T00:00:00.000Z'),
  findingCount: 2,
  owner: null,
  mine: true,
  formats: { md: true, pdf: true, docx: false },
  mdUrl: '/api/library/reports/r1/md',
  pdfUrl: '/api/library/reports/r1/pdf',
  docxUrl: null,
  previewUrl: '/api/report/r1/json',
  sessionId: 's1',
  upload: null,
  quality: { status: 'needs-review', issueCount: 2 },
};

describe('Feature: the report library lists saved reports or offers the example', () => {
  it(
    'Scenario: Given an empty library, when the Findings page opens, then both the findings ' +
      'table and the Report library explain what to do and offer the sample report',
    async () => {
      const empty = await bootShell({ sessions: [SESSION], lastSession: 's1', hash: '#reports' });
      assert.match(empty.node('report-list').textContent, /Run a specialist from Review code/);
      assert.match(empty.node('report-list').textContent, /saved on this computer/);
      assert.equal(
        buttonsIn(empty.node('report-list'), 'See a sample findings report ↗').length,
        1,
      );
      assert.equal(empty.node('findings-empty').hidden, false);
      assert.match(empty.node('findings-empty').textContent, /No findings yet\./);
      assert.equal(empty.node('findings-table').hidden, true);
      assert.equal(empty.node('report-nav-count').textContent, '0');
      assert.equal(empty.node('stat-reports-note').textContent, 'Ready when you are');
    },
  );

  it(
    'Scenario: Given saved reports, when the library renders, then each card shows its ' +
      'source, workspace, finding count and warnings and links its downloads, the nav counts ' +
      'every finding of the library and the Review code stats count the open workspace',
    async () => {
      const reports = [
        LIBRARY_REPORT,
        {
          ...LIBRARY_REPORT,
          id: 'r9',
          title: 'Docx',
          sourceKind: 'scan-import',
          sourceLabel: '',
          findingCount: 0,
          formats: { md: true, pdf: false, docx: true },
          mdUrl: '/api/library/reports/r9/md',
          pdfUrl: null,
          docxUrl: '/api/library/reports/r9/docx',
          quality: { status: 'pass', issueCount: 0 },
        },
      ];
      const facets = { reports: 2, findings: 7, mine: { reports: 2, findings: 7 } };
      const f = await bootShell({
        sessions: [SESSION],
        lastSession: 's1',
        reports: [{ ...REPORT, findings: [{}] }],
        library: { reports, facets },
        hash: '#reports',
      });
      const cards = f.node('report-list').children;
      assert.equal(cards.length, 2);
      assert.match(
        cards[0].textContent,
        /^TLCode reviewCode review · payments-api · .+ · 2 findings/,
      );
      assert.match(cards[0].textContent, /2 format items need review/);
      assert.match(cards[1].textContent, /Scan report upload · payments-api · .+ · 0 findings/);
      const links = card => descendants(card, item => item.localName === 'a');
      assert.deepEqual(
        links(cards[0]).map(link => [link.textContent, link.href, link.getAttribute('aria-label')]),
        [
          ['↓ Markdown', '/api/library/reports/r1/md', 'Download Code review as Markdown'],
          ['↓ PDF', '/api/library/reports/r1/pdf', 'Download Code review as PDF'],
        ],
      );
      assert.deepEqual(
        links(cards[1]).map(link => [link.textContent, link.href]),
        [
          ['↓ Markdown', '/api/library/reports/r9/md'],
          ['↓ Word', '/api/library/reports/r9/docx'],
        ],
      );
      // A report without findings offers no View findings; neither shows an owner on the desktop.
      assert.equal(buttonsIn(cards[0], 'View findings').length, 1);
      assert.equal(buttonsIn(cards[1], 'View findings').length, 0);
      assert.doesNotMatch(f.node('report-list').textContent, /Yours|Unknown owner/);
      assert.equal(f.node('report-nav-count').textContent, '7');
      assert.equal(
        f.node('reports-workspace').textContent,
        '7 findings in 2 reports saved on this computer, from every workspace.',
      );
      assert.equal(f.node('library-status').textContent, 'Showing 2 of 2 reports.');
      assert.equal(f.node('stat-reports').textContent, '1');
      assert.equal(f.node('stat-reports-note').textContent, 'Saved locally · ready for handoff');
    },
  );

  it(
    'Scenario: Given the sample offer, when it is opened, then the reader shows the labelled ' +
      'example with no download link and no ask or attach action',
    async () => {
      const example = { example: true, label: 'Example', markdown: '# Example', findings: [] };
      const route = routeFrom({ '/api/examples/fp-review': example });
      const f = await bootShell({ route, hash: '#reports' });
      buttonIn(f.node('report-list'), 'See a sample findings report ↗').click();
      await f.flush();
      assert.equal(f.node('report-dialog').open, true);
      assert.equal(f.node('report-reader-title').textContent, 'Findings & remediation · Example');
      assert.equal(f.node('report-reader-eyebrow').textContent, 'SYNTHETIC EXAMPLE · NOT A SCAN');
      for (const id of ['download-md', 'download-pdf', 'download-onepager']) {
        assert.equal(f.node(id).classList.contains('hidden'), true, id);
      }
      assert.equal(f.node('download-md').getAttribute('href'), null);
      assert.equal(f.node('report-ask').hidden, true);
      assert.equal(f.node('report-attach-review').hidden, true);
    },
  );

  it(
    'Scenario: Given a report on view, when it is deleted after confirming, then the encoded ' +
      'library DELETE is sent, the reader closes, report-deleted fires and the library, the ' +
      'workspace stats and the workspaces refresh',
    async () => {
      const listed = { ...LIBRARY_REPORT, id: 'r/1' };
      const saved = { ...listed, markdown: '# CR', findings: [] };
      const route = routeFrom({ '/api/report/r1/json': saved });
      const f = await bootShell({
        sessions: [SESSION],
        lastSession: 's1',
        library: { reports: [listed] },
        route,
        confirm: true,
        hash: '#reports',
      });
      buttonIn(f.node('report-list'), 'Read report ↗').click();
      await f.flush();
      assert.equal(f.node('report-dialog').open, true);
      const deleted = f.events('threatlint:report-deleted');
      const since = f.requests.length;
      buttonIn(f.node('report-list'), 'Delete…').click();
      await f.flush();
      assert.equal(
        f.confirmations.at(-1),
        'Delete "Code review" from the report library? Downloaded copies and tracker attachments will remain.',
      );
      assert.deepEqual(
        f.after(since).map(item => `${item.method} ${item.url}`),
        [
          'DELETE /api/library/reports/r%2F1',
          'GET /api/library/facets',
          'GET /api/library/findings?offset=0&limit=50',
          'GET /api/library/reports?offset=0&limit=50',
          'GET /api/session/s1/reports',
          'GET /api/sessions',
        ],
      );
      assert.equal(f.node('report-dialog').open, false);
      assert.deepEqual(plain(deleted), [{ reportId: 'r/1' }]);
      assert.equal(f.toast(), 'Report deleted from the library.');
    },
  );
});

describe('Feature: the report reader links, filters and hands off findings', () => {
  it(
    'Scenario: Given a saved report with findings, when it opens, then the Markdown, PDF and ' +
      'one-pager links point at its files and each finding links its own encoded one pager',
    async () => {
      const finding = { id: 'F 1', title: 'T', severity: 'HIGH', body: 'b' };
      const f = await openReader({ ...REPORT, findings: [finding] });
      assert.equal(f.node('download-md').href, '/api/report/r1/md');
      assert.equal(f.node('download-pdf').href, '/api/report/r1/pdf');
      assert.equal(f.node('download-pdf').textContent, '↓ PDF');
      assert.equal(f.node('download-onepager').href, '/api/report/r1/onepager');
      const pager = descendants(f.node('report-findings'), item => item.localName === 'a');
      assert.deepEqual(
        pager.map(link => [link.textContent, link.href]),
        [['↓ One pager (PDF)', '/api/report/r1/onepager?finding=F%201']],
      );
    },
  );

  // Whether the reader's download links are hidden after each of three openings of the same saved
  // report: never, since openReport passes a boolean as the toggle's force. Before, it passed
  // `!url || report.example`, undefined for a saved report, so each opening flipped them
  // ([true, false, true] here, where the shell fixture builds the links without index.html's
  // hidden class; shown, hidden, shown in the page).
  const DOWNLOADS_HIDDEN = [false, false, false];

  it(
    'Scenario: Given a saved report with findings, when it is opened three times, then after ' +
      'each opening its download links are hidden exactly as DOWNLOADS_HIDDEN says',
    async () => {
      const finding = { id: 'F 1', title: 'T', severity: 'HIGH', body: 'b' };
      const f = await openReader({ ...REPORT, findings: [finding] });
      const hidden = [];
      for (let opening = 0; opening < 3; opening++) {
        if (opening) {
          f.emit('threatlint:open-report', { previewUrl: REPORT.previewUrl });
          await f.flush();
        }
        const links = ['download-md', 'download-pdf', 'download-onepager'].map(id =>
          f.node(id).classList.contains('hidden'),
        );
        assert.equal(new Set(links).size, 1, `the three links agree after opening ${opening + 1}`);
        hidden.push(links[0]);
      }
      assert.deepEqual(hidden, DOWNLOADS_HIDDEN);
    },
  );

  it(
    'Scenario: Given findings of two severities and dispositions, when the filters change, ' +
      'then only matching findings show, and an empty match says how to widen it',
    async () => {
      const findings = [
        { id: 'F-1', title: 'High open', severity: 'HIGH', disposition: 'OPEN', body: 'b' },
        { id: 'F-2', title: 'Low fp', severity: 'LOW', disposition: 'FALSE POSITIVE', body: 'b' },
      ];
      const f = await openReader({ ...REPORT, findings });
      const titles = () =>
        descendants(f.node('report-findings'), item => item.localName === 'h3').map(
          item => item.textContent,
        );
      assert.deepEqual(titles(), ['High open', 'Low fp']);
      f.node('severity-filter').value = 'HIGH';
      f.node('severity-filter').dispatchEvent(new Event('change'));
      assert.deepEqual(titles(), ['High open']);
      f.node('disposition-filter').value = 'FALSE POSITIVE';
      f.node('disposition-filter').dispatchEvent(new Event('change'));
      assert.deepEqual(titles(), ['No findings match this view.']);
      assert.match(
        f.node('report-findings').textContent,
        /Adjust the severity or disposition filter\./,
      );
    },
  );

  it(
    'Scenario: Given fp-reviewer false positives from many scanners, when the findings render, ' +
      'then each origin gets its tuning action and an unknown scanner gets advice instead',
    async () => {
      const report = fpReport([
        ['FP-1', '**Scanner origin**: SonarQube'],
        ['FP-2', '**Scanner origin**: trivy'],
        ['FP-3', '**Scanner origin**: codesonar'],
        ['FP-4', '**Scanner origin**: datadog-saist'],
        ['FP-5', '**Scanner origin**: owasp-abap'],
        ['FP-6', '**Scanner origin**: mobsfscan'],
        ['FP-7', '**Scanner origin**: Semgrep Pro'],
        ['FP-8', 'No origin line.'],
        ['FP-9', '**Scanner origin**: checkmarx'],
        ['FP-10', '**Scanner origin**: trivy', { disposition: 'TRUE POSITIVE' }],
      ]);
      const f = await openFpReport(report);
      const action = card => {
        const labels = descendants(card, item => item.localName === 'button')
          .map(item => item.textContent)
          .filter(text => /tune|Tune/.test(text));
        const advice = descendants(card, item => item.className === 'small subtle').map(
          item => item.textContent,
        );
        return [...labels, ...advice].join();
      };
      const tune = 'Tune source scanner…';
      const semgrep = 'Close FP & tune Semgrep…';
      assert.deepEqual(f.node('report-findings').children.map(action), [
        tune,
        tune,
        tune,
        tune,
        tune,
        tune,
        semgrep,
        semgrep,
        'Establish the original scanner and rule before tuning.',
        '',
      ]);
    },
  );

  it(
    'Scenario: Given a SonarQube report whose finding names no origin, when it renders, then ' +
      'the report source makes it a source-scanner tuning',
    async () => {
      const report = { ...fpReport([['FP-1', 'No origin line.']]), source: { tool: 'sonar' } };
      const f = await openFpReport(report);
      assert.equal(buttonsIn(f.node('report-findings'), 'Tune source scanner…').length, 1);
    },
  );

  it(
    'Scenario: Given a report from another workspace, when Triage finding is chosen, then that ' +
      'workspace opens before the finding is attached to the fp-reviewer pipeline',
    async () => {
      const finding = { id: 'F-1', title: 'SQLi', severity: 'HIGH', body: 'b' };
      const f = await openReader({ ...REPORT, sessionId: 's2', findings: [finding] });
      const since = f.requests.length;
      buttonIn(f.node('report-findings'), 'Triage finding').click();
      await f.flush();
      assert.equal(f.after(since)[0].url, '/api/session/s2');
      assert.equal(f.node('workspace-label').textContent, 'beta');
      assert.equal(f.node('attachment-name').textContent, 'F-1-finding.md');
      assert.deepEqual(
        f.node('pipeline-list').children.map(item => item.dataset.agentId),
        [FP],
      );
    },
  );

  it(
    'Scenario: Given a report of another workspace, when it opens, then the review overview of ' +
      'its own workspace marks reviewed findings, and a late overview for a report no longer ' +
      'shown changes nothing',
    async () => {
      const finding = { id: 'F-1', title: 'SQLi', severity: 'HIGH', body: 'b' };
      const reviewed = {
        revisionFindings: [
          {
            provenance: { sourceId: 'r1' },
            sourceFindingId: 'F-1',
            reviewHistory: [{ disposition: 'REMEDIATED' }],
          },
        ],
      };
      const late = deferred();
      const route = request => {
        if (request.url === '/api/report/r1/json')
          return reply({ ...REPORT, sessionId: 's2', findings: [finding] });
        if (request.url === '/api/report/r7/json')
          return reply({
            ...REPORT,
            id: 'r7',
            previewUrl: '/api/report/r7/json',
            findings: [finding],
          });
        if (request.url === '/api/intelligence/overview?sessionId=s2') return reply(reviewed);
        if (request.url === '/api/intelligence/overview?sessionId=s1') return late.promise;
        return undefined;
      };
      const f = await bootShell({ sessions: [SESSION, OTHER], lastSession: 's1', route });
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r1/json' });
      await f.flush();
      assert.match(f.node('report-findings').textContent, /Reviewed: REMEDIATED/);
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r7/json' });
      await f.flush();
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r1/json' });
      await f.flush();
      late.resolve(reply(reviewed));
      await f.flush();
      assert.equal(f.node('report-reader-title').textContent, 'Code review');
      assert.match(f.node('report-findings').textContent, /Reviewed: REMEDIATED/);
    },
  );

  it(
    'Scenario: Given a selected finding of another workspace, when Resolve selected runs, then ' +
      'that workspace opens, the ledger syncs, and the reader hands the findings to Repository ' +
      'risk; a count mismatch refuses',
    async () => {
      const finding = { id: 'F-1', title: 'SQLi', severity: 'HIGH', body: 'b' };
      let synced = [{ provenance: { sourceId: 'r1' }, sourceFindingId: 'F-1' }];
      const route = request => {
        if (request.url === '/api/report/r1/json')
          return reply({ ...REPORT, sessionId: 's2', findings: [finding] });
        if (request.url === '/api/intelligence/sync')
          return reply({ overview: { revisionFindings: synced } });
        return undefined;
      };
      const f = await bootShell({ sessions: [SESSION, OTHER], lastSession: 's1', route });
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r1/json' });
      await f.flush();
      const resolve = f.node('report-resolve-selected');
      assert.equal(resolve.hidden, false);
      assert.equal(resolve.disabled, true);
      const box = descendants(f.node('report-findings'), item => item.type === 'checkbox')[0];
      box.checked = true;
      box.dispatchEvent(new Event('change'));
      assert.equal(resolve.textContent, 'Resolve selected (1)');
      assert.equal(resolve.disabled, false);
      synced = [];
      resolve.click();
      await f.flush();
      assert.equal(
        f.toast(),
        'Some selected findings could not be imported into the evidence ledger. Refresh the report and retry.',
      );
      assert.equal(f.node('report-dialog').open, true);
      synced = [{ provenance: { sourceId: 'r1' }, sourceFindingId: 'F-1' }];
      const handed = f.events('threatlint:resolve-selection');
      const since = f.requests.length;
      resolve.click();
      await f.flush();
      assert.deepEqual(
        f.after(since).map(item => [item.method, item.url, item.body]),
        [['POST', '/api/intelligence/sync', { sessionId: 's2' }]],
      );
      assert.equal(f.node('report-dialog').open, false);
      assert.equal(f.replaced.at(-1), '#intelligence');
      assert.equal(handed.length, 1);
      assert.equal(handed[0].session.id, 's2');
      assert.deepEqual(plain(handed[0].findings), synced);
      assert.deepEqual(plain(handed[0].overview), { revisionFindings: synced });
    },
  );

  it(
    'Scenario: Given an open fp-reviewer report, when Ask and Attach are chosen, then the chat ' +
      'opens with the report question and the attach handoff carries the open report',
    async () => {
      const report = { ...REPORT, agentId: FP, findings: [] };
      const f = await openReader(report);
      assert.equal(f.node('report-attach-review').hidden, false);
      const attached = f.events('threatlint:attach-review-servicenow');
      f.node('report-attach-review').click();
      assert.deepEqual(plain(attached), [plain(report)]);
      const asks = f.events('threatlint:ask');
      f.node('report-ask').click();
      assert.equal(f.node('report-dialog').open, false);
      assert.equal(f.replaced.at(-1), '#chat');
      assert.deepEqual(plain(asks), [
        {
          context: { type: 'report', reportId: 'r1', label: 'Code review report' },
          question: 'What should I fix first in this report, and why?',
        },
      ]);
    },
  );
});

describe('Feature: the neighbours that stay in app.js beside the moved code', () => {
  it(
    'Scenario: Given missing setup, when Finding triage opens, then the Semgrep settings are ' +
      'read before the setup status, and each missing item links to its Settings section',
    async () => {
      const items = [
        { name: 'ServiceNow OAuth client', configured: true, source: 'config', fix: 'x' },
        {
          name: 'Azure DevOps PAT',
          configured: false,
          fix: 'threatlint setup ado  # then retry',
        },
      ];
      const route = routeFrom({ '/api/setup/status': { items } });
      const f = await bootShell({ route });
      const since = f.requests.length;
      f.emit('threatlint:navigate', { view: 'fpreview' });
      await f.flush();
      assert.deepEqual(
        f.after(since).map(item => item.url),
        ['/api/semgrep/settings', '/api/setup/status'],
      );
      const box = f.node('fpreview-setup');
      assert.equal(box.className, 'field-note small fp-status-warn');
      assert.equal(box.children[0].textContent, 'Required setup is incomplete');
      assert.deepEqual(texts(box.children[1]), [
        '✓ ServiceNow OAuth client · config',
        '✗ Azure DevOps PAT · Set up in Settings or run `threatlint setup ado`',
      ]);
      const sections = f.events('threatlint:settings-section');
      descendants(box, item => item.localName === 'a')[0].click();
      assert.equal(f.replaced.at(-1), '#settings');
      assert.deepEqual(plain(sections), [{ section: 'ado' }]);
    },
  );

  it(
    'Scenario: Given the fp reviewer in the pipeline and an invalid AVIT list, when a run ' +
      'starts, then the refusal names the bad tokens, focus moves to the list and nothing is sent',
    async () => {
      const f = await bootShell({
        sessions: [SESSION],
        lastSession: 's1',
        preferences: { provider: 'lmstudio', models: { lmstudio: 'fixture-model' } },
      });
      f.sockets[0].open();
      await f.flush();
      f.emit('threatlint:configure-review', { agents: [FP] });
      f.node('avit-list').value = 'AVIT123, nope';
      f.node('start-run').click();
      await f.flush();
      assert.equal(
        f.toast(),
        'Not an AVIT number: AVIT123, NOPE (expected AVIT followed by 7 to 15 digits, e.g. AVIT000000095938462 or AVIT0042599)',
      );
      assert.equal(f.node('toast').classList.contains('error'), true);
      assert.equal(f.document.activeElement, f.node('avit-list'));
      assert.deepEqual(
        f.sockets[0].sent.map(message => message.action),
        ['avit_batch_attach'],
      );
    },
  );
});
