'use strict';

// Outbound connections of finding intake: DefectDojo and SonarQube (scanners.cjs), the tracker
// clients in ticket-ingestion.cjs and the Semgrep platform client (semgrep-cloud.cjs). Every
// transport is a fake fetch or a replaced https.request, and every name is answered by an injected
// lookup; nothing reaches a network.

const fs = require('node:fs');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');

// A private home for the whole file, in place before any module under test reads it.
const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-intake-connections-'));
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');
const SCANNER_ENV = [
  'THREATLINT_DOJO_URL',
  'THREATLINT_DOJO_TOKEN',
  'THREATLINT_SONAR_URL',
  'THREATLINT_SONAR_TOKEN',
  'THREATLINT_SEMGREP_API',
];
for (const name of SCANNER_ENV) delete process.env[name];

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const scanners = require('../lib/scanners.cjs');
const tickets = require('../lib/ticket-ingestion.cjs');
const semgrepCloud = require('../lib/semgrep-cloud.cjs');
const { privateHostsAllowed } = require('../lib/pinned-https.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { withEnvironment } = require('./helpers/fs-env.cjs');

after(() => {
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const DOJO = 'https://dojo.example.test';
const SONAR = 'https://sonar.example.test';

function freshHome(t) {
  const previous = process.env.THREATLINT_HOME;
  const home = fs.mkdtempSync(path.join(SANDBOX, 'home-'));
  process.env.THREATLINT_HOME = home;
  t.after(() => {
    process.env.THREATLINT_HOME = previous;
  });
  return home;
}

const reply = (body, status = 200) => ({
  ok: status < 400,
  status,
  text: async () => (body === undefined ? '' : JSON.stringify(body)),
  json: async () => body,
});

/** Records every call; answers from the route table or fails the test with the URL. */
function recordingFetch(calls, answer = () => reply({})) {
  return async (url, options = {}) => {
    calls.push({ url: String(url), options });
    return answer(String(url), options);
  };
}

function unreachable(message) {
  return async () => {
    throw new TypeError('fetch failed', { cause: new Error(message) });
  };
}

describe('Feature: scanner base URLs and saved connections', () => {
  it(
    'Scenario: Given a URL with a fragment, a bare username or a non-plain path, ' +
      'when it is validated, then it is refused',
    () => {
      const refused = [
        [`${DOJO}/#token`, /Use the HTTPS DefectDojo URL/],
        ['https://user@dojo.example.test', /Use the HTTPS DefectDojo URL/],
        [`${DOJO}/a/b/c/d/e`, /not a plain context path/],
        [`${DOJO}/ctx%20name`, /not a plain context path/],
      ];
      for (const [value, message] of refused) {
        assert.throws(() => scanners.validateBaseUrl(value, 'dojo'), message, value);
      }
      assert.equal(scanners.validateBaseUrl(`${DOJO}/a/b/c/d`, 'dojo'), `${DOJO}/a/b/c/d`);
      const pasted = scanners.validateBaseUrl(`${SONAR}/ctx/api/issues/search`, 'sonar');
      assert.equal(pasted, `${SONAR}/ctx`);
    },
  );

  it(
    'Scenario: Given a saved plain-HTTP URL, when a connection is opened, ' +
      'then the saved value is validated again and refused',
    t => {
      freshHome(t);
      scanners.writeConfig('dojo', { url: 'http://dojo.example.test', token: 'dojo-token-0123' });
      assert.throws(() => scanners.connection('dojo'), /Use the HTTPS DefectDojo URL/);
    },
  );

  it(
    'Scenario: Given no saved settings, when a connection is opened, ' +
      'then the environment is used and saved settings take precedence over it',
    t => {
      freshHome(t);
      assert.throws(
        () => scanners.connection('sonar'),
        error => error.status === 412,
      );
      withEnvironment(t, {
        THREATLINT_SONAR_URL: `${SONAR}/`,
        THREATLINT_SONAR_TOKEN: 'env-token-01',
      });
      assert.deepEqual(scanners.connection('sonar'), {
        tool: 'sonar',
        url: SONAR,
        token: 'env-token-01',
      });
      scanners.writeConfig('sonar', { url: 'https://saved.example.test', token: 'saved-token-01' });
      assert.deepEqual(scanners.connection('sonar'), {
        tool: 'sonar',
        url: 'https://saved.example.test',
        token: 'saved-token-01',
      });
    },
  );

  it(
    'Scenario: Given a saved connection, when it is written, then the file is the ' +
      'two-space JSON the Python CLI reads, with no temporary file left behind',
    t => {
      const home = freshHome(t);
      const writes = t.mock.method(fs, 'writeFileSync');
      const renames = t.mock.method(fs, 'renameSync');
      scanners.writeConfig('dojo', { url: DOJO, token: 'dojo-token-0123' });
      const file = path.join(home, 'defectdojo.json');
      const written = writes.mock.calls.map(call => path.resolve(String(call.arguments[0])));
      assert.ok(!written.includes(path.resolve(file)), 'the saved file is never written in place');
      const renamed = renames.mock.calls.map(call => call.arguments.map(item => String(item)));
      assert.equal(renamed.length, 1);
      const [[from, to]] = renamed;
      assert.equal(path.resolve(to), path.resolve(file));
      assert.equal(path.dirname(path.resolve(from)), path.resolve(home));
      assert.ok(
        written.includes(path.resolve(from)),
        'the temporary file is written, then renamed',
      );
      assert.equal(scanners.configPath('dojo'), file);
      // The token is sealed beside the URL, under the secrets.key the CLI shares (secrets-at-rest.test.cjs).
      const text = fs.readFileSync(file, 'utf8');
      const { encryptedToken } = JSON.parse(text);
      assert.equal(text, `${JSON.stringify({ url: DOJO, encryptedToken }, null, 2)}\n`);
      assert.deepEqual(fs.readdirSync(home).sort(), ['defectdojo.json', 'secrets.key']);
      assert.deepEqual(scanners.readConfig('dojo'), { url: DOJO, token: 'dojo-token-0123' });
      assert.equal(scanners.clearConfig('dojo'), true);
      assert.deepEqual(scanners.readConfig('dojo'), { url: '', token: '' });
    },
  );

  it(
    'Scenario: Given a saved connection on POSIX, when it is written, then it is owner-only',
    { skip: process.platform === 'win32' && 'file modes are not enforced on Windows' },
    t => {
      const home = freshHome(t);
      scanners.writeConfig('sonar', { url: SONAR, token: 'sonar-token-01' });
      // Exact: writeConfig chmods the saved file to 0o600 on POSIX, so the umask cannot change it.
      assert.equal(fs.statSync(path.join(home, 'sonarqube.json')).mode & 0o777, 0o600);
    },
  );

  it(
    'Scenario: Given a saved or environment token, when the public settings are read, ' +
      'then the token itself is absent and only its source is named',
    t => {
      freshHome(t);
      withEnvironment(t, { THREATLINT_DOJO_TOKEN: 'env-dojo-token-secret' });
      const fromEnvironment = scanners.publicConfig('dojo');
      assert.equal(fromEnvironment.tokenSource, 'environment');
      assert.doesNotMatch(JSON.stringify(fromEnvironment), /env-dojo-token-secret/);
      scanners.writeConfig('dojo', { url: DOJO, token: 'saved-dojo-token-secret' });
      const saved = scanners.publicConfig('dojo');
      assert.deepEqual([saved.hasToken, saved.tokenSource], [true, 'saved']);
      assert.doesNotMatch(JSON.stringify(saved), /dojo-token-secret/);
    },
  );
});

describe('Feature: scanner requests keep the token on the validated host', () => {
  it('Scenario: Given a malformed token, when it is validated, then no request is sent', async () => {
    const calls = [];
    for (const token of ['short', 'has space inside', 'x'.repeat(401)]) {
      await assert.rejects(
        scanners.validateToken('dojo', DOJO, token, { fetchImpl: recordingFetch(calls) }),
        /does not look like a DefectDojo API token/,
      );
    }
    assert.equal(calls.length, 0);
  });

  it(
    'Scenario: Given a token check, when it is sent, then it goes to the validated base ' +
      'with the tool-specific header and redirects refused',
    async () => {
      const calls = [];
      const answer = url => reply(url.includes('validate') ? { valid: true } : {});
      const fetchImpl = recordingFetch(calls, answer);
      await scanners.validateToken('dojo', DOJO, 'dojo-token-0123', { fetchImpl });
      await scanners.validateToken('sonar', SONAR, 'squ_token_0123', { fetchImpl });
      assert.deepEqual(
        calls.map(call => call.url),
        [`${DOJO}/api/v2/findings/?limit=1`, `${SONAR}/api/authentication/validate`],
      );
      assert.ok(calls.every(call => call.options.redirect === 'error'));
      assert.equal(calls[0].options.headers.Authorization, 'Token dojo-token-0123');
      const basic = `Basic ${Buffer.from('squ_token_0123:').toString('base64')}`;
      assert.equal(calls[1].options.headers.Authorization, basic);
      const refused = recordingFetch([], () => reply({ valid: false }));
      await assert.rejects(
        scanners.validateToken('sonar', SONAR, 'squ_token_0123', { fetchImpl: refused }),
        error => error.status === 400 && error.message === 'SonarQube did not accept the token',
      );
    },
  );

  const PRIVATE = { status: 400, message: /resolves to a private network address/ };
  const REFUSED = { status: 502, message: /request failed: its address was refused/ };
  const NAMED = 'https://scanner.example.test';
  const optedIn = privateHostsAllowed({
    hosted: true,
    env: { THREATLINT_SCM_ALLOW_PRIVATE_HOSTS: '1' },
  });
  // [tool, base URL, the address an injected lookup answers (none: an IP-literal host), allowPrivate,
  //  refusal or null when sent]
  for (const [id, base, address, allowPrivate, refusal] of [
    ['dojo', 'https://10.0.0.5', null, false, PRIVATE],
    ['dojo', 'https://127.0.0.1', null, true, REFUSED],
    ['dojo', 'https://[::1]', null, true, REFUSED],
    ['sonar', 'https://169.254.169.254', null, true, REFUSED],
    ['dojo', NAMED, '10.0.0.5', false, PRIVATE],
    ['dojo', NAMED, '127.0.0.1', true, REFUSED],
    ['dojo', NAMED, 'fe80::1', true, REFUSED],
    ['sonar', NAMED, '169.254.169.254', true, REFUSED],
    ['dojo', NAMED, '10.0.0.5', optedIn, null],
    ['sonar', NAMED, '140.82.112.4', false, null],
  ])
    it(`Scenario: Given ${id} at ${base}${address ? ` resolving to ${address}` : ''} with private networks ${allowPrivate ? 'allowed' : 'refused'}, when its token is checked, then it is ${refusal ? 'refused before any request' : 'sent'}`, async () => {
      const calls = [],
        lookups = [];
      const fetchImpl = recordingFetch(calls, url =>
        reply(url.includes('validate') ? { valid: true } : {}),
      );
      const lookup = address
        ? async host => {
            lookups.push({ host, sent: calls.length });
            return [{ address, family: address.includes(':') ? 6 : 4 }];
          }
        : undefined;
      const checking = scanners.validateToken(id, base, 'scanner-token-0123', {
        fetchImpl,
        lookup,
        allowPrivate,
      });
      if (refusal) await assert.rejects(checking, refusal);
      else await checking;
      assert.equal(calls.length, refusal ? 0 : 1);
      assert.deepEqual(lookups, address ? [{ host: 'scanner.example.test', sent: 0 }] : []);
    });

  it('Scenario: Given the global fetch as fetchImpl, when a token is checked, then the request is sent through the DNS pin and not through fetch', async t => {
    const requests = [];
    t.mock.method(https, 'request', (url, options) => {
      requests.push({ url: String(url), options });
      throw new Error('pinned request');
    });
    await assert.rejects(
      scanners.validateToken('dojo', NAMED, 'dojo-token-0123', {
        fetchImpl: fetch,
        lookup: async () => [{ address: '140.82.112.4', family: 4 }],
      }),
      { status: 502, message: 'DefectDojo request failed: pinned request' },
    );
    assert.equal(requests.length, 1);
    assert.equal(requests[0].url, `${NAMED}/api/v2/findings/?limit=1`);
    assert.equal(requests[0].options.agent, false);
    assert.equal(requests[0].options.headers.Authorization, 'Token dojo-token-0123');
  });

  it(
    'Scenario: Given a SonarQube write-back, when every request is sent, ' +
      'then each one refuses redirects and carries the Basic token header',
    async () => {
      const calls = [];
      const fetchImpl = recordingFetch(calls, url =>
        url.endsWith('/do_transition')
          ? reply({ issue: { resolution: 'FALSE-POSITIVE' } })
          : reply(undefined),
      );
      const connection = { url: SONAR, token: 'squ_token_0123' };
      const options = { disposition: 'FALSE POSITIVE', summary: 'FR-001' };
      await scanners.resolveSonar(connection, 'SONAR-AYxExampleKey01', options, { fetchImpl });
      const hotspot = 'SONAR-HOTSPOT-AYxExampleKey02';
      await scanners.resolveSonar(connection, hotspot, options, { fetchImpl });
      assert.equal(calls.length, 3);
      assert.ok(calls.every(call => new URL(call.url).origin === SONAR));
      assert.ok(calls.every(call => call.options.redirect === 'error'));
      const basic = `Basic ${Buffer.from('squ_token_0123:').toString('base64')}`;
      assert.ok(calls.every(call => call.options.headers.Authorization === basic));
    },
  );

  it(
    'Scenario: Given an unreachable scanner, when a request fails, then the error names ' +
      'the transport cause with status 502',
    async () => {
      const cause = 'getaddrinfo ENOTFOUND dojo.internal.example';
      await assert.rejects(
        scanners.validateToken('dojo', DOJO, 'dojo-token-0123', { fetchImpl: unreachable(cause) }),
        error => error.status === 502 && error.message === `DefectDojo request failed: ${cause}`,
      );
      const denied = recordingFetch([], () => reply({}, 401));
      await assert.rejects(
        scanners.validateToken('dojo', DOJO, 'dojo-token-0123', { fetchImpl: denied }),
        error =>
          error.status === 502 &&
          error.upstreamStatus === 401 &&
          error.message === 'DefectDojo returned HTTP 401. Check the API token.',
      );
    },
  );

  it(
    'Scenario: Given an unreachable Semgrep platform, when a request fails, ' +
      'then the error also names the transport cause',
    async () => {
      const target = { rule: 'python.lang.rule', repo: 'org/repo', path: 'app.py', deployment: '' };
      const failing = unreachable('connect ECONNREFUSED 10.0.0.5:443');
      await assert.rejects(
        semgrepCloud.matchFindings('semgrep-token', target, { fetchImpl: failing }),
        error =>
          error.status === 502 &&
          error.message === 'Semgrep request failed: connect ECONNREFUSED 10.0.0.5:443',
      );
    },
  );

  it(
    'Scenario: Given a Semgrep finding lookup, when every request is sent, then each one ' +
      'refuses redirects and carries the bearer token to the Semgrep API only',
    async () => {
      const calls = [];
      const fetchImpl = recordingFetch(calls, url =>
        url.endsWith('/deployments')
          ? reply({ deployments: [{ slug: 'acme', name: 'Acme' }] })
          : reply({ findings: [] }),
      );
      const target = { rule: 'python.lang.rule', repo: 'org/repo', path: 'app.py', deployment: '' };
      const found = await semgrepCloud.matchFindings('semgrep-token-01', target, { fetchImpl });
      assert.deepEqual(found.deployment, { slug: 'acme', name: 'Acme' });
      assert.equal(calls.length, 2);
      assert.ok(calls.every(call => new URL(call.url).origin === 'https://semgrep.dev'));
      assert.ok(calls.every(call => call.options.redirect === 'error'));
      assert.ok(
        calls.every(call => call.options.headers.Authorization === 'Bearer semgrep-token-01'),
      );
    },
  );
});

describe('Feature: tracker connection settings', () => {
  it(
    'Scenario: Given a Jira URL that is not an atlassian.net HTTPS origin, ' +
      'when it is validated, then it is refused',
    () => {
      const base = {
        token: 'jira-token-0123',
        email: 'analyst@example.test',
        query: 'project = SEC',
      };
      const refused = [
        'http://team.atlassian.net/',
        'https://team.atlassian.net.evil.example/',
        'https://jira.example.test/',
        'https://team.atlassian.net/jira',
        'https://user:pass@team.atlassian.net/',
        'https://team.atlassian.net/?a=1',
        'https://team.atlassian.net/#x',
      ];
      for (const url of refused) {
        assert.throws(() => tickets.validate('jira', { ...base, url }), /Jira Cloud/, url);
      }
      const accepted = tickets.validate('jira', { ...base, url: 'https://Team.atlassian.net' });
      assert.equal(accepted.url, 'https://team.atlassian.net');
      // An explicit port passes: only the hostname is checked (issue-trackers.cjs refuses a port).
      const ported = tickets.validate('jira', { ...base, url: 'https://team.atlassian.net:8443/' });
      assert.equal(ported.url, 'https://team.atlassian.net:8443');
    },
  );

  it(
    'Scenario: Given a GitHub repository or ADO project with a dot segment, ' +
      'when it is validated, then it is refused',
    () => {
      const token = 'tracker-token-0123';
      for (const repository of ['../repo', 'owner/..', 'owner', 'owner/repo/extra']) {
        assert.throws(() => tickets.validate('github', { token, repository }), /owner\/repository/);
      }
      const projects = [
        ['org', '..'],
        ['-org', 'Project'],
        ['org/x', 'Project'],
      ];
      for (const [organization, project] of projects) {
        assert.throws(
          () => tickets.validate('azure-devops', { token, organization, project }),
          /ADO organization slug and project/,
        );
      }
      assert.throws(
        () => tickets.validate('github', { token: 'has space', repository: 'o/r' }),
        /without whitespace/,
      );
    },
  );

  it(
    'Scenario: Given a saved tracker token, when the public settings are read, ' +
      'then the token is absent',
    t => {
      const home = freshHome(t);
      const saved = { token: 'saved-tracker-secret', repository: 'owner/repo' };
      fs.writeFileSync(path.join(home, 'tracker-github.json'), JSON.stringify(saved));
      const visible = tickets.publicConfig('github');
      assert.deepEqual(visible, {
        id: 'github',
        label: 'GitHub Issues',
        repository: 'owner/repo',
        hasToken: true,
      });
    },
  );

  it(
    'Scenario: Given the settings route, when a tracker connection is posted, then nothing is ' +
      'contacted or written there, and a legacy file is reported by source without its token',
    async t => {
      const calls = [];
      const harness = await startWorkbench(t, {
        integrations: { fetchImpl: recordingFetch(calls, () => reply({ id: 1 })) },
      });
      const posted = await harness.api('/api/issue-trackers/github/settings', {
        token: 'ghp_settingsRouteSecret0001',
        repository: 'owner/repo',
      });
      assert.equal(posted.status, 404);
      assert.equal(calls.length, 0);
      const file = path.join(harness.home, 'tracker-github.json');
      assert.equal(fs.existsSync(file), false);
      fs.writeFileSync(
        file,
        JSON.stringify({ token: 'ghp_legacyRouteSecret0001', repository: 'owner/repo' }),
      );
      const read = await harness.api('/api/issue-trackers/github/settings');
      assert.equal(read.status, 200);
      assert.equal(read.body.source, 'legacy');
      assert.equal(read.body.hasToken, true);
      assert.doesNotMatch(JSON.stringify(read.body), /legacyRouteSecret/);
    },
  );
});

describe('Feature: tracker requests', () => {
  it(
    'Scenario: Given each tracker, when tickets are fetched, then requests go to its fixed ' +
      'host with redirects refused and the tracker-specific credential header',
    async () => {
      const calls = [];
      const answer = url => {
        if (url.includes('workitemsbatch')) return reply({ value: [{ id: 7, fields: {} }] });
        return reply({ number: 7, key: 'SEC-7', fields: {} });
      };
      const fetchImpl = recordingFetch(calls, answer);
      const connections = {
        github: { token: 'gh-token-0123', repository: 'owner/repo' },
        jira: {
          token: 'jira-token-0123',
          url: 'https://team.atlassian.net',
          email: 'a@example.test',
        },
        'azure-devops': { token: 'ado-token-0123', organization: 'contoso', project: 'Web App' },
      };
      await tickets.fetchItems('github', { refs: '#7', connection: connections.github, fetchImpl });
      await tickets.fetchItems('jira', { refs: 'SEC-7', connection: connections.jira, fetchImpl });
      const ado = connections['azure-devops'];
      await tickets.fetchItems('azure-devops', { refs: 'ADO-7', connection: ado, fetchImpl });
      assert.deepEqual(
        calls.map(call => call.url),
        [
          'https://api.github.com/repos/owner/repo/issues/7',
          'https://team.atlassian.net/rest/api/3/issue/SEC-7',
          'https://dev.azure.com/contoso/Web%20App/_apis/wit/workitemsbatch?api-version=7.1',
        ],
      );
      assert.ok(calls.every(call => call.options.redirect === 'error'));
      const headers = calls.map(call => call.options.headers.Authorization);
      assert.deepEqual(headers, [
        'Bearer gh-token-0123',
        `Basic ${Buffer.from('a@example.test:jira-token-0123').toString('base64')}`,
        `Basic ${Buffer.from(':ado-token-0123').toString('base64')}`,
      ]);
      assert.equal(calls[0].options.headers['X-GitHub-Api-Version'], '2022-11-28');
    },
  );

  it(
    'Scenario: Given a failing tracker, when a request fails, then the error omits ' +
      'the transport cause and the URL',
    async () => {
      const connection = { token: 'gh-token-0123', repository: 'owner/repo' };
      const failing = unreachable('getaddrinfo ENOTFOUND internal-proxy.example');
      await assert.rejects(
        tickets.fetchItems('github', { refs: '#7', connection, fetchImpl: failing }),
        error =>
          error.status === 502 &&
          error.message === 'GitHub Issues request failed; check the connection and retry',
      );
      const missing = recordingFetch([], () => reply({}, 404));
      await assert.rejects(
        tickets.fetchItems('github', { refs: '#7', connection, fetchImpl: missing }),
        error =>
          error.status === 502 &&
          error.message === 'GitHub Issues returned HTTP 404; check access and token permissions',
      );
    },
  );

  // A saved tracker file is validated again before any request carries its token, with the
  // same rules the settings route applies (scanners.connection does the same for scanners).
  it(
    'Scenario: Given a saved tracker connection that validation would refuse, when tickets ' +
      'are fetched, then it is refused before any request carries the token',
    async t => {
      const jira = { token: 'jira-token-0123', email: 'a@example.test', query: 'project = SEC' };
      const refused = [
        ['jira', { ...jira, url: 'http://127.0.0.1:9' }, /Jira Cloud/],
        ['jira', { ...jira, url: 'http://team.atlassian.net' }, /Jira Cloud/],
        ['jira', { ...jira, url: 'https://10.0.0.5' }, /Jira Cloud/],
        ['jira', { ...jira, url: 'https://team.atlassian.net.evil.example' }, /Jira Cloud/],
        ['jira', { ...jira, url: 'https://user:pass@team.atlassian.net' }, /Jira Cloud/],
        ['jira', { ...jira, url: 'https://team.atlassian.net/jira' }, /Jira Cloud/],
        ['jira', { token: jira.token, email: jira.email, query: jira.query }, /Jira Cloud/],
        ['jira', { ...jira, url: 'https://team.atlassian.net', token: 'has space' }, /whitespace/],
        ['github', { token: 'gh-token-0123', repository: 'owner/..' }, /owner\/repository/],
        ['azure-devops', { token: 'ado-token-0123', organization: '../x', project: 'Web' }, /ADO/],
      ];
      for (const [id, saved, message] of refused) {
        const home = freshHome(t);
        fs.writeFileSync(path.join(home, `tracker-${id}.json`), JSON.stringify(saved));
        const calls = [];
        const refs = id === 'jira' ? 'SEC-1' : id === 'github' ? '#1' : 'ADO-1';
        await assert.rejects(
          tickets.fetchItems(id, { refs, fetchImpl: recordingFetch(calls) }),
          error =>
            error.status === 400 &&
            message.test(error.message) &&
            !error.message.includes(saved.token),
          JSON.stringify(saved.url || saved.repository || saved.organization || saved.token),
        );
        assert.deepEqual(calls, [], JSON.stringify(saved));
      }
      const home = freshHome(t);
      const valid = { ...jira, url: 'https://team.atlassian.net' };
      fs.writeFileSync(path.join(home, 'tracker-jira.json'), JSON.stringify(valid));
      const calls = [];
      await tickets.fetchItems('jira', {
        refs: 'SEC-1',
        fetchImpl: recordingFetch(calls, () => reply({ key: 'SEC-1', fields: {} })),
      });
      assert.deepEqual(
        calls.map(call => call.url),
        ['https://team.atlassian.net/rest/api/3/issue/SEC-1'],
      );
      const basic = `Basic ${Buffer.from('a@example.test:jira-token-0123').toString('base64')}`;
      assert.equal(calls[0].options.headers.Authorization, basic);
    },
  );

  it(
    'Scenario: Given an unknown tracker id with an injected connection, when tickets are ' +
      'fetched, then it is refused before any request carries the token',
    async () => {
      const calls = [];
      await assert.rejects(
        tickets.fetchItems('bogus', {
          connection: { token: 'bogus-token-0123' },
          fetchImpl: recordingFetch(calls, () => reply({ workItems: [] })),
        }),
        error => error.status === 400 && error.message === 'Unknown issue tracker',
      );
      assert.deepEqual(calls, []);
    },
  );

  // The injected connection is a test-only seam: no production caller passes one.
  it(
    'Scenario: Given an injected Jira connection, when tickets are fetched, then it is used ' +
      'as given without the saved-connection validation',
    async () => {
      const calls = [];
      await tickets.fetchItems('jira', {
        refs: 'SEC-1',
        connection: { token: 'jira-token-0123', email: 'a@example.test', url: 'https://jira.test' },
        fetchImpl: recordingFetch(calls, () => reply({ key: 'SEC-1', fields: {} })),
      });
      assert.deepEqual(
        calls.map(call => call.url),
        ['https://jira.test/rest/api/3/issue/SEC-1'],
      );
    },
  );
});
