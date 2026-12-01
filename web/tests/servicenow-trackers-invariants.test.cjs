'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const { installExecFileFake } = require('./helpers/exec-file-fake.cjs');

// Never read the developer's saved ~/.threatlint config or org.json.
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-snow-trackers-home-'));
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

// The ServiceNow modules promisify execFile when they load and offer no seam for it. The fake
// records each call and stays in place until this file ends (see helpers/exec-file-fake.cjs).
const awsCalls = [];
let awsReply = async () => ({ stdout: JSON.stringify({ Parameters: [] }), stderr: '' });
installExecFileFake(async (file, args, options) => {
  awsCalls.push({ file, args, options });
  return awsReply(file, args, options);
});
const sn = require('../lib/servicenow.cjs');
const trackers = require('../lib/issue-trackers.cjs');
const { createAwsParameters, FIELDS } = require('../lib/aws-parameters.cjs');

const removeTree = target =>
  fs.rmSync(target, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });

after(() => {
  for (const name of ENV_NAMES) {
    if (previousEnv[name] === undefined) delete process.env[name];
    else process.env[name] = previousEnv[name];
  }
  removeTree(home);
});

const INSTANCE = 'https://trackers-fixture.service-now.com';
const CREDS = { instance: INSTANCE, clientId: 'fixture-client', clientSecret: 'fixture-secret' };
const SYS_ID = 'a'.repeat(32);
const UPLOADED = 'b'.repeat(32);
const AVIT = 'AVIT0000001';
const TABLE = 'sn_vul_app_vulnerable_item';
const ENCODED_LINK = `${INSTANCE}/nav_to.do?uri=${TABLE}.do%3Fsys_id%3D`;
const CORPUS = require('./fixtures/js-servicenow-trackers/aws-reference-corpus.json');
const TOKEN = { access_token: 'fixture-token' };

function reply(body, { status = 200, headers = {} } = {}) {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: name => lower[name.toLowerCase()] ?? null },
    json: async () => body,
  };
}

const counted = (body, total = '1') => reply(body, { headers: { 'X-Total-Count': total } });

function avitRow(extra = {}) {
  return { sys_id: { value: SYS_ID }, number: { value: AVIT, display_value: AVIT }, ...extra };
}

/** A ServiceNow fake for one AVIT record; `hooks` override single routes. */
function fakeRecord(calls, hooks = {}) {
  return async (url, options = {}) => {
    calls.push({ url, options });
    const method = options.method || 'GET';
    if (url.endsWith('/oauth_token.do')) return reply(TOKEN);
    if (hooks.route) {
      const handled = await hooks.route(url, options);
      if (handled !== undefined) return handled;
    }
    if (url.includes('/sysrule_view')) return reply({ result: [] });
    if (url.includes('/api/now/attachment/file')) return reply({ result: { sys_id: UPLOADED } });
    if (url.includes('/api/now/attachment?')) return reply({ result: hooks.attachments || [] });
    if (method === 'DELETE') return reply({});
    if (method === 'PATCH') return reply({ result: { number: AVIT, state: '3', substate: '3' } });
    if (url.includes(`/api/now/table/${TABLE}?`)) {
      return reply({ result: [avitRow(hooks.fields || {})] });
    }
    throw new Error(`unexpected ${method} ${url}`);
  };
}

const OTHER_TOOL = { source: { display_value: 'Invicti' } };
const SEMGREP_CODE = {
  scanner: { display_value: 'Semgrep' },
  u_scm_tool: { display_value: 'GitHub' },
  u_repository: { display_value: 'web' },
};

describe('Feature: ServiceNow transport errors keep cancellation distinct from failure', () => {
  it(
    'Scenario: Given the caller aborts during a request, when fetchAvits runs, ' +
      "then the caller's own error is rethrown unchanged",
    async () => {
      const controller = new AbortController();
      const own = new Error('caller cancelled the fixture request');
      const fetchImpl = async () => {
        controller.abort();
        throw own;
      };
      const pending = sn.fetchAvits(CREDS, [AVIT], { fetchImpl, signal: controller.signal });
      await assert.rejects(pending, error => error === own);
    },
  );

  it(
    'Scenario: Given a request times out without a caller abort, when it fails, ' +
      'then the error is a 504 timeout and not a cancellation',
    async () => {
      for (const name of ['TimeoutError', 'AbortError']) {
        const fetchImpl = async () => {
          throw Object.assign(new Error('fixture deadline'), { name });
        };
        await assert.rejects(sn.fetchAvits(CREDS, [AVIT], { fetchImpl }), error => {
          assert.equal(error.status, 504);
          assert.match(error.message, /^ServiceNow request timed out/);
          return true;
        });
      }
    },
  );

  it(
    'Scenario: Given a network failure or an HTTP rejection, when the request fails, ' +
      'then it maps to 502 without echoing the upstream body',
    async () => {
      const network = async () => {
        throw new Error('getaddrinfo ENOTFOUND fixture-host');
      };
      await assert.rejects(sn.fetchAvits(CREDS, [AVIT], { fetchImpl: network }), error => {
        assert.equal(error.status, 502);
        assert.equal(
          error.message,
          'ServiceNow request failed: getaddrinfo ENOTFOUND fixture-host',
        );
        return true;
      });
      const denied = async () => reply({ error: 'upstream-private-body' }, { status: 403 });
      await assert.rejects(sn.fetchAvits(CREDS, [AVIT], { fetchImpl: denied }), error => {
        assert.equal(error.status, 502);
        assert.equal(error.upstreamStatus, 403);
        assert.match(error.message, /HTTP 403\. The OAuth client lacks access/);
        assert.equal(error.message.includes('upstream-private-body'), false);
        return true;
      });
    },
  );

  it(
    'Scenario: Given the caller aborts during an aggregate breakdown, when the summary runs, ' +
      'then the abort propagates instead of marking the breakdown unavailable',
    async () => {
      const controller = new AbortController();
      const own = new Error('caller cancelled the breakdown');
      const fetchImpl = async url => {
        if (url.endsWith('/oauth_token.do')) return reply(TOKEN);
        if (!new URL(url).searchParams.get('sysparm_group_by')) {
          return reply({ result: { stats: { count: '5' } } });
        }
        controller.abort();
        throw own;
      };
      const pending = sn.fetchAvitAggregate(CREDS, { fetchImpl, signal: controller.signal });
      await assert.rejects(pending, error => error === own);
    },
  );

  it(
    'Scenario: Given the caller aborts while an earlier report is deleted, ' +
      'when an AVIT is resolved, then the abort propagates and nothing is uploaded or closed',
    async () => {
      const controller = new AbortController();
      const own = new Error('caller cancelled the delete');
      const calls = [];
      const name = `${AVIT}-threatlint-fp-review.pdf`;
      const attachments = [
        { sys_id: 'c'.repeat(32), file_name: name, table_name: TABLE, table_sys_id: SYS_ID },
      ];
      const route = async (_url, options) => {
        if (options.method !== 'DELETE') return undefined;
        controller.abort();
        throw own;
      };
      const fetchImpl = fakeRecord(calls, { fields: OTHER_TOOL, attachments, route });
      const files = [{ name, content: Buffer.from('%PDF'), type: 'application/pdf' }];
      const pending = sn.resolveAvit(
        CREDS,
        AVIT,
        { disposition: 'FALSE POSITIVE', files },
        { fetchImpl, signal: controller.signal },
      );
      await assert.rejects(pending, error => error === own);
      assert.equal(
        calls.some(call => call.url.includes('/api/now/attachment/file')),
        false,
      );
      assert.equal(
        calls.some(call => call.options.method === 'PATCH'),
        false,
      );
    },
  );
});

describe('Feature: ServiceNow record links use two encodings and the tracker accepts one', () => {
  const pageFetch = sysId => async url => {
    if (url.endsWith('/oauth_token.do')) return reply(TOKEN);
    if (url.includes('/sys_documentation')) return reply({ result: [] });
    return counted({
      result: [
        {
          sys_id: { value: sysId },
          number: { display_value: AVIT },
          short_description: { display_value: 'Fixture finding' },
          state: { display_value: 'Open' },
        },
      ],
    });
  };
  // Stored ServiceNow descriptors carry kind 'tracker' (integration-management.cjs serviceNowConnection).
  const connection = { provider: 'servicenow-avit', kind: 'tracker', instance: INSTANCE };
  const pageOf = (id, url) => async () => ({
    items: [{ id, number: AVIT, url, title: 'Fixture', state: 'Open' }],
    nextOffset: null,
  });

  it(
    'Scenario: Given an Issue Management page, when the tracker pulls it, ' +
      'then the encoded nav_to link round-trips',
    async () => {
      const fetchImpl = pageFetch(SYS_ID);
      const serviceNowPage = (_connection, input) =>
        sn.fetchAvitPage(CREDS, { ...input, fetchImpl });
      const pulled = await trackers.pullIssues(connection, { filters: {}, serviceNowPage });
      assert.equal(pulled.issues.length, 1);
      assert.equal(pulled.issues[0].url, ENCODED_LINK + SYS_ID);
      assert.equal(pulled.issues[0].externalId, AVIT);
    },
  );

  it(
    'Scenario: Given the raw link that resolveAvit returns, when the tracker receives it, ' +
      'then the tracker rejects it as an unexpected destination',
    async () => {
      const resolved = await sn.resolveAvit(
        CREDS,
        AVIT,
        { disposition: 'TRUE POSITIVE' },
        { fetchImpl: fakeRecord([], { fields: OTHER_TOOL }) },
      );
      assert.equal(resolved.url, `${INSTANCE}/nav_to.do?uri=${TABLE}.do?sys_id=${SYS_ID}`);
      const serviceNowPage = pageOf(SYS_ID, resolved.url);
      await assert.rejects(
        trackers.pullIssues(connection, { filters: {}, serviceNowPage }),
        /ServiceNow returned an unexpected AVIT destination/,
      );
    },
  );

  it(
    'Scenario: Given an uppercase sys_id, when each reader checks it, ' +
      'then Issue Management refuses it while the tracker and metrics accept it',
    async () => {
      const upper = 'A'.repeat(32);
      await assert.rejects(sn.fetchAvitPage(CREDS, { fetchImpl: pageFetch(upper) }), error => {
        assert.equal(error.status, 502);
        assert.match(error.message, /did not return readable AVIT identifiers/);
        return true;
      });
      const serviceNowPage = pageOf(upper, ENCODED_LINK + upper);
      const pulled = await trackers.pullIssues(connection, { filters: {}, serviceNowPage });
      assert.equal(pulled.issues[0].url, ENCODED_LINK + upper);
      const metricsFetch = async url => {
        if (url.endsWith('/oauth_token.do')) return reply(TOKEN);
        return counted({
          result: [
            {
              number: { display_value: AVIT },
              sys_id: { value: upper },
              sys_created_on: { value: '2026-01-01 00:00:00' },
            },
          ],
        });
      };
      const metrics = await sn.fetchAvitMetrics(CREDS, {
        scope: { type: 'avits', avits: [AVIT] },
        fetchImpl: metricsFetch,
        now: Date.parse('2026-11-29T12:00:00Z'),
      });
      assert.deepEqual(
        metrics.items.map(item => item.sysId),
        [upper],
      );
    },
  );
});

describe('Feature: every false-positive close path enforces the Semgrep review gate', () => {
  const report = [
    {
      name: `${AVIT}-threatlint-fp-review.pdf`,
      content: Buffer.from('%PDF'),
      type: 'application/pdf',
    },
  ];
  const wrote = calls =>
    calls.some(
      call =>
        call.options.method === 'PATCH' ||
        call.options.method === 'DELETE' ||
        call.url.includes('/api/now/attachment/file'),
    );
  const gated = [
    ['a Semgrep CodeSecurity AVIT', SEMGREP_CODE],
    [
      'an AVIT with SCM tool and repository only',
      { scm_tool: { display_value: 'ADO' }, repository: { display_value: 'web' } },
    ],
    ['a Semgrep-sourced AVIT outside CodeSecurity', { source: { display_value: 'Semgrep' } }],
    ['a SAST-sourced AVIT', { u_security_finding_source: { display_value: 'SAST' } }],
    ['an SCA-sourced AVIT', { finding_source: { display_value: 'sca' } }],
    ['a Secrets-sourced AVIT', { security_finding_source: { display_value: 'Secrets' } }],
  ];
  for (const [label, fields] of gated) {
    it(
      `Scenario: Given ${label}, when each close path runs without a review executor, then both ` +
        'refuse with 409 and nothing is attached or changed',
      async () => {
        for (const close of [
          fetchImpl =>
            sn.closeAvitAsFalsePositive(
              CREDS,
              AVIT,
              { note: 'fixture', files: report },
              { fetchImpl },
            ),
          fetchImpl =>
            sn.resolveAvit(
              CREDS,
              AVIT,
              { disposition: 'FALSE POSITIVE', files: report },
              { fetchImpl },
            ),
        ]) {
          const calls = [];
          await assert.rejects(close(fakeRecord(calls, { fields })), error => {
            assert.equal(error.status, 409);
            assert.match(error.message, /requires the shared Finding Review workflow/);
            return true;
          });
          assert.equal(wrote(calls), false);
        }
      },
    );

    it(
      `Scenario: Given ${label}, when closeAvitAsFalsePositive runs with a review executor, ` +
        'then the executor decides and nothing is attached or changed',
      async () => {
        const calls = [];
        const seen = [];
        const reviewSemgrep = async (avit, record) => {
          seen.push([avit, record.number]);
          return { action: 'reviewed' };
        };
        const result = await sn.closeAvitAsFalsePositive(
          CREDS,
          AVIT,
          { note: 'fixture', files: report },
          { fetchImpl: fakeRecord(calls, { fields }), reviewSemgrep },
        );
        assert.deepEqual(result, { action: 'reviewed' });
        assert.deepEqual(seen, [[AVIT, AVIT]]);
        assert.equal(wrote(calls), false);
      },
    );
  }

  it(
    'Scenario: Given a non-code-scanner AVIT, when closeAvitAsFalsePositive runs without a ' +
      'review executor, then it attaches the report and closes it',
    async () => {
      const calls = [];
      const closed = await sn.closeAvitAsFalsePositive(
        CREDS,
        AVIT,
        { note: 'fixture', files: report },
        { fetchImpl: fakeRecord(calls, { fields: OTHER_TOOL }) },
      );
      assert.equal(closed.closed, true);
      const patch = calls.find(call => call.options.method === 'PATCH');
      assert.equal(JSON.parse(patch.options.body).state, '3');
    },
  );
});

describe('Feature: module-level ServiceNow caches stay shared and self-healing', () => {
  it(
    'Scenario: Given a cached type-ahead token, when ServiceNow answers 401, ' +
      'then the session is evicted and the next keystroke re-authenticates',
    async () => {
      const credentials = {
        instance: 'https://evict-fixture.service-now.com',
        clientId: 'evict',
        clientSecret: 's',
      };
      const counts = { token: 0, labels: 0 };
      let expire = false;
      const fetchImpl = async url => {
        if (url.endsWith('/oauth_token.do')) {
          counts.token += 1;
          return reply({ access_token: `token-${counts.token}` });
        }
        if (url.includes('/sys_documentation')) {
          counts.labels += 1;
          return reply({ result: [{ name: TABLE, element: 'u_branch', label: 'Project Branch' }] });
        }
        if (expire) return reply({}, { status: 401 });
        return reply({
          result: [
            {
              stats: { count: '3' },
              groupby_fields: [{ field: 'u_branch', value: 'main', display_value: 'main' }],
            },
          ],
        });
      };
      const suggest = () => sn.fetchAvitContextValues(credentials, { field: 'branch', fetchImpl });
      assert.deepEqual((await suggest()).values, ['main']);
      expire = true;
      await assert.rejects(suggest(), error => error.upstreamStatus === 401);
      assert.deepEqual(counts, { token: 1, labels: 1 });
      expire = false;
      await suggest();
      assert.deepEqual(counts, { token: 2, labels: 2 });
    },
  );

  it(
    'Scenario: Given a review is being attached to a ticket, when the same review is attached ' +
      'again, then the second request is refused until the first finishes',
    async t => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-snow-attach-'));
      t.after(() => removeTree(dir));
      const mdPath = path.join(dir, 'review.md');
      fs.writeFileSync(mdPath, '# Finding Review\n');
      const number = 'SCTASK1234567';
      let parked;
      const isParked = new Promise(resolve => {
        parked = resolve;
      });
      let release;
      const held = new Promise(resolve => {
        release = resolve;
      });
      let hold = true;
      const calls = [];
      const fetchImpl = async (url, options = {}) => {
        calls.push(url);
        if (url.endsWith('/oauth_token.do')) return reply(TOKEN);
        if (url.includes('/api/now/table/sc_task?')) {
          return reply({
            result: [
              {
                sys_id: { value: SYS_ID },
                number: { value: number },
                sys_class_name: { value: 'sc_task' },
              },
            ],
          });
        }
        if (url.includes('/api/now/attachment?')) {
          if (hold) {
            hold = false;
            parked();
            await held;
          }
          return reply({ result: [] });
        }
        if (url.includes('/api/now/attachment/file') && options.method === 'POST') {
          return reply({ result: { sys_id: UPLOADED } });
        }
        throw new Error(`unexpected ${url}`);
      };
      const attach = () => sn.attachReview(CREDS, number, { mdPath }, { fetchImpl });
      const lists = () => calls.filter(url => url.includes('/api/now/attachment?')).length;
      const first = attach();
      await isParked;
      const listsBefore = lists();
      await assert.rejects(attach(), error => {
        assert.equal(error.status, 409);
        assert.match(error.message, /already being attached to SCTASK1234567/);
        return true;
      });
      assert.equal(lists(), listsBefore);
      release();
      const done = await first;
      assert.equal(done.action, 'attached');
      assert.equal(done.url, `${INSTANCE}/nav_to.do?uri=sc_task.do?sys_id=${SYS_ID}`);
      assert.equal((await attach()).action, 'attached');
    },
  );
});

describe('Feature: encoded queries embed script calls only from validated dates', () => {
  it(
    'Scenario: Given validated created dates, when the aggregate query is built, ' +
      'then gs.dateGenerate receives exactly those digits',
    () => {
      const range = { createdFrom: '2026-01-02', createdTo: '2026-03-04' };
      const filters = sn.validateAggregateFilters(range);
      assert.equal(
        sn.aggregateQuery(filters),
        "sys_created_on>=javascript:gs.dateGenerate('2026-01-02','00:00:00')" +
          "^sys_created_on<=javascript:gs.dateGenerate('2026-03-04','23:59:59')",
      );
    },
  );

  it(
    'Scenario: Given injection-shaped created dates, when filters are validated, ' +
      'then they are refused',
    () => {
      const shaped = [
        "2026-01-01','00:00:00')^ORstate=3",
        '2026-01-01^ORstate=3',
        '2026-1-1',
        '2026-01-01T00:00:00',
        'javascript:gs.nowDateTime()',
      ];
      for (const value of shaped) {
        for (const key of ['createdFrom', 'createdTo']) {
          assert.throws(() => sn.validateAggregateFilters({ [key]: value }), /valid YYYY-MM-DD/);
        }
      }
    },
  );

  it(
    'Scenario: Given a metrics sync at a known time, when the cutoff is built, then the only ' +
      'script call comes from the server clock and user scripts are refused',
    async () => {
      const queries = [];
      const fetchImpl = async url => {
        if (url.endsWith('/oauth_token.do')) return reply(TOKEN);
        queries.push(new URL(url).searchParams.get('sysparm_query'));
        return counted({
          result: [
            {
              number: { display_value: AVIT },
              sys_id: { value: SYS_ID },
              sys_created_on: { value: '2026-01-01 00:00:00' },
            },
          ],
        });
      };
      await sn.fetchAvitMetrics(CREDS, {
        scope: { type: 'query', query: 'u_repository=web' },
        fetchImpl,
        now: Date.parse('2026-11-29T12:00:30.500Z'),
      });
      assert.deepEqual(queries, [
        'u_repository=web^sys_created_on<=javascript:gs.dateGenerate(' +
          "'2026-11-29','11:59:30')^ORDERBYsys_id",
      ]);
      const refused = [
        "u_repository=web^sys_created_on>=javascript:gs.dateGenerate('2026-01-01','00:00:00')",
        'u_repository=web^ORstate=3',
        'u_repository=web^sys_created_on>=2026-01-01',
      ];
      for (const query of refused) {
        assert.throws(
          () => sn.validateMetricsScope({ type: 'query', query }),
          /literal AND filters|valid UTC date/,
        );
      }
    },
  );
});

describe('Feature: tracker errors hide upstream bodies and decide create retry safety', () => {
  const github = trackers.validateConnection({
    provider: 'github-issues',
    kind: 'tracker',
    name: 'Fixture',
    repository: 'example/application',
    token: 'fixture-token',
  });
  const finding = { title: 'Input validation', body: 'Fixture evidence' };

  // The allow-list is explicit: an unlisted client status may still have created the ticket.
  const SAFE_TO_RETRY = [400, 401, 403, 404, 405, 409, 422, 429];
  const UNLISTED = [402, 406, 407, 408, 410, 411, 412, 413, 415, 418, 421, 423, 425, 428, 451];
  for (const status of [...SAFE_TO_RETRY, ...UNLISTED, 500, 502, 503, 504]) {
    it(
      `Scenario: Given the create POST is answered with HTTP ${status}, when createIssue fails, ` +
        'then status, retry safety and message follow the contract',
      async () => {
        const fetchImpl = async () => new Response('upstream-private-body', { status });
        await assert.rejects(trackers.createIssue(github, finding, { fetchImpl }), error => {
          assert.equal(error.status, [401, 403].includes(status) ? 403 : 502);
          assert.equal(error.upstreamStatus, status);
          assert.equal(error.safeToRetry, SAFE_TO_RETRY.includes(status) ? true : undefined);
          assert.equal(
            error.message,
            `Issue provider returned HTTP ${status}. Check permissions and workflow settings.`,
          );
          return true;
        });
      },
    );
  }

  it(
    'Scenario: Given a transport failure or a failed readback after creation, ' +
      'when createIssue fails, then a duplicate POST is not marked safe',
    async () => {
      const network = async () => {
        throw new Error('connect ECONNREFUSED upstream-private-body');
      };
      await assert.rejects(trackers.createIssue(github, finding, { fetchImpl: network }), error => {
        assert.equal(error.safeToRetry, undefined);
        assert.equal(error.message.includes('upstream-private-body'), false);
        return true;
      });
      const readback = async (url, options) => {
        if (options.method === 'POST') return Response.json({ number: 7 });
        return new Response('upstream-private-body', { status: 403 });
      };
      let created = null;
      const onCreated = id => {
        created = id;
      };
      const pending = trackers.createIssue(github, finding, { fetchImpl: readback, onCreated });
      await assert.rejects(pending, error => {
        assert.equal(error.status, 403);
        assert.equal(error.safeToRetry, undefined);
        return true;
      });
      assert.equal(created, '7');
    },
  );
});

describe('Feature: Jira false-positive closure requires a transition to a Done status', () => {
  const jira = {
    provider: 'jira',
    kind: 'tracker',
    name: 'Jira fixture',
    baseUrl: 'https://example.atlassian.net',
    username: 'security@example.test',
    project: 'SEC',
    closeTransitionId: '31',
    token: 'fixture-token',
  };
  const openIssue = () =>
    Response.json({
      key: 'SEC-4',
      fields: { summary: 'Fixture', status: { name: 'Open', statusCategory: { key: 'new' } } },
    });
  const toCategory = (id, key) => [{ id, to: { statusCategory: { key } } }];

  for (const [label, transitions] of [
    ['leads to an in-progress status', toCategory('31', 'indeterminate')],
    ['is not available', toCategory('41', 'done')],
  ]) {
    it(
      `Scenario: Given the configured transition ${label}, when closeIssue runs, ` +
        'then it refuses before any transition POST',
      async () => {
        const requests = [];
        const fetchImpl = async (url, options) => {
          requests.push({ url, method: options.method });
          if (url.endsWith('/transitions')) return Response.json({ transitions });
          return openIssue();
        };
        let acknowledged = false;
        const onClosed = () => {
          acknowledged = true;
        };
        const connection = trackers.validateConnection(jira);
        const pending = trackers.closeIssue(connection, 'SEC-4', 'note', { fetchImpl, onClosed });
        await assert.rejects(pending, error => {
          assert.equal(error.status, 409);
          assert.match(error.message, /must be available and lead to a Done status/);
          return true;
        });
        assert.equal(
          requests.some(item => item.method === 'POST'),
          false,
        );
        assert.equal(acknowledged, false);
      },
    );
  }

  it(
    'Scenario: Given no close transition is configured, when closeIssue runs, ' +
      'then it refuses without reading transitions',
    async () => {
      const requests = [];
      const fetchImpl = async url => {
        requests.push(url);
        return openIssue();
      };
      const connection = trackers.validateConnection({ ...jira, closeTransitionId: '' });
      await assert.rejects(
        trackers.closeIssue(connection, 'SEC-4', 'note', { fetchImpl }),
        error => {
          assert.equal(error.status, 409);
          assert.match(error.message, /Configure the Jira false-positive close transition ID/);
          return true;
        },
      );
      assert.equal(
        requests.some(url => url.endsWith('/transitions')),
        false,
      );
    },
  );
});

describe('Feature: Parameter Store reads run the AWS CLI without a shell', () => {
  const name = '/threatlint/snow/client-id';
  const arn = 'arn:aws:ssm:us-west-2:123456789012:parameter/threatlint/client';
  const options = { profile: null, region: 'us-west-2' };

  it(
    'Scenario: Given valid references, when readParameters runs, then aws gets an argv array ' +
      'with fixed options and values map by name or ARN',
    async () => {
      awsCalls.length = 0;
      const parameters = [
        { Name: name, Value: 'fixture-id' },
        { Name: '/threatlint/client', ARN: arn, Value: 'fixture-secret' },
      ];
      awsReply = async () => ({ stdout: JSON.stringify({ Parameters: parameters }), stderr: '' });
      const values = await sn.readParameters([name, arn], {
        profile: 'appsec',
        region: 'us-west-2',
      });
      assert.deepEqual(values, { [name]: 'fixture-id', [arn]: 'fixture-secret' });
      assert.equal(awsCalls.length, 1);
      assert.equal(awsCalls[0].file, 'aws');
      assert.deepEqual(awsCalls[0].args, [
        'ssm',
        'get-parameters',
        '--names',
        name,
        arn,
        '--with-decryption',
        '--region',
        'us-west-2',
        '--output',
        'json',
        '--profile',
        'appsec',
      ]);
      assert.deepEqual(awsCalls[0].options, {
        timeout: 60_000,
        maxBuffer: 1024 * 1024,
        windowsHide: true,
      });
    },
  );

  it(
    'Scenario: Given the AWS CLI fails, when readParameters runs, ' +
      'then a missing CLI is 503 and any other failure is 403 without its output',
    async () => {
      awsReply = async () => {
        throw Object.assign(new Error('spawn aws ENOENT'), { code: 'ENOENT' });
      };
      await assert.rejects(
        sn.readParameters([name], options),
        error => error.status === 503 && /AWS CLI is not installed/.test(error.message),
      );
      awsReply = async () => {
        const failure = { code: 255, stderr: 'fixture-private-stderr' };
        throw Object.assign(new Error('Command failed'), failure);
      };
      await assert.rejects(sn.readParameters([name], options), error => {
        assert.equal(error.status, 403);
        assert.equal(error.message.includes('fixture-private-stderr'), false);
        return true;
      });
    },
  );

  it(
    'Scenario: Given the shared reference corpus, when servicenow and aws-parameters validate ' +
      'it, then both accept and refuse the same values',
    async t => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-aws-parity-'));
      const manager = createAwsParameters({
        directory: dir,
        env: {},
        cli: async () => ({ code: 0, stdout: '{}' }),
        readParameters: async () => ({}),
      });
      t.after(() => {
        manager.close();
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
      });
      awsReply = async () => ({ stdout: JSON.stringify({ Parameters: [] }), stderr: '' });
      const blank = Object.fromEntries(FIELDS.map(field => [field.key, '']));
      const pick = ({ profile = 'appsec', region = 'us-west-2', parameter = name }) => ({
        profile,
        region,
        parameter,
      });
      const snow = input => {
        const { profile, region, parameter } = pick(input);
        return sn.readParameters([parameter], { profile, region }).then(
          () => true,
          () => false,
        );
      };
      const workbench = input => {
        const { profile, region, parameter } = pick(input);
        const parameters = { ...blank, [FIELDS[0].key]: parameter };
        try {
          manager.save({ profile, region, autoLoad: false, parameters });
          return true;
        } catch {
          return false;
        }
      };
      const cases = [
        ...CORPUS.names.accept.map(parameter => [{ parameter }, true]),
        ...CORPUS.names.reject.map(parameter => [{ parameter }, false]),
        ...CORPUS.profiles.accept.map(profile => [{ profile }, true]),
        ...CORPUS.profiles.reject.map(profile => [{ profile }, false]),
        ...CORPUS.regions.accept.map(region => [{ region }, true]),
        ...CORPUS.regions.reject.map(region => [{ region }, false]),
        // Python refuses these too (see tests/test_parameter_store_invariants.py).
        ...CORPUS.nonAscii.names.map(parameter => [{ parameter }, false]),
        ...CORPUS.nonAscii.profiles.map(profile => [{ profile }, false]),
        ...CORPUS.nonAscii.regions.map(region => [{ region }, false]),
      ];
      for (const [input, accepted] of cases) {
        assert.equal(await snow(input), accepted, `servicenow ${JSON.stringify(input)}`);
        // An empty binding means "not configured" in Settings, so only servicenow refuses it.
        if (input.parameter === '') continue;
        assert.equal(workbench(input), accepted, `aws-parameters ${JSON.stringify(input)}`);
      }
    },
  );
});

describe('Feature: the Semgrep preflight asks the installed CLI for its version', () => {
  it(
    'Scenario: Given semgrep prints a version, when semgrepVersion runs, then it calls ' +
      'semgrep --version without metrics and returns the first line',
    async () => {
      awsCalls.length = 0;
      awsReply = async () => ({ stdout: '1.99.0\nsecond line\n', stderr: '' });
      assert.equal(await sn.semgrepVersion(), '1.99.0');
      assert.equal(awsCalls.length, 1);
      const [{ file, args, options }] = awsCalls;
      assert.equal(file, 'semgrep');
      assert.deepEqual(args, ['--version']);
      const { env, ...rest } = options;
      assert.deepEqual(rest, { timeout: 30_000, maxBuffer: 64 * 1024, windowsHide: true });
      assert.equal(env.SEMGREP_SEND_METRICS, 'off');
      assert.equal(env.THREATLINT_HOME, process.env.THREATLINT_HOME);
    },
  );

  it(
    'Scenario: Given semgrep fails or prints nothing, when semgrepVersion runs, ' +
      'then it returns null',
    async () => {
      awsReply = async () => {
        throw Object.assign(new Error('spawn semgrep ENOENT'), { code: 'ENOENT' });
      };
      assert.equal(await sn.semgrepVersion(), null);
      awsReply = async () => ({ stdout: '\n', stderr: '' });
      assert.equal(await sn.semgrepVersion(), null);
    },
  );
});

describe('Feature: the AWS parameters manager reads Parameter Store through the real reader by default', () => {
  it(
    'Scenario: Given saved references and no injected reader, when pull runs, then aws ' +
      'get-parameters runs with the saved profile and region and the value is applied',
    async t => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-aws-default-'));
      const env = {};
      const manager = createAwsParameters({
        directory: dir,
        env,
        cli: async () => ({ code: 0, stdout: '{}' }),
      });
      t.after(() => {
        manager.close();
        removeTree(dir);
      });
      const blank = Object.fromEntries(FIELDS.map(field => [field.key, '']));
      const reference = '/threatlint/fixture/client-id';
      manager.save({
        profile: 'work-sso',
        region: 'eu-west-1',
        autoLoad: false,
        parameters: { ...blank, THREATLINT_SNOW_CLIENT_ID: reference },
      });
      awsCalls.length = 0;
      awsReply = async () => ({
        stdout: JSON.stringify({ Parameters: [{ Name: reference, Value: 'fixture-loaded-id' }] }),
        stderr: '',
      });

      const view = await manager.pull();

      assert.equal(view.state, 'ready');
      assert.equal(env.THREATLINT_SNOW_CLIENT_ID, 'fixture-loaded-id');
      assert.equal(awsCalls.length, 1);
      assert.equal(awsCalls[0].file, 'aws');
      assert.deepEqual(awsCalls[0].args, [
        'ssm',
        'get-parameters',
        '--names',
        reference,
        '--with-decryption',
        '--region',
        'eu-west-1',
        '--output',
        'json',
        '--profile',
        'work-sso',
      ]);
    },
  );
});

describe('Feature: the Semgrep token falls back to Parameter Store through the real reader', () => {
  it(
    'Scenario: Given no environment, native or saved Semgrep token and a configured parameter, ' +
      'when semgrepToken runs, then aws get-parameters reads that parameter with the profile',
    async t => {
      const names = [
        'SEMGREP_APP_TOKEN',
        'SEMGREP_SETTINGS_FILE',
        'XDG_CONFIG_HOME',
        'THREATLINT_SEMGREP_TOKEN_PARAMETER',
      ];
      const saved = Object.fromEntries(names.map(name => [name, process.env[name]]));
      t.after(() => {
        for (const name of names)
          if (saved[name] === undefined) delete process.env[name];
          else process.env[name] = saved[name];
      });
      delete process.env.SEMGREP_APP_TOKEN;
      delete process.env.XDG_CONFIG_HOME;
      process.env.SEMGREP_SETTINGS_FILE = path.join(home, 'no-semgrep-settings.yml');
      const reference = '/threatlint/fixture/semgrep-token';
      process.env.THREATLINT_SEMGREP_TOKEN_PARAMETER = reference;
      awsCalls.length = 0;
      awsReply = async () => ({
        stdout: JSON.stringify({
          Parameters: [{ Name: reference, Value: 'fixture-semgrep-token' }],
        }),
        stderr: '',
      });
      const { semgrepToken } = require('../lib/semgrep-cloud.cjs');

      assert.equal(await semgrepToken({ profile: 'work-sso' }), 'fixture-semgrep-token');

      assert.equal(awsCalls.length, 1);
      assert.equal(awsCalls[0].file, 'aws');
      const { args } = awsCalls[0];
      assert.deepEqual(args.slice(0, 5), [
        'ssm',
        'get-parameters',
        '--names',
        reference,
        '--with-decryption',
      ]);
      assert.deepEqual(args.slice(-2), ['--profile', 'work-sso']);
    },
  );
});
