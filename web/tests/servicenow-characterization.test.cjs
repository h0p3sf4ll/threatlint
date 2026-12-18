'use strict';

/**
 * Feature: ServiceNow behaviour that the split of servicenow.cjs must keep exactly.
 *
 * Characterization scenarios for branches no other test reached: what resolveAvit reports from
 * the state ServiceNow stored, how a review ticket's table is found, and when the attachment list
 * stops a replacement. Every request goes to a synthetic instance through an injected fetch, and no
 * CLI can run.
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
});

const ISST = 'ISST0000077';
const TASK_ID = 'e'.repeat(32);
const ISST_TABLE = 'sn_si_task';
const review = (() => {
  const dir = fs.mkdtempSync(path.join(home, 'review-'));
  const mdPath = path.join(dir, 'review.md');
  fs.writeFileSync(mdPath, '# Synthetic review\n');
  return { mdPath };
})();

/** A ticket instance: `routes` answers single tables by name (a function of the URL), the rest are defaults. */
function ticketInstance(calls, routes = {}) {
  return async (url, options = {}) => {
    const { pathname } = new URL(url);
    calls.push({ url, pathname, method: options.method || 'GET' });
    if (url.endsWith('/oauth_token.do')) return reply({ access_token: 'fixture-token' });
    const table = pathname.startsWith('/api/now/table/') ? pathname.slice(15) : pathname;
    if (routes[table]) return routes[table](url);
    if (pathname === '/api/now/attachment/file') return reply({ result: { sys_id: UPLOADED } });
    if (pathname === '/api/now/attachment') return reply({ result: [] });
    throw new Error(`unexpected ${options.method || 'GET'} ${url}`);
  };
}

const ticketRow = (number, sysId, concrete) =>
  reply({
    result: [
      {
        sys_id: { value: sysId },
        number: { value: number, display_value: number },
        ...(concrete ? { sys_class_name: { value: concrete, display_value: concrete } } : {}),
      },
    ],
  });
const forbidden = () => reply({}, { status: 403 });
const attach = (calls, number = ISST) =>
  sn.attachReview(CREDS, number, review, { fetchImpl: ticketInstance(calls.list, calls.routes) });

describe('Feature: a review ticket is attached to its concrete ServiceNow table', () => {
  it('Scenario: Given the task record names its concrete class, when a review is attached to an ISST, then that table is read and receives the file', async () => {
    const calls = {
      list: [],
      routes: {
        task: () => ticketRow(ISST, TASK_ID, ISST_TABLE),
        [ISST_TABLE]: () => ticketRow(ISST, TASK_ID),
      },
    };
    const result = await attach(calls);
    assert.equal(result.action, 'attached');
    assert.equal(result.url, `${INSTANCE}/nav_to.do?uri=${ISST_TABLE}.do?sys_id=${TASK_ID}`);
    const upload = calls.list.find(call => call.pathname === '/api/now/attachment/file');
    assert.equal(new URL(upload.url).searchParams.get('table_name'), ISST_TABLE);
    assert.equal(
      calls.list.some(call => call.pathname.endsWith('/sys_db_object')),
      false,
    );
  });

  for (const configured of ['task', 'Not-A-Table']) {
    it(`Scenario: Given THREATLINT_SNOW_ISST_TABLE is ${configured}, when a review is attached to an ISST, then it is refused before any record is read`, async () => {
      process.env.THREATLINT_SNOW_ISST_TABLE = configured;
      try {
        const calls = { list: [], routes: {} };
        await assert.rejects(attach(calls), error => {
          assert.equal(
            error.message,
            `Could not upload the report to ${ISST}: THREATLINT_SNOW_ISST_TABLE does not name a concrete ISST table. Set it to the concrete ISST table name, or remove it, then retry.`,
          );
          assert.equal(error.status, 400);
          assert.deepEqual([error.step, error.record], ['table', ISST]);
          return true;
        });
        assert.deepEqual(
          calls.list.map(call => call.pathname),
          ['/oauth_token.do'],
        );
      } finally {
        delete process.env.THREATLINT_SNOW_ISST_TABLE;
      }
    });
  }

  it('Scenario: Given an unreadable task and two Information Security task tables, when a review is attached to an ISST, then it is refused with 409', async () => {
    const tables = [
      { name: { value: 'sn_si_task' }, label: { value: 'Information Security Task' } },
      { name: { value: 'u_infosec_task' }, label: { value: 'Information Security Task (custom)' } },
      { name: { value: 'sn_si_incident' }, label: { value: 'Information Security Incident' } },
    ];
    const calls = {
      list: [],
      routes: { task: forbidden, sys_db_object: () => reply({ result: tables }) },
    };
    await assert.rejects(attach(calls), error => {
      assert.equal(
        error.message,
        `Could not upload the report to ${ISST}: several Information Security task tables are available (sn_si_task, u_infosec_task), so the table that holds the record is ambiguous. Set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table, then retry.`,
      );
      assert.equal(error.status, 409);
      assert.deepEqual([error.step, error.record], ['table', ISST]);
      return true;
    });
  });

  it('Scenario: Given the task and the table list are both forbidden, when a review is attached to an ISST, then the table could not be determined and the refused task read is named with its status', async () => {
    const calls = { list: [], routes: { task: forbidden, sys_db_object: forbidden } };
    await assert.rejects(attach(calls), error => {
      assert.equal(
        error.message,
        `Could not upload the report to ${ISST}: no single Information Security task table could be found, and ServiceNow refused to read ${ISST} from the task table (HTTP 403). Give the integration account read access to the task table, or set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table, then retry.`,
      );
      assert.equal(error.status, 404);
      assert.deepEqual([error.step, error.record, error.upstreamStatus], ['table', ISST, 403]);
      return true;
    });
  });

  for (const [label, metadata] of [
    ['forbidden', forbidden],
    ['empty', () => reply({ result: [] })],
  ])
    it(`Scenario: Given a readable task table without the ISST and a ${label} table list, when a review is attached, then the record is reported missing or hidden, not the table undeterminable`, async () => {
      const calls = {
        list: [],
        routes: { task: () => reply({ result: [] }), sys_db_object: metadata },
      };
      await assert.rejects(attach(calls), error => {
        assert.equal(
          error.message,
          `Could not upload the report to ${ISST}: no record ${ISST} exists in the task table, or the integration account cannot see it (the lookup returned no rows). Check the number; if it is right, ask the ServiceNow admin for read access to the record.`,
        );
        assert.equal(error.status, 404);
        assert.equal(error.code, 'review_ticket_unreadable');
        assert.deepEqual(
          [error.step, error.record, error.upstreamStatus],
          ['lookup', ISST, undefined],
        );
        return true;
      });
      assert.equal(
        calls.list.some(call => call.pathname.startsWith('/api/now/attachment')),
        false,
      );
    });

  it('Scenario: Given the task record is a plain task and no table is listed, when a review is attached to an ISST, then the remedy is to configure the ISST table', async () => {
    const calls = {
      list: [],
      routes: { task: () => ticketRow(ISST, TASK_ID, 'task'), sys_db_object: forbidden },
    };
    await assert.rejects(attach(calls), error => {
      assert.equal(
        error.message,
        `Could not upload the report to ${ISST}: ServiceNow stores ${ISST} as a plain task and lists no single Information Security task table, so its ISST table could not be determined. Set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table, then retry.`,
      );
      assert.deepEqual([error.status, error.step], [404, 'table']);
      return true;
    });
  });

  it('Scenario: Given the task and the ISST record disagree on the sys_id, when a review is attached, then it is refused with 502 and nothing is uploaded', async () => {
    const calls = {
      list: [],
      routes: {
        task: () => ticketRow(ISST, TASK_ID, ISST_TABLE),
        [ISST_TABLE]: () => ticketRow(ISST, 'f'.repeat(32)),
      },
    };
    await assert.rejects(attach(calls), error => {
      assert.equal(
        error.message,
        `Could not upload the report to ${ISST}: the task and ISST record identities do not match. Check the record in ServiceNow, or set THREATLINT_SNOW_ISST_TABLE to the concrete ISST table, then retry.`,
      );
      assert.equal(error.status, 502);
      assert.equal(error.step, 'lookup');
      return true;
    });
    assert.equal(
      calls.list.some(call => call.pathname.startsWith('/api/now/attachment')),
      false,
    );
  });
});

const SCTASK = 'SCTASK0000099';
const SCTASK_ID = '1'.repeat(32);
/** attachReview against one SCTASK whose attachment list is `list(url)`. */
function attachWithList(calls, list) {
  return sn.attachReview(CREDS, SCTASK, review, {
    fetchImpl: ticketInstance(calls, {
      sc_task: () => ticketRow(SCTASK, SCTASK_ID),
      '/api/now/attachment': list,
    }),
  });
}
const uploads = calls => calls.filter(call => call.pathname === '/api/now/attachment/file');

describe('Feature: an unreadable attachment list stops the report replacement', () => {
  for (const [label, result] of [
    ['is not a list', { rows: 1 }],
    ['has a row without a file name', [{ sys_id: { value: '2'.repeat(32) } }]],
  ]) {
    it(`Scenario: Given the attachment list ${label}, when a review is attached, then it fails with 502 and uploads nothing`, async () => {
      const calls = [];
      await assert.rejects(
        attachWithList(calls, () => reply({ result })),
        error => {
          assert.equal(
            error.message,
            `Could not upload the report to ${SCTASK}: ServiceNow did not return a readable attachment list for the record, so no new report was uploaded. Check the record's attachments in ServiceNow, then retry.`,
          );
          assert.equal(error.status, 502);
          assert.deepEqual([error.step, error.record], ['list', SCTASK]);
          return true;
        },
      );
      assert.deepEqual(uploads(calls), []);
    });
  }

  it('Scenario: Given an earlier report listed against another record, when a review is attached, then it fails with 502 and uploads nothing', async () => {
    const calls = [];
    const earlier = {
      sys_id: { value: '3'.repeat(32) },
      file_name: { value: `${SCTASK}-threatlint-review-${'a'.repeat(20)}.md` },
      table_name: { value: 'sc_task' },
      table_sys_id: { value: '4'.repeat(32) },
    };
    await assert.rejects(
      attachWithList(calls, () => reply({ result: [earlier] })),
      error => {
        assert.equal(
          error.message,
          `Could not upload the report to ${SCTASK}: ServiceNow listed a previous Threatlint report that it did not identify as attached to this record, so no new report was uploaded. Check the record's attachments in ServiceNow, then retry.`,
        );
        assert.equal(error.status, 502);
        assert.equal(error.step, 'list');
        return true;
      },
    );
    assert.deepEqual(uploads(calls), []);
    assert.equal(
      calls.some(call => call.method === 'DELETE'),
      false,
    );
  });

  it('Scenario: Given more than 2,000 attachment rows, when a review is attached, then it stops at the review limit and uploads nothing', async () => {
    const calls = [];
    const page = Array.from({ length: 200 }, (_, index) => ({
      sys_id: { value: index.toString(16).padStart(32, '5') },
      file_name: { value: `${SCTASK}-threatlint-notes-${index}.txt` },
    }));
    await assert.rejects(
      attachWithList(calls, () => reply({ result: page })),
      error => {
        assert.equal(
          error.message,
          `Could not upload the report to ${SCTASK}: the record's attachment list exceeded the review limit of 2,000 files, so no new report was uploaded. Delete old Threatlint reports from the record, then retry.`,
        );
        assert.equal(error.status, 502);
        assert.equal(error.step, 'list');
        return true;
      },
    );
    const offsets = calls
      .filter(call => call.pathname === '/api/now/attachment')
      .map(call => new URL(call.url).searchParams.get('sysparm_offset'));
    assert.deepEqual(
      offsets,
      Array.from({ length: 10 }, (_, index) => String(index * 200)),
    );
    assert.deepEqual(uploads(calls), []);
  });
});

const LIMIT = 8 * 1024 * 1024;
const SCOPE = { type: 'avits', avits: [AVIT] };
/** A metrics read whose AVIT page is `page`; the token reply is `token`. */
const metricsWith = (calls, page, token = { access_token: 'fixture-token' }) =>
  sn.fetchAvitMetrics(CREDS, {
    scope: SCOPE,
    now: Date.parse('2026-06-01T00:00:00Z'),
    fetchImpl: async url => {
      calls.push(url);
      return url.endsWith('/oauth_token.do') ? reply(token) : page();
    },
  });
const tooLarge = error => {
  assert.equal(error.message, 'ServiceNow AVIT metrics page is too large');
  assert.equal(error.status, 502);
  return true;
};

describe('Feature: the ServiceNow transport bounds token and page replies', () => {
  it('Scenario: Given a token reply without an access token, when AVITs are read, then it fails with 502 before any table request', async () => {
    const calls = [];
    await assert.rejects(
      metricsWith(calls, () => assert.fail('no page is read'), { token_type: 'Bearer' }),
      error => {
        assert.equal(
          error.message,
          'ServiceNow did not issue an access token (client-credentials grant may be disabled)',
        );
        assert.equal(error.status, 502);
        return true;
      },
    );
    assert.deepEqual(calls, [`${INSTANCE}/oauth_token.do`]);
  });

  it('Scenario: Given a page that announces a body over 8 MiB, when metrics are read, then it is too large and the body is never read', async () => {
    const page = () => ({
      ok: true,
      status: 200,
      headers: { get: name => (name === 'content-length' ? String(LIMIT + 1) : null) },
      json: async () => assert.fail('the body is not read'),
      text: async () => assert.fail('the body is not read'),
    });
    await assert.rejects(metricsWith([], page), tooLarge);
  });

  it('Scenario: Given a page that offers only text, when metrics are read, then a body over 8 MiB is too large and a small one is parsed', async () => {
    const textPage = body => () => ({
      ok: true,
      status: 200,
      headers: { get: name => (name === 'x-total-count' ? '1' : null) },
      json: async () => assert.fail('json() is not used when text() exists'),
      text: async () => body,
    });
    await assert.rejects(metricsWith([], textPage('x'.repeat(LIMIT + 1))), tooLarge);
    const row = {
      sys_id: { value: SYS_ID },
      number: { value: AVIT, display_value: AVIT },
      sys_created_on: { value: '2026-01-01 00:00:00' },
    };
    const synced = await metricsWith([], textPage(JSON.stringify({ result: [row] })));
    assert.deepEqual(
      synced.items.map(item => item.id),
      [AVIT],
    );
  });
});

describe('Feature: each metrics scope query keeps its own total', () => {
  it('Scenario: Given 120 AVIT numbers whose chunks report totals of 50, 50 and 20, when metrics are synced, then every AVIT is kept', async () => {
    const numbers = Array.from({ length: 120 }, (_, index) => `AVIT${7000000 + index}`);
    const totals = [];
    const synced = await sn.fetchAvitMetrics(CREDS, {
      scope: { type: 'avits', avits: numbers },
      now: Date.parse('2026-06-01T00:00:00Z'),
      fetchImpl: async url => {
        if (url.endsWith('/oauth_token.do')) return reply({ access_token: 'fixture-token' });
        const chunk = new URL(url).searchParams
          .get('sysparm_query')
          .split('^')[0]
          .replace(/^numberIN/, '')
          .split(',');
        totals.push(chunk.length);
        const rows = chunk.map(number => ({
          sys_id: { value: (numbers.indexOf(number) + 1).toString(16).padStart(32, '0') },
          number: { value: number, display_value: number },
          sys_created_on: { value: '2026-01-01 00:00:00' },
        }));
        return reply({ result: rows }, { headers: { 'x-total-count': String(chunk.length) } });
      },
    });
    assert.deepEqual(totals, [50, 50, 20]);
    assert.deepEqual(
      synced.items.map(item => item.id),
      numbers,
    );
  });
});
