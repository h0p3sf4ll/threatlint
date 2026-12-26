'use strict';

/**
 * Feature: what loading a Workbench module costs, and what it must keep doing.
 *
 * Every scenario that loads a module runs it in a fresh child process with a decoy home, so the
 * module cache, the default Workbench and the state directory belong to that scenario alone.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const WEB = path.resolve(__dirname, '..');

/** Prints which SDK families are in require.cache. Child code; used inside template strings. */
const HEAVY = `
  const heavy = () => {
    const files = Object.keys(require.cache).map(file => file.split(String.fromCharCode(92)).join('/'));
    const has = needle => files.some(file => file.includes('/node_modules/' + needle));
    return { anthropic: has('@anthropic-ai/'), mcp: has('@modelcontextprotocol/'), zod: has('zod/') };
  };
`;

/**
 * Runs `code` with `node -e` from web/ and returns the last JSON line it prints. The child gets a
 * decoy HOME and USERPROFILE, and a SHELL that names a file that does not exist in the decoy folder,
 * so that outside node --test the Workbench never starts the developer's login shell to read PATH:
 * the probe fails to start and no program runs. The child-process guard allows that one path for
 * the child and no other. Test and state variables are removed unless the scenario sets them
 * through `env(decoy)`.
 */
function runChild(t, code, env = () => ({})) {
  const decoy = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-lazy-'));
  t.after(() => fs.rmSync(decoy, { recursive: true, force: true, maxRetries: 10 }));
  const shell = path.join(decoy, 'no-login-shell');
  require('./helpers/no-child-process.cjs').permit([shell]);
  const childEnv = { ...process.env, HOME: decoy, USERPROFILE: decoy, SHELL: shell };
  for (const name of ['NODE_TEST_CONTEXT', 'THREATLINT_HOME', 'THREATLINT_STATE_DIR']) {
    delete childEnv[name];
  }
  Object.assign(childEnv, env(decoy));
  const child = spawnSync(process.execPath, ['-e', code], {
    cwd: WEB,
    env: childEnv,
    encoding: 'utf8',
    timeout: 60_000,
  });
  assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
  return { decoy, seen: JSON.parse(child.stdout.trim().split('\n').at(-1)) };
}

/** A node --test-like child: the default Workbench keeps its state in memory. */
const inMemory = decoy => ({
  NODE_TEST_CONTEXT: 'child-v8',
  THREATLINT_HOME: path.join(decoy, 'config'),
  THREATLINT_STATE_DIR: path.join(decoy, 'state'),
});

/** A script outside node --test: the default Workbench keeps its state in THREATLINT_STATE_DIR. */
const onDisk = decoy => ({
  THREATLINT_HOME: path.join(decoy, 'config'),
  THREATLINT_STATE_DIR: path.join(decoy, 'state'),
});

const EXPORTS = {
  './server.js': [
    ['app', 'function'],
    ['server', 'object'],
    ['wss', 'object'],
    ['store', 'object'],
    ['close', 'function'],
    ['scanImports', 'object'],
    ['securityScanner', 'object'],
    ['intelligence', 'object'],
    ['reviewSets', 'object'],
    ['generateReport', 'function'],
    ['createMcpServer', 'function'],
    ['enableLaunchTokens', 'function'],
    ['enableStdioMcp', 'function'],
    ['working', 'function'],
    ['createWorkbench', 'function'],
    ['buildUserMessage', 'function'],
    ['validateAttachment', 'function'],
    ['localRequest', 'function'],
  ],
  './lib/providers.cjs': [
    ['runClaude', 'function'],
    ['runOpenAi', 'function'],
    ['runResponses', 'function'],
    ['validateBaseUrl', 'function'],
    ['modelServerFetch', 'function'],
    ['openAiTurn', 'function'],
    ['responsesTurn', 'function'],
    ['TOOL_SCHEMAS', 'object'],
    ['executeInspectionCalls', 'function'],
  ],
  './lib/mcp.cjs': [
    ['createMcpServer', 'function'],
    ['registerMcpRoutes', 'function'],
    ['MAX_REQUEST_BYTES', 'number'],
    ['MAX_RESULT_BYTES', 'number'],
  ],
  './lib/pipeline.cjs': [
    ['createPipeline', 'function'],
    ['runModel', 'function'],
    ['providerRequest', 'function'],
    ['plannedSettings', 'function'],
    ['runSettings', 'function'],
    ['validateAttachment', 'function'],
    ['buildUserMessage', 'function'],
    ['redact', 'function'],
    ['redactSecrets', 'function'],
    ['TICKET_TRACKERS', 'object'],
    ['ticketReferences', 'function'],
    ['fetchTickets', 'function'],
  ],
  './lib/servicenow.cjs': [
    ['access', 'function'],
    ['AVIT_TABLE', 'string'],
    ['reportFamily', 'function'],
    ['AVIT_PATTERN', 'object'],
    ['isCodeSecurity', 'function'],
    ['SEMGREP_AGENTS', 'object'],
    ['SEMGREP_INSTALL', 'string'],
    ['parseAvitNumbers', 'function'],
    ['parseReviewTicket', 'function'],
    ['validateInstanceUrl', 'function'],
    ['validateCredentials', 'function'],
    ['attachReview', 'function'],
    ['readParameters', 'function'],
    ['fetchAvits', 'function'],
    ['resolveAvit', 'function'],
    ['avitsMarkdown', 'function'],
    ['loadAvitAttachment', 'function'],
    ['semgrepVersion', 'function'],
    ['fetchAvitMetrics', 'function'],
    ['validateMetricsScope', 'function'],
    ['fetchAvitAggregate', 'function'],
    ['fetchAvitPage', 'function'],
    ['fetchAvitContextValues', 'function'],
    ['validateAggregateFilters', 'function'],
    ['aggregateQuery', 'function'],
    ['aggregateColumns', 'function'],
    ['METRICS_PAGE_SIZE', 'number'],
    ['AVIT_QUERY_CHUNK', 'number'],
    ['METRICS_CREATION_LAG_MS', 'number'],
    ['CLOSING_COMMENT', 'string'],
    ['TRUE_POSITIVE_COMMENT', 'string'],
    ['UNREADABLE', 'string'],
  ],
  './lib/scan-import.cjs': [
    ['createScanImports', 'function'],
    ['reviewSemgrepAvit', 'function'],
    ['parseScanReport', 'function'],
    ['readReport', 'function'],
    ['parseXml', 'function'],
    ['detect', 'function'],
    ['decodeUpload', 'function'],
    ['extract', 'function'],
    ['redactHttp', 'function'],
    ['redactText', 'function'],
    ['describeSecret', 'function'],
    ['parseVerdicts', 'function'],
    ['triage', 'function'],
    ['reportMarkdown', 'function'],
    ['reportTitle', 'function'],
    ['parseAvitMapping', 'function'],
    ['avitTargets', 'function'],
    ['parseReferenceMapping', 'function'],
    ['groupTargets', 'function'],
    ['MAX_UPLOAD', 'number'],
    ['NOT_TRIAGED', 'string'],
    ['ScanImportError', 'function'],
  ],
  './lib/avit-batch.cjs': [
    ['createAvitBatch', 'function'],
    ['avitExecution', 'function'],
    ['redactSecrets', 'function'],
    ['resolveOutcome', 'function'],
    ['outcomeActions', 'function'],
    ['terminalResult', 'function'],
    ['parseBatchInput', 'function'],
    ['planBatch', 'function'],
    ['errorOf', 'function'],
    ['avitRecordUrl', 'function'],
    ['runCli', 'function'],
    ['setupStatus', 'function'],
    ['pythonPath', 'function'],
    ['python', 'function'],
  ],
};

describe('Feature: Workbench modules keep their exports', () => {
  for (const [specifier, expected] of Object.entries(EXPORTS)) {
    it(`Scenario: Given a fresh process, when ${specifier} is required, then its export names, order and value types are unchanged`, t => {
      const { seen } = runChild(
        t,
        `
          const loaded = require(${JSON.stringify(specifier)});
          const entries = Object.entries(loaded).map(([name, value]) => [name, typeof value]);
          console.log(JSON.stringify(entries));
          process.exit(0);
        `,
        inMemory,
      );
      assert.deepEqual(seen, expected);
    });
  }

  it('Scenario: Given a fresh process, when mcp.cjs is required, then its request and result limits are unchanged', t => {
    const { seen } = runChild(
      t,
      `
        const { MAX_REQUEST_BYTES, MAX_RESULT_BYTES } = require('./lib/mcp.cjs');
        console.log(JSON.stringify({ MAX_REQUEST_BYTES, MAX_RESULT_BYTES }));
      `,
    );
    assert.deepEqual(seen, { MAX_REQUEST_BYTES: 37748736, MAX_RESULT_BYTES: 2097152 });
  });
});

/** Which SDK families requiring each module puts in require.cache. */
const LOADS = {
  './server.js': { anthropic: false, mcp: false, zod: false },
  './lib/providers.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/pipeline.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/chat.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/scan-import.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/scan-import/jobs.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/model-discovery.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/model-preferences.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/model-providers.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/model-route.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/model-catalog.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/effort.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/mcp.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/agents.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/tools.cjs': { anthropic: false, mcp: false, zod: false },
  './lib/servicenow.cjs': { anthropic: false, mcp: false, zod: false },
};

describe('Feature: which SDKs loading a Workbench module pulls in', () => {
  for (const [specifier, expected] of Object.entries(LOADS)) {
    const loaded = Object.entries(expected)
      .filter(([, value]) => value)
      .map(([name]) => name);
    it(`Scenario: Given a fresh process, when ${specifier} is required, then the SDKs loaded are: ${loaded.join(', ') || 'none'}`, t => {
      const { seen } = runChild(
        t,
        `${HEAVY}
          require(${JSON.stringify(specifier)});
          console.log(JSON.stringify(heavy()));
          process.exit(0);
        `,
        inMemory,
      );
      assert.deepEqual(seen, expected);
    });
  }

  it('Scenario: Given a fresh process, when the SDK specifiers are resolved from web/lib, then each resolves without being loaded', t => {
    const { seen } = runChild(
      t,
      `${HEAVY}
        const paths = [require('node:path').join(process.cwd(), 'lib')];
        const specifiers = [
          '@anthropic-ai/sdk',
          '@modelcontextprotocol/sdk/server/mcp.js',
          '@modelcontextprotocol/sdk/server/streamableHttp.js',
          'zod',
        ];
        const resolved = specifiers.map(specifier => typeof require.resolve(specifier, { paths }));
        console.log(JSON.stringify({ resolved, heavy: heavy() }));
      `,
    );
    assert.deepEqual(seen.resolved, ['string', 'string', 'string', 'string']);
    assert.deepEqual(seen.heavy, { anthropic: false, mcp: false, zod: false });
  });
});

/** Child code: counts reads of sessions.json, then requires server.js. */
const COUNT_READS = `
  const fs = require('node:fs');
  const reads = [];
  const readFileSync = fs.readFileSync;
  fs.readFileSync = (file, ...rest) => {
    if (String(file).endsWith('sessions.json')) reads.push(String(file));
    return readFileSync(file, ...rest);
  };
`;

/** The Workbench modules that requiring servicenow.cjs loads today. It loads at start-up, so it may load fewer, never more. */
const SERVICENOW_LOADS = [
  'lib/atomic-file.cjs',
  'lib/finding-disposition.cjs',
  'lib/http.cjs',
  'lib/org-config.cjs',
  'lib/servicenow.cjs',
  'lib/threatlint-config.cjs',
];

describe('Feature: servicenow.cjs adds no module to Workbench start-up', () => {
  it('Scenario: Given a fresh process, when servicenow.cjs is required, then every Workbench module it loads is one it loaded before the split', t => {
    const { seen } = runChild(
      t,
      `
        require('./lib/servicenow.cjs');
        const web = process.cwd().split(String.fromCharCode(92)).join('/') + '/';
        const files = Object.keys(require.cache)
          .map(file => file.split(String.fromCharCode(92)).join('/'))
          .filter(file => file.startsWith(web) && !file.includes('/node_modules/'))
          .map(file => file.slice(web.length))
          .sort();
        console.log(JSON.stringify(files));
        process.exit(0);
      `,
      inMemory,
    );
    // Test tooling the suite preloads into every node child (the child-process guard and the
    // module it requires) is not a Workbench module.
    assert.deepEqual(
      seen.filter(file => !SERVICENOW_LOADS.includes(file) && !file.startsWith('tests/helpers/')),
      [],
    );
    assert.ok(seen.includes('lib/servicenow.cjs'));
  });
});

/** The modules that servicenow.cjs loads on the first call of one of its functions. */
const SERVICENOW_FAMILY = [
  'lib/parameter-store.cjs',
  'lib/semgrep-preflight.cjs',
  'lib/servicenow-attachments.cjs',
  'lib/servicenow-avit-import.cjs',
  'lib/servicenow-client.cjs',
  'lib/servicenow-credentials.cjs',
  'lib/servicenow-metrics.cjs',
  'lib/servicenow-queries.cjs',
  'lib/servicenow-records.cjs',
  'lib/servicenow-resolve.cjs',
];

/** Child code: which modules of the ServiceNow family are in require.cache. */
const FAMILY_LOADED = `
  const familyLoaded = () =>
    Object.keys(require.cache)
      .map(file => file.split(String.fromCharCode(92)).join('/'))
      .filter(file => ${JSON.stringify(SERVICENOW_FAMILY)}.some(name => file.endsWith('/' + name)))
      .map(file => 'lib/' + file.split('/lib/').pop())
      .sort();
`;

describe('Feature: the ServiceNow family loads on first use', () => {
  it('Scenario: Given a fresh process, when servicenow.cjs is required and a sync function is called, then only the modules behind that function load and its error is still thrown synchronously', t => {
    const { seen } = runChild(
      t,
      `${FAMILY_LOADED}
        const servicenow = require('./lib/servicenow.cjs');
        const before = familyLoaded();
        let message = null;
        try {
          servicenow.validateAggregateFilters({ bad: 1 });
        } catch (error) {
          message = error.message;
        }
        console.log(JSON.stringify({ before, message, after: familyLoaded() }));
        process.exit(0);
      `,
      inMemory,
    );
    assert.deepEqual(seen, {
      before: [],
      message: 'Unsupported AVIT filter: bad',
      after: [
        'lib/servicenow-client.cjs',
        'lib/servicenow-queries.cjs',
        'lib/servicenow-records.cjs',
      ],
    });
  });

  /**
   * For each family module that reads constants from servicenow.cjs: child code whose value needs one of
   * them, and that value. A module handed a partial facade reads undefined and fails it. The other four
   * family modules read nothing from servicenow.cjs. The child code sees `loaded`, `credentials` and
   * `fakeFetch`, a synthetic instance that answers every request without sending one.
   */
  const FACADE_PROBES = {
    // AVIT_QUERY_CHUNK: with an undefined size, chunked([1]) is [].
    'lib/servicenow-records.cjs': { code: 'loaded.chunked([1])', expected: [[1]] },
    // AVIT_PATTERN.
    'lib/servicenow-attachments.cjs': {
      code: "loaded.parseReviewTicket(' avit0000001 ')",
      expected: 'AVIT0000001',
    },
    // AVIT_TABLE.
    'lib/servicenow-avit-import.cjs': {
      code: "loaded.avitsMarkdown(credentials.instance, [], [], [], new Date(0)).split('\\n')[2]",
      expected: '- Source: https://example.service-now.com table `sn_vul_app_vulnerable_item`',
    },
    // METRICS_CREATION_LAG_MS and AVIT_PATTERN.
    'lib/servicenow-metrics.cjs': {
      code: "[loaded.metricsCutoff(60000).cutoff.toISOString(), loaded.validateMetricsScope({ type: 'avits', avits: 'avit0000001' }).avits]",
      expected: ['1970-01-01T00:00:00.000Z', ['AVIT0000001']],
    },
    // AVIT_TABLE, AVIT_PATTERN and METRICS_PAGE_SIZE.
    'lib/servicenow-queries.cjs': {
      code: '(await loaded.fetchAvitPage(credentials, { fetchImpl: fakeFetch })).items.map(item => item.url)',
      expected: [
        `https://example.service-now.com/nav_to.do?uri=sn_vul_app_vulnerable_item.do%3Fsys_id%3D${'a'.repeat(32)}`,
      ],
    },
    // AVIT_TABLE and TRUE_POSITIVE_COMMENT.
    'lib/servicenow-resolve.cjs': {
      code: "(({ note, url }) => [note, url])(await loaded.resolveAvit(credentials, 'AVIT0000001', { disposition: 'TRUE POSITIVE' }, { fetchImpl: fakeFetch }))",
      expected: [
        'True positive, see attached report.',
        `https://example.service-now.com/nav_to.do?uri=sn_vul_app_vulnerable_item.do?sys_id=${'a'.repeat(32)}`,
      ],
    },
  };
  const FAKE_INSTANCE = `
    const credentials = { instance: 'https://example.service-now.com', clientId: 'id', clientSecret: 'secret' };
    const fakeFetch = async (url, options = {}) => {
      const { pathname } = new URL(url);
      const body =
        pathname === '/oauth_token.do'
          ? { access_token: 'fixture-token' }
          : options.method === 'PATCH'
            ? { result: { state: '1', substate: '' } }
            : pathname === '/api/now/table/sn_vul_app_vulnerable_item'
              ? { result: [{ sys_id: 'a'.repeat(32), number: 'AVIT0000001' }] }
              : { result: [] };
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'x-total-count': '1' }),
        json: async () => body,
        text: async () => JSON.stringify(body),
      };
    };
  `;

  for (const name of SERVICENOW_FAMILY) {
    const probe = FACADE_PROBES[name];
    it(`Scenario: Given a fresh process, when ${name} is required before servicenow.cjs, then it loads and exports functions${probe ? ' and reads the constants it needs from the facade' : ''}`, t => {
      const { seen } = runChild(
        t,
        `${FAKE_INSTANCE}
          (async () => {
            const loaded = require(${JSON.stringify(`./${name}`)});
            const exported = Object.entries(loaded).map(([key, value]) => [key, typeof value]);
            const probe = ${probe ? probe.code : 'null'};
            console.log(JSON.stringify({ exported, probe }));
            process.exit(0);
          })();
        `,
        inMemory,
      );
      assert.ok(seen.exported.length > 0, `${name} exports something`);
      assert.ok(
        seen.exported.some(([, type]) => type === 'function'),
        `${name} exports a function`,
      );
      assert.deepEqual(seen.probe, probe ? probe.expected : null);
    });
  }
});

/**
 * Child code: a resolver hook that makes `globalThis.brokenModule` unresolvable with an error that
 * carries a drive or root path, node_modules and a require stack, as a real one does; `answer(work)`,
 * which sends `work` through handle() from http.cjs to a recording response; and `fakeFetch`, a
 * synthetic ServiceNow instance that answers every request without sending one.
 */
const BROKEN_LOAD_CHILD = `
  const Module = require('node:module');
  const fs = require('node:fs');
  const path = require('node:path');
  const NL = String.fromCharCode(10);
  const resolveFilename = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === globalThis.brokenModule) {
      const error = new Error(
        "Cannot find module '" + request + "'" + NL + 'Require stack:' + NL +
          '- ' + path.join(process.cwd(), 'lib', 'servicenow.cjs') + NL +
          '- ' + path.join(process.cwd(), 'node_modules', 'express', 'lib', 'router', 'index.js'),
      );
      error.code = 'MODULE_NOT_FOUND';
      throw error;
    }
    return resolveFilename.call(this, request, ...rest);
  };
  const { handle } = require('./lib/http.cjs');
  const answer = async work => {
    const res = {
      headersSent: false,
      statusCode: 0,
      text: '',
      status(code) { this.statusCode = code; return this; },
      json(body) { this.text = JSON.stringify(body); this.headersSent = true; return this; },
      end() { this.headersSent = true; return this; },
    };
    await handle(work)({}, res);
    return { status: res.statusCode, text: res.text };
  };
  const credentials = { instance: 'https://example.service-now.com', clientId: 'id', clientSecret: 'secret' };
  const fakeFetch = async (url, options = {}) => {
    const { pathname } = new URL(url);
    const body =
      pathname === '/oauth_token.do'
        ? { access_token: 'fixture-token' }
        : { result: [{ sys_id: 'a'.repeat(32), number: 'AVIT0000001' }] };
    return {
      ok: true,
      status: 200,
      headers: new Headers({ 'x-total-count': '1' }),
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
`;

const SERVICENOW_UNAVAILABLE =
  'ServiceNow support could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';
const PARAMETER_STORE_UNAVAILABLE =
  'Parameter Store support could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';
const REPORT_ATTACHMENT_UNAVAILABLE =
  'Report attachment support could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';

/** The answer is a 500 with exactly `message`, no code, and no path, package folder or require stack. */
function refusedWith(answer, message, cwd) {
  assert.equal(answer.status, 500);
  assert.deepEqual(JSON.parse(answer.text), { error: message });
  assert.doesNotMatch(answer.text, /Require stack|[A-Za-z]:[\\/]|\/web\/lib\/|node_modules/);
  assert.equal(answer.text.includes(cwd), false);
  assert.equal(answer.text.includes(JSON.stringify(cwd).slice(1, -1)), false);
}

describe('Feature: a ServiceNow module that cannot be loaded answers a fixed 500 that names no path', () => {
  it('Scenario: Given servicenow-records.cjs cannot be loaded, when the synchronous forwarder parseAvitNumbers is sent through handle() twice, then each answers 500 with the fixed sentence, and a call after the repair succeeds', t => {
    const { seen } = runChild(
      t,
      `${BROKEN_LOAD_CHILD}
        (async () => {
          globalThis.brokenModule = './servicenow-records.cjs';
          const servicenow = require('./lib/servicenow.cjs');
          const parse = () => servicenow.parseAvitNumbers('avit0000001');
          const failures = [await answer(parse), await answer(parse)];
          globalThis.brokenModule = null;
          const repaired = await answer(parse);
          console.log(JSON.stringify({ failures, repaired, cwd: process.cwd() }));
          process.exit(0);
        })();
      `,
      inMemory,
    );
    for (const failure of seen.failures) refusedWith(failure, SERVICENOW_UNAVAILABLE, seen.cwd);
    assert.deepEqual(seen.repaired, { status: 200, text: '["AVIT0000001"]' });
  });

  it('Scenario: Given servicenow-queries.cjs cannot be loaded, when the asynchronous forwarder fetchAvitPage is sent through handle() twice, then each answers 500 with the fixed sentence, and a call after the repair succeeds', t => {
    const { seen } = runChild(
      t,
      `${BROKEN_LOAD_CHILD}
        (async () => {
          globalThis.brokenModule = './servicenow-queries.cjs';
          const servicenow = require('./lib/servicenow.cjs');
          const page = () => servicenow.fetchAvitPage(credentials, { fetchImpl: fakeFetch });
          const failures = [await answer(page), await answer(page)];
          globalThis.brokenModule = null;
          const repaired = await answer(page);
          console.log(JSON.stringify({
            failures,
            repaired: [repaired.status, JSON.parse(repaired.text).items.map(item => item.number)],
            cwd: process.cwd(),
          }));
          process.exit(0);
        })();
      `,
      inMemory,
    );
    for (const failure of seen.failures) refusedWith(failure, SERVICENOW_UNAVAILABLE, seen.cwd);
    assert.deepEqual(seen.repaired, [200, ['AVIT0000001']]);
  });

  it('Scenario: Given parameter-store.cjs cannot be loaded and a configured Semgrep token parameter, when semgrepToken is sent through handle(), then it answers 500 with the fixed Parameter Store sentence, and a read after the repair reaches the reader', t => {
    const { seen } = runChild(
      t,
      `${BROKEN_LOAD_CHILD}
        (async () => {
          globalThis.brokenModule = './parameter-store.cjs';
          const { semgrepToken } = require('./lib/semgrep-cloud.cjs');
          const failure = await answer(() => semgrepToken());
          globalThis.brokenModule = null;
          require('./lib/parameter-store.cjs').readParameters = async names => ({ [names[0]]: 'fixture-token' });
          const repaired = await answer(() => semgrepToken());
          console.log(JSON.stringify({ failure, repaired, cwd: process.cwd() }));
          process.exit(0);
        })();
      `,
      decoy => ({
        ...inMemory(decoy),
        THREATLINT_SEMGREP_TOKEN_PARAMETER: '/fixture/semgrep-token',
        SEMGREP_APP_TOKEN: undefined,
        SEMGREP_SETTINGS_FILE: undefined,
        XDG_CONFIG_HOME: undefined,
      }),
    );
    refusedWith(seen.failure, PARAMETER_STORE_UNAVAILABLE, seen.cwd);
    assert.deepEqual(seen.repaired, { status: 200, text: '"fixture-token"' });
  });

  for (const broken of ['./report-document.cjs', './one-pager.cjs'])
    it(`Scenario: Given ${broken} cannot be loaded, when a PDF review is attached through the facade, then it answers 500 with the fixed attachment sentence before any ServiceNow request, and an attach after the repair gets past the load`, t => {
      const { seen } = runChild(
        t,
        `${BROKEN_LOAD_CHILD}
          (async () => {
            const directory = fs.mkdtempSync(path.join(process.env.THREATLINT_STATE_DIR + '-attach'));
            const report = { pdfPath: path.join(directory, 'review.pdf'), mdPath: path.join(directory, 'review.md') };
            fs.writeFileSync(report.pdfPath, '%PDF-fixture');
            fs.writeFileSync(report.mdPath, '# Review');
            const requests = [];
            const recordingFetch = async (url, options) => {
              requests.push(String(url));
              return fakeFetch(url, options);
            };
            globalThis.brokenModule = ${JSON.stringify(broken)};
            const servicenow = require('./lib/servicenow.cjs');
            const attach = () => servicenow.attachReview(credentials, 'AVIT0000001', report, { fetchImpl: recordingFetch });
            const failures = [await answer(attach), await answer(attach)];
            globalThis.brokenModule = null;
            const { HttpError } = require('./lib/http.cjs');
            require('./lib/one-pager.cjs').optionalAttachment = async () => {
              throw new HttpError('fixture: past the load', 418);
            };
            const repaired = await answer(attach);
            console.log(JSON.stringify({ failures, requests, repaired, cwd: process.cwd() }));
            process.exit(0);
          })();
        `,
        inMemory,
      );
      for (const failure of seen.failures)
        refusedWith(failure, REPORT_ATTACHMENT_UNAVAILABLE, seen.cwd);
      assert.deepEqual(seen.requests, []);
      // Past the load, the one-pager's own error answers, as the summary-render step of that record.
      // Its cause is not Python (one-pager.cjs failureKind), so the remedy names no Python.
      assert.deepEqual(seen.repaired, {
        status: 418,
        text: JSON.stringify({
          error:
            'Could not upload the report to AVIT0000001: the one-page summary could not be rendered, so nothing was uploaded (fixture: past the load). Check the saved report, then retry.',
          step: 'summary-render',
          record: 'AVIT0000001',
        }),
      });
    });
});

describe('Feature: requiring server.js builds the default Workbench (pinned as it is today)', () => {
  it('Scenario: Given a script outside node --test, when it only requires server.js, then the state directory is created', t => {
    const { decoy, seen } = runChild(
      t,
      `
        require('./server.js');
        console.log(JSON.stringify({ ok: true }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.equal(seen.ok, true);
    assert.equal(fs.existsSync(path.join(decoy, 'state')), true);
    assert.equal(fs.existsSync(path.join(decoy, '.threatlint')), false);
  });

  it('Scenario: Given saved session history, when a script only requires server.js, then sessions.json is read once', t => {
    const { seen } = runChild(
      t,
      `${COUNT_READS}
        const path = require('node:path');
        fs.mkdirSync(process.env.THREATLINT_STATE_DIR, { recursive: true });
        fs.writeFileSync(path.join(process.env.THREATLINT_STATE_DIR, 'sessions.json'), '[]');
        require('./server.js');
        console.log(JSON.stringify({ reads: reads.length }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.deepEqual(seen, { reads: 1 });
  });

  it('Scenario: Given a corrupt sessions.json, when a script requires server.js, then the require throws and the file is kept', t => {
    const { decoy, seen } = runChild(
      t,
      `
        const fs = require('node:fs');
        const path = require('node:path');
        fs.mkdirSync(process.env.THREATLINT_STATE_DIR, { recursive: true });
        fs.writeFileSync(path.join(process.env.THREATLINT_STATE_DIR, 'sessions.json'), '{corrupt');
        let message = null;
        try {
          require('./server.js');
        } catch (error) {
          message = error.message;
        }
        console.log(JSON.stringify({ message }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.match(seen.message, /^Session history could not be read; original data was preserved: /);
    const index = path.join(decoy, 'state', 'sessions.json');
    assert.equal(fs.readFileSync(index, 'utf8'), '{corrupt');
  });

  it('Scenario: Given the desktop start-up shape, when server.js is required and createWorkbench opens the same directory, then two stores read that directory', t => {
    const { seen } = runChild(
      t,
      `${COUNT_READS}
        const path = require('node:path');
        const directory = process.env.THREATLINT_STATE_DIR;
        fs.mkdirSync(directory, { recursive: true });
        fs.writeFileSync(path.join(directory, 'sessions.json'), '[]');
        const storeModule = require('./lib/store.cjs');
        const opened = [];
        const createStore = storeModule.createStore;
        storeModule.createStore = dir => {
          opened.push(dir);
          return createStore(dir);
        };
        const { createWorkbench } = require('./server.js');
        createWorkbench({ storageDir: directory });
        console.log(JSON.stringify({
          opened: opened.map(dir => dir === directory),
          reads: reads.length,
        }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.deepEqual(seen, { opened: [true, true], reads: 2 });
  });

  it('Scenario: Given server.js is required, when THREATLINT_STATE_DIR changes afterwards, then the default store keeps the directory it was built with', t => {
    const { decoy, seen } = runChild(
      t,
      `
        const path = require('node:path');
        const first = process.env.THREATLINT_STATE_DIR;
        const loaded = require('./server.js');
        process.env.THREATLINT_STATE_DIR = path.join(path.dirname(first), 'moved');
        console.log(JSON.stringify({ directory: loaded.store.directory }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.equal(fs.realpathSync(seen.directory), fs.realpathSync(path.join(decoy, 'state')));
    assert.equal(fs.existsSync(path.join(decoy, 'moved')), false);
  });

  it('Scenario: Given server.js is required, when its default exports are read twice, then they are the same objects and close stops that same server', t => {
    const { seen } = runChild(
      t,
      `
        const loaded = require('./server.js');
        const server = loaded.server;
        const store = loaded.store;
        server.listen(0, '127.0.0.1', async () => {
          const listening = loaded.server.listening;
          await loaded.close();
          console.log(JSON.stringify({
            sameServer: loaded.server === server,
            sameStore: loaded.store === store,
            listening,
            closed: !server.listening,
          }));
          process.exit(0);
        });
      `,
      inMemory,
    );
    assert.deepEqual(seen, { sameServer: true, sameStore: true, listening: true, closed: true });
  });
});

describe('Feature: runClaude honours cancellation before any provider work', () => {
  it('Scenario: Given an already-aborted signal, when runClaude is called, then it rejects with Cancelled, emits no event and sends no request', async t => {
    const { runClaude } = require('../lib/providers.cjs');
    const original = global.fetch;
    let requests = 0;
    global.fetch = async () => {
      requests++;
      throw new Error('no request may be sent');
    };
    t.after(() => {
      global.fetch = original;
    });
    const controller = new AbortController();
    controller.abort();
    const events = [];
    await assert.rejects(
      runClaude({
        systemPrompt: 'skills',
        userMessage: 'inspect',
        model: 'fixture',
        key: 'k-fixture',
        baseUrl: 'http://127.0.0.1:9/',
        onEvent: event => events.push(event),
        signal: controller.signal,
        execute: async () => '',
      }),
      { message: 'Cancelled' },
    );
    assert.deepEqual(events, []);
    assert.equal(requests, 0);
  });
});

/** Child code: a fetch stub that records requests and serves one short Anthropic Messages stream. */
const CLAUDE_FETCH = `
  const requests = [];
  const frames = [
    { type: 'message_start', message: { id: 'msg_pin', type: 'message', role: 'assistant', model: 'fixture', content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 0 } } },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: '# Report' } },
    { type: 'content_block_stop', index: 0 },
    { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: 1 } },
    { type: 'message_stop' },
  ];
  const newline = String.fromCharCode(10);
  const body = frames
    .map(frame => 'event: ' + frame.type + newline + 'data: ' + JSON.stringify(frame) + newline + newline)
    .join('');
  globalThis.fetch = async (url, init = {}) => {
    const headers = new Headers(init.headers);
    requests.push({
      url: String(url),
      redirect: init.redirect,
      apiKey: headers.get('x-api-key'),
      authorization: headers.get('authorization'),
      body: JSON.parse(init.body),
    });
    return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });
  };
  const claudeArgs = {
    systemPrompt: 'skills',
    userMessage: 'inspect',
    model: 'fixture',
    key: 'k-fixture',
    baseUrl: 'http://127.0.0.1:9',
    onEvent: () => {},
    execute: async () => '',
  };
`;

/** Child code: makes require('@anthropic-ai/sdk') fail the way a broken install does, with a path. */
const BREAK_ANTHROPIC = `
  const Module = require('node:module');
  const resolveFilename = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === '@anthropic-ai/sdk') {
      const error = new Error("Cannot find module '@anthropic-ai/sdk'" + String.fromCharCode(10) + 'Require stack:' + String.fromCharCode(10) + '- ' + __filename);
      error.code = 'MODULE_NOT_FOUND';
      throw error;
    }
    return resolveFilename.call(this, request, ...rest);
  };
`;

const MODEL_FAILED =
  'Model request failed. Check the model, credentials, region, and provider availability.';

describe('Feature: the Anthropic SDK loads on the first Claude run', () => {
  it('Scenario: Given providers.cjs is loaded, when the first runClaude completes against a stubbed stream, then the SDK is loaded and the request and result are unchanged', t => {
    const { seen } = runChild(
      t,
      `${HEAVY}${CLAUDE_FETCH}
        const { runClaude } = require('./lib/providers.cjs');
        const before = heavy().anthropic;
        runClaude(claudeArgs).then(text => {
          console.log(JSON.stringify({ before, after: heavy().anthropic, text, requests }));
        });
      `,
    );
    assert.equal(seen.before, false);
    assert.equal(seen.after, true);
    assert.equal(seen.text, '# Report');
    assert.equal(seen.requests.length, 1);
    const [request] = seen.requests;
    assert.equal(request.url, 'http://127.0.0.1:9/v1/messages');
    assert.equal(request.redirect, 'error');
    // SDK 1.x sends a direct API key as a bearer token; only the Bedrock route uses X-Api-Key.
    assert.equal(request.authorization, 'Bearer k-fixture');
    assert.equal(request.apiKey, null);
    assert.equal(request.body.model, 'fixture');
    assert.equal(request.body.max_tokens, 64000);
    assert.deepEqual(request.body.system, [
      { type: 'text', text: 'skills', cache_control: { type: 'ephemeral' } },
    ]);
    assert.equal(request.body.stream, true);
    assert.deepEqual(request.body.messages, [
      {
        role: 'user',
        content: [{ type: 'text', text: 'inspect', cache_control: { type: 'ephemeral' } }],
      },
    ]);
  });

  it('Scenario: Given the Anthropic SDK cannot be loaded, when runClaude is called twice, then each call rejects with the generic model message and no path or require stack', t => {
    const { seen } = runChild(
      t,
      `${BREAK_ANTHROPIC}${CLAUDE_FETCH}
        const { runClaude } = require('./lib/providers.cjs');
        const events = [];
        const attempt = () =>
          runClaude({ ...claudeArgs, onEvent: event => events.push(event) }).then(
            () => null,
            error => error.message,
          );
        (async () => {
          const messages = [await attempt(), await attempt()];
          console.log(JSON.stringify({ messages, events, requests: requests.length }));
        })();
      `,
    );
    assert.deepEqual(seen.messages, [MODEL_FAILED, MODEL_FAILED]);
    assert.deepEqual(seen.events, []);
    assert.equal(seen.requests, 0);
  });

  it('Scenario: Given an already-aborted signal and an SDK that cannot be loaded, when runClaude is called, then it rejects with Cancelled', t => {
    const { seen } = runChild(
      t,
      `${BREAK_ANTHROPIC}${CLAUDE_FETCH}
        const { runClaude } = require('./lib/providers.cjs');
        const controller = new AbortController();
        controller.abort();
        runClaude({ ...claudeArgs, signal: controller.signal }).then(
          () => console.log(JSON.stringify({ message: null })),
          error => console.log(JSON.stringify({ message: error.message })),
        );
      `,
    );
    assert.deepEqual(seen, { message: 'Cancelled' });
  });
});

/** Child code: makes require('./prompt-cache.cjs') fail the way a broken install does, with a path. */
const BREAK_PROMPT_CACHE = `
  const Module = require('node:module');
  const resolveFilename = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === './prompt-cache.cjs') {
      const error = new Error("Cannot find module './prompt-cache.cjs'" + String.fromCharCode(10) + 'Require stack:' + String.fromCharCode(10) + '- ' + __filename);
      error.code = 'MODULE_NOT_FOUND';
      throw error;
    }
    return resolveFilename.call(this, request, ...rest);
  };
`;

describe('Feature: the prompt-cache helpers load on the first Claude run', () => {
  it('Scenario: Given the prompt-cache helpers cannot be loaded, when runClaude is called twice, then each call rejects with the generic model message and no path or require stack, and no request is sent', t => {
    const { seen } = runChild(
      t,
      `${BREAK_PROMPT_CACHE}${CLAUDE_FETCH}
        const { runClaude } = require('./lib/providers.cjs');
        const events = [];
        const attempt = () =>
          runClaude({ ...claudeArgs, onEvent: event => events.push(event) }).then(
            () => null,
            error => error.message,
          );
        (async () => {
          const messages = [await attempt(), await attempt()];
          console.log(JSON.stringify({ messages, events, requests: requests.length }));
        })();
      `,
    );
    assert.deepEqual(seen.messages, [MODEL_FAILED, MODEL_FAILED]);
    assert.deepEqual(seen.events, []);
    assert.equal(seen.requests, 0);
  });
});

/**
 * Child code: an Express app with the MCP routes on loopback, plus `post(body)` and `initialize()`.
 * `globalThis.brokenModule` names one SDK specifier whose load fails, with a path, while it is set.
 */
const MCP_APP = `
  const Module = require('node:module');
  const resolveFilename = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === globalThis.brokenModule) {
      const error = new Error("Cannot find module '" + request + "'" + String.fromCharCode(10) + '- ' + __filename);
      error.code = 'MODULE_NOT_FOUND';
      throw error;
    }
    return resolveFilename.call(this, request, ...rest);
  };
  const express = require('express');
  const { registerMcpRoutes } = require('./lib/mcp.cjs');
  const app = express();
  app.use(express.json());
  registerMcpRoutes(app, {
    store: { sessions: new Map() },
    reports: { metadata: value => value, read: () => ({}) },
    intelligence: {},
  });
  const listener = app.listen(0, '127.0.0.1');
  // Print, then let the process end on its own: process.exit with fetch sockets open trips a libuv assertion on Windows.
  const finish = value => {
    console.log(JSON.stringify(value));
    listener.closeAllConnections();
    listener.close();
  };
  const url = () => 'http://127.0.0.1:' + listener.address().port + '/api/mcp';
  const post = body =>
    fetch(url(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify(body),
    });
  const initialize = () =>
    post({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'pin', version: '1' } },
    });
`;

describe('Feature: the MCP SDK and zod load on the first MCP request', () => {
  it('Scenario: Given the MCP routes, when GET /api/mcp is requested, then it answers 405 without loading the SDK, and the first initialize loads it and answers statelessly', t => {
    const { seen } = runChild(
      t,
      `${HEAVY}${MCP_APP}
        listener.once('listening', async () => {
          const get = await fetch(url());
          const refused = {
            status: get.status,
            allow: get.headers.get('allow'),
            body: await get.json(),
            heavy: heavy(),
          };
          const response = await initialize();
          const initialized = {
            status: response.status,
            session: response.headers.has('mcp-session-id'),
            name: (await response.json()).result.serverInfo.name,
            heavy: heavy(),
          };
          finish({ refused, initialized });
        });
      `,
    );
    assert.deepEqual(seen.refused, {
      status: 405,
      allow: 'POST',
      body: {
        jsonrpc: '2.0',
        error: { code: -32000, message: 'Use Streamable HTTP POST; this endpoint is stateless.' },
        id: null,
      },
      heavy: { anthropic: false, mcp: false, zod: false },
    });
    assert.deepEqual(seen.initialized, {
      status: 200,
      session: false,
      name: 'threatlint',
      heavy: { anthropic: false, mcp: true, zod: true },
    });
  });

  for (const broken of [
    '@modelcontextprotocol/sdk/server/mcp.js',
    '@modelcontextprotocol/sdk/server/streamableHttp.js',
    'zod',
  ]) {
    it(`Scenario: Given ${broken} cannot be loaded, when nine MCP requests are posted in turn, then each gets the MCP 500 body, none is refused as busy, and a request after the repair succeeds`, t => {
      const { seen } = runChild(
        t,
        `${MCP_APP}
          globalThis.brokenModule = ${JSON.stringify(broken)};
          listener.once('listening', async () => {
            const failures = [];
            for (let index = 0; index < 9; index++) {
              const response = await initialize();
              failures.push({ status: response.status, body: await response.json() });
            }
            globalThis.brokenModule = null;
            const repaired = (await initialize()).status;
            finish({ failures, repaired });
          });
        `,
      );
      assert.deepEqual(
        seen.failures,
        Array.from({ length: 9 }, () => ({
          status: 500,
          body: { error: 'MCP request could not complete' },
        })),
      );
      assert.equal(seen.repaired, 200);
    });
  }
});

/** The scan-import modules that load only when an upload or its job needs them. */
const SCAN_IMPORT_STAGES = [
  'lib/abap-checks.cjs',
  'lib/scan-import-pdf.cjs',
  'lib/scan-import.cjs',
  'lib/scan-import/intake.cjs',
  'lib/scan-import/model-triage.cjs',
  'lib/scan-import/parse-code-findings.cjs',
  'lib/scan-import/parse-dast-mobile.cjs',
  'lib/scan-import/record-upload.cjs',
  'lib/scan-import/report-markdown.cjs',
  'lib/scan-import/write-back.cjs',
];

/**
 * Child code: which scan-import modules are loaded, an import runner on a private store, a
 * recognised upload, and a resolver hook that refuses globalThis.brokenModule with an error that
 * carries a path and a require stack.
 */
const SCAN_IMPORT_CHILD = `
  const Module = require('node:module');
  const resolveFilename = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === globalThis.brokenModule) {
      const error = new Error("Cannot find module '" + request + "'" + String.fromCharCode(10) + 'Require stack:' + String.fromCharCode(10) + '- ' + __filename);
      error.code = 'MODULE_NOT_FOUND';
      throw error;
    }
    return resolveFilename.call(this, request, ...rest);
  };
  const fs = require('node:fs');
  const path = require('node:path');
  const web = process.cwd().split(String.fromCharCode(92)).join('/') + '/';
  const scanModules = () =>
    Object.keys(require.cache)
      .map(file => file.split(String.fromCharCode(92)).join('/'))
      .filter(file => file.startsWith(web))
      .map(file => file.slice(web.length))
      .filter(file => file.startsWith('lib/scan-import') || file === 'lib/abap-checks.cjs')
      .sort();
  const invicti = fs.readFileSync(path.join('tests', 'fixtures', 'scan-import', 'invicti.json'));
  const runner = () => {
    const { createStore } = require('./lib/store.cjs');
    const { createScanImports } = require('./lib/scan-import/jobs.cjs');
    const root = process.env.THREATLINT_STATE_DIR + '-imports';
    const reports = { save: async () => ({ id: 'report-1', pdfPath: null }), find: () => null, metadata: () => null };
    const events = [];
    const imports = createScanImports({ store: createStore(root), reports });
    imports.subscribe(event => events.push(event));
    return { imports, events, index: path.join(root, 'scan-imports.json') };
  };
  const outcome = promise => promise.then(() => null, error => ({ status: error.status, message: error.message }));
`;

const STAGE_UNAVAILABLE = {
  status: 500,
  message:
    'The scan import could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.',
};

describe('Feature: the scan-import stages load on first use', () => {
  it('Scenario: Given a fresh process, when server.js builds its default Workbench, then the job store, the vocabulary and redaction are loaded and no stage is', t => {
    const { seen } = runChild(
      t,
      `${SCAN_IMPORT_CHILD}
        require('./server.js');
        console.log(JSON.stringify(scanModules()));
        process.exit(0);
      `,
      inMemory,
    );
    assert.deepEqual(seen, [
      'lib/scan-import/jobs.cjs',
      'lib/scan-import/redaction.cjs',
      'lib/scan-import/vocabulary.cjs',
    ]);
  });

  it('Scenario: Given scan-imports.json holds a ServiceNow upload that was still running, when the job store is created, then the upload is failed as interrupted and no stage has loaded', t => {
    const { seen } = runChild(
      t,
      `${SCAN_IMPORT_CHILD}
        const root = process.env.THREATLINT_STATE_DIR + '-imports';
        fs.mkdirSync(root, { recursive: true });
        fs.writeFileSync(path.join(root, 'scan-imports.json'), JSON.stringify([{
          id: 'import-1', status: 'done', number: 'ISST0012345', createdAt: 1,
          upload: { trigger: 'auto', state: 'uploading', records: [{ number: 'ISST0012345', state: 'uploading' }],
            message: '', attempts: 1, startedAt: 1, finishedAt: null },
        }]));
        const { imports } = runner();
        const upload = imports.get('import-1').upload;
        console.log(JSON.stringify({ state: upload.state, message: upload.message, modules: scanModules() }));
        process.exit(0);
      `,
      onDisk,
    );
    assert.equal(seen.state, 'failed');
    assert.equal(
      seen.message,
      'Interrupted: the Workbench restarted before the upload finished. Retry the upload.',
    );
    assert.deepEqual(
      SCAN_IMPORT_STAGES.filter(file => seen.modules.includes(file)),
      [],
    );
  });

  it('Scenario: Given the job store, when an unrecognised upload is refused, then intake and both parser modules have loaded and write-back, triage and the report have not', t => {
    const { seen } = runChild(
      t,
      `${SCAN_IMPORT_CHILD}
        const { imports } = runner();
        imports.create({ filename: 'x.json', content: Buffer.from('garbage') }).catch(() => {
          console.log(JSON.stringify(scanModules()));
          process.exit(0);
        });
      `,
      onDisk,
    );
    assert.deepEqual(
      SCAN_IMPORT_STAGES.filter(file => seen.includes(file)),
      [
        'lib/abap-checks.cjs',
        'lib/scan-import-pdf.cjs',
        'lib/scan-import/intake.cjs',
        'lib/scan-import/parse-code-findings.cjs',
        'lib/scan-import/parse-dast-mobile.cjs',
      ],
    );
  });

  it('Scenario: Given the job store, when a recognised upload finishes, then write-back, triage and the report have loaded too and the facade has not', t => {
    const { seen } = runChild(
      t,
      `${SCAN_IMPORT_CHILD}
        const { imports } = runner();
        (async () => {
          const created = await imports.create({ filename: 'invicti.json', content: invicti });
          await created.done;
          console.log(JSON.stringify({ status: imports.get(created.job.id).status, modules: scanModules() }));
          process.exit(0);
        })();
      `,
      onDisk,
    );
    assert.equal(seen.status, 'done');
    assert.deepEqual(
      SCAN_IMPORT_STAGES.filter(file => seen.modules.includes(file)),
      SCAN_IMPORT_STAGES.filter(file => file !== 'lib/scan-import.cjs'),
    );
  });

  for (const broken of ['./intake.cjs', './write-back.cjs'])
    it(`Scenario: Given ${broken} cannot be loaded, when two uploads are created, then each is refused with the generic message and no path or require stack, and an upload after the repair finishes`, t => {
      const { seen } = runChild(
        t,
        `${SCAN_IMPORT_CHILD}
        const { imports } = runner();
        globalThis.brokenModule = ${JSON.stringify(broken)};
        (async () => {
          const upload = () => imports.create({ filename: 'invicti.json', content: invicti });
          const failures = [await outcome(upload()), await outcome(upload())];
          globalThis.brokenModule = null;
          const created = await upload();
          await created.done;
          console.log(JSON.stringify({ failures, repaired: imports.get(created.job.id).status, jobs: imports.list().length }));
          process.exit(0);
        })();
      `,
        onDisk,
      );
      assert.deepEqual(seen.failures, [STAGE_UNAVAILABLE, STAGE_UNAVAILABLE]);
      assert.equal(seen.repaired, 'done');
      assert.equal(seen.jobs, 1, 'a refused upload records no job');
    });

  for (const broken of ['./model-triage.cjs', './report-markdown.cjs'])
    it(`Scenario: Given ${broken} cannot be loaded, when an upload runs, then the job ends in error with the generic message in the job, its event and scan-imports.json, and no path or require stack`, t => {
      const { seen } = runChild(
        t,
        `${SCAN_IMPORT_CHILD}
          const { imports, events, index } = runner();
          globalThis.brokenModule = ${JSON.stringify(broken)};
          (async () => {
            const created = await imports.create({ filename: 'invicti.json', content: invicti });
            await created.done;
            const job = imports.get(created.job.id);
            const last = events.at(-1);
            const stored = fs.readFileSync(index, 'utf8');
            const persisted = JSON.parse(stored).find(item => item.id === job.id);
            console.log(JSON.stringify({
              status: job.status,
              error: job.error,
              event: [last.status, last.scanImport.error],
              persisted: [persisted.status, persisted.error],
              text: stored + JSON.stringify(events),
            }));
            process.exit(0);
          })();
        `,
        onDisk,
      );
      assert.equal(seen.status, 'error');
      assert.equal(seen.error, STAGE_UNAVAILABLE.message);
      assert.deepEqual(seen.event, ['error', STAGE_UNAVAILABLE.message]);
      assert.deepEqual(seen.persisted, ['error', STAGE_UNAVAILABLE.message]);
      assert.doesNotMatch(seen.text, /Cannot find module|Require stack/);
    });
});

/**
 * Child code: a Workbench on a private store whose write-back.cjs cannot be loaded (jobs.cjs asks for
 * './write-back.cjs', the triage routes for '../scan-import/write-back.cjs'). The refusal carries a drive
 * or root path, node_modules and a require stack, as a real one does. scan-imports.json already holds a
 * finished import, so no upload loads write-back first. The one-page summary CLI is replaced, and every
 * ServiceNow request goes to a synthetic instance whose AVIT is a code-scanner finding.
 */
const WRITE_BACK_BROKEN_CHILD = `
  const Module = require('node:module');
  const fs = require('node:fs');
  const path = require('node:path');
  const NL = String.fromCharCode(10);
  const resolveFilename = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request.endsWith('/write-back.cjs')) {
      const error = new Error(
        "Cannot find module '" + request + "'" + NL + 'Require stack:' + NL +
          '- ' + path.join(process.cwd(), 'lib', 'scan-import', 'jobs.cjs') + NL +
          '- ' + path.join(process.cwd(), 'node_modules', 'express', 'lib', 'router', 'index.js'),
      );
      error.code = 'MODULE_NOT_FOUND';
      throw error;
    }
    return resolveFilename.call(this, request, ...rest);
  };
  const storage = process.env.THREATLINT_STATE_DIR + '-write-back';
  fs.mkdirSync(path.join(storage, 'repo'), { recursive: true });
  fs.writeFileSync(
    path.join(storage, 'scan-imports.json'),
    JSON.stringify([{
      id: 'import-1', execution: {}, status: 'done', source: 'invicti', format: 'json',
      filename: 'invicti.json', title: 'Invicti import', target: '',
      counts: { total: 0, tp: 0, fp: 0, unverified: 0 }, findings: [], reportId: null,
      sessionId: null, workspaceId: null, avit: 'AVIT0042599', model: null, warning: null,
      detail: 'Report saved', servicenow: null, scanners: {}, createdAt: 1, updatedAt: 1,
    }]),
  );
  require('./lib/python-cli.cjs').runCli = async args => {
    fs.writeFileSync(args[2], '%PDF-one-pager');
    return { code: 0, stdout: '', stderr: '' };
  };
  const requests = [];
  const fakeFetch = async (url, options = {}) => {
    requests.push({ url: String(url), method: options.method || 'GET' });
    const { pathname } = new URL(url);
    const body =
      pathname === '/oauth_token.do'
        ? { access_token: 'fixture-token' }
        : pathname === '/api/now/table/sn_vul_app_vulnerable_item' && !options.method
          ? { result: [{
              sys_id: { value: 'a'.repeat(32) },
              number: { value: 'AVIT000000000010001' },
              u_scm_tool: { display_value: 'ADO' },
              u_repository: { display_value: 'web' },
            }] }
          : null;
    if (!body) throw new Error('unexpected ' + (options.method || 'GET') + ' ' + url);
    return { ok: true, status: 200, json: async () => body };
  };
  const { createWorkbench } = require('./server.js');
  const { convertToPdf } = require('./tests/helpers/pdf.cjs');
  const credentials = { instance: 'https://example.service-now.com', clientId: 'id', clientSecret: 'secret' };
  const started = async () => {
    const instance = createWorkbench({ storageDir: storage, integrations: { convertToPdf, fetchImpl: fakeFetch } });
    await new Promise(resolve => instance.server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + instance.server.address().port;
    const post = async (route, body) => {
      const response = await fetch(base + route, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      return { status: response.status, text: await response.text() };
    };
    return { instance, post };
  };
`;

describe('Feature: a write-back that cannot be loaded refuses every post with the generic message', () => {
  /** The answer is the generic 500, and its body names no path, package folder or require stack. */
  function refusedGenerically(answer, cwd) {
    assert.equal(answer.status, STAGE_UNAVAILABLE.status);
    assert.deepEqual(JSON.parse(answer.text), { error: STAGE_UNAVAILABLE.message });
    assert.doesNotMatch(answer.text, /[A-Za-z]:[\\/]|node_modules|Require stack/);
    assert.equal(answer.text.includes(cwd), false);
  }

  it('Scenario: Given write-back.cjs cannot be loaded and a finished import, when a confirmed ServiceNow post is sent, then it answers 500 with the generic message and no path, node_modules or require stack', t => {
    const { seen } = runChild(
      t,
      `${WRITE_BACK_BROKEN_CHILD}
        (async () => {
          const { post } = await started();
          const answer = await post('/api/scan-import/import-1/servicenow', { confirm: true, servicenow: credentials });
          console.log(JSON.stringify({ answer, requests, cwd: process.cwd() }));
          process.exit(0);
        })();
      `,
      inMemory,
    );
    refusedGenerically(seen.answer, seen.cwd);
    assert.deepEqual(seen.requests, []);
  });

  it('Scenario: Given write-back.cjs cannot be loaded, when an unknown import id is posted, then the 500 for the missing stage answers before the 404 for the missing import', t => {
    const { seen } = runChild(
      t,
      `${WRITE_BACK_BROKEN_CHILD}
        (async () => {
          const { post } = await started();
          const answer = await post('/api/scan-import/no-such-import/servicenow', { confirm: true });
          console.log(JSON.stringify({ answer, cwd: process.cwd() }));
          process.exit(0);
        })();
      `,
      inMemory,
    );
    refusedGenerically(seen.answer, seen.cwd);
  });

  it('Scenario: Given write-back.cjs cannot be loaded, when a code-scanner AVIT that needs the Semgrep review is closed as a false positive, then it answers 500 with the generic message and ServiceNow saw no PATCH and no attachment request', t => {
    const report = [
      '# FP Review',
      '',
      '## TIER 2 — DETAILED FINDINGS',
      '',
      '#### [FR-001] — Escaped template output flagged as XSS',
      '**Original finding**: AVIT000000000010001; xss.direct-response-write; src/routes/view.js:42',
      '**Disposition**: FALSE POSITIVE',
      '**Severity**: LOW',
      '**Confidence**: CONFIRMED',
      '**Evidence**: src/routes/view.js:42 — escaped',
      '**Verified Safe Behavior**: The template escapes this value for the HTML text context on every path.',
      '',
    ].join('\n');
    const { seen } = runChild(
      t,
      `${WRITE_BACK_BROKEN_CHILD}
        (async () => {
          const { instance, post } = await started();
          const sessionId = instance.store.create(path.join(storage, 'repo'));
          const saved = await instance.generateReport('appsec-findings-reviewer', ${JSON.stringify(report)}, sessionId);
          const answer = await post('/api/servicenow/close-false-positive', {
            reportId: saved.id,
            findingId: 'FR-001',
            servicenow: credentials,
          });
          console.log(JSON.stringify({ answer, requests, cwd: process.cwd() }));
          process.exit(0);
        })();
      `,
      inMemory,
    );
    refusedGenerically(seen.answer, seen.cwd);
    assert.deepEqual(
      seen.requests.map(({ url, method }) => `${method} ${new URL(url).pathname}`),
      ['POST /oauth_token.do', 'GET /api/now/table/sn_vul_app_vulnerable_item'],
    );
    assert.equal(
      seen.requests.some(({ url, method }) => method === 'PATCH' || url.includes('/attachment')),
      false,
    );
  });
});

/**
 * Child code: which AVIT modules are loaded, a batch on a private store whose CLI fails every fetch
 * (so a review ends before any model call), and the same resolver hook as the scan-import child.
 */
const AVIT_CHILD = `
  const Module = require('node:module');
  const resolveFilename = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === globalThis.brokenModule) {
      const error = new Error("Cannot find module '" + request + "'" + String.fromCharCode(10) + 'Require stack:' + String.fromCharCode(10) + '- ' + __filename);
      error.code = 'MODULE_NOT_FOUND';
      throw error;
    }
    return resolveFilename.call(this, request, ...rest);
  };
  const fs = require('node:fs');
  const web = process.cwd().split(String.fromCharCode(92)).join('/') + '/';
  const AVIT = ['lib/avit-batch.cjs', 'lib/avit-review.cjs', 'lib/avit-review-policy.cjs', 'lib/checkout-redaction.cjs', 'lib/python-cli.cjs'];
  const avitModules = () =>
    Object.keys(require.cache)
      .map(file => file.split(String.fromCharCode(92)).join('/'))
      .filter(file => file.startsWith(web))
      .map(file => file.slice(web.length))
      .filter(file => AVIT.includes(file))
      .sort();
  const batchRunner = () => {
    const { createAvitBatch } = require('./lib/avit-batch.cjs');
    const { createStore } = require('./lib/store.cjs');
    const store = createStore(process.env.THREATLINT_STATE_DIR + '-avit');
    const calls = [];
    const events = [];
    const threatlintCli = async args => {
      calls.push(args[0] === 'setup' ? 'setup' : args[1]);
      return args[0] === 'setup'
        ? { code: 0, stdout: '[]', stderr: '' }
        : { code: 1, stdout: '', stderr: 'ERROR: synthetic fetch failure' };
    };
    const batch = createAvitBatch({
      store,
      reports: {},
      override: async () => '',
      integrations: {
        threatlintCli,
        semgrepVersion: async () => null,
        keepAwake: () => () => {},
        removeAvitTemporaryDirectory: (work, options) => fs.promises.rm(work, options),
      },
    });
    const run = avits =>
      batch
        .run({ provider: 'lmstudio', model: 'fixture', avits }, event => events.push(event), new AbortController())
        .then(() => null, error => ({ status: error.status, message: error.message }));
    const items = () => events.filter(event => event.type === 'avit_item');
    return { run, calls, items };
  };
`;

const REVIEW_UNAVAILABLE = {
  status: 500,
  message:
    'The AVIT review could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.',
};

describe('Feature: the single-AVIT review loads with the first AVIT run', () => {
  it('Scenario: Given a fresh process, when server.js builds its default Workbench, then the AVIT queue, the launcher, redaction and the review policy are loaded and the review is not', t => {
    const { seen } = runChild(
      t,
      `${AVIT_CHILD}
        require('./server.js');
        console.log(JSON.stringify(avitModules()));
        process.exit(0);
      `,
      inMemory,
    );
    assert.deepEqual(seen, [
      'lib/avit-batch.cjs',
      'lib/avit-review-policy.cjs',
      'lib/checkout-redaction.cjs',
      'lib/python-cli.cjs',
    ]);
  });

  it('Scenario: Given a bad AVIT list, when a batch runs, then it is refused with today’s message before the review loads or any CLI call', t => {
    const { seen } = runChild(
      t,
      `${AVIT_CHILD}
        const { run, calls, items } = batchRunner();
        (async () => {
          const failure = await run('BAD');
          console.log(JSON.stringify({ failure, calls, items: items().length, loaded: avitModules().includes('lib/avit-review.cjs') }));
          process.exit(0);
        })();
      `,
      inMemory,
    );
    assert.equal(seen.failure.status, 400);
    assert.match(
      seen.failure.message,
      /^Not an AVIT, SCTASK, ISST, or RITM number: BAD \(expected /,
    );
    assert.deepEqual(seen.calls, []);
    assert.equal(seen.items, 0);
    assert.equal(seen.loaded, false);
  });

  it('Scenario: Given a valid AVIT list, when a batch runs, then the review loads and the AVIT is reviewed', t => {
    const { seen } = runChild(
      t,
      `${AVIT_CHILD}
        const { run, items } = batchRunner();
        (async () => {
          const failure = await run('AVIT0000001');
          const done = items().find(event => event.done);
          console.log(JSON.stringify({ failure, done: [done.stage, done.detail], loaded: avitModules() }));
          process.exit(0);
        })();
      `,
      inMemory,
    );
    assert.equal(seen.failure, null);
    assert.deepEqual(seen.done, ['error', 'synthetic fetch failure']);
    assert.ok(seen.loaded.includes('lib/avit-review.cjs'));
  });

  it('Scenario: Given avit-review.cjs cannot be loaded, when two batches run, then each fails with the generic message before any CLI call or item event, and a batch after the repair runs', t => {
    const { seen } = runChild(
      t,
      `${AVIT_CHILD}
        const { run, calls, items } = batchRunner();
        globalThis.brokenModule = './avit-review.cjs';
        (async () => {
          const failures = [await run('AVIT0000001'), await run('AVIT0000001')];
          const before = { calls: calls.slice(), items: items().length };
          globalThis.brokenModule = null;
          const repaired = await run('AVIT0000001');
          console.log(JSON.stringify({ failures, before, repaired, items: items().length }));
          process.exit(0);
        })();
      `,
      inMemory,
    );
    assert.deepEqual(seen.failures, [REVIEW_UNAVAILABLE, REVIEW_UNAVAILABLE]);
    assert.deepEqual(seen.before, { calls: [], items: 0 });
    assert.equal(seen.repaired, null);
    assert.ok(seen.items > 0);
  });
});
