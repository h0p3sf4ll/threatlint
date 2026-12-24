'use strict';

// Scan report import (scan-import.cjs and routes/scan-import.cjs): upload limits, what the job
// index keeps, model code excerpts, ABAP and SARIF intake, and the Semgrep AVIT CLI bridge.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-intake-import-'));
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const scan = require('../lib/scan-import.cjs');
const { detect, extract } = require('../lib/scan-import/intake.cjs');
const { parseAbapXlsx } = require('../lib/scan-import/parse-code-findings.cjs');
const { scanImportBodyParsers } = require('../lib/routes/scan-import.cjs');
const { parseReport } = require('../lib/reports.cjs');
const { makeZip } = require('./helpers/zip-fixture.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
// Stands in for the Python PDF export, so no interpreter is started.
const { convertToPdf } = require('./helpers/pdf.cjs');

after(() => {
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const FIXTURES = path.join(__dirname, 'fixtures', 'scan-import');
const fixture = name => fs.readFileSync(path.join(FIXTURES, name));
const AVIT = 'AVIT0042599';
const LIMIT_MESSAGE = 'The upload exceeds the 25 MB limit';
const WINDOWS_MODES = process.platform === 'win32' && 'file modes are not enforced on Windows';

function verdictReply(message, verdict) {
  const ids = [...new Set(message.match(/"id":"FR-\d{3}"/g) || [])].map(item => item.slice(6, -1));
  const verdicts = ids.map(id => ({ id, ...verdict }));
  return `\`\`\`json\n${JSON.stringify({ verdicts })}\n\`\`\``;
}

const CONFIRMED_TP = {
  disposition: 'TRUE POSITIVE',
  severity: 'HIGH',
  confidence: 'CONFIRMED',
  rationale: 'The reviewed evidence supports this verdict.',
  evidence: 'src/route.js:12 was inspected.',
};

function xlsx(rows, moreRows = '') {
  const ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"';
  const strings = [];
  const escape = value => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;');
  const cells = (row, r) =>
    row
      .map((value, c) => {
        strings.push(escape(value));
        return `<c r="${String.fromCharCode(65 + c)}${r + 1}" t="s"><v>${strings.length - 1}</v></c>`;
      })
      .join('');
  const body = rows.map((row, r) => `<row r="${r + 1}">${cells(row, r)}</row>`).join('');
  const shared = strings.map(text => `<si><t>${text}</t></si>`).join('');
  return makeZip({
    '[Content_Types].xml': '<Types/>',
    'xl/workbook.xml': `<workbook ${ns}/>`,
    'xl/worksheets/sheet1.xml': `<worksheet ${ns}><sheetData>${body}${moreRows}</sheetData></worksheet>`,
    'xl/sharedStrings.xml': `<sst ${ns}>${shared}</sst>`,
  });
}
const ABAP_HEADER = ['Severity', 'Title', 'File Path', 'Line Number', 'Message'];

function sarif(driverName, results) {
  const run = { tool: { driver: { name: driverName, rules: [{ id: 'R1' }] } }, results };
  return Buffer.from(JSON.stringify({ version: '2.1.0', runs: [run] }));
}
const result = (text, extra = {}) => ({
  ruleId: 'R1',
  message: { text },
  locations: [
    {
      physicalLocation: { artifactLocation: { uri: 'a.abap' }, region: { startLine: 3 } },
    },
  ],
  ...extra,
});

describe('Feature: upload size limits', () => {
  it('Scenario: Given an upload one byte over 25 MB, when it is read, then it is refused with 413', async () => {
    const oversized = Buffer.alloc(scan.MAX_UPLOAD + 1, 0x20);
    await assert.rejects(
      scan.readReport(oversized),
      error => error.status === 413 && error.message === LIMIT_MESSAGE,
    );
    await assert.rejects(
      scan.readReport(Buffer.alloc(0)),
      error => error.status === 400 && error.message === 'The uploaded file is empty',
    );
  });

  it(
    'Scenario: Given the upload body parsers, when the body parser reports 413, ' +
      'then the route answers 413 with the limit message and passes other errors on',
    () => {
      const mounted = [];
      scanImportBodyParsers({ post: (route, ...handlers) => mounted.push({ route, handlers }) });
      assert.equal(mounted.length, 1);
      assert.equal(mounted[0].route, '/api/scan-import');
      const { handlers } = mounted[0];
      const errorHandlers = handlers.filter(handler => handler.length === 4);
      assert.equal(errorHandlers.length, 1, 'one error handler answers body-parser failures');
      const [tooLarge] = errorHandlers;
      const handOff = handlers.at(-1);
      const sent = {};
      const res = {
        status(code) {
          sent.status = code;
          return this;
        },
        json(body) {
          sent.body = body;
        },
      };
      tooLarge({ status: 413 }, {}, res, () => assert.fail('a 413 is answered here'));
      assert.deepEqual(sent, { status: 413, body: { error: LIMIT_MESSAGE } });
      const other = new Error('bad json');
      let forwarded;
      tooLarge(other, {}, {}, error => {
        forwarded = error;
      });
      assert.equal(forwarded, other);
      let next;
      handOff({}, {}, value => {
        next = value;
      });
      assert.equal(next, 'route', 'the upload then continues to the import route');
    },
  );
});

describe('Feature: the scan-import job index', () => {
  async function importWithEvidence(t) {
    const prompts = [];
    const harness = await startWorkbench(t, {
      integrations: { convertToPdf },
      runProvider: async args => {
        prompts.push(args.userMessage);
        return verdictReply(args.userMessage, CONFIRMED_TP);
      },
    });
    const report = JSON.parse(fixture('invicti.json'));
    // About 90 KB that no parser reads: a copy of the upload in any encoding would be visible.
    report.uploadOnlyMarker = 'UPLOAD-ONLY-MARKER-7f3a'.repeat(4000);
    const created = await harness.api('/api/scan-import', {
      filename: 'invicti.json',
      content: Buffer.from(JSON.stringify(report)).toString('base64'),
      provider: 'lmstudio',
      model: 'fixture',
      supportingEvidence: 'SUPPORTING-ONLY-MARKER-91bd edge.conf:8 denies framing',
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    await harness.workbench.scanImports.idle();
    const job = (await harness.api(`/api/scan-import/${created.body.id}`)).body;
    assert.equal(job.status, 'done', job.error);
    return { harness, prompts, index: path.join(harness.storage, 'scan-imports.json') };
  }

  it(
    'Scenario: Given an import with supporting evidence, when it finishes, then the index ' +
      'keeps neither the upload nor the evidence the model was given',
    async t => {
      const writes = t.mock.method(fs, 'writeFileSync');
      const renames = t.mock.method(fs, 'renameSync');
      const { harness, prompts, index } = await importWithEvidence(t);
      const target = path.resolve(index);
      const written = writes.mock.calls.map(call => String(call.arguments[0]));
      assert.ok(
        !written.some(file => path.resolve(file) === target),
        'the index itself is never written in place',
      );
      const renamed = renames.mock.calls
        .map(call => call.arguments.map(String))
        .filter(([, to]) => path.resolve(to) === target);
      assert.ok(renamed.length >= 1, 'the index is only ever the target of a rename');
      for (const [from] of renamed) {
        assert.equal(path.dirname(path.resolve(from)), path.dirname(target));
        assert.match(path.basename(from), /^scan-imports\.json\..+\.tmp$/);
        assert.ok(written.some(file => path.resolve(file) === path.resolve(from)));
      }
      assert.ok(prompts.some(prompt => prompt.includes('SUPPORTING-ONLY-MARKER-91bd')));
      const stored = fs.readFileSync(index, 'utf8');
      assert.doesNotMatch(stored, /UPLOAD-ONLY-MARKER-7f3a/);
      assert.ok(stored.length < 50_000, `the index holds ${stored.length} characters`);
      assert.doesNotMatch(stored, /SUPPORTING-ONLY-MARKER-91bd/);
      assert.equal(JSON.parse(stored).length, 1);
      const leftovers = fs.readdirSync(harness.storage).filter(name => name.endsWith('.tmp'));
      assert.deepEqual(leftovers, [], 'no temporary index is left behind');
    },
  );

  it(
    'Scenario: Given a finished import on POSIX, when the index is written, ' +
      'then it is owner-only',
    { skip: WINDOWS_MODES },
    async t => {
      const { index } = await importWithEvidence(t);
      // Exact: each new temporary index is created with the open mode 0o600, then renamed.
      assert.equal(fs.statSync(index).mode & 0o777, 0o600);
    },
  );
});

describe('Feature: model code excerpts in the report', () => {
  const parsed = () => scan.parseScanReport(fixture('invicti.xml'));
  const excerpt = 'const password = "hunter2hunter2";\n~~~~\n#### [FR-999] — injected';
  const run = async (report, verdicts) =>
    scan.triage(report, {
      settings: { provider: 'lmstudio', model: 'stub' },
      emptyRepo: os.tmpdir(),
      override: async () => JSON.stringify({ verdicts }),
    });

  it(
    'Scenario: Given a verified TRUE POSITIVE citing file:line, when it is rendered, then the ' +
      'excerpts are redacted, fenced with tildes neutralised and marked not applied',
    async () => {
      const report = await parsed();
      const verdicts = await run(report, [
        {
          ...CONFIRMED_TP,
          id: 'FR-001',
          originalCodeSource: 'src/app.js:12',
          originalCode: excerpt,
          fixedCode: 'const password = process.env.APP_PASSWORD;',
        },
      ]);
      const kept = verdicts.get('FR-001');
      assert.equal(kept.originalCodeSource, 'src/app.js:12');
      assert.doesNotMatch(kept.originalCode, /hunter2hunter2/);
      assert.match(kept.originalCode, /<redacted: 14 chars, alphanumeric>/);
      const options = { filename: 'scan.xml', model: 'stub' };
      const markdown = scan.reportMarkdown(report, verdicts, options);
      assert.match(markdown, /^\*\*Vulnerable code\*\*: `src\/app\.js:12`$/m);
      assert.match(markdown, /^\*\*Proposed fixed code\*\*: PROPOSED — NOT APPLIED$/m);
      assert.match(markdown, /^~ ~ ~ ~$/m);
      assert.doesNotMatch(markdown, /hunter2hunter2/);
      const reread = parseReport(markdown, 'appsec-findings-reviewer').findings;
      assert.deepEqual(
        reread.map(finding => finding.id),
        ['FR-001', 'FR-002'],
        'a heading inside the fenced excerpt is not a finding',
      );
    },
  );

  it(
    'Scenario: Given an unverified, uncited or FALSE POSITIVE verdict, when it is normalised, ' +
      'then every model code excerpt is dropped',
    async () => {
      const report = await parsed();
      const code = { originalCode: excerpt, fixedCode: 'safe()' };
      const first = await run(report, [
        {
          ...CONFIRMED_TP,
          ...code,
          id: 'FR-001',
          unverified: true,
          originalCodeSource: 'src/app.js:12',
        },
        { ...CONFIRMED_TP, ...code, id: 'FR-002', originalCodeSource: 'the request handler' },
      ]);
      const second = await run(report, [
        { ...CONFIRMED_TP, id: 'FR-001', originalCodeSource: 'src/app.js:12', fixedCode: 'safe()' },
        {
          ...code,
          id: 'FR-002',
          disposition: 'FALSE POSITIVE',
          rationale: 'The claim is disproved by the inspected implementation.',
          evidence: 'src/app.js:12 binds the value as a parameter.',
          verifiedSafeBehavior: 'The value is parameterised on every route.',
          originalCodeSource: 'src/app.js:12',
        },
      ]);
      const all = [...first.values(), ...second.values()];
      assert.equal(all.length, 4);
      for (const verdict of all) {
        assert.deepEqual([verdict.originalCode, verdict.fixedCode], ['', ''], verdict.rationale);
      }
    },
  );
});

describe('Feature: OWASP ABAP and SARIF intake', () => {
  it('Scenario: Given cells far to the right of the report, when it is read, then only its columns are kept', async () => {
    const cell = (reference, text) =>
      `<c r="${reference}2" t="inlineStr"><is><t>${text}</t></is></c>`;
    for (const far of ['XFD', 'Z'.repeat(400)]) {
      const read = await scan.readReport(
        xlsx([ABAP_HEADER], `<row>${cell('B', 'Custom check')}${cell(far, 'x')}</row>`),
      );
      assert.deepEqual(read.document, [ABAP_HEADER, ['', 'Custom check']]);
    }
  });

  it('Scenario: Given one long shared string named by many cells, when the report is read, then it is refused', async () => {
    const long = [...ABAP_HEADER.slice(0, 4), 'x'.repeat(1024 * 1024)];
    const repeated = '<row><c r="E3" t="s"><v>9</v></c></row>'.repeat(64);
    await assert.rejects(
      scan.readReport(xlsx([ABAP_HEADER, long], repeated)),
      /The worksheet holds too much text/,
    );
  });

  it('Scenario: Given more rows with text than a full report can have, when it is read, then it is refused', async () => {
    const rows = count => '<row/><row><c r="B2" t="s"><v>0</v></c></row>'.repeat(count);
    const read = await scan.readReport(xlsx([ABAP_HEADER], rows(49_999)));
    assert.equal(read.document.length, 99_999);
    await assert.rejects(
      scan.readReport(xlsx([ABAP_HEADER], rows(50_000))),
      /The worksheet holds too many rows/,
    );
  });

  it('Scenario: Given a very long file path or one with a control character, when the report is read, then it is refused, not cut', async () => {
    const report = file => xlsx([ABAP_HEADER, ['Low', 'Custom check', file, '9'.repeat(400), 'x']]);
    const longest = 'p'.repeat(4096);
    const { findings } = await scan.parseScanReport(report(longest));
    assert.deepEqual([findings[0].tuning.path, findings[0].tuning.line], [longest, undefined]);
    for (const file of [`${longest}p`, 'a\u0001.abap'])
      await assert.rejects(
        scan.readReport(report(file)),
        /more than 4096 characters or a control character/,
      );
  });

  it('Scenario: Given a title with 200,000 opening brackets, when the report is parsed, then only its tags are removed, in linear time', async () => {
    const open = '<'.repeat(200_000);
    const workbook = xlsx([ABAP_HEADER, ['Low', `A <b>long</b> title ${open}`, 'a.abap', '1', '']]);
    const started = performance.now();
    const { findings } = await scan.parseScanReport(workbook);
    assert.ok(performance.now() - started < 5000);
    assert.equal(findings[0].title, `A long title ${open}`.slice(0, 200));
  });

  it('Scenario: Given findings that together take more bytes as JSON than the limit, when they are parsed, then the report is refused', () => {
    const row = ['Low', '\u4e2d\u0001', 'a.abap', '1', '"'];
    const { findings } = parseAbapXlsx([ABAP_HEADER, row]);
    const size = Buffer.byteLength(JSON.stringify(findings[0]));
    assert.equal(parseAbapXlsx([ABAP_HEADER, row, row], undefined, 2 * size).findings.length, 2);
    assert.throws(
      () => parseAbapXlsx([ABAP_HEADER, row, row], undefined, 2 * size - 1),
      /hold too much text to save/,
    );
  });

  it('Scenario: Given a rule with long texts and many results, when the SARIF is parsed, then they are cleaned once, and every result has the same text as before', async () => {
    const text = 'word <b>x</b> '.repeat(70_000);
    const clean = 'word x '.repeat(70_000).trimEnd();
    const cut = (value, limit = 3000) =>
      `${value.slice(0, limit)}\n… [${value.length - limit} characters truncated]`;
    const report = JSON.parse(sarif('Datadog SAIST', Array(150).fill(result('<i>Found</i>'))));
    Object.assign(report.runs[0].tool.driver.rules[0], {
      shortDescription: { text },
      fullDescription: { text },
      help: { text },
    });
    const started = performance.now();
    const { findings } = await scan.parseScanReport(Buffer.from(JSON.stringify(report)));
    assert.ok(performance.now() - started < 5000);
    assert.equal(findings.length, 150);
    for (const finding of [findings[0], findings.at(-1)]) {
      assert.equal(finding.title, clean.slice(0, 200));
      assert.equal(finding.description, cut(`Found \n${clean}`));
      assert.equal(finding.remediation, cut(clean));
    }
  });

  const TICKET = { id: 'T-1', rule: 'r', title: '\u4e2d', description: '"', severity: 'LOW' };
  const tickets = detect(JSON.stringify({ threatlintFindings: [TICKET, TICKET] }));
  const twoResults = detect(sarif('Snyk Code', [result('\u4e2d'), result('"')]).toString());
  // The report writes each path:line of a finding twice.
  for (const [name, detected, paths] of [
    ['tickets', tickets, 0],
    ['SARIF results with a location', twoResults, 2 * 'a.abap'.length],
  ])
    it(`Scenario: Given ${name} that take more bytes in the saved report than the limit, when they are parsed, then the report is refused`, () => {
      // What the report itself writes about a finding counts too: 2 KB each.
      const size = extract(detected)
        .findings.map(({ id: _id, ...finding }) => finding)
        .reduce(
          (sum, finding) => sum + 2048 + paths + Buffer.byteLength(JSON.stringify(finding)),
          0,
        );
      assert.equal(extract(detected, size).findings.length, 2);
      assert.throws(() => extract(detected, size - 1), /hold too much text to save/);
    });

  const read = () => assert.fail('The entry after the limit was read');
  const UNREAD = Object.defineProperties(
    {},
    Object.fromEntries(
      ['id', 'ruleId', 'VulnerabilityID', 'extra', 'key', 'vuln_id_from_tool'].map(name => [
        name,
        { get: read, enumerable: true },
      ]),
    ),
  );
  for (const [source, document] of [
    ['trivy', { Results: [{ Vulnerabilities: [{}, UNREAD] }] }],
    ['semgrep', { results: [{}, UNREAD] }],
    ['tickets', { threatlintFindings: [{}, UNREAD] }],
    ['sarif', { runs: [{ results: [{}, UNREAD] }] }],
    ['mobsf', { secrets: ['', UNREAD] }],
    ['invicti', { Issues: [{ Severity: 'Low', Url: '/' }, UNREAD] }],
    [
      'defectdojo',
      {
        count: 2,
        results: [
          { id: 1, title: '', severity: '', false_p: false },
          Object.create(UNREAD, { id: { value: 2 } }),
        ],
      },
    ],
    ['sonarqube', { issues: [{ key: 'abcdef', rule: 'r', component: 'c' }, UNREAD] }],
  ])
    it(`Scenario: Given a ${source} report whose first finding is over the limit, when it is parsed, then it is refused before the next one is read`, () => {
      assert.throws(
        () => extract({ source, format: 'json', document }, 1),
        /hold too much text to save/,
      );
    });

  it('Scenario: Given MobSF secrets with long runs of spaces, when they are parsed, then their keys are found in linear time', () => {
    const spaces = ' '.repeat(30_000);
    const secrets = [`${spaces}x`, `${spaces}"api key" = "s3cret"${spaces}`, `a=b${spaces}c`];
    const started = performance.now();
    const { findings } = extract(detect(JSON.stringify({ app_name: 'a', secrets })));
    assert.ok(performance.now() - started < 5000);
    assert.deepEqual(
      findings.map(({ rule, description }) => [rule, /\d+ chars/.exec(description)[0]]),
      [
        ['secret:value', '1 chars'],
        ['secret:api_key', '6 chars'],
        ['secret:a', '30002 chars'],
      ],
    );
  });

  for (const [name, limit, report] of [
    [
      'SARIF rule ID',
      1000,
      id => ({
        version: '2.1.0',
        runs: [{ tool: { driver: { rules: [{ id }] } }, results: [{ ruleIndex: 0 }] }],
      }),
    ],
    [
      'Trivy target',
      4096,
      Target => ({ SchemaVersion: 2, Results: [{ Target, Secrets: [{ RuleID: 'r' }] }] }),
    ],
    [
      'MobSF binary name',
      4096,
      file => ({ app_name: 'a', binary_analysis: [{ name: file, nx: { severity: 'high' } }] }),
    ],
  ])
    it(`Scenario: Given a ${name} that its findings repeat, when it is longer than ${limit} characters, then the report is refused, not cut`, () => {
      const read = length => extract(detect(JSON.stringify(report('n'.repeat(length)))));
      assert.equal(read(limit).findings.length, 1);
      assert.throws(() => read(limit + 1), new RegExp(`has more than ${limit} characters`));
    });

  it(
    'Scenario: Given ABAP secret-check rows, when the XLSX is imported, then every literal ' +
      'and SSN-like number is replaced, other checks keep theirs, and backslash paths become /',
    async () => {
      const parsed = await scan.parseScanReport(
        xlsx([
          ABAP_HEADER,
          [
            'High',
            'Hardcoded Credential Detection',
            'C:\\scan\\zfi\\zcl_pay.abap',
            '12',
            'lv_token = "Abc123TokenValue". lv_key = `KeyValue987x`. lv_id = 123-45-6789.',
          ],
          [
            'High',
            'OS Command Injection Vulnerability in CALL SYSTEM statement',
            'C:\\scan\\zfi\\zrun.abap',
            '40',
            "CALL 'SYSTEM' ID 'COMMAND' FIELD lv_cmd.",
          ],
        ]),
      );
      const text = JSON.stringify(parsed);
      for (const secret of ['Abc123TokenValue', 'KeyValue987x', '123-45-6789']) {
        assert.ok(!text.includes(secret), secret);
      }
      const [credential, command] = parsed.findings;
      assert.match(credential.description, /lv_token = '\[REDACTED\]'\. lv_key = '\[REDACTED\]'/);
      assert.match(credential.description, /lv_id = \[REDACTED\]\./);
      assert.match(command.description, /CALL 'SYSTEM' ID 'COMMAND'/);
      assert.deepEqual(
        parsed.findings.map(finding => finding.location),
        ['C:/scan/zfi/zcl_pay.abap:12', 'C:/scan/zfi/zrun.abap:40'],
      );
    },
  );

  it(
    'Scenario: Given SARIF suppressions, when the report is imported, then accepted and ' +
      'status-less suppressions are dropped and under-review or rejected ones are kept',
    async () => {
      const parsed = await scan.parseScanReport(
        sarif('Snyk Code', [
          result('kept-plain'),
          result('dropped-no-status', { suppressions: [{ kind: 'inSource' }] }),
          result('dropped-accepted', { suppressions: [{ kind: 'external', status: 'accepted' }] }),
          result('kept-under-review', {
            suppressions: [{ kind: 'external', status: 'underReview' }],
          }),
          result('kept-rejected', { suppressions: [{ kind: 'external', status: 'rejected' }] }),
        ]),
      );
      assert.deepEqual(
        parsed.findings.map(finding => finding.description.split('\n')[0]),
        ['kept-plain', 'kept-under-review', 'kept-rejected'],
      );
    },
  );

  it(
    'Scenario: Given the SARIF choice, when a SAIST, ABAP SARIF or ABAP XLSX report is ' +
      'uploaded, then each is accepted under its own source',
    async () => {
      const saist = await scan.parseScanReport(sarif('datadog-saist', [result('x')]), {
        source: 'sarif',
      });
      assert.equal(saist.source, 'datadog-saist');
      const abapSarif = await scan.parseScanReport(
        sarif('OWASP ABAP Code Scanner', [result('x')]),
        { source: 'sarif' },
      );
      assert.equal(abapSarif.source, 'owasp-abap');
      const workbook = xlsx([ABAP_HEADER, ['Low', 'Custom check', 'z.abap', '1', 'x']]);
      const abapXlsx = await scan.parseScanReport(workbook, { source: 'sarif' });
      assert.equal(abapXlsx.source, 'owasp-abap');
      await assert.rejects(
        scan.parseScanReport(workbook, { source: 'codesonar' }),
        /does not match/,
      );
    },
  );
});

describe('Feature: the Semgrep AVIT bridge to the Python CLI', () => {
  const CREDENTIALS = {
    instance: 'https://example.service-now.com',
    clientId: 'snow-client-id',
    clientSecret: 'snow-client-secret-fixture',
  };
  const completed = JSON.stringify({
    type: 'finding_review_result',
    outcomes: [{ avit: AVIT, completed: true, kind: 'sast', disposition: 'TRUE POSITIVE' }],
  });

  for (const [body, variable, key] of [
    [
      { provider: 'claude', apiKey: 'sk-ant-api03-fixture-key-0001' },
      'ANTHROPIC_API_KEY',
      'sk-ant-api03-fixture-key-0001',
    ],
    [
      { provider: 'copilot', copilotToken: 'gho_fixtureCopilotToken0001' },
      'COPILOT_GITHUB_TOKEN',
      'gho_fixtureCopilotToken0001',
    ],
  ]) {
    it(
      `Scenario: Given the ${body.provider} provider, when the shared review runs, then the ` +
        'provider key and ServiceNow secret reach the CLI in its environment, never in argv',
      async () => {
        const calls = [];
        const threatlintCli = async (args, options) => {
          calls.push({ args, env: options.env });
          return { code: 0, stdout: completed, stderr: '' };
        };
        await scan.reviewSemgrepAvit(AVIT, {
          body: { ...body, model: 'fixture-model', awsProfile: 'team.profile' },
          credentials: CREDENTIALS,
          integrations: { threatlintCli },
        });
        assert.equal(calls.length, 1);
        const [{ args, env }] = calls;
        const argv = args.join('\n');
        assert.ok(!argv.includes(key) && !argv.includes(CREDENTIALS.clientSecret));
        assert.equal(env[variable], key);
        assert.equal(env.THREATLINT_SNOW_CLIENT_SECRET, CREDENTIALS.clientSecret);
        const profile = args.indexOf('--aws-profile');
        assert.deepEqual(args.slice(profile, profile + 2), ['--aws-profile', 'team.profile']);
      },
    );
  }

  it(
    'Scenario: Given an AWS profile that starts with "-", when the shared review is asked for, ' +
      'then it is refused before the CLI runs',
    async () => {
      const calls = [];
      const threatlintCli = async args => {
        calls.push(args);
        return { code: 0, stdout: completed, stderr: '' };
      };
      for (const awsProfile of ['--yes', '-p', 'has space']) {
        await assert.rejects(
          scan.reviewSemgrepAvit(AVIT, {
            body: { provider: 'claude-code', awsProfile },
            credentials: CREDENTIALS,
            integrations: { threatlintCli },
          }),
          /Invalid AWS profile name/,
        );
      }
      assert.equal(calls.length, 0);
    },
  );

  // The model name follows the rule the CI entry points apply ([A-Za-z0-9._:/@-], at most 120
  // characters) and may not start with "-", so it never reaches argv as an option-like value.
  it(
    'Scenario: Given a model name that starts with "-" or is outside the allowed characters, ' +
      'when the shared review is asked for, then it is refused before the CLI runs',
    async () => {
      const calls = [];
      const threatlintCli = async args => {
        calls.push(args);
        return { code: 0, stdout: completed, stderr: '' };
      };
      const refused = [
        '--yes',
        '-p',
        '-',
        ' --yes',
        '--model=evil',
        'has space',
        'a;b',
        'x'.repeat(121),
      ];
      for (const model of refused) {
        await assert.rejects(
          scan.reviewSemgrepAvit(AVIT, {
            body: { provider: 'claude-code', model },
            credentials: CREDENTIALS,
            integrations: { threatlintCli },
          }),
          /Invalid model name/,
          model,
        );
      }
      assert.equal(calls.length, 0);
      const accepted = [
        'claude-opus-5-5',
        'us.anthropic.claude:1',
        'org/model@v1',
        'x'.repeat(120),
      ];
      for (const model of accepted) {
        await scan.reviewSemgrepAvit(AVIT, {
          body: { provider: 'claude-code', model },
          credentials: CREDENTIALS,
          integrations: { threatlintCli },
        });
      }
      assert.deepEqual(
        calls.map(args => args[args.indexOf('--model') + 1]),
        accepted,
      );
    },
  );
});

describe('Feature: a byte order mark at the start of an uploaded report is dropped', () => {
  // Written as bytes so the mark is visible in this file.
  const BYTE_ORDER_MARK = Buffer.from([0xef, 0xbb, 0xbf]);

  for (const name of ['mobsf.json', 'invicti.xml']) {
    it(`Scenario: Given ${name} saved with a byte order mark, when it is parsed, then the result is the same as without the mark`, async () => {
      const plain = await scan.parseScanReport(fixture(name));
      const marked = await scan.parseScanReport(Buffer.concat([BYTE_ORDER_MARK, fixture(name)]));
      assert.deepEqual(marked, plain);
    });
  }
});

describe('Feature: one redaction for scan evidence, the sandbox and ticket ingestion', () => {
  it('Scenario: Given the redaction module, when scan-import.cjs is required, then its redactText, redactHttp and describeSecret are the redaction module functions themselves', () => {
    const redaction = require('../lib/scan-import/redaction.cjs');
    assert.equal(scan.redactText, redaction.redactText);
    assert.equal(scan.redactHttp, redaction.redactHttp);
    assert.equal(scan.describeSecret, redaction.describeSecret);
  });

  it('Scenario: Given a long run that could be a URL scheme, when it is redacted, then the credentials of the URL after it are hidden', () => {
    const run = 'a.'.repeat(500_000);
    assert.equal(
      scan.redactText(`${run} https://user:pass1234@host`),
      `${run} https://user:<redacted: 8 chars, alphanumeric>@host`,
    );
  });
});

describe('Feature: scan-import.cjs is a facade over the modules under lib/scan-import/', () => {
  const OWNERS = {
    createScanImports: 'jobs.cjs',
    reviewSemgrepAvit: 'write-back.cjs',
    parseScanReport: 'intake.cjs',
    readReport: 'intake.cjs',
    detect: 'intake.cjs',
    decodeUpload: 'intake.cjs',
    extract: 'intake.cjs',
    redactHttp: 'redaction.cjs',
    redactText: 'redaction.cjs',
    describeSecret: 'redaction.cjs',
    parseVerdicts: 'model-triage.cjs',
    triage: 'model-triage.cjs',
    reportMarkdown: 'report-markdown.cjs',
    reportTitle: 'report-markdown.cjs',
    parseAvitMapping: 'write-back.cjs',
    avitTargets: 'write-back.cjs',
    parseReferenceMapping: 'write-back.cjs',
    groupTargets: 'write-back.cjs',
    MAX_UPLOAD: 'vocabulary.cjs',
    NOT_TRIAGED: 'vocabulary.cjs',
    ScanImportError: 'vocabulary.cjs',
  };

  it('Scenario: Given scan-import.cjs, when each export is compared with its owning module, then it is the same value', () => {
    for (const [name, owner] of Object.entries(OWNERS))
      assert.equal(scan[name], require(`../lib/scan-import/${owner}`)[name], name);
    assert.equal(scan.parseXml, require('../lib/xml.cjs').parseXml);
  });

  it('Scenario: Given the modules under lib/scan-import/, when their requires are read, then none requires scan-import.cjs', () => {
    const folder = path.join(__dirname, '..', 'lib', 'scan-import');
    const modules = fs.readdirSync(folder).filter(name => name.endsWith('.cjs'));
    assert.ok(modules.length > 0);
    for (const name of modules) {
      const source = fs.readFileSync(path.join(folder, name), 'utf8');
      const specifiers = [...source.matchAll(/require\(\s*'([^']+)'\s*\)/g)].map(match => match[1]);
      assert.ok(!specifiers.includes('../scan-import.cjs'), name);
    }
  });
});
