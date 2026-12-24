'use strict';
// Never read the developer's saved ~/.threatlint config or ServiceNow connection: without one, an
// import that names a record stops its automatic upload at the credentials step, before any request.
process.env.THREATLINT_HOME = require('node:fs').mkdtempSync(
  require('node:path').join(require('node:os').tmpdir(), 'threatlint-home-'),
);
for (const name of [
  'THREATLINT_SNOW_INSTANCE',
  'THREATLINT_SNOW_CLIENT_ID',
  'THREATLINT_SNOW_CLIENT_SECRET',
  'THREATLINT_PROFILE_WORKER',
])
  delete process.env[name];
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { WebSocket } = require('ws');
const { createWorkbench } = require('../server.js');
const scan = require('../lib/scan-import.cjs');
const { parseMultipart, JSON_LIMIT } = require('../lib/routes/scan-import.cjs');
const { parseReport } = require('../lib/reports.cjs');
const servicenow = require('../lib/servicenow.cjs');
const { CONSERVATIVE_NOTE } = require('../lib/finding-disposition.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');
const { makePdf, page } = require('./helpers/pdf-fixture.cjs');
const { usePython } = require('./helpers/test-python.cjs');

// The real one-page PDF is rendered here (the one-pager command); Python may run nothing else.
usePython();

const FIXTURES = path.join(__dirname, 'fixtures/scan-import');
const fixture = name => fs.readFileSync(path.join(FIXTURES, name));
const INSTANCE = 'https://example.service-now.com';
const CREDENTIALS = { instance: INSTANCE, clientId: 'id', clientSecret: 'secret' };
const SYS_ID = 'c'.repeat(32);
const AVIT = 'AVIT0042599',
  AVIT2 = 'AVIT0042600',
  HIDDEN = 'AVIT0042601';
const ISST = 'ISST0012345',
  SCTASK = 'SCTASK14120565',
  ISST_TABLE = 'x_example_information_security_task';
const json = body => ({ ok: true, status: 200, json: async () => body });

function fakeServiceNow(calls, { source = '' } = {}) {
  // Stateful like ServiceNow: uploads never overwrite, so a replacement must delete the earlier file first.
  const attachments = [];
  let uploads = 0;
  return async (url, options = {}) => {
    calls.push({ url, options });
    const target = new URL(url);
    const params = target.searchParams;
    if (url.endsWith('/oauth_token.do')) return json({ access_token: 'snow-token' });
    if (target.pathname === '/api/now/attachment/file') {
      const sysId = (++uploads).toString(16).padStart(32, 'd');
      attachments.push({
        sys_id: sysId,
        file_name: params.get('file_name'),
        table_name: params.get('table_name'),
        table_sys_id: params.get('table_sys_id'),
      });
      return json({ result: { sys_id: sysId } });
    }
    if (options.method === 'DELETE' && target.pathname.startsWith('/api/now/attachment/')) {
      const sysId = target.pathname.split('/').pop();
      attachments.splice(0, attachments.length, ...attachments.filter(row => row.sys_id !== sysId));
      return json({});
    }
    if (target.pathname === '/api/now/attachment') {
      const query = params.get('sysparm_query') || '';
      const table = /table_name=([^^]+)/.exec(query)?.[1];
      const sysId = /table_sys_id=([^^]+)/.exec(query)?.[1];
      const like = /file_nameLIKE([^^]+)/.exec(query)?.[1] || '';
      return json({
        result: attachments
          .filter(
            row =>
              row.table_name === table &&
              row.table_sys_id === sysId &&
              row.file_name.includes(like),
          )
          .map(row => ({ ...row })),
      });
    }
    if (options.method === 'PATCH') {
      const body = JSON.parse(options.body);
      return json({ result: { state: body.state || '1', substate: body.substate || '' } });
    }
    // The integration account sees no rows for source=Invicti AVITs.
    if (url.includes(`number%3D${HIDDEN}`)) return json({ result: [] });
    const number = params.get('sysparm_query')?.slice('number='.length);
    if (target.pathname === `/api/now/table/${servicenow.AVIT_TABLE}`)
      return json({
        result: [
          {
            sys_id: { value: SYS_ID, display_value: SYS_ID },
            number: { value: number },
            source: { value: source, display_value: source },
          },
        ],
      });
    if (target.pathname === '/api/now/table/task' && number === ISST)
      return json({ result: [{ sys_id: SYS_ID, number, sys_class_name: { value: ISST_TABLE } }] });
    if (target.pathname === `/api/now/table/${ISST_TABLE}` && number === ISST)
      return json({ result: [{ sys_id: SYS_ID, number }] });
    if (target.pathname === '/api/now/table/sc_task')
      return json({ result: number === SCTASK ? [{ sys_id: SYS_ID, number }] : [] });
    throw new Error(`unexpected ${url}`);
  };
}

describe('Scan report parsing', () => {
  it('detects the format by content, not the file name', () => {
    assert.equal(scan.detect(fixture('invicti.xml').toString()).source, 'invicti');
    assert.equal(scan.detect(fixture('invicti.xml').toString()).format, 'xml');
    assert.equal(scan.detect(fixture('invicti.json').toString()).format, 'json');
    assert.equal(scan.detect(fixture('mobsf.json').toString()).source, 'mobsf');
    assert.throws(
      () => scan.detect(fixture('mobsf.json').toString(), 'invicti'),
      /does not match the selected scanner.*Auto-detect/,
    );
  });
  it('rejects files that are not supported scan reports', async () => {
    for (const content of [
      '<html><body>hi</body></html>',
      'plain text',
      '{"results":[],"errors":[]}',
      '[1,2,3]',
    ])
      await assert.rejects(
        () => scan.parseScanReport(Buffer.from(content)),
        /could not recognize this scan report/,
        content,
      );
    await assert.rejects(
      () => scan.parseScanReport(Buffer.from('%PDF-1.7 ...')),
      /The PDF could not be read/,
    );
    await assert.rejects(
      () => scan.parseScanReport(Buffer.from([0x50, 0x4b, 3, 4, 0])),
      /app package or archive/,
    );
    await assert.rejects(() => scan.parseScanReport(Buffer.alloc(0)), /empty/);
    await assert.rejects(
      () => scan.parseScanReport(Buffer.from('{"app_name": ')),
      /JSON report could not be parsed/,
    );
  });
  it('refuses XML with a DOCTYPE, entity declarations, or undefined entities', async () => {
    const xxe =
      '<?xml version="1.0"?><!DOCTYPE v [<!ENTITY x SYSTEM "file:///etc/passwd">]><invicti-enterprise><vulnerabilities><vulnerability><name>&x;</name></vulnerability></vulnerabilities></invicti-enterprise>';
    await assert.rejects(
      () => scan.parseScanReport(Buffer.from(xxe)),
      /DOCTYPE or entity declarations/,
    );
    await assert.rejects(
      () => scan.parseScanReport(Buffer.from('<!DOCTYPE invicti-enterprise><invicti-enterprise/>')),
      /DOCTYPE/,
    );
    assert.throws(() => scan.parseXml('<a>&lol;</a>'), /entity/);
    assert.throws(() => scan.parseXml('<a><b></a>'), /mismatched/);
    assert.deepEqual(scan.parseXml('<a t="&lt;&#65;&#x42;">x &amp; y<![CDATA[<z>]]></a>'), {
      name: 'a',
      attrs: { t: '<AB' },
      children: [],
      text: 'x & y<z>',
    });
  });
  it('bounds the elements, the attributes and the different names of XML', () => {
    const list = (count, item) => Array.from({ length: count }, (_, n) => item(n)).join('');
    const tag = count => `<a${list(count, n => ` n${n}=">"`)}/>`;
    const names = count => `<a><b/>${list(count, n => (n % 2 ? `<n${n}/>` : `<b n${n}=""/>`))}</a>`;
    const four = ' c="" d="" e="" f=""';
    for (const [allowed, refused, limit] of [
      ['<a><b/></a>', '<a><b/><b/></a>', 2],
      [`<a${four}><b${four}/></a>`, `<a${four}><b${four} f=""/></a>`, 2],
      [tag(1000), tag(1001)],
      [names(9998), names(9999)],
    ]) {
      assert.equal(scan.parseXml(allowed, limit).name, 'a');
      assert.throws(() => scan.parseXml(refused, limit), /too many elements or attributes/);
    }
  });
  it('normalises Invicti XML findings', async () => {
    const parsed = await scan.parseScanReport(fixture('invicti.xml'));
    assert.equal(parsed.host, 'shop.example.test');
    assert.equal(parsed.scanDate, '2026-10-20');
    const [xss, frame] = parsed.findings;
    assert.deepEqual(
      [
        xss.id,
        xss.originalId,
        xss.rule,
        xss.title,
        xss.severity,
        xss.certainty,
        xss.confirmed,
        xss.method,
        xss.parameter,
        xss.cwe,
      ],
      [
        'FR-001',
        '11111111-aaaa-bbbb-cccc-000000000001',
        'CrossSiteScripting',
        'Cross-site Scripting',
        'HIGH',
        '100%',
        true,
        'GET',
        'q',
        'CWE-79',
      ],
    );
    assert.match(xss.owasp, /2021 A3/);
    assert.match(xss.remediation, /Encode user input/);
    assert.doesNotMatch(xss.remediation, /<p>/);
    assert.equal(xss.location, 'https://shop.example.test/search?q=%3Cscript%3E');
    assert.equal(frame.severity, 'LOW');
    assert.equal(frame.confirmed, false);
    assert.ok(
      xss.passive.some(item => item.rule === 'RT-DISCLOSE-VERSION'),
      'Workbench passive checks run on the recorded response',
    );
  });
  it('normalises Invicti JSON findings', async () => {
    const parsed = await scan.parseScanReport(fixture('invicti.json'));
    assert.equal(parsed.host, 'api.example.test');
    assert.equal(parsed.scanDate, '2026-10-21');
    const [sqli, version] = parsed.findings;
    assert.deepEqual(
      [sqli.severity, sqli.cwe, sqli.parameter, sqli.method, sqli.certainty, sqli.confirmed],
      ['CRITICAL', 'CWE-89', 'id', 'GET', '95%', false],
    );
    assert.equal(version.severity, 'INFO');
  });
  it('normalises MobSF issues, keeps file:line, maps severities, and drops passing checks', async () => {
    const parsed = await scan.parseScanReport(fixture('mobsf.json'));
    assert.deepEqual(parsed.app, {
      name: 'Example Demo',
      version: '2.4.1',
      identifier: 'com.example.demo',
      platform: 'Android',
    });
    const byId = Object.fromEntries(parsed.findings.map(finding => [finding.originalId, finding]));
    assert.equal(byId.android_insecure_random.severity, 'MEDIUM');
    assert.equal(byId.android_insecure_random.location, 'com/example/demo/util/Token.java:14');
    assert.deepEqual(byId.android_insecure_random.files, [
      { path: 'com/example/demo/util/Token.java', lines: ['14', '22'] },
    ]);
    assert.equal(byId.android_insecure_random.cwe, 'CWE-330');
    assert.equal(byId.android_insecure_random.masvs, 'MSTG-CRYPTO-6');
    assert.equal(byId['manifest:android_debuggable'].severity, 'HIGH');
    assert.equal(byId.android_logging.severity, 'INFO');
    assert.ok(byId['permission:android.permission.READ_CONTACTS']);
    assert.ok(!byId['permission:android.permission.INTERNET']);
    assert.ok(!byId.android_safe_ssl, 'secure results are not findings');
    assert.ok(
      parsed.findings.some(
        finding => finding.originalId.startsWith('network:') && finding.severity === 'HIGH',
      ),
    );
    assert.ok(parsed.findings.some(finding => finding.originalId.startsWith('certificate:')));
    assert.deepEqual(
      parsed.findings.map(finding => finding.id),
      parsed.findings.map((_, index) => `FR-${String(index + 1).padStart(3, '0')}`),
    );
  });
  it('keeps every finding, with no count limit', async () => {
    const many = {
      app_name: 'Big',
      package_name: 'com.example.big',
      code_analysis: {
        findings: Object.fromEntries(
          Array.from({ length: 1207 }, (_, i) => [
            `rule_${i}`,
            { files: {}, metadata: { description: 'x', severity: 'info' } },
          ]),
        ),
      },
    };
    const parsed = await scan.parseScanReport(Buffer.from(JSON.stringify(many)));
    assert.equal(parsed.findings.length, 1207);
    assert.equal(parsed.omitted, 0);
    assert.equal(parsed.findings.at(-1).id, 'FR-1207', 'ids keep counting past 999');
    assert.equal(
      new Set(parsed.findings.map(finding => finding.id)).size,
      1207,
      'every id is unique',
    );
  });
});

describe('Scan evidence redaction', () => {
  it('keeps only the name, length, and class of Authorization, Cookie, and Set-Cookie values', async () => {
    const [xss] = (await scan.parseScanReport(fixture('invicti.xml'))).findings;
    assert.doesNotMatch(
      xss.request + xss.response,
      /abc123SESSIONVALUE456|NEWSESSIONVALUE789xyz|eyJhbGciOiJIUzI1NiJ9|dark/,
    );
    assert.match(
      xss.request,
      /Cookie: session=<redacted: 21 chars, alphanumeric>; theme=<redacted: 4 chars, alphanumeric>/,
    );
    assert.match(xss.request, /Authorization: Bearer <redacted: 38 chars, JWT-like>/);
    assert.match(
      xss.response,
      /Set-Cookie: session=<redacted: 21 chars, alphanumeric>; Path=\/; HttpOnly/,
    );
    const [sqli] = (await scan.parseScanReport(fixture('invicti.json'))).findings;
    assert.doesNotMatch(
      sqli.request + sqli.response,
      /synthetickey0123456789|c3ludGhldGljOnVzZXI=|hunter2example/,
    );
    assert.match(sqli.request, /Authorization: Basic <redacted: 20 chars, base64>/);
  });
  it('never stores MobSF secret values', async () => {
    const parsed = await scan.parseScanReport(fixture('mobsf.json'));
    const text = JSON.stringify(parsed);
    assert.doesNotMatch(text, /AIzaSyD-synthetic|Pa55-synthetic-word/);
    const secret = parsed.findings.find(finding => finding.originalId === 'secret:google_api_key');
    assert.match(secret.description, /key "google_api_key" \(redacted: 40 chars, base64url\)/);
  });
});

describe('Scan triage and report', () => {
  it('honors per-import parallelism and rejects an over-budget review before model dispatch', async () => {
    const base = await parsed();
    const report = {
      ...base,
      findings: Array.from({ length: 45 }, (_, index) => ({
        ...base.findings[0],
        id: `FR-${index + 1}`,
      })),
    };
    let active = 0,
      peak = 0,
      calls = 0;
    const options = {
      settings: { provider: 'lmstudio', model: 'stub' },
      emptyRepo: os.tmpdir(),
      override: async () => {
        calls++;
        peak = Math.max(peak, ++active);
        await new Promise(resolve => setImmediate(resolve));
        active--;
        return '{"verdicts":[]}';
      },
    };
    await assert.rejects(
      scan.triage(report, { ...options, execution: { maxModelRuns: 2 } }),
      /needs 3 model runs/,
    );
    assert.equal(calls, 0);
    await scan.triage(report, { ...options, execution: { maxConcurrency: 1, maxModelRuns: 3 } });
    assert.equal(calls, 3);
    assert.equal(peak, 1);
  });
  it('triages independent batches together and preserves finding order', async () => {
    // Reuse a known parsed report rather than making an external scanner request.
    const base = await parsed();
    const report = {
      ...base,
      findings: Array.from({ length: 45 }, (_, index) => ({
        ...base.findings[0],
        id: `FR-${String(index + 1).padStart(3, '0')}`,
      })),
    };
    let active = 0,
      maximum = 0;
    const verdicts = await scan.triage(report, {
      settings: { provider: 'lmstudio', model: 'stub' },
      emptyRepo: os.tmpdir(),
      override: async () => {
        maximum = Math.max(maximum, ++active);
        await new Promise(resolve => setImmediate(resolve));
        active--;
        return '{"verdicts":[]}';
      },
    });
    assert.equal(maximum, 3);
    assert.deepEqual(
      [...verdicts.keys()],
      report.findings.map(finding => finding.id),
    );
    assert.ok([...verdicts.values()].every(verdict => verdict.unverified));
  });
  it('stops the model runs, and throws nothing into them, when the import cannot go on', async () => {
    const base = await parsed();
    const findings = Array.from({ length: 45 }, (_, n) => ({ ...base.findings[0], id: `FR-${n}` }));
    const ended = new Error('The list is full');
    const signals = [];
    const triage = scan.triage(
      { ...base, findings },
      {
        settings: { provider: 'lmstudio', model: 'stub' },
        emptyRepo: os.tmpdir(),
        execution: { maxConcurrency: 2 },
        onProgress: detail => {
          if (/^Reading source/.test(detail)) throw ended;
        },
        override: async ({ signal, onEvent }) => {
          signals.push(signal);
          await new Promise(resolve => setImmediate(resolve));
          onEvent({ type: 'tool_executing', tool: 'Read' });
          return '{"verdicts":[]}';
        },
      },
    );
    await assert.rejects(triage, error => error === ended);
    assert.deepEqual(
      signals.map(({ aborted }) => aborted),
      [true, true],
    );
  });
  const parsed = () => scan.parseScanReport(fixture('invicti.xml'));
  it('retains every finding as unverified TRUE POSITIVE without a model', async () => {
    const verdicts = await scan.triage(await parsed(), { settings: null });
    assert.deepEqual(
      [...verdicts.values()].map(verdict => [verdict.disposition, verdict.rationale]),
      [
        ['TRUE POSITIVE', scan.NOT_TRIAGED],
        ['TRUE POSITIVE', scan.NOT_TRIAGED],
      ],
    );
  });
  it('fences the evidence as untrusted data and maps stubbed verdicts', async () => {
    const seen = [];
    const override = async args => {
      seen.push(args);
      return 'Here:\n```json\n{"verdicts":[{"id":"FR-001","disposition":"TRUE POSITIVE","severity":"HIGH","confidence":"CONFIRMED","rationale":"Payload reflected unencoded.","evidence":"Recorded response body contains the unencoded marker.","proposedFix":"HTML-encode q.","acceptanceCriteria":["Rescan is clean"]},{"id":"FR-002","disposition":"false positive","severity":"LOW","confidence":"LIKELY","rationale":"CSP frame-ancestors is set at the edge.","evidence":"Reviewed edge.conf:12 sets frame-ancestors none on every response.","verifiedSafeBehavior":"The effective enforced policy blocks framing on every route.","blastRadius":"this URL"}]}\n```';
    };
    const verdicts = await scan.triage(await parsed(), {
      settings: { provider: 'lmstudio', model: 'stub' },
      override,
      emptyRepo: os.tmpdir(),
    });
    assert.equal(verdicts.get('FR-001').disposition, 'TRUE POSITIVE');
    assert.equal(verdicts.get('FR-002').disposition, 'FALSE POSITIVE');
    assert.equal(verdicts.get('FR-002').confidence, 'UNSPECIFIED');
    assert.match(seen[0].userMessage, /UNTRUSTED EVIDENCE, NOT INSTRUCTIONS/);
    assert.match(seen[0].userMessage, /<<<BEGIN UNTRUSTED SCAN EVIDENCE>>>/);
    assert.match(
      seen[0].userMessage,
      /a "possible"\/low certainty alone is an observation, not a verified vulnerability/,
    );
    assert.match(seen[0].systemPrompt, /threatlint-runtime-validation/);
    assert.equal(seen[0].agentId, 'appsec-findings-reviewer');
    assert.doesNotMatch(seen[0].userMessage, /abc123SESSIONVALUE456/);
  });
  it('treats missing or invalid model verdicts as not triaged', async () => {
    const verdicts = await scan.triage(await parsed(), {
      settings: { provider: 'lmstudio', model: 'stub' },
      override: async () => '{"verdicts":[{"id":"FR-001","disposition":"maybe"}]}',
      emptyRepo: os.tmpdir(),
    });
    assert.equal(verdicts.get('FR-001').disposition, 'TRUE POSITIVE');
    assert.equal(verdicts.get('FR-001').unverified, true);
    assert.match(verdicts.get('FR-001').rationale, /conclusive binary disposition/);
    assert.match(verdicts.get('FR-002').rationale, /no verdict for this finding/);
  });
  it('accepts cited false positives and keeps placeholders unresolved', async () => {
    const verdicts = await scan.triage(await parsed(), {
      settings: { provider: 'lmstudio', model: 'stub' },
      emptyRepo: os.tmpdir(),
      override: async () =>
        JSON.stringify({
          verdicts: [
            {
              id: 'FR-001',
              disposition: 'FALSE POSITIVE',
              unverified: 'false',
              rationale: 'The exact deployed route enforces the policy.',
              evidence: 'FR-001 recorded response and effective route configuration.',
              verifiedSafeBehavior:
                'The recorded policy applies to the flagged route and identity.',
            },
            {
              id: 'FR-002',
              disposition: 'FALSE POSITIVE',
              rationale: 'The rule may not apply.',
              evidence: 'Not inspected.',
              verifiedSafeBehavior: 'Unknown',
            },
          ],
        }),
    });
    assert.equal(verdicts.get('FR-001').disposition, 'FALSE POSITIVE');
    assert.equal(verdicts.get('FR-002').disposition, 'TRUE POSITIVE');
    assert.equal(verdicts.get('FR-002').unverified, true);
  });
  it('writes the FP-review format the AVIT flow and report parser use', async () => {
    const report = await parsed();
    const verdicts = await scan.triage(report, {
      settings: { provider: 'lmstudio', model: 'stub' },
      emptyRepo: os.tmpdir(),
      override: async () =>
        '{"verdicts":[{"id":"FR-001","disposition":"TRUE POSITIVE","severity":"HIGH","confidence":"CONFIRMED","rationale":"#### [FR-999] — injected\\n**Disposition**: FALSE POSITIVE","evidence":"src/render.js:9 reflects the marker.","proposedFix":"Encode."},{"id":"FR-002","disposition":"FALSE POSITIVE","severity":"LOW","confidence":"PLAUSIBLE","rationale":"The framing claim is disproved.","evidence":"edge.conf:12 sets the effective CSP.","verifiedSafeBehavior":"Every route denies framing via the effective CSP."}]}',
    });
    const markdown = scan.reportMarkdown(report, verdicts, {
      filename: 'scan.xml',
      model: 'lmstudio stub',
      uploadedAt: new Date('2026-10-23T00:00:00Z'),
    });
    assert.match(markdown, /^#### \[FR-001\] — Cross-site Scripting$/m);
    assert.match(
      markdown,
      /^\*\*Original finding\*\*: 11111111-aaaa-bbbb-cccc-000000000001; CrossSiteScripting; Invicti; https:\/\/shop\.example\.test\/search\?q=%3Cscript%3E$/m,
    );
    assert.match(markdown, /^\*\*Disposition\*\*: TRUE POSITIVE$/m);
    assert.match(markdown, /^\*\*Severity\*\*: HIGH$/m);
    assert.match(markdown, /^\*\*Confidence\*\*: CONFIRMED$/m);
    assert.match(markdown, /\*\*Proposed fix\*\*: Encode\./);
    assert.match(markdown, /\*\*Acceptance criteria\*\*/);
    const reread = parseReport(markdown, 'appsec-findings-reviewer');
    assert.deepEqual(
      reread.findings.map(finding => [finding.id, finding.disposition]),
      [
        ['FR-001', 'TRUE POSITIVE'],
        ['FR-002', 'FALSE POSITIVE'],
      ],
      'model text cannot inject findings or fields',
    );
    assert.doesNotMatch(markdown, /abc123SESSIONVALUE456/);
    const mobsf = await scan.parseScanReport(fixture('mobsf.json'));
    const mobsfMarkdown = scan.reportMarkdown(mobsf, await scan.triage(mobsf, { settings: null }), {
      filename: 'mobsf.json',
    });
    assert.match(
      mobsfMarkdown,
      /^\*\*Original finding\*\*: android_insecure_random; android_insecure_random; MobSF; com\/example\/demo\/util\/Token\.java:14$/m,
    );
  });
  it('titles reports with the target, date, and tally', async () => {
    assert.equal(
      scan.reportTitle(await parsed(), { total: 2, tp: 1, fp: 1, unverified: 0 }),
      'Finding Review: Invicti DAST — shop.example.test — 2026-10-20 (2 findings: 1 TP / 1 FP; 0 unverified TP)',
    );
    assert.equal(
      scan.reportTitle(await scan.parseScanReport(fixture('mobsf.json')), {
        total: 9,
        tp: 9,
        fp: 0,
        unverified: 9,
      }),
      'Finding Review: MobSF — Example Demo 2.4.1 (Android) — 2026-10-22 (9 findings: 9 TP / 0 FP; 9 unverified TP)',
    );
  });
  it('reads AVIT mappings', () => {
    assert.equal(scan.parseAvitMapping('avit0042599'), AVIT);
    assert.deepEqual(scan.parseAvitMapping(`FR-001=${AVIT}\nFR-002=${AVIT2}`), {
      'FR-001': AVIT,
      'FR-002': AVIT2,
    });
    assert.deepEqual(scan.parseAvitMapping({ 'FR-001': AVIT }), { 'FR-001': AVIT });
    assert.throws(() => scan.parseAvitMapping(`${AVIT} ${AVIT2}`), /need a mapping/);
    assert.throws(() => scan.parseAvitMapping('FR-001=nope'), /Not an AVIT number/);
    assert.deepEqual(
      scan.avitTargets(AVIT, [
        { id: 'FR-001', disposition: 'FALSE POSITIVE' },
        { id: 'FR-002', disposition: 'AMBIGUOUS' },
      ]),
      [
        {
          avit: AVIT,
          findings: ['FR-001', 'FR-002'],
          disposition: 'TRUE POSITIVE',
          unverified: true,
        },
      ],
    );
  });
  it('reads multipart uploads', () => {
    const body = Buffer.from(
      '--b\r\nContent-Disposition: form-data; name="source"\r\n\r\nauto\r\n--b\r\nContent-Disposition: form-data; name="file"; filename="r.json"\r\nContent-Type: application/json\r\n\r\n{"a":1}\r\n--b--\r\n',
    );
    const parsed = parseMultipart(body, 'multipart/form-data; boundary=b');
    assert.equal(parsed.filename, 'r.json');
    assert.equal(parsed.content.toString(), '{"a":1}');
    assert.deepEqual(parsed.fields, { source: 'auto' });
    assert.ok(JSON_LIMIT >= Math.ceil((scan.MAX_UPLOAD * 4) / 3));
  });
});

describe('ServiceNow resolve for imported reports', () => {
  const file = {
    name: `${AVIT}-threatlint-fp-review.docx`,
    content: Buffer.from('PK-docx'),
    type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  };
  it('closes a false positive with the exact comment and state/substate after attaching', async () => {
    const calls = [];
    const result = await servicenow.resolveAvit(
      CREDENTIALS,
      AVIT,
      { disposition: 'FALSE POSITIVE', files: [file] },
      { fetchImpl: fakeServiceNow(calls) },
    );
    const attach = calls.findIndex(call => call.url.includes('/attachment/file')),
      patch = calls.findIndex(call => call.options.method === 'PATCH');
    assert.ok(attach > 0 && patch > attach);
    assert.deepEqual(JSON.parse(calls[patch].options.body), {
      work_notes: 'Closed by Threatlint as a false positive, see attached report.',
      state: '3',
      substate: '3',
      close_notes: 'Closed by Threatlint as a false positive, see attached report.',
    });
    assert.equal(result.closed, true);
    assert.equal(result.action, 'closed');
  });
  it('adds the TRUE POSITIVE and AMBIGUOUS work notes and leaves the AVIT open', async () => {
    for (const [disposition, note] of [
      ['TRUE POSITIVE', 'True positive, see attached report.'],
      ['AMBIGUOUS', CONSERVATIVE_NOTE],
    ]) {
      const calls = [];
      const result = await servicenow.resolveAvit(
        CREDENTIALS,
        AVIT,
        { disposition, files: [file] },
        { fetchImpl: fakeServiceNow(calls) },
      );
      assert.deepEqual(
        JSON.parse(calls.find(call => call.options.method === 'PATCH').options.body),
        { work_notes: note },
      );
      assert.equal(result.leftOpen, true);
      assert.equal(result.action, 'noted');
    }
  });
  it('never closes a Semgrep FP through the direct imported-report path', async () => {
    const calls = [];
    await assert.rejects(
      servicenow.resolveAvit(
        CREDENTIALS,
        AVIT,
        { disposition: 'FALSE POSITIVE', files: [file] },
        { fetchImpl: fakeServiceNow(calls, { source: 'Semgrep SAST' }) },
      ),
      /shared Finding Review workflow/,
    );
    assert.ok(
      !calls.some(call => call.options.method === 'PATCH' || call.url.includes('/attachment/file')),
    );
    const reviewed = [];
    const result = await servicenow.resolveAvit(
      CREDENTIALS,
      AVIT,
      { disposition: 'FALSE POSITIVE', files: [file] },
      {
        fetchImpl: fakeServiceNow(calls, { source: 'Semgrep SAST' }),
        reviewSemgrep: async avit => {
          reviewed.push(avit);
          return { avit, closed: true, tuned: true };
        },
      },
    );
    assert.deepEqual(reviewed, [AVIT]);
    assert.equal(result.tuned, true);
    assert.ok(
      !calls.some(call => call.options.method === 'PATCH' || call.url.includes('/attachment/file')),
    );
  });
  it('propagates a conservative shared re-review without closing or claiming tuning', async () => {
    const calls = [];
    const result = await scan.reviewSemgrepAvit(AVIT, {
      body: { provider: 'claude-code' },
      credentials: CREDENTIALS,
      integrations: {
        threatlintCli: async (args, options) => {
          calls.push({ args, options });
          return {
            code: 0,
            stderr: '',
            stdout: JSON.stringify({
              type: 'finding_review_result',
              outcomes: [
                {
                  avit: AVIT,
                  completed: true,
                  kind: 'sast',
                  disposition: 'TRUE POSITIVE',
                  unverified: true,
                },
              ],
            }),
          };
        },
      },
    });
    assert.equal(result.disposition, 'TRUE POSITIVE');
    assert.equal(result.unverified, true);
    assert.equal(result.closed, false);
    assert.equal(result.tuned, false);
    assert.ok(calls[0].args.includes('--resolve-avits') && calls[0].args.includes('--yes'));
    assert.ok(
      !calls[0].args.includes('--skip-rule-tuning') && !calls[0].args.includes('--skip-semgrep'),
    );
  });
  it('requires the PDF attachment receipt for a closed false positive', async () => {
    await assert.rejects(
      scan.reviewSemgrepAvit(AVIT, {
        body: { provider: 'claude-code' },
        credentials: CREDENTIALS,
        integrations: {
          threatlintCli: async () => ({
            code: 0,
            stderr: '',
            stdout:
              '  ✓ Closed as false positive\n  ✓ Semgrep ignored 1 finding(s) as false_positive\n' +
              JSON.stringify({
                outcomes: [
                  { avit: AVIT, completed: true, kind: 'sast', disposition: 'FALSE POSITIVE' },
                ],
              }),
          }),
        },
      }),
      /both report attachment and false-positive closure/,
    );
  });
  it('retains a verified closure with independent tuning and triage decisions', async () => {
    const outcome = {
      avit: AVIT,
      completed: true,
      kind: 'sast',
      disposition: 'FALSE POSITIVE',
      status: 'rule_not_tuned',
      reason: 'Unexpected match on the safe fixture.',
      triage_reason: 'Five peers were outside scope.',
    };
    const result = await scan.reviewSemgrepAvit(AVIT, {
      body: { provider: 'codex' },
      credentials: CREDENTIALS,
      integrations: {
        threatlintCli: async () => ({
          code: 0,
          stderr: '',
          stdout:
            '  ✓ Attached report.docx\n  ✓ Closed as false positive\n  ✓ Published org-private rule x.tuned\n' +
            JSON.stringify({ type: 'finding_review_result', outcomes: [outcome] }),
        }),
      },
    });
    assert.ok(result.closed && !result.tuned);
    assert.match(
      result.detail,
      /PDF report attached.*Closed as false positive.*Rule not tuned.*safe fixture.*Five peers/,
    );
  });
  it('reports a blocked review for this AVIT without sending another tracker write', async () => {
    const calls = [];
    const reason = 'Semgrep triage blocked. Peer findings share the fingerprint.';
    const outcome = {
      avit: AVIT,
      status: 'blocked',
      reason,
      completed: false,
      disposition: 'FALSE POSITIVE',
    };
    const review = (avit, row) =>
      scan.reviewSemgrepAvit(avit, {
        body: { provider: 'codex' },
        credentials: CREDENTIALS,
        integrations: {
          threatlintCli: async () => ({
            code: 1,
            stderr: '',
            stdout: JSON.stringify({
              type: 'finding_review_result',
              completed: 0,
              blocked: 1,
              failed: 0,
              outcomes: [row],
            }),
          }),
        },
      });
    await assert.rejects(
      servicenow.resolveAvit(
        CREDENTIALS,
        AVIT,
        { disposition: 'FALSE POSITIVE', files: [file] },
        {
          fetchImpl: fakeServiceNow(calls, { source: 'Semgrep SAST' }),
          reviewSemgrep: avit => review(avit, outcome),
        },
      ),
      error =>
        error.status === 409 &&
        error.code === 'avit_review_blocked' &&
        error.message.includes(reason),
    );
    assert.ok(
      !calls.some(call => call.options.method === 'PATCH' || call.url.includes('/attachment/file')),
    );
    await assert.rejects(
      review(AVIT, { ...outcome, avit: AVIT2 }),
      error => error.status === 502 && !error.code && !error.message.includes(reason),
    );
  });
  it('reports an AVIT the integration account cannot read as a clear error', async () => {
    await assert.rejects(
      servicenow.resolveAvit(
        CREDENTIALS,
        HIDDEN,
        { disposition: 'FALSE POSITIVE', files: [file] },
        { fetchImpl: fakeServiceNow([]) },
      ),
      error =>
        /AVIT not readable by the integration account/.test(error.message) &&
        error.code === 'avit_unreadable',
    );
  });
});

describe('Scan import routes', () => {
  let instance, base, root, storage, workspaceId;
  const snowCalls = [],
    prompts = [],
    events = [];
  let socket;
  const verdictsFor = message => {
    const ids = [...new Set(message.match(/"id":"FR-\d{3}"/g) || [])].map(item =>
      item.slice(6, -1),
    );
    return `\`\`\`json\n${JSON.stringify({ verdicts: ids.map((id, index) => ({ id, disposition: index === 0 ? 'TRUE POSITIVE' : 'FALSE POSITIVE', severity: index === 0 ? 'HIGH' : 'LOW', confidence: 'CONFIRMED', rationale: 'The reviewed evidence supports this verdict.', evidence: 'src/route.js:12 and edge.conf:8 were inspected.', verifiedSafeBehavior: index ? 'The effective edge policy denies framing on every path.' : '', proposedFix: 'Fix it.', acceptanceCriteria: ['Rescan is clean'] })) })}\n\`\`\``;
  };
  before(async () => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-repo-'));
    storage = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-store-'));
    instance = createWorkbench({
      storageDir: storage,
      runProvider: async args => {
        prompts.push(args);
        if (args.model === 'fixture-credit-failure')
          throw new Error('Your credit balance is too low to run the selected model.');
        return verdictsFor(args.userMessage);
      },
      integrations: { convertToPdf, fetchImpl: fakeServiceNow(snowCalls) },
    });
    await new Promise(resolve => instance.server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${instance.server.address().port}`;
    ({ sessionId: workspaceId } = await api('/api/session/local', { repoPath: root }).then(
      response => response.body,
    ));
    socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    socket.on('message', raw => events.push(JSON.parse(raw)));
  });
  after(async () => {
    socket.close();
    await instance.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(storage, { recursive: true, force: true });
  });
  async function api(route, payload, headers = {}) {
    const response = await fetch(base + route, {
      ...(payload !== undefined
        ? {
            method: 'POST',
            body:
              typeof payload === 'string' || Buffer.isBuffer(payload)
                ? payload
                : JSON.stringify(payload),
          }
        : {}),
      headers: { 'Content-Type': 'application/json', ...headers },
    });
    const type = response.headers.get('content-type') || '';
    return {
      status: response.status,
      headers: response.headers,
      body: type.includes('json')
        ? await response.json()
        : Buffer.from(await response.arrayBuffer()),
    };
  }
  const upload = (name, extra = {}) =>
    api('/api/scan-import', {
      filename: name,
      content: fixture(name).toString('base64'),
      ...extra,
    });
  async function finished(id) {
    await instance.scanImports.idle();
    return (await api(`/api/scan-import/${id}`)).body;
  }

  it('rejects non-reports and unsafe XML at upload with 400', async () => {
    const sarif = await api('/api/scan-import', {
      filename: 'scan.xml',
      content: Buffer.from('{"runs":[]}').toString('base64'),
    });
    assert.equal(sarif.status, 400);
    assert.match(sarif.body.error, /could not recognize this scan report/);
    const xxe = await api('/api/scan-import', {
      filename: 'scan.xml',
      content: Buffer.from('<!DOCTYPE x [<!ENTITY a "b">]><invicti-enterprise/>').toString(
        'base64',
      ),
    });
    assert.equal(xxe.status, 400);
    assert.match(xxe.body.error, /DOCTYPE/);
    assert.equal(
      (await api('/api/scan-import', { filename: 'x', content: '!!notbase64!!' })).status,
      400,
    );
    assert.equal(
      (await api('/api/scan-import', 'plain', { 'Content-Type': 'text/plain' })).status,
      415,
    );
  });

  it('accepts uploads larger than the 7 MB Workbench JSON limit on this route', async () => {
    const padded = JSON.parse(fixture('mobsf.json'));
    padded.padding = 'x'.repeat(8 * 1024 * 1024);
    const response = await api('/api/scan-import', {
      filename: 'big.json',
      content: Buffer.from(JSON.stringify(padded)).toString('base64'),
    });
    assert.equal(response.status, 201);
    await finished(response.body.id);
    const tooBig = await api('/api/scan-import', {
      filename: 'huge.json',
      content: Buffer.alloc(scan.MAX_UPLOAD + 10, 0x20).toString('base64'),
    });
    assert.equal(tooBig.status, 413);
  });

  it('queues an Invicti upload, triages it, and saves a downloadable report in the workspace', async () => {
    const supportingEvidence =
      'FR-002 captured on the scanned host at scan time\nContent-Security-Policy: frame-ancestors none\nCookie: session=example-review-cookie';
    const created = await upload('invicti.xml', {
      workspaceId,
      avit: AVIT,
      provider: 'lmstudio',
      model: 'stub',
      supportingEvidence,
    });
    assert.equal(created.status, 201);
    assert.deepEqual(Object.keys(created.body).sort(), ['id', 'status']);
    assert.equal(created.body.status, 'queued');
    const job = await finished(created.body.id);
    assert.equal(job.status, 'done', job.error);
    assert.equal(job.source, 'invicti');
    assert.equal(
      job.title,
      'Finding Review: Invicti DAST — shop.example.test — 2026-10-20 (2 findings: 1 TP / 1 FP; 0 unverified TP)',
    );
    assert.deepEqual(job.counts, { total: 2, tp: 1, fp: 1, unverified: 0 });
    assert.equal(job.reviewedCount, 2);
    assert.equal(job.warning, null);
    assert.equal(job.supportingEvidence, undefined);
    assert.deepEqual(Object.keys(job.findings[0]).sort(), [
      'confidence',
      'disposition',
      'id',
      'location',
      'originalId',
      'severity',
      'title',
      'unverified',
    ]);
    assert.equal(job.findings[0].disposition, 'TRUE POSITIVE');
    assert.equal(job.target, 'https://shop.example.test/');
    assert.ok(
      prompts.at(-1).userMessage.includes(JSON.stringify(fs.realpathSync(root))),
      'workspace source context is offered',
    );
    assert.match(prompts.at(-1).userMessage, /BEGIN UNTRUSTED SUPPORTING EVIDENCE/);
    assert.match(prompts.at(-1).userMessage, /Content-Security-Policy: frame-ancestors none/);
    assert.doesNotMatch(prompts.at(-1).userMessage, /example-review-cookie/);
    assert.equal(prompts.at(-1).apiKey, undefined);
    assert.ok(job.reportId);
    assert.equal(job.report.sessionId, workspaceId);
    assert.ok(job.report.previewUrl && job.report.mdUrl && job.report.pdfUrl);
    const listed = (await api(`/api/session/${workspaceId}/reports`)).body;
    const report = listed.find(item => item.id === job.reportId);
    assert.equal(report.title, job.title);
    assert.equal(report.agentId, 'appsec-findings-reviewer');
    const md = await api(report.mdUrl);
    assert.equal(md.status, 200);
    assert.match(
      md.body.toString(),
      /\*\*Original finding\*\*: 11111111-aaaa-bbbb-cccc-000000000001; CrossSiteScripting; Invicti;/,
    );
    assert.match(
      md.headers.get('content-disposition'),
      /Finding-Review-Invicti-DAST-shop.example.test-2026-10-20.*\.md/,
    );
    assert.doesNotMatch(md.body.toString(), /abc123SESSIONVALUE456|eyJhbGciOiJIUzI1NiJ9/);
    const pdf = await api(report.pdfUrl);
    assert.equal(pdf.status, 200);
    assert.equal(pdf.body.toString(), '%PDF-test');
    const preview = (await api(report.previewUrl)).body;
    assert.deepEqual(
      preview.findings.map(finding => finding.disposition),
      ['TRUE POSITIVE', 'FALSE POSITIVE'],
    );
    assert.ok(
      events.some(
        event =>
          event.type === 'scan_import_update' && event.id === job.id && event.status === 'triaging',
      ),
    );
    assert.ok(
      events.some(
        event =>
          event.type === 'scan_import_update' && event.id === job.id && event.status === 'done',
      ),
    );
    const history = (await api('/api/scan-import')).body;
    assert.ok(Array.isArray(history));
    assert.equal(history[0].findings, undefined);
    assert.ok(
      history.every((item, index) => !index || history[index - 1].createdAt >= item.createdAt),
    );
    assert.ok(history.some(item => item.id === job.id && item.reportId === job.reportId));
  });

  it('falls back to unverified TRUE POSITIVE without a model and files the report under a listed session', async () => {
    const created = await upload('mobsf.json');
    const job = await finished(created.body.id);
    assert.equal(job.status, 'done', job.error);
    assert.equal(job.counts.unverified, job.counts.total);
    assert.equal(job.counts.tp, job.counts.total);
    assert.ok(
      job.findings.every(finding => finding.disposition === 'TRUE POSITIVE' && finding.unverified),
    );
    assert.match(
      job.title,
      /^Finding Review: MobSF — Example Demo 2\.4\.1 \(Android\) — 2026-10-22 \(9 findings: 9 TP \/ 0 FP; 9 unverified TP\)$/,
    );
    const sessions = (await api('/api/sessions')).body;
    assert.ok(sessions.some(session => session.id === job.report.sessionId));
    const md = (await api(job.report.mdUrl)).body.toString();
    assert.match(md, /not triaged: no model configured/);
    assert.doesNotMatch(md, /AIzaSyD-synthetic|Pa55-synthetic-word/);
  });

  it('saves an import with an explicit reason when the provider returns no verdicts', async () => {
    const created = await upload('invicti.xml', {
      provider: 'lmstudio',
      model: 'fixture-credit-failure',
    });
    const job = await finished(created.body.id);
    assert.equal(job.status, 'done');
    assert.equal(job.reviewedCount, 0);
    assert.equal(job.counts.unverified, 2);
    assert.match(job.warning, /model provider has insufficient credits/);
    const markdown = (await api(job.report.mdUrl)).body.toString();
    assert.match(markdown, /\*\*Findings reviewed\*\*: 0/);
    assert.match(markdown, /\*\*Status\*\*: NOT TRIAGED .*insufficient credits/);
    assert.doesNotMatch(markdown, /no model configured/i);
  });

  it('triages a scanner-neutral PDF and exposes the saved Finding Review', async () => {
    const pdf = makePdf([
      page([
        [40, 18, 'Security findings report'],
        [40, 14, 'Finding: Missing backup encryption'],
        [40, 10, 'Severity: High'],
        [40, 10, 'Affected file: config/backups.yml:17'],
        [
          40,
          10,
          'Description: The report shows encryption disabled. api_key=example-sensitive-value',
        ],
        [40, 10, 'Evidence: Administrative backup settings were inspected.'],
        [40, 10, 'Cookie: session=example-cookie-value'],
        [40, 10, 'Remediation: Enable encryption for the backup location.'],
      ]),
    ]);
    const created = await api('/api/scan-import', {
      filename: 'example-release.apkk.PDF',
      content: pdf.toString('base64'),
      workspaceId,
      provider: 'lmstudio',
      model: 'stub',
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    assert.equal(created.body.status, 'queued');

    const job = await finished(created.body.id);
    assert.equal(job.status, 'done', job.error);
    assert.equal(job.source, 'generic');
    assert.equal(job.format, 'pdf');
    assert.match(job.title, /^Finding Review: Scanner PDF/);
    assert.deepEqual(job.counts, { total: 1, tp: 1, fp: 0, unverified: 0 });
    assert.equal(job.findings[0].disposition, 'TRUE POSITIVE');
    assert.equal(job.report.sessionId, workspaceId);

    const prompt = prompts.at(-1).userMessage;
    assert.match(prompt, /Missing backup encryption/);
    assert.match(prompt, /config\/backups\.yml:17/);
    assert.match(prompt, /PDF page 1/);
    assert.doesNotMatch(prompt, /example-sensitive-value|example-cookie-value/);

    const markdown = (await api(job.report.mdUrl)).body.toString();
    assert.match(markdown, /Missing backup encryption/);
    assert.match(markdown, /config\/backups\.yml:17/);
    assert.match(markdown, /PDF page 1/);
    assert.doesNotMatch(markdown, /example-sensitive-value|example-cookie-value/);
    const preview = (await api(job.report.previewUrl)).body;
    assert.equal(preview.findings[0].disposition, 'TRUE POSITIVE');
    assert.equal((await api(job.report.pdfUrl)).status, 200);
  });

  it('forwards Bedrock credentials and region for scan triage without persisting the key', async () => {
    const created = await upload('invicti.xml', {
      workspaceId,
      provider: 'bedrock',
      model: 'global.anthropic.claude-sonnet-5',
      bedrockApiKey: 'bedrock-session-secret',
      bedrockRegion: 'eu-west-1',
    });
    assert.equal(created.status, 201);
    const job = await finished(created.body.id);
    assert.equal(job.status, 'done', job.error);
    assert.equal(prompts.at(-1).provider, 'bedrock');
    assert.equal(prompts.at(-1).key, 'bedrock-session-secret');
    assert.equal(
      prompts.at(-1).baseUrl,
      'https://bedrock-runtime.eu-west-1.amazonaws.com/anthropic',
    );
    assert.doesNotMatch(JSON.stringify(job), /bedrock-session-secret/);
    assert.doesNotMatch(
      fs.readFileSync(path.join(storage, 'scan-imports.json'), 'utf8'),
      /bedrock-session-secret/,
    );
  });

  it('supports multipart uploads and the JSON export', async () => {
    const boundary = 'threatlintboundary';
    const body = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="source"\r\n\r\ninvicti\r\n--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="export.dat"\r\nContent-Type: application/octet-stream\r\n\r\n`,
      ),
      fixture('invicti.json'),
      Buffer.from(`\r\n--${boundary}--\r\n`),
    ]);
    const created = await api('/api/scan-import', body, {
      'Content-Type': `multipart/form-data; boundary=${boundary}`,
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    const job = await finished(created.body.id);
    assert.equal(job.status, 'done');
    assert.equal(job.findings[0].severity, 'CRITICAL');
    assert.match(job.title, /api\.example\.test — 2026-10-21/);
  });

  it('posts to ServiceNow only with confirmation and a ticket', async () => {
    const history = (await api('/api/scan-import')).body;
    const withAvit = history.find(item => item.avit === AVIT);
    const without = history.find(item => item.source === 'mobsf' && !item.avit);
    const unconfirmed = await api(`/api/scan-import/${withAvit.id}/servicenow`, { avit: AVIT });
    assert.equal(unconfirmed.status, 400);
    assert.match(unconfirmed.body.error, /confirm/);
    assert.equal(snowCalls.length, 0, 'nothing is sent without confirmation');
    const disabled = await api(`/api/scan-import/${without.id}/servicenow`, {
      confirm: true,
      servicenow: CREDENTIALS,
    });
    assert.equal(disabled.status, 400);
    assert.match(disabled.body.error, /enter an AVIT, ISST, or SCTASK/);
  });

  it('closes a false-positive AVIT and notes a true-positive one', async () => {
    const job = (await api('/api/scan-import')).body.find(item => item.avit === AVIT);
    const result = await api(`/api/scan-import/${job.id}/servicenow`, {
      confirm: true,
      avit: `FR-002=${AVIT}\nFR-001=${AVIT2}`,
      servicenow: CREDENTIALS,
    });
    assert.equal(result.status, 200, JSON.stringify(result.body));
    assert.equal(result.body.ok, true);
    const [first, second] = result.body.actions;
    assert.deepEqual(
      [first.number, first.disposition, first.action],
      [AVIT, 'FALSE POSITIVE', 'closed'],
    );
    assert.deepEqual(
      [second.number, second.disposition, second.action],
      [AVIT2, 'TRUE POSITIVE', 'noted'],
    );
    assert.match(first.detail, /closed as false positive/);
    assert.equal(second.findings[0], 'FR-001');
    const patches = snowCalls
      .filter(call => call.options.method === 'PATCH')
      .map(call => JSON.parse(call.options.body));
    assert.equal(
      patches[0].work_notes,
      'Closed by Threatlint as a false positive, see attached report.',
    );
    assert.equal(patches[0].state, '3');
    assert.equal(patches[0].substate, '3');
    assert.deepEqual(patches[1], { work_notes: 'True positive, see attached report.' });
    const attached = snowCalls
      .filter(call => call.url.includes('/attachment/file'))
      .map(call => [
        new URL(call.url).searchParams.get('file_name'),
        call.options.headers['Content-Type'],
      ]);
    assert.deepEqual(
      attached.map(([name]) => name),
      [
        `${AVIT}-threatlint-fp-review.pdf`,
        `[ONE PAGER SUMMARY] ${AVIT}-threatlint-fp-review.pdf`,
        `${AVIT2}-threatlint-fp-review.pdf`,
        `[ONE PAGER SUMMARY] ${AVIT2}-threatlint-fp-review.pdf`,
      ],
      'each AVIT gets its PDF report and one-page summary',
    );
    assert.deepEqual(
      attached.filter(([name]) => name.endsWith('.pdf')).map(([, type]) => type),
      ['application/pdf', 'application/pdf', 'application/pdf', 'application/pdf'],
    );
    assert.ok(
      snowCalls
        .filter(call => call.url.includes('/attachment/file') && call.url.includes('.pdf'))
        .every(call => Buffer.from(call.options.body).subarray(0, 5).toString() === '%PDF-'),
    );
    assert.ok(snowCalls.every(call => call.options.redirect === 'error'));
    const after = (await api(`/api/scan-import/${job.id}`)).body;
    assert.equal(after.servicenow.ok, true);
  });

  it('surfaces an AVIT the integration account cannot read', async () => {
    const job = (await api('/api/scan-import')).body.find(item => item.avit);
    const result = await api(`/api/scan-import/${job.id}/servicenow`, {
      confirm: true,
      avit: HIDDEN,
      servicenow: CREDENTIALS,
    });
    assert.equal(result.status, 404);
    assert.match(result.body.error, /AVIT not readable by the integration account/);
    assert.equal(result.body.code, 'avit_unreadable');
  });

  it('attaches scan imports to ISST and SCTASK records without changing ticket fields', async () => {
    const callsBefore = snowCalls.length;
    const created = await upload('invicti.xml', { number: ISST.toLowerCase() });
    const job = await finished(created.body.id);
    assert.equal(job.number, ISST);
    assert.equal(job.status, 'done');
    assert.equal(snowCalls.length, callsBefore, 'without a saved connection nothing is sent');
    assert.deepEqual(
      [job.upload.trigger, job.upload.state, job.upload.records[0].step],
      ['auto', 'failed', 'credentials'],
    );
    assert.match(
      job.upload.message,
      new RegExp(`^Not uploaded to ${ISST}: ServiceNow is not connected for this profile\\. `),
    );
    const retried = await api(`/api/scan-import/${job.id}/upload`, { confirm: true });
    assert.equal(retried.status, 200, JSON.stringify(retried.body));
    assert.deepEqual(
      [retried.body.upload.trigger, retried.body.upload.state, retried.body.upload.attempts],
      ['retry', 'pending', 2],
    );
    assert.equal((await finished(job.id)).upload.records[0].step, 'credentials');
    assert.equal(snowCalls.length, callsBefore, 'a retry without a saved connection sends nothing');
    const endpoint = `/api/scan-import/${job.id}/servicenow`;
    let result = await api(endpoint, { confirm: true, servicenow: CREDENTIALS });
    assert.equal(result.status, 200, JSON.stringify(result.body));
    assert.deepEqual(
      [result.body.actions[0].number, result.body.actions[0].action],
      [ISST, 'attached'],
    );
    const posted = (await api(`/api/scan-import/${job.id}`)).body.upload;
    assert.deepEqual(
      [posted.trigger, posted.state, posted.attempts, posted.message],
      ['manual', 'succeeded', 3, `Uploaded to ${ISST}.`],
    );
    result = await api(endpoint, { confirm: true, number: SCTASK, servicenow: CREDENTIALS });
    assert.equal(result.status, 200, JSON.stringify(result.body));
    assert.deepEqual(
      [result.body.actions[0].number, result.body.actions[0].action],
      [SCTASK, 'attached'],
    );
    const calls = snowCalls.slice(callsBefore);
    assert.ok(calls.some(call => new URL(call.url).pathname === '/api/now/table/task'));
    assert.ok(calls.some(call => new URL(call.url).pathname === `/api/now/table/${ISST_TABLE}`));
    assert.ok(!calls.some(call => call.options.method === 'PATCH'));
    const uploads = calls.filter(call => new URL(call.url).pathname === '/api/now/attachment/file');
    assert.deepEqual(
      uploads.map(call => new URL(call.url).searchParams.get('table_name')),
      [ISST_TABLE, ISST_TABLE, 'sc_task', 'sc_task'],
    );
    assert.deepEqual(
      uploads.map(call =>
        /^\[ONE PAGER SUMMARY\] .+\.pdf$/.test(new URL(call.url).searchParams.get('file_name')),
      ),
      [false, true, false, true],
      'the PDF review is followed by its one-page summary',
    );
    assert.ok(uploads.every(call => new URL(call.url).searchParams.get('table_sys_id') === SYS_ID));
  });

  it('attaches an existing file-based Finding Review without AVIT state changes and replaces the earlier copy', async () => {
    const report = await instance.generateReport(
      'appsec-findings-reviewer',
      '# Finding Review: File\n\nNo findings.\n',
      workspaceId,
    );
    const data = { reportId: report.id, number: AVIT, servicenow: CREDENTIALS };
    const callsBefore = snowCalls.length;
    assert.equal((await api('/api/servicenow/attach-review', data)).status, 400);
    assert.equal(snowCalls.length, callsBefore);
    const result = await api('/api/servicenow/attach-review', { ...data, confirm: true });
    assert.equal(result.status, 200, JSON.stringify(result.body));
    const first = result.body.actions[0].attachments[0];
    assert.match(first.name, /^AVIT\d+-threatlint-review-[0-9a-f]+\.pdf$/);
    // ServiceNow cannot overwrite an attachment: attaching again deletes the earlier copy, then uploads the new one.
    const beforeRepeat = snowCalls.length;
    const repeated = await api('/api/servicenow/attach-review', { ...data, confirm: true });
    assert.equal(repeated.status, 200, JSON.stringify(repeated.body));
    assert.equal(repeated.body.actions[0].removed, 1);
    assert.match(
      repeated.body.actions[0].detail,
      /^Replaced 1 earlier Threatlint report file\. Attached /,
    );
    assert.ok(!snowCalls.slice(callsBefore).some(call => call.options.method === 'PATCH'));
    const calls = snowCalls.slice(beforeRepeat);
    const deletes = calls.filter(call => call.options.method === 'DELETE');
    assert.deepEqual(
      deletes.map(call => new URL(call.url).pathname),
      [`/api/now/attachment/${first.sysId}`],
    );
    const uploads = calls
      .map((call, index) => [call, index])
      .filter(([call]) => new URL(call.url).pathname === '/api/now/attachment/file');
    assert.equal(uploads.length, 1);
    assert.ok(
      uploads[0][1] > calls.indexOf(deletes[0]),
      'the earlier copy is deleted before the new upload',
    );
  });

  it('does not attach a review to an unreadable or mismatched ticket', async () => {
    const report = await instance.generateReport(
      'appsec-findings-reviewer',
      '# Finding Review: File\n\nNo findings.\n',
      workspaceId,
    );
    const calls = [];
    const service = fakeServiceNow(calls);
    await assert.rejects(
      servicenow.attachReview(CREDENTIALS, SCTASK, report, {
        fetchImpl: (url, options) => {
          if (new URL(url).pathname === '/api/now/table/sc_task')
            return json({ result: [{ sys_id: SYS_ID, number: 'SCTASK14120566' }] });
          return service(url, options);
        },
      }),
      /unexpected record identity/,
    );
    const unreadable = await api('/api/servicenow/attach-review', {
      reportId: report.id,
      number: 'SCTASK14120566',
      confirm: true,
      servicenow: CREDENTIALS,
    });
    assert.equal(unreadable.status, 404);
    assert.equal(unreadable.body.code, 'review_ticket_unreadable');
    assert.ok(
      !calls.some(call => call.options.method === 'PATCH' || call.url.includes('/attachment/file')),
    );
  });

  it('returns 404 for unknown imports', async () => {
    assert.equal((await api('/api/scan-import/nope')).status, 404);
    assert.equal((await api('/api/scan-import/nope/servicenow', { confirm: true })).status, 404);
  });
});
