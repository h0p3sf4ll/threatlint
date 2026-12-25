'use strict';
// Never read the developer's saved ~/.threatlint config.
process.env.THREATLINT_HOME = require('node:fs').mkdtempSync(
  require('node:path').join(require('node:os').tmpdir(), 'threatlint-home-'),
);
for (const name of [
  'THREATLINT_DOJO_URL',
  'THREATLINT_DOJO_TOKEN',
  'THREATLINT_SONAR_URL',
  'THREATLINT_SONAR_TOKEN',
])
  delete process.env[name];
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const scan = require('../lib/scan-import.cjs');
const { parseReport } = require('../lib/reports.cjs');
const { registerTriageRoutes } = require('../lib/routes/triage.cjs');
const { makePdf, page } = require('./helpers/pdf-fixture.cjs');
const { PAIRS, pairKey } = require('./helpers/scan-source-fixtures.cjs');

/*
 * Characterization of the source-keyed routing in scan import, recorded on the code before the scan-source catalog:
 * which hint accepts which upload, which detector wins when an upload matches two, the exact refusals, what an
 * uncatalogued source does in the renderers and in triage, which persisted job sources may post back to DefectDojo
 * or SonarQube without references, and how the rendered scanner origin routes false-positive tuning.
 */

const FIXTURES = path.join(__dirname, 'fixtures/scan-import');
const fixtureJson = name => JSON.parse(fs.readFileSync(path.join(FIXTURES, name), 'utf8'));
const upload = value => Buffer.from(JSON.stringify(value));
const MISMATCH =
  /^This report does not match the selected scanner\. Choose Auto-detect and try again\.$/;
const HINTS = [
  'auto',
  'invicti',
  'mobsf',
  'defectdojo',
  'sonarqube',
  'generic',
  'semgrep',
  'trivy',
  'sarif',
  'codesonar',
  'datadog-saist',
  'owasp-abap',
  'tickets',
];
const HINT_MESSAGE =
  'source must be one of: auto, invicti, mobsf, defectdojo, sonarqube, generic, semgrep, trivy, sarif, codesonar, datadog-saist, owasp-abap, tickets';
/** The hints each upload is accepted under; every other hint is refused as a mismatch. */
const ACCEPTED = {
  'invicti:xml': ['auto', 'invicti'],
  'invicti:json': ['auto', 'invicti'],
  'invicti:pdf': ['auto', 'invicti'],
  'mobsf:json': ['auto', 'mobsf'],
  'mobsf:pdf': ['auto', 'mobsf'],
  'tickets:json': ['auto', 'tickets'],
  'semgrep:json': ['auto', 'semgrep'],
  'trivy:json': ['auto', 'trivy'],
  'sarif:json': ['auto', 'sarif'],
  'codesonar:json': ['auto', 'sarif', 'codesonar'],
  'datadog-saist:json': ['auto', 'sarif', 'datadog-saist'],
  'owasp-abap:json': ['auto', 'sarif', 'owasp-abap'],
  'owasp-abap:xlsx': ['auto', 'sarif', 'owasp-abap'],
  'defectdojo:json': ['auto', 'defectdojo'],
  'sonarqube:json': ['auto', 'sonarqube'],
  'generic:pdf': ['auto', 'generic'],
};

describe('Feature: scan-report hints accept only their own source', () => {
  it('Scenario: Given an unknown, misspelled or prototype-key hint, when an upload is read, then it is refused with the exact list of sources in catalog order', async () => {
    const content = fs.readFileSync(path.join(FIXTURES, 'invicti.json'));
    for (const hint of ['sonarqub', 'checkmarx', '__proto__', 'constructor', 'toString', '']) {
      await assert.rejects(scan.readReport(content, hint), error => {
        assert.equal(error.status, 400, hint);
        assert.equal(error.message, HINT_MESSAGE, hint);
        return true;
      });
      assert.throws(() => scan.detect(content.toString('utf8'), hint), { message: HINT_MESSAGE });
    }
  });

  it('Scenario: Given the synthetic uploads, when their keys are compared with the hint matrix, then every upload has a row in ACCEPTED and every row has an upload', () => {
    assert.deepEqual(
      PAIRS.map(pairKey).sort(),
      Object.keys(ACCEPTED).sort(),
      'Add a row to ACCEPTED in web/tests/scan-source-routing.test.cjs for each PAIRS fixture',
    );
  });

  for (const pair of PAIRS) {
    const key = pairKey(pair);
    // A pair with no row is reported by the scenario above, not by a TypeError while the suite is built.
    const accepted = ACCEPTED[key] || [];
    it(`Scenario: Given the ${key} upload, when it is read under each of the 13 hints, then exactly ${accepted.join(', ')} accept it under its own source and the rest refuse it as a mismatch`, async () => {
      assert.ok(Object.hasOwn(ACCEPTED, key), `Add ${key} to ACCEPTED`);
      const content = await pair.build();
      for (const hint of HINTS) {
        if (accepted.includes(hint)) {
          const detected = await scan.readReport(content, hint);
          assert.deepEqual([detected.source, detected.format], [pair.source, pair.format], hint);
        } else
          await assert.rejects(scan.readReport(content, hint), error => {
            assert.equal(error.status, 400, hint);
            assert.match(error.message, MISMATCH, hint);
            return true;
          });
      }
    });
  }

  it('Scenario: Given an Invicti PDF that lists no findings and says so, when it is read, then the native source is kept and the hint is checked against it', async () => {
    const invicti = makePdf([
      page([
        [40, 9, '10/20/2026 09:00 AM (UTC)'],
        [40, 18, 'Detailed Scan Report'],
        [40, 9, 'https://shop.example.test/'],
        [40, 9, 'Scan Time : 10/20/2026 08:55 AM'],
        [40, 12, 'Vulnerabilities'],
        [40, 9, 'No vulnerabilities were found.'],
      ]),
    ]);
    const detected = await scan.readReport(invicti, 'auto');
    assert.deepEqual([detected.source, detected.format], ['invicti', 'pdf']);
    assert.equal(detected.document.findings.length, 0);
    assert.equal((await scan.readReport(invicti, 'invicti')).source, 'invicti');
    await assert.rejects(scan.readReport(invicti, 'generic'), { message: MISMATCH });
  });
});

describe('Feature: detection order decides between uploads that match two sources', () => {
  const read = async value => {
    const detected = await scan.readReport(upload(value), 'auto');
    return detected.source;
  };
  it('Scenario: Given a DefectDojo findings list that also has version and results, when it is detected, then it is DefectDojo, not Semgrep', async () => {
    const dojo = fixtureJson('defectdojo-findings.json');
    assert.equal(await read({ version: '2.40.0', ...dojo }), 'defectdojo');
  });
  it('Scenario: Given a MobSF report that also has a SonarQube-shaped issues list, when it is detected, then it is MobSF', async () => {
    const mobsf = fixtureJson('mobsf.json');
    const issues = [{ key: 'AYxExampleKey01', rule: 'python:S5332', component: 'web:app.py' }];
    assert.equal(await read({ ...mobsf, issues }), 'mobsf');
  });
  it('Scenario: Given an empty SonarQube search page, when it is detected, then it is SonarQube', async () => {
    assert.equal(await read({ paging: { pageIndex: 1, total: 0 }, issues: [] }), 'sonarqube');
    assert.equal(await read({ total: 0, hotspots: [] }), 'sonarqube');
  });
  it('Scenario: Given tracker tickets beside SARIF runs, when it is detected, then tracker tickets win, and SARIF wins over a Trivy shape', async () => {
    const runs = [{ tool: { driver: { name: 'Bandit' } }, results: [] }];
    assert.equal(await read({ threatlintFindings: [], version: '2.1.0', runs }), 'tickets');
    assert.equal(await read({ version: '2.1.0', runs, SchemaVersion: 2, Results: [] }), 'sarif');
  });
  it('Scenario: Given SARIF runs, when the driver names a vendor, then the vendor source is chosen by its driver name or organization', async () => {
    const sarif = (name, organization) => ({
      version: '2.1.0',
      runs: [{ tool: { driver: { name, organization } }, results: [] }],
    });
    assert.equal(await read(sarif('GrammaTech scanner')), 'codesonar');
    assert.equal(await read(sarif('Analyzer', 'CodeSecure')), 'codesonar');
    assert.equal(await read(sarif('Datadog Code Security')), 'datadog-saist');
    assert.equal(await read(sarif('abap code scanner')), 'owasp-abap');
    assert.equal(await read(sarif('SonarQube SARIF')), 'sarif');
  });
});

describe('Feature: extraction refuses a source:format with no parser', () => {
  it('Scenario: Given a catalogued source with an unsupported format, when it is extracted, then it fails 400 naming the label and format', () => {
    assert.throws(() => scan.extract({ source: 'mobsf', format: 'xml', document: {} }), {
      status: 400,
      message: 'MobSF xml reports are not supported',
    });
    assert.throws(() => scan.extract({ source: 'generic', format: 'json', document: {} }), {
      status: 400,
      message: 'Scanner PDF json reports are not supported',
    });
  });
  it('Scenario: Given an unknown source, when it is extracted, then it fails 400 naming the raw source', () => {
    assert.throws(() => scan.extract({ source: 'checkmarx', format: 'json', document: {} }), {
      status: 400,
      message: 'checkmarx json reports are not supported',
    });
  });
  it('Scenario: Given a prototype-key source, when it is extracted, then it fails 400 naming the raw source', () => {
    for (const source of ['__proto__', 'constructor', 'toString'])
      assert.throws(() => scan.extract({ source, format: 'json', document: {} }), {
        status: 400,
        message: `${source} json reports are not supported`,
      });
  });
});

describe('Feature: the scanner-confirmation clause of a finding', () => {
  const render = parsed =>
    scan.reportMarkdown(parsed, new Map(), {
      filename: 'x.json',
      uploadedAt: new Date('2026-11-01T00:00:00Z'),
    });
  const withoutUrls = parsed => ({
    ...parsed,
    findings: parsed.findings.map(finding => ({ ...finding, url: '' })),
  });
  it('Scenario: Given Invicti findings with no URL, when the report is rendered, then each still says whether the scanner confirmed it', async () => {
    const parsed = scan.extract(
      await scan.readReport(fs.readFileSync(path.join(FIXTURES, 'invicti.json')), 'auto'),
    );
    const markdown = render(withoutUrls(parsed));
    assert.equal(
      markdown.match(/; (?:not )?confirmed by the scanner\n/g)?.length,
      parsed.findings.length,
    );
  });
  it('Scenario: Given MobSF findings with no URL, when the report is rendered, then none carries the clause', async () => {
    const parsed = scan.extract(
      await scan.readReport(fs.readFileSync(path.join(FIXTURES, 'mobsf.json')), 'auto'),
    );
    assert.doesNotMatch(render(withoutUrls(parsed)), /confirmed by the scanner/);
  });
  it('Scenario: Given a Semgrep finding that carries a URL, when the report is rendered, then it carries the clause', async () => {
    const pair = PAIRS.find(item => pairKey(item) === 'semgrep:json');
    const parsed = scan.extract(await scan.readReport(await pair.build(), 'auto'));
    const markdown = render({
      ...parsed,
      findings: [{ ...parsed.findings[0], url: 'https://app.example.test/search' }],
    });
    assert.match(markdown, /; not confirmed by the scanner\n/);
  });
});

describe('Feature: a source the catalog does not list is refused by the renderers and triage', () => {
  const parsedInvicti = async () =>
    scan.extract(
      await scan.readReport(fs.readFileSync(path.join(FIXTURES, 'invicti.json')), 'auto'),
    );
  const UNCATALOGUED = ['checkmarx', 'sonarqub', '__proto__', 'constructor', undefined];
  const refused = source => ({ status: 400, message: `${source} reports are not supported` });
  it('Scenario: Given an uncatalogued source, when the report is titled, then it throws a 400 instead of falling to the Invicti DAST title', async () => {
    const base = await parsedInvicti();
    for (const source of UNCATALOGUED)
      assert.throws(
        () => scan.reportTitle({ ...base, source }, null, new Date('2026-11-01T00:00:00Z')),
        refused(source),
      );
  });
  it('Scenario: Given an uncatalogued source, when the report Markdown is rendered, then it throws a 400 instead of naming an undefined scanner', async () => {
    const base = await parsedInvicti();
    for (const source of UNCATALOGUED)
      assert.throws(
        () =>
          scan.reportMarkdown({ ...base, source }, new Map(), {
            filename: 'x.json',
            uploadedAt: new Date('2026-11-01T00:00:00Z'),
          }),
        refused(source),
      );
  });
  it('Scenario: Given an uncatalogued source and model settings, when triage runs, then it throws a 400 and the model is never called', async () => {
    const base = await parsedInvicti();
    for (const source of UNCATALOGUED) {
      const prompts = [];
      await assert.rejects(
        scan.triage(
          { ...base, source },
          {
            settings: { provider: 'lmstudio', model: 'stub' },
            emptyRepo: os.tmpdir(),
            filename: 'x.json',
            override: async args => {
              prompts.push(args.userMessage);
              return '{"verdicts":[]}';
            },
          },
        ),
        refused(source),
      );
      assert.deepEqual(prompts, []);
    }
  });
  it('Scenario: Given an uncatalogued source and no model, when triage runs, then it throws a 400 instead of returning fallback verdicts', async () => {
    const base = await parsedInvicti();
    await assert.rejects(scan.triage({ ...base, source: 'checkmarx' }, { settings: null }), {
      status: 400,
      message: 'checkmarx reports are not supported',
    });
  });
});

/** An import runner whose persisted index holds one finished job from `source`; reports are never found. */
function finishedJob(t, source) {
  const { createStore } = require('../lib/store.cjs');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-writeback-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const job = {
    id: 'job-1',
    status: 'done',
    source,
    format: 'json',
    filename: 'upload.json',
    reportId: 'report-1',
    findings: [{ id: 'FR-001', originalId: 'DOJO-1201' }],
    createdAt: 1,
  };
  fs.writeFileSync(path.join(root, 'scan-imports.json'), JSON.stringify([job]));
  const imports = scan.createScanImports({
    store: createStore(root),
    reports: { find: () => null },
  });
  t.after(() => imports.close());
  return imports;
}

describe('Feature: only a DefectDojo or SonarQube import posts back without references', () => {
  const gatePassed = { status: 404, message: 'The triage report is no longer available' };
  const refused = label => ({
    status: 400,
    message: `Posting to ${label} is disabled: this upload did not come from ${label}. Enter the ${label} reference (or finding-id=reference pairs) to post.`,
  });
  it('Scenario: Given a finished DefectDojo import, when it posts to DefectDojo without references, then the gate opens, and SonarQube refuses it', async t => {
    const imports = finishedJob(t, 'defectdojo');
    await assert.rejects(imports.postScanner('job-1', { tool: 'dojo', confirm: true }), gatePassed);
    await assert.rejects(
      imports.postScanner('job-1', { tool: 'sonar', confirm: true }),
      refused('SonarQube'),
    );
  });
  it('Scenario: Given a finished SonarQube import, when it posts to SonarQube without references, then the gate opens, and DefectDojo refuses it', async t => {
    const imports = finishedJob(t, 'sonarqube');
    await assert.rejects(
      imports.postScanner('job-1', { tool: 'sonar', confirm: true }),
      gatePassed,
    );
    await assert.rejects(
      imports.postScanner('job-1', { tool: 'dojo', confirm: true }),
      refused('DefectDojo'),
    );
  });
  for (const source of [
    'invicti',
    'semgrep',
    'sarif',
    'tickets',
    'generic',
    '__proto__',
    'constructor',
    'toString',
    'sonarqub',
    'dojo',
    'sonar',
  ])
    it(`Scenario: Given a finished job whose persisted source is ${JSON.stringify(source)}, when it posts without references, then both tools refuse it`, async t => {
      const imports = finishedJob(t, source);
      await assert.rejects(
        imports.postScanner('job-1', { tool: 'dojo', confirm: true }),
        refused('DefectDojo'),
      );
      await assert.rejects(
        imports.postScanner('job-1', { tool: 'sonar', confirm: true }),
        refused('SonarQube'),
      );
    });
});

/** Captures Express-style route registrations so handlers run without a listening server. */
function fakeApp() {
  const routes = new Map();
  const app = {};
  for (const method of ['get', 'post', 'delete'])
    app[method] = (route, handler) => routes.set(`${method.toUpperCase()} ${route}`, handler);
  async function call(key, body) {
    const res = {
      statusCode: 200,
      body: undefined,
      headersSent: false,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(value) {
        this.body = value;
        this.headersSent = true;
        return this;
      },
      end() {
        this.headersSent = true;
        return this;
      },
    };
    await routes.get(key)({ body, params: {}, query: body }, res);
    return res;
  }
  return { app, call };
}

describe('Feature: the scanner origin an import renders routes false-positive tuning', () => {
  const FALSE_POSITIVE =
    '{"verdicts":[{"id":"FR-001","disposition":"FALSE POSITIVE","severity":"LOW","confidence":"CONFIRMED","rationale":"The flagged value is a constant.","evidence":"Reviewed src/app.js:3, which only reads a constant.","verifiedSafeBehavior":"No request input reaches the flagged call.","blastRadius":"this finding"}]}';
  /** Renders a Finding Review for the pair with FR-001 as FALSE POSITIVE and asks the tuning route to act on it. */
  async function tune(t, key, { stripOrigin = false, confirmed = {} } = {}) {
    const pair = PAIRS.find(item => pairKey(item) === key);
    const parsed = scan.extract(await scan.readReport(await pair.build(), 'auto'));
    const verdicts = await scan.triage(parsed, {
      settings: { provider: 'lmstudio', model: 'stub' },
      emptyRepo: os.tmpdir(),
      filename: pair.filename,
      override: async () => FALSE_POSITIVE,
    });
    let markdown = scan.reportMarkdown(parsed, verdicts, {
      filename: pair.filename,
      model: 'lmstudio stub',
      uploadedAt: new Date('2026-11-01T00:00:00Z'),
    });
    if (stripOrigin) markdown = markdown.replace(/^\*\*Scanner origin\*\*: .*\n/gm, '');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tuning-origin-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const mdPath = path.join(dir, 'report-1.md');
    fs.writeFileSync(mdPath, markdown);
    // The label is what createScanImports saves as source.scanner (pinned in the scan-source goldens).
    const label = require('./fixtures/scan-import/source-goldens.json').pairs[key].job
      .reportScanner;
    const report = {
      id: 'report-1',
      agentId: 'appsec-findings-reviewer',
      label: 'Fixture',
      mdPath,
      source: { kind: 'scan-import', scanner: label },
    };
    const hosts = [];
    const fetchImpl = async url => {
      hosts.push(new URL(url).host);
      return { ok: true, status: 200, text: async () => '{}' };
    };
    const { app, call } = fakeApp();
    registerTriageRoutes(app, {
      reports: {
        find: id => (id === 'report-1' ? { report, session: {} } : null),
        read: () => parseReport(markdown, 'appsec-findings-reviewer'),
      },
      integrations: { fetchImpl, semgrepToken: async () => '' },
    });
    process.env.THREATLINT_SONAR_URL = 'https://sonar.example.test';
    process.env.THREATLINT_SONAR_TOKEN = 'squ_fixture_token';
    const named = { reportId: 'report-1', findingId: 'FR-001' };
    try {
      const { body: asked } = await call('GET /api/triage/scanner-tuning', named);
      const res = await call('POST /api/triage/scanner-tuning', {
        ...{ ...named, confirm: true, issue: asked.issue, server: asked.server },
        ...confirmed,
      });
      return { res, hosts, asked };
    } finally {
      delete process.env.THREATLINT_SONAR_URL;
      delete process.env.THREATLINT_SONAR_TOKEN;
    }
  }
  it('Scenario: Given a SonarQube import with a false positive, when tuning is confirmed, then it resolves the SonarQube issue on the SonarQube host', async t => {
    const { res, hosts, asked } = await tune(t, 'sonarqube:json');
    assert.equal(res.statusCode, 200, JSON.stringify(res.body));
    assert.equal(res.body.scanner, 'sonarqube');
    assert.ok(hosts.length > 0);
    assert.ok(hosts.every(host => host === 'sonar.example.test'));
    // What the person is asked about before that.
    assert.match(asked.issue, /^SONAR-/);
    assert.equal(asked.server, 'https://sonar.example.test');
  });
  for (const [name, value] of [
    ['issue', 'SONAR-another1'],
    ['server', 'https://another.example.test'],
    ['issue', undefined],
    ['server', undefined],
  ])
    it(`Scenario: Given a SonarQube false positive, when ${value ? 'another' : 'no'} ${name} was confirmed than it names now, then nothing is changed`, async t => {
      const { res, hosts } = await tune(t, 'sonarqube:json', { confirmed: { [name]: value } });
      assert.equal(res.statusCode, 409, JSON.stringify(res.body));
      assert.match(res.body.error, /Nothing was changed\. Try again\.$/);
      assert.deepEqual(hosts, []);
    });
  it('Scenario: Given a SonarQube import whose findings carry no scanner origin line, when tuning is confirmed, then the saved label "SonarQube" alone routes it to SonarQube', async t => {
    const { res, hosts } = await tune(t, 'sonarqube:json', { stripOrigin: true });
    assert.equal(res.statusCode, 200, JSON.stringify(res.body));
    assert.equal(res.body.scanner, 'sonarqube');
    assert.ok(hosts.every(host => host === 'sonar.example.test'));
  });
  for (const key of ['semgrep:json', 'invicti:json', 'generic:pdf', 'defectdojo:json'])
    it(`Scenario: Given a ${key} import with a false positive, when tuning is confirmed, then no SonarQube request is made and the origin is refused`, async t => {
      const { res, hosts } = await tune(t, key);
      assert.equal(res.statusCode, 409, JSON.stringify(res.body));
      assert.match(res.body.error, /Unknown scanner origins must be established before tuning/);
      assert.deepEqual(hosts, []);
    });
});
