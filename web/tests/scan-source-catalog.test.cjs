'use strict';
// Never read the developer's saved ~/.threatlint config.
process.env.THREATLINT_HOME = require('node:fs').mkdtempSync(
  require('node:path').join(require('node:os').tmpdir(), 'threatlint-home-'),
);
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { SCAN_SOURCES, sourceEntry, sourceIds } = require('../lib/scan-sources.cjs');
const scan = require('../lib/scan-import.cjs');
const scanners = require('../lib/scanners.cjs');
const { PAIRS, pairKey, GOLDEN_FILE } = require('./helpers/scan-source-fixtures.cjs');

/*
 * Conformance suite for the scan-source catalog: one set of Given/When/Then checks run over every catalog entry and
 * every supported source:format pair, plus drift checks that tie the catalog to PARSERS, to the tuning dispatch that
 * reads labels, and to the copies of source facts in the Workbench client.
 */

const WEB = path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(WEB, file), 'utf8');
const GOLDEN = JSON.parse(fs.readFileSync(GOLDEN_FILE).toString('utf8'));
const IDS = [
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
const FIELDS = [
  'id',
  'label',
  'titleLabel',
  'subject',
  'scannerNeutral',
  'reportsScannerConfirmation',
  'selectable',
  'sarifChoice',
  'promptDescription',
  'scannerLine',
  'residualRisk',
  'sarifTarget',
  'writeBack',
];
const STATIC_DEFAULT = label =>
  `${label} results are static findings as exported; the reviewed source may differ from the scanned revision, and runtime behaviour was not observed.`;
/** The source:format keys of PARSERS, read from scan-import/intake.cjs (PARSERS is the only list of supported pairs). */
function parserKeys() {
  const source = read('lib/scan-import/intake.cjs');
  const block = /\nconst PARSERS = \{\n([\s\S]*?)\n\};\n/.exec(source)?.[1];
  assert.ok(block, 'PARSERS is declared in scan-import/intake.cjs');
  return [...block.matchAll(/^\s*'([a-z-]+:[a-z]+)':/gm)].map(match => match[1]);
}
/** A `{ key: 'value', ... }` object literal as [key, value] pairs, in source order. */
const literalPairs = text =>
  [...text.matchAll(/'?([a-z-]+)'?:\s*'([^']*)'/g)].map(match => [match[1], match[2]]);

describe('Feature: the scan-source catalog is a frozen literal', () => {
  it('Scenario: Given SCAN_SOURCES, when it is read, then the ids are the twelve sources in the order the hint message lists them', () => {
    assert.deepEqual(
      SCAN_SOURCES.map(item => item.id),
      IDS,
    );
    assert.deepEqual(sourceIds(), IDS);
    assert.ok(Object.isFrozen(SCAN_SOURCES));
  });

  for (const item of SCAN_SOURCES)
    it(`Scenario: Given the ${item.id} entry, when it is inspected, then it is frozen and has exactly the catalog fields with valid values`, () => {
      assert.ok(Object.isFrozen(item));
      assert.deepEqual(Object.keys(item), FIELDS);
      for (const field of ['label', 'titleLabel', 'promptDescription', 'scannerLine'])
        assert.ok(typeof item[field] === 'string' && item[field].trim() === item[field], field);
      for (const field of ['label', 'titleLabel', 'promptDescription', 'scannerLine'])
        assert.ok(item[field].length > 0, field);
      assert.ok(['app', 'host', 'target'].includes(item.subject));
      for (const field of [
        'scannerNeutral',
        'reportsScannerConfirmation',
        'selectable',
        'sarifChoice',
      ])
        assert.equal(typeof item[field], 'boolean', field);
      for (const field of ['residualRisk', 'sarifTarget'])
        assert.ok(item[field] === null || (typeof item[field] === 'string' && item[field]), field);
      assert.ok(item.writeBack === null || ['dojo', 'sonar'].includes(item.writeBack));
      if (item.sarifTarget) assert.ok(item.sarifChoice, 'only SARIF-choice sources have one');
    });

  it('Scenario: Given any entry, when its values are inspected, then none is a function, a URL or host, or a credential field', () => {
    for (const item of SCAN_SOURCES)
      for (const [field, value] of Object.entries(item)) {
        assert.notEqual(typeof value, 'function', `${item.id}.${field}`);
        assert.doesNotMatch(field, /token|key|secret|password|host|url/i, `${item.id}.${field}`);
        assert.doesNotMatch(String(value), /:\/\/|\.example\.|www\./i, `${item.id}.${field}`);
      }
  });

  it('Scenario: Given the catalog module, when its source is read, then it requires nothing and exports only SCAN_SOURCES, sourceEntry and sourceIds', () => {
    const source = read('lib/scan-sources.cjs');
    assert.doesNotMatch(source, /\brequire\(|\bimport\(|process\.env|\bfs\b/);
    assert.deepEqual(Object.keys(require('../lib/scan-sources.cjs')), [
      'SCAN_SOURCES',
      'sourceEntry',
      'sourceIds',
    ]);
  });
});

describe('Feature: every catalog field is data that something routes on', () => {
  /** Every .cjs module under web/lib except the catalog itself, as [relative path, source]. */
  const libModules = () => {
    const out = [];
    const walk = dir => {
      for (const item of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, item.name);
        if (item.isDirectory()) walk(full);
        else if (item.name.endsWith('.cjs') && item.name !== 'scan-sources.cjs')
          out.push([path.relative(WEB, full), fs.readFileSync(full, 'utf8')]);
      }
    };
    walk(path.join(WEB, 'lib'));
    return out;
  };
  // id is the lookup key; selectable is tied to the #scanimport-source select by the client drift scenario.
  const NOT_READ_BY_LIB = new Set(['id', 'selectable']);

  it('Scenario: Given each catalog field other than id and selectable, when web/lib outside the catalog is read, then some module reads that field', () => {
    const modules = libModules();
    for (const field of FIELDS.filter(name => !NOT_READ_BY_LIB.has(name)))
      assert.ok(
        modules.some(([, source]) => new RegExp(`\\.${field}\\b`).test(source)),
        `${field} is read outside the catalog`,
      );
  });

  /** The scan-report import: scan-import.cjs and every module under lib/scan-import/. */
  const importFiles = () => [
    path.join('lib', 'scan-import.cjs'),
    ...fs
      .readdirSync(path.join(WEB, 'lib', 'scan-import'))
      .filter(name => name.endsWith('.cjs'))
      .map(name => path.join('lib', 'scan-import', name)),
  ];

  it('Scenario: Given a constant the scan-report import derives from SCAN_SOURCES, when the Workbench is read, then something other than its declaration and export reads it', () => {
    const modules = libModules();
    let derivedCount = 0;
    for (const file of importFiles()) {
      const source = read(file);
      const derived = [...source.matchAll(/^const ([A-Z_]+) = [^\n]*\bSCAN_SOURCES\b/gm)].map(
        match => match[1],
      );
      derivedCount += derived.length;
      // Multi-line or one-line, as Prettier leaves it.
      const exported = /\nmodule\.exports = \{\s*([\s\S]*?)\s*\};/.exec(source)?.[1] ?? '';
      const others = modules.filter(([other]) => other !== file).map(([, text]) => text);
      for (const name of derived) {
        const word = new RegExp(`\\b${name}\\b`, 'g');
        const ownReads =
          (source.match(word) ?? []).length - 1 - (exported.match(word) ?? []).length;
        assert.ok(
          ownReads > 0 || others.some(text => text.match(word)),
          `${name} in ${file} has a reader`,
        );
      }
    }
    assert.ok(
      derivedCount > 0,
      'the scan-report import derives at least one constant from the catalog',
    );
  });
});

describe('Feature: sourceEntry fails closed', () => {
  it('Scenario: Given a catalog id, when sourceEntry is called, then it returns that entry', () => {
    for (const id of IDS) assert.equal(sourceEntry(id).id, id);
  });
  it('Scenario: Given an unknown, misspelled, prototype-key or non-string id, when sourceEntry is called, then it returns undefined', () => {
    for (const id of [
      'sonarqub',
      'checkmarx',
      'Invicti',
      'auto',
      '',
      '__proto__',
      'constructor',
      'toString',
      'hasOwnProperty',
      undefined,
      null,
      42,
      ['invicti'],
      { toString: () => 'invicti' },
    ])
      assert.equal(sourceEntry(id), undefined, String(id));
  });
});

describe('Feature: write-back is a literal for DefectDojo and SonarQube only', () => {
  it('Scenario: Given the catalog, when the writeBack values are collected, then they are exactly defectdojo to dojo and sonarqube to sonar', () => {
    assert.deepEqual(
      Object.fromEntries(
        SCAN_SOURCES.filter(item => item.writeBack).map(item => [item.id, item.writeBack]),
      ),
      { defectdojo: 'dojo', sonarqube: 'sonar' },
    );
  });
  it('Scenario: Given each writeBack tool, when the scanner registry is asked, then the tool is named after the source and shares its label', () => {
    for (const item of SCAN_SOURCES.filter(entry => entry.writeBack)) {
      const spec = scanners.tool(item.writeBack);
      assert.equal(spec.id, item.writeBack);
      assert.equal(spec.name, item.id);
      assert.equal(spec.label, item.label);
    }
    for (const spec of Object.values(scanners.TOOLS))
      assert.equal(sourceEntry(spec.name)?.writeBack, spec.id, spec.name);
  });
});

describe('Feature: labels are routing data for false-positive tuning', () => {
  // public/app.js offers "Tune source scanner" and routes/triage.cjs picks the tuning path (and the SonarQube
  // credential) from the lowercased scanner origin, which falls back to the label when a finding has no scanner.
  const APP_PATTERN =
    '/sonarqube|^trivy$|^codesonar$|^datadog-saist$|^owasp-abap$|^mobsf(?:scan)?$/';
  const ORIGINS = [
    ['sonarqube', /sonarqube/],
    ['trivy', /^trivy$/],
    ['codesonar', /^codesonar$/],
    ['datadog-saist', /^datadog-saist$/],
    ['owasp-abap', /^owasp-abap$/],
    ['mobsf', /^mobsf(?:scan)?$/],
    // The client offers "Close FP & tune Semgrep" for an empty origin or one that matches this pattern.
    ['semgrep', /semgrep/],
  ];
  // Every dispatch branch the ORIGINS above model, as it is written in the client and in the tuning route, so a
  // changed dispatch fails here instead of leaving this suite's copy stale.
  const BRANCHES = {
    'public/app.js': [`${APP_PATTERN}.test(origin)`, '!origin || /semgrep/.test(origin)'],
    'lib/routes/triage.cjs': [
      'if (/sonarqube/.test(origin)) {',
      "if (origin === 'trivy') {",
      "if (origin === 'mobsf' || origin === 'mobsfscan') {",
      "if (origin === 'owasp-abap') {",
      "if (origin === 'codesonar' || origin === 'datadog-saist') {",
    ],
  };
  it('Scenario: Given the client and route tuning gates, when their source is read, then they still use the patterns this suite checks', () => {
    for (const [file, branches] of Object.entries(BRANCHES))
      for (const branch of branches) assert.ok(read(file).includes(branch), `${file}: ${branch}`);
    // The client's tuning pattern is exactly the alternation of the modelled patterns other than Semgrep's.
    assert.equal(
      APP_PATTERN,
      `/${ORIGINS.filter(([id]) => id !== 'semgrep')
        .map(([, pattern]) => pattern.source)
        .join('|')}/`,
    );
  });
  for (const item of SCAN_SOURCES)
    it(`Scenario: Given the ${item.id} label, when it is lowercased as a scanner origin, then it matches no other scanner's tuning pattern`, () => {
      const origin = item.label.toLowerCase();
      const matched = ORIGINS.filter(([, pattern]) => pattern.test(origin)).map(([id]) => id);
      assert.ok(
        matched.every(id => id === item.id),
        `${item.label} routes to ${matched.join(', ')}`,
      );
    });
});

describe('Feature: the catalog, PARSERS and the conformance fixtures agree', () => {
  it('Scenario: Given PARSERS, when its keys are read, then every source is catalogued, every catalog id has a parser, and every pair has a conformance fixture', () => {
    const keys = parserKeys();
    for (const key of keys) assert.ok(sourceEntry(key.split(':')[0]), `${key} is catalogued`);
    for (const id of IDS)
      assert.ok(
        keys.some(key => key.startsWith(`${id}:`)),
        `${id} has a parser`,
      );
    assert.deepEqual([...keys].sort(), PAIRS.map(pairKey).sort(), 'one fixture per parser');
  });
  it('Scenario: Given the SARIF-choice entries, when SARIF and XLSX fixtures are detected, then sarifChoice is true exactly for the sources they detect as', async () => {
    const detected = new Set();
    for (const pair of PAIRS.filter(item => GOLDEN.pairs[pairKey(item)])) {
      const content = await pair.build();
      const text = pair.format === 'json' ? content.toString('utf8') : '';
      if (pair.format === 'xlsx' || /"runs"/.test(text))
        detected.add((await scan.readReport(content, 'sarif')).source);
    }
    assert.deepEqual(
      [...detected].sort(),
      SCAN_SOURCES.filter(item => item.sarifChoice)
        .map(item => item.id)
        .sort(),
    );
  });
});

describe('Feature: every source:format pair conforms to its catalog entry', () => {
  for (const pair of PAIRS) {
    const key = pairKey(pair);
    const golden = GOLDEN.pairs[key];
    const item = sourceEntry(pair.source);
    it(`Scenario: Given the ${key} fixture, when it is read with hint auto, then it detects as that pair and extracts consecutive FP ids by severity with every required field`, async () => {
      const detected = await scan.readReport(await pair.build(), 'auto');
      assert.deepEqual([detected.source, detected.format], [pair.source, pair.format]);
      const parsed = scan.extract(detected);
      const rank = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
      parsed.findings.forEach((finding, index) => {
        assert.equal(finding.id, `FP-${String(index + 1).padStart(3, '0')}`);
        for (const field of ['rule', 'title', 'severity', 'location'])
          assert.equal(typeof finding[field], 'string', field);
        assert.ok(Array.isArray(finding.files));
        if (index)
          assert.ok(
            rank.indexOf(parsed.findings[index - 1].severity) <= rank.indexOf(finding.severity),
          );
      });
      if (item.subject === 'app') {
        assert.equal(typeof parsed.app?.name, 'string');
        assert.equal(typeof parsed.app?.platform, 'string');
      }
    });
    it(`Scenario: Given the recorded ${key} outputs, when they are compared with the catalog entry, then the title, Input, Scanner, Residual Risk, prompt, job and report labels are the entry's`, () => {
      assert.ok(golden.title.startsWith(`Finding Review: ${item.titleLabel} — `));
      assert.ok(golden.job.queuedTitle.startsWith(`${item.label} import — `));
      assert.equal(golden.job.reportScanner, item.label);
      assert.ok(
        golden.promptFirstLine.includes(
          ` from a ${item.promptDescription} the user uploaded manually `,
        ),
      );
      const md = golden.markdown;
      const input = item.scannerNeutral ? item.label : `${item.label} ${pair.format.toUpperCase()}`;
      assert.ok(md.includes(`\n**Input**: ${pair.filename} (${input} report, uploaded`));
      assert.ok(md.includes(`\n**Scanner**: ${item.scannerLine}\n`));
      assert.ok(
        md.endsWith(
          `## Residual Risk\n\n${item.residualRisk || STATIC_DEFAULT(item.label)} Verdicts are advisory and need human confirmation before closing tickets.\n`,
        ),
      );
      const subject = {
        app: `scan of ${golden.extract.app?.name}`,
        host: `scan of ${golden.extract.host || 'unknown target'}`,
        target: `findings for ${golden.extract.target || 'unknown target'}`,
      }[item.subject];
      assert.ok(md.startsWith(`# Finding Review: ${item.label} ${subject}\n`));
      if (item.sarifChoice && pair.format === 'json')
        assert.equal(golden.extract.target, item.sarifTarget || 'SARIF results');
      assert.equal(
        /; (?:not )?confirmed by the scanner\n/.test(md),
        item.reportsScannerConfirmation || /\n- URL: /.test(md),
      );
      assert.ok(!md.includes('**Scanner**: undefined'));
      assert.ok(!golden.promptFirstLine.includes('from a undefined'));
    });
  }
});

describe('Feature: copies of source facts in the Workbench client are tied to the catalog', () => {
  it('Scenario: Given the Report format select, when its options other than auto are read, then their values are the selectable catalog ids in catalog order', () => {
    const select = /<select id="scanimport-source">([\s\S]*?)<\/select>/.exec(
      read('public/index.html'),
    )?.[1];
    assert.ok(select);
    const values = [...select.matchAll(/<option value="([^"]*)"/g)].map(match => match[1]);
    assert.equal(values[0], 'auto');
    assert.deepEqual(
      values.slice(1),
      SCAN_SOURCES.filter(item => item.selectable).map(item => item.id),
    );
  });
  it('Scenario: Given the client label table in public/scan-import.js, when it is compared with the catalog, then only the known differences remain', () => {
    const block = /\n {2}const SOURCES = \{\n([\s\S]*?)\n {2}\};\n/.exec(
      read('public/scan-import.js'),
    )?.[1];
    assert.ok(block);
    const client = Object.fromEntries(literalPairs(block));
    const differences = [];
    for (const item of SCAN_SOURCES)
      if (client[item.id] !== item.label)
        differences.push(`${item.id}: ${client[item.id] ?? 'missing'}`);
    for (const id of Object.keys(client))
      if (!sourceEntry(id) && id !== 'auto') differences.push(`${id}: not catalogued`);
    // Defect, pinned as it is today: the client shows "PDF report" for the scanner-neutral source and the raw id
    // for CodeSonar, Datadog SAIST and OWASP ABAP. Correcting the client labels is a separate [behaviour] change.
    assert.deepEqual(differences, [
      'generic: PDF report',
      'codesonar: missing',
      'datadog-saist: missing',
      'owasp-abap: missing',
    ]);
  });
  it('Scenario: Given the client job monogram table, when its keys are read, then each is a catalog id', () => {
    const table =
      /\{ mobsf: 'MO', invicti: 'IN', defectdojo: 'DD', sonarqube: 'SQ' \}\[item\.source\] \|\| 'SC'/.exec(
        read('public/scan-import.js'),
      )?.[0];
    assert.ok(table, 'the monogram table is unchanged');
    for (const [id] of literalPairs(table)) assert.ok(sourceEntry(id), id);
  });
  it('Scenario: Given the client post-back confirmation in public/scanners.js, when its native map is read, then it equals the catalog writeBack set', () => {
    const map = /const native = (\{[^}]*\})\[job\.source\] === post\.tool;/.exec(
      read('public/scanners.js'),
    )?.[1];
    assert.ok(map, 'the client native map is unchanged');
    assert.deepEqual(
      Object.fromEntries(literalPairs(map)),
      Object.fromEntries(
        SCAN_SOURCES.filter(item => item.writeBack).map(item => [item.id, item.writeBack]),
      ),
    );
  });
});
