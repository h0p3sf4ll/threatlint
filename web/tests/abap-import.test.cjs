'use strict';
// OWASP ABAP Code Scanner: native XLSX import, secret redaction, SARIF suppressions, and a CLI-compatible tuning target.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const JSZip = require('jszip');
const { parseScanReport } = require('../lib/scan-import.cjs');

async function xlsx(rows) {
  const zip = new JSZip();
  const ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"';
  const strings = [];
  const esc = value => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;');
  const body = rows
    .map(
      (row, r) =>
        `<row r="${r + 1}">${row
          .map((value, c) => {
            strings.push(esc(value));
            return `<c r="${String.fromCharCode(65 + c)}${r + 1}" t="s"><v>${strings.length - 1}</v></c>`;
          })
          .join('')}</row>`,
    )
    .join('');
  zip.file('[Content_Types].xml', '<Types/>');
  zip.file('xl/workbook.xml', `<workbook ${ns}/>`);
  zip.file(
    'xl/worksheets/sheet1.xml',
    `<worksheet ${ns}><sheetData>${body}</sheetData></worksheet>`,
  );
  zip.file(
    'xl/sharedStrings.xml',
    `<sst ${ns}>${strings.map(text => `<si><r><t>${text}</t></r></si>`).join('')}</sst>`,
  );
  return zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
}
const HEADER = ['Severity', 'Title', 'File Path', 'Line Number', 'Message'];

test('the native ABAP XLSX report imports with checks, CWE, redacted secrets and a tuning target', async () => {
  const parsed = await parseScanReport(
    await xlsx([
      HEADER,
      [
        'High',
        'Hardcoded Credential Detection',
        '/scan/zfi/zcl_pay.abap',
        '12',
        "lv_password = 'Sup3rS3cret!'.",
      ],
      [
        'High',
        'OS Command Injection Vulnerability in CALL SYSTEM statement',
        '/scan/zfi/zrun.abap',
        '40',
        "CALL 'SYSTEM' ID 'COMMAND' FIELD lv_cmd.",
      ],
    ]),
  );
  assert.equal(parsed.findings.length, 2);
  assert.ok(!JSON.stringify(parsed).includes('Sup3rS3cret'));
  const command = parsed.findings.find(f => f.rule === 'CheckOSCommandInjectionCallSystem');
  assert.equal(command.scanner, 'owasp-abap');
  assert.equal(command.cwe, 'CWE-78');
  assert.equal(command.severity, 'HIGH');
  assert.equal(command.tuning.path, '/scan/zfi/zrun.abap');
  assert.match(command.tuning.fingerprint, /^[0-9a-f]{32}$/);
});

test('other workbooks are refused, and choosing SARIF does not accept an XLSX', async () => {
  await assert.rejects(
    parseScanReport(await xlsx([['Name', 'Value']])),
    /not a supported scanner report/,
  );
  await assert.rejects(
    parseScanReport(await xlsx([HEADER]), { source: 'semgrep' }),
    /does not match/,
  );
});

test('SARIF from `threatlint abap` keeps suppressed results out of the review queue', async () => {
  const sarif = {
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'OWASP ABAP Code Scanner',
            rules: [{ id: 'CheckHardcodedUrls', properties: { tags: ['external/cwe/cwe-200'] } }],
          },
        },
        results: [
          {
            ruleId: 'CheckHardcodedUrls',
            message: { text: 'kept' },
            locations: [
              {
                physicalLocation: { artifactLocation: { uri: 'a.abap' }, region: { startLine: 1 } },
              },
            ],
          },
          {
            ruleId: 'CheckHardcodedUrls',
            message: { text: 'suppressed' },
            suppressions: [{ kind: 'external', status: 'accepted', justification: 'Reviewed' }],
            locations: [{ physicalLocation: { artifactLocation: { uri: 'b.abap' } } }],
          },
        ],
      },
    ],
  };
  const parsed = await parseScanReport(Buffer.from(JSON.stringify(sarif)));
  assert.deepEqual(
    parsed.findings.map(f => [f.scanner, f.description.split('\n')[0]]),
    [['owasp-abap', 'kept']],
  );
});
