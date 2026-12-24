'use strict';

/**
 * Feature: report redaction removes Secrets-finding credentials from XML, headers, config and short passwords.
 *
 * fixtures/checkout-redaction-cases.json holds the cases; tests/test_avit_redaction_cases.py runs the same cases
 * through the headless runner's redact_secrets, so the Workbench and the headless runner redact identically. Every
 * credential in it is synthetic and assembled from parts here, so no credential-shaped literal is stored.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { redactSecrets, credentialValues } = require('../lib/checkout-redaction.cjs');

const CASES = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'checkout-redaction-cases.json'), 'utf8'),
);
const VALUES = Object.fromEntries(
  Object.entries(CASES.parts).map(([name, parts]) => [name, parts.join('')]),
);
const fill = text => text.replace(/\{\{([A-Z_]+)\}\}/g, (_, name) => VALUES[name]);

function checkout(t, files) {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-redaction-cases-'));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));
  for (const [name, lines] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(repo, name)), { recursive: true });
    fs.writeFileSync(path.join(repo, name), fill(lines.join('\n')) + '\n');
  }
  return repo;
}

describe('Feature: Secrets credentials never reach a review report', () => {
  for (const testCase of CASES.cases) {
    it(`Scenario: Given ${testCase.name}, when the report is redacted, then each credential is masked and the rest kept`, t => {
      const repo = checkout(t, testCase.files);
      const redacted = testCase.redacted.map(fill);
      const kept = testCase.kept.map(fill);
      assert.deepEqual(
        redactSecrets(
          [...redacted, ...kept].join('\n'),
          repo,
          testCase.flagged,
          fill(testCase.evidence),
        ),
        {
          markdown: [...redacted.map(() => '[REDACTED]'), ...kept].join('\n'),
          count: redacted.length,
        },
      );
    });

    it(`Scenario: Given ${testCase.name}, when values are collected, then each file yields exactly the listed ones`, () => {
      for (const [name, expected] of Object.entries(testCase.found)) {
        const source = fill(testCase.files[name].join('\n')) + '\n';
        assert.deepEqual(
          [...credentialValues(source, name)].sort(),
          expected.map(fill).sort(),
          name,
        );
      }
    });
  }

  it('Scenario: Given a Python call chain, when values are collected, then only numeric indexes and slices make it code', () => {
    const call = 'request_id = uuid.uuid4().hex';
    for (const index of [
      '[1]',
      '[ -1 ]',
      '[:]',
      '[ : ]',
      '[ 1 : ]',
      '[:8]',
      '[ 1 : -8 ]',
      '[1][:2]',
    ])
      assert.deepEqual([...credentialValues(`${call}${index}  # id`, 'a.py')], [], index);
    for (const index of ['[]', '[ ]', '[a]', '[1 2]', '[1:2:3]', '[- 1]'])
      assert.equal(credentialValues(`${call}${index}`, 'a.py').size, 1, index);
  });

  // Each line is long enough that a pattern which backtracks over it does not finish.
  for (const [name, file, line] of [
    ['a run of slices', 'a.py', `A=A()${'[ : ]'.repeat(800)}!`],
    ['a run of spaces', 'a.txt', `${' '.repeat(1_000_000)}!`],
    ['one long attribute name', 'a.xml', `<a ${'b'.repeat(1_000_000)}>`],
    ['a repeated credential word', 'a.py', `${'secret'.repeat(170_000)}!`],
    ['a repeated JWT prefix', 'a.txt', 'eyJaaaaaaaa-'.repeat(80_000)],
    ['many values outside a string', 'a.js', 'token=aa '.repeat(110_000)],
  ])
    it(`Scenario: Given ${name}, when values are collected, then the credential after it is still found`, () => {
      const secret = VALUES.EVIDENCE_SECRET;
      assert.deepEqual([...credentialValues(`${line}\npassword: "${secret}"`, file)], [secret]);
    });

  it('Scenario: Given a JWT next to other token characters, when values are collected, then it is found from the first part that can start it', () => {
    const [head, body, signature] = [`eyJ${'a'.repeat(9)}`, 'b'.repeat(9), 'c'.repeat(9)];
    const jwt = `${head}.${body}.${signature}`;
    for (const [source, expected] of [
      [`x-${jwt}`, jwt],
      [`eyJshort-${jwt}`, `eyJshort-${jwt}`],
      [`${head} ${jwt}`, jwt],
      [`${head}.${jwt}`, `${head}.${head}.${body}`],
    ])
      assert.deepEqual([...credentialValues(source, 'a.txt')], [expected]);
  });

  it('Scenario: Given no evidence argument, when a report is redacted, then a value only the evidence named is kept', t => {
    const [testCase] = CASES.cases;
    const repo = checkout(t, testCase.files);
    const evidenceOnly = VALUES.EVIDENCE_SECRET;
    assert.deepEqual(redactSecrets(evidenceOnly, repo, testCase.flagged), {
      markdown: evidenceOnly,
      count: 0,
    });
  });
});
