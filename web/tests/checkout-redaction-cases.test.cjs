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
