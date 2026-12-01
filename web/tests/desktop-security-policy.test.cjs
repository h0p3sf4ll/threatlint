'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');

const POLICY_PATH = path.join(__dirname, '..', 'desktop', 'security-policy.cjs');
const PORT = 43123;
const ORIGIN = `http://127.0.0.1:${PORT}`;
const SOCKET_ORIGIN = `ws://127.0.0.1:${PORT}`;

const policy = () => require(POLICY_PATH);

describe('Feature: desktop security policy module', () => {
  it(
    'Scenario: Given security-policy.cjs when it is evaluated with a require that throws' +
      ' then it loads and exports exactly the policy',
    () => {
      const source = fs.readFileSync(POLICY_PATH, 'utf8');
      const module = { exports: {} };
      const context = {
        module,
        exports: module.exports,
        require: name => {
          throw new Error(`security-policy.cjs required ${name}`);
        },
      };
      vm.runInNewContext(source, context, { filename: POLICY_PATH });
      assert.deepEqual(Object.keys(module.exports).sort(), [
        'FINDINGS_EXTENSIONS',
        'FINDINGS_MAX_BYTES',
        'FINDINGS_NAME',
        'withinOrigin',
      ]);
      assert.deepEqual(Object.keys(policy()).sort(), Object.keys(module.exports).sort());
    },
  );
});

describe('Feature: desktop origin rule', () => {
  it('Scenario: Given the Workbench origin when a URL is inside it then it is within', () => {
    const { withinOrigin } = policy();
    for (const url of [`${ORIGIN}/`, `${ORIGIN}/#/reports`, `${ORIGIN}/api/config`]) {
      assert.equal(withinOrigin(url, ORIGIN), true, url);
    }
    assert.equal(withinOrigin(`${SOCKET_ORIGIN}/socket`, SOCKET_ORIGIN), true);
  });

  it(
    'Scenario: Given the Workbench origin when a URL is the bare origin or a look-alike' +
      ' then it is not within',
    () => {
      const { withinOrigin } = policy();
      for (const url of [
        ORIGIN,
        `http://127.0.0.1:${PORT}0/`,
        `http://127.0.0.1:${PORT + 1}/`,
        `http://127.0.0.1:${PORT}@evil.test/`,
        `http://user@127.0.0.1:${PORT}/`,
        `http://127.0.0.1:${PORT}.evil.test/`,
        `http://localhost:${PORT}/`,
        `http://[::1]:${PORT}/`,
        `https://127.0.0.1:${PORT}/`,
        `${SOCKET_ORIGIN}/socket`,
        'https://example.test/',
        'data:text/html,<script>alert(1)</script>',
        'file:///etc/passwd',
        'javascript:alert(1)',
        '',
      ]) {
        assert.equal(withinOrigin(url, ORIGIN), false, url);
      }
      for (const url of [
        SOCKET_ORIGIN,
        `ws://127.0.0.1:${PORT}0/socket`,
        `ws://127.0.0.1:${PORT}@evil.test/socket`,
        `wss://127.0.0.1:${PORT}/socket`,
        `${ORIGIN}/socket`,
      ]) {
        assert.equal(withinOrigin(url, SOCKET_ORIGIN), false, url);
      }
    },
  );
});

describe('Feature: desktop findings file rule', () => {
  it(
    'Scenario: Given the findings constants when read' +
      ' then the extensions are frozen and the limit is the 5 MB the refusal names',
    () => {
      const { FINDINGS_EXTENSIONS, FINDINGS_MAX_BYTES } = policy();
      assert.ok(Object.isFrozen(FINDINGS_EXTENSIONS));
      assert.deepEqual([...FINDINGS_EXTENSIONS], ['sarif', 'json', 'md', 'txt']);
      // FINDINGS_NAME is built from these, so each must be a plain word with nothing to escape.
      for (const extension of FINDINGS_EXTENSIONS) assert.match(extension, /^[a-z0-9]+$/);
      // main.cjs refuses larger files with 'Choose a findings file smaller than 5 MB'.
      assert.equal(FINDINGS_MAX_BYTES, 5 * 1024 * 1024);
    },
  );

  it(
    'Scenario: Given the findings name pattern when compared with the original literal' +
      ' then it has the same source and only the i flag',
    () => {
      const { FINDINGS_NAME } = policy();
      assert.ok(Object.isFrozen(FINDINGS_NAME));
      assert.equal(FINDINGS_NAME.source, /\.(sarif|json|md|txt)$/i.source);
      assert.equal(FINDINGS_NAME.flags, 'i');
    },
  );

  it('Scenario: Given an allowed findings name when tested twice then it matches both times', () => {
    const { FINDINGS_NAME, FINDINGS_EXTENSIONS } = policy();
    const names = ['scan.sarif', 'scan.json', 'notes.md', 'notes.txt', 'UPPER.SARIF'];
    names.push(path.join('reports', 'scan.sarif'), 'C:\\reports\\scan.json', '/tmp/notes.md');
    for (const extension of FINDINGS_EXTENSIONS) {
      names.push(`a.${extension}`, `A.${extension.toUpperCase()}`);
    }
    for (const name of names) {
      assert.equal(FINDINGS_NAME.test(name), true, name);
      assert.equal(FINDINGS_NAME.test(name), true, `${name} a second time`);
    }
  });

  it('Scenario: Given another findings name when tested then it does not match', () => {
    const { FINDINGS_NAME } = policy();
    for (const name of [
      'scan.exe',
      'scan.sarif.exe',
      'scan.html',
      'sarif',
      'scan.jsonl',
      'scan.sarif ',
      'scan.json.',
      path.join('dir.json', 'scan'),
      '',
    ]) {
      assert.equal(FINDINGS_NAME.test(name), false, name);
    }
  });
});
