'use strict';

/**
 * A runtime authentication type is spread over the server, the sandbox bridge, the Operations page and
 * the docs, and none of them reads the others. These scenarios compare every list a reader can find
 * with lib/runtime.cjs AUTH_TYPES, and each failure names every place a new type has to be added.
 * They read source text only; nothing runs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { AUTH_TYPES } = require('../lib/runtime.cjs');
const { VALID_AUTH } = require('./helpers/runtime-auth-fixtures.cjs');

const ROOT = path.join(__dirname, '..', '..');
const read = relative => fs.readFileSync(path.join(ROOT, ...relative.split('/')), 'utf8');

const EDIT_SITES = [
  'A runtime auth type is added or removed in all of these places:',
  '- web/lib/runtime.cjs: AUTH_TYPES, validateAuth (normalized shape and refusals) and establishIdentity',
  '- web/lib/runtime-sandbox.cjs: the AUTH allow-list and the secret keys finish() redacts, only if isolated scans accept the type',
  '- src/threatlint/runtime_workbench.py: auth_headers and its secret keys, kept equal to the sandbox',
  '- web/public/runtime-request.js: the AUTH help and field map, OAUTH_FIELDS, PRESERVED_SPACE, AUTH_BUILDERS and the browser-session toggles in renderAuthFields',
  '- web/public/index.html: the #runtime-auth-type options',
  '- docs/mcp.md: the runtime `auth.type` table',
  '- web/tests/helpers/runtime-auth-fixtures.cjs: one VALID_AUTH fixture',
].join('\n');

const sorted = values => [...values].sort();
/** The top-level keys of the object literal that starts at `const <name> = {`, by their indent. */
function objectKeys(source, name) {
  const start = source.indexOf(`const ${name} = {`);
  assert.notEqual(start, -1, `${name} not found\n${EDIT_SITES}`);
  const indent = source.slice(source.lastIndexOf('\n', start) + 1, start).length + 2;
  const end = source.indexOf(`\n${' '.repeat(indent - 2)}};`, start);
  const body = source.slice(start, end);
  const key = new RegExp(`^ {${indent}}'?([a-z-]+)'?:`, 'gm');
  return [...body.matchAll(key)].map(match => match[1]);
}

describe('Feature: every runtime auth type is named everywhere it is handled', () => {
  it('Scenario: Given AUTH_TYPES when the shared fixtures are compared then there is exactly one valid fixture per type', () => {
    assert.deepEqual(sorted(Object.keys(VALID_AUTH)), sorted(AUTH_TYPES), EDIT_SITES);
    for (const [type, auth] of Object.entries(VALID_AUTH))
      assert.equal(auth.type, type, `${type} fixture\n${EDIT_SITES}`);
  });

  it('Scenario: Given the Operations page when its picker and builders are read then each lists exactly AUTH_TYPES', () => {
    const html = read('web/public/index.html');
    const select = html.match(/<select id="runtime-auth-type"[^>]*>([^]*?)<\/select>/);
    assert.ok(select, `#runtime-auth-type not found\n${EDIT_SITES}`);
    const options = [...select[1].matchAll(/<option value="([^"]+)"/g)].map(match => match[1]);
    assert.deepEqual(sorted(options), sorted(AUTH_TYPES), `#runtime-auth-type\n${EDIT_SITES}`);
    const request = read('web/public/runtime-request.js');
    for (const name of ['AUTH', 'AUTH_BUILDERS'])
      assert.deepEqual(
        sorted(objectKeys(request, name)),
        sorted(AUTH_TYPES),
        `runtime-request.js ${name}\n${EDIT_SITES}`,
      );
    assert.match(
      request,
      /if \(!Object\.hasOwn\(AUTH, type\) \|\| !Object\.hasOwn\(AUTH_BUILDERS, type\)\)\s+throw new InputError\('Choose a supported authentication type\.', 'runtime-auth-type'\);/,
      'an unknown picker value is refused before any builder runs',
    );
  });

  it('Scenario: Given docs/mcp.md when its auth table is read then it lists exactly AUTH_TYPES', () => {
    const docs = read('docs/mcp.md');
    const table = docs.slice(docs.indexOf('| `auth.type` | Fields |'));
    const rows = [];
    for (const line of table.split(/\r?\n/).slice(2)) {
      const row = line.match(/^\| `([a-z-]+)` \|/);
      if (!row) break;
      rows.push(row[1]);
    }
    assert.deepEqual(sorted(rows), sorted(AUTH_TYPES), `docs/mcp.md\n${EDIT_SITES}`);
  });
});
