'use strict';

/**
 * Writes what each secret of an organization's connections is bound to for the credential service,
 * which cannot load the Workbench's modules:
 * deploy/supabase/functions/threatlint-credentials/bindings.mjs. Run it after a change of
 * lib/organization-data/integration-providers.cjs; tests/credential-service.test.cjs fails until then.
 *
 *   node scripts/credential-bindings.cjs
 */
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('../lib/program-search.cjs');
const fs = require('node:fs');
const path = require('node:path');
const {
  ORGANIZATION_PROVIDERS,
  boundFields,
  databaseKind,
} = require('../lib/organization-data/integration-providers.cjs');

const FILE = path.join(
  __dirname,
  '../../deploy/supabase/functions/threatlint-credentials/bindings.mjs',
);

function bindingsModule() {
  const rows = ORGANIZATION_PROVIDERS.map(provider => {
    const secrets = Object.fromEntries(
      provider.secrets.map(({ name }) => [name, boundFields(provider.id, name)]),
    );
    return `  ${JSON.stringify(provider.id)}: ${JSON.stringify({ kind: databaseKind(provider), secrets })},`;
  });
  return [
    '// Made by web/scripts/credential-bindings.cjs from integration-providers.cjs. Do not edit it.',
    '// For each provider: its kind, and the fields each of its secrets is bound to, in their order.',
    'export const BINDINGS = Object.freeze({',
    ...rows,
    '});',
    '',
  ].join('\n');
}

if (require.main === module) fs.writeFileSync(FILE, bindingsModule());

module.exports = { FILE, bindingsModule };
