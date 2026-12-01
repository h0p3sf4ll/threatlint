'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { loadPatched } = require('./helpers/patched-module.cjs');
const { TOKEN, json, world } = require('./helpers/scm-fixture.cjs');

// Every credential, provider answer and Git run here is synthetic (see helpers/scm-fixture.cjs).
const SCM = path.join(__dirname, '..', 'lib', 'scm.cjs');

/** scm.cjs with a provider added to its capability table and nowhere else: a half-added provider. */
function halfAddedScm() {
  return loadPatched(SCM, [
    [
      '  providers: Object.freeze({\n',
      '  providers: Object.freeze({\n' +
        "    gitea: Object.freeze({ apiOrigin: 'https://gitea.example', gitOrigin: 'https://gitea.example', tokenPermissions: 'read' }),\n",
    ],
  ]);
}

describe('Feature: A provider the source manager does not implement fails closed', () => {
  it(
    'Scenario: Given a provider added only to the capability table, when it connects with or ' +
      'without an organization, then SCM_PROVIDER_FAILED is thrown and no lookup, request or Git ' +
      'run happens, so no other provider host or credential form is used',
    async t => {
      const { createSourceManagers } = halfAddedScm();
      for (const organization of [undefined, 'acme']) {
        // The fake answers like Azure DevOps for any host, so a fall-through to the Azure arm would connect.
        const { manager, requests, executions, lookups } = world(t, {
          createSourceManagers,
          handle: url =>
            url.pathname.endsWith('/_apis/git/repositories')
              ? json({
                  value: [{ id: 'r1', name: 'svc', project: { id: 'p1', name: 'Platform' } }],
                })
              : undefined,
        });
        await assert.rejects(
          manager.connect({ provider: 'gitea', token: TOKEN, organization }),
          error => {
            assert.deepEqual(
              { code: error.code, status: error.status, name: error.name },
              { code: 'SCM_PROVIDER_FAILED', status: 502, name: 'SourceManagerError' },
            );
            return true;
          },
        );
        assert.deepEqual(requests, []);
        assert.deepEqual(executions, []);
        assert.deepEqual(lookups, []);
        assert.deepEqual(manager.list(), []);
      }
    },
  );
});
