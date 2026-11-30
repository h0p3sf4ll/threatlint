'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createWorkbench } = require('../server.js');

describe('Saved Bitbucket tokens', () => {
  let wb, base;
  const connected = [];
  before(async () => {
    const threatlintCli = async args => {
      const command = args.join(' ');
      if (command === 'ado status --json')
        return {
          code: 0,
          stdout: JSON.stringify({ hasPat: false, organizations: [], serviceAccount: {} }),
          stderr: '',
        };
      if (command === 'bitbucket status --json')
        return {
          code: 0,
          stdout: JSON.stringify({
            targets: [
              {
                provider: 'bitbucket',
                workspace: 'Acme',
                email: 'dev@example.test',
                source: 'OS credential store',
              },
              {
                provider: 'bitbucket-server',
                baseUrl: 'https://bb.corp.example/bb',
                source: 'OS credential store',
              },
              { provider: 'bitbucket', workspace: 'broken', source: 'OS credential store' },
            ],
          }),
          stderr: '',
        };
      if (command === 'bitbucket token --workspace Acme')
        return { code: 0, stdout: 'c'.repeat(40), stderr: '' };
      if (command === 'bitbucket token --base-url https://bb.corp.example/bb')
        return { code: 0, stdout: 's'.repeat(40), stderr: '' };
      if (args[0] === 'bitbucket' && args[1] === 'token')
        return { code: 1, stdout: '', stderr: 'ERROR: none' };
      throw new Error(`unexpected ${command}`);
    };
    const scm = {
      list: () =>
        connected.map(c => ({
          id: c.id,
          provider: c.provider,
          account:
            c.provider === 'bitbucket' ? c.organization.toLowerCase() : new URL(c.baseUrl).host,
          label: c.provider,
          host: c.provider === 'bitbucket' ? 'bitbucket.org' : new URL(c.baseUrl).host,
        })),
      connect: async input => {
        connected.push({ ...input, id: `id-${connected.length}` });
        return {};
      },
      disconnect: () => true,
    };
    wb = createWorkbench({
      storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'tl-')),
      integrations: { threatlintCli },
      sourceManagers: scm,
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${wb.server.address().port}`;
  });
  after(() => wb.close());

  it('connects saved workspaces and servers once, keeps a broken one visible, and never returns a token', async () => {
    const text = await (await fetch(`${base}/api/scm/connections`)).text();
    await fetch(`${base}/api/scm/connections`);
    assert.deepEqual(
      connected.map(({ id, token, ...rest }) => rest),
      [
        { provider: 'bitbucket', organization: 'Acme', email: 'dev@example.test' },
        { provider: 'bitbucket-server', baseUrl: 'https://bb.corp.example/bb' },
      ],
    );
    assert.ok(!text.includes('c'.repeat(40)) && !text.includes('s'.repeat(40)));
    const rows = JSON.parse(text);
    const broken = rows.find(row => row.account === 'broken');
    assert.equal(broken.connected, false);
    assert.equal(broken.reason, 'saved token could not be read');
  });
});
