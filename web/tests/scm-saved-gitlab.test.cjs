'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createWorkbench } = require('../server.js');

// Synthetic saved GitLab logins from `threatlint gitlab status --json` / `gitlab token --base-url`.
const CLOUD_TOKEN = 'g'.repeat(40),
  SELF_TOKEN = 's'.repeat(40),
  PRIVATE_TOKEN = 'p'.repeat(40);

async function workbench(threatlintCli, scm) {
  const wb = createWorkbench({
    storageDir: fs.mkdtempSync(path.join(os.tmpdir(), 'tl-')),
    integrations: { threatlintCli },
    sourceManagers: scm,
  });
  await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
  return { wb, base: `http://127.0.0.1:${wb.server.address().port}` };
}
function fakeScm(connected) {
  return {
    list: () =>
      connected.map(c => ({
        id: c.id,
        provider: c.provider,
        account: new URL(c.baseUrl).host,
        label: c.provider,
        host: new URL(c.baseUrl).host,
      })),
    connect: async input => {
      if (input.token === PRIVATE_TOKEN)
        throw Object.assign(new Error('private'), { code: 'SCM_PRIVATE_HOST' });
      connected.push({ ...input, id: `id-${connected.length}` });
      return {};
    },
    disconnect: () => true,
  };
}

describe('Saved GitLab instances', () => {
  let wb, base;
  const connected = [],
    commands = [];
  before(async () => {
    const threatlintCli = async args => {
      const command = args.join(' ');
      commands.push(command);
      if (command === 'ado status --json')
        return {
          code: 0,
          stdout: JSON.stringify({ hasPat: false, organizations: [], serviceAccount: {} }),
          stderr: '',
        };
      if (command === 'bitbucket status --json')
        return { code: 2, stdout: '', stderr: 'invalid choice' };
      if (command === 'gitlab status --json')
        return {
          code: 0,
          stdout: JSON.stringify({
            targets: [
              { provider: 'gitlab', baseUrl: 'https://gitlab.com', username: 'alice' },
              { provider: 'gitlab', baseUrl: 'https://git.corp.example:8443/gitlab' },
              { provider: 'gitlab', baseUrl: 'https://broken.example' },
              { provider: 'gitlab', baseUrl: 'https://private.example' },
              { provider: 'gitlab', baseUrl: 'http://insecure.example' },
              { provider: 'bitbucket-server', baseUrl: 'https://not-gitlab.example' },
            ],
            environment: false,
          }),
          stderr: '',
        };
      if (command === 'gitlab token --base-url https://gitlab.com')
        return { code: 0, stdout: `${CLOUD_TOKEN}\n`, stderr: '' };
      if (command === 'gitlab token --base-url https://git.corp.example:8443/gitlab')
        return { code: 0, stdout: SELF_TOKEN, stderr: '' };
      if (command === 'gitlab token --base-url https://private.example')
        return { code: 0, stdout: PRIVATE_TOKEN, stderr: '' };
      if (args[0] === 'gitlab' && args[1] === 'token')
        return { code: 1, stdout: '', stderr: 'ERROR: none' };
      throw new Error(`unexpected ${command}`);
    };
    ({ wb, base } = await workbench(threatlintCli, fakeScm(connected)));
  });
  after(() => wb.close());

  it('connects saved instances once, keeps failed ones visible with a reason, and never returns a token', async () => {
    const text = await (await fetch(`${base}/api/scm/connections`)).text();
    await fetch(`${base}/api/scm/connections`);
    assert.deepEqual(
      connected.map(({ id, ...rest }) => rest),
      [
        { provider: 'gitlab', token: CLOUD_TOKEN, baseUrl: 'https://gitlab.com' },
        { provider: 'gitlab', token: SELF_TOKEN, baseUrl: 'https://git.corp.example:8443/gitlab' },
      ],
    );
    for (const token of [CLOUD_TOKEN, SELF_TOKEN, PRIVATE_TOKEN])
      assert.equal(text.includes(token), false);
    const rows = JSON.parse(text);
    const broken = rows.find(row => row.account === 'broken.example');
    assert.deepEqual(
      { ...broken },
      {
        id: 'saved:gitlab:broken.example',
        provider: 'gitlab',
        account: 'broken.example',
        label: 'GitLab · broken.example',
        host: 'broken.example',
        source: 'Saved token',
        connected: false,
        reason: 'saved token could not be read',
      },
    );
    assert.equal(
      rows.find(row => row.account === 'private.example').reason,
      'server is on a private network this deployment does not allow',
    );
    assert.equal(
      rows.some(row => /insecure|not-gitlab/.test(row.account)),
      false,
      'only https GitLab records are used',
    );
    assert.equal(
      rows.filter(row => row.connected !== false && row.provider === 'gitlab').length,
      2,
    );
    // A failed instance is retried after the delay, not on every refresh; live instances are not reconnected.
    assert.equal(
      commands.filter(command => command === 'gitlab token --base-url https://broken.example')
        .length,
      1,
    );
    assert.equal(
      commands.filter(command => command === 'gitlab token --base-url https://gitlab.com').length,
      1,
    );
  });
});

describe('Saved GitLab instances with an older CLI', () => {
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
      if (args[0] === 'gitlab') throw new Error('invalid choice: gitlab');
      if (command === 'bitbucket status --json')
        return { code: 0, stdout: JSON.stringify({ targets: [] }), stderr: '' };
      throw new Error(`unexpected ${command}`);
    };
    ({ wb, base } = await workbench(threatlintCli, fakeScm(connected)));
  });
  after(() => wb.close());

  it('skips GitLab without failing the connection list', async () => {
    const response = await fetch(`${base}/api/scm/connections`);
    assert.equal(response.status, 200);
    assert.deepEqual(
      (await response.json()).filter(row => row.provider === 'gitlab'),
      [],
    );
    assert.equal(connected.length, 0);
  });
});
