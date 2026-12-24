'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const { createSavedSourceActivator } = require('../lib/saved-sources.cjs');

it('reuses active saved source accounts across repeated and concurrent activations, reconnecting after disconnect or rotation', async () => {
  let calls = 0;
  const connections = [];
  const scm = {
    list: () => connections.slice(),
    connect: async input => {
      calls++;
      const result = {
        id: `connection-${calls}`,
        provider: input.provider,
        account: input.organization || 'personal',
      };
      connections.push(result);
      return result;
    },
  };
  const activate = createSavedSourceActivator(scm);
  const saved = { provider: 'github', organization: 'engineering', token: 'secret-token' };
  const [first, concurrent] = await Promise.all([activate(saved), activate(saved)]);
  assert.equal(first.id, concurrent.id);
  assert.equal(calls, 1);
  assert.equal((await activate(saved)).id, first.id);
  assert.equal(calls, 1);
  assert.equal(JSON.stringify(first).includes(saved.token), false);
  connections.splice(0);
  assert.notEqual((await activate(saved)).id, first.id);
  assert.equal(calls, 2);
  await activate({ ...saved, token: 'rotated-secret' });
  assert.equal(calls, 3);
  await activate({ ...saved, organization: 'another-team' });
  assert.equal(calls, 4);
});

it('allows a failed source activation to be retried without retaining a failed promise', async () => {
  let attempts = 0;
  const activate = createSavedSourceActivator({
    list: () => [],
    connect: async () => {
      if (++attempts === 1) throw new Error('Rejected by provider');
      return { id: 'recovered' };
    },
  });
  const saved = { provider: 'github', token: 'fixture-token' };
  await assert.rejects(activate(saved));
  assert.equal((await activate(saved)).id, 'recovered');
  assert.equal(attempts, 2);
});

const { describe } = require('node:test');
const { ACTIVATION_FIELDS, pickActivation } = require('../lib/saved-sources.cjs');
const { activationInput } = require('../lib/connection-activation.cjs');

const ROW_ID = '00000000-0000-4000-8000-0000000000a1';
/** A source manager stand-in that records connect, refreshCredential and disconnect. */
function recordingScm() {
  const calls = [];
  const live = new Map();
  let next = 0;
  const scm = {
    list: () => [...live.values()],
    connect: async input => {
      calls.push(['connect', input]);
      const id = `session-${++next}`;
      live.set(id, { id, provider: input.provider });
      return live.get(id);
    },
    refreshCredential: async (id, { token }) => {
      calls.push(['refresh', id, token]);
      return live.get(id);
    },
    disconnect: id => {
      calls.push(['disconnect', id]);
      return live.delete(id);
    },
  };
  return { scm, calls, live };
}

describe('Feature: A saved connection keeps one source session, keyed by its row', () => {
  const PAT = {
    connectionId: ROW_ID,
    provider: 'azure-devops',
    token: 'pat-one-0001',
    organization: 'contoso',
  };
  const BEARER = { ...PAT, token: 'eyJ.first', tokenType: 'bearer', expiresAt: 2_000_000 };
  for (const [label, first, second, expected] of [
    ['the same input', PAT, PAT, [['connect']]],
    [
      'a new Entra token for the same organization',
      BEARER,
      { ...BEARER, token: 'eyJ.second' },
      [['connect'], ['refresh', 'session-1', 'eyJ.second']],
    ],
    [
      'a new installation token',
      {
        connectionId: ROW_ID,
        provider: 'github',
        token: 'ghs_first-token',
        tokenType: 'installation',
      },
      {
        connectionId: ROW_ID,
        provider: 'github',
        token: 'ghs_second-token',
        tokenType: 'installation',
      },
      [['connect'], ['refresh', 'session-1', 'ghs_second-token']],
    ],
    [
      'a rotated PAT',
      PAT,
      { ...PAT, token: 'pat-two-0002' },
      [['connect'], ['disconnect', 'session-1'], ['connect']],
    ],
    [
      'an Entra token for another organization',
      BEARER,
      { ...BEARER, token: 'eyJ.second', organization: 'fabrikam' },
      [['connect'], ['disconnect', 'session-1'], ['connect']],
    ],
  ])
    it(`Scenario: Given an active session, when activated again with ${label}, then ${expected.map(call => call[0]).join(', ')}`, async () => {
      const { scm, calls } = recordingScm();
      const activate = createSavedSourceActivator(scm);
      await activate(first);
      await activate(second);
      assert.deepEqual(
        calls.map(([name, ...rest]) => (name === 'connect' ? [name] : [name, ...rest])),
        expected,
      );
      for (const [name, input] of calls)
        if (name === 'connect')
          assert.equal('connectionId' in input || 'expiresAt' in input, false);
    });

  it('Scenario: Given a keyed session that was disconnected elsewhere, when activated again, then it connects anew', async () => {
    const { scm, calls, live } = recordingScm();
    const activate = createSavedSourceActivator(scm);
    await activate(PAT);
    live.clear();
    assert.equal((await activate(PAT)).id, 'session-2');
    assert.deepEqual(
      calls.map(([name]) => name),
      ['connect', 'connect'],
    );
  });

  it('Scenario: Given minted sessions, when renewDue runs, then only those ending within five minutes are refreshed through their renew', async () => {
    const { scm, calls } = recordingScm();
    const activate = createSavedSourceActivator(scm);
    const other = '00000000-0000-4000-8000-0000000000a2';
    await activate(BEARER, {
      renew: async () => ({ ...BEARER, token: 'eyJ.renewed', expiresAt: 9_000_000 }),
    });
    await activate(
      { ...BEARER, connectionId: other, expiresAt: 5_000_000 },
      { renew: async () => assert.fail('renewed early') },
    );
    assert.equal(await activate.renewDue({ now: 2_000_000 - 300_000 }), 1);
    assert.deepEqual(calls.at(-1), ['refresh', 'session-1', 'eyJ.renewed']);
    assert.equal(await activate.renewDue({ now: 2_000_000 }), 0);
  });

  /** scm whose connect waits: release() lets the ones that wait go on. */
  function slow({ scm }) {
    const { connect } = scm;
    let release;
    const gate = new Promise(resolve => (release = resolve));
    scm.connect = input => gate.then(() => connect(input));
    return release;
  }

  it('Scenario: Given an activation under way, when its connection is dropped, then it ends refused and disconnected, and the next one connects', async () => {
    const recorded = recordingScm();
    const activate = createSavedSourceActivator(recorded.scm);
    const release = slow(recorded);
    const under = activate(PAT);
    activate.retain(new Set());
    const next = activate(PAT);
    release();
    await assert.rejects(under, { status: 409 });
    assert.deepEqual([...recorded.live.keys()], [(await next).id]);
  });

  it('Scenario: Given an activation under way, when another starts with a new token, then the new token is the one connected', async () => {
    const recorded = recordingScm();
    const activate = createSavedSourceActivator(recorded.scm);
    const release = slow(recorded);
    const both = [activate(PAT), activate({ ...PAT, token: 'pat-two-0002' })];
    release();
    const [, second] = await Promise.all(both);
    assert.deepEqual([...recorded.live.keys()], [second.id]);
    const connected = recorded.calls.filter(([name]) => name === 'connect');
    assert.equal(connected.at(-1)[1].token, 'pat-two-0002');
  });

  it('Scenario: Given a renewal under way, when the connection is dropped, then the renewed token connects nothing', async () => {
    const { scm, live } = recordingScm();
    const activate = createSavedSourceActivator(scm);
    const renew = async () => {
      activate.forget(new Set([ROW_ID]));
      return { ...BEARER, token: 'eyJ.renewed' };
    };
    await activate(BEARER, { renew });
    assert.equal(await activate.renewDue({ now: 2_000_000 }), 0);
    assert.equal(live.size, 0);
  });

  it('Scenario: Given a malformed connection id, when activated, then it is refused without a connect', async () => {
    const { scm, calls } = recordingScm();
    await assert.rejects(createSavedSourceActivator(scm)({ ...PAT, connectionId: '../x' }));
    assert.deepEqual(calls, []);
  });
});

describe('Feature: A saved source-control row becomes one activation input', () => {
  const TOKEN = 'synthetic-row-token-0001';
  const MINTED = { token: 'minted-token-0001', expiresAt: 1_900_000_000_000 };
  const auth = {
    mintEntra: async row => (assert.equal(row.password, 'synthetic password'), MINTED),
    mintInstallation: async row => (
      assert.match(row.privateKey, /PRIVATE KEY/),
      row.installationId === '3' ? { ...MINTED, account: 'acme-two' } : MINTED
    ),
  };
  const row = fields => ({ id: ROW_ID, kind: 'scm', name: 'Row', enabled: true, ...fields });
  const minted = { token: MINTED.token, expiresAt: MINTED.expiresAt };
  for (const [label, fields, expected] of [
    [
      'github',
      { provider: 'github', token: TOKEN, organization: '' },
      { provider: 'github', token: TOKEN },
    ],
    [
      'github with an organization',
      { provider: 'github', token: TOKEN, organization: 'acme' },
      { provider: 'github', token: TOKEN, organization: 'acme' },
    ],
    [
      'GHE.com',
      {
        provider: 'github-enterprise-cloud',
        token: TOKEN,
        baseUrl: 'https://api.sample.ghe.com',
        organization: '',
      },
      { provider: 'github-enterprise-cloud', token: TOKEN, baseUrl: 'https://api.sample.ghe.com' },
    ],
    [
      'GitHub Enterprise Cloud without residency',
      { provider: 'github-enterprise-cloud', token: TOKEN, baseUrl: '', organization: 'acme' },
      { provider: 'github', token: TOKEN, organization: 'acme' },
    ],
    [
      'GitHub Enterprise Server',
      {
        provider: 'github-enterprise-server',
        token: TOKEN,
        baseUrl: 'https://github.example.com/api/v3',
      },
      {
        provider: 'github-enterprise-server',
        token: TOKEN,
        baseUrl: 'https://github.example.com/api/v3',
      },
    ],
    [
      'a github.com App',
      {
        provider: 'github-app',
        appId: '1',
        installationId: '2',
        baseUrl: '',
        privateKey: '-----BEGIN PRIVATE KEY-----',
      },
      { provider: 'github', ...minted, tokenType: 'installation' },
    ],
    [
      'a github.com App whose installation GitHub names the account of',
      {
        provider: 'github-app',
        appId: '1',
        installationId: '3',
        baseUrl: '',
        privateKey: '-----BEGIN PRIVATE KEY-----',
      },
      { provider: 'github', ...minted, tokenType: 'installation', organization: 'acme-two' },
    ],
    [
      'a GHE.com App',
      {
        provider: 'github-app',
        appId: '1',
        installationId: '2',
        baseUrl: 'https://api.sample.ghe.com',
        privateKey: '-----BEGIN PRIVATE KEY-----',
      },
      {
        provider: 'github-enterprise-cloud',
        ...minted,
        tokenType: 'installation',
        baseUrl: 'https://api.sample.ghe.com',
      },
    ],
    [
      'a GitHub Enterprise Server App',
      {
        provider: 'github-app',
        appId: '1',
        installationId: '2',
        baseUrl: 'https://github.example.com/api/v3',
        privateKey: '-----BEGIN PRIVATE KEY-----',
      },
      {
        provider: 'github-enterprise-server',
        ...minted,
        tokenType: 'installation',
        baseUrl: 'https://github.example.com/api/v3',
      },
    ],
    [
      'an Azure DevOps PAT',
      { provider: 'azure-devops', signIn: 'pat', token: TOKEN, organization: 'contoso' },
      { provider: 'azure-devops', token: TOKEN, organization: 'contoso' },
    ],
    [
      'an Azure DevOps row saved before sign-in types',
      { provider: 'azure-devops', token: TOKEN, organization: 'contoso' },
      { provider: 'azure-devops', token: TOKEN, organization: 'contoso' },
    ],
    [
      'an Azure DevOps Entra password',
      {
        provider: 'azure-devops',
        signIn: 'entra-password',
        organization: 'contoso',
        username: 'reviewer@example.com',
        tenantId: 'organizations',
        clientId: '66666666-7777-4888-9999-000000000000',
        password: 'synthetic password',
      },
      { provider: 'azure-devops', ...minted, tokenType: 'bearer', organization: 'contoso' },
    ],
    [
      'gitlab.com',
      { provider: 'gitlab', token: TOKEN, baseUrl: '', organization: '' },
      { provider: 'gitlab', token: TOKEN },
    ],
    [
      'GitLab Self-Managed with a group',
      {
        provider: 'gitlab',
        token: TOKEN,
        baseUrl: 'https://gitlab.example.com',
        organization: 'acme/platform',
      },
      {
        provider: 'gitlab',
        token: TOKEN,
        baseUrl: 'https://gitlab.example.com',
        organization: 'acme/platform',
      },
    ],
    [
      'Bitbucket Cloud with an email',
      { provider: 'bitbucket', token: TOKEN, organization: 'acme', email: 'dev@example.com' },
      { provider: 'bitbucket', token: TOKEN, organization: 'acme', email: 'dev@example.com' },
    ],
    [
      'Bitbucket Data Center',
      { provider: 'bitbucket-server', token: TOKEN, baseUrl: 'https://bitbucket.example.com' },
      { provider: 'bitbucket-server', token: TOKEN, baseUrl: 'https://bitbucket.example.com' },
    ],
  ])
    it(`Scenario: Given ${label}, when activated, then the input is the mapped source and carries no password or key`, async () => {
      const input = await activationInput(row(fields), auth);
      assert.deepEqual(input, { connectionId: ROW_ID, ...expected });
      assert.deepEqual(
        Object.keys(input).filter(key => !ACTIVATION_FIELDS.includes(key)),
        [],
      );
    });

  for (const fields of [
    { provider: 'jira', kind: 'tracker', token: TOKEN },
    { provider: 'unknown', token: TOKEN },
    { provider: '__proto__', token: TOKEN },
  ])
    it(`Scenario: Given a ${fields.provider} row, when activated, then 400 and nothing is minted`, async () => {
      await assert.rejects(activationInput(row(fields), auth), { status: 400 });
    });

  it('Scenario: Given a mint failure, when activated, then its error reaches the caller unchanged', async () => {
    const failure = Object.assign(new Error('Microsoft Entra rejected the username or password.'), {
      status: 400,
    });
    await assert.rejects(
      activationInput(
        row({ provider: 'azure-devops', signIn: 'entra-password', organization: 'contoso' }),
        {
          mintEntra: async () => {
            throw failure;
          },
        },
      ),
      failure,
    );
  });

  it('Scenario: Given extra fields, when picked for a hand-off, then only the activation fields remain and blanks are dropped', () => {
    assert.deepEqual(
      pickActivation({
        connectionId: ROW_ID,
        provider: 'gitlab',
        token: TOKEN,
        baseUrl: '',
        password: 'x',
        privateKey: 'y',
      }),
      { connectionId: ROW_ID, provider: 'gitlab', token: TOKEN },
    );
  });
});
