'use strict';

/**
 * Feature: the Workbench hands its source-control connections to one CLI child in
 * THREATLINT_SCM_CREDENTIALS (lib/scm-handoff.cjs), never argv, and only to the commands that reach a
 * repository. All synthetic: resolve is a stub, no token is minted and no CLI runs.
 */
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const {
  scmHandoff,
  azureOrganizations,
  handoffFor,
  handoffEnv,
  acceptHandoff,
  heldRows,
  HELD_MS,
  SCM_CREDENTIALS_ENV,
  MAX_HANDOFF_CHARS,
  REMINT_MS,
} = require('../lib/scm-handoff.cjs');
const { activationInput } = require('../lib/connection-activation.cjs');
const {
  ID,
  PROFILE,
  isolateEnvironment,
  avitReviewFixture: fixture,
} = require('./helpers/avit-review-fixture.cjs');

isolateEnvironment(after);

const NOW = 1_800_000_000_000;
const TOKEN = 'synthetic-handoff-token-0123456789';

/** A saved Integrations source-control row; resolve() below turns it into its activation input. */
function row(id, provider, fields = {}) {
  return { id, kind: 'scm', provider, enabled: true, token: `${TOKEN}-${id}`, ...fields };
}

/** The activation input connection-activation.cjs would give for a row, without minting. */
function activation(saved) {
  const { id, provider, token, organization, baseUrl, email, minted } = saved;
  return {
    connectionId: id,
    provider: provider === 'github-app' ? 'github-enterprise-server' : provider,
    token,
    ...(organization ? { organization } : {}),
    ...(baseUrl ? { baseUrl } : {}),
    ...(email ? { email } : {}),
    ...(minted ? { tokenType: minted.type, expiresAt: minted.expiresAt } : {}),
  };
}

const handoff = (rows, options = {}) =>
  scmHandoff(rows, {
    resolve: async saved => activation(saved),
    forget: () => {},
    now: () => NOW,
    ...options,
  });
const handed = result => JSON.parse(result.env[SCM_CREDENTIALS_ENV]).connections;

describe('Feature: Saved rows become the hand-off', () => {
  // name: (the saved row, the hand-off row it becomes)
  const SHAPES = {
    'github PAT': [
      row('g1', 'github', { organization: 'acme' }),
      {
        id: 'g1',
        provider: 'github',
        apiBase: 'https://api.github.com',
        organization: 'acme',
        kind: 'pat',
        token: `${TOKEN}-g1`,
      },
    ],
    'GHE.com on its web address': [
      row('g2', 'github-enterprise-cloud', { baseUrl: 'https://acme.ghe.com' }),
      {
        id: 'g2',
        provider: 'github',
        apiBase: 'https://api.acme.ghe.com',
        kind: 'pat',
        token: `${TOKEN}-g2`,
      },
    ],
    'GitHub App on Enterprise Server': [
      row('g3', 'github-app', {
        baseUrl: 'https://git.example.test/api/v3',
        minted: { type: 'installation', expiresAt: NOW + REMINT_MS + 1 },
      }),
      {
        id: 'g3',
        provider: 'github',
        apiBase: 'https://git.example.test/api/v3',
        kind: 'installation',
        token: `${TOKEN}-g3`,
        expiresAt: NOW + REMINT_MS + 1,
      },
    ],
    'Azure DevOps Entra': [
      row('a1', 'azure-devops', {
        organization: 'contoso',
        minted: { type: 'bearer', expiresAt: NOW + REMINT_MS + 1 },
      }),
      {
        id: 'a1',
        provider: 'azure-devops',
        organization: 'contoso',
        token: `${TOKEN}-a1`,
        tokenType: 'bearer',
        expiresAt: NOW + REMINT_MS + 1,
      },
    ],
    'Bitbucket Cloud API token': [
      row('b1', 'bitbucket', { organization: 'acme', email: 'dev@example.com' }),
      {
        id: 'b1',
        provider: 'bitbucket',
        organization: 'acme',
        email: 'dev@example.com',
        token: `${TOKEN}-b1`,
      },
    ],
    'Bitbucket Data Center': [
      row('d1', 'bitbucket-server', { baseUrl: 'https://BB.example.test/ctx/' }),
      {
        id: 'd1',
        provider: 'bitbucket-server',
        apiBase: 'https://bb.example.test/ctx',
        token: `${TOKEN}-d1`,
      },
    ],
    'GitLab.com when the base is blank': [
      row('l1', 'gitlab', { organization: 'grp' }),
      {
        id: 'l1',
        provider: 'gitlab',
        apiBase: 'https://gitlab.com',
        organization: 'grp',
        token: `${TOKEN}-l1`,
      },
    ],
  };
  for (const [name, [saved, expected]] of Object.entries(SHAPES))
    it(`Scenario: Given a ${name} row, when it is handed over, then the child receives exactly its hand-off fields`, async () => {
      assert.deepEqual(handed(await handoff([saved])), [expected]);
    });

  it('Scenario: Given disabled, deleted, tracker and duplicate rows, when handed over, then only one usable row per key goes, the default first', async () => {
    const result = await handoff([
      row('first', 'azure-devops', { organization: 'Contoso' }),
      row('default', 'azure-devops', { organization: 'contoso', isDefault: true }),
      row('off', 'gitlab', { enabled: false }),
      row('gone', 'gitlab', { deletedAt: NOW }),
      { ...row('jira', 'jira'), kind: 'tracker' },
    ]);
    assert.deepEqual(
      handed(result).map(item => item.id),
      ['default'],
    );
    assert.deepEqual(result.skipped, [
      { id: 'first', reason: 'Another connection already covers it' },
    ]);
    assert.deepEqual(result.providers, ['azure-devops']);
  });

  it('Scenario: Given saved rows, when the Azure DevOps organizations are named, then each usable one is, the default first, and none at all is told from no Azure DevOps one', () => {
    const azure = (organization, more) =>
      row(organization, 'azure-devops', { organization, ...more });
    const github = row('g1', 'github', { organization: 'acme' });
    assert.deepEqual(
      azureOrganizations([
        azure('contoso'),
        azure('off', { enabled: false }),
        azure('gone', { deletedAt: NOW }),
        github,
        azure('Contoso'),
        azure('fabrikam', { isDefault: true }),
      ]),
      ['fabrikam', 'contoso'],
    );
    assert.deepEqual(azureOrganizations([github]), []);
    assert.equal(azureOrganizations([azure('off', { enabled: false })]), null);
  });

  it('Scenario: Given two GitHub Apps on github.com installed on different accounts, when handed over, then both go, each scoped to its account', async () => {
    const apps = ['2', '3'].map(installationId =>
      row(`app${installationId}`, 'github-app', { appId: '1', installationId, baseUrl: '' }),
    );
    const accounts = { 2: 'acme', 3: 'beta' };
    const result = await handoff(apps, {
      resolve: saved =>
        activationInput(saved, {
          mintInstallation: async app => ({
            token: `${TOKEN}-${app.installationId}`,
            expiresAt: NOW + REMINT_MS * 6,
            account: accounts[app.installationId],
          }),
        }),
    });
    assert.deepEqual(
      handed(result).map(item => [item.id, item.organization]),
      [
        ['app2', 'acme'],
        ['app3', 'beta'],
      ],
    );
    assert.deepEqual(result.skipped, []);
  });

  it('Scenario: Given a minted token with under ten minutes left, when handed over, then it is forgotten and minted again', async () => {
    const forgotten = [];
    let calls = 0;
    const result = await handoff([row('a1', 'azure-devops', { organization: 'contoso' })], {
      resolve: async saved => ({
        ...activation(saved),
        tokenType: 'bearer',
        token: `minted-${++calls}-${TOKEN}`,
        expiresAt: NOW + (calls === 1 ? REMINT_MS - 1 : REMINT_MS * 6),
      }),
      forget: saved => forgotten.push(saved.id),
    });
    assert.deepEqual(forgotten, ['a1']);
    assert.equal(handed(result)[0].token, `minted-2-${TOKEN}`);
  });

  it('Scenario: Given a row whose token cannot be minted, when handed over, then it is skipped with a fixed reason and no error text', async () => {
    const result = await handoff([row('a1', 'azure-devops', { organization: 'contoso' })], {
      resolve: async () => {
        throw new Error(`tenant said no to ${TOKEN}`);
      },
    });
    assert.deepEqual(result.env, {});
    assert.deepEqual(result.skipped, [
      { id: 'a1', reason: 'The connection could not be used for this run' },
    ]);
  });

  it('Scenario: Given more connections than fit, when the environment is built, then it is refused with a fixed message', () => {
    const connections = Array.from({ length: 40 }, (_, index) => ({
      id: `r${index}`,
      provider: 'azure-devops',
      organization: `org${index}`,
      token: 'x'.repeat(1000),
    }));
    assert.ok(JSON.stringify({ version: 1, connections }).length > MAX_HANDOFF_CHARS);
    assert.throws(
      () => handoffEnv(connections),
      error => error.status === 413 && !error.message.includes('xxxx'),
    );
    assert.deepEqual(handoffEnv([]), {});
    // With only the hand-off to use, the CLI is told that there is nothing: it uses no sign-in of its own.
    assert.deepEqual(handed(handoffFor([], { only: true })), []);
  });

  for (const [policy, env, expected] of [
    ['a local Workbench', {}, true],
    ['a profile worker', { THREATLINT_PROFILE_WORKER: '1' }, false],
    [
      'a profile worker whose operator allows private hosts',
      { THREATLINT_PROFILE_WORKER: '1', THREATLINT_SCM_ALLOW_PRIVATE_HOSTS: '1' },
      true,
    ],
  ])
    it(`Scenario: Given ${policy}, when the environment is built, then it carries allowPrivate ${expected} for the CLI's address check`, t => {
      for (const name of ['THREATLINT_PROFILE_WORKER', 'THREATLINT_SCM_ALLOW_PRIVATE_HOSTS']) {
        const before = process.env[name];
        t.after(() =>
          before === undefined ? delete process.env[name] : (process.env[name] = before),
        );
        if (env[name] === undefined) delete process.env[name];
        else process.env[name] = env[name];
      }
      const built = handoffEnv([
        { id: 'g1', provider: 'gitlab', apiBase: 'https://gl.example', token: TOKEN },
      ]);
      assert.equal(JSON.parse(built[SCM_CREDENTIALS_ENV]).allowPrivate, expected);
    });

  it('Scenario: Given handed tokens, when a child prints one in any encoding, then the redactor removes it', () => {
    const { redact } = handoffFor([{ id: 'g1', provider: 'github', token: TOKEN }]);
    const basic = Buffer.from(`x-access-token:${TOKEN}`).toString('base64');
    assert.equal(redact(`fatal: ${TOKEN} ${basic}`), 'fatal: [REDACTED] [REDACTED]');
  });
});

describe('Feature: The worker keeps only the hand-off the gateway resolved', () => {
  it('Scenario: Given posted rows with extra and malformed entries, when accepted, then each keeps only its own fields and the rest are dropped', () => {
    const accepted = acceptHandoff({
      connections: [
        {
          id: 'a1',
          provider: 'azure-devops',
          organization: 'contoso',
          token: TOKEN,
          password: 'synthetic-password',
          privateKey: 'synthetic-key',
          tokenType: 'bearer',
        },
        { id: 'x', provider: 'jira', token: TOKEN },
        { id: 'g', provider: 'github', token: '' },
        { id: 'e', provider: 'gitlab', token: TOKEN, expiresAt: 'soon' },
        null,
      ],
    });
    assert.deepEqual(accepted, [
      {
        id: 'a1',
        provider: 'azure-devops',
        organization: 'contoso',
        token: TOKEN,
        tokenType: 'bearer',
      },
    ]);
    assert.deepEqual(acceptHandoff({}), []);
  });

  const PAT = { id: 'a1', provider: 'azure-devops', organization: 'contoso', token: TOKEN };
  const MINTED = { ...PAT, id: 'a2', tokenType: 'bearer', expiresAt: NOW + 60_000 };
  // name: (held since, run starts at, ids a run may use)
  for (const [name, at, now, ids] of [
    ['a fresh hand-off', NOW, NOW, ['a1', 'a2']],
    ['a minted token that has expired', NOW, NOW + 60_000, ['a1']],
    ['a hand-off older than HELD_MS', NOW - HELD_MS, NOW, []],
  ])
    it(`Scenario: Given ${name}, when a run starts, then it may use only ${JSON.stringify(ids)}`, () => {
      assert.deepEqual(
        heldRows({ rows: [PAT, MINTED], at }, now).map(item => item.id),
        ids,
      );
    });
});

describe('Feature: Only the review commands that reach a repository get the hand-off', () => {
  const scm = handoffFor([
    { id: 'g1', provider: 'github', apiBase: 'https://api.github.com', token: TOKEN },
  ]);
  const HANDED = new Set(['checkout', 'fix-pr', 'close-removed']);
  const assertHandedOnlyTo = calls => {
    for (const call of calls) {
      assert.equal(
        call.options.env?.[SCM_CREDENTIALS_ENV] !== undefined,
        HANDED.has(call.command),
        `${call.command} ${HANDED.has(call.command) ? 'needs' : 'must not get'} the hand-off`,
      );
      assert.ok(!call.args.join(' ').includes(TOKEN), `${call.command} argv holds no token`);
    }
  };

  it('Scenario: Given a true positive with a ready fix, when it is reviewed, then checkout and fix-pr get the environment and fetch, prepare-fix, resolve and setup do not', async t => {
    const f = fixture(t, {
      createFixPr: true,
      disposition: 'TRUE POSITIVE',
      target: { scm: 'github' },
      scmCredentials: async () => scm,
    });
    await f.run();
    assert.equal(f.command('fix-pr').length, 1);
    assert.ok(f.command('fetch').length && f.command('prepare-fix').length);
    assertHandedOnlyTo(f.calls);
  });

  it('Scenario: Given a removed repository, when it is closed, then close-removed gets the environment', async t => {
    const f = fixture(t, {
      cli: { checkout: { code: 1, stdout: '', stderr: 'ERROR: repository svc was not found' } },
      scmCredentials: async () => scm,
    });
    await f.run();
    assert.deepEqual(f.command('close-removed')[0].args, [
      'avit',
      'close-removed',
      ID,
      '--yes',
      '--aws-profile',
      PROFILE,
    ]);
    assertHandedOnlyTo(f.calls);
  });

  it('Scenario: Given an Azure DevOps connection in the hand-off, when setup reports no Azure DevOps PAT, then the set still starts', async t => {
    const ado = handoffFor([
      { id: 'a1', provider: 'azure-devops', organization: 'contoso', token: TOKEN },
    ]);
    const missing = [{ name: 'Azure DevOps PAT', configured: false, fix: 'threatlint ado login' }];
    for (const scm of [ado, handoffFor([], { only: true })]) {
      const f = fixture(t, { setup: missing, scmCredentials: async () => scm });
      await f.run();
      assert.equal(f.final().stage, 'done');
    }
    const refused = fixture(t, { setup: missing });
    await assert.rejects(refused.run(), /Finish setup first: Azure DevOps PAT/);
  });
});
