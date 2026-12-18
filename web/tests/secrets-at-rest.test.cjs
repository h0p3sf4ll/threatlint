'use strict';

/**
 * Feature: the secrets the Workbench saves in $THREATLINT_HOME (servicenow.json, semgrep.json,
 * defectdojo.json, sonarqube.json) are sealed at rest (web/lib/threatlint-config.cjs, scanners.cjs),
 * and the start pass (seal-at-start.cjs) seals what an older build left in plaintext.
 *
 * One table drives every store: how it writes, reads, reports and seals, its file, its secret field and
 * the field its secret is bound to. Each scenario uses a private THREATLINT_HOME; nothing reaches the
 * network or starts a process (the CLI the start pass runs is a fake).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { MESSAGES, sealedField } = require('../lib/secret-box.cjs');
const config = require('../lib/threatlint-config.cjs');
const scanners = require('../lib/scanners.cjs');
const { sealSecretsAtStart, SEAL_SECRETS } = require('../lib/seal-at-start.cjs');
const { temporaryDirectory, withEnvironment } = require('./helpers/fs-env.cjs');

const SECRET = 'synthetic-secret-0123456789';
const AMBIENT = Object.fromEntries(
  [
    'THREATLINT_SNOW_INSTANCE',
    'THREATLINT_SNOW_CLIENT_ID',
    'THREATLINT_SNOW_CLIENT_SECRET',
    'SEMGREP_APP_TOKEN',
    'THREATLINT_SEMGREP_DEPLOYMENT',
    ...Object.values(scanners.TOOLS).flatMap(tool => [tool.urlEnv, tool.tokenEnv]),
  ].map(name => [name, undefined]),
);

/** A scanner row: DefectDojo or SonarQube, its token bound to its URL. */
const scanner = (id, url) => ({
  name: scanners.tool(id).file,
  field: 'token',
  bound: 'url',
  record: { url },
  write: secret => scanners.writeConfig(id, { url, token: secret }),
  read: () => scanners.readConfig(id).token,
  hasSecret: () => scanners.publicConfig(id).hasToken,
  seal: () => scanners.sealSaved(id),
});

const STORES = [
  {
    name: 'servicenow.json',
    field: 'clientSecret',
    bound: 'instance',
    record: { instance: 'https://example.service-now.com', clientId: 'client-1' },
    write: secret =>
      config.writeServiceNow({
        instance: 'https://example.service-now.com',
        clientId: 'client-1',
        clientSecret: secret,
      }),
    read: () => config.readServiceNow().clientSecret,
    hasSecret: () => config.publicServiceNow().hasSecret,
    seal: () => config.sealSavedServiceNow(),
  },
  {
    name: 'semgrep.json',
    field: 'token',
    bound: 'deployment',
    record: { deployment: 'example_org', storage: 'file' },
    write: secret => config.writeSemgrep({ token: secret, deployment: 'example_org' }),
    read: () => config.readSemgrep().token,
    hasSecret: () => config.publicSemgrep().hasToken,
    seal: () => config.sealSavedSemgrep(),
  },
  scanner('dojo', 'https://dojo.example.test'),
  scanner('sonar', 'https://sonar.example.test'),
];

/** A private THREATLINT_HOME with no ambient credentials; returns the file path of a store there. */
function privateHome(t) {
  const home = temporaryDirectory(t, 'threatlint-secrets-at-rest-');
  withEnvironment(t, { ...AMBIENT, THREATLINT_HOME: home });
  return name => path.join(home, name);
}

const saved = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const writeSaved = (file, value) => fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
const decryptRefused = message => error => error.message === message;

describe('Feature: a saved secret is sealed in its file', () => {
  for (const store of STORES)
    it(`Scenario: Given ${store.name}, when its secret is saved, then the file holds only encrypted${store.field[0].toUpperCase()}${store.field.slice(1)} and it reads back`, t => {
      const file = privateHome(t);
      store.write(SECRET);
      const text = fs.readFileSync(file(store.name), 'utf8');
      assert.equal(text.includes(SECRET), false);
      assert.deepEqual(Object.keys(saved(file(store.name))), [
        ...Object.keys(store.record),
        sealedField(store.field),
      ]);
      assert.equal(store.read(), SECRET);
      assert.equal(store.hasSecret(), true);
      assert.equal(fs.statSync(file('secrets.key')).size, 32);
    });
});

describe('Feature: a file an older build saved in plaintext', () => {
  for (const store of STORES)
    it(`Scenario: Given a plaintext ${store.name}, when it is read and then sealed, then the read writes nothing and the seal leaves only the sealed field`, t => {
      const file = privateHome(t);
      writeSaved(file(store.name), { ...store.record, [store.field]: SECRET });
      const before = fs.readFileSync(file(store.name));
      assert.equal(store.read(), SECRET);
      assert.deepEqual(fs.readFileSync(file(store.name)), before, 'a read never writes');
      assert.equal(fs.existsSync(file('secrets.key')), false, 'a read never makes a key');
      assert.equal(store.seal(), true);
      assert.equal(fs.readFileSync(file(store.name), 'utf8').includes(SECRET), false);
      assert.equal(store.read(), SECRET);
      assert.equal(store.seal(), false, 'a sealed file is left alone');
    });
});

describe('Feature: a sealed secret fails closed', () => {
  for (const store of STORES)
    it(`Scenario: Given a sealed ${store.name} and its key deleted, when it is read, then the fixed missing-key message is thrown, the public view still says a secret is saved, and a save never makes a new key`, t => {
      const file = privateHome(t);
      store.write(SECRET);
      fs.rmSync(file('secrets.key'));
      assert.throws(() => store.read(), decryptRefused(MESSAGES.missingKey));
      assert.equal(store.hasSecret(), true);
      assert.throws(() => store.write(`${SECRET}-new`), decryptRefused(MESSAGES.missingKey));
      assert.equal(fs.existsSync(file('secrets.key')), false);
    });

  STORES.forEach((store, index) => {
    const other = STORES[(index + 1) % STORES.length];
    it(`Scenario: Given a sealed ${store.name}, when its envelope is moved into ${other.name} or its ${store.bound} is edited on disk, then each read throws the fixed decrypt message`, t => {
      const file = privateHome(t);
      store.write(SECRET);
      const envelope = saved(file(store.name))[sealedField(store.field)];
      writeSaved(file(other.name), { ...other.record, [sealedField(other.field)]: envelope });
      assert.throws(() => other.read(), decryptRefused(MESSAGES.undecryptable));
      writeSaved(file(store.name), {
        ...saved(file(store.name)),
        [store.bound]: 'https://elsewhere.example.test',
      });
      assert.throws(() => store.read(), decryptRefused(MESSAGES.undecryptable));
    });
  });
});

describe('Feature: the sealing pass at Workbench start', () => {
  /** The pass with a fake CLI answering result (or rejecting with it when it is an Error). */
  function run(result) {
    const logs = [];
    const calls = [];
    const pass = sealSecretsAtStart({
      log: message => logs.push(message),
      runCli: async args => {
        calls.push(args);
        if (result instanceof Error) throw result;
        return result;
      },
    });
    return { ...pass, logs, calls };
  }

  it('Scenario: Given every store in plaintext, when the pass runs, then Node seals each file, the CLI is asked once to seal its own, and nothing is logged', async t => {
    const file = privateHome(t);
    for (const store of STORES)
      writeSaved(file(store.name), { ...store.record, [store.field]: SECRET });
    const { sealed, cli, logs, calls } = run({ code: 0, stdout: '[]', stderr: '' });
    assert.deepEqual(
      sealed,
      STORES.map(store => store.name),
    );
    for (const store of STORES) {
      assert.equal(fs.readFileSync(file(store.name), 'utf8').includes(SECRET), false);
      assert.equal(store.read(), SECRET);
    }
    assert.equal(await cli, 0);
    assert.deepEqual(calls, [SEAL_SECRETS]);
    assert.deepEqual(logs, []);
  });

  for (const [situation, result, code] of [
    ['an invalid key and a CLI that exits 2', { code: 2, stdout: '', stderr: 'usage' }, 2],
    ['an invalid key and a CLI that cannot start', new Error('Python could not start'), null],
  ])
    it(`Scenario: Given ${situation}, when the pass runs, then each failure is one fixed line, nothing throws, and the files stay as saved`, async t => {
      const file = privateHome(t);
      fs.writeFileSync(file('secrets.key'), Buffer.alloc(5));
      const [servicenow, semgrep] = STORES;
      writeSaved(file(servicenow.name), { ...servicenow.record, [servicenow.field]: SECRET });
      writeSaved(file(semgrep.name), { ...semgrep.record, [semgrep.field]: SECRET });
      const { sealed, cli, logs } = run(result);
      assert.deepEqual(sealed, []);
      assert.equal(await cli, code);
      assert.deepEqual(logs, [
        'Secrets at rest: servicenow.json could not be sealed; it was left as saved.',
        'Secrets at rest: semgrep.json could not be sealed; it was left as saved.',
        'Secrets at rest: `threatlint setup --seal-secrets` did not finish; Azure DevOps, GitLab and Bitbucket sign-ins were left as saved.',
      ]);
      assert.equal(servicenow.read(), SECRET);
      assert.equal(semgrep.read(), SECRET);
    });
});
