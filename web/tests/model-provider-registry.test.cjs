'use strict';

/**
 * Feature: the Workbench model provider registry (lib/model-providers.cjs).
 *
 * The registry is a frozen table of data-only route descriptors that fails closed for any id it does not hold.
 * Its contents are compared with literal expectations in model-provider-conformance.test.cjs, never with
 * themselves; here its shape, its lookups and its cost to load are specified.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const registry = require('../lib/model-providers.cjs');
const { HttpError } = require('../lib/http.cjs');
const { loadCatalog, modelProviderIds } = require('./helpers/integration-catalog.cjs');
const { loadPatched } = require('./helpers/patched-module.cjs');

const { MODEL_PROVIDERS, PROTOCOLS, HTTP_PROTOCOLS, SESSION_KEY_FIELDS, modelProvider, modelRule } =
  registry;
const WEB = path.resolve(__dirname, '..');
const FIELDS = ['id', 'protocol', 'sessionKeyField', 'origin', 'efforts', 'missingKey', 'headers'];
const LEVELS = ['low', 'medium', 'high', 'xhigh', 'max'];
const unknown = error =>
  error instanceof HttpError && error.message === 'Unknown model provider' && error.status === 400;

describe('Feature: the registry lists the model providers', () => {
  it('Scenario: Given the registry when MODEL_PROVIDERS is read then it is frozen and equals the catalog model providers in Workbench order', () => {
    assert.ok(Object.isFrozen(MODEL_PROVIDERS));
    assert.deepEqual([...MODEL_PROVIDERS], modelProviderIds(loadCatalog()));
  });

  it('Scenario: Given each registered id when modelProvider is called then a frozen descriptor whose id equals that key is returned', () => {
    for (const id of MODEL_PROVIDERS) {
      const descriptor = modelProvider(id);
      assert.equal(descriptor.id, id);
      assert.ok(Object.isFrozen(descriptor), id);
      assert.ok(Object.isFrozen(descriptor.efforts), id);
      if (descriptor.headers) assert.ok(Object.isFrozen(descriptor.headers), id);
      assert.equal(modelProvider(id), descriptor, `${id}: one shared descriptor`);
    }
  });
});

describe('Feature: the registry fails closed', () => {
  it('Scenario: Given another case, padding, an empty id, an unknown id, an inherited name or a non-string when modelProvider is called then it throws Unknown model provider with status 400', () => {
    const values = ['Claude', 'claude ', '', 'gitlab', 'constructor', '__proto__', 'toString'];
    values.push(['claude'], { toString: () => 'claude' }, null, undefined, 1);
    for (const value of values) {
      assert.throws(() => modelProvider(value), unknown, String(value));
      assert.throws(() => modelRule(value), unknown, String(value));
    }
  });
});

describe('Feature: each descriptor holds only the fields every provider has', () => {
  it('Scenario: Given each descriptor when its fields are read then they are exactly the shared fields with valid values', () => {
    for (const id of MODEL_PROVIDERS) {
      const descriptor = modelProvider(id);
      assert.deepEqual(Object.keys(descriptor), FIELDS, id);
      assert.ok(PROTOCOLS.includes(descriptor.protocol), id);
      assert.ok(
        descriptor.sessionKeyField === null ||
          SESSION_KEY_FIELDS.includes(descriptor.sessionKeyField),
        id,
      );
      assert.ok(descriptor.efforts.length > 0, id);
      assert.deepEqual(
        descriptor.efforts,
        LEVELS.filter(level => descriptor.efforts.includes(level)),
        `${id}: efforts are known levels in canonical order`,
      );
      assert.equal(
        descriptor.missingKey === null,
        descriptor.sessionKeyField === null,
        `${id}: a keyed provider names its missing credential, a keyless one has none`,
      );
      if (descriptor.missingKey !== null) assert.equal(typeof descriptor.missingKey, 'string', id);
      if (descriptor.headers !== null)
        for (const value of Object.values(descriptor.headers))
          assert.equal(typeof value, 'string', id);
      for (const value of Object.values(descriptor))
        assert.notEqual(typeof value, 'function', `${id}: a descriptor is data only`);
    }
  });

  it('Scenario: Given each descriptor when its origin is read then it is a fixed https origin, a resolver name or null, and null goes with a CLI protocol', () => {
    for (const id of MODEL_PROVIDERS) {
      const { origin, protocol } = modelProvider(id);
      if (typeof origin === 'string' && !['credential', 'lmstudio'].includes(origin)) {
        const url = new URL(origin);
        assert.equal(url.protocol, 'https:', id);
        assert.equal(url.username + url.password + url.search + url.hash, '', id);
      } else if (origin !== 'credential' && origin !== 'lmstudio') {
        assert.equal(origin, null, id);
      }
      assert.equal(origin === null, !HTTP_PROTOCOLS.includes(protocol), `${id}: ${protocol}`);
    }
    assert.deepEqual(
      PROTOCOLS.filter(protocol => !HTTP_PROTOCOLS.includes(protocol)),
      ['claude-code', 'codex'],
    );
  });

  it('Scenario: Given the session key fields when listed then each appears once and every keyed descriptor names one', () => {
    assert.ok(Object.isFrozen(SESSION_KEY_FIELDS));
    assert.equal(new Set(SESSION_KEY_FIELDS).size, SESSION_KEY_FIELDS.length);
    assert.deepEqual(
      [...SESSION_KEY_FIELDS].sort(),
      [
        ...new Set(MODEL_PROVIDERS.map(id => modelProvider(id).sessionKeyField).filter(Boolean)),
      ].sort(),
    );
  });

  it('Scenario: Given each registered id when modelRule is called then it is a function or null', () => {
    for (const id of MODEL_PROVIDERS) {
      const rule = modelRule(id);
      assert.ok(rule === null || typeof rule === 'function', id);
    }
  });
});

describe('Feature: every protocol has exactly one runner', () => {
  it('Scenario: Given PROTOCOLS and the PROTOCOL_RUNNERS table when compared then every protocol has a runner and HTTP_PROTOCOLS are exactly the protocols whose runner sends HTTP itself', () => {
    // pipeline.cjs keeps its pinned exports (lazy-loading-invariants), so a private copy hands the table out.
    const { PROTOCOL_RUNNERS } = loadPatched(path.join(WEB, 'lib', 'pipeline.cjs'), [
      ['module.exports = {', 'module.exports = {\n  PROTOCOL_RUNNERS,'],
    ]);
    // The HTTP adapters live in providers.cjs; the CLI runners (claude-code.cjs, codex.cjs) start a process instead.
    const httpRunners = Object.values(require('../lib/providers.cjs')).filter(
      value => typeof value === 'function',
    );
    assert.ok(Object.isFrozen(PROTOCOL_RUNNERS));
    assert.deepEqual(Object.keys(PROTOCOL_RUNNERS).sort(), [...PROTOCOLS].sort());
    for (const protocol of PROTOCOLS)
      assert.equal(typeof PROTOCOL_RUNNERS[protocol], 'function', protocol);
    assert.deepEqual(
      [...HTTP_PROTOCOLS],
      PROTOCOLS.filter(protocol => httpRunners.includes(PROTOCOL_RUNNERS[protocol])),
    );
  });
});

describe('Feature: the shared model check', () => {
  it('Scenario: Given a blank, non-string or over-long model when checked then it is refused, and Codex may keep an empty model', () => {
    const refused = error => error.message === 'Choose a model in Settings before running';
    for (const value of ['', '  ', undefined, null, 5, 'x'.repeat(201)])
      assert.throws(() => registry.checkModel(value), refused, String(value));
    assert.equal(registry.checkModel(' m '), ' m ');
    assert.equal(registry.checkModel('', { allowEmpty: true }), '');
    assert.throws(() => registry.checkModel('x'.repeat(201), { allowEmpty: true }), refused);
  });
});

describe('Feature: the registry is a leaf', () => {
  it('Scenario: Given a fresh process when model-providers.cjs is required then only node built-ins and http.cjs load besides it', t => {
    const decoy = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-registry-'));
    t.after(() => fs.rmSync(decoy, { recursive: true, force: true, maxRetries: 10 }));
    const code = `
      const path = require('node:path');
      const loaded = new Set(Object.keys(require.cache));
      require('./lib/model-providers.cjs');
      const added = Object.keys(require.cache).filter(file => !loaded.has(file));
      console.log(JSON.stringify(added.map(file => path.relative(process.cwd(), file).split(path.sep).join('/'))));`;
    const child = spawnSync(process.execPath, ['-e', code], {
      cwd: WEB,
      env: { ...process.env, HOME: decoy, USERPROFILE: decoy },
      encoding: 'utf8',
      timeout: 60_000,
    });
    assert.equal(child.status, 0, child.stderr);
    assert.deepEqual(JSON.parse(child.stdout.trim().split('\n').at(-1)).sort(), [
      'lib/http.cjs',
      'lib/model-providers.cjs',
    ]);
  });
});
