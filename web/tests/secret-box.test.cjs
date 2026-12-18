'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const box = require('../lib/secret-box.cjs');
const { temporaryDirectory, withEnvironment } = require('./helpers/fs-env.cjs');
const { onPlatformSync } = require('./helpers/atomic-write.cjs');

// Shared with tests/test_kernel_secret_box.py: both runtimes verify the same bytes.
const FIXTURE = require('../../tests/fixtures/secret-box-vectors.json');
const KEY = Buffer.from(FIXTURE.keyHex, 'hex');
const NO_SEALED_DATA = { hasSealedData: () => false };
const SEALED_DATA = { hasSealedData: () => true };

/** A directory holding the fixture key (or the given bytes) as secrets.key. */
function keyed(t, bytes = KEY) {
  const directory = temporaryDirectory(t, 'threatlint-secret-box-');
  fs.writeFileSync(path.join(directory, 'secrets.key'), bytes);
  return directory;
}

function entries(directory) {
  return fs.readdirSync(directory).sort();
}

function aadOf(row) {
  return Buffer.from(row.aad, 'utf8');
}

describe('Feature: the shared vectors pin the envelope, binding and keys for Node and Python', () => {
  it('Scenario: Given the fixture, when the module constants are read, then the prefix, sealed files and fixed messages equal it', () => {
    assert.equal(box.PREFIX, FIXTURE.prefix);
    assert.deepEqual(box.SEALED_FILES, FIXTURE.sealedFiles);
    assert.deepEqual(box.MESSAGES, FIXTURE.messages);
  });

  it('Scenario: Given the fixture key, when the cursor key is derived, then it equals the HKDF vector', t => {
    const opened = box.createSecretBox(keyed(t), SEALED_DATA);
    assert.equal(opened.cursorKey().toString('hex'), FIXTURE.cursorKeyHex);
  });

  for (const row of FIXTURE.vectors) {
    it(`Scenario: Given the vector "${row.name}", when it is bound, opened and sealed again, then the bytes and plaintext match`, t => {
      const opened = box.createSecretBox(keyed(t), SEALED_DATA);
      const aad = box.binding(row.store, row.record, row.field, row.context);
      assert.deepEqual(aad, aadOf(row));
      assert.equal(opened.open(row.envelope, aad), row.plaintext);
      const fresh = opened.seal(row.plaintext, aad);
      assert.notEqual(fresh, row.envelope, 'every seal draws a new IV');
      assert.equal(opened.open(fresh, aad), row.plaintext);
    });
  }

  for (const row of FIXTURE.refused) {
    it(`Scenario: Given the refused envelope "${row.name}", when it is opened, then the fixed message is thrown without the value or the associated data`, t => {
      const opened = box.createSecretBox(keyed(t), SEALED_DATA);
      assert.throws(
        () => opened.open(row.envelope, aadOf(row)),
        error =>
          error.message === FIXTURE.messages.undecryptable &&
          !error.message.includes(FIXTURE.vectors[0].plaintext) &&
          !error.message.includes(row.aad),
      );
    });
  }

  it('Scenario: Given a part that is not well-formed text, when it is bound, then binding refuses it', () => {
    for (const row of FIXTURE.bindingRefused)
      assert.throws(
        () => box.binding(row.store, row.record, row.field, row.context),
        TypeError,
        row.name,
      );
  });

  it('Scenario: Given context pairs whose value is undefined or null, when they are bound, then they are left out and an empty string is kept', () => {
    assert.deepEqual(
      box.binding('gitlab', 'k', 'token', [
        ['provider', 'gitlab'],
        ['username', undefined],
        ['baseUrl', null],
        ['group', ''],
      ]),
      box.binding('gitlab', 'k', 'token', [
        ['provider', 'gitlab'],
        ['group', ''],
      ]),
    );
  });
});

describe('Feature: a directory has one secrets.key that is created once and never replaced', () => {
  it('Scenario: Given an empty directory, when a secret is sealed, then a 32-byte owner-only key is published by a hard link and no temporary file remains', t => {
    const directory = path.join(temporaryDirectory(t, 'threatlint-secret-box-'), 'state');
    const links = [];
    const { linkSync } = fs;
    t.mock.method(fs, 'linkSync', (from, to) => {
      links.push([path.basename(String(from)), path.basename(String(to))]);
      return linkSync.call(fs, from, to);
    });
    const envelope = box.createSecretBox(directory, NO_SEALED_DATA).seal('v', Buffer.from('a'));
    assert.deepEqual(entries(directory), ['secrets.key']);
    const key = path.join(directory, 'secrets.key');
    assert.equal(fs.readFileSync(key).length, 32);
    if (process.platform !== 'win32') assert.equal(fs.statSync(key).mode & 0o777, 0o600);
    assert.equal(links.length, 1);
    assert.match(links[0][0], /^secrets\.key\.[0-9a-f-]{36}\.tmp$/);
    assert.equal(links[0][1], 'secrets.key');
    const again = box.createSecretBox(directory, SEALED_DATA);
    assert.equal(again.open(envelope, Buffer.from('a')), 'v', 'a second box reuses the key');
  });

  for (const [platform, code, outcome] of [
    ['linux', 'EPERM', 'an exclusive create of secrets.key'],
    ['linux', 'EEXIST', "the racing creator's key"],
    ['win32', 'EISDIR', 'an exclusive create of secrets.key'],
    ['win32', 'EINVAL', 'an exclusive create of secrets.key'],
    ['win32', 'EEXIST', "the racing creator's key"],
  ])
    it(`Scenario: Given the hard link fails with ${code} on ${platform}, when a key is created, then it is ${outcome} and no temporary file remains`, t => {
      const directory = temporaryDirectory(t, 'threatlint-secret-box-');
      const winner = Buffer.alloc(32, 7);
      t.mock.method(fs, 'linkSync', () => {
        if (code === 'EEXIST') fs.writeFileSync(path.join(directory, 'secrets.key'), winner);
        throw Object.assign(new Error(code), { code });
      });
      onPlatformSync(platform, () =>
        box.createSecretBox(directory, NO_SEALED_DATA).seal('v', Buffer.from('a')),
      );
      assert.deepEqual(entries(directory), ['secrets.key']);
      const key = fs.readFileSync(path.join(directory, 'secrets.key'));
      assert.equal(key.length, 32);
      if (code === 'EEXIST') assert.deepEqual(key, winner);
    });

  it('Scenario: Given a POSIX hard link that fails with a code other than a missing feature, when a key is created, then it is raised and no file remains', t => {
    const directory = temporaryDirectory(t, 'threatlint-secret-box-');
    t.mock.method(fs, 'linkSync', () => {
      throw Object.assign(new Error('EIO'), { code: 'EIO' });
    });
    assert.throws(
      () =>
        onPlatformSync('linux', () =>
          box.createSecretBox(directory, NO_SEALED_DATA).seal('v', Buffer.from('a')),
        ),
      { code: 'EIO' },
    );
    assert.deepEqual(entries(directory), []);
  });

  for (const [outcome, written] of [
    ['it is read once more after one pause', Buffer.alloc(32, 9)],
    ['the invalid-key message is thrown after one pause and the file is kept', null],
  ])
    it(`Scenario: Given an empty secrets.key that another creator ${written ? 'writes' : 'never writes'}, when it is used, then ${outcome}`, t => {
      const directory = keyed(t, Buffer.alloc(0));
      const file = path.join(directory, 'secrets.key');
      const pauses = [];
      t.mock.method(box.timing, 'pause', milliseconds => {
        pauses.push(milliseconds);
        if (written) fs.writeFileSync(file, written);
      });
      const opened = box.createSecretBox(directory, NO_SEALED_DATA);
      if (written) opened.seal('v', Buffer.from('a'));
      else
        assert.throws(() => opened.seal('v', Buffer.from('a')), {
          message: FIXTURE.messages.invalidKey,
        });
      assert.deepEqual(pauses, [50]);
      assert.deepEqual(fs.readFileSync(file), written || Buffer.alloc(0));
    });

  for (const length of [16, 33])
    it(`Scenario: Given a ${length}-byte secrets.key, when it is used, then the invalid-key message is thrown and the file is kept`, t => {
      const directory = keyed(t, Buffer.alloc(length, 1));
      assert.throws(
        () => box.createSecretBox(directory, NO_SEALED_DATA).seal('v', Buffer.from('a')),
        { message: FIXTURE.messages.invalidKey },
      );
      assert.equal(fs.readFileSync(path.join(directory, 'secrets.key')).length, length);
    });

  for (const [action, call] of [
    ['a secret is sealed while sealed data exists', opened => opened.seal('v', Buffer.from('a'))],
    ['the cursor key is asked for while sealed data exists', opened => opened.cursorKey()],
    [
      'a sealed value is opened',
      opened => opened.open(FIXTURE.vectors[0].envelope, aadOf(FIXTURE.vectors[0])),
    ],
  ])
    it(`Scenario: Given no secrets.key, when ${action}, then the missing-key message is thrown and no key is created`, t => {
      const directory = temporaryDirectory(t, 'threatlint-secret-box-');
      const opened = box.createSecretBox(directory, {
        hasSealedData: () => !action.startsWith('a sealed value'),
      });
      assert.throws(() => call(opened), { message: FIXTURE.messages.missingKey });
      assert.deepEqual(entries(directory), []);
    });

  it('Scenario: Given a box without a hasSealedData function, when it is created, then it is refused', t => {
    assert.throws(
      () => box.createSecretBox(temporaryDirectory(t, 'threatlint-secret-box-')),
      TypeError,
    );
  });
});

describe('Feature: the home box guards the files the CLI shares', () => {
  for (const [file, refused] of [
    ['ado.json', true],
    ['notes.json', false],
  ])
    it(`Scenario: Given ${file} holds a sealed value and no key, when the home box seals, then ${refused ? 'the missing-key message is thrown' : 'a key is created'}`, t => {
      const home = temporaryDirectory(t, 'threatlint-secret-box-home-');
      withEnvironment(t, { THREATLINT_HOME: home });
      fs.writeFileSync(path.join(home, file), `{"encryptedPat":"${box.PREFIX}AAAA"}`);
      const seal = () => box.homeSecretBox().seal('v', Buffer.from('a'));
      if (refused) assert.throws(seal, { message: FIXTURE.messages.missingKey });
      else seal();
      assert.equal(fs.existsSync(path.join(home, 'secrets.key')), !refused);
      assert.equal(box.threatlintHome(), home);
    });
});

describe('Feature: records keep a sealed sibling field and readers fall back to legacy plaintext', () => {
  const options = (t, directory = keyed(t)) => ({
    box: box.createSecretBox(directory, SEALED_DATA),
    store: 'semgrep',
    context: [['deployment', 'your-org']],
  });

  it('Scenario: Given a record with a plaintext token, when it is sealed into, then encryptedToken replaces token, other fields stay, and readSecret opens it', t => {
    const opts = options(t);
    const sealed = box.sealInto(
      { deployment: 'your-org', token: 'tok', storage: 'file' },
      'token',
      'tok',
      opts,
    );
    assert.deepEqual(Object.keys(sealed), ['deployment', 'storage', 'encryptedToken']);
    assert.ok(box.isSealed(sealed.encryptedToken));
    assert.equal(box.readSecret(sealed, 'token', opts), 'tok');
    assert.equal(box.sealedField('clientSecret'), 'encryptedClientSecret');
  });

  for (const [name, record, expected] of [
    ['a legacy plaintext token', { token: 'legacy' }, 'legacy'],
    ['no token', {}, ''],
    ['a non-string token', { token: 7 }, ''],
  ])
    it(`Scenario: Given ${name} and no key, when it is read, then readSecret returns ${JSON.stringify(expected)} without creating a key`, t => {
      const directory = temporaryDirectory(t, 'threatlint-secret-box-');
      assert.equal(box.readSecret(record, 'token', options(t, directory)), expected);
      assert.deepEqual(entries(directory), []);
    });

  it('Scenario: Given an envelope moved to another field or a non-string sealed field, when it is read, then the fixed message is thrown', t => {
    const opts = options(t);
    const { encryptedToken } = box.sealInto({}, 'token', 'tok', opts);
    for (const [field, record] of [
      ['password', { encryptedPassword: encryptedToken }],
      ['token', { encryptedToken: 7 }],
    ])
      assert.throws(() => box.readSecret(record, field, opts), {
        message: FIXTURE.messages.undecryptable,
      });
  });

  it('Scenario: Given an empty, oversized or ill-formed secret, when it is sealed, then seal refuses it', t => {
    const opened = box.createSecretBox(keyed(t), SEALED_DATA);
    for (const secret of ['', 'x'.repeat(32769), 'a\ud800', 7])
      assert.throws(() => opened.seal(secret, Buffer.from('a')), TypeError);
    assert.ok(opened.seal('x'.repeat(32768), Buffer.from('a')));
  });
});
