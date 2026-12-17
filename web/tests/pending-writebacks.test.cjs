'use strict';

/**
 * Feature: finished AVIT reviews are kept for a ServiceNow write-back retry (lib/pending-writebacks.cjs).
 *
 * Each scenario uses its own temporary directory and an injected clock; nothing outside that directory is
 * read or written. Only the redacted report, its PDF and entry.json are kept, under folders named by a
 * random id that every path is derived from. One review is kept per AVIT, and a held review (being retried)
 * is never removed by prune, supersede or a newer keep.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const {
  createPendingWritebacks,
  RETENTION_DAYS,
  MAX_ENTRIES,
  OUTCOME_UNKNOWN,
} = require('../lib/pending-writebacks.cjs');

const AVIT = 'AVIT0000001';
const OTHER = 'AVIT0000002';
const THIRD = 'AVIT0000003';
const INSTANCE = 'https://fixture.service-now.com';
const URL = `${INSTANCE}/nav_to.do?uri=sn_vul_app_vulnerable_item.do`;
/** The stamped attachment name avit-review.cjs reviewAttachmentName gives a review of `avit`. */
const stamped = (avit = AVIT, stamp = '20261201T090000123456') =>
  `${avit}-threatlint-fp-review-${stamp}Z.pdf`;
const START = Date.parse('2026-12-01T09:00:00.000Z');
const DAY = 24 * 60 * 60 * 1000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MARKDOWN = '# Finding Review\n\n**Disposition**: FALSE POSITIVE\n';
const TIMEOUT = 'AVIT0000001 was not changed: ServiceNow did not respond';
const PDF = '%PDF-1.4 synthetic report\n';
const AVIT_PATTERN = /^AVIT\d{7,15}$/;
const POSIX = process.platform !== 'win32';
// Root reads a file whatever its mode, so a mode-000 file is unreadable only to other users.
const PERMISSIONS = POSIX && process.getuid?.() !== 0;
const mode = file => fs.statSync(file).mode & 0o777;

/** A private directory with a report and PDF to keep, a clock, and the store over them. */
function setup(t, options = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-pending-writebacks-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const sources = path.join(root, 'sources');
  fs.mkdirSync(sources);
  const mdPath = path.join(sources, 'review.md');
  const pdfPath = path.join(sources, 'review.pdf');
  fs.writeFileSync(mdPath, MARKDOWN);
  fs.writeFileSync(pdfPath, PDF);
  const directory = path.join(root, 'storage');
  const clock = { now: START };
  const store = createPendingWritebacks({ directory, now: () => clock.now, ...options });
  const folder = path.join(directory, 'pending-writebacks');
  const input = (extra = {}) => ({
    avit: AVIT,
    mdPath,
    pdfPath,
    disposition: 'FALSE POSITIVE',
    url: URL,
    instance: INSTANCE,
    attachmentName: stamped(AVIT_PATTERN.test(extra.avit || '') ? extra.avit : AVIT),
    plan: {},
    error: 'AVIT0000001 was not changed: ServiceNow did not respond',
    ...extra,
  });
  return { root, sources, mdPath, pdfPath, directory, folder, clock, store, input };
}

describe('Feature: keeping a finished review', () => {
  it('Scenario: Given a report and its PDF, when the review is kept, then both are copied into a private folder with entry.json and the list view describes it', t => {
    const f = setup(t);
    const plan = {
      tuning: { status: 'ready', disposition: 'FALSE POSITIVE', rule: 'secret.rule' },
      tuningReason: 'Semgrep rejected the fixture',
      missingSemgrepToken: false,
      codeSecurity: true,
      fixPr: false,
      checkout: '/tmp/threatlint-avit-abc/repo',
      clientSecret: 'synthetic-secret',
    };
    const view = f.store.keep(f.input({ plan }));
    assert.match(view.id, UUID);
    assert.deepEqual(view, {
      id: view.id,
      avit: AVIT,
      disposition: 'FALSE POSITIVE',
      url: URL,
      instance: INSTANCE,
      createdAt: new Date(START).toISOString(),
      updatedAt: new Date(START).toISOString(),
      expiresAt: new Date(START + RETENTION_DAYS * DAY).toISOString(),
      attempts: 1,
      lastError: 'AVIT0000001 was not changed: ServiceNow did not respond',
      outcomeUnknown: false,
      alreadyUpdated: false,
      fixPrNotOpened: false,
    });
    const dir = path.join(f.folder, view.id);
    assert.deepEqual(fs.readdirSync(dir).sort(), ['entry.json', 'report.md', 'report.pdf']);
    assert.equal(fs.readFileSync(path.join(dir, 'report.md'), 'utf8'), MARKDOWN);
    assert.equal(fs.readFileSync(path.join(dir, 'report.pdf'), 'utf8'), PDF);
    // The originals are the caller's to remove; keeping only copies them.
    assert.equal(fs.readFileSync(f.mdPath, 'utf8'), MARKDOWN);
    assert.equal(fs.readFileSync(f.pdfPath, 'utf8'), PDF);
    const entry = JSON.parse(fs.readFileSync(path.join(dir, 'entry.json'), 'utf8'));
    assert.deepEqual(entry, {
      version: 1,
      id: view.id,
      avit: AVIT,
      disposition: 'FALSE POSITIVE',
      url: URL,
      instance: INSTANCE,
      attachmentName: stamped(),
      createdAt: START,
      updatedAt: START,
      attempts: 1,
      lastError: 'AVIT0000001 was not changed: ServiceNow did not respond',
      outcomeUnknown: false,
      plan: {
        tuning: { status: 'ready', disposition: 'FALSE POSITIVE' },
        tuningReason: 'Semgrep rejected the fixture',
        missingSemgrepToken: false,
        codeSecurity: true,
        fixPr: false,
        preparation: null,
      },
    });
    const stored = fs.readFileSync(path.join(dir, 'entry.json'), 'utf8');
    assert.doesNotMatch(stored, /synthetic-secret|threatlint-avit-abc|secret\.rule|mdPath|pdfPath/);
    assert.equal(f.store.enabled, true);
  });

  it('Scenario: Given a POSIX file system, when a review is kept, then its folders are 0700 and its files 0600', t => {
    if (!POSIX) return t.skip('POSIX permission bits');
    const f = setup(t);
    fs.chmodSync(f.mdPath, 0o644);
    fs.chmodSync(f.pdfPath, 0o644);
    const { id } = f.store.keep(f.input());
    const dir = path.join(f.folder, id);
    assert.equal(mode(f.folder), 0o700);
    assert.equal(mode(dir), 0o700);
    for (const name of ['report.md', 'report.pdf', 'entry.json'])
      assert.equal(mode(path.join(dir, name)), 0o600, name);
  });

  it('Scenario: Given a first-attempt plan that would have opened a fix PR, when the review is kept, then the view says the fix PR was not opened', t => {
    const f = setup(t);
    const view = f.store.keep(
      f.input({ disposition: 'TRUE POSITIVE', plan: { fixPr: true, tuning: null } }),
    );
    assert.equal(view.fixPrNotOpened, true);
    assert.equal(view.disposition, 'TRUE POSITIVE');
    assert.equal(f.store.keep(f.input({ plan: { fixPr: 'yes' } })).fixPrNotOpened, false);
    assert.equal(f.store.keep(f.input({ plan: undefined })).fixPrNotOpened, false);
  });

  for (const [name, url, kept] of [
    ['an https record link', URL, URL],
    ['an http record link', 'http://fixture.service-now.com/nav_to.do', ''],
    ['a javascript: link', 'javascript:alert(1)', ''],
    ['a protocol-relative link', '//fixture.service-now.com/nav_to.do', ''],
    ['no link', undefined, ''],
    ['a link that is not a string', { href: URL }, ''],
  ])
    it(`Scenario: Given ${name}, when the review is kept, then the stored link is ${kept ? 'kept' : 'empty'}`, t => {
      const f = setup(t);
      const view = f.store.keep(f.input({ url }));
      assert.equal(view.url, kept);
      assert.equal(f.store.get(view.id).url, kept);
    });

  it('Scenario: Given an error longer than 2,000 characters, when the review is kept, then lastError is its first 2,000 characters', t => {
    const f = setup(t);
    const error = `${'e'.repeat(1999)}XYZ`;
    const view = f.store.keep(f.input({ error }));
    assert.equal(view.lastError, error.slice(0, 2000));
    assert.equal(view.lastError.length, 2000);
    assert.equal(f.store.keep(f.input({ error: new Error('object') })).lastError, '');
  });

  it('Scenario: Given an instance URL with a trailing slash, when the review is kept, then its origin is stored', t => {
    const f = setup(t);
    const view = f.store.keep(f.input({ instance: `${INSTANCE.toUpperCase()}/` }));
    assert.equal(view.instance, 'https://fixture.service-now.com');
    assert.equal(f.store.get(view.id).instance, 'https://fixture.service-now.com');
  });

  it('Scenario: Given ServiceNow may or may not have applied a PATCH, when the review is kept or fails again, then the view says its outcome is unknown', t => {
    const f = setup(t);
    // The phrase avit resolve prints for a lost PATCH reply (src/threatlint/servicenow.py); the page asks first.
    assert.equal(OUTCOME_UNKNOWN, 'may or may not have applied this PATCH');
    const unknown = `The report is attached to ${AVIT}, but the closure was not confirmed: ServiceNow did not answer. ServiceNow may or may not have applied this PATCH; check the record before retrying.`;
    const kept = f.store.keep(f.input({ error: unknown }));
    assert.equal(kept.outcomeUnknown, true);
    // Once unknown, it stays so: a later failure that says nothing about the PATCH does not clear the warning.
    assert.equal(f.store.recordFailure(kept.id, TIMEOUT).outcomeUnknown, true);
    assert.equal(f.store.list()[0].outcomeUnknown, true);
    const known = f.store.keep(f.input({ avit: OTHER, error: TIMEOUT }));
    assert.equal(known.outcomeUnknown, false);
    assert.equal(
      f.store.recordFailure(known.id, 'may or may not have applied this POST').outcomeUnknown,
      false,
    );
    assert.equal(f.store.recordFailure(known.id, unknown).outcomeUnknown, true);
    assert.equal(f.store.recordFailure(known.id, TIMEOUT).outcomeUnknown, true);
  });
});

describe('Feature: kept reviews are off without a directory', () => {
  it('Scenario: Given no directory, when any operation runs, then nothing is kept and nothing is written', t => {
    const f = setup(t);
    for (const store of [createPendingWritebacks(), createPendingWritebacks({ directory: '' })]) {
      assert.equal(store.enabled, false);
      assert.equal(store.keep(f.input()), null);
      assert.deepEqual(store.list(), []);
      assert.equal(store.get(randomUUID()), null);
      assert.equal(store.recordFailure(randomUUID(), 'again'), null);
      assert.equal(store.remove(randomUUID()), false);
      assert.equal(store.prune(), 0);
      assert.equal(store.supersede(AVIT), 0);
      store.hold(randomUUID());
      store.release(randomUUID());
    }
    assert.equal(fs.existsSync(f.directory), false);
  });
});

describe('Feature: only a valid finished review is kept', () => {
  const refusals = [
    ['a malformed AVIT number', { avit: 'AVIT12' }, /Not an AVIT number/],
    ['a lower-case AVIT number', { avit: 'avit0000001' }, /Not an AVIT number/],
    ['an AVIT number with a path', { avit: '../AVIT0000001' }, /Not an AVIT number/],
    ['no AVIT number', { avit: undefined }, /Not an AVIT number/],
    [
      'an UNSPECIFIED disposition',
      { disposition: 'UNSPECIFIED' },
      /Only TRUE POSITIVE and FALSE POSITIVE/,
    ],
    [
      'a removed repository',
      { disposition: 'REPO REMOVED' },
      /Only TRUE POSITIVE and FALSE POSITIVE/,
    ],
    ['no disposition', { disposition: undefined }, /Only TRUE POSITIVE and FALSE POSITIVE/],
    ['no instance', { instance: undefined }, /instance is not an https:\/\/ address/],
    [
      'an http instance',
      { instance: 'http://fixture.service-now.com' },
      /instance is not an https:\/\/ address/,
    ],
    [
      'an instance with a path',
      { instance: `${INSTANCE}/nav_to.do` },
      /instance is not an https:\/\/ address/,
    ],
    [
      'an instance with credentials',
      { instance: 'https://user:pass@fixture.service-now.com' },
      /instance is not an https:\/\/ address/,
    ],
    [
      'an instance that is not a URL',
      { instance: 'fixture' },
      /instance is not an https:\/\/ address/,
    ],
    [
      'no attachment name',
      { attachmentName: undefined },
      /^Error: Not a stamped Threatlint report name for AVIT0000001$/,
    ],
    [
      'an unstamped attachment name',
      { attachmentName: 'AVIT0000001-threatlint-fp-review.pdf' },
      /Not a stamped Threatlint report name/,
    ],
    [
      'the attachment name of another AVIT',
      { attachmentName: stamped(OTHER) },
      /Not a stamped Threatlint report name/,
    ],
    [
      'a stamp one digit short',
      { attachmentName: stamped(AVIT, '20261201T09000012345') },
      /Not a stamped Threatlint report name/,
    ],
    [
      'a Word attachment name',
      { attachmentName: stamped().replace(/\.pdf$/, '.docx') },
      /Not a stamped Threatlint report name/,
    ],
    [
      'an attachment name with a path',
      { attachmentName: `../${stamped()}` },
      /Not a stamped Threatlint report name/,
    ],
  ];
  for (const [name, extra, message] of refusals)
    it(`Scenario: Given ${name}, when the review is kept, then it is refused and nothing is created`, t => {
      const f = setup(t);
      assert.throws(() => f.store.keep(f.input(extra)), message);
      assert.equal(fs.existsSync(f.folder), false);
    });

  it('Scenario: Given a missing report or PDF, when the review is kept, then it is refused and nothing is created', t => {
    const f = setup(t);
    const missing = path.join(f.sources, 'missing.pdf');
    for (const extra of [
      { mdPath: path.join(f.sources, 'missing.md') },
      { pdfPath: missing },
      { mdPath: f.sources },
      { pdfPath: undefined },
    ])
      assert.throws(() => f.store.keep(f.input(extra)), /The report or its PDF is missing/);
    assert.equal(fs.existsSync(f.folder), false);
  });

  it('Scenario: Given a report that is a symbolic link, when the review is kept, then it is refused', t => {
    if (!POSIX) return t.skip('symbolic links need privileges on Windows');
    const f = setup(t);
    const link = path.join(f.sources, 'linked.md');
    fs.symlinkSync(f.mdPath, link);
    assert.throws(
      () => f.store.keep(f.input({ mdPath: link })),
      /The report or its PDF is missing/,
    );
    assert.equal(fs.existsSync(f.folder), false);
  });

  it(`Scenario: Given the cap of kept reviews, when one more is kept, then it is refused until one is removed (default cap ${MAX_ENTRIES})`, t => {
    assert.equal(MAX_ENTRIES, 200);
    const f = setup(t, { maxEntries: 2 });
    const first = f.store.keep(f.input());
    f.store.keep(f.input({ avit: OTHER }));
    assert.throws(
      () => f.store.keep(f.input({ avit: THIRD })),
      /^Error: 2 reviews are already waiting for a ServiceNow update; retry or discard some first$/,
    );
    assert.equal(fs.readdirSync(f.folder).length, 2);
    assert.equal(f.store.remove(first.id), true);
    assert.ok(f.store.keep(f.input({ avit: THIRD })));
  });

  it('Scenario: Given the cap of kept reviews, when a newer review of a kept AVIT is kept, then it replaces the older one instead of being refused', t => {
    const f = setup(t, { maxEntries: 2 });
    const older = f.store.keep(f.input());
    const other = f.store.keep(f.input({ avit: OTHER }));
    f.clock.now += 60_000;
    const newer = f.store.keep(f.input({ disposition: 'TRUE POSITIVE' }));
    assert.deepEqual(
      f.store.list().map(view => [view.id, view.avit, view.disposition]),
      [
        [newer.id, AVIT, 'TRUE POSITIVE'],
        [other.id, OTHER, 'FALSE POSITIVE'],
      ],
    );
    assert.equal(fs.existsSync(path.join(f.folder, older.id)), false);
  });

  it('Scenario: Given the cap is reached only by expired reviews, when one more is kept, then the expired ones are pruned first', t => {
    const f = setup(t, { maxEntries: 1 });
    const old = f.store.keep(f.input());
    f.clock.now += RETENTION_DAYS * DAY;
    const fresh = f.store.keep(f.input({ avit: OTHER }));
    assert.deepEqual(
      f.store.list().map(view => view.id),
      [fresh.id],
    );
    assert.equal(fs.existsSync(path.join(f.folder, old.id)), false);
  });
});

describe('Feature: reading and listing kept reviews', () => {
  it('Scenario: Given three kept reviews, when they are listed, then the newest comes first', t => {
    const f = setup(t);
    const first = f.store.keep(f.input());
    f.clock.now += 60_000;
    const second = f.store.keep(f.input({ avit: OTHER, disposition: 'TRUE POSITIVE' }));
    f.clock.now += 60_000;
    const third = f.store.keep(f.input({ avit: THIRD }));
    assert.deepEqual(
      f.store.list().map(view => view.id),
      [third.id, second.id, first.id],
    );
    assert.deepEqual(f.store.list()[1], second);
  });

  it('Scenario: Given a kept review, when it is read by id, then its paths are derived from the id even if entry.json names others', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    const file = path.join(f.folder, id, 'entry.json');
    const entry = JSON.parse(fs.readFileSync(file, 'utf8'));
    fs.writeFileSync(
      file,
      JSON.stringify({ ...entry, mdPath: f.mdPath, pdfPath: f.pdfPath, url: 'x'.repeat(3000) }),
    );
    const read = f.store.get(id);
    assert.equal(read.mdPath, path.join(f.directory, 'pending-writebacks', id, 'report.md'));
    assert.equal(read.pdfPath, path.join(f.directory, 'pending-writebacks', id, 'report.pdf'));
    assert.equal(read.url.length, 2000);
    assert.equal(read.avit, AVIT);
    assert.equal(read.attempts, 1);
    assert.deepEqual(read.plan, {
      tuning: null,
      tuningReason: '',
      missingSemgrepToken: false,
      codeSecurity: null,
      fixPr: false,
      preparation: null,
    });
  });

  it('Scenario: Given a true positive whose fix was blocked, skipped or ready, when the review is kept, then only a blocked or skipped fix is kept, cut down to what its outcome needs', t => {
    const f = setup(t);
    const keepWith = preparation =>
      f.store.get(f.store.keep(f.input({ plan: { preparation } })).id).plan.preparation;
    assert.deepEqual(
      keepWith({
        status: 'refine',
        unverified: true,
        issues: ['i'.repeat(600), 7, ...Array.from({ length: 12 }, (_, n) => `issue ${n}`)],
        prompt: 'follow-up instructions for the model',
        patch: 'diff --git a/x b/x',
      }),
      {
        status: 'refine',
        unverified: true,
        issues: ['i'.repeat(500), ...Array.from({ length: 9 }, (_, n) => `issue ${n}`)],
        reason: '',
      },
    );
    assert.deepEqual(keepWith({ status: 'skipped', issues: 'not a list', reason: 'No build' }), {
      status: 'skipped',
      unverified: false,
      issues: [],
      reason: 'No build',
    });
    assert.equal(keepWith({ status: 'ready', issues: [], patch: 'diff' }), null);
    assert.equal(keepWith('refine'), null);
  });

  it('Scenario: Given ids that are not kept-review ids, when they are read, failed or removed, then nothing outside the folder is touched', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    const outside = path.join(f.directory, 'x');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'keep.txt'), 'not the store’s');
    const sibling = path.join(f.root, 'sibling');
    fs.mkdirSync(sibling);
    for (const bad of [
      '../x',
      '..',
      '.',
      '',
      'x',
      'not-a-uuid',
      id.toUpperCase(),
      `${id}/../../x`,
      `../../${path.basename(f.root)}/sibling`,
      ` ${id}`,
      undefined,
      null,
      42,
      { id },
    ]) {
      assert.equal(f.store.get(bad), null, String(bad));
      assert.equal(f.store.recordFailure(bad, 'again'), null, String(bad));
      assert.equal(f.store.remove(bad), false, String(bad));
    }
    assert.equal(fs.readFileSync(path.join(outside, 'keep.txt'), 'utf8'), 'not the store’s');
    assert.ok(fs.existsSync(sibling));
    assert.equal(f.store.get(id).attempts, 1);
    assert.equal(f.store.remove(randomUUID()), false);
  });

  it('Scenario: Given a kept review, when it is removed, then its folder is gone and a second removal returns false', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    assert.equal(f.store.remove(id), true);
    assert.equal(fs.existsSync(path.join(f.folder, id)), false);
    assert.equal(f.store.get(id), null);
    assert.equal(f.store.remove(id), false);
    assert.deepEqual(f.store.list(), []);
  });
});

describe('Feature: another failed write-back is recorded', () => {
  it('Scenario: Given a kept review, when its retry fails again, then attempts grow and lastError and updatedAt change while the expiry stays', t => {
    const f = setup(t);
    const kept = f.store.keep(f.input());
    f.clock.now += 3 * DAY;
    const second = f.store.recordFailure(
      kept.id,
      'The report is attached, but the closure was not confirmed',
    );
    assert.deepEqual(second, {
      ...kept,
      updatedAt: new Date(START + 3 * DAY).toISOString(),
      attempts: 2,
      lastError: 'The report is attached, but the closure was not confirmed',
    });
    f.clock.now += DAY;
    const long = `${'z'.repeat(2000)}tail`;
    const third = f.store.recordFailure(kept.id, long);
    assert.equal(third.attempts, 3);
    assert.equal(third.lastError, long.slice(0, 2000));
    assert.equal(third.expiresAt, kept.expiresAt);
    assert.deepEqual(f.store.list(), [third]);
    const entry = JSON.parse(fs.readFileSync(path.join(f.folder, kept.id, 'entry.json'), 'utf8'));
    assert.equal(entry.attempts, 3);
    assert.equal(entry.updatedAt, START + 4 * DAY);
    assert.equal(entry.createdAt, START);
    assert.equal(f.store.recordFailure(kept.id, undefined).lastError, '');
  });

  it('Scenario: Given a review that is no longer kept, when a failure is recorded, then nothing is written', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    f.store.remove(id);
    assert.equal(f.store.recordFailure(id, 'again'), null);
    assert.equal(fs.existsSync(path.join(f.folder, id)), false);
  });
});

describe('Feature: expired, unfinished and damaged kept reviews are pruned', () => {
  it(`Scenario: Given a review kept ${RETENTION_DAYS} days ago, when kept reviews are listed, then it is removed at the end of its retention`, t => {
    assert.equal(RETENTION_DAYS, 14);
    const f = setup(t);
    const { id, expiresAt } = f.store.keep(f.input());
    f.clock.now = Date.parse(expiresAt) - 1;
    assert.deepEqual(
      f.store.list().map(view => view.id),
      [id],
    );
    f.clock.now = Date.parse(expiresAt);
    assert.equal(f.store.get(id), null);
    assert.equal(f.store.recordFailure(id, 'late'), null);
    assert.deepEqual(f.store.list(), []);
    assert.equal(fs.existsSync(path.join(f.folder, id)), false);
  });

  it('Scenario: Given a folder without entry.json, when kept reviews are pruned, then the unfinished keep is removed', t => {
    const f = setup(t);
    const kept = f.store.keep(f.input());
    const unfinished = path.join(f.folder, randomUUID());
    fs.mkdirSync(unfinished);
    fs.writeFileSync(path.join(unfinished, 'report.md'), MARKDOWN);
    assert.equal(f.store.prune(), 1);
    assert.equal(fs.existsSync(unfinished), false);
    assert.deepEqual(f.store.list(), [kept]);
  });

  const damage = [
    ['entry.json that is not JSON', (dir, entry) => fs.writeFileSync(entry, '{not json')],
    ['entry.json that is null', (dir, entry) => fs.writeFileSync(entry, 'null')],
    ['entry.json of version 0', (dir, entry) => rewrite(entry, { version: 0 })],
    ['entry.json whose version is text', (dir, entry) => rewrite(entry, { version: '2' })],
    ['entry.json whose version is a fraction', (dir, entry) => rewrite(entry, { version: 1.5 })],
    ['entry.json that is a list', (dir, entry) => fs.writeFileSync(entry, '[]')],
    ['entry.json without an instance', (dir, entry) => rewrite(entry, { instance: undefined })],
    [
      'entry.json with an http instance',
      (dir, entry) => rewrite(entry, { instance: 'http://fixture.service-now.com' }),
    ],
    [
      'entry.json with an instance that is not an origin',
      (dir, entry) => rewrite(entry, { instance: `${INSTANCE}/` }),
    ],
    [
      'entry.json without an attachment name',
      (dir, entry) => rewrite(entry, { attachmentName: undefined }),
    ],
    [
      'entry.json with another AVIT’s attachment name',
      (dir, entry) => rewrite(entry, { attachmentName: stamped(OTHER) }),
    ],
    [
      'entry.json that is a folder',
      (dir, entry) => {
        fs.rmSync(entry);
        fs.mkdirSync(entry);
      },
    ],
    ['entry.json naming another id', (dir, entry) => rewrite(entry, { id: randomUUID() })],
    ['entry.json with a bad AVIT', (dir, entry) => rewrite(entry, { avit: 'AVIT1' })],
    [
      'entry.json with an UNSPECIFIED disposition',
      (dir, entry) => rewrite(entry, { disposition: 'UNSPECIFIED' }),
    ],
    ['entry.json without a creation time', (dir, entry) => rewrite(entry, { createdAt: 'now' })],
    ['entry.json with fractional attempts', (dir, entry) => rewrite(entry, { attempts: 1.5 })],
    ['entry.json whose plan is null', (dir, entry) => rewrite(entry, { plan: null })],
    ['entry.json whose plan is text', (dir, entry) => rewrite(entry, { plan: 'fixPr' })],
    ['entry.json whose plan is a list', (dir, entry) => rewrite(entry, { plan: [] })],
    [
      'entry.json with a creation time Date cannot show',
      (dir, entry) => rewrite(entry, { createdAt: 1e300 }),
    ],
    [
      'entry.json with an update time Date cannot show',
      (dir, entry) => rewrite(entry, { updatedAt: -1e300 }),
    ],
    ['a missing PDF', dir => fs.rmSync(path.join(dir, 'report.pdf'))],
    ['a missing report', dir => fs.rmSync(path.join(dir, 'report.md'))],
    [
      'a report that is a folder',
      dir => {
        fs.rmSync(path.join(dir, 'report.md'));
        fs.mkdirSync(path.join(dir, 'report.md'));
      },
    ],
  ];
  function rewrite(file, changes) {
    fs.writeFileSync(
      file,
      JSON.stringify({ ...JSON.parse(fs.readFileSync(file, 'utf8')), ...changes }),
    );
  }
  for (const [name, corrupt] of damage)
    it(`Scenario: Given a kept review with ${name}, when kept reviews are listed, then it is removed`, t => {
      const f = setup(t);
      const good = f.store.keep(f.input({ avit: OTHER }));
      const { id } = f.store.keep(f.input());
      const dir = path.join(f.folder, id);
      corrupt(dir, path.join(dir, 'entry.json'));
      assert.equal(f.store.get(id), null);
      assert.deepEqual(f.store.list(), [good]);
      assert.equal(fs.existsSync(dir), false);
    });

  it('Scenario: Given names in the folder that are not kept-review ids, when kept reviews are pruned, then they are left alone', t => {
    const f = setup(t);
    f.store.keep(f.input());
    const strangers = [
      path.join(f.folder, 'notes.txt'),
      path.join(f.folder, 'keep-me'),
      path.join(f.folder, randomUUID().toUpperCase()),
      path.join(f.folder, `${randomUUID()}.tmp`),
    ];
    fs.writeFileSync(strangers[0], 'notes');
    for (const dir of strangers.slice(1)) fs.mkdirSync(dir);
    assert.equal(f.store.prune(), 0);
    assert.equal(f.store.list().length, 1);
    for (const stranger of strangers) assert.ok(fs.existsSync(stranger), stranger);
  });

  it('Scenario: Given a kept report replaced by a symbolic link to another file, when the review is read, then it is refused and pruned without touching the target', t => {
    if (!POSIX) return t.skip('symbolic links need privileges on Windows');
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    const dir = path.join(f.folder, id);
    const target = path.join(f.root, 'private-key');
    fs.writeFileSync(target, 'synthetic private key');
    fs.rmSync(path.join(dir, 'report.pdf'));
    fs.symlinkSync(target, path.join(dir, 'report.pdf'));
    // A retry would attach report.pdf to the AVIT, so a link to any other file is never read.
    assert.equal(f.store.get(id), null);
    assert.deepEqual(f.store.list(), []);
    assert.equal(fs.existsSync(dir), false);
    assert.equal(fs.readFileSync(target, 'utf8'), 'synthetic private key');
  });

  it('Scenario: Given an id-named symbolic link to a folder outside the store, when kept reviews are pruned, then only the link is removed', t => {
    if (!POSIX) return t.skip('symbolic links need privileges on Windows');
    const f = setup(t);
    const kept = f.store.keep(f.input());
    const outside = path.join(f.root, 'outside');
    fs.mkdirSync(outside);
    for (const name of ['report.md', 'report.pdf'])
      fs.copyFileSync(path.join(f.folder, kept.id, name), path.join(outside, name));
    const id = randomUUID();
    fs.writeFileSync(
      path.join(outside, 'entry.json'),
      fs.readFileSync(path.join(f.folder, kept.id, 'entry.json'), 'utf8').replace(kept.id, id),
    );
    fs.symlinkSync(outside, path.join(f.folder, id));
    assert.equal(f.store.get(id), null);
    assert.deepEqual(f.store.list(), [kept]);
    assert.equal(fs.existsSync(path.join(f.folder, id)), false);
    assert.deepEqual(fs.readdirSync(outside).sort(), ['entry.json', 'report.md', 'report.pdf']);
  });
});

describe('Feature: a kept review that cannot be read right now is never removed', () => {
  it('Scenario: Given an entry written by a newer build (version 2), when kept reviews are listed and pruned, then it is neither listed nor removed', t => {
    const f = setup(t);
    const good = f.store.keep(f.input({ avit: OTHER }));
    const { id } = f.store.keep(f.input());
    const file = path.join(f.folder, id, 'entry.json');
    const newer = { ...JSON.parse(fs.readFileSync(file, 'utf8')), version: 2, field: 'new' };
    fs.writeFileSync(file, JSON.stringify(newer));
    assert.equal(f.store.status(id), 'unreadable');
    assert.equal(f.store.get(id), null);
    assert.equal(f.store.recordFailure(id, 'again'), null);
    assert.equal(f.store.prune(), 0);
    assert.deepEqual(f.store.list(), [good]);
    assert.equal(f.store.supersede(AVIT), 0);
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), newer);
    assert.deepEqual(fs.readdirSync(path.join(f.folder, id)).sort(), [
      'entry.json',
      'report.md',
      'report.pdf',
    ]);
    // Even past its retention: only the build that wrote it decides.
    f.clock.now += RETENTION_DAYS * DAY;
    f.store.prune();
    assert.ok(fs.existsSync(file));
  });

  for (const [name, locked, mode] of [
    ['an entry.json with mode 000', 'entry.json', 0o600],
    // Without search permission on the folder, even lstat of its files fails.
    ['a folder with mode 000', '', 0o700],
  ])
    it(`Scenario: Given ${name} (EACCES), when kept reviews are listed and pruned, then the review is skipped, kept on disk, and listed again once readable`, t => {
      if (!PERMISSIONS) return t.skip('needs POSIX permissions and a user other than root');
      const f = setup(t);
      const good = f.store.keep(f.input({ avit: OTHER }));
      f.clock.now += 60_000;
      const kept = f.store.keep(f.input());
      const target = path.join(f.folder, kept.id, locked);
      const unlock = () => fs.chmodSync(target, mode);
      fs.chmodSync(target, 0o000);
      t.after(() => {
        try {
          unlock();
        } catch {
          /* already unlocked and removed */
        }
      });
      assert.equal(f.store.status(kept.id), 'unreadable');
      assert.equal(f.store.get(kept.id), null);
      assert.equal(f.store.prune(), 0);
      assert.deepEqual(f.store.list(), [good]);
      assert.equal(f.store.supersede(AVIT), 0);
      unlock();
      assert.equal(f.store.status(kept.id), 'ok');
      assert.deepEqual(
        f.store.list().map(view => view.id),
        [kept.id, good.id],
      );
    });

  for (const file of ['report.md', 'report.pdf'])
    it(`Scenario: Given ${file} that fails with EIO when checked, when kept reviews are pruned, then the review is kept on disk`, t => {
      const f = setup(t);
      const kept = f.store.keep(f.input());
      const target = path.join(f.folder, kept.id, file);
      const lstatSync = fs.lstatSync;
      let failing = true;
      t.mock.method(fs, 'lstatSync', (checked, ...rest) => {
        if (failing && checked === target)
          throw Object.assign(new Error('EIO: i/o error'), { code: 'EIO' });
        return lstatSync(checked, ...rest);
      });
      assert.equal(f.store.status(kept.id), 'unreadable');
      assert.deepEqual(f.store.list(), []);
      assert.ok(fs.existsSync(target));
      failing = false;
      assert.deepEqual(f.store.list(), [kept]);
    });

  it('Scenario: Given an entry.json that fails to read once (EMFILE), when kept reviews are listed, then the review is skipped that time and listed the next', t => {
    const f = setup(t);
    const kept = f.store.keep(f.input());
    const file = path.join(f.folder, kept.id, 'entry.json');
    const readFileSync = fs.readFileSync;
    let failing = true;
    t.mock.method(fs, 'readFileSync', (target, ...rest) => {
      if (failing && target === file)
        throw Object.assign(new Error('EMFILE: too many open files'), { code: 'EMFILE' });
      return readFileSync(target, ...rest);
    });
    assert.deepEqual(f.store.list(), []);
    assert.equal(f.store.prune(), 0);
    assert.ok(fs.existsSync(file));
    failing = false;
    assert.deepEqual(f.store.list(), [kept]);
  });

  it('Scenario: Given each way a folder reads, when its status is asked, then it is ok, expired, invalid, unreadable or missing', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    assert.equal(f.store.status(id), 'ok');
    assert.equal(f.store.status(randomUUID()), 'missing');
    assert.equal(f.store.status('../x'), 'missing');
    const unfinished = randomUUID();
    fs.mkdirSync(path.join(f.folder, unfinished));
    assert.equal(f.store.status(unfinished), 'invalid');
    f.clock.now += RETENTION_DAYS * DAY;
    assert.equal(f.store.status(id), 'expired');
  });
});

describe('Feature: one kept review per AVIT', () => {
  it('Scenario: Given a kept review of an AVIT, when a newer review of it is kept, then the older one is removed and other AVITs stay', t => {
    const f = setup(t);
    const older = f.store.keep(f.input());
    const other = f.store.keep(f.input({ avit: OTHER }));
    f.clock.now += 60_000;
    const newer = f.store.keep(
      f.input({
        disposition: 'TRUE POSITIVE',
        attachmentName: stamped(AVIT, '20261201T090100000000'),
      }),
    );
    assert.deepEqual(
      f.store.list().map(view => view.id),
      [newer.id, other.id],
    );
    assert.equal(fs.existsSync(path.join(f.folder, older.id)), false);
    assert.equal(f.store.get(newer.id).attachmentName, stamped(AVIT, '20261201T090100000000'));
  });

  it('Scenario: Given a kept review that cannot be replaced, when a newer review of its AVIT is refused, then the older one stays', t => {
    const f = setup(t);
    const older = f.store.keep(f.input());
    assert.throws(() => f.store.keep(f.input({ pdfPath: path.join(f.sources, 'missing.pdf') })));
    assert.throws(() => f.store.keep(f.input({ instance: 'http://fixture.service-now.com' })));
    assert.deepEqual(f.store.list(), [older]);
  });

  it('Scenario: Given kept reviews of two AVITs, when a newer review of one starts its write-back, then supersede removes that AVIT’s and returns how many', t => {
    const f = setup(t);
    f.store.keep(f.input());
    const other = f.store.keep(f.input({ avit: OTHER }));
    // A second folder for the same AVIT, as an older build or a failed replacement could leave.
    const copy = randomUUID();
    const first = f.store.list().find(view => view.avit === AVIT);
    fs.cpSync(path.join(f.folder, first.id), path.join(f.folder, copy), { recursive: true });
    const file = path.join(f.folder, copy, 'entry.json');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(first.id, copy));
    assert.equal(f.store.list().length, 3);
    assert.equal(f.store.supersede(AVIT, INSTANCE), 2);
    assert.deepEqual(f.store.list(), [other]);
    assert.equal(f.store.supersede(AVIT, INSTANCE), 0);
    assert.equal(f.store.supersede(THIRD, INSTANCE), 0);
  });

  it('Scenario: Given a kept review of an AVIT on one instance, when the same AVIT number is reviewed or kept on another instance, then the first review stays', t => {
    const f = setup(t);
    const kept = f.store.keep(f.input());
    const elsewhere = 'https://other.service-now.com';
    assert.equal(f.store.supersede(AVIT, elsewhere), 0);
    assert.equal(f.store.supersede(AVIT, `${elsewhere}/`), 0);
    assert.equal(f.store.supersede(AVIT, ''), 0);
    f.clock.now += 60_000;
    const other = f.store.keep(f.input({ instance: elsewhere }));
    assert.deepEqual(
      f.store.list().map(view => [view.id, view.instance]),
      [
        [other.id, elsewhere],
        [kept.id, INSTANCE],
      ],
    );
    // The same instance written another way is the same record.
    assert.equal(f.store.supersede(AVIT, `${INSTANCE.toUpperCase()}/`), 1);
    assert.deepEqual(
      f.store.list().map(view => view.id),
      [other.id],
    );
  });
});

describe('Feature: a review being retried is held', () => {
  it('Scenario: Given a held review past its retention, when kept reviews are pruned and listed, then it stays readable and can record a failure until it is released', t => {
    const f = setup(t);
    const kept = f.store.keep(f.input());
    f.store.hold(kept.id);
    f.clock.now = Date.parse(kept.expiresAt) + DAY;
    assert.equal(f.store.status(kept.id), 'ok');
    assert.equal(f.store.prune(), 0);
    assert.deepEqual(
      f.store.list().map(view => view.id),
      [kept.id],
    );
    assert.ok(f.store.get(kept.id));
    assert.equal(f.store.recordFailure(kept.id, 'again').attempts, 2);
    f.store.release(kept.id);
    assert.equal(f.store.status(kept.id), 'expired');
    assert.equal(f.store.get(kept.id), null);
    assert.equal(f.store.prune(), 1);
    assert.equal(fs.existsSync(path.join(f.folder, kept.id)), false);
  });

  it('Scenario: Given a held review, when its AVIT is superseded or kept again, then the held review stays and only the newer one is added', t => {
    const f = setup(t);
    const held = f.store.keep(f.input());
    f.store.hold(held.id);
    assert.equal(f.store.supersede(AVIT, INSTANCE), 0);
    f.clock.now += 60_000;
    const newer = f.store.keep(f.input());
    assert.deepEqual(
      f.store.list().map(view => view.id),
      [newer.id, held.id],
    );
    f.store.release(held.id);
    assert.equal(f.store.supersede(AVIT, INSTANCE), 2);
    assert.deepEqual(f.store.list(), []);
  });

  it('Scenario: Given a held invalid folder, when kept reviews are pruned, then it is left until it is released', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    fs.rmSync(path.join(f.folder, id, 'report.pdf'));
    f.store.hold(id);
    assert.equal(f.store.prune(), 0);
    assert.ok(fs.existsSync(path.join(f.folder, id)));
    f.store.release(id);
    assert.equal(f.store.prune(), 1);
  });

  it('Scenario: Given a held review, when it is removed, then it is gone (the retry that holds it removes it once ServiceNow is updated)', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    f.store.hold(id);
    assert.equal(f.store.remove(id), true);
    assert.equal(f.store.get(id), null);
    f.store.release(id);
  });
});

describe('Feature: what a kept review warns about is never forgotten', () => {
  const UNKNOWN = `The closure was not confirmed. ServiceNow may or may not have applied this PATCH; check the record before retrying.`;
  const entryFile = (f, id) => path.join(f.folder, id, 'entry.json');
  const rewrite = (f, id, change) => {
    const entry = JSON.parse(fs.readFileSync(entryFile(f, id), 'utf8'));
    change(entry);
    fs.writeFileSync(entryFile(f, id), JSON.stringify(entry));
  };

  it('Scenario: Given an entry written before outcomeUnknown was stored, whose last error says the PATCH may have been applied, when another failure is recorded, then it still asks before a retry', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input({ error: UNKNOWN }));
    rewrite(f, id, entry => delete entry.outcomeUnknown);
    assert.equal(f.store.describe(id).outcomeUnknown, true);
    const recorded = f.store.recordFailure(id, TIMEOUT);
    assert.equal(recorded.outcomeUnknown, true);
    assert.equal(JSON.parse(fs.readFileSync(entryFile(f, id), 'utf8')).outcomeUnknown, true);
  });

  it('Scenario: Given an error longer than the stored limit that ends with the PATCH warning, when it is kept or recorded, then the warning is not lost with the cut', t => {
    const f = setup(t);
    const long = `The ServiceNow update stopped unexpectedly: ${'x'.repeat(1950)}. ${UNKNOWN}`;
    const kept = f.store.keep(f.input({ error: long }));
    assert.ok(kept.lastError.length < long.length);
    assert.equal(kept.outcomeUnknown, true);
    const other = f.store.keep(f.input({ avit: OTHER, error: TIMEOUT }));
    assert.equal(f.store.recordFailure(other.id, long).outcomeUnknown, true);
  });

  it('Scenario: Given an AVIT number that is not text, when it is kept or read, then it is refused or reads as damaged, and the one-per-AVIT rule still holds', t => {
    const f = setup(t);
    assert.throws(() => f.store.keep(f.input({ avit: [AVIT] })), /Not an AVIT number/);
    const { id } = f.store.keep(f.input());
    rewrite(f, id, entry => {
      entry.avit = [AVIT];
    });
    assert.equal(f.store.status(id), 'invalid');
    assert.equal(f.store.supersede(undefined, INSTANCE), 0);
    assert.equal(f.store.supersede([AVIT], INSTANCE), 0);
  });

  it('Scenario: Given a damaged sibling, when supersede is asked for no AVIT, then it removes nothing and does not throw', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    fs.rmSync(path.join(f.folder, id, 'report.pdf'));
    assert.equal(f.store.supersede(undefined, INSTANCE), 0);
  });

  it('Scenario: Given a kept review whose update reached ServiceNow but whose folder stays, when it is marked updated, then every view says so, a new store reads it from disk, and removing it clears it', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    const marked = f.store.markUpdated(id, 'ServiceNow was already updated with this review.');
    assert.equal(marked.alreadyUpdated, true);
    assert.equal(marked.lastError, 'ServiceNow was already updated with this review.');
    assert.equal(marked.attempts, 1, 'not a failed attempt');
    assert.equal(f.store.describe(id).alreadyUpdated, true);
    assert.equal(f.store.list()[0].alreadyUpdated, true);
    const again = createPendingWritebacks({ directory: f.directory, now: () => f.clock.now });
    assert.equal(again.describe(id).alreadyUpdated, true);
    f.store.remove(id);
    assert.equal(f.store.describe(id), null);
    assert.equal(f.store.markUpdated(id, 'gone'), null);
    assert.equal(f.store.markUpdated('not-an-id', 'never'), null);
  });

  it('Scenario: Given the mark cannot be written, when a kept review is marked updated, then this store still treats it as updated and markUpdated does not throw', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    const rename = fs.renameSync;
    fs.renameSync = () => {
      throw Object.assign(new Error('read-only'), { code: 'EROFS' });
    };
    t.after(() => {
      fs.renameSync = rename;
    });
    assert.equal(f.store.markUpdated(id, 'ServiceNow was already updated.'), null);
    fs.renameSync = rename;
    assert.equal(f.store.describe(id).alreadyUpdated, true);
    assert.equal(JSON.parse(fs.readFileSync(entryFile(f, id), 'utf8')).alreadyUpdated, undefined);
  });

  it('Scenario: Given an alreadyUpdated or outcomeUnknown field that is not true or false, when it is read, then the entry reads as damaged', t => {
    const f = setup(t);
    for (const [field, value] of [
      ['alreadyUpdated', 'yes'],
      ['alreadyUpdated', null],
      ['outcomeUnknown', 1],
    ]) {
      const { id } = f.store.keep(f.input());
      rewrite(f, id, entry => {
        entry[field] = value;
      });
      assert.equal(f.store.status(id), 'invalid', `${field}: ${value}`);
      f.store.remove(id);
    }
  });
});

describe('Feature: removing a kept review never mistakes an unreadable folder for a missing one', () => {
  it('Scenario: Given a kept review whose folder cannot be checked right now, when it is removed, then remove throws instead of reporting it gone; a missing one returns false', t => {
    const f = setup(t);
    const { id } = f.store.keep(f.input());
    const lstat = fs.lstatSync;
    fs.lstatSync = (file, ...rest) => {
      if (String(file).endsWith(id)) throw Object.assign(new Error('I/O error'), { code: 'EIO' });
      return lstat(file, ...rest);
    };
    t.after(() => {
      fs.lstatSync = lstat;
    });
    assert.throws(() => f.store.remove(id), { code: 'EIO' });
    fs.lstatSync = lstat;
    assert.equal(f.store.describe(id).id, id, 'still kept');
    assert.equal(f.store.remove(id), true);
    assert.equal(f.store.remove(id), false);
    assert.equal(f.store.remove('not-an-id'), false);
  });
});
