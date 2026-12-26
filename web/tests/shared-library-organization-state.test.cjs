'use strict';

/**
 * The organization choice this computer keeps for each person (web/lib/shared-library/
 * organization-state.cjs): what is read from shared-library.json, what a sync, an open, a leave and
 * "Not now" make of it, and which screen the page opens by itself. Pure functions: no scenario here
 * touches a file, a timer or the network. The steps that call the project are
 * shared-library-organizations.test.cjs.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  readOrganizations,
  boundPeople,
  personKey,
  emptyRecord,
  entryFrom,
  entriesFrom,
  pausedFrom,
  personRecordAfterSync,
  atNewSignIn,
  opened,
  joined,
  leaving,
  notLeaving,
  endedHere,
  notNow,
  screenOf,
  ORG_ID,
  ROLES,
  LIMITS,
  LEAVING_MS,
} = require('../lib/shared-library/organization-state.cjs');

const HOST = 'abcdefghijklmnopqrst.supabase.co';
const KEY = `${HOST}|583231`;
const NOW = 1_797_000_000_000;
const ADDED = '2026-12-02T09:00:00.123456+00:00';
const ACME = `org_${'a'.repeat(32)}`;
const BETA = `org_${'b'.repeat(32)}`;
const GAMMA = `org_${'c'.repeat(32)}`;

/** An organization entry as the project sends it: GitHub numbers are JSON numbers. */
const row = (id, name, extra = {}) => ({
  id,
  slug: name.toLowerCase(),
  name,
  role: 'analyst',
  accepted: true,
  opened: true,
  suspended: false,
  lasting: true,
  paused: false,
  addedBy: { githubId: 583231, login: 'octocat' },
  addedAt: ADDED,
  createdAt: '2026-12-01T09:00:00+00:00',
  ...extra,
});
const answerOf = (organizations, extra = {}) => ({
  person: { githubId: 583231, login: 'octocat', name: null },
  organizations,
  canCreate: true,
  lastOrgId: null,
  retrySoon: false,
  ...extra,
});
const synced = (record, organizations, extra, now = NOW) =>
  personRecordAfterSync(record, answerOf(organizations, extra), { now });
const orgId = number => `org_${String(number).padStart(32, '0')}`;
const idsOf = list => list.map(item => item.id);

function deepFreeze(value) {
  if (value && typeof value === 'object') {
    Object.values(value).forEach(deepFreeze);
    Object.freeze(value);
  }
  return value;
}

/** Every object and array reachable from value. */
function partsOf(value, found = new Set()) {
  if (value && typeof value === 'object' && !found.has(value)) {
    found.add(value);
    Object.values(value).forEach(item => partsOf(item, found));
  }
  return found;
}

function assertNoAlias(result, ...inputs) {
  const given = new Set(inputs.flatMap(input => [...partsOf(input)]));
  for (const part of partsOf(result)) assert.ok(!given.has(part), 'the result shares an object');
}

/** A record with every field in use: Acme open, Beta an invitation. */
const fullRecord = () => ({
  active: ACME,
  notNow: false,
  lost: null,
  seen: [`${GAMMA}|${ADDED}`],
  entries: [row(ACME, 'Acme'), row(BETA, 'Beta', { accepted: false, opened: false })].map(
    ({ addedBy, ...entry }) => entry,
  ),
  left: [{ id: GAMMA, at: NOW }],
  leaving: [{ id: BETA, at: NOW }],
  syncedAt: NOW,
});

describe('an organization entry', () => {
  it('has the shape the Workbench passes on, with GitHub numbers as strings', () => {
    assert.deepEqual(entryFrom(row(ACME, 'Acme')), {
      id: ACME,
      slug: 'acme',
      name: 'Acme',
      role: 'analyst',
      accepted: true,
      opened: true,
      suspended: false,
      lasting: true,
      paused: false,
      createdAt: '2026-12-01T09:00:00+00:00',
      addedAt: ADDED,
      addedBy: { githubId: '583231', login: 'octocat' },
    });
    // A project that does not say it yet means no.
    for (const field of ['suspended', 'paused'])
      for (const [value, expected] of [
        [true, true],
        [false, false],
        ['true', false],
        [undefined, false],
      ])
        assert.equal(entryFrom(row(ACME, 'Acme', { [field]: value }))[field], expected, field);
    for (const lasting of [true, undefined, null, 'false'])
      assert.equal(entryFrom(row(ACME, 'Acme', { lasting })).lasting, true);
    assert.equal(entryFrom(row(ACME, 'Acme', { lasting: false })).lasting, false);
  });

  it('drops a row without a valid id, name, role or acceptance', () => {
    for (const value of [null, undefined, 'org', 7, true, [], [row(ACME, 'Acme')], {}])
      assert.equal(entryFrom(value), null);
    for (const id of [null, 7, '', 'org_', 'acme', '__proto__', 'constructor', `${ACME}\n`])
      assert.equal(entryFrom(row(ACME, 'Acme', { id })), null, String(id));
    assert.equal(entryFrom(row(ACME, 'Acme', { id: `org_${'a'.repeat(129)}` })), null);
    assert.equal(entryFrom(row(ACME, 'Acme', { id: [ACME] })), null);
    for (const name of [null, 7, '', '   ', '\u202e\u200b', ['Acme'], { toString: 'x' }])
      assert.equal(entryFrom(row(ACME, 'Acme', { name })), null);
    for (const role of [null, 'owner', 'Administrator', 'constructor', ['viewer']])
      assert.equal(entryFrom(row(ACME, 'Acme', { role })), null);
    for (const accepted of [null, undefined, 1, 'true'])
      assert.equal(entryFrom(row(ACME, 'Acme', { accepted })), null);
  });

  it('makes a name one line of at most 80 characters, without control or bidi characters', () => {
    const nameOf = name => entryFrom(row(ACME, 'Acme', { name })).name;
    assert.equal(nameOf('  Acme\r\n\tLabs\u2028x\u0000 '), 'Acme Labs x');
    assert.equal(nameOf('\u202eAc\u2066me\u200b\ufeff'), 'Acme');
    assert.equal(nameOf('<b>Acme</b>'), '<b>Acme</b>');
    assert.equal(nameOf('a'.repeat(5_000_000)), 'a'.repeat(80));
    // The project counts characters, not UTF-16 units, so a name of 80 of these is valid there.
    assert.equal(nameOf('\u{1f600}'.repeat(80)), '\u{1f600}'.repeat(80));
    assert.equal(nameOf('\u{1f600}'.repeat(81)), '\u{1f600}'.repeat(80));
    assert.ok(nameOf('Acme \ud800').isWellFormed());
  });

  it('keeps a row whose other fields are not valid, without those fields', () => {
    // Dropping the row would tell the person that they lost the organization.
    const entry = entryFrom(
      row(ACME, 'Acme', { slug: 'A/../b', opened: 'yes', addedAt: 'soon', createdAt: 7 }),
    );
    assert.deepEqual(
      [entry.slug, entry.opened, entry.addedAt, entry.createdAt],
      [null, false, null, null],
    );
    const by = addedBy => entryFrom(row(ACME, 'Acme', { addedBy })).addedBy;
    for (const value of [null, undefined, [], 'octocat', {}, { githubId: 0 }, { githubId: '1x' }])
      assert.equal(by(value), null);
    assert.equal(by({ githubId: Number.MAX_SAFE_INTEGER + 1, login: 'octocat' }), null);
    assert.deepEqual(by({ githubId: 583231, login: null }), { githubId: '583231', login: null });
    assert.deepEqual(by({ githubId: '583231', login: 'Octocat' }), {
      githubId: '583231',
      login: 'octocat',
    });
    assert.deepEqual(by({ githubId: 583231, login: '<img>' }), { githubId: '583231', login: null });
  });

  it('reads own fields only and passes no unknown field on', () => {
    const hostile = JSON.parse(
      `{"__proto__": ${JSON.stringify(row(ACME, 'Acme'))}, "constructor": 1}`,
    );
    assert.equal(entryFrom(hostile), null);
    const extra = entryFrom({ ...row(ACME, 'Acme'), token: 'x', constructor: 'x' });
    assert.ok(!Object.hasOwn(extra, 'token') && !Object.hasOwn(extra, 'constructor'));
    assert.equal({}.accepted, undefined);
  });

  it('does not share an object with the row', () => {
    const value = row(ACME, 'Acme');
    assertNoAlias(entryFrom(value), value);
  });
});

describe('a list of organizations', () => {
  it('drops invalid rows one by one and keeps the first of two with one id', () => {
    const list = entriesFrom([
      null,
      row(ACME, 'Acme'),
      row('nope', 'Nope'),
      row(BETA, 'Beta', { role: 'owner' }),
      row(ACME, 'Again'),
      row(GAMMA, 'Gamma'),
    ]);
    assert.deepEqual(
      list.map(entry => entry.name),
      ['Acme', 'Gamma'],
    );
  });

  it('is empty for anything but an array', () => {
    for (const value of [null, undefined, 'x', 7, { 0: row(ACME, 'Acme'), length: 1 }])
      assert.deepEqual(entriesFrom(value), []);
  });

  it('keeps at most 200, and never lets invitations push a membership out', () => {
    const invitations = Array.from({ length: 5000 }, (_, index) =>
      row(orgId(index), `Invite ${index}`, { accepted: false }),
    );
    const list = entriesFrom([...invitations, row(ACME, 'Acme')]);
    assert.equal(list.length, LIMITS.entries);
    assert.equal(list.at(-1).id, ACME);
    assert.equal(list[0].id, orgId(0));
    const members = Array.from({ length: 300 }, (_, index) => row(orgId(index), `Org ${index}`));
    assert.ok(!idsOf(entriesFrom([...members, row(ACME, 'Acme')])).includes(ACME));
    assert.ok(idsOf(entriesFrom([...members, row(ACME, 'Acme')], ACME)).includes(ACME));
  });
});

describe('the key of a person', () => {
  it('is the project host and the GitHub number', () => {
    assert.equal(personKey(HOST, '583231'), KEY);
    assert.equal(personKey(HOST, 583231), KEY);
    assert.equal(personKey('library.example.test:8443', '1'), 'library.example.test:8443|1');
  });

  it('refuses anything else, so that no key is one that reading would drop', () => {
    for (const [host, githubId] of [
      ['', '1'],
      [null, '1'],
      ['a|b', '1'],
      [HOST, ''],
      [HOST, '0'],
      [HOST, 'octocat'],
      [HOST, null],
      [HOST, 1.5],
    ])
      assert.throws(() => personKey(host, githubId), TypeError);
  });
});

describe('reading the file field', () => {
  it('answers no records for anything but an object', () => {
    for (const value of [undefined, null, [], [fullRecord()], 'x', 'x'.repeat(1_000_000), 7, true])
      assert.deepEqual(readOrganizations(value), {});
  });

  it('reads back what it wrote, sharing nothing with its input', () => {
    const value = { [KEY]: fullRecord() };
    const read = readOrganizations(value);
    assert.deepEqual(read, value);
    assertNoAlias(read, value);
    assert.deepEqual(readOrganizations(JSON.parse(JSON.stringify(read))), read);
  });

  it('drops a key that is not a host and a GitHub number, prototype names included', () => {
    const record = JSON.stringify(fullRecord());
    const value = JSON.parse(
      `{"__proto__": ${record}, "constructor": ${record}, "prototype": ${record},
        "${HOST}|__proto__": ${record}, "|1": ${record}, "${HOST}|0": ${record},
        "a|b|1": ${record}, "${KEY}": ${record}}`,
    );
    const read = readOrganizations(value);
    assert.deepEqual(Object.keys(read), [KEY]);
    assert.equal(Object.getPrototypeOf(read), Object.prototype);
    assert.equal({}.active, undefined);
  });

  it('drops a record that is not an object, and only that one', () => {
    const read = readOrganizations({
      [`${HOST}|1`]: null,
      [`${HOST}|2`]: [],
      [`${HOST}|3`]: 'x',
      [KEY]: fullRecord(),
    });
    assert.deepEqual(Object.keys(read), [KEY]);
  });

  it('drops an invalid value alone', () => {
    const read = record => readOrganizations({ [KEY]: record })[KEY];
    assert.deepEqual(read({}), emptyRecord());
    assert.deepEqual(
      read({
        active: '__proto__',
        notNow: 'yes',
        lost: 'x',
        seen: {},
        entries: 'x',
        left: { length: 1 },
        leaving: { length: 1 },
        syncedAt: -1,
      }),
      emptyRecord(),
    );
    const mixed = JSON.parse(`{
      "active": "${ACME}",
      "seen": [7, "x", "__proto__|", "${BETA}|<b>", "${BETA}|${ADDED}", "${BETA}|${ADDED}", "${GAMMA}|"],
      "entries": [null, {"id": "x"}, ${JSON.stringify(row(ACME, 'Acme'))}],
      "left": [null, {"id": "x", "at": 1}, {"id": "${BETA}", "at": "1"}, {"id": "${GAMMA}", "at": 4},
        {"id": "${GAMMA}", "at": 9}],
      "syncedAt": 12
    }`);
    const record = read(mixed);
    assert.deepEqual(record.seen, [`${BETA}|${ADDED}`, `${GAMMA}|`]);
    assert.deepEqual(idsOf(record.entries), [ACME]);
    assert.deepEqual(record.left, [{ id: GAMMA, at: 9 }]);
    assert.equal(record.syncedAt, 12);
  });

  it('loads a record of the build that kept a share answer, without it', () => {
    const { entries, ...kept } = fullRecord();
    const earlier = {
      ...kept,
      entries: entries.map(({ suspended: _none, lasting: _nor, paused: _this, ...entry }) => entry),
      consent: { [ACME]: { share: false, at: NOW } },
    };
    const read = readOrganizations(JSON.parse(JSON.stringify({ [KEY]: earlier })))[KEY];
    assert.deepEqual(read, {
      ...kept,
      entries: entries.map(entry => ({
        ...entry,
        suspended: false,
        lasting: true,
        paused: false,
      })),
    });
  });

  it('never keeps who added the person in the cache', () => {
    const read = readOrganizations({ [KEY]: { entries: [row(ACME, 'Acme')] } });
    assert.ok(!Object.hasOwn(read[KEY].entries[0], 'addedBy'));
  });

  it('keeps the open organization when its cached entry is not valid: the next sync decides', () => {
    const read = readOrganizations({ [KEY]: { active: ACME, entries: [{ id: ACME }] } })[KEY];
    assert.equal(read.active, ACME);
    assert.equal(synced(read, [row(ACME, 'Acme')]).active, ACME);
    const gone = synced(read, []);
    assert.deepEqual([gone.active, gone.lost], [null, { id: ACME, name: null }]);
    assert.deepEqual(idsOf(gone.left), [ACME]);
  });

  it('reads a lost organization, with its name cleaned, and never beside an open one', () => {
    const read = record => readOrganizations({ [KEY]: record })[KEY];
    assert.deepEqual(read({ lost: { id: ACME, name: '\u202eAcme\n' } }).lost, {
      id: ACME,
      name: 'Acme',
    });
    assert.deepEqual(read({ lost: { id: ACME, name: 7 } }).lost, { id: ACME, name: null });
    assert.equal(read({ lost: { id: 'x', name: 'Acme' } }).lost, null);
    const both = read({ active: ACME, notNow: true, lost: { id: BETA, name: 'Beta' } });
    assert.deepEqual([both.active, both.notNow, both.lost], [ACME, false, null]);
  });

  it('bounds every list, the oldest going first', () => {
    const many = 1000;
    const numbers = Array.from({ length: many }, (_, index) => index);
    const record = readOrganizations({
      [KEY]: {
        active: orgId(999),
        seen: numbers.map(number => `${orgId(number)}|${ADDED}`),
        entries: numbers.map(number => row(orgId(number), `Org ${number}`)),
        left: numbers.map(number => ({ id: orgId(number), at: many - number })),
      },
    })[KEY];
    assert.equal(record.seen.length, LIMITS.seen);
    assert.equal(record.seen.at(-1), `${orgId(999)}|${ADDED}`);
    assert.equal(record.entries.length, LIMITS.entries);
    assert.ok(idsOf(record.entries).includes(orgId(999)));
    assert.deepEqual(idsOf(record.left), numbers.slice(0, LIMITS.left).map(orgId));
  });

  it('keeps 20 people, the ones synced last', () => {
    const value = Object.fromEntries(
      Array.from({ length: 50 }, (_, index) => [
        `${HOST}|${index + 1}`,
        { ...emptyRecord(), syncedAt: 1000 - index },
      ]),
    );
    const read = readOrganizations(value);
    assert.equal(Object.keys(read).length, LIMITS.people);
    assert.ok(read[`${HOST}|1`] && read[`${HOST}|20`] && !read[`${HOST}|21`]);
  });
});

describe('bounding the person records', () => {
  it('never drops the person named, however old their record', () => {
    const records = Object.fromEntries(
      Array.from({ length: LIMITS.people }, (_, index) => [
        `${HOST}|${index + 1}`,
        { ...emptyRecord(), syncedAt: index + 1 },
      ]),
    );
    records[KEY] = emptyRecord();
    const bounded = boundPeople(records, KEY);
    assert.equal(Object.keys(bounded).length, LIMITS.people);
    assert.ok(bounded[KEY]);
    assert.ok(!bounded[`${HOST}|1`] && bounded[`${HOST}|2`]);
    assert.ok(!boundPeople(records)[KEY]);
    assertNoAlias(bounded, records);
  });
});

describe('a sync of a person this computer does not know', () => {
  it('opens the organization opened last, when it is an accepted one', () => {
    const record = synced(null, [row(ACME, 'Acme'), row(BETA, 'Beta')], { lastOrgId: BETA });
    assert.equal(record.active, BETA);
    assert.equal(record.syncedAt, NOW);
    assert.deepEqual(idsOf(record.entries), [ACME, BETA]);
    assert.ok(record.entries.every(entry => !Object.hasOwn(entry, 'addedBy')));
  });

  it('opens nothing for an invitation, an unlisted organization or an invalid value', () => {
    const list = [row(ACME, 'Acme'), row(BETA, 'Beta', { accepted: false })];
    for (const lastOrgId of [null, undefined, BETA, GAMMA, '__proto__', 7, [ACME]]) {
      const record = synced(null, list, { lastOrgId });
      assert.deepEqual([record.active, record.lost, record.left], [null, null, []]);
    }
  });
});

describe('a sync of a person this computer knows', () => {
  it('keeps the open organization and refreshes its name and role', () => {
    const before = synced(null, [row(ACME, 'Acme')], { lastOrgId: ACME });
    const after = synced(before, [row(ACME, 'Acme Labs', { role: 'viewer' })], {}, NOW + 1);
    assert.equal(after.active, ACME);
    assert.deepEqual([after.entries[0].name, after.entries[0].role], ['Acme Labs', 'viewer']);
    assert.equal(after.syncedAt, NOW + 1);
  });

  it('never follows an organization opened on another device', () => {
    const both = [row(ACME, 'Acme'), row(BETA, 'Beta')];
    const chooser = synced(null, both);
    assert.equal(synced(chooser, both, { lastOrgId: BETA }).active, null);
    const later = notNow(chooser);
    const after = synced(later, both, { lastOrgId: BETA });
    assert.deepEqual([after.active, after.notNow], [null, true]);
    assert.equal(synced(emptyRecord(), both, { lastOrgId: BETA }).active, null);
  });

  it('says that the open organization was lost, and opens no other one, however often it syncs', () => {
    let record = synced(null, [row(ACME, 'Acme'), row(BETA, 'Beta')], { lastOrgId: ACME });
    for (const at of [NOW + 1, NOW + 2]) {
      record = synced(record, [row(BETA, 'Beta')], { lastOrgId: BETA }, at);
      assert.equal(record.active, null);
      assert.deepEqual(record.lost, { id: ACME, name: 'Acme' });
      assert.deepEqual(record.left, [{ id: ACME, at: NOW + 1 }]);
      // A restart reads the same.
      record = readOrganizations(JSON.parse(JSON.stringify({ [KEY]: record })))[KEY];
      assert.equal(screenOf({ state: 'ready', record, canCreate: true }), null);
    }
  });

  it('takes a membership that must be accepted again for a loss', () => {
    const before = synced(null, [row(ACME, 'Acme')], { lastOrgId: ACME });
    const after = synced(before, [row(ACME, 'Acme', { accepted: false })]);
    assert.deepEqual([after.active, after.lost], [null, { id: ACME, name: 'Acme' }]);
    // Files uploaded while they were a member may still need cleaning, also if they decline.
    assert.deepEqual(idsOf(after.left), [ACME]);
    assert.deepEqual(idsOf(synced(after, []).left), [ACME]);
    // The same for one that was not open.
    const closed = synced(synced(null, [row(ACME, 'Acme')]), [
      row(ACME, 'Acme', { accepted: false }),
    ]);
    assert.deepEqual([closed.lost, idsOf(closed.left)], [null, [ACME]]);
  });

  it('remembers an accepted organization that was not open, without calling it lost', () => {
    const before = synced(
      null,
      [row(ACME, 'Acme'), row(BETA, 'Beta'), row(GAMMA, 'Gamma', { accepted: false })],
      { lastOrgId: ACME },
    );
    const after = synced(before, [row(ACME, 'Acme')], {}, NOW + 5);
    assert.deepEqual([after.active, after.lost], [ACME, null]);
    assert.deepEqual(after.left, [{ id: BETA, at: NOW + 5 }]);
  });

  it('forgets the loss when the organization is listed as accepted again, without opening it', () => {
    const before = synced(null, [row(ACME, 'Acme'), row(BETA, 'Beta')], { lastOrgId: ACME });
    const lost = synced(before, []);
    assert.deepEqual(idsOf(lost.left), [ACME, BETA]);
    const other = synced(lost, [row(BETA, 'Beta')]);
    assert.deepEqual([other.lost?.id, idsOf(other.left)], [ACME, [ACME]]);
    const back = synced(other, [row(ACME, 'Acme')], { lastOrgId: ACME });
    assert.deepEqual([back.active, back.lost, idsOf(back.left)], [null, null, [BETA]]);
    const invited = synced(lost, [row(ACME, 'Acme', { accepted: false })]);
    assert.equal(invited.lost.id, ACME);
  });

  it('does not report a loss because of a long list', () => {
    const before = synced(null, [row(ACME, 'Acme'), row(BETA, 'Beta')], { lastOrgId: ACME });
    const crowd = Array.from({ length: 1000 }, (_, index) => row(orgId(index), `Org ${index}`));
    const after = synced(before, [...crowd, row(BETA, 'Beta'), row(ACME, 'Acme')]);
    assert.equal(after.active, ACME);
    assert.equal(after.entries.length, LIMITS.entries);
    assert.ok(idsOf(after.entries).includes(ACME));
    assert.deepEqual(after.left, []);
  });

  it('learns nothing from an answer without a list', () => {
    const before = synced(null, [row(ACME, 'Acme')], { lastOrgId: ACME });
    for (const answer of [null, undefined, 'x', [], {}, { organizations: {} }]) {
      const after = personRecordAfterSync(before, answer, { now: NOW + 9 });
      assert.deepEqual(after, before);
      assertNoAlias(after, before);
      assert.deepEqual(personRecordAfterSync(null, answer, { now: NOW }), emptyRecord());
    }
  });

  it('keeps the invitations seen, and bounds what was left', () => {
    const before = {
      ...fullRecord(),
      left: Array.from({ length: LIMITS.left }, (_, index) => ({ id: orgId(index), at: index })),
    };
    const after = synced(before, [], {}, NOW);
    assert.deepEqual(after.seen, before.seen);
    assert.equal(after.left.length, LIMITS.left);
    assert.deepEqual(after.left.at(-1), { id: ACME, at: NOW });
    assert.ok(!idsOf(after.left).includes(orgId(0)));
  });

  it('needs the time as a number', () => {
    for (const now of [undefined, null, Date.now, '1', NaN])
      assert.throws(() => personRecordAfterSync(null, answerOf([]), { now }), TypeError);
  });
});

describe('a membership that GitHub does not confirm', () => {
  const automatic = row(ACME, 'Acme', { lasting: false });
  const paused = { paused: [{ id: ACME, name: 'Acme Labs' }] };
  const open = () => synced(null, [automatic, row(BETA, 'Beta')], { lastOrgId: ACME });

  it('stays open and is not lost, also after a restart, until the project lists it again', () => {
    let record = open();
    for (const at of [NOW + 1, NOW + 2]) {
      record = synced(record, [row(BETA, 'Beta')], paused, at);
      assert.deepEqual([record.active, record.lost, record.left], [ACME, null, []]);
      const { name, role, lasting, ...entry } = record.entries.find(({ id }) => id === ACME);
      assert.deepEqual(
        [name, role, lasting, entry.paused],
        ['Acme Labs', 'analyst', false, true],
        'the role stays known',
      );
      record = readOrganizations(JSON.parse(JSON.stringify({ [KEY]: record })))[KEY];
    }
    const back = synced(record, [automatic]);
    assert.deepEqual([back.active, back.entries[0].paused], [ACME, false]);
  });

  it('is lost when the project names it nowhere any more', () => {
    const over = synced(synced(open(), [], paused), []);
    assert.deepEqual([over.active, over.lost], [null, { id: ACME, name: 'Acme Labs' }]);
    assert.deepEqual(idsOf(over.left), [BETA, ACME]);
  });

  it('is no end of a wish to leave it, and ends an earlier loss', () => {
    const asked = leaving(open(), ACME, { now: NOW });
    const record = synced(asked, [], paused);
    assert.deepEqual([record.active, idsOf(record.leaving)], [ACME, [ACME]]);
    assert.equal(synced(synced(open(), []), [], paused).lost, null);
  });

  it('counts only when it is named in a valid way, and never opens or makes an entry', () => {
    for (const value of [
      null,
      'x',
      { id: ACME },
      [null, ACME, { id: ACME }, { id: 'x', name: 'x' }],
    ])
      assert.equal(synced(open(), [], { paused: value }).lost?.id, ACME, JSON.stringify(value));
    const fresh = synced(null, [], { ...paused, lastOrgId: ACME });
    assert.deepEqual([fresh.active, fresh.entries], [null, []]);
    assert.deepEqual(pausedFrom([...paused.paused, { id: ACME, name: 'Again' }]), paused.paused);
    const invited = synced(open(), [row(ACME, 'Acme', { accepted: false })], paused);
    assert.deepEqual(idsOf(invited.entries), [ACME], 'one entry for each organization');
  });
});

describe('opening, leaving and "Not now"', () => {
  const invitation = row(BETA, 'Beta', { accepted: false, opened: false });

  it('opens an organization and ends every other state', () => {
    const lost = synced(synced(null, [row(ACME, 'Acme')], { lastOrgId: ACME }), [invitation]);
    const accepted = opened(lost, row(BETA, 'Beta'));
    assert.deepEqual(
      [accepted.active, accepted.notNow, accepted.lost, accepted.seen],
      [BETA, false, null, []],
    );
    assert.deepEqual(idsOf(accepted.entries), [BETA]);
    assert.equal(accepted.entries[0].accepted, true);
    const created = opened(notNow(accepted), row(GAMMA, 'Gamma', { role: 'administrator' }));
    assert.deepEqual([created.active, created.notNow, created.seen], [GAMMA, false, []]);
    assert.deepEqual(idsOf(created.entries), [BETA, GAMMA]);
    const seen = notNow(synced(null, [invitation]));
    assert.equal(seen.seen.length, 1);
    assert.deepEqual(opened(seen, row(ACME, 'Acme')).seen, []);
    // Back in an organization that was lost: its files are the member's again.
    assert.deepEqual(opened(lost, row(ACME, 'Acme')).left, []);
    assert.equal(opened(null, row(ACME, 'Acme')).active, ACME);
  });

  it('opens nothing from an entry that is not valid or not accepted', () => {
    const record = fullRecord();
    for (const entry of [null, 'x', {}, invitation, row('x', 'X')])
      assert.deepEqual(opened(record, entry), record);
  });

  it('keeps the opened organization in a full list', () => {
    const crowd = Array.from({ length: 200 }, (_, index) => row(orgId(index), `Org ${index}`));
    const record = opened(synced(null, crowd), row(ACME, 'Acme'));
    assert.equal(record.entries.length, LIMITS.entries);
    assert.ok(idsOf(record.entries).includes(ACME));
  });

  it('ends the open organization here without a loss, also after the next sync', () => {
    const both = synced(null, [row(ACME, 'Acme'), row(BETA, 'Beta')], { lastOrgId: ACME });
    const ended = endedHere(both, ACME, { now: NOW + 3 });
    assert.deepEqual([ended.active, ended.lost, ended.notNow], [null, null, false]);
    assert.deepEqual(idsOf(ended.entries), [BETA]);
    assert.deepEqual(ended.left, [{ id: ACME, at: NOW + 3 }]);
    const after = synced(ended, [row(BETA, 'Beta')], { lastOrgId: BETA }, NOW + 4);
    assert.deepEqual([after.active, after.lost], [null, null]);
    assert.deepEqual(after.left, [{ id: ACME, at: NOW + 3 }]);
  });

  it('ends another organization and keeps the open one', () => {
    const both = synced(null, [row(ACME, 'Acme'), row(BETA, 'Beta')], { lastOrgId: ACME });
    const ended = endedHere(both, BETA, { now: NOW });
    assert.deepEqual([ended.active, idsOf(ended.left)], [ACME, [BETA]]);
    for (const id of [null, 'x', '__proto__', 7])
      assert.deepEqual(endedHere(both, id, { now: NOW }), both);
    assert.throws(() => endedHere(both, BETA, { now: Date.now }), TypeError);
  });

  it('keeps the wish to leave until a sync settles it, and then reports no loss', () => {
    const before = synced(null, [row(ACME, 'Acme'), row(BETA, 'Beta')], { lastOrgId: ACME });
    const asked = leaving(before, ACME, { now: NOW });
    assert.deepEqual(
      asked,
      { ...before, leaving: [{ id: ACME, at: NOW }] },
      'nothing else changes',
    );
    assert.deepEqual(readOrganizations({ [KEY]: asked })[KEY], asked, 'it outlives a restart');
    for (const rows of [[row(BETA, 'Beta')], [row(ACME, 'Acme', { accepted: false })]]) {
      const after = synced(asked, rows, {}, NOW + 9 * LEAVING_MS);
      assert.deepEqual([after.active, after.lost, after.leaving], [null, null, []]);
      assert.deepEqual(after.left[0], { id: ACME, at: NOW + 9 * LEAVING_MS });
    }
    // Still listed: the project may yet carry it out, but not after LEAVING_MS.
    const both = [row(ACME, 'Acme'), row(BETA, 'Beta')];
    const early = synced(asked, both, {}, NOW + LEAVING_MS - 1);
    assert.deepEqual([early.active, early.leaving], [ACME, asked.leaving]);
    const settled = synced(asked, both, {}, NOW + LEAVING_MS);
    assert.deepEqual([settled.active, settled.leaving], [ACME, []]);
    assert.equal(synced(settled, []).lost.id, ACME, 'a later removal is a loss');
    // The clock was set back since: the wish counts from this sync, so it is neither lost nor kept long.
    const back = NOW - 9 * LEAVING_MS;
    const moved = synced(asked, both, {}, back);
    assert.deepEqual(moved.leaving, [{ id: ACME, at: back }]);
    assert.equal(synced(moved, [], {}, back + 1).lost, null);
    assert.deepEqual(synced(moved, both, {}, back + LEAVING_MS).leaving, []);
    for (const over of [
      notLeaving(asked, ACME),
      opened(asked, row(ACME, 'Acme')),
      joined(asked, row(ACME, 'Acme')),
      endedHere(asked, ACME, { now: NOW }),
    ])
      assert.deepEqual(over.leaving, []);
    assert.deepEqual(notLeaving(asked, BETA), asked);
    assert.equal(leaving(null, ACME, { now: NOW }), null, 'an empty record would be a choice');
    assert.equal(notLeaving(null, ACME), null);
    assert.deepEqual(leaving(before, '__proto__', { now: NOW }), before);
    assert.throws(() => leaving(before, ACME), TypeError);
  });

  it('keeps an accepted invitation that could not be opened, and ends "Not now" and a loss', () => {
    const invited = [row(ACME, 'Acme'), row(BETA, 'Beta', { accepted: false })];
    const closed = notNow(synced(null, invited, { lastOrgId: ACME }));
    const lost = synced(synced(null, invited, { lastOrgId: ACME }), invited.slice(1));
    for (const record of [closed, lost]) {
      const after = joined(record, row(BETA, 'Beta'));
      assert.deepEqual([after.active, after.notNow, after.lost], [null, false, null]);
      assert.equal(after.entries.find(entry => entry.id === BETA).accepted, true);
      assert.equal(screenOf({ state: 'ready', record: after, canCreate: true }), 'choose');
      for (const entry of [null, row(BETA, 'Beta', { accepted: false })])
        assert.deepEqual(joined(record, entry), record);
    }
    const open = synced(null, invited, { lastOrgId: ACME });
    assert.equal(joined(open, row(BETA, 'Beta')).active, ACME, 'the open one stays open');
  });

  it('"Not now" closes the organization and remembers the invitations that were listed', () => {
    const record = notNow(synced(null, [row(ACME, 'Acme'), invitation], { lastOrgId: ACME }));
    assert.deepEqual([record.active, record.notNow, record.lost], [null, true, null]);
    assert.deepEqual(record.seen, [`${BETA}|${ADDED}`]);
    const lost = synced(synced(null, [row(ACME, 'Acme')], { lastOrgId: ACME }), []);
    assert.equal(notNow(lost).lost, null);
    assert.equal(notNow(null).notNow, true);
  });
});

describe('a new confirmed sign-in', () => {
  it('clears the loss and keeps the rest', () => {
    const lost = synced(fullRecord(), [row(BETA, 'Beta')]);
    assert.ok(lost.lost);
    const record = atNewSignIn(lost);
    assert.deepEqual(record, { ...lost, lost: null });
    assert.equal(screenOf({ state: 'ready', record, canCreate: true }), 'choose');
    assert.equal(atNewSignIn(fullRecord()).active, ACME);
  });

  it('makes no record: one would say that this computer has made its choice', () => {
    assert.equal(atNewSignIn(null), null);
    assert.equal(atNewSignIn(undefined), null);
  });
});

describe('the screen the page opens by itself', () => {
  const member = row(ACME, 'Acme');
  const invitation = row(BETA, 'Beta', { accepted: false, opened: false });
  const screen = (record, extra = {}) =>
    screenOf({ state: 'ready', record, canCreate: true, ...extra });

  it('is none unless ready, and none with an organization open or lost', () => {
    const record = synced(null, [invitation]);
    for (const state of ['checking', 'offline', undefined])
      assert.equal(screen(record, { state }), null);
    assert.equal(screen(synced(null, [member, invitation], { lastOrgId: ACME })), null);
    const lost = synced(synced(null, [member], { lastOrgId: ACME }), [invitation]);
    assert.equal(screen(lost), null);
    assert.equal(screen(null), null);
  });

  it('is the invitation, then the chooser, then creating, then none', () => {
    assert.equal(screen(synced(null, [member, invitation])), 'invitation');
    assert.equal(screen(synced(null, [member])), 'choose');
    assert.equal(screen(synced(null, [])), 'create');
    assert.equal(screen(synced(null, []), { paused: 1 }), 'choose', 'they are in one, paused');
    assert.equal(screen(synced(null, []), { canCreate: false }), null);
    assert.equal(screen(synced(null, []), { canCreate: 'yes' }), null);
  });

  it('is none after "Not now", but for an invitation made since', () => {
    const record = notNow(synced(null, [member, invitation]));
    assert.equal(screen(record), null);
    assert.equal(screen(synced(record, [member, invitation])), null);
    const other = row(GAMMA, 'Gamma', { accepted: false });
    assert.equal(screen(synced(record, [member, invitation, other])), 'invitation');
    // Added again after a removal: the same organization, a new invitation.
    const again = { ...invitation, addedAt: '2026-12-09T09:00:00+00:00' };
    assert.equal(screen(synced(record, [again])), 'invitation');
  });

  it('is the invitation again once "Not now" no longer holds, though it was seen', () => {
    const record = { ...notNow(synced(null, [invitation])), notNow: false };
    assert.equal(screen(record), 'invitation');
  });

  it('knows an invitation without a valid date as seen', () => {
    const undated = { ...invitation, addedAt: 'soon' };
    const record = notNow(synced(null, [undated]));
    assert.equal(screen(readOrganizations({ [KEY]: record })[KEY]), null);
  });
});

describe('every function', () => {
  it('leaves its input as it was and answers objects of its own', () => {
    const record = deepFreeze(fullRecord());
    const answer = deepFreeze(answerOf([row(ACME, 'Acme'), row(BETA, 'Beta')]));
    const entry = deepFreeze(row(GAMMA, 'Gamma'));
    assertNoAlias(personRecordAfterSync(record, answer, { now: NOW }), record, answer);
    assertNoAlias(personRecordAfterSync(null, answer, { now: NOW }), answer);
    assertNoAlias(opened(record, entry), record, entry);
    assertNoAlias(endedHere(record, ACME, { now: NOW }), record);
    assertNoAlias(notNow(record), record);
    assertNoAlias(atNewSignIn(record), record);
    assertNoAlias(emptyRecord(), emptyRecord());
  });

  it('shares its limits, roles and the form of an id, which nobody can change', () => {
    assert.deepEqual(ROLES, ['administrator', 'analyst', 'viewer']);
    assert.deepEqual(LIMITS, {
      people: 20,
      entries: 200,
      seen: 200,
      left: 200,
      name: 80,
    });
    assert.ok(Object.isFrozen(ROLES) && Object.isFrozen(LIMITS));
    assert.ok(ORG_ID.test(ACME) && !ORG_ID.test(`${ACME}\n`) && !ORG_ID.test('org_a|b'));
  });
});
