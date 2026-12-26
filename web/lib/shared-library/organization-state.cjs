'use strict';

/**
 * The organization choice this computer keeps for each person of a 0004 project (GitHub sign-in),
 * and the rules by which a sync, an open, a leave and "Not now" change it. Pure functions: no file,
 * no timer, no network. session.cjs keeps the records in shared-library.json as its field
 * `organizations`, keyed by personKey(); organizations.cjs runs the steps.
 *
 *   PersonRecord {
 *     active: "org_…" | null,       the organization open on this computer
 *     notNow: boolean,              the person chose "Not now"
 *     lost: { id, name } | null,    the open organization ended, but not by their choice here
 *     seen: ["<org id>|<addedAt>"], the invitations listed when they chose "Not now"
 *     entries: [entry, no addedBy], what the last sync listed, for offline use
 *     left: [{ id, at: ms }],       organizations whose files here may still need cleaning
 *     leaving: [{ id, at: ms }],    those the person asked to leave, while the outcome is not known
 *     syncedAt: ms                  0 before the first sync
 *   }
 *
 * - A record that exists means that this computer has made its choice: active null then means "ask".
 *   The project's lastOrgId is read only for a person without a record, once
 *   (personRecordAfterSync), so an organization opened on another device never moves this computer.
 * - An organization that ends is never replaced by another one: active becomes null and lost says
 *   which it was, over later syncs and restarts, until the person chooses, signs in again
 *   (atNewSignIn) or the project lists it as accepted again.
 * - An organization the person leaves is no loss, however late this computer learns that they left
 *   it: the wish is saved in leaving before the project is asked, and the first sync that does not
 *   list the organization as accepted ends it as their own choice. A sync that still lists it settles
 *   the wish only when it is older than LEAVING_MS: until then the project may still carry it out.
 * - The entries grant nothing: the project authorizes every call.
 * - An accepted membership through a GitHub organization (entry.lasting false) is paused while GitHub
 *   does not confirm it: the answer names it in `paused` instead of listing it. It is not lost: it
 *   stays open, and its entry stays with paused true, until the project lists it again.
 *
 * Nothing given to these functions is trusted, neither the file nor the project's answer: a value
 * that is not valid is dropped alone, names lose their control and bidirectional characters, every
 * list is bounded (LIMITS), and an object key is used only when it matches its pattern, so never a
 * prototype name. The record functions answer a valid record of their own objects, change none they
 * were given, and take no record (null) for an empty one unless they say otherwise.
 */
const { GITHUB_ID, LOGIN } = require('./github-sign-in.cjs');

/** An organization's id, as 0004 checks it. */
const ORG_ID = /^org_[A-Za-z0-9]{1,128}$/;
const ROLES = Object.freeze(['administrator', 'analyst', 'viewer']);
const LIMITS = Object.freeze({
  people: 20,
  entries: 200,
  seen: 200,
  left: 200,
  /** Characters of a name, counted as PostgreSQL does (code points). */
  name: 80,
});

/** Longer than a call that this computer gave up on (30 s) can still take effect (25 s, a gateway). */
const LEAVING_MS = 2 * 60_000;

const SLUG = /^(?=.{2,48}$)[a-z0-9]+(?:-[a-z0-9]+)*$/;
/** A project's host, with a port for a self-hosted one (config.cjs). */
const HOST = /^[a-z0-9._:[\]-]{1,260}$/;
/** A timestamp as PostgreSQL writes it in JSON. */
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
/** No name that the project accepts is longer; the rest of a longer text is not looked at. */
const MAX_NAME_TEXT = 1000;

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : null;
const listOf = value => (Array.isArray(value) ? value : []);
const isOrgId = value => typeof value === 'string' && ORG_ID.test(value);
const isTime = value => typeof value === 'string' && TIME.test(value) && !isNaN(Date.parse(value));
const isMoment = value => Number.isSafeInteger(value) && value >= 0;

/** now as given to a function here: milliseconds. A clock function is a mistake of the caller. */
function momentOf(now) {
  if (!isMoment(now)) throw new TypeError('The time must be a number of milliseconds');
  return now;
}

/** An organization's name on one line, or null when nothing is left of it. */
function nameOf(value) {
  if (typeof value !== 'string') return null;
  const text = value
    .slice(0, MAX_NAME_TEXT)
    .replace(/[\p{Cc}\u2028\u2029]/gu, ' ')
    // Format characters: bidirectional overrides and invisible ones.
    .replace(/\p{Cf}/gu, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toWellFormed();
  return [...text].slice(0, LIMITS.name).join('').trim() || null;
}

/** { githubId, login } of who added the person, with the number as a string, or null. */
function addedByOf(value) {
  const person = objectOf(value);
  const id = person?.githubId;
  // A JSON number past the safe integers has lost its last digits: it names someone else.
  if (typeof id !== 'string' && !Number.isSafeInteger(id)) return null;
  if (!GITHUB_ID.test(String(id))) return null;
  const login = typeof person.login === 'string' ? person.login.toLowerCase() : '';
  return { githubId: String(id), login: LOGIN.test(login) ? login : null };
}

/**
 * The organization entry of a row of the project's answer, as the Workbench passes it on, or null
 * for a row without a valid id, name, role or acceptance. Any other field that is not valid is null
 * (opened, suspended and paused: false, lasting: true, as in a project that does not know the last
 * two), because dropping the row would tell the person that they lost the organization.
 */
function entryFrom(row) {
  const value = objectOf(row);
  if (!value || !isOrgId(value.id) || !ROLES.includes(value.role)) return null;
  if (typeof value.accepted !== 'boolean') return null;
  const name = nameOf(value.name);
  if (!name) return null;
  return {
    id: value.id,
    slug: typeof value.slug === 'string' && SLUG.test(value.slug) ? value.slug : null,
    name,
    role: value.role,
    accepted: value.accepted,
    opened: value.opened === true,
    suspended: value.suspended === true,
    lasting: value.lasting !== false,
    paused: value.paused === true,
    createdAt: isTime(value.createdAt) ? value.createdAt : null,
    addedAt: isTime(value.addedAt) ? value.addedAt : null,
    addedBy: addedByOf(value.addedBy),
  };
}

/** The max items of list with the highest rank(item, index), in list's order; the first of equals. */
function top(list, max, rank) {
  if (list.length <= max) return list;
  const ranked = list.map((item, index) => ({ item, index, rank: rank(item, index) }));
  ranked.sort((a, b) => b.rank - a.rank || a.index - b.index);
  return ranked
    .slice(0, max)
    .sort((a, b) => a.index - b.index)
    .map(({ item }) => item);
}

/** Every valid entry of rows, by id: the first of two with one id. */
function entriesById(rows) {
  const found = new Map();
  for (const row of listOf(rows)) {
    const entry = entryFrom(row);
    if (entry && !found.has(entry.id)) found.set(entry.id, entry);
  }
  return found;
}

/** The paused memberships { id, name } of the project's answer: valid, one for each organization. */
function pausedFrom(rows) {
  const found = new Map();
  for (const row of listOf(rows)) {
    const value = objectOf(row);
    const name = value && isOrgId(value.id) ? nameOf(value.name) : null;
    if (name && !found.has(value.id)) found.set(value.id, { id: value.id, name });
  }
  return [...found.values()].slice(0, LIMITS.entries);
}

/** At most LIMITS.entries: the active one first of all, then memberships before invitations. */
const boundEntries = (entries, active) =>
  top(entries, LIMITS.entries, entry => (entry.id === active ? 2 : entry.accepted ? 1 : 0));

/**
 * The entries of the project's rows, with addedBy: valid, one for each organization, at most
 * LIMITS.entries, in the project's order. active is the id of the open organization, which is kept.
 */
function entriesFrom(rows, active = null) {
  return boundEntries([...entriesById(rows).values()], active);
}

/** The entries as a record caches them: without who added the person. */
const cached = (entries, active) =>
  boundEntries(entries, active).map(({ addedBy, ...entry }) => entry);

/** The key of an invitation in `seen`. Being added again changes addedAt, so it is a new one. */
const invitationKey = entry => `${entry.id}|${entry.addedAt ?? ''}`;

function isInvitationKey(value) {
  if (typeof value !== 'string') return false;
  const at = value.indexOf('|');
  const time = value.slice(at + 1);
  return at > 0 && isOrgId(value.slice(0, at)) && (time === '' || isTime(time));
}

/** left or leaving with ids at the time at (an id already there takes the new time), bounded. */
function withLeft(left, ids, at) {
  const ended = new Set(ids);
  const next = left.filter(item => !ended.has(item.id));
  for (const id of ended) next.push({ id, at });
  // The later of two equal times is the one just added.
  return top(next.reverse(), LIMITS.left, item => item.at).reverse();
}

function leftFrom(value) {
  const found = new Map();
  for (const item of listOf(value)) {
    const entry = objectOf(item);
    if (!entry || !isOrgId(entry.id) || !isMoment(entry.at)) continue;
    found.set(entry.id, Math.max(entry.at, found.get(entry.id) ?? 0));
  }
  const left = [...found].map(([id, at]) => ({ id, at }));
  return top(left, LIMITS.left, item => item.at);
}

function emptyRecord() {
  return {
    active: null,
    notNow: false,
    lost: null,
    seen: [],
    entries: [],
    left: [],
    leaving: [],
    syncedAt: 0,
  };
}

/**
 * A valid copy of a record, or null when value is not an object. An open organization stays open
 * without a valid entry in the cache (the next sync decides), and it rules out notNow and lost.
 */
function recordFrom(value) {
  const record = objectOf(value);
  if (!record) return null;
  const active = isOrgId(record.active) ? record.active : null;
  const lost = active ? null : objectOf(record.lost);
  const seen = [...new Set(listOf(record.seen).filter(isInvitationKey))];
  return {
    active,
    notNow: !active && record.notNow === true,
    lost: lost && isOrgId(lost.id) ? { id: lost.id, name: nameOf(lost.name) } : null,
    seen: seen.slice(-LIMITS.seen),
    entries: cached([...entriesById(record.entries).values()], active),
    left: leftFrom(record.left),
    leaving: leftFrom(record.leaving),
    syncedAt: isMoment(record.syncedAt) ? record.syncedAt : 0,
  };
}

const recordOrEmpty = value => recordFrom(value) || emptyRecord();

/** The key of a person's record. Throws a TypeError for a host or a number that cannot be one. */
function personKey(host, githubId) {
  if (typeof host !== 'string' || !HOST.test(host) || !GITHUB_ID.test(String(githubId)))
    throw new TypeError('A project host and a GitHub account number are required');
  return `${host}|${githubId}`;
}

function isPersonKey(key) {
  const at = key.indexOf('|');
  return at > 0 && HOST.test(key.slice(0, at)) && GITHUB_ID.test(key.slice(at + 1));
}

/**
 * The valid person records of value, at most LIMITS.people: those synced last, and always the one
 * whose key is keep (the person signed in, whose new record may have no sync yet).
 */
function boundPeople(value, keep = null) {
  const people = [];
  for (const [key, item] of Object.entries(objectOf(value) || {})) {
    const record = isPersonKey(key) ? recordFrom(item) : null;
    if (record) people.push([key, record]);
  }
  return Object.fromEntries(
    top(people, LIMITS.people, ([key, record]) => (key === keep ? Infinity : record.syncedAt)),
  );
}

/** The person records of the file's `organizations` field, whatever it holds. Never throws. */
function readOrganizations(value) {
  return boundPeople(value);
}

/**
 * The person's record after the sync answer { organizations: [row], lastOrgId, paused: [{ id, name }] }
 * at now (ms).
 *
 * - No record yet: a new one, with lastOrgId open when it names an accepted organization. Nothing
 *   else reads lastOrgId.
 * - The open organization stays open while it is listed and accepted, or paused. Otherwise none is
 *   open and lost names it, unless the person asked to leave it (leaving).
 * - The entry of a paused one stays as it was, marked paused.
 * - An organization that was accepted and no longer is joins left. One that is accepted (again)
 *   leaves it, and is not lost.
 *
 * An answer without a list of organizations says nothing: the record stays as it was.
 */
function personRecordAfterSync(record, answer, { now } = {}) {
  const at = momentOf(now);
  let before = recordOrEmpty(record);
  const value = objectOf(answer);
  if (!Array.isArray(value?.organizations)) return before;
  // The whole list, not the bounded one: an organization past the limit is not a lost one.
  const listed = entriesById(value.organizations);
  const accepted = id => listed.get(id)?.accepted === true;
  const paused = new Map(pausedFrom(value.paused).map(({ id, name }) => [id, name]));
  const isIn = id => accepted(id) || paused.has(id);
  for (const { id } of before.leaving) if (!isIn(id)) before = endedHere(before, id, { now });

  let { active, lost } = before;
  if (record == null) active = accepted(value.lastOrgId) ? value.lastOrgId : null;
  const ended = before.entries.filter(entry => entry.accepted && !isIn(entry.id));
  const endedIds = ended.map(entry => entry.id);
  if (active && !isIn(active)) {
    const known = before.entries.find(entry => entry.id === active) || listed.get(active);
    lost = { id: active, name: known?.name ?? null };
    endedIds.push(active);
    active = null;
  } else if (lost && isIn(lost.id)) lost = null;
  const kept = before.entries
    .filter(entry => entry.accepted && paused.has(entry.id) && !listed.has(entry.id))
    .map(entry => ({ ...entry, name: paused.get(entry.id), paused: true }));

  return {
    ...before,
    active,
    lost,
    entries: cached([...listed.values(), ...kept], active),
    left: withLeft(
      before.left.filter(item => !accepted(item.id)),
      endedIds,
      at,
    ),
    // One from the future: the clock was set back, so its age counts from now.
    leaving: before.leaving
      .map(item => ({ id: item.id, at: Math.min(item.at, at) }))
      .filter(item => at - item.at < LEAVING_MS),
    syncedAt: at,
  };
}

/**
 * The record at a new sign-in that the person confirmed: a loss was shown to whoever signed in
 * before, so they start with the chooser. No record stays none (null): an empty one would say that
 * this computer has made its choice.
 */
function atNewSignIn(record) {
  const before = recordFrom(record);
  return before && { ...before, lost: null };
}

/** before with the accepted entry next in it, and active open: "Not now" and a loss are over. */
function withMembership(before, next, active) {
  const entries = entriesById(before.entries);
  entries.set(next.id, next);
  return {
    ...before,
    active,
    notNow: false,
    lost: null,
    entries: cached([...entries.values()], active),
    left: before.left.filter(item => item.id !== next.id),
    leaving: before.leaving.filter(item => item.id !== next.id),
  };
}

/**
 * The record with entry's organization open (after open, create or accept). entry is the project's
 * row or an entry; one that is not valid, or not accepted, opens nothing.
 */
function opened(record, entry) {
  const before = recordOrEmpty(record);
  const next = entryFrom(entry);
  return next?.accepted ? { ...withMembership(before, next, next.id), seen: [] } : before;
}

/** The record after an invitation was accepted and could not be opened: it waits in the chooser. */
function joined(record, entry) {
  const before = recordOrEmpty(record);
  const next = entryFrom(entry);
  return next?.accepted ? withMembership(before, next, before.active) : before;
}

/**
 * The record that says, before the project is asked, that the person is leaving orgId, at now (ms).
 * No record stays none (null): it names no organization that a sync could report as lost.
 */
function leaving(record, orgId, { now } = {}) {
  const at = momentOf(now);
  const before = recordFrom(record);
  if (!before || !isOrgId(orgId)) return before;
  return { ...before, leaving: withLeft(before.leaving, [orgId], at) };
}

/** The record once the project refused to let the person leave orgId. */
function notLeaving(record, orgId) {
  const before = recordFrom(record);
  return before && { ...before, leaving: before.leaving.filter(item => item.id !== orgId) };
}

/**
 * The record after the person ended their membership of orgId themselves, or deleted the
 * organization, at now (ms). It is no loss, so call it before the sync that follows.
 */
function endedHere(record, orgId, { now } = {}) {
  const at = momentOf(now);
  const before = recordOrEmpty(record);
  if (!isOrgId(orgId)) return before;
  return {
    ...before,
    active: before.active === orgId ? null : before.active,
    entries: before.entries.filter(entry => entry.id !== orgId),
    left: withLeft(before.left, [orgId], at),
    leaving: before.leaving.filter(item => item.id !== orgId),
  };
}

/** The record after "Not now": nothing is open, and the invitations listed now count as seen. */
function notNow(record) {
  const before = recordOrEmpty(record);
  return {
    ...before,
    active: null,
    notNow: true,
    lost: null,
    seen: before.entries.filter(entry => !entry.accepted).map(invitationKey),
  };
}

/**
 * What the page opens by itself: 'invitation', 'choose', 'create' or null. state is the status's
 * 'checking', 'ready' or 'offline'; canCreate the sync answer's; paused how many memberships it named
 * as paused, one of which may have no entry here.
 */
function screenOf({ state, record, canCreate, paused = 0 }) {
  const known = recordFrom(record);
  if (state !== 'ready' || !known || known.active || known.lost) return null;
  const invitations = known.entries.filter(entry => !entry.accepted);
  if (invitations.some(entry => !known.seen.includes(invitationKey(entry)))) return 'invitation';
  if (known.notNow) return null;
  if (invitations.length) return 'invitation';
  if (known.entries.length || paused) return 'choose';
  return canCreate === true ? 'create' : null;
}

module.exports = {
  readOrganizations,
  boundPeople,
  personKey,
  emptyRecord,
  entryFrom,
  entriesFrom,
  pausedFrom,
  addedByOf,
  isTime,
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
};
