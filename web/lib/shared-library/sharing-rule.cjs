'use strict';

/**
 * The team library's sharing rule: another person signing in on this computer never publishes the
 * reports someone else saved here. Until each report records who saved it, the session
 * (session.cjs) enforces this on the server side, in the email and the GitHub sign-in alike, with
 * two things:
 *
 * - Every new sign-in (a verified email code, or a GitHub sign-in the person confirmed; never a
 *   refresh or a restart) narrows that person's consent to the moment of the sign-in, so reports
 *   saved while they were signed out (anonymous use, or someone else's sign-in) wait for an
 *   explicit answer. That is kept in the sign-in file's consent (session.cjs).
 * - The people file, <storageDir>/shared-library-people.json, written atomically with mode 0600:
 *
 *     { "version": 1, "people": ["github:583231", "user:<supabase user id>"], "restricted": false,
 *       "adoptedFrom": "<32 hex>" }
 *
 *   people lists who has signed in to the team library with this store (at most MAX_PEOPLE
 *   entries); restricted says reports saved here before a sign-in can never be shared from it.
 *   adoptedFrom (left out when there is none) is the 18 December folder this store was adopted
 *   from, kept once the desktop has said so: a later launch whose fold-back fails cannot say it
 *   again, and rule (c) must hold then too. It is never removed or replaced.
 *
 * A store becomes restricted, for good, when at a new sign-in or a consent answer (applySharingRule):
 * (a) the people file lists an identity that is not this person's (theirs are github:<GitHub
 *     account number> and user:<user id>);
 * (b) the sign-in file shows another user of this project: a consent key <host>|<another user id>
 *     (a member an older build signed in), or a saved sign-in of another user that a new sign-in
 *     replaces;
 * (c) the store was adopted from an 18 December per-account folder (adoptedFrom) and either the
 *     sign-in is an email one, or legacyProfileId(the GitHub account) is not that folder's id;
 * (d) the people file would list more than MAX_PEOPLE identities.
 * On a restricted store, "share reports saved before signing in" answers 409
 * earlier_reports_not_yours and the publisher counts no report as waiting to be shared.
 *
 * The people file is apart from shared-library.json on purpose: an older build rewrites that file
 * with only the fields it knows, so anything kept there would be lost at a downgrade. No older build
 * reads or writes this one. A file this build cannot read fully counts as restricted: it says that
 * someone has used this store, and this build cannot tell who. A file that cannot be read at all for
 * the moment (an I/O error, as antivirus causes on Windows) restricts the store only while that
 * lasts, and nothing is saved because of it (session.cjs): a moment's refusal never decides for good.
 */
const fs = require('node:fs');
const path = require('node:path');
const { writeFileAtomic } = require('../atomic-file.cjs');
const { legacyProfileId, adoptedProfile, UNKNOWN_PROFILE } = require('./legacy-profile.cjs');

const FILE = 'shared-library-people.json';
const VERSION = 1;
/** The most identities the file lists; one more makes the store restricted (rule d). */
const MAX_PEOPLE = 20;
const ENTRY =
  /^(?:github:[1-9][0-9]{0,18}|user:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
/** Why a store became restricted, for a log line (never an identity). */
const REASONS = Object.freeze({
  anotherPerson: 'another_person',
  anotherUser: 'another_user',
  adopted: 'adopted_store',
  tooMany: 'too_many_people',
});

/** A store nobody has signed in with. */
const EMPTY = Object.freeze({
  people: Object.freeze([]),
  restricted: false,
  adoptedFrom: null,
  readable: true,
});

/** The people file's entries of one person: { userId, githubId (null for an email sign-in) }. */
function entriesOf({ userId, githubId = null }) {
  return [
    ...(typeof githubId === 'string' && githubId ? [`github:${githubId}`] : []),
    `user:${String(userId).toLowerCase()}`,
  ];
}

/** A folder id the file may keep: never UNKNOWN_PROFILE, which says only that one is not known. */
const keptProfile = value =>
  adoptedProfile(value) === UNKNOWN_PROFILE ? null : adoptedProfile(value);

/**
 * The people file of storageDir: { people, restricted, adoptedFrom, readable }. No file is a store
 * nobody has signed in with. A file that is not valid version 1 content is restricted (its valid
 * entries kept); one that cannot be read at all (an I/O error, which may pass) says nothing
 * (readable false): the caller decides what that means meanwhile, and never writes over it.
 */
function readPeople(storageDir) {
  let text;
  try {
    text = fs.readFileSync(path.join(storageDir, FILE), 'utf8');
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ENOTDIR') return { ...EMPTY, people: [] };
    return { people: [], restricted: false, adoptedFrom: null, readable: false };
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return { people: [], restricted: true, adoptedFrom: null, readable: true };
  }
  if (!value || typeof value !== 'object' || Array.isArray(value))
    return { people: [], restricted: true, adoptedFrom: null, readable: true };
  const listed = Array.isArray(value.people) ? value.people : [];
  const people = [
    ...new Set(listed.filter(entry => typeof entry === 'string' && ENTRY.test(entry))),
  ];
  const adoptedFrom = keptProfile(value.adoptedFrom);
  const whole =
    value.version === VERSION &&
    Array.isArray(value.people) &&
    people.length === listed.length &&
    people.length <= MAX_PEOPLE &&
    typeof value.restricted === 'boolean' &&
    (value.adoptedFrom === undefined || adoptedFrom !== null);
  return {
    people: people.slice(0, MAX_PEOPLE),
    restricted: !whole || value.restricted === true,
    adoptedFrom,
    readable: true,
  };
}

/**
 * Writes the people file (sync, atomic, 0600). The folder is made (0700) only when createFolder:
 * after the session closed, a late write never creates the storage folder again.
 */
function writePeople(
  storageDir,
  { people, restricted, adoptedFrom = null },
  { createFolder = true } = {},
) {
  if (createFolder) fs.mkdirSync(storageDir, { recursive: true, mode: 0o700 });
  const kept = keptProfile(adoptedFrom);
  const content = {
    version: VERSION,
    people: [...people],
    restricted: restricted === true,
    ...(kept ? { adoptedFrom: kept } : {}),
  };
  writeFileAtomic(path.join(storageDir, FILE), `${JSON.stringify(content, null, 2)}\n`);
}

/**
 * current with entries added, in order, up to MAX_PEOPLE: { people, restricted, adoptedFrom }. An
 * entry that does not fit makes the store restricted (rule d).
 */
function withEntries(current, entries) {
  const people = [...current.people];
  let overflow = false;
  for (const entry of entries) {
    if (people.includes(entry)) continue;
    if (people.length >= MAX_PEOPLE) overflow = true;
    else people.push(entry);
  }
  return {
    people,
    restricted: current.restricted || overflow,
    adoptedFrom: current.adoptedFrom ?? null,
    overflow,
  };
}

/**
 * The store's sharing state after a new sign-in (record: true, which lists the person) or a consent
 * answer (record: false) by person ({ userId, githubId: null for an email sign-in, linkedGitHubId:
 * for an email sign-in, the GitHub account a GitHub sign-in of the same user gave, or null }), and
 * the reasons it became restricted now (empty when it already was, or is not). linkedGitHubId's
 * entry counts as this person's for rule (a) only: it is not listed by this sign-in, and an email
 * sign-in stays one for rule (c).
 *
 *   current     readPeople()'s { people, restricted, adoptedFrom }
 *   otherUsers  user ids the sign-in file shows have used this project here (consent keys of this
 *               host, a saved sign-in being replaced); this person's own id among them is ignored
 *   others      people file entries of another person whose saved sign-in this one replaces, listed
 *               too (before the person) so they are not forgotten with it
 *   adoptedFrom the 18 December folder id this store was adopted from (32 hex), UNKNOWN_PROFILE
 *               (adopted from a folder whose id is not known), or null
 *
 * -> { people, restricted, adoptedFrom (current's, kept as it is), reasons }
 */
function applySharingRule(
  current,
  { person, otherUsers = [], others = [], adoptedFrom = null, record = false },
) {
  const mine = entriesOf(person);
  const linked =
    typeof person.linkedGitHubId === 'string' && ENTRY.test(`github:${person.linkedGitHubId}`)
      ? [`github:${person.linkedGitHubId}`]
      : [];
  const userId = String(person.userId).toLowerCase();
  const githubId = typeof person.githubId === 'string' && person.githubId ? person.githubId : null;
  const reasons = [];
  const listed = withEntries(current, others);
  if (listed.people.some(entry => !mine.includes(entry) && !linked.includes(entry)))
    reasons.push(REASONS.anotherPerson);
  if (otherUsers.some(id => String(id).toLowerCase() !== userId)) reasons.push(REASONS.anotherUser);
  // A wrong guess at the folder id (an Auth0 account that was not GitHub), or an unknown one, can
  // only restrict: no GitHub account's id is UNKNOWN_PROFILE.
  const folder = adoptedProfile(adoptedFrom);
  if (folder && (!githubId || legacyProfileId(githubId) !== folder)) reasons.push(REASONS.adopted);
  const next = record ? withEntries(listed, mine) : listed;
  if (listed.overflow || next.overflow) reasons.push(REASONS.tooMany);
  const restricted = current.restricted || reasons.length > 0;
  return {
    people: next.people,
    restricted,
    adoptedFrom: current.adoptedFrom ?? null,
    reasons: current.restricted ? [] : reasons,
  };
}

module.exports = {
  FILE,
  VERSION,
  MAX_PEOPLE,
  REASONS,
  entriesOf,
  readPeople,
  writePeople,
  withEntries,
  applySharingRule,
};
