'use strict';

/**
 * The people of the open organization of a 0004 project (deploy/supabase/organizations-contract.md
 * §6): who is in it, and what an administrator does there: find a GitHub account, add it, invite a
 * username, take an invitation back, change a role, remove someone. organizations.cjs holds the
 * person's own organizations and steps; the sign-in and its queue are session.cjs.
 *
 *   list(org)                               any member
 *   find({ organization, login })           -> { result, account? } (lib/github-lookup.cjs)
 *   add({ organization, login, githubId, role })   pins the account that find() showed for login
 *   invite({ organization, login, role })   an invitation for whoever signs in with that username
 *   revoke({ organization, invitation })    an open invitation, or one bound but not accepted yet
 *   setRole({ organization, member, role }), remove({ organization, member })
 *   settle(), close()
 *
 * All but find() answer the members answer, read again after a change:
 *
 *   { organization: { id, name }, role, members: [member], invitations?: [invitation], notice? }
 *   member      { githubId, login, name, role, via, invitation, addedBy, addedAt, accepted, paused, you }
 *   invitation  { id, login, role, invitedBy, createdAt, expiresAt }
 *
 * role is the caller's own as the project has it now, which may be newer than the status's.
 * invitations is there for an administrator only. GitHub numbers are strings; addedBy and invitedBy
 * are { githubId, login } or null. A member who has not accepted has githubId and name null: the
 * project does not tell whose account it is, and login is what the administrator chose then. via is
 * 'github_account', 'email_invitation', 'github_login', 'creator', 'github_organization' (a member of
 * the linked GitHub organization, github-access.cjs) or null. Adding such a member makes the membership
 * a lasting one with the chosen role, accepted already. paused is true for one whom GitHub does not
 * confirm now, so that they have no access; null when that is not told: to anyone but an administrator.
 *
 * Every call names its organization and is refused 409 organization_changed unless that one is open
 * here. It runs in the session's queue, so nothing is switched under it. Refusals are HttpErrors by
 * organizationFailure() (organizations.cjs). This computer's record grants nothing: whether the
 * caller is an administrator is what the project says in the same call, also before a username is
 * sent to GitHub. organization-turns.cjs says what a refusal of the role or of the membership does.
 *
 * The account that is added is the one the administrator saw: find() keeps what it answered (for one
 * sign-in and one organization, at most 20, for 10 minutes), and add() takes the account from there.
 * The githubId of the page only says which account it showed: when it is not the one kept (another
 * page looked the username up again), or nothing is kept, 409 find_first.
 *
 * A change names the member by { githubId }, which must be shown in the list, or by { login } for a
 * person added by number who has not accepted. The project hides that number and changes any member
 * with the number it is given, and the username may have moved to another account since. So:
 *   1. exactly one member waits under that login, added by number (one with an invitation is revoked);
 *   2. the number is the one this administrator pinned in this launch, if the row is still that very
 *      one (who added it and when), and else what GitHub says now. The list is read again after GitHub
 *      was asked, and has to show that same row;
 *   3. it belongs to nobody whose number that list shows;
 *   4. the list is read again, and notice says when another entry changed, or this one did not.
 * Any doubt is 409 account_not_confirmed. One gap is left: the number may be that of another person
 * who has not accepted. Then their entry changes, and step 4 shows it; should they accept in the one
 * round trip between step 3 and the change, it reaches them as a member. Only a membership id in the
 * contract can close that.
 *
 * notice also names who lost their place with an administrator who was demoted or removed: the project
 * ends what that one had added or invited and nobody had accepted.
 *
 * An answer that never came may still have had its effect. Every change therefore reads the list
 * first, and counts as made without an answer only when the list after it shows what was wanted: an
 * entry or invitation that was not there before, the member with the role, or no entry any more,
 * where its person did not just accept (a membership keeps when and by whom it was added). Else it is
 * 503, as is a call that PostgreSQL gave up: that one had no effect. A change that was made while the
 * list could not be read again is 503 list_not_read, so nobody takes it for one that failed.
 *
 * Nothing here is saved, and log lines carry no username, number or token. Never call a function of
 * this module from inside session.exclusive(): each waits for that queue.
 */
const { line } = require('../data/library-model.cjs');
const { SupabaseError } = require('./client.cjs');
const { LOGIN, GITHUB_ID } = require('./github-sign-in.cjs');
const { ORG_ID, ROLES } = require('./organization-state.cjs');
const {
  createOrganizationTurns,
  raisedCode,
  refusal,
  signedOut,
} = require('./organization-turns.cjs');

const FOUND_MS = 10 * 60_000;
const MAX_FOUND = 20;
/** Accounts this administrator pinned in this launch, for changing them before they accept. */
const MAX_ADDED = 200;
const NAME_CHARS = 80;
const NAMED_IN_NOTICE = 3;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** How a membership came about; the first two are pins, of an account number. */
const PINS = new Set(['github_account', 'email_invitation']);
const VIAS = new Set([...PINS, 'github_login', 'creator', 'github_organization']);
// ── The project's rows ──────────────────────────────────────────────────────────────────────────

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : null;
const nameOf = value =>
  (typeof value === 'string' && line(value.replace(/\p{Cf}/gu, ''), NAME_CHARS)) || null;
const timeOf = value =>
  typeof value === 'string' && value.length <= 40 && !isNaN(Date.parse(value)) ? value : null;
const uuidOf = value => (typeof value === 'string' && UUID.test(value) ? value : null);
/** A JSON number past the safe integers has lost its last digits: it names someone else. */
const numberOf = value => (Number.isSafeInteger(value) && value > 0 ? String(value) : null);

function loginOf(value) {
  const login = typeof value === 'string' ? value.toLowerCase() : '';
  return LOGIN.test(login) ? login : null;
}

function personOf(value) {
  const githubId = numberOf(objectOf(value)?.githubId);
  return githubId && { githubId, login: loginOf(value.login) };
}

/** A member as the header says, or null for a row without a valid role or acceptance. */
function memberFrom(row, own) {
  const value = objectOf(row);
  if (!value || !ROLES.includes(value.role) || typeof value.accepted !== 'boolean') return null;
  const githubId = value.accepted ? numberOf(value.githubId) : null;
  return {
    githubId,
    login: loginOf(value.login),
    name: nameOf(value.name),
    role: value.role,
    via: VIAS.has(value.via) ? value.via : null,
    invitation: value.accepted ? null : uuidOf(value.invitation),
    addedBy: personOf(value.addedBy),
    addedAt: timeOf(value.addedAt),
    accepted: value.accepted,
    paused: typeof value.paused === 'boolean' ? value.paused : null,
    you: githubId !== null && githubId === own,
  };
}

function invitationFrom(row) {
  const value = objectOf(row);
  const id = uuidOf(value?.id);
  const login = loginOf(value?.login);
  if (!id || !login || !ROLES.includes(value.role)) return null;
  return {
    id,
    login,
    role: value.role,
    invitedBy: personOf(value.invitedBy),
    createdAt: timeOf(value.createdAt),
    expiresAt: timeOf(value.expiresAt),
  };
}

/** The members who wait under login and were added by number: { login } names one of these. */
const pinsOf = (list, login) =>
  list.members.filter(
    row => !row.accepted && row.login === login && PINS.has(row.via) && !row.invitation,
  );

/** Whether two rows are one membership: accepting it changes neither when nor by whom it was added. */
const sameEntry = (a, b) =>
  a.addedAt !== null && a.addedAt === b.addedAt && a.addedBy?.githubId === b.addedBy?.githubId;

/** The accepted members of the list after whose entry the list before does not show. */
const newcomers = (before, after) =>
  after.members.filter(item => item.accepted && !before.members.some(row => sameEntry(row, item)));

/**
 * What the waiting entry row of the list before is in the list after. A new role is a new grant, with
 * another addedAt: when the entry itself is gone, these are all that it may have become.
 */
function entriesOf(row, before, after) {
  const same = after.members.filter(item => sameEntry(item, row));
  return same.length ? same : [...pinsOf(after, row.login), ...newcomers(before, after)];
}

/** Every invitation nobody has accepted: { id, login }, the open ones and those bound to a person. */
const invitedIn = ({ members, invitations }) => [
  ...invitations.map(({ id, login }) => ({ id, login })),
  ...members.filter(row => row.invitation).map(row => ({ id: row.invitation, login: row.login })),
];

// ── What the page sends ─────────────────────────────────────────────────────────────────────────

function requireOrganization(org) {
  if (typeof org !== 'string' || !ORG_ID.test(org))
    throw refusal('Choose an organization from the list.', 400, 'invalid_organization');
  return org;
}

/** The username typed, lower-case; one @ before it is how people write it. */
function requireLogin(value) {
  const typed = typeof value === 'string' ? value.trim().replace(/^@/, '') : '';
  const login = loginOf(typed);
  if (login) return login;
  throw refusal(
    typed.includes('@')
      ? 'Use a GitHub username here. Invitations by email are sent from the Threatlint web app.'
      : 'Enter a GitHub username, such as octocat.',
    400,
    'invalid_login',
  );
}

function requireRole(role) {
  if (!ROLES.includes(role))
    throw refusal('Choose a role: administrator, analyst or viewer.', 400, 'invalid_role');
  return role;
}

function requireInvitation(id) {
  if (!uuidOf(id)) throw refusal('Choose an invitation from the list.', 400, 'invalid_invitation');
  return id.toLowerCase();
}

/** { githubId } or { login }, and not both. */
function requireMember(value) {
  const { githubId, login } = objectOf(value) || {};
  if (login === undefined && typeof githubId === 'string' && GITHUB_ID.test(githubId))
    return { githubId, login: null };
  if (githubId === undefined && typeof login === 'string' && loginOf(login))
    return { githubId: null, login: loginOf(login) };
  throw refusal('Choose a person from the list.', 400, 'invalid_member');
}

const noLongerThere = () =>
  refusal('That is no longer there. The list has been updated.', 404, 'not_found');

const notConfirmed = login =>
  refusal(
    `Threatlint could not confirm which account @${login} is now. Try again later, or ask them to decline.`,
    409,
    'account_not_confirmed',
  );

// ── Step 4 ──────────────────────────────────────────────────────────────────────────────────────

/** Who some entries are about, for a sentence. */
function peopleIn(rows) {
  const names = rows.slice(0, NAMED_IN_NOTICE).map(row => (row.login ? `@${row.login}` : row.name));
  const more = rows.length - names.length;
  return [...names.map(name => name || 'someone'), ...(more ? [`${more} more`] : [])].join(', ');
}

/** The members of the list before, without the entry row, that the list after shows otherwise or not. */
function othersChanged(row, before, after) {
  const left = after.members.map(item => JSON.stringify(item));
  return before.members.filter(item => {
    if (item === row) return false;
    const at = left.indexOf(JSON.stringify(item));
    if (at >= 0) left.splice(at, 1);
    return at < 0;
  });
}

/**
 * What to say after a change of the entry row, named by login, when others changed too, or it did not;
 * else null. done: the entry is as it was asked to be.
 */
function noticeOf({ row, others, done, verb }) {
  if (done)
    return others.length
      ? `@${row.login} was ${verb}, but another entry changed as well: ${peopleIn(others)}. Check the list.`
      : null;
  return others.length
    ? `@${row.login} was not ${verb}. That username may belong to another GitHub account now, and another entry changed instead: ${peopleIn(others)}. Check the list.`
    : `The list does not show that @${row.login} was ${verb}. Check the list.`;
}

/** What to say when what the administrator row had added or invited ended with their role; else null. */
function endedNotice(row, before, after) {
  if (row.role !== 'administrator') return null;
  const stays = item =>
    [...after.members, ...(after.invitations || [])].some(now => now.login === item.login) ||
    after.members.some(now => sameEntry(now, item));
  const ended = [
    ...before.members.filter(item => !item.accepted && item.addedBy?.githubId === row.githubId),
    ...before.invitations.filter(item => item.invitedBy?.githubId === row.githubId),
  ].filter(item => !stays(item));
  return ended.length
    ? `What an administrator added or invited, and nobody has accepted, ends with their role. These ended as well: ${peopleIn(ended)}.`
    : null;
}

/**
 * session is createSharedSession's, client its Supabase client, organizations createOrganizations'
 * (active(), lostAccess() and pausedRefusal()), and lookup createGitHubLookup's.
 */
function createOrganizationMembers({
  session,
  client,
  organizations,
  lookup,
  now = Date.now,
  log = message => console.error(message),
} = {}) {
  if (typeof session?.exclusive !== 'function')
    throw new TypeError('The members need the member session');
  if (typeof client?.rpc !== 'function') throw new TypeError('The members need a Supabase client');
  if (typeof organizations?.lostAccess !== 'function')
    throw new TypeError('The members need the organizations');
  if (typeof lookup?.find !== 'function') throw new TypeError('The members need the GitHub lookup');
  const turns = createOrganizationTurns({ session, client, organizations, what: 'members', log });
  const { requirePerson } = turns;
  /** What this sign-in found and added: { epoch, org, found, added }, or null. */
  let memory = null;

  // ── What is remembered ────────────────────────────────────────────────────────────────────────

  function memoryOf(who, org) {
    if (memory?.epoch !== who.epoch)
      memory = { epoch: who.epoch, org, found: new Map(), added: new Map() };
    if (memory.org !== org) Object.assign(memory, { org, found: new Map() });
    return memory;
  }

  /** map with value under key as its newest, and without its oldest past max. */
  function keep(map, key, value, max) {
    map.delete(key);
    map.set(key, value);
    if (map.size > max) map.delete(map.keys().next().value);
  }

  /** The account find() showed for login a short while ago, if it is the one with githubId; or null. */
  function shownAccount({ who, org }, login, githubId) {
    const kept = memoryOf(who, org).found.get(login);
    const age = kept ? now() - kept.at : -1;
    // A time from the future: the clock was set back.
    const fresh = age >= 0 && age < FOUND_MS;
    return fresh && kept.account.githubId === githubId ? kept.account : null;
  }

  const addedKey = (org, login) => `${org}|${login}`;

  /** Remembers that the entry of login added at addedAt is the account githubId; null: forgets it. */
  function rememberAdded({ who, org }, login, githubId, addedAt) {
    const { added } = memoryOf(who, org);
    const key = addedKey(org, login);
    if (githubId && addedAt) keep(added, key, { githubId, addedAt }, MAX_ADDED);
    else added.delete(key);
  }

  /** The number this administrator pinned for the entry row, if it is still the one they made. */
  function addedNumber({ who, org }, row) {
    const kept = memoryOf(who, org).added.get(addedKey(org, row.login));
    const same = kept && kept.addedAt === row.addedAt && row.addedBy?.githubId === who.githubId;
    return same ? kept.githubId : null;
  }

  // ── One call of the page ──────────────────────────────────────────────────────────────────────

  /** The members and, for an administrator, the invitations of org as the project has them now. */
  async function readList(call, { who, open }) {
    const answer = await call('threatlint_members');
    if (!Array.isArray(answer?.members))
      throw new SupabaseError('unavailable', 'bad_answer', 'The project listed no members');
    const members = answer.members.map(row => memberFrom(row, who.githubId)).filter(Boolean);
    const invitations = Array.isArray(answer.invitations)
      ? answer.invitations.map(invitationFrom).filter(Boolean)
      : null;
    const role = members.find(row => row.you)?.role;
    return { role: role ?? (invitations ? 'administrator' : open.role), members, invitations };
  }

  /**
   * organization-turns.cjs run(), whose turn here also has list(), and administered(): the list,
   * refused forbidden when the project does not show the caller as an administrator.
   */
  const run = (who, org, about, work) =>
    turns.run(who, org, about, turn => {
      const list = () => readList(turn.call, turn);
      const administered = async () => {
        const answer = await list();
        if (!answer.invitations)
          throw new SupabaseError('forbidden', 'forbidden', 'Not an administrator');
        return answer;
      };
      return work({ ...turn, list, administered });
    });

  const change = (turn, { send, shown, own }) => turn.change({ send, read: turn.list, shown, own });

  const answerOf = ({ open }, { role, members, invitations }, notice = null) => ({
    organization: { id: open.id, name: open.name },
    role,
    members,
    ...(invitations ? { invitations } : {}),
    ...(notice ? { notice } : {}),
  });

  // ── The calls ─────────────────────────────────────────────────────────────────────────────────

  async function list(organization) {
    const who = await requirePerson();
    const org = requireOrganization(organization);
    return run(who, org, { step: 'members' }, async turn => answerOf(turn, await turn.list()));
  }

  /** The username goes to GitHub only once the project has shown the caller as an administrator. */
  async function find({ organization, login: typed } = {}) {
    const who = await requirePerson();
    const org = requireOrganization(organization);
    const login = requireLogin(typed);
    return run(who, org, { step: 'find', login }, async turn => {
      await turn.administered();
      const { result, account } = await lookup.find(login);
      if (!session.isCurrent(who)) throw signedOut();
      const { found } = memoryOf(who, org);
      if (result !== 'found') {
        found.delete(login);
        return { result };
      }
      keep(found, login, { account, at: now() }, MAX_FOUND);
      return { result, account: { ...account } };
    });
  }

  async function add({ organization, login: typed, githubId, role } = {}) {
    const who = await requirePerson();
    const org = requireOrganization(organization);
    const login = requireLogin(typed);
    requireRole(role);
    return run(who, org, { step: 'add', login }, async turn => {
      const before = await turn.administered();
      const account = shownAccount(turn, login, githubId);
      if (!account)
        throw refusal(`Find @${login} on GitHub first, then add them.`, 409, 'find_first');
      const after = await change(turn, {
        send: async () => {
          const row = await turn.call('threatlint_add_member', {
            p_github_id: Number(account.githubId),
            p_login: login,
            p_name: account.name,
            p_role: role,
          });
          if (row?.accepted !== true)
            rememberAdded(turn, login, account.githubId, timeOf(row?.addedAt));
          memoryOf(who, org).found.delete(login);
        },
        shown: list =>
          [
            ...pinsOf(list, login),
            // Already in through GitHub: a lasting member now, without a wait.
            ...list.members.filter(row => row.accepted && row.githubId === account.githubId),
          ].some(
            row =>
              row.role === role &&
              row.addedBy?.githubId === who.githubId &&
              !before.members.some(item => sameEntry(item, row)),
          ),
      });
      return answerOf(turn, after);
    });
  }

  async function invite({ organization, login: typed, role } = {}) {
    const who = await requirePerson();
    const org = requireOrganization(organization);
    const login = requireLogin(typed);
    requireRole(role);
    return run(who, org, { step: 'invite', login }, async turn => {
      const before = await turn.administered();
      const after = await change(turn, {
        send: () => turn.call('threatlint_invite', { p_login: login, p_role: role }),
        shown: ({ invitations }) =>
          (invitations || []).some(
            row =>
              row.login === login &&
              row.role === role &&
              row.invitedBy?.githubId === who.githubId &&
              !before.invitations.some(item => item.id === row.id),
          ),
      });
      return answerOf(turn, after);
    });
  }

  async function revoke({ organization, invitation } = {}) {
    const who = await requirePerson();
    const org = requireOrganization(organization);
    const id = requireInvitation(invitation);
    return run(who, org, { step: 'revoke' }, async turn => {
      const before = await turn.administered();
      const invited = invitedIn(before);
      const entry = invited.find(row => row.id === id);
      if (!entry) throw noLongerThere();
      const others = {
        ids: new Set(invited.map(row => row.id).filter(other => other !== id)),
        members: before.members.filter(row => row.invitation !== id),
      };
      const after = await change(turn, {
        send: () => turn.call('threatlint_revoke_invitation', { p_invitation: id }),
        // Gone, not replaced by another one, and not because the person accepted it.
        shown: list =>
          Boolean(list.invitations) &&
          !invitedIn(list).some(row => row.login === entry.login && !others.ids.has(row.id)) &&
          !newcomers(others, list).length,
      });
      return answerOf(turn, after);
    });
  }

  /** The one entry that waits under login and was added by number: step 1. */
  function waitingEntry(list, login) {
    const waiting = pinsOf(list, login);
    if (waiting.length !== 1) throw notConfirmed(login);
    return waiting[0];
  }

  /**
   * Steps 1 to 3: { before, row, githubId, asked }, the entry row that target names in the list
   * before, its account number, and whether that is what GitHub said now.
   */
  async function identify(turn, target) {
    let before = await turn.administered();
    if (target.githubId) {
      const row = before.members.find(item => item.githubId === target.githubId);
      if (row) return { before, row, githubId: row.githubId, asked: false };
      throw noLongerThere();
    }
    const { login } = target;
    let row = waitingEntry(before, login);
    let githubId = addedNumber(turn, row);
    const asked = !githubId;
    if (asked) {
      githubId = (await lookup.find(login)).account?.githubId;
      if (!githubId) throw notConfirmed(login);
      // GitHub may take seconds, and whoever accepted meanwhile shows their number only now.
      before = await turn.administered();
      const again = waitingEntry(before, login);
      if (!sameEntry(again, row)) throw notConfirmed(login);
      row = again;
    }
    if (before.members.some(item => item.githubId === githubId)) throw notConfirmed(login);
    return { before, row, githubId, asked };
  }

  /**
   * Changes the member that target names: send(number) at the project; shown({ list, before, row,
   * githubId }) whether list shows the entry row as wanted. verb says in a notice what happened to it.
   */
  async function changeMember(turn, target, { send, shown, verb }) {
    const { before, row, githubId, asked } = await identify(turn, target);
    const isDone = list => shown({ list, before, row, githubId });
    const others = list => othersChanged(row, before, list);
    const after = await change(turn, {
      send: () =>
        send(Number(githubId)).catch(error => {
          if (target.login && raisedCode(error) === 'not_found') throw notConfirmed(target.login);
          throw error;
        }),
      // GitHub's number may have reached another entry: the notice tells that also without an answer.
      shown: list => isDone(list) || (asked && others(list).length > 0),
      own: row.you,
    });
    if (!target.login) return answerOf(turn, after, endedNotice(row, before, after));
    const done = isDone(after);
    // A new role is a new grant: the entry has another addedAt now.
    const [entry] = pinsOf(after, target.login);
    rememberAdded(turn, target.login, done && entry ? githubId : null, entry?.addedAt);
    return answerOf(turn, after, noticeOf({ row, others: others(after), done, verb }));
  }

  async function setRole({ organization, member, role } = {}) {
    const who = await requirePerson();
    const org = requireOrganization(organization);
    const target = requireMember(member);
    requireRole(role);
    return run(who, org, { step: 'role', login: target.login }, turn =>
      changeMember(turn, target, {
        verb: 'changed',
        send: number => turn.call('threatlint_set_role', { p_github_id: number, p_role: role }),
        // On someone who still waits it is a new grant, made now; they may also have just accepted.
        shown: ({ list, before, row, githubId }) =>
          row.accepted
            ? list.members.some(item => item.githubId === githubId && item.role === role)
            : entriesOf(row, before, list).some(
                item =>
                  item.role === role &&
                  (item.accepted ? item.githubId === githubId : item.addedAt !== row.addedAt),
              ),
      }),
    );
  }

  async function remove({ organization, member } = {}) {
    const who = await requirePerson();
    const org = requireOrganization(organization);
    const target = requireMember(member);
    return run(who, org, { step: 'remove', login: target.login }, turn => {
      if (target.githubId === who.githubId)
        throw refusal(`Use Leave ${turn.open.name} instead.`, 409, 'use_leave');
      return changeMember(turn, target, {
        verb: 'removed',
        send: number => turn.call('threatlint_remove_member', { p_github_id: number }),
        shown: ({ list, before, row, githubId }) =>
          row.accepted
            ? !list.members.some(item => item.githubId === githubId)
            : !entriesOf(row, before, list).length,
      });
    });
  }

  // ── Life ──────────────────────────────────────────────────────────────────────────────────────

  // What one person found is dropped as soon as they are signed out or replaced.
  session.onPerson(() => {
    memory = null;
  });

  /** No further call. One already running goes on: settle() waits for it. */
  function close() {
    turns.close();
    memory = null;
  }

  return { list, find, add, invite, revoke, setRole, remove, settle: turns.settle, close };
}

module.exports = { createOrganizationMembers };
