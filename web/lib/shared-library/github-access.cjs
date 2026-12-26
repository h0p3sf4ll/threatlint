'use strict';

/**
 * Access through a GitHub organization, on a project with migration 0008 and the Edge Function
 * threatlint-github (deploy/supabase/organizations-contract.md §13). The members of the GitHub
 * organization that an organization is linked to get into it without an invitation. Two parts:
 *
 *   createGithubAccessCheck({ session, client, now, log, timings }) -> { state(pin), refused(pin), isDue(pin) }
 *     Has the function look at GitHub before a sync (session.cjs beforeSync()), so that the sync lists
 *     what is true now. The function finds out who asks from their token, and the database records what
 *     GitHub answered: nothing is decided here.
 *     state(pin) is how the last look in this launch went for that sign-in: 'ok', 'unavailable' (GitHub
 *     or the function gave no answer, or not about everything asked), 'absent' (the project has no such
 *     function, or not migration 0008), or null before the first one. The status passes it on as
 *     organization.githubAccess, beside organization.paused, each entry's lasting and paused
 *     (organizations.cjs), and each member's via and paused (organization-members.cjs).
 *     refused(pin) lists why the project let the person in nowhere new although GitHub said yes, as the
 *     last whole look at all links found: 'full' (the organization has no free place), 'limit' (the
 *     project takes in no more new people today), 'invited' (an invitation is there, which a new sign-in
 *     finds; not once the sync lists one). It never says which organization: the person is not in it. So
 *     once a later sync lists an organization they were not in before, which may be that one, there is no
 *     reason until the next whole look finds one.
 *     isDue(pin): a sync ran without a look since the last one, and a look may be made now. So what
 *     that sync said is paused may be so only because nobody asked GitHub.
 *
 *   createGithubAccess({ session, client, organizations, check, log }) -> { read(org),
 *       connect({ organization, githubOrganization, role }), setRole({ organization, role }),
 *       disconnect(org), settle(), close() }
 *     The link of the open organization, for the page (lib/routes/shared-github-access.cjs).
 *
 * The check
 * - It looks at 'all' links for an organization the person may be new in when the sync says so (a
 *   confirmed sign-in, their own refresh), at the first sync of a launch, once an hour, and while the
 *   last answer said that there is more. Otherwise only at 'mine': the organizations they are in.
 * - It never fails and takes at most checkMs, for a token refresh, the call and its retry together.
 *   After that the sync goes on, and an answer that comes later is ignored: the next sync shows it.
 * - After 'unavailable' there is no check for retryMs, after 'absent' for absentMs, unless the person
 *   asks themselves. absentMs is much shorter than the hour that a confirmation lasts, so a function that
 *   is missing for a moment, as while its key is changed, pauses nobody. 'absent' is no failure and is not logged. The sync's answer tells it too, as only a
 *   project with 0008 names the paused memberships.
 *
 * Every call of the second part answers, also after a change:
 *
 *   { organization: { id, name }, available, link, mayChange, app }
 *   available   false: this project has no access through GitHub, so the page shows nothing of it
 *   link        null, or { githubOrganization: { id, login }, defaultRole, linkedBy: { githubId, login },
 *               linkedAt, suspended, refusedSince }. suspended: the Threatlint app is suspended on GitHub,
 *               and nobody is in through it. refusedSince, for administrators: since when GitHub does not let
 *               Threatlint read the members (an IP allow list may be the reason), or null
 *   mayChange   the caller may connect, change the role and disconnect: an administrator who was added
 *               directly (lasting)
 *   app         { name, installUrl } of the Threatlint app on GitHub, only where it is needed: with
 *               mayChange and no link. Null there means that it could not be asked now: try again
 *
 * GitHub numbers are strings, as everywhere on the page. The project's answers are validated: one of
 * another form is 'unavailable', and for the page 503. Refusals are HttpErrors by organizationFailure()
 * (organizations.cjs), or those of refusalOf() below. The text of the function's refusals is not shown.
 *
 * Log lines carry no name, number or token. Never call the second part from inside
 * session.exclusive(): it waits for that queue. The check runs in it, and waits for nothing there.
 */
const { performance } = require('node:perf_hooks');
const { isServiceMissing } = require('../organization-data/integrations.cjs');
const { SupabaseError } = require('./client.cjs');
const { ORG_ID, ROLES, addedByOf, isTime, pausedFrom } = require('./organization-state.cjs');
const { createOrganizationTurns, raisedCode, refusal } = require('./organization-turns.cjs');

const GITHUB_SERVICE = 'threatlint-github';
const GITHUB_UNAVAILABLE = 'github_unavailable';
const TIMINGS = Object.freeze({
  /** The function itself answers within 12 seconds. */
  checkMs: 13_000,
  retryMs: 60_000,
  absentMs: 10 * 60_000,
  /** A sync looks at 'all' links when the last time is longer ago than this. */
  allMs: 60 * 60_000,
  /** What the page waits for the name and address of the app. */
  appMs: 10_000,
});
/** Why the project let the person in nowhere new, although GitHub said yes. */
const REFUSED = new Set(['full', 'limit', 'invited']);
/** As the function and 0008 check the name of a GitHub organization. */
const GITHUB_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const INSTALL_URL =
  /^https:\/\/github\.com\/apps\/[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?\/installations\/new$/;
const APP_NAME = /^[^\p{C}\p{Zl}\p{Zp}]{1,100}$/u;

const objectOf = value =>
  value && typeof value === 'object' && !Array.isArray(value) ? value : null;
const isInvitation = row => row?.accepted === false;
const isCount = value => Number.isSafeInteger(value) && value >= 0;
const reasonOf = error => [error?.kind, error?.code].filter(Boolean).join(' ') || 'error';
const badAnswer = what =>
  new SupabaseError('unavailable', 'bad_answer', `The project answered no ${what}`);

/** Whether the project lacks the function that was called: the Edge Function, its App, or 0008's. */
const isAbsent = error => isServiceMissing(error) || error?.code === 'PGRST202';

// ── The project's answers ───────────────────────────────────────────────────────────────────────

/** The answer of a check, or a SupabaseError for one of another form. */
function checkFrom(answer) {
  const value = objectOf(answer);
  const valid =
    value &&
    [value.joined, value.ended].every(isCount) &&
    [value.complete, value.more, value.throttled].every(each => typeof each === 'boolean') &&
    Array.isArray(value.refused) &&
    value.refused.every(reason => REFUSED.has(reason));
  if (!valid) throw badAnswer('look at GitHub');
  return value;
}

/** { link, mayChange } as the header says, or a SupabaseError for an answer of another form. */
function linkFrom(answer) {
  const value = objectOf(answer);
  if (typeof value?.mayChange !== 'boolean' || value.link === undefined) throw badAnswer('link');
  const { link, mayChange } = value;
  if (link === null) return { link, mayChange };
  const there = objectOf(link?.githubOrganization);
  const valid =
    Number.isSafeInteger(there?.id) &&
    there.id > 0 &&
    GITHUB_NAME.test(String(there.login)) &&
    ROLES.includes(link.defaultRole) &&
    isTime(link.linkedAt) &&
    typeof link.suspended === 'boolean';
  if (!valid) throw badAnswer('link');
  return {
    link: {
      githubOrganization: { id: String(there.id), login: there.login },
      defaultRole: link.defaultRole,
      linkedBy: addedByOf(link.linkedBy),
      linkedAt: link.linkedAt,
      suspended: link.suspended,
      refusedSince: isTime(link.refusedSince) ? link.refusedSince : null,
    },
    mayChange,
  };
}

/** { name, installUrl } of the function's status, or a SupabaseError for an answer of another form. */
function appFrom(answer) {
  const { name, installUrl } = objectOf(objectOf(answer)?.app) || {};
  if (!APP_NAME.test(String(name ?? '')) || !INSTALL_URL.test(String(installUrl)))
    throw badAnswer('GitHub app');
  return { name, installUrl };
}

// ── Before a sync ───────────────────────────────────────────────────────────────────────────────

/** timings is some of TIMINGS, for tests. */
function createGithubAccessCheck({
  session,
  client,
  now = Date.now,
  log = message => console.error(message),
  timings = {},
} = {}) {
  if (typeof session?.beforeSync !== 'function')
    throw new TypeError('The look at GitHub needs the member session');
  if (typeof client?.invoke !== 'function')
    throw new TypeError('The look at GitHub needs a Supabase client');
  const settings = { ...TIMINGS, ...timings };
  /**
   * What this launch knows for one sign-in, or null: { epoch, state, at, allAt, more, refused, skipped,
   * isFresh (refused is from the look before the sync that runs), mine (the ids of the organizations
   * they were in at the last sync, paused or not, or null before one) }.
   */
  let known = null;

  function knownOf(who) {
    if (known?.epoch !== who.epoch)
      known = {
        ...{ epoch: who.epoch, state: null, at: 0, allAt: null, more: false },
        ...{ refused: [], skipped: false, isFresh: false, mine: null },
      };
    return known;
  }
  const knownIf = who => (known && known.epoch === who?.epoch ? known : null);

  /** Whether at is longer ago than ms. A time from the future: the clock was set back. */
  function isOld(at, ms) {
    const age = now() - at;
    return age < 0 || age > ms;
  }

  /** Whether the last look failed so short a while ago that asking again waits. */
  function isWaiting({ state, at }) {
    if (state === 'unavailable') return !isOld(at, settings.retryMs);
    return state === 'absent' && !isOld(at, settings.absentMs);
  }

  /** The function's answer, within checkMs from now whatever takes the time. */
  async function ask(who, scope) {
    const end = performance.now() + settings.checkMs;
    const asked = session.withTokenFor(who, token =>
      client.invoke(
        GITHUB_SERVICE,
        { action: 'check', scope },
        { token, timeout: Math.max(1, end - performance.now()) },
      ),
    );
    let timer;
    const late = new Promise((_, reject) => {
      // Not unref'd: the sync awaits this bound, and finally clears it.
      timer = setTimeout(
        () => reject(new SupabaseError('unavailable', 'timeout', 'GitHub was not asked in time')),
        settings.checkMs,
      );
    });
    try {
      return checkFrom(await Promise.race([asked, late]));
    } finally {
      clearTimeout(timer);
    }
  }

  async function look(who, wanted) {
    const kept = knownOf(who);
    const byPerson = wanted === 'all';
    kept.isFresh = false;
    kept.skipped = wanted === 'none' || (!byPerson && isWaiting(kept));
    if (kept.skipped) return;
    const all = byPerson || kept.more || kept.allAt === null || isOld(kept.allAt, settings.allMs);
    try {
      const { complete, more, throttled, refused } = await ask(who, all ? 'all' : 'mine');
      // Only a look at all links meets a refusal, and one that is not whole says nothing of the rest.
      kept.isFresh = all && !throttled;
      if (kept.isFresh)
        kept.refused =
          complete && !kept.more ? refused : [...new Set([...kept.refused, ...refused])];
      // Until all links were looked at, with every answer, the next sync asks for all of them again.
      if (all && complete && !throttled) Object.assign(kept, { allAt: now(), more });
      kept.state = complete ? 'ok' : 'unavailable';
    } catch (error) {
      if (!session.isCurrent(who)) return;
      kept.state = isAbsent(error) ? 'absent' : 'unavailable';
      if (kept.state === 'unavailable')
        log(`Shared library: the look at GitHub before a sync failed (${reasonOf(error)}).`);
    }
    kept.at = now();
  }

  session.beforeSync(look);
  session.onSynced(({ answer }, who) => {
    if (!answer) return;
    const kept = knownOf(who);
    if (!Array.isArray(answer.paused)) Object.assign(kept, { state: 'absent', at: now() });
    if (!Array.isArray(answer.organizations)) return;
    // The invitation that kept them from joining is in the list now, to be answered there.
    if (answer.organizations.some(isInvitation))
      kept.refused = kept.refused.filter(reason => reason !== 'invited');
    const before = kept.mine;
    const accepted = answer.organizations.filter(row => row?.accepted === true);
    kept.mine = new Set([...accepted, ...pausedFrom(answer.paused)].map(({ id }) => id));
    if (before && !kept.isFresh && accepted.some(({ id }) => !before.has(id))) kept.refused = [];
  });

  return {
    state: who => knownIf(who)?.state ?? null,
    refused: who => [...(knownIf(who)?.refused ?? [])],
    isDue: who => {
      const kept = knownIf(who);
      return Boolean(kept?.skipped) && !isWaiting(kept);
    },
  };
}

// ── The link ────────────────────────────────────────────────────────────────────────────────────

const noAccess = () =>
  refusal(
    'This library is not set up for access through GitHub. The library owner has to do that.',
    409,
    'github_access_off',
  );
const connectedAlready = name =>
  refusal(
    `${name} is connected to a GitHub organization already. Disconnect that one first.`,
    409,
    'already_connected',
  );

/**
 * The refusal for a failed attempt to connect the organization called name, or the error itself when
 * it is one that every call may meet. That the caller may do it was read just before, so 'forbidden' is
 * the function's: GitHub does not show them as an owner. It has one text for every reason.
 */
function refusalOf(error, name) {
  if (isAbsent(error)) return noAccess();
  if (error?.code === GITHUB_UNAVAILABLE)
    return refusal('GitHub could not be asked just now. Try again shortly.', 503, error.code);
  switch (raisedCode(error)) {
    case 'forbidden':
      return refusal(
        'Threatlint could not confirm that you are an owner of this GitHub organization. Check that the name is right and belongs to an organization, not a personal account, that you are one of its owners, and that the Threatlint app is installed there, is not suspended, may read the members and is not kept out by an IP allow list, or GitHub did not answer; try again later.',
        403,
        'not_an_owner',
      );
    case 'conflict':
      if (/^this organization\b/.test(error.message)) return connectedAlready(name);
      return refusal(
        /\buninstalling\b/.test(error.message)
          ? 'This GitHub organization is connected to another Threatlint organization. One of its owners can end that by uninstalling the Threatlint app on GitHub and installing it again.'
          : 'This GitHub organization is connected to another Threatlint organization.',
        409,
        'connected_elsewhere',
      );
    case 'invalid':
      return invalidName();
  }
  return error;
}

const invalidName = () =>
  refusal(
    'Enter the name of a GitHub organization as it is in its address, such as acme-corp.',
    400,
    'invalid_github_organization',
  );

function requireOrganization(org) {
  if (typeof org !== 'string' || !ORG_ID.test(org))
    throw refusal('Choose an organization from the list.', 400, 'invalid_organization');
  return org;
}

function requireRole(role) {
  if (!ROLES.includes(role))
    throw refusal('Choose a role: administrator, analyst or viewer.', 400, 'invalid_role');
  return role;
}

function requireGithubName(value) {
  const name = typeof value === 'string' ? value.trim() : '';
  if (!GITHUB_NAME.test(name)) throw invalidName();
  return name;
}

/** check is createGithubAccessCheck's; the rest as organization-turns.cjs says. */
function createGithubAccess({
  session,
  client,
  organizations,
  check,
  log = message => console.error(message),
  timings = {},
} = {}) {
  const settings = { ...TIMINGS, ...timings };
  const turns = createOrganizationTurns({
    session,
    client,
    organizations,
    what: 'access through GitHub',
    log,
  });

  const read = async turn => linkFrom(await turn.call('threatlint_github_link'));

  /** { app, absent }: the app on GitHub, or null; absent when the project has no such function. */
  async function askApp(who) {
    try {
      const answer = await session.withTokenFor(who, token =>
        client.invoke(GITHUB_SERVICE, { action: 'status' }, { token, timeout: settings.appMs }),
      );
      return { app: appFrom(answer), absent: false };
    } catch (error) {
      const absent = isAbsent(error);
      if (!absent) turns.sayFailed('reading the GitHub app', error);
      return { app: null, absent };
    }
  }

  /**
   * Runs work(turn) in the queue and answers the link it ends with, as the header says. What the page
   * needs from GitHub beside it is asked afterwards, so that no step waits for it.
   */
  async function run(org, step, work) {
    const who = await turns.requirePerson();
    requireOrganization(org);
    const { organization, said } = await turns.run(who, org, { step }, async turn => ({
      organization: { id: turn.open.id, name: turn.open.name },
      said: await work(turn),
    }));
    if (!said) return { organization, available: false, link: null, mayChange: false, app: null };
    const { link, mayChange } = said;
    const { app, absent } =
      mayChange && !link ? await askApp(who) : { app: null, absent: check.state(who) === 'absent' };
    const available = Boolean(link) || !absent;
    return { organization, available, link, mayChange: available && mayChange, app };
  }

  /** The error of a change on a project that has no migration 0008 is a refusal that says so. */
  const orNoAccess = error => {
    throw error?.code === 'PGRST202' ? noAccess() : error;
  };

  /**
   * Connects the open organization to githubOrganization, of which the function has to find the person
   * an owner. role is what its members get.
   */
  async function connect({ organization, githubOrganization, role } = {}) {
    await turns.requirePerson();
    requireOrganization(organization);
    const name = requireGithubName(githubOrganization);
    requireRole(role);
    return run(organization, 'connect', async turn => {
      const before = await read(turn).catch(orNoAccess);
      if (!before.mayChange) {
        // They are in through GitHub, or no administrator any more, which this computer may not know.
        await turn.sync();
        throw organizations.active()?.lasting === false
          ? refusal(
              `Only an administrator who was added to ${turn.open.name} directly can do this.`,
              403,
              'not_lasting',
            )
          : refusal(`Your role in ${turn.open.name} does not allow this.`, 403, 'forbidden');
      }
      if (before.link) throw connectedAlready(turn.open.name);
      const send = async () => {
        try {
          await session.withTokenFor(turn.who, token =>
            client.invoke(
              GITHUB_SERVICE,
              { action: 'connect', organization, githubOrganization: name, role },
              { token },
            ),
          );
        } catch (error) {
          // The function lost an answer too: the database may have made the link all the same.
          throw raisedCode(error) === 'unavailable'
            ? new SupabaseError('unavailable', GITHUB_UNAVAILABLE, 'GitHub was not asked')
            : error;
        }
      };
      const shown = ({ link }) =>
        link?.githubOrganization.login.toLowerCase() === name.toLowerCase();
      return turn.change({ send, read: () => read(turn), shown }).catch(error => {
        throw refusalOf(error, turn.open.name);
      });
    });
  }

  /** The role of who joins from now on. */
  async function setRole({ organization, role } = {}) {
    await turns.requirePerson();
    requireOrganization(organization);
    requireRole(role);
    return run(organization, 'github-role', turn =>
      turn
        .change({
          send: () => turn.call('threatlint_set_github_role', { p_role: role }),
          read: () => read(turn),
          shown: ({ link }) => link?.defaultRole === role,
        })
        .catch(orNoAccess),
    );
  }

  /** Ends the link, and with it the membership of everybody who is in only through it. */
  const disconnect = organization =>
    run(organization, 'disconnect', turn =>
      turn
        .change({
          send: () => turn.call('threatlint_unlink_github'),
          read: () => read(turn),
          shown: ({ link }) => link === null,
        })
        .catch(orNoAccess),
    );

  return {
    read: organization =>
      run(organization, 'github-access', turn =>
        read(turn).catch(error => {
          if (error?.code === 'PGRST202') return null;
          throw error;
        }),
      ),
    connect,
    setRole,
    disconnect,
    settle: turns.settle,
    close: turns.close,
  };
}

module.exports = { createGithubAccessCheck, createGithubAccess, GITHUB_ACCESS_TIMINGS: TIMINGS };
