'use strict';

/**
 * Where this Workbench publishes to, as publisher.cjs drives library-sync.cjs with it: the members'
 * library of migration 0001, or the organizations of a 0004 project. Reading and delivering are apart:
 * the page reads the one organization that is open, and reports go to every organization they were
 * made for in which the person may write.
 *
 *   createPublishTargets({ session, repository, localLibrary, organizations, organizationRepository })
 *     -> { person(), organization(), reading(), publishing(), find(id), members(ownerId) }
 *
 *   person()        the sign-in (session.pin()) when organizations apply, else null (0001, the email
 *                   code, signed out)
 *   organization()  undefined when organizations do not apply, null while none is open, else the open
 *                   one's target, also for a viewer
 *   reading()       the open organization's target or the 0001 member's, or null
 *   publishing()    the targets that may be published to now: the 0001 member's, or one for each
 *                   organization
 *   find(id)        the one of publishing() whose user.id is id, or null
 *   members(id)     the 0001 library as its member id reads and publishes it: { kind, allows, versions,
 *                   upsert }, also part of the member's target
 *
 * A target is made new at each call and names one person and one place for good, so what runs for it
 * goes there whatever is opened meanwhile:
 *
 *   kind            'member' (0001) or 'organization'
 *   place           'member', or user.id: whom and what a pass's outcome is about
 *   scope, user     what library-sync.cjs files the pass under. It keeps one queue and one list of
 *                   refusals for each user.id, so an organization's user.id is an id of its own for the
 *                   person there (a UUID, since libraryScope takes nothing else); no request carries it
 *   canPublish()    asked anew at each call
 *   hasNews()       whether a pass has anything to publish. Always true on 0001, which compares only
 *                   with what the library holds
 *   manifest(also)  the reports to publish; also is 0001's only
 *   allows(id)      whether report id may go to this target, read from its stamp now
 *   versions(), upsert(scope, owner, report, artifacts)
 *
 * An organization's target has these too:
 *
 *   org, name, stamp ({ project, githubId, org }), repository
 *   context         of every repository call (organization-repository.cjs)
 *   reader          { id, name }: the person as the page knows them, by their GitHub number
 *   isOpen()        whether this person still has this organization open
 */
const crypto = require('node:crypto');
const { SCOPE } = require('./repository.cjs');

const ORGANIZATION = 'org_shared';

/** The user.id of a person's passes to one organization: a UUID made of both. */
function passId(userId, org) {
  const hex = crypto.createHash('sha256').update(`${userId}|${org}`).digest('hex');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    `8${hex.slice(13, 16)}`,
    `8${hex.slice(17, 20)}`,
    hex.slice(20, 32),
  ].join('-');
}

function createPublishTargets({
  session,
  repository,
  localLibrary,
  organizations = null,
  organizationRepository = null,
}) {
  const members = ownerId => ({
    kind: 'member',
    // The manifest lists no stamped report without a stamp to ask for, so there is none to stop.
    allows: () => true,
    versions: () => repository.versions(SCOPE, ownerId),
    upsert: (scope, owner, report, artifacts) => repository.upsert(scope, owner, report, artifacts),
  });

  function member() {
    const person = session.member();
    if (!person) return null;
    return Object.freeze({
      ...members(person.id),
      place: 'member',
      scope: SCOPE,
      user: Object.freeze({
        id: person.id,
        name: person.name,
        displayName: person.name,
        email: person.email,
        company: Object.freeze({ organizationId: ORGANIZATION }),
      }),
      canPublish: () => session.status().active === true && Boolean(session.member()),
      hasNews: () => true,
      manifest(also) {
        const since = session.shareFrom();
        // Unanswered consent shares nothing (canPublish refuses first; this is the second lock).
        if (!Number.isFinite(since)) return { reports: [] };
        return localLibrary.manifest({ since, ...(also && since > 0 ? { also } : {}) });
      },
    });
  }

  function person() {
    const pin = organizations && organizationRepository ? session.pin() : null;
    return pin && session.schema() === '0004' ? pin : null;
  }

  /** The name the page shows for the person: what GitHub has, else their @login. */
  function nameOf(pin) {
    const who = session.status().person;
    return who?.name || (who?.login ? `@${who.login}` : `GitHub account ${pin.githubId}`);
  }

  function targetOf(pin, { id: org, name: title }) {
    const canPublish = () => organizations.mayDeliver(org, pin);
    const stamp = Object.freeze({
      project: organizations.project,
      githubId: pin.githubId,
      org,
    });
    const name = nameOf(pin);
    const context = Object.freeze({
      pin,
      org,
      name: title,
      githubId: pin.githubId,
      userId: pin.userId,
      origin: session.origin(),
      mayPublish: canPublish,
    });
    const id = passId(pin.userId, org);
    return Object.freeze({
      kind: 'organization',
      place: id,
      scope: `org:${org}`,
      user: Object.freeze({
        id,
        name,
        displayName: name,
        email: '',
        company: Object.freeze({ organizationId: org }),
      }),
      canPublish,
      hasNews: () => localLibrary.hasUndelivered(stamp),
      manifest: () => localLibrary.manifest({ stamp }),
      allows(reportId) {
        const own = localLibrary.stampOf(reportId);
        return Boolean(own) && Object.keys(stamp).every(field => own[field] === stamp[field]);
      },
      versions: () => organizationRepository.versions(context),
      upsert: (_scope, _owner, report, artifacts) =>
        organizationRepository.upsert(context, report, artifacts),
      org,
      name: title,
      stamp,
      repository: organizationRepository,
      context,
      reader: Object.freeze({ id: pin.githubId, name }),
      isOpen: () => session.isCurrent(pin) && organizations.active()?.id === org,
    });
  }

  function organization() {
    const pin = person();
    if (!pin) return undefined;
    const open = organizations.active();
    return open && targetOf(pin, open);
  }

  function publishing() {
    const pin = person();
    const all = pin
      ? organizations.memberships(pin).map(entry => targetOf(pin, entry))
      : [member()].filter(Boolean);
    return all.filter(target => target.canPublish());
  }

  return {
    person,
    organization,
    reading: () => organization() || member(),
    publishing,
    find: id => publishing().find(({ user }) => user.id === id) ?? null,
    members,
  };
}

module.exports = { createPublishTargets, passId, ORGANIZATION };
