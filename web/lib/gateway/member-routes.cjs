'use strict';

const express = require('express');
const { clearCookie } = require('../web-auth.cjs');
const { permittedSubject, recordedSubject } = require('../auth0-config.cjs');
const { unavailable } = require('../auth0-management.cjs');

/**
 * The company member routes, registered after the gateway's session and RBAC gate: GET /api/access,
 * GET /api/access/candidates, POST /api/access/members and DELETE /api/access/members/:subject.
 * rbac.requiredPermission grants every GET "read", so an administrator-only GET must check
 * permissions.manageMembers in its handler, as /api/access/candidates does; other methods under
 * /api/access/ need manageMembers at the gate. createWebApp registers these routes right after that
 * gate and before the management routes.
 *
 * A role change or a member removal is answered only once saved(inEffect) resolves, that is once the
 * database has the gateway records it changed (web-server.cjs); otherwise the answer is its 503, while
 * the change stays in effect on this gateway. An administrator who removes themselves is signed out
 * by it, so that answer is a success either way, with saved: false and the warning when the database
 * has not confirmed it, as a sign-out is. A new member's role is saved before Auth0 makes them a
 * member, so a member is never added whose least-privilege role a restart could lose.
 *
 * Taking review away from a member (removing them, or making them a viewer) also stops their Workbench through
 * workers.stopProfile: review sets, imports and jobs they started would otherwise run on for hours with the
 * company's saved connections, and a busy worker is never evicted. The stop comes before the save, so a
 * database that does not confirm the change (its 503) never leaves that Workbench running.
 */
function registerMemberRoutes(
  app,
  {
    access,
    auth,
    organizations,
    workers,
    limit,
    expireTunnels,
    forgetMemberships,
    saved = async () => null,
    tenantOrigin,
    secure,
  },
) {
  const ROLE_CHANGED = 'The role change is in effect on this gateway.';
  /** Whether a company profile may review; a removed member, or a role store that cannot be read, may not. */
  function reviews(profileId, company) {
    try {
      return access.permissionsFor({ id: profileId, company }).permissions.review === true;
    } catch {
      return false;
    }
  }
  /** The company profile of a federated identity, if it ever signed in there. */
  function profileOf(subject, company) {
    return auth.profile({
      issuer: `${tenantOrigin}/`,
      subject,
      organizationId: company.organizationId,
    })?.id;
  }
  /** After a role change and its socket sweep: stops the member's Workbench if the change took review away. */
  async function stopIfReviewTaken(profileId, company, before) {
    if (before && !reviews(profileId, company)) await workers.stopProfile(profileId);
  }
  async function memberAccess(actor) {
    if (!actor.company || !access.permissionsFor(actor).permissions.manageMembers)
      return access.access(actor);
    if (!organizations.available) throw unavailable();
    const members = await organizations.management.listMembers(actor.company.organizationId);
    const actorIdentity = auth.identity(actor.id);
    if (!actorIdentity || !members.some(member => member.user_id === actorIdentity.subject)) {
      if (actorIdentity)
        auth.revoke({ ...actorIdentity, organizationId: actor.company.organizationId });
      await expireTunnels();
      throw Object.assign(new Error('Your company membership changed. Sign in again.'), {
        status: 401,
      });
    }
    return access.mergeMembers(actor, members, {
      issuer: `${tenantOrigin}/`,
      profileForIdentity: identity => auth.profile(identity),
    });
  }
  app.get('/api/access', async (req, res, next) => {
    try {
      res.json(await memberAccess(req.threatlintSession.user));
    } catch (error) {
      next(error);
    }
  });
  app.get('/api/access/candidates', async (req, res, next) => {
    try {
      const actor = req.threatlintSession.user;
      if (!actor.company || !access.permissionsFor(actor).permissions.manageMembers)
        return res
          .status(403)
          .json({ error: 'Only company administrators can find existing users' });
      if (!organizations.available) throw unavailable();
      const email = req.query.email;
      if (
        Object.keys(req.query).some(key => key !== 'email') ||
        typeof email !== 'string' ||
        email.length > 254 ||
        !/^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/.test(email)
      )
        return res.status(400).json({ error: 'Enter an exact email address' });
      if (!limit(req, 'member-search', actor.id))
        return res
          .set('Retry-After', '900')
          .status(429)
          .json({ error: 'Too many member searches. Try again later.' });
      const values = await organizations.management.usersByEmail(email);
      if (!Array.isArray(values) || values.length > 100) throw unavailable();
      const users = values
        .filter(
          value =>
            permittedSubject(value?.user_id) &&
            typeof value.email === 'string' &&
            value.email.toLowerCase() === email.toLowerCase(),
        )
        .map(value => ({
          subject: value.user_id,
          email: value.email,
          displayName: String(value.name || value.nickname || value.user_id)
            .replace(/[\x00-\x1f\x7f]/g, ' ')
            .slice(0, 80),
          provider: value.user_id.split('|')[0],
        }));
      res.json({ users });
    } catch (error) {
      next(error);
    }
  });
  app.post('/api/access/members', express.json({ limit: '8kb' }), async (req, res, next) => {
    try {
      const actor = req.threatlintSession.user;
      // Legacy observed-profile updates remain available when Management has not been configured.
      if (!organizations.available && req.body?.userId) {
        const before = reviews(req.body.userId, actor.company);
        const current = access.update(actor, req.body);
        await expireTunnels();
        await stopIfReviewTaken(req.body.userId, actor.company, before);
        await saved(ROLE_CHANGED);
        return res.json(current);
      }
      if (!actor.company || !access.permissionsFor(actor).permissions.manageMembers)
        return res.status(403).json({ error: 'Only company administrators can manage members' });
      if (!organizations.available) throw unavailable();
      await organizations.serialize(async () => {
        const current = await memberAccess(actor);
        const profileId = req.body?.userId
          ? req.body.userId
          : permittedSubject(req.body?.subject)
            ? profileOf(req.body.subject, actor.company)
            : undefined;
        const before = !!profileId && reviews(profileId, actor.company);
        if (req.body?.userId) access.update(actor, req.body);
        else {
          if (
            !req.body ||
            Object.keys(req.body).some(key => !['subject', 'role'].includes(key)) ||
            !permittedSubject(req.body.subject)
          )
            throw Object.assign(
              new Error('Choose an existing federated user ID and a valid role'),
              { status: 400 },
            );
          const remote = await organizations.management.getUser(req.body.subject);
          if (!remote || remote.user_id !== req.body.subject)
            throw Object.assign(new Error('Existing user not found'), { status: 404 });
          // Validate the local assignment before the external membership change.
          if (!['administrator', 'analyst', 'viewer'].includes(req.body.role))
            throw Object.assign(new Error('Choose a valid role'), { status: 400 });
          if (current.members.some(member => member.subject === req.body.subject))
            access.updateIdentity(actor, {
              issuer: `${tenantOrigin}/`,
              subject: req.body.subject,
              role: req.body.role,
            });
          else {
            access.assignIdentity(actor, {
              issuer: `${tenantOrigin}/`,
              subject: req.body.subject,
              role: req.body.role,
              displayName: String(remote.name || remote.nickname || remote.user_id).slice(0, 80),
              email: typeof remote.email === 'string' ? remote.email.slice(0, 254) : '',
            });
            // Persist the intended least-privilege assignment before membership can become effective.
            await saved('').catch(error => {
              throw Object.assign(
                new Error(
                  'The member was not added: the database did not confirm their role in time. Try again in a few seconds.',
                  { cause: error },
                ),
                { status: 503, code: 'database_unavailable', retryAfter: 5 },
              );
            });
            await organizations.management.addMember(
              actor.company.organizationId,
              req.body.subject,
            );
          }
        }
        forgetMemberships();
        await expireTunnels();
        await stopIfReviewTaken(profileId, actor.company, before);
        await saved(ROLE_CHANGED);
        res.json(await memberAccess(actor));
      });
    } catch (error) {
      next(error);
    }
  });
  app.delete('/api/access/members/:subject', async (req, res, next) => {
    try {
      const actor = req.threatlintSession.user;
      if (!actor.company || !access.permissionsFor(actor).permissions.manageMembers)
        return res.status(403).json({ error: 'Only company administrators can manage members' });
      if (!organizations.available) throw unavailable();
      // A member from a retired sign-in provider can still be removed.
      if (!recordedSubject(req.params.subject))
        return res.status(400).json({ error: 'Choose an existing federated user ID' });
      await organizations.serialize(async () => {
        const current = await memberAccess(actor),
          target = { issuer: `${tenantOrigin}/`, subject: req.params.subject };
        if (!current.members.some(member => member.subject === target.subject))
          return res.status(404).json({ error: 'Company member not found' });
        access.assertRemovable(actor, target);
        // Revoke locally before making the network request; an ambiguous removal can never retain a live cookie.
        auth.revoke({ ...target, organizationId: actor.company.organizationId });
        access.removeIdentity(actor, target);
        await expireTunnels();
        // Their Workbench stops before the network request too, so an ambiguous removal leaves nothing running.
        const removedProfile = profileOf(target.subject, actor.company);
        if (removedProfile) await workers.stopProfile(removedProfile);
        await organizations.management.removeMember(actor.company.organizationId, target.subject);
        forgetMemberships();
        const signedOut = auth.identity(actor.id)?.subject === target.subject;
        const removed =
          'The member is removed from the company and their sessions are ended on this gateway.';
        if (signedOut) {
          // Removed is removed: the cookie goes even when the database has not confirmed it yet, and
          // the answer is the sign-out it is, so the browser leaves the company's pages.
          res.set('Set-Cookie', clearCookie({ secure }));
          const warning = await saved(removed, { signOut: true });
          return res.json(
            warning
              ? { removed: true, signedOut: true, saved: false, warning }
              : { removed: true, signedOut: true },
          );
        }
        await saved(removed);
        res.json(await memberAccess(actor));
      });
    } catch (error) {
      next(error);
    }
  });
}

module.exports = { registerMemberRoutes };
