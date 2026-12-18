'use strict';

const express = require('express');
const { clearCookie } = require('../web-auth.cjs');
const { permittedSubject, recordedSubject } = require('../auth0-config.cjs');
const { unavailable } = require('../auth0-management.cjs');

/**
 * The company member routes, registered after the gateway's session and RBAC gate: GET /api/access,
 * the email invitations under /api/access/invitations (list, send, resend, revoke, approve and
 * decline; lib/invitation-service.cjs), POST /api/access/members and DELETE
 * /api/access/members/:subject. rbac.requiredPermission grants every GET "read", so an
 * administrator-only GET must check permissions.manageMembers in its handler, as
 * /api/access/invitations does; other methods under /api/access/ need manageMembers at the gate, and
 * each handler checks it again. createWebApp registers these routes right after that gate and before
 * the management routes.
 *
 * A new member joins only by an invitation: POST /api/access/members changes the role of a current
 * member or restores one whose access is blocked, and never looks up or adds anyone else; a removed
 * member comes back when an administrator approves their claim of a new invitation. Sending or
 * resending an invitation spends the administrator's invitation-create budget, and revoking, approving
 * or declining one their invitation-manage budget (100 of each per 15 minutes). Every invitation change
 * runs inside organizations.serialize, as every membership change does. An approval checks the
 * approving administrator's own membership with Auth0 first, and the service saves the new member's
 * role before Auth0 makes them a member.
 *
 * A role change or a member removal is answered only once saved(inEffect) resolves, that is once the
 * database has the gateway records it changed (web-server.cjs); otherwise the answer is its 503, while
 * the change stays in effect on this gateway. A revoked or declined invitation waits for
 * invitationSaved (saved itself when the gateway documents keep the invitations; nothing to wait for
 * when Supabase keeps them, since its RPC has already committed the change). An
 * administrator who removes themselves is signed out by it, so that answer is a success either way,
 * with saved: false and the warning when the database has not confirmed it, as a sign-out is.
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
    invitations,
    workers,
    limit,
    expireTunnels,
    forgetMemberships,
    saved = async () => null,
    invitationSaved = saved,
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
  /** The administrator of a company profile, with the federated identity the invitation service records. */
  function administrator(req, res) {
    const actor = req.threatlintSession.user;
    if (!actor.company || !access.permissionsFor(actor).permissions.manageMembers) {
      res.status(403).json({ error: 'Only company administrators can manage members' });
      return null;
    }
    return { ...actor, ...auth.identity(actor.id) };
  }
  /** Whether this administrator still has budget for the operation; answers 429 when not. */
  function admitted(req, res, operation, actor) {
    if (limit(req, operation, actor.id)) return true;
    res
      .set('Retry-After', '900')
      .status(429)
      .json({ error: 'Too many invitation requests. Try again later.' });
    return false;
  }
  app.get('/api/access/invitations', async (req, res, next) => {
    try {
      const actor = administrator(req, res);
      if (!actor) return;
      res.json(await invitations.list(actor));
    } catch (error) {
      next(error);
    }
  });
  app.post('/api/access/invitations', express.json({ limit: '8kb' }), async (req, res, next) => {
    try {
      const actor = administrator(req, res);
      if (!actor || !admitted(req, res, 'invitation-create', actor)) return;
      if (!organizations.available) throw unavailable();
      await organizations.serialize(async () => {
        await memberAccess(actor);
        res.status(201).json({ invitation: await invitations.create(actor, req.body) });
      });
    } catch (error) {
      next(error);
    }
  });
  app.post('/api/access/invitations/:id/resend', async (req, res, next) => {
    try {
      const actor = administrator(req, res);
      if (!actor || !admitted(req, res, 'invitation-create', actor)) return;
      await organizations.serialize(async () => {
        res.json({ invitation: await invitations.resend(actor, req.params.id) });
      });
    } catch (error) {
      next(error);
    }
  });
  app.delete('/api/access/invitations/:id', async (req, res, next) => {
    try {
      const actor = administrator(req, res);
      if (!actor || !admitted(req, res, 'invitation-manage', actor)) return;
      await organizations.serialize(async () => {
        const invitation = await invitations.revoke(actor, req.params.id);
        await invitationSaved('The invitation is revoked on this gateway.');
        res.json({ invitation });
      });
    } catch (error) {
      next(error);
    }
  });
  // Approval is a membership change: the approving administrator's own membership is checked with
  // Auth0 first (memberAccess), and the body names the account they were shown.
  app.post(
    '/api/access/invitations/:id/approve',
    express.json({ limit: '8kb' }),
    async (req, res, next) => {
      try {
        const actor = administrator(req, res);
        if (!actor || !admitted(req, res, 'invitation-manage', actor)) return;
        if (!organizations.available) throw unavailable();
        await organizations.serialize(async () => {
          await memberAccess(actor);
          const invitation = await invitations.approve(actor, req.params.id, req.body);
          forgetMemberships();
          res.json({ invitation });
        });
      } catch (error) {
        next(error);
      }
    },
  );
  app.post(
    '/api/access/invitations/:id/decline',
    express.json({ limit: '8kb' }),
    async (req, res, next) => {
      try {
        const actor = administrator(req, res);
        if (!actor || !admitted(req, res, 'invitation-manage', actor)) return;
        await organizations.serialize(async () => {
          const invitation = await invitations.decline(actor, req.params.id, req.body);
          await invitationSaved('The invitation is declined on this gateway.');
          res.json({ invitation });
        });
      } catch (error) {
        next(error);
      }
    },
  );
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
          // A new member joins only through an invitation; this changes the role of a current member,
          // or restores one whose access is blocked.
          if (!current.members.some(member => member.subject === req.body.subject))
            throw Object.assign(
              new Error('Company member not found. Invite them by email instead.'),
              {
                status: 404,
              },
            );
          access.updateIdentity(actor, {
            issuer: `${tenantOrigin}/`,
            subject: req.body.subject,
            role: req.body.role,
          });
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
