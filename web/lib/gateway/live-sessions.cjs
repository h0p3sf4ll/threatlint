'use strict';

const { unavailable } = require('../auth0-management.cjs');

/**
 * Session liveness for the hosted gateway: the signed-in session with its current company, the
 * organization membership check cached for 5 s (also asked before a background library sync publishes
 * for a member), and the WebSocket tunnels that a 1 s sweep closes once their session or review
 * permission is gone. Revoking a session and closing its sockets is one responsibility, so both live here.
 *
 * isClosing is a function that reads the gateway's closing flag at call time. now is the clock (Date.now,
 * read at call time, unless a test injects one), sweepMs the tunnel sweep period (1000 ms) and
 * membershipCap the most membership checks held at once (10000); the gateway passes none of them.
 */
function createLiveSessions({
  auth,
  companies,
  organizations,
  access,
  isClosing,
  now = () => Date.now(),
  sweepMs = 1000,
  membershipCap = 10000,
}) {
  const tunnels = new Set();
  const membershipChecks = new Map();

  function activeSession(req) {
    const session = auth.authenticate(req);
    if (!session?.user.company) return session;
    const company = companies.forOrganization(session.user.company.organizationId);
    return company ? { ...session, user: { ...session.user, company } } : null;
  }
  /** Whether identity is a member of organizationId, cached for 5 s (fresh asks Management again). */
  async function confirmedMember(identity, organizationId, fresh) {
    const key = JSON.stringify([identity?.issuer, identity?.subject, organizationId]);
    let check = membershipChecks.get(key);
    if (fresh || !check || check.expires <= now()) {
      if (!check?.pending) {
        for (const [entry, value] of membershipChecks)
          if (!value.pending && value.expires <= now()) membershipChecks.delete(entry);
        if (membershipChecks.size >= membershipCap && !membershipChecks.has(key))
          throw unavailable();
        check = { expires: 0 };
        check.pending = organizations
          .member(identity, organizationId)
          .then(member => {
            check.member = member;
            check.expires = now() + 5000;
            return member;
          })
          .finally(() => {
            delete check.pending;
          });
        membershipChecks.set(key, check);
      }
    }
    return check.pending ? await check.pending : check.member;
  }
  async function verifiedSession(req, { fresh = false } = {}) {
    if (isClosing()) return null;
    const session = activeSession(req);
    if (!session?.user.company || !organizations.available) return session;
    const identity = auth.identity(session.user.id),
      organizationId = session.user.company.organizationId;
    const member = await confirmedMember(identity, organizationId, fresh);
    if (isClosing()) return null;
    if (!member) {
      auth.revoke({ ...identity, organizationId });
      return null;
    }
    // A concurrent administrator removal may have revoked the cookie while the API call was in flight.
    return activeSession(req);
  }
  /**
   * Whether a background library sync (periodic or before retirement), which has no request, may still
   * publish user's reports. user is the profile the worker was last acquired for. A company member
   * passes the checks a request passes: the company is still registered and, with Auth0 organizations,
   * the same cached membership check. A lost membership revokes the member's sessions, as on a request.
   * A personal profile publishes only into its own scope. Never rejects: an unknown answer is false.
   */
  async function mayPublish(user) {
    try {
      if (isClosing() || typeof user?.id !== 'string') return false;
      if (!user.company) return true;
      const organizationId = user.company.organizationId;
      if (!companies.forOrganization(organizationId)) return false;
      if (!organizations.available) return true;
      const identity = auth.identity(user.id);
      if (!identity) return false;
      const member = await confirmedMember(identity, organizationId, false);
      if (isClosing()) return false;
      if (!member) auth.revoke({ ...identity, organizationId });
      return member === true;
    } catch {
      return false;
    }
  }

  let sweepingTunnels = false;
  /** Destroys one tunnel's socket and upstream and stops tracking it (the sweep). */
  function closeAndUntrack(tunnel) {
    tunnel.socket.destroy();
    tunnel.upstream?.destroy();
    tunnels.delete(tunnel);
  }
  async function expireTunnels() {
    // Local revocation/demotion must close sockets immediately, even during a slow tenant lookup.
    for (const tunnel of tunnels) {
      let permitted = false;
      try {
        const session = activeSession(tunnel.req);
        permitted = !!session && access.permissionsFor(session.user).permissions.review;
      } catch {
        /* A broken role store cannot leave an existing socket authorized. */
      }
      if (!permitted) closeAndUntrack(tunnel);
    }
    if (sweepingTunnels) return;
    sweepingTunnels = true;
    try {
      await Promise.all(
        [...tunnels].map(async tunnel => {
          let permitted = false;
          try {
            const session = await verifiedSession(tunnel.req);
            permitted = !!session && access.permissionsFor(session.user).permissions.review;
          } catch {}
          if (!permitted) closeAndUntrack(tunnel);
        }),
      );
    } finally {
      sweepingTunnels = false;
    }
  }
  const sweep = setInterval(expireTunnels, sweepMs);
  sweep.unref();
  /** The next verification of every identity asks Management again (after a membership change). */
  const forgetMemberships = () => membershipChecks.clear();
  /** Tracks a WebSocket tunnel for the sweep; the returned function stops tracking it. */
  function trackTunnel(tunnel) {
    tunnels.add(tunnel);
    return () => {
      tunnels.delete(tunnel);
    };
  }
  /** The tracked tunnels' upgrade requests, each with its session once admitted (a snapshot). */
  const liveTunnels = () => [...tunnels].map(tunnel => tunnel.req);
  /** Stops the periodic sweep (gateway shutdown). */
  const stopSweep = () => clearInterval(sweep);
  /**
   * Destroys every tracked socket and upstream at once, without verification (gateway shutdown). Unlike
   * closeAndUntrack it untracks none: each tunnel stays tracked until its owner's untrack runs.
   */
  function closeTunnels() {
    for (const tunnel of tunnels) {
      tunnel.socket.destroy();
      tunnel.upstream?.destroy();
    }
  }
  return {
    activeSession,
    verifiedSession,
    mayPublish,
    forgetMemberships,
    trackTunnel,
    liveTunnels,
    expireTunnels,
    stopSweep,
    closeTunnels,
  };
}

module.exports = { createLiveSessions };
