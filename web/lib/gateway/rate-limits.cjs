'use strict';

/**
 * The gateway's request budgets: 100 sign-ins per socket IP and 100 of each authenticated operation per
 * verified profile, in 15-minute buckets, at most 10000 live buckets, and at most four sign-ins in flight.
 *
 * Each createRateLimiter() call owns its buckets and pending sign-ins; createWebApp makes one per gateway,
 * so two gateways in one process never share a budget. `now` is the clock (Date.now, read at call time,
 * unless a test injects one); the gateway passes none.
 */
function createRateLimiter({ now: clock = () => Date.now() } = {}) {
  const buckets = new Map();
  let authPending = 0;
  function limit(req, operation = 'signin', actorId) {
    const now = clock();
    for (const [key, bucket] of buckets) if (bucket.expires <= now) buckets.delete(key);
    // Sign-in keeps the socket-IP budget. Authenticated management actions have separate,
    // verified-profile budgets, so a shared reverse proxy does not combine these operations.
    const key = actorId
      ? `${operation}:profile:${actorId}`
      : `${operation}:ip:${req.socket.remoteAddress}`;
    const existing = buckets.get(key),
      bucket = existing || { count: 0, expires: now + 15 * 60_000 };
    if (
      bucket.count >= 100 ||
      (!existing && buckets.size >= 10000) ||
      (operation === 'signin' && authPending >= 4)
    )
      return false;
    bucket.count++;
    buckets.set(key, bucket);
    return true;
  }
  /** Express middleware in front of the Auth0 sign-in exchange. */
  const admitSignIn = (req, res, next) => {
    if (!limit(req)) {
      res.set('Retry-After', '900');
      return res.status(429).json({ error: 'Too many sign-in attempts. Try again later.' });
    }
    authPending++;
    let counted = true;
    const releaseAttempt = () => {
      if (counted) {
        counted = false;
        authPending--;
      }
    };
    res.once('finish', releaseAttempt);
    res.once('close', releaseAttempt);
    next();
  };
  return { limit, admitSignIn };
}

module.exports = { createRateLimiter };
