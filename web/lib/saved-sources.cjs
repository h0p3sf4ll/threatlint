'use strict';

const crypto = require('node:crypto');
const { HttpError } = require('./http.cjs');

/**
 * What a saved Integrations connection hands the source manager, everywhere it travels (management route, gateway
 * to worker, worker route): the row id and the scm.connect input. tokenType is 'installation' (a GitHub App
 * installation token) or 'bearer' (a Microsoft Entra access token); expiresAt is when such a minted token ends.
 * A password or private key is never part of it.
 */
const ACTIVATION_FIELDS = Object.freeze([
  'connectionId',
  'provider',
  'token',
  'tokenType',
  'expiresAt',
  'organization',
  'email',
  'baseUrl',
]);
const CONNECT_FIELDS = Object.freeze([
  'provider',
  'token',
  'tokenType',
  'organization',
  'email',
  'baseUrl',
]);
const REFRESHABLE = new Set(['installation', 'bearer']);
const RENEW_MARGIN_MS = 5 * 60_000;
const CONNECTION_ID = /^[0-9a-f-]{36}$/;

const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
/** The scm.connect input: only nonblank text values of CONNECT_FIELDS. */
function connectInput(input) {
  return Object.fromEntries(
    CONNECT_FIELDS.filter(key => typeof input[key] === 'string' && input[key] !== '').map(key => [
      key,
      input[key],
    ]),
  );
}

/**
 * Reuse an activated account without persisting a credential in the connection summary.
 *
 * activate(input, { renew? }) -> the source-manager summary. With a connectionId (a saved Integrations row) the
 * session is keyed by that row: the same input reuses the live session; a new minted token (tokenType
 * 'installation' or 'bearer') for the same destination refreshes it in place (same session, same repositories);
 * any other change disconnects it and connects again. Without one (the legacy saved-token path) the key is a
 * fingerprint of provider, organization and token, as before. Concurrent activations of one key with the same
 * input share a promise, one with another input waits its turn, and a failure is not kept.
 *
 * activate.retain(ids) disconnects and forgets every keyed session whose connection id is not in ids (a Set of
 * the rows still live and enabled), so a deleted or disabled row stops serving at once; it returns how many it
 * dropped. activate.forget(ids) does that for the connections that are in ids. An activation of such a row that is
 * still under way ends disconnected, with a 409. activate.owns(sessionId) says whether a keyed session is that
 * source-manager session.
 *
 * activate.renewDue({ now? }) renews, through the renew() the caller passed (which resolves to a fresh input),
 * every live keyed session whose token ends within five minutes. It is lazy: the caller decides when to ask, and
 * a failed renewal leaves the session as it was.
 */
function createSavedSourceActivator(scm) {
  const cached = new Map(),
    pending = new Map(),
    sessions = new Map();

  function legacy(connection) {
    const fingerprint = sha256(
      JSON.stringify([connection.provider, connection.organization || '', connection.token]),
    );
    const live = scm.list();
    for (const [key, id] of cached) if (!live.some(item => item.id === id)) cached.delete(key);
    const existing = live.find(item => item.id === cached.get(fingerprint));
    if (existing) return existing;
    if (pending.has(fingerprint)) return pending.get(fingerprint);
    const operation = Promise.resolve()
      .then(() =>
        scm.connect({
          provider: connection.provider,
          token: connection.token,
          organization: connection.organization || undefined,
        }),
      )
      .then(result => {
        cached.set(fingerprint, result.id);
        return result;
      })
      .finally(() => pending.delete(fingerprint));
    pending.set(fingerprint, operation);
    return operation;
  }

  async function keyed(key, input, renew, activation) {
    const wanted = connectInput(input);
    const { token, ...destination } = wanted;
    const destinationHash = sha256(JSON.stringify(destination));
    const tokenHash = sha256(token || '');
    const session = sessions.get(key);
    const live = session && scm.list().find(item => item.id === session.id);
    const remember = result => {
      if (activation.dropped) {
        if (scm.list().some(item => item.id === result.id)) scm.disconnect(result.id);
        throw new HttpError('This connection was dropped while it was being connected.', 409);
      }
      sessions.set(key, {
        id: result.id,
        destinationHash,
        tokenHash,
        expiresAt: Number.isFinite(input.expiresAt) ? input.expiresAt : undefined,
        renew: renew || session?.renew,
      });
      return result;
    };
    if (live && session.destinationHash === destinationHash) {
      if (session.tokenHash === tokenHash) {
        if (renew) session.renew = renew;
        return live;
      }
      if (REFRESHABLE.has(wanted.tokenType) && typeof scm.refreshCredential === 'function')
        return remember(await scm.refreshCredential(session.id, { token }));
    }
    if (session) {
      sessions.delete(key);
      if (live) scm.disconnect(session.id);
    }
    return remember(await scm.connect(wanted));
  }

  function activate(input, { renew } = {}) {
    const key = input?.connectionId;
    if (key === undefined) return legacy(input);
    if (typeof key !== 'string' || !CONNECTION_ID.test(key))
      return Promise.reject(new TypeError('Invalid connection id'));
    const wanted = sha256(JSON.stringify(connectInput(input)));
    const before = pending.get(key);
    if (before?.wanted === wanted && !before.dropped) return before.operation;
    const activation = { wanted, dropped: false };
    activation.operation = Promise.resolve(before?.operation)
      .catch(() => {})
      .then(() => {
        if (activation.dropped)
          throw new HttpError('This connection was dropped before it was connected.', 409);
        return keyed(key, input, renew, activation);
      })
      .finally(() => {
        if (pending.get(key) === activation) pending.delete(key);
      });
    pending.set(key, activation);
    return activation.operation;
  }

  const drop = which => {
    let dropped = 0;
    for (const [key, activation] of pending) if (which(key)) activation.dropped = true;
    for (const [key, session] of [...sessions])
      if (which(key)) {
        sessions.delete(key);
        if (scm.list().some(item => item.id === session.id)) scm.disconnect(session.id);
        dropped++;
      }
    return dropped;
  };
  activate.retain = ids => drop(key => !ids.has(key));
  activate.forget = ids => drop(key => ids.has(key));
  activate.owns = sessionId => [...sessions.values()].some(session => session.id === sessionId);

  activate.renewDue = async ({ now = Date.now() } = {}) => {
    const live = new Set(scm.list().map(item => item.id));
    const due = [...sessions].filter(
      ([, session]) =>
        live.has(session.id) &&
        session.renew &&
        session.expiresAt !== undefined &&
        session.expiresAt - RENEW_MARGIN_MS <= now,
    );
    const results = await Promise.allSettled(
      due.map(async ([key, session]) => {
        const input = await session.renew();
        // Dropped or connected again meanwhile: the new token is for nobody.
        if (sessions.get(key) !== session) throw new HttpError('This connection was dropped.', 409);
        return activate({ ...input, connectionId: key });
      }),
    );
    return results.filter(result => result.status === 'fulfilled').length;
  };

  return activate;
}

/** The activation fields of a value, without blanks: what crosses a process boundary. */
function pickActivation(value = {}) {
  return Object.fromEntries(
    ACTIVATION_FIELDS.filter(key => value[key] !== undefined && value[key] !== '').map(key => [
      key,
      value[key],
    ]),
  );
}

module.exports = { createSavedSourceActivator, ACTIVATION_FIELDS, pickActivation };
