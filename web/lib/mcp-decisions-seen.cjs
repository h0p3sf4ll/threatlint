'use strict';

/**
 * Which decision of the open organization each MCP client was last told about a finding. A new decision
 * says which one it was made from (shared-decisions.cjs, `from`): the one its client has read, and not
 * the newest that this Workbench knows, which a colleague may have made since.
 *
 *   createDecisionsSeen({ scope }) -> { of(client) }
 *     scope()      whose work is shown now (work-scope.cjs current()), null without an organization
 *   of(client) -> {
 *     note(seen)   remembers [[finding id, 'd<number>' or null for none], ...] as told just now
 *     from(ids)    { from: { [finding id]: what was told } } for a review. A finding that the client was
 *                  never told about is not in it, which counts as having seen no decision
 *   }
 *   A client without a name is told apart from no other one, so nothing is remembered for it.
 *
 *   seenIn(findings)           what a list of whole findings tells about their decisions
 *   clientOf(headers, body, name)   the client of a request to /api/mcp: { client, given }. The endpoint
 *                  is stateless, so the Mcp-Session-Id it gives at initialize is only a name: none is
 *                  refused, looked up or required
 *
 * Kept in memory only, for the last clients and findings, and for one person in one organization.
 */
const crypto = require('node:crypto');
const { scopeKey } = require('./work-scope.cjs');

const MAX_CLIENTS = 50;
const MAX_FINDINGS = 2000;
const CLIENT_NAME = /^[\x21-\x7e]{1,128}$/;

/** Puts key last in map and drops the first ones past most. */
function keepLast(map, key, value, most) {
  map.delete(key);
  map.set(key, value);
  if (map.size > most) map.delete(map.keys().next().value);
}

function createDecisionsSeen({ scope = () => null } = {}) {
  const clients = new Map();

  /** What is remembered for client in the organization open now; anything of another one is dropped. */
  function findingsOf(client) {
    const key = scopeKey(scope());
    for (const [name, { key: before }] of clients) if (before !== key) clients.delete(name);
    if (!key || !client) return null;
    const entry = clients.get(client) ?? { key, findings: new Map() };
    keepLast(clients, client, entry, MAX_CLIENTS);
    return entry.findings;
  }

  return {
    of: client => ({
      note(seen) {
        const findings = findingsOf(client);
        if (!findings) return;
        for (const [id, decision] of seen) keepLast(findings, id, decision, MAX_FINDINGS);
      },
      from(ids) {
        const findings = findingsOf(client);
        const told = ids.filter(id => findings?.has(id)).map(id => [id, findings.get(id)]);
        return { from: Object.fromEntries(told) };
      },
    }),
  };
}

/** A finding whose decisions were not read, or differ between look-alikes, tells about none. */
const seenIn = findings =>
  findings
    .filter(
      ({ reviewHistory, decisionUnread, lookAlikes }) =>
        Array.isArray(reviewHistory) && !decisionUnread && !lookAlikes,
    )
    .map(({ id, reviewHistory }) => [id, reviewHistory.at(-1)?.id ?? null]);

function clientOf(headers, body, name = () => crypto.randomUUID()) {
  const messages = Array.isArray(body) ? body : [body];
  if (messages.some(message => message?.method === 'initialize')) {
    const given = name();
    return { client: given, given };
  }
  const told = headers['mcp-session-id'];
  return { client: CLIENT_NAME.test(told ?? '') ? told : null, given: null };
}

module.exports = { createDecisionsSeen, seenIn, clientOf };
