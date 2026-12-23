'use strict';

/**
 * Workbench-wide claims on the records review sets review, so sets running side by side never review or update the
 * same ServiceNow AVIT, SCTASK or ISST, or the same DefectDojo or SonarQube finding, twice. The first set to claim a
 * record reviews and updates it; a set that asks for it meanwhile waits for that set's final event and shows it
 * instead.
 *
 * Each set joins once and leaves when it ends. A claim's release(outcome) passes the owner's final event when it
 * decided the record, or null when it stopped first (or failed before updating anything; see reviewRecord):
 * - null frees the record at once, so a waiting set takes it over;
 * - a decided outcome stays available to every set that was already running when it was decided, so a set that
 *   reaches the record later uses it instead of reviewing it again. A set started after the decision reviews the
 *   record afresh, as a rerun always has, without hiding the decision from those earlier sets.
 * Leaving releases anything the set still holds as undecided and forgets outcomes no running set can use, so the
 * registry never outgrows the work of the sets that are running. A set claims each record once at a time.
 *
 * Whom a set works for is its scope (a person in an organization; '' for a person's own work). An outcome is shared
 * only within one scope: a set waits for a record that a set of another scope holds, is never told that set's name
 * or outcome, and then reviews the record itself.
 *
 * reviewRecord is the order every kind of set takes a record in: its claim, then a review slot, then the review.
 *
 * Claims are process-local: they coordinate the sets of one Workbench, not CLI or CI runs or other users' workers.
 * Writes a person makes outside the sets read them too (holder, heldWhere; see manual-writes.cjs) and are refused
 * while a set holds the record; they take no claim of their own.
 */

// Who holds a claim when the caller names no set (direct runs and older callers).
const UNNAMED_SET = 'another review set';
const WAITING_FOR_SLOT = 'Waiting for a free review slot (shared by all review sets)';
const WAITING_FOR_RECORD = 'Waiting for another review of the same record to end';
const CANCELLED_BEFORE_STARTING = 'Cancelled before starting';
const STOPPED = Symbol('stopped');

/** One record on one ServiceNow instance: the instance lower-cased without a trailing slash, the number upper-case. */
function claimKey(instance, number) {
  const origin = String(instance || '')
    .trim()
    .toLowerCase()
    .replace(/\/+$/, '');
  return `${origin}|${String(number).toUpperCase()}`;
}

/**
 * One finding on one DefectDojo or SonarQube connection (its validated base URL). The reference keeps its case:
 * SonarQube keys are case-sensitive. The tool comes first, so no scanner key can equal a ServiceNow key.
 */
function scannerClaimKey(tool, url, reference) {
  return `${tool}|${url}|${reference}`;
}

/** An owner's final event when it decided the record; a cancelled one lets the next set take the record over. */
const decided = event => (event && event.stage !== 'cancelled' ? event : null);

/** Settles with STOPPED once the set is stopped. One per set, so waiting on many claims adds one listener. */
function stoppedBy(signal) {
  return new Promise(resolve => {
    if (signal.aborted) resolve(STOPPED);
    else signal.addEventListener('abort', () => resolve(STOPPED), { once: true });
  });
}

function createClaims() {
  // One clock orders joins and decisions, so "decided after this set started" is a plain comparison.
  let clock = 0;
  // Per record: the claim a set holds on it now (`held`) and the latest decision of each scope (`decisions`), kept
  // apart. A set started after a decision reruns the record and holds a new claim on it, but the sets that were already
  // running when it was decided still see that decision, never the rerun's claim: they neither wait on the rerun nor,
  // if it stops, review and update the record a second time. Only a scope's latest decision is kept: any set that can
  // see an earlier one (running when it was made) can see the latest too, and uses it.
  const records = new Map();
  const members = new Set();

  /** What a member must respect: a decision of its scope made after it started, else a claim still held. */
  function visible(member, key) {
    const record = records.get(key);
    if (!record) return null;
    const decision = record.decisions.get(member.scope);
    return decision?.decidedAt > member.joinedAt ? decision : record.held;
  }

  function forgetUnreachable() {
    let oldest = Infinity;
    for (const member of members) oldest = Math.min(oldest, member.joinedAt);
    for (const [key, record] of records) {
      for (const [scope, { decidedAt }] of record.decisions)
        if (decidedAt < oldest) record.decisions.delete(scope);
      if (!record.held && !record.decisions.size) records.delete(key);
    }
  }

  function claim(member, key) {
    const existing = visible(member, key);
    if (existing) {
      const settled = existing.decidedAt !== undefined;
      const shared = settled || existing.scope === member.scope;
      return {
        owned: false,
        owner: shared ? existing.owner : null,
        settled,
        wait: settled
          ? Promise.resolve(existing.outcome)
          : new Promise(resolve =>
              existing.waiters.push(outcome => resolve(shared ? outcome : null)),
            ),
      };
    }
    // Nothing visible: no set holds the record, and any decision was made before this set started, or for another
    // scope.
    const record = records.get(key) ?? { held: null, decisions: new Map() };
    const held = { owner: member.owner, scope: member.scope, waiters: [] };
    record.held = held;
    records.set(key, record);
    let released = false;
    const release = (outcome = null) => {
      if (released) return;
      released = true;
      member.held.delete(release);
      if (record.held === held) record.held = null;
      if (outcome)
        record.decisions.set(member.scope, { owner: held.owner, outcome, decidedAt: ++clock });
      else if (!record.decisions.size && records.get(key) === record) records.delete(key);
      for (const resolve of held.waiters.splice(0)) resolve(outcome);
    };
    member.held.add(release);
    return { owned: true, release };
  }

  /**
   * `runId` and `name` are what other sets are told about a record this set holds; a set with neither is
   * "another review set". `scope` is whom it works for (see above).
   */
  function join({ runId = null, name, scope = '' } = {}) {
    const member = {
      owner: { runId, name: name || UNNAMED_SET },
      scope,
      joinedAt: ++clock,
      held: new Set(),
    };
    members.add(member);
    return {
      /**
       * { owned: true, release(outcome) }, or { owned: false, owner, settled, wait: Promise<outcome | null> }, where
       * a set of another scope has owner null and the outcome null.
       */
      claim: key => claim(member, key),
      /** The set whose claim on the record this set would wait for, or null. */
      holder: key => visible(member, key)?.owner ?? null,
      leave() {
        for (const release of [...member.held]) release(null);
        members.delete(member);
        forgetUnreachable();
      },
    };
  }

  /** The set that holds a claim, as someone of `scope` is told: a set of another scope is never named. */
  const ownerFor = (held, scope) =>
    held.scope === scope ? held.owner : { runId: null, name: UNNAMED_SET };

  /**
   * For writers outside review sets (manual-writes.cjs): the set reviewing or updating the record now, or null. Only
   * a claim still held counts: once a set has decided a record, a person may update it. `scope` is the writer's.
   */
  function holder(key, scope = '') {
    const held = records.get(key)?.held;
    return held ? ownerFor(held, scope) : null;
  }

  /**
   * The first record a set holds now whose key `match` accepts, as { key, owner }, or null. The key is null for a
   * record a set of another scope holds: which one that is says what the set reviews.
   */
  function heldWhere(match, scope = '') {
    let foreign = null;
    for (const [key, { held }] of records) {
      if (!held || !match(key)) continue;
      const owner = ownerFor(held, scope);
      if (held.scope === scope) return { key, owner };
      foreign ??= { key: null, owner };
    }
    return foreign;
  }

  return { join, holder, heldWhere };
}

/**
 * Takes one record of a set through its claim, a review slot and `review`, the same way for every kind of set. A
 * set waiting on another set's claim holds no slot (claim, then slot, then any update lane), so sets never wait on
 * each other in a cycle.
 * - Another set holds the record: a queued event names it (waitingOn) until it settles. Its decided final event is
 *   shown as this set's (the `mirrored` fields, "· reviewed in <set>", sharedFrom) and nothing is reviewed here; if
 *   that set stops first, fails before updating anything, or works for another scope, this set takes the record over.
 * - No free slot: a queued event says the slots are shared by every set, then `review` runs when one frees up.
 * - The record ends with exactly one final event; `final()` returns it once sent. Without one, a failure before the
 *   review ends it as an error, and a Stop as cancelled before starting (`endings` adds the kind's fields to each).
 * The claim settles with the final event when it decided the record, else undecided, so the next set takes over.
 * A final event `retryable` accepts settles undecided too: an error before this set updated anything (the kind says
 * which errors those are). Each set reviews with its own model, provider, credentials and AWS profile, so such an
 * error may be this set's own; a waiting set reviews the record with its settings instead of showing the error. An
 * error once an update began stays decided, so no set updates a half-updated record a second time.
 *
 * `item` names the record in every event ({ type: 'avit_item', avit }, say); `stopped` comes from stoppedBy(signal).
 */
async function reviewRecord(
  member,
  key,
  {
    item,
    mirrored,
    endings = {},
    slots,
    signal,
    stopped,
    send,
    final,
    retryable = () => false,
    review,
  },
) {
  let claim = null;
  try {
    for (;;) {
      const offer = member.claim(key);
      if (offer.owned) {
        claim = offer;
        break;
      }
      const { owner } = offer;
      if (!offer.settled)
        send({
          ...item,
          stage: 'queued',
          ...(owner
            ? {
                detail: `Being reviewed in ${owner.name}; this set will use that result`,
                waitingOn: owner,
              }
            : { detail: WAITING_FOR_RECORD }),
        });
      const outcome = await Promise.race([offer.wait, stopped]);
      if (outcome === STOPPED) return;
      if (outcome) {
        send({
          ...Object.fromEntries(
            mirrored
              .filter(field => outcome[field] !== undefined)
              .map(field => [field, outcome[field]]),
          ),
          ...item,
          done: true,
          detail: [outcome.detail, `reviewed in ${owner.name}`].filter(Boolean).join(' · '),
          sharedFrom: owner,
        });
        return;
      }
    }
    if (slots.active >= slots.limit) send({ ...item, stage: 'queued', detail: WAITING_FOR_SLOT });
    await slots(review, { signal });
  } catch (error) {
    // A Stop while waiting for a slot is reported as cancelled below; a full queue (or any other failure before a
    // final event) fails this record only, as a failed review does.
    if (!signal.aborted && !final())
      send({ ...item, stage: 'error', detail: error.message, done: true, ...endings.error });
  } finally {
    if (!final())
      send({
        ...item,
        stage: 'cancelled',
        detail: CANCELLED_BEFORE_STARTING,
        done: true,
        ...endings.cancelled,
      });
    const ending = final();
    claim?.release(ending && retryable(ending) ? null : decided(ending));
  }
}

module.exports = {
  createClaims,
  claimKey,
  scannerClaimKey,
  decided,
  stoppedBy,
  reviewRecord,
  STOPPED,
  CANCELLED_BEFORE_STARTING,
};
