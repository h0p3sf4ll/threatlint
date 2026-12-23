'use strict';

/**
 * Writes a person makes outside review sets respect the sets: the Findings triage actions (routes/triage.cjs),
 * Sidekick's AVIT closure, reversal and bulk Semgrep triage (routes/sidekick.cjs), posting a scan import
 * (scan-import/write-back.cjs) and posting a DefectDojo or SonarQube result (scanner-batch.cjs resolve).
 *
 * - A write to a record a running set holds (review-claims.cjs: the set is reviewing it, or reviewing and updating
 *   it) is refused with 409 naming the set: "Set 3 is updating AVIT…; try again when it finishes." A record a set
 *   has already decided is free.
 * - A write that goes ahead runs in the Workbench's update lane (concurrency.cjs createUpdateLane), the lane every
 *   set's ServiceNow, Semgrep and fix-PR update takes, so it never runs alongside a set's update or another manual
 *   write. The claims are read again when its turn comes, so a set that claimed the record meanwhile still wins.
 *
 * A set that works for another organization, or for none (its scope, review-claims.cjs), refuses a write too, but is
 * called "another review set": whose it is, and what it reviews, is nobody else's business.
 *
 * When the person may not write in the write's organization any more (work-scope.cjs), one that still waits for its
 * turn is refused, and one that updates several records stops before the next: it checks its signal. The update of
 * one record that has begun finishes.
 *
 * A manual write takes no claim: a set may start reviewing a record while a person's write to it waits or runs, and
 * that set's own update then waits in the lane behind it.
 */

const { HttpError } = require('./http.cjs');
const { createClaims, claimKey, scannerClaimKey } = require('./review-claims.cjs');
const { createUpdateLane } = require('./concurrency.cjs');
const servicenow = require('./servicenow.cjs');
const { readServiceNow } = require('./threatlint-config.cjs');
const { orgValue } = require('./org-config.cjs');
const { ACCESS_ENDED, OWN_WORK, scopeKey } = require('./work-scope.cjs');

const SHOWN = 5;

/**
 * The saved ServiceNow instance, keyed as review sets key theirs, for a write that brings no ServiceNow credentials
 * (Sidekick, Semgrep tuning from Findings); null when none is usable.
 */
function configuredInstance() {
  try {
    return servicenow.validateInstanceUrl(
      readServiceNow({ secret: false }).instance || orgValue('snowInstance'),
    );
  } catch {
    return null;
  }
}

/** A ServiceNow AVIT, SCTASK or ISST, by instance and number. */
function serviceNowRecord(instance, number) {
  return {
    key: claimKey(instance, number),
    label: String(number).toUpperCase(),
    doing: 'updating',
  };
}

/** A DefectDojo finding or SonarQube issue or hotspot, by tool, configured server URL and reference. */
function scannerRecord(tool, url, reference) {
  return { key: scannerClaimKey(tool, url, reference), label: reference, doing: 'reviewing' };
}

/**
 * Every ServiceNow record on an instance, for a write that names its records by query or sys_id rather than by
 * number (Sidekick's closure of every matching AVIT, its reversal of an earlier closure): any of them a set holds
 * refuses it, with `hint` saying how to go ahead.
 */
function serviceNowInstance(instance, hint = '') {
  const prefix = claimKey(instance, '');
  return {
    match: key => key.startsWith(prefix),
    label: key => (key === null ? 'a ServiceNow record' : key.slice(prefix.length)),
    doing: 'updating',
    hint,
  };
}

const capitalized = text => text.charAt(0).toUpperCase() + text.slice(1);
const listed = labels =>
  labels.length <= SHOWN
    ? labels.join(', ')
    : `${labels.slice(0, SHOWN).join(', ')} and ${labels.length - SHOWN} more`;

/** The 409 for records sets hold: each set by name with what it holds, then when to try again. */
function refusal(held) {
  const bySet = new Map();
  for (const { owner, label, doing } of held) {
    const entry = bySet.get(owner.name) || { doing, labels: [] };
    if (!entry.labels.includes(label)) entry.labels.push(label);
    bySet.set(owner.name, entry);
  }
  const sets = [...bySet].map(
    ([name, { doing, labels }]) => `${name} is ${doing} ${listed(labels)}`,
  );
  const hints = [...new Set(held.map(item => item.hint).filter(Boolean))];
  const message = `${capitalized(sets.join('; '))}; try again when ${sets.length === 1 ? 'it finishes' : 'they finish'}.${hints.map(hint => ` ${hint}`).join('')}`;
  return Object.assign(new HttpError(message, 409), { code: 'record_in_review_set' });
}

/** Refuses the next record of a write whose person may not write in its organization any more. */
function checkAccess(signal) {
  if (signal?.aborted)
    throw Object.assign(new HttpError(ACCESS_ENDED, 403), { code: 'role_forbidden' });
}

/**
 * `claims` and `lane` are the Workbench's (server.js). Without them (tests, direct callers) the writer gets a
 * registry no set has joined and a lane of its own. `work` (work-scope.cjs) says whose writes these are now; a write
 * that goes on in the background says whose it is itself.
 */
function createManualWrites({
  claims = createClaims(),
  lane = createUpdateLane(),
  work = OWN_WORK,
} = {}) {
  /** Refuses with 409 while a set holds any of `records`; a fast answer before the write is prepared. */
  function check(records, organization = work.current()) {
    const scope = scopeKey(organization);
    const held = [];
    for (const record of records) {
      if (record.match) {
        const found = claims.heldWhere(record.match, scope);
        if (found) held.push({ ...record, owner: found.owner, label: record.label(found.key) });
        continue;
      }
      const owner = claims.holder(record.key, scope);
      if (owner) held.push({ ...record, owner });
    }
    if (held.length) throw refusal(held);
  }

  /**
   * Runs `write` in the update lane once no set holds any of `records`, checked now and again when its turn comes;
   * rejects with the 409 otherwise. `signal` takes a write still waiting for its turn out of the lane. `write` gets
   * the signal that checkAccess() asks before each further record.
   */
  async function run(records, write, { signal, organization = work.current() } = {}) {
    check(records, organization);
    const access = new AbortController();
    const ended = work.track(organization, () => access.abort());
    try {
      return await lane(
        () => {
          check(records, organization);
          return write(access.signal);
        },
        { signal: signal ? AbortSignal.any([signal, access.signal]) : access.signal },
      );
    } catch (error) {
      if (error?.name === 'AbortError' && !signal?.aborted) checkAccess(access.signal);
      throw error;
    } finally {
      ended();
    }
  }

  return { check, run };
}

module.exports = {
  createManualWrites,
  checkAccess,
  configuredInstance,
  serviceNowRecord,
  scannerRecord,
  serviceNowInstance,
};
