'use strict';

/**
 * The triage decisions of an organization, for both apps (deploy/supabase/organizations-contract.md
 * §12): the newest one of each finding of its reports, the history of a report's, and a new one.
 * Everything read is kept in memory only, never on a disk.
 *
 *   createOrganizationDecisions({ now, log }) -> { of(place), forget() }
 *
 *   place = { org, name, reader, call }, as in metric-facts.cjs; name is what the organization is called
 *
 *   of(place) -> {
 *     latest({ ifUnknown })   asks the project what changed and reads that: { available, change, library,
 *                             at, current, reports }. reports is a Map of report id to { version,
 *                             findings: Map of position to { decision, disposition, by, at } }.
 *                             available is false for a project without migration 0006, which has none.
 *                             current is false when the project could not say more now: these are the
 *                             last complete ones then, of `at`. Without any, the project's error is
 *                             thrown. ifUnknown asks nothing when something is known already. It has
 *                             every decision that this person recorded here before they asked
 *     known()                 the same from memory, or null
 *     load(ids)               reads the histories of those reports that are not known as they are now
 *     history(id)             a report's, from memory: { version, findings: [{ positions, findingId,
 *                             title, fingerprint, alike, decisions }], decisions: [entry] } as the
 *                             project tells it (one row for all findings that are the same), or null
 *                             when nothing in it is decided
 *     published(id)           the findings of the report's current version: { version, findings:
 *                             [{ position, findingId, title, fingerprint }] }, or null without it
 *     record({ findings, decision })   records one decision (op_record_decision) and answers it
 *   }
 *
 * - What applies to a finding depends on the report's current version too, so both the 'decisions' and
 *   the 'library' number have to be the same for nothing to be read again.
 * - A decision is recorded at the project or not at all. When the answer to one is lost, the report is
 *   read again, and only what is found there is told as recorded.
 * - What is kept is one reader's: another person asks for their own.
 */
const { HttpError } = require('../http.cjs');
const { isAccessOver } = require('./metric-facts.cjs');

/** How often a reading starts again because something changed under it. */
const ROUNDS = 6;
/** How many reports are asked for at the same time. */
const AT_ONCE = 4;
/** How many readers' decisions are kept; the one asked longest ago goes first. */
const MAX_READERS = 50;
/** PostgREST and PostgreSQL for a function that is not there: a project without migration 0006. */
const NO_FUNCTION = new Set(['PGRST202', '42883']);
const DECIDED_BY = /^(@[a-z0-9][a-z0-9_-]{0,60}) decided this /;

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
const badAnswer = () =>
  Object.assign(new Error('The project answered with something unexpected'), {
    code: 'bad_answer',
  });

/** What everyone is told about a project that has no decisions. */
const outdated = name =>
  refusal(
    `The library of ${name} cannot keep shared decisions yet. The library owner has to update it.`,
    409,
    'library_outdated',
  );
/** Someone else was first. who: '@login', or another member. */
const decidedMeanwhile = who =>
  refusal(
    `${who} decided this after you opened it. Nothing was recorded. Read that decision, then record yours.`,
    409,
    'changed_meanwhile',
  );
const publishedMeanwhile = () =>
  refusal(
    'This report was published again after you opened it. Nothing was recorded. Open it again, then record your decision.',
    409,
    'changed_meanwhile',
  );

/** A limit was reached: a person's share of it or all of it, of a day, a report or everything. */
function fullFor(name, said) {
  const who = /^your? /.test(said)
    ? 'You have recorded the most decisions that one person may'
    : `${name} has recorded the most decisions that its library takes`;
  const isForToday = /try again tomorrow/.test(said);
  const what = isForToday
    ? ' in a day'
    : /about this report/.test(said)
      ? ' about this report'
      : '';
  const next = isForToday ? 'Try again tomorrow, or ask' : 'Ask';
  return refusal(
    `${who}${what}. Nothing was recorded. ${next} the library owner to raise the limit.`,
    409,
    'limit',
  );
}

/** The HttpError for a refusal that says something of its own about a decision, or error. */
function toldAs(error, { name }) {
  if (NO_FUNCTION.has(error?.code)) return outdated(name);
  const said = String(error?.message ?? '');
  switch (error instanceof HttpError ? '' : error?.code) {
    case 'conflict':
      if (/published again/.test(said)) return publishedMeanwhile();
      return decidedMeanwhile(DECIDED_BY.exec(said)?.[1] ?? 'Another member');
    case 'not_found':
      return refusal(
        `This finding is no longer in the library of ${name}. Nothing was recorded.`,
        404,
        'not_found',
      );
    case 'forbidden':
      return refusal(
        `Only administrators and analysts of ${name} can record a decision. Nothing was recorded.`,
        403,
        'role_forbidden',
      );
    case 'suspended':
      return refusal(
        `${name} is suspended by the library owner. Its decisions can be read, and none can be recorded.`,
        409,
        'suspended',
      );
    case 'limit':
      return fullFor(name, said);
    case 'invalid':
      return refusal(
        'The team library did not accept this decision. Nothing was recorded. Check the evidence and try again.',
        400,
        'invalid',
      );
    default:
      return error;
  }
}

/** Whether answer is one of report_decisions. A project with the first form of 0006 gives another. */
const isHistory = answer =>
  Array.isArray(answer?.decisions) &&
  Array.isArray(answer.findings) &&
  answer.findings.every(row => Array.isArray(row?.positions) && Array.isArray(row.decisions));

/** Whether the project may have done what was asked although no answer says so. */
const isUnclear = error => error?.kind === 'unavailable' && error.code !== 'signed_out';

/** One page after the other: { change, reports }, or null when something changed meanwhile. */
async function listDecisions({ org, call }) {
  const reports = new Map();
  let change = null,
    after = null;
  do {
    const page = await call('decisions', { p_org: org, p_after: after });
    if (!Array.isArray(page?.reports) || !Number.isSafeInteger(page.change)) throw badAnswer();
    if (change !== null && page.change !== change) return null;
    ({ change } = page);
    for (const { id, version, findings } of page.reports)
      reports.set(id, {
        version,
        findings: new Map(findings.map(({ position, ...newest }) => [position, newest])),
      });
    // The ids go up, so a page that does not would be asked for without end.
    if (page.next !== null && !(page.next > (after ?? ''))) throw badAnswer();
    after = page.next;
  } while (after !== null);
  return { change, reports };
}

/** What a report's history depends on: its version and the newest decision of each finding. */
const signatureOf = ({ version, findings }) =>
  JSON.stringify([version, [...findings].map(([position, { decision }]) => [position, decision])]);

function createOrganizationDecisions({
  now = Date.now,
  log = message => console.error(message),
} = {}) {
  /** What is kept, by organization and reader; the one asked longest ago first. */
  const kept = new Map();

  function entryOf({ org, reader }) {
    const key = `${org} ${reader}`;
    // recorded counts the decisions this person made: a reading that began before one may miss it.
    const fresh = { known: null, histories: new Map(), reading: null, recorded: 0 };
    const entry = kept.get(key) ?? fresh;
    kept.delete(key);
    kept.set(key, entry);
    if (kept.size > MAX_READERS) kept.delete(kept.keys().next().value);
    return entry;
  }
  const drop = ({ org, reader }) => kept.delete(`${org} ${reader}`);

  async function numbersOf({ org, call }) {
    const { library, decisions } =
      (await call('organization_state', { p_org: org }))?.changes ?? {};
    if (!Number.isSafeInteger(library) || !Number.isSafeInteger(decisions)) throw badAnswer();
    return { library, change: decisions };
  }

  async function load(entry, place) {
    for (let round = 0; round < ROUNDS; round++) {
      const { library, change } = await numbersOf(place);
      const { known } = entry;
      if (known?.available && known.library === library && known.change === change) return known;
      let list;
      try {
        list = await listDecisions(place);
      } catch (error) {
        if (!NO_FUNCTION.has(error?.code)) throw error;
        return { available: false, change: null, library, reports: new Map() };
      }
      // A decision that came between the two calls is in the list: its number is then higher.
      if (list && list.change >= change) return { available: true, library, ...list };
    }
    throw Object.assign(new Error('The decisions changed again and again while they were read'), {
      code: 'changing',
    });
  }

  async function read(entry, place) {
    try {
      entry.known = { ...(await load(entry, place)), at: now(), current: true };
    } catch (error) {
      if (isAccessOver(error) || !entry.known) {
        drop(place);
        throw error;
      }
      log(`Organization data: the last known decisions are shown (${error?.code || 'error'}).`);
      entry.known = { ...entry.known, current: false };
    }
    for (const [id, { signature }] of entry.histories) {
      const report = entry.known.reports.get(id);
      if (!report || signatureOf(report) !== signature) entry.histories.delete(id);
    }
    return entry.known;
  }

  /** What is known now: joins a reading that runs only when it can have what was recorded here. */
  function latest(entry, place) {
    const running = entry.reading;
    if (running?.recorded === entry.recorded) return running.answer;
    // The older one ends first, so that it never puts back what the newer one replaces.
    const answer = running
      ? running.answer.catch(() => {}).then(() => read(entry, place))
      : read(entry, place);
    const reading = { recorded: entry.recorded };
    entry.reading = reading;
    reading.answer = answer.finally(() => {
      if (entry.reading === reading) entry.reading = null;
    });
    return reading.answer;
  }

  /** The history of report id as it is known now; read again when that changed while it was read. */
  async function loadHistory(entry, { org, call }, id) {
    for (let round = 0; round < ROUNDS; round++) {
      const report = entry.known?.reports.get(id);
      if (!report || entry.histories.has(id)) return;
      const signature = signatureOf(report);
      const answer = await call('report_decisions', { p_org: org, p_report: id });
      if (answer === null) return;
      if (!isHistory(answer)) throw badAnswer();
      const known = entry.known.reports.get(id);
      if (known && signatureOf(known) === signature) entry.histories.set(id, { signature, answer });
    }
  }
  /** The histories of ids that are decided and not known: a few reports at a time. */
  async function loadHistories(entry, place, ids) {
    const wanted = [...new Set(ids)];
    for (let at = 0; at < wanted.length; at += AT_ONCE)
      await Promise.all(wanted.slice(at, at + AT_ONCE).map(id => loadHistory(entry, place, id)));
  }

  /** The decision that is there although its answer was lost, or null. */
  async function recordedAnyway({ org, reader, call }, { findings: [about], decision }) {
    const answer = await call('report_decisions', { p_org: org, p_report: about.report });
    const ids = answer?.findings?.find(({ positions }) =>
      positions.includes(about.position),
    )?.decisions;
    const newest = answer?.decisions?.find(({ id }) => id === ids?.at(-1));
    const isIt =
      newest &&
      newest.id !== about.from &&
      String(newest.by?.githubId) === String(reader) &&
      newest.disposition === decision.disposition &&
      newest.reason === decision.reason;
    return isIt ? newest : null;
  }

  async function record(place, { findings, decision }) {
    const { org, call } = place;
    try {
      return await call('record_decision', {
        p_org: org,
        p_findings: findings,
        p_decision: decision,
      });
    } catch (error) {
      if (!isUnclear(error)) throw toldAs(error, place);
      const there = await recordedAnyway(place, { findings, decision }).catch(() => null);
      if (there) return there;
      log(`Organization data: a decision was not confirmed (${error.code || 'error'}).`);
      throw refusal(
        `${place.name} did not confirm that your decision was recorded. Load the page again to see whether it is there before you record it again.`,
        503,
        'not_confirmed',
      );
    }
  }

  function of(place) {
    return {
      latest({ ifUnknown = false } = {}) {
        const entry = entryOf(place);
        return ifUnknown && entry.known ? Promise.resolve(entry.known) : latest(entry, place);
      },
      known: () => entryOf(place).known,
      load: ids => loadHistories(entryOf(place), place, ids),
      history: id => entryOf(place).histories.get(id)?.answer ?? null,
      async published(id) {
        const answer = await place.call('get_report', { p_org: place.org, p_id: id });
        if (!answer) return null;
        if (!answer.report?.version || !Array.isArray(answer.findings)) throw badAnswer();
        return {
          version: answer.report.version,
          findings: answer.findings.map(row => ({
            position: row.position,
            findingId: row.finding_id,
            title: row.title,
            fingerprint: row.fingerprint,
          })),
        };
      },
      record: request =>
        record(place, request).finally(() => {
          entryOf(place).recorded++;
        }),
    };
  }

  return { of, forget: () => kept.clear() };
}

module.exports = {
  createOrganizationDecisions,
  outdated,
  decidedMeanwhile,
  publishedMeanwhile,
};
