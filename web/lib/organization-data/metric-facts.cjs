'use strict';

/**
 * The facts that Metrics counts for an organization (lib/metrics.cjs reportFacts), read from the
 * project and kept in memory only, never on a disk.
 *
 *   createMetricFacts({ now, maxFindings, log }) -> { read(place), forget() }
 *
 *   place = { org, reader, call }
 *     org      the organization's id
 *     reader   who asks, as text: one person, and on the desktop one sign-in of theirs
 *     call     (name, args) => answer: a function of the project as that person, named without its
 *              prefix ('metric_reports'). It throws an error whose code is the project's own ('not_member')
 *
 *   read(place) -> { facts, versions, change, at, current }: every fact of the organization's live
 *     reports, a report's in the order of its findings, the version counted of each report (a Map by its
 *     id), the 'library' number they were complete at, and when that was last confirmed (ms). current is false
 *     when the project could not say more now: they are the last complete ones then. Without any, the
 *     project's error is thrown.
 *
 * - Never a partial number. What was read is taken over only once every live report is there: when the
 *   library changes between two pages, or a version stops being the current one, it starts again.
 * - A published version never changes, so only versions that are not kept yet are read, and with an
 *   unchanged 'library' number none.
 * - What is kept belongs to the organization, and may have been read for someone else (the web gateway
 *   keeps one for everybody). So the project is asked for each reader each time, which confirms their
 *   membership, and the last complete numbers go only to a reader it has confirmed before. One it
 *   refuses is forgotten at once.
 * - Requests of one reader at the same time share one reading.
 * - At most maxFindings are kept over all organizations; the one that was read longest ago goes first.
 *   The one being read is always kept whole, as nothing less gives a number (the project caps it).
 */
const { AGENTS } = require('../agents.cjs');
const { reportFacts, withFoundCounts } = require('../metrics.cjs');
const { NOT_A_MEMBER } = require('./refusals.cjs');

/** About 100 MB. */
const MAX_FINDINGS = 200_000;
/** How many reports one call of metric_facts names: the answer is bounded by its findings anyway. */
const REPORTS_A_CALL = 1000;
/** How often a reading starts again because the library changed under it. */
const ROUNDS = 6;
/** The refusals that say that the person may not read the organization (any more), or nobody is signed in. */
const ACCESS_OVER = new Set([...NOT_A_MEMBER, 'not_signed_in', 'signed_out']);

const isAccessOver = error => ACCESS_OVER.has(error?.code);
const unreadable = (code, message) => Object.assign(new Error(message), { code });
const badAnswer = () => unreadable('bad_answer', 'The project answered with something unexpected');
const keyOf = ({ id, version }) => `${id} ${version}`;

/** One report of metric_reports with its findings of metric_facts, as lib/metrics.cjs counts reports. */
function factsOf(row, findings) {
  const report = {
    id: row.id,
    agentId: row.agent_id,
    label: row.label,
    timestamp: row.created_at,
    // The project says only whether there is evidence, not what it is.
    findings: findings.map(finding => ({
      ...finding,
      id: finding.finding_id,
      evidence: finding.has_evidence ? ['kept in the library'] : [],
      // Not sent by a project without migration 0007: how often it was found is not known then.
      knownKey: finding.finding_key,
    })),
  };
  return reportFacts(report, { workspace: row.workspace, agents: AGENTS });
}

/** The live reports, all at one 'library' number: { change, reports }, or null when it moved. */
async function listReports({ org, call }) {
  const reports = [];
  let change = null,
    after = null;
  do {
    const page = await call('metric_reports', { p_org: org, p_after: after });
    if (!Array.isArray(page?.reports) || !Number.isSafeInteger(page.change)) throw badAnswer();
    if (change !== null && page.change !== change) return null;
    ({ change } = page);
    for (const row of page.reports) reports.push(row);
    // The ids go up, so a page that does not would be asked for without end.
    if (page.next !== null && !(page.next > (after ?? ''))) throw badAnswer();
    after = page.next;
  } while (after !== null);
  return { change, reports };
}

/** Adds the facts of rows to versions. false when one is not its report's current version any more. */
async function readFacts({ org, call }, rows, versions) {
  let missing = rows;
  while (missing.length) {
    const asked = missing.slice(0, REPORTS_A_CALL);
    const answer = await call('metric_facts', {
      p_org: org,
      p_reports: asked.map(({ id, version }) => ({ id, version })),
    });
    if (!Array.isArray(answer?.reports) || !Array.isArray(answer.left)) throw badAnswer();
    const named = new Map(asked.map(row => [keyOf(row), row]));
    for (const report of answer.reports) {
      const row = named.get(keyOf(report));
      if (row) versions.set(keyOf(row), factsOf(row, report.findings));
    }
    const left = new Set(answer.left);
    if (asked.some(row => !versions.has(keyOf(row)) && !left.has(row.id))) return false;
    const again = asked.filter(row => left.has(row.id));
    if (again.length === asked.length) throw badAnswer();
    missing = [...again, ...missing.slice(REPORTS_A_CALL)];
  }
  return true;
}

function createMetricFacts({
  now = Date.now,
  maxFindings = MAX_FINDINGS,
  log = message => console.error(message),
} = {}) {
  /** What is kept, by organization; the one read longest ago first. */
  const kept = new Map();

  function entryOf(org) {
    const entry = kept.get(org) ?? {
      /** The facts of each live report, by its id and version. */
      versions: new Map(),
      /** All of them in one list, once complete, and the version of each report in it. */
      facts: null,
      counted: null,
      change: null,
      at: null,
      /** Whom the project confirmed as a member. */
      readers: new Set(),
      /** The reading that runs, by reader. */
      readings: new Map(),
    };
    kept.delete(org);
    kept.set(org, entry);
    return entry;
  }

  /** Forgets the organizations read longest ago, but not org, while more than maxFindings are kept. */
  function makeRoomFor(org) {
    const complete = [...kept].filter(([, { facts }]) => facts);
    let total = complete.reduce((sum, [, { facts }]) => sum + facts.length, 0);
    for (const [other, { facts }] of complete) {
      if (total <= maxFindings) return;
      if (other === org) continue;
      total -= facts.length;
      kept.delete(other);
    }
  }

  async function isUnchanged(entry, { org, call }) {
    if (!entry.facts) return false;
    const state = await call('organization_state', { p_org: org });
    return state?.changes?.library === entry.change;
  }

  async function load(entry, place) {
    const versions = new Map(entry.versions);
    const before = entry.change;
    for (let round = 0; round < ROUNDS; round++) {
      const list = await listReports(place);
      if (!list) continue;
      const missing = list.reports.filter(row => !versions.has(keyOf(row)));
      if (!(await readFacts(place, missing, versions))) continue;
      // Another reader's reading has brought a later state meanwhile: that one stays.
      if (entry.change !== before && entry.change >= list.change) return;
      entry.versions = new Map(list.reports.map(row => [keyOf(row), versions.get(keyOf(row))]));
      entry.facts = withFoundCounts([...entry.versions.values()].flat());
      entry.counted = new Map(list.reports.map(({ id, version }) => [id, version]));
      entry.change = list.change;
      makeRoomFor(place.org);
      return;
    }
    throw unreadable('changing', 'The library changed again and again while it was read');
  }

  /** Forgets reader, and the whole organization when nobody else reads it. */
  function dropReader(org, entry, reader) {
    entry.readers.delete(reader);
    if (!entry.readers.size && entry.readings.size <= 1 && kept.get(org) === entry)
      kept.delete(org);
  }

  async function numbers(entry, place) {
    const { org, reader } = place;
    let current = true;
    try {
      if (!(await isUnchanged(entry, place))) await load(entry, place);
      entry.readers.add(reader);
      entry.at = now();
    } catch (error) {
      if (isAccessOver(error) || !entry.readers.has(reader)) {
        dropReader(org, entry, reader);
        throw error;
      }
      log(`Organization data: Metrics keeps its last numbers (${error?.code || 'error'}).`);
      current = false;
    }
    const { facts, counted: versions, change, at } = entry;
    return { facts, versions, change, at, current };
  }

  function read(place) {
    const entry = entryOf(place.org);
    const { readings } = entry;
    if (!readings.has(place.reader))
      readings.set(
        place.reader,
        numbers(entry, place).finally(() => readings.delete(place.reader)),
      );
    return readings.get(place.reader);
  }

  return {
    read,
    /** What a reading that runs brings is not kept then. */
    forget: () => kept.clear(),
  };
}

module.exports = { createMetricFacts, isAccessOver };
