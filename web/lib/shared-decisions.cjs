'use strict';

/**
 * The decisions of the open organization on the findings of this computer's ledger. The ledger itself
 * keeps none of them: it shows what the project holds (organization-data/decisions.cjs), and a decision
 * is recorded there or not at all (deploy/supabase/organizations-contract.md §12).
 *
 *   createSharedDecisions({ organizationFor, copyOf }) -> { refresh, shown, record }
 *     organizationFor()  the open organization's data (organization-data/index.cjs of()), or null
 *     copyOf(id, repoId)   when the report in that workspace is a working copy of a member's: which version
 *                        it is a copy of (working-copies.cjs), else null
 *
 *   refresh(findings, { ifUnknown, orUnread })   reads what is decided about them, before they are shown.
 *                           ifUnknown asks the project only when nothing is known yet. orUnread: that
 *                           the project does not answer is no error then, and unread says so in a
 *                           sentence. Answers { organization: { id, name }, available, change, current,
 *                           at, unread }
 *   shown()                 answers finding => the same finding with the organization's decisions, as
 *                           they were last read, in place of any the ledger holds. It also has
 *                             decisionUnread: { lastKnown: [{ id, disposition, by, at }] } when it may
 *                               be decided and that was not read. It is not to be shown as undecided
 *                             lookAlikes: [{ places, reviewHistory, evidence }] when the report has
 *                               findings that look like this one and are decided differently: one
 *                               entry for each different history, with how many places have it
 *   record(findings, input) records one decision about all of them, or none; input is what
 *                           reviewFinding takes, and from: the id of the newest decision that each was
 *                           opened with, by finding id, or null for none. A finding that from does not
 *                           name was opened without one. With lookAlikes, from says which of them the
 *                           decision is about, so it has to name the finding
 *
 * - A decision is `d<number>`, its evidence `d<number>.e<place>` and its claims `d<number>.b<place>`, so
 *   a new one can cite them by an id that means the same on every computer.
 * - Only a finding of a report in the organization's library can be decided: nobody else could see what
 *   a decision about a scan on this computer was about.
 * - The rules about evidence are the ledger's (finding-intelligence-graph.cjs reviewFinding), asked here
 *   about the organization's newest decision, and by the project again when it records.
 */
const { HttpError } = require('./http.cjs');
const { fingerprintAgentId } = require('./agents.cjs');
const { lineageOf } = require('./finding-intelligence-ingestion.cjs');
const { normalizeEvidence } = require('./finding-intelligence-model.cjs');
const {
  outdated,
  decidedMeanwhile,
  publishedMeanwhile,
} = require('./organization-data/decisions.cjs');

const DECISION = /^d(\d{1,15})$/;
const EVIDENCE = /^d(\d{1,15})\.e(\d{1,2})$/;
const CLAIM = /^d(\d{1,15})\.b(\d{1,2})$/;
/** How many reports are asked for at the same time. */
const AT_ONCE = 4;

const decisionId = id => `d${id}`;
const evidenceId = ({ decision, position }) => `d${decision}.e${position}`;
const claimId = ({ decision, position }) => `d${decision}.b${position}`;
/** { decision, position } of an evidence or claim id, or null. */
function placeOf(id, shape) {
  const [, decision, position] = shape.exec(id) ?? [];
  return decision ? { decision: Number(decision), position: Number(position) } : null;
}

const refusal = (message, status, code) => Object.assign(new HttpError(message, status), { code });
const isFromReport = finding => finding.provenance.origin === 'saved-report';
const reportIdOf = finding => finding.provenance.sourceId;

/** Whether a finding of the library is this one of the ledger: its ID, and the lineage of its text. */
function isSame(finding, { findingId, fingerprint }) {
  const { lineageId, sourceFindingId, source, ruleId, provenance } = finding;
  return (
    findingId === sourceFindingId &&
    Boolean(fingerprint) &&
    lineageId ===
      lineageOf({
        repoId: provenance.repo.id,
        source: fingerprintAgentId(source),
        ruleId,
        identity: fingerprint,
      })
  );
}

/** One decision as a review of the ledger. */
function eventOf(entry) {
  const who = entry.by?.login ? `@${entry.by.login}` : 'a member';
  return {
    id: decisionId(entry.id),
    at: Date.parse(entry.at),
    by: entry.by,
    disposition: entry.disposition,
    reason: entry.reason,
    basis: entry.basis.map(({ claim, evidence }, position) => ({
      id: claimId({ decision: entry.id, position }),
      claim,
      evidenceIds: evidence.map(evidenceId),
    })),
    evidenceIds: entry.evidence.map((_, position) => evidenceId({ decision: entry.id, position })),
    safeBehavior: entry.safeBehavior,
    verificationNote: `Evidence verification was explicitly attested by ${who}; no exploit or regression test was run by this API.`,
  };
}

const evidenceOf = (entry, provenance) =>
  entry.evidence.map((item, position) => ({
    id: evidenceId({ decision: entry.id, position }),
    path: item.path,
    line: item.line,
    reference: item.reference,
    quote: item.quote,
    kind: item.kind,
    verification: item.verified ? 'verified' : 'reported',
    verificationMethod: item.method,
    refutes: item.refutes ? claimId(item.refutes) : '',
    provenance,
  }));

/** finding with these decisions about it, oldest first. */
const withEntries = (finding, entries) => ({
  reviewHistory: entries.map(eventOf),
  evidence: [
    // Evidence that a person verified comes with a decision, so what the ledger has is older.
    ...finding.evidence.filter(
      ({ id, verification }) => verification !== 'verified' && !EVIDENCE.test(id),
    ),
    ...entries.flatMap(entry => evidenceOf(entry, finding.provenance)),
  ],
});

/** How many findings of the report these rows of a history stand for. */
const placesIn = rows => rows.reduce((sum, { positions }) => sum + positions.length, 0);

/**
 * The histories that finding has in the library: [{ places, entries }]. The ledger holds findings that
 * look the same as one, and the project tells them apart, so there may be several: a decision about one
 * of them does not close the others.
 */
function historiesOf(finding, history, copied) {
  // A working copy of another version than the library's shows none: its findings may say something else.
  if (copied && copied.version !== history?.version) return [];
  const rows = history?.findings.filter(row => isSame(finding, row)) ?? [];
  if (!rows.length) return [];
  const histories = [...new Set(rows.map(({ decisions }) => String(decisions)))].map(ids => {
    const same = rows.filter(({ decisions }) => String(decisions) === ids);
    const about = new Set(same[0].decisions);
    const entries = history.decisions.filter(({ id }) => about.has(id));
    return { places: placesIn(same), entries: entries.sort((a, b) => a.id - b.id) };
  });
  const undecided = rows[0].alike - placesIn(rows);
  return undecided > 0 ? [...histories, { places: undecided, entries: [] }] : histories;
}

/** What is known of a finding whose history was not read: null when it is not decided. */
function unreadOf(finding, known, copied) {
  if (!known) return { lastKnown: [] };
  const report = known.reports.get(reportIdOf(finding));
  if (!report || (copied && copied.version !== report.version)) return null;
  const rows = [...report.findings.values()].filter(row => isSame(finding, row));
  if (!rows.length) return null;
  const newest = new Map(rows.map(row => [row.decision, row]));
  return {
    lastKnown: [...newest.values()].map(({ decision, disposition, by, at }) => ({
      ...{ id: decisionId(decision), disposition, by, at: Date.parse(at) },
    })),
  };
}

/** What the project takes for a decision that reviewFinding has let pass. */
function sentDecision(input, finding) {
  const added = input.newEvidence.map(item =>
    normalizeEvidence(item, finding.provenance, { allowVerified: true }),
  );
  const cite = value => {
    const position = Number.isInteger(value) ? value : added.findIndex(({ id }) => id === value);
    return position >= 0 ? { decision: null, position } : placeOf(value, EVIDENCE);
  };
  const evidence = added.map(item => {
    const refutes = item.refutes ? placeOf(item.refutes, CLAIM) : null;
    if (item.refutes && !refutes)
      throw new HttpError('Evidence refutes a decision basis that this finding does not have');
    return {
      path: item.path,
      line: item.line,
      reference: item.reference,
      quote: item.quote,
      kind: item.kind,
      verified: item.verification === 'verified',
      method: item.verificationMethod,
      refutes,
    };
  });
  return {
    disposition: input.disposition,
    reason: input.reason.trim(),
    safeBehavior: String(input.safeBehavior ?? '').trim(),
    evidence,
    basis: input.basis.map(({ claim, evidenceIds }) => ({
      claim: claim.trim(),
      evidence: evidenceIds.map(cite),
    })),
  };
}

function createSharedDecisions({ organizationFor = () => null, copyOf = () => null } = {}) {
  const copiedFor = finding => copyOf(reportIdOf(finding), finding.provenance.repo.id);

  function opened() {
    const open = organizationFor();
    // Closed since the request began: the scope's ledger is not the one shown any more either.
    if (!open)
      throw refusal(
        'The open organization has changed. Load the page again.',
        409,
        'organization_changed',
      );
    return open;
  }

  async function refresh(findings, { orUnread = false, ...options } = {}) {
    const { id, name, decisions } = opened();
    let unread = null;
    try {
      await decisions.latest(options);
      await decisions.load(findings.filter(isFromReport).map(reportIdOf));
    } catch (error) {
      // Only that the project did not answer: who has no access any more is refused here too.
      if (!orUnread || error.code !== 'needs_connection') throw error;
      unread = error.message;
    }
    const known = decisions.known() ?? { available: true, change: null, current: false, at: null };
    return {
      organization: { id, name },
      ...{ available: known.available, change: known.change, at: known.at },
      ...(unread ? { current: false, unread } : { current: known.current }),
    };
  }

  function shown() {
    const decisions = organizationFor()?.decisions;
    const known = decisions?.known();
    return ({ decisionUnread: _unread, lookAlikes: _alike, ...finding }) => {
      if (!decisions || !isFromReport(finding)) return { ...finding, ...withEntries(finding, []) };
      const copied = copiedFor(finding);
      const history = decisions.history(reportIdOf(finding));
      const unread = history ? null : unreadOf(finding, known, copied);
      const histories = historiesOf(finding, history, copied);
      const [only] = histories.length === 1 ? histories : [{ entries: [] }];
      return {
        ...finding,
        ...withEntries(finding, only.entries),
        ...(unread ? { decisionUnread: unread } : {}),
        ...(histories.length > 1
          ? {
              lookAlikes: histories.map(({ places, entries }) => ({
                ...{ places, ...withEntries(finding, entries) },
              })),
            }
          : {}),
      };
    };
  }

  /**
   * The places of finding in the current version of its report, as record_decision names them. Of
   * findings that look alike and are decided differently: those whose newest decision is from.
   */
  function placesOf(finding, published, from, { name, decisions }) {
    const report = reportIdOf(finding);
    if (!published)
      throw refusal(
        `The report of this finding is not in the library of ${name}, so nothing was recorded. A new report is there once it is delivered.`,
        409,
        'not_delivered',
      );
    const copied = copiedFor(finding);
    const { version } = published;
    const alike = published.findings.filter(row => isSame(finding, row));
    if ((copied && copied.version !== version) || !alike.length) throw publishedMeanwhile();
    let places = alike;
    if (finding.lookAlikes) {
      const history = decisions.history(report);
      if (history?.version !== version) throw publishedMeanwhile();
      const newest = new Map(
        history.findings.flatMap(({ positions, decisions: ids }) =>
          positions.map(position => [position, ids.at(-1)]),
        ),
      );
      places = alike.filter(({ position }) => (newest.get(position) ?? null) === from);
    }
    return places.map(({ position }) => ({ report, version, position, from }));
  }

  async function publishedOf(decisions, findings) {
    const ids = [...new Set(findings.map(reportIdOf))];
    const published = new Map();
    for (let at = 0; at < ids.length; at += AT_ONCE)
      await Promise.all(
        ids.slice(at, at + AT_ONCE).map(async id => {
          published.set(id, await decisions.published(id));
        }),
      );
    return published;
  }

  /** The number of the decision that finding was opened with, or null for none. */
  function openedWith(finding, from) {
    // A finding that is not named was opened without a decision, as far as anyone can tell.
    const named = from?.[finding.id] ?? null;
    if (named === null) return null;
    const [, number] = DECISION.exec(named) ?? [];
    if (!number) throw new HttpError('Name the decision that the finding was opened with');
    return Number(number);
  }

  /** The histories of finding that a decision is about which was opened with the number from. */
  function decidedFrom(finding, opens, from) {
    const histories = finding.lookAlikes ?? [finding];
    const isNamed = !finding.lookAlikes || from?.[finding.id] !== undefined;
    const chosen = histories.filter(
      ({ reviewHistory }) =>
        (reviewHistory.at(-1)?.id ?? null) === (opens === null ? null : decisionId(opens)),
    );
    if (isNamed && chosen.length) return chosen;
    // An older one is named: say whose the newest is. A newer one than is known here, the project tells.
    const newest = histories
      .flatMap(({ reviewHistory }) => reviewHistory.slice(-1))
      .sort((a, b) => a.at - b.at)
      .at(-1);
    if (newest) throw decidedMeanwhile(newest.by?.login ? `@${newest.by.login}` : 'Another member');
    return histories;
  }

  async function record(findings, { from, ...input }) {
    const open = opened();
    const { decisions, name } = open;
    if (!findings.every(isFromReport))
      throw refusal(
        `Decisions in ${name} are about the findings of its reports. This finding is from a scan or an import on this computer, so nothing was recorded.`,
        409,
        'not_shared',
      );
    // What was read last is what the person has seen; a newer decision is told by the project.
    await refresh(findings, { ifUnknown: true });
    if (decisions.known()?.available === false) throw outdated(name);
    const { reviewFinding } = require('./finding-intelligence-graph.cjs');
    const seen = findings.map(shown());
    const opens = seen.map(finding => openedWith(finding, from));
    seen.forEach((finding, index) => {
      for (const decided of decidedFrom(finding, opens[index], from)) {
        // The project dates it, so the clock of this computer decides nothing.
        const newest = decided.reviewHistory.at(-1);
        const at = Math.max(Date.now(), finding.firstObservedAt, newest?.at ?? 0);
        reviewFinding({ ...finding, ...decided }, { ...input, at });
      }
    });
    const published = await publishedOf(decisions, findings);
    const about = seen.flatMap((finding, index) =>
      placesOf(finding, published.get(reportIdOf(finding)), opens[index], open),
    );
    try {
      await decisions.record({ findings: about, decision: sentDecision(input, seen[0]) });
    } finally {
      // Also after a refusal: what the page reads next shows the decision that was in the way.
      await refresh(findings).catch(() => {});
    }
  }

  return { refresh, shown, record };
}

module.exports = { createSharedDecisions };
