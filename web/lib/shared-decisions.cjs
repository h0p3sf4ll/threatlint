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
 *   refresh(findings, { ifUnknown })   reads what is decided about them, before they are shown; ifUnknown
 *                                      asks the project only when nothing is known yet. Answers
 *                                      { organization: { id, name }, available, change, current, at }
 *   shown()                 answers finding => the same finding with the organization's decisions, as
 *                           they were last read, in place of any the ledger holds
 *   record(findings, input) records one decision about all of them, or none; input is what
 *                           reviewFinding takes, and from: the id of the newest decision that each was
 *                           opened with, by finding id, or null for none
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

/** The entries of history that are about finding, oldest first. */
function entriesOf(finding, history, copied) {
  // A working copy of another version than the library's shows none: its findings may say something else.
  if (copied && copied.version !== history?.version) return [];
  const rows = history?.findings.filter(row => isSame(finding, row)) ?? [];
  // The ledger holds findings that look the same as one. Unless all of them have the same decisions,
  // none is shown: a decision about one of them would otherwise close the others.
  if (!rows.length || rows.length !== rows[0].alike) return [];
  if (rows.some(row => String(row.decisions) !== String(rows[0].decisions))) return [];
  const ids = new Set(rows[0].decisions);
  return history.decisions.filter(({ id }) => ids.has(id)).sort((a, b) => a.id - b.id);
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

  async function refresh(findings, options) {
    const { id, name, decisions } = opened();
    const { available, change, current, at } = await decisions.latest(options);
    await decisions.load(findings.filter(isFromReport).map(reportIdOf));
    return { organization: { id, name }, available, change, current, at };
  }

  function shown() {
    const decisions = organizationFor()?.decisions;
    return finding => {
      const entries =
        decisions && isFromReport(finding)
          ? entriesOf(finding, decisions.history(reportIdOf(finding)), copiedFor(finding))
          : [];
      return {
        ...finding,
        evidence: [
          // Evidence that a person verified comes with a decision, so what the ledger has is older.
          ...finding.evidence.filter(
            ({ id, verification }) => verification !== 'verified' && !EVIDENCE.test(id),
          ),
          ...entries.flatMap(entry => evidenceOf(entry, finding.provenance)),
        ],
        reviewHistory: entries.map(eventOf),
      };
    };
  }

  /** The places of finding in the current version of its report, as record_decision names them. */
  function placesOf(finding, published, { name }) {
    const report = reportIdOf(finding);
    if (!published)
      throw refusal(
        `The report of this finding is not in the library of ${name}, so nothing was recorded. A new report is there once it is delivered.`,
        409,
        'not_delivered',
      );
    const copied = copiedFor(finding);
    const places = published.findings.filter(row => isSame(finding, row));
    if ((copied && copied.version !== published.version) || !places.length)
      throw publishedMeanwhile();
    return places.map(({ position }) => ({ report, version: published.version, position }));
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

  /** The number of the decision that finding was opened with, or null. */
  function openedWith(finding, from) {
    const newest = finding.reviewHistory.at(-1)?.id ?? null;
    const named = from === undefined ? newest : (from?.[finding.id] ?? null);
    if (named === null) return null;
    const [, number] = DECISION.exec(named) ?? [];
    if (!number) throw new HttpError('Name the decision that the finding was opened with');
    return Number(number);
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
      const newest = finding.reviewHistory.at(-1);
      if (newest && newest.id !== decisionId(opens[index]))
        throw decidedMeanwhile(newest.by?.login ? `@${newest.by.login}` : 'Another member');
      // The project dates it, so the clock of this computer decides nothing.
      const at = Math.max(Date.now(), finding.firstObservedAt, newest?.at ?? 0);
      reviewFinding(finding, { ...input, at });
    });
    const published = await publishedOf(decisions, findings);
    const about = seen.flatMap((finding, index) =>
      placesOf(finding, published.get(reportIdOf(finding)), open).map(place => ({
        ...place,
        from: opens[index],
      })),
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
