'use strict';

/**
 * The triage decisions of a project with migration 0006, in memory: a part of
 * helpers/supabase-orgs-fake.cjs, whose people and organizations it uses, over the reports of
 * helpers/supabase-orgs-library-fake.cjs. No test reaches a real project.
 *
 * It copies deploy/supabase/migrations/0006_threatlint_organization_decisions.sql: each function below
 * names the SQL function it follows and keeps the order of its checks, its codes, texts and answer
 * keys. Change the two together; helpers/organizations-conformance.cjs runs both.
 */

/** Times are whole microseconds, as in supabase-orgs-fake.cjs. */
const DAY = 24 * 3_600_000_000;
const MIB = 1024 * 1024;
/** The settings 0006 adds, with their defaults. */
const DECISION_SETTINGS = Object.freeze({
  decisions_per_org_per_day: 5000,
  decision_bytes_per_org: 500 * MIB,
  decision_bytes_per_person: 100 * MIB,
  decision_bytes_per_report: 48 * MIB,
});
/** What each row that a decision adds counts toward the limits, beside the bytes that were sent. */
const ROW_BYTES = 512;
/** The desktop functions of 0006: their named arguments and types; '?' marks one with a default. */
const DECISION_FUNCTIONS = Object.freeze({
  threatlint_decisions: { p_org: 'text', p_after: 'text?' },
  threatlint_report_decisions: { p_org: 'text', p_report: 'text' },
  threatlint_record_decision: { p_org: 'text', p_findings: 'jsonb', p_decision: 'jsonb' },
});
/** The most findings in one page of threatlint_decisions. */
const PAGE = 5000;
const DISPOSITIONS = ['TRUE POSITIVE', 'FALSE POSITIVE', 'REMEDIATED'];
const LARGEST_ID = 999_999_999_999_999;
const MOST_BYTES = 512 * 1024;
/** What finding_words() holds; where a finding stands in the report is not part of it. */
const SAID = [
  ...['finding_id', 'fingerprint', 'title', 'severity', 'confidence', 'disposition', 'unverified'],
  ...['rule', 'cwe', 'scanner', 'location', 'evidence', 'body'],
];

/** octet_length of a JSON value as jsonb writes it: with a space after each colon and comma. */
const bytesOf = value => {
  if (!value || typeof value !== 'object') return Buffer.byteLength(JSON.stringify(value));
  const parts = Array.isArray(value)
    ? value.map(bytesOf)
    : Object.entries(value).map(([key, item]) => bytesOf(key) + 2 + bytesOf(item));
  return parts.reduce((sum, part) => sum + part, 2 + 2 * Math.max(parts.length - 1, 0));
};
/** size_text, for the sizes used here */
const sizeText = bytes => {
  const [unit, name] = bytes >= MIB ? [MIB, 'MiB'] : bytes >= 1024 ? [1024, 'KiB'] : [1, 'bytes'];
  return `${Math.round((bytes / unit) * 10) / 10} ${name}`;
};
const isObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const missing = value => value === undefined || value === null;
const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
/** btrim() takes spaces only. */
const blank = text => /^ *$/.test(text);

/** whole_number: whether value is a whole number from 0 to max. */
const isWhole = (value, max) => Number.isInteger(value) && value >= 0 && value <= max;
/** is_text_of */
const isTextOf = (value, min, max) =>
  typeof value === 'string' &&
  [...value].length >= min &&
  [...value].length <= max &&
  (min === 0 || !blank(value));

/** decision_problem */
function decisionProblem(decision) {
  if (!isObject(decision)) return 'the decision is missing';
  if (bytesOf(decision) > MOST_BYTES) return 'a decision with its evidence is at most 512 KiB';
  if (!DISPOSITIONS.includes(decision.disposition))
    return 'a decision is TRUE POSITIVE, FALSE POSITIVE or REMEDIATED';
  if (!isTextOf(decision.reason, 1, 8000)) return 'a decision has a reason of 1 to 8000 characters';
  if (!isTextOf(decision.safeBehavior, 0, 8000))
    return 'the safe behavior is a text of at most 8000 characters';
  if (decision.disposition === 'FALSE POSITIVE' && blank(decision.safeBehavior))
    return 'a false positive needs verified safe behavior';

  const { evidence, basis } = decision;
  if (!Array.isArray(evidence)) return 'the evidence is a list';
  if (evidence.length > 100) return 'a decision adds at most 100 pieces of evidence';
  const complete = item =>
    isObject(item) &&
    isTextOf(item.path, 0, 2000) &&
    isTextOf(item.reference, 0, 3000) &&
    isTextOf(item.quote, 0, 12000) &&
    isTextOf(item.kind, 1, 60) &&
    isTextOf(item.method, 0, 2000) &&
    typeof item.verified === 'boolean' &&
    (missing(item.line) || (isWhole(item.line, 100_000_000) && item.line > 0)) &&
    (missing(item.refutes) ||
      (isObject(item.refutes) &&
        isWhole(item.refutes.decision, LARGEST_ID) &&
        isWhole(item.refutes.position, 29)));
  if (!evidence.every(complete)) return 'a piece of evidence is not complete, or too long';
  if (
    evidence.some(
      item =>
        (blank(item.path) && blank(item.reference)) ||
        (item.verified && (blank(item.quote) || blank(item.method))),
    )
  )
    return 'evidence needs a path or a reference, and verified evidence a quote and how it was verified';

  if (!Array.isArray(basis)) return 'the basis is a list';
  if (basis.length < 1 || basis.length > 30) return 'a decision has 1 to 30 claims as its basis';
  if (
    !basis.every(
      claim => isObject(claim) && isTextOf(claim.claim, 1, 4000) && Array.isArray(claim.evidence),
    )
  )
    return 'a claim is a text of 1 to 4000 characters with a list of evidence';
  if (
    basis.some(
      claim =>
        claim.evidence.length < 1 ||
        claim.evidence.length > 100 ||
        claim.evidence.some(
          cited =>
            !isObject(cited) ||
            !isWhole(cited.position, 99) ||
            (!missing(cited.decision) && !isWhole(cited.decision, LARGEST_ID)),
        ),
    )
  )
    return 'a claim cites 1 to 100 pieces of evidence';
  if (
    basis.some(
      ({ evidence: cited }) =>
        new Set(cited.map(each => `${each.decision ?? null}:${each.position}`)).size < cited.length,
    )
  )
    return 'a claim cites each piece of evidence once';
  if (
    basis.some(claim =>
      claim.evidence.some(
        cited => missing(cited.decision) && evidence[cited.position]?.verified !== true,
      ),
    )
  )
    return 'a claim cites verified evidence only';
  return null;
}

const samePlace = (a, b) =>
  a.path === b.path &&
  (a.line ?? null) === (b.line ?? null) &&
  a.reference === b.reference &&
  a.quote === b.quote;

/** decision_evidence_problem; history is the finding's decisions, oldest first. */
function evidenceProblem(decision, history) {
  const { evidence, basis, disposition } = decision;
  const cited = basis.flatMap(claim => claim.evidence);
  const earlier = id => history.find(each => each.id === id);
  if (
    cited.some(
      each =>
        !missing(each.decision) &&
        earlier(each.decision)?.evidence[each.position]?.verified !== true,
    )
  )
    return 'a claim cites verified evidence of this finding only';
  if (
    evidence.some(
      ({ refutes }) =>
        !missing(refutes) && !earlier(refutes.decision)?.basis[refutes.position]?.claim,
    )
  )
    return 'evidence refutes a claim of an earlier decision of this finding only';

  const isCited = position =>
    cited.some(each => missing(each.decision) && each.position === position);
  const known = history.flatMap(each => each.evidence);
  const was = history.at(-1)?.disposition;
  if (['FALSE POSITIVE', 'REMEDIATED'].includes(was) && was !== disposition) {
    const closedBy = history[history.findLastIndex(each => each.disposition !== was) + 1];
    if (
      !evidence.some(
        (item, position) =>
          item.verified &&
          item.refutes?.decision === closedBy.id &&
          isCited(position) &&
          !known.some(old => samePlace(old, item)),
      )
    )
      return 'changing a closed decision needs new verified evidence that refutes its basis';
  }
  if (
    disposition === 'REMEDIATED' &&
    !evidence.some(
      (item, position) =>
        item.verified &&
        item.kind === 'remediation' &&
        isCited(position) &&
        !known.some(
          old =>
            samePlace(old, item) &&
            old.kind === item.kind &&
            old.verified &&
            old.method === item.method,
        ),
    )
  )
    return 'a remediation needs new verified evidence of the fix';
  return null;
}

/** The operations of 0006 on a fake project; tools are the helpers of 0004's SQL that it has. */
function organizationDecisions(project, tools) {
  const { deny, refuse, memberRole, personRef, timestamp } = tools;
  const decisions = [];
  project.decisions = decisions;
  for (const [name, value] of Object.entries(DECISION_SETTINGS)) project.settings[name] ??= value;

  const changeOf = orgId => project.changes.get(orgId)?.decisions ?? 0;
  const liveReport = (orgId, id) => {
    const row = project.reports?.get(`${orgId}|${id}`);
    return row && row.deleted_at === null ? row : null;
  };
  const findingsOf = (row, version = row.version) => row.versions.get(version).findings;
  /** Whether two findings of one report have the same finding_words. */
  const sameFinding = (one, other) =>
    SAID.every(field => JSON.stringify(one[field]) === JSON.stringify(other[field]));

  /** decided_findings of one report: a Map of position to the finding's decisions, oldest first. */
  function decidedIn(row) {
    const decided = new Map();
    for (const decision of decisions)
      for (const about of decision.findings) {
        if (decision.org_id !== row.org_id || about.report !== row.id) continue;
        const said = findingsOf(row, about.version)[about.position];
        findingsOf(row).forEach((finding, position) => {
          if (!sameFinding(finding, said)) return;
          const list = decided.get(position) ?? decided.set(position, []).get(position);
          if (!list.includes(decision)) list.push(decision);
        });
      }
    return new Map([...decided].sort(([a], [b]) => a - b));
  }

  /** decision_entry */
  const entryOf = decision => ({
    id: decision.id,
    disposition: decision.disposition,
    reason: decision.reason,
    safeBehavior: decision.safeBehavior,
    by: personRef(decision.decided_by),
    at: timestamp(decision.decided_at),
    evidence: structuredClone(decision.evidence),
    basis: structuredClone(decision.basis),
  });

  /** op_decisions */
  function list({ actor }, { p_org: orgId, p_after: after = null }) {
    memberRole(actor, orgId);
    const reports = [...(project.reports?.values() ?? [])]
      .filter(row => row.org_id === orgId && liveReport(orgId, row.id))
      .filter(row => after === null || row.id > after)
      .sort((a, b) => compare(a.id, b.id))
      .map(row => ({ id: row.id, row, version: row.version, decided: decidedIn(row) }))
      .filter(({ decided }) => decided.size);
    let total = 0;
    const page = reports.filter(({ decided }, place) => {
      total += decided.size;
      return total <= PAGE || place === 0;
    });
    return {
      change: changeOf(orgId),
      reports: page.map(({ id, row, version, decided }) => ({
        id,
        version,
        findings: [...decided].map(([position, history]) => {
          const newest = entryOf(history.at(-1));
          const { finding_id: findingId, fingerprint } = findingsOf(row)[position];
          return {
            position,
            findingId,
            fingerprint,
            decision: newest.id,
            disposition: newest.disposition,
            by: newest.by,
            at: newest.at,
          };
        }),
      })),
      next: page.length < reports.length ? page.at(-1).id : null,
    };
  }

  /** op_report_decisions */
  function ofReport({ actor }, { p_org: orgId, p_report: id }) {
    memberRole(actor, orgId);
    const row = liveReport(orgId, id);
    if (!row) return null;
    const findings = findingsOf(row);
    const decided = decidedIn(row);
    const used = new Set([...decided.values()].flat());
    return {
      change: changeOf(orgId),
      report: row.id,
      version: row.version,
      findings: [...decided].flatMap(([position, history]) => {
        const { finding_id: findingId, title, fingerprint } = findings[position];
        const positions = [...decided.keys()].filter(each =>
          sameFinding(findings[each], findings[position]),
        );
        if (positions[0] !== position) return [];
        return {
          positions,
          findingId,
          title,
          fingerprint,
          alike: findings.filter(
            each => each.finding_id === findingId && each.fingerprint === fingerprint,
          ).length,
          decisions: history.map(each => each.id),
        };
      }),
      decisions: decisions.filter(each => used.has(each)).map(entryOf),
    };
  }

  /** op_record_decision */
  function record(context, { p_org: orgId, p_findings: findings, p_decision: decision }) {
    const { actor, now } = context;
    if (memberRole(actor, orgId, { lock: true }) === 'viewer')
      deny('forbidden', 'a viewer cannot record a decision');
    if (project.organizations.get(orgId).suspended_at !== null)
      refuse('suspended', 'this organization is suspended');
    if (!Array.isArray(findings)) refuse('invalid', 'name the findings as a list');
    if (findings.length < 1 || findings.length > 100)
      refuse('invalid', 'a decision is about 1 to 100 findings');
    if (
      !findings.every(
        item =>
          isObject(item) &&
          isTextOf(item.report, 1, 128) &&
          isTextOf(item.version, 1, 24) &&
          isWhole(item.position, 4999) &&
          (missing(item.from) || isWhole(item.from, LARGEST_ID)) &&
          Object.keys(item).every(key => ['report', 'version', 'position', 'from'].includes(key)),
      )
    )
      refuse('invalid', 'a finding is {report, version, position, from}');
    if (new Set(findings.map(item => `${item.report} ${item.position}`)).size < findings.length)
      refuse('invalid', 'name each finding once');
    const problem = decisionProblem(decision);
    if (problem) refuse('invalid', problem);
    // Each finding adds its own row and that of its digest.
    const rows =
      1 +
      2 * findings.length +
      decision.evidence.length +
      decision.basis.reduce((sum, { evidence }) => sum + 1 + evidence.length, 0);
    const bytes = bytesOf(decision) + ROW_BYTES * rows;
    /** Whether this decision fits beside those that count toward the same limit. */
    const fits = (setting, counts, share = 1) =>
      decisions.filter(counts).reduce((sum, each) => sum + each.bytes, bytes) <=
      Math.floor(project.settings[setting] / share);
    for (const id of new Set(findings.map(item => item.report))) {
      const isAbout = each =>
        each.org_id === orgId && each.findings.some(({ report }) => report === id);
      const room = project.settings.decision_bytes_per_report;
      if (!fits('decision_bytes_per_report', isAbout))
        refuse(
          'limit',
          `the decisions about this report reached ${sizeText(room)}, the most they may take`,
        );
      if (!fits('decision_bytes_per_report', each => isAbout(each) && each.decided_by === actor, 3))
        refuse(
          'limit',
          `your decisions about this report reached ${sizeText(Math.floor(room / 3))}, the most that those of one person may take`,
        );
    }

    const inOrder = [...findings].sort(
      (a, b) => compare(a.report, b.report) || a.position - b.position,
    );
    for (const { report, version, position, from } of inOrder) {
      const row = liveReport(orgId, report);
      if (!row) refuse('not_found', 'this report is no longer there');
      if (row.version !== version)
        refuse('conflict', 'this report was published again after you opened it');
      if (!findingsOf(row)[position]) refuse('not_found', 'this finding is not in the report');
      const history = decidedIn(row).get(position) ?? [];
      const newest = history.at(-1);
      if ((newest?.id ?? null) !== (from ?? null)) {
        const login = newest && personRef(newest.decided_by).login;
        refuse(
          'conflict',
          `${login ? `@${login}` : 'another member'} decided this after you opened it`,
        );
      }
      const lacking = evidenceProblem(decision, history);
      if (lacking) refuse('invalid', lacking);
    }

    const { decisions_per_org_per_day: daily, changes_per_group: most } = project.settings;
    const all = decisions.filter(each => each.org_id === orgId);
    const today = all.filter(each => each.decided_at > now - DAY);
    const mine = list => list.filter(each => each.decided_by === actor).length;
    if (today.length >= daily)
      refuse(
        'limit',
        `this organization recorded ${daily} decisions in the last day; try again tomorrow`,
      );
    if (mine(today) * 3 >= daily)
      refuse(
        'limit',
        `you recorded ${mine(today)} decisions in the last day, the most that one person may; try again tomorrow`,
      );
    if (all.length >= most)
      refuse('limit', `this organization reached ${most} decisions, the most it may record`);
    if (mine(all) * 3 >= most)
      refuse(
        'limit',
        `you recorded ${mine(all)} decisions in this organization, the most that one person may`,
      );
    if (!fits('decision_bytes_per_org', each => each.org_id === orgId))
      refuse(
        'limit',
        `the decisions of this organization reached ${sizeText(project.settings.decision_bytes_per_org)}, the most they may take`,
      );
    if (!fits('decision_bytes_per_person', each => each.decided_by === actor))
      refuse(
        'limit',
        `your decisions reached ${sizeText(project.settings.decision_bytes_per_person)}, the most that those of one person may take`,
      );

    const id = decisions.length + 1;
    const recorded = {
      id,
      org_id: orgId,
      disposition: decision.disposition,
      reason: decision.reason,
      safeBehavior: decision.safeBehavior,
      decided_by: actor,
      decided_at: now,
      bytes,
      findings: findings.map(({ report, version, position }) => ({ report, version, position })),
      evidence: decision.evidence.map(item => ({
        path: item.path,
        line: item.line ?? null,
        reference: item.reference,
        quote: item.quote,
        kind: item.kind,
        verified: item.verified,
        method: item.method,
        refutes: item.refutes
          ? { decision: item.refutes.decision, position: item.refutes.position }
          : null,
      })),
      basis: decision.basis.map(({ claim, evidence }) => ({
        claim,
        evidence: evidence
          .map(cited => ({ decision: cited.decision ?? id, position: cited.position }))
          .sort((a, b) => a.decision - b.decision || a.position - b.position),
      })),
    };
    decisions.push(recorded);
    project.recordChange(orgId, 'decisions');
    return entryOf(recorded);
  }

  return {
    threatlint_decisions: list,
    threatlint_report_decisions: ofReport,
    threatlint_record_decision: record,
  };
}

module.exports = { organizationDecisions, DECISION_FUNCTIONS, DECISION_SETTINGS };
