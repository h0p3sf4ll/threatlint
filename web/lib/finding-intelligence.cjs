'use strict';

/** Local, revision-bound evidence ledger. Scanner observations are not verified decisions. */
const { writeFileAtomic } = require('./atomic-file.cjs');
const fs = require('node:fs');
const path = require('node:path');
const {
  WEIGHTS,
  hash,
  text,
  timestamp,
  normalizeEvidence,
  effectiveDisposition,
} = require('./finding-intelligence-model.cjs');
const { versionOf } = require('./shared-records.cjs');
const { sameScope } = require('./work-scope.cjs');
const { overview } = require('./finding-intelligence-overview.cjs');
const {
  normalizeIngestion,
  applyIngestion,
  currentAgentIds,
  ingestionFromScan,
  ingestionFromReport,
  ingestionFromImport,
} = require('./finding-intelligence-ingestion.cjs');

const clone = value => structuredClone(value);
/** The findings that one decision may be about. */
function checkSelection(ids) {
  if (
    !Array.isArray(ids) ||
    !ids.length ||
    ids.length > 100 ||
    ids.some(id => typeof id !== 'string') ||
    new Set(ids).size !== ids.length
  )
    throw new Error('Select between 1 and 100 unique findings');
}
// What the store hands out: a copy in which a record saved before an agent rename shows the
// current agent id. The ledger file keeps what was written; ids were hashed with the retired id.
const shown = value => currentAgentIds(clone(value));
/**
 * organization: whose ledger it is, kept in the file; null for own work (scoped-intelligence.cjs).
 * decided: asked at every read for finding => the finding with the decisions that are kept elsewhere
 * (shared-decisions.cjs). Without it, the ledger's own are shown.
 */
function createFindingIntelligenceStore({
  directory,
  name = 'finding-intelligence.json',
  organization = null,
  decided = null,
} = {}) {
  const file = directory ? path.join(directory, name) : null;
  let ledger = { version: 1, ingestions: [], findings: [], composites: [] };
  let version = null;
  /** The ledger, read again when another process wrote it since (shared-records.cjs says which). */
  function latest() {
    const now = file && versionOf(file);
    if (!now || now === version) return ledger;
    const { organization: owner, ...loaded } = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (
      loaded.version !== 1 ||
      !sameScope(owner, organization) ||
      !['ingestions', 'findings', 'composites'].every(key => Array.isArray(loaded[key]))
    )
      throw new Error('Invalid finding intelligence ledger');
    [ledger, version] = [loaded, now];
    return ledger;
  }
  latest();
  function save(next) {
    if (file) {
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
      writeFileAtomic(
        file,
        JSON.stringify({ ...next, ...(organization ? { organization } : {}) }),
        { ifModeRefused: 'continue' },
      );
      version = versionOf(file);
    }
    ledger = next;
  }
  const withDecisions = finding => (decided && finding ? decided()(finding) : finding);
  const seen = () => {
    const state = latest();
    return decided ? { ...state, findings: state.findings.map(decided()) } : state;
  };
  return {
    /** The decisions are here; scoped-intelligence.cjs reads an organization's before they are shown. */
    refresh: async () => null,
    snapshot: () => shown(seen()),
    overview: filters => clone(overview(shown(seen()), filters)),
    getFinding: id => shown(withDecisions(latest().findings.find(item => item.id === id))),
    getComposite: id => shown(latest().composites.find(item => item.id === id)),
    ingest(input) {
      const record = normalizeIngestion(input);
      const state = latest();
      const existing = state.ingestions.find(item => item.id === record.id);
      if (existing) {
        if (existing.payloadDigest !== record.payloadDigest)
          throw new Error(
            'This source revision was already ingested with different content; use a new source id',
          );
        return { ingestion: shown(existing), duplicate: true };
      }
      if (
        state.ingestions.length >= 10000 ||
        state.findings.length + record.findings.length > 50000
      )
        throw new Error('Local evidence ledger capacity reached');
      const next = applyIngestion(state, record);
      save(next);
      return { ingestion: shown(next.ingestions.at(-1)), duplicate: false };
    },
    // Reviews and chains load the graph on first use, which keeps it out of start-up.
    review(id, input) {
      const { reviewFinding } = require('./finding-intelligence-graph.cjs');
      const next = clone(latest()),
        finding = next.findings.find(item => item.id === id);
      if (!finding) throw new Error('Finding not found');
      const reviewed = reviewFinding(finding, input);
      next.findings[next.findings.indexOf(finding)] = reviewed;
      save(next);
      return shown(reviewed);
    },
    resolveMany(ids, input) {
      checkSelection(ids);
      const { reviewFinding } = require('./finding-intelligence-graph.cjs');
      const next = clone(latest()),
        resolved = [];
      for (const id of ids) {
        const index = next.findings.findIndex(item => item.id === id);
        if (index < 0) throw new Error('Finding not found');
        const reviewed = reviewFinding(next.findings[index], {
          ...input,
          disposition: 'REMEDIATED',
        });
        next.findings[index] = reviewed;
        resolved.push(reviewed);
      }
      save(next);
      return shown(resolved);
    },
    correlate(input) {
      const { buildComposite } = require('./finding-intelligence-graph.cjs');
      const composite = buildComposite(seen().findings, input);
      const state = latest();
      const previous = state.composites.find(item => item.id === composite.id);
      if (previous) return shown(previous);
      const next = clone(state);
      next.composites.push(composite);
      save(next);
      return shown(composite);
    },
  };
}

module.exports = {
  createFindingIntelligenceStore,
  checkSelection,
  normalizeIngestion,
  normalizeEvidence,
  ingestionFromScan,
  ingestionFromReport,
  ingestionFromImport,
  effectiveDisposition,
  overview,
  WEIGHTS,
  hash,
  text,
  timestamp,
};
