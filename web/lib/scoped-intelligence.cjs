'use strict';

/**
 * One findings ledger for each scope (work-scope.cjs). Own work keeps finding-intelligence.json as it
 * always was; an organization's lies beside it under a name made from its scope, and says inside whose
 * it is. Every call goes to the ledger of the scope shown now. A scan that ends goes to its own, which
 * ledgerOf() answers, because another organization may be open by then.
 *
 * What is decided about a finding is the organization's (shared-decisions.cjs): its ledger shows those
 * decisions, and review() and resolveMany() record them at the project and answer once they are there.
 * With none open both write to this computer, as before.
 *
 *   refresh({ repoId, ifUnknown, orUnread })   reads the decisions about the findings of a repository
 *                                    (without repoId, all), before they are shown, and answers what is
 *                                    known (shared-decisions.cjs). With none open: null, and nothing is
 *                                    read
 *   organizationFor(), copyOf(id, repoId)  as shared-decisions.cjs takes them
 */
const { createHash } = require('node:crypto');
const { checkSelection, createFindingIntelligenceStore } = require('./finding-intelligence.cjs');
const { createSharedDecisions } = require('./shared-decisions.cjs');
const { OWN_WORK, scopeKey } = require('./work-scope.cjs');

function createScopedIntelligence({ directory, work = OWN_WORK, organizationFor, copyOf } = {}) {
  const ledgers = new Map();
  const shared = createSharedDecisions({ organizationFor, copyOf });

  function ledgerOf(organization) {
    const key = scopeKey(organization);
    if (!ledgers.has(key)) {
      const suffix = key && `-${createHash('sha256').update(key).digest('hex').slice(0, 32)}`;
      ledgers.set(
        key,
        createFindingIntelligenceStore({
          directory,
          name: `finding-intelligence${suffix}.json`,
          organization,
          decided: organization && shared.shown,
        }),
      );
    }
    return ledgers.get(key);
  }
  // Own work's ledger is read at once: one that cannot be read stops the start, as before.
  const own = ledgerOf(null);

  const ledger = { ledgerOf };
  for (const method of Object.keys(own))
    ledger[method] = (...args) => ledgerOf(work.current())[method](...args);

  /** record(findings) for the organization's findings of ids; answers them as they are decided then. */
  async function decide(ids, input) {
    const { getFinding } = ledgerOf(work.current());
    const findings = ids.map(getFinding);
    if (findings.some(finding => !finding)) throw new Error('Finding not found');
    await shared.record(findings, input ?? {});
    return ids.map(getFinding);
  }
  const { review, resolveMany } = ledger;
  return Object.assign(ledger, {
    async refresh({ repoId, ...options } = {}) {
      const organization = work.current();
      if (!organization) return null;
      const { findings } = ledgerOf(organization).snapshot();
      const wanted = findings.filter(item => !repoId || item.provenance.repo.id === repoId);
      return shared.refresh(wanted, options);
    },
    review(id, input) {
      if (!work.current()) return review(id, input);
      return decide([id], input).then(([finding]) => finding);
    },
    resolveMany(ids, input) {
      if (!work.current()) return resolveMany(ids, input);
      checkSelection(ids);
      return decide(ids, { ...input, disposition: 'REMEDIATED' });
    },
  });
}

module.exports = { createScopedIntelligence };
