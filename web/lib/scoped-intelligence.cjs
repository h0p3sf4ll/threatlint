'use strict';

/**
 * One findings ledger for each scope (work-scope.cjs). Own work keeps finding-intelligence.json as it
 * always was; an organization's lies beside it under a name made from its scope, and says inside whose
 * it is. Every call goes to the ledger of the scope shown now. A scan that ends goes to its own, which
 * ledgerOf() answers, because another organization may be open by then.
 */
const { createHash } = require('node:crypto');
const { createFindingIntelligenceStore } = require('./finding-intelligence.cjs');
const { OWN_WORK, scopeKey } = require('./work-scope.cjs');

function createScopedIntelligence({ directory, work = OWN_WORK } = {}) {
  const ledgers = new Map();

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
  return ledger;
}

module.exports = { createScopedIntelligence };
