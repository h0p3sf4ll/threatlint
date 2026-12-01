'use strict';

/**
 * The one rule for reading the finding-intelligence ledger through a workspace: a record is visible only
 * through the workspace of its own repository.
 *
 * The workspace's repository arrives as a thunk, repoPathOf, because the record is looked up before the
 * workspace session is resolved: an unknown record with an unknown session reports the record, as the HTTP
 * routes and MCP tools always have, and repoPathOf runs only once the record exists. Refusals are HttpError
 * 404; the HTTP routes send that status and the MCP envelope reports only the message, so both transports
 * keep their wording. Only the store's existing reads are used: getFinding, getComposite and snapshot.
 *
 * The overview applies the same rule without these helpers: finding-intelligence-overview.cjs lists a
 * finding, a scan or a chain only when matchesScope finds its recorded repository is the selected one, and
 * a chain only when all its contributors are listed too.
 */
const { HttpError } = require('./http.cjs');

/** True when the record exists and belongs to the repository that repoPathOf() returns. */
function inWorkspace(record, repoPathOf) {
  return Boolean(record) && record.provenance.repo.id === repoPathOf();
}
function findingInWorkspace(
  intelligence,
  id,
  repoPathOf,
  message = 'Finding not found in this workspace',
) {
  const finding = intelligence.getFinding(id);
  if (!inWorkspace(finding, repoPathOf)) throw new HttpError(message, 404);
  return finding;
}
/** The composite itself; its contributors are checked separately by contributorsInWorkspace. */
function compositeInWorkspace(intelligence, id, repoPathOf) {
  const composite = intelligence.getComposite(id);
  if (!inWorkspace(composite, repoPathOf))
    throw new HttpError('Composite not found in this workspace', 404);
  return composite;
}
/**
 * The composite, once it and every contributing finding are in the same workspace. It refuses, in this
 * order: a composite recorded for another repository (404 "Composite not found in this workspace", the
 * answer compositeInWorkspace gives, before any contributor is read), then the first contributor that is
 * missing or belongs to another repository (404 "Finding not found in this workspace"). A hand-edited
 * ledger can record either, and correlate returns a saved chain as stored, so every composite read and
 * correlate passes through here. A composite with no recorded repository throws the same TypeError that
 * compositeInWorkspace throws for it.
 */
function contributorsInWorkspace(intelligence, composite, repoPathOf) {
  if (!inWorkspace(composite, repoPathOf))
    throw new HttpError('Composite not found in this workspace', 404);
  for (const node of composite.contributors)
    findingInWorkspace(intelligence, node.findingId, repoPathOf);
  return composite;
}
/** The workspace's findings in ledger order, detached from the store. */
function workspaceFindings(intelligence, repoPath) {
  return intelligence.snapshot().findings.filter(item => inWorkspace(item, () => repoPath));
}

module.exports = {
  inWorkspace,
  findingInWorkspace,
  compositeInWorkspace,
  contributorsInWorkspace,
  workspaceFindings,
};
